// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  BOOKMARKS_STORAGE_KEY,
  MAX_BOOKMARKS_PER_WORKSPACE,
  buildBookmarksContextPayload,
  clampLineToBuffer,
  clearWorkspaceBookmarks,
  loadWorkspaceBookmarks,
  pruneWorkspaceBookmarks,
  remapWorkspaceBookmarks,
  removeWorkspaceBookmark,
  sanitizeBookmarksMap,
  toggleWorkspaceBookmark,
} from "@/lib/bookmarks";
import {
  convertBufferIndentation,
  deduplicateBufferLines,
  removeBlankBufferLines,
  sortBufferLines,
} from "@/lib/editorTransforms";

function installMockLocalStorage(): () => void {
  const store = new Map<string, string>();
  const prev = (globalThis as unknown as { localStorage?: Storage }).localStorage;
  const mock = {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(idx: number) {
      return Array.from(store.keys())[idx] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, val: string) {
      store.set(key, String(val));
    },
  } as Storage;
  (globalThis as unknown as { localStorage?: Storage }).localStorage = mock;
  return () => {
    (globalThis as unknown as { localStorage?: Storage }).localStorage = prev;
  };
}

test("bookmarks sanitize storage, enforce confinement, cap, remap, prune, and build fence-safe context", () => {
  const restore = installMockLocalStorage();
  try {
    // Prototype pollution, invalid lines, control chars, duplicate collapse
    const raw = JSON.parse(
      JSON.stringify({
        __proto__: [{ filePath: "/repo/a.ts", line: 1 }],
        constructor: [{ filePath: "/repo/a.ts", line: 1 }],
        "/repo": [
          { filePath: "/repo/src/auth.ts", line: 42, label: "verifyToken(\n  req\t)", relativePath: "README.md" },
          { filePath: "/repo/src/./auth.ts", line: 42, label: "dot-segment duplicate" },
          { filePath: "/repo/src/auth.ts", line: 42, label: "duplicate ignored" },
          { filePath: "/repo/src/bad.ts\n", line: 10, label: "control char path" },
          { filePath: "/repo/src/neg.ts", line: 0, label: "invalid line 0" },
          { filePath: "/outside/secret.env", line: 3, label: "tampered external path" },
        ],
      })
    );
    const sanitized = sanitizeBookmarksMap(raw);
    assert.equal(Object.prototype.hasOwnProperty.call(sanitized, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(sanitized, "constructor"), false);
    assert.equal(sanitized["/repo"].length, 3); // auth.ts + ./auth.ts + secret.env (confinement & dot-dedup run on read)
    assert.equal(
      sanitized["/repo"].find((b) => b.filePath === "/repo/src/auth.ts")?.label,
      "verifyToken( req )"
    );

    // Store raw tampered payload -> loadWorkspaceBookmarks enforces confinement, canonical relativePath & post-confinement dedup
    localStorage.setItem(BOOKMARKS_STORAGE_KEY, JSON.stringify(raw));
    const loaded = loadWorkspaceBookmarks("/repo");
    assert.equal(loaded.length, 1);
    assert.equal(loaded[0].relativePath, "src/auth.ts");
    assert.equal(loaded[0].line, 42);

    // toggling off a tampered entry returns canonical relativePath (never spoofed "README.md") and removes all dot-duplicates
    const toggledOffTampered = toggleWorkspaceBookmark("/repo", "/repo/src/auth.ts", 42);
    assert.equal(toggledOffTampered.added, false);
    assert.equal(toggledOffTampered.bookmark?.relativePath, "src/auth.ts");
    assert.equal(loadWorkspaceBookmarks("/repo").length, 0);
    // Re-add canonical entry for subsequent remap/prune assertions
    toggleWorkspaceBookmark("/repo", "/repo/src/auth.ts", 42, "verifyToken( req )");

    // clampLineToBuffer prevents phantom out-of-bounds line bookmarks when switching to shorter file
    const clampedPos = clampLineToBuffer("line1\nline2\nline3", 320);
    assert.equal(clampedPos.line, 3);
    assert.equal(clampedPos.preview, "line3");
    assert.equal(clampLineToBuffer("", 50).line, 1);

    // Confinement blocks workspace escape on toggle
    const escaped = toggleWorkspaceBookmark("/repo", "/repo/../../etc/passwd", 1, "escape");
    assert.equal(escaped.added, false);
    assert.equal(escaped.bookmark, null);

    // Toggle add, deterministic sort, toggle remove
    const addB = toggleWorkspaceBookmark("/repo", "/repo/src/api/routes.ts", 15, "POST /login");
    assert.equal(addB.added, true);
    const listAfterAdd = loadWorkspaceBookmarks("/repo");
    assert.deepEqual(
      listAfterAdd.map((b) => `${b.relativePath}:${b.line}`),
      ["src/api/routes.ts:15", "src/auth.ts:42"]
    );

    // Remap directory (including Windows-style separators) & prune subtree
    remapWorkspaceBookmarks("/repo", "/repo/src/api", "/repo/src/v2", true);
    assert.deepEqual(
      loadWorkspaceBookmarks("/repo").map((b) => `${b.relativePath}:${b.line}`),
      ["src/auth.ts:42", "src/v2/routes.ts:15"]
    );

    pruneWorkspaceBookmarks("/repo", "/repo/src/v2", true);
    assert.deepEqual(
      loadWorkspaceBookmarks("/repo").map((b) => `${b.relativePath}:${b.line}`),
      ["src/auth.ts:42"]
    );

    assert.equal(removeWorkspaceBookmark("/repo", "/repo/src/auth.ts", 42), true);
    assert.equal(loadWorkspaceBookmarks("/repo").length, 0);

    // Cap enforcement + toggle-off still works when at MAX_BOOKMARKS_PER_WORKSPACE
    for (let i = 1; i <= MAX_BOOKMARKS_PER_WORKSPACE; i += 1) {
      const r = toggleWorkspaceBookmark("/repo", "/repo/src/big.ts", i, `line ${i}`);
      assert.equal(r.added, true);
    }
    const overCap = toggleWorkspaceBookmark("/repo", "/repo/src/big.ts", 999, "overflow");
    assert.equal(overCap.added, false);
    assert.equal(overCap.capped, true);

    const toggleOffAtCap = toggleWorkspaceBookmark("/repo", "/repo/src/big.ts", 1);
    assert.equal(toggleOffAtCap.added, false);
    assert.equal(toggleOffAtCap.capped, undefined);
    assert.equal(loadWorkspaceBookmarks("/repo").length, MAX_BOOKMARKS_PER_WORKSPACE - 1);

    // Context payload fence neutralization & truncation
    const payload = buildBookmarksContextPayload(
      [
        {
          id: "bm:1",
          filePath: "/repo/a.ts",
          relativePath: "src/a.ts",
          title: "a.ts",
          line: 10,
          label: "```inject\nrm -rf```",
          createdAt: "2026-12-15T00:00:00Z",
        },
        ...loadWorkspaceBookmarks("/repo"),
      ],
      300
    );
    assert.equal(payload.includes("```"), false);
    assert.ok(payload.length <= 300);
    assert.ok(payload.includes("truncated)"));

    clearWorkspaceBookmarks("/repo");
    assert.equal(loadWorkspaceBookmarks("/repo").length, 0);
  } finally {
    restore();
  }
});

test("editorTransforms preserve UTF-8 BOM, CRLF/LF, trailing newline, and enforce 2 MiB UTF-8 cap", () => {
  // Sort ascending / descending preserving BOM, CRLF, and trailing newline
  const bomCrlf = "\uFEFFcharlie\r\nalpha\r\nbravo\r\n";
  const asc = sortBufferLines(bomCrlf, "asc");
  assert.equal(asc.changed, true);
  assert.equal(asc.content, "\uFEFFalpha\r\nbravo\r\ncharlie\r\n");

  const alreadyAsc = sortBufferLines(asc.content, "asc");
  assert.equal(alreadyAsc.changed, false);

  const desc = sortBufferLines(asc.content, "desc");
  assert.equal(desc.changed, true);
  assert.equal(desc.content, "\uFEFFcharlie\r\nbravo\r\nalpha\r\n");

  // Deduplicate keeping first occurrence order (no trailing newline preserved)
  const dedup = deduplicateBufferLines("b\na\nb\nc\na");
  assert.equal(dedup.changed, true);
  assert.equal(dedup.content, "b\na\nc");
  assert.equal(deduplicateBufferLines(dedup.content).changed, false);

  // Remove empty & whitespace-only lines
  const noBlanks = removeBlankBufferLines("one\n   \n\t\ntwo\n\n");
  assert.equal(noBlanks.changed, true);
  assert.equal(noBlanks.content, "one\ntwo\n");
  const allBlanks = removeBlankBufferLines("\uFEFF   \n\t\n");
  assert.equal(allBlanks.changed, true);
  assert.equal(allBlanks.content, "\uFEFF");

  // Convert indentation (leading ONLY — interior tabs/spaces inside strings untouched)
  const mixed = "\tconst s = \"a\\tb\t  c\";\n  \tconst y = 1;\n";
  const toSpaces = convertBufferIndentation(mixed, "spaces", 4);
  assert.equal(toSpaces.changed, true);
  assert.equal(toSpaces.content, "    const s = \"a\\tb\t  c\";\n    const y = 1;\n");

  const toTabs = convertBufferIndentation("    fn a()\n      fn b()\n  \"    keep\"\n", "tabs", 4);
  assert.equal(toTabs.changed, true);
  assert.equal(toTabs.content, "\tfn a()\n\t  fn b()\n  \"    keep\"\n");

  // Strict 2 MiB UTF-8 byte cap (600k 4-byte emoji = 1.2M UTF-16 code units < 2M, but 2.4 MiB UTF-8 > 2 MiB)
  const multibyteOverCap = "🔒".repeat(550_000);
  const capped = sortBufferLines(multibyteOverCap, "asc");
  assert.equal(capped.changed, false);
  assert.ok(capped.error?.includes("2 MiB"));

  // tab-to-spaces expansion cannot amplify a < 2 MiB input past the 2 MiB output cap
  const tabAmplify = `${"\t".repeat(1000)}x\n`.repeat(400); // ~400 KB input -> ~3.2 MB at tabSize=8
  const amplified = convertBufferIndentation(tabAmplify, "spaces", 8);
  assert.equal(amplified.changed, false);
  assert.ok(amplified.error?.includes("2 MiB"));
});
