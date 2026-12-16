// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { SastDiagnostic, WorkbenchTab } from "@abliterated/contracts";
import {
  canReorderTabs,
  getCloseOthersCandidates,
  getCloseSavedCandidates,
  getCloseToRightCandidates,
  reorderTabsRespectingPins,
  togglePinTabList,
} from "@/lib/tabManagement";
import {
  RECENT_FILES_STORAGE_KEY,
  clearWorkspaceRecentFiles,
  loadWorkspaceRecentFiles,
  normalizeRecentWorkspaceKey,
  pruneWorkspaceRecentFile,
  recordWorkspaceRecentFile,
  remapWorkspaceRecentFile,
  sanitizeRecentFilesMap,
} from "@/lib/recentFiles";
import { diffSarifDiagnosticSets, renderSarifDiffMarkdown } from "@/lib/sarifDiff";
import { DEFAULT_KEYBINDINGS, normalizeChord } from "@/lib/keybindings";

function makeTab(id: string, opts?: Partial<WorkbenchTab>): WorkbenchTab {
  return {
    id,
    kind: "editor",
    title: id,
    filePath: `/repo/${id}`,
    dirty: false,
    pinned: false,
    ...opts,
  };
}

function makeDiag(overrides: Partial<SastDiagnostic>): SastDiagnostic {
  return {
    id: overrides.id ?? "d-1",
    ruleId: overrides.ruleId ?? "SEC-001",
    title: overrides.title ?? "Command injection risk",
    severity: overrides.severity ?? "high",
    filePath: overrides.filePath ?? "/repo/src/app.ts",
    relativePath: overrides.relativePath ?? "src/app.ts",
    lineNumber: overrides.lineNumber ?? 10,
    column: overrides.column ?? 1,
    snippet: overrides.snippet ?? "exec(userInput)",
    remediation: overrides.remediation ?? "Use parameterized spawn without shell",
    scanner: overrides.scanner ?? "abliterated-sast",
  };
}

function withMockLocalStorage(fn: () => void) {
  const store = new Map<string, string>();
  const mockStorage: Storage = {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
  const g = globalThis as unknown as { localStorage?: Storage };
  const prev = g.localStorage;
  g.localStorage = mockStorage;
  try {
    fn();
  } finally {
    if (prev === undefined) delete g.localStorage;
    else g.localStorage = prev;
  }
}

test("tab pinning preserves pinned prefix invariant and blocks cross-group reorder", () => {
  const tabs = [makeTab("a"), makeTab("b"), makeTab("c"), makeTab("d")];

  const afterPinC = togglePinTabList(tabs, "c");
  assert.deepEqual(
    afterPinC.map((t) => `${t.id}:${t.pinned ? "P" : "U"}`),
    ["c:P", "a:U", "b:U", "d:U"]
  );

  const afterPinD = togglePinTabList(afterPinC, "d");
  assert.deepEqual(
    afterPinD.map((t) => `${t.id}:${t.pinned ? "P" : "U"}`),
    ["c:P", "d:P", "a:U", "b:U"]
  );

  // Within-group reorder works for both pinned and unpinned groups
  assert.equal(canReorderTabs(afterPinD, "c", "d"), true);
  assert.equal(canReorderTabs(afterPinD, "a", "b"), true);
  // Cross-boundary reorder is strictly rejected
  assert.equal(canReorderTabs(afterPinD, "d", "a"), false);
  assert.equal(canReorderTabs(afterPinD, "a", "c"), false);

  const swappedPinned = reorderTabsRespectingPins(afterPinD, "d", "c");
  assert.deepEqual(
    swappedPinned.map((t) => t.id),
    ["d", "c", "a", "b"]
  );
  const blockedCross = reorderTabsRespectingPins(swappedPinned, "a", "c");
  assert.deepEqual(
    blockedCross.map((t) => t.id),
    ["d", "c", "a", "b"]
  );

  // Unpinning moves tab to start of unpinned suffix
  const afterUnpinD = togglePinTabList(swappedPinned, "d");
  assert.deepEqual(
    afterUnpinD.map((t) => `${t.id}:${t.pinned ? "P" : "U"}`),
    ["c:P", "d:U", "a:U", "b:U"]
  );
});

test("bulk tab close helpers strictly preserve pinned tabs", () => {
  const tabs = [
    makeTab("p1", { pinned: true, dirty: false }),
    makeTab("p2", { pinned: true, dirty: true }),
    makeTab("u1", { pinned: false, dirty: false }),
    makeTab("u2", { pinned: false, dirty: true }),
    makeTab("u3", { pinned: false, dirty: false }),
  ];

  // Close Others keeping u1 -> only closes unpinned u2 and u3; p1 and p2 stay
  assert.deepEqual(
    getCloseOthersCandidates(tabs, "u1").map((t) => t.id),
    ["u2", "u3"]
  );
  // Close Others keeping p1 -> only closes unpinned u1, u2, u3; p2 stays
  assert.deepEqual(
    getCloseOthersCandidates(tabs, "p1").map((t) => t.id),
    ["u1", "u2", "u3"]
  );

  // Close Tabs to Right of p1 -> skips pinned p2, only closes unpinned u1, u2, u3
  assert.deepEqual(
    getCloseToRightCandidates(tabs, "p1").map((t) => t.id),
    ["u1", "u2", "u3"]
  );
  // Close Tabs to Right of u1 -> u2, u3
  assert.deepEqual(
    getCloseToRightCandidates(tabs, "u1").map((t) => t.id),
    ["u2", "u3"]
  );

  // Close Saved Tabs -> skips pinned p1 (even though clean) AND dirty u2
  assert.deepEqual(
    getCloseSavedCandidates(tabs).map((t) => t.id),
    ["u1", "u3"]
  );
});

test("DEFAULT_KEYBINDINGS includes togglePinTab with zero chord collisions", () => {
  const pinDef = DEFAULT_KEYBINDINGS.find((k) => k.id === "togglePinTab");
  assert.ok(pinDef, "togglePinTab keybinding definition must exist");
  assert.equal(normalizeChord(pinDef.defaultChord), "Mod+Alt+P");

  const seen = new Set<string>();
  for (const kb of DEFAULT_KEYBINDINGS) {
    const norm = normalizeChord(kb.defaultChord);
    assert.ok(norm.length > 0, `Invalid chord for ${kb.id}`);
    assert.equal(seen.has(norm), false, `Duplicate default chord ${norm} for ${kb.id}`);
    seen.add(norm);
  }
});

test("recentFiles sanitizes untrusted storage, enforces confinement, and remaps/prunes subtrees", () => {
  // Prototype pollution & malformed entries test
  const pollutedRaw = JSON.parse(
    '{"__proto__":[{"filePath":"/x/a.ts"}],"constructor":[{"filePath":"/x/b.ts"}],"/repo":[{"filePath":"/repo/src/a.ts","relativePath":"src/a.ts","title":"a.ts","openedAt":"2026-01-01T00:00:00.000Z"},{"filePath":"/repo/src/bad\\u0000.ts"}]}'
  );
  const sanitized = sanitizeRecentFilesMap(pollutedRaw);
  assert.equal(Object.prototype.hasOwnProperty.call(sanitized, "__proto__"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(sanitized, "constructor"), false);
  assert.equal(sanitized["/repo"]?.length, 1);
  assert.equal(sanitized["/repo"]?.[0].filePath, "/repo/src/a.ts");

  assert.equal(normalizeRecentWorkspaceKey("\\\\?\\C:\\Work\\Proj\\"), "c:/work/proj");

  withMockLocalStorage(() => {
    const root = "/workspace/app";
    // Reject paths escaping workspace root
    recordWorkspaceRecentFile(root, "/etc/passwd");
    recordWorkspaceRecentFile(root, "/workspace/app/../secret.env");
    assert.equal(loadWorkspaceRecentFiles(root).length, 0);

    // Record MRU order and deduplicate
    recordWorkspaceRecentFile(root, "/workspace/app/src/a.ts", "2026-01-01T00:00:01.000Z");
    recordWorkspaceRecentFile(root, "/workspace/app/src/dir/b.ts", "2026-01-01T00:00:02.000Z");
    recordWorkspaceRecentFile(root, "/workspace/app/src/a.ts", "2026-01-01T00:00:03.000Z");
    let loaded = loadWorkspaceRecentFiles(root);
    assert.deepEqual(
      loaded.map((e) => e.relativePath),
      ["src/a.ts", "src/dir/b.ts"]
    );

    // Remap directory rename
    remapWorkspaceRecentFile(root, "/workspace/app/src/dir", "/workspace/app/src/renamed", true);
    loaded = loadWorkspaceRecentFiles(root);
    assert.deepEqual(
      loaded.map((e) => e.relativePath),
      ["src/a.ts", "src/renamed/b.ts"]
    );

    // Prune directory delete
    pruneWorkspaceRecentFile(root, "/workspace/app/src/renamed", true);
    loaded = loadWorkspaceRecentFiles(root);
    assert.deepEqual(
      loaded.map((e) => e.relativePath),
      ["src/a.ts"]
    );

    // Multi-workspace isolation on clear
    recordWorkspaceRecentFile("/workspace/other", "/workspace/other/main.rs");
    clearWorkspaceRecentFiles(root);
    assert.equal(loadWorkspaceRecentFiles(root).length, 0);
    assert.equal(loadWorkspaceRecentFiles("/workspace/other").length, 1);
    assert.ok(localStorage.getItem(RECENT_FILES_STORAGE_KEY));
  });
});

test("diffSarifDiagnosticSets performs multiset-accurate line-invariant regression diffing", () => {
  const baseline: SastDiagnostic[] = [
    makeDiag({ id: "b1", ruleId: "SQLI-1", severity: "critical", relativePath: "src/db.ts", lineNumber: 12, snippet: "db.query(q)" }),
    makeDiag({ id: "b2", ruleId: "XSS-1", severity: "medium", relativePath: "src/ui.ts", lineNumber: 20, snippet: "el.innerHTML = x" }),
  ];

  const current: SastDiagnostic[] = [
    // Line shifted from 12 -> 48, same fingerprint => unchanged
    makeDiag({ id: "c1", ruleId: "SQLI-1", severity: "critical", relativePath: "src/db.ts", lineNumber: 48, snippet: "db.query(q)" }),
    // Second duplicate of SQLI-1 in same file/snippet => multiset detects +1 introduced!
    makeDiag({ id: "c2", ruleId: "SQLI-1", severity: "critical", relativePath: "src/db.ts", lineNumber: 90, snippet: "db.query(q)" }),
    // Brand new high finding
    makeDiag({ id: "c3", ruleId: "SSRF-2", severity: "high", relativePath: "src/net.ts", lineNumber: 7, snippet: "fetch(url)" }),
  ];

  const diff = diffSarifDiagnosticSets(baseline, current);
  assert.equal(diff.unchanged.length, 1);
  assert.equal(diff.introduced.length, 2);
  assert.equal(diff.fixed.length, 1);
  assert.equal(diff.netDelta, 1);
  assert.equal(diff.severityDelta.critical, 1);
  assert.equal(diff.severityDelta.high, 1);
  assert.equal(diff.severityDelta.medium, -1);
  assert.equal(diff.introduced[0].severity, "critical");
  assert.equal(diff.introduced[1].severity, "high");
  assert.equal(diff.fixed[0].ruleId, "XSS-1");
});

test("renderSarifDiffMarkdown escapes pipes, backticks, newlines, links, image beacons, and HTML tags", () => {
  const diff = diffSarifDiagnosticSets(
    [],
    [
      makeDiag({
        id: "evil",
        ruleId: "XSS|`<script>`",
        severity: "high",
        relativePath: "src/a|b.ts",
        lineNumber: 5,
        title: "Unsafe <img src=x onerror=alert(1)> ![beacon](https://evil.example/p.png) [phish](https://evil.example)\n| table break",
      }),
    ]
  );

  const md = renderSarifDiffMarkdown(diff, {
    baselineLabel: "main-baseline.sarif",
    currentLabel: "feature-branch",
    engagementName: "AppSec Audit",
  });

  assert.ok(md.includes("# SARIF 2.1.0 Defensive Regression Diff"));
  assert.ok(md.includes("AppSec Audit"));
  assert.equal(md.includes("<script>"), false);
  assert.equal(md.includes("<img"), false);
  assert.equal(md.includes("![beacon]("), false);
  assert.equal(md.includes("[phish]("), false);
  assert.ok(md.includes("\\[beacon\\]"));
  assert.ok(md.includes("\\[phish\\]"));
  assert.ok(md.includes("&lt;script&gt;"));
  assert.ok(md.includes("&lt;img"));
  assert.ok(md.includes("\\|"));
});
