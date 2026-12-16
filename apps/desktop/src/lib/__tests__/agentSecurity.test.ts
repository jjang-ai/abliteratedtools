// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  buildQuarantinedContextSummary,
  formatProxyUrlForShell,
  sanitizeMarkdownInline,
  sanitizeMarkdownTableCell,
} from "@/lib/agentSecurity";
import { buildInlineSastIgnoreComment, buildSastIgnoreEdit } from "@/lib/sastQuickFix";
import {
  RECENT_FILES_STORAGE_KEY,
  loadWorkspaceRecentFiles,
  normalizeRecentWorkspaceKey,
} from "@/lib/recentFiles";
import {
  BOOKMARKS_STORAGE_KEY,
  removeWorkspaceBookmark,
  sanitizeBookmarkLabel,
  toggleWorkspaceBookmark,
} from "@/lib/bookmarks";
import { normalizeSarifArtifactUri } from "@/lib/sarifImport";
import { diffSarifDiagnosticSets, renderSarifDiffMarkdown } from "@/lib/sarifDiff";
import { parseSanitizedSettingsProfile, SETTINGS_PROFILE_SCHEMA_VERSION } from "@/lib/settingsProfile";
import { ipc } from "@/lib/ipc";

function installMemoryStorage(): () => void {
  const store = new Map<string, string>();
  const prev = (globalThis as { localStorage?: Storage }).localStorage;
  (globalThis as { localStorage?: unknown }).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
    clear: () => store.clear(),
  };
  return () => {
    if (prev === undefined) {
      delete (globalThis as { localStorage?: Storage }).localStorage;
    } else {
      (globalThis as { localStorage?: Storage }).localStorage = prev;
    }
  };
}

test("formatProxyUrlForShell validates host against shell/URL injection and brackets IPv6", async () => {
  assert.equal(formatProxyUrlForShell("127.0.0.1", 8080), "http://127.0.0.1:8080");
  assert.equal(formatProxyUrlForShell("localhost", 9000), "http://localhost:9000");
  assert.equal(formatProxyUrlForShell("::1", 8080), "http://[::1]:8080");
  assert.equal(formatProxyUrlForShell("[::1]", 8080), "http://[::1]:8080");

  // Shell injection, authority spoofing, and host:port smuggling fall back safely to 127.0.0.1
  assert.equal(formatProxyUrlForShell('127.0.0.1"; id #', 8080), "http://127.0.0.1:8080");
  assert.equal(formatProxyUrlForShell("$(whoami)", 8080), "http://127.0.0.1:8080");
  assert.equal(formatProxyUrlForShell("user@evil.com", 8080), "http://127.0.0.1:8080");
  assert.equal(formatProxyUrlForShell("127.0.0.1:9999", 8080), "http://127.0.0.1:8080");
  assert.equal(formatProxyUrlForShell("evil.com/path?a=1", 8080), "http://127.0.0.1:8080");

  const preview = await ipc.launchLabBrowser("::1", 8080);
  assert.equal(preview.proxyUrl, "http://[::1]:8080");
});

test("sastQuickFix rejects JSON comments and emits preceding-line # for pip/npmrc manifests", () => {
  assert.equal(buildInlineSastIgnoreComment("json", "/repo/package.json", "SEC-034"), null);
  assert.equal(buildSastIgnoreEdit("json", "/repo/package.json", "SEC-034", '  "a": "*"'), null);
  assert.equal(buildSastIgnoreEdit("plaintext", "/repo/config.json", "SEC-034", "{}"), null);
  // JSONC still allows // comments
  assert.equal(buildInlineSastIgnoreComment("jsonc", "/repo/tsconfig.json", "SEC-034"), " // abliterated-ignore: SEC-034");

  for (const fp of [
    "/repo/requirements.txt",
    "/repo/requirements-dev.txt",
    "/repo/requirements_dev.txt",
    "/repo/constraints.txt",
    "/repo/constraints_prod.txt",
    "/repo/.npmrc",
    "/repo/pip.conf",
    "/repo/pip.ini",
  ]) {
    const edit = buildSastIgnoreEdit("plaintext", fp, "SEC-036", "  foo==1.0");
    assert.deepEqual(edit, {
      placement: "above",
      text: "  # abliterated-ignore: SEC-036\n",
    });
  }
});

test("loadWorkspaceRecentFiles canonicalizes tampered metadata and removeWorkspaceBookmark accepts relative paths", () => {
  const restore = installMemoryStorage();
  try {
    const root = "/repo/app";
    const key = normalizeRecentWorkspaceKey(root);
    localStorage.setItem(
      RECENT_FILES_STORAGE_KEY,
      JSON.stringify({
        [key]: [
          {
            filePath: "/repo/app/src/../src/main.ts",
            relativePath: "spoofed/evil.ts",
            title: "spoofed.ts",
            openedAt: "2026-01-01T00:00:00Z",
          },
          {
            filePath: "/repo/app/src/main.ts",
            relativePath: "src/main.ts",
            title: "main.ts",
            openedAt: "2026-01-01T00:00:00Z",
          },
        ],
      })
    );
    const loaded = loadWorkspaceRecentFiles(root);
    assert.equal(loaded.length, 1, "canonical duplicates must be deduplicated");
    assert.equal(loaded[0].filePath, "/repo/app/src/main.ts");
    assert.equal(loaded[0].relativePath, "src/main.ts");
    assert.equal(loaded[0].title, "main.ts");

    // Relative-path removal in bookmarks
    localStorage.removeItem(BOOKMARKS_STORAGE_KEY);
    const res = toggleWorkspaceBookmark(root, "src/auth.ts", 12, "Check token");
    assert.equal(res.added, true);
    assert.equal(removeWorkspaceBookmark(root, "src/auth.ts", 12), true);
  } finally {
    restore();
  }
});

test("strips C1 controls, avoids surrogate-pair splits, and rejects punctuation-only fonts", () => {
  assert.equal(sanitizeMarkdownInline("ok\u009b[31m\u0085text"), "ok[31mtext");
  assert.equal(sanitizeMarkdownTableCell("a\u009bb"), "ab");
  assert.equal(normalizeSarifArtifactUri("src/file%c2%9b.ts"), "");

  const label = sanitizeBookmarkLabel("x" + "🛡️".repeat(120));
  const loneRe = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
  assert.equal(loneRe.test(label), false, "bookmark label slice must not split surrogate pair");

  const summary = buildQuarantinedContextSummary(
    [
      {
        id: "c1",
        kind: "file",
        label: "a\u009bb",
        detail: "d\u0085e",
        payload: "x" + "🛡️".repeat(50),
      },
    ],
    true,
    20
  );
  assert.ok(summary && !summary.includes("\u009b") && !summary.includes("\u0085"));
  assert.equal(loneRe.test(summary), false, "context summary slice must not split surrogate pair");

  const diff = diffSarifDiagnosticSets([], []);
  const md = renderSarifDiffMarkdown(diff, {
    baselineLabel: "base\u009b" + "🛡️".repeat(80),
    currentLabel: "curr",
  });
  assert.ok(!md.includes("\u009b"));
  assert.equal(loneRe.test(md), false);

  // Punctuation-only editorFontFamily rejected while valid settings still parse
  const parsed = parseSanitizedSettingsProfile(
    JSON.stringify({
      schemaVersion: SETTINGS_PROFILE_SCHEMA_VERSION,
      preferences: { editorFontSize: 13, editorFontFamily: '"""" , , ---' },
    })
  );
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.patch.editorFontSize, 13);
    assert.equal(parsed.patch.editorFontFamily, undefined);
  }
});
