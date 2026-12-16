// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { WorkbenchTab } from "@abliterated/contracts";
import { isVirtualDiffPath } from "../pathUtils";
import {
  buildClipboardCompareSpec,
  buildTabCompareSpec,
  listComparableEditorTabs,
  readClipboardTextSafe,
} from "../editorCompare";

function makeEditorTab(id: string, title: string, filePath: string, content: string, language?: string): WorkbenchTab {
  return {
    id,
    kind: "editor",
    title,
    filePath,
    content,
    language,
  };
}

test("isVirtualDiffPath recognizes clipboard-compare and tab-compare while rejecting path separators", () => {
  assert.equal(isVirtualDiffPath("clipboard-compare-1234abcd-app.ts"), true);
  assert.equal(isVirtualDiffPath("tab-compare-1234abcd-a.ts-vs-b.ts"), true);
  assert.equal(isVirtualDiffPath("clipboard-compare-1234abcd/escape.ts"), false);
  assert.equal(isVirtualDiffPath("tab-compare-1234abcd\\escape.ts"), false);
  assert.equal(isVirtualDiffPath("/workspace/clipboard-compare-foo.ts"), false);
});

test("listComparableEditorTabs filters only distinct editor tabs", () => {
  const tabs: WorkbenchTab[] = [
    makeEditorTab("t1", "a.ts", "/ws/a.ts", "const a = 1;"),
    { id: "special:settings", kind: "settings", title: "Settings" },
    makeEditorTab("t2", "b.ts", "/ws/b.ts", "const b = 2;"),
    { id: "diff:x", kind: "diff", title: "Diff", filePath: "clipboard-compare-00000000-a.ts" },
  ];
  const res = listComparableEditorTabs(tabs, "t1");
  assert.equal(res.length, 1);
  assert.equal(res[0].id, "t2");
  assert.equal(listComparableEditorTabs(tabs, null).length, 0);
});

test("buildClipboardCompareSpec disambiguates colliding basenames, preserves extensions, and detects identical text", () => {
  const tabA = makeEditorTab("a", "index.ts", "/repo/packages/a/index.ts", "export const v = 1;\n", "typescript");
  const tabB = makeEditorTab("b", "index.ts", "/repo/packages/b/index.ts", "export const v = 2;\n", "typescript");

  const specA = buildClipboardCompareSpec(tabA, "export const v = 1;\n");
  const specB = buildClipboardCompareSpec(tabB, "export const v = 1;\n");

  assert.equal(specA.title, "Clipboard ↔ index.ts");
  assert.equal(specA.isIdentical, true);
  assert.equal(specB.isIdentical, false);
  assert.equal(specA.language, "typescript");
  assert.ok(isVirtualDiffPath(specA.virtualPath));
  assert.ok(isVirtualDiffPath(specB.virtualPath));
  assert.ok(specA.virtualPath.endsWith(".ts"));
  assert.ok(specA.virtualPath !== specB.virtualPath, "distinct file paths with same basename must not collide");
});

test("buildTabCompareSpec strips path traversal & control chars, never re-introduces '..' on dot-boundary truncation, and builds slash-free virtual paths", () => {
  const base = makeEditorTab("t1", "../../evil\x00.rs", "/ws/src/../../evil\x00.rs", "fn a() {}", "rust");
  const active = makeEditorTab(
    "t2",
    "super-long-module-filename-with-many-segments-for-truncation-test.rs",
    "/ws/src/super-long-module-filename-with-many-segments-for-truncation-test.rs",
    "fn b() {}",
    "rust"
  );
  const spec = buildTabCompareSpec(base, active);
  assert.ok(isVirtualDiffPath(spec.virtualPath));
  assert.ok(!spec.virtualPath.includes("/"));
  assert.ok(!spec.virtualPath.includes("\\"));
  assert.ok(!spec.virtualPath.includes(".."));
  assert.ok(!spec.virtualPath.includes("\x00"));
  assert.ok(spec.virtualPath.endsWith(".rs"), `expected .rs extension preserved in ${spec.virtualPath}`);
  assert.equal(spec.isIdentical, false);
  assert.equal(spec.original, "fn a() {}");
  assert.equal(spec.modified, "fn b() {}");

  // dot right at stem truncation boundary must never produce `..ts`
  const dotBoundary = makeEditorTab(
    "t3",
    `${"a".repeat(32)}.x.ts`,
    `/ws/${"a".repeat(32)}.x.ts`,
    "export {};",
    "typescript"
  );
  const dotSpec = buildTabCompareSpec(dotBoundary, dotBoundary);
  assert.ok(!dotSpec.virtualPath.includes(".."), `unexpected '..' in ${dotSpec.virtualPath}`);
  assert.ok(dotSpec.virtualPath.endsWith(".ts"));
  const clipDotSpec = buildClipboardCompareSpec(
    makeEditorTab("t4", `${"a".repeat(44)}.x.ts`, `/ws/${"a".repeat(44)}.x.ts`, "", "typescript"),
    "x"
  );
  assert.ok(!clipDotSpec.virtualPath.includes(".."), `unexpected '..' in ${clipDotSpec.virtualPath}`);
});

test("readClipboardTextSafe handles missing API, empty clipboard, oversize cap (incl. multi-byte UTF-8), rejection, and valid reads", async () => {
  const origDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const setMockClipboard = (readText?: () => Promise<string>) => {
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: readText ? { clipboard: { readText } } : {},
    });
  };
  try {
    setMockClipboard(undefined);
    const noApi = await readClipboardTextSafe();
    assert.equal(noApi.ok, false);

    setMockClipboard(async () => "");
    const empty = await readClipboardTextSafe();
    assert.equal(empty.ok, false);

    setMockClipboard(async () => "x".repeat(512));
    const tooBig = await readClipboardTextSafe(256);
    assert.equal(tooBig.ok, false);
    assert.ok(!tooBig.ok && tooBig.reason.includes("safety limit"));

    // Multi-byte UTF-8: 80 emoji = 160 UTF-16 units (<= 256) but 320 UTF-8 bytes (> 256)
    setMockClipboard(async () => "🚀".repeat(80));
    const multiByteTooBig = await readClipboardTextSafe(256);
    assert.equal(multiByteTooBig.ok, false);
    assert.ok(!multiByteTooBig.ok && multiByteTooBig.reason.includes("safety limit"));

    setMockClipboard(async () => {
      throw new Error("NotAllowedError");
    });
    const denied = await readClipboardTextSafe();
    assert.equal(denied.ok, false);

    setMockClipboard(async () => "hello diff\n");
    const good = await readClipboardTextSafe(1024);
    assert.deepEqual(good, { ok: true, text: "hello diff\n" });
  } finally {
    if (origDesc) {
      Object.defineProperty(globalThis, "navigator", origDesc);
    } else {
      delete (globalThis as { navigator?: unknown }).navigator;
    }
  }
});
