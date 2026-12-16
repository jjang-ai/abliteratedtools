// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { IntentNode } from "@abliterated/contracts";
import { exportGraphToMermaid, layoutIntentGraph } from "../graphLayout";
import { parseFileReferenceToken } from "../chatFileLinks";
import { extractDocumentSymbols } from "../symbolOutline";
import { extractActiveMention } from "../mentionParser";

test("graphLayout hardens Mermaid export against directive/entity/fallback injection", () => {
  const nodes: IntentNode[] = [
    {
      id: 'evil"]\nclick evil javascript:alert(1)',
      label: "<>   ",
      role: 'objective"] %%{init:{}}%%' as IntentNode["role"],
      status: "active#lt;img#gt;`md`" as IntentNode["status"],
      detail: "",
      x: 0,
      y: 0,
    },
    {
      id: "child-1",
      parentId: 'evil"]\nclick evil javascript:alert(1)',
      label: "Safe 100% `code` %%%{init:evil}%%% %#%{init:rejoined} #lt;svg#gt; [tag]\r\nline2",
      role: "worker",
      status: "completed",
      detail: "",
      x: 0,
      y: 0,
    },
  ];
  const mmd = exportGraphToMermaid(nodes);
  assert.ok(!mmd.includes("%%"));
  assert.ok(mmd.includes("100%"));
  assert.ok(!mmd.includes("#lt;"));
  assert.ok(!mmd.includes("`"));
  assert.ok(!mmd.includes("\r"));
  assert.ok(!mmd.split("\n").some((line) => line.trim().startsWith("click ")));
  assert.equal(mmd.split("\n").length, 4);
  const laid = layoutIntentGraph(nodes);
  assert.equal(laid.length, 2);
  assert.ok(laid[1].x > laid[0].x);
});

test("chatFileLinks rejects remote file:// hosts, post-decode scheme smuggling, and handles file:///C%3A/ and Windows .\\", () => {
  assert.equal(parseFileReferenceToken("file://attacker.example/src/app.ts"), null);
  assert.equal(parseFileReferenceToken("file://https%3A//evil.com/a.ts"), null);
  assert.equal(parseFileReferenceToken("file:///https%3A//evil.com/a.ts"), null);
  assert.equal(parseFileReferenceToken("src/app.ts?foo=1"), null);
  assert.equal(parseFileReferenceToken("src/app\x1b.ts"), null);

  const localHostRef = parseFileReferenceToken("file://localhost/Users/dev/repo/app.ts#L12");
  assert.deepEqual(localHostRef, { path: "/Users/dev/repo/app.ts", line: 12, column: undefined, endLine: undefined });

  const winEncoded = parseFileReferenceToken("file:///C%3A/Users/dev/repo/app.ts:15:4");
  assert.deepEqual(winEncoded, { path: "C:/Users/dev/repo/app.ts", line: 15, column: 4, endLine: undefined });

  const winDotSlash = parseFileReferenceToken(".\\.\\src\\app.ts:9");
  assert.deepEqual(winDotSlash, { path: "src\\app.ts", line: 9, column: undefined, endLine: undefined });
});

test("symbolOutline handles CommonMark 4-backtick fences, extensionless filenames, and keyword-substring columns", () => {
  const md = [
    "# Intro",
    "````markdown",
    "```ts",
    "# Not a heading inside 4-backtick fence",
    "```",
    "# Still inside 4-backtick fence",
    "````",
    "## Real Section",
  ].join("\n");
  const mdSyms = extractDocumentSymbols(md, "markdown", "README.md");
  assert.deepEqual(
    mdSyms.map((s) => s.name),
    ["Intro", "Real Section"]
  );

  // Extensionless filename `go` must not trigger Go language parser
  const plainSyms = extractDocumentSymbols("func fakeGo() {}", "plaintext", "/workspace/go");
  assert.equal(plainSyms.length, 0);

  // Short symbol name `ex` inside `export function ex()` must report column 17, not column 1 (`export`)
  const tsSyms = extractDocumentSymbols("export function ex() { return 1; }", "typescript", "a.ts");
  assert.equal(tsSyms.length, 1);
  assert.equal(tsSyms[0].name, "ex");
  assert.equal(tsSyms[0].column, 17);
});

test("mentionParser bounds backwards scan to O(1) on huge non-whitespace tokens", () => {
  const huge = "@" + "a".repeat(200_000);
  assert.equal(extractActiveMention(huge, huge.length), null);
  const ok = "check @src/app.ts";
  assert.deepEqual(extractActiveMention(ok, ok.length), {
    start: 6,
    end: ok.length,
    query: "src/app.ts",
  });
});
