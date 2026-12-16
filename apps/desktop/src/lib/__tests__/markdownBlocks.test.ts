// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyDiffLine,
  isHorizontalRuleLine,
  splitMarkdownBlocks,
} from "../markdownBlocks";

test("splitMarkdownBlocks handles closed fences, nested fences, and trailing unclosed streaming fences", () => {
  const closed = splitMarkdownBlocks("Intro\n```ts\nconst x = 1;\n```\nOutro");
  assert.deepEqual(closed, [
    { kind: "prose", text: "Intro" },
    { kind: "code", lang: "ts", code: "const x = 1;", streaming: false },
    { kind: "prose", text: "Outro" },
  ]);

  // Mid-stream unclosed fence renders immediately as streaming code block without flashing raw backticks
  const streaming = splitMarkdownBlocks("Working on patch:\n```rust\nfn main() {\n    println!(\"hi\");");
  assert.deepEqual(streaming, [
    { kind: "prose", text: "Working on patch:" },
    { kind: "code", lang: "rust", code: 'fn main() {\n    println!("hi");', streaming: true },
  ]);

  // 4-backtick outer fence safely contains 3-backtick inner lines
  const nested = splitMarkdownBlocks("````markdown\n```ts\nconst a = 1;\n```\n````");
  assert.deepEqual(nested, [
    { kind: "code", lang: "markdown", code: "```ts\nconst a = 1;\n```", streaming: false },
  ]);

  // Inline triple backtick with backticks on the same line stays prose (CommonMark rule)
  const inline = splitMarkdownBlocks("Use ```inline``` carefully.");
  assert.deepEqual(inline, [{ kind: "prose", text: "Use ```inline``` carefully." }]);
});

test("isHorizontalRuleLine and classifyDiffLine classify Markdown rules and diff lines accurately", () => {
  assert.equal(isHorizontalRuleLine("---"), true);
  assert.equal(isHorizontalRuleLine("***"), true);
  assert.equal(isHorizontalRuleLine("_ _ _"), true);
  assert.equal(isHorizontalRuleLine("--"), false);
  assert.equal(isHorizontalRuleLine("-*-"), false);
  assert.equal(isHorizontalRuleLine("- item"), false);

  assert.equal(classifyDiffLine("@@ -10,4 +10,5 @@"), "hunk");
  assert.equal(classifyDiffLine("+++ b/src/app.ts"), "meta");
  assert.equal(classifyDiffLine("--- a/src/app.ts"), "meta");
  assert.equal(classifyDiffLine("+const safe = true;"), "add");
  assert.equal(classifyDiffLine("-const safe = false;"), "del");
  assert.equal(classifyDiffLine(" unchanged"), "ctx");
});
