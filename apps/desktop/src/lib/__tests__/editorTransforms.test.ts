// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  joinBufferLines,
  measureUtf8BytesBounded,
  minifyJsonBuffer,
  reverseBufferLines,
  sortJsonKeysBuffer,
  transformBufferCase,
  trimTrailingWhitespaceBuffer,
} from "../editorTransforms";

test("measureUtf8BytesBounded matches TextEncoder across ASCII, BMP, surrogate pairs, and lone surrogates", () => {
  const samples = [
    "",
    "hello world",
    "café über — 2-byte & 3-byte",
    "🔒🚀 surrogate pairs",
    `lone\uD800high and \uDC00low`,
  ];
  const encoder = new TextEncoder();
  for (const s of samples) {
    assert.equal(measureUtf8BytesBounded(s, 10_000), encoder.encode(s).length);
  }
  assert.ok(measureUtf8BytesBounded("🔒".repeat(100), 50) > 50);
});

test("trimTrailingWhitespaceBuffer, reverseBufferLines, and joinBufferLines preserve BOM/EOL/trailing newline", () => {
  const trimmed = trimTrailingWhitespaceBuffer("\uFEFF  keepLeading   \r\nsecond\t \r\nclean\r\n");
  assert.equal(trimmed.changed, true);
  assert.equal(trimmed.content, "\uFEFF  keepLeading\r\nsecond\r\nclean\r\n");
  assert.equal(trimmed.message, "Trimmed trailing whitespace on 2 lines");
  assert.equal(trimTrailingWhitespaceBuffer(trimmed.content).changed, false);

  const reversed = reverseBufferLines("\uFEFFone\r\ntwo\r\nthree\r\n");
  assert.equal(reversed.changed, true);
  assert.equal(reversed.content, "\uFEFFthree\r\ntwo\r\none\r\n");
  assert.equal(reverseBufferLines("only one").changed, false);
  assert.equal(reverseBufferLines("a\nb\na").changed, false);

  const joined = joinBufferLines("\uFEFF  first  \r\n  second \r\n\r\n\tthird\t\r\n");
  assert.equal(joined.changed, true);
  assert.equal(joined.content, "\uFEFF  first second third\r\n");
  assert.equal(joinBufferLines("already single").changed, false);

  const blankJoin = joinBufferLines("\uFEFF  \n\t\n");
  assert.equal(blankJoin.changed, true);
  assert.equal(blankJoin.content, "\uFEFF");
});

test("transformBufferCase handles Unicode, NFD combining marks, contractions, quotes, and 2 MiB expansion cap", () => {
  const up = transformBufferCase("\uFEFFhello\r\nWorld", "upper");
  assert.equal(up.changed, true);
  assert.equal(up.content, "\uFEFFHELLO\r\nWORLD");
  assert.equal(transformBufferCase(up.content, "upper").changed, false);

  const low = transformBufferCase("\uFEFFHELLO\r\nWORLD", "lower");
  assert.equal(low.changed, true);
  assert.equal(low.content, "\uFEFFhello\r\nworld");

  const title = transformBufferCase("don't stop 'hello' foo_bar-baz café 🔒 über", "title");
  assert.equal(title.changed, true);
  assert.equal(title.content, "Don't Stop 'Hello' Foo_Bar-Baz Café 🔒 Über");

  // NFD-decomposed Unicode strings (standard on macOS) keep combining marks inside words
  const nfdTitle = transformBufferCase("e\u0301cole resume\u0301", "title");
  assert.equal(nfdTitle.changed, true);
  assert.equal(nfdTitle.content, "E\u0301cole Resume\u0301");

  // Unicode case expansion (`ŉ` 2 bytes -> `ʼN` 3 bytes): 800k * 2B = 1.6 MiB -> 2.4 MiB (> 2 MiB cap)
  const expandInput = "\u0149".repeat(800_000);
  const capped = transformBufferCase(expandInput, "upper");
  assert.equal(capped.changed, false);
  assert.ok(capped.error?.includes("2 MiB"));
});

test("sortJsonKeysBuffer and minifyJsonBuffer are deterministic, __proto__-safe, depth-bounded, and pre-cap safe", () => {
  const raw = '\uFEFF{\r\n  "z": 1,\r\n  "a": { "d": 4, "b": [3, 1, 2] },\r\n  "__proto__": { "b": 2, "a": 1 }\r\n}\r\n';
  const sorted = sortJsonKeysBuffer(raw, 2, true);
  assert.equal(sorted.changed, true);
  assert.equal(
    sorted.content,
    '\uFEFF{\r\n  "__proto__": {\r\n    "a": 1,\r\n    "b": 2\r\n  },\r\n  "a": {\r\n    "b": [\r\n      3,\r\n      1,\r\n      2\r\n    ],\r\n    "d": 4\r\n  },\r\n  "z": 1\r\n}\r\n'
  );
  // Ensure Object.prototype was never polluted
  assert.equal(({} as Record<string, unknown>).a, undefined);
  assert.equal(sortJsonKeysBuffer(sorted.content, 2, true).changed, false);

  // Tab indentation mode
  const tabSorted = sortJsonKeysBuffer('{"b":1,"a":2}', 4, false);
  assert.equal(tabSorted.changed, true);
  assert.equal(tabSorted.content, '{\n\t"a": 2,\n\t"b": 1\n}');

  // Depth limit blocks deeply nested JSON DoS cleanly
  const deep = `${"[".repeat(80)}1${"]".repeat(80)}`;
  const deepRes = sortJsonKeysBuffer(deep);
  assert.equal(deepRes.changed, false);
  assert.ok(deepRes.error?.includes("maximum safe depth"));

  // Invalid JSON returns clear error
  const bad = sortJsonKeysBuffer("{bad json");
  assert.equal(bad.changed, false);
  assert.ok(bad.error?.startsWith("Invalid JSON:"));

  // Minify JSON preserves BOM & trailing newline
  const minified = minifyJsonBuffer('\uFEFF{\r\n  "a": 1,\r\n  "b": [ 2, 3 ]\r\n}\r\n');
  assert.equal(minified.changed, true);
  assert.equal(minified.content, '\uFEFF{"a":1,"b":[2,3]}\r\n');
  assert.equal(minifyJsonBuffer(minified.content).changed, false);

  // Indentation amplification past 2 MiB output cap is refused cleanly
  const denseArray = `[${"1,".repeat(400_000)}1]`;
  const amplified = sortJsonKeysBuffer(denseArray, 8, true);
  assert.equal(amplified.changed, false);
  assert.ok(amplified.error?.includes("2 MiB"));

  // Depth-63 dense array (< 2 MiB raw, would expand > 500 MiB at tabSize=8) aborts BEFORE JSON.stringify
  const deepDense = `${"[".repeat(63)}${"0,".repeat(250_000)}0${"]".repeat(63)}`;
  const deepAmp = sortJsonKeysBuffer(deepDense, 8, true);
  assert.equal(deepAmp.changed, false);
  assert.ok(deepAmp.error?.includes("2 MiB"));

  // minifyJsonBuffer also enforces depth guard cleanly without throwing
  const deepMinify = minifyJsonBuffer(`${"[".repeat(80)}1${"]".repeat(80)}`);
  assert.equal(deepMinify.changed, false);
  assert.ok(deepMinify.error?.includes("maximum safe depth"));
});
