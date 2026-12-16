// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  EDITOR_LANGUAGES,
  detectEditorLanguage,
  formatEditorBuffer,
  getEditorLanguageLabel,
  isValidEditorLanguageId,
} from "../editorLanguages";

test("detectEditorLanguage resolves special filenames, dotfiles, and common extensions", () => {
  assert.equal(detectEditorLanguage("/repo/.abliteratedrules"), "markdown");
  assert.equal(detectEditorLanguage("/repo/.abliteratedignore"), "ini");
  assert.equal(detectEditorLanguage("/repo/.env.local"), "ini");
  assert.equal(detectEditorLanguage("/repo/Dockerfile"), "dockerfile");
  assert.equal(detectEditorLanguage("/repo/Dockerfile.prod"), "dockerfile");
  assert.equal(detectEditorLanguage("/repo/Containerfile"), "dockerfile");
  assert.equal(detectEditorLanguage("/repo/Makefile"), "shell");
  assert.equal(detectEditorLanguage("/repo/Cargo.toml"), "ini");
  assert.equal(detectEditorLanguage("/repo/results.sarif"), "json");
  assert.equal(detectEditorLanguage("/repo/infra/main.tf"), "hcl");
  assert.equal(detectEditorLanguage("/repo/src/lib.rs"), "rust");
  assert.equal(detectEditorLanguage("/repo/README"), "plaintext");
  assert.equal(detectEditorLanguage("C:\\project\\script.ps1"), "powershell");
});

test("editor language catalog validates IDs and resolves human labels", () => {
  assert.ok(EDITOR_LANGUAGES.length >= 25);
  assert.equal(isValidEditorLanguageId("typescript"), true);
  assert.equal(isValidEditorLanguageId("dockerfile"), true);
  assert.equal(isValidEditorLanguageId("javascript:alert(1)"), false);
  assert.equal(getEditorLanguageLabel("typescript"), "TypeScript");
  assert.equal(getEditorLanguageLabel("hcl"), "Terraform / HCL");
  assert.equal(getEditorLanguageLabel(undefined), "Plain Text");
});

test("formatEditorBuffer pretty-prints JSON respecting indentation and EOL", () => {
  const resSpaces = formatEditorBuffer('{"b":1,"a":[2,3]}', "json", 2, true);
  assert.equal(resSpaces.changed, true);
  assert.equal(resSpaces.error, undefined);
  assert.equal(resSpaces.content, '{\n  "b": 1,\n  "a": [\n    2,\n    3\n  ]\n}\n');

  const resTabsCrlf = formatEditorBuffer('{"k":1}\r\n', "json", 4, false);
  assert.equal(resTabsCrlf.changed, true);
  assert.equal(resTabsCrlf.content, '{\r\n\t"k": 1\r\n}\r\n');

  const alreadyClean = formatEditorBuffer(resSpaces.content, "json", 2, true);
  assert.equal(alreadyClean.changed, false);

  const bomJson = formatEditorBuffer('\uFEFF{"z":2,"a":1}\r\n', "json", 2, true);
  assert.equal(bomJson.changed, true);
  assert.equal(bomJson.error, undefined);
  assert.equal(bomJson.content, '\uFEFF{\r\n  "z": 2,\r\n  "a": 1\r\n}\r\n');

  const badJson = formatEditorBuffer("{invalid", "json", 2, true);
  assert.equal(badJson.changed, false);
  assert.ok(badJson.error && badJson.error.includes("JSON syntax error"));
});

test("formatEditorBuffer normalizes code whitespace, preserves Markdown hard breaks, and enforces size cap", () => {
  const messyCode = "const x = 1;   \nconst y = 2;\t \n\n\n";
  const cleaned = formatEditorBuffer(messyCode, "typescript", 2, true);
  assert.equal(cleaned.changed, true);
  assert.equal(cleaned.content, "const x = 1;\nconst y = 2;\n");

  // Preserve intentional 2-space Markdown hard line break while stripping 3+ or empty trailing spaces
  const md = "Line one  \nLine two   \n   \n";
  const cleanedMd = formatEditorBuffer(md, "markdown", 2, true);
  assert.equal(cleanedMd.changed, true);
  assert.equal(cleanedMd.content, "Line one  \nLine two\n");

  // Guard huge buffers above 2 MiB ceiling (both ASCII and multi-byte UTF-8)
  const huge = "a".repeat(2 * 1024 * 1024 + 10);
  const capped = formatEditorBuffer(huge, "plaintext", 2, true);
  assert.equal(capped.changed, false);
  assert.ok(capped.error && capped.error.includes("2 MiB"));

  const multiByteHuge = "€".repeat(800_000); // 800k UTF-16 code units, 2.4 MB UTF-8
  const cappedUtf8 = formatEditorBuffer(multiByteHuge, "plaintext", 2, true);
  assert.equal(cappedUtf8.changed, false);
  assert.ok(cappedUtf8.error && cappedUtf8.error.includes("2 MiB"));
});
