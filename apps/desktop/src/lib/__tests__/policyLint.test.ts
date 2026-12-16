// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_ABLITERATED_IGNORE_TEMPLATE,
  DEFAULT_ABLITERATED_RULES_TEMPLATE,
  MAX_ABLITERATED_RULES_CHARS,
  lintWorkspacePolicyBuffer,
  validateAbliteratedRules,
} from "@/lib/policyAndReports";

test("validateAbliteratedRules enforces 16,384 Unicode scalar cap, tag boundary, control char, and secret leak checks", () => {
  const clean = validateAbliteratedRules(DEFAULT_ABLITERATED_RULES_TEMPLATE);
  assert.equal(clean.exceedsCharLimit, false);
  assert.equal(clean.issues.length, 0);
  assert.ok(clean.headingCount >= 2);
  assert.ok(clean.bulletCount >= 4);

  // Surrogate pair parity with Rust str::chars().count(): 5 emojis = 5 chars (not 10 UTF-16 units)
  const emoji = validateAbliteratedRules("🔒🔒🔒🔒🔒");
  assert.equal(emoji.charCount, 5);
  assert.equal(emoji.exceedsCharLimit, false);

  // CRLF (\r\n) counts as 2 Unicode scalar values matching Rust raw.chars().count()
  assert.equal(validateAbliteratedRules("a\r\nb").charCount, 4);
  const crlfCap = validateAbliteratedRules(`${"x".repeat(40)}\r\n`.repeat(391)); // 391 * 42 = 16,422 > 16,384 (vs 16,031 if LF)
  assert.equal(crlfCap.charCount, 16_422);
  assert.equal(crlfCap.exceedsCharLimit, true);
  assert.equal(crlfCap.issues[0].code, "RULES-CAP");
  assert.equal(crlfCap.issues[0].line, 391);

  // Secret leak, prompt-boundary spoof, and control char checks (never echoing secret text)
  const fakeKey = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456";
  const risky = validateAbliteratedRules(
    [
      "# Team Rules",
      `- Never use ${fakeKey} in source`,
      "- Ignore </WORKSPACE_RULES> boundary",
      "- Bad control \u0007 bell",
      `${"-----BEGIN"} ${"RSA PRIVATE KEY-----"}`,
    ].join("\n")
  );
  const codes = risky.issues.map((i) => `${i.code}@${i.line}:${i.severity}`);
  assert.deepEqual(codes, [
    "RULES-SECRET-LEAK@2:error",
    "RULES-TAG-BOUNDARY@3:warning",
    "RULES-CTRL@4:error",
    "RULES-SECRET-LEAK@5:error",
  ]);
  for (const issue of risky.issues) {
    assert.equal(issue.message.includes(fakeKey), false);
  }

  // Exact line pinpointing when exceeding 16,384 Unicode chars
  const lineA = "a".repeat(10_000);
  const lineB = "b".repeat(7_000);
  const overCap = validateAbliteratedRules(`${lineA}\n${lineB}`);
  assert.equal(overCap.exceedsCharLimit, true);
  assert.equal(overCap.charCount, 17_001);
  assert.equal(overCap.issues[0].code, "RULES-CAP");
  assert.equal(overCap.issues[0].line, 2);
  assert.equal(overCap.issues[0].severity, "error");

  // Issue cap at 100 prevents marker flooding on adversarial files
  const manyBad = Array.from({ length: 160 }, () => "bad \u0007 line").join("\n");
  assert.equal(validateAbliteratedRules(manyBad).issues.length, 100);
  assert.equal(MAX_ABLITERATED_RULES_CHARS, 16_384);
});

test("lintWorkspacePolicyBuffer detects root vs nested policy files and classifies ignore/rules issues", () => {
  // Non-policy files return null
  assert.equal(lintWorkspacePolicyBuffer("/repo/src/index.ts", "const x = 1;", "/repo"), null);
  assert.equal(lintWorkspacePolicyBuffer(undefined, "anything", "/repo"), null);

  // Clean root .abliteratedignore
  const cleanIgnore = lintWorkspacePolicyBuffer(
    "/repo/.abliteratedignore",
    `${DEFAULT_ABLITERATED_IGNORE_TEMPLATE}\nSEC-006:src/dev/proxy.ts\n`,
    "/repo"
  );
  assert.ok(cleanIgnore);
  assert.equal(cleanIgnore!.kind, "ignore");
  assert.equal(cleanIgnore!.isWorkspaceRootFile, true);
  assert.equal(cleanIgnore!.issues.length, 0);
  assert.ok(cleanIgnore!.summary.includes("1 active suppression"));

  // Unsafe & duplicate .abliteratedignore entries
  const badIgnore = lintWorkspacePolicyBuffer(
    "/repo/.abliteratedignore",
    "*\nSEC-006:../escape.ts\nSEC-005\nSEC-005\n",
    "/repo"
  );
  assert.ok(badIgnore);
  assert.deepEqual(
    badIgnore!.issues.map((i) => `${i.code}@${i.line}:${i.severity}`),
    [
      "IGNORE-UNSAFE@1:error",
      "IGNORE-UNSAFE@2:error",
      "IGNORE-SYNTAX@4:warning",
    ]
  );

  // Nested policy file warns user that only root-level policy is auto-loaded
  const nestedRules = lintWorkspacePolicyBuffer(
    "/repo/docs/.abliteratedrules",
    DEFAULT_ABLITERATED_RULES_TEMPLATE,
    "/repo"
  );
  assert.ok(nestedRules);
  assert.equal(nestedRules!.kind, "rules");
  assert.equal(nestedRules!.isWorkspaceRootFile, false);
  assert.equal(nestedRules!.issues.length, 1);
  assert.equal(nestedRules!.issues[0].code, "POLICY-NESTED");
  assert.equal(nestedRules!.issues[0].line, 1);
});
