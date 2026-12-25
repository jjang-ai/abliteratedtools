// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { FindingItem, SastDiagnostic } from "@abliterated/contracts";
import {
  DEFAULT_ABLITERATED_IGNORE_TEMPLATE,
  DEFAULT_ABLITERATED_RULES_TEMPLATE,
  MAX_ABLITERATED_IGNORE_BYTES,
  buildExecutiveReportFindings,
  computeCweBreakdown,
  matchesAbliteratedIgnore,
  parseAbliteratedIgnore,
  renderExecutiveAuditFallbackMarkdown,
} from "@/lib/policyAndReports";
import { sastDiagnosticFingerprint, type SastBaselineSnapshot } from "@/lib/sastBaseline";

const sampleDiags: SastDiagnostic[] = [
  {
    id: "d1",
    ruleId: "SEC-008",
    cwe: "CWE-89",
    title: "Potential SQL Injection",
    severity: "critical",
    filePath: "/repo/src/db.ts",
    relativePath: "src/db.ts",
    lineNumber: 42,
    column: 9,
    snippet: "db.query(`SELECT * FROM users WHERE id = ${id}`)",
    remediation: "Use parameterized queries.",
    scanner: "abliterated-sast",
  },
  {
    id: "d2",
    ruleId: "SEC-001",
    cwe: "CWE-798",
    title: "Hardcoded API Key",
    severity: "critical",
    filePath: "/repo/src/auth.ts",
    relativePath: "src/auth.ts",
    lineNumber: 10,
    column: 1,
    snippet: "const api_key = 'sk_test_123456789012345678';",
    remediation: "Load from OS Keychain.",
    scanner: "abliterated-sast",
  },
  {
    id: "d3",
    ruleId: "SEC-007",
    cwe: "CWE-798",
    title: "Private Key Material",
    severity: "high",
    filePath: "/repo/src/keys.ts",
    relativePath: "src/keys.ts",
    lineNumber: 5,
    column: 1,
    snippet: `${"-----BEGIN"} ${"OPENSSH PRIVATE KEY-----"}`,
    remediation: "Revoke and rotate.",
    scanner: "abliterated-sast",
  },
];

test("parseAbliteratedIgnore validates rule-scoped, global, path entries and catches unsafe wildcards/traversal", () => {
  const clean = parseAbliteratedIgnore(DEFAULT_ABLITERATED_IGNORE_TEMPLATE);
  assert.equal(clean.totalRules, 0);
  assert.equal(clean.warnings.length, 0);
  assert.ok(DEFAULT_ABLITERATED_RULES_TEMPLATE.includes(".abliteratedrules"));

  const mixed = parseAbliteratedIgnore(
    [
      "# comment",
      "SEC-006:src/dev/proxy.ts",
      "SEC-005",
      "tests/fixtures/",
      "SEC-006:src/dev/proxy.ts", // duplicate
      "*", // global wildcard warning
      "all:*", // global wildcard warning
      "SEC-008:../outside.ts", // traversal warning
      "BOGUS:src/app.ts", // unknown rule prefix
      "/etc/passwd", // absolute path warning
      "C:\\Windows\\foo.ts", // Windows absolute path warning
      "SEC-005 # inline comment", // inline '#' warning
      "SEC-006:src/app.ts # comment", // inline '#' warning
    ].join("\n")
  );

  assert.equal(mixed.ruleScopedCount, 1);
  assert.equal(mixed.ruleGlobalCount, 1);
  assert.equal(mixed.pathOnlyCount, 1);
  assert.equal(mixed.totalRules, 3);
  assert.equal(mixed.warnings.length, 9);
  assert.ok(mixed.warnings.some((w) => w.reason.includes("Duplicate")));
  assert.ok(mixed.warnings.some((w) => w.reason.includes("Global wildcard")));
  assert.ok(mixed.warnings.some((w) => w.reason.includes("traversal")));
  assert.ok(mixed.warnings.some((w) => w.reason.includes("Unrecognized rule ID")));
  assert.equal(
    mixed.warnings.filter((w) => w.reason.includes("workspace-relative")).length,
    2
  );
  assert.equal(
    mixed.warnings.filter((w) => w.reason.includes("Inline '#' comments")).length,
    2
  );

  const huge = parseAbliteratedIgnore("a".repeat(MAX_ABLITERATED_IGNORE_BYTES + 64));
  assert.equal(huge.exceedsByteLimit, true);
  assert.ok(huge.warnings.some((w) => w.line === 0));
});

test("computeCweBreakdown groups and ranks CWEs deterministically by count then severity", () => {
  const rows = computeCweBreakdown(sampleDiags, 5);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].cwe, "CWE-798");
  assert.equal(rows[0].count, 2);
  assert.equal(rows[0].maxSeverity, "critical");
  assert.deepEqual(rows[0].rules, ["SEC-001", "SEC-007"]);
  assert.equal(rows[1].cwe, "CWE-89");
  assert.equal(rows[1].count, 1);
});

test("buildExecutiveReportFindings and fallback Markdown honor baseline delta and neutralize fences", () => {
  const findings: FindingItem[] = [
    {
      id: "F-101",
      title: "IDOR on Invoice Export",
      severity: "high",
      cvss: Number.NaN,
      status: "confirmed",
      target: "/api/invoices/42",
      description: "Missing ownership check.",
      sourceSinkTrace: ["routes/invoices.ts:22"],
      poc: "```bash\ncurl /api/invoices/42\n```",
      remediation: "Enforce tenant ownership check.",
    },
  ];

  const baseline: SastBaselineSnapshot = {
    savedAt: "2026-12-14T00:00:00Z",
    count: 1,
    fingerprints: [sastDiagnosticFingerprint(sampleDiags[1])],
  };

  const newOnlyRows = buildExecutiveReportFindings(findings, sampleDiags, baseline, {
    includeSast: true,
    newOnly: true,
  });
  assert.equal(newOnlyRows.length, 3); // 1 finding + 2 fresh SAST (d2 baselined excluded)
  assert.equal(newOnlyRows[0].severity, "critical");
  const findingRow = newOnlyRows.find((r) => r.id === "F-101");
  assert.ok(findingRow && Number.isFinite(findingRow.cvss) && findingRow.cvss > 0);
  assert.ok(newOnlyRows.some((r) => r.description.includes("[NEW since baseline]")));

  const md = renderExecutiveAuditFallbackMarkdown({
    engagementName: "Defensive `Q4`\n# Injected Heading",
    workspaceName: "demo`app\nws",
    findings: [
      {
        ...findings[0],
        title: "IDOR `backtick`\n## Fake Section",
        filePath: "routes/`evil`.ts",
      },
    ],
    diagnostics: sampleDiags,
    scopeRules: [
      { id: "r1", mode: "allow", pattern: "https://staging.example.com/*", enabled: true },
    ],
    baseline,
  });
  assert.ok(md.includes("2 new since baseline, 1 baselined"));
  assert.ok(md.includes("| CWE-798 | CRITICAL | 2 | SEC-001, SEC-007 |"));
  // Triple backticks inside PoC must be wrapped with a 4-backtick outer fence
  assert.ok(md.includes("````\n```bash"));
  // Inline backticks and newlines must be neutralized so headings/code spans cannot break out
  assert.ok(md.includes("# Executive Defensive Security Audit — Defensive 'Q4' # Injected Heading"));
  assert.ok(md.includes("- **Workspace:** `demo'app ws`"));
  assert.ok(md.includes("IDOR 'backtick' ## Fake Section"));
  assert.ok(!md.includes("\n## Fake Section"));
});

test("matchesAbliteratedIgnore treats leading **/ as zero or more directories", () => {
  const ignore = "SEC-001:**/secret.ts\n**/fixtures/*.json\n";
  assert.equal(matchesAbliteratedIgnore(ignore, "secret.ts", "SEC-001"), true);
  assert.equal(matchesAbliteratedIgnore(ignore, "src/deep/secret.ts", "SEC-001"), true);
  assert.equal(matchesAbliteratedIgnore(ignore, "secret.ts", "SEC-002"), false);
  assert.equal(matchesAbliteratedIgnore(ignore, "fixtures/a.json", "SEC-008"), true);
  assert.equal(matchesAbliteratedIgnore(ignore, "packages/web/fixtures/a.json", "SEC-008"), true);
});
