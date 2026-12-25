// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type {
  FindingItem,
  SastDiagnostic,
  ScopeRule,
  WorkspaceSbomInventory,
} from "@abliterated/contracts";
import { buildSastBaselineSnapshot } from "../sastBaseline";
import { parseAbliteratedIgnore } from "../policyAndReports";
import {
  buildPostureSnapshotJson,
  evaluateWorkspacePosture,
  formatPostureAgentContext,
  formatPostureMarkdown,
} from "../postureGate";

function makeDiag(overrides: Partial<SastDiagnostic> = {}): SastDiagnostic {
  return {
    id: "d-1",
    ruleId: "SEC-001",
    cwe: "CWE-89",
    title: "SQL Injection",
    severity: "high",
    filePath: "/repo/src/db.ts",
    relativePath: "src/db.ts",
    lineNumber: 12,
    column: 4,
    snippet: "db.query(`SELECT * FROM users WHERE id = ${id}`)",
    remediation: "Use parameterized queries",
    scanner: "abliterated-sast",
    ...overrides,
  };
}

function makeFinding(overrides: Partial<FindingItem> = {}): FindingItem {
  return {
    id: "f-1",
    title: "Missing AuthZ Check",
    severity: "high",
    cvss: 8.1,
    status: "confirmed",
    description: "Endpoint lacks authorization",
    sourceSinkTrace: [],
    poc: "",
    remediation: "Verify tenant role",
    ...overrides,
  };
}

function makeSbom(overrides: Partial<WorkspaceSbomInventory> = {}): WorkspaceSbomInventory {
  return {
    workspaceName: "demo-app",
    generatedAt: "2026-12-15T00:00:00.000Z",
    manifestsScanned: 2,
    totalComponents: 24,
    uniquePackages: 22,
    truncated: false,
    byEcosystem: { npm: 14, cargo: 10, pypi: 0, golang: 0 },
    riskCounts: { wildcard: 0, unpinnedGit: 0, cleartextUrl: 0 },
    manifests: [],
    components: [],
    ...overrides,
  };
}

test("clean workspace with default-deny RoE and clean SBOM evaluates as PASS (100/100)", () => {
  const report = evaluateWorkspacePosture({
    workspaceName: "/private/var/projects/my-secure-repo",
    engagementName: "Q4 Defensive Audit",
    sastDiagnostics: [],
    sastBaseline: null,
    findings: [makeFinding({ status: "patched", severity: "critical" })],
    sbomInventory: makeSbom(),
    ignoreValidation: parseAbliteratedIgnore("SEC-006:src/dev/proxy.ts\n"),
    scopeRules: [],
    generatedAt: "2026-12-15T12:00:00.000Z",
  });

  assert.equal(report.status, "pass");
  assert.equal(report.score, 100);
  assert.equal(report.workspaceName, "my-secure-repo");
  assert.equal(report.counts.findingsOpen, 0);
  assert.equal(report.counts.findingsPatched, 1);
  assert.ok(report.checks.every((c) => c.status === "pass" && c.penalty === 0));
});

test("SAST baseline snapshots keep legacy baselined diagnostics from failing the gate", () => {
  const legacy = makeDiag({ id: "d-old", severity: "critical" });
  const baseline = buildSastBaselineSnapshot([legacy]);
  const report = evaluateWorkspacePosture({
    workspaceName: "demo-repo",
    engagementName: "Baseline Check",
    sastDiagnostics: [legacy],
    sastBaseline: baseline,
    findings: [],
    sbomInventory: makeSbom(),
    ignoreValidation: null,
    scopeRules: [
      { id: "a1", pattern: "*.staging.internal", mode: "allow", enabled: true },
      { id: "d1", pattern: "*/logout", mode: "deny", enabled: true },
    ],
  });

  assert.equal(report.status, "pass");
  assert.equal(report.score, 100);
  assert.equal(report.counts.sastNew, 0);
  assert.equal(report.counts.sastBaselined, 1);
  const sastCheck = report.checks.find((c) => c.id === "sast-delta");
  assert.ok(sastCheck?.summary.includes("0 new (1 baselined)"));
});

test("produces WARN on medium regressions, SBOM wildcards, global ignores, and allow-without-deny RoE", () => {
  const scopeRules: ScopeRule[] = [
    { id: "a1", pattern: "staging.example.internal", mode: "allow", enabled: true },
  ];
  const report = evaluateWorkspacePosture({
    workspaceName: "warn-repo",
    engagementName: "Staging Check",
    sastDiagnostics: [makeDiag({ severity: "medium" })],
    sastBaseline: null,
    findings: [makeFinding({ severity: "medium", status: "draft" })],
    sbomInventory: makeSbom({
      riskCounts: { wildcard: 1, unpinnedGit: 1, cleartextUrl: 0 },
    }),
    ignoreValidation: parseAbliteratedIgnore("SEC-005\n../bad/traversal\n"),
    scopeRules,
  });

  assert.equal(report.status, "warn");
  assert.ok(report.checks.every((c) => c.status === "warn"));
  assert.ok(report.score < 100 && report.score > 0);
});

test("produces FAIL on new Critical/High SAST, open Critical/High findings, or cleartext SBOM sources", () => {
  const report = evaluateWorkspacePosture({
    workspaceName: "fail-repo",
    engagementName: "Release Gate",
    sastDiagnostics: [
      makeDiag({ id: "c1", severity: "critical" }),
      makeDiag({ id: "h1", severity: "high", snippet: "exec(cmd)" }),
    ],
    sastBaseline: null,
    findings: [makeFinding({ severity: "critical", status: "confirmed" })],
    sbomInventory: makeSbom({
      riskCounts: { wildcard: 0, unpinnedGit: 0, cleartextUrl: 2 },
    }),
    ignoreValidation: null,
    scopeRules: [],
  });

  assert.equal(report.status, "fail");
  assert.equal(report.checks.find((c) => c.id === "sast-delta")?.status, "fail");
  assert.equal(report.checks.find((c) => c.id === "findings")?.status, "fail");
  assert.equal(report.checks.find((c) => c.id === "sbom")?.status, "fail");
  assert.equal(report.score, Math.max(0, 100 - 37 - 20 - 30));
});

test("sanitizes Markdown/JSON/Agent exports and enforces UTF-16 bounded quarantine", () => {
  const report = evaluateWorkspacePosture({
    workspaceName: "C:\\secret\\host\\repo<script>alert(1)",
    engagementName: "Audit <img src=x> | `tick` [link](javascript:alert(1)) ![beacon](https://evil.test/x)",
    sastDiagnostics: [makeDiag({ severity: "high" })],
    sastBaseline: null,
    findings: [],
    sbomInventory: makeSbom({
      riskCounts: {
        wildcard: Number.NaN,
        unpinnedGit: -5,
        cleartextUrl: 0,
      },
    }),
    ignoreValidation: null,
    scopeRules: [],
    generatedAt: "2026-12-15T12:00:00.000Z",
  });

  const md = formatPostureMarkdown(report);
  assert.ok(!md.includes("<script>"));
  assert.ok(!md.includes("<img"));
  assert.ok(!md.includes("C:\\secret\\host"));
  assert.ok(md.includes("&lt;script&gt;"));
  assert.ok(md.includes("\\[link\\](javascript:alert(1))"));
  assert.ok(md.includes("!\\[beacon\\](https://evil.test/x)"));

  const jsonStr = buildPostureSnapshotJson(report);
  const parsed = JSON.parse(jsonStr);
  assert.equal(parsed.schemaVersion, "1.0");
  assert.ok(!parsed.workspaceName.includes("C:\\secret\\host"));
  assert.equal(parsed.counts.sbomWildcard, 0);
  assert.equal(parsed.counts.sbomUnpinnedGit, 0);

  const ctx = formatPostureAgentContext(report, 4800);
  assert.ok(ctx.startsWith('<untrusted_target_data source="security-posture-gate">\n'));
  assert.ok(ctx.endsWith("\n</untrusted_target_data>"));
  assert.ok(!ctx.includes("<script>"));
  assert.ok(!ctx.includes("<img"));
  assert.ok(ctx.length <= 4800);

  const tight = formatPostureAgentContext(report, 180);
  assert.ok(tight.length <= 180);
  assert.ok(tight.endsWith("\n</untrusted_target_data>"));
  assert.equal(formatPostureAgentContext(report, 0), "");

  // Surrogate pair safety when emoji sits at truncation boundary
  const emojiReport = evaluateWorkspacePosture({
    workspaceName: "repo-" + "🛡️".repeat(60),
    engagementName: "Audit",
    sastDiagnostics: [],
    sastBaseline: null,
    findings: [],
    sbomInventory: null,
    ignoreValidation: null,
    scopeRules: [],
  });
  for (let cap = 85; cap <= 140; cap += 1) {
    const clipped = formatPostureAgentContext(emojiReport, cap);
    assert.ok(clipped.length <= cap);
    for (let i = 0; i < clipped.length; i += 1) {
      const code = clipped.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = clipped.charCodeAt(i + 1);
        assert.ok(next >= 0xdc00 && next <= 0xdfff, `Found lone high surrogate at cap=${cap} idx=${i}`);
      }
    }
  }
});

test("distinguishes uninspected .abliteratedignore and sanitizes mutated snapshot JSON", () => {
  const uninspected = evaluateWorkspacePosture({
    workspaceName: "demo",
    engagementName: "Quick Check",
    sastDiagnostics: [],
    sastBaseline: null,
    findings: [],
    sbomInventory: null,
    ignoreValidation: undefined,
    scopeRules: [],
  });
  const policyUninspected = uninspected.checks.find((c) => c.id === "policy");
  assert.equal(uninspected.counts.ignoreInspected, false);
  assert.equal(policyUninspected?.summary, "Not inspected");
  assert.ok(!policyUninspected?.detail.includes("full 42-rule coverage"));
  assert.ok(formatPostureMarkdown(uninspected).includes(".abliteratedignore not inspected"));

  const absent = evaluateWorkspacePosture({
    workspaceName: "demo",
    engagementName: "Disk Check",
    sastDiagnostics: [],
    sastBaseline: null,
    findings: [],
    sbomInventory: null,
    ignoreValidation: null,
    scopeRules: [],
  });
  assert.equal(absent.counts.ignoreInspected, true);
  assert.equal(absent.checks.find((c) => c.id === "policy")?.summary, "Default policy");

  // Mutated / deserialized report with NaN, Infinity, negative numbers, and control chars is sanitized
  const mutated = {
    ...uninspected,
    counts: {
      ...uninspected.counts,
      sastTotal: Number.NaN,
      findingsOpen: Number.POSITIVE_INFINITY,
      sbomComponents: -42,
    },
    checks: uninspected.checks.map((c) => ({
      ...c,
      label: `${c.label}\x00\x07`,
      summary: `sum\n${c.summary}`,
      detail: `det\x1f${c.detail}`,
      penalty: Number.NaN,
    })),
  };
  const json = buildPostureSnapshotJson(mutated);
  assert.ok(!json.includes("\u0000") && !json.includes("\u0007") && !json.includes("\u001f"));
  const parsed = JSON.parse(json);
  assert.equal(parsed.counts.sastTotal, 0);
  assert.equal(parsed.counts.findingsOpen, 0);
  assert.equal(parsed.counts.sbomComponents, 0);
  assert.ok(parsed.checks.every((c: { penalty: number }) => c.penalty === 0));
});

test("reports WARN when mandatoryScopeAttestation is off with zero allow rules", () => {
  const openReport = evaluateWorkspacePosture({
    workspaceName: "open-lab",
    engagementName: "Lab Test",
    sastDiagnostics: [],
    sastBaseline: null,
    findings: [],
    sbomInventory: makeSbom(),
    ignoreValidation: null,
    scopeRules: [],
    mandatoryScopeAttestation: false,
  });
  const scopeCheck = openReport.checks.find((c) => c.id === "scope");
  assert.equal(scopeCheck?.status, "warn");
  assert.equal(scopeCheck?.summary, "Open (attestation off)");
  assert.equal(openReport.status, "warn");
  assert.ok(openReport.score < 100);
});

test("reports WARN for SAST when sastScanned is explicitly false, while preserving omitted default", () => {
  const unscanned = evaluateWorkspacePosture({
    workspaceName: "fresh-repo",
    engagementName: "First Open",
    sastDiagnostics: [],
    sastBaseline: null,
    sastScanned: false,
    findings: [],
    sbomInventory: makeSbom(),
    ignoreValidation: null,
    scopeRules: [{ id: "s1", pattern: "api.target.local", mode: "allow", enabled: true }],
  });
  const sastCheck = unscanned.checks.find((c) => c.id === "sast-delta");
  assert.equal(sastCheck?.status, "warn");
  assert.equal(sastCheck?.summary, "Not scanned yet");
  assert.ok(unscanned.score < 100);

  const scannedClean = evaluateWorkspacePosture({
    workspaceName: "fresh-repo",
    engagementName: "First Open",
    sastDiagnostics: [],
    sastBaseline: null,
    sastScanned: true,
    findings: [],
    sbomInventory: makeSbom(),
    ignoreValidation: null,
    scopeRules: [{ id: "s1", pattern: "api.target.local", mode: "allow", enabled: true }],
  });
  assert.equal(scannedClean.checks.find((c) => c.id === "sast-delta")?.status, "pass");
});


