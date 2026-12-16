// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { doesWatchedEventMatchTab } from "../fsWatchMatch";
import { summarizeTurnFileChanges } from "../turnFileChanges";
import { AUDIT_RADAR_CATEGORIES, buildAuditRadarItems } from "../auditRadar";
import { buildExecutiveReportFindings, parseAbliteratedIgnore } from "../policyAndReports";
import { searchSettingsCatalog } from "../settingsSearch";
import { formatAsCurl, formatAsJsFetch, formatAsPythonRequests } from "../httpExport";
import { evaluateWorkspacePosture, formatPostureMarkdown } from "../postureGate";
import { formatSbomMarkdownSummary } from "../sbomSummary";
import type {
  FindingItem,
  SastDiagnostic,
  SearchMatch,
  ToolCallCard,
  WorkspaceSbomInventory,
} from "@abliterated/contracts";

test("fsWatchMatch treats '.' overflow sentinel as workspace-wide match", () => {
  const matched = doesWatchedEventMatchTab(
    "/workspace/demo",
    ["."],
    "/workspace/demo/src/app.ts"
  );
  assert.equal(matched, true);

  const empty = doesWatchedEventMatchTab(
    "/workspace/demo",
    [],
    "/workspace/demo/src/app.ts"
  );
  assert.equal(empty, false);
});

test("turnFileChanges tracks fs_edit_lines alias and normalizes canonical workspace root", () => {
  const toolCalls: ToolCallCard[] = [
    {
      id: "tc-1",
      toolName: "fs_edit_lines",
      summary: "Edited src/auth.ts",
      filePath: "/private/workspace/demo/src/auth.ts",
      status: "success",
      outputPreview: "patched 2 lines",
    },
  ];

  const summary = summarizeTurnFileChanges(
    toolCalls,
    [],
    "/workspace/demo",
    undefined,
    undefined,
    "/private/workspace/demo"
  );
  assert.equal(summary.files.length, 1);
  assert.equal(summary.files[0].relativePath, "src/auth.ts");
});

test("auditRadar includes all 12 categories and canonicalWorkspaceRoot normalizes symlink paths", () => {
  const ids = AUDIT_RADAR_CATEGORIES.map((c) => c.id);
  assert.equal(ids.length, 12);
  assert.ok(ids.includes("auth-session"));
  assert.ok(ids.includes("crypto-random"));
  assert.ok(ids.includes("template-xxe"));

  const matches: SearchMatch[] = [
    {
      filePath: "/private/workspace/demo/src/jwt.ts",
      relativePath: "src/jwt.ts",
      lineNumber: 14,
      column: 5,
      linePreview: "const claims = jwt.decode(token);",
    },
  ];
  const items = buildAuditRadarItems(
    [{ categoryId: "auth-session", matches }],
    "/workspace/demo",
    {},
    "/private/workspace/demo"
  );
  assert.equal(items.length, 1);
  assert.equal(items[0].categoryId, "auth-session");
  assert.equal(items[0].relativePath, "src/jwt.ts");
});

test("policyAndReports accepts arbitrary scanner/SARIF/Web3 rule IDs in .abliteratedignore and preserves cwe/snippet", () => {
  const parsed = parseAbliteratedIgnore(
    [
      "# Suppress specific Web3, Semgrep, and Nuclei IDs",
      "WEB3-SVM-001",
      "semgrep.sql.taint:src/legacy/*",
      "nuclei-cve-2025-1234",
    ].join("\n")
  );
  assert.equal(parsed.warnings.length, 0, `Unexpected warnings: ${JSON.stringify(parsed.warnings)}`);
  assert.equal(parsed.totalRules, 3);

  const finding: FindingItem = {
    id: "f-1",
    title: "SQL Injection in Search",
    severity: "high",
    cvss: 8.6,
    status: "confirmed",
    cwe: "CWE-89",
    filePath: "src/search.ts",
    lineNumber: 42,
    description: "Unsanitized user input concatenated into SQL query.",
    sourceSinkTrace: ["req.query.q", "db.query()"],
    remediation: "Use parameterized prepared statements.",
    poc: "GET /search?q=' OR 1=1--",
  };
  const diag: SastDiagnostic = {
    id: "d-1",
    ruleId: "SQLI-001",
    cwe: "CWE-89",
    title: "SQL concatenation",
    severity: "high",
    filePath: "/workspace/demo/src/search.ts",
    relativePath: "src/search.ts",
    lineNumber: 42,
    column: 5,
    snippet: "db.query('SELECT * FROM users WHERE name=' + q)",
    remediation: "Use placeholders",
    scanner: "abliterated-sast",
  };
  const payload = buildExecutiveReportFindings([finding], [diag], null, { includeSast: true });
  assert.ok(payload.length >= 2);
  const sastPayload = payload.find((item) => item.snippet?.includes("SELECT * FROM users"));
  assert.ok(sastPayload, "SAST snippet must be preserved in executive/SARIF export payload");
  assert.equal(sastPayload.cwe, "CWE-89");
});

test("settingsSearch indexes VS Code theme import, .abliteratedrules, sandboxMode, and Chrome CDP", () => {
  for (const query of ["VS Code", ".abliteratedrules", "sandboxMode", "cdp"]) {
    const res = searchSettingsCatalog(query);
    assert.ok(res.matches.length > 0, `Expected settings search hits for '${query}'`);
  }
});

test("httpExport strips stale Content-Length and hop-by-hop headers while retaining Host and Authorization", () => {
  const headers = {
    Host: "vhost.target.local",
    "Content-Length": "99999",
    "Transfer-Encoding": "chunked",
    Connection: "keep-alive",
    Authorization: "Bearer tok_123",
    "Content-Type": "application/json",
  };
  const method = "POST";
  const url = "https://api.target.local/v1/login";
  const body = '{"user":"alice"}';
  for (const rendered of [
    formatAsCurl(method, url, headers, body),
    formatAsPythonRequests(method, url, headers, body),
    formatAsJsFetch(method, url, headers, body),
  ]) {
    assert.equal(/content-length/i.test(rendered), false, `Must strip Content-Length:\n${rendered}`);
    assert.equal(/transfer-encoding/i.test(rendered), false, `Must strip Transfer-Encoding:\n${rendered}`);
    assert.equal(/\bconnection\b/i.test(rendered), false, `Must strip Connection:\n${rendered}`);
    assert.ok(rendered.includes("Host"), "Must retain explicit Host header for vhost/Host-header testing");
    assert.ok(rendered.includes("Authorization"), "Must retain Authorization header");
  }
});

test("postureGate and sbomSummary escape backslashes and pipes in Markdown table cells", () => {
  const posture = evaluateWorkspacePosture({
    workspaceName: "demo",
    engagementName: "audit",
    findings: [],
    sastDiagnostics: [],
    sastBaseline: null,
    scopeRules: [],
    sbomInventory: null,
    ignoreValidation: null,
  });
  posture.checks[0].detail = "path\\|broken";
  const postureMd = formatPostureMarkdown(posture);
  assert.ok(postureMd.includes("path\\\\\\|broken"), `Backslash+pipe must be escaped:\n${postureMd}`);

  const inv: WorkspaceSbomInventory = {
    workspaceName: "demo",
    generatedAt: "2026-12-16T00:00:00Z",
    manifestsScanned: 1,
    totalComponents: 1,
    uniquePackages: 1,
    truncated: false,
    byEcosystem: { npm: 1, cargo: 0, pypi: 0, golang: 0 },
    riskCounts: { wildcard: 1, unpinnedGit: 0, cleartextUrl: 0 },
    manifests: [
      {
        relativePath: "package.json",
        ecosystem: "npm",
        componentCount: 1,
        riskCount: 1,
      },
    ],
    components: [
      {
        name: "bad\\|pkg",
        version: "1.0.0",
        ecosystem: "npm",
        scope: "runtime",
        purl: "pkg:npm/bad@1.0.0",
        manifestPath: "package.json",
        lineNumber: 12,
        isLocalWorkspace: false,
        riskFlags: ["risk\\|cell"],
      },
    ],
  };
  const sbomMd = formatSbomMarkdownSummary(inv);
  assert.ok(sbomMd.includes("bad\\\\\\|pkg"), `SBOM component cell must escape backslash+pipe:\n${sbomMd}`);
  assert.ok(sbomMd.includes("risk\\\\\\|cell"), `SBOM reason cell must escape backslash+pipe:\n${sbomMd}`);
});
