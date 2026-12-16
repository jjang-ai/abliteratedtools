// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentThread, AuditLogEntry, SastDiagnostic } from "@abliterated/contracts";
import {
  BUILTIN_SAST_SCANNER,
  MAX_SARIF_BYTES,
  MAX_SARIF_RESULTS,
  mergeSastDiagnostics,
  normalizeSarifArtifactUri,
  parseSarifToDiagnostics,
  replaceBuiltinSastDiagnostics,
} from "../sarifImport";
import {
  buildDiagnosticsSnapshotJson,
  computeWorkbenchTelemetry,
  exportAuditLogCsv,
  exportAuditLogJson,
} from "../workbenchTelemetry";

test("normalizeSarifArtifactUri handles file URIs, Windows paths, and rejects non-file schemes", () => {
  assert.equal(normalizeSarifArtifactUri("src/auth/login.ts"), "src/auth/login.ts");
  assert.equal(normalizeSarifArtifactUri("././src\\app.ts?line=1#frag"), "src/app.ts");
  assert.equal(normalizeSarifArtifactUri("file:///Users/alice/repo/src/my%20file.ts"), "/Users/alice/repo/src/my file.ts");
  assert.equal(normalizeSarifArtifactUri("file://localhost/Users/alice/repo/a.ts"), "/Users/alice/repo/a.ts");
  assert.equal(normalizeSarifArtifactUri("file:///C:/Users/alice/repo/app.ts"), "C:/Users/alice/repo/app.ts");
  assert.equal(normalizeSarifArtifactUri("file:///C%3A/Users/alice/repo/app.ts"), "C:/Users/alice/repo/app.ts");
  assert.equal(normalizeSarifArtifactUri("file://attacker.example/src/app.ts"), "//attacker.example/src/app.ts");
  assert.equal(normalizeSarifArtifactUri("src/app%0a.ts"), "");
  assert.equal(normalizeSarifArtifactUri("src/app%1b.ts"), "");
  assert.equal(normalizeSarifArtifactUri("https%3A//evil.example/a.js"), "");
  assert.equal(normalizeSarifArtifactUri("https://evil.example/payload.js"), "");
  assert.equal(normalizeSarifArtifactUri("javascript:alert(1)"), "");
  assert.equal(normalizeSarifArtifactUri("data:text/plain,abc"), "");
});

test("parseSarifToDiagnostics ingests SARIF 2.1.0, confines paths, respects suppressions, and maps CVSS/levels/CWE", () => {
  const sarif = JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Semgrep",
            rules: [
              {
                id: "ts.sqli.raw-query",
                shortDescription: { text: "Unsanitized SQL query" },
                help: { text: "Use parameterized prepared statements." },
                properties: {
                  "security-severity": "9.4",
                  tags: ["security", "external/cwe/cwe-89"],
                },
              },
              {
                id: "ts.weak-hash",
                defaultConfiguration: { level: "warning" },
                properties: {
                  tags: ["CWE-328"],
                },
              },
            ],
          },
        },
        results: [
          {
            ruleIndex: 0,
            message: { text: "User input flows directly into SQL query" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/db/query.ts" },
                  region: {
                    startLine: 42,
                    startColumn: 9,
                    snippet: { text: "db.query('SELECT * FROM users WHERE id=' + id)" },
                  },
                },
              },
            ],
          },
          {
            ruleId: "ts.weak-hash",
            message: { text: "MD5 used for token digest" },
            suppressions: [{ kind: "inSource", status: "rejected" }],
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "file:///workspace/app/src/crypto.ts" },
                  region: { startLine: 11, startColumn: 3 },
                },
              },
            ],
          },
          {
            ruleId: "ts.suppressed",
            level: "error",
            suppressions: [{ kind: "inSource", status: "accepted" }],
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/ignored.ts" },
                  region: { startLine: 5 },
                },
              },
            ],
          },
          {
            ruleId: "ts.escape",
            level: "error",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "../../etc/passwd" },
                  region: { startLine: 1 },
                },
              },
            ],
          },
          {
            ruleId: "ts.remote",
            level: "error",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "https://remote.example/a.ts" },
                  region: { startLine: 1 },
                },
              },
            ],
          },
          {
            ruleId: "ts.remote-file-host",
            level: "error",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "file://attacker.example/src/app.ts" },
                  region: { startLine: 1 },
                },
              },
            ],
          },
          {
            ruleId: "ts.control-char",
            level: "error",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/app%0a.ts" },
                  region: { startLine: 1 },
                },
              },
            ],
          },
        ],
      },
    ],
  });

  const parsed = parseSarifToDiagnostics(sarif, "/workspace/app");
  assert.deepEqual(parsed.toolNames, ["Semgrep"]);
  assert.equal(parsed.totalRuns, 1);
  assert.equal(parsed.skippedSuppressed, 1);
  assert.equal(parsed.skippedOutsideWorkspace, 4);
  assert.equal(parsed.diagnostics.length, 2);

  assert.equal(parsed.diagnostics[0].ruleId, "ts.sqli.raw-query");
  assert.equal(parsed.diagnostics[0].severity, "critical");
  assert.equal(parsed.diagnostics[0].cwe, "CWE-89");
  assert.equal(parsed.diagnostics[0].filePath, "/workspace/app/src/db/query.ts");
  assert.equal(parsed.diagnostics[0].relativePath, "src/db/query.ts");
  assert.equal(parsed.diagnostics[0].lineNumber, 42);
  assert.equal(parsed.diagnostics[0].column, 9);
  assert.equal(parsed.diagnostics[0].remediation, "Use parameterized prepared statements.");

  assert.equal(parsed.diagnostics[1].ruleId, "ts.weak-hash");
  assert.equal(parsed.diagnostics[1].severity, "medium");
  assert.equal(parsed.diagnostics[1].cwe, "CWE-328");
  assert.equal(parsed.diagnostics[1].relativePath, "src/crypto.ts");

  // Windows workspace root & file:///C:/ URI confinement
  const winSarif = JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "CodeQL" } },
        results: [
          {
            ruleId: "js/path-injection",
            level: "error",
            message: { text: "Path injection" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "file:///C%3A/Repo/App/src/index.ts" },
                  region: { startLine: 7, startColumn: 2 },
                },
              },
            ],
          },
          {
            ruleId: "js/path-injection",
            level: "error",
            message: { text: "Duplicate with different casing" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "file:///C:/Repo/App/SRC/INDEX.TS" },
                  region: { startLine: 7, startColumn: 2 },
                },
              },
            ],
          },
          {
            ruleId: "js/outside",
            level: "error",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "file:///D:/Other/secret.ts" },
                  region: { startLine: 1 },
                },
              },
            ],
          },
        ],
      },
    ],
  });
  const winParsed = parseSarifToDiagnostics(winSarif, "C:\\Repo\\App");
  assert.equal(winParsed.diagnostics.length, 1);
  assert.equal(winParsed.skippedOutsideWorkspace, 1);
  assert.equal(winParsed.diagnostics[0].relativePath, "src/index.ts");
  assert.equal(winParsed.diagnostics[0].severity, "high");
});

test("parseSarifToDiagnostics enforces byte and result caps and mergeSastDiagnostics deduplicates cleanly", () => {
  let threwByteLimit = false;
  try {
    parseSarifToDiagnostics(`{"runs":[],"pad":"${"x".repeat(MAX_SARIF_BYTES + 10)}"}`, "/workspace/app");
  } catch (err) {
    threwByteLimit = /safety limit/i.test(String(err));
  }
  assert.ok(threwByteLimit, "Expected oversized SARIF payload to throw safety limit error");

  const manyResults = Array.from({ length: MAX_SARIF_RESULTS + 25 }, (_, i) => ({
    ruleId: `RULE-${i}`,
    level: "note",
    message: { text: `Finding ${i}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: `src/f${i}.ts` },
          region: { startLine: i + 1 },
        },
      },
    ],
  }));
  const capped = parseSarifToDiagnostics(
    JSON.stringify({ runs: [{ tool: { driver: { name: "Trivy" } }, results: manyResults }] }),
    "/workspace/app"
  );
  assert.equal(capped.diagnostics.length, MAX_SARIF_RESULTS);
  assert.equal(capped.truncatedCount, 25);

  const builtin: SastDiagnostic = {
    id: "builtin-1",
    ruleId: "SEC-001",
    title: "Builtin issue",
    severity: "high",
    filePath: "/workspace/app/src/a.ts",
    relativePath: "src/a.ts",
    lineNumber: 10,
    column: 1,
    snippet: "eval(x)",
    remediation: "Avoid eval",
    scanner: "abliterated-sast",
  };
  const externalA: SastDiagnostic = { ...builtin, id: "ext-1", scanner: "Semgrep", title: "Old title" };
  const externalAUpdated: SastDiagnostic = { ...externalA, title: "Updated title" };

  const m1 = mergeSastDiagnostics([builtin], [externalA]);
  assert.equal(m1.merged.length, 2);
  assert.equal(m1.addedCount, 1);
  assert.equal(m1.replacedCount, 0);

  const m2 = mergeSastDiagnostics(m1.merged, [externalAUpdated]);
  assert.equal(m2.merged.length, 2);
  assert.equal(m2.addedCount, 0);
  assert.equal(m2.replacedCount, 1);
  assert.equal(m2.merged.find((d) => d.scanner === "Semgrep")?.title, "Updated title");

  // replaceBuiltinSastDiagnostics refreshes built-in diagnostics while keeping imported external SARIF results
  const freshBuiltin: SastDiagnostic = { ...builtin, id: "builtin-2", scanner: BUILTIN_SAST_SCANNER, title: "Fresh builtin" };
  const afterBuiltinRefresh = replaceBuiltinSastDiagnostics(m2.merged, [freshBuiltin]);
  assert.equal(afterBuiltinRefresh.length, 2);
  assert.equal(afterBuiltinRefresh.find((d) => d.scanner === BUILTIN_SAST_SCANNER)?.title, "Fresh builtin");
  assert.equal(afterBuiltinRefresh.find((d) => d.scanner === "Semgrep")?.title, "Updated title");
});

test("workbenchTelemetry computes provider breakdown, p50/p95 tool latency, and OWASP-safe audit exports", () => {
  const mkThread = (id: string, provider: "lyber" | "openai", messages: AgentThread["messages"]): AgentThread =>
    ({
      id,
      title: id,
      createdAt: "2026-12-15T00:00:00Z",
      config: {
        provider,
        modelId: "test-model",
        customModelOverride: "",
      },
      messages,
      contextTokens: 0,
      maxContextTokens: 128000,
    }) as AgentThread;

  // 20 durations: 10, 20, ..., 200 -> p50 = 100ms, p95 = 190ms, avg = 105ms
  const toolCalls = Array.from({ length: 20 }, (_, i) => ({
    id: `tc-${i}`,
    toolName: "read_file",
    summary: "Read file",
    status: "success" as const,
    durationMs: (i + 1) * 10,
  }));

  const threads: AgentThread[] = [
    mkThread("t1", "lyber", [
      {
        id: "m1",
        role: "assistant",
        timestamp: "2026-12-15T01:00:00Z",
        providerUsed: "lyber",
        content: "done",
        promptTokens: 600,
        cachedTokens: 300,
        completionTokens: 200,
        toolCalls,
      },
    ]),
    mkThread("t2", "openai", [
      {
        id: "m2",
        role: "assistant",
        timestamp: "2026-12-15T01:05:00Z",
        providerUsed: "openai",
        content: "done",
        promptTokens: 150,
        cachedTokens: 0,
        completionTokens: 50,
      },
    ]),
  ];

  const summary = computeWorkbenchTelemetry(threads, [], [], {});
  assert.equal(summary.toolStats.length, 1);
  assert.equal(summary.toolStats[0].avgDurationMs, 105);
  assert.equal(summary.toolStats[0].p50Ms, 100);
  assert.equal(summary.toolStats[0].p95Ms, 190);

  assert.equal(summary.providerBreakdown.length, 2);
  assert.equal(summary.providerBreakdown[0].providerId, "lyber");
  assert.equal(summary.providerBreakdown[0].sharePct, 80);
  assert.equal(summary.providerBreakdown[0].totalTokens, 800);
  assert.equal(summary.providerBreakdown[1].providerId, "openai");
  assert.equal(summary.providerBreakdown[1].sharePct, 20);

  const snapshot = JSON.parse(
    buildDiagnosticsSnapshotJson({
      workspaceName: "demo",
      engagementName: "audit",
      summary,
      sastDiagnostics: [],
      storageStats: null,
    })
  );
  assert.equal(snapshot.providerBreakdown.length, 2);
  assert.equal(snapshot.toolReliability[0].p95Ms, 190);

  const logs: AuditLogEntry[] = [
    {
      id: "aud-1",
      timestamp: "2026-12-15T01:00:00Z",
      kind: "scope",
      verdict: "blocked",
      summary: "=CMD|' /C calc'!A0",
      detail: '  +1+1, "quoted"\nnextline',
    },
  ];
  const csv = exportAuditLogCsv(logs);
  assert.ok(csv.startsWith("id,timestamp,kind,verdict,summary,detail\n"));
  assert.ok(csv.includes(`"'=CMD|' /C calc'!A0"`));
  assert.ok(csv.includes(`"'  +1+1, ""quoted""\nnextline"`));

  const json = JSON.parse(exportAuditLogJson(logs, { workspaceName: "demo", engagementName: "audit" }));
  assert.equal(json.schema, "abliterated.tools/audit-log/v1");
  assert.equal(json.count, 1);
  assert.equal(json.entries[0].id, "aud-1");
});
