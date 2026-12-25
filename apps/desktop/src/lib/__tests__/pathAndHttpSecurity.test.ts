// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { formatAsCurl, formatAsJsFetch, formatAsRawHttp, parseHeadersText } from "../httpExport";
import { sanitizeBaselineMap, sastDiagnosticFingerprint } from "../sastBaseline";
import { buildInlineSastIgnoreComment } from "../sastQuickFix";
import {
  ancestorDirsWithinRoot,
  resolvePathWithinRoot,
  stripWindowsVerbatimPrefix,
} from "../pathUtils";
import { doesWatchedEventMatchTab, workspaceRootsMatch } from "../fsWatchMatch";
import { parseSarifToDiagnostics } from "../sarifImport";
import { computeSwarmContextStats, exportSwarmToMarkdown } from "../swarmHarness";
import {
  clampRequestedMaxTokens,
  computeContextHealth,
  computePromptContextBreakdown,
} from "../contextBudget";
import { computeWorkbenchTelemetry } from "../workbenchTelemetry";
import { deriveLiveTurnPhase } from "../agentTelemetry";
import { parseSanitizedSettingsProfile } from "../settingsProfile";
import type { AgentThread, SwarmSession } from "@abliterated/contracts";

test("httpExport uses --data-raw (blocking @file reads), strips NULs, merges headers & uppercases fetch method", () => {
  const curl = formatAsCurl(
    "POST",
    "https://example.local/api\0",
    { "X-Test": "ok\0" },
    "@/etc/passwd"
  );
  assert.ok(curl.includes("--data-raw '@/etc/passwd'"), `Expected --data-raw in: ${curl}`);
  assert.equal(curl.includes(" -d "), false);
  assert.equal(curl.includes("\0"), false);

  const parsed = parseHeadersText(
    "Cookie: a=1\ncookie: b=2\nX-Tag: one\nx-tag: two\n__proto__: polluted\nconstructor: bad\n"
  );
  assert.equal(parsed.Cookie, "a=1; b=2");
  assert.equal(parsed["X-Tag"], "one, two");
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, "__proto__"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, "constructor"), false);

  const fetchLowerGet = formatAsJsFetch("get", "https://example.local/api", {}, "should-omit");
  assert.equal(fetchLowerGet.includes("should-omit"), false);
  assert.ok(fetchLowerGet.includes('"method": "GET"'));

  const fetchLowerHead = formatAsJsFetch("head", "https://example.local/api", {}, "should-omit");
  assert.equal(fetchLowerHead.includes("should-omit"), false);
  assert.ok(fetchLowerHead.includes('"method": "HEAD"'));
});

test("sastBaseline blocks prototype pollution keys and sastQuickFix rejects wildcard 'all'", () => {
  const malicious = JSON.parse(
    '{"__proto__":{"savedAt":"2026-01-01","fingerprints":["fp1"]},"constructor":{"savedAt":"2026-01-01","fingerprints":["fp2"]},"/repo/ok":{"savedAt":"2026-01-01","fingerprints":["SEC-001|a.ts|x"]}}'
  );
  const clean = sanitizeBaselineMap(malicious);
  assert.equal(Object.getPrototypeOf(clean), null);
  assert.equal(Object.prototype.hasOwnProperty.call(clean, "__proto__"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(clean, "constructor"), false);
  assert.equal(clean["/repo/ok"]?.count, 1);

  assert.equal(buildInlineSastIgnoreComment("typescript", "src/a.ts", "all"), null);
  assert.equal(buildInlineSastIgnoreComment("typescript", "src/a.ts", "ALL"), null);
  assert.equal(buildInlineSastIgnoreComment("typescript", "src/a.ts", "SEC-005"), " // abliterated-ignore: SEC-005");
});

test("pathUtils & fsWatchMatch block forward-slash verbatim UNC and drive-relative escapes", () => {
  assert.equal(stripWindowsVerbatimPrefix("//?/UNC/attacker/share/pwn.ts"), "//attacker/share/pwn.ts");
  assert.equal(
    resolvePathWithinRoot("C:\\Work\\Repo", "//?/UNC/attacker/share/pwn.ts"),
    null
  );
  assert.equal(resolvePathWithinRoot("C:\\Work\\Repo", "C:secret.txt"), null);
  assert.equal(resolvePathWithinRoot("/workspace/app", "D:foo/bar.ts"), null);
  assert.equal(resolvePathWithinRoot("C:\\Work\\Repo", "sub/a:b.ts"), null);
  assert.equal(resolvePathWithinRoot("C:\\Work\\Repo", "C:\\Work\\Repo\\sub\\a:b.ts"), null);
  assert.equal(resolvePathWithinRoot("C:\\Work\\Repo", "C:\\Work\\Repo\\a:b\\..\\ok.ts"), null);
  assert.equal(resolvePathWithinRoot("//Server/Share/Repo", "//Server/Share/Repo/sub/a:stream.ts"), null);

  // Verbatim + UNC parity in ancestorDirsWithinRoot & fsWatchMatch
  assert.deepEqual(
    ancestorDirsWithinRoot("\\\\?\\C:\\Work\\Repo", "\\\\?\\c:\\work\\repo\\src\\app.ts"),
    ["C:\\Work\\Repo", "C:\\Work\\Repo\\src"]
  );
  assert.deepEqual(
    ancestorDirsWithinRoot("//Server/Share/Repo", "//server/share/repo/src/a.ts"),
    ["//Server/Share/Repo", "//Server/Share/Repo/src"]
  );
  assert.equal(workspaceRootsMatch("\\\\?\\C:\\Work\\Repo", "c:/work/repo"), true);
  assert.equal(
    doesWatchedEventMatchTab("\\\\?\\C:\\Work\\Repo", ["././src/app.ts"], "C:\\Work\\Repo\\src\\app.ts"),
    true
  );
});

test("sarifImport sanitizes control chars, preserves ruleIndex across nulls, and uses line-stable fallback snippet", () => {
  const sarif = JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Scanner\x1b[31m\nInjected",
            rules: [
              null,
              {
                id: "RULE-1\nBREAK\x1b[2J",
                shortDescription: { text: "SQL injection risk" },
                defaultConfiguration: { level: "error" },
              },
            ],
          },
        },
        results: [
          {
            ruleIndex: 1,
            message: { text: "Unsanitized query input\x1b[31m" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/db.ts" },
                  region: { startLine: 12, startColumn: 4 },
                },
              },
            ],
          },
        ],
      },
    ],
  });
  const parsed = parseSarifToDiagnostics(sarif, "/workspace/app");
  assert.equal(parsed.diagnostics.length, 1);
  const d = parsed.diagnostics[0];
  assert.equal(d.ruleId, "RULE-1 BREAK[2J");
  assert.equal(d.scanner, "Scanner[31m Injected");
  assert.equal(d.severity, "high");
  assert.equal(d.title.includes("\x1b"), false);
  // Line-independent fallback snippet (title, not src/db.ts:12)
  assert.equal(d.snippet, d.title);
  const fp1 = sastDiagnosticFingerprint(d);
  const fp2 = sastDiagnosticFingerprint({ ...d, relativePath: d.relativePath, snippet: d.snippet });
  assert.equal(fp1, fp2);
});

test("finite token guards, chip truncation parity, live turn phase, and settingsProfile type guards", () => {
  assert.equal(clampRequestedMaxTokens(Infinity, null, null, 0), 4096);
  assert.equal(computeContextHealth(NaN, Infinity, NaN).pct, 0);

  const bigChip = { label: "@huge.ts", detail: "src/huge.ts", payload: "x".repeat(60_000) };
  const bd = computePromptContextBreakdown({
    messages: [],
    maxContextTokens: 131072,
    requestedMaxTokens: 4096,
    enabledTools: {
      filesystem: true,
      git: false,
      terminal: false,
      httpWorkbench: false,
      scanners: false,
      engagementDb: false,
    },
    activeMcpCount: 0,
    attachedChips: [bigChip],
  });
  // 6000-char cap -> ~1700 tokens, NOT ~16,700 tokens
  assert.ok(bd.attachedChipsTokens < 2500, `Expected capped chip tokens < 2500, got ${bd.attachedChipsTokens}`);

  const threadWithNaN: AgentThread = {
    id: "t-1",
    title: "Lane 1",
    createdAt: new Date().toISOString(),
    contextTokens: NaN,
    maxContextTokens: 131072,
    config: {
      orchestrationMode: "direct",
      engine: "native-api",
      provider: "lyber",
      modelId: "m`1",
      customModelOverride: "",
      wireFormat: "openai-chat",
      reasoningEffort: "low",
      thinkingTokenBudget: null,
      persona: "code-auditor",
      policy: "ask",
      temperature: 0.2,
      topP: 1,
      topK: null,
      maxTokens: 4096,
      toolChoice: "auto",
      responseFormat: "omit",
      maxCostMicroUsdc: null,
      maxToolRounds: 10,
      autoCompactEnabled: true,
      autoCompactThresholdPct: 85,
      preserveReasoningInHistory: true,
      includeStreamUsage: true,
      sendStoreFalse: true,
      chatTemplateKwargsJson: "",
      zdrEnabled: false,
      scrubWorkerEnv: true,
      quarantineTargetData: true,
      showReasoningTrace: true,
      activeMcpServers: [],
      enabledTools: {
        filesystem: true,
        git: true,
        terminal: true,
        httpWorkbench: true,
        scanners: true,
        engagementDb: true,
      },
    },
    messages: [
      {
        id: "m1",
        role: "assistant",
        timestamp: "10:00",
        content: "Turn 1 complete",
        promptTokens: NaN,
        completionTokens: Infinity,
        cachedTokens: NaN,
        tokensUsed: NaN,
        toolCalls: [{ id: "tc1", toolName: "read`file", summary: "ok", status: "success" }],
      },
      {
        id: "m2",
        role: "user",
        timestamp: "10:01",
        content: "Follow-up turn 2",
      },
    ],
  };

  // Turn 2 pending -> must show Connecting, NOT stale Turn 1 Drafting response
  assert.equal(deriveLiveTurnPhase(threadWithNaN).label, "Connecting to model");

  const tel = computeWorkbenchTelemetry([threadWithNaN], [], [], {});
  assert.equal(Number.isFinite(tel.totalTokens), true);
  assert.equal(tel.totalTokens, 0);

  const session: SwarmSession = {
    id: "sw-1",
    title: "Test Swarm",
    objective: "Audit",
    status: "running",
    createdAt: new Date().toISOString(),
    providerId: "lyber",
    modelId: "bad`model",
    wireFormat: "openai-chat",
    laneCountRequested: 1,
    readOnlyLanes: true,
    coordinatorThreadId: "t-coord",
    objectiveNodeId: "n0",
    plannerNodeId: "n1",
    plannerTokens: NaN,
    lanes: [
      {
        id: "l1",
        index: 1,
        title: "Lane 1",
        focus: "Code",
        instruction: "Check",
        threadId: "t-1",
        nodeId: "n2",
        readOnly: true,
        status: "running",
      },
    ],
  };
  const stats = computeSwarmContextStats(session, [threadWithNaN], {});
  assert.equal(Number.isFinite(stats.totalTokens), true);
  assert.equal(stats.totalTokens, 0);

  const md = exportSwarmToMarkdown(session, [threadWithNaN], stats);
  assert.equal(md.includes("`lyber/bad`model`"), false);
  assert.equal(md.includes("`read`file`"), false);

  // Malformed keybindingOverrides/customPromptSnippets must NOT wipe operator preferences
  const prof = parseSanitizedSettingsProfile(
    JSON.stringify({
      schemaVersion: 1,
      preferences: {
        uiZoom: 110,
        keybindingOverrides: null,
        customPromptSnippets: "not-an-array",
      },
    })
  );
  assert.equal(prof.ok, true);
  if (prof.ok) {
    assert.equal(prof.appliedCount, 1);
    assert.equal(prof.patch.keybindingOverrides, undefined);
    assert.equal(prof.patch.customPromptSnippets, undefined);
  }
});

test("formatAsRawHttp formats valid wire HTTP/1.1 requests and scrubs CR/LF header injection", () => {
  const raw = formatAsRawHttp(
    "POST",
    "https://api.target.local:8443/v2/orders?limit=5",
    {
      Authorization: "Bearer tok\r\nX-Injected: evil",
      "Content-Type": "application/json",
    },
    '{"amount":10}'
  );
  assert.ok(raw.startsWith("POST /v2/orders?limit=5 HTTP/1.1\r\n"));
  assert.ok(raw.includes("Host: api.target.local:8443\r\n"));
  assert.ok(!raw.includes("\r\nX-Injected:"));
  assert.ok(raw.endsWith('\r\n\r\n{"amount":10}'));
});
