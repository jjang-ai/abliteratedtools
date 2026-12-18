// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  sanitizeAgentMessage,
  sanitizeAgentThreads,
  sanitizeFindings,
} from "@/lib/snapshotSanitizer";
import {
  GROUPABLE_READ_TOOL_NAMES,
  formatToolPresentation,
  isGroupableReadTool,
} from "@/lib/toolPresentation";
import type { AgentConfig, ToolCallCard } from "@abliterated/contracts";

function makeDefaultCfg(): AgentConfig {
  return {
    orchestrationMode: "direct",
    engine: "native-api",
    provider: "lyber",
    wireFormat: "openai-chat",
    modelId: "deepseek-v4",
    customModelOverride: "",
    reasoningEffort: "high",
    thinkingTokenBudget: null,
    persona: "offensive-operator",
    policy: "full-auto-lab",
    temperature: 0.2,
    topP: 0.95,
    topK: null,
    maxTokens: 4096,
    toolChoice: "auto",
    responseFormat: "omit",
    includeStreamUsage: true,
    sendStoreFalse: false,
    preserveReasoningInHistory: true,
    maxCostMicroUsdc: null,
    chatTemplateKwargsJson: "",
    zdrEnabled: true,
    scrubWorkerEnv: true,
    quarantineTargetData: true,
    showReasoningTrace: true,
    autoCompactEnabled: true,
    autoCompactThresholdPct: 80,
    maxToolRounds: 0,
    enabledTools: {
      filesystem: true,
      git: true,
      terminal: true,
      httpWorkbench: true,
      scanners: true,
      engagementDb: true,
    },
    activeMcpServers: [],
  };
}

test("sanitizeFindings preserves triaged/validated statuses and structured evidence metadata", () => {
  const sanitized = sanitizeFindings([
    {
      id: "f-1",
      title: "IDOR on /api/v1/account",
      severity: "high",
      cvss: 8.1,
      status: "triaged",
      cwe: "CWE-639",
      verificationStatus: "dynamically_verified",
      poc: "curl -s http://127.0.0.1:8080/api/v1/account/2",
      pocCommand: "curl -H 'Cookie: sid=user1' http://127.0.0.1:8080/api/v1/account/2",
      evidenceHttpIds: ["http-101", "http-102"],
      checkpointId: "chk-abc",
      description: "Horizontal privilege escalation",
      sourceSinkTrace: ["routes/account.ts:14 -> db.getAccount(req.params.id)"],
      remediation: "Verify req.user.id === account.ownerId",
    },
    {
      id: "f-2",
      title: "Confirmed SSRF",
      severity: "critical",
      cvss: 9.3,
      status: "validated",
      description: "Metadata endpoint reachable",
      sourceSinkTrace: [],
      poc: "GET /proxy?url=http://169.254.169.254/",
      remediation: "Allowlist outbound hosts",
    },
  ]);
  assert.ok(sanitized && sanitized.length === 2);
  assert.equal(sanitized[0].status, "triaged");
  assert.equal(sanitized[0].cwe, "CWE-639");
  assert.equal(sanitized[0].verificationStatus, "dynamically_verified");
  assert.deepEqual(sanitized[0].evidenceHttpIds, ["http-101", "http-102"]);
  assert.equal(sanitized[0].checkpointId, "chk-abc");
  assert.equal(sanitized[1].status, "validated");
});

test("sanitizeAgentThreads & sanitizeAgentMessage preserve nested multi-model subagent links and downgrade stale running subagents", () => {
  const threads = sanitizeAgentThreads(
    [
      {
        id: "t-parent",
        title: "Main Audit",
        createdAt: "2026-12-16T00:00:00Z",
        config: makeDefaultCfg(),
        messages: [
          {
            id: "m-1",
            role: "assistant",
            timestamp: "12:00",
            content: "Delegating",
            toolCalls: [
              {
                id: "tc-sub-1",
                toolName: "spawn_subagent_task",
                summary: "Inspect Auth [cyberseek-1214]",
                status: "success",
                subThreadId: "t-parent-sub-a1",
                subModelId: "cyberseek-1214",
                subRunId: "subrun-1",
              },
            ],
          },
        ],
      },
      {
        id: "t-parent-sub-a1",
        title: "Inspect Auth",
        createdAt: "2026-12-16T00:01:00Z",
        parentThreadId: "t-parent",
        parentToolCallId: "tc-sub-1",
        subagentStatus: "running",
        config: { ...makeDefaultCfg(), modelId: "cyberseek-1214" },
        messages: [],
      },
    ],
    { createDefaultConfig: makeDefaultCfg }
  );
  assert.ok(threads && threads.length === 2);
  assert.equal(threads[0].messages[0].toolCalls?.[0].subThreadId, "t-parent-sub-a1");
  assert.equal(threads[0].messages[0].toolCalls?.[0].subModelId, "cyberseek-1214");
  assert.equal(threads[1].parentThreadId, "t-parent");
  assert.equal(threads[1].parentToolCallId, "tc-sub-1");
  assert.equal(threads[1].subagentStatus, "cancelled");

  const sanitizedMsg = sanitizeAgentMessage({
    id: "m-inflight",
    role: "assistant",
    timestamp: "12:01",
    content: "",
    toolCalls: [
      {
        id: "tc-run",
        toolName: "spawn_subagent_task",
        summary: "Running",
        status: "running",
        subThreadId: "t-parent-sub-a1",
        subModelId: "kimi-k31-pro-abliterated",
        subRunId: "stale-subrun",
      },
    ],
  });
  assert.ok(sanitizedMsg?.toolCalls?.[0]);
  assert.equal(sanitizedMsg.toolCalls[0].status, "blocked");
  assert.equal(sanitizedMsg.toolCalls[0].subThreadId, "t-parent-sub-a1");
  assert.equal(sanitizedMsg.toolCalls[0].subRunId, undefined);
});

test("toolPresentation covers frontier harness and dual-graph tools and keeps groupableRead consistent", () => {
  assert.ok(GROUPABLE_READ_TOOL_NAMES.has("run_sast_scan"));
  assert.ok(GROUPABLE_READ_TOOL_NAMES.has("web3_invariant_scaffold"));
  assert.ok(GROUPABLE_READ_TOOL_NAMES.has("intent_dag_query"));

  const mk = (toolName: string, summary: string, status: ToolCallCard["status"] = "success"): ToolCallCard => ({
    id: `tc-${toolName}`,
    toolName,
    summary,
    status,
  });

  const editLines = formatToolPresentation(mk("fs_edit_lines", "Edited lines 10-14 of src/auth.ts"));
  assert.equal(editLines.category, "edit");
  assert.equal(editLines.verb, "Edited");

  const fuzz = formatToolPresentation(mk("http_fuzz_batch", "Fuzzed 24 payloads against /api/login"));
  assert.equal(fuzz.category, "http");
  assert.equal(fuzz.verb, "HTTP Fuzz");

  const prove = formatToolPresentation(mk("engagement_prove_goal", "Proven goal IDOR"));
  assert.equal(prove.category, "security");
  assert.equal(prove.verb, "Prove Goal");

  const dagQuery = formatToolPresentation(mk("intent_dag_query", "Queried 4 Dual-Graph node(s)"));
  assert.equal(dagQuery.category, "state");
  assert.equal(dagQuery.verb, "Intent DAG");
  assert.equal(dagQuery.groupableRead, true);

  const browserStatus = mk("headless_browser", "Browser status: Chromium available");
  assert.equal(isGroupableReadTool(browserStatus), true);
  assert.equal(formatToolPresentation(browserStatus).groupableRead, true);
});
