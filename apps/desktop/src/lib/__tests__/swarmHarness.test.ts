// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentThread, SwarmSession } from "@abliterated/contracts";
import {
  computeSwarmContextStats,
  exportSwarmToJson,
  searchSwarmSession,
} from "../swarmHarness";

const baseCfg = {
  orchestrationMode: "direct" as const,
  engine: "native-api" as const,
  provider: "lyber" as const,
  wireFormat: "openai-chat" as const,
  modelId: "discovered-model",
  customModelOverride: "",
  reasoningEffort: "medium" as const,
  thinkingTokenBudget: null,
  persona: "code-auditor" as const,
  policy: "ask" as const,
  temperature: 0.2,
  topP: 0.95,
  topK: null,
  maxTokens: 4096,
  toolChoice: "auto" as const,
  responseFormat: "omit" as const,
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
  autoCompactThresholdPct: 85,
  maxToolRounds: 12,
  enabledTools: {
    filesystem: true,
    git: true,
    terminal: false,
    httpWorkbench: false,
    scanners: true,
    engagementDb: true,
  },
  activeMcpServers: [],
};

function makeFixture(): { session: SwarmSession; threads: AgentThread[] } {
  const session: SwarmSession = {
    id: "sw-z21",
    title: "CI/CD & Auth Audit",
    objective: "Audit auth token verification and GitHub workflows",
    status: "completed",
    createdAt: "2026-12-15T11:00:00Z",
    providerId: "lyber",
    modelId: "discovered-model",
    wireFormat: "openai-chat",
    laneCountRequested: 2,
    readOnlyLanes: true,
    coordinatorThreadId: "sw-z21-coord",
    objectiveNodeId: "sw-z21-obj",
    plannerNodeId: "sw-z21-plan",
    plannerTokens: 200,
    lanes: [
      {
        id: "lane-1",
        index: 1,
        title: "Auth Token Verification",
        focus: "JWT",
        instruction: "Check JWT signature verification in auth middleware",
        threadId: "t-lane-1",
        nodeId: "n-lane-1",
        readOnly: true,
        status: "completed",
      },
      {
        id: "lane-2",
        index: 2,
        title: "Workflow Permissions",
        focus: "CI/CD",
        instruction: "Inspect .github/workflows for write-all and unpinned actions",
        threadId: "t-lane-2",
        nodeId: "n-lane-2",
        readOnly: true,
        status: "completed",
      },
    ],
  };

  const threads: AgentThread[] = [
    {
      id: "t-lane-1",
      title: "L1: Auth Token Verification",
      createdAt: "2026-12-15T11:00:00Z",
      swarmId: "sw-z21",
      swarmLaneId: "lane-1",
      swarmLaneRole: "worker",
      config: baseCfg,
      contextTokens: 12000,
      maxContextTokens: 128000,
      messages: [
        { id: "m1", role: "user", timestamp: "11:00", content: "Inspect JWT middleware" },
        {
          id: "m2",
          role: "assistant",
          timestamp: "11:01",
          reasoningTrace: "Checking constant-time HMAC validation and pinned RS256 algorithms.",
          content: "Verified RS256 pinning in src/auth/jwt.ts:42. Also checked refresh rotation.",
          promptTokens: 1000,
          completionTokens: 400,
          cachedTokens: 300,
          tokensUsed: 1400,
          toolCalls: [
            {
              id: "tc-1",
              toolName: "find_references",
              summary: "Found 4 references to verifyJwtToken",
              outputPreview: "src/auth/jwt.ts:42 verifyJwtToken(rawToken)",
              status: "success",
              scopeStatus: "local",
              durationMs: 42,
              filePath: "/repo/src/auth/jwt.ts",
            },
          ],
        },
      ],
    },
    {
      id: "t-lane-2",
      title: "L2: Workflow Permissions",
      createdAt: "2026-12-15T11:00:00Z",
      swarmId: "sw-z21",
      swarmLaneId: "lane-2",
      swarmLaneRole: "worker",
      config: baseCfg,
      contextTokens: 8000,
      maxContextTokens: 128000,
      messages: [
        { id: "m3", role: "user", timestamp: "11:00", content: "Inspect workflows" },
        {
          id: "m4",
          role: "assistant",
          timestamp: "11:01",
          content: "Found unpinned actions/checkout@main in .github/workflows/ci.yml:14.",
          promptTokens: 900,
          completionTokens: 350,
          cachedTokens: 100,
          tokensUsed: 1250,
          toolCalls: [
            {
              id: "tc-2",
              toolName: "run_sast_scan",
              summary: "Detected SEC-028 and SEC-029 in ci.yml",
              status: "success",
              scopeStatus: "local",
              durationMs: 65,
            },
          ],
        },
      ],
    },
    {
      id: "sw-z21-coord",
      title: "Swarm Synthesis",
      createdAt: "2026-12-15T11:00:00Z",
      swarmId: "sw-z21",
      swarmLaneRole: "coordinator",
      config: baseCfg,
      contextTokens: 3000,
      maxContextTokens: 128000,
      messages: [
        {
          id: "m5",
          role: "assistant",
          timestamp: "11:02",
          content: "Consolidated Summary: RS256 pinning verified; pin ci.yml actions to full commit SHAs.",
          promptTokens: 1400,
          completionTokens: 250,
          cachedTokens: 0,
          tokensUsed: 1650,
        },
      ],
    },
  ];

  return { session, threads };
}

test("searchSwarmSession finds matches across lane meta, outputs, reasoning, tool calls, and synthesis", () => {
  const { session, threads } = makeFixture();

  const empty = searchSwarmSession(session, threads, "   ");
  assert.equal(empty.matches.length, 0);
  assert.equal(empty.totalHits, 0);
  assert.equal(empty.matchingThreadIds.size, 0);

  // Cross-lane + synthesis query ("RS256" appears in lane-1 reasoning + lane-1 output + coordinator synthesis)
  const rs = searchSwarmSession(session, threads, "rs256");
  assert.ok(rs.totalHits >= 3);
  assert.ok(rs.matchingThreadIds.has("t-lane-1"));
  assert.ok(rs.matchingThreadIds.has("sw-z21-coord"));
  assert.ok(!rs.matchingThreadIds.has("t-lane-2"));
  assert.ok(rs.matches.some((m) => m.source === "reasoning" && m.laneIndex === 1));
  assert.ok(rs.matches.some((m) => m.source === "output" && m.laneIndex === null));

  // Tool output preview match
  const toolRes = searchSwarmSession(session, threads, "verifyJwtToken");
  assert.equal(toolRes.matches.length, 1);
  assert.equal(toolRes.matches[0].source, "tool");
  assert.equal(toolRes.matches[0].threadId, "t-lane-1");
  assert.ok(toolRes.matches[0].snippet.includes("verifyJwtToken"));

  // Limit cap keeps matches bounded while still reporting all matchingThreadIds
  const capped = searchSwarmSession(session, threads, "a", 2);
  assert.equal(capped.matches.length, 2);
  assert.equal(capped.matchingThreadIds.size, 3);
});

test("exportSwarmToJson produces deterministic structured telemetry, tool traces, and synthesis", () => {
  const { session, threads } = makeFixture();
  const stats = computeSwarmContextStats(session, threads, {});
  const raw = exportSwarmToJson(session, threads, stats);
  const parsed = JSON.parse(raw) as {
    schemaVersion: string;
    session: { id: string; title: string; providerId: string };
    telemetry: { totalLanes: number; totalToolCalls: number; totalTokens: number };
    synthesis: { content: string };
    lanes: Array<{ index: number; title: string; toolCalls: Array<{ toolName: string }>; finalOutput: string }>;
  };

  assert.equal(parsed.schemaVersion, "1.0");
  assert.equal(parsed.session.id, "sw-z21");
  assert.equal(parsed.session.providerId, "lyber");
  assert.equal(parsed.telemetry.totalLanes, 2);
  assert.equal(parsed.telemetry.totalToolCalls, 2);
  assert.ok(parsed.telemetry.totalTokens > 0);
  assert.ok(parsed.synthesis.content.includes("Consolidated Summary"));
  assert.equal(parsed.lanes.length, 2);
  assert.equal(parsed.lanes[0].toolCalls[0].toolName, "find_references");
  assert.ok(parsed.lanes[1].finalOutput.includes("actions/checkout@main"));
});
