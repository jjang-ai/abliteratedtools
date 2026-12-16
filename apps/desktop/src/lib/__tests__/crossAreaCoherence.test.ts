// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import assert from "node:assert/strict";
import test from "node:test";
import type { AgentMessage, AgentThread, SwarmSession, ToolCallCard } from "@abliterated/contracts";
import {
  THEMES,
  buildMonacoTheme,
  buildXtermTheme,
  mergeCustomOverridesIntoPalette,
  sanitizeSafeCustomThemeOverrides,
} from "@abliterated/theme";
import {
  applyTextReplacedToMessage,
  sanitizePersistedTimeline,
} from "../agentTimeline";
import { deriveLiveTurnPhase } from "../agentTelemetry";
import { parseFileReferenceToken } from "../chatFileLinks";
import { sanitizeHydratedSnapshot } from "../snapshotSanitizer";
import { searchSwarmSession } from "../swarmHarness";
import {
  canCompactThread,
  extractBlockedScopeHost,
  getPendingApprovalForThread,
} from "../toolPresentation";

function makeBaseConfig() {
  return {
    orchestrationMode: "direct" as const,
    engine: "native-api" as const,
    provider: "lyber" as const,
    wireFormat: "openai-chat" as const,
    modelId: "test-model",
    customModelOverride: "",
    reasoningEffort: "default" as const,
    thinkingTokenBudget: null,
    persona: "offensive-operator" as const,
    policy: "full-auto-lab" as const,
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

test("applyTextReplacedToMessage respects exchange barriers and recomputes reasoning duration", () => {
  const msg: AgentMessage = {
    id: "m1",
    role: "assistant",
    timestamp: "12:00",
    content: "Round 1 text.Round 2 raw",
    timeline: [
      { kind: "reasoning", id: "m1:r0", text: "first thought", durationSec: 1.4, streaming: false },
      { kind: "text", id: "m1:t1", text: "Round 1 text." },
      {
        kind: "exchange",
        id: "ex-1",
        direction: "steering",
        peerLabel: "Operator",
        topic: "steering",
        title: "Mid-turn steering",
        content: "Focus on auth",
        deliveredLive: true,
      },
      { kind: "reasoning", id: "m1:r2", text: "second thought", startedAtMs: 1000, streaming: true },
      { kind: "text", id: "m1:t3", text: "Round 2 raw" },
    ],
  };

  const next = applyTextReplacedToMessage(msg, "Round 1 text.Round 2 cleaned", 3500);
  const kinds = (next.timeline ?? []).map((b) => b.kind);
  assert.deepEqual(kinds, ["reasoning", "text", "exchange", "reasoning", "text"]);
  assert.equal((next.timeline?.[1] as { text: string }).text, "Round 1 text.");
  assert.equal((next.timeline?.[4] as { text: string }).text, "Round 2 cleaned");
});

test("sanitizePersistedTimeline preserves newest tail blocks above 400 cap", () => {
  const rawBlocks = Array.from({ length: 450 }, (_, idx) => ({
    kind: "text",
    id: `m:t${idx}`,
    text: `block-${idx}`,
  }));
  const cleaned = sanitizePersistedTimeline(rawBlocks);
  assert.ok(cleaned);
  assert.equal(cleaned.length, 400);
  assert.equal((cleaned[0] as { text: string }).text, "block-50");
  assert.equal((cleaned[cleaned.length - 1] as { text: string }).text, "block-449");
});

test("getPendingApprovalForThread and deriveLiveTurnPhase surface nested child sub-agent approvals (cycle-safe)", () => {
  const childApprovalCard: ToolCallCard = {
    id: "tc-child-1",
    toolName: "pty_exec",
    summary: "Run exploit script",
    status: "awaiting-approval",
    approvalId: "appr-99",
  };
  const parent: AgentThread = {
    id: "t-parent",
    title: "Coordinator",
    createdAt: "2026-12-17T00:00:00Z",
    config: makeBaseConfig(),
    contextTokens: 0,
    maxContextTokens: 131072,
    messages: [
      { id: "u1", role: "user", timestamp: "12:00", content: "audit" },
      {
        id: "a1",
        role: "assistant",
        timestamp: "12:00",
        content: "",
        toolCalls: [
          {
            id: "tc-spawn",
            toolName: "spawn_subagent_task",
            summary: "Child worker",
            status: "running",
            subThreadId: "t-child",
          },
        ],
      },
    ],
  };
  const child: AgentThread = {
    id: "t-child",
    title: "Child Worker",
    parentThreadId: "t-parent",
    createdAt: "2026-12-17T00:00:01Z",
    config: makeBaseConfig(),
    contextTokens: 0,
    maxContextTokens: 131072,
    messages: [
      {
        id: "ca1",
        role: "assistant",
        timestamp: "12:00",
        content: "",
        toolCalls: [childApprovalCard],
      },
    ],
  };

  const match = getPendingApprovalForThread("t-parent", [parent, child]);
  assert.ok(match);
  assert.equal(match.threadId, "t-child");
  assert.equal(match.isDescendant, true);
  assert.equal(match.toolCall.approvalId, "appr-99");

  const phase = deriveLiveTurnPhase(parent, [parent, child]);
  assert.equal(phase.tone, "warn");
  assert.match(phase.label, /Sub-agent approval · pty_exec/);
});

test("extractBlockedScopeHost, canCompactThread, and parseFileReferenceToken image extensions", () => {
  assert.equal(
    extractBlockedScopeHost({
      id: "tc1",
      toolName: "http_send_request",
      summary: "Blocked by scope rules",
      status: "blocked",
      outputPreview: "Out-of-scope target https://api.staging.internal:8443/v1/login",
    }),
    "api.staging.internal:8443"
  );
  assert.equal(
    extractBlockedScopeHost({
      id: "tc2",
      toolName: "http_send_request",
      summary: "HTTP 200 OK",
      status: "success",
      outputPreview: "https://example.com",
    }),
    null
  );

  const mkThread = (count: number): AgentThread => ({
    id: `t-${count}`,
    title: "T",
    createdAt: "2026-12-17T00:00:00Z",
    config: makeBaseConfig(),
    contextTokens: 0,
    maxContextTokens: 131072,
    messages: Array.from({ length: count }, (_, i) => ({
      id: `m-${i}`,
      role: i % 2 === 0 ? "user" : "assistant",
      timestamp: "12:00",
      content: "hi",
    })),
  });
  assert.equal(canCompactThread(mkThread(1)), false);
  assert.equal(canCompactThread(mkThread(2)), true);

  assert.equal(parseFileReferenceToken("evidence/proof.png")?.path, "evidence/proof.png");
  assert.equal(parseFileReferenceToken("shot.webp")?.path, "shot.webp");
});

test("mergeCustomOverridesIntoPalette updates Monaco and xterm theme colors cleanly", () => {
  const merged = mergeCustomOverridesIntoPalette(THEMES["carbon-obsidian"], {
    "--bg-canvas": "#121318",
    "--accent-gold": "#FFAA22",
    "--ink-primary": "#F0F4F8",
  });
  const monaco = buildMonacoTheme(merged);
  const xterm = buildXtermTheme(merged);
  assert.equal(monaco.colors["editor.background"], "#121318");
  assert.equal(monaco.colors["editorCursor.foreground"], "#FFAA22");
  assert.equal(xterm.cursor, "#FFAA22");
  assert.equal(xterm.foreground, "#F0F4F8");

  // Negative security check (M2-H3): forbid parenthesis breakout / url() CSS beacons & non-allowlisted vars
  const sanitized = sanitizeSafeCustomThemeOverrides({
    "--bg-canvas": "rgb(0,0,0) url(https://attacker.tld/beacon.png)",
    "--bg-surface": "rgba(18, 19, 24, 0.95)",
    "--accent-gold": "hsl(45deg, 90%, 55%)",
    "--evil-var": "#112233",
    "--ink-primary": "#FFFFFF",
  });
  assert.deepEqual(sanitized, {
    "--bg-surface": "rgba(18, 19, 24, 0.95)",
    "--accent-gold": "hsl(45deg, 90%, 55%)",
    "--ink-primary": "#FFFFFF",
  });
});

test("sanitizeHydratedSnapshot preserves subagent read-only, fallback metadata, truncation metadata, and compaction flags", () => {
  const rawThreads = [
    {
      id: "t-sub",
      title: "Subagent",
      createdAt: "2026-12-17T00:00:00Z",
      parentThreadId: "t-main",
      subagentReadOnly: true,
      subagentDepth: 1,
      lastCompactionNotice: "Auto-compacted 90k → 30k tok",
      config: makeBaseConfig(),
      messages: [
        {
          id: "m-compact",
          role: "assistant",
          timestamp: "12:01",
          isCompactionBriefing: true,
          content: "Briefing",
          toolCalls: [
            {
              id: "tc-1",
              toolName: "spawn_subagent_task",
              summary: "Delegated audit",
              status: "success",
              outputPreview: "short...",
              outputTruncated: true,
              outputTotalChars: 9800,
              requestedModelId: "kimi-k2",
              fallbackReason: "model unavailable",
            },
          ],
        },
      ],
    },
  ];
  const res = sanitizeHydratedSnapshot(
    {
      scopeRulesJson: "[]",
      findingsJson: "[]",
      threadsJson: JSON.stringify(rawThreads),
      httpRecordsJson: "[]",
    },
    { createDefaultConfig: makeBaseConfig }
  );
  assert.ok(res.threads && res.threads.length === 1);
  const thr = res.threads[0];
  assert.equal(thr.subagentReadOnly, true);
  assert.equal(thr.subagentDepth, 1);
  assert.equal(thr.lastCompactionNotice, "Auto-compacted 90k → 30k tok");
  assert.equal(thr.messages[0].isCompactionBriefing, true);
  const tc = thr.messages[0].toolCalls?.[0];
  assert.ok(tc);
  assert.equal(tc.outputTruncated, true);
  assert.equal(tc.outputTotalChars, 9800);
  assert.equal(tc.requestedModelId, "kimi-k2");
  assert.equal(tc.fallbackReason, "model unavailable");
});

test("searchSwarmSession indexes timeline peer exchange blocks across lanes and coordinator", () => {
  const session: SwarmSession = {
    id: "sw-1",
    title: "Audit Swarm",
    objective: "Audit auth",
    status: "running",
    createdAt: "2026-12-17T00:00:00Z",
    providerId: "lyber",
    modelId: "test-model",
    wireFormat: "openai-chat",
    laneCountRequested: 1,
    readOnlyLanes: true,
    coordinatorThreadId: "t-coord",
    objectiveNodeId: "n0",
    plannerNodeId: "n1",
    lanes: [
      {
        id: "l1",
        index: 1,
        title: "Auth Lane",
        focus: "JWT",
        instruction: "Inspect JWT",
        threadId: "t-l1",
        nodeId: "n2",
        readOnly: true,
        status: "running",
      },
    ],
  };
  const threads: AgentThread[] = [
    {
      id: "t-coord",
      title: "Coordinator",
      createdAt: "2026-12-17T00:00:00Z",
      config: makeBaseConfig(),
      contextTokens: 0,
      maxContextTokens: 131072,
      messages: [],
    },
    {
      id: "t-l1",
      title: "Auth Lane",
      createdAt: "2026-12-17T00:00:00Z",
      config: makeBaseConfig(),
      contextTokens: 0,
      maxContextTokens: 131072,
      messages: [
        {
          id: "m-l1",
          role: "assistant",
          timestamp: "12:00",
          content: "Scanning...",
          timeline: [
            {
              kind: "exchange",
              id: "ex-jwt",
              direction: "received",
              peerLabel: "Sibling Lane",
              topic: "finding",
              title: "JWT secret leak",
              content: "Found hardcoded HMAC_SECRET_ALPHA in config.rs",
              deliveredLive: true,
            },
          ],
        },
      ],
    },
  ];
  const result = searchSwarmSession(session, threads, "HMAC_SECRET_ALPHA");
  assert.equal(result.matchingThreadIds.has("t-l1"), true);
  assert.ok(result.totalHits >= 1);
});
