// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentThread } from "@abliterated/contracts";
import {
  MAX_WATERFALL_ENTRIES,
  buildToolExecutionWaterfall,
  exportToolWaterfallMarkdown,
  formatDurationCompact,
  resolveSafeToolFilePath,
} from "@/lib/toolWaterfall";

function makeThread(overrides: Partial<AgentThread> & { id: string }): AgentThread {
  return {
    title: "Thread",
    createdAt: "2026-12-15T00:00:00Z",
    contextTokens: 0,
    maxContextTokens: 128000,
    config: {
      engine: "native-api",
      orchestrationMode: "direct",
      provider: "lyber",
      wireFormat: "openai-chat",
      modelId: "test-model",
      customModelOverride: "",
      reasoningEffort: "low",
      thinkingTokenBudget: null,
      persona: "software-engineer",
      policy: "ask",
      temperature: 0.2,
      topP: 1.0,
      topK: null,
      maxTokens: 4096,
      maxToolRounds: 12,
      toolChoice: "auto",
      responseFormat: "omit",
      includeStreamUsage: true,
      sendStoreFalse: true,
      preserveReasoningInHistory: true,
      maxCostMicroUsdc: null,
      chatTemplateKwargsJson: "",
      showReasoningTrace: true,
      zdrEnabled: true,
      scrubWorkerEnv: true,
      quarantineTargetData: true,
      autoCompactEnabled: true,
      autoCompactThresholdPct: 80,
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
    messages: [],
    ...overrides,
  };
}

test("buildToolExecutionWaterfall computes staggered turn offsets, p50/p95 stats, and filters", () => {
  const direct = makeThread({
    id: "t-1",
    title: "Direct Audit",
    messages: [
      {
        id: "m-1",
        role: "assistant",
        timestamp: "10:00:01",
        modelUsed: "deepseek-v4.1-flash",
        content: "Checking files",
        toolCalls: [
          {
            id: "tc-1",
            toolName: "fs_read_file",
            summary: "Read src/app.ts",
            status: "success",
            durationMs: 20,
            filePath: "src/app.ts",
          },
          {
            id: "tc-2",
            toolName: "search_workspace",
            summary: "Search auth",
            status: "success",
            durationMs: 80,
          },
          {
            id: "tc-3",
            toolName: "fs_patch_file",
            summary: "Patch src/app.ts",
            status: "error",
            durationMs: 100,
            filePath: "src/app.ts",
            checkpointId: "chk-1",
          },
        ],
      },
    ],
  });

  const swarm = makeThread({
    id: "t-lane-1",
    title: "Lane 1 · Auth",
    swarmId: "sw-1",
    swarmLaneId: "lane-1",
    messages: [
      {
        id: "m-2",
        role: "assistant",
        timestamp: "10:00:05",
        content: "Scanning",
        toolCalls: [
          {
            id: "tc-4",
            toolName: "fs_read_file",
            summary: "Read auth.rs",
            status: "blocked",
            durationMs: 40,
          },
        ],
      },
    ],
  });

  const snap = buildToolExecutionWaterfall([direct, swarm], { sort: "recent" });
  assert.equal(snap.totalUnfilteredCalls, 4);
  assert.equal(snap.totalCalls, 4);
  assert.equal(snap.successCount, 2);
  assert.equal(snap.errorCount, 1);
  assert.equal(snap.blockedCount, 1);
  assert.equal(snap.successRatePct, 50);
  assert.equal(snap.totalDurationMs, 240);
  assert.equal(snap.maxDurationMs, 100);
  // Sorted durations: [20, 40, 80, 100] -> nearest-rank p50 = index 1 (40), p95 = index 3 (100)
  assert.equal(snap.p50Ms, 40);
  assert.equal(snap.p95Ms, 100);

  // Recent sort puts newest call first
  assert.equal(snap.entries[0].id, "tc-4");
  assert.equal(snap.entries[0].isSwarmLane, true);

  // Staggered offsets within turn m-1 (total 200ms: 20 -> 0..10%, 80 -> 10..50%, 100 -> 50..100%)
  const e1 = snap.entries.find((e) => e.id === "tc-1")!;
  const e2 = snap.entries.find((e) => e.id === "tc-2")!;
  const e3 = snap.entries.find((e) => e.id === "tc-3")!;
  assert.equal(e1.offsetPct, 0);
  assert.equal(e1.widthPct, 10);
  assert.equal(e2.offsetPct, 10);
  assert.equal(e2.widthPct, 40);
  assert.equal(e3.offsetPct, 50);
  assert.equal(e3.widthPct, 50);
  assert.ok(e3.offsetPct + e3.widthPct <= 100);

  // Slowest sort puts 100ms first
  const slowest = buildToolExecutionWaterfall([direct, swarm], { sort: "slowest" });
  assert.equal(slowest.entries[0].id, "tc-3");
  assert.equal(slowest.entries[0].globalWidthPct, 100);

  // Thread + toolName + status filters work accurately, preserving pre-statusFilter facet counts
  const errOnly = buildToolExecutionWaterfall([direct, swarm], {
    statusFilter: "error",
  });
  assert.equal(errOnly.totalCalls, 1);
  assert.equal(errOnly.statusCounts.success, 2, "pre-statusFilter OK facet count must remain 2");
  assert.equal(errOnly.statusCounts.error, 1);
  assert.equal(errOnly.statusCounts.blocked, 1);

  const filtered = buildToolExecutionWaterfall([direct, swarm], {
    threadFilter: "t-1",
    statusFilter: "error",
    toolNameFilter: "fs_patch_file",
  });
  assert.equal(filtered.totalCalls, 1);
  assert.equal(filtered.entries[0].checkpointId, "chk-1");
});

test("toolWaterfall hardens NaN/negative durations, prototype keys, 500-cap, path confinement & Markdown export", () => {
  const maliciousThread = makeThread({
    id: "t-sec",
    title: "Thread | <script>alert(1)</script>",
    messages: [
      {
        id: "m-sec",
        role: "assistant",
        timestamp: "10:01:00",
        content: "Edge cases",
        toolCalls: [
          {
            id: "tc-proto",
            toolName: "__proto__",
            summary: "Summary with | pipe & `tick` & [link](https://evil.test)\nnewline",
            status: "success",
            durationMs: Number.NaN,
          },
          {
            id: "tc-ctor",
            toolName: "constructor",
            summary: "Negative duration",
            status: "running",
            durationMs: -50,
          },
          {
            id: "tc-inf",
            toolName: "mcp`break|table",
            summary: "Infinite duration",
            status: "success",
            durationMs: Number.POSITIVE_INFINITY,
          },
        ],
      },
    ],
  });

  const snap = buildToolExecutionWaterfall([maliciousThread]);
  assert.equal(snap.totalCalls, 3);
  assert.equal(snap.totalDurationMs, 0);
  assert.equal(snap.p50Ms, null);
  assert.equal(snap.maxDurationMs, 0);
  assert.equal(Object.prototype.hasOwnProperty.call(Object.prototype, "count"), false);
  for (const e of snap.entries) {
    assert.equal(e.durationMs, null);
    assert.ok(e.offsetPct >= 0 && e.offsetPct <= 96);
    assert.ok(e.widthPct >= 2 && e.offsetPct + e.widthPct <= 100);
  }

  // OWASP-safe Markdown export neutralizes pipes, backticks (including inside code-span toolName), HTML, brackets, and newlines
  const md = exportToolWaterfallMarkdown(snap);
  assert.ok(!md.includes("<script>"), "HTML tags must be escaped");
  assert.ok(md.includes("&lt;script&gt;"));
  assert.ok(md.includes("\\|"));
  assert.ok(md.includes("\\`tick\\`"));
  assert.ok(md.includes("\\[link\\]"));
  assert.ok(md.includes("`mcp'break\\|table`"), "backtick inside toolName must not break out of CommonMark code span");

  // Cap enforcement at MAX_WATERFALL_ENTRIES
  const manyCalls = Array.from({ length: MAX_WATERFALL_ENTRIES + 25 }, (_, i) => ({
    id: `c-${i}`,
    toolName: "fs_read_file",
    summary: `Read #${i}`,
    status: "success" as const,
    durationMs: i + 1,
  }));
  const capped = buildToolExecutionWaterfall([
    makeThread({
      id: "t-many",
      messages: [{ id: "m-many", role: "assistant", timestamp: "11:00:00", content: "", toolCalls: manyCalls }],
    }),
  ]);
  assert.equal(capped.totalCalls, MAX_WATERFALL_ENTRIES + 25);
  assert.equal(capped.entries.length, MAX_WATERFALL_ENTRIES);
  assert.equal(capped.truncatedCount, 25);

  // Path confinement blocks escapes, URI schemes, and virtual diff paths
  assert.equal(resolveSafeToolFilePath("/ws/proj", "../../etc/passwd"), null);
  assert.equal(resolveSafeToolFilePath("/ws/proj", "https://evil.example/a.ts"), null);
  assert.equal(resolveSafeToolFilePath("/ws/proj", "swarm-compare-a-b.md"), null);
  assert.equal(resolveSafeToolFilePath("/ws/proj", "src/main.ts"), "/ws/proj/src/main.ts");

  // Duration formatter handles ms, seconds, minutes, and invalid inputs
  assert.equal(formatDurationCompact(null), "—");
  assert.equal(formatDurationCompact(Number.NaN), "—");
  assert.equal(formatDurationCompact(42), "42ms");
  assert.equal(formatDurationCompact(1250), "1.25s");
  assert.equal(formatDurationCompact(12_400), "12.4s");
  assert.equal(formatDurationCompact(65_000), "1m 5s");
});
