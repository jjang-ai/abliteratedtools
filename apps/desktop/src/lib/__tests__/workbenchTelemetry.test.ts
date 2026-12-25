// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentThread } from "@abliterated/contracts";
import { buildUnifiedDiffPatch, sanitizeUnifiedDiffPath } from "@/lib/diffStats";
import {
  buildDiagnosticsSnapshotJson,
  computeWorkbenchTelemetry,
  sortModelTelemetry,
} from "@/lib/workbenchTelemetry";

test("sanitizeUnifiedDiffPath strips control chars, traversal, and verbatim prefixes", () => {
  assert.equal(sanitizeUnifiedDiffPath(null), "untitled");
  assert.equal(sanitizeUnifiedDiffPath(""), "untitled");
  assert.equal(
    sanitizeUnifiedDiffPath("src/app.ts\n+++ b/evil.ts\r\n"),
    "src/app.ts+++ b/evil.ts"
  );
  assert.equal(sanitizeUnifiedDiffPath("\\\\?\\C:\\repo\\..\\..\\src\\main.rs"), "repo/src/main.rs");
  assert.equal(sanitizeUnifiedDiffPath("\\\\?\\UNC\\server\\share\\dir\\file.ts"), "server/share/dir/file.ts");
  assert.equal(sanitizeUnifiedDiffPath("../../etc/passwd"), "etc/passwd");

  const longEmojiPath = `${"🔒/".repeat(80)}tail.ts`;
  const sanitized = sanitizeUnifiedDiffPath(longEmojiPath);
  assert.ok(new TextEncoder().encode(sanitized).length <= 240);
  assert.ok(sanitized.endsWith("tail.ts"));
  assert.equal(sanitized.startsWith("/"), false);

  // segment-wise truncation must never slice "a.." into "../" traversal
  const traversalSliceTrap = `${"x".repeat(30)}/a../${"sub/".repeat(55)}target.ts`;
  const safeTrap = sanitizeUnifiedDiffPath(traversalSliceTrap);
  assert.ok(new TextEncoder().encode(safeTrap).length <= 240);
  assert.equal(safeTrap.startsWith("/"), false);
  assert.equal(safeTrap.split("/").includes(".."), false);
  assert.ok(safeTrap.endsWith("target.ts"));
});

test("buildUnifiedDiffPatch generates multi-hunk, create/delete, and no-EOL patches cleanly", () => {
  // Identical (including CRLF vs LF normalization)
  const same = buildUnifiedDiffPatch("a\r\nb\r\n", "a\nb\n", "src/a.ts");
  assert.equal(same.patch, "");
  assert.equal(same.hunkCount, 0);

  // Pure creation & pure deletion
  const created = buildUnifiedDiffPatch("", "line1\nline2\n", "src/new.ts");
  assert.equal(created.hunkCount, 1);
  assert.equal(created.added, 2);
  assert.equal(created.removed, 0);
  assert.equal(created.patch, "--- /dev/null\n+++ b/src/new.ts\n@@ -0,0 +1,2 @@\n+line1\n+line2\n");

  const deleted = buildUnifiedDiffPatch("line1\nline2\n", "", "src/old.ts");
  assert.equal(deleted.hunkCount, 1);
  assert.equal(deleted.added, 0);
  assert.equal(deleted.removed, 2);
  assert.equal(deleted.patch, "--- a/src/old.ts\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-line1\n-line2\n");

  // Two distinct hunks separated by > 2*contextLines
  const origLines = Array.from({ length: 20 }, (_, i) => `L${i + 1}`);
  const modLines = origLines.slice();
  modLines[1] = "L2_MOD";
  modLines[18] = "L19_MOD";
  const multi = buildUnifiedDiffPatch(`${origLines.join("\n")}\n`, `${modLines.join("\n")}\n`, "src/multi.ts", {
    contextLines: 2,
  });
  assert.equal(multi.hunkCount, 2);
  assert.equal(multi.added, 2);
  assert.equal(multi.removed, 2);
  assert.ok(multi.patch.includes("@@ -1,4 +1,4 @@"));
  assert.ok(multi.patch.includes("@@ -17,4 +17,4 @@"));

  // Pure trailing newline removal
  const noEol = buildUnifiedDiffPatch("alpha\nbeta\n", "alpha\nbeta", "src/eol.ts");
  assert.equal(noEol.hunkCount, 1);
  assert.ok(noEol.patch.includes("-beta\n+beta\n\\ No newline at end of file"));

  // Appending after a line that lacked trailing newline
  const appendAfterNoEol = buildUnifiedDiffPatch("x\ny", "x\ny\nz", "src/append.ts");
  assert.equal(appendAfterNoEol.hunkCount, 1);
  assert.ok(appendAfterNoEol.patch.includes("-y\n\\ No newline at end of file\n+y\n+z\n\\ No newline at end of file"));

  // Truncating leaving no trailing newline
  const truncToNoEol = buildUnifiedDiffPatch("x\ny\nz\n", "x\ny", "src/trunc.ts");
  assert.equal(truncToNoEol.hunkCount, 1);
  assert.ok(truncToNoEol.patch.includes("-y\n-z\n+y\n\\ No newline at end of file"));

  // earlier edit + trailing newline removed AND earlier edit + trailing newline added
  const earlierAndDropEol = buildUnifiedDiffPatch("a\nb\nc\n", "a_mod\nb\nc", "src/both1.ts");
  assert.equal(earlierAndDropEol.hunkCount, 1);
  assert.ok(earlierAndDropEol.patch.includes("-a\n+a_mod\n b\n-c\n+c\n\\ No newline at end of file"));

  const earlierAndAddEol = buildUnifiedDiffPatch("a\nb\nc", "a_mod\nb\nc\n", "src/both2.ts");
  assert.equal(earlierAndAddEol.hunkCount, 1);
  assert.ok(earlierAndAddEol.patch.includes("-a\n+a_mod\n b\n-c\n\\ No newline at end of file\n+c\n"));

  // earlier edit far from EOF (> contextLines) + trailing newline change yields 2 distinct hunks
  const farOrig = "L1\nL2\nL3\nL4\nL5\nL6\nL7\nL8\nL9\nL10\n";
  const farMod = "L1_MOD\nL2\nL3\nL4\nL5\nL6\nL7\nL8\nL9\nL10";
  const farBoth = buildUnifiedDiffPatch(farOrig, farMod, "src/far.ts", { contextLines: 1 });
  assert.equal(farBoth.hunkCount, 2);
  assert.ok(farBoth.patch.includes("-L10\n+L10\n\\ No newline at end of file"));

  // strict UTF-8 maxBytes cap preserves exact @@ counts on partial first hunk + strips NUL
  const bigOrig = Array.from({ length: 120 }, (_, i) => `old_${i}_${"a".repeat(30)}\u0000`).join("\n") + "\n";
  const bigMod = Array.from({ length: 120 }, (_, i) => `new_${i}_${"b".repeat(30)}`).join("\n") + "\n";
  const capped = buildUnifiedDiffPatch(bigOrig, bigMod, "src/big.ts", { maxBytes: 1200 });
  assert.equal(capped.truncated, true);
  assert.equal(capped.hunkCount, 1);
  assert.ok(capped.byteLength <= 1200);
  assert.equal(capped.patch.includes("\u0000"), false);
  const cappedHeader = capped.patch.split("\n").find((l) => l.startsWith("@@ "))!;
  const m = cappedHeader.match(/^@@ -(\d+),(\d+) \+(\d+),(\d+) @@$/);
  assert.ok(m);
  const bodyLines = capped.patch.split("\n").slice(3).filter((l) => l.length > 0 && !l.startsWith("\\ "));
  const bodyOld = bodyLines.filter((l) => l.startsWith(" ") || l.startsWith("-")).length;
  const bodyNew = bodyLines.filter((l) => l.startsWith(" ") || l.startsWith("+")).length;
  assert.equal(Number(m![2]), bodyOld);
  assert.equal(Number(m![4]), bodyNew);

  // multi-hunk stops cleanly on hunk boundary so emitted hunk remains intact
  const twoHunkOrig = Array.from({ length: 30 }, (_, i) => `row_${i}_${"p".repeat(15)}`).join("\n") + "\n";
  const twoHunkModArr = Array.from({ length: 30 }, (_, i) => `row_${i}_${"p".repeat(15)}`);
  twoHunkModArr[1] = `row_1_changed_${"q".repeat(15)}`;
  for (let i = 18; i < 29; i += 1) twoHunkModArr[i] = `row_${i}_heavy_${"r".repeat(60)}`;
  const twoHunkCapped = buildUnifiedDiffPatch(twoHunkOrig, twoHunkModArr.join("\n") + "\n", "src/two.ts", {
    contextLines: 1,
    maxBytes: 1024,
  });
  assert.equal(twoHunkCapped.truncated, true);
  assert.equal(twoHunkCapped.hunkCount, 1);
  assert.ok(twoHunkCapped.byteLength <= 1024);

  // single oversized first line exceeding maxBytes emits no dangling @@ header
  const giantLine = buildUnifiedDiffPatch(`${"x".repeat(2000)}\n`, `${"z".repeat(2000)}\n`, "src/giant.ts", {
    maxBytes: 1024,
  });
  assert.equal(giantLine.truncated, true);
  assert.equal(giantLine.hunkCount, 0);
  assert.equal(giantLine.patch, "");

  // Oversized fallback (> 550x550 changed lines) finishes cleanly without throwing
  const hugeA = Array.from({ length: 560 }, (_, i) => `a_${i}`).join("\n") + "\n";
  const hugeB = Array.from({ length: 560 }, (_, i) => `b_${i}`).join("\n") + "\n";
  const huge = buildUnifiedDiffPatch(hugeA, hugeB, "src/huge.ts");
  assert.equal(huge.hunkCount, 1);
  assert.equal(huge.added, 560);
  assert.equal(huge.removed, 560);
});

test("computeWorkbenchTelemetry aggregates per-model benchmarks and sortModelTelemetry orders cleanly", () => {
  const makeThread = (id: string, createdAt: string, modelId: string, messages: AgentThread["messages"]): AgentThread => ({
    id,
    title: `Thread ${id}`,
    createdAt,
    contextTokens: 0,
    maxContextTokens: 128_000,
    config: {
      orchestrationMode: "direct",
      engine: "native-api",
      provider: "lyber",
      wireFormat: "openai-chat",
      modelId,
      customModelOverride: "",
      reasoningEffort: "medium",
      thinkingTokenBudget: null,
      persona: "code-auditor",
      policy: "ask",
      temperature: 0.2,
      topP: 0.95,
      topK: null,
      maxTokens: 2048,
      toolChoice: "auto",
      responseFormat: "omit",
      includeStreamUsage: true,
      sendStoreFalse: true,
      preserveReasoningInHistory: true,
      maxCostMicroUsdc: null,
      chatTemplateKwargsJson: "",
      zdrEnabled: false,
      scrubWorkerEnv: true,
      quarantineTargetData: true,
      showReasoningTrace: true,
      autoCompactEnabled: true,
      autoCompactThresholdPct: 80,
      maxToolRounds: 12,
      enabledTools: {
        filesystem: true,
        git: true,
        terminal: true,
        httpWorkbench: true,
        scanners: true,
        engagementDb: true,
      },
      activeMcpServers: [],
    },
    messages,
  });

  const threads: AgentThread[] = [
    makeThread("t-1", "2026-12-15T10:00:00Z", "model-alpha", [
      {
        id: "m-1",
        role: "assistant",
        content: "ok",
        timestamp: "2026-12-15T10:01:00Z",
        providerUsed: "lyber",
        modelUsed: "model-alpha",
        promptTokens: 1000,
        cachedTokens: 800,
        completionTokens: 200,
        ttftMs: 400,
        tokensPerSec: 120,
      },
      {
        id: "m-2",
        role: "assistant",
        content: "ok2",
        timestamp: "2026-12-15T10:05:00Z",
        providerUsed: "lyber",
        modelUsed: "model-alpha",
        promptTokens: 1000,
        cachedTokens: 2000, // clamped to 1000
        completionTokens: 300,
        ttftMs: 800,
        tokensPerSec: 180,
      },
    ]),
    makeThread("t-2", "2026-12-15T11:00:00Z", "model-beta", [
      {
        id: "m-3",
        role: "assistant",
        content: "fast",
        timestamp: "2026-12-15T11:01:00Z",
        providerUsed: "custom",
        modelUsed: "model-beta",
        promptTokens: 500,
        cachedTokens: 50,
        completionTokens: 100,
        ttftMs: 250,
        tokensPerSec: 260,
      },
    ]),
    makeThread("t-3", "2026-12-15T12:00:00Z", "model-gamma", [
      {
        id: "m-4",
        role: "assistant",
        content: "no timing",
        timestamp: "2026-12-15T12:01:00Z",
        providerUsed: "lyber",
        modelUsed: "   ", // whitespace-only falls back to thread.config.modelId
        promptTokens: 0,
        completionTokens: 0,
        tokensUsed: 150,
        ttftMs: Number.NaN,
        tokensPerSec: -5,
      },
    ]),
  ];

  const summary = computeWorkbenchTelemetry(threads, [], [], {});
  assert.equal(summary.modelBreakdown.length, 3);

  const alpha = summary.modelBreakdown.find((m) => m.modelId === "model-alpha")!;
  assert.equal(alpha.turns, 2);
  assert.equal(alpha.promptTokens, 2000);
  assert.equal(alpha.cachedTokens, 1800); // 800 + clamped 1000
  assert.equal(alpha.cacheHitPct, 90);
  assert.equal(alpha.avgTtftMs, 600);
  assert.equal(alpha.p95TtftMs, 800);
  assert.equal(alpha.avgTokensPerSec, 150);
  assert.equal(alpha.latestThreadId, "t-1");

  const gamma = summary.modelBreakdown.find((m) => m.modelId === "model-gamma")!;
  assert.equal(gamma.cacheHitPct, null);
  assert.equal(gamma.avgTtftMs, null);
  assert.equal(gamma.avgTokensPerSec, null);

  // Sorting checks + immutability
  const originalOrder = summary.modelBreakdown.map((m) => m.modelId);
  assert.deepEqual(
    sortModelTelemetry(summary.modelBreakdown, "speed").map((m) => m.modelId),
    ["model-beta", "model-alpha", "model-gamma"]
  );
  assert.deepEqual(
    sortModelTelemetry(summary.modelBreakdown, "ttft").map((m) => m.modelId),
    ["model-beta", "model-alpha", "model-gamma"]
  );
  assert.deepEqual(
    sortModelTelemetry(summary.modelBreakdown, "cache").map((m) => m.modelId),
    ["model-alpha", "model-beta", "model-gamma"]
  );
  assert.deepEqual(
    sortModelTelemetry(summary.modelBreakdown, "tokens").map((m) => m.modelId),
    ["model-alpha", "model-beta", "model-gamma"]
  );
  assert.deepEqual(summary.modelBreakdown.map((m) => m.modelId), originalOrder);

  // Diagnostics snapshot includes modelBreakdown without internal latestThreadId
  const snap = JSON.parse(
    buildDiagnosticsSnapshotJson({
      workspaceName: "demo",
      engagementName: "audit",
      summary,
      sastDiagnostics: [],
      storageStats: null,
    })
  );
  assert.equal(snap.modelBreakdown.length, 3);
  assert.equal("latestThreadId" in snap.modelBreakdown[0], false);
});

test("computeWorkbenchTelemetry deduplicates mirrored subagent tokens and maps triaged/validated findings", () => {
  const baseConfig = {
    orchestrationMode: "direct" as const,
    engine: "native-api" as const,
    provider: "lyber" as const,
    wireFormat: "openai-chat" as const,
    modelId: "model-x",
    customModelOverride: "",
    reasoningEffort: "medium" as const,
    thinkingTokenBudget: null,
    persona: "code-auditor" as const,
    policy: "auto-in-scope" as const,
    temperature: 0.2,
    topP: 0.95,
    topK: null,
    maxTokens: 2048,
    toolChoice: "auto" as const,
    responseFormat: "omit" as const,
    includeStreamUsage: true,
    sendStoreFalse: false,
    preserveReasoningInHistory: true,
    maxCostMicroUsdc: null,
    chatTemplateKwargsJson: "",
    zdrEnabled: false,
    scrubWorkerEnv: true,
    quarantineTargetData: true,
    showReasoningTrace: true,
    autoCompactEnabled: true,
    autoCompactThresholdPct: 85,
    maxToolRounds: 12,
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

  const parentThread: AgentThread = {
    id: "t-parent",
    title: "Parent",
    createdAt: "2026-12-15T10:00:00Z",
    contextTokens: 0,
    maxContextTokens: 128_000,
    config: baseConfig,
    messages: [
      {
        id: "m-p1",
        role: "assistant",
        content: "delegated",
        timestamp: "2026-12-15T10:01:00Z",
        providerUsed: "lyber",
        modelUsed: "model-x",
        promptTokens: 1500, // 1000 own + 500 mirrored from child
        cachedTokens: 300,  // 200 own + 100 mirrored from child
        completionTokens: 250, // 200 own + 50 mirrored from child
        subagentPromptTokens: 500,
        subagentCachedTokens: 100,
        subagentCompletionTokens: 50,
        subagentTokensUsed: 550,
      },
    ],
  };
  const childThread: AgentThread = {
    id: "t-child",
    parentThreadId: "t-parent",
    title: "Subagent",
    createdAt: "2026-12-15T10:00:30Z",
    contextTokens: 0,
    maxContextTokens: 128_000,
    config: baseConfig,
    messages: [
      {
        id: "m-c1",
        role: "assistant",
        content: "child result",
        timestamp: "2026-12-15T10:00:50Z",
        providerUsed: "lyber",
        modelUsed: "model-x",
        promptTokens: 500,
        cachedTokens: 100,
        completionTokens: 50,
      },
    ],
  };

  // With child thread present, mirrored subagent tokens on parent are NOT double-counted
  const deduped = computeWorkbenchTelemetry(
    [parentThread, childThread],
    [],
    [
      { id: "f1", title: "A", severity: "high", cvss: 7.5, status: "triaged", description: "", sourceSinkTrace: [], poc: "", remediation: "" },
      { id: "f2", title: "B", severity: "critical", cvss: 9.1, status: "validated", description: "", sourceSinkTrace: [], poc: "", remediation: "" },
    ],
    {}
  );
  assert.equal(deduped.totalPromptTokens, 1500);
  assert.equal(deduped.totalCachedTokens, 300);
  assert.equal(deduped.totalCompletionTokens, 250);
  assert.equal(deduped.totalTokens, 1750);
  assert.deepEqual(deduped.findingsFunnel, { draft: 1, confirmed: 1, reported: 0, patched: 0, total: 2 });

  // When child thread was deleted/pruned, parent retains the full billed total (no undercounting)
  const pruned = computeWorkbenchTelemetry([parentThread], [], [], {});
  assert.equal(pruned.totalPromptTokens, 1500);
  assert.equal(pruned.totalCompletionTokens, 250);
  assert.equal(pruned.totalTokens, 1750);
});
