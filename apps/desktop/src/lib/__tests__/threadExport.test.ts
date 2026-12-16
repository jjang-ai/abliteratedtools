// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentConfig, AgentThread } from "@abliterated/contracts";
import { isVirtualDiffPath } from "../pathUtils";
import {
  buildThreadDiffDocument,
  exportThreadToJson,
  exportThreadToMarkdown,
} from "../threadExport";
import {
  SEARCH_SCOPE_PRESETS,
  detectActiveSearchPreset,
  pushSearchHistory,
  validateSearchRegex,
} from "../searchPresets";

function makeConfig(overrides: Partial<AgentConfig> = {}): AgentConfig {
  return {
    orchestrationMode: "direct",
    engine: "native-api",
    provider: "lyber",
    wireFormat: "openai-chat",
    modelId: "live-model-alpha",
    customModelOverride: "",
    reasoningEffort: "high",
    thinkingTokenBudget: null,
    persona: "code-auditor",
    policy: "auto-in-scope",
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
    ...overrides,
  };
}

function makeThread(overrides: Partial<AgentThread> = {}): AgentThread {
  return {
    id: "thr-alpha",
    title: "Audit [pwn](https://evil.test)\r# Fake | <script>",
    createdAt: "2026-01-01T00:00:00.000Z",
    pinned: true,
    config: makeConfig(),
    contextTokens: 3200,
    maxContextTokens: 131072,
    compactionCount: 1,
    messages: [
      {
        id: "m1",
        role: "user",
        timestamp: "10:00) ![b](https://evil.test/p.png) <img src=x>",
        content: "Review `src/auth.ts` for token bypasses.",
        contextChips: [{ id: "c1", kind: "file", label: "src/auth.ts", detail: "L1-L40" }],
      },
      {
        id: "m2",
        role: "assistant",
        timestamp: "10:01",
        providerUsed: "lyber",
        modelUsed: "live-model-alpha",
        reasoningEffortUsed: "high",
        reasoningTrace: "Checking ```triple``` fence inside trace\n![](https://evil.test/beacon.png)",
        content: "Found check.\n```\n![img](https://evil.test/track.gif)\n```",
        tokensUsed: 1500,
        promptTokens: 1000,
        completionTokens: 500,
        cachedTokens: 600,
        ttftMs: 420,
        tokensPerSec: 65.4,
        toolCalls: [
          {
            id: "tc1",
            toolName: "fs_read_file",
            status: "success",
            scopeStatus: "local",
            summary: "Read src/auth.ts | [link](x)\r\nnext",
            durationMs: 14,
            filePath: "/workspace/src/auth.ts",
          },
        ],
      },
    ],
    ...overrides,
  };
}

test("isVirtualDiffPath recognizes thread-compare-* while permitting real subpaths", () => {
  assert.equal(isVirtualDiffPath("thread-compare-a-b.md"), true);
  assert.equal(isVirtualDiffPath("  THREAD-COMPARE-1-2.md "), true);
  assert.equal(isVirtualDiffPath("thread-compare-notes/diff.md"), false);
});

test("exportThreadToMarkdown escapes metadata and dynamically fences triple-backtick breakouts", () => {
  const md = exportThreadToMarkdown(makeThread(), "demo-repo");
  assert.equal(md.includes("\r"), false);
  assert.ok(md.includes("# Agent Thread — Audit \\[pwn\\](https://evil.test) # Fake \\| &lt;script&gt;"));
  assert.ok(md.includes("- **Workspace:** demo-repo"));
  assert.ok(md.includes("60% hit"));
  assert.ok(md.includes("Compacted ×1"));
  assert.ok(md.includes("## Operator *(10:00) !\\[b\\](https://evil.test/p.png) &lt;img src=x&gt;)*"));
  assert.equal(md.includes("![b](https://evil.test/p.png)"), false);
  assert.equal(md.includes("<img src=x>"), false);
  // Both reasoning trace and message content contain ``` so dynamic 4-backtick fences must wrap them
  assert.ok(md.includes("````text\nChecking ```triple```"));
  assert.ok(md.includes("````markdown\nFound check."));
  assert.ok(md.includes("- `fs_read_file` [success] (14ms): Read src/auth.ts \\| \\[link\\](x) next"));
});

test("exportThreadToJson and buildThreadDiffDocument produce structured, comparable artifacts", () => {
  const thread = makeThread({ title: "Branch B" });
  const parsed = JSON.parse(exportThreadToJson(thread, "demo-repo")) as {
    schemaVersion: string;
    workspaceName: string;
    telemetry: { turns: number; totalTokens: number; cacheHitPct: number | null; toolCallsCount: number };
    messages: Array<{ role: string; toolCalls: Array<{ toolName: string }> }>;
  };
  assert.equal(parsed.schemaVersion, "1.0");
  assert.equal(parsed.workspaceName, "demo-repo");
  assert.equal(parsed.telemetry.turns, 1);
  assert.equal(parsed.telemetry.totalTokens, 1500);
  assert.equal(parsed.telemetry.cacheHitPct, 60);
  assert.equal(parsed.telemetry.toolCallsCount, 1);
  assert.equal(parsed.messages.length, 2);
  assert.equal(parsed.messages[1].toolCalls[0].toolName, "fs_read_file");

  const diffDoc = buildThreadDiffDocument(thread);
  assert.ok(diffDoc.includes("# Thread: Branch B"));
  assert.ok(diffDoc.includes("--- Turn 1 · Operator ---"));
  assert.ok(diffDoc.includes("--- Turn 1 · Agent (live-model-alpha) ---"));
  assert.ok(diffDoc.includes("- fs_read_file [success]:"));

  const emptyDoc = buildThreadDiffDocument(makeThread({ messages: [] }));
  assert.ok(emptyDoc.includes("(No messages in this thread yet.)"));
});

test("searchPresets detects active globs, validates Rust/JS regexes, and tracks bounded history", () => {
  const codePreset = SEARCH_SCOPE_PRESETS.find((p) => p.id === "code")!;
  const configPreset = SEARCH_SCOPE_PRESETS.find((p) => p.id === "config")!;
  assert.equal(detectActiveSearchPreset("", ""), "all");
  assert.equal(detectActiveSearchPreset(codePreset.includeGlob, codePreset.excludeGlob), "code");
  assert.equal(detectActiveSearchPreset("*.rs", ""), null);
  assert.equal(configPreset.includeGlob.includes(".env"), false);

  assert.equal(validateSearchRegex("[unclosed", false), null);
  assert.equal(validateSearchRegex("foo|bar\\d+", true), null);
  assert.equal(validateSearchRegex("(?i)auth_token", true), null);
  assert.equal(validateSearchRegex("(?im-s)^export\\s+const", true), null);
  assert.equal(validateSearchRegex("(?i:token)", true), null);
  assert.equal(validateSearchRegex("foo(?i)bar", true), null);
  assert.equal(validateSearchRegex("(?P<id>\\d+)", true), null);
  assert.equal(validateSearchRegex("(?R)^line$", true), null);
  assert.equal(validateSearchRegex("[(?i)]+auth", true), null);
  assert.ok(validateSearchRegex("(?-)", true));
  assert.ok(validateSearchRegex("(?-:foo)", true));
  assert.ok(validateSearchRegex("(?P<1bad>\\d+)", true));
  assert.ok(validateSearchRegex("[unclosed", true));
  assert.ok(validateSearchRegex("a".repeat(1001), true));

  let hist: string[] = [];
  for (let i = 1; i <= 10; i += 1) {
    hist = pushSearchHistory(hist, `q${i}`, 5);
  }
  assert.deepEqual(hist, ["q10", "q9", "q8", "q7", "q6"]);
  hist = pushSearchHistory(hist, "  q7  ", 5);
  assert.deepEqual(hist, ["q7", "q10", "q9", "q8", "q6"]);
  assert.deepEqual(pushSearchHistory(hist, "   ", 5), hist);
});
