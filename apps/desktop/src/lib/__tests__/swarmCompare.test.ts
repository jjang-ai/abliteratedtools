// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentConfig, AgentThread, SwarmSession } from "@abliterated/contracts";
import { computeSwarmContextStats } from "../swarmHarness";
import {
  buildSwarmDiffDocument,
  buildSwarmLaneSnapshots,
  compareSwarmLanes,
  renderSwarmComparisonMarkdown,
} from "../swarmCompare";
import { isVirtualDiffPath } from "../pathUtils";

function makeConfig(overrides: Partial<AgentConfig> = {}): AgentConfig {
  return {
    orchestrationMode: "direct",
    engine: "native-api",
    provider: "lyber",
    wireFormat: "openai-chat",
    modelId: "test-model-a",
    customModelOverride: "",
    reasoningEffort: "medium",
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
    zdrEnabled: false,
    scrubWorkerEnv: true,
    quarantineTargetData: true,
    showReasoningTrace: true,
    autoCompactEnabled: true,
    autoCompactThresholdPct: 85,
    maxToolRounds: 16,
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

function makeThread(
  id: string,
  title: string,
  messages: AgentThread["messages"],
  overrides: Partial<AgentThread> = {}
): AgentThread {
  return {
    id,
    title,
    createdAt: "2026-01-01T00:00:00.000Z",
    config: makeConfig(),
    contextTokens: 12000,
    maxContextTokens: 100000,
    compactionCount: 0,
    messages,
    ...overrides,
  };
}

function makeSession(): SwarmSession {
  return {
    id: "swarm-1",
    title: "Defensive Auth Audit",
    objective: "Audit auth & IPC boundaries",
    createdAt: "2026-01-01T00:00:00.000Z",
    status: "completed",
    providerId: "lyber",
    modelId: "test-model-a",
    wireFormat: "openai-chat",
    laneCountRequested: 2,
    readOnlyLanes: true,
    objectiveNodeId: "node-obj",
    plannerNodeId: "node-plan",
    coordinatorThreadId: "thr-coord",
    plannerTokens: 400,
    lanes: [
      {
        id: "lane-1",
        index: 1,
        title: "Auth Middleware",
        focus: "Verify session token validation",
        instruction: "Inspect auth middleware",
        threadId: "thr-l1",
        nodeId: "node-l1",
        status: "completed",
        readOnly: true,
      },
      {
        id: "lane-2",
        index: 2,
        title: "IPC Boundary",
        focus: "Check path confinement & input checks",
        instruction: "Inspect IPC handlers",
        threadId: "thr-l2",
        nodeId: "node-l2",
        status: "completed",
        readOnly: true,
      },
    ],
  };
}

test("isVirtualDiffPath identifies ephemeral virtual diff paths while allowing real workspace files", () => {
  assert.equal(isVirtualDiffPath("http-compare-1-2.http"), true);
  assert.equal(isVirtualDiffPath("swarm-compare-thr-l1-thr-l2.md"), true);
  assert.equal(isVirtualDiffPath("  SWARM-COMPARE-a-b.md  "), true);
  assert.equal(isVirtualDiffPath("swarm-compare-demo/index.ts"), false);
  assert.equal(isVirtualDiffPath("http-compare-fixtures\\req.http"), false);
  assert.equal(isVirtualDiffPath("/workspace/src/swarm-compare-notes.md"), false);
  assert.equal(isVirtualDiffPath("src/app.ts"), false);
  assert.equal(isVirtualDiffPath(null), false);
  assert.equal(isVirtualDiffPath(undefined), false);
});

test("buildSwarmLaneSnapshots confines workspace files, strips fences, and blocks traversal/external URIs", () => {
    const session = makeSession();
    const threads: AgentThread[] = [
      makeThread(
        "thr-l1",
        "Lane 1",
        [
          {
            id: "m1",
            role: "assistant",
            timestamp: "2026-01-01T00:00:10.000Z",
            content: [
              "Audited `src/auth.ts:42` and [router.ts](src/router.ts#L12).",
              "```src/inline-triple.ts``` should not swallow later citations like `src/app/[id]/page.tsx:8`.",
              "Ignored traversal `../etc/passwd`, `/etc/hosts`, `https://evil.example/a.ts`, and [bad](file://attacker.example/src/secret.ts).",
              "```ts",
              "// Code block mention should NOT be scraped as prose citation: `src/fake-in-fence.ts`",
              "```",
            ].join("\n"),
            reasoningTrace: "Checked token verifier branch.",
            promptTokens: 2000,
            completionTokens: 500,
            cachedTokens: 1000,
            tokensUsed: 2500,
            ttftMs: 400,
            tokensPerSec: 80.5,
            toolCalls: [
              {
                id: "tc1",
                toolName: "read_file",
                summary: "Read auth.ts",
                status: "success",
                scopeStatus: "in-scope",
                filePath: "/workspace/src/auth.ts",
              },
              {
                id: "tc2",
                toolName: "read_file",
                summary: "Attempt outside path",
                status: "blocked",
                scopeStatus: "out-of-scope",
                filePath: "/etc/shadow",
              },
              {
                id: "tc2b",
                toolName: "http_request",
                summary: "External URL must never become POSIX relative file ref",
                status: "success",
                scopeStatus: "in-scope",
                filePath: "https://evil.example/a.ts",
              },
              {
                id: "tc2c",
                toolName: "read_file",
                summary: "Remote file URI and virtual diff path must be blocked",
                status: "blocked",
                scopeStatus: "out-of-scope",
                filePath: "file://attacker.example/secret.ts",
              },
              {
                id: "tc2d",
                toolName: "read_file",
                summary: "Virtual diff path must be blocked",
                status: "success",
                scopeStatus: "local",
                filePath: "swarm-compare-a-b.md",
              },
            ],
          },
        ],
        { contextTokens: 25000, maxContextTokens: 100000 }
      ),
      makeThread(
        "thr-l2",
        "Lane 2",
        [
          {
            id: "m2",
            role: "assistant",
            timestamp: "2026-01-01T00:00:20.000Z",
            content: "Audited `src/auth.ts:90` and `src/ipc.ts:15`.",
            promptTokens: 4000,
            completionTokens: 1000,
            cachedTokens: 2000,
            tokensUsed: 5000,
            ttftMs: 650,
            tokensPerSec: 60.0,
            toolCalls: [
              {
                id: "tc3",
                toolName: "search_files",
                summary: "Search ipc",
                status: "success",
                scopeStatus: "in-scope",
                filePath: "/workspace/src/ipc.ts",
              },
            ],
          },
        ],
        { contextTokens: 50000, maxContextTokens: 100000 }
      ),
      makeThread(
        "thr-coord",
        "Coordinator",
        [
          {
            id: "mc",
            role: "assistant",
            timestamp: "2026-01-01T00:00:30.000Z",
            content: "Synthesis complete across `src/auth.ts`.",
            promptTokens: 1000,
            completionTokens: 250,
            tokensUsed: 1250,
          },
        ],
        { contextTokens: 8000, maxContextTokens: 100000 }
      ),
    ];

    const stats = computeSwarmContextStats(session, threads, {});
    const snaps = buildSwarmLaneSnapshots(session, threads, stats, "/workspace");

    assert.equal(snaps.length, 3);
    const [l1, l2, coord] = snaps;
    assert.equal(l1.kind, "lane");
    assert.equal(coord.kind, "coordinator");
    assert.equal(l1.cacheHitPct, 50);
    assert.equal(l1.toolCallsTotal, 5);
    assert.equal(l1.toolCallsSuccess, 3);
    assert.equal(l1.toolCallsError, 2);
    assert.deepEqual(l1.referencedFiles, ["src/app/[id]/page.tsx", "src/auth.ts", "src/inline-triple.ts", "src/router.ts"]);
    assert.deepEqual(l2.referencedFiles, ["src/auth.ts", "src/ipc.ts"]);
    assert.deepEqual(coord.referencedFiles, ["src/auth.ts"]);

    const cmp = compareSwarmLanes(l1, l2, "/workspace");
    assert.equal(cmp.sameLane, false);
    assert.equal(cmp.tokenDelta, 2500);
    assert.equal(cmp.toolDelta, -4);
    assert.equal(cmp.contextPctDelta, 25);
    assert.equal(cmp.ttftDeltaMs, 250);
    assert.equal(cmp.tokPerSecDelta, -20.5);
    assert.deepEqual(cmp.sharedFiles, ["src/auth.ts"]);
    assert.deepEqual(cmp.onlyLeftFiles, ["src/app/[id]/page.tsx", "src/inline-triple.ts", "src/router.ts"]);
    assert.deepEqual(cmp.onlyRightFiles, ["src/ipc.ts"]);
    assert.equal(cmp.overlapPct, 20);
  });

test("compareSwarmLanes matches shared workspace files case-insensitively on Windows roots", () => {
    const session = makeSession();
    const threads: AgentThread[] = [
      makeThread("thr-l1", "Lane 1", [
        {
          id: "m1",
          role: "assistant",
          timestamp: "2026-01-01T00:00:10.000Z",
          content: "Checked `src/Auth.ts:10`",
        },
      ]),
      makeThread("thr-l2", "Lane 2", [
        {
          id: "m2",
          role: "assistant",
          timestamp: "2026-01-01T00:00:20.000Z",
          content: "Checked `src\\auth.ts:22`",
        },
      ]),
    ];
    const stats = computeSwarmContextStats(session, threads, {});
    const snaps = buildSwarmLaneSnapshots(session, threads, stats, "C:\\Repo");
    const cmp = compareSwarmLanes(snaps[0], snaps[1], "C:\\Repo");
    assert.equal(cmp.sharedFiles.length, 1);
    assert.equal(cmp.onlyLeftFiles.length, 0);
    assert.equal(cmp.onlyRightFiles.length, 0);
    assert.equal(cmp.overlapPct, 100);
  });

test("renderSwarmComparisonMarkdown escapes hostile Markdown, links, and triple-backtick breakouts", () => {
    const session = makeSession();
    session.title = "Audit [pwn](https://evil.test)\r# Injected | <script>";
    session.lanes[0].title = "Lane `break`\r| Fake | [x](y)";
    const threads: AgentThread[] = [
      makeThread("thr-l1", "L1", [
        {
          id: "m1",
          role: "assistant",
          timestamp: "2026-01-01T00:00:10.000Z",
          content: "Checked `src/app/[id]/page.tsx:5`.\nOutput with fence breakout:\n```\n![beacon](https://evil.test/img.png)\n```",
          promptTokens: 100,
          completionTokens: 50,
          tokensUsed: 150,
        },
      ]),
      makeThread("thr-l2", "L2", [
        {
          id: "m2",
          role: "assistant",
          timestamp: "2026-01-01T00:00:12.000Z",
          content: "",
          promptTokens: 0,
          completionTokens: 0,
          tokensUsed: 0,
        },
      ]),
    ];

    const stats = computeSwarmContextStats(session, threads, {});
    const snaps = buildSwarmLaneSnapshots(session, threads, stats, "/workspace");
    const cmp = compareSwarmLanes(snaps[0], snaps[1], "/workspace");

    const md = renderSwarmComparisonMarkdown(session.title, cmp);
    assert.equal(md.includes("\r"), false);
    assert.ok(md.includes("\\[pwn\\](https://evil.test) # Injected \\| &lt;script&gt;"));
    assert.ok(md.includes("Lane \\`break\\` \\| Fake \\| \\[x\\](y)"));
    // Valid Next.js bracket route path inside inline code span must remain intact without backslash corruption
    assert.ok(md.includes("`src/app/[id]/page.tsx`"));
    // Dynamic fence must use 4 backticks because content contains 3-backtick fences
    assert.ok(md.includes("````text\n"));
    assert.ok(md.includes("\n````\n"));

    const diffDoc = buildSwarmDiffDocument(snaps[1]);
    assert.ok(diffDoc.includes("(No assistant output recorded yet.)"));
});
