// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import assert from "node:assert/strict";
import test from "node:test";
import {
  PROVIDER_PRESETS,
  type AgentConfig,
  type AgentThread,
  type SwarmSession,
} from "@abliterated/contracts";
import { formatAsHttpie, formatAsPowerShellCurl } from "../httpExport";
import { exportThreadToJson, exportThreadToMarkdown, scrubSecretsForExport } from "../threadExport";
import { ancestorDirsWithinRoot, joinPath, relativeToRoot } from "../pathUtils";
import {
  chordFromKeyboardEvent,
  isAltGrPrintableEvent,
  isTerminalReservedChord,
} from "../keybindings";
import { computeSwarmContextStats } from "../swarmHarness";
import { matchesAbliteratedIgnore } from "../policyAndReports";
import {
  addWorkspaceTerminalSnippet,
  clearWorkspaceTerminalSnippets,
  loadWorkspaceTerminalSnippets,
} from "../terminalSnippets";
import {
  loadWorkspaceAuditReviews,
  remapWorkspaceAuditReviews,
  saveWorkspaceAuditReviewState,
} from "../auditRadar";

const SAMPLE_AGENT_CONFIG: AgentConfig = {
  orchestrationMode: "direct",
  engine: "native-api",
  provider: "lyber",
  wireFormat: "openai-chat",
  modelId: "model-a",
  customModelOverride: "",
  reasoningEffort: "medium",
  thinkingTokenBudget: null,
  persona: "offensive-operator",
  policy: "full-auto-lab",
  temperature: null,
  topP: null,
  topK: null,
  maxTokens: null,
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

function makeLocalStorageMock() {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(k: string) {
      return store.has(k) ? store.get(k)! : null;
    },
    key(i: number) {
      return Array.from(store.keys())[i] ?? null;
    },
    removeItem(k: string) {
      store.delete(k);
    },
    setItem(k: string, v: string) {
      store.set(k, String(v));
    },
  };
}

function makeKeyEvent(init: {
  key: string;
  code?: string;
  ctrlKey?: boolean;
  altKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
  altGraph?: boolean;
}): KeyboardEvent {
  return {
    key: init.key,
    code: init.code ?? "",
    ctrlKey: Boolean(init.ctrlKey),
    altKey: Boolean(init.altKey),
    metaKey: Boolean(init.metaKey),
    shiftKey: Boolean(init.shiftKey),
    getModifierState: (m: string) => Boolean(init.altGraph && m === "AltGraph"),
  } as unknown as KeyboardEvent;
}

test("PROVIDER_PRESETS includes deepseek and lmstudio with valid defaults and zero hardcoded models", () => {
  const deepseek = PROVIDER_PRESETS.find((p) => p.id === "deepseek");
  const lmstudio = PROVIDER_PRESETS.find((p) => p.id === "lmstudio");
  assert.ok(deepseek, "deepseek preset missing");
  assert.ok(lmstudio, "lmstudio preset missing");
  assert.equal(deepseek.baseUrl, "https://api.deepseek.com/v1");
  assert.equal(deepseek.defaultModel, "");
  assert.equal(lmstudio.baseUrl, "http://127.0.0.1:1234/v1");
  assert.equal(lmstudio.defaultModel, "");
  assert.deepEqual(deepseek.models, []);
  assert.deepEqual(lmstudio.models, []);
});

test("httpExport hardens HTTPie with -- terminator + @file escape and generates PowerShell curl.exe", () => {
  const httpie = formatAsHttpie(
    "POST",
    "https://target.example/api",
    {
      Authorization: "@secret-token",
      "X-Flag": "--inject",
    },
    "@etc/passwd"
  );
  assert.ok(httpie.includes(" -- "), `expected -- terminator in ${httpie}`);
  assert.ok(
    httpie.includes("\\@secret-token") || !httpie.includes("Authorization:@secret-token"),
    `expected escaped @ in header: ${httpie}`
  );
  assert.ok(httpie.includes("printf %s "), "body should be piped via stdin to prevent @file local reads");

  const ps = formatAsPowerShellCurl(
    "POST",
    "https://target.example/v1/login?a=1&b=$env:SECRET",
    { "Content-Type": "application/json", "X-Test": "a'b" },
    '{"user":"admin","pw":"$notExpanded"}'
  );
  assert.ok(ps.startsWith("curl.exe "), `expected curl.exe in PowerShell export: ${ps}`);
  assert.ok(ps.includes("a''b"), "single quotes in PowerShell single-quoted literals must be doubled");
  assert.ok(ps.includes(" -- "), "expected -- option terminator before URL");
  assert.ok(ps.includes("--data-raw '"), "single-line body should use PowerShell single-quoted literal");

  // Unicode typographic quotes are real PowerShell string delimiters and must be escaped too
  const psCurly = formatAsPowerShellCurl(
    "POST",
    "https://target.example/x\u2019;calc.exe;#",
    { "X-Test": "\u2018test\u2019" },
    "line1\n\u201d;calc.exe;#"
  );
  assert.ok(psCurly.includes("\u2019\u2019"), `expected doubled U+2019 in PowerShell URL: ${psCurly}`);
  assert.ok(psCurly.includes("\u2018\u2018"), `expected doubled U+2018 in PowerShell header: ${psCurly}`);
  assert.ok(psCurly.includes("`\u201d"), `expected backtick-escaped U+201D in multiline body: ${psCurly}`);
});

test("threadExport scrubs API keys, Bearer tokens, AWS keys, and PEM blocks from exports", () => {
  // Construct synthetic secret fixtures dynamically so repo secret scanners never see literal token patterns
  const fakeJwt = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTYifQ", "sig1234567890"].join(".");
  const fakeOpenAi = ["sk", "proj", "abcdefghijklmnopqrstuvwxyz1234567890"].join("-");
  const fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
  const fakePem = [
    "-----BEGIN RSA " + "PRIVATE KEY-----",
    "MIIEpAIBAAKCAQEA1234567890abcdef",
    "-----END RSA " + "PRIVATE KEY-----",
  ].join("\n");
  const fakeGhp = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz";
  const raw = [
    `Authorization: Bearer ${fakeJwt}`,
    `OPENAI=${fakeOpenAi}`,
    `AWS=${fakeAws}`,
    fakePem,
  ].join("\n");
  const scrubbed = scrubSecretsForExport(raw);
  assert.ok(!scrubbed.includes(fakeOpenAi.slice(0, 16)), "OpenAI key leaked");
  assert.ok(!scrubbed.includes(fakeAws), "AWS key leaked");
  assert.ok(!scrubbed.includes("MIIEpAIBAAKCAQEA"), "PEM body leaked");
  assert.ok(!scrubbed.includes(fakeJwt.slice(0, 24)), "Bearer JWT leaked");

  const thread: AgentThread = {
    id: "t-scrub",
    title: "Secret Check",
    createdAt: "2026-12-17T00:00:00.000Z",
    config: { ...SAMPLE_AGENT_CONFIG },
    contextTokens: 0,
    maxContextTokens: 128000,
    messages: [
      {
        id: "m1",
        role: "assistant",
        content: `Found token ${fakeGhp} in .env`,
        timestamp: "2026-12-17T00:00:01.000Z",
      },
    ],
  };
  const md = exportThreadToMarkdown(thread);
  const json = exportThreadToJson(thread);
  assert.ok(!md.includes(fakeGhp));
  assert.ok(!json.includes(fakeGhp));
});

test("pathUtils preserves filesystem roots (/, C:\\, UNC) across joinPath, relativeToRoot, and ancestorDirsWithinRoot", () => {
  assert.equal(joinPath("/", "etc", "hosts"), "/etc/hosts");
  assert.equal(joinPath("C:\\", "Windows", "System32"), "C:\\Windows\\System32");
  assert.equal(relativeToRoot("/", "/etc/hosts"), "etc/hosts");
  assert.equal(relativeToRoot("C:\\", "C:\\Users\\demo\\a.txt"), "Users\\demo\\a.txt");
  assert.deepEqual(ancestorDirsWithinRoot("/", "/a/b/c.txt"), ["/", "/a", "/a/b"]);
  assert.deepEqual(ancestorDirsWithinRoot("C:\\", "C:\\a\\b\\c.txt"), ["C:\\", "C:\\a", "C:\\a\\b"]);
});

test("keybindings ignores Windows AltGr printable combos and protects terminal-reserved Ctrl+\\ / Ctrl+C chords", () => {
  const altGrEv = makeKeyEvent({
    key: "@",
    code: "KeyQ",
    ctrlKey: true,
    altKey: true,
    altGraph: true,
  });
  assert.equal(isAltGrPrintableEvent(altGrEv, false), true);
  assert.equal(isAltGrPrintableEvent(altGrEv, true), false);
  assert.equal(chordFromKeyboardEvent(altGrEv), null);

  assert.equal(
    isTerminalReservedChord(makeKeyEvent({ key: "\\", code: "Backslash", ctrlKey: true }), false),
    true
  );
  assert.equal(
    isTerminalReservedChord(makeKeyEvent({ key: "c", code: "KeyC", ctrlKey: true }), false),
    true
  );
  assert.equal(
    isTerminalReservedChord(makeKeyEvent({ key: "d", code: "KeyD", ctrlKey: true }), false),
    true
  );
  assert.equal(
    isTerminalReservedChord(makeKeyEvent({ key: "p", code: "KeyP", ctrlKey: true, shiftKey: true }), false),
    false
  );
});

test("computeSwarmContextStats deducts mirrored parent subagent token rollups to eliminate 200% double-counting", () => {
  const baseCfg = { ...SAMPLE_AGENT_CONFIG };
  const threads: AgentThread[] = [
    {
      id: "coord-1",
      title: "Coordinator",
      createdAt: "2026-12-17T00:00:00.000Z",
      config: baseCfg,
      contextTokens: 5000,
      maxContextTokens: 128000,
      messages: [
        {
          id: "mc1",
          role: "assistant",
          content: "Coordinated",
          timestamp: "2026-12-17T00:00:01.000Z",
          // Coordinator own 1000 tokens + mirrored 4000 subagent tokens = 5000 on coordinator message
          tokensUsed: 5000,
          promptTokens: 4000,
          completionTokens: 1000,
          cachedTokens: 500,
          subagentTokensUsed: 4000,
          subagentPromptTokens: 3200,
          subagentCompletionTokens: 800,
          subagentCachedTokens: 400,
        },
      ],
    },
    {
      id: "lane-1",
      title: "Lane 1",
      createdAt: "2026-12-17T00:00:02.000Z",
      parentThreadId: "coord-1",
      config: baseCfg,
      contextTokens: 4000,
      maxContextTokens: 128000,
      messages: [
        {
          id: "ml1",
          role: "assistant",
          content: "Done",
          timestamp: "2026-12-17T00:00:03.000Z",
          tokensUsed: 4000,
          promptTokens: 3200,
          completionTokens: 800,
          cachedTokens: 400,
        },
      ],
    },
  ];
  const session: SwarmSession = {
    id: "sw-1",
    title: "Test Swarm",
    objective: "Audit",
    createdAt: "2026-12-17T00:00:00.000Z",
    status: "completed",
    providerId: "lyber",
    modelId: "model-a",
    wireFormat: "openai-chat",
    laneCountRequested: 1,
    readOnlyLanes: false,
    coordinatorThreadId: "coord-1",
    objectiveNodeId: "n-obj",
    plannerNodeId: "n-plan",
    lanes: [
      {
        id: "l1",
        index: 1,
        title: "Auditor",
        focus: "auth",
        instruction: "Check auth",
        threadId: "lane-1",
        nodeId: "n-lane-1",
        readOnly: false,
        status: "completed",
      },
    ],
  };

  const stats = computeSwarmContextStats(session, threads, {});
  // True total across coordinator (1000 own) + lane (4000) MUST be 5000, NOT 9000!
  assert.equal(stats.totalTokens, 5000);
  assert.equal(stats.totalPromptTokens, 4000);
  assert.equal(stats.totalCompletionTokens, 1000);
  assert.equal(stats.totalCachedTokens, 500);
  assert.equal(stats.perLane[0]?.totalTokens, 4000);
});

test("matchesAbliteratedIgnore respects path rules, globs, CWE/rule-scoped rules, and rejects traversal", () => {
  const raw = [
    "# comment",
    "vendor/",
    "*.generated.ts",
    "CWE-79:src/legacy/html.ts",
    "*:fixtures/mock.js",
    "../escape.ts",
    "/abs/path.ts",
  ].join("\n");

  assert.equal(matchesAbliteratedIgnore(raw, "vendor/lib/a.js", "CWE-89"), true);
  assert.equal(matchesAbliteratedIgnore(raw, "src/api/schema.generated.ts", "CWE-89"), true);
  assert.equal(matchesAbliteratedIgnore(raw, "src/legacy/html.ts", "CWE-79"), true);
  assert.equal(matchesAbliteratedIgnore(raw, "src/legacy/html.ts", "CWE-89"), false);
  assert.equal(matchesAbliteratedIgnore(raw, "fixtures/mock.js", "CWE-22"), true);
  assert.equal(matchesAbliteratedIgnore(raw, "src/app.ts", "CWE-79"), false);
  assert.equal(matchesAbliteratedIgnore(raw, "escape.ts", "CWE-79"), false);
});

test("clearWorkspaceTerminalSnippets and remapWorkspaceAuditReviews keep localStorage clean across delete & rename", () => {
  const prev = (globalThis as unknown as { localStorage?: Storage }).localStorage;
  (globalThis as unknown as { localStorage: Storage }).localStorage =
    makeLocalStorageMock() as unknown as Storage;
  try {
    addWorkspaceTerminalSnippet("/ws/demo", "Test", "npm test");
    assert.equal(loadWorkspaceTerminalSnippets("/ws/demo").length, 1);
    clearWorkspaceTerminalSnippets("/ws/demo");
    assert.equal(loadWorkspaceTerminalSnippets("/ws/demo").length, 0);

    saveWorkspaceAuditReviewState("/ws/demo", "auth|src/old.ts|12", "reviewed");
    saveWorkspaceAuditReviewState("/ws/demo", "auth|src/other.ts|5", "flagged");
    const remapped = remapWorkspaceAuditReviews("/ws/demo", "src/old.ts", "src/new.ts");
    assert.equal(remapped, true);
    const loaded = loadWorkspaceAuditReviews("/ws/demo");
    assert.ok(loaded["auth|src/new.ts|12"]);
    assert.equal(loaded["auth|src/old.ts|12"], undefined);
    assert.ok(loaded["auth|src/other.ts|5"]);
  } finally {
    if (prev === undefined) {
      delete (globalThis as unknown as { localStorage?: Storage }).localStorage;
    } else {
      (globalThis as unknown as { localStorage: Storage }).localStorage = prev;
    }
  }
});
