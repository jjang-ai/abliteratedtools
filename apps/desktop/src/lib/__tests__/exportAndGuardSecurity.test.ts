// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentThread, FindingItem, SastDiagnostic, SwarmSession } from "@abliterated/contracts";
import { parseStagedDiffAddedLines, scanStagedPreCommitGuard } from "@/lib/preCommitGuard";
import {
  pathsEqualCrossPlatform,
  relativeToRoot,
  resolvePathWithinRoot,
  stripWindowsVerbatimPrefix,
} from "@/lib/pathUtils";
import { computeSwarmContextStats, exportSwarmToMarkdown } from "@/lib/swarmHarness";
import { renderExecutiveAuditFallbackMarkdown } from "@/lib/policyAndReports";

test("staged line starting with '++ /dev/null' cannot blind Pre-Commit Secret Guard", () => {
  const secretToken = ["sk", "live", "9F8e7D6c5B4a3Z2y1X0wVuTsRqPoNmLk"].join("_");
  const awsKey = ["AKIA", "3Q7M8K9P2R4T6V8W"].join("");
  const diff = [
    "diff --git a/src/config.ts b/src/config.ts",
    "index 1111111..2222222 100644",
    "--- a/src/config.ts",
    "+++ b/src/config.ts",
    "@@ -1,0 +1,4 @@",
    "+++ /dev/null",
    "++ count;",
    `+const apiKey = "${secretToken}";`,
    `+const awsAccessKey = "${awsKey}";`,
  ].join("\n");

  const parsed = parseStagedDiffAddedLines(diff);
  assert.equal(parsed.length, 4);
  assert.equal(parsed[0].text, "++ /dev/null");
  assert.equal(parsed[2].line, 3);
  assert.ok(parsed[3].text.includes(awsKey));

  const report = scanStagedPreCommitGuard(
    {
      stagedFiles: ["src/config.ts"],
      diff,
      truncated: false,
    },
    "/workspace/demo"
  );
  assert.equal(report.status, "block");
  assert.ok(
    report.findings.some((f) => f.category === "secret" && f.filePath === "src/config.ts"),
    "secret below '++ /dev/null' must still be caught"
  );
});

test("Pre-Commit SAST cross-referencing matches diagnostics missing relativePath", () => {
  const ws = "/workspace/demo";
  const diag: SastDiagnostic = {
    id: "d-1",
    ruleId: "SEC-SQL-001",
    severity: "high",
    title: "Unsanitized SQL interpolation",
    remediation: "Use parameterized queries",
    cwe: "CWE-89",
    filePath: `${ws}/src/db/query.ts`,
    relativePath: "",
    lineNumber: 42,
    column: 1,
    scanner: "builtin",
    snippet: "db.query(`SELECT * FROM users WHERE id = ${id}`)",
  };

  const report = scanStagedPreCommitGuard(
    {
      stagedFiles: ["src/db/query.ts"],
      diff: "",
      truncated: false,
    },
    ws,
    [diag]
  );
  assert.equal(report.status, "block");
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].category, "sast");
  assert.equal(report.findings[0].filePath, "src/db/query.ts");
  assert.equal(report.findings[0].line, 42);
});

test("stripWindowsVerbatimPrefix and pathUtils normalize Win32 device prefixes", () => {
  assert.equal(stripWindowsVerbatimPrefix("\\\\.\\C:\\repo\\src\\a.ts"), "C:\\repo\\src\\a.ts");
  assert.equal(stripWindowsVerbatimPrefix("//./C:/repo/src/a.ts"), "C:/repo/src/a.ts");
  assert.equal(stripWindowsVerbatimPrefix("\\\\.\\UNC\\srv\\share\\a.ts"), "\\\\srv\\share\\a.ts");
  assert.equal(stripWindowsVerbatimPrefix("//./unc/srv/share/a.ts"), "//srv/share/a.ts");

  assert.equal(pathsEqualCrossPlatform("C:\\repo\\src\\a.ts", "\\\\.\\C:\\repo\\src\\a.ts"), true);
  assert.equal(relativeToRoot("C:\\repo", "\\\\.\\C:\\repo\\src\\a.ts").replace(/\\/g, "/"), "src/a.ts");
  assert.equal(resolvePathWithinRoot("C:\\repo", "\\\\.\\C:\\repo\\src\\a.ts")?.replace(/\\/g, "/"), "C:/repo/src/a.ts");
  assert.equal(resolvePathWithinRoot("C:\\repo", "\\\\.\\C:\\other\\secret.txt"), null);
});

test("Swarm & Executive Markdown exports fence untrusted output and guard non-finite CVSS", () => {
  const session: SwarmSession = {
    id: "sw-1",
    title: "Audit <script>alert(1)</script> [link](https://evil.example)",
    objective: "Inspect ![](https://beacon.example/obj.png)",
    status: "completed",
    providerId: "lyber",
    modelId: "test-model",
    wireFormat: "openai-chat",
    coordinatorThreadId: "t-coord",
    objectiveNodeId: "n-obj",
    plannerNodeId: "n-plan",
    laneCountRequested: 1,
    readOnlyLanes: true,
    createdAt: "2026-12-15T10:00:00Z",
    lanes: [
      {
        id: "l-1",
        index: 1,
        title: "Lane <img>",
        focus: "Auth",
        instruction: "Check auth",
        threadId: "t-l1",
        nodeId: "n-l1",
        readOnly: true,
        status: "completed",
      },
    ],
  };
  const threads: AgentThread[] = [
    {
      id: "t-coord",
      title: "Coord",
      createdAt: "2026-12-15T10:00:00Z",
      contextTokens: 100,
      maxContextTokens: 8192,
      compactionCount: 0,
      config: {
        engine: "native-api",
        provider: "lyber",
        wireFormat: "openai-chat",
        modelId: "test-model",
        customModelOverride: "",
        reasoningEffort: "medium",
        thinkingTokenBudget: 4096,
        persona: "code-auditor",
        policy: "ask",
        orchestrationMode: "direct",
        temperature: 0.2,
        topP: 0.95,
        topK: 0,
        maxTokens: 2048,
        toolChoice: "auto",
        responseFormat: "omit",
        maxCostMicroUsdc: null,
        maxToolRounds: 10,
        autoCompactEnabled: true,
        autoCompactThresholdPct: 82,
        preserveReasoningInHistory: true,
        includeStreamUsage: true,
        sendStoreFalse: true,
        chatTemplateKwargsJson: "",
        zdrEnabled: false,
        scrubWorkerEnv: true,
        quarantineTargetData: true,
        showReasoningTrace: true,
        enabledTools: {
          filesystem: true,
          git: true,
          terminal: false,
          httpWorkbench: false,
          scanners: true,
          engagementDb: true,
        },
        activeMcpServers: [],
      },
      messages: [
        {
          id: "m-s",
          role: "assistant",
          timestamp: "10:00",
          content: "Summary:\n```md\n![](https://beacon.example/synth.png)\n```",
        },
      ],
    },
    {
      id: "t-l1",
      title: "Lane 1",
      createdAt: "2026-12-15T10:00:00Z",
      contextTokens: 50,
      maxContextTokens: 8192,
      compactionCount: 0,
      config: {
        engine: "native-api",
        provider: "lyber",
        wireFormat: "openai-chat",
        modelId: "test-model",
        customModelOverride: "",
        reasoningEffort: "medium",
        thinkingTokenBudget: 4096,
        persona: "code-auditor",
        policy: "ask",
        orchestrationMode: "direct",
        temperature: 0.2,
        topP: 0.95,
        topK: 0,
        maxTokens: 2048,
        toolChoice: "auto",
        responseFormat: "omit",
        maxCostMicroUsdc: null,
        maxToolRounds: 10,
        autoCompactEnabled: true,
        autoCompactThresholdPct: 82,
        preserveReasoningInHistory: true,
        includeStreamUsage: true,
        sendStoreFalse: true,
        chatTemplateKwargsJson: "",
        zdrEnabled: false,
        scrubWorkerEnv: true,
        quarantineTargetData: true,
        showReasoningTrace: true,
        enabledTools: {
          filesystem: true,
          git: true,
          terminal: false,
          httpWorkbench: false,
          scanners: true,
          engagementDb: true,
        },
        activeMcpServers: [],
      },
      messages: [
        {
          id: "m-l1",
          role: "assistant",
          timestamp: "10:01",
          content: "![exfil](https://beacon.example/lane.png)\n<script>evil()</script>",
        },
      ],
    },
  ];
  const stats = computeSwarmContextStats(session, threads, {});
  const swarmMd = exportSwarmToMarkdown(session, threads, stats);
  assert.ok(swarmMd.includes("\\<script\\>"));
  assert.ok(swarmMd.includes("````markdown\nSummary:"));
  assert.ok(swarmMd.includes("```markdown\n![exfil](https://beacon.example/lane.png)"));

  const malformedFinding: FindingItem = {
    id: "F-999",
    title: "Unsafe !\\[beacon](https://evil.example) \\<img src=x>",
    severity: "high",
    status: "confirmed",
    cvss: Number.NaN,
    target: "src/app/[id]/page.tsx",
    description: "Untrusted SARIF ![](https://beacon.example/desc.png) <img src=x>",
    poc: "const x = 1;",
    remediation: "Fix with ```\n![](https://beacon.example/rem.png)\n```",
    sourceSinkTrace: [],
  };
  const execMd = renderExecutiveAuditFallbackMarkdown({
    engagementName: "Audit \\<img src=https://evil.example>",
    workspaceName: "demo",
    findings: [malformedFinding],
    diagnostics: [],
    scopeRules: [],
  });
  assert.ok(!execMd.includes("NaN"));
  assert.ok(!execMd.includes("Infinity"));
  assert.ok(/- \*\*CVSS:\*\* \d+\.\d/.test(execMd));
  // Backslashes before `<`/`[` must be doubled first so CommonMark cannot unescape them into live HTML/beacons
  assert.ok(execMd.includes("Audit \\\\\\<img src=https://evil.example\\>"));
  assert.ok(execMd.includes("!\\\\\\[beacon\\](https://evil.example) \\\\\\<img src=x\\>"));
  // Inline code spans (`Location`) must preserve literal bracketed paths without backslash corruption
  assert.ok(execMd.includes("**Location:** `src/app/[id]/page.tsx`"));
  assert.ok(execMd.includes("```text\nUntrusted SARIF ![](https://beacon.example/desc.png)"));
  assert.ok(execMd.includes("````text\nFix with ```"));
});
