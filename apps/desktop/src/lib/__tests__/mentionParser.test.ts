// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import assert from "node:assert/strict";
import test from "node:test";
import { extractActiveMention, removeMentionToken } from "@/lib/mentionParser";
import { deriveLiveTurnPhase, formatElapsedMs } from "@/lib/agentTelemetry";
import { formatAsCurl } from "@/lib/httpExport";
import { decodeMonacoModelPath, pathsEqualCrossPlatform, relativeToRoot } from "@/lib/pathUtils";
import { buildInlineSastIgnoreComment, buildSastIgnoreEdit } from "@/lib/sastQuickFix";
import type { AgentThread } from "@abliterated/contracts";

test("extractActiveMention detects valid inline @mentions and rejects emails/mid-word @", () => {
  assert.deepEqual(extractActiveMention("@", 1), { start: 0, end: 1, query: "" });
  assert.deepEqual(extractActiveMention("@auth", 5), { start: 0, end: 5, query: "auth" });
  assert.deepEqual(extractActiveMention("Inspect @src/app.ts please", 19), {
    start: 8,
    end: 19,
    query: "src/app.ts",
  });
  assert.deepEqual(extractActiveMention("Check (@git-diff", 16), {
    start: 7,
    end: 16,
    query: "git-diff",
  });

  // Must NOT trigger on email addresses or after spaces
  assert.equal(extractActiveMention("alice@example.com", 17), null);
  assert.equal(extractActiveMention("email user@corp.io now", 18), null);
  assert.equal(extractActiveMention("@auth done", 10), null);
  assert.equal(extractActiveMention("", 0), null);
});

test("removeMentionToken strips @query cleanly without leaving double spaces", () => {
  assert.deepEqual(removeMentionToken("@auth check login", 0, 5), {
    nextText: "check login",
    nextCursor: 0,
  });
  assert.deepEqual(removeMentionToken("Audit @src/api.ts for SQLi", 6, 17), {
    nextText: "Audit for SQLi",
    nextCursor: 6,
  });
  assert.deepEqual(removeMentionToken("Inspect @git", 8, 12), {
    nextText: "Inspect ",
    nextCursor: 8,
  });
});

test("deriveLiveTurnPhase classifies connecting, reasoning, tools, approvals, and drafting", () => {
  const mkThread = (messages: AgentThread["messages"]): Pick<AgentThread, "messages"> => ({ messages });

  assert.equal(deriveLiveTurnPhase(mkThread([])).label, "Connecting to model");

  assert.equal(
    deriveLiveTurnPhase(
      mkThread([
        {
          id: "m1",
          role: "assistant",
          timestamp: "2026-01-01T00:00:00Z",
          content: "",
          reasoningTrace: "Checking routes...",
        },
      ])
    ).label,
    "Reasoning"
  );

  const singleTool = deriveLiveTurnPhase(
    mkThread([
      {
        id: "m2",
        role: "assistant",
        timestamp: "2026-01-01T00:00:00Z",
        content: "",
        toolCalls: [{ id: "tc1", toolName: "find_references", summary: "auth", status: "running" }],
      },
    ])
  );
  assert.equal(singleTool.label, "Tool · find_references");
  assert.equal(singleTool.activeToolCount, 1);

  const parallelTools = deriveLiveTurnPhase(
    mkThread([
      {
        id: "m3",
        role: "assistant",
        timestamp: "2026-01-01T00:00:00Z",
        content: "",
        toolCalls: [
          { id: "tc1", toolName: "read_file", summary: "a.ts", status: "running" },
          { id: "tc2", toolName: "search_workspace", summary: "b", status: "running" },
        ],
      },
    ])
  );
  assert.equal(parallelTools.label, "Running 2 tools in parallel");
  assert.equal(parallelTools.activeToolCount, 2);

  const approval = deriveLiveTurnPhase(
    mkThread([
      {
        id: "m4",
        role: "assistant",
        timestamp: "2026-01-01T00:00:00Z",
        content: "",
        toolCalls: [
          { id: "tc1", toolName: "patch_file", summary: "src/app.ts", status: "awaiting-approval" },
        ],
      },
    ])
  );
  assert.equal(approval.tone, "warn");
  assert.equal(approval.label, "Awaiting approval · patch_file");

  assert.equal(
    deriveLiveTurnPhase(
      mkThread([
        {
          id: "m5",
          role: "assistant",
          timestamp: "2026-01-01T00:00:00Z",
          content: "Here is the summary",
        },
      ])
    ).label,
    "Drafting response"
  );
});

test("formatElapsedMs renders sub-minute and multi-minute durations cleanly", () => {
  assert.equal(formatElapsedMs(0), "0.0s");
  assert.equal(formatElapsedMs(1420), "1.4s");
  assert.equal(formatElapsedMs(65_000), "1m 05s");
  assert.equal(formatElapsedMs(-5), "0.0s");
});

test("relativeToRoot normalizes Windows separators, verbatim prefixes, and drive case", () => {
  assert.equal(relativeToRoot("/Users/dev/repo", "/Users/dev/repo/src/app.ts"), "src/app.ts");
  assert.equal(relativeToRoot("C:\\Repo\\App", "c:/repo/app/src/index.ts"), "src/index.ts");
  assert.equal(relativeToRoot("\\\\?\\C:\\Repo", "C:\\Repo\\a\\b.rs"), "a\\b.rs");
  assert.equal(relativeToRoot("/Users/dev/repo", "/Users/dev/other/x.ts"), "/Users/dev/other/x.ts");
});

test("decodeMonacoModelPath and pathsEqualCrossPlatform handle spaces (%20) and Windows paths", () => {
  assert.equal(decodeMonacoModelPath("/Users/dev/My%20Project/src/app.ts"), "/Users/dev/My Project/src/app.ts");
  assert.equal(decodeMonacoModelPath("/C:/My%20Repo/src/a.ts"), "C:/My Repo/src/a.ts");
  assert.equal(pathsEqualCrossPlatform("C:\\My Repo\\src\\a.ts", "c:/my repo/src/a.ts"), true);
  assert.equal(
    pathsEqualCrossPlatform("/Users/dev/My Project/a.ts", decodeMonacoModelPath("/Users/dev/My%20Project/a.ts")),
    true
  );
  assert.equal(pathsEqualCrossPlatform("/Users/dev/a.ts", "/Users/dev/b.ts"), false);
});

test("formatAsCurl terminates options with -- and strips CR/LF from headers and URL", () => {
  const curl = formatAsCurl(
    "POST",
    "-K /etc/passwd\r\nhttps://example.local",
    { "X-Test\r\nInjected": "val\nue" },
    '{"ok":true}'
  );
  assert.ok(curl.includes(" -- '-K /etc/passwdhttps://example.local'"));
  assert.equal(curl.includes("\n"), false);
  assert.equal(curl.includes("\r"), false);
});

test("buildInlineSastIgnoreComment chooses language-appropriate comments and validates rule IDs", () => {
  assert.equal(buildInlineSastIgnoreComment("typescript", "src/a.ts", "SEC-004"), " // abliterated-ignore: SEC-004");
  assert.equal(buildInlineSastIgnoreComment("python", "app.py", "SEC-009"), "  # abliterated-ignore: SEC-009");
  assert.equal(buildInlineSastIgnoreComment("plaintext", "/repo/Cargo.toml", "SEC-001"), "  # abliterated-ignore: SEC-001");
  assert.equal(buildInlineSastIgnoreComment("plaintext", "/repo/Dockerfile", "SEC-001"), "  # abliterated-ignore: SEC-001");
  assert.equal(buildInlineSastIgnoreComment("plaintext", "/repo/Dockerfile.prod", "SEC-041"), "  # abliterated-ignore: SEC-041");
  assert.equal(buildInlineSastIgnoreComment("plaintext", "/repo/Containerfile.dev", "SEC-041"), "  # abliterated-ignore: SEC-041");
  assert.equal(buildInlineSastIgnoreComment("plaintext", "/repo/infra/main.tf", "SEC-042"), "  # abliterated-ignore: SEC-042");
  // Dockerfiles / Containerfiles use above-line suppression to avoid breaking docker build syntax
  assert.deepEqual(buildSastIgnoreEdit("plaintext", "/repo/Dockerfile.prod", "SEC-041", "  FROM node:latest"), {
    placement: "above",
    text: "  # abliterated-ignore: SEC-041\n",
  });
  assert.deepEqual(buildSastIgnoreEdit("dockerfile", "/repo/Containerfile", "SEC-030", "USER root"), {
    placement: "above",
    text: "# abliterated-ignore: SEC-030\n",
  });
  assert.deepEqual(buildSastIgnoreEdit("plaintext", "/repo/infra/main.tf", "SEC-042", "acl = \"public-read\""), {
    placement: "inline",
    text: "  # abliterated-ignore: SEC-042",
  });
  assert.equal(buildInlineSastIgnoreComment("html", "index.html", "SEC-005"), " <!-- abliterated-ignore: SEC-005 -->");
  assert.equal(buildInlineSastIgnoreComment("css", "a.css", "SEC-001"), " /* abliterated-ignore: SEC-001 */");
  assert.equal(buildInlineSastIgnoreComment("sql", "q.sql", "SEC-008"), " -- abliterated-ignore: SEC-008");
  assert.equal(buildInlineSastIgnoreComment("typescript", "a.ts", "SEC-001\nmalicious"), null);
  assert.equal(buildInlineSastIgnoreComment("typescript", "a.ts", ""), null);
});
