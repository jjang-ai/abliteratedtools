// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AgentMessage } from "@abliterated/contracts";
import {
  appendExchangeToMessageTimeline,
  appendToolToMessageTimeline,
  applyReasoningResetToMessage,
  applyStreamOpsToMessage,
  applyTextReplacedToMessage,
  finalizeMessageTimeline,
  resolveMessageTimeline,
  sanitizePersistedTimeline,
} from "../agentTimeline";
import {
  extractBlockedScopeHost,
  formatToolPresentation,
  isGroupableReadTool,
  summarizeReadGroup,
} from "../toolPresentation";

function makeAssistantMsg(id = "m-1"): AgentMessage {
  return {
    id,
    role: "assistant",
    timestamp: "12:00",
    content: "",
    reasoningTrace: "",
    toolCalls: [],
  };
}

test("agentTimeline preserves exact chronological order across multi-round interleaved reasoning, prose, and tools", () => {
  let msg = makeAssistantMsg();

  // Round 1: Reasoning 1 -> Tool 1 -> Tool 2
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Inspecting vault..." }], 1000);
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: " reading VaultPool.sol." }], 1400);
  msg = appendToolToMessageTimeline(msg, "tc-1", 2300);
  msg = appendToolToMessageTimeline(msg, "tc-2", 2400);

  // Round 2: Reasoning 2 -> brief prose -> Tool 3
  msg = applyStreamOpsToMessage(
    msg,
    [
      { kind: "reasoning", delta: "Found mulDivUp bug." },
      { kind: "text", delta: "Patching rounding bug now." },
    ],
    3000
  );
  msg = appendToolToMessageTimeline(msg, "tc-3", 4500);

  // Round 3: Reasoning 3 -> Final Answer
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Verifying fix..." }], 5000);
  msg = applyStreamOpsToMessage(msg, [{ kind: "text", delta: "\n\nPatched VaultPool.sol cleanly." }], 6200);
  msg = finalizeMessageTimeline(msg, 6200);

  const tl = resolveMessageTimeline(msg);
  assert.deepEqual(
    tl.map((b) => (b.kind === "tool" ? `tool:${b.toolCallId}` : b.kind)),
    ["reasoning", "tool:tc-1", "tool:tc-2", "reasoning", "text", "tool:tc-3", "reasoning", "text"]
  );
  assert.equal(tl[0].kind === "reasoning" ? tl[0].text : "", "Inspecting vault... reading VaultPool.sol.");
  assert.equal(tl[0].kind === "reasoning" ? tl[0].durationSec : 0, 1.3);
  assert.equal(tl[0].kind === "reasoning" ? tl[0].streaming : true, false);
  assert.equal(tl[3].kind === "reasoning" ? tl[3].text : "", "Found mulDivUp bug.");
  assert.equal(tl[6].kind === "reasoning" ? tl[6].durationSec : 0, 1.2);
  assert.equal(msg.content, "Patching rounding bug now.\n\nPatched VaultPool.sol cleanly.");
  assert.ok((msg.reasoningTrace ?? "").includes("Inspecting vault..."));
  assert.ok((msg.reasoningTrace ?? "").includes("Verifying fix..."));
});

test("reasoningReset clears ONLY current aborted round reasoning and preserves earlier rounds", () => {
  let msg = makeAssistantMsg();
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Round 1 solid thought" }], 1000);
  msg = appendToolToMessageTimeline(msg, "tc-1", 2000);
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Round 2 partial before 502" }], 2500);

  msg = applyReasoningResetToMessage(msg);

  const tl = resolveMessageTimeline(msg);
  assert.deepEqual(
    tl.map((b) => (b.kind === "tool" ? `tool:${b.toolCallId}` : b.kind)),
    ["reasoning", "tool:tc-1"]
  );
  assert.equal(msg.reasoningTrace, "Round 1 solid thought");

  // Tool-less continuation round: text barrier preserves earlier round's completed reasoning
  msg = applyStreamOpsToMessage(msg, [{ kind: "text", delta: "Intermediate plan" }], 2500);
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Aborted continuation" }], 3000);
  msg = applyReasoningResetToMessage(msg);
  assert.deepEqual(
    resolveMessageTimeline(msg).map((b) => (b.kind === "tool" ? `tool:${b.toolCallId}` : b.kind)),
    ["reasoning", "tool:tc-1", "text"]
  );
  assert.equal(msg.reasoningTrace, "Round 1 solid thought");
});

test("textReplaced handles open-weight inline <think> extraction & mid-stream rollback without reordering prior blocks", () => {
  let msg = makeAssistantMsg();
  msg = applyStreamOpsToMessage(msg, [{ kind: "text", delta: "Round 1 summary." }], 1000);
  msg = appendToolToMessageTimeline(msg, "tc-1", 1200);

  // Round 2 streams raw `<think>secret</think>Answer` into text, then Rust emits TextReplaced -> ReasoningDelta -> TextDelta
  msg = applyStreamOpsToMessage(msg, [{ kind: "text", delta: "<think>secret</think>Answer" }], 1500);
  msg = applyTextReplacedToMessage(msg, "Round 1 summary.", 1600);
  msg = applyStreamOpsToMessage(
    msg,
    [
      { kind: "reasoning", delta: "secret" },
      { kind: "text", delta: "Answer" },
    ],
    1700
  );
  msg = finalizeMessageTimeline(msg, 1900);

  const tl = resolveMessageTimeline(msg);
  assert.deepEqual(
    tl.map((b) => (b.kind === "tool" ? `tool:${b.toolCallId}` : b.kind)),
    ["text", "tool:tc-1", "reasoning", "text"]
  );
  assert.equal(tl[0].kind === "text" ? tl[0].text : "", "Round 1 summary.");
  assert.equal(tl[2].kind === "reasoning" ? tl[2].text : "", "secret");
  assert.equal(tl[3].kind === "text" ? tl[3].text : "", "Answer");
  assert.equal(msg.content, "Round 1 summary.Answer");
});

test("sanitizePersistedTimeline strips streaming flags and resolveMessageTimeline supports legacy flat messages", () => {
  const sanitized = sanitizePersistedTimeline([
    { kind: "reasoning", id: "r0", text: "hi", durationSec: 2.1, streaming: true, startedAtMs: 12345 },
    { kind: "tool", toolCallId: "tc-9" },
    { kind: "text", id: "t1", text: "done" },
  ]);
  assert.ok(sanitized);
  assert.equal(sanitized[0].kind === "reasoning" ? sanitized[0].streaming : true, false);
  assert.equal("startedAtMs" in sanitized[0], false);

  const legacy: AgentMessage = {
    id: "legacy-1",
    role: "assistant",
    timestamp: "10:00",
    reasoningTrace: "old thought",
    reasoningDurationSec: 3.5,
    content: "old answer",
    toolCalls: [
      { id: "tc-a", toolName: "fs_read_file", summary: "Read a.ts", status: "success", durationMs: 8 },
    ],
  };
  const resolved = resolveMessageTimeline(legacy);
  assert.deepEqual(
    resolved.map((b) => b.kind),
    ["reasoning", "text", "tool"]
  );
});

test("toolPresentation formats concise verbs, groups read/web3 checks, and flags screenshot artifacts", () => {
  const readTc = { id: "1", toolName: "fs_read_file", summary: "Read contracts/Vault.sol", status: "success" as const, filePath: "/ws/contracts/Vault.sol" };
  const web3Tc = { id: "2", toolName: "web3_security_scan", summary: "Web3 security scan inspected 3 files", status: "success" as const };
  const shotTc = { id: "3", toolName: "headless_browser", summary: "Captured login page", status: "success" as const, filePath: "/ws/.abliterated/browser-shots/login.png" };
  const editTc = { id: "4", toolName: "fs_edit_patch", summary: "Patched Vault.sol", status: "success" as const, checkpointId: "cp-1", filePath: "/ws/contracts/Vault.sol" };

  assert.equal(isGroupableReadTool(readTc), true);
  assert.equal(isGroupableReadTool(web3Tc), true);
  assert.equal(isGroupableReadTool(editTc), false);
  assert.equal(summarizeReadGroup([readTc, web3Tc]), "Explored 1 file, 1 check");
  assert.equal(formatToolPresentation(shotTc).isImageArtifact, true);
  assert.equal(formatToolPresentation(shotTc).verb, "Screenshot");
  assert.equal(formatToolPresentation(readTc).verb, "Read");
  assert.equal(formatToolPresentation(readTc).target, "Vault.sol");
});

test("appendExchangeToMessageTimeline interleaves peer exchanges sequentially and survives persistence", () => {
  let msg = makeAssistantMsg();
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Checking auth" }], 1000);
  msg = appendExchangeToMessageTimeline(
    msg,
    {
      kind: "exchange",
      id: "ex-1",
      direction: "received",
      peerThreadId: "lane-1",
      peerLabel: "Lane 1 · Recon",
      topic: "finding",
      title: "JWT alg=none verified",
      content: "Confirmed at src/auth.rs:42",
      fileRefs: ["src/auth.rs"],
      deliveredLive: true,
    },
    1800
  );
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Patching auth.rs" }], 2000);
  msg = applyStreamOpsToMessage(msg, [{ kind: "text", delta: "Patched JWT check." }], 2500);
  msg = finalizeMessageTimeline(msg, 2700);

  const tl = resolveMessageTimeline(msg);
  assert.deepEqual(
    tl.map((b) => b.kind),
    ["reasoning", "exchange", "reasoning", "text"]
  );
  assert.equal(tl[0].kind === "reasoning" ? tl[0].streaming : true, false);
  const persisted = sanitizePersistedTimeline(msg.timeline);
  assert.ok(persisted);
  assert.equal(persisted[1].kind, "exchange");
  assert.equal(persisted[1].kind === "exchange" ? persisted[1].peerThreadId : "", "lane-1");
});

test("applyTextReplacedToMessage seals trailing reasoning on fallback paths and generates unique monotonic block IDs", () => {
  let msg = makeAssistantMsg();
  msg = applyStreamOpsToMessage(msg, [{ kind: "reasoning", delta: "Deep thinking..." }], 1000);
  // No text block exists yet; textReplaced should seal the reasoning block and append a text block with unique ID
  msg = applyTextReplacedToMessage(msg, "Final verified answer.", 1000);
  const tl = resolveMessageTimeline(msg);
  assert.deepEqual(
    tl.map((b) => b.kind),
    ["reasoning", "text"]
  );
  const [b0, b1] = tl;
  assert.equal(b0.kind === "reasoning" ? b0.streaming : true, false);
  assert.ok(b0.kind === "reasoning" && b1.kind === "text" && b0.id !== b1.id);
  assert.equal(b1.kind === "text" ? b1.text : "", "Final verified answer.");

  // Distinct tool presentation verbs for bg_process_list / bg_process_logs / bg_process_write_stdin & read-only agent_memory
  const memRead = { id: "m1", toolName: "agent_memory", summary: "Listed 4 memory entries", status: "success" as const };
  const memWrite = { id: "m2", toolName: "agent_memory", summary: "Saved memory 'arch'", status: "success" as const };
  const bgList = { id: "b1", toolName: "bg_process_list", summary: "Listed 2 background processes", status: "success" as const };
  const bgLogs = { id: "b2", toolName: "bg_process_logs", summary: "Read 40 lines from bg-1", status: "success" as const };
  const bgStdin = { id: "b3", toolName: "bg_process_write_stdin", summary: "Wrote stdin to bg-1", status: "success" as const };
  assert.equal(isGroupableReadTool(memRead), true);
  assert.equal(isGroupableReadTool(memWrite), false);
  assert.equal(formatToolPresentation(bgList).verb, "BG List");
  assert.equal(formatToolPresentation(bgLogs).verb, "BG Logs");
  assert.equal(formatToolPresentation(bgStdin).verb, "BG Input");
});

test("resolveMessageTimeline recovers content/reasoning when timeline only has exchange blocks and extractBlockedScopeHost handles ws/userinfo URLs", () => {
  const exchangeOnly: AgentMessage = {
    id: "m-ex-only",
    role: "assistant",
    timestamp: "12:05",
    reasoningTrace: "Recovered reasoning trace",
    content: "Recovered final answer",
    timeline: [
      {
        kind: "exchange",
        id: "ex-9",
        direction: "received",
        peerThreadId: "t-peer",
        peerLabel: "Peer",
        topic: "finding",
        title: "Hint",
        content: "Check /admin",
      },
    ],
  };
  const resolved = resolveMessageTimeline(exchangeOnly);
  assert.deepEqual(
    resolved.map((b) => b.kind),
    ["reasoning", "exchange", "text"]
  );
  assert.equal(resolved[0].kind === "reasoning" ? resolved[0].text : "", "Recovered reasoning trace");
  assert.equal(resolved[2].kind === "text" ? resolved[2].text : "", "Recovered final answer");

  assert.equal(
    extractBlockedScopeHost({
      id: "tc-ws",
      toolName: "http_send_request",
      summary: "Blocked",
      status: "blocked",
      outputPreview: "BLOCKED by RoE scope: wss://user:pass@ws.example.com:8443/stream",
    }),
    "ws.example.com:8443"
  );
  assert.equal(
    extractBlockedScopeHost({
      id: "tc-http",
      toolName: "http_send_request",
      summary: "Blocked",
      status: "blocked",
      outputPreview: "OUT OF SCOPE: https://alice:secret@api.acme.test/v1/users",
    }),
    "api.acme.test"
  );
});
