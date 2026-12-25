// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentMessage, AgentTimelineBlock } from "@abliterated/contracts";

export interface StreamDeltaOp {
  kind: "reasoning" | "text";
  delta: string;
}

function roundSec(ms: number): number {
  return Math.max(0.1, Math.round(ms / 100) / 10);
}

function finalizeTrailingReasoning(
  blocks: AgentTimelineBlock[],
  nowMs: number
): AgentTimelineBlock[] {
  let changed = false;
  const next = blocks.map((b) => {
    if (b.kind === "reasoning" && b.streaming) {
      changed = true;
      const elapsedSec =
        typeof b.startedAtMs === "number"
          ? roundSec(Math.max(0, nowMs - b.startedAtMs))
          : b.durationSec;
      return {
        kind: "reasoning" as const,
        id: b.id,
        text: b.text,
        ...(typeof elapsedSec === "number" ? { durationSec: elapsedSec } : {}),
        streaming: false,
      };
    }
    return b;
  });
  return changed ? next : blocks;
}

function sumReasoningDurationSec(blocks: AgentTimelineBlock[]): number | undefined {
  let total = 0;
  let hasAny = false;
  for (const b of blocks) {
    if (b.kind === "reasoning" && typeof b.durationSec === "number" && Number.isFinite(b.durationSec)) {
      total += b.durationSec;
      hasAny = true;
    }
  }
  return hasAny ? Math.max(0.1, Math.round(total * 10) / 10) : undefined;
}

function joinReasoningBlocks(blocks: AgentTimelineBlock[]): string {
  const parts: string[] = [];
  for (const b of blocks) {
    if (b.kind === "reasoning" && b.text) {
      parts.push(b.text);
    }
  }
  return parts.join("\n\n");
}

function ensureMutableTimeline(msg: AgentMessage): AgentTimelineBlock[] {
  if (Array.isArray(msg.timeline)) {
    return msg.timeline.slice();
  }
  const init: AgentTimelineBlock[] = [];
  if (msg.reasoningTrace) {
    init.push({
      kind: "reasoning",
      id: `${msg.id}:r0`,
      text: msg.reasoningTrace,
      ...(typeof msg.reasoningDurationSec === "number"
        ? { durationSec: msg.reasoningDurationSec }
        : {}),
      streaming: false,
    });
  }
  if (msg.content) {
    init.push({ kind: "text", id: `${msg.id}:t0`, text: msg.content });
  }
  if (msg.toolCalls && msg.toolCalls.length > 0) {
    for (const tc of msg.toolCalls) {
      init.push({ kind: "tool", toolCallId: tc.id });
    }
  }
  return init;
}

function nextTimelineBlockSeq(blocks: readonly AgentTimelineBlock[]): number {
  let maxSeq = blocks.length - 1;
  for (const b of blocks) {
    if (b.kind === "reasoning" || b.kind === "text") {
      const m = /:[rt](\d+)$/.exec(b.id);
      if (m) {
        const n = Number(m[1]);
        if (Number.isFinite(n) && n > maxSeq) maxSeq = n;
      }
    }
  }
  return maxSeq + 1;
}

/**
 * Replays arrival-ordered reasoning/text stream chunks onto `msg.timeline`, preserving
 * exact chronological interleaving across multi-round tool turns and keeping `content`
 * and `reasoningTrace` synchronized for search, export, history replay, and legacy consumers.
 */
export function applyStreamOpsToMessage(
  msg: AgentMessage,
  ops: readonly StreamDeltaOp[],
  nowMs = Date.now()
): AgentMessage {
  if (ops.length === 0) return msg;
  let blocks = ensureMutableTimeline(msg);
  let nextContent = msg.content;
  let nextReasoning = msg.reasoningTrace ?? "";
  let blockSeq = nextTimelineBlockSeq(blocks);

  for (const op of ops) {
    if (!op.delta) continue;
    if (op.kind === "reasoning") {
      const last = blocks[blocks.length - 1];
      let joinedReasoningSep = "";
      if (last && last.kind === "reasoning") {
        const sep =
          !last.streaming && last.text && !last.text.endsWith("\n") && !op.delta.startsWith("\n")
            ? "\n\n"
            : "";
        joinedReasoningSep = sep;
        blocks[blocks.length - 1] = {
          ...last,
          text: last.text + sep + op.delta,
          streaming: true,
          startedAtMs: last.startedAtMs ?? nowMs,
        };
      } else {
        blocks = finalizeTrailingReasoning(blocks, nowMs);
        blocks.push({
          kind: "reasoning",
          id: `${msg.id}:r${blockSeq++}`,
          text: op.delta,
          startedAtMs: nowMs,
          streaming: true,
        });
      }
      nextReasoning = nextReasoning
        ? last && last.kind === "reasoning"
          ? nextReasoning + joinedReasoningSep + op.delta
          : `${nextReasoning}\n\n${op.delta}`
        : op.delta;
    } else {
      const last = blocks[blocks.length - 1];
      if (last && last.kind === "text") {
        blocks[blocks.length - 1] = {
          ...last,
          text: last.text + op.delta,
        };
      } else {
        blocks = finalizeTrailingReasoning(blocks, nowMs);
        blocks.push({
          kind: "text",
          id: `${msg.id}:t${blockSeq++}`,
          text: op.delta,
        });
      }
      nextContent += op.delta;
    }
  }

  const totalDur = sumReasoningDurationSec(blocks);
  return {
    ...msg,
    retryNotice: undefined,
    content: nextContent,
    reasoningTrace: nextReasoning || undefined,
    ...(typeof totalDur === "number" ? { reasoningDurationSec: totalDur } : {}),
    timeline: blocks,
  };
}

/**
 * Appends a tool-call reference into the exact chronological position in `msg.timeline`,
 * sealing any preceding streaming reasoning block with its accurate elapsed duration.
 */
export function appendToolToMessageTimeline(
  msg: AgentMessage,
  toolCallId: string,
  nowMs = Date.now()
): AgentMessage {
  let blocks = finalizeTrailingReasoning(ensureMutableTimeline(msg), nowMs);
  if (!blocks.some((b) => b.kind === "tool" && b.toolCallId === toolCallId)) {
    blocks.push({ kind: "tool", toolCallId });
  }
  const totalDur = sumReasoningDurationSec(blocks);
  return {
    ...msg,
    ...(typeof totalDur === "number" ? { reasoningDurationSec: totalDur } : {}),
    timeline: blocks,
  };
}

/**
 * Handles `TextReplaced` (from mid-stream retries, overflow rollbacks, or open-weight
 * inline `<think>` / `<tool_call>` stripping) WITHOUT disturbing prior rounds'
 * chronological reasoning, text, or tool blocks.
 */
export function applyTextReplacedToMessage(
  msg: AgentMessage,
  fullContent: string,
  nowMs = Date.now()
): AgentMessage {
  const blocks = ensureMutableTimeline(msg);
  // Find the index of the last non-text barrier (tool call or peer/steering exchange);
  // text blocks before it belong to prior rounds and must never be relocated past the barrier.
  let lastBarrierIdx = -1;
  for (let i = blocks.length - 1; i >= 0; i -= 1) {
    if (blocks[i].kind === "tool" || blocks[i].kind === "exchange") {
      lastBarrierIdx = i;
      break;
    }
  }
  // Also consider trailing text block after the latest reasoning block as current round text.
  const trailingTextIdx =
    blocks.length > 0 && blocks[blocks.length - 1].kind === "text" ? blocks.length - 1 : -1;

  let priorText = "";
  for (let i = 0; i < blocks.length; i += 1) {
    if (i === trailingTextIdx) continue;
    const b = blocks[i];
    if (b.kind === "text") priorText += b.text;
  }

  let nextBlocks: AgentTimelineBlock[];
  if (fullContent.startsWith(priorText)) {
    const suffix = fullContent.slice(priorText.length);
    nextBlocks = blocks.slice();
    if (trailingTextIdx >= 0) {
      if (suffix.length === 0) {
        nextBlocks.splice(trailingTextIdx, 1);
      } else {
        const prev = nextBlocks[trailingTextIdx];
        if (prev.kind === "text") {
          nextBlocks[trailingTextIdx] = { ...prev, text: suffix };
        }
      }
    } else if (suffix.length > 0) {
      nextBlocks = finalizeTrailingReasoning(nextBlocks, nowMs);
      nextBlocks.push({
        kind: "text",
        id: `${msg.id}:t${nextTimelineBlockSeq(nextBlocks)}`,
        text: suffix,
      });
    }
  } else {
    // Fallback if fullContent rewrote text earlier than the trailing block:
    // keep all non-text blocks after the barrier intact and collapse current-round text cleanly.
    const prefixBlocks = lastBarrierIdx >= 0 ? blocks.slice(0, lastBarrierIdx + 1) : [];
    const prefixText = prefixBlocks
      .filter((b): b is Extract<AgentTimelineBlock, { kind: "text" }> => b.kind === "text")
      .map((b) => b.text)
      .join("");
    if (fullContent.startsWith(prefixText)) {
      const tailSuffix = fullContent.slice(prefixText.length);
      const afterNonText = blocks
        .slice(lastBarrierIdx + 1)
        .filter((b) => b.kind !== "text");
      nextBlocks = finalizeTrailingReasoning([...prefixBlocks, ...afterNonText], nowMs);
      if (tailSuffix.length > 0) {
        nextBlocks.push({
          kind: "text",
          id: `${msg.id}:t${nextTimelineBlockSeq(nextBlocks)}`,
          text: tailSuffix,
        });
      }
    } else {
      // Complete rewrite fallback: keep reasoning & tool blocks in order and attach single text block at end.
      nextBlocks = finalizeTrailingReasoning(blocks.filter((b) => b.kind !== "text"), nowMs);
      if (fullContent.length > 0) {
        nextBlocks.push({
          kind: "text",
          id: `${msg.id}:t${nextTimelineBlockSeq(nextBlocks)}`,
          text: fullContent,
        });
      }
    }
  }

  const totalDur = sumReasoningDurationSec(nextBlocks);
  return {
    ...msg,
    content: fullContent,
    ...(typeof totalDur === "number" ? { reasoningDurationSec: totalDur } : {}),
    timeline: nextBlocks,
  };
}

/**
 * Handles `ReasoningReset` (emitted on mid-stream transient retry or overflow recovery)
 * by discarding ONLY the current aborted round's reasoning block (after the last tool call),
 * preserving all prior rounds' completed reasoning traces intact.
 */
export function appendExchangeToMessageTimeline(
  msg: AgentMessage,
  exchange: Extract<AgentTimelineBlock, { kind: "exchange" }>,
  nowMs = Date.now()
): AgentMessage {
  const blocks = finalizeTrailingReasoning(ensureMutableTimeline(msg), nowMs);
  if (blocks.some((b) => b.kind === "exchange" && b.id === exchange.id)) {
    return { ...msg, timeline: blocks };
  }
  blocks.push(exchange);
  const totalDur = sumReasoningDurationSec(blocks);
  return {
    ...msg,
    ...(typeof totalDur === "number" ? { reasoningDurationSec: totalDur } : {}),
    timeline: blocks,
  };
}

export function applyReasoningResetToMessage(msg: AgentMessage): AgentMessage {
  const blocks = ensureMutableTimeline(msg);
  let lastStrictBarrierIdx = -1;
  let lastToolOrExchangeIdx = -1;
  for (let i = blocks.length - 1; i >= 0; i -= 1) {
    const k = blocks[i].kind;
    if (lastStrictBarrierIdx === -1 && (k === "tool" || k === "text" || k === "exchange")) {
      lastStrictBarrierIdx = i;
    }
    if (lastToolOrExchangeIdx === -1 && (k === "tool" || k === "exchange")) {
      lastToolOrExchangeIdx = i;
      break;
    }
  }
  // If there is a reasoning block after the latest text/tool/exchange barrier (normal retry or
  // tool-less continuation retry), clear ONLY that trailing reasoning block.
  // Otherwise, if the round already emitted text before inline `<think>` reconciliation emitted
  // ReasoningReset (`[...tool, reasoning, text]`), clear the current round's reasoning after the
  // latest tool/exchange barrier without disturbing prior rounds or the reconciled text block.
  const hasTrailingReasoning = blocks.some(
    (b, idx) => idx > lastStrictBarrierIdx && b.kind === "reasoning"
  );
  const barrierIdx = hasTrailingReasoning ? lastStrictBarrierIdx : lastToolOrExchangeIdx;
  const nextBlocks = blocks.filter((b, idx) => !(idx > barrierIdx && b.kind === "reasoning"));
  const joined = joinReasoningBlocks(nextBlocks);
  const totalDur = sumReasoningDurationSec(nextBlocks);
  return {
    ...msg,
    reasoningTrace: joined || undefined,
    reasoningDurationSec: totalDur,
    timeline: nextBlocks,
  };
}

/**
 * Seals all streaming reasoning blocks on turn completion / cancellation / error
 * and strips ephemeral `startedAtMs` timestamps so persisted JSON stays clean.
 */
export function finalizeMessageTimeline(msg: AgentMessage, nowMs = Date.now()): AgentMessage {
  if (!msg.timeline || msg.timeline.length === 0) return msg;
  const sealed = finalizeTrailingReasoning(msg.timeline, nowMs).map((b) => {
    if (b.kind === "reasoning") {
      const { startedAtMs: _omit, ...rest } = b;
      return { ...rest, streaming: false };
    }
    return b;
  });
  const totalDur = sumReasoningDurationSec(sealed);
  return {
    ...msg,
    ...(typeof totalDur === "number" ? { reasoningDurationSec: totalDur } : {}),
    timeline: sealed,
  };
}

/**
 * Sanitizes persisted timeline blocks loaded from SQLite so reloaded historical chats
 * never show a stuck live streaming spinner.
 */
export function sanitizePersistedTimeline(
  raw: unknown
): AgentTimelineBlock[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) return undefined;
  const MAX_TIMELINE_BLOCKS = 400;
  const MAX_BLOCK_TEXT = 200_000;
  // Preserve the newest tail blocks when a long autonomous turn exceeds the cap so the
  // latest answers, tool calls, and peer exchanges survive SQLite reload intact.
  const sourceSlice = raw.length > MAX_TIMELINE_BLOCKS ? raw.slice(-MAX_TIMELINE_BLOCKS) : raw;
  const out: AgentTimelineBlock[] = [];
  for (const item of sourceSlice) {
    if (out.length >= MAX_TIMELINE_BLOCKS) break;
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    if (rec.kind === "reasoning" && typeof rec.id === "string" && typeof rec.text === "string") {
      out.push({
        kind: "reasoning",
        id: rec.id.slice(0, 128),
        text: rec.text.length > MAX_BLOCK_TEXT ? rec.text.slice(0, MAX_BLOCK_TEXT) : rec.text,
        ...(typeof rec.durationSec === "number" && Number.isFinite(rec.durationSec) && rec.durationSec > 0
          ? { durationSec: rec.durationSec }
          : {}),
        streaming: false,
      });
    } else if (rec.kind === "text" && typeof rec.id === "string" && typeof rec.text === "string") {
      out.push({
        kind: "text",
        id: rec.id.slice(0, 128),
        text: rec.text.length > MAX_BLOCK_TEXT ? rec.text.slice(0, MAX_BLOCK_TEXT) : rec.text,
      });
    } else if (rec.kind === "tool" && typeof rec.toolCallId === "string") {
      out.push({ kind: "tool", toolCallId: rec.toolCallId.slice(0, 128) });
    } else if (
      rec.kind === "exchange" &&
      typeof rec.id === "string" &&
      typeof rec.title === "string" &&
      typeof rec.content === "string"
    ) {
      const dir =
        rec.direction === "sent" ||
        rec.direction === "received" ||
        rec.direction === "steering" ||
        rec.direction === "broadcast"
          ? rec.direction
          : "received";
      const fileRefs = Array.isArray(rec.fileRefs)
        ? rec.fileRefs
            .filter((r): r is string => typeof r === "string" && r.trim().length > 0)
            .slice(0, 12)
            .map((r) => r.slice(0, 240))
        : undefined;
      out.push({
        kind: "exchange",
        id: rec.id.slice(0, 128),
        direction: dir,
        ...(typeof rec.peerThreadId === "string" && rec.peerThreadId.trim()
          ? { peerThreadId: rec.peerThreadId.slice(0, 96) }
          : {}),
        peerLabel: typeof rec.peerLabel === "string" ? rec.peerLabel.slice(0, 96) : "Peer Stream",
        topic: typeof rec.topic === "string" ? rec.topic.slice(0, 40) : "handoff",
        title: rec.title.slice(0, 200),
        content: rec.content.length > 12_000 ? rec.content.slice(0, 12_000) : rec.content,
        ...(fileRefs && fileRefs.length > 0 ? { fileRefs } : {}),
        ...(typeof rec.deliveredLive === "boolean" ? { deliveredLive: rec.deliveredLive } : {}),
        ...(typeof rec.timestamp === "string" ? { timestamp: rec.timestamp.slice(0, 48) } : {}),
      });
    }
  }
  return out.length > 0 ? out : undefined;
}

/**
 * Resolves the exact chronological render blocks for a message.
 * Supports both new interleaved `msg.timeline` messages and legacy flat messages,
 * and appends any unreferenced `toolCalls` defensively so nothing is ever lost.
 */
export function resolveMessageTimeline(msg: AgentMessage): AgentTimelineBlock[] {
  const base =
    Array.isArray(msg.timeline) && msg.timeline.length > 0
      ? msg.timeline.slice()
      : ensureMutableTimeline(msg);
  // Defensively recover reasoning / final text if a previously compacted snapshot kept only
  // exchange or tool segments in `timeline` while preserving `msg.content` / `msg.reasoningTrace`.
  if (
    msg.reasoningTrace &&
    msg.reasoningTrace.trim().length > 0 &&
    !base.some((b) => b.kind === "reasoning")
  ) {
    base.unshift({ kind: "reasoning", id: `${msg.id}-r0`, text: msg.reasoningTrace });
  }
  if (msg.content && msg.content.trim().length > 0 && !base.some((b) => b.kind === "text")) {
    base.push({ kind: "text", id: `${msg.id}-t0`, text: msg.content });
  }
  if (msg.toolCalls && msg.toolCalls.length > 0) {
    const seen = new Set<string>();
    for (const b of base) {
      if (b.kind === "tool") seen.add(b.toolCallId);
    }
    for (const tc of msg.toolCalls) {
      if (!seen.has(tc.id)) {
        base.push({ kind: "tool", toolCallId: tc.id });
      }
    }
  }
  return base;
}
