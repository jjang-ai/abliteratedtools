// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentThread } from "@abliterated/contracts";
import { getPendingApprovalForThread } from "./toolPresentation";

export interface ThreadTelemetry {
  turns: number;
  totalTokens: number;
  toolCallsCount: number;
  avgReasoningSec: number | null;
  avgTtftMs: number | null;
  avgTokPerSec: number | null;
  totalPromptTokens: number;
  totalCachedTokens: number;
  cacheHitPct: number | null;
}

export function computeThreadTelemetry(thread: Pick<AgentThread, "messages" | "contextTokens">): ThreadTelemetry {
  let turns = 0;
  let tokenSum = 0;
  let toolCallsCount = 0;
  let reasoningSum = 0;
  let reasoningCount = 0;
  let ttftSum = 0;
  let ttftCount = 0;
  let tpsSum = 0;
  let tpsCount = 0;
  let totalPromptTokens = 0;
  let totalCachedTokens = 0;

  for (const m of thread.messages) {
    if (m.role === "assistant") turns += 1;
    if (typeof m.tokensUsed === "number" && Number.isFinite(m.tokensUsed) && m.tokensUsed > 0) {
      tokenSum += m.tokensUsed;
    }
    if (typeof m.promptTokens === "number" && Number.isFinite(m.promptTokens) && m.promptTokens > 0) {
      totalPromptTokens += m.promptTokens;
    }
    if (typeof m.cachedTokens === "number" && Number.isFinite(m.cachedTokens) && m.cachedTokens > 0) {
      totalCachedTokens += m.cachedTokens;
    }
    if (Array.isArray(m.toolCalls)) {
      toolCallsCount += m.toolCalls.length;
    }
    if (
      typeof m.reasoningDurationSec === "number" &&
      Number.isFinite(m.reasoningDurationSec) &&
      m.reasoningDurationSec > 0
    ) {
      reasoningSum += m.reasoningDurationSec;
      reasoningCount += 1;
    }
    if (typeof m.ttftMs === "number" && Number.isFinite(m.ttftMs) && m.ttftMs > 0) {
      ttftSum += m.ttftMs;
      ttftCount += 1;
    }
    if (typeof m.tokensPerSec === "number" && Number.isFinite(m.tokensPerSec) && m.tokensPerSec > 0) {
      tpsSum += m.tokensPerSec;
      tpsCount += 1;
    }
  }

  const totalTokens = tokenSum > 0 ? tokenSum : Math.max(0, Math.round(thread.contextTokens || 0));
  const avgReasoningSec = reasoningCount > 0 ? Math.round((reasoningSum / reasoningCount) * 10) / 10 : null;
  const avgTtftMs = ttftCount > 0 ? Math.round(ttftSum / ttftCount) : null;
  const avgTokPerSec = tpsCount > 0 ? Math.round((tpsSum / tpsCount) * 10) / 10 : null;
  const cacheHitPct =
    totalPromptTokens > 0 && totalCachedTokens > 0
      ? Math.min(100, Math.round((totalCachedTokens / totalPromptTokens) * 100))
      : null;

  return {
    turns,
    totalTokens,
    toolCallsCount,
    avgReasoningSec,
    avgTtftMs,
    avgTokPerSec,
    totalPromptTokens,
    totalCachedTokens,
    cacheHitPct,
  };
}

export function formatTokenCount(tokens: number): string {
  if (!Number.isFinite(tokens) || tokens <= 0) return "0t";
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(1)}Mt`;
  if (tokens >= 1_000) return `${(tokens / 1_000).toFixed(1)}kt`;
  return `${Math.round(tokens)}t`;
}

/** Sorts pinned threads to the top while preserving original relative order within each group. */
export function sortThreadsPinnedFirst<T extends { pinned?: boolean }>(threads: T[]): T[] {
  const pinned: T[] = [];
  const rest: T[] = [];
  for (const t of threads) {
    if (t.pinned) pinned.push(t);
    else rest.push(t);
  }
  return [...pinned, ...rest];
}

export interface LiveTurnPhase {
  label: string;
  tone: "gold" | "think" | "warn";
  activeToolCount: number;
}

/**
 * Derives the concise operator-facing execution phase of an active running agent turn
 * from its latest assistant message (approvals -> running tools -> drafting -> reasoning -> connecting).
 */
export function deriveLiveTurnPhase(
  thread: Pick<AgentThread, "messages"> & { id?: string },
  allThreads?: readonly AgentThread[]
): LiveTurnPhase {
  if (thread.id && allThreads && allThreads.length > 0) {
    const nestedApproval = getPendingApprovalForThread(thread.id, allThreads);
    if (nestedApproval && nestedApproval.isDescendant) {
      return {
        label: `Sub-agent approval · ${nestedApproval.toolCall.toolName}`,
        tone: "warn",
        activeToolCount: 1,
      };
    }
  }
  let latestAssistant = null;
  for (let i = thread.messages.length - 1; i >= 0; i -= 1) {
    const role = thread.messages[i].role;
    if (role === "user") {
      // Stop at the current turn's user message so previous-turn assistant output never masks "Connecting"
      break;
    }
    if (role === "assistant") {
      latestAssistant = thread.messages[i];
      break;
    }
  }
  if (!latestAssistant) {
    return { label: "Connecting to model", tone: "think", activeToolCount: 0 };
  }
  const calls = latestAssistant.toolCalls ?? [];
  const awaiting = calls.filter((c) => c.status === "awaiting-approval");
  if (awaiting.length > 0) {
    return {
      label:
        awaiting.length === 1
          ? `Awaiting approval · ${awaiting[0].toolName}`
          : `Awaiting approval (${awaiting.length} tools)`,
      tone: "warn",
      activeToolCount: awaiting.length,
    };
  }
  const running = calls.filter((c) => c.status === "running");
  if (running.length > 0) {
    return {
      label:
        running.length === 1
          ? `Tool · ${running[0].toolName}`
          : `Running ${running.length} tools in parallel`,
      tone: "gold",
      activeToolCount: running.length,
    };
  }
  if (latestAssistant.content && latestAssistant.content.trim().length > 0) {
    return { label: "Drafting response", tone: "gold", activeToolCount: 0 };
  }
  if (latestAssistant.reasoningTrace && latestAssistant.reasoningTrace.trim().length > 0) {
    return { label: "Reasoning", tone: "think", activeToolCount: 0 };
  }
  return { label: "Connecting to model", tone: "think", activeToolCount: 0 };
}

export function formatElapsedMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "0.0s";
  const totalSec = ms / 1000;
  if (totalSec < 60) return `${totalSec.toFixed(1)}s`;
  const mins = Math.floor(totalSec / 60);
  const remSec = Math.floor(totalSec % 60);
  return `${mins}m ${remSec.toString().padStart(2, "0")}s`;
}
