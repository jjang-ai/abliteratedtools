// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentMessage } from "@abliterated/contracts";

export type TtftGrade = "fast" | "moderate" | "slow";

export interface AgentTurnSummary {
  turnNumber: number;
  userMessageId: string | null;
  assistantMessageId: string | null;
  jumpMessageId: string;
  timestamp: string;
  promptPreview: string;
  modelUsed: string | null;
  reasoningEffort: string | null;
  promptTokens: number;
  cachedTokens: number;
  completionTokens: number;
  totalTokens: number;
  cacheHitPct: number | null;
  ttftMs: number | null;
  totalMs: number | null;
  tokensPerSec: number | null;
  reasoningDurationSec: number | null;
  toolCount: number;
  toolErrors: number;
  toolBlocked: number;
  totalToolDurationMs: number;
  status: "completed" | "streaming" | "pending" | "error";
}

export interface ThreadTurnOutline {
  turns: AgentTurnSummary[];
  totalTokens: number;
  totalPromptTokens: number;
  totalCachedTokens: number;
  totalCompletionTokens: number;
  overallCacheHitPct: number | null;
  avgTtftMs: number | null;
  avgTokensPerSec: number | null;
  totalToolCalls: number;
}

function finiteNonNeg(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
}

function finitePositiveOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : null;
}

function sanitizePreview(raw: string | undefined, fallback: string, maxChars = 96): string {
  const cleaned = (raw ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return fallback;
  if (cleaned.length <= maxChars) return cleaned;
  return `${cleaned.slice(0, maxChars - 1).trimEnd()}…`;
}

export function classifyTtftGrade(ttftMs: number | null): TtftGrade | null {
  if (ttftMs === null || !Number.isFinite(ttftMs) || ttftMs <= 0) return null;
  if (ttftMs <= 800) return "fast";
  if (ttftMs <= 2500) return "moderate";
  return "slow";
}

export function formatTurnTokenShort(tokens: number): string {
  const n = finiteNonNeg(tokens);
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(Math.round(n));
}

function hasAssistantTelemetry(msg: AgentMessage): boolean {
  return (
    finiteNonNeg(msg.promptTokens) > 0 ||
    finiteNonNeg(msg.completionTokens) > 0 ||
    finiteNonNeg(msg.tokensUsed) > 0 ||
    (msg.toolCalls?.length ?? 0) > 0 ||
    finitePositiveOrNull(msg.ttftMs) !== null ||
    Boolean(msg.modelUsed)
  );
}

/**
 * Builds a deterministic, NaN-safe per-turn outline and latency/cache breakdown
 * from a thread's message history for quick jump navigation and telemetry inspection.
 */
export function buildThreadTurnOutline(
  messages: AgentMessage[],
  isThreadRunning: boolean
): ThreadTurnOutline {
  const grouped: Array<{ user: AgentMessage | null; assistants: AgentMessage[] }> = [];
  let current: { user: AgentMessage | null; assistants: AgentMessage[] } | null = null;

  for (const msg of messages) {
    if (msg.role === "user") {
      current = { user: msg, assistants: [] };
      grouped.push(current);
    } else if (msg.role === "assistant") {
      if (current) {
        current.assistants.push(msg);
      } else if (hasAssistantTelemetry(msg)) {
        // Standalone executed assistant turn (e.g. swarm lane or resumed assistant output without user prompt)
        grouped.push({ user: null, assistants: [msg] });
      }
    }
  }

  let totalTokens = 0;
  let totalPromptTokens = 0;
  let totalCachedTokens = 0;
  let totalCompletionTokens = 0;
  let ttftSum = 0;
  let ttftCount = 0;
  let tpsSum = 0;
  let tpsCount = 0;
  let totalToolCalls = 0;

  const turns: AgentTurnSummary[] = grouped.map((group, idx) => {
    const isLast = idx === grouped.length - 1;
    const primaryAssistant = group.assistants[group.assistants.length - 1] ?? null;

    let promptTokens = 0;
    let cachedTokens = 0;
    let completionTokens = 0;
    let turnTotalTokens = 0;
    let ttftMs: number | null = null;
    let totalMs: number | null = null;
    let tokensPerSec: number | null = null;
    let reasoningDurationSec: number | null = null;
    let modelUsed: string | null = null;
    let reasoningEffort: string | null = null;
    let toolCount = 0;
    let toolErrors = 0;
    let toolBlocked = 0;
    let totalToolDurationMs = 0;
    let hasRunningTool = false;

    for (const a of group.assistants) {
      const p = finiteNonNeg(a.promptTokens);
      const c = finiteNonNeg(a.completionTokens);
      const cached = Math.min(p, finiteNonNeg(a.cachedTokens));
      const t = p + c > 0 ? p + c : finiteNonNeg(a.tokensUsed);
      promptTokens += p;
      cachedTokens += cached;
      completionTokens += c;
      turnTotalTokens += t;

      if (ttftMs === null) {
        ttftMs = finitePositiveOrNull(a.ttftMs);
      }
      const aTotal = finitePositiveOrNull(a.totalMs);
      if (aTotal !== null) {
        totalMs = (totalMs ?? 0) + aTotal;
      }
      const aTps = finitePositiveOrNull(a.tokensPerSec);
      if (aTps !== null) {
        tokensPerSec = aTps;
      }
      const aReason = finitePositiveOrNull(a.reasoningDurationSec);
      if (aReason !== null) {
        reasoningDurationSec = (reasoningDurationSec ?? 0) + aReason;
      }
      if (a.modelUsed) modelUsed = a.modelUsed;
      if (a.reasoningEffortUsed && a.reasoningEffortUsed !== "default") {
        reasoningEffort = a.reasoningEffortUsed;
      }

      for (const tc of a.toolCalls ?? []) {
        toolCount += 1;
        if (tc.status === "error") toolErrors += 1;
        else if (tc.status === "blocked") toolBlocked += 1;
        else if (tc.status === "running" || tc.status === "awaiting-approval") {
          hasRunningTool = true;
        }
        totalToolDurationMs += finiteNonNeg(tc.durationMs);
      }
    }

    const cacheHitPct =
      promptTokens > 0 ? Math.min(100, Math.round((cachedTokens / promptTokens) * 100)) : null;

    let status: AgentTurnSummary["status"] = "completed";
    if (isLast && (isThreadRunning || hasRunningTool)) {
      status = "streaming";
    } else if (group.assistants.length === 0) {
      status = "pending";
    } else if (
      primaryAssistant &&
      (/^\*\*(?:Runtime )?Error:\*\*/i.test(primaryAssistant.content.trim()) ||
        (toolErrors > 0 && !primaryAssistant.content.trim()))
    ) {
      status = "error";
    }

    totalTokens += turnTotalTokens;
    totalPromptTokens += promptTokens;
    totalCachedTokens += cachedTokens;
    totalCompletionTokens += completionTokens;
    totalToolCalls += toolCount;

    if (ttftMs !== null) {
      ttftSum += ttftMs;
      ttftCount += 1;
    }
    if (tokensPerSec !== null) {
      tpsSum += tokensPerSec;
      tpsCount += 1;
    }

    const jumpMessageId = group.user?.id ?? primaryAssistant?.id ?? `turn-${idx + 1}`;
    const timestamp = group.user?.timestamp ?? primaryAssistant?.timestamp ?? "";
    const promptPreview = group.user
      ? sanitizePreview(group.user.content, "(Attachment-only prompt)")
      : sanitizePreview(primaryAssistant?.content, "Assistant output");

    return {
      turnNumber: idx + 1,
      userMessageId: group.user?.id ?? null,
      assistantMessageId: primaryAssistant?.id ?? null,
      jumpMessageId,
      timestamp,
      promptPreview,
      modelUsed,
      reasoningEffort,
      promptTokens,
      cachedTokens,
      completionTokens,
      totalTokens: turnTotalTokens,
      cacheHitPct,
      ttftMs: ttftMs !== null ? Math.round(ttftMs) : null,
      totalMs: totalMs !== null ? Math.round(totalMs) : null,
      tokensPerSec: tokensPerSec !== null ? Math.round(tokensPerSec * 10) / 10 : null,
      reasoningDurationSec:
        reasoningDurationSec !== null ? Math.round(reasoningDurationSec * 10) / 10 : null,
      toolCount,
      toolErrors,
      toolBlocked,
      totalToolDurationMs: Math.round(totalToolDurationMs),
      status,
    };
  });

  return {
    turns,
    totalTokens,
    totalPromptTokens,
    totalCachedTokens,
    totalCompletionTokens,
    overallCacheHitPct:
      totalPromptTokens > 0
        ? Math.min(100, Math.round((totalCachedTokens / totalPromptTokens) * 100))
        : null,
    avgTtftMs: ttftCount > 0 ? Math.round(ttftSum / ttftCount) : null,
    avgTokensPerSec: tpsCount > 0 ? Math.round((tpsSum / tpsCount) * 10) / 10 : null,
    totalToolCalls,
  };
}
