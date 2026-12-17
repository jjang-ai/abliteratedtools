// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentConfig, AgentMessage, ContextChip } from "@abliterated/contracts";

export interface ContextHealth {
  pct: number;
  level: "ok" | "warn" | "critical";
  remainingTokens: number;
  willAutoCompact: boolean;
}

export interface PromptContextBreakdown {
  systemAndRulesTokens: number;
  toolSchemasTokens: number;
  attachedChipsTokens: number;
  historyTokens: number;
  outputReserveTokens: number;
  totalEstimatedInputTokens: number;
  freeHeadroomTokens: number;
  maxContextTokens: number;
  activeToolsetCount: number;
  activeMcpCount: number;
}

const BASE_AUTONOMOUS_SCHEMA_ESTIMATE = 920;

const TOOLSET_SCHEMA_ESTIMATE: Record<keyof AgentConfig["enabledTools"], number> = {
  filesystem: 1350,
  git: 520,
  terminal: 780,
  httpWorkbench: 1150,
  scanners: 920,
  engagementDb: 380,
};

/**
 * Conservative token estimator (~3.6 chars/token + per-message framing overhead)
 * covering message content, reasoning traces, and tool call summaries/previews.
 */
export function estimateTextTokens(text: string | undefined | null): number {
  if (!text) return 0;
  return Math.ceil(text.length / 3.6);
}

export function estimateMessageTokens(msg: Pick<AgentMessage, "content" | "reasoningTrace" | "toolCalls">): number {
  let total = 12 + estimateTextTokens(msg.content) + estimateTextTokens(msg.reasoningTrace);
  if (msg.toolCalls && msg.toolCalls.length > 0) {
    for (const tc of msg.toolCalls) {
      total += 16 + estimateTextTokens(tc.toolName) + estimateTextTokens(tc.summary) + estimateTextTokens(tc.outputPreview);
    }
  }
  return total;
}

export function estimateThreadTokens(
  messages: Array<Pick<AgentMessage, "content" | "reasoningTrace" | "toolCalls">>
): number {
  let total = 0;
  for (const m of messages) {
    total += estimateMessageTokens(m);
  }
  return total;
}

const MAX_DISPATCHED_CHIP_PAYLOAD_CHARS = 6000;

function finitePositive(v: unknown, fallback: number): number {
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? v : fallback;
}

function finiteNonNeg(v: unknown, fallback = 0): number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : fallback;
}

/**
 * Clamps requested output tokens against both the discovered model's maxOutputTokens
 * AND remaining context headroom (contextLength - usedPromptTokens - safetyMargin).
 */
export function clampRequestedMaxTokens(
  requestedMaxTokens: number | null | undefined,
  modelMaxOutputTokens: number | undefined | null,
  modelMaxContextTokens: number | undefined | null,
  estimatedPromptTokens: number,
  modelDefaultOutputTokens?: number | undefined | null
): number {
  const autoTarget =
    typeof modelDefaultOutputTokens === "number" && Number.isFinite(modelDefaultOutputTokens) && modelDefaultOutputTokens > 0
      ? modelDefaultOutputTokens
      : typeof modelMaxOutputTokens === "number" && Number.isFinite(modelMaxOutputTokens) && modelMaxOutputTokens > 0
        ? Math.min(modelMaxOutputTokens, 32768)
        : 16384;
  const rawRequested = requestedMaxTokens === null || requestedMaxTokens === undefined ? autoTarget : requestedMaxTokens;
  let effective = Math.max(256, Math.floor(finitePositive(rawRequested, 4096)));
  if (typeof modelMaxOutputTokens === "number" && Number.isFinite(modelMaxOutputTokens) && modelMaxOutputTokens > 0) {
    effective = Math.min(effective, Math.floor(modelMaxOutputTokens));
  }
  if (typeof modelMaxContextTokens === "number" && Number.isFinite(modelMaxContextTokens) && modelMaxContextTokens > 0) {
    const safetyMargin = 512;
    const headroom =
      Math.floor(modelMaxContextTokens) - Math.floor(finiteNonNeg(estimatedPromptTokens, 0)) - safetyMargin;
    if (headroom > 256) {
      effective = Math.min(effective, headroom);
    } else {
      effective = Math.min(effective, 256);
    }
  }
  return Math.max(256, effective);
}

/**
 * Selects as much recent thread history as safely fits within the discovered model's
 * context window (replacing rigid turn-count truncation). Always preserves newest turns first.
 */
export function selectHistoryForBudget(
  messages: AgentMessage[],
  maxContextTokens: number,
  maxOutputTokens: number,
  reservePromptTokens: number,
  toolSchemasOverhead?: number
): AgentMessage[] {
  const safeMaxCtx = Math.max(4096, Math.floor(finitePositive(maxContextTokens, 131072)));
  const safeOut = Math.min(Math.max(256, Math.floor(finitePositive(maxOutputTokens, 4096))), Math.floor(safeMaxCtx * 0.5));
  const safeReserve = Math.floor(finiteNonNeg(reservePromptTokens, 0));
  const systemAndToolsOverhead =
    typeof toolSchemasOverhead === "number" && Number.isFinite(toolSchemasOverhead) && toolSchemasOverhead >= 0
      ? Math.floor(toolSchemasOverhead) + 520
      : Math.min(Math.floor(safeMaxCtx * 0.35), 4200);
  const budget = Math.max(1024, safeMaxCtx - safeOut - safeReserve - systemAndToolsOverhead);

  const selectedReversed: AgentMessage[] = [];
  let used = 0;
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const msg = messages[i];
    if (msg.role !== "user" && msg.role !== "assistant") continue;
    const cost = estimateMessageTokens(msg);
    if (used + cost > budget && selectedReversed.length > 0) {
      break;
    }
    selectedReversed.push(msg);
    used += cost;
  }
  selectedReversed.reverse();
  return selectedReversed;
}

export function shouldAutoCompact(
  usedTokens: number,
  maxContextTokens: number,
  thresholdPct: number,
  messageCount: number
): boolean {
  if (!Number.isFinite(maxContextTokens) || maxContextTokens <= 0) return false;
  const clampedThreshold = Math.max(60, Math.min(95, thresholdPct || 85));
  const pct = (Math.max(0, usedTokens) / maxContextTokens) * 100;
  // Normal auto-compaction requires >= 4 messages; allow emergency compaction on 2-3 message
  // threads only when payload genuinely exceeds 96% of the context window.
  if (messageCount < 2) return false;
  if (messageCount < 4) return pct >= 96;
  return pct >= clampedThreshold;
}

export function computeContextHealth(
  usedTokens: number,
  maxContextTokens: number,
  thresholdPct = 85
): ContextHealth {
  const safeMax = Math.max(1, finitePositive(maxContextTokens, 131072));
  const safeUsed = finiteNonNeg(usedTokens, 0);
  const pct = Math.min(100, Math.round((safeUsed / safeMax) * 100));
  const clampedThreshold = Math.max(60, Math.min(95, finitePositive(thresholdPct, 85)));
  const level: ContextHealth["level"] =
    pct >= Math.max(90, clampedThreshold)
      ? "critical"
      : pct >= Math.max(72, clampedThreshold - 12)
        ? "warn"
        : "ok";
  return {
    pct,
    level,
    remainingTokens: Math.max(0, safeMax - safeUsed),
    willAutoCompact: pct >= clampedThreshold,
  };
}

/**
 * Estimates per-bucket prompt token allocation across system prompt + workspace rules,
 * enabled tool schemas + MCP servers, attached context chips, conversation history,
 * and reserved output headroom.
 */
export function computePromptContextBreakdown(input: {
  messages: Array<Pick<AgentMessage, "content" | "reasoningTrace" | "toolCalls">>;
  reportedContextTokens?: number;
  maxContextTokens: number;
  requestedMaxTokens: number | null | undefined;
  modelMaxOutputTokens?: number | null;
  modelDefaultOutputTokens?: number | null;
  enabledTools: AgentConfig["enabledTools"];
  activeMcpCount: number;
  attachedChips: Array<Pick<ContextChip, "label" | "detail" | "payload">>;
  workspaceRulesChars?: number;
  preferReportedWhenLower?: boolean;
}): PromptContextBreakdown {
  const safeMax = Math.max(4096, Math.floor(finitePositive(input.maxContextTokens, 131072)));
  const systemAndRulesTokens = 520 + Math.ceil(finiteNonNeg(input.workspaceRulesChars, 0) / 3.6);

  let toolSchemasTokens = BASE_AUTONOMOUS_SCHEMA_ESTIMATE;
  let activeToolsetCount = 0;
  for (const key of Object.keys(TOOLSET_SCHEMA_ESTIMATE) as Array<keyof AgentConfig["enabledTools"]>) {
    if (input.enabledTools[key]) {
      toolSchemasTokens += TOOLSET_SCHEMA_ESTIMATE[key];
      activeToolsetCount += 1;
    }
  }
  const safeMcp = Math.floor(finiteNonNeg(input.activeMcpCount, 0));
  toolSchemasTokens += safeMcp * 240;

  let attachedChipsTokens = 0;
  for (const chip of input.attachedChips) {
    const cappedPayload =
      chip.payload && chip.payload.length > MAX_DISPATCHED_CHIP_PAYLOAD_CHARS
        ? chip.payload.slice(0, MAX_DISPATCHED_CHIP_PAYLOAD_CHARS)
        : chip.payload;
    attachedChipsTokens +=
      16 +
      estimateTextTokens(chip.label) +
      estimateTextTokens(chip.detail) +
      estimateTextTokens(cappedPayload);
  }

  const estimatedHistory = estimateThreadTokens(input.messages);
  const overhead = systemAndRulesTokens + toolSchemasTokens + attachedChipsTokens;
  const reported = Math.floor(finiteNonNeg(input.reportedContextTokens, 0));
  const historyTokens =
    input.preferReportedWhenLower && reported > 0
      ? Math.max(0, reported - overhead)
      : Math.max(estimatedHistory, reported > overhead ? reported - overhead : 0);

  const totalEstimatedInputTokens = overhead + historyTokens;
  const outputReserveTokens = clampRequestedMaxTokens(
    input.requestedMaxTokens,
    input.modelMaxOutputTokens,
    safeMax,
    totalEstimatedInputTokens,
    input.modelDefaultOutputTokens
  );
  const freeHeadroomTokens = Math.max(0, safeMax - totalEstimatedInputTokens - outputReserveTokens);

  return {
    systemAndRulesTokens,
    toolSchemasTokens,
    attachedChipsTokens,
    historyTokens,
    outputReserveTokens,
    totalEstimatedInputTokens,
    freeHeadroomTokens,
    maxContextTokens: safeMax,
    activeToolsetCount,
    activeMcpCount: safeMcp,
  };
}
