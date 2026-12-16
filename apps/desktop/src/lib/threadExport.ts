// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentThread } from "@abliterated/contracts";
import { computeThreadTelemetry, formatTokenCount } from "./agentTelemetry";
import { sanitizeMarkdownInline, sanitizeMarkdownTableCell } from "./agentSecurity";

function computeSafeBacktickFence(body: string): string {
  let maxRun = 2;
  const matches = body.match(/`+/g);
  if (matches) {
    for (const m of matches) {
      if (m.length > maxRun) maxRun = m.length;
    }
  }
  return "`".repeat(maxRun + 1);
}

function stripControlAndNormalizeNewlines(raw: string): string {
  return raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/\r\n|\r/g, "\n");
}

function formatSafeInlineCode(raw: string): string {
  const clean = sanitizeMarkdownInline(raw);
  return `\`${clean}\``;
}

/**
 * Exports a single AgentThread into a hardened, secret-free Markdown transcript
 * with telemetry summary, per-turn metrics, tool traces, and dynamic-fenced reasoning blocks.
 */
export function exportThreadToMarkdown(thread: AgentThread, workspaceName?: string): string {
  const tel = computeThreadTelemetry(thread);
  const cfg = thread.config;
  const effectiveModel = cfg.customModelOverride.trim() || cfg.modelId.trim() || "auto";
  const safeTitle = sanitizeMarkdownTableCell(thread.title || "Agent Thread");
  const safeWs = workspaceName ? sanitizeMarkdownTableCell(workspaceName) : null;

  let totalCompletion = 0;
  for (const m of thread.messages) {
    if (m.role === "assistant" && typeof m.completionTokens === "number" && Number.isFinite(m.completionTokens) && m.completionTokens > 0) {
      totalCompletion += m.completionTokens;
    }
  }

  const lines: string[] = [
    `# Agent Thread — ${safeTitle}`,
    "",
    ...(safeWs ? [`- **Workspace:** ${safeWs}`] : []),
    `- **Provider / Model:** ${formatSafeInlineCode(`${cfg.provider}/${effectiveModel}`)} (${formatSafeInlineCode(cfg.wireFormat)})`,
    `- **Reasoning Effort:** ${formatSafeInlineCode(cfg.reasoningEffort)} · **Persona:** ${formatSafeInlineCode(cfg.persona)} · **Policy:** ${formatSafeInlineCode(cfg.policy)}`,
    `- **Telemetry:** ${tel.turns} turn${tel.turns === 1 ? "" : "s"} · ${formatTokenCount(tel.totalTokens)} total (Prompt: ${formatTokenCount(tel.totalPromptTokens)}, Cached: ${formatTokenCount(tel.totalCachedTokens)}${tel.cacheHitPct !== null ? ` / ${tel.cacheHitPct}% hit` : ""}, Completion: ${formatTokenCount(totalCompletion)}) · ${tel.toolCallsCount} tool call${tel.toolCallsCount === 1 ? "" : "s"}${tel.avgTtftMs !== null ? ` · Avg TTFT ${tel.avgTtftMs}ms` : ""}${tel.avgTokPerSec !== null ? ` · ${tel.avgTokPerSec} tok/s` : ""}${thread.compactionCount ? ` · Compacted ×${thread.compactionCount}` : ""}`,
    "",
  ];

  for (let i = 0; i < thread.messages.length; i += 1) {
    const m = thread.messages[i];
    const safeTs = sanitizeMarkdownTableCell(m.timestamp || "");
    const heading =
      m.role === "user"
        ? `## Operator${safeTs ? ` *(${safeTs})*` : ""}`
        : m.role === "system"
          ? `## System${safeTs ? ` *(${safeTs})*` : ""}`
          : `## Agent (${sanitizeMarkdownTableCell(`${m.providerUsed ?? cfg.provider}/${m.modelUsed ?? effectiveModel}`)})${safeTs ? ` *(${safeTs})*` : ""}`;

    lines.push(heading, "");

    if (m.contextChips && m.contextChips.length > 0) {
      const chipList = m.contextChips
        .map((c) => formatSafeInlineCode(`${c.label} (${c.detail})`))
        .join(", ");
      lines.push(`> **Attached Context:** ${chipList}`, "");
    }

    if (m.role === "assistant") {
      const metaBits: string[] = [];
      if (typeof m.tokensUsed === "number" && Number.isFinite(m.tokensUsed) && m.tokensUsed > 0) {
        metaBits.push(`${formatTokenCount(m.tokensUsed)} tok`);
      }
      if (typeof m.cachedTokens === "number" && Number.isFinite(m.cachedTokens) && m.cachedTokens > 0) {
        metaBits.push(`${formatTokenCount(m.cachedTokens)} cached`);
      }
      if (typeof m.ttftMs === "number" && Number.isFinite(m.ttftMs) && m.ttftMs > 0) {
        metaBits.push(`TTFT ${Math.round(m.ttftMs)}ms`);
      }
      if (typeof m.tokensPerSec === "number" && Number.isFinite(m.tokensPerSec) && m.tokensPerSec > 0) {
        metaBits.push(`${m.tokensPerSec} tok/s`);
      }
      if (metaBits.length > 0) {
        lines.push(`> **Metrics:** ${metaBits.join(" · ")}`, "");
      }
    }

    if (m.reasoningTrace && m.reasoningTrace.trim()) {
      const cleanTrace = stripControlAndNormalizeNewlines(m.reasoningTrace.trim());
      const fence = computeSafeBacktickFence(cleanTrace);
      lines.push("<details><summary>Reasoning Trace</summary>", "", `${fence}text`, cleanTrace, fence, "", "</details>", "");
    }

    const body = stripControlAndNormalizeNewlines(m.content || "").trim();
    if (body) {
      const fence = computeSafeBacktickFence(body);
      lines.push(`${fence}markdown`, body, fence, "");
    } else {
      lines.push("_(No text content)_", "");
    }

    if (m.toolCalls && m.toolCalls.length > 0) {
      lines.push("**Tool Calls:**");
      for (const tc of m.toolCalls) {
        const dur = typeof tc.durationMs === "number" && Number.isFinite(tc.durationMs) ? ` (${Math.round(tc.durationMs)}ms)` : "";
        lines.push(
          `- ${formatSafeInlineCode(tc.toolName)} [${sanitizeMarkdownTableCell(tc.status)}]${dur}: ${sanitizeMarkdownTableCell(tc.summary)}`
        );
      }
      lines.push("");
    }
  }

  return lines.join("\n").trimEnd() + "\n";
}

/**
 * Exports an AgentThread as a secret-free structured JSON archive (schemaVersion 1.0)
 * containing config, aggregate telemetry, and full message + tool traces.
 */
export function exportThreadToJson(thread: AgentThread, workspaceName?: string): string {
  const tel = computeThreadTelemetry(thread);
  const cfg = thread.config;
  const effectiveModel = cfg.customModelOverride.trim() || cfg.modelId.trim() || "auto";

  const payload = {
    schemaVersion: "1.0",
    exportedAt: new Date().toISOString(),
    workspaceName: workspaceName || null,
    thread: {
      id: thread.id,
      title: thread.title,
      createdAt: thread.createdAt,
      pinned: Boolean(thread.pinned),
      swarmId: thread.swarmId ?? null,
      swarmLaneId: thread.swarmLaneId ?? null,
      swarmLaneRole: thread.swarmLaneRole ?? null,
      contextTokens: thread.contextTokens,
      maxContextTokens: thread.maxContextTokens,
      maxOutputTokens: thread.maxOutputTokens ?? null,
      compactionCount: thread.compactionCount ?? 0,
      config: {
        provider: cfg.provider,
        wireFormat: cfg.wireFormat,
        modelId: effectiveModel,
        reasoningEffort: cfg.reasoningEffort,
        thinkingTokenBudget: cfg.thinkingTokenBudget,
        persona: cfg.persona,
        policy: cfg.policy,
        orchestrationMode: cfg.orchestrationMode,
        temperature: cfg.temperature,
        topP: cfg.topP,
        topK: cfg.topK,
        maxTokens: cfg.maxTokens,
        toolChoice: cfg.toolChoice,
        responseFormat: cfg.responseFormat,
        zdrEnabled: cfg.zdrEnabled,
        scrubWorkerEnv: cfg.scrubWorkerEnv,
        quarantineTargetData: cfg.quarantineTargetData,
        autoCompactEnabled: cfg.autoCompactEnabled,
        autoCompactThresholdPct: cfg.autoCompactThresholdPct,
        maxToolRounds: cfg.maxToolRounds,
        enabledTools: cfg.enabledTools,
        activeMcpServers: cfg.activeMcpServers,
      },
    },
    telemetry: {
      turns: tel.turns,
      totalTokens: tel.totalTokens,
      totalPromptTokens: tel.totalPromptTokens,
      totalCachedTokens: tel.totalCachedTokens,
      cacheHitPct: tel.cacheHitPct,
      toolCallsCount: tel.toolCallsCount,
      avgTtftMs: tel.avgTtftMs,
      avgTokPerSec: tel.avgTokPerSec,
      avgReasoningSec: tel.avgReasoningSec,
    },
    messages: thread.messages.map((m) => ({
      id: m.id,
      role: m.role,
      timestamp: m.timestamp,
      providerUsed: m.providerUsed ?? null,
      modelUsed: m.modelUsed ?? null,
      reasoningEffortUsed: m.reasoningEffortUsed ?? null,
      tokensUsed: m.tokensUsed ?? null,
      promptTokens: m.promptTokens ?? null,
      completionTokens: m.completionTokens ?? null,
      cachedTokens: m.cachedTokens ?? null,
      ttftMs: m.ttftMs ?? null,
      totalMs: m.totalMs ?? null,
      tokensPerSec: m.tokensPerSec ?? null,
      reasoningDurationSec: m.reasoningDurationSec ?? null,
      contextChips: (m.contextChips ?? []).map((c) => ({
        kind: c.kind,
        label: c.label,
        detail: c.detail,
      })),
      content: m.content,
      reasoningTrace: m.reasoningTrace ?? null,
      toolCalls: (m.toolCalls ?? []).map((tc) => ({
        toolName: tc.toolName,
        status: tc.status,
        scopeStatus: tc.scopeStatus ?? null,
        summary: tc.summary,
        durationMs: tc.durationMs ?? null,
        filePath: tc.filePath ?? null,
      })),
    })),
  };

  return JSON.stringify(payload, null, 2);
}

/**
 * Formats an AgentThread into a deterministic plain-text transcript ideal for
 * side-by-side Monaco Diff comparison across forked branches or alternative models.
 */
export function buildThreadDiffDocument(thread: AgentThread): string {
  const tel = computeThreadTelemetry(thread);
  const cfg = thread.config;
  const effectiveModel = cfg.customModelOverride.trim() || cfg.modelId.trim() || "auto";
  const safeEffectiveModel = sanitizeMarkdownInline(effectiveModel);
  const lines: string[] = [
    `# Thread: ${sanitizeMarkdownInline(thread.title || "Agent Thread")}`,
    `# Model: ${sanitizeMarkdownInline(cfg.provider)}/${safeEffectiveModel} · Effort: ${sanitizeMarkdownInline(cfg.reasoningEffort)} · Wire: ${sanitizeMarkdownInline(cfg.wireFormat)}`,
    `# Telemetry: ${tel.turns} turns · ${formatTokenCount(tel.totalTokens)} tok${tel.cacheHitPct !== null ? ` (${tel.cacheHitPct}% cache)` : ""} · ${tel.toolCallsCount} tools`,
    "",
  ];

  if (thread.messages.length === 0) {
    lines.push("(No messages in this thread yet.)");
    return lines.join("\n") + "\n";
  }

  let turnNum = 0;
  for (const m of thread.messages) {
    if (m.role === "user") turnNum += 1;
    const label =
      m.role === "user"
        ? `--- Turn ${turnNum} · Operator ---`
        : m.role === "system"
          ? `--- System ---`
          : `--- Turn ${Math.max(1, turnNum)} · Agent (${sanitizeMarkdownInline(m.modelUsed ?? effectiveModel)}) ---`;
    lines.push(label);
    const body = stripControlAndNormalizeNewlines(m.content || "").trim();
    lines.push(body || "(no text content)");
    if (m.toolCalls && m.toolCalls.length > 0) {
      lines.push("[Tools]");
      for (const tc of m.toolCalls) {
        lines.push(`- ${sanitizeMarkdownInline(tc.toolName)} [${sanitizeMarkdownInline(tc.status)}]: ${sanitizeMarkdownInline(tc.summary)}`);
      }
    }
    lines.push("");
  }

  return lines.join("\n");
}
