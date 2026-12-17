// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentThread, SwarmLaneStatus, SwarmSession } from "@abliterated/contracts";
import type { SwarmAggregateStats } from "./swarmHarness";
import { computeThreadTelemetry, formatTokenCount } from "./agentTelemetry";
import { computeContextHealth, type ContextHealth } from "./contextBudget";
import { parseFileReferenceToken } from "./chatFileLinks";
import { isVirtualDiffPath, relativeToRoot, resolvePathWithinRoot } from "./pathUtils";

const MAX_REFERENCED_FILES = 64;
const MAX_PROSE_SCAN_CHARS = 32_768;
const ANY_URI_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]+:/;

export interface SwarmToolBreakdownEntry {
  toolName: string;
  count: number;
  errors: number;
}

export interface SwarmLaneSnapshot {
  id: string;
  threadId: string;
  kind: "lane" | "coordinator";
  index: number | null;
  label: string;
  shortLabel: string;
  focus: string;
  status: SwarmLaneStatus;
  isRunning: boolean;
  readOnly: boolean;
  provider: string;
  modelId: string;
  reasoningEffort: string;
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  cacheHitPct: number | null;
  totalTokens: number;
  contextTokens: number;
  maxContextTokens: number;
  contextPct: number;
  contextLevel: ContextHealth["level"];
  compactionCount: number;
  toolCallsTotal: number;
  toolCallsSuccess: number;
  toolCallsError: number;
  toolBreakdown: SwarmToolBreakdownEntry[];
  avgTtftMs: number | null;
  avgTokPerSec: number | null;
  latestOutput: string;
  latestReasoning: string;
  referencedFiles: string[];
  lastError: string | null;
}

export interface SwarmLaneComparison {
  left: SwarmLaneSnapshot;
  right: SwarmLaneSnapshot;
  sameLane: boolean;
  tokenDelta: number;
  promptTokenDelta: number;
  completionTokenDelta: number;
  cachedTokenDelta: number;
  toolDelta: number;
  contextPctDelta: number;
  ttftDeltaMs: number | null;
  tokPerSecDelta: number | null;
  sharedFiles: string[];
  onlyLeftFiles: string[];
  onlyRightFiles: string[];
  overlapPct: number | null;
}

function finiteNonNeg(v: unknown, fallback = 0): number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : fallback;
}

function isCaseInsensitiveRoot(workspaceRoot: string): boolean {
  const trimmed = workspaceRoot.trim().replace(/\\/g, "/");
  return /^[A-Za-z]:(\/|$)/.test(trimmed) || trimmed.startsWith("//");
}

function normalizeConfinedFileRef(rawCandidate: string, workspaceRoot: string): string | null {
  const trimmed = rawCandidate.trim();
  if (!trimmed || trimmed.includes("\0") || /[\x00-\x1f\x7f]/.test(trimmed)) return null;
  if (isVirtualDiffPath(trimmed)) return null;

  // Strip optional line/column suffixes via parseFileReferenceToken when possible,
  // while still accepting toolCall.filePath values that may not have a known extension
  // as long as they are not external URI schemes and safely resolve inside workspaceRoot.
  const parsed = parseFileReferenceToken(trimmed);
  if (!parsed && ANY_URI_SCHEME_RE.test(trimmed)) return null;
  const candidatePath = parsed ? parsed.path : trimmed;
  if (isVirtualDiffPath(candidatePath)) return null;

  if (workspaceRoot.trim()) {
    const resolved = resolvePathWithinRoot(workspaceRoot, candidatePath);
    if (!resolved) return null;
    const rel = relativeToRoot(workspaceRoot, resolved).replace(/\\/g, "/").replace(/^\/+/, "");
    return rel || null;
  }

  // Without a workspace root, only accept safe relative paths validated by parseFileReferenceToken
  if (!parsed) return null;
  const fwd = parsed.path.replace(/\\/g, "/");
  if (fwd.startsWith("/") || /^[A-Za-z]:/.test(fwd) || fwd.startsWith("//")) return null;
  return fwd;
}

/**
 * Strips fenced code blocks (``` or ~~~) per CommonMark rules (backtick fence info strings
 * cannot contain backticks) so inline file citation scanning skips pasted code blocks.
 */
function stripFencedBlocks(markdown: string): string {
  const lines = markdown.split(/\r\n|\r|\n/);
  const kept: string[] = [];
  let inFence: { ch: string; len: number } | null = null;
  for (const line of lines) {
    const trimmed = line.trimStart();
    if (!inFence) {
      const open = /^(`{3,}|~{3,})/.exec(trimmed);
      if (open) {
        const ch = open[1][0];
        const len = open[1].length;
        // CommonMark §4.5: backtick code fence info strings cannot contain backticks
        if (ch === "`" && trimmed.slice(len).includes("`")) {
          kept.push(line);
          continue;
        }
        inFence = { ch, len };
        continue;
      }
      kept.push(line);
    } else {
      const closeRe = inFence.ch === "`" ? /^`+\s*$/ : /^~+\s*$/;
      if (closeRe.test(trimmed) && trimmed.trim().length >= inFence.len) {
        inFence = null;
      }
    }
  }
  return kept.join("\n");
}

function extractReferencedFiles(thread: AgentThread | undefined, workspaceRoot: string): string[] {
  if (!thread) return [];
  const ci = isCaseInsensitiveRoot(workspaceRoot);
  const seen = new Map<string, string>();

  const record = (raw: string | undefined) => {
    if (!raw || seen.size >= MAX_REFERENCED_FILES) return;
    const normalized = normalizeConfinedFileRef(raw, workspaceRoot);
    if (!normalized) return;
    const key = ci ? normalized.toLowerCase() : normalized;
    if (!seen.has(key)) {
      seen.set(key, normalized);
    }
  };

  for (const msg of thread.messages) {
    if (seen.size >= MAX_REFERENCED_FILES) break;
    if (msg.role !== "assistant") continue;
    for (const tc of msg.toolCalls ?? []) {
      if (seen.size >= MAX_REFERENCED_FILES) break;
      if (tc.filePath) record(tc.filePath);
    }
    if (msg.content && seen.size < MAX_REFERENCED_FILES) {
      const prose = stripFencedBlocks(msg.content.slice(0, MAX_PROSE_SCAN_CHARS));
      const mdLinkRe = /\[[^\]\n]+\]\(([^)\n]+)\)/g;
      let match: RegExpExecArray | null;
      while ((match = mdLinkRe.exec(prose)) !== null) {
        if (seen.size >= MAX_REFERENCED_FILES) break;
        const parsed = parseFileReferenceToken(match[1]);
        if (parsed) record(parsed.path);
      }
      if (seen.size < MAX_REFERENCED_FILES) {
        const codeSpanRe = /(`+)(?!`)([^`\n]+?)(?<!`)\1(?!`)/g;
        while ((match = codeSpanRe.exec(prose)) !== null) {
          if (seen.size >= MAX_REFERENCED_FILES) break;
          const parsed = parseFileReferenceToken(match[2]);
          if (parsed) record(parsed.path);
        }
      }
    }
  }

  return Array.from(seen.values()).sort((a, b) => a.localeCompare(b));
}

function collectToolBreakdown(thread: AgentThread | undefined): {
  total: number;
  success: number;
  error: number;
  breakdown: SwarmToolBreakdownEntry[];
} {
  if (!thread) return { total: 0, success: 0, error: 0, breakdown: [] };
  let total = 0;
  let success = 0;
  let error = 0;
  const byName = new Map<string, { count: number; errors: number }>();

  for (const msg of thread.messages) {
    if (msg.role !== "assistant") continue;
    for (const tc of msg.toolCalls ?? []) {
      total += 1;
      if (tc.status === "error" || tc.status === "blocked") {
        error += 1;
      } else if (tc.status === "success") {
        success += 1;
      }
      const cur = byName.get(tc.toolName) ?? { count: 0, errors: 0 };
      cur.count += 1;
      if (tc.status === "error" || tc.status === "blocked") cur.errors += 1;
      byName.set(tc.toolName, cur);
    }
  }

  const breakdown: SwarmToolBreakdownEntry[] = Array.from(byName.entries())
    .map(([toolName, info]) => ({ toolName, count: info.count, errors: info.errors }))
    .sort((a, b) => b.count - a.count || a.toolName.localeCompare(b.toolName));

  return { total, success, error, breakdown };
}

function extractLatestAssistantFields(thread: AgentThread | undefined): {
  latestOutput: string;
  latestReasoning: string;
} {
  if (!thread) return { latestOutput: "", latestReasoning: "" };
  const outputs: string[] = [];
  let latestReasoning = "";
  for (const m of thread.messages) {
    if (m.role !== "assistant") continue;
    const text = m.content.trim();
    if (text) outputs.push(text);
    const reason = m.reasoningTrace?.trim();
    if (reason) latestReasoning = reason;
  }
  const latestOutput =
    outputs.length <= 1
      ? (outputs[0] ?? "")
      : outputs.map((c, idx) => `[Turn ${idx + 1}]\n${c}`).join("\n\n---\n\n");
  return { latestOutput, latestReasoning };
}

/**
 * Builds normalized comparison snapshots for every worker lane in a SwarmSession
 * plus the Coordinator Synthesis thread.
 */
export function buildSwarmLaneSnapshots(
  session: SwarmSession,
  threads: readonly AgentThread[],
  stats: SwarmAggregateStats,
  workspaceRoot: string
): SwarmLaneSnapshot[] {
  const threadById = new Map<string, AgentThread>(threads.map((t) => [t.id, t]));
  const laneMetricsById = new Map(stats.perLane.map((m) => [m.laneId, m]));

  const snapshots: SwarmLaneSnapshot[] = session.lanes.map((lane) => {
    const thread = threadById.get(lane.threadId);
    const metrics = laneMetricsById.get(lane.id);
    const tools = collectToolBreakdown(thread);
    const { latestOutput, latestReasoning } = extractLatestAssistantFields(thread);

    const promptTokens = finiteNonNeg(metrics?.promptTokens, 0);
    const completionTokens = finiteNonNeg(metrics?.completionTokens, 0);
    const cachedTokens = finiteNonNeg(metrics?.cachedTokens, 0);
    const totalTokens = finiteNonNeg(metrics?.totalTokens, promptTokens + completionTokens);
    const cacheHitPct =
      promptTokens > 0 ? Math.min(100, Math.round((cachedTokens / promptTokens) * 100)) : null;

    const maxCtx = Math.max(1024, finiteNonNeg(metrics?.maxContextTokens ?? thread?.maxContextTokens, 131072));
    const ctxTokens = finiteNonNeg(metrics?.contextTokens ?? thread?.contextTokens, 0);
    const threshold = finiteNonNeg(thread?.config.autoCompactThresholdPct, 85);
    const health = metrics?.health ?? computeContextHealth(ctxTokens, maxCtx, threshold);
    const isRunning = Boolean(metrics?.isRunning);

    return {
      id: lane.id,
      threadId: lane.threadId,
      kind: "lane",
      index: lane.index,
      label: `Lane ${lane.index}: ${lane.title}`,
      shortLabel: `L${lane.index} · ${lane.title}`,
      focus: lane.focus || lane.instruction,
      status: isRunning ? "running" : lane.status,
      isRunning,
      readOnly: lane.readOnly,
      provider: thread?.config.provider ?? session.providerId,
      modelId: thread ? thread.config.customModelOverride.trim() || thread.config.modelId || session.modelId : session.modelId,
      reasoningEffort: thread?.config.reasoningEffort ?? "default",
      promptTokens,
      completionTokens,
      cachedTokens,
      cacheHitPct,
      totalTokens,
      contextTokens: ctxTokens,
      maxContextTokens: maxCtx,
      contextPct: health.pct,
      contextLevel: health.level,
      compactionCount: finiteNonNeg(metrics?.compactionCount ?? thread?.compactionCount, 0),
      toolCallsTotal: tools.total,
      toolCallsSuccess: tools.success,
      toolCallsError: tools.error,
      toolBreakdown: tools.breakdown,
      avgTtftMs: metrics?.avgTtftMs ?? null,
      avgTokPerSec: metrics?.avgTokPerSec ?? null,
      latestOutput,
      latestReasoning,
      referencedFiles: extractReferencedFiles(thread, workspaceRoot),
      lastError: lane.lastError ?? null,
    };
  });

  // Append Coordinator Synthesis snapshot when the coordinator thread exists
  const coordThread = threadById.get(session.coordinatorThreadId);
  if (coordThread || session.coordinatorThreadId) {
    const tel = coordThread ? computeThreadTelemetry(coordThread) : null;
    const tools = collectToolBreakdown(coordThread);
    const { latestOutput, latestReasoning } = extractLatestAssistantFields(coordThread);

    let coordPrompt = 0;
    let coordCompletion = 0;
    if (coordThread) {
      for (const m of coordThread.messages) {
        if (m.role !== "assistant") continue;
        coordPrompt += finiteNonNeg(m.promptTokens, 0);
        coordCompletion += finiteNonNeg(m.completionTokens, 0);
      }
    }
    const coordCached = finiteNonNeg(tel?.totalCachedTokens, 0);
    const coordTotal = finiteNonNeg(tel?.totalTokens, 0) || coordPrompt + coordCompletion;
    const cacheHitPct =
      coordPrompt > 0 ? Math.min(100, Math.round((coordCached / coordPrompt) * 100)) : null;

    const maxCtx = Math.max(1024, finiteNonNeg(coordThread?.maxContextTokens, 131072));
    const ctxTokens = finiteNonNeg(coordThread?.contextTokens, 0);
    const threshold = finiteNonNeg(coordThread?.config.autoCompactThresholdPct, 85);
    const health = computeContextHealth(ctxTokens, maxCtx, threshold);
    const isRunning = stats.coordinatorRunning || session.status === "synthesizing";
    const status: SwarmLaneStatus = isRunning
      ? "running"
      : latestOutput
        ? "completed"
        : "queued";

    snapshots.push({
      id: "coordinator",
      threadId: session.coordinatorThreadId,
      kind: "coordinator",
      index: null,
      label: "Coordinator Synthesis",
      shortLabel: "Synthesis",
      focus: "Consolidated cross-lane synthesis & conflict resolution",
      status,
      isRunning,
      readOnly: true,
      provider: coordThread?.config.provider ?? session.providerId,
      modelId: coordThread
        ? coordThread.config.customModelOverride.trim() || coordThread.config.modelId || session.modelId
        : session.modelId,
      reasoningEffort: coordThread?.config.reasoningEffort ?? "default",
      promptTokens: coordPrompt,
      completionTokens: coordCompletion,
      cachedTokens: coordCached,
      cacheHitPct,
      totalTokens: coordTotal,
      contextTokens: ctxTokens,
      maxContextTokens: maxCtx,
      contextPct: health.pct,
      contextLevel: health.level,
      compactionCount: finiteNonNeg(coordThread?.compactionCount, 0),
      toolCallsTotal: tools.total,
      toolCallsSuccess: tools.success,
      toolCallsError: tools.error,
      toolBreakdown: tools.breakdown,
      avgTtftMs: tel?.avgTtftMs ?? null,
      avgTokPerSec: tel?.avgTokPerSec ?? null,
      latestOutput,
      latestReasoning,
      referencedFiles: extractReferencedFiles(coordThread, workspaceRoot),
      lastError: null,
    });
  }

  return snapshots;
}

/**
 * Compares two SwarmLaneSnapshots (deltas + workspace-confined file overlap).
 */
export function compareSwarmLanes(
  left: SwarmLaneSnapshot,
  right: SwarmLaneSnapshot,
  workspaceRoot = ""
): SwarmLaneComparison {
  const ci = isCaseInsensitiveRoot(workspaceRoot);
  const keyOf = (p: string) => (ci ? p.toLowerCase() : p);
  const leftKeys = new Set(left.referencedFiles.map(keyOf));
  const rightKeys = new Set(right.referencedFiles.map(keyOf));

  const sharedFiles: string[] = [];
  const onlyLeftFiles: string[] = [];
  const onlyRightFiles: string[] = [];

  for (const f of left.referencedFiles) {
    if (rightKeys.has(keyOf(f))) sharedFiles.push(f);
    else onlyLeftFiles.push(f);
  }
  for (const f of right.referencedFiles) {
    if (!leftKeys.has(keyOf(f))) onlyRightFiles.push(f);
  }

  const unionCount = sharedFiles.length + onlyLeftFiles.length + onlyRightFiles.length;
  const overlapPct = unionCount > 0 ? Math.round((sharedFiles.length / unionCount) * 100) : null;

  return {
    left,
    right,
    sameLane: left.threadId === right.threadId,
    tokenDelta: right.totalTokens - left.totalTokens,
    promptTokenDelta: right.promptTokens - left.promptTokens,
    completionTokenDelta: right.completionTokens - left.completionTokens,
    cachedTokenDelta: right.cachedTokens - left.cachedTokens,
    toolDelta: right.toolCallsTotal - left.toolCallsTotal,
    contextPctDelta: right.contextPct - left.contextPct,
    ttftDeltaMs:
      left.avgTtftMs !== null && right.avgTtftMs !== null
        ? Math.round(right.avgTtftMs - left.avgTtftMs)
        : null,
    tokPerSecDelta:
      left.avgTokPerSec !== null && right.avgTokPerSec !== null
        ? Number((right.avgTokPerSec - left.avgTokPerSec).toFixed(1))
        : null,
    sharedFiles,
    onlyLeftFiles,
    onlyRightFiles,
    overlapPct,
  };
}

/**
 * Builds a clean plain-text / Markdown document for Monaco Diff Editor comparison of a lane snapshot.
 */
export function buildSwarmDiffDocument(snap: SwarmLaneSnapshot): string {
  const headerLines = [
    `# ${snap.label}`,
    `# Model: ${snap.provider}/${snap.modelId || "auto"} · Effort: ${snap.reasoningEffort} · Status: ${snap.status.toUpperCase()}`,
    `# Telemetry: ${formatTokenCount(snap.totalTokens)} tok (${snap.cacheHitPct !== null ? `${snap.cacheHitPct}% cache hit` : "no cache"}) · Context: ${snap.contextPct}% · Tools: ${snap.toolCallsTotal} (${snap.toolCallsError} err)`,
    `# Referenced Files (${snap.referencedFiles.length}): ${snap.referencedFiles.slice(0, 12).join(", ") || "none"}`,
    "",
  ];
  const body = snap.latestOutput.trim()
    ? snap.latestOutput.trim()
    : snap.lastError
      ? `[Lane Error] ${snap.lastError}`
      : "(No assistant output recorded yet.)";
  return `${headerLines.join("\n")}${body}\n`;
}

function escapeMdCell(raw: string): string {
  return raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

function formatSafeInlineCode(raw: string): string {
  const clean = raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/`/g, "'")
    .trim();
  return `\`${clean}\``;
}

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

function formatSignedInt(delta: number, suffix = ""): string {
  if (delta === 0) return `0${suffix}`;
  return `${delta > 0 ? "+" : ""}${delta}${suffix}`;
}

function formatSignedTokens(delta: number): string {
  if (delta === 0) return "0";
  const sign = delta > 0 ? "+" : "-";
  return `${sign}${formatTokenCount(Math.abs(delta))}`;
}

/**
 * Renders a Markdown comparison report safe for PR comments / triage tickets
 * (escapes table/heading Markdown injection & uses dynamic fences against breakout/image beacons).
 */
export function renderSwarmComparisonMarkdown(
  sessionTitle: string,
  cmp: SwarmLaneComparison
): string {
  const { left, right } = cmp;
  const safeTitle = escapeMdCell(sessionTitle || "Agent Swarm");
  const safeLeftLabel = escapeMdCell(left.label);
  const safeRightLabel = escapeMdCell(right.label);

  const lines: string[] = [
    `# Swarm Lane Comparison — ${safeTitle}`,
    "",
    `- **Lane A:** ${safeLeftLabel} (${escapeMdCell(`${left.provider}/${left.modelId || "auto"}`)}, ${formatSafeInlineCode(left.status.toUpperCase())})`,
    `- **Lane B:** ${safeRightLabel} (${escapeMdCell(`${right.provider}/${right.modelId || "auto"}`)}, ${formatSafeInlineCode(right.status.toUpperCase())})`,
    "",
    "| Metric | Lane A | Lane B | Delta (B − A) |",
    "| --- | ---: | ---: | ---: |",
    `| Total Tokens | ${formatTokenCount(left.totalTokens)} | ${formatTokenCount(right.totalTokens)} | ${formatSignedTokens(cmp.tokenDelta)} |`,
    `| Prompt Tokens | ${formatTokenCount(left.promptTokens)} | ${formatTokenCount(right.promptTokens)} | ${formatSignedTokens(cmp.promptTokenDelta)} |`,
    `| Completion Tokens | ${formatTokenCount(left.completionTokens)} | ${formatTokenCount(right.completionTokens)} | ${formatSignedTokens(cmp.completionTokenDelta)} |`,
    `| Cached Tokens | ${formatTokenCount(left.cachedTokens)}${left.cacheHitPct !== null ? ` (${left.cacheHitPct}%)` : ""} | ${formatTokenCount(right.cachedTokens)}${right.cacheHitPct !== null ? ` (${right.cacheHitPct}%)` : ""} | ${formatSignedTokens(cmp.cachedTokenDelta)} |`,
    `| Context Usage | ${left.contextPct}% | ${right.contextPct}% | ${formatSignedInt(cmp.contextPctDelta, "%")} |`,
    `| Tool Calls (Errors) | ${left.toolCallsTotal} (${left.toolCallsError}) | ${right.toolCallsTotal} (${right.toolCallsError}) | ${formatSignedInt(cmp.toolDelta)} |`,
  ];

  if (left.avgTtftMs !== null || right.avgTtftMs !== null) {
    lines.push(
      `| Avg TTFT | ${left.avgTtftMs !== null ? `${Math.round(left.avgTtftMs)}ms` : "—"} | ${right.avgTtftMs !== null ? `${Math.round(right.avgTtftMs)}ms` : "—"} | ${cmp.ttftDeltaMs !== null ? formatSignedInt(cmp.ttftDeltaMs, "ms") : "—"} |`
    );
  }
  if (left.avgTokPerSec !== null || right.avgTokPerSec !== null) {
    lines.push(
      `| Avg Speed | ${left.avgTokPerSec !== null ? `${left.avgTokPerSec.toFixed(1)} tok/s` : "—"} | ${right.avgTokPerSec !== null ? `${right.avgTokPerSec.toFixed(1)} tok/s` : "—"} | ${cmp.tokPerSecDelta !== null ? `${cmp.tokPerSecDelta > 0 ? "+" : ""}${cmp.tokPerSecDelta.toFixed(1)} tok/s` : "—"} |`
    );
  }

  lines.push(
    "",
    `## Workspace File Overlap${cmp.overlapPct !== null ? ` (${cmp.overlapPct}% Jaccard)` : ""}`,
    `- **Shared (${cmp.sharedFiles.length}):** ${cmp.sharedFiles.length > 0 ? cmp.sharedFiles.map((f) => formatSafeInlineCode(f)).join(", ") : "_none_"}`,
    `- **Only Lane A (${cmp.onlyLeftFiles.length}):** ${cmp.onlyLeftFiles.length > 0 ? cmp.onlyLeftFiles.map((f) => formatSafeInlineCode(f)).join(", ") : "_none_"}`,
    `- **Only Lane B (${cmp.onlyRightFiles.length}):** ${cmp.onlyRightFiles.length > 0 ? cmp.onlyRightFiles.map((f) => formatSafeInlineCode(f)).join(", ") : "_none_"}`,
    ""
  );

  const renderSafeBlock = (heading: string, content: string) => {
    const clean = (content || "(No assistant output recorded yet.)").replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
    const fence = computeSafeBacktickFence(clean);
    lines.push(`## ${heading}`, `${fence}text`, clean, fence, "");
  };

  renderSafeBlock(`Lane A Output — ${safeLeftLabel}`, left.latestOutput);
  renderSafeBlock(`Lane B Output — ${safeRightLabel}`, right.latestOutput);

  return lines.join("\n");
}
