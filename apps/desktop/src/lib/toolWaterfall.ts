// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentThread, ToolCallCard } from "@abliterated/contracts";
import { sanitizeMarkdownTableCell } from "@/lib/agentSecurity";
import { isVirtualDiffPath, resolvePathWithinWorkspaceOrMounts } from "@/lib/pathUtils";

export const MAX_WATERFALL_ENTRIES = 500;
export const MAX_WATERFALL_TOOL_STATS = 8;
const MAX_DURATION_MS = 24 * 60 * 60 * 1000; // 24h finite safety ceiling

export type ToolWaterfallStatusFilter = "all" | ToolCallCard["status"];
export type ToolWaterfallSortMode = "recent" | "slowest";

export interface ToolWaterfallEntry {
  key: string;
  id: string;
  toolName: string;
  summary: string;
  status: ToolCallCard["status"];
  scopeStatus?: ToolCallCard["scopeStatus"];
  durationMs: number | null;
  threadId: string;
  threadTitle: string;
  isSwarmLane: boolean;
  messageId: string;
  timestamp: string;
  modelUsed?: string;
  filePath?: string;
  checkpointId?: string;
  argsPreview?: string;
  outputPreview?: string;
  outputTruncated?: boolean;
  outputTotalChars?: number;
  /** Cumulative start percentage (0..96) within the assistant turn */
  offsetPct: number;
  /** Bar width percentage (2..100 - offsetPct) within the assistant turn */
  widthPct: number;
  /** Bar width percentage (4..100) relative to maxDurationMs across visible entries */
  globalWidthPct: number;
  turnIndex: number;
  seqIndex: number;
}

export interface ToolLatencyStat {
  toolName: string;
  count: number;
  successCount: number;
  errorCount: number;
  blockedCount: number;
  runningCount: number;
  p50Ms: number | null;
  p95Ms: number | null;
  avgMs: number | null;
  maxMs: number | null;
  totalMs: number;
}

export interface ToolWaterfallSnapshot {
  entries: ToolWaterfallEntry[];
  totalUnfilteredCalls: number;
  totalCalls: number;
  truncatedCount: number;
  successCount: number;
  errorCount: number;
  blockedCount: number;
  runningCount: number;
  pendingApprovalCount: number;
  /** Pre-statusFilter facet counts (respecting threadFilter, query & toolNameFilter) for status pills */
  statusCounts: {
    success: number;
    error: number;
    blocked: number;
    running: number;
    awaitingApproval: number;
  };
  successRatePct: number | null;
  totalDurationMs: number;
  p50Ms: number | null;
  p95Ms: number | null;
  maxDurationMs: number;
  statsByTool: ToolLatencyStat[];
}

export interface ToolWaterfallOptions {
  threadFilter?: "all" | string;
  statusFilter?: ToolWaterfallStatusFilter;
  toolNameFilter?: string;
  query?: string;
  sort?: ToolWaterfallSortMode;
}

function safeDurationMs(raw: unknown): number | null {
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
    return null;
  }
  return Math.min(MAX_DURATION_MS, Math.round(raw));
}

function nearestRankPercentile(sortedAsc: number[], pct: number): number | null {
  if (sortedAsc.length === 0) return null;
  const rank = Math.ceil((pct / 100) * sortedAsc.length);
  const idx = Math.max(0, Math.min(sortedAsc.length - 1, rank - 1));
  return sortedAsc[idx];
}

export function formatDurationCompact(ms: number | null | undefined): string {
  const safe = safeDurationMs(ms);
  if (safe === null) return "—";
  if (safe < 1000) return `${safe}ms`;
  if (safe < 60_000) {
    const secs = safe / 1000;
    return `${secs.toFixed(secs >= 10 ? 1 : 2)}s`;
  }
  const mins = Math.floor(safe / 60_000);
  const remSec = Math.round((safe % 60_000) / 1000);
  return remSec > 0 ? `${mins}m ${remSec}s` : `${mins}m`;
}

export function resolveSafeToolFilePath(
  workspaceRoot: string | null | undefined,
  filePath: string | undefined,
  mountedFolders?: readonly { path: string; writable?: boolean }[]
): string | null {
  if (!workspaceRoot || !filePath) return null;
  const trimmed = filePath.trim();
  if (!trimmed) return null;
  // Block URI schemes (2+ letter schemes like https:, file:, javascript:; preserves Windows C:\) and virtual diff paths
  if (isVirtualDiffPath(trimmed) || /^[A-Za-z][A-Za-z0-9+.-]+:/.test(trimmed)) {
    return null;
  }
  return resolvePathWithinWorkspaceOrMounts(workspaceRoot, null, mountedFolders, trimmed);
}

function sanitizeMarkdownInlineCodeCell(raw: string): string {
  return raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/`/g, "'")
    .replace(/\|/g, "\\|")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

/**
 * Aggregates and builds a chronological staggered execution waterfall and per-tool
 * p50/p95 latency profile across all direct agent threads and multi-lane Swarm sessions.
 */
export function buildToolExecutionWaterfall(
  threads: readonly AgentThread[],
  opts: ToolWaterfallOptions = {}
): ToolWaterfallSnapshot {
  const threadFilter = opts.threadFilter ?? "all";
  const statusFilter = opts.statusFilter ?? "all";
  const toolNameFilter = (opts.toolNameFilter ?? "").trim().toLowerCase();
  const query = (opts.query ?? "").trim().toLowerCase();
  const sort = opts.sort ?? "recent";

  const rawEntries: ToolWaterfallEntry[] = [];
  const toolChipAggMap = new Map<
    string,
    {
      toolName: string;
      count: number;
      successCount: number;
      errorCount: number;
      blockedCount: number;
      runningCount: number;
      durations: number[];
      totalMs: number;
    }
  >();
  let totalUnfilteredCalls = 0;
  let globalSeq = 0;
  const statusCounts = {
    success: 0,
    error: 0,
    blocked: 0,
    running: 0,
    awaitingApproval: 0,
  };

  for (const thread of threads) {
    if (!thread || !Array.isArray(thread.messages)) continue;
    const isSwarmLane = Boolean(thread.swarmLaneId || thread.swarmId);
    const threadTitle =
      typeof thread.title === "string" && thread.title.trim()
        ? thread.title.trim()
        : thread.id;

    let turnIndex = 0;
    for (const msg of thread.messages) {
      if (!msg || !Array.isArray(msg.toolCalls) || msg.toolCalls.length === 0) {
        continue;
      }
      turnIndex += 1;
      totalUnfilteredCalls += msg.toolCalls.length;
      if (threadFilter !== "all" && thread.id !== threadFilter) {
        continue;
      }

      // Compute total duration of tool calls within this assistant turn for staggered offsets
      const turnDurations = msg.toolCalls.map((tc) => safeDurationMs(tc?.durationMs));
      const turnTotalMs = turnDurations.reduce<number>((sum, d) => sum + (d ?? 0), 0);
      let cumulativeMs = 0;

      for (let i = 0; i < msg.toolCalls.length; i += 1) {
        const tc = msg.toolCalls[i];
        if (!tc || typeof tc.toolName !== "string") continue;
        const durationMs = turnDurations[i];
        const callSeq = globalSeq++;

        let offsetPct = 0;
        let widthPct = durationMs === null && tc.status === "running" ? 14 : 4;
        if (turnTotalMs > 0) {
          const rawOffset = (cumulativeMs / turnTotalMs) * 100;
          offsetPct = Math.max(0, Math.min(96, Math.round(rawOffset * 10) / 10));
          const rawWidth = durationMs !== null ? (durationMs / turnTotalMs) * 100 : 8;
          widthPct = Math.max(
            2,
            Math.min(100 - offsetPct, Math.round(rawWidth * 10) / 10)
          );
          cumulativeMs += durationMs ?? 0;
        } else if (msg.toolCalls.length > 1) {
          const slice = 100 / msg.toolCalls.length;
          offsetPct = Math.max(0, Math.min(96, Math.round(i * slice * 10) / 10));
          widthPct = Math.max(2, Math.min(100 - offsetPct, Math.round(slice * 10) / 10));
        }

        if (query) {
          const hay = [
            tc.toolName,
            tc.summary ?? "",
            tc.filePath ?? "",
            threadTitle,
            msg.modelUsed ?? "",
            tc.argsPreview ?? "",
          ]
            .join("\n")
            .toLowerCase();
          if (!hay.includes(query)) {
            continue;
          }
        }

        // Accumulate per-tool chip stats respecting statusFilter (but BEFORE toolNameFilter)
        if (statusFilter === "all" || tc.status === statusFilter) {
          let chipBucket = toolChipAggMap.get(tc.toolName);
          if (!chipBucket) {
            chipBucket = {
              toolName: tc.toolName,
              count: 0,
              successCount: 0,
              errorCount: 0,
              blockedCount: 0,
              runningCount: 0,
              durations: [],
              totalMs: 0,
            };
            toolChipAggMap.set(tc.toolName, chipBucket);
          }
          chipBucket.count += 1;
          if (tc.status === "success") chipBucket.successCount += 1;
          else if (tc.status === "error") chipBucket.errorCount += 1;
          else if (tc.status === "blocked") chipBucket.blockedCount += 1;
          else if (tc.status === "running") chipBucket.runningCount += 1;
          if (durationMs !== null) {
            chipBucket.durations.push(durationMs);
            chipBucket.totalMs += durationMs;
          }
        }

        if (toolNameFilter && tc.toolName.toLowerCase() !== toolNameFilter) {
          continue;
        }

        // Accumulate status pill facet counts BEFORE applying statusFilter so inactive pills stay accurate
        if (tc.status === "success") statusCounts.success += 1;
        else if (tc.status === "error") statusCounts.error += 1;
        else if (tc.status === "blocked") statusCounts.blocked += 1;
        else if (tc.status === "running") statusCounts.running += 1;
        else if (tc.status === "awaiting-approval") statusCounts.awaitingApproval += 1;

        if (statusFilter !== "all" && tc.status !== statusFilter) {
          continue;
        }

        rawEntries.push({
          key: `${thread.id}:${msg.id}:${tc.id}:${i}`,
          id: tc.id,
          toolName: tc.toolName,
          summary: tc.summary ?? "",
          status: tc.status,
          scopeStatus: tc.scopeStatus,
          durationMs,
          threadId: thread.id,
          threadTitle,
          isSwarmLane,
          messageId: msg.id,
          timestamp: msg.timestamp ?? "",
          modelUsed: msg.modelUsed,
          filePath: tc.filePath,
          checkpointId: tc.checkpointId,
          argsPreview: tc.argsPreview,
          outputPreview: tc.outputPreview,
          outputTruncated: tc.outputTruncated,
          outputTotalChars: tc.outputTotalChars,
          offsetPct,
          widthPct,
          globalWidthPct: 4,
          turnIndex,
          seqIndex: callSeq,
        });
      }
    }
  }

  // Aggregate summary & per-tool stats across ALL matched calls before capping rendered rows
  let successCount = 0;
  let errorCount = 0;
  let blockedCount = 0;
  let runningCount = 0;
  let pendingApprovalCount = 0;
  let totalDurationMs = 0;
  let maxDurationMs = 0;
  const allDurations: number[] = [];

  for (const e of rawEntries) {
    if (e.status === "success") successCount += 1;
    else if (e.status === "error") errorCount += 1;
    else if (e.status === "blocked") blockedCount += 1;
    else if (e.status === "running") runningCount += 1;
    else if (e.status === "awaiting-approval") pendingApprovalCount += 1;

    if (e.durationMs !== null) {
      totalDurationMs += e.durationMs;
      if (e.durationMs > maxDurationMs) maxDurationMs = e.durationMs;
      allDurations.push(e.durationMs);
    }
  }

  allDurations.sort((a, b) => a - b);
  const p50Ms = nearestRankPercentile(allDurations, 50);
  const p95Ms = nearestRankPercentile(allDurations, 95);
  const completedTotal = successCount + errorCount + blockedCount;
  const successRatePct =
    completedTotal > 0 ? Math.round((successCount / completedTotal) * 100) : null;

  const statsByTool: ToolLatencyStat[] = Array.from(toolChipAggMap.values())
    .map((b) => {
      const sorted = [...b.durations].sort((x, y) => x - y);
      return {
        toolName: b.toolName,
        count: b.count,
        successCount: b.successCount,
        errorCount: b.errorCount,
        blockedCount: b.blockedCount,
        runningCount: b.runningCount,
        p50Ms: nearestRankPercentile(sorted, 50),
        p95Ms: nearestRankPercentile(sorted, 95),
        avgMs: sorted.length > 0 ? Math.round(b.totalMs / sorted.length) : null,
        maxMs: sorted.length > 0 ? sorted[sorted.length - 1] : null,
        totalMs: b.totalMs,
      };
    })
    .sort((a, b) => b.totalMs - a.totalMs || b.count - a.count || a.toolName.localeCompare(b.toolName))
    .slice(0, MAX_WATERFALL_TOOL_STATS);

  // Fill globalWidthPct cleanly without division by zero
  for (const e of rawEntries) {
    if (maxDurationMs > 0 && e.durationMs !== null) {
      e.globalWidthPct = Math.max(
        4,
        Math.min(100, Math.round((e.durationMs / maxDurationMs) * 1000) / 10)
      );
    } else if (e.status === "running") {
      e.globalWidthPct = 14;
    } else {
      e.globalWidthPct = 4;
    }
  }

  // Sort entries
  if (sort === "slowest") {
    rawEntries.sort((a, b) => {
      const da = a.durationMs ?? -1;
      const db = b.durationMs ?? -1;
      if (db !== da) return db - da;
      return b.seqIndex - a.seqIndex;
    });
  } else {
    // Most recent tool calls first so active turns appear immediately without scrolling
    rawEntries.sort((a, b) => b.seqIndex - a.seqIndex);
  }

  const totalCalls = rawEntries.length;
  const entries = rawEntries.slice(0, MAX_WATERFALL_ENTRIES);
  const truncatedCount = Math.max(0, totalCalls - entries.length);

  return {
    entries,
    totalUnfilteredCalls,
    totalCalls,
    truncatedCount,
    successCount,
    errorCount,
    blockedCount,
    runningCount,
    pendingApprovalCount,
    statusCounts,
    successRatePct,
    totalDurationMs,
    p50Ms,
    p95Ms,
    maxDurationMs,
    statsByTool,
  };
}

/**
 * Renders an OWASP-safe Markdown trace table of the visible Agent Tool Execution Waterfall.
 */
export function exportToolWaterfallMarkdown(snapshot: ToolWaterfallSnapshot): string {
  const lines: string[] = [
    "## Agent Tool Execution Waterfall",
    "",
    `- **Total Calls:** ${snapshot.totalCalls} (${snapshot.successCount} ok, ${snapshot.errorCount} error, ${snapshot.blockedCount} blocked${snapshot.runningCount > 0 ? `, ${snapshot.runningCount} running` : ""})`,
    `- **Total Tool Time:** ${formatDurationCompact(snapshot.totalDurationMs)} | **p50:** ${formatDurationCompact(snapshot.p50Ms)} | **p95:** ${formatDurationCompact(snapshot.p95Ms)} | **Max:** ${formatDurationCompact(snapshot.maxDurationMs)}`,
    "",
    "| Time | Tool | Status | Duration | Thread | Summary |",
    "| :--- | :--- | :--- | ---: | :--- | :--- |",
  ];

  for (const e of snapshot.entries) {
    lines.push(
      `| ${sanitizeMarkdownTableCell(e.timestamp || "—")} | \`${sanitizeMarkdownInlineCodeCell(e.toolName)}\` | ${sanitizeMarkdownTableCell(e.status)} | ${sanitizeMarkdownTableCell(formatDurationCompact(e.durationMs))} | ${sanitizeMarkdownTableCell(e.threadTitle)} | ${sanitizeMarkdownTableCell(e.summary)} |`
    );
  }

  return lines.join("\n");
}
