// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type {
  AgentThread,
  AuditLogEntry,
  FindingItem,
  SastDiagnostic,
  Severity,
  SwarmSession,
} from "@abliterated/contracts";
import { csvSafeCell, isValidSeverity } from "@/lib/analyticsData";

export interface TurnTelemetryPoint {
  id: string;
  threadId: string;
  threadTitle: string;
  timestamp: string;
  modelId: string;
  promptTokens: number;
  cachedTokens: number;
  completionTokens: number;
  totalTokens: number;
  ttftMs: number | null;
  tokensPerSec: number | null;
}

export interface ToolReliabilityStat {
  toolName: string;
  calls: number;
  success: number;
  blocked: number;
  error: number;
  avgDurationMs: number;
  p50Ms: number;
  p95Ms: number;
  successRatePct: number;
}

export interface ProviderTelemetryBreakdown {
  providerId: string;
  turns: number;
  promptTokens: number;
  cachedTokens: number;
  completionTokens: number;
  totalTokens: number;
  sharePct: number;
}

export interface ModelTelemetryBreakdown {
  modelId: string;
  providers: string[];
  turns: number;
  promptTokens: number;
  cachedTokens: number;
  completionTokens: number;
  totalTokens: number;
  cacheHitPct: number | null;
  avgTtftMs: number | null;
  p95TtftMs: number | null;
  avgTokensPerSec: number | null;
  sharePct: number;
  latestThreadId: string | null;
}

export type ModelTelemetrySortBy = "tokens" | "speed" | "ttft" | "cache" | "turns";

export interface FindingsFunnelCounts {
  draft: number;
  confirmed: number;
  reported: number;
  patched: number;
  total: number;
}

export interface WorkbenchTelemetrySummary {
  totalThreads: number;
  totalTurns: number;
  totalPromptTokens: number;
  totalCachedTokens: number;
  totalCompletionTokens: number;
  totalTokens: number;
  cacheHitPct: number | null;
  avgTtftMs: number | null;
  avgTokensPerSec: number | null;
  totalToolCalls: number;
  toolSuccessRatePct: number | null;
  activeSwarmCount: number;
  runningThreadCount: number;
  recentTurns: TurnTelemetryPoint[];
  toolStats: ToolReliabilityStat[];
  providerBreakdown: ProviderTelemetryBreakdown[];
  modelBreakdown: ModelTelemetryBreakdown[];
  findingsFunnel: FindingsFunnelCounts;
}

function nearestRankPercentileMs(sorted: number[], pct: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1));
  return Math.round(sorted[idx]);
}

export function defaultCvssForSeverity(severity: Severity): number {
  switch (severity) {
    case "critical":
      return 9.1;
    case "high":
      return 7.5;
    case "medium":
      return 5.3;
    case "low":
      return 3.1;
    case "info":
    default:
      return 0.0;
  }
}

export function computeWorkbenchTelemetry(
  threads: AgentThread[],
  swarmSessions: SwarmSession[],
  findings: FindingItem[],
  activeRunIdsByThread: Record<string, string>
): WorkbenchTelemetrySummary {
  let totalTurns = 0;
  let totalPromptTokens = 0;
  let totalCachedTokens = 0;
  let totalCompletionTokens = 0;
  let totalTokens = 0;
  let ttftSum = 0;
  let ttftCount = 0;
  let tpsSum = 0;
  let tpsCount = 0;

  const recentTurnsTimed: Array<{ sortTs: number; seq: number; point: TurnTelemetryPoint }> = [];
  let seqCounter = 0;
  const toolAcc = new Map<
    string,
    {
      calls: number;
      success: number;
      blocked: number;
      error: number;
      durationSum: number;
      durations: number[];
    }
  >();
  const providerAcc = new Map<
    string,
    {
      turns: number;
      promptTokens: number;
      cachedTokens: number;
      completionTokens: number;
      totalTokens: number;
    }
  >();
  const modelAcc = new Map<
    string,
    {
      providers: Set<string>;
      turns: number;
      promptTokens: number;
      cachedTokens: number;
      completionTokens: number;
      totalTokens: number;
      ttftSum: number;
      ttfts: number[];
      tpsSum: number;
      tpsCount: number;
      latestSortTs: number;
      latestSeq: number;
      latestThreadId: string | null;
    }
  >();

  const parentIdsWithLiveChildren = new Set<string>();
  for (const t of threads) {
    if (t.parentThreadId) parentIdsWithLiveChildren.add(t.parentThreadId);
  }

  for (let tIdx = 0; tIdx < threads.length; tIdx++) {
    const thread = threads[tIdx];
    const deductMirroredSubagent = parentIdsWithLiveChildren.has(thread.id);
    const parsedThreadTs = Date.parse(thread.createdAt);
    const threadBaseTs = Number.isFinite(parsedThreadTs) ? parsedThreadTs : (threads.length - tIdx) * 1000;
    for (let mIdx = 0; mIdx < thread.messages.length; mIdx++) {
      const msg = thread.messages[mIdx];
      if (msg.role !== "assistant") continue;
      totalTurns += 1;

      const finiteTok = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0);
      const subP = deductMirroredSubagent ? finiteTok(msg.subagentPromptTokens) : 0;
      const subC = deductMirroredSubagent ? finiteTok(msg.subagentCompletionTokens) : 0;
      const subCached = deductMirroredSubagent ? finiteTok(msg.subagentCachedTokens) : 0;
      const subTotal = deductMirroredSubagent ? finiteTok(msg.subagentTokensUsed) : 0;
      const pTok = Math.max(0, finiteTok(msg.promptTokens) - subP);
      const cTok = Math.max(0, finiteTok(msg.completionTokens) - subC);
      const cachedTok = Math.min(pTok, Math.max(0, finiteTok(msg.cachedTokens) - subCached));
      const fallbackTotal = pTok + cTok > 0 ? pTok + cTok : Math.max(0, finiteTok(msg.tokensUsed) - subTotal);

      totalPromptTokens += pTok;
      totalCachedTokens += cachedTok;
      totalCompletionTokens += cTok;
      totalTokens += fallbackTotal;

      const providerKey = msg.providerUsed || thread.config.provider || "unknown";
      const pEntry = providerAcc.get(providerKey) ?? {
        turns: 0,
        promptTokens: 0,
        cachedTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
      };
      pEntry.turns += 1;
      pEntry.promptTokens += pTok;
      pEntry.cachedTokens += cachedTok;
      pEntry.completionTokens += cTok;
      pEntry.totalTokens += fallbackTotal;
      providerAcc.set(providerKey, pEntry);

      const resolvedModelId =
        msg.modelUsed?.trim() ||
        thread.config.customModelOverride?.trim() ||
        thread.config.modelId?.trim() ||
        "auto";
      const parsedMsgTs = Date.parse(msg.timestamp);
      const sortTs = Number.isFinite(parsedMsgTs) ? parsedMsgTs : threadBaseTs + mIdx;
      const turnSeq = seqCounter++;
      const mEntry = modelAcc.get(resolvedModelId) ?? {
        providers: new Set<string>(),
        turns: 0,
        promptTokens: 0,
        cachedTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
        ttftSum: 0,
        ttfts: [],
        tpsSum: 0,
        tpsCount: 0,
        latestSortTs: -Infinity,
        latestSeq: -1,
        latestThreadId: null,
      };
      mEntry.providers.add(providerKey);
      mEntry.turns += 1;
      mEntry.promptTokens += pTok;
      mEntry.cachedTokens += cachedTok;
      mEntry.completionTokens += cTok;
      mEntry.totalTokens += fallbackTotal;
      if (sortTs > mEntry.latestSortTs || (sortTs === mEntry.latestSortTs && turnSeq > mEntry.latestSeq)) {
        mEntry.latestSortTs = sortTs;
        mEntry.latestSeq = turnSeq;
        mEntry.latestThreadId = thread.id;
      }

      if (typeof msg.ttftMs === "number" && Number.isFinite(msg.ttftMs) && msg.ttftMs >= 0) {
        ttftSum += msg.ttftMs;
        ttftCount += 1;
        mEntry.ttftSum += msg.ttftMs;
        mEntry.ttfts.push(msg.ttftMs);
      }
      if (typeof msg.tokensPerSec === "number" && Number.isFinite(msg.tokensPerSec) && msg.tokensPerSec > 0) {
        tpsSum += msg.tokensPerSec;
        tpsCount += 1;
        mEntry.tpsSum += msg.tokensPerSec;
        mEntry.tpsCount += 1;
      }
      modelAcc.set(resolvedModelId, mEntry);

      if (fallbackTotal > 0 || (msg.toolCalls?.length ?? 0) > 0) {
        recentTurnsTimed.push({
          sortTs,
          seq: turnSeq,
          point: {
            id: msg.id,
            threadId: thread.id,
            threadTitle: thread.title,
            timestamp: msg.timestamp,
            modelId: resolvedModelId,
            promptTokens: pTok,
            cachedTokens: cachedTok,
            completionTokens: cTok,
            totalTokens: fallbackTotal,
            ttftMs: typeof msg.ttftMs === "number" && Number.isFinite(msg.ttftMs) ? Math.round(msg.ttftMs) : null,
            tokensPerSec:
              typeof msg.tokensPerSec === "number" && Number.isFinite(msg.tokensPerSec) && msg.tokensPerSec > 0
                ? Math.round(msg.tokensPerSec * 10) / 10
                : null,
          },
        });
      }

      for (const tc of msg.toolCalls ?? []) {
        const entry = toolAcc.get(tc.toolName) ?? {
          calls: 0,
          success: 0,
          blocked: 0,
          error: 0,
          durationSum: 0,
          durations: [],
        };
        entry.calls += 1;
        if (tc.status === "success") entry.success += 1;
        else if (tc.status === "blocked") entry.blocked += 1;
        else if (tc.status === "error") entry.error += 1;
        if (typeof tc.durationMs === "number" && Number.isFinite(tc.durationMs) && tc.durationMs >= 0) {
          entry.durationSum += tc.durationMs;
          entry.durations.push(tc.durationMs);
        }
        toolAcc.set(tc.toolName, entry);
      }
    }
  }

  let totalToolCalls = 0;
  let totalToolSuccess = 0;
  const toolStats: ToolReliabilityStat[] = Array.from(toolAcc.entries())
    .map(([toolName, acc]) => {
      totalToolCalls += acc.calls;
      totalToolSuccess += acc.success;
      const sortedDurations = acc.durations.slice().sort((a, b) => a - b);
      return {
        toolName,
        calls: acc.calls,
        success: acc.success,
        blocked: acc.blocked,
        error: acc.error,
        avgDurationMs: sortedDurations.length > 0 ? Math.round(acc.durationSum / sortedDurations.length) : 0,
        p50Ms: nearestRankPercentileMs(sortedDurations, 50),
        p95Ms: nearestRankPercentileMs(sortedDurations, 95),
        successRatePct: acc.calls > 0 ? Math.round((acc.success / acc.calls) * 100) : 0,
      };
    })
    .sort((a, b) => b.calls - a.calls || a.toolName.localeCompare(b.toolName));

  const providerBreakdown: ProviderTelemetryBreakdown[] = Array.from(providerAcc.entries())
    .map(([providerId, acc]) => ({
      providerId,
      turns: acc.turns,
      promptTokens: acc.promptTokens,
      cachedTokens: acc.cachedTokens,
      completionTokens: acc.completionTokens,
      totalTokens: acc.totalTokens,
      sharePct:
        totalTokens > 0
          ? Math.round((acc.totalTokens / totalTokens) * 100)
          : totalTurns > 0
            ? Math.round((acc.turns / totalTurns) * 100)
            : 0,
    }))
    .sort((a, b) => b.totalTokens - a.totalTokens || b.turns - a.turns || a.providerId.localeCompare(b.providerId));

  const modelBreakdown: ModelTelemetryBreakdown[] = Array.from(modelAcc.entries())
    .map(([modelId, acc]) => {
      const sortedTtfts = acc.ttfts.slice().sort((a, b) => a - b);
      return {
        modelId,
        providers: Array.from(acc.providers).sort(),
        turns: acc.turns,
        promptTokens: acc.promptTokens,
        cachedTokens: acc.cachedTokens,
        completionTokens: acc.completionTokens,
        totalTokens: acc.totalTokens,
        cacheHitPct:
          acc.promptTokens > 0 ? Math.min(100, Math.round((acc.cachedTokens / acc.promptTokens) * 100)) : null,
        avgTtftMs: sortedTtfts.length > 0 ? Math.round(acc.ttftSum / sortedTtfts.length) : null,
        p95TtftMs: sortedTtfts.length > 0 ? nearestRankPercentileMs(sortedTtfts, 95) : null,
        avgTokensPerSec: acc.tpsCount > 0 ? Math.round((acc.tpsSum / acc.tpsCount) * 10) / 10 : null,
        sharePct:
          totalTokens > 0
            ? Math.round((acc.totalTokens / totalTokens) * 100)
            : totalTurns > 0
              ? Math.round((acc.turns / totalTurns) * 100)
              : 0,
        latestThreadId: acc.latestThreadId,
      };
    })
    .sort((a, b) => b.totalTokens - a.totalTokens || b.turns - a.turns || a.modelId.localeCompare(b.modelId));

  const findingsFunnel: FindingsFunnelCounts = {
    draft: 0,
    confirmed: 0,
    reported: 0,
    patched: 0,
    total: findings.length,
  };
  for (const f of findings) {
    if (f.status === "draft" || f.status === "triaged") findingsFunnel.draft += 1;
    else if (f.status === "confirmed" || f.status === "validated") findingsFunnel.confirmed += 1;
    else if (f.status === "reported") findingsFunnel.reported += 1;
    else if (f.status === "patched") findingsFunnel.patched += 1;
  }

  const recentTurns = recentTurnsTimed
    .sort((a, b) => a.sortTs - b.sortTs || a.seq - b.seq)
    .slice(-12)
    .map((x) => x.point);

  const cacheHitPct =
    totalPromptTokens > 0 ? Math.min(100, Math.round((totalCachedTokens / totalPromptTokens) * 100)) : null;

  const activeSwarmCount = swarmSessions.filter(
    (s) => s.status === "planning" || s.status === "running" || s.status === "synthesizing"
  ).length;
  const runningThreadCount = Object.keys(activeRunIdsByThread).length;

  return {
    totalThreads: threads.length,
    totalTurns,
    totalPromptTokens,
    totalCachedTokens,
    totalCompletionTokens,
    totalTokens,
    cacheHitPct,
    avgTtftMs: ttftCount > 0 ? Math.round(ttftSum / ttftCount) : null,
    avgTokensPerSec: tpsCount > 0 ? Math.round((tpsSum / tpsCount) * 10) / 10 : null,
    totalToolCalls,
    toolSuccessRatePct: totalToolCalls > 0 ? Math.round((totalToolSuccess / totalToolCalls) * 100) : null,
    activeSwarmCount,
    runningThreadCount,
    recentTurns,
    toolStats: toolStats.slice(0, 12),
    providerBreakdown,
    modelBreakdown,
    findingsFunnel,
  };
}

/**
 * Deterministically sorts per-model telemetry rows by the chosen metric, always placing null
 * measurements after finite values and breaking ties by total tokens and model ID.
 */
export function sortModelTelemetry(
  rows: readonly ModelTelemetryBreakdown[],
  sortBy: ModelTelemetrySortBy
): ModelTelemetryBreakdown[] {
  const copy = rows.slice();
  const tieBreak = (a: ModelTelemetryBreakdown, b: ModelTelemetryBreakdown) =>
    b.totalTokens - a.totalTokens || b.turns - a.turns || a.modelId.localeCompare(b.modelId);

  copy.sort((a, b) => {
    switch (sortBy) {
      case "turns":
        return b.turns - a.turns || tieBreak(a, b);
      case "speed": {
        const av = a.avgTokensPerSec;
        const bv = b.avgTokensPerSec;
        if (av === null && bv === null) return tieBreak(a, b);
        if (av === null) return 1;
        if (bv === null) return -1;
        return bv - av || tieBreak(a, b);
      }
      case "ttft": {
        const av = a.avgTtftMs;
        const bv = b.avgTtftMs;
        if (av === null && bv === null) return tieBreak(a, b);
        if (av === null) return 1;
        if (bv === null) return -1;
        return av - bv || tieBreak(a, b);
      }
      case "cache": {
        const av = a.cacheHitPct;
        const bv = b.cacheHitPct;
        if (av === null && bv === null) return tieBreak(a, b);
        if (av === null) return 1;
        if (bv === null) return -1;
        return bv - av || b.cachedTokens - a.cachedTokens || tieBreak(a, b);
      }
      case "tokens":
      default:
        return tieBreak(a, b);
    }
  });
  return copy;
}

export function buildDiagnosticsSnapshotJson(params: {
  workspaceName: string;
  engagementName: string;
  summary: WorkbenchTelemetrySummary;
  sastDiagnostics: SastDiagnostic[];
  storageStats: {
    totalDiskBytes: number;
    dbBytes: number;
    walBytes: number;
    checkpointCount: number;
    revertedCheckpointCount: number;
    workspaceCount: number;
  } | null;
}): string {
  const sevCounts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const d of params.sastDiagnostics) {
    if (isValidSeverity(d.severity)) {
      sevCounts[d.severity] += 1;
    }
  }
  return JSON.stringify(
    {
      schema: "abliterated.tools/diagnostics-snapshot/v1",
      exportedAt: new Date().toISOString(),
      workspaceName: params.workspaceName,
      engagementName: params.engagementName,
      telemetry: {
        totalThreads: params.summary.totalThreads,
        totalTurns: params.summary.totalTurns,
        totalPromptTokens: params.summary.totalPromptTokens,
        totalCachedTokens: params.summary.totalCachedTokens,
        totalCompletionTokens: params.summary.totalCompletionTokens,
        totalTokens: params.summary.totalTokens,
        cacheHitPct: params.summary.cacheHitPct,
        avgTtftMs: params.summary.avgTtftMs,
        avgTokensPerSec: params.summary.avgTokensPerSec,
        totalToolCalls: params.summary.totalToolCalls,
        toolSuccessRatePct: params.summary.toolSuccessRatePct,
        activeSwarmCount: params.summary.activeSwarmCount,
        runningThreadCount: params.summary.runningThreadCount,
      },
      toolReliability: params.summary.toolStats,
      providerBreakdown: params.summary.providerBreakdown,
      modelBreakdown: params.summary.modelBreakdown.map(({ latestThreadId: _ignored, ...rest }) => rest),
      findingsFunnel: params.summary.findingsFunnel,
      sastSummary: {
        total: params.sastDiagnostics.length,
        bySeverity: sevCounts,
      },
      storage: params.storageStats,
    },
    null,
    2
  );
}

export function exportAuditLogCsv(entries: AuditLogEntry[]): string {
  const header = "id,timestamp,kind,verdict,summary,detail";
  const rows = entries.map((e) =>
    [e.id, e.timestamp, e.kind, e.verdict, e.summary, e.detail ?? ""].map(csvSafeCell).join(",")
  );
  return [header, ...rows].join("\n");
}

export function exportAuditLogJson(
  entries: AuditLogEntry[],
  meta: { workspaceName: string; engagementName: string }
): string {
  return JSON.stringify(
    {
      schema: "abliterated.tools/audit-log/v1",
      exportedAt: new Date().toISOString(),
      workspaceName: meta.workspaceName,
      engagementName: meta.engagementName,
      count: entries.length,
      entries,
    },
    null,
    2
  );
}
