// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React from "react";
import type { Severity } from "@abliterated/contracts";
import type { SwarmLaneMetrics } from "@/lib/swarmHarness";
import { formatTokenCount } from "@/lib/agentTelemetry";
import {
  computeSastFileHotspots,
  countBySeverity,
  type FileHotspot,
  type SeverityCounts,
} from "@/lib/analyticsData";

export { computeSastFileHotspots, countBySeverity, type FileHotspot, type SeverityCounts };

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

function safeNonNeg(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0;
}

function clampPct(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 0;
  return Math.min(100, value);
}

const SEV_META: Record<Severity, { label: string; short: string; color: string }> = {
  critical: { label: "Critical", short: "CRIT", color: "var(--sev-critical)" },
  high: { label: "High", short: "HIGH", color: "var(--sev-high)" },
  medium: { label: "Medium", short: "MED", color: "var(--sev-medium)" },
  low: { label: "Low", short: "LOW", color: "var(--sev-low)" },
  info: { label: "Info", short: "INFO", color: "var(--sev-low)" },
};

export const SeverityBreakdownBar: React.FC<{
  counts: SeverityCounts;
  title?: string;
  activeSeverity?: "all" | Severity;
  onSelectSeverity?: (sev: "all" | Severity) => void;
  surface?: "canvas" | "surface";
}> = ({ counts, title = "Severity Posture", activeSeverity, onSelectSeverity, surface = "canvas" }) => {
  const safeCounts: Record<Severity, number> = {
    critical: safeNonNeg(counts.critical),
    high: safeNonNeg(counts.high),
    medium: safeNonNeg(counts.medium),
    low: safeNonNeg(counts.low),
    info: safeNonNeg(counts.info),
  };
  const total = SEV_ORDER.reduce((acc, s) => acc + safeCounts[s], 0);
  const summaryText =
    total === 0
      ? `${title}: 0 items`
      : `${title}: ${total} total — ${SEV_ORDER.filter((s) => safeCounts[s] > 0)
          .map((s) => `${safeCounts[s]} ${SEV_META[s].label}`)
          .join(", ")}`;

  return (
    <div
      style={{
        padding: "7px 8px",
        borderRadius: 5,
        background: surface === "surface" ? "var(--bg-surface)" : "var(--bg-canvas)",
        border: "1px solid var(--border-hairline)",
        display: "flex",
        flexDirection: "column",
        gap: 6,
        minWidth: 0,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
        <span className="eyebrow">{title}</span>
        <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
          {total} total
        </span>
      </div>

      {/* Accessible proportional stacked bar */}
      <div
        role="img"
        aria-label={summaryText}
        style={{
          height: "calc(7px * var(--ui-zoom, 1))",
          borderRadius: 4,
          background: "var(--border-strong)",
          overflow: "hidden",
          display: "flex",
          gap: total > 0 ? 1 : 0,
        }}
      >
        {total > 0 &&
          SEV_ORDER.map((sev) => {
            const n = safeCounts[sev];
            if (n <= 0) return null;
            const pct = clampPct((n / total) * 100);
            return (
              <div
                key={sev}
                title={`${SEV_META[sev].label}: ${n} (${Math.round(pct)}%)`}
                style={{
                  width: `${pct}%`,
                  minWidth: 4,
                  height: "100%",
                  background: SEV_META[sev].color,
                }}
              />
            );
          })}
      </div>

      <div
        role={onSelectSeverity ? "group" : undefined}
        aria-label={onSelectSeverity ? "Filter by severity" : undefined}
        style={{ display: "flex", flexWrap: "wrap", gap: 4 }}
      >
        {SEV_ORDER.map((sev) => {
          const n = safeCounts[sev];
          const isSelected = activeSeverity === sev;
          const badge = (
            <span
              className="mono"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                fontSize: "var(--fs-2xs)",
                color: isSelected
                  ? "var(--accent-gold)"
                  : n > 0
                    ? "var(--ink-primary)"
                    : "var(--ink-muted)",
              }}
            >
              <span
                aria-hidden="true"
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: "50%",
                  background: SEV_META[sev].color,
                  opacity: n > 0 ? 1 : 0.4,
                  flexShrink: 0,
                }}
              />
              <span>
                {SEV_META[sev].short} {n}
              </span>
            </span>
          );

          if (!onSelectSeverity) {
            return (
              <span key={sev} style={{ padding: "1px 4px" }}>
                {badge}
              </span>
            );
          }

          return (
            <button
              key={sev}
              type="button"
              className={`code-action-btn ${isSelected ? "gold" : "bordered"}`}
              aria-pressed={isSelected}
              aria-label={`Filter by ${SEV_META[sev].label} (${n})`}
              onClick={() => onSelectSeverity(isSelected ? "all" : sev)}
            >
              {badge}
            </button>
          );
        })}
      </div>
    </div>
  );
};

export const FileHotspotChart: React.FC<{
  hotspots: readonly FileHotspot[];
  onSelectFile?: (hotspot: FileHotspot) => void;
  actionLabel?: string;
  surface?: "canvas" | "surface";
}> = ({ hotspots, onSelectFile, actionLabel = "Filter diagnostics by", surface = "canvas" }) => {
  if (hotspots.length === 0) return null;
  const maxTotal = Math.max(1, ...hotspots.map((h) => safeNonNeg(h.total)));

  return (
    <div
      style={{
        padding: "7px 9px",
        borderRadius: 5,
        background: surface === "surface" ? "var(--bg-surface)" : "var(--bg-canvas)",
        border: "1px solid var(--border-hairline)",
        display: "flex",
        flexDirection: "column",
        gap: 5,
        minWidth: 0,
      }}
    >
      <div className="eyebrow">Top SAST File Hotspots</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        {hotspots.map((h) => {
          const safeTotal = safeNonNeg(h.total);
          const pct = safeTotal > 0 ? clampPct(Math.max(8, Math.round((safeTotal / maxTotal) * 100))) : 0;
          const maxSevKey =
            safeNonNeg(h.critical) > 0
              ? "critical"
              : safeNonNeg(h.high) > 0
                ? "high"
                : safeNonNeg(h.medium) > 0
                  ? "medium"
                  : "low";
          const barColor = SEV_META[maxSevKey].color;
          const maxSevLabel = SEV_META[maxSevKey].label;
          const maxSevShort = SEV_META[maxSevKey].short;
          const inner = (
            <>
              <div
                className="mono"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  fontSize: "var(--fs-2xs)",
                  width: "100%",
                  minWidth: 0,
                }}
              >
                <span
                  style={{
                    color: "var(--ink-primary)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                    minWidth: 0,
                    flex: 1,
                    textAlign: "left",
                  }}
                >
                  {h.relativePath}
                </span>
                <span style={{ color: barColor, fontWeight: 700, flexShrink: 0 }}>
                  <span aria-hidden="true">
                    {maxSevShort} · {safeTotal}
                  </span>
                  <span className="sr-only">
                    {safeTotal} ({maxSevLabel} peak severity)
                  </span>
                </span>
              </div>
              <div
                aria-hidden="true"
                style={{
                  width: "100%",
                  height: "calc(4px * var(--ui-zoom, 1))",
                  borderRadius: 2,
                  background: "var(--border-strong)",
                  overflow: "hidden",
                }}
              >
                <div style={{ width: `${pct}%`, height: "100%", background: barColor }} />
              </div>
            </>
          );
          if (!onSelectFile) {
            return (
              <div
                key={h.relativePath}
                title={`${h.relativePath} (${safeTotal} diagnostics, peak ${maxSevLabel})`}
                style={{
                  padding: "4px 6px",
                  borderRadius: 4,
                  border: "1px solid var(--border-hairline)",
                  background: "var(--bg-canvas)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 3,
                  minWidth: 0,
                }}
              >
                {inner}
              </div>
            );
          }
          return (
            <button
              key={h.relativePath}
              type="button"
              className="ide-card-btn"
              aria-label={`${actionLabel} ${h.relativePath} (${safeTotal} issue${safeTotal === 1 ? "" : "s"}, peak ${maxSevLabel})`}
              onClick={() => onSelectFile(h)}
              title={`${actionLabel} ${h.relativePath} (${safeTotal} diagnostics, peak ${maxSevLabel})`}
              style={{
                padding: "4px 6px",
                display: "flex",
                flexDirection: "column",
                gap: 3,
                minWidth: 0,
              }}
            >
              {inner}
            </button>
          );
        })}
      </div>
    </div>
  );
};

export const SwarmTelemetryChart: React.FC<{
  id?: string;
  perLane: readonly SwarmLaneMetrics[];
  selectedThreadId: string | null;
  onSelectLaneThread: (threadId: string) => void;
}> = ({ id, perLane, selectedThreadId, onSelectLaneThread }) => {
  if (perLane.length === 0) return null;
  const maxTokens = Math.max(1, ...perLane.map((m) => safeNonNeg(m.totalTokens)));

  return (
    <div
      id={id}
      role="region"
      aria-label="Swarm per-lane telemetry chart"
      style={{
        padding: "8px 10px",
        borderRadius: 6,
        background: "var(--bg-surface)",
        border: "1px solid var(--border-hairline)",
        display: "flex",
        flexDirection: "column",
        gap: 6,
        marginBottom: 9,
        minWidth: 0,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <span className="eyebrow">Per-Lane Token, Cache &amp; Context Telemetry</span>
        <span
          className="mono"
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 8,
            flexWrap: "wrap",
            fontSize: "var(--fs-2xs)",
            color: "var(--ink-muted)",
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: 2, background: "var(--accent-gold)", flexShrink: 0 }} />
            <span>Total</span>
          </span>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: 2, background: "var(--sev-low)", flexShrink: 0 }} />
            <span>Cached</span>
          </span>
          <span>Ctx %</span>
        </span>
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
        {perLane.map((lane, idx) => {
          const laneTotalTokens = safeNonNeg(lane.totalTokens);
          const laneCachedTokens = Math.min(laneTotalTokens, safeNonNeg(lane.cachedTokens));
          const tokPct = laneTotalTokens > 0 ? clampPct(Math.max(4, Math.round((laneTotalTokens / maxTokens) * 100))) : 0;
          const cachedPct =
            laneTotalTokens > 0 && laneCachedTokens > 0
              ? clampPct(Math.min(tokPct, Math.max(3, Math.round((laneCachedTokens / maxTokens) * 100))))
              : 0;
          const isSelected = selectedThreadId === lane.threadId;
          const safeCtxPct = clampPct(Math.round(safeNonNeg(lane.health?.pct)));
          const ctxColor =
            lane.health.level === "critical"
              ? "var(--sev-critical)"
              : lane.health.level === "warn"
                ? "var(--sev-medium)"
                : "var(--accent-gold)";
          const displayLaneIdx = lane.laneIndex > 0 ? lane.laneIndex : idx + 1;
          const laneSummary = `Inspect Lane ${displayLaneIdx} (${lane.title}): ${formatTokenCount(laneTotalTokens)} total tokens${laneCachedTokens > 0 ? `, ${formatTokenCount(laneCachedTokens)} cached` : ""}${lane.avgTokPerSec ? `, ${lane.avgTokPerSec} tokens per second` : ""}, ${safeCtxPct}% context window used`;
          return (
            <button
              key={lane.laneId}
              type="button"
              className={`ide-card-btn ${isSelected ? "active" : ""}`}
              aria-pressed={isSelected}
              aria-label={laneSummary}
              onClick={() => onSelectLaneThread(lane.threadId)}
              style={{
                padding: "5px 7px",
                display: "flex",
                flexDirection: "column",
                gap: 4,
                minWidth: 0,
              }}
            >
              <div
                className="mono"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  flexWrap: "wrap",
                  gap: 6,
                  width: "100%",
                  minWidth: 0,
                }}
              >
                <span
                  title={`Lane ${displayLaneIdx}: ${lane.title}`}
                  style={{
                    fontSize: "var(--fs-2xs)",
                    fontWeight: 600,
                    color: "var(--ink-primary)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                    textAlign: "left",
                    minWidth: 0,
                    flex: "1 1 min(calc(90px * var(--ui-zoom, 1)), 100%)",
                  }}
                >
                  L{displayLaneIdx} · {lane.title}
                </span>
                <span
                  style={{
                    fontSize: "var(--fs-2xs)",
                    color: "var(--ink-secondary)",
                    textAlign: "right",
                    maxWidth: "100%",
                    overflowWrap: "anywhere",
                  }}
                >
                  {formatTokenCount(laneTotalTokens)}
                  {lane.avgTokPerSec ? ` · ${lane.avgTokPerSec}t/s` : ""} ·{" "}
                  <strong style={{ color: ctxColor }}>{safeCtxPct}%</strong>
                </span>
              </div>
              <div
                aria-hidden="true"
                style={{
                  width: "100%",
                  height: "calc(6px * var(--ui-zoom, 1))",
                  borderRadius: 3,
                  background: "var(--border-strong)",
                  overflow: "hidden",
                  position: "relative",
                  minWidth: 0,
                }}
              >
                <div
                  style={{
                    width: `${tokPct}%`,
                    height: "100%",
                    background: "var(--accent-gold)",
                  }}
                />
                {cachedPct > 0 && (
                  <div
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: `${cachedPct}%`,
                      height: "100%",
                      background: "var(--sev-low)",
                    }}
                  />
                )}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
};
