// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SastDiagnostic, Severity } from "@abliterated/contracts";
import { sastDiagnosticFingerprint } from "./sastBaseline";

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const ALL_SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export interface SarifDiffSummary {
  introduced: SastDiagnostic[];
  fixed: SastDiagnostic[];
  unchanged: SastDiagnostic[];
  baselineCount: number;
  currentCount: number;
  netDelta: number;
  severityDelta: Record<Severity, number>;
  introducedBySeverity: Record<Severity, number>;
  fixedBySeverity: Record<Severity, number>;
}

function emptySeverityCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function sortDiagnostics(list: SastDiagnostic[]): SastDiagnostic[] {
  return [...list].sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    const pathDiff = (a.relativePath || a.filePath).localeCompare(b.relativePath || b.filePath);
    if (pathDiff !== 0) return pathDiff;
    if (a.lineNumber !== b.lineNumber) return a.lineNumber - b.lineNumber;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

/**
 * Computes a multiset-accurate defensive regression diff between a baseline SARIF diagnostic set
 * and the current workspace SAST diagnostics using line-number-independent fingerprints.
 */
export function diffSarifDiagnosticSets(
  baseline: readonly SastDiagnostic[],
  current: readonly SastDiagnostic[]
): SarifDiffSummary {
  const baselineBuckets = new Map<string, SastDiagnostic[]>();
  const baselineSev = emptySeverityCounts();
  for (const d of baseline) {
    baselineSev[d.severity] = (baselineSev[d.severity] ?? 0) + 1;
    const fp = sastDiagnosticFingerprint(d);
    const bucket = baselineBuckets.get(fp);
    if (bucket) bucket.push(d);
    else baselineBuckets.set(fp, [d]);
  }

  const introduced: SastDiagnostic[] = [];
  const unchanged: SastDiagnostic[] = [];
  const currentSev = emptySeverityCounts();
  const introducedBySeverity = emptySeverityCounts();

  for (const d of current) {
    currentSev[d.severity] = (currentSev[d.severity] ?? 0) + 1;
    const fp = sastDiagnosticFingerprint(d);
    const bucket = baselineBuckets.get(fp);
    if (bucket && bucket.length > 0) {
      bucket.shift();
      unchanged.push(d);
    } else {
      introduced.push(d);
      introducedBySeverity[d.severity] = (introducedBySeverity[d.severity] ?? 0) + 1;
    }
  }

  const fixed: SastDiagnostic[] = [];
  const fixedBySeverity = emptySeverityCounts();
  for (const leftover of baselineBuckets.values()) {
    for (const d of leftover) {
      fixed.push(d);
      fixedBySeverity[d.severity] = (fixedBySeverity[d.severity] ?? 0) + 1;
    }
  }

  const severityDelta = emptySeverityCounts();
  for (const sev of ALL_SEVERITIES) {
    severityDelta[sev] = currentSev[sev] - baselineSev[sev];
  }

  return {
    introduced: sortDiagnostics(introduced),
    fixed: sortDiagnostics(fixed),
    unchanged: sortDiagnostics(unchanged),
    baselineCount: baseline.length,
    currentCount: current.length,
    netDelta: current.length - baseline.length,
    severityDelta,
    introducedBySeverity,
    fixedBySeverity,
  };
}

function safeSliceUtf16(raw: string, maxUnits: number): string {
  if (maxUnits <= 0) return "";
  if (raw.length <= maxUnits) return raw;
  let end = maxUnits;
  const last = raw.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) {
    end -= 1;
  }
  return raw.slice(0, end);
}

function escapeMarkdownCell(raw: string, maxLen = 180): string {
  const cleaned = raw
    .replace(/\r\n?/g, " ")
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const clipped = cleaned.length > maxLen ? `${safeSliceUtf16(cleaned, maxLen - 1)}…` : cleaned;
  return clipped
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function formatSignedDelta(n: number): string {
  if (n > 0) return `+${n}`;
  return String(n);
}

/**
 * Renders a PR-ready Markdown regression diff report from a `SarifDiffSummary`.
 * All untrusted SARIF text fields are strictly escaped for safe Markdown rendering.
 */
export function renderSarifDiffMarkdown(
  diff: SarifDiffSummary,
  opts: { baselineLabel: string; currentLabel: string; engagementName?: string }
): string {
  const baseLbl = escapeMarkdownCell(opts.baselineLabel || "Baseline SARIF", 120);
  const currLbl = escapeMarkdownCell(opts.currentLabel || "Current Workspace", 120);
  const engLbl = opts.engagementName ? escapeMarkdownCell(opts.engagementName, 120) : "";

  const lines: string[] = [
    `# SARIF 2.1.0 Defensive Regression Diff`,
    "",
    engLbl ? `- **Workspace / Engagement:** ${engLbl}` : null,
    `- **Baseline Snapshot:** ${baseLbl} (${diff.baselineCount} diagnostic${diff.baselineCount === 1 ? "" : "s"})`,
    `- **Current Target:** ${currLbl} (${diff.currentCount} diagnostic${diff.currentCount === 1 ? "" : "s"})`,
    `- **Summary:** **+${diff.introduced.length} introduced**, **-${diff.fixed.length} fixed**, **=${diff.unchanged.length} unchanged** (net ${formatSignedDelta(diff.netDelta)})`,
    "",
    "## Severity Delta",
    "",
    "| Severity | Introduced | Fixed | Net Delta |",
    "| --- | ---: | ---: | ---: |",
    ...ALL_SEVERITIES.map(
      (sev) =>
        `| ${sev.toUpperCase()} | +${diff.introducedBySeverity[sev]} | -${diff.fixedBySeverity[sev]} | ${formatSignedDelta(diff.severityDelta[sev])} |`
    ),
    "",
  ].filter((x): x is string => x !== null);

  const MAX_ROWS = 50;

  if (diff.introduced.length > 0) {
    lines.push(`## Newly Introduced Regressions (${diff.introduced.length})`, "");
    lines.push("| Severity | Rule | Location | Title |");
    lines.push("| --- | --- | --- | --- |");
    for (const d of diff.introduced.slice(0, MAX_ROWS)) {
      const loc = `${escapeMarkdownCell(d.relativePath || d.filePath, 140)}:${Math.max(1, d.lineNumber)}`;
      lines.push(
        `| ${d.severity.toUpperCase()} | ${escapeMarkdownCell(d.ruleId, 64)} | ${loc} | ${escapeMarkdownCell(d.title, 160)} |`
      );
    }
    if (diff.introduced.length > MAX_ROWS) {
      lines.push("", `_…and ${diff.introduced.length - MAX_ROWS} additional introduced diagnostic(s) omitted._`);
    }
    lines.push("");
  } else {
    lines.push("## Newly Introduced Regressions (0)", "", "No new defensive SAST regressions detected relative to the baseline snapshot.", "");
  }

  if (diff.fixed.length > 0) {
    lines.push(`## Resolved / Fixed Since Baseline (${diff.fixed.length})`, "");
    lines.push("| Severity | Rule | Location | Title |");
    lines.push("| --- | --- | --- | --- |");
    for (const d of diff.fixed.slice(0, MAX_ROWS)) {
      const loc = `${escapeMarkdownCell(d.relativePath || d.filePath, 140)}:${Math.max(1, d.lineNumber)}`;
      lines.push(
        `| ${d.severity.toUpperCase()} | ${escapeMarkdownCell(d.ruleId, 64)} | ${loc} | ${escapeMarkdownCell(d.title, 160)} |`
      );
    }
    if (diff.fixed.length > MAX_ROWS) {
      lines.push("", `_…and ${diff.fixed.length - MAX_ROWS} additional resolved diagnostic(s) omitted._`);
    }
    lines.push("");
  }

  return lines.join("\n");
}
