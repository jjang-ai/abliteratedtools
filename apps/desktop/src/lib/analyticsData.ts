// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SastDiagnostic, Severity } from "@abliterated/contracts";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export function isValidSeverity(value: unknown): value is Severity {
  return (
    value === "critical" ||
    value === "high" ||
    value === "medium" ||
    value === "low" ||
    value === "info"
  );
}

export function countBySeverity(items: ReadonlyArray<{ severity: Severity }>): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of items) {
    if (isValidSeverity(item.severity)) {
      counts[item.severity] += 1;
    }
  }
  return counts;
}

export interface FileHotspot {
  relativePath: string;
  filePath: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export function computeSastFileHotspots(
  diagnostics: readonly SastDiagnostic[],
  maxFiles = 6
): FileHotspot[] {
  const limit = Number.isFinite(maxFiles) ? Math.max(0, Math.floor(maxFiles)) : 6;
  if (limit === 0) return [];
  const byFile = new Map<string, FileHotspot>();
  for (const d of diagnostics) {
    const key = (d.relativePath || d.filePath).replace(/\\/g, "/");
    let cur = byFile.get(key);
    if (!cur) {
      cur = {
        relativePath: key,
        filePath: d.filePath,
        total: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
      };
      byFile.set(key, cur);
    }
    cur.total += 1;
    if (isValidSeverity(d.severity)) {
      cur[d.severity] += 1;
    }
  }
  return Array.from(byFile.values())
    .sort(
      (a, b) =>
        b.critical - a.critical ||
        b.high - a.high ||
        b.total - a.total ||
        a.relativePath.localeCompare(b.relativePath)
    )
    .slice(0, limit);
}

/**
 * RFC-4180 CSV cell quoting with OWASP spreadsheet formula-injection neutralization
 * (neutralizes leading `=`, `+`, `-`, `@`, `|`, tabs, and newlines, including after leading spaces).
 */
export function csvSafeCell(val: unknown): string {
  const raw = String(val ?? "");
  const needsNeutralize = /^[\t\r\n]/.test(raw) || /^[=+\-@|]/.test(raw.trimStart());
  const safe = needsNeutralize ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}
