// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SastDiagnostic, Severity } from "@abliterated/contracts";
import {
  pathBasename,
  relativeToRoot,
  resolvePathWithinRoot,
  stripWindowsVerbatimPrefix,
} from "./pathUtils";
import { severityToRank } from "./problemNav";

export interface ExplorerFileHeat {
  confinedPath: string;
  relativePath: string;
  basename: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  maxSeverity: Severity;
  maxSeverityRank: number;
  topDiagnostic: SastDiagnostic;
  topLineNumber: number;
  topColumn: number;
}

export interface ExplorerDirHeat {
  relativePath: string;
  total: number;
  fileCount: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  maxSeverity: Severity;
  maxSeverityRank: number;
}

export interface ExplorerSecurityHeatmap {
  totalDiagnostics: number;
  affectedFileCount: number;
  maxSeverity: Severity | null;
  maxSeverityRank: number;
  filesByKey: Map<string, ExplorerFileHeat>;
  dirsByKey: Map<string, ExplorerDirHeat>;
  hotspots: ExplorerFileHeat[];
  caseInsensitive: boolean;
}

function isWindowsRootPath(root: string): boolean {
  const clean = stripWindowsVerbatimPrefix(root.trim()).replace(/\\/g, "/");
  return /^[A-Za-z]:(\/|$)/.test(clean) || clean.startsWith("//");
}

function normalizeRelPosix(workspaceRoot: string, rawPath: string): string {
  const rel = relativeToRoot(workspaceRoot, rawPath)
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
  return rel;
}

function normalizeHeatmapKey(relPosix: string, caseInsensitive: boolean): string {
  return caseInsensitive ? relPosix.toLowerCase() : relPosix;
}

function normalizeSeverity(sev: Severity | string | undefined): Severity {
  const s = typeof sev === "string" ? sev.trim().toLowerCase() : "";
  if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info") {
    return s;
  }
  return "info";
}

function safePositiveInt(n: unknown): number {
  return typeof n === "number" && Number.isFinite(n) && n >= 1 ? Math.trunc(n) : 1;
}

function isHigherPriorityDiag(
  aSevRank: number,
  aLine: number,
  aCol: number,
  aId: string,
  bSevRank: number,
  bLine: number,
  bCol: number,
  bId: string
): boolean {
  if (aSevRank !== bSevRank) return aSevRank < bSevRank;
  if (aLine !== bLine) return aLine < bLine;
  if (aCol !== bCol) return aCol < bCol;
  return aId.localeCompare(bId) < 0;
}

/**
 * Builds a workspace-confined, cross-platform per-file and recursively rolled-up
 * per-directory security diagnostic heatmap for the File Explorer tree.
 */
export function buildExplorerSecurityHeatmap(
  diagnostics: readonly SastDiagnostic[],
  workspaceRoot: string
): ExplorerSecurityHeatmap {
  const caseInsensitive = isWindowsRootPath(workspaceRoot);
  const filesByKey = new Map<string, ExplorerFileHeat>();
  const dirsByKey = new Map<string, ExplorerDirHeat>();

  if (!workspaceRoot.trim() || diagnostics.length === 0) {
    return {
      totalDiagnostics: 0,
      affectedFileCount: 0,
      maxSeverity: null,
      maxSeverityRank: 99,
      filesByKey,
      dirsByKey,
      hotspots: [],
      caseInsensitive,
    };
  }

  let totalDiagnostics = 0;
  let globalMaxRank = 99;
  let globalMaxSev: Severity | null = null;

  for (const diag of diagnostics) {
    if (!diag || !diag.filePath) continue;
    const confinedPath = resolvePathWithinRoot(workspaceRoot, diag.filePath);
    if (!confinedPath) continue;
    const relPosix = normalizeRelPosix(workspaceRoot, confinedPath);
    if (!relPosix || relPosix === "." || relPosix === "..") continue;

    const sev = normalizeSeverity(diag.severity);
    const sevRank = severityToRank(sev);
    const lineNum = safePositiveInt(diag.lineNumber);
    const colNum = safePositiveInt(diag.column);
    const fileKey = normalizeHeatmapKey(relPosix, caseInsensitive);

    totalDiagnostics += 1;
    if (sevRank < globalMaxRank) {
      globalMaxRank = sevRank;
      globalMaxSev = sev;
    }

    let fileHeat = filesByKey.get(fileKey);
    if (!fileHeat) {
      fileHeat = {
        confinedPath,
        relativePath: relPosix,
        basename: pathBasename(confinedPath),
        total: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        maxSeverity: sev,
        maxSeverityRank: sevRank,
        topDiagnostic: diag,
        topLineNumber: lineNum,
        topColumn: colNum,
      };
      filesByKey.set(fileKey, fileHeat);
    }

    fileHeat.total += 1;
    fileHeat[sev] += 1;
    const prevTopSevRank = severityToRank(normalizeSeverity(fileHeat.topDiagnostic.severity));
    if (sevRank < fileHeat.maxSeverityRank) {
      fileHeat.maxSeverityRank = sevRank;
      fileHeat.maxSeverity = sev;
    }
    if (
      isHigherPriorityDiag(
        sevRank,
        lineNum,
        colNum,
        diag.id || "",
        prevTopSevRank,
        fileHeat.topLineNumber,
        fileHeat.topColumn,
        fileHeat.topDiagnostic.id || ""
      )
    ) {
      fileHeat.topDiagnostic = diag;
      fileHeat.topLineNumber = lineNum;
      fileHeat.topColumn = colNum;
    }
  }

  // Roll up each affected file once into every ancestor directory so `fileCount` & severity counts are exact
  for (const fileHeat of filesByKey.values()) {
    const parts = fileHeat.relativePath.split("/").filter(Boolean);
    for (let depth = 1; depth < parts.length; depth += 1) {
      const dirRel = parts.slice(0, depth).join("/");
      const dirKey = normalizeHeatmapKey(dirRel, caseInsensitive);
      let dirHeat = dirsByKey.get(dirKey);
      if (!dirHeat) {
        dirHeat = {
          relativePath: dirRel,
          total: 0,
          fileCount: 0,
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
          info: 0,
          maxSeverity: fileHeat.maxSeverity,
          maxSeverityRank: fileHeat.maxSeverityRank,
        };
        dirsByKey.set(dirKey, dirHeat);
      }
      dirHeat.total += fileHeat.total;
      dirHeat.fileCount += 1;
      dirHeat.critical += fileHeat.critical;
      dirHeat.high += fileHeat.high;
      dirHeat.medium += fileHeat.medium;
      dirHeat.low += fileHeat.low;
      dirHeat.info += fileHeat.info;
      if (fileHeat.maxSeverityRank < dirHeat.maxSeverityRank) {
        dirHeat.maxSeverityRank = fileHeat.maxSeverityRank;
        dirHeat.maxSeverity = fileHeat.maxSeverity;
      }
    }
  }

  const hotspots = Array.from(filesByKey.values()).sort((a, b) => {
    if (a.maxSeverityRank !== b.maxSeverityRank) return a.maxSeverityRank - b.maxSeverityRank;
    if (b.critical !== a.critical) return b.critical - a.critical;
    if (b.high !== a.high) return b.high - a.high;
    if (b.total !== a.total) return b.total - a.total;
    return a.relativePath.localeCompare(b.relativePath);
  });

  return {
    totalDiagnostics,
    affectedFileCount: filesByKey.size,
    maxSeverity: globalMaxSev,
    maxSeverityRank: globalMaxRank,
    filesByKey,
    dirsByKey,
    hotspots,
    caseInsensitive,
  };
}

export function lookupExplorerFileHeat(
  heatmap: ExplorerSecurityHeatmap,
  workspaceRoot: string,
  entryPath: string
): ExplorerFileHeat | undefined {
  if (heatmap.totalDiagnostics === 0 || !workspaceRoot || !entryPath) return undefined;
  const confined = resolvePathWithinRoot(workspaceRoot, entryPath);
  if (!confined) return undefined;
  const rel = normalizeRelPosix(workspaceRoot, confined);
  if (!rel || rel === "." || rel === "..") return undefined;
  return heatmap.filesByKey.get(normalizeHeatmapKey(rel, heatmap.caseInsensitive));
}

export function lookupExplorerDirHeat(
  heatmap: ExplorerSecurityHeatmap,
  workspaceRoot: string,
  entryPath: string
): ExplorerDirHeat | undefined {
  if (heatmap.totalDiagnostics === 0 || !workspaceRoot || !entryPath) return undefined;
  const confined = resolvePathWithinRoot(workspaceRoot, entryPath);
  if (!confined) return undefined;
  const rel = normalizeRelPosix(workspaceRoot, confined);
  if (!rel || rel === "." || rel === "..") return undefined;
  return heatmap.dirsByKey.get(normalizeHeatmapKey(rel, heatmap.caseInsensitive));
}

export function formatExplorerHeatSummary(counts: {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  fileCount?: number;
}): string {
  const parts: string[] = [];
  if (counts.critical > 0) parts.push(`${counts.critical} critical`);
  if (counts.high > 0) parts.push(`${counts.high} high`);
  if (counts.medium > 0) parts.push(`${counts.medium} medium`);
  if (counts.low > 0) parts.push(`${counts.low} low`);
  if (counts.info > 0) parts.push(`${counts.info} info`);
  const base = `${counts.total} finding${counts.total === 1 ? "" : "s"}`;
  const scope =
    typeof counts.fileCount === "number"
      ? ` across ${counts.fileCount} file${counts.fileCount === 1 ? "" : "s"}`
      : "";
  return parts.length > 0 ? `${base}${scope} (${parts.join(", ")})` : `${base}${scope}`;
}
