// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SastDiagnostic, Severity } from "@abliterated/contracts";
import { pathBasename, pathsEqualCrossPlatform, relativeToRoot, resolvePathWithinRoot } from "./pathUtils";

export type ProblemSeverityFilter = "all" | "high+";

export interface OrderedWorkspaceDiagnostic {
  diagnostic: SastDiagnostic;
  confinedPath: string;
  relativePath: string;
  basename: string;
  lineNumber: number;
  column: number;
  severityRank: number;
}

export interface WorkspaceProblemNavigationTarget {
  item: OrderedWorkspaceDiagnostic;
  /** 0-based index within the filtered workspace list. */
  workspaceIndex: number;
  workspaceTotal: number;
  /** 0-based index within the target file's filtered list. */
  fileIndex: number;
  fileTotal: number;
  /** True when stepping jumps to a different file than `activeFilePath`. */
  crossFile: boolean;
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SAFE_RULE_ID_RE = /^[A-Z0-9_-]{2,24}$/i;
/** Mirrors `crates/abliterated-security/src/sast.rs::is_valid_rule_id` (`^SEC-\d+$`). */
const BUILTIN_IGNORE_RULE_ID_RE = /^SEC-\d+$/i;
const MAX_IGNORE_ENTRY_BYTES = 256;
const MAX_AGENT_TITLE_BYTES = 240;
const MAX_AGENT_REMEDIATION_BYTES = 600;
const MAX_AGENT_SNIPPET_BYTES = 2000;

function stripControlChars(raw: string): string {
  return raw.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "");
}

function escapeAttrValue(raw: string): string {
  return stripControlChars(raw)
    .replace(/\r\n?|\n/g, " ")
    .replace(/["<>]/g, "_")
    .trim();
}

function utf8ByteLenOfCodePoint(cp: number): number {
  if (cp <= 0x7f) return 1;
  if (cp <= 0x7ff) return 2;
  if (cp <= 0xffff) return 3;
  return 4;
}

function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const cp = text.codePointAt(i) ?? 0;
    bytes += utf8ByteLenOfCodePoint(cp);
    if (cp > 0xffff) i += 1;
  }
  return bytes;
}

/**
 * Allocation-free O(maxBytes) UTF-8 truncation on clean Unicode code-point boundaries.
 */
function truncateUtf8Safe(text: string, maxBytes: number): { value: string; truncated: boolean } {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const cp = text.codePointAt(i) ?? 0;
    const chBytes = utf8ByteLenOfCodePoint(cp);
    if (bytes + chBytes > maxBytes) {
      return { value: text.slice(0, i), truncated: true };
    }
    bytes += chBytes;
    if (cp > 0xffff) i += 1;
  }
  return { value: text, truncated: false };
}

export function severityToRank(sev: Severity | string | undefined): number {
  if (!sev) return 4;
  return SEVERITY_RANK[sev as Severity] ?? 4;
}

export function isHighOrCriticalSeverity(sev: Severity | string | undefined): boolean {
  return sev === "critical" || sev === "high";
}

/**
 * Deterministically orders workspace SAST/SARIF diagnostics while strictly enforcing
 * workspace path confinement (`resolvePathWithinRoot`). Diagnostics outside `workspaceRoot`
 * are excluded so navigation can never open out-of-workspace files.
 */
export function orderWorkspaceDiagnostics(
  diagnostics: readonly SastDiagnostic[],
  workspaceRoot: string,
  severityFilter: ProblemSeverityFilter = "all"
): OrderedWorkspaceDiagnostic[] {
  if (!workspaceRoot.trim() || diagnostics.length === 0) return [];
  const items: OrderedWorkspaceDiagnostic[] = [];
  for (const diag of diagnostics) {
    if (!diag || !diag.filePath) continue;
    if (severityFilter === "high+" && !isHighOrCriticalSeverity(diag.severity)) continue;
    const confinedPath = resolvePathWithinRoot(workspaceRoot, diag.filePath);
    if (!confinedPath) continue;
    const rel = relativeToRoot(workspaceRoot, confinedPath).replace(/\\/g, "/") || pathBasename(confinedPath);
    const lineNumber =
      typeof diag.lineNumber === "number" && Number.isFinite(diag.lineNumber) && diag.lineNumber >= 1
        ? Math.trunc(diag.lineNumber)
        : 1;
    const column =
      typeof diag.column === "number" && Number.isFinite(diag.column) && diag.column >= 1
        ? Math.trunc(diag.column)
        : 1;
    items.push({
      diagnostic: diag,
      confinedPath,
      relativePath: rel,
      basename: pathBasename(confinedPath),
      lineNumber,
      column,
      severityRank: severityToRank(diag.severity),
    });
  }

  items.sort((a, b) => {
    const relLow = a.relativePath.toLowerCase().localeCompare(b.relativePath.toLowerCase());
    if (relLow !== 0) return relLow;
    const relExact = a.relativePath.localeCompare(b.relativePath);
    if (relExact !== 0) return relExact;
    if (a.lineNumber !== b.lineNumber) return a.lineNumber - b.lineNumber;
    if (a.column !== b.column) return a.column - b.column;
    if (a.severityRank !== b.severityRank) return a.severityRank - b.severityRank;
    const ruleCmp = (a.diagnostic.ruleId || "").localeCompare(b.diagnostic.ruleId || "");
    if (ruleCmp !== 0) return ruleCmp;
    return (a.diagnostic.id || "").localeCompare(b.diagnostic.id || "");
  });

  return items;
}

function buildNavTarget(
  ordered: readonly OrderedWorkspaceDiagnostic[],
  targetIdx: number,
  activeFilePath: string | null | undefined
): WorkspaceProblemNavigationTarget {
  const item = ordered[targetIdx];
  let fileIndex = 0;
  let fileTotal = 0;
  for (let i = 0; i < ordered.length; i += 1) {
    if (pathsEqualCrossPlatform(ordered[i].confinedPath, item.confinedPath)) {
      if (i === targetIdx) fileIndex = fileTotal;
      fileTotal += 1;
    }
  }
  const crossFile = !activeFilePath || !pathsEqualCrossPlatform(activeFilePath, item.confinedPath);
  return {
    item,
    workspaceIndex: targetIdx,
    workspaceTotal: ordered.length,
    fileIndex,
    fileTotal,
    crossFile,
  };
}

/**
 * Resolves the next or previous diagnostic across the workspace (same-file first,
 * seamlessly wrapping across files in canonical order). Handles multiple diagnostics
 * on the exact same line via `currentDiagId` index tracking.
 */
export function findAdjacentWorkspaceDiagnostic(
  ordered: readonly OrderedWorkspaceDiagnostic[],
  activeFilePath: string | null | undefined,
  cursorLine: number,
  cursorColumn: number,
  direction: "next" | "prev",
  currentDiagId?: string | null
): WorkspaceProblemNavigationTarget | null {
  if (ordered.length === 0) return null;
  const safeLine = Number.isFinite(cursorLine) && cursorLine >= 1 ? Math.trunc(cursorLine) : 1;
  const safeCol = Number.isFinite(cursorColumn) && cursorColumn >= 1 ? Math.trunc(cursorColumn) : 1;

  // 1. If actively stepping from a selected diagnostic on the same file & line, step canonically +/-1
  if (currentDiagId && activeFilePath) {
    const curIdx = ordered.findIndex((o) => o.diagnostic.id === currentDiagId);
    if (
      curIdx >= 0 &&
      pathsEqualCrossPlatform(ordered[curIdx].confinedPath, activeFilePath) &&
      ordered[curIdx].lineNumber === safeLine
    ) {
      const nextIdx =
        direction === "next"
          ? (curIdx + 1) % ordered.length
          : (curIdx - 1 + ordered.length) % ordered.length;
      return buildNavTarget(ordered, nextIdx, activeFilePath);
    }
  }

  // 2. If active file has diagnostics, find the next/prev one relative to cursor (wrapping cross-file at boundaries)
  if (activeFilePath) {
    let fileStart = -1;
    let fileEnd = -1;
    for (let i = 0; i < ordered.length; i += 1) {
      if (pathsEqualCrossPlatform(ordered[i].confinedPath, activeFilePath)) {
        if (fileStart < 0) fileStart = i;
        fileEnd = i;
      }
    }
    if (fileStart >= 0) {
      if (direction === "next") {
        for (let i = fileStart; i <= fileEnd; i += 1) {
          const item = ordered[i];
          if (item.lineNumber > safeLine || (item.lineNumber === safeLine && item.column >= safeCol)) {
            return buildNavTarget(ordered, i, activeFilePath);
          }
        }
        // Past last diagnostic in active file -> wrap to next file (or first in same file if sole affected file)
        return buildNavTarget(ordered, (fileEnd + 1) % ordered.length, activeFilePath);
      }
      for (let i = fileEnd; i >= fileStart; i -= 1) {
        const item = ordered[i];
        if (item.lineNumber < safeLine || (item.lineNumber === safeLine && item.column <= safeCol)) {
          return buildNavTarget(ordered, i, activeFilePath);
        }
      }
      // Before first diagnostic in active file -> wrap to previous file
      return buildNavTarget(ordered, (fileStart - 1 + ordered.length) % ordered.length, activeFilePath);
    }
  }

  // 3. Active file has zero diagnostics (or non-editor tab is active) -> enter canonical list cleanly
  const idx = direction === "next" ? 0 : ordered.length - 1;
  return buildNavTarget(ordered, idx, activeFilePath);
}

function isStandaloneCommentLine(line: string): boolean {
  const trimmed = line.trimStart();
  return (
    trimmed.startsWith("#") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("--") ||
    trimmed.startsWith("<!--")
  );
}

/**
 * Checks whether a target line (or a standalone comment on its preceding line, matching
 * `sast.rs::is_standalone_comment_line`) already carries an inline `abliterated-ignore: <ruleId>`
 * comment so repeated clicks never duplicate comments and adjacent vulnerable lines aren't masked.
 */
export function hasExistingInlineSastSuppression(
  lineText: string,
  prevLineText: string | null | undefined,
  ruleId: string
): boolean {
  const cleanRule = ruleId.trim();
  if (!SAFE_RULE_ID_RE.test(cleanRule)) return false;
  const escaped = cleanRule.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`abliterated-ignore:\\s*[^\\n]*\\b${escaped}\\b`, "i");
  if (pattern.test(lineText)) return true;
  return typeof prevLineText === "string" && isStandaloneCommentLine(prevLineText) && pattern.test(prevLineText);
}

/**
 * Builds a strict `.abliteratedignore` scoped rule entry (`SEC-NNN:relative/path.ext`) matching
 * `crates/abliterated-security/src/sast.rs::append_sast_ignore_rule`. Rejects non-`SEC-*` SARIF
 * rule IDs, wildcards (`*`, `?`), `#`, `:`, control chars, traversal segments, and entries > 256 bytes.
 */
export function buildWorkspaceIgnoreEntry(ruleId: string, relativePath: string): string | null {
  const cleanRule = ruleId.trim();
  if (!BUILTIN_IGNORE_RULE_ID_RE.test(cleanRule)) return null;
  if (/[\u0000-\u001f\u007f-\u009f*?#:]/u.test(relativePath)) return null;
  const cleanRel = relativePath.replace(/\\/g, "/").replace(/^\/+/, "").trim();
  if (!cleanRel) return null;
  const parts = cleanRel.split("/").filter(Boolean);
  if (parts.length === 0 || parts.some((p) => p === "." || p === ".." || p.includes("*") || p.includes("?"))) {
    return null;
  }
  const entry = `${cleanRule.toUpperCase()}:${parts.join("/")}`;
  if (utf8ByteLength(entry) > MAX_IGNORE_ENTRY_BYTES) return null;
  return entry;
}

/**
 * Wraps a workspace diagnostic and its bounded code snippet in a strictly quarantined
 * `<untrusted_target_data>` block for safe defensive remediation in the Agent Dock.
 */
export function formatDiagnosticAgentContext(
  diag: SastDiagnostic,
  relativePath: string,
  sourceSnippet?: string
): string {
  const safeFile = escapeAttrValue(relativePath || pathBasename(diag.filePath));
  const safeRule = escapeAttrValue(diag.ruleId || "SAST");
  const safeSeverity = escapeAttrValue(String(diag.severity || "info").toUpperCase());
  const safeScanner = escapeAttrValue(diag.scanner || "builtin");
  const safeCwe = diag.cwe ? escapeAttrValue(diag.cwe) : "";
  const safeLine =
    typeof diag.lineNumber === "number" && Number.isFinite(diag.lineNumber) && diag.lineNumber >= 1
      ? Math.trunc(diag.lineNumber)
      : 1;
  const safeCol =
    typeof diag.column === "number" && Number.isFinite(diag.column) && diag.column >= 1
      ? Math.trunc(diag.column)
      : 1;

  // Neutralize both opening and closing quarantine tags regardless of trailing whitespace/attributes
  const neutralizeBody = (raw: string) =>
    stripControlChars(raw)
      .replace(/\r\n?/g, "\n")
      .replace(/<(\/?)untrusted_target_data/gi, "<\\$1untrusted_target_data");

  const boundedTitle = truncateUtf8Safe(
    neutralizeBody(diag.title || "Security diagnostic").replace(/\n+/g, " ").trim(),
    MAX_AGENT_TITLE_BYTES
  );
  const boundedRemediation = truncateUtf8Safe(
    neutralizeBody(diag.remediation || "Review and remediate defensively.").replace(/\n+/g, " ").trim(),
    MAX_AGENT_REMEDIATION_BYTES
  );
  const rawSnippet = sourceSnippet !== undefined ? sourceSnippet : diag.snippet || "";
  const boundedSnippet = truncateUtf8Safe(neutralizeBody(rawSnippet), MAX_AGENT_SNIPPET_BYTES);

  const lines = [
    `<untrusted_target_data source="sast_diagnostic" file="${safeFile}" line="${safeLine}" column="${safeCol}" rule="${safeRule}" severity="${safeSeverity}" scanner="${safeScanner}"${safeCwe ? ` cwe="${safeCwe}"` : ""}>`,
    `Title: ${boundedTitle.value}${boundedTitle.truncated ? "…" : ""}`,
    `Remediation: ${boundedRemediation.value}${boundedRemediation.truncated ? "…" : ""}`,
  ];
  if (boundedSnippet.value.trim()) {
    lines.push(
      `Snippet${boundedSnippet.truncated ? " (truncated)" : ""}:`,
      boundedSnippet.value
    );
  }
  lines.push("</untrusted_target_data>");
  return lines.join("\n");
}
