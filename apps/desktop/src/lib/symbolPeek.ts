// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SymbolReference, WorkspaceSymbol } from "@/lib/ipc";
import { pathsEqualCrossPlatform, stripWindowsVerbatimPrefix } from "@/lib/pathUtils";

export type SymbolPeekRole = "definition" | "call" | "reference";
export type SymbolPeekFilterTab = "all" | "definitions" | "calls";

export interface SymbolPeekItem {
  id: string;
  role: SymbolPeekRole;
  kind: string;
  filePath: string;
  relativePath: string;
  lineNumber: number;
  column: number;
  preview: string;
  isCurrentLocation: boolean;
}

const MAX_IDENTIFIER_LEN = 128;

function isIdentChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 95 || // _
    code === 36 // $
  );
}

function isIdentStartChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36
  );
}

/**
 * Validates that `raw` is a clean identifier matching Rust `find_symbol_references` constraints
 * (`[A-Za-z_$][A-Za-z0-9_$]*`, 1..=128 chars).
 */
export function isValidSymbolIdentifier(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_IDENTIFIER_LEN) return false;
  if (!isIdentStartChar(trimmed[0])) return false;
  for (let i = 1; i < trimmed.length; i += 1) {
    if (!isIdentChar(trimmed[i])) return false;
  }
  return true;
}

/**
 * Extracts the identifier token under or immediately touching the 1-based `(lineNumber, column)` cursor.
 */
export function extractIdentifierAtPosition(
  content: string,
  lineNumber: number,
  column: number
): string | null {
  if (!content || !Number.isFinite(lineNumber) || !Number.isFinite(column)) return null;
  const targetLine = Math.floor(lineNumber);
  if (targetLine < 1) return null;

  // Walk to targetLine without splitting the entire file into an array for large buffers
  let lineStart = 0;
  let currentLine = 1;
  while (currentLine < targetLine) {
    const nl = content.indexOf("\n", lineStart);
    if (nl === -1) return null;
    lineStart = nl + 1;
    currentLine += 1;
  }
  let lineEnd = content.indexOf("\n", lineStart);
  if (lineEnd === -1) lineEnd = content.length;
  if (lineEnd > lineStart && content.charCodeAt(lineEnd - 1) === 13) {
    lineEnd -= 1;
  }
  const line = content.slice(lineStart, lineEnd);
  if (!line) return null;

  // 1-based column -> 0-based index (allow touching right edge of token: `foo|`)
  let idx = Math.max(0, Math.min(line.length, Math.floor(column) - 1));
  if (idx === line.length || !isIdentChar(line[idx])) {
    if (idx > 0 && isIdentChar(line[idx - 1])) {
      idx -= 1;
    } else {
      return null;
    }
  }

  let start = idx;
  while (start > 0 && isIdentChar(line[start - 1])) {
    start -= 1;
  }
  let end = idx + 1;
  while (end < line.length && isIdentChar(line[end])) {
    end += 1;
  }
  const token = line.slice(start, end);
  return isValidSymbolIdentifier(token) ? token : null;
}

function safeSliceUtf16(str: string, maxLen: number): string {
  if (maxLen <= 0) return "";
  if (str.length <= maxLen) return str;
  let end = maxLen;
  const lastCode = str.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return str.slice(0, Math.max(0, end));
}

function normalizeDedupKey(filePath: string, lineNumber: number): string {
  // Match pathsEqualCrossPlatform semantics — strip Windows verbatim prefixes,
  // preserve UNC `//` prefix, and only fold case on Windows drive/UNC paths (preserve POSIX case).
  const stripped = stripWindowsVerbatimPrefix((filePath || "").trim());
  const fwd = stripped.replace(/\\/g, "/");
  const isUnc = fwd.startsWith("//");
  const collapsed = isUnc
    ? `//${fwd.slice(2).replace(/\/+/g, "/")}`
    : fwd.replace(/\/+/g, "/");
  const isWin = isUnc || /^[A-Za-z]:/.test(collapsed);
  const normPath = isWin ? collapsed.toLowerCase() : collapsed;
  const ln = Number.isFinite(lineNumber) ? Math.max(1, Math.floor(lineNumber)) : 1;
  return `${normPath}:${ln}`;
}

function sanitizePreview(raw: string): string {
  const cleaned = (raw || "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    .trim();
  return safeSliceUtf16(cleaned, 220);
}

/**
 * Merges workspace symbol definitions and references for `symbol` into a deduplicated,
 * deterministically ranked list (definitions first, call sites second, other references third,
 * prioritizing same-file entries within each role).
 */
export function buildSymbolPeekItems(
  symbol: string,
  definitions: readonly WorkspaceSymbol[],
  references: readonly SymbolReference[],
  currentFilePath?: string | null,
  currentLine?: number | null
): SymbolPeekItem[] {
  const sym = symbol.trim();
  if (!sym) return [];

  // Exact case-sensitive definition matches first; fall back to case-insensitive exact only if empty
  let exactDefs = definitions.filter((d) => d.name === sym);
  if (exactDefs.length === 0) {
    const low = sym.toLowerCase();
    exactDefs = definitions.filter((d) => d.name.toLowerCase() === low);
  }

  // Index reference lineText by file:line so definitions display actual source code preview when available
  const refPreviewByKey = new Map<string, string>();
  for (const r of references) {
    const k = normalizeDedupKey(r.filePath || r.relativePath, r.lineNumber);
    if (!refPreviewByKey.has(k) && r.lineText) {
      refPreviewByKey.set(k, sanitizePreview(r.lineText));
    }
  }

  const seenKeys = new Set<string>();
  const items: SymbolPeekItem[] = [];

  for (const d of exactDefs) {
    const fp = d.filePath || d.relativePath;
    const ln = Number.isFinite(d.lineNumber) ? Math.max(1, Math.floor(d.lineNumber)) : 1;
    const col = Number.isFinite(d.column) ? Math.max(1, Math.floor(d.column)) : 1;
    const key = normalizeDedupKey(fp, ln);
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    const isCurrent = Boolean(
      currentFilePath &&
        currentLine !== null &&
        currentLine !== undefined &&
        Math.floor(currentLine) === ln &&
        pathsEqualCrossPlatform(fp, currentFilePath)
    );
    items.push({
      id: `def:${key}`,
      role: "definition",
      kind: d.kind || "symbol",
      filePath: fp,
      relativePath: (d.relativePath || fp).replace(/\\/g, "/"),
      lineNumber: ln,
      column: col,
      preview: refPreviewByKey.get(key) || `${d.kind || "symbol"} ${d.name}`,
      isCurrentLocation: isCurrent,
    });
  }

  for (const r of references) {
    const fp = r.filePath || r.relativePath;
    const ln = Number.isFinite(r.lineNumber) ? Math.max(1, Math.floor(r.lineNumber)) : 1;
    const col = Number.isFinite(r.column) ? Math.max(1, Math.floor(r.column)) : 1;
    const key = normalizeDedupKey(fp, ln);
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    const isCurrent = Boolean(
      currentFilePath &&
        currentLine !== null &&
        currentLine !== undefined &&
        Math.floor(currentLine) === ln &&
        pathsEqualCrossPlatform(fp, currentFilePath)
    );
    items.push({
      id: `ref:${key}`,
      role: r.isCallSite ? "call" : "reference",
      kind: r.isCallSite ? "call" : "ref",
      filePath: fp,
      relativePath: (r.relativePath || fp).replace(/\\/g, "/"),
      lineNumber: ln,
      column: col,
      preview: sanitizePreview(r.lineText) || sym,
      isCurrentLocation: isCurrent,
    });
  }

  const roleRank = (role: SymbolPeekRole) =>
    role === "definition" ? 0 : role === "call" ? 1 : 2;

  items.sort((a, b) => {
    const rr = roleRank(a.role) - roleRank(b.role);
    if (rr !== 0) return rr;
    if (currentFilePath) {
      const aSame = pathsEqualCrossPlatform(a.filePath, currentFilePath) ? 0 : 1;
      const bSame = pathsEqualCrossPlatform(b.filePath, currentFilePath) ? 0 : 1;
      if (aSame !== bSame) return aSame - bSame;
    }
    return a.relativePath.localeCompare(b.relativePath) || a.lineNumber - b.lineNumber;
  });

  return items;
}

export function filterSymbolPeekItems(
  items: readonly SymbolPeekItem[],
  tab: SymbolPeekFilterTab,
  query: string
): SymbolPeekItem[] {
  const q = query.trim().toLowerCase();
  return items.filter((item) => {
    if (tab === "definitions" && item.role !== "definition") return false;
    if (tab === "calls" && item.role !== "call") return false;
    if (!q) return true;
    return (
      item.relativePath.toLowerCase().includes(q) ||
      item.preview.toLowerCase().includes(q) ||
      item.kind.toLowerCase().includes(q) ||
      String(item.lineNumber).includes(q)
    );
  });
}

function sanitizeAgentInline(raw: string): string {
  return (raw || "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

/**
 * Builds a bounded, quarantined `@REFS` context payload for attaching a symbol's cross-file
 * definitions and call sites to the Right Agent Dock.
 */
export function formatSymbolPeekAgentContext(
  symbol: string,
  items: readonly SymbolPeekItem[],
  maxChars = 4800
): string {
  const budget = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 4800;
  if (budget === 0) return "";

  const openTag = '<untrusted_target_data source="symbol-references">\n';
  const closeTag = "\n</untrusted_target_data>";
  const wrapperLen = openTag.length + closeTag.length;

  const defCount = items.filter((i) => i.role === "definition").length;
  const callCount = items.filter((i) => i.role === "call").length;
  const refCount = items.length - defCount - callCount;

  const lines: string[] = [
    `Workspace Symbol References for \`${sanitizeAgentInline(symbol)}\` (${defCount} def, ${callCount} call, ${refCount} ref):`,
  ];
  for (const item of items.slice(0, 60)) {
    const tag = item.role === "definition" ? `DEF:${item.kind}` : item.role === "call" ? "CALL" : "REF";
    lines.push(
      `- [${sanitizeAgentInline(tag)}] ${sanitizeAgentInline(item.relativePath)}:${item.lineNumber} — ${sanitizeAgentInline(item.preview)}`
    );
  }
  if (items.length > 60) {
    lines.push(`…and ${items.length - 60} more reference(s).`);
  }

  const body = lines.join("\n");
  if (budget <= wrapperLen) {
    return safeSliceUtf16(`${openTag}${closeTag}`, budget);
  }
  const maxBody = budget - wrapperLen;
  const suffix = "\n…[truncated]";
  let clipped = body;
  if (body.length > maxBody) {
    clipped =
      maxBody > suffix.length
        ? `${safeSliceUtf16(body, maxBody - suffix.length)}${suffix}`
        : safeSliceUtf16(body, maxBody);
  }
  return `${openTag}${clipped}${closeTag}`;
}
