// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SastDiagnostic, Severity } from "@abliterated/contracts";
import { relativeToRoot, resolvePathWithinRoot } from "@/lib/pathUtils";

export const MAX_SARIF_BYTES = 4 * 1024 * 1024; // 4 MiB (aligned with Rust fs_ops MAX_EDITOR_BYTES)
export const MAX_SARIF_RESULTS = 1000;
export const BUILTIN_SAST_SCANNER = "abliterated-sast";

export interface SarifImportResult {
  diagnostics: SastDiagnostic[];
  toolNames: string[];
  totalRuns: number;
  skippedOutsideWorkspace: number;
  skippedSuppressed: number;
  truncatedCount: number;
}

interface SarifMessage {
  text?: unknown;
  markdown?: unknown;
}

interface SarifRule {
  id?: unknown;
  name?: unknown;
  shortDescription?: SarifMessage;
  fullDescription?: SarifMessage;
  help?: SarifMessage;
  defaultConfiguration?: { level?: unknown };
  properties?: Record<string, unknown>;
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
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

function asNonEmptyString(v: unknown, maxLen = 400, singleLine = false): string {
  if (typeof v !== "string") return "";
  // Strip C0, DEL, and C1 control characters (NUL, ESC/ANSI, 8-bit CSI, NEL) while preserving \n and \t
  let cleaned = v
    .replace(/\r\n?/g, "\n")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "");
  if (singleLine) {
    cleaned = cleaned.replace(/[\n\t]+/g, " ");
  }
  cleaned = cleaned.trim();
  if (!cleaned) return "";
  return cleaned.length > maxLen ? `${safeSliceUtf16(cleaned, maxLen - 1)}…` : cleaned;
}

function extractMessageText(msg: unknown, maxLen = 300): string {
  const rec = asRecord(msg);
  if (!rec) return "";
  return asNonEmptyString(rec.text, maxLen) || asNonEmptyString(rec.markdown, maxLen);
}

/**
 * Normalizes a SARIF `artifactLocation.uri` into a clean POSIX/Windows path candidate.
 * Rejects remote/non-file URI schemes (`https:`, `http:`, `data:`, `javascript:`, etc.).
 */
export function normalizeSarifArtifactUri(rawUri: string): string {
  let s = rawUri.trim();
  if (!s) return "";

  // Strip URI query/fragment
  const qIdx = s.search(/[?#]/);
  if (qIdx >= 0) s = s.slice(0, qIdx);

  let isFileUri = false;
  if (/^file:\/\//i.test(s)) {
    isFileUri = true;
    const afterScheme = s.slice("file://".length);
    if (/^localhost(?=[\\/])/i.test(afterScheme)) {
      s = afterScheme.slice("localhost".length);
    } else if (afterScheme.startsWith("/") || afterScheme.startsWith("\\")) {
      s = afterScheme;
    } else {
      // Remote authority (e.g. file://attacker.example/src/app.ts):
      // treat strictly as UNC authority (//host/share/...) so local workspaces always reject it.
      s = `//${afterScheme}`;
    }
  } else if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(s) && !/^[A-Za-z]:[\\/]/.test(s)) {
    // Reject non-file URI schemes (http:, https:, data:, javascript:, etc.)
    return "";
  }

  try {
    s = decodeURIComponent(s);
  } catch {
    // Keep raw string if URI contains malformed percent escapes
  }

  // Reject C0/DEL/C1 control characters (CR/LF/NUL/ESC/8-bit CSI, including percent-decoded %0a/%1b/%c2%9b)
  if (/[\u0000-\u001f\u007f-\u009f]/.test(s)) {
    return "";
  }

  s = s.replace(/\\/g, "/");

  if (isFileUri) {
    // file:///C%3A/repo/app.ts or file:///C:/repo/app.ts -> C:/repo/app.ts (after decoding!)
    if (/^\/[A-Za-z]:\//.test(s)) {
      s = s.slice(1);
    }
  } else if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(s) && !/^[A-Za-z]:\//.test(s)) {
    // Re-reject non-file URI schemes exposed after percent-decoding (e.g. https%3A//...)
    return "";
  }

  while (s.startsWith("./")) {
    s = s.slice(2);
  }
  return s.trim();
}

function parseSecuritySeverityScore(props: Record<string, unknown> | null): number | null {
  if (!props) return null;
  const raw = props["security-severity"] ?? props.securitySeverity;
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 0 && raw <= 10) {
    return raw;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isFinite(n) && n >= 0 && n <= 10) return n;
    }
  }
  return null;
}

function mapSarifSeverity(result: Record<string, unknown>, rule: SarifRule | null): Severity {
  const score =
    parseSecuritySeverityScore(asRecord(result.properties)) ??
    parseSecuritySeverityScore(asRecord(rule?.properties));
  if (score !== null) {
    if (score >= 9.0) return "critical";
    if (score >= 7.0) return "high";
    if (score >= 4.0) return "medium";
    if (score > 0) return "low";
    return "info";
  }

  const levelRaw =
    asNonEmptyString(result.level, 32).toLowerCase() ||
    asNonEmptyString(rule?.defaultConfiguration?.level, 32).toLowerCase();
  switch (levelRaw) {
    case "error":
      return "high";
    case "warning":
      return "medium";
    case "note":
      return "low";
    case "none":
      return "info";
    default:
      return "medium";
  }
}

function extractCweTag(result: Record<string, unknown>, rule: SarifRule | null): string | undefined {
  const candidates: string[] = [];
  const collectTags = (props: Record<string, unknown> | null) => {
    if (!props || !Array.isArray(props.tags)) return;
    for (const tag of props.tags) {
      if (typeof tag === "string") candidates.push(tag);
    }
  };
  collectTags(asRecord(result.properties));
  collectTags(asRecord(rule?.properties));
  if (typeof rule?.id === "string") candidates.push(rule.id);
  if (typeof rule?.name === "string") candidates.push(rule.name);
  if (typeof result.ruleId === "string") candidates.push(result.ruleId);

  for (const item of candidates) {
    const m = /\bCWE-(\d{1,5})\b/i.exec(item);
    if (m) return `CWE-${m[1]}`;
  }
  return undefined;
}

function isResultSuppressed(result: Record<string, unknown>): boolean {
  if (!Array.isArray(result.suppressions) || result.suppressions.length === 0) return false;
  return result.suppressions.some((entry) => {
    const rec = asRecord(entry);
    if (!rec) return true;
    const status = asNonEmptyString(rec.status, 32).toLowerCase();
    return status !== "rejected";
  });
}

function utf8ByteLength(text: string): number {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(text).length;
  }
  return text.length * 2;
}

/**
 * Parses a standard SARIF 2.1.0 JSON report into workspace-confined `SastDiagnostic` entries.
 * Paths escaping `workspaceRoot` or pointing outside the active workspace are strictly rejected.
 */
export function parseSarifToDiagnostics(rawJson: string, workspaceRoot: string): SarifImportResult {
  if (typeof rawJson !== "string" || !rawJson.trim()) {
    throw new Error("SARIF file is empty.");
  }
  if (!workspaceRoot.trim()) {
    throw new Error("Open a workspace before importing a SARIF report.");
  }
  if (rawJson.length > MAX_SARIF_BYTES || utf8ByteLength(rawJson) > MAX_SARIF_BYTES) {
    throw new Error(`SARIF report exceeds ${Math.round(MAX_SARIF_BYTES / (1024 * 1024))} MiB safety limit.`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`Invalid SARIF JSON: ${err instanceof Error ? err.message : String(err)}`);
  }

  const rootDoc = asRecord(parsed);
  if (!rootDoc || !Array.isArray(rootDoc.runs)) {
    throw new Error("Invalid SARIF document: missing top-level 'runs' array.");
  }

  const diagnostics: SastDiagnostic[] = [];
  const seenKeys = new Set<string>();
  const toolNameSet = new Set<string>();
  let skippedOutsideWorkspace = 0;
  let skippedSuppressed = 0;
  let truncatedCount = 0;

  for (const rawRun of rootDoc.runs) {
    const run = asRecord(rawRun);
    if (!run) continue;

    const tool = asRecord(run.tool);
    const driver = asRecord(tool?.driver);
    const rawScannerName = asNonEmptyString(driver?.name, 48, true) || "SARIF";
    const scannerName =
      rawScannerName.toLowerCase() === BUILTIN_SAST_SCANNER.toLowerCase()
        ? `${BUILTIN_SAST_SCANNER} (SARIF)`
        : rawScannerName;
    const scannerSlug = scannerName.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "sarif";
    toolNameSet.add(scannerName);

    const rulesById = new Map<string, SarifRule>();
    const driverRulesList: Array<SarifRule | null> = [];
    if (Array.isArray(driver?.rules)) {
      for (const r of driver.rules) {
        const rec = asRecord(r) as SarifRule | null;
        driverRulesList.push(rec);
        if (!rec) continue;
        const rid = asNonEmptyString(rec.id, 128, true);
        if (rid) rulesById.set(rid, rec);
      }
    }
    if (Array.isArray(tool?.extensions)) {
      for (const ext of tool.extensions) {
        const extRec = asRecord(ext);
        if (!Array.isArray(extRec?.rules)) continue;
        for (const r of extRec.rules) {
          const rec = asRecord(r) as SarifRule | null;
          const rid = rec ? asNonEmptyString(rec.id, 128, true) : "";
          if (rec && rid && !rulesById.has(rid)) {
            rulesById.set(rid, rec);
          }
        }
      }
    }

    const results = Array.isArray(run.results) ? run.results : [];
    for (const rawRes of results) {
      const res = asRecord(rawRes);
      if (!res) continue;

      if (isResultSuppressed(res)) {
        skippedSuppressed += 1;
        continue;
      }

      const locations = Array.isArray(res.locations) ? res.locations : [];
      const firstLoc = asRecord(locations[0]);
      const phys = asRecord(firstLoc?.physicalLocation);
      const artifactLoc = asRecord(phys?.artifactLocation);
      const rawUri = typeof artifactLoc?.uri === "string" ? artifactLoc.uri : "";
      const normUri = normalizeSarifArtifactUri(rawUri);
      const resolvedAbs = normUri ? resolvePathWithinRoot(workspaceRoot, normUri) : null;
      if (!resolvedAbs) {
        skippedOutsideWorkspace += 1;
        continue;
      }

      if (diagnostics.length >= MAX_SARIF_RESULTS) {
        truncatedCount += 1;
        continue;
      }

      const ruleIndex =
        typeof res.ruleIndex === "number" && Number.isInteger(res.ruleIndex) && res.ruleIndex >= 0
          ? res.ruleIndex
          : -1;
      const explicitRuleId = asNonEmptyString(res.ruleId, 128, true);
      const rule =
        (explicitRuleId ? rulesById.get(explicitRuleId) : undefined) ??
        (ruleIndex >= 0 && ruleIndex < driverRulesList.length ? driverRulesList[ruleIndex] : undefined) ??
        null;
      const ruleId = explicitRuleId || asNonEmptyString(rule?.id, 128, true) || "SARIF-RULE";

      const region = asRecord(phys?.region);
      const rawLine = typeof region?.startLine === "number" && Number.isFinite(region.startLine) ? Math.floor(region.startLine) : 1;
      const rawCol = typeof region?.startColumn === "number" && Number.isFinite(region.startColumn) ? Math.floor(region.startColumn) : 1;
      const lineNumber = Math.max(1, rawLine);
      const column = Math.max(1, rawCol);

      const relativePath = relativeToRoot(workspaceRoot, resolvedAbs).replace(/\\/g, "/");
      const dedupeKey = `${scannerName.toLowerCase()}|${ruleId}|${relativePath.toLowerCase()}|${lineNumber}|${column}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      const title =
        extractMessageText(res.message, 240) ||
        extractMessageText(rule?.shortDescription, 240) ||
        asNonEmptyString(rule?.name, 200) ||
        ruleId;
      const snippet = extractMessageText(region?.snippet, 240) || title;
      const remediation =
        extractMessageText(rule?.help, 400) ||
        extractMessageText(rule?.fullDescription, 400) ||
        extractMessageText(rule?.shortDescription, 300) ||
        `Review ${ruleId} finding reported by ${scannerName} and apply defensive remediation.`;

      diagnostics.push({
        id: `sarif:${scannerSlug}:${ruleId}:${relativePath}:${lineNumber}:${column}`,
        ruleId,
        cwe: extractCweTag(res, rule),
        title,
        severity: mapSarifSeverity(res, rule),
        filePath: resolvedAbs,
        relativePath,
        lineNumber,
        column,
        snippet,
        remediation,
        scanner: scannerName,
      });
    }
  }

  return {
    diagnostics,
    toolNames: Array.from(toolNameSet),
    totalRuns: rootDoc.runs.length,
    skippedOutsideWorkspace,
    skippedSuppressed,
    truncatedCount,
  };
}

function diagnosticMergeKey(d: SastDiagnostic): string {
  const normRel = (d.relativePath || d.filePath).replace(/\\/g, "/").toLowerCase();
  return `${d.scanner.toLowerCase()}|${d.ruleId}|${normRel}|${d.lineNumber}|${d.column}`;
}

/**
 * Merges imported SARIF diagnostics into the existing Problems & SAST ledger,
 * updating duplicates in-place while preserving diagnostics from other scanners.
 */
export function mergeSastDiagnostics(
  existing: SastDiagnostic[],
  incoming: SastDiagnostic[]
): { merged: SastDiagnostic[]; addedCount: number; replacedCount: number } {
  const map = new Map<string, SastDiagnostic>();
  for (const d of existing) {
    map.set(diagnosticMergeKey(d), d);
  }
  let addedCount = 0;
  let replacedCount = 0;
  for (const d of incoming) {
    const key = diagnosticMergeKey(d);
    if (map.has(key)) replacedCount += 1;
    else addedCount += 1;
    map.set(key, d);
  }
  return {
    merged: Array.from(map.values()),
    addedCount,
    replacedCount,
  };
}

/**
 * Replaces built-in `abliterated-sast` diagnostics while preserving externally imported SARIF results.
 */
export function replaceBuiltinSastDiagnostics(
  existing: SastDiagnostic[],
  freshBuiltin: SastDiagnostic[]
): SastDiagnostic[] {
  const builtinLower = BUILTIN_SAST_SCANNER.toLowerCase();
  const external = existing.filter((d) => d.scanner.toLowerCase() !== builtinLower);
  return [...freshBuiltin, ...external];
}
