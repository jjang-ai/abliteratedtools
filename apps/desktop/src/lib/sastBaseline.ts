// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SastDiagnostic } from "@abliterated/contracts";
import { stripWindowsVerbatimPrefix } from "./pathUtils";

export const SAST_BASELINE_STORAGE_KEY = "abliterated.sast.baseline.v1";
const MAX_WORKSPACES = 50;
const MAX_FINGERPRINTS_PER_WORKSPACE = 2000;

export interface SastBaselineSnapshot {
  savedAt: string;
  count: number;
  fingerprints: string[];
}

export function normalizeBaselineWorkspaceKey(rootPath: string): string {
  const fwd = stripWindowsVerbatimPrefix(rootPath.trim()).replace(/\\/g, "/").replace(/\/+$/, "");
  const isWin = /^[A-Za-z]:(\/|$)/.test(fwd) || fwd.startsWith("//");
  return isWin ? fwd.toLowerCase() : fwd;
}

/**
 * Generates a line-number-independent defensive fingerprint so untouched legacy SAST findings
 * remain recognized as baselined even when earlier lines in the file are inserted or deleted.
 */
export function sastDiagnosticFingerprint(
  diag: Pick<SastDiagnostic, "ruleId" | "relativePath" | "filePath" | "snippet">
): string {
  const rel = (diag.relativePath || diag.filePath || "")
    .trim()
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .toLowerCase();
  const rule = (diag.ruleId || "").trim().toUpperCase();
  const snippet = (diag.snippet || "").replace(/\s+/g, " ").trim().slice(0, 180);
  return `${rule}|${rel}|${snippet}`;
}

export function buildSastBaselineSnapshot(
  diagnostics: readonly SastDiagnostic[],
  savedAt = new Date().toISOString()
): SastBaselineSnapshot {
  const unique = new Set<string>();
  for (const d of diagnostics) {
    if (unique.size >= MAX_FINGERPRINTS_PER_WORKSPACE) break;
    unique.add(sastDiagnosticFingerprint(d));
  }
  const fingerprints = Array.from(unique);
  return {
    savedAt,
    count: fingerprints.length,
    fingerprints,
  };
}

export function partitionDiagnosticsByBaseline(
  diagnostics: readonly SastDiagnostic[],
  baseline: SastBaselineSnapshot | null | undefined
): {
  fresh: SastDiagnostic[];
  baselined: SastDiagnostic[];
  baselineSet: Set<string>;
} {
  if (!baseline || baseline.fingerprints.length === 0) {
    return {
      fresh: [...diagnostics],
      baselined: [],
      baselineSet: new Set<string>(),
    };
  }
  const baselineSet = new Set(baseline.fingerprints);
  const fresh: SastDiagnostic[] = [];
  const baselined: SastDiagnostic[] = [];
  for (const d of diagnostics) {
    if (baselineSet.has(sastDiagnosticFingerprint(d))) {
      baselined.push(d);
    } else {
      fresh.push(d);
    }
  }
  return { fresh, baselined, baselineSet };
}

const FORBIDDEN_BASELINE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function sanitizeBaselineMap(raw: unknown): Record<string, SastBaselineSnapshot> {
  const out: Record<string, SastBaselineSnapshot> = Object.create(null);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const entries = Object.entries(raw as Record<string, unknown>).slice(0, MAX_WORKSPACES);
  for (const [key, val] of entries) {
    const cleanKey = normalizeBaselineWorkspaceKey(key);
    if (!cleanKey || FORBIDDEN_BASELINE_KEYS.has(cleanKey)) continue;
    if (!val || typeof val !== "object" || Array.isArray(val)) continue;
    const obj = val as Record<string, unknown>;
    if (!Array.isArray(obj.fingerprints)) continue;
    const fps: string[] = [];
    const seen = new Set<string>();
    for (const item of obj.fingerprints) {
      if (fps.length >= MAX_FINGERPRINTS_PER_WORKSPACE) break;
      if (typeof item === "string" && item.length > 0 && item.length <= 400 && !seen.has(item)) {
        seen.add(item);
        fps.push(item);
      }
    }
    const savedAt = typeof obj.savedAt === "string" ? obj.savedAt : new Date(0).toISOString();
    out[cleanKey] = {
      savedAt,
      count: fps.length,
      fingerprints: fps,
    };
  }
  return out;
}

export function loadWorkspaceSastBaseline(rootPath: string): SastBaselineSnapshot | null {
  const key = normalizeBaselineWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_BASELINE_KEYS.has(key) || typeof localStorage === "undefined") return null;
  try {
    const raw = localStorage.getItem(SAST_BASELINE_STORAGE_KEY);
    if (!raw) return null;
    const map = sanitizeBaselineMap(JSON.parse(raw));
    return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : null;
  } catch {
    return null;
  }
}

export function saveWorkspaceSastBaseline(
  rootPath: string,
  diagnostics: readonly SastDiagnostic[]
): SastBaselineSnapshot | null {
  const key = normalizeBaselineWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_BASELINE_KEYS.has(key) || typeof localStorage === "undefined") return null;
  const snap = buildSastBaselineSnapshot(diagnostics);
  try {
    const existingRaw = localStorage.getItem(SAST_BASELINE_STORAGE_KEY);
    const map = existingRaw
      ? sanitizeBaselineMap(JSON.parse(existingRaw))
      : (Object.create(null) as Record<string, SastBaselineSnapshot>);
    map[key] = snap;
    // Cap workspace count by newest savedAt
    const sorted = Object.entries(map)
      .sort((a, b) => b[1].savedAt.localeCompare(a[1].savedAt))
      .slice(0, MAX_WORKSPACES);
    localStorage.setItem(SAST_BASELINE_STORAGE_KEY, JSON.stringify(Object.fromEntries(sorted)));
  } catch {
    // ignore storage quota errors
  }
  return snap;
}

export function clearWorkspaceSastBaseline(rootPath: string): void {
  const key = normalizeBaselineWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_BASELINE_KEYS.has(key) || typeof localStorage === "undefined") return;
  try {
    const existingRaw = localStorage.getItem(SAST_BASELINE_STORAGE_KEY);
    if (!existingRaw) return;
    const map = sanitizeBaselineMap(JSON.parse(existingRaw));
    if (Object.prototype.hasOwnProperty.call(map, key)) {
      delete map[key];
    }
    localStorage.setItem(SAST_BASELINE_STORAGE_KEY, JSON.stringify(Object.fromEntries(Object.entries(map))));
  } catch {
    // ignore storage quota errors
  }
}
