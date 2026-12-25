// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { MountedFolderEntry, SastDiagnostic } from "@abliterated/contracts";
import {
  pathsEqualCrossPlatform,
  relativeToRoot,
  resolvePathWithinRoot,
  resolvePathWithinWorkspaceOrMounts,
  stripWindowsVerbatimPrefix,
} from "./pathUtils";
import { BUILTIN_SAST_SCANNER } from "./sarifImport";

function isWindowsPath(cleanFwd: string): boolean {
  return /^[A-Za-z]:(\/|$)/.test(cleanFwd) || cleanFwd.startsWith("//");
}

function isFilesystemRoot(cleanFwd: string): boolean {
  if (!cleanFwd || cleanFwd === "/" || cleanFwd === "//") return true;
  if (/^[A-Za-z]:$/.test(cleanFwd)) return true;
  if (cleanFwd.startsWith("//")) {
    const parts = cleanFwd.slice(2).split("/").filter(Boolean);
    return parts.length <= 2;
  }
  return false;
}

/**
 * Produces a platform-aware sequence tracking key for incremental SAST scans
 * (case-sensitive on POSIX, case-folded on Windows, stripped of Win32 verbatim prefixes and trailing slashes).
 */
export function normalizeSastRefreshKey(rawPath: string): string {
  const cleanFwd = stripWindowsVerbatimPrefix(rawPath.trim())
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  if (!cleanFwd) return "";
  return isWindowsPath(cleanFwd) ? cleanFwd.toLowerCase() : cleanFwd;
}

/**
 * Invalidates any in-flight `refreshFileSastDiagnostics` sequence entries affected by a file or directory
 * delete/rename:
 * - exact target match (`key === cmpTarget`),
 * - child file/directory scan inside a deleted/renamed directory (`isDir && key.startsWith(cmpTarget + "/")`),
 * - ancestor directory scan covering the deleted/renamed path (`cmpTarget.startsWith(key + "/")`).
 */
export function invalidateSastRefreshKeysUnderPath(
  seqMap: Map<string, number>,
  targetPath: string,
  isDir: boolean
): void {
  if (seqMap.size === 0 || !targetPath.trim()) return;
  const cmpTarget = normalizeSastRefreshKey(targetPath);
  if (isFilesystemRoot(cmpTarget)) return;

  for (const [key, val] of Array.from(seqMap.entries())) {
    if (
      key === cmpTarget ||
      (isDir && key.startsWith(`${cmpTarget}/`)) ||
      cmpTarget.startsWith(`${key}/`)
    ) {
      seqMap.set(key, val + 1);
    }
  }
}

/**
 * Removes SAST diagnostics belonging to a deleted file or deleted directory subtree.
 * Refuses bare filesystem roots and returns the original array reference when no diagnostics match.
 */
export function pruneDiagnosticsUnderPath(
  diagnostics: readonly SastDiagnostic[],
  targetPath: string,
  isDir = false
): SastDiagnostic[] {
  if (diagnostics.length === 0 || !targetPath.trim()) {
    return diagnostics as SastDiagnostic[];
  }
  const cleanTargetFwd = stripWindowsVerbatimPrefix(targetPath.trim())
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  if (isFilesystemRoot(cleanTargetFwd)) {
    return diagnostics as SastDiagnostic[];
  }
  const caseInsensitive = isWindowsPath(cleanTargetFwd);
  const cmpTarget = caseInsensitive ? cleanTargetFwd.toLowerCase() : cleanTargetFwd;

  const matches = (fp?: string): boolean => {
    if (!fp) return false;
    if (!isDir) return pathsEqualCrossPlatform(fp, targetPath);
    const cleanFpFwd = stripWindowsVerbatimPrefix(fp).replace(/\\/g, "/").replace(/\/+$/, "");
    const cmpFp = caseInsensitive ? cleanFpFwd.toLowerCase() : cleanFpFwd;
    return cmpFp === cmpTarget || cmpFp.startsWith(`${cmpTarget}/`);
  };

  let changed = false;
  const kept: SastDiagnostic[] = [];
  for (const diag of diagnostics) {
    if (matches(diag.filePath)) {
      changed = true;
    } else {
      kept.push(diag);
    }
  }
  return changed ? kept : (diagnostics as SastDiagnostic[]);
}

/**
 * Replaces built-in (`abliterated-sast`) diagnostics for `targetPath` (single file OR directory subtree)
 * with `freshForTarget`, while preserving external SARIF diagnostics and avoiding duplicate keys when
 * `refreshFileSastDiagnostics` runs on a moved directory.
 */
export function replaceBuiltinDiagnosticsUnderPath(
  existing: readonly SastDiagnostic[],
  targetPath: string,
  freshForTarget: readonly SastDiagnostic[]
): SastDiagnostic[] {
  const cleanTargetFwd = stripWindowsVerbatimPrefix(targetPath.trim())
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  if (isFilesystemRoot(cleanTargetFwd)) {
    return [...freshForTarget, ...existing];
  }
  const caseInsensitive = isWindowsPath(cleanTargetFwd);
  const cmpTarget = caseInsensitive ? cleanTargetFwd.toLowerCase() : cleanTargetFwd;

  const withoutTargetBuiltin = existing.filter((diag) => {
    if (diag.scanner !== BUILTIN_SAST_SCANNER || !diag.filePath) return true;
    const cleanFpFwd = stripWindowsVerbatimPrefix(diag.filePath)
      .replace(/\\/g, "/")
      .replace(/\/+$/, "");
    const cmpFp = caseInsensitive ? cleanFpFwd.toLowerCase() : cleanFpFwd;
    return cmpFp !== cmpTarget && !cmpFp.startsWith(`${cmpTarget}/`);
  });

  return [...freshForTarget, ...withoutTargetBuiltin];
}

/**
 * Remaps `filePath` and `relativePath` on SAST diagnostics when a file or directory is renamed.
 * When `workspaceRoot` is provided, enforces workspace confinement via `resolvePathWithinRoot`
 * (pruning any diagnostic whose destination would escape `workspaceRoot`).
 * Returns the original array reference if nothing matched.
 */
export function remapDiagnosticsPaths(
  diagnostics: readonly SastDiagnostic[],
  oldPath: string,
  newPath: string,
  isDir: boolean,
  workspaceRoot: string
): SastDiagnostic[] {
  if (diagnostics.length === 0 || !oldPath.trim() || !newPath.trim()) {
    return diagnostics as SastDiagnostic[];
  }
  const cleanOldFwd = stripWindowsVerbatimPrefix(oldPath.trim())
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  const normNew = stripWindowsVerbatimPrefix(newPath.trim()).replace(/[\\/]+$/, "");
  const normNewFwd = normNew.replace(/\\/g, "/");
  if (isFilesystemRoot(cleanOldFwd) || isFilesystemRoot(normNewFwd)) {
    return diagnostics as SastDiagnostic[];
  }
  const newUsesBackslash = normNew.includes("\\") && !normNew.includes("/");
  const caseInsensitive = isWindowsPath(cleanOldFwd);
  const cmpOld = caseInsensitive ? cleanOldFwd.toLowerCase() : cleanOldFwd;
  const trimmedRoot = workspaceRoot.trim();

  const mapPath = (fp: string): string | null => {
    if (!fp) return null;
    if (!isDir) return pathsEqualCrossPlatform(fp, oldPath) ? normNew : null;
    const cleanFpFwd = stripWindowsVerbatimPrefix(fp).replace(/\\/g, "/");
    const cmpFp = caseInsensitive ? cleanFpFwd.toLowerCase() : cleanFpFwd;
    if (cmpFp === cmpOld) return normNew;
    if (cmpFp.startsWith(`${cmpOld}/`)) {
      const tail = cleanFpFwd.slice(cleanOldFwd.length);
      return `${normNew}${newUsesBackslash ? tail.replace(/\//g, "\\") : tail}`;
    }
    return null;
  };

  let changed = false;
  const nextList: SastDiagnostic[] = [];
  for (const diag of diagnostics) {
    const updatedPath = mapPath(diag.filePath);
    if (!updatedPath) {
      nextList.push(diag);
      continue;
    }
    changed = true;
    if (trimmedRoot) {
      const confined = resolvePathWithinRoot(trimmedRoot, updatedPath);
      if (!confined) {
        // Destination escaped workspace root — drop diagnostic rather than forging an in-root relativePath
        continue;
      }
      const nextRel = relativeToRoot(trimmedRoot, confined).replace(/\\/g, "/");
      nextList.push({
        ...diag,
        filePath: confined,
        relativePath: nextRel || diag.relativePath,
      });
    } else {
      nextList.push({
        ...diag,
        filePath: updatedPath,
      });
    }
  }

  return changed ? nextList : (diagnostics as SastDiagnostic[]);
}

/**
 * Extracts and confines the source path from an Agent `fs_move_file` completion event.
 * Tries `outputPreview` (`"Moved <full_from> -> <dest>"`) first, and falls back to untruncated `summary`
 * (`"Moved <rel_from> -> <rel_dest>"`) when `outputPreview` was truncated past 420 chars.
 * Uses case-sensitive comparison on normalized paths so Windows case-only renames (`App.ts` -> `app.ts`) remap.
 */
export function extractAgentMoveSourcePath(
  workspaceRoot: string,
  destFilePath: string,
  outputPreview?: string,
  summary?: string,
  canonicalWorkspaceRoot?: string | null,
  mountedFolders?: readonly MountedFolderEntry[]
): string | null {
  const trimmedRoot = workspaceRoot.trim();
  const trimmedDest = destFilePath.trim();
  if (!trimmedRoot || !trimmedDest) return null;

  const mounts = mountedFolders ?? [];
  const resolveAllowed = (candidate: string): string | null =>
    mounts.length > 0 || canonicalWorkspaceRoot
      ? resolvePathWithinWorkspaceOrMounts(trimmedRoot, canonicalWorkspaceRoot ?? null, mounts, candidate)
      : resolvePathWithinRoot(trimmedRoot, candidate);

  const resolvedDest = resolveAllowed(trimmedDest);
  if (!resolvedDest) return null;
  const destCmp = stripWindowsVerbatimPrefix(resolvedDest).replace(/\\/g, "/").replace(/\/+$/, "");

  let confiningBase = trimmedRoot;
  if (!resolvePathWithinRoot(trimmedRoot, resolvedDest)) {
    for (const m of mounts) {
      if (m.path && resolvePathWithinRoot(m.path, resolvedDest)) {
        confiningBase = m.path;
        break;
      }
    }
  }

  const tryCandidate = (rawFrom: string): string | null => {
    const resolvedFrom =
      resolveAllowed(rawFrom) ??
      (confiningBase !== trimmedRoot ? resolvePathWithinRoot(confiningBase, rawFrom) : null);
    if (!resolvedFrom) return null;
    const fromCmp = stripWindowsVerbatimPrefix(resolvedFrom).replace(/\\/g, "/").replace(/\/+$/, "");
    // Compare case-sensitively so case-only renames on Windows (`Old.ts` -> `old.ts`) still remap
    return fromCmp !== destCmp ? resolvedFrom : null;
  };

  if (outputPreview && outputPreview.startsWith("Moved ")) {
    for (const candidateDest of [trimmedDest, resolvedDest]) {
      const suffix = ` -> ${candidateDest}`;
      if (outputPreview.endsWith(suffix)) {
        const rawFrom = outputPreview.slice("Moved ".length, outputPreview.length - suffix.length);
        const hit = tryCandidate(rawFrom);
        if (hit) return hit;
      }
    }
  }

  if (summary && summary.startsWith("Moved ")) {
    const relCandidates = new Set<string>();
    for (const base of [trimmedRoot, confiningBase]) {
      const relNative = relativeToRoot(base, resolvedDest);
      const relFwd = relNative.replace(/\\/g, "/");
      relCandidates.add(relFwd);
      relCandidates.add(relNative);
    }
    relCandidates.add(resolvedDest);
    for (const relCandidate of relCandidates) {
      const suffix = ` -> ${relCandidate}`;
      if (summary.endsWith(suffix)) {
        const rawRelFrom = summary.slice("Moved ".length, summary.length - suffix.length);
        const hit = tryCandidate(rawRelFrom);
        if (hit) return hit;
      }
    }
  }

  return null;
}
