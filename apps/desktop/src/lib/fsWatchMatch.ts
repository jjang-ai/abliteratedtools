// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

/**
 * Cross-platform filesystem watcher event matching helpers.
 * Handles macOS/Linux POSIX roots, Windows drive/UNC case-insensitivity,
 * and workspace-relative paths emitted by `crates/abliterated-ide/src/watcher.rs`.
 */

import { stripWindowsVerbatimPrefix } from "./pathUtils";

function normalizeSlashesAndTrimTrailing(raw: string): string {
  const s = stripWindowsVerbatimPrefix(raw).replace(/\\/g, "/");
  if (s === "/" || /^[a-zA-Z]:\/$/.test(s)) return s;
  return s.replace(/\/+$/, "");
}

export function isWindowsStylePath(raw: string): boolean {
  const s = stripWindowsVerbatimPrefix(raw).replace(/\\/g, "/");
  return /^([a-zA-Z]:\/|\/\/)/.test(s);
}

/**
 * Returns true if the watcher event's workspaceRoot matches the active workspace root
 * (or if eventRoot is empty/omitted). Case-insensitive on Windows paths.
 */
export function workspaceRootsMatch(activeRoot: string, eventRoot?: string | null): boolean {
  if (!eventRoot) return true;
  const normActive = normalizeSlashesAndTrimTrailing(activeRoot);
  const normEvent = normalizeSlashesAndTrimTrailing(eventRoot);
  if (!normEvent) return true;
  const caseFold = isWindowsStylePath(normActive) || isWindowsStylePath(normEvent);
  return caseFold
    ? normActive.toLowerCase() === normEvent.toLowerCase()
    : normActive === normEvent;
}

/**
 * Given the active workspace root, the changed paths array emitted by `fs:changed`
 * (typically workspace-relative paths like `src/app.ts`, or absolute paths),
 * and an open tab's absolute `tabFilePath`, returns true if that tab should reload.
 */
export function doesWatchedEventMatchTab(
  workspaceRoot: string,
  changedPaths: readonly string[],
  tabFilePath: string
): boolean {
  if (!workspaceRoot || !tabFilePath || changedPaths.length === 0) return false;
  const normRoot = normalizeSlashesAndTrimTrailing(workspaceRoot);
  const caseFold = isWindowsStylePath(normRoot) || isWindowsStylePath(tabFilePath);
  const rootCmp = caseFold ? normRoot.toLowerCase() : normRoot;
  const rootPrefix = rootCmp.endsWith("/") ? rootCmp : `${rootCmp}/`;

  const normPath = (p: string): string => {
    const cleaned = normalizeSlashesAndTrimTrailing(p).replace(/^(?:\.\/)+/, "");
    return caseFold || isWindowsStylePath(cleaned) ? cleaned.toLowerCase() : cleaned;
  };

  const tabCmp = normPath(tabFilePath);
  const relTab = tabCmp.startsWith(rootPrefix) ? tabCmp.slice(rootPrefix.length) : "";

  for (const rawChanged of changedPaths) {
    if (!rawChanged) continue;
    if (rawChanged.trim() === ".") {
      return true;
    }
    const chCmp = normPath(rawChanged);
    if (chCmp === tabCmp || (relTab !== "" && chCmp === relTab)) {
      return true;
    }
  }
  return false;
}
