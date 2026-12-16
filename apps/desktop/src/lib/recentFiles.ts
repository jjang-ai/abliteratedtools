// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import {
  pathBasename,
  pathsEqualCrossPlatform,
  relativeToRoot,
  resolvePathWithinRoot,
  stripWindowsVerbatimPrefix,
} from "./pathUtils";

export const RECENT_FILES_STORAGE_KEY = "abliterated.recentFiles.v1";
const MAX_RECENT_WORKSPACES = 50;
const MAX_RECENT_FILES_PER_WORKSPACE = 25;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface RecentFileEntry {
  filePath: string;
  relativePath: string;
  title: string;
  openedAt: string;
}

export function normalizeRecentWorkspaceKey(rootPath: string): string {
  const fwd = stripWindowsVerbatimPrefix(rootPath.trim()).replace(/\\/g, "/").replace(/\/+$/, "");
  const isWin = /^[A-Za-z]:(\/|$)/.test(fwd) || fwd.startsWith("//");
  return isWin ? fwd.toLowerCase() : fwd;
}

function cleanSingleLine(raw: unknown, maxLen: number): string {
  if (typeof raw !== "string") return "";
  if (/[\u0000-\u001f\u007f-\u009f]/.test(raw)) return "";
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > maxLen) return "";
  return trimmed;
}

export function sanitizeRecentFilesMap(raw: unknown): Record<string, RecentFileEntry[]> {
  const out: Record<string, RecentFileEntry[]> = Object.create(null);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const entries = Object.entries(raw as Record<string, unknown>).slice(0, MAX_RECENT_WORKSPACES);
  for (const [key, val] of entries) {
    const cleanKey = normalizeRecentWorkspaceKey(key);
    if (!cleanKey || FORBIDDEN_KEYS.has(cleanKey)) continue;
    if (!Array.isArray(val)) continue;
    const cleanList: RecentFileEntry[] = [];
    for (const item of val) {
      if (cleanList.length >= MAX_RECENT_FILES_PER_WORKSPACE) break;
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const rec = item as Record<string, unknown>;
      const filePath = cleanSingleLine(rec.filePath, 1024);
      if (!filePath) continue;
      if (cleanList.some((existing) => pathsEqualCrossPlatform(existing.filePath, filePath))) {
        continue;
      }
      const relativePath = cleanSingleLine(rec.relativePath, 1024) || pathBasename(filePath);
      const title = cleanSingleLine(rec.title, 256) || pathBasename(filePath);
      const openedAt =
        typeof rec.openedAt === "string" && !Number.isNaN(Date.parse(rec.openedAt))
          ? rec.openedAt
          : new Date(0).toISOString();
      cleanList.push({ filePath, relativePath, title, openedAt });
    }
    if (cleanList.length > 0) {
      out[cleanKey] = cleanList;
    }
  }
  return out;
}

function readMapFromStorage(): Record<string, RecentFileEntry[]> {
  if (typeof localStorage === "undefined") return Object.create(null);
  try {
    const raw = localStorage.getItem(RECENT_FILES_STORAGE_KEY);
    if (!raw) return Object.create(null);
    return sanitizeRecentFilesMap(JSON.parse(raw));
  } catch {
    return Object.create(null);
  }
}

function writeMapToStorage(map: Record<string, RecentFileEntry[]>): void {
  if (typeof localStorage === "undefined") return;
  try {
    const sorted = Object.entries(map)
      .filter(([, list]) => list.length > 0)
      .sort((a, b) => (b[1][0]?.openedAt ?? "").localeCompare(a[1][0]?.openedAt ?? ""))
      .slice(0, MAX_RECENT_WORKSPACES);
    localStorage.setItem(RECENT_FILES_STORAGE_KEY, JSON.stringify(Object.fromEntries(sorted)));
  } catch {
    // ignore storage quota errors
  }
}

export function loadWorkspaceRecentFiles(rootPath: string): RecentFileEntry[] {
  const key = normalizeRecentWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return [];
  const map = readMapFromStorage();
  const list = Object.prototype.hasOwnProperty.call(map, key) ? map[key] : [];
  // Enforce workspace confinement, canonicalize metadata, and deduplicate on read
  const out: RecentFileEntry[] = [];
  for (const entry of list) {
    const confined = resolvePathWithinRoot(rootPath, entry.filePath);
    if (!confined || /[\u0000-\u001f\u007f-\u009f]/.test(confined)) continue;
    if (out.some((existing) => pathsEqualCrossPlatform(existing.filePath, confined))) continue;
    const rel = relativeToRoot(rootPath, confined).replace(/\\/g, "/");
    const title = pathBasename(confined);
    out.push({
      filePath: confined,
      relativePath: rel || title,
      title,
      openedAt: entry.openedAt,
    });
  }
  return out;
}

export function recordWorkspaceRecentFile(
  rootPath: string,
  filePath: string,
  openedAt = new Date().toISOString()
): RecentFileEntry[] {
  const key = normalizeRecentWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return [];
  const confined = resolvePathWithinRoot(rootPath, filePath);
  if (!confined || /[\u0000-\u001f\u007f-\u009f]/.test(confined)) return [];

  const rel = relativeToRoot(rootPath, confined).replace(/\\/g, "/");
  const title = pathBasename(confined);
  const map = readMapFromStorage();
  const prev = Object.prototype.hasOwnProperty.call(map, key) ? map[key] : [];
  const next: RecentFileEntry[] = [
    { filePath: confined, relativePath: rel || title, title, openedAt },
    ...prev.filter((e) => !pathsEqualCrossPlatform(e.filePath, confined)),
  ].slice(0, MAX_RECENT_FILES_PER_WORKSPACE);

  map[key] = next;
  writeMapToStorage(map);
  return next;
}

export function pruneWorkspaceRecentFile(
  rootPath: string,
  targetPath: string,
  isDir = false
): void {
  const key = normalizeRecentWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return;
  const map = readMapFromStorage();
  if (!Object.prototype.hasOwnProperty.call(map, key)) return;

  const cleanTargetFwd = stripWindowsVerbatimPrefix(targetPath)
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  const caseInsensitive = /^[A-Za-z]:\//.test(cleanTargetFwd) || cleanTargetFwd.startsWith("//");
  const cmpTarget = caseInsensitive ? cleanTargetFwd.toLowerCase() : cleanTargetFwd;

  const matches = (fp: string): boolean => {
    if (!isDir) return pathsEqualCrossPlatform(fp, targetPath);
    const cleanFpFwd = stripWindowsVerbatimPrefix(fp).replace(/\\/g, "/");
    const cmpFp = caseInsensitive ? cleanFpFwd.toLowerCase() : cleanFpFwd;
    return cmpFp === cmpTarget || cmpFp.startsWith(`${cmpTarget}/`);
  };

  const remaining = map[key].filter((e) => !matches(e.filePath));
  if (remaining.length === map[key].length) return;
  if (remaining.length === 0) {
    delete map[key];
  } else {
    map[key] = remaining;
  }
  writeMapToStorage(map);
}

export function remapWorkspaceRecentFile(
  rootPath: string,
  oldPath: string,
  newPath: string,
  isDir = false
): void {
  const key = normalizeRecentWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return;
  const map = readMapFromStorage();
  if (!Object.prototype.hasOwnProperty.call(map, key)) return;

  const cleanOldFwd = stripWindowsVerbatimPrefix(oldPath)
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  const normNew = stripWindowsVerbatimPrefix(newPath).replace(/[\\/]+$/, "");
  const newUsesBackslash = normNew.includes("\\") && !normNew.includes("/");
  const caseInsensitive = /^[A-Za-z]:\//.test(cleanOldFwd) || cleanOldFwd.startsWith("//");
  const cmpOld = caseInsensitive ? cleanOldFwd.toLowerCase() : cleanOldFwd;

  const mapPath = (fp: string): string | null => {
    if (!isDir) return pathsEqualCrossPlatform(fp, oldPath) ? newPath : null;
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
  const remapped: RecentFileEntry[] = [];
  for (const entry of map[key]) {
    const nextFp = mapPath(entry.filePath);
    if (!nextFp) {
      if (!remapped.some((r) => pathsEqualCrossPlatform(r.filePath, entry.filePath))) {
        remapped.push(entry);
      }
      continue;
    }
    changed = true;
    const confined = resolvePathWithinRoot(rootPath, nextFp);
    if (!confined) continue;
    if (remapped.some((r) => pathsEqualCrossPlatform(r.filePath, confined))) continue;
    const rel = relativeToRoot(rootPath, confined).replace(/\\/g, "/");
    const title = pathBasename(confined);
    remapped.push({
      filePath: confined,
      relativePath: rel || title,
      title,
      openedAt: entry.openedAt,
    });
  }
  if (!changed) return;
  if (remapped.length === 0) {
    delete map[key];
  } else {
    map[key] = remapped;
  }
  writeMapToStorage(map);
}

export function clearWorkspaceRecentFiles(rootPath: string): void {
  const key = normalizeRecentWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return;
  const map = readMapFromStorage();
  if (!Object.prototype.hasOwnProperty.call(map, key)) return;
  delete map[key];
  writeMapToStorage(map);
}
