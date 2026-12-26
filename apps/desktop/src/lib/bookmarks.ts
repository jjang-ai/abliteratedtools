// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import {
  pathBasename,
  pathsEqualCrossPlatform,
  relativeToRoot,
  resolvePathWithinRoot,
  stripWindowsVerbatimPrefix,
} from "./pathUtils";

export const BOOKMARKS_STORAGE_KEY = "abliterated.bookmarks.v1";
const MAX_BOOKMARK_WORKSPACES = 50;
export const MAX_BOOKMARKS_PER_WORKSPACE = 100;
const MAX_BOOKMARK_LINE = 1_000_000;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface CodeBookmark {
  id: string;
  filePath: string;
  relativePath: string;
  title: string;
  line: number;
  label: string;
  createdAt: string;
}

export function normalizeBookmarkWorkspaceKey(rootPath: string): string {
  const fwd = stripWindowsVerbatimPrefix(rootPath.trim()).replace(/\\/g, "/").replace(/\/+$/, "");
  const isWin = /^[A-Za-z]:(\/|$)/.test(fwd) || fwd.startsWith("//");
  return isWin ? fwd.toLowerCase() : fwd;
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

function cleanSingleLinePath(raw: unknown, maxLen: number): string {
  if (typeof raw !== "string") return "";
  if (/[\u0000-\u001f\u007f-\u009f]/.test(raw)) return "";
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > maxLen) return "";
  return trimmed;
}

export function sanitizeBookmarkLabel(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.length > 160 ? `${safeSliceUtf16(cleaned, 159)}…` : cleaned;
}

function normalizeBookmarkLine(raw: unknown): number | null {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return null;
  const line = Math.trunc(raw);
  if (line < 1 || line > MAX_BOOKMARK_LINE) return null;
  return line;
}

function sortBookmarks(list: CodeBookmark[]): CodeBookmark[] {
  return list
    .slice()
    .sort((a, b) => a.relativePath.localeCompare(b.relativePath) || a.line - b.line);
}

export function sanitizeBookmarksMap(raw: unknown): Record<string, CodeBookmark[]> {
  const out: Record<string, CodeBookmark[]> = Object.create(null);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const entries = Object.entries(raw as Record<string, unknown>).slice(0, MAX_BOOKMARK_WORKSPACES);
  for (const [key, val] of entries) {
    const cleanKey = normalizeBookmarkWorkspaceKey(key);
    if (!cleanKey || FORBIDDEN_KEYS.has(cleanKey)) continue;
    if (!Array.isArray(val)) continue;
    const cleanList: CodeBookmark[] = [];
    for (const item of val) {
      if (cleanList.length >= MAX_BOOKMARKS_PER_WORKSPACE) break;
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const rec = item as Record<string, unknown>;
      const filePath = cleanSingleLinePath(rec.filePath, 1024);
      const line = normalizeBookmarkLine(rec.line);
      if (!filePath || line === null) continue;
      if (cleanList.some((e) => e.line === line && pathsEqualCrossPlatform(e.filePath, filePath))) {
        continue;
      }
      const relativePath = cleanSingleLinePath(rec.relativePath, 1024) || pathBasename(filePath);
      const title = cleanSingleLinePath(rec.title, 256) || pathBasename(filePath);
      const label = sanitizeBookmarkLabel(rec.label);
      const createdAt =
        typeof rec.createdAt === "string" && !Number.isNaN(Date.parse(rec.createdAt))
          ? rec.createdAt
          : new Date(0).toISOString();
      const id =
        cleanSingleLinePath(rec.id, 128) ||
        `bm:${relativePath}:${line}`;
      cleanList.push({ id, filePath, relativePath, title, line, label, createdAt });
    }
    if (cleanList.length > 0) {
      out[cleanKey] = sortBookmarks(cleanList);
    }
  }
  return out;
}

function readMapFromStorage(): Record<string, CodeBookmark[]> {
  if (typeof localStorage === "undefined") return Object.create(null);
  try {
    const raw = localStorage.getItem(BOOKMARKS_STORAGE_KEY);
    if (!raw) return Object.create(null);
    return sanitizeBookmarksMap(JSON.parse(raw));
  } catch {
    return Object.create(null);
  }
}

function writeMapToStorage(map: Record<string, CodeBookmark[]>): void {
  if (typeof localStorage === "undefined") return;
  try {
    const sorted = Object.entries(map)
      .filter(([, list]) => list.length > 0)
      .sort((a, b) => {
        const latestA = a[1].reduce((m, x) => (x.createdAt > m ? x.createdAt : m), "");
        const latestB = b[1].reduce((m, x) => (x.createdAt > m ? x.createdAt : m), "");
        return latestB.localeCompare(latestA);
      })
      .slice(0, MAX_BOOKMARK_WORKSPACES);
    localStorage.setItem(BOOKMARKS_STORAGE_KEY, JSON.stringify(Object.fromEntries(sorted)));
  } catch {
    // ignore storage quota errors
  }
}

function resolveBookmarkFilePath(
  rootPath: string,
  filePath: string,
  extraRoots?: readonly string[]
): { confined: string; rel: string } | null {
  const direct = resolvePathWithinRoot(rootPath, filePath);
  if (direct) {
    return {
      confined: direct,
      rel: relativeToRoot(rootPath, direct).replace(/\\/g, "/") || pathBasename(direct),
    };
  }
  if (extraRoots && extraRoots.length > 0) {
    for (const extra of extraRoots) {
      if (!extra) continue;
      const hit = resolvePathWithinRoot(extra, filePath);
      if (hit) {
        const mountLabel = pathBasename(extra) || "mount";
        const subRel = relativeToRoot(extra, hit).replace(/\\/g, "/") || pathBasename(hit);
        return {
          confined: hit,
          rel: `[${mountLabel}]/${subRel}`,
        };
      }
    }
  }
  return null;
}

function confineAndDedupBookmarks(
  rootPath: string,
  list: readonly CodeBookmark[],
  extraRoots?: readonly string[]
): CodeBookmark[] {
  const confinedList: CodeBookmark[] = [];
  for (const entry of list) {
    if (confinedList.length >= MAX_BOOKMARKS_PER_WORKSPACE) break;
    const resolved = resolveBookmarkFilePath(rootPath, entry.filePath, extraRoots);
    if (!resolved) continue;
    const { confined, rel } = resolved;
    if (confinedList.some((e) => e.line === entry.line && pathsEqualCrossPlatform(e.filePath, confined))) {
      continue;
    }
    const title = pathBasename(confined);
    confinedList.push({
      ...entry,
      id: `bm:${rel}:${entry.line}`,
      filePath: confined,
      relativePath: rel,
      title,
    });
  }
  return sortBookmarks(confinedList);
}

/** Clamps a 1-based cursor line to the actual line count of `content` so switching files never pins phantom lines. */
export function clampLineToBuffer(content: string | undefined, line: number): { line: number; preview: string } {
  const raw = content ?? "";
  const lines = raw.length === 0 ? [""] : raw.replace(/\r\n?/g, "\n").split("\n");
  const totalLines = Math.max(1, lines.length);
  const safeInput = Number.isFinite(line) ? Math.trunc(line) : 1;
  const clamped = Math.max(1, Math.min(totalLines, safeInput));
  return {
    line: clamped,
    preview: sanitizeBookmarkLabel(safeSliceUtf16(lines[clamped - 1] ?? "", 160)),
  };
}

export function loadWorkspaceBookmarks(
  rootPath: string,
  extraRoots?: readonly string[]
): CodeBookmark[] {
  const key = normalizeBookmarkWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return [];
  const map = readMapFromStorage();
  const list = Object.prototype.hasOwnProperty.call(map, key) ? map[key] : [];
  // Enforce workspace (and mounted external folder) confinement, deduplication, and canonical relativePath/title on read
  return confineAndDedupBookmarks(rootPath, list, extraRoots);
}

export interface ToggleBookmarkResult {
  added: boolean;
  capped?: boolean;
  bookmark: CodeBookmark | null;
  bookmarks: CodeBookmark[];
}

export function toggleWorkspaceBookmark(
  rootPath: string,
  filePath: string,
  line: number,
  label?: string,
  createdAt = new Date().toISOString(),
  extraRoots?: readonly string[]
): ToggleBookmarkResult {
  const key = normalizeBookmarkWorkspaceKey(rootPath);
  const normLine = normalizeBookmarkLine(line);
  if (!key || FORBIDDEN_KEYS.has(key) || normLine === null) {
    return { added: false, bookmark: null, bookmarks: [] };
  }
  const resolved = resolveBookmarkFilePath(rootPath, filePath, extraRoots);
  if (!resolved || /[\u0000-\u001f\u007f-\u009f]/.test(resolved.confined)) {
    return { added: false, bookmark: null, bookmarks: loadWorkspaceBookmarks(rootPath, extraRoots) };
  }
  const { confined, rel } = resolved;

  const map = readMapFromStorage();
  const prev = confineAndDedupBookmarks(
    rootPath,
    Object.prototype.hasOwnProperty.call(map, key) ? map[key] : [],
    extraRoots
  );
  const existingIdx = prev.findIndex(
    (e) => e.line === normLine && pathsEqualCrossPlatform(e.filePath, confined)
  );
  if (existingIdx >= 0) {
    const removed = prev[existingIdx];
    const next = sortBookmarks(prev.filter((_, i) => i !== existingIdx));
    if (next.length === 0) {
      delete map[key];
    } else {
      map[key] = next;
    }
    writeMapToStorage(map);
    return { added: false, bookmark: removed, bookmarks: next };
  }

  if (prev.length >= MAX_BOOKMARKS_PER_WORKSPACE) {
    return { added: false, capped: true, bookmark: null, bookmarks: sortBookmarks(prev) };
  }

  const title = pathBasename(confined);
  const created: CodeBookmark = {
    id: `bm:${rel}:${normLine}`,
    filePath: confined,
    relativePath: rel,
    title,
    line: normLine,
    label: sanitizeBookmarkLabel(label),
    createdAt,
  };
  const next = sortBookmarks([...prev, created]);
  map[key] = next;
  writeMapToStorage(map);
  return { added: true, bookmark: created, bookmarks: next };
}

export function removeWorkspaceBookmark(
  rootPath: string,
  filePath: string,
  line: number
): boolean {
  const key = normalizeBookmarkWorkspaceKey(rootPath);
  const normLine = normalizeBookmarkLine(line);
  if (!key || FORBIDDEN_KEYS.has(key) || normLine === null) return false;
  const map = readMapFromStorage();
  if (!Object.prototype.hasOwnProperty.call(map, key)) return false;
  const resolvedTarget = resolvePathWithinRoot(rootPath, filePath) ?? filePath;
  const remaining = map[key].filter(
    (e) =>
      !(
        e.line === normLine &&
        (pathsEqualCrossPlatform(e.filePath, resolvedTarget) ||
          pathsEqualCrossPlatform(e.filePath, filePath))
      )
  );
  if (remaining.length === map[key].length) return false;
  if (remaining.length === 0) {
    delete map[key];
  } else {
    map[key] = sortBookmarks(remaining);
  }
  writeMapToStorage(map);
  return true;
}

export function pruneWorkspaceBookmarks(
  rootPath: string,
  targetPath: string,
  isDir = false
): void {
  const key = normalizeBookmarkWorkspaceKey(rootPath);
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
    map[key] = sortBookmarks(remaining);
  }
  writeMapToStorage(map);
}

export function remapWorkspaceBookmarks(
  rootPath: string,
  oldPath: string,
  newPath: string,
  isDir = false
): void {
  const key = normalizeBookmarkWorkspaceKey(rootPath);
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
  const remapped: CodeBookmark[] = [];
  for (const entry of map[key]) {
    const nextFp = mapPath(entry.filePath);
    if (!nextFp) {
      if (!remapped.some((r) => r.line === entry.line && pathsEqualCrossPlatform(r.filePath, entry.filePath))) {
        remapped.push(entry);
      }
      continue;
    }
    changed = true;
    const confined = resolvePathWithinRoot(rootPath, nextFp);
    if (!confined) continue;
    if (remapped.some((r) => r.line === entry.line && pathsEqualCrossPlatform(r.filePath, confined))) {
      continue;
    }
    const rel = relativeToRoot(rootPath, confined).replace(/\\/g, "/") || pathBasename(confined);
    const title = pathBasename(confined);
    remapped.push({
      id: `bm:${rel}:${entry.line}`,
      filePath: confined,
      relativePath: rel,
      title,
      line: entry.line,
      label: entry.label,
      createdAt: entry.createdAt,
    });
  }
  if (!changed) return;
  if (remapped.length === 0) {
    delete map[key];
  } else {
    map[key] = sortBookmarks(remapped);
  }
  writeMapToStorage(map);
}

export function clearWorkspaceBookmarks(rootPath: string): void {
  const key = normalizeBookmarkWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return;
  const map = readMapFromStorage();
  if (!Object.prototype.hasOwnProperty.call(map, key)) return;
  delete map[key];
  writeMapToStorage(map);
}

/**
 * Formats workspace bookmarks into a compact, fence-safe context chip payload for Agent/Swarm use.
 */
export function buildBookmarksContextPayload(
  bookmarks: readonly CodeBookmark[],
  maxChars = 6000
): string {
  if (bookmarks.length === 0) return "";
  const cap = Number.isFinite(maxChars) ? Math.max(200, Math.min(24_000, Math.trunc(maxChars))) : 6000;
  const header = `Workspace Code Bookmarks (${bookmarks.length}):`;
  const lines: string[] = [header];
  let len = header.length;
  let omitted = 0;

  for (let i = 0; i < bookmarks.length; i += 1) {
    const bm = bookmarks[i];
    const safePath = bm.relativePath.replace(/[\u0000-\u001f\u007f-\u009f]/g, "").replace(/`+/g, "'");
    const safeLabel = sanitizeBookmarkLabel(bm.label).replace(/`+/g, "'");
    const row = safeLabel
      ? `- ${safePath}:${bm.line} — ${safeLabel}`
      : `- ${safePath}:${bm.line}`;
    // Reserve room for potential truncation note
    const reserve = 48;
    if (len + 1 + row.length + reserve > cap) {
      omitted = bookmarks.length - i;
      break;
    }
    lines.push(row);
    len += 1 + row.length;
  }

  if (omitted > 0) {
    lines.push(`... (+${omitted} more bookmark${omitted === 1 ? "" : "s"} truncated)`);
  }
  return lines.join("\n");
}
