// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { pathBasename, pathsEqualCrossPlatform, stripWindowsVerbatimPrefix } from "./pathUtils";

export const MAX_EDITOR_NAV_ENTRIES = 100;
export const NEARBY_LINE_DEDUP_THRESHOLD = 5;

export interface EditorNavEntry {
  filePath: string;
  line: number;
  column?: number;
  label: string;
}

export interface EditorNavState {
  entries: EditorNavEntry[];
  index: number;
}

export function createEmptyEditorNavState(): EditorNavState {
  return { entries: [], index: -1 };
}

function clampPositiveInt(value: unknown, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  const rounded = Math.floor(value);
  return rounded >= 1 ? rounded : fallback;
}

function sanitizeEntry(entry: {
  filePath: string;
  line: number;
  column?: number;
  label?: string;
}): EditorNavEntry | null {
  if (typeof entry.filePath !== "string") return null;
  const filePath = entry.filePath.trim();
  if (!filePath || filePath.includes("\0")) return null;
  const line = clampPositiveInt(entry.line, 1);
  const column =
    typeof entry.column === "number" && Number.isFinite(entry.column) && entry.column >= 1
      ? Math.floor(entry.column)
      : undefined;
  const rawLabel = typeof entry.label === "string" ? entry.label.trim() : "";
  const label = rawLabel || pathBasename(filePath) || filePath;
  return column !== undefined ? { filePath, line, column, label } : { filePath, line, label };
}

/**
 * Records a new editor location on the navigation stack.
 * - Truncates any forward stack entries ahead of `state.index`.
 * - Deduplicates jumps within `NEARBY_LINE_DEDUP_THRESHOLD` lines of the current entry in the same file.
 * - Caps total retained history to `maxEntries` (default 100).
 */
export function pushEditorNavEntry(
  state: EditorNavState,
  rawEntry: { filePath: string; line: number; column?: number; label?: string },
  maxEntries = MAX_EDITOR_NAV_ENTRIES
): EditorNavState {
  const clean = sanitizeEntry(rawEntry);
  if (!clean) return state;

  const limit = Math.max(1, clampPositiveInt(maxEntries, MAX_EDITOR_NAV_ENTRIES));
  const safeIndex =
    state.entries.length === 0
      ? -1
      : Math.max(-1, Math.min(state.index, state.entries.length - 1));
  const prefix = safeIndex >= 0 ? state.entries.slice(0, safeIndex + 1) : [];

  if (prefix.length > 0) {
    const current = prefix[prefix.length - 1];
    if (
      pathsEqualCrossPlatform(current.filePath, clean.filePath) &&
      Math.abs(current.line - clean.line) <= NEARBY_LINE_DEDUP_THRESHOLD
    ) {
      const updated = prefix.slice();
      updated[updated.length - 1] = clean;
      return { entries: updated, index: updated.length - 1 };
    }
  }

  prefix.push(clean);
  const trimmed = prefix.length > limit ? prefix.slice(prefix.length - limit) : prefix;
  return { entries: trimmed, index: trimmed.length - 1 };
}

export function peekEditorNavBack(state: EditorNavState): EditorNavEntry | null {
  if (state.index <= 0 || state.index >= state.entries.length) return null;
  return state.entries[state.index - 1] ?? null;
}

/**
 * Computes the effective Back target, accounting for when the operator is at the tip of the
 * stack and has manually moved the cursor away (> threshold lines or another file) from the tip.
 */
export function peekEffectiveEditorNavBack(
  state: EditorNavState,
  activeFilePath?: string | null,
  cursorLine = 1
): EditorNavEntry | null {
  if (
    activeFilePath &&
    state.index >= 0 &&
    state.index === state.entries.length - 1
  ) {
    const tip = state.entries[state.index];
    const cleanLine = clampPositiveInt(cursorLine, 1);
    const movedAway =
      !pathsEqualCrossPlatform(tip.filePath, activeFilePath) ||
      Math.abs(tip.line - cleanLine) > NEARBY_LINE_DEDUP_THRESHOLD;
    if (movedAway) {
      return tip;
    }
  }
  return peekEditorNavBack(state);
}

export function peekEditorNavForward(state: EditorNavState): EditorNavEntry | null {
  if (state.index < 0 || state.index + 1 >= state.entries.length) return null;
  return state.entries[state.index + 1] ?? null;
}

export function stepEditorNavBack(state: EditorNavState): {
  state: EditorNavState;
  target: EditorNavEntry | null;
} {
  const target = peekEditorNavBack(state);
  if (!target) return { state, target: null };
  return {
    state: { entries: state.entries, index: state.index - 1 },
    target,
  };
}

export function stepEditorNavForward(state: EditorNavState): {
  state: EditorNavState;
  target: EditorNavEntry | null;
} {
  const target = peekEditorNavForward(state);
  if (!target) return { state, target: null };
  return {
    state: { entries: state.entries, index: state.index + 1 },
    target,
  };
}

function matchesDeletedPath(entryPath: string, deletedPath: string, isDir: boolean): boolean {
  if (pathsEqualCrossPlatform(entryPath, deletedPath)) return true;
  if (!isDir) return false;
  const normEntry = stripWindowsVerbatimPrefix(entryPath).replace(/\\/g, "/");
  const normDel = stripWindowsVerbatimPrefix(deletedPath).replace(/\\/g, "/").replace(/\/+$/, "");
  if (!normDel) return false;
  const caseInsensitive = /^[A-Za-z]:\//.test(normDel) || normDel.startsWith("//");
  const e = caseInsensitive ? normEntry.toLowerCase() : normEntry;
  const d = caseInsensitive ? normDel.toLowerCase() : normDel;
  return e === d || e.startsWith(`${d}/`);
}

/**
 * Prunes entries referencing a deleted file (or directory prefix) while preserving valid index alignment
 * and collapsing adjacent nearby duplicates that become neighbors after removal.
 */
export function pruneEditorNavForDeletedFile(
  state: EditorNavState,
  deletedPath: string,
  isDir = false
): EditorNavState {
  if (!deletedPath || state.entries.length === 0) return state;
  const kept: EditorNavEntry[] = [];
  let nextIndex = -1;

  for (let i = 0; i < state.entries.length; i += 1) {
    const entry = state.entries[i];
    if (matchesDeletedPath(entry.filePath, deletedPath, isDir)) {
      continue;
    }
    const prev = kept[kept.length - 1];
    const isAdjDup =
      prev &&
      pathsEqualCrossPlatform(prev.filePath, entry.filePath) &&
      Math.abs(prev.line - entry.line) <= NEARBY_LINE_DEDUP_THRESHOLD;
    if (!isAdjDup) {
      kept.push(entry);
    }
    if (i <= state.index) {
      nextIndex = kept.length - 1;
    }
  }

  if (kept.length === 0) {
    return createEmptyEditorNavState();
  }
  if (nextIndex < 0) {
    nextIndex = 0;
  }
  return { entries: kept, index: Math.min(nextIndex, kept.length - 1) };
}

export function remapEditorNavPaths(
  state: EditorNavState,
  mapPath: (filePath: string) => string | null
): EditorNavState {
  if (state.entries.length === 0) return state;
  let changed = false;
  const nextEntries = state.entries.map((entry) => {
    const mapped = mapPath(entry.filePath);
    if (!mapped || mapped === entry.filePath) return entry;
    changed = true;
    return {
      ...entry,
      filePath: mapped,
      label: pathBasename(mapped) || mapped,
    };
  });
  return changed ? { entries: nextEntries, index: state.index } : state;
}

export function formatEditorNavLabel(entry: EditorNavEntry | null): string {
  if (!entry) return "";
  return `${entry.label}:${entry.line}`;
}
