// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { CheckpointRecord } from "@abliterated/contracts";
import { normalizePathDedupKey } from "./agentSecurity";
import { computeLineDiffStats } from "./diffStats";
import { pathBasename, relativeToRoot, stripWindowsVerbatimPrefix } from "./pathUtils";

function stripOneTrailingEol(text: string): string {
  const norm = text.replace(/\r\n?/g, "\n");
  return norm.endsWith("\n") ? norm.slice(0, -1) : norm;
}

function countNormalizedLines(text: string): number {
  const norm = text.replace(/\r\n?/g, "\n");
  if (norm.length === 0) return 0;
  const body = norm.endsWith("\n") ? norm.slice(0, -1) : norm;
  return body.split("\n").length;
}

export interface EnrichedCheckpoint {
  checkpoint: CheckpointRecord;
  fileName: string;
  relativePath: string;
  isNewFile: boolean;
  addedLines: number;
  removedLines: number;
}

export interface CheckpointFilterOptions {
  query?: string;
  status?: "active" | "reverted" | "all";
}

export interface CheckpointSelectionSummary {
  count: number;
  uniqueFiles: number;
  totalAdded: number;
  totalRemoved: number;
  newFileDeletes: number;
}

export function enrichCheckpointWithStats(
  chk: CheckpointRecord,
  workspaceRoot: string
): EnrichedCheckpoint {
  const isNewFile = chk.beforeContent === null;
  let addedLines: number;
  let removedLines: number;
  if (isNewFile) {
    // Match `git diff --stat`: a single trailing LF terminates the last line rather than adding a blank line
    addedLines = countNormalizedLines(chk.afterContent);
    removedLines = 0;
  } else {
    const beforeRaw = chk.beforeContent ?? "";
    const afterRaw = chk.afterContent;
    if (beforeRaw.length === 0) {
      addedLines = countNormalizedLines(afterRaw);
      removedLines = 0;
    } else if (afterRaw.length === 0) {
      addedLines = 0;
      removedLines = countNormalizedLines(beforeRaw);
    } else {
      // Prepend a shared sentinel line so a non-empty single-LF file (`"\n"`) is preserved as 1 blank line `[""]`
      // rather than collapsing to `""` (`[]`) after stripping the trailing terminator.
      const stats = computeLineDiffStats(
        `\0\n${stripOneTrailingEol(beforeRaw)}`,
        `\0\n${stripOneTrailingEol(afterRaw)}`
      );
      addedLines = stats.added;
      removedLines = stats.removed;
    }
  }
  const rel = workspaceRoot
    ? relativeToRoot(workspaceRoot, chk.filePath).replace(/\\/g, "/")
    : stripWindowsVerbatimPrefix(chk.filePath).replace(/\\/g, "/");
  return {
    checkpoint: chk,
    fileName: pathBasename(chk.filePath),
    relativePath: rel || pathBasename(chk.filePath),
    isNewFile,
    addedLines,
    removedLines,
  };
}

export function filterCheckpoints(
  items: readonly EnrichedCheckpoint[],
  opts: CheckpointFilterOptions
): EnrichedCheckpoint[] {
  const status = opts.status ?? "all";
  const q = (opts.query ?? "").trim().toLowerCase();
  return items.filter((item) => {
    if (status === "active" && item.checkpoint.reverted) return false;
    if (status === "reverted" && !item.checkpoint.reverted) return false;
    if (!q) return true;
    return (
      item.fileName.toLowerCase().includes(q) ||
      item.relativePath.toLowerCase().includes(q) ||
      item.checkpoint.toolName.toLowerCase().includes(q) ||
      item.checkpoint.id.toLowerCase().includes(q)
    );
  });
}

/**
 * Orders un-reverted checkpoints strictly NEWEST-FIRST for batch rollback so that multiple
 * sequential agent edits to the same file peel off in reverse chronological order and restore
 * the earliest pre-edit state cleanly. Ties preserve original array order (SQLite `rowid DESC`).
 */
export function orderCheckpointsForBatchRevert(
  items: readonly CheckpointRecord[]
): CheckpointRecord[] {
  const seen = new Set<string>();
  const indexed: Array<{ chk: CheckpointRecord; idx: number; ts: number }> = [];
  for (let i = 0; i < items.length; i += 1) {
    const chk = items[i];
    if (chk.reverted || seen.has(chk.id)) continue;
    seen.add(chk.id);
    const parsed = Date.parse(chk.createdAt);
    indexed.push({
      chk,
      idx: i,
      ts: Number.isFinite(parsed) ? parsed : Number.NaN,
    });
  }
  indexed.sort((a, b) => {
    const aFin = Number.isFinite(a.ts);
    const bFin = Number.isFinite(b.ts);
    if (aFin !== bFin) return aFin ? -1 : 1;
    if (aFin && a.ts !== b.ts) {
      return b.ts - a.ts;
    }
    return a.idx - b.idx;
  });
  return indexed.map((entry) => entry.chk);
}

export function summarizeCheckpointSelection(
  items: readonly EnrichedCheckpoint[]
): CheckpointSelectionSummary {
  const uniquePaths = new Set<string>();
  let totalAdded = 0;
  let totalRemoved = 0;
  let newFileDeletes = 0;
  for (const item of items) {
    if (item.checkpoint.reverted) continue;
    uniquePaths.add(normalizePathDedupKey(item.checkpoint.filePath || item.relativePath));
    totalAdded += item.addedLines;
    totalRemoved += item.removedLines;
    if (item.isNewFile) newFileDeletes += 1;
  }
  const activeCount = items.filter((i) => !i.checkpoint.reverted).length;
  return {
    count: activeCount,
    uniqueFiles: uniquePaths.size,
    totalAdded,
    totalRemoved,
    newFileDeletes,
  };
}
