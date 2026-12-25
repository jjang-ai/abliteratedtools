// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { CheckpointRecord, ToolCallCard } from "@abliterated/contracts";
import { buildUnifiedDiffPatch, computeLineDiffStats } from "./diffStats";
import { pathBasename, relativeToRoot, resolvePathWithinWorkspaceOrMounts } from "./pathUtils";

export type TurnFileActionKind = "created" | "modified" | "deleted";

export interface TurnChangedFileEntry {
  filePath: string;
  relativePath: string;
  basename: string;
  actionKind: TurnFileActionKind;
  editCount: number;
  added: number;
  removed: number;
  beforeContent: string | null;
  afterContent: string;
  checkpointIdsLifo: string[];
  allCheckpointIdsLifo: string[];
  allReverted: boolean;
  hasCheckpoint: boolean;
  /** True when `beforeContent -> afterContent` reflects the true final post-turn content. */
  hasNetDiff: boolean;
}

export interface TurnFileChangesSummary {
  files: TurnChangedFileEntry[];
  totalAdded: number;
  totalRemoved: number;
  revertibleCheckpointIdsLifo: string[];
  revertibleFileCount: number;
  allReverted: boolean;
}

export interface TurnUnifiedDiffBundle {
  patch: string;
  fileCount: number;
  truncated: boolean;
}

const MUTATING_TURN_TOOLS = new Set([
  "fs_write_file",
  "fs_edit_patch",
  "fs_edit_lines",
  "fs_multi_edit",
  "fs_delete_file",
  "fs_move_file",
]);

function normalizePathKey(rawPath: string): string {
  let norm = rawPath.replace(/\\/g, "/");
  if (/^\/\/[?.]\/UNC\//i.test(norm)) {
    norm = `//${norm.slice(8)}`;
  } else if (/^\/\/[?.]\//.test(norm)) {
    norm = norm.slice(4);
  }
  norm = norm.replace(/\/+$/, "") || "/";
  return /^[A-Za-z]:\//.test(norm) || norm.startsWith("//") ? norm.toLowerCase() : norm;
}

function stripOneTrailingEol(text: string): string {
  return text.replace(/\r\n?/g, "\n").replace(/\n$/, "");
}

function normalizeDiffComparison(text: string): string {
  return text.replace(/\r\n?/g, "\n").replace(/\u0000/g, "");
}

function utf8ByteLen(text: string): number {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(text).length;
  }
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x7f) bytes += 1;
    else if (code <= 0x7ff) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      bytes += 4;
      i += 1;
    } else bytes += 3;
  }
  return bytes;
}

/**
 * Builds a lookup map of checkpoints filtered to an optional thread ID.
 * Reusing this map across messages avoids O(messages * checkpoints) index rebuilds.
 */
export function buildTurnCheckpointMap(
  checkpoints: readonly CheckpointRecord[],
  expectedThreadId?: string
): Map<string, CheckpointRecord> {
  const cpById = new Map<string, CheckpointRecord>();
  for (const cp of checkpoints) {
    if (expectedThreadId && cp.threadId !== expectedThreadId) continue;
    cpById.set(cp.id, cp);
  }
  return cpById;
}

/**
 * Aggregates all successful file-mutating tool calls within a single agent assistant turn
 * into deduplicated per-file entries with true net `+added / -removed` line deltas and
 * strict reverse-chronological LIFO checkpoint rollback ordering.
 */
export function summarizeTurnFileChanges(
  toolCalls: readonly ToolCallCard[] | undefined,
  checkpoints: readonly CheckpointRecord[],
  workspaceRoot: string,
  expectedThreadId?: string,
  prebuiltCpById?: ReadonlyMap<string, CheckpointRecord>,
  canonicalWorkspaceRoot?: string | null,
  mountedFolders?: readonly { path: string }[] | null
): TurnFileChangesSummary {
  if (!toolCalls || toolCalls.length === 0 || !workspaceRoot.trim()) {
    return {
      files: [],
      totalAdded: 0,
      totalRemoved: 0,
      revertibleCheckpointIdsLifo: [],
      revertibleFileCount: 0,
      allReverted: false,
    };
  }

  const cpById = prebuiltCpById ?? buildTurnCheckpointMap(checkpoints, expectedThreadId);

  interface MutableBucket {
    filePath: string;
    relativePath: string;
    basename: string;
    editCount: number;
    hasCheckpoint: boolean;
    hasStaleAfterContent: boolean;
    firstBeforeContent: string | null;
    latestAfterContent: string;
    latestToolName: string;
    checkpointsChrono: CheckpointRecord[];
    seenCpIds: Set<string>;
  }

  const buckets = new Map<string, MutableBucket>();
  const turnCheckpointsChrono: CheckpointRecord[] = [];
  const seenTurnCpIds = new Set<string>();

  const recordCheckpointInBucket = (cpRec: CheckpointRecord, toolNameForBucket: string) => {
    const confinedPath = resolvePathWithinWorkspaceOrMounts(
      workspaceRoot,
      canonicalWorkspaceRoot,
      mountedFolders,
      cpRec.filePath
    );
    if (!confinedPath) return;
    const key = normalizePathKey(confinedPath);
    const rel = relativeToRoot(workspaceRoot, confinedPath).replace(/\\/g, "/") || pathBasename(confinedPath);
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = {
        filePath: confinedPath,
        relativePath: rel,
        basename: pathBasename(confinedPath),
        editCount: 0,
        hasCheckpoint: false,
        hasStaleAfterContent: false,
        firstBeforeContent: null,
        latestAfterContent: "",
        latestToolName: toolNameForBucket,
        checkpointsChrono: [],
        seenCpIds: new Set<string>(),
      };
      buckets.set(key, bucket);
    }
    bucket.editCount += 1;
    bucket.latestToolName = toolNameForBucket;
    if (!bucket.hasCheckpoint) {
      bucket.hasCheckpoint = true;
      bucket.firstBeforeContent = cpRec.beforeContent;
    }
    bucket.latestAfterContent = cpRec.afterContent;
    bucket.hasStaleAfterContent = false;
    if (!bucket.seenCpIds.has(cpRec.id)) {
      bucket.seenCpIds.add(cpRec.id);
      bucket.checkpointsChrono.push(cpRec);
    }
    if (!seenTurnCpIds.has(cpRec.id)) {
      seenTurnCpIds.add(cpRec.id);
      turnCheckpointsChrono.push(cpRec);
    }
  };

  for (const tc of toolCalls) {
    if (tc.status !== "success") continue;
    const cp = tc.checkpointId ? cpById.get(tc.checkpointId) : undefined;
    if (!cp && !MUTATING_TURN_TOOLS.has(tc.toolName)) continue;

    if (cp) {
      recordCheckpointInBucket(cp, tc.toolName);
      if (cp.linkedCheckpointId) {
        const linked = cpById.get(cp.linkedCheckpointId);
        if (linked) {
          const linkedTool =
            linked.toolName === "fs_move_file_src" || linked.toolName === "fs_delete_file"
              ? "fs_delete_file"
              : linked.toolName || tc.toolName;
          recordCheckpointInBucket(linked, linkedTool);
        }
      }
      continue;
    }

    const rawPath = tc.filePath;
    if (!rawPath) continue;
    const confinedPath = resolvePathWithinWorkspaceOrMounts(
      workspaceRoot,
      canonicalWorkspaceRoot,
      mountedFolders,
      rawPath
    );
    if (!confinedPath) continue;

    const key = normalizePathKey(confinedPath);
    const rel = relativeToRoot(workspaceRoot, confinedPath).replace(/\\/g, "/") || pathBasename(confinedPath);
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = {
        filePath: confinedPath,
        relativePath: rel,
        basename: pathBasename(confinedPath),
        editCount: 0,
        hasCheckpoint: false,
        hasStaleAfterContent: false,
        firstBeforeContent: null,
        latestAfterContent: "",
        latestToolName: tc.toolName,
        checkpointsChrono: [],
        seenCpIds: new Set<string>(),
      };
      buckets.set(key, bucket);
    }

    bucket.editCount += 1;
    bucket.latestToolName = tc.toolName;

    if (bucket.hasCheckpoint) {
      // Uncheckpointed mutation after an earlier checkpointed edit in the same turn
      if (tc.toolName === "fs_delete_file") {
        bucket.latestAfterContent = "";
        bucket.hasStaleAfterContent = false;
      } else {
        bucket.hasStaleAfterContent = true;
      }
    }
  }

  const files: TurnChangedFileEntry[] = [];
  let totalAdded = 0;
  let totalRemoved = 0;
  let revertibleFileCount = 0;
  let checkpointBackedFiles = 0;
  let revertedCheckpointFiles = 0;

  for (const bucket of buckets.values()) {
    const allCheckpointIdsLifo = [...bucket.checkpointsChrono].reverse().map((c) => c.id);
    const checkpointIdsLifo = [...bucket.checkpointsChrono]
      .reverse()
      .filter((c) => !c.reverted)
      .map((c) => c.id);
    const allReverted = bucket.hasCheckpoint && checkpointIdsLifo.length === 0;
    const hasNetDiff = bucket.hasCheckpoint && !bucket.hasStaleAfterContent;

    let added = 0;
    let removed = 0;
    if (bucket.hasCheckpoint) {
      checkpointBackedFiles += 1;
      if (allReverted) {
        revertedCheckpointFiles += 1;
      } else {
        revertibleFileCount += 1;
      }
    }
    if (hasNetDiff) {
      const stats = computeLineDiffStats(
        stripOneTrailingEol(bucket.firstBeforeContent ?? ""),
        stripOneTrailingEol(bucket.latestAfterContent)
      );
      added = stats.added;
      removed = stats.removed;
      totalAdded += added;
      totalRemoved += removed;
    }

    const actionKind: TurnFileActionKind =
      bucket.latestToolName === "fs_delete_file"
        ? "deleted"
        : bucket.hasCheckpoint && bucket.firstBeforeContent === null
          ? "created"
          : "modified";

    files.push({
      filePath: bucket.filePath,
      relativePath: bucket.relativePath,
      basename: bucket.basename,
      actionKind,
      editCount: bucket.editCount,
      added,
      removed,
      beforeContent: bucket.firstBeforeContent,
      afterContent: bucket.latestAfterContent,
      checkpointIdsLifo,
      allCheckpointIdsLifo,
      allReverted,
      hasCheckpoint: bucket.hasCheckpoint,
      hasNetDiff,
    });
  }

  const revertibleCheckpointIdsLifo = [...turnCheckpointsChrono]
    .reverse()
    .filter((c) => !c.reverted)
    .map((c) => c.id);

  return {
    files,
    totalAdded,
    totalRemoved,
    revertibleCheckpointIdsLifo,
    revertibleFileCount,
    allReverted: checkpointBackedFiles > 0 && revertedCheckpointFiles === checkpointBackedFiles,
  };
}

/**
 * Builds a bounded multi-file `git apply`-compatible unified diff bundle for all
 * checkpoint-backed files changed in an agent turn with known final post-turn content.
 */
export function buildTurnUnifiedDiffBundle(
  summary: TurnFileChangesSummary,
  maxTotalBytes = 256 * 1024
): TurnUnifiedDiffBundle {
  const cap = Number.isFinite(maxTotalBytes)
    ? Math.max(2048, Math.min(2 * 1024 * 1024, Math.trunc(maxTotalBytes)))
    : 256 * 1024;
  const parts: string[] = [];
  let usedBytes = 0;
  let fileCount = 0;
  let truncated = false;

  for (const file of summary.files) {
    if (!file.hasNetDiff) continue;
    // Skip no-op files BEFORE inspecting remaining byte budget
    if (normalizeDiffComparison(file.beforeContent ?? "") === normalizeDiffComparison(file.afterContent)) {
      continue;
    }
    const sepBytes = parts.length > 0 ? 1 : 0; // Each patch already ends with "\n"; join("\n") inserts 1 blank line
    const available = cap - usedBytes - sepBytes;
    if (available < 1024) {
      truncated = true;
      break;
    }
    const safeDiffPath =
      file.relativePath.replace(/\\/g, "/").replace(/^[A-Za-z]:\//, "").replace(/^\/+/, "") || file.basename;
    const res = buildUnifiedDiffPatch(file.beforeContent ?? "", file.afterContent, safeDiffPath, {
      contextLines: 3,
      maxBytes: available,
    });
    if (!res.patch) {
      if (res.truncated) {
        truncated = true;
        break;
      }
      continue;
    }
    const patchBytes = utf8ByteLen(res.patch);
    if (usedBytes + sepBytes + patchBytes > cap) {
      truncated = true;
      break;
    }
    parts.push(res.patch);
    usedBytes += sepBytes + patchBytes;
    fileCount += 1;
    if (res.truncated) {
      truncated = true;
      break;
    }
  }

  return {
    patch: parts.join("\n"),
    fileCount,
    truncated,
  };
}
