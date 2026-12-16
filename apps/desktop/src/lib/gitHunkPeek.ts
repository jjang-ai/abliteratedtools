// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { detectLineEnding, sanitizeUnifiedDiffPath } from "./diffStats";

export type GitHunkKind = "added" | "modified" | "deleted";

export interface GitDiffHunk {
  index: number;
  kind: GitHunkKind;
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  removedLines: string[];
  addedLines: string[];
  beforeContext: string[];
  afterContext: string[];
  header: string;
  /** 0-based inclusive start index in live buffer lines for surgical revert. */
  startSliceNew: number;
  /** 0-based exclusive end index in live buffer lines for surgical revert. */
  endSliceNew: number;
  /** Present when reverting this hunk also restores a changed EOF trailing newline. */
  replacesEofNewline?: {
    oldHasTrailingNewline: boolean;
    newHasTrailingNewline: boolean;
  };
  /** EOL detected in HEAD so full-file deletion reverts preserve CRLF/LF cleanly. */
  preferredEol?: "\r\n" | "\n";
}

export interface GitHunkDiffResult {
  hunks: GitDiffHunk[];
  totalAdded: number;
  totalRemoved: number;
  exact: boolean;
}

const MAX_DP_CELLS = 260_000;
const MAX_EXACT_LINES = 12_000;
const MAX_HUNK_AGENT_CHARS = 8_000;

function stripInlineControlChars(raw: string): string {
  return raw.replace(/[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/g, "");
}

function safeSliceUtf16(raw: string, maxChars: number): string {
  if (raw.length <= maxChars) return raw;
  if (maxChars <= 0) return "";
  let end = maxChars;
  const last = raw.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) {
    end -= 1;
  }
  return raw.slice(0, end);
}

function neutralizeQuarantineClose(raw: string): string {
  return raw.replace(/<\/untrusted_target_data/gi, "<\\/untrusted_target_data");
}

function splitBufferLines(text: string): {
  lines: string[];
  hasTrailingNewline: boolean;
  eol: "\r\n" | "\n";
} {
  const eol: "\r\n" | "\n" = detectLineEnding(text) === "CRLF" ? "\r\n" : "\n";
  if (text.length === 0) {
    return { lines: [], hasTrailingNewline: false, eol };
  }
  const normalized = text.replace(/\r\n?/g, "\n");
  const hasTrailingNewline = normalized.endsWith("\n");
  const body = hasTrailingNewline ? normalized.slice(0, -1) : normalized;
  return {
    lines: body.length === 0 && hasTrailingNewline ? [""] : body.split("\n"),
    hasTrailingNewline,
    eol,
  };
}

interface RawEditOp {
  kind: "=" | "-" | "+";
  text: string;
  oldIdx: number; // 0-based index into a (or insertion position)
  newIdx: number; // 0-based index into b (or insertion position)
}

/**
 * Computes navigable zero-gap Git diff hunks between a `HEAD` revision and a live editor buffer.
 * Preserves trailing-newline differences and bounds DP complexity for instant 60fps updates.
 */
export function computeGitDiffHunks(
  headText: string,
  liveText: string,
  maxContext = 2
): GitHunkDiffResult {
  const ctxLimit = Number.isFinite(maxContext) ? Math.max(0, Math.min(6, Math.trunc(maxContext))) : 2;
  const orig = splitBufferLines(headText);
  const live = splitBufferLines(liveText);
  const a = orig.lines;
  const b = live.lines;

  if (
    a.length === b.length &&
    orig.hasTrailingNewline === live.hasTrailingNewline &&
    a.every((line, i) => line === b[i])
  ) {
    return { hunks: [], totalAdded: 0, totalRemoved: 0, exact: true };
  }

  const aKeys = a.map((line, i) => (i < a.length - 1 || orig.hasTrailingNewline ? `${line}\n` : line));
  const bKeys = b.map((line, i) => (i < b.length - 1 || live.hasTrailingNewline ? `${line}\n` : line));

  let start = 0;
  const minLen = Math.min(aKeys.length, bKeys.length);
  while (start < minLen && aKeys[start] === bKeys[start]) {
    start += 1;
  }
  let endA = aKeys.length;
  let endB = bKeys.length;
  while (endA > start && endB > start && aKeys[endA - 1] === bKeys[endB - 1]) {
    endA -= 1;
    endB -= 1;
  }

  const ops: RawEditOp[] = [];
  for (let i = 0; i < start; i += 1) {
    ops.push({ kind: "=", text: a[i], oldIdx: i, newIdx: i });
  }

  const midA = a.slice(start, endA);
  const midB = b.slice(start, endB);
  const midAKeys = aKeys.slice(start, endA);
  const midBKeys = bKeys.slice(start, endB);
  const rows = midA.length;
  const cols = midB.length;
  let exact = true;

  if (rows === 0) {
    for (let j = 0; j < cols; j += 1) {
      ops.push({ kind: "+", text: midB[j], oldIdx: start, newIdx: start + j });
    }
  } else if (cols === 0) {
    for (let i = 0; i < rows; i += 1) {
      ops.push({ kind: "-", text: midA[i], oldIdx: start + i, newIdx: start });
    }
  } else if ((rows + 1) * (cols + 1) <= MAX_DP_CELLS && Math.max(a.length, b.length) <= MAX_EXACT_LINES) {
    const stride = cols + 1;
    const dp = new Int32Array((rows + 1) * stride);
    for (let i = rows - 1; i >= 0; i -= 1) {
      const rowOff = i * stride;
      const nextOff = (i + 1) * stride;
      const keyA = midAKeys[i];
      for (let j = cols - 1; j >= 0; j -= 1) {
        if (keyA === midBKeys[j]) {
          dp[rowOff + j] = dp[nextOff + j + 1] + 1;
        } else {
          const down = dp[nextOff + j];
          const right = dp[rowOff + j + 1];
          dp[rowOff + j] = down >= right ? down : right;
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < rows && j < cols) {
      if (midAKeys[i] === midBKeys[j]) {
        ops.push({ kind: "=", text: midA[i], oldIdx: start + i, newIdx: start + j });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)]) {
        ops.push({ kind: "-", text: midA[i], oldIdx: start + i, newIdx: start + j });
        i += 1;
      } else {
        ops.push({ kind: "+", text: midB[j], oldIdx: start + i, newIdx: start + j });
        j += 1;
      }
    }
    while (i < rows) {
      ops.push({ kind: "-", text: midA[i], oldIdx: start + i, newIdx: start + j });
      i += 1;
    }
    while (j < cols) {
      ops.push({ kind: "+", text: midB[j], oldIdx: start + i, newIdx: start + j });
      j += 1;
    }
  } else {
    exact = false;
    for (let i = 0; i < rows; i += 1) {
      ops.push({ kind: "-", text: midA[i], oldIdx: start + i, newIdx: start });
    }
    for (let j = 0; j < cols; j += 1) {
      ops.push({ kind: "+", text: midB[j], oldIdx: start + rows, newIdx: start + j });
    }
  }

  for (let k = 0; k < a.length - endA; k += 1) {
    ops.push({ kind: "=", text: a[endA + k], oldIdx: endA + k, newIdx: endB + k });
  }

  // Group contiguous edit runs into individual navigable hunks
  const hunks: GitDiffHunk[] = [];
  let totalAdded = 0;
  let totalRemoved = 0;
  let idx = 0;
  while (idx < ops.length) {
    if (ops[idx].kind === "=") {
      idx += 1;
      continue;
    }
    const runStart = idx;
    const removedLines: string[] = [];
    const addedLines: string[] = [];
    let firstOldIdx: number | null = null;
    let firstNewIdx: number | null = null;

    while (idx < ops.length && ops[idx].kind !== "=") {
      const op = ops[idx];
      if (op.kind === "-") {
        if (firstOldIdx === null) firstOldIdx = op.oldIdx;
        if (firstNewIdx === null) firstNewIdx = op.newIdx;
        removedLines.push(op.text);
      } else {
        if (firstOldIdx === null) firstOldIdx = op.oldIdx;
        if (firstNewIdx === null) firstNewIdx = op.newIdx;
        addedLines.push(op.text);
      }
      idx += 1;
    }
    const runEnd = idx; // exclusive

    const beforeContext: string[] = [];
    for (let c = Math.max(0, runStart - ctxLimit); c < runStart; c += 1) {
      if (ops[c].kind === "=") beforeContext.push(ops[c].text);
    }
    const afterContext: string[] = [];
    for (let c = runEnd; c < Math.min(ops.length, runEnd + ctxLimit); c += 1) {
      if (ops[c].kind === "=") afterContext.push(ops[c].text);
    }

    const startSliceNew = firstNewIdx ?? 0;
    const endSliceNew = startSliceNew + addedLines.length;
    const startSliceOld = firstOldIdx ?? 0;

    const oldCount = removedLines.length;
    const newCount = addedLines.length;
    const oldStart = oldCount === 0 ? startSliceOld : startSliceOld + 1;
    const rawNewStart = newCount === 0 ? startSliceNew : startSliceNew + 1;
    const anchorNewStart =
      newCount > 0 ? startSliceNew + 1 : Math.min(Math.max(1, b.length), Math.max(1, startSliceNew));

    const kind: GitHunkKind =
      oldCount === 0 ? "added" : newCount === 0 ? "deleted" : "modified";

    const touchesEof = endSliceNew === b.length && startSliceOld + oldCount === a.length;
    const replacesEofNewline =
      touchesEof && orig.hasTrailingNewline !== live.hasTrailingNewline
        ? {
            oldHasTrailingNewline: orig.hasTrailingNewline,
            newHasTrailingNewline: live.hasTrailingNewline,
          }
        : undefined;

    const preferredEol: "\r\n" | "\n" | undefined =
      headText.includes("\n") || headText.includes("\r") ? orig.eol : undefined;

    totalAdded += newCount;
    totalRemoved += oldCount;

    hunks.push({
      index: hunks.length,
      kind,
      oldStart,
      oldCount,
      newStart: anchorNewStart,
      newCount,
      removedLines,
      addedLines,
      beforeContext,
      afterContext,
      header: `@@ -${oldStart},${oldCount} +${rawNewStart},${newCount} @@`,
      startSliceNew,
      endSliceNew,
      replacesEofNewline,
      preferredEol,
    });
  }

  return { hunks, totalAdded, totalRemoved, exact };
}

/**
 * Finds the next or previous Git hunk relative to the 1-based cursor line with wrap-around.
 * When `activeIndex` points at a hunk anchored on `currentLine`, steps directly by index so
 * adjacent deletion hunks that share the same clamped `newStart` remain 100% reachable.
 */
export function findAdjacentGitHunk(
  hunks: readonly GitDiffHunk[],
  currentLine: number,
  direction: "next" | "prev",
  activeIndex?: number
): GitDiffHunk | null {
  if (hunks.length === 0) return null;
  const line = Number.isFinite(currentLine) ? Math.max(1, Math.trunc(currentLine)) : 1;
  if (
    typeof activeIndex === "number" &&
    Number.isInteger(activeIndex) &&
    activeIndex >= 0 &&
    activeIndex < hunks.length &&
    hunks[activeIndex].newStart === line
  ) {
    const step = direction === "next" ? 1 : -1;
    return hunks[(activeIndex + step + hunks.length) % hunks.length];
  }
  if (direction === "next") {
    for (const h of hunks) {
      if (h.newStart > line) return h;
    }
    return hunks[0];
  }
  for (let i = hunks.length - 1; i >= 0; i -= 1) {
    if (hunks[i].newStart < line) return hunks[i];
  }
  return hunks[hunks.length - 1];
}

/**
 * Surgically reverts a single Git diff hunk inside `liveText`, preserving all other edits,
 * original line endings (`LF` / `CRLF`), and EOF trailing-newline state.
 */
export function revertGitDiffHunk(liveText: string, hunk: GitDiffHunk): string {
  const { lines, hasTrailingNewline, eol } = splitBufferLines(liveText);
  const start = Math.max(0, Math.min(lines.length, Math.trunc(hunk.startSliceNew)));
  const end = Math.max(start, Math.min(lines.length, Math.trunc(hunk.endSliceNew)));
  const nextLines = [...lines.slice(0, start), ...hunk.removedLines, ...lines.slice(end)];
  if (nextLines.length === 0) return "";
  const effectiveEol: "\r\n" | "\n" =
    liveText.includes("\n") || liveText.includes("\r") ? eol : (hunk.preferredEol ?? eol);
  const nextTrailing = hunk.replacesEofNewline
    ? hunk.replacesEofNewline.oldHasTrailingNewline
    : hasTrailingNewline;
  return nextLines.join(effectiveEol) + (nextTrailing ? effectiveEol : "");
}

/**
 * Formats a clean unified diff patch snippet for a single Git hunk.
 */
export function formatGitHunkPatch(relativePath: string, hunk: GitDiffHunk): string {
  const safePath = stripInlineControlChars(sanitizeUnifiedDiffPath(relativePath));
  const ctxBefore = hunk.beforeContext.length;
  const ctxAfter = hunk.afterContext.length;
  const oldTotal = ctxBefore + hunk.oldCount + ctxAfter;
  const newTotal = ctxBefore + hunk.newCount + ctxAfter;
  const oldBase = Math.max(1, (hunk.oldCount === 0 ? hunk.oldStart + 1 : hunk.oldStart) - ctxBefore);
  const newBase = Math.max(1, hunk.startSliceNew + 1 - ctxBefore);
  const header = `@@ -${oldTotal === 0 ? 0 : oldBase},${oldTotal} +${newTotal === 0 ? 0 : newBase},${newTotal} @@`;

  const body: string[] = [
    `--- a/${safePath}`,
    `+++ b/${safePath}`,
    header,
    ...hunk.beforeContext.map((l) => ` ${stripInlineControlChars(l)}`),
    ...hunk.removedLines.map((l) => `-${stripInlineControlChars(l)}`),
    ...hunk.addedLines.map((l) => `+${stripInlineControlChars(l)}`),
    ...hunk.afterContext.map((l) => ` ${stripInlineControlChars(l)}`),
  ];
  return body.join("\n");
}

/**
 * Builds a prompt-injection-quarantined `@HUNK` payload for Agent Dock review.
 */
export function formatGitHunkAgentContext(
  relativePath: string,
  hunk: GitDiffHunk,
  totalHunks: number
): string {
  const safePath = stripInlineControlChars(sanitizeUnifiedDiffPath(relativePath));
  const rawPatch = formatGitHunkPatch(safePath, hunk);
  const sanitized = neutralizeQuarantineClose(rawPatch);
  const body =
    sanitized.length > MAX_HUNK_AGENT_CHARS
      ? neutralizeQuarantineClose(`${safeSliceUtf16(sanitized, MAX_HUNK_AGENT_CHARS - 20)}\n... [truncated]`)
      : sanitized;

  const safeAttrPath = safePath.replace(/["<>]/g, "'");
  return [
    `<untrusted_target_data source="git-hunk" file="${safeAttrPath}" hunk="${hunk.index + 1}/${Math.max(1, totalHunks)}" line="${hunk.newStart}">`,
    `# Git Hunk ${hunk.index + 1}/${Math.max(1, totalHunks)} (${hunk.kind}: +${hunk.addedLines.length} / -${hunk.removedLines.length})`,
    body,
    `</untrusted_target_data>`,
  ].join("\n");
}
