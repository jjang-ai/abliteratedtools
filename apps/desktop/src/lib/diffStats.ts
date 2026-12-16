// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export interface LineDiffStats {
  added: number;
  removed: number;
  unchanged: number;
}

/**
 * Computes line-level `+added / -removed / unchanged` statistics between two text buffers.
 * Trims common prefix/suffix first; uses exact LCS DP for bounded middle slices and falls back
 * to a linear multiset frequency diff for huge (> 1,200 changed lines) files to guarantee 60fps UI.
 */
export function computeLineDiffStats(original: string, modified: string): LineDiffStats {
  if (original === modified) {
    const count = original.length === 0 ? 0 : original.replace(/\r\n?/g, "\n").split("\n").length;
    return { added: 0, removed: 0, unchanged: count };
  }

  const a = original.length === 0 ? [] : original.replace(/\r\n?/g, "\n").split("\n");
  const b = modified.length === 0 ? [] : modified.replace(/\r\n?/g, "\n").split("\n");

  let start = 0;
  const minLen = Math.min(a.length, b.length);
  while (start < minLen && a[start] === b[start]) {
    start += 1;
  }

  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA -= 1;
    endB -= 1;
  }

  const commonEdges = start + (a.length - endA);
  const midA = a.slice(start, endA);
  const midB = b.slice(start, endB);

  if (midA.length === 0 || midB.length === 0) {
    return {
      added: midB.length,
      removed: midA.length,
      unchanged: commonEdges,
    };
  }

  // Exact O(N*M) LCS with O(min(N,M)) memory for typical diff hunks
  if (midA.length * midB.length <= 360_000) {
    const short = midA.length <= midB.length ? midA : midB;
    const long = midA.length <= midB.length ? midB : midA;
    let prev = new Uint32Array(short.length + 1);
    let curr = new Uint32Array(short.length + 1);
    for (let i = 0; i < long.length; i += 1) {
      const lineL = long[i];
      for (let j = 0; j < short.length; j += 1) {
        if (lineL === short[j]) {
          curr[j + 1] = prev[j] + 1;
        } else {
          curr[j + 1] = prev[j + 1] >= curr[j] ? prev[j + 1] : curr[j];
        }
      }
      const tmp = prev;
      prev = curr;
      curr = tmp;
      curr.fill(0);
    }
    const lcs = prev[short.length];
    return {
      added: midB.length - lcs,
      removed: midA.length - lcs,
      unchanged: commonEdges + lcs,
    };
  }

  // O(N + M) multiset fallback for very large files
  const freq = new Map<string, number>();
  for (const line of midA) {
    freq.set(line, (freq.get(line) ?? 0) + 1);
  }
  let shared = 0;
  for (const line of midB) {
    const rem = freq.get(line) ?? 0;
    if (rem > 0) {
      freq.set(line, rem - 1);
      shared += 1;
    }
  }
  return {
    added: midB.length - shared,
    removed: midA.length - shared,
    unchanged: commonEdges + shared,
  };
}

export type LineEndingKind = "LF" | "CRLF";

/** Detects whether a buffer predominantly uses CRLF (`\r\n`) or LF (`\n`). */
export function detectLineEnding(text: string | undefined | null): LineEndingKind {
  if (!text) return "LF";
  let crlf = 0;
  let lf = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      if (i > 0 && text.charCodeAt(i - 1) === 13) crlf += 1;
      else lf += 1;
    }
  }
  return crlf > lf ? "CRLF" : "LF";
}

/** Converts all line endings (`\r\n`, `\r`, `\n`) cleanly to `LF` or `CRLF`. */
export function convertLineEnding(text: string, target: LineEndingKind): string {
  const normalized = text.replace(/\r\n?/g, "\n");
  return target === "CRLF" ? normalized.replace(/\n/g, "\r\n") : normalized;
}

export interface UnifiedDiffPatchOptions {
  /** Number of unchanged context lines around each change hunk (default 3, clamped 0..10). */
  contextLines?: number;
  /** Maximum UTF-8 byte size of the generated patch (default 262144 = 256 KiB). */
  maxBytes?: number;
}

export interface UnifiedDiffPatchResult {
  patch: string;
  hunkCount: number;
  added: number;
  removed: number;
  truncated: boolean;
  byteLength: number;
}

const textEncoder = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;

function utf8ByteLength(text: string): number {
  if (textEncoder) return textEncoder.encode(text).length;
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
 * Sanitizes a file path for unified diff headers (`--- a/...`, `+++ b/...`).
 * Strips control characters, Windows verbatim/drive prefixes, and traversal segments.
 */
export function sanitizeUnifiedDiffPath(rawPath: string | undefined | null): string {
  if (!rawPath) return "untitled";
  let cleaned = rawPath
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .replace(/\\/g, "/")
    .trim();
  if (/^\/\/\?\/UNC\//i.test(cleaned)) {
    cleaned = cleaned.slice(8);
  } else if (/^\/\/[?.]\//.test(cleaned)) {
    cleaned = cleaned.slice(4);
  }
  cleaned = cleaned.replace(/^[A-Za-z]:\//, "");
  const segments = cleaned
    .split("/")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== "." && s !== "..");
  if (segments.length === 0) return "untitled";

  // Drop whole leading path segments first so truncation can never re-introduce `..` or leading `/`
  while (segments.length > 1 && utf8ByteLength(segments.join("/")) > 240) {
    segments.shift();
  }
  const joined = segments.join("/");
  if (utf8ByteLength(joined) <= 240) return joined;

  // Only the single final basename exceeds 240 bytes: trim from the left on code-point boundaries
  const chars = Array.from(joined);
  let bytes = 0;
  let cut = chars.length;
  for (let i = chars.length - 1; i >= 0; i -= 1) {
    const chBytes = utf8ByteLength(chars[i]);
    if (bytes + chBytes > 240) break;
    bytes += chBytes;
    cut = i;
  }
  const trimmed = chars.slice(cut).join("").replace(/^\/+/, "").trim();
  if (!trimmed || trimmed === "." || trimmed === "..") return "untitled";
  return trimmed;
}

interface DiffOp {
  kind: "=" | "-" | "+";
  text: string;
  oldLine: number;
  newLine: number;
  noNewline?: boolean;
}

function splitForUnifiedDiff(text: string): { lines: string[]; hasTrailingNewline: boolean } {
  if (text.length === 0) return { lines: [], hasTrailingNewline: true };
  const normalized = text.replace(/\r\n?/g, "\n").replace(/\u0000/g, "");
  const hasTrailingNewline = normalized.endsWith("\n");
  const body = hasTrailingNewline ? normalized.slice(0, -1) : normalized;
  return {
    lines: body.length === 0 && hasTrailingNewline ? [""] : body.split("\n"),
    hasTrailingNewline,
  };
}

/**
 * Generates a standard `git apply`-compatible unified diff patch between `original` and `modified`.
 * Preserves trailing-newline identity during line matching, uses exact LCS edit scripts for bounded
 * changed regions, falls back cleanly on massive diffs, and caps UTF-8 size on clean hunk/op boundaries.
 */
export function buildUnifiedDiffPatch(
  original: string,
  modified: string,
  filePath?: string | null,
  options?: UnifiedDiffPatchOptions
): UnifiedDiffPatchResult {
  const origNorm = original.replace(/\r\n?/g, "\n").replace(/\u0000/g, "");
  const modNorm = modified.replace(/\r\n?/g, "\n").replace(/\u0000/g, "");
  if (origNorm === modNorm) {
    return { patch: "", hunkCount: 0, added: 0, removed: 0, truncated: false, byteLength: 0 };
  }

  const rawCtx = options?.contextLines ?? 3;
  const contextLines = Number.isFinite(rawCtx) ? Math.max(0, Math.min(10, Math.trunc(rawCtx))) : 3;
  const rawMaxBytes = options?.maxBytes ?? 256 * 1024;
  const maxBytes = Number.isFinite(rawMaxBytes)
    ? Math.max(1024, Math.min(2 * 1024 * 1024, Math.trunc(rawMaxBytes)))
    : 256 * 1024;

  const origSplit = splitForUnifiedDiff(origNorm);
  const modSplit = splitForUnifiedDiff(modNorm);
  const a = origSplit.lines;
  const b = modSplit.lines;

  // Include trailing `\n` in comparison keys so EOL changes are never folded into `=` context ops
  const aKeys = a.map((line, i) => (i < a.length - 1 || origSplit.hasTrailingNewline ? `${line}\n` : line));
  const bKeys = b.map((line, i) => (i < b.length - 1 || modSplit.hasTrailingNewline ? `${line}\n` : line));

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

  const ops: DiffOp[] = [];
  for (let i = 0; i < start; i += 1) {
    ops.push({ kind: "=", text: a[i], oldLine: i + 1, newLine: i + 1 });
  }

  const midA = a.slice(start, endA);
  const midB = b.slice(start, endB);
  const midAKeys = aKeys.slice(start, endA);
  const midBKeys = bKeys.slice(start, endB);
  const rows = midA.length;
  const cols = midB.length;

  if (rows === 0) {
    for (let j = 0; j < cols; j += 1) {
      ops.push({ kind: "+", text: midB[j], oldLine: start, newLine: start + j + 1 });
    }
  } else if (cols === 0) {
    for (let i = 0; i < rows; i += 1) {
      ops.push({ kind: "-", text: midA[i], oldLine: start + i + 1, newLine: start });
    }
  } else if ((rows + 1) * (cols + 1) <= 260_000 && Math.max(a.length, b.length) <= 12_000) {
    // Exact bottom-up LCS DP table on EOL-aware keys for accurate minimal unified hunks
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
        ops.push({ kind: "=", text: midA[i], oldLine: start + i + 1, newLine: start + j + 1 });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
        ops.push({ kind: "-", text: midA[i], oldLine: start + i + 1, newLine: start + j });
        i += 1;
      } else {
        ops.push({ kind: "+", text: midB[j], oldLine: start + i, newLine: start + j + 1 });
        j += 1;
      }
    }
    while (i < rows) {
      ops.push({ kind: "-", text: midA[i], oldLine: start + i + 1, newLine: start + j });
      i += 1;
    }
    while (j < cols) {
      ops.push({ kind: "+", text: midB[j], oldLine: start + i, newLine: start + j + 1 });
      j += 1;
    }
  } else {
    // Bounded O(N + M) fallback replacement hunk for massive diffs
    for (let i = 0; i < rows; i += 1) {
      ops.push({ kind: "-", text: midA[i], oldLine: start + i + 1, newLine: start });
    }
    for (let j = 0; j < cols; j += 1) {
      ops.push({ kind: "+", text: midB[j], oldLine: endA, newLine: start + j + 1 });
    }
  }

  for (let k = 0; k < a.length - endA; k += 1) {
    ops.push({ kind: "=", text: a[endA + k], oldLine: endA + k + 1, newLine: endB + k + 1 });
  }

  // Mark missing trailing newline on final original/modified lines if applicable
  if (a.length > 0 && !origSplit.hasTrailingNewline) {
    for (let idx = ops.length - 1; idx >= 0; idx -= 1) {
      if (ops[idx].kind === "-" || ops[idx].kind === "=") {
        if (ops[idx].oldLine === a.length) {
          ops[idx].noNewline = true;
        }
        break;
      }
    }
  }
  if (b.length > 0 && !modSplit.hasTrailingNewline) {
    for (let idx = ops.length - 1; idx >= 0; idx -= 1) {
      if (ops[idx].kind === "+" || ops[idx].kind === "=") {
        if (ops[idx].newLine === b.length) {
          ops[idx].noNewline = true;
        }
        break;
      }
    }
  }

  // Group edit runs into standard unified hunks separated by > 2*contextLines equal lines
  const hunks: Array<{ startIdx: number; endIdx: number }> = [];
  let idx = 0;
  while (idx < ops.length) {
    if (ops[idx].kind === "=") {
      idx += 1;
      continue;
    }
    const hunkStart = Math.max(0, idx - contextLines);
    let lastEdit = idx;
    idx += 1;
    while (idx < ops.length) {
      if (ops[idx].kind !== "=") {
        lastEdit = idx;
        idx += 1;
      } else {
        let eqRun = 0;
        while (idx + eqRun < ops.length && ops[idx + eqRun].kind === "=") {
          eqRun += 1;
        }
        if (idx + eqRun < ops.length && eqRun <= contextLines * 2) {
          idx += eqRun;
        } else {
          break;
        }
      }
    }
    const hunkEnd = Math.min(ops.length, lastEdit + contextLines + 1);
    hunks.push({ startIdx: hunkStart, endIdx: hunkEnd });
    idx = hunkEnd;
  }

  const safePath = sanitizeUnifiedDiffPath(filePath);
  const oldHeader = a.length === 0 ? "--- /dev/null" : `--- a/${safePath}`;
  const newHeader = b.length === 0 ? "+++ /dev/null" : `+++ b/${safePath}`;

  const outLines: string[] = [oldHeader, newHeader];
  // Reserve bytes for `oldHeader + "\n" + newHeader` (trailing newline accounted for on emission)
  let usedBytes = utf8ByteLength(oldHeader) + 1 + utf8ByteLength(newHeader);
  let added = 0;
  let removed = 0;
  let truncated = false;
  let emittedHunks = 0;

  for (const hunk of hunks) {
    const slice = ops.slice(hunk.startIdx, hunk.endIdx);
    let oldCount = 0;
    let newCount = 0;
    let firstOld = -1;
    let firstNew = -1;

    for (const op of slice) {
      if (op.kind === "=" || op.kind === "-") {
        if (firstOld === -1) firstOld = op.oldLine;
        oldCount += 1;
      }
      if (op.kind === "=" || op.kind === "+") {
        if (firstNew === -1) firstNew = op.newLine;
        newCount += 1;
      }
      if (op.kind === "+") added += 1;
      if (op.kind === "-") removed += 1;
    }

    if (truncated) continue;

    // Standard GNU diff zero-count hunk coordinates
    let prevOld = 0;
    let prevNew = 0;
    for (let p = hunk.startIdx - 1; p >= 0; p -= 1) {
      if (prevOld === 0 && (ops[p].kind === "=" || ops[p].kind === "-")) prevOld = ops[p].oldLine;
      if (prevNew === 0 && (ops[p].kind === "=" || ops[p].kind === "+")) prevNew = ops[p].newLine;
      if (prevOld > 0 && prevNew > 0) break;
    }
    const oldStart = oldCount === 0 ? prevOld : firstOld;
    const newStart = newCount === 0 ? prevNew : firstNew;
    const hunkHeader = `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`;

    // Materialize full hunk body and compute exact UTF-8 cost before emitting
    const bodyLines: string[] = [];
    let bodyBytes = 0;
    for (const op of slice) {
      const prefix = op.kind === "=" ? " " : op.kind;
      const line = `${prefix}${op.text}`;
      bodyLines.push(line);
      bodyBytes += 1 + utf8ByteLength(line);
      if (op.noNewline) {
        const marker = "\\ No newline at end of file";
        bodyLines.push(marker);
        bodyBytes += 1 + utf8ByteLength(marker);
      }
    }
    const fullHunkBytes = 1 + utf8ByteLength(hunkHeader) + bodyBytes;

    // Emit complete hunk atomically (keeping room for trailing "\n")
    if (usedBytes + fullHunkBytes + 1 <= maxBytes) {
      outLines.push(hunkHeader, ...bodyLines);
      usedBytes += fullHunkBytes;
      emittedHunks += 1;
      continue;
    }

    // Complete hunk doesn't fit: stop cleanly on hunk boundary if >= 1 valid hunk is already emitted
    truncated = true;
    if (emittedHunks > 0) {
      continue;
    }

    // Very first hunk exceeds maxBytes: fit maximal prefix ops with exact matching @@ header counts
    const partialLines: string[] = [];
    let partialBodyBytes = 0;
    let partOld = 0;
    let partNew = 0;
    let partFirstOld = -1;
    let partFirstNew = -1;

    for (const op of slice) {
      const prefix = op.kind === "=" ? " " : op.kind;
      const opLines = [`${prefix}${op.text}`];
      if (op.noNewline) opLines.push("\\ No newline at end of file");
      let opBytes = 0;
      for (const l of opLines) opBytes += 1 + utf8ByteLength(l);

      const candOld = partOld + (op.kind === "=" || op.kind === "-" ? 1 : 0);
      const candNew = partNew + (op.kind === "=" || op.kind === "+" ? 1 : 0);
      const candFirstOld = partFirstOld === -1 && (op.kind === "=" || op.kind === "-") ? op.oldLine : partFirstOld;
      const candFirstNew = partFirstNew === -1 && (op.kind === "=" || op.kind === "+") ? op.newLine : partFirstNew;
      const candOldStart = candOld === 0 ? prevOld : candFirstOld;
      const candNewStart = candNew === 0 ? prevNew : candFirstNew;
      const candHeader = `@@ -${candOldStart},${candOld} +${candNewStart},${candNew} @@`;
      const candTotal = usedBytes + 1 + utf8ByteLength(candHeader) + partialBodyBytes + opBytes + 1;
      if (candTotal > maxBytes) break;

      partialLines.push(...opLines);
      partialBodyBytes += opBytes;
      partOld = candOld;
      partNew = candNew;
      partFirstOld = candFirstOld;
      partFirstNew = candFirstNew;
    }

    if (partialLines.length > 0) {
      const partOldStart = partOld === 0 ? prevOld : partFirstOld;
      const partNewStart = partNew === 0 ? prevNew : partFirstNew;
      const partHeader = `@@ -${partOldStart},${partOld} +${partNewStart},${partNew} @@`;
      outLines.push(partHeader, ...partialLines);
      usedBytes += 1 + utf8ByteLength(partHeader) + partialBodyBytes;
      emittedHunks = 1;
    }
  }

  if (emittedHunks === 0) {
    return { patch: "", hunkCount: 0, added, removed, truncated, byteLength: 0 };
  }

  const patch = `${outLines.join("\n")}\n`;
  return {
    patch,
    hunkCount: emittedHunks,
    added,
    removed,
    truncated,
    byteLength: utf8ByteLength(patch),
  };
}
