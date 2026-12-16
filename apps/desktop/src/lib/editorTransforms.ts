// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { detectLineEnding } from "./diffStats";

export interface BufferTransformResult {
  changed: boolean;
  content: string;
  message: string;
  error?: string;
}

const MAX_TRANSFORM_BYTES = 2 * 1024 * 1024;
const MAX_JSON_DEPTH = 64;

/**
 * Allocation-free bounded UTF-8 byte counter over UTF-16 JS strings.
 * Exits early as soon as `bytes > limit` so oversized buffers never allocate a giant Uint8Array.
 */
export function measureUtf8BytesBounded(text: string, limit: number): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < text.length) {
        const next = text.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i += 1;
        } else {
          bytes += 3; // lone high surrogate -> U+FFFD
        }
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3; // BMP >= 0x800 or lone low surrogate -> U+FFFD
    }
    if (bytes > limit) return bytes;
  }
  return bytes;
}

interface SplitBuffer {
  hasBom: boolean;
  eol: "\r\n" | "\n";
  hasTrailingNewline: boolean;
  lines: string[];
  inputUtf8Bytes: number;
}

function splitBufferPreservingMeta(rawContent: string): { meta?: SplitBuffer; error?: BufferTransformResult } {
  if (rawContent.length > MAX_TRANSFORM_BYTES) {
    return {
      error: {
        changed: false,
        content: rawContent,
        message: "File exceeds 2 MiB local transform limit",
        error: "File exceeds 2 MiB local transform limit",
      },
    };
  }
  const inputUtf8Bytes = measureUtf8BytesBounded(rawContent, MAX_TRANSFORM_BYTES);
  if (inputUtf8Bytes > MAX_TRANSFORM_BYTES) {
    return {
      error: {
        changed: false,
        content: rawContent,
        message: "File exceeds 2 MiB local transform limit",
        error: "File exceeds 2 MiB local transform limit",
      },
    };
  }
  const hasBom = rawContent.startsWith("\uFEFF");
  const body = hasBom ? rawContent.slice(1) : rawContent;
  if (body.length === 0) {
    return {
      error: {
        changed: false,
        content: rawContent,
        message: "Buffer is empty",
      },
    };
  }
  const eol = detectLineEnding(body) === "CRLF" ? "\r\n" : "\n";
  const normalized = body.replace(/\r\n?/g, "\n");
  const hasTrailingNewline = normalized.endsWith("\n");
  const stripped = hasTrailingNewline ? normalized.slice(0, -1) : normalized;
  const lines = stripped.length === 0 && hasTrailingNewline ? [""] : stripped.split("\n");
  return { meta: { hasBom, eol, hasTrailingNewline, lines, inputUtf8Bytes } };
}

function rejoinBuffer(meta: SplitBuffer, lines: string[]): string {
  const joined = lines.join(meta.eol);
  const tail = meta.hasTrailingNewline && lines.length > 0 ? meta.eol : "";
  return `${meta.hasBom ? "\uFEFF" : ""}${joined}${tail}`;
}

/**
 * Sorts lines lexicographically (ascending or descending) while preserving UTF-8 BOM,
 * dominant line endings (`LF` / `CRLF`), and trailing-newline state.
 */
export function sortBufferLines(
  rawContent: string,
  direction: "asc" | "desc",
  caseInsensitive = false
): BufferTransformResult {
  const parsed = splitBufferPreservingMeta(rawContent);
  if (parsed.error || !parsed.meta) return parsed.error!;
  const { meta } = parsed;

  const sorted = meta.lines.slice().sort((a, b) => {
    const ka = caseInsensitive ? a.toLowerCase() : a;
    const kb = caseInsensitive ? b.toLowerCase() : b;
    const cmp = ka < kb ? -1 : ka > kb ? 1 : a < b ? -1 : a > b ? 1 : 0;
    return direction === "asc" ? cmp : -cmp;
  });

  const next = rejoinBuffer(meta, sorted);
  if (next === rawContent) {
    return {
      changed: false,
      content: rawContent,
      message: `Lines are already sorted (${direction === "asc" ? "A→Z" : "Z→A"})`,
    };
  }
  return {
    changed: true,
    content: next,
    message: `Sorted ${sorted.length} line${sorted.length === 1 ? "" : "s"} (${direction === "asc" ? "A→Z" : "Z→A"})`,
  };
}

/**
 * Removes duplicate lines while keeping the first occurrence in original order.
 * Preserves UTF-8 BOM, dominant EOL, and trailing newline state.
 */
export function deduplicateBufferLines(rawContent: string): BufferTransformResult {
  const parsed = splitBufferPreservingMeta(rawContent);
  if (parsed.error || !parsed.meta) return parsed.error!;
  const { meta } = parsed;

  const seen = new Set<string>();
  const unique: string[] = [];
  for (const line of meta.lines) {
    if (!seen.has(line)) {
      seen.add(line);
      unique.push(line);
    }
  }
  const removed = meta.lines.length - unique.length;
  if (removed === 0) {
    return { changed: false, content: rawContent, message: "No duplicate lines found" };
  }
  return {
    changed: true,
    content: rejoinBuffer(meta, unique),
    message: `Removed ${removed} duplicate line${removed === 1 ? "" : "s"}`,
  };
}

/**
 * Removes empty or whitespace-only lines while preserving UTF-8 BOM, dominant EOL,
 * and trailing newline state.
 */
export function removeBlankBufferLines(rawContent: string): BufferTransformResult {
  const parsed = splitBufferPreservingMeta(rawContent);
  if (parsed.error || !parsed.meta) return parsed.error!;
  const { meta } = parsed;

  const kept = meta.lines.filter((line) => line.trim().length > 0);
  const removed = meta.lines.length - kept.length;
  if (removed === 0) {
    return { changed: false, content: rawContent, message: "No empty lines found" };
  }
  return {
    changed: true,
    content: rejoinBuffer(meta, kept),
    message: `Removed ${removed} empty line${removed === 1 ? "" : "s"}`,
  };
}

/**
 * Converts leading indentation (`^[ \t]+`) across the buffer without altering interior
 * spaces/tabs inside string literals or comments.
 * - `"spaces"`: expands leading tabs to visual tab-stop multiples of `tabSize`.
 * - `"tabs"`: converts each `tabSize` leading visual columns into `\t` plus remainder spaces.
 */
export function convertBufferIndentation(
  rawContent: string,
  target: "spaces" | "tabs",
  tabSize = 2
): BufferTransformResult {
  const parsed = splitBufferPreservingMeta(rawContent);
  if (parsed.error || !parsed.meta) return parsed.error!;
  const { meta } = parsed;
  const safeTab = Math.max(1, Math.min(8, Math.trunc(Number.isFinite(tabSize) ? tabSize : 2)));

  let linesChanged = 0;
  let projectedUtf8Bytes = meta.inputUtf8Bytes;
  const converted: string[] = [];
  for (const line of meta.lines) {
    const match = line.match(/^[ \t]+/);
    if (!match) {
      converted.push(line);
      continue;
    }
    const lead = match[0];
    let col = 0;
    for (let i = 0; i < lead.length; i += 1) {
      if (lead.charCodeAt(i) === 9) {
        col += safeTab - (col % safeTab);
      } else {
        col += 1;
      }
    }
    const nextLeadLen =
      target === "spaces" ? col : Math.floor(col / safeTab) + (col % safeTab);
    projectedUtf8Bytes += nextLeadLen - lead.length;
    if (projectedUtf8Bytes > MAX_TRANSFORM_BYTES) {
      return {
        changed: false,
        content: rawContent,
        message: "Transformed output exceeds 2 MiB local transform limit",
        error: "Transformed output exceeds 2 MiB local transform limit",
      };
    }
    const nextLead =
      target === "spaces"
        ? " ".repeat(col)
        : "\t".repeat(Math.floor(col / safeTab)) + " ".repeat(col % safeTab);
    if (nextLead === lead) {
      converted.push(line);
      continue;
    }
    linesChanged += 1;
    converted.push(`${nextLead}${line.slice(lead.length)}`);
  }

  if (linesChanged === 0) {
    return {
      changed: false,
      content: rawContent,
      message:
        target === "spaces"
          ? `Indentation already uses spaces (${safeTab}w)`
          : `Indentation already uses tabs (${safeTab}w)`,
    };
  }
  return {
    changed: true,
    content: rejoinBuffer(meta, converted),
    message:
      target === "spaces"
        ? `Converted leading indentation to spaces (${safeTab}w) on ${linesChanged} line${linesChanged === 1 ? "" : "s"}`
        : `Converted leading indentation to tabs (${safeTab}w) on ${linesChanged} line${linesChanged === 1 ? "" : "s"}`,
  };
}

/**
 * Strips trailing horizontal whitespace (`[ \t]+$`) from every line while preserving
 * UTF-8 BOM, dominant line endings (`LF` / `CRLF`), and trailing-newline state.
 */
export function trimTrailingWhitespaceBuffer(rawContent: string): BufferTransformResult {
  const parsed = splitBufferPreservingMeta(rawContent);
  if (parsed.error || !parsed.meta) return parsed.error!;
  const { meta } = parsed;

  let linesChanged = 0;
  const trimmed = meta.lines.map((line) => {
    const nextLine = line.replace(/[ \t]+$/, "");
    if (nextLine !== line) linesChanged += 1;
    return nextLine;
  });

  if (linesChanged === 0) {
    return {
      changed: false,
      content: rawContent,
      message: "No trailing whitespace found",
    };
  }
  return {
    changed: true,
    content: rejoinBuffer(meta, trimmed),
    message: `Trimmed trailing whitespace on ${linesChanged} line${linesChanged === 1 ? "" : "s"}`,
  };
}

/**
 * Reverses line order across the buffer while preserving UTF-8 BOM,
 * dominant line endings (`LF` / `CRLF`), and trailing-newline state.
 */
export function reverseBufferLines(rawContent: string): BufferTransformResult {
  const parsed = splitBufferPreservingMeta(rawContent);
  if (parsed.error || !parsed.meta) return parsed.error!;
  const { meta } = parsed;

  const reversed = meta.lines.slice().reverse();
  const next = rejoinBuffer(meta, reversed);
  if (next === rawContent) {
    return {
      changed: false,
      content: rawContent,
      message: meta.lines.length <= 1 ? "Buffer has only one line" : "Line order is already symmetric",
    };
  }
  return {
    changed: true,
    content: next,
    message: `Reversed ${reversed.length} lines`,
  };
}

/**
 * Joins all lines into a single line separated by single spaces, preserving leading
 * indentation on the first non-empty line, UTF-8 BOM, and trailing-newline state.
 */
export function joinBufferLines(rawContent: string): BufferTransformResult {
  const parsed = splitBufferPreservingMeta(rawContent);
  if (parsed.error || !parsed.meta) return parsed.error!;
  const { meta } = parsed;

  if (meta.lines.length <= 1) {
    return {
      changed: false,
      content: rawContent,
      message: "Buffer is already a single line",
    };
  }

  const segments: string[] = [];
  for (const line of meta.lines) {
    if (line.trim().length === 0) continue;
    if (segments.length === 0) {
      segments.push(line.replace(/[ \t]+$/, ""));
    } else {
      segments.push(line.replace(/^[ \t]+|[ \t]+$/g, ""));
    }
  }

  const next = segments.length === 0 ? (meta.hasBom ? "\uFEFF" : "") : rejoinBuffer(meta, [segments.join(" ")]);
  if (next === rawContent) {
    return {
      changed: false,
      content: rawContent,
      message: "Buffer is already a single line",
    };
  }
  return {
    changed: true,
    content: next,
    message: `Joined ${meta.lines.length} lines into ${segments.length === 0 ? "empty buffer" : "1 line"}`,
  };
}

function toTitleCaseUnicode(input: string): string {
  // Preserve combining marks (\p{M}) attached to base letters (standard on macOS NFD strings)
  // while keeping apostrophe contractions lowercase after the initial letter cluster.
  return input.replace(/(\p{L}\p{M}*)([\p{L}\p{M}'’]*)/gu, (_m, lead: string, tail: string) => {
    return `${lead.toUpperCase()}${tail.toLowerCase()}`;
  });
}

/**
 * Transforms buffer letter casing (`upper`, `lower`, or Unicode-aware `title`)
 * while preserving UTF-8 BOM, original line endings, and enforcing the 2 MiB UTF-8 output cap.
 */
export function transformBufferCase(
  rawContent: string,
  mode: "upper" | "lower" | "title"
): BufferTransformResult {
  if (rawContent.length > MAX_TRANSFORM_BYTES || measureUtf8BytesBounded(rawContent, MAX_TRANSFORM_BYTES) > MAX_TRANSFORM_BYTES) {
    return {
      changed: false,
      content: rawContent,
      message: "File exceeds 2 MiB local transform limit",
      error: "File exceeds 2 MiB local transform limit",
    };
  }
  const hasBom = rawContent.startsWith("\uFEFF");
  const body = hasBom ? rawContent.slice(1) : rawContent;
  if (body.length === 0) {
    return { changed: false, content: rawContent, message: "Buffer is empty" };
  }

  const transformedBody =
    mode === "upper"
      ? body.toUpperCase()
      : mode === "lower"
        ? body.toLowerCase()
        : toTitleCaseUnicode(body);
  const next = `${hasBom ? "\uFEFF" : ""}${transformedBody}`;
  if (measureUtf8BytesBounded(next, MAX_TRANSFORM_BYTES) > MAX_TRANSFORM_BYTES) {
    return {
      changed: false,
      content: rawContent,
      message: "Transformed output exceeds 2 MiB local transform limit",
      error: "Transformed output exceeds 2 MiB local transform limit",
    };
  }
  const label = mode === "upper" ? "UPPERCASE" : mode === "lower" ? "lowercase" : "Title Case";
  if (next === rawContent) {
    return {
      changed: false,
      content: rawContent,
      message: `Buffer is already ${label}`,
    };
  }
  return {
    changed: true,
    content: next,
    message: `Transformed buffer to ${label}`,
  };
}

class JsonDepthExceededError extends Error {
  constructor() {
    super(`JSON nesting exceeds maximum safe depth (${MAX_JSON_DEPTH})`);
  }
}

class JsonOutputCapError extends Error {
  constructor() {
    super("Formatted JSON output exceeds 2 MiB local transform limit");
  }
}

function addBudgetBytes(budget: { bytes: number }, delta: number): void {
  budget.bytes += delta;
  if (budget.bytes > MAX_TRANSFORM_BYTES) {
    throw new JsonOutputCapError();
  }
}

function sortJsonValueDeep(
  value: unknown,
  depth: number,
  indentWidth: number,
  eolBytes: number,
  budget: { bytes: number }
): unknown {
  if (depth > MAX_JSON_DEPTH) {
    throw new JsonDepthExceededError();
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      addBudgetBytes(budget, 2);
      return [];
    }
    // Opening `[`, closing `\n<indent>]`, and per-item `\n<childIndent>` + commas
    addBudgetBytes(budget, 2 + eolBytes + depth * indentWidth);
    const childIndentBytes = eolBytes + (depth + 1) * indentWidth;
    const out: unknown[] = new Array(value.length);
    for (let i = 0; i < value.length; i += 1) {
      addBudgetBytes(budget, childIndentBytes + (i + 1 < value.length ? 1 : 0));
      out[i] = sortJsonValueDeep(value[i], depth + 1, indentWidth, eolBytes, budget);
    }
    return out;
  }
  if (value !== null && typeof value === "object") {
    const src = value as Record<string, unknown>;
    const keys = Object.keys(src).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const out: Record<string, unknown> = Object.create(null);
    if (keys.length === 0) {
      addBudgetBytes(budget, 2);
      return out;
    }
    addBudgetBytes(budget, 2 + eolBytes + depth * indentWidth);
    const childIndentBytes = eolBytes + (depth + 1) * indentWidth;
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      const remaining = Math.max(0, MAX_TRANSFORM_BYTES - budget.bytes);
      const keyBytes = measureUtf8BytesBounded(k, remaining);
      // `\n<childIndent>"<key>": ` + optional trailing `,`
      addBudgetBytes(budget, childIndentBytes + 4 + keyBytes + (i + 1 < keys.length ? 1 : 0));
      Object.defineProperty(out, k, {
        value: sortJsonValueDeep(src[k], depth + 1, indentWidth, eolBytes, budget),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return out;
  }
  if (typeof value === "string") {
    const remaining = Math.max(0, MAX_TRANSFORM_BYTES - budget.bytes);
    addBudgetBytes(budget, 2 + measureUtf8BytesBounded(value, remaining));
  } else {
    addBudgetBytes(budget, 1);
  }
  return value;
}

/**
 * Recursively sorts all JSON object keys lexicographically (preserving array order,
 * `__proto__` safety via null-prototype objects, UTF-8 BOM, dominant EOL, trailing newline,
 * max depth 64, pre-serialization output-size guard, and 2 MiB UTF-8 output cap).
 */
export function sortJsonKeysBuffer(
  rawContent: string,
  tabSize = 2,
  insertSpaces = true
): BufferTransformResult {
  if (rawContent.length > MAX_TRANSFORM_BYTES || measureUtf8BytesBounded(rawContent, MAX_TRANSFORM_BYTES) > MAX_TRANSFORM_BYTES) {
    return {
      changed: false,
      content: rawContent,
      message: "File exceeds 2 MiB local transform limit",
      error: "File exceeds 2 MiB local transform limit",
    };
  }
  const hasBom = rawContent.startsWith("\uFEFF");
  const body = hasBom ? rawContent.slice(1) : rawContent;
  if (body.trim().length === 0) {
    return { changed: false, content: rawContent, message: "Buffer is empty" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      changed: false,
      content: rawContent,
      message: `Invalid JSON: ${detail}`,
      error: `Invalid JSON: ${detail}`,
    };
  }

  const safeTab = Math.max(1, Math.min(8, Math.trunc(Number.isFinite(tabSize) ? tabSize : 2)));
  const indent = insertSpaces ? " ".repeat(safeTab) : "\t";
  const eol = detectLineEnding(body) === "CRLF" ? "\r\n" : "\n";
  const eolBytes = eol.length;
  const hasTrailingNewline = body.endsWith("\n") || body.endsWith("\r");

  let sorted: unknown;
  try {
    const budget = { bytes: (hasBom ? 3 : 0) + (hasTrailingNewline ? eolBytes : 0) };
    sorted = sortJsonValueDeep(parsed, 0, indent.length, eolBytes, budget);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      changed: false,
      content: rawContent,
      message: detail,
      error: detail,
    };
  }

  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(sorted, null, indent);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      changed: false,
      content: rawContent,
      message: `Unable to serialize JSON: ${detail}`,
      error: `Unable to serialize JSON: ${detail}`,
    };
  }
  if (typeof serialized !== "string") {
    return {
      changed: false,
      content: rawContent,
      message: "Unable to serialize JSON value",
      error: "Unable to serialize JSON value",
    };
  }
  const withEol = eol === "\r\n" ? serialized.replace(/\n/g, "\r\n") : serialized;
  const next = `${hasBom ? "\uFEFF" : ""}${withEol}${hasTrailingNewline ? eol : ""}`;

  if (measureUtf8BytesBounded(next, MAX_TRANSFORM_BYTES) > MAX_TRANSFORM_BYTES) {
    return {
      changed: false,
      content: rawContent,
      message: "Formatted JSON output exceeds 2 MiB local transform limit",
      error: "Formatted JSON output exceeds 2 MiB local transform limit",
    };
  }
  if (next === rawContent) {
    return {
      changed: false,
      content: rawContent,
      message: "JSON keys are already sorted & formatted",
    };
  }
  return {
    changed: true,
    content: next,
    message: "Sorted JSON keys recursively",
  };
}

/**
 * Minifies valid JSON to compact single-line output while preserving UTF-8 BOM,
 * trailing newline state, and enforcing safe depth & 2 MiB UTF-8 caps without throwing.
 */
export function minifyJsonBuffer(rawContent: string): BufferTransformResult {
  if (rawContent.length > MAX_TRANSFORM_BYTES || measureUtf8BytesBounded(rawContent, MAX_TRANSFORM_BYTES) > MAX_TRANSFORM_BYTES) {
    return {
      changed: false,
      content: rawContent,
      message: "File exceeds 2 MiB local transform limit",
      error: "File exceeds 2 MiB local transform limit",
    };
  }
  const hasBom = rawContent.startsWith("\uFEFF");
  const body = hasBom ? rawContent.slice(1) : rawContent;
  if (body.trim().length === 0) {
    return { changed: false, content: rawContent, message: "Buffer is empty" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      changed: false,
      content: rawContent,
      message: `Invalid JSON: ${detail}`,
      error: `Invalid JSON: ${detail}`,
    };
  }

  // Iterative depth guard before JSON.stringify so extreme nesting never triggers stack overflow
  const stack: Array<{ val: unknown; depth: number }> = [{ val: parsed, depth: 0 }];
  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.depth > MAX_JSON_DEPTH) {
      const msg = `JSON nesting exceeds maximum safe depth (${MAX_JSON_DEPTH})`;
      return { changed: false, content: rawContent, message: msg, error: msg };
    }
    if (Array.isArray(frame.val)) {
      for (let i = 0; i < frame.val.length; i += 1) {
        const item = frame.val[i];
        if (item !== null && typeof item === "object") {
          stack.push({ val: item, depth: frame.depth + 1 });
        }
      }
    } else if (frame.val !== null && typeof frame.val === "object") {
      for (const item of Object.values(frame.val as Record<string, unknown>)) {
        if (item !== null && typeof item === "object") {
          stack.push({ val: item, depth: frame.depth + 1 });
        }
      }
    }
  }

  const eol = detectLineEnding(body) === "CRLF" ? "\r\n" : "\n";
  const hasTrailingNewline = body.endsWith("\n") || body.endsWith("\r");
  let compact: string | undefined;
  try {
    compact = JSON.stringify(parsed);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      changed: false,
      content: rawContent,
      message: `Unable to serialize JSON: ${detail}`,
      error: `Unable to serialize JSON: ${detail}`,
    };
  }
  if (typeof compact !== "string") {
    return {
      changed: false,
      content: rawContent,
      message: "Unable to serialize JSON value",
      error: "Unable to serialize JSON value",
    };
  }
  const next = `${hasBom ? "\uFEFF" : ""}${compact}${hasTrailingNewline ? eol : ""}`;
  if (measureUtf8BytesBounded(next, MAX_TRANSFORM_BYTES) > MAX_TRANSFORM_BYTES) {
    return {
      changed: false,
      content: rawContent,
      message: "Minified JSON output exceeds 2 MiB local transform limit",
      error: "Minified JSON output exceeds 2 MiB local transform limit",
    };
  }
  if (next === rawContent) {
    return {
      changed: false,
      content: rawContent,
      message: "JSON is already minified",
    };
  }
  return {
    changed: true,
    content: next,
    message: "Minified JSON buffer",
  };
}
