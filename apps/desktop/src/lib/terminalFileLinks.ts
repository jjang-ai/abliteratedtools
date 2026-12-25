// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { normalizePathDedupKey } from "./agentSecurity";
import { parseFileReferenceToken } from "./chatFileLinks";
import { pathBasename, relativeToRoot, resolvePathWithinWorkspaceOrMounts } from "./pathUtils";

export const MAX_TERM_LINK_LINE_CHARS = 2048;
export const MAX_TERM_LINKS_PER_LINE = 16;
export const MAX_TERM_MULTILINE_SCAN_CHARS = 32_768;

export interface TerminalFileLinkSpan {
  /** 0-based inclusive UTF-16 offset within the scanned line */
  startIndex: number;
  /** 0-based exclusive UTF-16 offset within the scanned line */
  endIndex: number;
  /** Exact matched slice `lineText.slice(startIndex, endIndex)` */
  rawText: string;
  /** Workspace-confined absolute/normalized target path */
  confinedPath: string;
  /** Forward-slash workspace-relative path */
  relativePath: string;
  /** 1-based target line number (defaults to 1 when omitted) */
  line: number;
  /** 1-based target column number (defaults to 1 when omitted) */
  column: number;
  /** True if the link explicitly specified a line number */
  hasExplicitLine: boolean;
  /** Compact UI label, e.g. `src/app.ts:42:9` or `Cargo.toml` */
  displayLabel: string;
}

const EXACT_MANIFEST_NAMES = new Set([
  "dockerfile",
  "makefile",
  "cargo.toml",
  "cargo.lock",
  "package.json",
  "tsconfig.json",
  "vite.config.ts",
  "readme.md",
  "license",
  ".gitignore",
  ".abliteratedignore",
  ".abliteratedrules",
  ".env.example",
]);

const LEADING_DELIMS = new Set(["(", "[", "{", '"', "'", "`", "<"]);
const TRAILING_PUNCT = new Set([":", ";", ",", ".", "]", "}", '"', "'", "`", ">"]);

/**
 * Strips 7-bit & 8-bit ANSI CSI, OSC, DCS/SOS/PM/APC, and 2-byte Fe escape sequences line-by-line
 * (including unterminated OSC/DCS sequences to EOL without crossing `\r\n`) so colored compiler/test
 * output yields clean `file:line:col` tokens without swallowing subsequent lines.
 */
export function stripAnsiSequences(raw: string): string {
  if (!raw || !/[\x1b\x90\x98\x9b\x9d\x9e\x9f]/.test(raw)) return raw;
  return raw
    .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, "")
    .replace(/(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c|$)/gm, "")
    .replace(/(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c\r\n]*(?:\x1b\\|\x9c|$)/gm, "")
    .replace(/\x1b[@-Z\\-_]/g, "");
}

function isSafeCandidatePath(rawPath: string): boolean {
  if (
    !rawPath ||
    /[\x00-\x1f\x7f-\x9f<>|"'`*?\t]/.test(rawPath) ||
    /^(?:\\\\[?.]\\|\/\/[?.]\/)/.test(rawPath)
  ) {
    return false;
  }
  const segs = rawPath.replace(/\\/g, "/").split("/").filter(Boolean);
  if (segs.length === 0) return false;
  return !segs.some(
    (seg) =>
      seg === ".." ||
      seg.trim() === ".." ||
      (seg !== "." && (seg.endsWith(" ") || seg.endsWith(".")))
  );
}

function normalizeRelPosix(workspaceRoot: string, confinedPath: string): string {
  return relativeToRoot(workspaceRoot, confinedPath)
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

function isExactManifestBasename(rawPath: string): boolean {
  const fwd = rawPath.replace(/\\/g, "/");
  const idx = fwd.lastIndexOf("/");
  const base = (idx >= 0 ? fwd.slice(idx + 1) : fwd).toLowerCase();
  return EXACT_MANIFEST_NAMES.has(base);
}

function buildResolvedLink(
  workspaceRoot: string,
  canonicalWorkspaceRoot: string | null | undefined,
  candidatePath: string,
  rawLine: number | undefined,
  rawColumn: number | undefined,
  startIndex: number,
  endIndex: number,
  lineText: string,
  mountedFolders?: readonly { path: string; writable?: boolean }[]
): TerminalFileLinkSpan | null {
  if (!isSafeCandidatePath(candidatePath)) return null;
  const confinedPath = resolvePathWithinWorkspaceOrMounts(
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders ?? [],
    candidatePath
  );
  if (!confinedPath) return null;
  let relativePath = normalizeRelPosix(workspaceRoot, confinedPath);
  if (!relativePath || relativePath === "." || relativePath === ".." || relativePath.startsWith("../")) {
    const matchedMount = (mountedFolders ?? []).find((m) => {
      const mr = normalizeRelPosix(m.path, confinedPath);
      return mr && mr !== "." && !mr.startsWith("../");
    });
    if (matchedMount) {
      const mRel = normalizeRelPosix(matchedMount.path, confinedPath);
      relativePath = `${pathBasename(matchedMount.path)}/${mRel}`;
    } else {
      return null;
    }
  }

  const hasExplicitLine = typeof rawLine === "number" && Number.isFinite(rawLine) && rawLine >= 1;
  const line = hasExplicitLine ? Math.min(1_000_000, Math.trunc(rawLine!)) : 1;
  const column =
    typeof rawColumn === "number" && Number.isFinite(rawColumn) && rawColumn >= 1
      ? Math.min(10_000, Math.trunc(rawColumn))
      : 1;
  const displayLabel = hasExplicitLine
    ? column > 1
      ? `${relativePath}:${line}:${column}`
      : `${relativePath}:${line}`
    : relativePath;

  return {
    startIndex,
    endIndex,
    rawText: lineText.slice(startIndex, endIndex),
    confinedPath,
    relativePath,
    line,
    column,
    hasExplicitLine,
    displayLabel,
  };
}

/**
 * Extracts workspace-confined `file:line(:col)` spans from a single terminal buffer line.
 * Supports Rust/Cargo/Clippy/Go/ESLint/ripgrep (`path:line:col`), TypeScript/MSBuild (`path(line,col)`),
 * V8/Node stack frames (`(path:line:col)` and `(file:///path:line:col)`), and Python tracebacks
 * (`File "path.py", line N`).
 */
export function extractTerminalFileLinks(
  lineText: string,
  workspaceRoot: string,
  canonicalWorkspaceRoot?: string | null,
  mountedFolders?: readonly { path: string; writable?: boolean }[]
): TerminalFileLinkSpan[] {
  if (!lineText || !workspaceRoot.trim()) return [];
  const bounded =
    lineText.length > MAX_TERM_LINK_LINE_CHARS
      ? lineText.slice(0, MAX_TERM_LINK_LINE_CHARS)
      : lineText;

  const links: TerminalFileLinkSpan[] = [];
  const claimedRanges: Array<[number, number]> = [];

  // 1. Python traceback lines: `File "path/to/file.py", line 88`
  const pyRe = /\bFile\s+(["'])([^"'\r\n]{1,320})\1,\s*line\s+(\d{1,7})\b/g;
  let pyMatch: RegExpExecArray | null;
  while ((pyMatch = pyRe.exec(bounded)) !== null && links.length < MAX_TERM_LINKS_PER_LINE) {
    const rawPath = pyMatch[2].trim();
    const lineNum = Number.parseInt(pyMatch[3], 10);
    if (!rawPath || !Number.isFinite(lineNum) || lineNum < 1) continue;

    let candidatePath: string | null = null;
    if (/^file:\/\//i.test(rawPath)) {
      const parsedUri = parseFileReferenceToken(`${rawPath}:${lineNum}`);
      if (parsedUri) candidatePath = parsedUri.path;
    } else {
      // Allow single spaces inside quoted filesystem segments while blocking control chars, colons/schemes, ADS, and Win32 `.. ` / `.. .` tricks
      const syntaxProbe = rawPath.replace(/ /g, "_");
      const parsed = parseFileReferenceToken(`${syntaxProbe}:${lineNum}`);
      const hasUnsafePyPath =
        !parsed ||
        !isSafeCandidatePath(rawPath) ||
        rawPath.startsWith("-") ||
        rawPath.endsWith("/") ||
        rawPath.endsWith("\\") ||
        rawPath.indexOf(":", 2) !== -1 ||
        (rawPath.includes(":") && !/^[A-Za-z]:[\\/]/.test(rawPath));
      if (!hasUnsafePyPath) {
        candidatePath = rawPath.replace(/^(?:\.[\\/])+/, "");
      }
    }
    if (!candidatePath) continue;

    const startIndex = pyMatch.index;
    const endIndex = pyMatch.index + pyMatch[0].length;
    const resolved = buildResolvedLink(
      workspaceRoot,
      canonicalWorkspaceRoot,
      candidatePath,
      lineNum,
      1,
      startIndex,
      endIndex,
      bounded,
      mountedFolders
    );
    if (resolved) {
      links.push(resolved);
      claimedRanges.push([startIndex, endIndex]);
    }
  }

  // 2. Linear single-pass whitespace-delimited token scanner (zero ReDoS risk)
  const tokRe = /\S+/g;
  let tokMatch: RegExpExecArray | null;
  while ((tokMatch = tokRe.exec(bounded)) !== null && links.length < MAX_TERM_LINKS_PER_LINE) {
    let start = tokMatch.index;
    let end = start + tokMatch[0].length;
    if (claimedRanges.some(([cs, ce]) => start < ce && end > cs)) {
      continue;
    }

    // Strip leading wrapper delimiters: `(`, `[`, `"`, `'`, `` ` ``, `<`
    while (start < end && LEADING_DELIMS.has(bounded[start])) {
      start += 1;
    }

    // Strip trailing punctuation (`:`, `,`, `;`, `.`, `]`, quotes) and unmatched trailing `)`
    while (end > start) {
      const ch = bounded[end - 1];
      if (TRAILING_PUNCT.has(ch)) {
        end -= 1;
        continue;
      }
      if (ch === ")") {
        const slice = bounded.slice(start, end);
        // Preserve `(line,col)` / `(line)` suffix for TypeScript / MSBuild diagnostics
        if (/\(\d{1,7}(?:,\d{1,5})?\)$/.test(slice)) {
          break;
        }
        end -= 1;
        continue;
      }
      break;
    }

    if (end - start < 3 || end - start > 320) continue;
    const rawSlice = bounded.slice(start, end);

    // Check for TypeScript / MSBuild `path/file.tsx(302,11)` syntax
    let probeToken = rawSlice;
    let parenLine: number | undefined;
    let parenCol: number | undefined;
    const tsMatch = /^(.+)\((\d{1,7})(?:,(\d{1,5}))?\)$/.exec(rawSlice);
    if (tsMatch) {
      const l = Number.parseInt(tsMatch[2], 10);
      const c = tsMatch[3] ? Number.parseInt(tsMatch[3], 10) : undefined;
      if (Number.isFinite(l) && l >= 1) {
        parenLine = l;
        if (c !== undefined && Number.isFinite(c) && c >= 1) parenCol = c;
        probeToken = `${tsMatch[1]}:${l}${parenCol ? `:${parenCol}` : ""}`;
      }
    }

    // Bare `filename.ext:line(:col)` (e.g. `app.ts:19`) otherwise trips RFC-3986 scheme regex `^[A-Za-z][A-Za-z0-9+.-]+:`
    // because `.` is legal in URI scheme names; prefixing `./` lets `parseFileReferenceToken` validate the extension & line
    // while still rejecting non-file hosts like `localhost:8080` or `127.0.0.1:8080`.
    const normalizedProbe =
      !probeToken.includes("/") &&
      !probeToken.includes("\\") &&
      /^[A-Za-z0-9_.-]+:\d{1,7}(?:(?::\d{1,5})|(?:-\d{1,7}))?$/.test(probeToken)
        ? `./${probeToken}`
        : probeToken;

    const parsed = parseFileReferenceToken(normalizedProbe);
    if (!parsed) continue;

    const effLine = parenLine ?? parsed.line;
    const effCol = parenCol ?? parsed.column;
    const hasPathSep = parsed.path.includes("/") || parsed.path.includes("\\");
    // Avoid noisy false positives on bare prose words like `node.js` or `error.log` when lacking `/` and `:line`
    if (effLine === undefined && !hasPathSep && !isExactManifestBasename(parsed.path)) {
      continue;
    }

    const resolved = buildResolvedLink(
      workspaceRoot,
      canonicalWorkspaceRoot,
      parsed.path,
      effLine,
      effCol,
      start,
      end,
      bounded,
      mountedFolders
    );
    if (resolved) {
      links.push(resolved);
    }
  }

  links.sort((a, b) => a.startIndex - b.startIndex);
  return links;
}

/**
 * Extracts deduplicated workspace-confined `file:line(:col)` links across multi-line terminal
 * scrollback or ANSI-colored tool output previews.
 */
export function extractUniqueOutputFileLinks(
  multiLineText: string,
  workspaceRoot: string,
  opts?: {
    maxLinks?: number;
    direction?: "top-down" | "bottom-up";
    canonicalWorkspaceRoot?: string | null;
    mountedFolders?: readonly { path: string; writable?: boolean }[];
  }
): TerminalFileLinkSpan[] {
  if (!multiLineText || !workspaceRoot.trim()) return [];
  const maxLinks = Math.max(1, Math.min(50, opts?.maxLinks ?? 10));
  const direction = opts?.direction ?? "top-down";
  const canonicalRoot = opts?.canonicalWorkspaceRoot ?? null;
  const mountedFolders = opts?.mountedFolders;

  const bounded =
    multiLineText.length > MAX_TERM_MULTILINE_SCAN_CHARS
      ? direction === "bottom-up"
        ? multiLineText.slice(multiLineText.length - MAX_TERM_MULTILINE_SCAN_CHARS)
        : multiLineText.slice(0, MAX_TERM_MULTILINE_SCAN_CHARS)
      : multiLineText;

  const clean = stripAnsiSequences(bounded);
  const lines = clean.split(/\r?\n/);
  const seen = new Set<string>();
  const out: TerminalFileLinkSpan[] = [];

  const visitLine = (line: string) => {
    if (!line.trim() || out.length >= maxLinks) return;
    const spans = extractTerminalFileLinks(line, workspaceRoot, canonicalRoot, mountedFolders);
    for (const sp of spans) {
      const key = `${normalizePathDedupKey(sp.confinedPath)}:${sp.line}:${sp.column}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(sp);
      if (out.length >= maxLinks) break;
    }
  };

  if (direction === "bottom-up") {
    for (let i = lines.length - 1; i >= 0 && out.length < maxLinks; i -= 1) {
      visitLine(lines[i]);
    }
  } else {
    for (let i = 0; i < lines.length && out.length < maxLinks; i += 1) {
      visitLine(lines[i]);
    }
  }

  return out;
}

export interface MinimalTerminalCell {
  getChars(): string;
  getWidth(): number;
}

export interface MinimalTerminalLine {
  readonly isWrapped: boolean;
  readonly length: number;
  getCell(x: number, cell?: MinimalTerminalCell): MinimalTerminalCell | undefined;
}

export interface MinimalTerminalBuffer {
  readonly length: number;
  getLine(y: number): MinimalTerminalLine | undefined;
  getNullCell(): MinimalTerminalCell;
}

export interface MappedTerminalBufferLink {
  span: TerminalFileLinkSpan;
  range: {
    start: { x: number; y: number };
    end: { x: number; y: number };
  };
}

/**
 * Reconstructs a logical xterm.js line across up to 8 wrapped physical rows (clamped to `cols`
 * after terminal resizes) and maps each detected workspace file link to exact 1-based xterm
 * cell coordinates — preserving exact column offsets across wide CJK / emoji glyphs and wraps.
 */
export function mapLogicalTerminalRowLinks(
  buf: MinimalTerminalBuffer,
  bufferLineNumber: number,
  cols: number,
  workspaceRoot: string,
  canonicalWorkspaceRoot?: string | null,
  mountedFolders?: readonly { path: string; writable?: boolean }[]
): MappedTerminalBufferLink[] {
  const targetRow0 = bufferLineNumber - 1;
  if (targetRow0 < 0 || targetRow0 >= buf.length || !workspaceRoot.trim()) {
    return [];
  }

  let startRow = targetRow0;
  while (startRow > 0 && targetRow0 - startRow < 7 && buf.getLine(startRow)?.isWrapped) {
    startRow -= 1;
  }
  let endRow = targetRow0;
  while (endRow + 1 < buf.length && endRow - startRow < 7 && buf.getLine(endRow + 1)?.isWrapped) {
    endRow += 1;
  }

  const scratch = buf.getNullCell();
  let text = "";
  const cellY: number[] = [];
  const cellXStart: number[] = [];
  const cellXEnd: number[] = [];

  for (let row = startRow; row <= endRow && text.length < MAX_TERM_LINK_LINE_CHARS; row += 1) {
    const line = buf.getLine(row);
    if (!line) continue;
    const maxCol = cols > 0 ? Math.min(line.length, cols) : line.length;
    for (let col = 0; col < maxCol && text.length < MAX_TERM_LINK_LINE_CHARS; col += 1) {
      const cell = line.getCell(col, scratch);
      if (!cell) break;
      const w = cell.getWidth();
      if (w === 0) continue;
      const chars = cell.getChars() || " ";
      const y1 = row + 1;
      const x1 = col + 1;
      const x2 = col + w;
      text += chars;
      for (let k = 0; k < chars.length; k += 1) {
        cellY.push(y1);
        cellXStart.push(x1);
        cellXEnd.push(x2);
      }
    }
  }

  const trimmed = text.replace(/ +$/, "");
  if (!trimmed) return [];

  const spans = extractTerminalFileLinks(trimmed, workspaceRoot, canonicalWorkspaceRoot, mountedFolders);
  if (spans.length === 0) return [];

  const out: MappedTerminalBufferLink[] = [];
  for (const span of spans) {
    if (span.endIndex <= span.startIndex || span.endIndex > cellY.length) continue;
    const sIdx = span.startIndex;
    const eIdx = span.endIndex - 1;
    const range = {
      start: { x: cellXStart[sIdx], y: cellY[sIdx] },
      end: { x: cellXEnd[eIdx], y: cellY[eIdx] },
    };
    if (range.start.y <= bufferLineNumber && range.end.y >= bufferLineNumber) {
      out.push({ span, range });
    }
  }
  return out;
}
