// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export type MarkdownBlock =
  | { kind: "prose"; text: string }
  | { kind: "code"; lang: string; code: string; streaming: boolean };

/**
 * Splits Markdown into alternating prose and fenced-code blocks using a linear-time
 * line-by-line CommonMark-compatible state machine.
 *
 * Unlike closed-fence regexes, an in-progress trailing unclosed fence (common during
 * live LLM token streaming) is emitted directly as `{ kind: "code", streaming: true }`
 * so the UI never flashes raw backticks or suffers a layout jump upon completion.
 */
export function splitMarkdownBlocks(raw: string): MarkdownBlock[] {
  if (!raw) return [];
  const normalized = raw.replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const blocks: MarkdownBlock[] = [];

  let proseLines: string[] = [];
  let inFence = false;
  let fenceChar: "`" | "~" = "`";
  let fenceLen = 3;
  let fenceLang = "";
  let codeLines: string[] = [];

  const flushProse = () => {
    if (proseLines.length > 0) {
      blocks.push({ kind: "prose", text: proseLines.join("\n") });
      proseLines = [];
    }
  };

  for (const line of lines) {
    if (!inFence) {
      const openMatch = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
      if (openMatch) {
        const marker = openMatch[1];
        const info = openMatch[2].trim();
        // CommonMark: backtick fence info strings cannot contain backticks (prevents inline ```code``` false opens)
        const isBacktick = marker[0] === "`";
        if (!isBacktick || !info.includes("`")) {
          flushProse();
          inFence = true;
          fenceChar = isBacktick ? "`" : "~";
          fenceLen = marker.length;
          fenceLang = info;
          codeLines = [];
          continue;
        }
      }
      proseLines.push(line);
    } else {
      const trimmed = line.trim();
      let isClosing = trimmed.length >= fenceLen && trimmed.charCodeAt(0) === fenceChar.charCodeAt(0);
      if (isClosing) {
        const expectedCode = fenceChar.charCodeAt(0);
        for (let k = 1; k < trimmed.length; k += 1) {
          if (trimmed.charCodeAt(k) !== expectedCode) {
            isClosing = false;
            break;
          }
        }
      }
      if (isClosing) {
        blocks.push({
          kind: "code",
          lang: fenceLang,
          code: codeLines.join("\n"),
          streaming: false,
        });
        inFence = false;
        fenceLang = "";
        codeLines = [];
      } else {
        codeLines.push(line);
      }
    }
  }

  if (inFence) {
    blocks.push({
      kind: "code",
      lang: fenceLang,
      code: codeLines.join("\n"),
      streaming: true,
    });
  } else {
    flushProse();
  }

  return blocks;
}

/**
 * Returns true if a trimmed line is a Markdown horizontal rule (`---`, `***`, `___`,
 * optionally with spaces between matching markers). Allocation-free O(N) scan.
 */
export function isHorizontalRuleLine(trimmed: string): boolean {
  let markerCode = 0;
  let count = 0;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code === 32 || code === 9) continue; // space or tab
    if (markerCode === 0) {
      if (code !== 45 && code !== 42 && code !== 95) return false; // '-', '*', '_'
      markerCode = code;
      count = 1;
    } else if (code === markerCode) {
      count += 1;
    } else {
      return false;
    }
  }
  return count >= 3;
}

export type InlineMarkdownToken =
  | { kind: "text"; text: string }
  | { kind: "link"; label: string; target: string }
  | { kind: "bold"; text: string }
  | { kind: "code"; text: string }
  | { kind: "italic"; text: string };

/**
 * Strict worst-case O(N) inline Markdown tokenizer for `[label](target)`, `**bold**`,
 * `` `code` ``, and `*italic*`. Uses monotonic forward search caches so adversarial or
 * malformed LLM outputs (e.g. `"[a](".repeat(50_000)`) never cause quadratic backtracking.
 */
export function tokenizeInlineMarkdown(text: string): InlineMarkdownToken[] {
  if (!text) return [];
  const n = text.length;
  const tokens: InlineMarkdownToken[] = [];
  let textStart = 0;
  let i = 0;

  // Monotonic lookahead caches (each index advances at most once from 0..n -> O(N) total)
  let nextNewline = -2;
  let nextCloseBracket = -2;
  let nextCloseParen = -2;
  let nextBacktick = -2;
  let nextDoubleStar = -2;
  let nextSingleStar = -2;

  const findNext = (cache: number, ch: string, from: number): number => {
    if (cache === -1 || (cache >= from && cache >= 0)) return cache;
    return text.indexOf(ch, from);
  };

  const flushText = (end: number) => {
    if (end > textStart) {
      tokens.push({ kind: "text", text: text.slice(textStart, end) });
    }
  };

  while (i < n) {
    const ch = text.charCodeAt(i);

    // Markdown link: [label](target) with no newlines inside label or target
    if (ch === 91 /* [ */) {
      nextNewline = findNext(nextNewline, "\n", i + 1);
      const lineLimit = nextNewline === -1 ? n : nextNewline;
      nextCloseBracket = findNext(nextCloseBracket, "]", i + 1);
      if (
        nextCloseBracket > i + 1 &&
        nextCloseBracket < lineLimit &&
        nextCloseBracket + 1 < n &&
        text.charCodeAt(nextCloseBracket + 1) === 40 /* ( */
      ) {
        const targetStart = nextCloseBracket + 2;
        nextCloseParen = findNext(nextCloseParen, ")", targetStart);
        if (nextCloseParen > targetStart && nextCloseParen < lineLimit) {
          flushText(i);
          tokens.push({
            kind: "link",
            label: text.slice(i + 1, nextCloseBracket),
            target: text.slice(targetStart, nextCloseParen),
          });
          i = nextCloseParen + 1;
          textStart = i;
          continue;
        }
      }
      i += 1;
      continue;
    }

    // Inline code: `...`
    if (ch === 96 /* ` */) {
      nextBacktick = findNext(nextBacktick, "`", i + 1);
      if (nextBacktick > i + 1) {
        flushText(i);
        tokens.push({ kind: "code", text: text.slice(i + 1, nextBacktick) });
        i = nextBacktick + 1;
        textStart = i;
        continue;
      }
      i += 1;
      continue;
    }

    // Bold **...** or Italic *...*
    if (ch === 42 /* * */) {
      if (i + 1 < n && text.charCodeAt(i + 1) === 42 /* * */) {
        nextDoubleStar = findNext(nextDoubleStar, "**", i + 2);
        if (nextDoubleStar > i + 2) {
          flushText(i);
          tokens.push({ kind: "bold", text: text.slice(i + 2, nextDoubleStar) });
          i = nextDoubleStar + 2;
          textStart = i;
          continue;
        }
        i += 2;
        continue;
      }
      // Italic *...* (opening char cannot be whitespace)
      if (i + 1 < n && !/\s/.test(text[i + 1])) {
        nextSingleStar = findNext(nextSingleStar, "*", i + 1);
        if (nextSingleStar > i + 1) {
          flushText(i);
          tokens.push({ kind: "italic", text: text.slice(i + 1, nextSingleStar) });
          i = nextSingleStar + 1;
          textStart = i;
          continue;
        }
      }
      i += 1;
      continue;
    }

    i += 1;
  }

  flushText(n);
  return tokens;
}

/**
 * Splits a Markdown pipe table row (`| col1 | col2 |`) into trimmed cells while preserving
 * escaped pipes (`\|`) as literal `|` inside cells. Returns null if the line is not a valid pipe row.
 */
export function splitMarkdownTableCells(trimmedLine: string): string[] | null {
  if (!trimmedLine.startsWith("|") || !trimmedLine.endsWith("|") || trimmedLine.length <= 2) {
    return null;
  }
  // Ensure the trailing `|` is not escaped by an odd number of preceding backslashes
  let backslashes = 0;
  for (let k = trimmedLine.length - 2; k >= 0 && trimmedLine.charCodeAt(k) === 92; k -= 1) {
    backslashes += 1;
  }
  if (backslashes % 2 === 1) return null;

  const inner = trimmedLine.slice(1, -1);
  const cells: string[] = [];
  let cur = "";
  for (let i = 0; i < inner.length; i += 1) {
    if (inner.charCodeAt(i) === 92 /* \ */ && i + 1 < inner.length) {
      const next = inner.charCodeAt(i + 1);
      if (next === 124 /* | */) {
        cur += "|";
        i += 1;
        continue;
      }
      if (next === 92 /* \ */) {
        cur += "\\\\";
        i += 1;
        continue;
      }
    }
    if (inner.charCodeAt(i) === 124 /* | */) {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += inner[i];
    }
  }
  cells.push(cur.trim());
  return cells;
}

/**
 * Classifies a line inside a `diff`/`patch` code fence for syntax-tinted rendering.
 */
export function classifyDiffLine(line: string): "add" | "del" | "hunk" | "meta" | "ctx" {
  if (line.startsWith("@@")) return "hunk";
  if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git") || line.startsWith("index ")) {
    return "meta";
  }
  if (line.startsWith("+")) return "add";
  if (line.startsWith("-")) return "del";
  return "ctx";
}
