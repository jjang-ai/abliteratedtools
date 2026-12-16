// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export interface ActiveMention {
  /** Inclusive index of the leading '@' character. */
  start: number;
  /** Exclusive end index (typically the current caret position). */
  end: number;
  /** Characters typed after '@' up to the caret. */
  query: string;
}

const VALID_PREFIX_CHARS = /[\s([{]/;

/**
 * Extracts an active inline `@mention` token immediately preceding `cursorPos`.
 * Rejects email addresses (`alice@example.com`) and mid-word `@` tokens by
 * requiring `@` to sit at index 0 or follow whitespace / an opening bracket.
 */
export function extractActiveMention(text: string, cursorPos: number): ActiveMention | null {
  if (!text || cursorPos <= 0) return null;
  const clampedCursor = Math.min(text.length, Math.max(0, cursorPos));
  // Scan backwards from cursor to find the nearest '@' without crossing whitespace (bounded to O(1) <= 81 chars)
  const minIdx = Math.max(0, clampedCursor - 81);
  let i = clampedCursor - 1;
  while (i >= minIdx) {
    const ch = text[i];
    if (ch === "@") {
      if (i > 0 && !VALID_PREFIX_CHARS.test(text[i - 1])) {
        return null;
      }
      const query = text.slice(i + 1, clampedCursor);
      if (query.length > 80) return null;
      return { start: i, end: clampedCursor, query };
    }
    if (/\s/.test(ch) || ch === ")" || ch === "]" || ch === "}" || ch === "," || ch === ";") {
      return null;
    }
    i -= 1;
  }
  return null;
}

/**
 * Strips the matched `@query` span from `text` after attaching a context chip,
 * keeping surrounding prose tidy and returning the updated caret offset.
 */
export function removeMentionToken(
  text: string,
  start: number,
  end: number
): { nextText: string; nextCursor: number } {
  const safeStart = Math.max(0, Math.min(text.length, start));
  const safeEnd = Math.max(safeStart, Math.min(text.length, end));
  const before = text.slice(0, safeStart);
  const after = text.slice(safeEnd);

  // If removing the token leaves double spaces ("check  now"), collapse one space.
  if (before.endsWith(" ") && after.startsWith(" ")) {
    return {
      nextText: before + after.slice(1),
      nextCursor: before.length,
    };
  }
  // If token was at the very start followed by a single leading space ("@foo audit"), trim leading space.
  if (before.length === 0 && after.startsWith(" ")) {
    return {
      nextText: after.slice(1),
      nextCursor: 0,
    };
  }
  return {
    nextText: before + after,
    nextCursor: before.length,
  };
}
