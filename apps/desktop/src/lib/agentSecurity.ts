// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { ContextChip } from "@abliterated/contracts";
import { stripWindowsVerbatimPrefix } from "./pathUtils";

export const MAX_THINKING_TOKEN_BUDGET = 1_000_000;
export const MAX_TOP_K = 10_000;
export const MAX_COST_MICRO_USDC = 1_000_000_000_000;

export function clampThinkingTokenBudget(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return null;
  return Math.min(MAX_THINKING_TOKEN_BUDGET, Math.floor(value));
}

export function clampTopK(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 1) return null;
  return Math.min(MAX_TOP_K, Math.floor(value));
}

export function clampMaxCostMicroUsdc(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return null;
  return Math.min(MAX_COST_MICRO_USDC, Math.floor(value));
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

function escapeQuarantineAttr(raw: string): string {
  return safeSliceUtf16(
    raw
      .replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
      .replace(/&/g, "&amp;")
      .replace(/"/g, "&quot;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .trim(),
    120
  );
}

function escapeQuarantineCloseTags(raw: string): string {
  return raw.replace(/<\s*(\/?)\s*untrusted_target_data/gi, "&lt;$1untrusted_target_data");
}

/**
 * Formats attached ContextChips into a single `contextSummary` string.
 * Truncates each payload BEFORE quarantine wrapping and neutralizes any embedded
 * `</untrusted_target_data` closing tags so truncation can never shear a delimiter
 * and untrusted diffs/selections/HTTP payloads cannot break out of quarantine.
 */
export function buildQuarantinedContextSummary(
  chips: readonly ContextChip[],
  quarantine: boolean,
  maxPerChipChars = 6000
): string | undefined {
  if (chips.length === 0) return undefined;
  const safeLimit = Number.isFinite(maxPerChipChars) && maxPerChipChars > 0 ? Math.floor(maxPerChipChars) : 6000;
  const parts: string[] = [];

  for (const c of chips) {
    const cleanLabel = c.label.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
    const cleanDetail = c.detail.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
    const rawPayload = typeof c.payload === "string" && c.payload.length > 0 ? c.payload : "";
    // Collapsed large user pastes (`paste:*`) carry explicit user-pasted content up to 48KB;
    // preserve their full bounded payload instead of truncating at the 6KB default chip budget.
    const chipLimit = c.id.startsWith("paste:") ? Math.max(safeLimit, 48_000) : safeLimit;
    const clippedPayload =
      rawPayload.length > chipLimit
        ? `${safeSliceUtf16(rawPayload, chipLimit)}\n[truncated from ${rawPayload.length} chars]`
        : rawPayload;

    const rawBody = clippedPayload
      ? `[${cleanLabel}] ${cleanDetail}\n${clippedPayload}`
      : `[${cleanLabel}] ${cleanDetail}`;

    if (quarantine) {
      const safeSource = escapeQuarantineAttr(`chip:${c.kind}:${cleanLabel}`);
      const safeBody = escapeQuarantineCloseTags(rawBody);
      parts.push(
        `<untrusted_target_data source="${safeSource}">\n${safeBody}\n</untrusted_target_data>`
      );
    } else {
      parts.push(rawBody);
    }
  }

  return parts.join("\n\n");
}

function sanitizeProxyHost(rawHost: string): string {
  const candidate = (typeof rawHost === "string" ? rawHost : "").trim().replace(/^\[|\]$/g, "");
  if (!candidate || candidate.length > 253) return "127.0.0.1";
  if (candidate.includes(":")) {
    // Valid IPv6 literal requires at least two colons and hex/colon/dot chars only (rejects host:port smuggling)
    if (candidate.split(":").length >= 3 && /^[0-9A-Fa-f:.]+$/.test(candidate)) {
      return candidate;
    }
    return "127.0.0.1";
  }
  if (/^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(candidate) && !candidate.includes("..")) {
    return candidate;
  }
  return "127.0.0.1";
}

/**
 * Builds a valid HTTP proxy URL for shell exports, validating host strictly against
 * shell/URL authority injection and bracketing IPv6 literals (e.g. `http://[::1]:8080`).
 */
export function formatProxyUrlForShell(host: string, port: number): string {
  const cleanHost = sanitizeProxyHost(host);
  const safePort = Number.isFinite(port) && port >= 1 && port <= 65535 ? Math.floor(port) : 8080;
  const formattedHost = cleanHost.includes(":") ? `[${cleanHost}]` : cleanHost;
  return `http://${formattedHost}:${safePort}`;
}

/**
 * Compares the live bound proxy address (e.g. `127.0.0.1:8080` or `[::1]:8080`) against configured
 * `(host, port)` settings while normalizing IPv6 brackets and `localhost` loopback resolution.
 */
export function isProxyAddrDiverged(
  activeAddr: string | null | undefined,
  configuredHost: string,
  configuredPort: number
): boolean {
  if (!activeAddr || !activeAddr.trim()) return false;
  const trimmed = activeAddr.trim();
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon <= 0) return false;
  const boundHost = trimmed.slice(0, lastColon).replace(/^\[|\]$/g, "").toLowerCase();
  const boundPort = Number(trimmed.slice(lastColon + 1));
  const safePort = Number.isFinite(configuredPort) && configuredPort >= 1 && configuredPort <= 65535
    ? Math.floor(configuredPort)
    : 8080;
  if (!Number.isFinite(boundPort) || boundPort !== safePort) {
    return true;
  }
  const cleanCfg = sanitizeProxyHost(configuredHost).replace(/^\[|\]$/g, "").toLowerCase();
  if (boundHost === cleanCfg) return false;
  if (cleanCfg === "localhost" && (boundHost === "127.0.0.1" || boundHost === "::1")) {
    return false;
  }
  return true;
}

/**
 * Quote-aware CLI argument splitter preserving quoted paths with spaces (`--dir "/path/My Project"`).
 */
export function parseShellArgsQuoteAware(raw: string): string[] {
  const args: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let tokenStarted = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        cur += ch;
      }
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        const next = raw[i + 1];
        if (next === '"' || next === "\\" || next === "$" || next === "`") {
          cur += next;
          i += 1;
        } else {
          cur += ch;
        }
      } else if (ch === '"') {
        inDouble = false;
      } else {
        cur += ch;
      }
      continue;
    }
    if (/\s/.test(ch)) {
      if (tokenStarted) {
        args.push(cur);
        cur = "";
        tokenStarted = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      tokenStarted = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      tokenStarted = true;
      continue;
    }
    if (ch === "\\" && i + 1 < raw.length && /[\s"'\\]/.test(raw[i + 1])) {
      cur += raw[i + 1];
      i += 1;
      tokenStarted = true;
      continue;
    }
    cur += ch;
    tokenStarted = true;
  }

  if (tokenStarted) {
    args.push(cur);
  }
  return args;
}

/**
 * Formats an argv array back into a shell-quoted string that round-trips losslessly
 * through `parseShellArgsQuoteAware` (preserving spaces, quotes, backslashes, and empty tokens).
 */
export function formatShellArgsQuoteAware(args: string[]): string {
  return args
    .map((arg) => {
      if (arg.length === 0) return '""';
      if (!/[\s"'\\$`]/.test(arg)) return arg;
      const escaped = arg.replace(/([\\"$`])/g, "\\$1");
      return `"${escaped}"`;
    })
    .join(" ");
}

/**
 * Writes text to the system clipboard and returns `true` only if the write actually succeeded.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator === "undefined" || typeof navigator.clipboard?.writeText !== "function") {
    return false;
  }
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * Sanitizes inline Markdown metadata (headings, bullets, tool summaries) against
 * CR/LF line-break injection, control characters, and inline backtick/link breakouts.
 */
export function sanitizeMarkdownInline(raw: string): string {
  return raw
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/`/g, "'")
    .trim();
}

/**
 * Sanitizes Markdown table cells against pipe, bracket, backtick, HTML, and CR/LF injection.
 */
export function sanitizeMarkdownTableCell(raw: string): string {
  return raw
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

/**
 * Normalizes a file path into a stable cross-platform deduplication key
 * (strips Windows verbatim prefix, normalizes slashes, folds drive/UNC paths case-insensitively).
 */
export function normalizePathDedupKey(rawPath: string): string {
  const fwd = stripWindowsVerbatimPrefix(rawPath.trim()).replace(/\\/g, "/");
  const stripped = fwd.length > 1 && !/^[A-Za-z]:\/$/.test(fwd) ? fwd.replace(/\/+$/, "") : fwd;
  const isWin = /^[A-Za-z]:(\/|$)/.test(stripped) || stripped.startsWith("//");
  return isWin ? stripped.toLowerCase() : stripped;
}
