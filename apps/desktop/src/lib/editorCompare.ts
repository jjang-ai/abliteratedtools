// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { WorkbenchTab } from "@abliterated/contracts";
import { pathBasename } from "./pathUtils";

export const MAX_COMPARE_CLIPBOARD_BYTES = 2 * 1024 * 1024; // 2 MiB safety cap

export interface CompareSpec {
  title: string;
  virtualPath: string;
  original: string;
  modified: string;
  language?: string;
  isIdentical: boolean;
}

export type ClipboardReadResult =
  | { ok: true; text: string }
  | { ok: false; reason: string };

/**
 * Deterministic 32-bit FNV-1a short hash (8 lowercase hex chars) to disambiguate virtual diff tab IDs
 * when two compared files share the same basename (e.g., `packages/a/index.ts` vs `packages/b/index.ts`).
 */
function shortHashHex(input: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

function sanitizeVirtualSegment(raw: string, maxLen = 40): string {
  const base = pathBasename(raw || "file")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/\.{2,}/g, ".")
    .replace(/^-+|-+$/g, "");
  if (!base || base === ".") return "file";
  if (base.length <= maxLen) return base;
  // Preserve extension when truncating so Monaco still infers the syntax language cleanly
  const dot = base.lastIndexOf(".");
  if (dot > 0 && dot >= base.length - 12) {
    const ext = base.slice(dot);
    const stemMax = Math.max(1, maxLen - ext.length);
    const stem = base.slice(0, stemMax).replace(/[.-]+$/, "") || "f";
    return `${stem}${ext}`;
  }
  return base.slice(0, maxLen).replace(/[.-]+$/, "") || "file";
}

/**
 * Returns other open editor tabs eligible for side-by-side comparison against `activeTabId`.
 */
export function listComparableEditorTabs(
  openTabs: readonly WorkbenchTab[],
  activeTabId: string | null
): WorkbenchTab[] {
  if (!activeTabId) return [];
  return openTabs.filter((t) => t.kind === "editor" && t.id !== activeTabId);
}

/**
 * Builds a virtual DiffEditor specification comparing Clipboard text (left/original) against
 * an editor buffer (right/modified).
 */
export function buildClipboardCompareSpec(
  targetTab: Pick<WorkbenchTab, "id" | "title" | "filePath" | "content" | "language">,
  clipboardText: string
): CompareSpec {
  const keySource = targetTab.filePath || targetTab.id || targetTab.title;
  const safeName = sanitizeVirtualSegment(targetTab.filePath || targetTab.title, 48);
  const hash = shortHashHex(`clipboard\0${keySource}`);
  const modified = targetTab.content ?? "";
  return {
    title: `Clipboard ↔ ${targetTab.title}`,
    virtualPath: `clipboard-compare-${hash}-${safeName}`,
    original: clipboardText,
    modified,
    language: targetTab.language,
    isIdentical: clipboardText === modified,
  };
}

/**
 * Builds a virtual DiffEditor specification comparing two open editor tabs
 * (`baseTab` on the left/original vs `activeTab` on the right/modified).
 */
export function buildTabCompareSpec(
  baseTab: Pick<WorkbenchTab, "id" | "title" | "filePath" | "content" | "language">,
  activeTab: Pick<WorkbenchTab, "id" | "title" | "filePath" | "content" | "language">
): CompareSpec {
  const baseKey = baseTab.filePath || baseTab.id || baseTab.title;
  const activeKey = activeTab.filePath || activeTab.id || activeTab.title;
  const hash = shortHashHex(`tab\0${baseKey}\0${activeKey}`);
  const safeBase = sanitizeVirtualSegment(baseTab.filePath || baseTab.title, 28);
  const safeActive = sanitizeVirtualSegment(activeTab.filePath || activeTab.title, 36);
  const original = baseTab.content ?? "";
  const modified = activeTab.content ?? "";
  return {
    title: `${baseTab.title} ↔ ${activeTab.title}`,
    virtualPath: `tab-compare-${hash}-${safeBase}-vs-${safeActive}`,
    original,
    modified,
    language: activeTab.language || baseTab.language,
    isIdentical: original === modified,
  };
}

/**
 * Counts UTF-8 byte length without allocating a Uint8Array, stopping early once `limit` is exceeded.
 * Returns `{ bytes, exceeded: true }` if strictly greater than `limit`.
 */
function measureUtf8BytesBounded(str: string, limit: number): { bytes: number; exceeded: boolean } {
  // Every UTF-16 code unit encodes to at least 1 UTF-8 byte, so length > limit guarantees overflow with O(1) work.
  if (str.length > limit) {
    return { bytes: str.length, exceeded: true };
  }
  let bytes = 0;
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
    if (bytes > limit) {
      return { bytes, exceeded: true };
    }
  }
  return { bytes, exceeded: false };
}

/**
 * Safely reads UTF-8 text from the system clipboard with an explicit byte-size safety cap
 * (checked allocation-free before accepting) so multi-megabyte clipboard payloads cannot freeze Monaco's DiffEditor.
 */
export async function readClipboardTextSafe(
  maxBytes = MAX_COMPARE_CLIPBOARD_BYTES
): Promise<ClipboardReadResult> {
  if (typeof navigator === "undefined" || !navigator.clipboard?.readText) {
    return {
      ok: false,
      reason: "Clipboard read access is unavailable in this runtime.",
    };
  }
  try {
    const text = await navigator.clipboard.readText();
    if (typeof text !== "string" || text.length === 0) {
      return {
        ok: false,
        reason: "Clipboard is empty — copy text first to compare with an editor tab.",
      };
    }
    const cap = Number.isFinite(maxBytes) ? Math.max(1, Math.floor(maxBytes)) : MAX_COMPARE_CLIPBOARD_BYTES;
    const measured = measureUtf8BytesBounded(text, cap);
    if (measured.exceeded) {
      const capLabel =
        cap >= 1024 * 1024
          ? `${(cap / (1024 * 1024)).toFixed(cap % (1024 * 1024) === 0 ? 0 : 1)} MiB`
          : `${Math.max(1, Math.ceil(cap / 1024))} KiB`;
      return {
        ok: false,
        reason: `Clipboard payload (>${Math.ceil(measured.bytes / 1024)} KiB) exceeds the ${capLabel} diff safety limit.`,
      };
    }
    return { ok: true, text };
  } catch {
    return {
      ok: false,
      reason: "Clipboard permission denied or clipboard contains non-text content.",
    };
  }
}
