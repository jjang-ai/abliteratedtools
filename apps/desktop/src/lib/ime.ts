// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { KeyboardEvent as ReactKeyboardEvent } from "react";

/**
 * Returns true while an IME (CJK / Japanese / Korean / Chinese / dead-key) composition session
 * is active so pressing `Enter` or `Escape` confirms/cancels the IME candidate instead of
 * prematurely submitting prompts, forms, or dismissing modals.
 */
export function isImeComposing(
  e:
    | ReactKeyboardEvent<HTMLElement>
    | KeyboardEvent
    | { isComposing?: boolean; keyCode?: number; key?: string; nativeEvent?: { isComposing?: boolean; keyCode?: number } }
): boolean {
  if (!e) return false;
  if ("isComposing" in e && e.isComposing) return true;
  const native = "nativeEvent" in e ? e.nativeEvent : undefined;
  if (native?.isComposing) return true;
  if (e.keyCode === 229 || native?.keyCode === 229) return true;
  if (e.key === "Process") return true;
  return false;
}
