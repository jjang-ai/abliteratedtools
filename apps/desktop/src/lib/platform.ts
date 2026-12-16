// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return true;
  const plat = navigator.platform || navigator.userAgent || "";
  return /mac|darwin/i.test(plat);
}

/** Formats a primary shortcut using ⌘ on macOS and Ctrl+ on Windows/Linux. */
export function modKey(key: string): string {
  return isMacPlatform() ? `⌘${key}` : `Ctrl+${key}`;
}

/** Formats a Shift+Mod shortcut using ⌘⇧ on macOS and Ctrl+Shift+ on Windows/Linux. */
export function modShiftKey(key: string): string {
  return isMacPlatform() ? `⌘⇧${key}` : `Ctrl+Shift+${key}`;
}
