// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AppSettings, AppUpdateCheckResult } from "@abliterated/contracts";

declare const __APP_VERSION__: string | undefined;

export const APP_VERSION: string =
  typeof __APP_VERSION__ === "string" && __APP_VERSION__.trim().length > 0
    ? __APP_VERSION__.trim()
    : "0.1.0";

export const AUTO_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const SNOOZE_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_SNOOZE_HORIZON_MS = 365 * 24 * 60 * 60 * 1000;

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  pre: (number | string)[] | null;
}

function parseSemver(raw: string): ParsedSemver | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  const stripped = trimmed.startsWith("v") || trimmed.startsWith("V") ? trimmed.slice(1) : trimmed;
  const plusIdx = stripped.indexOf("+");
  const withoutBuild = plusIdx >= 0 ? stripped.slice(0, plusIdx) : stripped;
  if (plusIdx >= 0) {
    const meta = stripped.slice(plusIdx + 1);
    if (!meta || !/^[A-Za-z0-9.-]+$/.test(meta)) return null;
  }
  const dashIdx = withoutBuild.indexOf("-");
  const core = dashIdx >= 0 ? withoutBuild.slice(0, dashIdx) : withoutBuild;
  const preRaw = dashIdx >= 0 ? withoutBuild.slice(dashIdx + 1) : null;
  const parts = core.split(".");
  if (parts.length !== 3) return null;
  const nums: number[] = [];
  for (const seg of parts) {
    if (!/^\d+$/.test(seg) || (seg.length > 1 && seg.startsWith("0"))) return null;
    const n = Number(seg);
    if (!Number.isSafeInteger(n) || n < 0) return null;
    nums.push(n);
  }
  let pre: (number | string)[] | null = null;
  if (preRaw !== null) {
    if (!preRaw) return null;
    const preParts = preRaw.split(".");
    pre = [];
    for (const seg of preParts) {
      if (!seg || !/^[A-Za-z0-9-]+$/.test(seg)) return null;
      if (/^\d+$/.test(seg)) {
        if (seg.length > 1 && seg.startsWith("0")) return null;
        const n = Number(seg);
        if (!Number.isSafeInteger(n)) return null;
        pre.push(n);
      } else {
        pre.push(seg.toLowerCase());
      }
    }
  }
  return { major: nums[0], minor: nums[1], patch: nums[2], pre };
}

export function normalizeSemver(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const p = parseSemver(raw);
  if (!p) return null;
  const core = `${p.major}.${p.minor}.${p.patch}`;
  return p.pre ? `${core}-${p.pre.join(".")}` : core;
}

export function isPrereleaseSemver(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const p = parseSemver(raw);
  return Boolean(p && p.pre && p.pre.length > 0);
}

export function compareSemver(a: string, b: string): -1 | 0 | 1 | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.pre && !pb.pre) return 0;
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre && !pb.pre) return -1;
  const la = pa.pre!;
  const lb = pb.pre!;
  const len = Math.min(la.length, lb.length);
  for (let i = 0; i < len; i++) {
    const ia = la[i];
    const ib = lb[i];
    if (ia === ib) continue;
    if (typeof ia === "number" && typeof ib === "number") {
      return ia > ib ? 1 : -1;
    }
    if (typeof ia === "number") return -1;
    if (typeof ib === "number") return 1;
    return ia > ib ? 1 : -1;
  }
  if (la.length === lb.length) return 0;
  return la.length > lb.length ? 1 : -1;
}

export function sanitizeSkippedVersion(raw: unknown): string | null {
  return normalizeSemver(raw);
}

export function sanitizeUpdateSnoozeUntil(raw: unknown, nowMs = Date.now()): number | null {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) return null;
  const rounded = Math.round(raw);
  const maxAllowed = nowMs + MAX_SNOOZE_HORIZON_MS;
  return rounded > maxAllowed ? maxAllowed : rounded;
}

/**
 * Exact client-side mirror of Rust `update_check::is_safe_update_url`.
 * Permits ONLY official `https://abliterated.tools/...` and
 * `https://github.com/jjang-ai/abliteratedtools/releases/...` URLs with zero userinfo/port/traversal.
 */
export function isAllowedUpdateUrl(raw: string): boolean {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return false;
  if (/[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\s]/.test(trimmed)) {
    return false;
  }
  const rawLower = trimmed.toLowerCase();
  if (
    trimmed.includes("..") ||
    trimmed.includes("\\") ||
    rawLower.includes("%2e") ||
    rawLower.includes("%2f") ||
    rawLower.includes("%5c")
  ) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.port) {
    return false;
  }
  const path = parsed.pathname;
  const pathLower = path.toLowerCase();
  if (
    path.includes("..") ||
    path.includes("\\") ||
    pathLower.includes("%2e") ||
    pathLower.includes("%2f") ||
    pathLower.includes("%5c")
  ) {
    return false;
  }
  if (parsed.hostname === "abliterated.tools" || parsed.hostname === "www.abliterated.tools") {
    return true;
  }
  if (parsed.hostname === "github.com") {
    return (
      path === "/jjang-ai/abliteratedtools/releases" ||
      path.startsWith("/jjang-ai/abliteratedtools/releases/")
    );
  }
  return false;
}

/**
 * Determines whether a silent background update check should fire on launch.
 * Never runs if the user disabled auto-checks or checked within the past 24 hours.
 */
export function shouldRunAutoUpdateCheck(
  settings: Pick<AppSettings, "autoCheckUpdates">,
  lastCheckedAtMs: number | null,
  nowMs = Date.now()
): boolean {
  if (settings.autoCheckUpdates === false) return false;
  if (typeof lastCheckedAtMs === "number" && Number.isFinite(lastCheckedAtMs) && lastCheckedAtMs > 0) {
    if (nowMs - lastCheckedAtMs < AUTO_CHECK_INTERVAL_MS) {
      return false;
    }
  }
  return true;
}

/**
 * Determines whether the calm StatusBar update indicator should be shown.
 * Respects user declines permanently (`skippedUpdateVersion`), 7-day snoozes (`updateSnoozedUntil`),
 * and opted-out auto-checks (`autoCheckUpdates === false`) unless explicitly triggered via manual check.
 */
export function shouldShowUpdateIndicator(
  info: AppUpdateCheckResult | null,
  settings: Pick<AppSettings, "autoCheckUpdates" | "skippedUpdateVersion" | "updateSnoozedUntil">,
  manualReveal: boolean,
  nowMs = Date.now()
): boolean {
  if (!info || !info.updateAvailable || !info.latestVersion) return false;
  if (manualReveal) return true;
  if (settings.autoCheckUpdates === false) return false;
  if (settings.skippedUpdateVersion) {
    const cmp = compareSemver(info.latestVersion, settings.skippedUpdateVersion);
    if (cmp !== null && cmp <= 0) return false;
  }
  if (
    typeof settings.updateSnoozedUntil === "number" &&
    Number.isFinite(settings.updateSnoozedUntil) &&
    nowMs < settings.updateSnoozedUntil
  ) {
    return false;
  }
  return true;
}
