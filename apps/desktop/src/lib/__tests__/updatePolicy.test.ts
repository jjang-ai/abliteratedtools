// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  AUTO_CHECK_INTERVAL_MS,
  SNOOZE_DURATION_MS,
  compareSemver,
  isAllowedUpdateUrl,
  normalizeSemver,
  sanitizeSkippedVersion,
  sanitizeUpdateSnoozeUntil,
  shouldRunAutoUpdateCheck,
  shouldShowUpdateIndicator,
} from "../updatePolicy";
import type { AppUpdateCheckResult } from "@abliterated/contracts";

function makeUpdate(latestVersion: string, updateAvailable = true): AppUpdateCheckResult {
  return {
    currentVersion: "0.1.0",
    latestVersion,
    updateAvailable,
    releaseUrl: "https://abliterated.tools/#download",
    downloadUrl: "https://abliterated.tools/downloads/abliterated.tools-0.2.0-arm64.dmg",
    releaseNotes: "New features",
    publishedAt: "2026-12-20",
    sha256: null,
    source: "manifest",
    checkedAt: "2026-12-20T00:00:00Z",
    error: null,
  };
}

test("compareSemver and normalizeSemver match SemVer 2.0.0 strictly", () => {
  assert.equal(normalizeSemver("v0.2.0+build.7"), "0.2.0");
  assert.equal(normalizeSemver("bad-ver"), null);
  assert.equal(compareSemver("0.2.0", "0.1.0"), 1);
  assert.equal(compareSemver("0.10.0", "0.2.0"), 1);
  assert.equal(compareSemver("0.2.0", "0.2.0-rc.1"), 1);
  assert.equal(compareSemver("0.2.0-rc.2", "0.2.0-rc.1"), 1);
  assert.equal(compareSemver("0.1.0", "0.1.0"), 0);
  assert.equal(compareSemver("0.1.0", "0.2.0"), -1);
  assert.equal(compareSemver("01.0.0", "0.1.0"), null);
  assert.equal(compareSemver("0.2.0-01", "0.1.0"), null);
  assert.equal(compareSemver("invalid", "0.1.0"), null);
});

test("shouldRunAutoUpdateCheck respects opt-out and 24h throttle", () => {
  const now = 1_800_000_000_000;
  assert.equal(shouldRunAutoUpdateCheck({ autoCheckUpdates: false }, null, now), false);
  assert.equal(shouldRunAutoUpdateCheck({ autoCheckUpdates: true }, null, now), true);
  assert.equal(shouldRunAutoUpdateCheck({ autoCheckUpdates: true }, now - 60_000, now), false);
  assert.equal(
    shouldRunAutoUpdateCheck({ autoCheckUpdates: true }, now - AUTO_CHECK_INTERVAL_MS - 1, now),
    true
  );
});

test("shouldShowUpdateIndicator honors permanent version skip, 7-day snooze, and auto-check opt-out", () => {
  const now = 1_800_000_000_000;
  const v020 = makeUpdate("0.2.0");
  const v030 = makeUpdate("0.3.0");

  // Default: shows calmly for newer version
  assert.equal(
    shouldShowUpdateIndicator(v020, { autoCheckUpdates: true, skippedUpdateVersion: null, updateSnoozedUntil: null }, false, now),
    true
  );

  // Skipped 0.2.0: stays completely silent for 0.2.0 across restarts, but alerts for 0.3.0
  assert.equal(
    shouldShowUpdateIndicator(v020, { autoCheckUpdates: true, skippedUpdateVersion: "0.2.0", updateSnoozedUntil: null }, false, now),
    false
  );
  assert.equal(
    shouldShowUpdateIndicator(v030, { autoCheckUpdates: true, skippedUpdateVersion: "0.2.0", updateSnoozedUntil: null }, false, now),
    true
  );

  // Snoozed for 7 days: silent until snooze expires
  assert.equal(
    shouldShowUpdateIndicator(v020, { autoCheckUpdates: true, skippedUpdateVersion: null, updateSnoozedUntil: now + SNOOZE_DURATION_MS }, false, now),
    false
  );
  assert.equal(
    shouldShowUpdateIndicator(v020, { autoCheckUpdates: true, skippedUpdateVersion: null, updateSnoozedUntil: now - 1000 }, false, now),
    true
  );

  // Auto-checks disabled: silent passively, visible only when user explicitly runs manual check
  assert.equal(
    shouldShowUpdateIndicator(v020, { autoCheckUpdates: false, skippedUpdateVersion: null, updateSnoozedUntil: null }, false, now),
    false
  );
  assert.equal(
    shouldShowUpdateIndicator(v020, { autoCheckUpdates: false, skippedUpdateVersion: null, updateSnoozedUntil: null }, true, now),
    true
  );
});

test("update preference sanitizers reject invalid versions and runaway timestamps", () => {
  const now = 1_800_000_000_000;
  assert.equal(sanitizeSkippedVersion("v1.2.3"), "1.2.3");
  assert.equal(sanitizeSkippedVersion("<script>"), null);
  assert.equal(sanitizeUpdateSnoozeUntil(NaN, now), null);
  assert.equal(sanitizeUpdateSnoozeUntil(-5, now), null);
  const clamped = sanitizeUpdateSnoozeUntil(now + 10_000 * 86_400_000, now);
  assert.ok(clamped !== null && clamped <= now + 365 * 86_400_000);
});

test("isAllowedUpdateUrl permits only official abliterated.tools and release URLs", () => {
  assert.equal(isAllowedUpdateUrl("https://abliterated.tools/#download"), true);
  assert.equal(isAllowedUpdateUrl("https://abliterated.tools/downloads/abliterated.tools-0.2.0-arm64.dmg"), true);
  assert.equal(isAllowedUpdateUrl("https://github.com/jjang-ai/abliteratedtools/releases/tag/v0.2.0"), true);
  assert.equal(isAllowedUpdateUrl("http://abliterated.tools/#download"), false);
  assert.equal(isAllowedUpdateUrl("https://github.com/other/repo/releases/latest"), false);
  assert.equal(isAllowedUpdateUrl("https://github.com/jjang-ai/abliteratedtools/releases/../../evil"), false);
  assert.equal(isAllowedUpdateUrl("https://abliterated.tools/downloads/../../x"), false);
  assert.equal(isAllowedUpdateUrl("https://github.com/jjang-ai/abliteratedtools/releases/tag/../latest"), false);
  assert.equal(isAllowedUpdateUrl("https://user@abliterated.tools/"), false);
  assert.equal(isAllowedUpdateUrl("javascript:alert(1)"), false);
});
