// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { AppSettings, ThemeId } from "@abliterated/contracts";
import { THEMES, buildMonacoTheme } from "@abliterated/theme";
import { contrastRatio, parseCssColor } from "@/lib/contrastAudit";
import {
  SETTINGS_PROFILE_SCHEMA_VERSION,
  exportSanitizedSettingsProfile,
  parseSanitizedSettingsProfile,
  sanitizeAppSettings,
} from "@/lib/settingsProfile";
import { searchSettingsCatalog } from "@/lib/settingsSearch";

const BASE_SETTINGS: AppSettings = {
  themeId: "lyber-obsidian",
  accentIntensity: "standard",
  uiFontSize: 12,
  uiZoom: 100,
  editorFontSize: 12.5,
  editorFontFamily: '"IBM Plex Mono", monospace',
  editorMinimap: false,
  editorWordWrap: false,
  editorStickyScroll: true,
  editorRenderWhitespace: "selection",
  editorBracketPairGuides: true,
  editorTabSize: 2,
  editorInsertSpaces: true,
  autoSaveMode: "off",
  highContrastBorders: false,
  reducedMotion: false,
  alwaysFocusRings: false,
  srVerbosity: "essential",
  proxyHost: "127.0.0.1",
  proxyPort: 8080,
  proxyAutoIntercept: false,
  defaultScrubWorkerEnv: true,
  defaultQuarantineUntrusted: true,
  mandatoryScopeAttestation: true,
  maxAgentRps: 15,
  sandboxMode: "none",
  terminalFontSize: 12,
  terminalVisibleToAgentByDefault: true,
  keybindingOverrides: {},
  customPromptSnippets: [],
};

test("sanitizeAppSettings validates sticky scroll, render whitespace, and bracket pair guides", () => {
  const clean = sanitizeAppSettings(
    {
      editorStickyScroll: false,
      editorRenderWhitespace: "boundary",
      editorBracketPairGuides: false,
    },
    BASE_SETTINGS
  );
  assert.equal(clean.editorStickyScroll, false);
  assert.equal(clean.editorRenderWhitespace, "boundary");
  assert.equal(clean.editorBracketPairGuides, false);

  const rejected = sanitizeAppSettings(
    {
      editorStickyScroll: "yes",
      editorRenderWhitespace: "trailing-malicious",
      editorBracketPairGuides: 1,
    },
    BASE_SETTINGS
  );
  assert.equal(rejected.editorStickyScroll, true);
  assert.equal(rejected.editorRenderWhitespace, "selection");
  assert.equal(rejected.editorBracketPairGuides, true);

  // Back-compat when base omits optional fields
  const legacyBase: AppSettings = { ...BASE_SETTINGS };
  delete legacyBase.editorStickyScroll;
  delete legacyBase.editorRenderWhitespace;
  delete legacyBase.editorBracketPairGuides;
  const fallback = sanitizeAppSettings({}, legacyBase);
  assert.equal(fallback.editorStickyScroll, true);
  assert.equal(fallback.editorRenderWhitespace, "selection");
  assert.equal(fallback.editorBracketPairGuides, true);
});

test("sanitizeAppSettings preserves desktopNotificationsEnabled and sanitizes defaultModelByProvider", () => {
  const updated = sanitizeAppSettings(
    {
      desktopNotificationsEnabled: false,
      defaultModelByProvider: {
        lyber: "cyberseek-1214",
        openai: "  gpt-5  ",
        // invalid provider key and empty/control-char model IDs must be rejected
        ["evil-provider" as never]: "bad-model",
        anthropic: "",
        gemini: "bad\nmodel",
      },
    },
    BASE_SETTINGS
  );
  assert.equal(updated.desktopNotificationsEnabled, false);
  assert.deepEqual(updated.defaultModelByProvider, {
    lyber: "cyberseek-1214",
    openai: "gpt-5",
  });

  // Subsequent unrelated patch must preserve false notification preference and provider defaults
  const patched = sanitizeAppSettings({ uiZoom: 105 }, updated);
  assert.equal(patched.desktopNotificationsEnabled, false);
  assert.deepEqual(patched.defaultModelByProvider, {
    lyber: "cyberseek-1214",
    openai: "gpt-5",
  });
});

test("portable settings profile exports, imports, and rejects invalid whitespace values", () => {
  const custom: AppSettings = {
    ...BASE_SETTINGS,
    editorStickyScroll: false,
    editorRenderWhitespace: "all",
    editorBracketPairGuides: false,
  };
  const json = exportSanitizedSettingsProfile(custom);
  const parsed = parseSanitizedSettingsProfile(json);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  assert.equal(parsed.patch.editorStickyScroll, false);
  assert.equal(parsed.patch.editorRenderWhitespace, "all");
  assert.equal(parsed.patch.editorBracketPairGuides, false);

  const hostile = JSON.stringify({
    schemaVersion: SETTINGS_PROFILE_SCHEMA_VERSION,
    preferences: {
      editorStickyScroll: "true",
      editorRenderWhitespace: "invalid-mode",
      editorBracketPairGuides: false,
      defaultPersona: "nonexistent-persona",
      defaultOrchestrationMode: "invalid-mode",
    },
  });
  const hostileRes = parseSanitizedSettingsProfile(hostile);
  assert.equal(hostileRes.ok, true);
  if (!hostileRes.ok) return;
  assert.equal(hostileRes.patch.editorStickyScroll, undefined);
  assert.equal(hostileRes.patch.editorRenderWhitespace, undefined);
  assert.equal(hostileRes.patch.editorBracketPairGuides, false);
  assert.equal(hostileRes.patch.defaultPersona, undefined);
  assert.equal(hostileRes.patch.defaultOrchestrationMode, undefined);

  const validPersonaProfile = exportSanitizedSettingsProfile({
    ...BASE_SETTINGS,
    defaultPersona: "protocol-auditor",
    defaultOrchestrationMode: "planner-workers",
  });
  const validParsed = parseSanitizedSettingsProfile(validPersonaProfile);
  assert.equal(validParsed.ok, true);
  if (!validParsed.ok) return;
  assert.equal(validParsed.patch.defaultPersona, "protocol-auditor");
  assert.equal(validParsed.patch.defaultOrchestrationMode, "planner-workers");
});

test("settings search discovers new Monaco editor ergonomics preferences", () => {
  for (const query of ["sticky scroll", "whitespace", "bracket pair", "fold"]) {
    const res = searchSettingsCatalog(query);
    assert.ok(
      res.matches.some((m) => m.entry.id === "appearance.editor-behavior"),
      `Expected query "${query}" to match appearance.editor-behavior`
    );
  }
});

test("buildMonacoTheme emits sticky scroll, whitespace, indent & WCAG AA bracket tokens across all 5 themes", () => {
  const requiredKeys = [
    "editorStickyScroll.background",
    "editorStickyScrollHover.background",
    "editorStickyScroll.border",
    "editorStickyScroll.shadow",
    "editorWhitespace.foreground",
    "editorIndentGuide.background1",
    "editorIndentGuide.activeBackground1",
    "editorBracketHighlight.foreground1",
    "editorBracketHighlight.foreground2",
    "editorBracketHighlight.foreground3",
    "editorBracketHighlight.unexpectedBracket.foreground",
    "editorBracketPairGuide.activeBackground1",
    "editorBracketPairGuide.activeBackground2",
    "editorBracketPairGuide.activeBackground3",
  ] as const;

  const fgKeys = [
    "editorBracketHighlight.foreground1",
    "editorBracketHighlight.foreground2",
    "editorBracketHighlight.foreground3",
    "editorBracketHighlight.unexpectedBracket.foreground",
  ] as const;

  for (const tid of Object.keys(THEMES) as ThemeId[]) {
    const theme = buildMonacoTheme(THEMES[tid], { highContrastBorders: false });
    const bg = parseCssColor(theme.colors["editor.background"]);
    assert.ok(bg, `Expected valid editor.background for ${tid}`);
    for (const k of requiredKeys) {
      assert.equal(typeof theme.colors[k], "string", `Missing Monaco token ${k} in ${tid}`);
      assert.ok(
        /^#[0-9A-Fa-f]{6}([0-9A-Fa-f]{2})?$/.test(theme.colors[k]),
        `Invalid hex for ${k} in ${tid}: ${theme.colors[k]}`
      );
    }
    for (const fk of fgKeys) {
      const fg = parseCssColor(theme.colors[fk]);
      assert.ok(fg, `Expected valid color for ${fk} in ${tid}`);
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `Expected ${fk} (${theme.colors[fk]}) on ${tid} (${theme.colors["editor.background"]}) >= 4.5:1, got ${ratio.toFixed(2)}:1`
      );
    }
    // Verify highContrastBorders lifts whitespace opacity
    const hcTheme = buildMonacoTheme(THEMES[tid], { highContrastBorders: true });
    assert.ok(
      hcTheme.colors["editorWhitespace.foreground"] !== theme.colors["editorWhitespace.foreground"],
      `Expected highContrastBorders to increase whitespace visibility in ${tid}`
    );
  }
});

test("sanitizeAppSettings & portable profiles preserve includeBetaUpdates, startup mode, and new agent defaults", () => {
  const clean = sanitizeAppSettings(
    {
      includeBetaUpdates: true,
      defaultStartupMode: "ide",
      defaultZdrEnabled: false,
      defaultAutoCompactEnabled: false,
      defaultAutoCompactThresholdPct: 72,
      defaultPreserveReasoningInHistory: false,
      defaultIncludeStreamUsage: false,
      defaultSendStoreFalse: true,
      sandboxMode: "none",
    },
    BASE_SETTINGS
  );
  assert.equal(clean.includeBetaUpdates, true);
  assert.equal(clean.defaultStartupMode, "ide");
  assert.equal(clean.defaultZdrEnabled, false);
  assert.equal(clean.defaultAutoCompactEnabled, false);
  assert.equal(clean.defaultAutoCompactThresholdPct, 72);
  assert.equal(clean.defaultPreserveReasoningInHistory, false);
  assert.equal(clean.defaultIncludeStreamUsage, false);
  assert.equal(clean.defaultSendStoreFalse, true);
  assert.equal(clean.sandboxMode, "none");

  // Invalid startup mode falls back cleanly to base/default ("remember")
  const fallback = sanitizeAppSettings(
    { defaultStartupMode: "invalid" as unknown as "harness" },
    BASE_SETTINGS
  );
  assert.equal(fallback.defaultStartupMode, "remember");

  // Portable export/import preserves includeBetaUpdates & clears customThemeOverrides when null
  const exported = exportSanitizedSettingsProfile({ ...clean, customThemeOverrides: null });
  const parsed = parseSanitizedSettingsProfile(exported);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.patch.includeBetaUpdates, true);
    assert.equal(parsed.patch.defaultStartupMode, "ide");
    assert.equal(parsed.patch.customThemeOverrides, null);
  }
});

test("sanitizeAppSettings persists valid defaultProvider and rejects bogus provider IDs", () => {
  const withAnthropic = sanitizeAppSettings({ defaultProvider: "anthropic" }, BASE_SETTINGS);
  assert.equal(withAnthropic.defaultProvider, "anthropic");

  const withBogus = sanitizeAppSettings(
    { defaultProvider: "not-a-provider" as unknown as "lyber" },
    BASE_SETTINGS
  );
  assert.equal(withBogus.defaultProvider, "lyber");

  const withModels = sanitizeAppSettings(
    {
      defaultProvider: "openai",
      defaultModelByProvider: {
        openai: "gpt-4o",
        anthropic: "claude-sonnet-4",
      },
    },
    BASE_SETTINGS
  );
  const exported = exportSanitizedSettingsProfile(withModels);
  const imported = parseSanitizedSettingsProfile(exported);
  assert.equal(imported.ok, true);
  if (imported.ok) {
    assert.equal(imported.patch.defaultProvider, "openai");
    assert.deepEqual(imported.patch.defaultModelByProvider, {
      openai: "gpt-4o",
      anthropic: "claude-sonnet-4",
    });
  }
});
