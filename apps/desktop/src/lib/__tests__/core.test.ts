// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { THEMES, buildMonacoTheme, buildXtermTheme, resolveAccentIntensityTokens } from "@abliterated/theme";
import {
  PROVIDER_PRESETS,
  type AgentThread,
  type AppSettings,
  type IntentNode,
  type SwarmSession,
  type ThemeId,
} from "@abliterated/contracts";
import {
  ancestorDirsWithinRoot,
  joinPath,
  pathBasename,
  relativeToRoot,
  resolvePathWithinRoot,
  stripWindowsVerbatimPrefix,
} from "../pathUtils";
import {
  DEFAULT_KEYBINDINGS,
  eventMatchesChord,
  findKeybindingConflicts,
  findReservedChordConflict,
  formatChordForDisplay,
  normalizeChord,
  sanitizeKeybindingOverrides,
} from "../keybindings";
import { SUPPORTED_LANGUAGES, TRANSLATIONS, type I18nKey } from "../i18n";
import { isMacPlatform } from "../platform";
import {
  extractBearerJwt,
  formatAsCurl,
  formatAsJsFetch,
  formatAsPythonRequests,
  parseHeadersText,
} from "../httpExport";
import {
  computeThreadTelemetry,
  formatTokenCount,
  sortThreadsPinnedFirst,
} from "../agentTelemetry";
import { SETTINGS_SEARCH_CATALOG, searchSettingsCatalog } from "../settingsSearch";
import { formatBytes, parseFileReferenceToken } from "../chatFileLinks";
import {
  buildDiagnosticsSnapshotJson,
  computeWorkbenchTelemetry,
  defaultCvssForSeverity,
} from "../workbenchTelemetry";
import {
  clampRequestedMaxTokens,
  computeContextHealth,
  estimateThreadTokens,
  selectHistoryForBudget,
  shouldAutoCompact,
} from "../contextBudget";
import { fuzzyScore } from "../fuzzyMatch";
import {
  computeGraphBounds,
  exportGraphToJson,
  exportGraphToMermaid,
  layoutIntentGraph,
  wouldCreateCycle,
} from "../graphLayout";
import {
  buildBoundedSynthesisPrompt,
  computeSwarmContextStats,
  exportSwarmToMarkdown,
} from "../swarmHarness";
import { computeCvss31, parseCvss31Vector } from "../cvss31";
import { computeSastFileHotspots, countBySeverity, csvSafeCell } from "../analyticsData";
import {
  exportSanitizedSettingsProfile,
  parseSanitizedSettingsProfile,
  sanitizeAppSettings,
} from "../settingsProfile";
import {
  MAX_CUSTOM_SNIPPETS,
  normalizeSlashCmd,
  sanitizeCustomPromptSnippets,
  validateCustomSnippetDraft,
} from "../promptSnippets";
import {
  extractDocumentSymbols,
  filterDocumentSymbols,
  findActiveSymbolAtLine,
} from "../symbolOutline";
import {
  contrastRatio,
  formatCssColor,
  parseCssColor,
  wcagGrade,
} from "../contrastAudit";

test("pathUtils handles POSIX and Windows separators and ancestor traversal", () => {
  assert.equal(pathBasename("/Users/operator/repo/src/main.ts"), "main.ts");
  assert.equal(pathBasename("C:\\Users\\operator\\repo\\"), "repo");
  assert.equal(joinPath("/Users/operator/repo", "src", "app.ts"), "/Users/operator/repo/src/app.ts");
  assert.equal(joinPath("C:\\repo", "src", "app.ts"), "C:\\repo\\src\\app.ts");
  assert.equal(relativeToRoot("/Users/operator/repo", "/Users/operator/repo/src/a.ts"), "src/a.ts");
  assert.equal(relativeToRoot("C:\\repo\\", "C:\\repo\\src\\a.ts"), "src\\a.ts");
  assert.deepEqual(
    ancestorDirsWithinRoot("/repo", "/repo/apps/desktop/src/App.tsx"),
    ["/repo", "/repo/apps", "/repo/apps/desktop", "/repo/apps/desktop/src"]
  );
  assert.deepEqual(
    ancestorDirsWithinRoot("C:\\repo", "C:\\repo\\src\\main.ts"),
    ["C:\\repo", "C:\\repo\\src"]
  );
  assert.deepEqual(
    ancestorDirsWithinRoot("C:\\repo", "c:/repo/src/nested/app.ts"),
    ["C:\\repo", "C:\\repo\\src", "C:\\repo\\src\\nested"]
  );
  assert.deepEqual(ancestorDirsWithinRoot("/repo", "/other/src/main.ts"), []);
  assert.deepEqual(ancestorDirsWithinRoot("/repo", "/repo-evil/main.ts"), []);
});

test("keybindings normalize chords, sanitize overrides, and have zero default collisions", () => {
  assert.equal(normalizeChord("cmd+shift+o"), "Mod+Shift+O");
  assert.equal(normalizeChord("Ctrl+Alt+t"), "Mod+Alt+T");
  assert.equal(normalizeChord("Mod++"), "Mod+=");
  assert.equal(normalizeChord("K"), "");

  // Ensure every built-in default chord is unique
  const defaultConflicts = findKeybindingConflicts({});
  assert.equal(Object.keys(defaultConflicts).length, 0);

  const sanitized = sanitizeKeybindingOverrides({
    commandPalette: "cmd+j",
    openSettings: "Mod+,", // equals default -> stripped
    unknownAction: "Mod+Z", // unknown -> stripped
    zoomIn: "not-a-chord", // invalid -> stripped
  });
  assert.deepEqual(sanitized, { commandPalette: "Mod+J" });

  const conflicts = findKeybindingConflicts({ openSettings: "Mod+K" });
  assert.deepEqual(conflicts.openSettings, ["commandPalette"]);
  assert.deepEqual(conflicts.commandPalette, ["openSettings"]);
});

test("settingsProfile roundtrips safely, strips secrets, and blocks CSS font injection", () => {
  const sample: AppSettings = {
    themeId: "lyber-obsidian",
    accentIntensity: "standard",
    uiFontSize: 12,
    uiZoom: 110,
    editorFontSize: 13,
    editorFontFamily: '"IBM Plex Mono", monospace',
    editorMinimap: true,
    editorWordWrap: true,
    editorTabSize: 4,
    editorInsertSpaces: false,
    autoSaveMode: "afterDelay",
    highContrastBorders: false,
    reducedMotion: false,
    alwaysFocusRings: true,
    srVerbosity: "off",
    proxyHost: "127.0.0.1",
    proxyPort: 8080,
    proxyAutoIntercept: true,
    defaultScrubWorkerEnv: false,
    defaultQuarantineUntrusted: false,
    mandatoryScopeAttestation: false,
    maxAgentRps: 99,
    sandboxMode: "none",
    terminalFontSize: 12,
    terminalVisibleToAgentByDefault: true,
    keybindingOverrides: { goToSymbol: "Mod+Shift+J" },
    customPromptSnippets: [
      { id: "s1", cmd: "/review-pr", label: "PR Review", prompt: "Review active git diff." },
    ],
  };

  const exported = exportSanitizedSettingsProfile(sample);
  assert.equal(exported.includes("proxyHost"), false);
  assert.equal(exported.includes("mandatoryScopeAttestation"), false);

  const parsed = parseSanitizedSettingsProfile(exported);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.patch.uiZoom, 110);
    assert.equal(parsed.patch.editorTabSize, 4);
    assert.equal(parsed.patch.editorInsertSpaces, false);
    assert.equal(parsed.patch.autoSaveMode, "afterDelay");
    assert.equal(parsed.patch.srVerbosity, "off");
    assert.deepEqual(parsed.patch.keybindingOverrides, { goToSymbol: "Mod+Shift+J" });
    assert.equal(parsed.patch.customPromptSnippets?.length, 1);
    assert.equal(parsed.patch.customPromptSnippets?.[0].cmd, "/review-pr");
  }

  // Malicious font injection & out-of-range zoom clamping
  const malicious = JSON.stringify({
    schemaVersion: 1,
    preferences: {
      uiZoom: 999,
      editorFontFamily: 'monospace; url(https://evil.example/x); /*comment*/',
      apiKey: "sk-should-be-ignored",
    },
  });
  const malRes = parseSanitizedSettingsProfile(malicious);
  assert.equal(malRes.ok, true);
  if (malRes.ok) {
    assert.equal(malRes.patch.uiZoom, 130);
    assert.equal(malRes.patch.editorFontFamily?.includes(";"), false);
    assert.equal(malRes.patch.editorFontFamily?.includes("("), false);
    assert.equal("apiKey" in malRes.patch, false);
  }

  // Oversized payload rejection
  const huge = " ".repeat(70 * 1024);
  const hugeRes = parseSanitizedSettingsProfile(huge);
  assert.equal(hugeRes.ok, false);

  // sanitizeAppSettings clamps & hardens raw storage/runtime mutations
  const hardened = sanitizeAppSettings(
    {
      themeId: "unknown-theme",
      uiFontSize: Number.NaN,
      uiZoom: 500,
      editorFontSize: -4,
      editorFontFamily: 'JetBrains Mono; background: url(evil)',
      proxyHost: "0.0.0.0",
      proxyPort: 99999,
      maxAgentRps: 0,
      sandboxMode: "arbitrary",
      mandatoryScopeAttestation: "false",
      terminalFontSize: Infinity,
    },
    { ...sample, mandatoryScopeAttestation: true }
  );
  assert.equal(hardened.themeId, sample.themeId);
  assert.equal(hardened.uiFontSize, sample.uiFontSize);
  assert.equal(hardened.uiZoom, 130);
  assert.equal(hardened.editorFontSize, 10);
  assert.equal(hardened.editorFontFamily.includes(";"), false);
  assert.equal(hardened.proxyHost, "127.0.0.1");
  assert.equal(hardened.proxyPort, 65535);
  assert.equal(hardened.maxAgentRps, 1);
  assert.equal(hardened.sandboxMode, sample.sandboxMode);
  assert.equal(hardened.mandatoryScopeAttestation, true);
  assert.equal(hardened.terminalFontSize, sample.terminalFontSize);

  // null, empty string, and booleans must NOT coerce to 0/1 and clamp to min
  const coerced = sanitizeAppSettings(
    {
      proxyPort: null,
      uiFontSize: "",
      maxAgentRps: false,
      uiZoom: true,
      editorFontSize: [],
    },
    sample
  );
  assert.equal(coerced.proxyPort, sample.proxyPort);
  assert.equal(coerced.uiFontSize, sample.uiFontSize);
  assert.equal(coerced.maxAgentRps, sample.maxAgentRps);
  assert.equal(coerced.uiZoom, sample.uiZoom);
  assert.equal(coerced.editorFontSize, sample.editorFontSize);
});

test("promptSnippets blocks built-ins, internal directives, duplicates, and enforces limits", () => {
  assert.equal(normalizeSlashCmd("  ///My Review! "), "/my-review");
  assert.equal(normalizeSlashCmd("///"), "");

  const reserved = validateCustomSnippetDraft(
    { cmd: "/compact", label: "Override", prompt: "Hi" },
    []
  );
  assert.equal(reserved.ok, false);

  const reservedSbom = validateCustomSnippetDraft(
    { cmd: "/sbom", label: "Override SBOM", prompt: "Hi" },
    []
  );
  assert.equal(reservedSbom.ok, false);

  const directive = validateCustomSnippetDraft(
    { cmd: "/sneaky", label: "Sneaky", prompt: "__SWITCH_SWARM__" },
    []
  );
  assert.equal(directive.ok, false);

  const valid = validateCustomSnippetDraft(
    { cmd: "rust-tests", label: "Rust Tests", prompt: "Write unit tests for active crate." },
    []
  );
  assert.equal(valid.ok, true);
  if (valid.ok) {
    assert.equal(valid.cmd, "/rust-tests");
  }

  const sanitized = sanitizeCustomPromptSnippets([
    { id: "1", cmd: "/audit", label: "Reserved", prompt: "Should drop" },
    { id: "2", cmd: "/ok-cmd", label: "First", prompt: "Keep me" },
    { id: "3", cmd: "/ok-cmd", label: "Dup", prompt: "Drop dup" },
    { id: "4", cmd: "/bad-dir", label: "Dir", prompt: "__NEW_THREAD__" },
    null,
    "invalid",
  ]);
  assert.equal(sanitized.length, 1);
  assert.equal(sanitized[0].cmd, "/ok-cmd");

  // Cap enforcement
  const many = Array.from({ length: MAX_CUSTOM_SNIPPETS + 10 }, (_, i) => ({
    id: `s-${i}`,
    cmd: `/cmd-${i}`,
    label: `Cmd ${i}`,
    prompt: `Prompt ${i}`,
  }));
  assert.equal(sanitizeCustomPromptSnippets(many).length, MAX_CUSTOM_SNIPPETS);
});

test("symbolOutline extracts symbols across languages and honors distinct Markdown fences", () => {
  const tsSample = [
    "export interface UserConfig {",
    "  id: string;",
    "}",
    "export async function loadUser(id: string) {",
    "  return id;",
    "}",
    "const Dashboard: React.FC = () => null;",
  ].join("\n");
  const tsSyms = extractDocumentSymbols(tsSample, "typescript", "user.tsx");
  assert.deepEqual(
    tsSyms.map((s) => `${s.kind}:${s.name}:${s.lineNumber}`),
    ["interface:UserConfig:1", "function:loadUser:4", "function:Dashboard:7"]
  );
  assert.equal(findActiveSymbolAtLine(tsSyms, 5)?.name, "loadUser");
  assert.equal(filterDocumentSymbols(tsSyms, "dash").length, 1);

  const rsSample = [
    "pub struct Engine;",
    "impl Engine {",
    "  pub async fn run(&self) {}",
    "}",
  ].join("\n");
  const rsSyms = extractDocumentSymbols(rsSample, "rust", "engine.rs");
  assert.deepEqual(
    rsSyms.map((s) => `${s.kind}:${s.name}`),
    ["struct:Engine", "impl:Engine", "function:run"]
  );

  // Markdown: ~~~ inside ``` fence must NOT close the ``` fence
  const mdSample = [
    "# Top Heading",
    "```bash",
    "~~~",
    "# Not A Heading Inside Backtick Fence",
    "```",
    "## Real Section ##",
  ].join("\n");
  const mdSyms = extractDocumentSymbols(mdSample, "markdown", "README.md");
  assert.deepEqual(
    mdSyms.map((s) => `${s.name}:${s.detail}`),
    ["Top Heading:H1", "Real Section:H2"]
  );
});

test("contrastAudit strictly validates CSS colors and verifies all 5 built-in themes pass WCAG AA+", () => {
  // Reject malformed / injection inputs
  for (const bad of [
    "#1;2;3",
    "#123z",
    "#1234567z",
    "rgba(1, 2, 3, 0.5.9)",
    "rgb(1,2,3); color: red",
    "expression(alert(1))",
    `#${"a".repeat(80)}`,
  ]) {
    assert.equal(parseCssColor(bad), null, `Expected rejection for ${bad}`);
  }

  const gold = parseCssColor("#e8c547");
  assert.ok(gold);
  assert.equal(formatCssColor(gold), "#E8C547");

  const semi = parseCssColor("rgba(232, 197, 71, 0.5)");
  assert.ok(semi);
  assert.equal(formatCssColor(semi), "rgba(232, 197, 71, 0.5)");

  // Automated 5-theme WCAG 2.1 AA+ contrast regression gate across all 11 semantic pairs
  const pairs: Array<[keyof (typeof THEMES)["lyber-obsidian"]["tokens"], keyof (typeof THEMES)["lyber-obsidian"]["tokens"], number]> = [
    ["inkPrimary", "bgCanvas", 4.5],
    ["inkSecondary", "bgSurface", 4.5],
    ["inkMuted", "bgSurface", 4.5],
    ["accentGold", "bgCanvas", 4.5],
    ["accentInk", "accentGold", 4.5],
    ["sevCritical", "bgSurface", 4.5],
    ["sevHigh", "bgSurface", 4.5],
    ["sevMedium", "bgSurface", 4.5],
    ["sevLow", "bgSurface", 4.5],
    ["sevOk", "bgSurface", 4.5],
    ["agentThink", "bgSurface", 4.5],
  ];

  for (const themeId of Object.keys(THEMES) as ThemeId[]) {
    const palette = THEMES[themeId];
    const t = palette.tokens;
    for (const [fgKey, bgKey, minTarget] of pairs) {
      const fg = parseCssColor(t[fgKey]);
      const bg = parseCssColor(t[bgKey]);
      assert.ok(fg && bg, `Failed parsing ${themeId}.${fgKey}/${bgKey}`);
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= minTarget,
        `${themeId}: ${fgKey}/${bgKey} ratio ${ratio.toFixed(2)} < ${minTarget} (${wcagGrade(ratio)})`
      );
    }

    // Monaco syntax.comment must meet WCAG AA (4.5:1) against bgCanvas across all 5 themes
    const commentFg = parseCssColor(`#${palette.syntax.comment}`);
    const canvasBg = parseCssColor(t.bgCanvas);
    assert.ok(commentFg && canvasBg, `Failed parsing ${themeId}.syntax.comment`);
    const commentRatio = contrastRatio(commentFg, canvasBg);
    assert.ok(
      commentRatio >= 4.5,
      `${themeId}: syntax.comment/bgCanvas ratio ${commentRatio.toFixed(2)} < 4.5 (${wcagGrade(commentRatio)})`
    );

    // Selected dropdown sublabel (inkSecondary) must meet WCAG AA (4.5:1) on accentGoldWash across all 3 accent intensities
    const secFg = parseCssColor(t.inkSecondary);
    const elevBg = parseCssColor(t.bgElevated);
    assert.ok(secFg && elevBg);
    for (const intensity of ["subtle", "standard", "vivid"] as const) {
      const resolved = resolveAccentIntensityTokens(palette, intensity);
      const wash = parseCssColor(resolved.accentGoldWash);
      assert.ok(wash);
      const blendedBg = {
        r: Math.round(wash.r * wash.a + elevBg.r * (1 - wash.a)),
        g: Math.round(wash.g * wash.a + elevBg.g * (1 - wash.a)),
        b: Math.round(wash.b * wash.a + elevBg.b * (1 - wash.a)),
        a: 1,
      };
      const subRatio = contrastRatio(secFg, blendedBg);
      assert.ok(
        subRatio >= 4.5,
        `${themeId} (${intensity}): inkSecondary/accentGoldWash ratio ${subRatio.toFixed(2)} < 4.5`
      );
    }

    // sevCritical interactive states (danger menu 14% tint, 12% badge/banner tint, and bgHover cards) must meet WCAG AA (4.5:1)
    const critFg = parseCssColor(t.sevCritical);
    const hoverBg = parseCssColor(t.bgHover);
    assert.ok(critFg && hoverBg);
    for (const [label, mixBg] of [
      [
        "14% elevated tint",
        {
          r: Math.round(critFg.r * 0.14 + elevBg.r * 0.86),
          g: Math.round(critFg.g * 0.14 + elevBg.g * 0.86),
          b: Math.round(critFg.b * 0.14 + elevBg.b * 0.86),
          a: 1,
        },
      ],
      [
        "12% elevated tint",
        {
          r: Math.round(critFg.r * 0.12 + elevBg.r * 0.88),
          g: Math.round(critFg.g * 0.12 + elevBg.g * 0.88),
          b: Math.round(critFg.b * 0.12 + elevBg.b * 0.88),
          a: 1,
        },
      ],
      ["bgHover", hoverBg],
    ] as const) {
      const critRatio = contrastRatio(critFg, mixBg);
      assert.ok(
        critRatio >= 4.5,
        `${themeId}: sevCritical on ${label} ratio ${critRatio.toFixed(2)} < 4.5 (${wcagGrade(critRatio)})`
      );
    }

    // Monaco defineTheme colors must be strict #RRGGBB/#RRGGBBAA (never rgba(...))
    // with function/operator syntax rules, diff/find/widget colors, and xterm accentIntensity scaling
    for (const intensity of ["subtle", "standard", "vivid"] as const) {
      const monacoDef = buildMonacoTheme(palette, {
        accentIntensity: intensity,
        highContrastBorders: intensity === "vivid",
      });
      for (const [tokenKey, hexVal] of Object.entries(monacoDef.colors)) {
        assert.ok(
          /^#[0-9A-F]{6}([0-9A-F]{2})?$/.test(hexVal),
          `${themeId} (${intensity}): invalid Monaco color ${tokenKey}=${hexVal}`
        );
      }
      assert.ok(monacoDef.rules.some((r) => r.token === "function" && r.foreground === palette.syntax.func));
      assert.ok(monacoDef.rules.some((r) => r.token === "operator" && r.foreground === palette.syntax.operator));
      assert.ok(monacoDef.colors["diffEditor.insertedTextBackground"]);
      assert.ok(monacoDef.colors["editor.findMatchBackground"]);

      const xtermDef = buildXtermTheme(palette, intensity);
      const selParsed = parseCssColor(xtermDef.selectionBackground);
      assert.ok(selParsed && selParsed.a >= 0.1, `${themeId} (${intensity}): xterm selection must stay visible`);
      if (palette.appearance === "light") {
        assert.equal(xtermDef.black, "#1E222B");
        assert.equal(xtermDef.white, "#374151");
        assert.equal(xtermDef.brightWhite, "#111827");
      }
    }
    const selSubtle = parseCssColor(buildXtermTheme(palette, "subtle").selectionBackground);
    const selStandard = parseCssColor(buildXtermTheme(palette, "standard").selectionBackground);
    const selVivid = parseCssColor(buildXtermTheme(palette, "vivid").selectionBackground);
    assert.ok(selSubtle && selStandard && selVivid);
    assert.ok(selSubtle.a < selStandard.a && selStandard.a <= selVivid.a);
  }
});

test("keybindings expose openWorkspace/saveAllFiles, avoid Mod+Shift+P proxy clash, format Backspace glyph, and detect reserved chords", () => {
  assert.deepEqual(findKeybindingConflicts({}), {});
  assert.equal(DEFAULT_KEYBINDINGS.find((k) => k.id === "openWorkspace")?.defaultChord, "Mod+O");
  assert.equal(DEFAULT_KEYBINDINGS.find((k) => k.id === "saveAllFiles")?.defaultChord, "Mod+Alt+S");
  assert.equal(DEFAULT_KEYBINDINGS.find((k) => k.id === "toggleLocalProxy")?.defaultChord, "Mod+Alt+Shift+P");
  assert.equal(findReservedChordConflict("Mod+1"), "Tab Jump (1–9)");
  assert.equal(findReservedChordConflict("Mod+Shift+P"), "Command Palette (>)");
  assert.equal(findReservedChordConflict("Mod+Alt+Shift+P"), null);

  const stopGlyph = formatChordForDisplay("Mod+Shift+Backspace");
  if (isMacPlatform()) {
    assert.ok(stopGlyph.includes("⌫"), `Expected macOS Backspace glyph in '${stopGlyph}'`);
  } else {
    assert.ok(stopGlyph.includes("Bksp"), `Expected Win/Linux Bksp label in '${stopGlyph}'`);
  }
});

test("all 6 UI languages define non-empty translations for every I18nKey", () => {
  const keys = Object.keys(TRANSLATIONS.en) as I18nKey[];
  assert.ok(keys.includes("nav.workspaces"));
  assert.ok(keys.includes("workspaces.heading"));
  assert.ok(keys.includes("harness.openFullIde"));
  assert.ok(keys.includes("harness.backToMission"));
  assert.ok(keys.includes("drawer.auditLog"));
  for (const lang of SUPPORTED_LANGUAGES) {
    const table = TRANSLATIONS[lang];
    assert.ok(table, `Missing translation table for ${lang}`);
    for (const key of keys) {
      assert.ok(
        typeof table[key] === "string" && table[key].trim().length > 0,
        `Missing or empty translation for ${lang}.${key}`
      );
    }
  }
});

test("DEFAULT_KEYBINDINGS includes goToSymbol and bracket tab cycling chords", () => {
  const sym = DEFAULT_KEYBINDINGS.find((k) => k.id === "goToSymbol");
  assert.ok(sym);
  assert.equal(sym.defaultChord, "Mod+Shift+O");
  assert.equal(normalizeChord("cmd+shift+]"), "Mod+Shift+]");
  assert.equal(normalizeChord("ctrl+shift+["), "Mod+Shift+[");
  assert.equal(normalizeChord("mod+shift+backspace"), "Mod+Shift+Backspace");
  assert.equal(normalizeChord("cmd+delete"), "Mod+Delete");
  assert.equal(normalizeChord("ctrl+enter"), "Mod+Enter");

  const mac = isMacPlatform();
  const fakeBracketEvent = {
    metaKey: mac,
    ctrlKey: !mac,
    altKey: false,
    shiftKey: true,
    key: "}",
    code: "BracketRight",
  } as KeyboardEvent;
  assert.equal(eventMatchesChord(fakeBracketEvent, "Mod+Shift+]"), true);

  if (mac) {
    // Verify macOS strictly does NOT hijack Ctrl+Shift+] (PTY signal safety)
    const ctrlOnly = { ...fakeBracketEvent, metaKey: false, ctrlKey: true } as KeyboardEvent;
    assert.equal(eventMatchesChord(ctrlOnly, "Mod+Shift+]"), false);
  }
});

test("httpExport parses headers, escapes cURL single quotes, formats fetch/python, and extracts Bearer JWT", () => {
  const parsed = parseHeadersText("Content-Type: application/json\nAuthorization: Bearer eyJabc.eyJdef.sig123\n");
  assert.equal(parsed["Content-Type"], "application/json");
  assert.equal(extractBearerJwt(parsed), "eyJabc.eyJdef.sig123");

  const curl = formatAsCurl("POST", "https://example.local/api", { "X-Note": "it's ok" }, '{"a":1}');
  assert.ok(curl.includes("it'\\''s ok"));
  assert.ok(curl.includes("-X 'POST'"));

  const py = formatAsPythonRequests("GET", "https://example.local/api", { Accept: "*/*" });
  assert.ok(py.includes("allow_redirects=False"));

  const jsGet = formatAsJsFetch("GET", "https://example.local/api", {}, "ignored-body");
  assert.equal(jsGet.includes("ignored-body"), false);
});

test("agentTelemetry computes turns, tokens, tool calls, avg reasoning, and pinned-first sorting", () => {
  const tel = computeThreadTelemetry({
    contextTokens: 500,
    messages: [
      { id: "1", role: "user", timestamp: "10:00", content: "hi" },
      {
        id: "2",
        role: "assistant",
        timestamp: "10:01",
        content: "hello",
        tokensUsed: 1200,
        cachedTokens: 400,
        ttftMs: 500,
        tokensPerSec: 40.0,
        reasoningDurationSec: 1.5,
        toolCalls: [{ id: "tc1", toolName: "read_file", summary: "ok", status: "success" }],
      },
      {
        id: "3",
        role: "assistant",
        timestamp: "10:02",
        content: "done",
        tokensUsed: 800,
        cachedTokens: 200,
        ttftMs: 300,
        tokensPerSec: 60.0,
        reasoningDurationSec: 2.5,
      },
    ],
  });
  assert.deepEqual(tel, {
    turns: 2,
    totalTokens: 2000,
    toolCallsCount: 1,
    avgReasoningSec: 2.0,
    avgTtftMs: 400,
    avgTokPerSec: 50.0,
    totalPromptTokens: 0,
    totalCachedTokens: 600,
    cacheHitPct: null,
  });

  const cachedTel = computeThreadTelemetry({
    contextTokens: 1000,
    messages: [
      {
        id: "m1",
        role: "assistant",
        timestamp: "10:00",
        content: "ok",
        promptTokens: 1000,
        cachedTokens: 750,
        tokensUsed: 1200,
      },
    ],
  });
  assert.equal(cachedTel.totalPromptTokens, 1000);
  assert.equal(cachedTel.cacheHitPct, 75);
  assert.equal(formatTokenCount(2000), "2.0kt");
  assert.equal(formatTokenCount(1_500_000), "1.5Mt");
  assert.equal(formatTokenCount(0), "0t");

  const sorted = sortThreadsPinnedFirst([
    { id: "a", pinned: false },
    { id: "b", pinned: true },
    { id: "c" },
    { id: "d", pinned: true },
  ]);
  assert.deepEqual(
    sorted.map((x) => x.id),
    ["b", "d", "a", "c"]
  );
});

test("fuzzyScore ranks camelCase & basename matches above scattered subsequences and powers symbol filtering", () => {
  assert.equal(fuzzyScore("", "anything"), 0);
  assert.equal(fuzzyScore("xyz", "CenterWorkbench.tsx"), null);

  const cwCenter = fuzzyScore("cw", "apps/desktop/src/features/workbench/CenterWorkbench.tsx");
  const cwScattered = fuzzyScore("cw", "apps/desktop/src/components/ui/widget.tsx");
  const cwMidword = fuzzyScore("cw", "apps/desktop/src/features/workbench/accountview.tsx");
  assert.ok(cwCenter !== null && cwScattered !== null && cwMidword !== null);
  assert.ok(cwCenter > cwScattered, `Expected basename camelCase (${cwCenter}) > cross-dir scattered (${cwScattered})`);
  assert.ok(cwCenter > cwMidword, `Expected basename camelCase (${cwCenter}) > mid-word match (${cwMidword})`);

  const spSettings = fuzzyScore("sp", "apps/desktop/src/features/settings/SettingsPage.tsx");
  const spOther = fuzzyScore("sp", "apps/desktop/src/styles/app.css");
  assert.ok(spSettings !== null && spOther !== null);
  assert.ok(spSettings > spOther);

  const syms = extractDocumentSymbols(
    "export function handleGotoLineSubmit() {}\nexport function handleHighGainTimer() {}\n",
    "typescript",
    "test.ts"
  );
  const filtered = filterDocumentSymbols(syms, "hgls");
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].name, "handleGotoLineSubmit");
});

test("PROVIDER_PRESETS defaults to Lyber.ai with zero hardcoded model IDs and clean theme IDs", () => {
  assert.deepEqual(
    PROVIDER_PRESETS.map((p) => p.id),
    ["lyber", "anthropic", "openai", "gemini", "deepseek", "openrouter", "ollama", "lmstudio", "custom"]
  );
  assert.equal(PROVIDER_PRESETS[0].baseUrl, "https://api.lyber.ai/v1");

  for (const preset of PROVIDER_PRESETS) {
    assert.equal(preset.defaultModel, "", `Expected empty defaultModel for ${preset.id}`);
    assert.equal(preset.models.length, 0, `Expected zero hardcoded models for ${preset.id}`);
  }

  const themeKeys = Object.keys(THEMES);
  assert.deepEqual(themeKeys, [
    "carbon-obsidian",
    "carbon-polar",
    "carbon-oled",
    "lyber-obsidian",
    "lyber-oled",
  ]);
  assert.equal(THEMES["carbon-obsidian"].name, "Carbon Obsidian");
  assert.equal(THEMES["carbon-polar"].name, "Carbon Polar");
  assert.equal(THEMES["lyber-obsidian"].name, "Lyber Obsidian");
});

test("contextBudget clamps output tokens, selects full budget-fitting history, and triggers auto-compact", () => {
  // Clamp against discovered maxOutputTokens AND remaining context headroom
  assert.equal(clampRequestedMaxTokens(65536, 8192, 131072, 12000), 8192);
  assert.equal(clampRequestedMaxTokens(16384, 32768, 32000, 28000), 3488);
  assert.equal(clampRequestedMaxTokens(16384, 32768, 32000, 31900), 256);

  // History selection retains >14 turns when model context window permits (no silent 14-turn drop!)
  const msgs = Array.from({ length: 30 }, (_, i) => ({
    id: `m-${i}`,
    role: (i % 2 === 0 ? "user" : "assistant") as "user" | "assistant",
    timestamp: "10:00",
    content: `Turn ${i}: concise architectural check and note.`,
  }));
  const retainedAll = selectHistoryForBudget(msgs, 131072, 8192, 500);
  assert.equal(retainedAll.length, 30);

  // Under a tight context window, keeps newest turns that fit cleanly
  const largeMsgs = Array.from({ length: 12 }, (_, i) => ({
    id: `big-${i}`,
    role: (i % 2 === 0 ? "user" : "assistant") as "user" | "assistant",
    timestamp: "10:00",
    content: "A".repeat(4000),
  }));
  const retainedTight = selectHistoryForBudget(largeMsgs, 8192, 1024, 500);
  assert.ok(retainedTight.length > 0 && retainedTight.length < largeMsgs.length);
  assert.equal(retainedTight[retainedTight.length - 1].id, "big-11");

  assert.ok(estimateThreadTokens(msgs) > 300);
  assert.equal(shouldAutoCompact(110000, 128000, 85, 6), true);
  assert.equal(shouldAutoCompact(110000, 128000, 85, 2), false); // too few messages
  assert.equal(shouldAutoCompact(50000, 128000, 85, 10), false);

  assert.equal(computeContextHealth(118000, 128000, 85).level, "critical");
  assert.equal(computeContextHealth(100000, 128000, 85).level, "warn");
  assert.equal(computeContextHealth(20000, 128000, 85).level, "ok");
});

test("accentIntensity scales wash/edge monotonically across all 5 themes and newFile chord is wired", () => {
  const extractAlpha = (rgba: string) => {
    const m = /rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*([0-9.]+)\s*\)/.exec(rgba);
    return m ? Number(m[1]) : NaN;
  };
  for (const themeId of Object.keys(THEMES) as ThemeId[]) {
    const p = THEMES[themeId];
    const subtle = resolveAccentIntensityTokens(p, "subtle");
    const standard = resolveAccentIntensityTokens(p, "standard");
    const vivid = resolveAccentIntensityTokens(p, "vivid");
    assert.ok(extractAlpha(subtle.accentGoldWash) < extractAlpha(standard.accentGoldWash), `${themeId} wash subtle < standard`);
    assert.ok(extractAlpha(standard.accentGoldWash) < extractAlpha(vivid.accentGoldWash), `${themeId} wash standard < vivid`);
    assert.ok(extractAlpha(subtle.accentGoldEdge) < extractAlpha(standard.accentGoldEdge), `${themeId} edge subtle < standard`);
    assert.ok(extractAlpha(standard.accentGoldEdge) < extractAlpha(vivid.accentGoldEdge), `${themeId} edge standard < vivid`);
  }

  const newFileKb = DEFAULT_KEYBINDINGS.find((k) => k.id === "newFile");
  assert.ok(newFileKb);
  assert.equal(newFileKb.defaultChord, "Mod+N");
});

test("graphLayout detects cycles, computes non-overlapping layered DAG positions, dynamic bounds, and Mermaid/JSON exports", () => {
  const sample: IntentNode[] = [
    { id: "root", label: 'Main "Objective"', role: "objective", status: "active", detail: "Start", x: 0, y: 0 },
    { id: "plan", label: "Planner", role: "planner", status: "completed", detail: "Plan", x: 0, y: 0, parentId: "root" },
    { id: "w-1", label: "Worker A", role: "worker", status: "active", detail: "A", x: 0, y: 0, parentId: "plan" },
    { id: "w-2", label: "Worker B", role: "worker", status: "blocked", detail: "B", x: 0, y: 0, parentId: "plan" },
  ];

  assert.equal(wouldCreateCycle(sample, "root", "root"), true);
  assert.equal(wouldCreateCycle(sample, "root", "w-1"), true);
  assert.equal(wouldCreateCycle(sample, "plan", "w-2"), true);
  assert.equal(wouldCreateCycle(sample, "w-2", "root"), false);
  assert.equal(wouldCreateCycle(sample, "w-2", undefined), false);

  const laid = layoutIntentGraph(sample);
  const byId = new Map(laid.map((n) => [n.id, n]));
  assert.ok(byId.get("root")!.x < byId.get("plan")!.x);
  assert.ok(byId.get("plan")!.x < byId.get("w-1")!.x);
  assert.equal(byId.get("w-1")!.x, byId.get("w-2")!.x);
  assert.ok(byId.get("w-1")!.y < byId.get("w-2")!.y, "Sibling workers must not overlap vertically");

  // Cycle-safety: even corrupted cyclic input must terminate cleanly
  const cyclic: IntentNode[] = [
    { id: "a", label: "A", role: "worker", status: "queued", detail: "", x: 0, y: 0, parentId: "b" },
    { id: "b", label: "B", role: "worker", status: "queued", detail: "", x: 0, y: 0, parentId: "a" },
  ];
  const laidCyclic = layoutIntentGraph(cyclic);
  assert.equal(laidCyclic.length, 2);

  // Dynamic bounds grow smoothly for far-out nodes
  const bounds = computeGraphBounds([...laid, { ...sample[0], id: "far", x: 1400, y: 700 }]);
  assert.ok(bounds.width > 1600);
  assert.ok(bounds.height > 800);

  // Mermaid & JSON export
  const mmd = exportGraphToMermaid(laid);
  assert.ok(mmd.startsWith("flowchart LR"));
  assert.ok(mmd.includes(`["Main 'Objective' (OBJECTIVE · ACTIVE)"]`));
  assert.ok(mmd.includes("-. blocked .->"));

  const exportedJson = JSON.parse(exportGraphToJson(laid));
  assert.equal(exportedJson.schemaVersion, 1);
  assert.equal(exportedJson.nodes.length, 4);
});

test("swarmHarness aggregates multi-lane context/token telemetry and bounds synthesis prompt to model context", () => {
  const session: SwarmSession = {
    id: "sw-1",
    title: "Architecture Audit",
    objective: "Audit modules and IPC contracts",
    status: "running",
    createdAt: "2026-12-14T16:00:00Z",
    providerId: "lyber",
    modelId: "discovered-model",
    wireFormat: "openai-chat",
    laneCountRequested: 2,
    readOnlyLanes: true,
    coordinatorThreadId: "sw-1-coord",
    objectiveNodeId: "sw-1-obj",
    plannerNodeId: "sw-1-plan",
    plannerTokens: 300,
    lanes: [
      {
        id: "l1",
        index: 1,
        title: "Frontend Store",
        focus: "Zustand",
        instruction: "Inspect store",
        threadId: "t-l1",
        nodeId: "n-l1",
        readOnly: true,
        status: "completed",
      },
      {
        id: "l2",
        index: 2,
        title: "Rust Runtime",
        focus: "Agent",
        instruction: "Inspect runtime",
        threadId: "t-l2",
        nodeId: "n-l2",
        readOnly: true,
        status: "running",
      },
    ],
  };

  const baseCfg = {
    orchestrationMode: "direct" as const,
    engine: "native-api" as const,
    provider: "lyber" as const,
    wireFormat: "openai-chat" as const,
    modelId: "discovered-model",
    customModelOverride: "",
    reasoningEffort: "low" as const,
    thinkingTokenBudget: null,
    persona: "software-engineer" as const,
    policy: "ask" as const,
    temperature: 0.2,
    topP: 0.95,
    topK: null,
    maxTokens: 4096,
    toolChoice: "auto" as const,
    responseFormat: "omit" as const,
    includeStreamUsage: true,
    sendStoreFalse: false,
    preserveReasoningInHistory: true,
    maxCostMicroUsdc: null,
    chatTemplateKwargsJson: "",
    zdrEnabled: true,
    scrubWorkerEnv: true,
    quarantineTargetData: true,
    showReasoningTrace: true,
    autoCompactEnabled: true,
    autoCompactThresholdPct: 85,
    maxToolRounds: 12,
    enabledTools: {
      filesystem: true,
      git: true,
      terminal: false,
      httpWorkbench: false,
      scanners: false,
      engagementDb: false,
    },
    activeMcpServers: [],
  };

  const threads: AgentThread[] = [
    {
      id: "t-l1",
      title: "L1: Frontend Store",
      createdAt: "2026-12-14T16:00:00Z",
      swarmId: "sw-1",
      swarmLaneId: "l1",
      swarmLaneRole: "worker",
      config: baseCfg,
      contextTokens: 92000,
      maxContextTokens: 100000,
      compactionCount: 1,
      messages: [
        { id: "u1", role: "user", timestamp: "16:00", content: "Inspect store" },
        {
          id: "a1",
          role: "assistant",
          timestamp: "16:01",
          content: "L1 findings: ".padEnd(12000, "x"),
          promptTokens: 3000,
          completionTokens: 1200,
          cachedTokens: 800,
          tokensUsed: 4200,
          ttftMs: 420,
          tokensPerSec: 64.5,
          toolCalls: [{ id: "tc1", toolName: "find_files", summary: "Found 12 files", status: "success" }],
        },
      ],
    },
    {
      id: "t-l2",
      title: "L2: Rust Runtime",
      createdAt: "2026-12-14T16:00:00Z",
      swarmId: "sw-1",
      swarmLaneId: "l2",
      swarmLaneRole: "worker",
      config: baseCfg,
      contextTokens: 20000,
      maxContextTokens: 100000,
      compactionCount: 0,
      messages: [
        { id: "u2", role: "user", timestamp: "16:00", content: "Inspect runtime" },
        {
          id: "a2",
          role: "assistant",
          timestamp: "16:01",
          content: "L2 verified streaming loop.",
          promptTokens: 1500,
          completionTokens: 500,
          cachedTokens: 200,
          tokensUsed: 2000,
        },
      ],
    },
    {
      id: "sw-1-coord",
      title: "Swarm Synthesis",
      createdAt: "2026-12-14T16:00:00Z",
      swarmId: "sw-1",
      swarmLaneRole: "coordinator",
      config: baseCfg,
      contextTokens: 0,
      maxContextTokens: 100000,
      messages: [],
    },
  ];

  const agg = computeSwarmContextStats(session, threads, { "t-l2": "run-live-2" });
  assert.equal(agg.totalLanes, 2);
  assert.equal(agg.runningLanes, 1);
  assert.equal(agg.completedLanes, 1);
  assert.equal(agg.totalPromptTokens, 4800); // 300 planner + 3000 + 1500
  assert.equal(agg.totalCompletionTokens, 1700);
  assert.equal(agg.totalCachedTokens, 1000);
  assert.equal(agg.totalToolCalls, 1);
  assert.equal(agg.totalCompactions, 1);
  assert.equal(agg.peakContextPct, 92);
  assert.equal(agg.peakContextLaneTitle, "Frontend Store");
  assert.equal(agg.peakHealthLevel, "critical");

  // Synthesis prompt under a tight 8192-token model window must trim verbose Lane 1 safely
  const synth = buildBoundedSynthesisPrompt(session, threads, 8192, 2048);
  assert.equal(synth.includedLanes, 2);
  assert.equal(synth.truncatedLanes, 1);
  assert.ok(synth.prompt.includes("trimmed to fit synthesis context budget"));
  assert.ok(synth.estimatedTokens < 6000, `Expected bounded synthesis tokens < 6000, got ${synth.estimatedTokens}`);
});

test("searchSettingsCatalog finds deep setting keywords across all 13 sections with deterministic ranking", () => {
  assert.ok(SETTINGS_SEARCH_CATALOG.length >= 20);
  const allSections = new Set(SETTINGS_SEARCH_CATALOG.map((e) => e.section));
  assert.equal(allSections.size, 13, "Catalog must index all 13 settings sections");

  assert.equal(searchSettingsCatalog("   ").matches.length, 0);

  const autoSave = searchSettingsCatalog("auto-save");
  assert.ok(autoSave.matches.length > 0);
  assert.equal(autoSave.matches[0].entry.section, "appearance");
  assert.ok(autoSave.matchedSections.has("appearance"));

  const carbon = searchSettingsCatalog("carbon");
  assert.ok(carbon.matches.length > 0);
  assert.equal(carbon.matches[0].entry.section, "appearance");

  const proxyPoolSearch = searchSettingsCatalog("socks5");
  assert.ok(proxyPoolSearch.matches.length > 0);
  assert.equal(proxyPoolSearch.matches[0].entry.section, "proxy");

  const credits = searchSettingsCatalog("dealign");
  assert.ok(credits.matches.length > 0);
  assert.equal(credits.matches[0].entry.section, "about");

  const rps = searchSettingsCatalog("rps");
  assert.ok(rps.matches.length > 0);
  assert.equal(rps.matches[0].entry.section, "safety");

  const compact = searchSettingsCatalog("auto-compact");
  assert.ok(compact.matches.length > 0);
  assert.equal(compact.matches[0].entry.section, "agent-defaults");

  const multiToken = searchSettingsCatalog("keychain vault");
  assert.ok(multiToken.matches.length > 0);
  assert.equal(multiToken.matches[0].entry.section, "providers");

  const miss = searchSettingsCatalog("nonexistent-xyz-setting");
  assert.equal(miss.matches.length, 0);
  assert.equal(miss.matchedSections.size, 0);
});

test("resolvePathWithinRoot strips Windows verbatim prefixes and blocks workspace escapes", () => {
  assert.equal(stripWindowsVerbatimPrefix("\\\\?\\C:\\repo\\src\\a.ts"), "C:\\repo\\src\\a.ts");
  assert.equal(stripWindowsVerbatimPrefix("\\\\?\\UNC\\srv\\share\\a.ts"), "\\\\srv\\share\\a.ts");

  // POSIX confinement
  assert.equal(resolvePathWithinRoot("/work/repo", "src/app.ts"), "/work/repo/src/app.ts");
  assert.equal(resolvePathWithinRoot("/work/repo", "/work/repo/src/./app.ts"), "/work/repo/src/app.ts");
  assert.equal(resolvePathWithinRoot("/work/repo", "../etc/passwd"), null);
  assert.equal(resolvePathWithinRoot("/work/repo", "/work/repo2/secret.ts"), null);
  assert.equal(resolvePathWithinRoot("/work/repo", "/work/repo"), null);

  // Windows verbatim + drive-letter case insensitivity
  assert.equal(
    resolvePathWithinRoot("C:\\Work\\Repo", "\\\\?\\c:\\work\\repo\\src\\AgentDock.tsx"),
    "c:\\work\\repo\\src\\AgentDock.tsx"
  );
  assert.equal(resolvePathWithinRoot("C:\\Work\\Repo", "src\\..\\..\\outside.txt"), null);
  assert.equal(resolvePathWithinRoot("C:\\Work\\Repo", "\\\\?\\D:\\other\\file.txt"), null);
  assert.equal(
    resolvePathWithinRoot("\\\\srv\\share\\repo", "\\\\?\\UNC\\SRV\\Share\\repo\\lib\\main.rs"),
    "\\\\SRV\\Share\\repo\\lib\\main.rs"
  );
});

test("parseFileReferenceToken extracts clickable file paths + lines while rejecting URLs, flags, and traversals", () => {
  assert.deepEqual(parseFileReferenceToken("apps/desktop/src/features/agent/AgentDock.tsx:142"), {
    path: "apps/desktop/src/features/agent/AgentDock.tsx",
    line: 142,
    column: undefined,
    endLine: undefined,
  });
  assert.deepEqual(parseFileReferenceToken("crates/abliterated-agent/src/tools.rs:615:10"), {
    path: "crates/abliterated-agent/src/tools.rs",
    line: 615,
    column: 10,
    endLine: undefined,
  });
  assert.deepEqual(parseFileReferenceToken("src/app.ts#L20-L45"), {
    path: "src/app.ts",
    line: 20,
    column: undefined,
    endLine: 45,
  });
  assert.deepEqual(parseFileReferenceToken("Cargo.toml"), {
    path: "Cargo.toml",
    line: undefined,
    column: undefined,
    endLine: undefined,
  });
  assert.deepEqual(parseFileReferenceToken("file:///work/repo/src/main.rs#L12"), {
    path: "/work/repo/src/main.rs",
    line: 12,
    column: undefined,
    endLine: undefined,
  });

  // Strict false-positive & security rejections (unlisted URI schemes, post-decode control chars, traversal)
  assert.equal(parseFileReferenceToken("https://api.lyber.ai/v1/models"), null);
  assert.equal(parseFileReferenceToken("javascript:alert(1)"), null);
  assert.equal(parseFileReferenceToken("ssh://host/src/main.rs"), null);
  assert.equal(parseFileReferenceToken("vscode://file/src/app.ts"), null);
  assert.equal(parseFileReferenceToken("s3://bucket/app.ts"), null);
  assert.equal(parseFileReferenceToken("file:///work/repo/a%00b.ts"), null);
  assert.equal(parseFileReferenceToken("file:///work/repo/a%0ab.ts"), null);
  assert.equal(parseFileReferenceToken("file:///work/repo/%2e%2e/etc/passwd"), null);
  assert.equal(parseFileReferenceToken("../../etc/passwd"), null);
  assert.equal(parseFileReferenceToken("v1.2.3"), null);
  assert.equal(parseFileReferenceToken("console.log"), null);
  assert.equal(parseFileReferenceToken("--flag=foo.ts"), null);
  assert.equal(parseFileReferenceToken("hello world.ts"), null);
  assert.deepEqual(parseFileReferenceToken("C:\\repo\\src\\app.ts:42:5"), {
    path: "C:\\repo\\src\\app.ts",
    line: 42,
    column: 5,
    endLine: undefined,
  });

  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(formatBytes(3 * 1024 * 1024), "3.00 MB");

  const cacheHit = searchSettingsCatalog("vacuum");
  assert.ok(cacheHit.matches.length > 0);
  assert.equal(cacheHit.matches[0].entry.section, "sessions");
});

test("computeCvss31 matches official FIRST.org CVSS v3.1 reference vectors and powers severity/hotspot charts & swarm export", () => {
  const cases: Array<[string, number, string]> = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "medium"],
    ["CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "low"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "info"],
  ];
  for (const [vec, expectedScore, expectedSev] of cases) {
    const parsed = parseCvss31Vector(vec);
    assert.ok(parsed, `Expected valid vector: ${vec}`);
    const res = computeCvss31(parsed);
    assert.equal(res.score, expectedScore, `${vec}: expected ${expectedScore}, got ${res.score}`);
    assert.equal(res.severity, expectedSev);
    assert.equal(res.vector, vec);
  }
  assert.equal(parseCvss31Vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), null);
  assert.equal(parseCvss31Vector("invalid"), null);

  const counts = countBySeverity([
    { severity: "critical" },
    { severity: "high" },
    { severity: "high" },
    { severity: "low" },
  ]);
  assert.deepEqual(counts, { critical: 1, high: 2, medium: 0, low: 1, info: 0 });

  const hotspots = computeSastFileHotspots([
    { id: "1", ruleId: "SEC-001", title: "Key", severity: "critical", filePath: "/r/a.ts", relativePath: "a.ts", lineNumber: 1, column: 1, snippet: "", remediation: "", scanner: "builtin" },
    { id: "2", ruleId: "SEC-017", title: "Dbg", severity: "low", filePath: "/r/b.ts", relativePath: "b.ts", lineNumber: 1, column: 1, snippet: "", remediation: "", scanner: "builtin" },
    { id: "3", ruleId: "SEC-018", title: "Gql", severity: "low", filePath: "/r/b.ts", relativePath: "b.ts", lineNumber: 2, column: 1, snippet: "", remediation: "", scanner: "builtin" },
  ]);
  assert.equal(hotspots[0].relativePath, "a.ts", "Critical hotspot must rank first");
  assert.equal(hotspots[1].relativePath, "b.ts");
  assert.equal(hotspots[1].total, 2);

  const emptySession: SwarmSession = {
    id: "sw-md",
    title: "Security Audit",
    objective: "Inspect workspace modules",
    status: "completed",
    createdAt: "2026-12-14T16:00:00Z",
    providerId: "lyber",
    modelId: "discovered-model",
    wireFormat: "openai-chat",
    laneCountRequested: 1,
    readOnlyLanes: true,
    coordinatorThreadId: "c1",
    objectiveNodeId: "n0",
    plannerNodeId: "n1",
    lanes: [],
  };
  const agg = computeSwarmContextStats(emptySession, [], {});
  const md = exportSwarmToMarkdown(emptySession, [], agg);
  assert.ok(md.includes("# Agent Swarm Report — Security Audit"));
  assert.ok(md.includes("Inspect workspace modules"));

  // Formula-injection neutralization for CSV exports (including leading space, newline, pipe, quotes)
  assert.equal(csvSafeCell("=SUM(A1:A2)"), `"'=SUM(A1:A2)"`);
  assert.equal(csvSafeCell("  =HYPERLINK(\"x\")"), `"'  =HYPERLINK(""x"")"`);
  assert.equal(csvSafeCell("\n=CMD|' /C calc'!A0"), `"'\n=CMD|' /C calc'!A0"`);
  assert.equal(csvSafeCell("|pipe"), `"'|pipe"`);
  assert.equal(csvSafeCell("plain text"), `"plain text"`);
});

test("computeWorkbenchTelemetry aggregates tokens, cache hit %, tool reliability, findings funnel, and sanitized snapshots", () => {
  const mkThread = (id: string, title: string, promptTokens: number, cachedTokens: number, completionTokens: number): AgentThread => ({
    id,
    title,
    createdAt: "2026-12-15T00:00:00Z",
    contextTokens: promptTokens + completionTokens,
    maxContextTokens: 128000,
    config: {
      orchestrationMode: "direct",
      engine: "native-api",
      provider: "lyber",
      wireFormat: "openai-chat",
      modelId: "discovered-model",
      customModelOverride: "",
      reasoningEffort: "low",
      thinkingTokenBudget: null,
      persona: "code-auditor",
      policy: "auto-in-scope",
      temperature: 0.2,
      topP: 0.95,
      topK: null,
      maxTokens: 2048,
      toolChoice: "auto",
      responseFormat: "omit",
      includeStreamUsage: true,
      sendStoreFalse: false,
      preserveReasoningInHistory: true,
      maxCostMicroUsdc: null,
      chatTemplateKwargsJson: "",
      zdrEnabled: true,
      scrubWorkerEnv: true,
      quarantineTargetData: true,
      showReasoningTrace: true,
      autoCompactEnabled: true,
      autoCompactThresholdPct: 85,
      maxToolRounds: 12,
      enabledTools: { filesystem: true, git: true, terminal: false, httpWorkbench: false, scanners: true, engagementDb: true },
      activeMcpServers: [],
    },
    messages: [
      { id: `${id}-u1`, role: "user", timestamp: "2026-12-15T00:00:01Z", content: "audit" },
      {
        id: `${id}-a1`,
        role: "assistant",
        timestamp: "2026-12-15T00:00:03Z",
        modelUsed: "discovered-model",
        content: "done",
        promptTokens,
        cachedTokens,
        completionTokens,
        ttftMs: 400,
        tokensPerSec: 120.5,
        toolCalls: [
          { id: "tc1", toolName: "find_references", summary: "ok", status: "success", durationMs: 30 },
          { id: "tc2", toolName: "fs_read_file", summary: "blk", status: "blocked", durationMs: 10 },
        ],
      },
    ],
  });

  const threads = [
    mkThread("t1", "Reachability Audit", 1000, 600, 200),
    mkThread("t2", "SAST Triage", 1000, 400, 300),
  ];
  const findings = [
    { id: "f-001", title: "SQLi", severity: "critical" as const, cvss: 9.1, status: "confirmed" as const, description: "", sourceSinkTrace: [], poc: "", remediation: "" },
    { id: "f-002", title: "CORS", severity: "medium" as const, cvss: 5.3, status: "patched" as const, description: "", sourceSinkTrace: [], poc: "", remediation: "" },
  ];
  const summary = computeWorkbenchTelemetry(threads, [], findings, { t1: "run-1" });
  assert.equal(summary.totalTurns, 2);
  assert.equal(summary.totalPromptTokens, 2000);
  assert.equal(summary.totalCachedTokens, 1000);
  assert.equal(summary.totalCompletionTokens, 500);
  assert.equal(summary.totalTokens, 2500);
  assert.equal(summary.cacheHitPct, 50);
  assert.equal(summary.avgTtftMs, 400);
  assert.equal(summary.avgTokensPerSec, 120.5);
  assert.equal(summary.totalToolCalls, 4);
  assert.equal(summary.toolSuccessRatePct, 50);
  assert.equal(summary.runningThreadCount, 1);
  assert.deepEqual(summary.findingsFunnel, { draft: 0, confirmed: 1, reported: 0, patched: 1, total: 2 });
  assert.equal(defaultCvssForSeverity("critical"), 9.1);
  assert.equal(defaultCvssForSeverity("info"), 0.0);

  const snap = buildDiagnosticsSnapshotJson({
    workspaceName: "demo-repo",
    engagementName: "Q4 Audit",
    summary,
    sastDiagnostics: [],
    storageStats: null,
  });
  const parsed = JSON.parse(snap);
  assert.equal(parsed.schema, "abliterated.tools/diagnostics-snapshot/v1");
  assert.equal(parsed.telemetry.cacheHitPct, 50);

  // Newest thread at index 0 must appear at end of recentTurns (not dropped),
  // and legacy tokensUsed-only turns must count in totalTokens
  const newestFirstThreads: AgentThread[] = [
    {
      ...mkThread("newest", "Newest Thread", 0, 0, 0),
      createdAt: "2026-12-15T12:00:00Z",
      messages: [
        {
          id: "newest-msg",
          role: "assistant",
          timestamp: "2026-12-15T12:00:05Z",
          content: "legacy token count",
          tokensUsed: 777,
        },
      ],
    },
    ...Array.from({ length: 14 }, (_, i) => ({
      ...mkThread(`old-${i}`, `Old ${i}`, 100, 0, 50),
      createdAt: `2026-12-14T0${i % 9}:00:00Z`,
      messages: [
        {
          id: `old-m-${i}`,
          role: "assistant" as const,
          timestamp: `2026-12-14T0${i % 9}:01:00Z`,
          content: "old",
          promptTokens: 100,
          completionTokens: 50,
        },
      ],
    })),
  ];
  const orderedSummary = computeWorkbenchTelemetry(newestFirstThreads, [], [], {});
  assert.equal(orderedSummary.recentTurns.length, 12);
  assert.equal(orderedSummary.recentTurns[11].threadId, "newest");
  assert.equal(orderedSummary.totalTokens, 14 * 150 + 777);

  // Windows backslash paths in SAST diagnostics normalize to forward slashes for hotspot lookup
  const winHotspots = computeSastFileHotspots([
    {
      id: "d1",
      scanner: "builtin-sast",
      ruleId: "SEC-001",
      title: "SQLi",
      severity: "high",
      cwe: "CWE-89",
      filePath: "C:\\repo\\src\\auth.ts",
      relativePath: "src\\auth.ts",
      lineNumber: 12,
      column: 4,
      snippet: "db.query(x)",
      remediation: "parameterize",
    },
    {
      id: "d2",
      scanner: "builtin-sast",
      ruleId: "SEC-002",
      title: "XSS",
      severity: "medium",
      cwe: "CWE-79",
      filePath: "C:\\repo\\src\\auth.ts",
      relativePath: "src/auth.ts",
      lineNumber: 18,
      column: 2,
      snippet: "innerHTML",
      remediation: "escape",
    },
  ]);
  assert.equal(winHotspots.length, 1);
  assert.equal(winHotspots[0].relativePath, "src/auth.ts");
  assert.equal(winHotspots[0].total, 2);
});
