// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type {
  AgentPersonaId,
  AppSettings,
  CustomPromptSnippet,
  EditorRenderWhitespace,
  ExecutionPolicy,
  OrchestrationMode,
  ProviderId,
  ThemeId,
  UiLanguagePreference,
} from "@abliterated/contracts";
import { sanitizeSafeCustomThemeOverrides } from "@abliterated/theme";
import { sanitizeKeybindingOverrides } from "./keybindings";
import { normalizeLanguageTag, sanitizeUiLanguagePreference } from "./i18n";
import { sanitizeCustomPromptSnippets } from "./promptSnippets";
import { sanitizeMaxToolRounds } from "./snapshotSanitizer";
import { sanitizeSkippedVersion, sanitizeUpdateSnoozeUntil } from "./updatePolicy";

const VALID_EXECUTION_POLICIES = new Set<ExecutionPolicy>(["ask", "auto-in-scope", "full-auto-lab"]);
const VALID_PERSONAS = new Set<AgentPersonaId>([
  "offensive-operator",
  "code-auditor",
  "protocol-auditor",
  "exploit-poc",
  "appsec-patcher",
  "software-engineer",
]);
const VALID_ORCHESTRATION_MODES = new Set<OrchestrationMode>(["direct", "planner-workers"]);

export const SETTINGS_PROFILE_SCHEMA_VERSION = 1;
const MAX_PROFILE_BYTES = 64 * 1024;

type AccentIntensity = AppSettings["accentIntensity"];

const VALID_THEMES = new Set<ThemeId>([
  "carbon-obsidian",
  "carbon-polar",
  "carbon-oled",
  "lyber-obsidian",
  "lyber-oled",
]);
const VALID_ACCENTS = new Set<AccentIntensity>(["subtle", "standard", "vivid"]);
const VALID_STARTUP_MODES = new Set<NonNullable<AppSettings["defaultStartupMode"]>>([
  "remember",
  "harness",
  "ide",
]);
const VALID_SR = new Set<AppSettings["srVerbosity"]>(["off", "essential", "verbose"]);
const VALID_AUTO_SAVE = new Set<AppSettings["autoSaveMode"]>(["off", "afterDelay", "onFocusChange"]);
const VALID_RENDER_WHITESPACE = new Set<EditorRenderWhitespace>(["none", "selection", "boundary", "all"]);
const VALID_SANDBOX_MODES = new Set<AppSettings["sandboxMode"]>([
  "none",
  "macos-sandbox-exec",
  "container",
]);
const VALID_PROXY_HOSTS = new Set<string>(["127.0.0.1", "localhost", "::1"]);
const VALID_PROVIDER_IDS = new Set<ProviderId>([
  "lyber",
  "anthropic",
  "openai",
  "gemini",
  "deepseek",
  "openrouter",
  "ollama",
  "lmstudio",
  "custom",
]);

function sanitizeDefaultModelByProvider(
  raw: unknown,
  fallback?: Partial<Record<ProviderId, string>>
): Partial<Record<ProviderId, string>> | undefined {
  if (raw === undefined) return fallback;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return fallback;
  }
  const out: Partial<Record<ProviderId, string>> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!VALID_PROVIDER_IDS.has(k as ProviderId)) continue;
    if (typeof v !== "string") continue;
    const clean = v.trim();
    if (clean.length === 0 || clean.length > 200 || /[\x00-\x1f\x7f]/.test(clean)) continue;
    out[k as ProviderId] = clean;
  }
  return out;
}

function resolveThemeIdOrNull(raw: unknown): ThemeId | null {
  if (typeof raw !== "string") return null;
  if (VALID_THEMES.has(raw as ThemeId)) return raw as ThemeId;
  const lower = raw.toLowerCase();
  if (lower.includes("polar") || lower.includes("alabaster") || lower.includes("light")) {
    return "carbon-polar";
  }
  if (lower.includes("lyber") && lower.includes("oled")) return "lyber-oled";
  if (lower.includes("lyber")) return "lyber-obsidian";
  if (lower.includes("oled")) return "carbon-oled";
  if (lower.includes("carbon") || lower.includes("cobalt") || lower.includes("grey") || lower.includes("gray") || lower.includes("silver")) {
    return "carbon-obsidian";
  }
  if (lower.includes("obsidian")) return "carbon-obsidian";
  return null;
}

function normalizeTheme(raw: unknown, fallback: ThemeId): ThemeId {
  return resolveThemeIdOrNull(raw) ?? fallback;
}

function sanitizeEditorFontFamily(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.replace(/[^A-Za-z0-9\s,'"-]/g, "").trim().slice(0, 160);
  return clean.length > 0 && /[A-Za-z0-9]/.test(clean) ? clean : null;
}

function parseFiniteNumber(raw: unknown): number | null {
  if (typeof raw === "number") {
    return Number.isFinite(raw) ? raw : null;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.length === 0) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function clampHalfStep(raw: unknown, min: number, max: number, fallback: number): number {
  const n = parseFiniteNumber(raw);
  if (n === null) return fallback;
  return Math.min(max, Math.max(min, Math.round(n * 2) / 2));
}

function clampInt(raw: unknown, min: number, max: number, fallback: number): number {
  const n = parseFiniteNumber(raw);
  if (n === null) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function sanitizeCustomThemeOverrides(raw: unknown): Record<string, string> | null {
  return sanitizeSafeCustomThemeOverrides(raw);
}

function sanitizeNullableMicroUsdc(raw: unknown, fallback: number | null): number | null {
  if (raw === null || raw === "") return null;
  if (raw === undefined) return fallback;
  const n = parseFiniteNumber(raw);
  if (n === null || n <= 0) return null;
  return Math.min(1_000_000_000, Math.round(n));
}

/**
 * Strictly validates and clamps a full or partial `AppSettings` payload against a trusted base.
 * Used for both `localStorage` hydration and runtime `updateSettings()` mutations so invalid
 * ports, NaN font sizes, non-loopback proxy hosts, or injected CSS font strings can never persist.
 */
export function sanitizeAppSettings(raw: unknown, base: AppSettings): AppSettings {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return base;
  }
  const p = raw as Record<string, unknown>;
  const cleanFont = sanitizeEditorFontFamily(p.editorFontFamily);
  const proxyHostRaw = typeof p.proxyHost === "string" ? p.proxyHost.trim().toLowerCase() : "";
  return {
    themeId: normalizeTheme(p.themeId, base.themeId),
    uiLanguage: sanitizeUiLanguagePreference(p.uiLanguage, base.uiLanguage ?? "auto"),
    ...(p.defaultStartupMode !== undefined || base.defaultStartupMode !== undefined
      ? {
          defaultStartupMode:
            typeof p.defaultStartupMode === "string" &&
            VALID_STARTUP_MODES.has(p.defaultStartupMode as NonNullable<AppSettings["defaultStartupMode"]>)
              ? (p.defaultStartupMode as NonNullable<AppSettings["defaultStartupMode"]>)
              : (base.defaultStartupMode ?? "remember"),
        }
      : {}),
    accentIntensity:
      typeof p.accentIntensity === "string" && VALID_ACCENTS.has(p.accentIntensity as AccentIntensity)
        ? (p.accentIntensity as AccentIntensity)
        : base.accentIntensity,
    uiFontSize: clampHalfStep(p.uiFontSize, 10, 16, base.uiFontSize),
    uiZoom:
      typeof p.uiZoom === "number" && Number.isFinite(p.uiZoom)
        ? Math.min(130, Math.max(80, Math.round(p.uiZoom / 5) * 5))
        : base.uiZoom,
    editorFontSize: clampHalfStep(p.editorFontSize, 10, 20, base.editorFontSize),
    editorFontFamily: cleanFont ?? base.editorFontFamily,
    editorMinimap: typeof p.editorMinimap === "boolean" ? p.editorMinimap : base.editorMinimap,
    editorWordWrap: typeof p.editorWordWrap === "boolean" ? p.editorWordWrap : base.editorWordWrap,
    editorStickyScroll:
      typeof p.editorStickyScroll === "boolean"
        ? p.editorStickyScroll
        : (base.editorStickyScroll ?? true),
    editorRenderWhitespace:
      typeof p.editorRenderWhitespace === "string" &&
      VALID_RENDER_WHITESPACE.has(p.editorRenderWhitespace as EditorRenderWhitespace)
        ? (p.editorRenderWhitespace as EditorRenderWhitespace)
        : (base.editorRenderWhitespace ?? "selection"),
    editorBracketPairGuides:
      typeof p.editorBracketPairGuides === "boolean"
        ? p.editorBracketPairGuides
        : (base.editorBracketPairGuides ?? true),
    editorTabSize: p.editorTabSize === 4 ? 4 : p.editorTabSize === 2 ? 2 : base.editorTabSize,
    editorInsertSpaces: typeof p.editorInsertSpaces === "boolean" ? p.editorInsertSpaces : base.editorInsertSpaces,
    autoSaveMode:
      typeof p.autoSaveMode === "string" && VALID_AUTO_SAVE.has(p.autoSaveMode as AppSettings["autoSaveMode"])
        ? (p.autoSaveMode as AppSettings["autoSaveMode"])
        : base.autoSaveMode,
    highContrastBorders:
      typeof p.highContrastBorders === "boolean" ? p.highContrastBorders : base.highContrastBorders,
    reducedMotion: typeof p.reducedMotion === "boolean" ? p.reducedMotion : base.reducedMotion,
    alwaysFocusRings: typeof p.alwaysFocusRings === "boolean" ? p.alwaysFocusRings : base.alwaysFocusRings,
    srVerbosity:
      typeof p.srVerbosity === "string" && VALID_SR.has(p.srVerbosity as AppSettings["srVerbosity"])
        ? (p.srVerbosity as AppSettings["srVerbosity"])
        : base.srVerbosity,
    proxyHost: VALID_PROXY_HOSTS.has(proxyHostRaw) ? proxyHostRaw : base.proxyHost,
    proxyPort: clampInt(p.proxyPort, 1024, 65535, base.proxyPort),
    proxyAutoIntercept:
      typeof p.proxyAutoIntercept === "boolean" ? p.proxyAutoIntercept : base.proxyAutoIntercept,
    ...(p.proxyMitmEnabled !== undefined || base.proxyMitmEnabled !== undefined
      ? {
          proxyMitmEnabled:
            typeof p.proxyMitmEnabled === "boolean"
              ? p.proxyMitmEnabled
              : (base.proxyMitmEnabled ?? false),
        }
      : {}),
    ...(p.proxyAllowInsecureTls !== undefined || base.proxyAllowInsecureTls !== undefined
      ? {
          proxyAllowInsecureTls:
            typeof p.proxyAllowInsecureTls === "boolean"
              ? p.proxyAllowInsecureTls
              : (base.proxyAllowInsecureTls ?? false),
        }
      : {}),
    ...(p.customProviderAllowInsecureTls !== undefined || base.customProviderAllowInsecureTls !== undefined
      ? {
          customProviderAllowInsecureTls:
            typeof p.customProviderAllowInsecureTls === "boolean"
              ? p.customProviderAllowInsecureTls
              : (base.customProviderAllowInsecureTls ?? false),
        }
      : {}),
    defaultScrubWorkerEnv:
      typeof p.defaultScrubWorkerEnv === "boolean" ? p.defaultScrubWorkerEnv : base.defaultScrubWorkerEnv,
    defaultQuarantineUntrusted:
      typeof p.defaultQuarantineUntrusted === "boolean"
        ? p.defaultQuarantineUntrusted
        : base.defaultQuarantineUntrusted,
    ...(p.defaultMaxCostMicroUsdc !== undefined || base.defaultMaxCostMicroUsdc !== undefined
      ? {
          defaultMaxCostMicroUsdc: sanitizeNullableMicroUsdc(
            p.defaultMaxCostMicroUsdc,
            base.defaultMaxCostMicroUsdc ?? null
          ),
        }
      : {}),
    ...(p.defaultExecutionPolicy !== undefined || base.defaultExecutionPolicy !== undefined
      ? {
          defaultExecutionPolicy:
            typeof p.defaultExecutionPolicy === "string" &&
            VALID_EXECUTION_POLICIES.has(p.defaultExecutionPolicy as ExecutionPolicy)
              ? (p.defaultExecutionPolicy as ExecutionPolicy)
              : (base.defaultExecutionPolicy ?? "full-auto-lab"),
        }
      : {}),
    ...(p.defaultMaxToolRounds !== undefined || base.defaultMaxToolRounds !== undefined
      ? {
          defaultMaxToolRounds:
            p.defaultMaxToolRounds !== undefined
              ? sanitizeMaxToolRounds(p.defaultMaxToolRounds, base.defaultMaxToolRounds ?? 0)
              : (base.defaultMaxToolRounds ?? 0),
        }
      : {}),
    ...(p.defaultPersona !== undefined || base.defaultPersona !== undefined
      ? {
          defaultPersona:
            typeof p.defaultPersona === "string" && VALID_PERSONAS.has(p.defaultPersona as AgentPersonaId)
              ? (p.defaultPersona as AgentPersonaId)
              : (base.defaultPersona ?? "offensive-operator"),
        }
      : {}),
    ...(p.defaultOrchestrationMode !== undefined || base.defaultOrchestrationMode !== undefined
      ? {
          defaultOrchestrationMode:
            typeof p.defaultOrchestrationMode === "string" &&
            VALID_ORCHESTRATION_MODES.has(p.defaultOrchestrationMode as OrchestrationMode)
              ? (p.defaultOrchestrationMode as OrchestrationMode)
              : (base.defaultOrchestrationMode ?? "direct"),
        }
      : {}),
    ...(p.defaultZdrEnabled !== undefined || base.defaultZdrEnabled !== undefined
      ? {
          defaultZdrEnabled:
            typeof p.defaultZdrEnabled === "boolean"
              ? p.defaultZdrEnabled
              : (base.defaultZdrEnabled ?? true),
        }
      : {}),
    ...(p.defaultAutoCompactEnabled !== undefined || base.defaultAutoCompactEnabled !== undefined
      ? {
          defaultAutoCompactEnabled:
            typeof p.defaultAutoCompactEnabled === "boolean"
              ? p.defaultAutoCompactEnabled
              : (base.defaultAutoCompactEnabled ?? true),
        }
      : {}),
    ...(p.defaultAutoCompactThresholdPct !== undefined || base.defaultAutoCompactThresholdPct !== undefined
      ? {
          defaultAutoCompactThresholdPct: clampInt(
            p.defaultAutoCompactThresholdPct,
            60,
            95,
            base.defaultAutoCompactThresholdPct ?? 85
          ),
        }
      : {}),
    ...(p.defaultPreserveReasoningInHistory !== undefined || base.defaultPreserveReasoningInHistory !== undefined
      ? {
          defaultPreserveReasoningInHistory:
            typeof p.defaultPreserveReasoningInHistory === "boolean"
              ? p.defaultPreserveReasoningInHistory
              : (base.defaultPreserveReasoningInHistory ?? true),
        }
      : {}),
    ...(p.defaultIncludeStreamUsage !== undefined || base.defaultIncludeStreamUsage !== undefined
      ? {
          defaultIncludeStreamUsage:
            typeof p.defaultIncludeStreamUsage === "boolean"
              ? p.defaultIncludeStreamUsage
              : (base.defaultIncludeStreamUsage ?? true),
        }
      : {}),
    ...(p.defaultSendStoreFalse !== undefined || base.defaultSendStoreFalse !== undefined
      ? {
          defaultSendStoreFalse:
            typeof p.defaultSendStoreFalse === "boolean"
              ? p.defaultSendStoreFalse
              : (base.defaultSendStoreFalse ?? false),
        }
      : {}),
    mandatoryScopeAttestation:
      typeof p.mandatoryScopeAttestation === "boolean"
        ? p.mandatoryScopeAttestation
        : base.mandatoryScopeAttestation,
    maxAgentRps: clampInt(p.maxAgentRps, 1, 120, base.maxAgentRps),
    sandboxMode:
      typeof p.sandboxMode === "string" && VALID_SANDBOX_MODES.has(p.sandboxMode as AppSettings["sandboxMode"])
        ? (p.sandboxMode as AppSettings["sandboxMode"])
        : base.sandboxMode,
    terminalFontSize: clampHalfStep(p.terminalFontSize, 10, 18, base.terminalFontSize),
    terminalVisibleToAgentByDefault:
      typeof p.terminalVisibleToAgentByDefault === "boolean"
        ? p.terminalVisibleToAgentByDefault
        : base.terminalVisibleToAgentByDefault,
    autoCheckUpdates:
      typeof p.autoCheckUpdates === "boolean"
        ? p.autoCheckUpdates
        : (base.autoCheckUpdates ?? true),
    includeBetaUpdates:
      typeof p.includeBetaUpdates === "boolean"
        ? p.includeBetaUpdates
        : (base.includeBetaUpdates ?? false),
    skippedUpdateVersion:
      p.skippedUpdateVersion === null
        ? null
        : p.skippedUpdateVersion !== undefined
          ? sanitizeSkippedVersion(p.skippedUpdateVersion)
          : (base.skippedUpdateVersion ?? null),
    updateSnoozedUntil:
      p.updateSnoozedUntil === null
        ? null
        : p.updateSnoozedUntil !== undefined
          ? sanitizeUpdateSnoozeUntil(p.updateSnoozedUntil)
          : (base.updateSnoozedUntil ?? null),
    ...(p.customThemeName !== undefined || base.customThemeName !== undefined
      ? {
          customThemeName:
            p.customThemeName === null
              ? null
              : typeof p.customThemeName === "string" && p.customThemeName.trim()
                ? p.customThemeName.trim().slice(0, 80)
                : (base.customThemeName ?? null),
        }
      : {}),
    ...(p.customThemeOverrides !== undefined || base.customThemeOverrides !== undefined
      ? {
          customThemeOverrides:
            p.customThemeOverrides === null
              ? null
              : p.customThemeOverrides !== undefined
                ? sanitizeCustomThemeOverrides(p.customThemeOverrides)
                : (base.customThemeOverrides ?? null),
        }
      : {}),
    keybindingOverrides:
      p.keybindingOverrides !== undefined
        ? sanitizeKeybindingOverrides(p.keybindingOverrides)
        : base.keybindingOverrides,
    customPromptSnippets:
      p.customPromptSnippets !== undefined
        ? sanitizeCustomPromptSnippets(p.customPromptSnippets)
        : base.customPromptSnippets,
    desktopNotificationsEnabled:
      typeof p.desktopNotificationsEnabled === "boolean"
        ? p.desktopNotificationsEnabled
        : (base.desktopNotificationsEnabled ?? true),
    ...(p.defaultProvider !== undefined || base.defaultProvider !== undefined
      ? {
          defaultProvider:
            typeof p.defaultProvider === "string" && VALID_PROVIDER_IDS.has(p.defaultProvider as ProviderId)
              ? (p.defaultProvider as ProviderId)
              : (base.defaultProvider ?? "lyber"),
        }
      : {}),
    ...(p.defaultModelByProvider !== undefined || base.defaultModelByProvider !== undefined
      ? {
          defaultModelByProvider: sanitizeDefaultModelByProvider(
            p.defaultModelByProvider,
            base.defaultModelByProvider
          ),
        }
      : {}),
    ...(p.customWireFormat === "openai-chat" ||
    p.customWireFormat === "openai-responses" ||
    p.customWireFormat === "anthropic-messages"
      ? { customWireFormat: p.customWireFormat }
      : base.customWireFormat
        ? { customWireFormat: base.customWireFormat }
        : {}),
  };
}

export interface PortableSettingsProfile {
  schemaVersion: number;
  exportedAt: string;
  preferences: {
    themeId: ThemeId;
    uiLanguage?: UiLanguagePreference;
    defaultStartupMode?: AppSettings["defaultStartupMode"];
    accentIntensity: AccentIntensity;
    uiFontSize: number;
    uiZoom: number;
    editorFontSize: number;
    editorFontFamily: string;
    editorMinimap: boolean;
    editorWordWrap: boolean;
    editorStickyScroll?: boolean;
    editorRenderWhitespace?: EditorRenderWhitespace;
    editorBracketPairGuides?: boolean;
    editorTabSize?: 2 | 4;
    editorInsertSpaces?: boolean;
    autoSaveMode?: AppSettings["autoSaveMode"];
    highContrastBorders: boolean;
    reducedMotion: boolean;
    alwaysFocusRings: boolean;
    srVerbosity: AppSettings["srVerbosity"];
    terminalFontSize: number;
    terminalVisibleToAgentByDefault: boolean;
    defaultPersona?: AgentPersonaId;
    defaultOrchestrationMode?: OrchestrationMode;
    defaultProvider?: ProviderId;
    defaultModelByProvider?: Partial<Record<ProviderId, string>>;
    autoCheckUpdates?: boolean;
    includeBetaUpdates?: boolean;
    customThemeName?: string | null;
    customThemeOverrides?: Record<string, string> | null;
    keybindingOverrides: Record<string, string>;
    customPromptSnippets?: CustomPromptSnippet[];
  };
}

/**
 * Exports a strictly sanitized IDE preference profile (appearance, typography, zoom,
 * accessibility, and custom keybindings). Never includes API keys, endpoints, or security overrides.
 */
export function exportSanitizedSettingsProfile(settings: AppSettings): string {
  const payload: PortableSettingsProfile = {
    schemaVersion: SETTINGS_PROFILE_SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    preferences: {
      themeId: settings.themeId,
      uiLanguage: sanitizeUiLanguagePreference(settings.uiLanguage, "auto"),
      defaultStartupMode: settings.defaultStartupMode ?? "remember",
      accentIntensity: settings.accentIntensity,
      uiFontSize: settings.uiFontSize,
      uiZoom: settings.uiZoom ?? 100,
      editorFontSize: settings.editorFontSize,
      editorFontFamily: settings.editorFontFamily,
      editorMinimap: settings.editorMinimap,
      editorWordWrap: settings.editorWordWrap,
      editorStickyScroll: settings.editorStickyScroll ?? true,
      editorRenderWhitespace: settings.editorRenderWhitespace ?? "selection",
      editorBracketPairGuides: settings.editorBracketPairGuides ?? true,
      editorTabSize: settings.editorTabSize ?? 2,
      editorInsertSpaces: settings.editorInsertSpaces ?? true,
      autoSaveMode: settings.autoSaveMode ?? "off",
      highContrastBorders: settings.highContrastBorders,
      reducedMotion: settings.reducedMotion,
      alwaysFocusRings: settings.alwaysFocusRings,
      srVerbosity: settings.srVerbosity,
      terminalFontSize: settings.terminalFontSize,
      terminalVisibleToAgentByDefault: settings.terminalVisibleToAgentByDefault,
      defaultPersona: settings.defaultPersona,
      defaultOrchestrationMode: settings.defaultOrchestrationMode,
      defaultProvider: settings.defaultProvider,
      defaultModelByProvider: settings.defaultModelByProvider
        ? { ...settings.defaultModelByProvider }
        : undefined,
      autoCheckUpdates: settings.autoCheckUpdates ?? true,
      includeBetaUpdates: settings.includeBetaUpdates ?? false,
      customThemeName: settings.customThemeOverrides ? (settings.customThemeName ?? null) : null,
      customThemeOverrides: settings.customThemeOverrides
        ? sanitizeCustomThemeOverrides(settings.customThemeOverrides)
        : null,
      keybindingOverrides: sanitizeKeybindingOverrides(settings.keybindingOverrides),
      customPromptSnippets: sanitizeCustomPromptSnippets(settings.customPromptSnippets),
    },
  };
  return JSON.stringify(payload, null, 2);
}

/**
 * Parses and strictly validates an imported IDE preference profile JSON string.
 * Clamps all numeric bounds, allowlists enums, sanitizes font family & keybindings,
 * and ignores any unrecognized or security-sensitive fields.
 */
export function parseSanitizedSettingsProfile(
  rawJson: string
): { ok: true; patch: Partial<AppSettings>; appliedCount: number } | { ok: false; error: string } {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    return { ok: false, error: "Profile JSON is empty." };
  }
  if (trimmed.length > MAX_PROFILE_BYTES || new TextEncoder().encode(trimmed).length > MAX_PROFILE_BYTES) {
    return { ok: false, error: "Profile JSON exceeds 64 KiB maximum size." };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (e) {
    return { ok: false, error: `Invalid JSON: ${String(e)}` };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "Profile root must be a JSON object." };
  }

  const root = parsed as Record<string, unknown>;
  if (root.schemaVersion !== SETTINGS_PROFILE_SCHEMA_VERSION) {
    return {
      ok: false,
      error: `Unsupported schemaVersion (${String(root.schemaVersion ?? "missing")}); expected ${SETTINGS_PROFILE_SCHEMA_VERSION}.`,
    };
  }

  const prefsRaw = root.preferences;
  if (!prefsRaw || typeof prefsRaw !== "object" || Array.isArray(prefsRaw)) {
    return { ok: false, error: "Missing 'preferences' object in profile." };
  }
  const p = prefsRaw as Record<string, unknown>;
  const patch: Partial<AppSettings> = {};

  const resolvedTheme = resolveThemeIdOrNull(p.themeId);
  if (resolvedTheme) {
    patch.themeId = resolvedTheme;
  }
  if (typeof p.uiLanguage === "string") {
    const lower = p.uiLanguage.trim().toLowerCase();
    if (lower === "auto" || lower === "system") {
      patch.uiLanguage = "auto";
    } else {
      const normalized = normalizeLanguageTag(lower);
      if (normalized) {
        patch.uiLanguage = normalized;
      }
    }
  }
  if (
    typeof p.defaultStartupMode === "string" &&
    VALID_STARTUP_MODES.has(p.defaultStartupMode as NonNullable<AppSettings["defaultStartupMode"]>)
  ) {
    patch.defaultStartupMode = p.defaultStartupMode as NonNullable<AppSettings["defaultStartupMode"]>;
  }
  if (typeof p.accentIntensity === "string" && VALID_ACCENTS.has(p.accentIntensity as AccentIntensity)) {
    patch.accentIntensity = p.accentIntensity as AccentIntensity;
  }
  if (typeof p.uiFontSize === "number" && Number.isFinite(p.uiFontSize)) {
    patch.uiFontSize = Math.min(16, Math.max(10, Math.round(p.uiFontSize * 2) / 2));
  }
  if (typeof p.uiZoom === "number" && Number.isFinite(p.uiZoom)) {
    const snapped = Math.round(p.uiZoom / 5) * 5;
    patch.uiZoom = Math.min(130, Math.max(80, snapped));
  }
  if (typeof p.editorFontSize === "number" && Number.isFinite(p.editorFontSize)) {
    patch.editorFontSize = Math.min(20, Math.max(10, Math.round(p.editorFontSize * 2) / 2));
  }
  if (typeof p.editorFontFamily === "string") {
    // Strict allowlist permits standard font stacks while blocking CSS functions, comments, and escapes
    const cleanFont = sanitizeEditorFontFamily(p.editorFontFamily);
    if (cleanFont) {
      patch.editorFontFamily = cleanFont;
    }
  }
  if (typeof p.editorMinimap === "boolean") patch.editorMinimap = p.editorMinimap;
  if (typeof p.editorWordWrap === "boolean") patch.editorWordWrap = p.editorWordWrap;
  if (typeof p.editorStickyScroll === "boolean") patch.editorStickyScroll = p.editorStickyScroll;
  if (
    typeof p.editorRenderWhitespace === "string" &&
    VALID_RENDER_WHITESPACE.has(p.editorRenderWhitespace as EditorRenderWhitespace)
  ) {
    patch.editorRenderWhitespace = p.editorRenderWhitespace as EditorRenderWhitespace;
  }
  if (typeof p.editorBracketPairGuides === "boolean") {
    patch.editorBracketPairGuides = p.editorBracketPairGuides;
  }
  if (p.editorTabSize === 2 || p.editorTabSize === 4) patch.editorTabSize = p.editorTabSize;
  if (typeof p.editorInsertSpaces === "boolean") patch.editorInsertSpaces = p.editorInsertSpaces;
  if (typeof p.autoSaveMode === "string" && VALID_AUTO_SAVE.has(p.autoSaveMode as AppSettings["autoSaveMode"])) {
    patch.autoSaveMode = p.autoSaveMode as AppSettings["autoSaveMode"];
  }
  if (typeof p.highContrastBorders === "boolean") patch.highContrastBorders = p.highContrastBorders;
  if (typeof p.reducedMotion === "boolean") patch.reducedMotion = p.reducedMotion;
  if (typeof p.alwaysFocusRings === "boolean") patch.alwaysFocusRings = p.alwaysFocusRings;
  if (typeof p.srVerbosity === "string" && VALID_SR.has(p.srVerbosity as AppSettings["srVerbosity"])) {
    patch.srVerbosity = p.srVerbosity as AppSettings["srVerbosity"];
  }
  if (typeof p.terminalFontSize === "number" && Number.isFinite(p.terminalFontSize)) {
    patch.terminalFontSize = Math.min(18, Math.max(10, Math.round(p.terminalFontSize * 2) / 2));
  }
  if (typeof p.terminalVisibleToAgentByDefault === "boolean") {
    patch.terminalVisibleToAgentByDefault = p.terminalVisibleToAgentByDefault;
  }
  if (typeof p.defaultPersona === "string" && VALID_PERSONAS.has(p.defaultPersona as AgentPersonaId)) {
    patch.defaultPersona = p.defaultPersona as AgentPersonaId;
  }
  if (
    typeof p.defaultOrchestrationMode === "string" &&
    VALID_ORCHESTRATION_MODES.has(p.defaultOrchestrationMode as OrchestrationMode)
  ) {
    patch.defaultOrchestrationMode = p.defaultOrchestrationMode as OrchestrationMode;
  }
  const VALID_PROFILE_PROVIDERS = new Set<ProviderId>([
    "lyber",
    "openai",
    "anthropic",
    "gemini",
    "deepseek",
    "openrouter",
    "ollama",
    "lmstudio",
    "custom",
  ]);
  if (typeof p.defaultProvider === "string" && VALID_PROFILE_PROVIDERS.has(p.defaultProvider as ProviderId)) {
    patch.defaultProvider = p.defaultProvider as ProviderId;
  }
  if (p.defaultModelByProvider && typeof p.defaultModelByProvider === "object" && !Array.isArray(p.defaultModelByProvider)) {
    const cleanMap: Partial<Record<ProviderId, string>> = {};
    for (const [prov, model] of Object.entries(p.defaultModelByProvider as Record<string, unknown>)) {
      if (VALID_PROFILE_PROVIDERS.has(prov as ProviderId) && typeof model === "string") {
        const cleanModel = model.trim().slice(0, 200);
        if (cleanModel) {
          cleanMap[prov as ProviderId] = cleanModel;
        }
      }
    }
    if (Object.keys(cleanMap).length > 0) {
      patch.defaultModelByProvider = cleanMap;
    }
  }
  if (typeof p.autoCheckUpdates === "boolean") {
    patch.autoCheckUpdates = p.autoCheckUpdates;
  }
  if (typeof p.includeBetaUpdates === "boolean") {
    patch.includeBetaUpdates = p.includeBetaUpdates;
  }
  if (p.customThemeOverrides === null) {
    patch.customThemeOverrides = null;
    patch.customThemeName = null;
  } else if (p.customThemeOverrides !== undefined) {
    const cleanOverrides = sanitizeCustomThemeOverrides(p.customThemeOverrides);
    if (cleanOverrides) {
      patch.customThemeOverrides = cleanOverrides;
      if (typeof p.customThemeName === "string" && p.customThemeName.trim()) {
        patch.customThemeName = p.customThemeName.trim().slice(0, 80);
      }
    }
  }
  if (
    p.keybindingOverrides &&
    typeof p.keybindingOverrides === "object" &&
    !Array.isArray(p.keybindingOverrides)
  ) {
    patch.keybindingOverrides = sanitizeKeybindingOverrides(p.keybindingOverrides);
  }
  if (Array.isArray(p.customPromptSnippets)) {
    patch.customPromptSnippets = sanitizeCustomPromptSnippets(p.customPromptSnippets);
  }

  const appliedCount = Object.keys(patch).length;
  if (appliedCount === 0) {
    return { ok: false, error: "Profile contained no recognized preference fields." };
  }

  return { ok: true, patch, appliedCount };
}
