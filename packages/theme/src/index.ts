// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { ThemeId } from "@abliterated/contracts";

export interface ThemePalette {
  id: ThemeId;
  name: string;
  appearance: "dark" | "light";
  description: string;
  tokens: {
    bgVoid: string;
    bgCanvas: string;
    bgSurface: string;
    bgElevated: string;
    bgHover: string;
    borderHairline: string;
    borderStrong: string;
    borderHc: string;
    shadowPopover: string;
    shadowModal: string;
    backdropScrim: string;
    inkPrimary: string;
    inkSecondary: string;
    inkMuted: string;
    accentGold: string;
    accentGoldBright: string;
    accentGoldWash: string;
    accentGoldEdge: string;
    accentInk: string;
    sevCritical: string;
    sevHigh: string;
    sevMedium: string;
    sevLow: string;
    sevOk: string;
    agentThink: string;
    btnPrimaryBg: string;
    btnPrimaryHoverBg: string;
    btnSecondaryBg: string;
    btnSecondaryHoverBg: string;
    chromeBarBg: string;
    accentGradient: string;
  };
  syntax: {
    keyword: string;
    string: string;
    number: string;
    comment: string;
    type: string;
    func: string;
    variable: string;
    operator: string;
  };
}

export const THEMES: Record<ThemeId, ThemePalette> = {
  "carbon-obsidian": {
    id: "carbon-obsidian",
    name: "Carbon Obsidian",
    appearance: "dark",
    description: "Primary dark theme: ultra-clean matte obsidian black, refined zinc hairlines, crisp white ink, and pure monochrome focus.",
    tokens: {
      bgVoid: "#09090B",
      bgCanvas: "#09090B",
      bgSurface: "#0E0E11",
      bgElevated: "#141418",
      bgHover: "#1C1C22",
      borderHairline: "#1E1E24",
      borderStrong: "#303039",
      borderHc: "#6C6E7C",
      shadowPopover: "0 16px 40px rgba(0, 0, 0, 0.72), 0 0 0 1px rgba(255, 255, 255, 0.05)",
      shadowModal: "0 24px 64px rgba(0, 0, 0, 0.84), 0 0 0 1px rgba(255, 255, 255, 0.07)",
      backdropScrim: "rgba(4, 4, 6, 0.70)",
      inkPrimary: "#F4F4F5",
      inkSecondary: "#B4B6C0",
      inkMuted: "#878A96",
      accentGold: "#F4F4F5",
      accentGoldBright: "#FFFFFF",
      accentGoldWash: "rgba(255, 255, 255, 0.10)",
      accentGoldEdge: "rgba(255, 255, 255, 0.22)",
      accentInk: "#09090B",
      sevCritical: "#FF6B72",
      sevHigh: "#F59153",
      sevMedium: "#E0A83C",
      sevLow: "#B8C0CE",
      sevOk: "#47C986",
      agentThink: "#C4BEDE",
      btnPrimaryBg: "#FAFAFA",
      btnPrimaryHoverBg: "#E4E4E7",
      btnSecondaryBg: "#151519",
      btnSecondaryHoverBg: "#1E1E25",
      chromeBarBg: "#09090B",
      accentGradient: "linear-gradient(135deg, #FFFFFF 0%, #D4D4D8 60%, #A1A1AA 100%)",
    },
    syntax: {
      keyword: "F4F5F8",
      string: "8EE0A8",
      number: "F0B482",
      comment: "8A8F9B",
      type: "C5CBD6",
      func: "FFFFFF",
      variable: "D6DAE2",
      operator: "9EA4B0",
    },
  },
  "carbon-polar": {
    id: "carbon-polar",
    name: "Carbon Polar",
    appearance: "light",
    description: "Primary light theme: architectural pure-white stage, soft alabaster sidebar, subtle hairlines, and crisp solid obsidian actions.",
    tokens: {
      bgVoid: "#F7F8FA",
      bgCanvas: "#FFFFFF",
      bgSurface: "#F4F5F7",
      bgElevated: "#FFFFFF",
      bgHover: "#EAECEF",
      borderHairline: "#E5E7EB",
      borderStrong: "#C8CDD6",
      borderHc: "#525661",
      shadowPopover: "0 12px 32px rgba(9, 10, 14, 0.10), 0 2px 6px rgba(9, 10, 14, 0.05)",
      shadowModal: "0 22px 56px rgba(9, 10, 14, 0.16), 0 4px 12px rgba(9, 10, 14, 0.06)",
      backdropScrim: "rgba(9, 10, 14, 0.30)",
      inkPrimary: "#09090B",
      inkSecondary: "#3B3E47",
      inkMuted: "#565B67",
      accentGold: "#111113",
      accentGoldBright: "#000000",
      accentGoldWash: "rgba(17, 17, 19, 0.08)",
      accentGoldEdge: "rgba(17, 17, 19, 0.22)",
      accentInk: "#FFFFFF",
      sevCritical: "#B91C1C",
      sevHigh: "#9A3412",
      sevMedium: "#854D0E",
      sevLow: "#4B505E",
      sevOk: "#166534",
      agentThink: "#5B4D82",
      btnPrimaryBg: "#111113",
      btnPrimaryHoverBg: "#27272A",
      btnSecondaryBg: "#FFFFFF",
      btnSecondaryHoverBg: "#F4F5F7",
      chromeBarBg: "#FFFFFF",
      accentGradient: "linear-gradient(135deg, #09090B 0%, #3F3F46 60%, #71717A 100%)",
    },
    syntax: {
      keyword: "14161B",
      string: "166534",
      number: "9A3412",
      comment: "555A66",
      type: "383C47",
      func: "0B0C0F",
      variable: "262932",
      operator: "525764",
    },
  },
  "carbon-oled": {
    id: "carbon-oled",
    name: "Carbon Pure OLED",
    appearance: "dark",
    description: "True #000000 matte OLED black canvas with ultra-fine hairlines and crisp pure #FFFFFF monochrome actions.",
    tokens: {
      bgVoid: "#000000",
      bgCanvas: "#000000",
      bgSurface: "#08080A",
      bgElevated: "#111114",
      bgHover: "#1A1A1F",
      borderHairline: "#1A1A20",
      borderStrong: "#32323C",
      borderHc: "#727584",
      shadowPopover: "0 16px 40px rgba(0, 0, 0, 0.90), 0 0 0 1px rgba(255, 255, 255, 0.09)",
      shadowModal: "0 24px 64px rgba(0, 0, 0, 0.95), 0 0 0 1px rgba(255, 255, 255, 0.14)",
      backdropScrim: "rgba(0, 0, 0, 0.78)",
      inkPrimary: "#FFFFFF",
      inkSecondary: "#C4C6CE",
      inkMuted: "#8C8F9B",
      accentGold: "#FFFFFF",
      accentGoldBright: "#FFFFFF",
      accentGoldWash: "rgba(255, 255, 255, 0.10)",
      accentGoldEdge: "rgba(255, 255, 255, 0.28)",
      accentInk: "#000000",
      sevCritical: "#FF7077",
      sevHigh: "#FF9A5C",
      sevMedium: "#E6B03E",
      sevLow: "#C4CBD6",
      sevOk: "#46D48A",
      agentThink: "#C9C0EB",
      btnPrimaryBg: "#FFFFFF",
      btnPrimaryHoverBg: "#E4E4E7",
      btnSecondaryBg: "#121216",
      btnSecondaryHoverBg: "#1B1B21",
      chromeBarBg: "#000000",
      accentGradient: "linear-gradient(135deg, #FFFFFF 0%, #D4D4D8 60%, #9497A3 100%)",
    },
    syntax: {
      keyword: "FFFFFF",
      string: "7CE89A",
      number: "FFA861",
      comment: "8E93A0",
      type: "CFD4DF",
      func: "FFFFFF",
      variable: "E2E5EC",
      operator: "B0B5C2",
    },
  },
  "lyber-obsidian": {
    id: "lyber-obsidian",
    name: "Lyber Obsidian",
    appearance: "dark",
    description: "Secondary theme: warm obsidian layers, marble alabaster ink, and burnished gold light-band.",
    tokens: {
      bgVoid: "#0B0B0A",
      bgCanvas: "#111110",
      bgSurface: "#161614",
      bgElevated: "#1D1D1A",
      bgHover: "#252521",
      borderHairline: "#262622",
      borderStrong: "#45453D",
      borderHc: "#6E6E62",
      shadowPopover: "0 14px 36px rgba(0, 0, 0, 0.54)",
      shadowModal: "0 22px 60px rgba(0, 0, 0, 0.68)",
      backdropScrim: "rgba(0, 0, 0, 0.56)",
      inkPrimary: "#F2F1EC",
      inkSecondary: "#B8B7AD",
      inkMuted: "#8F8E84",
      accentGold: "#E8C547",
      accentGoldBright: "#F5D55C",
      accentGoldWash: "rgba(232, 197, 71, 0.11)",
      accentGoldEdge: "rgba(232, 197, 71, 0.38)",
      accentInk: "#0B0B0A",
      sevCritical: "#F76A6A",
      sevHigh: "#F08C4B",
      sevMedium: "#C99A3E",
      sevLow: "#B5B3A6",
      sevOk: "#4EBF80",
      agentThink: "#A292E8",
      btnPrimaryBg: "linear-gradient(135deg, #F5D55C 0%, #E8C547 55%, #CCA62D 100%)",
      btnPrimaryHoverBg: "linear-gradient(135deg, #FBE27E 0%, #F2D052 55%, #DBB538 100%)",
      btnSecondaryBg: "linear-gradient(180deg, #242420 0%, #191916 100%)",
      btnSecondaryHoverBg: "linear-gradient(180deg, #2E2E29 0%, #21211D 100%)",
      chromeBarBg: "linear-gradient(180deg, #141412 0%, #0B0B0A 100%)",
      accentGradient: "linear-gradient(135deg, #F5D55C 0%, #E8C547 60%, #B89322 100%)",
    },
    syntax: {
      keyword: "E8C547",
      string: "89C997",
      number: "F09F6B",
      comment: "8B8A80",
      type: "D4CFBE",
      func: "F2F1EC",
      variable: "D6D5CC",
      operator: "B3B2A8",
    },
  },
  "lyber-oled": {
    id: "lyber-oled",
    name: "Lyber Pure OLED",
    appearance: "dark",
    description: "Secondary OLED theme: true black (#000) canvas paired with signature #FFD700 gold.",
    tokens: {
      bgVoid: "#000000",
      bgCanvas: "#050505",
      bgSurface: "#0D0D0C",
      bgElevated: "#161614",
      bgHover: "#20201C",
      borderHairline: "#262620",
      borderStrong: "#5A5A4E",
      borderHc: "#828270",
      shadowPopover: "0 14px 36px rgba(0, 0, 0, 0.78), 0 0 0 1px rgba(255, 215, 0, 0.14)",
      shadowModal: "0 24px 64px rgba(0, 0, 0, 0.88), 0 0 0 1px rgba(255, 215, 0, 0.18)",
      backdropScrim: "rgba(0, 0, 0, 0.72)",
      inkPrimary: "#FFFFFF",
      inkSecondary: "#CECEC8",
      inkMuted: "#94948A",
      accentGold: "#FFD700",
      accentGoldBright: "#FFE766",
      accentGoldWash: "rgba(255, 215, 0, 0.13)",
      accentGoldEdge: "rgba(255, 215, 0, 0.45)",
      accentInk: "#000000",
      sevCritical: "#FF6B6B",
      sevHigh: "#FF9A57",
      sevMedium: "#D9A83B",
      sevLow: "#C4C2B6",
      sevOk: "#46D185",
      agentThink: "#B4A3FF",
      btnPrimaryBg: "linear-gradient(135deg, #FFE86E 0%, #FFD700 55%, #D9B300 100%)",
      btnPrimaryHoverBg: "linear-gradient(135deg, #FFF099 0%, #FFE033 55%, #E6BF00 100%)",
      btnSecondaryBg: "linear-gradient(180deg, #1E1E1B 0%, #121210 100%)",
      btnSecondaryHoverBg: "linear-gradient(180deg, #292924 0%, #1B1B18 100%)",
      chromeBarBg: "linear-gradient(180deg, #0E0E0C 0%, #000000 100%)",
      accentGradient: "linear-gradient(135deg, #FFE86E 0%, #FFD700 60%, #C29E00 100%)",
    },
    syntax: {
      keyword: "FFD700",
      string: "66D99A",
      number: "FF9E64",
      comment: "8E8E84",
      type: "DDD8C6",
      func: "FFFFFF",
      variable: "E2E2DC",
      operator: "C9C9C4",
    },
  },
};

export type AccentIntensity = "subtle" | "standard" | "vivid";

function scaleRgbaAlpha(color: string, multiplier: number, maxAlpha = 0.72): string {
  const m = color.match(/^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9.]+)\s*\)$/i);
  if (!m) return color;
  const parsedAlpha = Number(m[4]);
  if (!Number.isFinite(parsedAlpha) || !Number.isFinite(multiplier) || !Number.isFinite(maxAlpha)) {
    return color;
  }
  const alpha = Math.max(0.03, Math.min(maxAlpha, parsedAlpha * multiplier));
  return `rgba(${m[1]}, ${m[2]}, ${m[3]}, ${Number(alpha.toFixed(3))})`;
}

export function resolveAccentIntensityTokens(
  palette: ThemePalette,
  intensity: AccentIntensity = "standard"
): { accentGoldWash: string; accentGoldEdge: string } {
  const { accentGoldWash, accentGoldEdge } = palette.tokens;
  if (intensity === "subtle") {
    return {
      accentGoldWash: scaleRgbaAlpha(accentGoldWash, 0.55, 0.45),
      accentGoldEdge: scaleRgbaAlpha(accentGoldEdge, 0.58, 0.55),
    };
  }
  if (intensity === "vivid") {
    return {
      accentGoldWash: scaleRgbaAlpha(accentGoldWash, 1.65, 0.28),
      accentGoldEdge: scaleRgbaAlpha(accentGoldEdge, 1.48, 0.68),
    };
  }
  return { accentGoldWash, accentGoldEdge };
}

export function resolveThemePalette(themeId: string | ThemeId): ThemePalette {
  if (themeId in THEMES) return THEMES[themeId as ThemeId];
  // Backward-compatible migration from legacy cobalt-* saved preferences
  if (themeId === "cobalt-polar") return THEMES["carbon-polar"];
  if (themeId === "cobalt-oled") return THEMES["carbon-oled"];
  return THEMES["carbon-obsidian"];
}

export function applyThemeToDocument(
  themeId: ThemeId,
  options?: {
    accentIntensity?: AccentIntensity;
    uiFontSize?: number;
    uiZoom?: number;
    highContrastBorders?: boolean;
    reducedMotion?: boolean;
    alwaysFocusRings?: boolean;
  }
): ThemePalette {
  const palette = resolveThemePalette(themeId);
  const root = document.documentElement;
  const t = palette.tokens;
  const intensity: AccentIntensity =
    options?.accentIntensity === "subtle" || options?.accentIntensity === "vivid"
      ? options.accentIntensity
      : "standard";
  const accentScaled = resolveAccentIntensityTokens(palette, intensity);
  const rawZoom =
    typeof options?.uiZoom === "number" && Number.isFinite(options.uiZoom) ? options.uiZoom : 100;
  const clampedZoom = Math.max(80, Math.min(130, rawZoom));
  const rawFont =
    typeof options?.uiFontSize === "number" && Number.isFinite(options.uiFontSize) ? options.uiFontSize : 12;
  const clampedFont = Math.max(10, Math.min(16, rawFont));
  const zoomScale = clampedZoom / 100;
  const effectiveFontPx = (clampedFont * zoomScale).toFixed(2);

  root.dataset.theme = palette.id;
  root.dataset.appearance = palette.appearance;
  root.dataset.accentIntensity = intensity;
  root.dataset.hcBorders = options?.highContrastBorders ? "true" : "false";
  root.dataset.reducedMotion = options?.reducedMotion ? "true" : "false";
  root.dataset.focusRings = options?.alwaysFocusRings ? "true" : "false";

  const vars: Record<string, string> = {
    "--bg-void": t.bgVoid,
    "--bg-canvas": t.bgCanvas,
    "--bg-surface": t.bgSurface,
    "--bg-elevated": t.bgElevated,
    "--bg-hover": t.bgHover,
    "--border-hairline": options?.highContrastBorders ? t.borderHc : t.borderHairline,
    "--border-strong": options?.highContrastBorders ? t.borderHc : t.borderStrong,
    "--shadow-popover": t.shadowPopover,
    "--shadow-modal": t.shadowModal,
    "--backdrop-scrim": t.backdropScrim,
    "--ink-primary": t.inkPrimary,
    "--ink-secondary": t.inkSecondary,
    "--ink-muted": t.inkMuted,
    "--accent-gold": t.accentGold,
    "--accent-gold-bright": t.accentGoldBright,
    "--accent-gold-wash": accentScaled.accentGoldWash,
    "--accent-gold-edge": accentScaled.accentGoldEdge,
    "--accent-ink": t.accentInk,
    "--sev-critical": t.sevCritical,
    "--sev-high": t.sevHigh,
    "--sev-medium": t.sevMedium,
    "--sev-low": t.sevLow,
    "--sev-ok": t.sevOk,
    "--agent-think": t.agentThink,
    "--btn-primary-bg": t.btnPrimaryBg,
    "--btn-primary-hover-bg": t.btnPrimaryHoverBg,
    "--btn-secondary-bg": t.btnSecondaryBg,
    "--btn-secondary-hover-bg": t.btnSecondaryHoverBg,
    "--chrome-bar-bg": t.chromeBarBg,
    "--accent-gradient": t.accentGradient,
    "--ui-font-size": `${effectiveFontPx}px`,
    "--ui-zoom": zoomScale.toFixed(2),
  };

  for (const [key, val] of Object.entries(vars)) {
    root.style.setProperty(key, val);
  }
  return palette;
}

function clampByte(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(255, Math.round(n)));
}

function toHex2(n: number): string {
  return clampByte(n).toString(16).padStart(2, "0").toUpperCase();
}

/**
 * Converts a CSS hex (`#RGB`, `#RRGGBB`, `#RRGGBBAA`) or `rgb(...)`/`rgba(...)` color into
 * a strict `#RRGGBB` or `#RRGGBBAA` string accepted by Monaco `defineTheme` (`Color.fromHex`).
 */
export function cssColorToMonacoHex(color: string, alphaOverride?: number): string {
  if (typeof color !== "string") return "#000000";
  const s = color.trim();
  let r = 0;
  let g = 0;
  let b = 0;
  let a = 1;

  if (s.startsWith("#")) {
    const hex = s.slice(1);
    if (!/^[0-9a-f]+$/i.test(hex)) return "#000000";
    if (hex.length === 3 || hex.length === 4) {
      r = parseInt(hex[0] + hex[0], 16);
      g = parseInt(hex[1] + hex[1], 16);
      b = parseInt(hex[2] + hex[2], 16);
      a = hex.length === 4 ? parseInt(hex[3] + hex[3], 16) / 255 : 1;
    } else if (hex.length === 6 || hex.length === 8) {
      r = parseInt(hex.slice(0, 2), 16);
      g = parseInt(hex.slice(2, 4), 16);
      b = parseInt(hex.slice(4, 6), 16);
      a = hex.length === 8 ? parseInt(hex.slice(6, 8), 16) / 255 : 1;
    } else {
      return "#000000";
    }
  } else {
    const m = /^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i.exec(s);
    if (!m) return "#000000";
    r = Number(m[1]);
    g = Number(m[2]);
    b = Number(m[3]);
    a = m[4] !== undefined ? Number(m[4]) : 1;
    if (!Number.isFinite(r) || !Number.isFinite(g) || !Number.isFinite(b) || !Number.isFinite(a)) {
      return "#000000";
    }
  }

  const effectiveAlpha =
    typeof alphaOverride === "number" && Number.isFinite(alphaOverride) ? alphaOverride : a;
  const finalAlpha = Math.max(0, Math.min(1, Number.isFinite(effectiveAlpha) ? effectiveAlpha : 1));
  const rgbHex = `#${toHex2(r)}${toHex2(g)}${toHex2(b)}`;
  return finalAlpha >= 0.999 ? rgbHex : `${rgbHex}${toHex2(finalAlpha * 255)}`;
}

export interface MonacoThemeOptions {
  accentIntensity?: AccentIntensity;
  highContrastBorders?: boolean;
}

const ALLOWED_CUSTOM_THEME_VARS = new Set<string>([
  "--bg-void",
  "--bg-canvas",
  "--bg-surface",
  "--bg-elevated",
  "--bg-hover",
  "--border-hairline",
  "--border-strong",
  "--border-hc",
  "--ink-primary",
  "--ink-secondary",
  "--ink-muted",
  "--accent-gold",
  "--accent-gold-bright",
  "--accent-gold-wash",
  "--accent-gold-edge",
  "--accent-ink",
  "--sev-critical",
  "--sev-high",
  "--sev-medium",
  "--sev-low",
  "--sev-ok",
  "--agent-think",
]);

const STRICT_SAFE_CSS_COLOR_RE =
  /^(?:#(?:[0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})|rgba?\(\s*\d{1,3}(?:\.\d+)?%?(?:\s*,\s*|\s+)\d{1,3}(?:\.\d+)?%?(?:\s*,\s*|\s+)\d{1,3}(?:\.\d+)?%?(?:\s*[,/]\s*(?:0|1|0?\.\d+|\d{1,3}%))?\s*\)|hsla?\(\s*\d{1,3}(?:\.\d+)?(?:deg|rad|grad|turn)?(?:\s*,\s*|\s+)\d{1,3}(?:\.\d+)?%(?:\s*,\s*|\s+)\d{1,3}(?:\.\d+)?%(?:\s*[,/]\s*(?:0|1|0?\.\d+|\d{1,3}%))?\s*\))$/i;

/**
 * Strictly validates custom theme CSS variable overrides against an explicit theme-token allowlist
 * and strict CSS color syntax (forbidding parenthesis breakout, `url(...)`, or arbitrary properties).
 */
export function sanitizeSafeCustomThemeOverrides(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const out: Record<string, string> = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (count >= 48) break;
    if (!ALLOWED_CUSTOM_THEME_VARS.has(k)) continue;
    if (typeof v !== "string") continue;
    const trimmed = v.trim();
    if (!STRICT_SAFE_CSS_COLOR_RE.test(trimmed)) continue;
    out[k] = trimmed;
    count += 1;
  }
  return count > 0 ? out : null;
}

export function mergeCustomOverridesIntoPalette(
  palette: ThemePalette,
  overrides?: Record<string, string> | null
): ThemePalette {
  const safe = sanitizeSafeCustomThemeOverrides(overrides);
  if (!safe) return palette;
  const pick = (cssVar: string, fallback: string) => {
    const val = safe[cssVar];
    return typeof val === "string" && val.trim() ? val.trim() : fallback;
  };
  const t = palette.tokens;
  return {
    ...palette,
    tokens: {
      ...t,
      bgVoid: pick("--bg-void", t.bgVoid),
      bgCanvas: pick("--bg-canvas", t.bgCanvas),
      bgSurface: pick("--bg-surface", t.bgSurface),
      bgElevated: pick("--bg-elevated", t.bgElevated),
      bgHover: pick("--bg-hover", t.bgHover),
      borderHairline: pick("--border-hairline", t.borderHairline),
      borderStrong: pick("--border-strong", t.borderStrong),
      borderHc: pick("--border-hc", t.borderHc),
      inkPrimary: pick("--ink-primary", t.inkPrimary),
      inkSecondary: pick("--ink-secondary", t.inkSecondary),
      inkMuted: pick("--ink-muted", t.inkMuted),
      accentGold: pick("--accent-gold", t.accentGold),
      accentGoldBright: pick("--accent-gold-bright", t.accentGoldBright),
      accentInk: pick("--accent-ink", t.accentInk),
    },
  };
}

export function buildMonacoTheme(palette: ThemePalette, options?: MonacoThemeOptions) {
  const t = palette.tokens;
  const s = palette.syntax;
  const isDark = palette.appearance === "dark";
  const intensity: AccentIntensity =
    options?.accentIntensity === "subtle" || options?.accentIntensity === "vivid"
      ? options.accentIntensity
      : "standard";
  const borderColor = options?.highContrastBorders ? t.borderHc : t.borderStrong;
  const subtleBorder = options?.highContrastBorders ? t.borderHc : t.borderHairline;

  const selectionAlpha = isDark
    ? intensity === "subtle"
      ? 0.2
      : intensity === "vivid"
        ? 0.34
        : 0.27
    : intensity === "subtle"
      ? 0.16
      : intensity === "vivid"
        ? 0.28
        : 0.22;
  const scrollBaseAlpha = options?.highContrastBorders ? 0.5 : isDark ? 0.36 : 0.44;
  const scrollHoverAlpha = options?.highContrastBorders ? 0.72 : isDark ? 0.56 : 0.64;
  const scrollActiveAlpha = options?.highContrastBorders ? 0.85 : 0.75;

  const secondBracket =
    palette.id.startsWith("carbon-") || t.accentGold.toLowerCase() === t.sevLow.toLowerCase()
      ? isDark
        ? "#47C986"
        : "#166534"
      : t.sevLow;

  return {
    base: isDark ? ("vs-dark" as const) : ("vs" as const),
    inherit: true,
    rules: [
      { token: "comment", foreground: s.comment, fontStyle: "italic" },
      { token: "keyword", foreground: s.keyword, fontStyle: "bold" },
      { token: "string", foreground: s.string },
      { token: "number", foreground: s.number },
      { token: "type", foreground: s.type },
      { token: "function", foreground: s.func },
      { token: "entity.name.function", foreground: s.func },
      { token: "identifier", foreground: s.variable },
      { token: "operator", foreground: s.operator },
      { token: "delimiter", foreground: s.operator },
    ],
    colors: {
      "editor.background": cssColorToMonacoHex(t.bgCanvas),
      "editor.foreground": cssColorToMonacoHex(t.inkPrimary),
      "editorLineNumber.foreground": cssColorToMonacoHex(t.inkMuted),
      "editorLineNumber.activeForeground": cssColorToMonacoHex(t.accentGold),
      "editorCursor.foreground": cssColorToMonacoHex(t.accentGold),
      "editor.selectionBackground": cssColorToMonacoHex(t.accentGold, selectionAlpha),
      "editor.inactiveSelectionBackground": cssColorToMonacoHex(t.accentGold, selectionAlpha * 0.55),
      "editor.selectionHighlightBackground": cssColorToMonacoHex(t.accentGold, selectionAlpha * 0.48),
      "editor.wordHighlightBackground": cssColorToMonacoHex(t.sevLow, isDark ? 0.2 : 0.16),
      "editor.findMatchBackground": cssColorToMonacoHex(t.accentGold, isDark ? 0.42 : 0.34),
      "editor.findMatchHighlightBackground": cssColorToMonacoHex(t.accentGold, isDark ? 0.2 : 0.18),
      "editor.findMatchBorder": cssColorToMonacoHex(t.accentGold),
      "editor.lineHighlightBackground": cssColorToMonacoHex(t.bgSurface),
      "editorGutter.background": cssColorToMonacoHex(t.bgCanvas),
      "editorStickyScroll.background": cssColorToMonacoHex(t.bgSurface),
      "editorStickyScrollHover.background": cssColorToMonacoHex(t.bgHover),
      "editorStickyScroll.border": cssColorToMonacoHex(borderColor),
      "editorStickyScroll.shadow": cssColorToMonacoHex(
        isDark ? "#000000" : t.inkPrimary,
        isDark ? 0.45 : 0.14
      ),
      "editorWhitespace.foreground": cssColorToMonacoHex(
        t.inkMuted,
        options?.highContrastBorders ? 0.65 : isDark ? 0.42 : 0.48
      ),
      "editorIndentGuide.background1": cssColorToMonacoHex(subtleBorder, isDark ? 0.7 : 0.75),
      "editorIndentGuide.activeBackground1": cssColorToMonacoHex(t.accentGold, isDark ? 0.65 : 0.7),
      "editorBracketHighlight.foreground1": cssColorToMonacoHex(t.accentGold),
      "editorBracketHighlight.foreground2": cssColorToMonacoHex(secondBracket),
      "editorBracketHighlight.foreground3": cssColorToMonacoHex(t.agentThink),
      "editorBracketHighlight.unexpectedBracket.foreground": cssColorToMonacoHex(t.sevCritical),
      "editorBracketPairGuide.activeBackground1": cssColorToMonacoHex(t.accentGold, 0.55),
      "editorBracketPairGuide.activeBackground2": cssColorToMonacoHex(secondBracket, 0.55),
      "editorBracketPairGuide.activeBackground3": cssColorToMonacoHex(t.agentThink, 0.55),
      "diffEditor.insertedTextBackground": cssColorToMonacoHex(t.sevOk, isDark ? 0.2 : 0.16),
      "diffEditor.insertedLineBackground": cssColorToMonacoHex(t.sevOk, isDark ? 0.12 : 0.1),
      "diffEditor.removedTextBackground": cssColorToMonacoHex(t.sevCritical, isDark ? 0.22 : 0.16),
      "diffEditor.removedLineBackground": cssColorToMonacoHex(t.sevCritical, isDark ? 0.12 : 0.1),
      "diffEditor.diagonalFill": cssColorToMonacoHex(subtleBorder, 0.55),
      "diffEditor.border": cssColorToMonacoHex(borderColor),
      "editorWidget.background": cssColorToMonacoHex(t.bgElevated),
      "editorWidget.foreground": cssColorToMonacoHex(t.inkPrimary),
      "editorWidget.border": cssColorToMonacoHex(borderColor),
      "editorHoverWidget.background": cssColorToMonacoHex(t.bgElevated),
      "editorHoverWidget.foreground": cssColorToMonacoHex(t.inkPrimary),
      "editorHoverWidget.border": cssColorToMonacoHex(borderColor),
      "editorSuggestWidget.background": cssColorToMonacoHex(t.bgElevated),
      "editorSuggestWidget.border": cssColorToMonacoHex(borderColor),
      "editorSuggestWidget.foreground": cssColorToMonacoHex(t.inkPrimary),
      "editorSuggestWidget.selectedBackground": cssColorToMonacoHex(t.bgHover),
      "editorSuggestWidget.highlightForeground": cssColorToMonacoHex(t.accentGold),
      "input.background": cssColorToMonacoHex(t.bgCanvas),
      "input.foreground": cssColorToMonacoHex(t.inkPrimary),
      "input.border": cssColorToMonacoHex(borderColor),
      "focusBorder": cssColorToMonacoHex(t.accentGold),
      "editorError.foreground": cssColorToMonacoHex(t.sevCritical),
      "editorWarning.foreground": cssColorToMonacoHex(t.sevMedium),
      "editorInfo.foreground": cssColorToMonacoHex(t.sevLow),
      "scrollbarSlider.background": cssColorToMonacoHex(t.inkMuted, scrollBaseAlpha),
      "scrollbarSlider.hoverBackground": cssColorToMonacoHex(t.inkSecondary, scrollHoverAlpha),
      "scrollbarSlider.activeBackground": cssColorToMonacoHex(t.inkSecondary, scrollActiveAlpha),
    },
  };
}

export function buildXtermTheme(palette: ThemePalette, accentIntensity?: AccentIntensity) {
  const t = palette.tokens;
  const isLight = palette.appearance === "light";
  const isLyber = palette.id.startsWith("lyber-");
  const accentScaled = resolveAccentIntensityTokens(palette, accentIntensity);
  return {
    background: t.bgSurface,
    foreground: t.inkPrimary,
    cursor: t.accentGold,
    cursorAccent: t.accentInk,
    selectionBackground: isLight
      ? scaleRgbaAlpha(accentScaled.accentGoldWash, 2.8, 0.32)
      : scaleRgbaAlpha(accentScaled.accentGoldWash, 1.9, 0.34),
    black: isLight ? "#1E222B" : t.bgVoid,
    red: t.sevCritical,
    green: t.sevOk,
    yellow: isLight ? "#854D0E" : isLyber ? t.accentGold : "#E5B567",
    blue: t.sevLow,
    magenta: t.agentThink,
    cyan: isLight ? "#0F626A" : "#56D4DD",
    white: isLight ? "#94A3B8" : t.inkPrimary,
    brightBlack: t.inkMuted,
    brightRed: t.sevCritical,
    brightGreen: t.sevOk,
    brightYellow: isLight ? "#713F12" : isLyber ? t.accentGoldBright : "#F3C978",
    brightBlue: isLight ? "#4B505E" : "#C4CBD6",
    brightMagenta: t.agentThink,
    brightCyan: isLight ? "#0E4F55" : "#7CE8F0",
    brightWhite: isLight ? "#E2E8F0" : "#FFFFFF",
  };
}
