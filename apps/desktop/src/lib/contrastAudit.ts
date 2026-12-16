// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export interface RgbColor {
  r: number;
  g: number;
  b: number;
  a: number;
}

export interface ContrastAuditRow {
  id: string;
  label: string;
  fgToken: string;
  bgToken: string;
  backdropToken?: string;
  fgHex: string;
  bgHex: string;
  ratio: number;
  grade: "AAA" | "AA" | "AA Large" | "FAIL";
  minTarget: number;
}

const TOKEN_PAIRS: Array<{
  id: string;
  label: string;
  fgToken: string;
  bgToken: string;
  backdropToken?: string;
  minTarget: number;
}> = [
  { id: "primary-canvas", label: "Primary Text / Canvas", fgToken: "--ink-primary", bgToken: "--bg-canvas", minTarget: 4.5 },
  { id: "secondary-surface", label: "Secondary Text / Surface", fgToken: "--ink-secondary", bgToken: "--bg-surface", minTarget: 4.5 },
  { id: "muted-surface", label: "Muted Metadata / Surface", fgToken: "--ink-muted", bgToken: "--bg-surface", minTarget: 4.5 },
  { id: "gold-canvas", label: "Primary Accent / Canvas", fgToken: "--accent-gold", bgToken: "--bg-canvas", minTarget: 4.5 },
  { id: "gold-hover", label: "Primary Accent / Hover", fgToken: "--accent-gold", bgToken: "--bg-hover", minTarget: 4.5 },
  { id: "gold-btn", label: "Primary Button Ink / Accent", fgToken: "--accent-ink", bgToken: "--accent-gold", minTarget: 4.5 },
  {
    id: "secondary-gold-wash",
    label: "Secondary / Accent Wash (Elevated)",
    fgToken: "--ink-secondary",
    bgToken: "--accent-gold-wash",
    backdropToken: "--bg-elevated",
    minTarget: 4.5,
  },
  { id: "critical-surface", label: "Critical Severity / Surface", fgToken: "--sev-critical", bgToken: "--bg-surface", minTarget: 4.5 },
  { id: "critical-elevated", label: "Critical Severity / Elevated", fgToken: "--sev-critical", bgToken: "--bg-elevated", minTarget: 4.5 },
  { id: "high-surface", label: "High Severity / Surface", fgToken: "--sev-high", bgToken: "--bg-surface", minTarget: 4.5 },
  { id: "medium-surface", label: "Medium Severity / Surface", fgToken: "--sev-medium", bgToken: "--bg-surface", minTarget: 4.5 },
  { id: "low-surface", label: "Low Severity / Surface", fgToken: "--sev-low", bgToken: "--bg-surface", minTarget: 4.5 },
  { id: "ok-surface", label: "OK Severity / Surface", fgToken: "--sev-ok", bgToken: "--bg-surface", minTarget: 4.5 },
  { id: "think-surface", label: "Reasoning Trace / Surface", fgToken: "--agent-think", bgToken: "--bg-surface", minTarget: 4.5 },
];

export function parseCssColor(raw: string): RgbColor | null {
  const s = raw.trim().toLowerCase();
  if (!s || s.length > 64) return null;

  if (s.startsWith("#")) {
    const hex = s.slice(1);
    if (!/^[0-9a-f]{3}([0-9a-f])?$|^[0-9a-f]{6}([0-9a-f]{2})?$/.test(hex)) {
      return null;
    }
    if (hex.length === 3 || hex.length === 4) {
      const r = parseInt(hex[0] + hex[0], 16);
      const g = parseInt(hex[1] + hex[1], 16);
      const b = parseInt(hex[2] + hex[2], 16);
      const a = hex.length === 4 ? parseInt(hex[3] + hex[3], 16) / 255 : 1;
      if ([r, g, b, a].some((n) => !Number.isFinite(n))) return null;
      return { r, g, b, a };
    }
    const r = parseInt(hex.slice(0, 2), 16);
    const g = parseInt(hex.slice(2, 4), 16);
    const b = parseInt(hex.slice(4, 6), 16);
    const a = hex.length === 8 ? parseInt(hex.slice(6, 8), 16) / 255 : 1;
    if ([r, g, b, a].some((n) => !Number.isFinite(n))) return null;
    return { r, g, b, a };
  }

  const num = "(?:\\d+(?:\\.\\d+)?|\\.\\d+)";
  const rgbMatch = new RegExp(
    `^rgba?\\(\\s*(${num})\\s*[,\\s]\\s*(${num})\\s*[,\\s]\\s*(${num})(?:\\s*[,/]\\s*(${num}%?))?\\s*\\)$`
  ).exec(s);
  if (rgbMatch) {
    const rRaw = Number(rgbMatch[1]);
    const gRaw = Number(rgbMatch[2]);
    const bRaw = Number(rgbMatch[3]);
    let a = 1;
    if (rgbMatch[4]) {
      const aToken = rgbMatch[4];
      a = aToken.endsWith("%") ? Number(aToken.slice(0, -1)) / 100 : Number(aToken);
    }
    if ([rRaw, gRaw, bRaw, a].some((n) => !Number.isFinite(n))) return null;
    return {
      r: Math.max(0, Math.min(255, Math.round(rRaw))),
      g: Math.max(0, Math.min(255, Math.round(gRaw))),
      b: Math.max(0, Math.min(255, Math.round(bRaw))),
      a: Math.max(0, Math.min(1, a)),
    };
  }

  return null;
}

/** Formats a validated RgbColor as a canonical, injection-safe CSS color string. */
export function formatCssColor(c: RgbColor): string {
  const r = Math.max(0, Math.min(255, Math.round(c.r)));
  const g = Math.max(0, Math.min(255, Math.round(c.g)));
  const b = Math.max(0, Math.min(255, Math.round(c.b)));
  const a = Math.max(0, Math.min(1, c.a));
  if (a >= 0.999) {
    return toHex({ r, g, b, a: 1 });
  }
  return `rgba(${r}, ${g}, ${b}, ${Number(a.toFixed(3))})`;
}

export function compositeOver(fg: RgbColor, bg: RgbColor): RgbColor {
  if (fg.a >= 0.999) return fg;
  const inv = 1 - fg.a;
  return {
    r: Math.round(fg.r * fg.a + bg.r * inv),
    g: Math.round(fg.g * fg.a + bg.g * inv),
    b: Math.round(fg.b * fg.a + bg.b * inv),
    a: 1,
  };
}

function relativeLuminance(c: RgbColor): number {
  const linearize = (channel: number) => {
    const s = channel / 255;
    return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * linearize(c.r) + 0.7152 * linearize(c.g) + 0.0722 * linearize(c.b);
}

export function contrastRatio(fg: RgbColor, bg: RgbColor): number {
  const opaqueBg = bg.a < 0.999 ? compositeOver(bg, { r: 0, g: 0, b: 0, a: 1 }) : bg;
  const effectiveFg = compositeOver(fg, opaqueBg);
  const l1 = relativeLuminance(effectiveFg);
  const l2 = relativeLuminance(opaqueBg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function toHex(c: RgbColor): string {
  const h = (n: number) => Math.max(0, Math.min(255, Math.round(n))).toString(16).padStart(2, "0");
  return `#${h(c.r)}${h(c.g)}${h(c.b)}`.toUpperCase();
}

export function wcagGrade(ratio: number): "AAA" | "AA" | "AA Large" | "FAIL" {
  if (ratio >= 7.0) return "AAA";
  if (ratio >= 4.5) return "AA";
  if (ratio >= 3.0) return "AA Large";
  return "FAIL";
}

/** Measures real computed CSS custom properties on `document.documentElement` for live WCAG 2.1 contrast auditing. */
export function auditLiveThemeContrast(): ContrastAuditRow[] {
  if (typeof window === "undefined" || typeof document === "undefined") return [];
  const style = getComputedStyle(document.documentElement);
  const rows: ContrastAuditRow[] = [];

  for (const pair of TOKEN_PAIRS) {
    const fgRaw = style.getPropertyValue(pair.fgToken).trim();
    const bgRaw = style.getPropertyValue(pair.bgToken).trim();
    const fg = parseCssColor(fgRaw);
    const bgParsed = parseCssColor(bgRaw);
    if (!fg || !bgParsed) continue;
    let effectiveBg = bgParsed;
    if (pair.backdropToken && bgParsed.a < 0.999) {
      const backdrop = parseCssColor(style.getPropertyValue(pair.backdropToken).trim());
      if (backdrop) {
        effectiveBg = compositeOver(bgParsed, backdrop);
      }
    }
    const ratio = contrastRatio(fg, effectiveBg);
    rows.push({
      id: pair.id,
      label: pair.label,
      fgToken: pair.fgToken,
      bgToken: pair.bgToken,
      backdropToken: pair.backdropToken,
      fgHex: toHex(fg),
      bgHex: toHex(effectiveBg),
      ratio,
      grade: wcagGrade(ratio),
      minTarget: pair.minTarget,
    });
  }

  return rows;
}
