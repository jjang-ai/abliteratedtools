// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { Severity } from "@abliterated/contracts";

export type CvssAV = "N" | "A" | "L" | "P";
export type CvssAC = "L" | "H";
export type CvssPR = "N" | "L" | "H";
export type CvssUI = "N" | "R";
export type CvssS = "U" | "C";
export type CvssCIA = "N" | "L" | "H";

export interface Cvss31Metrics {
  AV: CvssAV;
  AC: CvssAC;
  PR: CvssPR;
  UI: CvssUI;
  S: CvssS;
  C: CvssCIA;
  I: CvssCIA;
  A: CvssCIA;
}

export interface Cvss31Result {
  score: number;
  severity: Severity;
  ratingLabel: "None" | "Low" | "Medium" | "High" | "Critical";
  vector: string;
  impactSubScore: number;
  exploitabilitySubScore: number;
}

export const DEFAULT_CVSS31_METRICS: Cvss31Metrics = {
  AV: "N",
  AC: "L",
  PR: "N",
  UI: "N",
  S: "U",
  C: "L",
  I: "L",
  A: "N",
};

const AV_WEIGHTS: Record<CvssAV, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_WEIGHTS: Record<CvssAC, number> = { L: 0.77, H: 0.44 };
const PR_WEIGHTS_UNCHANGED: Record<CvssPR, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_WEIGHTS_CHANGED: Record<CvssPR, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI_WEIGHTS: Record<CvssUI, number> = { N: 0.85, R: 0.62 };
const CIA_WEIGHTS: Record<CvssCIA, number> = { N: 0.0, L: 0.22, H: 0.56 };

/**
 * Official FIRST CVSS v3.1 Appendix A Roundup function (exact integer arithmetic to avoid IEEE-754 drift).
 */
export function cvss31RoundUp(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000.0;
  }
  return (Math.floor(intInput / 10000) + 1) / 10.0;
}

export function formatCvss31Vector(m: Cvss31Metrics): string {
  return `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`;
}

export function parseCvss31Vector(raw: string): Cvss31Metrics | null {
  const trimmed = raw.trim();
  const re =
    /^CVSS:3\.1\/AV:([NALP])\/AC:([LH])\/PR:([NLH])\/UI:([NR])\/S:([UC])\/C:([NLH])\/I:([NLH])\/A:([NLH])$/;
  const match = re.exec(trimmed);
  if (!match) return null;
  return {
    AV: match[1] as CvssAV,
    AC: match[2] as CvssAC,
    PR: match[3] as CvssPR,
    UI: match[4] as CvssUI,
    S: match[5] as CvssS,
    C: match[6] as CvssCIA,
    I: match[7] as CvssCIA,
    A: match[8] as CvssCIA,
  };
}

export function scoreToCvssSeverity(score: number): {
  severity: Severity;
  ratingLabel: Cvss31Result["ratingLabel"];
} {
  if (score >= 9.0) return { severity: "critical", ratingLabel: "Critical" };
  if (score >= 7.0) return { severity: "high", ratingLabel: "High" };
  if (score >= 4.0) return { severity: "medium", ratingLabel: "Medium" };
  if (score >= 0.1) return { severity: "low", ratingLabel: "Low" };
  return { severity: "info", ratingLabel: "None" };
}

/**
 * Deterministic FIRST.org CVSS v3.1 Base Score calculation.
 */
export function computeCvss31(m: Cvss31Metrics): Cvss31Result {
  const iss = 1 - (1 - CIA_WEIGHTS[m.C]) * (1 - CIA_WEIGHTS[m.I]) * (1 - CIA_WEIGHTS[m.A]);
  const impact =
    m.S === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const prWeight = m.S === "C" ? PR_WEIGHTS_CHANGED[m.PR] : PR_WEIGHTS_UNCHANGED[m.PR];
  const exploitability = 8.22 * AV_WEIGHTS[m.AV] * AC_WEIGHTS[m.AC] * prWeight * UI_WEIGHTS[m.UI];

  let score = 0;
  if (impact > 0) {
    if (m.S === "U") {
      score = cvss31RoundUp(Math.min(impact + exploitability, 10));
    } else {
      score = cvss31RoundUp(Math.min(1.08 * (impact + exploitability), 10));
    }
  }
  const { severity, ratingLabel } = scoreToCvssSeverity(score);
  return {
    score,
    severity,
    ratingLabel,
    vector: formatCvss31Vector(m),
    impactSubScore: Math.max(0, Math.round(impact * 10) / 10),
    exploitabilitySubScore: Math.round(exploitability * 10) / 10,
  };
}

export const CVSS31_METRIC_GROUPS: Array<{
  key: keyof Cvss31Metrics;
  label: string;
  options: Array<{ value: string; label: string; title: string }>;
}> = [
  {
    key: "AV",
    label: "Attack Vector",
    options: [
      { value: "N", label: "Network", title: "Remotely exploitable across a network" },
      { value: "A", label: "Adjacent", title: "Requires adjacent network (LAN/Bluetooth/Wi-Fi)" },
      { value: "L", label: "Local", title: "Requires local access or local session" },
      { value: "P", label: "Physical", title: "Requires physical access to device" },
    ],
  },
  {
    key: "AC",
    label: "Complexity",
    options: [
      { value: "L", label: "Low", title: "No special conditions required" },
      { value: "H", label: "High", title: "Depends on race conditions or specific config" },
    ],
  },
  {
    key: "PR",
    label: "Privileges",
    options: [
      { value: "N", label: "None", title: "Unauthenticated" },
      { value: "L", label: "Low", title: "Standard user privileges" },
      { value: "H", label: "High", title: "Administrative privileges" },
    ],
  },
  {
    key: "UI",
    label: "User Interact",
    options: [
      { value: "N", label: "None", title: "No user interaction required" },
      { value: "R", label: "Required", title: "Requires victim click or action" },
    ],
  },
  {
    key: "S",
    label: "Scope",
    options: [
      { value: "U", label: "Unchanged", title: "Impact confined to vulnerable component" },
      { value: "C", label: "Changed", title: "Impact crosses security boundary" },
    ],
  },
  {
    key: "C",
    label: "Confidentiality",
    options: [
      { value: "N", label: "None", title: "No confidentiality impact" },
      { value: "L", label: "Low", title: "Partial/constrained disclosure" },
      { value: "H", label: "High", title: "Total or critical disclosure" },
    ],
  },
  {
    key: "I",
    label: "Integrity",
    options: [
      { value: "N", label: "None", title: "No integrity impact" },
      { value: "L", label: "Low", title: "Limited data modification" },
      { value: "H", label: "High", title: "Complete compromise of integrity" },
    ],
  },
  {
    key: "A",
    label: "Availability",
    options: [
      { value: "N", label: "None", title: "No availability impact" },
      { value: "L", label: "Low", title: "Reduced performance or intermittent outage" },
      { value: "H", label: "High", title: "Total denial of service" },
    ],
  },
];
