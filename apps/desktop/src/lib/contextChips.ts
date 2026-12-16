// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { BgProcessInfo, ContextChip, FindingItem, HttpRecord } from "@abliterated/contracts";

function truncateBounded(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  let end = maxChars;
  if (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      end -= 1;
    }
  }
  return `${text.slice(0, end)}\n… [truncated ${text.length - end} chars]`;
}

export function buildHttpContextChip(
  rec: Pick<
    HttpRecord,
    "id" | "method" | "url" | "status" | "durationMs" | "reqHeaders" | "reqBody" | "resHeaders" | "resBody" | "tags"
  >
): ContextChip {
  const reqHdrs = Object.entries(rec.reqHeaders ?? {})
    .slice(0, 24)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  const resHdrs = Object.entries(rec.resHeaders ?? {})
    .slice(0, 24)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  const parts = [
    `HTTP ${rec.method} ${rec.url}`,
    `Status: ${rec.status} (${rec.durationMs}ms)${rec.tags?.length ? ` · Tags: ${rec.tags.join(", ")}` : ""}`,
  ];
  if (reqHdrs) parts.push(`--- Request Headers ---\n${truncateBounded(reqHdrs, 1400)}`);
  if (rec.reqBody?.trim()) parts.push(`--- Request Body ---\n${truncateBounded(rec.reqBody, 2200)}`);
  if (resHdrs) parts.push(`--- Response Headers ---\n${truncateBounded(resHdrs, 1400)}`);
  if (rec.resBody?.trim()) parts.push(`--- Response Body ---\n${truncateBounded(rec.resBody, 3200)}`);

  return {
    id: `http:${rec.id}`,
    kind: "http",
    label: `@${rec.id.toUpperCase()}`,
    detail: `${rec.method} ${rec.url} (${rec.status})`,
    payload: parts.join("\n\n"),
  };
}

export function buildFindingContextChip(f: FindingItem): ContextChip {
  const location = f.filePath
    ? `${f.filePath}${f.lineNumber ? `:${f.lineNumber}` : ""}`
    : f.target || "workspace";
  const cvssLabel =
    typeof f.cvss === "number" && Number.isFinite(f.cvss) ? `CVSS ${f.cvss.toFixed(1)}` : null;
  const lines = [
    `[${f.severity.toUpperCase()}${cvssLabel ? ` · ${cvssLabel}` : ""}${f.cvssVector ? ` · ${f.cvssVector}` : ""}] ${f.title}`,
    `Location: ${location} · Status: ${f.status}`,
  ];
  if (f.description?.trim()) lines.push(`Description:\n${truncateBounded(f.description.trim(), 1600)}`);
  if (f.sourceSinkTrace?.length) {
    lines.push(`Source -> Sink Trace:\n${truncateBounded(f.sourceSinkTrace.join("\n"), 1200)}`);
  }
  if (f.poc?.trim()) lines.push(`Verification / PoC:\n${truncateBounded(f.poc.trim(), 1400)}`);
  if (f.remediation?.trim()) lines.push(`Remediation:\n${truncateBounded(f.remediation.trim(), 1200)}`);

  return {
    id: `finding:${f.id}`,
    kind: "finding",
    label: `${f.id}: ${f.title}`,
    detail: `${f.severity.toUpperCase()}${cvssLabel ? ` · ${cvssLabel}` : ""} · ${location}`,
    payload: lines.join("\n\n"),
  };
}

export function buildBgProcessContextChip(proc: BgProcessInfo, logExcerpt?: string): ContextChip {
  const lines = [
    `Background Process: ${proc.label} (${proc.id})`,
    `Status: ${proc.status}${proc.exitCode != null ? ` (exit ${proc.exitCode})` : ""} · PID: ${proc.pid ?? "n/a"}`,
    `Command: ${proc.command}`,
    `CWD: ${proc.cwd}`,
  ];
  if (logExcerpt?.trim()) {
    lines.push(`--- Recent Output ---\n${truncateBounded(logExcerpt.trim(), 3200)}`);
  }
  return {
    id: `bg:${proc.id}`,
    kind: "terminal",
    label: `BG: ${proc.label}`,
    detail: `${proc.status} · ${proc.command.slice(0, 48)}`,
    payload: lines.join("\n\n"),
  };
}
