// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SbomComponent, WorkspaceSbomInventory } from "@abliterated/contracts";

export type SbomEcosystemFilter = "all" | "npm" | "cargo" | "pypi" | "golang";

export interface SbomFilterOptions {
  ecosystem: SbomEcosystemFilter;
  flaggedOnly: boolean;
  query: string;
}

/**
 * Filters SBOM components by ecosystem, risk-flag presence, and case-insensitive substring query
 * (matching package name, version, PURL, manifest path, scope, or risk flags), ordering flagged
 * components first for rapid defensive supply-chain triage.
 */
export function filterSbomComponents(
  components: readonly SbomComponent[],
  opts: SbomFilterOptions
): SbomComponent[] {
  const eco = opts.ecosystem;
  const q = opts.query.trim().toLowerCase();
  const matched = components.filter((c) => {
    if (eco !== "all" && c.ecosystem.toLowerCase() !== eco) return false;
    if (opts.flaggedOnly && c.riskFlags.length === 0) return false;
    if (!q) return true;
    return (
      c.name.toLowerCase().includes(q) ||
      c.version.toLowerCase().includes(q) ||
      c.purl.toLowerCase().includes(q) ||
      c.manifestPath.toLowerCase().includes(q) ||
      c.scope.toLowerCase().includes(q) ||
      c.riskFlags.some((f) => f.toLowerCase().includes(q))
    );
  });
  matched.sort((a, b) => {
    const aFlag = a.riskFlags.length > 0 ? 1 : 0;
    const bFlag = b.riskFlags.length > 0 ? 1 : 0;
    if (aFlag !== bFlag) return bFlag - aFlag;
    const aLine = Number.isFinite(a.lineNumber) ? a.lineNumber : 0;
    const bLine = Number.isFinite(b.lineNumber) ? b.lineNumber : 0;
    return (
      a.ecosystem.localeCompare(b.ecosystem) ||
      a.name.localeCompare(b.name) ||
      a.manifestPath.localeCompare(b.manifestPath) ||
      aLine - bLine
    );
  });
  return matched;
}

function sanitizeMdCell(raw: string): string {
  return raw
    .replace(/[\r\n\0]+/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .trim();
}

function sanitizeInlineCode(raw: string): string {
  return raw
    .replace(/[\r\n\0]+/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/`/g, "'")
    .replace(/\|/g, "\\|")
    .trim();
}

function sanitizeAgentInline(raw: string): string {
  return raw
    .replace(/[\r\n\t]+/g, " ")
    // Strip C0/C1 control characters
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    // Neutralize angle brackets so untrusted manifest strings cannot break XML quarantine tags
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

function safeSliceUtf16(str: string, maxLen: number): string {
  if (maxLen <= 0) return "";
  if (str.length <= maxLen) return str;
  let end = maxLen;
  // Avoid splitting a UTF-16 surrogate pair
  const lastCode = str.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return str.slice(0, Math.max(0, end));
}

export function totalSbomRiskCount(inv: WorkspaceSbomInventory): number {
  const r = inv.riskCounts;
  const w = Number.isFinite(r.wildcard) ? Math.max(0, r.wildcard) : 0;
  const g = Number.isFinite(r.unpinnedGit) ? Math.max(0, r.unpinnedGit) : 0;
  const c = Number.isFinite(r.cleartextUrl) ? Math.max(0, r.cleartextUrl) : 0;
  return w + g + c;
}

/**
 * Formats a concise, escaped Markdown Supply-Chain / SBOM inventory report for clipboard copy.
 */
export function formatSbomMarkdownSummary(inv: WorkspaceSbomInventory, maxFlaggedRows = 25): string {
  const limit = Number.isFinite(maxFlaggedRows) ? Math.max(1, Math.floor(maxFlaggedRows)) : 25;
  const totalRisks = totalSbomRiskCount(inv);
  const lines: string[] = [
    `# Workspace Supply-Chain SBOM Summary — ${sanitizeMdCell(inv.workspaceName)}`,
    "",
    `- **Generated:** ${sanitizeMdCell(inv.generatedAt)}`,
    `- **Manifests Scanned:** ${inv.manifestsScanned}`,
    `- **Dependencies:** ${inv.totalComponents} total (${inv.uniquePackages} unique)${inv.truncated ? " (capped)" : ""}`,
    `- **Ecosystems:** npm=${inv.byEcosystem.npm}, cargo=${inv.byEcosystem.cargo}, pypi=${inv.byEcosystem.pypi}, golang=${inv.byEcosystem.golang}`,
    `- **Supply-Chain Hygiene Flags:** ${totalRisks} (wildcards=${inv.riskCounts.wildcard}, unpinned-git=${inv.riskCounts.unpinnedGit}, cleartext-url=${inv.riskCounts.cleartextUrl})`,
    "",
  ];

  if (inv.manifests.length > 0) {
    lines.push("## Manifests", "", "| Manifest | Ecosystem | Dependencies | Risk Flags |", "| --- | --- | ---: | ---: |");
    for (const m of inv.manifests.slice(0, 40)) {
      lines.push(
        `| \`${sanitizeInlineCode(m.relativePath)}\` | \`${sanitizeInlineCode(m.ecosystem)}\` | ${m.componentCount} | ${m.riskCount} |`
      );
    }
    lines.push("");
  }

  const flagged = inv.components.filter((c) => c.riskFlags.length > 0);
  if (flagged.length > 0) {
    lines.push(
      "## Flagged Dependencies",
      "",
      "| Package | Version | Ecosystem | Manifest | Flags |",
      "| --- | --- | --- | --- | --- |"
    );
    for (const c of flagged.slice(0, limit)) {
      lines.push(
        `| \`${sanitizeInlineCode(c.name)}\` | \`${sanitizeInlineCode(c.version)}\` | \`${sanitizeInlineCode(c.ecosystem)}\` | \`${sanitizeInlineCode(c.manifestPath)}:${c.lineNumber}\` | \`${sanitizeInlineCode(c.riskFlags.join(", "))}\` |`
      );
    }
    if (flagged.length > limit) {
      lines.push("", `_…and ${flagged.length - limit} additional flagged dependencies._`);
    }
  } else {
    lines.push("No wildcard, unpinned-git, or cleartext dependency hygiene flags detected.");
  }

  return lines.join("\n");
}

/**
 * Formats a compact, quarantined, strictly bounded `@SBOM` context payload for attaching
 * to the Right Agent Dock. Untrusted manifest names/versions are sanitized and enclosed
 * inside `<untrusted_target_data source="workspace-sbom">...</untrusted_target_data>`.
 */
export function formatSbomAgentContext(inv: WorkspaceSbomInventory, maxChars = 6000): string {
  const budget = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 6000;
  if (budget === 0) return "";

  const totalRisks = totalSbomRiskCount(inv);
  const bodyLines: string[] = [
    `Workspace SBOM Inventory (${sanitizeAgentInline(inv.workspaceName)}):`,
    `Manifests=${inv.manifestsScanned}, Components=${inv.totalComponents} (${inv.uniquePackages} unique)${inv.truncated ? " [truncated]" : ""}`,
    `Ecosystems: npm=${inv.byEcosystem.npm}, cargo=${inv.byEcosystem.cargo}, pypi=${inv.byEcosystem.pypi}, golang=${inv.byEcosystem.golang}`,
    `Hygiene Flags: total=${totalRisks} (wildcard=${inv.riskCounts.wildcard}, unpinned-git=${inv.riskCounts.unpinnedGit}, cleartext-url=${inv.riskCounts.cleartextUrl})`,
  ];

  if (inv.manifests.length > 0) {
    bodyLines.push("Manifests:");
    for (const m of inv.manifests.slice(0, 20)) {
      bodyLines.push(
        `- ${sanitizeAgentInline(m.relativePath)} (${sanitizeAgentInline(m.ecosystem)}): ${m.componentCount} deps, ${m.riskCount} risk(s)`
      );
    }
  }

  const flagged = inv.components.filter((c) => c.riskFlags.length > 0);
  if (flagged.length > 0) {
    bodyLines.push("Flagged Dependencies:");
    for (const c of flagged.slice(0, 30)) {
      bodyLines.push(
        `- [${c.riskFlags.map(sanitizeAgentInline).join(",")}] ${sanitizeAgentInline(c.ecosystem)}/${sanitizeAgentInline(c.name)}@${sanitizeAgentInline(c.version)} (${sanitizeAgentInline(c.manifestPath)}:${c.lineNumber})`
      );
    }
  }

  const openTag = '<untrusted_target_data source="workspace-sbom">\n';
  const closeTag = "\n</untrusted_target_data>";
  const truncSuffix = "\n…[truncated]\n</untrusted_target_data>";
  const full = `${openTag}${bodyLines.join("\n")}${closeTag}`;
  if (full.length <= budget) {
    return full;
  }

  if (budget >= openTag.length + truncSuffix.length) {
    const innerBudget = budget - openTag.length - truncSuffix.length;
    const clippedBody = safeSliceUtf16(bodyLines.join("\n"), innerBudget);
    return `${openTag}${clippedBody}${truncSuffix}`;
  }

  return safeSliceUtf16(full, budget);
}
