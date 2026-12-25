// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type {
  FindingItem,
  SastDiagnostic,
  ScopeRule,
  WorkspaceSbomInventory,
} from "@abliterated/contracts";
import {
  partitionDiagnosticsByBaseline,
  type SastBaselineSnapshot,
} from "@/lib/sastBaseline";
import type { AbliteratedIgnoreValidation } from "@/lib/policyAndReports";
import { pathBasename } from "@/lib/pathUtils";

export type PostureGateStatus = "pass" | "warn" | "fail";

export type PostureCheckId = "sast-delta" | "findings" | "sbom" | "policy" | "scope";

export interface PostureCheckItem {
  id: PostureCheckId;
  label: string;
  status: PostureGateStatus;
  summary: string;
  detail: string;
  penalty: number;
}

export interface PostureGateCounts {
  sastTotal: number;
  sastNew: number;
  sastBaselined: number;
  sastNewCritical: number;
  sastNewHigh: number;
  sastNewMedium: number;
  sastNewLow: number;
  findingsOpen: number;
  findingsOpenCritical: number;
  findingsOpenHigh: number;
  findingsOpenMedium: number;
  findingsPatched: number;
  sbomScanned: boolean;
  sbomComponents: number;
  sbomCleartext: number;
  sbomUnpinnedGit: number;
  sbomWildcard: number;
  ignoreInspected: boolean;
  ignoreWarnings: number;
  ignoreGlobalRules: number;
  scopeAllowActive: number;
  scopeDenyActive: number;
}

export interface PostureGateInput {
  workspaceName: string;
  engagementName: string;
  sastDiagnostics: readonly SastDiagnostic[];
  sastBaseline: SastBaselineSnapshot | null | undefined;
  /** Explicitly false when no SAST/Web3 sweep has run yet in this workspace; prevents false PASS 100/100. */
  sastScanned?: boolean;
  findings: readonly FindingItem[];
  sbomInventory: WorkspaceSbomInventory | null | undefined;
  ignoreValidation: AbliteratedIgnoreValidation | null | undefined;
  scopeRules: readonly ScopeRule[];
  mandatoryScopeAttestation?: boolean;
  generatedAt?: string;
}

export interface PostureGateReport {
  schemaVersion: "1.0";
  generatedAt: string;
  workspaceName: string;
  engagementName: string;
  status: PostureGateStatus;
  score: number;
  verdictSummary: string;
  counts: PostureGateCounts;
  checks: PostureCheckItem[];
}

function clampNonNegInt(n: unknown): number {
  return typeof n === "number" && Number.isFinite(n) ? Math.max(0, Math.floor(n)) : 0;
}

function sanitizeLabel(raw: string, fallback: string): string {
  const cleaned = (raw || "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    .trim();
  return cleaned || fallback;
}

function sanitizeWorkspaceDisplayName(raw: string): string {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "workspace";
  // Strip any absolute host directory segments so exported snapshots never leak local host paths
  const base = pathBasename(trimmed);
  return sanitizeLabel(base, "workspace");
}

function sanitizeMdCell(raw: string): string {
  return (raw || "")
    .replace(/[\r\n\0]+/g, " ")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .trim();
}

function sanitizeAgentInline(raw: string): string {
  return (raw || "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

function safeSliceUtf16(str: string, maxLen: number): string {
  if (maxLen <= 0) return "";
  if (str.length <= maxLen) return str;
  let end = maxLen;
  const lastCode = str.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return str.slice(0, Math.max(0, end));
}

function statusRank(status: PostureGateStatus): number {
  return status === "fail" ? 2 : status === "warn" ? 1 : 0;
}

/**
 * Evaluates a deterministic defensive Workspace Security Posture Gate across five signals:
 * 1) SAST baseline delta (new vs baselined findings by severity)
 * 2) Open engagement findings triage state
 * 3) Supply-chain SBOM dependency hygiene (cleartext URLs, unpinned Git, wildcards)
 * 4) `.abliteratedignore` policy hygiene & lint warnings
 * 5) Rules of Engagement (RoE) Scope Broker allow/deny guardrails
 */
export function evaluateWorkspacePosture(input: PostureGateInput): PostureGateReport {
  const generatedAt = sanitizeLabel(
    input.generatedAt ?? new Date().toISOString(),
    new Date(0).toISOString()
  );
  const workspaceName = sanitizeWorkspaceDisplayName(input.workspaceName);
  const engagementName = sanitizeLabel(input.engagementName, "Engagement");

  // 1. SAST Baseline Delta
  const { fresh, baselined } = partitionDiagnosticsByBaseline(
    input.sastDiagnostics,
    input.sastBaseline
  );
  let sastNewCritical = 0;
  let sastNewHigh = 0;
  let sastNewMedium = 0;
  let sastNewLow = 0;
  for (const d of fresh) {
    const sev = (d.severity || "").toLowerCase();
    if (sev === "critical") sastNewCritical += 1;
    else if (sev === "high") sastNewHigh += 1;
    else if (sev === "medium") sastNewMedium += 1;
    else if (sev === "low") sastNewLow += 1;
  }
  const sastScanned = input.sastScanned !== false || input.sastDiagnostics.length > 0;
  const sastStatus: PostureGateStatus = !sastScanned
    ? "warn"
    : sastNewCritical > 0 || sastNewHigh > 0
      ? "fail"
      : sastNewMedium > 0
        ? "warn"
        : "pass";
  const sastPenalty = !sastScanned
    ? 8
    : Math.min(
        50,
        sastNewCritical * 25 + sastNewHigh * 12 + sastNewMedium * 4 + sastNewLow
      );
  const sastCheck: PostureCheckItem = {
    id: "sast-delta",
    label: "SAST Baseline Delta",
    status: sastStatus,
    summary: !sastScanned
      ? "Not scanned yet"
      : fresh.length === 0
        ? baselined.length > 0
          ? `0 new (${baselined.length} baselined)`
          : "0 new diagnostics"
        : `${fresh.length} new (${sastNewCritical}C · ${sastNewHigh}H · ${sastNewMedium}M)`,
    detail: !sastScanned
      ? "Run a workspace SAST & Web3 sweep or import SARIF 2.1.0 results before relying on the security gate"
      : sastStatus === "fail"
        ? "Resolve new Critical/High SAST findings before shipping"
        : sastStatus === "warn"
          ? "Review new Medium SAST diagnostics or baseline acknowledged legacy issues"
          : input.sastBaseline
            ? `${baselined.length} baselined diagnostic${baselined.length === 1 ? "" : "s"} tracked`
            : "No new Critical, High, or Medium SAST regressions",
    penalty: sastPenalty,
  };

  // 2. Open Engagement Findings
  let findingsOpen = 0;
  let findingsOpenCritical = 0;
  let findingsOpenHigh = 0;
  let findingsOpenMedium = 0;
  let findingsPatched = 0;
  for (const f of input.findings) {
    const st = (f.status || "").toLowerCase();
    if (st === "patched") {
      findingsPatched += 1;
      continue;
    }
    findingsOpen += 1;
    const sev = (f.severity || "").toLowerCase();
    if (sev === "critical") findingsOpenCritical += 1;
    else if (sev === "high") findingsOpenHigh += 1;
    else if (sev === "medium") findingsOpenMedium += 1;
  }
  const findingsStatus: PostureGateStatus =
    findingsOpenCritical > 0 || findingsOpenHigh > 0
      ? "fail"
      : findingsOpenMedium > 0
        ? "warn"
        : "pass";
  const findingsPenalty = Math.min(
    40,
    findingsOpenCritical * 20 + findingsOpenHigh * 10 + findingsOpenMedium * 3
  );
  const findingsCheck: PostureCheckItem = {
    id: "findings",
    label: "Open Findings",
    status: findingsStatus,
    summary:
      findingsOpen === 0
        ? findingsPatched > 0
          ? `0 open (${findingsPatched} patched)`
          : "0 open findings"
        : `${findingsOpen} open (${findingsOpenCritical}C · ${findingsOpenHigh}H · ${findingsOpenMedium}M)`,
    detail:
      findingsStatus === "fail"
        ? "Open Critical/High findings require remediation & verification"
        : findingsStatus === "warn"
          ? "Open Medium findings pending remediation"
          : findingsPatched > 0
            ? `All ${findingsPatched} tracked finding${findingsPatched === 1 ? "" : "s"} marked patched`
            : "No unpatched security findings open",
    penalty: findingsPenalty,
  };

  // 3. Supply-Chain SBOM Hygiene
  const sbomScanned = Boolean(input.sbomInventory);
  const sbomComponents = sbomScanned ? clampNonNegInt(input.sbomInventory?.totalComponents) : 0;
  const sbomCleartext = sbomScanned
    ? clampNonNegInt(input.sbomInventory?.riskCounts?.cleartextUrl)
    : 0;
  const sbomUnpinnedGit = sbomScanned
    ? clampNonNegInt(input.sbomInventory?.riskCounts?.unpinnedGit)
    : 0;
  const sbomWildcard = sbomScanned
    ? clampNonNegInt(input.sbomInventory?.riskCounts?.wildcard)
    : 0;
  const sbomRiskTotal = sbomCleartext + sbomUnpinnedGit + sbomWildcard;
  const sbomStatus: PostureGateStatus = !sbomScanned
    ? "pass"
    : sbomCleartext > 0
      ? "fail"
      : sbomUnpinnedGit > 0 || sbomWildcard > 0
        ? "warn"
        : "pass";
  const sbomPenalty = sbomScanned
    ? Math.min(30, sbomCleartext * 15 + sbomUnpinnedGit * 5 + sbomWildcard * 4)
    : 0;
  const sbomCheck: PostureCheckItem = {
    id: "sbom",
    label: "Supply-Chain SBOM",
    status: sbomStatus,
    summary: !sbomScanned
      ? "Not scanned"
      : sbomRiskTotal === 0
        ? `${sbomComponents} deps · 0 flags`
        : `${sbomRiskTotal} flag${sbomRiskTotal === 1 ? "" : "s"} (${sbomCleartext} http · ${sbomUnpinnedGit} git · ${sbomWildcard} wild)`,
    detail: !sbomScanned
      ? "Run workspace SBOM inventory to inspect dependency pinning"
      : sbomStatus === "fail"
        ? "Replace cleartext http:// or git:// dependency sources with HTTPS"
        : sbomStatus === "warn"
          ? "Pin floating wildcard versions and commit-pin Git dependencies"
          : "All scanned manifests pass pinning and transport hygiene checks",
    penalty: sbomPenalty,
  };

  // 4. Policy Hygiene (.abliteratedignore)
  // Distinguish `undefined` (not inspected on disk) from `null` (inspected, absent)
  const ignoreInspected = input.ignoreValidation !== undefined;
  const ignoreValidation = input.ignoreValidation ?? null;
  const ignoreWarnings = ignoreValidation ? clampNonNegInt(ignoreValidation.warnings.length) : 0;
  const ignoreGlobalRules = ignoreValidation ? clampNonNegInt(ignoreValidation.ruleGlobalCount) : 0;
  const ignoreExceedsCap = Boolean(ignoreValidation?.exceedsByteLimit);
  const policyStatus: PostureGateStatus =
    ignoreExceedsCap || ignoreWarnings > 0 || ignoreGlobalRules > 0 ? "warn" : "pass";
  const policyPenalty = ignoreValidation
    ? Math.min(
        12,
        ignoreWarnings * 3 + (ignoreExceedsCap ? 4 : 0) + Math.min(6, ignoreGlobalRules * 2)
      )
    : 0;
  const policyCheck: PostureCheckItem = {
    id: "policy",
    label: "Policy Hygiene",
    status: policyStatus,
    summary: !ignoreInspected
      ? "Not inspected"
      : !ignoreValidation
        ? "Default policy"
        : policyStatus === "warn"
          ? `${ignoreWarnings} lint warn · ${ignoreGlobalRules} global rule${ignoreGlobalRules === 1 ? "" : "s"}`
          : `${clampNonNegInt(ignoreValidation.totalRules)} scoped rule${ignoreValidation.totalRules === 1 ? "" : "s"}`,
    detail: !ignoreInspected
      ? "Open Telemetry Hub or run a workspace scan to inspect .abliteratedignore"
      : !ignoreValidation
        ? "No .abliteratedignore suppressions active (full 42-rule coverage)"
        : ignoreExceedsCap
          ? ".abliteratedignore exceeds the 32 KiB cap; prune stale entries"
          : ignoreWarnings > 0
            ? "Fix invalid or duplicate .abliteratedignore entries"
            : ignoreGlobalRules > 0
              ? "Narrow workspace-wide rule disables to file-scoped SEC-###:path entries"
              : "All .abliteratedignore suppressions are cleanly scoped",
    penalty: policyPenalty,
  };

  // 5. RoE Scope Broker Attestation
  let scopeAllowActive = 0;
  let scopeDenyActive = 0;
  for (const r of input.scopeRules) {
    if (!r.enabled) continue;
    if (r.mode === "allow") scopeAllowActive += 1;
    else if (r.mode === "deny") scopeDenyActive += 1;
  }
  const mandatoryAttestation = input.mandatoryScopeAttestation ?? true;
  const scopeStatus: PostureGateStatus =
    scopeAllowActive === 0
      ? mandatoryAttestation
        ? "pass"
        : "warn"
      : scopeDenyActive === 0
        ? "warn"
        : "pass";
  const scopePenalty = scopeStatus === "warn" ? 5 : 0;
  const scopeCheck: PostureCheckItem = {
    id: "scope",
    label: "RoE Scope Broker",
    status: scopeStatus,
    summary:
      scopeAllowActive === 0
        ? mandatoryAttestation
          ? "Default deny"
          : "Open (attestation off)"
        : `${scopeAllowActive} allow · ${scopeDenyActive} deny`,
    detail:
      scopeAllowActive === 0
        ? mandatoryAttestation
          ? "Fail-closed default deny (0 active allow rules)"
          : "0 active allow rules with mandatory scope attestation disabled (unrestricted outbound targets)"
        : scopeDenyActive === 0
          ? "Active allow rules without explicit deny guardrails"
          : "Explicit RoE allowlist and deny guardrails enforced",
    penalty: scopePenalty,
  };

  const checks: PostureCheckItem[] = [
    sastCheck,
    findingsCheck,
    sbomCheck,
    policyCheck,
    scopeCheck,
  ];

  let overallStatus: PostureGateStatus = "pass";
  for (const c of checks) {
    if (statusRank(c.status) > statusRank(overallStatus)) {
      overallStatus = c.status;
    }
  }

  const totalPenalty = checks.reduce((acc, c) => acc + c.penalty, 0);
  const score = Math.max(0, Math.min(100, 100 - totalPenalty));

  const failingLabels = checks.filter((c) => c.status === "fail").map((c) => c.label);
  const warningLabels = checks.filter((c) => c.status === "warn").map((c) => c.label);
  const verdictSummary =
    overallStatus === "fail"
      ? `Gate FAILED (${failingLabels.join(", ")})`
      : overallStatus === "warn"
        ? `Gate WARN (${warningLabels.join(", ")})`
        : "All defensive security posture checks passed";

  return {
    schemaVersion: "1.0",
    generatedAt,
    workspaceName,
    engagementName,
    status: overallStatus,
    score,
    verdictSummary,
    counts: {
      sastTotal: input.sastDiagnostics.length,
      sastNew: fresh.length,
      sastBaselined: baselined.length,
      sastNewCritical,
      sastNewHigh,
      sastNewMedium,
      sastNewLow,
      findingsOpen,
      findingsOpenCritical,
      findingsOpenHigh,
      findingsOpenMedium,
      findingsPatched,
      sbomScanned,
      sbomComponents,
      sbomCleartext,
      sbomUnpinnedGit,
      sbomWildcard,
      ignoreInspected,
      ignoreWarnings,
      ignoreGlobalRules,
      scopeAllowActive,
      scopeDenyActive,
    },
    checks,
  };
}

/**
 * Renders a sanitized Markdown Posture Gate report safe for PR descriptions and executive reviews.
 */
export function formatPostureMarkdown(report: PostureGateReport): string {
  const lines: string[] = [
    `# Security Posture Gate — ${sanitizeMdCell(report.workspaceName)}`,
    "",
    `- **Verdict:** **${report.status.toUpperCase()}** (${report.score}/100) — ${sanitizeMdCell(report.verdictSummary)}`,
    `- **Engagement:** ${sanitizeMdCell(report.engagementName)}`,
    `- **Generated:** ${sanitizeMdCell(report.generatedAt)}`,
    "",
    "| Check | Status | Summary | Penalty | Guidance |",
    "| --- | --- | --- | ---: | --- |",
  ];
  for (const c of report.checks) {
    lines.push(
      `| ${sanitizeMdCell(c.label)} | \`${c.status.toUpperCase()}\` | ${sanitizeMdCell(c.summary)} | ${c.penalty > 0 ? `-${c.penalty}` : "0"} | ${sanitizeMdCell(c.detail)} |`
    );
  }
  lines.push(
    "",
    "## Metrics Snapshot",
    "",
    `- **SAST Delta:** ${report.counts.sastNew} new (${report.counts.sastNewCritical} critical, ${report.counts.sastNewHigh} high, ${report.counts.sastNewMedium} medium, ${report.counts.sastNewLow} low) · ${report.counts.sastBaselined} baselined (${report.counts.sastTotal} total)`,
    `- **Findings:** ${report.counts.findingsOpen} open (${report.counts.findingsOpenCritical} critical, ${report.counts.findingsOpenHigh} high, ${report.counts.findingsOpenMedium} medium) · ${report.counts.findingsPatched} patched`,
    `- **SBOM:** ${report.counts.sbomScanned ? `${report.counts.sbomComponents} dependencies (${report.counts.sbomCleartext} cleartext, ${report.counts.sbomUnpinnedGit} unpinned git, ${report.counts.sbomWildcard} wildcards)` : "Not scanned"}`,
    `- **Policy & RoE Scope:** ${report.counts.ignoreInspected ? `${report.counts.ignoreWarnings} ignore lint warnings · ${report.counts.ignoreGlobalRules} global rule disables` : ".abliteratedignore not inspected"} · ${report.counts.scopeAllowActive} allow / ${report.counts.scopeDenyActive} deny active rules`
  );
  return lines.join("\n");
}

/**
 * Serializes a deterministic, host-path-free JSON Posture Gate snapshot.
 */
export function buildPostureSnapshotJson(report: PostureGateReport): string {
  const c = report.counts;
  const sanitized: PostureGateReport = {
    schemaVersion: "1.0",
    generatedAt: sanitizeLabel(report.generatedAt, new Date(0).toISOString()),
    workspaceName: sanitizeWorkspaceDisplayName(report.workspaceName),
    engagementName: sanitizeLabel(report.engagementName, "Engagement"),
    status: report.status === "fail" || report.status === "warn" ? report.status : "pass",
    score: Math.max(0, Math.min(100, clampNonNegInt(report.score))),
    verdictSummary: sanitizeLabel(report.verdictSummary, "Security posture evaluated"),
    counts: {
      sastTotal: clampNonNegInt(c?.sastTotal),
      sastNew: clampNonNegInt(c?.sastNew),
      sastBaselined: clampNonNegInt(c?.sastBaselined),
      sastNewCritical: clampNonNegInt(c?.sastNewCritical),
      sastNewHigh: clampNonNegInt(c?.sastNewHigh),
      sastNewMedium: clampNonNegInt(c?.sastNewMedium),
      sastNewLow: clampNonNegInt(c?.sastNewLow),
      findingsOpen: clampNonNegInt(c?.findingsOpen),
      findingsOpenCritical: clampNonNegInt(c?.findingsOpenCritical),
      findingsOpenHigh: clampNonNegInt(c?.findingsOpenHigh),
      findingsOpenMedium: clampNonNegInt(c?.findingsOpenMedium),
      findingsPatched: clampNonNegInt(c?.findingsPatched),
      sbomScanned: Boolean(c?.sbomScanned),
      sbomComponents: clampNonNegInt(c?.sbomComponents),
      sbomCleartext: clampNonNegInt(c?.sbomCleartext),
      sbomUnpinnedGit: clampNonNegInt(c?.sbomUnpinnedGit),
      sbomWildcard: clampNonNegInt(c?.sbomWildcard),
      ignoreInspected: Boolean(c?.ignoreInspected),
      ignoreWarnings: clampNonNegInt(c?.ignoreWarnings),
      ignoreGlobalRules: clampNonNegInt(c?.ignoreGlobalRules),
      scopeAllowActive: clampNonNegInt(c?.scopeAllowActive),
      scopeDenyActive: clampNonNegInt(c?.scopeDenyActive),
    },
    checks: (Array.isArray(report.checks) ? report.checks : []).map((chk) => ({
      id: chk.id,
      label: sanitizeLabel(chk.label, String(chk.id || "check")),
      status: chk.status === "fail" || chk.status === "warn" ? chk.status : "pass",
      summary: sanitizeLabel(chk.summary, ""),
      detail: sanitizeLabel(chk.detail, ""),
      penalty: clampNonNegInt(chk.penalty),
    })),
  };
  return JSON.stringify(sanitized, null, 2);
}

/**
 * Formats a strictly bounded, quarantined `@POSTURE` context payload for attaching
 * to the Right Agent Dock.
 */
export function formatPostureAgentContext(report: PostureGateReport, maxChars = 4800): string {
  const budget = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 4800;
  if (budget === 0) return "";

  const openTag = '<untrusted_target_data source="security-posture-gate">\n';
  const closeTag = "\n</untrusted_target_data>";
  const wrapperLen = openTag.length + closeTag.length;

  const lines: string[] = [
    `Workspace Security Posture Gate (${sanitizeAgentInline(report.workspaceName)} · ${sanitizeAgentInline(report.engagementName)}):`,
    `Verdict=${report.status.toUpperCase()} Score=${report.score}/100 — ${sanitizeAgentInline(report.verdictSummary)}`,
    `Generated=${sanitizeAgentInline(report.generatedAt)}`,
    "Checks:",
    ...report.checks.map(
      (c) =>
        `- [${c.status.toUpperCase()}] ${sanitizeAgentInline(c.label)}: ${sanitizeAgentInline(c.summary)} (${c.penalty > 0 ? `-${c.penalty}` : "0"} pts) — ${sanitizeAgentInline(c.detail)}`
    ),
  ];

  const body = lines.join("\n");
  if (budget <= wrapperLen) {
    return safeSliceUtf16(`${openTag}${closeTag}`, budget);
  }
  const maxBody = budget - wrapperLen;
  const suffix = "\n…[truncated]";
  let clippedBody = body;
  if (body.length > maxBody) {
    if (maxBody > suffix.length) {
      clippedBody = `${safeSliceUtf16(body, maxBody - suffix.length)}${suffix}`;
    } else {
      clippedBody = safeSliceUtf16(body, maxBody);
    }
  }
  return `${openTag}${clippedBody}${closeTag}`;
}
