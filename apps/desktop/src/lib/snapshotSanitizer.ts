// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { sanitizePersistedTimeline } from "./agentTimeline";
import {
  PROVIDER_PRESETS,
  type AgentConfig,
  type AgentMessage,
  type AgentPersonaId,
  type AgentThread,
  type AgentTodoItem,
  type AgentTodoStatus,
  type ContextChip,
  type ExecutionPolicy,
  type FindingItem,
  type HttpRecord,
  type IntentNode,
  type OrchestrationMode,
  type ProviderId,
  type ReasoningEffort,
  type RemoteModelDescriptor,
  type ResponseFormatMode,
  type ScopeRule,
  type Severity,
  type SwarmLane,
  type SwarmLaneStatus,
  type SwarmSession,
  type ToolCallCard,
  type ToolChoiceMode,
  type WireFormat,
} from "@abliterated/contracts";
import { defaultCvssForSeverity } from "./workbenchTelemetry";

const FORBIDDEN_HEADER_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const VALID_SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low", "info"]);
const VALID_FINDING_STATUSES = new Set<FindingItem["status"]>([
  "draft",
  "triaged",
  "validated",
  "confirmed",
  "reported",
  "patched",
]);
const VALID_VERIFICATION_STATUSES = new Set<NonNullable<FindingItem["verificationStatus"]>>([
  "hypothesis",
  "static",
  "dynamically_verified",
]);
const VALID_SUBAGENT_STATUSES = new Set<NonNullable<AgentThread["subagentStatus"]>>([
  "running",
  "completed",
  "error",
  "cancelled",
]);
const VALID_ORCHESTRATION = new Set<OrchestrationMode>(["direct", "planner-workers"]);
const VALID_WIRE_FORMATS = new Set<WireFormat>(["openai-chat", "openai-responses", "anthropic-messages", "gemini"]);
const VALID_EFFORTS = new Set<ReasoningEffort>(["default", "none", "minimal", "low", "medium", "high", "xhigh", "max"]);
const VALID_PERSONAS = new Set<AgentPersonaId>([
  "offensive-operator",
  "code-auditor",
  "protocol-auditor",
  "exploit-poc",
  "appsec-patcher",
  "software-engineer",
]);
const VALID_POLICIES = new Set<ExecutionPolicy>(["ask", "auto-in-scope", "full-auto-lab"]);
const VALID_TOOL_CHOICES = new Set<ToolChoiceMode>(["auto", "none", "required"]);
const VALID_RESPONSE_FORMATS = new Set<ResponseFormatMode>(["omit", "json_object"]);
const VALID_MSG_ROLES = new Set<AgentMessage["role"]>(["user", "assistant", "system"]);
const VALID_CHIP_KINDS = new Set<ContextChip["kind"]>([
  "file",
  "terminal",
  "process",
  "http",
  "finding",
  "target",
  "git-diff",
  "peer",
  "image",
]);
const VALID_TODO_STATUSES = new Set<AgentTodoStatus>(["pending", "in_progress", "completed", "blocked"]);

export const MAX_FINITE_TOOL_ROUNDS = 5000;

/**
 * Sanitizes maxToolRounds where `0` means Unlimited (`∞`) and positive values clamp to `2..=5000`.
 */
export function sanitizeMaxToolRounds(value: unknown, fallback = 0): number {
  if (typeof value === "boolean" || value === null || value === undefined || Array.isArray(value)) {
    return fallback;
  }
  const n =
    typeof value === "number"
      ? value
      : typeof value === "string" && value.trim() !== ""
        ? Number(value)
        : Number.NaN;
  if (!Number.isFinite(n) || n < 0) return fallback;
  const rounded = Math.round(n);
  if (rounded === 0) return 0;
  return Math.max(2, Math.min(MAX_FINITE_TOOL_ROUNDS, rounded));
}
const VALID_TOOL_STATUSES = new Set<ToolCallCard["status"]>([
  "running",
  "success",
  "blocked",
  "awaiting-approval",
  "error",
]);
const VALID_SCOPE_STATUSES = new Set<NonNullable<ToolCallCard["scopeStatus"]>>([
  "in-scope",
  "out-of-scope",
  "local",
]);
const VALID_ACTION_HINTS = new Set<NonNullable<ToolCallCard["actionHint"]>>([
  "open-diff",
  "open-repeater",
  "open-terminal",
  "open-finding",
]);
const VALID_INTENT_ROLES = new Set<IntentNode["role"]>(["objective", "planner", "worker", "asset", "finding"]);
const VALID_INTENT_STATUSES = new Set<IntentNode["status"]>(["active", "completed", "queued", "blocked", "refuted"]);
const VALID_INTENT_EDGE_KINDS = new Set<NonNullable<IntentNode["edgeKind"]>>([
  "spawns",
  "yields",
  "derived_from",
  "proves",
  "refutes",
  "delegates",
  "discovers",
  "confirms",
  "feeds",
  "depends",
]);
const VALID_SWARM_STATUSES = new Set<SwarmSession["status"]>([
  "planning",
  "running",
  "synthesizing",
  "completed",
  "stopped",
]);
const VALID_LANE_STATUSES = new Set<SwarmLaneStatus>(["queued", "running", "paused", "completed", "error"]);

export interface RawWorkspaceSnapshotInput {
  scopeRulesJson?: string | null;
  findingsJson?: string | null;
  threadsJson?: string | null;
  httpRecordsJson?: string | null;
  intentNodesJson?: string | null;
  swarmSessionsJson?: string | null;
}

export interface SanitizedSnapshotResult {
  scopeRules: ScopeRule[] | null;
  findings: FindingItem[] | null;
  threads: AgentThread[] | null;
  httpRecords: HttpRecord[] | null;
  intentNodes: IntentNode[] | null;
  swarmSessions: SwarmSession[] | null;
  corruptColumns: string[];
}

export interface SanitizeSnapshotOptions {
  createDefaultConfig: () => AgentConfig;
  remoteModelsByProvider?: Record<string, RemoteModelDescriptor[]>;
  defaultModelByProvider?: Partial<Record<ProviderId, string>>;
  applyDiscoveredModel?: (cfg: AgentConfig, model: RemoteModelDescriptor, applyDefaults: boolean) => AgentConfig;
}

export function safeParseJson(raw: unknown): { ok: true; value: unknown } | { ok: false } {
  if (typeof raw !== "string" || !raw.trim()) {
    return { ok: false };
  }
  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch {
    return { ok: false };
  }
}

function asRec(val: unknown): Record<string, unknown> | null {
  return val && typeof val === "object" && !Array.isArray(val) ? (val as Record<string, unknown>) : null;
}

function normalizeProvider(raw: unknown): ProviderId {
  if (typeof raw === "string" && PROVIDER_PRESETS.some((p) => p.id === raw)) {
    return raw as ProviderId;
  }
  return "lyber";
}

function sanitizeStringRecord(raw: unknown): Record<string, string> {
  const rec = asRec(raw);
  const out: Record<string, string> = {};
  if (!rec) return out;
  for (const [k, v] of Object.entries(rec)) {
    if (FORBIDDEN_HEADER_KEYS.has(k)) continue;
    if (typeof v === "string") {
      out[k] = v;
    } else if (typeof v === "number" || typeof v === "boolean") {
      out[k] = String(v);
    }
  }
  return out;
}

function finiteNonNeg(raw: unknown): number | undefined {
  return typeof raw === "number" && Number.isFinite(raw) && raw >= 0 ? raw : undefined;
}

function clampFinite(raw: unknown, min: number, max: number, fallback: number, round = false): number {
  const n =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && raw.trim() !== ""
        ? Number(raw.trim())
        : Number.NaN;
  if (!Number.isFinite(n)) return fallback;
  const clamped = Math.max(min, Math.min(max, n));
  return round ? Math.round(clamped) : clamped;
}

export function sanitizeScopeRules(raw: unknown): ScopeRule[] | null {
  if (!Array.isArray(raw)) return null;
  const out: ScopeRule[] = [];
  for (const item of raw) {
    const r = asRec(item);
    if (!r) continue;
    if (typeof r.id !== "string" || !r.id.trim()) continue;
    if (typeof r.pattern !== "string") continue;
    if (r.mode !== "allow" && r.mode !== "deny") continue;
    out.push({
      id: r.id,
      pattern: r.pattern,
      mode: r.mode,
      enabled: typeof r.enabled === "boolean" ? r.enabled : true,
      note: typeof r.note === "string" ? r.note : undefined,
    });
  }
  return out;
}

export function sanitizeFindings(raw: unknown): FindingItem[] | null {
  if (!Array.isArray(raw)) return null;
  const out: FindingItem[] = [];
  for (const item of raw) {
    const f = asRec(item);
    if (!f) continue;
    if (typeof f.id !== "string" || !f.id.trim()) continue;
    if (typeof f.title !== "string") continue;
    const rawSev = typeof f.severity === "string" ? f.severity.toLowerCase() : "";
    const severity: Severity = VALID_SEVERITIES.has(rawSev as Severity) ? (rawSev as Severity) : "medium";
    const cvssRaw = typeof f.cvss === "number" && Number.isFinite(f.cvss) ? f.cvss : defaultCvssForSeverity(severity);
    const cvss = Math.round(Math.max(0, Math.min(10, cvssRaw)) * 10) / 10;
    const status: FindingItem["status"] =
      typeof f.status === "string" && VALID_FINDING_STATUSES.has(f.status as FindingItem["status"])
        ? (f.status as FindingItem["status"])
        : "draft";
    const lineNumber =
      typeof f.lineNumber === "number" && Number.isFinite(f.lineNumber) && f.lineNumber >= 1
        ? Math.floor(f.lineNumber)
        : undefined;
    const trace = Array.isArray(f.sourceSinkTrace)
      ? f.sourceSinkTrace.filter((x): x is string => typeof x === "string")
      : [];
    out.push({
      id: f.id,
      title: f.title,
      severity,
      cvss,
      cvssVector: typeof f.cvssVector === "string" ? f.cvssVector : undefined,
      status,
      cwe: typeof f.cwe === "string" && f.cwe.trim() ? f.cwe.trim().slice(0, 48) : undefined,
      verificationStatus:
        typeof f.verificationStatus === "string" &&
        VALID_VERIFICATION_STATUSES.has(f.verificationStatus as NonNullable<FindingItem["verificationStatus"]>)
          ? (f.verificationStatus as NonNullable<FindingItem["verificationStatus"]>)
          : undefined,
      filePath: typeof f.filePath === "string" ? f.filePath : undefined,
      lineNumber,
      target: typeof f.target === "string" ? f.target : undefined,
      description: typeof f.description === "string" ? f.description : "",
      sourceSinkTrace: trace,
      poc: typeof f.poc === "string" ? f.poc : "",
      pocCommand: typeof f.pocCommand === "string" && f.pocCommand.trim() ? f.pocCommand : undefined,
      evidenceHttpIds: Array.isArray(f.evidenceHttpIds)
        ? f.evidenceHttpIds.filter((x): x is string => typeof x === "string" && x.trim().length > 0).slice(0, 24)
        : undefined,
      checkpointId: typeof f.checkpointId === "string" && f.checkpointId.trim() ? f.checkpointId : undefined,
      remediation: typeof f.remediation === "string" ? f.remediation : "",
    });
  }
  return out;
}

export function sanitizeHttpRecords(raw: unknown): HttpRecord[] | null {
  if (!Array.isArray(raw)) return null;
  const out: HttpRecord[] = [];
  for (const item of raw) {
    if (out.length >= 500) break;
    const h = asRec(item);
    if (!h || typeof h.id !== "string" || !h.id.trim()) continue;
    out.push({
      id: h.id,
      method: typeof h.method === "string" && h.method.trim() ? h.method : "GET",
      host: typeof h.host === "string" ? h.host : "",
      path: typeof h.path === "string" ? h.path : "/",
      url: typeof h.url === "string" ? h.url : "",
      status: clampFinite(h.status, 0, 999, 0, true),
      length: clampFinite(h.length, 0, Number.MAX_SAFE_INTEGER, 0, true),
      durationMs: clampFinite(h.durationMs, 0, Number.MAX_SAFE_INTEGER, 0, true),
      tags: Array.isArray(h.tags) ? h.tags.filter((x): x is string => typeof x === "string") : [],
      timestamp: typeof h.timestamp === "string" ? h.timestamp : "",
      reqHeaders: sanitizeStringRecord(h.reqHeaders),
      reqBody: typeof h.reqBody === "string" ? h.reqBody : "",
      resHeaders: sanitizeStringRecord(h.resHeaders),
      resBody: typeof h.resBody === "string" ? h.resBody : "",
    });
  }
  return out;
}

export function sanitizeIntentNodes(raw: unknown): IntentNode[] | null {
  if (!Array.isArray(raw)) return null;
  const out: IntentNode[] = [];
  for (const item of raw) {
    const n = asRec(item);
    if (!n) continue;
    if (typeof n.id !== "string" || !n.id.trim()) continue;
    if (typeof n.label !== "string") continue;
    if (typeof n.role !== "string" || !VALID_INTENT_ROLES.has(n.role as IntentNode["role"])) continue;
    if (typeof n.status !== "string" || !VALID_INTENT_STATUSES.has(n.status as IntentNode["status"])) continue;
    const swarmId = typeof n.swarmId === "string" && n.swarmId.trim() ? n.swarmId : undefined;
    const linkedThreadId =
      typeof n.linkedThreadId === "string" && n.linkedThreadId.trim() ? n.linkedThreadId : undefined;
    const laneId = typeof n.laneId === "string" && n.laneId.trim() ? n.laneId : undefined;
    const linkedFindingId =
      typeof n.linkedFindingId === "string" && n.linkedFindingId.trim() ? n.linkedFindingId : undefined;
    const edgeKind =
      typeof n.edgeKind === "string" && VALID_INTENT_EDGE_KINDS.has(n.edgeKind as NonNullable<IntentNode["edgeKind"]>)
        ? (n.edgeKind as NonNullable<IntentNode["edgeKind"]>)
        : undefined;
    const hypothesis = typeof n.hypothesis === "string" && n.hypothesis.trim() ? n.hypothesis.slice(0, 320) : undefined;
    const observation = typeof n.observation === "string" && n.observation.trim() ? n.observation.slice(0, 360) : undefined;
    const assetKind = typeof n.assetKind === "string" && n.assetKind.trim() ? n.assetKind.slice(0, 32) : undefined;
    const confidence =
      typeof n.confidence === "number" && Number.isFinite(n.confidence)
        ? Math.max(0, Math.min(1, n.confidence))
        : undefined;
    const evidenceRefs = Array.isArray(n.evidenceRefs)
      ? n.evidenceRefs
          .filter((r): r is string => typeof r === "string" && Boolean(r.trim()))
          .slice(0, 24)
          .map((r) => r.slice(0, 180))
      : undefined;
    out.push({
      id: n.id,
      label: n.label,
      role: n.role as IntentNode["role"],
      status: n.status === "active" ? "queued" : (n.status as IntentNode["status"]),
      model: typeof n.model === "string" ? n.model : undefined,
      detail: typeof n.detail === "string" ? n.detail : "",
      x: typeof n.x === "number" && Number.isFinite(n.x) ? Math.max(12, Math.round(n.x)) : 36,
      y: typeof n.y === "number" && Number.isFinite(n.y) ? Math.max(12, Math.round(n.y)) : 32,
      parentId: typeof n.parentId === "string" && n.parentId !== n.id ? n.parentId : undefined,
      ...(edgeKind ? { edgeKind } : {}),
      ...(hypothesis ? { hypothesis } : {}),
      ...(observation ? { observation } : {}),
      ...(assetKind ? { assetKind } : {}),
      ...(confidence !== undefined ? { confidence } : {}),
      ...(evidenceRefs && evidenceRefs.length > 0 ? { evidenceRefs } : {}),
      linkedThreadId,
      linkedFindingId,
      swarmId,
      laneId,
    });
  }
  return out;
}

export function sanitizeAgentConfig(raw: unknown, defaultCfg: AgentConfig): { config: AgentConfig; providerChanged: boolean } {
  const c = asRec(raw);
  if (!c) {
    return { config: { ...defaultCfg, enabledTools: { ...defaultCfg.enabledTools }, activeMcpServers: [...defaultCfg.activeMcpServers] }, providerChanged: false };
  }
  const normalizedProvider = normalizeProvider(c.provider);
  const providerChanged = normalizedProvider !== c.provider;
  const providerPreset = PROVIDER_PRESETS.find((p) => p.id === normalizedProvider);
  const rawWire: WireFormat =
    typeof c.wireFormat === "string" && VALID_WIRE_FORMATS.has(c.wireFormat as WireFormat)
      ? (c.wireFormat as WireFormat)
      : (providerPreset?.wireFormat ?? defaultCfg.wireFormat);
  const coercedWireFormat: WireFormat =
    providerChanged
      ? (providerPreset?.wireFormat ?? defaultCfg.wireFormat)
      : providerPreset && !providerPreset.supportedWireFormats.includes(rawWire)
        ? providerPreset.wireFormat
        : rawWire;
  const rawTools = asRec(c.enabledTools);
  const enabledTools: AgentConfig["enabledTools"] = {
    filesystem: typeof rawTools?.filesystem === "boolean" ? rawTools.filesystem : defaultCfg.enabledTools.filesystem,
    git: typeof rawTools?.git === "boolean" ? rawTools.git : defaultCfg.enabledTools.git,
    terminal: typeof rawTools?.terminal === "boolean" ? rawTools.terminal : defaultCfg.enabledTools.terminal,
    httpWorkbench:
      typeof rawTools?.httpWorkbench === "boolean" ? rawTools.httpWorkbench : defaultCfg.enabledTools.httpWorkbench,
    scanners: typeof rawTools?.scanners === "boolean" ? rawTools.scanners : defaultCfg.enabledTools.scanners,
    engagementDb:
      typeof rawTools?.engagementDb === "boolean" ? rawTools.engagementDb : defaultCfg.enabledTools.engagementDb,
  };
  const safeMcpServers = Array.isArray(c.activeMcpServers)
    ? c.activeMcpServers.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
    : [...defaultCfg.activeMcpServers];

  const thinkingBudget =
    typeof c.thinkingTokenBudget === "number" && Number.isFinite(c.thinkingTokenBudget) && c.thinkingTokenBudget > 0
      ? Math.max(128, Math.min(200_000, Math.round(c.thinkingTokenBudget)))
      : null;
  const topK =
    typeof c.topK === "number" && Number.isFinite(c.topK) && c.topK > 0
      ? Math.max(1, Math.min(500, Math.round(c.topK)))
      : null;
  const maxCost =
    typeof c.maxCostMicroUsdc === "number" && Number.isFinite(c.maxCostMicroUsdc) && c.maxCostMicroUsdc >= 0
      ? Math.round(c.maxCostMicroUsdc)
      : null;

  return {
    providerChanged,
    config: {
      orchestrationMode:
        typeof c.orchestrationMode === "string" && VALID_ORCHESTRATION.has(c.orchestrationMode as OrchestrationMode)
          ? (c.orchestrationMode as OrchestrationMode)
          : defaultCfg.orchestrationMode,
      engine: "native-api",
      provider: normalizedProvider,
      wireFormat: coercedWireFormat,
      modelId: providerChanged ? "" : typeof c.modelId === "string" ? c.modelId : defaultCfg.modelId,
      customModelOverride: providerChanged
        ? ""
        : typeof c.customModelOverride === "string"
          ? c.customModelOverride
          : "",
      reasoningEffort:
        typeof c.reasoningEffort === "string" && VALID_EFFORTS.has(c.reasoningEffort as ReasoningEffort)
          ? (c.reasoningEffort as ReasoningEffort)
          : defaultCfg.reasoningEffort,
      thinkingTokenBudget: thinkingBudget,
      persona:
        typeof c.persona === "string" && VALID_PERSONAS.has(c.persona as AgentPersonaId)
          ? (c.persona as AgentPersonaId)
          : defaultCfg.persona,
      policy:
        typeof c.policy === "string" && VALID_POLICIES.has(c.policy as ExecutionPolicy)
          ? (c.policy as ExecutionPolicy)
          : defaultCfg.policy,
      temperature:
        c.temperature === null || c.temperature === undefined
          ? null
          : typeof c.temperature === "boolean" || typeof c.temperature === "object" || (typeof c.temperature === "string" && c.temperature.trim() === "")
            ? defaultCfg.temperature
            : clampFinite(c.temperature, 0, 2, defaultCfg.temperature ?? 0.7, false),
      topP:
        c.topP === null || c.topP === undefined
          ? null
          : typeof c.topP === "boolean" || typeof c.topP === "object" || (typeof c.topP === "string" && c.topP.trim() === "")
            ? defaultCfg.topP
            : clampFinite(c.topP, 0, 1, defaultCfg.topP ?? 1.0, false),
      topK,
      maxTokens:
        c.maxTokens === null || c.maxTokens === undefined
          ? null
          : typeof c.maxTokens === "boolean" || typeof c.maxTokens === "object" || (typeof c.maxTokens === "string" && c.maxTokens.trim() === "")
            ? defaultCfg.maxTokens
            : clampFinite(c.maxTokens, 64, 1_000_000, defaultCfg.maxTokens ?? 16384, true),
      toolChoice:
        typeof c.toolChoice === "string" && VALID_TOOL_CHOICES.has(c.toolChoice as ToolChoiceMode)
          ? (c.toolChoice as ToolChoiceMode)
          : defaultCfg.toolChoice,
      responseFormat:
        typeof c.responseFormat === "string" && VALID_RESPONSE_FORMATS.has(c.responseFormat as ResponseFormatMode)
          ? (c.responseFormat as ResponseFormatMode)
          : defaultCfg.responseFormat,
      includeStreamUsage:
        typeof c.includeStreamUsage === "boolean" ? c.includeStreamUsage : defaultCfg.includeStreamUsage,
      sendStoreFalse: typeof c.sendStoreFalse === "boolean" ? c.sendStoreFalse : defaultCfg.sendStoreFalse,
      preserveReasoningInHistory:
        typeof c.preserveReasoningInHistory === "boolean"
          ? c.preserveReasoningInHistory
          : defaultCfg.preserveReasoningInHistory,
      maxCostMicroUsdc: maxCost,
      chatTemplateKwargsJson: typeof c.chatTemplateKwargsJson === "string" ? c.chatTemplateKwargsJson : "",
      zdrEnabled: typeof c.zdrEnabled === "boolean" ? c.zdrEnabled : defaultCfg.zdrEnabled,
      scrubWorkerEnv: typeof c.scrubWorkerEnv === "boolean" ? c.scrubWorkerEnv : defaultCfg.scrubWorkerEnv,
      quarantineTargetData:
        typeof c.quarantineTargetData === "boolean" ? c.quarantineTargetData : defaultCfg.quarantineTargetData,
      showReasoningTrace:
        typeof c.showReasoningTrace === "boolean" ? c.showReasoningTrace : defaultCfg.showReasoningTrace,
      autoCompactEnabled:
        typeof c.autoCompactEnabled === "boolean"
          ? c.autoCompactEnabled
          : (defaultCfg.autoCompactEnabled ?? true),
      autoCompactThresholdPct: clampFinite(
        c.autoCompactThresholdPct,
        60,
        95,
        defaultCfg.autoCompactThresholdPct ?? 85,
        true
      ),
      maxToolRounds: sanitizeMaxToolRounds(c.maxToolRounds, defaultCfg.maxToolRounds ?? 0),
      enabledTools,
      activeMcpServers: safeMcpServers,
    },
  };
}

function sanitizeToolCallCard(raw: unknown): ToolCallCard | null {
  const tc = asRec(raw);
  if (!tc) return null;
  if (typeof tc.id !== "string" || !tc.id.trim()) return null;
  if (typeof tc.toolName !== "string" || !tc.toolName.trim()) return null;
  const rawStatus: ToolCallCard["status"] =
    typeof tc.status === "string" && VALID_TOOL_STATUSES.has(tc.status as ToolCallCard["status"])
      ? (tc.status as ToolCallCard["status"])
      : "error";
  const wasInFlight = rawStatus === "running" || rawStatus === "awaiting-approval";
  const status: ToolCallCard["status"] = wasInFlight ? "blocked" : rawStatus;
  const outputPreview =
    typeof tc.outputPreview === "string" && tc.outputPreview
      ? tc.outputPreview
      : wasInFlight
        ? "Interrupted before completion"
        : undefined;
  return {
    id: tc.id,
    toolName: tc.toolName,
    summary: typeof tc.summary === "string" ? tc.summary : "",
    status,
    scopeStatus:
      typeof tc.scopeStatus === "string" &&
      VALID_SCOPE_STATUSES.has(tc.scopeStatus as NonNullable<ToolCallCard["scopeStatus"]>)
        ? (tc.scopeStatus as NonNullable<ToolCallCard["scopeStatus"]>)
        : undefined,
    durationMs: finiteNonNeg(tc.durationMs),
    outputPreview,
    outputTruncated: tc.outputTruncated === true ? true : undefined,
    outputTotalChars: finiteNonNeg(tc.outputTotalChars),
    approvalId: wasInFlight ? undefined : typeof tc.approvalId === "string" ? tc.approvalId : undefined,
    argsPreview: typeof tc.argsPreview === "string" ? tc.argsPreview : undefined,
    checkpointId: typeof tc.checkpointId === "string" ? tc.checkpointId : undefined,
    filePath: typeof tc.filePath === "string" ? tc.filePath : undefined,
    actionHint:
      typeof tc.actionHint === "string" &&
      VALID_ACTION_HINTS.has(tc.actionHint as NonNullable<ToolCallCard["actionHint"]>)
        ? (tc.actionHint as NonNullable<ToolCallCard["actionHint"]>)
        : undefined,
    subThreadId: typeof tc.subThreadId === "string" && tc.subThreadId.trim() ? tc.subThreadId : undefined,
    subModelId: typeof tc.subModelId === "string" && tc.subModelId.trim() ? tc.subModelId : undefined,
    subRunId: wasInFlight ? undefined : typeof tc.subRunId === "string" && tc.subRunId.trim() ? tc.subRunId : undefined,
    requestedModelId:
      typeof tc.requestedModelId === "string" && tc.requestedModelId.trim()
        ? tc.requestedModelId.slice(0, 160)
        : undefined,
    fallbackReason:
      typeof tc.fallbackReason === "string" && tc.fallbackReason.trim()
        ? tc.fallbackReason.slice(0, 400)
        : undefined,
  };
}

const SAFE_IMAGE_DATA_URL_RE = /^data:image\/(png|jpe?g|gif|webp|bmp);base64,[A-Za-z0-9+/=\s]+$/i;
const MAX_PERSISTED_IMAGE_DATA_URL_CHARS = 6 * 1024 * 1024;

function sanitizeContextChip(raw: unknown): ContextChip | null {
  const c = asRec(raw);
  if (!c) return null;
  if (typeof c.id !== "string" || !c.id.trim()) return null;
  if (typeof c.kind !== "string" || !VALID_CHIP_KINDS.has(c.kind as ContextChip["kind"])) return null;
  if (typeof c.label !== "string") return null;
  let imageDataUrl: string | undefined;
  if (c.kind === "image" && typeof c.imageDataUrl === "string") {
    const trimmed = c.imageDataUrl.trim();
    if (
      trimmed.length <= MAX_PERSISTED_IMAGE_DATA_URL_CHARS &&
      SAFE_IMAGE_DATA_URL_RE.test(trimmed)
    ) {
      imageDataUrl = trimmed;
    }
  }
  return {
    id: c.id,
    kind: c.kind as ContextChip["kind"],
    label: c.label,
    detail: typeof c.detail === "string" ? c.detail : "",
    payload: typeof c.payload === "string" ? c.payload : undefined,
    ...(imageDataUrl ? { imageDataUrl } : {}),
  };
}

export function sanitizeAgentMessage(raw: unknown): AgentMessage | null {
  const m = asRec(raw);
  if (!m) return null;
  if (typeof m.id !== "string" || !m.id.trim()) return null;
  if (typeof m.role !== "string" || !VALID_MSG_ROLES.has(m.role as AgentMessage["role"])) return null;

  const toolCalls = Array.isArray(m.toolCalls)
    ? m.toolCalls.map(sanitizeToolCallCard).filter((x): x is ToolCallCard => x !== null)
    : undefined;
  const contextChips = Array.isArray(m.contextChips)
    ? m.contextChips.map(sanitizeContextChip).filter((x): x is ContextChip => x !== null)
    : undefined;

  return {
    id: m.id,
    role: m.role as AgentMessage["role"],
    timestamp: typeof m.timestamp === "string" ? m.timestamp : "",
    modelUsed: typeof m.modelUsed === "string" ? m.modelUsed : undefined,
    providerUsed:
      typeof m.providerUsed === "string" && PROVIDER_PRESETS.some((p) => p.id === m.providerUsed)
        ? (m.providerUsed as ProviderId)
        : undefined,
    reasoningEffortUsed:
      typeof m.reasoningEffortUsed === "string" && VALID_EFFORTS.has(m.reasoningEffortUsed as ReasoningEffort)
        ? (m.reasoningEffortUsed as ReasoningEffort)
        : undefined,
    reasoningTrace: typeof m.reasoningTrace === "string" ? m.reasoningTrace : undefined,
    reasoningDurationSec: finiteNonNeg(m.reasoningDurationSec),
    content: typeof m.content === "string" ? m.content : "",
    timeline: sanitizePersistedTimeline(m.timeline),
    contextChips,
    toolCalls,
    tokensUsed: finiteNonNeg(m.tokensUsed),
    promptTokens: finiteNonNeg(m.promptTokens),
    completionTokens: finiteNonNeg(m.completionTokens),
    cachedTokens: finiteNonNeg(m.cachedTokens),
    reasoningTokens: finiteNonNeg(m.reasoningTokens),
    cacheCreationTokens: finiteNonNeg(m.cacheCreationTokens),
    subagentTokensUsed: finiteNonNeg(m.subagentTokensUsed),
    subagentPromptTokens: finiteNonNeg(m.subagentPromptTokens),
    subagentCompletionTokens: finiteNonNeg(m.subagentCompletionTokens),
    subagentCachedTokens: finiteNonNeg(m.subagentCachedTokens),
    ttftMs: finiteNonNeg(m.ttftMs),
    totalMs: finiteNonNeg(m.totalMs),
    tokensPerSec: finiteNonNeg(m.tokensPerSec),
    effectiveMaxTokens: finiteNonNeg(m.effectiveMaxTokens),
    retryNotice: undefined,
    isCompactionBriefing: m.isCompactionBriefing === true ? true : undefined,
  };
}

export function sanitizeAgentThreads(raw: unknown, opts: SanitizeSnapshotOptions): AgentThread[] | null {
  if (!Array.isArray(raw)) return null;
  const out: AgentThread[] = [];
  for (const item of raw) {
    const t = asRec(item);
    if (!t) continue;
    if (typeof t.id !== "string" || !t.id.trim()) continue;
    if (typeof t.title !== "string") continue;
    if (!Array.isArray(t.messages)) continue;
    const rawCfg = asRec(t.config);
    if (!rawCfg) continue;

    const defaultCfg = opts.createDefaultConfig();
    const { config: baseCfg } = sanitizeAgentConfig(rawCfg, defaultCfg);
    const catalog = opts.remoteModelsByProvider?.[baseCfg.provider] ?? [];
    const live = catalog.filter((m) => m.ready);
    const selectableLive = live.filter((m) => !m.selectionAlias);
    const rememberedId = opts.defaultModelByProvider?.[baseCfg.provider]?.trim();
    const rememberedReady = rememberedId ? live.find((m) => m.id === rememberedId) : undefined;
    const preferred = rememberedReady ?? selectableLive[0] ?? live[0];
    let nextCfg = baseCfg;
    const matchedLive = nextCfg.modelId ? live.find((m) => m.id === nextCfg.modelId) : undefined;
    const matchedOffline = nextCfg.modelId
      ? catalog.some((m) => m.id === nextCfg.modelId && !m.ready)
      : false;
    const hasCustomOverride = nextCfg.customModelOverride.trim().length > 0;
    const providerCatalogSynced = Boolean(
      opts.remoteModelsByProvider && Object.prototype.hasOwnProperty.call(opts.remoteModelsByProvider, baseCfg.provider)
    );
    if (!hasCustomOverride && (!nextCfg.modelId || !matchedLive)) {
      if (preferred) {
        nextCfg = opts.applyDiscoveredModel
          ? opts.applyDiscoveredModel(nextCfg, preferred, true)
          : { ...nextCfg, modelId: preferred.id };
      } else if (matchedOffline || (providerCatalogSynced && live.length === 0)) {
        nextCfg = { ...nextCfg, modelId: "" };
      }
    }
    const rawModelId = typeof rawCfg.modelId === "string" ? rawCfg.modelId : "";
    const activeModelMeta = matchedLive ?? (!hasCustomOverride && (!rawModelId || !matchedLive) ? preferred : undefined);

    const maxCtx =
      activeModelMeta?.contextLength ||
      (typeof t.maxContextTokens === "number" && Number.isFinite(t.maxContextTokens) && t.maxContextTokens > 0
        ? Math.round(t.maxContextTokens)
        : 131072);
    const maxOut =
      activeModelMeta?.maxOutputTokens ||
      (typeof t.maxOutputTokens === "number" && Number.isFinite(t.maxOutputTokens) && t.maxOutputTokens > 0
        ? Math.round(t.maxOutputTokens)
        : undefined);
    const contextTokens =
      typeof t.contextTokens === "number" && Number.isFinite(t.contextTokens) && t.contextTokens >= 0
        ? Math.round(t.contextTokens)
        : 0;
    const compactionCount =
      typeof t.compactionCount === "number" && Number.isFinite(t.compactionCount) && t.compactionCount >= 0
        ? Math.floor(t.compactionCount)
        : 0;

    const messages = t.messages
      .map(sanitizeAgentMessage)
      .filter((m): m is AgentMessage => m !== null);

    let todoItems: AgentTodoItem[] | undefined;
    if (Array.isArray(t.todoItems)) {
      const cleaned: AgentTodoItem[] = [];
      for (const rawTodo of t.todoItems.slice(0, 64)) {
        const td = asRec(rawTodo);
        if (!td || typeof td.title !== "string" || !td.title.trim()) continue;
        const id =
          typeof td.id === "string" && td.id.trim() ? td.id.trim().slice(0, 80) : `todo-${cleaned.length + 1}`;
        const status: AgentTodoStatus =
          typeof td.status === "string" && VALID_TODO_STATUSES.has(td.status as AgentTodoStatus)
            ? (td.status as AgentTodoStatus)
            : "pending";
        const note =
          typeof td.note === "string" && td.note.trim() ? td.note.trim().slice(0, 400) : undefined;
        cleaned.push({ id, title: td.title.trim().slice(0, 300), status, ...(note ? { note } : {}) });
      }
      if (cleaned.length > 0) todoItems = cleaned;
    }
    const todoNotes =
      typeof t.todoNotes === "string" && t.todoNotes.trim() ? t.todoNotes.slice(0, 4000) : undefined;

    out.push({
      id: t.id,
      title: t.title,
      createdAt: typeof t.createdAt === "string" ? t.createdAt : new Date(0).toISOString(),
      pinned: t.pinned === true,
      swarmId: typeof t.swarmId === "string" && t.swarmId.trim() ? t.swarmId : undefined,
      swarmLaneId: typeof t.swarmLaneId === "string" && t.swarmLaneId.trim() ? t.swarmLaneId : undefined,
      swarmLaneRole:
        t.swarmLaneRole === "coordinator" || t.swarmLaneRole === "worker" ? t.swarmLaneRole : undefined,
      parentThreadId:
        typeof t.parentThreadId === "string" && t.parentThreadId.trim() && t.parentThreadId !== t.id
          ? t.parentThreadId
          : undefined,
      parentToolCallId:
        typeof t.parentToolCallId === "string" && t.parentToolCallId.trim()
          ? t.parentToolCallId
          : undefined,
      subagentStatus:
        typeof t.subagentStatus === "string" &&
        VALID_SUBAGENT_STATUSES.has(t.subagentStatus as NonNullable<AgentThread["subagentStatus"]>)
          ? t.subagentStatus === "running"
            ? "cancelled"
            : (t.subagentStatus as NonNullable<AgentThread["subagentStatus"]>)
          : undefined,
      subagentReadOnly: typeof t.subagentReadOnly === "boolean" ? t.subagentReadOnly : undefined,
      subagentDepth:
        typeof t.subagentDepth === "number" && Number.isFinite(t.subagentDepth) && t.subagentDepth >= 0
          ? Math.min(8, Math.floor(t.subagentDepth))
          : undefined,
      config: nextCfg,
      messages,
      contextTokens,
      maxContextTokens: maxCtx,
      maxOutputTokens: maxOut,
      compactionCount,
      lastCompactionNotice:
        typeof t.lastCompactionNotice === "string" && t.lastCompactionNotice.trim()
          ? t.lastCompactionNotice.slice(0, 400)
          : undefined,
      ...(todoItems ? { todoItems } : {}),
      ...(todoNotes ? { todoNotes } : {}),
    });
  }
  return out;
}

export function sanitizeSwarmSessions(raw: unknown): SwarmSession[] | null {
  if (!Array.isArray(raw)) return null;
  const out: SwarmSession[] = [];
  for (const item of raw) {
    const sw = asRec(item);
    if (!sw) continue;
    if (typeof sw.id !== "string" || !sw.id.trim()) continue;
    if (typeof sw.objective !== "string") continue;
    if (!Array.isArray(sw.lanes)) continue;

    const cleanBudget =
      typeof sw.tokenBudget === "number" && Number.isFinite(sw.tokenBudget) && sw.tokenBudget >= 1000
        ? Math.round(sw.tokenBudget)
        : null;
    const rawStatus: SwarmSession["status"] =
      typeof sw.status === "string" && VALID_SWARM_STATUSES.has(sw.status as SwarmSession["status"])
        ? (sw.status as SwarmSession["status"])
        : "stopped";
    const settledStatus: SwarmSession["status"] =
      rawStatus === "running" || rawStatus === "planning" || rawStatus === "synthesizing"
        ? "stopped"
        : rawStatus;

    const lanes: SwarmLane[] = [];
    for (let i = 0; i < sw.lanes.length; i += 1) {
      const l = asRec(sw.lanes[i]);
      if (!l) continue;
      if (typeof l.id !== "string" || !l.id.trim()) continue;
      if (typeof l.threadId !== "string" || !l.threadId.trim()) continue;
      if (typeof l.title !== "string") continue;
      const rawLaneStatus: SwarmLaneStatus =
        typeof l.status === "string" && VALID_LANE_STATUSES.has(l.status as SwarmLaneStatus)
          ? (l.status as SwarmLaneStatus)
          : "paused";
      const settledLaneStatus: SwarmLaneStatus =
        rawLaneStatus === "running" || rawLaneStatus === "queued" ? "paused" : rawLaneStatus;
      lanes.push({
        id: l.id,
        index:
          typeof l.index === "number" && Number.isFinite(l.index) && l.index >= 1
            ? Math.floor(l.index)
            : lanes.length + 1,
        title: l.title,
        focus: typeof l.focus === "string" ? l.focus : "",
        instruction: typeof l.instruction === "string" ? l.instruction : "",
        threadId: l.threadId,
        nodeId: typeof l.nodeId === "string" ? l.nodeId : "",
        readOnly: typeof l.readOnly === "boolean" ? l.readOnly : true,
        status: settledLaneStatus,
        startedAt: typeof l.startedAt === "string" ? l.startedAt : undefined,
        completedAt: typeof l.completedAt === "string" ? l.completedAt : undefined,
        lastError: typeof l.lastError === "string" ? l.lastError : undefined,
      });
    }

    const providerId = normalizeProvider(sw.providerId);
    const swPreset = PROVIDER_PRESETS.find((p) => p.id === providerId);
    const rawSwWire: WireFormat =
      typeof sw.wireFormat === "string" && VALID_WIRE_FORMATS.has(sw.wireFormat as WireFormat)
        ? (sw.wireFormat as WireFormat)
        : (swPreset?.wireFormat ?? "openai-chat");
    const wireFormat: WireFormat =
      swPreset && !swPreset.supportedWireFormats.includes(rawSwWire)
        ? swPreset.wireFormat
        : rawSwWire;

    out.push({
      id: sw.id,
      title: typeof sw.title === "string" && sw.title.trim() ? sw.title : "Swarm Session",
      objective: sw.objective,
      status: settledStatus,
      createdAt: typeof sw.createdAt === "string" ? sw.createdAt : new Date(0).toISOString(),
      providerId,
      modelId: typeof sw.modelId === "string" ? sw.modelId : "",
      wireFormat,
      laneCountRequested: clampFinite(sw.laneCountRequested, 1, 16, Math.max(1, lanes.length), true),
      readOnlyLanes: typeof sw.readOnlyLanes === "boolean" ? sw.readOnlyLanes : true,
      coordinatorThreadId: typeof sw.coordinatorThreadId === "string" ? sw.coordinatorThreadId : "",
      objectiveNodeId: typeof sw.objectiveNodeId === "string" ? sw.objectiveNodeId : "",
      plannerNodeId: typeof sw.plannerNodeId === "string" ? sw.plannerNodeId : "",
      synthesisNodeId: typeof sw.synthesisNodeId === "string" ? sw.synthesisNodeId : undefined,
      plannerTokens: finiteNonNeg(sw.plannerTokens),
      tokenBudget: cleanBudget,
      budgetExceeded: Boolean(sw.budgetExceeded && cleanBudget !== null),
      lanes,
    });
  }
  return out;
}

/**
 * Parses and strictly sanitizes every JSON column of a SQLite workspace snapshot independently
 * so one corrupt column never discards healthy columns or injects invalid field types into Zustand state.
 */
export function sanitizeHydratedSnapshot(
  snap: RawWorkspaceSnapshotInput,
  opts: SanitizeSnapshotOptions
): SanitizedSnapshotResult {
  const corruptColumns: string[] = [];

  const parseColumn = (name: string, raw: string | null | undefined, optional = false): unknown => {
    if (optional && (raw === undefined || raw === null || !raw.trim())) {
      return undefined;
    }
    const parsed = safeParseJson(raw);
    if (!parsed.ok) {
      corruptColumns.push(name);
      return undefined;
    }
    return parsed.value;
  };

  const rawScope = parseColumn("scopeRulesJson", snap.scopeRulesJson);
  const rawFindings = parseColumn("findingsJson", snap.findingsJson);
  const rawThreads = parseColumn("threadsJson", snap.threadsJson);
  const rawHttp = parseColumn("httpRecordsJson", snap.httpRecordsJson);
  const rawNodes = parseColumn("intentNodesJson", snap.intentNodesJson, true);
  const rawSwarms = parseColumn("swarmSessionsJson", snap.swarmSessionsJson, true);

  const scopeRules = rawScope !== undefined ? sanitizeScopeRules(rawScope) : null;
  if (rawScope !== undefined && scopeRules === null) corruptColumns.push("scopeRulesJson");
  const findings = rawFindings !== undefined ? sanitizeFindings(rawFindings) : null;
  if (rawFindings !== undefined && findings === null) corruptColumns.push("findingsJson");
  let threads = rawThreads !== undefined ? sanitizeAgentThreads(rawThreads, opts) : null;
  if (rawThreads !== undefined && threads === null) corruptColumns.push("threadsJson");
  const httpRecords = rawHttp !== undefined ? sanitizeHttpRecords(rawHttp) : null;
  if (rawHttp !== undefined && httpRecords === null) corruptColumns.push("httpRecordsJson");
  let intentNodes = rawNodes !== undefined ? sanitizeIntentNodes(rawNodes) : null;
  if (rawNodes !== undefined && intentNodes === null) corruptColumns.push("intentNodesJson");
  let swarmSessions = rawSwarms !== undefined ? sanitizeSwarmSessions(rawSwarms) : null;
  if (rawSwarms !== undefined && swarmSessions === null) corruptColumns.push("swarmSessionsJson");

  // Strip dangling `parentThreadId` references and break any multi-node parent cycles (`A -> B -> A`).
  if (threads) {
    const allThreadIds = new Set(threads.map((t) => t.id));
    const cleanedThreads = threads.map((t) => ({
      ...t,
      parentThreadId:
        t.parentThreadId && t.parentThreadId !== t.id && allThreadIds.has(t.parentThreadId)
          ? t.parentThreadId
          : undefined,
    }));
    const parentMap = new Map<string, string | undefined>(
      cleanedThreads.map((t) => [t.id, t.parentThreadId])
    );
    for (const t of cleanedThreads) {
      let cur = t.parentThreadId;
      const seen = new Set<string>([t.id]);
      while (cur) {
        if (seen.has(cur)) {
          t.parentThreadId = undefined;
          parentMap.set(t.id, undefined);
          break;
        }
        seen.add(cur);
        cur = parentMap.get(cur);
      }
    }
    threads = cleanedThreads;
  }

  // Cross-referential integrity pass: eliminate orphaned swarms, missing lane threads,
  // dangling thread.swarmId pointers, and multi-node parentId cycles in Intent DAG.
  if (threads && swarmSessions) {
    const threadIds = new Set(threads.map((t) => t.id));
    swarmSessions = swarmSessions
      .map((sw) => {
        const hasCoordinator = Boolean(sw.coordinatorThreadId && threadIds.has(sw.coordinatorThreadId));
        const validLanes = sw.lanes.filter((l) => threadIds.has(l.threadId));
        return {
          ...sw,
          coordinatorThreadId: hasCoordinator ? sw.coordinatorThreadId : "",
          lanes: validLanes,
        };
      })
      .filter((sw) => Boolean(sw.coordinatorThreadId) || sw.lanes.length > 0);
    const validSwarmIds = new Set(swarmSessions.map((sw) => sw.id));
    const validLaneBySwarm = new Map<string, Set<string>>();
    for (const sw of swarmSessions) {
      validLaneBySwarm.set(sw.id, new Set(sw.lanes.map((l) => l.id)));
    }
    threads = threads.map((t) => {
      if (!t.swarmId) return t;
      if (!validSwarmIds.has(t.swarmId)) {
        return { ...t, swarmId: undefined, swarmLaneId: undefined, swarmLaneRole: undefined };
      }
      if (t.swarmLaneId && !validLaneBySwarm.get(t.swarmId)?.has(t.swarmLaneId)) {
        return { ...t, swarmLaneId: undefined, swarmLaneRole: t.swarmLaneRole === "coordinator" ? "coordinator" : undefined };
      }
      return t;
    });
  }

  if (intentNodes) {
    const nodeMap = new Map(intentNodes.map((n) => [n.id, n]));
    const threadIds = threads ? new Set(threads.map((t) => t.id)) : null;
    const findingIds = findings ? new Set(findings.map((f) => f.id)) : null;
    const swarmIds = swarmSessions ? new Set(swarmSessions.map((sw) => sw.id)) : null;

    // First clean dangling parentId / linkedThreadId / linkedFindingId / swarmId
    const cleanedNodes = intentNodes.map((n) => ({
      ...n,
      parentId: n.parentId && n.parentId !== n.id && nodeMap.has(n.parentId) ? n.parentId : undefined,
      linkedThreadId:
        n.linkedThreadId && (!threadIds || threadIds.has(n.linkedThreadId)) ? n.linkedThreadId : undefined,
      linkedFindingId:
        n.linkedFindingId && (!findingIds || findingIds.has(n.linkedFindingId)) ? n.linkedFindingId : undefined,
      swarmId: n.swarmId && (!swarmIds || swarmIds.has(n.swarmId)) ? n.swarmId : undefined,
    }));

    // Break any multi-node parentId cycles deterministically (A -> B -> A)
    const parentById = new Map<string, string | undefined>(cleanedNodes.map((n) => [n.id, n.parentId]));
    for (const n of cleanedNodes) {
      let cur = n.parentId;
      const seen = new Set<string>([n.id]);
      while (cur) {
        if (seen.has(cur)) {
          n.parentId = undefined;
          parentById.set(n.id, undefined);
          break;
        }
        seen.add(cur);
        cur = parentById.get(cur);
      }
    }
    intentNodes = cleanedNodes;
  }

  return {
    scopeRules,
    findings,
    threads,
    httpRecords,
    intentNodes,
    swarmSessions,
    corruptColumns,
  };
}
