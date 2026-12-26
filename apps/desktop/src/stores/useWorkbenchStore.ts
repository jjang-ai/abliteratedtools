// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { create } from "zustand";
import {
  ipc,
  isTauriRuntime,
  type AgentStreamEvent,
  type DatabaseHealthStatus,
  type EditorDraftRecord,
  type InterceptResolution,
  type InterceptedRequest,
  type LiveRuntimeSafetyConfig,
  type McpServerConfig,
  type ProviderKeyStatus,
  type RepeaterResponse,
  type ScannerFindingRow,
  type ScannerRunResult,
  type TurnCheckpointRecord,
} from "@/lib/ipc";
import { clearWorkspaceTerminalSnippets } from "@/lib/terminalSnippets";
import { parseHeadersText } from "@/lib/httpExport";

export type ToastKind = "info" | "success" | "warning" | "error";

export interface ToastItem {
  id: string;
  kind: ToastKind;
  message: string;
  actionLabel?: string;
  onAction?: () => void;
  durationMs: number;
  createdAtMs: number;
}

export interface McpServerHealthInfo {
  ok: boolean;
  toolCount: number;
  error: string | null;
  checkedAt: string;
}

export interface RepeaterTabItem {
  id: string;
  label: string;
  method: string;
  url: string;
  headersText: string;
  body: string;
  response: RepeaterResponse | null;
  previousResponse?: RepeaterResponse | null;
  enforceScope?: boolean;
  allowInsecureTls?: boolean;
  followRedirects?: boolean;
  preserveRawPath?: boolean;
  http1Only?: boolean;
  lastCapturedHttpId?: string | null;
}
import {
  joinPath,
  pathBasename,
  pathsEqualCrossPlatform,
  relativeToRoot,
  resolvePathWithinRoot,
  resolvePathWithinWorkspace as resolvePathWithinWorkspaceCanonical,
  resolvePathWithinWorkspaceOrMounts,
  stripWindowsVerbatimPrefix,
} from "@/lib/pathUtils";
import { sanitizeAppSettings } from "@/lib/settingsProfile";
import { APP_VERSION, SNOOZE_DURATION_MS, normalizeSemver } from "@/lib/updatePolicy";
import {
  buildQuarantinedContextSummary,
  clampMaxCostMicroUsdc,
  clampThinkingTokenBudget,
  clampTopK,
} from "@/lib/agentSecurity";
import {
  clampRequestedMaxTokens,
  computePromptContextBreakdown,
  estimateTextTokens,
  estimateThreadTokens,
  selectHistoryForBudget,
  shouldAutoCompact,
} from "@/lib/contextBudget";
import { layoutIntentGraph, wouldCreateCycle } from "@/lib/graphLayout";
import { buildBoundedSynthesisPrompt, computeSwarmContextStats } from "@/lib/swarmHarness";
import { formatTokenCount } from "@/lib/agentTelemetry";
import { defaultCvssForSeverity } from "@/lib/workbenchTelemetry";
import { replaceBuiltinSastDiagnostics } from "@/lib/sarifImport";
import { clearWorkspaceSastBaseline, loadWorkspaceSastBaseline } from "@/lib/sastBaseline";
import {
  clearWorkspaceRecentFiles,
  pruneWorkspaceRecentFile,
  recordWorkspaceRecentFile,
  remapWorkspaceRecentFile,
} from "@/lib/recentFiles";
import {
  clearWorkspaceBookmarks,
  pruneWorkspaceBookmarks,
  remapWorkspaceBookmarks,
  removeWorkspaceBookmark,
  toggleWorkspaceBookmark,
} from "@/lib/bookmarks";
import {
  buildClipboardCompareSpec,
  buildTabCompareSpec,
  readClipboardTextSafe,
} from "@/lib/editorCompare";
import {
  canReorderTabs,
  getCloseOthersCandidates,
  getCloseSavedCandidates,
  getCloseToRightCandidates,
  reorderTabsRespectingPins,
  togglePinTabList,
} from "@/lib/tabManagement";
import {
  sanitizeHydratedSnapshot,
  sanitizeIntentNodes,
  sanitizeMaxToolRounds,
  sanitizeScopeRules,
} from "@/lib/snapshotSanitizer";
import {
  appendExchangeToMessageTimeline,
  appendToolToMessageTimeline,
  applyReasoningResetToMessage,
  applyStreamOpsToMessage,
  applyTextReplacedToMessage,
  finalizeMessageTimeline,
  type StreamDeltaOp,
} from "@/lib/agentTimeline";
import {
  AUDIT_RADAR_CATEGORIES,
  AUDIT_RADAR_DEFAULT_EXCLUDE_GLOB,
  clearWorkspaceAuditReviews,
  remapWorkspaceAuditReviews,
  type AuditRadarCategoryId,
} from "@/lib/auditRadar";
import {
  DEFAULT_ABLITERATED_IGNORE_TEMPLATE,
  DEFAULT_ABLITERATED_RULES_TEMPLATE,
  MAX_ABLITERATED_RULES_BYTES,
  buildExecutiveReportFindings,
  matchesAbliteratedIgnore,
  parseAbliteratedIgnore,
  renderExecutiveAuditFallbackMarkdown,
  utf8ByteLength,
} from "@/lib/policyAndReports";
import {
  createEmptyEditorNavState,
  formatEditorNavLabel,
  pruneEditorNavForDeletedFile,
  pushEditorNavEntry,
  remapEditorNavPaths,
  stepEditorNavBack,
  stepEditorNavForward,
  type EditorNavState,
} from "@/lib/editorNavigation";
import { detectEditorLanguage, isValidEditorLanguageId } from "@/lib/editorLanguages";
import {
  extractAgentMoveSourcePath,
  invalidateSastRefreshKeysUnderPath,
  normalizeSastRefreshKey,
  pruneDiagnosticsUnderPath,
  remapDiagnosticsPaths,
  replaceBuiltinDiagnosticsUnderPath,
} from "@/lib/sastLifecycle";
import {
  PROVIDER_PRESETS,
  type ActivityViewId,
  type AgentConfig,
  type SearchMatch,
  type WorkspaceSbomInventory,
  type AgentMessage,
  type AgentThread,
  type AgentTodoItem,
  type PeerStreamDescriptor,
  type AppSettings,
  type AppUpdateCheckResult,
  type AuditLogEntry,
  type BgProcessInfo,
  type BlackboardEntry,
  type BottomTabId,
  type CheckpointRecord,
  type LyberAccountStatus,
  type ContextChip,
  type DetectedTool,
  type FindingItem,
  type FuzzResultRow,
  type GitSummary,
  type HttpRecord,
  type IntentNode,
  type MountedFolderEntry,
  type OrchestrationMode,
  type ProviderId,
  type ProxyPoolSnapshot,
  type ProxyRotationStrategy,
  type ReasoningEffort,
  type RemoteModelDescriptor,
  type SandboxBrowserStatus,
  type SastDiagnostic,
  type ScopeRule,
  type Severity,
  type ShellMode,
  type SwarmLane,
  type SwarmSession,
  type TerminalSnapshot,
  type ThemeId,
  type WorkbenchTab,
  type WorkspaceMemoryEntry,
  type WorkspaceSessionSummary,
} from "@abliterated/contracts";

const SHELL_MODE_KEY = "abliterated.tools:shell-mode:v1";
const WORKSPACE_REGISTRY_KEY = "abliterated.tools:workspace-registry:v1";
export const LYBER_AUTO_IMPORT_DISMISSED_KEY = "abliterated.tools:lyber-auto-import-dismissed:v1";

function loadRegisteredWorkspaces(): string[] {
  try {
    const raw = localStorage.getItem(WORKSPACE_REGISTRY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const out: string[] = [];
    for (const item of parsed) {
      if (typeof item !== "string") continue;
      const clean = item.trim();
      if (!clean) continue;
      if (!out.some((p) => pathsEqualCrossPlatform(p, clean))) {
        out.push(clean);
      }
    }
    return out.slice(0, 64);
  } catch {
    return [];
  }
}

function saveRegisteredWorkspaces(paths: string[]) {
  try {
    localStorage.setItem(WORKSPACE_REGISTRY_KEY, JSON.stringify(paths.slice(0, 64)));
  } catch {
    // ignore storage quota errors
  }
}

function mergeWorkspacePaths(existing: string[], additions: string[]): string[] {
  const out = [...existing];
  for (const raw of additions) {
    const clean = raw.trim();
    if (!clean) continue;
    if (!out.some((p) => pathsEqualCrossPlatform(p, clean))) {
      out.push(clean);
    }
  }
  return out.slice(0, 64);
}

function loadInitialShellMode(settings?: Pick<AppSettings, "defaultStartupMode">): ShellMode {
  const startup = settings?.defaultStartupMode;
  if (startup === "harness" || startup === "ide") return startup;
  try {
    const raw = localStorage.getItem(SHELL_MODE_KEY);
    return raw === "ide" ? "ide" : "harness";
  } catch {
    return "harness";
  }
}

function buildSwarmLaneInitialPrompt(
  objective: string,
  lane: Pick<SwarmLane, "index" | "title" | "focus" | "instruction" | "readOnly">
): string {
  return [
    `Swarm Objective: ${objective}`,
    `Your Assigned Lane (Lane ${lane.index} — ${lane.title} · Focus: ${lane.focus}):`,
    lane.instruction,
    lane.readOnly
      ? "Operate strictly in read-only analysis mode. Cite exact file paths, line numbers, and verified tool outputs concisely."
      : "Stay strictly scoped to your assigned focus area to avoid conflicting with sibling lanes. Summarize all verified changes or findings concisely.",
  ].join("\n\n");
}

const SETTINGS_KEY = "abliterated.tools:settings:v2";
const PROVIDER_URLS_KEY = "abliterated.tools:provider-urls:v1";
const LAYOUT_KEY = "abliterated.tools:layout:v1";
const HIDDEN_WORKSPACES_KEY = "abliterated.tools:hidden-workspaces:v1";
const LAST_ACTIVE_WORKSPACE_KEY = "abliterated.tools:last-active-workspace:v1";
const WORKSPACE_UI_STATE_KEY = "abliterated.tools:workspace-ui:v1";

interface PersistedOpenTabRef {
  id: string;
  kind: WorkbenchTab["kind"];
  title: string;
  subtitle?: string;
  filePath?: string;
  pinned?: boolean;
}

interface PersistedRepeaterTabRef {
  id: string;
  label: string;
  method: string;
  url: string;
  headersText: string;
  body: string;
  enforceScope?: boolean;
  allowInsecureTls?: boolean;
  followRedirects?: boolean;
  preserveRawPath?: boolean;
  http1Only?: boolean;
}

interface WorkspaceUiMemory {
  activeThreadId?: string;
  activeView?: ActivityViewId;
  activeBottomTab?: BottomTabId;
  harnessInspectorTab?: HarnessInspectorTabId;
  attachedChipsByThread?: Record<string, ContextChip[]>;
  openTabRefs?: PersistedOpenTabRef[];
  activeTabId?: string | null;
  splitTabId?: string | null;
  repeaterTabs?: PersistedRepeaterTabRef[];
  activeRepeaterTabId?: string;
  sharedHttpqlFilter?: string;
}

function loadWorkspaceUiMemoryMap(): Record<string, WorkspaceUiMemory> {
  try {
    const raw = localStorage.getItem(WORKSPACE_UI_STATE_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, WorkspaceUiMemory>)
      : {};
  } catch {
    return {};
  }
}

function saveWorkspaceUiState(root: string, ui: WorkspaceUiMemory) {
  const clean = root.trim();
  if (!clean) return;
  try {
    const map = loadWorkspaceUiMemoryMap();
    map[clean] = ui;
    const keys = Object.keys(map);
    if (keys.length > 48) {
      delete map[keys[0]];
    }
    localStorage.setItem(WORKSPACE_UI_STATE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage quota errors
  }
}

function loadWorkspaceUiState(root: string): WorkspaceUiMemory | null {
  const clean = root.trim();
  if (!clean) return null;
  const map = loadWorkspaceUiMemoryMap();
  if (map[clean]) return map[clean];
  for (const [k, v] of Object.entries(map)) {
    if (pathsEqualCrossPlatform(k, clean)) return v;
  }
  return null;
}

function clearWorkspaceUiState(root: string) {
  const clean = root.trim();
  if (!clean) return;
  try {
    const map = loadWorkspaceUiMemoryMap();
    let changed = false;
    for (const k of Object.keys(map)) {
      if (pathsEqualCrossPlatform(k, clean)) {
        delete map[k];
        changed = true;
      }
    }
    if (changed) {
      localStorage.setItem(WORKSPACE_UI_STATE_KEY, JSON.stringify(map));
    }
  } catch {
    // ignore storage quota errors
  }
}

const WORKSPACE_SCOPED_STORAGE_KEYS = [
  WORKSPACE_UI_STATE_KEY,
  "abliterated.recentFiles.v1",
  "abliterated.bookmarks.v1",
  "abliterated.sast.baseline.v1",
  "abliterated.auditRadar.v1",
  "abliterated.termSnippets.v1",
] as const;

function migrateWorkspaceLocalStorageKeys(oldRoot: string, newRoot: string) {
  const cleanOld = oldRoot.trim();
  const cleanNew = newRoot.trim();
  if (!cleanOld || !cleanNew || pathsEqualCrossPlatform(cleanOld, cleanNew)) return;
  try {
    for (const storageKey of WORKSPACE_SCOPED_STORAGE_KEYS) {
      const raw = localStorage.getItem(storageKey);
      if (!raw) continue;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
      const rec = parsed as Record<string, unknown>;
      let movedVal: unknown = undefined;
      let found = false;
      for (const k of Object.keys(rec)) {
        if (pathsEqualCrossPlatform(k, cleanOld)) {
          if (!found) {
            movedVal = rec[k];
            found = true;
          }
          delete rec[k];
        }
      }
      if (found) {
        const hasNewKey = Object.keys(rec).some((k) => pathsEqualCrossPlatform(k, cleanNew));
        if (!hasNewKey) {
          rec[cleanNew] = movedVal;
        }
        localStorage.setItem(storageKey, JSON.stringify(rec));
      }
    }
  } catch {
    // ignore storage quota or JSON parse failures
  }
}

export function countActiveWorkspaceScans(
  st: Pick<
    WorkbenchState,
    "scannerRunning" | "sastScanRunning" | "web3ScanRunning" | "auditRadarRunning" | "lyberWorkflowRunning"
  >
): number {
  return (
    (st.scannerRunning ? 1 : 0) +
    (st.sastScanRunning ? 1 : 0) +
    (st.web3ScanRunning ? 1 : 0) +
    (st.auditRadarRunning ? 1 : 0) +
    (st.lyberWorkflowRunning ? 1 : 0)
  );
}

export function isPathInReadOnlyMount(
  st: Pick<WorkbenchState, "workspaceRoot" | "canonicalWorkspaceRoot" | "mountedFolders">,
  rawFilePath: string | null | undefined
): MountedFolderEntry | null {
  if (!rawFilePath || !st.workspaceRoot || st.mountedFolders.length === 0) return null;
  if (resolvePathWithinWorkspace(st.workspaceRoot, st.canonicalWorkspaceRoot, rawFilePath)) {
    return null;
  }
  for (const m of st.mountedFolders) {
    if (!m.path) continue;
    if (resolvePathWithinRoot(m.path, rawFilePath)) {
      return m.writable ? null : m;
    }
  }
  return null;
}

async function computeTextSha256Hex(text: string): Promise<string | null> {
  try {
    if (typeof crypto === "undefined" || !crypto.subtle) return null;
    const data = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest("SHA-256", data);
    const bytes = new Uint8Array(digest);
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  } catch {
    return null;
  }
}

const WORKSPACE_TRANSITION_DENY_RULES: ScopeRule[] = [
  {
    id: "__workspace_transition_deny__",
    pattern: "*",
    mode: "deny",
    enabled: true,
    note: "Fail-closed transition lock while hydrating workspace RoE scope rules",
  },
];

let repeaterInFlightCount = 0;

function compactChipsForUiMemory(
  chipsByThread: Record<string, ContextChip[]> | undefined
): Record<string, ContextChip[]> | undefined {
  if (!chipsByThread) return undefined;
  const out: Record<string, ContextChip[]> = {};
  let totalChars = 0;
  for (const [tid, list] of Object.entries(chipsByThread)) {
    if (!Array.isArray(list) || list.length === 0) continue;
    const compactList: ContextChip[] = [];
    for (const c of list.slice(0, 12)) {
      if (c.kind === "image" || c.id.startsWith("paste:")) continue; // never store base64 images or ephemeral large pastes in localStorage
      const nextChip: ContextChip = {
        id: c.id,
        kind: c.kind,
        label: c.label,
        detail: c.detail,
        ...(c.payload && c.payload.length <= 1200 ? { payload: c.payload } : {}),
      };
      totalChars += JSON.stringify(nextChip).length;
      if (totalChars > 16_000) break;
      compactList.push(nextChip);
    }
    if (compactList.length > 0) out[tid] = compactList;
    if (totalChars > 16_000) break;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function persistCurrentWorkspaceUiSnapshot(
  s: Pick<
    WorkbenchState,
    | "workspaceRoot"
    | "activeThreadId"
    | "activeView"
    | "activeBottomTab"
    | "harnessInspectorTab"
    | "attachedChipsByThread"
    | "openTabs"
    | "activeTabId"
    | "splitTabId"
    | "repeaterTabs"
    | "activeRepeaterTabId"
    | "sharedHttpqlFilter"
  >
) {
  if (!s.workspaceRoot) return;
  const openTabRefs: PersistedOpenTabRef[] = s.openTabs
    .filter((t) => t.kind === "editor" || t.kind === "graph" || t.kind === "repeater" || t.kind === "telemetry")
    .slice(0, 24)
    .map((t) => ({
      id: t.id,
      kind: t.kind,
      title: t.title,
      ...(t.subtitle ? { subtitle: t.subtitle } : {}),
      ...(t.filePath ? { filePath: t.filePath } : {}),
      ...(t.pinned ? { pinned: true } : {}),
    }));
  const repeaterTabs: PersistedRepeaterTabRef[] = (s.repeaterTabs ?? []).slice(0, 12).map((rt) => ({
    id: rt.id,
    label: rt.label,
    method: rt.method,
    url: rt.url.slice(0, 2048),
    headersText: rt.headersText.slice(0, 4096),
    body: rt.body.slice(0, 8192),
    ...(rt.enforceScope !== undefined ? { enforceScope: rt.enforceScope } : {}),
    ...(rt.followRedirects !== undefined ? { followRedirects: rt.followRedirects } : {}),
    ...(rt.preserveRawPath !== undefined ? { preserveRawPath: rt.preserveRawPath } : {}),
    ...(rt.http1Only !== undefined ? { http1Only: rt.http1Only } : {}),
  }));
  saveWorkspaceUiState(s.workspaceRoot, {
    activeThreadId: s.activeThreadId,
    activeView: s.activeView,
    activeBottomTab: s.activeBottomTab,
    harnessInspectorTab: s.harnessInspectorTab,
    attachedChipsByThread: compactChipsForUiMemory(s.attachedChipsByThread),
    openTabRefs,
    activeTabId: s.activeTabId,
    splitTabId: s.splitTabId,
    repeaterTabs,
    activeRepeaterTabId: s.activeRepeaterTabId,
    sharedHttpqlFilter: s.sharedHttpqlFilter || undefined,
  });
}

export function loadLastActiveWorkspace(): string {
  try {
    return (localStorage.getItem(LAST_ACTIVE_WORKSPACE_KEY) ?? "").trim();
  } catch {
    return "";
  }
}

export function saveLastActiveWorkspace(root: string) {
  try {
    const clean = root.trim();
    if (clean) {
      localStorage.setItem(LAST_ACTIVE_WORKSPACE_KEY, clean);
    } else {
      localStorage.removeItem(LAST_ACTIVE_WORKSPACE_KEY);
    }
  } catch {
    // ignore storage quota errors
  }
}

function loadHiddenWorkspaces(): string[] {
  try {
    const raw = localStorage.getItem(HIDDEN_WORKSPACES_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((x): x is string => typeof x === "string" && x.trim().length > 0).slice(0, 128);
  } catch {
    return [];
  }
}

function saveHiddenWorkspaces(list: string[]) {
  try {
    localStorage.setItem(HIDDEN_WORKSPACES_KEY, JSON.stringify(list.slice(0, 128)));
  } catch {
    // ignore storage quota errors
  }
}

function hideWorkspacePath(root: string) {
  const clean = root.trim();
  if (!clean) return;
  const cur = loadHiddenWorkspaces();
  if (!cur.some((p) => pathsEqualCrossPlatform(p, clean))) {
    saveHiddenWorkspaces([...cur, clean]);
  }
}

function unhideWorkspacePath(root: string) {
  const clean = root.trim();
  if (!clean) return;
  const cur = loadHiddenWorkspaces();
  const next = cur.filter((p) => !pathsEqualCrossPlatform(p, clean));
  if (next.length !== cur.length) {
    saveHiddenWorkspaces(next);
  }
}

export function isWorkspaceHidden(root: string): boolean {
  const clean = root.trim();
  if (!clean) return false;
  return loadHiddenWorkspaces().some((p) => pathsEqualCrossPlatform(p, clean));
}

export function resolvePathWithinWorkspace(
  workspaceRoot: string,
  canonicalWorkspaceRoot: string | null | undefined,
  targetPath: string
): string | null {
  return resolvePathWithinWorkspaceCanonical(workspaceRoot, canonicalWorkspaceRoot, targetPath);
}

function normalizeWorkspaceFilePath(
  state: Pick<WorkbenchState, "workspaceRoot" | "canonicalWorkspaceRoot"> & {
    mountedFolders?: readonly MountedFolderEntry[];
  },
  rawPath: string
): string {
  if (!rawPath || !state.workspaceRoot) return rawPath;
  return (
    resolvePathWithinWorkspaceOrMounts(
      state.workspaceRoot,
      state.canonicalWorkspaceRoot,
      state.mountedFolders,
      rawPath
    ) ?? rawPath
  );
}

export function getFocusedVisibleEditorTab(s: Pick<WorkbenchState, "openTabs" | "activeTabId" | "splitTabId" | "focusedEditorPane">): WorkbenchTab | null {
  const primary = s.openTabs.find((t) => t.id === s.activeTabId) ?? null;
  if (!primary || primary.kind !== "editor") return null;
  if (s.splitTabId && s.focusedEditorPane === "split") {
    const splitTab = s.openTabs.find((t) => t.id === s.splitTabId && t.kind === "editor");
    if (splitTab) return splitTab;
  }
  return primary;
}

function pruneTouchedTabs(
  agentActivity: WorkbenchState["agentActivity"],
  remainingTabs: WorkbenchTab[]
): WorkbenchState["agentActivity"] {
  const keys = Object.keys(agentActivity.agentTouchedTabs);
  if (keys.length === 0) return agentActivity;
  const openIds = new Set(remainingTabs.map((t) => t.id));
  let changed = false;
  const nextTouched: typeof agentActivity.agentTouchedTabs = {};
  for (const tid of keys) {
    if (openIds.has(tid)) {
      nextTouched[tid] = agentActivity.agentTouchedTabs[tid];
    } else {
      changed = true;
    }
  }
  return changed ? { ...agentActivity, agentTouchedTabs: nextTouched } : agentActivity;
}

function pruneChipsMap(
  chipsByThread: Record<string, ContextChip[]>,
  predicate: (chip: ContextChip) => boolean
): Record<string, ContextChip[]> {
  let changed = false;
  const next: Record<string, ContextChip[]> = {};
  for (const [tid, list] of Object.entries(chipsByThread)) {
    const filtered = list.filter((c) => !predicate(c));
    if (filtered.length !== list.length) changed = true;
    if (filtered.length > 0) next[tid] = filtered;
  }
  return changed ? next : chipsByThread;
}

const MAX_FINISHED_RUN_IDS = 300;
const finishedRunIds = new Set<string>();
const activeDispatchSeqByThread = new Map<string, number>();
const cancelledPendingSeqByThread = new Map<string, number>();
const lifecycleCancelSeqByThread = new Map<string, number>();
const lastFatalCompactionErrorByThread = new Map<string, string>();
const activeSynthesisRunIdBySwarm = new Map<string, string>();
const deferredAutoSynthSwarms = new Set<string>();
const reloadSeqByTab = new Map<string, number>();
const policyFileInFlight = new Set<string>();
let sbomExportInFlight = false;
let clipboardCompareInFlight = false;
let workspaceLifecycleSeq = 0;
let catalogRefreshSeq = 0;
let blackboardSeq = 0;
let memoriesSeq = 0;
let sqliteHydrateSeq = 0;
let proxyToggleSeq = 0;
let proxyInterceptSeq = 0;
let proxyMitmSeq = 0;
let checkpointsRefreshSeq = 0;
let scopeRulesSeq = 0;
let dagSyncSeq = 0;
let findingIdHighWater = 0;
let confirmCloseInFlight = false;
let confirmCloseCancelled = false;
let checkpointRedoInFlight = false;
let fuzzBatchSeq = 0;
let fuzzBatchCancelRequested = false;
let turnCheckpointsRefreshSeq = 0;
const pendingDismissTurnCheckpoints = new Map<string, number>();

function hasPendingNonEditorBlockers(
  pending: NonNullable<WorkbenchState["pendingCloseConfirm"]>
): boolean {
  if (pending.mode !== "switch-workspace" && pending.mode !== "quit-app") return false;
  return (
    (pending.activeRunCount ?? 0) > 0 ||
    (pending.heldInterceptCount ?? 0) > 0 ||
    (pending.activeScannerCount ?? 0) > 0 ||
    Boolean(pending.fuzzRunning) ||
    (pending.mode === "quit-app" && (pending.runningBgCount ?? 0) > 0)
  );
}

const SENSITIVE_HTTP_CAPTURE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
]);
const SENSITIVE_HTTP_QUERY_PARAM_RE =
  /^(?:api[_-]?key|token|access[_-]?token|auth|secret|key|password|passwd|jwt|session[_-]?id|sig|signature)$/i;

function parseOrderedHeadersText(raw: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const colon = trimmed.indexOf(":");
    if (colon <= 0) continue;
    const k = trimmed.slice(0, colon).trim();
    const v = trimmed.slice(colon + 1).trim();
    if (k) out.push([k, v]);
  }
  return out;
}

function redactHttpCaptureHeaders(hdrs: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(hdrs)) {
    out[k] = SENSITIVE_HTTP_CAPTURE_HEADERS.has(k.toLowerCase()) ? "[REDACTED]" : v;
  }
  return out;
}

function redactHttpCaptureUrl(rawUrl: string): { url: string; path: string; host: string } {
  const parsed = new URL(rawUrl);
  if (parsed.username) parsed.username = "[REDACTED]";
  if (parsed.password) parsed.password = "[REDACTED]";
  for (const key of Array.from(parsed.searchParams.keys())) {
    if (SENSITIVE_HTTP_QUERY_PARAM_RE.test(key)) {
      parsed.searchParams.set(key, "[REDACTED]");
    }
  }
  return {
    url: parsed.toString(),
    path: `${parsed.pathname}${parsed.search}`,
    host: parsed.host,
  };
}

function normalizePeekOpen(
  s: Pick<WorkbenchState, "harnessPeekOpen" | "newFilePromptOpen">,
  nextTabs: readonly WorkbenchTab[],
  nextPending: WorkbenchState["pendingCloseConfirm"],
  nextNewFile = s.newFilePromptOpen
): { harnessPeekOpen?: boolean } {
  return nextTabs.length === 0 && !nextPending && !nextNewFile ? { harnessPeekOpen: false } : {};
}

function syncFindingIdHighWater(findings: readonly FindingItem[]): void {
  for (const f of findings) {
    const m = /^f-(\d+)$/i.exec(f.id);
    if (m) {
      const n = Number(m[1]);
      if (Number.isFinite(n) && n > findingIdHighWater) {
        findingIdHighWater = n;
      }
    }
  }
}

function allocateNextFindingId(findings: readonly FindingItem[]): string {
  syncFindingIdHighWater(findings);
  findingIdHighWater += 1;
  return `f-${String(findingIdHighWater).padStart(3, "0")}`;
}

export function formatActionableProviderError(providerId: string, rawErr: string): string {
  const clean = rawErr.replace(/^Error:\s*/i, "").trim();
  const low = clean.toLowerCase();
  if (/econnrefused|connection refused|failed to connect|tcp connect error/i.test(low)) {
    if (providerId === "ollama") {
      return `Cannot reach Ollama (connection refused). Start \`ollama serve\` locally or update the Base URL in Settings → Providers.`;
    }
    if (providerId === "lmstudio") {
      return `Cannot reach LM Studio (connection refused). Start the Local Server in LM Studio (port 1234) or update the Base URL in Settings → Providers.`;
    }
    return `Connection refused by ${providerId}. Verify the server is running and the Base URL is reachable (${clean.slice(0, 140)}).`;
  }
  if (/\b401\b|\b403\b|unauthorized|invalid.*api.?key|authentication/i.test(low)) {
    return `Authentication rejected by ${providerId} (HTTP 401/403). Check or re-save your API key in Settings → Providers.`;
  }
  if (/\b404\b|not found|unknown model|model.*does not exist/i.test(low)) {
    return `Endpoint or model not found on ${providerId} (HTTP 404). Verify the Base URL path (e.g. /v1) and re-sync live models in Settings → Providers.`;
  }
  if (/\b400\b|\b422\b|bad request|unsupported parameter|invalid_request/i.test(low)) {
    return `Request rejected by ${providerId} (HTTP 400/422): ${clean.slice(0, 220)} — try resetting reasoning effort, wire format, or sampling params.`;
  }
  if (/\b429\b|rate limit|too many requests|quota/i.test(low)) {
    return `Rate limit / quota hit on ${providerId} (HTTP 429): ${clean.slice(0, 180)}`;
  }
  return clean;
}
let persistPromise: Promise<boolean> | null = null;
let persistPending = false;
let lastPersistErrorToastAt = 0;
let lastPersistedCatalogSig = "";
let peerSyncSeq = 0;
let suppressPeerSyncDepth = 0;
let interceptRefreshSeq = 0;

function serializeMessageForHistory(m: AgentMessage): string {
  const parts: string[] = [];
  const base = (m.content || "").trim();
  if (base) parts.push(base);
  if (m.role === "assistant" && Array.isArray(m.toolCalls) && m.toolCalls.length > 0) {
    const completed = m.toolCalls.filter(
      (tc) => tc.status === "success" || tc.status === "error" || tc.status === "blocked"
    );
    if (completed.length > 0) {
      let digest = "[Executed Tools: ";
      const entries: string[] = [];
      for (const tc of completed.slice(-12)) {
        const item = `${tc.toolName}(${tc.status}: ${(tc.summary || "").replace(/\s+/g, " ").slice(0, 110)})`;
        if (digest.length + entries.join("; ").length + item.length > 1500) break;
        entries.push(item);
      }
      if (entries.length > 0) {
        digest += `${entries.join("; ")}]`;
        parts.push(digest);
      }
    }
  }
  if (Array.isArray(m.timeline) && m.timeline.length > 0) {
    const exchanges: string[] = [];
    for (const b of m.timeline) {
      if (b.kind === "exchange") {
        // Never serialize queued unconsumed peer handoffs (`deliveredLive === false`) into
        // `role: "assistant"` history — Rust injects them cleanly once with `<untrusted_target_data>`
        // quarantine via `<peer_stream_handoffs>` on Round 0!
        if (b.direction === "received" && b.deliveredLive === false) {
          continue;
        }
        const arrow =
          b.direction === "sent"
            ? `→ ${b.peerLabel}`
            : b.direction === "broadcast"
              ? `⇒ ${b.peerLabel}`
              : b.direction === "steering"
                ? `⚡ ${b.peerLabel}`
                : `← ${b.peerLabel}`;
        exchanges.push(`[${b.topic.toUpperCase()} ${arrow}] ${b.title}: ${b.content.slice(0, 800)}`);
      }
    }
    if (exchanges.length > 0) {
      parts.push(exchanges.join("\n"));
    }
  }
  return parts.join("\n\n");
}

function collectDescendantThreadIds(threads: readonly AgentThread[], rootId: string): string[] {
  const byParent = new Map<string, string[]>();
  for (const t of threads) {
    if (t.parentThreadId) {
      const list = byParent.get(t.parentThreadId) ?? [];
      list.push(t.id);
      byParent.set(t.parentThreadId, list);
    }
  }
  const visited = new Set<string>([rootId]);
  const queue = [rootId];
  const out: string[] = [];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    out.push(cur);
    for (const child of byParent.get(cur) ?? []) {
      if (!visited.has(child)) {
        visited.add(child);
        queue.push(child);
      }
    }
  }
  return out;
}

function pushLiveSafetyToBackend(settings: AppSettings) {
  if (!isTauriRuntime()) return;
  // Omit quarantineTargetData & scrubWorkerEnv from global pushes so per-thread config values
  // are never shadowed by global_ov in Rust's layered LiveSafetyState (`thread -> ws -> global -> req`).
  const cfg: LiveRuntimeSafetyConfig = {
    mandatoryScopeAttestation: settings.mandatoryScopeAttestation,
    maxAgentRps: Math.max(1, Math.min(120, Math.round(settings.maxAgentRps || 15))),
    defaultSandboxRuntime: settings.sandboxMode || "none",
  };
  ipc.updateLiveRuntimeSafety(cfg).catch(() => {});
}

function prunePendingCloseConfirm(
  pending: WorkbenchState["pendingCloseConfirm"],
  openTabs: WorkbenchTab[]
): WorkbenchState["pendingCloseConfirm"] {
  if (!pending) return null;
  if (pending.mode === "switch-workspace" || pending.mode === "quit-app") {
    const dirtyIds = openTabs.filter((t) => t.kind === "editor" && t.dirty).map((t) => t.id);
    if (dirtyIds.length > 0 || hasPendingNonEditorBlockers(pending)) {
      return { ...pending, tabIds: dirtyIds };
    }
    return null;
  }
  const openMap = new Map(openTabs.map((t) => [t.id, t]));
  if (pending.keepId && !openMap.has(pending.keepId)) return null;
  const remainingDirty = pending.tabIds.filter((tid) => {
    const tab = openMap.get(tid);
    return Boolean(tab && tab.kind === "editor" && tab.dirty);
  });
  return remainingDirty.length > 0 ? { ...pending, tabIds: remainingDirty } : null;
}

function reparentAfterDeletedNodes(nodes: IntentNode[], deletedIds: Set<string>): IntentNode[] {
  if (deletedIds.size === 0) return nodes;
  const parentOfDeleted = new Map<string, string | undefined>();
  for (const n of nodes) {
    if (deletedIds.has(n.id)) parentOfDeleted.set(n.id, n.parentId);
  }
  const resolveSurvivingParent = (pid?: string): string | undefined => {
    let cur = pid;
    const seen = new Set<string>();
    while (cur && deletedIds.has(cur) && !seen.has(cur)) {
      seen.add(cur);
      cur = parentOfDeleted.get(cur);
    }
    return cur && !deletedIds.has(cur) ? cur : undefined;
  };
  return nodes
    .filter((n) => !deletedIds.has(n.id))
    .map((n) =>
      n.parentId && deletedIds.has(n.parentId)
        ? { ...n, parentId: resolveSurvivingParent(n.parentId) }
        : n
    );
}

function findOpenEditorTab(tabs: WorkbenchTab[], filePath: string): WorkbenchTab | undefined {
  return tabs.find(
    (t) =>
      t.kind === "editor" &&
      ((t.filePath && pathsEqualCrossPlatform(t.filePath, filePath)) || t.id === `file:${filePath}`)
  );
}

function collectAncestorChainIds(threads: readonly AgentThread[], threadId: string): string[] {
  const byId = new Map(threads.map((t) => [t.id, t]));
  const out: string[] = [threadId];
  const seen = new Set<string>([threadId]);
  let cur = byId.get(threadId)?.parentThreadId;
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    out.push(cur);
    cur = byId.get(cur)?.parentThreadId;
  }
  return out;
}

function findBudgetLockedSwarm(
  swarmSessions: SwarmSession[],
  threadId: string,
  threads?: readonly AgentThread[]
): SwarmSession | undefined {
  const chain = threads ? collectAncestorChainIds(threads, threadId) : [threadId];
  return swarmSessions.find(
    (sw) =>
      sw.budgetExceeded &&
      sw.tokenBudget &&
      chain.some(
        (cid) => sw.coordinatorThreadId === cid || sw.lanes.some((l) => l.threadId === cid)
      )
  );
}

// Lightweight cached workspace file index for instant bare-filename chat jumps (invalidated on workspace/fs change)
let workspaceFileIndexCache: {
  root: string;
  nonce: number;
  fetchedAt: number;
  files: string[];
} | null = null;

const MUTATING_FILE_TOOLS = new Set([
  "fs_write_file",
  "fs_edit_patch",
  "fs_edit_lines",
  "fs_multi_edit",
  "fs_move_file",
  "fs_delete_file",
  "fs_create_dir",
]);
let layoutSaveTimer: ReturnType<typeof setTimeout> | null = null;
let batchRevertLockSeq = 0;
let activeBatchRevertToken = 0;
const providerSyncSeq: Record<string, number> = {};
interface TurnRecoveryState {
  workspaceRoot: string;
  threadId: string;
  prompt: string;
  chips: ContextChip[];
  readOnlyOverride?: boolean;
  skipContextChips?: boolean;
  swarmSynthesisId?: string;
  orchestrationModeOverride?: OrchestrationMode;
  alreadyRetried: boolean;
}
const activeTurnRecoveryByThread = new Map<string, TurnRecoveryState>();
const activePlanningRunIdBySwarm = new Map<string, string>();
const recentlyStoppedRuns = new Map<string, number>();
const STOPPED_RUN_GRACE_MS = 5_000;
let proxyInsecureTlsSeq = 0;
const editorDraftSaveTimers = new Map<string, ReturnType<typeof setTimeout>>();
let lyberSignInSeq = 0;

function clearAllEditorDraftTimers(): void {
  for (const timer of editorDraftSaveTimers.values()) {
    clearTimeout(timer);
  }
  editorDraftSaveTimers.clear();
}

function clearEditorDraftTimerAndRow(workspaceRoot: string | null, filePath: string | undefined): void {
  if (!workspaceRoot || !filePath) return;
  const key = `${workspaceRoot}::${filePath}`;
  const existingTimer = editorDraftSaveTimers.get(key);
  if (existingTimer) {
    clearTimeout(existingTimer);
    editorDraftSaveTimers.delete(key);
  }
  if (isTauriRuntime()) {
    void ipc.deleteEditorDraft(workspaceRoot, filePath).catch(() => {});
  }
}

function pickPreferredReadyModel(
  models: ReadonlyArray<RemoteModelDescriptor> | undefined,
  rememberedModelId?: string | null
): RemoteModelDescriptor | undefined {
  if (!models || models.length === 0) return undefined;
  const liveReady = models.filter((m) => m.ready);
  if (liveReady.length === 0) return undefined;
  const cleanId = rememberedModelId?.trim();
  const rememberedReady = cleanId ? liveReady.find((m) => m.id === cleanId) : undefined;
  const selectableReady = liveReady.filter((m) => !m.selectionAlias);
  return rememberedReady ?? selectableReady[0] ?? liveReady[0];
}

export interface QueuedPromptItem {
  id: string;
  text: string;
  chips?: ContextChip[];
}

function clearThreadPromptQueue(
  queuedPromptsByThread: Record<string, string>,
  queuedPromptItemsByThread: Record<string, QueuedPromptItem[]>,
  threadId: string
): {
  rescued: string | null;
  rescuedChips: ContextChip[];
  queuedPromptsByThread: Record<string, string>;
  queuedPromptItemsByThread: Record<string, QueuedPromptItem[]>;
} {
  const nextQueued = { ...queuedPromptsByThread };
  const nextItems = { ...queuedPromptItemsByThread };
  const items = nextItems[threadId];
  const rescued =
    (items && items.length > 0
      ? items
          .map((it) => it.text.trim())
          .filter(Boolean)
          .join("\n\n") || null
      : nextQueued[threadId]) ?? null;
  const rescuedChips: ContextChip[] = [];
  const seenChipIds = new Set<string>();
  if (items && items.length > 0) {
    for (const it of items) {
      if (!it.chips) continue;
      for (const c of it.chips) {
        if (!seenChipIds.has(c.id)) {
          seenChipIds.add(c.id);
          rescuedChips.push({ ...c });
        }
      }
    }
  }
  delete nextQueued[threadId];
  delete nextItems[threadId];
  return {
    rescued,
    rescuedChips,
    queuedPromptsByThread: nextQueued,
    queuedPromptItemsByThread: nextItems,
  };
}

function mergeRescuedChipsForThread(
  attachedChipsByThread: Record<string, ContextChip[]>,
  activeThreadId: string,
  threadId: string,
  rescuedChips: ContextChip[]
): { attachedChipsByThread: Record<string, ContextChip[]>; attachedChips: ContextChip[] } | null {
  if (rescuedChips.length === 0) return null;
  const existing = attachedChipsByThread[threadId] ?? [];
  const seen = new Set(existing.map((c) => c.id));
  const merged = [...existing];
  for (const c of rescuedChips) {
    if (!seen.has(c.id)) {
      seen.add(c.id);
      merged.push(c);
    }
  }
  const nextMap = { ...attachedChipsByThread, [threadId]: merged };
  return {
    attachedChipsByThread: nextMap,
    attachedChips: nextMap[activeThreadId] ?? [],
  };
}

function notifyDesktopIfUnfocused(
  enabled: boolean | undefined,
  title: string,
  body: string,
  onClick?: () => void
): void {
  if (enabled === false || typeof window === "undefined" || typeof document === "undefined") return;
  if (!document.hidden && document.hasFocus()) return;
  if (typeof Notification === "undefined") return;
  try {
    // Only dispatch if permission was already granted via an explicit user gesture.
    if (Notification.permission === "granted") {
      const n = new Notification(title, { body: body.slice(0, 180) });
      n.onclick = () => {
        try {
          window.focus();
          if (isTauriRuntime()) {
            void import("@tauri-apps/api/window").then(({ getCurrentWindow }) => {
              const win = getCurrentWindow();
              void win.unminimize().catch(() => {});
              void win.show().catch(() => {});
              void win.setFocus().catch(() => {});
            });
          }
          onClick?.();
        } catch {
          // ignore focus errors
        }
      };
    }
  } catch {
    // ignore unsupported webview notification APIs
  }
}

function recordRecentlyStoppedRun(runId: string) {
  const now = Date.now();
  recentlyStoppedRuns.set(runId, now);
  if (recentlyStoppedRuns.size > 128) {
    for (const [k, ts] of recentlyStoppedRuns.entries()) {
      if (now - ts > STOPPED_RUN_GRACE_MS * 2) recentlyStoppedRuns.delete(k);
    }
  }
}

function isWithinStoppedGrace(runId: string): boolean {
  const ts = recentlyStoppedRuns.get(runId);
  return ts !== undefined && Date.now() - ts <= STOPPED_RUN_GRACE_MS;
}

function withThreadRun(
  s: {
    activeThreadId: string;
    activeRunIdsByThread: Record<string, string>;
    runStartedAtByThread?: Record<string, number>;
  },
  threadId: string,
  runId: string | null
): {
  activeRunIdsByThread: Record<string, string>;
  activeRunId: string | null;
  runStartedAtByThread: Record<string, number>;
} {
  const next = { ...s.activeRunIdsByThread };
  const nextStarted = { ...(s.runStartedAtByThread ?? {}) };
  if (runId === null) {
    delete next[threadId];
    delete nextStarted[threadId];
  } else {
    next[threadId] = runId;
    if (!(threadId in nextStarted)) {
      nextStarted[threadId] = Date.now();
    }
  }
  return {
    activeRunIdsByThread: next,
    activeRunId: next[s.activeThreadId] ?? null,
    runStartedAtByThread: nextStarted,
  };
}

function clearThreadPendingDeltas(threadId: string) {
  for (const [k, v] of pendingStreamDeltas.entries()) {
    if (v.threadId === threadId) {
      pendingStreamDeltas.delete(k);
    }
  }
}

// Coalesce high-frequency streaming SSE deltas to animation frames (~60fps) while preserving
// exact arrival order between reasoning and text chunks for true interleaved timelines.
interface PendingDeltaChunk {
  runId: string;
  threadId: string;
  messageId: string;
  ops: StreamDeltaOp[];
}
const pendingStreamDeltas = new Map<string, PendingDeltaChunk>();
let streamDeltaRafId: number | null = null;
let editorNavReplaySeq = 0;

export type AgentActivityTone = "gold" | "ok" | "high";
export type HarnessInspectorTabId = "trajectory" | "plan" | "changes" | "swarm";

export interface AgentActivityState {
  railUnseen: Partial<Record<ActivityViewId, { count: number; tone: AgentActivityTone }>>;
  drawerUnseen: Partial<Record<BottomTabId, { count: number; tone: AgentActivityTone }>>;
  harnessTabUnseen: Partial<Record<HarnessInspectorTabId, { count: number; tone: AgentActivityTone }>>;
  threadUnseen: Record<string, { count: number; tone: AgentActivityTone }>;
  activeRuntimeProbes: {
    sandbox: number;
    browser: number;
    proxyPool: number;
    mcp: number;
  };
  agentTouchedTabs: Record<string, { lastAt: number; toolName: string; unseen: boolean }>;
}

const EMPTY_AGENT_ACTIVITY: AgentActivityState = {
  railUnseen: {},
  drawerUnseen: {},
  harnessTabUnseen: {},
  threadUnseen: {},
  activeRuntimeProbes: { sandbox: 0, browser: 0, proxyPool: 0, mcp: 0 },
  agentTouchedTabs: {},
};

function withThreadUnseen(
  s: WorkbenchState,
  threadId: string,
  tone: AgentActivityTone = "gold"
): AgentActivityState {
  if (!threadId) return s.agentActivity;
  const activeStageVisible =
    s.activeThreadId === threadId &&
    (s.shellMode === "harness" ? !s.harnessPeekOpen : s.rightOpen);
  if (activeStageVisible) return s.agentActivity;
  const cur = s.agentActivity.threadUnseen[threadId];
  return {
    ...s.agentActivity,
    threadUnseen: {
      ...s.agentActivity.threadUnseen,
      [threadId]: { count: (cur?.count ?? 0) + 1, tone: mergeTone(cur?.tone, tone) },
    },
  };
}

function buildThreadPeerDigest(t: AgentThread, workspaceRoot: string): {
  lastSummary: string;
  touchedFiles: string[];
  recentDigest: string;
} {
  const touched = new Set<string>();
  const digestParts: string[] = [];
  let lastSummary = "";
  const recentMsgs = t.messages.slice(-8);
  for (const m of recentMsgs) {
    if (m.toolCalls?.length) {
      for (const tc of m.toolCalls) {
        if (tc.filePath) {
          touched.add(relativeToRoot(workspaceRoot, tc.filePath));
        }
      }
    }
    const text = (m.content || "").trim();
    if (text) {
      if (m.role === "assistant") {
        lastSummary = text.replace(/\s+/g, " ").slice(0, 320);
      }
      digestParts.push(`[${m.role.toUpperCase()} ${m.timestamp}] ${text.slice(0, 900)}`);
    }
  }
  if (t.todoItems && t.todoItems.length > 0) {
    const done = t.todoItems.filter((i) => i.status === "completed").length;
    digestParts.push(
      `[PLAN ${done}/${t.todoItems.length}] ${t.todoItems
        .slice(0, 10)
        .map((i) => `${i.status === "completed" ? "[x]" : "[ ]"} ${i.title}`)
        .join("; ")}`
    );
  }
  return {
    lastSummary,
    touchedFiles: Array.from(touched).slice(-20),
    recentDigest: digestParts.join("\n\n").slice(-6000),
  };
}

function syncPeerDirectoryToBackend(state: WorkbenchState): Promise<void> {
  if (suppressPeerSyncDepth > 0 || !isTauriRuntime() || !state.workspaceRoot) return Promise.resolve();
  const seq = ++peerSyncSeq;
  const nowMs = Date.now();
  const streams: PeerStreamDescriptor[] = state.threads.slice(0, 64).map((t) => {
    const { lastSummary, touchedFiles, recentDigest } = buildThreadPeerDigest(t, state.workspaceRoot);
    const isRunning = Boolean(state.activeRunIdsByThread[t.id]);
    const lastMsg = t.messages[t.messages.length - 1];
    const runningTool = lastMsg?.toolCalls?.find((tc) => tc.status === "running")?.toolName ?? null;
    return {
      threadId: t.id,
      workspaceRoot: state.workspaceRoot,
      title: t.title,
      swarmId: t.swarmId ?? null,
      swarmLaneRole: t.parentThreadId ? "subagent" : (t.swarmLaneRole ?? null),
      modelId: t.config.customModelOverride.trim() || t.config.modelId || "",
      status: isRunning ? "running" : "idle",
      activeTool: isRunning ? runningTool : null,
      lastSummary,
      touchedFiles,
      recentDigest,
      updatedAtMs: nowMs,
    };
  });
  return ipc.syncPeerStreamDirectory(state.workspaceRoot, streams, seq).catch(() => {});
}

function mergeTone(prev: AgentActivityTone | undefined, next: AgentActivityTone): AgentActivityTone {
  if (prev === "high" || next === "high") return "high";
  if (prev === "ok" || next === "ok") return "ok";
  return "gold";
}

function withRailUnseen(
  s: WorkbenchState,
  view: ActivityViewId,
  tone: AgentActivityTone = "gold"
): AgentActivityState {
  if (s.shellMode === "ide" && s.leftOpen && s.activeView === view) return s.agentActivity;
  if (s.shellMode === "harness") {
    if (s.leftOpen && view === "workspaces") return s.agentActivity;
    if (view === "engagement" && s.rightOpen && s.harnessInspectorTab === "swarm") return s.agentActivity;
    if (view === "http" && s.harnessPeekOpen && s.activeTabId === "special:repeater") return s.agentActivity;
  }
  const cur = s.agentActivity.railUnseen[view];
  return {
    ...s.agentActivity,
    railUnseen: {
      ...s.agentActivity.railUnseen,
      [view]: { count: (cur?.count ?? 0) + 1, tone: mergeTone(cur?.tone, tone) },
    },
  };
}

function withDrawerUnseen(
  s: WorkbenchState,
  tab: BottomTabId,
  tone: AgentActivityTone = "gold"
): AgentActivityState {
  if (s.shellMode === "ide" && s.bottomOpen && s.activeBottomTab === tab) return s.agentActivity;
  if (
    s.shellMode === "harness" &&
    tab === "proxy-stream" &&
    s.harnessPeekOpen &&
    s.activeTabId === "special:repeater"
  ) {
    return s.agentActivity;
  }
  const cur = s.agentActivity.drawerUnseen[tab];
  return {
    ...s.agentActivity,
    drawerUnseen: {
      ...s.agentActivity.drawerUnseen,
      [tab]: { count: (cur?.count ?? 0) + 1, tone: mergeTone(cur?.tone, tone) },
    },
  };
}

function withHarnessTabUnseen(
  s: WorkbenchState,
  tab: HarnessInspectorTabId,
  tone: AgentActivityTone = "gold"
): AgentActivityState {
  if (s.shellMode === "harness" && s.rightOpen && s.harnessInspectorTab === tab) {
    return s.agentActivity;
  }
  const cur = s.agentActivity.harnessTabUnseen[tab];
  return {
    ...s.agentActivity,
    harnessTabUnseen: {
      ...s.agentActivity.harnessTabUnseen,
      [tab]: { count: (cur?.count ?? 0) + 1, tone: mergeTone(cur?.tone, tone) },
    },
  };
}

function withTouchedTab(
  s: WorkbenchState,
  tabId: string,
  toolName: string
): AgentActivityState {
  const isViewing =
    s.activeTabId === tabId && (s.shellMode === "ide" || (s.shellMode === "harness" && s.harnessPeekOpen));
  return {
    ...s.agentActivity,
    agentTouchedTabs: {
      ...s.agentActivity.agentTouchedTabs,
      [tabId]: { lastAt: Date.now(), toolName, unseen: !isViewing },
    },
  };
}

function runtimeProbeKeyForTool(
  toolName: string
): keyof AgentActivityState["activeRuntimeProbes"] | null {
  if (toolName === "sandbox_exec") return "sandbox";
  if (toolName === "headless_browser") return "browser";
  if (toolName === "proxy_pool") return "proxyPool";
  if (toolName.startsWith("mcp__")) return "mcp";
  return null;
}

const MANIFEST_BASENAME_RE = /^(package\.json|cargo\.toml|pyproject\.toml|go\.mod|requirements.*\.txt)$/i;

function generateClientId(prefix: string): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

function lastRecordedLineForFile(nav: EditorNavState, filePath: string): number {
  for (let i = nav.entries.length - 1; i >= 0; i -= 1) {
    if (pathsEqualCrossPlatform(nav.entries[i].filePath, filePath)) {
      return nav.entries[i].line;
    }
  }
  return 1;
}

function clearPendingStreamDeltas() {
  if (streamDeltaRafId !== null && typeof cancelAnimationFrame !== "undefined") {
    cancelAnimationFrame(streamDeltaRafId);
  }
  streamDeltaRafId = null;
  pendingStreamDeltas.clear();
}

function normalizeProviderId(raw: unknown): ProviderId {
  if (typeof raw === "string" && PROVIDER_PRESETS.some((p) => p.id === raw)) {
    return raw as ProviderId;
  }
  return "lyber";
}

export function resolveProviderBaseUrl(
  providerBaseUrls: Record<string, string>,
  providerId: string
): string {
  const custom = providerBaseUrls[providerId]?.trim();
  if (custom) return custom;
  const preset = PROVIDER_PRESETS.find((p) => p.id === providerId);
  return preset?.baseUrl?.trim() ?? "";
}

export function inferRecommendedWireFormat(
  providerId: ProviderId,
  baseUrl: string,
  modelId: string,
  fallbackWire: AgentConfig["wireFormat"]
): AgentConfig["wireFormat"] {
  if (providerId === "anthropic") return "anthropic-messages";
  const lower = modelId.trim().toLowerCase();
  const tail = lower.includes("/") ? lower.slice(lower.lastIndexOf("/") + 1) : lower;
  if (providerId === "openai" && tail) {
    if (
      tail.startsWith("o1-pro") ||
      tail.startsWith("o3-pro") ||
      tail.includes("deep-research") ||
      tail.startsWith("codex-mini") ||
      tail.startsWith("computer-use-preview") ||
      (tail.startsWith("gpt-5") && (tail.includes("-pro") || tail.includes("-codex")))
    ) {
      return "openai-responses";
    }
    if (
      tail.startsWith("o1-mini") ||
      tail.startsWith("o1-preview") ||
      tail.startsWith("gpt-3.5") ||
      tail === "gpt-4" ||
      tail.startsWith("gpt-4-0613") ||
      tail.startsWith("gpt-4-32k") ||
      tail.includes("-search-preview")
    ) {
      return "openai-chat";
    }
  }
  if (providerId === "custom") {
    const cleanUrl = baseUrl.trim().toLowerCase().replace(/\/+$/, "");
    if (
      cleanUrl.includes("api.anthropic.com") ||
      cleanUrl.endsWith("/anthropic") ||
      cleanUrl.endsWith("/anthropic/v1")
    ) {
      return "anthropic-messages";
    }
  }
  return fallbackWire;
}

export function applyDiscoveredModelToConfig(
  cfg: AgentConfig,
  model: RemoteModelDescriptor,
  applyDefaults = false
): AgentConfig {
  const allowed = model.reasoningEffortOptions ?? [];
  let nextEffort: ReasoningEffort = cfg.reasoningEffort;
  if (applyDefaults) {
    // Keep Auto ("default") so provider-broadcast or native model defaults win without forcing an override.
    nextEffort = "default";
  } else if (cfg.reasoningEffort !== "default" && allowed.length > 0 && !allowed.includes(cfg.reasoningEffort)) {
    nextEffort = "default";
  }

  // Preserve `null` (Auto) so switching models never ratchets down maxTokens or leaks manual sampling values.
  const nextMaxTokens =
    cfg.maxTokens === null
      ? null
      : model.maxOutputTokens > 0
        ? Math.min(cfg.maxTokens, model.maxOutputTokens)
        : cfg.maxTokens;

  return {
    ...cfg,
    modelId: model.id,
    wireFormat: applyDefaults && model.recommendedWireFormat ? model.recommendedWireFormat : cfg.wireFormat,
    reasoningEffort: nextEffort,
    temperature: applyDefaults ? null : cfg.temperature,
    topP: applyDefaults ? null : cfg.topP,
    topK: applyDefaults ? null : cfg.topK,
    maxTokens: nextMaxTokens,
    toolChoice:
      model.supportsTools === false
        ? "none"
        : applyDefaults && cfg.toolChoice === "none"
          ? "auto"
          : cfg.toolChoice,
  };
}

interface PersistedLayout {
  leftOpen: boolean;
  leftWidth: number;
  bottomOpen: boolean;
  bottomHeight: number;
  rightOpen: boolean;
  rightWidth: number;
  harnessLeftWidth: number;
  harnessRightWidth: number;
}

const DEFAULT_LAYOUT: PersistedLayout = {
  leftOpen: true,
  leftWidth: 264,
  bottomOpen: false,
  bottomHeight: 235,
  rightOpen: false,
  rightWidth: 416,
  harnessLeftWidth: 248,
  harnessRightWidth: 312,
};

const EMPTY_PROXY_POOL: ProxyPoolSnapshot = {
  strategy: "off",
  total: 0,
  enabledCount: 0,
  healthyCount: 0,
  entries: [],
};

export const IMAGE_FILE_EXT_RE = /\.(png|jpe?g|webp|gif)$/i;

export function isImageFilePath(path: string): boolean {
  return IMAGE_FILE_EXT_RE.test(path.trim());
}

let sastFullScanSeq = 0;
const sastFileRefreshSeq = new Map<string, number>();

function persistLayoutNow(
  s: PersistedLayout & {
    zenMode?: boolean;
    zenRestoreSnapshot?: { leftOpen: boolean; bottomOpen: boolean; rightOpen: boolean } | null;
  }
) {
  if (layoutSaveTimer) {
    clearTimeout(layoutSaveTimer);
    layoutSaveTimer = null;
  }
  const openFlags = s.zenMode
    ? (s.zenRestoreSnapshot ?? { leftOpen: true, bottomOpen: true, rightOpen: true })
    : { leftOpen: s.leftOpen, bottomOpen: s.bottomOpen, rightOpen: s.rightOpen };
  try {
    localStorage.setItem(
      LAYOUT_KEY,
      JSON.stringify({
        leftOpen: openFlags.leftOpen,
        leftWidth: s.leftWidth,
        bottomOpen: openFlags.bottomOpen,
        bottomHeight: s.bottomHeight,
        rightOpen: openFlags.rightOpen,
        rightWidth: s.rightWidth,
        harnessLeftWidth: s.harnessLeftWidth,
        harnessRightWidth: s.harnessRightWidth,
      })
    );
  } catch {
    // ignore storage quota errors
  }
}

function clampLayoutToViewport(layout: PersistedLayout, uiZoom = 100): PersistedLayout {
  if (typeof window === "undefined") return { ...layout };
  const MIN_LEFT_W = 180;
  const MIN_CENTER_W = 280;
  const MIN_RIGHT_W = window.innerWidth < 820 ? 250 : 290;
  const RESIZER_RESERVE = 6;
  const verticalReserve = Math.round(240 * (uiZoom / 100));
  const maxBottom = Math.max(120, Math.min(560, window.innerHeight - verticalReserve));
  const next: PersistedLayout = {
    ...layout,
    bottomHeight: Math.max(120, Math.min(maxBottom, layout.bottomHeight)),
  };
  const leftUsed = next.leftOpen ? next.leftWidth : 0;
  const rightUsed = next.rightOpen ? next.rightWidth : 0;
  const available = window.innerWidth - 40 - RESIZER_RESERVE - MIN_CENTER_W;
  if (leftUsed + rightUsed > available && available > 0) {
    if (next.rightOpen) {
      next.rightWidth = Math.max(MIN_RIGHT_W, Math.min(next.rightWidth, available - leftUsed));
    }
    const remainingForLeft = available - (next.rightOpen ? next.rightWidth : 0);
    if (next.leftOpen && next.leftWidth > remainingForLeft) {
      next.leftWidth = Math.max(MIN_LEFT_W, remainingForLeft);
    }
  }
  return next;
}

function loadInitialLayout(): PersistedLayout {
  try {
    const raw = localStorage.getItem(LAYOUT_KEY);
    if (!raw) return DEFAULT_LAYOUT;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return DEFAULT_LAYOUT;
    }
    const p = parsed as Partial<PersistedLayout>;
    const clampNum = (v: unknown, min: number, max: number, fallback: number) =>
      typeof v === "number" && Number.isFinite(v) ? Math.max(min, Math.min(max, Math.round(v))) : fallback;
    return {
      leftOpen: typeof p.leftOpen === "boolean" ? p.leftOpen : DEFAULT_LAYOUT.leftOpen,
      leftWidth: clampNum(p.leftWidth, 180, 520, DEFAULT_LAYOUT.leftWidth),
      bottomOpen: typeof p.bottomOpen === "boolean" ? p.bottomOpen : DEFAULT_LAYOUT.bottomOpen,
      bottomHeight: clampNum(p.bottomHeight, 120, 560, DEFAULT_LAYOUT.bottomHeight),
      rightOpen: typeof p.rightOpen === "boolean" ? p.rightOpen : DEFAULT_LAYOUT.rightOpen,
      rightWidth: clampNum(p.rightWidth, 250, 680, DEFAULT_LAYOUT.rightWidth),
      harnessLeftWidth: clampNum(p.harnessLeftWidth, 176, 380, DEFAULT_LAYOUT.harnessLeftWidth),
      harnessRightWidth: clampNum(p.harnessRightWidth, 216, 460, DEFAULT_LAYOUT.harnessRightWidth),
    };
  } catch {
    return DEFAULT_LAYOUT;
  }
}

let harnessRightOpenMemory: boolean | null = null;

function scheduleLayoutPersist(
  getState: () => PersistedLayout & {
    zenMode?: boolean;
    zenRestoreSnapshot?: { leftOpen: boolean; bottomOpen: boolean; rightOpen: boolean } | null;
  }
) {
  if (layoutSaveTimer) clearTimeout(layoutSaveTimer);
  layoutSaveTimer = setTimeout(() => {
    layoutSaveTimer = null;
    persistLayoutNow(getState());
  }, 150);
}

const INITIAL_LAYOUT = loadInitialLayout();

function recordFinishedRun(runId: string) {
  finishedRunIds.add(runId);
  if (finishedRunIds.size > MAX_FINISHED_RUN_IDS) {
    const oldest = finishedRunIds.values().next().value;
    if (oldest !== undefined) finishedRunIds.delete(oldest);
  }
}

function loadProviderBaseUrls(): Record<string, string> {
  const defaults = Object.fromEntries(PROVIDER_PRESETS.map((p) => [p.id, p.baseUrl]));
  try {
    const raw = localStorage.getItem(PROVIDER_URLS_KEY);
    if (!raw) return defaults;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return defaults;
    }
    const merged: Record<string, string> = { ...defaults };
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (
        Object.prototype.hasOwnProperty.call(defaults, k) &&
        typeof v === "string" &&
        /^https?:\/\//i.test(v.trim())
      ) {
        merged[k] = v.trim();
      }
    }
    return merged;
  } catch {
    return defaults;
  }
}

function cancelInFlightToolCalls(
  messages: AgentMessage[],
  targetMessageId?: string,
  reason = "Cancelled by operator"
): AgentMessage[] {
  return messages.map((m) => {
    const isTarget = targetMessageId ? m.id === targetMessageId : true;
    if (!isTarget) return m;
    const hasActiveTool = Boolean(
      m.toolCalls?.some((tc) => tc.status === "running" || tc.status === "awaiting-approval")
    );
    if (!hasActiveTool && !m.retryNotice) {
      return m;
    }
    return {
      ...m,
      retryNotice: undefined,
      ...(hasActiveTool && m.toolCalls
        ? {
            toolCalls: m.toolCalls.map((tc) =>
              tc.status === "running" || tc.status === "awaiting-approval"
                ? { ...tc, status: "blocked" as const, summary: reason, approvalId: undefined }
                : tc
            ),
          }
        : {}),
    };
  });
}

function decrementRuntimeProbesForAbortedTools(
  current: AgentActivityState["activeRuntimeProbes"],
  messages: readonly AgentMessage[],
  targetMessageId?: string
): AgentActivityState["activeRuntimeProbes"] {
  let sandbox = current.sandbox;
  let browser = current.browser;
  let proxyPool = current.proxyPool;
  let mcp = current.mcp;
  const targetMsgs = targetMessageId
    ? messages.filter((m) => m.id === targetMessageId)
    : messages.slice(-1);
  for (const m of targetMsgs) {
    for (const tc of m.toolCalls ?? []) {
      if (tc.status !== "running" && tc.status !== "awaiting-approval") continue;
      if (tc.toolName === "sandbox_exec") sandbox = Math.max(0, sandbox - 1);
      else if (tc.toolName === "headless_browser") browser = Math.max(0, browser - 1);
      else if (tc.toolName === "proxy_pool") proxyPool = Math.max(0, proxyPool - 1);
      else if (tc.toolName.startsWith("mcp__")) mcp = Math.max(0, mcp - 1);
    }
  }
  return { sandbox, browser, proxyPool, mcp };
}

const DEFAULT_SETTINGS: AppSettings = {
  themeId: "carbon-obsidian",
  uiLanguage: "auto",
  defaultStartupMode: "remember",
  accentIntensity: "standard",
  uiFontSize: 12,
  uiZoom: 100,
  editorFontSize: 12.5,
  editorFontFamily: '"IBM Plex Mono", "SFMono-Regular", Menlo, monospace',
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
  proxyMitmEnabled: false,
  proxyAllowInsecureTls: false,
  customProviderAllowInsecureTls: false,
  defaultScrubWorkerEnv: true,
  defaultQuarantineUntrusted: true,
  defaultExecutionPolicy: "full-auto-lab",
  defaultMaxToolRounds: 0,
  defaultMaxCostMicroUsdc: null,
  defaultPersona: "offensive-operator",
  defaultOrchestrationMode: "direct",
  defaultZdrEnabled: true,
  defaultAutoCompactEnabled: true,
  defaultAutoCompactThresholdPct: 85,
  defaultPreserveReasoningInHistory: true,
  defaultIncludeStreamUsage: true,
  defaultSendStoreFalse: false,
  mandatoryScopeAttestation: false,
  maxAgentRps: 15,
  sandboxMode: "none",
  terminalFontSize: 12,
  terminalVisibleToAgentByDefault: true,
  autoCheckUpdates: true,
  includeBetaUpdates: APP_VERSION.includes("-"),
  skippedUpdateVersion: null,
  updateSnoozedUntil: null,
  customThemeName: null,
  customThemeOverrides: null,
  keybindingOverrides: {},
  customPromptSnippets: [],
  desktopNotificationsEnabled: true,
  defaultProvider: "lyber",
  defaultModelByProvider: {},
};

const UPDATE_LAST_CHECK_KEY = "abliterated.update.lastCheckAt";
let activeUpdateCheckPromise: Promise<AppUpdateCheckResult | null> | null = null;
let pendingManualUpdateCheck = false;

function loadInitialLastUpdateCheckAt(): number | null {
  try {
    const raw = localStorage.getItem(UPDATE_LAST_CHECK_KEY);
    if (!raw) return null;
    const n = Number(raw);
    return Number.isFinite(n) && n > 0 ? Math.round(n) : null;
  } catch {
    return null;
  }
}

function loadInitialSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed: unknown = JSON.parse(raw);
    return sanitizeAppSettings(parsed, DEFAULT_SETTINGS);
  } catch {
    return DEFAULT_SETTINGS;
  }
}

const INITIAL_SETTINGS = loadInitialSettings();

export function createDefaultAgentConfig(
  defaults?: Pick<
    AppSettings,
    | "defaultScrubWorkerEnv"
    | "defaultQuarantineUntrusted"
    | "defaultExecutionPolicy"
    | "defaultMaxToolRounds"
    | "defaultMaxCostMicroUsdc"
    | "defaultPersona"
    | "defaultOrchestrationMode"
    | "defaultZdrEnabled"
    | "defaultAutoCompactEnabled"
    | "defaultAutoCompactThresholdPct"
    | "defaultPreserveReasoningInHistory"
    | "defaultIncludeStreamUsage"
    | "defaultSendStoreFalse"
  | "defaultProvider"
  | "defaultModelByProvider"
  | "customWireFormat"
  >
): AgentConfig {
  const thresholdRaw = defaults?.defaultAutoCompactThresholdPct;
  const threshold =
    typeof thresholdRaw === "number" && Number.isFinite(thresholdRaw)
      ? Math.max(60, Math.min(95, Math.round(thresholdRaw)))
      : 85;
  const provider: ProviderId = defaults?.defaultProvider ?? "lyber";
  const preset = PROVIDER_PRESETS.find((p) => p.id === provider);
  return {
    orchestrationMode: defaults?.defaultOrchestrationMode ?? "direct",
    engine: "native-api",
    provider,
    wireFormat:
      provider === "custom" && defaults?.customWireFormat
        ? defaults.customWireFormat
        : (preset?.wireFormat ?? "openai-chat"),
    modelId: defaults?.defaultModelByProvider?.[provider]?.trim() || "",
    customModelOverride: "",
    reasoningEffort: "default",
    thinkingTokenBudget: null,
    persona: defaults?.defaultPersona ?? "offensive-operator",
    policy: defaults?.defaultExecutionPolicy ?? "full-auto-lab",
    temperature: null,
    topP: null,
    topK: null,
    maxTokens: null,
    toolChoice: "auto",
    responseFormat: "omit",
    includeStreamUsage: defaults?.defaultIncludeStreamUsage ?? true,
    sendStoreFalse: defaults?.defaultSendStoreFalse ?? false,
    preserveReasoningInHistory: defaults?.defaultPreserveReasoningInHistory ?? true,
    maxCostMicroUsdc: defaults?.defaultMaxCostMicroUsdc ?? null,
    chatTemplateKwargsJson: "",
    zdrEnabled: defaults?.defaultZdrEnabled ?? true,
    scrubWorkerEnv: defaults?.defaultScrubWorkerEnv ?? true,
    quarantineTargetData: defaults?.defaultQuarantineUntrusted ?? true,
    showReasoningTrace: true,
    autoCompactEnabled: defaults?.defaultAutoCompactEnabled ?? true,
    autoCompactThresholdPct: threshold,
    maxToolRounds:
      defaults?.defaultMaxToolRounds !== undefined
        ? sanitizeMaxToolRounds(defaults.defaultMaxToolRounds, 0)
        : 0,
    enabledTools: {
      filesystem: true,
      git: true,
      terminal: true,
      httpWorkbench: true,
      scanners: true,
      engagementDb: true,
    },
    activeMcpServers: [],
  };
}

const INITIAL_THREAD: AgentThread = {
  id: generateClientId("thread"),
  title: "Workspace Session",
  createdAt: new Date().toISOString(),
  config: createDefaultAgentConfig(INITIAL_SETTINGS),
  contextTokens: 0,
  maxContextTokens: 131072,
  messages: [],
};

export interface WorkbenchState {
  // Layout
  leftOpen: boolean;
  leftWidth: number;
  bottomOpen: boolean;
  bottomHeight: number;
  rightOpen: boolean;
  rightWidth: number;
  zenMode: boolean;
  zenRestoreSnapshot: { leftOpen: boolean; bottomOpen: boolean; rightOpen: boolean } | null;
  activeView: ActivityViewId;
  activeBottomTab: BottomTabId;
  commandPaletteOpen: boolean;
  commandPaletteSeed: string;
  symbolOutlineOpen: boolean;
  pendingSettingsSection: string | null;
  pendingProblemsSeverity: "all" | Severity | null;
  pendingProblemsQuery: string | null;

  // Workspace
  workspaceRoot: string;
  canonicalWorkspaceRoot: string | null;
  hydratedWorkspaceRoot: string | null;
  mountedFolders: MountedFolderEntry[];
  refreshMountedFolders: () => Promise<MountedFolderEntry[]>;
  mountExternalFolder: (folderPath?: string, writable?: boolean) => Promise<boolean>;
  unmountExternalFolder: (targetPath?: string | null) => Promise<void>;
  relocateSavedWorkspace: (oldRoot: string) => Promise<boolean>;
  pendingEditorDrafts: EditorDraftRecord[];
  refreshEditorDrafts: () => Promise<EditorDraftRecord[]>;
  restoreEditorDrafts: () => Promise<number>;
  discardEditorDrafts: () => Promise<void>;
  discardOpenDirtyTabDrafts: () => Promise<void>;
  registeredWorkspaces: string[];
  workspaceCatalog: WorkspaceSessionSummary[];
  engagementName: string;
  gitSummary: GitSummary;
  openTabs: WorkbenchTab[];
  activeTabId: string | null;
  splitTabId: string | null;
  focusedEditorPane: "primary" | "split";
  newFilePromptOpen: boolean;
  closedTabsHistory: Array<{ filePath: string; title: string }>;
  pendingCloseConfirm: {
    mode: "single" | "others" | "to-right" | "all" | "switch-workspace" | "quit-app";
    tabIds: string[];
    keepId?: string;
    targetWorkspaceRoot?: string;
    targetThreadId?: string;
    createNewThread?: boolean;
    postSwitchAction?: "open-swarm" | "open-explorer" | "open-scope";
    activeRunCount?: number;
    heldInterceptCount?: number;
    activeScannerCount?: number;
    fuzzRunning?: boolean;
    runningBgCount?: number;
    proxyRunning?: boolean;
  } | null;
  cursorLine: number;
  cursorCol: number;
  editorNavHistory: EditorNavState;
  activeEditorSelection: {
    filePath: string;
    title: string;
    startLine: number;
    endLine: number;
    text: string;
  } | null;
  pendingJump: {
    filePath: string;
    lineNumber: number;
    column?: number;
    pane?: "primary" | "split";
    nonce: number;
  } | null;
  pendingEditorInsert: { code: string; nonce: number } | null;
  pendingEditorAction: {
    action:
      | "foldAll"
      | "unfoldAll"
      | "foldLevel2"
      | "foldLevel3"
      | "goToDefinition"
      | "peekReferences"
      | "toggleGitBlame"
      | "nextGitChange"
      | "prevGitChange"
      | "toggleGitHunkPeek"
      | "nextProblem"
      | "prevProblem"
      | "toggleProblemPeek";
    tabId: string;
    pane: "primary" | "split";
    nonce: number;
  } | null;
  pendingTerminalPaste: { text: string; nonce: number } | null;
  pendingDecoderSeed: { text: string; op?: string; nonce: number } | null;
  pendingGraphRoute: {
    viewMode?: "lanes" | "compare" | "dag";
    nodeFilter?: "all" | "assets" | "refuted" | "finding" | "open" | "verified";
    nonce: number;
  } | null;
  composerDraftSeed: { threadId: string; text: string; nonce: number } | null;
  explorerRefreshNonce: number;
  pendingPreCommitGuardScan: boolean;
  recentFilesVersion: number;
  bookmarksVersion: number;

  // Agent
  threads: AgentThread[];
  pendingApprovalCount: number;
  pendingApprovalsByThread: Record<string, number>;
  totalAgentToolCalls: number;
  activeThreadId: string;
  attachedChips: ContextChip[];
  attachedChipsByThread: Record<string, ContextChip[]>;
  activeRunId: string | null;
  activeRunIdsByThread: Record<string, string>;
  runStartedAtByThread: Record<string, number>;
  queuedPromptsByThread: Record<string, string>;
  queuedPromptItemsByThread: Record<string, QueuedPromptItem[]>;
  compactingThreadId: string | null;
  compactingThreads: Record<string, boolean>;
  swarmSessions: SwarmSession[];
  activeSwarmId: string | null;
  providerBaseUrls: Record<string, string>;
  providerKeyStatuses: Record<string, ProviderKeyStatus>;
  mcpServers: McpServerConfig[];
  mcpServerHealth: Record<string, McpServerHealthInfo>;
  remoteModelsByProvider: Record<string, RemoteModelDescriptor[]>;
  syncingProviders: Record<string, boolean>;
  providerSyncErrorsByProvider: Record<string, string | null>;
  terminalSnapshots: Record<string, TerminalSnapshot>;

  // Security & Engagement
  scopeRules: ScopeRule[];
  findings: FindingItem[];
  sastDiagnostics: SastDiagnostic[];
  sastLastScannedAt: number | null;
  scannerRows: ScannerFindingRow[];
  httpRecords: HttpRecord[];
  selectedHttpRecordId: string | null;
  setSelectedHttpRecordId: (id: string | null) => void;
  removeHttpRecord: (id: string) => void;
  sharedHttpqlFilter: string;
  setSharedHttpqlFilter: (query: string) => void;
  pendingToolRunsFilter: string | null;
  setPendingToolRunsFilter: (toolName: string | null) => void;
  interceptQueue: InterceptedRequest[];
  compareBaseHttpId: string | null;
  intentNodes: IntentNode[];
  detectedTools: DetectedTool[];
  auditLogs: AuditLogEntry[];
  proxyRunning: boolean;
  activeProxyAddr: string | null;
  proxyIntercepting: boolean;
  proxyMitmEnabled: boolean;
  proxyAllowInsecureTls: boolean;
  toggleProxyAllowInsecureTls: () => void;
  proxyPoolSnapshot: ProxyPoolSnapshot;
  sandboxBrowserStatus: SandboxBrowserStatus | null;
  refreshProxyPool: () => Promise<ProxyPoolSnapshot>;
  setProxyPoolStrategy: (strategy: ProxyRotationStrategy) => Promise<ProxyPoolSnapshot>;
  importProxyPoolList: (rawText: string, replace?: boolean) => Promise<ProxyPoolSnapshot>;
  probeProxyPool: () => Promise<ProxyPoolSnapshot>;
  setProxyPoolEntryEnabled: (id: string, enabled: boolean) => Promise<ProxyPoolSnapshot>;
  removeProxyPoolEntry: (id: string) => Promise<ProxyPoolSnapshot>;
  clearProxyPool: () => Promise<ProxyPoolSnapshot>;
  refreshSandboxBrowserStatus: () => Promise<SandboxBrowserStatus | null>;
  restartProxyOnConfiguredPort: () => void;
  repeaterDraft: {
    method: string;
    url: string;
    headersText: string;
    body: string;
  };
  repeaterTabs: RepeaterTabItem[];
  activeRepeaterTabId: string;
  repeaterNextSeq: number;

  // Background Processes & Jobs
  bgProcesses: BgProcessInfo[];
  selectedBgProcessId: string | null;
  setSelectedBgProcessId: (id: string | null) => void;
  refreshBgProcesses: () => Promise<BgProcessInfo[]>;
  startBgProcess: (command: string, opts?: { label?: string; cwd?: string }) => Promise<BgProcessInfo | null>;
  stopBgProcess: (processId: string, force?: boolean) => Promise<void>;
  pruneExitedBgProcesses: () => Promise<void>;

  // Dual-Mode Shell (IDE Workbench <-> Pure Agentic Harness) & Durable Workspace Memory
  shellMode: ShellMode;
  harnessPeekOpen: boolean;
  harnessInspectorTab: "trajectory" | "plan" | "changes" | "swarm";
  harnessLeftWidth: number;
  harnessRightWidth: number;
  setShellMode: (mode: ShellMode) => void;
  toggleShellMode: () => void;
  setHarnessPeekOpen: (open: boolean) => void;
  setHarnessInspectorTab: (tab: "trajectory" | "plan" | "changes" | "swarm") => void;
  focusHarnessInspectorTab: (tab: "trajectory" | "plan" | "changes" | "swarm") => void;
  setHarnessLeftWidth: (w: number) => void;
  setHarnessRightWidth: (w: number) => void;
  workspaceMemories: WorkspaceMemoryEntry[];
  refreshWorkspaceMemories: () => Promise<WorkspaceMemoryEntry[]>;
  upsertWorkspaceMemory: (key: string, content: string) => Promise<void>;
  deleteWorkspaceMemory: (key: string) => Promise<void>;
  blackboardEntries: BlackboardEntry[];
  refreshBlackboard: () => Promise<BlackboardEntry[]>;
  postBlackboardNote: (opts: {
    topic?: string;
    title: string;
    content: string;
    authorLabel?: string;
    authorThreadId?: string;
    targetThreadId?: string | null;
    fileRefs?: string[];
    severity?: string | null;
    deliverLive?: boolean;
  }) => Promise<BlackboardEntry | null>;
  clearBlackboard: () => Promise<void>;
  deleteBlackboardEntry: (entryId: string) => Promise<boolean>;
  // Database health, interrupted-turn checkpoints, and lifted long-running tool state
  dbHealth: DatabaseHealthStatus;
  sqliteCorruptColumns: string[];
  refreshDbHealth: () => Promise<DatabaseHealthStatus>;
  acknowledgeCorruptColumnsAndResumeSave: () => void;
  turnCheckpointsByThread: Record<string, TurnCheckpointRecord>;
  refreshTurnCheckpoints: () => Promise<void>;
  dismissTurnCheckpoint: (threadId: string) => Promise<void>;
  resumeTurnFromCheckpoint: (threadId: string) => Promise<void>;
  findingAgentUpdatedAt: Record<string, number>;
  scannerRunning: boolean;
  activeScannerRun: { toolId: string; target: string; startedAtMs: number } | null;
  lastScannerResult: ScannerRunResult | null;
  runScannerProfileInStore: (req: Parameters<typeof ipc.runScannerProfile>[0]) => Promise<ScannerRunResult | null>;
  clearScannerOutput: () => void;
  sastScanRunning: boolean;
  web3ScanRunning: boolean;
  runWeb3SecurityScanInStore: (opts?: { subPath?: string; family?: string; includeTests?: boolean }) => Promise<SastDiagnostic[] | null>;
  auditRadarRunning: boolean;
  auditRadarReviewsVersion: number;
  runAuditRadarScanInStore: (opts?: { includeTests?: boolean }) => Promise<Array<{ categoryId: AuditRadarCategoryId; matches: SearchMatch[] }>>;
  lyberWorkflowRunning: boolean;
  lyberWorkflowResult: Record<string, unknown> | null;
  lyberWorkflowError: string | null;
  runLyberSecurityReviewInStore: (focus?: string) => Promise<Record<string, unknown> | null>;
  repeaterSending: boolean;
  sendActiveRepeaterRequest: (opts?: {
    enforceScope?: boolean;
    insecureTls?: boolean;
    followRedirects?: boolean;
    preserveRawPath?: boolean;
    http1Only?: boolean;
    orderedHeaders?: Array<[string, string]> | null;
    bodyBase64?: string | null;
  }) => Promise<RepeaterResponse | null>;
  fuzzRunning: boolean;
  fuzzPayloadsText: string;
  fuzzResults: FuzzResultRow[];
  fuzzStatusMsg: string | null;
  setFuzzPayloadsText: (text: string) => void;
  runFuzzBatchInStore: (opts?: {
    enforceScope?: boolean;
    insecureTls?: boolean;
    followRedirects?: boolean;
    preserveRawPath?: boolean;
    http1Only?: boolean;
    orderedHeaders?: Array<[string, string]>;
  }) => Promise<FuzzResultRow[]>;
  cancelFuzzBatchInStore: () => Promise<void>;
  clearFuzzResults: () => void;
  decoderInput: string;
  decoderOutput: string;
  decoderOp: string;
  decoderChain: string[];
  setDecoderState: (patch: Partial<Pick<WorkbenchState, "decoderInput" | "decoderOutput" | "decoderOp" | "decoderChain">>) => void;
  mergeIntoActiveThread: (opts: {
    label: string;
    content: string;
    sourceId?: string;
  }) => void;
  attachStreamContextChip: (sourceThreadId: string) => void;
  sendNoteToThread: (
    targetThreadId: string,
    title: string,
    content: string,
    topic?: string
  ) => Promise<void>;
  broadcastToSwarmLanes: (swarmId: string, message: string) => Promise<void>;
  refreshGitSummary: () => Promise<void>;
  toggleThreadTodoItem: (threadId: string, itemId: string) => void;
  addThreadTodoItem: (threadId: string, title: string) => void;
  removeThreadTodoItem: (threadId: string, itemId: string) => void;
  clearCompletedThreadTodos: (threadId: string) => void;

  // Hoisted Live Security / Git / Timeline UI State & Ambient Agent Activity
  sbomInventory: WorkspaceSbomInventory | null;
  setSbomInventory: (inv: WorkspaceSbomInventory | null) => void;
  refreshWorkspaceSbom: () => Promise<WorkspaceSbomInventory | null>;
  auditRadarBatches: Array<{ categoryId: AuditRadarCategoryId; matches: SearchMatch[] }>;
  auditRadarHasScanned: boolean;
  setAuditRadarState: (
    batches: Array<{ categoryId: AuditRadarCategoryId; matches: SearchMatch[] }>,
    hasScanned: boolean
  ) => void;
  gitRefreshNonce: number;
  bumpGitRefresh: () => void;
  bgLogRefreshNonce: number;
  bumpBgLogRefresh: () => void;
  roleSessionsRefreshNonce: number;
  bumpRoleSessionsRefresh: () => void;
  expandedTimelineKeys: Record<string, boolean>;
  toggleTimelineExpanded: (key: string, defaultOpen?: boolean) => void;
  setTimelineExpanded: (key: string, open: boolean) => void;
  scrollToToolCallRequest: { toolCallId: string; nonce: number } | null;
  requestScrollToToolCall: (toolCallId: string) => void;
  clearScrollToToolCallRequest: () => void;
  agentActivity: AgentActivityState;

  // Settings & Accessibility
  settings: AppSettings;
  osLocale: string | null;
  setOsLocale: (locale: string | null) => void;
  srAnnouncement: string;
  toasts: ToastItem[];
  checkpoints: CheckpointRecord[];
  revertingCheckpoints: boolean;

  // Actions
  setLeftOpen: (open: boolean) => void;
  setLeftWidth: (w: number) => void;
  setBottomOpen: (open: boolean) => void;
  setBottomHeight: (h: number) => void;
  setRightOpen: (open: boolean) => void;
  setRightWidth: (w: number) => void;
  toggleZenMode: () => void;
  resetLayout: () => void;
  setActiveView: (view: ActivityViewId, opts?: { toggle?: boolean }) => void;
  setActiveBottomTab: (tab: BottomTabId) => void;
  setCommandPaletteOpen: (open: boolean, seed?: string) => void;
  setSymbolOutlineOpen: (open: boolean) => void;
  openSettingsAtSection: (section: string) => void;
  clearPendingSettingsSection: () => void;
  openProblemsWithSeverity: (sev: "all" | Severity, query?: string) => void;
  clearPendingProblemsSeverity: () => void;
  setWorkspaceRoot: (root: string) => void;
  setEngagementName: (name: string) => void;
  openWorkspace: (
    root: string,
    opts?: {
      force?: boolean;
      targetThreadId?: string;
      createNewThread?: boolean;
      postSwitchAction?: "open-swarm" | "open-explorer" | "open-scope";
    }
  ) => Promise<boolean>;
  refreshWorkspaceCatalog: () => Promise<WorkspaceSessionSummary[]>;
  addWorkspaceFolders: (folders: string[], opts?: { switchToFirst?: boolean }) => Promise<void>;
  removeWorkspaceFromList: (
    root: string,
    opts?: { deleteSnapshot?: boolean; force?: boolean }
  ) => Promise<boolean>;
  drainPendingPersist: () => Promise<void>;
  focusAgentStage: (opts?: { threadId?: string; scrollToToolCallId?: string }) => void;
  focusNextAwaitingApproval: () => boolean;
  setGitSummary: (g: GitSummary) => void;
  openFileTab: (path: string, content: string, opts?: { skipNavHistory?: boolean; background?: boolean }) => void;
  openFileAtLine: (
    path: string,
    lineNumber: number,
    column?: number,
    opts?: { skipNavHistory?: boolean; pane?: "primary" | "split" }
  ) => Promise<boolean>;
  openWorkspaceFileRef: (rawPath: string, lineNumber?: number, column?: number) => Promise<boolean>;
  recordEditorNavigation: (filePath: string, line?: number, column?: number) => void;
  navigateEditorBack: () => Promise<void>;
  navigateEditorForward: () => Promise<void>;
  clearHttpRecords: () => void;
  clearAuditLogs: () => void;
  clearPendingJump: () => void;
  requestEditorInsert: (code: string) => void;
  clearEditorInsert: () => void;
  requestEditorAction: (
    action:
      | "foldAll"
      | "unfoldAll"
      | "foldLevel2"
      | "foldLevel3"
      | "goToDefinition"
      | "peekReferences"
      | "toggleGitBlame"
      | "nextGitChange"
      | "prevGitChange"
      | "toggleGitHunkPeek"
      | "nextProblem"
      | "prevProblem"
      | "toggleProblemPeek"
  ) => void;
  clearEditorAction: () => void;
  requestTerminalPaste: (text: string) => void;
  clearTerminalPaste: () => void;
  sendToDecoder: (text: string, op?: string) => void;
  clearPendingDecoderSeed: () => void;
  requestGraphRoute: (route: {
    viewMode?: "lanes" | "compare" | "dag";
    nodeFilter?: "all" | "assets" | "refuted" | "finding" | "open" | "verified";
  }) => void;
  clearPendingGraphRoute: () => void;
  seedComposerDraft: (text: string, threadId?: string) => void;
  clearComposerDraftSeed: () => void;
  bumpExplorerRefresh: () => void;
  requestPreCommitGuardScan: () => void;
  clearPreCommitGuardScan: () => void;
  openDiffTab: (
    title: string,
    filePath: string,
    original: string,
    modified: string,
    checkpointId?: string,
    languageOverride?: string,
    diffMode?: WorkbenchTab["diffMode"]
  ) => void;
  refreshOpenDiffTab: (tabId: string, original: string, modified: string) => void;
  compareTabWithClipboard: (tabId?: string) => Promise<boolean>;
  compareEditorTabs: (baseTabId: string, activeTabId?: string) => boolean;
  openSpecialTab: (
    kind: WorkbenchTab["kind"],
    id: string,
    title: string,
    extra?: Partial<WorkbenchTab>,
    opts?: { background?: boolean }
  ) => void;
  closeTab: (id: string) => void;
  closeOtherTabs: (keepId: string) => void;
  closeAllTabs: () => void;
  closeTabsToRight: (anchorId: string) => void;
  closeSavedTabs: () => void;
  requestCloseTab: (id: string) => void;
  requestCloseOtherTabs: (keepId: string) => void;
  requestCloseTabsToRight: (anchorId: string) => void;
  cancelPendingClose: () => void;
  confirmPendingClose: (saveFirst: boolean) => Promise<void>;
  requestQuitApp: () => Promise<void>;
  reopenLastClosedTab: () => Promise<void>;
  saveFocusedEditorTab: () => Promise<boolean>;
  saveAllDirtyTabs: (opts?: { silent?: boolean }) => Promise<number>;
  reloadOpenTabFromDisk: (filePath: string, onlyIfClean?: boolean) => Promise<void>;
  resolveExternalDiskConflict: (tabId: string, action: "reload" | "keep") => void;
  createNewWorkspaceFile: (relativePath: string) => Promise<string | null>;
  setFocusedEditorPane: (pane: "primary" | "split") => void;
  setNewFilePromptOpen: (open: boolean) => void;
  upsertTerminalSnapshot: (snap: TerminalSnapshot) => void;
  removeTerminalSnapshot: (tabId: string) => void;
  renameOpenFileTab: (oldPath: string, newPath: string, isDir?: boolean) => void;
  closeTabsUnderPath: (targetPath: string, isDir?: boolean, opts?: { preserveDirty?: boolean }) => void;
  setActiveTab: (id: string) => void;
  cycleActiveTab: (delta: 1 | -1) => void;
  togglePinTab: (id: string) => void;
  setSplitTab: (id: string | null) => void;
  swapSplitWithActiveTab: () => void;
  reorderOpenTabs: (fromId: string, toId: string) => void;
  clearRecentFiles: () => void;
  pruneRecentFile: (filePath: string) => void;
  toggleBookmark: (filePath: string, line: number, label?: string) => { added: boolean; capped?: boolean };
  removeBookmark: (filePath: string, line: number) => void;
  clearBookmarks: () => void;
  updateTabContent: (id: string, content: string) => void;
  setTabLanguage: (id: string, language: string) => void;
  markTabSaved: (id: string, content: string, replaceContent?: boolean) => void;
  setCursorPos: (line: number, col: number) => void;
  setActiveEditorSelection: (
    sel: {
      filePath: string;
      title: string;
      startLine: number;
      endLine: number;
      text: string;
    } | null
  ) => void;

  // Agent Actions
  createNewThread: (title?: string) => void;
  forkThreadAtMessage: (threadId: string, messageId: string) => void;
  editAndResendMessage: (threadId: string, messageId: string, nextPrompt: string) => void;
  regenerateLastTurn: () => void;
  compactActiveThread: (opts?: {
    targetThreadId?: string;
    preserveRecentCount?: number;
    silent?: boolean;
  }) => Promise<boolean>;
  renameThread: (id: string, title: string) => void;
  togglePinThread: (id: string) => void;
  cloneThreadConfig: (id: string) => void;
  deleteThread: (id: string) => void;
  setActiveThread: (id: string) => void;
  updateActiveAgentConfig: (
    patch: Partial<AgentConfig>,
    opts?: {
      syncDefault?: boolean;
      cascadeAllSwarms?: boolean;
      cascadeAllThreads?: boolean;
      skipLiveOrchestrationSync?: boolean;
    }
  ) => void;
  updateThreadAgentConfig: (
    threadId: string,
    patch: Partial<AgentConfig>,
    opts?: {
      syncDefault?: boolean;
      cascadeAllSwarms?: boolean;
      cascadeAllThreads?: boolean;
      skipLivePolicySync?: boolean;
      skipLiveOrchestrationSync?: boolean;
    }
  ) => void;
  setExecutionPolicyEverywhere: (
    policy: AgentConfig["policy"],
    opts?: { unlimitedTurns?: boolean; notify?: boolean }
  ) => Promise<void>;
  approveAndEnableFullAuto: (approvalId: string, threadId?: string) => Promise<void>;
  removeMcpServerFromAllThreads: (serverId: string) => void;
  updateActiveAgentTools: (patch: Partial<AgentConfig["enabledTools"]>) => void;
  attachContextChip: (chip: ContextChip) => void;
  removeContextChip: (id: string) => void;
  sendUserMessage: (
    prompt: string,
    opts?: {
      targetThreadId?: string;
      skipAutoCompact?: boolean;
      isOverflowRetry?: boolean;
      readOnlyOverride?: boolean;
      skipContextChips?: boolean;
      chipsOverride?: ContextChip[];
      restoreDraftOnAbort?: boolean;
      swarmSynthesisId?: string;
      orchestrationModeOverride?: OrchestrationMode;
    }
  ) => boolean;
  stopActiveRun: () => void;
  stopThreadRun: (threadId: string) => void;
  stopAllRuns: () => void;
  steerActiveAgentRun: (note: string, threadId?: string) => Promise<boolean>;
  setQueuedPrompt: (threadId: string, prompt: string) => void;
  enqueueThreadPrompt: (threadId: string, prompt: string, chips?: ContextChip[]) => boolean;
  removeQueuedThreadPrompt: (threadId: string, itemId: string) => void;
  clearQueuedPrompt: (threadId: string) => void;
  launchAgentSwarm: (opts: {
    objective: string;
    desiredLanes: number;
    readOnlyLanes: boolean;
    tokenBudget?: number | null;
  }) => Promise<string | null>;
  setSwarmTokenBudget: (swarmId: string, tokenBudget: number | null) => void;
  addSwarmLane: (
    swarmId: string,
    opts: { title: string; focus?: string; instruction: string; readOnly?: boolean }
  ) => void;
  resumeSwarmLane: (swarmId: string, laneId: string, followUpPrompt?: string) => boolean;
  resumePausedSwarmLanes: (swarmId: string) => void;
  stopSwarm: (swarmId: string, opts?: { silent?: boolean }) => void;
  stopAllActiveSwarms: () => void;
  synthesizeSwarm: (swarmId: string, opts?: { auto?: boolean }) => void;
  selectSwarmSession: (swarmId: string | null) => void;
  deleteSwarmSession: (swarmId: string) => void;
  retrySwarmPlanning: (swarmId: string) => Promise<boolean>;
  resolveToolApproval: (
    approvalId: string,
    approved: boolean,
    opts?: { silentIfAlreadyResolved?: boolean; feedback?: string; alwaysAllowTool?: boolean }
  ) => void;
  handleAgentStreamEvent: (ev: AgentStreamEvent) => void;
  setProviderBaseUrl: (providerId: string, baseUrl: string) => void;
  refreshProviderKeyStatuses: () => Promise<Record<string, ProviderKeyStatus>>;
  setProviderKeyStatus: (st: ProviderKeyStatus) => void;
  refreshMcpServers: () => Promise<McpServerConfig[]>;
  setMcpServerHealth: (serverId: string, health: McpServerHealthInfo) => void;
  setRemoteModels: (providerId: string, models: RemoteModelDescriptor[]) => void;
  syncProviderModels: (
    providerId: ProviderId,
    opts?: { notify?: boolean }
  ) => Promise<RemoteModelDescriptor[]>;
  hydrateFromSqlite: (workspaceRoot: string, opts?: { forceStopRuns?: boolean }) => Promise<void>;
  importSessionBundle: (bundleJson: string) => Promise<boolean>;
  persistToSqlite: () => Promise<boolean>;
  refreshCheckpoints: () => Promise<void>;
  openCheckpointDiff: (checkpointId: string) => Promise<void>;
  revertCheckpointById: (
    checkpointId: string,
    opts?: { silent?: boolean; allowConfirmPrompt?: boolean; allowDuringBatch?: boolean }
  ) => Promise<{ ok: boolean; error?: string; stale?: boolean }>;
  reapplyCheckpointById: (
    checkpointId: string,
    opts?: { silent?: boolean }
  ) => Promise<{ ok: boolean; error?: string; stale?: boolean }>;
  revertCheckpointsBatchLifo: (checkpointIdsLifo: string[]) => Promise<{
    revertedCount: number;
    totalAttempted: number;
    abortedByRun: boolean;
    stale: boolean;
    error?: string;
  }>;
  pushToast: (
    kind: ToastKind,
    message: string,
    opts?: { actionLabel?: string; onAction?: () => void; durationMs?: number }
  ) => void;
  dismissToast: (id: string) => void;

  // Security Actions
  addScopeRule: (pattern: string, mode: "allow" | "deny", note?: string) => void;
  updateScopeRule: (
    id: string,
    patch: Partial<Pick<ScopeRule, "pattern" | "mode" | "enabled" | "note">>
  ) => void;
  toggleScopeRule: (id: string) => void;
  removeScopeRule: (id: string) => void;
  createFinding: () => FindingItem;
  promoteSastToFinding: (diag: SastDiagnostic) => FindingItem;
  promoteAndOpenFinding: (partial: Partial<Omit<FindingItem, "id">> & { title: string }) => FindingItem;
  updateFinding: (id: string, patch: Partial<FindingItem>) => void;
  deleteFinding: (id: string) => void;
  resolvePendingInterceptsAndContinue: (action: "forward" | "drop") => Promise<void>;
  addIntentNode: (opts?: Partial<Omit<IntentNode, "id">>) => IntentNode;
  updateIntentNode: (id: string, patch: Partial<Omit<IntentNode, "id">>) => void;
  moveIntentNode: (id: string, x: number, y: number) => void;
  deleteIntentNode: (id: string) => void;
  autoLayoutIntentGraph: () => void;
  loadStarterIntentGraph: () => void;
  clearIntentGraph: () => void;
  setDetectedTools: (tools: DetectedTool[]) => void;
  setSastDiagnostics: (diags: SastDiagnostic[]) => void;
  sastBaselineVersion: number;
  bumpSastBaselineVersion: () => void;
  refreshFileSastDiagnostics: (filePath: string) => Promise<void>;
  refreshWorkspaceSastDiagnostics: (opts?: { throwOnError?: boolean }) => Promise<void>;
  revalidateSastAfterIgnoreChange: () => Promise<void>;
  openOrCreateWorkspacePolicyFile: (kind: "rules" | "ignore") => Promise<boolean>;
  exportExecutiveDefensiveReport: (
    format: "markdown" | "html" | "sarif",
    opts?: { includeSast?: boolean; newOnly?: boolean }
  ) => Promise<boolean>;
  exportWorkspaceSbomCyclonedx: () => Promise<boolean>;
  addScannerRows: (rows: ScannerFindingRow[]) => void;
  promoteScannerRowToFinding: (row: ScannerFindingRow) => void;
  addCapturedHttpRecord: (rec: HttpRecord) => void;
  addInterceptedRequest: (req: InterceptedRequest) => void;
  removeInterceptedRequest: (id: string) => void;
  resolveInterceptedRequest: (id: string, resolution: InterceptResolution) => void;
  selectHttpForCompare: (rec: HttpRecord) => void;
  toggleProxyRunning: () => void;
  toggleProxyIntercepting: () => void;
  toggleProxyMitm: () => void;
  loadIntoRepeater: (rec: HttpRecord, opts?: { newTab?: boolean }) => void;
  setRepeaterDraft: (
    patch: Partial<
      Pick<
        RepeaterTabItem,
        | "method"
        | "url"
        | "headersText"
        | "body"
        | "enforceScope"
        | "allowInsecureTls"
        | "followRedirects"
        | "preserveRawPath"
        | "http1Only"
      >
    >
  ) => void;
  selectRepeaterTab: (id: string) => void;
  addRepeaterTab: () => void;
  closeRepeaterTab: (id: string) => void;
  setRepeaterTabResponse: (tabId: string, resp: RepeaterResponse) => void;
  addAuditLog: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;

  // Settings & SR
  lyberAccountStatus: LyberAccountStatus | null;
  signingInLyber: boolean;
  reopeningLyber: boolean;
  refreshLyberAccountStatus: () => Promise<LyberAccountStatus | null>;
  signInWithLyberAccount: () => Promise<boolean>;
  reopenLyberSignInAccount: () => Promise<void>;
  cancelLyberSignInAccount: () => Promise<void>;
  disconnectLyberAccount: () => Promise<void>;
  connectDetectedLocalLyberKey: () => Promise<boolean>;
  appUpdateInfo: AppUpdateCheckResult | null;
  checkingForUpdates: boolean;
  updateNoticeManualReveal: boolean;
  lastUpdateCheckAt: number | null;
  checkForAppUpdates: (opts?: { manual?: boolean }) => Promise<AppUpdateCheckResult | null>;
  dismissUpdateNoticeReveal: () => void;
  snoozeAppUpdate: () => void;
  skipAppUpdateVersion: (version: string) => void;
  disableAutoUpdateChecks: () => void;
  updateSettings: (patch: Partial<AppSettings>, opts?: { skipBackendSync?: boolean }) => void;
  announce: (text: string, level?: "essential" | "verbose") => void;
}

let lyberStatusReqSeq = 0;

function nowHHMM(): string {
  const d = new Date();
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

const toolCallsStatCache = new WeakMap<
  NonNullable<AgentMessage["toolCalls"]>,
  { pendingApprovals: number; toolCalls: number }
>();
const msgStatCache = new WeakMap<AgentMessage, { pendingApprovals: number; toolCalls: number }>();
const threadStatCache = new WeakMap<AgentThread, { pendingApprovals: number; toolCalls: number }>();

function getThreadStatsCached(thr: AgentThread): { pendingApprovals: number; toolCalls: number } {
  const hit = threadStatCache.get(thr);
  if (hit) return hit;
  let pendingApprovals = 0;
  let toolCalls = 0;
  for (const msg of thr.messages) {
    let mHit = msgStatCache.get(msg);
    if (!mHit) {
      let mPend = 0;
      let mTc = 0;
      if (msg.toolCalls && msg.toolCalls.length > 0) {
        let tcHit = toolCallsStatCache.get(msg.toolCalls);
        if (!tcHit) {
          let pend = 0;
          for (const tc of msg.toolCalls) {
            if (tc.status === "awaiting-approval") pend += 1;
          }
          tcHit = { pendingApprovals: pend, toolCalls: msg.toolCalls.length };
          toolCallsStatCache.set(msg.toolCalls, tcHit);
        }
        mPend = tcHit.pendingApprovals;
        mTc = tcHit.toolCalls;
      }
      mHit = { pendingApprovals: mPend, toolCalls: mTc };
      msgStatCache.set(msg, mHit);
    }
    pendingApprovals += mHit.pendingApprovals;
    toolCalls += mHit.toolCalls;
  }
  const out = { pendingApprovals, toolCalls };
  threadStatCache.set(thr, out);
  return out;
}

function deriveThreadAggregateCounters(
  threads: readonly AgentThread[],
  prevByThread: Record<string, number>
): {
  pendingApprovalCount: number;
  pendingApprovalsByThread: Record<string, number>;
  totalAgentToolCalls: number;
} {
  let pendingApprovalCount = 0;
  let totalAgentToolCalls = 0;
  let nextByThread: Record<string, number> = {};
  let nextCount = 0;
  for (const thr of threads) {
    const st = getThreadStatsCached(thr);
    totalAgentToolCalls += st.toolCalls;
    if (st.pendingApprovals > 0) {
      pendingApprovalCount += st.pendingApprovals;
      nextByThread[thr.id] = st.pendingApprovals;
      nextCount += 1;
    }
  }
  const prevKeys = Object.keys(prevByThread);
  if (
    prevKeys.length === nextCount &&
    prevKeys.every((k) => prevByThread[k] === nextByThread[k])
  ) {
    nextByThread = prevByThread;
  }
  return { pendingApprovalCount, pendingApprovalsByThread: nextByThread, totalAgentToolCalls };
}

export const useWorkbenchStore = create<WorkbenchState>((rawSet, get) => {
  const set: typeof rawSet = (partial, replace) => {
    if (replace) {
      return rawSet(partial as never, true as never);
    }
    return rawSet((prev) => {
      const patch = typeof partial === "function" ? partial(prev) : partial;
      if (!patch || patch === prev) return patch;
      if ("threads" in patch && patch.threads && patch.threads !== prev.threads) {
        const derived = deriveThreadAggregateCounters(
          patch.threads,
          prev.pendingApprovalsByThread
        );
        if (
          derived.pendingApprovalCount !== prev.pendingApprovalCount ||
          derived.pendingApprovalsByThread !== prev.pendingApprovalsByThread ||
          derived.totalAgentToolCalls !== prev.totalAgentToolCalls
        ) {
          return { ...patch, ...derived };
        }
      }
      return patch;
    });
  };
  return {
  pendingApprovalCount: 0,
  pendingApprovalsByThread: {},
  totalAgentToolCalls: 0,
  leftOpen: INITIAL_LAYOUT.leftOpen,
  leftWidth: INITIAL_LAYOUT.leftWidth,
  bottomOpen: INITIAL_LAYOUT.bottomOpen,
  bottomHeight: INITIAL_LAYOUT.bottomHeight,
  rightOpen: INITIAL_LAYOUT.rightOpen,
  rightWidth: INITIAL_LAYOUT.rightWidth,
  zenMode: false,
  zenRestoreSnapshot: null,
  activeView: "explorer",
  activeBottomTab: "terminal",
  commandPaletteOpen: false,
  commandPaletteSeed: "",
  symbolOutlineOpen: false,
  pendingSettingsSection: null,
  pendingProblemsSeverity: null,
  pendingProblemsQuery: null,

  workspaceRoot: "",
  canonicalWorkspaceRoot: null,
  hydratedWorkspaceRoot: null,
  mountedFolders: [],
  refreshMountedFolders: async () => {
    const root = get().workspaceRoot;
    if (!root || !isTauriRuntime()) {
      set({ mountedFolders: [] });
      return [];
    }
    const startEpoch = workspaceLifecycleSeq;
    try {
      const list = await ipc.listMountedFolders(root);
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
        set({ mountedFolders: list });
      }
      return list;
    } catch {
      return get().mountedFolders;
    }
  },
  unmountExternalFolder: async (targetPath) => {
    const root = get().workspaceRoot;
    if (!root) return;
    try {
      const removed = await ipc.unmountFolder(root, targetPath ?? null);
      workspaceFileIndexCache = null;
      await get().refreshMountedFolders();
      get().bumpExplorerRefresh();
      if (removed > 0) {
        get().pushToast(
          "info",
          targetPath
            ? `Unmounted "${pathBasename(targetPath) || targetPath}"`
            : `Unmounted ${removed} external folder${removed === 1 ? "" : "s"}`
        );
      }
    } catch (e) {
      get().pushToast("error", `Failed to unmount folder: ${String(e)}`);
    }
  },
  mountExternalFolder: async (folderPath, writable = false) => {
    const root = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    if (!root) {
      get().pushToast("warning", "Open a workspace folder before mounting external directories.");
      return false;
    }
    try {
      let target = folderPath?.trim() ?? "";
      if (!target) {
        const picked = await ipc.pickWorkspaceFolder();
        if (!picked) return false;
        target = picked.trim();
      }
      if (!target) return false;
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) {
        return false;
      }
      const mounted = await ipc.mountWorkspaceFolderUi(root, target, writable);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) {
        return false;
      }
      workspaceFileIndexCache = null;
      await get().refreshMountedFolders();
      get().bumpExplorerRefresh();
      get().pushToast(
        "success",
        `Mounted "${pathBasename(mounted.path) || mounted.path}" (${mounted.writable ? "read-write" : "read-only"})`
      );
      return true;
    } catch (e) {
      get().pushToast("error", `Failed mounting folder: ${String(e)}`);
      return false;
    }
  },
  relocateSavedWorkspace: async (oldRoot) => {
    const hasBlockingActiveWork = (st: WorkbenchState) =>
      Object.keys(st.activeRunIdsByThread).length > 0 ||
      Object.keys(st.compactingThreads).length > 0 ||
      activePlanningRunIdBySwarm.size > 0 ||
      st.swarmSessions.some(
        (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
      ) ||
      st.openTabs.some((t) => t.kind === "editor" && t.dirty) ||
      st.interceptQueue.length > 0 ||
      countActiveWorkspaceScans(st) > 0 ||
      st.fuzzRunning;
    let clearedHydratedRoot: string | null = null;
    const relocateStartEpoch = workspaceLifecycleSeq;
    try {
      const stBefore = get();
      const isRelocatingActiveBefore =
        Boolean(stBefore.workspaceRoot) &&
        pathsEqualCrossPlatform(stBefore.workspaceRoot!, oldRoot);
      if (isRelocatingActiveBefore && hasBlockingActiveWork(stBefore)) {
        get().pushToast(
          "warning",
          "Save dirty files and stop active runs, swarms, scans, or held intercepts before relocating the open workspace."
        );
        return false;
      }
      const picked = await ipc.pickWorkspaceFolder();
      if (!picked) return false;
      if (workspaceLifecycleSeq !== relocateStartEpoch) {
        get().pushToast("info", "Workspace changed while selecting folder — relocate cancelled.");
        return false;
      }
      // Re-read fresh store state after native folder picker closes so runs started or
      // workspace switches triggered while picking are respected cleanly.
      const stAfterPick = get();
      const isRelocatingActive =
        Boolean(stAfterPick.workspaceRoot) &&
        pathsEqualCrossPlatform(stAfterPick.workspaceRoot!, oldRoot);
      if (isRelocatingActive && hasBlockingActiveWork(stAfterPick)) {
        get().pushToast(
          "warning",
          "Save dirty files and stop active runs, swarms, scans, or held intercepts before relocating the open workspace."
        );
        return false;
      }
      if (
        isRelocatingActive &&
        stAfterPick.hydratedWorkspaceRoot &&
        pathsEqualCrossPlatform(stAfterPick.hydratedWorkspaceRoot, oldRoot)
      ) {
        // Persist any unsaved active edits to `oldRoot` BEFORE moving its SQLite rows, then
        // clear `hydratedWorkspaceRoot` BEFORE calling `ipc.relocateWorkspace` so no concurrent
        // debounced autosave can write a ghost SQLite row back onto `oldRoot` during relocation.
        await get().persistToSqlite();
        if (workspaceLifecycleSeq !== relocateStartEpoch) {
          return false;
        }
        clearedHydratedRoot = stAfterPick.hydratedWorkspaceRoot;
        set({ hydratedWorkspaceRoot: null });
      }
      const moved = await ipc.relocateWorkspace(oldRoot, picked);
      if (!moved) {
        if (clearedHydratedRoot && workspaceLifecycleSeq === relocateStartEpoch) {
          set({ hydratedWorkspaceRoot: clearedHydratedRoot });
        }
        get().pushToast("info", "Workspace path unchanged.");
        return false;
      }
      clearedHydratedRoot = null;
      migrateWorkspaceLocalStorageKeys(oldRoot, picked);
      let nextRegistered: string[] = [];
      set((s) => {
        const mapped = s.registeredWorkspaces.map((p) =>
          pathsEqualCrossPlatform(p, oldRoot) ? picked : p
        );
        const deduped: string[] = [];
        for (const p of mapped) {
          if (!deduped.some((existing) => pathsEqualCrossPlatform(existing, p))) {
            deduped.push(p);
          }
        }
        if (!deduped.some((existing) => pathsEqualCrossPlatform(existing, picked))) {
          deduped.unshift(picked);
        }
        nextRegistered = deduped;
        return {
          registeredWorkspaces: deduped,
          ...(isRelocatingActive ? { hydratedWorkspaceRoot: null } : {}),
        };
      });
      saveRegisteredWorkspaces(nextRegistered);
      await get().refreshWorkspaceCatalog();
      if (workspaceLifecycleSeq !== relocateStartEpoch) {
        return true;
      }
      const opened = await get().openWorkspace(picked, { force: true });
      if (!opened) {
        get().pushToast("warning", `Relocated history to "${pathBasename(picked) || picked}", but could not open folder.`);
        return false;
      }
      get().pushToast("success", `Relocated engagement history to "${pathBasename(picked) || picked}"`);
      return true;
    } catch (e) {
      if (clearedHydratedRoot && workspaceLifecycleSeq === relocateStartEpoch) {
        set({ hydratedWorkspaceRoot: clearedHydratedRoot });
      }
      get().pushToast("error", `Failed relocating workspace: ${String(e)}`);
      return false;
    }
  },
  pendingEditorDrafts: [],
  refreshEditorDrafts: async () => {
    const root = get().workspaceRoot;
    if (!root || !isTauriRuntime()) {
      set({ pendingEditorDrafts: [] });
      return [];
    }
    const startEpoch = workspaceLifecycleSeq;
    try {
      const drafts = await ipc.listEditorDrafts(root);
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
        set({ pendingEditorDrafts: drafts });
      }
      return drafts;
    } catch {
      return [];
    }
  },
  restoreEditorDrafts: async () => {
    const root = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const drafts = get().pendingEditorDrafts;
    if (!root || drafts.length === 0) return 0;
    let restored = 0;
    let skippedDirty = 0;
    for (const d of drafts) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) {
        return restored;
      }
      try {
        const existingOpen = get().openTabs.find(
          (t) => t.kind === "editor" && t.filePath && pathsEqualCrossPlatform(t.filePath, d.filePath)
        );
        if (existingOpen?.dirty) {
          skippedDirty += 1;
          continue;
        }
        const opened = await get().openWorkspaceFileRef(d.filePath);
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) {
          return restored;
        }
        if (!opened) continue;
        const tab = get().openTabs.find(
          (t) => t.kind === "editor" && t.filePath && pathsEqualCrossPlatform(t.filePath, d.filePath)
        );
        if (tab) {
          if (tab.dirty) {
            skippedDirty += 1;
            continue;
          }
          const isDifferentFromDisk = d.content !== tab.savedContent;
          if (!isDifferentFromDisk) {
            clearEditorDraftTimerAndRow(root, d.filePath);
            continue;
          }
          set((s) => ({
            openTabs: s.openTabs.map((t) =>
              t.id === tab.id ? { ...t, content: d.content, dirty: true } : t
            ),
          }));
          restored += 1;
        }
      } catch {
        // file may no longer exist on disk; skip gracefully
      }
    }
    if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) {
      return restored;
    }
    set({ pendingEditorDrafts: [] });
    if (restored > 0) {
      const extra = skippedDirty > 0 ? ` (${skippedDirty} already-modified tab${skippedDirty === 1 ? "" : "s"} preserved)` : "";
      get().pushToast("success", `Restored ${restored} unsaved editor draft${restored === 1 ? "" : "s"}${extra}`);
    } else if (skippedDirty > 0) {
      get().pushToast("info", `Skipped ${skippedDirty} draft${skippedDirty === 1 ? "" : "s"} because open tabs already have unsaved edits.`);
    } else {
      get().pushToast("warning", "No draft files could be restored (files may have been moved or already match disk).");
    }
    return restored;
  },
  discardEditorDrafts: async () => {
    const root = get().workspaceRoot;
    clearAllEditorDraftTimers();
    set({ pendingEditorDrafts: [] });
    if (root) {
      await ipc.deleteEditorDraft(root, null).catch(() => {});
    }
  },
  discardOpenDirtyTabDrafts: async () => {
    const root = get().workspaceRoot;
    const dirtyPaths = get()
      .openTabs.filter((t) => t.kind === "editor" && t.dirty && t.filePath)
      .map((t) => t.filePath!);
    clearAllEditorDraftTimers();
    if (!root || dirtyPaths.length === 0 || !isTauriRuntime()) return;
    await Promise.all(dirtyPaths.map((fp) => ipc.deleteEditorDraft(root, fp).catch(() => {})));
  },
  registeredWorkspaces: loadRegisteredWorkspaces(),
  workspaceCatalog: [],
  engagementName: "Workspace Session",
  gitSummary: { isRepo: true, branch: "main", files: [], ahead: 0, behind: 0 },
  openTabs: [
    {
      id: "special:graph",
      kind: "graph",
      title: "Agent Swarm & DAG",
      subtitle: "Multi-Lane Harness & DAG",
    },
    {
      id: "special:repeater",
      kind: "repeater",
      title: "HTTP Repeater & Decoder",
      subtitle: "Scope-Brokered",
    },
  ],
  activeTabId: "special:graph",
  splitTabId: null,
  focusedEditorPane: "primary",
  newFilePromptOpen: false,
  closedTabsHistory: [],
  pendingCloseConfirm: null,
  cursorLine: 1,
  cursorCol: 1,
  editorNavHistory: createEmptyEditorNavState(),
  activeEditorSelection: null,
  pendingJump: null,
  pendingEditorInsert: null,
  pendingEditorAction: null,
  pendingTerminalPaste: null,
  pendingDecoderSeed: null,
  pendingGraphRoute: null,
  composerDraftSeed: null,
  explorerRefreshNonce: 0,
  pendingPreCommitGuardScan: false,
  recentFilesVersion: 0,
  bookmarksVersion: 0,

  threads: [INITIAL_THREAD],
  activeThreadId: INITIAL_THREAD.id,
  attachedChips: [],
  attachedChipsByThread: {},
  activeRunId: null,
  activeRunIdsByThread: {},
  runStartedAtByThread: {},
  queuedPromptsByThread: {},
  queuedPromptItemsByThread: {},
  compactingThreadId: null,
  compactingThreads: {},
  swarmSessions: [],
  activeSwarmId: null,
  providerBaseUrls: loadProviderBaseUrls(),
  providerKeyStatuses: {},
  mcpServers: [],
  mcpServerHealth: {},
  remoteModelsByProvider: {},
  syncingProviders: {},
  providerSyncErrorsByProvider: {},
  terminalSnapshots: {},

  scopeRules: [],
  findings: [],
  sastDiagnostics: [],
  sastLastScannedAt: null,
  scannerRows: [],
  httpRecords: [],
  selectedHttpRecordId: null,
  sharedHttpqlFilter: "",
  pendingToolRunsFilter: null,
  interceptQueue: [],
  compareBaseHttpId: null,
  intentNodes: [],
  detectedTools: [],
  auditLogs: [],
  proxyRunning: false,
  activeProxyAddr: null,
  proxyIntercepting: false,
  proxyMitmEnabled: Boolean(INITIAL_SETTINGS.proxyMitmEnabled),
  proxyAllowInsecureTls: Boolean(INITIAL_SETTINGS.proxyAllowInsecureTls),
  proxyPoolSnapshot: EMPTY_PROXY_POOL,
  sandboxBrowserStatus: null,
  repeaterDraft: {
    method: "GET",
    url: "",
    headersText: "",
    body: "",
  },
  repeaterTabs: [
    {
      id: "rep-1",
      label: "Req #1",
      method: "GET",
      url: "",
      headersText: "",
      body: "",
      response: null,
    },
  ],
  activeRepeaterTabId: "rep-1",
  repeaterNextSeq: 2,

  bgProcesses: [],
  selectedBgProcessId: null,
  shellMode: loadInitialShellMode(INITIAL_SETTINGS),
  harnessPeekOpen: false,
  harnessInspectorTab: "trajectory",
  harnessLeftWidth: INITIAL_LAYOUT.harnessLeftWidth,
  harnessRightWidth: INITIAL_LAYOUT.harnessRightWidth,
  workspaceMemories: [],
  blackboardEntries: [],
  dbHealth: { ok: true, error: null },
  sqliteCorruptColumns: [],
  turnCheckpointsByThread: {},
  findingAgentUpdatedAt: {},
  scannerRunning: false,
  activeScannerRun: null,
  lastScannerResult: null,
  sastScanRunning: false,
  web3ScanRunning: false,
  auditRadarRunning: false,
  auditRadarReviewsVersion: 0,
  lyberWorkflowRunning: false,
  lyberWorkflowResult: null,
  lyberWorkflowError: null,
  repeaterSending: false,
  fuzzRunning: false,
  fuzzPayloadsText: "admin\n1' OR '1'='1\n../etc/passwd\n{{7*7}}\n<script>alert(1)</script>",
  fuzzResults: [],
  fuzzStatusMsg: null,
  decoderInput: "",
  decoderOutput: "",
  decoderOp: "base64_decode",
  decoderChain: [],
  lyberAccountStatus: null,
  signingInLyber: false,
  reopeningLyber: false,

  sbomInventory: null,
  auditRadarBatches: [],
  auditRadarHasScanned: false,
  gitRefreshNonce: 0,
  bgLogRefreshNonce: 0,
  roleSessionsRefreshNonce: 0,
  expandedTimelineKeys: {},
  scrollToToolCallRequest: null,
  agentActivity: EMPTY_AGENT_ACTIVITY,

  settings: INITIAL_SETTINGS,
  osLocale: null,
  setOsLocale: (osLocale) => set({ osLocale }),
  appUpdateInfo: null,
  checkingForUpdates: false,
  updateNoticeManualReveal: false,
  lastUpdateCheckAt: loadInitialLastUpdateCheckAt(),
  srAnnouncement: "",
  toasts: [],
  checkpoints: [],
  revertingCheckpoints: false,

  setLeftOpen: (leftOpen) => {
    set((s) => {
      let agentActivity = s.agentActivity;
      if (leftOpen) {
        const keyToClear: ActivityViewId = s.shellMode === "harness" ? "workspaces" : s.activeView;
        if (keyToClear in agentActivity.railUnseen) {
          const nextRail = { ...agentActivity.railUnseen };
          delete nextRail[keyToClear];
          agentActivity = { ...agentActivity, railUnseen: nextRail };
        }
      }
      return {
        leftOpen,
        agentActivity,
        ...(leftOpen && s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      };
    });
    scheduleLayoutPersist(get);
  },
  setLeftWidth: (leftWidth) => {
    set({ leftWidth: Math.max(180, Math.min(520, leftWidth)) });
    scheduleLayoutPersist(get);
  },
  setBottomOpen: (bottomOpen) => {
    set((s) => {
      let agentActivity = s.agentActivity;
      if (bottomOpen && s.activeBottomTab in agentActivity.drawerUnseen) {
        const nextDrawer = { ...agentActivity.drawerUnseen };
        delete nextDrawer[s.activeBottomTab];
        agentActivity = { ...agentActivity, drawerUnseen: nextDrawer };
      }
      return {
        bottomOpen,
        agentActivity,
        ...(bottomOpen && s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      };
    });
    scheduleLayoutPersist(get);
  },
  setBottomHeight: (bottomHeight) => {
    set({ bottomHeight: Math.max(120, Math.min(560, bottomHeight)) });
    scheduleLayoutPersist(get);
  },
  setRightOpen: (rightOpen) => {
    if (get().shellMode === "harness") {
      harnessRightOpenMemory = rightOpen;
    }
    set((s) => {
      let agentActivity = s.agentActivity;
      if (rightOpen && s.shellMode === "harness") {
        let nextH = agentActivity.harnessTabUnseen;
        let nextR = agentActivity.railUnseen;
        let changed = false;
        if (s.harnessInspectorTab in nextH) {
          nextH = { ...nextH };
          delete nextH[s.harnessInspectorTab];
          changed = true;
        }
        if (s.harnessInspectorTab === "swarm" && "engagement" in nextR) {
          nextR = { ...nextR };
          delete nextR.engagement;
          changed = true;
        }
        if (changed) {
          agentActivity = { ...agentActivity, harnessTabUnseen: nextH, railUnseen: nextR };
        }
      }
      return {
        rightOpen,
        agentActivity,
        ...(rightOpen && s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      };
    });
    scheduleLayoutPersist(get);
  },
  setRightWidth: (rightWidth) => {
    set({ rightWidth: Math.max(250, Math.min(680, rightWidth)) });
    scheduleLayoutPersist(get);
  },
  toggleZenMode: () => {
    const cur = get();
    if (!cur.zenMode) {
      const snap = { leftOpen: cur.leftOpen, bottomOpen: cur.bottomOpen, rightOpen: cur.rightOpen };
      set({
        zenMode: true,
        zenRestoreSnapshot: snap,
        leftOpen: false,
        bottomOpen: false,
        rightOpen: false,
      });
      cur.announce("Entered Zen focus mode", "essential");
    } else {
      const snap = cur.zenRestoreSnapshot;
      const anyWasOpen = !!(snap && (snap.leftOpen || snap.bottomOpen || snap.rightOpen));
      set({
        zenMode: false,
        zenRestoreSnapshot: null,
        leftOpen: anyWasOpen ? snap!.leftOpen : true,
        bottomOpen: anyWasOpen ? snap!.bottomOpen : true,
        rightOpen: anyWasOpen ? snap!.rightOpen : true,
      });
      cur.announce("Exited Zen focus mode", "essential");
      scheduleLayoutPersist(get);
    }
  },
  resetLayout: () => {
    const baseLayout: PersistedLayout =
      get().shellMode === "ide" ? { ...DEFAULT_LAYOUT, rightOpen: true } : DEFAULT_LAYOUT;
    const next = clampLayoutToViewport(baseLayout, get().settings.uiZoom ?? 100);
    set({ ...next, zenMode: false, zenRestoreSnapshot: null });
    persistLayoutNow(next);
  },
  setActiveView: (view, opts) => {
    const cur = get();
    const shouldToggle = Boolean(opts?.toggle);
    const leavingHarness = cur.shellMode === "harness";
    const clearViewDot = (s: WorkbenchState): AgentActivityState => {
      if (!(view in s.agentActivity.railUnseen)) return s.agentActivity;
      const nextRail = { ...s.agentActivity.railUnseen };
      delete nextRail[view];
      return { ...s.agentActivity, railUnseen: nextRail };
    };
    if (leavingHarness) {
      try {
        localStorage.setItem(SHELL_MODE_KEY, "ide");
      } catch {
        // ignore storage failure
      }
      set((s) => ({
        shellMode: "ide",
        harnessPeekOpen: false,
        activeView: view,
        leftOpen: true,
        rightOpen: true,
        agentActivity: clearViewDot(s),
        ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      }));
      cur.announce(`Switched to IDE Workbench (${view})`, "verbose");
    } else if (shouldToggle && cur.activeView === view && cur.leftOpen) {
      set({ leftOpen: false });
    } else {
      set((s) => ({
        activeView: view,
        leftOpen: true,
        agentActivity: clearViewDot(s),
        ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      }));
    }
    scheduleLayoutPersist(get);
    persistCurrentWorkspaceUiSnapshot(get());
  },
  setActiveBottomTab: (activeBottomTab) => {
    const leavingHarness = get().shellMode === "harness";
    if (leavingHarness) {
      try {
        localStorage.setItem(SHELL_MODE_KEY, "ide");
      } catch {
        // ignore storage failure
      }
    }
    set((s) => {
      let agentActivity = s.agentActivity;
      if (activeBottomTab in agentActivity.drawerUnseen) {
        const nextDrawer = { ...agentActivity.drawerUnseen };
        delete nextDrawer[activeBottomTab];
        agentActivity = { ...agentActivity, drawerUnseen: nextDrawer };
      }
      return {
        activeBottomTab,
        bottomOpen: true,
        agentActivity,
        ...(s.shellMode === "harness"
          ? { shellMode: "ide" as const, harnessPeekOpen: false, rightOpen: true }
          : {}),
        ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      };
    });
    if (leavingHarness) {
      get().announce(`Switched to IDE Bottom Panel (${activeBottomTab})`, "verbose");
    }
    scheduleLayoutPersist(get);
    persistCurrentWorkspaceUiSnapshot(get());
  },
  setCommandPaletteOpen: (commandPaletteOpen, seed = "") =>
    set({ commandPaletteOpen, commandPaletteSeed: commandPaletteOpen ? seed : "" }),
  setSymbolOutlineOpen: (symbolOutlineOpen) =>
    set((s) => {
      if (!symbolOutlineOpen) return { symbolOutlineOpen: false };
      const targetTab = getFocusedVisibleEditorTab(s);
      if (!targetTab) {
        return { symbolOutlineOpen: false };
      }
      return {
        symbolOutlineOpen: true,
        ...(s.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
      };
    }),
  openSettingsAtSection: (section) => {
    set((s) => {
      let agentActivity = s.agentActivity;
      if ((section === "safety" || section === "security") && "engagement" in agentActivity.railUnseen) {
        const nextRail = { ...agentActivity.railUnseen };
        delete nextRail.engagement;
        agentActivity = { ...agentActivity, railUnseen: nextRail };
      }
      return { pendingSettingsSection: section, agentActivity };
    });
    get().openSpecialTab("settings", "special:settings", "Settings", { subtitle: "Preferences & Security" });
  },
  clearPendingSettingsSection: () => set({ pendingSettingsSection: null }),
  openProblemsWithSeverity: (sev, query) => {
    const leavingHarness = get().shellMode === "harness";
    if (leavingHarness) {
      try {
        localStorage.setItem(SHELL_MODE_KEY, "ide");
      } catch {
        // ignore storage failure
      }
    }
    set((s) => ({
      activeBottomTab: "problems",
      bottomOpen: true,
      pendingProblemsSeverity: sev,
      pendingProblemsQuery: query !== undefined ? query : null,
      ...(s.shellMode === "harness"
        ? { shellMode: "ide" as const, harnessPeekOpen: false, rightOpen: true }
        : {}),
      ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
    }));
    scheduleLayoutPersist(get);
  },
  clearPendingProblemsSeverity: () => set({ pendingProblemsSeverity: null, pendingProblemsQuery: null }),
  setWorkspaceRoot: (workspaceRoot) => set({ workspaceRoot }),
  setEngagementName: (engagementName) => {
    set((s) => ({
      engagementName,
      workspaceCatalog: s.workspaceCatalog.map((w) =>
        s.workspaceRoot && pathsEqualCrossPlatform(w.workspaceRoot, s.workspaceRoot)
          ? { ...w, engagementName }
          : w
      ),
    }));
    void get().persistToSqlite();
  },
  focusAgentStage: (opts) => {
    let targetProvToSync: ProviderId | null = null;
    let resolvedThreadId = get().activeThreadId;
    let autoScrollToolId: string | null = opts?.scrollToToolCallId ?? null;
    set((s) => {
      const targetThread =
        opts?.threadId ? s.threads.find((t) => t.id === opts.threadId) : s.threads.find((t) => t.id === s.activeThreadId);
      const nextThreadId = targetThread?.id ?? s.activeThreadId;
      resolvedThreadId = nextThreadId;
      if (targetThread) {
        const prov = targetThread.config.provider;
        if (isTauriRuntime() && !(prov in s.remoteModelsByProvider) && !s.syncingProviders[prov]) {
          targetProvToSync = prov;
        }
        if (!autoScrollToolId) {
          for (const m of targetThread.messages) {
            const awaiting = m.toolCalls?.find((tc) => tc.status === "awaiting-approval");
            if (awaiting) {
              autoScrollToolId = awaiting.id;
              break;
            }
          }
        }
      }
      const nextSwarmId =
        targetThread?.swarmId && s.swarmSessions.some((sw) => sw.id === targetThread.swarmId)
          ? targetThread.swarmId
          : s.activeSwarmId;
      let agentActivity = s.agentActivity;
      if (nextThreadId in agentActivity.threadUnseen) {
        const nextThreadUnseen = { ...agentActivity.threadUnseen };
        delete nextThreadUnseen[nextThreadId];
        agentActivity = { ...agentActivity, threadUnseen: nextThreadUnseen };
      }
      const nextChips = s.attachedChipsByThread[nextThreadId] ?? [];
      if (s.shellMode === "harness") {
        return {
          activeThreadId: nextThreadId,
          activeSwarmId: nextSwarmId,
          attachedChips: nextChips,
          activeRunId: s.activeRunIdsByThread[nextThreadId] ?? null,
          compactingThreadId: s.compactingThreads[nextThreadId] ? nextThreadId : null,
          agentActivity,
          harnessPeekOpen: false,
          pendingCloseConfirm: null,
          symbolOutlineOpen: false,
          newFilePromptOpen: false,
        };
      }
      return {
        activeThreadId: nextThreadId,
        activeSwarmId: nextSwarmId,
        attachedChips: nextChips,
        activeRunId: s.activeRunIdsByThread[nextThreadId] ?? null,
        compactingThreadId: s.compactingThreads[nextThreadId] ? nextThreadId : null,
        agentActivity,
        rightOpen: true,
        ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      };
    });
    if (autoScrollToolId) {
      get().requestScrollToToolCall(autoScrollToolId);
    }
    if (targetProvToSync) {
      void get().syncProviderModels(targetProvToSync);
    }
    persistCurrentWorkspaceUiSnapshot(get());
  },

  focusNextAwaitingApproval: () => {
    const st = get();
    const awaitingList: Array<{ threadId: string; toolCallId: string }> = [];
    for (const t of st.threads) {
      for (const m of t.messages) {
        for (const tc of m.toolCalls ?? []) {
          if (tc.status === "awaiting-approval") {
            awaitingList.push({ threadId: t.id, toolCallId: tc.id });
            break;
          }
        }
        if (awaitingList.some((x) => x.threadId === t.id)) break;
      }
    }
    if (awaitingList.length === 0) return false;
    const curIdx = awaitingList.findIndex((x) => x.threadId === st.activeThreadId);
    const stageHidden = st.shellMode === "harness" ? st.harnessPeekOpen : !st.rightOpen;
    const pick =
      curIdx >= 0 && !stageHidden && awaitingList.length > 1
        ? awaitingList[(curIdx + 1) % awaitingList.length]
        : awaitingList[curIdx >= 0 ? curIdx : 0];
    get().focusAgentStage({ threadId: pick.threadId, scrollToToolCallId: pick.toolCallId });
    return true;
  },

  drainPendingPersist: async () => {
    let attempts = 0;
    while (persistPromise && attempts < 6) {
      attempts += 1;
      try {
        await persistPromise;
      } catch {
        break;
      }
    }
  },

  refreshWorkspaceCatalog: async () => {
    const seq = ++catalogRefreshSeq;
    try {
      const list = await ipc.listWorkspaceSnapshots();
      if (catalogRefreshSeq !== seq) {
        return get().workspaceCatalog;
      }
      const hidden = loadHiddenWorkspaces();
      const visibleSnapshots = list.filter(
        (w) => !hidden.some((h) => pathsEqualCrossPlatform(h, w.workspaceRoot))
      );
      set((s) => {
        const merged = mergeWorkspacePaths(
          s.registeredWorkspaces,
          [
            ...(s.workspaceRoot ? [s.workspaceRoot] : []),
            ...visibleSnapshots
              .filter((w) => w.existsOnDisk !== false)
              .map((w) => w.workspaceRoot),
          ]
        );
        if (merged.length !== s.registeredWorkspaces.length) {
          saveRegisteredWorkspaces(merged);
        }
        return {
          workspaceCatalog: visibleSnapshots,
          registeredWorkspaces: merged,
        };
      });
      return visibleSnapshots;
    } catch {
      return get().workspaceCatalog;
    }
  },

  addWorkspaceFolders: async (folders, opts) => {
    const cleanFolders: string[] = [];
    const missingFolders: string[] = [];
    for (const raw of folders) {
      const trimmed = raw.trim();
      if (!trimmed) continue;
      if (isTauriRuntime()) {
        const check = await ipc.checkWorkspaceDir(trimmed);
        if (!check.exists) {
          missingFolders.push(trimmed);
          continue;
        }
      }
      unhideWorkspacePath(trimmed);
      if (!cleanFolders.some((p) => pathsEqualCrossPlatform(p, trimmed))) {
        cleanFolders.push(trimmed);
      }
    }
    if (missingFolders.length > 0) {
      get().pushToast(
        "error",
        `Skipped ${missingFolders.length} missing folder${missingFolders.length === 1 ? "" : "s"} not found on disk`
      );
    }
    if (cleanFolders.length === 0) return;

    const merged = mergeWorkspacePaths(get().registeredWorkspaces, cleanFolders);
    saveRegisteredWorkspaces(merged);
    set({ registeredWorkspaces: merged });

    if (cleanFolders.length > 1) {
      get().pushToast(
        "success",
        `Added ${cleanFolders.length} workspace folders to your Workspaces list`
      );
      get().announce(`Added ${cleanFolders.length} workspace folders`);
    }

    if (opts?.switchToFirst !== false) {
      await get().openWorkspace(cleanFolders[0]);
    }
    void get().refreshWorkspaceCatalog();
  },

  removeWorkspaceFromList: async (root, opts) => {
    const trimmed = root.trim();
    if (!trimmed) return false;
    const st = get();
    const isCurrent = Boolean(st.workspaceRoot && pathsEqualCrossPlatform(st.workspaceRoot, trimmed));
    if (isCurrent && !opts?.force) {
      const dirtyEditors = st.openTabs.filter((t) => t.kind === "editor" && t.dirty);
      if (dirtyEditors.length > 0) {
        get().pushToast(
          "info",
          `Save or discard ${dirtyEditors.length} unsaved editor file${dirtyEditors.length === 1 ? "" : "s"} before removing ${pathBasename(trimmed)}`
        );
        return false;
      }
    }
    const nextRegistered = st.registeredWorkspaces.filter(
      (p) => !pathsEqualCrossPlatform(p, trimmed)
    );
    saveRegisteredWorkspaces(nextRegistered);
    if (!opts?.deleteSnapshot) {
      hideWorkspacePath(trimmed);
    }

    // Unconditionally stop running background processes scoped inside the removed workspace
    // for BOTH active (`isCurrent`) and inactive workspace removals (including backend listBgProcesses check).
    const stoppedBgIds = new Set<string>();
    for (const p of st.bgProcesses) {
      if (
        p.status === "running" &&
        p.cwd &&
        (pathsEqualCrossPlatform(p.cwd, trimmed) ||
          Boolean(resolvePathWithinWorkspace(trimmed, isCurrent ? st.canonicalWorkspaceRoot : null, p.cwd)))
      ) {
        stoppedBgIds.add(p.id);
        ipc.stopBgProcess(p.id).catch(() => {});
      }
    }
    if (!isCurrent && isTauriRuntime()) {
      void ipc
        .listBgProcesses(trimmed)
        .then((list) => {
          for (const p of list) {
            if (p.status === "running" && !stoppedBgIds.has(p.id)) {
              ipc.stopBgProcess(p.id).catch(() => {});
            }
          }
        })
        .catch(() => {});
    }
    let removeEpoch: number | null = null;
    if (isCurrent) {
      workspaceLifecycleSeq += 1;
      removeEpoch = workspaceLifecycleSeq;
      blackboardSeq += 1;
      activeBatchRevertToken = 0;
      scopeRulesSeq += 1;
      clearPendingStreamDeltas();
      clearAllEditorDraftTimers();
      get().stopAllRuns();
      recentlyStoppedRuns.clear();
      const prevThreadIds = get().threads.map((t) => t.id);
      if (prevThreadIds.length > 0) {
        ipc.cleanupThreadRuntimeState(prevThreadIds).catch(() => {});
      }
      await ipc.dropAllAndDisableIntercept().catch(() => {});
      await ipc.setActiveProxyWorkspace(null).catch(() => {});
      await ipc.updateProxyScopeRules([], { workspaceRoot: null, seq: scopeRulesSeq }).catch(() => {});
      set({
        registeredWorkspaces: nextRegistered,
        hydratedWorkspaceRoot: null,
        proxyIntercepting: false,
        interceptQueue: [],
      });
    } else {
      set({ registeredWorkspaces: nextRegistered });
    }

    await get().drainPendingPersist();

    if (opts?.deleteSnapshot) {
      try {
        await ipc.deleteWorkspaceSnapshot(trimmed);
      } catch (e) {
        hideWorkspacePath(trimmed);
        get().pushToast("error", `Could not remove saved history: ${String(e)}`);
      }
      clearWorkspaceRecentFiles(trimmed);
      clearWorkspaceBookmarks(trimmed);
      clearWorkspaceSastBaseline(trimmed);
      clearWorkspaceAuditReviews(trimmed);
      clearWorkspaceUiState(trimmed);
      clearWorkspaceTerminalSnippets(trimmed);
      unhideWorkspacePath(trimmed);
    }

    if (isCurrent && removeEpoch !== null && workspaceLifecycleSeq !== removeEpoch) {
      void get().refreshWorkspaceCatalog();
      return false;
    }

    if (isCurrent || !pathsEqualCrossPlatform(get().workspaceRoot, trimmed)) {
      set((s) => ({
        workspaceCatalog: s.workspaceCatalog.filter(
          (w) => !pathsEqualCrossPlatform(w.workspaceRoot, trimmed)
        ),
      }));
    }

    if (isCurrent) {
      const fallbackCandidates: string[] = [];
      const pushFallback = (raw: string | undefined) => {
        const clean = raw?.trim();
        if (!clean || pathsEqualCrossPlatform(clean, trimmed)) return;
        if (fallbackCandidates.some((existing) => pathsEqualCrossPlatform(existing, clean))) return;
        fallbackCandidates.push(clean);
      };
      for (const p of nextRegistered) pushFallback(p);
      for (const w of get().workspaceCatalog) {
        if (w.existsOnDisk !== false) pushFallback(w.workspaceRoot);
      }

      let openedFallback = false;
      for (const cand of fallbackCandidates) {
        if (removeEpoch !== null && workspaceLifecycleSeq !== removeEpoch) {
          void get().refreshWorkspaceCatalog();
          return false;
        }
        // Pre-verify directory existence BEFORE calling `openWorkspace` so a missing fallback
        // candidate never increments `workspaceLifecycleSeq` and aborts remaining valid candidates.
        if (isTauriRuntime()) {
          const check = await ipc.checkWorkspaceDir(cand).catch(() => ({ exists: false, canonicalPath: null }));
          if (removeEpoch !== null && workspaceLifecycleSeq !== removeEpoch) {
            void get().refreshWorkspaceCatalog();
            return false;
          }
          if (!check.exists) continue;
        }
        const beforeAttemptEpoch = workspaceLifecycleSeq;
        const ok = await get().openWorkspace(cand, { force: true });
        if (ok) {
          openedFallback = true;
          break;
        }
        // If `openWorkspace` failed cleanly on our own attempt without another external switch,
        // keep our loop epoch synchronized so subsequent fallback candidates can still be tried.
        if (removeEpoch !== null && workspaceLifecycleSeq === beforeAttemptEpoch + 1) {
          removeEpoch = workspaceLifecycleSeq;
        }
      }
      if (!openedFallback) {
        if (removeEpoch !== null && workspaceLifecycleSeq !== removeEpoch) {
          void get().refreshWorkspaceCatalog();
          return false;
        }
        // Stop running workspace background processes, active scanners & HTTP batch jobs when leaving the final workspace
        const runningBg = get().bgProcesses.filter((p) => p.status === "running");
        for (const p of runningBg) {
          ipc.stopBgProcess(p.id).catch(() => {});
        }
        ipc.cancelActiveScanners().catch(() => {});
        ipc.cancelHttpBatch().catch(() => {});
        ipc.setActiveProxyWorkspace(null).catch(() => {});
        saveLastActiveWorkspace("");
        workspaceFileIndexCache = null;
        memoriesSeq += 1;
        sastFullScanSeq += 1;
        sastFileRefreshSeq.clear();
        checkpointsRefreshSeq += 1;
        dagSyncSeq += 1;
        findingIdHighWater = 0;
        activeDispatchSeqByThread.clear();
        cancelledPendingSeqByThread.clear();
        lifecycleCancelSeqByThread.clear();
        activeTurnRecoveryByThread.clear();
        lastFatalCompactionErrorByThread.clear();
        activeSynthesisRunIdBySwarm.clear();
        deferredAutoSynthSwarms.clear();
        reloadSeqByTab.clear();
        clearAllEditorDraftTimers();
        persistPending = false;
        const defaultCfg = createDefaultAgentConfig(get().settings);
        const preferred = pickPreferredReadyModel(
          get().remoteModelsByProvider[defaultCfg.provider],
          get().settings.defaultModelByProvider?.[defaultCfg.provider]
        );
        const freshCfg = preferred
          ? applyDiscoveredModelToConfig(defaultCfg, preferred, true)
          : defaultCfg;
        const freshThread: AgentThread = {
          id: generateClientId("thread"),
          title: "Workspace Session",
          createdAt: new Date().toISOString(),
          config: freshCfg,
          contextTokens: 0,
          maxContextTokens: preferred?.contextLength || 131072,
          maxOutputTokens: preferred?.maxOutputTokens || undefined,
          messages: [],
        };
        set((s) => ({
          workspaceRoot: "",
          canonicalWorkspaceRoot: null,
          hydratedWorkspaceRoot: null,
          mountedFolders: [],
          engagementName: "No Active Workspace",
          gitSummary: { isRepo: false, branch: "", files: [], ahead: 0, behind: 0 },
          openTabs: [],
          activeTabId: null,
          splitTabId: null,
          focusedEditorPane: "primary",
          pendingCloseConfirm: null,
          closedTabsHistory: [],
          editorNavHistory: createEmptyEditorNavState(),
          activeEditorSelection: null,
          pendingJump: null,
          pendingEditorInsert: null,
          pendingEditorAction: null,
          pendingTerminalPaste: null,
          pendingDecoderSeed: null,
  pendingGraphRoute: null,
          composerDraftSeed: null,
          newFilePromptOpen: false,
          symbolOutlineOpen: false,
          pendingSettingsSection: null,
          pendingProblemsSeverity: null,
          pendingProblemsQuery: null,
          pendingPreCommitGuardScan: false,
          revertingCheckpoints: false,
          checkpoints: [],
          sastDiagnostics: [],
          scannerRows: [],
          sbomInventory: null,
          auditRadarBatches: [],
          auditRadarHasScanned: false,
          expandedTimelineKeys: {},
          scrollToToolCallRequest: null,
          terminalSnapshots: {},
          repeaterDraft: { method: "GET", url: "", headersText: "", body: "" },
          repeaterTabs: [
            { id: "rep-1", label: "Req #1", method: "GET", url: "", headersText: "", body: "", response: null },
          ],
          activeRepeaterTabId: "rep-1",
          repeaterNextSeq: 2,
          workspaceMemories: [],
          blackboardEntries: [],
          sqliteCorruptColumns: [],
          turnCheckpointsByThread: {},
          findingAgentUpdatedAt: {},
          scannerRunning: false,
          activeScannerRun: null,
          lastScannerResult: null,
          sastScanRunning: false,
          web3ScanRunning: false,
          auditRadarRunning: false,
          lyberWorkflowRunning: false,
          lyberWorkflowResult: null,
          lyberWorkflowError: null,
          repeaterSending: false,
          fuzzRunning: false,
          fuzzResults: [],
          fuzzStatusMsg: null,
          bgProcesses: [],
          selectedBgProcessId: null,
          auditLogs: [],
          compareBaseHttpId: null,
          agentActivity: EMPTY_AGENT_ACTIVITY,
          harnessPeekOpen: false,
          threads: [freshThread],
          activeThreadId: freshThread.id,
          swarmSessions: [],
          activeSwarmId: null,
          intentNodes: [],
          findings: [],
          scopeRules: [],
          httpRecords: [],
          interceptQueue: [],
          attachedChips: [],
          attachedChipsByThread: {},
          activeRunId: null,
          activeRunIdsByThread: {},
          runStartedAtByThread: {},
          queuedPromptsByThread: {},
          queuedPromptItemsByThread: {},
          pendingEditorDrafts: [],
          compactingThreadId: null,
          compactingThreads: {},
          recentFilesVersion: s.recentFilesVersion + 1,
          bookmarksVersion: s.bookmarksVersion + 1,
        }));
      }
    }

    get().pushToast("info", `Removed ${pathBasename(trimmed)} from Workspaces (files on disk untouched)`);
    get().announce(`Removed ${pathBasename(trimmed)} from Workspaces`);
    void get().refreshWorkspaceCatalog();
    return true;
  },

  openWorkspace: async (root, opts) => {
    const runPostSwitchAction = (action?: "open-swarm" | "open-explorer" | "open-scope") => {
      if (!action) return;
      if (action === "open-swarm") {
        get().openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
          subtitle: "Multi-Lane Harness & DAG",
        });
      } else if (action === "open-explorer") {
        if (get().shellMode === "harness") {
          get().setShellMode("ide");
        }
        get().setActiveView("explorer");
        get().setLeftOpen(true);
      } else if (action === "open-scope") {
        if (get().shellMode === "harness") {
          get().openSettingsAtSection("safety");
        } else {
          get().setActiveView("engagement");
          get().setLeftOpen(true);
        }
      }
    };
    const prev = get().workspaceRoot;
    const sameWorkspace = Boolean(prev && pathsEqualCrossPlatform(prev, root));
    const alreadyHydrated =
      sameWorkspace &&
      Boolean(get().hydratedWorkspaceRoot && pathsEqualCrossPlatform(get().hydratedWorkspaceRoot!, root));
    if (alreadyHydrated) {
      if (opts?.createNewThread) {
        get().createNewThread();
      } else if (opts?.targetThreadId && get().threads.some((t) => t.id === opts.targetThreadId)) {
        get().focusAgentStage({ threadId: opts.targetThreadId });
      }
      runPostSwitchAction(opts?.postSwitchAction);
      return true;
    }
    if (prev && !sameWorkspace && !opts?.force) {
      const curState = get();
      const dirtyEditors = curState.openTabs.filter((t) => t.kind === "editor" && t.dirty);
      const activeRunCount =
        Object.keys(curState.activeRunIdsByThread).length +
        Object.keys(curState.compactingThreads).length +
        curState.swarmSessions.filter(
          (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
        ).length;
      const heldInterceptCount = curState.interceptQueue.length;
      const activeScannerCount = countActiveWorkspaceScans(curState);
      const fuzzRunning = curState.fuzzRunning;
      const runningBgCount = curState.bgProcesses.filter((p) => p.status === "running").length;
      const proxyRunning = curState.proxyRunning;
      if (
        dirtyEditors.length > 0 ||
        activeRunCount > 0 ||
        heldInterceptCount > 0 ||
        activeScannerCount > 0 ||
        fuzzRunning ||
        runningBgCount > 0
      ) {
        set((s) => ({
          ...(dirtyEditors.length > 0 ? { activeTabId: dirtyEditors[0].id } : {}),
          pendingCloseConfirm: {
            mode: "switch-workspace",
            tabIds: dirtyEditors.map((t) => t.id),
            targetWorkspaceRoot: root,
            targetThreadId: opts?.targetThreadId,
            createNewThread: opts?.createNewThread,
            postSwitchAction: opts?.postSwitchAction,
            activeRunCount,
            heldInterceptCount,
            activeScannerCount,
            fuzzRunning,
            runningBgCount,
            proxyRunning,
          },
          ...(s.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
        }));
        return false;
      }
    }
    if (prev && !sameWorkspace) {
      persistCurrentWorkspaceUiSnapshot(get());
    }
    const openEpoch = ++workspaceLifecycleSeq;
    let resolvedCanonicalRoot: string | null = null;
    if (isTauriRuntime()) {
      const dirCheck = await ipc.checkWorkspaceDir(root);
      if (workspaceLifecycleSeq !== openEpoch) return false;
      if (!dirCheck.exists) {
        get().pushToast("error", `Workspace folder not found on disk: ${pathBasename(root) || root}`);
        void get().refreshWorkspaceCatalog();
        return false;
      }
      resolvedCanonicalRoot = dirCheck.canonicalPath;
    }
    unhideWorkspacePath(root);
    saveLastActiveWorkspace(root);
    clearAllEditorDraftTimers();
    const nextReg = mergeWorkspacePaths(get().registeredWorkspaces, [root]);
    if (nextReg.length !== get().registeredWorkspaces.length) {
      saveRegisteredWorkspaces(nextReg);
      set({ registeredWorkspaces: nextReg });
    }
    recentlyStoppedRuns.clear();
    blackboardSeq += 1;
    memoriesSeq += 1;
    activeBatchRevertToken = 0;
    workspaceFileIndexCache = null;
    const prevThreadIds = !sameWorkspace ? get().threads.map((t) => t.id) : [];
    // Persist outgoing Workspace A BEFORE switching active proxy workspace to B so A never drops edits!
    if (
      prev &&
      !sameWorkspace &&
      get().hydratedWorkspaceRoot &&
      pathsEqualCrossPlatform(get().hydratedWorkspaceRoot!, prev)
    ) {
      await get().persistToSqlite();
      if (workspaceLifecycleSeq !== openEpoch) return false;
    }
    if (!sameWorkspace) {
      suppressPeerSyncDepth += 1;
      try {
        clearPendingStreamDeltas();
        editorNavReplaySeq += 1;
        get().stopAllRuns();
        recentlyStoppedRuns.clear();
        ipc.cancelActiveScanners().catch(() => {});
        ipc.cancelHttpBatch().catch(() => {});
        // Lock proxy scope to fail-closed & drop held intercepts BEFORE switching proxy workspace
        // so traffic from Workspace A can never leak under Workspace B's rules during transition.
        // Skip dropping on initial cold boot (`!prev`) so live held intercepts survive reload.
        scopeRulesSeq += 1;
        if (prev && (get().proxyRunning || get().proxyIntercepting || get().interceptQueue.length > 0)) {
          interceptRefreshSeq += 1;
          await ipc.dropAllAndDisableIntercept().catch(() => {});
          set({ proxyIntercepting: false, interceptQueue: [] });
        }
        const transitionScopeRules: ScopeRule[] =
          prev && get().proxyRunning
            ? [
                {
                  id: "__ws-transition-deny__",
                  mode: "deny",
                  pattern: "*",
                  enabled: true,
                  note: "Temporary fail-closed guard during workspace transition",
                },
              ]
            : [];
        await ipc
          .updateProxyScopeRules(transitionScopeRules, { workspaceRoot: null, seq: scopeRulesSeq })
          .catch(() => {});
        await ipc.setActiveProxyWorkspace(root).catch(() => {});
        dagSyncSeq += 1;
        findingIdHighWater = 0;
        activeDispatchSeqByThread.clear();
        cancelledPendingSeqByThread.clear();
        lifecycleCancelSeqByThread.clear();
        activeTurnRecoveryByThread.clear();
        lastFatalCompactionErrorByThread.clear();
        activeSynthesisRunIdBySwarm.clear();
        deferredAutoSynthSwarms.clear();
        reloadSeqByTab.clear();
        sastFullScanSeq += 1;
        sastFileRefreshSeq.clear();
        checkpointsRefreshSeq += 1;
        dagSyncSeq += 1;
        findingIdHighWater = 0;
        if (prevThreadIds.length > 0) {
          ipc.cleanupThreadRuntimeState(prevThreadIds).catch(() => {});
        }
      } finally {
        suppressPeerSyncDepth = Math.max(0, suppressPeerSyncDepth - 1);
      }
    }
    if (workspaceLifecycleSeq !== openEpoch) return false;
    if (!sameWorkspace) {
      const defaultCfg = createDefaultAgentConfig(get().settings);
      const preferred = pickPreferredReadyModel(
        get().remoteModelsByProvider[defaultCfg.provider],
        get().settings.defaultModelByProvider?.[defaultCfg.provider]
      );
      const baseCfg = preferred
        ? applyDiscoveredModelToConfig(defaultCfg, preferred, true)
        : defaultCfg;
      const freshThread: AgentThread = {
        id: `thread-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        title: `${pathBasename(root)} Session`,
        createdAt: new Date().toISOString(),
        config: baseCfg,
        contextTokens: 0,
        maxContextTokens: preferred?.contextLength || 131072,
        maxOutputTokens: preferred?.maxOutputTokens || undefined,
        compactionCount: 0,
        messages: [],
      };
      scopeRulesSeq += 1;
      persistPending = false;
      set({
        workspaceRoot: root,
        canonicalWorkspaceRoot: resolvedCanonicalRoot,
        hydratedWorkspaceRoot: null,
        mountedFolders: [],
        engagementName: `${pathBasename(root)} Assessment`,
        gitSummary: { isRepo: false, branch: "", files: [], ahead: 0, behind: 0 },
        checkpoints: [],
        bgProcesses: [],
        selectedBgProcessId: null,
        commandPaletteOpen: false,
        commandPaletteSeed: "",
        pendingSettingsSection: null,
        terminalSnapshots: {},
        activeRunId: null,
        activeRunIdsByThread: {},
        runStartedAtByThread: {},
        queuedPromptsByThread: {},
        queuedPromptItemsByThread: {},
        pendingEditorDrafts: [],
        compactingThreadId: null,
        compactingThreads: {},
        revertingCheckpoints: false,
        swarmSessions: [],
        activeSwarmId: null,
        scopeRules: [],
        findings: [],
        sastDiagnostics: [],
        sastLastScannedAt: null,
        scannerRows: [],
        sbomInventory: null,
        auditRadarBatches: [],
        auditRadarHasScanned: false,
        agentActivity: EMPTY_AGENT_ACTIVITY,
        expandedTimelineKeys: {},
        scrollToToolCallRequest: null,
        intentNodes: [],
        compareBaseHttpId: null,
        httpRecords: [],
        selectedHttpRecordId: null,
        sharedHttpqlFilter: "",
        pendingToolRunsFilter: null,
        interceptQueue: [],
        auditLogs: [],
        threads: [freshThread],
        activeThreadId: freshThread.id,
        attachedChips: [],
        attachedChipsByThread: {},
        openTabs: [
          {
            id: "special:graph",
            kind: "graph",
            title: "Agent Swarm & DAG",
            subtitle: "Multi-Lane Harness & DAG",
          },
          {
            id: "special:repeater",
            kind: "repeater",
            title: "HTTP Repeater & Decoder",
            subtitle: "Scope-Brokered",
          },
        ],
        activeTabId: "special:graph",
        splitTabId: null,
        focusedEditorPane: "primary",
        newFilePromptOpen: false,
        symbolOutlineOpen: false,
        activeEditorSelection: null,
        pendingJump: null,
        pendingEditorInsert: null,
        pendingEditorAction: null,
        pendingTerminalPaste: null,
        pendingDecoderSeed: null,
  pendingGraphRoute: null,
        composerDraftSeed: null,
        closedTabsHistory: [],
        editorNavHistory: createEmptyEditorNavState(),
        pendingCloseConfirm: null,
        pendingProblemsSeverity: null,
        pendingProblemsQuery: null,
        pendingPreCommitGuardScan: false,
        repeaterDraft: {
          method: "GET",
          url: "",
          headersText: "",
          body: "",
        },
        repeaterTabs: [
          {
            id: "rep-1",
            label: "Req #1",
            method: "GET",
            url: "",
            headersText: "",
            body: "",
            response: null,
          },
        ],
        activeRepeaterTabId: "rep-1",
        repeaterNextSeq: 2,
        workspaceMemories: [],
        blackboardEntries: [],
        sqliteCorruptColumns: [],
        turnCheckpointsByThread: {},
        findingAgentUpdatedAt: {},
        scannerRunning: false,
        activeScannerRun: null,
        lastScannerResult: null,
        sastScanRunning: false,
        web3ScanRunning: false,
        auditRadarRunning: false,
        lyberWorkflowRunning: false,
        lyberWorkflowResult: null,
        lyberWorkflowError: null,
        repeaterSending: false,
        fuzzRunning: false,
        fuzzResults: [],
        fuzzStatusMsg: null,
        harnessPeekOpen: false,
        recentFilesVersion: get().recentFilesVersion + 1,
      });
      await ipc
        .updateProxyScopeRules(WORKSPACE_TRANSITION_DENY_RULES, { workspaceRoot: root, seq: scopeRulesSeq })
        .catch(() => {});
    } else {
      set((s) => ({
        workspaceRoot: root,
        canonicalWorkspaceRoot: resolvedCanonicalRoot,
        hydratedWorkspaceRoot: null,
        mountedFolders: [],
        activeEditorSelection: null,
        pendingEditorAction: null,
        composerDraftSeed: null,
        pendingProblemsSeverity: null,
        pendingProblemsQuery: null,
        revertingCheckpoints: false,
        queuedPromptsByThread: {},
        queuedPromptItemsByThread: {},
        pendingEditorDrafts: [],
        workspaceMemories: [],
        blackboardEntries: [],
        sqliteCorruptColumns: [],
        turnCheckpointsByThread: {},
        findingAgentUpdatedAt: {},
        scannerRunning: false,
        activeScannerRun: null,
        lastScannerResult: null,
        sastScanRunning: false,
        web3ScanRunning: false,
        auditRadarRunning: false,
        lyberWorkflowRunning: false,
        lyberWorkflowResult: null,
        lyberWorkflowError: null,
        repeaterSending: false,
        fuzzRunning: false,
        fuzzResults: [],
        fuzzStatusMsg: null,
        harnessPeekOpen: false,
        recentFilesVersion: s.recentFilesVersion + 1,
      }));
    }
    if (workspaceLifecycleSeq !== openEpoch) return false;
    await get().hydrateFromSqlite(root);
    if (workspaceLifecycleSeq !== openEpoch) return false;
    const savedUi = loadWorkspaceUiState(root);
    if (savedUi) {
      set((s) => {
        const restoreTid =
          !opts?.createNewThread &&
          !opts?.targetThreadId &&
          savedUi.activeThreadId &&
          s.threads.some((t) => t.id === savedUi.activeThreadId)
            ? savedUi.activeThreadId
            : null;
        const restoreThread = restoreTid ? s.threads.find((t) => t.id === restoreTid) : null;
        const validThreadIds = new Set(s.threads.map((t) => t.id));
        const restoredChipsMap: Record<string, ContextChip[]> = { ...s.attachedChipsByThread };
        if (savedUi.attachedChipsByThread && typeof savedUi.attachedChipsByThread === "object") {
          for (const [tid, list] of Object.entries(savedUi.attachedChipsByThread)) {
            if (validThreadIds.has(tid) && Array.isArray(list) && list.length > 0 && !(tid in restoredChipsMap)) {
              restoredChipsMap[tid] = list;
            }
          }
        }
        const finalTid = restoreTid ?? s.activeThreadId;
        const restoredRepeaterTabs: RepeaterTabItem[] | null =
          Array.isArray(savedUi.repeaterTabs) && savedUi.repeaterTabs.length > 0
            ? savedUi.repeaterTabs.slice(0, 12).map((rt, idx) => ({
                id: rt.id || `rep-${idx + 1}`,
                label: rt.label || `Req #${idx + 1}`,
                method: rt.method || "GET",
                url: rt.url || "",
                headersText: rt.headersText || "",
                body: rt.body || "",
                response: null,
                ...(rt.enforceScope !== undefined ? { enforceScope: rt.enforceScope } : {}),
                ...(rt.followRedirects !== undefined ? { followRedirects: rt.followRedirects } : {}),
                ...(rt.preserveRawPath !== undefined ? { preserveRawPath: rt.preserveRawPath } : {}),
                ...(rt.http1Only !== undefined ? { http1Only: rt.http1Only } : {}),
              }))
            : null;
        const activeRep =
          restoredRepeaterTabs?.find((rt) => rt.id === savedUi.activeRepeaterTabId) ??
          restoredRepeaterTabs?.[0] ??
          null;
        return {
          ...(savedUi.activeView ? { activeView: savedUi.activeView } : {}),
          ...(savedUi.activeBottomTab ? { activeBottomTab: savedUi.activeBottomTab } : {}),
          ...(savedUi.harnessInspectorTab ? { harnessInspectorTab: savedUi.harnessInspectorTab } : {}),
          ...(typeof savedUi.sharedHttpqlFilter === "string"
            ? { sharedHttpqlFilter: savedUi.sharedHttpqlFilter }
            : {}),
          ...(restoredRepeaterTabs && activeRep
            ? {
                repeaterTabs: restoredRepeaterTabs,
                activeRepeaterTabId: activeRep.id,
                repeaterNextSeq: restoredRepeaterTabs.length + 1,
                repeaterDraft: {
                  method: activeRep.method,
                  url: activeRep.url,
                  headersText: activeRep.headersText,
                  body: activeRep.body,
                },
              }
            : {}),
          attachedChipsByThread: restoredChipsMap,
          attachedChips: restoredChipsMap[finalTid] ?? [],
          ...(restoreTid
            ? {
                activeThreadId: restoreTid,
                activeRunId: s.activeRunIdsByThread[restoreTid] ?? null,
                compactingThreadId: s.compactingThreads[restoreTid] ? restoreTid : null,
                ...(restoreThread?.swarmId &&
                s.swarmSessions.some((sw) => sw.id === restoreThread.swarmId)
                  ? { activeSwarmId: restoreThread.swarmId }
                  : {}),
              }
            : {}),
        };
      });
      // Re-open persisted editor/special tabs + pinned & split layout asynchronously in the background
      // so switching workspaces in Pure Harness never slams Peek Sheet open or clobbers postSwitchAction tabs.
      if (Array.isArray(savedUi.openTabRefs) && savedUi.openTabRefs.length > 0) {
        const refs = savedUi.openTabRefs.slice(0, 16);
        const savedActId = savedUi.activeTabId ?? null;
        const savedSplId = savedUi.splitTabId ?? null;
        const hasPostSwitchAction = Boolean(opts?.postSwitchAction);
        void (async () => {
          const restoredIds = new Set<string>();
          for (const ref of refs) {
            if (workspaceLifecycleSeq !== openEpoch || get().workspaceRoot !== root) return;
            if (ref.kind === "editor" && ref.filePath) {
              try {
                const text = await ipc.readFileText(ref.filePath);
                if (workspaceLifecycleSeq !== openEpoch || get().workspaceRoot !== root) return;
                get().openFileTab(ref.filePath, text, { skipNavHistory: true, background: true });
                const found = get().openTabs.find(
                  (t) => t.kind === "editor" && t.filePath && pathsEqualCrossPlatform(t.filePath, ref.filePath!)
                );
                if (found) {
                  restoredIds.add(found.id);
                  if (ref.pinned && !found.pinned) get().togglePinTab(found.id);
                }
              } catch {
                // File was deleted on disk — gracefully skip
              }
            } else if (ref.kind === "telemetry") {
              get().openSpecialTab(
                "telemetry",
                ref.id,
                ref.title,
                {
                  subtitle: ref.subtitle,
                  pinned: ref.pinned,
                },
                { background: true }
              );
              restoredIds.add(ref.id);
            }
          }
          if (workspaceLifecycleSeq !== openEpoch || get().workspaceRoot !== root) return;
          set((s) => {
            const ids = new Set(s.openTabs.map((t) => t.id));
            const preserveCurrentActive =
              hasPostSwitchAction || (Boolean(s.activeTabId) && !restoredIds.has(s.activeTabId!));
            const nextAct = preserveCurrentActive
              ? s.activeTabId
              : savedActId && ids.has(savedActId)
                ? savedActId
                : s.activeTabId;
            const nextSpl =
              savedSplId && savedSplId !== nextAct && ids.has(savedSplId) ? savedSplId : s.splitTabId;
            return {
              activeTabId: nextAct,
              splitTabId: nextSpl,
              focusedEditorPane: nextSpl ? s.focusedEditorPane : ("primary" as const),
            };
          });
        })();
      }
    }
    if (opts?.createNewThread) {
      const curAfter = get();
      const curActive = curAfter.threads.find((t) => t.id === curAfter.activeThreadId);
      const alreadyFreshEmpty =
        curAfter.threads.length === 1 && Boolean(curActive && curActive.messages.length === 0);
      if (!alreadyFreshEmpty) {
        get().createNewThread();
      }
    } else if (opts?.targetThreadId && get().threads.some((t) => t.id === opts.targetThreadId)) {
      get().focusAgentStage({ threadId: opts.targetThreadId });
    }
    runPostSwitchAction(opts?.postSwitchAction);
    void get().refreshGitSummary();
    void get().refreshCheckpoints();
    void get().refreshTurnCheckpoints();
    void get().refreshWorkspaceCatalog();
    return true;
  },
  setGitSummary: (gitSummary) => set({ gitSummary }),

  openFileTab: (rawFilePath, content, opts) => {
    if (!opts?.skipNavHistory) {
      editorNavReplaySeq += 1;
    }
    const st = get();
    const filePath = normalizeWorkspaceFilePath(st, rawFilePath);
    const id = `file:${filePath}`;
    const name = pathBasename(filePath);
    const existing = findOpenEditorTab(st.openTabs, filePath);
    if (existing) {
      const resolvedPath = existing.filePath ?? filePath;
      if (st.workspaceRoot) {
        recordWorkspaceRecentFile(st.workspaceRoot, resolvedPath);
      }
      if (existing.id === st.activeTabId) {
        if (opts?.background) return;
        set((s) => ({
          focusedEditorPane: "primary",
          harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
          recentFilesVersion: s.workspaceRoot ? s.recentFilesVersion + 1 : s.recentFilesVersion,
        }));
        return;
      }
      if (opts?.background) return;
      set((s) => {
        let nav = s.editorNavHistory;
        if (!opts?.skipNavHistory) {
          const curTab = s.openTabs.find((t) => t.id === s.activeTabId && t.kind === "editor" && t.filePath);
          if (curTab?.filePath && !pathsEqualCrossPlatform(curTab.filePath, resolvedPath)) {
            nav = pushEditorNavEntry(nav, {
              filePath: curTab.filePath,
              line: s.cursorLine || 1,
              column: s.cursorCol || 1,
            });
          }
          nav = pushEditorNavEntry(nav, {
            filePath: resolvedPath,
            line: lastRecordedLineForFile(nav, resolvedPath),
            column: 1,
          });
        }
        return {
          activeTabId: existing.id,
          focusedEditorPane: "primary",
          harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
          editorNavHistory: nav,
          recentFilesVersion: s.workspaceRoot ? s.recentFilesVersion + 1 : s.recentFilesVersion,
        };
      });
      return;
    }
    if (st.workspaceRoot) {
      recordWorkspaceRecentFile(st.workspaceRoot, filePath);
    }
    const tab: WorkbenchTab = {
      id,
      kind: "editor",
      title: name,
      subtitle: filePath,
      filePath,
      language: detectEditorLanguage(filePath),
      content,
      savedContent: content,
      dirty: false,
    };
    set((s) => {
      let nav = s.editorNavHistory;
      if (!opts?.skipNavHistory) {
        const curTab = s.openTabs.find((t) => t.id === s.activeTabId && t.kind === "editor" && t.filePath);
        if (curTab?.filePath && !pathsEqualCrossPlatform(curTab.filePath, filePath)) {
          nav = pushEditorNavEntry(nav, {
            filePath: curTab.filePath,
            line: s.cursorLine || 1,
            column: s.cursorCol || 1,
          });
        }
        nav = pushEditorNavEntry(nav, {
          filePath,
          line: lastRecordedLineForFile(nav, filePath),
          column: 1,
        });
      }
      return {
        openTabs: [...s.openTabs, tab],
        activeTabId: opts?.background ? (s.activeTabId ?? id) : id,
        focusedEditorPane: opts?.background ? s.focusedEditorPane : "primary",
        harnessPeekOpen: opts?.background
          ? s.harnessPeekOpen
          : s.shellMode === "harness"
            ? true
            : s.harnessPeekOpen,
        editorNavHistory: nav,
        recentFilesVersion: s.workspaceRoot ? s.recentFilesVersion + 1 : s.recentFilesVersion,
      };
    });
  },

  openFileAtLine: async (rawFilePath, lineNumber, column = 1, opts) => {
    const seq = ++editorNavReplaySeq;
    const startEpoch = workspaceLifecycleSeq;
    const departureState = get();
    const startRoot = departureState.workspaceRoot;
    const filePath = normalizeWorkspaceFilePath(departureState, rawFilePath);
    const departureTab = departureState.openTabs.find(
      (t) => t.id === departureState.activeTabId && t.kind === "editor" && t.filePath
    );
    const departureLoc = departureTab?.filePath
      ? {
          filePath: departureTab.filePath,
          line: departureState.cursorLine || 1,
          column: departureState.cursorCol || 1,
        }
      : null;

    const existing = findOpenEditorTab(departureState.openTabs, filePath);
    if (IMAGE_FILE_EXT_RE.test(filePath)) {
      const existingImg = departureState.openTabs.find(
        (t) => t.kind === "image" && t.filePath && pathsEqualCrossPlatform(t.filePath, filePath)
      );
      if (existingImg) {
        set((s) => ({
          activeTabId: existingImg.id,
          focusedEditorPane: "primary",
          harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
        }));
        return true;
      }
      try {
        const dataUrl = await ipc.readWorkspaceImageDataUrl(startRoot, filePath);
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return false;
        }
        const tabId = `image:${filePath}`;
        const rel = startRoot ? relativeToRoot(startRoot, filePath) : filePath;
        set((s) => {
          const already = s.openTabs.find((t) => t.id === tabId);
          const nextTab: WorkbenchTab = {
            id: tabId,
            kind: "image",
            title: pathBasename(filePath),
            subtitle: rel,
            filePath,
            imageDataUrl: dataUrl,
          };
          return {
            openTabs: already
              ? s.openTabs.map((t) => (t.id === tabId ? nextTab : t))
              : [...s.openTabs, nextTab],
            activeTabId: tabId,
            focusedEditorPane: "primary",
            harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
          };
        });
        return true;
      } catch (e) {
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return false;
        }
        const msg = e instanceof Error ? e.message : String(e);
        if (/not found|no such file|enoent|does not exist|os error 2|os error 3/i.test(msg)) {
          get().pruneRecentFile(filePath);
        }
        get().pushToast("error", `Failed opening image ${pathBasename(filePath)}: ${msg}`);
        return false;
      }
    }
    let targetFilePath = existing?.filePath ?? filePath;
    let targetPane: "primary" | "split" = "primary";
    if (!existing) {
      try {
        const content = await ipc.readFileText(filePath);
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return false;
        }
        get().openFileTab(filePath, content, { skipNavHistory: true });
        targetFilePath = findOpenEditorTab(get().openTabs, filePath)?.filePath ?? filePath;
      } catch (e) {
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return false;
        }
        const msg = e instanceof Error ? e.message : String(e);
        if (/not found|no such file|enoent|does not exist|os error 2|os error 3/i.test(msg)) {
          get().pruneRecentFile(filePath);
        }
        get().pushToast("error", `Failed to open ${pathBasename(filePath)}: ${msg}`);
        return false;
      }
    } else {
      const curForSplit = get();
      const keepInSplit =
        opts?.pane === "split" &&
        curForSplit.splitTabId === existing.id &&
        curForSplit.activeTabId !== existing.id;
      if (keepInSplit) {
        targetPane = "split";
        set((s) => ({
          focusedEditorPane: "split",
          harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
        }));
      } else {
        set((s) => ({
          activeTabId: existing.id,
          focusedEditorPane: "primary",
          harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
        }));
      }
    }
    const safeLine = Math.max(1, Math.floor(lineNumber || 1));
    const safeCol = Math.max(1, Math.floor(column || 1));
    set((s) => {
      let nav = s.editorNavHistory;
      if (!opts?.skipNavHistory) {
        if (departureLoc) {
          nav = pushEditorNavEntry(nav, departureLoc);
        }
        nav = pushEditorNavEntry(nav, {
          filePath: targetFilePath,
          line: safeLine,
          column: safeCol,
        });
      }
      return {
        editorNavHistory: nav,
        pendingJump: {
          filePath: targetFilePath,
          lineNumber: safeLine,
          column: safeCol,
          pane: targetPane,
          nonce: Date.now(),
        },
      };
    });
    return true;
  },

  recordEditorNavigation: (filePath, line = 1, column = 1) =>
    set((s) => ({
      editorNavHistory: pushEditorNavEntry(s.editorNavHistory, { filePath, line, column }),
    })),

  navigateEditorBack: async () => {
    const seq = ++editorNavReplaySeq;
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    let nav = get().editorNavHistory;
    // If at stack tip and operator moved away from tip location, record current location before stepping back
    if (nav.index >= 0 && nav.index === nav.entries.length - 1) {
      const st = get();
      const curTab = st.openTabs.find((t) => t.id === st.activeTabId && t.kind === "editor" && t.filePath);
      if (curTab?.filePath) {
        nav = pushEditorNavEntry(nav, {
          filePath: curTab.filePath,
          line: st.cursorLine || 1,
          column: st.cursorCol || 1,
        });
      }
    }
    const { state: nextNav, target } = stepEditorNavBack(nav);
    if (!target) return;
    set({ editorNavHistory: nextNav });
    const existing = findOpenEditorTab(get().openTabs, target.filePath);
    if (!existing) {
      try {
        const content = await ipc.readFileText(target.filePath);
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return;
        }
        get().openFileTab(target.filePath, content, { skipNavHistory: true });
      } catch {
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return;
        }
        set((s) => ({
          editorNavHistory: pruneEditorNavForDeletedFile(s.editorNavHistory, target.filePath, false),
        }));
        get().pushToast("info", `Removed missing file from navigation history: ${target.label}`);
        return;
      }
    } else {
      set((s) => ({
        activeTabId: existing.id,
        focusedEditorPane: "primary",
        harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
      }));
    }
    if (
      editorNavReplaySeq !== seq ||
      workspaceLifecycleSeq !== startEpoch ||
      get().workspaceRoot !== startRoot
    ) {
      return;
    }
    const resolved = findOpenEditorTab(get().openTabs, target.filePath)?.filePath ?? target.filePath;
    set({
      pendingJump: {
        filePath: resolved,
        lineNumber: target.line,
        column: target.column ?? 1,
        nonce: Date.now(),
      },
    });
    get().announce(`Navigated back to ${formatEditorNavLabel(target)}`, "verbose");
  },

  navigateEditorForward: async () => {
    const seq = ++editorNavReplaySeq;
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    const { state: nextNav, target } = stepEditorNavForward(get().editorNavHistory);
    if (!target) return;
    set({ editorNavHistory: nextNav });
    const existing = findOpenEditorTab(get().openTabs, target.filePath);
    if (!existing) {
      try {
        const content = await ipc.readFileText(target.filePath);
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return;
        }
        get().openFileTab(target.filePath, content, { skipNavHistory: true });
      } catch {
        if (
          editorNavReplaySeq !== seq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot
        ) {
          return;
        }
        set((s) => ({
          editorNavHistory: pruneEditorNavForDeletedFile(s.editorNavHistory, target.filePath, false),
        }));
        get().pushToast("info", `Removed missing file from navigation history: ${target.label}`);
        return;
      }
    } else {
      set((s) => ({
        activeTabId: existing.id,
        focusedEditorPane: "primary",
        harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
      }));
    }
    if (
      editorNavReplaySeq !== seq ||
      workspaceLifecycleSeq !== startEpoch ||
      get().workspaceRoot !== startRoot
    ) {
      return;
    }
    const resolved = findOpenEditorTab(get().openTabs, target.filePath)?.filePath ?? target.filePath;
    set({
      pendingJump: {
        filePath: resolved,
        lineNumber: target.line,
        column: target.column ?? 1,
        nonce: Date.now(),
      },
    });
    get().announce(`Navigated forward to ${formatEditorNavLabel(target)}`, "verbose");
  },

  openWorkspaceFileRef: async (rawPath, lineNumber, column) => {
    let clean = rawPath.trim();
    let parsedLine = lineNumber;
    let parsedCol = column;
    // Parse trailing `:line(:col)?` or `#L<line>(?:C<col>)?` suffixes cleanly while preserving Windows drive prefixes (C:\...)
    const hashLineMatch = /^(.*?)#L(\d+)(?:C(\d+))?$/i.exec(clean);
    if (hashLineMatch && hashLineMatch[1]) {
      clean = hashLineMatch[1].trim();
      if (parsedLine === undefined) parsedLine = Number(hashLineMatch[2]);
      if (parsedCol === undefined && hashLineMatch[3]) parsedCol = Number(hashLineMatch[3]);
    } else {
      const colonLineMatch = /^(.*?):(\d+)(?::(\d+))?$/.exec(clean);
      if (colonLineMatch && colonLineMatch[1] && !/^[A-Za-z]$/.test(colonLineMatch[1])) {
        clean = colonLineMatch[1].trim();
        if (parsedLine === undefined) parsedLine = Number(colonLineMatch[2]);
        if (parsedCol === undefined && colonLineMatch[3]) parsedCol = Number(colonLineMatch[3]);
      }
    }
    const st = get();
    const root = st.workspaceRoot;
    if (!clean || !root) {
      st.pushToast("info", "Open a workspace folder before jumping to referenced files");
      return false;
    }
    const seq = ++editorNavReplaySeq;
    const startEpoch = workspaceLifecycleSeq;
    const departureTab = st.openTabs.find(
      (t) => t.id === st.activeTabId && t.kind === "editor" && t.filePath
    );
    const departureLoc = departureTab?.filePath
      ? { filePath: departureTab.filePath, line: st.cursorLine || 1, column: st.cursorCol || 1 }
      : null;

    const line = Math.max(1, Math.floor(parsedLine || 1));
    const col = Math.max(1, Math.floor(parsedCol || 1));
    const isBareName = !clean.includes("/") && !clean.includes("\\");

    // 1. Direct confined resolution inside workspaceRoot, canonicalWorkspaceRoot, OR mounted external folders
    const direct = resolvePathWithinWorkspaceOrMounts(
      root,
      st.canonicalWorkspaceRoot,
      st.mountedFolders,
      clean
    );
    if (direct) {
      if (IMAGE_FILE_EXT_RE.test(direct)) {
        const existingImg = st.openTabs.find(
          (t) => t.kind === "image" && t.filePath && pathsEqualCrossPlatform(t.filePath, direct)
        );
        if (existingImg || !isBareName) {
          return get().openFileAtLine(existingImg?.filePath ?? direct, line, col);
        }
        // Also support bare image filenames located directly at workspace root before scanning subdirs
        if (isTauriRuntime()) {
          try {
            const dataUrl = await ipc.readWorkspaceImageDataUrl(root, direct);
            if (
              editorNavReplaySeq !== seq ||
              workspaceLifecycleSeq !== startEpoch ||
              get().workspaceRoot !== root
            ) {
              return false;
            }
            if (dataUrl) {
              return get().openFileAtLine(direct, line, col);
            }
          } catch {
            // Fall through to workspace index lookup
          }
        }
      } else {
        const existing = findOpenEditorTab(st.openTabs, direct);
        if (existing) {
          return get().openFileAtLine(existing.filePath ?? direct, line, col);
        }
        try {
          const content = await ipc.readFileText(direct);
          if (
            editorNavReplaySeq !== seq ||
            workspaceLifecycleSeq !== startEpoch ||
            get().workspaceRoot !== root
          ) {
            return false;
          }
          get().openFileTab(direct, content, { skipNavHistory: true });
          const opened = findOpenEditorTab(get().openTabs, direct);
          const resolvedDirect = opened?.filePath ?? direct;
          set((s) => {
            let nav = s.editorNavHistory;
            if (departureLoc) nav = pushEditorNavEntry(nav, departureLoc);
            nav = pushEditorNavEntry(nav, { filePath: resolvedDirect, line, column: col });
            return {
              editorNavHistory: nav,
              pendingJump: {
                filePath: resolvedDirect,
                lineNumber: line,
                column: col,
                nonce: Date.now(),
              },
            };
          });
          return true;
        } catch (readErr) {
          if (
            editorNavReplaySeq !== seq ||
            workspaceLifecycleSeq !== startEpoch ||
            get().workspaceRoot !== root
          ) {
            return false;
          }
          const errStr = String(readErr ?? "");
          const isNotFound = /no such file|not found|enoent|os error 2/i.test(errStr);
          // If the file DOES exist but cannot be opened as UTF-8 text (binary, >2MB, directory, permission), report honestly!
          if (!isNotFound) {
            get().pushToast(
              "warning",
              `Cannot open "${clean}": ${errStr.replace(/^Error:\s*/i, "").slice(0, 160)}`
            );
            return false;
          }
          // If bare filename doesn't sit at workspace root, fall through to workspace lookup
          if (!isBareName) {
            get().pushToast("info", `File "${clean}" not found inside active workspace`);
            return false;
          }
        }
      }
    }

    // 2. Bare-filename lookup (open tabs first, then cached workspace file index)
    if (isBareName) {
      const lower = clean.toLowerCase();
      const tabMatch =
        st.openTabs.find(
          (t) => (t.kind === "editor" || t.kind === "image") && t.filePath && t.title === clean
        ) ??
        st.openTabs.find(
          (t) =>
            (t.kind === "editor" || t.kind === "image") &&
            t.filePath &&
            t.title.toLowerCase() === lower
        );
      if (tabMatch?.filePath) {
        return get().openFileAtLine(tabMatch.filePath, line, col);
      }
      try {
        const now = Date.now();
        let files: string[];
        if (
          workspaceFileIndexCache &&
          workspaceFileIndexCache.root === root &&
          workspaceFileIndexCache.nonce === st.explorerRefreshNonce &&
          now - workspaceFileIndexCache.fetchedAt < 15_000
        ) {
          files = workspaceFileIndexCache.files;
        } else {
          files = await ipc.listWorkspaceFiles(root, 2500);
          if (
            editorNavReplaySeq !== seq ||
            workspaceLifecycleSeq !== startEpoch ||
            get().workspaceRoot !== root
          ) {
            return false;
          }
          workspaceFileIndexCache = { root, nonce: get().explorerRefreshNonce, fetchedAt: Date.now(), files };
        }
        const matched =
          files.find((fp) => pathBasename(fp) === clean) ??
          files.find((fp) => pathBasename(fp).toLowerCase() === lower);
        if (matched) {
          const curSt = get();
          const safe = resolvePathWithinWorkspaceOrMounts(
            root,
            curSt.canonicalWorkspaceRoot,
            curSt.mountedFolders,
            matched
          );
          if (safe) {
            return get().openFileAtLine(safe, line, col);
          }
        }
      } catch {
        // ignore index lookup failure
      }
    }

    if (
      editorNavReplaySeq !== seq ||
      workspaceLifecycleSeq !== startEpoch ||
      get().workspaceRoot !== root
    ) {
      return false;
    }
    get().pushToast("info", `Could not locate "${clean}" inside the active workspace`);
    return false;
  },

  setSelectedHttpRecordId: (selectedHttpRecordId) => set({ selectedHttpRecordId }),

  setSharedHttpqlFilter: (sharedHttpqlFilter) => {
    set({ sharedHttpqlFilter });
    persistCurrentWorkspaceUiSnapshot(get());
  },

  setPendingToolRunsFilter: (pendingToolRunsFilter) => set({ pendingToolRunsFilter }),

  removeHttpRecord: (id) => {
    set((s) => {
      const remaining = s.httpRecords.filter((r) => r.id !== id);
      const nextSelected =
        s.selectedHttpRecordId === id ? (remaining[0]?.id ?? null) : s.selectedHttpRecordId;
      return {
        httpRecords: remaining,
        selectedHttpRecordId: nextSelected,
        compareBaseHttpId: s.compareBaseHttpId === id ? null : s.compareBaseHttpId,
      };
    });
    void get().persistToSqlite();
  },

  clearHttpRecords: () => {
    const ws = get().workspaceRoot;
    if (ws && isTauriRuntime()) {
      void ipc.clearLiveProxyCaptures(ws).catch(() => {});
    }
    set((s) => {
      const nextTabs = s.openTabs.filter(
        (t) => !(t.kind === "diff" && t.filePath?.startsWith("http-compare-"))
      );
      const openIds = new Set(nextTabs.map((t) => t.id));
      const nextActive = s.activeTabId && openIds.has(s.activeTabId) ? s.activeTabId : (nextTabs[0]?.id ?? null);
      const nextSplit = s.splitTabId && openIds.has(s.splitTabId) ? s.splitTabId : null;
      const nextByThread = pruneChipsMap(s.attachedChipsByThread, (c) => c.kind === "http");
      return {
        httpRecords: [],
        selectedHttpRecordId: null,
        compareBaseHttpId: null,
        openTabs: nextTabs,
        activeTabId: nextActive,
        splitTabId: nextSplit,
        focusedEditorPane: nextSplit ? s.focusedEditorPane : "primary",
        agentActivity: pruneTouchedTabs(s.agentActivity, nextTabs),
        attachedChipsByThread: nextByThread,
        attachedChips: nextByThread[s.activeThreadId] ?? [],
        ...normalizePeekOpen(s, nextTabs, s.pendingCloseConfirm),
      };
    });
    void get().persistToSqlite();
    get().pushToast("info", "Cleared session HTTP capture buffer");
  },

  clearAuditLogs: () => {
    set({ auditLogs: [] });
    get().pushToast("info", "Cleared agent & scope audit log buffer");
  },

  clearPendingJump: () => set({ pendingJump: null }),
  requestEditorInsert: (code) => {
    const st = get();
    const active = st.openTabs.find((t) => t.id === st.activeTabId);
    if (!active || active.kind !== "editor") {
      st.pushToast("info", "Open a code file tab first to insert snippet");
      return;
    }
    set({
      pendingEditorInsert: { code, nonce: Date.now() },
      ...(st.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
    });
  },
  clearEditorInsert: () => set({ pendingEditorInsert: null }),
  requestEditorAction: (action) => {
    const st = get();
    const primary = st.openTabs.find((t) => t.id === st.activeTabId);
    const splitTarget =
      primary?.kind === "editor" && st.splitTabId && st.focusedEditorPane === "split"
        ? st.openTabs.find((t) => t.id === st.splitTabId && t.kind === "editor") ?? null
        : null;
    const isSplitTarget = Boolean(splitTarget);
    const targetTab = splitTarget ?? primary;
    const isProblemAction =
      action === "nextProblem" || action === "prevProblem" || action === "toggleProblemPeek";
    if (isProblemAction) {
      if (!st.workspaceRoot) {
        st.pushToast("info", "Open a workspace folder first to inspect workspace problems");
        st.announce("No open workspace for problem navigation");
        return;
      }
      if (st.shellMode === "harness" && st.openTabs.length === 0) {
        st.openProblemsWithSeverity("all");
        return;
      }
      set({
        pendingEditorAction: {
          action,
          tabId: targetTab?.id ?? "",
          pane: isSplitTarget ? "split" : "primary",
          nonce: Date.now() + Math.random(),
        },
        ...(st.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
      });
      return;
    }
    if (!targetTab || targetTab.kind !== "editor") {
      const isSymbolLookup = action === "goToDefinition" || action === "peekReferences";
      const isBlame = action === "toggleGitBlame";
      const isGitChange =
        action === "nextGitChange" || action === "prevGitChange" || action === "toggleGitHunkPeek";
      st.pushToast(
        "info",
        isGitChange
          ? "Open a file inside a Git repository first to inspect Git changes"
          : isBlame
            ? "Open a tracked Git file first to inspect inline Git Blame"
            : isSymbolLookup
              ? "Open a code file first to look up symbol definitions and references"
              : "Open a code or text file to fold code regions"
      );
      st.announce(
        isGitChange
          ? "No active editor tab for Git change navigation"
          : isBlame
            ? "No active editor tab for Git Blame"
            : isSymbolLookup
              ? "No active editor tab for symbol lookup"
              : "No active editor tab to fold"
      );
      return;
    }
    set({
      pendingEditorAction: {
        action,
        tabId: targetTab.id,
        pane: isSplitTarget ? "split" : "primary",
        nonce: Date.now() + Math.random(),
      },
      ...(st.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
    });
  },
  clearEditorAction: () => set({ pendingEditorAction: null }),
  requestTerminalPaste: (text) => {
    if (get().shellMode === "harness") {
      try {
        localStorage.setItem(SHELL_MODE_KEY, "ide");
      } catch {
        // ignore storage failure
      }
    }
    set((s) => ({
      bottomOpen: true,
      activeBottomTab: "terminal",
      pendingTerminalPaste: { text, nonce: Date.now() },
      ...(s.shellMode === "harness"
        ? { shellMode: "ide" as const, harnessPeekOpen: false, rightOpen: true }
        : {}),
      ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
    }));
  },
  clearTerminalPaste: () => set({ pendingTerminalPaste: null }),
  sendToDecoder: (text, op) => {
    set({ pendingDecoderSeed: { text, op, nonce: Date.now() + Math.random() } });
    get().openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder");
  },
  clearPendingDecoderSeed: () => set({ pendingDecoderSeed: null }),
  requestGraphRoute: (route) =>
    set({ pendingGraphRoute: { ...route, nonce: Date.now() + Math.random() } }),
  clearPendingGraphRoute: () => set({ pendingGraphRoute: null }),
  seedComposerDraft: (text, threadId) =>
    set((s) => ({
      composerDraftSeed: {
        threadId: threadId ?? s.activeThreadId,
        text,
        nonce: Date.now() + Math.random(),
      },
      ...(s.shellMode === "harness"
        ? {
            harnessPeekOpen: false,
            pendingCloseConfirm: null,
            symbolOutlineOpen: false,
            newFilePromptOpen: false,
          }
        : { rightOpen: true, newFilePromptOpen: false }),
    })),
  clearComposerDraftSeed: () => set({ composerDraftSeed: null }),
  bumpExplorerRefresh: () => set((s) => ({ explorerRefreshNonce: s.explorerRefreshNonce + 1 })),
  requestPreCommitGuardScan: () => set({ pendingPreCommitGuardScan: true }),
  clearPreCommitGuardScan: () => set({ pendingPreCommitGuardScan: false }),

  closeOtherTabs: (keepId) => {
    const stBefore = get();
    const toCloseBefore = getCloseOthersCandidates(stBefore.openTabs, keepId);
    for (const t of toCloseBefore) {
      if (t.kind === "editor" && t.dirty && t.filePath) {
        clearEditorDraftTimerAndRow(stBefore.workspaceRoot, t.filePath);
      }
    }
    set((s) => {
      const toClose = getCloseOthersCandidates(s.openTabs, keepId);
      if (toClose.length === 0) return s;
      const closeIds = new Set(toClose.map((t) => t.id));
      const remaining = s.openTabs.filter((t) => !closeIds.has(t.id));
      const closedEditors = toClose
        .filter((t) => t.kind === "editor" && t.filePath)
        .map((t) => ({ filePath: t.filePath!, title: t.title }));
      const nextHist = [
        ...closedEditors.reverse(),
        ...s.closedTabsHistory.filter((h) => !closedEditors.some((c) => c.filePath === h.filePath)),
      ].slice(0, 15);
      const nextSplitId = s.splitTabId && !closeIds.has(s.splitTabId) ? s.splitTabId : null;
      const keepSel =
        s.activeEditorSelection &&
        remaining.some(
          (t) =>
            t.kind === "editor" &&
            t.filePath &&
            pathsEqualCrossPlatform(t.filePath, s.activeEditorSelection!.filePath)
        );
      return {
        openTabs: remaining,
        activeTabId: keepId,
        splitTabId: nextSplitId,
        focusedEditorPane: nextSplitId ? s.focusedEditorPane : "primary",
        activeEditorSelection: keepSel ? s.activeEditorSelection : null,
        closedTabsHistory: nextHist,
        pendingCloseConfirm: null,
        agentActivity: pruneTouchedTabs(s.agentActivity, remaining),
      };
    });
  },

  closeAllTabs: () => {
    const st = get();
    const unpinned = st.openTabs.filter((t) => !t.pinned);
    if (unpinned.length === 0) return;
    const dirtyEditors = unpinned.filter((t) => t.kind === "editor" && t.dirty);
    if (dirtyEditors.length > 0) {
      set({
        activeTabId: dirtyEditors[0].id,
        pendingCloseConfirm: {
          mode: "all",
          tabIds: dirtyEditors.map((t) => t.id),
        },
        ...(st.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
      });
      return;
    }
    const closeIds = new Set(unpinned.map((t) => t.id));
    set((s) => {
      const remaining = s.openTabs.filter((t) => !closeIds.has(t.id));
      const closedEditors = unpinned
        .filter((t) => t.kind === "editor" && t.filePath)
        .map((t) => ({ filePath: t.filePath!, title: t.title }));
      const nextHist = [
        ...closedEditors.reverse(),
        ...s.closedTabsHistory.filter((h) => !closedEditors.some((c) => c.filePath === h.filePath)),
      ].slice(0, 15);
      const nextActive =
        s.activeTabId && !closeIds.has(s.activeTabId) ? s.activeTabId : (remaining[0]?.id ?? null);
      const nextSplit = s.splitTabId && !closeIds.has(s.splitTabId) ? s.splitTabId : null;
      return {
        openTabs: remaining,
        activeTabId: nextActive,
        splitTabId: nextSplit,
        focusedEditorPane: nextSplit ? s.focusedEditorPane : "primary",
        activeEditorSelection: null,
        closedTabsHistory: nextHist,
        pendingCloseConfirm: null,
        agentActivity: pruneTouchedTabs(s.agentActivity, remaining),
        ...normalizePeekOpen(s, remaining, null),
      };
    });
    persistCurrentWorkspaceUiSnapshot(get());
  },

  closeTabsToRight: (anchorId) => {
    const stBefore = get();
    const toCloseBefore = getCloseToRightCandidates(stBefore.openTabs, anchorId);
    for (const t of toCloseBefore) {
      if (t.kind === "editor" && t.dirty && t.filePath) {
        clearEditorDraftTimerAndRow(stBefore.workspaceRoot, t.filePath);
      }
    }
    set((s) => {
      const toClose = getCloseToRightCandidates(s.openTabs, anchorId);
      if (toClose.length === 0) return s;
      const closeIds = new Set(toClose.map((t) => t.id));
      const kept = s.openTabs.filter((t) => !closeIds.has(t.id));
      const closedEditors = toClose
        .filter((t) => t.kind === "editor" && t.filePath)
        .map((t) => ({ filePath: t.filePath!, title: t.title }));
      const nextHist = [
        ...closedEditors.reverse(),
        ...s.closedTabsHistory.filter((h) => !closedEditors.some((c) => c.filePath === h.filePath)),
      ].slice(0, 15);
      const keptIds = new Set(kept.map((t) => t.id));
      const nextSplitId = s.splitTabId && keptIds.has(s.splitTabId) ? s.splitTabId : null;
      const keepSel =
        s.activeEditorSelection &&
        kept.some(
          (t) =>
            t.kind === "editor" &&
            t.filePath &&
            pathsEqualCrossPlatform(t.filePath, s.activeEditorSelection!.filePath)
        );
      return {
        openTabs: kept,
        activeTabId: s.activeTabId && keptIds.has(s.activeTabId) ? s.activeTabId : anchorId,
        splitTabId: nextSplitId,
        focusedEditorPane: nextSplitId ? s.focusedEditorPane : "primary",
        activeEditorSelection: keepSel ? s.activeEditorSelection : null,
        closedTabsHistory: nextHist,
        pendingCloseConfirm: null,
        agentActivity: pruneTouchedTabs(s.agentActivity, kept),
      };
    });
  },

  closeSavedTabs: () =>
    set((s) => {
      const toClose = getCloseSavedCandidates(s.openTabs);
      if (toClose.length === 0) return s;
      const closeIds = new Set(toClose.map((t) => t.id));
      const remaining = s.openTabs.filter((t) => !closeIds.has(t.id));
      const remainingIds = new Set(remaining.map((t) => t.id));
      const closedEditors = toClose
        .filter((t) => t.kind === "editor" && t.filePath)
        .map((t) => ({ filePath: t.filePath!, title: t.title }));
      const nextHist = [
        ...closedEditors.reverse(),
        ...s.closedTabsHistory.filter((h) => !closedEditors.some((c) => c.filePath === h.filePath)),
      ].slice(0, 15);
      const nextActive = s.activeTabId && remainingIds.has(s.activeTabId)
        ? s.activeTabId
        : remaining[0]?.id ?? null;
      const nextSplitId = s.splitTabId && remainingIds.has(s.splitTabId) ? s.splitTabId : null;
      const nextPending = prunePendingCloseConfirm(s.pendingCloseConfirm, remaining);
      const keepSel =
        s.activeEditorSelection &&
        remaining.some(
          (t) =>
            t.kind === "editor" &&
            t.filePath &&
            pathsEqualCrossPlatform(t.filePath, s.activeEditorSelection!.filePath)
        );
      return {
        openTabs: remaining,
        activeTabId: nextActive,
        splitTabId: nextSplitId,
        focusedEditorPane: nextSplitId ? s.focusedEditorPane : "primary",
        activeEditorSelection: keepSel ? s.activeEditorSelection : null,
        closedTabsHistory: nextHist,
        pendingCloseConfirm: nextPending,
        agentActivity: pruneTouchedTabs(s.agentActivity, remaining),
        ...normalizePeekOpen(s, remaining, nextPending),
      };
    }),

  requestCloseTab: (id) => {
    const st = get();
    const tab = st.openTabs.find((t) => t.id === id);
    if (!tab) return;
    if (tab.kind === "editor" && tab.dirty) {
      set({
        activeTabId: id,
        pendingCloseConfirm: { mode: "single", tabIds: [id] },
        ...(st.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
      });
      return;
    }
    st.closeTab(id);
  },

  requestCloseOtherTabs: (keepId) => {
    const st = get();
    const candidates = getCloseOthersCandidates(st.openTabs, keepId);
    if (candidates.length === 0) return;
    const dirtyOthers = candidates.filter((t) => t.kind === "editor" && t.dirty);
    if (dirtyOthers.length > 0) {
      set({
        pendingCloseConfirm: {
          mode: "others",
          tabIds: dirtyOthers.map((t) => t.id),
          keepId,
        },
        ...(st.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
      });
      return;
    }
    st.closeOtherTabs(keepId);
  },

  requestCloseTabsToRight: (anchorId) => {
    const st = get();
    const candidates = getCloseToRightCandidates(st.openTabs, anchorId);
    if (candidates.length === 0) return;
    const dirtyRight = candidates.filter((t) => t.kind === "editor" && t.dirty);
    if (dirtyRight.length > 0) {
      set({
        pendingCloseConfirm: {
          mode: "to-right",
          tabIds: dirtyRight.map((t) => t.id),
          keepId: anchorId,
        },
        ...(st.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
      });
      return;
    }
    st.closeTabsToRight(anchorId);
  },

  cancelPendingClose: () => {
    confirmCloseCancelled = true;
    set((s) => {
      const mode = s.pendingCloseConfirm?.mode;
      const shouldCollapsePeek =
        s.shellMode === "harness" &&
        Boolean(s.pendingCloseConfirm) &&
        (s.openTabs.length === 0 || mode === "switch-workspace" || mode === "quit-app");
      return {
        pendingCloseConfirm: null,
        ...(shouldCollapsePeek ? { harnessPeekOpen: false } : {}),
      };
    });
  },

  resolvePendingInterceptsAndContinue: async (action) => {
    const queue = [...get().interceptQueue];
    const resolvedIds = new Set(queue.map((item) => item.id));
    for (const item of queue) {
      await ipc
        .resolveProxyIntercept(item.id, { action })
        .catch(() => {});
    }
    set((s) => {
      const remainingQueue = s.interceptQueue.filter((item) => !resolvedIds.has(item.id));
      const updatedPending = s.pendingCloseConfirm
        ? prunePendingCloseConfirm(
            s.pendingCloseConfirm.mode === "switch-workspace" ||
              s.pendingCloseConfirm.mode === "quit-app"
              ? { ...s.pendingCloseConfirm, heldInterceptCount: remainingQueue.length }
              : s.pendingCloseConfirm,
            s.openTabs
          )
        : null;
      return {
        interceptQueue: remainingQueue,
        pendingCloseConfirm: updatedPending,
        ...normalizePeekOpen(s, s.openTabs, updatedPending),
      };
    });
    get().pushToast(
      "info",
      `${action === "forward" ? "Forwarded" : "Dropped"} ${queue.length} held intercept${queue.length === 1 ? "" : "s"}`
    );
  },

  confirmPendingClose: async (saveFirst) => {
    if (confirmCloseInFlight) return;
    const pending = get().pendingCloseConfirm;
    if (!pending) return;
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    confirmCloseInFlight = true;
    confirmCloseCancelled = false;

    const getDynamicTargetDirtyIds = () => {
      if (pending.mode === "switch-workspace" || pending.mode === "quit-app") {
        return get()
          .openTabs.filter((t) => t.kind === "editor" && t.dirty)
          .map((t) => t.id);
      }
      if (pending.mode === "others" && pending.keepId) {
        return getCloseOthersCandidates(get().openTabs, pending.keepId)
          .filter((t) => t.kind === "editor" && t.dirty)
          .map((t) => t.id);
      }
      if (pending.mode === "to-right" && pending.keepId) {
        return getCloseToRightCandidates(get().openTabs, pending.keepId)
          .filter((t) => t.kind === "editor" && t.dirty)
          .map((t) => t.id);
      }
      if (pending.mode === "all") {
        return get()
          .openTabs.filter((t) => !t.pinned && t.kind === "editor" && t.dirty)
          .map((t) => t.id);
      }
      return pending.tabIds
        .map((id) => get().openTabs.find((t) => t.id === id))
        .filter((t): t is WorkbenchTab => !!t && t.kind === "editor" && !!t.dirty)
        .map((t) => t.id);
    };

    try {
      if (saveFirst) {
        // Compute target dirty tabs dynamically so tabs dirtied while banner was open are also saved
        const targetTabIds = getDynamicTargetDirtyIds();

        let savedCount = 0;
        for (const tabId of targetTabIds) {
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
          const tab = get().openTabs.find((t) => t.id === tabId);
          if (!tab || tab.kind !== "editor" || !tab.filePath || !tab.dirty) continue;
          if (tab.externalDiskContent !== undefined) {
            set({ activeTabId: tab.id });
            get().pushToast(
              "warning",
              `Resolve external disk conflict on ${tab.title} before saving and closing.`
            );
            return;
          }
          try {
            const snapshot = tab.content ?? "";
            if (isTauriRuntime() && tab.savedContent !== undefined) {
              try {
                const diskNow = await ipc.readFileText(tab.filePath);
                if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
                if (diskNow !== tab.savedContent && diskNow !== snapshot) {
                  set((s) => ({
                    activeTabId: tab.id,
                    openTabs: s.openTabs.map((t) =>
                      t.id === tab.id ? { ...t, externalDiskContent: diskNow, deletedOnDisk: false } : t
                    ),
                  }));
                  get().pushToast(
                    "warning",
                    `${tab.title} changed on disk before save — review conflict banner before closing.`
                  );
                  return;
                }
              } catch {
                // File may have been deleted or newly created; proceed or surface write error
              }
            }
            const roMount = isPathInReadOnlyMount(get(), tab.filePath);
            if (roMount) {
              get().pushToast(
                "warning",
                `${tab.title} is inside read-only mount "${pathBasename(roMount.path) || roMount.path}". Re-mount as read_write to save edits.`
              );
              return;
            }
            const expectedSha =
              isTauriRuntime() && tab.savedContent !== undefined
                ? await computeTextSha256Hex(tab.savedContent)
                : null;
            try {
              await ipc.writeFileText(tab.filePath, snapshot, expectedSha, startRoot);
            } catch (writeErr) {
              if (String(writeErr).includes("CONFLICT_MODIFIED_ON_DISK")) {
                const diskLatest = await ipc.readFileText(tab.filePath).catch(() => "");
                if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
                set((s) => ({
                  openTabs: s.openTabs.map((t) =>
                    t.id === tab.id ? { ...t, externalDiskContent: diskLatest, deletedOnDisk: false } : t
                  ),
                }));
                get().pushToast(
                  "warning",
                  `${tab.title} changed on disk during save — review conflict banner before closing.`
                );
                return;
              }
              throw writeErr;
            }
            if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
            get().markTabSaved(tab.id, snapshot);
            void get().refreshFileSastDiagnostics(tab.filePath);
            savedCount += 1;
          } catch (e) {
            if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
              get().pushToast("error", `Save failed for ${tab.title}: ${String(e)}`);
            }
            return;
          }
        }

        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;

        // Re-verify none of the target tabs received new keystrokes while async disk writes were in flight
        const stillDirtyIds = getDynamicTargetDirtyIds();

        if (stillDirtyIds.length > 0) {
          set({ pendingCloseConfirm: { ...pending, tabIds: stillDirtyIds } });
          get().pushToast(
            "info",
            "New edits were made while saving — review and confirm again before closing."
          );
          return;
        }

        if (savedCount > 0) {
          get().pushToast(
            "success",
            `Saved ${savedCount} file${savedCount === 1 ? "" : "s"} before closing`
          );
        }
      }

      if (
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== startRoot ||
        confirmCloseCancelled
      ) {
        return;
      }
      set({ pendingCloseConfirm: null });
      if (pending.mode === "quit-app") {
        if (!saveFirst) {
          await get().discardOpenDirtyTabDrafts();
        }
        get().stopAllRuns();
        ipc.cancelActiveScanners().catch(() => {});
        ipc.cancelHttpBatch().catch(() => {});
        await Promise.race([
          get().persistToSqlite().catch(() => false),
          new Promise((resolve) => setTimeout(resolve, 6000)),
        ]);
        await ipc.confirmAppQuit();
      } else if (pending.mode === "switch-workspace" && pending.targetWorkspaceRoot) {
        if (!saveFirst) {
          await get().discardOpenDirtyTabDrafts();
        }
        await get().openWorkspace(pending.targetWorkspaceRoot, {
          force: true,
          targetThreadId: pending.targetThreadId,
          createNewThread: pending.createNewThread,
          postSwitchAction: pending.postSwitchAction,
        });
      } else if (pending.mode === "others" && pending.keepId) {
        get().closeOtherTabs(pending.keepId);
      } else if (pending.mode === "to-right" && pending.keepId) {
        get().closeTabsToRight(pending.keepId);
      } else if (pending.mode === "all") {
        // Close all unpinned tabs now that dirty ones have been saved or explicitly discarded
        const stNow = get();
        const unpinned = stNow.openTabs.filter((t) => !t.pinned);
        for (const t of unpinned) {
          if (t.kind === "editor" && t.dirty && t.filePath) {
            clearEditorDraftTimerAndRow(stNow.workspaceRoot, t.filePath);
          }
        }
        const closeIds = new Set(unpinned.map((t) => t.id));
        set((s) => {
          const remaining = s.openTabs.filter((t) => !closeIds.has(t.id));
          const closedEditors = unpinned
            .filter((t) => t.kind === "editor" && t.filePath)
            .map((t) => ({ filePath: t.filePath!, title: t.title }));
          const nextHist = [
            ...closedEditors.reverse(),
            ...s.closedTabsHistory.filter((h) => !closedEditors.some((c) => c.filePath === h.filePath)),
          ].slice(0, 15);
          const nextActive =
            s.activeTabId && !closeIds.has(s.activeTabId) ? s.activeTabId : (remaining[0]?.id ?? null);
          const nextSplit = s.splitTabId && !closeIds.has(s.splitTabId) ? s.splitTabId : null;
          return {
            openTabs: remaining,
            activeTabId: nextActive,
            splitTabId: nextSplit,
            focusedEditorPane: nextSplit ? s.focusedEditorPane : "primary",
            activeEditorSelection: null,
            closedTabsHistory: nextHist,
            pendingCloseConfirm: null,
            agentActivity: pruneTouchedTabs(s.agentActivity, remaining),
            ...normalizePeekOpen(s, remaining, null),
          };
        });
        persistCurrentWorkspaceUiSnapshot(get());
      } else if (pending.tabIds[0]) {
        get().closeTab(pending.tabIds[0]);
      }
    } finally {
      confirmCloseInFlight = false;
    }
  },

  requestQuitApp: async () => {
    const st = get();
    const dirtyEditors = st.openTabs.filter((t) => t.kind === "editor" && t.dirty);
    const activeRunCount =
      Object.keys(st.activeRunIdsByThread).length +
      Object.keys(st.compactingThreads).length +
      st.swarmSessions.filter(
        (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
      ).length;
    const heldInterceptCount = st.interceptQueue.length;
    const activeScannerCount = countActiveWorkspaceScans(st);
    const fuzzRunning = st.fuzzRunning;
    const runningBgCount = st.bgProcesses.filter((p) => p.status === "running").length;
    const proxyRunning = st.proxyRunning;
    if (
      dirtyEditors.length > 0 ||
      activeRunCount > 0 ||
      heldInterceptCount > 0 ||
      activeScannerCount > 0 ||
      fuzzRunning ||
      runningBgCount > 0
    ) {
      set((s) => ({
        ...(dirtyEditors.length > 0 ? { activeTabId: dirtyEditors[0].id } : {}),
        pendingCloseConfirm: {
          mode: "quit-app",
          tabIds: dirtyEditors.map((t) => t.id),
          activeRunCount,
          heldInterceptCount,
          activeScannerCount,
          fuzzRunning,
          runningBgCount,
          proxyRunning,
        },
        ...(s.shellMode === "harness" ? { harnessPeekOpen: true } : {}),
      }));
      return;
    }
    await Promise.race([
      get().persistToSqlite().catch(() => false),
      new Promise((resolve) => setTimeout(resolve, 6000)),
    ]);
    await ipc.confirmAppQuit();
  },

  reopenLastClosedTab: async () => {
    const state = get();
    const startRoot = state.workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const openPaths = new Set(state.openTabs.map((t) => t.filePath).filter(Boolean));
    const idx = state.closedTabsHistory.findIndex((h) => !openPaths.has(h.filePath));
    if (idx < 0) {
      state.pushToast("info", "No recently closed editor tabs to reopen");
      return;
    }
    const target = state.closedTabsHistory[idx];
    const remaining = state.closedTabsHistory.filter((_, i) => i !== idx);
    set({ closedTabsHistory: remaining });
    try {
      const content = await ipc.readFileText(target.filePath);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
      get().openFileTab(target.filePath, content);
      get().announce(`Reopened ${target.title}`);
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        get().pushToast("error", `Could not reopen ${target.title}: ${String(e)}`);
      }
    }
  },

  saveFocusedEditorTab: async () => {
    const st = get();
    const targetTab = getFocusedVisibleEditorTab(st);
    if (!targetTab || !targetTab.filePath) return false;
    if (targetTab.externalDiskContent !== undefined) {
      get().pushToast(
        "warning",
        `Resolve external disk conflict on ${targetTab.title} before saving.`
      );
      get().announce(`External disk conflict on ${targetTab.title} must be resolved before saving`, "essential");
      return false;
    }
    const roMount = isPathInReadOnlyMount(st, targetTab.filePath);
    if (roMount) {
      get().pushToast(
        "warning",
        `${targetTab.title} is inside read-only mount "${pathBasename(roMount.path) || roMount.path}". Re-mount as read_write to save edits.`
      );
      get().announce(`${targetTab.title} is read-only`, "essential");
      return false;
    }
    const startRoot = st.workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const targetFilePath = targetTab.filePath;
    const targetTabId = targetTab.id;
    const targetTitle = targetTab.title;
    const snapshot = targetTab.content ?? "";
    try {
      if (isTauriRuntime() && targetTab.savedContent !== undefined) {
        try {
          const diskNow = await ipc.readFileText(targetFilePath);
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
          if (diskNow !== targetTab.savedContent && diskNow !== snapshot) {
            set((s) => ({
              openTabs: s.openTabs.map((t) =>
                t.id === targetTabId ? { ...t, externalDiskContent: diskNow, deletedOnDisk: false } : t
              ),
            }));
            get().pushToast(
              "warning",
              `${targetTitle} changed on disk — review conflict banner before saving.`
            );
            get().announce(`External change detected in ${targetTitle}`, "essential");
            return false;
          }
        } catch {
          // If file was deleted on disk, allow recreating it unless explicitly flagged
        }
      }
      const expectedSha =
        isTauriRuntime() && targetTab.savedContent !== undefined
          ? await computeTextSha256Hex(targetTab.savedContent)
          : null;
      try {
        await ipc.writeFileText(targetFilePath, snapshot, expectedSha, startRoot);
      } catch (writeErr) {
        if (String(writeErr).includes("CONFLICT_MODIFIED_ON_DISK")) {
          const diskLatest = await ipc.readFileText(targetFilePath).catch(() => "");
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
          set((s) => ({
            openTabs: s.openTabs.map((t) =>
              t.id === targetTabId ? { ...t, externalDiskContent: diskLatest, deletedOnDisk: false } : t
            ),
          }));
          get().pushToast(
            "warning",
            `${targetTitle} changed on disk during save — review conflict banner before saving.`
          );
          get().announce(`External change detected in ${targetTitle}`, "essential");
          return false;
        }
        throw writeErr;
      }
      const cur = get();
      if (workspaceLifecycleSeq !== startEpoch || cur.workspaceRoot !== startRoot) return false;
      cur.markTabSaved(targetTabId, snapshot);
      cur.announce(`Saved ${targetTitle}`, "essential");
      cur.pushToast("success", `Saved ${targetTitle}`);
      void cur.refreshFileSastDiagnostics(targetFilePath);
      return true;
    } catch (err) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        get().pushToast("error", `Save failed: ${String(err)}`);
      }
      return false;
    }
  },

  saveAllDirtyTabs: async (opts) => {
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const dirty = get().openTabs.filter((t) => t.kind === "editor" && t.dirty && t.filePath);
    if (dirty.length === 0) {
      if (!opts?.silent) {
        get().pushToast("info", "All open files are already saved");
      }
      return 0;
    }
    let savedCount = 0;
    let skippedConflicts = 0;
    const savedPaths: string[] = [];
    for (const tab of dirty) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) break;
      if (tab.externalDiskContent !== undefined) {
        skippedConflicts += 1;
        continue;
      }
      const roMount = isPathInReadOnlyMount(get(), tab.filePath!);
      if (roMount) {
        if (!opts?.silent) {
          get().pushToast(
            "warning",
            `Skipped ${tab.title}: mounted folder "${pathBasename(roMount.path) || roMount.path}" is read-only.`
          );
        }
        continue;
      }
      try {
        const snapshot = tab.content ?? "";
        if (isTauriRuntime() && tab.savedContent !== undefined) {
          try {
            const diskNow = await ipc.readFileText(tab.filePath!);
            if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) break;
            if (diskNow !== tab.savedContent && diskNow !== snapshot) {
              set((s) => ({
                openTabs: s.openTabs.map((t) =>
                  t.id === tab.id ? { ...t, externalDiskContent: diskNow, deletedOnDisk: false } : t
                ),
              }));
              skippedConflicts += 1;
              continue;
            }
          } catch {
            // File may not exist on disk yet; proceed with write
          }
        }
        const expectedSha =
          isTauriRuntime() && tab.savedContent !== undefined
            ? await computeTextSha256Hex(tab.savedContent)
            : null;
        try {
          await ipc.writeFileText(tab.filePath!, snapshot, expectedSha, startRoot);
        } catch (writeErr) {
          if (String(writeErr).includes("CONFLICT_MODIFIED_ON_DISK")) {
            const diskLatest = await ipc.readFileText(tab.filePath!).catch(() => "");
            if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) break;
            set((s) => ({
              openTabs: s.openTabs.map((t) =>
                t.id === tab.id ? { ...t, externalDiskContent: diskLatest, deletedOnDisk: false } : t
              ),
            }));
            skippedConflicts += 1;
            continue;
          }
          throw writeErr;
        }
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) break;
        get().markTabSaved(tab.id, snapshot);
        savedCount += 1;
        savedPaths.push(tab.filePath!);
      } catch (e) {
        if (!opts?.silent && workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
          get().pushToast("error", `Save failed for ${tab.title}: ${String(e)}`);
        }
      }
    }
    if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return savedCount;
    for (const fp of savedPaths.slice(0, 12)) {
      void get().refreshFileSastDiagnostics(fp);
    }
    if (!opts?.silent && savedCount > 0) {
      get().pushToast("success", `Saved ${savedCount} modified file${savedCount === 1 ? "" : "s"}`);
      get().announce(`Saved ${savedCount} modified file${savedCount === 1 ? "" : "s"}`, "essential");
    }
    if (!opts?.silent && skippedConflicts > 0) {
      get().pushToast(
        "info",
        `Skipped ${skippedConflicts} file${skippedConflicts === 1 ? "" : "s"} with unresolved external edits`
      );
    }
    return savedCount;
  },

  reloadOpenTabFromDisk: async (rawFilePath, onlyIfClean = false) => {
    const stNow = get();
    const startRoot = stNow.workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const filePath = normalizeWorkspaceFilePath(stNow, rawFilePath);
    const openImg = stNow.openTabs.find(
      (t) => t.kind === "image" && t.filePath && pathsEqualCrossPlatform(t.filePath, filePath)
    );
    if (openImg && startRoot) {
      try {
        const freshUrl = await ipc.readWorkspaceImageDataUrl(startRoot, openImg.filePath ?? filePath);
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
        set((s) => ({
          openTabs: s.openTabs.map((t) =>
            t.id === openImg.id ? { ...t, imageDataUrl: freshUrl } : t
          ),
        }));
      } catch (err) {
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
        if (/no such file|not found|enoent|os error 2|os error 3/i.test(String(err))) {
          get().closeTabsUnderPath(openImg.filePath ?? filePath, false);
        }
      }
      return;
    }
    const existing = findOpenEditorTab(get().openTabs, filePath);
    if (!existing) return;
    const id = existing.id;
    const diskPath = existing.filePath ?? filePath;
    if (onlyIfClean && existing.dirty) return;
    const seq = (reloadSeqByTab.get(id) ?? 0) + 1;
    reloadSeqByTab.set(id, seq);
    try {
      const fresh = await ipc.readFileText(diskPath);
      if (
        reloadSeqByTab.get(id) !== seq ||
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== startRoot
      ) {
        return;
      }
      const latest = get().openTabs.find((t) => t.id === id);
      if (!latest) return;
      if (!latest.dirty) {
        if (
          fresh === (latest.content ?? "") &&
          latest.externalDiskContent === undefined &&
          !latest.deletedOnDisk
        ) {
          return;
        }
        get().markTabSaved(id, fresh, true);
        return;
      }
      if (onlyIfClean) return;
      if (fresh === (latest.content ?? "")) {
        get().markTabSaved(id, fresh, true);
        return;
      }
      if (fresh === (latest.savedContent ?? "") && (latest.externalDiskContent !== undefined || latest.deletedOnDisk)) {
        // Disk reverted cleanly back to the last saved baseline — clear stale conflict banner
        set((s) => ({
          openTabs: s.openTabs.map((t) =>
            t.id === id ? { ...t, externalDiskContent: undefined, deletedOnDisk: undefined } : t
          ),
        }));
        return;
      }
      if (
        fresh !== (latest.savedContent ?? "") &&
        (fresh !== latest.externalDiskContent || latest.deletedOnDisk)
      ) {
        set((s) => ({
          openTabs: s.openTabs.map((t) =>
            t.id === id ? { ...t, externalDiskContent: fresh, deletedOnDisk: false } : t
          ),
        }));
        get().pushToast("info", `${latest.title} changed on disk — review conflict banner before saving`);
        get().announce(`External change detected in ${latest.title}`, "essential");
      }
    } catch (err) {
      if (
        reloadSeqByTab.get(id) !== seq ||
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== startRoot
      ) {
        return;
      }
      const msg = String(err);
      if (/no such file|not found|enoent|os error 2|os error 3/i.test(msg)) {
        get().closeTabsUnderPath(diskPath, false, { preserveDirty: true });
      }
    }
  },

  resolveExternalDiskConflict: (tabId, action) => {
    const tab = get().openTabs.find((t) => t.id === tabId);
    if (!tab || tab.externalDiskContent === undefined) return;
    if (action === "reload") {
      if (tab.deletedOnDisk) {
        get().closeTab(tabId);
        get().pushToast("info", `Closed ${tab.title} (deleted on disk)`);
        get().announce(`Closed deleted file ${tab.title}`, "essential");
        return;
      }
      get().markTabSaved(tabId, tab.externalDiskContent, true);
      get().pushToast("info", `Reloaded ${tab.title} from disk`);
      get().announce(`Reloaded ${tab.title} from disk`, "essential");
    } else {
      const dismissedDisk = tab.externalDiskContent;
      const wasDeleted = Boolean(tab.deletedOnDisk);
      set((s) => {
        const nextTabs = s.openTabs.map((t) =>
          t.id === tabId
            ? {
                ...t,
                savedContent: wasDeleted ? undefined : dismissedDisk,
                dirty: wasDeleted ? true : (t.content ?? "") !== dismissedDisk,
                externalDiskContent: undefined,
                deletedOnDisk: undefined,
              }
            : t
        );
        return {
          openTabs: nextTabs,
          pendingCloseConfirm: prunePendingCloseConfirm(s.pendingCloseConfirm, nextTabs),
        };
      });
      get().pushToast("info", `Kept your in-editor changes for ${tab.title}`);
      get().announce(`Kept local edits for ${tab.title}`, "essential");
    }
  },

  createNewWorkspaceFile: async (relativePath) => {
    const root = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const cleaned = relativePath.trim().replace(/^[/\\]+/, "");
    if (!root || !cleaned) return null;
    if (
      cleaned.includes(":") ||
      cleaned.includes("\0") ||
      /[\\/]+$/.test(cleaned) ||
      cleaned
        .split(/[\\/]+/)
        .some((seg) => !seg || seg === ".." || seg === "." || seg.toLowerCase() === ".git")
    ) {
      get().pushToast("error", "Invalid path — must be a safe file path inside the workspace (not .git)");
      return null;
    }
    const fullPath = joinPath(root, cleaned);
    try {
      // Atomic O_EXCL creation first so existing binary, >4 MiB, or directory paths are NEVER truncated
      await ipc.createEntry(fullPath, false, root);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return null;
      get().openFileTab(fullPath, "");
      get().bumpExplorerRefresh();
      set({ newFilePromptOpen: false });
      get().pushToast("success", `Created ${cleaned}`);
      get().announce(`Created ${cleaned}`, "essential");
      return fullPath;
    } catch (createErr) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return null;
      const errText = String(createErr);
      if (/already exists|file exists|eexist|os error 17|os error 80/i.test(errText)) {
        const openNow = findOpenEditorTab(get().openTabs, fullPath);
        if (openNow) {
          get().setActiveTab(openNow.id);
          set({ newFilePromptOpen: false });
          get().pushToast("info", `Focused existing file ${cleaned}`);
          return fullPath;
        }
        try {
          const existingContent = await ipc.readFileText(fullPath);
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return null;
          get().openFileTab(fullPath, existingContent);
          set({ newFilePromptOpen: false });
          get().pushToast("info", `Opened existing file ${cleaned}`);
          return fullPath;
        } catch (readErr) {
          if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
            get().pushToast("error", `${cleaned} already exists and cannot be opened as text: ${String(readErr)}`);
          }
          return null;
        }
      }
      get().pushToast("error", `Failed to create ${cleaned}: ${errText}`);
      return null;
    }
  },

  setFocusedEditorPane: (focusedEditorPane) => set({ focusedEditorPane }),
  setNewFilePromptOpen: (newFilePromptOpen) => {
    if (newFilePromptOpen && !get().workspaceRoot) {
      get().pushToast("info", "Open a workspace folder before creating a new file");
      return;
    }
    set((s) => ({
      newFilePromptOpen,
      ...(s.shellMode === "harness"
        ? {
            harnessPeekOpen: newFilePromptOpen
              ? true
              : s.openTabs.length === 0
                ? false
                : s.harnessPeekOpen,
          }
        : {}),
    }));
  },
  upsertTerminalSnapshot: (snap) =>
    set((s) => {
      const prev = s.terminalSnapshots[snap.tabId];
      if (
        prev &&
        prev.sessionId === snap.sessionId &&
        prev.label === snap.label &&
        prev.cwd === snap.cwd &&
        prev.recentOutput === snap.recentOutput
      ) {
        return s;
      }
      return {
        terminalSnapshots: {
          ...s.terminalSnapshots,
          [snap.tabId]: snap,
        },
      };
    }),
  removeTerminalSnapshot: (tabId) =>
    set((s) => {
      const nextByThread = pruneChipsMap(
        s.attachedChipsByThread,
        (c) => c.kind === "terminal" && (c.id === `term:${tabId}` || c.id.startsWith(`term:${tabId}:`))
      );
      if (!(tabId in s.terminalSnapshots) && nextByThread === s.attachedChipsByThread) return s;
      const next = { ...s.terminalSnapshots };
      delete next[tabId];
      return {
        terminalSnapshots: next,
        attachedChipsByThread: nextByThread,
        attachedChips: nextByThread[s.activeThreadId] ?? [],
      };
    }),

  renameOpenFileTab: (rawOldPath, rawNewPath, isDir = false) =>
    set((s) => {
      const oldPath = normalizeWorkspaceFilePath(s, rawOldPath);
      const newPath = normalizeWorkspaceFilePath(s, rawNewPath);
      const cleanOldFwd = stripWindowsVerbatimPrefix(oldPath).replace(/\\/g, "/").replace(/\/+$/, "");
      const normNew = stripWindowsVerbatimPrefix(newPath).replace(/[\\/]+$/, "");
      const newUsesBackslash = normNew.includes("\\") && !normNew.includes("/");
      const caseInsensitive = /^[A-Za-z]:\//.test(cleanOldFwd) || cleanOldFwd.startsWith("//");
      const cmpOld = caseInsensitive ? cleanOldFwd.toLowerCase() : cleanOldFwd;
      const mapPath = (fp: string): string | null => {
        if (!isDir) return pathsEqualCrossPlatform(fp, oldPath) ? newPath : null;
        const cleanFpFwd = stripWindowsVerbatimPrefix(fp).replace(/\\/g, "/");
        const cmpFp = caseInsensitive ? cleanFpFwd.toLowerCase() : cleanFpFwd;
        if (cmpFp === cmpOld) return normNew;
        if (cmpFp.startsWith(`${cmpOld}/`)) {
          const tail = cleanFpFwd.slice(cleanOldFwd.length);
          return `${normNew}${newUsesBackslash ? tail.replace(/\//g, "\\") : tail}`;
        }
        return null;
      };
      let nextActive = s.activeTabId;
      let nextSplit = s.splitTabId;
      const idRemap = new Map<string, string>();
      const remappedTabObjects = new WeakSet<WorkbenchTab>();
      const renamedDrafts: Array<{ oldFp: string; newFp: string; dirty: boolean; content: string }> = [];
      const mappedRaw = s.openTabs.map((t) => {
        if ((t.kind !== "editor" && t.kind !== "image" && t.kind !== "diff") || !t.filePath) return t;
        const updatedPath = mapPath(t.filePath);
        if (!updatedPath) return t;
        if (t.kind === "editor") {
          renamedDrafts.push({
            oldFp: t.filePath,
            newFp: updatedPath,
            dirty: Boolean(t.dirty),
            content: t.content ?? "",
          });
        }
        // Preserve unique checkpoint diff IDs so multiple checkpoints of the same renamed file never collide.
        const newId =
          t.kind === "image"
            ? `image:${updatedPath}`
            : t.kind === "diff"
              ? !t.checkpointId && t.id.startsWith("diff:")
                ? `diff:${updatedPath}`
                : t.id
              : `file:${updatedPath}`;
        idRemap.set(t.id, newId);
        if (nextActive === t.id) nextActive = newId;
        if (nextSplit === t.id) nextSplit = newId;
        const nextTab: WorkbenchTab = {
          ...t,
          id: newId,
          title:
            t.kind === "diff"
              ? t.checkpointId
                ? `Checkpoint: ${pathBasename(updatedPath)}`
                : `Diff: ${pathBasename(updatedPath)}`
              : pathBasename(updatedPath),
          subtitle:
            t.kind === "image" && s.workspaceRoot
              ? relativeToRoot(s.workspaceRoot, updatedPath)
              : updatedPath,
          filePath: updatedPath,
          ...(t.kind === "editor" ? { language: detectEditorLanguage(updatedPath) } : {}),
        };
        remappedTabObjects.add(nextTab);
        return nextTab;
      });
      const renamedTargetIds = new Set(idRemap.values());
      const seenIds = new Set<string>();
      const openTabs: WorkbenchTab[] = [];
      for (const tab of mappedRaw) {
        const wasRenamedHere = remappedTabObjects.has(tab);
        if (renamedTargetIds.has(tab.id) && !wasRenamedHere) continue;
        if (seenIds.has(tab.id)) continue;
        seenIds.add(tab.id);
        openTabs.push(tab);
      }
      const nextJumpPath = s.pendingJump ? mapPath(s.pendingJump.filePath) : null;
      const pendingJump =
        s.pendingJump && nextJumpPath ? { ...s.pendingJump, filePath: nextJumpPath } : s.pendingJump;
      if (nextSplit && nextSplit === nextActive) nextSplit = null;
      let nextPending = s.pendingCloseConfirm;
      if (nextPending && idRemap.size > 0) {
        nextPending = prunePendingCloseConfirm(
          {
            ...nextPending,
            tabIds: nextPending.tabIds.map((tid) => idRemap.get(tid) ?? tid),
            keepId: nextPending.keepId ? (idRemap.get(nextPending.keepId) ?? nextPending.keepId) : undefined,
          },
          openTabs
        );
      }
      let agentActivity = s.agentActivity;
      if (idRemap.size > 0 && Object.keys(agentActivity.agentTouchedTabs).length > 0) {
        const nextTouched: typeof agentActivity.agentTouchedTabs = {};
        for (const [tid, meta] of Object.entries(agentActivity.agentTouchedTabs)) {
          nextTouched[idRemap.get(tid) ?? tid] = meta;
        }
        agentActivity = { ...agentActivity, agentTouchedTabs: nextTouched };
      }
      const closedTabsHistory = s.closedTabsHistory.map((h) => {
        const updatedPath = mapPath(h.filePath);
        return updatedPath ? { filePath: updatedPath, title: pathBasename(updatedPath) } : h;
      });
      const selUpdatedPath = s.activeEditorSelection ? mapPath(s.activeEditorSelection.filePath) : null;
      const activeEditorSelection =
        s.activeEditorSelection && selUpdatedPath
          ? {
              ...s.activeEditorSelection,
              filePath: selUpdatedPath,
              title: pathBasename(selUpdatedPath),
            }
          : s.activeEditorSelection;
      for (const rd of renamedDrafts) {
        clearEditorDraftTimerAndRow(s.workspaceRoot, rd.oldFp);
        if (rd.dirty && s.workspaceRoot && isTauriRuntime()) {
          void ipc.saveEditorDraft(s.workspaceRoot, rd.newFp, rd.content).catch(() => {});
        }
      }
      const editorNavHistory = remapEditorNavPaths(s.editorNavHistory, mapPath);
      invalidateSastRefreshKeysUnderPath(sastFileRefreshSeq, oldPath, isDir);
      invalidateSastRefreshKeysUnderPath(sastFileRefreshSeq, newPath, isDir);
      const sastDiagnostics = remapDiagnosticsPaths(
        s.sastDiagnostics,
        oldPath,
        newPath,
        isDir,
        s.workspaceRoot
      );
      const nextByThread: Record<string, ContextChip[]> = {};
      for (const [tid, chips] of Object.entries(s.attachedChipsByThread)) {
        nextByThread[tid] = chips.map((c) => {
          if (c.kind === "file" && c.id.startsWith("file:")) {
            const up = mapPath(c.id.slice(5));
            if (up) {
              const rel = s.workspaceRoot ? relativeToRoot(s.workspaceRoot, up) : up;
              return { ...c, id: `file:${up}`, label: `@${pathBasename(up)}`, detail: rel };
            }
          } else if (c.kind === "image" && c.id.startsWith("img:")) {
            const up = mapPath(c.id.slice(4));
            if (up) {
              const rel = s.workspaceRoot ? relativeToRoot(s.workspaceRoot, up) : up;
              return { ...c, id: `img:${up}`, label: `IMG ${pathBasename(up)}`, detail: rel };
            }
          } else if (c.kind === "file" && c.id.startsWith("sel:")) {
            const rest = c.id.slice(4);
            const colonLine = /:(\d+-\d+)$/.exec(rest);
            const origFp = colonLine ? rest.slice(0, colonLine.index) : rest;
            const up = mapPath(origFp);
            if (up) {
              const suffix = colonLine ? `:${colonLine[1]}` : "";
              const lineTagMatch = /\(L\d+(?:-L\d+)?\)$/.exec(c.detail);
              const detailSuffix = lineTagMatch ? ` ${lineTagMatch[0]}` : "";
              return {
                ...c,
                id: `sel:${up}${suffix}`,
                label: colonLine ? `@${pathBasename(up)}:${colonLine[1]}` : `@${pathBasename(up)}`,
                detail: `${up}${detailSuffix}`,
              };
            }
          }
          return c;
        });
      }
      const auditRadarBatches = s.auditRadarBatches.map((batch) => ({
        ...batch,
        matches: batch.matches.map((m) => {
          const up = mapPath(m.filePath);
          return up
            ? {
                ...m,
                filePath: up,
                relativePath: s.workspaceRoot ? relativeToRoot(s.workspaceRoot, up) : m.relativePath,
              }
            : m;
        }),
      }));
      const findings = s.findings.map((f) => {
        if (!f.filePath) return f;
        const up = mapPath(f.filePath);
        if (!up) return f;
        const nextRel = s.workspaceRoot ? relativeToRoot(s.workspaceRoot, up) : up;
        const oldRel = s.workspaceRoot ? relativeToRoot(s.workspaceRoot, f.filePath) : f.filePath;
        const nextTarget =
          f.target && (f.target === oldRel || f.target.startsWith(`${oldRel}:`))
            ? `${nextRel}${f.target.slice(oldRel.length)}`
            : f.target;
        return { ...f, filePath: up, target: nextTarget };
      });
      let radarRemapped = false;
      if (s.workspaceRoot) {
        remapWorkspaceRecentFile(s.workspaceRoot, oldPath, newPath, isDir);
        remapWorkspaceBookmarks(s.workspaceRoot, oldPath, newPath, isDir);
        radarRemapped = remapWorkspaceAuditReviews(s.workspaceRoot, oldPath, newPath, isDir);
      }
      return {
        openTabs,
        activeTabId: nextActive,
        splitTabId: nextSplit,
        pendingJump,
        pendingCloseConfirm: nextPending,
        agentActivity,
        closedTabsHistory,
        activeEditorSelection,
        editorNavHistory,
        sastDiagnostics,
        auditRadarBatches,
        findings,
        attachedChipsByThread: nextByThread,
        attachedChips: nextByThread[s.activeThreadId] ?? [],
        recentFilesVersion: s.workspaceRoot ? s.recentFilesVersion + 1 : s.recentFilesVersion,
        bookmarksVersion: s.workspaceRoot ? s.bookmarksVersion + 1 : s.bookmarksVersion,
        auditRadarReviewsVersion: radarRemapped ? s.auditRadarReviewsVersion + 1 : s.auditRadarReviewsVersion,
      };
    }),

  closeTabsUnderPath: (rawTargetPath, isDir = false, opts) => {
    const preservedDirtyNames: string[] = [];
    set((s) => {
      const targetPath = normalizeWorkspaceFilePath(s, rawTargetPath);
      const cleanTargetFwd = stripWindowsVerbatimPrefix(targetPath).replace(/\\/g, "/").replace(/\/+$/, "");
      const caseInsensitive = /^[A-Za-z]:\//.test(cleanTargetFwd) || cleanTargetFwd.startsWith("//");
      const cmpTarget = caseInsensitive ? cleanTargetFwd.toLowerCase() : cleanTargetFwd;
      const matches = (fp?: string) => {
        if (!fp) return false;
        const normFp = normalizeWorkspaceFilePath(s, fp);
        if (!isDir) return pathsEqualCrossPlatform(normFp, targetPath);
        const cleanFpFwd = stripWindowsVerbatimPrefix(normFp).replace(/\\/g, "/");
        const cmpFp = caseInsensitive ? cleanFpFwd.toLowerCase() : cleanFpFwd;
        return cmpFp === cmpTarget || cmpFp.startsWith(`${cmpTarget}/`);
      };
      const preserveDirty = Boolean(opts?.preserveDirty);
      const closedIds = new Set<string>();
      const preservedDirtyPaths: string[] = [];
      const isPreservedDirtyPath = (fp?: string) =>
        Boolean(fp && preservedDirtyPaths.some((p) => pathsEqualCrossPlatform(p, fp)));
      const remaining: WorkbenchTab[] = [];
      for (const t of s.openTabs) {
        const isFileBacked = t.kind === "editor" || t.kind === "image" || t.kind === "diff";
        if (isFileBacked && matches(t.filePath)) {
          if (preserveDirty && t.kind === "editor" && t.dirty) {
            if (t.filePath) preservedDirtyPaths.push(t.filePath);
            if (!t.deletedOnDisk) {
              preservedDirtyNames.push(t.title);
            }
            remaining.push({ ...t, externalDiskContent: "", deletedOnDisk: true });
          } else {
            closedIds.add(t.id);
            if (t.kind === "editor" && t.filePath) {
              clearEditorDraftTimerAndRow(s.workspaceRoot, t.filePath);
            }
          }
        } else {
          remaining.push(t);
        }
      }
      const anyPreservedDirty = preservedDirtyPaths.length > 0;
      const closedTabsHistory = s.closedTabsHistory.filter(
        (h) => !matches(h.filePath) || isPreservedDirtyPath(h.filePath)
      );
      const nextActive = remaining.some((t) => t.id === s.activeTabId)
        ? s.activeTabId
        : remaining[0]?.id ?? null;
      const nextPending = prunePendingCloseConfirm(s.pendingCloseConfirm, remaining);
      const activeEditorSelection =
        s.activeEditorSelection &&
        matches(s.activeEditorSelection.filePath) &&
        !isPreservedDirtyPath(s.activeEditorSelection.filePath)
          ? null
          : s.activeEditorSelection;
      const pendingJump =
        s.pendingJump && matches(s.pendingJump.filePath) && !isPreservedDirtyPath(s.pendingJump.filePath)
          ? null
          : s.pendingJump;
      const editorNavHistory = anyPreservedDirty
        ? s.editorNavHistory
        : pruneEditorNavForDeletedFile(s.editorNavHistory, targetPath, isDir);
      invalidateSastRefreshKeysUnderPath(sastFileRefreshSeq, targetPath, isDir);
      const sastDiagnostics = pruneDiagnosticsUnderPath(s.sastDiagnostics, targetPath, isDir);
      const auditRadarBatches = s.auditRadarBatches.map((batch) => ({
        ...batch,
        matches: batch.matches.filter((m) => !matches(m.filePath)),
      }));
      const nextSplit = remaining.some((t) => t.id === s.splitTabId) ? s.splitTabId : null;
      const nextByThread = pruneChipsMap(s.attachedChipsByThread, (c) => {
        if (c.kind === "image" && c.id.startsWith("img:")) {
          const fp = c.id.slice(4);
          return matches(fp) && !isPreservedDirtyPath(fp);
        }
        if (c.kind !== "file") return false;
        if (c.id.startsWith("file:")) {
          const fp = c.id.slice(5);
          return matches(fp) && !isPreservedDirtyPath(fp);
        }
        if (c.id.startsWith("sel:")) {
          const rest = c.id.slice(4);
          const origFp = rest.replace(/:\d+-\d+$/, "");
          return matches(origFp) && !isPreservedDirtyPath(origFp);
        }
        return false;
      });
      if (s.workspaceRoot) {
        if (!anyPreservedDirty) {
          pruneWorkspaceRecentFile(s.workspaceRoot, targetPath, isDir);
          pruneWorkspaceBookmarks(s.workspaceRoot, targetPath, isDir);
        } else if (isDir) {
          // Prune closed clean sibling tabs under the deleted directory while retaining preserved dirty files
          for (const t of s.openTabs) {
            if (closedIds.has(t.id) && t.filePath) {
              pruneWorkspaceRecentFile(s.workspaceRoot, t.filePath, false);
              pruneWorkspaceBookmarks(s.workspaceRoot, t.filePath, false);
            }
          }
        }
      }
      return {
        openTabs: remaining,
        activeTabId: nextActive,
        splitTabId: nextSplit,
        focusedEditorPane: nextSplit ? s.focusedEditorPane : "primary",
        closedTabsHistory,
        pendingCloseConfirm: nextPending,
        activeEditorSelection,
        pendingJump,
        editorNavHistory,
        sastDiagnostics,
        auditRadarBatches,
        agentActivity: pruneTouchedTabs(s.agentActivity, remaining),
        attachedChipsByThread: nextByThread,
        attachedChips: nextByThread[s.activeThreadId] ?? [],
        recentFilesVersion: s.workspaceRoot ? s.recentFilesVersion + 1 : s.recentFilesVersion,
        bookmarksVersion: s.workspaceRoot ? s.bookmarksVersion + 1 : s.bookmarksVersion,
        ...normalizePeekOpen(s, remaining, nextPending),
      };
    });
    if (preservedDirtyNames.length > 0) {
      get().pushToast(
        "info",
        `${preservedDirtyNames.join(", ")} removed on disk — unsaved edits preserved in editor (review conflict banner)`
      );
    }
  },

  openDiffTab: (title, filePath, original, modified, checkpointId, languageOverride, diffModeOverride) => {
    const inferredMode: NonNullable<WorkbenchTab["diffMode"]> =
      diffModeOverride ??
      (checkpointId
        ? "checkpoint"
        : /^(?:http-compare-|swarm-compare-|thread-compare-|clipboard-compare-|tab-compare-|git-commit:)/i.test(
              filePath.trim()
            )
          ? "virtual"
          : title.startsWith("Staged Diff:")
            ? "staged"
            : title.startsWith("Saved ↔")
              ? "saved"
              : title.startsWith("Disk ↔")
                ? "conflict"
                : title.includes("↔")
                  ? "revision"
                  : "working");
    const id = checkpointId
      ? `diff:${checkpointId}`
      : inferredMode === "working" || inferredMode === "virtual"
        ? `diff:${filePath}`
        : `diff:${inferredMode}:${filePath}`;
    const lang = languageOverride || detectEditorLanguage(filePath);
    const existing = get().openTabs.find((t) => t.id === id);
    if (existing) {
      set((s) => ({
        openTabs: s.openTabs.map((t) =>
          t.id === id
            ? { ...t, title, language: lang, diffOriginal: original, diffModified: modified, diffMode: inferredMode }
            : t
        ),
        activeTabId: id,
        harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
      }));
      return;
    }
    const tab: WorkbenchTab = {
      id,
      kind: "diff",
      title,
      subtitle: filePath,
      filePath,
      language: lang,
      diffOriginal: original,
      diffModified: modified,
      diffMode: inferredMode,
      checkpointId,
    };
    set((s) => ({
      openTabs: [...s.openTabs, tab],
      activeTabId: id,
      harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
    }));
  },

  refreshOpenDiffTab: (tabId, original, modified) => {
    set((s) => {
      if (!s.openTabs.some((t) => t.id === tabId && t.kind === "diff")) return {};
      return {
        openTabs: s.openTabs.map((t) =>
          t.id === tabId && t.kind === "diff"
            ? { ...t, diffOriginal: original, diffModified: modified }
            : t
        ),
      };
    });
  },

  compareTabWithClipboard: async (tabId) => {
    const st = get();
    const startRoot = st.workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const primaryActive = st.openTabs.find((t) => t.id === st.activeTabId) ?? null;
    const resolvedId =
      tabId ??
      (primaryActive?.kind === "editor" && st.splitTabId && st.focusedEditorPane === "split"
        ? st.splitTabId
        : st.activeTabId);
    const initialTab = st.openTabs.find((t) => t.id === resolvedId && t.kind === "editor") ?? null;
    if (!initialTab) {
      get().pushToast("info", "Open a code or text file to compare with the clipboard");
      get().announce("No active editor tab to compare with clipboard");
      return false;
    }
    if (clipboardCompareInFlight) return false;
    clipboardCompareInFlight = true;
    try {
      const clip = await readClipboardTextSafe();
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      if (!clip.ok) {
        get().pushToast("info", clip.reason);
        get().announce(clip.reason);
        return false;
      }
      const latestTab =
        get().openTabs.find((t) => t.id === initialTab.id && t.kind === "editor") ?? null;
      if (!latestTab) return false;
      const spec = buildClipboardCompareSpec(latestTab, clip.text);
      get().openDiffTab(
        spec.title,
        spec.virtualPath,
        spec.original,
        spec.modified,
        undefined,
        spec.language
      );
      if (spec.isIdentical) {
        get().pushToast("info", `Clipboard matches ${latestTab.title} exactly (no differences)`);
        get().announce(`Opened clipboard comparison for ${latestTab.title}: no differences`);
      } else {
        get().announce(`Opened diff comparing clipboard with ${latestTab.title}`);
      }
      return true;
    } finally {
      clipboardCompareInFlight = false;
    }
  },

  compareEditorTabs: (baseTabId, activeTabIdOverride) => {
    const st = get();
    const primaryActive = st.openTabs.find((t) => t.id === st.activeTabId) ?? null;
    const resolvedActiveId =
      activeTabIdOverride ??
      (primaryActive?.kind === "editor" && st.splitTabId && st.focusedEditorPane === "split"
        ? st.splitTabId
        : st.activeTabId);
    const activeTab =
      st.openTabs.find((t) => t.id === resolvedActiveId && t.kind === "editor") ?? null;
    const baseTab = st.openTabs.find((t) => t.id === baseTabId && t.kind === "editor") ?? null;
    if (!activeTab || !baseTab || activeTab.id === baseTab.id) {
      get().pushToast("info", "Select two distinct open code tabs to compare side-by-side");
      get().announce("Need two distinct editor tabs to compare");
      return false;
    }
    const spec = buildTabCompareSpec(baseTab, activeTab);
    get().openDiffTab(
      spec.title,
      spec.virtualPath,
      spec.original,
      spec.modified,
      undefined,
      spec.language
    );
    if (spec.isIdentical) {
      get().pushToast(
        "info",
        `${baseTab.title} and ${activeTab.title} have identical buffer content`
      );
      get().announce(`Opened comparison between ${baseTab.title} and ${activeTab.title}: identical`);
    } else {
      get().announce(`Opened diff comparing ${baseTab.title} with ${activeTab.title}`);
    }
    return true;
  },

  openSpecialTab: (kind, id, title, extra, opts) => {
    const clearTabActivity = (s: WorkbenchState): AgentActivityState => {
      if (opts?.background) return s.agentActivity;
      let next = s.agentActivity;
      if (kind === "repeater") {
        if ("http" in next.railUnseen) {
          const nextRail = { ...next.railUnseen };
          delete nextRail.http;
          next = { ...next, railUnseen: nextRail };
        }
        if ("proxy-stream" in next.drawerUnseen) {
          const nextDrawer = { ...next.drawerUnseen };
          delete nextDrawer["proxy-stream"];
          next = { ...next, drawerUnseen: nextDrawer };
        }
      }
      return next;
    };
    const existing = get().openTabs.find((t) => t.id === id);
    if (existing) {
      const needsUpdate =
        (title && title !== existing.title) ||
        (extra?.subtitle !== undefined && extra.subtitle !== existing.subtitle) ||
        (extra?.findingId !== undefined && extra.findingId !== existing.findingId);
      set((s) => ({
        ...(needsUpdate
          ? {
              openTabs: s.openTabs.map((t) =>
                t.id === id ? { ...t, title: title || t.title, ...extra } : t
              ),
            }
          : {}),
        activeTabId: opts?.background ? (s.activeTabId ?? id) : id,
        harnessPeekOpen: opts?.background
          ? s.harnessPeekOpen
          : s.shellMode === "harness"
            ? true
            : s.harnessPeekOpen,
        agentActivity: clearTabActivity(s),
      }));
      return;
    }
    set((s) => ({
      openTabs: [...s.openTabs, { id, kind, title, ...extra }],
      activeTabId: opts?.background ? (s.activeTabId ?? id) : id,
      harnessPeekOpen: opts?.background
        ? s.harnessPeekOpen
        : s.shellMode === "harness"
          ? true
          : s.harnessPeekOpen,
      agentActivity: clearTabActivity(s),
    }));
  },

  closeTab: (id) => {
    reloadSeqByTab.delete(id);
    const closingBefore = get().openTabs.find((t) => t.id === id);
    if (closingBefore?.kind === "editor" && closingBefore.dirty && closingBefore.filePath) {
      clearEditorDraftTimerAndRow(get().workspaceRoot, closingBefore.filePath);
    }
    set((s) => {
      const idx = s.openTabs.findIndex((t) => t.id === id);
      const closing = idx >= 0 ? s.openTabs[idx] : undefined;
      const next = s.openTabs.filter((t) => t.id !== id);
      let nextActive = s.activeTabId;
      if (s.activeTabId === id) {
        nextActive = next[Math.max(0, idx - 1)]?.id ?? null;
      }
      const nextHist =
        closing?.kind === "editor" && closing.filePath
          ? [
              { filePath: closing.filePath, title: closing.title },
              ...s.closedTabsHistory.filter((h) => h.filePath !== closing.filePath),
            ].slice(0, 15)
          : s.closedTabsHistory;
      const clearPending = prunePendingCloseConfirm(s.pendingCloseConfirm, next);
      const keepSel =
        s.activeEditorSelection &&
        next.some(
          (t) =>
            t.kind === "editor" &&
            t.filePath &&
            pathsEqualCrossPlatform(t.filePath, s.activeEditorSelection!.filePath)
        );
      return {
        openTabs: next,
        activeTabId: nextActive,
        splitTabId: s.splitTabId === id ? null : s.splitTabId,
        focusedEditorPane: s.splitTabId === id ? "primary" : s.focusedEditorPane,
        activeEditorSelection: keepSel ? s.activeEditorSelection : null,
        closedTabsHistory: nextHist,
        pendingCloseConfirm: clearPending,
        agentActivity: pruneTouchedTabs(s.agentActivity, next),
        ...normalizePeekOpen(s, next, clearPending),
      };
    });
  },

  setActiveTab: (activeTabId) =>
    set((s) => {
      let agentActivity = s.agentActivity;
      const touched = agentActivity.agentTouchedTabs[activeTabId];
      if (touched?.unseen) {
        agentActivity = {
          ...agentActivity,
          agentTouchedTabs: {
            ...agentActivity.agentTouchedTabs,
            [activeTabId]: { ...touched, unseen: false },
          },
        };
      }
      if (activeTabId === "special:repeater") {
        let nextR = agentActivity.railUnseen;
        let nextD = agentActivity.drawerUnseen;
        let cleared = false;
        if ("http" in nextR) {
          nextR = { ...nextR };
          delete nextR.http;
          cleared = true;
        }
        if ("proxy-stream" in nextD) {
          nextD = { ...nextD };
          delete nextD["proxy-stream"];
          cleared = true;
        }
        if (cleared) {
          agentActivity = { ...agentActivity, railUnseen: nextR, drawerUnseen: nextD };
        }
      }
      if (s.activeTabId === activeTabId) {
        return {
          activeTabId,
          agentActivity,
          focusedEditorPane: "primary",
          harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
        };
      }
      editorNavReplaySeq += 1;
      let nav = s.editorNavHistory;
      const prevTab = s.openTabs.find((t) => t.id === s.activeTabId && t.kind === "editor" && t.filePath);
      const nextTab = s.openTabs.find((t) => t.id === activeTabId && t.kind === "editor" && t.filePath);
      if (prevTab?.filePath && (!nextTab?.filePath || !pathsEqualCrossPlatform(prevTab.filePath, nextTab.filePath))) {
        nav = pushEditorNavEntry(nav, {
          filePath: prevTab.filePath,
          line: s.cursorLine || 1,
          column: s.cursorCol || 1,
        });
      }
      if (nextTab?.filePath && (!prevTab?.filePath || !pathsEqualCrossPlatform(prevTab.filePath, nextTab.filePath))) {
        nav = pushEditorNavEntry(nav, {
          filePath: nextTab.filePath,
          line: lastRecordedLineForFile(nav, nextTab.filePath),
          column: 1,
        });
      }
      let bumpedRecent = false;
      if (nextTab?.filePath && s.workspaceRoot) {
        recordWorkspaceRecentFile(s.workspaceRoot, nextTab.filePath);
        bumpedRecent = true;
      }
      return {
        activeTabId,
        agentActivity,
        focusedEditorPane: "primary",
        harnessPeekOpen: s.shellMode === "harness" ? true : s.harnessPeekOpen,
        editorNavHistory: nav,
        ...(bumpedRecent ? { recentFilesVersion: s.recentFilesVersion + 1 } : {}),
      };
    }),
  cycleActiveTab: (delta) => {
    const s = get();
    const len = s.openTabs.length;
    if (len <= 1) return;
    const curIdx = s.openTabs.findIndex((t) => t.id === s.activeTabId);
    const baseIdx = curIdx >= 0 ? curIdx : 0;
    const nextIdx = (((baseIdx + delta) % len) + len) % len;
    get().setActiveTab(s.openTabs[nextIdx].id);
  },
  togglePinTab: (id) => {
    const target = get().openTabs.find((t) => t.id === id);
    if (!target) return;
    const willPin = !target.pinned;
    set((s) => {
      const nextTabs = togglePinTabList(s.openTabs, id);
      const nextPending =
        s.pendingCloseConfirm?.mode === "to-right" || s.pendingCloseConfirm?.mode === "others"
          ? null
          : s.pendingCloseConfirm;
      return {
        openTabs: nextTabs,
        pendingCloseConfirm: nextPending,
      };
    });
    get().announce(willPin ? `Pinned tab ${target.title}` : `Unpinned tab ${target.title}`, "verbose");
  },
  setSplitTab: (splitTabId) =>
    set((s) => {
      if (splitTabId !== null) {
        const target = s.openTabs.find((t) => t.id === splitTabId);
        if (!target || target.kind !== "editor") {
          return s;
        }
      }
      return {
        splitTabId,
        focusedEditorPane: splitTabId ? s.focusedEditorPane : "primary",
      };
    }),
  swapSplitWithActiveTab: () =>
    set((s) => {
      if (!s.splitTabId || !s.activeTabId || s.splitTabId === s.activeTabId) return s;
      const splitExists = s.openTabs.some((t) => t.id === s.splitTabId);
      const activeExists = s.openTabs.some((t) => t.id === s.activeTabId);
      if (!splitExists || !activeExists) return s;
      return { activeTabId: s.splitTabId, splitTabId: s.activeTabId };
    }),
  reorderOpenTabs: (fromId, toId) =>
    set((s) => {
      if (!canReorderTabs(s.openTabs, fromId, toId)) return s;
      const next = reorderTabsRespectingPins(s.openTabs, fromId, toId);
      return {
        openTabs: next,
        pendingCloseConfirm:
          s.pendingCloseConfirm?.mode === "to-right" ? null : s.pendingCloseConfirm,
      };
    }),
  clearRecentFiles: () => {
    const root = get().workspaceRoot;
    if (!root) return;
    clearWorkspaceRecentFiles(root);
    set((s) => ({ recentFilesVersion: s.recentFilesVersion + 1 }));
    get().pushToast("info", "Cleared workspace recent files history");
    get().announce("Cleared recent files history", "verbose");
  },
  pruneRecentFile: (filePath) => {
    const root = get().workspaceRoot;
    if (!root) return;
    pruneWorkspaceRecentFile(root, filePath, false);
    set((s) => ({ recentFilesVersion: s.recentFilesVersion + 1 }));
  },
  toggleBookmark: (filePath, line, label) => {
    const root = get().workspaceRoot;
    if (!root) {
      get().pushToast("info", "Open a workspace folder before pinning bookmarks");
      return { added: false };
    }
    const extraRoots = get().mountedFolders.map((m) => m.path);
    const res = toggleWorkspaceBookmark(root, filePath, line, label, new Date().toISOString(), extraRoots);
    if (res.capped) {
      get().pushToast("info", "Bookmark limit (100) reached — remove an existing bookmark first");
      get().announce("Workspace bookmark limit reached");
      return { added: false, capped: true };
    }
    if (!res.bookmark) {
      get().pushToast("error", "Cannot bookmark a file outside the active workspace or mounted folders");
      return { added: false };
    }
    set((s) => ({ bookmarksVersion: s.bookmarksVersion + 1 }));
    if (res.added) {
      get().pushToast("success", `Bookmarked ${res.bookmark.relativePath}:${res.bookmark.line}`);
      get().announce(`Bookmarked line ${res.bookmark.line} in ${res.bookmark.title}`);
    } else {
      get().pushToast("info", `Removed bookmark at ${res.bookmark.relativePath}:${res.bookmark.line}`);
      get().announce(`Removed bookmark on line ${res.bookmark.line}`);
    }
    return { added: res.added };
  },
  removeBookmark: (filePath, line) => {
    const root = get().workspaceRoot;
    if (!root) return;
    if (!removeWorkspaceBookmark(root, filePath, line)) return;
    set((s) => ({ bookmarksVersion: s.bookmarksVersion + 1 }));
    get().announce(`Removed bookmark at line ${line}`, "verbose");
  },
  clearBookmarks: () => {
    const root = get().workspaceRoot;
    if (!root) return;
    clearWorkspaceBookmarks(root);
    set((s) => ({ bookmarksVersion: s.bookmarksVersion + 1 }));
    get().pushToast("info", "Cleared workspace bookmarks");
    get().announce("Cleared workspace bookmarks");
  },

  updateTabContent: (id, content) => {
    const curState = get();
    const targetTab = curState.openTabs.find((t) => t.id === id);
    if (
      targetTab?.kind === "editor" &&
      targetTab.filePath &&
      curState.mountedFolders.some(
        (m) => !m.writable && Boolean(resolvePathWithinRoot(m.path, targetTab.filePath!))
      )
    ) {
      return;
    }
    let draftFilePath: string | null = null;
    let isDirty = false;
    set((s) => {
      const nextTabs = s.openTabs.map((t) => {
        if (t.id !== id) return t;
        const dirty = content !== t.savedContent;
        if (t.kind === "editor" && t.filePath) {
          draftFilePath = t.filePath;
          isDirty = dirty;
        }
        return { ...t, content, dirty };
      });
      return {
        openTabs: nextTabs,
        pendingCloseConfirm: prunePendingCloseConfirm(s.pendingCloseConfirm, nextTabs),
      };
    });
    const root = get().workspaceRoot;
    if (root && draftFilePath && isTauriRuntime()) {
      const fp = draftFilePath;
      const key = `${root}::${fp}`;
      const existingTimer = editorDraftSaveTimers.get(key);
      if (existingTimer) clearTimeout(existingTimer);
      if (isDirty) {
        editorDraftSaveTimers.set(
          key,
          setTimeout(() => {
            editorDraftSaveTimers.delete(key);
            if (get().workspaceRoot === root) {
              void ipc.saveEditorDraft(root, fp, content).catch(() => {});
            }
          }, 900)
        );
      } else {
        void ipc.deleteEditorDraft(root, fp).catch(() => {});
      }
    }
  },

  setTabLanguage: (id, language) => {
    if (!isValidEditorLanguageId(language)) return;
    set((s) => ({
      openTabs: s.openTabs.map((t) =>
        t.id === id && (t.kind === "editor" || t.kind === "diff") ? { ...t, language } : t
      ),
    }));
  },

  markTabSaved: (id, content, replaceContent = false) => {
    const savedTab = get().openTabs.find((t) => t.id === id);
    const root = get().workspaceRoot;
    if (root && savedTab?.filePath && isTauriRuntime()) {
      const key = `${root}::${savedTab.filePath}`;
      const existingTimer = editorDraftSaveTimers.get(key);
      if (existingTimer) {
        clearTimeout(existingTimer);
        editorDraftSaveTimers.delete(key);
      }
      void ipc.deleteEditorDraft(root, savedTab.filePath).catch(() => {});
    }
    set((s) => {
      let becameClean = false;
      const openTabs = s.openTabs.map((t) => {
        if (t.id !== id) return t;
        if (replaceContent) {
          becameClean = true;
          return {
            ...t,
            content,
            savedContent: content,
            externalDiskContent: undefined,
            deletedOnDisk: undefined,
            dirty: false,
          };
        }
        // Preserve any keystrokes typed while the async disk save was in flight
        const currentContent = t.content ?? "";
        const nextDirty = currentContent !== content;
        if (!nextDirty) becameClean = true;
        return {
          ...t,
          savedContent: content,
          externalDiskContent: undefined,
          deletedOnDisk: undefined,
          dirty: nextDirty,
        };
      });
      let pendingCloseConfirm = s.pendingCloseConfirm;
      if (
        !confirmCloseInFlight &&
        becameClean &&
        pendingCloseConfirm &&
        pendingCloseConfirm.tabIds.includes(id)
      ) {
        const remainingIds = pendingCloseConfirm.tabIds.filter((tid) => tid !== id);
        pendingCloseConfirm =
          remainingIds.length > 0 || hasPendingNonEditorBlockers(pendingCloseConfirm)
            ? { ...pendingCloseConfirm, tabIds: remainingIds }
            : null;
      }
      return { openTabs, pendingCloseConfirm };
    });
  },

  setCursorPos: (cursorLine, cursorCol) => set({ cursorLine, cursorCol }),
  setActiveEditorSelection: (activeEditorSelection) => set({ activeEditorSelection }),

  createNewThread: (title) => {
    const id = `thread-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const st = get();
    const active = st.threads.find((t) => t.id === st.activeThreadId);
    const stSettings = st.settings;
    let cfg = active
      ? {
          ...active.config,
          persona: stSettings.defaultPersona ?? active.config.persona,
          orchestrationMode: stSettings.defaultOrchestrationMode ?? active.config.orchestrationMode,
          policy: stSettings.defaultExecutionPolicy ?? "full-auto-lab",
          maxToolRounds: sanitizeMaxToolRounds(stSettings.defaultMaxToolRounds, 0),
          maxCostMicroUsdc:
            stSettings.defaultMaxCostMicroUsdc !== undefined
              ? stSettings.defaultMaxCostMicroUsdc
              : active.config.maxCostMicroUsdc,
          scrubWorkerEnv: stSettings.defaultScrubWorkerEnv,
          quarantineTargetData: stSettings.defaultQuarantineUntrusted,
          zdrEnabled: stSettings.defaultZdrEnabled ?? active.config.zdrEnabled,
          autoCompactEnabled: stSettings.defaultAutoCompactEnabled ?? active.config.autoCompactEnabled,
          autoCompactThresholdPct:
            stSettings.defaultAutoCompactThresholdPct ?? active.config.autoCompactThresholdPct,
          preserveReasoningInHistory:
            stSettings.defaultPreserveReasoningInHistory ?? active.config.preserveReasoningInHistory,
          includeStreamUsage:
            stSettings.defaultIncludeStreamUsage ?? active.config.includeStreamUsage,
          sendStoreFalse: stSettings.defaultSendStoreFalse ?? active.config.sendStoreFalse,
          enabledTools: { ...active.config.enabledTools },
          activeMcpServers: [...active.config.activeMcpServers],
        }
      : createDefaultAgentConfig(stSettings);
    let maxCtx = active?.maxContextTokens ?? 131072;
    let maxOut = active?.maxOutputTokens;
    if (!cfg.modelId && !cfg.customModelOverride.trim()) {
      const preferred = pickPreferredReadyModel(
        st.remoteModelsByProvider[cfg.provider],
        stSettings.defaultModelByProvider?.[cfg.provider]
      );
      if (preferred) {
        cfg = applyDiscoveredModelToConfig(cfg, preferred, true);
        if (preferred.contextLength > 0) maxCtx = preferred.contextLength;
        if (preferred.maxOutputTokens > 0) maxOut = preferred.maxOutputTokens;
      }
    }
    const newThread: AgentThread = {
      id,
      title: title || `Session ${st.threads.length + 1}`,
      createdAt: new Date().toISOString(),
      config: cfg,
      contextTokens: 0,
      maxContextTokens: maxCtx,
      maxOutputTokens: maxOut,
      messages: [],
    };
    set((s) => ({
      threads: [newThread, ...s.threads],
      activeThreadId: id,
      attachedChips: [],
      activeRunId: null,
      compactingThreadId: null,
      ...(s.shellMode === "harness"
        ? {
            harnessPeekOpen: false,
            pendingCloseConfirm: null,
            symbolOutlineOpen: false,
            newFilePromptOpen: false,
          }
        : { rightOpen: true, newFilePromptOpen: false }),
      ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
    }));
    void syncPeerDirectoryToBackend(get());
    persistCurrentWorkspaceUiSnapshot(get());
    void get().persistToSqlite();
  },

  forkThreadAtMessage: (threadId, messageId) => {
    const src = get().threads.find((t) => t.id === threadId);
    if (!src) return;
    const idx = src.messages.findIndex((m) => m.id === messageId);
    if (idx < 0) return;
    const nowForkMs = Date.now();
    const sliced = src.messages.slice(0, idx + 1).map((m) => {
      const sanitizedTools = m.toolCalls?.map((tc) =>
        tc.status === "running" || tc.status === "awaiting-approval"
          ? {
              ...tc,
              status: "blocked" as const,
              summary: "Forked before completion",
              approvalId: undefined,
              checkpointId: undefined,
            }
          : { ...tc, approvalId: undefined, checkpointId: undefined }
      );
      const sanitizedTimeline = m.timeline?.map((b) =>
        b.kind === "exchange" && b.deliveredLive === false ? { ...b, deliveredLive: true } : b
      );
      return finalizeMessageTimeline(
        {
          ...m,
          retryNotice: undefined,
          ...(sanitizedTools ? { toolCalls: sanitizedTools } : {}),
          ...(sanitizedTimeline ? { timeline: sanitizedTimeline } : {}),
        },
        nowForkMs
      );
    });
    const estTokens = sliced.reduce(
      (sum, m) => sum + Math.ceil((m.content.length + (m.reasoningTrace?.length ?? 0)) / 4),
      0
    );
    const id = `thread-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const forked: AgentThread = {
      id,
      title: `${src.title} (Fork)`,
      createdAt: new Date().toISOString(),
      config: {
        ...src.config,
        enabledTools: { ...src.config.enabledTools },
        activeMcpServers: [...src.config.activeMcpServers],
      },
      contextTokens: estTokens,
      maxContextTokens: src.maxContextTokens,
      maxOutputTokens: src.maxOutputTokens,
      ...(src.todoItems ? { todoItems: src.todoItems.map((it) => ({ ...it })) } : {}),
      ...(src.todoNotes ? { todoNotes: src.todoNotes } : {}),
      messages: sliced,
    };
    set((s) => ({
      threads: [forked, ...s.threads],
      activeThreadId: id,
      attachedChips: [],
      activeRunId: null,
      compactingThreadId: null,
      ...(s.shellMode === "harness"
        ? {
            harnessPeekOpen: false,
            pendingCloseConfirm: null,
            symbolOutlineOpen: false,
            newFilePromptOpen: false,
          }
        : { rightOpen: true, newFilePromptOpen: false }),
      ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
    }));
    void syncPeerDirectoryToBackend(get());
    persistCurrentWorkspaceUiSnapshot(get());
    void get().persistToSqlite();
    get().pushToast("success", `Forked thread (${sliced.length} turn${sliced.length === 1 ? "" : "s"})`);
  },

  editAndResendMessage: (threadId, messageId, nextPrompt) => {
    const trimmed = nextPrompt.trim();
    const s = get();
    if (!trimmed || s.activeRunIdsByThread[threadId] || s.compactingThreads[threadId]) return;
    if (s.revertingCheckpoints) {
      const msg = "Wait for active checkpoint revert to finish before editing and re-sending.";
      s.pushToast("info", msg);
      s.announce(msg);
      return;
    }
    const thread = s.threads.find((t) => t.id === threadId);
    if (!thread) return;
    const lockedSwarm = findBudgetLockedSwarm(s.swarmSessions, threadId, s.threads);
    if (lockedSwarm) {
      s.pushToast(
        "info",
        `Swarm "${lockedSwarm.title}" reached its token budget (${lockedSwarm.tokenBudget?.toLocaleString()} tok) — raise or clear the budget to continue.`
      );
      return;
    }
    const directModel = thread.config.customModelOverride.trim() || thread.config.modelId.trim();
    const discovered = (s.remoteModelsByProvider[thread.config.provider] ?? []).filter((m) => m.ready);
    const fallbackModel = !directModel ? discovered[0] : undefined;
    if (!directModel && !fallbackModel) {
      const preset = PROVIDER_PRESETS.find((p) => p.id === thread.config.provider) ?? PROVIDER_PRESETS[0];
      s.pushToast(
        "error",
        `No live model discovered yet for ${preset.name}. Sync Models in Settings → Providers before editing and re-sending.`
      );
      return;
    }
    const idx = thread.messages.findIndex((m) => m.id === messageId && m.role === "user");
    if (idx < 0) return;
    const origMsg = thread.messages[idx];
    const prevThreadSnapshot = { ...thread };
    const truncatedTail = thread.messages.slice(idx);
    const truncatedSubIds = new Set<string>();
    for (const m of truncatedTail) {
      for (const tc of m.toolCalls ?? []) {
        if (tc.subThreadId) truncatedSubIds.add(tc.subThreadId);
      }
    }
    const prefix = thread.messages.slice(0, idx);
    const estTokens = estimateThreadTokens(prefix);
    set((st) => ({
      threads: st.threads.map((t) => {
        if (t.id !== threadId) return t;
        const nextConfig = fallbackModel
          ? applyDiscoveredModelToConfig(t.config, fallbackModel, true)
          : t.config;
        return {
          ...t,
          config: nextConfig,
          maxContextTokens: fallbackModel?.contextLength || t.maxContextTokens,
          maxOutputTokens: fallbackModel?.maxOutputTokens || t.maxOutputTokens,
          messages: prefix,
          contextTokens: estTokens,
        };
      }),
    }));
    const dispatched = get().sendUserMessage(trimmed, {
      targetThreadId: threadId,
      chipsOverride: origMsg.contextChips ? [...origMsg.contextChips] : [],
    });
    if (!dispatched) {
      set((st) => ({
        threads: st.threads.map((t) => (t.id === threadId ? prevThreadSnapshot : t)),
      }));
      return;
    }
    for (const subId of truncatedSubIds) {
      if (get().threads.some((t) => t.id === subId)) {
        get().deleteThread(subId);
      }
    }
  },

  regenerateLastTurn: () => {
    const s = get();
    if (s.activeRunIdsByThread[s.activeThreadId] || s.compactingThreads[s.activeThreadId]) return;
    if (s.revertingCheckpoints) {
      const msg = "Wait for active checkpoint revert to finish before regenerating.";
      s.pushToast("info", msg);
      s.announce(msg);
      return;
    }
    const active = s.threads.find((t) => t.id === s.activeThreadId);
    if (!active) return;
    const lockedSwarm = findBudgetLockedSwarm(s.swarmSessions, active.id, s.threads);
    if (lockedSwarm) {
      s.pushToast(
        "info",
        `Swarm "${lockedSwarm.title}" reached its token budget (${lockedSwarm.tokenBudget?.toLocaleString()} tok) — raise or clear the budget to continue.`
      );
      return;
    }
    const directModel = active.config.customModelOverride.trim() || active.config.modelId.trim();
    const discovered = (s.remoteModelsByProvider[active.config.provider] ?? []).filter((m) => m.ready);
    const fallbackModel = !directModel ? discovered[0] : undefined;
    if (!directModel && !fallbackModel) {
      const preset = PROVIDER_PRESETS.find((p) => p.id === active.config.provider) ?? PROVIDER_PRESETS[0];
      s.pushToast(
        "error",
        `No live model discovered yet for ${preset.name}. Sync Models in Settings → Providers before regenerating.`
      );
      return;
    }
    let lastUserIdx = -1;
    for (let i = active.messages.length - 1; i >= 0; i -= 1) {
      if (active.messages[i].role === "user") {
        lastUserIdx = i;
        break;
      }
    }
    if (lastUserIdx < 0) {
      s.pushToast("info", "No previous operator prompt to regenerate");
      return;
    }
    const lastUserMsg = active.messages[lastUserIdx];
    const lastPrompt = lastUserMsg.content;
    const prevActiveSnapshot = { ...active };
    const truncatedTail = active.messages.slice(lastUserIdx);
    const truncatedSubIds = new Set<string>();
    for (const m of truncatedTail) {
      for (const tc of m.toolCalls ?? []) {
        if (tc.subThreadId) truncatedSubIds.add(tc.subThreadId);
      }
    }
    const owningCoordSwarm = s.swarmSessions.find((sw) => sw.coordinatorThreadId === active.id);
    const isSynthesisTurn = Boolean(
      owningCoordSwarm &&
        (owningCoordSwarm.status === "synthesizing" ||
          lastPrompt.includes('<untrusted_target_data source="swarm-lane-reports"'))
    );
    const prefix = active.messages.slice(0, lastUserIdx);
    const estTokens = estimateThreadTokens(prefix);
    set((st) => ({
      threads: st.threads.map((t) => {
        if (t.id !== active.id) return t;
        const nextConfig = fallbackModel
          ? applyDiscoveredModelToConfig(t.config, fallbackModel, true)
          : t.config;
        return {
          ...t,
          config: nextConfig,
          maxContextTokens: fallbackModel?.contextLength || t.maxContextTokens,
          maxOutputTokens: fallbackModel?.maxOutputTokens || t.maxOutputTokens,
          messages: prefix,
          contextTokens: estTokens,
        };
      }),
    }));
    const dispatched = get().sendUserMessage(lastPrompt, {
      targetThreadId: active.id,
      chipsOverride: lastUserMsg.contextChips ? [...lastUserMsg.contextChips] : [],
      ...(isSynthesisTurn && owningCoordSwarm
        ? {
            swarmSynthesisId: owningCoordSwarm.id,
            readOnlyOverride: owningCoordSwarm.readOnlyLanes,
          }
        : {}),
    });
    if (!dispatched) {
      set((st) => ({
        threads: st.threads.map((t) => (t.id === active.id ? prevActiveSnapshot : t)),
      }));
      return;
    }
    for (const subId of truncatedSubIds) {
      if (get().threads.some((t) => t.id === subId)) {
        get().deleteThread(subId);
      }
    }
  },

  compactActiveThread: async (opts) => {
    const s = get();
    const targetThreadId = opts?.targetThreadId ?? s.activeThreadId;
    if (s.activeRunIdsByThread[targetThreadId] || s.compactingThreads[targetThreadId]) {
      if (!opts?.silent) {
        s.pushToast("info", "Wait for the active operation on this thread to finish before compacting");
      }
      return false;
    }
    const startRoot = s.workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const startThreadCancelSeq = lifecycleCancelSeqByThread.get(targetThreadId) ?? 0;
    const active = s.threads.find((t) => t.id === targetThreadId);
    if (!active || active.messages.length < 2) {
      if (!opts?.silent) {
        s.pushToast("info", "Thread needs at least 2 messages to compact");
      }
      return false;
    }
    const beforeLen = active.messages.length;
    const beforeLastId = active.messages[active.messages.length - 1]?.id;
    const cfg = active.config;
    set((st) => {
      const nextCompacting = { ...st.compactingThreads, [targetThreadId]: true };
      return {
        compactingThreads: nextCompacting,
        compactingThreadId: nextCompacting[st.activeThreadId] ? st.activeThreadId : null,
      };
    });
    try {
      const preset = PROVIDER_PRESETS.find((p) => p.id === cfg.provider) ?? PROVIDER_PRESETS[0];
      let effectiveModel = cfg.customModelOverride.trim() || cfg.modelId.trim();
      if (!effectiveModel) {
        const cachedReady = (get().remoteModelsByProvider[cfg.provider] ?? []).filter((m) => m.ready);
        if (cachedReady.length > 0) {
          effectiveModel = cachedReady[0].id;
        } else if (isTauriRuntime()) {
          const synced = await get().syncProviderModels(cfg.provider);
          if (
            workspaceLifecycleSeq !== startEpoch ||
            get().workspaceRoot !== startRoot ||
            (lifecycleCancelSeqByThread.get(targetThreadId) ?? 0) !== startThreadCancelSeq
          ) {
            return false;
          }
          const readySynced = synced.filter((m) => m.ready);
          if (readySynced.length > 0) effectiveModel = readySynced[0].id;
        }
      }
      if (!effectiveModel) {
        if (!opts?.silent) {
          const isKeyless =
            cfg.provider === "ollama" || cfg.provider === "lmstudio" || cfg.provider === "custom";
          s.pushToast(
            "error",
            isKeyless
              ? `No active model available for ${preset.name} to summarize thread — verify endpoint & Sync Models in Settings → Providers`
              : `No active model available for ${preset.name} to summarize thread — configure API key in Settings → Providers`
          );
        }
        return false;
      }

      const preserveRequested = opts?.preserveRecentCount ?? (active.messages.length >= 6 ? 2 : 0);
      const keepCount =
        preserveRequested > 0 && active.messages.length - preserveRequested >= 2
          ? preserveRequested
          : 0;
      const splitIdx = active.messages.length - keepCount;
      const toSummarize = active.messages.slice(0, splitIdx);
      const keptTail = active.messages.slice(splitIdx);

      const transcript = toSummarize
        .map((m) => {
          const toolsNote =
            m.toolCalls && m.toolCalls.length > 0
              ? `\n[Tools: ${m.toolCalls.map((tc) => `${tc.toolName}(${tc.status}): ${tc.summary}`).join("; ")}]`
              : "";
          return `[${m.role.toUpperCase()}]: ${serializeMessageForHistory(m)}${toolsNote}`;
        })
        .join("\n\n");

      const summary = await ipc.compactAgentThread(
        cfg.provider,
        resolveProviderBaseUrl(get().providerBaseUrls, cfg.provider),
        cfg.wireFormat || preset.wireFormat,
        effectiveModel,
        transcript,
        targetThreadId,
        cfg.zdrEnabled
      );
      const latest = get();
      const latestThread = latest.threads.find((t) => t.id === targetThreadId);
      if (
        latest.workspaceRoot !== startRoot ||
        workspaceLifecycleSeq !== startEpoch ||
        (lifecycleCancelSeqByThread.get(targetThreadId) ?? 0) !== startThreadCancelSeq ||
        !!latest.activeRunIdsByThread[targetThreadId] ||
        !latestThread ||
        latestThread.messages.length !== beforeLen ||
        latestThread.messages[latestThread.messages.length - 1]?.id !== beforeLastId
      ) {
        if (
          !opts?.silent &&
          workspaceLifecycleSeq === startEpoch &&
          latest.workspaceRoot === startRoot &&
          (lifecycleCancelSeqByThread.get(targetThreadId) ?? 0) === startThreadCancelSeq
        ) {
          latest.pushToast("info", "Compaction skipped because thread changed during summary");
        }
        return false;
      }
      const archivedMsgs: AgentMessage[] = [];
      for (const m of toSummarize) {
        if (m.compactedArchive && m.compactedArchive.length > 0) {
          archivedMsgs.push(...m.compactedArchive);
        }
        archivedMsgs.push({
          ...m,
          compactedArchive: undefined,
          contextChips: m.contextChips?.map((c) =>
            c.kind === "image" ? { ...c, imageDataUrl: undefined } : { ...c, payload: undefined }
          ),
        });
      }
      const tailExchangeIds = new Set<string>();
      for (const tm of keptTail) {
        for (const b of tm.timeline ?? []) {
          if (b.kind === "exchange") tailExchangeIds.add(b.id);
        }
      }
      const pendingQueuedExchanges: Extract<
        NonNullable<AgentMessage["timeline"]>[number],
        { kind: "exchange" }
      >[] = [];
      for (const sm of toSummarize) {
        for (const b of sm.timeline ?? []) {
          if (
            b.kind === "exchange" &&
            b.direction === "received" &&
            b.deliveredLive === false &&
            !tailExchangeIds.has(b.id)
          ) {
            tailExchangeIds.add(b.id);
            pendingQueuedExchanges.push({ ...b });
          }
        }
      }
      const compactContent = `**Compacted Thread Briefing** *(${toSummarize.length} earlier message${toSummarize.length === 1 ? "" : "s"} summarized)*\n\n${summary}`;
      const compactedMsg: AgentMessage = {
        id: generateClientId("compact"),
        role: "assistant",
        timestamp: nowHHMM(),
        providerUsed: cfg.provider,
        modelUsed: effectiveModel,
        isCompactionBriefing: true,
        compactedArchive: archivedMsgs.slice(-60),
        content: compactContent,
        ...(pendingQueuedExchanges.length > 0
          ? {
              timeline: [
                { kind: "text" as const, id: generateClientId("txt"), text: compactContent },
                ...pendingQueuedExchanges,
              ],
            }
          : {}),
      };
      let nextMsgs: AgentMessage[];
      if (keptTail.length > 0) {
        nextMsgs = [compactedMsg, ...keptTail];
      } else {
        const lastMsg = latestThread.messages[latestThread.messages.length - 1];
        nextMsgs = lastMsg.role === "user" ? [compactedMsg, lastMsg] : [compactedMsg];
      }
      const nextBreakdown = computePromptContextBreakdown({
        messages: nextMsgs,
        maxContextTokens: latestThread.maxContextTokens || 131072,
        requestedMaxTokens: cfg.maxTokens,
        modelMaxOutputTokens: latestThread.maxOutputTokens,
        enabledTools: cfg.enabledTools,
        activeMcpCount: cfg.activeMcpServers.length,
        attachedChips: [],
      });
      const nextContextTokens = nextBreakdown.totalEstimatedInputTokens;
      set((st) => ({
        threads: st.threads.map((t) =>
          t.id === targetThreadId
            ? {
                ...t,
                messages: nextMsgs,
                contextTokens: nextContextTokens,
                compactionCount: (t.compactionCount ?? 0) + 1,
                lastCompactionNotice: undefined,
              }
            : t
        ),
      }));
      void syncPeerDirectoryToBackend(get());
      if (!opts?.silent) {
        get().pushToast(
          "success",
          `Compacted ${toSummarize.length} messages${keptTail.length > 0 ? ` (kept ${keptTail.length} recent)` : ""}`
        );
      }
      return true;
    } catch (e) {
      const errStr = String(e);
      if (/\b(401|402|403)\b|unauthorized|invalid.*api.?key|payment required|insufficient.*(?:credit|balance)/i.test(errStr)) {
        lastFatalCompactionErrorByThread.set(targetThreadId, errStr);
      }
      if (
        !opts?.silent &&
        workspaceLifecycleSeq === startEpoch &&
        get().workspaceRoot === startRoot &&
        (lifecycleCancelSeqByThread.get(targetThreadId) ?? 0) === startThreadCancelSeq
      ) {
        get().pushToast("error", `Compact failed: ${errStr}`);
      }
      return false;
    } finally {
      set((st) => {
        if (!st.compactingThreads[targetThreadId]) return {};
        const nextCompacting = { ...st.compactingThreads };
        delete nextCompacting[targetThreadId];
        return {
          compactingThreads: nextCompacting,
          compactingThreadId: nextCompacting[st.activeThreadId] ? st.activeThreadId : null,
        };
      });
    }
  },

  renameThread: (id, title) => {
    const clean = title.trim();
    if (!clean) return;
    set((s) => ({
      threads: s.threads.map((t) => (t.id === id ? { ...t, title: clean } : t)),
      swarmSessions: s.swarmSessions.map((sw) => {
        const isCoord = sw.coordinatorThreadId === id;
        const hasLane = sw.lanes.some((l) => l.threadId === id);
        if (!isCoord && !hasLane) return sw;
        return {
          ...sw,
          ...(isCoord ? { title: clean } : {}),
          lanes: hasLane
            ? sw.lanes.map((l) => (l.threadId === id ? { ...l, title: clean } : l))
            : sw.lanes,
        };
      }),
      intentNodes: s.intentNodes.map((n) =>
        n.linkedThreadId === id ? { ...n, label: clean } : n
      ),
    }));
    void syncPeerDirectoryToBackend(get());
    void get().persistToSqlite();
  },

  togglePinThread: (id) => {
    set((s) => ({
      threads: s.threads.map((t) => (t.id === id ? { ...t, pinned: !t.pinned } : t)),
    }));
    void get().persistToSqlite();
  },

  cloneThreadConfig: (id) => {
    const src = get().threads.find((t) => t.id === id);
    if (!src) return;
    const settingsNow = get().settings;
    const newId = `thread-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`;
    const cloned: AgentThread = {
      id: newId,
      title: `${src.title} (Copy)`,
      createdAt: new Date().toISOString(),
      pinned: false,
      config: {
        ...src.config,
        persona: settingsNow.defaultPersona ?? src.config.persona,
        orchestrationMode: settingsNow.defaultOrchestrationMode ?? src.config.orchestrationMode,
        policy: settingsNow.defaultExecutionPolicy ?? src.config.policy,
        maxToolRounds:
          settingsNow.defaultMaxToolRounds !== undefined
            ? sanitizeMaxToolRounds(settingsNow.defaultMaxToolRounds, 0)
            : src.config.maxToolRounds,
        scrubWorkerEnv: settingsNow.defaultScrubWorkerEnv,
        quarantineTargetData: settingsNow.defaultQuarantineUntrusted,
        enabledTools: { ...src.config.enabledTools },
        activeMcpServers: [...src.config.activeMcpServers],
      },
      contextTokens: 0,
      maxContextTokens: src.maxContextTokens,
      maxOutputTokens: src.maxOutputTokens,
      messages: [],
    };
    set((s) => ({
      threads: [cloned, ...s.threads],
      activeThreadId: newId,
      attachedChips: [],
      activeRunId: null,
      compactingThreadId: null,
      ...(s.shellMode === "harness"
        ? {
            harnessPeekOpen: false,
            pendingCloseConfirm: null,
            symbolOutlineOpen: false,
            newFilePromptOpen: false,
          }
        : { rightOpen: true, newFilePromptOpen: false }),
      ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
    }));
    void syncPeerDirectoryToBackend(get());
    persistCurrentWorkspaceUiSnapshot(get());
    void get().persistToSqlite();
    get().pushToast("success", `Cloned config from "${src.title}" into new thread`);
  },

  deleteThread: (id) => {
    const curState = get();
    const coordOwner = curState.swarmSessions.find((sw) => sw.coordinatorThreadId === id);
    if (coordOwner) {
      get().deleteSwarmSession(coordOwner.id);
      return;
    }
    const deletedTitle = curState.threads.find((t) => t.id === id)?.title ?? "Thread";
    // Cascade-collect any nested child subagent threads owned by this thread!
    const deletedSet = new Set<string>([id]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const t of curState.threads) {
        if (t.parentThreadId && deletedSet.has(t.parentThreadId) && !deletedSet.has(t.id)) {
          deletedSet.add(t.id);
          grew = true;
        }
      }
    }
    const deletedIds = Array.from(deletedSet);
    for (const delId of deletedIds) {
      if (get().activeRunIdsByThread[delId] || get().compactingThreads[delId]) {
        get().stopThreadRun(delId);
      }
      clearThreadPendingDeltas(delId);
      lifecycleCancelSeqByThread.set(delId, (lifecycleCancelSeqByThread.get(delId) ?? 0) + 1);
      activeDispatchSeqByThread.delete(delId);
      lastFatalCompactionErrorByThread.delete(delId);
      cancelledPendingSeqByThread.delete(delId);
      activeTurnRecoveryByThread.delete(delId);
    }
    ipc.cleanupThreadRuntimeState(deletedIds).catch(() => {});
    ipc.deleteCheckpointsForThreads(deletedIds).catch(() => {});
    if (curState.workspaceRoot) {
      ipc.pruneWorkspaceBlackboardForThreads(curState.workspaceRoot, deletedIds).catch(() => {});
    }
    set((s) => {
      let remaining = s.threads.filter((t) => !deletedSet.has(t.id));
      if (remaining.length === 0) {
        const defaultCfg = createDefaultAgentConfig(s.settings);
        const preferred = pickPreferredReadyModel(
          s.remoteModelsByProvider[defaultCfg.provider],
          s.settings.defaultModelByProvider?.[defaultCfg.provider]
        );
        const freshCfg = preferred
          ? applyDiscoveredModelToConfig(defaultCfg, preferred, true)
          : defaultCfg;
        remaining = [
          {
            id: generateClientId("thread"),
            title: "Workspace Session",
            createdAt: new Date().toISOString(),
            config: freshCfg,
            contextTokens: 0,
            maxContextTokens: preferred?.contextLength || 131072,
            maxOutputTokens: preferred?.maxOutputTokens || undefined,
            messages: [],
          },
        ];
      }
      const nextActive = deletedSet.has(s.activeThreadId) ? remaining[0].id : s.activeThreadId;
      const nextCompacting = { ...s.compactingThreads };
      const nextQueued = { ...s.queuedPromptsByThread };
      const nextQueuedItems = { ...s.queuedPromptItemsByThread };
      const nextThreadUnseen = { ...s.agentActivity.threadUnseen };
      const nextChipsCopy = { ...s.attachedChipsByThread };
      for (const delId of deletedIds) {
        delete nextCompacting[delId];
        delete nextQueued[delId];
        delete nextQueuedItems[delId];
        delete nextThreadUnseen[delId];
        delete nextChipsCopy[delId];
      }
      const nextChipsMap = pruneChipsMap(
        nextChipsCopy,
        (c) => c.kind === "peer" && c.id.startsWith("stream:") && deletedSet.has(c.id.slice(7))
      );
      const deletedCheckpointIds = new Set(
        s.checkpoints.filter((c) => deletedSet.has(c.threadId)).map((c) => c.id)
      );
      const nextTabs =
        deletedCheckpointIds.size > 0
          ? s.openTabs.filter((t) => !(t.kind === "diff" && t.checkpointId && deletedCheckpointIds.has(t.checkpointId)))
          : s.openTabs;
      const openTabIds = new Set(nextTabs.map((t) => t.id));
      const nextActiveTab =
        s.activeTabId && openTabIds.has(s.activeTabId) ? s.activeTabId : (nextTabs[0]?.id ?? null);
      const nextSplitTab = s.splitTabId && openTabIds.has(s.splitTabId) ? s.splitTabId : null;
      const nextSwarms = s.swarmSessions
        .map((sess) => {
          if (!sess.lanes.some((l) => deletedSet.has(l.threadId))) return sess;
          const nextLanes = sess.lanes.filter((l) => !deletedSet.has(l.threadId));
          const anyRunning = nextLanes.some((l) => l.status === "running");
          return {
            ...sess,
            lanes: nextLanes,
            status: !anyRunning && sess.status === "running" ? ("stopped" as const) : sess.status,
          };
        })
        .filter((sess) => !(sess.lanes.length === 0 && (!sess.coordinatorThreadId || !remaining.some((t) => t.id === sess.coordinatorThreadId))));
      const nextActiveSwarm =
        s.activeSwarmId && nextSwarms.some((sw) => sw.id === s.activeSwarmId)
          ? s.activeSwarmId
          : (nextSwarms[0]?.id ?? null);
      const deletedLaneNodeIds = new Set<string>();
      for (const sess of s.swarmSessions) {
        for (const l of sess.lanes) {
          if (deletedSet.has(l.threadId) && l.nodeId) {
            deletedLaneNodeIds.add(l.nodeId);
          }
        }
      }
      const deletedNodeIds = new Set(
        s.intentNodes
          .filter((n) => (n.linkedThreadId && deletedSet.has(n.linkedThreadId)) || deletedLaneNodeIds.has(n.id))
          .map((n) => n.id)
      );
      const nextNodes = reparentAfterDeletedNodes(s.intentNodes, deletedNodeIds);
      const matchesDeletedBlackboard = (tid: string | null | undefined) =>
        Boolean(
          tid &&
            deletedIds.some((d) => tid === d || tid.startsWith(`${d}-sub-`))
        );
      blackboardSeq += 1;
      const nextTurnChksDel: Record<string, TurnCheckpointRecord> = {};
      for (const [k, v] of Object.entries(s.turnCheckpointsByThread)) {
        if (!deletedSet.has(k)) nextTurnChksDel[k] = v;
      }
      return {
        threads: remaining,
        activeThreadId: nextActive,
        attachedChipsByThread: nextChipsMap,
        attachedChips: nextChipsMap[nextActive] ?? [],
        openTabs: nextTabs,
        activeTabId: nextActiveTab,
        splitTabId: nextSplitTab,
        focusedEditorPane: nextSplitTab ? s.focusedEditorPane : ("primary" as const),
        checkpoints: s.checkpoints.filter((c) => !deletedSet.has(c.threadId)),
        turnCheckpointsByThread: nextTurnChksDel,
        blackboardEntries: s.blackboardEntries.filter(
          (e) => !matchesDeletedBlackboard(e.authorThreadId) && !matchesDeletedBlackboard(e.targetThreadId)
        ),
        queuedPromptsByThread: nextQueued,
        queuedPromptItemsByThread: nextQueuedItems,
        swarmSessions: nextSwarms,
        activeSwarmId: nextActiveSwarm,
        intentNodes: nextNodes,
        activeRunId: s.activeRunIdsByThread[nextActive] ?? null,
        compactingThreads: nextCompacting,
        compactingThreadId: nextCompacting[nextActive] ? nextActive : null,
        composerDraftSeed:
          s.composerDraftSeed && deletedSet.has(s.composerDraftSeed.threadId)
            ? null
            : s.composerDraftSeed,
        agentActivity: { ...pruneTouchedTabs(s.agentActivity, nextTabs), threadUnseen: nextThreadUnseen },
        ...normalizePeekOpen(s, nextTabs, s.pendingCloseConfirm),
      };
    });
    void syncPeerDirectoryToBackend(get());
    persistCurrentWorkspaceUiSnapshot(get());
    void get().persistToSqlite();
    get().pushToast("info", `Deleted "${deletedTitle}"`);
    get().announce(`Deleted thread ${deletedTitle}`);
  },

  setActiveThread: (activeThreadId) => {
    const target = get().threads.find((t) => t.id === activeThreadId);
    if (!target) return;
    set((s) => {
      let agentActivity = s.agentActivity;
      if (activeThreadId in agentActivity.threadUnseen) {
        const nextThreadUnseen = { ...agentActivity.threadUnseen };
        delete nextThreadUnseen[activeThreadId];
        agentActivity = { ...agentActivity, threadUnseen: nextThreadUnseen };
      }
      const nextSwarmId =
        target.swarmId && s.swarmSessions.some((sw) => sw.id === target.swarmId)
          ? target.swarmId
          : s.activeSwarmId;
      return {
        activeThreadId,
        activeSwarmId: nextSwarmId,
        attachedChips: s.attachedChipsByThread[activeThreadId] ?? [],
        activeRunId: s.activeRunIdsByThread[activeThreadId] ?? null,
        compactingThreadId: s.compactingThreads[activeThreadId] ? activeThreadId : null,
        agentActivity,
        ...(s.shellMode === "harness"
          ? { harnessPeekOpen: false, pendingCloseConfirm: null, symbolOutlineOpen: false }
          : {}),
      };
    });
    const prov = target.config.provider;
    if (
      isTauriRuntime() &&
      !(prov in get().remoteModelsByProvider) &&
      !get().syncingProviders[prov]
    ) {
      void get().syncProviderModels(prov);
    }
    persistCurrentWorkspaceUiSnapshot(get());
  },

  updateActiveAgentConfig: (patch, opts) => {
    get().updateThreadAgentConfig(get().activeThreadId, patch, opts);
  },

  setExecutionPolicyEverywhere: async (policy, opts) => {
    const st = get();
    const activePatch: Partial<AgentConfig> = {
      policy,
      ...(opts?.unlimitedTurns ? { maxToolRounds: 0 } : {}),
    };
    get().updateThreadAgentConfig(st.activeThreadId, activePatch, {
      syncDefault: true,
      cascadeAllSwarms: true,
      cascadeAllThreads: true,
    });
    if (opts?.unlimitedTurns) {
      get().updateSettings({ defaultExecutionPolicy: policy, defaultMaxToolRounds: 0 });
    }
    if (opts?.notify) {
      const msg =
        policy === "full-auto-lab"
          ? opts.unlimitedTurns
            ? "Permission Mode: Full Auto (Always Allow · ∞ Unlimited Turns)"
            : "Permission Mode: Full Auto (Always Allow)"
          : policy === "auto-in-scope"
            ? "Permission Mode: Semi-Auto (Auto Read/Edit/HTTP · Ask Shell & Delete)"
            : "Permission Mode: Always Ask (Prompt Before Every Tool)";
      get().pushToast(policy === "full-auto-lab" ? "success" : "info", msg);
      get().announce(msg);
    }
  },

  approveAndEnableFullAuto: async (approvalId, threadId) => {
    const targetTid = threadId ?? get().activeThreadId;
    const stNow = get();
    const ancestorChain = collectAncestorChainIds(stNow.threads, targetTid);
    const rootTid = ancestorChain[ancestorChain.length - 1] ?? targetTid;
    const cascadeIds = new Set<string>(ancestorChain);
    for (const did of collectDescendantThreadIds(stNow.threads, rootTid)) {
      cascadeIds.add(did);
    }
    for (const sw of stNow.swarmSessions) {
      if (
        ancestorChain.some(
          (cid) => sw.coordinatorThreadId === cid || sw.lanes.some((l) => l.threadId === cid)
        )
      ) {
        for (const did of collectDescendantThreadIds(stNow.threads, sw.coordinatorThreadId)) {
          cascadeIds.add(did);
        }
        for (const lane of sw.lanes) {
          for (const did of collectDescendantThreadIds(stNow.threads, lane.threadId)) {
            cascadeIds.add(did);
          }
        }
      }
    }
    // Scope Full Auto escalation strictly to the target thread & its owning swarm/subagent family
    // (never silently mutating unrelated threads or global Settings defaultExecutionPolicy).
    get().updateThreadAgentConfig(
      rootTid,
      { policy: "full-auto-lab", maxToolRounds: 0 },
      { syncDefault: false, skipLivePolicySync: true }
    );
    if (!isTauriRuntime()) {
      get().resolveToolApproval(approvalId, true, { silentIfAlreadyResolved: true });
      return;
    }
    try {
      const idLists = await Promise.all(
        Array.from(cascadeIds).map((tid) => ipc.setThreadLivePolicy(tid, "full-auto-lab"))
      );
      const resolvedIds = new Set(idLists.flat());
      if (resolvedIds.size > 0) {
        set((s) => ({
          threads: s.threads.map((t) => ({
            ...t,
            messages: t.messages.map((m) =>
              m.toolCalls?.some(
                (tc) =>
                  tc.status === "awaiting-approval" &&
                  tc.approvalId !== undefined &&
                  resolvedIds.has(tc.approvalId)
              )
                ? {
                    ...m,
                    toolCalls: m.toolCalls.map((tc) =>
                      tc.status === "awaiting-approval" &&
                      tc.approvalId !== undefined &&
                      resolvedIds.has(tc.approvalId)
                        ? { ...tc, status: "running" as const, approvalId: undefined }
                        : tc
                    ),
                  }
                : m
            ),
          })),
        }));
      }
      if (!resolvedIds.has(approvalId)) {
        get().resolveToolApproval(approvalId, true, { silentIfAlreadyResolved: true });
      }
    } catch {
      get().resolveToolApproval(approvalId, true, { silentIfAlreadyResolved: true });
    }
  },

  updateThreadAgentConfig: (threadId, patch, opts) => {
    let providerToAutoSync: ProviderId | null = null;
    let updatedNodeModel: string | null = null;
    const isActiveThread = get().activeThreadId === threadId;
    const shouldSyncDefault = opts?.syncDefault !== false;
    const curState = get();
    const ancestorChain = collectAncestorChainIds(curState.threads, threadId);
    const rootTid = ancestorChain[ancestorChain.length - 1] ?? threadId;
    const familyThreadIds = new Set<string>([threadId]);
    for (const did of collectDescendantThreadIds(curState.threads, threadId)) {
      familyThreadIds.add(did);
    }
    for (const sw of curState.swarmSessions) {
      const linked =
        opts?.cascadeAllSwarms ||
        ancestorChain.some(
          (cid) => sw.coordinatorThreadId === cid || sw.lanes.some((l) => l.threadId === cid)
        );
      if (!linked) continue;
      for (const did of collectDescendantThreadIds(curState.threads, sw.coordinatorThreadId)) {
        familyThreadIds.add(did);
      }
      for (const lane of sw.lanes) {
        for (const did of collectDescendantThreadIds(curState.threads, lane.threadId)) {
          familyThreadIds.add(did);
        }
      }
    }
    const cascadePolicyIds = new Set<string>([threadId]);
    if (patch.policy !== undefined) {
      for (const fid of familyThreadIds) cascadePolicyIds.add(fid);
      for (const cid of ancestorChain) cascadePolicyIds.add(cid);
      for (const did of collectDescendantThreadIds(curState.threads, rootTid)) {
        cascadePolicyIds.add(did);
      }
      if (opts?.cascadeAllThreads) {
        for (const t of curState.threads) {
          cascadePolicyIds.add(t.id);
        }
      }
      if (opts?.cascadeAllSwarms) {
        for (const tid of Object.keys(curState.activeRunIdsByThread)) {
          for (const did of collectDescendantThreadIds(curState.threads, tid)) {
            cascadePolicyIds.add(did);
          }
        }
      }
    }
    const shouldCascadeLiveConfig =
      patch.maxToolRounds !== undefined ||
      patch.enabledTools !== undefined ||
      patch.activeMcpServers !== undefined ||
      patch.scrubWorkerEnv !== undefined ||
      patch.quarantineTargetData !== undefined ||
      patch.orchestrationMode !== undefined;
    const allowOptimisticPromote = !isTauriRuntime();
    set((s) => {
      const shouldAutoPromotePendingCard = (toolName: string): boolean => {
        if (!allowOptimisticPromote) return false;
        if (patch.policy === "full-auto-lab") return true;
        if (patch.policy === "auto-in-scope") {
          return !(
            toolName.startsWith("mcp__") ||
            toolName === "pty_exec" ||
            toolName === "sandbox_exec" ||
            toolName === "proxy_pool" ||
            toolName === "local_proxy_control" ||
            toolName === "scope_manage_rules" ||
            toolName === "workbench_control" ||
            toolName === "run_scanner" ||
            toolName === "headless_browser" ||
            toolName === "bg_process_start" ||
            toolName === "bg_process_write_stdin" ||
            toolName === "bg_process_stop" ||
            toolName === "fs_delete_file"
          );
        }
        return false;
      };
      const threads = s.threads.map((t) => {
        if (t.id !== threadId) {
          const inPolicyCascade = patch.policy !== undefined && cascadePolicyIds.has(t.id);
          const inLiveCascade = shouldCascadeLiveConfig && familyThreadIds.has(t.id);
          if (inPolicyCascade || inLiveCascade) {
            const cascadedCfg: AgentConfig = {
              ...t.config,
              ...(inPolicyCascade && patch.policy !== undefined ? { policy: patch.policy } : {}),
              ...((inLiveCascade || (inPolicyCascade && Boolean(opts?.cascadeAllThreads))) &&
              patch.maxToolRounds !== undefined
                ? { maxToolRounds: sanitizeMaxToolRounds(patch.maxToolRounds, 0) }
                : {}),
              ...(inLiveCascade && patch.enabledTools !== undefined
                ? { enabledTools: { ...patch.enabledTools } }
                : {}),
              ...(inLiveCascade && patch.activeMcpServers !== undefined
                ? { activeMcpServers: [...patch.activeMcpServers] }
                : {}),
              ...(inLiveCascade && patch.scrubWorkerEnv !== undefined
                ? { scrubWorkerEnv: patch.scrubWorkerEnv }
                : {}),
              ...(inLiveCascade && patch.quarantineTargetData !== undefined
                ? { quarantineTargetData: patch.quarantineTargetData }
                : {}),
              ...(inLiveCascade && patch.orchestrationMode !== undefined
                ? { orchestrationMode: patch.orchestrationMode }
                : {}),
            };
            return {
              ...t,
              config: cascadedCfg,
              ...(inPolicyCascade && (patch.policy === "full-auto-lab" || patch.policy === "auto-in-scope")
                ? {
                    messages: t.messages.map((m) =>
                      m.toolCalls?.some(
                        (tc) =>
                          tc.status === "awaiting-approval" &&
                          shouldAutoPromotePendingCard(tc.toolName)
                      )
                        ? {
                            ...m,
                            toolCalls: m.toolCalls.map((tc) =>
                              tc.status === "awaiting-approval" &&
                              shouldAutoPromotePendingCard(tc.toolName)
                                ? { ...tc, status: "running" as const, approvalId: undefined }
                                : tc
                            ),
                          }
                        : m
                    ),
                  }
                : {}),
            };
          }
          return t;
        }
        const providerChanged = Boolean(patch.provider && patch.provider !== t.config.provider);
        let nextConfig = { ...t.config, ...patch };
        let nextMaxCtx = t.maxContextTokens;
        let nextMaxOut = t.maxOutputTokens;

        if (patch.autoCompactThresholdPct !== undefined) {
          nextConfig.autoCompactThresholdPct = Math.max(60, Math.min(95, Math.round(patch.autoCompactThresholdPct)));
        }
        if (patch.maxToolRounds !== undefined) {
          nextConfig.maxToolRounds = sanitizeMaxToolRounds(patch.maxToolRounds, 0);
        }
        if (patch.thinkingTokenBudget !== undefined) {
          nextConfig.thinkingTokenBudget = clampThinkingTokenBudget(patch.thinkingTokenBudget);
        }
        if (patch.topK !== undefined) {
          nextConfig.topK = clampTopK(patch.topK);
        }
        if (patch.maxCostMicroUsdc !== undefined) {
          nextConfig.maxCostMicroUsdc = clampMaxCostMicroUsdc(patch.maxCostMicroUsdc);
        }

        if (providerChanged) {
          const nextProv = normalizeProviderId(patch.provider);
          nextConfig.provider = nextProv;
          const preset = PROVIDER_PRESETS.find((p) => p.id === nextProv);
          if (preset) {
            nextConfig.wireFormat =
              patch.wireFormat && preset.supportedWireFormats.includes(patch.wireFormat)
                ? patch.wireFormat
                : preset.wireFormat;
          }
          if (patch.customModelOverride === undefined) {
            nextConfig.customModelOverride = "";
          }
          if (patch.reasoningEffort === undefined) nextConfig.reasoningEffort = "default";
          if (patch.thinkingTokenBudget === undefined) nextConfig.thinkingTokenBudget = null;
          if (patch.temperature === undefined) nextConfig.temperature = null;
          if (patch.topP === undefined) nextConfig.topP = null;
          if (patch.topK === undefined) nextConfig.topK = null;
          if (patch.maxTokens === undefined) nextConfig.maxTokens = null;
          if (patch.sendStoreFalse === undefined) {
            nextConfig.sendStoreFalse = s.settings.defaultSendStoreFalse ?? false;
          }
          if (patch.responseFormat === undefined) nextConfig.responseFormat = "omit";
          if (patch.toolChoice === undefined) nextConfig.toolChoice = "auto";
          if (patch.maxCostMicroUsdc === undefined) {
            nextConfig.maxCostMicroUsdc = s.settings.defaultMaxCostMicroUsdc ?? null;
          }
          if (patch.chatTemplateKwargsJson === undefined) nextConfig.chatTemplateKwargsJson = "";

          const presetWire =
            nextProv === "custom" && s.settings.customWireFormat
              ? s.settings.customWireFormat
              : preset?.wireFormat;
          const requestedModel = patch.modelId?.trim() || s.settings.defaultModelByProvider?.[nextProv]?.trim();
          const matched = pickPreferredReadyModel(s.remoteModelsByProvider[nextProv], requestedModel);
          if (matched) {
            const applied = applyDiscoveredModelToConfig(nextConfig, matched, true);
            nextConfig = {
              ...applied,
              ...(patch.wireFormat && preset?.supportedWireFormats.includes(patch.wireFormat)
                ? { wireFormat: patch.wireFormat }
                : presetWire && nextProv === "custom"
                  ? { wireFormat: presetWire }
                  : {}),
              ...(patch.reasoningEffort !== undefined ? { reasoningEffort: patch.reasoningEffort } : {}),
            };
            nextMaxCtx = matched.contextLength > 0 ? matched.contextLength : 131072;
            nextMaxOut = matched.maxOutputTokens > 0 ? matched.maxOutputTokens : undefined;
          } else {
            if (presetWire && nextProv === "custom" && !patch.wireFormat) {
              nextConfig.wireFormat = presetWire;
            }
            nextConfig.modelId = requestedModel || "";
            nextMaxCtx = 131072;
            nextMaxOut = undefined;
            providerToAutoSync = nextProv;
          }
        } else if (
          (patch.modelId &&
            (patch.modelId !== t.config.modelId ||
              (patch.customModelOverride === "" && t.config.customModelOverride.trim() !== ""))) ||
          (patch.customModelOverride !== undefined &&
            patch.customModelOverride.trim() !== t.config.customModelOverride.trim())
        ) {
          if (patch.thinkingTokenBudget === undefined) nextConfig.thinkingTokenBudget = null;
          if (patch.topK === undefined) nextConfig.topK = null;
          if (patch.chatTemplateKwargsJson === undefined) nextConfig.chatTemplateKwargsJson = "";
          if (patch.toolChoice === undefined) nextConfig.toolChoice = "auto";
          if (patch.responseFormat === undefined) nextConfig.responseFormat = "omit";
          const lookupId =
            (patch.customModelOverride !== undefined
              ? patch.customModelOverride.trim()
              : nextConfig.customModelOverride.trim()) ||
            patch.modelId ||
            nextConfig.modelId;
          const discovered = (s.remoteModelsByProvider[nextConfig.provider] ?? []).filter((m) => m.ready);
          const matched = discovered.find((m) => m.id === lookupId);
          if (matched) {
            const applied = applyDiscoveredModelToConfig(nextConfig, matched, true);
            nextConfig = { ...applied, ...patch };
            nextMaxCtx = matched.contextLength > 0 ? matched.contextLength : 131072;
            nextMaxOut = matched.maxOutputTokens > 0 ? matched.maxOutputTokens : undefined;
          } else {
            if (patch.wireFormat === undefined && lookupId) {
              const inferred = inferRecommendedWireFormat(
                nextConfig.provider,
                s.providerBaseUrls[nextConfig.provider] ?? "",
                lookupId,
                nextConfig.wireFormat
              );
              const pr = PROVIDER_PRESETS.find((p) => p.id === nextConfig.provider);
              if (!pr || pr.supportedWireFormats.includes(inferred)) {
                nextConfig.wireFormat = inferred;
              }
            }
            nextMaxCtx = 131072;
            nextMaxOut = undefined;
          }
        }
        const activePreset = PROVIDER_PRESETS.find((p) => p.id === nextConfig.provider);
        if (activePreset && !activePreset.supportedWireFormats.includes(nextConfig.wireFormat)) {
          nextConfig.wireFormat = activePreset.wireFormat;
        }
        const effectiveModelSlug = nextConfig.customModelOverride.trim() || nextConfig.modelId.trim();
        if (effectiveModelSlug) {
          updatedNodeModel = `${nextConfig.provider}/${effectiveModelSlug}`;
        }
        return {
          ...t,
          config: nextConfig,
          maxContextTokens: nextMaxCtx,
          maxOutputTokens: nextMaxOut,
          ...(patch.policy === "full-auto-lab" || patch.policy === "auto-in-scope"
            ? {
                messages: t.messages.map((m) =>
                  m.toolCalls?.some(
                    (tc) =>
                      tc.status === "awaiting-approval" &&
                      shouldAutoPromotePendingCard(tc.toolName)
                  )
                    ? {
                        ...m,
                        toolCalls: m.toolCalls.map((tc) =>
                          tc.status === "awaiting-approval" &&
                          shouldAutoPromotePendingCard(tc.toolName)
                            ? { ...tc, status: "running" as const, approvalId: undefined }
                            : tc
                        ),
                      }
                    : m
                ),
              }
            : {}),
        };
      });
      const intentNodes = updatedNodeModel
        ? s.intentNodes.map((n) => (n.linkedThreadId === threadId ? { ...n, model: updatedNodeModel! } : n))
        : s.intentNodes;
      return { threads, intentNodes };
    });
    // Keep persisted Settings defaults aligned when operator edits policy/persona/safety on the active thread
    if (isActiveThread && shouldSyncDefault) {
      const defaultsPatch: Partial<AppSettings> = {};
      if (patch.policy !== undefined) defaultsPatch.defaultExecutionPolicy = patch.policy;
      if (patch.persona !== undefined) defaultsPatch.defaultPersona = patch.persona;
      // Never poison future "+ New Chat" sessions into read-only `planner-workers` swarm mode
      // from a per-thread toggle or `/swarm` command; explicit Settings changes use updateSettings directly.
      if (patch.orchestrationMode === "direct") {
        defaultsPatch.defaultOrchestrationMode = "direct";
      }
      if (patch.maxToolRounds !== undefined) {
        defaultsPatch.defaultMaxToolRounds = sanitizeMaxToolRounds(patch.maxToolRounds, 0);
      }
      if (patch.maxCostMicroUsdc !== undefined) {
        defaultsPatch.defaultMaxCostMicroUsdc = clampMaxCostMicroUsdc(patch.maxCostMicroUsdc);
      }
      if (patch.scrubWorkerEnv !== undefined) defaultsPatch.defaultScrubWorkerEnv = patch.scrubWorkerEnv;
      if (patch.quarantineTargetData !== undefined) {
        defaultsPatch.defaultQuarantineUntrusted = patch.quarantineTargetData;
      }
      if (patch.zdrEnabled !== undefined) defaultsPatch.defaultZdrEnabled = patch.zdrEnabled;
      if (patch.autoCompactEnabled !== undefined) {
        defaultsPatch.defaultAutoCompactEnabled = patch.autoCompactEnabled;
      }
      if (patch.autoCompactThresholdPct !== undefined) {
        defaultsPatch.defaultAutoCompactThresholdPct = Math.max(
          60,
          Math.min(95, Math.round(patch.autoCompactThresholdPct))
        );
      }
      if (patch.preserveReasoningInHistory !== undefined) {
        defaultsPatch.defaultPreserveReasoningInHistory = patch.preserveReasoningInHistory;
      }
      if (patch.includeStreamUsage !== undefined) {
        defaultsPatch.defaultIncludeStreamUsage = patch.includeStreamUsage;
      }
      if (patch.sendStoreFalse !== undefined) {
        defaultsPatch.defaultSendStoreFalse = patch.sendStoreFalse;
      }
      if (patch.provider !== undefined) {
        defaultsPatch.defaultProvider = patch.provider;
      }
      const candidateModelSlug =
        patch.customModelOverride !== undefined && patch.customModelOverride.trim()
          ? patch.customModelOverride.trim()
          : patch.modelId !== undefined && patch.modelId.trim()
            ? patch.modelId.trim()
            : "";
      if (candidateModelSlug) {
        const latestThreadForDef = get().threads.find((t) => t.id === threadId);
        if (latestThreadForDef) {
          const prov = latestThreadForDef.config.provider;
          const meta = (get().remoteModelsByProvider[prov] ?? []).find((m) => m.id === candidateModelSlug);
          // Never persist a paused/unavailable model as the provider default
          if (!meta || meta.ready) {
            const prevMap = get().settings.defaultModelByProvider ?? {};
            if (prevMap[prov] !== candidateModelSlug) {
              defaultsPatch.defaultModelByProvider = {
                ...prevMap,
                [prov]: candidateModelSlug,
              };
            }
          }
        }
      }
      if (Object.keys(defaultsPatch).length > 0) {
        const curSettings = get().settings;
        const needsUpdate = (Object.keys(defaultsPatch) as Array<keyof AppSettings>).some(
          (k) => curSettings[k] !== defaultsPatch[k]
        );
        if (needsUpdate) {
          get().updateSettings(defaultsPatch);
        }
      }
    }
    void get().persistToSqlite();
    if (patch.policy !== undefined && !opts?.skipLivePolicySync) {
      const targetPolicyIds = Array.from(cascadePolicyIds);
      void Promise.all(targetPolicyIds.map((tid) => ipc.setThreadLivePolicy(tid, patch.policy!)))
        .then((idLists) => {
          const allResolved = idLists.flat();
          if (allResolved.length === 0) return;
          const resolvedSet = new Set(allResolved);
          set((s) => ({
            threads: s.threads.map((t) => ({
              ...t,
              messages: t.messages.map((m) =>
                m.toolCalls?.some(
                  (tc) =>
                    tc.status === "awaiting-approval" &&
                    tc.approvalId !== undefined &&
                    resolvedSet.has(tc.approvalId)
                )
                  ? {
                      ...m,
                      toolCalls: m.toolCalls.map((tc) =>
                        tc.status === "awaiting-approval" &&
                        tc.approvalId !== undefined &&
                        resolvedSet.has(tc.approvalId)
                          ? { ...tc, status: "running" as const, approvalId: undefined }
                          : tc
                      ),
                    }
                  : m
              ),
            })),
          }));
        })
        .catch((err) => {
          get().pushToast(
            "warning",
            `Live execution policy sync failed for active run: ${String(err)}`
          );
        });
    }
    if (patch.enabledTools !== undefined || patch.activeMcpServers !== undefined) {
      const allThreads = get().threads;
      for (const fid of familyThreadIds) {
        const updated = allThreads.find((t) => t.id === fid);
        if (updated) {
          ipc
            .updateThreadLiveTools(
              fid,
              updated.config.enabledTools,
              updated.config.activeMcpServers
            )
            .catch(() => {});
        }
      }
    }
    if (patch.scrubWorkerEnv !== undefined || patch.quarantineTargetData !== undefined) {
      for (const fid of familyThreadIds) {
        ipc
          .updateLiveRuntimeSafety({
            threadId: fid,
            ...(patch.scrubWorkerEnv !== undefined ? { scrubWorkerEnv: patch.scrubWorkerEnv } : {}),
            ...(patch.quarantineTargetData !== undefined
              ? { quarantineTargetData: patch.quarantineTargetData }
              : {}),
          })
          .catch(() => {});
      }
    }
    if (patch.orchestrationMode !== undefined && !opts?.skipLiveOrchestrationSync) {
      for (const fid of familyThreadIds) {
        ipc.setThreadLiveOrchestration(fid, patch.orchestrationMode).catch(() => {});
      }
    }
    if (providerToAutoSync) {
      void get().syncProviderModels(providerToAutoSync);
    }
  },

  removeMcpServerFromAllThreads: (serverId) => {
    const affectedIds: string[] = [];
    set((s) => ({
      threads: s.threads.map((t) => {
        if (!t.config.activeMcpServers.includes(serverId)) return t;
        affectedIds.push(t.id);
        return {
          ...t,
          config: {
            ...t.config,
            activeMcpServers: t.config.activeMcpServers.filter((id) => id !== serverId),
          },
        };
      }),
    }));
    const latestThreads = get().threads;
    for (const tid of affectedIds) {
      const th = latestThreads.find((t) => t.id === tid);
      if (th) {
        ipc
          .updateThreadLiveTools(tid, th.config.enabledTools, th.config.activeMcpServers)
          .catch(() => {});
      }
    }
    void get().persistToSqlite();
  },

  updateActiveAgentTools: (patch) => {
    const active = get().threads.find((t) => t.id === get().activeThreadId);
    if (!active) return;
    get().updateActiveAgentConfig({
      enabledTools: { ...active.config.enabledTools, ...patch },
    });
  },

  attachContextChip: (chip) => {
    const startTid = get().activeThreadId;
    const startRoot = get().workspaceRoot;
    // Auto-hydrate missing payload on @file chips so every attach entry point carries real content
    let hydratedChip = chip;
    let needsAsyncRead = false;
    if (chip.kind === "file" && !chip.id.startsWith("paste:") && !chip.payload && chip.detail) {
      const openTab = findOpenEditorTab(get().openTabs, chip.detail);
      if (openTab && typeof openTab.content === "string") {
        const rel = startRoot ? relativeToRoot(startRoot, chip.detail) : chip.detail;
        const bounded =
          openTab.content.length > 24000
            ? `${openTab.content.slice(0, 24000)}\n...[truncated ${openTab.content.length - 24000} chars]`
            : openTab.content;
        hydratedChip = { ...chip, payload: `File: ${rel}\n\`\`\`\n${bounded}\n\`\`\`` };
      } else if (isTauriRuntime()) {
        needsAsyncRead = true;
      }
    }
    set((s) => {
      const tid = s.activeThreadId;
      const prev = s.attachedChipsByThread[tid] ?? s.attachedChips;
      const exists = prev.some((c) => c.id === hydratedChip.id);
      const nextChips = exists ? prev.map((c) => (c.id === hydratedChip.id ? hydratedChip : c)) : [...prev, hydratedChip];
      return {
        attachedChips: nextChips,
        attachedChipsByThread: { ...s.attachedChipsByThread, [tid]: nextChips },
        ...(s.shellMode === "harness"
          ? { harnessPeekOpen: false, pendingCloseConfirm: null, symbolOutlineOpen: false }
          : { rightOpen: true }),
        ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
      };
    });
    if (needsAsyncRead) {
      const startEpoch = workspaceLifecycleSeq;
      void ipc
        .readFileText(chip.detail)
        .then((content) => {
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
          const rel = startRoot ? relativeToRoot(startRoot, chip.detail) : chip.detail;
          const bounded =
            content.length > 24000
              ? `${content.slice(0, 24000)}\n...[truncated ${content.length - 24000} chars]`
              : content;
          const payload = `File: ${rel}\n\`\`\`\n${bounded}\n\`\`\``;
          set((s) => {
            const list = s.attachedChipsByThread[startTid];
            if (!list || !list.some((c) => c.id === chip.id && !c.payload)) return s;
            const nextList = list.map((c) => (c.id === chip.id ? { ...c, payload } : c));
            return {
              attachedChipsByThread: { ...s.attachedChipsByThread, [startTid]: nextList },
              ...(s.activeThreadId === startTid ? { attachedChips: nextList } : {}),
            };
          });
        })
        .catch(() => {});
    }
  },

  removeContextChip: (id) =>
    set((s) => {
      const tid = s.activeThreadId;
      const prev = s.attachedChipsByThread[tid] ?? s.attachedChips;
      const nextChips = prev.filter((c) => c.id !== id);
      const nextMap = { ...s.attachedChipsByThread };
      if (nextChips.length > 0) nextMap[tid] = nextChips;
      else delete nextMap[tid];
      return { attachedChips: nextChips, attachedChipsByThread: nextMap };
    }),

  setProviderBaseUrl: (providerId, baseUrl) => {
    const prevTrimmed = (get().providerBaseUrls[providerId] ?? "").trim();
    const nextTrimmed = baseUrl.trim();
    set((s) => {
      const next = { ...s.providerBaseUrls };
      if (nextTrimmed) {
        next[providerId] = nextTrimmed;
      } else {
        delete next[providerId];
      }
      try {
        localStorage.setItem(PROVIDER_URLS_KEY, JSON.stringify(next));
      } catch {
        // ignore storage quota errors
      }
      return { providerBaseUrls: next };
    });
    if (prevTrimmed !== nextTrimmed) {
      providerSyncSeq[providerId] = (providerSyncSeq[providerId] ?? 0) + 1;
      set((s) => ({
        syncingProviders: { ...s.syncingProviders, [providerId]: false },
        providerSyncErrorsByProvider: { ...s.providerSyncErrorsByProvider, [providerId]: null },
      }));
      get().setRemoteModels(providerId, []);
    }
  },

  refreshProviderKeyStatuses: async () => {
    try {
      const list = await ipc.listProviderKeyStatuses();
      const map: Record<string, ProviderKeyStatus> = {};
      for (const st of list) {
        map[st.providerId] = st;
      }
      set({ providerKeyStatuses: map });
      // Non-Lyber cold-boot unblock: if default/active thread is a fresh empty session on
      // unconfigured Lyber while another preset provider already has a stored key, adopt it.
      const cur = get();
      const activeThr = cur.threads.find((t) => t.id === cur.activeThreadId);
      const curProv = activeThr?.config.provider;
      const curHasKey = Boolean(curProv && map[curProv]?.hasKey);
      if (
        activeThr &&
        activeThr.messages.length === 0 &&
        curProv === "lyber" &&
        !curHasKey
      ) {
        const configured = PROVIDER_PRESETS.find(
          (p) => p.id !== "lyber" && Boolean(map[p.id]?.hasKey)
        );
        if (configured) {
          get().updateActiveAgentConfig({ provider: configured.id });
        }
      }
      return map;
    } catch {
      return get().providerKeyStatuses;
    }
  },

  setProviderKeyStatus: (st) => {
    providerSyncSeq[st.providerId] = (providerSyncSeq[st.providerId] ?? 0) + 1;
    set((s) => ({
      providerKeyStatuses: { ...s.providerKeyStatuses, [st.providerId]: st },
      syncingProviders: { ...s.syncingProviders, [st.providerId]: false },
      ...(!st.hasKey && st.providerId === "lyber"
        ? {
            lyberAccountStatus: {
              connected: false,
              hasStoredKey: false,
              maskedHint: null,
              availableMicroUsdc: null,
              spentMicroUsdc: null,
              rpm: null,
              maxConcurrent: null,
              email: null,
              plan: null,
              keyName: null,
              detectedLocalSource: s.lyberAccountStatus?.detectedLocalSource ?? null,
              detectedLocalHint: s.lyberAccountStatus?.detectedLocalHint ?? null,
              error: null,
            },
          }
        : {}),
    }));
    if (!st.hasKey && st.providerId !== "ollama" && st.providerId !== "lmstudio" && st.providerId !== "custom") {
      get().setRemoteModels(st.providerId, []);
    } else if (st.hasKey && PROVIDER_PRESETS.some((p) => p.id === st.providerId)) {
      // Non-Lyber first-run unblock: if active thread is a brand-new empty session stuck on an
      // unconfigured provider (no key & no ready models), switch it immediately to the saved provider!
      const cur = get();
      const activeThr = cur.threads.find((t) => t.id === cur.activeThreadId);
      const curProv = activeThr?.config.provider;
      const curProvHasKey = Boolean(curProv && cur.providerKeyStatuses[curProv]?.hasKey);
      const curIsKeyless = curProv === "ollama" || curProv === "lmstudio" || curProv === "custom";
      if (
        activeThr &&
        activeThr.messages.length === 0 &&
        curProv &&
        curProv !== st.providerId &&
        !curProvHasKey &&
        !curIsKeyless
      ) {
        get().updateActiveAgentConfig({ provider: st.providerId as ProviderId });
      } else if (
        (cur.settings.defaultProvider ?? "lyber") === "lyber" &&
        st.providerId !== "lyber" &&
        !cur.providerKeyStatuses.lyber?.hasKey
      ) {
        get().updateSettings({ defaultProvider: st.providerId as ProviderId });
      }
    }
  },

  refreshMcpServers: async () => {
    try {
      const list = await ipc.listMcpServers();
      set({ mcpServers: list });
      return list;
    } catch {
      return get().mcpServers;
    }
  },

  setMcpServerHealth: (serverId, health) =>
    set((s) => ({
      mcpServerHealth: { ...s.mcpServerHealth, [serverId]: health },
    })),

  setRemoteModels: (providerId, models) =>
    set((s) => {
      const liveReady = models.filter((m) => m.ready);
      const preferred = pickPreferredReadyModel(
        models,
        s.settings.defaultModelByProvider?.[providerId as ProviderId]
      );
      const threads = s.threads.map((t) => {
        if (t.config.provider !== providerId) return t;
        if (!preferred) {
          if (!t.config.modelId) return t;
          return {
            ...t,
            config: { ...t.config, modelId: "" },
            maxOutputTokens: undefined,
          };
        }
        const currentId = t.config.customModelOverride.trim() || t.config.modelId;
        const exactReady = currentId ? liveReady.find((m) => m.id === currentId) : undefined;
        const exactAny = currentId ? models.find((m) => m.id === currentId) : undefined;
        // Preserve explicitly selected paused model if user picked it so the paused-model warning
        // banner can guide them, while auto-selecting a ready non-alias model for empty/missing slots.
        if ((!t.config.modelId || !exactAny) && !t.config.customModelOverride.trim()) {
          return {
            ...t,
            config: applyDiscoveredModelToConfig(t.config, preferred, true),
            maxContextTokens: preferred.contextLength || t.maxContextTokens,
            maxOutputTokens: preferred.maxOutputTokens || t.maxOutputTokens,
          };
        }
        if (exactReady) {
          const updatedCustomWire = t.config.customModelOverride.trim()
            ? inferRecommendedWireFormat(
                t.config.provider,
                s.providerBaseUrls[t.config.provider] ?? "",
                t.config.customModelOverride.trim(),
                exactReady.recommendedWireFormat ?? t.config.wireFormat
              )
            : t.config.wireFormat;
          return {
            ...t,
            config: t.config.customModelOverride.trim()
              ? { ...t.config, wireFormat: updatedCustomWire }
              : applyDiscoveredModelToConfig(t.config, exactReady, false),
            maxContextTokens: exactReady.contextLength || t.maxContextTokens,
            maxOutputTokens: exactReady.maxOutputTokens || t.maxOutputTokens,
          };
        }
        return t;
      });
      return {
        remoteModelsByProvider: { ...s.remoteModelsByProvider, [providerId]: models },
        threads,
      };
    }),

  syncProviderModels: async (providerId, opts) => {
    const seq = (providerSyncSeq[providerId] ?? 0) + 1;
    providerSyncSeq[providerId] = seq;
    set((s) => ({
      syncingProviders: { ...s.syncingProviders, [providerId]: true },
      providerSyncErrorsByProvider: { ...s.providerSyncErrorsByProvider, [providerId]: null },
    }));
    try {
      const preset = PROVIDER_PRESETS.find((p) => p.id === providerId);
      const baseUrl = resolveProviderBaseUrl(get().providerBaseUrls, providerId);
      if (!baseUrl) {
        get().setRemoteModels(providerId, []);
        const msg = `Configure a Base URL for ${preset?.name ?? providerId} first`;
        set((s) => ({
          providerSyncErrorsByProvider: { ...s.providerSyncErrorsByProvider, [providerId]: msg },
        }));
        if (opts?.notify) {
          get().pushToast("info", msg);
        }
        return [];
      }
      const models = await ipc.listRemoteProviderModels(providerId, baseUrl);
      const readyModels = models.filter((m) => m.ready);
      if (providerSyncSeq[providerId] !== seq) {
        return (get().remoteModelsByProvider[providerId] ?? models).filter((m) => m.ready);
      }
      get().setRemoteModels(providerId, models);
      set((s) => ({
        providerSyncErrorsByProvider: { ...s.providerSyncErrorsByProvider, [providerId]: null },
      }));
      if (opts?.notify) {
        const pausedCount = models.length - readyModels.length;
        const pausedSuffix = pausedCount > 0 ? ` (${pausedCount} paused)` : "";
        get().pushToast(
          readyModels.length > 0 ? "success" : "info",
          readyModels.length > 0
            ? `Discovered ${readyModels.length} live model${readyModels.length === 1 ? "" : "s"} from ${preset?.name ?? providerId}${pausedSuffix}`
            : `No ready models returned from ${baseUrl}`
        );
      }
      return readyModels;
    } catch (e) {
      if (providerSyncSeq[providerId] === seq) {
        const errStr = String(e);
        const actionableErr = formatActionableProviderError(providerId, errStr);
        const isUnconfiguredKey = /no api key configured/i.test(errStr);
        // Suppress scary red sync error banners on clean keyless first-run boot!
        set((s) => ({
          providerSyncErrorsByProvider: {
            ...s.providerSyncErrorsByProvider,
            [providerId]: !opts?.notify && isUnconfiguredKey ? null : actionableErr,
          },
        }));
        // Clear cached models ONLY on explicit auth/config rejection (401/403/no API key); preserve
        // last-known-good catalog on transient network/5xx/timeout errors so active threads aren't wiped!
        const isHardAuthFailure =
          /\b(?:401|403)\b/.test(errStr) ||
          isUnconfiguredKey ||
          /invalid.*api.?key/i.test(errStr);
        if (isHardAuthFailure) {
          get().setRemoteModels(providerId, []);
        }
        if (opts?.notify) {
          get().pushToast("error", `Model discovery failed (${providerId}): ${actionableErr}`);
        }
      }
      return [];
    } finally {
      if (providerSyncSeq[providerId] === seq) {
        set((s) => ({ syncingProviders: { ...s.syncingProviders, [providerId]: false } }));
      }
    }
  },

  stopActiveRun: () => {
    const st = get();
    const activeId = st.activeThreadId;
    const isSwarmActive = (sw: SwarmSession) =>
      sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing";
    // Priority 1: If the active thread is a Swarm Lane, stop ONLY that lane (reserve Stop Swarm
    // for the coordinator or explicit Stop Swarm button).
    const activeLaneSwarm = st.swarmSessions.find(
      (sw) => isSwarmActive(sw) && sw.lanes.some((l) => l.threadId === activeId)
    );
    if (activeLaneSwarm && (st.activeRunIdsByThread[activeId] || st.compactingThreads[activeId])) {
      get().stopThreadRun(activeId);
      return;
    }
    const activeCoordSwarm = st.swarmSessions.find(
      (sw) => isSwarmActive(sw) && sw.coordinatorThreadId === activeId
    );
    if (activeCoordSwarm) {
      get().stopSwarm(activeCoordSwarm.id);
      return;
    }
    // Priority 2: If the active standalone thread has an active run or compaction, stop it (even if Swarm tab is open).
    if (st.activeRunIdsByThread[activeId] || st.compactingThreads[activeId]) {
      get().stopThreadRun(activeId);
      return;
    }
    // Priority 3: Active thread is idle — stop the focused/active Swarm if any is running/planning/synthesizing.
    const fallbackSwarm =
      st.swarmSessions.find((sw) => sw.id === st.activeSwarmId && isSwarmActive(sw)) ??
      st.swarmSessions.find(isSwarmActive);
    if (fallbackSwarm) {
      get().stopSwarm(fallbackSwarm.id);
      return;
    }
    get().stopThreadRun(activeId);
  },

  stopThreadRun: (threadId) => {
    lifecycleCancelSeqByThread.set(threadId, (lifecycleCancelSeqByThread.get(threadId) ?? 0) + 1);
    cancelledPendingSeqByThread.set(threadId, activeDispatchSeqByThread.get(threadId) ?? 0);
    clearThreadPendingDeltas(threadId);
    activeTurnRecoveryByThread.delete(threadId);
    const rid = get().activeRunIdsByThread[threadId];
    if (rid && !rid.startsWith("pending:")) {
      recordFinishedRun(rid);
      recordRecentlyStoppedRun(rid);
      ipc.cancelAgentTurn(rid).catch(() => {});
    }
    if (get().compactingThreads[threadId]) {
      ipc.cancelThreadCompaction(threadId).catch(() => {});
    }
    // If stopping a Swarm coordinator directly while planning or synthesizing, cancel those runs too
    for (const sess of get().swarmSessions) {
      if (sess.coordinatorThreadId === threadId) {
        const planRunId = activePlanningRunIdBySwarm.get(sess.id);
        if (planRunId) {
          activePlanningRunIdBySwarm.delete(sess.id);
          recordFinishedRun(planRunId);
          recordRecentlyStoppedRun(planRunId);
          ipc.cancelAgentTurn(planRunId).catch(() => {});
        }
        const synthRunId = activeSynthesisRunIdBySwarm.get(sess.id);
        if (synthRunId) {
          activeSynthesisRunIdBySwarm.delete(sess.id);
          recordFinishedRun(synthRunId);
          recordRecentlyStoppedRun(synthRunId);
          ipc.cancelAgentTurn(synthRunId).catch(() => {});
        }
      }
    }
    // Reject any pending awaiting-approval gates on this thread so cancelled runs never leave dangling prompts
    const curTargetThread = get().threads.find((t) => t.id === threadId);
    if (curTargetThread) {
      for (const m of curTargetThread.messages) {
        for (const tc of m.toolCalls ?? []) {
          if (tc.status === "awaiting-approval" && tc.approvalId) {
            ipc.resolveToolApproval(tc.approvalId, false).catch(() => {});
          }
        }
      }
    }
    // Recursively cascade stop to all descendant subagent threads (running, compacting, or stuck running badge)
    const snapNow = get();
    const descendantIds = collectDescendantThreadIds(snapNow.threads, threadId).filter((id) => id !== threadId);
    for (const cid of descendantIds) {
      const childThr = get().threads.find((t) => t.id === cid);
      if (
        get().activeRunIdsByThread[cid] ||
        get().compactingThreads[cid] ||
        childThr?.subagentStatus === "running"
      ) {
        get().stopThreadRun(cid);
      }
    }
    let rescuedStopPrompt: string | null = null;
    set((s) => {
      const runState = withThreadRun(s, threadId, null);
      const nextCompacting = { ...s.compactingThreads };
      delete nextCompacting[threadId];
      const targetThread = s.threads.find((t) => t.id === threadId);
      const nextSessions = s.swarmSessions.map((sess) => {
        if (sess.coordinatorThreadId === threadId) {
          activePlanningRunIdBySwarm.delete(sess.id);
          activeSynthesisRunIdBySwarm.delete(sess.id);
          deferredAutoSynthSwarms.delete(sess.id);
          if (sess.status === "planning" || sess.status === "synthesizing") {
            return { ...sess, status: "stopped" as const };
          }
        }
        const matchesLane = sess.lanes.some((l) => l.threadId === threadId);
        if (!matchesLane) return sess;
        const nextLanes = sess.lanes.map((l) =>
          l.threadId === threadId && (l.status === "running" || l.status === "queued")
            ? { ...l, status: "paused" as const }
            : l
        );
        const anyRunning = nextLanes.some((l) => l.status === "running");
        const coordRunning = Boolean(s.activeRunIdsByThread[sess.coordinatorThreadId]);
        return {
          ...sess,
          lanes: nextLanes,
          status:
            sess.status === "synthesizing" && coordRunning
              ? ("synthesizing" as const)
              : anyRunning
                ? sess.status
                : ("stopped" as const),
        };
      });
      const nextNodes = s.intentNodes.map((n) =>
        n.linkedThreadId === threadId && n.status === "active" ? { ...n, status: "queued" as const } : n
      );
      const qClearedStop = clearThreadPromptQueue(
        s.queuedPromptsByThread,
        s.queuedPromptItemsByThread,
        threadId
      );
      if (qClearedStop.rescued) {
        rescuedStopPrompt = qClearedStop.rescued;
      }
      const rescuedStopChips = mergeRescuedChipsForThread(
        s.attachedChipsByThread,
        s.activeThreadId,
        threadId,
        qClearedStop.rescuedChips
      );
      const nowStopMs = Date.now();
      const remainingRuns = Object.keys(runState.activeRunIdsByThread).length;
      const nextProbes =
        remainingRuns === 0
          ? { sandbox: 0, browser: 0, proxyPool: 0, mcp: 0 }
          : decrementRuntimeProbesForAbortedTools(
              s.agentActivity.activeRuntimeProbes,
              targetThread?.messages ?? []
            );
      return {
        ...runState,
        ...(rescuedStopChips ?? {}),
        compactingThreads: nextCompacting,
        compactingThreadId: nextCompacting[s.activeThreadId] ? s.activeThreadId : null,
        queuedPromptsByThread: qClearedStop.queuedPromptsByThread,
        queuedPromptItemsByThread: qClearedStop.queuedPromptItemsByThread,
        swarmSessions: nextSessions,
        intentNodes: nextNodes,
        agentActivity: {
          ...s.agentActivity,
          activeRuntimeProbes: nextProbes,
        },
        threads: s.threads.map((t) =>
          t.id === threadId
            ? {
                ...t,
                ...(t.parentThreadId ? { subagentStatus: "cancelled" as const } : {}),
                messages: cancelInFlightToolCalls(t.messages).map((m) =>
                  finalizeMessageTimeline(
                    m.retryNotice ? { ...m, retryNotice: undefined } : m,
                    nowStopMs
                  )
                ),
              }
            : t
        ),
      };
    });
    if (rescuedStopPrompt) {
      get().seedComposerDraft(rescuedStopPrompt, threadId);
    }
    void syncPeerDirectoryToBackend(get());
    // Reconcile preserved SQLite turn checkpoint after backend cancel finishes so 1-click Resume appears immediately
    const stopEpoch = workspaceLifecycleSeq;
    setTimeout(() => {
      if (workspaceLifecycleSeq === stopEpoch) {
        void get().refreshTurnCheckpoints();
      }
    }, 350);
  },

  setQueuedPrompt: (threadId, prompt) => {
    const clean = prompt.trim();
    set((s) => {
      const next = { ...s.queuedPromptsByThread };
      const nextItems = { ...s.queuedPromptItemsByThread };
      if (!clean) {
        delete next[threadId];
        delete nextItems[threadId];
      } else {
        next[threadId] = clean;
        nextItems[threadId] = [{ id: generateClientId("qp"), text: clean }];
      }
      return { queuedPromptsByThread: next, queuedPromptItemsByThread: nextItems };
    });
  },

  enqueueThreadPrompt: (threadId, prompt, chips) => {
    const clean = prompt.trim();
    const savedChips = chips && chips.length > 0 ? chips.map((c) => ({ ...c })) : undefined;
    if (!clean && !savedChips) return false;
    const displayPrompt =
      clean ||
      (savedChips!.every((c) => c.kind === "image")
        ? "Analyze the attached image(s)."
        : "Analyze the attached context.");
    let enqueued = false;
    set((s) => {
      const existing = s.queuedPromptItemsByThread[threadId] ?? (
        s.queuedPromptsByThread[threadId]
          ? [{ id: generateClientId("qp"), text: s.queuedPromptsByThread[threadId] }]
          : []
      );
      if (existing.length >= 12) return s;
      enqueued = true;
      const updated = [
        ...existing,
        { id: generateClientId("qp"), text: displayPrompt, ...(savedChips ? { chips: savedChips } : {}) },
      ];
      return {
        queuedPromptItemsByThread: { ...s.queuedPromptItemsByThread, [threadId]: updated },
        queuedPromptsByThread: { ...s.queuedPromptsByThread, [threadId]: updated[0].text },
      };
    });
    return enqueued;
  },

  removeQueuedThreadPrompt: (threadId, itemId) =>
    set((s) => {
      const existing = s.queuedPromptItemsByThread[threadId] ?? [];
      const updated = existing.filter((item) => item.id !== itemId);
      const next = { ...s.queuedPromptsByThread };
      const nextItems = { ...s.queuedPromptItemsByThread };
      if (updated.length === 0) {
        delete next[threadId];
        delete nextItems[threadId];
      } else {
        nextItems[threadId] = updated;
        next[threadId] = updated[0].text;
      }
      return { queuedPromptsByThread: next, queuedPromptItemsByThread: nextItems };
    }),

  clearQueuedPrompt: (threadId) =>
    set((s) => {
      if (!(threadId in s.queuedPromptsByThread) && !(threadId in s.queuedPromptItemsByThread)) return s;
      const next = { ...s.queuedPromptsByThread };
      const nextItems = { ...s.queuedPromptItemsByThread };
      delete next[threadId];
      delete nextItems[threadId];
      return { queuedPromptsByThread: next, queuedPromptItemsByThread: nextItems };
    }),

  stopAllRuns: () => {
    const st = get();
    // 1. Stop every active/planning/synthesizing Swarm FIRST so 150ms auto-synthesis timers can never resurrect!
    activeSynthesisRunIdBySwarm.clear();
    deferredAutoSynthSwarms.clear();
    for (const [swarmId, planRunId] of Array.from(activePlanningRunIdBySwarm.entries())) {
      activePlanningRunIdBySwarm.delete(swarmId);
      recordFinishedRun(planRunId);
      recordRecentlyStoppedRun(planRunId);
      ipc.cancelAgentTurn(planRunId).catch(() => {});
    }
    for (const sw of st.swarmSessions) {
      if (sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing") {
        get().stopSwarm(sw.id, { silent: true });
      }
    }
    // 2. Stop every remaining active/compacting standalone thread run
    const latest = get();
    const threadIds = new Set<string>([
      ...Object.keys(latest.activeRunIdsByThread),
      ...Object.keys(latest.compactingThreads),
    ]);
    for (const tid of threadIds) {
      get().stopThreadRun(tid);
    }
    set((s) => ({
      swarmSessions: s.swarmSessions.map((sw) =>
        sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
          ? {
              ...sw,
              status: "stopped" as const,
              lanes: sw.lanes.map((l) =>
                l.status === "running" || l.status === "queued" ? { ...l, status: "paused" as const } : l
              ),
            }
          : sw
      ),
      intentNodes: s.intentNodes.map((n) => (n.status === "active" ? { ...n, status: "queued" as const } : n)),
      agentActivity: {
        ...s.agentActivity,
        activeRuntimeProbes: { sandbox: 0, browser: 0, proxyPool: 0, mcp: 0 },
      },
    }));
  },

  selectSwarmSession: (activeSwarmId) => set({ activeSwarmId }),

  deleteSwarmSession: (swarmId) => {
    const stNow = get();
    const targetSwarm = stNow.swarmSessions.find((sw) => sw.id === swarmId);
    const swarmTitle = targetSwarm?.title ?? "Swarm";
    activeSynthesisRunIdBySwarm.delete(swarmId);
    deferredAutoSynthSwarms.delete(swarmId);
    get().stopSwarm(swarmId, { silent: true });
    const ownedSet = new Set<string>();
    if (targetSwarm?.coordinatorThreadId) ownedSet.add(targetSwarm.coordinatorThreadId);
    for (const lane of targetSwarm?.lanes ?? []) {
      if (lane.threadId) ownedSet.add(lane.threadId);
    }
    for (const t of get().threads) {
      if (t.swarmId === swarmId) ownedSet.add(t.id);
    }
    // Also cascade-delete nested child subagent threads spawned by any lane/coordinator in this swarm!
    let grewOwned = true;
    while (grewOwned) {
      grewOwned = false;
      for (const t of get().threads) {
        if (t.parentThreadId && ownedSet.has(t.parentThreadId) && !ownedSet.has(t.id)) {
          ownedSet.add(t.id);
          grewOwned = true;
        }
      }
    }
    const ownedThreadIds = Array.from(ownedSet);
    for (const tid of ownedThreadIds) {
      lifecycleCancelSeqByThread.set(tid, (lifecycleCancelSeqByThread.get(tid) ?? 0) + 1);
      clearThreadPendingDeltas(tid);
      activeDispatchSeqByThread.delete(tid);
      lastFatalCompactionErrorByThread.delete(tid);
      cancelledPendingSeqByThread.delete(tid);
      activeTurnRecoveryByThread.delete(tid);
    }
    if (ownedThreadIds.length > 0) {
      ipc.cleanupThreadRuntimeState(ownedThreadIds).catch(() => {});
      ipc.deleteCheckpointsForThreads(ownedThreadIds).catch(() => {});
      if (stNow.workspaceRoot) {
        ipc.pruneWorkspaceBlackboardForThreads(stNow.workspaceRoot, ownedThreadIds).catch(() => {});
      }
    }
    set((s) => {
      const remainingSwarms = s.swarmSessions.filter((sw) => sw.id !== swarmId);
      const deletedNodeIds = new Set(
        s.intentNodes
          .filter((n) => n.swarmId === swarmId || (n.linkedThreadId && ownedSet.has(n.linkedThreadId)))
          .map((n) => n.id)
      );
      const remainingNodes = reparentAfterDeletedNodes(s.intentNodes, deletedNodeIds);
      let remainingThreads = s.threads.filter((t) => !ownedSet.has(t.id));
      if (remainingThreads.length === 0) {
        const defaultCfg = createDefaultAgentConfig(s.settings);
        const preferred = pickPreferredReadyModel(
          s.remoteModelsByProvider[defaultCfg.provider],
          s.settings.defaultModelByProvider?.[defaultCfg.provider]
        );
        const freshCfg = preferred
          ? applyDiscoveredModelToConfig(defaultCfg, preferred, true)
          : defaultCfg;
        remainingThreads = [
          {
            id: generateClientId("thread"),
            title: "Workspace Session",
            createdAt: new Date().toISOString(),
            config: freshCfg,
            contextTokens: 0,
            maxContextTokens: preferred?.contextLength || 131072,
            maxOutputTokens: preferred?.maxOutputTokens || undefined,
            messages: [],
          },
        ];
      }
      const nextActiveThread = remainingThreads.some((t) => t.id === s.activeThreadId)
        ? s.activeThreadId
        : remainingThreads[0].id;
      const nextCompacting = { ...s.compactingThreads };
      const nextQueued = { ...s.queuedPromptsByThread };
      const nextQueuedItems = { ...s.queuedPromptItemsByThread };
      const nextThreadUnseen = { ...s.agentActivity.threadUnseen };
      const nextChipsCopy = { ...s.attachedChipsByThread };
      for (const tid of ownedThreadIds) {
        delete nextCompacting[tid];
        delete nextQueued[tid];
        delete nextQueuedItems[tid];
        delete nextThreadUnseen[tid];
        delete nextChipsCopy[tid];
      }
      const nextChipsMap = pruneChipsMap(
        nextChipsCopy,
        (c) => c.kind === "peer" && c.id.startsWith("stream:") && ownedSet.has(c.id.slice(7))
      );
      const deletedChkIds = new Set(
        s.checkpoints.filter((c) => ownedSet.has(c.threadId)).map((c) => c.id)
      );
      const nextTabs =
        deletedChkIds.size > 0
          ? s.openTabs.filter(
              (t) => !(t.kind === "diff" && t.checkpointId && deletedChkIds.has(t.checkpointId))
            )
          : s.openTabs;
      const openTabIds = new Set(nextTabs.map((t) => t.id));
      const nextActiveTabId =
        s.activeTabId && openTabIds.has(s.activeTabId) ? s.activeTabId : (nextTabs[0]?.id ?? null);
      const nextSplitTabId = s.splitTabId && openTabIds.has(s.splitTabId) ? s.splitTabId : null;
      blackboardSeq += 1;
      const nextTurnChksSwarm: Record<string, TurnCheckpointRecord> = {};
      for (const [k, v] of Object.entries(s.turnCheckpointsByThread)) {
        if (!ownedSet.has(k)) nextTurnChksSwarm[k] = v;
      }
      return {
        swarmSessions: remainingSwarms,
        activeSwarmId: s.activeSwarmId === swarmId ? remainingSwarms[0]?.id ?? null : s.activeSwarmId,
        intentNodes: remainingNodes,
        threads: remainingThreads,
        activeThreadId: nextActiveThread,
        openTabs: nextTabs,
        activeTabId: nextActiveTabId,
        splitTabId: nextSplitTabId,
        focusedEditorPane: nextSplitTabId ? s.focusedEditorPane : "primary",
        attachedChipsByThread: nextChipsMap,
        attachedChips: nextChipsMap[nextActiveThread] ?? [],
        checkpoints: s.checkpoints.filter((c) => !ownedSet.has(c.threadId)),
        turnCheckpointsByThread: nextTurnChksSwarm,
        blackboardEntries: s.blackboardEntries.filter(
          (e) =>
            !ownedThreadIds.some(
              (d) =>
                e.authorThreadId === d ||
                e.authorThreadId.startsWith(`${d}-sub-`) ||
                e.targetThreadId === d ||
                Boolean(e.targetThreadId && e.targetThreadId.startsWith(`${d}-sub-`))
            )
        ),
        activeRunId: s.activeRunIdsByThread[nextActiveThread] ?? null,
        queuedPromptsByThread: nextQueued,
        queuedPromptItemsByThread: nextQueuedItems,
        compactingThreads: nextCompacting,
        compactingThreadId: nextCompacting[nextActiveThread] ? nextActiveThread : null,
        composerDraftSeed:
          s.composerDraftSeed && ownedSet.has(s.composerDraftSeed.threadId)
            ? null
            : s.composerDraftSeed,
        agentActivity: {
          ...pruneTouchedTabs(s.agentActivity, nextTabs),
          threadUnseen: nextThreadUnseen,
        },
        ...normalizePeekOpen(s, nextTabs, s.pendingCloseConfirm),
      };
    });
    void syncPeerDirectoryToBackend(get());
    void get().persistToSqlite();
    if (targetSwarm) {
      get().pushToast("info", `Deleted swarm "${swarmTitle}"`);
      get().announce(`Deleted swarm session ${swarmTitle}`);
    }
  },

  retrySwarmPlanning: async (swarmId) => {
    const sess = get().swarmSessions.find((sw) => sw.id === swarmId);
    if (!sess) return false;
    if (sess.lanes.length > 0) {
      get().resumePausedSwarmLanes(swarmId);
      return true;
    }
    const { objective, laneCountRequested, readOnlyLanes, tokenBudget } = sess;
    get().deleteSwarmSession(swarmId);
    const relaunched = await get().launchAgentSwarm({
      objective,
      desiredLanes: laneCountRequested,
      readOnlyLanes,
      tokenBudget: tokenBudget ?? null,
    });
    return Boolean(relaunched);
  },

  stopSwarm: (swarmId, opts) => {
    const stNow = get();
    const sess = stNow.swarmSessions.find((sw) => sw.id === swarmId);
    if (!sess) return;
    const planRunId = activePlanningRunIdBySwarm.get(swarmId);
    if (planRunId) {
      activePlanningRunIdBySwarm.delete(swarmId);
      recordFinishedRun(planRunId);
      recordRecentlyStoppedRun(planRunId);
      ipc.cancelAgentTurn(planRunId).catch(() => {});
    }
    const synthRunId = activeSynthesisRunIdBySwarm.get(swarmId);
    if (synthRunId) {
      activeSynthesisRunIdBySwarm.delete(swarmId);
      recordFinishedRun(synthRunId);
      recordRecentlyStoppedRun(synthRunId);
      ipc.cancelAgentTurn(synthRunId).catch(() => {});
    }
    deferredAutoSynthSwarms.delete(swarmId);
    // Collect EVERY thread tied to this swarm (coordinator, lanes, any tagged thread, and all nested descendants)
    const rootIds = new Set<string>([
      sess.coordinatorThreadId,
      ...sess.lanes.map((l) => l.threadId),
      ...stNow.threads.filter((t) => t.swarmId === swarmId).map((t) => t.id),
    ]);
    const allSwarmThreadIds = new Set<string>();
    for (const rootId of rootIds) {
      if (!rootId) continue;
      for (const tid of collectDescendantThreadIds(stNow.threads, rootId)) {
        allSwarmThreadIds.add(tid);
      }
    }
    for (const tid of allSwarmThreadIds) {
      get().stopThreadRun(tid);
    }
    set((s) => {
      const nextQueued = { ...s.queuedPromptsByThread };
      const nextQueuedItems = { ...s.queuedPromptItemsByThread };
      for (const tid of allSwarmThreadIds) {
        delete nextQueued[tid];
        delete nextQueuedItems[tid];
      }
      return {
        queuedPromptsByThread: nextQueued,
        queuedPromptItemsByThread: nextQueuedItems,
        swarmSessions: s.swarmSessions.map((sw) =>
          sw.id === swarmId
            ? {
                ...sw,
                status: "stopped",
                lanes: sw.lanes.map((l) =>
                  l.status === "running" || l.status === "queued" ? { ...l, status: "paused" } : l
                ),
              }
            : sw
        ),
        intentNodes: s.intentNodes.map((n) =>
          n.swarmId === swarmId && n.status === "active" ? { ...n, status: "queued" } : n
        ),
      };
    });
    if (!opts?.silent) {
      void syncPeerDirectoryToBackend(get());
      void get().persistToSqlite();
      get().pushToast("info", `Stopped swarm "${sess.title}" — resume any lane anytime`);
      get().announce(`Stopped swarm ${sess.title}`, "essential");
    }
  },

  stopAllActiveSwarms: () => {
    const active = get().swarmSessions.filter(
      (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
    );
    if (active.length === 0) return;
    for (const sw of active) {
      get().stopSwarm(sw.id, { silent: true });
    }
    void syncPeerDirectoryToBackend(get());
    void get().persistToSqlite();
    const msg =
      active.length === 1
        ? `Stopped swarm "${active[0].title}"`
        : `Stopped ${active.length} active swarms`;
    get().pushToast("info", `${msg} — resume any lane anytime`);
    get().announce(msg, "essential");
  },

  setSwarmTokenBudget: (swarmId, tokenBudget) => {
    const cleanBudget =
      typeof tokenBudget === "number" && Number.isFinite(tokenBudget) && tokenBudget >= 1000
        ? Math.round(tokenBudget)
        : null;
    let shouldPauseHit: { budget: number; used: number } | null = null;
    set((s) => ({
      swarmSessions: s.swarmSessions.map((sw) => {
        if (sw.id !== swarmId) return sw;
        const stats = computeSwarmContextStats(sw, s.threads, s.activeRunIdsByThread);
        const stillExceeded = cleanBudget !== null && stats.totalTokens >= cleanBudget;
        if (stillExceeded && (sw.status === "running" || sw.status === "synthesizing")) {
          shouldPauseHit = { budget: cleanBudget, used: stats.totalTokens };
        }
        return {
          ...sw,
          tokenBudget: cleanBudget,
          budgetExceeded: stillExceeded,
        };
      }),
    }));
    if (shouldPauseHit) {
      const hit: { budget: number; used: number } = shouldPauseHit;
      get().stopSwarm(swarmId);
      get().pushToast(
        "error",
        `Swarm paused: token budget (${formatTokenCount(hit.budget)}) reached (${formatTokenCount(hit.used)} used)`
      );
      get().announce(`Swarm paused at token budget ${formatTokenCount(hit.budget)}`, "essential");
    }
    get().persistToSqlite();
  },

  launchAgentSwarm: async ({ objective, desiredLanes, readOnlyLanes, tokenBudget }) => {
    if (get().revertingCheckpoints) {
      get().pushToast("info", "Wait for active checkpoint revert to finish before launching a swarm");
      get().announce("Wait for active checkpoint revert to finish before launching a swarm");
      return null;
    }
    const trimmed = objective.trim();
    if (!trimmed) return null;
    const laneCount = Math.max(2, Math.min(4, Math.round(desiredLanes || 3)));
    const cleanBudget =
      typeof tokenBudget === "number" && Number.isFinite(tokenBudget) && tokenBudget >= 1000
        ? Math.round(tokenBudget)
        : null;
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;

    // Resolve active provider & live discovered model
    let st = get();
    const baseThread = st.threads.find((t) => t.id === st.activeThreadId) ?? st.threads[0];
    if (!baseThread) return null;
    const providerId = baseThread.config.provider;
    const preset = PROVIDER_PRESETS.find((p) => p.id === providerId) ?? PROVIDER_PRESETS[0];
    const baseUrl = resolveProviderBaseUrl(st.providerBaseUrls, providerId);
    let effectiveModel = baseThread.config.customModelOverride.trim() || baseThread.config.modelId.trim();

    if (!effectiveModel && isTauriRuntime()) {
      await get().syncProviderModels(providerId);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
      st = get();
      const refreshed = st.threads.find((t) => t.id === baseThread.id) ?? st.threads[0];
      effectiveModel = refreshed?.config.customModelOverride.trim() || refreshed?.config.modelId.trim() || "";
    }
    if (!effectiveModel) {
      get().pushToast(
        "error",
        `No live model discovered yet for ${preset.name}. Open Settings → Providers to verify API key/URL & Sync Models.`
      );
      return null;
    }

    const latestThread = get().threads.find((t) => t.id === baseThread.id) ?? baseThread;
    const liveMeta = (get().remoteModelsByProvider[providerId] ?? []).find((m) => m.id === effectiveModel);
    const maxContext = liveMeta?.contextLength || latestThread.maxContextTokens || 131072;
    const maxOutput = liveMeta?.maxOutputTokens || latestThread.maxOutputTokens;
    const wireFormat = latestThread.config.wireFormat || preset.wireFormat;

    const swarmId = `swarm-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 5)}`;
    const coordThreadId = `${swarmId}-coord`;
    const objNodeId = `${swarmId}-obj`;
    const planNodeId = `${swarmId}-plan`;
    const shortTitle = trimmed.length > 44 ? `${trimmed.slice(0, 44)}…` : trimmed;
    const nowIso = new Date().toISOString();

    const makeBaseLaneConfig = (): AgentConfig => {
      const curSettings = get().settings;
      return {
        ...latestThread.config,
        persona: latestThread.config.persona ?? curSettings.defaultPersona ?? "offensive-operator",
        orchestrationMode: "direct",
        policy: latestThread.config.policy ?? curSettings.defaultExecutionPolicy ?? "full-auto-lab",
        maxToolRounds:
          latestThread.config.maxToolRounds !== undefined
            ? sanitizeMaxToolRounds(latestThread.config.maxToolRounds, 0)
            : sanitizeMaxToolRounds(curSettings.defaultMaxToolRounds, 0),
        scrubWorkerEnv: latestThread.config.scrubWorkerEnv ?? curSettings.defaultScrubWorkerEnv,
        quarantineTargetData:
          latestThread.config.quarantineTargetData ?? curSettings.defaultQuarantineUntrusted,
        enabledTools: { ...latestThread.config.enabledTools },
        activeMcpServers: [...latestThread.config.activeMcpServers],
      };
    };

    const coordThread: AgentThread = {
      id: coordThreadId,
      title: `Swarm Synthesis · ${shortTitle.slice(0, 26)}`,
      createdAt: nowIso,
      swarmId,
      swarmLaneRole: "coordinator",
      config: makeBaseLaneConfig(),
      contextTokens: 0,
      maxContextTokens: maxContext,
      maxOutputTokens: maxOutput,
      compactionCount: 0,
      messages: [],
    };

    const initialSession: SwarmSession = {
      id: swarmId,
      title: shortTitle,
      objective: trimmed,
      status: "planning",
      createdAt: nowIso,
      providerId,
      modelId: effectiveModel,
      wireFormat,
      laneCountRequested: laneCount,
      readOnlyLanes,
      coordinatorThreadId: coordThreadId,
      objectiveNodeId: objNodeId,
      plannerNodeId: planNodeId,
      tokenBudget: cleanBudget,
      budgetExceeded: false,
      lanes: [],
    };

    const initialNodes: IntentNode[] = layoutIntentGraph([
      {
        id: objNodeId,
        label: `Objective: ${shortTitle}`,
        role: "objective",
        status: "active",
        detail: trimmed,
        x: 36,
        y: 32,
        swarmId,
      },
      {
        id: planNodeId,
        label: `Planner: Spawning ${laneCount} Lanes…`,
        role: "planner",
        status: "active",
        model: `${providerId}/${effectiveModel}`,
        detail: `Decomposing task into ${laneCount} parallel ${readOnlyLanes ? "read-only" : "policy-guarded"} lanes…`,
        x: 324,
        y: 32,
        parentId: objNodeId,
        swarmId,
        linkedThreadId: coordThreadId,
      },
    ]);

    if (get().swarmSessions.length >= 25) {
      const removable = [...get().swarmSessions]
        .reverse()
        .find((sw) => !["planning", "running", "synthesizing"].includes(sw.status));
      if (!removable) {
        get().pushToast(
          "error",
          "Maximum 25 active swarms reached — stop or delete an existing swarm before launching another."
        );
        return null;
      }
      get().deleteSwarmSession(removable.id);
    }

    set((s) => ({
      swarmSessions: [initialSession, ...s.swarmSessions],
      activeSwarmId: swarmId,
      threads: [coordThread, ...s.threads],
      intentNodes: layoutIntentGraph([
        ...s.intentNodes.filter((n) => n.swarmId !== swarmId),
        ...initialNodes,
      ]),
    }));
    get().announce(`Planning ${laneCount} parallel swarm lanes`, "essential");

    let planRes;
    const planRunId = generateClientId("swarmplan");
    activePlanningRunIdBySwarm.set(swarmId, planRunId);
    try {
      planRes = await ipc.planAgentSwarm({
        providerId,
        baseUrl,
        wireFormat,
        modelId: effectiveModel,
        reasoningEffort: latestThread.config.reasoningEffort,
        objective: trimmed,
        workspaceRoot: startRoot,
        desiredLanes: laneCount,
        readOnlyLanes,
        runId: planRunId,
        zdrEnabled: latestThread.config.zdrEnabled,
        sendStoreFalse: latestThread.config.sendStoreFalse,
        maxCostMicroUsdc: clampMaxCostMicroUsdc(latestThread.config.maxCostMicroUsdc),
        chatTemplateKwargsJson: latestThread.config.chatTemplateKwargsJson || null,
        thinkingTokenBudget: clampThinkingTokenBudget(latestThread.config.thinkingTokenBudget),
        maxOutputTokensLimit: maxOutput ?? null,
        allowInsecureTls: Boolean(get().settings.customProviderAllowInsecureTls),
      });
    } catch (err) {
      activePlanningRunIdBySwarm.delete(swarmId);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
      const curSwarm = get().swarmSessions.find((sw) => sw.id === swarmId);
      if (!curSwarm || curSwarm.status === "stopped") return null;
      set((s) => ({
        swarmSessions: s.swarmSessions.map((sw) => (sw.id === swarmId ? { ...sw, status: "stopped" } : sw)),
        intentNodes: s.intentNodes.map((n) =>
          n.id === planNodeId
            ? { ...n, status: "blocked", detail: `Planner error: ${String(err)}` }
            : n.id === objNodeId && n.status === "active"
              ? { ...n, status: "queued" }
              : n
        ),
      }));
      get().pushToast("error", `Swarm planner failed: ${String(err)}`);
      return null;
    } finally {
      activePlanningRunIdBySwarm.delete(swarmId);
    }

    if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
    const stillActive = get().swarmSessions.find((sw) => sw.id === swarmId);
    if (!stillActive || stillActive.status === "stopped") return null;

    const planBudgetHit = Boolean(
      stillActive.budgetExceeded ||
        (stillActive.tokenBudget !== null &&
          stillActive.tokenBudget !== undefined &&
          planRes.plannerTokensEst >= stillActive.tokenBudget)
    );
    const revertBlocked = get().revertingCheckpoints;
    const deferLaneDispatch = planBudgetHit || revertBlocked;

    const laneThreads: AgentThread[] = [];
    const swarmLanes: SwarmLane[] = [];
    const laneNodes: IntentNode[] = [];
    const startedIso = new Date().toISOString();

    planRes.lanes.forEach((planned, idx) => {
      const laneNum = idx + 1;
      const laneId = `${swarmId}-lane-${laneNum}`;
      const threadId = `${swarmId}-t-${laneNum}`;
      const nodeId = `${swarmId}-n-${laneNum}`;
      laneThreads.push({
        id: threadId,
        title: `L${laneNum}: ${planned.title}`,
        createdAt: startedIso,
        swarmId,
        swarmLaneId: laneId,
        swarmLaneRole: "worker",
        config: makeBaseLaneConfig(),
        contextTokens: 0,
        maxContextTokens: maxContext,
        maxOutputTokens: maxOutput,
        compactionCount: 0,
        messages: [],
      });
      swarmLanes.push({
        id: laneId,
        index: laneNum,
        title: planned.title,
        focus: planned.focus,
        instruction: planned.instruction,
        threadId,
        nodeId,
        readOnly: readOnlyLanes,
        status: deferLaneDispatch ? "paused" : "running",
        startedAt: deferLaneDispatch ? undefined : startedIso,
      });
      laneNodes.push({
        id: nodeId,
        label: `L${laneNum}: ${planned.title}`,
        role: "worker",
        status: deferLaneDispatch ? "queued" : "active",
        model: `${providerId}/${effectiveModel}`,
        detail: planned.instruction,
        x: 612,
        y: 32 + idx * 100,
        parentId: planNodeId,
        linkedThreadId: threadId,
        swarmId,
        laneId,
      });
    });

    const fullNodes: IntentNode[] = [
      {
        id: objNodeId,
        label: `Objective: ${shortTitle}`,
        role: "objective",
        status: deferLaneDispatch ? "queued" : "active",
        detail: trimmed,
        x: 36,
        y: 32,
        swarmId,
      },
      {
        id: planNodeId,
        label: `Planner: ${swarmLanes.length} Lanes Spawned`,
        role: "planner",
        status: "completed",
        model: `${providerId}/${effectiveModel}`,
        detail: swarmLanes.map((l) => `• L${l.index} (${l.focus}): ${l.title}`).join("\n"),
        x: 324,
        y: 32,
        parentId: objNodeId,
        swarmId,
        linkedThreadId: coordThreadId,
      },
      ...laneNodes,
    ];

    set((s) => ({
      swarmSessions: s.swarmSessions.map((sw) =>
        sw.id === swarmId
          ? {
              ...sw,
              status: deferLaneDispatch ? "stopped" : "running",
              budgetExceeded: planBudgetHit ? true : sw.budgetExceeded,
              plannerTokens: planRes.plannerTokensEst,
              lanes: swarmLanes,
            }
          : sw
      ),
      threads: [...laneThreads, ...s.threads],
      intentNodes: layoutIntentGraph([
        ...s.intentNodes.filter((n) => n.swarmId !== swarmId),
        ...fullNodes,
      ]),
    }));

    if (planBudgetHit) {
      void syncPeerDirectoryToBackend(get());
      get().pushToast(
        "error",
        `Swarm token budget (${formatTokenCount(stillActive.tokenBudget ?? planRes.plannerTokensEst)}) reached during planning — ${swarmLanes.length} lanes saved as paused.`
      );
      get().announce("Swarm paused because token budget was reached during planning", "essential");
      return swarmId;
    }

    if (revertBlocked) {
      void syncPeerDirectoryToBackend(get());
      const msg = `Checkpoint revert started during planning — ${swarmLanes.length} lanes saved as paused. Resume when revert completes.`;
      get().pushToast("info", msg);
      get().announce(msg, "essential");
      return swarmId;
    }

    get().pushToast(
      planRes.usedFallback ? "info" : "success",
      planRes.usedFallback
        ? planRes.plannerError
          ? `Planner API fallback (${planRes.plannerError.slice(0, 110)}) — spawned ${swarmLanes.length} lanes`
          : `Planner returned non-JSON — spawned ${swarmLanes.length} structured workspace lanes (${providerId}/${effectiveModel})`
        : `Spawned ${swarmLanes.length} parallel swarm lanes (${providerId}/${effectiveModel})`
    );
    get().announce(`Spawned ${swarmLanes.length} parallel swarm lanes`, "essential");

    // Dispatch ALL lanes concurrently through the full streaming, context-clamped, tool-capable runtime
    const failedLaneIds = new Set<string>();
    for (const lane of swarmLanes) {
      const lanePrompt = buildSwarmLaneInitialPrompt(trimmed, lane);
      const ok = get().sendUserMessage(lanePrompt, {
        targetThreadId: lane.threadId,
        readOnlyOverride: lane.readOnly,
        skipContextChips: true,
      });
      if (!ok) {
        failedLaneIds.add(lane.id);
      }
    }
    if (failedLaneIds.size > 0) {
      set((s) => ({
        swarmSessions: s.swarmSessions.map((sw) => {
          if (sw.id !== swarmId) return sw;
          const nextLanes = sw.lanes.map((l) =>
            failedLaneIds.has(l.id) ? { ...l, status: "paused" as const } : l
          );
          const anyRunning = nextLanes.some((l) => l.status === "running");
          return { ...sw, lanes: nextLanes, status: anyRunning ? sw.status : ("stopped" as const) };
        }),
        intentNodes: s.intentNodes.map((n) =>
          n.swarmId === swarmId && n.laneId && failedLaneIds.has(n.laneId) && n.status === "active"
            ? { ...n, status: "queued" as const }
            : n
        ),
      }));
    }

    return swarmId;
  },

  addSwarmLane: (swarmId, opts) => {
    const st = get();
    const sess = st.swarmSessions.find((sw) => sw.id === swarmId);
    if (!sess) return;
    if (st.revertingCheckpoints) {
      const msg = "Wait for active checkpoint revert to finish before adding another lane.";
      st.pushToast("info", msg);
      st.announce(msg);
      return;
    }
    if (sess.status === "planning" || sess.status === "synthesizing") {
      st.pushToast("info", `Wait for swarm ${sess.status} to finish before adding another lane.`);
      return;
    }
    if (sess.budgetExceeded && sess.tokenBudget) {
      st.pushToast(
        "error",
        `Swarm token budget (${formatTokenCount(sess.tokenBudget)}) reached — raise or clear the Budget ceiling before adding another lane.`
      );
      return;
    }
    if (sess.lanes.length >= 12) {
      st.pushToast("info", "Swarm reached the 12-lane safety cap.");
      return;
    }
    const cleanTitle = opts.title.trim().slice(0, 64);
    const cleanInstruction = opts.instruction.trim();
    if (!cleanTitle || !cleanInstruction) {
      st.pushToast("info", "Enter both a lane title and instruction.");
      return;
    }
    const cleanFocus = (opts.focus?.trim() || cleanTitle).slice(0, 40);
    const laneReadOnly = opts.readOnly ?? sess.readOnlyLanes;
    const coordThread = st.threads.find((t) => t.id === sess.coordinatorThreadId) ?? st.threads[0];
    if (!coordThread) return;
    const effectiveModel = coordThread.config.customModelOverride.trim() || coordThread.config.modelId.trim();
    if (!effectiveModel) {
      st.pushToast("error", "No model discovered or configured for this swarm provider yet. Sync models first.");
      return;
    }
    const nowIso = new Date().toISOString();
    const nextIdx = sess.lanes.reduce((m, l) => Math.max(m, l.index), 0) + 1;
    const laneId = `${swarmId}-lane-${nextIdx}-${Date.now().toString(36).slice(-4)}`;
    const laneThreadId = `t-${laneId}`;
    const laneNodeId = `node-${laneId}`;

    const curSettings = st.settings;
    const laneThread: AgentThread = {
      id: laneThreadId,
      title: `Swarm L${nextIdx}: ${cleanTitle}`,
      createdAt: nowIso,
      swarmId,
      swarmLaneId: laneId,
      swarmLaneRole: "worker",
      config: {
        ...coordThread.config,
        persona: coordThread.config.persona ?? curSettings.defaultPersona ?? "offensive-operator",
        policy: coordThread.config.policy ?? curSettings.defaultExecutionPolicy ?? "full-auto-lab",
        maxToolRounds:
          coordThread.config.maxToolRounds !== undefined
            ? sanitizeMaxToolRounds(coordThread.config.maxToolRounds, 0)
            : sanitizeMaxToolRounds(curSettings.defaultMaxToolRounds, 0),
        scrubWorkerEnv: coordThread.config.scrubWorkerEnv ?? curSettings.defaultScrubWorkerEnv,
        quarantineTargetData:
          coordThread.config.quarantineTargetData ?? curSettings.defaultQuarantineUntrusted,
        enabledTools: { ...coordThread.config.enabledTools },
        activeMcpServers: [...coordThread.config.activeMcpServers],
        orchestrationMode: "direct",
      },
      messages: [],
      contextTokens: 0,
      maxContextTokens: coordThread.maxContextTokens,
      maxOutputTokens: coordThread.maxOutputTokens,
      compactionCount: 0,
    };

    const newLane: SwarmLane = {
      id: laneId,
      index: nextIdx,
      title: cleanTitle,
      focus: cleanFocus,
      instruction: cleanInstruction,
      threadId: laneThreadId,
      nodeId: laneNodeId,
      readOnly: laneReadOnly,
      status: "running",
      startedAt: nowIso,
    };

    const newNode: IntentNode = {
      id: laneNodeId,
      label: `Lane ${nextIdx}: ${cleanTitle}`,
      role: "worker",
      status: "active",
      model: `${laneThread.config.provider}/${laneThread.config.customModelOverride.trim() || laneThread.config.modelId || sess.modelId}`,
      detail: cleanInstruction,
      x: 560,
      y: 36 + (nextIdx - 1) * 118,
      parentId: sess.plannerNodeId || undefined,
      linkedThreadId: laneThreadId,
      swarmId,
      laneId,
    };

    set((s) => ({
      threads: [laneThread, ...s.threads],
      swarmSessions: s.swarmSessions.map((sw) =>
        sw.id === swarmId
          ? { ...sw, status: "running", lanes: [...sw.lanes, newLane] }
          : sw
      ),
      intentNodes: layoutIntentGraph([...s.intentNodes, newNode]),
    }));

    const lanePrompt = [
      `Swarm Objective: ${sess.objective}`,
      `Assigned Lane #${nextIdx}: ${cleanTitle} (Focus: ${cleanFocus})`,
      laneReadOnly
        ? "Execution Mode: READ-ONLY analysis lane. Inspect files, symbols, references, git history, and diagnostics without modifying disk."
        : "Execution Mode: Policy-guarded workspace lane. Stay strictly within your assigned scope.",
      "",
      `Task:\n${cleanInstruction}`,
      "",
      "Cite workspace-relative file paths with line numbers in inline code (e.g. `src/app.ts:42`) and return a concise verified summary.",
    ].join("\n");

    const dispatched = get().sendUserMessage(lanePrompt, {
      targetThreadId: laneThreadId,
      readOnlyOverride: laneReadOnly,
      skipContextChips: true,
      restoreDraftOnAbort: false,
    });
    if (!dispatched) {
      set((s) => ({
        swarmSessions: s.swarmSessions.map((sw) =>
          sw.id === swarmId
            ? {
                ...sw,
                lanes: sw.lanes.map((l) => (l.id === laneId ? { ...l, status: "paused" as const } : l)),
                status: sw.lanes.some((l) => l.id !== laneId && l.status === "running") ? sw.status : "stopped",
              }
            : sw
        ),
        intentNodes: s.intentNodes.map((n) => (n.id === laneNodeId ? { ...n, status: "queued" as const } : n)),
      }));
      return;
    }
    get().pushToast("success", `Spawned Lane ${nextIdx}: ${cleanTitle}`);
    get().announce(`Added and started swarm lane ${nextIdx}: ${cleanTitle}`, "essential");
  },

  resumePausedSwarmLanes: (swarmId) => {
    const st = get();
    const sess = st.swarmSessions.find((sw) => sw.id === swarmId);
    if (!sess) return;
    if (st.revertingCheckpoints) {
      const msg = "Wait for active checkpoint revert to finish before resuming lanes.";
      st.pushToast("info", msg);
      st.announce(msg);
      return;
    }
    if (sess.status === "planning" || sess.status === "synthesizing") {
      st.pushToast("info", `Wait for swarm ${sess.status} to finish before resuming lanes.`);
      return;
    }
    if (sess.budgetExceeded && sess.tokenBudget) {
      st.pushToast(
        "error",
        `Swarm token budget (${formatTokenCount(sess.tokenBudget)}) reached — raise or clear the Budget ceiling before resuming lanes.`
      );
      return;
    }
    const resumable = sess.lanes.filter(
      (l) =>
        (l.status === "paused" || l.status === "error") &&
        !st.activeRunIdsByThread[l.threadId] &&
        !st.compactingThreads[l.threadId]
    );
    if (resumable.length === 0) {
      st.pushToast("info", "No paused or failed lanes ready to resume.");
      return;
    }
    let resumedCount = 0;
    for (const lane of resumable) {
      if (get().resumeSwarmLane(swarmId, lane.id)) {
        resumedCount += 1;
      }
    }
    if (resumedCount > 0) {
      get().pushToast("success", `Resumed ${resumedCount} lane${resumedCount === 1 ? "" : "s"}`);
    }
  },

  resumeSwarmLane: (swarmId, laneId, followUpPrompt) => {
    const st = get();
    const sess = st.swarmSessions.find((sw) => sw.id === swarmId);
    const lane = sess?.lanes.find((l) => l.id === laneId);
    if (!sess || !lane) return false;
    if (sess.status === "planning" || sess.status === "synthesizing") {
      st.pushToast("info", `Wait for swarm ${sess.status} to finish before resuming Lane ${lane.index}.`);
      return false;
    }
    if (sess.budgetExceeded && sess.tokenBudget) {
      st.pushToast(
        "error",
        `Swarm token budget (${formatTokenCount(sess.tokenBudget)}) reached — raise or clear the Budget ceiling before resuming Lane ${lane.index}.`
      );
      return false;
    }
    if (st.revertingCheckpoints) {
      st.pushToast("info", `Wait for active checkpoint revert to finish before resuming Lane ${lane.index}`);
      st.announce(`Wait for active checkpoint revert to finish before resuming Lane ${lane.index}`);
      return false;
    }
    if (st.activeRunIdsByThread[lane.threadId]) {
      st.pushToast("info", `Lane ${lane.index} is already running`);
      return false;
    }
    if (st.compactingThreads[lane.threadId]) {
      st.pushToast("info", `Lane ${lane.index} is currently compacting — try again in a moment`);
      return false;
    }
    const laneThread = st.threads.find((t) => t.id === lane.threadId);
    if (!laneThread) {
      st.pushToast("error", `Lane ${lane.index} thread is unavailable`);
      return false;
    }
    const hasConfiguredModel =
      Boolean(laneThread.config.customModelOverride.trim() || laneThread.config.modelId.trim()) ||
      (st.remoteModelsByProvider[laneThread.config.provider] ?? []).some((m) => m.ready);
    if (!hasConfiguredModel && isTauriRuntime()) {
      st.pushToast("error", `No model configured or discovered for ${laneThread.config.provider} — sync models first`);
      return false;
    }
    const prompt =
      followUpPrompt?.trim() ||
      (laneThread.messages.length === 0
        ? buildSwarmLaneInitialPrompt(sess.objective, lane)
        : "Resume from your current progress in this lane. Finish any remaining checks and present a concise verified summary with exact references.");

    set((s) => ({
      swarmSessions: s.swarmSessions.map((sw) =>
        sw.id === swarmId
          ? {
              ...sw,
              status: "running",
              lanes: sw.lanes.map((l) =>
                l.id === laneId
                  ? {
                      ...l,
                      status: "running",
                      lastError: undefined,
                      completedAt: undefined,
                      startedAt: new Date().toISOString(),
                    }
                  : l
              ),
            }
          : sw
      ),
      intentNodes: s.intentNodes.map((n) =>
        n.id === lane.nodeId ? { ...n, status: "active" } : n
      ),
    }));

    const dispatched = get().sendUserMessage(prompt, {
      targetThreadId: lane.threadId,
      readOnlyOverride: lane.readOnly,
      skipContextChips: true,
      restoreDraftOnAbort: false,
    });
    if (!dispatched) {
      set((s) => ({
        swarmSessions: s.swarmSessions.map((sw) =>
          sw.id === swarmId
            ? {
                ...sw,
                lanes: sw.lanes.map((l) => (l.id === laneId ? { ...l, status: "paused" as const } : l)),
                status: sw.lanes.some((l) => l.id !== laneId && l.status === "running") ? sw.status : "stopped",
              }
            : sw
        ),
        intentNodes: s.intentNodes.map((n) => (n.id === lane.nodeId ? { ...n, status: "queued" as const } : n)),
      }));
      return false;
    }
    get().announce(`Resumed Lane ${lane.index}: ${lane.title}`, "essential");
    return true;
  },

  synthesizeSwarm: (swarmId, opts) => {
    deferredAutoSynthSwarms.delete(swarmId);
    const st = get();
    const sess = st.swarmSessions.find((sw) => sw.id === swarmId);
    if (!sess || sess.lanes.length === 0) return;
    const settleBlockedAutoSynth = () => {
      if (opts?.auto && sess.status === "synthesizing") {
        set((s) => ({
          swarmSessions: s.swarmSessions.map((sw) =>
            sw.id === swarmId && sw.status === "synthesizing" ? { ...sw, status: "stopped" } : sw
          ),
        }));
      }
    };
    if (sess.budgetExceeded && sess.tokenBudget) {
      settleBlockedAutoSynth();
      if (!opts?.auto) {
        st.pushToast(
          "error",
          `Swarm token budget (${formatTokenCount(sess.tokenBudget)}) reached — raise or clear the Budget ceiling before synthesizing.`
        );
      }
      return;
    }
    if (opts?.auto) {
      // Only proceed with auto-synthesis if the session was not stopped/resumed during the brief debounce
      const allSettled = sess.lanes.every((l) => l.status === "completed" || l.status === "error");
      if (sess.status !== "synthesizing" || !allSettled) return;
    }
    if (st.revertingCheckpoints) {
      settleBlockedAutoSynth();
      const msg = "Wait for active checkpoint revert to finish before synthesizing swarm.";
      st.pushToast("info", msg);
      st.announce(msg);
      return;
    }
    if (st.compactingThreads[sess.coordinatorThreadId]) {
      settleBlockedAutoSynth();
      if (!opts?.auto) {
        st.pushToast("info", "Wait for coordinator compaction to finish before synthesizing.");
      }
      return;
    }
    if (st.activeRunIdsByThread[sess.coordinatorThreadId]) {
      if (opts?.auto) {
        deferredAutoSynthSwarms.add(swarmId);
        settleBlockedAutoSynth();
      } else {
        st.pushToast("info", "Coordinator thread is busy — synthesis will run once the current turn finishes.");
      }
      return;
    }
    const coordThread = st.threads.find((t) => t.id === sess.coordinatorThreadId);
    if (!coordThread) {
      settleBlockedAutoSynth();
      return;
    }

    const coordHasModel =
      Boolean(coordThread.config.customModelOverride.trim() || coordThread.config.modelId.trim()) ||
      (st.remoteModelsByProvider[coordThread.config.provider] ?? []).some((m) => m.ready);
    if (!coordHasModel && isTauriRuntime()) {
      settleBlockedAutoSynth();
      if (!opts?.auto) {
        st.pushToast("error", `No ready model configured for ${coordThread.config.provider} — configure an API key in Settings → Providers.`);
      }
      return;
    }

    const synthBudget = buildBoundedSynthesisPrompt(
      sess,
      st.threads,
      coordThread.maxContextTokens || 131072,
      Math.min(coordThread.config.maxTokens || 4096, coordThread.maxOutputTokens || 8192)
    );
    const synthNodeId = sess.synthesisNodeId || `${swarmId}-synth`;

    set((s) => {
      const hasSynth = s.intentNodes.some((n) => n.id === synthNodeId);
      const nextNodes = hasSynth
        ? s.intentNodes.map((n) =>
            n.id === synthNodeId
              ? {
                  ...n,
                  status: "active" as const,
                  detail: `Synthesizing ${synthBudget.includedLanes} lane(s) (~${synthBudget.estimatedTokens} tokens)…`,
                }
              : n
          )
        : layoutIntentGraph([
            ...s.intentNodes,
            {
              id: synthNodeId,
              label: "Synthesis: Consolidated Report",
              role: "finding",
              status: "active",
              model: `${sess.providerId}/${sess.modelId}`,
              detail: `Synthesizing ${synthBudget.includedLanes} lane(s)…`,
              x: 900,
              y: 32,
              parentId: sess.plannerNodeId || undefined,
              linkedThreadId: sess.coordinatorThreadId,
              swarmId,
            },
          ]);
      return {
        swarmSessions: s.swarmSessions.map((sw) =>
          sw.id === swarmId ? { ...sw, status: "synthesizing", synthesisNodeId: synthNodeId } : sw
        ),
        intentNodes: nextNodes,
      };
    });

    if (synthBudget.truncatedLanes > 0) {
      get().pushToast(
        "info",
        `Trimmed ${synthBudget.truncatedLanes} verbose lane(s) proportionally to fit coordinator context budget`
      );
    }

    const dispatched = get().sendUserMessage(synthBudget.prompt, {
      targetThreadId: sess.coordinatorThreadId,
      readOnlyOverride: true,
      skipContextChips: true,
      restoreDraftOnAbort: false,
      swarmSynthesisId: swarmId,
    });
    if (!dispatched) {
      activeSynthesisRunIdBySwarm.delete(swarmId);
      set((s) => ({
        swarmSessions: s.swarmSessions.map((sw) =>
          sw.id === swarmId && sw.status === "synthesizing" ? { ...sw, status: "stopped" as const } : sw
        ),
        intentNodes: s.intentNodes.map((n) =>
          n.id === synthNodeId && n.status === "active" ? { ...n, status: "queued" as const } : n
        ),
      }));
      return;
    }
    const synthRunId = get().activeRunIdsByThread[sess.coordinatorThreadId];
    if (synthRunId) {
      activeSynthesisRunIdBySwarm.set(swarmId, synthRunId);
    }
    get().announce(`Synthesizing ${sess.lanes.length} swarm lanes`, "essential");
  },

  resolveToolApproval: (approvalId, approved, opts) => {
    let matchedToolCallId: string | null = null;
    for (const t of get().threads) {
      for (const m of t.messages) {
        const hit = m.toolCalls?.find((tc) => tc.approvalId === approvalId);
        if (hit) {
          matchedToolCallId = hit.id;
          break;
        }
      }
      if (matchedToolCallId) break;
    }
    const alwaysAllowTool = Boolean(approved && opts?.alwaysAllowTool);
    // Only optimistically update the clicked primary approval; sibling approvals are updated
    // strictly from the exact IDs returned by Rust so drastic-downgrade siblings stay actionable.
    set((s) => ({
      threads: s.threads.map((t) => ({
        ...t,
        messages: t.messages.map((m) => ({
          ...m,
          toolCalls: m.toolCalls?.map((tc) => {
            if (tc.approvalId === approvalId && tc.status === "awaiting-approval") {
              return { ...tc, status: approved ? "running" : "blocked", approvalId: undefined };
            }
            return tc;
          }),
        })),
      })),
    }));
    const markExpired = (reason: string) => {
      if (!matchedToolCallId) return;
      const targetId = matchedToolCallId;
      set((s) => ({
        threads: s.threads.map((t) => ({
          ...t,
          messages: t.messages.map((m) => ({
            ...m,
            toolCalls: m.toolCalls?.map((tc) =>
              tc.id === targetId && tc.status === "running"
                ? { ...tc, status: "blocked" as const, outputPreview: tc.outputPreview || reason }
                : tc
            ),
          })),
        })),
      }));
    };
    void ipc
      .resolveToolApproval(approvalId, approved, opts?.feedback ?? null, alwaysAllowTool)
      .then((resolvedIds) => {
        const ids = Array.isArray(resolvedIds) ? resolvedIds : [];
        if (ids.length === 0 && isTauriRuntime() && !opts?.silentIfAlreadyResolved) {
          markExpired("Approval request expired or agent turn ended");
          get().pushToast(
            "warning",
            "Approval request already expired or the agent turn had ended."
          );
          return;
        }
        const siblingIds = new Set(ids.filter((id) => id !== approvalId));
        if (siblingIds.size > 0 && approved) {
          set((s) => ({
            threads: s.threads.map((t) => ({
              ...t,
              messages: t.messages.map((m) => ({
                ...m,
                toolCalls: m.toolCalls?.map((tc) =>
                  tc.approvalId && siblingIds.has(tc.approvalId) && tc.status === "awaiting-approval"
                    ? { ...tc, status: "running" as const, approvalId: undefined }
                    : tc
                ),
              })),
            })),
          }));
        }
      })
      .catch((err) => {
        markExpired(`Approval IPC failed: ${String(err)}`);
        get().pushToast(
          "error",
          `Failed resolving tool approval: ${String(err)}`
        );
      });
  },

  pushToast: (kind, message, opts) => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    const defaultDuration =
      kind === "error" ? 7000 : kind === "warning" ? 5500 : 3800;
    const durationMs = Math.max(2000, opts?.durationMs ?? defaultDuration);
    const item: ToastItem = {
      id,
      kind,
      message,
      actionLabel: opts?.actionLabel,
      onAction: opts?.onAction,
      durationMs,
      createdAtMs: Date.now(),
    };
    set((s) => ({ toasts: [...s.toasts.slice(-3), item] }));
  },

  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

  refreshCheckpoints: async () => {
    const seq = ++checkpointsRefreshSeq;
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    if (!startRoot) {
      set({ checkpoints: [] });
      return;
    }
    try {
      const list = await ipc.listCheckpoints(200, startRoot);
      if (
        checkpointsRefreshSeq !== seq ||
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== startRoot
      ) {
        return;
      }
      set({ checkpoints: list });
    } catch {
      // ignore
    }
  },

  openCheckpointDiff: async (checkpointId) => {
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    try {
      const chk = await ipc.getCheckpoint(checkpointId, startRoot);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
      if (!chk) {
        get().pushToast("error", `Checkpoint ${checkpointId} not found`);
        return;
      }
      const name = pathBasename(chk.filePath);
      get().openDiffTab(
        `Diff: ${name} (${chk.id})`,
        chk.filePath,
        chk.beforeContent ?? "",
        chk.afterContent,
        chk.id
      );
    } catch (e) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
      get().pushToast("error", `Failed opening checkpoint diff: ${String(e)}`);
    }
  },

  revertCheckpointById: async (checkpointId, opts) => {
    const silent = Boolean(opts?.silent);
    if (!opts?.allowDuringBatch && (get().revertingCheckpoints || checkpointRedoInFlight)) {
      const msg = "Wait for active checkpoint operation to finish";
      if (!silent) {
        get().pushToast("info", msg);
        get().announce(msg);
      }
      return { ok: false, error: msg };
    }
    if (!opts?.allowDuringBatch && Object.keys(get().activeRunIdsByThread).length > 0) {
      const msg = "Stop active agent runs before reverting a file checkpoint";
      if (!silent) {
        get().pushToast("info", msg);
        get().announce(msg);
      }
      return { ok: false, error: msg };
    }
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    let chkMeta = get().checkpoints.find((c) => c.id === checkpointId) ?? null;
    if (!chkMeta && isTauriRuntime()) {
      try {
        chkMeta = await ipc.getCheckpoint(checkpointId, startRoot);
      } catch {
        chkMeta = null;
      }
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during revert" };
      }
    }
    let linkedChkMeta =
      chkMeta?.linkedCheckpointId
        ? (get().checkpoints.find((c) => c.id === chkMeta!.linkedCheckpointId) ?? null)
        : null;
    if (chkMeta?.linkedCheckpointId && !linkedChkMeta && isTauriRuntime()) {
      try {
        linkedChkMeta = await ipc.getCheckpoint(chkMeta.linkedCheckpointId, startRoot);
      } catch {
        linkedChkMeta = null;
      }
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during revert" };
      }
    }
    const preCheckList = [chkMeta, linkedChkMeta].filter(
      (c): c is CheckpointRecord => Boolean(c && !c.reverted)
    );
    for (const meta of preCheckList) {
      const normPath = normalizeWorkspaceFilePath(get(), meta.filePath);
      const dirtyTab = findOpenEditorTab(get().openTabs, normPath);
      if (dirtyTab?.dirty) {
        const msg = `Save or discard unsaved editor edits in ${dirtyTab.title} before reverting checkpoint`;
        if (!silent) {
          get().pushToast("info", msg);
          get().announce(msg);
        }
        return { ok: false, error: msg };
      }
    }
    const ownRevertLock = !opts?.allowDuringBatch;
    if (ownRevertLock) {
      set({ revertingCheckpoints: true });
    }
    try {
      let reverted: CheckpointRecord | null;
      try {
        reverted = await ipc.revertCheckpoint(checkpointId, startRoot, false);
      } catch (firstErr) {
        const firstMsg = String(firstErr);
        if (firstMsg.includes("EXTERNAL_MODIFICATION:")) {
          const detail = firstMsg.replace(/^.*?EXTERNAL_MODIFICATION:\s*/, "");
          const confirmed =
            (!silent || Boolean(opts?.allowConfirmPrompt)) &&
            (await ipc.confirmDialog(
              `${detail}\n\nOverwrite these external disk modifications and revert to the pre-edit checkpoint anyway?`,
              "Overwrite External Disk Edits"
            ));
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
            return { ok: false, stale: true, error: "Workspace changed during revert confirmation" };
          }
          if (!confirmed) {
            const msg = `Revert paused: ${detail}`;
            if (!silent) {
              get().pushToast("warning", msg);
              get().announce(msg);
            }
            return { ok: false, error: msg };
          }
          // Re-verify no agent runs started or editor tabs became dirty while confirmation dialog was open
          if (ownRevertLock && Object.keys(get().activeRunIdsByThread).length > 0) {
            const msg = "Revert paused: an agent run started while confirming.";
            if (!silent) get().pushToast("warning", msg);
            return { ok: false, error: msg };
          }
          for (const meta of preCheckList) {
            const normPath = normalizeWorkspaceFilePath(get(), meta.filePath);
            const dirtyTab = findOpenEditorTab(get().openTabs, normPath);
            if (dirtyTab?.dirty) {
              const msg = `Revert paused: ${dirtyTab.title} now has unsaved editor edits.`;
              if (!silent) get().pushToast("warning", msg);
              return { ok: false, error: msg };
            }
          }
          reverted = await ipc.revertCheckpoint(checkpointId, startRoot, true);
        } else {
          throw firstErr;
        }
      }
      if (!reverted) {
        const msg = "Checkpoint not found or already reverted";
        if (!silent) {
          get().pushToast("info", msg);
          get().announce(msg);
        }
        return { ok: false, error: msg };
      }
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during revert" };
      }
      const syncRevertedFile = (rec: CheckpointRecord) => {
        const normPath = normalizeWorkspaceFilePath(get(), rec.filePath);
        // Close stale Git Diff tabs for this file so outdated diffs are never shown post-revert
        set((s) => {
          const nextTabs = s.openTabs.filter(
            (t) =>
              !(
                t.kind === "diff" &&
                !t.checkpointId &&
                t.filePath &&
                pathsEqualCrossPlatform(normalizeWorkspaceFilePath(s, t.filePath), normPath)
              )
          );
          if (nextTabs.length === s.openTabs.length) return s;
          const ids = new Set(nextTabs.map((t) => t.id));
          return {
            openTabs: nextTabs,
            activeTabId: s.activeTabId && ids.has(s.activeTabId) ? s.activeTabId : (nextTabs[0]?.id ?? null),
            splitTabId: s.splitTabId && ids.has(s.splitTabId) ? s.splitTabId : null,
            ...normalizePeekOpen(s, nextTabs, s.pendingCloseConfirm),
          };
        });
        if (rec.beforeContent === null) {
          // File did not exist before edit and was removed on revert — atomically prune tabs, nav, bookmarks & SAST diagnostics
          get().closeTabsUnderPath(normPath, false);
        } else {
          const matchedTab = findOpenEditorTab(get().openTabs, normPath);
          const restored = rec.beforeContent;
          if (matchedTab) {
            get().markTabSaved(matchedTab.id, restored, true);
          }
          void get().refreshFileSastDiagnostics(normPath);
        }
      };
      syncRevertedFile(reverted);
      if (reverted.linkedCheckpointId) {
        let linked = linkedChkMeta;
        if (!linked && isTauriRuntime()) {
          linked = await ipc.getCheckpoint(reverted.linkedCheckpointId, startRoot).catch(() => null);
        }
        if (linked && workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
          syncRevertedFile(linked);
        }
      }
      get().bumpExplorerRefresh();
      void get().refreshGitSummary();
      get().bumpGitRefresh();
      await get().refreshCheckpoints();
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during revert" };
      }
      if (!silent) {
        const name = pathBasename(reverted.filePath);
        const revertNotice =
          reverted.beforeContent === null
            ? `Removed newly created file ${name} (${reverted.id})`
            : `Reverted ${name} to pre-edit checkpoint (${reverted.id})`;
        get().pushToast("success", revertNotice);
        get().announce(revertNotice);
      }
      return { ok: true };
    } catch (e) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during revert" };
      }
      const errText = String(e);
      if (!silent) {
        get().pushToast("error", `Revert failed: ${errText}`);
        get().announce(`Revert failed: ${errText}`);
      }
      return { ok: false, error: errText };
    } finally {
      if (ownRevertLock) {
        set({ revertingCheckpoints: false });
      }
    }
  },

  reapplyCheckpointById: async (checkpointId, opts) => {
    const silent = Boolean(opts?.silent);
    if (get().revertingCheckpoints || checkpointRedoInFlight) {
      const msg = "Wait for active checkpoint operation to finish";
      if (!silent) get().pushToast("info", msg);
      return { ok: false, error: msg };
    }
    if (Object.keys(get().activeRunIdsByThread).length > 0) {
      const msg = "Stop active agent runs before re-applying a file checkpoint";
      if (!silent) get().pushToast("info", msg);
      return { ok: false, error: msg };
    }
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    checkpointRedoInFlight = true;
    set({ revertingCheckpoints: true });
    try {
      let chkMeta = get().checkpoints.find((c) => c.id === checkpointId) ?? null;
      if (!chkMeta && isTauriRuntime()) {
        chkMeta = await ipc.getCheckpoint(checkpointId, startRoot).catch(() => null);
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
          return { ok: false, stale: true, error: "Workspace changed during redo" };
        }
      }
      let linkedChkMeta =
        chkMeta?.linkedCheckpointId
          ? (get().checkpoints.find((c) => c.id === chkMeta!.linkedCheckpointId) ?? null)
          : null;
      if (chkMeta?.linkedCheckpointId && !linkedChkMeta && isTauriRuntime()) {
        linkedChkMeta = await ipc.getCheckpoint(chkMeta.linkedCheckpointId, startRoot).catch(() => null);
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
          return { ok: false, stale: true, error: "Workspace changed during redo" };
        }
      }
      const redoCheckList = [chkMeta, linkedChkMeta].filter((c): c is CheckpointRecord => Boolean(c));
      const checkDirtyTabsForRedo = (): string | null => {
        for (const meta of redoCheckList) {
          const normPath = normalizeWorkspaceFilePath(get(), meta.filePath);
          const dirtyTab = findOpenEditorTab(get().openTabs, normPath);
          if (dirtyTab?.dirty) {
            return `Save or discard unsaved editor edits in ${dirtyTab.title} before re-applying checkpoint`;
          }
        }
        return null;
      };
      const dirtyErr = checkDirtyTabsForRedo();
      if (dirtyErr) {
        if (!silent) get().pushToast("info", dirtyErr);
        return { ok: false, error: dirtyErr };
      }

      let reapplied: CheckpointRecord | null;
      try {
        reapplied = await ipc.reapplyCheckpoint(checkpointId, startRoot, false);
      } catch (firstErr) {
        const firstMsg = String(firstErr);
        if (firstMsg.includes("EXTERNAL_MODIFICATION:")) {
          const detail = firstMsg.replace(/^.*?EXTERNAL_MODIFICATION:\s*/, "");
          const confirmed =
            !silent &&
            (await ipc.confirmDialog(
              `${detail}\n\nOverwrite current disk edits and re-apply checkpoint ${checkpointId}?`,
              "Overwrite External Disk Edits"
            ));
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
            return { ok: false, stale: true, error: "Workspace changed during redo confirmation" };
          }
          if (!confirmed) {
            const msg = `Redo paused: ${detail}`;
            if (!silent) get().pushToast("warning", msg);
            return { ok: false, error: msg };
          }
          if (Object.keys(get().activeRunIdsByThread).length > 0) {
            const msg = "Redo paused: an agent run started while confirming.";
            if (!silent) get().pushToast("warning", msg);
            return { ok: false, error: msg };
          }
          const dirtyAfterErr = checkDirtyTabsForRedo();
          if (dirtyAfterErr) {
            if (!silent) get().pushToast("warning", dirtyAfterErr);
            return { ok: false, error: dirtyAfterErr };
          }
          reapplied = await ipc.reapplyCheckpoint(checkpointId, startRoot, true);
        } else {
          throw firstErr;
        }
      }
      if (!reapplied) {
        const msg = "Checkpoint not found or not currently reverted";
        if (!silent) get().pushToast("info", msg);
        return { ok: false, error: msg };
      }
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during redo" };
      }
      const syncReapplied = (rec: CheckpointRecord) => {
        const normPath = normalizeWorkspaceFilePath(get(), rec.filePath);
        set((s) => {
          const nextTabs = s.openTabs.filter(
            (t) =>
              !(
                t.kind === "diff" &&
                !t.checkpointId &&
                t.filePath &&
                pathsEqualCrossPlatform(normalizeWorkspaceFilePath(s, t.filePath), normPath)
              )
          );
          if (nextTabs.length === s.openTabs.length) return s;
          const ids = new Set(nextTabs.map((t) => t.id));
          return {
            openTabs: nextTabs,
            activeTabId: s.activeTabId && ids.has(s.activeTabId) ? s.activeTabId : (nextTabs[0]?.id ?? null),
            splitTabId: s.splitTabId && ids.has(s.splitTabId) ? s.splitTabId : null,
            ...normalizePeekOpen(s, nextTabs, s.pendingCloseConfirm),
          };
        });
        if (
          rec.toolName === "fs_delete_file" ||
          rec.toolName === "fs_move_file_src" ||
          rec.toolName === "pre_revert_snapshot_delete"
        ) {
          get().closeTabsUnderPath(normPath, false);
        } else {
          const matchedTab = findOpenEditorTab(get().openTabs, normPath);
          if (matchedTab) {
            get().markTabSaved(matchedTab.id, rec.afterContent, true);
          }
          void get().refreshFileSastDiagnostics(normPath);
        }
      };
      syncReapplied(reapplied);
      if (reapplied.linkedCheckpointId && isTauriRuntime()) {
        const linked = await ipc.getCheckpoint(reapplied.linkedCheckpointId, startRoot).catch(() => null);
        if (linked && workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
          syncReapplied(linked);
        }
      }
      get().bumpExplorerRefresh();
      void get().refreshGitSummary();
      get().bumpGitRefresh();
      await get().refreshCheckpoints();
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during redo" };
      }
      if (!silent) {
        const msg = `Re-applied checkpoint ${reapplied.id} (${pathBasename(reapplied.filePath)})`;
        get().pushToast("success", msg);
        get().announce(msg);
      }
      return { ok: true };
    } catch (e) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return { ok: false, stale: true, error: "Workspace changed during redo" };
      }
      const errText = String(e);
      if (!silent) get().pushToast("error", `Redo checkpoint failed: ${errText}`);
      return { ok: false, error: errText };
    } finally {
      checkpointRedoInFlight = false;
      set({ revertingCheckpoints: false });
    }
  },

  revertCheckpointsBatchLifo: async (checkpointIdsLifo) => {
    if (checkpointIdsLifo.length === 0) {
      return { revertedCount: 0, totalAttempted: 0, abortedByRun: false, stale: false };
    }
    if (get().revertingCheckpoints || checkpointRedoInFlight) {
      return {
        revertedCount: 0,
        totalAttempted: checkpointIdsLifo.length,
        abortedByRun: false,
        stale: false,
        error: "A checkpoint rollback or redo is already in progress",
      };
    }
    if (Object.keys(get().activeRunIdsByThread).length > 0) {
      return {
        revertedCount: 0,
        totalAttempted: checkpointIdsLifo.length,
        abortedByRun: true,
        stale: false,
      };
    }
    // Pre-flight check ALL checkpoints in the batch for dirty open tabs BEFORE mutating any file on disk
    // so a turn is never left half-reverted when a later file has unsaved editor edits.
    const stPre = get();
    const blockingDirtyTitles: string[] = [];
    for (const cid of checkpointIdsLifo) {
      const meta = stPre.checkpoints.find((c) => c.id === cid);
      if (!meta || meta.reverted) continue;
      const normPath = normalizeWorkspaceFilePath(stPre, meta.filePath);
      const dirtyTab = findOpenEditorTab(stPre.openTabs, normPath);
      if (dirtyTab?.dirty && !blockingDirtyTitles.includes(dirtyTab.title)) {
        blockingDirtyTitles.push(dirtyTab.title);
      }
    }
    if (blockingDirtyTitles.length > 0) {
      return {
        revertedCount: 0,
        totalAttempted: checkpointIdsLifo.length,
        abortedByRun: false,
        stale: false,
        error: `Save or discard unsaved editor edits in ${blockingDirtyTitles.join(", ")} before reverting turn`,
      };
    }
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const lockToken = ++batchRevertLockSeq;
    activeBatchRevertToken = lockToken;
    set({ revertingCheckpoints: true });

    let revertedCount = 0;
    let abortedByRun = false;
    let stale = false;
    let error: string | undefined;

    try {
      for (const cid of checkpointIdsLifo) {
        const st = get();
        if (workspaceLifecycleSeq !== startEpoch || st.workspaceRoot !== startRoot) {
          stale = true;
          break;
        }
        if (Object.keys(st.activeRunIdsByThread).length > 0) {
          abortedByRun = true;
          break;
        }
        // Skip only if definitely known reverted; checkpoints older than the 40-row cache still run via SQLite
        const cached = st.checkpoints.find((c) => c.id === cid);
        if (cached?.reverted) continue;

        const res = await get().revertCheckpointById(cid, {
          silent: true,
          allowConfirmPrompt: true,
          allowDuringBatch: true,
        });
        if (res.stale) {
          stale = true;
          break;
        }
        if (!res.ok) {
          // Stop immediately on first failure to preserve strict same-file LIFO order
          error = res.error ?? "Checkpoint revert failed";
          break;
        }
        revertedCount += 1;
      }
    } finally {
      if (activeBatchRevertToken === lockToken) {
        activeBatchRevertToken = 0;
        set({ revertingCheckpoints: false });
      }
    }

    return {
      revertedCount,
      totalAttempted: checkpointIdsLifo.length,
      abortedByRun,
      stale,
      error,
    };
  },

  hydrateFromSqlite: async (workspaceRoot, opts) => {
    if (!workspaceRoot) return;
    if (opts?.forceStopRuns) {
      const prevThreadIds = get().threads.map((t) => t.id);
      workspaceLifecycleSeq += 1;
      blackboardSeq += 1;
      memoriesSeq += 1;
      activeBatchRevertToken = 0;
      clearPendingStreamDeltas();
      clearAllEditorDraftTimers();
      get().stopAllRuns();
      recentlyStoppedRuns.clear();
      activeDispatchSeqByThread.clear();
      cancelledPendingSeqByThread.clear();
      lifecycleCancelSeqByThread.clear();
      activeTurnRecoveryByThread.clear();
      activeSynthesisRunIdBySwarm.clear();
      deferredAutoSynthSwarms.clear();
      if (prevThreadIds.length > 0) {
        ipc.cleanupThreadRuntimeState(prevThreadIds).catch(() => {});
      }
      clearAllEditorDraftTimers();
      set({
        activeRunId: null,
        activeRunIdsByThread: {},
        runStartedAtByThread: {},
        queuedPromptsByThread: {},
        queuedPromptItemsByThread: {},
        pendingEditorDrafts: [],
        compactingThreadId: null,
        compactingThreads: {},
        revertingCheckpoints: false,
      });
    }
    const hydrateSeq = ++sqliteHydrateSeq;
    const startEpoch = workspaceLifecycleSeq;
    try {
      const snap = await ipc.loadWorkspaceSnapshot(workspaceRoot);
      // Stale-race guard: ignore if user switched workspaces or a newer hydration started (including A -> B -> A)
      if (
        sqliteHydrateSeq !== hydrateSeq ||
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== workspaceRoot
      ) {
        return;
      }
      if (!snap) {
        scopeRulesSeq += 1;
        await ipc.setActiveProxyWorkspace(workspaceRoot).catch(() => {});
        await ipc
          .updateProxyScopeRules([], { workspaceRoot, seq: scopeRulesSeq })
          .catch(() => {});
        if (
          sqliteHydrateSeq !== hydrateSeq ||
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== workspaceRoot
        ) {
          return;
        }
        set({ hydratedWorkspaceRoot: workspaceRoot });
        void get().refreshMountedFolders();
        void get().refreshEditorDrafts();
        void ipc
          .loadWorkspaceDag(workspaceRoot)
          .then((diskNodes) => {
            if (
              workspaceLifecycleSeq === startEpoch &&
              get().workspaceRoot === workspaceRoot &&
              diskNodes.length > 0 &&
              get().intentNodes.length === 0
            ) {
              const cleanDiskNodes = sanitizeIntentNodes(diskNodes) ?? [];
              if (cleanDiskNodes.length > 0) {
                set({ intentNodes: cleanDiskNodes });
              }
            }
          })
          .catch(() => {});
        void get().refreshWorkspaceMemories();
        void get().refreshBlackboard();
        void get().refreshBgProcesses();
        void syncPeerDirectoryToBackend(get());
        return;
      }

      const sanitized = sanitizeHydratedSnapshot(snap, {
        createDefaultConfig: () => createDefaultAgentConfig(get().settings),
        remoteModelsByProvider: get().remoteModelsByProvider,
        defaultModelByProvider: get().settings.defaultModelByProvider,
        applyDiscoveredModel: applyDiscoveredModelToConfig,
      });

      if (
        sqliteHydrateSeq !== hydrateSeq ||
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== workspaceRoot
      ) {
        return;
      }
      const safeThreads = sanitized.threads ?? [];
      if (sanitized.findings) {
        syncFindingIdHighWater(sanitized.findings);
      }
      const hasCorruptCols = sanitized.corruptColumns.length > 0;
      if (sanitized.scopeRules !== null) {
        scopeRulesSeq += 1;
      }
      set((s) => {
        let nextThreads: AgentThread[];
        if (safeThreads.length > 0) {
          nextThreads = safeThreads;
        } else if (opts?.forceStopRuns && sanitized.threads !== null) {
          const defaultCfg = createDefaultAgentConfig(s.settings);
          const preferred = pickPreferredReadyModel(
            s.remoteModelsByProvider[defaultCfg.provider],
            s.settings.defaultModelByProvider?.[defaultCfg.provider]
          );
          const freshCfg = preferred
            ? applyDiscoveredModelToConfig(defaultCfg, preferred, true)
            : defaultCfg;
          nextThreads = [
            {
              id: generateClientId("thread"),
              title: `${pathBasename(workspaceRoot) || "Workspace"} Session`,
              createdAt: new Date().toISOString(),
              config: freshCfg,
              contextTokens: 0,
              maxContextTokens: preferred?.contextLength || 131072,
              maxOutputTokens: preferred?.maxOutputTokens || undefined,
              compactionCount: 0,
              messages: [],
            },
          ];
        } else {
          nextThreads = s.threads;
        }
        const nextThreadIds = new Set(nextThreads.map((t) => t.id));
        const nextActiveThreadId =
          safeThreads.length > 0 || (opts?.forceStopRuns && sanitized.threads !== null)
            ? nextThreads[0].id
            : s.activeThreadId;
        const nextSwarms = sanitized.swarmSessions ?? s.swarmSessions;
        const nextCompacting: Record<string, boolean> = {};
        for (const [tid, flag] of Object.entries(s.compactingThreads)) {
          if (flag && nextThreadIds.has(tid)) nextCompacting[tid] = true;
        }
        const nextQueued: Record<string, string> = {};
        const nextQueuedItems: Record<string, QueuedPromptItem[]> = {};
        for (const [tid, q] of Object.entries(s.queuedPromptsByThread)) {
          if (nextThreadIds.has(tid)) nextQueued[tid] = q;
        }
        for (const [tid, items] of Object.entries(s.queuedPromptItemsByThread)) {
          if (nextThreadIds.has(tid) && items.length > 0) {
            nextQueuedItems[tid] = items;
            nextQueued[tid] = items[0].text;
          }
        }
        return {
          // Pause autosave when SQLite columns are corrupt so malformed DB state is never silently overwritten
          hydratedWorkspaceRoot: hasCorruptCols ? null : workspaceRoot,
          sqliteCorruptColumns: sanitized.corruptColumns,
          engagementName: snap.engagementName || s.engagementName,
          scopeRules: sanitized.scopeRules ?? s.scopeRules,
          findings: sanitized.findings ?? s.findings,
          threads: nextThreads,
          activeThreadId: nextActiveThreadId,
          activeRunId: s.activeRunIdsByThread[nextActiveThreadId] ?? null,
          compactingThreads: nextCompacting,
          compactingThreadId: nextCompacting[nextActiveThreadId] ? nextActiveThreadId : null,
          queuedPromptsByThread: nextQueued,
          queuedPromptItemsByThread: nextQueuedItems,
          httpRecords: sanitized.httpRecords ?? s.httpRecords,
          intentNodes: sanitized.intentNodes ?? s.intentNodes,
          swarmSessions: nextSwarms,
          activeSwarmId: nextSwarms[0]?.id ?? null,
          ...(opts?.forceStopRuns
            ? (() => {
                const filteredTabs = s.openTabs.filter(
                  (t) =>
                    t.kind !== "finding" &&
                    !(t.kind === "diff" && (t.checkpointId || t.filePath?.startsWith("http-compare-")))
                );
                const openIds = new Set(filteredTabs.map((t) => t.id));
                const nextAct =
                  s.activeTabId && openIds.has(s.activeTabId)
                    ? s.activeTabId
                    : (filteredTabs[0]?.id ?? null);
                const nextSpl = s.splitTabId && openIds.has(s.splitTabId) ? s.splitTabId : null;
                return {
                  compareBaseHttpId: null,
                  proxyIntercepting: false,
                  interceptQueue: [],
                  checkpoints: [],
                  attachedChips: [],
                  attachedChipsByThread: {},
                  auditLogs: [],
                  sastDiagnostics: [],
                  scannerRows: [],
                  sbomInventory: null,
                  auditRadarBatches: [],
                  auditRadarHasScanned: false,
                  expandedTimelineKeys: {},
                  openTabs: filteredTabs,
                  activeTabId: nextAct,
                  splitTabId: nextSpl,
                  focusedEditorPane: nextSpl ? s.focusedEditorPane : ("primary" as const),
                  agentActivity: {
                    ...pruneTouchedTabs(s.agentActivity, filteredTabs),
                    threadUnseen: {},
                  },
                };
              })()
            : {}),
        };
      });
      if (opts?.forceStopRuns) {
        ipc.dropAllAndDisableIntercept().catch(() => {});
        void get().refreshCheckpoints();
      }
      if (sanitized.corruptColumns.length > 0) {
        get().pushToast(
          "error",
          `Skipped malformed SQLite snapshot column${sanitized.corruptColumns.length === 1 ? "" : "s"} (${sanitized.corruptColumns.join(", ")}); autosave paused to protect stored DB data.`,
          {
            actionLabel: "Resume Autosave",
            onAction: () => get().acknowledgeCorruptColumnsAndResumeSave(),
            durationMs: 12000,
          }
        );
      }
      await ipc.setActiveProxyWorkspace(workspaceRoot).catch(() => {});
      void get().refreshMountedFolders();
      void get().refreshEditorDrafts();
      // Reconcile Rust Dual-Graph JSON (`workspace_dag.json`) with SQLite snapshot so agent-discovered
      // Assets & Intents never suffer SQLite vs JSON split-brain across restarts!
      void ipc
        .loadWorkspaceDag(workspaceRoot)
        .then((diskNodes) => {
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== workspaceRoot) return;
          const curNodes = get().intentNodes;
          const cleanDiskNodes = sanitizeIntentNodes(diskNodes) ?? [];
          if (cleanDiskNodes.length > 0) {
            const byId = new Map(curNodes.map((n) => [n.id, n]));
            let added = false;
            for (const dn of cleanDiskNodes) {
              if (!byId.has(dn.id)) {
                byId.set(dn.id, dn);
                added = true;
              }
            }
            if (added) {
              set({ intentNodes: Array.from(byId.values()) });
            }
          }
          void ipc.syncWorkspaceDag(workspaceRoot, get().intentNodes, ++dagSyncSeq).catch(() => {});
        })
        .catch(() => {});
      if (sanitized.scopeRules) {
        await ipc
          .updateProxyScopeRules(sanitized.scopeRules, { workspaceRoot, seq: scopeRulesSeq })
          .catch(() => {});
      } else {
        // Corrupt scopeRulesJson: keep the fail-closed transition lock active rather than opening egress
        await ipc
          .updateProxyScopeRules(WORKSPACE_TRANSITION_DENY_RULES, { workspaceRoot, seq: scopeRulesSeq })
          .catch(() => {});
      }
      if (isTauriRuntime()) {
        const latestNow = get();
        const activeProv = latestNow.threads.find((t) => t.id === latestNow.activeThreadId)?.config.provider;
        const providersToSync = new Set<ProviderId>();
        if (activeProv) providersToSync.add(activeProv);
        for (const t of latestNow.threads) {
          providersToSync.add(t.config.provider);
        }
        for (const prov of providersToSync) {
          if (!(prov in latestNow.remoteModelsByProvider) && !latestNow.syncingProviders[prov]) {
            void get().syncProviderModels(prov);
          }
        }
      }
      void get().refreshWorkspaceMemories();
      void get().refreshBlackboard();
      void get().refreshBgProcesses();
      void syncPeerDirectoryToBackend(get());
    } catch (err) {
      // Do NOT set hydratedWorkspaceRoot on read error so persistToSqlite cannot overwrite stored DB data
      if (
        sqliteHydrateSeq === hydrateSeq &&
        workspaceLifecycleSeq === startEpoch &&
        get().workspaceRoot === workspaceRoot
      ) {
        get().pushToast(
          "error",
          `Failed loading workspace snapshot from SQLite — autosave paused to protect stored data: ${String(err)}`
        );
      }
    }
  },

  importSessionBundle: async (bundleJson) => {
    const targetRoot = get().workspaceRoot;
    const trimmed = bundleJson.trim();
    if (!targetRoot || !trimmed) return false;
    const prevHydrated = get().hydratedWorkspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    let imported = false;
    try {
      // Stop active runs & disarm hydratedWorkspaceRoot BEFORE importing so an unwinding
      // agent turn cannot flush stale pre-import state over the newly imported SQLite bundle.
      get().stopAllRuns();
      set({ hydratedWorkspaceRoot: null });
      await get().drainPendingPersist();
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== targetRoot) {
        return false;
      }
      await ipc.importWorkspaceBundle(targetRoot, trimmed);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== targetRoot) {
        return false;
      }
      imported = true;
      await get().hydrateFromSqlite(targetRoot, { forceStopRuns: true });
      await get().refreshWorkspaceCatalog();
      get().pushToast("success", "Imported sanitized workspace bundle into active workspace");
      get().announce("Imported workspace bundle");
      return true;
    } catch (e) {
      get().pushToast("error", `Bundle import failed: ${String(e)}`);
      return false;
    } finally {
      if (
        !imported &&
        prevHydrated &&
        workspaceLifecycleSeq === startEpoch &&
        get().workspaceRoot === targetRoot &&
        get().hydratedWorkspaceRoot === null
      ) {
        set({ hydratedWorkspaceRoot: prevHydrated });
      }
    }
  },

  persistToSqlite: async () => {
    if (!isTauriRuntime()) return true;
    if (persistPromise) {
      persistPending = true;
      return persistPromise;
    }
    const initial = get();
    if (!initial.workspaceRoot || !initial.hydratedWorkspaceRoot || !pathsEqualCrossPlatform(initial.hydratedWorkspaceRoot, initial.workspaceRoot)) {
      return false;
    }
    let settled = false;
    let lastOk = true;
    let catalogChanged = false;
    let run: Promise<boolean> | null = null;
    run = (async () => {
      try {
        while (true) {
          persistPending = false;
          const s = get();
          if (!s.workspaceRoot || !s.hydratedWorkspaceRoot || !pathsEqualCrossPlatform(s.hydratedWorkspaceRoot, s.workspaceRoot)) {
            break;
          }
          const startEpoch = workspaceLifecycleSeq;
          const startRoot = s.workspaceRoot;
          try {
            const sanitizedNodes = s.intentNodes.map((n) => ({
              ...n,
              label: n.label.trim() ? n.label : "Untitled Node",
            }));
            const scopeRulesJson = JSON.stringify(s.scopeRules);
            const findingsJson = JSON.stringify(s.findings);
            const sanitizeChipsForSqlite = (chips: ContextChip[] | undefined): ContextChip[] | undefined => {
              if (!chips || chips.length === 0) return chips;
              return chips.map((c) => {
                const { imageDataUrl: _dropImg, ...rest } = c;
                return {
                  ...rest,
                  ...(rest.payload && rest.payload.length > 2_000
                    ? { payload: `${rest.payload.slice(0, 2_000)}…[trimmed]` }
                    : {}),
                };
              });
            };
            const threadsForPersist = s.threads.map((t) => ({
              ...t,
              messages: t.messages.map((m) =>
                m.contextChips && m.contextChips.length > 0
                  ? { ...m, contextChips: sanitizeChipsForSqlite(m.contextChips) }
                  : m
              ),
            }));
            let threadsJson = JSON.stringify(threadsForPersist);
            const intentNodesJson = JSON.stringify(sanitizedNodes);
            const swarmSessionsJson = JSON.stringify(s.swarmSessions);
            let httpRecordsJson = JSON.stringify(s.httpRecords);
            const SOFT_SNAPSHOT_CAP = 20 * 1024 * 1024;
            const truncateHT = (txt: string, maxChars: number): string => {
              if (txt.length <= maxChars) return txt;
              const head = Math.floor(maxChars * 0.45);
              const tail = Math.max(0, maxChars - head - 24);
              return `${txt.slice(0, head)}\n…[trimmed ${txt.length - maxChars} chars]…\n${txt.slice(txt.length - tail)}`;
            };
            // Progressive threadsJson soft-cap trimming using UTF-8 byte lengths BEFORE crossing SQLite's 25 MiB limit:
            // Stage 1 (> 12 MiB): strip duplicate text/reasoning payloads inside `timeline[]` (keeping exchanges & tool refs intact)
            if (utf8ByteLength(threadsJson) > 12 * 1024 * 1024 && threadsForPersist.length > 0) {
              const stage1 = threadsForPersist.map((t) => ({
                ...t,
                messages: t.messages.map((m) =>
                  m.timeline && m.timeline.length > 0
                    ? {
                        ...m,
                        timeline: m.timeline.map((seg) =>
                          seg.kind === "text" || seg.kind === "reasoning"
                            ? { ...seg, text: truncateHT(seg.text, 600) }
                            : seg
                        ),
                      }
                    : m
                ),
              }));
              threadsJson = JSON.stringify(stage1);
            }
            // Stage 2 (> 16 MiB): head+tail truncate oversized tool outputs & reasoning while preserving peer exchanges
            if (utf8ByteLength(threadsJson) > 16 * 1024 * 1024 && threadsForPersist.length > 0) {
              const stage2 = threadsForPersist.map((t) => {
                const isActive = t.id === s.activeThreadId;
                const keepTail = isActive ? 24 : 8;
                return {
                  ...t,
                  messages: t.messages.map((m, idx) => {
                    const isRecent = idx >= t.messages.length - keepTail;
                    const maxReasoning = isRecent ? 12_000 : 1_500;
                    const maxToolOut = isRecent ? 4_000 : 800;
                    const maxToolArgs = isRecent ? 1_200 : 320;
                    const maxContent = isRecent ? 120_000 : 12_000;
                    const truncContent = truncateHT(m.content, maxContent);
                    const truncReasoning = m.reasoningTrace ? truncateHT(m.reasoningTrace, maxReasoning) : m.reasoningTrace;
                    const keptExchanges = m.timeline?.filter((seg) => seg.kind === "exchange");
                    const compactTimeline =
                      keptExchanges && keptExchanges.length > 0
                        ? [
                            ...(truncReasoning
                              ? [{ kind: "reasoning" as const, id: `${m.id}-r0`, text: truncReasoning }]
                              : []),
                            ...keptExchanges,
                            ...(truncContent
                              ? [{ kind: "text" as const, id: `${m.id}-t0`, text: truncContent }]
                              : []),
                          ]
                        : undefined;
                    return {
                      ...m,
                      content: truncContent,
                      reasoningTrace: truncReasoning,
                      timeline: compactTimeline,
                      toolCalls: m.toolCalls?.map((tc) => ({
                        ...tc,
                        outputPreview: tc.outputPreview ? truncateHT(tc.outputPreview, maxToolOut) : tc.outputPreview,
                        argsPreview: tc.argsPreview ? truncateHT(tc.argsPreview, maxToolArgs) : tc.argsPreview,
                      })),
                    };
                  }),
                };
              });
              threadsJson = JSON.stringify(stage2);
            }
            // Stage 3 (> 20 MiB): aggressive compaction of older non-active threads while keeping peer exchanges
            if (utf8ByteLength(threadsJson) > 20 * 1024 * 1024 && threadsForPersist.length > 0) {
              const stage3 = threadsForPersist.map((t) => {
                const isActive = t.id === s.activeThreadId;
                const keepMsgs = isActive ? t.messages.slice(-40) : t.messages.slice(-12);
                return {
                  ...t,
                  messages: keepMsgs.map((m) => {
                    const truncContent = truncateHT(m.content, isActive ? 24_000 : 2_500);
                    const truncReasoning = m.reasoningTrace ? truncateHT(m.reasoningTrace, 1_200) : undefined;
                    const keptExchanges = m.timeline
                      ?.filter((seg) => seg.kind === "exchange")
                      .slice(-12)
                      .map((seg) =>
                        seg.kind === "exchange"
                          ? { ...seg, content: truncateHT(seg.content, 600) }
                          : seg
                      );
                    const compactTimeline =
                      keptExchanges && keptExchanges.length > 0
                        ? [
                            ...(truncReasoning
                              ? [{ kind: "reasoning" as const, id: `${m.id}-r0`, text: truncReasoning }]
                              : []),
                            ...keptExchanges,
                            ...(truncContent
                              ? [{ kind: "text" as const, id: `${m.id}-t0`, text: truncContent }]
                              : []),
                          ]
                        : undefined;
                    return {
                      ...m,
                      content: truncContent,
                      reasoningTrace: truncReasoning,
                      timeline: compactTimeline,
                      toolCalls: m.toolCalls?.slice(-40).map((tc) => ({
                        ...tc,
                        outputPreview: tc.outputPreview ? truncateHT(tc.outputPreview, 600) : undefined,
                        argsPreview: tc.argsPreview ? truncateHT(tc.argsPreview, 240) : undefined,
                      })),
                    };
                  }),
                };
              });
              threadsJson = JSON.stringify(stage3);
            }
            // Auto-trim oldest captured HTTP bodies before crossing SQLite's 25 MiB UTF-8 byte cap!
            const nonHttpBytes =
              utf8ByteLength(scopeRulesJson) +
              utf8ByteLength(findingsJson) +
              utf8ByteLength(threadsJson) +
              utf8ByteLength(intentNodesJson) +
              utf8ByteLength(swarmSessionsJson);
            if (nonHttpBytes + utf8ByteLength(httpRecordsJson) > SOFT_SNAPSHOT_CAP && s.httpRecords.length > 0) {
              const trimmedHttp = s.httpRecords.map((rec, idx) =>
                idx < 40
                  ? {
                      ...rec,
                      reqBody: rec.reqBody.length > 8192 ? `${rec.reqBody.slice(0, 8192)}…[trimmed]` : rec.reqBody,
                      resBody: rec.resBody.length > 8192 ? `${rec.resBody.slice(0, 8192)}…[trimmed]` : rec.resBody,
                    }
                  : { ...rec, reqBody: "", resBody: "" }
              );
              httpRecordsJson = JSON.stringify(trimmedHttp);
            }
            const catalogSig = `${startRoot}|${s.engagementName}|${s.scopeRules.length}|${s.findings.length}|${s.threads.map((t) => `${t.id}:${t.title}:${t.pinned ? 1 : 0}:${t.messages.length}`).join(",")}|${s.swarmSessions.map((sw) => `${sw.id}:${sw.status}:${sw.lanes.length}`).join(",")}`;
            await ipc.saveWorkspaceSnapshot({
              workspaceRoot: startRoot,
              engagementName: s.engagementName,
              scopeRulesJson,
              findingsJson,
              threadsJson,
              httpRecordsJson,
              intentNodesJson,
              swarmSessionsJson,
              updatedAt: new Date().toISOString(),
            });
            await ipc.syncWorkspaceDag(startRoot, sanitizedNodes, ++dagSyncSeq).catch(() => {});
            if (catalogSig !== lastPersistedCatalogSig) {
              lastPersistedCatalogSig = catalogSig;
              catalogChanged = true;
            }
            lastOk = true;
          } catch (err) {
            lastOk = false;
            const now = Date.now();
            if (now - lastPersistErrorToastAt > 12_000) {
              lastPersistErrorToastAt = now;
              get().pushToast("error", `SQLite workspace save failed: ${String(err)}`);
            }
          }
          if (!persistPending) break;
          if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
            const latest = get();
            if (!latest.workspaceRoot || !latest.hydratedWorkspaceRoot || !pathsEqualCrossPlatform(latest.hydratedWorkspaceRoot, latest.workspaceRoot)) {
              persistPending = false;
              break;
            }
          }
        }
        if (lastOk && catalogChanged) {
          void get().refreshWorkspaceCatalog();
        }
        return lastOk;
      } finally {
        settled = true;
        if (persistPromise === run) {
          persistPromise = null;
        }
      }
    })();
    if (!settled) {
      persistPromise = run;
    }
    return run;
  },

  handleAgentStreamEvent: (ev) => {
    const ownsRun = (runId: string, threadId: string): boolean => {
      if (finishedRunIds.has(runId)) return false;
      const st = get();
      return st.activeRunIdsByThread[threadId] === runId && st.threads.some((t) => t.id === threadId);
    };

    const flushPendingDeltas = () => {
      if (streamDeltaRafId !== null && typeof cancelAnimationFrame !== "undefined") {
        cancelAnimationFrame(streamDeltaRafId);
        streamDeltaRafId = null;
      }
      if (pendingStreamDeltas.size === 0) return;
      const batch = Array.from(pendingStreamDeltas.values());
      pendingStreamDeltas.clear();
      const nowMs = Date.now();
      set((s) => ({
        threads: s.threads.map((t) => {
          const matching = batch.filter(
            (b) => b.threadId === t.id && s.activeRunIdsByThread[t.id] === b.runId
          );
          if (matching.length === 0) return t;
          return {
            ...t,
            messages: t.messages.map((m) => {
              const chunk = matching.find((b) => b.messageId === m.id);
              if (!chunk) return m;
              return applyStreamOpsToMessage(m, chunk.ops, nowMs);
            }),
          };
        }),
      }));
    };

    if (ev.kind === "reasoningDelta" || ev.kind === "textDelta") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const key = `${ev.runId}\u0000${ev.threadId}\u0000${ev.messageId}`;
      const existing = pendingStreamDeltas.get(key) ?? {
        runId: ev.runId,
        threadId: ev.threadId,
        messageId: ev.messageId,
        ops: [],
      };
      const opKind: StreamDeltaOp["kind"] = ev.kind === "textDelta" ? "text" : "reasoning";
      const lastOp = existing.ops[existing.ops.length - 1];
      if (lastOp && lastOp.kind === opKind) {
        lastOp.delta += ev.delta;
      } else {
        existing.ops.push({ kind: opKind, delta: ev.delta });
      }
      pendingStreamDeltas.set(key, existing);
      if (typeof requestAnimationFrame === "undefined") {
        flushPendingDeltas();
      } else if (streamDeltaRafId === null) {
        streamDeltaRafId = requestAnimationFrame(() => {
          streamDeltaRafId = null;
          flushPendingDeltas();
        });
      }
      return;
    }

    // Flush any queued text/reasoning chunks synchronously before structural turn/tool/completion events
    flushPendingDeltas();

    if (ev.kind === "textReplaced") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const nowMs = Date.now();
      set((s) => ({
        threads: s.threads.map((t) =>
          t.id === ev.threadId
            ? {
                ...t,
                messages: t.messages.map((m) =>
                  m.id === ev.messageId ? applyTextReplacedToMessage(m, ev.content, nowMs) : m
                ),
              }
            : t
        ),
      }));
      return;
    }

    if (ev.kind === "reasoningReset") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      set((s) => ({
        threads: s.threads.map((t) =>
          t.id === ev.threadId
            ? {
                ...t,
                messages: t.messages.map((m) =>
                  m.id === ev.messageId ? applyReasoningResetToMessage(m) : m
                ),
              }
            : t
        ),
      }));
      return;
    }

    if (ev.kind === "undrainedSteeringReturned") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const recovered = (ev.notes ?? []).map((n) => n.trim()).filter(Boolean).join("\n\n");
      if (recovered) {
        get().seedComposerDraft(recovered, ev.threadId);
        get().pushToast(
          "info",
          "Turn finished before your steering note could be applied — restored it to your composer draft."
        );
      }
      return;
    }

    if (ev.kind === "steeringApplied") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const preview = ev.notes.map((n) => n.replace(/\s+/g, " ").trim()).join(" · ");
      const nowMs = Date.now();
      const exId = `steer-${nowMs}-${Math.random().toString(36).slice(2, 7)}`;
      set((s) => ({
        threads: s.threads.map((t) =>
          t.id === ev.threadId
            ? {
                ...t,
                messages: t.messages.map((m) =>
                  m.id === ev.messageId
                    ? appendExchangeToMessageTimeline(
                        m,
                        {
                          kind: "exchange",
                          id: exId,
                          direction: "steering",
                          peerLabel: "Operator Steering",
                          topic: "steering",
                          title: preview.slice(0, 120) || "Mid-turn steering applied",
                          content: ev.notes.join("\n---\n"),
                          deliveredLive: true,
                          timestamp: nowHHMM(),
                        },
                        nowMs
                      )
                    : m
                ),
              }
            : t
        ),
        auditLogs: [
          {
            id: exId,
            timestamp: nowHHMM(),
            kind: "agent",
            verdict: "info",
            summary: `Operator steering applied (${ev.notes.length} note${ev.notes.length === 1 ? "" : "s"})`,
            detail: preview.slice(0, 140),
          },
          ...s.auditLogs.slice(0, 199),
        ],
      }));
      return;
    }

    if (ev.kind === "peerExchangeRecorded") {
      const stPeer = get();
      const belongs = Boolean(stPeer.workspaceRoot) && stPeer.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      const nowMs = Date.now();
      const dir: "sent" | "received" | "broadcast" =
        ev.direction === "sent" || ev.direction === "received" || ev.direction === "broadcast"
          ? ev.direction
          : "received";
      const baseExId =
        typeof ev.exchangeId === "string" && ev.exchangeId.trim()
          ? ev.exchangeId.trim()
          : `peer-${nowMs}-${Math.random().toString(36).slice(2, 7)}`;
      const exId = `${baseExId}-${dir}`;
      const peerThreadId =
        dir === "received" ? ev.fromThreadId : (ev.toThreadId ?? undefined);
      const peerLabel = dir === "received" ? ev.fromLabel : ev.toLabel;
      const shouldMirrorToIdleTarget =
        dir === "sent" &&
        !ev.isSubagentMirror &&
        Boolean(ev.toThreadId) &&
        ev.toThreadId !== ev.threadId &&
        !ev.deliveredLive;
      const shouldMirrorBroadcastToIdle =
        dir === "broadcast" && !ev.isSubagentMirror && !ev.toThreadId;
      const actorLabel =
        typeof ev.actorLabel === "string" && ev.actorLabel.trim() ? ev.actorLabel.trim() : undefined;
      let idleTargetToast: { threadId: string; targetTitle: string; fromLabel: string; title: string } | null = null;
      set((s) => {
        let agentActivity = withHarnessTabUnseen(s, "swarm", "gold");
        if (dir === "sent" && !ev.isSubagentMirror && ev.toThreadId && !ev.deliveredLive) {
          agentActivity = withThreadUnseen({ ...s, agentActivity }, ev.toThreadId, "gold");
          if (ev.toThreadId !== s.activeThreadId) {
            agentActivity = withRailUnseen({ ...s, agentActivity }, "workspaces", "gold");
            const tgt = s.threads.find((th) => th.id === ev.toThreadId);
            if (tgt) {
              idleTargetToast = {
                threadId: tgt.id,
                targetTitle: tgt.title,
                fromLabel: ev.fromLabel || "Peer",
                title: ev.title,
              };
            }
          }
        } else if (dir === "received" && ev.threadId !== s.activeThreadId) {
          agentActivity = withThreadUnseen({ ...s, agentActivity }, ev.threadId, "gold");
          agentActivity = withRailUnseen({ ...s, agentActivity }, "workspaces", "gold");
        }
        const nowStamp = nowHHMM();
        const nextThreads = s.threads.map((t) => {
          if (t.id === ev.threadId) {
            return {
              ...t,
              messages: t.messages.map((m) => {
                if (m.id !== ev.messageId) return m;
                const nextBlock = {
                  kind: "exchange" as const,
                  id: exId,
                  direction: dir,
                  peerThreadId,
                  peerLabel,
                  ...(actorLabel ? { actorLabel } : {}),
                  topic: ev.topic,
                  title: ev.title,
                  content: ev.content,
                  fileRefs: ev.fileRefs?.length ? ev.fileRefs : undefined,
                  deliveredLive: ev.deliveredLive,
                  timestamp: nowStamp,
                };
                const matchingIdx = m.timeline
                  ? m.timeline.findIndex(
                      (b) =>
                        b.kind === "exchange" &&
                        (b.id === `${baseExId}-sent` ||
                          b.id === `${baseExId}-received` ||
                          b.id === `${baseExId}-broadcast`)
                    )
                  : -1;
                if (matchingIdx >= 0) {
                  // Sub-agent mirror never duplicates an existing card; authoritative live
                  // parent receipt replaces an earlier mirrored card in-place cleanly.
                  if (ev.isSubagentMirror) {
                    return m;
                  }
                  const nextTimeline = [...(m.timeline ?? [])];
                  nextTimeline[matchingIdx] = nextBlock;
                  return { ...m, timeline: nextTimeline };
                }
                return appendExchangeToMessageTimeline(m, nextBlock, nowMs);
              }),
            };
          }
          const mirrorForDirect = shouldMirrorToIdleTarget && t.id === ev.toThreadId;
          const mirrorForBroadcast =
            shouldMirrorBroadcastToIdle &&
            t.id !== ev.fromThreadId &&
            t.id !== ev.threadId &&
            !t.parentThreadId &&
            (t.messages.length > 0 || Boolean(t.swarmId)) &&
            !s.activeRunIdsByThread[t.id];
          if (mirrorForDirect || mirrorForBroadcast) {
            if (mirrorForBroadcast && t.id !== s.activeThreadId) {
              agentActivity = withThreadUnseen({ ...s, agentActivity }, t.id, "gold");
              agentActivity = withRailUnseen({ ...s, agentActivity }, "workspaces", "gold");
            }
            const recvBlock = {
              kind: "exchange" as const,
              id: `${baseExId}-received`,
              direction: "received" as const,
              peerThreadId: ev.fromThreadId,
              peerLabel: ev.fromLabel,
              topic: ev.topic,
              title: ev.title,
              content: ev.content,
              fileRefs: ev.fileRefs?.length ? ev.fileRefs : undefined,
              deliveredLive: false,
              timestamp: nowStamp,
            };
            const msgs = [...t.messages];
            const last = msgs[msgs.length - 1];
            if (last && last.role === "assistant") {
              msgs[msgs.length - 1] = appendExchangeToMessageTimeline(last, recvBlock, nowMs);
            } else {
              msgs.push({
                id: generateClientId("peermsg"),
                role: "assistant",
                content: "",
                timestamp: nowStamp,
                timeline: [recvBlock],
              });
            }
            return { ...t, messages: msgs };
          }
          return t;
        });
        return {
          agentActivity,
          threads: nextThreads,
        };
      });
      if (idleTargetToast) {
        const toastTarget = idleTargetToast as {
          threadId: string;
          targetTitle: string;
          fromLabel: string;
          title: string;
        };
        get().pushToast(
          "info",
          `Handoff queued for "${toastTarget.targetTitle}" from ${toastTarget.fromLabel}: ${toastTarget.title.slice(0, 60)}`,
          {
            actionLabel: "Open",
            onAction: () => get().focusAgentStage({ threadId: toastTarget.threadId }),
            durationMs: 6500,
          }
        );
      }
      void get().persistToSqlite();
      return;
    }

    if (ev.kind === "peerExchangesDelivered") {
      if (!ownsRun(ev.runId, ev.threadId) || !Array.isArray(ev.exchangeIds) || ev.exchangeIds.length === 0) {
        return;
      }
      const idSet = new Set(ev.exchangeIds.map((id) => id.trim()).filter(Boolean));
      if (idSet.size === 0) return;
      const matchesDelivered = (blockId: string) => {
        if (idSet.has(blockId)) return true;
        for (const base of idSet) {
          if (
            blockId === `${base}-received` ||
            blockId === `${base}-sent` ||
            blockId === `${base}-broadcast`
          ) {
            return true;
          }
        }
        return false;
      };
      let changedAny = false;
      set((s) => {
        const nextThreads = s.threads.map((t) => {
          let threadChanged = false;
          const nextMsgs = t.messages.map((m) => {
            if (!m.timeline || m.timeline.length === 0) return m;
            let msgChanged = false;
            const nextTl = m.timeline.map((b) => {
              if (b.kind === "exchange" && b.deliveredLive === false && matchesDelivered(b.id)) {
                msgChanged = true;
                return { ...b, deliveredLive: true };
              }
              return b;
            });
            if (!msgChanged) return m;
            threadChanged = true;
            return { ...m, timeline: nextTl };
          });
          if (!threadChanged) return t;
          changedAny = true;
          return { ...t, messages: nextMsgs };
        });
        return changedAny ? { threads: nextThreads } : {};
      });
      if (changedAny) {
        void get().persistToSqlite();
      }
      return;
    }

    if (ev.kind === "subagentSpawned") {
      if (!ownsRun(ev.parentRunId, ev.parentThreadId)) return;
      set((s) => {
        const parent = s.threads.find((t) => t.id === ev.parentThreadId);
        if (!parent) return {};
        const subProvider = ev.providerId as ProviderId;
        const subPreset = PROVIDER_PRESETS.find((p) => p.id === subProvider);
        const providerChanged = subProvider !== parent.config.provider;
        const liveMeta = (s.remoteModelsByProvider[subProvider] ?? []).find(
          (m) => m.id === ev.modelId
        );
        const subWireFormat =
          (ev.wireFormat as AgentConfig["wireFormat"] | undefined) ??
          (providerChanged && subPreset
            ? subPreset.wireFormat
            : subPreset && !subPreset.supportedWireFormats.includes(parent.config.wireFormat)
              ? subPreset.wireFormat
              : parent.config.wireFormat);
        const subEffort =
          (ev.reasoningEffort as AgentConfig["reasoningEffort"] | undefined) ??
          parent.config.reasoningEffort;
        const modelChanged = providerChanged || ev.modelId !== parent.config.modelId;
        const subCfg: AgentConfig = {
          ...parent.config,
          provider: subProvider,
          wireFormat: subWireFormat,
          reasoningEffort: subEffort,
          modelId: ev.modelId,
          customModelOverride: "",
          orchestrationMode: "direct",
          ...(modelChanged
            ? {
                chatTemplateKwargsJson: "",
                thinkingTokenBudget: null,
                temperature: null,
                topP: null,
                topK: null,
              }
            : {}),
        };
        const subUserMsg: AgentMessage = {
          id: `${ev.subMessageId}-u`,
          role: "user",
          timestamp: nowHHMM(),
          content: ev.objective,
        };
        const subAsstMsg: AgentMessage = {
          id: ev.subMessageId,
          role: "assistant",
          timestamp: nowHHMM(),
          providerUsed: subProvider,
          modelUsed: ev.modelId,
          reasoningEffortUsed: subCfg.reasoningEffort,
          reasoningTrace: "",
          content: "",
          toolCalls: [],
        };
        const subThread: AgentThread = {
          id: ev.subThreadId,
          title: ev.title || `Sub-Agent (${ev.modelId})`,
          createdAt: new Date().toISOString(),
          parentThreadId: ev.parentThreadId,
          parentToolCallId: ev.parentToolCallId,
          swarmId: parent.swarmId,
          subagentStatus: "running",
          subagentReadOnly: Boolean(ev.readOnly),
          subagentDepth: (parent.subagentDepth ?? (parent.parentThreadId ? 1 : 0)) + 1,
          config: subCfg,
          messages: [subUserMsg, subAsstMsg],
          contextTokens: 0,
          maxContextTokens: liveMeta?.contextLength || parent.maxContextTokens || 131072,
          maxOutputTokens: liveMeta?.maxOutputTokens || parent.maxOutputTokens,
        };
        const withoutDup = s.threads.filter((t) => t.id !== ev.subThreadId);
        const updatedThreads = withoutDup.map((t) => {
          if (t.id !== ev.parentThreadId) return t;
          return {
            ...t,
            messages: t.messages.map((m) => {
              if (!m.toolCalls?.some((tc) => tc.id === ev.parentToolCallId)) return m;
              return {
                ...m,
                toolCalls: m.toolCalls.map((tc) =>
                  tc.id === ev.parentToolCallId
                    ? {
                        ...tc,
                        summary: ev.title,
                        subThreadId: ev.subThreadId,
                        subModelId: ev.modelId,
                        subRunId: ev.subRunId,
                        requestedModelId: ev.requestedModelId ?? undefined,
                        fallbackReason: ev.fallbackReason ?? undefined,
                      }
                    : tc
                ),
              };
            }),
          };
        });
        return {
          ...withThreadRun(s, ev.subThreadId, ev.subRunId),
          threads: [...updatedThreads, subThread],
          agentActivity: withRailUnseen(s, "workspaces", "gold"),
        };
      });
      if (ev.fallbackReason) {
        get().pushToast(
          "warning",
          `Sub-agent model fallback (${ev.requestedModelId ?? "requested"} → ${ev.modelId}): ${ev.fallbackReason}`
        );
      }
      return;
    }

    if (ev.kind === "turnStarted") {
      if (!ownsRun(ev.runId, ev.threadId)) {
        recordFinishedRun(ev.runId);
        ipc.cancelAgentTurn(ev.runId).catch(() => {});
        return;
      }
      const msg: AgentMessage = {
        id: ev.messageId,
        role: "assistant",
        timestamp: nowHHMM(),
        providerUsed: ev.providerId as AgentMessage["providerUsed"],
        modelUsed: ev.modelId,
        reasoningEffortUsed: ev.reasoningEffort as AgentMessage["reasoningEffortUsed"],
        reasoningTrace: "",
        content: "",
        toolCalls: [],
      };
      set((s) => ({
        ...withThreadRun(s, ev.threadId, ev.runId),
        threads: s.threads.map((t) =>
          t.id === ev.threadId ? { ...t, messages: [...t.messages, msg] } : t
        ),
      }));
      return;
    }

    if (ev.kind === "toolStarted") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const nowMs = Date.now();
      const probeKey = runtimeProbeKeyForTool(ev.toolName);
      set((s) => {
        let nextActivity = s.agentActivity;
        if (probeKey) {
          nextActivity = {
            ...nextActivity,
            activeRuntimeProbes: {
              ...nextActivity.activeRuntimeProbes,
              [probeKey]: nextActivity.activeRuntimeProbes[probeKey] + 1,
            },
          };
        }
        return {
          agentActivity: nextActivity,
          threads: s.threads.map((t) =>
            t.id === ev.threadId
              ? {
                  ...t,
                  messages: t.messages.map((m) =>
                    m.id === ev.messageId
                      ? appendToolToMessageTimeline(
                          {
                            ...m,
                            toolCalls: [
                              ...(m.toolCalls ?? []),
                              {
                                id: ev.toolCallId,
                                toolName: ev.toolName,
                                summary: ev.summary,
                                status: "running",
                                ...(ev.argsPreview ? { argsPreview: ev.argsPreview } : {}),
                              },
                            ],
                          },
                          ev.toolCallId,
                          nowMs
                        )
                      : m
                  ),
                }
              : t
          ),
        };
      });
      return;
    }

    if (ev.kind === "toolApprovalRequired") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const targetThread = get().threads.find((t) => t.id === ev.threadId);
      const threadLabel = targetThread?.title ? ` (${targetThread.title})` : "";
      notifyDesktopIfUnfocused(
        get().settings.desktopNotificationsEnabled,
        `Approval Required · ${ev.toolName}`,
        `${ev.summary}${threadLabel}`
      );
      set((s) => {
        const isActiveThread = s.activeThreadId === ev.threadId;
        const stageVisible =
          isActiveThread && (s.shellMode === "harness" ? !s.harnessPeekOpen : s.rightOpen);
        let nextActivity = s.agentActivity;
        if (isActiveThread) {
          nextActivity = withHarnessTabUnseen(s, "trajectory", "high");
        }
        if (!stageVisible) {
          nextActivity = withThreadUnseen({ ...s, agentActivity: nextActivity }, ev.threadId, "high");
          nextActivity = withRailUnseen({ ...s, agentActivity: nextActivity }, "workspaces", "high");
        }
        return {
          agentActivity: nextActivity,
          threads: s.threads.map((t) =>
            t.id === ev.threadId
              ? {
                  ...t,
                  messages: t.messages.map((m) => {
                    if (m.id !== ev.messageId) return m;
                    const existingCalls = m.toolCalls ?? [];
                    const hasCard = existingCalls.some((tc) => tc.id === ev.toolCallId);
                    if (hasCard) {
                      return {
                        ...m,
                        toolCalls: existingCalls.map((tc) =>
                          tc.id === ev.toolCallId
                            ? {
                                ...tc,
                                status: "awaiting-approval" as const,
                                summary: ev.summary,
                                approvalId: ev.approvalId,
                                argsPreview: ev.argsPreview,
                              }
                            : tc
                        ),
                      };
                    }
                    return appendToolToMessageTimeline(
                      {
                        ...m,
                        toolCalls: [
                          ...existingCalls,
                          {
                            id: ev.toolCallId,
                            toolName: ev.toolName,
                            summary: ev.summary,
                            status: "awaiting-approval" as const,
                            approvalId: ev.approvalId,
                            argsPreview: ev.argsPreview,
                          },
                        ],
                      },
                      ev.toolCallId,
                      Date.now()
                    );
                  }),
                }
              : t
          ),
        };
      });
      get().pushToast(
        "warning",
        `Approval required: ${ev.toolName}${threadLabel}`,
        {
          durationMs: 12_000,
          actionLabel: "Review",
          onAction: () => {
            get().focusAgentStage({ threadId: ev.threadId, scrollToToolCallId: ev.toolCallId });
          },
        }
      );
      get().announce(`Approval required before running ${ev.toolName}${threadLabel}`, "essential");
      return;
    }

    if (ev.kind === "toolCompleted") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const probeKey = runtimeProbeKeyForTool(ev.toolName);
      set((s) => {
        let nextActivity = s.agentActivity;
        if (probeKey) {
          nextActivity = {
            ...nextActivity,
            activeRuntimeProbes: {
              ...nextActivity.activeRuntimeProbes,
              [probeKey]: Math.max(0, nextActivity.activeRuntimeProbes[probeKey] - 1),
            },
          };
        }
        if (ev.status === "blocked") {
          nextActivity = withDrawerUnseen({ ...s, agentActivity: nextActivity }, "audit-log", "high");
        } else if (ev.status === "error") {
          nextActivity = withDrawerUnseen({ ...s, agentActivity: nextActivity }, "tool-runs", "high");
        }
        if (ev.checkpointId || (ev.status === "success" && MUTATING_FILE_TOOLS.has(ev.toolName))) {
          nextActivity = withRailUnseen({ ...s, agentActivity: nextActivity }, "explorer", "gold");
          nextActivity = withRailUnseen({ ...s, agentActivity: nextActivity }, "git", "gold");
          nextActivity = withHarnessTabUnseen({ ...s, agentActivity: nextActivity }, "changes", "gold");
          if (ev.filePath) {
            const matchedTab = s.openTabs.find(
              (t) =>
                (t.kind === "editor" || t.kind === "image") &&
                t.filePath &&
                pathsEqualCrossPlatform(t.filePath, ev.filePath!)
            );
            if (matchedTab) {
              nextActivity = withTouchedTab({ ...s, agentActivity: nextActivity }, matchedTab.id, ev.toolName);
            }
          }
        }
        if (ev.status === "success" && ev.toolName === "headless_browser" && ev.filePath) {
          nextActivity = withHarnessTabUnseen({ ...s, agentActivity: nextActivity }, "changes", "gold");
        }
        if (ev.status === "success" && ev.toolName === "agent_memory" && /^(saved|deleted)/i.test(ev.summary)) {
          nextActivity = withHarnessTabUnseen({ ...s, agentActivity: nextActivity }, "plan", "gold");
        }
        if (ev.status === "success" && ev.toolName === "audit_surface_radar") {
          nextActivity = withRailUnseen({ ...s, agentActivity: nextActivity }, "scanners", "gold");
        }
        return {
          agentActivity: nextActivity,
          auditLogs: [
            {
              id: `tool-${Date.now()}-${Math.random()}`,
              timestamp: nowHHMM(),
              kind: "tool",
              verdict: ev.status === "blocked" ? "blocked" : "allowed",
              summary: `${ev.toolName}: ${ev.summary}`,
              detail: `${ev.scopeStatus} · ${ev.durationMs}ms`,
            },
            ...s.auditLogs.slice(0, 199),
          ],
          threads: s.threads.map((t) =>
            t.id === ev.threadId
              ? {
                  ...t,
                  messages: t.messages.map((m) =>
                    m.id === ev.messageId
                      ? {
                          ...m,
                          toolCalls: (m.toolCalls ?? []).map((tc) =>
                            tc.id === ev.toolCallId
                              ? {
                                  ...tc,
                                  status: ev.status,
                                  approvalId: undefined,
                                  scopeStatus: ev.scopeStatus,
                                  summary: ev.summary,
                                  outputPreview: ev.outputPreview,
                                  outputTruncated: ev.outputTruncated === true ? true : undefined,
                                  outputTotalChars:
                                    typeof ev.outputTotalChars === "number"
                                      ? ev.outputTotalChars
                                      : undefined,
                                  durationMs: ev.durationMs,
                                  checkpointId: ev.checkpointId ?? undefined,
                                  filePath: ev.filePath ?? undefined,
                                }
                              : tc
                          ),
                        }
                      : m
                  ),
                }
              : t
          ),
        };
      });
      if (ev.checkpointId) {
        get().refreshCheckpoints();
        get().bumpExplorerRefresh();
      }
      if (ev.status === "success" && ev.toolName === "fs_create_dir") {
        get().bumpExplorerRefresh();
      } else if (ev.filePath && ev.status === "success" && MUTATING_FILE_TOOLS.has(ev.toolName)) {
        const logicalFilePath = normalizeWorkspaceFilePath(get(), ev.filePath);
        get().bumpExplorerRefresh();
        if (ev.toolName === "fs_delete_file") {
          get().closeTabsUnderPath(logicalFilePath, true, { preserveDirty: true });
          if (MANIFEST_BASENAME_RE.test(pathBasename(logicalFilePath))) {
            void get().refreshWorkspaceSbom();
          }
        } else {
          if (ev.toolName === "fs_move_file") {
            const curMoveSt = get();
            const wsRoot = curMoveSt.workspaceRoot;
            if (wsRoot) {
              const resolvedFrom = extractAgentMoveSourcePath(
                wsRoot,
                logicalFilePath,
                ev.outputPreview,
                ev.summary,
                curMoveSt.canonicalWorkspaceRoot,
                curMoveSt.mountedFolders
              );
              if (resolvedFrom) {
                get().renameOpenFileTab(
                  normalizeWorkspaceFilePath(get(), resolvedFrom),
                  logicalFilePath,
                  true
                );
              }
            }
          }
          void get().reloadOpenTabFromDisk(logicalFilePath);
          void get().refreshFileSastDiagnostics(logicalFilePath);
          if (MANIFEST_BASENAME_RE.test(pathBasename(logicalFilePath))) {
            void get().refreshWorkspaceSbom();
          }
        }
      }
      if (ev.toolName.startsWith("bg_process_")) {
        void get().refreshBgProcesses();
        get().bumpBgLogRefresh();
      }
      if (ev.status === "success" && ev.toolName === "agent_memory" && /^(saved|deleted)/i.test(ev.summary)) {
        void get().refreshWorkspaceMemories();
      }
      if (
        ev.status === "success" &&
        ev.toolName === "agent_blackboard" &&
        /^cleared/i.test(ev.summary)
      ) {
        void get().refreshBlackboard();
      }
      if (
        ev.status === "success" &&
        (ev.toolName === "http_role_session" ||
          ev.toolName === "http_send_request" ||
          ev.toolName === "http_fuzz_batch")
      ) {
        get().bumpRoleSessionsRefresh();
      }
      if (ev.toolName === "spawn_subagent_task") {
        void get().refreshBlackboard();
      }
      if (ev.toolName === "proxy_pool") {
        void get().refreshProxyPool();
      }
      if (
        (ev.toolName === "http_send_request" ||
          ev.toolName === "http_security_audit" ||
          ev.toolName === "http_fuzz_batch" ||
          ev.toolName === "web3_rpc_call" ||
          ev.toolName === "headless_browser") &&
        get().proxyPoolSnapshot &&
        get().proxyPoolSnapshot!.strategy !== "off"
      ) {
        void get().refreshProxyPool();
      }
      if (ev.status === "success" && ev.toolName === "headless_browser") {
        get().bumpExplorerRefresh();
        if (ev.filePath) {
          void get().reloadOpenTabFromDisk(ev.filePath);
        }
      }
      if (
        ev.status !== "blocked" &&
        (ev.toolName === "sandbox_exec" || ev.toolName === "pty_exec" || ev.toolName.startsWith("mcp__"))
      ) {
        get().bumpExplorerRefresh();
        void get().refreshGitSummary();
        get().bumpGitRefresh();
      }
      if (ev.status === "success" && MUTATING_FILE_TOOLS.has(ev.toolName)) {
        void get().refreshGitSummary();
        get().bumpGitRefresh();
      }
      return;
    }

    if (ev.kind === "contextCompacted") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const beforeK = Math.max(1, Math.round(ev.beforeTokens / 1000));
      const afterK = Math.max(1, Math.round(ev.afterTokens / 1000));
      const notice = `Auto-compacted ${beforeK}k → ${afterK}k tok (${ev.messagesCompressed} compressed)`;
      const nowMs = Date.now();
      const nowStamp = nowHHMM();
      set((s) => ({
        auditLogs: [
          {
            id: `compact-${nowMs}-${Math.random()}`,
            timestamp: nowStamp,
            kind: "agent",
            verdict: "allowed",
            summary: notice,
            detail: ev.strategy,
          },
          ...s.auditLogs.slice(0, 199),
        ],
        threads: s.threads.map((t) =>
          t.id === ev.threadId
            ? {
                ...t,
                contextTokens: ev.afterTokens,
                compactionCount: (t.compactionCount ?? 0) + 1,
                lastCompactionNotice: notice,
                messages: t.messages.map((m) =>
                  m.id === ev.messageId
                    ? appendExchangeToMessageTimeline(
                        m,
                        {
                          kind: "exchange",
                          id: `compact-${nowMs}-${Math.random().toString(36).slice(2, 6)}`,
                          direction: "steering",
                          peerLabel: "Context Compactor",
                          topic: "compaction",
                          title: notice,
                          content: `Strategy: ${ev.strategy}. Older tool outputs and messages were compressed in-place so this autonomous run continues cleanly within the model context window.`,
                          deliveredLive: true,
                          timestamp: nowStamp,
                        },
                        nowMs
                      )
                    : m
                ),
              }
            : t
        ),
      }));
      return;
    }

    if (ev.kind === "blackboardUpdated") {
      const stCheck = get();
      const belongs = Boolean(stCheck.workspaceRoot) && stCheck.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      const incoming = ev.entry;
      if (incoming && typeof incoming.id === "string") {
        blackboardSeq += 1;
        set((s) => {
          const exists = s.blackboardEntries.some((b) => b.id === incoming.id);
          const next = exists
            ? s.blackboardEntries.map((b) => (b.id === incoming.id ? incoming : b))
            : [...s.blackboardEntries, incoming].slice(-120);
          let agentActivity = withHarnessTabUnseen(s, "swarm", "gold");
          agentActivity = withTouchedTab({ ...s, agentActivity }, "special:graph", "agent_blackboard");
          return { blackboardEntries: next, agentActivity };
        });
      }
      return;
    }

    if (ev.kind === "httpExchangeRecorded") {
      const stCheck = get();
      const belongs = Boolean(stCheck.workspaceRoot) && stCheck.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      if (ev.record && typeof ev.record.id === "string") {
        const stampedRecord: HttpRecord = ev.record.workspaceRoot
          ? ev.record
          : { ...ev.record, workspaceRoot: stCheck.workspaceRoot || null };
        get().addCapturedHttpRecord(stampedRecord);
        set((s) => {
          let agentActivity = withRailUnseen(s, "http", "ok");
          agentActivity = withDrawerUnseen({ ...s, agentActivity }, "proxy-stream", "ok");
          agentActivity = withHarnessTabUnseen({ ...s, agentActivity }, "changes", "ok");
          return { agentActivity };
        });
      }
      return;
    }

    if (ev.kind === "sastDiagnosticsUpdated") {
      const stCheck = get();
      const belongs = Boolean(stCheck.workspaceRoot) && stCheck.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      const incoming = Array.isArray(ev.diagnostics) ? ev.diagnostics : [];
      const scannedScope = typeof ev.scannedPath === "string" && ev.scannedPath.trim() ? ev.scannedPath.trim() : null;
      set((s) => {
        const pathMatchesScope = (fp: string, scope: string) => {
          const normFp = stripWindowsVerbatimPrefix(fp).replace(/\\/g, "/").replace(/\/+$/, "");
          const normSc = stripWindowsVerbatimPrefix(scope).replace(/\\/g, "/").replace(/\/+$/, "");
          return (
            pathsEqualCrossPlatform(normFp, normSc) ||
            normFp.toLowerCase().startsWith(`${normSc.toLowerCase()}/`)
          );
        };
        const rawNext = ev.replaceSource
          ? scannedScope
            ? [
                ...s.sastDiagnostics.filter(
                  (d) => d.scanner !== ev.source || !pathMatchesScope(d.filePath, scannedScope)
                ),
                ...incoming,
              ]
            : [...s.sastDiagnostics.filter((d) => d.scanner !== ev.source), ...incoming]
          : [
              ...s.sastDiagnostics.filter(
                (d) =>
                  d.scanner !== ev.source ||
                  !incoming.some((n) => n.filePath === d.filePath && n.ruleId === d.ruleId && n.lineNumber === d.lineNumber)
              ),
              ...incoming,
            ];
        const nextDiags = rawNext.length > 2000 ? rawNext.slice(0, 2000) : rawNext;
        const hasSevere = incoming.some((d) => d.severity === "critical" || d.severity === "high");
        const tone: AgentActivityTone = hasSevere ? "high" : "gold";
        let agentActivity = withRailUnseen(s, "scanners", tone);
        agentActivity = withDrawerUnseen({ ...s, agentActivity }, "problems", tone);
        agentActivity = withHarnessTabUnseen({ ...s, agentActivity }, "changes", tone);
        agentActivity = withTouchedTab({ ...s, agentActivity }, "special:telemetry", ev.source);
        return { sastDiagnostics: nextDiags, sastLastScannedAt: Date.now(), agentActivity };
      });
      return;
    }

    if (ev.kind === "proxyPoolUpdated") {
      const stPool = get();
      const belongs = Boolean(stPool.workspaceRoot) && stPool.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      if (ev.snapshot) {
        set({ proxyPoolSnapshot: ev.snapshot });
      } else {
        void get().refreshProxyPool();
      }
      return;
    }

    if (ev.kind === "sbomUpdated") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      set((s) => ({
        sbomInventory: ev.inventory,
        agentActivity: withTouchedTab(s, "special:telemetry", "workspace_sbom"),
      }));
      return;
    }

    if (ev.kind === "bgProcessChanged") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      set((s) => {
        let agentActivity = withDrawerUnseen(s, "processes", ev.status === "running" ? "ok" : "gold");
        agentActivity = withHarnessTabUnseen({ ...s, agentActivity }, "changes", "gold");
        return {
          bgLogRefreshNonce: s.bgLogRefreshNonce + 1,
          agentActivity,
        };
      });
      void get().refreshBgProcesses();
      return;
    }

    if (ev.kind === "scannerRowsRecorded") {
      const stCheck = get();
      const belongs = Boolean(stCheck.workspaceRoot) && stCheck.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      const incoming = Array.isArray(ev.rows) ? ev.rows : [];
      if (incoming.length > 0) {
        const hasSevere = incoming.some((r) => r.severity === "critical" || r.severity === "high");
        set((s) => {
          const tone: AgentActivityTone = hasSevere ? "high" : "gold";
          let agentActivity = withRailUnseen(s, "scanners", tone);
          agentActivity = withDrawerUnseen({ ...s, agentActivity }, "tool-runs", tone);
          agentActivity = withHarnessTabUnseen({ ...s, agentActivity }, "changes", tone);
          return {
            scannerRows: [...incoming, ...s.scannerRows].slice(0, 600),
            agentActivity,
          };
        });
        if (hasSevere && ev.scanner) {
          get().announce(`${ev.scanner} reported ${incoming.length} finding row(s)`, "essential");
        }
      }
      return;
    }

    if (ev.kind === "proxyStateChanged") {
      const stProxy = get();
      const belongs = Boolean(stProxy.workspaceRoot) && stProxy.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      let nextSettingsToPersist: AppSettings | null = null;
      set((s) => {
        const nextInsecure =
          typeof ev.allowInsecureTls === "boolean" ? ev.allowInsecureTls : s.proxyAllowInsecureTls;
        const settingsChanged =
          s.settings.proxyMitmEnabled !== ev.mitmEnabled ||
          (typeof ev.allowInsecureTls === "boolean" &&
            s.settings.proxyAllowInsecureTls !== ev.allowInsecureTls);
        const nextSettings = !settingsChanged
          ? s.settings
          : sanitizeAppSettings(
              {
                ...s.settings,
                proxyMitmEnabled: ev.mitmEnabled,
                ...(typeof ev.allowInsecureTls === "boolean"
                  ? { proxyAllowInsecureTls: ev.allowInsecureTls }
                  : {}),
              },
              s.settings
            );
        if (nextSettings !== s.settings) {
          nextSettingsToPersist = nextSettings;
        }
        return {
          proxyRunning: ev.running,
          activeProxyAddr: ev.bindAddr,
          proxyMitmEnabled: ev.mitmEnabled,
          proxyAllowInsecureTls: nextInsecure,
          proxyIntercepting: ev.interceptEnabled,
          settings: nextSettings,
          ...(!ev.running || !ev.interceptEnabled ? { interceptQueue: [] } : {}),
          agentActivity: withRailUnseen(s, "http", ev.running ? "ok" : "gold"),
        };
      });
      if (nextSettingsToPersist) {
        try {
          localStorage.setItem(SETTINGS_KEY, JSON.stringify(nextSettingsToPersist));
        } catch {
          get().pushToast(
            "warning",
            "Browser storage quota reached — proxy setting update could not be persisted locally."
          );
        }
      }
      void get().refreshSandboxBrowserStatus();
      if (ev.running && ev.interceptEnabled) {
        const proxyEpoch = workspaceLifecycleSeq;
        const reqSeq = ++interceptRefreshSeq;
        void ipc
          .listPendingIntercepts()
          .then((items) => {
            if (
              interceptRefreshSeq === reqSeq &&
              workspaceLifecycleSeq === proxyEpoch &&
              get().proxyRunning &&
              get().proxyIntercepting
            ) {
              set({ interceptQueue: items });
            }
          })
          .catch(() => {});
      } else {
        interceptRefreshSeq += 1;
      }
      return;
    }

    if (ev.kind === "scopeRulesUpdated") {
      const stCheck = get();
      const belongs = Boolean(stCheck.workspaceRoot) && stCheck.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongs;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongs) && !inGrace) return;
      const cleanRules = sanitizeScopeRules(ev.rules) ?? [];
      scopeRulesSeq += 1;
      set((s) => {
        let agentActivity = withRailUnseen(s, "engagement", "gold");
        agentActivity = withHarnessTabUnseen({ ...s, agentActivity }, "swarm", "gold");
        return {
          scopeRules: cleanRules,
          agentActivity,
        };
      });
      // Do NOT echo updateProxyScopeRules back to Rust here: Rust already updated
      // AgentRunRegistry and ProxyManager atomically before emitting ScopeRulesUpdated.
      void get().persistToSqlite();
      return;
    }

    if (ev.kind === "workbenchControlRequested") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const p = ev.payload ?? {};
      switch (ev.action) {
        case "set_shell_mode": {
          const mode = p.mode === "ide" ? "ide" : p.mode === "harness" ? "harness" : null;
          if (mode) get().setShellMode(mode);
          break;
        }
        case "open_view": {
          const view = typeof p.view === "string" ? p.view : "";
          if (view === "settings") {
            const sec = typeof p.settingsSection === "string" ? p.settingsSection : "providers";
            get().openSettingsAtSection(sec);
          } else if (view === "repeater") {
            get().openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
              subtitle: "Proxy, Intercept & HTTP Replay",
            });
          } else if (view === "graph" || view === "swarm") {
            if (get().shellMode === "harness" && view === "swarm") {
              get().focusHarnessInspectorTab("swarm");
            } else {
              get().openSpecialTab("graph", "special:graph", "Agent Swarm & DAG");
            }
          } else if (view === "telemetry") {
            get().openSpecialTab("telemetry", "special:telemetry", "Telemetry Hub");
          } else if (view === "processes" && get().shellMode === "harness") {
            get().focusHarnessInspectorTab("changes");
            void get().refreshBgProcesses();
          } else if (view === "workspaces" && get().shellMode === "harness") {
            set({ leftOpen: true });
          } else if (view === "engagement" && get().shellMode === "harness") {
            get().focusHarnessInspectorTab("swarm");
          } else if (view === "proxy" && get().shellMode === "harness") {
            get().openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
              subtitle: "Proxy, Intercept & HTTP Replay",
            });
          } else if (
            view === "terminal" ||
            view === "proxy" ||
            view === "processes" ||
            view === "problems" ||
            view === "tool-runs" ||
            view === "audit-log"
          ) {
            const tab: BottomTabId =
              view === "proxy" ? "proxy-stream" : (view as BottomTabId);
            get().setActiveBottomTab(tab);
          } else if (
            view === "explorer" ||
            view === "search" ||
            view === "git" ||
            view === "engagement" ||
            view === "http" ||
            view === "scanners" ||
            view === "workspaces"
          ) {
            get().setActiveView(view as ActivityViewId);
          }
          break;
        }
        case "open_file": {
          const filePath = typeof p.path === "string" ? p.path : "";
          const line = typeof p.line === "number" && Number.isFinite(p.line) ? Math.max(1, Math.round(p.line)) : 1;
          if (filePath) {
            void get().openFileAtLine(filePath, line);
          }
          break;
        }
        case "mount_folder": {
          const mountedPath = typeof p.path === "string" ? p.path.trim() : "";
          const modeLabel = p.writable ? "read-write" : "read-only";
          workspaceFileIndexCache = null;
          void get().refreshMountedFolders().then(() => {
            get().bumpExplorerRefresh();
          });
          if (mountedPath) {
            const base = mountedPath.split(/[\\/]/).filter(Boolean).pop() || mountedPath;
            get().pushToast("info", `Mounted external folder "${base}" (${modeLabel}) for agent access.`);
          }
          break;
        }
        case "unmount_folder": {
          const removed = typeof p.removedCount === "number" ? p.removedCount : 0;
          workspaceFileIndexCache = null;
          void get().refreshMountedFolders().then(() => {
            get().bumpExplorerRefresh();
          });
          if (removed > 0) {
            get().pushToast("info", `Unmounted ${removed} external folder${removed === 1 ? "" : "s"}.`);
          }
          break;
        }
        case "load_repeater": {
          const url = typeof p.url === "string" ? p.url : "";
          const method = typeof p.method === "string" ? p.method : "GET";
          const headers = typeof p.headers === "string" ? p.headers : "";
          const body = typeof p.body === "string" ? p.body : "";
          const name = typeof p.name === "string" ? p.name.trim() : "";
          if (url) {
            const nextDraft = { method, url, headersText: headers, body };
            set((s) => {
              const curTab = s.repeaterTabs.find((t) => t.id === s.activeRepeaterTabId);
              const hasOperatorInput = Boolean(
                curTab && (curTab.url.trim().length > 0 || curTab.body.trim().length > 0)
              );
              if (hasOperatorInput && s.repeaterTabs.length < 12) {
                const seq = s.repeaterNextSeq;
                const newId = `rep-${seq}-${Date.now()}`;
                const newTab: RepeaterTabItem = {
                  id: newId,
                  label: name || `Req #${seq}`,
                  ...nextDraft,
                  response: null,
                };
                return {
                  repeaterDraft: nextDraft,
                  repeaterTabs: [...s.repeaterTabs, newTab],
                  activeRepeaterTabId: newId,
                  repeaterNextSeq: seq + 1,
                };
              }
              return {
                repeaterDraft: nextDraft,
                repeaterTabs: s.repeaterTabs.map((t) =>
                  t.id === s.activeRepeaterTabId
                    ? { ...t, ...nextDraft, label: name || t.label, response: null }
                    : t
                ),
              };
            });
            get().openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
              subtitle: name || `${method} ${url.slice(0, 48)}`,
            });
          }
          break;
        }
        case "set_engagement_name": {
          const name = typeof p.name === "string" ? p.name.trim() : "";
          if (name) {
            get().setEngagementName(name);
          }
          break;
        }
        case "update_setting": {
          const key = typeof p.key === "string" ? p.key : "";
          const val = p.value;
          // Rust already applied safety/proxy/policy changes live before emitting this event,
          // so update local state & persistence with skipBackendSync to prevent stale echo races.
          if (
            key === "sandbox_mode" &&
            (val === "none" || val === "macos-sandbox-exec" || val === "container")
          ) {
            get().updateSettings({ sandboxMode: val }, { skipBackendSync: true });
          } else if (key === "mandatory_scope_attestation" && typeof val === "boolean") {
            get().updateSettings({ mandatoryScopeAttestation: val }, { skipBackendSync: true });
          } else if (key === "max_agent_rps" && typeof val === "number" && Number.isFinite(val)) {
            get().updateSettings(
              { maxAgentRps: Math.max(1, Math.min(120, Math.round(val))) },
              { skipBackendSync: true }
            );
          } else if (key === "quarantine_target_data" && typeof val === "boolean") {
            get().updateSettings({ defaultQuarantineUntrusted: val }, { skipBackendSync: true });
            const curS = get();
            const rustUpdated = new Set<string>([
              ev.threadId,
              ...collectDescendantThreadIds(curS.threads, ev.threadId),
            ]);
            const anc = collectAncestorChainIds(curS.threads, ev.threadId);
            const rootTid = anc[anc.length - 1] ?? ev.threadId;
            const fam = new Set<string>([
              ...rustUpdated,
              ...anc,
              ...collectDescendantThreadIds(curS.threads, rootTid),
            ]);
            for (const sw of curS.swarmSessions) {
              if (anc.some((cid) => sw.coordinatorThreadId === cid || sw.lanes.some((l) => l.threadId === cid))) {
                for (const d of collectDescendantThreadIds(curS.threads, sw.coordinatorThreadId)) fam.add(d);
                for (const l of sw.lanes) {
                  for (const d of collectDescendantThreadIds(curS.threads, l.threadId)) fam.add(d);
                }
              }
            }
            set((s) => ({
              threads: s.threads.map((t) =>
                fam.has(t.id) ? { ...t, config: { ...t.config, quarantineTargetData: val } } : t
              ),
            }));
            for (const tid of fam) {
              if (!rustUpdated.has(tid)) {
                void ipc.updateLiveRuntimeSafety({ threadId: tid, quarantineTargetData: val }).catch(() => {});
              }
            }
            void get().persistToSqlite();
          } else if (key === "scrub_worker_env" && typeof val === "boolean") {
            get().updateSettings({ defaultScrubWorkerEnv: val }, { skipBackendSync: true });
            const curS = get();
            const rustUpdated = new Set<string>([
              ev.threadId,
              ...collectDescendantThreadIds(curS.threads, ev.threadId),
            ]);
            const anc = collectAncestorChainIds(curS.threads, ev.threadId);
            const rootTid = anc[anc.length - 1] ?? ev.threadId;
            const fam = new Set<string>([
              ...rustUpdated,
              ...anc,
              ...collectDescendantThreadIds(curS.threads, rootTid),
            ]);
            for (const sw of curS.swarmSessions) {
              if (anc.some((cid) => sw.coordinatorThreadId === cid || sw.lanes.some((l) => l.threadId === cid))) {
                for (const d of collectDescendantThreadIds(curS.threads, sw.coordinatorThreadId)) fam.add(d);
                for (const l of sw.lanes) {
                  for (const d of collectDescendantThreadIds(curS.threads, l.threadId)) fam.add(d);
                }
              }
            }
            set((s) => ({
              threads: s.threads.map((t) =>
                fam.has(t.id) ? { ...t, config: { ...t.config, scrubWorkerEnv: val } } : t
              ),
            }));
            for (const tid of fam) {
              if (!rustUpdated.has(tid)) {
                void ipc.updateLiveRuntimeSafety({ threadId: tid, scrubWorkerEnv: val }).catch(() => {});
              }
            }
            void get().persistToSqlite();
          } else if (key === "proxy_mitm" && typeof val === "boolean") {
            set({ proxyMitmEnabled: val });
            get().updateSettings({ proxyMitmEnabled: val }, { skipBackendSync: true });
          } else if (key === "proxy_intercept" && typeof val === "boolean") {
            set({ proxyIntercepting: val, ...(!val ? { interceptQueue: [] } : {}) });
            get().updateSettings({ proxyAutoIntercept: val }, { skipBackendSync: true });
          } else if (key === "proxy_allow_insecure_tls" && typeof val === "boolean") {
            set({ proxyAllowInsecureTls: val });
            get().updateSettings({ proxyAllowInsecureTls: val }, { skipBackendSync: true });
          } else if (
            key === "execution_policy" &&
            (val === "ask" || val === "auto-in-scope" || val === "full-auto-lab")
          ) {
            get().updateSettings({ defaultExecutionPolicy: val }, { skipBackendSync: true });
            const curS = get();
            const anc = collectAncestorChainIds(curS.threads, ev.threadId);
            const rootTid = anc[anc.length - 1] ?? ev.threadId;
            const affectedList = Array.isArray(p.affectedThreadIds)
              ? p.affectedThreadIds.filter((x): x is string => typeof x === "string")
              : [ev.threadId, ...collectDescendantThreadIds(curS.threads, ev.threadId)];
            const rustAffectedSet = new Set(affectedList);
            const affectedSet = new Set([
              ...rustAffectedSet,
              ...anc,
              ...collectDescendantThreadIds(curS.threads, rootTid),
            ]);
            for (const sw of curS.swarmSessions) {
              if (anc.some((cid) => sw.coordinatorThreadId === cid || sw.lanes.some((l) => l.threadId === cid))) {
                for (const d of collectDescendantThreadIds(curS.threads, sw.coordinatorThreadId)) affectedSet.add(d);
                for (const l of sw.lanes) {
                  for (const d of collectDescendantThreadIds(curS.threads, l.threadId)) affectedSet.add(d);
                }
              }
            }
            const resolvedSet = new Set(
              Array.isArray(p.resolvedApprovalIds)
                ? p.resolvedApprovalIds.filter((x): x is string => typeof x === "string")
                : []
            );
            set((s) => ({
              threads: s.threads.map((t) => {
                if (!affectedSet.has(t.id) && resolvedSet.size === 0) return t;
                return {
                  ...t,
                  ...(affectedSet.has(t.id) ? { config: { ...t.config, policy: val } } : {}),
                  ...(resolvedSet.size > 0
                    ? {
                        messages: t.messages.map((m) =>
                          m.toolCalls?.some(
                            (tc) =>
                              tc.status === "awaiting-approval" &&
                              tc.approvalId !== undefined &&
                              resolvedSet.has(tc.approvalId)
                          )
                            ? {
                                ...m,
                                toolCalls: m.toolCalls.map((tc) =>
                                  tc.status === "awaiting-approval" &&
                                  tc.approvalId !== undefined &&
                                  resolvedSet.has(tc.approvalId)
                                    ? { ...tc, status: "running" as const, approvalId: undefined }
                                    : tc
                                ),
                              }
                            : m
                        ),
                      }
                    : {}),
                };
              }),
            }));
            for (const tid of affectedSet) {
              if (!rustAffectedSet.has(tid)) {
                void ipc
                  .setThreadLivePolicy(tid, val)
                  .then((extraResolved) => {
                    if (!extraResolved || extraResolved.length === 0) return;
                    const extraSet = new Set(extraResolved);
                    set((s) => ({
                      threads: s.threads.map((t) => ({
                        ...t,
                        messages: t.messages.map((m) =>
                          m.toolCalls?.some(
                            (tc) =>
                              tc.status === "awaiting-approval" &&
                              tc.approvalId !== undefined &&
                              extraSet.has(tc.approvalId)
                          )
                            ? {
                                ...m,
                                toolCalls: m.toolCalls.map((tc) =>
                                  tc.status === "awaiting-approval" &&
                                  tc.approvalId !== undefined &&
                                  extraSet.has(tc.approvalId)
                                    ? { ...tc, status: "running" as const, approvalId: undefined }
                                    : tc
                                ),
                              }
                            : m
                        ),
                      })),
                    }));
                  })
                  .catch(() => {});
              }
            }
            void get().persistToSqlite();
          } else if (
            key === "orchestration_mode" &&
            (val === "direct" || val === "planner-workers")
          ) {
            // Keep thread-local orchestration mode without silently hijacking global defaultOrchestrationMode
            // and skip echoing back to Rust since Rust already updated live_thread_orchestration.
            get().updateThreadAgentConfig(
              ev.threadId,
              { orchestrationMode: val },
              { syncDefault: false, skipLiveOrchestrationSync: true }
            );
          }
          break;
        }
      }
      return;
    }

    if (ev.kind === "auditSurfaceRadarUpdated") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const validIds = new Set<string>(AUDIT_RADAR_CATEGORIES.map((c) => c.id));
      const safeBatches = (Array.isArray(ev.batches) ? ev.batches : [])
        .filter((b) => b && typeof b.categoryId === "string" && validIds.has(b.categoryId))
        .map((b) => ({
          categoryId: b.categoryId as AuditRadarCategoryId,
          matches: Array.isArray(b.matches) ? b.matches : [],
        }));
      set((s) => {
        const mergedByCat = new Map<AuditRadarCategoryId, (typeof safeBatches)[number]>();
        for (const existing of s.auditRadarBatches) {
          mergedByCat.set(existing.categoryId, existing);
        }
        for (const incoming of safeBatches) {
          mergedByCat.set(incoming.categoryId, incoming);
        }
        return {
          auditRadarBatches: Array.from(mergedByCat.values()),
          auditRadarHasScanned: true,
          agentActivity: withRailUnseen(s, "scanners", "gold"),
        };
      });
      return;
    }

    if (ev.kind === "retryScheduled") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const statusTag = typeof ev.httpStatus === "number" ? `HTTP ${ev.httpStatus} · ` : "";
      set((s) => ({
        threads: s.threads.map((t) =>
          t.id === ev.threadId
            ? {
                ...t,
                messages: t.messages.map((m) =>
                  m.id === ev.messageId
                    ? {
                        ...m,
                        retryNotice: `Retrying ${ev.attempt}/${ev.maxAttempts} (${statusTag}${ev.reason}, ${(ev.waitMs / 1000).toFixed(1)}s)…`,
                      }
                    : m
                ),
              }
            : t
        ),
      }));
      return;
    }

    if (ev.kind === "contextLimitExceeded") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      recordFinishedRun(ev.runId);
      const applyOverflowTerminalState = (
        restoreSnapshot?: { messages: AgentMessage[]; contextTokens: number }
      ) => {
        activeTurnRecoveryByThread.delete(ev.threadId);
        let overflowAutoSynth: string | null = null;
        let rescuedOverflowPrompt: string | null = null;
        const overflowEpoch = workspaceLifecycleSeq;
        set((s) => {
          const curRun = s.activeRunIdsByThread[ev.threadId];
          const clearRun = curRun === ev.runId;
          const nextSessions = s.swarmSessions.map((sess) => {
            if (sess.coordinatorThreadId === ev.threadId) {
              activeSynthesisRunIdBySwarm.delete(sess.id);
              if (sess.status === "synthesizing") {
                return { ...sess, status: "stopped" as const };
              }
            }
            if (!sess.lanes.some((l) => l.threadId === ev.threadId)) return sess;
            const nextLanes = sess.lanes.map((l) =>
              l.threadId === ev.threadId
                ? { ...l, status: "error" as const, lastError: ev.message, completedAt: new Date().toISOString() }
                : l
            );
            const allDone = nextLanes.every((l) => l.status === "completed" || l.status === "error");
            const anyCompleted = nextLanes.some((l) => l.status === "completed");
            if (!sess.budgetExceeded && sess.status === "running" && allDone && anyCompleted) {
              if (s.activeRunIdsByThread[sess.coordinatorThreadId]) {
                deferredAutoSynthSwarms.add(sess.id);
                return { ...sess, lanes: nextLanes, status: "stopped" as const };
              }
              overflowAutoSynth = sess.id;
              return { ...sess, lanes: nextLanes, status: "synthesizing" as const };
            }
            return {
              ...sess,
              lanes: nextLanes,
              status: allDone && !anyCompleted ? ("stopped" as const) : sess.status,
            };
          });
          const nextNodes = s.intentNodes.map((n) =>
            n.linkedThreadId === ev.threadId
              ? { ...n, status: "blocked" as const, detail: `Context limit: ${ev.message.slice(0, 220)}` }
              : n
          );
          const qCleared = clearThreadPromptQueue(
            s.queuedPromptsByThread,
            s.queuedPromptItemsByThread,
            ev.threadId
          );
          if (qCleared.rescued) {
            rescuedOverflowPrompt = qCleared.rescued;
          }
          const rescuedOverflowChips = mergeRescuedChipsForThread(
            s.attachedChipsByThread,
            s.activeThreadId,
            ev.threadId,
            qCleared.rescuedChips
          );
          const nowOverflowMs = Date.now();
          const remainingRuns = clearRun
            ? Object.keys(s.activeRunIdsByThread).filter((tid) => tid !== ev.threadId).length
            : Object.keys(s.activeRunIdsByThread).length;
          const targetThreadOverflow = s.threads.find((t) => t.id === ev.threadId);
          const nextProbesOverflow =
            remainingRuns === 0
              ? { sandbox: 0, browser: 0, proxyPool: 0, mcp: 0 }
              : decrementRuntimeProbesForAbortedTools(
                  s.agentActivity.activeRuntimeProbes,
                  targetThreadOverflow?.messages ?? [],
                  ev.messageId
                );
          return {
            ...(clearRun ? withThreadRun(s, ev.threadId, null) : {}),
            ...(rescuedOverflowChips ?? {}),
            queuedPromptsByThread: qCleared.queuedPromptsByThread,
            queuedPromptItemsByThread: qCleared.queuedPromptItemsByThread,
            swarmSessions: nextSessions,
            intentNodes: nextNodes,
            agentActivity: {
              ...s.agentActivity,
              activeRuntimeProbes: nextProbesOverflow,
            },
            threads: s.threads.map((t) => {
              if (t.id !== ev.threadId) return t;
              const baseMessages = restoreSnapshot ? restoreSnapshot.messages : t.messages;
              return {
                ...t,
                ...(t.parentThreadId ? { subagentStatus: "error" as const } : {}),
                contextTokens: restoreSnapshot ? restoreSnapshot.contextTokens : t.contextTokens,
                messages: cancelInFlightToolCalls(
                  baseMessages.map((m) => {
                    if (m.id !== ev.messageId) return m;
                    const notice = `**Context Limit Reached:** ${ev.message}\n\n*Run \`/compact\` or switch to a larger-context model to continue.*`;
                    const withNotice = applyStreamOpsToMessage(
                      { ...m, retryNotice: undefined },
                      [{ kind: "text", delta: m.content ? `\n\n${notice}` : notice }],
                      nowOverflowMs
                    );
                    return finalizeMessageTimeline(withNotice, nowOverflowMs);
                  }),
                  ev.messageId,
                  "Aborted due to context limit"
                ),
              };
            }),
          };
        });
        if (rescuedOverflowPrompt) {
          get().seedComposerDraft(rescuedOverflowPrompt, ev.threadId);
        }
        if (overflowAutoSynth) {
          const sid = overflowAutoSynth;
          setTimeout(() => {
            if (workspaceLifecycleSeq === overflowEpoch) {
              get().synthesizeSwarm(sid, { auto: true });
            }
          }, 150);
        }
        void syncPeerDirectoryToBackend(get());
      };

      const recovery = activeTurnRecoveryByThread.get(ev.threadId) ?? null;
      const curState = get();
      const targetThread = curState.threads.find((t) => t.id === ev.threadId);
      const failedMsg = targetThread?.messages.find((m) => m.id === ev.messageId);
      // Only auto-retry on round-0 failure (no streamed output or executed tool calls yet) to prevent replaying tools
      const isCleanRoundZeroFailure =
        !!failedMsg &&
        failedMsg.content.trim().length === 0 &&
        (!failedMsg.toolCalls || failedMsg.toolCalls.length === 0);
      // Require >=4 messages so stripping the failed assistant stub + user prompt leaves >=2 messages for compactActiveThread
      const canAutoRecover =
        !!recovery &&
        !curState.revertingCheckpoints &&
        recovery.workspaceRoot === curState.workspaceRoot &&
        recovery.threadId === ev.threadId &&
        !recovery.alreadyRetried &&
        isCleanRoundZeroFailure &&
        !!targetThread?.config.autoCompactEnabled &&
        (targetThread?.messages.length ?? 0) >= 4;

      if (canAutoRecover && recovery && targetThread) {
        const startRoot = curState.workspaceRoot;
        const startEpoch = workspaceLifecycleSeq;
        const startThreadCancelSeq = lifecycleCancelSeqByThread.get(ev.threadId) ?? 0;
        const preTrimSnapshot = {
          messages: [...targetThread.messages],
          contextTokens: targetThread.contextTokens,
        };
        activeTurnRecoveryByThread.set(ev.threadId, { ...recovery, alreadyRetried: true });
        set((s) => {
          const curRun = s.activeRunIdsByThread[ev.threadId];
          const clearRun = curRun === ev.runId;
          return {
            ...(clearRun ? withThreadRun(s, ev.threadId, null) : {}),
            threads: s.threads.map((t) => {
              if (t.id !== ev.threadId) return t;
              const withoutStub = t.messages.filter((m) => m.id !== ev.messageId);
              const last = withoutStub[withoutStub.length - 1];
              const trimmedMsgs =
                last && last.role === "user" && last.content === recovery.prompt
                  ? withoutStub.slice(0, -1)
                  : withoutStub;
              return { ...t, messages: trimmedMsgs };
            }),
          };
        });
        get().pushToast("info", "Model context window exceeded — auto-compacting older turns and retrying…");
        void get()
          .compactActiveThread({
            targetThreadId: ev.threadId,
            preserveRecentCount: 2,
            silent: true,
          })
          .then(async (ok) => {
            const stNow = get();
            if (stNow.workspaceRoot !== startRoot || workspaceLifecycleSeq !== startEpoch) {
              activeTurnRecoveryByThread.delete(ev.threadId);
              return;
            }
            if ((lifecycleCancelSeqByThread.get(ev.threadId) ?? 0) !== startThreadCancelSeq) {
              activeTurnRecoveryByThread.delete(ev.threadId);
              // Operator stopped compaction mid-flight: restore the trimmed history (without failed stub) and return prompt/chips to composer
              const restoredMsgs = preTrimSnapshot.messages.filter((m) => m.id !== ev.messageId);
              const lastRestored = restoredMsgs[restoredMsgs.length - 1];
              const withoutRetriedPrompt =
                lastRestored && lastRestored.role === "user" && lastRestored.content === recovery.prompt
                  ? restoredMsgs.slice(0, -1)
                  : restoredMsgs;
              set((s) => {
                const existingChips = s.attachedChipsByThread[ev.threadId] ?? [];
                const shouldRestoreChips =
                  !recovery.skipContextChips && recovery.chips.length > 0 && existingChips.length === 0;
                const nextChipsMap = shouldRestoreChips
                  ? { ...s.attachedChipsByThread, [ev.threadId]: recovery.chips }
                  : s.attachedChipsByThread;
                return {
                  attachedChipsByThread: nextChipsMap,
                  attachedChips: nextChipsMap[s.activeThreadId] ?? s.attachedChips,
                  threads: s.threads.map((t) =>
                    t.id === ev.threadId
                      ? { ...t, messages: withoutRetriedPrompt, contextTokens: preTrimSnapshot.contextTokens }
                      : t
                  ),
                };
              });
              stNow.seedComposerDraft(recovery.prompt, ev.threadId);
              return;
            }
            if (ok && !stNow.revertingCheckpoints) {
              const restarted = await stNow.sendUserMessage(recovery.prompt, {
                targetThreadId: ev.threadId,
                skipAutoCompact: true,
                isOverflowRetry: true,
                readOnlyOverride: recovery.readOnlyOverride,
                skipContextChips: recovery.skipContextChips,
                chipsOverride: recovery.skipContextChips ? [] : recovery.chips,
                swarmSynthesisId: recovery.swarmSynthesisId,
                orchestrationModeOverride: recovery.orchestrationModeOverride,
              });
              if (!restarted && get().workspaceRoot === startRoot && workspaceLifecycleSeq === startEpoch) {
                applyOverflowTerminalState(preTrimSnapshot);
              }
            } else {
              // Restore user prompt + failed stub and settle any owning Swarm lane so nothing is lost or wedged
              applyOverflowTerminalState(preTrimSnapshot);
              stNow.pushToast(
                stNow.revertingCheckpoints ? "info" : "error",
                stNow.revertingCheckpoints
                  ? "Paused context overflow retry because a checkpoint revert is in progress"
                  : `Context limit exceeded and auto-compaction failed: ${ev.message}`
              );
            }
          });
        return;
      }

      applyOverflowTerminalState();
      return;
    }

    if (ev.kind === "error") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      recordFinishedRun(ev.runId);
      activeTurnRecoveryByThread.delete(ev.threadId);
      let swarmToAutoSynth: string | null = null;
      let rescuedErrPrompt: string | null = null;
      const errEpoch = workspaceLifecycleSeq;
      set((s) => {
        const curRun = s.activeRunIdsByThread[ev.threadId];
        const clearRun = curRun === ev.runId;
        const nextSessions = s.swarmSessions.map((sess) => {
          if (sess.coordinatorThreadId === ev.threadId) {
            activeSynthesisRunIdBySwarm.delete(sess.id);
            if (sess.status === "synthesizing") {
              return { ...sess, status: "stopped" as const };
            }
          }
          if (!sess.lanes.some((l) => l.threadId === ev.threadId)) return sess;
          const nextLanes = sess.lanes.map((l) =>
            l.threadId === ev.threadId
              ? { ...l, status: "error" as const, lastError: ev.message, completedAt: new Date().toISOString() }
              : l
          );
          const allDone = nextLanes.every((l) => l.status === "completed" || l.status === "error");
          const anyCompleted = nextLanes.some((l) => l.status === "completed");
          if (!sess.budgetExceeded && sess.status === "running" && allDone && anyCompleted) {
            if (s.activeRunIdsByThread[sess.coordinatorThreadId]) {
              deferredAutoSynthSwarms.add(sess.id);
              return { ...sess, lanes: nextLanes, status: "stopped" as const };
            }
            swarmToAutoSynth = sess.id;
            return { ...sess, lanes: nextLanes, status: "synthesizing" as const };
          }
          const anyActive = nextLanes.some((l) => l.status === "running" || l.status === "queued");
          return {
            ...sess,
            lanes: nextLanes,
            status: !anyActive && sess.status === "running" ? ("stopped" as const) : sess.status,
          };
        });
        const nextNodes = s.intentNodes.map((n) =>
          n.linkedThreadId === ev.threadId
            ? { ...n, status: "blocked" as const, detail: ev.message.slice(0, 260) }
            : n
        );
        const qCleared = clearThreadPromptQueue(
          s.queuedPromptsByThread,
          s.queuedPromptItemsByThread,
          ev.threadId
        );
        if (qCleared.rescued) {
          rescuedErrPrompt = qCleared.rescued;
        }
        const rescuedErrChips = mergeRescuedChipsForThread(
          s.attachedChipsByThread,
          s.activeThreadId,
          ev.threadId,
          qCleared.rescuedChips
        );
        const nowErrMs = Date.now();
        const remainingRuns = clearRun
          ? Object.keys(s.activeRunIdsByThread).filter((tid) => tid !== ev.threadId).length
          : Object.keys(s.activeRunIdsByThread).length;
        const targetThreadErr = s.threads.find((t) => t.id === ev.threadId);
        const nextProbesErr =
          remainingRuns === 0
            ? { sandbox: 0, browser: 0, proxyPool: 0, mcp: 0 }
            : decrementRuntimeProbesForAbortedTools(
                s.agentActivity.activeRuntimeProbes,
                targetThreadErr?.messages ?? [],
                ev.messageId
              );
        const errActivityBase = {
          ...s.agentActivity,
          activeRuntimeProbes: nextProbesErr,
        };
        let errActivity = errActivityBase;
        if (ev.threadId !== s.activeThreadId) {
          errActivity = withThreadUnseen({ ...s, agentActivity: errActivity }, ev.threadId, "high");
          errActivity = withRailUnseen({ ...s, agentActivity: errActivity }, "workspaces", "high");
        }
        return {
          ...(clearRun ? withThreadRun(s, ev.threadId, null) : {}),
          ...(rescuedErrChips ?? {}),
          queuedPromptsByThread: qCleared.queuedPromptsByThread,
          queuedPromptItemsByThread: qCleared.queuedPromptItemsByThread,
          swarmSessions: nextSessions,
          intentNodes: nextNodes,
          agentActivity: errActivity,
          threads: s.threads.map((t) => {
            if (t.id !== ev.threadId) return t;
            const errText = `**Error:** ${ev.message}`;
            let matchedAny = false;
            const mapped = cancelInFlightToolCalls(
              t.messages.map((m, idx, arr) => {
                const matchesMsg = ev.messageId
                  ? m.id === ev.messageId
                  : m.role === "assistant" && idx === arr.length - 1;
                if (!matchesMsg) return m;
                matchedAny = true;
                const withErr = applyStreamOpsToMessage(
                  { ...m, retryNotice: undefined },
                  [{ kind: "text", delta: m.content ? `\n\n${errText}` : errText }],
                  nowErrMs
                );
                return finalizeMessageTimeline(withErr, nowErrMs);
              }),
              ev.messageId,
              "Aborted due to turn error"
            );
            const finalMessages = matchedAny
              ? mapped
              : [
                  ...mapped,
                  {
                    id: ev.messageId || `err-${nowErrMs}-${Math.random().toString(36).slice(2, 7)}`,
                    role: "assistant" as const,
                    content: errText,
                    timestamp: new Date(nowErrMs).toISOString(),
                    toolCalls: [],
                  },
                ];
            return {
              ...t,
              ...(t.parentThreadId ? { subagentStatus: "error" as const } : {}),
              messages: finalMessages,
            };
          }),
        };
      });
      if (rescuedErrPrompt) {
        get().seedComposerDraft(rescuedErrPrompt, ev.threadId);
      }
      if (swarmToAutoSynth) {
        const sid = swarmToAutoSynth;
        setTimeout(() => {
          if (workspaceLifecycleSeq === errEpoch) {
            get().synthesizeSwarm(sid, { auto: true });
          }
        }, 150);
      }
      // Refresh interrupted turn checkpoints from SQLite so the 1-click Resume banner surfaces live on errors.
      void get().refreshTurnCheckpoints();
      // Surface actionable recovery banner/toast on 401/402/403/429/5xx provider errors
      const errMsgLower = (ev.message || "").toLowerCase();
      const isCreditError =
        /\b402\b/.test(errMsgLower) ||
        /insufficient.*(?:credit|balance|funds)|payment required/i.test(errMsgLower);
      const isAuthError =
        /\b401\b/.test(errMsgLower) ||
        /unauthorized|invalid.*api.?key|authentication failed|no api key/i.test(errMsgLower);
      const isForbiddenError =
        !isCreditError &&
        !isAuthError &&
        (/\b403\b/.test(errMsgLower) || /\bforbidden\b|access denied|permission denied/i.test(errMsgLower));
      const isRateLimitError =
        /\b429\b/.test(errMsgLower) || /rate.?limit|too many requests/i.test(errMsgLower);
      const isServerError = /\b5(?:00|02|03|04|20|22|24)\b/.test(errMsgLower);
      const failedThread = get().threads.find((t) => t.id === ev.threadId);
      const isBgErr = ev.threadId !== get().activeThreadId;
      const bgPrefix = isBgErr && failedThread?.title ? `[${failedThread.title}] ` : "";
      const jumpToFailedThread = () => get().focusAgentStage({ threadId: ev.threadId });
      notifyDesktopIfUnfocused(
        get().settings.desktopNotificationsEnabled,
        `Agent Error · ${failedThread?.title || "Session"}`,
        (ev.message || "Turn failed").slice(0, 180),
        jumpToFailedThread
      );
      if (isCreditError || isAuthError || isForbiddenError) {
        if (failedThread?.config.provider === "lyber") {
          void get().refreshLyberAccountStatus();
        }
        get().pushToast(
          "error",
          `${bgPrefix}${
            isCreditError
              ? "Provider credits exhausted (HTTP 402). Add credits or switch provider to resume."
              : isForbiddenError
                ? "Provider denied access to this model or endpoint (HTTP 403). Verify key scopes or model access in Settings → Providers."
                : "Provider authentication rejected (HTTP 401). Update or reconnect your API key in Settings → Providers."
          }`,
          {
            actionLabel: isCreditError && failedThread?.config.provider === "lyber" ? "Add Credits ↗" : "Open Providers",
            onAction: () => {
              if (isCreditError && failedThread?.config.provider === "lyber") {
                ipc.openExternalUrl("https://www.lyber.ai/dashboard/billing/").catch(() => {});
              } else {
                get().openSettingsAtSection("providers");
              }
            },
            durationMs: 10000,
          }
        );
      } else if (isRateLimitError) {
        get().pushToast(
          "info",
          `${bgPrefix}Provider rate limit hit (HTTP 429) after automatic retries. Wait a moment or switch models.`,
          {
            ...(isBgErr ? { actionLabel: "Open Thread", onAction: jumpToFailedThread } : {}),
            durationMs: 7000,
          }
        );
      } else if (isServerError) {
        get().pushToast(
          "error",
          `${bgPrefix}Provider gateway returned a transient server error (5xx). Retry or switch to another ready model.`,
          {
            ...(isBgErr ? { actionLabel: "Open Thread", onAction: jumpToFailedThread } : {}),
            durationMs: 7000,
          }
        );
      } else {
        const isConnOrEndpointErr =
          /econnrefused|connection refused|failed to connect|\b404\b|\b400\b|\b422\b|bad request|not found|unknown model/i.test(
            errMsgLower
          );
        if (isConnOrEndpointErr) {
          const provId = failedThread?.config.provider ?? "provider";
          get().pushToast("error", `${bgPrefix}${formatActionableProviderError(provId, ev.message || "")}`, {
            actionLabel: "Open Providers",
            onAction: () => get().openSettingsAtSection("providers"),
            durationMs: 9000,
          });
        } else if (isBgErr) {
          get().pushToast("error", `${bgPrefix}${(ev.message || "Agent turn failed").slice(0, 140)}`, {
            actionLabel: "Open Thread",
            onAction: jumpToFailedThread,
            durationMs: 8000,
          });
        } else if (!ev.messageId) {
          get().pushToast("error", `${(ev.message || "Agent turn terminated unexpectedly").slice(0, 140)}`, {
            durationMs: 8000,
          });
        }
      }
      void syncPeerDirectoryToBackend(get());
      return;
    }

    if (ev.kind === "usageUpdated") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      let budgetHitInfo: { swarmId: string; budget: number; used: number } | null = null;
      const roundPrompt = Math.max(0, Number.isFinite(ev.promptTokens) ? ev.promptTokens : 0);
      const roundCompletion = Math.max(0, Number.isFinite(ev.completionTokens) ? ev.completionTokens : 0);
      const roundCached = Math.max(0, Number.isFinite(ev.cachedTokens) ? ev.cachedTokens : 0);
      const roundReasoning =
        typeof ev.reasoningTokens === "number" && Number.isFinite(ev.reasoningTokens) && ev.reasoningTokens > 0
          ? ev.reasoningTokens
          : 0;
      const roundCacheCreate =
        typeof ev.cacheCreationTokens === "number" &&
        Number.isFinite(ev.cacheCreationTokens) &&
        ev.cacheCreationTokens > 0
          ? ev.cacheCreationTokens
          : 0;
      const roundTotal = roundPrompt + roundCompletion;
      set((s) => {
        const nextThreads = s.threads.map((t) =>
          t.id === ev.threadId
            ? {
                ...t,
                // contextTokens reflects latest primary round's context occupancy; sub-agent usage accumulates onto message totals without corrupting parent context window
                contextTokens: ev.isSubagent ? t.contextTokens : roundTotal,
                messages: t.messages.map((m) =>
                  m.id === ev.messageId
                    ? {
                        ...m,
                        retryNotice: undefined,
                        tokensUsed: (m.tokensUsed ?? 0) + roundTotal,
                        promptTokens: (m.promptTokens ?? 0) + roundPrompt,
                        completionTokens: (m.completionTokens ?? 0) + roundCompletion,
                        cachedTokens: (m.cachedTokens ?? 0) + roundCached,
                        ...(roundReasoning > 0
                          ? { reasoningTokens: (m.reasoningTokens ?? 0) + roundReasoning }
                          : {}),
                        ...(roundCacheCreate > 0
                          ? { cacheCreationTokens: (m.cacheCreationTokens ?? 0) + roundCacheCreate }
                          : {}),
                        ...(ev.isSubagent
                          ? {
                              subagentTokensUsed: (m.subagentTokensUsed ?? 0) + roundTotal,
                              subagentPromptTokens: (m.subagentPromptTokens ?? 0) + roundPrompt,
                              subagentCompletionTokens: (m.subagentCompletionTokens ?? 0) + roundCompletion,
                              subagentCachedTokens: (m.subagentCachedTokens ?? 0) + roundCached,
                            }
                          : {}),
                        ttftMs: m.ttftMs ?? (ev.ttftMs ?? undefined),
                        totalMs: ev.totalMs != null ? (m.totalMs ?? 0) + ev.totalMs : m.totalMs,
                        tokensPerSec: ev.isSubagent ? m.tokensPerSec : (ev.tokensPerSec ?? m.tokensPerSec),
                        effectiveMaxTokens: ev.isSubagent ? m.effectiveMaxTokens : (ev.effectiveMaxTokens ?? m.effectiveMaxTokens),
                      }
                    : m
                ),
              }
            : t
        );
        const usageAncestorChain = collectAncestorChainIds(nextThreads, ev.threadId);
        const targetSess = s.swarmSessions.find(
          (sw) =>
            sw.tokenBudget &&
            sw.tokenBudget > 0 &&
            !sw.budgetExceeded &&
            (sw.status === "running" || sw.status === "synthesizing") &&
            usageAncestorChain.some(
              (cid) => sw.coordinatorThreadId === cid || sw.lanes.some((l) => l.threadId === cid)
            )
        );
        if (targetSess && targetSess.tokenBudget) {
          const stats = computeSwarmContextStats(targetSess, nextThreads, s.activeRunIdsByThread);
          if (stats.totalTokens >= targetSess.tokenBudget) {
            budgetHitInfo = {
              swarmId: targetSess.id,
              budget: targetSess.tokenBudget,
              used: stats.totalTokens,
            };
            return {
              threads: nextThreads,
              swarmSessions: s.swarmSessions.map((sw) =>
                sw.id === targetSess.id ? { ...sw, budgetExceeded: true } : sw
              ),
            };
          }
        }
        return { threads: nextThreads };
      });
      if (budgetHitInfo) {
        const hit: { swarmId: string; budget: number; used: number } = budgetHitInfo;
        get().stopSwarm(hit.swarmId);
        get().pushToast(
          "error",
          `Swarm paused: token budget (${formatTokenCount(hit.budget)}) reached (${formatTokenCount(hit.used)} used)`
        );
        get().announce(`Swarm paused at token budget ${formatTokenCount(hit.budget)}`, "essential");
      }
      return;
    }

    if (ev.kind === "swarmNodeUpdated") {
      const isTerminalAfterStop =
        (ev.node.status === "blocked" || ev.node.status === "completed") &&
        isWithinStoppedGrace(ev.runId) &&
        get().threads.some((t) => t.id === ev.threadId);
      if (!ownsRun(ev.runId, ev.threadId) && !isTerminalAfterStop) return;
      set((s) => {
        const ownerThread = s.threads.find((t) => t.id === ev.threadId);
        // Never resurrect zombie DAG nodes for deleted threads or deleted subagents
        if (!ownerThread) return {};
        // Preserve Multi-Lane Swarm nodes, Assets Map nodes, & unrelated manual nodes when a planner-workers thread resets its own graph
        const base = ev.resetGraph
          ? s.intentNodes.filter(
              (n) =>
                n.role === "asset" ||
                Boolean(n.swarmId) ||
                (Boolean(n.linkedThreadId) && n.linkedThreadId !== ev.threadId)
            )
          : s.intentNodes;
        const existingNode = base.find((n) => n.id === ev.node.id);
        const rawParent =
          ev.node.parentId && ev.node.parentId !== ev.node.id && base.some((n) => n.id === ev.node.parentId)
            ? wouldCreateCycle(base, ev.node.id, ev.node.parentId)
              ? existingNode?.parentId
              : ev.node.parentId
            : existingNode?.parentId;
        const safeNode: IntentNode = {
          ...ev.node,
          parentId: rawParent,
          model: ev.node.model ?? existingNode?.model,
          linkedThreadId: existingNode?.linkedThreadId ?? ev.node.linkedThreadId ?? ev.threadId,
          linkedFindingId: ev.node.linkedFindingId ?? existingNode?.linkedFindingId,
          swarmId: existingNode?.swarmId ?? ev.node.swarmId ?? ownerThread?.swarmId,
          laneId: existingNode?.laneId ?? ev.node.laneId ?? ownerThread?.swarmLaneId,
        };
        const nextNodes = existingNode
          ? base.map((n) => (n.id === safeNode.id ? safeNode : n))
          : [...base, safeNode];
        let agentActivity = withHarnessTabUnseen(s, "swarm", "gold");
        agentActivity = withTouchedTab({ ...s, agentActivity }, "special:graph", "swarm_node");
        return { intentNodes: nextNodes, agentActivity };
      });
      void get().persistToSqlite();
      return;
    }

    if (ev.kind === "todoPlanUpdated") {
      if (!ownsRun(ev.runId, ev.threadId)) return;
      const safeItems: AgentTodoItem[] = Array.isArray(ev.items)
        ? ev.items.filter((it) => it && typeof it.title === "string")
        : [];
      set((s) => ({
        agentActivity: withHarnessTabUnseen(s, "plan", "gold"),
        threads: s.threads.map((t) =>
          t.id === ev.threadId
            ? {
                ...t,
                todoItems: safeItems,
                todoNotes:
                  typeof ev.notes === "string"
                    ? ev.notes.trim() || undefined
                    : ev.notes === null
                      ? undefined
                      : t.todoNotes,
              }
            : t
        ),
      }));
      void get().persistToSqlite();
      return;
    }

    if (ev.kind === "findingUpserted") {
      // Accept findings already committed to SQLite even if the run was just stopped within grace window (Fixes P1-3),
      // while ensuring the thread still belongs to the active workspace so workspace switches cannot bleed.
      const stCheck = get();
      if (!stCheck.workspaceRoot) return;
      const belongsToWorkspace = stCheck.threads.some((t) => t.id === ev.threadId);
      const inGrace = isWithinStoppedGrace(ev.runId) && belongsToWorkspace;
      if ((!ownsRun(ev.runId, ev.threadId) || !belongsToWorkspace) && !inGrace) return;
      const incoming = ev.finding;
      if (incoming && typeof incoming.id === "string" && typeof incoming.title === "string") {
        syncFindingIdHighWater([incoming]);
        set((s) => {
          const exists = s.findings.some((f) => f.id === incoming.id);
          const nextFindings = exists
            ? s.findings.map((f) => (f.id === incoming.id ? incoming : f))
            : [incoming, ...s.findings];
          const tone: AgentActivityTone =
            incoming.severity === "critical" || incoming.severity === "high" ? "high" : "gold";
          let agentActivity = withRailUnseen(s, "engagement", tone);
          agentActivity = withDrawerUnseen({ ...s, agentActivity }, "problems", tone);
          agentActivity = withHarnessTabUnseen({ ...s, agentActivity }, "swarm", tone);
          agentActivity = withTouchedTab({ ...s, agentActivity }, "special:telemetry", "engagement_upsert_finding");
          return {
            findings: nextFindings,
            findingAgentUpdatedAt: { ...s.findingAgentUpdatedAt, [incoming.id]: Date.now() },
            openTabs: s.openTabs.map((t) =>
              t.findingId === incoming.id
                ? {
                    ...t,
                    title: `${incoming.id.toUpperCase()} · ${incoming.title.slice(0, 22)}`,
                    subtitle: `${incoming.severity.toUpperCase()} · ${incoming.status}${incoming.target ? ` · ${incoming.target.slice(0, 32)}` : ""}`,
                  }
                : t
            ),
            agentActivity,
          };
        });
        const sevLabel = String(incoming.severity ?? "info").toUpperCase();
        get().pushToast("info", `Finding logged [${sevLabel}]: ${incoming.title}`, {
          actionLabel: "Open Finding",
          onAction: () => {
            get().openSpecialTab(
              "finding",
              `finding:${incoming.id}`,
              `${incoming.id.toUpperCase()} · ${incoming.title.slice(0, 22)}`,
              {
                findingId: incoming.id,
                subtitle: `${sevLabel} · ${incoming.status}${incoming.target ? ` · ${incoming.target.slice(0, 32)}` : ""}`,
              }
            );
          },
          durationMs: 7000,
        });
        get().announce(`Agent logged ${sevLabel} finding: ${incoming.title}`, "essential");
        void get().persistToSqlite();
      }
      return;
    }

    if (ev.kind === "turnCompleted") {
      // Enforce run ownership so stale or already-recovered runs never clear a newer run or dispatch queued prompts
      if (!ownsRun(ev.runId, ev.threadId)) {
        return;
      }
      recordFinishedRun(ev.runId);
      activeTurnRecoveryByThread.delete(ev.threadId);
      let swarmToAutoSynth: string | null = null;
      let queuedFollowUpToDispatch: { text: string; chips?: ContextChip[] } | null = null;
      const doneEpoch = workspaceLifecycleSeq;
      const doneThreadCancelSeq = lifecycleCancelSeqByThread.get(ev.threadId) ?? 0;
      set((s) => {
        const curRun = s.activeRunIdsByThread[ev.threadId];
        const clearRun = curRun === ev.runId;
        const nextQueued = { ...s.queuedPromptsByThread };
        const nextQueuedItems = { ...s.queuedPromptItemsByThread };
        const itemsForThread = nextQueuedItems[ev.threadId];
        if (itemsForThread && itemsForThread.length > 0) {
          if (!ev.cancelled) {
            queuedFollowUpToDispatch = {
              text: itemsForThread[0].text,
              chips: itemsForThread[0].chips,
            };
            const remaining = itemsForThread.slice(1);
            if (remaining.length > 0) {
              nextQueuedItems[ev.threadId] = remaining;
              nextQueued[ev.threadId] = remaining[0].text;
            } else {
              delete nextQueuedItems[ev.threadId];
              delete nextQueued[ev.threadId];
            }
          } else {
            delete nextQueuedItems[ev.threadId];
            delete nextQueued[ev.threadId];
          }
        } else if (ev.threadId in nextQueued) {
          if (!ev.cancelled) {
            queuedFollowUpToDispatch = { text: nextQueued[ev.threadId] };
          }
          delete nextQueued[ev.threadId];
        }
        const completedThread = s.threads.find((t) => t.id === ev.threadId);
        const completedMsg = completedThread?.messages.find((m) => m.id === ev.messageId);
        const excerpt = completedMsg?.content?.trim().replace(/\s+/g, " ").slice(0, 260);
        const nextSessions = s.swarmSessions.map((sess) => {
          if (sess.coordinatorThreadId === ev.threadId) {
            if (sess.status === "synthesizing") {
              const expectedSynthRunId = activeSynthesisRunIdBySwarm.get(sess.id);
              if (expectedSynthRunId && expectedSynthRunId !== ev.runId) {
                // Direct operator chat turn finished, NOT the synthesis run itself
                return sess;
              }
              activeSynthesisRunIdBySwarm.delete(sess.id);
              return {
                ...sess,
                status: ev.cancelled ? ("stopped" as const) : ("completed" as const),
              };
            }
            if (deferredAutoSynthSwarms.has(sess.id)) {
              deferredAutoSynthSwarms.delete(sess.id);
              const allSettled =
                sess.lanes.length > 0 &&
                sess.lanes.every((l) => l.status === "completed" || l.status === "error");
              const anyCompleted = sess.lanes.some((l) => l.status === "completed");
              if (!ev.cancelled && !sess.budgetExceeded && allSettled && anyCompleted) {
                swarmToAutoSynth = sess.id;
                return { ...sess, status: "synthesizing" as const };
              }
            }
            // Direct operator chat in coordinator thread while lanes are still running must NOT flip swarm to completed
            return sess;
          }
          if (!sess.lanes.some((l) => l.threadId === ev.threadId)) return sess;
          const nextLanes = sess.lanes.map((l) =>
            l.threadId === ev.threadId
              ? {
                  ...l,
                  status: ev.cancelled ? ("paused" as const) : ("completed" as const),
                  completedAt: ev.cancelled ? l.completedAt : new Date().toISOString(),
                }
              : l
          );
          const allSettled = nextLanes.every((l) => l.status === "completed" || l.status === "error");
          const anyCompleted = nextLanes.some((l) => l.status === "completed");
          if (!ev.cancelled && !sess.budgetExceeded && sess.status === "running" && allSettled && anyCompleted) {
            if (s.activeRunIdsByThread[sess.coordinatorThreadId]) {
              deferredAutoSynthSwarms.add(sess.id);
              return { ...sess, lanes: nextLanes, status: "stopped" as const };
            }
            swarmToAutoSynth = sess.id;
            return { ...sess, lanes: nextLanes, status: "synthesizing" as const };
          }
          const anyActive = nextLanes.some((l) => l.status === "running" || l.status === "queued");
          return {
            ...sess,
            lanes: nextLanes,
            status: !anyActive && sess.status === "running" ? ("stopped" as const) : sess.status,
          };
        });
        const nextTurnChks =
          ev.threadId in s.turnCheckpointsByThread
            ? (() => {
                turnCheckpointsRefreshSeq += 1;
                const copy = { ...s.turnCheckpointsByThread };
                delete copy[ev.threadId];
                return copy;
              })()
            : s.turnCheckpointsByThread;
        const nextNodes = s.intentNodes.map((n) => {
          if (n.linkedThreadId === ev.threadId && n.status === "active" && n.role !== "planner") {
            return {
              ...n,
              status: ev.cancelled ? ("queued" as const) : ("completed" as const),
              detail: excerpt || n.detail,
            };
          }
          if (!ev.cancelled && n.role === "objective" && n.swarmId) {
            const matchedSess = nextSessions.find((sw) => sw.id === n.swarmId);
            if (matchedSess && matchedSess.coordinatorThreadId === ev.threadId && matchedSess.status === "completed") {
              return { ...n, status: "completed" as const };
            }
          }
          return n;
        });
        const nowDoneMs = Date.now();
        const remainingRuns = clearRun
          ? Object.keys(s.activeRunIdsByThread).filter((tid) => tid !== ev.threadId).length
          : Object.keys(s.activeRunIdsByThread).length;
        const nextProbesDone =
          remainingRuns === 0
            ? { sandbox: 0, browser: 0, proxyPool: 0, mcp: 0 }
            : ev.cancelled
              ? decrementRuntimeProbesForAbortedTools(
                  s.agentActivity.activeRuntimeProbes,
                  completedThread?.messages ?? [],
                  ev.messageId
                )
              : s.agentActivity.activeRuntimeProbes;
        let doneActivity =
          remainingRuns === 0 || ev.cancelled
            ? { ...s.agentActivity, activeRuntimeProbes: nextProbesDone }
            : s.agentActivity;
        if (!ev.cancelled && ev.threadId !== s.activeThreadId) {
          doneActivity = withThreadUnseen({ ...s, agentActivity: doneActivity }, ev.threadId, "ok");
          doneActivity = withRailUnseen({ ...s, agentActivity: doneActivity }, "workspaces", "ok");
        }
        return {
          ...(clearRun ? withThreadRun(s, ev.threadId, null) : {}),
          turnCheckpointsByThread: nextTurnChks,
          queuedPromptsByThread: nextQueued,
          queuedPromptItemsByThread: nextQueuedItems,
          swarmSessions: nextSessions,
          intentNodes: nextNodes,
          agentActivity: doneActivity,
          threads: s.threads.map((t) =>
            t.id === ev.threadId
              ? {
                  ...t,
                  ...(t.parentThreadId
                    ? { subagentStatus: ev.cancelled ? ("cancelled" as const) : ("completed" as const) }
                    : {}),
                  messages: cancelInFlightToolCalls(
                    t.messages,
                    ev.messageId,
                    ev.cancelled ? "Cancelled by operator" : "Turn completed before tool returned"
                  ).map((m) =>
                    m.id === ev.messageId
                      ? finalizeMessageTimeline(
                          m.retryNotice ? { ...m, retryNotice: undefined } : m,
                          nowDoneMs
                        )
                      : m
                  ),
                }
              : t
          ),
        };
      });
      get().persistToSqlite();
      // Reconcile interrupted/safety-cap/cancelled turn checkpoints from SQLite so 1-click Resume surfaces live.
      void get().refreshTurnCheckpoints();
      if (!ev.cancelled) {
        const latestNow = get();
        void syncPeerDirectoryToBackend(latestNow);
        const doneThread = latestNow.threads.find((t) => t.id === ev.threadId);
        if (doneThread?.config.provider === "lyber" && isTauriRuntime()) {
          void latestNow.refreshLyberAccountStatus();
        }
        const doneMsg = doneThread?.messages.find((m) => m.id === ev.messageId);
        const notifyExcerpt = (doneMsg?.content ?? "").replace(/\s+/g, " ").trim().slice(0, 180);
        notifyDesktopIfUnfocused(
          latestNow.settings.desktopNotificationsEnabled,
          `Agent Completed · ${doneThread?.title || "Session"}`,
          notifyExcerpt || "Turn finished cleanly.",
          () => get().focusAgentStage({ threadId: ev.threadId })
        );
        if (ev.threadId !== latestNow.activeThreadId && !doneThread?.swarmLaneId && !doneThread?.parentThreadId) {
          get().pushToast(
            "success",
            `Finished: ${doneThread?.title || "Background session"}`,
            {
              actionLabel: "Open Thread",
              onAction: () => get().focusAgentStage({ threadId: ev.threadId }),
              durationMs: 6500,
            }
          );
        }
        if (doneThread?.swarmLaneId && doneThread.swarmId && doneMsg?.content?.trim() && latestNow.workspaceRoot) {
          const parentSwarm = latestNow.swarmSessions.find((sw) => sw.id === doneThread.swarmId);
          const runningSiblingIds = (parentSwarm?.lanes ?? [])
            .map((l) => l.threadId)
            .filter((tid) => tid !== doneThread.id && Boolean(latestNow.activeRunIdsByThread[tid]));
          if (runningSiblingIds.length > 0 && isTauriRuntime()) {
            const handoffEpoch = workspaceLifecycleSeq;
            const handoffRoot = latestNow.workspaceRoot;
            void ipc
              .sendPeerStreamMessage({
                workspaceRoot: handoffRoot,
                fromThreadId: doneThread.id,
                fromLabel: doneThread.title,
                targetThreadId: "*",
                targetThreadIds: runningSiblingIds,
                topic: "handoff",
                title: `${doneThread.title} completed`,
                content: doneMsg.content.trim().slice(0, 2400),
              })
              .then((out) => {
                if (
                  !out?.entry ||
                  out.persisted === false ||
                  workspaceLifecycleSeq !== handoffEpoch ||
                  get().workspaceRoot !== handoffRoot
                ) {
                  return;
                }
                blackboardSeq += 1;
                set((s) => ({
                  blackboardEntries: [...s.blackboardEntries.filter((b) => b.id !== out.entry.id), out.entry].slice(-120),
                }));
              })
              .catch(() => {});
          } else {
            void latestNow.postBlackboardNote({
              topic: "handoff",
              title: `${doneThread.title} completed`,
              content: doneMsg.content.trim().slice(0, 3200),
              authorLabel: doneThread.title,
              authorThreadId: doneThread.id,
            });
          }
        }
      }
      if (queuedFollowUpToDispatch) {
        const nextQueuedItem = queuedFollowUpToDispatch as { text: string; chips?: ContextChip[] };
        const targetTid = ev.threadId;
        setTimeout(() => {
          if (
            workspaceLifecycleSeq !== doneEpoch ||
            (lifecycleCancelSeqByThread.get(targetTid) ?? 0) !== doneThreadCancelSeq
          ) {
            return;
          }
          const latest = get();
          if (latest.activeRunIdsByThread[targetTid] || latest.compactingThreads[targetTid] || latest.revertingCheckpoints) return;
          if (!latest.threads.some((t) => t.id === targetTid)) return;
          latest.sendUserMessage(nextQueuedItem.text, {
            targetThreadId: targetTid,
            ...(nextQueuedItem.chips && nextQueuedItem.chips.length > 0
              ? { chipsOverride: nextQueuedItem.chips }
              : { skipContextChips: true }),
          });
        }, 80);
      }
      if (swarmToAutoSynth) {
        const sid = swarmToAutoSynth;
        setTimeout(() => {
          if (workspaceLifecycleSeq === doneEpoch) {
            get().synthesizeSwarm(sid, { auto: true });
          }
        }, 150);
      }
    }
  },

  sendUserMessage: (prompt, opts) => {
    const state = get();
    const targetThreadId = opts?.targetThreadId ?? state.activeThreadId;
    const shouldConsumeAttachedChips = !opts?.skipContextChips && opts?.chipsOverride === undefined;
    const capturedChips: ContextChip[] =
      opts?.chipsOverride !== undefined
        ? [...opts.chipsOverride]
        : opts?.skipContextChips
          ? []
          : [...(state.attachedChipsByThread[targetThreadId] ?? [])];
    const rawTrimmed = prompt.trim();
    if (!rawTrimmed && capturedChips.length === 0) return false;
    const trimmed =
      rawTrimmed ||
      (capturedChips.every((c) => c.kind === "image")
        ? "Analyze the attached image(s)."
        : "Analyze the attached context.");
    if (state.activeRunIdsByThread[targetThreadId] || state.compactingThreads[targetThreadId]) {
      if (!opts?.targetThreadId) {
        state.pushToast("info", "Wait for the current agent operation on this thread to finish before sending another turn.");
      }
      return false;
    }
    const thread = state.threads.find((t) => t.id === targetThreadId);
    if (!thread) return false;
    if (state.revertingCheckpoints || checkpointRedoInFlight) {
      state.pushToast("info", "Wait for active checkpoint operation to finish before sending a turn");
      state.announce("Wait for active checkpoint operation to finish before sending a turn");
      return false;
    }
    const lockedSwarm = findBudgetLockedSwarm(state.swarmSessions, targetThreadId, state.threads);
    if (lockedSwarm) {
      state.pushToast(
        "info",
        `Swarm "${lockedSwarm.title}" reached its token budget (${lockedSwarm.tokenBudget?.toLocaleString()} tok) — raise or clear the budget to continue.`
      );
      return false;
    }

    const rollbackSwarmOnAbort = (abortedThreadId: string) => {
      set((s) => {
        const nextSessions = s.swarmSessions.map((sw) => {
          if (sw.coordinatorThreadId === abortedThreadId && sw.status === "synthesizing") {
            return { ...sw, status: "stopped" as const };
          }
          if (!sw.lanes.some((l) => l.threadId === abortedThreadId)) return sw;
          const nextLanes = sw.lanes.map((l) =>
            l.threadId === abortedThreadId && l.status === "running"
              ? { ...l, status: "paused" as const }
              : l
          );
          const anyRunning = nextLanes.some((l) => l.status === "running");
          return {
            ...sw,
            lanes: nextLanes,
            status: !anyRunning && sw.status === "running" ? ("stopped" as const) : sw.status,
          };
        });
        const nextNodes = s.intentNodes.map((n) =>
          n.linkedThreadId === abortedThreadId && n.status === "active"
            ? { ...n, status: "queued" as const }
            : n
        );
        return { swarmSessions: nextSessions, intentNodes: nextNodes };
      });
    };

    const dispatchWithResolvedModel = (resolvedThread: AgentThread, resolvedChips: ContextChip[], chipsAlreadyCleared: boolean): boolean => {
      const latestState = get();
      if (latestState.revertingCheckpoints) {
        if (
          chipsAlreadyCleared &&
          resolvedChips.length > 0 &&
          (latestState.attachedChipsByThread[resolvedThread.id]?.length ?? 0) === 0
        ) {
          set((s) => {
            const nextMap = { ...s.attachedChipsByThread, [resolvedThread.id]: resolvedChips };
            return {
              attachedChipsByThread: nextMap,
              attachedChips: nextMap[s.activeThreadId] ?? [],
            };
          });
        }
        if (opts?.restoreDraftOnAbort !== false && !opts?.targetThreadId) {
          latestState.seedComposerDraft(trimmed, resolvedThread.id);
        }
        rollbackSwarmOnAbort(resolvedThread.id);
        latestState.pushToast("info", "Wait for active checkpoint revert to finish before sending a turn");
        latestState.announce("Wait for active checkpoint revert to finish before sending a turn");
        return false;
      }
      const lockedNow = findBudgetLockedSwarm(latestState.swarmSessions, resolvedThread.id, latestState.threads);
      if (lockedNow) {
        if (
          chipsAlreadyCleared &&
          resolvedChips.length > 0 &&
          (latestState.attachedChipsByThread[resolvedThread.id]?.length ?? 0) === 0
        ) {
          set((s) => {
            const nextMap = { ...s.attachedChipsByThread, [resolvedThread.id]: resolvedChips };
            return {
              attachedChipsByThread: nextMap,
              attachedChips: nextMap[s.activeThreadId] ?? [],
            };
          });
        }
        if (opts?.restoreDraftOnAbort !== false && !opts?.targetThreadId) {
          latestState.seedComposerDraft(trimmed, resolvedThread.id);
        }
        rollbackSwarmOnAbort(resolvedThread.id);
        latestState.pushToast(
          "info",
          `Swarm "${lockedNow.title}" reached its token budget (${lockedNow.tokenBudget?.toLocaleString()} tok) — raise or clear the budget to continue.`
        );
        return false;
      }
      const effectiveModel = resolvedThread.config.customModelOverride.trim() || resolvedThread.config.modelId.trim();
      const preset = PROVIDER_PRESETS.find((p) => p.id === resolvedThread.config.provider) ?? PROVIDER_PRESETS[0];
      const baseUrl = resolveProviderBaseUrl(latestState.providerBaseUrls, resolvedThread.config.provider);
      const liveMeta = (latestState.remoteModelsByProvider[resolvedThread.config.provider] ?? []).find(
        (m) => m.id === effectiveModel
      );
      const effectiveMaxContext = liveMeta?.contextLength || resolvedThread.maxContextTokens || 131072;
      const effectiveMaxOutputLimit = liveMeta?.maxOutputTokens || resolvedThread.maxOutputTokens || null;

      const isKeylessProvider =
        resolvedThread.config.provider === "ollama" ||
        resolvedThread.config.provider === "lmstudio" ||
        resolvedThread.config.provider === "custom";
      const hasStoredProviderKey = Boolean(
        latestState.providerKeyStatuses[resolvedThread.config.provider]?.hasKey
      );
      if (isTauriRuntime() && !isKeylessProvider && !hasStoredProviderKey) {
        if (
          chipsAlreadyCleared &&
          resolvedChips.length > 0 &&
          (latestState.attachedChipsByThread[resolvedThread.id]?.length ?? 0) === 0
        ) {
          set((s) => {
            const nextMap = { ...s.attachedChipsByThread, [resolvedThread.id]: resolvedChips };
            return {
              attachedChipsByThread: nextMap,
              attachedChips: nextMap[s.activeThreadId] ?? [],
            };
          });
        }
        if (opts?.restoreDraftOnAbort !== false && !opts?.targetThreadId) {
          latestState.seedComposerDraft(trimmed, resolvedThread.id);
        }
        rollbackSwarmOnAbort(resolvedThread.id);
        latestState.pushToast(
          "warning",
          `Connect or add an API key for ${preset.name} before sending a prompt.`,
          {
            actionLabel: "Open Providers",
            onAction: () => get().openSettingsAtSection("providers"),
            durationMs: 9000,
          }
        );
        return false;
      }

      if (!effectiveModel) {
        if (
          chipsAlreadyCleared &&
          resolvedChips.length > 0 &&
          (latestState.attachedChipsByThread[resolvedThread.id]?.length ?? 0) === 0
        ) {
          set((s) => {
            const nextMap = { ...s.attachedChipsByThread, [resolvedThread.id]: resolvedChips };
            return {
              attachedChipsByThread: nextMap,
              attachedChips: nextMap[s.activeThreadId] ?? [],
            };
          });
        }
        if (opts?.restoreDraftOnAbort !== false && !opts?.targetThreadId) {
          latestState.seedComposerDraft(trimmed, resolvedThread.id);
        }
        rollbackSwarmOnAbort(resolvedThread.id);
        const syncErr = latestState.providerSyncErrorsByProvider[resolvedThread.config.provider];
        const isKeyless =
          resolvedThread.config.provider === "ollama" ||
          resolvedThread.config.provider === "lmstudio" ||
          resolvedThread.config.provider === "custom";
        latestState.pushToast(
          "error",
          syncErr ||
            (isKeyless
              ? `No live model discovered yet for ${preset.name}. Verify the Base URL in Settings → Providers & Sync Models, or enter a Custom Model ID.`
              : `No live model discovered yet for ${preset.name}. Open Settings → Providers to add your API key & Sync Models, or enter a Custom Model ID.`)
        );
        return false;
      }

      // Hydrate any `@file` chips missing inline payload synchronously from open editor tabs
      // (unopened workspace/mounted files are read asynchronously right before ipc.startAgentTurn below)
      const chips: ContextChip[] = resolvedChips.map((chip) => {
        if (chip.kind === "file" && !chip.payload && chip.detail) {
          const openMatch = findOpenEditorTab(get().openTabs, chip.detail);
          if (openMatch?.content !== undefined) {
            return { ...chip, payload: openMatch.content.slice(0, 24_000) };
          }
        }
        return chip;
      });
      const contextSummary =
        buildQuarantinedContextSummary(chips, resolvedThread.config.quarantineTargetData, 6000) ?? "";

      // Compute realistic schema + system prompt overhead BEFORE pre-flight auto-compaction check
      const effectiveDefaultOutputLimit = liveMeta?.defaultOutputTokens ?? null;
      const schemaBreakdown = computePromptContextBreakdown({
        messages: [],
        maxContextTokens: effectiveMaxContext,
        requestedMaxTokens: resolvedThread.config.maxTokens,
        modelMaxOutputTokens: effectiveMaxOutputLimit,
        modelDefaultOutputTokens: effectiveDefaultOutputLimit,
        enabledTools: resolvedThread.config.enabledTools,
        activeMcpCount: resolvedThread.config.activeMcpServers.length,
        attachedChips: [],
      });
      const promptReserveTokens = estimateTextTokens(trimmed) + estimateTextTokens(contextSummary) + 256;
      const overheadTokens = schemaBreakdown.systemAndRulesTokens + schemaBreakdown.toolSchemasTokens;
      const currentEstimatedTokens = Math.max(
        resolvedThread.contextTokens,
        estimateThreadTokens(resolvedThread.messages) + overheadTokens
      );

      // Pre-flight auto-compaction when approaching discovered model max context
      if (
        !opts?.skipAutoCompact &&
        resolvedThread.config.autoCompactEnabled &&
        isTauriRuntime() &&
        shouldAutoCompact(
          currentEstimatedTokens + promptReserveTokens,
          effectiveMaxContext,
          resolvedThread.config.autoCompactThresholdPct,
          resolvedThread.messages.length
        )
      ) {
        if (shouldConsumeAttachedChips && !chipsAlreadyCleared && chips.length > 0) {
          set((s) => {
            const nextMap = { ...s.attachedChipsByThread };
            delete nextMap[resolvedThread.id];
            return {
              attachedChipsByThread: nextMap,
              attachedChips: nextMap[s.activeThreadId] ?? [],
            };
          });
        }
        const startRoot = latestState.workspaceRoot;
        const startEpoch = workspaceLifecycleSeq;
        const startThreadCancelSeq = lifecycleCancelSeqByThread.get(resolvedThread.id) ?? 0;
        const pct = Math.min(100, Math.round(((currentEstimatedTokens + promptReserveTokens) / effectiveMaxContext) * 100));
        latestState.pushToast(
          "info",
          `${resolvedThread.title}: context at ${pct}% of ${Math.round(effectiveMaxContext / 1024)}k — auto-compacting older turns…`
        );
        lastFatalCompactionErrorByThread.delete(resolvedThread.id);
        void get()
          .compactActiveThread({ targetThreadId: resolvedThread.id, preserveRecentCount: 4, silent: true })
          .then(async (ok) => {
            const stNow = get();
            if (stNow.workspaceRoot !== startRoot || workspaceLifecycleSeq !== startEpoch) {
              return;
            }
            const fatalCompactErr = lastFatalCompactionErrorByThread.get(resolvedThread.id);
            lastFatalCompactionErrorByThread.delete(resolvedThread.id);
            const cancelledDuringCompact =
              (lifecycleCancelSeqByThread.get(resolvedThread.id) ?? 0) !== startThreadCancelSeq;
            const restorePreFlightAbort = () => {
              if (opts?.swarmSynthesisId) {
                activeSynthesisRunIdBySwarm.delete(opts.swarmSynthesisId);
              }
              rollbackSwarmOnAbort(resolvedThread.id);
              if (shouldConsumeAttachedChips && chips.length > 0) {
                set((s) => {
                  const existing = s.attachedChipsByThread[resolvedThread.id] ?? [];
                  if (existing.length > 0) return s;
                  const nextMap = { ...s.attachedChipsByThread, [resolvedThread.id]: chips };
                  return {
                    attachedChipsByThread: nextMap,
                    attachedChips: nextMap[s.activeThreadId] ?? s.attachedChips,
                  };
                });
              }
              if (opts?.restoreDraftOnAbort !== false && !opts?.targetThreadId) {
                stNow.seedComposerDraft(trimmed, resolvedThread.id);
              }
            };
            if (cancelledDuringCompact || fatalCompactErr) {
              restorePreFlightAbort();
              if (fatalCompactErr) {
                stNow.pushToast(
                  "error",
                  `Pre-flight compaction rejected by provider (${fatalCompactErr.slice(0, 140)}). Check Settings → Providers.`,
                  {
                    actionLabel: "Open Providers",
                    onAction: () => stNow.openSettingsAtSection("providers"),
                    durationMs: 9000,
                  }
                );
              }
              return;
            }
            if (!ok) {
              stNow.pushToast(
                "info",
                `${resolvedThread.title}: pre-flight compaction skipped — dispatching with budgeted history`
              );
            }
            const dispatched = await stNow.sendUserMessage(trimmed, {
              targetThreadId: resolvedThread.id,
              skipAutoCompact: true,
              readOnlyOverride: opts?.readOnlyOverride,
              skipContextChips: opts?.skipContextChips,
              chipsOverride: chips,
              swarmSynthesisId: opts?.swarmSynthesisId,
              orchestrationModeOverride: opts?.orchestrationModeOverride,
            });
            if (!dispatched && get().workspaceRoot === startRoot && workspaceLifecycleSeq === startEpoch) {
              restorePreFlightAbort();
            }
          });
        return true;
      }

      // First determine target output allowance, select budget-fitting history using realistic schema overhead, then compute final safe output cap
      const initialTargetOut = clampRequestedMaxTokens(
        resolvedThread.config.maxTokens,
        effectiveMaxOutputLimit,
        effectiveMaxContext,
        promptReserveTokens + schemaBreakdown.toolSchemasTokens,
        effectiveDefaultOutputLimit
      );
      const budgetedMessages = selectHistoryForBudget(
        resolvedThread.messages,
        effectiveMaxContext,
        initialTargetOut,
        promptReserveTokens,
        schemaBreakdown.toolSchemasTokens
      );
      const safeOutputBudget = clampRequestedMaxTokens(
        resolvedThread.config.maxTokens,
        effectiveMaxOutputLimit,
        effectiveMaxContext,
        estimateThreadTokens(budgetedMessages) + promptReserveTokens + schemaBreakdown.toolSchemasTokens,
        effectiveDefaultOutputLimit
      );
      const dispatchedMaxTokens = resolvedThread.config.maxTokens === null ? null : safeOutputBudget;
      const history = budgetedMessages.map((m) => ({
        role: m.role,
        content: serializeMessageForHistory(m),
        reasoningContent: m.reasoningTrace || null,
      }));

      const userMsg: AgentMessage = {
        id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        role: "user",
        timestamp: nowHHMM(),
        content: trimmed,
        contextChips: chips.length > 0 ? chips : undefined,
      };

      const effectiveReadOnly =
        opts?.readOnlyOverride !== undefined
          ? opts.readOnlyOverride
          : (() => {
              if (resolvedThread.subagentReadOnly) return true;
              if (!resolvedThread.swarmId) return false;
              const owner = latestState.swarmSessions.find((sw) => sw.id === resolvedThread.swarmId);
              if (resolvedThread.swarmLaneRole === "coordinator") {
                return Boolean(owner?.readOnlyLanes);
              }
              const matchedLane = owner?.lanes.find((l) => l.threadId === resolvedThread.id);
              return matchedLane?.readOnly ?? owner?.readOnlyLanes ?? false;
            })();

      activeTurnRecoveryByThread.set(resolvedThread.id, {
        workspaceRoot: latestState.workspaceRoot,
        threadId: resolvedThread.id,
        prompt: trimmed,
        chips,
        readOnlyOverride: effectiveReadOnly,
        skipContextChips: opts?.skipContextChips,
        swarmSynthesisId: opts?.swarmSynthesisId,
        orchestrationModeOverride: opts?.orchestrationModeOverride,
        alreadyRetried: opts?.isOverflowRetry === true,
      });

      set((s) => {
        const shouldClear = shouldConsumeAttachedChips && !chipsAlreadyCleared;
        const nextChipsMap = shouldClear
          ? (() => {
              const copy = { ...s.attachedChipsByThread };
              delete copy[resolvedThread.id];
              return copy;
            })()
          : s.attachedChipsByThread;
        const nowStartedIso = new Date().toISOString();
        const ownsSwarmLane = s.swarmSessions.some((sw) =>
          sw.lanes.some((l) => l.threadId === resolvedThread.id)
        );
        const nextSwarmSessions = ownsSwarmLane
          ? s.swarmSessions.map((sw) => {
              if (!sw.lanes.some((l) => l.threadId === resolvedThread.id)) return sw;
              return {
                ...sw,
                status:
                  opts?.swarmSynthesisId || sw.status === "synthesizing"
                    ? sw.status
                    : ("running" as const),
                lanes: sw.lanes.map((l) =>
                  l.threadId === resolvedThread.id
                    ? {
                        ...l,
                        status: "running" as const,
                        lastError: undefined,
                        completedAt: undefined,
                        startedAt: l.startedAt ?? nowStartedIso,
                      }
                    : l
                ),
              };
            })
          : s.swarmSessions;
        const nextIntentNodes = ownsSwarmLane
          ? s.intentNodes.map((n) =>
              n.linkedThreadId === resolvedThread.id ? { ...n, status: "active" as const } : n
            )
          : s.intentNodes;
        return {
          attachedChipsByThread: nextChipsMap,
          attachedChips:
            shouldClear && s.activeThreadId === resolvedThread.id
              ? []
              : (nextChipsMap[s.activeThreadId] ?? s.attachedChips),
          swarmSessions: nextSwarmSessions,
          intentNodes: nextIntentNodes,
          auditLogs: [
          {
            id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
            timestamp: nowHHMM(),
            kind: "agent",
            verdict: "info",
            summary: `Turn dispatched (${resolvedThread.title}) -> ${resolvedThread.config.provider}/${effectiveModel}`,
            detail: `Mode: ${effectiveReadOnly ? "read-only" : resolvedThread.config.policy} · MaxOut: ${dispatchedMaxTokens === null ? `Auto (${safeOutputBudget})` : dispatchedMaxTokens} · History: ${history.length} msgs`,
          },
          ...s.auditLogs.slice(0, 199),
        ],
        threads: s.threads.map((t) =>
          t.id === resolvedThread.id
            ? {
                ...t,
                ...(t.parentThreadId ? { subagentStatus: "running" as const } : {}),
                maxContextTokens: effectiveMaxContext,
                maxOutputTokens: effectiveMaxOutputLimit ?? t.maxOutputTokens,
                contextTokens: Math.min(effectiveMaxContext, currentEstimatedTokens + promptReserveTokens),
                lastCompactionNotice: undefined,
                messages: [...t.messages, userMsg],
              }
            : t
        ),
        };
      });

      if (!isTauriRuntime()) {
        return true;
      }

      // Generate deterministic client runId synchronously BEFORE invoking Rust so stream events enforce strict runId ownership
      const startEpoch = workspaceLifecycleSeq;
      const dispatchSeq = (activeDispatchSeqByThread.get(resolvedThread.id) ?? 0) + 1;
      activeDispatchSeqByThread.set(resolvedThread.id, dispatchSeq);
      const clientRunId = generateClientId("run");
      if (opts?.swarmSynthesisId) {
        activeSynthesisRunIdBySwarm.set(opts.swarmSynthesisId, clientRunId);
      }
      set((s) => withThreadRun(s, resolvedThread.id, clientRunId));
      const attachedImages = chips
        .filter((c) => c.kind === "image" && typeof c.imageDataUrl === "string" && c.imageDataUrl.startsWith("data:image/"))
        .slice(0, 6)
        .map((c) => {
          const m = /^data:(image\/[a-z0-9.+-]+);base64,(.+)$/i.exec(c.imageDataUrl ?? "");
          if (!m) return null;
          return {
            mimeType: m[1].toLowerCase(),
            dataBase64: m[2],
            label: c.label || null,
          };
        })
        .filter((x): x is { mimeType: string; dataBase64: string; label: string | null } => x !== null);

      void syncPeerDirectoryToBackend(get())
        .then(async () => {
          if (
            workspaceLifecycleSeq !== startEpoch ||
            activeDispatchSeqByThread.get(resolvedThread.id) !== dispatchSeq ||
            (cancelledPendingSeqByThread.get(resolvedThread.id) ?? 0) >= dispatchSeq ||
            get().activeRunIdsByThread[resolvedThread.id] !== clientRunId
          ) {
            return null;
          }
          // Hydrate any remaining unopened `@file` chips from disk right before dispatching to Rust
          let finalContextSummary = contextSummary;
          if (chips.some((c) => c.kind === "file" && !c.payload && c.detail)) {
            const stHyd = get();
            const hydratedChips: ContextChip[] = [];
            let anyHydrated = false;
            for (const chip of chips) {
              if (chip.kind === "file" && !chip.payload && chip.detail) {
                try {
                  const resolvedPath = resolvePathWithinWorkspaceOrMounts(
                    stHyd.workspaceRoot,
                    stHyd.canonicalWorkspaceRoot,
                    stHyd.mountedFolders,
                    chip.detail
                  );
                  if (resolvedPath) {
                    const text = await ipc.readFileText(resolvedPath);
                    hydratedChips.push({ ...chip, payload: text.slice(0, 24_000) });
                    anyHydrated = true;
                    continue;
                  }
                } catch {
                  // Keep chip metadata even if file is unreadable
                }
              }
              hydratedChips.push(chip);
            }
            if (anyHydrated) {
              if (
                workspaceLifecycleSeq !== startEpoch ||
                activeDispatchSeqByThread.get(resolvedThread.id) !== dispatchSeq ||
                (cancelledPendingSeqByThread.get(resolvedThread.id) ?? 0) >= dispatchSeq ||
                get().activeRunIdsByThread[resolvedThread.id] !== clientRunId
              ) {
                return null;
              }
              finalContextSummary =
                buildQuarantinedContextSummary(
                  hydratedChips,
                  resolvedThread.config.quarantineTargetData,
                  6000
                ) ?? "";
              const rec = activeTurnRecoveryByThread.get(resolvedThread.id);
              if (rec) rec.chips = hydratedChips;
              set((s) => ({
                threads: s.threads.map((t) =>
                  t.id === resolvedThread.id
                    ? {
                        ...t,
                        messages: t.messages.map((m) =>
                          m.id === userMsg.id ? { ...m, contextChips: hydratedChips } : m
                        ),
                      }
                    : t
                ),
              }));
            }
          }
          // Re-read fresh thread & settings state post-await so any concurrent toggle during peer sync is honored
          const freshState = get();
          const freshThread = freshState.threads.find((t) => t.id === resolvedThread.id) ?? resolvedThread;
          const freshPreset =
            PROVIDER_PRESETS.find((p) => p.id === freshThread.config.provider) ?? preset;
          const freshBaseUrl = resolveProviderBaseUrl(freshState.providerBaseUrls, freshThread.config.provider);
          return ipc.startAgentTurn({
            threadId: freshThread.id,
            runId: clientRunId,
            engine: freshThread.config.engine,
            providerId: freshThread.config.provider,
            baseUrl: freshBaseUrl,
            providerBaseUrls: freshState.providerBaseUrls,
            allowInsecureTls: Boolean(freshState.settings.customProviderAllowInsecureTls),
            wireFormat: freshThread.config.wireFormat || freshPreset.wireFormat,
            modelId: effectiveModel,
            reasoningEffort: freshThread.config.reasoningEffort,
            thinkingTokenBudget: clampThinkingTokenBudget(freshThread.config.thinkingTokenBudget),
            persona: freshThread.config.persona,
            policy: freshThread.config.policy,
            orchestrationMode: opts?.orchestrationModeOverride ?? freshThread.config.orchestrationMode,
            temperature: freshThread.config.temperature,
            topP: freshThread.config.topP,
            topK: clampTopK(freshThread.config.topK),
            maxTokens: dispatchedMaxTokens,
            toolChoice: freshThread.config.toolChoice,
            responseFormat: freshThread.config.responseFormat,
            includeStreamUsage: freshThread.config.includeStreamUsage,
            sendStoreFalse: freshThread.config.sendStoreFalse,
            preserveReasoningInHistory: freshThread.config.preserveReasoningInHistory,
            maxCostMicroUsdc: clampMaxCostMicroUsdc(freshThread.config.maxCostMicroUsdc),
            chatTemplateKwargsJson: freshThread.config.chatTemplateKwargsJson || null,
            zdrEnabled: freshThread.config.zdrEnabled,
            scrubWorkerEnv: freshThread.config.scrubWorkerEnv,
            quarantineTargetData: freshThread.config.quarantineTargetData,
            enabledTools: freshThread.config.enabledTools,
            activeMcpServers: freshThread.config.activeMcpServers,
            terminalSnapshots: Object.values(freshState.terminalSnapshots).map((snap) => ({
              id: snap.tabId,
              sessionId: snap.sessionId ?? null,
              label: snap.label,
              cwd: snap.cwd,
              content: snap.recentOutput,
            })),
            maxAgentRps: Math.max(1, Math.min(120, Math.round(freshState.settings.maxAgentRps || 15))),
            mandatoryScopeAttestation: freshState.settings.mandatoryScopeAttestation,
            readOnlyMode: effectiveReadOnly,
            workspaceRoot: freshState.workspaceRoot,
            scopeRules: freshState.scopeRules,
            history,
            prompt: trimmed,
            images: attachedImages,
            contextSummary: finalContextSummary || null,
            maxContextTokens: effectiveMaxContext,
            maxOutputTokensLimit: effectiveMaxOutputLimit,
            defaultOutputTokens: effectiveDefaultOutputLimit,
            supportedParameters: liveMeta?.supportedParameters ?? [],
            reasoningEffortOptions: liveMeta?.reasoningEffortOptions ?? [],
            reasoningEffortAliases: liveMeta?.reasoningEffortAliases ?? {},
            inputMicroUsdcPerMillion: liveMeta?.inputMicroUsdcPerMillion ?? null,
            outputMicroUsdcPerMillion: liveMeta?.outputMicroUsdcPerMillion ?? null,
            autoCompactEnabled: freshThread.config.autoCompactEnabled,
            autoCompactThresholdPct: freshThread.config.autoCompactThresholdPct,
            maxToolRounds: freshThread.config.maxToolRounds,
            subagentDepth: freshThread.subagentDepth ?? (freshThread.parentThreadId ? 1 : 0),
            todoItems: freshThread.todoItems ?? [],
            todoNotes: freshThread.todoNotes ?? null,
            defaultSandboxRuntime: freshState.settings.sandboxMode || "none",
            availableReadyModels: (() => {
              const parentProv = freshThread.config.provider;
              const ownReady = (freshState.remoteModelsByProvider[parentProv] ?? [])
                .filter((m) => m.ready)
                .slice(0, 16)
                .map((m) => m.id);
              const crossReady: string[] = [];
              for (const presetItem of PROVIDER_PRESETS) {
                const pid = presetItem.id;
                if (pid === parentProv) continue;
                const isKeyless = pid === "ollama" || pid === "lmstudio";
                const isConfiguredCustom =
                  pid === "custom" && Boolean((freshState.providerBaseUrls[pid] ?? "").trim());
                const hasKey = Boolean(freshState.providerKeyStatuses[pid]?.hasKey);
                if (!isKeyless && !isConfiguredCustom && !hasKey) continue;
                const others = (freshState.remoteModelsByProvider[pid] ?? [])
                  .filter((m) => m.ready)
                  .slice(0, 6);
                for (const m of others) {
                  crossReady.push(`${pid}/${m.id}`);
                }
              }
              return [...ownReady, ...crossReady].slice(0, 32);
            })(),
          });
        })
        .then((runId) => {
          if (!runId) return;
          if (
            workspaceLifecycleSeq !== startEpoch ||
            (cancelledPendingSeqByThread.get(resolvedThread.id) ?? 0) >= dispatchSeq ||
            finishedRunIds.has(clientRunId)
          ) {
            recordFinishedRun(runId);
            ipc.cancelAgentTurn(runId).catch(() => {});
            if (workspaceLifecycleSeq === startEpoch) {
              set((s) =>
                s.activeRunIdsByThread[resolvedThread.id] === clientRunId
                  ? withThreadRun(s, resolvedThread.id, null)
                  : {}
              );
            }
            return;
          }
          if (finishedRunIds.has(runId)) {
            set((s) =>
              s.activeRunIdsByThread[resolvedThread.id] === clientRunId
                ? withThreadRun(s, resolvedThread.id, null)
                : {}
            );
          } else if (runId !== clientRunId) {
            if (opts?.swarmSynthesisId) {
              activeSynthesisRunIdBySwarm.set(opts.swarmSynthesisId, runId);
            }
            set((s) =>
              s.activeRunIdsByThread[resolvedThread.id] === clientRunId
                ? withThreadRun(s, resolvedThread.id, runId)
                : {}
            );
          }
        })
        .catch((err) => {
          activeTurnRecoveryByThread.delete(resolvedThread.id);
          recordFinishedRun(clientRunId);
          if (
            workspaceLifecycleSeq !== startEpoch ||
            (cancelledPendingSeqByThread.get(resolvedThread.id) ?? 0) >= dispatchSeq
          ) {
            if (workspaceLifecycleSeq === startEpoch) {
              set((s) =>
                s.activeRunIdsByThread[resolvedThread.id] === clientRunId
                  ? withThreadRun(s, resolvedThread.id, null)
                  : {}
              );
            }
            return;
          }
          const errStr = String(err);
          let swarmToAutoSynth: string | null = null;
          let rescuedCatchPrompt: string | null = null;
          set((s) => {
            const nextSessions = s.swarmSessions.map((sw) => {
              if (sw.coordinatorThreadId === resolvedThread.id) {
                activeSynthesisRunIdBySwarm.delete(sw.id);
                if (sw.status === "synthesizing") {
                  return { ...sw, status: "stopped" as const };
                }
              }
              if (!sw.lanes.some((l) => l.threadId === resolvedThread.id)) return sw;
              const nextLanes = sw.lanes.map((l) =>
                l.threadId === resolvedThread.id
                  ? { ...l, status: "error" as const, lastError: errStr, completedAt: new Date().toISOString() }
                  : l
              );
              const allDone = nextLanes.every((l) => l.status === "completed" || l.status === "error");
              const anyCompleted = nextLanes.some((l) => l.status === "completed");
              if (!sw.budgetExceeded && sw.status === "running" && allDone && anyCompleted) {
                if (s.activeRunIdsByThread[sw.coordinatorThreadId]) {
                  deferredAutoSynthSwarms.add(sw.id);
                  return { ...sw, lanes: nextLanes, status: "stopped" as const };
                }
                swarmToAutoSynth = sw.id;
                return { ...sw, lanes: nextLanes, status: "synthesizing" as const };
              }
              return {
                ...sw,
                lanes: nextLanes,
                status: allDone && !anyCompleted ? ("stopped" as const) : sw.status,
              };
            });
            const nextNodes = s.intentNodes.map((n) =>
              n.linkedThreadId === resolvedThread.id
                ? { ...n, status: "blocked" as const, detail: errStr.slice(0, 260) }
                : n
            );
            const qCleared = clearThreadPromptQueue(
              s.queuedPromptsByThread,
              s.queuedPromptItemsByThread,
              resolvedThread.id
            );
            if (qCleared.rescued) {
              rescuedCatchPrompt = qCleared.rescued;
            }
            const rescuedCatchChips = mergeRescuedChipsForThread(
              s.attachedChipsByThread,
              s.activeThreadId,
              resolvedThread.id,
              qCleared.rescuedChips
            );
            return {
              ...(s.activeRunIdsByThread[resolvedThread.id] === clientRunId
                ? withThreadRun(s, resolvedThread.id, null)
                : {}),
              ...(rescuedCatchChips ?? {}),
              queuedPromptsByThread: qCleared.queuedPromptsByThread,
              queuedPromptItemsByThread: qCleared.queuedPromptItemsByThread,
              swarmSessions: nextSessions,
              intentNodes: nextNodes,
              threads: s.threads.map((t) =>
                t.id === resolvedThread.id
                  ? {
                      ...t,
                      ...(t.parentThreadId ? { subagentStatus: "error" as const } : {}),
                      messages: [
                        ...t.messages,
                        {
                          id: `err-${Date.now()}`,
                          role: "assistant",
                          timestamp: nowHHMM(),
                          content: `**Runtime Error:** ${errStr}`,
                        },
                      ],
                    }
                  : t
              ),
            };
          });
          if (rescuedCatchPrompt) {
            get().seedComposerDraft(rescuedCatchPrompt, resolvedThread.id);
          }
          if (swarmToAutoSynth) {
            const sid = swarmToAutoSynth;
            setTimeout(() => {
              if (workspaceLifecycleSeq === startEpoch) {
                get().synthesizeSwarm(sid, { auto: true });
              }
            }, 150);
          }
        });
      return true;
    };

    const initialEffective = thread.config.customModelOverride.trim() || thread.config.modelId.trim();
    if (!initialEffective && isTauriRuntime()) {
      const startEpoch = workspaceLifecycleSeq;
      const dispatchSeq = (activeDispatchSeqByThread.get(thread.id) ?? 0) + 1;
      activeDispatchSeqByThread.set(thread.id, dispatchSeq);
      const pendingToken = `pending:sync:${dispatchSeq}`;
      const clearNow = shouldConsumeAttachedChips && capturedChips.length > 0;
      set((s) => {
        if (!clearNow) return withThreadRun(s, thread.id, pendingToken);
        const nextMap = { ...s.attachedChipsByThread };
        delete nextMap[thread.id];
        return {
          ...withThreadRun(s, thread.id, pendingToken),
          attachedChipsByThread: nextMap,
          attachedChips: nextMap[s.activeThreadId] ?? [],
        };
      });
      void get()
        .syncProviderModels(thread.config.provider)
        .then(() => {
          if (
            workspaceLifecycleSeq !== startEpoch ||
            (cancelledPendingSeqByThread.get(thread.id) ?? 0) >= dispatchSeq
          ) {
            if (workspaceLifecycleSeq === startEpoch) {
              set((s) =>
                s.activeRunIdsByThread[thread.id] === pendingToken
                  ? withThreadRun(s, thread.id, null)
                  : {}
              );
            }
            return;
          }
          set((s) =>
            s.activeRunIdsByThread[thread.id] === pendingToken
              ? withThreadRun(s, thread.id, null)
              : {}
          );
          const refreshed = get().threads.find((t) => t.id === thread.id);
          if (refreshed) {
            dispatchWithResolvedModel(refreshed, capturedChips, clearNow);
          } else {
            rollbackSwarmOnAbort(thread.id);
          }
        });
      return true;
    }

    return dispatchWithResolvedModel(thread, capturedChips, false);
  },

  addScopeRule: (pattern, mode, note) => {
    const clean = pattern.trim();
    if (!clean) return;
    set((s) => {
      scopeRulesSeq += 1;
      const existingIdx = s.scopeRules.findIndex(
        (r) => r.mode === mode && r.pattern.toLowerCase() === clean.toLowerCase()
      );
      const next =
        existingIdx >= 0
          ? s.scopeRules.map((r, i) =>
              i === existingIdx ? { ...r, enabled: true, note: note !== undefined ? note : r.note } : r
            )
          : [...s.scopeRules, { id: generateClientId("rule"), pattern: clean, mode, enabled: true, note }];
      ipc
        .updateProxyScopeRules(next, { workspaceRoot: s.workspaceRoot, seq: scopeRulesSeq })
        .catch((err) => {
          get().pushToast("warning", `Failed syncing scope rule to live proxy/agent: ${String(err)}`);
        });
      return { scopeRules: next };
    });
    void get().persistToSqlite();
  },

  updateScopeRule: (id, patch) => {
    set((s) => {
      scopeRulesSeq += 1;
      const next = s.scopeRules.map((r) => {
        if (r.id !== id) return r;
        const nextPattern = patch.pattern !== undefined ? patch.pattern.trim() || r.pattern : r.pattern;
        return {
          ...r,
          ...patch,
          pattern: nextPattern,
        };
      });
      ipc
        .updateProxyScopeRules(next, { workspaceRoot: s.workspaceRoot, seq: scopeRulesSeq })
        .catch((err) => {
          get().pushToast("warning", `Failed syncing scope update to live proxy/agent: ${String(err)}`);
        });
      return { scopeRules: next };
    });
    void get().persistToSqlite();
  },

  toggleScopeRule: (id) => {
    set((s) => {
      scopeRulesSeq += 1;
      const next = s.scopeRules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r));
      ipc
        .updateProxyScopeRules(next, { workspaceRoot: s.workspaceRoot, seq: scopeRulesSeq })
        .catch((err) => {
          get().pushToast("warning", `Failed syncing scope toggle to live proxy/agent: ${String(err)}`);
        });
      return { scopeRules: next };
    });
    void get().persistToSqlite();
  },

  removeScopeRule: (id) => {
    set((s) => {
      scopeRulesSeq += 1;
      const next = s.scopeRules.filter((r) => r.id !== id);
      ipc
        .updateProxyScopeRules(next, { workspaceRoot: s.workspaceRoot, seq: scopeRulesSeq })
        .catch((err) => {
          get().pushToast("warning", `Failed syncing scope removal to live proxy/agent: ${String(err)}`);
        });
      return { scopeRules: next };
    });
    void get().persistToSqlite();
  },

  createFinding: () => {
    const id = allocateNextFindingId(get().findings);
    const item: FindingItem = {
      id,
      title: "Untitled Security Finding",
      severity: "medium",
      cvss: 5.3,
      status: "draft",
      target: "",
      description: "",
      sourceSinkTrace: [],
      poc: "",
      remediation: "",
    };
    set((s) => ({ findings: [item, ...s.findings] }));
    void get().persistToSqlite();
    get().openSpecialTab("finding", `finding:${item.id}`, `${item.id.toUpperCase()} · Finding`, {
      findingId: item.id,
      subtitle: "MEDIUM · draft",
    });
    return item;
  },

  promoteAndOpenFinding: (partial) => {
    const id = allocateNextFindingId(get().findings);
    const severity = partial.severity ?? "medium";
    const status = partial.status ?? "draft";
    const item: FindingItem = {
      id,
      title: partial.title.trim() || "Untitled Security Finding",
      severity,
      cvss: typeof partial.cvss === "number" && Number.isFinite(partial.cvss) ? partial.cvss : defaultCvssForSeverity(severity),
      cvssVector: partial.cvssVector,
      status,
      cwe: partial.cwe,
      verificationStatus: partial.verificationStatus,
      filePath: partial.filePath,
      lineNumber: partial.lineNumber,
      target: partial.target ?? "",
      description: partial.description ?? "",
      sourceSinkTrace: partial.sourceSinkTrace ?? [],
      poc: partial.poc ?? "",
      pocCommand: partial.pocCommand,
      evidenceHttpIds: partial.evidenceHttpIds,
      checkpointId: partial.checkpointId,
      remediation: partial.remediation ?? "",
    };
    set((s) => ({ findings: [item, ...s.findings] }));
    void get().persistToSqlite();
    get().openSpecialTab(
      "finding",
      `finding:${item.id}`,
      `${item.id.toUpperCase()} · ${item.title.slice(0, 22)}`,
      {
        findingId: item.id,
        subtitle: `${item.severity.toUpperCase()} · ${item.status}${item.target ? ` · ${item.target.slice(0, 32)}` : ""}`,
      }
    );
    get().pushToast("success", `Promoted to ${item.id.toUpperCase()}`);
    return item;
  },

  promoteSastToFinding: (diag) => {
    const normDiagPath = (diag.filePath || "").replace(/\\/g, "/");
    const ruleBracketExact = `[${diag.ruleId}]`;
    const ruleBracketCwe = `[${diag.ruleId} ·`;
    const existing = get().findings.find((f) => {
      const normFindingPath = (f.filePath ?? "").replace(/\\/g, "/");
      const matchesRule =
        f.title.startsWith(ruleBracketExact) || f.title.startsWith(ruleBracketCwe);
      return normFindingPath === normDiagPath && f.lineNumber === diag.lineNumber && matchesRule;
    });
    if (existing) {
      get().openSpecialTab(
        "finding",
        `finding:${existing.id}`,
        `${existing.id.toUpperCase()} · ${existing.title.slice(0, 22)}`,
        {
          findingId: existing.id,
          subtitle: `${existing.severity.toUpperCase()} · ${existing.status}${existing.target ? ` · ${existing.target.slice(0, 32)}` : ""}`,
        }
      );
      get().pushToast("info", `Opened existing finding ${existing.id.toUpperCase()} for ${diag.ruleId}`);
      return existing;
    }
    const id = allocateNextFindingId(get().findings);
    const normRel = (diag.relativePath || diag.filePath).replace(/\\/g, "/");
    const cweTag = diag.cwe ? ` · ${diag.cwe}` : "";
    const item: FindingItem = {
      id,
      title: `[${diag.ruleId}${cweTag}] ${diag.title}`,
      severity: diag.severity,
      cvss: defaultCvssForSeverity(diag.severity),
      status: "draft",
      cwe: diag.cwe,
      filePath: diag.filePath,
      lineNumber: diag.lineNumber,
      target: `${normRel}:${diag.lineNumber}`,
      description: `Detected by ${diag.scanner} (${diag.ruleId}${cweTag}) at ${normRel}:${diag.lineNumber}:${diag.column}. Verify reachability from untrusted inputs before confirming.`,
      sourceSinkTrace: [
        `${normRel}:${diag.lineNumber}:${diag.column} — ${diag.snippet || diag.title}`,
      ],
      poc: "",
      remediation: diag.remediation,
    };
    set((s) => ({ findings: [item, ...s.findings] }));
    void get().persistToSqlite();
    get().openSpecialTab(
      "finding",
      `finding:${item.id}`,
      `${item.id.toUpperCase()} · ${item.title.slice(0, 22)}`,
      { findingId: item.id }
    );
    get().pushToast("success", `Promoted ${diag.ruleId} to ${item.id.toUpperCase()}`);
    return item;
  },

  updateFinding: (id, patch) => {
    set((s) => {
      const nextFindings = s.findings.map((f) => (f.id === id ? { ...f, ...patch } : f));
      const updated = nextFindings.find((f) => f.id === id);
      const nextUpdatedAt = { ...s.findingAgentUpdatedAt };
      delete nextUpdatedAt[id];
      return {
        findings: nextFindings,
        findingAgentUpdatedAt: nextUpdatedAt,
        openTabs: s.openTabs.map((t) =>
          t.findingId === id && updated
            ? {
                ...t,
                title: `${id.toUpperCase()} · ${updated.title.slice(0, 22)}`,
                subtitle: `${updated.severity.toUpperCase()} · ${updated.status}${updated.target ? ` · ${updated.target.slice(0, 32)}` : ""}`,
              }
            : t
        ),
      };
    });
    void get().persistToSqlite();
  },

  deleteFinding: (id) => {
    const ws = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    set((s) => {
      const deletedIds = new Set(s.openTabs.filter((t) => t.findingId === id).map((t) => t.id));
      const nextTabs = s.openTabs.filter((t) => t.findingId !== id);
      const activeDeleted = s.activeTabId !== null && deletedIds.has(s.activeTabId);
      const splitDeleted = s.splitTabId !== null && deletedIds.has(s.splitTabId);
      const nextSplit = splitDeleted ? null : s.splitTabId;
      const nextPending = prunePendingCloseConfirm(s.pendingCloseConfirm, nextTabs);
      const nextChipsMap = pruneChipsMap(
        s.attachedChipsByThread,
        (c) => c.kind === "finding" && (c.id === `finding:${id}` || c.id === id)
      );
      const nextNodes = s.intentNodes.map((n) =>
        n.linkedFindingId === id ? { ...n, linkedFindingId: undefined } : n
      );
      const nextAgentUpd = { ...s.findingAgentUpdatedAt };
      delete nextAgentUpd[id];
      return {
        findings: s.findings.filter((f) => f.id !== id),
        findingAgentUpdatedAt: nextAgentUpd,
        intentNodes: nextNodes,
        openTabs: nextTabs,
        activeTabId: activeDeleted ? (nextTabs[nextTabs.length - 1]?.id ?? null) : s.activeTabId,
        splitTabId: nextSplit,
        focusedEditorPane: splitDeleted ? "primary" : s.focusedEditorPane,
        pendingCloseConfirm: nextPending,
        agentActivity: pruneTouchedTabs(s.agentActivity, nextTabs),
        attachedChipsByThread: nextChipsMap,
        attachedChips: nextChipsMap[s.activeThreadId] ?? [],
        ...normalizePeekOpen(s, nextTabs, nextPending),
      };
    });
    // Serialize Rust finding deletion acknowledgement strictly ahead of SQLite snapshot persistence
    // so recent_agent_findings can never resurrect a user-deleted agent finding.
    if (ws) {
      void ipc
        .acknowledgeFindingDeleted(ws, id)
        .catch(() => {})
        .finally(() => {
          if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === ws) {
            void get().persistToSqlite();
          }
        });
    } else {
      void get().persistToSqlite();
    }
  },

  addIntentNode: (opts) => {
    const existing = get().intentNodes;
    const parent = opts?.parentId ? existing.find((n) => n.id === opts.parentId) : undefined;
    const siblingCount = existing.filter((n) => (n.parentId ?? "") === (parent?.id ?? "")).length;
    const id = `node-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
    const node: IntentNode = {
      id,
      label: opts?.label?.trim() || (parent ? `Task ${existing.length + 1}` : "Workspace Objective"),
      role: opts?.role ?? (parent ? "worker" : "objective"),
      status: opts?.status ?? "queued",
      model: opts?.model,
      detail: opts?.detail ?? "Describe the goal, verification checks, or artifacts for this step.",
      x:
        typeof opts?.x === "number" && Number.isFinite(opts.x)
          ? Math.max(12, Math.round(opts.x))
          : parent
            ? parent.x + 288
            : 36,
      y:
        typeof opts?.y === "number" && Number.isFinite(opts.y)
          ? Math.max(12, Math.round(opts.y))
          : parent
            ? parent.y + siblingCount * 100
            : 32 + siblingCount * 100,
      parentId: parent?.id,
    };
    set((s) => ({ intentNodes: [...s.intentNodes, node] }));
    void get().persistToSqlite();
    return node;
  },

  updateIntentNode: (id, patch) => {
    set((s) => {
      if ("parentId" in patch) {
        const nextParent = patch.parentId?.trim() || undefined;
        if (nextParent) {
          if (!s.intentNodes.some((n) => n.id === nextParent)) return s;
          if (wouldCreateCycle(s.intentNodes, id, nextParent)) return s;
        }
      }
      return {
        intentNodes: s.intentNodes.map((n) => {
          if (n.id !== id) return n;
          const nextX =
            patch.x !== undefined && Number.isFinite(patch.x) ? Math.max(12, Math.round(patch.x)) : n.x;
          const nextY =
            patch.y !== undefined && Number.isFinite(patch.y) ? Math.max(12, Math.round(patch.y)) : n.y;
          return {
            ...n,
            ...patch,
            x: nextX,
            y: nextY,
            parentId: "parentId" in patch ? (patch.parentId?.trim() || undefined) : n.parentId,
          };
        }),
      };
    });
    void get().persistToSqlite();
  },

  moveIntentNode: (id, x, y) =>
    set((s) => ({
      intentNodes: s.intentNodes.map((n) =>
        n.id === id
          ? {
              ...n,
              x: Number.isFinite(x) ? Math.max(12, Math.round(x)) : n.x,
              y: Number.isFinite(y) ? Math.max(12, Math.round(y)) : n.y,
            }
          : n
      ),
    })),

  deleteIntentNode: (id) => {
    set((s) => {
      const target = s.intentNodes.find((n) => n.id === id);
      if (!target) return s;
      const fallbackParent = target.parentId;
      return {
        intentNodes: s.intentNodes
          .filter((n) => n.id !== id)
          .map((n) => (n.parentId === id ? { ...n, parentId: fallbackParent } : n)),
        swarmSessions: s.swarmSessions.map((sw) => ({
          ...sw,
          objectiveNodeId: sw.objectiveNodeId === id ? "" : sw.objectiveNodeId,
          plannerNodeId: sw.plannerNodeId === id ? "" : sw.plannerNodeId,
          synthesisNodeId: sw.synthesisNodeId === id ? undefined : sw.synthesisNodeId,
          lanes: sw.lanes.map((l) => (l.nodeId === id ? { ...l, nodeId: "" } : l)),
        })),
      };
    });
    void get().persistToSqlite();
  },

  autoLayoutIntentGraph: () =>
    set((s) => ({
      intentNodes: layoutIntentGraph(s.intentNodes),
    })),

  loadStarterIntentGraph: () => {
    set((s) => {
      const starter: IntentNode[] = [
        {
          id: "obj-root",
          label: "Workspace Review Objective",
          role: "objective",
          status: "active",
          detail: "Map repository architecture, run static analysis, and verify tests & build health.",
          x: 36,
          y: 32,
        },
        {
          id: "plan-map",
          label: "Architecture & Entry Points",
          role: "planner",
          status: "queued",
          parentId: "obj-root",
          detail: "Inspect package layout, IPC boundaries, and configuration wiring across modules.",
          x: 324,
          y: 32,
        },
        {
          id: "work-sast",
          label: "Static Code & Dependency Audit",
          role: "worker",
          status: "queued",
          parentId: "plan-map",
          detail: "Run defensive SAST diagnostics, check path confinement, and verify error handling.",
          x: 612,
          y: 32,
        },
        {
          id: "work-tests",
          label: "Build, Lint & Regression Checks",
          role: "worker",
          status: "queued",
          parentId: "plan-map",
          detail: "Execute unit test suites, strict typechecks, and clippy lints with zero warnings.",
          x: 612,
          y: 132,
        },
      ];
      return {
        intentNodes: layoutIntentGraph(starter),
        swarmSessions: s.swarmSessions.map((sw) => ({
          ...sw,
          objectiveNodeId: "",
          plannerNodeId: "",
          synthesisNodeId: undefined,
          lanes: sw.lanes.map((l) => ({ ...l, nodeId: "" })),
        })),
      };
    });
    void get().persistToSqlite();
  },

  clearIntentGraph: () => {
    set((s) => ({
      intentNodes: [],
      swarmSessions: s.swarmSessions.map((sw) => ({
        ...sw,
        objectiveNodeId: "",
        plannerNodeId: "",
        synthesisNodeId: undefined,
        lanes: sw.lanes.map((l) => ({ ...l, nodeId: "" })),
      })),
    }));
    void get().persistToSqlite();
  },

  setDetectedTools: (detectedTools) => set({ detectedTools }),
  setSastDiagnostics: (sastDiagnostics) => {
    sastFullScanSeq += 1;
    sastFileRefreshSeq.clear();
    const capped = sastDiagnostics.length > 2000 ? sastDiagnostics.slice(0, 2000) : sastDiagnostics;
    set({ sastDiagnostics: capped });
  },
  sastBaselineVersion: 0,
  bumpSastBaselineVersion: () => set((s) => ({ sastBaselineVersion: s.sastBaselineVersion + 1 })),

  refreshWorkspaceSastDiagnostics: async (opts) => {
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    if (!startRoot || !isTauriRuntime()) return;
    const myFullSeq = ++sastFullScanSeq;
    sastFileRefreshSeq.clear();
    set({ sastScanRunning: true });
    try {
      const [freshSast, freshWeb3] = await Promise.all([
        ipc.runSastScan(startRoot),
        ipc.runWeb3SecurityScan(startRoot).catch(() => [] as SastDiagnostic[]),
      ]);
      const freshAll = [...freshSast, ...freshWeb3];
      const nonBuiltinBefore = get().sastDiagnostics.filter(
        (d) => {
          const sc = d.scanner.toLowerCase();
          return sc !== "abliterated-sast" && sc !== "abliterated-web3" && sc !== "web3-security-scan";
        }
      );
      const filteredNonBuiltin =
        nonBuiltinBefore.length > 0
          ? await ipc.filterDiagnosticsByIgnore(startRoot, nonBuiltinBefore).catch(() => nonBuiltinBefore)
          : [];
      if (
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== startRoot ||
        sastFullScanSeq !== myFullSeq
      ) {
        return;
      }
      const combined = [...freshAll, ...filteredNonBuiltin];
      set({
        sastDiagnostics: combined.length > 2000 ? combined.slice(0, 2000) : combined,
        sastLastScannedAt: Date.now(),
      });
    } catch (err) {
      if (opts?.throwOnError) {
        throw err;
      }
      // Non-fatal background workspace SAST refresh failure
    } finally {
      if (sastFullScanSeq === myFullSeq && workspaceLifecycleSeq === startEpoch) {
        set({ sastScanRunning: false });
      }
    }
  },

  revalidateSastAfterIgnoreChange: async () => {
    await get().refreshWorkspaceSastDiagnostics();
  },

  refreshFileSastDiagnostics: async (filePath) => {
    const startRoot = get().workspaceRoot;
    const startCanon = get().canonicalWorkspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const startFullSeq = sastFullScanSeq;
    if (!startRoot || !filePath) return;
    const resolved = resolvePathWithinWorkspaceOrMounts(
      startRoot,
      startCanon,
      get().mountedFolders,
      filePath
    );
    if (!resolved) return;
    const relNorm = relativeToRoot(startRoot, resolved).replace(/\\/g, "/").toLowerCase();

    // Saving root .abliteratedrules validates prompt budget & notifies operator
    if (relNorm === ".abliteratedrules") {
      const openTab = findOpenEditorTab(get().openTabs, resolved);
      const bytes = utf8ByteLength(openTab?.content ?? "");
      if (bytes > MAX_ABLITERATED_RULES_BYTES) {
        get().pushToast(
          "info",
          `.abliteratedrules is ${(bytes / 1024).toFixed(1)} KiB — agent prompts truncate beyond 16 KiB`
        );
      } else {
        get().announce("Updated .abliteratedrules — active on next agent turn", "verbose");
      }
      return;
    }

    // Saving root .abliteratedignore validates syntax and triggers full workspace SAST + Web3/SARIF re-evaluation
    if (relNorm === ".abliteratedignore") {
      const openTab = findOpenEditorTab(get().openTabs, resolved);
      if (openTab?.content !== undefined) {
        const validation = parseAbliteratedIgnore(openTab.content);
        if (validation.warnings.length > 0) {
          const first = validation.warnings[0];
          const where = first.line > 0 ? `L${first.line}: ` : "";
          get().pushToast(
            "info",
            `.abliteratedignore has ${validation.warnings.length} warning${validation.warnings.length === 1 ? "" : "s"} (${where}${first.reason})`
          );
        }
      }
      if (!isTauriRuntime()) return;
      const myFullSeq = ++sastFullScanSeq;
      try {
        const [freshSastAll, freshWeb3All] = await Promise.all([
          ipc.runSastScan(startRoot),
          ipc.runWeb3SecurityScan(startRoot).catch(() => [] as SastDiagnostic[]),
        ]);
        const freshAll = [...freshSastAll, ...freshWeb3All];
        const nonBuiltinBefore = get().sastDiagnostics.filter((d) => {
          const sc = d.scanner.toLowerCase();
          return sc !== "abliterated-sast" && sc !== "abliterated-web3" && sc !== "web3-security-scan";
        });
        const filteredNonBuiltin =
          nonBuiltinBefore.length > 0
            ? await ipc.filterDiagnosticsByIgnore(startRoot, nonBuiltinBefore).catch(() => nonBuiltinBefore)
            : [];
        if (
          workspaceLifecycleSeq !== startEpoch ||
          get().workspaceRoot !== startRoot ||
          sastFullScanSeq !== myFullSeq
        ) {
          return;
        }
        const combined = [...freshAll, ...filteredNonBuiltin];
        set({ sastDiagnostics: combined.length > 2000 ? combined.slice(0, 2000) : combined });
        get().announce(
          `Re-evaluated workspace SAST & Web3 rules (${combined.length} diagnostic${combined.length === 1 ? "" : "s"})`
        );
      } catch {
        // Non-fatal full rescan failure
      }
      return;
    }

    if (!isTauriRuntime()) return;
    const fileKey = normalizeSastRefreshKey(resolved);
    if (!fileKey) return;
    const mySeq = (sastFileRefreshSeq.get(fileKey) ?? 0) + 1;
    sastFileRefreshSeq.set(fileKey, mySeq);
    try {
      const isWeb3File = /(?:\.(?:sol|vy|cairo|move|rs|yul|huff|circom|nr)|[\\/]cargo\.toml|^cargo\.toml)$/i.test(resolved);
      const [freshSastFile, freshWeb3File] = await Promise.all([
        ipc.runSastScan(startRoot, resolved),
        isWeb3File ? ipc.runWeb3SecurityScan(startRoot, resolved).catch(() => [] as SastDiagnostic[]) : Promise.resolve([] as SastDiagnostic[]),
      ]);
      if (
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== startRoot ||
        sastFullScanSeq !== startFullSeq ||
        sastFileRefreshSeq.get(fileKey) !== mySeq
      ) {
        return;
      }
      set((s) => {
        const afterSast = replaceBuiltinDiagnosticsUnderPath(s.sastDiagnostics, resolved, freshSastFile);
        if (!isWeb3File) return { sastDiagnostics: afterSast };
        const withoutOldWeb3 = afterSast.filter((d) => {
          const sc = d.scanner.toLowerCase();
          return (
            (sc !== "abliterated-web3" && sc !== "web3-security-scan") ||
            !pathsEqualCrossPlatform(d.filePath, resolved)
          );
        });
        const merged = [...withoutOldWeb3, ...freshWeb3File];
        return { sastDiagnostics: merged.length > 2000 ? merged.slice(0, 2000) : merged };
      });
    } catch {
      // Non-fatal incremental SAST failure (e.g. file moved/deleted or outside root)
    }
  },

  openOrCreateWorkspacePolicyFile: async (kind) => {
    const startRoot = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const fileName = kind === "rules" ? ".abliteratedrules" : ".abliteratedignore";
    const template =
      kind === "rules" ? DEFAULT_ABLITERATED_RULES_TEMPLATE : DEFAULT_ABLITERATED_IGNORE_TEMPLATE;
    if (!startRoot) {
      get().pushToast("info", `Open a workspace folder first to edit ${fileName}`);
      return false;
    }
    const fullPath = joinPath(startRoot, fileName);
    const existingTab = findOpenEditorTab(get().openTabs, fullPath);
    if (existingTab) {
      get().setActiveTab(existingTab.id);
      get().announce(`Focused ${fileName}`);
      return true;
    }
    if (!isTauriRuntime()) {
      get().openFileTab(fullPath, template);
      get().pushToast("info", `Opened ${fileName} starter template (preview mode)`);
      get().announce(`Opened ${fileName}`);
      return true;
    }
    const flightKey = `${startRoot}\0${kind}`;
    if (policyFileInFlight.has(flightKey)) return false;
    policyFileInFlight.add(flightKey);
    try {
      const entries = await ipc.listDirectory(startRoot, true);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      const existingEntry = entries.find((e) => e.name === fileName);
      if (existingEntry) {
        if (existingEntry.isDir) {
          get().pushToast("error", `Cannot open ${fileName}: a directory with that name exists in workspace root`);
          return false;
        }
        const text = await ipc.readFileText(fullPath);
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
        const openNow = findOpenEditorTab(get().openTabs, fullPath);
        if (openNow) {
          get().setActiveTab(openNow.id);
          return true;
        }
        get().openFileTab(fullPath, text);
        if (kind === "ignore") {
          const validation = parseAbliteratedIgnore(text);
          if (validation.warnings.length > 0) {
            const first = validation.warnings[0];
            const where = first.line > 0 ? `L${first.line}: ` : "";
            get().pushToast(
              "info",
              `Opened ${fileName} (${validation.totalRules} rule${validation.totalRules === 1 ? "" : "s"}, ${validation.warnings.length} warning${validation.warnings.length === 1 ? "" : "s"}: ${where}${first.reason})`
            );
          }
        }
        get().announce(`Opened ${fileName}`);
        return true;
      }
      // Atomic no-clobber creation via O_EXCL followed by atomic write
      await ipc.createEntry(fullPath, false, startRoot);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      await ipc.writeFileText(fullPath, template);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      get().bumpExplorerRefresh();
      const openNow = findOpenEditorTab(get().openTabs, fullPath);
      if (openNow) {
        get().setActiveTab(openNow.id);
        return true;
      }
      get().openFileTab(fullPath, template);
      get().pushToast("success", `Created starter ${fileName} in workspace root`);
      get().announce(`Created and opened ${fileName}`);
      return true;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        get().pushToast("error", `Failed opening ${fileName}: ${String(e)}`);
      }
      return false;
    } finally {
      policyFileInFlight.delete(flightKey);
    }
  },

  exportExecutiveDefensiveReport: async (format, opts) => {
    const st = get();
    const startRoot = st.workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    const baseline = loadWorkspaceSastBaseline(startRoot);
    const includeSast = opts?.includeSast ?? true;
    const newOnly = opts?.newOnly ?? false;
    const combined = buildExecutiveReportFindings(st.findings, st.sastDiagnostics, baseline, {
      includeSast,
      newOnly,
    });
    const dateStamp = new Date().toISOString().slice(0, 10);
    const ext = format === "html" ? "html" : format === "sarif" ? "sarif" : "md";
    const defaultName = `abliterated-defensive-audit-${dateStamp}.${ext}`;

    if (!isTauriRuntime()) {
      if (format !== "markdown") {
        get().pushToast(
          "info",
          `${format.toUpperCase()} export requires the Tauri desktop runtime — use Markdown export in browser preview.`
        );
        return false;
      }
      const md = renderExecutiveAuditFallbackMarkdown({
        engagementName: st.engagementName,
        workspaceName: startRoot ? pathBasename(startRoot) : "workspace",
        findings: st.findings,
        diagnostics: includeSast ? st.sastDiagnostics : [],
        scopeRules: st.scopeRules,
        baseline,
        newOnly,
      });
      const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = defaultName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      get().pushToast("success", `Exported Executive Defensive Audit (${defaultName})`);
      get().announce("Exported Executive Defensive Audit Markdown");
      return true;
    }

    try {
      const outPath = await ipc.pickSaveReportPath(
        defaultName,
        `Export Executive Defensive Audit (${format.toUpperCase()})`
      );
      if (!outPath) return false;
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      await ipc.exportReport({
        engagementName: st.engagementName,
        workspaceRoot: startRoot,
        format,
        outputPath: outPath,
        scopeRules: st.scopeRules,
        findings: combined,
      });
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      get().pushToast(
        "success",
        `Exported ${format.toUpperCase()} defensive audit (${combined.length} item${combined.length === 1 ? "" : "s"}) to ${pathBasename(outPath)}`
      );
      get().announce(`Exported ${format.toUpperCase()} defensive audit report`);
      return true;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        get().pushToast("error", `Executive report export failed: ${String(e)}`);
      }
      return false;
    }
  },
  exportWorkspaceSbomCyclonedx: async () => {
    const st = get();
    const startRoot = st.workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    if (!startRoot) {
      get().pushToast("info", "Open a workspace folder first to export a CycloneDX 1.5 SBOM");
      get().announce("No workspace open for SBOM export");
      return false;
    }
    if (!isTauriRuntime()) {
      get().pushToast(
        "info",
        "CycloneDX 1.5 SBOM export requires the Tauri desktop runtime."
      );
      return false;
    }
    if (sbomExportInFlight) return false;
    sbomExportInFlight = true;
    const dateStamp = new Date().toISOString().slice(0, 10);
    const defaultName = `abliterated-sbom-${dateStamp}.cdx.json`;
    try {
      const outPath = await ipc.pickSaveReportPath(
        defaultName,
        "Export Workspace SBOM (CycloneDX 1.5 JSON)"
      );
      if (!outPath) return false;
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      const res = await ipc.exportWorkspaceSbomCyclonedx(startRoot, outPath);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return false;
      get().pushToast(
        "success",
        `Exported CycloneDX 1.5 SBOM (${res.totalComponents} deps across ${res.manifestsScanned} manifest${res.manifestsScanned === 1 ? "" : "s"}) to ${pathBasename(outPath)}`
      );
      get().announce(`Exported CycloneDX 1.5 SBOM with ${res.totalComponents} components`);
      return true;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        get().pushToast("error", `SBOM export failed: ${String(e)}`);
      }
      return false;
    } finally {
      sbomExportInFlight = false;
    }
  },
  addScannerRows: (rows) =>
    set((s) => ({ scannerRows: [...rows, ...s.scannerRows].slice(0, 300) })),
  promoteScannerRowToFinding: (row) => {
    const sevMap: Record<string, FindingItem["severity"]> = {
      critical: "critical",
      high: "high",
      medium: "medium",
      low: "low",
      info: "info",
    };
    const sev = sevMap[row.severity.toLowerCase()] ?? "medium";
    const cvssBySev: Record<FindingItem["severity"], number> = {
      critical: 9.1,
      high: 7.5,
      medium: 5.3,
      low: 3.1,
      info: 0.0,
    };
    const item = get().createFinding();
    get().updateFinding(item.id, {
      title: `[${row.tool.toUpperCase()}] ${row.title}`,
      severity: sev,
      cvss: cvssBySev[sev],
      target: row.target,
      filePath: row.filePath ?? undefined,
      lineNumber: row.lineNumber ?? undefined,
      description: row.detail,
      sourceSinkTrace: [
        `Scanner: ${row.tool}`,
        `Target: ${row.target}`,
        row.detail,
      ],
    });
    get().pushToast("success", `Promoted ${row.tool} row to Finding ${item.id.toUpperCase()}`);
  },
  addCapturedHttpRecord: (rec) =>
    set((s) => {
      const originWs = rec.workspaceRoot?.trim();
      if (s.workspaceRoot) {
        if (!originWs && isTauriRuntime()) {
          return s;
        }
        if (originWs) {
          const matchesRaw = pathsEqualCrossPlatform(originWs, s.workspaceRoot);
          const matchesCanon = Boolean(
            s.canonicalWorkspaceRoot && pathsEqualCrossPlatform(originWs, s.canonicalWorkspaceRoot)
          );
          if (!matchesRaw && !matchesCanon) {
            return s;
          }
        }
      }
      return { httpRecords: [rec, ...s.httpRecords.slice(0, 499)] };
    }),
  addInterceptedRequest: (req) => {
    const curSt = get();
    if (curSt.interceptQueue.some((item) => item.id === req.id)) {
      return;
    }
    const originWs = req.workspaceRoot?.trim();
    if (curSt.workspaceRoot) {
      if (!originWs && isTauriRuntime()) {
        return;
      }
      if (originWs) {
        const matchesRaw = pathsEqualCrossPlatform(originWs, curSt.workspaceRoot);
        const matchesCanon = Boolean(
          curSt.canonicalWorkspaceRoot && pathsEqualCrossPlatform(originWs, curSt.canonicalWorkspaceRoot)
        );
        if (!matchesRaw && !matchesCanon) {
          return;
        }
      }
    }
    const inHarness = curSt.shellMode === "harness";
    const stamped: InterceptedRequest = {
      ...req,
      receivedAtMs: req.receivedAtMs ?? Date.now(),
    };
    set((s) => ({
      interceptQueue: [...s.interceptQueue, stamped],
      ...(!inHarness ? { bottomOpen: true, activeBottomTab: "proxy-stream" as const } : {}),
      agentActivity: inHarness ? withDrawerUnseen(s, "proxy-stream", "high") : s.agentActivity,
      ...(s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
    }));
    notifyDesktopIfUnfocused(
      get().settings.desktopNotificationsEnabled,
      `MITM Intercept Held · ${req.method}`,
      req.url,
      () => {
        if (get().shellMode === "harness") {
          get().openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
            subtitle: "Proxy, Intercept & HTTP Replay",
          });
        } else {
          get().setBottomOpen(true);
          get().setActiveBottomTab("proxy-stream");
        }
      }
    );
    get().pushToast(
      "warning",
      inHarness
        ? `Intercepted ${req.method} ${req.url} — click HELD to forward or drop`
        : `Intercepted ${req.method} ${req.url}`,
      inHarness
        ? {
            actionLabel: "Inspect & Forward",
            onAction: () => {
              get().openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                subtitle: "Proxy, Intercept & HTTP Replay",
              });
            },
          }
        : undefined
    );
  },
  removeInterceptedRequest: (id) => {
    interceptRefreshSeq += 1;
    set((s) => ({
      interceptQueue: s.interceptQueue.filter((r) => r.id !== id),
    }));
  },
  resolveInterceptedRequest: (id, resolution) => {
    interceptRefreshSeq += 1;
    set((s) => {
      const nextQueue = s.interceptQueue.filter((r) => r.id !== id);
      let agentActivity = s.agentActivity;
      if (nextQueue.length === 0 && "proxy-stream" in agentActivity.drawerUnseen) {
        const nextD = { ...agentActivity.drawerUnseen };
        delete nextD["proxy-stream"];
        agentActivity = { ...agentActivity, drawerUnseen: nextD };
      }
      return {
        interceptQueue: nextQueue,
        agentActivity,
      };
    });
    void ipc
      .resolveProxyIntercept(id, resolution)
      .then((ok) => {
        if (!ok && isTauriRuntime()) {
          get().pushToast(
            "warning",
            "Intercepted request already timed out (HTTP 408) or was resolved."
          );
        }
      })
      .catch((err) => {
        get().pushToast("error", `Failed resolving intercepted request: ${String(err)}`);
      });
  },
  selectHttpForCompare: (rec) => {
    const s = get();
    if (!s.compareBaseHttpId || s.compareBaseHttpId === rec.id) {
      set({ compareBaseHttpId: rec.id });
      s.pushToast("info", `Selected ${rec.method} ${rec.path} as Comparer base — click Compare on a second request`);
      return;
    }
    const base = s.httpRecords.find((r) => r.id === s.compareBaseHttpId);
    set({ compareBaseHttpId: null });
    if (!base) return;
    const formatRec = (r: HttpRecord) =>
      `${r.method} ${r.url} (${r.status} · ${r.durationMs}ms · ${r.length}B)\n` +
      `--- Request Headers ---\n` +
      Object.entries(r.reqHeaders)
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n") +
      `\n\n--- Request Body ---\n${r.reqBody || "(empty)"}\n\n` +
      `--- Response Headers ---\n` +
      Object.entries(r.resHeaders)
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n") +
      `\n\n--- Response Body ---\n${r.resBody || "(empty)"}`;
    s.openDiffTab(
      `Compare: ${base.id} ↔ ${rec.id}`,
      `http-compare-${base.id}-${rec.id}.http`,
      formatRec(base),
      formatRec(rec)
    );
  },
  toggleProxyRunning: () => {
    const s = get();
    const seq = ++proxyToggleSeq;
    const startScopeSeq = scopeRulesSeq;
    if (s.proxyRunning) {
      proxyInterceptSeq += 1;
      ipc.stopLocalProxy().catch(() => {});
      set({ proxyRunning: false, activeProxyAddr: null, proxyIntercepting: false, interceptQueue: [] });
      void get().refreshSandboxBrowserStatus();
      s.pushToast("info", "Local HTTP proxy stopped");
    } else {
      const autoArm = s.settings.proxyAutoIntercept;
      const initialMitm = Boolean(s.proxyMitmEnabled);
      const initialInsecure = Boolean(s.proxyAllowInsecureTls);
      ipc
        .startLocalProxy(s.settings.proxyHost, s.settings.proxyPort, s.scopeRules, {
          mitmEnabled: initialMitm,
          allowInsecureTls: initialInsecure,
          workspaceRoot: s.workspaceRoot || null,
          mandatoryScopeAttestation: s.settings.mandatoryScopeAttestation,
          seq: startScopeSeq,
        })
        .then(async (addr) => {
          if (proxyToggleSeq !== seq) {
            ipc.stopLocalProxy().catch(() => {});
            return;
          }
          let armed = false;
          if (autoArm) {
            try {
              await ipc.setProxyIntercept(true);
              armed = true;
            } catch {
              armed = false;
            }
            if (proxyToggleSeq !== seq) {
              ipc.stopLocalProxy().catch(() => {});
              return;
            }
          }
          // Converge RoE scope rules across workspace switches, SQLite hydration, and live rule edits before proxyRunning=true
          let syncedScopeSeq = startScopeSeq;
          while (scopeRulesSeq !== syncedScopeSeq) {
            syncedScopeSeq = scopeRulesSeq;
            await ipc
              .updateProxyScopeRules(get().scopeRules, {
                workspaceRoot: get().workspaceRoot,
                seq: syncedScopeSeq,
              })
              .catch(() => {});
            if (proxyToggleSeq !== seq) {
              ipc.stopLocalProxy().catch(() => {});
              return;
            }
          }
          proxyInterceptSeq += 1;
          const desiredMitm = Boolean(get().proxyMitmEnabled);
          const desiredInsecure = Boolean(get().proxyAllowInsecureTls);
          if (desiredMitm !== initialMitm) {
            await ipc.setProxyMitm(desiredMitm).catch((err) => {
              get().pushToast("warning", `Could not update proxy MITM state: ${String(err)}`);
            });
          }
          if (desiredInsecure !== initialInsecure) {
            await ipc.setProxyAllowInsecureTls(desiredInsecure).catch((err) => {
              get().pushToast("warning", `Could not update proxy TLS mode: ${String(err)}`);
            });
          }
          set({ proxyRunning: true, activeProxyAddr: addr, proxyIntercepting: armed });
          void get().refreshSandboxBrowserStatus();
          get().pushToast(
            "success",
            armed
              ? `HTTP proxy listening on ${addr} (auto-intercept armed)`
              : `HTTP proxy listening on ${addr}`
          );
        })
        .catch((err) => {
          if (proxyToggleSeq !== seq) return;
          get().pushToast("error", `Proxy bind failed: ${String(err)}`);
        });
    }
  },
  restartProxyOnConfiguredPort: () => {
    const s = get();
    if (!s.proxyRunning) {
      s.toggleProxyRunning();
      return;
    }
    const seq = ++proxyToggleSeq;
    const startScopeSeq = scopeRulesSeq;
    const autoArm = s.settings.proxyAutoIntercept || s.proxyIntercepting;
    let initialMitm = Boolean(s.proxyMitmEnabled);
    let initialInsecure = Boolean(s.proxyAllowInsecureTls);
    void ipc
      .stopLocalProxy()
      .catch(() => {})
      .then(() => {
        if (proxyToggleSeq !== seq) return;
        initialMitm = Boolean(get().proxyMitmEnabled);
        initialInsecure = Boolean(get().proxyAllowInsecureTls);
        set({ proxyRunning: false, activeProxyAddr: null, proxyIntercepting: false, interceptQueue: [] });
        return ipc.startLocalProxy(
          get().settings.proxyHost,
          get().settings.proxyPort,
          get().scopeRules,
          {
            mitmEnabled: initialMitm,
            allowInsecureTls: initialInsecure,
            workspaceRoot: get().workspaceRoot || null,
            mandatoryScopeAttestation: get().settings.mandatoryScopeAttestation,
            seq: startScopeSeq,
          }
        );
      })
      .then(async (addr) => {
        if (!addr) return;
        if (proxyToggleSeq !== seq) {
          ipc.stopLocalProxy().catch(() => {});
          return;
        }
        let armed = false;
        if (autoArm) {
          try {
            await ipc.setProxyIntercept(true);
            armed = true;
          } catch {
            armed = false;
          }
        }
        if (proxyToggleSeq !== seq) {
          ipc.stopLocalProxy().catch(() => {});
          return;
        }
        let syncedScopeSeq = startScopeSeq;
        while (scopeRulesSeq !== syncedScopeSeq) {
          syncedScopeSeq = scopeRulesSeq;
          await ipc
            .updateProxyScopeRules(get().scopeRules, {
              workspaceRoot: get().workspaceRoot || null,
              seq: syncedScopeSeq,
            })
            .catch(() => {});
          if (proxyToggleSeq !== seq) {
            ipc.stopLocalProxy().catch(() => {});
            return;
          }
        }
        const desiredMitm = Boolean(get().proxyMitmEnabled);
        const desiredInsecure = Boolean(get().proxyAllowInsecureTls);
        if (desiredMitm !== initialMitm) {
          await ipc.setProxyMitm(desiredMitm).catch((err) => {
            get().pushToast("warning", `Could not update proxy MITM state: ${String(err)}`);
          });
        }
        if (desiredInsecure !== initialInsecure) {
          await ipc.setProxyAllowInsecureTls(desiredInsecure).catch((err) => {
            get().pushToast("warning", `Could not update proxy TLS mode: ${String(err)}`);
          });
        }
        if (proxyToggleSeq !== seq) {
          ipc.stopLocalProxy().catch(() => {});
          return;
        }
        set({ proxyRunning: true, activeProxyAddr: addr, proxyIntercepting: armed });
        void get().refreshSandboxBrowserStatus();
        get().pushToast("success", `HTTP proxy restarted on ${addr}`);
      })
      .catch((err) => {
        if (proxyToggleSeq !== seq) return;
        get().pushToast("error", `Proxy restart failed: ${String(err)}`);
      });
  },
  refreshProxyPool: async () => {
    try {
      const snap = await ipc.getProxyPoolStatus();
      set({ proxyPoolSnapshot: snap });
      return snap;
    } catch {
      return get().proxyPoolSnapshot;
    }
  },
  setProxyPoolStrategy: async (strategy) => {
    const snap = await ipc.setProxyPoolStrategy(strategy);
    set({ proxyPoolSnapshot: snap });
    void get().refreshSandboxBrowserStatus();
    return snap;
  },
  importProxyPoolList: async (rawText, replace = false) => {
    const snap = await ipc.importProxyPoolList(rawText, replace);
    set({ proxyPoolSnapshot: snap });
    void get().refreshSandboxBrowserStatus();
    return snap;
  },
  probeProxyPool: async () => {
    const snap = await ipc.probeProxyPool();
    set({ proxyPoolSnapshot: snap });
    return snap;
  },
  setProxyPoolEntryEnabled: async (id, enabled) => {
    const snap = await ipc.setProxyPoolEntryEnabled(id, enabled);
    set({ proxyPoolSnapshot: snap });
    return snap;
  },
  removeProxyPoolEntry: async (id) => {
    const snap = await ipc.removeProxyPoolEntry(id);
    set({ proxyPoolSnapshot: snap });
    void get().refreshSandboxBrowserStatus();
    return snap;
  },
  clearProxyPool: async () => {
    const snap = await ipc.clearProxyPool();
    set({ proxyPoolSnapshot: snap });
    void get().refreshSandboxBrowserStatus();
    return snap;
  },
  refreshSandboxBrowserStatus: async () => {
    try {
      const st = await ipc.getSandboxBrowserStatus(get().workspaceRoot || undefined);
      if (st) {
        set({ sandboxBrowserStatus: st });
      }
      return st;
    } catch {
      return get().sandboxBrowserStatus;
    }
  },
  steerActiveAgentRun: async (note, threadId) => {
    const tid = threadId ?? get().activeThreadId;
    const trimmed = note.trim();
    if (!trimmed) return false;
    const activeRun = get().activeRunIdsByThread[tid];
    if (!activeRun || activeRun.startsWith("pending:")) {
      get().pushToast(
        "warning",
        activeRun
          ? "Agent run is still initializing — retry your steering note in a moment."
          : "This agent run already finished — send your note as a follow-up message instead."
      );
      return false;
    }
    try {
      const queuedCount = await ipc.steerAgentRun(tid, trimmed);
      get().pushToast(
        "info",
        `Steering queued (#${queuedCount}) — applies automatically on the next round`
      );
      return true;
    } catch (err) {
      get().pushToast("error", `Failed queueing steering note: ${String(err)}`);
      return false;
    }
  },
  toggleProxyIntercepting: () => {
    const curState = get();
    const prev = curState.proxyIntercepting;
    const next = !prev;
    if (next && !curState.proxyRunning) {
      curState.pushToast(
        "warning",
        "Start the Local HTTP Proxy first before arming the Intercept Queue."
      );
      return;
    }
    const seq = ++proxyInterceptSeq;
    set((s) => ({
      proxyIntercepting: next,
      interceptQueue: next ? s.interceptQueue : [],
    }));
    ipc
      .setProxyIntercept(next)
      .then(() => {
        if (proxyInterceptSeq !== seq) return;
        get().pushToast(
          "info",
          next ? "Live HTTP Intercept Queue ARMED" : "Intercept Queue OFF (queued requests forwarded)"
        );
      })
      .catch((err) => {
        if (proxyInterceptSeq !== seq) return;
        set({ proxyIntercepting: prev });
        get().pushToast("error", `Failed updating intercept mode: ${String(err)}`);
      });
  },
  toggleProxyMitm: () => {
    const next = !get().proxyMitmEnabled;
    const seq = ++proxyMitmSeq;
    ipc
      .setProxyMitm(next)
      .then((actual) => {
        if (proxyMitmSeq !== seq) return;
        set({ proxyMitmEnabled: actual });
        get().updateSettings({ proxyMitmEnabled: actual });
        get().pushToast(
          actual ? "success" : "info",
          actual
            ? "HTTPS/TLS MITM Decryption ENABLED (signed by Local CA)"
            : "HTTPS/TLS MITM Decryption OFF (passthrough CONNECT tunnel)"
        );
      })
      .catch((err) => {
        if (proxyMitmSeq !== seq) return;
        get().pushToast("error", `Failed to toggle HTTPS MITM: ${String(err)}`);
      });
  },

  toggleProxyAllowInsecureTls: () => {
    const next = !get().proxyAllowInsecureTls;
    const seq = ++proxyInsecureTlsSeq;
    ipc
      .setProxyAllowInsecureTls(next)
      .then((actual) => {
        if (proxyInsecureTlsSeq !== seq) return;
        set({ proxyAllowInsecureTls: actual });
        get().updateSettings({ proxyAllowInsecureTls: actual });
        get().pushToast(
          actual ? "info" : "success",
          actual
            ? "Upstream Self-Signed TLS ACCEPTED (lab target mode)"
            : "Upstream TLS Verification STRICT (default)"
        );
      })
      .catch((err) => {
        if (proxyInsecureTlsSeq !== seq) return;
        get().pushToast("error", `Failed toggling upstream TLS setting: ${String(err)}`);
      });
  },

  loadIntoRepeater: (rec, opts) => {
    const headersText = Object.entries(rec.reqHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");
    const nextDraft = {
      method: rec.method,
      url: rec.url,
      headersText,
      body: rec.reqBody,
    };
    const capturedPreview: RepeaterResponse | null =
      rec.status > 0 || rec.resBody || Object.keys(rec.resHeaders || {}).length > 0
        ? {
            ok: rec.status > 0,
            blockedByScope: false,
            scopeReason: "Captured from HTTP History (click Send to replay live)",
            status: rec.status || 0,
            durationMs: rec.durationMs || 0,
            sizeBytes: rec.length || rec.resBody.length,
            headers: { ...(rec.resHeaders ?? {}) },
            body: rec.resBody ?? "",
            error: null,
          }
        : null;
    set((s) => {
      const curTab = s.repeaterTabs.find((t) => t.id === s.activeRepeaterTabId);
      const shouldOpenNewTab = Boolean(
        opts?.newTab ||
          (curTab &&
            (curTab.url.trim() || curTab.body.trim()) &&
            (curTab.url.trim() !== rec.url.trim() || curTab.method !== rec.method))
      );
      if (shouldOpenNewTab) {
        const seq = s.repeaterNextSeq;
        const id = `rep-${seq}`;
        const label = `${rec.method} ${(rec.path || "/").slice(0, 18)}`;
        const newTab: RepeaterTabItem = {
          id,
          label,
          ...nextDraft,
          response: capturedPreview,
          lastCapturedHttpId: rec.id,
        };
        return {
          repeaterDraft: nextDraft,
          repeaterTabs: [...s.repeaterTabs, newTab],
          activeRepeaterTabId: id,
          repeaterNextSeq: seq + 1,
        };
      }
      return {
        repeaterDraft: nextDraft,
        repeaterTabs: s.repeaterTabs.map((t) =>
          t.id === s.activeRepeaterTabId
            ? { ...t, ...nextDraft, response: capturedPreview, lastCapturedHttpId: rec.id }
            : t
        ),
      };
    });
    persistCurrentWorkspaceUiSnapshot(get());
    get().openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
      subtitle: `${rec.method} ${rec.path}`,
    });
  },

  setRepeaterDraft: (patch) =>
    set((s) => {
      const nextDraft = {
        method: patch.method ?? s.repeaterDraft.method,
        url: patch.url ?? s.repeaterDraft.url,
        headersText: patch.headersText ?? s.repeaterDraft.headersText,
        body: patch.body ?? s.repeaterDraft.body,
      };
      return {
        repeaterDraft: nextDraft,
        repeaterTabs: s.repeaterTabs.map((t) =>
          t.id === s.activeRepeaterTabId ? { ...t, ...patch, ...nextDraft } : t
        ),
      };
    }),

  selectRepeaterTab: (id) =>
    set((s) => {
      const target = s.repeaterTabs.find((t) => t.id === id);
      if (!target) return s;
      return {
        activeRepeaterTabId: id,
        repeaterDraft: {
          method: target.method,
          url: target.url,
          headersText: target.headersText,
          body: target.body,
        },
      };
    }),

  addRepeaterTab: () =>
    set((s) => {
      const seq = s.repeaterNextSeq;
      const id = `rep-${seq}-${Date.now()}`;
      const tab: RepeaterTabItem = {
        id,
        label: `Req #${seq}`,
        method: s.repeaterDraft.method,
        url: s.repeaterDraft.url,
        headersText: s.repeaterDraft.headersText,
        body: s.repeaterDraft.body,
        response: null,
      };
      return {
        repeaterTabs: [...s.repeaterTabs, tab],
        activeRepeaterTabId: id,
        repeaterNextSeq: seq + 1,
      };
    }),

  closeRepeaterTab: (id) =>
    set((s) => {
      if (s.repeaterTabs.length <= 1) return s;
      const next = s.repeaterTabs.filter((t) => t.id !== id);
      const nextActive = s.activeRepeaterTabId === id ? next[0] : next.find((t) => t.id === s.activeRepeaterTabId) ?? next[0];
      return {
        repeaterTabs: next,
        activeRepeaterTabId: nextActive.id,
        repeaterDraft: {
          method: nextActive.method,
          url: nextActive.url,
          headersText: nextActive.headersText,
          body: nextActive.body,
        },
      };
    }),

  setRepeaterTabResponse: (tabId, resp) =>
    set((s) => ({
      repeaterTabs: s.repeaterTabs.map((t) =>
        t.id === tabId
          ? {
              ...t,
              previousResponse: t.response ?? t.previousResponse ?? null,
              response: resp,
            }
          : t
      ),
    })),

  setSelectedBgProcessId: (selectedBgProcessId) => set({ selectedBgProcessId }),

  setShellMode: (shellMode) => {
    try {
      localStorage.setItem(SHELL_MODE_KEY, shellMode);
    } catch {
      // ignore storage failure
    }
    set((s) => {
      if (s.shellMode === "harness" && shellMode === "ide") {
        harnessRightOpenMemory = s.rightOpen;
      }
      let agentActivity = s.agentActivity;
      if (s.activeThreadId in agentActivity.threadUnseen) {
        const nextThreadUnseen = { ...agentActivity.threadUnseen };
        delete nextThreadUnseen[s.activeThreadId];
        agentActivity = { ...agentActivity, threadUnseen: nextThreadUnseen };
      }
      const nextRightOpen =
        shellMode === "ide"
          ? true
          : shellMode === "harness" && harnessRightOpenMemory !== null
            ? harnessRightOpenMemory
            : s.rightOpen;
      return {
        shellMode,
        agentActivity,
        rightOpen: nextRightOpen,
        ...(shellMode === "ide" && s.zenMode ? { zenMode: false, zenRestoreSnapshot: null } : {}),
        ...(shellMode === "harness" ? { focusedEditorPane: "primary" as const, zenMode: false, zenRestoreSnapshot: null } : {}),
        harnessPeekOpen: false,
        pendingCloseConfirm: null,
        symbolOutlineOpen: false,
        newFilePromptOpen: false,
        pendingEditorInsert: null,
        pendingEditorAction: null,
      };
    });
    const label =
      shellMode === "harness"
        ? "Switched to Pure Harness Mode (live streams & agents preserved)"
        : "Switched to Full IDE Workbench Mode";
    get().announce(label, "essential");
    if (shellMode === "harness") {
      void get().refreshWorkspaceMemories();
      void get().refreshBlackboard();
      void get().refreshBgProcesses();
      void get().refreshWorkspaceCatalog();
      void syncPeerDirectoryToBackend(get());
    }
  },

  toggleShellMode: () => {
    const next: ShellMode = get().shellMode === "harness" ? "ide" : "harness";
    get().setShellMode(next);
  },

  setHarnessPeekOpen: (harnessPeekOpen) =>
    set((s) => {
      if (!harnessPeekOpen) {
        let agentActivity = s.agentActivity;
        if (s.activeThreadId in agentActivity.threadUnseen) {
          const nextThreadUnseen = { ...agentActivity.threadUnseen };
          delete nextThreadUnseen[s.activeThreadId];
          agentActivity = { ...agentActivity, threadUnseen: nextThreadUnseen };
        }
        return {
          harnessPeekOpen: false,
          pendingCloseConfirm: null,
          symbolOutlineOpen: false,
          newFilePromptOpen: false,
          agentActivity,
        };
      }
      if (s.openTabs.length === 0 && !s.newFilePromptOpen && !s.pendingCloseConfirm) {
        return { harnessPeekOpen: false };
      }
      let agentActivity = s.agentActivity;
      if (s.activeTabId === "special:repeater") {
        let nextR = agentActivity.railUnseen;
        let nextD = agentActivity.drawerUnseen;
        let cleared = false;
        if ("http" in nextR) {
          nextR = { ...nextR };
          delete nextR.http;
          cleared = true;
        }
        if ("proxy-stream" in nextD) {
          nextD = { ...nextD };
          delete nextD["proxy-stream"];
          cleared = true;
        }
        if (cleared) {
          agentActivity = { ...agentActivity, railUnseen: nextR, drawerUnseen: nextD };
        }
      }
      return { harnessPeekOpen: true, agentActivity };
    }),

  setHarnessInspectorTab: (harnessInspectorTab) => {
    set((s) => {
      let nextH = s.agentActivity.harnessTabUnseen;
      let nextR = s.agentActivity.railUnseen;
      let changed = false;
      if (harnessInspectorTab in nextH) {
        nextH = { ...nextH };
        delete nextH[harnessInspectorTab];
        changed = true;
      }
      if (harnessInspectorTab === "swarm" && "engagement" in nextR) {
        nextR = { ...nextR };
        delete nextR.engagement;
        changed = true;
      }
      if (!changed) {
        return { harnessInspectorTab };
      }
      return {
        harnessInspectorTab,
        agentActivity: { ...s.agentActivity, harnessTabUnseen: nextH, railUnseen: nextR },
      };
    });
    persistCurrentWorkspaceUiSnapshot(get());
  },

  setHarnessLeftWidth: (w) => {
    const clamped = Math.max(176, Math.min(380, Math.round(w)));
    set({ harnessLeftWidth: clamped });
    scheduleLayoutPersist(get);
  },

  setHarnessRightWidth: (w) => {
    const clamped = Math.max(216, Math.min(460, Math.round(w)));
    set({ harnessRightWidth: clamped });
    scheduleLayoutPersist(get);
  },

  focusHarnessInspectorTab: (tab) => {
    set((s) => {
      let agentActivity = s.agentActivity;
      if (tab in agentActivity.harnessTabUnseen) {
        const nextH = { ...agentActivity.harnessTabUnseen };
        delete nextH[tab];
        agentActivity = { ...agentActivity, harnessTabUnseen: nextH };
      }
      if (tab === "swarm" && "engagement" in agentActivity.railUnseen) {
        const nextRail = { ...agentActivity.railUnseen };
        delete nextRail.engagement;
        agentActivity = { ...agentActivity, railUnseen: nextRail };
      }
      return {
        harnessInspectorTab: tab,
        rightOpen: true,
        zenMode: false,
        zenRestoreSnapshot: null,
        agentActivity,
      };
    });
    scheduleLayoutPersist(get);
  },

  setSbomInventory: (sbomInventory) => set({ sbomInventory }),

  refreshWorkspaceSbom: async () => {
    const root = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    if (!root || !isTauriRuntime()) {
      set({ sbomInventory: null });
      return null;
    }
    try {
      const inv = await ipc.inventoryWorkspaceSbom(root);
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
        set({ sbomInventory: inv });
        return inv;
      }
    } catch {
      // ignore background SBOM failure
    }
    return get().sbomInventory;
  },

  setAuditRadarState: (auditRadarBatches, auditRadarHasScanned) =>
    set({ auditRadarBatches, auditRadarHasScanned }),

  bumpGitRefresh: () => set((s) => ({ gitRefreshNonce: s.gitRefreshNonce + 1 })),

  bumpBgLogRefresh: () => set((s) => ({ bgLogRefreshNonce: s.bgLogRefreshNonce + 1 })),

  bumpRoleSessionsRefresh: () =>
    set((s) => ({ roleSessionsRefreshNonce: s.roleSessionsRefreshNonce + 1 })),

  toggleTimelineExpanded: (key, defaultOpen = false) =>
    set((s) => {
      const cur = s.expandedTimelineKeys[key] ?? defaultOpen;
      const next = { ...s.expandedTimelineKeys, [key]: !cur };
      const keys = Object.keys(next);
      if (keys.length > 500) {
        delete next[keys[0]];
      }
      return { expandedTimelineKeys: next };
    }),

  setTimelineExpanded: (key, open) =>
    set((s) => {
      if (s.expandedTimelineKeys[key] === open) return s;
      const next = { ...s.expandedTimelineKeys, [key]: open };
      const keys = Object.keys(next);
      if (keys.length > 500) {
        delete next[keys[0]];
      }
      return { expandedTimelineKeys: next };
    }),

  requestScrollToToolCall: (toolCallId) =>
    set((s) => ({
      scrollToToolCallRequest: { toolCallId, nonce: Date.now() },
      ...(s.shellMode === "harness"
        ? {
            harnessPeekOpen: false,
            pendingCloseConfirm: null,
            symbolOutlineOpen: false,
            newFilePromptOpen: false,
          }
        : { rightOpen: true, newFilePromptOpen: false }),
    })),

  clearScrollToToolCallRequest: () => set({ scrollToToolCallRequest: null }),

  refreshBlackboard: async () => {
    const startEpoch = workspaceLifecycleSeq;
    const reqSeq = ++blackboardSeq;
    const root = get().workspaceRoot;
    if (!root) {
      set({ blackboardEntries: [] });
      return [];
    }
    try {
      const list = await ipc.listWorkspaceBlackboard(root, undefined, 120);
      if (
        workspaceLifecycleSeq === startEpoch &&
        blackboardSeq === reqSeq &&
        get().workspaceRoot === root
      ) {
        set({ blackboardEntries: list });
      }
      return list;
    } catch {
      return get().blackboardEntries;
    }
  },

  postBlackboardNote: async (opts) => {
    const startEpoch = workspaceLifecycleSeq;
    const root = get().workspaceRoot;
    if (!root) {
      get().pushToast("warning", "Open a workspace folder before posting to the shared blackboard.");
      return null;
    }
    const activeTid = opts.authorThreadId || get().activeThreadId;
    try {
      // When deliverLive is requested (e.g. Operator Blackboard composer) and Tauri is running,
      // route through sendPeerStreamMessage so active agents receive it live mid-turn AND it persists to disk.
      if (opts.deliverLive && isTauriRuntime()) {
        await syncPeerDirectoryToBackend(get());
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return null;
        const out = await ipc.sendPeerStreamMessage({
          workspaceRoot: root,
          fromThreadId: activeTid,
          fromLabel: opts.authorLabel?.trim() || "Operator",
          targetThreadId: opts.targetThreadId?.trim() || "*",
          topic: opts.topic || "handoff",
          title: opts.title.trim(),
          content: opts.content.trim(),
          fileRefs: opts.fileRefs ?? [],
        });
        const created = out?.entry ?? null;
        if (created && workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
          blackboardSeq += 1;
          set((s) => {
            const exists = s.blackboardEntries.some((b) => b.id === created.id);
            return {
              blackboardEntries: exists
                ? s.blackboardEntries.map((b) => (b.id === created.id ? created : b))
                : [...s.blackboardEntries, created].slice(-120),
            };
          });
        }
        return created;
      }
      const created = await ipc.postWorkspaceBlackboard({
        workspaceRoot: root,
        authorThreadId: activeTid,
        authorLabel: opts.authorLabel?.trim() || "Operator",
        topic: opts.topic || "handoff",
        title: opts.title.trim(),
        content: opts.content.trim(),
        targetThreadId: opts.targetThreadId ?? null,
        fileRefs: opts.fileRefs ?? [],
        severity: opts.severity ?? null,
      });
      if (created && workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
        blackboardSeq += 1;
        set((s) => {
          const exists = s.blackboardEntries.some((b) => b.id === created.id);
          return {
            blackboardEntries: exists
              ? s.blackboardEntries.map((b) => (b.id === created.id ? created : b))
              : [...s.blackboardEntries, created].slice(-120),
          };
        });
      }
      return created;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch) {
        get().pushToast("error", `Failed posting to shared blackboard: ${String(e)}`);
      }
      return null;
    }
  },

  clearBlackboard: async () => {
    const startEpoch = workspaceLifecycleSeq;
    const root = get().workspaceRoot;
    if (!root) return;
    try {
      await ipc.clearWorkspaceBlackboard(root);
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
        blackboardSeq += 1;
        set({ blackboardEntries: [] });
        get().pushToast("info", "Cleared shared cross-agent blackboard");
      }
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch) {
        get().pushToast("error", `Failed clearing blackboard: ${String(e)}`);
      }
    }
  },

  deleteBlackboardEntry: async (entryId) => {
    const startEpoch = workspaceLifecycleSeq;
    const root = get().workspaceRoot;
    if (!root || !entryId.trim()) return false;
    try {
      const removed = await ipc.deleteWorkspaceBlackboardEntry(root, entryId);
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
        blackboardSeq += 1;
        set((s) => ({
          blackboardEntries: s.blackboardEntries.filter((e) => e.id !== entryId),
        }));
      }
      return removed;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch) {
        get().pushToast("error", `Failed deleting blackboard note: ${String(e)}`);
      }
      return false;
    }
  },

  refreshDbHealth: async () => {
    try {
      const health = await ipc.getDatabaseHealth();
      set({ dbHealth: health });
      if (!health.ok && health.error) {
        get().pushToast(
          "error",
          `Local SQLite database failed to initialize (${health.error}). Session changes are in-memory only until resolved.`,
          { durationMs: 12000 }
        );
      }
      return health;
    } catch {
      return get().dbHealth;
    }
  },

  acknowledgeCorruptColumnsAndResumeSave: () => {
    const ws = get().workspaceRoot;
    if (!ws) return;
    set({ hydratedWorkspaceRoot: ws, sqliteCorruptColumns: [] });
    void get().persistToSqlite();
    get().pushToast("info", "Resumed SQLite autosave for active workspace.");
  },

  refreshTurnCheckpoints: async () => {
    const seq = ++turnCheckpointsRefreshSeq;
    const root = get().workspaceRoot;
    const startEpoch = workspaceLifecycleSeq;
    if (!root || !isTauriRuntime()) {
      set({ turnCheckpointsByThread: {} });
      return;
    }
    const dismissedBeforeFetch = new Set(pendingDismissTurnCheckpoints.keys());
    try {
      const list = await ipc.listTurnCheckpoints(root);
      if (
        turnCheckpointsRefreshSeq !== seq ||
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== root
      ) {
        return;
      }
      const st = get();
      const map: Record<string, TurnCheckpointRecord> = {};
      for (const rec of list) {
        const dismissKey = `${root}\0${rec.threadId}`;
        // Never surface a Resume checkpoint for an actively running/compacting thread or one dismissed before/during fetch.
        if (
          st.activeRunIdsByThread[rec.threadId] ||
          st.compactingThreads[rec.threadId] ||
          dismissedBeforeFetch.has(dismissKey) ||
          (pendingDismissTurnCheckpoints.get(dismissKey) ?? 0) > 0
        ) {
          continue;
        }
        map[rec.threadId] = rec;
      }
      set({ turnCheckpointsByThread: map });
    } catch {
      // ignore non-fatal checkpoint listing error
    }
  },

  dismissTurnCheckpoint: async (threadId) => {
    turnCheckpointsRefreshSeq += 1;
    const root = get().workspaceRoot;
    set((s) => {
      if (!(threadId in s.turnCheckpointsByThread)) return s;
      const next = { ...s.turnCheckpointsByThread };
      delete next[threadId];
      return { turnCheckpointsByThread: next };
    });
    if (root && isTauriRuntime()) {
      const dismissKey = `${root}\0${threadId}`;
      pendingDismissTurnCheckpoints.set(
        dismissKey,
        (pendingDismissTurnCheckpoints.get(dismissKey) ?? 0) + 1
      );
      try {
        await ipc.clearTurnCheckpoint(root, threadId).catch(() => {});
      } finally {
        const rem = (pendingDismissTurnCheckpoints.get(dismissKey) ?? 1) - 1;
        if (rem <= 0) pendingDismissTurnCheckpoints.delete(dismissKey);
        else pendingDismissTurnCheckpoints.set(dismissKey, rem);
      }
    }
  },

  resumeTurnFromCheckpoint: async (threadId) => {
    const st = get();
    if (st.activeRunIdsByThread[threadId] || st.compactingThreads[threadId]) {
      return;
    }
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = st.workspaceRoot;
    const rec = st.turnCheckpointsByThread[threadId];
    if (!rec) return;
    let summaryHint = "";
    try {
      const parsed = JSON.parse(rec.payloadJson) as {
        progressTail?: string;
        textPreview?: string;
        lastRoundTools?: number;
      };
      const excerpt = (parsed.progressTail || parsed.textPreview || "").trim();
      if (excerpt) {
        summaryHint = `\nLast saved progress excerpt:\n${excerpt.slice(0, 600)}`;
      }
    } catch {
      // ignore invalid checkpoint payload preview
    }
    const resumePrompt = `Resume the interrupted autonomous turn cleanly from round ${rec.roundIdx}. Inspect current workspace state & mission todos to avoid repeating completed actions, then continue to completion.${summaryHint}`;
    const started = await get().sendUserMessage(resumePrompt, { targetThreadId: threadId, skipContextChips: true });
    if (!started || workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
    await get().dismissTurnCheckpoint(threadId);
  },

  runScannerProfileInStore: async (req) => {
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    if (get().scannerRunning) {
      get().pushToast("info", "A security scanner is already running — wait or cancel it first.");
      return null;
    }
    set({
      scannerRunning: true,
      activeScannerRun: { toolId: req.toolId, target: req.target ?? req.workspaceRoot, startedAtMs: Date.now() },
    });
    try {
      const res = await ipc.runScannerProfile(req);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
      set({ lastScannerResult: res, scannerRunning: false, activeScannerRun: null });
      const stAfter = get();
      if (res.blockedByScope) {
        const msg = res.error || `${req.toolId} blocked by RoE Scope Broker`;
        stAfter.pushToast("error", msg);
        stAfter.announce(msg);
      } else if (res.rows && res.rows.length > 0) {
        stAfter.addScannerRows(res.rows);
        const existingLabels = new Set(
          stAfter.intentNodes.map((n) => `${n.role}:${n.label.toLowerCase()}`)
        );
        const isWeb3Tool = req.toolId === "slither" || req.toolId === "aderyn" || req.toolId === "forge";
        const isNetworkTool =
          req.toolId === "nmap" ||
          req.toolId === "nuclei" ||
          req.toolId === "httpx" ||
          req.toolId === "subfinder" ||
          req.toolId === "katana";
        let addedAssets = 0;
        for (const row of res.rows) {
          if (addedAssets >= 20) break;
          const assetLabel = (row.target || row.filePath || row.title || "").trim();
          if (!assetLabel) continue;
          const key = `asset:${assetLabel.toLowerCase()}`;
          if (existingLabels.has(key)) continue;
          existingLabels.add(key);
          stAfter.addIntentNode({
            role: "asset",
            status: "completed",
            label: assetLabel.slice(0, 120),
            assetKind: isWeb3Tool
              ? "contract"
              : req.toolId === "subfinder" || req.toolId === "nmap"
                ? "host"
                : isNetworkTool
                  ? "endpoint"
                  : "file",
            detail: `[${req.toolId}] ${row.title}${row.detail ? ` — ${row.detail.slice(0, 180)}` : ""}`,
            evidenceRefs: row.filePath
              ? [`${row.filePath}${row.lineNumber ? `:${row.lineNumber}` : ""}`]
              : undefined,
          });
          addedAssets += 1;
        }
        stAfter.setActiveBottomTab("tool-runs");
        const msg = res.partial
          ? `${req.toolId} hit timeout — preserved ${res.rows.length} partial result${res.rows.length === 1 ? "" : "s"}`
          : `${req.toolId} finished: ${res.rows.length} result${res.rows.length === 1 ? "" : "s"} (${(res.durationMs / 1000).toFixed(1)}s)`;
        stAfter.pushToast(res.partial ? "warning" : "success", msg);
        stAfter.announce(msg);
      } else if (res.error) {
        stAfter.pushToast("error", `${req.toolId}: ${res.error}`);
        stAfter.announce(`${req.toolId}: ${res.error}`);
      } else {
        stAfter.setActiveBottomTab("tool-runs");
        const msg = `${req.toolId} completed with 0 findings (${(res.durationMs / 1000).toFixed(1)}s)`;
        stAfter.pushToast("success", msg);
        stAfter.announce(msg);
      }
      return res;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        const errMsg = String(e);
        set({
          scannerRunning: false,
          activeScannerRun: null,
          lastScannerResult: {
            ok: false,
            blockedByScope: false,
            toolId: req.toolId,
            commandPreview: "",
            durationMs: 0,
            rows: [],
            rawSummary: "",
            error: errMsg,
          },
        });
        get().pushToast("error", `${req.toolId} failed: ${errMsg}`);
        get().announce(`${req.toolId} failed: ${errMsg}`);
      }
      return null;
    }
  },

  clearScannerOutput: () => set({ lastScannerResult: null }),

  runWeb3SecurityScanInStore: async (opts) => {
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    if (!startRoot) return null;
    set({ web3ScanRunning: true });
    try {
      const diags = await ipc.runWeb3SecurityScan(
        startRoot,
        opts?.subPath,
        opts?.family,
        opts?.includeTests
      );
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
      const filtered = await ipc.filterDiagnosticsByIgnore(startRoot, diags).catch(() => diags);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
      set((s) => {
        const nonWeb3 = s.sastDiagnostics.filter(
          (d) => d.scanner !== "abliterated-web3" && d.scanner !== "web3-security-scan"
        );
        return { sastDiagnostics: [...filtered, ...nonWeb3], sastLastScannedAt: Date.now(), web3ScanRunning: false };
      });
      return filtered;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        set({ web3ScanRunning: false });
        get().pushToast("error", `Web3 scan failed: ${String(e)}`);
      }
      return null;
    }
  },

  runAuditRadarScanInStore: async (opts) => {
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    if (!startRoot) return [];
    set({ auditRadarRunning: true });
    const excludeGlob = opts?.includeTests
      ? "**/target/**, **/dist/**, **/node_modules/**, **/*.lock, **/*.md"
      : AUDIT_RADAR_DEFAULT_EXCLUDE_GLOB;
    try {
      // Respect workspace `.abliteratedignore` path & CWE rules on Audit Radar scans
      let rawIgnore = "";
      try {
        rawIgnore = await ipc.readFileText(joinPath(startRoot, ".abliteratedignore"));
      } catch {
        // no .abliteratedignore present
      }
      const batches = await Promise.all(
        AUDIT_RADAR_CATEGORIES.map(async (cat) => {
          const matches = await ipc
            .searchWorkspace(startRoot, cat.pattern, true, false, undefined, excludeGlob)
            .catch(() => [] as SearchMatch[]);
          const filtered = rawIgnore.trim()
            ? matches.filter((m) => {
                const rel = (m.relativePath || relativeToRoot(startRoot, m.filePath)).replace(/\\/g, "/");
                return !matchesAbliteratedIgnore(rawIgnore, rel, cat.cwe);
              })
            : matches;
          return { categoryId: cat.id, matches: filtered };
        })
      );
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        set({ auditRadarBatches: batches, auditRadarHasScanned: true, auditRadarRunning: false });
        return batches;
      }
      return [];
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        set({ auditRadarRunning: false });
        get().pushToast("error", `Audit Radar scan failed: ${String(e)}`);
      }
      return [];
    }
  },

  runLyberSecurityReviewInStore: async (focus) => {
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    if (get().lyberWorkflowRunning) return null;
    set({ lyberWorkflowRunning: true, lyberWorkflowError: null });
    let st = get();
    let lyberModels = (st.remoteModelsByProvider.lyber ?? []).filter((m) => m.ready && !m.selectionAlias);
    if (lyberModels.length === 0) {
      await st.syncProviderModels("lyber", { notify: false }).catch(() => {});
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
      st = get();
      lyberModels = (st.remoteModelsByProvider.lyber ?? []).filter((m) => m.ready && !m.selectionAlias);
    }
    const activeThread = st.threads.find((t) => t.id === st.activeThreadId);
    const customOverride =
      activeThread?.config.provider === "lyber" ? activeThread.config.customModelOverride.trim() : "";
    const activeThreadModelId =
      activeThread?.config.provider === "lyber" ? activeThread.config.modelId.trim() : "";
    const modelId =
      customOverride ||
      (activeThreadModelId && lyberModels.some((m) => m.id === activeThreadModelId)
        ? activeThreadModelId
        : (lyberModels[0]?.id ?? ""));
    if (!modelId) {
      const msg = "No live Lyber.ai model discovered yet — sync Lyber models in Settings first";
      set({ lyberWorkflowRunning: false, lyberWorkflowError: msg });
      get().pushToast("error", msg);
      return null;
    }
    const baseUrl = resolveProviderBaseUrl(st.providerBaseUrls, "lyber");
    try {
      const diff = startRoot ? await ipc.getGitDiff(startRoot, ".").catch(() => "") : "";
      const repoSummary = diff || `Workspace: ${startRoot || "(none)"}`;
      const result = await ipc.runLyberSecurityWorkflow(
        baseUrl,
        modelId,
        repoSummary,
        focus?.trim() || startRoot || "Full workspace security audit"
      );
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        set({ lyberWorkflowResult: result, lyberWorkflowRunning: false, lyberWorkflowError: null });
        const cur = get();
        cur.pushToast("success", "Lyber /v1/workflows/security-review completed");
        cur.focusAgentStage();
        const reviewContent =
          typeof result?.content === "string" && result.content.trim().length > 0
            ? result.content.trim()
            : JSON.stringify(result, null, 2);
        const promptVer =
          typeof result?.promptVersion === "string" ? ` (${result.promptVersion})` : "";
        const serializedReceipt = reviewContent.slice(0, 12_000);
        cur.attachContextChip({
          id: `lyber-sec-review-${Date.now()}`,
          kind: "target",
          label: "@lyber-security-review",
          detail: `Lyber /v1/workflows/security-review${promptVer}`,
          payload: serializedReceipt,
        });
        const summaryPrompt =
          "Summarize the attached Lyber Security Review workflow receipt (@lyber-security-review) and prioritize defensive remediation steps.";
        const latestSt = get();
        if (
          latestSt.activeRunIdsByThread[latestSt.activeThreadId] ||
          latestSt.compactingThreads[latestSt.activeThreadId]
        ) {
          latestSt.seedComposerDraft(summaryPrompt);
          latestSt.pushToast(
            "info",
            "Active thread is busy — attached quarantined Lyber receipt and placed summary prompt in composer draft"
          );
        } else {
          latestSt.sendUserMessage(summaryPrompt);
        }
        return result;
      }
      return null;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        const errMsg = String(e);
        set({ lyberWorkflowRunning: false, lyberWorkflowError: errMsg });
        get().pushToast("error", `Lyber security review failed: ${errMsg}`);
      }
      return null;
    }
  },

  sendActiveRepeaterRequest: async (opts) => {
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    const st = get();
    const tabId = st.activeRepeaterTabId;
    const draft = st.repeaterDraft;
    if (!draft.url.trim()) return null;
    const enforceScope = st.settings.mandatoryScopeAttestation ? true : (opts?.enforceScope ?? true);
    const insecureTls = opts?.insecureTls ?? Boolean(st.proxyAllowInsecureTls);
    repeaterInFlightCount += 1;
    set({ repeaterSending: true });
    try {
      const headers = parseHeadersText(draft.headersText);
      const orderedHeaders = opts?.orderedHeaders ?? parseOrderedHeadersText(draft.headersText);
      const resp = await ipc.sendHttpRepeater(
        {
          method: draft.method,
          url: draft.url.trim(),
          headers,
          orderedHeaders,
          body: draft.body,
          bodyBase64: opts?.bodyBase64 ?? null,
          enforceScope,
          scopeRules: st.scopeRules,
          insecureTls,
          preserveRawPath: opts?.preserveRawPath ?? false,
          http1Only: opts?.http1Only ?? false,
        },
        st.settings.mandatoryScopeAttestation,
        opts?.followRedirects ?? false
      );
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return null;
      get().setRepeaterTabResponse(tabId, resp);
      let safeAuditUrl = draft.url.trim();
      try {
        safeAuditUrl = redactHttpCaptureUrl(draft.url.trim()).url;
      } catch {
        // leave unparseable URL as-is
      }
      if (!resp.blockedByScope) {
        try {
          const parsedUrl = new URL(draft.url.trim());
          const rawCaptureId = `rep-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
          // Preserve raw local headers/cookies/URL for operator Replay, cURL, JWT decode & Cookie inspection
          get().addCapturedHttpRecord({
            id: rawCaptureId,
            method: draft.method,
            url: draft.url.trim(),
            host: parsedUrl.host,
            path: `${parsedUrl.pathname || "/"}${parsedUrl.search || ""}`,
            status: resp.status || 0,
            length: resp.sizeBytes || 0,
            durationMs: resp.durationMs || 0,
            tags: ["repeater", ...(resp.status >= 500 ? ["5XX"] : resp.status >= 400 ? [String(resp.status)] : [])],
            timestamp: new Date().toTimeString().slice(0, 8),
            workspaceRoot: startRoot || null,
            reqHeaders: { ...headers },
            reqBody: draft.body,
            resHeaders: { ...(resp.headers ?? {}) },
            resBody: resp.body ?? "",
          });
          set((s) => ({
            repeaterTabs: s.repeaterTabs.map((t) =>
              t.id === tabId ? { ...t, lastCapturedHttpId: rawCaptureId } : t
            ),
          }));
        } catch {
          // ignore malformed URL capture
        }
      }
      if (get().proxyPoolSnapshot.strategy !== "off") {
        void get().refreshProxyPool();
      }
      get().addAuditLog({
        kind: "http",
        verdict: resp.blockedByScope ? "blocked" : resp.ok ? "allowed" : "info",
        summary: `Repeater ${draft.method} ${safeAuditUrl} -> ${resp.blockedByScope ? "BLOCKED" : resp.status || "ERR"}`,
        detail: resp.scopeReason,
      });
      return resp;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        get().pushToast("error", `Repeater request failed: ${String(e)}`);
      }
      return null;
    } finally {
      repeaterInFlightCount = Math.max(0, repeaterInFlightCount - 1);
      if (repeaterInFlightCount === 0 && workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        set({ repeaterSending: false });
      }
    }
  },

  setFuzzPayloadsText: (fuzzPayloadsText) => set({ fuzzPayloadsText }),
  clearFuzzResults: () => set({ fuzzResults: [], fuzzStatusMsg: null }),

  runFuzzBatchInStore: async (opts) => {
    const startEpoch = workspaceLifecycleSeq;
    const startRoot = get().workspaceRoot;
    const st = get();
    if (st.fuzzRunning) return [];
    const draft = st.repeaterDraft;
    const payloads = st.fuzzPayloadsText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (!draft.url.trim() || payloads.length === 0) {
      set({ fuzzStatusMsg: "Enter a URL (with §FUZZ§ marker) and at least one payload." });
      return [];
    }
    const MAX_BATCH_PAYLOADS = 64;
    const hasFuzzMarker =
      draft.url.includes("§FUZZ§") ||
      draft.headersText.includes("§FUZZ§") ||
      draft.body.includes("§FUZZ§");
    if (!hasFuzzMarker && payloads.length > 1) {
      set({
        fuzzStatusMsg:
          "Add a §FUZZ§ marker to the URL, Headers, or Body before running multi-payload fuzzing (avoids sending identical requests).",
      });
      get().pushToast("warning", "Add a §FUZZ§ marker in URL, Headers, or Body first.");
      return [];
    }
    const cappedPayloads = payloads.slice(0, MAX_BATCH_PAYLOADS);
    const truncatedCount = Math.max(0, payloads.length - cappedPayloads.length);
    const seq = ++fuzzBatchSeq;
    fuzzBatchCancelRequested = false;
    const enforceScope = st.settings.mandatoryScopeAttestation ? true : (opts?.enforceScope ?? true);
    const activeRepTab = st.repeaterTabs.find((t) => t.id === st.activeRepeaterTabId);
    const followRedirects = opts?.followRedirects ?? Boolean(activeRepTab?.followRedirects);
    const preserveRawPath = opts?.preserveRawPath ?? Boolean(activeRepTab?.preserveRawPath);
    const http1Only = opts?.http1Only ?? Boolean(activeRepTab?.http1Only);
    const orderedHeaders = opts?.orderedHeaders ?? parseOrderedHeadersText(draft.headersText);
    set({
      fuzzRunning: true,
      fuzzStatusMsg:
        truncatedCount > 0
          ? `Running first ${cappedPayloads.length} of ${payloads.length} payloads (max ${MAX_BATCH_PAYLOADS} per batch)…`
          : `Running ${cappedPayloads.length} payload${cappedPayloads.length === 1 ? "" : "s"}…`,
      fuzzResults: [],
    });
    try {
      const rows = await ipc.runHttpBatch(
        {
          method: draft.method,
          urlTemplate: draft.url.trim(),
          headers: parseHeadersText(draft.headersText),
          orderedHeaders,
          bodyTemplate: draft.body || null,
          payloads: cappedPayloads,
          enforceScope,
          scopeRules: st.scopeRules,
          insecureTls: opts?.insecureTls ?? Boolean(activeRepTab?.allowInsecureTls ?? st.proxyAllowInsecureTls),
          followRedirects,
          preserveRawPath,
          http1Only,
        },
        st.settings.mandatoryScopeAttestation,
        Math.max(1, Math.min(120, Math.round(st.settings.maxAgentRps || 15)))
      );
      // Only discard if workspace changed or a newer batch started — NEVER discard partial rows on operator cancel!
      if (seq !== fuzzBatchSeq || workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return [];
      }
      const wasCancelled = fuzzBatchCancelRequested || rows.some((r) => r.payload === "(cancelled)");
      const completedRows = rows.filter(
        (r) => r.payload !== "(cancelled)" && !/^\(\+\d+\s+truncated\)$/i.test(r.payload)
      );
      const blocked = completedRows.filter((r) => r.blockedByScope).length;
      const capSuffix = truncatedCount > 0 ? ` (${truncatedCount} beyond ${MAX_BATCH_PAYLOADS}-payload cap omitted)` : "";
      set({
        fuzzRunning: false,
        fuzzResults: rows,
        fuzzStatusMsg: wasCancelled
          ? `Stopped after ${completedRows.length}/${cappedPayloads.length} request${completedRows.length === 1 ? "" : "s"}${blocked > 0 ? ` (${blocked} blocked by scope)` : ""}`
          : `Completed ${completedRows.length} request${completedRows.length === 1 ? "" : "s"}${blocked > 0 ? ` (${blocked} blocked by scope)` : ""}${capSuffix}`,
      });
      return rows;
    } catch (e) {
      if (seq === fuzzBatchSeq && workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        set({ fuzzRunning: false, fuzzStatusMsg: `Batch error: ${String(e)}` });
      }
      return [];
    }
  },

  cancelFuzzBatchInStore: async () => {
    // Keep fuzzBatchSeq unchanged so runFuzzBatchInStore displays all partial rows returned by Rust on cancel!
    fuzzBatchCancelRequested = true;
    set({ fuzzStatusMsg: "Stopping batch & keeping completed hits…" });
    await ipc.cancelHttpBatch().catch(() => {});
  },

  setDecoderState: (patch) => set((s) => ({ ...s, ...patch })),

  mergeIntoActiveThread: ({ label, content, sourceId }) => {
    const st = get();
    const active = st.threads.find((t) => t.id === st.activeThreadId);
    const target =
      (active && !active.swarmLaneId ? active : st.threads.find((t) => !t.swarmLaneId)) ?? active;
    if (!target) return;
    if (st.activeThreadId !== target.id) {
      st.setActiveThread(target.id);
    }
    const cleanLabel = label.trim().slice(0, 64) || "Peer Handoff";
    const bounded = content.trim().slice(0, 6000);
    st.attachContextChip({
      id: `peer-${sourceId ?? Date.now().toString(36)}`,
      kind: "peer",
      label: `@peer:${cleanLabel}`,
      detail: bounded.slice(0, 140),
      payload: bounded,
    });
    st.focusAgentStage({ threadId: target.id });
    st.pushToast("success", `Merged "${cleanLabel}" into ${target.title}`);
  },

  attachStreamContextChip: (sourceThreadId) => {
    const st = get();
    const src = st.threads.find((t) => t.id === sourceThreadId);
    if (!src) return;
    const { lastSummary, touchedFiles, recentDigest } = buildThreadPeerDigest(src, st.workspaceRoot);
    const payloadParts = [
      `Peer Stream: ${src.title} (${src.id})`,
      touchedFiles.length > 0 ? `Touched Files: ${touchedFiles.join(", ")}` : "",
      recentDigest || lastSummary || "(No assistant output recorded yet)",
    ].filter(Boolean);
    st.attachContextChip({
      id: `stream:${src.id}`,
      kind: "peer",
      label: `@stream:${src.title.slice(0, 28)}`,
      detail: (lastSummary || `${src.messages.length} msgs`).slice(0, 120),
      payload: payloadParts.join("\n\n").slice(0, 6000),
    });
    st.focusAgentStage();
    st.pushToast("info", `Attached @stream:${src.title} context to active mission`);
  },

  sendNoteToThread: async (targetThreadId, title, content, topic = "handoff") => {
    const cleanTitle = title.trim();
    const cleanContent = content.trim();
    if (!cleanTitle || !cleanContent) return;
    const startEpoch = workspaceLifecycleSeq;
    const st = get();
    const startRoot = st.workspaceRoot;
    const active = st.threads.find((t) => t.id === st.activeThreadId);
    const target = st.threads.find((t) => t.id === targetThreadId);
    if (!target) {
      get().pushToast("info", "Target stream no longer exists in the active workspace");
      return;
    }
    if (active && targetThreadId === active.id) {
      if (st.activeRunIdsByThread[targetThreadId]) {
        await st.steerActiveAgentRun(`${cleanTitle}: ${cleanContent}`, targetThreadId);
      } else {
        get().pushToast(
          "info",
          "Select a different target stream, or send your message directly in this thread."
        );
      }
      return;
    }
    const targetLabel = target.title;
    const recordVisibleExchange = (
      exchangeId: string,
      deliveredLive: boolean,
      timestamp: string
    ) => {
      const fromId = active?.id ?? "operator";
      const fromLbl = active ? `Operator (${active.title})` : "Operator";
      set((s) => ({
        threads: s.threads.map((t) => {
          if (t.id !== targetThreadId && t.id !== active?.id) return t;
          // When deliveredLive is true, Rust's PeerExchangeRecorded event records the single
          // "received" card on targetThreadId when drained; only append the local "sent" card on sender.
          if (deliveredLive && t.id === targetThreadId) return t;
          const direction: "sent" | "received" = t.id === targetThreadId ? "received" : "sent";
          const ex = {
            kind: "exchange" as const,
            id: `${exchangeId}-${direction}`,
            direction,
            peerThreadId: direction === "received" ? fromId : targetThreadId,
            peerLabel: direction === "received" ? fromLbl : targetLabel,
            topic,
            title: cleanTitle,
            content: cleanContent,
            deliveredLive,
            timestamp,
          };
          const msgs = [...t.messages];
          const last = msgs[msgs.length - 1];
          if (last && last.role === "assistant") {
            msgs[msgs.length - 1] = appendExchangeToMessageTimeline(last, ex);
          } else {
            msgs.push({
              id: generateClientId("peermsg"),
              role: "assistant",
              content: "",
              timestamp: nowHHMM(),
              timeline: [ex],
            });
          }
          return { ...t, messages: msgs };
        }),
      }));
    };
    if (isTauriRuntime() && startRoot) {
      try {
        await syncPeerDirectoryToBackend(st);
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
        const out = await ipc.sendPeerStreamMessage({
          workspaceRoot: startRoot,
          fromThreadId: active?.id ?? "operator",
          fromLabel: active ? `Operator via ${active.title}` : "Operator",
          targetThreadId,
          topic,
          title: cleanTitle,
          content: cleanContent,
        });
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
        if (out?.entry) {
          blackboardSeq += 1;
          set((s) => {
            let nextActivity = withThreadUnseen(s, targetThreadId, "gold");
            if (targetThreadId !== s.activeThreadId) {
              nextActivity = withRailUnseen({ ...s, agentActivity: nextActivity }, "workspaces", "gold");
            }
            return {
              blackboardEntries: [...s.blackboardEntries.filter((b) => b.id !== out.entry.id), out.entry].slice(-120),
              agentActivity: nextActivity,
            };
          });
          recordVisibleExchange(out.entry.id, Boolean(out.deliveredLive), out.entry.timestamp);
          void get().persistToSqlite();
        }
        get().pushToast(
          "success",
          out?.deliveredLive
            ? `Delivered live mid-turn note → ${targetLabel}`
            : `Queued peer handoff for ${targetLabel} (next turn)`
        );
        return;
      } catch (e) {
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
        get().pushToast("error", `Failed sending peer note: ${String(e)}`);
        return;
      }
    }
    const ts = new Date().toISOString();
    await st.postBlackboardNote({
      topic,
      title: cleanTitle,
      content: cleanContent,
      authorLabel: "Operator",
      authorThreadId: active?.id ?? "operator",
      targetThreadId,
    });
    if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
    recordVisibleExchange(generateClientId("peer"), false, ts);
    set((s) => ({ agentActivity: withThreadUnseen(s, targetThreadId, "gold") }));
    void get().persistToSqlite();
    get().pushToast("success", `Queued peer note for ${targetLabel}`);
  },

  broadcastToSwarmLanes: async (swarmId, message) => {
    const clean = message.trim();
    if (!clean) return;
    const startEpoch = workspaceLifecycleSeq;
    const st = get();
    const startRoot = st.workspaceRoot;
    const sess = st.swarmSessions.find((s) => s.id === swarmId);
    if (!sess) return;
    const swarmLaneThreadIds = sess.lanes.map((l) => l.threadId);
    let deliveredLiveCount = 0;
    const deliveredLiveIds = new Set<string>();
    let queuedCount = 0;
    // Exclude paused lanes that will be immediately woken via `resumeSwarmLane` from the
    // disk blackboard fan-out so they don't receive BOTH `[Peer Broadcast]` user prompt AND
    // a duplicate Round-0 direct blackboard handoff.
    const immediateWakeThreadIds = new Set<string>();
    if (!sess.budgetExceeded) {
      for (const lane of sess.lanes) {
        if ((lane.status === "running" || lane.status === "paused") && !st.activeRunIdsByThread[lane.threadId]) {
          immediateWakeThreadIds.add(lane.threadId);
        }
      }
    }
    const peerBusTargetIds = swarmLaneThreadIds.filter((tid) => !immediateWakeThreadIds.has(tid));
    if (isTauriRuntime() && startRoot && peerBusTargetIds.length > 0) {
      try {
        await syncPeerDirectoryToBackend(st);
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
        const out = await ipc.sendPeerStreamMessage({
          workspaceRoot: startRoot,
          fromThreadId: sess.coordinatorThreadId,
          fromLabel: "Operator Broadcast",
          targetThreadId: "*",
          targetThreadIds: peerBusTargetIds,
          topic: "handoff",
          title: `Swarm Broadcast · ${sess.title}`,
          content: clean,
        });
        if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
        if (out?.entry && out.persisted !== false) {
          blackboardSeq += 1;
          set((s) => ({
            blackboardEntries: [...s.blackboardEntries.filter((b) => b.id !== out.entry.id), out.entry].slice(-120),
          }));
          // Refresh full workspace blackboard so entries 2..N of multi-lane idle fan-out stay synced.
          void get().refreshBlackboard();
        }
        for (const tid of out?.deliveredLiveTargets ?? []) {
          deliveredLiveIds.add(tid);
        }
        deliveredLiveCount = deliveredLiveIds.size;
      } catch {
        await st.postBlackboardNote({
          topic: "handoff",
          title: `Swarm Broadcast · ${sess.title}`,
          content: clean,
          authorLabel: "Operator Broadcast",
          authorThreadId: sess.coordinatorThreadId,
        });
      }
    } else if (!isTauriRuntime()) {
      await st.postBlackboardNote({
        topic: "handoff",
        title: `Swarm Broadcast · ${sess.title}`,
        content: clean,
        authorLabel: "Operator Broadcast",
        authorThreadId: sess.coordinatorThreadId,
      });
    }
    if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) return;
    const liveSess = get().swarmSessions.find((s) => s.id === swarmId);
    if (!liveSess) return;
    // Record visible "broadcast" exchange card on Coordinator timeline & visible received card on unwoken/idle lanes
    const broadcastExId = generateClientId("bcast");
    const broadcastStamp = nowHHMM();
    const unwokenLaneThreadIds = new Set<string>();
    for (const lane of liveSess.lanes) {
      if (!deliveredLiveIds.has(lane.threadId)) {
        const willWakeNow =
          !liveSess.budgetExceeded &&
          (lane.status === "running" || lane.status === "paused") &&
          !get().activeRunIdsByThread[lane.threadId];
        if (!willWakeNow) {
          unwokenLaneThreadIds.add(lane.threadId);
        }
      }
    }
    set((s) => {
      let nextActivity = s.agentActivity;
      for (const lane of liveSess.lanes) {
        if (!deliveredLiveIds.has(lane.threadId) && lane.threadId !== s.activeThreadId) {
          nextActivity = withThreadUnseen({ ...s, agentActivity: nextActivity }, lane.threadId, "gold");
        }
      }
      return {
        agentActivity: nextActivity,
        threads: s.threads.map((t) => {
          if (t.id === liveSess.coordinatorThreadId) {
            const bcastBlock = {
              kind: "exchange" as const,
              id: broadcastExId,
              direction: "broadcast" as const,
              peerLabel: `All ${liveSess.lanes.length} Lanes`,
              topic: "handoff",
              title: `Swarm Broadcast · ${liveSess.title}`,
              content: clean,
              deliveredLive: deliveredLiveCount > 0,
              timestamp: broadcastStamp,
            };
            const msgs = [...t.messages];
            const last = msgs[msgs.length - 1];
            if (last && last.role === "assistant") {
              msgs[msgs.length - 1] = appendExchangeToMessageTimeline(last, bcastBlock);
            } else {
              msgs.push({
                id: generateClientId("peermsg"),
                role: "assistant",
                content: "",
                timestamp: broadcastStamp,
                timeline: [bcastBlock],
              });
            }
            return { ...t, messages: msgs };
          }
          if (unwokenLaneThreadIds.has(t.id)) {
            const recvBlock = {
              kind: "exchange" as const,
              id: `${broadcastExId}-${t.id}-recv`,
              direction: "received" as const,
              peerThreadId: liveSess.coordinatorThreadId,
              peerLabel: "Operator Broadcast",
              topic: "handoff",
              title: `Swarm Broadcast · ${liveSess.title}`,
              content: clean,
              deliveredLive: false,
              timestamp: broadcastStamp,
            };
            const msgs = [...t.messages];
            const last = msgs[msgs.length - 1];
            if (last && last.role === "assistant") {
              msgs[msgs.length - 1] = appendExchangeToMessageTimeline(last, recvBlock);
            } else {
              msgs.push({
                id: generateClientId("peermsg"),
                role: "assistant",
                content: "",
                timestamp: broadcastStamp,
                timeline: [recvBlock],
              });
            }
            return { ...t, messages: msgs };
          }
          return t;
        }),
      };
    });
    if (!liveSess.budgetExceeded) {
      for (const lane of liveSess.lanes) {
        if (lane.status === "running" || lane.status === "paused") {
          const isRunning = Boolean(get().activeRunIdsByThread[lane.threadId]);
          if (isRunning) {
            if (!deliveredLiveIds.has(lane.threadId)) {
              set((s) => {
                const msgText = `[Peer Broadcast] ${clean}`;
                const existingItems = s.queuedPromptItemsByThread[lane.threadId] ?? (
                  s.queuedPromptsByThread[lane.threadId]
                    ? [{ id: generateClientId("qp"), text: s.queuedPromptsByThread[lane.threadId] }]
                    : []
                );
                const updatedItems =
                  existingItems.length > 0
                    ? [
                        { ...existingItems[0], text: `${existingItems[0].text}\n\n${msgText}` },
                        ...existingItems.slice(1),
                      ]
                    : [{ id: generateClientId("qp"), text: msgText }];
                return {
                  queuedPromptItemsByThread: {
                    ...s.queuedPromptItemsByThread,
                    [lane.threadId]: updatedItems,
                  },
                  queuedPromptsByThread: {
                    ...s.queuedPromptsByThread,
                    [lane.threadId]: updatedItems[0].text,
                  },
                };
              });
              queuedCount += 1;
            }
          } else {
            if (get().resumeSwarmLane(swarmId, lane.id, `[Peer Broadcast] ${clean}`)) {
              queuedCount += 1;
            }
          }
        }
      }
    }
    void get().persistToSqlite();
    get().pushToast(
      "success",
      deliveredLiveCount > 0 || queuedCount > 0
        ? `Broadcast live to ${deliveredLiveCount} running lane(s)${queuedCount > 0 ? ` + queued/woke ${queuedCount}` : ""}`
        : "Published to Shared Blackboard for all agents & sub-agents"
    );
  },

  refreshGitSummary: async () => {
    const root = get().workspaceRoot;
    if (!root || !isTauriRuntime()) return;
    const startEpoch = workspaceLifecycleSeq;
    try {
      const summary = await ipc.getGitSummary(root);
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === root) {
        set({ gitSummary: summary });
      }
    } catch {
      // Non-fatal background git status refresh
    }
  },

  refreshWorkspaceMemories: async () => {
    const seq = ++memoriesSeq;
    const startEpoch = workspaceLifecycleSeq;
    const root = get().workspaceRoot;
    if (!root) {
      set({ workspaceMemories: [] });
      return [];
    }
    try {
      const list = await ipc.listWorkspaceAgentMemories(root);
      if (
        memoriesSeq !== seq ||
        workspaceLifecycleSeq !== startEpoch ||
        get().workspaceRoot !== root
      ) {
        return get().workspaceMemories;
      }
      set({ workspaceMemories: list });
      return list;
    } catch {
      return get().workspaceMemories;
    }
  },

  upsertWorkspaceMemory: async (key, content) => {
    const startEpoch = workspaceLifecycleSeq;
    const root = get().workspaceRoot;
    if (!root) return;
    try {
      await ipc.upsertWorkspaceAgentMemory(root, key, content);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return;
      await get().refreshWorkspaceMemories();
      get().pushToast("success", `Saved workspace memory '${key}'`);
    } catch (e) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return;
      get().pushToast("error", `Failed saving workspace memory: ${String(e)}`);
    }
  },

  deleteWorkspaceMemory: async (key) => {
    const startEpoch = workspaceLifecycleSeq;
    const root = get().workspaceRoot;
    if (!root) return;
    try {
      await ipc.deleteWorkspaceAgentMemory(root, key);
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return;
      await get().refreshWorkspaceMemories();
      get().pushToast("info", `Removed workspace memory '${key}'`);
    } catch (e) {
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== root) return;
      get().pushToast("error", `Failed deleting workspace memory: ${String(e)}`);
    }
  },

  toggleThreadTodoItem: (threadId, itemId) => {
    let toggledLabel = "";
    let nextStatus: AgentTodoItem["status"] | null = null;
    set((s) => ({
      threads: s.threads.map((t) => {
        if (t.id !== threadId || !t.todoItems) return t;
        return {
          ...t,
          todoItems: t.todoItems.map((it) => {
            if (it.id !== itemId) return it;
            toggledLabel = it.title;
            nextStatus = it.status === "completed" ? "pending" : "completed";
            return { ...it, status: nextStatus };
          }),
        };
      }),
    }));
    if (nextStatus && toggledLabel) {
      get().announce(
        `${nextStatus === "completed" ? "Completed" : "Reopened"} step: ${toggledLabel}`,
        "verbose"
      );
      void get().persistToSqlite();
    }
  },

  addThreadTodoItem: (threadId, title) => {
    const clean = title.trim().slice(0, 260);
    if (!clean) return;
    let added = false;
    set((s) => ({
      threads: s.threads.map((t) => {
        if (t.id !== threadId) return t;
        const existing = t.todoItems ?? [];
        if (existing.length >= 40) return t;
        const item: AgentTodoItem = {
          id: `step-${Date.now().toString(36)}-${existing.length + 1}`,
          title: clean,
          status: "pending",
        };
        added = true;
        return {
          ...t,
          todoItems: [...existing, item],
        };
      }),
    }));
    if (added) {
      get().announce(`Added checklist step: ${clean}`, "verbose");
      void get().persistToSqlite();
    }
  },

  removeThreadTodoItem: (threadId, itemId) => {
    let removed = false;
    set((s) => ({
      threads: s.threads.map((t) => {
        if (t.id !== threadId || !t.todoItems) return t;
        const next = t.todoItems.filter((it) => it.id !== itemId);
        removed = next.length < t.todoItems.length;
        return {
          ...t,
          todoItems: next.length > 0 ? next : undefined,
          todoNotes: next.length > 0 ? t.todoNotes : undefined,
        };
      }),
    }));
    if (removed) {
      void get().persistToSqlite();
    }
  },

  clearCompletedThreadTodos: (threadId) => {
    let removedCount = 0;
    set((s) => ({
      threads: s.threads.map((t) => {
        if (t.id !== threadId || !t.todoItems) return t;
        const remaining = t.todoItems.filter((it) => it.status !== "completed");
        removedCount = t.todoItems.length - remaining.length;
        return {
          ...t,
          todoItems: remaining.length > 0 ? remaining : undefined,
          todoNotes: remaining.length > 0 ? t.todoNotes : undefined,
        };
      }),
    }));
    if (removedCount > 0) {
      get().announce(`Cleared ${removedCount} completed checklist step${removedCount === 1 ? "" : "s"}`, "verbose");
      void get().persistToSqlite();
    }
  },

  refreshBgProcesses: async () => {
    const startEpoch = workspaceLifecycleSeq;
    const root = get().workspaceRoot || null;
    if (!root) {
      set({ bgProcesses: [], selectedBgProcessId: null });
      return [];
    }
    try {
      const list = await ipc.listBgProcesses(root);
      if (workspaceLifecycleSeq !== startEpoch || (get().workspaceRoot || null) !== root) {
        return get().bgProcesses;
      }
      set((s) => {
        const nextSelected =
          s.selectedBgProcessId && list.some((p) => p.id === s.selectedBgProcessId)
            ? s.selectedBgProcessId
            : (list[0]?.id ?? null);
        return { bgProcesses: list, selectedBgProcessId: nextSelected };
      });
      return list;
    } catch {
      return get().bgProcesses;
    }
  },

  startBgProcess: async (command, opts) => {
    const trimmed = command.trim();
    if (!trimmed) return null;
    const startEpoch = workspaceLifecycleSeq;
    const st = get();
    const startRoot = st.workspaceRoot;
    const cwd = (opts?.cwd && opts.cwd.trim()) || startRoot;
    if (!cwd) {
      st.pushToast("error", "Open a workspace folder before starting a background process.");
      return null;
    }
    try {
      const info = await ipc.startBgProcess(
        {
          command: trimmed,
          label: opts?.label ?? null,
          cwd,
          scrubSecrets: st.settings.defaultScrubWorkerEnv,
          startedBy: "user",
        },
        startRoot || undefined
      );
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return info;
      }
      await get().refreshBgProcesses();
      if (workspaceLifecycleSeq !== startEpoch || get().workspaceRoot !== startRoot) {
        return info;
      }
      set((s) => ({
        selectedBgProcessId: info.id,
        ...(s.shellMode === "ide" ? { bottomOpen: true, activeBottomTab: "processes" as const } : {}),
      }));
      get().addAuditLog({
        kind: "pty",
        verdict: "allowed",
        summary: `bg_process_start: ${info.label} (${info.id})`,
        detail: `pid=${info.pid ?? "?"} · ${trimmed.slice(0, 120)}`,
      });
      get().pushToast("success", `Started background process ${info.label} (${info.id})`);
      get().announce(`Started background process ${info.label}`);
      return info;
    } catch (e) {
      if (workspaceLifecycleSeq === startEpoch && get().workspaceRoot === startRoot) {
        get().pushToast("error", `Failed starting background process: ${String(e)}`);
      }
      return null;
    }
  },

  stopBgProcess: async (processId, force = false) => {
    try {
      const info = await ipc.stopBgProcess(processId, force);
      await get().refreshBgProcesses();
      if (info) {
        get().pushToast("info", `Stopped ${info.label} (${info.id})`);
        get().announce(`Stopped background process ${info.label}`);
      }
    } catch (e) {
      get().pushToast("error", `Failed stopping process: ${String(e)}`);
    }
  },

  pruneExitedBgProcesses: async () => {
    try {
      const n = await ipc.pruneExitedBgProcesses();
      await get().refreshBgProcesses();
      if (n > 0) {
        get().pushToast("info", `Cleared ${n} exited background process${n === 1 ? "" : "es"}`);
        get().announce(`Cleared ${n} exited background processes`);
      }
    } catch (e) {
      get().pushToast("error", `Failed pruning background processes: ${String(e)}`);
    }
  },

  addAuditLog: (entry) =>
    set((s) => ({
      auditLogs: [
        { ...entry, id: `log-${Date.now()}-${Math.random()}`, timestamp: nowHHMM() },
        ...s.auditLogs.slice(0, 199),
      ],
    })),

  refreshLyberAccountStatus: async () => {
    const seq = ++lyberStatusReqSeq;
    try {
      const baseUrl = get().providerBaseUrls.lyber;
      const status = await ipc.getLyberAccountStatus(baseUrl);
      if (seq === lyberStatusReqSeq) {
        set({ lyberAccountStatus: status });
      }
      return status;
    } catch {
      return get().lyberAccountStatus;
    }
  },

  connectDetectedLocalLyberKey: async () => {
    try {
      const st = await ipc.importLyberLocalEnv();
      if (!st.hasKey) {
        get().pushToast(
          "error",
          "No local Lyber.ai key found in $LYBER_API_KEY, ~/.codex, ~/.hermes, ~/.config/opencode, ~/.claude, or ~/.config/lyber"
        );
        return false;
      }
      try {
        localStorage.removeItem(LYBER_AUTO_IMPORT_DISMISSED_KEY);
      } catch {
        // ignore storage errors
      }
      get().updateActiveAgentConfig({ provider: "lyber" });
      await get().refreshProviderKeyStatuses();
      const acct = await get().refreshLyberAccountStatus();
      await get().syncProviderModels("lyber", { notify: false });
      const bal =
        acct?.availableMicroUsdc != null
          ? ` · $${(acct.availableMicroUsdc / 1_000_000).toFixed(2)} available`
          : "";
      get().pushToast("success", `Connected local Lyber.ai key (${st.maskedHint ?? "Keychain"})${bal}`);
      get().announce("Connected local Lyber.ai API key");
      return true;
    } catch (e) {
      get().pushToast("error", `Failed connecting local Lyber key: ${String(e)}`);
      return false;
    }
  },

  signInWithLyberAccount: async () => {
    if (get().signingInLyber) return false;
    const seq = ++lyberSignInSeq;
    set({ signingInLyber: true });
    try {
      const baseUrl = get().providerBaseUrls.lyber;
      const outcome = await ipc.signInWithLyber(baseUrl);
      if (outcome.status === "cancelled") {
        get().announce("Lyber.ai sign-in cancelled", "verbose");
        return false;
      }
      if (outcome.status === "pending_access") {
        get().pushToast("info", outcome.message);
        get().announce(outcome.message);
        return false;
      }
      if (outcome.status !== "connected") {
        get().pushToast("error", outcome.message || "Lyber.ai sign-in did not complete.");
        get().announce(outcome.message || "Lyber.ai sign-in failed");
        return false;
      }
      try {
        localStorage.removeItem(LYBER_AUTO_IMPORT_DISMISSED_KEY);
      } catch {
        // ignore storage errors
      }
      if (lyberSignInSeq === seq) {
        set({ signingInLyber: false });
      }
      if (outcome.account) {
        set({ lyberAccountStatus: outcome.account });
      } else {
        await get().refreshLyberAccountStatus();
      }
      get().updateActiveAgentConfig({ provider: "lyber" });
      await get().refreshProviderKeyStatuses();
      await get().syncProviderModels("lyber", { notify: false });
      get().pushToast("success", outcome.message);
      get().announce(outcome.message);
      return true;
    } catch (e) {
      get().pushToast("error", `Lyber.ai sign-in failed: ${String(e)}`);
      get().announce("Lyber.ai sign-in failed");
      return false;
    } finally {
      if (lyberSignInSeq === seq) {
        set({ signingInLyber: false });
      }
    }
  },

  reopenLyberSignInAccount: async () => {
    if (!get().signingInLyber || get().reopeningLyber) return;
    const beforeSeq = lyberSignInSeq;
    set({ reopeningLyber: true });
    let shouldRestart = false;
    try {
      const reopened = await ipc.reopenLyberSignIn();
      if (reopened) {
        if (get().signingInLyber && lyberSignInSeq === beforeSeq) {
          get().pushToast(
            "info",
            "Re-opened Lyber.ai approval page in your browser — click Connect to finish."
          );
          get().announce("Re-opened Lyber.ai approval page in browser", "verbose");
        }
        return;
      }
      if (get().signingInLyber && lyberSignInSeq === beforeSeq) {
        shouldRestart = true;
      }
    } catch (e) {
      get().pushToast("error", `Failed re-opening Lyber.ai approval page: ${String(e)}`);
      return;
    } finally {
      set({ reopeningLyber: false });
    }
    if (!shouldRestart || !get().signingInLyber || lyberSignInSeq !== beforeSeq) return;
    // Active pairing session expired right as the user clicked; start a fresh one cleanly.
    await get().cancelLyberSignInAccount();
    await get().signInWithLyberAccount();
  },

  cancelLyberSignInAccount: async () => {
    lyberSignInSeq += 1;
    try {
      await ipc.cancelLyberSignIn();
    } catch {
      // ignore cancellation race
    } finally {
      set({ signingInLyber: false });
    }
  },

  disconnectLyberAccount: async () => {
    try {
      const cleared = await ipc.setProviderApiKey("lyber", "");
      try {
        localStorage.setItem(LYBER_AUTO_IMPORT_DISMISSED_KEY, "1");
      } catch {
        // ignore storage errors
      }
      get().setProviderKeyStatus(cleared);
      await get().refreshLyberAccountStatus();
      await get().syncProviderModels("lyber", { notify: false });
      get().pushToast("info", "Disconnected Lyber.ai account and removed Keychain key");
      get().announce("Disconnected Lyber.ai account");
    } catch (e) {
      get().pushToast("error", `Failed disconnecting Lyber.ai: ${String(e)}`);
    }
  },

  checkForAppUpdates: async (opts) => {
    const manual = Boolean(opts?.manual);
    if (manual) {
      pendingManualUpdateCheck = true;
    }
    if (activeUpdateCheckPromise) {
      return activeUpdateCheckPromise;
    }
    set({ checkingForUpdates: true });
    const run = (async (): Promise<AppUpdateCheckResult | null> => {
      try {
        const st = get();
        const includeBeta = Boolean(st.settings.includeBetaUpdates);
        const res = await ipc.checkAppUpdate(includeBeta);
        const isManual = pendingManualUpdateCheck;
        const nowMs = Date.now();
        if (!res.error) {
          try {
            localStorage.setItem(UPDATE_LAST_CHECK_KEY, String(nowMs));
          } catch {
            // ignore storage quota errors
          }
        }
        set((s) => ({
          // Never clobber a previously discovered valid update on a silent background offline failure
          appUpdateInfo: !isManual && res.error && s.appUpdateInfo && !s.appUpdateInfo.error ? s.appUpdateInfo : res,
          lastUpdateCheckAt: res.error ? s.lastUpdateCheckAt : nowMs,
          updateNoticeManualReveal: isManual ? Boolean(res.updateAvailable) : s.updateNoticeManualReveal,
        }));
        if (isManual) {
          if (res.updateAvailable && res.latestVersion) {
            get().announce(`Update v${res.latestVersion} is available`);
            get().pushToast("success", `Update v${res.latestVersion} is available`, {
              actionLabel: "Download ↗",
              onAction: () => {
                const targetUrl = res.downloadUrl || res.releaseUrl || "https://abliterated.tools/#platforms";
                void ipc.openExternalUrl(targetUrl).catch(() => {});
              },
              durationMs: 10000,
            });
          } else if (res.error) {
            get().pushToast("info", "Could not reach the update feed right now.");
            get().announce("Could not reach the update feed");
          } else {
            get().pushToast("success", `abliterated.tools v${res.currentVersion} is up to date`);
            get().announce(`Up to date on version ${res.currentVersion}`);
          }
        }
        return res;
      } catch (err) {
        if (pendingManualUpdateCheck) {
          const errMsg = String(err || "Could not reach the update feed");
          set({
            appUpdateInfo: {
              currentVersion: APP_VERSION,
              latestVersion: null,
              updateAvailable: false,
              releaseUrl: "https://abliterated.tools/#platforms",
              downloadUrl: null,
              releaseNotes: null,
              publishedAt: null,
              sha256: null,
              source: "error",
              checkedAt: new Date().toISOString(),
              error: errMsg,
            },
            updateNoticeManualReveal: false,
          });
          get().pushToast("info", "Could not check for updates right now.");
        }
        return null;
      } finally {
        pendingManualUpdateCheck = false;
        activeUpdateCheckPromise = null;
        set({ checkingForUpdates: false });
      }
    })();
    activeUpdateCheckPromise = run;
    return run;
  },

  dismissUpdateNoticeReveal: () => set({ updateNoticeManualReveal: false }),

  snoozeAppUpdate: () => {
    const until = Date.now() + SNOOZE_DURATION_MS;
    get().updateSettings({ updateSnoozedUntil: until });
    set({ updateNoticeManualReveal: false });
    get().announce("Update reminder snoozed for 7 days", "verbose");
  },

  skipAppUpdateVersion: (version) => {
    const clean = normalizeSemver(version);
    if (!clean) return;
    get().updateSettings({ skippedUpdateVersion: clean, updateSnoozedUntil: null });
    set({ updateNoticeManualReveal: false });
    get().announce(`Skipped update version ${clean}`, "verbose");
  },

  disableAutoUpdateChecks: () => {
    get().updateSettings({ autoCheckUpdates: false, updateSnoozedUntil: null });
    set({ updateNoticeManualReveal: false });
    get().announce("Automatic update checks turned off", "essential");
  },

  updateSettings: (patch, opts) => {
    let nextSettingsSnapshot: AppSettings | null = null;
    set((s) => {
      const mergedPatch: Partial<AppSettings> = { ...patch };
      // When selecting ANY built-in theme without explicitly passing customThemeOverrides,
      // automatically clear custom theme overrides so the selected built-in palette takes full effect
      // (even if clicking the same base themeId that customThemeOverrides was layered over).
      if (
        patch.themeId !== undefined &&
        patch.customThemeOverrides === undefined &&
        s.settings.customThemeOverrides
      ) {
        mergedPatch.customThemeOverrides = null;
        mergedPatch.customThemeName = null;
      }
      const next = sanitizeAppSettings({ ...s.settings, ...mergedPatch }, s.settings);
      nextSettingsSnapshot = next;
      try {
        localStorage.setItem(SETTINGS_KEY, JSON.stringify(next));
      } catch {
        // Warn operator if WKWebView/Chromium localStorage quota is exhausted so settings don't silently revert
        setTimeout(() => {
          get().pushToast(
            "warning",
            "Browser storage quota reached — settings could not be persisted locally. Clear old baselines or storage in Settings."
          );
        }, 0);
      }
      return {
        settings: next,
        ...(patch.proxyMitmEnabled !== undefined ? { proxyMitmEnabled: next.proxyMitmEnabled } : {}),
        ...(patch.proxyAllowInsecureTls !== undefined
          ? { proxyAllowInsecureTls: next.proxyAllowInsecureTls }
          : {}),
        ...(next.srVerbosity === "off" ? { srAnnouncement: "" } : {}),
      };
    });
    const savedSettings = nextSettingsSnapshot as AppSettings | null;
    if (
      !opts?.skipBackendSync &&
      savedSettings &&
      (patch.mandatoryScopeAttestation !== undefined ||
        patch.maxAgentRps !== undefined ||
        patch.sandboxMode !== undefined)
    ) {
      pushLiveSafetyToBackend(savedSettings);
    }
    if (
      !opts?.skipBackendSync &&
      savedSettings &&
      patch.customProviderAllowInsecureTls !== undefined
    ) {
      ipc
        .setCustomProviderAllowInsecureTls(Boolean(savedSettings.customProviderAllowInsecureTls))
        .catch(() => {});
    }
  },

  announce: (srAnnouncement, level = "essential") =>
    set((s) => {
      if (s.settings.srVerbosity === "off") return s;
      if (s.settings.srVerbosity === "essential" && level === "verbose") return s;
      return { srAnnouncement };
    }),
  };
});
