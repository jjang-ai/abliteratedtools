// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { formatProxyUrlForShell } from "./agentSecurity";
import { APP_VERSION, isAllowedUpdateUrl } from "./updatePolicy";
import type {
  AgentConfig,
  AgentTodoItem,
  AppUpdateCheckResult,
  BgProcessInfo,
  BgProcessLogPayload,
  BlackboardEntry,
  PeerDeliveryOutcome,
  PeerStreamDescriptor,
  ProxyPoolSnapshot,
  ProxyRotationStrategy,
  SandboxBrowserStatus,
  CheckpointRecord,
  DetectedTool,
  FileEntry,
  FindingItem,
  FuzzResultRow,
  GitBranchInfo,
  GitCommitEntry,
  GitFileCommitEntry,
  GitGutterHunk,
  GitStashEntry,
  GitSummary,
  HttpRecord,
  IntentNode,
  LyberAccountStatus,
  LyberSignInOutcome,
  ProviderDiagnosticResult,
  RemoteModelDescriptor,
  SastDiagnostic,
  SbomExportResult,
  ScopeDecision,
  ScopeRule,
  SearchMatch,
  SystemPermissionsReport,
  WorkspaceMemoryEntry,
  WorkspaceRulesPayload,
  WorkspaceSbomInventory,
  WorkspaceSessionSummary,
} from "@abliterated/contracts";

export const ALLOWED_EXTERNAL_BRAND_URLS: ReadonlySet<string> = new Set([
  "https://abliterated.tools",
  "https://x.com/dealignai",
  "https://dealign.ai",
  "https://github.com/jjang-ai/abliteratedtools",
  "https://github.com/jjang-ai",
  "https://lyber.ai",
  "https://www.lyber.ai",
  "https://www.lyber.ai/dashboard/",
  "https://www.lyber.ai/dashboard/billing/",
  "https://www.lyber.ai/dashboard/keys/",
  "https://www.lyber.ai/access/",
  "mailto:eric@dealign.ai",
]);

export function isAllowedExternalBrandUrl(raw: string): boolean {
  const trimmed = raw.trim();
  return ALLOWED_EXTERNAL_BRAND_URLS.has(trimmed) || isAllowedUpdateUrl(trimmed);
}

export interface StorageStats {
  dbPath: string;
  dbBytes: number;
  walBytes: number;
  shmBytes: number;
  totalDiskBytes: number;
  workspaceCount: number;
  checkpointCount: number;
  revertedCheckpointCount: number;
  checkpointPayloadBytes: number;
  snapshotPayloadBytes: number;
  totalThreads: number;
  totalFindings: number;
  totalHttpRecords: number;
  totalSwarmSessions: number;
}

export interface DatabaseHealthStatus {
  ok: boolean;
  error: string | null;
}

export interface GlobalSearchHit {
  workspaceRoot: string;
  entityKind: "thread" | "finding" | "http" | "scope" | "swarm" | string;
  entityId: string;
  title: string;
  snippet: string;
}

export interface TurnCheckpointRecord {
  workspaceRoot: string;
  threadId: string;
  roundIdx: number;
  reason: string;
  payloadJson: string;
  updatedAt: string;
}

export interface LiveRuntimeTelemetry {
  activePtyCount: number;
  runningBgCount: number;
  proxyRunning: boolean;
  proxyBindAddr: string | null;
  pendingInterceptCount: number;
  mcpServerCount: number;
  tempCdpDirCount: number;
  tempCdpBytes: number;
  browserShotsBytes: number;
}

export interface SweepTempArtifactsResult {
  removedItems: number;
  reclaimedBytes: number;
}

export interface WorkspaceSnapshotPayload {
  workspaceRoot: string;
  engagementName: string;
  scopeRulesJson: string;
  findingsJson: string;
  threadsJson: string;
  httpRecordsJson: string;
  intentNodesJson?: string;
  swarmSessionsJson?: string;
  updatedAt: string;
}

export interface PlannedSwarmLaneDto {
  title: string;
  focus: string;
  instruction: string;
}

export interface SwarmPlanResponseDto {
  lanes: PlannedSwarmLaneDto[];
  plannerTokensEst: number;
  usedFallback: boolean;
  plannerError?: string;
}

export interface PlatformInfo {
  os: string;
  arch: string;
  defaultShell: string;
  homeDir: string;
  appDataDir: string;
  isMacos: boolean;
  osLocale?: string | null;
}

export interface PtySessionInfo {
  sessionId: string;
  shell: string;
  cwd: string;
  scrubSecrets: boolean;
}

export interface PtyExitPayload {
  sessionId: string;
  exitCode: number | null;
}

export interface LiveRuntimeSafetyConfig {
  mandatoryScopeAttestation?: boolean | null;
  maxAgentRps?: number | null;
  clearMaxAgentRps?: boolean | null;
  quarantineTargetData?: boolean | null;
  scrubWorkerEnv?: boolean | null;
  defaultSandboxRuntime?: string | null;
  workspaceRoot?: string | null;
  threadId?: string | null;
}

export interface DecodeResult {
  operation: string;
  output: string;
  ok: boolean;
  error: string | null;
}

export interface RepeaterResponse {
  ok: boolean;
  blockedByScope: boolean;
  scopeReason: string;
  status: number;
  headers: Record<string, string>;
  orderedHeaders?: Array<[string, string]>;
  body: string;
  isBinary?: boolean;
  bodyBase64?: string | null;
  durationMs: number;
  sizeBytes: number;
  error: string | null;
  viaProxy?: string | null;
}

export interface ProviderKeyStatus {
  providerId: string;
  hasKey: boolean;
  maskedHint: string | null;
}

export interface ProviderCustomHeaderEntry {
  name: string;
  value: string;
}

export interface ProviderCustomHeaderSummary {
  name: string;
  maskedHint: string;
}

export interface FsChangedEvent {
  workspaceRoot: string;
  paths: string[];
  gitChanged: boolean;
}

export type AgentStreamEvent =
  | {
      kind: "turnStarted";
      runId: string;
      threadId: string;
      messageId: string;
      providerId: string;
      modelId: string;
      reasoningEffort: string;
    }
  | { kind: "reasoningDelta"; runId: string; threadId: string; messageId: string; delta: string }
  | { kind: "reasoningReset"; runId: string; threadId: string; messageId: string }
  | { kind: "steeringApplied"; runId: string; threadId: string; messageId: string; notes: string[] }
  | { kind: "undrainedSteeringReturned"; runId: string; threadId: string; messageId: string; notes: string[] }
  | { kind: "textDelta"; runId: string; threadId: string; messageId: string; delta: string }
  | { kind: "textReplaced"; runId: string; threadId: string; messageId: string; content: string }
  | {
      kind: "toolStarted";
      runId: string;
      threadId: string;
      messageId: string;
      toolCallId: string;
      toolName: string;
      summary: string;
      argsPreview?: string | null;
    }
  | {
      kind: "toolApprovalRequired";
      runId: string;
      threadId: string;
      messageId: string;
      approvalId: string;
      toolCallId: string;
      toolName: string;
      summary: string;
      argsPreview: string;
    }
  | {
      kind: "toolCompleted";
      runId: string;
      threadId: string;
      messageId: string;
      toolCallId: string;
      toolName: string;
      status: "success" | "blocked" | "error";
      scopeStatus: "in-scope" | "out-of-scope" | "local";
      summary: string;
      outputPreview: string;
      outputTruncated?: boolean;
      outputTotalChars?: number;
      durationMs: number;
      checkpointId: string | null;
      filePath: string | null;
    }
  | {
      kind: "usageUpdated";
      runId: string;
      threadId: string;
      messageId: string;
      promptTokens: number;
      completionTokens: number;
      cachedTokens: number;
      reasoningTokens?: number | null;
      cacheCreationTokens?: number | null;
      ttftMs?: number | null;
      totalMs?: number | null;
      tokensPerSec?: number | null;
      effectiveMaxTokens?: number | null;
      lyberRevision: string | null;
      isSubagent?: boolean;
    }
  | {
      kind: "retryScheduled";
      runId: string;
      threadId: string;
      messageId: string;
      attempt: number;
      maxAttempts: number;
      httpStatus: number | null;
      waitMs: number;
      reason: string;
    }
  | {
      kind: "contextLimitExceeded";
      runId: string;
      threadId: string;
      messageId: string;
      message: string;
    }
  | {
      kind: "contextCompacted";
      runId: string;
      threadId: string;
      messageId: string;
      beforeTokens: number;
      afterTokens: number;
      messagesCompressed: number;
      strategy: string;
    }
  | {
      kind: "swarmNodeUpdated";
      runId: string;
      threadId: string;
      node: IntentNode;
      resetGraph: boolean;
    }
  | {
      kind: "todoPlanUpdated";
      runId: string;
      threadId: string;
      items: AgentTodoItem[];
      notes: string | null;
    }
  | {
      kind: "findingUpserted";
      runId: string;
      threadId: string;
      finding: FindingItem;
    }
  | {
      kind: "blackboardUpdated";
      runId: string;
      threadId: string;
      entry: BlackboardEntry;
    }
  | {
      kind: "httpExchangeRecorded";
      runId: string;
      threadId: string;
      record: HttpRecord;
    }
  | {
      kind: "sastDiagnosticsUpdated";
      runId: string;
      threadId: string;
      source: string;
      replaceSource: boolean;
      scannedPath?: string | null;
      diagnostics: SastDiagnostic[];
    }
  | {
      kind: "proxyPoolUpdated";
      runId: string;
      threadId: string;
      snapshot?: ProxyPoolSnapshot | null;
    }
  | {
      kind: "sbomUpdated";
      runId: string;
      threadId: string;
      inventory: WorkspaceSbomInventory;
    }
  | {
      kind: "bgProcessChanged";
      runId: string;
      threadId: string;
      processId: string;
      status: string;
    }
  | {
      kind: "scannerRowsRecorded";
      runId: string;
      threadId: string;
      scanner: string;
      rows: ScannerFindingRow[];
    }
  | {
      kind: "proxyStateChanged";
      runId: string;
      threadId: string;
      running: boolean;
      bindAddr: string | null;
      mitmEnabled: boolean;
      interceptEnabled: boolean;
      allowInsecureTls?: boolean;
    }
  | {
      kind: "scopeRulesUpdated";
      runId: string;
      threadId: string;
      rules: ScopeRule[];
    }
  | {
      kind: "workbenchControlRequested";
      runId: string;
      threadId: string;
      action: string;
      payload: Record<string, unknown>;
    }
  | {
      kind: "auditSurfaceRadarUpdated";
      runId: string;
      threadId: string;
      batches: Array<{ categoryId: string; matches: SearchMatch[] }>;
    }
  | {
      kind: "peerExchangeRecorded";
      runId: string;
      threadId: string;
      messageId: string;
      exchangeId?: string | null;
      direction: "sent" | "received" | "broadcast" | string;
      fromThreadId: string;
      fromLabel: string;
      toThreadId: string | null;
      toLabel: string;
      topic: string;
      title: string;
      content: string;
      fileRefs: string[];
      deliveredLive: boolean;
      timestamp: string;
      isSubagentMirror?: boolean;
      actorLabel?: string | null;
    }
  | {
      kind: "peerExchangesDelivered";
      runId: string;
      threadId: string;
      exchangeIds: string[];
    }
  | {
      kind: "subagentSpawned";
      parentRunId: string;
      parentThreadId: string;
      parentToolCallId: string;
      subRunId: string;
      subThreadId: string;
      subMessageId: string;
      title: string;
      objective: string;
      providerId: string;
      modelId: string;
      wireFormat?: string;
      reasoningEffort?: string;
      requestedModelId?: string | null;
      fallbackReason?: string | null;
      readOnly: boolean;
    }
  | { kind: "turnCompleted"; runId: string; threadId: string; messageId: string; cancelled: boolean }
  | { kind: "error"; runId: string; threadId: string; messageId: string; message: string };

export interface LocalCaStatus {
  exists: boolean;
  certPath: string;
  keyPath: string;
  fingerprintSha256: string | null;
  spkiSha256Pin?: string | null;
}

export interface RoleSessionSummary {
  scope: string;
  roleName: string;
  origin: string;
  cookieCount: number;
  cookieNames: string[];
  headerNames: string[];
  hasAuthHeader: boolean;
  authHeaderPreview: string | null;
}

export interface LabBrowserSession {
  pid: number;
  browserName: string;
  proxyUrl: string;
  profileDir: string;
  workspaceRoot: string | null;
  startedAt: string;
}

export interface EditorDraftRecord {
  workspaceRoot: string;
  filePath: string;
  content: string;
  savedAt: string;
}

export interface McpServerConfig {
  id: string;
  name: string;
  command: string;
  args: string[];
  enabled: boolean;
  env?: Record<string, string>;
  startupTimeoutSecs?: number | null;
  callTimeoutSecs?: number | null;
}

export interface McpToolInfo {
  serverId: string;
  name: string;
  description: string;
  inputSchema?: unknown;
}

export interface McpDiscoveryResult {
  ok: boolean;
  serverId: string;
  tools: McpToolInfo[];
  error: string | null;
}

export interface GitBlameLine {
  line: number;
  hash: string;
  shortHash: string;
  author: string;
  authorTime: number;
  summary: string;
  filePathAtCommit: string;
  uncommitted: boolean;
}

export interface GitBlameResult {
  lines: GitBlameLine[];
  truncated: boolean;
}

export interface GitStagedDiffResult {
  diff: string;
  truncated: boolean;
  stagedFiles: string[];
}

export interface GitWorktreeInfo {
  path: string;
  branch: string;
  head: string;
  isMain: boolean;
}

export interface InterceptedRequest {
  id: string;
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  timestamp: string;
  workspaceRoot?: string | null;
  receivedAtMs?: number;
}

export interface InterceptResolution {
  action: "forward" | "drop";
  method?: string | null;
  url?: string | null;
  headers?: Record<string, string> | null;
  body?: string | null;
}

export interface LabBrowserLaunchResult {
  ok: boolean;
  browserName: string;
  binaryPath: string;
  proxyUrl: string;
  profileDir: string;
  error: string | null;
}

export interface ScannerFindingRow {
  id: string;
  tool: string;
  severity: string;
  title: string;
  target: string;
  detail: string;
  filePath: string | null;
  lineNumber: number | null;
}

export interface ScannerRunResult {
  ok: boolean;
  blockedByScope: boolean;
  toolId: string;
  commandPreview: string;
  durationMs: number;
  rows: ScannerFindingRow[];
  rawSummary: string;
  error: string | null;
  partial?: boolean;
}

export interface ReplaceResult {
  filesModified: number;
  replacements: number;
  modifiedPaths: string[];
  skippedReadOnlyMounts?: number;
  mountErrors?: string[];
}

export interface WorkspaceSymbol {
  name: string;
  kind: string;
  filePath: string;
  relativePath: string;
  lineNumber: number;
  column: number;
}

export interface SymbolReference {
  filePath: string;
  relativePath: string;
  lineNumber: number;
  column: number;
  lineText: string;
  isCallSite: boolean;
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

export const ipc = {
  async getPlatformInfo(): Promise<PlatformInfo> {
    if (!isTauriRuntime()) {
      return {
        os: "macos",
        arch: "aarch64",
        defaultShell: "/bin/zsh",
        homeDir: "/Users/operator",
        appDataDir: "/Users/operator/Library/Application Support/abliterated.tools",
        isMacos: true,
      };
    }
    return tauriInvoke("get_platform_info");
  },

  async consumeLaunchWorkspace(): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke<string | null>("consume_launch_workspace");
  },

  async getDefaultWorkspace(): Promise<string> {
    if (!isTauriRuntime()) return "/Users/operator/workspace";
    return tauriInvoke("get_default_workspace");
  },

  async pickWorkspaceFolder(): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { open } = await import("@tauri-apps/plugin-dialog");
    const selected = await open({ directory: true, multiple: false, title: "Open Workspace Folder" });
    return typeof selected === "string" ? selected : null;
  },

  async pickWorkspaceFolders(): Promise<string[]> {
    if (!isTauriRuntime()) return [];
    const { open } = await import("@tauri-apps/plugin-dialog");
    const selected: unknown = await open({ directory: true, multiple: true, title: "Add Workspace Folder(s)" });
    if (typeof selected === "string") return selected.trim() ? [selected] : [];
    if (Array.isArray(selected)) {
      return selected.filter((p): p is string => typeof p === "string" && p.trim().length > 0);
    }
    return [];
  },

  async listDirectory(path: string, showHidden = false): Promise<FileEntry[]> {
    if (!isTauriRuntime()) {
      return [
        { name: "src", path: `${path}/src`, isDir: true, size: 0, extension: null },
        { name: "crates", path: `${path}/crates`, isDir: true, size: 0, extension: null },
        { name: "packages", path: `${path}/packages`, isDir: true, size: 0, extension: null },
        { name: "Cargo.toml", path: `${path}/Cargo.toml`, isDir: false, size: 640, extension: "toml" },
        { name: "LICENSE", path: `${path}/LICENSE`, isDir: false, size: 1072, extension: null },
        { name: "README.md", path: `${path}/README.md`, isDir: false, size: 4200, extension: "md" },
      ];
    }
    return tauriInvoke("list_directory", { path, showHidden });
  },

  async listWorkspaceFiles(rootPath: string, limit = 400): Promise<string[]> {
    if (!isTauriRuntime()) {
      return [
        `${rootPath}/src/auth/jwt_verifier.rs`,
        `${rootPath}/src/http/gateway.rs`,
        `${rootPath}/Cargo.toml`,
        `${rootPath}/README.md`,
      ];
    }
    return tauriInvoke("list_workspace_files", { rootPath, limit });
  },

  async searchWorkspaceSymbols(rootPath: string, query: string, limit = 60): Promise<WorkspaceSymbol[]> {
    if (!isTauriRuntime()) {
      return [];
    }
    return tauriInvoke("search_workspace_symbols", { rootPath, query, limit });
  },

  async findSymbolReferences(
    rootPath: string,
    symbol: string,
    limit = 80
  ): Promise<SymbolReference[]> {
    if (!isTauriRuntime()) {
      return [];
    }
    return tauriInvoke("find_symbol_references", { rootPath, symbol, limit });
  },

  async readFileText(path: string): Promise<string> {
    if (!isTauriRuntime()) {
      return `// Browser preview mode for ${path}\n// Launch via \`npm run dev\` (Tauri v2) for live native FS & PTY.\n`;
    }
    return tauriInvoke("read_file_text", { path });
  },

  async writeFileText(
    path: string,
    content: string,
    expectedSha256?: string | null,
    workspaceRoot?: string | null
  ): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("write_file_text", {
      path,
      content,
      expectedSha256: expectedSha256 ?? null,
      workspaceRoot: workspaceRoot ?? null,
    });
  },

  async createEntry(path: string, isDir: boolean, workspaceRoot: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("create_entry", { path, isDir, workspaceRoot });
  },

  async renameEntry(oldPath: string, newPath: string, workspaceRoot: string): Promise<string> {
    if (!isTauriRuntime()) return newPath;
    return tauriInvoke("rename_entry", { oldPath, newPath, workspaceRoot });
  },

  async deleteEntry(targetPath: string, workspaceRoot: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("delete_entry", { targetPath, workspaceRoot });
  },

  async duplicateEntry(sourcePath: string, workspaceRoot: string): Promise<string> {
    if (!isTauriRuntime()) return `${sourcePath}.copy`;
    return tauriInvoke("duplicate_entry", { sourcePath, workspaceRoot });
  },

  async revealInFileManager(targetPath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("reveal_in_file_manager", { targetPath });
  },

  async openExternalUrl(url: string): Promise<void> {
    const clean = typeof url === "string" ? url.trim() : "";
    if (!isAllowedExternalBrandUrl(clean)) {
      throw new Error("Blocked opening non-allowlisted external URL");
    }
    if (!isTauriRuntime()) {
      if (typeof window !== "undefined") {
        window.open(clean, "_blank", "noopener,noreferrer");
      }
      return;
    }
    return tauriInvoke("open_external_url", { url: clean });
  },

  async openUserConfirmedUrl(url: string): Promise<void> {
    const clean = typeof url === "string" ? url.trim() : "";
    if (!/^https?:\/\//i.test(clean) || /[\x00-\x1f\x7f\s]/.test(clean)) {
      throw new Error("Only valid http:// or https:// URLs can be opened.");
    }
    if (!isTauriRuntime()) {
      if (typeof window !== "undefined") {
        window.open(clean, "_blank", "noopener,noreferrer");
      }
      return;
    }
    return tauriInvoke("open_user_confirmed_url", { url: clean });
  },

  async checkAppUpdate(includePrereleases = false): Promise<AppUpdateCheckResult> {
    if (!isTauriRuntime()) {
      return {
        currentVersion: APP_VERSION,
        latestVersion: null,
        updateAvailable: false,
        releaseUrl: "https://abliterated.tools/#platforms",
        downloadUrl: null,
        releaseNotes: null,
        publishedAt: null,
        sha256: null,
        source: "offline",
        checkedAt: new Date().toISOString(),
        isPrerelease: false,
        channel: includePrereleases ? "beta" : "stable",
        error: "Update checks require the desktop runtime",
      };
    }
    return tauriInvoke<AppUpdateCheckResult>("check_app_update", { includePrereleases });
  },

  async searchWorkspace(
    rootPath: string,
    pattern: string,
    isRegex: boolean,
    caseSensitive: boolean,
    includeGlob?: string,
    excludeGlob?: string,
    wholeWord = false,
    maxResults = 250
  ): Promise<SearchMatch[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("search_workspace", {
      query: {
        rootPath,
        pattern,
        isRegex,
        caseSensitive,
        wholeWord,
        maxResults,
        includeGlob: includeGlob?.trim() || null,
        excludeGlob: excludeGlob?.trim() || null,
      },
    });
  },

  async replaceInWorkspace(req: {
    rootPath: string;
    pattern: string;
    replacement: string;
    isRegex: boolean;
    caseSensitive: boolean;
    wholeWord?: boolean;
    includeGlob?: string;
    excludeGlob?: string;
  }): Promise<ReplaceResult> {
    if (!isTauriRuntime()) {
      return { filesModified: 0, replacements: 0, modifiedPaths: [], skippedReadOnlyMounts: 0, mountErrors: [] };
    }
    return tauriInvoke("replace_in_workspace", {
      req: {
        rootPath: req.rootPath,
        pattern: req.pattern,
        replacement: req.replacement,
        isRegex: req.isRegex,
        caseSensitive: req.caseSensitive,
        wholeWord: req.wholeWord ?? false,
        includeGlob: req.includeGlob?.trim() || null,
        excludeGlob: req.excludeGlob?.trim() || null,
      },
    });
  },

  async getGitSummary(rootPath: string): Promise<GitSummary> {
    if (!isTauriRuntime()) {
      return { isRepo: true, branch: "main", files: [], ahead: 0, behind: 0 };
    }
    return tauriInvoke("get_git_summary", { rootPath });
  },

  async getGitDiff(rootPath: string, relativePath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("get_git_diff", { rootPath, relativePath });
  },

  async getGitCommitDiff(rootPath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("get_git_commit_diff", { rootPath });
  },

  async getGitStagedDiff(rootPath: string): Promise<GitStagedDiffResult> {
    if (!isTauriRuntime()) return { diff: "", truncated: false, stagedFiles: [] };
    return tauriInvoke("get_git_staged_diff", { rootPath });
  },

  async getGitHeadFile(rootPath: string, relativePath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("get_git_head_file", { rootPath, relativePath });
  },

  async getGitFileGutter(rootPath: string, relativePath: string): Promise<GitGutterHunk[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("get_git_file_gutter", { rootPath, relativePath });
  },

  async getGitFileBlame(rootPath: string, relativePath: string): Promise<GitBlameResult> {
    if (!isTauriRuntime()) return { lines: [], truncated: false };
    return tauriInvoke("get_git_file_blame", { rootPath, relativePath });
  },

  async stageGitFile(rootPath: string, relativePath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("stage_git_file", { rootPath, relativePath });
  },

  async unstageGitFile(rootPath: string, relativePath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("unstage_git_file", { rootPath, relativePath });
  },

  async commitGitChanges(rootPath: string, message: string): Promise<string> {
    if (!isTauriRuntime()) return "Committed (preview)";
    return tauriInvoke("commit_git_changes", { rootPath, message });
  },

  async listGitLog(rootPath: string, limit = 20): Promise<GitCommitEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_git_log", { rootPath, limit });
  },

  async showGitCommitDiff(rootPath: string, hash: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("show_git_commit_diff", { rootPath, hash });
  },

  async listGitFileLog(rootPath: string, relativePath: string, limit = 20): Promise<GitFileCommitEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_git_file_log", { rootPath, relativePath, limit });
  },

  async getGitFileAtCommit(rootPath: string, hash: string, relativePath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("get_git_file_at_commit", { rootPath, hash, relativePath });
  },

  async listGitBranches(rootPath: string): Promise<GitBranchInfo[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_git_branches", { rootPath });
  },

  async checkoutGitBranch(rootPath: string, branchName: string, create = false): Promise<GitSummary> {
    if (!isTauriRuntime()) {
      return { isRepo: true, branch: branchName, files: [], ahead: 0, behind: 0 };
    }
    return tauriInvoke("checkout_git_branch", { rootPath, branchName, create });
  },

  async gitInitRepo(rootPath: string): Promise<GitSummary> {
    if (!isTauriRuntime()) {
      return { isRepo: true, branch: "main", files: [], ahead: 0, behind: 0 };
    }
    return tauriInvoke("git_init_repo", { rootPath });
  },

  async gitFetchRemotes(rootPath: string): Promise<string> {
    if (!isTauriRuntime()) return "Fetched remotes cleanly";
    return tauriInvoke("git_fetch_remotes", { rootPath });
  },

  async gitPullChanges(rootPath: string, rebase = false): Promise<string> {
    if (!isTauriRuntime()) return "Already up to date";
    return tauriInvoke("git_pull_changes", { rootPath, rebase });
  },

  async gitPushChanges(rootPath: string, setUpstream = false): Promise<string> {
    if (!isTauriRuntime()) return "Pushed successfully";
    return tauriInvoke("git_push_changes", { rootPath, setUpstream });
  },

  async gitDeleteBranch(rootPath: string, branchName: string, force = false): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("git_delete_branch", { rootPath, branchName, force });
  },

  async commitGitAmend(rootPath: string, message?: string | null): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("commit_git_amend", {
      rootPath,
      message: message && message.trim() ? message.trim() : null,
    });
  },

  async getGitIndexFile(rootPath: string, relativePath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("get_git_index_file", { rootPath, relativePath });
  },

  async discardGitFile(rootPath: string, relativePath: string): Promise<GitSummary> {
    if (!isTauriRuntime()) {
      return { isRepo: true, branch: "main", files: [], ahead: 0, behind: 0 };
    }
    return tauriInvoke("discard_git_file", { rootPath, relativePath });
  },

  async listGitStashes(rootPath: string, limit = 20): Promise<GitStashEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_git_stashes", { rootPath, limit });
  },

  async pushGitStash(
    rootPath: string,
    message?: string | null,
    includeUntracked = false
  ): Promise<GitSummary> {
    if (!isTauriRuntime()) {
      throw new Error("Git stashes require the Tauri desktop runtime.");
    }
    return tauriInvoke("push_git_stash", {
      rootPath,
      message: message && message.trim() ? message.trim() : null,
      includeUntracked,
    });
  },

  async applyGitStash(rootPath: string, stashRef: string, pop = false): Promise<GitSummary> {
    if (!isTauriRuntime()) {
      throw new Error("Git stashes require the Tauri desktop runtime.");
    }
    return tauriInvoke("apply_git_stash", { rootPath, stashRef, pop });
  },

  async dropGitStash(rootPath: string, stashRef: string): Promise<GitSummary> {
    if (!isTauriRuntime()) {
      throw new Error("Git stashes require the Tauri desktop runtime.");
    }
    return tauriInvoke("drop_git_stash", { rootPath, stashRef });
  },

  async showGitStashDiff(rootPath: string, stashRef: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("show_git_stash_diff", { rootPath, stashRef });
  },

  async listGitWorktrees(rootPath: string): Promise<GitWorktreeInfo[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_git_worktrees", { rootPath });
  },

  async createGitWorktree(rootPath: string, branchName: string): Promise<GitWorktreeInfo> {
    if (!isTauriRuntime()) {
      throw new Error("Git worktrees require the Tauri desktop runtime.");
    }
    return tauriInvoke("create_git_worktree", { rootPath, branchName });
  },

  async removeGitWorktree(rootPath: string, worktreePath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("remove_git_worktree", { rootPath, worktreePath });
  },

  async aiCommitMessage(
    providerId: string,
    baseUrl: string,
    wireFormat: string,
    modelId: string,
    diffSummary: string,
    zdrEnabled?: boolean
  ): Promise<string> {
    if (!isTauriRuntime()) return "Update workspace files";
    return tauriInvoke("ai_commit_message", {
      providerId,
      baseUrl,
      wireFormat,
      modelId,
      diffSummary,
      zdrEnabled: zdrEnabled ?? true,
    });
  },

  async compactAgentThread(
    providerId: string,
    baseUrl: string,
    wireFormat: string,
    modelId: string,
    transcript: string,
    threadId?: string,
    zdrEnabled?: boolean
  ): Promise<string> {
    if (!isTauriRuntime()) {
      return "## Objectives\nCompacted preview summary (launch Tauri desktop for live API compaction).";
    }
    return tauriInvoke("compact_agent_thread", {
      providerId,
      baseUrl,
      wireFormat,
      modelId,
      transcript,
      threadId: threadId ?? null,
      zdrEnabled: zdrEnabled ?? true,
    });
  },

  async cancelThreadCompaction(threadId: string): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return tauriInvoke("cancel_thread_compaction", { threadId });
  },

  async runLyberSecurityWorkflow(
    baseUrl: string,
    modelId: string,
    repoSummary: string,
    scopeFocus: string
  ): Promise<Record<string, unknown>> {
    if (!isTauriRuntime()) return { note: "Launch Tauri desktop for live Lyber workflow." };
    return tauriInvoke("run_lyber_security_workflow", { baseUrl, modelId, repoSummary, scopeFocus });
  },

  async spawnPty(cwd: string, cols: number, rows: number, scrubSecrets: boolean): Promise<PtySessionInfo | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("spawn_pty", { req: { cwd, cols, rows, shell: null, scrubSecrets } });
  },

  async writePty(sessionId: string, data: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("write_pty", { sessionId, data });
  },

  async resizePty(sessionId: string, cols: number, rows: number): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("resize_pty", { sessionId, cols, rows });
  },

  async readPtyBuffer(sessionId: string, maxChars = 6000): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("read_pty_buffer", { sessionId, maxChars });
  },

  async clearPtyBuffer(sessionId: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("clear_pty_buffer", { sessionId });
  },

  async killPty(sessionId: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("kill_pty", { sessionId });
  },

  async startBgProcess(
    req: {
      command: string;
      label?: string | null;
      cwd: string;
      scrubSecrets: boolean;
      startedBy?: "user" | "agent";
    },
    workspaceRoot?: string
  ): Promise<BgProcessInfo> {
    if (!isTauriRuntime()) {
      return {
        id: `bg-preview-${Date.now().toString(36)}`,
        label: req.label?.trim() || req.command.slice(0, 36),
        command: req.command,
        cwd: req.cwd || "/Users/operator/workspace",
        pid: 4242,
        status: "running",
        exitCode: null,
        startedAtEpochMs: Date.now(),
        uptimeMs: 0,
        logBytes: 0,
        detectedPorts: [],
        startedBy: req.startedBy ?? "user",
      };
    }
    return tauriInvoke("start_bg_process", {
      req: {
        command: req.command,
        label: req.label ?? null,
        cwd: req.cwd,
        scrubSecrets: req.scrubSecrets,
        startedBy: req.startedBy ?? "user",
      },
      workspaceRoot: workspaceRoot ?? null,
    });
  },

  async listBgProcesses(workspaceRoot?: string | null, allWorkspaces = false): Promise<BgProcessInfo[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_bg_processes", {
      workspaceRoot: workspaceRoot ?? null,
      allWorkspaces,
    });
  },

  async readBgProcessLogs(
    processId: string,
    tailLines = 250,
    grep?: string
  ): Promise<BgProcessLogPayload> {
    if (!isTauriRuntime()) {
      return {
        id: processId,
        status: "running",
        exitCode: null,
        totalBytes: 0,
        truncated: false,
        detectedPorts: [],
        output: "(Launch via Tauri desktop runtime for live background process output)",
      };
    }
    return tauriInvoke("read_bg_process_logs", {
      processId,
      tailLines,
      grep: grep && grep.trim() ? grep.trim() : null,
    });
  },

  async writeBgProcessStdin(processId: string, input: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("write_bg_process_stdin", { processId, input });
  },

  async stopBgProcess(processId: string, force = false): Promise<BgProcessInfo | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("stop_bg_process", { processId, force });
  },

  async pruneExitedBgProcesses(): Promise<number> {
    if (!isTauriRuntime()) return 0;
    return tauriInvoke("prune_exited_bg_processes");
  },

  async listWorkspaceAgentMemories(workspaceRoot: string): Promise<WorkspaceMemoryEntry[]> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return [];
    return tauriInvoke("list_workspace_agent_memories", { workspaceRoot });
  },

  async upsertWorkspaceAgentMemory(
    workspaceRoot: string,
    key: string,
    content: string
  ): Promise<WorkspaceMemoryEntry | null> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return null;
    return tauriInvoke("upsert_workspace_agent_memory", { workspaceRoot, key, content });
  },

  async deleteWorkspaceAgentMemory(workspaceRoot: string, key: string): Promise<boolean> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return false;
    return tauriInvoke("delete_workspace_agent_memory", { workspaceRoot, key });
  },

  async onPtyOutput(handler: (sessionId: string, data: string) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    const unlisten = await listen<{ sessionId: string; data: string }>("pty:output", (ev) => {
      handler(ev.payload.sessionId, ev.payload.data);
    });
    return unlisten;
  },

  async evaluateScopeTarget(
    target: string,
    rules: ScopeRule[],
    mandatoryScopeAttestation?: boolean
  ): Promise<ScopeDecision> {
    if (!isTauriRuntime()) {
      const hasAllow = rules.some((r) => r.enabled && r.mode === "allow");
      const allowed =
        rules.some((r) => r.enabled && r.mode === "allow" && target.includes(r.pattern.replace("*.", ""))) ||
        (!hasAllow && mandatoryScopeAttestation !== true);
      return {
        allowed,
        target,
        matchedRule: allowed && hasAllow ? "preview-rule" : null,
        reason: allowed
          ? hasAllow
            ? "Matched preview allow rule"
            : "Authorized in lax RoE mode (preview)"
          : "Blocked in preview mode",
      };
    }
    return tauriInvoke("evaluate_scope_target", {
      target,
      rules,
      mandatoryScopeAttestation: mandatoryScopeAttestation ?? null,
    });
  },

  async discoverTools(): Promise<DetectedTool[]> {
    if (!isTauriRuntime()) {
      return [
        { id: "nmap", name: "Nmap", category: "recon", installed: false, resolvedPath: null, description: "Network port & service discovery" },
        { id: "semgrep", name: "Semgrep", category: "sast", installed: false, resolvedPath: null, description: "Static code analysis & SARIF rules" },
        { id: "docker", name: "Docker / Lab", category: "runtime", installed: true, resolvedPath: "/opt/homebrew/bin/docker", description: "Isolated container sandbox runtime" },
      ];
    }
    return tauriInvoke("discover_tools");
  },

  async runDecoder(operation: string, input: string): Promise<DecodeResult> {
    if (!isTauriRuntime()) {
      try {
        if (operation === "base64_encode") return { operation, output: btoa(input), ok: true, error: null };
        if (operation === "base64_decode") return { operation, output: atob(input.trim()), ok: true, error: null };
        if (operation === "url_encode") return { operation, output: encodeURIComponent(input), ok: true, error: null };
        if (operation === "url_decode") return { operation, output: decodeURIComponent(input), ok: true, error: null };
      } catch (e) {
        return { operation, output: "", ok: false, error: String(e) };
      }
      return {
        operation,
        output: "",
        ok: false,
        error: `Decoder operation '${operation}' requires the desktop runtime.`,
      };
    }
    return tauriInvoke("run_decoder", { operation, input });
  },

  async sendHttpRepeater(
    payload: {
      method: string;
      url: string;
      headers: Record<string, string>;
      orderedHeaders?: Array<[string, string]>;
      body: string;
      bodyBase64?: string | null;
      enforceScope: boolean;
      scopeRules: ScopeRule[];
      insecureTls?: boolean;
      preserveRawPath?: boolean;
      http1Only?: boolean;
    },
    mandatoryScopeAttestation?: boolean,
    followRedirects?: boolean
  ): Promise<RepeaterResponse> {
    if (!isTauriRuntime()) {
      return {
        ok: false,
        blockedByScope: false,
        scopeReason: "Browser preview mode",
        status: 0,
        headers: {},
        body: "",
        durationMs: 0,
        sizeBytes: 0,
        error: "Launch via Tauri desktop (`npm run dev`) to send live scope-brokered HTTP requests.",
      };
    }
    return tauriInvoke("send_http_repeater", {
      req: payload,
      mandatoryScopeAttestation: mandatoryScopeAttestation ?? null,
      followRedirects: followRedirects ?? null,
    });
  },

  async setProviderApiKey(providerId: string, apiKey: string): Promise<ProviderKeyStatus> {
    if (!isTauriRuntime()) {
      return { providerId, hasKey: apiKey.trim().length > 0, maskedHint: apiKey ? "••••preview" : null };
    }
    return tauriInvoke("set_provider_api_key", { providerId, apiKey });
  },

  async importLyberLocalEnv(): Promise<ProviderKeyStatus> {
    if (!isTauriRuntime()) {
      return { providerId: "lyber", hasKey: true, maskedHint: "lybe••••env" };
    }
    return tauriInvoke("import_lyber_local_env");
  },

  async listProviderKeyStatuses(): Promise<ProviderKeyStatus[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_provider_key_statuses");
  },

  async setProviderCustomHeaders(
    providerId: string,
    headers: ProviderCustomHeaderEntry[]
  ): Promise<ProviderCustomHeaderSummary[]> {
    if (!isTauriRuntime()) {
      return headers.map((h) => ({ name: h.name, maskedHint: "••••preview" }));
    }
    return tauriInvoke("set_provider_custom_headers", { providerId, headers });
  },

  async listProviderCustomHeaders(): Promise<Record<string, ProviderCustomHeaderSummary[]>> {
    if (!isTauriRuntime()) return {};
    return tauriInvoke("list_provider_custom_headers");
  },

  async getLyberAccountStatus(baseUrl?: string): Promise<LyberAccountStatus> {
    if (!isTauriRuntime()) {
      return {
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
        detectedLocalSource: null,
        detectedLocalHint: null,
        error: null,
      };
    }
    return tauriInvoke("get_lyber_account_status", { baseUrl: baseUrl ?? null });
  },

  async signInWithLyber(baseUrl?: string): Promise<LyberSignInOutcome> {
    if (!isTauriRuntime()) {
      throw new Error("Native Lyber.ai sign-in requires the Tauri desktop runtime.");
    }
    return tauriInvoke("sign_in_with_lyber", { baseUrl: baseUrl ?? null });
  },

  async cancelLyberSignIn(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return tauriInvoke("cancel_lyber_sign_in");
  },

  async reopenLyberSignIn(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return tauriInvoke("reopen_lyber_sign_in");
  },

  async listRemoteProviderModels(providerId: string, baseUrl: string): Promise<RemoteModelDescriptor[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_remote_provider_models", { providerId, baseUrl });
  },

  async confirmDialog(message: string, title = "abliterated.tools"): Promise<boolean> {
    if (!isTauriRuntime()) {
      return typeof window !== "undefined" && typeof window.confirm === "function"
        ? window.confirm(message)
        : false;
    }
    try {
      const { confirm } = await import("@tauri-apps/plugin-dialog");
      return await confirm(message, { title, kind: "warning" });
    } catch {
      return typeof window !== "undefined" && typeof window.confirm === "function"
        ? window.confirm(message)
        : false;
    }
  },

  async runProviderDiagnostic(req: {
    providerId: string;
    baseUrl: string;
    wireFormat: string;
    modelId: string;
    reasoningEffort: string;
    thinkingTokenBudget: number | null;
    maxTokens: number;
    temperature: number | null;
    testToolCall: boolean;
    prompt: string | null;
    chatTemplateKwargsJson: string | null;
    reasoningEffortOptions?: string[];
    reasoningEffortAliases?: Record<string, string>;
  }): Promise<ProviderDiagnosticResult> {
    if (!isTauriRuntime()) {
      return {
        ok: false,
        httpStatus: 0,
        providerId: req.providerId,
        modelId: req.modelId,
        wireFormat: req.wireFormat,
        reasoningEffortSent: req.reasoningEffort,
        ttftMs: 0,
        totalMs: 0,
        requestId: null,
        lyberRevision: null,
        reasoningChars: 0,
        contentChars: 0,
        reasoningPreview: "",
        contentPreview: "",
        toolCallsParsed: 0,
        finishReason: null,
        promptTokens: null,
        completionTokens: null,
        cachedTokens: null,
        error: "Launch in Tauri desktop to execute live Rust HTTP probes.",
      };
    }
    return tauriInvoke("run_provider_diag", { req });
  },

  async planAgentSwarm(req: {
    providerId: string;
    baseUrl: string;
    wireFormat: string;
    modelId: string;
    reasoningEffort: string;
    objective: string;
    workspaceRoot: string;
    desiredLanes: number;
    readOnlyLanes: boolean;
    runId?: string;
    zdrEnabled?: boolean;
    sendStoreFalse?: boolean;
    maxCostMicroUsdc?: number | null;
    chatTemplateKwargsJson?: string | null;
    thinkingTokenBudget?: number | null;
    maxOutputTokensLimit?: number | null;
    allowInsecureTls?: boolean;
  }): Promise<SwarmPlanResponseDto> {
    if (!isTauriRuntime()) {
      const count = Math.max(2, Math.min(4, req.desiredLanes || 3));
      return {
        lanes: [
          {
            title: "Architecture & Entry Points",
            focus: "Structure",
            instruction: `Inspect workspace entry points and structure for: ${req.objective}`,
          },
          {
            title: "Core Logic & State",
            focus: "Runtime",
            instruction: `Inspect core state and execution paths for: ${req.objective}`,
          },
          {
            title: "Tests & Hardening",
            focus: "Verification",
            instruction: `Review tests, error paths, and edge cases for: ${req.objective}`,
          },
          {
            title: "UI & Wiring Parity",
            focus: "Surface",
            instruction: `Trace UI wiring and configuration parity for: ${req.objective}`,
          },
        ].slice(0, count),
        plannerTokensEst: 180,
        usedFallback: true,
      };
    }
    return tauriInvoke("plan_agent_swarm", { req });
  },

  async startAgentTurn(req: Record<string, unknown>): Promise<string> {
    if (!isTauriRuntime()) return "preview-run";
    return tauriInvoke("start_agent_turn", { req });
  },

  async cancelAgentTurn(runId: string): Promise<boolean> {
    if (!isTauriRuntime()) return true;
    return tauriInvoke("cancel_agent_turn", { runId });
  },

  async resolveToolApproval(
    approvalId: string,
    approved: boolean,
    feedback?: string | null,
    alwaysAllowTool = false
  ): Promise<string[]> {
    if (!isTauriRuntime()) return [approvalId];
    return tauriInvoke("resolve_tool_approval", {
      approvalId,
      approved,
      feedback: feedback?.trim() ? feedback.trim() : null,
      alwaysAllowTool,
    });
  },

  async getToolCallOutput(toolCallId: string): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_tool_call_output", { toolCallId });
  },

  async setThreadLivePolicy(threadId: string, policy: string): Promise<string[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("set_thread_live_policy", { threadId, policy });
  },

  async setThreadLiveOrchestration(threadId: string, orchestrationMode: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("set_thread_live_orchestration", { threadId, orchestrationMode });
  },

  async updateLiveRuntimeSafety(cfg: LiveRuntimeSafetyConfig): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("update_live_runtime_safety", { cfg });
  },

  async updateThreadLiveTools(
    threadId: string,
    enabledTools: AgentConfig["enabledTools"],
    activeMcpServers: string[] | null
  ): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("update_thread_live_tools", {
      threadId,
      enabledTools,
      activeMcpServers,
    });
  },

  async steerAgentRun(threadId: string, message: string): Promise<number> {
    if (!isTauriRuntime()) return 1;
    return tauriInvoke("steer_agent_run", { threadId, message });
  },

  async saveWorkspaceSnapshot(snap: WorkspaceSnapshotPayload): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("save_workspace_snapshot", { snap });
  },

  async loadWorkspaceSnapshot(workspaceRoot: string): Promise<WorkspaceSnapshotPayload | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("load_workspace_snapshot", { workspaceRoot });
  },

  async listCheckpoints(limit = 40, workspaceRoot?: string | null): Promise<CheckpointRecord[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_checkpoints", {
      limit,
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
    });
  },

  async deleteCheckpointsForThreads(threadIds: string[]): Promise<number> {
    if (!isTauriRuntime() || threadIds.length === 0) return 0;
    return tauriInvoke("delete_checkpoints_for_threads", { threadIds });
  },

  async getCheckpoint(id: string, workspaceRoot?: string | null): Promise<CheckpointRecord | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_checkpoint", {
      id,
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
    });
  },

  async revertCheckpoint(
    id: string,
    workspaceRoot?: string | null,
    force?: boolean
  ): Promise<CheckpointRecord | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("revert_checkpoint", {
      id,
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
      force: force ?? null,
    });
  },

  async reapplyCheckpoint(
    id: string,
    workspaceRoot?: string | null,
    force?: boolean
  ): Promise<CheckpointRecord | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("reapply_checkpoint", {
      id,
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
      force: force ?? null,
    });
  },

  async pickSaveReportPath(defaultName: string, title = "Export Assessment Report"): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { save } = await import("@tauri-apps/plugin-dialog");
    const picked = await save({ defaultPath: defaultName, title });
    return typeof picked === "string" ? picked : null;
  },

  async pickOpenSarifFile(): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { open } = await import("@tauri-apps/plugin-dialog");
    const selected = await open({
      directory: false,
      multiple: false,
      title: "Import External SARIF 2.1.0 Report",
      filters: [{ name: "SARIF / JSON", extensions: ["sarif", "json"] }],
    });
    return typeof selected === "string" ? selected : null;
  },

  async pickOpenFile(opts?: {
    title?: string;
    filters?: Array<{ name: string; extensions: string[] }>;
  }): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { open } = await import("@tauri-apps/plugin-dialog");
    const selected = await open({
      directory: false,
      multiple: false,
      title: opts?.title ?? "Select File",
      filters: opts?.filters,
    });
    return typeof selected === "string" ? selected : null;
  },

  async runHttpBatch(
    req: {
      method: string;
      urlTemplate: string;
      headers: Record<string, string>;
      orderedHeaders?: [string, string][];
      bodyTemplate: string | null;
      payloads: string[];
      enforceScope: boolean;
      scopeRules: ScopeRule[];
      insecureTls?: boolean;
      followRedirects?: boolean;
      preserveRawPath?: boolean;
      http1Only?: boolean;
    },
    mandatoryScopeAttestation?: boolean,
    maxRps?: number | null
  ): Promise<FuzzResultRow[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("run_http_batch", {
      req,
      mandatoryScopeAttestation: mandatoryScopeAttestation ?? null,
      maxRps: typeof maxRps === "number" && maxRps > 0 ? Math.round(maxRps) : null,
    });
  },

  async cancelHttpBatch(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return tauriInvoke<boolean>("cancel_http_batch");
  },

  async runSastScan(rootPath: string, subPath?: string): Promise<SastDiagnostic[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("run_sast_scan", { rootPath, subPath: subPath ?? null });
  },

  async runWeb3SecurityScan(
    rootPath: string,
    subPath?: string,
    family?: string,
    includeTests?: boolean
  ): Promise<SastDiagnostic[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("run_web3_security_scan", {
      rootPath,
      subPath: subPath ?? null,
      family: family ?? null,
      includeTests: includeTests ?? false,
    });
  },

  async listMountedFolders(workspaceRoot: string): Promise<Array<{ path: string; writable: boolean }>> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return [];
    return tauriInvoke("list_mounted_folders", { workspaceRoot });
  },

  async mountWorkspaceFolderUi(
    workspaceRoot: string,
    folderPath: string,
    writable = false
  ): Promise<{ path: string; writable: boolean; mode: string }> {
    if (!isTauriRuntime()) {
      return { path: folderPath, writable, mode: writable ? "read_write" : "read_only" };
    }
    return tauriInvoke("mount_workspace_folder_ui", {
      workspaceRoot,
      folderPath,
      writable,
    });
  },

  async unmountFolder(workspaceRoot: string, targetPath?: string | null): Promise<number> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return 0;
    return tauriInvoke("unmount_folder", { workspaceRoot, folderPath: targetPath ?? null });
  },

  async listRoleSessions(workspaceRoot: string, threadId?: string | null): Promise<RoleSessionSummary[]> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return [];
    return tauriInvoke("list_role_sessions", {
      workspaceRoot,
      threadId: threadId?.trim() ? threadId.trim() : null,
    });
  },

  async deleteRoleSession(
    workspaceRoot: string,
    opts?: { threadId?: string | null; roleName?: string | null; origin?: string | null }
  ): Promise<number> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return 0;
    return tauriInvoke("delete_role_session", {
      workspaceRoot,
      threadId: opts?.threadId ?? null,
      roleName: opts?.roleName ?? null,
      origin: opts?.origin ?? null,
    });
  },

  async getRoleSessionHeaders(
    workspaceRoot: string,
    roleName: string,
    targetUrl: string,
    threadId?: string | null
  ): Promise<Array<[string, string]>> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("get_role_session_headers", {
      workspaceRoot,
      threadId: threadId ?? null,
      roleName,
      targetUrl,
    });
  },

  async listLabBrowserSessions(): Promise<LabBrowserSession[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_lab_browser_sessions");
  },

  async killLabBrowserSessions(pid?: number | null): Promise<number> {
    if (!isTauriRuntime()) return 0;
    return tauriInvoke("kill_lab_browser_sessions", { pid: pid ?? null });
  },

  async resetLabBrowserProfile(workspaceRoot?: string | null): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("reset_lab_browser_profile", {
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot.trim() : null,
    });
  },

  async loadWorkspaceDag(workspaceRoot: string): Promise<IntentNode[]> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return [];
    return tauriInvoke("load_workspace_dag", { workspaceRoot });
  },

  async syncWorkspaceDag(workspaceRoot: string, nodes: IntentNode[], syncSeq?: number): Promise<number> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return 0;
    return tauriInvoke<number>("sync_workspace_dag", {
      workspaceRoot,
      nodesJson: JSON.stringify(nodes),
      syncSeq: typeof syncSeq === "number" ? syncSeq : null,
    });
  },

  async appendSastIgnoreRule(rootPath: string, entry: string): Promise<string> {
    if (!isTauriRuntime()) return `${rootPath}/.abliteratedignore`;
    return tauriInvoke("append_sast_ignore_rule", { rootPath, entry });
  },

  async filterDiagnosticsByIgnore(
    rootPath: string,
    diagnostics: SastDiagnostic[]
  ): Promise<SastDiagnostic[]> {
    if (!isTauriRuntime() || !rootPath.trim() || diagnostics.length === 0) return diagnostics;
    const normalized = diagnostics.map((d) => ({
      ...d,
      cwe: d.cwe ?? "",
      column: typeof d.column === "number" ? d.column : 1,
      snippet: d.snippet ?? "",
      remediation: d.remediation ?? "",
    }));
    return tauriInvoke("filter_diagnostics_by_ignore", { rootPath, diagnostics: normalized });
  },

  async exportReport(req: Record<string, unknown>): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("export_report", { req });
  },

  async inventoryWorkspaceSbom(rootPath: string): Promise<WorkspaceSbomInventory | null> {
    if (!isTauriRuntime() || !rootPath.trim()) return null;
    return tauriInvoke("inventory_workspace_sbom", { rootPath });
  },

  async exportWorkspaceSbomCyclonedx(
    rootPath: string,
    outputPath: string
  ): Promise<SbomExportResult> {
    if (!isTauriRuntime()) {
      throw new Error("CycloneDX 1.5 SBOM export requires the Tauri desktop runtime.");
    }
    return tauriInvoke("export_workspace_sbom_cyclonedx", { rootPath, outputPath });
  },

  async filterHttpql(records: HttpRecord[], query: string): Promise<string[]> {
    if (!query.trim()) return records.map((r) => r.id);
    if (!isTauriRuntime()) {
      const q = query.trim().toLowerCase();
      return records
        .filter(
          (r) =>
            r.host.toLowerCase().includes(q) ||
            r.path.toLowerCase().includes(q) ||
            r.method.toLowerCase().includes(q) ||
            String(r.status).includes(q) ||
            r.tags.some((t) => t.toLowerCase().includes(q))
        )
        .map((r) => r.id);
    }
    const summaries = records.map((r) => ({
      id: r.id,
      method: r.method,
      host: r.host,
      path: r.path,
      status: r.status,
      length: r.length,
      durationMs: r.durationMs,
      tags: r.tags,
      reqHeaders: Object.entries(r.reqHeaders ?? {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n")
        .slice(0, 16_384),
      resHeaders: Object.entries(r.resHeaders ?? {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n")
        .slice(0, 16_384),
      reqBody: (r.reqBody ?? "").slice(0, 32_768),
      resBody: (r.resBody ?? "").slice(0, 32_768),
    }));
    return tauriInvoke("filter_httpql", { records: summaries, query });
  },

  async startLocalProxy(
    host: string,
    port: number,
    scopeRules: ScopeRule[],
    opts?: {
      mitmEnabled?: boolean;
      allowInsecureTls?: boolean;
      workspaceRoot?: string | null;
      mandatoryScopeAttestation?: boolean;
      seq?: number;
    }
  ): Promise<string> {
    if (!isTauriRuntime()) return `${host}:${port}`;
    return tauriInvoke("start_local_proxy", {
      host,
      port,
      scopeRules,
      mitmEnabled: opts?.mitmEnabled ?? null,
      allowInsecureTls: opts?.allowInsecureTls ?? null,
      workspaceRoot: opts?.workspaceRoot ?? null,
      mandatoryScopeAttestation: opts?.mandatoryScopeAttestation ?? null,
      seq: opts?.seq ?? null,
    });
  },

  async stopLocalProxy(): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("stop_local_proxy");
  },

  async updateProxyScopeRules(
    scopeRules: ScopeRule[],
    opts?: { workspaceRoot?: string | null; seq?: number }
  ): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("update_proxy_scope_rules", {
      scopeRules,
      workspaceRoot: opts?.workspaceRoot ?? null,
      seq: opts?.seq ?? null,
    });
  },

  async setProxyIntercept(enabled: boolean): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("set_proxy_intercept", { enabled });
  },

  async setProxyMitm(enabled: boolean): Promise<boolean> {
    if (!isTauriRuntime()) return enabled;
    return tauriInvoke("set_proxy_mitm", { enabled });
  },

  async setProxyAllowInsecureTls(enabled: boolean): Promise<boolean> {
    if (!isTauriRuntime()) return enabled;
    return tauriInvoke("set_proxy_allow_insecure_tls", { enabled });
  },

  async setCustomProviderAllowInsecureTls(enabled: boolean): Promise<boolean> {
    if (!isTauriRuntime()) return enabled;
    return tauriInvoke("set_custom_provider_allow_insecure_tls", { enabled });
  },

  async setActiveProxyWorkspace(workspaceRoot: string | null): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("set_active_proxy_workspace", { workspaceRoot });
  },

  async clearLiveProxyCaptures(workspaceRoot: string): Promise<void> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return;
    return tauriInvoke("clear_live_proxy_captures", { workspaceRoot });
  },

  async listPendingIntercepts(): Promise<InterceptedRequest[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_pending_intercepts");
  },

  async resolveProxyIntercept(id: string, resolution: InterceptResolution): Promise<boolean> {
    if (!isTauriRuntime()) return true;
    return tauriInvoke("resolve_proxy_intercept", { id, resolution });
  },

  async dropAllAndDisableIntercept(): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("drop_all_and_disable_intercept");
  },

  async cleanupThreadRuntimeState(threadIds: string[]): Promise<void> {
    if (!isTauriRuntime() || threadIds.length === 0) return;
    return tauriInvoke("cleanup_thread_runtime_state", { threadIds });
  },

  async launchLabBrowser(
    proxyHost: string,
    proxyPort: number,
    startUrl?: string
  ): Promise<LabBrowserLaunchResult> {
    if (!isTauriRuntime()) {
      return {
        ok: false,
        browserName: "",
        binaryPath: "",
        proxyUrl: formatProxyUrlForShell(proxyHost, proxyPort),
        profileDir: "",
        error: "Launch Tauri desktop to spawn isolated Lab Browser.",
      };
    }
    return tauriInvoke("launch_lab_browser", { proxyHost, proxyPort, startUrl: startUrl ?? null });
  },

  async runScannerProfile(req: {
    toolId: string;
    workspaceRoot: string;
    target: string | null;
    scopeRules: ScopeRule[];
    scrubEnv: boolean;
    mandatoryScopeAttestation?: boolean;
    config?: string | null;
    tags?: string | null;
    ports?: string | null;
    serviceVersion?: boolean | null;
    scanGit?: boolean | null;
    timeoutSecs?: number | null;
    maxRate?: number | null;
    proxyUrl?: string | null;
    includeInfo?: boolean | null;
    followRedirects?: boolean | null;
    headers?: Record<string, string> | null;
  }): Promise<ScannerRunResult> {
    if (!isTauriRuntime()) {
      return {
        ok: false,
        blockedByScope: false,
        toolId: req.toolId,
        commandPreview: "",
        durationMs: 0,
        rows: [],
        rawSummary: "",
        error: "Launch Tauri desktop to run local security scanners.",
      };
    }
    return tauriInvoke("run_scanner_profile", { req });
  },

  async cancelActiveScanners(): Promise<number> {
    if (!isTauriRuntime()) return 0;
    return tauriInvoke("cancel_active_scanners");
  },

  async getLocalCaStatus(): Promise<LocalCaStatus> {
    if (!isTauriRuntime()) {
      return { exists: false, certPath: "~/Library/Application Support/abliterated.tools/ca/abliterated-ca.pem", keyPath: "", fingerprintSha256: null };
    }
    return tauriInvoke("get_local_ca_status");
  },

  async generateLocalCa(overwrite = false): Promise<LocalCaStatus> {
    if (!isTauriRuntime()) {
      return { exists: true, certPath: "~/Library/Application Support/abliterated.tools/ca/abliterated-ca.pem", keyPath: "", fingerprintSha256: "preview-sha256" };
    }
    return tauriInvoke("generate_local_ca", { overwrite });
  },

  async exportLocalCaCert(destPath: string): Promise<string> {
    if (!isTauriRuntime()) return destPath;
    return tauriInvoke("export_local_ca_cert", { destPath });
  },

  async pickSaveCaCertPath(defaultName = "abliterated-ca.pem"): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { save } = await import("@tauri-apps/plugin-dialog");
    const chosen = await save({
      title: "Export Local MITM Root CA Certificate (.pem)",
      defaultPath: defaultName,
      filters: [{ name: "PEM Certificate", extensions: ["pem", "crt", "cer"] }],
    });
    return typeof chosen === "string" && chosen.trim() ? chosen : null;
  },

  async discoverMcpServer(cfg: McpServerConfig, workspaceRoot?: string | null): Promise<McpDiscoveryResult> {
    if (!isTauriRuntime()) {
      return { ok: false, serverId: cfg.id, tools: [], error: "Launch in Tauri desktop to connect stdio MCP servers." };
    }
    return tauriInvoke("discover_mcp_server", { cfg, workspaceRoot: workspaceRoot ?? null });
  },

  async listMcpServers(): Promise<McpServerConfig[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_mcp_servers");
  },

  async listMcpCachedTools(): Promise<Record<string, McpToolInfo[]>> {
    if (!isTauriRuntime()) return {};
    return tauriInvoke("list_mcp_cached_tools");
  },

  async setMcpServerEnabled(id: string, enabled: boolean): Promise<McpServerConfig[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("set_mcp_server_enabled", { id, enabled });
  },

  async removeMcpServer(id: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("remove_mcp_server", { id });
  },

  async checkSystemPermissions(workspaceRoot?: string): Promise<SystemPermissionsReport> {
    if (!isTauriRuntime()) {
      return {
        os: "web-preview",
        arch: "wasm",
        isMacos: typeof navigator !== "undefined" && /Mac/i.test(navigator.platform),
        defaultShell: "/bin/zsh",
        appDataDir: "~/Library/Application Support/abliterated.tools",
        checks: [
          {
            id: "web-preview",
            label: "Desktop Runtime",
            category: "permissions",
            status: "info",
            detail: "Running in browser preview; launch Tauri desktop for native macOS/OS diagnostics.",
            remediation: null,
          },
        ],
        macosGuidance: [
          "Launch via `npm run dev` or the bundled macOS app to inspect TCC folder access, Keychain availability, and local toolchains.",
        ],
      };
    }
    return tauriInvoke("check_system_permissions", {
      workspaceRoot: workspaceRoot ?? null,
    });
  },

  async readWorkspaceRules(workspaceRoot: string): Promise<WorkspaceRulesPayload> {
    if (!isTauriRuntime()) {
      return {
        exists: false,
        path: `${workspaceRoot}/.abliteratedrules`,
        content: "",
        truncated: false,
      };
    }
    return tauriInvoke("read_workspace_rules", { workspaceRoot });
  },

  async writeWorkspaceRules(workspaceRoot: string, content: string): Promise<WorkspaceRulesPayload> {
    if (!isTauriRuntime()) {
      return {
        exists: true,
        path: `${workspaceRoot}/.abliteratedrules`,
        content,
        truncated: false,
      };
    }
    return tauriInvoke("write_workspace_rules", { workspaceRoot, content });
  },

  async listWorkspaceSnapshots(): Promise<WorkspaceSessionSummary[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_workspace_snapshots");
  },

  async deleteWorkspaceSnapshot(workspaceRoot: string): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return tauriInvoke("delete_workspace_snapshot", { workspaceRoot });
  },

  async checkWorkspaceDir(path: string): Promise<{ exists: boolean; canonicalPath: string | null }> {
    if (!isTauriRuntime()) return { exists: Boolean(path.trim()), canonicalPath: null };
    return tauriInvoke("check_workspace_dir", { path });
  },

  async exportWorkspaceBundle(workspaceRoot: string): Promise<string> {
    if (!isTauriRuntime()) {
      throw new Error("Session bundle export requires the Tauri desktop runtime.");
    }
    return tauriInvoke("export_workspace_bundle", { workspaceRoot });
  },

  async importWorkspaceBundle(
    targetWorkspaceRoot: string,
    bundleJson: string
  ): Promise<WorkspaceSnapshotPayload> {
    if (!isTauriRuntime()) {
      throw new Error("Session bundle import requires the Tauri desktop runtime.");
    }
    return tauriInvoke("import_workspace_bundle", { targetWorkspaceRoot, bundleJson });
  },

  async getStorageStats(): Promise<StorageStats | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_storage_stats");
  },

  async getDatabaseHealth(): Promise<DatabaseHealthStatus> {
    if (!isTauriRuntime()) return { ok: true, error: null };
    return tauriInvoke("get_database_health");
  },

  async acknowledgeFindingDeleted(workspaceRoot: string, findingId: string): Promise<void> {
    if (!isTauriRuntime() || !workspaceRoot.trim() || !findingId.trim()) return;
    return tauriInvoke("acknowledge_finding_deleted", { workspaceRoot, findingId });
  },

  async searchGlobalIndex(
    query: string,
    opts?: { workspaceRoot?: string | null; kind?: string | null; limit?: number }
  ): Promise<GlobalSearchHit[]> {
    if (!isTauriRuntime() || !query.trim()) return [];
    return tauriInvoke("search_global_index", {
      query,
      workspaceRoot: opts?.workspaceRoot?.trim() ? opts.workspaceRoot : null,
      kind: opts?.kind?.trim() ? opts.kind : null,
      limit: opts?.limit ?? 40,
    });
  },

  async listTurnCheckpoints(workspaceRoot: string): Promise<TurnCheckpointRecord[]> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return [];
    return tauriInvoke("list_turn_checkpoints", { workspaceRoot });
  },

  async clearTurnCheckpoint(workspaceRoot: string, threadId: string): Promise<void> {
    if (!isTauriRuntime() || !workspaceRoot.trim() || !threadId.trim()) return;
    return tauriInvoke("clear_turn_checkpoint", { workspaceRoot, threadId });
  },

  async getLiveRuntimeTelemetry(workspaceRoot?: string | null): Promise<LiveRuntimeTelemetry | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_live_runtime_telemetry", {
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
    });
  },

  async sweepTempArtifacts(workspaceRoot?: string | null): Promise<SweepTempArtifactsResult> {
    if (!isTauriRuntime()) return { removedItems: 0, reclaimedBytes: 0 };
    return tauriInvoke("sweep_temp_artifacts", {
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
    });
  },

  async pruneCheckpoints(
    keepLatest: number,
    onlyReverted: boolean,
    workspaceRoot?: string
  ): Promise<number> {
    if (!isTauriRuntime()) return 0;
    return tauriInvoke("prune_checkpoints", {
      keepLatest,
      onlyReverted,
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
    });
  },

  async compactStorage(): Promise<StorageStats | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("compact_storage");
  },

  async relocateWorkspace(oldRoot: string, newRoot: string): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return tauriInvoke("relocate_workspace", { oldRoot, newRoot });
  },

  async backupDatabase(destPath: string): Promise<number> {
    if (!isTauriRuntime()) return 0;
    return tauriInvoke("backup_database", { destPath });
  },

  async quarantineAndReinitDatabase(): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("quarantine_and_reinit_database");
  },

  async saveEditorDraft(workspaceRoot: string, filePath: string, content: string): Promise<void> {
    if (!isTauriRuntime() || !workspaceRoot.trim() || !filePath.trim()) return;
    return tauriInvoke("save_editor_draft", { workspaceRoot, filePath, content });
  },

  async listEditorDrafts(workspaceRoot: string): Promise<EditorDraftRecord[]> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return [];
    return tauriInvoke("list_editor_drafts", { workspaceRoot });
  },

  async deleteEditorDraft(workspaceRoot: string, filePath?: string | null): Promise<number> {
    if (!isTauriRuntime() || !workspaceRoot.trim()) return 0;
    return tauriInvoke("delete_editor_draft", {
      workspaceRoot,
      filePath: filePath?.trim() ? filePath.trim() : null,
    });
  },

  async getSandboxBrowserStatus(workspaceRoot?: string): Promise<SandboxBrowserStatus | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_sandbox_browser_status", {
      workspaceRoot: workspaceRoot?.trim() ? workspaceRoot : null,
    });
  },

  async getProxyPoolStatus(): Promise<ProxyPoolSnapshot> {
    if (!isTauriRuntime()) {
      return { strategy: "off", total: 0, enabledCount: 0, healthyCount: 0, entries: [] };
    }
    return tauriInvoke("get_proxy_pool_status");
  },

  async importProxyPoolList(rawText: string, replace = false): Promise<ProxyPoolSnapshot> {
    if (!isTauriRuntime()) {
      return { strategy: "off", total: 0, enabledCount: 0, healthyCount: 0, entries: [] };
    }
    return tauriInvoke("import_proxy_pool_list", { rawText, replace });
  },

  async setProxyPoolStrategy(strategy: ProxyRotationStrategy): Promise<ProxyPoolSnapshot> {
    if (!isTauriRuntime()) {
      return { strategy, total: 0, enabledCount: 0, healthyCount: 0, entries: [] };
    }
    return tauriInvoke("set_proxy_pool_strategy", { strategy });
  },

  async probeProxyPool(): Promise<ProxyPoolSnapshot> {
    if (!isTauriRuntime()) {
      return { strategy: "off", total: 0, enabledCount: 0, healthyCount: 0, entries: [] };
    }
    return tauriInvoke("probe_proxy_pool");
  },

  async setProxyPoolEntryEnabled(id: string, enabled: boolean): Promise<ProxyPoolSnapshot> {
    if (!isTauriRuntime()) {
      return { strategy: "off", total: 0, enabledCount: 0, healthyCount: 0, entries: [] };
    }
    return tauriInvoke("set_proxy_pool_entry_enabled", { id, enabled });
  },

  async removeProxyPoolEntry(id: string): Promise<ProxyPoolSnapshot> {
    if (!isTauriRuntime()) {
      return { strategy: "off", total: 0, enabledCount: 0, healthyCount: 0, entries: [] };
    }
    return tauriInvoke("remove_proxy_pool_entry", { id });
  },

  async clearProxyPool(): Promise<ProxyPoolSnapshot> {
    if (!isTauriRuntime()) {
      return { strategy: "off", total: 0, enabledCount: 0, healthyCount: 0, entries: [] };
    }
    return tauriInvoke("clear_proxy_pool");
  },

  async readDroppedImageDataUrl(filePath: string): Promise<string> {
    if (!isTauriRuntime()) {
      throw new Error("Reading OS-dropped images requires desktop Tauri runtime.");
    }
    return tauriInvoke("read_dropped_image_data_url", { filePath });
  },

  async readWorkspaceImageDataUrl(workspaceRoot: string, filePath: string): Promise<string> {
    if (!isTauriRuntime()) {
      throw new Error("Image preview requires the Tauri desktop runtime.");
    }
    return tauriInvoke("read_workspace_image_data_url", { workspaceRoot, filePath });
  },

  async listWorkspaceBlackboard(
    workspaceRoot: string,
    topic?: string,
    limit?: number
  ): Promise<BlackboardEntry[]> {
    if (!isTauriRuntime() || !workspaceRoot) return [];
    return tauriInvoke("list_workspace_agent_blackboard", {
      workspaceRoot,
      topic: topic ?? null,
      limit: limit ?? 80,
    });
  },

  async postWorkspaceBlackboard(payload: {
    workspaceRoot: string;
    authorThreadId: string;
    authorLabel: string;
    topic: string;
    title: string;
    content: string;
    targetThreadId?: string | null;
    fileRefs?: string[];
    severity?: string | null;
  }): Promise<BlackboardEntry | null> {
    if (!isTauriRuntime() || !payload.workspaceRoot) return null;
    return tauriInvoke("post_workspace_agent_blackboard", {
      workspaceRoot: payload.workspaceRoot,
      authorThreadId: payload.authorThreadId,
      authorLabel: payload.authorLabel,
      topic: payload.topic,
      title: payload.title,
      content: payload.content,
      targetThreadId: payload.targetThreadId ?? null,
      fileRefs: payload.fileRefs ?? [],
      severity: payload.severity ?? null,
    });
  },

  async clearWorkspaceBlackboard(workspaceRoot: string): Promise<void> {
    if (!isTauriRuntime() || !workspaceRoot) return;
    return tauriInvoke("clear_workspace_agent_blackboard", { workspaceRoot });
  },

  async deleteWorkspaceBlackboardEntry(workspaceRoot: string, entryId: string): Promise<boolean> {
    if (!isTauriRuntime() || !workspaceRoot || !entryId.trim()) return false;
    return tauriInvoke("delete_workspace_agent_blackboard_entry", { workspaceRoot, entryId });
  },

  async pruneWorkspaceBlackboardForThreads(
    workspaceRoot: string,
    threadIds: string[]
  ): Promise<number> {
    if (!isTauriRuntime() || !workspaceRoot || threadIds.length === 0) return 0;
    return tauriInvoke("prune_workspace_agent_blackboard_for_threads", {
      workspaceRoot,
      threadIds,
    });
  },

  async watchWorkspace(workspaceRoot: string, seq?: number): Promise<string> {
    if (!isTauriRuntime()) return workspaceRoot;
    return tauriInvoke("watch_workspace", { workspaceRoot, seq: seq ?? null });
  },

  async syncPeerStreamDirectory(
    workspaceRoot: string,
    streams: PeerStreamDescriptor[],
    syncSeq?: number
  ): Promise<void> {
    if (!isTauriRuntime() || !workspaceRoot) return;
    return tauriInvoke("sync_peer_stream_directory", {
      workspaceRoot,
      streams,
      syncSeq: syncSeq ?? null,
    });
  },

  async confirmAppQuit(): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("confirm_app_quit");
  },

  async setQuitGuardReady(ready: boolean): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("set_quit_guard_ready", { ready });
  },

  async syncNativeMenuState(payload: {
    shellMode: string;
    zenMode: boolean;
    theme: string;
    approvalPolicy: string;
    leftOpen?: boolean;
    bottomOpen?: boolean;
    rightOpen?: boolean;
    proxyRunning?: boolean;
  }): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("sync_native_menu_state", {
      shellMode: payload.shellMode,
      zenMode: payload.zenMode,
      theme: payload.theme,
      approvalPolicy: payload.approvalPolicy,
      leftOpen: payload.leftOpen ?? null,
      bottomOpen: payload.bottomOpen ?? null,
      rightOpen: payload.rightOpen ?? null,
      proxyRunning: payload.proxyRunning ?? null,
    });
  },

  async sendPeerStreamMessage(opts: {
    workspaceRoot: string;
    fromThreadId: string;
    fromLabel: string;
    targetThreadId: string;
    topic: string;
    title: string;
    content: string;
    fileRefs?: string[];
    targetThreadIds?: string[];
  }): Promise<PeerDeliveryOutcome | null> {
    if (!isTauriRuntime() || !opts.workspaceRoot) return null;
    return tauriInvoke<PeerDeliveryOutcome>("send_peer_stream_message", {
      workspaceRoot: opts.workspaceRoot,
      fromThreadId: opts.fromThreadId,
      fromLabel: opts.fromLabel,
      targetThreadId: opts.targetThreadId,
      topic: opts.topic,
      title: opts.title,
      content: opts.content,
      fileRefs: opts.fileRefs ?? null,
      targetThreadIds: opts.targetThreadIds ?? null,
    });
  },

  async stopWorkspaceWatcher(seq?: number): Promise<void> {
    if (!isTauriRuntime()) return;
    return tauriInvoke("stop_workspace_watcher", { seq: seq ?? null });
  },

  async onFsChanged(handler: (ev: FsChangedEvent) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<FsChangedEvent>("fs:changed", (ev) => handler(ev.payload));
  },

  async onProxyCaptured(handler: (rec: HttpRecord) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<HttpRecord>("proxy:captured", (ev) => handler(ev.payload));
  },

  async onProxyIntercepted(handler: (req: InterceptedRequest) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<InterceptedRequest>("proxy:intercepted", (ev) => handler(ev.payload));
  },

  async onProxyInterceptResolved(handler: (id: string) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<string>("proxy:intercept_resolved", (ev) => handler(ev.payload));
  },

  async onAgentEvent(handler: (ev: AgentStreamEvent) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<AgentStreamEvent>("agent:event", (ev) => handler(ev.payload));
  },

  async onPtyExit(handler: (ev: PtyExitPayload) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<PtyExitPayload>("pty:exit", (ev) => handler(ev.payload));
  },

  async onWindowQuitRequested(handler: () => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen("window:request-quit", () => handler());
  },

  async onNativeMenuAction(handler: (actionId: string) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<string>("menu:action", (ev) => {
      if (typeof ev.payload === "string" && ev.payload) {
        handler(ev.payload);
      }
    });
  },

  async onWorkspaceOpenRequest(handler: (workspacePath: string) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<string>("workspace:open-request", (ev) => {
      if (typeof ev.payload === "string" && ev.payload.trim()) {
        handler(ev.payload.trim());
      }
    });
  },
};
