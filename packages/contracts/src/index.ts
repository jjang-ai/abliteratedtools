// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export type ActivityViewId =
  | "workspaces"
  | "explorer"
  | "search"
  | "git"
  | "engagement"
  | "http"
  | "scanners";

export type BottomTabId =
  | "terminal"
  | "processes"
  | "tool-runs"
  | "problems"
  | "proxy-stream"
  | "audit-log";

export type ThemeId =
  | "carbon-obsidian"
  | "carbon-polar"
  | "carbon-oled"
  | "lyber-obsidian"
  | "lyber-oled";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type EngineKind = "native-api";

export type ProviderId =
  | "lyber"
  | "anthropic"
  | "openai"
  | "gemini"
  | "deepseek"
  | "openrouter"
  | "ollama"
  | "lmstudio"
  | "custom";

export type ReasoningEffort =
  | "default"
  | "none"
  | "minimal"
  | "low"
  | "medium"
  | "high"
  | "xhigh"
  | "max";

export type ToolChoiceMode = "auto" | "none" | "required";

export type ResponseFormatMode = "omit" | "json_object";

export type WireFormat =
  | "openai-chat"
  | "openai-responses"
  | "anthropic-messages"
  | "gemini";

export interface RemoteModelDescriptor {
  id: string;
  label?: string;
  ready: boolean;
  contextLength: number;
  maxOutputTokens: number;
  maxOutputTokensExplicit?: boolean;
  defaultOutputTokens: number | null;
  defaultThinkingBudget?: number | null;
  reasoningEffortOptions: string[];
  supportedParameters: string[];
  modifiedWeights: boolean;
  recommendedWireFormat?: WireFormat;
  reasoningParser?: string;
  toolParser?: string;
  supportsTools?: boolean;
  defaultReasoningEffort?: ReasoningEffort | null;
  defaultTemperature?: number | null;
  defaultTopP?: number | null;
  defaultTopK?: number | null;
  imageInput?: boolean | null;
  selectionAlias?: boolean;
  reasoningEffortAliases?: Record<string, string>;
  thinkingTokenBudgetMax?: number | null;
  maxInputBytes?: number | null;
  inputMicroUsdcPerMillion?: number | null;
  outputMicroUsdcPerMillion?: number | null;
  cachedInputMicroUsdcPerMillion?: number | null;
}

export interface ProviderDiagnosticResult {
  ok: boolean;
  httpStatus: number;
  providerId: string;
  modelId: string;
  wireFormat: string;
  reasoningEffortSent: string;
  ttftMs: number;
  totalMs: number;
  requestId: string | null;
  lyberRevision: string | null;
  reasoningChars: number;
  contentChars: number;
  reasoningPreview: string;
  contentPreview: string;
  toolCallsParsed: number;
  finishReason: string | null;
  promptTokens: number | null;
  completionTokens: number | null;
  cachedTokens: number | null;
  error: string | null;
}

export type ShellMode = "ide" | "harness";

export type AgentPersonaId =
  | "offensive-operator"
  | "code-auditor"
  | "protocol-auditor"
  | "exploit-poc"
  | "appsec-patcher"
  | "software-engineer";

export type ExecutionPolicy = "ask" | "auto-in-scope" | "full-auto-lab";

export type OrchestrationMode = "direct" | "planner-workers";

export interface ProviderPreset {
  id: ProviderId;
  name: string;
  tagline: string;
  baseUrl: string;
  wireFormat: WireFormat;
  supportedWireFormats: WireFormat[];
  supportsZdr?: boolean;
  defaultModel: string;
  models: Array<{
    id: string;
    label: string;
    contextWindow: number;
    maxOutputTokens?: number;
    supportsReasoning: boolean;
    reasoningOptions?: ReasoningEffort[];
    supportedParameters?: string[];
    badge?: string;
    ready?: boolean;
  }>;
}

export interface AgentConfig {
  orchestrationMode: OrchestrationMode;
  engine: EngineKind;
  provider: ProviderId;
  wireFormat: WireFormat;
  modelId: string;
  customModelOverride: string;
  reasoningEffort: ReasoningEffort;
  thinkingTokenBudget: number | null;
  persona: AgentPersonaId;
  policy: ExecutionPolicy;
  temperature: number | null;
  topP: number | null;
  topK: number | null;
  maxTokens: number | null;
  toolChoice: ToolChoiceMode;
  responseFormat: ResponseFormatMode;
  includeStreamUsage: boolean;
  sendStoreFalse: boolean;
  preserveReasoningInHistory: boolean;
  maxCostMicroUsdc: number | null;
  chatTemplateKwargsJson: string;
  zdrEnabled: boolean;
  scrubWorkerEnv: boolean;
  quarantineTargetData: boolean;
  showReasoningTrace: boolean;
  autoCompactEnabled: boolean;
  autoCompactThresholdPct: number;
  maxToolRounds: number;
  enabledTools: {
    filesystem: boolean;
    git: boolean;
    terminal: boolean;
    httpWorkbench: boolean;
    scanners: boolean;
    engagementDb: boolean;
  };
  activeMcpServers: string[];
}

export interface ContextChip {
  id: string;
  kind: "file" | "terminal" | "process" | "http" | "finding" | "target" | "git-diff" | "peer" | "image";
  label: string;
  detail: string;
  payload?: string;
  imageDataUrl?: string;
}

export type AgentTodoStatus = "pending" | "in_progress" | "completed" | "blocked";

export interface AgentTodoItem {
  id: string;
  title: string;
  status: AgentTodoStatus;
  note?: string;
}

export interface WorkspaceMemoryEntry {
  key: string;
  content: string;
  updatedAt: string;
}

export interface BgProcessInfo {
  id: string;
  label: string;
  command: string;
  cwd: string;
  pid: number | null;
  status: "running" | "exited";
  exitCode: number | null;
  startedAtEpochMs: number;
  uptimeMs: number;
  logBytes: number;
  detectedPorts: number[];
  startedBy: "user" | "agent";
}

export interface BgProcessLogPayload {
  id: string;
  status: "running" | "exited";
  exitCode: number | null;
  totalBytes: number;
  truncated: boolean;
  detectedPorts: number[];
  output: string;
}

export interface CheckpointRecord {
  id: string;
  threadId: string;
  filePath: string;
  toolName: string;
  beforeContent: string | null;
  afterContent: string;
  createdAt: string;
  reverted: boolean;
  linkedCheckpointId?: string | null;
}

export interface ToolCallCard {
  id: string;
  toolName: string;
  summary: string;
  status: "running" | "success" | "blocked" | "awaiting-approval" | "error";
  scopeStatus?: "in-scope" | "out-of-scope" | "local";
  durationMs?: number;
  outputPreview?: string;
  outputTruncated?: boolean;
  outputTotalChars?: number;
  approvalId?: string;
  argsPreview?: string;
  checkpointId?: string;
  filePath?: string;
  actionHint?: "open-diff" | "open-repeater" | "open-terminal" | "open-finding";
  subThreadId?: string;
  subModelId?: string;
  subRunId?: string;
  requestedModelId?: string;
  fallbackReason?: string;
}

export type AgentTimelineBlock =
  | {
      kind: "reasoning";
      id: string;
      text: string;
      startedAtMs?: number;
      durationSec?: number;
      streaming?: boolean;
    }
  | {
      kind: "text";
      id: string;
      text: string;
    }
  | {
      kind: "tool";
      toolCallId: string;
    }
  | {
      kind: "exchange";
      id: string;
      direction: "sent" | "received" | "steering" | "broadcast";
      peerThreadId?: string;
      peerLabel: string;
      actorLabel?: string;
      topic: string;
      title: string;
      content: string;
      fileRefs?: string[];
      deliveredLive?: boolean;
      timestamp?: string;
    };

export interface AgentMessage {
  id: string;
  role: "user" | "assistant" | "system";
  timestamp: string;
  modelUsed?: string;
  providerUsed?: ProviderId;
  reasoningEffortUsed?: ReasoningEffort;
  reasoningTrace?: string;
  reasoningDurationSec?: number;
  content: string;
  timeline?: AgentTimelineBlock[];
  contextChips?: ContextChip[];
  toolCalls?: ToolCallCard[];
  tokensUsed?: number;
  promptTokens?: number;
  completionTokens?: number;
  cachedTokens?: number;
  reasoningTokens?: number;
  cacheCreationTokens?: number;
  subagentTokensUsed?: number;
  subagentPromptTokens?: number;
  subagentCompletionTokens?: number;
  subagentCachedTokens?: number;
  ttftMs?: number;
  totalMs?: number;
  tokensPerSec?: number;
  effectiveMaxTokens?: number;
  retryNotice?: string;
  isCompactionBriefing?: boolean;
  /** Archived pre-compaction messages retained for local read-only inspection (excluded from LLM prompts). */
  compactedArchive?: AgentMessage[];
}

export interface BlackboardEntry {
  id: string;
  timestamp: string;
  authorThreadId: string;
  authorLabel: string;
  topic: "discovery" | "finding" | "endpoint" | "invariant" | "handoff" | "question" | "artifact" | "blocker" | string;
  title: string;
  content: string;
  targetThreadId?: string | null;
  fileRefs: string[];
  severity?: "critical" | "high" | "medium" | "low" | "info" | string | null;
  consumedByTarget?: boolean;
}

export interface PeerStreamDescriptor {
  threadId: string;
  workspaceRoot: string;
  title: string;
  swarmId?: string | null;
  swarmLaneRole?: string | null;
  modelId: string;
  status: "running" | "idle" | string;
  activeTool?: string | null;
  lastSummary: string;
  touchedFiles: string[];
  recentDigest: string;
  updatedAtMs: number;
}

export interface PeerDeliveryOutcome {
  entry: BlackboardEntry;
  deliveredLiveTargets: string[];
  deliveredLive: boolean;
  targetLabel: string;
  persisted?: boolean;
}

export interface SandboxBrowserStatus {
  dockerInstalled: boolean;
  dockerRunning: boolean;
  dockerPath: string | null;
  podmanInstalled: boolean;
  podmanRunning?: boolean;
  podmanPath: string | null;
  seatbeltAvailable: boolean;
  recommendedSandbox: string | null;
  chromiumAvailable: boolean;
  chromiumName: string | null;
  chromiumPath: string | null;
  playwrightDetected: boolean;
  activeProxyAddr: string | null;
  proxyPoolCount?: number;
  proxyPoolStrategy?: string;
}

export type ProxyRotationStrategy = "off" | "round-robin" | "random" | "sticky";

export interface PublicProxyEntry {
  id: string;
  scheme: string;
  host: string;
  port: number;
  hasAuth: boolean;
  maskedUrl: string;
  enabled: boolean;
  healthy: boolean | null;
  latencyMs: number | null;
  successCount: number;
  failureCount: number;
  lastError: string | null;
}

export interface ProxyPoolSnapshot {
  strategy: ProxyRotationStrategy;
  total: number;
  enabledCount: number;
  healthyCount: number;
  entries: PublicProxyEntry[];
}

export interface AgentThread {
  id: string;
  title: string;
  createdAt: string;
  pinned?: boolean;
  swarmId?: string;
  swarmLaneId?: string;
  swarmLaneRole?: "coordinator" | "worker";
  parentThreadId?: string;
  parentToolCallId?: string;
  subagentStatus?: "running" | "completed" | "error" | "cancelled";
  subagentReadOnly?: boolean;
  subagentDepth?: number;
  config: AgentConfig;
  messages: AgentMessage[];
  contextTokens: number;
  maxContextTokens: number;
  maxOutputTokens?: number;
  compactionCount?: number;
  lastCompactionNotice?: string;
  todoItems?: AgentTodoItem[];
  todoNotes?: string;
}

export type SwarmLaneStatus = "queued" | "running" | "paused" | "completed" | "error";

export interface SwarmLane {
  id: string;
  index: number;
  title: string;
  focus: string;
  instruction: string;
  threadId: string;
  nodeId: string;
  readOnly: boolean;
  status: SwarmLaneStatus;
  startedAt?: string;
  completedAt?: string;
  lastError?: string;
}

export interface SwarmSession {
  id: string;
  title: string;
  objective: string;
  status: "planning" | "running" | "synthesizing" | "completed" | "stopped";
  createdAt: string;
  providerId: ProviderId;
  modelId: string;
  wireFormat: WireFormat;
  laneCountRequested: number;
  readOnlyLanes: boolean;
  coordinatorThreadId: string;
  objectiveNodeId: string;
  plannerNodeId: string;
  synthesisNodeId?: string;
  plannerTokens?: number;
  tokenBudget?: number | null;
  budgetExceeded?: boolean;
  lanes: SwarmLane[];
}

export type WorkbenchTabKind =
  | "editor"
  | "image"
  | "repeater"
  | "graph"
  | "finding"
  | "telemetry"
  | "settings"
  | "diff";

export interface TerminalSnapshot {
  tabId: string;
  sessionId?: string | null;
  label: string;
  cwd: string;
  recentOutput: string;
}

export interface WorkbenchTab {
  id: string;
  kind: WorkbenchTabKind;
  title: string;
  subtitle?: string;
  filePath?: string;
  language?: string;
  content?: string;
  savedContent?: string;
  externalDiskContent?: string;
  deletedOnDisk?: boolean;
  dirty?: boolean;
  pinned?: boolean;
  findingId?: string;
  httpId?: string;
  diffOriginal?: string;
  diffModified?: string;
  diffMode?: "working" | "staged" | "revision" | "saved" | "conflict" | "checkpoint" | "virtual";
  checkpointId?: string;
  imageDataUrl?: string;
}

export interface FileEntry {
  name: string;
  path: string;
  isDir: boolean;
  size: number;
  extension: string | null;
}

export interface SearchMatch {
  filePath: string;
  relativePath: string;
  lineNumber: number;
  column: number;
  linePreview: string;
}

export interface GitFileStatus {
  path: string;
  status: string;
  staged: boolean;
  indexStatus?: string;
  worktreeStatus?: string;
}

export interface GitSummary {
  isRepo: boolean;
  branch: string;
  files: GitFileStatus[];
  ahead: number;
  behind: number;
}

export interface GitCommitEntry {
  hash: string;
  shortHash: string;
  author: string;
  relativeTime: string;
  subject: string;
}

export interface GitFileCommitEntry extends GitCommitEntry {
  filePathAtCommit: string;
}

export interface GitBranchInfo {
  name: string;
  current: boolean;
}

export interface GitStashEntry {
  reference: string;
  shortHash: string;
  relativeTime: string;
  message: string;
}

export interface GitGutterHunk {
  kind: "added" | "modified" | "deleted";
  startLine: number;
  endLine: number;
}

export interface ScopeRule {
  id: string;
  pattern: string;
  mode: "allow" | "deny";
  enabled: boolean;
  note?: string;
}

export interface ScopeDecision {
  allowed: boolean;
  target: string;
  matchedRule: string | null;
  reason: string;
}

export interface DetectedTool {
  id: string;
  name: string;
  category: "scanner" | "recon" | "sast" | "runtime" | "web3";
  installed: boolean;
  resolvedPath: string | null;
  description: string;
  installHint?: string;
}

export interface SastDiagnostic {
  id: string;
  ruleId: string;
  cwe?: string;
  title: string;
  severity: Severity;
  filePath: string;
  relativePath: string;
  lineNumber: number;
  column: number;
  snippet: string;
  remediation: string;
  scanner: string;
}

export interface FuzzResultRow {
  payload: string;
  url: string;
  status: number;
  length: number;
  durationMs: number;
  blockedByScope: boolean;
  error: string | null;
  responsePreview?: string | null;
  fullUrl?: string | null;
  reqHeaders?: Record<string, string> | null;
  reqBody?: string | null;
  resHeaders?: Record<string, string> | null;
}

export interface FindingItem {
  id: string;
  title: string;
  severity: Severity;
  cvss: number;
  cvssVector?: string;
  status: "draft" | "triaged" | "validated" | "confirmed" | "reported" | "patched";
  cwe?: string;
  verificationStatus?: "hypothesis" | "static" | "dynamically_verified";
  filePath?: string;
  lineNumber?: number;
  target?: string;
  description: string;
  sourceSinkTrace: string[];
  poc: string;
  pocCommand?: string;
  evidenceHttpIds?: string[];
  checkpointId?: string;
  remediation: string;
}

export interface HttpRecord {
  id: string;
  method: string;
  host: string;
  path: string;
  url: string;
  status: number;
  length: number;
  durationMs: number;
  tags: string[];
  timestamp: string;
  workspaceRoot?: string | null;
  reqHeaders: Record<string, string>;
  reqBody: string;
  resHeaders: Record<string, string>;
  resBody: string;
}

export interface IntentNode {
  id: string;
  label: string;
  role: "objective" | "planner" | "worker" | "asset" | "finding";
  status: "active" | "completed" | "queued" | "blocked" | "refuted";
  model?: string;
  detail: string;
  x: number;
  y: number;
  parentId?: string;
  edgeKind?:
    | "spawns"
    | "yields"
    | "derived_from"
    | "proves"
    | "refutes"
    | "delegates"
    | "discovers"
    | "confirms"
    | "feeds"
    | "depends";
  hypothesis?: string;
  observation?: string;
  assetKind?: string;
  confidence?: number;
  evidenceRefs?: string[];
  linkedFindingId?: string;
  linkedThreadId?: string;
  swarmId?: string;
  laneId?: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  kind: "scope" | "tool" | "pty" | "http" | "agent";
  verdict: "allowed" | "blocked" | "info";
  summary: string;
  detail?: string;
}

export interface SystemCheckItem {
  id: string;
  label: string;
  category: "permissions" | "storage" | "toolchain" | "shell" | string;
  status: "ok" | "warn" | "error" | "info" | string;
  detail: string;
  remediation: string | null;
}

export interface SystemPermissionsReport {
  os: string;
  arch: string;
  isMacos: boolean;
  defaultShell: string;
  appDataDir: string;
  checks: SystemCheckItem[];
  macosGuidance: string[];
}

export interface WorkspaceRulesPayload {
  exists: boolean;
  path: string;
  content: string;
  truncated: boolean;
}

export interface WorkspaceThreadSummary {
  id: string;
  title: string;
  pinned?: boolean;
  swarmId?: string | null;
  swarmLaneId?: string | null;
  swarmLaneRole?: string | null;
  parentThreadId?: string | null;
  subagentStatus?: string | null;
  messageCount?: number;
  createdAt?: string;
}

export interface WorkspaceSwarmSummary {
  id: string;
  title: string;
  status: string;
  coordinatorThreadId: string;
  laneCount: number;
}

export interface WorkspaceSessionSummary {
  workspaceRoot: string;
  engagementName: string;
  updatedAt: string;
  threadCount: number;
  findingCount: number;
  scopeRuleCount: number;
  existsOnDisk?: boolean;
  threads?: WorkspaceThreadSummary[];
  swarms?: WorkspaceSwarmSummary[];
}

export interface CustomPromptSnippet {
  id: string;
  cmd: string;
  label: string;
  prompt: string;
}

export type EditorRenderWhitespace = "none" | "selection" | "boundary" | "all";

export type SupportedLanguage = "en" | "es" | "zh" | "ko" | "ja" | "ru";

export type UiLanguagePreference = "auto" | SupportedLanguage;

export interface AppSettings {
  themeId: ThemeId;
  uiLanguage?: UiLanguagePreference;
  defaultStartupMode?: "remember" | "harness" | "ide";
  accentIntensity: "subtle" | "standard" | "vivid";
  uiFontSize: number;
  uiZoom: number;
  editorFontSize: number;
  editorFontFamily: string;
  editorMinimap: boolean;
  editorWordWrap: boolean;
  editorStickyScroll?: boolean;
  editorRenderWhitespace?: EditorRenderWhitespace;
  editorBracketPairGuides?: boolean;
  editorTabSize: 2 | 4;
  editorInsertSpaces: boolean;
  autoSaveMode: "off" | "afterDelay" | "onFocusChange";
  highContrastBorders: boolean;
  reducedMotion: boolean;
  alwaysFocusRings: boolean;
  srVerbosity: "off" | "essential" | "verbose";
  proxyHost: string;
  proxyPort: number;
  proxyAutoIntercept: boolean;
  proxyMitmEnabled?: boolean;
  proxyAllowInsecureTls?: boolean;
  customProviderAllowInsecureTls?: boolean;
  defaultScrubWorkerEnv: boolean;
  defaultQuarantineUntrusted: boolean;
  defaultExecutionPolicy?: ExecutionPolicy;
  defaultMaxToolRounds?: number;
  defaultMaxCostMicroUsdc?: number | null;
  defaultPersona?: AgentPersonaId;
  defaultOrchestrationMode?: OrchestrationMode;
  defaultZdrEnabled?: boolean;
  defaultAutoCompactEnabled?: boolean;
  defaultAutoCompactThresholdPct?: number;
  defaultPreserveReasoningInHistory?: boolean;
  defaultIncludeStreamUsage?: boolean;
  defaultSendStoreFalse?: boolean;
  defaultProvider?: ProviderId;
  defaultModelByProvider?: Partial<Record<ProviderId, string>>;
  customWireFormat?: WireFormat;
  desktopNotificationsEnabled?: boolean;
  mandatoryScopeAttestation: boolean;
  maxAgentRps: number;
  sandboxMode: "none" | "macos-sandbox-exec" | "container";
  terminalFontSize: number;
  terminalVisibleToAgentByDefault: boolean;
  autoCheckUpdates?: boolean;
  includeBetaUpdates?: boolean;
  skippedUpdateVersion?: string | null;
  updateSnoozedUntil?: number | null;
  customThemeName?: string | null;
  customThemeOverrides?: Record<string, string> | null;
  keybindingOverrides: Record<string, string>;
  customPromptSnippets?: CustomPromptSnippet[];
}

export const PROVIDER_PRESETS: ProviderPreset[] = [
  {
    id: "lyber",
    name: "Lyber.ai",
    tagline: "Default router · Auto-discovers live models, reasoning efforts, tool parsers & wire formats",
    baseUrl: "https://api.lyber.ai/v1",
    wireFormat: "openai-chat",
    supportedWireFormats: ["openai-chat", "openai-responses", "anthropic-messages"],
    supportsZdr: true,
    defaultModel: "",
    models: [],
  },
  {
    id: "anthropic",
    name: "Anthropic",
    tagline: "Anthropic Messages API · Live /v1/models discovery & extended thinking budget",
    baseUrl: "https://api.anthropic.com/v1",
    wireFormat: "anthropic-messages",
    supportedWireFormats: ["anthropic-messages"],
    defaultModel: "",
    models: [],
  },
  {
    id: "openai",
    name: "OpenAI",
    tagline: "Responses & Chat Completions · Live /v1/models discovery & reasoning_effort",
    baseUrl: "https://api.openai.com/v1",
    wireFormat: "openai-responses",
    supportedWireFormats: ["openai-responses", "openai-chat"],
    defaultModel: "",
    models: [],
  },
  {
    id: "gemini",
    name: "Google Gemini",
    tagline: "Gemini OpenAI-compatible API · Live /v1/models discovery",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta",
    wireFormat: "gemini",
    supportedWireFormats: ["gemini", "openai-chat"],
    defaultModel: "",
    models: [],
  },
  {
    id: "deepseek",
    name: "DeepSeek",
    tagline: "DeepSeek Chat & Reasoner API · Native reasoning_content & DSML tool-call support",
    baseUrl: "https://api.deepseek.com/v1",
    wireFormat: "openai-chat",
    supportedWireFormats: ["openai-chat"],
    defaultModel: "",
    models: [],
  },
  {
    id: "openrouter",
    name: "OpenRouter",
    tagline: "Unified multi-provider routing · Live /api/v1/models capability discovery",
    baseUrl: "https://openrouter.ai/api/v1",
    wireFormat: "openai-chat",
    supportedWireFormats: ["openai-chat", "openai-responses"],
    defaultModel: "",
    models: [],
  },
  {
    id: "ollama",
    name: "Ollama / Local",
    tagline: "Local MLX / GGUF / Ollama models · Auto-discovers local models with zero network egress",
    baseUrl: "http://127.0.0.1:11434/v1",
    wireFormat: "openai-chat",
    supportedWireFormats: ["openai-chat"],
    defaultModel: "",
    models: [],
  },
  {
    id: "lmstudio",
    name: "LM Studio (Local)",
    tagline: "Local LM Studio OpenAI-compatible server · Zero API key required",
    baseUrl: "http://127.0.0.1:1234/v1",
    wireFormat: "openai-chat",
    supportedWireFormats: ["openai-chat", "openai-responses"],
    defaultModel: "",
    models: [],
  },
  {
    id: "custom",
    name: "Custom Endpoint",
    tagline: "Any OpenAI- or Anthropic-compatible URL · Auto-discovers models, parsers & parameters",
    baseUrl: "",
    wireFormat: "openai-chat",
    supportedWireFormats: ["openai-chat", "openai-responses", "anthropic-messages"],
    defaultModel: "",
    models: [],
  },
];

export interface SbomComponent {
  name: string;
  version: string;
  ecosystem: "npm" | "cargo" | "pypi" | "golang" | string;
  scope: "runtime" | "dev" | "build" | "optional" | "peer" | string;
  purl: string;
  manifestPath: string;
  lineNumber: number;
  isLocalWorkspace: boolean;
  riskFlags: string[];
}

export interface SbomManifestSummary {
  relativePath: string;
  ecosystem: string;
  componentCount: number;
  riskCount: number;
}

export interface SbomEcosystemCounts {
  npm: number;
  cargo: number;
  pypi: number;
  golang: number;
}

export interface SbomRiskCounts {
  wildcard: number;
  unpinnedGit: number;
  cleartextUrl: number;
}

export interface WorkspaceSbomInventory {
  workspaceName: string;
  generatedAt: string;
  manifestsScanned: number;
  totalComponents: number;
  uniquePackages: number;
  truncated: boolean;
  byEcosystem: SbomEcosystemCounts;
  riskCounts: SbomRiskCounts;
  manifests: SbomManifestSummary[];
  components: SbomComponent[];
}

export interface SbomExportResult {
  outputPath: string;
  manifestsScanned: number;
  totalComponents: number;
  uniquePackages: number;
  truncated: boolean;
}

export interface LyberAccountStatus {
  connected: boolean;
  hasStoredKey: boolean;
  maskedHint: string | null;
  availableMicroUsdc: number | null;
  spentMicroUsdc: number | null;
  rpm: number | null;
  maxConcurrent: number | null;
  email: string | null;
  plan: string | null;
  keyName: string | null;
  detectedLocalSource: string | null;
  detectedLocalHint: string | null;
  error: string | null;
}

export interface LyberSignInOutcome {
  status: "connected" | "pending_access" | "cancelled" | "error";
  email: string | null;
  plan: string | null;
  keyName: string | null;
  message: string;
  account: LyberAccountStatus | null;
}

export interface AppUpdateCheckResult {
  currentVersion: string;
  latestVersion: string | null;
  updateAvailable: boolean;
  releaseUrl: string | null;
  downloadUrl: string | null;
  releaseNotes: string | null;
  publishedAt: string | null;
  sha256: string | null;
  source: "manifest" | "github" | "offline" | string;
  checkedAt: string;
  isPrerelease?: boolean;
  channel?: "stable" | "beta" | string;
  error: string | null;
}

export interface MountedFolderEntry {
  path: string;
  writable: boolean;
  mode?: "read_only" | "read_write";
}
