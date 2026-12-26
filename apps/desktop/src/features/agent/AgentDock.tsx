// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useRef, useState } from "react";
import {
  ArrowDownLeft,
  ArrowLeft,
  ArrowUp,
  ArrowUpRight,
  Bot,
  Brain,
  Camera,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Code2,
  Compass,
  Copy,
  CornerDownRight,
  Cpu,
  Download,
  ExternalLink,
  FileCode,
  FileDiff,
  FolderOpen,
  GitBranch,
  GitFork,
  Globe,
  Image as ImageIcon,
  KeyRound,
  Layers,
  ListChecks,
  ListOrdered,
  Lock,
  Minimize2,
  MoreHorizontal,
  Paperclip,
  Pencil,
  Pin,
  PinOff,
  Plug,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Shield,
  SlidersHorizontal,
  Square,
  Terminal,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import {
  PROVIDER_PRESETS,
  type AgentPersonaId,
  type AgentTimelineBlock,
  type ExecutionPolicy,
  type ProviderId,
  type ReasoningEffort,
  type ToolCallCard,
} from "@abliterated/contracts";
import { useShallow } from "zustand/react/shallow";
import { isImageFilePath, useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { ModelPickerPopover } from "@/components/ui/ModelPickerPopover";
import { resolveMessageTimeline } from "@/lib/agentTimeline";
import {
  canCompactThread,
  extractBlockedScopeHost,
  formatToolPresentation,
  getPendingApprovalForThread,
  isGroupableReadTool,
  summarizeReadGroup,
  type ToolCategory,
} from "@/lib/toolPresentation";
import { buildBgProcessContextChip, buildFindingContextChip, buildHttpContextChip } from "@/lib/contextChips";
import { useI18n } from "@/hooks/useI18n";
import {
  MAX_THINKING_TOKEN_BUDGET,
  MAX_TOP_K,
  buildQuarantinedContextSummary,
  clampThinkingTokenBudget,
  clampTopK,
  copyTextToClipboard,
  normalizePathDedupKey,
} from "@/lib/agentSecurity";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";
import {
  buildThreadDiffDocument,
  exportThreadToJson,
  exportThreadToMarkdown,
} from "@/lib/threadExport";
import { ipc, isTauriRuntime } from "@/lib/ipc";
import { Dropdown, ToggleSwitch } from "@/components/ui/Controls";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { formatChordForDisplay, resolveChord } from "@/lib/keybindings";
import { sanitizeCustomPromptSnippets } from "@/lib/promptSnippets";
import {
  computeThreadTelemetry,
  deriveLiveTurnPhase,
  formatElapsedMs,
  formatTokenCount,
  sortThreadsPinnedFirst,
} from "@/lib/agentTelemetry";
import { computeContextHealth, computePromptContextBreakdown } from "@/lib/contextBudget";
import {
  buildThreadTurnOutline,
  classifyTtftGrade,
  formatTurnTokenShort,
} from "@/lib/turnInspector";
import {
  buildTurnCheckpointMap,
  buildTurnUnifiedDiffBundle,
  summarizeTurnFileChanges,
  type TurnFileChangesSummary,
} from "@/lib/turnFileChanges";
import { fuzzyScore } from "@/lib/fuzzyMatch";
import { extractActiveMention, removeMentionToken } from "@/lib/mentionParser";
import {
  isVirtualDiffPath,
  pathBasename,
  relativeToRoot,
  resolvePathWithinWorkspaceOrMounts,
} from "@/lib/pathUtils";
import { isImeComposing } from "@/lib/ime";
import { extractUniqueOutputFileLinks } from "@/lib/terminalFileLinks";
import { isMacPlatform } from "@/lib/platform";
import { RichMarkdown, renderInlineMarkdown } from "@/components/ui/RichMarkdown";

const DEFAULT_REASONING_OPTIONS: Array<{ value: ReasoningEffort; label: string }> = [
  { value: "default", label: "Route Default" },
  { value: "none", label: "None (No Think)" },
  { value: "minimal", label: "Minimal" },
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "xhigh", label: "X-High" },
  { value: "max", label: "Max" },
];

const WIRE_FORMAT_OPTIONS = [
  { value: "openai-chat" as const, label: "Chat Completions (/v1/chat/completions)" },
  { value: "openai-responses" as const, label: "Responses API (/v1/responses)" },
  { value: "anthropic-messages" as const, label: "Anthropic Messages (/v1/messages)" },
  { value: "gemini" as const, label: "Gemini OpenAI-Compat (/openai/chat/completions)" },
];

const TOOL_CHOICE_OPTIONS = [
  { value: "auto" as const, label: "Auto" },
  { value: "required" as const, label: "Required" },
  { value: "none" as const, label: "Disabled (None)" },
];

const RESPONSE_FORMAT_OPTIONS = [
  { value: "omit" as const, label: "Omit (Standard)" },
  { value: "json_object" as const, label: "JSON Object" },
];

const PERSONA_OPTIONS = [
  { value: "software-engineer" as AgentPersonaId, label: "Software Engineer", sublabel: "Autonomous full-stack coding & testing" },
  { value: "offensive-operator" as AgentPersonaId, label: "Security Operator", sublabel: "Structured analysis & tool chaining" },
  { value: "code-auditor" as AgentPersonaId, label: "Code Auditor", sublabel: "Reachability & source→sink traces" },
  { value: "protocol-auditor" as AgentPersonaId, label: "Web3 & Smart Contract", sublabel: "EVM/Solana/Move invariants, CPI & rounding" },
  { value: "exploit-poc" as AgentPersonaId, label: "Verification Dev", sublabel: "Minimal reproducible PoC & unit tests" },
  { value: "appsec-patcher" as AgentPersonaId, label: "AppSec Patcher", sublabel: "Safe minimal diffs & regression tests" },
];

const POLICY_COMPACT_OPTIONS = [
  {
    value: "full-auto-lab" as ExecutionPolicy,
    label: "Auto",
    sublabel: "Always allow all tools without prompts",
  },
  {
    value: "auto-in-scope" as ExecutionPolicy,
    label: "Semi",
    sublabel: "Auto read, edit, and HTTP; ask before shell, delete, and MCP",
  },
  {
    value: "ask" as ExecutionPolicy,
    label: "Ask",
    sublabel: "Require approval before every tool",
  },
];

const INLINE_SHOT_CACHE = new Map<string, string>();

const InlineScreenshotThumb: React.FC<{
  workspaceRoot: string;
  toolCallId: string;
  filePath: string;
  onOpen: () => void;
}> = ({ workspaceRoot, toolCallId, filePath, onOpen }) => {
  const cacheKey = `${workspaceRoot}\u0000${toolCallId}\u0000${filePath}`;
  const [src, setSrc] = useState<string | null>(() => INLINE_SHOT_CACHE.get(cacheKey) ?? null);
  useEffect(() => {
    let cancelled = false;
    if (INLINE_SHOT_CACHE.has(cacheKey)) {
      setSrc(INLINE_SHOT_CACHE.get(cacheKey) ?? null);
      return;
    }
    if (!workspaceRoot) return;
    ipc
      .readWorkspaceImageDataUrl(workspaceRoot, filePath)
      .then((url) => {
        if (cancelled) return;
        if (INLINE_SHOT_CACHE.size >= 32) {
          const oldest = INLINE_SHOT_CACHE.keys().next().value;
          if (oldest !== undefined) INLINE_SHOT_CACHE.delete(oldest);
        }
        INLINE_SHOT_CACHE.set(cacheKey, url);
        setSrc(url);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [cacheKey, filePath, workspaceRoot]);

  if (!src) return null;
  const label = pathBasename(filePath);
  return (
    <button
      type="button"
      className="tool-shot-thumb"
      title={`Preview screenshot ${label}`}
      aria-label={`Preview screenshot ${label}`}
      onClick={onOpen}
    >
      <img src={src} alt={label} loading="lazy" />
      <span
        className="mono"
        style={{
          fontSize: "var(--fs-2xs)",
          color: "var(--ink-muted)",
          overflow: "hidden",
          textOverflow: "ellipsis",
          whiteSpace: "nowrap",
        }}
      >
        {label}
      </span>
    </button>
  );
};

const LiveElapsedTimer: React.FC<{ runKey: string; startedAtMs?: number }> = React.memo(
  ({ runKey, startedAtMs }) => {
    const computeElapsed = () =>
      typeof startedAtMs === "number" && startedAtMs > 0 ? Math.max(0, Date.now() - startedAtMs) : 0;
    const [elapsedMs, setElapsedMs] = useState(computeElapsed);
    useEffect(() => {
      const origin = typeof startedAtMs === "number" && startedAtMs > 0 ? startedAtMs : Date.now();
      setElapsedMs(Math.max(0, Date.now() - origin));
      const id = window.setInterval(() => {
        setElapsedMs(Math.max(0, Date.now() - origin));
      }, 250);
      return () => window.clearInterval(id);
    }, [runKey, startedAtMs]);
    return (
      <span className="mono" title="Elapsed turn time" style={{ color: "var(--ink-muted)", flexShrink: 0 }}>
        {formatElapsedMs(elapsedMs)}
      </span>
    );
  }
);

const LiveReasoningLabel: React.FC<{
  streaming?: boolean;
  startedAtMs?: number;
  durationSec?: number;
}> = ({ streaming, startedAtMs, durationSec }) => {
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    if (!streaming) return;
    const id = setInterval(() => setNowMs(Date.now()), 250);
    return () => clearInterval(id);
  }, [streaming]);

  if (streaming) {
    const elapsed =
      typeof startedAtMs === "number"
        ? Math.max(0.1, Math.round(Math.max(0, nowMs - startedAtMs) / 100) / 10)
        : null;
    return <span>{elapsed !== null ? `Thinking ${elapsed.toFixed(1)}s` : "Thinking…"}</span>;
  }
  if (typeof durationSec === "number" && durationSec > 0) {
    return <span>Thought for {durationSec.toFixed(1)}s</span>;
  }
  return <span>Thought</span>;
};

function renderToolCategoryIcon(cat: ToolCategory, running: boolean): React.ReactNode {
  if (running) {
    return <span className="streaming-dot" aria-hidden="true" style={{ width: 6, height: 6, flexShrink: 0 }} />;
  }
  const props = { size: 11, "aria-hidden": true as const, style: { flexShrink: 0, opacity: 0.78 } };
  switch (cat) {
    case "read":
      return <FileCode {...props} />;
    case "search":
      return <Search {...props} />;
    case "edit":
      return <FileDiff {...props} color="var(--accent-gold)" />;
    case "shell":
      return <Terminal {...props} />;
    case "browser":
      return <Camera {...props} />;
    case "http":
      return <Globe {...props} />;
    case "security":
    case "web3":
      return <Shield {...props} />;
    case "swarm":
      return <GitFork {...props} />;
    case "mcp":
      return <Plug {...props} />;
    default:
      return <ListChecks {...props} />;
  }
}

// Cross-mode session memory so switching IDE ⇄ Pure Harness (or hiding/showing AgentDock)
// preserves per-thread unsent drafts, scroll reading positions, active edits, and thread search.
const DOCK_SESSION_MEMORY: {
  workspaceRoot: string;
  draftsByThread: Record<string, string>;
  scrollByThread: Record<string, { ratio: number; scrollTop?: number; nearBottom: boolean }>;
  editingByThread: Record<string, { msgId: string; draft: string }>;
  searchByThread: Record<string, { open: boolean; query: string }>;
  todoPlanOpen: boolean;
} = {
  workspaceRoot: "",
  draftsByThread: {},
  scrollByThread: {},
  editingByThread: {},
  searchByThread: {},
  todoPlanOpen: false,
};

const SLASH_COMMANDS = [
  {
    cmd: "/autonomous-build",
    label: "Autonomous Feature & Test Loop",
    prompt: "Create a structured step-by-step implementation & test checklist via agent_todo_plan, record durable architectural conventions in agent_memory, implement the requested changes cleanly, and run build/test verification autonomously until every checklist item passes.",
  },
  {
    cmd: "/smart-contract-audit",
    label: "Multi-Chain Smart Contract & Economic Audit",
    prompt: "Run web3_detect_stack and web3_security_scan to map all smart-contract entrypoints, account/signer/CPI checks, zero-copy layouts, oracle staleness/confidence guards, integer narrowing casts, and fixed-point rounding directions. Track each subsystem in agent_todo_plan, verify precision boundaries with web3_crypto_toolkit, scaffold executable verification tests with web3_invariant_scaffold, and record confirmed issues via engagement_upsert_finding.",
  },
  {
    cmd: "/invariant-campaign",
    label: "Stateful Invariant & Formal Proof Campaign",
    prompt: "Identify core conservation, solvency, margin/liquidation monotonicity, and rounding-symmetry invariants in this codebase. Use web3_invariant_scaffold to design stateful handler/property tests (Foundry StdInvariant, Rust Proptest, or Kani proofs), write and execute the test suite, and report any counterexamples with exact reproduction traces.",
  },
  {
    cmd: "/audit",
    label: "Workspace Auth & Sink Audit",
    prompt: "Audit the active workspace for authentication bypass, injection sinks, and missing authorization checks. Cite exact files and line numbers.",
  },
  {
    cmd: "/diff-scan",
    label: "Read-Only Git Diff Scan",
    prompt: "Inspect git_status and review modified workspace files for security regressions, exposed secrets, or broken access controls.",
  },
  {
    cmd: "/sbom",
    label: "Supply-Chain Dependency & SBOM Audit",
    prompt: "Run workspace_sbom and run_sast_scan to audit the active workspace's dependency manifests (npm, Cargo, PyPI, Go) for wildcard versions, unpinned Git dependencies, cleartext URLs, and risky lifecycle scripts. Cite exact manifest paths, line numbers, PURLs, and concrete pinning fixes.",
  },
  {
    cmd: "/swarm",
    label: "Launch Planner → Workers Objective",
    prompt: "__SWITCH_SWARM__",
  },
  {
    cmd: "/repeater",
    label: "Open HTTP Repeater & Decoder",
    prompt: "__OPEN_REPEATER__",
  },
  {
    cmd: "/scope",
    label: "Verify Active RoE Scope Rules",
    prompt: "Check active Rules of Engagement scope rules and summarize authorized targets vs deny exclusions.",
  },
  {
    cmd: "/compact",
    label: "Compact Thread History via Active API Model",
    prompt: "__COMPACT_THREAD__",
  },
  {
    cmd: "/new",
    label: "Start Fresh Agent Thread",
    prompt: "__NEW_THREAD__",
  },
  {
    cmd: "/clear",
    label: "Start Fresh Agent Session",
    prompt: "__NEW_THREAD__",
  },
  {
    cmd: "/model",
    label: "Switch Active Model (/model <slug>)",
    prompt: "__PARAM_MODEL__",
  },
  {
    cmd: "/mode",
    label: "Switch Orchestration Mode (/mode direct | planner-workers)",
    prompt: "__PARAM_MODE__",
  },
  {
    cmd: "/policy",
    label: "Switch Execution Policy (/policy ask | auto-in-scope | full-auto-lab)",
    prompt: "__PARAM_POLICY__",
  },
  {
    cmd: "/diff",
    label: "Open Latest Checkpoint or Git Diff",
    prompt: "__OPEN_DIFF__",
  },
  {
    cmd: "/undo",
    label: "Revert Latest File Checkpoint",
    prompt: "__UNDO_CHECKPOINT__",
  },
  {
    cmd: "/stop",
    label: "Stop Active Agent Run",
    prompt: "__STOP_RUN__",
  },
  {
    cmd: "/help",
    label: "Show Available Slash Commands",
    prompt: "__SHOW_HELP__",
  },
];

export const AgentDock: React.FC<{
  harnessCenterStage?: boolean;
  harnessHeaderLeading?: React.ReactNode;
  harnessHeaderTrailing?: React.ReactNode;
}> = ({
  harnessCenterStage = false,
  harnessHeaderLeading,
  harnessHeaderTrailing,
}) => {
  const {
    threads,
    activeThreadId,
    attachedChips,
    rightWidth,
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    openTabs,
    activeTabId,
    activeEditorSelection,
    httpRecords,
    findings,
    bgProcesses,
    terminalSnapshots,
    checkpoints,
    explorerRefreshNonce,
    activeRunId,
    activeRunIdsByThread,
    runStartedAtByThread,
    mcpServers,
    refreshMcpServers,
    providerKeyStatuses,
    turnCheckpointsByThread,
    resumeTurnFromCheckpoint,
    dismissTurnCheckpoint,
    setShellMode,
    setBottomOpen,
    queuedPromptsByThread,
    queuedPromptItemsByThread,
    compactingThreadId,
    compactingThreads,
    setQueuedPrompt,
    enqueueThreadPrompt,
    removeQueuedThreadPrompt,
    clearQueuedPrompt,
    remoteModelsByProvider,
    syncingProviders,
    providerSyncErrorsByProvider,
    syncProviderModels,
    addScopeRule,
    settings,
    createNewThread,
    forkThreadAtMessage,
    editAndResendMessage,
    regenerateLastTurn,
    compactActiveThread,
    renameThread,
    togglePinThread,
    cloneThreadConfig,
    deleteThread,
    swarmSessions,
    setActiveThread,
    setActiveView,
    setActiveBottomTab,
    shellMode,
    harnessPeekOpen,
    focusHarnessInspectorTab,
    setCommandPaletteOpen,
    updateActiveAgentConfig,
    updateActiveAgentTools,
    attachContextChip,
    attachStreamContextChip,
    removeContextChip,
    sendUserMessage,
    stopActiveRun,
    stopAllActiveSwarms,
    steerActiveAgentRun,
    resolveToolApproval,
    approveAndEnableFullAuto,
    setExecutionPolicyEverywhere,
    openCheckpointDiff,
    openDiffTab,
    revertCheckpointById,
    reapplyCheckpointById,
    revertCheckpointsBatchLifo,
    revertingCheckpoints,
    openFileAtLine,
    openWorkspaceFileRef,
    loadIntoRepeater,
    openSpecialTab,
    openSettingsAtSection,
    requestEditorInsert,
    requestTerminalPaste,
    updateThreadAgentConfig,
    toggleThreadTodoItem,
    addThreadTodoItem,
    removeThreadTodoItem,
    clearCompletedThreadTodos,
    composerDraftSeed,
    clearComposerDraftSeed,
    agentActivity,
    lyberAccountStatus,
    signingInLyber,
    reopeningLyber,
    signInWithLyberAccount,
    reopenLyberSignInAccount,
    cancelLyberSignInAccount,
    connectDetectedLocalLyberKey,
    expandedTimelineKeys,
    toggleTimelineExpanded,
    setTimelineExpanded,
    scrollToToolCallRequest,
    clearScrollToToolCallRequest,
    updateSettings,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      threads: s.threads,
      activeThreadId: s.activeThreadId,
      attachedChips: s.attachedChips,
      rightWidth: s.rightWidth,
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      openTabs: s.openTabs,
      activeTabId: s.activeTabId,
      activeEditorSelection: s.activeEditorSelection,
      httpRecords: s.httpRecords,
      findings: s.findings,
      bgProcesses: s.bgProcesses,
      terminalSnapshots: s.terminalSnapshots,
      checkpoints: s.checkpoints,
      explorerRefreshNonce: s.explorerRefreshNonce,
      activeRunId: s.activeRunId,
      activeRunIdsByThread: s.activeRunIdsByThread,
      runStartedAtByThread: s.runStartedAtByThread,
      mcpServers: s.mcpServers,
      refreshMcpServers: s.refreshMcpServers,
      providerKeyStatuses: s.providerKeyStatuses,
      turnCheckpointsByThread: s.turnCheckpointsByThread,
      resumeTurnFromCheckpoint: s.resumeTurnFromCheckpoint,
      dismissTurnCheckpoint: s.dismissTurnCheckpoint,
      setShellMode: s.setShellMode,
      setBottomOpen: s.setBottomOpen,
      queuedPromptsByThread: s.queuedPromptsByThread,
      queuedPromptItemsByThread: s.queuedPromptItemsByThread,
      compactingThreadId: s.compactingThreadId,
      compactingThreads: s.compactingThreads,
      setQueuedPrompt: s.setQueuedPrompt,
      enqueueThreadPrompt: s.enqueueThreadPrompt,
      removeQueuedThreadPrompt: s.removeQueuedThreadPrompt,
      clearQueuedPrompt: s.clearQueuedPrompt,
      remoteModelsByProvider: s.remoteModelsByProvider,
      syncingProviders: s.syncingProviders,
      providerSyncErrorsByProvider: s.providerSyncErrorsByProvider,
      syncProviderModels: s.syncProviderModels,
      addScopeRule: s.addScopeRule,
      settings: s.settings,
      createNewThread: s.createNewThread,
      forkThreadAtMessage: s.forkThreadAtMessage,
      editAndResendMessage: s.editAndResendMessage,
      regenerateLastTurn: s.regenerateLastTurn,
      compactActiveThread: s.compactActiveThread,
      renameThread: s.renameThread,
      togglePinThread: s.togglePinThread,
      cloneThreadConfig: s.cloneThreadConfig,
      deleteThread: s.deleteThread,
      swarmSessions: s.swarmSessions,
      setActiveThread: s.setActiveThread,
      setActiveView: s.setActiveView,
      setActiveBottomTab: s.setActiveBottomTab,
      shellMode: s.shellMode,
      harnessPeekOpen: s.harnessPeekOpen,
      focusHarnessInspectorTab: s.focusHarnessInspectorTab,
      setCommandPaletteOpen: s.setCommandPaletteOpen,
      updateActiveAgentConfig: s.updateActiveAgentConfig,
      updateActiveAgentTools: s.updateActiveAgentTools,
      attachContextChip: s.attachContextChip,
      attachStreamContextChip: s.attachStreamContextChip,
      removeContextChip: s.removeContextChip,
      sendUserMessage: s.sendUserMessage,
      stopActiveRun: s.stopActiveRun,
      stopAllActiveSwarms: s.stopAllActiveSwarms,
      steerActiveAgentRun: s.steerActiveAgentRun,
      resolveToolApproval: s.resolveToolApproval,
      approveAndEnableFullAuto: s.approveAndEnableFullAuto,
      setExecutionPolicyEverywhere: s.setExecutionPolicyEverywhere,
      openCheckpointDiff: s.openCheckpointDiff,
      openDiffTab: s.openDiffTab,
      revertCheckpointById: s.revertCheckpointById,
      reapplyCheckpointById: s.reapplyCheckpointById,
      revertCheckpointsBatchLifo: s.revertCheckpointsBatchLifo,
      revertingCheckpoints: s.revertingCheckpoints,
      openFileAtLine: s.openFileAtLine,
      openWorkspaceFileRef: s.openWorkspaceFileRef,
      loadIntoRepeater: s.loadIntoRepeater,
      openSpecialTab: s.openSpecialTab,
      openSettingsAtSection: s.openSettingsAtSection,
      requestEditorInsert: s.requestEditorInsert,
      requestTerminalPaste: s.requestTerminalPaste,
      updateThreadAgentConfig: s.updateThreadAgentConfig,
      toggleThreadTodoItem: s.toggleThreadTodoItem,
      addThreadTodoItem: s.addThreadTodoItem,
      removeThreadTodoItem: s.removeThreadTodoItem,
      clearCompletedThreadTodos: s.clearCompletedThreadTodos,
      composerDraftSeed: s.composerDraftSeed,
      clearComposerDraftSeed: s.clearComposerDraftSeed,
      agentActivity: s.agentActivity,
      lyberAccountStatus: s.lyberAccountStatus,
      signingInLyber: s.signingInLyber,
      reopeningLyber: s.reopeningLyber,
      signInWithLyberAccount: s.signInWithLyberAccount,
      reopenLyberSignInAccount: s.reopenLyberSignInAccount,
      cancelLyberSignInAccount: s.cancelLyberSignInAccount,
      connectDetectedLocalLyberKey: s.connectDetectedLocalLyberKey,
      expandedTimelineKeys: s.expandedTimelineKeys,
      toggleTimelineExpanded: s.toggleTimelineExpanded,
      setTimelineExpanded: s.setTimelineExpanded,
      scrollToToolCallRequest: s.scrollToToolCallRequest,
      clearScrollToToolCallRequest: s.clearScrollToToolCallRequest,
      updateSettings: s.updateSettings,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const { t: tI18n } = useI18n();
  const [configOpen, setConfigOpen] = useState(false);
  const [advancedConfigOpen, setAdvancedConfigOpen] = useState(false);
  const [steeringBusy, setSteeringBusy] = useState(false);
  const steeringBusyRef = useRef(false);
  const [ctxBreakdownOpen, setCtxBreakdownOpen] = useState(false);
  const [turnOutlineOpen, setTurnOutlineOpen] = useState(false);
  const [highlightedMsgId, setHighlightedMsgId] = useState<string | null>(null);
  const highlightTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const scrollRafRef = useRef<number | null>(null);
  const [contextMenuOpen, setContextMenuOpen] = useState(false);
  const [editingCustomModel, setEditingCustomModel] = useState(false);
  const [renamingThread, setRenamingThread] = useState(false);
  const [threadTitleDraft, setThreadTitleDraft] = useState("");
  const cancelRenameRef = useRef(false);
  const [threadMenuPos, setThreadMenuPos] = useState<{ x: number; y: number } | null>(null);
  const threadMenuBtnRef = useRef<HTMLButtonElement>(null);
  const [slashIdx, setSlashIdx] = useState(0);
  const [slashDismissed, setSlashDismissed] = useState(false);
  const [composerCursor, setComposerCursor] = useState(0);
  const [mentionIdx, setMentionIdx] = useState(0);
  const [mentionDismissed, setMentionDismissed] = useState(false);
  const [workspaceFilesCache, setWorkspaceFilesCache] = useState<string[]>([]);
  const workspaceFilesLoadedRef = useRef<{ root: string; nonce: number } | null>(null);

  const [changedFilesOpen, setChangedFilesOpen] = useState(false);
  const [todoPlanOpen, setTodoPlanOpenState] = useState(() => DOCK_SESSION_MEMORY.todoPlanOpen);
  const setTodoPlanOpen = (next: boolean | ((prev: boolean) => boolean)) => {
    setTodoPlanOpenState((prev) => {
      const val = typeof next === "function" ? next(prev) : next;
      DOCK_SESSION_MEMORY.todoPlanOpen = val;
      return val;
    });
  };
  const [addingTodoStep, setAddingTodoStep] = useState(false);
  const [newTodoDraft, setNewTodoDraft] = useState("");
  const addTodoStepBtnRef = useRef<HTMLButtonElement>(null);
  const [dockExtraCtx, setDockExtraCtx] = useState<{
    x: number;
    y: number;
    items: ContextMenuItem[];
    label: string;
  } | null>(null);
  const [pendingRevertKey, setPendingRevertKey] = useState<string | null>(null);
  const [revertingTurnMsgId, setRevertingTurnMsgId] = useState<string | null>(null);
  const revertingTurnRef = useRef(false);
  const [turnChangesExpanded, setTurnChangesExpanded] = useState<Record<string, boolean>>({});
  const revertChkBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const turnChangesToggleBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const turnChangesCacheRef = useRef<
    Map<
      string,
      {
        toolCalls: readonly ToolCallCard[];
        cpSig: string;
        workspaceRoot: string;
        mountedSig: string;
        threadId: string;
        summary: TurnFileChangesSummary;
      }
    >
  >(new Map());
  const programmaticScrollTargetRef = useRef<number | null>(null);
  const programmaticScrollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const userScrolledUpRef = useRef(false);
  const suppressScrollRef = useRef(false);
  const renderedThreadIdRef = useRef(activeThreadId);
  const lastScrollTopRef = useRef(0);
  const [composerDragOver, setComposerDragOver] = useState(false);
  const activeThreadForInit = threads.find((t) => t.id === activeThreadId) ?? threads[0];
  const [composerText, setComposerText] = useState(
    () => (activeThreadForInit ? DOCK_SESSION_MEMORY.draftsByThread[activeThreadForInit.id] ?? "" : "")
  );
  const draftsByThreadRef = { current: DOCK_SESSION_MEMORY.draftsByThread };
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const seedFocusTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [editingMsgId, setEditingMsgId] = useState<string | null>(
    () => (activeThreadForInit ? DOCK_SESSION_MEMORY.editingByThread[activeThreadForInit.id]?.msgId ?? null : null)
  );
  const [editingMsgDraft, setEditingMsgDraft] = useState(
    () => (activeThreadForInit ? DOCK_SESSION_MEMORY.editingByThread[activeThreadForInit.id]?.draft ?? "" : "")
  );
  const editMsgBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [threadSearchOpen, setThreadSearchOpen] = useState(
    () => (activeThreadForInit ? Boolean(DOCK_SESSION_MEMORY.searchByThread[activeThreadForInit.id]?.open) : false)
  );
  const [threadSearchQuery, setThreadSearchQuery] = useState(
    () => (activeThreadForInit ? DOCK_SESSION_MEMORY.searchByThread[activeThreadForInit.id]?.query ?? "" : "")
  );
  const approvingFullAutoIdsRef = useRef<Set<string>>(new Set());
  const [approvingFullAutoIds, setApprovingFullAutoIds] = useState<Record<string, boolean>>({});
  const [threadMatchIdx, setThreadMatchIdx] = useState(0);
  const [showJumpLatest, setShowJumpLatest] = useState(false);
  const [exportingThread, setExportingThread] = useState<null | "md" | "json">(null);
  const exportingThreadRef = useRef(false);
  const [compareThreadOpen, setCompareThreadOpen] = useState(false);
  const [compareTargetId, setCompareTargetId] = useState<string>("");
  const compareDiffBtnRef = useRef<HTMLButtonElement>(null);
  const mountedRef = useRef(true);

  const streamScrollRef = useRef<HTMLDivElement>(null);
  const isNearBottomRef = useRef(true);
  const streamEndRef = useRef<HTMLDivElement>(null);
  const configPopoverRef = useRef<HTMLDivElement>(null);
  const configTriggerRef = useRef<HTMLButtonElement>(null);
  const footerConfigTriggerRef = useRef<HTMLButtonElement>(null);
  const configReturnTriggerRef = useRef<HTMLButtonElement | null>(null);
  const configCloseBtnRef = useRef<HTMLButtonElement>(null);
  const syncModelsBtnRef = useRef<HTMLButtonElement>(null);
  const discoverModelsBtnRef = useRef<HTMLButtonElement>(null);
  const wasSyncingProviderRef = useRef(false);
  const focusRafRef = useRef<number | null>(null);
  const customModelToggleRef = useRef<HTMLButtonElement>(null);
  const customModelInputRef = useRef<HTMLInputElement>(null);
  const advancedToggleBtnRef = useRef<HTMLButtonElement>(null);
  const tempSliderRef = useRef<HTMLInputElement>(null);
  const topPSliderRef = useRef<HTMLInputElement>(null);
  const contextPopoverRef = useRef<HTMLDivElement>(null);
  const contextTriggerRef = useRef<HTMLButtonElement>(null);
  const contextCloseBtnRef = useRef<HTMLButtonElement>(null);
  const lastCtxMenuItemRef = useRef<HTMLButtonElement | null>(null);
  const ctxBreakdownPopoverRef = useRef<HTMLDivElement>(null);
  const ctxBreakdownTriggerRef = useRef<HTMLButtonElement>(null);
  const ctxBreakdownCloseBtnRef = useRef<HTMLButtonElement>(null);
  const turnOutlinePopoverRef = useRef<HTMLDivElement>(null);
  const turnOutlineCloseBtnRef = useRef<HTMLButtonElement>(null);
  const tuneToolsBtnRef = useRef<HTMLButtonElement>(null);
  const threadSearchInputRef = useRef<HTMLInputElement>(null);
  const msgRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const composerRef = useRef<HTMLTextAreaElement>(null);
  const parentBreadcrumbBtnRef = useRef<HTMLButtonElement>(null);

  const activeThread = threads.find((t) => t.id === activeThreadId) ?? threads[0];

  // Clear transient dock editors, inline search, and context menus when switching threads or workspaces
  useEffect(() => {
    setRenamingThread(false);
    setThreadTitleDraft("");
    setDockExtraCtx(null);
    setAddingTodoStep(false);
    setNewTodoDraft("");
    setThreadSearchOpen(false);
    setThreadSearchQuery("");
  }, [workspaceRoot, activeThreadId]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (seedFocusTimerRef.current) {
        clearTimeout(seedFocusTimerRef.current);
        seedFocusTimerRef.current = null;
      }
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!scrollToToolCallRequest) return;
    const { toolCallId } = scrollToToolCallRequest;
    setTimelineExpanded(`tc:${toolCallId}`, true);
    // Also expand any read-only group containing this toolCallId so it becomes visible before scrolling
    for (const m of activeThread?.messages ?? []) {
      const blocks = resolveMessageTimeline(m);
      const tcMap = new Map((m.toolCalls ?? []).map((c) => [c.id, c]));
      let idx = 0;
      while (idx < blocks.length) {
        const start = idx;
        while (idx < blocks.length && blocks[idx].kind === "tool") {
          const tb = blocks[idx];
          const tc = tb.kind === "tool" ? tcMap.get(tb.toolCallId) : undefined;
          if (!tc || !isGroupableReadTool(tc)) break;
          idx += 1;
        }
        if (idx - start >= 2) {
          for (let j = start; j < idx; j += 1) {
            const b = blocks[j];
            if (b.kind === "tool" && b.toolCallId === toolCallId) {
              setTimelineExpanded(`${m.id}:rg:${start}`, true);
            }
          }
        } else if (idx === start) {
          idx += 1;
        }
      }
    }
    const raf = requestAnimationFrame(() => {
      const container = streamScrollRef.current;
      const el = container?.querySelector(`[data-tool-id="${CSS.escape(toolCallId)}"]`);
      if (el instanceof HTMLElement) {
        const reduced =
          settings.reducedMotion ||
          (typeof window !== "undefined" &&
            window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches);
        el.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "center" });
        const trigger = el.querySelector<HTMLElement>(".tool-trace-trigger");
        trigger?.focus({ preventScroll: true });
      }
      clearScrollToToolCallRequest();
    });
    return () => cancelAnimationFrame(raf);
  }, [activeThread, clearScrollToToolCallRequest, scrollToToolCallRequest, setTimelineExpanded, settings.reducedMotion]);

  useEffect(() => {
    if (!composerDraftSeed) return;
    const targetTid = composerDraftSeed.threadId || activeThreadId;
    const seededText = composerDraftSeed.text;
    draftsByThreadRef.current[targetTid] = seededText;
    if (targetTid === activeThreadId) {
      setComposerText(seededText);
      const zoomScale = (settings.uiZoom ?? 100) / 100;
      const minH = Math.round(48 * zoomScale);
      const maxH = Math.round(150 * zoomScale);
      if (seedFocusTimerRef.current) clearTimeout(seedFocusTimerRef.current);
      seedFocusTimerRef.current = setTimeout(() => {
        seedFocusTimerRef.current = null;
        if (!mountedRef.current) return;
        const ta = composerRef.current;
        if (!ta || !document.contains(ta) || ta.disabled || ta.getClientRects().length === 0) return;
        ta.style.height = "auto";
        if (seededText) {
          ta.style.height = `${Math.min(maxH, Math.max(minH, ta.scrollHeight))}px`;
        }
        ta.focus();
        const len = seededText.length;
        ta.setSelectionRange(len, len);
      }, 20);
    }
    clearComposerDraftSeed();
  }, [composerDraftSeed, activeThreadId, settings.uiZoom, clearComposerDraftSeed]);

  useEffect(() => {
    if (!configOpen && !ctxBreakdownOpen) return;
    void refreshMcpServers();
  }, [configOpen, ctxBreakdownOpen, refreshMcpServers]);
  const cfg = activeThread.config;
  const [confirmDeleteThread, setConfirmDeleteThread] = useState(false);
  const [denyFeedbackApprovalId, setDenyFeedbackApprovalId] = useState<string | null>(null);
  const [denyFeedbackText, setDenyFeedbackText] = useState("");
  const [maxTokensDraft, setMaxTokensDraft] = useState<string>(() =>
    cfg.maxTokens === null || cfg.maxTokens === undefined ? "" : String(cfg.maxTokens)
  );
  const [maxRoundsDraft, setMaxRoundsDraft] = useState<string>(() => String(cfg.maxToolRounds));
  const [thinkBudgetDraft, setThinkBudgetDraft] = useState<string>(() =>
    cfg.thinkingTokenBudget === null || cfg.thinkingTokenBudget === undefined ? "" : String(cfg.thinkingTokenBudget)
  );
  const [topKDraft, setTopKDraft] = useState<string>(() =>
    cfg.topK === null || cfg.topK === undefined ? "" : String(cfg.topK)
  );
  const [loadedToolOutputs, setLoadedToolOutputs] = useState<Record<string, string>>({});
  const [loadingToolOutputId, setLoadingToolOutputId] = useState<string | null>(null);
  const [replyingExchangeId, setReplyingExchangeId] = useState<string | null>(null);
  const [replyExchangeDraft, setReplyExchangeDraft] = useState("");
  const [sendingExchangeReply, setSendingExchangeReply] = useState(false);
  const pendingDenyThreadRef = useRef<{ threadId: string; approvalId: string } | null>(null);

  const loadFullToolOutput = async (toolCallId: string): Promise<string | null> => {
    if (loadedToolOutputs[toolCallId] !== undefined) return loadedToolOutputs[toolCallId];
    if (!isTauriRuntime()) return null;
    setLoadingToolOutputId(toolCallId);
    try {
      const full = await ipc.getToolCallOutput(toolCallId);
      if (!mountedRef.current) return null;
      if (full !== null) {
        setLoadedToolOutputs((prev) => ({ ...prev, [toolCallId]: full }));
        return full;
      }
      pushToast("info", "Full output is no longer in live session memory");
      return null;
    } catch {
      return null;
    } finally {
      if (mountedRef.current) {
        setLoadingToolOutputId((cur) => (cur === toolCallId ? null : cur));
      }
    }
  };

  useEffect(() => {
    setConfirmDeleteThread(false);
    setCompareThreadOpen(false);
    setReplyingExchangeId(null);
    setReplyExchangeDraft("");
    const pendingDeny = pendingDenyThreadRef.current;
    if (pendingDeny && pendingDeny.threadId === activeThread.id) {
      pendingDenyThreadRef.current = null;
      setDenyFeedbackApprovalId(pendingDeny.approvalId);
      setDenyFeedbackText("");
    } else {
      setDenyFeedbackApprovalId(null);
      setDenyFeedbackText("");
    }
  }, [activeThread.id]);
  useEffect(() => {
    setMaxTokensDraft(cfg.maxTokens === null || cfg.maxTokens === undefined ? "" : String(cfg.maxTokens));
  }, [activeThread.id, cfg.maxTokens, configOpen]);
  useEffect(() => {
    setMaxRoundsDraft(String(cfg.maxToolRounds));
  }, [activeThread.id, cfg.maxToolRounds, configOpen]);
  useEffect(() => {
    setThinkBudgetDraft(
      cfg.thinkingTokenBudget === null || cfg.thinkingTokenBudget === undefined
        ? ""
        : String(cfg.thinkingTokenBudget)
    );
  }, [activeThread.id, cfg.thinkingTokenBudget, configOpen]);
  useEffect(() => {
    setTopKDraft(cfg.topK === null || cfg.topK === undefined ? "" : String(cfg.topK));
  }, [activeThread.id, cfg.topK, configOpen]);
  const chatKwargsError = React.useMemo(() => {
    const raw = cfg.chatTemplateKwargsJson.trim();
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return "Must be a JSON object, e.g. {\"thinking\": false}";
      }
      return null;
    } catch {
      return "Invalid JSON syntax";
    }
  }, [cfg.chatTemplateKwargsJson]);
  const providerPreset = PROVIDER_PRESETS.find((p) => p.id === cfg.provider) ?? PROVIDER_PRESETS[0];
  const effectiveModel = cfg.customModelOverride.trim() || cfg.modelId;
  const isSyncingProvider = !!syncingProviders[cfg.provider];
  const displayModel = effectiveModel || (isSyncingProvider ? "discovering…" : "auto-discover");
  const rightOpen = useWorkbenchStore((s) => s.rightOpen);
  // Live discovered READY models (from GET /models or /api/tags) — hoisted above context breakdown so meter stays live
  const liveModels = (remoteModelsByProvider[cfg.provider] ?? []).filter((m) => m.ready);
  const liveModelMeta = liveModels.find((m) => m.id === effectiveModel);
  const effectiveMaxContextTokens = liveModelMeta?.contextLength || activeThread.maxContextTokens || 131072;
  const effectiveMaxOutputTokens = liveModelMeta?.maxOutputTokens || activeThread.maxOutputTokens;
  const effectiveDefaultOutputTokens = liveModelMeta?.defaultOutputTokens ?? null;
  const liveCtxBreakdown = React.useMemo(
    () =>
      computePromptContextBreakdown({
        messages: activeThread.messages,
        reportedContextTokens: activeThread.contextTokens,
        maxContextTokens: effectiveMaxContextTokens,
        requestedMaxTokens: cfg.maxTokens,
        modelMaxOutputTokens: effectiveMaxOutputTokens,
        modelDefaultOutputTokens: effectiveDefaultOutputTokens,
        enabledTools: cfg.enabledTools,
        activeMcpCount:
          mcpServers.length > 0
            ? mcpServers.filter((s) => cfg.activeMcpServers.includes(s.id)).length
            : cfg.activeMcpServers.length,
        attachedChips,
        preferReportedWhenLower: Boolean(activeThread.lastCompactionNotice),
      }),
    [
      activeThread.messages,
      activeThread.contextTokens,
      effectiveMaxContextTokens,
      effectiveMaxOutputTokens,
      effectiveDefaultOutputTokens,
      activeThread.lastCompactionNotice,
      cfg.maxTokens,
      cfg.enabledTools,
      cfg.activeMcpServers,
      mcpServers,
      attachedChips,
    ]
  );
  const effectiveDisplayTokens =
    activeThread.contextTokens > 0
      ? activeThread.contextTokens + liveCtxBreakdown.attachedChipsTokens
      : liveCtxBreakdown.totalEstimatedInputTokens;
  const isPreRunEstimate = activeThread.contextTokens === 0 && effectiveDisplayTokens > 0;
  const ctxHealth = computeContextHealth(
    effectiveDisplayTokens,
    effectiveMaxContextTokens,
    cfg.autoCompactThresholdPct
  );
  const pctUsed = ctxHealth.pct;
  const ctxBreakdown = ctxBreakdownOpen ? liveCtxBreakdown : null;

  const lightweightTurnCount = React.useMemo(() => {
    let count = 0;
    let pendingUser = false;
    for (const m of activeThread.messages) {
      if (m.role === "user") {
        count += 1;
        pendingUser = true;
      } else if (m.role === "assistant") {
        if (pendingUser) {
          pendingUser = false;
        } else {
          count += 1;
        }
      }
    }
    return count;
  }, [activeThread.messages]);

  const turnOutline = React.useMemo(
    () =>
      turnOutlineOpen
        ? buildThreadTurnOutline(activeThread.messages, Boolean(activeRunIdsByThread[activeThread.id]))
        : null,
    [turnOutlineOpen, activeThread.messages, activeRunIdsByThread, activeThread.id]
  );
  const effectiveTurnCount = turnOutline ? turnOutline.turns.length : lightweightTurnCount;

  const trimmedThreadSearch = threadSearchQuery.trim().toLowerCase();
  const matchedMessageIds = React.useMemo(() => {
    if (!threadSearchOpen || !trimmedThreadSearch) return [] as string[];
    return activeThread.messages
      .filter((m) => {
        if (m.content.toLowerCase().includes(trimmedThreadSearch)) return true;
        if (m.reasoningTrace?.toLowerCase().includes(trimmedThreadSearch)) return true;
        if (
          m.toolCalls?.some(
            (tc) =>
              tc.toolName.toLowerCase().includes(trimmedThreadSearch) ||
              tc.summary.toLowerCase().includes(trimmedThreadSearch) ||
              (tc.outputPreview ?? "").toLowerCase().includes(trimmedThreadSearch)
          )
        ) {
          return true;
        }
        if (
          m.timeline?.some(
            (blk) =>
              blk.kind === "exchange" &&
              (blk.title.toLowerCase().includes(trimmedThreadSearch) ||
                blk.content.toLowerCase().includes(trimmedThreadSearch) ||
                blk.peerLabel.toLowerCase().includes(trimmedThreadSearch) ||
                blk.topic.toLowerCase().includes(trimmedThreadSearch))
          )
        ) {
          return true;
        }
        return false;
      })
      .map((m) => m.id);
  }, [activeThread.messages, threadSearchOpen, trimmedThreadSearch]);
  const matchedIdSet = React.useMemo(() => new Set(matchedMessageIds), [matchedMessageIds]);
  const activeMatchMsgId =
    matchedMessageIds.length > 0 ? matchedMessageIds[threadMatchIdx % matchedMessageIds.length] : null;

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
      if (highlightTimerRef.current) clearTimeout(highlightTimerRef.current);
      if (scrollRafRef.current !== null) {
        cancelAnimationFrame(scrollRafRef.current);
        scrollRafRef.current = null;
      }
    };
  }, []);

  const flashCopied = (key: string, toastMsg: string) => {
    if (!mountedRef.current) return;
    setCopiedKey(key);
    if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
    copiedTimerRef.current = setTimeout(() => {
      copiedTimerRef.current = null;
      if (!mountedRef.current) return;
      setCopiedKey((cur) => (cur === key ? null : cur));
    }, 1400);
    pushToast("info", toastMsg);
    announce(toastMsg, "verbose");
  };

  const scheduleFocusRaf = React.useCallback((fn: () => void) => {
    if (focusRafRef.current !== null) {
      cancelAnimationFrame(focusRafRef.current);
    }
    focusRafRef.current = requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      fn();
    });
  }, []);

  const restoreFocusRaf = React.useCallback(
    (
      target: HTMLElement | null | undefined | (() => HTMLElement | null | undefined),
      fallback?: HTMLElement | null | undefined | (() => HTMLElement | null | undefined),
      opts?: FocusOptions & { onlyIfDropped?: boolean }
    ) => {
      scheduleFocusRaf(() => {
        if (opts?.onlyIfDropped) {
          const active = document.activeElement as HTMLElement | null;
          if (
            active &&
            active !== document.body &&
            document.contains(active) &&
            !(active as HTMLButtonElement).disabled &&
            active.getClientRects().length > 0
          ) {
            return;
          }
        }
        const canFocus = (node: HTMLElement | null | undefined): node is HTMLElement =>
          Boolean(
            node &&
              document.contains(node) &&
              !(node as HTMLButtonElement).disabled &&
              node.getClientRects().length > 0
          );
        const el = typeof target === "function" ? target() : target;
        const fb = typeof fallback === "function" ? fallback() : fallback;
        const focusOpts: FocusOptions | undefined =
          opts?.preventScroll !== undefined ? { preventScroll: opts.preventScroll } : undefined;
        if (canFocus(el)) {
          el.focus(focusOpts);
        } else if (canFocus(fb)) {
          fb.focus(focusOpts);
        }
      });
    },
    [scheduleFocusRaf]
  );

  // Rescue dropped focus after async model sync/discover re-enables or unmounts its trigger button
  // Only restore focus when Config popover is actually open (never steal focus on background startup sync).
  useEffect(() => {
    const prev = wasSyncingProviderRef.current;
    wasSyncingProviderRef.current = isSyncingProvider;
    if (prev && !isSyncingProvider && configOpen) {
      restoreFocusRaf(
        () => syncModelsBtnRef.current ?? discoverModelsBtnRef.current,
        () =>
          configCloseBtnRef.current ??
          configReturnTriggerRef.current ??
          configTriggerRef.current ??
          footerConfigTriggerRef.current,
        { onlyIfDropped: true }
      );
    }
  }, [isSyncingProvider, configOpen, restoreFocusRaf]);

  const prefersReducedMotion = React.useCallback(
    () =>
      settings.reducedMotion ||
      (typeof window !== "undefined" &&
        Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches)),
    [settings.reducedMotion]
  );

  const closeAllDockPopovers = React.useCallback(() => {
    setConfigOpen(false);
    setContextMenuOpen(false);
    setCtxBreakdownOpen(false);
    setTurnOutlineOpen(false);
    setThreadMenuPos(null);
  }, []);

  // Reset workspace-scoped session memory cleanly inside an effect (never during render)
  useEffect(() => {
    if (DOCK_SESSION_MEMORY.workspaceRoot !== workspaceRoot) {
      const hadPrevWorkspace = DOCK_SESSION_MEMORY.workspaceRoot !== "";
      INLINE_SHOT_CACHE.clear();
      DOCK_SESSION_MEMORY.workspaceRoot = workspaceRoot;
      DOCK_SESSION_MEMORY.draftsByThread = {};
      DOCK_SESSION_MEMORY.scrollByThread = {};
      DOCK_SESSION_MEMORY.editingByThread = {};
      DOCK_SESSION_MEMORY.searchByThread = {};
      draftsByThreadRef.current = DOCK_SESSION_MEMORY.draftsByThread;
      if (hadPrevWorkspace) {
        setComposerText("");
        setEditingMsgId(null);
        setEditingMsgDraft("");
        setThreadSearchOpen(false);
        setThreadSearchQuery("");
      }
    }
  }, [workspaceRoot]);

  // Persist and restore per-thread composer drafts, active edits & search across thread and mode switches
  useEffect(() => {
    const saved = DOCK_SESSION_MEMORY.draftsByThread[activeThread.id] ?? "";
    setComposerText(saved);
    const savedEdit = DOCK_SESSION_MEMORY.editingByThread[activeThread.id];
    const editStillExists = Boolean(
      savedEdit && activeThread.messages.some((m) => m.id === savedEdit.msgId)
    );
    setEditingMsgId(editStillExists && savedEdit ? savedEdit.msgId : null);
    setEditingMsgDraft(editStillExists && savedEdit ? savedEdit.draft : "");
    const savedSearch = DOCK_SESSION_MEMORY.searchByThread[activeThread.id];
    setThreadSearchOpen(Boolean(savedSearch?.open));
    setThreadSearchQuery(savedSearch?.query ?? "");
    setThreadMatchIdx(0);
    setTurnOutlineOpen(false);
    setCtxBreakdownOpen(false);
    setContextMenuOpen(false);
    setThreadMenuPos(null);
    setCompareThreadOpen(false);
    setPendingRevertKey(null);
    setHighlightedMsgId(null);
    if (highlightTimerRef.current) {
      clearTimeout(highlightTimerRef.current);
      highlightTimerRef.current = null;
    }
    msgRefs.current = {};
    editMsgBtnRefs.current = {};
    revertChkBtnRefs.current = {};
    turnChangesToggleBtnRefs.current = {};
  }, [activeThread.id, workspaceRoot]);

  useEffect(() => {
    if (!activeThread?.id) return;
    if (editingMsgId) {
      DOCK_SESSION_MEMORY.editingByThread[activeThread.id] = {
        msgId: editingMsgId,
        draft: editingMsgDraft,
      };
    } else {
      delete DOCK_SESSION_MEMORY.editingByThread[activeThread.id];
    }
  }, [activeThread.id, editingMsgId, editingMsgDraft]);

  useEffect(() => {
    if (!activeThread?.id) return;
    if (threadSearchOpen || threadSearchQuery) {
      DOCK_SESSION_MEMORY.searchByThread[activeThread.id] = {
        open: threadSearchOpen,
        query: threadSearchQuery,
      };
    } else {
      delete DOCK_SESSION_MEMORY.searchByThread[activeThread.id];
    }
  }, [activeThread.id, threadSearchOpen, threadSearchQuery]);

  const handleApproveAndFullAutoSafe = async (approvalId: string | undefined, targetThreadId: string) => {
    const guardKey = approvalId || `thread:${targetThreadId}`;
    if (approvingFullAutoIdsRef.current.has(guardKey)) return;
    approvingFullAutoIdsRef.current.add(guardKey);
    setApprovingFullAutoIds((prev) => ({ ...prev, [guardKey]: true }));
    try {
      if (approvalId) {
        await approveAndEnableFullAuto(approvalId, targetThreadId);
      } else {
        updateSettings({ defaultExecutionPolicy: "full-auto-lab", defaultMaxToolRounds: 0 });
        updateThreadAgentConfig(targetThreadId, {
          policy: "full-auto-lab",
          maxToolRounds: 0,
        });
      }
      if (targetThreadId === activeThread.id) setMaxRoundsDraft("0");
    } finally {
      approvingFullAutoIdsRef.current.delete(guardKey);
      if (mountedRef.current) {
        setApprovingFullAutoIds((prev) => {
          const next = { ...prev };
          delete next[guardKey];
          return next;
        });
      }
    }
  };

  const anyAgentRunning = Object.keys(activeRunIdsByThread).length > 0;
  const anyRevertBusy = revertingCheckpoints || revertingTurnMsgId !== null;

  useEffect(() => {
    setPendingRevertKey(null);
  }, [workspaceRoot, activeRunId, anyAgentRunning, revertingCheckpoints]);

  // Prebuild O(1) checkpoint lookup Map across all ToolCall cards in the active conversation
  const checkpointById = React.useMemo(() => {
    const map = new Map<string, (typeof checkpoints)[number]>();
    for (const cp of checkpoints) map.set(cp.id, cp);
    return map;
  }, [checkpoints]);

  // Precompute per-turn file summaries with O(1) per-message cache hit across keystrokes/250ms ticks/streaming
  const turnFileChangesByMsgId = React.useMemo(() => {
    const out = new Map<string, TurnFileChangesSummary>();
    if (!workspaceRoot) return out;
    const mountedSig = mountedFolders.map((m) => m.path).join("|");
    const cpById = buildTurnCheckpointMap(checkpoints, activeThread.id);
    const prevCache = turnChangesCacheRef.current;
    const nextCache = new Map<
      string,
      {
        toolCalls: readonly ToolCallCard[];
        cpSig: string;
        workspaceRoot: string;
        mountedSig: string;
        threadId: string;
        summary: TurnFileChangesSummary;
      }
    >();
    for (const m of activeThread.messages) {
      if (m.role === "user" || !m.toolCalls || m.toolCalls.length === 0) continue;
      let cpSig = "";
      for (const tc of m.toolCalls) {
        if (tc.checkpointId) {
          const cp = cpById.get(tc.checkpointId);
          cpSig += cp ? `${cp.id}:${cp.reverted ? 1 : 0};` : `${tc.checkpointId}:-;`;
        }
      }
      const hit = prevCache.get(m.id);
      let summary: TurnFileChangesSummary;
      if (
        hit &&
        hit.toolCalls === m.toolCalls &&
        hit.cpSig === cpSig &&
        hit.workspaceRoot === workspaceRoot &&
        hit.mountedSig === mountedSig &&
        hit.threadId === activeThread.id
      ) {
        summary = hit.summary;
      } else {
        summary = summarizeTurnFileChanges(
          m.toolCalls,
          checkpoints,
          workspaceRoot,
          activeThread.id,
          cpById,
          canonicalWorkspaceRoot,
          mountedFolders
        );
      }
      nextCache.set(m.id, {
        toolCalls: m.toolCalls,
        cpSig,
        workspaceRoot,
        mountedSig,
        threadId: activeThread.id,
        summary,
      });
      if (summary.files.length > 0) {
        out.set(m.id, summary);
      }
    }
    turnChangesCacheRef.current = nextCache;
    return out;
  }, [activeThread.messages, activeThread.id, checkpoints, workspaceRoot, canonicalWorkspaceRoot, mountedFolders]);

  const handleRevertTurnCheckpoints = async (msgId: string, checkpointIdsLifo: string[], revertKey: string) => {
    if (revertingTurnRef.current || useWorkbenchStore.getState().revertingCheckpoints || checkpointIdsLifo.length === 0) {
      return;
    }
    if (Object.keys(useWorkbenchStore.getState().activeRunIdsByThread).length > 0) {
      const busyMsg = "Wait for active agent runs to finish before reverting turn changes";
      pushToast("info", busyMsg);
      announce(busyMsg);
      return;
    }
    revertingTurnRef.current = true;
    setRevertingTurnMsgId(msgId);
    setPendingRevertKey(null);
    try {
      const res = await revertCheckpointsBatchLifo(checkpointIdsLifo);
      if (!mountedRef.current || res.stale) return;
      if (res.abortedByRun) {
        const msg =
          res.revertedCount > 0
            ? `Stopped turn revert after ${res.revertedCount} of ${res.totalAttempted} checkpoint(s) (agent run started)`
            : "Wait for active agent runs to finish before reverting turn changes";
        pushToast("info", msg);
        announce(msg);
      } else if (res.error) {
        const msg =
          res.revertedCount > 0
            ? `Stopped turn revert after ${res.revertedCount} of ${res.totalAttempted} checkpoint(s): ${res.error}`
            : `Turn revert failed: ${res.error}`;
        pushToast("error", msg);
        announce(msg);
      } else {
        const msg = `Reverted ${res.revertedCount} turn checkpoint${res.revertedCount === 1 ? "" : "s"} in LIFO order`;
        pushToast("success", msg);
        announce(msg);
      }
    } finally {
      revertingTurnRef.current = false;
      if (mountedRef.current) {
        setRevertingTurnMsgId(null);
        restoreFocusRaf(
          () => {
            const btn = revertChkBtnRefs.current[revertKey];
            if (btn && !btn.disabled) return btn;
            return turnChangesToggleBtnRefs.current[msgId];
          },
          () => composerRef.current,
          { onlyIfDropped: true, preventScroll: true }
        );
      }
    }
  };

  useEffect(() => {
    setCompareThreadOpen(false);
  }, [workspaceRoot]);

  useEffect(() => {
    if (!changedFilesOpen && pendingRevertKey?.startsWith("cf:")) {
      setPendingRevertKey(null);
    }
  }, [changedFilesOpen, pendingRevertKey]);

  // Recalculate composer height smoothly on thread switch or UI zoom change without resetting refs/popovers
  useEffect(() => {
    const saved = draftsByThreadRef.current[activeThread.id] ?? "";
    const zoomScale = (settings.uiZoom ?? 100) / 100;
    const minH = Math.round(48 * zoomScale);
    const maxH = Math.round(150 * zoomScale);
    const raf = requestAnimationFrame(() => {
      const el = composerRef.current;
      if (!el) return;
      el.style.height = "auto";
      if (saved || el.value) {
        el.style.height = `${Math.min(maxH, Math.max(minH, el.scrollHeight))}px`;
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [activeThread.id, settings.uiZoom]);

  // Prune stale thread draft & scroll keys when threads are deleted
  useEffect(() => {
    const liveIds = new Set(threads.map((t) => t.id));
    for (const k of Object.keys(DOCK_SESSION_MEMORY.draftsByThread)) {
      if (!liveIds.has(k)) delete DOCK_SESSION_MEMORY.draftsByThread[k];
    }
    for (const k of Object.keys(DOCK_SESSION_MEMORY.scrollByThread)) {
      if (!liveIds.has(k)) delete DOCK_SESSION_MEMORY.scrollByThread[k];
    }
    for (const k of Object.keys(DOCK_SESSION_MEMORY.editingByThread)) {
      if (!liveIds.has(k)) delete DOCK_SESSION_MEMORY.editingByThread[k];
    }
    for (const k of Object.keys(DOCK_SESSION_MEMORY.searchByThread)) {
      if (!liveIds.has(k)) delete DOCK_SESSION_MEMORY.searchByThread[k];
    }
  }, [threads]);

  useEffect(() => {
    if (!activeMatchMsgId) return;
    msgRefs.current[activeMatchMsgId]?.scrollIntoView({
      behavior: prefersReducedMotion() ? "auto" : "smooth",
      block: "center",
    });
  }, [activeMatchMsgId, prefersReducedMotion]);

  const stepThreadMatch = (delta: number) => {
    if (matchedMessageIds.length === 0) return;
    setThreadMatchIdx((cur) => (cur + delta + matchedMessageIds.length) % matchedMessageIds.length);
  };

  const activeCoordSwarm = swarmSessions.find((sw) => sw.coordinatorThreadId === activeThread.id);

  // Model-aware reasoning options (dynamically preserves discovered efforts like "minimal" and active config)
  const allowedEfforts: ReasoningEffort[] =
    liveModelMeta && Array.isArray(liveModelMeta.reasoningEffortOptions) && liveModelMeta.reasoningEffortOptions.length > 0
      ? (["default", ...liveModelMeta.reasoningEffortOptions] as ReasoningEffort[])
      : ["default", "none", "minimal", "low", "medium", "high", "xhigh", "max"];
  const effortLabelLookup = new Map<string, string>(
    DEFAULT_REASONING_OPTIONS.map((o) => [o.value, o.label])
  );
  const dynamicEfforts: ReasoningEffort[] = Array.from(
    new Set<ReasoningEffort>([
      ...allowedEfforts,
      ...(cfg.reasoningEffort ? [cfg.reasoningEffort] : []),
    ])
  );
  const reasoningOptions = dynamicEfforts.map((value) => ({
    value,
    label:
      value === "default"
        ? liveModelMeta?.defaultReasoningEffort && liveModelMeta.defaultReasoningEffort !== "default"
          ? `Auto (${liveModelMeta.defaultReasoningEffort})`
          : "Auto"
        : (effortLabelLookup.get(value) ??
          value
            .split(/[-_]+/)
            .filter(Boolean)
            .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
            .join(" ")),
  }));

  const lastMessage = activeThread.messages[activeThread.messages.length - 1];
  const lastToolSig =
    lastMessage?.toolCalls?.map((t) => `${t.status}:${t.outputPreview?.length ?? 0}`).join(",") ?? "";
  const streamActivityKey = `${activeThread.id}:${activeThread.messages.length}:${lastMessage?.content.length ?? 0}:${lastMessage?.reasoningTrace?.length ?? 0}:${lastMessage?.timeline?.length ?? 0}:${lastMessage?.toolCalls?.length ?? 0}:${lastToolSig}`;

  const clearProgrammaticScroll = () => {
    programmaticScrollTargetRef.current = null;
    if (programmaticScrollTimerRef.current !== null) {
      clearTimeout(programmaticScrollTimerRef.current);
      programmaticScrollTimerRef.current = null;
    }
  };

  React.useLayoutEffect(() => {
    clearProgrammaticScroll();
    renderedThreadIdRef.current = activeThread.id;
    suppressScrollRef.current = true;
    const savedScroll = DOCK_SESSION_MEMORY.scrollByThread[activeThread.id];
    const shouldStickBottom = savedScroll ? savedScroll.nearBottom : true;
    isNearBottomRef.current = shouldStickBottom;
    userScrolledUpRef.current = !shouldStickBottom;
    setShowJumpLatest(!shouldStickBottom);
    const applyScroll = () => {
      const el = streamScrollRef.current;
      if (!el) return;
      if (shouldStickBottom) {
        el.scrollTop = el.scrollHeight;
      } else {
        const maxScroll = Math.max(0, el.scrollHeight - el.clientHeight);
        el.scrollTop =
          typeof savedScroll?.scrollTop === "number"
            ? Math.min(maxScroll, Math.max(0, Math.round(savedScroll.scrollTop)))
            : Math.round((savedScroll?.ratio ?? 1) * maxScroll);
      }
      lastScrollTopRef.current = el.scrollTop;
    };
    applyScroll();
    const raf = requestAnimationFrame(() => {
      applyScroll();
      suppressScrollRef.current = false;
    });
    return () => {
      cancelAnimationFrame(raf);
      suppressScrollRef.current = false;
      clearProgrammaticScroll();
    };
  }, [activeThread.id]);

  React.useLayoutEffect(() => {
    if (!isNearBottomRef.current || userScrolledUpRef.current) return;
    const el = streamScrollRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    lastScrollTopRef.current = el.scrollTop;
  }, [streamActivityKey]);

  const handleStreamScroll = () => {
    const el = streamScrollRef.current;
    if (!el) return;
    if (suppressScrollRef.current || renderedThreadIdRef.current !== activeThread.id) {
      lastScrollTopRef.current = el.scrollTop;
      return;
    }
    const maxScroll = Math.max(0, el.scrollHeight - el.clientHeight);
    const distance = maxScroll - el.scrollTop;
    const prevTop = lastScrollTopRef.current;
    lastScrollTopRef.current = el.scrollTop;
    const scrollingUp = el.scrollTop < prevTop - 1;
    if (scrollingUp && distance > 2) {
      clearProgrammaticScroll();
      userScrolledUpRef.current = true;
      isNearBottomRef.current = false;
      DOCK_SESSION_MEMORY.scrollByThread[activeThread.id] = {
        ratio: maxScroll > 0 ? Math.min(1, Math.max(0, el.scrollTop / maxScroll)) : 1,
        scrollTop: el.scrollTop,
        nearBottom: false,
      };
      setShowJumpLatest(true);
      return;
    }
    if (programmaticScrollTargetRef.current !== null) {
      if (distance < 48) {
        clearProgrammaticScroll();
        userScrolledUpRef.current = false;
      } else {
        // Still gliding smoothly toward bottom — do not prematurely abort follow-mode
        return;
      }
    }
    const near = (!scrollingUp || distance <= 2) && distance < (userScrolledUpRef.current ? 32 : 72);
    if (near) userScrolledUpRef.current = false;
    isNearBottomRef.current = near;
    DOCK_SESSION_MEMORY.scrollByThread[activeThread.id] = {
      ratio: maxScroll > 0 ? Math.min(1, Math.max(0, el.scrollTop / maxScroll)) : 1,
      scrollTop: el.scrollTop,
      nearBottom: near,
    };
    setShowJumpLatest((prev) => (prev === !near ? prev : !near));
  };

  const scrollToLatest = () => {
    const el = streamScrollRef.current;
    userScrolledUpRef.current = false;
    isNearBottomRef.current = true;
    DOCK_SESSION_MEMORY.scrollByThread[activeThread.id] = {
      ratio: 1,
      nearBottom: true,
    };
    setShowJumpLatest(false);
    restoreFocusRaf(() => streamScrollRef.current, () => composerRef.current, {
      preventScroll: true,
      onlyIfDropped: true,
    });
    if (!el) return;
    const reduced = prefersReducedMotion();
    if (!reduced) {
      clearProgrammaticScroll();
      programmaticScrollTargetRef.current = el.scrollHeight;
      programmaticScrollTimerRef.current = setTimeout(() => {
        programmaticScrollTargetRef.current = null;
        programmaticScrollTimerRef.current = null;
      }, 950);
    }
    el.scrollTo({
      top: el.scrollHeight,
      behavior: reduced ? "auto" : "smooth",
    });
  };

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      const target = e.target as Element | null;
      const inDropdownPortal = !!target?.closest?.('[data-dropdown-portal="true"]');
      if (
        configOpen &&
        !inDropdownPortal &&
        configPopoverRef.current &&
        !configPopoverRef.current.contains(target as Node) &&
        !configTriggerRef.current?.contains(target as Node) &&
        !footerConfigTriggerRef.current?.contains(target as Node)
      ) {
        setConfigOpen(false);
      }
      if (
        contextMenuOpen &&
        !inDropdownPortal &&
        contextPopoverRef.current &&
        !contextPopoverRef.current.contains(target as Node) &&
        !contextTriggerRef.current?.contains(target as Node)
      ) {
        setContextMenuOpen(false);
      }
      if (
        ctxBreakdownOpen &&
        !inDropdownPortal &&
        ctxBreakdownPopoverRef.current &&
        !ctxBreakdownPopoverRef.current.contains(target as Node) &&
        !ctxBreakdownTriggerRef.current?.contains(target as Node)
      ) {
        setCtxBreakdownOpen(false);
      }
      if (
        turnOutlineOpen &&
        !inDropdownPortal &&
        turnOutlinePopoverRef.current &&
        !turnOutlinePopoverRef.current.contains(target as Node) &&
        !threadMenuBtnRef.current?.contains(target as Node)
      ) {
        setTurnOutlineOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (isImeComposing(e)) return;
        // If a portaled Dropdown, ContextMenu, or Modal is open, let that higher-priority overlay close first
        if (
          document.querySelector(
            '[data-dropdown-portal="true"], [data-context-menu="true"], .modal-backdrop'
          )
        ) {
          return;
        }
        // Let the inline Custom Model ID input handle its own Escape before closing the Config panel
        if (
          editingCustomModel &&
          customModelInputRef.current &&
          document.activeElement === customModelInputRef.current
        ) {
          return;
        }
        const wasConfig = configOpen;
        const wasContext = contextMenuOpen;
        const wasBreakdown = ctxBreakdownOpen;
        const wasTurnOutline = turnOutlineOpen;
        if (wasConfig || wasContext || wasBreakdown || wasTurnOutline) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
        }
        if (wasConfig) setConfigOpen(false);
        if (wasContext) setContextMenuOpen(false);
        if (wasBreakdown) setCtxBreakdownOpen(false);
        if (wasTurnOutline) setTurnOutlineOpen(false);
        if (wasTurnOutline) {
          restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
        } else if (wasBreakdown) {
          restoreFocusRaf(ctxBreakdownTriggerRef.current, composerRef.current);
        } else if (wasContext) {
          restoreFocusRaf(contextTriggerRef.current, composerRef.current);
        } else if (wasConfig) {
          restoreFocusRaf(
            () => configReturnTriggerRef.current ?? configTriggerRef.current ?? footerConfigTriggerRef.current,
            () => composerRef.current
          );
        }
      }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [configOpen, contextMenuOpen, ctxBreakdownOpen, turnOutlineOpen, editingCustomModel, restoreFocusRaf]);

  // Close floating dock popovers when the Pure Harness Peek Sheet opens over AgentDock
  useEffect(() => {
    if (!harnessPeekOpen) return;
    setConfigOpen(false);
    setContextMenuOpen(false);
    setCtxBreakdownOpen(false);
    setTurnOutlineOpen(false);
    setEditingCustomModel(false);
    setSlashDismissed(true);
    setMentionDismissed(true);
  }, [harnessPeekOpen]);

  // Move keyboard focus cleanly into floating dialogs ONLY when opened (not on every customModelOverride keystroke)
  const customModelOverrideSnapshotRef = useRef(cfg.customModelOverride);
  customModelOverrideSnapshotRef.current = cfg.customModelOverride;
  useEffect(() => {
    if (!configOpen) {
      return;
    }
    setEditingCustomModel(Boolean(customModelOverrideSnapshotRef.current.trim()));
    restoreFocusRaf(() => configCloseBtnRef.current);
  }, [configOpen, restoreFocusRaf]);

  useEffect(() => {
    if (!ctxBreakdownOpen) return;
    restoreFocusRaf(() => ctxBreakdownCloseBtnRef.current);
  }, [ctxBreakdownOpen, restoreFocusRaf]);

  useEffect(() => {
    if (!turnOutlineOpen) return;
    restoreFocusRaf(() => turnOutlineCloseBtnRef.current);
  }, [turnOutlineOpen, restoreFocusRaf]);

  // Focus first enabled context item (or Close button when empty) when @ Context menu opens
  useEffect(() => {
    if (!contextMenuOpen) {
      lastCtxMenuItemRef.current = null;
      return;
    }
    restoreFocusRaf(
      () => {
        const first = contextPopoverRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)');
        lastCtxMenuItemRef.current = first ?? null;
        return first;
      },
      () => contextCloseBtnRef.current ?? contextPopoverRef.current
    );
  }, [contextMenuOpen, restoreFocusRaf]);

  const allSlashCommands = React.useMemo(() => {
    const custom = sanitizeCustomPromptSnippets(settings.customPromptSnippets).map((s) => ({
      cmd: s.cmd,
      label: s.label,
      prompt: s.prompt,
      isCustom: true,
    }));
    const builtin = SLASH_COMMANDS.map((c) => ({ ...c, isCustom: false }));
    return [...custom, ...builtin];
  }, [settings.customPromptSnippets]);

  const slashMatches = React.useMemo(() => {
    if (
      slashDismissed ||
      contextMenuOpen ||
      ctxBreakdownOpen ||
      turnOutlineOpen ||
      configOpen ||
      !composerText.startsWith("/") ||
      composerText.includes(" ")
    ) {
      return [];
    }
    const q = composerText.toLowerCase();
    const qNoSlash = q.slice(1);
    const matched = allSlashCommands.filter(
      (c) =>
        c.cmd.toLowerCase().startsWith(q) ||
        (qNoSlash.length > 0 && c.label.toLowerCase().includes(qNoSlash))
    );
    // Strictly prioritize exact command match -> command prefix match -> label substring match
    // so `/diff`, `/model`, `/mode` NEVER get hijacked by `/diff-scan` or `/compact`!
    return [...matched].sort((a, b) => {
      const rank = (c: (typeof allSlashCommands)[number]) => {
        const lc = c.cmd.toLowerCase();
        if (lc === q) return 0;
        if (lc.startsWith(q)) return 1;
        return 2;
      };
      return rank(a) - rank(b);
    });
  }, [slashDismissed, contextMenuOpen, ctxBreakdownOpen, turnOutlineOpen, configOpen, composerText, allSlashCommands]);
  const slashOpen = !harnessPeekOpen && slashMatches.length > 0;
  const safeSlashIdx = slashMatches.length > 0 ? Math.min(slashIdx, slashMatches.length - 1) : 0;

  useEffect(() => {
    if (!slashOpen) return;
    document.getElementById(`slash-opt-${safeSlashIdx}`)?.scrollIntoView({ block: "nearest" });
  }, [slashOpen, safeSlashIdx]);

  // Inline @mention autocomplete state & lazy workspace file index
  const activeMention = React.useMemo(() => {
    if (slashOpen || contextMenuOpen || ctxBreakdownOpen || turnOutlineOpen || configOpen || mentionDismissed) return null;
    return extractActiveMention(composerText, composerCursor);
  }, [slashOpen, contextMenuOpen, ctxBreakdownOpen, turnOutlineOpen, configOpen, mentionDismissed, composerText, composerCursor]);

  useEffect(() => {
    setMentionDismissed(false);
    setMentionIdx(0);
  }, [activeThread.id]);

  useEffect(() => {
    if (!workspaceRoot) {
      setWorkspaceFilesCache([]);
      workspaceFilesLoadedRef.current = null;
      return;
    }
    const loaded = workspaceFilesLoadedRef.current;
    if (loaded && loaded.root !== workspaceRoot) {
      setWorkspaceFilesCache([]);
      workspaceFilesLoadedRef.current = null;
    }
    if (!activeMention) return;
    if (
      workspaceFilesLoadedRef.current &&
      workspaceFilesLoadedRef.current.root === workspaceRoot &&
      workspaceFilesLoadedRef.current.nonce === explorerRefreshNonce
    ) {
      return;
    }
    let cancelled = false;
    const startRoot = workspaceRoot;
    ipc
      .listWorkspaceFiles(startRoot, 800)
      .then((list) => {
        if (cancelled || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        setWorkspaceFilesCache(list);
        workspaceFilesLoadedRef.current = { root: startRoot, nonce: explorerRefreshNonce };
      })
      .catch(() => {
        if (!cancelled) setWorkspaceFilesCache([]);
      });
    return () => {
      cancelled = true;
    };
  }, [activeMention, workspaceRoot, explorerRefreshNonce]);

  interface MentionCandidate {
    id: string;
    kind: "selection" | "git-diff" | "open-file" | "file" | "finding" | "http" | "terminal" | "process" | "stream";
    label: string;
    detail: string;
    attach: () => void;
  }

  const mentionMatches = React.useMemo<MentionCandidate[]>(() => {
    if (!activeMention) return [];
    const candidates: MentionCandidate[] = [];
    if (activeEditorSelection) {
      const { filePath, title, startLine, endLine, text } = activeEditorSelection;
      const lineTag = startLine === endLine ? `L${startLine}` : `L${startLine}-L${endLine}`;
      candidates.push({
        id: `m:sel:${filePath}:${startLine}-${endLine}`,
        kind: "selection",
        label: `@selection (${title}:${lineTag})`,
        detail: `${filePath} (${lineTag})`,
        attach: () => {
          attachContextChip({
            id: `sel:${filePath}:${startLine}-${endLine}`,
            kind: "file",
            label: `@${title}:${lineTag}`,
            detail: `${filePath} (${lineTag})`,
            payload: text,
          });
        },
      });
    }
    if (workspaceRoot) {
      candidates.push({
        id: "m:git-diff",
        kind: "git-diff",
        label: "@git-diff",
        detail: "Working tree Git diff & modified files",
        attach: () => {
          const startRoot = workspaceRoot;
          void Promise.all([ipc.getGitSummary(startRoot), ipc.getGitCommitDiff(startRoot)])
            .then(([summary, diff]) => {
              if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
              const payload =
                diff.trim() || summary.files.map((f) => `${f.status} ${f.path}`).join("\n");
              attachContextChip({
                id: `git-diff:${summary.branch}`,
                kind: "git-diff",
                label: `@git-diff (${summary.files.length})`,
                detail: `${summary.branch} · ${summary.files.length} changed file(s)`,
                payload: payload.slice(0, 12000),
              });
            })
            .catch(() => {
              if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
              attachContextChip({
                id: "git-diff:workspace",
                kind: "git-diff",
                label: "@git-diff",
                detail: "Working tree Git diff",
              });
            });
        },
      });
    }
    const q = activeMention.query.trim();
    const openFilePaths = new Set<string>();
    for (const t of openTabs) {
      if (t.kind === "editor" && t.filePath) {
        openFilePaths.add(t.filePath);
        const rel = workspaceRoot ? relativeToRoot(workspaceRoot, t.filePath) : t.title;
        candidates.push({
          id: `m:open:${t.filePath}`,
          kind: "open-file",
          label: `@${t.title}`,
          detail: rel,
          attach: () => {
            attachContextChip({
              id: `file:${t.filePath}`,
              kind: "file",
              label: `@${t.title}`,
              detail: t.filePath ?? t.title,
              payload: t.content !== undefined ? t.content.slice(0, 24_000) : undefined,
            });
          },
        });
      }
    }
    for (const f of q ? findings : findings.slice(0, 8)) {
      candidates.push({
        id: `m:finding:${f.id}`,
        kind: "finding",
        label: `@${f.id.toUpperCase()}`,
        detail: `${f.severity.toUpperCase()} · ${f.title}`,
        attach: () => {
          attachContextChip(buildFindingContextChip(f));
        },
      });
    }
    for (const r of q ? httpRecords : httpRecords.slice(0, 6)) {
      candidates.push({
        id: `m:http:${r.id}`,
        kind: "http",
        label: `@${r.id.toUpperCase()}`,
        detail: `${r.method} ${r.path} (${r.status})`,
        attach: () => {
          attachContextChip(buildHttpContextChip(r));
        },
      });
    }
    const termList = Object.values(terminalSnapshots);
    for (const snap of q ? termList : termList.slice(0, 5)) {
      const termBody = snap.recentOutput.trim();
      const termPayload = `Terminal: ${snap.label}${snap.cwd ? ` (${snap.cwd})` : ""}\n${termBody ? termBody.slice(-6000) : "(no output captured yet)"}`;
      candidates.push({
        id: `m:term:${snap.tabId}`,
        kind: "terminal",
        label: `@term:${snap.label}`,
        detail: snap.cwd || "Integrated Terminal Scrollback",
        attach: () => {
          attachContextChip({
            id: `term:${snap.tabId}`,
            kind: "terminal",
            label: `@term:${snap.label}`,
            detail: termBody.slice(-140) || snap.cwd || "Terminal output",
            payload: termPayload,
          });
        },
      });
    }
    for (const proc of q ? bgProcesses : bgProcesses.slice(0, 5)) {
      candidates.push({
        id: `m:proc:${proc.id}`,
        kind: "process",
        label: `@proc:${proc.label}`,
        detail: `${proc.status} · ${proc.command}`,
        attach: () => {
          const startRoot = workspaceRoot;
          void ipc
            .readBgProcessLogs(proc.id, 60)
            .then((res) => res.output)
            .catch(() => "")
            .then((tail) => {
              if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
              attachContextChip(buildBgProcessContextChip(proc, tail));
            });
        },
      });
    }
    const peerList = threads.filter((th) => th.id !== activeThread.id);
    for (const peer of q ? peerList : peerList.slice(0, 6)) {
      candidates.push({
        id: `m:stream:${peer.id}`,
        kind: "stream",
        label: `@stream:${peer.title.slice(0, 26)}`,
        detail: `Peer stream · ${peer.messages.length} msg${peer.messages.length === 1 ? "" : "s"}`,
        attach: () => {
          attachStreamContextChip(peer.id);
        },
      });
    }
    for (const fp of workspaceFilesCache) {
      if (openFilePaths.has(fp)) continue;
      const base = pathBasename(fp);
      const rel = workspaceRoot ? relativeToRoot(workspaceRoot, fp) : fp;
      candidates.push({
        id: `m:file:${fp}`,
        kind: "file",
        label: `@${base}`,
        detail: rel,
        attach: () => {
          const startRoot = workspaceRoot;
          attachContextChip({
            id: `file:${fp}`,
            kind: "file",
            label: `@${base}`,
            detail: fp,
          });
          if (isTauriRuntime()) {
            void ipc
              .readFileText(fp)
              .then((text) => {
                if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                const current = useWorkbenchStore.getState().attachedChips.find((c) => c.id === `file:${fp}`);
                if (!current) return;
                attachContextChip({
                  id: `file:${fp}`,
                  kind: "file",
                  label: `@${base}`,
                  detail: fp,
                  payload: text.slice(0, 24_000),
                });
              })
              .catch(() => {});
          }
        },
      });
    }

    if (!q) return candidates.slice(0, 12);
    return candidates
      .map((item) => {
        const s1 = fuzzyScore(q, item.label.slice(1));
        const s2 = fuzzyScore(q, item.detail);
        const best =
          s1 !== null && s2 !== null ? Math.max(s1 + 12, s2) : s1 !== null ? s1 + 12 : s2;
        if (best === null) return null;
        const boost = item.kind === "open-file" || item.kind === "selection" ? 8 : 0;
        return { item, score: best + boost };
      })
      .filter((x): x is { item: MentionCandidate; score: number } => x !== null)
      .sort((a, b) => b.score - a.score)
      .slice(0, 12)
      .map((x) => x.item);
  }, [
    activeMention,
    activeEditorSelection,
    workspaceRoot,
    openTabs,
    findings,
    httpRecords,
    terminalSnapshots,
    bgProcesses,
    threads,
    activeThread.id,
    workspaceFilesCache,
    attachContextChip,
    attachStreamContextChip,
  ]);

  const mentionOpen = !harnessPeekOpen && !!activeMention && mentionMatches.length > 0;
  const safeMentionIdx = mentionMatches.length > 0 ? Math.min(mentionIdx, mentionMatches.length - 1) : 0;

  useEffect(() => {
    if (!mentionOpen) return;
    document.getElementById(`mention-opt-${safeMentionIdx}`)?.scrollIntoView({ block: "nearest" });
  }, [mentionOpen, safeMentionIdx]);

  const selectMentionCandidate = (candidate: MentionCandidate) => {
    if (!activeMention) return;
    candidate.attach();
    const { nextText, nextCursor } = removeMentionToken(composerText, activeMention.start, activeMention.end);
    draftsByThreadRef.current[activeThread.id] = nextText;
    setComposerText(nextText);
    setComposerCursor(nextCursor);
    setMentionIdx(0);
    setMentionDismissed(false);
    scheduleFocusRaf(() => {
      const ta = composerRef.current;
      if (!ta || !document.contains(ta) || ta.disabled || ta.getClientRects().length === 0) return;
      ta.focus();
      ta.setSelectionRange(nextCursor, nextCursor);
    });
  };

  const liveTurnPhase = React.useMemo(
    () => (activeRunId ? deriveLiveTurnPhase(activeThread, threads) : null),
    [activeRunId, activeThread, threads]
  );

  // Deduplicated files modified by agent checkpoints in the active thread (confined to active workspace or mounted folders)
  const threadChangedFiles = React.useMemo(() => {
    const seen = new Map<string, { cp: (typeof checkpoints)[number]; editCount: number }>();
    for (const cp of checkpoints) {
      if (cp.threadId !== activeThread.id) continue;
      if (
        workspaceRoot &&
        !resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, cp.filePath)
      ) {
        continue;
      }
      const dedupKey = normalizePathDedupKey(cp.filePath);
      const existing = seen.get(dedupKey);
      if (existing) {
        existing.editCount += 1;
        if (existing.cp.reverted && !cp.reverted) {
          existing.cp = cp;
        }
      } else {
        seen.set(dedupKey, { cp, editCount: 1 });
      }
    }
    return Array.from(seen.values());
  }, [checkpoints, activeThread.id, workspaceRoot, canonicalWorkspaceRoot, mountedFolders]);

  const runSlashCommand = (item: (typeof allSlashCommands)[number]) => {
    const isActionCmd =
      !item.isCustom &&
      (item.prompt === "__SWITCH_SWARM__" ||
        item.prompt === "__OPEN_REPEATER__" ||
        item.prompt === "__COMPACT_THREAD__" ||
        item.prompt === "__NEW_THREAD__");
    if (!isActionCmd && (revertingCheckpoints || revertingTurnRef.current)) {
      const msg = "Wait for active checkpoint revert to finish before sending.";
      pushToast("info", msg);
      announce(msg);
      return;
    }
    draftsByThreadRef.current[activeThread.id] = "";
    setComposerText("");
    setSlashIdx(0);
    if (composerRef.current) composerRef.current.style.height = "auto";
    if (!item.isCustom && item.prompt === "__PARAM_MODEL__") {
      if (composerText.trim().toLowerCase() === "/model") {
        pushToast("info", `Active model: ${cfg.provider}/${cfg.customModelOverride.trim() || cfg.modelId || "auto"} — pass /model <slug> to switch`);
      } else {
        const seed = "/model ";
        draftsByThreadRef.current[activeThread.id] = seed;
        setComposerText(seed);
        setComposerCursor(seed.length);
        restoreFocusRaf(() => composerRef.current);
      }
      return;
    }
    if (!item.isCustom && item.prompt === "__PARAM_MODE__") {
      if (composerText.trim().toLowerCase() === "/mode") {
        pushToast("info", "Usage: /mode direct | planner-workers");
      } else {
        const seed = "/mode ";
        draftsByThreadRef.current[activeThread.id] = seed;
        setComposerText(seed);
        setComposerCursor(seed.length);
        restoreFocusRaf(() => composerRef.current);
      }
      return;
    }
    if (!item.isCustom && item.prompt === "__PARAM_POLICY__") {
      if (composerText.trim().toLowerCase() === "/policy") {
        pushToast("info", "Usage: /policy ask | auto-in-scope | full-auto-lab");
      } else {
        const seed = "/policy ";
        draftsByThreadRef.current[activeThread.id] = seed;
        setComposerText(seed);
        setComposerCursor(seed.length);
        restoreFocusRaf(() => composerRef.current);
      }
      return;
    }
    if (!item.isCustom && item.prompt === "__OPEN_DIFF__") {
      const latestCp = checkpoints.find((cp) => cp.threadId === activeThread.id);
      if (latestCp) {
        openCheckpointDiff(latestCp.id);
      } else if (shellMode === "harness") {
        focusHarnessInspectorTab("changes");
        pushToast("info", "Opened Changes inspector view");
      } else {
        useWorkbenchStore.getState().setLeftOpen(true);
        setActiveView("git");
        pushToast("info", "Opened Source Control diff view");
      }
      return;
    }
    if (!item.isCustom && item.prompt === "__UNDO_CHECKPOINT__") {
      const latestRev = checkpoints.find((cp) => cp.threadId === activeThread.id && !cp.reverted);
      if (latestRev) {
        void revertCheckpointById(latestRev.id);
      } else {
        pushToast("info", "No active file checkpoints to revert in this session");
      }
      return;
    }
    if (!item.isCustom && item.prompt === "__STOP_RUN__") {
      dispatchWorkbenchMenuAction("agent:stop");
      return;
    }
    if (!item.isCustom && item.prompt === "__SHOW_HELP__") {
      const cmdSummary = allSlashCommands.map((c) => c.cmd).join(" · ");
      pushToast("info", `Slash commands: ${cmdSummary}`, { durationMs: 9000 });
      return;
    }
    if (!item.isCustom && item.prompt === "__SWITCH_SWARM__") {
      openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
        subtitle: "Multi-Lane Harness & DAG",
      });
    } else if (!item.isCustom && item.prompt === "__OPEN_REPEATER__") {
      openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder");
    } else if (!item.isCustom && item.prompt === "__COMPACT_THREAD__") {
      if (compactingThreads[activeThread.id] || compactingThreadId) {
        pushToast("info", "Thread compaction is already in progress.");
      } else {
        compactActiveThread();
      }
    } else if (!item.isCustom && item.prompt === "__NEW_THREAD__") {
      createNewThread();
    } else if (compactingThreads[activeThread.id] || compactingThreadId) {
      pushToast("info", "Wait for thread compaction to finish before sending.");
    } else {
      if (!item.isCustom && (item.cmd === "/smart-contract-audit" || item.cmd === "/invariant-campaign")) {
        updateActiveAgentConfig({ persona: "protocol-auditor" }, { syncDefault: false });
      }
      if (activeRunId) {
        const queuedChips = attachedChips.length > 0 ? [...attachedChips] : undefined;
        const enqueued = enqueueThreadPrompt(activeThread.id, item.prompt, queuedChips);
        if (enqueued) {
          if (queuedChips) {
            for (const c of queuedChips) removeContextChip(c.id);
          }
          pushToast("info", `Queued ${item.cmd} — will send automatically when the current turn completes`);
          announce(`Queued ${item.cmd} prompt for after current turn`);
        } else {
          pushToast("warning", "Follow-up queue is full (max 12 queued items)");
        }
      } else {
        sendUserMessage(item.prompt);
      }
    }
  };

  const hasActiveEditor = openTabs.some((t) => t.id === activeTabId && t.kind === "editor");

  const handleExportThreadMd = () => {
    const wsName = workspaceRoot ? pathBasename(workspaceRoot) : undefined;
    const md = exportThreadToMarkdown(activeThread, wsName);
    void copyTextToClipboard(md).then((ok) => {
      if (!mountedRef.current) return;
      pushToast(
        ok ? "success" : "error",
        ok ? "Copied full thread transcript as Markdown" : "Failed to copy thread transcript to clipboard"
      );
      if (ok) announce("Copied thread transcript as Markdown");
    });
  };

  const handleSaveThreadFile = async (format: "md" | "json") => {
    if (exportingThreadRef.current || activeThread.messages.length === 0) return;
    exportingThreadRef.current = true;
    const startRoot = workspaceRoot;
    const wsName = startRoot ? pathBasename(startRoot) : undefined;
    const payload =
      format === "md"
        ? exportThreadToMarkdown(activeThread, wsName)
        : exportThreadToJson(activeThread, wsName);
    const rawSlug =
      activeThread.title
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 42) || "agent-thread";
    const slug = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(rawSlug)
      ? `${rawSlug}-thread`
      : rawSlug;
    const defaultName = `${slug}.${format}`;

    if (!isTauriRuntime()) {
      try {
        const ok = await copyTextToClipboard(payload);
        if (mountedRef.current) {
          pushToast(
            ok ? "success" : "error",
            ok
              ? `Copied thread ${format.toUpperCase()} export to clipboard`
              : `Failed to copy thread ${format.toUpperCase()} export`
          );
        }
      } finally {
        exportingThreadRef.current = false;
      }
      return;
    }

    setExportingThread(format);
    try {
      const outPath = await ipc.pickSaveReportPath(
        defaultName,
        format === "md" ? "Save Agent Thread Transcript (Markdown)" : "Save Agent Thread Telemetry (JSON)"
      );
      if (!outPath) return;
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      await ipc.writeFileText(outPath, payload);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const base = pathBasename(outPath);
      pushToast("success", `Saved thread ${format.toUpperCase()} to ${base}`);
      announce(`Saved thread export to ${base}`);
    } catch (err) {
      if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `Thread export failed: ${String(err)}`);
      }
    } finally {
      exportingThreadRef.current = false;
      if (mountedRef.current) setExportingThread(null);
    }
  };

  const threadTelemetry = React.useMemo(
    () => computeThreadTelemetry(activeThread),
    [activeThread]
  );

  const sortedThreads = React.useMemo(
    () => sortThreadsPinnedFirst(threads),
    [threads]
  );

  const comparableThreads = React.useMemo(
    () => sortedThreads.filter((t) => t.id !== activeThread.id),
    [sortedThreads, activeThread.id]
  );

  useEffect(() => {
    if (comparableThreads.length === 0) {
      setCompareTargetId("");
      setCompareThreadOpen(false);
      return;
    }
    setCompareTargetId((cur) =>
      cur && comparableThreads.some((t) => t.id === cur) ? cur : comparableThreads[0].id
    );
  }, [comparableThreads]);

  const effectiveCompareTarget =
    comparableThreads.find((t) => t.id === compareTargetId) ?? comparableThreads[0] ?? null;

  const threadMenuItems: ContextMenuItem[] = [
    {
      id: "search-thread",
      label: "Search Messages in Thread…",
      icon: <Search size={12} />,
      onSelect: () => {
        closeAllDockPopovers();
        setCompareThreadOpen(false);
        setThreadSearchOpen(true);
        setThreadMatchIdx(0);
        restoreFocusRaf(() => threadSearchInputRef.current);
      },
    },
    {
      id: "turn-outline",
      label: `Turn Outline & Latency (${effectiveTurnCount})`,
      icon: <ListOrdered size={12} />,
      onSelect: () => {
        closeAllDockPopovers();
        setTurnOutlineOpen(true);
      },
    },
    { id: "div-nav", divider: true },
    {
      id: "pin",
      label: activeThread.pinned ? "Unpin Thread" : "Pin Thread to Top",
      icon: activeThread.pinned ? <PinOff size={12} /> : <Pin size={12} />,
      onSelect: () => {
        togglePinThread(activeThread.id);
        announce(activeThread.pinned ? `Unpinned ${activeThread.title}` : `Pinned ${activeThread.title}`);
      },
    },
    {
      id: "rename",
      label: "Rename Thread…",
      icon: <Pencil size={12} />,
      onSelect: () => {
        cancelRenameRef.current = false;
        setThreadTitleDraft(activeThread.title);
        setRenamingThread(true);
      },
    },
    {
      id: "todo-plan",
      label: "Mission Plan Checklist (+ Step)",
      icon: <ListChecks size={12} />,
      onSelect: () => {
        if (shellMode === "harness") {
          focusHarnessInspectorTab("plan");
        } else {
          setTodoPlanOpen(true);
          setAddingTodoStep(true);
        }
      },
    },
    {
      id: "clone-config",
      label: "Clone Config into New Thread",
      icon: <Copy size={12} />,
      onSelect: () => cloneThreadConfig(activeThread.id),
    },
    {
      id: "compare-thread",
      label: "Compare with Another Thread…",
      icon: <FileDiff size={12} />,
      disabled: comparableThreads.length === 0,
      onSelect: () => {
        closeAllDockPopovers();
        setThreadSearchOpen(false);
        setThreadSearchQuery("");
        setCompareThreadOpen(true);
        restoreFocusRaf(() => compareDiffBtnRef.current, () => threadMenuBtnRef.current);
      },
    },
    {
      id: "compact",
      label: compactingThreadId ? "Compacting…" : "Compact Thread History",
      shortcut: "/compact",
      icon: <Minimize2 size={12} />,
      disabled: !!activeRunId || !!compactingThreadId || !!compactingThreads[activeThread.id] || !canCompactThread(activeThread),
      onSelect: () => {
        compactActiveThread();
      },
    },
    { id: "div-export", divider: true },
    {
      id: "export-md",
      label: "Copy Transcript (Markdown)",
      icon: <Copy size={12} />,
      disabled: activeThread.messages.length === 0,
      onSelect: handleExportThreadMd,
    },
    {
      id: "save-md",
      label: exportingThread === "md" ? "Saving Markdown…" : "Save Transcript (.md)…",
      icon: <Download size={12} />,
      disabled: activeThread.messages.length === 0 || exportingThread !== null,
      onSelect: () => void handleSaveThreadFile("md"),
    },
    {
      id: "save-json",
      label: exportingThread === "json" ? "Saving JSON…" : "Export Thread Telemetry (.json)…",
      icon: <Download size={12} />,
      disabled: activeThread.messages.length === 0 || exportingThread !== null,
      onSelect: () => void handleSaveThreadFile("json"),
    },
    {
      id: "worktrees",
      label: "Manage Git Worktrees",
      shortcut: formatChordForDisplay(resolveChord("viewGit", settings.keybindingOverrides)),
      icon: <GitBranch size={12} />,
      onSelect: () => setActiveView("git"),
    },
    { id: "div-del", divider: true },
    {
      id: "delete-thread",
      label: activeCoordSwarm
        ? "Delete Swarm & Coordinator Thread"
        : threads.length <= 1
          ? "Reset Current Thread"
          : "Delete Current Thread",
      icon: <Trash2 size={12} />,
      danger: true,
      onSelect: () => setConfirmDeleteThread(true),
    },
  ];

  const handleSteer = async () => {
    const trimmed = composerText.trim();
    if (!activeRunId || steeringBusyRef.current) return;
    const targetTid = activeThread.id;
    const currentChips = useWorkbenchStore.getState().attachedChips;
    const textChips = currentChips.filter((c) => c.kind !== "image");
    const hasImages = currentChips.some((c) => c.kind === "image");
    if (!trimmed && textChips.length === 0) return;
    const chipCtx =
      textChips.length > 0
        ? buildQuarantinedContextSummary(textChips, cfg.quarantineTargetData, 3000) ?? ""
        : "";
    const steerPayload = trimmed
      ? chipCtx
        ? `${trimmed}\n\n${chipCtx}`
        : trimmed
      : `Context update:\n\n${chipCtx}`;
    steeringBusyRef.current = true;
    setSteeringBusy(true);
    try {
      const ok = await steerActiveAgentRun(steerPayload, targetTid);
      if (ok && mountedRef.current) {
        draftsByThreadRef.current[targetTid] = "";
        if (useWorkbenchStore.getState().activeThreadId === targetTid) {
          setComposerText("");
          setComposerCursor(0);
          setMentionDismissed(false);
          for (const c of textChips) removeContextChip(c.id);
          if (composerRef.current) composerRef.current.style.height = "auto";
        }
        if (hasImages) {
          pushToast("info", "Steering note sent — image attachments remain in composer (use Queue to send images)");
        }
        announce("Live steering note queued for next round");
      }
    } finally {
      steeringBusyRef.current = false;
      if (mountedRef.current) setSteeringBusy(false);
    }
  };

  const handleSend = () => {
    const trimmed = composerText.trim();
    if (!trimmed && attachedChips.length === 0) return;
    if (slashMatches.length > 0 && trimmed === slashMatches[safeSlashIdx]?.cmd) {
      runSlashCommand(slashMatches[safeSlashIdx]);
      return;
    }
    // Parameterized & exact slash commands (works even after pressing Esc or with trailing user context)
    if (trimmed.startsWith("/")) {
      const [rawCmd, ...argParts] = trimmed.split(/\s+/);
      const cmd = rawCmd.toLowerCase();
      const argStr = argParts.join(" ").trim();
      const clearInput = () => {
        draftsByThreadRef.current[activeThread.id] = "";
        setComposerText("");
        setComposerCursor(0);
        setMentionDismissed(false);
        if (composerRef.current) composerRef.current.style.height = "auto";
      };
      if (cmd === "/clear" || cmd === "/new") {
        clearInput();
        createNewThread();
        pushToast("info", "Started a fresh agent session");
        return;
      }
      if (cmd === "/stop" || cmd === "/cancel") {
        clearInput();
        dispatchWorkbenchMenuAction("agent:stop");
        return;
      }
      if (cmd === "/model") {
        if (!argStr) {
          pushToast("info", `Active model: ${cfg.provider}/${cfg.customModelOverride.trim() || cfg.modelId || "auto"} — pass /model <slug> to switch`);
          clearInput();
          return;
        }
        const lowerSlug = argStr.toLowerCase();
        const match =
          liveModels.find(
            (m) => m.id.toLowerCase() === lowerSlug || (m.label || "").toLowerCase() === lowerSlug
          ) ??
          liveModels.find(
            (m) => m.id.toLowerCase().includes(lowerSlug) || (m.label || "").toLowerCase().includes(lowerSlug)
          );
        if (match) {
          updateActiveAgentConfig({ modelId: match.id, customModelOverride: "" });
          pushToast("success", `Switched model to ${match.label || match.id}`);
        } else {
          updateActiveAgentConfig({ customModelOverride: argStr });
          pushToast("info", `Set custom model override: ${argStr}`);
        }
        clearInput();
        return;
      }
      if (cmd === "/mode") {
        const lowerArg = argStr.toLowerCase();
        const modeMap: Record<string, "direct" | "planner-workers"> = {
          direct: "direct",
          fast: "direct",
          plan: "planner-workers",
          planner: "planner-workers",
          "planner-workers": "planner-workers",
          swarm: "planner-workers",
        };
        const target = modeMap[lowerArg];
        if (target) {
          updateActiveAgentConfig({ orchestrationMode: target });
          pushToast("success", `Orchestration mode set to ${target}`);
        } else {
          pushToast("info", "Usage: /mode direct | planner-workers");
        }
        clearInput();
        return;
      }
      if (cmd === "/policy") {
        const lowerArg = argStr.toLowerCase();
        const polMap: Record<string, ExecutionPolicy> = {
          ask: "ask",
          "auto-in-scope": "auto-in-scope",
          semi: "auto-in-scope",
          "full-auto": "full-auto-lab",
          "full-auto-lab": "full-auto-lab",
          full: "full-auto-lab",
        };
        const target = polMap[lowerArg];
        if (target) {
          if (target === "full-auto-lab") {
            setMaxRoundsDraft("0");
          }
          void setExecutionPolicyEverywhere(target, {
            unlimitedTurns: target === "full-auto-lab",
            notify: true,
          });
        } else {
          pushToast("info", "Usage: /policy ask | auto-in-scope | full-auto-lab");
        }
        clearInput();
        return;
      }
      if (cmd === "/undo") {
        clearInput();
        const latestRev = checkpoints.find((cp) => cp.threadId === activeThread.id && !cp.reverted);
        if (latestRev) {
          void revertCheckpointById(latestRev.id);
        } else {
          pushToast("info", "No active file checkpoints to revert in this session");
        }
        return;
      }
      if (cmd === "/diff") {
        clearInput();
        const latestCp = checkpoints.find((cp) => cp.threadId === activeThread.id);
        if (latestCp) {
          openCheckpointDiff(latestCp.id);
        } else if (shellMode === "harness") {
          focusHarnessInspectorTab("changes");
          pushToast("info", "Opened Changes inspector view");
        } else {
          useWorkbenchStore.getState().setLeftOpen(true);
          setActiveView("git");
          pushToast("info", "Opened Source Control diff view");
        }
        return;
      }
      if (cmd === "/swarm" && argStr) {
        const startTid = activeThread.id;
        void useWorkbenchStore
          .getState()
          .launchAgentSwarm({
            objective: argStr,
            desiredLanes: 3,
            readOnlyLanes: false,
          })
          .then((swarmId) => {
            if (!swarmId || !mountedRef.current) return;
            openSpecialTab("graph", "special:graph", "Agent Swarm & DAG");
            draftsByThreadRef.current[startTid] = "";
            if (useWorkbenchStore.getState().activeThreadId === startTid) {
              setComposerText("");
              setComposerCursor(0);
              setMentionDismissed(false);
              if (composerRef.current) composerRef.current.style.height = "auto";
            }
          });
        return;
      }
      if (cmd === "/help") {
        clearInput();
        const cmdSummary = allSlashCommands.map((c) => c.cmd).join(" · ");
        pushToast("info", `Slash commands: ${cmdSummary}`, { durationMs: 9000 });
        return;
      }
      const matchedCmd = allSlashCommands.find((c) => c.cmd.toLowerCase() === cmd);
      if (matchedCmd) {
        if (!matchedCmd.isCustom && matchedCmd.prompt.startsWith("__")) {
          runSlashCommand(matchedCmd);
        } else {
          const combinedPrompt = argStr ? `${matchedCmd.prompt}\n\nFocus / context:\n${argStr}` : matchedCmd.prompt;
          runSlashCommand({ ...matchedCmd, prompt: combinedPrompt });
        }
        return;
      }
    }
    if (revertingCheckpoints || revertingTurnRef.current) {
      const msg = "Wait for active checkpoint revert to finish before sending.";
      pushToast("info", msg);
      announce(msg);
      return;
    }
    if (compactingThreadId) {
      pushToast("info", "Wait for thread compaction to finish before sending.");
      return;
    }
    if (activeRunId) {
      const queuedChips = attachedChips.length > 0 ? [...attachedChips] : undefined;
      const queued = enqueueThreadPrompt(activeThread.id, trimmed, queuedChips);
      if (!queued) {
        pushToast("warning", "Follow-up queue is full (max 12 queued items)");
        return;
      }
      if (queuedChips) {
        for (const c of queuedChips) removeContextChip(c.id);
      }
      draftsByThreadRef.current[activeThread.id] = "";
      setComposerText("");
      setComposerCursor(0);
      setMentionDismissed(false);
      if (composerRef.current) composerRef.current.style.height = "auto";
      pushToast("info", "Queued follow-up — will dispatch FIFO when the current turn completes");
      announce("Queued follow-up prompt for after current turn");
      return;
    }
    const ok = sendUserMessage(composerText);
    if (!ok) return;
    draftsByThreadRef.current[activeThread.id] = "";
    setComposerText("");
    setComposerCursor(0);
    setMentionDismissed(false);
    if (composerRef.current) composerRef.current.style.height = "auto";
  };

  const activeQueuedItems =
    queuedPromptItemsByThread[activeThread.id] ??
    (queuedPromptsByThread[activeThread.id]
      ? [{ id: "legacy-q", text: queuedPromptsByThread[activeThread.id] }]
      : []);
  const activeQueuedPrompt = activeQueuedItems[0]?.text ?? "";

  const handleComposerChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    draftsByThreadRef.current[activeThread.id] = e.target.value;
    setComposerText(e.target.value);
    setComposerCursor(e.target.selectionStart ?? e.target.value.length);
    setMentionIdx(0);
    setMentionDismissed(false);
    const el = e.target;
    const zoomScale = (settings.uiZoom ?? 100) / 100;
    const minH = Math.round(48 * zoomScale);
    const maxH = Math.round(150 * zoomScale);
    el.style.height = "auto";
    el.style.height = `${Math.min(maxH, Math.max(minH, el.scrollHeight))}px`;
  };

  const handleOpenChatFileRef = React.useCallback(
    (rawPath: string, line?: number, column?: number) => {
      void openWorkspaceFileRef(rawPath, line, column);
    },
    [openWorkspaceFileRef]
  );

  const isContextChipClickable = (chip: { id: string; kind: string; detail: string }): boolean => {
    if (chip.id.startsWith("bookmarks:")) {
      return Boolean(workspaceRoot);
    }
    if (chip.id.startsWith("sarif-diff:")) {
      return true;
    }
    if (chip.id.startsWith("sbom:") || chip.id.startsWith("posture:")) {
      return true;
    }
    if (chip.id.startsWith("guard:")) {
      return Boolean(workspaceRoot);
    }
    if (chip.id.startsWith("blame:")) {
      const m = chip.id.match(/^blame:(.+):(\d+)$/);
      return Boolean(
        workspaceRoot &&
          m &&
          !isVirtualDiffPath(m[1]) &&
          resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, m[1])
      );
    }
    if (chip.id.startsWith("hunk:")) {
      const m = chip.id.match(/^hunk:(.+):(\d+)$/);
      return Boolean(
        workspaceRoot &&
          m &&
          !isVirtualDiffPath(m[1]) &&
          resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, m[1])
      );
    }
    if (chip.id.startsWith("audit-radar:")) {
      const m = chip.id.match(/^audit-radar:[a-z-]+:(.+):(\d+)$/);
      return Boolean(
        workspaceRoot &&
          m &&
          !isVirtualDiffPath(m[1]) &&
          resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, m[1])
      );
    }
    if (chip.id.startsWith("sast:") || chip.id.startsWith("sast-trace:")) {
      const m = chip.id.match(/^sast(?:-trace)?:(.+):(\d+)$/);
      if (m) {
        return Boolean(
          workspaceRoot &&
            !isVirtualDiffPath(m[1]) &&
            resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, m[1])
        );
      }
    }
    if (chip.id.startsWith("refs:")) {
      const sym = chip.id.slice("refs:".length).trim();
      return Boolean(workspaceRoot && sym);
    }
    if (chip.id.startsWith("paste:")) {
      return true;
    }
    if (chip.kind === "file") {
      return !isVirtualDiffPath(chip.detail);
    }
    if (chip.kind === "finding") {
      const fid = chip.id.startsWith("finding:") ? chip.id.slice("finding:".length) : "";
      if (fid && findings.some((f) => f.id === fid)) return true;
      const sastLoc = /^(.+?):(\d+)(?:\s+—|$)/.exec(chip.detail);
      if (!sastLoc || !workspaceRoot) return false;
      const rawRef = sastLoc[1].trim();
      return (
        !isVirtualDiffPath(rawRef) &&
        Boolean(resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, rawRef))
      );
    }
    return (
      chip.kind === "http" ||
      chip.kind === "git-diff" ||
      chip.kind === "process" ||
      chip.kind === "terminal" ||
      chip.kind === "peer"
    );
  };

  const handleOpenContextChip = (chip: { id: string; kind: string; label: string; detail: string; payload?: string }) => {
    if (chip.id.startsWith("paste:")) {
      const fullChip = attachedChips.find((c) => c.id === chip.id);
      const rawPayload = fullChip?.payload ?? chip.payload ?? "";
      const fencedMatch = /^\[Pasted text[^\]]*\]\n```\n([\s\S]*)\n```$/.exec(rawPayload);
      const expandedText = fencedMatch ? fencedMatch[1] : rawPayload;
      if (expandedText) {
        const nextText = composerText ? `${composerText}\n${expandedText}` : expandedText;
        draftsByThreadRef.current[activeThread.id] = nextText;
        setComposerText(nextText);
        removeContextChip(chip.id);
        pushToast("info", "Expanded pasted text into composer for editing");
        restoreFocusRaf(() => composerRef.current);
      }
      return;
    }
    if (chip.id.startsWith("bookmarks:")) {
      if (workspaceRoot) setCommandPaletteOpen(true, "bm:");
      return;
    }
    if (chip.id.startsWith("sarif-diff:")) {
      if (shellMode === "harness") {
        focusHarnessInspectorTab("swarm");
      } else {
        setActiveBottomTab("problems");
      }
      return;
    }
    if (chip.id.startsWith("sbom:") || chip.id.startsWith("posture:")) {
      openSpecialTab("telemetry", "special:telemetry", "Telemetry & Data Hub", { subtitle: "Analytics & Storage" });
      return;
    }
    if (chip.id.startsWith("guard:")) {
      const st = useWorkbenchStore.getState();
      if (st.workspaceRoot) {
        if (st.shellMode === "harness") {
          st.focusHarnessInspectorTab("changes");
        } else {
          st.setActiveView("git");
        }
      }
      return;
    }
    if (chip.id.startsWith("blame:")) {
      const match = chip.id.match(/^blame:(.+):(\d+)$/);
      if (match && workspaceRoot) {
        const lineNum = Math.max(1, parseInt(match[2], 10) || 1);
        void openWorkspaceFileRef(match[1], lineNum);
      }
      return;
    }
    if (chip.id.startsWith("hunk:")) {
      const match = chip.id.match(/^hunk:(.+):(\d+)$/);
      if (match && workspaceRoot) {
        const lineNum = Math.max(1, parseInt(match[2], 10) || 1);
        void openWorkspaceFileRef(match[1], lineNum);
      }
      return;
    }
    if (chip.id.startsWith("audit-radar:")) {
      const match = chip.id.match(/^audit-radar:[a-z-]+:(.+):(\d+)$/);
      if (
        match &&
        workspaceRoot &&
        !isVirtualDiffPath(match[1]) &&
        resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, match[1])
      ) {
        const lineNum = Math.max(1, parseInt(match[2], 10) || 1);
        void openWorkspaceFileRef(match[1], lineNum);
      }
      return;
    }
    if (chip.id.startsWith("sast:") || chip.id.startsWith("sast-trace:")) {
      const match = chip.id.match(/^sast(?:-trace)?:(.+):(\d+)$/);
      if (match) {
        if (
          workspaceRoot &&
          !isVirtualDiffPath(match[1]) &&
          resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, match[1])
        ) {
          const lineNum = Math.max(1, parseInt(match[2], 10) || 1);
          void openWorkspaceFileRef(match[1], lineNum);
        }
        return;
      }
    }
    if (chip.id.startsWith("refs:")) {
      const sym = chip.id.slice("refs:".length).trim();
      if (workspaceRoot && sym) {
        setCommandPaletteOpen(true, `#${sym}`);
      }
      return;
    }
    if (chip.id.startsWith("paste:")) {
      return;
    }
    if (chip.kind === "file") {
      if (isVirtualDiffPath(chip.detail)) return;
      const baseDetail = chip.id.startsWith("search:")
        ? chip.detail.replace(/\s+·\s+search\s+".*"$/i, "")
        : chip.detail;
      // Extract path and optional (L12), (L12-L24), or :L12-L24 line reference
      const lineMatch =
        /(?:\s*\(|:)L(\d+)(?:-L\d+)?\)?$/i.exec(baseDetail) ??
        /(?:\s*\(|:)L(\d+)(?:-L\d+)?\)?$/i.exec(chip.label);
      const rawPath = baseDetail.replace(/\s*\(L\d+(?:-L\d+)?\)$/i, "").trim();
      const line = lineMatch ? Number.parseInt(lineMatch[1], 10) : 1;
      void openWorkspaceFileRef(rawPath, line);
      return;
    }
    if (chip.kind === "finding") {
      const fid = chip.id.startsWith("finding:") ? chip.id.slice("finding:".length) : "";
      const found = findings.find((f) => f.id === fid);
      if (found) {
        openSpecialTab("finding", `finding:${found.id}`, `${found.id.toUpperCase()} · ${found.title.slice(0, 22)}`, {
          findingId: found.id,
          subtitle: `CVSS ${found.cvss}`,
        });
        return;
      }
      // SAST chip fallback (`sast:<diag.id>` detail starts with `path/with spaces.ts:line — ...`)
      const sastLoc = /^(.+?):(\d+)(?:\s+—|$)/.exec(chip.detail);
      if (sastLoc && workspaceRoot) {
        const rawRef = sastLoc[1].trim();
        if (
          !isVirtualDiffPath(rawRef) &&
          resolvePathWithinWorkspaceOrMounts(workspaceRoot, canonicalWorkspaceRoot, mountedFolders, rawRef)
        ) {
          void openWorkspaceFileRef(rawRef, Math.max(1, Number.parseInt(sastLoc[2], 10) || 1));
        }
      }
      return;
    }
    if (chip.kind === "http") {
      const hid = chip.id.startsWith("http:") ? chip.id.slice("http:".length) : "";
      const rec = httpRecords.find((r) => r.id === hid);
      if (rec) {
        loadIntoRepeater(rec);
      } else {
        openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder");
      }
      return;
    }
    if (chip.kind === "git-diff") {
      if (shellMode === "harness") {
        focusHarnessInspectorTab("changes");
      } else {
        setActiveView("git");
      }
      return;
    }
    if (chip.kind === "process" || chip.id.startsWith("bg:")) {
      const st = useWorkbenchStore.getState();
      const pid = chip.id.startsWith("proc:")
        ? chip.id.slice("proc:".length)
        : chip.id.startsWith("bg:")
          ? chip.id.slice("bg:".length)
          : "";
      if (pid) st.setSelectedBgProcessId(pid);
      if (st.shellMode === "harness") {
        st.focusHarnessInspectorTab("changes");
      } else {
        st.setActiveBottomTab("processes");
      }
      return;
    }
    if (chip.kind === "terminal") {
      const st = useWorkbenchStore.getState();
      if (st.shellMode === "harness") {
        st.setShellMode("ide");
      }
      st.setBottomOpen(true);
      setActiveBottomTab("terminal");
      return;
    }
    if (chip.kind === "peer") {
      const st = useWorkbenchStore.getState();
      if (chip.id.startsWith("stream:")) {
        const peerId = chip.id.slice("stream:".length);
        if (st.threads.some((th) => th.id === peerId)) {
          st.focusAgentStage({ threadId: peerId });
          return;
        }
      }
      if (st.shellMode === "harness") {
        st.focusHarnessInspectorTab("swarm");
      } else {
        openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
          subtitle: "Multi-Lane Harness & DAG",
        });
      }
    }
  };

  const attachCurrentEditorSelection = (returnTo: "composer" | "trigger" = "composer") => {
    if (!activeEditorSelection) return;
    const { filePath, title, startLine, endLine, text } = activeEditorSelection;
    const lineTag = startLine === endLine ? `L${startLine}` : `L${startLine}-L${endLine}`;
    attachContextChip({
      id: `sel:${filePath}:${startLine}-${endLine}`,
      kind: "file",
      label: `@${title}:${lineTag}`,
      detail: `${filePath} (${lineTag})`,
      payload: text,
    });
    if (returnTo === "trigger") {
      restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
    } else {
      restoreFocusRaf(() => composerRef.current);
    }
  };

  return (
    <aside
      className={`agent-dock ${harnessCenterStage ? "agent-dock--harness-stage" : ""}`}
      style={{
        width: harnessCenterStage ? "100%" : rightWidth,
        flex: harnessCenterStage ? 1 : undefined,
        minWidth: 0,
        position: "relative",
      }}
      aria-label={harnessCenterStage ? "Agentic Harness Mission Stage" : "Persistent Agent Dock"}
    >
      {/* Crisp Zoom-Scaled Thread Header */}
      <div
        style={{
          minHeight: harnessCenterStage
            ? "calc(44px * var(--ui-zoom, 1))"
            : "calc(32px * var(--ui-zoom, 1))",
          flexShrink: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          padding: harnessCenterStage ? "4px 16px" : "2px 8px",
          borderBottom: "1px solid var(--border-hairline)",
          background: harnessCenterStage ? "var(--bg-canvas)" : "var(--bg-void)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: 1 }}>
          {harnessHeaderLeading}
          {!harnessCenterStage &&
            (activeRunId ? (
              <span className="streaming-dot" aria-hidden="true" title="Agent streaming live…" style={{ flexShrink: 0 }} />
            ) : (
              <Bot size={13} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
            ))}
          {renamingThread ? (
            <input
              type="text"
              className="field-input"
              aria-label="Rename active agent thread"
              autoFocus
              value={threadTitleDraft}
              onChange={(e) => setThreadTitleDraft(e.target.value)}
              onBlur={() => {
                if (cancelRenameRef.current) {
                  cancelRenameRef.current = false;
                  return;
                }
                if (threadTitleDraft.trim()) renameThread(activeThread.id, threadTitleDraft);
                setRenamingThread(false);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !isImeComposing(e)) {
                  e.preventDefault();
                  e.stopPropagation();
                  cancelRenameRef.current = true;
                  if (threadTitleDraft.trim()) renameThread(activeThread.id, threadTitleDraft);
                  setRenamingThread(false);
                  restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
                } else if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  cancelRenameRef.current = true;
                  setRenamingThread(false);
                  restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
                }
              }}
              style={{ height: "calc(24px * var(--ui-zoom, 1))", padding: "0 8px" }}
            />
          ) : harnessCenterStage ? (
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                minWidth: 0,
                flex: 1,
                gap: 1,
              }}
              onDoubleClick={() => {
                setThreadTitleDraft(activeThread.title);
                setRenamingThread(true);
              }}
              title={`${activeThread.title} (double-click to rename)`}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                {activeRunId && (
                  <span className="streaming-dot" aria-hidden="true" title="Running" style={{ flexShrink: 0 }} />
                )}
                <span
                  style={{
                    fontSize: "var(--fs-md)",
                    fontWeight: 500,
                    color: "var(--ink-primary)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                    minWidth: 0,
                  }}
                >
                  {activeThread.title}
                </span>
              </div>
            </div>
          ) : (
            <div style={{ flex: 1, minWidth: 0, overflow: "hidden" }}>
              <Dropdown
                compact
                value={activeThread.id}
                onChange={setActiveThread}
                ariaLabel="Select chat"
                options={sortedThreads.map((t) => {
                  const awaitingApproval = t.messages.some((m) =>
                    m.toolCalls?.some((tc) => tc.status === "awaiting-approval")
                  );
                  const unseen = t.id !== activeThread.id ? agentActivity.threadUnseen[t.id] : undefined;
                  return {
                    value: t.id,
                    label: t.title,
                    sublabel: `${t.config.provider}/${t.config.customModelOverride.trim() || t.config.modelId || "auto"} (${t.messages.length} messages)`,
                    badge: awaitingApproval
                      ? "Approval"
                      : unseen
                        ? unseen.count > 1
                          ? `${unseen.count} new`
                          : "New"
                        : undefined,
                  };
                })}
              />
            </div>
          )}
        </div>

        {!renamingThread && (
        <div
          className="scroll-strip"
          role="region"
          aria-label="Agent thread controls"
          tabIndex={0}
          style={{
            display: "flex",
            alignItems: "center",
            gap: 3,
            flexShrink: 0,
            maxWidth: "66%",
          }}
        >
          {(() => {
            const bgLiveIds = Object.keys(activeRunIdsByThread).filter((id) => id !== activeThread.id);
            if (bgLiveIds.length === 0) return null;
            const swarmOwnedSet = new Set<string>();
            for (const sw of swarmSessions) {
              if (sw.coordinatorThreadId) swarmOwnedSet.add(sw.coordinatorThreadId);
              for (const lane of sw.lanes) swarmOwnedSet.add(lane.threadId);
            }
            const hasSwarmBg = bgLiveIds.some((id) => swarmOwnedSet.has(id));
            return (
              <button
                type="button"
                className="pill-btn gold-outline"
                style={{ padding: "1px 5px", gap: 3, fontSize: "var(--fs-2xs)", flexShrink: 0 }}
                aria-label={
                  hasSwarmBg
                    ? `${bgLiveIds.length} background swarm lane${bgLiveIds.length === 1 ? "" : "s"} running. Open Agent Swarm view`
                    : `${bgLiveIds.length} background agent chat${bgLiveIds.length === 1 ? "" : "s"} running. Jump to live chat`
                }
                title={
                  hasSwarmBg
                    ? `${bgLiveIds.length} parallel swarm lane${bgLiveIds.length === 1 ? "" : "s"} streaming in background — click to view Swarm Board`
                    : `${bgLiveIds.length} standalone chat${bgLiveIds.length === 1 ? "" : "s"} streaming in background — click to switch`
                }
                onClick={() => {
                  if (hasSwarmBg) {
                    openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                      subtitle: "Multi-Lane Harness & DAG",
                    });
                  } else {
                    setActiveThread(bgLiveIds[0]!);
                  }
                }}
              >
                <span aria-hidden="true" className="streaming-dot" style={{ width: 5, height: 5, flexShrink: 0 }} />
                <span>{hasSwarmBg ? `${bgLiveIds.length}L` : `${bgLiveIds.length} live`}</span>
              </button>
            );
          })()}
          <button
            type="button"
            className="icon-btn"
            onClick={() => createNewThread()}
            aria-label={tI18n("agent.newThread")}
            title={tI18n("agent.newThread")}
          >
            <Plus size={13} aria-hidden="true" />
          </button>

          <button
            ref={threadMenuBtnRef}
            type="button"
            className={`icon-btn ${threadMenuPos ? "active" : ""}`}
            aria-label="Thread actions"
            aria-haspopup="menu"
            aria-expanded={!!threadMenuPos}
            title="Thread Actions (Search, Outline, Rename, Compact, Export, Delete)"
            onClick={(e) => {
              const wasOpen = !!threadMenuPos;
              const rect = e.currentTarget.getBoundingClientRect();
              closeAllDockPopovers();
              if (!wasOpen) {
                setThreadMenuPos({ x: rect.right - 200, y: rect.bottom + 4 });
              }
            }}
          >
            <MoreHorizontal size={13} aria-hidden="true" />
          </button>
          {harnessHeaderTrailing}
        </div>
        )}
      </div>

      {/* Sleek 1-Line Parent Breadcrumb when inspecting/steering a nested Sub-Agent thread */}
      {activeThread.parentThreadId && (() => {
        const parentThread = threads.find((t) => t.id === activeThread.parentThreadId);
        const subRunning = Boolean(activeRunIdsByThread[activeThread.id] || compactingThreads[activeThread.id]);
        const subCompactingOnly = Boolean(compactingThreads[activeThread.id] && !activeRunIdsByThread[activeThread.id]);
        const subModel = activeThread.config.customModelOverride.trim() || activeThread.config.modelId;
        return (
          <nav
            aria-label="Sub-agent parent thread navigation"
            style={{
              padding: "4px 8px",
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-surface)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 6,
              fontSize: "var(--fs-2xs)",
              flexShrink: 0,
            }}
          >
            <button
              ref={parentBreadcrumbBtnRef}
              type="button"
              className="tool-inline-action"
              onClick={() => {
                if (parentThread) {
                  useWorkbenchStore.getState().focusAgentStage({ threadId: parentThread.id });
                  restoreFocusRaf(() => composerRef.current);
                }
              }}
              disabled={!parentThread}
              title={parentThread ? `Back to parent thread: ${parentThread.title}` : "Parent thread unavailable"}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                flex: "1 1 auto",
                minWidth: 0,
                maxWidth: "100%",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              <ArrowLeft size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {parentThread ? `Parent: ${parentThread.title}` : "Sub-Agent Thread"}
              </span>
            </button>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 1, minWidth: 0, marginLeft: "auto" }}>
              {subModel && (
                <span
                  className="mono"
                  style={{
                    fontSize: "var(--fs-2xs)",
                    color: "var(--ink-muted)",
                    maxWidth: "min(calc(110px * var(--ui-zoom, 1)), 38%)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                  title={`Sub-agent model: ${activeThread.config.provider}/${subModel}`}
                >
                  {subModel}
                </span>
              )}
              {subRunning ? (
                <button
                  type="button"
                  className="tool-inline-action"
                  style={{ color: "var(--sev-critical)", flexShrink: 0 }}
                  onClick={() => {
                    useWorkbenchStore.getState().stopThreadRun(activeThread.id);
                    restoreFocusRaf(
                      () => parentBreadcrumbBtnRef.current,
                      () => composerRef.current,
                      { onlyIfDropped: true }
                    );
                  }}
                  title={
                    subCompactingOnly
                      ? "Cancel sub-agent context compaction"
                      : "Stop only this sub-agent (parent session continues)"
                  }
                >
                  {subCompactingOnly ? "Cancel Compaction" : "Stop Sub-Agent"}
                </button>
              ) : activeThread.subagentStatus ? (
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                  {activeThread.subagentStatus}
                </span>
              ) : null}
            </span>
          </nav>
        );
      })()}

      {/* Sleek 1-Line Swarm Lane / Coordinator Breadcrumb when inspecting a Swarm thread */}
      {!activeThread.parentThreadId && activeThread.swarmId && (() => {
        const ownerSwarm = swarmSessions.find((sw) => sw.id === activeThread.swarmId);
        if (!ownerSwarm) return null;
        const ownerLane = ownerSwarm.lanes.find((l) => l.threadId === activeThread.id);
        const laneRunning = Boolean(activeRunIdsByThread[activeThread.id] || compactingThreads[activeThread.id]);
        const laneCompactingOnly = Boolean(compactingThreads[activeThread.id] && !activeRunIdsByThread[activeThread.id]);
        return (
          <nav
            aria-label="Swarm session lane navigation"
            style={{
              padding: "4px 8px",
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-surface)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 6,
              fontSize: "var(--fs-2xs)",
              flexShrink: 0,
            }}
          >
            <button
              type="button"
              className="tool-inline-action"
              onClick={() => {
                useWorkbenchStore.getState().selectSwarmSession(ownerSwarm.id);
                openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                  subtitle: "Multi-Lane Harness & DAG",
                });
              }}
              title={`Open Swarm Hub for "${ownerSwarm.title}"`}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                flex: "1 1 auto",
                minWidth: 0,
                maxWidth: "100%",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              <ArrowLeft size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                Swarm: {ownerSwarm.title}
                {ownerLane ? ` — L${ownerLane.index}: ${ownerLane.title}` : " — Coordinator"}
              </span>
            </button>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0, marginLeft: "auto" }}>
              {ownerLane && ownerSwarm.coordinatorThreadId && (
                <button
                  type="button"
                  className="tool-inline-action"
                  onClick={() => {
                    useWorkbenchStore.getState().focusAgentStage({ threadId: ownerSwarm.coordinatorThreadId });
                  }}
                  title="Jump to Swarm Coordinator / Synthesis thread"
                >
                  Coordinator
                </button>
              )}
              {laneRunning ? (
                <button
                  type="button"
                  className="tool-inline-action"
                  style={{ color: "var(--sev-critical)" }}
                  onClick={() => useWorkbenchStore.getState().stopThreadRun(activeThread.id)}
                  title={laneCompactingOnly ? "Cancel lane compaction" : "Stop only this lane"}
                >
                  {laneCompactingOnly ? "Cancel Compaction" : ownerLane ? "Stop Lane" : "Stop"}
                </button>
              ) : ownerLane && (ownerLane.status === "paused" || ownerLane.status === "error") ? (
                <button
                  type="button"
                  className="tool-inline-action"
                  style={{ color: "var(--accent-gold)" }}
                  onClick={() => useWorkbenchStore.getState().resumeSwarmLane(ownerSwarm.id, ownerLane.id)}
                  title={`Resume Lane ${ownerLane.index} from current progress`}
                >
                  Resume Lane
                </button>
              ) : ownerLane ? (
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                  {ownerLane.status}
                </span>
              ) : null}
            </span>
          </nav>
        );
      })()}

      {/* 1-Click Lyber.ai Quick-Connect Strip when Default Provider has no Keychain credential yet */}
      {cfg.provider === "lyber" &&
        lyberAccountStatus !== null &&
        !lyberAccountStatus.hasStoredKey &&
        !isSyncingProvider && (
          <div
            role="region"
            aria-label="Connect Lyber.ai recommended provider"
            style={{
              padding: "5px 8px",
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-surface)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              flexWrap: "wrap",
              fontSize: "var(--fs-2xs)",
              flexShrink: 0,
            }}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "var(--ink-primary)", minWidth: 0 }}>
              <KeyRound size={11} aria-hidden="true" color="var(--ink-secondary)" style={{ flexShrink: 0 }} />
              <span
                style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                title={
                  lyberAccountStatus?.detectedLocalHint
                    ? `Lyber.ai key detected (${lyberAccountStatus.detectedLocalHint})`
                    : "Connect Lyber.ai"
                }
              >
                {lyberAccountStatus?.detectedLocalHint
                  ? `Lyber.ai key detected (${lyberAccountStatus.detectedLocalHint})`
                  : "Connect Lyber.ai"}
              </span>
            </span>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
              {lyberAccountStatus?.detectedLocalSource && (
                <button
                  type="button"
                  className="pill-btn gold"
                  onClick={() => {
                    void connectDetectedLocalLyberKey().finally(() => {
                      restoreFocusRaf(() => composerRef.current, undefined, {
                        onlyIfDropped: true,
                        preventScroll: true,
                      });
                    });
                  }}
                >
                  Connect in 1 Click
                </button>
              )}
              <button
                type="button"
                className={`pill-btn ${lyberAccountStatus?.detectedLocalSource ? "" : "gold"}`}
                disabled={signingInLyber}
                onClick={() => {
                  void signInWithLyberAccount().finally(() => {
                    restoreFocusRaf(() => composerRef.current, undefined, {
                      onlyIfDropped: true,
                      preventScroll: true,
                    });
                  });
                }}
              >
                <KeyRound size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{signingInLyber ? "Approve in browser…" : "Sign in with Lyber.ai"}</span>
              </button>
              {signingInLyber && (
                <>
                  <button
                    type="button"
                    className="pill-btn"
                    disabled={reopeningLyber}
                    onClick={() => {
                      void reopenLyberSignInAccount().finally(() => {
                        restoreFocusRaf(() => composerRef.current, undefined, {
                          onlyIfDropped: true,
                          preventScroll: true,
                        });
                      });
                    }}
                    title="Already signed into Lyber.ai via Google/Email and saw 'link expired'? Re-open the active approval page."
                  >
                    Re-open Approval
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      void cancelLyberSignInAccount().finally(() => {
                        restoreFocusRaf(() => composerRef.current, undefined, {
                          onlyIfDropped: true,
                          preventScroll: true,
                        });
                      });
                    }}
                  >
                    Cancel
                  </button>
                </>
              )}
              <button
                type="button"
                className="pill-btn"
                onClick={() => openSettingsAtSection("providers")}
              >
                Keys
              </button>
            </div>
          </div>
        )}

      {/* Contextual Lyber.ai Exhausted Balance / Invalid Key Strip (only shown when stored key fails or hits $0) */}
      {cfg.provider === "lyber" &&
        lyberAccountStatus?.hasStoredKey &&
        !isSyncingProvider &&
        (lyberAccountStatus.connected === false ||
          (typeof lyberAccountStatus.availableMicroUsdc === "number" &&
            lyberAccountStatus.availableMicroUsdc <= 0)) && (
          <div
            role="alert"
            style={{
              padding: "5px 8px",
              borderBottom: "1px solid color-mix(in srgb, var(--sev-high) 42%, transparent)",
              background: "color-mix(in srgb, var(--sev-high) 10%, var(--bg-surface))",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              flexWrap: "wrap",
              fontSize: "var(--fs-2xs)",
              flexShrink: 0,
            }}
          >
            <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
              {lyberAccountStatus.connected === false
                ? `Lyber.ai key needs attention${lyberAccountStatus.error ? `: ${lyberAccountStatus.error.slice(0, 90)}` : ""}`
                : "Lyber.ai balance is $0.00 — add credits or switch provider to run turns."}
            </span>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%" }}>
              {lyberAccountStatus.connected === false ? (
                <>
                  <button
                    type="button"
                    className="code-action-btn gold"
                    disabled={signingInLyber}
                    onClick={() => void signInWithLyberAccount()}
                  >
                    {signingInLyber ? "Approve in browser…" : "Reconnect with Lyber.ai"}
                  </button>
                  {signingInLyber && (
                    <>
                      <button
                        type="button"
                        className="code-action-btn"
                        disabled={reopeningLyber}
                        onClick={() => {
                          void reopenLyberSignInAccount().finally(() => {
                            restoreFocusRaf(() => composerRef.current, undefined, {
                              onlyIfDropped: true,
                              preventScroll: true,
                            });
                          });
                        }}
                        title="Already signed into Lyber.ai via Google/Email and saw 'link expired'? Re-open the active approval page."
                      >
                        Re-open Approval
                      </button>
                      <button
                        type="button"
                        className="code-action-btn"
                        onClick={() => {
                          void cancelLyberSignInAccount().finally(() => {
                            restoreFocusRaf(() => composerRef.current, undefined, {
                              onlyIfDropped: true,
                              preventScroll: true,
                            });
                          });
                        }}
                      >
                        Cancel
                      </button>
                    </>
                  )}
                </>
              ) : (
                <button
                  type="button"
                  className="code-action-btn gold"
                  onClick={() => {
                    ipc.openExternalUrl("https://www.lyber.ai/dashboard/billing/").catch(() => {});
                  }}
                >
                  Add Credits ↗
                </button>
              )}
              <button
                type="button"
                className="code-action-btn"
                onClick={() => openSettingsAtSection("providers")}
              >
                Open Providers
              </button>
            </div>
          </div>
        )}

      <ContextMenu
        open={!!threadMenuPos}
        x={threadMenuPos?.x ?? 0}
        y={threadMenuPos?.y ?? 0}
        items={threadMenuItems}
        onClose={() => setThreadMenuPos(null)}
        ariaLabel="Agent thread actions menu"
      />

      {/* Sticky Active OR Background Thread Awaiting Permission Alert Banner */}
      {(() => {
        const pausedThreads = sortedThreads.filter((t) =>
          t.messages.some((m) => m.toolCalls?.some((tc) => tc.status === "awaiting-approval"))
        );
        if (pausedThreads.length === 0) return null;
        // Prioritize active thread if awaiting (so scrolled-up operators always see a sticky Review banner), otherwise first background thread
        const targetPaused =
          pausedThreads.find((t) => t.id === activeThread.id) ?? pausedThreads[0];
        const isSelf = targetPaused.id === activeThread.id;
        const pausedTc = targetPaused.messages
          .flatMap((m) => m.toolCalls ?? [])
          .find((tc) => tc.status === "awaiting-approval");
        const extraCount = pausedThreads.length - 1;
        return (
          <div
            role="status"
            style={{
              padding: "5px 8px",
              borderBottom: "1px solid var(--accent-gold-edge)",
              background: "var(--accent-gold-wash)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              flexWrap: "wrap",
              fontSize: "var(--fs-2xs)",
              flexShrink: 0,
            }}
          >
            <span style={{ color: "var(--ink-primary)", minWidth: 0, flex: "1 1 180px", overflow: "hidden", textOverflow: "ellipsis" }}>
              <strong>{isSelf ? "Approval needed" : targetPaused.title}</strong>
              {pausedTc ? ` · ${pausedTc.toolName}` : " awaiting permission"}
              {pausedTc && (pausedTc.summary || pausedTc.argsPreview) && (
                <span className="mono" style={{ color: "var(--ink-secondary)", marginLeft: 5 }}>
                  {(pausedTc.summary || pausedTc.argsPreview || "").slice(0, 96)}
                </span>
              )}
              {extraCount > 0 ? ` (+${extraCount} more thread${extraCount === 1 ? "" : "s"})` : ""}
            </span>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%" }}>
              <button
                type="button"
                className="code-action-btn"
                onClick={() => {
                  if (!isSelf) {
                    setActiveThread(targetPaused.id);
                  }
                  if (pausedTc) {
                    useWorkbenchStore.getState().requestScrollToToolCall(pausedTc.id);
                  }
                }}
              >
                {isSelf ? "Jump to Card ↓" : "Review →"}
              </button>
              {pausedTc?.approvalId && (
                <>
                  <button
                    type="button"
                    className="code-action-btn danger"
                    onClick={() => {
                      resolveToolApproval(pausedTc.approvalId!, false);
                      restoreFocusRaf(() => composerRef.current, undefined, {
                        onlyIfDropped: true,
                        preventScroll: true,
                      });
                    }}
                  >
                    Deny
                  </button>
                  <button
                    type="button"
                    className="code-action-btn"
                    onClick={() => {
                      if (!isSelf) {
                        pendingDenyThreadRef.current = {
                          threadId: targetPaused.id,
                          approvalId: pausedTc.approvalId!,
                        };
                        setActiveThread(targetPaused.id);
                      } else {
                        setDenyFeedbackApprovalId(pausedTc.approvalId!);
                        setDenyFeedbackText("");
                      }
                      useWorkbenchStore.getState().requestScrollToToolCall(pausedTc.id);
                    }}
                  >
                    Deny & Steer…
                  </button>
                  <button
                    type="button"
                    className="code-action-btn"
                    onClick={() => {
                      resolveToolApproval(pausedTc.approvalId!, true);
                      restoreFocusRaf(() => composerRef.current, undefined, {
                        onlyIfDropped: true,
                        preventScroll: true,
                      });
                    }}
                  >
                    Allow Once
                  </button>
                  <button
                    type="button"
                    className="code-action-btn"
                    title={`Always allow ${pausedTc.toolName} in this session`}
                    onClick={() => {
                      resolveToolApproval(pausedTc.approvalId!, true, { alwaysAllowTool: true });
                      pushToast("info", `Always allowing ${pausedTc.toolName} in this session`);
                      restoreFocusRaf(() => composerRef.current, undefined, {
                        onlyIfDropped: true,
                        preventScroll: true,
                      });
                    }}
                  >
                    Always Allow
                  </button>
                </>
              )}
              <button
                type="button"
                className="code-action-btn gold"
                disabled={Boolean(approvingFullAutoIds[pausedTc?.approvalId || `thread:${targetPaused.id}`])}
                title="Approve pending tool & switch to Full Auto (Always Allow)"
                onClick={() => {
                  const key = pausedTc?.approvalId || `thread:${targetPaused.id}`;
                  if (approvingFullAutoIdsRef.current.has(key)) return;
                  void handleApproveAndFullAutoSafe(pausedTc?.approvalId, targetPaused.id).then(() => {
                    if (mountedRef.current) {
                      pushToast("success", `Approved & switched "${targetPaused.title}" to Full Auto`);
                    }
                  });
                  restoreFocusRaf(() => composerRef.current, undefined, {
                    onlyIfDropped: true,
                    preventScroll: true,
                  });
                }}
              >
                {approvingFullAutoIds[pausedTc?.approvalId || `thread:${targetPaused.id}`]
                  ? "Approving…"
                  : "Allow & Full Auto"}
              </button>
            </div>
          </div>
        );
      })()}

      {confirmDeleteThread && (
        <div
          role="alert"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              setConfirmDeleteThread(false);
              restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
            }
          }}
          style={{
            padding: "6px 8px",
            borderBottom: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
            background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 6,
            flexWrap: "wrap",
            fontSize: "var(--fs-xs)",
            flexShrink: 0,
          }}
        >
          <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
            {activeCoordSwarm ? (
              <>
                Delete swarm <strong>{activeCoordSwarm.title}</strong> ({activeCoordSwarm.lanes.length} lane{activeCoordSwarm.lanes.length === 1 ? "" : "s"} &amp; coordinator)?
              </>
            ) : threads.length <= 1 ? (
              <>
                Reset <strong>{activeThread.title}</strong> and start a fresh empty session?
              </>
            ) : (
              <>
                Delete thread <strong>{activeThread.title}</strong> ({activeThread.messages.length} message{activeThread.messages.length === 1 ? "" : "s"})?
              </>
            )}
          </span>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
            <button
              type="button"
              className="pill-btn"
              autoFocus
              onClick={() => {
                setConfirmDeleteThread(false);
                restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
              }}
            >
              Cancel
            </button>
            <button
              type="button"
              className="pill-btn danger"
              onClick={() => {
                setConfirmDeleteThread(false);
                deleteThread(activeThread.id);
                restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
              }}
            >
              {activeCoordSwarm ? "Delete Swarm" : threads.length <= 1 ? "Reset" : "Confirm Delete"}
            </button>
          </div>
        </div>
      )}

      {/* Compact In-Dock Thread Branch Comparison Bar */}
      {compareThreadOpen && effectiveCompareTarget && (
        <div
          id="agent-thread-compare-bar"
          role="region"
          aria-label="Compare active thread with another thread"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              setCompareThreadOpen(false);
              restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
            }
          }}
          style={{
            padding: "6px 7px",
            borderBottom: "1px solid var(--border-hairline)",
            background: "var(--bg-canvas)",
            display: "flex",
            flexDirection: "column",
            gap: 5,
            flexShrink: 0,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
            <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 4, minWidth: 0 }}>
              <FileDiff size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                Compare Against Thread
              </span>
            </span>
            <button
              type="button"
              className="icon-btn"
              style={{
                width: "calc(18px * var(--ui-zoom, 1))",
                height: "calc(18px * var(--ui-zoom, 1))",
                flexShrink: 0,
              }}
              aria-label="Close thread comparison bar"
              title="Close (Esc)"
              onClick={() => {
                setCompareThreadOpen(false);
                restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
              }}
            >
              <X size={11} aria-hidden="true" />
            </button>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap", minWidth: 0 }}>
            <div style={{ flex: "1 1 min(calc(130px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}>
              <Dropdown
                compact
                ariaLabel="Select baseline thread to compare against active thread"
                value={effectiveCompareTarget.id}
                onChange={(v) => setCompareTargetId(v)}
                options={comparableThreads.map((t) => ({
                  value: t.id,
                  label: t.title,
                  sublabel: `${t.messages.length} msgs · ${t.config.provider}/${t.config.customModelOverride.trim() || t.config.modelId || "auto"}`,
                }))}
              />
            </div>
            <button
              ref={compareDiffBtnRef}
              type="button"
              className="pill-btn gold-outline"
              style={{ flexShrink: 0 }}
              onClick={() => {
                const safeBase = effectiveCompareTarget.id.replace(/[^a-zA-Z0-9_-]/g, "_");
                const safeCur = activeThread.id.replace(/[^a-zA-Z0-9_-]/g, "_");
                const virtualPath = `thread-compare-${safeBase}-${safeCur}.md`;
                const title = `Diff: ${effectiveCompareTarget.title.slice(0, 16)} ↔ ${activeThread.title.slice(0, 16)}`;
                openDiffTab(
                  title,
                  virtualPath,
                  buildThreadDiffDocument(effectiveCompareTarget),
                  buildThreadDiffDocument(activeThread)
                );
                setCompareThreadOpen(false);
                pushToast("info", `Opened diff: ${effectiveCompareTarget.title} vs ${activeThread.title}`);
                announce(`Opened diff comparing ${effectiveCompareTarget.title} and ${activeThread.title}`);
                restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
              }}
            >
              <FileDiff size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Compare diff</span>
            </button>
          </div>
        </div>
      )}

      {/* Compact In-Dock Thread Message Search Bar */}
      {threadSearchOpen && (
        <div
          id="agent-thread-search"
          role="search"
          aria-label="Search active agent thread"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              setThreadSearchOpen(false);
              setThreadSearchQuery("");
              restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
            }
          }}
          style={{
            padding: "5px 7px",
            borderBottom: "1px solid var(--border-hairline)",
            background: "var(--bg-canvas)",
            display: "flex",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 4,
            flexShrink: 0,
          }}
        >
          <div
            style={{
              position: "relative",
              flex: "1 1 min(calc(110px * var(--ui-zoom, 1)), 100%)",
              minWidth: 0,
              display: "flex",
              alignItems: "center",
            }}
          >
            <input
              ref={threadSearchInputRef}
              type="text"
              className="field-input mono"
              aria-label="Search messages, reasoning, and tool calls in this thread"
              placeholder="Search thread messages…"
              value={threadSearchQuery}
              onFocus={(e) => e.currentTarget.select()}
              onChange={(e) => {
                setThreadSearchQuery(e.target.value);
                setThreadMatchIdx(0);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !isImeComposing(e)) {
                  e.preventDefault();
                  stepThreadMatch(e.shiftKey ? -1 : 1);
                }
              }}
              style={{
                width: "100%",
                minWidth: 0,
                height: "calc(21px * var(--ui-zoom, 1))",
                fontSize: "var(--fs-xs)",
                paddingRight: threadSearchQuery ? "calc(22px * var(--ui-zoom, 1))" : undefined,
              }}
            />
            {threadSearchQuery && (
              <button
                type="button"
                className="icon-btn"
                aria-label="Clear thread search query"
                title="Clear search query"
                onClick={() => {
                  setThreadSearchQuery("");
                  setThreadMatchIdx(0);
                  restoreFocusRaf(() => threadSearchInputRef.current);
                }}
                style={{
                  position: "absolute",
                  right: 2,
                  width: "calc(18px * var(--ui-zoom, 1))",
                  height: "calc(18px * var(--ui-zoom, 1))",
                }}
              >
                <X size={10} aria-hidden="true" />
              </button>
            )}
          </div>
          <span
            role="status"
            aria-live="polite"
            className="mono"
            style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0, whiteSpace: "nowrap" }}
          >
            {trimmedThreadSearch
              ? matchedMessageIds.length > 0
                ? `${(threadMatchIdx % matchedMessageIds.length) + 1}/${matchedMessageIds.length}`
                : "0 hits"
              : `${activeThread.messages.length} msgs`}
          </span>
          <button
            type="button"
            className="icon-btn"
            disabled={matchedMessageIds.length === 0}
            aria-label="Previous matching message"
            title="Previous Match (Shift+Enter)"
            onClick={() => stepThreadMatch(-1)}
          >
            <ChevronUp size={11} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="icon-btn"
            disabled={matchedMessageIds.length === 0}
            aria-label="Next matching message"
            title="Next Match (Enter)"
            onClick={() => stepThreadMatch(1)}
          >
            <ChevronDown size={11} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="icon-btn"
            aria-label="Close thread search"
            title="Close Search (Esc)"
            onClick={() => {
              setThreadSearchOpen(false);
              setThreadSearchQuery("");
              restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
            }}
          >
            <X size={11} aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Floating Per-Turn Jump Outline & Latency/Cache Inspector Popover */}
      {turnOutlineOpen && turnOutline && (
        <div
          id="agent-turn-outline-panel"
          ref={turnOutlinePopoverRef}
          className="floating-popover"
          role="dialog"
          aria-label="Turn outline and latency inspector"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              setTurnOutlineOpen(false);
              restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
            }
          }}
          style={{
            top: harnessCenterStage ? "calc(46px * var(--ui-zoom, 1))" : "calc(32px * var(--ui-zoom, 1))",
            left: 8,
            right: 8,
            maxWidth: harnessCenterStage ? "min(calc(540px * var(--ui-zoom, 1)), calc(100% - 16px))" : undefined,
            marginLeft: harnessCenterStage ? "auto" : undefined,
            padding: 9,
            maxHeight: "min(calc(340px * var(--ui-zoom, 1)), 60vh)",
            overflowY: "auto",
            zIndex: 92,
            display: "flex",
            flexDirection: "column",
            gap: 7,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
            <span className="eyebrow" style={{ color: "var(--accent-gold)" }}>
              Turn Outline &amp; Telemetry ({turnOutline.turns.length})
            </span>
            <button
              ref={turnOutlineCloseBtnRef}
              type="button"
              className="icon-btn"
              onClick={() => {
                setTurnOutlineOpen(false);
                restoreFocusRaf(() => threadMenuBtnRef.current, () => composerRef.current);
              }}
              aria-label="Close turn outline"
            >
              <X size={12} aria-hidden="true" />
            </button>
          </div>

          {turnOutline.turns.length > 0 && (
            <div
              className="mono"
              style={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                gap: "4px 8px",
                padding: "5px 7px",
                borderRadius: 4,
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-hairline)",
                fontSize: "var(--fs-2xs)",
                color: "var(--ink-secondary)",
              }}
            >
              <span>Total {formatTurnTokenShort(turnOutline.totalTokens)} tok</span>
              {turnOutline.overallCacheHitPct !== null && (
                <span
                  style={{
                    color: turnOutline.overallCacheHitPct >= 40 ? "var(--sev-ok)" : "var(--ink-secondary)",
                  }}
                >
                  Cache {turnOutline.overallCacheHitPct}%
                </span>
              )}
              {turnOutline.avgTtftMs !== null && (
                <span
                  style={{
                    color:
                      classifyTtftGrade(turnOutline.avgTtftMs) === "fast"
                        ? "var(--sev-ok)"
                        : classifyTtftGrade(turnOutline.avgTtftMs) === "slow"
                          ? "var(--sev-high)"
                          : "var(--accent-gold)",
                  }}
                >
                  Avg TTFT {turnOutline.avgTtftMs}ms
                </span>
              )}
              {turnOutline.avgTokensPerSec !== null && (
                <span>{turnOutline.avgTokensPerSec} tok/s</span>
              )}
              {turnOutline.totalToolCalls > 0 && (
                <span>
                  {turnOutline.totalToolCalls} {turnOutline.totalToolCalls === 1 ? "tool" : "tools"}
                </span>
              )}
            </div>
          )}

          {turnOutline.turns.length === 0 ? (
            <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: "6px 2px" }}>
              No turns recorded in this thread yet. Send a prompt to inspect per-turn TTFT, cache hit %, and tool latency.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              {turnOutline.turns.map((turn) => {
                const ttftGrade = classifyTtftGrade(turn.ttftMs);
                const ttftColor =
                  ttftGrade === "fast"
                    ? "var(--sev-ok)"
                    : ttftGrade === "slow"
                      ? "var(--sev-high)"
                      : "var(--accent-gold)";
                return (
                  <button
                    key={`${turn.turnNumber}-${turn.jumpMessageId}`}
                    type="button"
                    className="ide-card-btn"
                    style={{
                      width: "100%",
                      textAlign: "left",
                      padding: "6px 8px",
                      display: "flex",
                      flexDirection: "column",
                      gap: 3,
                      minWidth: 0,
                    }}
                    title={`Jump to Turn #${turn.turnNumber}: ${turn.promptPreview}`}
                    onClick={() => {
                      const targetId =
                        msgRefs.current[turn.jumpMessageId]
                          ? turn.jumpMessageId
                          : turn.assistantMessageId && msgRefs.current[turn.assistantMessageId]
                            ? turn.assistantMessageId
                            : turn.jumpMessageId;
                      setTurnOutlineOpen(false);
                      restoreFocusRaf(
                        () => threadMenuBtnRef.current,
                        () => composerRef.current,
                        { preventScroll: true }
                      );
                      setHighlightedMsgId(targetId);
                      if (highlightTimerRef.current) clearTimeout(highlightTimerRef.current);
                      highlightTimerRef.current = setTimeout(() => {
                        highlightTimerRef.current = null;
                        setHighlightedMsgId((cur) => (cur === targetId ? null : cur));
                      }, 1800);
                      if (scrollRafRef.current !== null) {
                        cancelAnimationFrame(scrollRafRef.current);
                      }
                      scrollRafRef.current = requestAnimationFrame(() => {
                        scrollRafRef.current = null;
                        if (!mountedRef.current) return;
                        msgRefs.current[targetId]?.scrollIntoView({
                          behavior: prefersReducedMotion() ? "auto" : "smooth",
                          block: "center",
                        });
                      });
                      announce(`Jumped to turn ${turn.turnNumber}`, "verbose");
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, width: "100%" }}>
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          fontWeight: 700,
                          color: "var(--accent-gold)",
                          flexShrink: 0,
                        }}
                      >
                        #{turn.turnNumber}
                      </span>
                      <span
                        style={{
                          minWidth: 0,
                          flex: 1,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                          fontSize: "var(--fs-xs)",
                          color: "var(--ink-primary)",
                        }}
                      >
                        {turn.promptPreview}
                      </span>
                      {turn.status === "streaming" ? (
                        <span
                          className="mono"
                          style={{ fontSize: "var(--fs-2xs)", color: "var(--accent-gold)", flexShrink: 0 }}
                        >
                          LIVE
                        </span>
                      ) : turn.status === "error" ? (
                        <span
                          className="mono"
                          style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)", flexShrink: 0 }}
                        >
                          ERR
                        </span>
                      ) : turn.timestamp ? (
                        <span
                          className="mono"
                          style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}
                        >
                          {turn.timestamp}
                        </span>
                      ) : null}
                    </div>
                    <div
                      className="mono"
                      style={{
                        display: "flex",
                        flexWrap: "wrap",
                        alignItems: "center",
                        columnGap: 6,
                        rowGap: 2,
                        fontSize: "var(--fs-2xs)",
                        color: "var(--ink-muted)",
                      }}
                    >
                      {turn.ttftMs !== null && (
                        <span style={{ color: ttftColor }}>TTFT {turn.ttftMs}ms</span>
                      )}
                      {turn.tokensPerSec !== null && <span>{turn.tokensPerSec} t/s</span>}
                      {turn.cacheHitPct !== null && (
                        <span
                          style={{
                            color: turn.cacheHitPct >= 40 ? "var(--sev-ok)" : "var(--ink-secondary)",
                          }}
                        >
                          Cache {turn.cacheHitPct}%
                        </span>
                      )}
                      {turn.totalTokens > 0 && <span>{formatTurnTokenShort(turn.totalTokens)} tok</span>}
                      {turn.reasoningDurationSec !== null && (
                        <span>Think {turn.reasoningDurationSec}s</span>
                      )}
                      {turn.toolCount > 0 && (
                        <span
                          style={{
                            color: turn.toolErrors > 0 ? "var(--sev-critical)" : "var(--ink-secondary)",
                          }}
                        >
                          {turn.toolCount} {turn.toolCount === 1 ? "tool" : "tools"}
                          {turn.totalToolDurationMs > 0 ? ` (${turn.totalToolDurationMs}ms)` : ""}
                          {turn.toolErrors > 0 ? ` · ${turn.toolErrors} err` : ""}
                        </span>
                      )}
                      {turn.totalTokens === 0 && turn.toolCount === 0 && turn.ttftMs === null && (
                        <span>{turn.status === "streaming" ? "Awaiting first token…" : "Pending response"}</span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Floating Agent Configuration Dropdown Panel */}
      {configOpen && (
        <div
          id="agent-config-panel"
          ref={configPopoverRef}
          className="floating-popover"
          role="dialog"
          aria-label="Agent Configuration Panel"
          style={{
            top: harnessCenterStage ? "calc(46px * var(--ui-zoom, 1))" : "calc(34px * var(--ui-zoom, 1))",
            left: 7,
            right: 7,
            maxWidth: harnessCenterStage ? "min(calc(540px * var(--ui-zoom, 1)), calc(100% - 14px))" : undefined,
            marginLeft: harnessCenterStage ? "auto" : undefined,
            padding: 11,
            maxHeight: "calc(100% - calc(88px * var(--ui-zoom, 1)))",
            overflowY: "auto",
            display: "flex",
            flexDirection: "column",
            gap: 9,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <span className="eyebrow" style={{ color: "var(--accent-gold)" }}>
              Agent Runtime & Orchestration
            </span>
            <button
              ref={configCloseBtnRef}
              type="button"
              className="icon-btn"
              onClick={() => {
                setConfigOpen(false);
                restoreFocusRaf(
                  () => configReturnTriggerRef.current ?? configTriggerRef.current ?? footerConfigTriggerRef.current,
                  () => composerRef.current
                );
              }}
              aria-label="Close Agent Configuration"
            >
              <X size={12} aria-hidden="true" />
            </button>
          </div>

          {/* Direct vs Planner->Workers */}
          <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
            <span className="eyebrow">Orchestration Mode</span>
            <div
              role="group"
              aria-label="Agent Orchestration Mode"
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(112px * var(--ui-zoom, 1)), 100%), 1fr))",
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-hairline)",
                borderRadius: 4,
                padding: 2,
                gap: 2,
              }}
            >
              <button
                type="button"
                className={`segmented-opt ${cfg.orchestrationMode === "direct" ? "active" : ""}`}
                aria-pressed={cfg.orchestrationMode === "direct"}
                onClick={() => updateActiveAgentConfig({ orchestrationMode: "direct" })}
              >
                {tI18n("agent.directMode")}
              </button>
              <button
                type="button"
                className={`segmented-opt ${cfg.orchestrationMode === "planner-workers" ? "active" : ""}`}
                aria-pressed={cfg.orchestrationMode === "planner-workers"}
                onClick={() => {
                  updateActiveAgentConfig({ orchestrationMode: "planner-workers" });
                  announce("Swarm mode enabled for this session");
                }}
              >
                <Layers size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{tI18n("agent.swarmMode")}</span>
              </button>
            </div>
            {cfg.orchestrationMode === "planner-workers" && (
              <button
                type="button"
                className="code-action-btn"
                style={{ alignSelf: "flex-start", marginTop: 2 }}
                onClick={() => {
                  setConfigOpen(false);
                  openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                    subtitle: "Multi-Lane Harness & DAG",
                  });
                }}
              >
                Open Swarm Hub ↗
              </button>
            )}
          </div>

          {/* Pure-API Provider */}
          <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
            <span className="eyebrow">Provider</span>
            <Dropdown
              value={cfg.provider}
              onChange={(provider) => {
                setEditingCustomModel(false);
                updateActiveAgentConfig({ provider: provider as ProviderId });
              }}
              options={PROVIDER_PRESETS.map((p) => ({
                value: p.id,
                label: p.name,
              }))}
              ariaLabel="Model Provider"
            />
          </div>

          {/* Model ID + Live Discovery & Custom Model ID Override */}
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", columnGap: 6, rowGap: 3 }}>
              <span className="eyebrow">Model ID ({liveModels.length} live)</span>
              <div style={{ display: "inline-flex", alignItems: "center", flexWrap: "wrap", gap: 5 }}>
                <button
                  ref={syncModelsBtnRef}
                  type="button"
                  className="code-action-btn gold"
                  disabled={isSyncingProvider}
                  onClick={() => void syncProviderModels(cfg.provider, { notify: true })}
                >
                  <RefreshCw size={9} aria-hidden="true" className={isSyncingProvider ? "spin" : undefined} style={{ flexShrink: 0 }} />
                  <span>{isSyncingProvider ? "Syncing…" : "Sync"}</span>
                </button>
                <button
                  ref={customModelToggleRef}
                  type="button"
                  className={`code-action-btn ${cfg.customModelOverride ? "gold" : ""}`}
                  aria-expanded={editingCustomModel}
                  aria-controls={editingCustomModel ? "agent-custom-model-row" : undefined}
                  onClick={() => setEditingCustomModel((v) => !v)}
                >
                  {editingCustomModel || cfg.customModelOverride ? "✓ Custom ID active" : "+ Custom ID"}
                </button>
              </div>
            </div>
            {editingCustomModel ? (
              <div id="agent-custom-model-row" style={{ display: "flex", gap: 4 }}>
                <input
                  ref={customModelInputRef}
                  type="text"
                  className="field-input"
                  aria-label="Custom model ID override"
                  value={cfg.customModelOverride}
                  onChange={(e) => updateActiveAgentConfig({ customModelOverride: e.target.value })}
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setEditingCustomModel(false);
                      restoreFocusRaf(() => customModelToggleRef.current, () => configCloseBtnRef.current);
                    }
                  }}
                  placeholder="e.g. provider/model-slug"
                  style={{ flex: 1, minWidth: 0 }}
                  autoFocus
                />
                <button
                  type="button"
                  className="pill-btn"
                  style={{ flexShrink: 0 }}
                  onClick={() => {
                    updateActiveAgentConfig({ customModelOverride: "" });
                    setEditingCustomModel(false);
                    restoreFocusRaf(() => customModelToggleRef.current, () => configCloseBtnRef.current);
                  }}
                >
                  Reset
                </button>
              </div>
            ) : (remoteModelsByProvider[cfg.provider]?.length ?? 0) > 0 || liveModels.length > 0 ? (
              <ModelPickerPopover
                providerId={cfg.provider}
                models={remoteModelsByProvider[cfg.provider] ?? liveModels}
                value={cfg.modelId}
                onChange={(modelId) => updateActiveAgentConfig({ modelId, customModelOverride: "" })}
                ariaLabel="Model ID"
              />
            ) : (
              <div
                role="status"
                className="mono"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 6,
                  padding: "5px 7px",
                  borderRadius: 4,
                  border: "1px dashed var(--border-strong)",
                  fontSize: "var(--fs-2xs)",
                  color: "var(--ink-muted)",
                }}
              >
                <span
                  title={isSyncingProvider ? `Discovering ${providerPreset.name} models…` : `No models synced for ${providerPreset.name}`}
                  style={{ flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                >
                  {isSyncingProvider ? `Discovering ${providerPreset.name} models…` : `No models synced for ${providerPreset.name}`}
                </span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      setConfigOpen(false);
                      openSettingsAtSection("providers");
                    }}
                  >
                    Keys
                  </button>
                  <button
                    ref={discoverModelsBtnRef}
                    type="button"
                    className="pill-btn gold-outline"
                    disabled={isSyncingProvider}
                    onClick={() => void syncProviderModels(cfg.provider, { notify: true })}
                  >
                    Discover
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Reasoning + Persona */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(112px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 6 }}>
            <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
              <span className="eyebrow">Reasoning</span>
              <Dropdown
                value={cfg.reasoningEffort}
                onChange={(reasoningEffort) => updateActiveAgentConfig({ reasoningEffort })}
                options={reasoningOptions}
                ariaLabel="Reasoning Effort"
              />
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
              <span className="eyebrow">Persona</span>
              <Dropdown
                value={cfg.persona}
                onChange={(persona) => updateActiveAgentConfig({ persona })}
                options={PERSONA_OPTIONS}
                align="right"
                ariaLabel="Agent Persona"
              />
            </div>
          </div>

          {/* Collapsible Advanced Sampling, Wire Format & Hardening Controls */}
          <div style={{ paddingTop: 6, borderTop: "1px solid var(--border-hairline)", display: "flex", flexDirection: "column", gap: 6 }}>
            <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 4 }}>
              <button
                ref={advancedToggleBtnRef}
                type="button"
                className="pill-btn"
                aria-expanded={advancedConfigOpen}
                aria-controls={advancedConfigOpen ? "agent-config-advanced" : undefined}
                onClick={() => setAdvancedConfigOpen((v) => !v)}
                style={{ justifyContent: "space-between", flex: "1 1 min(calc(150px * var(--ui-zoom, 1)), 100%)", minWidth: 0, flexWrap: "wrap", rowGap: 2 }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, overflow: "hidden" }}>
                  {advancedConfigOpen ? <ChevronDown size={11} aria-hidden="true" style={{ flexShrink: 0 }} /> : <ChevronRight size={11} aria-hidden="true" style={{ flexShrink: 0 }} />}
                  <span className="pill-btn-label">Advanced Parameters</span>
                </span>
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                  {cfg.temperature === null && cfg.topP === null && cfg.maxTokens === null
                    ? "Auto"
                    : `T:${cfg.temperature === null ? "Auto" : cfg.temperature}`} · {cfg.maxToolRounds === 0 ? "∞" : `${cfg.maxToolRounds}r`}
                </span>
              </button>
              {(cfg.temperature !== null ||
                cfg.topP !== null ||
                cfg.topK !== null ||
                cfg.maxTokens !== null ||
                cfg.thinkingTokenBudget !== null ||
                cfg.reasoningEffort !== "default") && (
                <button
                  type="button"
                  className="code-action-btn"
                  aria-label="Reset sampling, token cap, and reasoning effort to Auto"
                  title="Reset sampling, token cap, and reasoning effort back to provider Auto defaults"
                  onClick={() => {
                    updateActiveAgentConfig({
                      temperature: null,
                      topP: null,
                      topK: null,
                      maxTokens: null,
                      thinkingTokenBudget: null,
                      reasoningEffort: "default",
                    });
                    setMaxTokensDraft("");
                    setThinkBudgetDraft("");
                    setTopKDraft("");
                    announce("Reset generation parameters to Auto", "essential");
                    restoreFocusRaf(() => advancedToggleBtnRef.current);
                  }}
                >
                  Reset Auto
                </button>
              )}
              <button
                type="button"
                className="code-action-btn"
                title="Open full Agent & Model defaults in Settings"
                onClick={() => {
                  setConfigOpen(false);
                  openSettingsAtSection("agent-defaults");
                }}
              >
                Settings →
              </button>
            </div>

            {advancedConfigOpen && (
              <div id="agent-config-advanced" style={{ display: "flex", flexDirection: "column", gap: 7, paddingTop: 2 }}>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(112px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 6 }}>
                  <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                    <span className="eyebrow">API format</span>
                    <Dropdown
                      value={cfg.wireFormat}
                      onChange={(wireFormat) => updateActiveAgentConfig({ wireFormat })}
                      options={WIRE_FORMAT_OPTIONS.filter((opt) =>
                        providerPreset.supportedWireFormats.includes(opt.value)
                      )}
                      ariaLabel="API format"
                    />
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                    <span className="eyebrow">Tool Choice</span>
                    <Dropdown
                      value={cfg.toolChoice}
                      onChange={(toolChoice) => updateActiveAgentConfig({ toolChoice })}
                      options={TOOL_CHOICE_OPTIONS}
                      align="right"
                      ariaLabel="Tool Choice"
                    />
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                    <span className="eyebrow">Response Format</span>
                    <Dropdown
                      value={cfg.responseFormat}
                      onChange={(responseFormat) => updateActiveAgentConfig({ responseFormat })}
                      options={RESPONSE_FORMAT_OPTIONS}
                      ariaLabel="Response Format"
                    />
                  </div>
                </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(108px * var(--ui-zoom, 1)), 100%), 1fr))",
              alignItems: "end",
              gap: 7,
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
              <div className="eyebrow" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 4 }}>
                <label htmlFor="agent-temp-slider">
                  Temp (
                  {cfg.temperature === null
                    ? typeof liveModelMeta?.defaultTemperature === "number"
                      ? `Auto · ${liveModelMeta.defaultTemperature}`
                      : "Auto"
                    : cfg.temperature}
                  )
                </label>
                {cfg.temperature !== null && (
                  <button
                    type="button"
                    className="code-action-btn"
                    aria-label="Reset temperature to Auto"
                    style={{
                      padding: "0 calc(5px * var(--ui-zoom, 1))",
                      minHeight: "calc(16px * var(--ui-zoom, 1))",
                      fontSize: "var(--fs-2xs)",
                    }}
                    onClick={() => {
                      updateActiveAgentConfig({ temperature: null });
                      announce("Temperature reset to Auto", "essential");
                      restoreFocusRaf(() => tempSliderRef.current);
                    }}
                  >
                    Auto
                  </button>
                )}
              </div>
              <input
                ref={tempSliderRef}
                id="agent-temp-slider"
                type="range"
                className="ui-slider"
                min={0}
                max={1.5}
                step={0.05}
                value={cfg.temperature ?? liveModelMeta?.defaultTemperature ?? 0.7}
                aria-valuetext={cfg.temperature === null ? "Auto" : String(cfg.temperature)}
                onChange={(e) => updateActiveAgentConfig({ temperature: parseFloat(e.target.value) })}
              />
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
              <div className="eyebrow" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 4 }}>
                <label htmlFor="agent-top-p-slider">
                  Top-P (
                  {cfg.topP === null
                    ? typeof liveModelMeta?.defaultTopP === "number"
                      ? `Auto · ${liveModelMeta.defaultTopP}`
                      : "Auto"
                    : cfg.topP}
                  )
                </label>
                {cfg.topP !== null && (
                  <button
                    type="button"
                    className="code-action-btn"
                    aria-label="Reset Top-P to Auto"
                    style={{
                      padding: "0 calc(5px * var(--ui-zoom, 1))",
                      minHeight: "calc(16px * var(--ui-zoom, 1))",
                      fontSize: "var(--fs-2xs)",
                    }}
                    onClick={() => {
                      updateActiveAgentConfig({ topP: null });
                      announce("Top-P reset to Auto", "essential");
                      restoreFocusRaf(() => topPSliderRef.current);
                    }}
                  >
                    Auto
                  </button>
                )}
              </div>
              <input
                ref={topPSliderRef}
                id="agent-top-p-slider"
                type="range"
                className="ui-slider"
                min={0.1}
                max={1}
                step={0.05}
                value={cfg.topP ?? liveModelMeta?.defaultTopP ?? 1.0}
                aria-valuetext={cfg.topP === null ? "Auto" : String(cfg.topP)}
                onChange={(e) => updateActiveAgentConfig({ topP: parseFloat(e.target.value) })}
              />
            </div>
            <label style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
              <span className="eyebrow">
                Max Tokens
                {liveModelMeta?.maxOutputTokens
                  ? ` (≤${Math.round(liveModelMeta.maxOutputTokens / 1024)}k)`
                  : ""}
              </span>
              <input
                type="number"
                className="field-input"
                min={256}
                max={liveModelMeta?.maxOutputTokens || undefined}
                placeholder={
                  liveModelMeta?.defaultOutputTokens
                    ? `Auto (${Math.round(liveModelMeta.defaultOutputTokens / 1024)}k)`
                    : liveModelMeta?.maxOutputTokens
                      ? `Auto (≤${Math.round(liveModelMeta.maxOutputTokens / 1024)}k)`
                      : "Auto"
                }
                value={maxTokensDraft}
                onChange={(e) => {
                  const v = e.target.value;
                  setMaxTokensDraft(v);
                  const raw = v.trim();
                  if (!raw) {
                    updateActiveAgentConfig({ maxTokens: null });
                    return;
                  }
                  const parsed = Number(raw);
                  const maxCap =
                    liveModelMeta?.maxOutputTokens && liveModelMeta.maxOutputTokens >= 256
                      ? liveModelMeta.maxOutputTokens
                      : 262144;
                  if (Number.isFinite(parsed) && parsed >= 256 && parsed <= maxCap) {
                    updateActiveAgentConfig({ maxTokens: Math.round(parsed) });
                  }
                }}
                onBlur={() => {
                  const raw = maxTokensDraft.trim();
                  if (!raw) {
                    setMaxTokensDraft("");
                    if (cfg.maxTokens !== null) {
                      updateActiveAgentConfig({ maxTokens: null });
                    }
                    return;
                  }
                  const parsed = Number(raw);
                  if (!Number.isFinite(parsed)) {
                    setMaxTokensDraft(cfg.maxTokens === null ? "" : String(cfg.maxTokens));
                    return;
                  }
                  const maxCap =
                    liveModelMeta?.maxOutputTokens && liveModelMeta.maxOutputTokens >= 256
                      ? liveModelMeta.maxOutputTokens
                      : 262144;
                  const clamped = Math.min(maxCap, Math.max(256, Math.round(parsed)));
                  setMaxTokensDraft(String(clamped));
                  if (clamped !== cfg.maxTokens) {
                    updateActiveAgentConfig({ maxTokens: clamped });
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
              />
            </label>
          </div>

          {(() => {
            const effWire = cfg.wireFormat || providerPreset.wireFormat;
            const supportsThinkBudget =
              effWire === "anthropic-messages" ||
              effWire === "gemini" ||
              cfg.provider === "lyber" ||
              cfg.provider === "custom" ||
              Boolean(liveModelMeta?.thinkingTokenBudgetMax);
            const supportsTopK =
              effWire !== "openai-responses" && cfg.provider !== "openai";
            const supportsCustomKwargs =
              effWire === "openai-chat" || effWire === "openai-responses";
            return (
              <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(96px * var(--ui-zoom, 1)), 100%), 1fr))", alignItems: "end", gap: 7 }}>
            {supportsThinkBudget && (
            <label style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
              <span className="eyebrow">Think Budget</span>
              <input
                type="number"
                className="field-input"
                min={0}
                max={liveModelMeta?.thinkingTokenBudgetMax ?? MAX_THINKING_TOKEN_BUDGET}
                placeholder={
                  liveModelMeta?.thinkingTokenBudgetMax
                    ? `auto (max ${liveModelMeta.thinkingTokenBudgetMax})`
                    : "auto"
                }
                value={thinkBudgetDraft}
                onChange={(e) => {
                  const v = e.target.value;
                  setThinkBudgetDraft(v);
                  const raw = v.trim();
                  if (!raw) {
                    updateActiveAgentConfig({ thinkingTokenBudget: null });
                    return;
                  }
                  const n = Number(raw);
                  const clamped = clampThinkingTokenBudget(n);
                  if (clamped !== null) {
                    updateActiveAgentConfig({ thinkingTokenBudget: clamped });
                  }
                }}
                onBlur={() => {
                  const raw = thinkBudgetDraft.trim();
                  if (!raw) {
                    setThinkBudgetDraft("");
                    if (cfg.thinkingTokenBudget !== null) {
                      updateActiveAgentConfig({ thinkingTokenBudget: null });
                    }
                    return;
                  }
                  const n = Number(raw);
                  if (!Number.isFinite(n)) {
                    setThinkBudgetDraft(
                      cfg.thinkingTokenBudget === null || cfg.thinkingTokenBudget === undefined
                        ? ""
                        : String(cfg.thinkingTokenBudget)
                    );
                    return;
                  }
                  const clamped = Math.min(MAX_THINKING_TOKEN_BUDGET, Math.max(0, Math.round(n)));
                  setThinkBudgetDraft(String(clamped));
                  if (clamped !== cfg.thinkingTokenBudget) {
                    updateActiveAgentConfig({ thinkingTokenBudget: clamped });
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) e.currentTarget.blur();
                }}
              />
            </label>
            )}
            {supportsTopK && (
            <label style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
              <span className="eyebrow">Top-K</span>
              <input
                type="number"
                className="field-input"
                min={1}
                max={MAX_TOP_K}
                placeholder={
                  liveModelMeta?.defaultTopK !== undefined && liveModelMeta?.defaultTopK !== null
                    ? `default (${liveModelMeta.defaultTopK})`
                    : "default"
                }
                value={topKDraft}
                onChange={(e) => {
                  const v = e.target.value;
                  setTopKDraft(v);
                  const raw = v.trim();
                  if (!raw) {
                    updateActiveAgentConfig({ topK: null });
                    return;
                  }
                  const n = Number(raw);
                  const clamped = clampTopK(n);
                  if (clamped !== null) {
                    updateActiveAgentConfig({ topK: clamped });
                  }
                }}
                onBlur={() => {
                  const raw = topKDraft.trim();
                  if (!raw) {
                    setTopKDraft("");
                    if (cfg.topK !== null) {
                      updateActiveAgentConfig({ topK: null });
                    }
                    return;
                  }
                  const n = Number(raw);
                  if (!Number.isFinite(n)) {
                    setTopKDraft(cfg.topK === null || cfg.topK === undefined ? "" : String(cfg.topK));
                    return;
                  }
                  const clamped = Math.min(MAX_TOP_K, Math.max(1, Math.round(n)));
                  setTopKDraft(String(clamped));
                  if (clamped !== cfg.topK) {
                    updateActiveAgentConfig({ topK: clamped });
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) e.currentTarget.blur();
                }}
              />
            </label>
            )}
            <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
              <span className="eyebrow" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
                <label htmlFor="agent-max-rounds-input">Max Rounds {cfg.maxToolRounds === 0 ? "(∞)" : ""}</label>
                <button
                  type="button"
                  aria-label="Set unlimited tool rounds"
                  aria-pressed={cfg.maxToolRounds === 0}
                  className={`code-action-btn ${cfg.maxToolRounds === 0 ? "gold" : ""}`}
                  title="0 = Unlimited autonomous tool rounds (no turn cap)"
                  onClick={() => {
                    setMaxRoundsDraft("0");
                    updateActiveAgentConfig({ maxToolRounds: 0 });
                  }}
                >
                  ∞
                </button>
              </span>
              <input
                id="agent-max-rounds-input"
                type="number"
                className="field-input"
                min={0}
                max={5000}
                placeholder="0 = Unlimited (∞)"
                value={maxRoundsDraft}
                onChange={(e) => {
                  const v = e.target.value;
                  setMaxRoundsDraft(v);
                  const n = Number(v);
                  if (v.trim() !== "" && Number.isFinite(n) && (n === 0 || (n >= 2 && n <= 5000))) {
                    updateActiveAgentConfig({ maxToolRounds: Math.round(n) });
                  }
                }}
                onBlur={() => {
                  const raw = maxRoundsDraft.trim();
                  const n = Number(raw);
                  if (!raw || !Number.isFinite(n) || n < 0) {
                    setMaxRoundsDraft(String(cfg.maxToolRounds));
                    return;
                  }
                  const rounded = Math.round(n);
                  const clamped = rounded === 0 ? 0 : Math.min(5000, Math.max(2, rounded));
                  setMaxRoundsDraft(String(clamped));
                  if (clamped !== cfg.maxToolRounds) {
                    updateActiveAgentConfig({ maxToolRounds: clamped });
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
              />
            </div>
          </div>

          {supportsCustomKwargs && (
          <label style={{ display: "flex", flexDirection: "column", gap: 2 }}>
            <span className="eyebrow">Custom request parameters (JSON)</span>
            <input
              type="text"
              className="field-input mono"
              placeholder='e.g. {"thinking": false}'
              aria-invalid={chatKwargsError ? "true" : undefined}
              aria-describedby={chatKwargsError ? "chat-kwargs-error" : undefined}
              style={chatKwargsError ? { borderColor: "var(--sev-critical)" } : undefined}
              value={cfg.chatTemplateKwargsJson}
              onChange={(e) => updateActiveAgentConfig({ chatTemplateKwargsJson: e.target.value })}
            />
            {chatKwargsError && (
              <span
                id="chat-kwargs-error"
                role="alert"
                className="mono"
                style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)" }}
              >
                {chatKwargsError}
              </span>
            )}
          </label>
          )}
              </>
            );
          })()}

          {/* Toggle Switches */}
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 6,
              paddingTop: 6,
              borderTop: "1px solid var(--border-hairline)",
            }}
          >
            <ToggleSwitch
              checked={cfg.autoCompactEnabled}
              onChange={(autoCompactEnabled) => updateActiveAgentConfig({ autoCompactEnabled })}
              label={`Auto-compact at ${cfg.autoCompactThresholdPct}% context`}
              accent="gold"
            />
            <ToggleSwitch
              checked={cfg.preserveReasoningInHistory}
              onChange={(preserveReasoningInHistory) => updateActiveAgentConfig({ preserveReasoningInHistory })}
              label="Keep reasoning across tool steps"
              accent="gold"
            />
            <ToggleSwitch
              checked={cfg.includeStreamUsage}
              onChange={(includeStreamUsage) => updateActiveAgentConfig({ includeStreamUsage })}
              label="Track stream token usage"
              accent="gold"
            />
            <ToggleSwitch
              checked={cfg.zdrEnabled}
              onChange={(zdrEnabled) => updateActiveAgentConfig({ zdrEnabled })}
              label="Zero data retention"
              accent="gold"
            />
            <ToggleSwitch
              checked={cfg.sendStoreFalse}
              onChange={(sendStoreFalse) => updateActiveAgentConfig({ sendStoreFalse })}
              label="Opt out of provider storage"
              accent="gold"
            />
            <ToggleSwitch
              checked={cfg.scrubWorkerEnv}
              onChange={(scrubWorkerEnv) => updateActiveAgentConfig({ scrubWorkerEnv })}
              label="Scrub Worker Shell Secrets"
              accent="ok"
            />
            <ToggleSwitch
              checked={cfg.quarantineTargetData}
              onChange={(quarantineTargetData) => updateActiveAgentConfig({ quarantineTargetData })}
              label="Quarantine Untrusted Target I/O"
              accent="ok"
            />
            <ToggleSwitch
              checked={cfg.showReasoningTrace}
              onChange={(showReasoningTrace) => updateActiveAgentConfig({ showReasoningTrace })}
              label="Show Thinking Trace"
              accent="gold"
            />
          </div>
              </div>
            )}
          </div>

          {/* Active Toolset Pills */}
          <div style={{ borderTop: "1px solid var(--border-hairline)", paddingTop: 6 }}>
            <div className="eyebrow" style={{ marginBottom: 5 }}>
              Active Toolsets
            </div>
            <div role="group" aria-label="Active agent toolsets" style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
              {(Object.keys(cfg.enabledTools) as Array<keyof typeof cfg.enabledTools>).map((key) => {
                const on = cfg.enabledTools[key];
                const friendlyLabels: Record<keyof typeof cfg.enabledTools, string> = {
                  filesystem: "Files",
                  git: "Git",
                  terminal: "Terminal",
                  httpWorkbench: "Web & HTTP",
                  scanners: "Security",
                  engagementDb: "Findings",
                };
                const hints: Record<keyof typeof cfg.enabledTools, string> = {
                  filesystem: "Workspace files, batch reads, symbols, references & checkpointed patches",
                  git: "Read-only Git status, diffs, logs, commits & branches",
                  terminal: "Shell commands, background processes & sandboxed execution",
                  httpWorkbench: "Scope checks, HTTP audit/Repeater, headless Browser, Proxy Pool & Web3 RPC",
                  scanners: "SAST, SBOM, Attack Radar, Web3/Smart-Contract scan & Invariant tools",
                  engagementDb: "SQLite findings ledger & workspace checkpoints",
                };
                return (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={on}
                    title={hints[key]}
                    className={`pill-btn ${on ? "gold-outline" : ""}`}
                    onClick={() => updateActiveAgentTools({ [key]: !on })}
                  >
                    <span className="pill-btn-label">{on ? "✓" : "+"} {friendlyLabels[key]}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Per-Thread Stdio MCP Server Enforcement */}
          <div style={{ borderTop: "1px solid var(--border-hairline)", paddingTop: 6 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", columnGap: 6, rowGap: 3, marginBottom: 5 }}>
              <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 4, minWidth: 0 }}>
                <Plug size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>
                  MCP Servers ({mcpServers.filter((s) => cfg.activeMcpServers.includes(s.id)).length}/{mcpServers.length})
                </span>
              </span>
              <button
                type="button"
                className="pill-btn"
                aria-label="Manage MCP servers in Settings"
                style={{ padding: "1px 6px", fontSize: "var(--fs-2xs)", flexShrink: 0 }}
                onClick={() => {
                  setConfigOpen(false);
                  openSettingsAtSection("mcp");
                }}
              >
                Manage…
              </button>
            </div>
            {mcpServers.length === 0 ? (
              <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                No stdio MCP servers connected. Add servers in Settings → MCP.
              </div>
            ) : (
              <div role="group" aria-label="Active MCP servers" style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                {mcpServers.map((srv) => {
                  const disabledGlobal = srv.enabled === false;
                  const on = !disabledGlobal && cfg.activeMcpServers.includes(srv.id);
                  return (
                    <button
                      key={srv.id}
                      type="button"
                      aria-pressed={on}
                      className={`pill-btn ${on ? "gold-outline" : ""}`}
                      style={{ maxWidth: "100%", opacity: disabledGlobal ? 0.55 : 1 }}
                      onClick={() => {
                        if (disabledGlobal) {
                          openSettingsAtSection("mcp");
                          pushToast("info", `Enable "${srv.name}" in Settings → MCP before activating it here`);
                          return;
                        }
                        const next = on
                          ? cfg.activeMcpServers.filter((id) => id !== srv.id)
                          : [...cfg.activeMcpServers, srv.id];
                        updateActiveAgentConfig({ activeMcpServers: next });
                      }}
                      title={
                        disabledGlobal
                          ? `${srv.name} is disabled globally — click to enable in Settings → MCP`
                          : `${srv.command} ${srv.args.join(" ")}`
                      }
                    >
                      <span className="pill-btn-label">
                        {disabledGlobal ? "○" : on ? "✓" : "+"} {srv.name}
                        {disabledGlobal ? " (Disabled in Settings)" : ""}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Unobstructed Conversation Stream */}
      <div
        ref={streamScrollRef}
        role="region"
        aria-label="Agent conversation transcript"
        tabIndex={0}
        onScroll={handleStreamScroll}
        onWheel={(e) => {
          clearProgrammaticScroll();
          if (e.deltaY < 0) {
            userScrolledUpRef.current = true;
            isNearBottomRef.current = false;
            setShowJumpLatest(true);
          }
        }}
        onPointerDown={clearProgrammaticScroll}
        onTouchStart={clearProgrammaticScroll}
        className="selectable agent-stream-scroll"
        style={{
          flex: 1,
          minHeight: 0,
          overflowY: "auto",
          padding: harnessCenterStage ? "18px 22px" : "10px 10px",
          display: "flex",
          flexDirection: "column",
          gap: harnessCenterStage ? 14 : 10,
          position: "relative",
        }}
      >
        {activeThread.messages.length === 0 ? (
          <div
            style={{
              margin: "auto",
              textAlign: "center",
              padding: harnessCenterStage ? "32px 24px" : "20px 14px",
              color: "var(--ink-muted)",
              maxWidth: harnessCenterStage
                ? "min(calc(540px * var(--ui-zoom, 1)), 100%)"
                : "min(calc(300px * var(--ui-zoom, 1)), 100%)",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              gap: harnessCenterStage ? 14 : 10,
            }}
          >
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                justifyContent: "center",
                gap: 6,
                marginTop: 4,
                maxWidth: "100%",
              }}
            >
              {(harnessCenterStage
                ? [
                    { label: "Audit codebase & attack surface", prompt: "Explain the architecture, entry points, and audit key security sinks in this workspace" },
                    { label: "Review git diff for bugs", prompt: "Review current git changes for logic bugs, edge cases, and security regressions" },
                    { label: "Smart contract & Web3 audit", prompt: "Run a deep smart-contract and security audit with rounding, access-control, and PoC checks" },
                  ]
                : [
                    { label: "Explore codebase", prompt: "Explain the architecture and key entry points of this workspace" },
                    { label: "Review git diff", prompt: "Review current git diff for bugs, edge cases, or security issues" },
                    { label: "Security scan", prompt: "Scan this workspace for hardcoded secrets, unsafe patterns, and test gaps" },
                  ]
              ).map((starter) => (
                <button
                  key={starter.label}
                  type="button"
                  className="empty-starter-pill"
                  onClick={() => {
                    sendUserMessage(starter.prompt);
                    restoreFocusRaf(() => composerRef.current);
                  }}
                >
                  <span>{starter.label}</span>
                </button>
              ))}
            </div>
            {(() => {
              const anyCloudKey = Object.values(providerKeyStatuses).some((st) => st?.hasKey);
              const lyberConnected = Boolean(lyberAccountStatus?.connected);
              const isLocalSelected = cfg.provider === "ollama" || cfg.provider === "lmstudio" || cfg.provider === "custom";
              if (anyCloudKey || lyberConnected || isLocalSelected) return null;
              const quickProviders: Array<{ id: ProviderId; label: string }> = [
                { id: "lyber", label: "Lyber" },
                { id: "openai", label: "OpenAI" },
                { id: "anthropic", label: "Anthropic" },
                { id: "gemini", label: "Gemini" },
                { id: "ollama", label: "Ollama (Local)" },
                { id: "custom", label: "Custom Endpoint" },
              ];
              return (
                <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 6, marginTop: 6 }}>
                  <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                    Connect a provider to get started
                  </span>
                  <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "center", gap: 4 }}>
                    {quickProviders.map((qp) => (
                      <button
                        key={qp.id}
                        type="button"
                        className="code-action-btn"
                        onClick={() => {
                          if (qp.id !== cfg.provider) {
                            updateActiveAgentConfig({ provider: qp.id }, { syncDefault: false });
                          }
                          openSettingsAtSection("providers");
                        }}
                      >
                        {qp.label}
                      </button>
                    ))}
                  </div>
                </div>
              );
            })()}
          </div>
        ) : (
          activeThread.messages.map((msg, msgIdx) => {
            const isUser = msg.role === "user";
            const isLastAssistant =
              !isUser && msgIdx === activeThread.messages.length - 1;

            const isMatched = matchedIdSet.has(msg.id);
            const isActiveMatch = activeMatchMsgId === msg.id || highlightedMsgId === msg.id;

            return (
              <div
                key={msg.id}
                className="agent-msg-card"
                ref={(el) => {
                  msgRefs.current[msg.id] = el;
                }}
                onContextMenu={(e) => {
                  if (
                    (e.target as HTMLElement | null)?.closest(
                      "[data-tool-card='true'], [data-reasoning-card='true'], [data-exchange-card='true']"
                    )
                  ) {
                    return;
                  }
                  e.preventDefault();
                  const selectedText = window.getSelection()?.toString().trim() ?? "";
                  const codeBlocks = Array.from(msg.content.matchAll(/```(?:\w+)?\n([\s\S]*?)```/g)).map((m) => m[1]);
                  setDockExtraCtx({
                    x: e.clientX,
                    y: e.clientY,
                    label: `${isUser ? "User" : "Assistant"} message actions`,
                    items: [
                      ...(selectedText
                        ? [
                            {
                              id: "copy-sel",
                              label: "Copy Selection",
                              icon: <Copy size={12} />,
                              onSelect: () => {
                                void copyTextToClipboard(selectedText).then((ok) => {
                                  if (mountedRef.current && ok) pushToast("info", "Copied selected text");
                                });
                              },
                            },
                            { id: "sep-sel", divider: true as const },
                          ]
                        : []),
                      {
                        id: "copy-md",
                        label: "Copy Message Markdown",
                        icon: <Copy size={12} />,
                        onSelect: () => {
                          void copyTextToClipboard(msg.content).then((ok) => {
                            if (mountedRef.current && ok) pushToast("info", "Copied message Markdown");
                          });
                        },
                      },
                      ...(codeBlocks.length > 0
                        ? [
                            {
                              id: "copy-code",
                              label: `Copy Code Block${codeBlocks.length > 1 ? `s (${codeBlocks.length})` : ""}`,
                              icon: <FileCode size={12} />,
                              onSelect: () => {
                                void copyTextToClipboard(codeBlocks.join("\n\n")).then((ok) => {
                                  if (mountedRef.current && ok) pushToast("info", "Copied code blocks");
                                });
                              },
                            },
                          ]
                        : []),
                      {
                        id: "attach-msg",
                        label: "Attach Message Excerpt as Context",
                        icon: <Paperclip size={12} />,
                        onSelect: () => {
                          attachContextChip({
                            id: `msg:${msg.id}`,
                            kind: "target",
                            label: `@msg:${isUser ? "user" : "agent"}`,
                            detail: msg.content.slice(0, 80),
                            payload: msg.content.slice(0, 4000),
                          });
                          pushToast("info", "Attached message to composer context");
                        },
                      },
                      ...(isUser
                        ? [
                            {
                              id: "reuse-prompt",
                              label: "Load Prompt into Composer",
                              icon: <Pencil size={12} />,
                              onSelect: () => {
                                draftsByThreadRef.current[activeThread.id] = msg.content;
                                setComposerText(msg.content);
                                restoreFocusRaf(() => composerRef.current);
                              },
                            },
                          ]
                        : [
                            {
                              id: "continue-auto",
                              label: "Switch to Full Auto & Continue",
                              icon: <Send size={12} />,
                              disabled:
                                Boolean(activeRunId) ||
                                Boolean(compactingThreadId) ||
                                Boolean(compactingThreads[activeThread.id]),
                              onSelect: () => {
                                updateActiveAgentConfig(
                                  { policy: "full-auto-lab", maxToolRounds: 0 },
                                  { syncDefault: false }
                                );
                                sendUserMessage(
                                  "Continue autonomously from your current progress until all remaining steps, verification checks, and findings are completed."
                                );
                              },
                            },
                          ]),
                      { id: "div-1", divider: true },
                      {
                        id: "clone-thread",
                        label: "Clone Config into New Thread",
                        icon: <Copy size={12} />,
                        onSelect: () => {
                          cloneThreadConfig(activeThread.id);
                        },
                      },
                    ],
                  });
                }}
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 5,
                  padding: isUser ? "7px 9px" : isMatched || isActiveMatch ? "5px 7px 8px" : "2px 2px 8px",
                  borderRadius: isUser ? 12 : isMatched || isActiveMatch ? 8 : 0,
                  background: isActiveMatch
                    ? "var(--accent-gold-wash)"
                    : isUser
                      ? harnessCenterStage
                        ? "var(--bg-surface)"
                        : "var(--bg-elevated)"
                      : "transparent",
                  borderTop: isActiveMatch
                    ? "1px solid var(--accent-gold)"
                    : isMatched
                      ? "1px solid var(--accent-gold-edge)"
                      : isUser
                        ? "1px solid var(--border-hairline)"
                        : "none",
                  borderRight: isActiveMatch
                    ? "1px solid var(--accent-gold)"
                    : isMatched
                      ? "1px solid var(--accent-gold-edge)"
                      : isUser
                        ? "1px solid var(--border-hairline)"
                        : "none",
                  borderBottom: isActiveMatch
                    ? "1px solid var(--accent-gold)"
                    : isMatched
                      ? "1px solid var(--accent-gold-edge)"
                      : isUser
                        ? "1px solid var(--border-hairline)"
                        : harnessCenterStage
                          ? "none"
                          : "1px solid var(--border-hairline)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    columnGap: 6,
                    rowGap: 2,
                    fontSize: "var(--fs-2xs)",
                    color: isActiveMatch ? "var(--ink-secondary)" : "var(--ink-muted)",
                  }}
                >
                  <span
                    title={
                      isUser
                        ? `You (${msg.timestamp})`
                        : `${msg.providerUsed ?? "Assistant"} ${msg.modelUsed ?? ""}${msg.timestamp ? ` (${msg.timestamp})` : ""}${
                            !isUser && (msg.promptTokens || msg.completionTokens || msg.ttftMs || msg.tokensPerSec)
                              ? ` — ${msg.reasoningEffortUsed ? `Effort ${msg.reasoningEffortUsed}, ` : ""}Prompt ${(msg.promptTokens ?? 0).toLocaleString()} (${(msg.cachedTokens ?? 0).toLocaleString()} cached), Output ${(msg.completionTokens ?? 0).toLocaleString()}${msg.ttftMs ? `, TTFT ${msg.ttftMs}ms` : ""}${msg.tokensPerSec ? `, ${msg.tokensPerSec} tok/s` : ""}`
                              : ""
                          }`
                    }
                    style={{
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      minWidth: 0,
                      flex: "1 1 min(calc(110px * var(--ui-zoom, 1)), 100%)",
                      fontWeight: 500,
                      color: isUser ? "var(--ink-secondary)" : "var(--ink-muted)",
                    }}
                  >
                    {isUser
                      ? "You"
                      : msg.modelUsed || msg.providerUsed || "Assistant"}
                  </span>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", justifyContent: "flex-end", minWidth: 0, maxWidth: "100%", marginLeft: "auto" }}>
                    <span
                      className={`msg-hover-actions ${
                        copiedKey === `msg:${msg.id}` ? "pinned-visible" : ""
                      }`}
                    >
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
                        aria-label="Copy message text"
                        title={copiedKey === `msg:${msg.id}` ? "Copied" : "Copy message"}
                        onClick={() => {
                          void copyTextToClipboard(msg.content).then((ok) => {
                            if (!mountedRef.current) return;
                            if (ok) flashCopied(`msg:${msg.id}`, "Copied message");
                            else pushToast("error", "Failed to copy message to clipboard");
                          });
                        }}
                      >
                        {copiedKey === `msg:${msg.id}` ? <Check size={10} aria-hidden="true" color="var(--sev-ok)" /> : <Copy size={10} aria-hidden="true" />}
                      </button>
                      {isUser && !activeRunId && !compactingThreadId && (
                        <button
                          ref={(el) => {
                            editMsgBtnRefs.current[msg.id] = el;
                          }}
                          type="button"
                          className="icon-btn"
                          style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
                          aria-label="Edit and re-send this prompt"
                          title="Edit & Re-send Prompt"
                          onClick={() => {
                            setEditingMsgId(msg.id);
                            setEditingMsgDraft(msg.content);
                          }}
                        >
                          <Pencil size={10} aria-hidden="true" />
                        </button>
                      )}
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
                        aria-label="Fork thread from this message"
                        title="Fork Thread Here"
                        onClick={() => {
                          forkThreadAtMessage(activeThread.id, msg.id);
                          announce("Forked thread from message", "verbose");
                        }}
                      >
                        <GitFork size={10} aria-hidden="true" />
                      </button>
                      {isLastAssistant && !activeRunId && !compactingThreadId && (
                        <button
                          type="button"
                          className="icon-btn"
                          style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
                          aria-label="Regenerate response with current model"
                          title="Regenerate with Active Model"
                          onClick={() => {
                            regenerateLastTurn();
                            restoreFocusRaf(() => composerRef.current);
                          }}
                        >
                          <RefreshCw size={10} aria-hidden="true" />
                        </button>
                      )}
                    </span>
                  </span>
                </div>

                {msg.retryNotice && (
                  <div
                    role="status"
                    className="mono"
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      alignSelf: "flex-start",
                      maxWidth: "100%",
                      gap: 5,
                      padding: "3px 7px",
                      borderRadius: 4,
                      fontSize: "var(--fs-2xs)",
                      color: "var(--sev-high)",
                      background: "color-mix(in srgb, var(--sev-high) 12%, var(--bg-elevated))",
                      border: "1px solid color-mix(in srgb, var(--sev-high) 35%, transparent)",
                      overflowWrap: "anywhere",
                    }}
                  >
                    <RefreshCw size={10} aria-hidden="true" className="spin" style={{ flexShrink: 0 }} />
                    <span>{msg.retryNotice}</span>
                  </div>
                )}

                {msg.contextChips && msg.contextChips.length > 0 && (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                    {msg.contextChips.map((chip) => {
                      const clickable = isContextChipClickable(chip);
                      return clickable ? (
                        <button
                          key={chip.id}
                          type="button"
                          className="chat-chip-btn"
                          aria-label={`Open ${chip.label} (${chip.detail})`}
                          title={`Open ${chip.detail}`}
                          onClick={() => handleOpenContextChip(chip)}
                        >
                          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}>
                            {chip.label}
                          </span>
                        </button>
                      ) : (
                        <span
                          key={chip.id}
                          className="mono"
                          title={chip.detail}
                          style={{
                            fontSize: "var(--fs-2xs)",
                            padding: "1px 5px",
                            borderRadius: 3,
                            maxWidth: "100%",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            background: "var(--accent-gold-wash)",
                            border: "1px solid var(--accent-gold-edge)",
                            color: "var(--accent-gold)",
                          }}
                        >
                          {chip.label}
                        </span>
                      );
                    })}
                  </div>
                )}

                {isUser ? (
                  editingMsgId === msg.id ? (
                    <div
                      style={{ display: "flex", flexDirection: "column", gap: 6 }}
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          e.nativeEvent.stopPropagation();
                          const restoreBtn = editMsgBtnRefs.current[msg.id];
                          setEditingMsgId(null);
                          setEditingMsgDraft("");
                          restoreFocusRaf(restoreBtn, composerRef.current);
                        }
                      }}
                    >
                      <textarea
                        className="field-textarea"
                        autoFocus
                        rows={3}
                        aria-label="Edit prompt text"
                        value={editingMsgDraft}
                        onChange={(e) => setEditingMsgDraft(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && !isImeComposing(e)) {
                            e.preventDefault();
                            if (activeRunId || compactingThreadId || !editingMsgDraft.trim()) return;
                            const nextPrompt = editingMsgDraft;
                            setEditingMsgId(null);
                            setEditingMsgDraft("");
                            editAndResendMessage(activeThread.id, msg.id, nextPrompt);
                            restoreFocusRaf(() => composerRef.current);
                          }
                        }}
                        style={{ fontFamily: "var(--font-ui)", fontSize: "var(--fs-base)", lineHeight: 1.48 }}
                      />
                      <div style={{ display: "flex", gap: 5, flexWrap: "wrap", alignItems: "center", justifyContent: "space-between" }}>
                        <div style={{ display: "flex", gap: 5, flexWrap: "wrap", alignItems: "center" }}>
                          <button
                            type="button"
                            className="pill-btn gold"
                            disabled={!editingMsgDraft.trim() || !!activeRunId || !!compactingThreadId}
                            title={`Save & Re-send (${isMacPlatform() ? "⌘" : "Ctrl+"}Enter)`}
                            onClick={() => {
                              if (activeRunId || compactingThreadId || !editingMsgDraft.trim()) return;
                              const nextPrompt = editingMsgDraft;
                              setEditingMsgId(null);
                              setEditingMsgDraft("");
                              editAndResendMessage(activeThread.id, msg.id, nextPrompt);
                              restoreFocusRaf(() => composerRef.current);
                            }}
                          >
                            <Send size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Save &amp; Re-send</span>
                          </button>
                          <button
                            type="button"
                            className="pill-btn"
                            onClick={() => {
                              const restoreBtn = editMsgBtnRefs.current[msg.id];
                              setEditingMsgId(null);
                              setEditingMsgDraft("");
                              restoreFocusRaf(restoreBtn, composerRef.current);
                            }}
                          >
                            <span>Cancel</span>
                          </button>
                        </div>
                        <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                          {isMacPlatform() ? "⌘" : "Ctrl+"}Enter · Esc
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div
                      style={{
                        fontSize: "var(--fs-base)",
                        lineHeight: 1.55,
                        whiteSpace: "pre-wrap",
                        overflowWrap: "anywhere",
                        wordBreak: "break-word",
                        color: "var(--ink-primary)",
                      }}
                    >
                      {renderInlineMarkdown(msg.content, handleOpenChatFileRef)}
                    </div>
                  )
                ) : (() => {
                  const blocks = resolveMessageTimeline(msg);
                  const tcById = new Map((msg.toolCalls ?? []).map((c) => [c.id, c]));

                  type RenderSegment =
                    | { kind: "reasoning"; block: Extract<AgentTimelineBlock, { kind: "reasoning" }> }
                    | { kind: "text"; block: Extract<AgentTimelineBlock, { kind: "text" }> }
                    | { kind: "exchange"; block: Extract<AgentTimelineBlock, { kind: "exchange" }> }
                    | { kind: "tool"; tc: ToolCallCard }
                    | { kind: "readGroup"; key: string; items: ToolCallCard[]; totalMs: number };

                  const segments: RenderSegment[] = [];
                  let idx = 0;
                  while (idx < blocks.length) {
                    const b = blocks[idx];
                    if (b.kind === "reasoning") {
                      if (cfg.showReasoningTrace && b.text) {
                        segments.push({ kind: "reasoning", block: b });
                      }
                      idx += 1;
                      continue;
                    }
                    if (b.kind === "text") {
                      if (b.text.trim().length > 0) {
                        segments.push({ kind: "text", block: b });
                      }
                      idx += 1;
                      continue;
                    }
                    if (b.kind === "exchange") {
                      segments.push({ kind: "exchange", block: b });
                      idx += 1;
                      continue;
                    }
                    // Tool block: group >= 2 consecutive groupable read/inspection calls cleanly
                    const start = idx;
                    const runItems: ToolCallCard[] = [];
                    while (idx < blocks.length && blocks[idx].kind === "tool") {
                      const tb = blocks[idx];
                      const tc = tb.kind === "tool" ? tcById.get(tb.toolCallId) : undefined;
                      if (!tc || !isGroupableReadTool(tc)) break;
                      runItems.push(tc);
                      idx += 1;
                    }
                    if (runItems.length >= 2) {
                      const totalMs = runItems.reduce((acc, item) => acc + (item.durationMs ?? 0), 0);
                      segments.push({
                        kind: "readGroup",
                        key: `${msg.id}:rg:${start}`,
                        items: runItems,
                        totalMs,
                      });
                    } else if (runItems.length === 1) {
                      segments.push({ kind: "tool", tc: runItems[0] });
                    } else {
                      const tc = tcById.get(b.toolCallId);
                      if (tc) segments.push({ kind: "tool", tc });
                      idx += 1;
                    }
                  }

                  const renderToolRow = (tc: ToolCallCard, compactInsideGroup = false) => {
                    const pres = formatToolPresentation(tc);
                    const hasDetails = Boolean(tc.argsPreview || tc.outputPreview || tc.summary);
                    const defaultExpanded =
                      tc.status === "awaiting-approval" || tc.status === "error" || tc.status === "blocked";
                    const detailsKey = `tc:${tc.id}`;
                    const detailsOpen = expandedTimelineKeys[detailsKey] ?? defaultExpanded;
                    const canExpandDetails = tc.status !== "awaiting-approval" && hasDetails;
                    const isDetailsExpanded = canExpandDetails && detailsOpen;
                    const resolvedToolPath = tc.filePath
                      ? resolvePathWithinWorkspaceOrMounts(
                          workspaceRoot,
                          canonicalWorkspaceRoot,
                          mountedFolders,
                          tc.filePath
                        )
                      : null;
                    const cpRecord = tc.checkpointId
                      ? checkpointById.get(tc.checkpointId)
                      : undefined;
                    const isReverted = Boolean(cpRecord?.reverted);
                    const revertKey = tc.checkpointId ? `tc:${tc.id}` : "";
                    const isConfirmingRevert = Boolean(
                      revertKey &&
                        pendingRevertKey === revertKey &&
                        !anyAgentRunning &&
                        !anyRevertBusy &&
                        !isReverted
                    );
                    const revertFileLabel = pathBasename(cpRecord?.filePath ?? tc.filePath ?? "file");
                    const isHttpTool =
                      tc.toolName === "http_send_request" ||
                      tc.toolName === "http_security_audit" ||
                      tc.toolName === "http_fuzz_batch";
                    const linkedSubThreadExists = Boolean(
                      tc.subThreadId && threads.some((t) => t.id === tc.subThreadId)
                    );
                    const linkedSubRunning = Boolean(
                      tc.subThreadId &&
                        (activeRunIdsByThread[tc.subThreadId] || compactingThreads[tc.subThreadId])
                    );
                    const rowClass =
                      tc.status === "awaiting-approval"
                        ? "tool-trace-row is-approval"
                        : tc.status === "error"
                          ? "tool-trace-row is-error"
                          : tc.status === "blocked"
                            ? "tool-trace-row is-blocked"
                            : isDetailsExpanded
                              ? "tool-trace-row is-expanded"
                              : "tool-trace-row";

                    return (
                      <div
                        key={tc.id}
                        data-tool-card="true"
                        data-tool-id={tc.id}
                        className={rowClass}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setDockExtraCtx({
                            x: e.clientX,
                            y: e.clientY,
                            label: `Tool call ${tc.toolName} actions`,
                            items: [
                              ...(linkedSubThreadExists && tc.subThreadId
                                ? [
                                    {
                                      id: "inspect-subagent",
                                      label: linkedSubRunning
                                        ? "Inspect / Steer Sub-Agent"
                                        : "Inspect Sub-Agent Transcript",
                                      icon: <ArrowUpRight size={12} />,
                                      onSelect: () => {
                                        useWorkbenchStore.getState().focusAgentStage({ threadId: tc.subThreadId! });
                                        restoreFocusRaf(() => composerRef.current);
                                      },
                                    },
                                    ...(linkedSubRunning
                                      ? [
                                          {
                                            id: "stop-subagent",
                                            label: "Stop Sub-Agent",
                                            icon: <Square size={12} />,
                                            danger: true,
                                            onSelect: () => {
                                              useWorkbenchStore.getState().stopThreadRun(tc.subThreadId!);
                                            },
                                          },
                                        ]
                                      : []),
                                  ]
                                : []),
                              ...(hasDetails
                                ? [
                                    {
                                      id: "inspect",
                                      label: detailsOpen ? "Hide Tool Output" : "Inspect Tool Output",
                                      icon: <Wrench size={12} />,
                                      onSelect: () => toggleTimelineExpanded(detailsKey, defaultExpanded),
                                    },
                                  ]
                                : []),
                              ...(resolvedToolPath
                                ? [
                                    {
                                      id: "open-file",
                                      label: isImageFilePath(resolvedToolPath)
                                        ? `Preview ${pathBasename(resolvedToolPath)}`
                                        : `Open ${pathBasename(resolvedToolPath)} in Editor`,
                                      icon: isImageFilePath(resolvedToolPath) ? <Camera size={12} /> : <FileCode size={12} />,
                                      onSelect: () => void openFileAtLine(resolvedToolPath, 1),
                                    },
                                  ]
                                : []),
                              ...(tc.checkpointId
                                ? [
                                    {
                                      id: "diff",
                                      label: "View Checkpoint Diff",
                                      icon: <FileDiff size={12} />,
                                      onSelect: () => void openCheckpointDiff(tc.checkpointId!),
                                    },
                                  ]
                                : []),
                              {
                                id: "copy-out",
                                label: "Copy Tool Summary & Output",
                                icon: <Copy size={12} />,
                                onSelect: () => {
                                  void copyTextToClipboard(`${tc.toolName}: ${tc.summary}\n${tc.outputPreview ?? ""}`).then((ok) => {
                                    if (!mountedRef.current) return;
                                    pushToast(ok ? "info" : "error", ok ? `Copied ${tc.toolName} output` : "Clipboard write failed");
                                  });
                                },
                              },
                              {
                                id: "attach-out",
                                label: "Attach Tool Output to Composer",
                                icon: <Paperclip size={12} />,
                                onSelect: () => {
                                  attachContextChip({
                                    id: `tc:${tc.id}`,
                                    kind: "target",
                                    label: `@${tc.toolName}`,
                                    detail: tc.summary.slice(0, 90),
                                    payload: `${tc.toolName} (${tc.status})\n${tc.summary}\n${tc.outputPreview ?? ""}`,
                                  });
                                  pushToast("info", `Attached @${tc.toolName} to composer`);
                                },
                              },
                            ],
                          });
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                          <button
                            type="button"
                            className="tool-trace-trigger"
                            aria-expanded={canExpandDetails ? isDetailsExpanded : undefined}
                            aria-controls={isDetailsExpanded ? `tc-details-${tc.id}` : undefined}
                            onClick={() => {
                              if (canExpandDetails) {
                                toggleTimelineExpanded(detailsKey, defaultExpanded);
                              }
                            }}
                            title={`${tc.toolName} · ${tc.summary}${tc.durationMs ? ` (${tc.durationMs}ms)` : ""}`}
                            style={{
                              flex: "1 1 min(calc(150px * var(--ui-zoom, 1)), 100%)",
                              minWidth: 0,
                              padding: compactInsideGroup ? "2px 4px" : "3px 6px",
                              cursor: canExpandDetails ? "pointer" : "default",
                            }}
                          >
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                              {renderToolCategoryIcon(pres.category, tc.status === "running")}
                              <span
                                style={{
                                  fontWeight: 500,
                                  color:
                                    tc.status === "error" || tc.status === "blocked"
                                      ? "var(--sev-critical)"
                                      : tc.status === "awaiting-approval"
                                        ? "var(--accent-gold)"
                                        : tc.status === "running"
                                          ? "var(--ink-primary)"
                                          : "var(--ink-secondary)",
                                  flexShrink: 0,
                                }}
                              >
                                {pres.verb}
                              </span>
                              <span
                                className="mono"
                                style={{
                                  color: "var(--ink-muted)",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                  minWidth: 0,
                                }}
                              >
                                {pres.target}
                              </span>
                            </span>
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                              {tc.status === "running" && (
                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--accent-gold)" }}>
                                  running
                                </span>
                              )}
                              {tc.status === "awaiting-approval" && (
                                <span className="sev-badge sev-medium">Approval</span>
                              )}
                              {tc.status === "blocked" && (
                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)", fontWeight: 600 }}>
                                  Blocked
                                </span>
                              )}
                              {tc.status === "error" && (
                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)", fontWeight: 600 }}>
                                  ERR
                                </span>
                              )}
                              {tc.status === "success" && typeof tc.durationMs === "number" && tc.durationMs > 0 && (
                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", fontVariantNumeric: "tabular-nums" }}>
                                  {tc.durationMs >= 1000 ? `${(tc.durationMs / 1000).toFixed(1)}s` : `${tc.durationMs}ms`}
                                </span>
                              )}
                              {canExpandDetails && (
                                <ChevronRight
                                  size={10}
                                  aria-hidden="true"
                                  className={`disclosure-chevron ${isDetailsExpanded ? "open" : ""}`}
                                  style={{ opacity: 0.65 }}
                                />
                              )}
                            </span>
                          </button>

                          {/* Quiet inline quick actions (no bulky 3rd row of bordered pills) */}
                          {(linkedSubThreadExists || tc.checkpointId || (resolvedToolPath && tc.toolName !== "fs_delete_file" && tc.toolName !== "fs_create_dir") || isHttpTool) && (
                            <span style={{ display: "inline-flex", alignItems: "center", flexWrap: "wrap", gap: 3, marginLeft: "auto", maxWidth: "100%", paddingRight: 4 }}>
                              {linkedSubThreadExists && tc.subThreadId && (() => {
                                const subPendingApproval = getPendingApprovalForThread(tc.subThreadId, threads);
                                return (
                                <>
                                  {tc.fallbackReason && tc.requestedModelId && (
                                    <span
                                      className="meta-chip"
                                      style={{
                                        color: "var(--sev-medium)",
                                        borderColor: "var(--sev-medium)",
                                        fontSize: "var(--fs-2xs)",
                                        maxWidth: "min(calc(130px * var(--ui-zoom, 1)), 100%)",
                                        overflow: "hidden",
                                        textOverflow: "ellipsis",
                                        whiteSpace: "nowrap",
                                        minWidth: 0,
                                      }}
                                      title={`Model fallback: requested ${tc.requestedModelId} → running ${tc.subModelId ?? "fallback"} (${tc.fallbackReason})`}
                                    >
                                      Fallback → {tc.subModelId ?? "alt"}
                                    </span>
                                  )}
                                  {!tc.fallbackReason && tc.subModelId && tc.subModelId !== (activeThread.config.customModelOverride.trim() || activeThread.config.modelId) && (
                                    <span
                                      className="mono"
                                      style={{
                                        fontSize: "var(--fs-2xs)",
                                        color: "var(--ink-muted)",
                                        maxWidth: "min(calc(90px * var(--ui-zoom, 1)), 35%)",
                                        overflow: "hidden",
                                        textOverflow: "ellipsis",
                                        whiteSpace: "nowrap",
                                      }}
                                      title={`Delegated model: ${tc.subModelId}`}
                                    >
                                      {tc.subModelId}
                                    </span>
                                  )}
                                  {subPendingApproval ? (
                                    <button
                                      type="button"
                                      className="tool-inline-action"
                                      style={{ color: "var(--sev-medium)", fontWeight: 600 }}
                                      aria-label={`Review pending approval (${subPendingApproval.toolCall.toolName}) in sub-agent ${tc.summary}`}
                                      title={`Sub-agent awaiting tool approval: ${subPendingApproval.toolCall.toolName}`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        useWorkbenchStore
                                          .getState()
                                          .focusAgentStage({ threadId: subPendingApproval.threadId });
                                        restoreFocusRaf(() => composerRef.current);
                                      }}
                                    >
                                      Approval needed →
                                    </button>
                                  ) : (
                                    <button
                                      type="button"
                                      className="tool-inline-action"
                                      aria-label={
                                        linkedSubRunning
                                          ? `Inspect or steer sub-agent ${tc.summary}`
                                          : `Inspect sub-agent ${tc.summary}`
                                      }
                                      title={linkedSubRunning ? "Open live sub-agent thread to watch or steer mid-turn" : "Inspect sub-agent transcript"}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        useWorkbenchStore.getState().focusAgentStage({ threadId: tc.subThreadId! });
                                        restoreFocusRaf(() => composerRef.current);
                                      }}
                                    >
                                      {linkedSubRunning ? "Inspect / Steer →" : "Inspect →"}
                                    </button>
                                  )}
                                  {linkedSubRunning && (
                                    <button
                                      type="button"
                                      className="tool-inline-action"
                                      style={{ color: "var(--sev-critical)" }}
                                      aria-label={`Stop sub-agent ${tc.summary}`}
                                      title="Stop this sub-agent independently"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        useWorkbenchStore.getState().stopThreadRun(tc.subThreadId!);
                                        restoreFocusRaf(() => composerRef.current, undefined, { onlyIfDropped: true });
                                      }}
                                    >
                                      Stop
                                    </button>
                                  )}
                                </>
                                );
                              })()}
                              {resolvedToolPath && tc.toolName !== "fs_delete_file" && tc.toolName !== "fs_create_dir" && !tc.checkpointId && (
                                <button
                                  type="button"
                                  className="tool-inline-action"
                                  title={
                                    isImageFilePath(resolvedToolPath)
                                      ? `Preview screenshot ${pathBasename(resolvedToolPath)}`
                                      : `Open ${tc.filePath} in Editor`
                                  }
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void openFileAtLine(resolvedToolPath, 1);
                                  }}
                                >
                                  {isImageFilePath(resolvedToolPath) ? "Preview" : "Open"}
                                </button>
                              )}
                              {tc.checkpointId && (
                                <>
                                  <button
                                    type="button"
                                    className="tool-inline-action"
                                    aria-label={`View checkpoint diff for ${tc.toolName}`}
                                    title="View Diff"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      openCheckpointDiff(tc.checkpointId!);
                                    }}
                                  >
                                    Diff
                                  </button>
                                  <button
                                    ref={(el) => {
                                      if (revertKey) revertChkBtnRefs.current[revertKey] = el;
                                    }}
                                    type="button"
                                    className="tool-inline-action"
                                    disabled={anyAgentRunning || anyRevertBusy}
                                    aria-expanded={!isReverted ? isConfirmingRevert : undefined}
                                    aria-controls={!isReverted && isConfirmingRevert ? `agent-tool-revert-${tc.id}` : undefined}
                                    aria-label={
                                      isReverted
                                        ? `Re-apply reverted checkpoint for ${revertFileLabel}`
                                        : `Revert checkpoint for ${revertFileLabel}`
                                    }
                                    title={isReverted ? `Re-apply ${revertFileLabel}` : `Revert ${revertFileLabel}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      if (isReverted) {
                                        void reapplyCheckpointById(tc.checkpointId!);
                                      } else {
                                        setPendingRevertKey((cur) => (cur === revertKey ? null : revertKey));
                                      }
                                    }}
                                  >
                                    {isReverted ? "Re-apply" : "Revert"}
                                  </button>
                                </>
                              )}
                              {isHttpTool && tc.status === "success" && (
                                <button
                                  type="button"
                                  className="tool-inline-action"
                                  title="Open HTTP Repeater & Proxy Workbench"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                                      subtitle: "Scope-Brokered",
                                    });
                                  }}
                                >
                                  Repeater
                                </button>
                              )}
                            </span>
                          )}
                        </div>

                        {/* Lazy clickable inline screenshot thumbnail for headless_browser captures */}
                        {pres.isImageArtifact && resolvedToolPath && tc.status === "success" && workspaceRoot && (
                          <InlineScreenshotThumb
                            workspaceRoot={workspaceRoot}
                            toolCallId={tc.id}
                            filePath={resolvedToolPath}
                            onOpen={() => void openFileAtLine(resolvedToolPath, 1)}
                          />
                        )}

                        {tc.status === "awaiting-approval" && tc.approvalId && (
                          <div style={{ marginTop: 6, display: "flex", flexDirection: "column", gap: 6 }}>
                            <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-secondary)", overflowWrap: "anywhere" }}>
                              {tc.summary}
                            </div>
                            {tc.argsPreview && (
                              <pre
                                className="mono"
                                role="region"
                                tabIndex={0}
                                aria-label={`${tc.toolName} approval arguments`}
                                style={{
                                  margin: 0,
                                  padding: "5px 6px",
                                  borderRadius: 3,
                                  background: "var(--bg-void)",
                                  border: "1px solid var(--border-hairline)",
                                  fontSize: "var(--fs-2xs)",
                                  color: "var(--ink-secondary)",
                                  overflowX: "auto",
                                  maxHeight: "calc(160px * var(--ui-zoom, 1))",
                                }}
                              >
                                {tc.argsPreview}
                              </pre>
                            )}
                            <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                              <button
                                type="button"
                                className="pill-btn gold"
                                aria-label={`Approve ${tc.toolName} once`}
                                onClick={() => {
                                  resolveToolApproval(tc.approvalId!, true);
                                  setDenyFeedbackApprovalId(null);
                                  setDenyFeedbackText("");
                                  restoreFocusRaf(() => composerRef.current);
                                }}
                              >
                                <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>Allow Once</span>
                              </button>
                              <button
                                type="button"
                                className="pill-btn"
                                aria-label={`Always allow ${tc.toolName} in this session`}
                                title={`Approve ${tc.toolName} now and auto-approve future non-drastic ${tc.toolName} calls in this thread`}
                                onClick={() => {
                                  resolveToolApproval(tc.approvalId!, true, { alwaysAllowTool: true });
                                  setDenyFeedbackApprovalId(null);
                                  setDenyFeedbackText("");
                                  pushToast("info", `Always allowing ${tc.toolName} in this session`);
                                  restoreFocusRaf(() => composerRef.current);
                                }}
                              >
                                <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>Always Allow {tc.toolName}</span>
                              </button>
                              <button
                                type="button"
                                className="pill-btn sev-ok"
                                disabled={Boolean(approvingFullAutoIds[tc.approvalId!])}
                                aria-label={`Approve ${tc.toolName} and switch thread to Full Auto always allow`}
                                title="Approve this tool AND switch this thread to Full Auto (Always Allow · Zero Permission Prompts)"
                                onClick={() => {
                                  if (approvingFullAutoIdsRef.current.has(tc.approvalId!)) return;
                                  setDenyFeedbackApprovalId(null);
                                  setDenyFeedbackText("");
                                  void handleApproveAndFullAutoSafe(tc.approvalId!, activeThread.id).then(() => {
                                    if (mountedRef.current) {
                                      pushToast("success", "Approved & switched to Full Auto (Always Allow)");
                                      announce("Approved tool and switched thread to Full Auto");
                                    }
                                  });
                                  restoreFocusRaf(() => composerRef.current);
                                }}
                              >
                                <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>{approvingFullAutoIds[tc.approvalId!] ? "Approving…" : "Allow & Full Auto"}</span>
                              </button>
                              <button
                                type="button"
                                className="pill-btn"
                                aria-label={`Deny ${tc.toolName}`}
                                onClick={() => {
                                  resolveToolApproval(tc.approvalId!, false);
                                  setDenyFeedbackApprovalId(null);
                                  setDenyFeedbackText("");
                                  restoreFocusRaf(() => composerRef.current);
                                }}
                              >
                                <X size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>Deny</span>
                              </button>
                              <button
                                type="button"
                                className={`pill-btn ${denyFeedbackApprovalId === tc.approvalId ? "gold-outline" : ""}`}
                                aria-expanded={denyFeedbackApprovalId === tc.approvalId}
                                aria-label={`Deny ${tc.toolName} with steering feedback`}
                                title="Reject this tool call and tell the agent how to adjust its approach"
                                onClick={() => {
                                  setDenyFeedbackApprovalId((cur) =>
                                    cur === tc.approvalId ? null : tc.approvalId!
                                  );
                                  setDenyFeedbackText("");
                                }}
                              >
                                <span>Deny &amp; Steer…</span>
                              </button>
                            </div>
                            {denyFeedbackApprovalId === tc.approvalId && (
                              <div style={{ display: "flex", gap: 5, marginTop: 6, alignItems: "center" }}>
                                <input
                                  type="text"
                                  autoFocus
                                  className="field-input"
                                  style={{ flex: 1, minWidth: 0, fontSize: "var(--fs-xs)" }}
                                  placeholder="Explain why or what to do instead (Enter to send)…"
                                  aria-label="Denial steering feedback"
                                  value={denyFeedbackText}
                                  onChange={(e) => setDenyFeedbackText(e.target.value)}
                                  onKeyDown={(e) => {
                                    if (e.key === "Enter" && !isImeComposing(e)) {
                                      e.preventDefault();
                                      resolveToolApproval(tc.approvalId!, false, {
                                        feedback: denyFeedbackText.trim() || undefined,
                                      });
                                      setDenyFeedbackApprovalId(null);
                                      setDenyFeedbackText("");
                                      restoreFocusRaf(() => composerRef.current);
                                    } else if (e.key === "Escape") {
                                      e.preventDefault();
                                      e.stopPropagation();
                                      e.nativeEvent.stopPropagation();
                                      setDenyFeedbackApprovalId(null);
                                      setDenyFeedbackText("");
                                      restoreFocusRaf(() => composerRef.current);
                                    }
                                  }}
                                />
                                <button
                                  type="button"
                                  className="pill-btn danger"
                                  onClick={() => {
                                    resolveToolApproval(tc.approvalId!, false, {
                                      feedback: denyFeedbackText.trim() || undefined,
                                    });
                                    setDenyFeedbackApprovalId(null);
                                    setDenyFeedbackText("");
                                    restoreFocusRaf(() => composerRef.current);
                                  }}
                                >
                                  Deny &amp; steer
                                </button>
                              </div>
                            )}
                          </div>
                        )}

                        {detailsOpen && tc.status !== "awaiting-approval" && hasDetails && (
                          <div
                            id={`tc-details-${tc.id}`}
                            className="disclosure-body"
                            style={{
                              padding: "4px 8px 6px 22px",
                              display: "flex",
                              flexDirection: "column",
                              gap: 5,
                            }}
                          >
                            <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", overflowWrap: "anywhere" }}>
                              <span className="mono" style={{ color: "var(--ink-muted)", marginRight: 6 }}>
                                {tc.toolName}
                              </span>
                              {tc.summary}
                            </div>
                            {tc.argsPreview && (
                              <div>
                                <div className="eyebrow" style={{ marginBottom: 2 }}>Arguments</div>
                                <pre
                                  className="mono selectable"
                                  role="region"
                                  tabIndex={0}
                                  aria-label={`${tc.toolName} arguments`}
                                  style={{
                                    margin: 0,
                                    padding: "4px 6px",
                                    borderRadius: 3,
                                    background: "var(--bg-void)",
                                    border: "1px solid var(--border-hairline)",
                                    fontSize: "var(--fs-2xs)",
                                    color: "var(--ink-secondary)",
                                    overflowX: "auto",
                                    maxHeight: "calc(140px * var(--ui-zoom, 1))",
                                  }}
                                >
                                  {tc.argsPreview}
                                </pre>
                              </div>
                            )}
                            {tc.outputPreview && (() => {
                              const fullLoaded = loadedToolOutputs[tc.id];
                              const displayedOutput = fullLoaded ?? tc.outputPreview;
                              const canLoadFull = Boolean(tc.outputTruncated && fullLoaded === undefined && isTauriRuntime());
                              const isLoadingFull = loadingToolOutputId === tc.id;
                              return (
                              <div>
                                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, marginBottom: 2 }}>
                                  <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                                    <span>Output</span>
                                    {tc.outputTruncated && typeof tc.outputTotalChars === "number" && (
                                      <span
                                        className="mono"
                                        style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", textTransform: "none" }}
                                        title={
                                          fullLoaded !== undefined
                                            ? "Showing full session tool output"
                                            : "Preview is condensed; click Full to load complete output from session memory"
                                        }
                                      >
                                        {fullLoaded !== undefined
                                          ? `(${fullLoaded.length.toLocaleString()} chars)`
                                          : `(${tc.outputPreview.length.toLocaleString()}/${tc.outputTotalChars.toLocaleString()} chars)`}
                                      </span>
                                    )}
                                  </span>
                                  <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                                    {canLoadFull && (
                                      <button
                                        type="button"
                                        className="code-action-btn"
                                        disabled={isLoadingFull}
                                        aria-label={`Load full ${tc.toolName} output`}
                                        title="Load full untruncated tool output from live session"
                                        onClick={() => void loadFullToolOutput(tc.id)}
                                      >
                                        {isLoadingFull ? "Loading…" : "Full"}
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
                                      aria-label={`Copy ${tc.toolName} output`}
                                      title={canLoadFull ? "Copy full tool output" : "Copy tool output"}
                                      onClick={() => {
                                        void (async () => {
                                          const textToCopy = canLoadFull
                                            ? (await loadFullToolOutput(tc.id)) ?? displayedOutput
                                            : displayedOutput;
                                          const ok = await copyTextToClipboard(textToCopy ?? "");
                                          if (!mountedRef.current) return;
                                          if (ok) flashCopied(`tc:${tc.id}`, `Copied ${tc.toolName} output`);
                                          else pushToast("error", `Failed to copy ${tc.toolName} output to clipboard`);
                                        })();
                                      }}
                                    >
                                      {copiedKey === `tc:${tc.id}` ? <Check size={9} aria-hidden="true" color="var(--sev-ok)" /> : <Copy size={9} aria-hidden="true" />}
                                    </button>
                                  </div>
                                </div>
                                <pre
                                  className="mono selectable"
                                  role="region"
                                  tabIndex={0}
                                  aria-label={`${tc.toolName} output`}
                                  style={{
                                    margin: 0,
                                    padding: "4px 6px",
                                    borderRadius: 3,
                                    background: "var(--bg-void)",
                                    border: "1px solid var(--border-hairline)",
                                    fontSize: "var(--fs-2xs)",
                                    color: "var(--ink-secondary)",
                                    overflowX: "auto",
                                    maxHeight: fullLoaded !== undefined
                                      ? "calc(340px * var(--ui-zoom, 1))"
                                      : "calc(180px * var(--ui-zoom, 1))",
                                  }}
                                >
                                  {displayedOutput}
                                </pre>
                                {(() => {
                                  const outLinks = extractUniqueOutputFileLinks(
                                    displayedOutput,
                                    workspaceRoot,
                                    { maxLinks: 5, canonicalWorkspaceRoot, mountedFolders }
                                  );
                                  if (outLinks.length === 0) return null;
                                  return (
                                    <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap", marginTop: 4 }}>
                                      {outLinks.map((lnk) => (
                                        <button
                                          key={`${lnk.confinedPath}:${lnk.line}:${lnk.column}`}
                                          type="button"
                                          className="chat-file-link"
                                          title={`Open ${lnk.displayLabel}`}
                                          onClick={() => void openFileAtLine(lnk.confinedPath, lnk.line, lnk.column)}
                                        >
                                          <FileCode size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                          <span>{lnk.displayLabel}</span>
                                        </button>
                                      ))}
                                    </div>
                                  );
                                })()}
                              </div>
                              );
                            })()}
                            {(() => {
                              const blockedHost = extractBlockedScopeHost(tc);
                              if (!blockedHost) return null;
                              return (
                                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", paddingTop: 2 }}>
                                  <button
                                    type="button"
                                    className="pill-btn gold-outline"
                                    onClick={() => {
                                      addScopeRule(blockedHost, "allow", `Allowed from blocked ${tc.toolName} tool card`);
                                      pushToast("success", `Added ${blockedHost} to Rules of Engagement scope`);
                                      announce(`Added ${blockedHost} to authorized scope`);
                                      const retryMsg = `Authorized ${blockedHost} in Rules of Engagement scope. Please retry ${tc.toolName} and continue.`;
                                      if (activeRunId) {
                                        void steerActiveAgentRun(retryMsg, activeThread.id);
                                      } else if (!compactingThreadId && !compactingThreads[activeThread.id]) {
                                        sendUserMessage(retryMsg);
                                      }
                                    }}
                                  >
                                    <Shield size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                    <span>Allow {blockedHost} in Scope &amp; Retry</span>
                                  </button>
                                </div>
                              );
                            })()}
                          </div>
                        )}

                        {isConfirmingRevert && tc.checkpointId && (
                          <div
                            id={`agent-tool-revert-${tc.id}`}
                            role="alert"
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.preventDefault();
                                e.stopPropagation();
                                e.nativeEvent.stopPropagation();
                                setPendingRevertKey(null);
                                restoreFocusRaf(() => revertChkBtnRefs.current[revertKey], () => composerRef.current);
                              }
                            }}
                            style={{
                              margin: "4px 6px 6px",
                              padding: "5px 7px",
                              borderRadius: 4,
                              border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                              background: "color-mix(in srgb, var(--sev-critical) 10%, var(--bg-elevated))",
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 6,
                              flexWrap: "wrap",
                              fontSize: "var(--fs-2xs)",
                            }}
                          >
                            <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                              Revert <strong>{revertFileLabel}</strong> to pre-edit snapshot?
                            </span>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                              <button
                                type="button"
                                className="pill-btn"
                                autoFocus
                                onClick={() => {
                                  setPendingRevertKey(null);
                                  restoreFocusRaf(() => revertChkBtnRefs.current[revertKey], () => composerRef.current);
                                }}
                              >
                                Cancel
                              </button>
                              <button
                                type="button"
                                className="pill-btn danger"
                                disabled={anyAgentRunning || anyRevertBusy}
                                onClick={() => {
                                  if (revertingTurnRef.current || useWorkbenchStore.getState().revertingCheckpoints) {
                                    return;
                                  }
                                  const cid = tc.checkpointId!;
                                  setPendingRevertKey(null);
                                  void revertCheckpointById(cid);
                                  restoreFocusRaf(() => composerRef.current);
                                }}
                              >
                                Confirm Revert
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  };

                  return (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {segments.map((seg) => {
                        if (seg.kind === "reasoning") {
                          const rKey = `think:${seg.block.id}`;
                          const rOpen = expandedTimelineKeys[rKey] ?? false;
                          const rDomId = `think-trace-${seg.block.id.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
                          return (
                            <div
                              key={seg.block.id}
                              data-reasoning-card="true"
                              className="think-trace-block"
                              onContextMenu={(e) => {
                                e.preventDefault();
                                e.stopPropagation();
                                setDockExtraCtx({
                                  x: e.clientX,
                                  y: e.clientY,
                                  label: "Reasoning trace actions",
                                  items: [
                                    {
                                      id: "toggle-think",
                                      label: rOpen ? "Collapse Reasoning" : "Expand Reasoning",
                                      icon: <Brain size={12} />,
                                      onSelect: () => toggleTimelineExpanded(rKey, false),
                                    },
                                    {
                                      id: "copy-think",
                                      label: "Copy Reasoning Trace",
                                      icon: <Copy size={12} />,
                                      onSelect: () => {
                                        void copyTextToClipboard(seg.block.text).then((ok) => {
                                          if (mountedRef.current && ok) pushToast("info", "Copied reasoning trace");
                                        });
                                      },
                                    },
                                    {
                                      id: "attach-think",
                                      label: "Attach Reasoning to Composer",
                                      icon: <Paperclip size={12} />,
                                      onSelect: () => {
                                        attachContextChip({
                                          id: `think:${seg.block.id}`,
                                          kind: "target",
                                          label: "@reasoning",
                                          detail: seg.block.text.slice(0, 80),
                                          payload: seg.block.text.slice(0, 4000),
                                        });
                                        pushToast("info", "Attached reasoning trace to composer");
                                      },
                                    },
                                  ],
                                });
                              }}
                            >
                              <button
                                type="button"
                                className={`think-trace-trigger ${seg.block.streaming ? "streaming" : ""}`}
                                aria-expanded={rOpen}
                                aria-controls={rOpen ? rDomId : undefined}
                                onClick={() => toggleTimelineExpanded(rKey, false)}
                              >
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                                  <ChevronRight
                                    size={11}
                                    aria-hidden="true"
                                    className={`disclosure-chevron ${rOpen ? "open" : ""}`}
                                  />
                                  {seg.block.streaming ? (
                                    <span className="streaming-dot" aria-hidden="true" style={{ width: 6, height: 6 }} />
                                  ) : (
                                    <Brain size={10} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.72 }} />
                                  )}
                                  <LiveReasoningLabel
                                    streaming={seg.block.streaming}
                                    startedAtMs={seg.block.startedAtMs}
                                    durationSec={seg.block.durationSec}
                                  />
                                </span>
                                {rOpen && (
                                  <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                                    Hide
                                  </span>
                                )}
                              </button>
                              {rOpen && (
                                <div
                                  id={rDomId}
                                  role="region"
                                  tabIndex={0}
                                  aria-label="Reasoning trace"
                                  className="think-trace-body disclosure-body selectable"
                                >
                                  {seg.block.text}
                                </div>
                              )}
                            </div>
                          );
                        }
                        if (seg.kind === "text") {
                          return (
                            <RichMarkdown
                              key={seg.block.id}
                              content={seg.block.text}
                              onInsertInEditor={hasActiveEditor ? requestEditorInsert : undefined}
                              onSendToTerminal={requestTerminalPaste}
                              onOpenFileRef={handleOpenChatFileRef}
                            />
                          );
                        }
                        if (seg.kind === "exchange") {
                          const ex = seg.block;
                          const exKey = `ex:${ex.id}`;
                          const exOpen = expandedTimelineKeys[exKey] ?? false;
                          const exDomId = `peer-ex-${ex.id.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
                          const peerExists = Boolean(
                            ex.peerThreadId && threads.some((th) => th.id === ex.peerThreadId)
                          );
                          const dirVerb =
                            ex.direction === "received"
                              ? "From"
                              : ex.direction === "sent"
                                ? "To"
                                : ex.direction === "broadcast"
                                  ? "Broadcast"
                                  : "Steering";
                          return (
                            <div
                              key={ex.id}
                              data-exchange-card="true"
                              className={`peer-exchange-row dir-${ex.direction}${exOpen ? " is-expanded" : ""}`}
                              onContextMenu={(e) => {
                                e.preventDefault();
                                e.stopPropagation();
                                setDockExtraCtx({
                                  x: e.clientX,
                                  y: e.clientY,
                                  label: `${dirVerb} ${ex.peerLabel} handoff actions`,
                                  items: [
                                    {
                                      id: "toggle-ex",
                                      label: exOpen ? "Collapse Handoff" : "Expand Handoff",
                                      icon: <Radio size={12} />,
                                      onSelect: () => toggleTimelineExpanded(exKey, false),
                                    },
                                    ...(peerExists && ex.peerThreadId
                                      ? [
                                          {
                                            id: "jump-peer",
                                            label: `Open Stream: ${ex.peerLabel}`,
                                            icon: <ArrowUpRight size={12} />,
                                            onSelect: () => setActiveThread(ex.peerThreadId!),
                                          },
                                        ]
                                      : []),
                                    {
                                      id: "copy-ex",
                                      label: "Copy Handoff Note",
                                      icon: <Copy size={12} />,
                                      onSelect: () => {
                                        void copyTextToClipboard(`[${ex.topic}] ${ex.title}\n${ex.content}`).then((ok) => {
                                          if (mountedRef.current && ok) pushToast("info", "Copied handoff note");
                                        });
                                      },
                                    },
                                    {
                                      id: "attach-ex",
                                      label: "Attach Handoff to Composer",
                                      icon: <Paperclip size={12} />,
                                      onSelect: () => {
                                        attachContextChip({
                                          id: `peer:${ex.id}`,
                                          kind: "peer",
                                          label: `@handoff:${ex.topic}`,
                                          detail: `${ex.peerLabel}: ${ex.title}`,
                                          payload: `[${ex.topic}] ${ex.title} (${ex.peerLabel})\n${ex.content}`,
                                        });
                                        pushToast("info", "Attached handoff note to composer");
                                      },
                                    },
                                  ],
                                });
                              }}
                            >
                              <div style={{ display: "flex", alignItems: "center", gap: 4, minWidth: 0 }}>
                                <button
                                  type="button"
                                  className="peer-exchange-trigger"
                                  aria-expanded={exOpen}
                                  aria-controls={exOpen ? exDomId : undefined}
                                  onClick={() => toggleTimelineExpanded(exKey, false)}
                                  title={`${dirVerb} ${ex.peerLabel} [${ex.topic}] — ${ex.title}`}
                                  style={{ flex: 1, minWidth: 0 }}
                                >
                                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                                    {ex.direction === "received" ? (
                                      <ArrowDownLeft size={11} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                                    ) : ex.direction === "sent" ? (
                                      <ArrowUpRight size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                                    ) : ex.direction === "broadcast" ? (
                                      <Radio size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                                    ) : (
                                      <Compass size={11} aria-hidden="true" color="var(--agent-think)" style={{ flexShrink: 0 }} />
                                    )}
                                    <span
                                      className="mono"
                                      style={{
                                        fontWeight: 600,
                                        color: "var(--ink-primary)",
                                        maxWidth: "min(calc(150px * var(--ui-zoom, 1)), 52%)",
                                        overflow: "hidden",
                                        textOverflow: "ellipsis",
                                        whiteSpace: "nowrap",
                                        flexShrink: 1,
                                        minWidth: 0,
                                      }}
                                    >
                                      {ex.direction === "steering"
                                        ? "Steering"
                                        : `${dirVerb} ${ex.peerLabel}${ex.actorLabel && ex.actorLabel !== ex.peerLabel ? ` (${ex.actorLabel})` : ""}`}
                                    </span>
                                    <span
                                      style={{
                                        color: "var(--ink-muted)",
                                        overflow: "hidden",
                                        textOverflow: "ellipsis",
                                        whiteSpace: "nowrap",
                                        minWidth: 0,
                                        flex: 1,
                                      }}
                                    >
                                      {ex.title}
                                    </span>
                                  </span>
                                  <span style={{ display: "inline-flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                                    {ex.direction !== "steering" && (
                                      <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                        {ex.deliveredLive ? "live" : "queued"}
                                      </span>
                                    )}
                                    <ChevronRight
                                      size={10}
                                      aria-hidden="true"
                                      className={`disclosure-chevron ${exOpen ? "open" : ""}`}
                                      style={{ opacity: 0.65 }}
                                    />
                                  </span>
                                </button>
                                {ex.direction === "received" &&
                                  ex.deliveredLive === false &&
                                  !activeRunId &&
                                  !compactingThreadId && (
                                    <button
                                      type="button"
                                      className="tool-inline-action"
                                      style={{ flexShrink: 0 }}
                                      onClick={() => {
                                        sendUserMessage(
                                          `Act on the queued peer handoff from ${ex.peerLabel}: "${ex.title}".`
                                        );
                                      }}
                                      title="Wake this chat now to process the queued peer handoff"
                                      aria-label={`Wake chat to process handoff ${ex.title}`}
                                    >
                                      Wake
                                    </button>
                                  )}
                                {peerExists && ex.peerThreadId && (
                                  <button
                                    type="button"
                                    className="tool-inline-action"
                                    style={{ flexShrink: 0, marginRight: 4 }}
                                    onClick={() => setActiveThread(ex.peerThreadId!)}
                                    title={`Jump to peer stream ${ex.peerLabel}`}
                                    aria-label={`Jump to peer stream ${ex.peerLabel}`}
                                  >
                                    Open
                                  </button>
                                )}
                              </div>
                              {exOpen && (
                                <div
                                  id={exDomId}
                                  role="region"
                                  tabIndex={0}
                                  aria-label={`${dirVerb} ${ex.peerLabel} handoff details`}
                                  className="peer-exchange-body disclosure-body selectable"
                                >
                                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, marginBottom: 4 }}>
                                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                      [{ex.topic}] {ex.peerLabel}
                                      {ex.actorLabel && ex.actorLabel !== ex.peerLabel ? ` via ${ex.actorLabel}` : ""}
                                      {ex.timestamp ? ` · ${ex.timestamp}` : ""}
                                    </span>
                                    <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                                      {peerExists && ex.peerThreadId && ex.peerThreadId !== activeThread.id && (
                                        <button
                                          type="button"
                                          className="code-action-btn"
                                          aria-label={`Reply to ${ex.peerLabel}`}
                                          onClick={() => {
                                            setReplyingExchangeId((cur) => (cur === ex.id ? null : ex.id));
                                            setReplyExchangeDraft("");
                                          }}
                                        >
                                          Reply
                                        </button>
                                      )}
                                      <button
                                        type="button"
                                        className="code-action-btn"
                                        aria-label={`Copy ${dirVerb.toLowerCase()} handoff from ${ex.peerLabel}`}
                                        onClick={() =>
                                          void copyTextToClipboard(`[${ex.topic}] ${ex.title}\n${ex.content}`).then((ok) => {
                                            if (!mountedRef.current) return;
                                            const msg = ok ? "Copied handoff note" : "Clipboard write failed";
                                            pushToast(ok ? "info" : "error", msg);
                                            announce(msg);
                                          })
                                        }
                                      >
                                        <Copy size={9} aria-hidden="true" />
                                        Copy
                                      </button>
                                    </div>
                                  </div>
                                  <div>{ex.content}</div>
                                  {replyingExchangeId === ex.id && ex.peerThreadId && (
                                    <div style={{ display: "flex", alignItems: "center", gap: 4, marginTop: 6 }}>
                                      <input
                                        type="text"
                                        autoFocus
                                        className="field-input"
                                        value={replyExchangeDraft}
                                        onChange={(e) => setReplyExchangeDraft(e.target.value)}
                                        placeholder={`Reply to ${ex.peerLabel}…`}
                                        aria-label={`Reply note to ${ex.peerLabel}`}
                                        style={{ flex: 1, fontSize: "var(--fs-2xs)", height: "calc(24px * var(--ui-zoom, 1))" }}
                                        onKeyDown={(e) => {
                                          if (e.key === "Escape") {
                                            e.preventDefault();
                                            setReplyingExchangeId(null);
                                            setReplyExchangeDraft("");
                                          } else if (e.key === "Enter" && !isImeComposing(e) && replyExchangeDraft.trim() && !sendingExchangeReply) {
                                            e.preventDefault();
                                            const noteText = replyExchangeDraft.trim();
                                            setSendingExchangeReply(true);
                                            void useWorkbenchStore
                                              .getState()
                                              .sendNoteToThread(ex.peerThreadId!, `Re: ${ex.title}`, noteText)
                                              .finally(() => {
                                                if (!mountedRef.current) return;
                                                setSendingExchangeReply(false);
                                                setReplyingExchangeId(null);
                                                setReplyExchangeDraft("");
                                              });
                                          }
                                        }}
                                      />
                                      <button
                                        type="button"
                                        className="code-action-btn gold"
                                        disabled={!replyExchangeDraft.trim() || sendingExchangeReply}
                                        onClick={() => {
                                          const noteText = replyExchangeDraft.trim();
                                          if (!noteText || sendingExchangeReply) return;
                                          setSendingExchangeReply(true);
                                          void useWorkbenchStore
                                            .getState()
                                            .sendNoteToThread(ex.peerThreadId!, `Re: ${ex.title}`, noteText)
                                            .finally(() => {
                                              if (!mountedRef.current) return;
                                              setSendingExchangeReply(false);
                                              setReplyingExchangeId(null);
                                              setReplyExchangeDraft("");
                                            });
                                        }}
                                      >
                                        Send
                                      </button>
                                    </div>
                                  )}
                                  {ex.fileRefs && ex.fileRefs.length > 0 && (
                                    <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 6 }}>
                                      {ex.fileRefs.map((refPath) => (
                                        <button
                                          key={refPath}
                                          type="button"
                                          className="code-action-btn"
                                          title={`Open ${refPath}`}
                                          style={{ maxWidth: "100%", overflow: "hidden" }}
                                          onClick={() => handleOpenChatFileRef(refPath)}
                                        >
                                          <FileCode size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}>
                                            {refPath}
                                          </span>
                                        </button>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              )}
                            </div>
                          );
                        }
                        if (seg.kind === "tool") {
                          return renderToolRow(seg.tc, false);
                        }
                        const groupOpen = expandedTimelineKeys[seg.key] ?? false;
                        const groupDomId = `read-group-${seg.key.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
                        const groupLabel = summarizeReadGroup(seg.items);
                        const groupRunning = seg.items.some((item) => item.status === "running");
                        return (
                          <div key={seg.key} style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                            <button
                              type="button"
                              className="tool-group-trigger"
                              aria-expanded={groupOpen}
                              aria-controls={groupOpen ? groupDomId : undefined}
                              onClick={() => toggleTimelineExpanded(seg.key, false)}
                              title={`Click to ${groupOpen ? "collapse" : "inspect"} ${seg.items.length} consecutive inspection calls`}
                            >
                              <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                                <ChevronRight
                                  size={11}
                                  aria-hidden="true"
                                  className={`disclosure-chevron ${groupOpen ? "open" : ""}`}
                                />
                                {groupRunning ? (
                                  <span className="streaming-dot" aria-hidden="true" style={{ width: 6, height: 6 }} />
                                ) : (
                                  <Search size={10} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.72 }} />
                                )}
                                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                  {groupLabel}
                                </span>
                              </span>
                              {!groupRunning && seg.totalMs > 0 && (
                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0, fontVariantNumeric: "tabular-nums" }}>
                                  {seg.totalMs >= 1000 ? `${(seg.totalMs / 1000).toFixed(1)}s` : `${seg.totalMs}ms`}
                                </span>
                              )}
                            </button>
                            {groupOpen && (
                              <div id={groupDomId} className="tool-trace-group-list disclosure-body">
                                {seg.items.map((item) => renderToolRow(item, true))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  );
                })()}

                {/* Collapsible archived messages drawer on compacted briefing cards */}
                {msg.isCompactionBriefing && msg.compactedArchive && msg.compactedArchive.length > 0 && (() => {
                  const archiveKey = `compact-arch:${msg.id}`;
                  const archOpen = Boolean(expandedTimelineKeys[archiveKey]);
                  return (
                    <div
                      style={{
                        marginTop: 6,
                        borderRadius: 4,
                        border: "1px solid var(--border-hairline)",
                        background: "var(--bg-surface)",
                        overflow: "hidden",
                      }}
                    >
                      <button
                        type="button"
                        className="search-hit-row"
                        aria-expanded={archOpen}
                        onClick={() => toggleTimelineExpanded(archiveKey, false)}
                        style={{
                          width: "100%",
                          padding: "5px 8px",
                          display: "flex",
                          alignItems: "center",
                          gap: 6,
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-secondary)",
                          textAlign: "left",
                        }}
                      >
                        <ChevronRight
                          size={11}
                          aria-hidden="true"
                          className={`disclosure-chevron ${archOpen ? "open" : ""}`}
                        />
                        <span>
                          {archOpen ? "Hide" : "Show"} {msg.compactedArchive.length} earlier compacted message
                          {msg.compactedArchive.length === 1 ? "" : "s"}
                        </span>
                      </button>
                      {archOpen && (
                        <div
                          style={{
                            borderTop: "1px solid var(--border-hairline)",
                            padding: "6px 8px",
                            display: "flex",
                            flexDirection: "column",
                            gap: 6,
                            maxHeight: "calc(260px * var(--ui-zoom, 1))",
                            overflowY: "auto",
                            background: "var(--bg-canvas)",
                          }}
                        >
                          {msg.compactedArchive.map((arch) => (
                            <div
                              key={arch.id}
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--ink-secondary)",
                                borderBottom: "1px solid var(--border-hairline)",
                                paddingBottom: 5,
                              }}
                            >
                              <div style={{ fontWeight: 600, color: arch.role === "user" ? "var(--ink-primary)" : "var(--ink-muted)", marginBottom: 2 }}>
                                {arch.role === "user" ? "You" : arch.modelUsed || "Assistant"} · {arch.timestamp}
                              </div>
                              <div style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                                {arch.content.length > 900 ? `${arch.content.slice(0, 900)}…` : arch.content}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })()}

                {/* Per-Turn Files Changed Summary, Net Diff & LIFO Rollback */}
                {!isUser && (() => {
                  const turnChanges = turnFileChangesByMsgId.get(msg.id);
                  if (!turnChanges || turnChanges.files.length === 0) return null;
                  const isExpanded =
                    turnChangesExpanded[msg.id] !== undefined
                      ? turnChangesExpanded[msg.id]
                      : false;
                  const turnRevertKey = `turn:${msg.id}`;
                  const hasRevertible = turnChanges.revertibleCheckpointIdsLifo.length > 0;
                  const isRevertingThisTurn = revertingTurnMsgId === msg.id;
                  const isConfirmingTurnRevert = Boolean(
                    pendingRevertKey === turnRevertKey &&
                      hasRevertible &&
                      !anyAgentRunning &&
                      !anyRevertBusy
                  );
                  const hasAnyDiff = turnChanges.files.some((f) => f.hasNetDiff);
                  const listId = `turn-changes-list-${msg.id}`;
                  const confirmId = `turn-revert-confirm-${msg.id}`;
                  const toggleSummaryLabel = [
                    `${turnChanges.files.length} file${turnChanges.files.length === 1 ? "" : "s"} changed in this turn`,
                    turnChanges.totalAdded > 0 || turnChanges.totalRemoved > 0
                      ? `${turnChanges.totalAdded} line${turnChanges.totalAdded === 1 ? "" : "s"} added, ${turnChanges.totalRemoved} line${turnChanges.totalRemoved === 1 ? "" : "s"} removed`
                      : null,
                    turnChanges.allReverted ? "all reverted" : null,
                  ]
                    .filter(Boolean)
                    .join(", ");
                  return (
                    <section
                      id={`turn-changes-${msg.id}`}
                      aria-label={`Files changed in turn (${turnChanges.files.length})`}
                      style={{
                        marginTop: 7,
                        borderRadius: 4,
                        background: "var(--bg-surface)",
                        border: "1px solid var(--border-hairline)",
                        overflow: "hidden",
                      }}
                    >
                      <div
                        style={{
                          padding: "5px 7px",
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 6,
                          flexWrap: "wrap",
                          borderBottom:
                            isExpanded || isConfirmingTurnRevert
                              ? "1px solid var(--border-hairline)"
                              : "none",
                        }}
                      >
                        <button
                          ref={(el) => {
                            turnChangesToggleBtnRefs.current[msg.id] = el;
                          }}
                          type="button"
                          className="code-action-btn"
                          aria-expanded={isExpanded}
                          aria-controls={isExpanded ? listId : undefined}
                          aria-label={toggleSummaryLabel}
                          onClick={() =>
                            setTurnChangesExpanded((prev) => ({
                              ...prev,
                              [msg.id]: !isExpanded,
                            }))
                          }
                          style={{
                            flex: "1 1 min(calc(135px * var(--ui-zoom, 1)), 100%)",
                            minWidth: 0,
                            maxWidth: "100%",
                            flexWrap: "wrap",
                            whiteSpace: "normal",
                            rowGap: 2,
                            textAlign: "left",
                            justifyContent: "flex-start",
                            padding: "1px 3px",
                            gap: 4,
                          }}
                        >
                          {isExpanded ? (
                            <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                          ) : (
                            <ChevronRight size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                          )}
                          <FileDiff size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                          <span
                            className="eyebrow"
                            aria-hidden="true"
                            style={{
                              color: "var(--ink-primary)",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {turnChanges.files.length} file{turnChanges.files.length === 1 ? "" : "s"}
                          </span>
                          {(turnChanges.totalAdded > 0 || turnChanges.totalRemoved > 0) && (
                            <span
                              className="mono"
                              aria-hidden="true"
                              style={{ display: "inline-flex", gap: 4, fontSize: "var(--fs-2xs)", flexShrink: 0 }}
                            >
                              <span style={{ color: "var(--sev-ok)" }}>+{turnChanges.totalAdded}</span>
                              <span style={{ color: "var(--sev-critical)" }}>-{turnChanges.totalRemoved}</span>
                            </span>
                          )}
                          {turnChanges.allReverted && (
                            <span
                              className="mono"
                              aria-hidden="true"
                              style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}
                            >
                              (reverted)
                            </span>
                          )}
                        </button>

                        <div
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 4,
                            flexShrink: 0,
                            flexWrap: "wrap",
                            maxWidth: "100%",
                            minWidth: 0,
                          }}
                        >
                          {hasAnyDiff && (
                            <button
                              type="button"
                              className="code-action-btn bordered"
                              aria-label={`Copy multi-file unified diff patch for ${turnChanges.files.length} changed file${turnChanges.files.length === 1 ? "" : "s"}`}
                              title="Copy net multi-file unified diff patch for this turn"
                              onClick={() => {
                                const bundle = buildTurnUnifiedDiffBundle(turnChanges);
                                if (!bundle.patch) {
                                  const msgText = bundle.truncated
                                    ? "Turn diff exceeds clipboard patch size limit — open individual files via Diff"
                                    : "No net line differences in this turn";
                                  pushToast(bundle.truncated ? "error" : "info", msgText);
                                  announce(msgText);
                                  return;
                                }
                                void copyTextToClipboard(bundle.patch).then((ok) => {
                                  if (!mountedRef.current) return;
                                  if (ok) {
                                    flashCopied(
                                      `turn-patch:${msg.id}`,
                                      `Copied net turn patch (${bundle.fileCount} file${bundle.fileCount === 1 ? "" : "s"}${bundle.truncated ? ", truncated" : ""})`
                                    );
                                  } else {
                                    pushToast("error", "Failed copying turn patch to clipboard");
                                    announce("Failed copying turn patch to clipboard");
                                  }
                                });
                              }}
                            >
                              {copiedKey === `turn-patch:${msg.id}` ? (
                                <Check size={9} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                              ) : (
                                <Copy size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                              )}
                              <span>Patch</span>
                            </button>
                          )}
                          {hasRevertible && (
                            <button
                              ref={(el) => {
                                revertChkBtnRefs.current[turnRevertKey] = el;
                              }}
                              type="button"
                              className={`code-action-btn bordered ${isConfirmingTurnRevert ? "danger" : ""}`}
                              disabled={anyAgentRunning || anyRevertBusy}
                              aria-expanded={isConfirmingTurnRevert}
                              aria-controls={isConfirmingTurnRevert ? confirmId : undefined}
                              aria-label={`Revert ${turnChanges.revertibleCheckpointIdsLifo.length} checkpoint${turnChanges.revertibleCheckpointIdsLifo.length === 1 ? "" : "s"} from this turn`}
                              title={
                                anyRevertBusy
                                  ? "Wait for active turn revert to finish"
                                  : anyAgentRunning
                                    ? "Wait for active agent runs to finish before reverting"
                                    : `Revert all ${turnChanges.revertibleCheckpointIdsLifo.length} checkpoint(s) from this turn in reverse LIFO order`
                              }
                              onClick={() =>
                                setPendingRevertKey((cur) => (cur === turnRevertKey ? null : turnRevertKey))
                              }
                            >
                              <RotateCcw size={9} aria-hidden="true" className={isRevertingThisTurn ? "spin" : undefined} style={{ flexShrink: 0 }} />
                              <span>{isRevertingThisTurn ? "Reverting…" : "Revert Turn"}</span>
                            </button>
                          )}
                        </div>
                      </div>

                      {isConfirmingTurnRevert && (
                        <div
                          id={confirmId}
                          role="alert"
                          onKeyDown={(e) => {
                            if (e.key === "Escape") {
                              e.preventDefault();
                              e.stopPropagation();
                              e.nativeEvent.stopPropagation();
                              setPendingRevertKey(null);
                              restoreFocusRaf(
                                () => revertChkBtnRefs.current[turnRevertKey] ?? turnChangesToggleBtnRefs.current[msg.id],
                                () => composerRef.current,
                                { preventScroll: true }
                              );
                            }
                          }}
                          style={{
                            padding: "5px 7px",
                            borderBottom: isExpanded ? "1px solid var(--border-hairline)" : "none",
                            background: "color-mix(in srgb, var(--sev-critical) 10%, var(--bg-elevated))",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 6,
                            flexWrap: "wrap",
                            fontSize: "var(--fs-2xs)",
                          }}
                        >
                          <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                            Revert <strong>{turnChanges.revertibleCheckpointIdsLifo.length}</strong> edit
                            {turnChanges.revertibleCheckpointIdsLifo.length === 1 ? "" : "s"} across{" "}
                            <strong>{turnChanges.revertibleFileCount}</strong> file
                            {turnChanges.revertibleFileCount === 1 ? "" : "s"}?
                          </span>
                          <div
                            style={{
                              display: "inline-flex",
                              gap: 4,
                              flexShrink: 0,
                              flexWrap: "wrap",
                              maxWidth: "100%",
                            }}
                          >
                            <button
                              type="button"
                              className="code-action-btn bordered"
                              autoFocus
                              onClick={() => {
                                setPendingRevertKey(null);
                                restoreFocusRaf(
                                  () => revertChkBtnRefs.current[turnRevertKey] ?? turnChangesToggleBtnRefs.current[msg.id],
                                  () => composerRef.current,
                                  { preventScroll: true }
                                );
                              }}
                            >
                              Cancel
                            </button>
                            <button
                              type="button"
                              className="code-action-btn bordered danger"
                              disabled={anyAgentRunning || anyRevertBusy}
                              onClick={() =>
                                void handleRevertTurnCheckpoints(
                                  msg.id,
                                  turnChanges.revertibleCheckpointIdsLifo,
                                  turnRevertKey
                                )
                              }
                            >
                              Confirm Revert
                            </button>
                          </div>
                        </div>
                      )}

                      {isExpanded && (
                        <div
                          id={listId}
                          style={{
                            padding: "4px 6px",
                            display: "flex",
                            flexDirection: "column",
                            gap: 3,
                            background: "var(--bg-canvas)",
                          }}
                        >
                          {turnChanges.files.map((f) => {
                            const tagLabel = f.allReverted
                              ? "Reverted"
                              : f.actionKind === "created"
                                ? "Created"
                                : f.actionKind === "deleted"
                                  ? "Deleted"
                                  : "Modified";
                            const tagText = tagLabel;
                            const tagColor = f.allReverted
                              ? "var(--ink-muted)"
                              : f.actionKind === "created"
                                ? "var(--sev-ok)"
                                : f.actionKind === "deleted"
                                  ? "var(--sev-critical)"
                                  : "var(--accent-gold)";
                            const canOpen = f.allReverted
                              ? f.beforeContent !== null
                              : f.actionKind !== "deleted";
                            const removedTitle =
                              f.allReverted && f.beforeContent === null
                                ? `${f.relativePath} (removed by revert)`
                                : `${f.relativePath} (deleted in turn)`;
                            return (
                              <div
                                key={f.filePath}
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "space-between",
                                  gap: 5,
                                  flexWrap: "wrap",
                                  fontSize: "var(--fs-2xs)",
                                }}
                              >
                                <div
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: 5,
                                    minWidth: 0,
                                    flex: "1 1 min(calc(120px * var(--ui-zoom, 1)), 100%)",
                                  }}
                                >
                                  <span
                                    className="mono"
                                    title={tagLabel}
                                    style={{
                                      fontWeight: 700,
                                      color: tagColor,
                                      flexShrink: 0,
                                    }}
                                  >
                                    <span aria-hidden="true">{tagText}</span>
                                    <span className="sr-only">{tagLabel}</span>
                                  </span>
                                  {canOpen ? (
                                    <button
                                      type="button"
                                      className="search-hit-row mono"
                                      title={`Open ${f.relativePath} in Monaco Editor`}
                                      aria-label={`Open ${f.relativePath} in Monaco Editor`}
                                      onClick={() => {
                                        void openFileAtLine(f.filePath, 1);
                                        announce(`Opened ${f.basename} in editor`, "verbose");
                                      }}
                                      style={{
                                        flex: 1,
                                        minWidth: 0,
                                        padding: "1px 3px",
                                        borderRadius: 3,
                                        textAlign: "left",
                                        color: "var(--ink-primary)",
                                        overflow: "hidden",
                                        textOverflow: "ellipsis",
                                        whiteSpace: "nowrap",
                                        textDecoration: f.allReverted ? "line-through" : "none",
                                      }}
                                    >
                                      {f.relativePath}
                                    </button>
                                  ) : (
                                    <span
                                      className="mono"
                                      title={removedTitle}
                                      style={{
                                        flex: 1,
                                        minWidth: 0,
                                        color: "var(--ink-muted)",
                                        overflow: "hidden",
                                        textOverflow: "ellipsis",
                                        whiteSpace: "nowrap",
                                        textDecoration: "line-through",
                                      }}
                                    >
                                      {f.relativePath}
                                    </span>
                                  )}
                                  {f.editCount > 1 && (
                                    <span
                                      className="mono"
                                      title={`${f.editCount} sequential edits in this turn`}
                                      style={{ color: "var(--ink-muted)", flexShrink: 0 }}
                                    >
                                      <span aria-hidden="true">×{f.editCount}</span>
                                      <span className="sr-only">{f.editCount} edits in this turn</span>
                                    </span>
                                  )}
                                </div>

                                <div
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: 4,
                                    flexShrink: 0,
                                    maxWidth: "100%",
                                  }}
                                >
                                  {f.hasNetDiff && (
                                    <>
                                      <span className="mono" style={{ display: "inline-flex", gap: 3, flexShrink: 0 }}>
                                        <span aria-hidden="true" style={{ color: "var(--sev-ok)" }}>+{f.added}</span>
                                        <span aria-hidden="true" style={{ color: "var(--sev-critical)" }}>-{f.removed}</span>
                                        <span className="sr-only">
                                          {f.added} line{f.added === 1 ? "" : "s"} added, {f.removed} line{f.removed === 1 ? "" : "s"} removed
                                        </span>
                                      </span>
                                      <button
                                        type="button"
                                        className="code-action-btn bordered"
                                        aria-label={`View net turn diff for ${f.relativePath}`}
                                        title={`Open net turn diff (${f.editCount} edit${f.editCount === 1 ? "" : "s"}) in Monaco DiffEditor`}
                                        onClick={() => {
                                          openDiffTab(
                                            `Turn Diff: ${f.basename}`,
                                            f.filePath,
                                            f.beforeContent ?? "",
                                            f.afterContent
                                          );
                                          announce(`Opened net turn diff for ${f.basename}`, "verbose");
                                        }}
                                      >
                                        <FileDiff size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                        <span>Diff</span>
                                      </button>
                                    </>
                                  )}
                                  {(() => {
                                    if (f.checkpointIdsLifo.length > 0) {
                                      const fileRevKey = `file:${msg.id}:${f.filePath}`;
                                      return (
                                        <button
                                          type="button"
                                          className="code-action-btn"
                                          disabled={anyAgentRunning || anyRevertBusy}
                                          title={`Revert turn changes to ${f.basename}`}
                                          onClick={() =>
                                            void handleRevertTurnCheckpoints(msg.id, f.checkpointIdsLifo, fileRevKey)
                                          }
                                        >
                                          <RotateCcw size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                          <span>Revert</span>
                                        </button>
                                      );
                                    }
                                    if (f.allReverted) {
                                      const turnRevertedIdsFifo = [...f.allCheckpointIdsLifo]
                                        .reverse()
                                        .filter((cid) => checkpoints.some((cp) => cp.id === cid && cp.reverted));
                                      if (turnRevertedIdsFifo.length > 0) {
                                        return (
                                          <button
                                            type="button"
                                            className="code-action-btn"
                                            disabled={anyAgentRunning || anyRevertBusy}
                                            title={`Re-apply reverted turn edit${turnRevertedIdsFifo.length === 1 ? "" : "s"} to ${f.basename}`}
                                            onClick={() => {
                                              void (async () => {
                                                for (const cid of turnRevertedIdsFifo) {
                                                  const ok = await reapplyCheckpointById(cid);
                                                  if (!ok) break;
                                                }
                                              })();
                                            }}
                                          >
                                            <span>Re-apply</span>
                                          </button>
                                        );
                                      }
                                    }
                                    return null;
                                  })()}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </section>
                  );
                })()}
                {isLastAssistant &&
                  !activeRunId &&
                  !compactingThreadId &&
                  (/(?:^|\n)\*\*(?:Runtime )?Error:\*\*/.test(msg.content) ||
                    /(?:^|\n)\*\*Context Limit Reached:\*\*/.test(msg.content)) && (() => {
                    const isContextLimit = /(?:^|\n)\*\*Context Limit Reached:\*\*/.test(msg.content);
                    return (
                    <div
                      role="alert"
                      style={{
                        marginTop: 6,
                        padding: "6px 8px",
                        borderRadius: 5,
                        background: "color-mix(in srgb, var(--sev-critical) 10%, var(--bg-canvas))",
                        border: "1px solid color-mix(in srgb, var(--sev-critical) 35%, transparent)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 6,
                        flexWrap: "wrap",
                        fontSize: "var(--fs-2xs)",
                      }}
                    >
                      <span style={{ color: "var(--sev-critical)", fontWeight: 500 }}>
                        {isContextLimit ? "Context limit reached" : "Turn failed"}
                      </span>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                        {isContextLimit && (
                          <button
                            type="button"
                            className="code-action-btn gold"
                            onClick={() => {
                              void compactActiveThread();
                              restoreFocusRaf(() => composerRef.current);
                            }}
                          >
                            <span>Compact</span>
                          </button>
                        )}
                        <button
                          type="button"
                          className={isContextLimit ? "code-action-btn" : "code-action-btn gold"}
                          onClick={() => {
                            regenerateLastTurn();
                            restoreFocusRaf(() => composerRef.current);
                          }}
                        >
                          <RefreshCw size={9} aria-hidden="true" />
                          <span>Retry</span>
                        </button>
                        <button
                          type="button"
                          className="code-action-btn"
                          onClick={() => setCommandPaletteOpen(true, ">Agent: Switch")}
                        >
                          Switch Model
                        </button>
                        {!isContextLimit && (
                          <button
                            type="button"
                            className="code-action-btn"
                            onClick={() => openSettingsAtSection("providers")}
                          >
                            Providers
                          </button>
                        )}
                      </div>
                    </div>
                    );
                  })()}
              </div>
            );
          })
        )}
        <div ref={streamEndRef} />
      </div>

      {/* Compact Composer Footer */}
      <div
        className="agent-composer-footer"
        style={{
          padding: harnessCenterStage ? "6px 22px 18px" : "7px 8px",
          borderTop: harnessCenterStage ? "none" : "1px solid var(--border-hairline)",
          background: harnessCenterStage ? "var(--bg-canvas)" : "var(--bg-void)",
          display: "flex",
          flexDirection: "column",
          gap: 6,
          position: "relative",
        }}
      >
        {showJumpLatest && !contextMenuOpen && !ctxBreakdownOpen && !turnOutlineOpen && !slashOpen && !mentionOpen && activeThread.messages.length > 0 && (
          <button
            type="button"
            className="pill-btn jump-latest-btn"
            onClick={scrollToLatest}
            aria-label={activeRunId ? "Follow live stream" : "Jump to latest message"}
            style={{
              position: "absolute",
              bottom: "calc(100% + 8px)",
              right: harnessCenterStage ? 24 : 12,
              width: "auto",
              maxWidth: "calc(100% - 24px)",
              zIndex: 20,
              boxShadow: "var(--shadow-popover)",
            }}
          >
            <ChevronDown size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">{activeRunId ? "Follow live stream" : "Jump to latest"}</span>
          </button>
        )}
        {contextMenuOpen && (() => {
          const openEditorTabs = openTabs.filter((t) => t.kind === "editor" && t.filePath);
          const ctxHttp = httpRecords.slice(0, 3);
          const ctxFindings = findings.slice(0, 2);
          const ctxTerminals = Object.values(terminalSnapshots).slice(0, 3);
          const ctxPeerStreams = threads.filter((t) => t.id !== activeThread.id).slice(0, 5);
          const hasAnyCtx =
            (activeEditorSelection ? 1 : 0) +
            openEditorTabs.length +
            ctxHttp.length +
            ctxFindings.length +
            ctxTerminals.length +
            bgProcesses.length +
            ctxPeerStreams.length >
            0;
          const handleContextMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
            const items = Array.from(
              contextPopoverRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? []
            );
            if (e.key === "Tab") {
              e.preventDefault();
              if (items.length === 0) {
                contextCloseBtnRef.current?.focus();
                return;
              }
              if (document.activeElement === contextCloseBtnRef.current) {
                const target =
                  lastCtxMenuItemRef.current && items.includes(lastCtxMenuItemRef.current)
                    ? lastCtxMenuItemRef.current
                    : e.shiftKey
                      ? items[items.length - 1]
                      : items[0];
                if (target) {
                  lastCtxMenuItemRef.current = target;
                  target.focus();
                  target.scrollIntoView({ block: "nearest" });
                }
              } else {
                const activeItem = items.find((el) => el === document.activeElement);
                if (activeItem) lastCtxMenuItemRef.current = activeItem;
                contextCloseBtnRef.current?.focus();
              }
              return;
            }
            if (items.length === 0) return;
            const curIdx = items.findIndex((el) => el === document.activeElement);
            let nextItem: HTMLButtonElement | undefined;
            if (e.key === "ArrowDown") {
              e.preventDefault();
              nextItem = items[curIdx < 0 ? 0 : (curIdx + 1) % items.length];
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              nextItem = items[curIdx < 0 ? items.length - 1 : (curIdx - 1 + items.length) % items.length];
            } else if (e.key === "Home") {
              e.preventDefault();
              nextItem = items[0];
            } else if (e.key === "End") {
              e.preventDefault();
              nextItem = items[items.length - 1];
            }
            if (nextItem) {
              lastCtxMenuItemRef.current = nextItem;
              nextItem.focus();
              nextItem.scrollIntoView({ block: "nearest" });
            }
          };
          return (
            <div
              id="agent-context-menu"
              ref={contextPopoverRef}
              className="floating-popover"
              role="dialog"
              tabIndex={-1}
              aria-label="Attach workspace context"
              onKeyDown={handleContextMenuKeyDown}
              style={{
                bottom: "calc(100% + 5px)",
                left: 8,
                right: 8,
                maxWidth: harnessCenterStage ? "min(calc(760px * var(--ui-zoom, 1)), calc(100% - 16px))" : undefined,
                marginLeft: harnessCenterStage ? "auto" : undefined,
                marginRight: harnessCenterStage ? "auto" : undefined,
                padding: 7,
                maxHeight: "min(calc(220px * var(--ui-zoom, 1)), 42vh)",
                overflowY: "auto",
                display: "flex",
                flexDirection: "column",
                gap: 4,
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 6,
                  paddingLeft: 4,
                }}
              >
                <span className="eyebrow">Attach Context</span>
                <button
                  ref={contextCloseBtnRef}
                  type="button"
                  className="icon-btn"
                  aria-label="Close attach context popover"
                  style={{
                    width: "calc(18px * var(--ui-zoom, 1))",
                    height: "calc(18px * var(--ui-zoom, 1))",
                    flexShrink: 0,
                  }}
                  onClick={() => {
                    setContextMenuOpen(false);
                    restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
                  }}
                >
                  <X size={10} aria-hidden="true" />
                </button>
              </div>
              <div
                role="menu"
                aria-label="Workspace context items"
                style={{ display: "flex", flexDirection: "column", gap: 2 }}
              >
                <div style={{ display: "flex", gap: 4, paddingBottom: 4, borderBottom: hasAnyCtx ? "1px solid var(--border-hairline)" : "none" }}>
                  <button
                    type="button"
                    role="menuitem"
                    className="code-action-btn"
                    style={{ flex: 1, justifyContent: "center" }}
                    onClick={async () => {
                      setContextMenuOpen(false);
                      const picked = await ipc.pickOpenFile({ title: "Attach File to Context" });
                      if (!picked || !mountedRef.current) return;
                      const base = pathBasename(picked);
                      try {
                        const text = await ipc.readFileText(picked);
                        attachContextChip({
                          id: `file:${picked}`,
                          kind: "file",
                          label: `@${base}`,
                          detail: picked,
                          payload: text.slice(0, 24_000),
                        });
                        pushToast("info", `Attached @${base} to context`);
                      } catch (e) {
                        pushToast("error", `Failed to read ${base}: ${String(e)}`);
                      }
                      restoreFocusRaf(() => composerRef.current);
                    }}
                  >
                    <FolderOpen size={11} aria-hidden="true" />
                    <span>Attach File…</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="code-action-btn"
                    style={{ flex: 1, justifyContent: "center" }}
                    onClick={async () => {
                      setContextMenuOpen(false);
                      const picked = await ipc.pickOpenFile({
                        title: "Attach Image to Context",
                        filters: [{ name: "Images", extensions: ["png", "jpg", "jpeg", "webp", "gif"] }],
                      });
                      if (!picked || !mountedRef.current) return;
                      const base = pathBasename(picked);
                      try {
                        const dataUrl = await ipc.readDroppedImageDataUrl(picked);
                        attachContextChip({
                          id: `img:${picked}`,
                          kind: "image",
                          label: `IMG ${base}`,
                          detail: picked,
                          imageDataUrl: dataUrl,
                          payload: `[Attached image: ${base}]`,
                        });
                        pushToast("info", `Attached image ${base}`);
                      } catch (e) {
                        pushToast("error", `Failed to attach image ${base}: ${String(e)}`);
                      }
                      restoreFocusRaf(() => composerRef.current);
                    }}
                  >
                    <ImageIcon size={11} aria-hidden="true" />
                    <span>Attach Image…</span>
                  </button>
                </div>
                {!hasAnyCtx && (
                  <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: "4px" }}>
                    No open editor files, HTTP captures, or findings yet — or attach any file/image above.
                  </div>
                )}
                  {activeEditorSelection && (
                    <button
                      type="button"
                      role="menuitem"
                      className="ui-dropdown-item"
                      title={`${activeEditorSelection.filePath} (L${activeEditorSelection.startLine}-L${activeEditorSelection.endLine})`}
                      onClick={() => {
                        attachCurrentEditorSelection("trigger");
                        setContextMenuOpen(false);
                      }}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                        <Code2 size={11} aria-hidden="true" color="var(--ink-secondary)" style={{ flexShrink: 0 }} />
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          Selection: {activeEditorSelection.title} (L{activeEditorSelection.startLine}
                          {activeEditorSelection.endLine !== activeEditorSelection.startLine ? `–L${activeEditorSelection.endLine}` : ""})
                        </span>
                      </span>
                    </button>
                  )}
                  {openEditorTabs.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      role="menuitem"
                      className="ui-dropdown-item"
                      title={t.filePath}
                      onClick={() => {
                        attachContextChip({
                          id: `file:${t.filePath}`,
                          kind: "file",
                          label: `@${t.title}`,
                          detail: t.filePath ?? t.title,
                          payload: t.content !== undefined ? t.content.slice(0, 24_000) : undefined,
                        });
                        setContextMenuOpen(false);
                        restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
                      }}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                        <FileCode size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {t.title}
                        </span>
                      </span>
                    </button>
                  ))}
                  {ctxHttp.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      role="menuitem"
                      className="ui-dropdown-item"
                      title={`${r.method} ${r.url} (${r.status})`}
                      onClick={() => {
                        attachContextChip(buildHttpContextChip(r));
                        setContextMenuOpen(false);
                        restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
                      }}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }} className="mono">
                        <Globe size={11} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {r.method} {r.path} ({r.status})
                        </span>
                      </span>
                    </button>
                  ))}
                  {ctxFindings.map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      role="menuitem"
                      className="ui-dropdown-item"
                      title={`${f.id.toUpperCase()}: ${f.title}`}
                      onClick={() => {
                        attachContextChip(buildFindingContextChip(f));
                        setContextMenuOpen(false);
                        restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
                      }}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                        <Shield size={11} aria-hidden="true" color="var(--sev-critical)" style={{ flexShrink: 0 }} />
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {f.id.toUpperCase()}: {f.title}
                        </span>
                      </span>
                    </button>
                  ))}
                  {ctxTerminals.map((snap) => (
                    <button
                      key={`term-${snap.tabId}`}
                      type="button"
                      role="menuitem"
                      className="ui-dropdown-item"
                      title={`Attach terminal scrollback from ${snap.label} (${snap.cwd})`}
                      onClick={() => {
                        const termBody = snap.recentOutput.trim();
                        attachContextChip({
                          id: `term:${snap.tabId}`,
                          kind: "terminal",
                          label: `@term:${snap.label}`,
                          detail: termBody.slice(-140) || snap.cwd || "Terminal output",
                          payload: `Terminal: ${snap.label}${snap.cwd ? ` (${snap.cwd})` : ""}\n${termBody ? termBody.slice(-6000) : "(no output captured yet)"}`,
                        });
                        setContextMenuOpen(false);
                        restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
                      }}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }} className="mono">
                        <Terminal size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          Term: {snap.label}
                        </span>
                      </span>
                    </button>
                  ))}
                  {bgProcesses.slice(0, 4).map((proc) => (
                    <button
                      key={proc.id}
                      type="button"
                      role="menuitem"
                      className="ui-dropdown-item"
                      title={`Attach live background process ${proc.label} (${proc.command})`}
                      onClick={async () => {
                        setContextMenuOpen(false);
                        let tail = "";
                        try {
                          const res = await ipc.readBgProcessLogs(proc.id, 60);
                          tail = res.output;
                        } catch {
                          // attach metadata even if output unavailable
                        }
                        attachContextChip(buildBgProcessContextChip(proc, tail));
                        pushToast("info", `Attached BG process ${proc.label} to Agent context`);
                        restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
                      }}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }} className="mono">
                        <Cpu size={11} aria-hidden="true" color={proc.status === "running" ? "var(--sev-ok)" : "var(--ink-muted)"} style={{ flexShrink: 0 }} />
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          BG: {proc.label} ({proc.status})
                        </span>
                      </span>
                    </button>
                  ))}
                  {ctxPeerStreams.map((peer) => {
                    const isPeerLive = Boolean(activeRunIdsByThread[peer.id]);
                    return (
                      <button
                        key={`peer-${peer.id}`}
                        type="button"
                        role="menuitem"
                        className="ui-dropdown-item"
                        title={`Attach bounded context digest from sibling stream "${peer.title}"`}
                        onClick={() => {
                          attachStreamContextChip(peer.id);
                          setContextMenuOpen(false);
                          restoreFocusRaf(() => contextTriggerRef.current, () => composerRef.current);
                        }}
                      >
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                          <span className={`status-dot ${isPeerLive ? "running" : "muted"}`} aria-hidden="true" />
                          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            Stream: {peer.title}
                          </span>
                        </span>
                      </button>
                    );
                  })}
                </div>
            </div>
          );
        })()}

        {/* Chips + Context Meter */}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap", minWidth: 0 }}>
          <div
            role="region"
            aria-label="Attached context chips"
            tabIndex={0}
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 4,
              padding: 2,
              minWidth: 0,
              maxWidth: "100%",
              maxHeight: "calc(58px * var(--ui-zoom, 1))",
              overflowY: "auto",
            }}
          >
            <button
              ref={contextTriggerRef}
              type="button"
              className="pill-btn"
              aria-label="Attach workspace context"
              aria-expanded={contextMenuOpen}
              aria-controls={contextMenuOpen ? "agent-context-menu" : undefined}
              aria-haspopup="dialog"
              onClick={() => {
                const next = !contextMenuOpen;
                closeAllDockPopovers();
                setContextMenuOpen(next);
              }}
              title="Attach open file, editor selection, HTTP record, or finding"
            >
              <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>@</span>
            </button>
            {activeEditorSelection && (
              <button
                type="button"
                className="pill-btn gold-outline"
                aria-label={`Attach selected lines ${activeEditorSelection.startLine}${activeEditorSelection.endLine !== activeEditorSelection.startLine ? ` to ${activeEditorSelection.endLine}` : ""} from ${activeEditorSelection.title}`}
                onClick={() => attachCurrentEditorSelection("composer")}
                title={`Attach selected code from ${activeEditorSelection.title} (L${activeEditorSelection.startLine}-L${activeEditorSelection.endLine})`}
              >
                <FileCode size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span className="pill-btn-label">
                  + Sel L{activeEditorSelection.startLine}
                  {activeEditorSelection.endLine !== activeEditorSelection.startLine ? `–${activeEditorSelection.endLine}` : ""}
                </span>
              </button>
            )}
            {attachedChips.map((chip) => {
              const clickable = isContextChipClickable(chip);
              return (
                <span
                  key={chip.id}
                  className="mono"
                  title={chip.detail}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setDockExtraCtx({
                      x: e.clientX,
                      y: e.clientY,
                      label: `Context chip ${chip.label} actions`,
                      items: [
                        ...(clickable
                          ? [
                              {
                                id: "open-chip",
                                label: `Open ${chip.label}`,
                                icon: <ExternalLink size={12} />,
                                onSelect: () => handleOpenContextChip(chip),
                              },
                            ]
                          : []),
                        {
                          id: "copy-chip",
                          label: "Copy Chip Payload",
                          icon: <Copy size={12} />,
                          onSelect: () => {
                            const text = chip.payload?.trim() || `${chip.label}\n${chip.detail}`;
                            void copyTextToClipboard(text).then((ok) => {
                              if (!mountedRef.current) return;
                              pushToast(ok ? "info" : "error", ok ? `Copied ${chip.label}` : "Copy failed");
                            });
                          },
                        },
                        { id: "div-chip", divider: true },
                        {
                          id: "remove-chip",
                          label: `Remove ${chip.label}`,
                          icon: <X size={12} />,
                          onSelect: () => {
                            removeContextChip(chip.id);
                            restoreFocusRaf(() => composerRef.current, () => contextTriggerRef.current);
                          },
                        },
                        ...(attachedChips.length > 1
                          ? [
                              {
                                id: "clear-chips",
                                label: `Clear All Attached Chips (${attachedChips.length})`,
                                icon: <Trash2 size={12} />,
                                danger: true,
                                onSelect: () => {
                                  for (const c of attachedChips) removeContextChip(c.id);
                                  restoreFocusRaf(() => composerRef.current, () => contextTriggerRef.current);
                                },
                              },
                            ]
                          : []),
                      ],
                    });
                  }}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 3,
                    maxWidth: "100%",
                    minWidth: 0,
                    fontSize: "var(--fs-2xs)",
                    padding: "1px 5px",
                    borderRadius: 3,
                    background: "var(--accent-gold-wash)",
                    border: "1px solid var(--accent-gold-edge)",
                    color: "var(--accent-gold)",
                  }}
                >
                  {chip.kind === "image" && chip.imageDataUrl && (
                    <img
                      src={chip.imageDataUrl}
                      alt=""
                      aria-hidden="true"
                      style={{
                        width: 16,
                        height: 16,
                        borderRadius: 2,
                        objectFit: "cover",
                        flexShrink: 0,
                      }}
                    />
                  )}
                  {clickable ? (
                    <button
                      type="button"
                      onClick={() => handleOpenContextChip(chip)}
                      title={`Open ${chip.detail}`}
                      style={{
                        background: "transparent",
                        border: "none",
                        padding: 0,
                        color: "inherit",
                        font: "inherit",
                        cursor: "pointer",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        minWidth: 0,
                        textAlign: "left",
                      }}
                    >
                      {chip.label}
                    </button>
                  ) : (
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}>
                      {chip.label}
                    </span>
                  )}
                  <button
                    type="button"
                    className="chip-dismiss-btn"
                    onClick={() => {
                      removeContextChip(chip.id);
                      restoreFocusRaf(() => composerRef.current, () => contextTriggerRef.current);
                    }}
                    aria-label={`Remove ${chip.label}`}
                  >
                    <X size={9} aria-hidden="true" />
                  </button>
                </span>
              );
            })}
          </div>

          <span
            className="mono"
            style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", display: "inline-flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}
          >
            <button
              ref={ctxBreakdownTriggerRef}
              type="button"
              className={`code-action-btn ${ctxBreakdownOpen ? "gold" : ""}`}
              aria-haspopup="dialog"
              aria-expanded={ctxBreakdownOpen}
              aria-controls={ctxBreakdownOpen ? "prompt-context-breakdown" : undefined}
              aria-label={`Context window ${isPreRunEstimate ? "~" : ""}${pctUsed}% used (${ctxHealth.level}). Click to inspect token budget breakdown`}
              title={`Context: ${isPreRunEstimate ? "~" : ""}${effectiveDisplayTokens.toLocaleString()} / ${effectiveMaxContextTokens.toLocaleString()} tok (${pctUsed}%)${activeThread.lastCompactionNotice ? ` · ${activeThread.lastCompactionNotice}` : ""}${threadTelemetry.turns > 0 ? ` · ${threadTelemetry.turns} turns / ${threadTelemetry.toolCallsCount} tool calls${threadTelemetry.cacheHitPct !== null ? ` · ${threadTelemetry.cacheHitPct}% cache hit` : ""}${threadTelemetry.avgTokPerSec ? ` · ${threadTelemetry.avgTokPerSec} tok/s` : ""}` : ""} — click for breakdown`}
              onClick={() => {
                const next = !ctxBreakdownOpen;
                closeAllDockPopovers();
                setCtxBreakdownOpen(next);
              }}
              style={{ display: "inline-flex", alignItems: "center", gap: 5, padding: "1px 4px" }}
            >
              <span
                aria-hidden="true"
                style={{
                  width: "calc(24px * var(--ui-zoom, 1))",
                  height: "calc(4px * var(--ui-zoom, 1))",
                  borderRadius: 2,
                  background: "var(--border-strong)",
                  overflow: "hidden",
                  display: "inline-block",
                  flexShrink: 0,
                }}
              >
                <span
                  style={{
                    display: "block",
                    height: "100%",
                    width: `${Math.max(pctUsed > 0 ? 4 : 0, Math.min(100, pctUsed))}%`,
                    background:
                      ctxHealth.level === "critical"
                        ? "var(--sev-critical)"
                        : ctxHealth.level === "warn"
                          ? "var(--sev-high)"
                          : "var(--ink-secondary)",
                  }}
                />
              </span>
              <span
                style={{
                  fontWeight: 500,
                  fontVariantNumeric: "tabular-nums",
                  color:
                    ctxHealth.level === "critical"
                      ? "var(--sev-critical)"
                      : ctxHealth.level === "warn"
                        ? "var(--sev-high)"
                        : undefined,
                }}
              >
                {effectiveDisplayTokens > 0
                  ? `${isPreRunEstimate ? "~" : ""}${formatTokenCount(effectiveDisplayTokens)}/${formatTokenCount(effectiveMaxContextTokens)} (${pctUsed}%)`
                  : `${isPreRunEstimate ? "~" : ""}${pctUsed}% context`}
              </span>
            </button>
            {activeThread.lastCompactionNotice && (
              <span
                className="mono"
                title={activeThread.lastCompactionNotice}
                style={{
                  fontSize: "var(--fs-2xs)",
                  color: "var(--sev-ok)",
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                  borderRadius: 3,
                  padding: "0 4px",
                  maxWidth: "calc(165px * var(--ui-zoom, 1))",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                {activeThread.lastCompactionNotice}
              </span>
            )}
            {ctxHealth.pct >= 60 && canCompactThread(activeThread) && !activeRunId && !compactingThreadId && (
              <button
                type="button"
                className="code-action-btn gold"
                aria-label="Compact thread context now"
                style={{ flexShrink: 0, whiteSpace: "nowrap" }}
                onClick={() => {
                  void compactActiveThread();
                  restoreFocusRaf(() => ctxBreakdownTriggerRef.current, () => composerRef.current);
                }}
                title="Summarize older turns now to free context window headroom"
              >
                Compact
              </button>
            )}
          </span>
        </div>

        {/* Interactive Prompt Context Budget Breakdown Popover */}
        {ctxBreakdownOpen && ctxBreakdown && (() => {
          const buckets = [
            { id: "sys", label: "System & Rules", tokens: ctxBreakdown.systemAndRulesTokens, color: "var(--ink-secondary)" },
            {
              id: "tools",
              label: `Tool Schemas (${ctxBreakdown.activeToolsetCount} sets${ctxBreakdown.activeMcpCount > 0 ? ` + ${ctxBreakdown.activeMcpCount} MCP` : ""})`,
              tokens: ctxBreakdown.toolSchemasTokens,
              color: "var(--sev-low)",
            },
            { id: "chips", label: `Attached Chips (${attachedChips.length})`, tokens: ctxBreakdown.attachedChipsTokens, color: "var(--accent-gold)" },
            { id: "hist", label: `Conversation History (${activeThread.messages.length} msgs)`, tokens: ctxBreakdown.historyTokens, color: "var(--agent-think)" },
            { id: "out", label: "Output Headroom Reserve", tokens: ctxBreakdown.outputReserveTokens, color: "var(--sev-medium)" },
          ];
          const maxCtx = Math.max(1, ctxBreakdown.maxContextTokens);
          return (
            <div
              ref={ctxBreakdownPopoverRef}
              id="prompt-context-breakdown"
              role="dialog"
              aria-label="Prompt context budget breakdown"
              className="floating-popover"
              style={{
                bottom: "calc(100% + 5px)",
                left: 8,
                right: 8,
                maxWidth: harnessCenterStage ? "min(calc(760px * var(--ui-zoom, 1)), calc(100% - 16px))" : undefined,
                marginLeft: harnessCenterStage ? "auto" : undefined,
                marginRight: harnessCenterStage ? "auto" : undefined,
                maxHeight: "min(calc(320px * var(--ui-zoom, 1)), 55vh)",
                overflowY: "auto",
                padding: 10,
                display: "flex",
                flexDirection: "column",
                gap: 8,
                zIndex: 96,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                <span className="eyebrow">Prompt Context Budget Breakdown</span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                    {formatTokenCount(ctxBreakdown.totalEstimatedInputTokens)} / {formatTokenCount(maxCtx)} est.
                  </span>
                  <button
                    ref={ctxBreakdownCloseBtnRef}
                    type="button"
                    className="icon-btn"
                    aria-label="Close context budget breakdown"
                    title="Close (Esc)"
                    style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
                    onClick={() => {
                      setCtxBreakdownOpen(false);
                      restoreFocusRaf(ctxBreakdownTriggerRef.current, composerRef.current);
                    }}
                  >
                    <X size={11} aria-hidden="true" />
                  </button>
                </div>
              </div>
              <div
                role="img"
                aria-label={`Estimated context allocation across ${buckets.map((b) => `${b.label} ${formatTokenCount(b.tokens)}`).join(", ")}, with ${formatTokenCount(ctxBreakdown.freeHeadroomTokens)} free`}
                style={{
                  height: "calc(7px * var(--ui-zoom, 1))",
                  borderRadius: 4,
                  background: "var(--border-strong)",
                  overflow: "hidden",
                  display: "flex",
                  gap: 1,
                }}
              >
                {buckets.map((b) => {
                  if (b.tokens <= 0) return null;
                  const widthPct = Math.max(2, (b.tokens / maxCtx) * 100);
                  return (
                    <div
                      key={b.id}
                      title={`${b.label}: ${b.tokens.toLocaleString()} tok`}
                      style={{ width: `${Math.min(100, widthPct)}%`, height: "100%", background: b.color }}
                    />
                  );
                })}
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                {buckets.map((b) => (
                  <div
                    key={b.id}
                    className="mono"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      fontSize: "var(--fs-2xs)",
                    }}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, color: "var(--ink-secondary)" }}>
                      <span
                        aria-hidden="true"
                        style={{ width: 7, height: 7, borderRadius: 2, background: b.color, flexShrink: 0 }}
                      />
                      <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{b.label}</span>
                    </span>
                    <span style={{ color: "var(--ink-primary)", flexShrink: 0 }}>
                      {formatTokenCount(b.tokens)}
                    </span>
                  </div>
                ))}
                <div
                  className="mono"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    fontSize: "var(--fs-2xs)",
                    paddingTop: 4,
                    borderTop: "1px solid var(--border-hairline)",
                  }}
                >
                  <span style={{ color: "var(--ink-muted)" }}>Free Headroom</span>
                  <span style={{ color: "var(--sev-ok)", fontWeight: 600 }}>
                    {formatTokenCount(ctxBreakdown.freeHeadroomTokens)}
                  </span>
                </div>
                <div
                  className="mono"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    fontSize: "var(--fs-2xs)",
                    paddingTop: 4,
                    borderTop: "1px solid var(--border-hairline)",
                  }}
                >
                  <ToggleSwitch
                    checked={cfg.autoCompactEnabled}
                    onChange={(autoCompactEnabled) => updateThreadAgentConfig(activeThread.id, { autoCompactEnabled })}
                    label={`Auto-Compact at ${cfg.autoCompactThresholdPct}%`}
                    accent="gold"
                  />
                  <span style={{ color: "var(--ink-muted)" }}>
                    {(activeThread.compactionCount ?? 0) > 0
                      ? `${activeThread.compactionCount}× compacted`
                      : "Mid-turn active"}
                  </span>
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 5, flexWrap: "wrap" }}>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                  <button
                    ref={tuneToolsBtnRef}
                    type="button"
                    className="code-action-btn bordered"
                    onClick={() => {
                      closeAllDockPopovers();
                      setConfigOpen(true);
                    }}
                  >
                    Tune Tools
                  </button>
                  {attachedChips.length > 0 && (
                    <button
                      type="button"
                      className="code-action-btn bordered"
                      onClick={() => {
                        attachedChips.forEach((c) => removeContextChip(c.id));
                        pushToast("info", "Cleared attached context chips");
                        restoreFocusRaf(() => tuneToolsBtnRef.current, () => ctxBreakdownCloseBtnRef.current);
                      }}
                    >
                      Clear Chips ({attachedChips.length})
                    </button>
                  )}
                </div>
                {canCompactThread(activeThread) &&
                  !activeRunId &&
                  !compactingThreadId && (
                  <button
                    type="button"
                    className="code-action-btn gold"
                    onClick={() => {
                      setCtxBreakdownOpen(false);
                      void compactActiveThread();
                      restoreFocusRaf(() => ctxBreakdownTriggerRef.current, () => composerRef.current);
                    }}
                  >
                    Compact History
                  </button>
                )}
              </div>
            </div>
          );
        })()}

        {/* Slash Command Autocomplete Popover */}
        {slashOpen && (
          <div
            className="floating-popover"
            style={{
              bottom: "calc(100% + 5px)",
              left: 8,
              right: 8,
              maxWidth: harnessCenterStage ? "min(calc(760px * var(--ui-zoom, 1)), calc(100% - 16px))" : undefined,
              marginLeft: harnessCenterStage ? "auto" : undefined,
              marginRight: harnessCenterStage ? "auto" : undefined,
              maxHeight: "min(calc(240px * var(--ui-zoom, 1)), 45vh)",
              padding: 5,
              display: "flex",
              flexDirection: "column",
              gap: 2,
              zIndex: 95,
              overflow: "hidden",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 6,
                flexWrap: "wrap",
                padding: "2px 6px",
                flexShrink: 0,
              }}
            >
              <span className="eyebrow">Slash Snippets (↑↓ · Enter · Esc)</span>
              <button
                type="button"
                tabIndex={-1}
                className="code-action-btn gold"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => {
                  setSlashDismissed(true);
                  openSettingsAtSection("agent-defaults");
                }}
                style={{ flexShrink: 0 }}
              >
                Manage…
              </button>
            </div>
            <div
              id="agent-slash-listbox"
              role="listbox"
              aria-label="Agent slash commands"
              style={{
                flex: 1,
                minHeight: 0,
                overflowY: "auto",
                display: "flex",
                flexDirection: "column",
                gap: 2,
              }}
            >
              {slashMatches.map((item, idx) => (
                <button
                  key={item.cmd}
                  id={`slash-opt-${idx}`}
                  type="button"
                  role="option"
                  aria-selected={idx === safeSlashIdx}
                  tabIndex={-1}
                  title={`${item.cmd} — ${item.label}`}
                  className={`ui-dropdown-item ${idx === safeSlashIdx ? "focused" : ""}`}
                  onMouseDown={(e) => e.preventDefault()}
                  onMouseEnter={() => setSlashIdx(idx)}
                  onClick={() => {
                    const switchesTab =
                      !item.isCustom &&
                      (item.prompt === "__SWITCH_SWARM__" || item.prompt === "__OPEN_REPEATER__");
                    runSlashCommand(item);
                    if (!switchesTab) {
                      restoreFocusRaf(() => composerRef.current);
                    }
                  }}
                >
                  <span className="mono" style={{ color: "var(--accent-gold)", fontWeight: 600, flexShrink: 0 }}>
                    {item.cmd}
                  </span>
                  <span
                    style={{
                      color: "var(--ink-secondary)",
                      fontSize: "var(--fs-xs)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      minWidth: 0,
                      flex: 1,
                    }}
                  >
                    {item.label}
                  </span>
                  {item.isCustom && (
                    <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                      Custom
                    </span>
                  )}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Inline @Mention Autocomplete Popover */}
        {mentionOpen && (
          <div
            className="floating-popover"
            style={{
              bottom: "calc(100% + 5px)",
              left: 8,
              right: 8,
              maxWidth: harnessCenterStage ? "min(calc(760px * var(--ui-zoom, 1)), calc(100% - 16px))" : undefined,
              marginLeft: harnessCenterStage ? "auto" : undefined,
              marginRight: harnessCenterStage ? "auto" : undefined,
              padding: 6,
              maxHeight: "min(calc(220px * var(--ui-zoom, 1)), 38vh)",
              zIndex: 95,
              overflow: "hidden",
              display: "flex",
              flexDirection: "column",
              gap: 3,
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 6,
                padding: "0 4px 2px",
              }}
            >
              <span className="eyebrow">Attach Context (@)</span>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                ↑↓ · Enter/Tab · Esc
              </span>
            </div>
            <div
              id="agent-mention-listbox"
              role="listbox"
              aria-label="Inline workspace context mentions"
              style={{
                flex: 1,
                minHeight: 0,
                overflowY: "auto",
                display: "flex",
                flexDirection: "column",
                gap: 2,
              }}
            >
              {mentionMatches.map((item, idx) => (
                <button
                  key={item.id}
                  id={`mention-opt-${idx}`}
                  type="button"
                  role="option"
                  aria-selected={idx === safeMentionIdx}
                  tabIndex={-1}
                  className={`ui-dropdown-item ${idx === safeMentionIdx ? "focused" : ""}`}
                  onMouseDown={(e) => e.preventDefault()}
                  onMouseEnter={() => setMentionIdx(idx)}
                  onClick={() => selectMentionCandidate(item)}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, maxWidth: "60%" }}>
                    {item.kind === "selection" ? (
                      <Code2 size={10} aria-hidden="true" color="var(--ink-secondary)" style={{ flexShrink: 0 }} />
                    ) : item.kind === "git-diff" ? (
                      <GitBranch size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                    ) : item.kind === "finding" ? (
                      <Shield size={10} aria-hidden="true" color="var(--sev-critical)" style={{ flexShrink: 0 }} />
                    ) : item.kind === "http" ? (
                      <Globe size={10} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                    ) : item.kind === "terminal" ? (
                      <Terminal size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                    ) : item.kind === "process" ? (
                      <Cpu size={10} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                    ) : item.kind === "stream" ? (
                      <Radio size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                    ) : (
                      <FileCode
                        size={10}
                        aria-hidden="true"
                        color={item.kind === "open-file" ? "var(--accent-gold)" : "var(--ink-muted)"}
                        style={{ flexShrink: 0 }}
                      />
                    )}
                    <span
                      className="mono"
                      title={item.label}
                      style={{
                        color: "var(--accent-gold)",
                        fontWeight: 600,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        minWidth: 0,
                      }}
                    >
                      {item.label}
                    </span>
                  </span>
                  <span
                    className="mono"
                    title={item.detail}
                    style={{
                      color: "var(--ink-secondary)",
                      fontSize: "var(--fs-2xs)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      minWidth: 0,
                      flex: 1,
                      textAlign: "right",
                    }}
                  >
                    {item.detail}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Live Turn Execution Phase & Elapsed Timer */}
        {liveTurnPhase && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              padding: "3px 7px",
              borderRadius: 4,
              background: "var(--bg-canvas)",
              border: "1px solid var(--border-hairline)",
              fontSize: "var(--fs-2xs)",
              flexWrap: "wrap",
            }}
          >
            <span
              className="mono"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                minWidth: 0,
                color:
                  liveTurnPhase.tone === "warn"
                    ? "var(--sev-medium)"
                    : liveTurnPhase.tone === "think"
                      ? "var(--agent-think)"
                      : "var(--accent-gold)",
                overflowWrap: "anywhere",
              }}
            >
              <span className="streaming-dot" aria-hidden="true" style={{ flexShrink: 0 }} />
              <span role="status" aria-live="polite">{liveTurnPhase.label}</span>
            </span>
            <LiveElapsedTimer
              runKey={`${activeRunId ?? ""}:${activeThread.id}`}
              startedAtMs={runStartedAtByThread[activeThread.id]}
            />
          </div>
        )}

        {/* Interrupted-Turn Resume Banner (persisted across crash/restart in SQLite turn_checkpoints) */}
        {!activeRunId && !compactingThreadId && turnCheckpointsByThread[activeThread.id] && (() => {
          const chk = turnCheckpointsByThread[activeThread.id]!;
          return (
            <div
              role="status"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 6,
                flexWrap: "wrap",
                padding: "5px 8px",
                borderRadius: 4,
                background: "color-mix(in srgb, var(--accent-gold) 12%, var(--bg-canvas))",
                border: "1px solid var(--accent-gold-edge)",
                fontSize: "var(--fs-2xs)",
                color: "var(--ink-primary)",
              }}
            >
              <span className="mono" style={{ minWidth: 0, overflowWrap: "anywhere" }}>
                Interrupted turn checkpoint (Round {chk.roundIdx}{chk.reason ? ` · ${chk.reason}` : ""})
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                <button
                  type="button"
                  className="code-action-btn gold"
                  onClick={() => void resumeTurnFromCheckpoint(activeThread.id)}
                >
                  Resume
                </button>
                <button
                  type="button"
                  className="code-action-btn"
                  onClick={() => void dismissTurnCheckpoint(activeThread.id)}
                >
                  Dismiss
                </button>
              </span>
            </div>
          );
        })()}

        {/* Contextual Provider Unconfigured / Sync Error / Missing Model Banner (for ALL providers, hidden when healthy) */}
        {(() => {
          const syncErr = providerSyncErrorsByProvider[cfg.provider];
          const discoveredAll = remoteModelsByProvider[cfg.provider] ?? [];
          const configuredId = effectiveModel.trim();
          const matchedMeta = configuredId
            ? discoveredAll.find((m) => m.id === configuredId)
            : undefined;
          const isKeyless = cfg.provider === "ollama" || cfg.provider === "lmstudio" || cfg.provider === "custom";
          const keyStatusLoaded = cfg.provider in providerKeyStatuses;
          const hasKey = Boolean(providerKeyStatuses[cfg.provider]?.hasKey);
          const lyberTopConnectBannerShown =
            cfg.provider === "lyber" &&
            lyberAccountStatus !== null &&
            !lyberAccountStatus.hasStoredKey &&
            !isSyncingProvider;
          const missingApiKey =
            !isKeyless &&
            !isSyncingProvider &&
            keyStatusLoaded &&
            !hasKey &&
            !lyberTopConnectBannerShown;
          const hasCustomOverride = cfg.customModelOverride.trim().length > 0;
          const modelPausedOrMissing =
            !isSyncingProvider &&
            !syncErr &&
            !missingApiKey &&
            discoveredAll.length > 0 &&
            configuredId.length > 0 &&
            (hasCustomOverride ? Boolean(matchedMeta && !matchedMeta.ready) : !matchedMeta || !matchedMeta.ready);
          const localNoModels =
            isKeyless &&
            !isSyncingProvider &&
            !syncErr &&
            liveModels.length === 0 &&
            configuredId.length === 0;
          if (!syncErr && !missingApiKey && !modelPausedOrMissing && !localNoModels) return null;
          return (
            <div
              role="status"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 6,
                flexWrap: "wrap",
                padding: "4px 8px",
                borderRadius: 4,
                background: "color-mix(in srgb, var(--sev-high) 10%, var(--bg-canvas))",
                border: "1px solid color-mix(in srgb, var(--sev-high) 35%, transparent)",
                fontSize: "var(--fs-2xs)",
                color: "var(--ink-secondary)",
              }}
            >
              <span
                style={{
                  minWidth: 0,
                  overflowWrap: "anywhere",
                  display: "-webkit-box",
                  WebkitLineClamp: 3,
                  WebkitBoxOrient: "vertical",
                  overflow: "hidden",
                }}
                title={syncErr ?? undefined}
              >
                {missingApiKey
                  ? `No API key configured for ${providerPreset.name}. Add a key in Providers or switch to another configured provider.`
                  : syncErr
                    ? `Model sync failed for ${providerPreset.name}: ${syncErr}`
                    : modelPausedOrMissing
                      ? matchedMeta && !matchedMeta.ready
                        ? `Selected model "${configuredId}" is currently paused/offline on ${providerPreset.name}.`
                        : `Selected model "${configuredId}" was not found in ${providerPreset.name}'s live catalog.`
                      : `No live models detected on ${providerPreset.name}. Start the local server or verify its Base URL, then refresh.`}
              </span>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                {modelPausedOrMissing && liveModels.length > 0 && (
                  <button
                    type="button"
                    className="code-action-btn gold"
                    onClick={() => {
                      updateActiveAgentConfig({ modelId: liveModels[0].id, customModelOverride: "" });
                      pushToast("info", `Switched to ready model ${liveModels[0].id}`);
                    }}
                  >
                    Use {liveModels[0].id}
                  </button>
                )}
                {!missingApiKey && (
                  <button
                    type="button"
                    className="code-action-btn"
                    disabled={isSyncingProvider}
                    onClick={() => void syncProviderModels(cfg.provider, { notify: true })}
                  >
                    <RefreshCw size={9} aria-hidden="true" />
                    <span>{isSyncingProvider ? "Syncing…" : "Refresh"}</span>
                  </button>
                )}
                {(syncErr || missingApiKey || localNoModels) && (
                  <button
                    type="button"
                    className="code-action-btn gold"
                    onClick={() => openSettingsAtSection("providers")}
                  >
                    Open Providers
                  </button>
                )}
              </div>
            </div>
          );
        })()}

        {/* Collaborative Human + Agent Mission Checklist Strip (`agent_todo_plan` + manual operator steps) */}
        {!(harnessCenterStage && rightOpen) &&
          ((activeThread.todoItems && activeThread.todoItems.length > 0) || addingTodoStep) && (() => {
          const items = activeThread.todoItems ?? [];
          const doneCount = items.filter((i) => i.status === "completed").length;
          const activeItem = items.find((i) => i.status === "in_progress");
          return (
            <div
              style={{
                borderRadius: 4,
                background: "var(--bg-canvas)",
                border: "1px solid var(--accent-gold-edge)",
                overflow: "hidden",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
                <button
                  type="button"
                  className="search-hit-row"
                  aria-expanded={todoPlanOpen}
                  aria-controls={todoPlanOpen ? "agent-todo-plan-list" : undefined}
                  onClick={() => setTodoPlanOpen((v) => !v)}
                  style={{
                    flex: 1,
                    minWidth: 0,
                    padding: "4px 7px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                    fontSize: "var(--fs-2xs)",
                    color: "var(--ink-primary)",
                  }}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                    <span style={{ color: "var(--ink-primary)", fontWeight: 500, flexShrink: 0 }}>
                      Plan <span className="mono">{doneCount}/{items.length}</span>
                    </span>
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "var(--ink-secondary)" }}>
                      {activeItem
                        ? activeItem.title
                        : items.length === 0
                          ? "Add mission checklist step…"
                          : doneCount === items.length
                            ? "All steps completed"
                            : items[0]?.title}
                    </span>
                  </span>
                  {todoPlanOpen ? (
                    <ChevronDown size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
                  ) : (
                    <ChevronUp size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
                  )}
                </button>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 3, marginRight: 5, flexShrink: 0 }}>
                  <button
                    ref={addTodoStepBtnRef}
                    type="button"
                    className="code-action-btn"
                    aria-expanded={addingTodoStep}
                    onClick={() => {
                      setTodoPlanOpen(true);
                      setAddingTodoStep((v) => !v);
                    }}
                    title="Add a checklist step for this mission"
                  >
                    + Step
                  </button>
                  {doneCount > 0 && (
                    <button
                      type="button"
                      className="code-action-btn"
                      onClick={() => {
                        clearCompletedThreadTodos(activeThread.id);
                        restoreFocusRaf(
                          () => addTodoStepBtnRef.current,
                          () => composerRef.current,
                          { onlyIfDropped: true, preventScroll: true }
                        );
                      }}
                      title="Clear completed checklist steps"
                    >
                      Clear Done
                    </button>
                  )}
                </div>
              </div>
              {todoPlanOpen && (
                <div
                  id="agent-todo-plan-list"
                  role="region"
                  aria-label="Autonomous agent plan steps"
                  tabIndex={0}
                  style={{
                    borderTop: "1px solid var(--border-hairline)",
                    maxHeight: "min(calc(156px * var(--ui-zoom, 1)), 25vh)",
                    overflowY: "auto",
                    padding: "4px 7px",
                    display: "flex",
                    flexDirection: "column",
                    gap: 3,
                  }}
                >
                  {addingTodoStep && (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        const clean = newTodoDraft.trim();
                        if (!clean) return;
                        addThreadTodoItem(activeThread.id, clean);
                        setNewTodoDraft("");
                      }}
                      style={{ display: "flex", gap: 4, marginBottom: 2 }}
                    >
                      <input
                        type="text"
                        className="field-input"
                        autoFocus
                        placeholder="Add step (synced live to agent prompt)…"
                        aria-label="New mission checklist step"
                        value={newTodoDraft}
                        onChange={(e) => setNewTodoDraft(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Escape") {
                            e.preventDefault();
                            e.stopPropagation();
                            setAddingTodoStep(false);
                            setNewTodoDraft("");
                            restoreFocusRaf(
                              () => addTodoStepBtnRef.current,
                              () => composerRef.current,
                              { preventScroll: true }
                            );
                          }
                        }}
                        style={{ flex: 1, height: "calc(21px * var(--ui-zoom, 1))", fontSize: "var(--fs-2xs)" }}
                      />
                      <button
                        type="submit"
                        className="code-action-btn gold"
                        disabled={!newTodoDraft.trim()}
                      >
                        Add
                      </button>
                    </form>
                  )}
                  {items.map((it) => (
                    <div key={it.id} style={{ display: "flex", alignItems: "center", gap: 3 }}>
                      <button
                        type="button"
                        role="checkbox"
                        aria-checked={it.status === "completed"}
                        onClick={() => toggleThreadTodoItem(activeThread.id, it.id)}
                        title={it.status === "completed" ? "Click to reopen step" : "Click to mark step completed"}
                        className="mono search-hit-row"
                        style={{
                          flex: 1,
                          minWidth: 0,
                          textAlign: "left",
                          padding: "2px 4px",
                          borderRadius: 3,
                          display: "flex",
                          alignItems: "flex-start",
                          gap: 6,
                          fontSize: "var(--fs-2xs)",
                          color:
                            it.status === "completed"
                              ? "var(--ink-muted)"
                              : it.status === "in_progress"
                                ? "var(--accent-gold)"
                                : it.status === "blocked"
                                  ? "var(--sev-critical)"
                                  : "var(--ink-secondary)",
                        }}
                      >
                        <span style={{ flexShrink: 0, fontWeight: 700 }}>
                          {it.status === "completed"
                            ? "✓"
                            : it.status === "in_progress"
                              ? "▸"
                              : it.status === "blocked"
                                ? "!"
                                : "·"}
                        </span>
                        <span style={{ textDecoration: it.status === "completed" ? "line-through" : "none" }}>
                          {it.title}
                          {it.note ? ` — ${it.note}` : ""}
                        </span>
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`Remove checklist step ${it.title}`}
                        title="Remove step"
                        onClick={() => {
                          removeThreadTodoItem(activeThread.id, it.id);
                          restoreFocusRaf(
                            () => addTodoStepBtnRef.current,
                            () => composerRef.current,
                            { onlyIfDropped: true, preventScroll: true }
                          );
                        }}
                        style={{ width: "calc(16px * var(--ui-zoom, 1))", height: "calc(16px * var(--ui-zoom, 1))", flexShrink: 0 }}
                      >
                        <X size={9} aria-hidden="true" />
                      </button>
                    </div>
                  ))}
                  {activeThread.todoNotes && (
                    <div
                      className="mono"
                      style={{
                        marginTop: 2,
                        paddingTop: 3,
                        borderTop: "1px dashed var(--border-hairline)",
                        fontSize: "var(--fs-2xs)",
                        color: "var(--ink-muted)",
                      }}
                    >
                      {activeThread.todoNotes}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })()}

        {/* Files Changed by Agent Review Strip */}
        {!(harnessCenterStage && rightOpen) && threadChangedFiles.length > 0 && (
          <div
            style={{
              borderRadius: 4,
              background: "var(--bg-canvas)",
              border: "1px solid var(--border-hairline)",
              overflow: "hidden",
            }}
          >
            <button
              type="button"
              className="search-hit-row"
              aria-expanded={changedFilesOpen}
              aria-controls={changedFilesOpen ? "agent-changed-files-list" : undefined}
              onClick={() => setChangedFilesOpen((v) => !v)}
              style={{
                width: "100%",
                padding: "4px 7px",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 6,
                fontSize: "var(--fs-2xs)",
                color: "var(--ink-primary)",
              }}
            >
              <span className="mono" style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                <FileDiff size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {threadChangedFiles.length} file{threadChangedFiles.length === 1 ? "" : "s"} changed by agent
                </span>
              </span>
              {changedFilesOpen ? (
                <ChevronDown size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
              ) : (
                <ChevronUp size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
              )}
            </button>
            {changedFilesOpen && (
              <div
                id="agent-changed-files-list"
                role="region"
                aria-label="Modified workspace files"
                tabIndex={0}
                style={{
                  borderTop: "1px solid var(--border-hairline)",
                  maxHeight: "min(calc(132px * var(--ui-zoom, 1)), 22vh)",
                  overflowY: "auto",
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                  padding: "4px 5px",
                }}
              >
                {threadChangedFiles.map(({ cp, editCount }) => {
                  const rel = workspaceRoot ? relativeToRoot(workspaceRoot, cp.filePath) : pathBasename(cp.filePath);
                  const deletedByRevert = cp.reverted && cp.beforeContent === null;
                  const cfKey = `cf:${cp.id}`;
                  const isConfirmingCf =
                    pendingRevertKey === cfKey &&
                    !anyAgentRunning &&
                    !anyRevertBusy &&
                    !cp.reverted;
                  return (
                    <div key={cp.filePath} style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 6,
                          padding: "2px 4px",
                          borderRadius: 3,
                          background: "var(--bg-surface)",
                          border: "1px solid var(--border-hairline)",
                        }}
                      >
                        <button
                          type="button"
                          className="search-hit-row mono"
                          disabled={deletedByRevert}
                          title={deletedByRevert ? `${rel} (removed by revert)` : `Open ${cp.filePath}`}
                          onClick={() => void openFileAtLine(cp.filePath, 1)}
                          style={{
                            flex: 1,
                            minWidth: 0,
                            padding: "1px 2px",
                            fontSize: "var(--fs-2xs)",
                            color: cp.reverted ? "var(--ink-muted)" : "var(--ink-primary)",
                            textDecoration: cp.reverted ? "line-through" : "none",
                            opacity: deletedByRevert ? 0.65 : 1,
                            cursor: deletedByRevert ? "not-allowed" : "pointer",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {rel}
                          {editCount > 1 ? ` (×${editCount})` : ""}
                        </button>
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0 }}>
                          <button
                            type="button"
                            className="code-action-btn"
                            aria-label={`View diff for ${rel}`}
                            title={`View diff for ${rel}`}
                            onClick={() => void openCheckpointDiff(cp.id)}
                          >
                            Diff
                          </button>
                          <button
                            ref={(el) => {
                              revertChkBtnRefs.current[cfKey] = el;
                            }}
                            type="button"
                            className="code-action-btn"
                            disabled={anyAgentRunning || anyRevertBusy || cp.reverted}
                            aria-expanded={isConfirmingCf}
                            aria-controls={isConfirmingCf ? `agent-changed-revert-${cp.id}` : undefined}
                            aria-label={cp.reverted ? `${rel} already reverted` : `Revert ${rel}`}
                            title={
                              anyRevertBusy
                                ? "Wait for active turn revert to finish"
                                : anyAgentRunning
                                  ? "Wait for active agent runs to finish before reverting"
                                  : cp.reverted
                                    ? "Already reverted"
                                    : `Revert ${rel} to pre-edit snapshot`
                            }
                            onClick={() =>
                              setPendingRevertKey((cur) => (cur === cfKey ? null : cfKey))
                            }
                          >
                            {cp.reverted ? "Reverted" : "Revert"}
                          </button>
                        </div>
                      </div>
                      {isConfirmingCf && (
                        <div
                          id={`agent-changed-revert-${cp.id}`}
                          role="alert"
                          onKeyDown={(e) => {
                            if (e.key === "Escape") {
                              e.preventDefault();
                              e.stopPropagation();
                              e.nativeEvent.stopPropagation();
                              setPendingRevertKey(null);
                              restoreFocusRaf(() => revertChkBtnRefs.current[cfKey], () => composerRef.current);
                            }
                          }}
                          style={{
                            padding: "4px 6px",
                            borderRadius: 3,
                            border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                            background: "color-mix(in srgb, var(--sev-critical) 10%, var(--bg-elevated))",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 5,
                            flexWrap: "wrap",
                            fontSize: "var(--fs-2xs)",
                          }}
                        >
                          <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                            Revert <strong>{rel}</strong>?
                          </span>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                            <button
                              type="button"
                              className="code-action-btn bordered"
                              autoFocus
                              onClick={() => {
                                setPendingRevertKey(null);
                                restoreFocusRaf(() => revertChkBtnRefs.current[cfKey], () => composerRef.current);
                              }}
                            >
                              Cancel
                            </button>
                            <button
                              type="button"
                              className="code-action-btn bordered danger"
                              disabled={anyAgentRunning || anyRevertBusy}
                              onClick={() => {
                                if (revertingTurnRef.current || useWorkbenchStore.getState().revertingCheckpoints) {
                                  return;
                                }
                                setPendingRevertKey(null);
                                void revertCheckpointById(cp.id);
                                restoreFocusRaf(() => composerRef.current);
                              }}
                            >
                              Confirm Revert
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Queued Follow-Up Banner (multi-item FIFO queue; dispatches cleanly as each turn completes) */}
        {activeQueuedItems.length > 0 && (
          <div
            role="status"
            aria-label={`Queued follow-up prompts (${activeQueuedItems.length})`}
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 4,
              padding: "5px 7px",
              borderRadius: 4,
              background: "var(--accent-gold-wash)",
              border: "1px solid var(--accent-gold-edge)",
              minWidth: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
              <span
                style={{
                  fontSize: "var(--fs-2xs)",
                  fontWeight: 500,
                  color: "var(--ink-secondary)",
                }}
              >
                Queued ({activeQueuedItems.length})
              </span>
              {activeQueuedItems.length > 1 && (
                <button
                  type="button"
                  className="code-action-btn"
                  onClick={() => clearQueuedPrompt(activeThread.id)}
                  title="Clear all queued prompts"
                >
                  Clear All
                </button>
              )}
            </div>
            {activeQueuedItems.map((qItem, qIdx) => (
              <div
                key={qItem.id}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 6,
                  minWidth: 0,
                }}
              >
                <span
                  title={qItem.text}
                  style={{
                    fontSize: "var(--fs-xs)",
                    color: "var(--ink-primary)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                    minWidth: 0,
                    flex: 1,
                  }}
                >
                  {activeQueuedItems.length > 1 ? `${qIdx + 1}. ` : ""}
                  {qItem.text}
                  {qItem.chips && qItem.chips.length > 0 ? ` (+${qItem.chips.length})` : ""}
                </span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  <button
                    type="button"
                    className="code-action-btn"
                    aria-label="Edit queued follow-up prompt"
                    onClick={() => {
                      const textToEdit = qItem.text;
                      const chipsToRestore = qItem.chips ? [...qItem.chips] : [];
                      const existingDraft = composerText.trim();
                      removeQueuedThreadPrompt(activeThread.id, qItem.id);
                      if (existingDraft) {
                        enqueueThreadPrompt(activeThread.id, existingDraft, attachedChips.length > 0 ? [...attachedChips] : undefined);
                        for (const c of attachedChips) removeContextChip(c.id);
                        pushToast("info", "Moved current draft to queue so you can edit the selected prompt");
                      }
                      for (const chip of chipsToRestore) {
                        attachContextChip(chip);
                      }
                      draftsByThreadRef.current[activeThread.id] = textToEdit;
                      setComposerText(textToEdit);
                      const zoomScale = (settings.uiZoom ?? 100) / 100;
                      const minH = Math.round(48 * zoomScale);
                      const maxH = Math.round(150 * zoomScale);
                      scheduleFocusRaf(() => {
                        const ta = composerRef.current;
                        if (!ta || !document.contains(ta) || ta.disabled || ta.getClientRects().length === 0) return;
                        ta.style.height = "auto";
                        ta.style.height = `${Math.min(maxH, Math.max(minH, ta.scrollHeight))}px`;
                        ta.focus();
                        const len = textToEdit.length;
                        ta.setSelectionRange(len, len);
                      });
                    }}
                    title="Move queued follow-up back into composer to edit"
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Remove queued follow-up"
                    title="Remove queued follow-up"
                    style={{
                      width: "calc(18px * var(--ui-zoom, 1))",
                      height: "calc(18px * var(--ui-zoom, 1))",
                      flexShrink: 0,
                    }}
                    onClick={() => {
                      removeQueuedThreadPrompt(activeThread.id, qItem.id);
                      restoreFocusRaf(() => composerRef.current);
                    }}
                  >
                    <X size={10} aria-hidden="true" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Unified Flagship Composer Card (supports Explorer file, OS file/image drag-and-drop & screenshot paste) */}
        <div
          className={`agent-composer-card${composerDragOver ? " drag-over" : ""}`}
          onDragOver={(e) => {
            const types = e.dataTransfer.types;
            if (types.includes("application/x-abliterated-file") || types.includes("Files")) {
              e.preventDefault();
              e.dataTransfer.dropEffect = "copy";
              if (!composerDragOver) setComposerDragOver(true);
            }
          }}
          onDragLeave={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
              setComposerDragOver(false);
            }
          }}
          onDrop={(e) => {
            const droppedPath = e.dataTransfer.getData("application/x-abliterated-file");
            setComposerDragOver(false);
            if (droppedPath) {
              e.preventDefault();
              e.stopPropagation();
              const startRoot = workspaceRoot;
              if (isImageFilePath(droppedPath)) {
                void (async () => {
                  try {
                    let dataUrl: string | null = null;
                    if (startRoot) {
                      dataUrl = await ipc.readWorkspaceImageDataUrl(startRoot, droppedPath).catch(() => null);
                    }
                    if (!dataUrl) {
                      dataUrl = await ipc.readDroppedImageDataUrl(droppedPath);
                    }
                    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                    const rel = startRoot ? relativeToRoot(startRoot, droppedPath) : pathBasename(droppedPath);
                    attachContextChip({
                      id: `img:${droppedPath}`,
                      kind: "image",
                      label: `IMG ${pathBasename(droppedPath)}`,
                      detail: rel,
                      imageDataUrl: dataUrl,
                      payload: `[Attached image: ${rel}]`,
                    });
                    pushToast("info", `Attached image ${pathBasename(droppedPath)} to context`);
                  } catch {
                    if (mountedRef.current) {
                      pushToast("error", `Could not read dropped image ${pathBasename(droppedPath)}`);
                    }
                  }
                })();
                return;
              }
              void ipc
                .readFileText(droppedPath)
                .then((content) => {
                  if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                  const rel = startRoot ? relativeToRoot(startRoot, droppedPath) : pathBasename(droppedPath);
                  const bounded =
                    content.length > 24000
                      ? `${content.slice(0, 24000)}\n...[truncated ${content.length - 24000} chars]`
                      : content;
                  attachContextChip({
                    id: `file:${droppedPath}`,
                    kind: "file",
                    label: `@${pathBasename(droppedPath)}`,
                    detail: rel,
                    payload: `File: ${rel}\n\`\`\`\n${bounded}\n\`\`\``,
                  });
                  pushToast("info", `Attached @${pathBasename(droppedPath)} to context`);
                })
                .catch(() => {
                  if (mountedRef.current) pushToast("error", `Could not read dropped file ${pathBasename(droppedPath)}`);
                });
              return;
            }
            const droppedFiles = Array.from(e.dataTransfer.files ?? []);
            if (droppedFiles.length === 0) return;
            e.preventDefault();
            e.stopPropagation();
            for (const f of droppedFiles.slice(0, 4)) {
              const isRasterVisionImage =
                f.type === "image/png" ||
                f.type === "image/jpeg" ||
                f.type === "image/webp" ||
                f.type === "image/gif";
              if (isRasterVisionImage && f.size <= 4 * 1024 * 1024) {
                const reader = new FileReader();
                reader.onload = () => {
                  if (!mountedRef.current || typeof reader.result !== "string") return;
                  attachContextChip({
                    id: `img:${f.name}:${f.size}`,
                    kind: "image",
                    label: `IMG ${f.name}`,
                    detail: `${Math.max(1, Math.round(f.size / 1024))} KB`,
                    imageDataUrl: reader.result,
                    payload: `[Attached image: ${f.name} (${f.type}, ${Math.max(1, Math.round(f.size / 1024))} KB)]`,
                  });
                  pushToast("info", `Attached image ${f.name}`);
                };
                reader.readAsDataURL(f);
              } else if (f.size <= 512 * 1024) {
                const reader = new FileReader();
                reader.onload = () => {
                  if (!mountedRef.current || typeof reader.result !== "string") return;
                  const text = reader.result;
                  const bounded =
                    text.length > 24000
                      ? `${text.slice(0, 24000)}\n...[truncated ${text.length - 24000} chars]`
                      : text;
                  attachContextChip({
                    id: `file:${f.name}:${f.size}`,
                    kind: "file",
                    label: `@${f.name}`,
                    detail: f.name,
                    payload: `File: ${f.name}\n\`\`\`\n${bounded}\n\`\`\``,
                  });
                  pushToast("info", `Attached @${f.name} to context`);
                };
                reader.readAsText(f);
              } else {
                pushToast("info", `Skipped ${f.name} (exceeds 512 KB text / 4 MB image drop cap)`);
              }
            }
          }}
          style={
            composerDragOver
              ? { borderColor: "var(--border-strong)" }
              : undefined
          }
        >
        <textarea
          ref={composerRef}
          className="composer-card-textarea"
          role="combobox"
          aria-expanded={slashOpen || mentionOpen}
          aria-controls={
            slashOpen ? "agent-slash-listbox" : mentionOpen ? "agent-mention-listbox" : undefined
          }
          aria-activedescendant={
            slashOpen && slashMatches[safeSlashIdx]
              ? `slash-opt-${safeSlashIdx}`
              : mentionOpen && mentionMatches[safeMentionIdx]
                ? `mention-opt-${safeMentionIdx}`
                : undefined
          }
          aria-autocomplete="list"
          rows={2}
          value={composerText}
          onPaste={(e) => {
            const items = Array.from(e.clipboardData?.items ?? []);
            const imgItem = items.find(
              (it) =>
                it.type === "image/png" ||
                it.type === "image/jpeg" ||
                it.type === "image/webp" ||
                it.type === "image/gif"
            );
            if (!imgItem) {
              // Collapse oversized (>4 KB) text pastes into a clean context chip so composer stays fast & crisp
              const pastedText = e.clipboardData?.getData("text/plain") ?? "";
              if (pastedText.length > 4000) {
                e.preventDefault();
                const kb = (new Blob([pastedText]).size / 1024).toFixed(1);
                const linesCount = pastedText.split(/\r?\n/).length;
                const uid = Math.random().toString(36).slice(2, 6);
                const bounded =
                  pastedText.length > 48000
                    ? `${pastedText.slice(0, 48000)}\n...[truncated ${pastedText.length - 48000} chars]`
                    : pastedText;
                attachContextChip({
                  id: `paste:${Date.now()}-${uid}`,
                  kind: "target",
                  label: `Pasted text (${linesCount}L · ${kb} KB)`,
                  detail: `${linesCount} lines`,
                  payload: `[Pasted text (${linesCount} lines, ${kb} KB)]\n\`\`\`\n${bounded}\n\`\`\``,
                });
                pushToast("info", `Collapsed ${kb} KB paste into context attachment chip`);
              }
              return;
            }
            const file = imgItem.getAsFile();
            if (!file) return;
            if (file.size > 4 * 1024 * 1024) {
              e.preventDefault();
              pushToast("warning", "Skipped pasted screenshot (exceeds 4 MB cap)");
              return;
            }
            e.preventDefault();
            const reader = new FileReader();
            reader.onload = () => {
              if (!mountedRef.current || typeof reader.result !== "string") return;
              const stamp = new Date().toTimeString().slice(0, 8).replace(/:/g, "");
              const uid = Math.random().toString(36).slice(2, 6);
              attachContextChip({
                id: `img:clipboard-${stamp}-${uid}`,
                kind: "image",
                label: `IMG screenshot-${stamp}.png`,
                detail: `${Math.max(1, Math.round(file.size / 1024))} KB`,
                imageDataUrl: reader.result,
                payload: `[Pasted clipboard screenshot (${file.type}, ${Math.max(1, Math.round(file.size / 1024))} KB)]`,
              });
              pushToast("info", "Attached clipboard screenshot to context");
            };
            reader.readAsDataURL(file);
          }}
          onChange={(e) => {
            setSlashIdx(0);
            setSlashDismissed(false);
            const nextVal = e.target.value;
            const nextCursor = e.target.selectionStart ?? nextVal.length;
            if (nextVal.startsWith("/") || extractActiveMention(nextVal, nextCursor)) {
              closeAllDockPopovers();
            }
            handleComposerChange(e);
          }}
          onClick={(e) => setComposerCursor(e.currentTarget.selectionStart ?? composerText.length)}
          onKeyUp={(e) => {
            if (e.key === "ArrowLeft" || e.key === "ArrowRight" || e.key === "Home" || e.key === "End") {
              setComposerCursor(e.currentTarget.selectionStart ?? composerText.length);
            }
          }}
          onKeyDown={(e) => {
            if (slashOpen) {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setSlashIdx((i) => (i + 1) % slashMatches.length);
                return;
              }
              if (e.key === "ArrowUp") {
                e.preventDefault();
                setSlashIdx((i) => (i - 1 + slashMatches.length) % slashMatches.length);
                return;
              }
              if (e.key === "Enter" && !isImeComposing(e)) {
                e.preventDefault();
                const picked = slashMatches[safeSlashIdx] ?? slashMatches[0];
                if (picked) {
                  runSlashCommand(picked);
                } else {
                  handleSend();
                }
                return;
              }
              if (e.key === "Escape" && !isImeComposing(e)) {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                setSlashDismissed(true);
                return;
              }
            }
            if (mentionOpen) {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setMentionIdx((i) => (i + 1) % mentionMatches.length);
                return;
              }
              if (e.key === "ArrowUp") {
                e.preventDefault();
                setMentionIdx((i) => (i - 1 + mentionMatches.length) % mentionMatches.length);
                return;
              }
              if ((e.key === "Enter" || e.key === "Tab") && !isImeComposing(e)) {
                e.preventDefault();
                selectMentionCandidate(mentionMatches[safeMentionIdx] ?? mentionMatches[0]);
                return;
              }
              if (e.key === "Escape" && !isImeComposing(e)) {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                setMentionDismissed(true);
                return;
              }
            }
            if (e.key === "Enter" && !isImeComposing(e)) {
              if (activeRunId && (e.metaKey || e.ctrlKey)) {
                e.preventDefault();
                void handleSteer();
                return;
              }
              if (e.metaKey || e.ctrlKey || !e.shiftKey) {
                e.preventDefault();
                handleSend();
              }
            }
          }}
          aria-label="Agent prompt composer"
          placeholder={
            activeRunId
              ? `Enter to queue follow-up · ${isMacPlatform() ? "⌘" : "Ctrl+"}Enter to steer live…`
              : cfg.orchestrationMode === "planner-workers"
                ? "Define scoped objective for Planner → Workers… (type @ for context, / for playbooks)"
                : tI18n("agent.placeholder")
          }
          style={{
            resize: "none",
            minHeight: "calc(48px * var(--ui-zoom, 1))",
            maxHeight: "min(calc(150px * var(--ui-zoom, 1)), 28vh)",
            lineHeight: 1.45,
            fontFamily: "var(--font-ui)",
            fontSize: "var(--fs-base)",
          }}
        />

        {/* Inline Single-Row Uncluttered Model, Reasoning & Permission Bar + Send */}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4, rowGap: 4, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 4, minWidth: 0, flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)", flexWrap: "wrap" }}>
            <button
              ref={footerConfigTriggerRef}
              type="button"
              className="composer-ghost-btn"
              aria-haspopup="dialog"
              aria-expanded={configOpen}
              aria-controls={configOpen ? "agent-config-panel" : undefined}
              onClick={() => {
                const next = !configOpen;
                configReturnTriggerRef.current = footerConfigTriggerRef.current;
                closeAllDockPopovers();
                setConfigOpen(next);
              }}
              title={`Agent Config — Provider: ${providerPreset.name} · Model: ${displayModel} · Turns: ${cfg.maxToolRounds === 0 ? "∞ Unlimited" : cfg.maxToolRounds}`}
              style={{ flex: "0 1 auto", maxWidth: "min(calc(220px * var(--ui-zoom, 1)), 100%)", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}
            >
              <span style={{ color: "var(--ink-secondary)", fontWeight: 500, flexShrink: 0 }}>{cfg.provider}</span>
              <span style={{ color: "var(--ink-muted)", flexShrink: 0 }}>/</span>
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}>
                {displayModel}
              </span>
            </button>

            <div style={{ minWidth: "fit-content", maxWidth: "100%", flexShrink: 0 }}>
              <Dropdown
                compact
                variant="ghost"
                direction="up"
                width="auto"
                value={cfg.reasoningEffort}
                onChange={(reasoningEffort) => updateActiveAgentConfig({ reasoningEffort })}
                options={reasoningOptions.map((opt) => ({
                  ...opt,
                  label: opt.value === "default" ? "Think: Auto" : opt.label,
                }))}
                ariaLabel="Quick switch reasoning effort"
              />
            </div>

            <div style={{ minWidth: "fit-content", maxWidth: "100%", flexShrink: 0 }}>
              <Dropdown
                compact
                variant="ghost"
                direction="up"
                width="auto"
                value={cfg.policy}
                onChange={(policy) => {
                  if (policy === "full-auto-lab") {
                    setMaxRoundsDraft("0");
                  }
                  void setExecutionPolicyEverywhere(policy, {
                    unlimitedTurns: policy === "full-auto-lab",
                  });
                  announce(
                    policy === "full-auto-lab"
                      ? "Permission mode set to Full Auto (Always Allow)"
                      : policy === "auto-in-scope"
                        ? "Permission mode set to Semi-Auto (Ask Shell & Delete)"
                        : "Permission mode set to Always Ask"
                  );
                }}
                options={POLICY_COMPACT_OPTIONS.map((opt) => ({
                  ...opt,
                  label:
                    opt.value === "full-auto-lab"
                      ? tI18n("agent.policyFullAuto")
                      : opt.value === "auto-in-scope"
                        ? tI18n("agent.policySemiAuto")
                        : tI18n("agent.policyAsk"),
                }))}
                ariaLabel="Quick switch permission mode (Full Auto, Semi-Auto, Always Ask)"
              />
            </div>
            {cfg.orchestrationMode === "planner-workers" && (
              <button
                type="button"
                className="pill-btn gold-outline"
                aria-label="Swarm Mode active — click to switch back to Direct Thread mode"
                title="Swarm Mode ON (Planner → Parallel Workers). Click to switch back to Direct Thread mode."
                onClick={() => {
                  updateActiveAgentConfig({ orchestrationMode: "direct" });
                  announce("Switched to Direct Thread mode (Swarm off)", "essential");
                  restoreFocusRaf(() => composerRef.current);
                }}
                style={{ flexShrink: 0 }}
              >
                <Layers size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{tI18n("agent.swarmMode")}</span>
              </button>
            )}
          </div>

          {(() => {
            const runningSwarmCount = swarmSessions.filter(
              (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
            ).length;
            if (activeRunId || compactingThreadId) {
              return (
                <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%", flexShrink: 0 }}>
                  {activeRunId && (composerText.trim() || attachedChips.length > 0) && (
                    <>
                      {(composerText.trim() || attachedChips.some((c) => c.kind !== "image")) && (
                        <button
                          type="button"
                          className="pill-btn gold-outline"
                          disabled={steeringBusy}
                          aria-label="Steer active agent run mid-turn"
                          style={{ flexShrink: 0 }}
                          onClick={() => {
                            void handleSteer();
                            restoreFocusRaf(() => composerRef.current);
                          }}
                          title="Inject live mid-turn steering note into the running agent at the next round boundary (does not cancel)"
                        >
                          <CornerDownRight size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>{steeringBusy ? `${tI18n("agent.steer")}…` : tI18n("agent.steer")}</span>
                        </button>
                      )}
                      <button
                        type="button"
                        className="pill-btn"
                        aria-label="Queue follow-up prompt"
                        style={{ flexShrink: 0 }}
                        onClick={() => {
                          handleSend();
                          restoreFocusRaf(() => composerRef.current);
                        }}
                        title="Queue follow-up prompt to run automatically after the active turn finishes (Enter)"
                      >
                        <Send size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>{tI18n("agent.queue")}</span>
                      </button>
                    </>
                  )}
                  {runningSwarmCount > 0 && (
                    <button
                      type="button"
                      className="pill-btn danger"
                      aria-label={`Stop all active swarm lanes (${runningSwarmCount})`}
                      title="Immediately stop all running swarm lanes, planner, and synthesis"
                      onClick={() => {
                        stopAllActiveSwarms();
                        restoreFocusRaf(() => composerRef.current);
                      }}
                      style={{ flexShrink: 0 }}
                    >
                      <Square size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>{tI18n("agent.stopSwarm")}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="pill-btn danger"
                    aria-label={activeRunId ? "Stop active agent run" : "Cancel thread compaction"}
                    title={activeRunId ? "Stop active agent run" : "Cancel thread compaction"}
                    onClick={() => {
                      stopActiveRun();
                      restoreFocusRaf(() => composerRef.current);
                    }}
                    style={{ flexShrink: 0 }}
                  >
                    <Square size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{tI18n("agent.stop")}</span>
                  </button>
                </div>
              );
            }
            return (
              <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%", flexShrink: 0 }}>
                {runningSwarmCount > 0 && (
                  <button
                    type="button"
                    className="pill-btn danger"
                    aria-label={`Stop all active swarm lanes (${runningSwarmCount})`}
                    title="Immediately stop all running swarm lanes, planner, and synthesis"
                    onClick={() => {
                      stopAllActiveSwarms();
                      restoreFocusRaf(() => composerRef.current);
                    }}
                    style={{ flexShrink: 0 }}
                  >
                    <Square size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{tI18n("agent.stopSwarm")}</span>
                  </button>
                )}
                <button
                  type="button"
                  className={
                    harnessCenterStage && cfg.orchestrationMode !== "planner-workers"
                      ? "composer-send-btn icon-only"
                      : "composer-send-btn"
                  }
                  aria-label={
                    cfg.orchestrationMode === "planner-workers"
                      ? tI18n("agent.launch")
                      : tI18n("agent.send")
                  }
                  title={
                    cfg.orchestrationMode === "planner-workers"
                      ? `${tI18n("agent.launch")} (Enter)`
                      : `${tI18n("agent.send")} (Enter)`
                  }
                  onClick={() => {
                    handleSend();
                    restoreFocusRaf(() => composerRef.current);
                  }}
                >
                  <ArrowUp size={14} aria-hidden="true" style={{ flexShrink: 0 }} />
                  {(!harnessCenterStage || cfg.orchestrationMode === "planner-workers") && (
                    <span>
                      {cfg.orchestrationMode === "planner-workers"
                        ? tI18n("agent.launch")
                        : tI18n("agent.send")}
                    </span>
                  )}
                </button>
              </div>
            );
          })()}
        </div>
        </div>
      </div>
      <ContextMenu
        open={Boolean(dockExtraCtx)}
        x={dockExtraCtx?.x ?? 0}
        y={dockExtraCtx?.y ?? 0}
        items={dockExtraCtx?.items ?? []}
        onClose={() => setDockExtraCtx(null)}
        ariaLabel={dockExtraCtx?.label ?? "Agent dock context menu"}
      />
    </aside>
  );
};
