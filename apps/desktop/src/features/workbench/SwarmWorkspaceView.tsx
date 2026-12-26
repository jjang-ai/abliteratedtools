// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  ArrowDownLeft,
  ArrowLeftRight,
  ArrowUpRight,
  BarChart3,
  Bot,
  Brain,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Columns2,
  Compass,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  FileCode,
  FileDiff,
  GitBranch,
  Layers,
  LayoutGrid,
  Minimize2,
  Play,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Shield,
  Square,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import type { ReasoningEffort, SwarmLaneStatus, SwarmSession } from "@abliterated/contracts";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { Dropdown } from "@/components/ui/Controls";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { RichMarkdown } from "@/components/ui/RichMarkdown";
import { SwarmTelemetryChart } from "@/components/ui/AnalyticsCharts";
import { resolveMessageTimeline } from "@/lib/agentTimeline";
import {
  extractBlockedScopeHost,
  formatToolPresentation,
  getPendingApprovalForThread,
} from "@/lib/toolPresentation";
import { deriveLiveTurnPhase, formatElapsedMs, formatTokenCount } from "@/lib/agentTelemetry";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { pathBasename, resolvePathWithinWorkspaceOrMounts } from "@/lib/pathUtils";
import { isImeComposing } from "@/lib/ime";
import { extractUniqueOutputFileLinks } from "@/lib/terminalFileLinks";
import { ipc, isTauriRuntime } from "@/lib/ipc";
import {
  computeSwarmContextStats,
  exportSwarmToJson,
  exportSwarmToMarkdown,
  searchSwarmSession,
} from "@/lib/swarmHarness";
import {
  buildSwarmDiffDocument,
  buildSwarmLaneSnapshots,
  compareSwarmLanes,
  renderSwarmComparisonMarkdown,
  type SwarmLaneSnapshot,
} from "@/lib/swarmCompare";

const ALL_EFFORT_OPTIONS: Array<{ value: ReasoningEffort; label: string }> = [
  { value: "default", label: "Default" },
  { value: "none", label: "None" },
  { value: "minimal", label: "Minimal" },
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "xhigh", label: "X-High" },
  { value: "max", label: "Max" },
];

interface SwarmWorkspaceViewProps {
  renderDagCanvas: (onInspectLaneThread: (threadId: string) => void) => React.ReactNode;
}

const SWARM_PRESETS: Array<{ label: string; lanes: number; readOnly: boolean; objective: string }> = [
  {
    label: "Defensive Security & Reachability Audit",
    lanes: 3,
    readOnly: true,
    objective:
      "Run a parallel defensive security audit: run SAST, trace source->sink reachability with find_references for auth/input/file/SQL sinks, and check error/hardening boundaries with exact file:line citations",
  },
  {
    label: "Architecture, IPC & Test Coverage Map",
    lanes: 3,
    readOnly: true,
    objective:
      "Map workspace architecture, IPC/API boundaries, state persistence, and core test coverage across modules with exact file:line references",
  },
  {
    label: "Git Diff & Regression Review",
    lanes: 2,
    readOnly: true,
    objective:
      "Review recent git commits and working-tree changes for security regressions, race conditions, error-path bugs, and missing tests",
  },
  {
    label: "Smart Contract & DeFi Audit",
    lanes: 3,
    readOnly: false,
    objective:
      "Audit smart contracts across EVM/Solana/Move/Cairo/CosmWasm: run web3_detect_stack and web3_security_scan, inspect access controls, oracle freshness, reentrancy, integer/rounding edge cases, and build executable PoCs or Foundry/Kani invariants",
  },
  {
    label: "Settings, Wiring & Parity Sweep",
    lanes: 3,
    readOnly: true,
    objective:
      "Audit all user-facing settings, toggles, API wire-format parameters, and UI state synchronization for dead controls or parity gaps",
  },
];

const LANE_COUNT_OPTIONS = [
  { value: "2", label: "2 Lanes" },
  { value: "3", label: "3 Lanes" },
  { value: "4", label: "4 Lanes" },
];

const TOKEN_BUDGET_OPTIONS = [
  { value: "", label: "No Budget" },
  { value: "50000", label: "50k tok" },
  { value: "150000", label: "150k tok" },
  { value: "300000", label: "300k tok" },
  { value: "500000", label: "500k tok" },
];

// Preserve Swarm Hub navigation & in-progress operator drafts per workspace across tab & IDE <-> Harness switches
interface SwarmViewMemoryEntry {
  viewMode: "lanes" | "compare" | "dag";
  selectedThreadId: string | null;
  followUpByThread: Record<string, string>;
  broadcastDraft: string;
  inspectorHeight: number;
  inspectorCollapsed: boolean;
  scrollByThread: Record<string, { scrollTop: number; nearBottom: boolean }>;
}
const SWARM_VIEW_MEMORY_BY_WORKSPACE = new Map<string, SwarmViewMemoryEntry>();
const MAX_SWARM_VIEW_MEMORY_ENTRIES = 12;
function readSwarmViewMemory(wsRoot: string): SwarmViewMemoryEntry {
  const key = wsRoot.trim() || "__default__";
  const existing = SWARM_VIEW_MEMORY_BY_WORKSPACE.get(key);
  if (existing) {
    // Refresh LRU order
    SWARM_VIEW_MEMORY_BY_WORKSPACE.delete(key);
    SWARM_VIEW_MEMORY_BY_WORKSPACE.set(key, existing);
    return existing;
  }
  const fresh: SwarmViewMemoryEntry = {
    viewMode: "lanes",
    selectedThreadId: null,
    followUpByThread: {},
    broadcastDraft: "",
    inspectorHeight: 220,
    inspectorCollapsed: false,
    scrollByThread: {},
  };
  if (SWARM_VIEW_MEMORY_BY_WORKSPACE.size >= MAX_SWARM_VIEW_MEMORY_ENTRIES) {
    const oldestKey = SWARM_VIEW_MEMORY_BY_WORKSPACE.keys().next().value;
    if (oldestKey !== undefined) SWARM_VIEW_MEMORY_BY_WORKSPACE.delete(oldestKey);
  }
  SWARM_VIEW_MEMORY_BY_WORKSPACE.set(key, fresh);
  return fresh;
}

function laneStatusTone(
  status: SwarmLaneStatus,
  isRunning: boolean,
  awaitingApproval = false
): { color: string; label: string } {
  if (awaitingApproval) {
    return { color: "var(--sev-medium)", label: "Approval" };
  }
  if (isRunning || status === "running") {
    return { color: "var(--accent-gold)", label: "Running" };
  }
  if (status === "completed") {
    return { color: "var(--sev-ok)", label: "Done" };
  }
  if (status === "error") {
    return { color: "var(--sev-critical)", label: "Error" };
  }
  if (status === "paused") {
    return { color: "var(--sev-medium)", label: "Paused" };
  }
  return { color: "var(--sev-low)", label: "Queued" };
}

function sessionStatusTone(status: SwarmSession["status"]): { color: string; label: string } {
  if (status === "planning") return { color: "var(--agent-think)", label: "Planning" };
  if (status === "running") return { color: "var(--accent-gold)", label: "Running" };
  if (status === "synthesizing") return { color: "var(--agent-think)", label: "Synthesizing" };
  if (status === "completed") return { color: "var(--sev-ok)", label: "Completed" };
  return { color: "var(--sev-medium)", label: "Paused" };
}

const LiveLaneElapsedTimer: React.FC<{ runKey: string; startedAtMs?: number }> = React.memo(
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
    return <span title="Elapsed lane time">{formatElapsedMs(elapsedMs)}</span>;
  }
);

export const SwarmWorkspaceView: React.FC<SwarmWorkspaceViewProps> = ({ renderDagCanvas }) => {
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    swarmSessions,
    activeSwarmId,
    threads,
    checkpoints,
    blackboardEntries,
    activeThreadId,
    activeRunIdsByThread,
    runStartedAtByThread,
    compactingThreads,
    expandedTimelineKeys,
    toggleTimelineExpanded,
    remoteModelsByProvider,
    syncingProviders,
    syncProviderModels,
    settings,
    launchAgentSwarm,
    setSwarmTokenBudget,
    addSwarmLane,
    resumeSwarmLane,
    resumePausedSwarmLanes,
    stopThreadRun,
    stopSwarm,
    retrySwarmPlanning,
    steerActiveAgentRun,
    synthesizeSwarm,
    selectSwarmSession,
    deleteSwarmSession,
    compactActiveThread,
    setActiveThread,
    updateThreadAgentConfig,
    setRightOpen,
    setHarnessPeekOpen,
    resolveToolApproval,
    approveAndEnableFullAuto,
    setExecutionPolicyEverywhere,
    mergeIntoActiveThread,
    broadcastToSwarmLanes,
    postBlackboardNote,
    deleteBlackboardEntry,
    clearBlackboard,
    openCheckpointDiff,
    openDiffTab,
    revertCheckpointById,
    reapplyCheckpointById,
    revertingCheckpoints,
    intentNodes,
    attachStreamContextChip,
    openFileAtLine,
    openWorkspaceFileRef,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      swarmSessions: s.swarmSessions,
      activeSwarmId: s.activeSwarmId,
      threads: s.threads,
      checkpoints: s.checkpoints,
      blackboardEntries: s.blackboardEntries,
      activeThreadId: s.activeThreadId,
      activeRunIdsByThread: s.activeRunIdsByThread,
      runStartedAtByThread: s.runStartedAtByThread,
      compactingThreads: s.compactingThreads,
      expandedTimelineKeys: s.expandedTimelineKeys,
      toggleTimelineExpanded: s.toggleTimelineExpanded,
      remoteModelsByProvider: s.remoteModelsByProvider,
      syncingProviders: s.syncingProviders,
      syncProviderModels: s.syncProviderModels,
      settings: s.settings,
      launchAgentSwarm: s.launchAgentSwarm,
      setSwarmTokenBudget: s.setSwarmTokenBudget,
      addSwarmLane: s.addSwarmLane,
      resumeSwarmLane: s.resumeSwarmLane,
      resumePausedSwarmLanes: s.resumePausedSwarmLanes,
      stopThreadRun: s.stopThreadRun,
      stopSwarm: s.stopSwarm,
      retrySwarmPlanning: s.retrySwarmPlanning,
      steerActiveAgentRun: s.steerActiveAgentRun,
      synthesizeSwarm: s.synthesizeSwarm,
      selectSwarmSession: s.selectSwarmSession,
      deleteSwarmSession: s.deleteSwarmSession,
      compactActiveThread: s.compactActiveThread,
      setActiveThread: s.setActiveThread,
      updateThreadAgentConfig: s.updateThreadAgentConfig,
      setRightOpen: s.setRightOpen,
      setHarnessPeekOpen: s.setHarnessPeekOpen,
      resolveToolApproval: s.resolveToolApproval,
      approveAndEnableFullAuto: s.approveAndEnableFullAuto,
      setExecutionPolicyEverywhere: s.setExecutionPolicyEverywhere,
      mergeIntoActiveThread: s.mergeIntoActiveThread,
      broadcastToSwarmLanes: s.broadcastToSwarmLanes,
      postBlackboardNote: s.postBlackboardNote,
      deleteBlackboardEntry: s.deleteBlackboardEntry,
      clearBlackboard: s.clearBlackboard,
      openCheckpointDiff: s.openCheckpointDiff,
      openDiffTab: s.openDiffTab,
      revertCheckpointById: s.revertCheckpointById,
      reapplyCheckpointById: s.reapplyCheckpointById,
      revertingCheckpoints: s.revertingCheckpoints,
      intentNodes: s.intentNodes,
      attachStreamContextChip: s.attachStreamContextChip,
      openFileAtLine: s.openFileAtLine,
      openWorkspaceFileRef: s.openWorkspaceFileRef,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const handleOpenFileRef = useCallback(
    (rawPath: string, line?: number, col?: number) => {
      void openWorkspaceFileRef(rawPath, line, col);
    },
    [openWorkspaceFileRef]
  );

  const anyAgentRunning = useMemo(
    () => Object.values(activeRunIdsByThread).some(Boolean),
    [activeRunIdsByThread]
  );
  const [confirmClearBb, setConfirmClearBb] = useState(false);
  const [laneCtxMenu, setLaneCtxMenu] = useState<{
    x: number;
    y: number;
    items: ContextMenuItem[];
    label: string;
  } | null>(null);
  const syncModelBtnRef = useRef<HTMLButtonElement>(null);

  const pendingGraphRoute = useWorkbenchStore((s) => s.pendingGraphRoute);
  const clearPendingGraphRoute = useWorkbenchStore((s) => s.clearPendingGraphRoute);
  const [viewMode, setViewMode] = useState<"lanes" | "compare" | "dag">(() => {
    if (pendingGraphRoute?.viewMode) return pendingGraphRoute.viewMode;
    const saved = readSwarmViewMemory(workspaceRoot).viewMode;
    if (saved === "lanes" && swarmSessions.length === 0 && intentNodes.length > 0) {
      return "dag";
    }
    return saved;
  });
  useEffect(() => {
    if (!pendingGraphRoute?.viewMode) return;
    setViewMode(pendingGraphRoute.viewMode);
    if (!pendingGraphRoute.nodeFilter) {
      clearPendingGraphRoute();
    }
  }, [pendingGraphRoute, clearPendingGraphRoute]);
  const [compareSelection, setCompareSelection] = useState<{ leftId: string; rightId: string }>({
    leftId: "",
    rightId: "",
  });
  const [compareReasoningOpen, setCompareReasoningOpen] = useState<{ left: boolean; right: boolean }>({
    left: false,
    right: false,
  });
  const [showAllCompareFiles, setShowAllCompareFiles] = useState(false);
  const [showTelemetryChart, setShowTelemetryChart] = useState(true);
  const [launcherOpen, setLauncherOpen] = useState(false);
  const launcherToggleBtnRef = useRef<HTMLButtonElement>(null);
  const [objectiveInput, setObjectiveInput] = useState("");
  const [desiredLanes, setDesiredLanes] = useState<number>(3);
  const [readOnlyLanes, setReadOnlyLanes] = useState<boolean>(true);
  const [tokenBudget, setTokenBudget] = useState<number | null>(null);
  const [launching, setLaunching] = useState(false);
  const [selectedThreadId, setSelectedThreadId] = useState<string | null>(
    () => readSwarmViewMemory(workspaceRoot).selectedThreadId
  );
  const [followUpByThread, setFollowUpByThread] = useState<Record<string, string>>(
    () => ({ ...readSwarmViewMemory(workspaceRoot).followUpByThread })
  );
  const followUpText = selectedThreadId ? (followUpByThread[selectedThreadId] ?? "") : "";
  const setFollowUpText = useCallback(
    (next: string) => {
      if (!selectedThreadId) return;
      setFollowUpByThread((prev) => ({ ...prev, [selectedThreadId]: next }));
    },
    [selectedThreadId]
  );
  const [broadcastDraft, setBroadcastDraft] = useState(() => readSwarmViewMemory(workspaceRoot).broadcastDraft);
  const [inspectorHeight, setInspectorHeight] = useState(() => readSwarmViewMemory(workspaceRoot).inspectorHeight);
  const [inspectorCollapsed, setInspectorCollapsed] = useState(() => readSwarmViewMemory(workspaceRoot).inspectorCollapsed);
  const [boundWorkspace, setBoundWorkspace] = useState(workspaceRoot);
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) {
      const mem = readSwarmViewMemory(workspaceRoot);
      setViewMode(mem.viewMode);
      setSelectedThreadId(mem.selectedThreadId);
      setFollowUpByThread({ ...mem.followUpByThread });
      setBroadcastDraft(mem.broadcastDraft);
      setInspectorHeight(mem.inspectorHeight);
      setInspectorCollapsed(mem.inspectorCollapsed);
      setLaneCtxMenu(null);
      setConfirmDeleteSwarm(false);
      setConfirmClearBb(false);
      setPendingRevertCheckpointId(null);
      setAddingLane(false);
      setBoundWorkspace(workspaceRoot);
    }
  }, [boundWorkspace, workspaceRoot]);
  useEffect(() => {
    setLaneCtxMenu(null);
    setConfirmDeleteSwarm(false);
    setPendingRevertCheckpointId(null);
  }, [activeSwarmId]);
  useEffect(() => {
    if (blackboardEntries.length === 0) {
      setConfirmClearBb(false);
    }
  }, [blackboardEntries.length]);
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    readSwarmViewMemory(workspaceRoot).viewMode = viewMode;
  }, [boundWorkspace, workspaceRoot, viewMode]);
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    readSwarmViewMemory(workspaceRoot).selectedThreadId = selectedThreadId;
  }, [boundWorkspace, workspaceRoot, selectedThreadId]);
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    readSwarmViewMemory(workspaceRoot).followUpByThread = followUpByThread;
  }, [boundWorkspace, workspaceRoot, followUpByThread]);
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    readSwarmViewMemory(workspaceRoot).broadcastDraft = broadcastDraft;
  }, [boundWorkspace, workspaceRoot, broadcastDraft]);
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    readSwarmViewMemory(workspaceRoot).inspectorHeight = inspectorHeight;
  }, [boundWorkspace, workspaceRoot, inspectorHeight]);
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    readSwarmViewMemory(workspaceRoot).inspectorCollapsed = inspectorCollapsed;
  }, [boundWorkspace, workspaceRoot, inspectorCollapsed]);
  const [blackboardOpen, setBlackboardOpen] = useState(false);
  const [showAllBlackboard, setShowAllBlackboard] = useState(false);
  const [expandedBlackboardIds, setExpandedBlackboardIds] = useState<Record<string, boolean>>({});
  const [loadedToolOutputs, setLoadedToolOutputs] = useState<Record<string, string>>({});
  const [loadingToolOutputId, setLoadingToolOutputId] = useState<string | null>(null);
  const loadFullSwarmToolOutput = async (toolCallId: string): Promise<string | null> => {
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
  const blackboardToggleBtnRef = useRef<HTMLButtonElement>(null);
  const broadcastInputRef = useRef<HTMLInputElement>(null);
  const [showTranscriptJumpLatest, setShowTranscriptJumpLatest] = useState(false);
  const [steeringLaneBusy, setSteeringLaneBusy] = useState(false);
  const [lanesPaneHeight, setLanesPaneHeight] = useState(0);
  const [draggingSplit, setDraggingSplit] = useState(false);
  const [addingLane, setAddingLane] = useState(false);
  const [confirmDeleteSwarm, setConfirmDeleteSwarm] = useState(false);
  const [pendingRevertCheckpointId, setPendingRevertCheckpointId] = useState<string | null>(null);
  const revertChkBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [newLaneTitle, setNewLaneTitle] = useState("");
  const [newLaneInstruction, setNewLaneInstruction] = useState("");
  const [newLaneReadOnly, setNewLaneReadOnly] = useState(true);
  const [swarmSearchQuery, setSwarmSearchQuery] = useState("");
  const [exportingSwarm, setExportingSwarm] = useState<null | "md" | "json">(null);
  const addLaneBtnRef = useRef<HTMLButtonElement>(null);
  const deleteSwarmBtnRef = useRef<HTMLButtonElement>(null);
  const newLaneTitleRef = useRef<HTMLInputElement>(null);
  const newLaneInstrRef = useRef<HTMLInputElement>(null);
  const swarmSearchInputRef = useRef<HTMLInputElement>(null);
  const saveMdBtnRef = useRef<HTMLButtonElement>(null);
  const saveJsonBtnRef = useRef<HTMLButtonElement>(null);
  const inspectorStopBtnRef = useRef<HTMLButtonElement>(null);
  const inspectorOpenDockBtnRef = useRef<HTMLButtonElement>(null);
  const compactLaneBtnRef = useRef<HTMLButtonElement>(null);
  const laneViewBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const laneStopBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const laneResumeBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const focusRafRef = useRef<number | null>(null);

  const splitDragRef = useRef<{ startY: number; origH: number } | null>(null);
  const lanesPaneRef = useRef<HTMLDivElement>(null);
  const effectiveInspectorMaxHRef = useRef(440);
  const transcriptScrollRef = useRef<HTMLDivElement>(null);
  const isNearBottomRef = useRef(true);
  const userScrolledUpRef = useRef(false);
  const lastTranscriptScrollTopRef = useRef(0);
  const suppressTranscriptScrollRef = useRef(false);
  const renderedInspectedThreadRef = useRef<string | null>(selectedThreadId);
  const composerInputRef = useRef<HTMLInputElement>(null);
  const objectiveInputRef = useRef<HTMLInputElement>(null);
  const lanesTabRef = useRef<HTMLButtonElement>(null);
  const compareTabRef = useRef<HTMLButtonElement>(null);
  const dagTabRef = useRef<HTMLButtonElement>(null);
  const prevCompareSessionIdRef = useRef<string | null>(null);
  const mountedRef = useRef(true);
  const [denyFeedbackApprovalId, setDenyFeedbackApprovalId] = useState<string | null>(null);
  const [denyFeedbackText, setDenyFeedbackText] = useState("");

  useEffect(() => {
    setDenyFeedbackApprovalId(null);
    setDenyFeedbackText("");
  }, [selectedThreadId]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, []);

  const activeSession = useMemo(
    () => swarmSessions.find((s) => s.id === activeSwarmId) ?? swarmSessions[0] ?? null,
    [swarmSessions, activeSwarmId]
  );

  const activeDockThread = useMemo(
    () => threads.find((t) => t.id === activeThreadId) ?? threads[0],
    [threads, activeThreadId]
  );

  const activeModelLabel = useMemo(() => {
    if (!activeDockThread) return "auto";
    const eff = activeDockThread.config.customModelOverride.trim() || activeDockThread.config.modelId.trim();
    if (eff) return `${activeDockThread.config.provider}/${eff}`;
    return syncingProviders[activeDockThread.config.provider]
      ? `${activeDockThread.config.provider}/discovering…`
      : `${activeDockThread.config.provider}/auto`;
  }, [activeDockThread, syncingProviders]);

  const stats = useMemo(
    () => (activeSession ? computeSwarmContextStats(activeSession, threads, activeRunIdsByThread) : null),
    [activeSession, threads, activeRunIdsByThread]
  );

  const swarmSearch = useMemo(
    () =>
      activeSession && swarmSearchQuery.trim()
        ? searchSwarmSession(activeSession, threads, swarmSearchQuery, 40)
        : null,
    [activeSession, threads, swarmSearchQuery]
  );

  const laneSnapshots = useMemo(
    () =>
      viewMode === "compare" && activeSession && stats
        ? buildSwarmLaneSnapshots(activeSession, threads, stats, workspaceRoot)
        : [],
    [viewMode, activeSession, threads, stats, workspaceRoot]
  );

  // Keep side-by-side comparison lane selectors synchronized on session or lane changes
  useEffect(() => {
    if (!activeSession) {
      prevCompareSessionIdRef.current = null;
      setCompareSelection({ leftId: "", rightId: "" });
      setCompareReasoningOpen({ left: false, right: false });
      setShowAllCompareFiles(false);
      return;
    }
    if (viewMode !== "compare") return;
    if (laneSnapshots.length === 0) {
      setCompareSelection({ leftId: "", rightId: "" });
      return;
    }
    const sessionChanged = prevCompareSessionIdRef.current !== activeSession.id;
    prevCompareSessionIdRef.current = activeSession.id;
    const validIds = new Set(laneSnapshots.map((s) => s.threadId));
    const defaultLeft = laneSnapshots[0]?.threadId ?? "";
    const defaultRight = laneSnapshots[1]?.threadId ?? defaultLeft;
    if (sessionChanged) {
      setCompareSelection({ leftId: defaultLeft, rightId: defaultRight });
      setCompareReasoningOpen({ left: false, right: false });
      setShowAllCompareFiles(false);
      setConfirmDeleteSwarm(false);
      return;
    }
    setCompareSelection((cur) => {
      // If both sides initialized to Coordinator while swarm was still planning, upgrade once lanes spawn
      if (
        cur.leftId === cur.rightId &&
        cur.leftId === activeSession.coordinatorThreadId &&
        laneSnapshots.length >= 2
      ) {
        return { leftId: defaultLeft, rightId: defaultRight };
      }
      const nextLeft = cur.leftId && validIds.has(cur.leftId) ? cur.leftId : defaultLeft;
      const nextRight = cur.rightId && validIds.has(cur.rightId) ? cur.rightId : defaultRight;
      if (nextLeft === cur.leftId && nextRight === cur.rightId) return cur;
      return { leftId: nextLeft, rightId: nextRight };
    });
  }, [viewMode, activeSession, laneSnapshots]);

  const effectiveCompareLeft = useMemo(
    () => laneSnapshots.find((s) => s.threadId === compareSelection.leftId) ?? laneSnapshots[0] ?? null,
    [laneSnapshots, compareSelection.leftId]
  );
  const effectiveCompareRight = useMemo(
    () => laneSnapshots.find((s) => s.threadId === compareSelection.rightId) ?? laneSnapshots[1] ?? laneSnapshots[0] ?? null,
    [laneSnapshots, compareSelection.rightId]
  );
  const laneComparison = useMemo(
    () =>
      effectiveCompareLeft && effectiveCompareRight
        ? compareSwarmLanes(effectiveCompareLeft, effectiveCompareRight, workspaceRoot)
        : null,
    [effectiveCompareLeft, effectiveCompareRight, workspaceRoot]
  );

  // Keep selected lane thread synchronized when switching swarms or spawning new lanes
  useEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    if (!activeSession) {
      setSelectedThreadId(null);
      return;
    }
    const validIds = new Set<string>([
      activeSession.coordinatorThreadId,
      ...activeSession.lanes.map((l) => l.threadId),
    ]);
    let grewValid = true;
    while (grewValid) {
      grewValid = false;
      for (const t of threads) {
        if (t.parentThreadId && validIds.has(t.parentThreadId) && !validIds.has(t.id)) {
          validIds.add(t.id);
          grewValid = true;
        }
      }
    }
    if (!selectedThreadId || !validIds.has(selectedThreadId)) {
      setSelectedThreadId(activeSession.lanes[0]?.threadId ?? activeSession.coordinatorThreadId);
    }
  }, [activeSession, selectedThreadId, threads, boundWorkspace, workspaceRoot]);

  const checkpointById = useMemo(() => {
    const map = new Map<string, (typeof checkpoints)[number]>();
    for (const cp of checkpoints) map.set(cp.id, cp);
    return map;
  }, [checkpoints]);

  const inspectedThread = useMemo(
    () => (selectedThreadId ? threads.find((t) => t.id === selectedThreadId) ?? null : null),
    [threads, selectedThreadId]
  );

  const inspectedLane = useMemo(
    () => activeSession?.lanes.find((l) => l.threadId === selectedThreadId) ?? null,
    [activeSession, selectedThreadId]
  );

  const inspectedLaneMetrics = useMemo(
    () => stats?.perLane.find((m) => m.threadId === selectedThreadId) ?? null,
    [stats, selectedThreadId]
  );

  const isInspectedCoordinator =
    !!activeSession && selectedThreadId === activeSession.coordinatorThreadId;
  const isInspectedSubagent = Boolean(inspectedThread && !inspectedLane && !isInspectedCoordinator);
  const isInspectedRunning = !!(selectedThreadId && activeRunIdsByThread[selectedThreadId]);
  const isInspectedCompacting = !!(selectedThreadId && compactingThreads[selectedThreadId]);
  const inspectedRunId = selectedThreadId ? activeRunIdsByThread[selectedThreadId] ?? null : null;

  const inspectedLivePhase = useMemo(
    () => (isInspectedRunning && inspectedThread ? deriveLiveTurnPhase(inspectedThread) : null),
    [isInspectedRunning, inspectedThread]
  );

  // Sticky-bottom live auto-scroll when the inspected lane is streaming (content, reasoning, or tools)
  const lastMsg = inspectedThread?.messages[inspectedThread.messages.length - 1];
  const lastMsgLen = lastMsg?.content.length ?? 0;
  const lastReasoningLen = lastMsg?.reasoningTrace?.length ?? 0;
  const lastToolCount = lastMsg?.toolCalls?.length ?? 0;
  const lastToolSig =
    lastMsg?.toolCalls?.map((t) => `${t.status}:${t.outputPreview?.length ?? 0}`).join(",") ?? "";
  const lastTimelineLen = lastMsg?.timeline?.length ?? 0;
  const lastRetryNotice = lastMsg?.retryNotice ?? "";

  React.useLayoutEffect(() => {
    if (boundWorkspace !== workspaceRoot) return;
    renderedInspectedThreadRef.current = selectedThreadId;
    suppressTranscriptScrollRef.current = true;
    const saved = selectedThreadId
      ? readSwarmViewMemory(workspaceRoot).scrollByThread[selectedThreadId]
      : undefined;
    const stickBottom = saved ? saved.nearBottom : true;
    isNearBottomRef.current = stickBottom;
    userScrolledUpRef.current = !stickBottom;
    setShowTranscriptJumpLatest(!stickBottom);
    setPendingRevertCheckpointId(null);
    const applyScroll = () => {
      const el = transcriptScrollRef.current;
      if (!el || inspectorCollapsed) return;
      if (stickBottom) {
        el.scrollTop = el.scrollHeight;
      } else {
        const maxScroll = Math.max(0, el.scrollHeight - el.clientHeight);
        el.scrollTop = Math.min(maxScroll, Math.max(0, Math.round(saved?.scrollTop ?? maxScroll)));
      }
      lastTranscriptScrollTopRef.current = el.scrollTop;
    };
    applyScroll();
    const raf = requestAnimationFrame(() => {
      applyScroll();
      suppressTranscriptScrollRef.current = false;
    });
    return () => {
      cancelAnimationFrame(raf);
      suppressTranscriptScrollRef.current = false;
    };
  }, [boundWorkspace, selectedThreadId, workspaceRoot, inspectorCollapsed]);

  useEffect(() => {
    if (isInspectedRunning) {
      setPendingRevertCheckpointId(null);
    }
  }, [isInspectedRunning]);

  React.useLayoutEffect(() => {
    const el = transcriptScrollRef.current;
    if (!el || inspectorCollapsed || !isNearBottomRef.current || userScrolledUpRef.current) return;
    el.scrollTop = el.scrollHeight;
    lastTranscriptScrollTopRef.current = el.scrollTop;
  }, [
    selectedThreadId,
    inspectedThread?.messages.length,
    lastMsgLen,
    lastReasoningLen,
    lastToolCount,
    lastToolSig,
    lastTimelineLen,
    lastRetryNotice,
    inspectorCollapsed,
  ]);

  const effectiveInspectorMaxH =
    lanesPaneHeight > 0 ? Math.max(130, Math.min(440, Math.floor(lanesPaneHeight * 0.48))) : 440;
  effectiveInspectorMaxHRef.current = effectiveInspectorMaxH;
  const clampedInspectorHeight = Math.max(130, Math.min(effectiveInspectorMaxH, inspectorHeight));

  useEffect(() => {
    const el = lanesPaneRef.current;
    if (!el) return;
    const update = () => {
      const h = Math.round(el.getBoundingClientRect().height);
      if (h > 0) setLanesPaneHeight(h);
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const obs = new ResizeObserver(update);
    obs.observe(el);
    return () => obs.disconnect();
  }, [viewMode, activeSession?.id]);

  // Smooth resizable divider between Lane Cards Grid and Live Lane Inspector
  useEffect(() => {
    const onUp = () => {
      if (!splitDragRef.current) return;
      splitDragRef.current = null;
      setDraggingSplit(false);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
    const onMove = (e: MouseEvent) => {
      if (!splitDragRef.current) return;
      if (e.buttons === 0) {
        onUp();
        return;
      }
      const delta = splitDragRef.current.startY - e.clientY;
      setInspectorHeight(
        Math.max(130, Math.min(effectiveInspectorMaxHRef.current, splitDragRef.current.origH + delta))
      );
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && splitDragRef.current) onUp();
    };
    const onVis = () => {
      if (document.hidden && splitDragRef.current) onUp();
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    window.addEventListener("blur", onUp);
    window.addEventListener("keydown", onKey);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("blur", onUp);
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("visibilitychange", onVis);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
  }, []);

  const handleLaunch = async () => {
    const q = objectiveInput.trim();
    if (!q || launching) return;
    setLaunching(true);
    try {
      const id = await launchAgentSwarm({
        objective: q,
        desiredLanes,
        readOnlyLanes,
        tokenBudget,
      });
      if (mountedRef.current && id) {
        setObjectiveInput("");
        setLauncherOpen(false);
        setViewMode("lanes");
      }
    } finally {
      if (mountedRef.current) {
        setLaunching(false);
        restoreFocusRaf(() => lanesTabRef.current, () => launcherToggleBtnRef.current, true);
      }
    }
  };

  const handleFollowUpSubmit = async () => {
    if (!activeSession || !selectedThreadId || isInspectedCompacting) return;
    const text = followUpText.trim();
    if (isInspectedRunning) {
      if (!text || steeringLaneBusy) return;
      setSteeringLaneBusy(true);
      try {
        const ok = await steerActiveAgentRun(text, selectedThreadId);
        if (ok && mountedRef.current) {
          setFollowUpText("");
          announce("Queued live mid-turn steering note for running lane");
        }
      } finally {
        if (mountedRef.current) setSteeringLaneBusy(false);
      }
      return;
    }
    if (activeSession.budgetExceeded && activeSession.tokenBudget) {
      pushToast(
        "info",
        `Swarm token budget (${activeSession.tokenBudget.toLocaleString()} tok) reached — raise or clear the budget before sending follow-up prompts.`
      );
      return;
    }
    if (inspectedLane) {
      const started = await resumeSwarmLane(activeSession.id, inspectedLane.id, text || undefined);
      if (started && mountedRef.current) {
        setFollowUpText("");
      }
      restoreFocusRaf(
        () => inspectorStopBtnRef.current,
        () => inspectorOpenDockBtnRef.current ?? lanesTabRef.current,
        true
      );
      return;
    }
    if (isInspectedCoordinator) {
      if (text) {
        const started = await useWorkbenchStore.getState().sendUserMessage(text, {
          targetThreadId: activeSession.coordinatorThreadId,
          readOnlyOverride: activeSession.readOnlyLanes,
          skipContextChips: true,
        });
        if (started && mountedRef.current) {
          setFollowUpText("");
        }
      } else {
        synthesizeSwarm(activeSession.id);
      }
      restoreFocusRaf(
        () => inspectorStopBtnRef.current,
        () => inspectorOpenDockBtnRef.current ?? lanesTabRef.current,
        true
      );
      return;
    }
    if (isInspectedSubagent && inspectedThread) {
      if (!text) return;
      const started = await useWorkbenchStore.getState().sendUserMessage(text, {
        targetThreadId: inspectedThread.id,
        readOnlyOverride: inspectedThread.subagentReadOnly ?? activeSession.readOnlyLanes,
        skipContextChips: true,
      });
      if (started && mountedRef.current) {
        setFollowUpText("");
      }
      restoreFocusRaf(
        () => inspectorStopBtnRef.current,
        () => inspectorOpenDockBtnRef.current ?? lanesTabRef.current,
        true
      );
    }
  };

  const openThreadInDock = (threadId: string) => {
    useWorkbenchStore.getState().focusAgentStage({ threadId });
    announce("Opened swarm lane in active conversation view", "verbose");
  };

  const inspectLaneFromDag = (threadId: string) => {
    // Walk parentThreadId chain so spawned child sub-agents of a Swarm lane stay inline inside Swarm View.
    const lineage = new Set<string>();
    let cursor: string | undefined = threadId;
    while (cursor && !lineage.has(cursor)) {
      lineage.add(cursor);
      const match = threads.find((th) => th.id === cursor);
      cursor = match?.parentThreadId;
    }
    const owningSwarm = swarmSessions.find(
      (sw) =>
        lineage.has(sw.coordinatorThreadId) || sw.lanes.some((l) => lineage.has(l.threadId))
    );
    if (owningSwarm) {
      selectSwarmSession(owningSwarm.id);
      setSelectedThreadId(threadId);
      setInspectorCollapsed(false);
      setViewMode("lanes");
      restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
    } else {
      openThreadInDock(threadId);
    }
  };

  const isAnyLaneActive =
    !!activeSession &&
    (activeSession.status === "planning" ||
      activeSession.status === "running" ||
      activeSession.status === "synthesizing" ||
      (stats?.runningLanes ?? 0) > 0 ||
      !!stats?.coordinatorRunning);

  const pausedOrErrorCount = useMemo(
    () =>
      activeSession
        ? activeSession.lanes.filter(
            (l) => (l.status === "paused" || l.status === "error") && !activeRunIdsByThread[l.threadId]
          ).length
        : 0,
    [activeSession, activeRunIdsByThread]
  );

  const restoreFocusRaf = (
    target: () => HTMLElement | null | undefined,
    fallback?: () => HTMLElement | null | undefined,
    onlyIfDropped = false
  ) => {
    if (focusRafRef.current !== null) {
      cancelAnimationFrame(focusRafRef.current);
    }
    focusRafRef.current = requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      if (onlyIfDropped) {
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
      const canFocus = (el: HTMLElement | null | undefined): el is HTMLElement =>
        Boolean(
          el &&
            document.contains(el) &&
            !(el as HTMLButtonElement).disabled &&
            el.getClientRects().length > 0
        );
      const el = target();
      const fb = fallback?.();
      if (canFocus(el)) {
        el.focus();
      } else if (canFocus(fb)) {
        fb.focus();
      }
    });
  };

  useEffect(() => {
    setAddingLane(false);
    setConfirmDeleteSwarm(false);
    setPendingRevertCheckpointId(null);
    revertChkBtnRefs.current = {};
    laneViewBtnRefs.current = {};
    laneStopBtnRefs.current = {};
    laneResumeBtnRefs.current = {};
    setNewLaneTitle("");
    setNewLaneInstruction("");
    setSwarmSearchQuery("");
  }, [activeSession?.id]);

  const handleExportSwarmFile = async (format: "md" | "json") => {
    if (!activeSession || !stats || exportingSwarm) return;
    const startRoot = workspaceRoot;
    const slug =
      activeSession.title
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "")
        .slice(0, 40) || "swarm";
    const ext = format === "md" ? "md" : "json";
    const defaultName = `abliterated-swarm-${slug}.${ext}`;
    const payload =
      format === "md"
        ? exportSwarmToMarkdown(activeSession, threads, stats)
        : exportSwarmToJson(activeSession, threads, stats);

    if (!isTauriRuntime()) {
      try {
        const blob = new Blob([payload], {
          type: format === "md" ? "text/markdown;charset=utf-8" : "application/json;charset=utf-8",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = defaultName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        pushToast("success", `Downloaded ${defaultName}`);
        announce(`Downloaded swarm report ${defaultName}`);
      } catch (e) {
        pushToast("error", `Swarm export failed: ${String(e)}`);
      }
      return;
    }

    setExportingSwarm(format);
    try {
      const outPath = await ipc.pickSaveReportPath(
        defaultName,
        format === "md" ? "Export Swarm Report (Markdown)" : "Export Swarm Session (JSON)"
      );
      if (!outPath) return;
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      await ipc.writeFileText(outPath, payload);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const base = pathBasename(outPath);
      pushToast("success", `Exported Swarm ${format.toUpperCase()} to ${base}`);
      announce(`Exported swarm report to ${base}`);
    } catch (e) {
      if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `Swarm export failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setExportingSwarm(null);
        restoreFocusRaf(
          () => (format === "md" ? saveMdBtnRef.current : saveJsonBtnRef.current),
          () => lanesTabRef.current,
          true
        );
      }
    }
  };

  const handleAddLaneSubmit = () => {
    if (!activeSession) return;
    if (!newLaneTitle.trim() || !newLaneInstruction.trim()) return;
    addSwarmLane(activeSession.id, {
      title: newLaneTitle.trim(),
      instruction: newLaneInstruction.trim(),
      readOnly: newLaneReadOnly,
    });
    setAddingLane(false);
    setNewLaneTitle("");
    setNewLaneInstruction("");
    restoreFocusRaf(() => addLaneBtnRef.current, () => lanesTabRef.current);
  };

  const sessionTone = activeSession ? sessionStatusTone(activeSession.status) : null;

  return (
    <div style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", flexDirection: "column", overflow: "hidden" }}>
      {/* Top Mode & Swarm Launcher Bar */}
      <div
        style={{
          padding: "8px 10px",
          borderBottom: "1px solid var(--border-hairline)",
          background: "var(--bg-surface)",
          display: "flex",
          flexDirection: "column",
          gap: 7,
          flexShrink: 0,
          maxHeight: "42%",
          overflowY: "auto",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 6,
          }}
        >
          {/* Mode Switcher: Swarm Lanes vs Compare Lanes vs Interactive DAG */}
          <div style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap" }}>
            <div
              role="tablist"
              aria-label="Swarm workspace views"
              onKeyDown={(e) => {
                const order = ["lanes", "compare", "dag"] as const;
                const refs = { lanes: lanesTabRef, compare: compareTabRef, dag: dagTabRef };
                const idx = order.indexOf(viewMode);
                if (e.key === "ArrowRight") {
                  e.preventDefault();
                  const next = order[(idx + 1) % order.length];
                  if (next === "dag") setConfirmDeleteSwarm(false);
                  setViewMode(next);
                  refs[next].current?.focus();
                } else if (e.key === "ArrowLeft") {
                  e.preventDefault();
                  const next = order[(idx - 1 + order.length) % order.length];
                  if (next === "dag") setConfirmDeleteSwarm(false);
                  setViewMode(next);
                  refs[next].current?.focus();
                } else if (e.key === "Home") {
                  e.preventDefault();
                  setViewMode("lanes");
                  lanesTabRef.current?.focus();
                } else if (e.key === "End") {
                  e.preventDefault();
                  setConfirmDeleteSwarm(false);
                  setViewMode("dag");
                  dagTabRef.current?.focus();
                }
              }}
              style={{
                display: "inline-flex",
                padding: 2,
                borderRadius: 5,
                background: "var(--bg-void)",
                border: "1px solid var(--border-hairline)",
                gap: 2,
                flexWrap: "wrap",
                maxWidth: "100%",
              }}
            >
              <button
                ref={lanesTabRef}
                id="swarm-tab-lanes"
                type="button"
                role="tab"
                tabIndex={viewMode === "lanes" ? 0 : -1}
                aria-selected={viewMode === "lanes"}
                aria-controls={viewMode === "lanes" ? "swarm-tabpanel-lanes" : undefined}
                className={`segmented-opt ${viewMode === "lanes" ? "active" : ""}`}
                style={{ padding: "2px 8px", fontSize: "var(--fs-xs)", fontFamily: "var(--font-ui)" }}
                onClick={() => setViewMode("lanes")}
              >
                <GitBranch size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Swarm Lanes</span>
                {swarmSessions.length > 0 && (
                  <span className="mono">
                    ({activeSession?.lanes.length ?? 0})
                  </span>
                )}
              </button>
              <button
                ref={compareTabRef}
                id="swarm-tab-compare"
                type="button"
                role="tab"
                tabIndex={viewMode === "compare" ? 0 : -1}
                aria-selected={viewMode === "compare"}
                aria-controls={viewMode === "compare" ? "swarm-tabpanel-compare" : undefined}
                className={`segmented-opt ${viewMode === "compare" ? "active" : ""}`}
                style={{ padding: "2px 8px", fontSize: "var(--fs-xs)", fontFamily: "var(--font-ui)" }}
                onClick={() => setViewMode("compare")}
              >
                <Columns2 size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Compare</span>
              </button>
              <button
                ref={dagTabRef}
                id="swarm-tab-dag"
                type="button"
                role="tab"
                tabIndex={viewMode === "dag" ? 0 : -1}
                aria-selected={viewMode === "dag"}
                aria-controls={viewMode === "dag" ? "swarm-tabpanel-dag" : undefined}
                className={`segmented-opt ${viewMode === "dag" ? "active" : ""}`}
                style={{ padding: "2px 8px", fontSize: "var(--fs-xs)", fontFamily: "var(--font-ui)" }}
                onClick={() => {
                  setConfirmDeleteSwarm(false);
                  setViewMode("dag");
                }}
              >
                <Layers size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Graph{intentNodes.length > 0 ? ` (${intentNodes.length})` : ""}</span>
              </button>
            </div>

            <span
              className="mono"
              title={`Swarm will spawn lanes using active model: ${activeModelLabel}`}
              style={{
                fontSize: "var(--fs-2xs)",
                color: "var(--ink-muted)",
                maxWidth: "min(calc(230px * var(--ui-zoom, 1)), 100%)",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {activeModelLabel}
            </span>
          </div>

          {/* Swarm Session Picker (when >0 sessions exist in Lanes or Compare mode) */}
          {viewMode !== "dag" && swarmSessions.length > 0 && activeSession && (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, maxWidth: "100%", flexWrap: "wrap" }}>
              {viewMode === "lanes" && (
                <button
                  ref={launcherToggleBtnRef}
                  type="button"
                  className={`pill-btn ${launcherOpen ? "gold-outline" : ""}`}
                  aria-expanded={launcherOpen}
                  aria-controls={launcherOpen ? "swarm-launcher-panel" : undefined}
                  onClick={() => {
                    const next = !launcherOpen;
                    setLauncherOpen(next);
                    if (next) {
                      restoreFocusRaf(() => objectiveInputRef.current, () => launcherToggleBtnRef.current);
                    }
                  }}
                  title="Show or hide new swarm launcher"
                >
                  <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>{launcherOpen ? "Hide launcher" : "New swarm"}</span>
                </button>
              )}
              <div style={{ flex: "1 1 min(calc(140px * var(--ui-zoom, 1)), 100%)", minWidth: 0, maxWidth: "min(calc(230px * var(--ui-zoom, 1)), 100%)" }}>
                <Dropdown
                  compact
                  ariaLabel="Select swarm session"
                  value={activeSession.id}
                  onChange={(id) => selectSwarmSession(id)}
                  options={swarmSessions.map((sw) => ({
                    value: sw.id,
                    label: sw.title,
                    sublabel: `${sw.lanes.length} lanes (${sw.providerId}/${sw.modelId})`,
                  }))}
                />
              </div>
              <button
                ref={deleteSwarmBtnRef}
                type="button"
                className="pill-btn danger"
                aria-label={`Delete swarm session ${activeSession.title}`}
                aria-expanded={confirmDeleteSwarm}
                aria-controls={confirmDeleteSwarm ? "swarm-delete-confirm" : undefined}
                title="Close and delete this Swarm session"
                onClick={() => setConfirmDeleteSwarm((v) => !v)}
              >
                <Trash2 size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Delete Swarm</span>
              </button>
            </div>
          )}
        </div>

        {/* Inline Two-Step Confirmation for Deleting Swarm Session */}
        {viewMode !== "dag" && confirmDeleteSwarm && activeSession && (
          <div
            id="swarm-delete-confirm"
            role="alert"
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                setConfirmDeleteSwarm(false);
                restoreFocusRaf(() => deleteSwarmBtnRef.current, () => lanesTabRef.current);
              }
            }}
            style={{
              padding: "6px 9px",
              borderRadius: 5,
              background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
              border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              flexWrap: "wrap",
              fontSize: "var(--fs-xs)",
            }}
          >
            <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
              Delete swarm <strong>{activeSession.title}</strong> ({activeSession.lanes.length} lanes &amp; synthesis)?
            </span>
            <div style={{ display: "inline-flex", gap: 5, flexWrap: "wrap", flexShrink: 0 }}>
              <button
                type="button"
                className="pill-btn"
                autoFocus
                onClick={() => {
                  setConfirmDeleteSwarm(false);
                  restoreFocusRaf(() => deleteSwarmBtnRef.current, () => lanesTabRef.current);
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="pill-btn danger"
                onClick={() => {
                  const isLast = swarmSessions.length <= 1;
                  const title = activeSession.title;
                  setConfirmDeleteSwarm(false);
                  deleteSwarmSession(activeSession.id);
                  announce(`Deleted swarm session ${title}`);
                  if (isLast) {
                    restoreFocusRaf(
                      () => objectiveInputRef.current ?? compareTabRef.current,
                      () => lanesTabRef.current
                    );
                  } else {
                    restoreFocusRaf(() => deleteSwarmBtnRef.current, () => lanesTabRef.current);
                  }
                }}
              >
                Delete Swarm
              </button>
            </div>
          </div>
        )}

        {/* Multi-Lane Swarm Launcher (Clean 2-row layout — spacious in both Harness & narrow IDE panes) */}
        {viewMode === "lanes" && (!activeSession || launcherOpen) && (
          <div
            id="swarm-launcher-panel"
            style={{ display: "flex", flexDirection: "column", gap: 6 }}
          >
            <input
              ref={objectiveInputRef}
              type="text"
              className="field-input"
              aria-label="Task objective for parallel Agent Swarm"
              placeholder="Give the swarm a task — spawns parallel lanes using your active provider & model…"
              value={objectiveInput}
              onChange={(e) => setObjectiveInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !isImeComposing(e)) {
                  e.preventDefault();
                  void handleLaunch();
                } else if (e.key === "Escape" && activeSession && launcherOpen) {
                  e.preventDefault();
                  e.stopPropagation();
                  setLauncherOpen(false);
                  restoreFocusRaf(() => launcherToggleBtnRef.current, () => lanesTabRef.current);
                }
              }}
              style={{ width: "100%", minWidth: 0 }}
            />
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <div style={{ minWidth: "calc(102px * var(--ui-zoom, 1))", flexShrink: 0 }}>
                <Dropdown
                  compact
                  ariaLabel="Number of parallel swarm lanes"
                  value={String(desiredLanes)}
                  onChange={(v) => setDesiredLanes(Math.max(2, Math.min(4, Number(v) || 3)))}
                  options={LANE_COUNT_OPTIONS}
                />
              </div>
              <div style={{ minWidth: "calc(118px * var(--ui-zoom, 1))", flexShrink: 0 }}>
                <Dropdown
                  compact
                  ariaLabel="Optional aggregate token budget ceiling for this swarm"
                  value={tokenBudget ? String(tokenBudget) : ""}
                  onChange={(v) => setTokenBudget(v ? Number(v) : null)}
                  options={TOKEN_BUDGET_OPTIONS}
                />
              </div>
              <button
                type="button"
                className={`pill-btn ${readOnlyLanes ? "gold-outline" : ""}`}
                aria-pressed={readOnlyLanes}
                title={
                  readOnlyLanes
                    ? "Read-Only Analysis Lanes (safe parallel reads, search, git diff/log, diagnostics)"
                    : "Policy-Guarded Workspace Tools (file edits & approvals enforced per lane)"
                }
                onClick={() => setReadOnlyLanes((v) => !v)}
                style={{ flexShrink: 0 }}
              >
                <Shield size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{readOnlyLanes ? "Read-Only" : "Write-Guarded"}</span>
              </button>
              <button
                type="button"
                className="pill-btn gold"
                disabled={launching || !objectiveInput.trim()}
                onClick={() => void handleLaunch()}
                style={{ flexShrink: 0, marginLeft: "auto" }}
              >
                <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{launching ? "Planning…" : "Spawn swarm"}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Mode Body: DAG Canvas, Side-by-Side Compare Lanes, OR Multi-Lane Swarm Harness */}
      {viewMode === "dag" ? (
        <div
          role="tabpanel"
          id="swarm-tabpanel-dag"
          aria-labelledby="swarm-tab-dag"
          style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", flexDirection: "column" }}
        >
          {renderDagCanvas(inspectLaneFromDag)}
        </div>
      ) : viewMode === "compare" ? (
        <div
          role="tabpanel"
          id="swarm-tabpanel-compare"
          aria-labelledby="swarm-tab-compare"
          style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", flexDirection: "column", overflow: "hidden" }}
        >
          {!activeSession || !stats || laneSnapshots.length === 0 || !effectiveCompareLeft || !effectiveCompareRight || !laneComparison ? (
            <div
              style={{
                flex: 1,
                minHeight: 0,
                overflowY: "auto",
                display: "flex",
                flexDirection: "column",
                padding: "20px 16px",
              }}
            >
              <div
                style={{
                  margin: "auto",
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  textAlign: "center",
                  gap: 10,
                  maxWidth: "min(100%, calc(420px * var(--ui-zoom, 1)))",
                  width: "100%",
                }}
              >
                <div
                  style={{
                    width: "calc(40px * var(--ui-zoom, 1))",
                    height: "calc(40px * var(--ui-zoom, 1))",
                    borderRadius: 10,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    background: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                >
                  <Columns2 size={18} aria-hidden="true" color="var(--accent-gold)" />
                </div>
                <div style={{ fontWeight: 700, fontSize: "var(--fs-md)", color: "var(--ink-primary)" }}>
                  Compare Swarm Lanes Side-by-Side
                </div>
                <div role="status" style={{ fontSize: "var(--fs-sm)", color: "var(--ink-secondary)", lineHeight: 1.5 }}>
                  Launch a multi-lane Agent Swarm to compare per-lane outputs, token &amp; cache efficiency, tool calls, and shared vs unique workspace files side-by-side.
                </div>
                <button
                  type="button"
                  className="pill-btn gold"
                  onClick={() => {
                    setViewMode("lanes");
                    restoreFocusRaf(() => objectiveInputRef.current, () => lanesTabRef.current);
                  }}
                >
                  <GitBranch size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Go to Swarm Lanes</span>
                </button>
              </div>
            </div>
          ) : (() => {
            const dropdownOpts = laneSnapshots.map((s) => ({
              value: s.threadId,
              label: s.label,
              sublabel: `${formatTokenCount(s.totalTokens)} tok · ${s.toolCallsTotal} tools · ${s.referencedFiles.length} files`,
              badge: s.isRunning ? "LIVE" : s.status === "error" ? "ERR" : undefined,
            }));
            const fmtSignedTok = (delta: number) =>
              delta === 0 ? "0" : `${delta > 0 ? "+" : "-"}${formatTokenCount(Math.abs(delta))}`;
            const fmtSignedInt = (delta: number, suffix = "") =>
              delta === 0 ? `0${suffix}` : `${delta > 0 ? "+" : ""}${delta}${suffix}`;
            const totalCompareFiles =
              laneComparison.sharedFiles.length +
              laneComparison.onlyLeftFiles.length +
              laneComparison.onlyRightFiles.length;
            const fileCap = showAllCompareFiles ? 64 : 6;
            const hasMoreFiles =
              laneComparison.sharedFiles.length > 6 ||
              laneComparison.onlyLeftFiles.length > 6 ||
              laneComparison.onlyRightFiles.length > 6;

            const renderCompareCard = (side: "left" | "right", snap: SwarmLaneSnapshot) => {
              const sideLetter = side === "left" ? "A" : "B";
              const sideColor = side === "left" ? "var(--accent-gold)" : "var(--agent-think)";
              const tone = laneStatusTone(snap.status, snap.isRunning);
              const reasoningOpen = compareReasoningOpen[side];

              return (
                <section
                  key={`${side}:${snap.threadId}`}
                  aria-label={`Lane ${sideLetter}: ${snap.label}`}
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    minWidth: 0,
                    borderRadius: 6,
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border-hairline)",
                    overflow: "hidden",
                  }}
                >
                  {/* Card Header */}
                  <div
                    style={{
                      padding: "7px 10px",
                      borderBottom: "1px solid var(--border-hairline)",
                      background: "var(--bg-elevated)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      flexWrap: "wrap",
                    }}
                  >
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: "1 1 min(calc(140px * var(--ui-zoom, 1)), 100%)" }}>
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          fontWeight: 700,
                          color: sideColor,
                          padding: "1px 5px",
                          borderRadius: 3,
                          background: "var(--bg-canvas)",
                          border: `1px solid color-mix(in srgb, ${sideColor} 48%, transparent)`,
                          flexShrink: 0,
                        }}
                      >
                        {sideLetter}
                      </span>
                      <span
                        title={snap.label}
                        style={{
                          fontSize: "var(--fs-xs)",
                          fontWeight: 600,
                          color: "var(--ink-primary)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                          minWidth: 0,
                        }}
                      >
                        {snap.label}
                      </span>
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          fontWeight: 700,
                          color: tone.color,
                          padding: "1px 5px",
                          borderRadius: 3,
                          background: "var(--bg-canvas)",
                          border: `1px solid color-mix(in srgb, ${tone.color} 42%, transparent)`,
                          flexShrink: 0,
                        }}
                      >
                        {tone.label}
                      </span>
                    </div>

                    <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                      <button
                        type="button"
                        className="code-action-btn bordered"
                        title={`Inspect ${snap.label} in Swarm Lanes`}
                        onClick={() => {
                          setSelectedThreadId(snap.threadId);
                          setInspectorCollapsed(false);
                          setViewMode("lanes");
                          announce(`Inspecting ${snap.label}`);
                          restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
                        }}
                      >
                        <LayoutGrid size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Inspect</span>
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`Open ${snap.label} in Agent Dock`}
                        title={`Open ${snap.label} in Agent Dock`}
                        onClick={() => openThreadInDock(snap.threadId)}
                      >
                        <ExternalLink size={11} aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  {/* Card Telemetry Sub-Bar */}
                  <div
                    style={{
                      padding: "6px 10px",
                      borderBottom: "1px solid var(--border-hairline)",
                      background: "var(--bg-void)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: "var(--fs-2xs)" }}>
                      <span
                        className="mono"
                        title={`${snap.provider}/${snap.modelId || "auto"} · effort: ${snap.reasoningEffort}`}
                        style={{
                          color: "var(--ink-secondary)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                          maxWidth: "100%",
                        }}
                      >
                        {snap.provider}/{snap.modelId || "auto"}
                      </span>
                      <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                        <strong style={{ color: "var(--ink-primary)" }}>{formatTokenCount(snap.totalTokens)}</strong> tok
                        {snap.cacheHitPct !== null ? ` · ${snap.cacheHitPct}% cache` : ""}
                      </span>
                      <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                        Tools <strong style={{ color: "var(--ink-primary)" }}>{snap.toolCallsTotal}</strong>
                        {snap.toolCallsError > 0 && (
                          <span style={{ color: "var(--sev-critical)", fontWeight: 600 }}> ({snap.toolCallsError} err)</span>
                        )}
                      </span>
                      {snap.avgTtftMs !== null && (
                        <span className="mono" style={{ color: "var(--ink-muted)" }}>
                          TTFT {Math.round(snap.avgTtftMs)}ms
                        </span>
                      )}
                      {snap.avgTokPerSec !== null && (
                        <span className="mono" style={{ color: "var(--ink-muted)" }}>
                          {snap.avgTokPerSec.toFixed(1)} tok/s
                        </span>
                      )}
                    </div>

                    {/* Context Meter + Tool Chips */}
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                        <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                          Ctx
                        </span>
                        <div
                          role="meter"
                          aria-label={`${snap.label} context usage`}
                          aria-valuemin={0}
                          aria-valuemax={100}
                          aria-valuenow={Math.min(100, Math.max(0, snap.contextPct))}
                          aria-valuetext={`${snap.contextPct}% context window used${
                            snap.contextLevel === "critical" ? " (critical)" : snap.contextLevel === "warn" ? " (high)" : ""
                          }`}
                          style={{
                            width: "calc(50px * var(--ui-zoom, 1))",
                            height: 5,
                            borderRadius: 3,
                            background: "var(--border-strong)",
                            overflow: "hidden",
                            flexShrink: 0,
                          }}
                        >
                          <div
                            style={{
                              width: `${Math.min(100, Math.max(0, snap.contextPct))}%`,
                              height: "100%",
                              background:
                                snap.contextLevel === "critical"
                                  ? "var(--sev-critical)"
                                  : snap.contextLevel === "warn"
                                    ? "var(--sev-medium)"
                                    : sideColor,
                            }}
                          />
                        </div>
                        <span
                          className="mono"
                          style={{
                            fontSize: "var(--fs-2xs)",
                            fontWeight: 600,
                            color:
                              snap.contextLevel === "critical"
                                ? "var(--sev-critical)"
                                : snap.contextLevel === "warn"
                                  ? "var(--sev-medium)"
                                  : "var(--ink-primary)",
                          }}
                        >
                          {snap.contextPct}%
                          {snap.contextLevel === "critical" ? " CRIT" : snap.contextLevel === "warn" ? " HIGH" : ""}
                        </span>
                        {snap.compactionCount > 0 && (
                          <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                            (×{snap.compactionCount} cmp)
                          </span>
                        )}
                      </div>

                      {snap.toolBreakdown.slice(0, 4).map((tb) => (
                        <span
                          key={tb.toolName}
                          className="mono"
                          style={{
                            fontSize: "var(--fs-2xs)",
                            padding: "1px 5px",
                            borderRadius: 3,
                            background: "var(--bg-elevated)",
                            border: "1px solid var(--border-hairline)",
                            color: tb.errors > 0 ? "var(--sev-critical)" : "var(--ink-secondary)",
                          }}
                        >
                          {tb.toolName} ×{tb.count}
                        </span>
                      ))}

                      {snap.latestReasoning && (
                        <button
                          type="button"
                          className={`code-action-btn bordered ${reasoningOpen ? "active" : ""}`}
                          aria-expanded={reasoningOpen}
                          aria-controls={reasoningOpen ? `compare-reasoning-${side}` : undefined}
                          onClick={() =>
                            setCompareReasoningOpen((prev) => ({ ...prev, [side]: !prev[side] }))
                          }
                          style={{ marginLeft: "auto" }}
                        >
                          {reasoningOpen ? (
                            <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                          ) : (
                            <ChevronRight size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                          )}
                          <span>Reasoning</span>
                        </button>
                      )}
                    </div>

                    {reasoningOpen && snap.latestReasoning && (
                      <pre
                        id={`compare-reasoning-${side}`}
                        role="region"
                        tabIndex={0}
                        aria-label={`${snap.label} reasoning trace`}
                        className="mono"
                        style={{
                          margin: "2px 0 0",
                          padding: "6px 8px",
                          borderRadius: 4,
                          background: "var(--bg-canvas)",
                          border: "1px solid var(--border-hairline)",
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-secondary)",
                          maxHeight: "calc(140px * var(--ui-zoom, 1))",
                          overflowY: "auto",
                          whiteSpace: "pre-wrap",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {snap.latestReasoning}
                      </pre>
                    )}
                  </div>

                  {/* Card Output Body */}
                  <div
                    role="region"
                    tabIndex={0}
                    aria-label={`${snap.label} output`}
                    style={{
                      flex: 1,
                      minWidth: 0,
                      minHeight: "calc(140px * var(--ui-zoom, 1))",
                      maxHeight: "calc(460px * var(--ui-zoom, 1))",
                      overflowY: "auto",
                      padding: "10px 12px",
                      display: "flex",
                      flexDirection: "column",
                      gap: 8,
                    }}
                  >
                    {snap.lastError && (
                      <div
                        role="alert"
                        className="mono"
                        style={{
                          padding: "6px 8px",
                          borderRadius: 4,
                          fontSize: "var(--fs-xs)",
                          color: "var(--sev-critical)",
                          background: "color-mix(in srgb, var(--sev-critical) 10%, var(--bg-elevated))",
                          border: "1px solid color-mix(in srgb, var(--sev-critical) 38%, transparent)",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {snap.lastError}
                      </div>
                    )}
                    {snap.latestOutput ? (
                      <RichMarkdown
                        content={snap.latestOutput}
                        onOpenFileRef={handleOpenFileRef}
                      />
                    ) : (
                      <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", fontStyle: "italic" }}>
                        {snap.isRunning
                          ? "Lane is actively streaming — output will appear here live…"
                          : "No assistant output recorded yet for this lane."}
                      </div>
                    )}
                  </div>
                </section>
              );
            };

            return (
              <>
                {/* Selector & Action Bar */}
                <div
                  style={{
                    padding: "6px 10px",
                    maxHeight: "30%",
                    overflowY: "auto",
                    borderBottom: "1px solid var(--border-hairline)",
                    background: "var(--bg-void)",
                    display: "flex",
                    alignItems: "center",
                    gap: 6,
                    flexWrap: "wrap",
                    flexShrink: 0,
                  }}
                >
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 5, flex: "1 1 min(calc(260px * var(--ui-zoom, 1)), 100%)", minWidth: 0, flexWrap: "wrap" }}>
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 700, color: "var(--accent-gold)", flexShrink: 0 }}>
                      A
                    </span>
                    <div style={{ flex: "1 1 min(calc(120px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}>
                      <Dropdown
                        compact
                        ariaLabel="Select Lane A for comparison"
                        value={effectiveCompareLeft.threadId}
                        onChange={(v) => setCompareSelection((cur) => ({ ...cur, leftId: v }))}
                        options={dropdownOpts}
                      />
                    </div>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Swap Lane A and Lane B"
                      title="Swap Lane A ↔ Lane B"
                      disabled={laneSnapshots.length < 2}
                      onClick={() => {
                        const prevL = effectiveCompareLeft.threadId;
                        const prevR = effectiveCompareRight.threadId;
                        setCompareSelection({ leftId: prevR, rightId: prevL });
                        announce("Swapped Lane A and Lane B");
                      }}
                    >
                      <ArrowLeftRight size={11} aria-hidden="true" />
                    </button>
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 700, color: "var(--agent-think)", flexShrink: 0 }}>
                      B
                    </span>
                    <div style={{ flex: "1 1 min(calc(120px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}>
                      <Dropdown
                        compact
                        ariaLabel="Select Lane B for comparison"
                        value={effectiveCompareRight.threadId}
                        onChange={(v) => setCompareSelection((cur) => ({ ...cur, rightId: v }))}
                        options={dropdownOpts}
                      />
                    </div>
                  </div>

                  <div className="scroll-strip" style={{ display: "inline-flex", alignItems: "center", gap: 5, maxWidth: "100%", flexShrink: 0 }}>
                    <button
                      type="button"
                      className="pill-btn gold-outline"
                      title="Open Lane A vs Lane B outputs in side-by-side Diff Editor"
                      onClick={() => {
                        const tabTitle = `Swarm: ${effectiveCompareLeft.shortLabel.slice(0, 18)} ↔ ${effectiveCompareRight.shortLabel.slice(0, 18)}`;
                        const safeL = effectiveCompareLeft.threadId.replace(/[^a-zA-Z0-9_-]/g, "_");
                        const safeR = effectiveCompareRight.threadId.replace(/[^a-zA-Z0-9_-]/g, "_");
                        const virtualPath = `swarm-compare-${safeL}-${safeR}.md`;
                        openDiffTab(
                          tabTitle,
                          virtualPath,
                          buildSwarmDiffDocument(effectiveCompareLeft),
                          buildSwarmDiffDocument(effectiveCompareRight)
                        );
                        pushToast("info", `Opened diff: ${effectiveCompareLeft.shortLabel} ↔ ${effectiveCompareRight.shortLabel}`);
                        announce(`Opened diff comparing ${effectiveCompareLeft.label} and ${effectiveCompareRight.label}`);
                      }}
                    >
                      <FileDiff size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Compare Diff</span>
                    </button>
                    <button
                      type="button"
                      className="pill-btn"
                      title="Copy Markdown comparison table, file overlap, and lane outputs"
                      onClick={() => {
                        const md = renderSwarmComparisonMarkdown(activeSession.title, laneComparison);
                        void copyTextToClipboard(md).then((ok) => {
                          if (!mountedRef.current) return;
                          if (ok) {
                            pushToast("success", "Copied Swarm lane comparison as Markdown");
                            announce("Copied swarm lane comparison as Markdown");
                          } else {
                            pushToast("error", "Failed to copy Swarm comparison to clipboard");
                          }
                        });
                      }}
                    >
                      <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Copy Compare MD</span>
                    </button>
                  </div>
                </div>

                {/* Scrollable Compare Body */}
                <div
                  style={{
                    flex: 1,
                    minHeight: 0,
                    overflowY: "auto",
                    padding: "8px 10px 14px",
                    display: "flex",
                    flexDirection: "column",
                    gap: 8,
                  }}
                >
                  {laneComparison.sameLane && laneSnapshots.length > 1 && (
                    <div
                      role="status"
                      style={{
                        padding: "5px 9px",
                        borderRadius: 5,
                        background: "var(--bg-elevated)",
                        border: "1px solid var(--border-hairline)",
                        fontSize: "var(--fs-xs)",
                        color: "var(--ink-secondary)",
                      }}
                    >
                      Lane A and Lane B are set to the same thread. Pick another lane or Coordinator Synthesis above to inspect deltas.
                    </div>
                  )}

                  {/* Telemetry Delta Summary Card */}
                  <div
                    style={{
                      padding: "7px 10px",
                      borderRadius: 6,
                      background: "var(--bg-surface)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 6,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap", fontSize: "var(--fs-xs)" }}>
                      <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                        Tokens:{" "}
                        <strong style={{ color: "var(--ink-primary)" }}>
                          {formatTokenCount(effectiveCompareLeft.totalTokens)} vs {formatTokenCount(effectiveCompareRight.totalTokens)}
                        </strong>{" "}
                        <span style={{ color: laneComparison.tokenDelta === 0 ? "var(--ink-muted)" : "var(--accent-gold)" }}>
                          ({fmtSignedTok(laneComparison.tokenDelta)})
                        </span>
                      </span>
                      <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                        Cache:{" "}
                        <strong style={{ color: "var(--ink-primary)" }}>
                          {effectiveCompareLeft.cacheHitPct !== null ? `${effectiveCompareLeft.cacheHitPct}%` : "—"} vs{" "}
                          {effectiveCompareRight.cacheHitPct !== null ? `${effectiveCompareRight.cacheHitPct}%` : "—"}
                        </strong>
                      </span>
                      <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                        Tools:{" "}
                        <strong style={{ color: "var(--ink-primary)" }}>
                          {effectiveCompareLeft.toolCallsTotal} vs {effectiveCompareRight.toolCallsTotal}
                        </strong>{" "}
                        <span style={{ color: "var(--ink-muted)" }}>({fmtSignedInt(laneComparison.toolDelta)})</span>
                      </span>
                      <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                        Ctx:{" "}
                        <strong style={{ color: "var(--ink-primary)" }}>
                          {effectiveCompareLeft.contextPct}% vs {effectiveCompareRight.contextPct}%
                        </strong>{" "}
                        <span style={{ color: "var(--ink-muted)" }}>({fmtSignedInt(laneComparison.contextPctDelta, "%")})</span>
                      </span>
                      {laneComparison.ttftDeltaMs !== null && (
                        <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                          TTFT Δ: <strong style={{ color: "var(--ink-primary)" }}>{fmtSignedInt(laneComparison.ttftDeltaMs, "ms")}</strong>
                        </span>
                      )}
                      <span className="mono" style={{ color: "var(--ink-secondary)" }}>
                        Files:{" "}
                        <strong style={{ color: "var(--ink-primary)" }}>
                          {laneComparison.sharedFiles.length} shared
                        </strong>
                        {" · "}
                        {laneComparison.onlyLeftFiles.length} only A · {laneComparison.onlyRightFiles.length} only B
                        {laneComparison.overlapPct !== null ? ` (${laneComparison.overlapPct}% overlap)` : ""}
                      </span>
                    </div>

                    {/* Clickable Workspace-Confined File Overlap Chips */}
                    {totalCompareFiles > 0 && (
                      <div
                        id="compare-files-overlap"
                        style={{ display: "flex", flexDirection: "column", gap: 4, paddingTop: 4, borderTop: "1px solid var(--border-hairline)" }}
                      >
                        {laneComparison.sharedFiles.length > 0 && (
                          <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--sev-ok)", flexShrink: 0 }}>
                              Shared ({laneComparison.sharedFiles.length})
                            </span>
                            {laneComparison.sharedFiles.slice(0, fileCap).map((fp) => (
                              <button
                                key={`shared:${fp}`}
                                type="button"
                                className="chat-file-link"
                                title={`Open ${fp} in editor`}
                                onClick={() => void openWorkspaceFileRef(fp)}
                              >
                                <FileCode size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>{fp}</span>
                              </button>
                            ))}
                          </div>
                        )}
                        {laneComparison.onlyLeftFiles.length > 0 && (
                          <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--accent-gold)", flexShrink: 0 }}>
                              Only A ({laneComparison.onlyLeftFiles.length})
                            </span>
                            {laneComparison.onlyLeftFiles.slice(0, fileCap).map((fp) => (
                              <button
                                key={`left:${fp}`}
                                type="button"
                                className="chat-file-link"
                                title={`Open ${fp} in editor`}
                                onClick={() => void openWorkspaceFileRef(fp)}
                              >
                                <FileCode size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>{fp}</span>
                              </button>
                            ))}
                          </div>
                        )}
                        {laneComparison.onlyRightFiles.length > 0 && (
                          <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--agent-think)", flexShrink: 0 }}>
                              Only B ({laneComparison.onlyRightFiles.length})
                            </span>
                            {laneComparison.onlyRightFiles.slice(0, fileCap).map((fp) => (
                              <button
                                key={`right:${fp}`}
                                type="button"
                                className="chat-file-link"
                                title={`Open ${fp} in editor`}
                                onClick={() => void openWorkspaceFileRef(fp)}
                              >
                                <FileCode size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>{fp}</span>
                              </button>
                            ))}
                          </div>
                        )}
                        {hasMoreFiles && (
                          <div>
                            <button
                              type="button"
                              className="code-action-btn bordered"
                              aria-expanded={showAllCompareFiles}
                              aria-controls="compare-files-overlap"
                              onClick={() => setShowAllCompareFiles((v) => !v)}
                            >
                              {showAllCompareFiles ? "Show fewer files" : `Show all ${totalCompareFiles} files`}
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Responsive Side-by-Side Comparison Grid */}
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(260px * var(--ui-zoom, 1)), 100%), 1fr))",
                      gap: 10,
                      alignItems: "stretch",
                    }}
                  >
                    {renderCompareCard("left", effectiveCompareLeft)}
                    {renderCompareCard("right", effectiveCompareRight)}
                  </div>
                </div>
              </>
            );
          })()}
        </div>
      ) : !activeSession || !stats ? (
        /* Empty Swarm State Hero */
        <div
          ref={lanesPaneRef}
          role="tabpanel"
          id="swarm-tabpanel-lanes"
          aria-labelledby="swarm-tab-lanes"
          style={{
            flex: 1,
            minHeight: 0,
            overflowY: "auto",
            display: "flex",
            flexDirection: "column",
            padding: "20px 16px",
          }}
        >
          <div
            style={{
              margin: "auto",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              textAlign: "center",
              gap: 12,
              width: "100%",
              maxWidth: "min(100%, calc(460px * var(--ui-zoom, 1)))",
            }}
          >
            <div
              style={{
                width: "calc(44px * var(--ui-zoom, 1))",
                height: "calc(44px * var(--ui-zoom, 1))",
                borderRadius: 10,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                background: "var(--bg-elevated)",
                border: "1px solid var(--border-strong)",
              }}
            >
              <GitBranch size={20} aria-hidden="true" color="var(--accent-gold)" />
            </div>
            <div style={{ maxWidth: "min(100%, calc(460px * var(--ui-zoom, 1)))" }}>
              <div style={{ fontWeight: 700, fontSize: "var(--fs-md)", color: "var(--ink-primary)" }}>
                Multi-Lane Agent Swarm Harness
              </div>
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-secondary)", marginTop: 5, lineHeight: 1.55 }}>
                Give one task above and your active provider (<code className="inline-code">{activeModelLabel}</code>) plans{" "}
                <strong style={{ color: "var(--ink-primary)" }}>2–4 parallel lanes</strong>. View live output &amp; tool calls inside any lane, track exact per-lane context usage &amp; compactions, pause or resume individual lanes with full history, and synthesize all lanes safely within context limits.
              </div>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 6, width: "100%", maxWidth: "min(100%, calc(460px * var(--ui-zoom, 1)))" }}>
              {SWARM_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  className="ide-card-btn"
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: 8,
                    padding: "8px 10px",
                    fontFamily: "var(--font-ui)",
                    textAlign: "left",
                  }}
                  onClick={() => {
                    setObjectiveInput(preset.objective);
                    setDesiredLanes(preset.lanes);
                    setReadOnlyLanes(preset.readOnly);
                    restoreFocusRaf(() => objectiveInputRef.current, () => lanesTabRef.current);
                  }}
                >
                  <Layers size={12} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0, marginTop: 2 }} />
                  <span style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
                    <span style={{ fontSize: "var(--fs-xs)", fontWeight: 600, color: "var(--ink-primary)", lineHeight: 1.3 }}>
                      {preset.label} ({preset.lanes}L)
                    </span>
                    <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", lineHeight: 1.4, overflowWrap: "anywhere" }}>
                      {preset.objective}
                    </span>
                  </span>
                </button>
              ))}
            </div>
            {workspaceRoot && (
              <div
                style={{
                  width: "100%",
                  maxWidth: "min(100%, calc(460px * var(--ui-zoom, 1)))",
                  padding: "8px 10px",
                  borderRadius: 6,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="pill-btn"
                    aria-expanded={blackboardOpen}
                    onClick={() => setBlackboardOpen((v) => !v)}
                    style={{ fontSize: "var(--fs-2xs)" }}
                  >
                    {blackboardOpen ? <ChevronDown size={10} aria-hidden="true" /> : <ChevronRight size={10} aria-hidden="true" />}
                    <span>Shared Workspace Blackboard ({blackboardEntries.length})</span>
                  </button>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flex: 1, minWidth: 160, justifyContent: "flex-end" }}>
                    <input
                      type="text"
                      className="field-input"
                      value={broadcastDraft}
                      onChange={(e) => setBroadcastDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !isImeComposing(e) && broadcastDraft.trim()) {
                          e.preventDefault();
                          const msg = broadcastDraft.trim();
                          setBroadcastDraft("");
                          void postBlackboardNote({
                            topic: "handoff",
                            title: msg.slice(0, 80),
                            content: msg,
                            authorLabel: "Operator",
                            authorThreadId: "operator",
                            deliverLive: true,
                          });
                        }
                      }}
                      placeholder="Broadcast note to workspace streams…"
                      aria-label="Broadcast note to shared workspace blackboard"
                      style={{ flex: 1, minWidth: 120, height: "calc(24px * var(--ui-zoom, 1))", fontSize: "var(--fs-2xs)" }}
                    />
                    <button
                      type="button"
                      className="code-action-btn gold"
                      disabled={!broadcastDraft.trim()}
                      onClick={() => {
                        const msg = broadcastDraft.trim();
                        if (!msg) return;
                        setBroadcastDraft("");
                        void postBlackboardNote({
                          topic: "handoff",
                          title: msg.slice(0, 80),
                          content: msg,
                          authorLabel: "Operator",
                          authorThreadId: "operator",
                          deliverLive: true,
                        });
                      }}
                    >
                      Post
                    </button>
                  </div>
                </div>
                {blackboardOpen && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 4, maxHeight: "calc(180px * var(--ui-zoom, 1))", overflowY: "auto" }}>
                    {blackboardEntries.length === 0 ? (
                      <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        No shared cross-stream notes yet.
                      </div>
                    ) : (
                      [...blackboardEntries]
                        .reverse()
                        .slice(0, showAllBlackboard ? undefined : 20)
                        .map((entry) => {
                          const authorThread = entry.authorThreadId
                            ? threads.find((th) => th.id === entry.authorThreadId)
                            : undefined;
                          const targetThread = entry.targetThreadId
                            ? threads.find((th) => th.id === entry.targetThreadId)
                            : undefined;
                          return (
                            <div
                              key={entry.id}
                              style={{
                                padding: "5px 7px",
                                borderRadius: 4,
                                background: "var(--bg-void)",
                                border: "1px solid var(--border-hairline)",
                                display: "flex",
                                flexDirection: "column",
                                gap: 3,
                              }}
                            >
                              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--ink-primary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: 1, minWidth: 0 }}>
                                  [{entry.topic.toUpperCase()}] {entry.title}
                                  <span style={{ color: "var(--ink-muted)", fontWeight: 400 }}>
                                    {" "}· {entry.authorLabel}
                                    {targetThread ? ` → ${targetThread.title}` : ""}
                                  </span>
                                </span>
                                <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                                  {authorThread && (
                                    <button
                                      type="button"
                                      className="code-action-btn"
                                      onClick={() => openThreadInDock(authorThread.id)}
                                    >
                                      From
                                    </button>
                                  )}
                                  {targetThread && (
                                    <button
                                      type="button"
                                      className="code-action-btn"
                                      onClick={() => openThreadInDock(targetThread.id)}
                                    >
                                      To
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    aria-label={`Delete blackboard entry ${entry.title}`}
                                    onClick={() => void deleteBlackboardEntry(entry.id)}
                                    style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))" }}
                                  >
                                    <Trash2 size={10} aria-hidden="true" />
                                  </button>
                                </div>
                              </div>
                              <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                                {entry.content.slice(0, 260)}{entry.content.length > 260 ? "…" : ""}
                              </div>
                            </div>
                          );
                        })
                    )}
                    {blackboardEntries.length > 20 && (
                      <button
                        type="button"
                        className="code-action-btn"
                        style={{ alignSelf: "flex-start" }}
                        onClick={() => setShowAllBlackboard((v) => !v)}
                      >
                        {showAllBlackboard ? "Show recent 20" : `Show all (${blackboardEntries.length})`}
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div
          ref={lanesPaneRef}
          role="tabpanel"
          id="swarm-tabpanel-lanes"
          aria-labelledby="swarm-tab-lanes"
          style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", flexDirection: "column", overflow: "hidden" }}
        >
          {/* Aggregate Swarm Harness Context & Usage Bar */}
          <div
            style={{
              padding: "6px 10px",
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-void)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 8,
              flexShrink: 0,
              maxHeight: "32%",
              overflowY: "auto",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
              {sessionTone && (
                <span
                  className="mono"
                  style={{
                    fontSize: "var(--fs-2xs)",
                    fontWeight: 700,
                    color: sessionTone.color,
                    padding: "1px 6px",
                    borderRadius: 3,
                    background: "var(--bg-elevated)",
                    border: `1px solid color-mix(in srgb, ${sessionTone.color} 45%, transparent)`,
                    flexShrink: 0,
                  }}
                >
                  {sessionTone.label}
                </span>
              )}
              <span className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-primary)", fontWeight: 600 }}>
                {stats.runningLanes > 0
                  ? `${stats.runningLanes}/${stats.totalLanes} lanes active`
                  : `${stats.completedLanes}/${stats.totalLanes} lanes done`}
              </span>
              <span className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)" }}>
                Tokens: <strong style={{ color: "var(--ink-primary)" }}>{formatTokenCount(stats.totalTokens)}</strong>
                {stats.totalCachedTokens > 0 &&
                  ` (${formatTokenCount(stats.totalCachedTokens)} cached${
                    stats.totalPromptTokens > 0
                      ? ` · ${Math.min(100, Math.round((stats.totalCachedTokens / stats.totalPromptTokens) * 100))}% hit`
                      : ""
                  })`}
              </span>
              <span className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)" }}>
                Tools: <strong style={{ color: "var(--ink-primary)" }}>{stats.totalToolCalls}</strong>
                {stats.totalCompactions > 0 && ` · Compacted ×${stats.totalCompactions}`}
              </span>
              {activeSession.budgetExceeded && activeSession.tokenBudget && (
                <span
                  role="status"
                  className="sev-badge sev-critical"
                  title="Aggregate swarm token ceiling reached — lanes paused automatically"
                  style={{ flexShrink: 0 }}
                >
                  BUDGET PAUSED ({formatTokenCount(activeSession.tokenBudget)})
                </span>
              )}
              <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "nowrap", flexShrink: 0 }}>
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", whiteSpace: "nowrap" }}>
                  Budget
                </span>
                <div style={{ minWidth: "calc(114px * var(--ui-zoom, 1))", flexShrink: 0 }}>
                  <Dropdown
                    compact
                    ariaLabel="Active swarm token budget ceiling"
                    value={activeSession.tokenBudget ? String(activeSession.tokenBudget) : ""}
                    onChange={(v) => setSwarmTokenBudget(activeSession.id, v ? Number(v) : null)}
                    options={
                      activeSession.tokenBudget &&
                      !TOKEN_BUDGET_OPTIONS.some((o) => o.value === String(activeSession.tokenBudget))
                        ? [
                            ...TOKEN_BUDGET_OPTIONS,
                            {
                              value: String(activeSession.tokenBudget),
                              label: `${formatTokenCount(activeSession.tokenBudget)} tok`,
                            },
                          ]
                        : TOKEN_BUDGET_OPTIONS
                    }
                  />
                </div>
                    {activeSession.tokenBudget && activeSession.tokenBudget > 0 && (
                  <span
                    className="mono"
                    style={{
                      fontSize: "var(--fs-2xs)",
                      whiteSpace: "nowrap",
                      flexShrink: 0,
                      color: activeSession.budgetExceeded
                        ? "var(--sev-critical)"
                        : stats.totalTokens >= activeSession.tokenBudget * 0.8
                          ? "var(--sev-medium)"
                          : "var(--ink-muted)",
                    }}
                  >
                    {Math.min(100, Math.round((stats.totalTokens / activeSession.tokenBudget) * 100))}%
                  </span>
                )}
              </div>
              <div style={{ minWidth: "calc(108px * var(--ui-zoom, 1))", flexShrink: 0 }}>
                <Dropdown
                  compact
                  ariaLabel="Swarm permission mode"
                  value={
                    threads.find((t) => t.id === activeSession.coordinatorThreadId)?.config.policy ??
                    "full-auto-lab"
                  }
                  onChange={(policy) => {
                    const targetIds = new Set<string>([
                      activeSession.coordinatorThreadId,
                      ...activeSession.lanes.map((l) => l.threadId),
                    ]);
                    for (const tid of targetIds) {
                      updateThreadAgentConfig(tid, {
                        policy,
                        ...(policy === "full-auto-lab" ? { maxToolRounds: 0 } : {}),
                      });
                    }
                    pushToast("info", `Updated permission mode to ${policy} for this swarm`);
                  }}
                  options={[
                    { value: "full-auto-lab", label: "Full Auto" },
                    { value: "auto-in-scope", label: "Semi-Auto" },
                    { value: "ask", label: "Always Ask" },
                  ]}
                />
              </div>
              <div
                style={{ display: "inline-flex", alignItems: "center", gap: 5 }}
                title={
                  stats.peakContextLaneTitle
                    ? `Peak lane context usage: ${stats.peakContextPct}% (${stats.peakContextLaneTitle})`
                    : "Peak lane context usage"
                }
              >
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                  Peak Ctx
                </span>
                <div
                  role="meter"
                  aria-label="Peak lane context window usage"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={stats.peakContextPct}
                  aria-valuetext={`${stats.peakContextPct}% peak context usage`}
                  style={{
                    width: "calc(56px * var(--ui-zoom, 1))",
                    height: 5,
                    borderRadius: 3,
                    background: "var(--border-strong)",
                    overflow: "hidden",
                    flexShrink: 0,
                  }}
                >
                  <div
                    style={{
                      width: `${Math.min(100, stats.peakContextPct)}%`,
                      height: "100%",
                      background:
                        stats.peakHealthLevel === "critical"
                          ? "var(--sev-critical)"
                          : stats.peakHealthLevel === "warn"
                            ? "var(--sev-medium)"
                            : "var(--accent-gold)",
                    }}
                  />
                </div>
                <span
                  className="mono"
                  style={{
                    fontSize: "var(--fs-2xs)",
                    fontWeight: 600,
                    color:
                      stats.peakHealthLevel === "critical"
                        ? "var(--sev-critical)"
                        : stats.peakHealthLevel === "warn"
                          ? "var(--sev-medium)"
                          : "var(--ink-primary)",
                  }}
                >
                  {stats.peakContextPct}%
                  {stats.peakHealthLevel === "critical" ? " CRIT" : stats.peakHealthLevel === "warn" ? " HIGH" : ""}
                </span>
              </div>
            </div>

            <div style={{ display: "inline-flex", alignItems: "center", gap: 5, flexWrap: "wrap", maxWidth: "100%", flexShrink: 0 }}>
              <button
                ref={addLaneBtnRef}
                type="button"
                className={`pill-btn ${addingLane ? "gold-outline" : ""}`}
                aria-expanded={addingLane}
                aria-controls={addingLane ? "swarm-add-lane-form" : undefined}
                disabled={
                  activeSession.status === "planning" ||
                  activeSession.status === "synthesizing" ||
                  activeSession.lanes.length >= 12
                }
                onClick={() => {
                  const next = !addingLane;
                  setAddingLane(next);
                  setNewLaneReadOnly(activeSession.readOnlyLanes);
                  if (next) restoreFocusRaf(() => newLaneTitleRef.current, () => addLaneBtnRef.current);
                }}
                title={
                  activeSession.status === "planning" || activeSession.status === "synthesizing"
                    ? `Wait for swarm ${activeSession.status} to finish before adding a lane`
                    : activeSession.lanes.length >= 12
                      ? "Swarm reached maximum 12 lanes"
                      : "Spawn an additional parallel worker lane inside this swarm"
                }
              >
                <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Add Lane</span>
              </button>
              {pausedOrErrorCount > 0 && (
                <button
                  type="button"
                  className="pill-btn gold-outline"
                  onClick={() => {
                    resumePausedSwarmLanes(activeSession.id);
                    restoreFocusRaf(() => addLaneBtnRef.current, () => lanesTabRef.current);
                  }}
                  title="Resume all paused or errored lanes in this swarm"
                >
                  <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Resume ({pausedOrErrorCount})</span>
                </button>
              )}
              {(() => {
                const isTelemetryChartVisible =
                  showTelemetryChart &&
                  !(activeSession.status === "planning" && activeSession.lanes.length === 0) &&
                  stats.perLane.length > 0;
                return (
                  <button
                    type="button"
                    className={`pill-btn ${isTelemetryChartVisible ? "gold-outline" : ""}`}
                    disabled={stats.perLane.length === 0}
                    aria-expanded={isTelemetryChartVisible}
                    aria-controls={isTelemetryChartVisible ? "swarm-telemetry-chart" : undefined}
                    onClick={() => setShowTelemetryChart((v) => !v)}
                    title={
                      stats.perLane.length === 0
                        ? "Per-lane telemetry chart appears once lanes are spawned"
                        : "Toggle per-lane token, cache, and context telemetry chart"
                    }
                  >
                    <BarChart3 size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>Chart</span>
                  </button>
                );
              })()}
              <button
                type="button"
                className="pill-btn"
                onClick={() => {
                  const md = exportSwarmToMarkdown(activeSession, threads, stats);
                  void copyTextToClipboard(md).then((ok) => {
                    if (!mountedRef.current) return;
                    if (ok) {
                      pushToast("success", "Copied Swarm report as Markdown");
                      announce("Copied swarm report as Markdown");
                    } else {
                      pushToast("error", "Failed to copy Swarm report to clipboard");
                    }
                  });
                }}
                title="Copy full multi-lane Swarm report as Markdown"
              >
                <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Copy MD</span>
              </button>
              <button
                ref={saveMdBtnRef}
                type="button"
                className="pill-btn"
                disabled={exportingSwarm !== null}
                onClick={() => void handleExportSwarmFile("md")}
                title="Save full multi-lane Swarm report as a Markdown (.md) file"
              >
                <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{exportingSwarm === "md" ? "Saving…" : "Save MD"}</span>
              </button>
              <button
                ref={saveJsonBtnRef}
                type="button"
                className="pill-btn"
                disabled={exportingSwarm !== null}
                onClick={() => void handleExportSwarmFile("json")}
                title="Save structured multi-lane Swarm telemetry & transcripts as JSON"
              >
                <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{exportingSwarm === "json" ? "Saving…" : "Save JSON"}</span>
              </button>
              <button
                type="button"
                className="pill-btn gold-outline"
                disabled={activeSession.lanes.length === 0 || stats.coordinatorRunning}
                onClick={() => {
                  setSelectedThreadId(activeSession.coordinatorThreadId);
                  setInspectorCollapsed(false);
                  synthesizeSwarm(activeSession.id);
                  restoreFocusRaf(
                    () => inspectorStopBtnRef.current,
                    () => inspectorOpenDockBtnRef.current ?? lanesTabRef.current,
                    true
                  );
                }}
                title="Merge all lane outputs into a context-budgeted synthesis report"
              >
                <Layers size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{stats.coordinatorRunning ? "Synthesizing…" : "Synthesize"}</span>
              </button>
              {isAnyLaneActive && (
                <button
                  type="button"
                  className="pill-btn danger"
                  title="Immediately stop all running swarm lanes, planner, and synthesis (lanes stay saved & resumable)"
                  onClick={() => {
                    stopSwarm(activeSession.id);
                    restoreFocusRaf(() => addLaneBtnRef.current, () => lanesTabRef.current);
                  }}
                >
                  <Square size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Stop All</span>
                </button>
              )}
            </div>
          </div>

          {/* Inline Dynamic + Add Lane Form */}
          {addingLane && (
            <div
              id="swarm-add-lane-form"
              role="region"
              aria-label="Add new swarm lane"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  setAddingLane(false);
                  restoreFocusRaf(() => addLaneBtnRef.current, () => objectiveInputRef.current ?? lanesTabRef.current);
                }
              }}
              style={{
                padding: "7px 10px",
                maxHeight: "26%",
                overflowY: "auto",
                borderBottom: "1px solid var(--border-hairline)",
                background: "var(--bg-surface)",
                display: "flex",
                alignItems: "center",
                gap: 6,
                flexWrap: "wrap",
                flexShrink: 0,
              }}
            >
              <input
                ref={newLaneTitleRef}
                type="text"
                className="field-input"
                aria-label="New lane title"
                placeholder="Lane title (e.g. Auth Middleware Audit)…"
                value={newLaneTitle}
                onChange={(e) => setNewLaneTitle(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.preventDefault();
                    if (!newLaneInstruction.trim()) {
                      newLaneInstrRef.current?.focus();
                    } else {
                      handleAddLaneSubmit();
                    }
                  }
                }}
                style={{ flex: "1 1 min(calc(150px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}
              />
              <input
                ref={newLaneInstrRef}
                type="text"
                className="field-input"
                aria-label="New lane instruction"
                placeholder="Concrete task instruction for this worker lane…"
                value={newLaneInstruction}
                onChange={(e) => setNewLaneInstruction(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.preventDefault();
                    handleAddLaneSubmit();
                  }
                }}
                style={{ flex: "2 1 min(calc(220px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}
              />
              <button
                type="button"
                className={`pill-btn ${newLaneReadOnly ? "gold-outline" : ""}`}
                aria-pressed={newLaneReadOnly}
                onClick={() => setNewLaneReadOnly((v) => !v)}
                style={{ flexShrink: 0 }}
              >
                <Shield size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{newLaneReadOnly ? "Read-Only" : "Write-Guarded"}</span>
              </button>
              <button
                type="button"
                className="pill-btn gold"
                disabled={!newLaneTitle.trim() || !newLaneInstruction.trim()}
                onClick={handleAddLaneSubmit}
                style={{ flexShrink: 0 }}
              >
                <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Launch Lane</span>
              </button>
              <button
                type="button"
                className="icon-btn"
                aria-label="Cancel adding lane"
                title="Cancel"
                onClick={() => {
                  setAddingLane(false);
                  restoreFocusRaf(() => addLaneBtnRef.current, () => objectiveInputRef.current ?? lanesTabRef.current);
                }}
              >
                <X size={11} aria-hidden="true" />
              </button>
            </div>
          )}

          {/* Scrollable Lane Cards Grid */}
          <div
            style={{
              flex: 1,
              minHeight: 72,
              overflowY: "auto",
              padding: 10,
              background: "var(--bg-canvas)",
            }}
          >
            {activeSession.status === "planning" && activeSession.lanes.length === 0 ? (
              <div
                role="status"
                aria-live="polite"
                style={{
                  padding: 18,
                  borderRadius: 6,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                }}
              >
                <RefreshCw size={15} aria-hidden="true" className="spin" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 600, fontSize: "var(--fs-sm)", color: "var(--ink-primary)" }}>
                    Planning {activeSession.laneCountRequested} parallel lanes with {activeSession.providerId}/{activeSession.modelId}…
                  </div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", marginTop: 2, overflowWrap: "anywhere" }}>
                    Objective: {activeSession.objective}
                  </div>
                </div>
              </div>
            ) : activeSession.lanes.length === 0 ? (
              <div
                role="status"
                style={{
                  padding: 18,
                  borderRadius: 6,
                  background: "var(--bg-surface)",
                  border: "1px solid color-mix(in srgb, var(--sev-high) 40%, var(--border-hairline))",
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                <div style={{ fontWeight: 600, fontSize: "var(--fs-sm)", color: "var(--ink-primary)" }}>
                  Swarm planning did not produce lanes ({activeSession.status.toUpperCase()})
                </div>
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", overflowWrap: "anywhere" }}>
                  Objective: {activeSession.objective}
                </div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="pill-btn gold"
                    onClick={() => void retrySwarmPlanning(activeSession.id)}
                  >
                    <RefreshCw size={11} aria-hidden="true" />
                    <span>Retry Planning</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => setAddingLane(true)}
                  >
                    <Plus size={11} aria-hidden="true" />
                    <span>Add Lane Manually</span>
                  </button>
                </div>
              </div>
            ) : (
              <>
              {showTelemetryChart && stats.perLane.length > 0 && (
                <SwarmTelemetryChart
                  id="swarm-telemetry-chart"
                  perLane={stats.perLane}
                  selectedThreadId={selectedThreadId}
                  onSelectLaneThread={(tid) => {
                    setSelectedThreadId(tid);
                    setInspectorCollapsed(false);
                  }}
                />
              )}

              {/* Cross-Lane Live Search Strip */}
              {activeSession.lanes.length > 0 && (
                <div
                  style={{
                    marginBottom: 9,
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <div
                      style={{
                        flex: "1 1 min(calc(200px * var(--ui-zoom, 1)), 100%)",
                        minWidth: 0,
                        position: "relative",
                        display: "flex",
                        alignItems: "center",
                      }}
                    >
                      <Search
                        size={11}
                        color="var(--ink-muted)"
                        aria-hidden="true"
                        style={{ position: "absolute", left: 8, pointerEvents: "none" }}
                      />
                      <input
                        ref={swarmSearchInputRef}
                        type="text"
                        className="field-input mono"
                        aria-label="Search across all swarm lanes, outputs, tool calls, and synthesis"
                        placeholder="Search across all lanes, outputs, tool calls, and synthesis…"
                        value={swarmSearchQuery}
                        onChange={(e) => setSwarmSearchQuery(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Escape" && swarmSearchQuery) {
                            e.preventDefault();
                            e.stopPropagation();
                            e.nativeEvent.stopPropagation();
                            setSwarmSearchQuery("");
                          }
                        }}
                        style={{
                          width: "100%",
                          paddingLeft: "calc(24px * var(--ui-zoom, 1))",
                          paddingRight: swarmSearchQuery ? "calc(26px * var(--ui-zoom, 1))" : 8,
                          fontSize: "var(--fs-xs)",
                        }}
                      />
                      {swarmSearchQuery && (
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label="Clear cross-lane swarm search"
                          title="Clear Search"
                          onClick={() => {
                            setSwarmSearchQuery("");
                            restoreFocusRaf(() => swarmSearchInputRef.current, () => lanesTabRef.current);
                          }}
                          style={{
                            position: "absolute",
                            right: 3,
                            width: "calc(18px * var(--ui-zoom, 1))",
                            height: "calc(18px * var(--ui-zoom, 1))",
                          }}
                        >
                          <X size={10} aria-hidden="true" />
                        </button>
                      )}
                    </div>
                    {swarmSearch && (
                      <span
                        role="status"
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: swarmSearch.totalHits > 0 ? "var(--ink-secondary)" : "var(--sev-medium)",
                          flexShrink: 0,
                        }}
                      >
                        {swarmSearch.totalHits > 0
                          ? `${swarmSearch.totalHits} hit${swarmSearch.totalHits === 1 ? "" : "s"} in ${swarmSearch.matchingThreadIds.size} thread${swarmSearch.matchingThreadIds.size === 1 ? "" : "s"}`
                          : "0 matches across lanes"}
                      </span>
                    )}
                  </div>

                  {swarmSearch && swarmSearch.matches.length > 0 && (
                    <div
                      role="region"
                      tabIndex={0}
                      aria-label="Swarm cross-lane search matches"
                      style={{
                        maxHeight: "calc(148px * var(--ui-zoom, 1))",
                        overflowY: "auto",
                        padding: 6,
                        borderRadius: 6,
                        background: "var(--bg-surface)",
                        border: "1px solid var(--border-hairline)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 4,
                      }}
                    >
                      {swarmSearch.matches.map((hit) => (
                        <button
                          key={hit.id}
                          type="button"
                          className="ide-card-btn"
                          onClick={() => {
                            setSelectedThreadId(hit.threadId);
                            setInspectorCollapsed(false);
                            announce(`Opened ${hit.laneTitle} (${hit.label})`);
                          }}
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            alignItems: "flex-start",
                            gap: 2,
                            padding: "5px 8px",
                            textAlign: "left",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", width: "100%" }}>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 700, color: hit.laneIndex !== null ? "var(--accent-gold)" : "var(--agent-think)" }}>
                              {hit.laneIndex !== null ? `LANE ${hit.laneIndex}` : "SYNTHESIS"}
                            </span>
                            <span className="sev-badge sev-info mono">{hit.source.toUpperCase()}</span>
                            <span
                              title={hit.laneTitle}
                              style={{
                                fontSize: "var(--fs-xs)",
                                fontWeight: 600,
                                color: "var(--ink-primary)",
                                minWidth: 0,
                                maxWidth: "100%",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {hit.laneTitle}
                            </span>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginLeft: "auto", flexShrink: 0 }}>
                              {hit.label} ({hit.matchCount})
                            </span>
                          </div>
                          <span
                            className="mono"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-secondary)",
                              overflowWrap: "anywhere",
                              wordBreak: "break-word",
                              lineHeight: 1.4,
                            }}
                          >
                            {hit.snippet}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}

                  {swarmSearch && swarmSearch.matches.length === 0 && (
                    <div
                      role="status"
                      style={{
                        padding: "8px 10px",
                        borderRadius: 6,
                        background: "var(--bg-surface)",
                        border: "1px solid var(--border-hairline)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        flexWrap: "wrap",
                        fontSize: "var(--fs-xs)",
                        color: "var(--ink-secondary)",
                      }}
                    >
                      <span style={{ minWidth: 0, overflowWrap: "anywhere" }}>
                        No lane outputs, tool calls, or synthesis matched &ldquo;{swarmSearchQuery.trim()}&rdquo;.
                      </span>
                      <button
                        type="button"
                        className="pill-btn"
                        onClick={() => {
                          setSwarmSearchQuery("");
                          restoreFocusRaf(() => swarmSearchInputRef.current, () => lanesTabRef.current);
                        }}
                      >
                        Clear Search
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(230px * var(--ui-zoom, 1)), 100%), 1fr))",
                  gap: 9,
                }}
              >
                {activeSession.lanes
                  .filter((lane) => !swarmSearch || swarmSearch.matchingThreadIds.has(lane.threadId))
                  .map((lane, laneIdx) => {
                  const m = stats.perLane.find((x) => x.laneId === lane.id);
                  const displayLaneIdx = m?.laneIndex ?? (lane.index > 0 ? lane.index : laneIdx + 1);
                  const isRunning = !!m?.isRunning;
                  const lanePendingApproval = getPendingApprovalForThread(lane.threadId, threads);
                  const tone = laneStatusTone(lane.status, isRunning, Boolean(lanePendingApproval));
                  const isSelected = selectedThreadId === lane.threadId;
                  const pct = m?.health.pct ?? 0;
                  const lvl = m?.health.level ?? "ok";

                  return (
                    <div
                      key={lane.id}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const lt = threads.find((t) => t.id === lane.threadId);
                        const lastAssistant = lt
                          ? [...lt.messages].reverse().find((msg) => msg.role === "assistant")
                          : undefined;
                        setLaneCtxMenu({
                          x: e.clientX,
                          y: e.clientY,
                          label: `Lane ${displayLaneIdx} actions`,
                          items: [
                            {
                              id: "inspect",
                              label: `Inspect Lane ${displayLaneIdx}`,
                              icon: <Bot size={12} />,
                              onSelect: () => {
                                setSelectedThreadId(lane.threadId);
                                setInspectorCollapsed(false);
                              },
                            },
                            {
                              id: "open-dock",
                              label: "Open Lane in Chat Stage",
                              icon: <ExternalLink size={12} />,
                              onSelect: () => openThreadInDock(lane.threadId),
                            },
                            isRunning
                              ? {
                                  id: "stop",
                                  label: "Stop Running Lane",
                                  icon: <Square size={12} />,
                                  danger: true,
                                  onSelect: () => stopThreadRun(lane.threadId),
                                }
                              : {
                                  id: "resume",
                                  label: "Resume Lane",
                                  icon: <Play size={12} />,
                                  disabled: Boolean(compactingThreads[lane.threadId]),
                                  onSelect: () => {
                                    setSelectedThreadId(lane.threadId);
                                    void resumeSwarmLane(activeSession.id, lane.id);
                                  },
                                },
                            { id: "sep-lane", divider: true },
                            {
                              id: "attach-stream",
                              label: "Attach Lane Context (@stream)",
                              icon: <Radio size={12} />,
                              onSelect: () => attachStreamContextChip(lane.threadId),
                            },
                            {
                              id: "copy-summary",
                              label: "Copy Lane Focus & Output",
                              icon: <Copy size={12} />,
                              onSelect: () => {
                                const text = [
                                  `Lane ${displayLaneIdx}: ${lane.title} (${lane.status})`,
                                  lane.focus ? `Focus: ${lane.focus}` : "",
                                  lastAssistant?.content ? `\n${lastAssistant.content}` : "",
                                ]
                                  .filter(Boolean)
                                  .join("\n");
                                void copyTextToClipboard(text).then((ok) => {
                                  if (mountedRef.current && ok) {
                                    pushToast("info", `Copied Lane ${displayLaneIdx} summary`);
                                  }
                                });
                              },
                            },
                          ],
                        });
                      }}
                      style={{
                        borderRadius: 6,
                        background: "var(--bg-surface)",
                        border: isSelected
                          ? "1px solid var(--border-strong)"
                          : "1px solid var(--border-hairline)",
                        padding: 10,
                        display: "flex",
                        flexDirection: "column",
                        gap: 7,
                        minWidth: 0,
                      }}
                    >
                      {/* Lane Header */}
                      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 6 }}>
                        <button
                          ref={(el) => {
                            laneViewBtnRefs.current[lane.id] = el;
                          }}
                          type="button"
                          className="search-hit-row"
                          onClick={() => {
                            setSelectedThreadId(lane.threadId);
                            setInspectorCollapsed(false);
                          }}
                          aria-pressed={isSelected}
                          aria-label={`Inspect Lane ${displayLaneIdx}: ${lane.title}`}
                          style={{
                            border: "none",
                            padding: "2px 4px",
                            margin: "-2px -4px",
                            textAlign: "left",
                            cursor: "pointer",
                            borderRadius: 4,
                            outlineOffset: 2,
                            minWidth: 0,
                            flex: 1,
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <span style={{ fontSize: "var(--fs-2xs)", fontWeight: 500, color: "var(--ink-secondary)" }}>
                              Lane {displayLaneIdx}
                            </span>
                            <span
                              style={{
                                fontSize: "var(--fs-2xs)",
                                fontWeight: 500,
                                color: tone.color,
                              }}
                            >
                              {tone.label}
                            </span>
                            {lane.readOnly && (
                              <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                Read-only
                              </span>
                            )}
                          </div>
                          <div
                            style={{
                              fontWeight: 600,
                              fontSize: "var(--fs-sm)",
                              color: "var(--ink-primary)",
                              marginTop: 2,
                              lineHeight: 1.3,
                              overflowWrap: "anywhere",
                            }}
                          >
                            {lane.title}
                          </div>
                          <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", marginTop: 1, overflowWrap: "anywhere" }}>
                            {lane.focus}
                          </div>
                        </button>
                      </div>

                      {/* Per-Lane Context Usage Meter */}
                      <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                          <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                            Ctx {formatTokenCount(m?.contextTokens ?? 0)} / {formatTokenCount(m?.maxContextTokens ?? 131072)}
                          </span>
                          <span
                            className="mono"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              fontWeight: 600,
                              color:
                                lvl === "critical"
                                  ? "var(--sev-critical)"
                                  : lvl === "warn"
                                    ? "var(--sev-medium)"
                                    : "var(--ink-secondary)",
                            }}
                          >
                            {pct}%{lvl === "critical" ? " CRIT" : lvl === "warn" ? " HIGH" : ""}
                            {(m?.compactionCount ?? 0) > 0 ? ` · C×${m?.compactionCount}` : ""}
                          </span>
                        </div>
                        <div
                          role="meter"
                          aria-label={`Lane ${displayLaneIdx} context window usage`}
                          aria-valuemin={0}
                          aria-valuemax={100}
                          aria-valuenow={pct}
                          aria-valuetext={`${pct}% of ${formatTokenCount(m?.maxContextTokens ?? 131072)} context`}
                          style={{
                            height: 4,
                            borderRadius: 2,
                            background: "var(--border-strong)",
                            overflow: "hidden",
                            flexShrink: 0,
                          }}
                        >
                          <div
                            style={{
                              width: `${Math.min(100, pct)}%`,
                              height: "100%",
                              background:
                                lvl === "critical"
                                  ? "var(--sev-critical)"
                                  : lvl === "warn"
                                    ? "var(--sev-medium)"
                                    : "var(--accent-gold)",
                            }}
                          />
                        </div>
                        <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <span>{formatTokenCount(m?.totalTokens ?? 0)} tok</span>
                          <span>{m?.toolCalls ?? 0} tools</span>
                          {m?.avgTokPerSec ? <span>{m.avgTokPerSec} t/s</span> : null}
                          {m?.avgTtftMs ? <span>{m.avgTtftMs}ms TTFT</span> : null}
                        </div>
                      </div>

                      {/* Live Output Preview */}
                      <div
                        style={{
                          fontSize: "var(--fs-xs)",
                          color: "var(--ink-secondary)",
                          lineHeight: 1.4,
                          minHeight: "2.8em",
                          overflow: "hidden",
                          display: "-webkit-box",
                          WebkitLineClamp: 2,
                          WebkitBoxOrient: "vertical",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {m?.lastAssistantPreview || lane.instruction}
                      </div>

                      {/* Quick Lane Controls: Stop/Resume, Open in Dock */}
                      <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap", marginTop: "auto" }}>
                        {isRunning ? (
                          <button
                            ref={(el) => {
                              laneStopBtnRefs.current[lane.id] = el;
                            }}
                            type="button"
                            className="pill-btn danger"
                            aria-label={`Stop Lane ${displayLaneIdx}`}
                            style={{
                              padding: "2px 7px",
                              fontSize: "var(--fs-2xs)",
                            }}
                            onClick={() => {
                              stopThreadRun(lane.threadId);
                              restoreFocusRaf(
                                () => laneResumeBtnRefs.current[lane.id],
                                () => laneViewBtnRefs.current[lane.id] ?? lanesTabRef.current
                              );
                            }}
                          >
                            <Square size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Stop</span>
                          </button>
                        ) : (
                          <button
                            ref={(el) => {
                              laneResumeBtnRefs.current[lane.id] = el;
                            }}
                            type="button"
                            className="pill-btn gold-outline"
                            disabled={!!compactingThreads[lane.threadId]}
                            aria-label={`Resume Lane ${displayLaneIdx}`}
                            style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
                            onClick={() => {
                              setSelectedThreadId(lane.threadId);
                              setInspectorCollapsed(false);
                              resumeSwarmLane(activeSession.id, lane.id);
                              restoreFocusRaf(
                                () => laneStopBtnRefs.current[lane.id],
                                () => laneViewBtnRefs.current[lane.id] ?? lanesTabRef.current
                              );
                            }}
                          >
                            <Play size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>{compactingThreads[lane.threadId] ? "Compacting…" : "Resume"}</span>
                          </button>
                        )}
                        <button
                          type="button"
                          className="pill-btn"
                          aria-label={`Open Lane ${displayLaneIdx} in right Agent Dock`}
                          style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
                          onClick={() => openThreadInDock(lane.threadId)}
                        >
                          <ExternalLink size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>Chat</span>
                        </button>
                        {(() => {
                          const lt = threads.find((t) => t.id === lane.threadId);
                          const laneMsg = [...(lt?.messages ?? [])]
                            .reverse()
                            .find((m) => m.role === "assistant" && m.content.trim().length > 0);
                          if (!laneMsg) return null;
                          return (
                            <button
                              type="button"
                              className="pill-btn"
                              aria-label={`Merge Lane ${displayLaneIdx} findings into active thread`}
                              title="Attach this lane's distilled findings as peer context in your active thread"
                              style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
                              onClick={() =>
                                mergeIntoActiveThread({
                                  label: `L${displayLaneIdx}: ${lane.title}`,
                                  content: laneMsg.content,
                                  sourceId: lane.id,
                                })
                              }
                            >
                              <span>→ Thread</span>
                            </button>
                          );
                        })()}
                      </div>
                    </div>
                  );
                })}

                {/* Coordinator / Synthesis Card */}
                {(!swarmSearch || swarmSearch.matchingThreadIds.has(activeSession.coordinatorThreadId)) && (() => {
                  const coordThread = threads.find((t) => t.id === activeSession.coordinatorThreadId);
                  const isSel = selectedThreadId === activeSession.coordinatorThreadId;
                  const isRunning = !!activeRunIdsByThread[activeSession.coordinatorThreadId];
                  const lastSynth = [...(coordThread?.messages ?? [])]
                    .reverse()
                    .find((msg) => msg.role === "assistant")?.content;
                  return (
                    <div
                      style={{
                        borderRadius: 6,
                        background: "var(--bg-surface)",
                        border: isSel
                          ? "1px solid var(--border-strong)"
                          : "1px dashed var(--border-strong)",
                        padding: 10,
                        display: "flex",
                        flexDirection: "column",
                        gap: 7,
                        minWidth: 0,
                      }}
                    >
                      <button
                        type="button"
                        className="search-hit-row"
                        onClick={() => {
                          setSelectedThreadId(activeSession.coordinatorThreadId);
                          setInspectorCollapsed(false);
                        }}
                        aria-pressed={isSel}
                        style={{
                          border: "none",
                          padding: "2px 4px",
                          margin: "-2px -4px",
                          textAlign: "left",
                          cursor: "pointer",
                          borderRadius: 4,
                          outlineOffset: 2,
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <Layers size={11} aria-hidden="true" color="var(--agent-think)" style={{ flexShrink: 0 }} />
                          <span style={{ fontSize: "var(--fs-2xs)", fontWeight: 500, color: "var(--agent-think)" }}>
                            Synthesis
                          </span>
                          <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                            {isRunning ? "Running" : lastSynth ? "Ready" : "Waiting"}
                          </span>
                        </div>
                        <div style={{ fontWeight: 600, fontSize: "var(--fs-sm)", color: "var(--ink-primary)", marginTop: 2 }}>
                          Consolidated Swarm Report
                        </div>
                      </button>
                      <div
                        style={{
                          fontSize: "var(--fs-xs)",
                          color: "var(--ink-secondary)",
                          lineHeight: 1.4,
                          minHeight: "4.2em",
                          overflow: "hidden",
                          display: "-webkit-box",
                          WebkitLineClamp: 3,
                          WebkitBoxOrient: "vertical",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {lastSynth
                          ? lastSynth.replace(/\s+/g, " ").slice(0, 200)
                          : "Automatically merges all completed lanes within coordinator context budget, or trigger on demand."}
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap", marginTop: "auto" }}>
                        <button
                          type="button"
                          className={`pill-btn ${isSel ? "gold" : ""}`}
                          aria-pressed={isSel}
                          aria-label="View Consolidated Swarm Report"
                          style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
                          onClick={() => {
                            setSelectedThreadId(activeSession.coordinatorThreadId);
                            setInspectorCollapsed(false);
                          }}
                        >
                          <span>{isSel ? "Viewing" : "View"}</span>
                        </button>
                        <button
                          type="button"
                          className="pill-btn gold-outline"
                          disabled={isRunning || activeSession.lanes.length === 0}
                          style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
                          onClick={() => {
                            setSelectedThreadId(activeSession.coordinatorThreadId);
                            setInspectorCollapsed(false);
                            synthesizeSwarm(activeSession.id);
                            restoreFocusRaf(
                              () => inspectorStopBtnRef.current,
                              () => inspectorOpenDockBtnRef.current ?? lanesTabRef.current,
                              true
                            );
                          }}
                        >
                          <LayoutGrid size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>{lastSynth ? "Re-Synthesize" : "Synthesize"}</span>
                        </button>
                        <button
                          type="button"
                          className="pill-btn"
                          aria-label="Open Swarm Synthesis Coordinator in right Agent Dock"
                          style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
                          onClick={() => openThreadInDock(activeSession.coordinatorThreadId)}
                        >
                          <ExternalLink size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>Chat</span>
                        </button>
                        {(() => {
                          const synthMsg = [...(coordThread?.messages ?? [])]
                            .reverse()
                            .find((m) => m.role === "assistant" && m.content.trim().length > 0);
                          if (!synthMsg) return null;
                          return (
                            <button
                              type="button"
                              className="pill-btn gold-outline"
                              aria-label="Merge Swarm Synthesis report into active thread"
                              title="Attach this Swarm Synthesis into your main active conversation thread"
                              style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
                              onClick={() =>
                                mergeIntoActiveThread({
                                  label: `Synthesis: ${activeSession.title}`,
                                  content: synthMsg.content,
                                  sourceId: activeSession.id,
                                })
                              }
                            >
                              <span>→ Thread</span>
                            </button>
                          );
                        })()}
                      </div>
                    </div>
                  );
                })()}
              </div>

              {/* Shared Cross-Agent Blackboard & Peer Broadcast Strip */}
              <div
                style={{
                  marginTop: 10,
                  padding: "8px 10px",
                  borderRadius: 6,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                  <button
                    ref={blackboardToggleBtnRef}
                    type="button"
                    className="pill-btn"
                    aria-expanded={blackboardOpen}
                    aria-controls={blackboardOpen ? "swarm-blackboard-list" : undefined}
                    onClick={() => setBlackboardOpen((v) => !v)}
                    style={{ fontSize: "var(--fs-2xs)" }}
                  >
                    {blackboardOpen ? <ChevronDown size={10} aria-hidden="true" /> : <ChevronRight size={10} aria-hidden="true" />}
                    <span>Shared Agent Blackboard ({blackboardEntries.length})</span>
                  </button>
                  <div
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 6,
                      flex: "1 1 calc(240px * var(--ui-zoom, 1))",
                      flexWrap: "wrap",
                      minWidth: 0,
                      justifyContent: "flex-end",
                    }}
                  >
                    <input
                      ref={broadcastInputRef}
                      type="text"
                      className="field-input"
                      value={broadcastDraft}
                      onChange={(e) => setBroadcastDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !isImeComposing(e) && broadcastDraft.trim()) {
                          e.preventDefault();
                          const msg = broadcastDraft.trim();
                          setBroadcastDraft("");
                          void broadcastToSwarmLanes(activeSession.id, msg);
                        }
                      }}
                      placeholder="Broadcast hint / discovery to all lanes & sub-agents…"
                      aria-label="Broadcast note to all Swarm lanes and shared blackboard"
                      style={{
                        flex: 1,
                        minWidth: "min(calc(160px * var(--ui-zoom, 1)), 100%)",
                        maxWidth: "calc(380px * var(--ui-zoom, 1))",
                        height: "calc(26px * var(--ui-zoom, 1))",
                        padding: "0 8px",
                        fontSize: "var(--fs-2xs)",
                      }}
                    />
                    <button
                      type="button"
                      className="pill-btn gold-outline"
                      disabled={!broadcastDraft.trim()}
                      onClick={() => {
                        const msg = broadcastDraft.trim();
                        if (!msg) return;
                        setBroadcastDraft("");
                        void broadcastToSwarmLanes(activeSession.id, msg);
                      }}
                      style={{ fontSize: "var(--fs-2xs)" }}
                    >
                      Broadcast
                    </button>
                    {blackboardEntries.length > 0 && (
                      confirmClearBb ? (
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                          <button
                            type="button"
                            className="pill-btn danger"
                            aria-label="Confirm clearing shared workspace blackboard"
                            onClick={() => {
                              setConfirmClearBb(false);
                              void clearBlackboard();
                              if (focusRafRef.current !== null) cancelAnimationFrame(focusRafRef.current);
                              focusRafRef.current = requestAnimationFrame(() => {
                                focusRafRef.current = null;
                                if (!mountedRef.current) return;
                                (blackboardToggleBtnRef.current ?? broadcastInputRef.current)?.focus({ preventScroll: true });
                              });
                            }}
                            style={{ fontSize: "var(--fs-2xs)" }}
                          >
                            Confirm Clear
                          </button>
                          <button
                            type="button"
                            className="pill-btn"
                            onClick={() => setConfirmClearBb(false)}
                            style={{ fontSize: "var(--fs-2xs)" }}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="pill-btn"
                          aria-label="Clear shared workspace blackboard"
                          onClick={() => setConfirmClearBb(true)}
                          style={{ fontSize: "var(--fs-2xs)" }}
                          title="Clear shared workspace blackboard"
                        >
                          Clear
                        </button>
                      )
                    )}
                  </div>
                </div>
                {blackboardOpen && (
                  <div
                    id="swarm-blackboard-list"
                    role="region"
                    aria-label="Shared cross-agent blackboard entries"
                    tabIndex={0}
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                      maxHeight: "calc(190px * var(--ui-zoom, 1))",
                      overflowY: "auto",
                    }}
                  >
                    {blackboardEntries.length === 0 ? (
                      <div role="status" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        No cross-agent discoveries posted yet. Completed Swarm lanes, spawned sub-agents, and{" "}
                        <code className="inline-code">agent_blackboard</code> tool calls publish here automatically so every stream can share and merge findings.
                      </div>
                    ) : (
                      [...blackboardEntries]
                        .reverse()
                        .slice(0, showAllBlackboard ? undefined : 20)
                        .map((entry) => {
                        const isBbExpanded = Boolean(expandedBlackboardIds[entry.id]);
                        const authorThread = entry.authorThreadId
                          ? threads.find((th) => th.id === entry.authorThreadId)
                          : undefined;
                        const targetThread = entry.targetThreadId
                          ? threads.find((th) => th.id === entry.targetThreadId)
                          : undefined;
                        return (
                        <div
                          key={entry.id}
                          style={{
                            padding: "5px 7px",
                            borderRadius: 4,
                            background: "var(--bg-void)",
                            border: "1px solid var(--border-hairline)",
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="search-hit-row"
                              aria-expanded={isBbExpanded}
                              onClick={() =>
                                setExpandedBlackboardIds((prev) => ({ ...prev, [entry.id]: !prev[entry.id] }))
                              }
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 5,
                                flex: 1,
                                minWidth: 0,
                                padding: "1px 2px",
                                textAlign: "left",
                              }}
                            >
                              {isBbExpanded ? (
                                <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                              ) : (
                                <ChevronRight size={10} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                              )}
                              <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--ink-primary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                [{entry.topic.toUpperCase()}] {entry.title}
                                <span style={{ color: "var(--ink-muted)", fontWeight: 400 }}>
                                  {" "}· {entry.authorLabel}
                                  {targetThread ? ` → ${targetThread.title}` : ""}
                                </span>
                              </span>
                            </button>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                              {authorThread && (
                                <button
                                  type="button"
                                  className="code-action-btn"
                                  title={`Open author stream: ${authorThread.title}`}
                                  onClick={() => inspectLaneFromDag(authorThread.id)}
                                >
                                  From
                                </button>
                              )}
                              {targetThread && (
                                <button
                                  type="button"
                                  className="code-action-btn"
                                  title={`Open target stream: ${targetThread.title}`}
                                  onClick={() => inspectLaneFromDag(targetThread.id)}
                                >
                                  To
                                </button>
                              )}
                              <button
                                type="button"
                                className="code-action-btn"
                                aria-label={`Copy blackboard entry ${entry.title}`}
                                onClick={() =>
                                  void copyTextToClipboard(`[${entry.topic}] ${entry.title}\n${entry.content}`).then((ok) => {
                                    if (!mountedRef.current) return;
                                    pushToast(ok ? "info" : "error", ok ? "Copied blackboard entry" : "Clipboard write failed");
                                  })
                                }
                              >
                                Copy
                              </button>
                              <button
                                type="button"
                                className="code-action-btn"
                                aria-label={`Merge blackboard entry ${entry.title} into active thread`}
                                onClick={() =>
                                  mergeIntoActiveThread({
                                    label: `${entry.topic}: ${entry.title}`,
                                    content: `${entry.title} (${entry.authorLabel})\n\n${entry.content}${entry.fileRefs.length ? `\n\nRefs: ${entry.fileRefs.join(", ")}` : ""}`,
                                    sourceId: entry.id,
                                  })
                                }
                              >
                                → Thread
                              </button>
                              <button
                                type="button"
                                className="icon-btn"
                                aria-label={`Delete blackboard entry ${entry.title}`}
                                title="Delete blackboard entry"
                                onClick={() => void deleteBlackboardEntry(entry.id)}
                                style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))" }}
                              >
                                <Trash2 size={10} aria-hidden="true" />
                              </button>
                            </div>
                          </div>
                          <div
                            className={isBbExpanded ? "selectable" : undefined}
                            style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
                          >
                            {isBbExpanded
                              ? entry.content
                              : `${entry.content.slice(0, 260)}${entry.content.length > 260 ? "…" : ""}`}
                          </div>
                          {isBbExpanded && entry.fileRefs.length > 0 && (
                            <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                              {entry.fileRefs.map((refPath) => (
                                <button
                                  key={refPath}
                                  type="button"
                                  className="code-action-btn"
                                  onClick={() => void openWorkspaceFileRef(refPath)}
                                >
                                  <FileCode size={9} aria-hidden="true" />
                                  {refPath}
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                        );
                      })
                    )}
                    {blackboardEntries.length > 20 && (
                      <button
                        type="button"
                        className="code-action-btn"
                        style={{ alignSelf: "flex-start" }}
                        onClick={() => setShowAllBlackboard((v) => !v)}
                      >
                        {showAllBlackboard ? "Show recent 20" : `Show all (${blackboardEntries.length})`}
                      </button>
                    )}
                  </div>
                )}
              </div>
              </>
            )}
          </div>

          {/* Resizable Live Lane Inspector & Resume Composer */}
          {inspectedThread && (
            <>
              {!inspectorCollapsed && (
                <div
                  className={`resizer-h ${draggingSplit ? "dragging" : ""}`}
                  role="separator"
                  tabIndex={0}
                  aria-orientation="horizontal"
                  aria-valuenow={clampedInspectorHeight}
                  aria-valuetext={`${clampedInspectorHeight} pixels`}
                  aria-valuemin={130}
                  aria-valuemax={effectiveInspectorMaxH}
                  aria-label="Resize live lane inspector (Drag or Arrow keys; double-click to reset)"
                  title="Drag to resize live lane inspector · Double-click to reset"
                  onMouseDown={(e) => {
                    if (e.button !== 0) return;
                    e.preventDefault();
                    splitDragRef.current = { startY: e.clientY, origH: clampedInspectorHeight };
                    setDraggingSplit(true);
                    document.body.style.cursor = "row-resize";
                    document.body.classList.add("resizing-pane");
                  }}
                  onDoubleClick={() => {
                    const resetH = Math.min(220, effectiveInspectorMaxH);
                    setInspectorHeight(resetH);
                    announce(`Reset live lane inspector height to ${resetH} pixels`, "verbose");
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "ArrowUp") {
                      e.preventDefault();
                      setInspectorHeight((h) => Math.min(effectiveInspectorMaxH, Math.min(h, effectiveInspectorMaxH) + 20));
                    } else if (e.key === "ArrowDown") {
                      e.preventDefault();
                      setInspectorHeight((h) => Math.max(130, Math.min(h, effectiveInspectorMaxH) - 20));
                    } else if (e.key === "Home") {
                      e.preventDefault();
                      const resetH = Math.min(220, effectiveInspectorMaxH);
                      setInspectorHeight(resetH);
                      announce(`Reset live lane inspector height to ${resetH} pixels`, "verbose");
                    }
                  }}
                />
              )}
              <div
                style={{
                  height: inspectorCollapsed ? "auto" : clampedInspectorHeight,
                  maxHeight: inspectorCollapsed ? undefined : "48%",
                  flexShrink: 0,
                  background: "var(--bg-surface)",
                  borderTop: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  overflow: "hidden",
                }}
              >
                {/* Inspector Header */}
                <div
                  style={{
                    padding: "5px 10px",
                    maxHeight: inspectorCollapsed ? undefined : "46%",
                    overflowY: inspectorCollapsed ? undefined : "auto",
                    borderBottom: inspectorCollapsed ? "none" : "1px solid var(--border-hairline)",
                    background: "var(--bg-void)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    gap: 6,
                    flexShrink: 0,
                  }}
                >
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap" }}>
                    {isInspectedRunning ? (
                      <span className="streaming-dot" aria-hidden="true" title="Lane streaming live…" style={{ flexShrink: 0 }} />
                    ) : (
                      <Bot size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                    )}
                    <span
                      style={{
                        fontWeight: 600,
                        fontSize: "var(--fs-sm)",
                        color: "var(--ink-primary)",
                        overflowWrap: "anywhere",
                        wordBreak: "break-word",
                      }}
                    >
                      {inspectedLane
                        ? `Lane ${inspectedLane.index}: ${inspectedLane.title}`
                        : inspectedThread.parentThreadId
                          ? `Sub-Agent: ${inspectedThread.title}`
                          : "Swarm Synthesis Coordinator"}
                    </span>
                    {inspectedLaneMetrics && (
                      <span className="mono" style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                        <span>Ctx {inspectedLaneMetrics.health.pct}%</span>
                        <span>{formatTokenCount(inspectedLaneMetrics.totalTokens)} tok</span>
                        {inspectedLaneMetrics.toolCalls > 0 && <span>{inspectedLaneMetrics.toolCalls} tools</span>}
                      </span>
                    )}
                    {inspectedLivePhase && (
                      <span
                        className="mono"
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 4,
                          fontSize: "var(--fs-2xs)",
                          color:
                            inspectedLivePhase.tone === "warn"
                              ? "var(--sev-medium)"
                              : inspectedLivePhase.tone === "think"
                                ? "var(--agent-think)"
                                : "var(--accent-gold)",
                          padding: "1px 5px",
                          borderRadius: 3,
                          background: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                          maxWidth: "100%",
                          overflowWrap: "anywhere",
                        }}
                      >
                        <span role="status" aria-live="polite">{inspectedLivePhase.label}</span>
                        <span aria-hidden="true">·</span>
                        <LiveLaneElapsedTimer
                          runKey={`${inspectedRunId ?? ""}:${selectedThreadId ?? ""}`}
                          startedAtMs={selectedThreadId ? runStartedAtByThread[selectedThreadId] : undefined}
                        />
                      </span>
                    )}
                  </div>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%" }}>
                    {(() => {
                      const laneModels = (remoteModelsByProvider[inspectedThread.config.provider] ?? []).filter((m) => m.ready);
                      const curModel = inspectedThread.config.customModelOverride.trim() || inspectedThread.config.modelId;
                      const liveMeta = laneModels.find((m) => m.id === curModel);
                      const allowedBase: ReasoningEffort[] =
                        liveMeta && Array.isArray(liveMeta.reasoningEffortOptions) && liveMeta.reasoningEffortOptions.length > 0
                          ? (["default", ...liveMeta.reasoningEffortOptions] as ReasoningEffort[])
                          : ["default", "none", "minimal", "low", "medium", "high", "xhigh", "max"];
                      const effortLabelMap = new Map<string, string>(
                        ALL_EFFORT_OPTIONS.map((o) => [o.value, o.label])
                      );
                      const dynamicEfforts = Array.from(
                        new Set<ReasoningEffort>([
                          ...allowedBase,
                          inspectedThread.config.reasoningEffort,
                        ])
                      );
                      const effortOpts = dynamicEfforts.map((value) => ({
                        value,
                        label:
                          effortLabelMap.get(value) ??
                          value
                            .split(/[-_]+/)
                            .filter(Boolean)
                            .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
                            .join(" "),
                      }));
                      const isProviderSyncing = Boolean(syncingProviders[inspectedThread.config.provider]);
                      return (
                        <>
                          {!isInspectedRunning && laneModels.length > 0 && (
                            <div style={{ width: "min(calc(116px * var(--ui-zoom, 1)), 100%)", flexShrink: 0 }}>
                              <Dropdown
                                compact
                                disabled={isInspectedCompacting}
                                ariaLabel="Override model for this swarm lane"
                                value={curModel}
                                onChange={(modelId) =>
                                  updateThreadAgentConfig(inspectedThread.id, {
                                    modelId,
                                    customModelOverride: "",
                                  })
                                }
                                options={laneModels.map((m) => ({
                                  value: m.id,
                                  label: m.label || m.id,
                                  sublabel: `${Math.round(m.contextLength / 1024)}k (${m.recommendedWireFormat ?? "chat"})`,
                                }))}
                              />
                            </div>
                          )}
                          {!isInspectedRunning && laneModels.length === 0 && (
                            <button
                              ref={syncModelBtnRef}
                              type="button"
                              className="pill-btn"
                              disabled={isProviderSyncing}
                              title={`Sync live models for ${inspectedThread.config.provider}`}
                              onClick={async () => {
                                await syncProviderModels(inspectedThread.config.provider);
                                if (mountedRef.current) {
                                  restoreFocusRaf(
                                    () => syncModelBtnRef.current,
                                    () => composerInputRef.current ?? lanesTabRef.current,
                                    true
                                  );
                                }
                              }}
                            >
                              <span
                                className="mono"
                                style={{
                                  maxWidth: "min(calc(110px * var(--ui-zoom, 1)), 100%)",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {curModel || "No model"}
                              </span>
                              <span style={{ color: "var(--accent-gold)" }}>
                                {isProviderSyncing ? "Syncing…" : "Sync"}
                              </span>
                            </button>
                          )}
                          {!isInspectedRunning && (
                            <div style={{ width: "min(calc(74px * var(--ui-zoom, 1)), 100%)", flexShrink: 0 }}>
                              <Dropdown
                                compact
                                disabled={isInspectedCompacting}
                                ariaLabel="Override reasoning effort for this swarm lane"
                                value={inspectedThread.config.reasoningEffort}
                                onChange={(reasoningEffort) =>
                                  updateThreadAgentConfig(inspectedThread.id, { reasoningEffort })
                                }
                                options={effortOpts}
                              />
                            </div>
                          )}
                        </>
                      );
                    })()}
                    <button
                      ref={compactLaneBtnRef}
                      type="button"
                      className="pill-btn"
                      disabled={isInspectedRunning || isInspectedCompacting || inspectedThread.messages.length < 3}
                      title="Compact older turns in this lane to free context window"
                      onClick={async () => {
                        try {
                          await compactActiveThread({ targetThreadId: inspectedThread.id });
                        } finally {
                          restoreFocusRaf(
                            () => compactLaneBtnRef.current,
                            () => composerInputRef.current ?? inspectorOpenDockBtnRef.current,
                            true
                          );
                        }
                      }}
                    >
                      <Minimize2 size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>{isInspectedCompacting ? "Compacting…" : "Compact"}</span>
                    </button>
                    {isInspectedRunning || isInspectedCompacting ? (
                      <button
                        ref={inspectorStopBtnRef}
                        type="button"
                        className="pill-btn danger"
                        aria-label={
                          isInspectedCompacting && !isInspectedRunning
                            ? "Cancel lane compaction"
                            : inspectedLane
                              ? `Stop Lane ${inspectedLane.index}`
                              : "Stop Swarm Synthesis"
                        }
                        onClick={() => {
                          stopThreadRun(inspectedThread.id);
                          restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
                        }}
                      >
                        <Square size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Stop</span>
                      </button>
                    ) : inspectedLane ? (
                      <button
                        type="button"
                        className="pill-btn gold-outline"
                        disabled={isInspectedCompacting}
                        aria-label={`Resume Lane ${inspectedLane.index}: ${inspectedLane.title}`}
                        onClick={() => {
                          resumeSwarmLane(activeSession.id, inspectedLane.id);
                          restoreFocusRaf(
                            () => inspectorStopBtnRef.current,
                            () => inspectorOpenDockBtnRef.current ?? lanesTabRef.current
                          );
                        }}
                      >
                        <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>{isInspectedCompacting ? "Compacting…" : "Resume"}</span>
                      </button>
                    ) : null}
                    <button
                      ref={inspectorOpenDockBtnRef}
                      type="button"
                      className="pill-btn"
                      onClick={() => openThreadInDock(inspectedThread.id)}
                    >
                      <ExternalLink size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Open in Chat</span>
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-expanded={!inspectorCollapsed}
                      aria-controls={!inspectorCollapsed ? "swarm-live-inspector-body" : undefined}
                      aria-label={inspectorCollapsed ? "Expand live lane inspector" : "Collapse live lane inspector"}
                      title={inspectorCollapsed ? "Expand Live Lane Inspector" : "Collapse Live Lane Inspector"}
                      onClick={() => setInspectorCollapsed((v) => !v)}
                    >
                      {inspectorCollapsed ? <ChevronUp size={12} aria-hidden="true" /> : <ChevronDown size={12} aria-hidden="true" />}
                    </button>
                  </div>
                </div>

                {/* Scrollable Live Lane Transcript */}
                {!inspectorCollapsed && (
                  <div
                    id="swarm-live-inspector-body"
                    style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", position: "relative" }}
                  >
                    <div
                      ref={transcriptScrollRef}
                      role="region"
                      tabIndex={0}
                      aria-label={
                        inspectedLane
                          ? `Lane ${inspectedLane.index} live transcript`
                          : "Swarm synthesis transcript"
                      }
                      onWheel={(e) => {
                        if (e.deltaY < 0) {
                          userScrolledUpRef.current = true;
                          isNearBottomRef.current = false;
                          setShowTranscriptJumpLatest(true);
                        }
                      }}
                      onScroll={() => {
                        const el = transcriptScrollRef.current;
                        if (!el) return;
                        if (
                          suppressTranscriptScrollRef.current ||
                          renderedInspectedThreadRef.current !== selectedThreadId
                        ) {
                          lastTranscriptScrollTopRef.current = el.scrollTop;
                          return;
                        }
                        const prevTop = lastTranscriptScrollTopRef.current;
                        lastTranscriptScrollTopRef.current = el.scrollTop;
                        const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
                        const scrollingUp = el.scrollTop < prevTop - 1;
                        if (scrollingUp && dist > 2) {
                          userScrolledUpRef.current = true;
                          isNearBottomRef.current = false;
                          if (selectedThreadId && boundWorkspace === workspaceRoot) {
                            readSwarmViewMemory(workspaceRoot).scrollByThread[selectedThreadId] = {
                              scrollTop: el.scrollTop,
                              nearBottom: false,
                            };
                          }
                          setShowTranscriptJumpLatest(true);
                          return;
                        }
                        const near = (!scrollingUp || dist <= 2) && dist < (userScrolledUpRef.current ? 32 : 64);
                        if (near) userScrolledUpRef.current = false;
                        isNearBottomRef.current = near;
                        if (selectedThreadId && boundWorkspace === workspaceRoot) {
                          readSwarmViewMemory(workspaceRoot).scrollByThread[selectedThreadId] = {
                            scrollTop: el.scrollTop,
                            nearBottom: near,
                          };
                        }
                        setShowTranscriptJumpLatest((p) => (p === !near ? p : !near));
                      }}
                      className="selectable"
                      style={{
                        flex: 1,
                        minHeight: 0,
                        overflowY: "auto",
                        padding: "8px 12px",
                        display: "flex",
                        flexDirection: "column",
                        gap: 8,
                      }}
                    >
                      {inspectedThread.messages.length === 0 ? (
                        <div role="status" style={{ fontSize: "var(--fs-sm)", color: "var(--ink-secondary)", padding: "8px 0" }}>
                          {isInspectedCoordinator
                            ? "No synthesis generated yet. Wait for lanes to complete or click Synthesize."
                            : "Waiting for lane output…"}
                        </div>
                      ) : (
                        inspectedThread.messages.map((msg) => {
                          const timelineBlocks =
                            msg.role === "assistant" ? resolveMessageTimeline(msg) : null;
                          const tcById = new Map((msg.toolCalls ?? []).map((c) => [c.id, c]));
                          return (
                            <div
                              key={msg.id}
                              style={{
                                padding: "7px 10px",
                                borderRadius: 5,
                                background: msg.role === "user" ? "var(--bg-elevated)" : "var(--bg-canvas)",
                                border: "1px solid var(--border-hairline)",
                                display: "flex",
                                flexDirection: "column",
                                gap: 5,
                                minWidth: 0,
                              }}
                            >
                              <div
                                className="mono"
                                style={{
                                  fontSize: "var(--fs-2xs)",
                                  color: msg.role === "user" ? "var(--accent-gold)" : "var(--ink-secondary)",
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "space-between",
                                  gap: 6,
                                  flexWrap: "wrap",
                                  minWidth: 0,
                                }}
                              >
                                <span style={{ minWidth: 0, overflowWrap: "anywhere", wordBreak: "break-word" }}>
                                  {msg.role === "user"
                                    ? inspectedThread.parentThreadId
                                      ? "SUB-AGENT TASK / STEER"
                                      : "LANE TASK / STEER"
                                    : `${msg.modelUsed ?? activeSession.modelId}`}{" "}
                                  · {msg.timestamp}
                                </span>
                                {(msg.tokensUsed || msg.tokensPerSec) && (
                                  <span style={{ flexShrink: 0 }}>
                                    {msg.tokensUsed ? `${formatTokenCount(msg.tokensUsed)}` : ""}
                                    {msg.tokensPerSec ? ` · ${msg.tokensPerSec} t/s` : ""}
                                  </span>
                                )}
                              </div>

                              {msg.retryNotice && (
                                <div
                                  role="status"
                                  className="mono"
                                  style={{
                                    fontSize: "var(--fs-2xs)",
                                    color: "var(--sev-high)",
                                    background: "var(--bg-surface)",
                                    border: "1px solid var(--border-hairline)",
                                    borderRadius: 4,
                                    padding: "3px 6px",
                                  }}
                                >
                                  {msg.retryNotice}
                                </div>
                              )}

                              {msg.role !== "assistant" ? (
                                msg.content ? (
                                  <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-primary)", lineHeight: 1.5, minWidth: 0, overflowWrap: "anywhere" }}>
                                    <RichMarkdown
                                      content={msg.content}
                                      onOpenFileRef={handleOpenFileRef}
                                    />
                                  </div>
                                ) : null
                              ) : (
                                (timelineBlocks ?? []).map((blk) => {
                                  if (blk.kind === "reasoning") {
                                    if (!inspectedThread.config.showReasoningTrace || !blk.text.trim()) return null;
                                    const rKey = `${msg.id}:${blk.id}`;
                                    const rOpen = Boolean(expandedTimelineKeys[rKey]);
                                    const rDomId = `swarm-think-${rKey.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
                                    return (
                                      <div key={blk.id} className="think-trace-block" style={{ minWidth: 0 }}>
                                        <button
                                          type="button"
                                          className={`think-trace-trigger${blk.streaming ? " streaming" : ""}`}
                                          aria-expanded={rOpen}
                                          aria-controls={rOpen ? rDomId : undefined}
                                          onClick={() => toggleTimelineExpanded(rKey, false)}
                                        >
                                          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                                            <ChevronRight
                                              size={11}
                                              aria-hidden="true"
                                              className={`disclosure-chevron ${rOpen ? "open" : ""}`}
                                            />
                                            {blk.streaming ? (
                                              <span className="streaming-dot" aria-hidden="true" style={{ width: 6, height: 6 }} />
                                            ) : (
                                              <Brain size={10} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.72 }} />
                                            )}
                                            <span>
                                              {blk.streaming
                                                ? "Thinking…"
                                                : typeof blk.durationSec === "number" && blk.durationSec > 0
                                                  ? `Thought for ${blk.durationSec.toFixed(1)}s`
                                                  : "Thought"}
                                            </span>
                                          </span>
                                        </button>
                                        {rOpen && (
                                          <div
                                            id={rDomId}
                                            role="region"
                                            tabIndex={0}
                                            aria-label="Lane reasoning trace"
                                            className="think-trace-body disclosure-body selectable"
                                          >
                                            {blk.text}
                                          </div>
                                        )}
                                      </div>
                                    );
                                  }

                                  if (blk.kind === "exchange") {
                                    const exKey = `ex:${blk.id}`;
                                    const exOpen = Boolean(expandedTimelineKeys[exKey]);
                                    const exDomId = `swarm-ex-${blk.id.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
                                    const dirVerb =
                                      blk.direction === "received"
                                        ? "From"
                                        : blk.direction === "sent"
                                          ? "To"
                                          : blk.direction === "broadcast"
                                            ? "Broadcast"
                                            : "Steering";
                                    const peerThreadMatch = blk.peerThreadId
                                      ? threads.find((th) => th.id === blk.peerThreadId)
                                      : undefined;
                                    return (
                                      <div
                                        key={blk.id}
                                        className={`peer-exchange-row dir-${blk.direction}${exOpen ? " is-expanded" : ""}`}
                                        onContextMenu={(e) => {
                                          e.preventDefault();
                                          e.stopPropagation();
                                          setLaneCtxMenu({
                                            x: e.clientX,
                                            y: e.clientY,
                                            label: `${dirVerb} ${blk.peerLabel} exchange actions`,
                                            items: [
                                              {
                                                id: "copy-ex",
                                                label: "Copy Peer Exchange",
                                                icon: <Copy size={12} />,
                                                onSelect: () => {
                                                  const text = `[${blk.topic}] ${dirVerb} ${blk.peerLabel}: ${blk.title}\n${blk.content}`;
                                                  void copyTextToClipboard(text).then((ok) => {
                                                    if (!mountedRef.current) return;
                                                    pushToast(ok ? "info" : "error", ok ? "Copied peer exchange" : "Copy failed");
                                                  });
                                                },
                                              },
                                              ...(peerThreadMatch
                                                ? [
                                                    {
                                                      id: "inspect-peer",
                                                      label: `Inspect ${peerThreadMatch.title}`,
                                                      icon: <ExternalLink size={12} />,
                                                      onSelect: () => inspectLaneFromDag(peerThreadMatch.id),
                                                    },
                                                  ]
                                                : []),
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
                                            title={`${dirVerb} ${blk.peerLabel} [${blk.topic}] — ${blk.title}`}
                                            onClick={() => toggleTimelineExpanded(exKey, false)}
                                            style={{ flex: 1, minWidth: 0 }}
                                          >
                                            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                                              {blk.direction === "received" ? (
                                                <ArrowDownLeft size={11} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                                              ) : blk.direction === "sent" ? (
                                                <ArrowUpRight size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                                              ) : blk.direction === "broadcast" ? (
                                                <Radio size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                                              ) : (
                                                <Compass size={11} aria-hidden="true" color="var(--agent-think)" style={{ flexShrink: 0 }} />
                                              )}
                                              <span
                                                className="mono"
                                                style={{
                                                  fontWeight: 600,
                                                  color: "var(--ink-primary)",
                                                  maxWidth: "min(calc(150px * var(--ui-zoom, 1)), 48%)",
                                                  overflow: "hidden",
                                                  textOverflow: "ellipsis",
                                                  whiteSpace: "nowrap",
                                                  flexShrink: 1,
                                                  minWidth: 0,
                                                }}
                                              >
                                                {blk.direction === "steering"
                                                  ? "Steering"
                                                  : `${dirVerb} ${blk.peerLabel}${blk.actorLabel && blk.actorLabel !== blk.peerLabel ? ` (${blk.actorLabel})` : ""}`}
                                              </span>
                                              <span className="meta-chip mono" style={{ flexShrink: 0, fontSize: "var(--fs-2xs)" }}>
                                                {blk.deliveredLive ? "live" : "queued"}
                                              </span>
                                              <span style={{ color: "var(--ink-muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0, flex: 1 }}>
                                                {blk.title}
                                              </span>
                                            </span>
                                            <ChevronRight
                                              size={10}
                                              aria-hidden="true"
                                              className={`disclosure-chevron ${exOpen ? "open" : ""}`}
                                              style={{ opacity: 0.65, flexShrink: 0 }}
                                            />
                                          </button>
                                          {blk.direction === "received" &&
                                            blk.deliveredLive === false &&
                                            inspectedThread &&
                                            !activeRunIdsByThread[inspectedThread.id] &&
                                            !compactingThreads[inspectedThread.id] && (
                                              <button
                                                type="button"
                                                className="tool-inline-action"
                                                style={{ flexShrink: 0 }}
                                                onClick={() => {
                                                  useWorkbenchStore.getState().sendUserMessage(
                                                    `Act on the queued peer handoff from ${blk.peerLabel}: "${blk.title}".`,
                                                    { targetThreadId: inspectedThread.id }
                                                  );
                                                }}
                                                title="Wake this lane now to process the queued handoff"
                                              >
                                                Wake
                                              </button>
                                            )}
                                          {peerThreadMatch && (
                                            <button
                                              type="button"
                                              className="tool-inline-action"
                                              style={{ flexShrink: 0, marginRight: 4 }}
                                              onClick={() => inspectLaneFromDag(peerThreadMatch.id)}
                                              title={`Inspect peer stream ${peerThreadMatch.title}`}
                                              aria-label={`Inspect peer stream ${peerThreadMatch.title}`}
                                            >
                                              Inspect
                                            </button>
                                          )}
                                        </div>
                                        {exOpen && (
                                          <div
                                            id={exDomId}
                                            role="region"
                                            tabIndex={0}
                                            aria-label={`${dirVerb} ${blk.peerLabel} handoff details`}
                                            className="peer-exchange-body disclosure-body selectable"
                                          >
                                            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, marginBottom: 4 }}>
                                              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                                [{blk.topic}] {blk.peerLabel}{blk.timestamp ? ` · ${blk.timestamp}` : ""}
                                              </span>
                                              <button
                                                type="button"
                                                className="code-action-btn"
                                                aria-label={`Copy exchange ${blk.title}`}
                                                onClick={() =>
                                                  void copyTextToClipboard(`[${blk.topic}] ${blk.title}\n${blk.content}`).then((ok) => {
                                                    if (!mountedRef.current) return;
                                                    pushToast(ok ? "info" : "error", ok ? "Copied peer exchange" : "Copy failed");
                                                  })
                                                }
                                              >
                                                <Copy size={9} aria-hidden="true" />
                                                Copy
                                              </button>
                                            </div>
                                            <div>{blk.content}</div>
                                            {blk.fileRefs && blk.fileRefs.length > 0 && (
                                              <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 6 }}>
                                                {blk.fileRefs.map((refPath) => (
                                                  <button
                                                    key={refPath}
                                                    type="button"
                                                    className="code-action-btn"
                                                    title={`Open ${refPath}`}
                                                    style={{ maxWidth: "100%", overflow: "hidden" }}
                                                    onClick={() => void openWorkspaceFileRef(refPath)}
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

                                  if (blk.kind === "text") {
                                    if (!blk.text.trim()) return null;
                                    return (
                                      <div key={blk.id} style={{ fontSize: "var(--fs-sm)", color: "var(--ink-primary)", lineHeight: 1.5, minWidth: 0, overflowWrap: "anywhere" }}>
                                        <RichMarkdown
                                          content={blk.text}
                                          onOpenFileRef={handleOpenFileRef}
                                        />
                                      </div>
                                    );
                                  }

                                  const tc = tcById.get(blk.toolCallId);
                                  if (!tc) return null;
                                  const pres = formatToolPresentation(tc);
                                  const dotClass =
                                    tc.status === "success"
                                      ? "ok"
                                      : tc.status === "running"
                                        ? "running"
                                        : tc.status === "blocked" || tc.status === "awaiting-approval"
                                          ? "warn"
                                          : "err";
                                  return (
                                    <div
                                      key={tc.id}
                                      className={`tool-trace-row${tc.status === "awaiting-approval" ? " is-approval" : tc.status === "error" ? " is-error" : tc.status === "blocked" ? " is-blocked" : ""}`}
                                      style={{
                                        padding: "4px 7px",
                                        fontSize: "var(--fs-2xs)",
                                        display: "flex",
                                        flexDirection: "column",
                                        gap: 4,
                                        minWidth: 0,
                                      }}
                                    >
                                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap", minWidth: 0 }}>
                                        <span
                                          style={{
                                            display: "inline-flex",
                                            alignItems: "center",
                                            gap: 5,
                                            color: "var(--ink-primary)",
                                            fontWeight: 500,
                                            minWidth: 0,
                                            flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)",
                                            overflowWrap: "anywhere",
                                            wordBreak: "break-word",
                                          }}
                                        >
                                          <span className={`status-dot ${dotClass}`} aria-hidden="true" />
                                          <span className="mono" style={{ fontWeight: 600 }}>{pres.verb}</span>
                                          {pres.target && (
                                            <span className="mono" style={{ color: "var(--ink-secondary)" }}>{pres.target}</span>
                                          )}
                                        </span>
                                          <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0, flexWrap: "wrap" }}>
                                            {tc.subThreadId && threads.some((t) => t.id === tc.subThreadId) && (() => {
                                              const subPendingApproval = getPendingApprovalForThread(
                                                tc.subThreadId!,
                                                threads
                                              );
                                              const subNeedsApproval = Boolean(subPendingApproval);
                                              const subRun = Boolean(
                                                activeRunIdsByThread[tc.subThreadId!] ||
                                                  compactingThreads[tc.subThreadId!]
                                              );
                                              return (
                                                <>
                                                  <button
                                                    type="button"
                                                    className="code-action-btn"
                                                    style={
                                                      subNeedsApproval
                                                        ? {
                                                            color: "var(--sev-high)",
                                                            borderColor: "color-mix(in srgb, var(--sev-high) 45%, transparent)",
                                                          }
                                                        : undefined
                                                    }
                                                    aria-label={
                                                      subNeedsApproval
                                                        ? `Sub-agent ${tc.summary} needs tool approval`
                                                        : subRun
                                                          ? `Inspect or steer sub-agent ${tc.summary}`
                                                          : `Inspect sub-agent ${tc.summary}`
                                                    }
                                                    onClick={() => {
                                                      useWorkbenchStore
                                                        .getState()
                                                        .focusAgentStage({
                                                          threadId:
                                                            subPendingApproval?.threadId ?? tc.subThreadId!,
                                                        });
                                                      restoreFocusRaf(
                                                        () =>
                                                          document.querySelector<HTMLElement>(
                                                            ".agent-dock textarea"
                                                          ),
                                                        () => lanesTabRef.current
                                                      );
                                                    }}
                                                  >
                                                    {subNeedsApproval
                                                      ? "Approval needed →"
                                                      : subRun
                                                        ? "Inspect / Steer →"
                                                        : "Inspect →"}
                                                  </button>
                                                  {subRun && (
                                                    <button
                                                      type="button"
                                                      className="code-action-btn"
                                                      style={{ color: "var(--sev-critical)" }}
                                                      aria-label={`Stop sub-agent ${tc.summary}`}
                                                      onClick={() => {
                                                        useWorkbenchStore
                                                          .getState()
                                                          .stopThreadRun(tc.subThreadId!);
                                                        restoreFocusRaf(
                                                          () => composerInputRef.current,
                                                          () => lanesTabRef.current,
                                                          true
                                                        );
                                                      }}
                                                    >
                                                      Stop
                                                    </button>
                                                  )}
                                                </>
                                              );
                                            })()}
                                            {typeof tc.durationMs === "number" && tc.durationMs > 0 && (
                                              <span className="mono" style={{ color: "var(--ink-muted)" }}>
                                                {tc.durationMs >= 1000 ? `${(tc.durationMs / 1000).toFixed(1)}s` : `${tc.durationMs}ms`}
                                              </span>
                                            )}
                                            {tc.status !== "awaiting-approval" && (tc.outputPreview || tc.argsPreview) && (
                                              <button
                                                type="button"
                                                className="code-action-btn"
                                                aria-expanded={Boolean(expandedTimelineKeys[`tc:${tc.id}`])}
                                                onClick={() => toggleTimelineExpanded(`tc:${tc.id}`, false)}
                                              >
                                                {expandedTimelineKeys[`tc:${tc.id}`] ? "Hide" : "Output"}
                                              </button>
                                            )}
                                          </div>
                                      </div>
                                      {expandedTimelineKeys[`tc:${tc.id}`] && tc.status !== "awaiting-approval" && (tc.outputPreview || tc.argsPreview) && (
                                        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                                          {tc.argsPreview && (
                                            <pre
                                              role="region"
                                              tabIndex={0}
                                              aria-label={`${tc.toolName} arguments`}
                                              className="mono selectable"
                                              style={{
                                                margin: 0,
                                                padding: "4px 6px",
                                                borderRadius: 4,
                                                background: "var(--bg-void)",
                                                border: "1px solid var(--border-hairline)",
                                                fontSize: "var(--fs-2xs)",
                                                color: "var(--ink-muted)",
                                                whiteSpace: "pre-wrap",
                                                overflowWrap: "anywhere",
                                                maxHeight: "calc(100px * var(--ui-zoom, 1))",
                                                overflowY: "auto",
                                              }}
                                            >
                                              {tc.argsPreview}
                                            </pre>
                                          )}
                                          {tc.outputPreview && (() => {
                                            const fullLoaded = loadedToolOutputs[tc.id];
                                            const displayedOutput = fullLoaded ?? tc.outputPreview;
                                            const canLoadFull = Boolean(tc.outputTruncated && fullLoaded === undefined && isTauriRuntime());
                                            const isLoadingFull = loadingToolOutputId === tc.id;
                                            return (
                                            <>
                                              {canLoadFull && (
                                                <div style={{ display: "flex", justifyContent: "flex-end" }}>
                                                  <button
                                                    type="button"
                                                    className="code-action-btn"
                                                    disabled={isLoadingFull}
                                                    onClick={() => void loadFullSwarmToolOutput(tc.id)}
                                                  >
                                                    {isLoadingFull ? "Loading…" : "Full"}
                                                  </button>
                                                </div>
                                              )}
                                              <pre
                                                role="region"
                                                tabIndex={0}
                                                aria-label={`${tc.toolName} output`}
                                                className="mono selectable"
                                                style={{
                                                  margin: 0,
                                                  padding: "4px 6px",
                                                  borderRadius: 4,
                                                  background: "var(--bg-void)",
                                                  border: "1px solid var(--border-hairline)",
                                                  fontSize: "var(--fs-2xs)",
                                                  color: "var(--ink-secondary)",
                                                  whiteSpace: "pre-wrap",
                                                  overflowWrap: "anywhere",
                                                  maxHeight: fullLoaded !== undefined
                                                    ? "calc(300px * var(--ui-zoom, 1))"
                                                    : "calc(140px * var(--ui-zoom, 1))",
                                                  overflowY: "auto",
                                                }}
                                              >
                                                {displayedOutput}
                                              </pre>
                                              {(() => {
                                                const links = extractUniqueOutputFileLinks(
                                                  displayedOutput,
                                                  workspaceRoot,
                                                  { maxLinks: 4, canonicalWorkspaceRoot, mountedFolders }
                                                );
                                                if (links.length === 0) return null;
                                                return (
                                                  <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                                                    {links.map((lnk) => (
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
                                            </>
                                            );
                                          })()}
                                          {(() => {
                                            const blockedHost = extractBlockedScopeHost(tc);
                                            if (!blockedHost || !selectedThreadId) return null;
                                            return (
                                              <button
                                                type="button"
                                                className="pill-btn gold-outline"
                                                style={{ alignSelf: "flex-start" }}
                                                onClick={() => {
                                                  const stNow = useWorkbenchStore.getState();
                                                  stNow.addScopeRule(
                                                    blockedHost,
                                                    "allow",
                                                    `Allowed from Swarm Inspector (${tc.toolName})`
                                                  );
                                                  pushToast("success", `Added ${blockedHost} to Rules of Engagement scope`);
                                                  const retryMsg = `Authorized ${blockedHost} in Rules of Engagement scope. Please retry ${tc.toolName} and continue.`;
                                                  if (stNow.activeRunIdsByThread[selectedThreadId]) {
                                                    void stNow.steerActiveAgentRun(retryMsg, selectedThreadId);
                                                  } else if (!stNow.compactingThreads[selectedThreadId]) {
                                                    stNow.sendUserMessage(retryMsg, {
                                                      targetThreadId: selectedThreadId,
                                                      skipContextChips: true,
                                                    });
                                                  }
                                                }}
                                              >
                                                <Shield size={10} aria-hidden="true" />
                                                <span>Allow {blockedHost} in Scope &amp; Retry</span>
                                              </button>
                                            );
                                          })()}
                                        </div>
                                      )}
                                      {tc.status === "awaiting-approval" && tc.approvalId && (
                                        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                                          {tc.argsPreview && (
                                            <pre
                                              role="region"
                                              tabIndex={0}
                                              aria-label={`${tc.toolName} approval arguments`}
                                              className="mono selectable"
                                              style={{
                                                margin: 0,
                                                padding: "5px 6px",
                                                borderRadius: 4,
                                                background: "var(--bg-void)",
                                                border: "1px solid var(--border-hairline)",
                                                fontSize: "var(--fs-2xs)",
                                                color: "var(--ink-secondary)",
                                                whiteSpace: "pre-wrap",
                                                overflowWrap: "anywhere",
                                                maxHeight: "calc(110px * var(--ui-zoom, 1))",
                                                overflowY: "auto",
                                              }}
                                            >
                                              {tc.argsPreview}
                                            </pre>
                                          )}
                                          <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                                            <button
                                              type="button"
                                              className="pill-btn gold"
                                              aria-label={`Approve ${tc.toolName}`}
                                              onClick={() => {
                                                resolveToolApproval(tc.approvalId!, true);
                                                setDenyFeedbackApprovalId(null);
                                                setDenyFeedbackText("");
                                                restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
                                              }}
                                            >
                                              Approve
                                            </button>
                                            <button
                                              type="button"
                                              className="pill-btn gold-outline"
                                              aria-label={`Approve ${tc.toolName} and switch lane to Full Auto`}
                                              onClick={() => {
                                                setDenyFeedbackApprovalId(null);
                                                setDenyFeedbackText("");
                                                void approveAndEnableFullAuto(tc.approvalId!, inspectedThread.id);
                                                pushToast("info", `${inspectedThread.title} switched to Full Auto (∞)`);
                                                restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
                                              }}
                                            >
                                              Allow &amp; Full Auto
                                            </button>
                                            <button
                                              type="button"
                                              className="pill-btn"
                                              aria-label={`Deny ${tc.toolName}`}
                                              onClick={() => {
                                                resolveToolApproval(tc.approvalId!, false);
                                                setDenyFeedbackApprovalId(null);
                                                setDenyFeedbackText("");
                                                restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
                                              }}
                                            >
                                              Deny
                                            </button>
                                            <button
                                              type="button"
                                              className={`pill-btn ${denyFeedbackApprovalId === tc.approvalId ? "gold-outline" : ""}`}
                                              aria-expanded={denyFeedbackApprovalId === tc.approvalId}
                                              aria-label={`Deny ${tc.toolName} with steering feedback`}
                                              title="Reject this tool call and tell the worker lane how to adjust"
                                              onClick={() => {
                                                setDenyFeedbackApprovalId((cur) =>
                                                  cur === tc.approvalId ? null : tc.approvalId!
                                                );
                                                setDenyFeedbackText("");
                                              }}
                                            >
                                              Deny &amp; Steer…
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
                                                    restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
                                                  } else if (e.key === "Escape") {
                                                    e.preventDefault();
                                                    e.stopPropagation();
                                                    e.nativeEvent.stopPropagation();
                                                    setDenyFeedbackApprovalId(null);
                                                    setDenyFeedbackText("");
                                                    restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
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
                                                  restoreFocusRaf(() => composerInputRef.current, () => lanesTabRef.current);
                                                }}
                                              >
                                                Send
                                              </button>
                                            </div>
                                          )}
                                        </div>
                                      )}
                                      {(() => {
                                        const safeFile =
                                          tc.filePath && tc.toolName !== "fs_delete_file" && tc.toolName !== "fs_create_dir"
                                            ? resolvePathWithinWorkspaceOrMounts(
                                                workspaceRoot,
                                                canonicalWorkspaceRoot,
                                                mountedFolders,
                                                tc.filePath
                                              )
                                            : null;
                                        if (!safeFile && !tc.checkpointId) return null;
                                        const chkId = tc.checkpointId ?? null;
                                        const chkRecord = chkId ? checkpointById.get(chkId) : undefined;
                                        const isReverted = !!chkRecord?.reverted;
                                        const isConfirmingRevert =
                                          !!chkId &&
                                          pendingRevertCheckpointId === chkId &&
                                          !isReverted &&
                                          !isInspectedRunning;
                                        return (
                                          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                                            <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                                              {safeFile && (
                                                <button
                                                  type="button"
                                                  className="code-action-btn"
                                                  aria-label={`Open ${tc.filePath}`}
                                                  title={`Open ${tc.filePath}`}
                                                  onClick={() => void openFileAtLine(safeFile, 1)}
                                                >
                                                  <FileCode size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                                  <span>{pathBasename(safeFile)}</span>
                                                </button>
                                              )}
                                              {chkId && (
                                                <>
                                                  <button
                                                    type="button"
                                                    className="code-action-btn"
                                                    aria-label={`View checkpoint diff for ${tc.toolName}`}
                                                    onClick={() => void openCheckpointDiff(chkId)}
                                                  >
                                                    <FileDiff size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                                    <span>Diff</span>
                                                  </button>
                                                  <button
                                                    ref={(el) => {
                                                      revertChkBtnRefs.current[chkId] = el;
                                                    }}
                                                    type="button"
                                                    className={`code-action-btn ${isConfirmingRevert ? "gold" : ""}`}
                                                    disabled={revertingCheckpoints || anyAgentRunning}
                                                    aria-expanded={!isReverted ? isConfirmingRevert : undefined}
                                                    aria-controls={!isReverted && isConfirmingRevert ? `swarm-revert-confirm-${chkId}` : undefined}
                                                    aria-label={isReverted ? `Re-apply reverted checkpoint for ${tc.toolName}` : `Revert checkpoint for ${tc.toolName}`}
                                                    title={
                                                      isReverted
                                                        ? "Re-apply reverted checkpoint"
                                                        : revertingCheckpoints
                                                          ? "Checkpoint revert in progress"
                                                          : anyAgentRunning
                                                            ? "Wait for active agent turns to finish before reverting"
                                                            : "Restore file to pre-edit checkpoint"
                                                    }
                                                    onClick={() => {
                                                      if (isReverted) {
                                                        void reapplyCheckpointById(chkId);
                                                      } else {
                                                        setPendingRevertCheckpointId((cur) => (cur === chkId ? null : chkId));
                                                      }
                                                    }}
                                                  >
                                                    <RotateCcw size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                                    <span>{isReverted ? "Re-apply" : "Revert"}</span>
                                                  </button>
                                                </>
                                              )}
                                            </div>
                                            {isConfirmingRevert && chkId && (
                                              <div
                                                id={`swarm-revert-confirm-${chkId}`}
                                                role="alert"
                                                onKeyDown={(e) => {
                                                  if (e.key === "Escape") {
                                                    e.preventDefault();
                                                    e.stopPropagation();
                                                    e.nativeEvent.stopPropagation();
                                                    setPendingRevertCheckpointId(null);
                                                    restoreFocusRaf(
                                                      () => revertChkBtnRefs.current[chkId],
                                                      () => composerInputRef.current ?? lanesTabRef.current
                                                    );
                                                  }
                                                }}
                                                style={{
                                                  padding: "5px 7px",
                                                  borderRadius: 4,
                                                  background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                                                  border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                                                  display: "flex",
                                                  alignItems: "center",
                                                  justifyContent: "space-between",
                                                  gap: 6,
                                                  flexWrap: "wrap",
                                                  fontSize: "var(--fs-2xs)",
                                                }}
                                              >
                                                <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                                                  Revert <strong>{tc.filePath ? pathBasename(tc.filePath) : tc.toolName}</strong> to pre-edit checkpoint?
                                                </span>
                                                <div style={{ display: "inline-flex", gap: 4, flexShrink: 0 }}>
                                                  <button
                                                    type="button"
                                                    className="pill-btn"
                                                    autoFocus
                                                    style={{ padding: "1px 6px", fontSize: "var(--fs-2xs)" }}
                                                    onClick={() => {
                                                      setPendingRevertCheckpointId(null);
                                                      restoreFocusRaf(
                                                        () => revertChkBtnRefs.current[chkId],
                                                        () => composerInputRef.current ?? lanesTabRef.current
                                                      );
                                                    }}
                                                  >
                                                    Cancel
                                                  </button>
                                                  <button
                                                    type="button"
                                                    className="pill-btn danger"
                                                    disabled={revertingCheckpoints || anyAgentRunning}
                                                    style={{
                                                      padding: "1px 6px",
                                                      fontSize: "var(--fs-2xs)",
                                                    }}
                                                    onClick={async () => {
                                                      if (revertingCheckpoints || anyAgentRunning) return;
                                                      const targetLabel = tc.filePath ? pathBasename(tc.filePath) : tc.toolName;
                                                      setPendingRevertCheckpointId(null);
                                                      try {
                                                        await revertCheckpointById(chkId);
                                                        if (!mountedRef.current) return;
                                                        const revertedNow = useWorkbenchStore
                                                          .getState()
                                                          .checkpoints.find((c) => c.id === chkId)?.reverted;
                                                        announce(
                                                          revertedNow
                                                            ? `Reverted checkpoint for ${targetLabel}`
                                                            : `Could not revert checkpoint for ${targetLabel}`
                                                        );
                                                      } finally {
                                                        if (mountedRef.current) {
                                                          restoreFocusRaf(
                                                            () => composerInputRef.current,
                                                            () => lanesTabRef.current,
                                                            true
                                                          );
                                                        }
                                                      }
                                                    }}
                                                  >
                                                    Confirm Revert
                                                  </button>
                                                </div>
                                              </div>
                                            )}
                                          </div>
                                        );
                                      })()}
                                    </div>
                                  );
                                })
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>

                    {showTranscriptJumpLatest && (inspectedThread.messages.length ?? 0) > 0 && (
                      <button
                        type="button"
                        className="pill-btn gold"
                        onClick={() => {
                          userScrolledUpRef.current = false;
                          isNearBottomRef.current = true;
                          setShowTranscriptJumpLatest(false);
                          const el = transcriptScrollRef.current;
                          if (el) {
                            el.scrollTop = el.scrollHeight;
                            lastTranscriptScrollTopRef.current = el.scrollTop;
                            if (selectedThreadId) {
                              readSwarmViewMemory(workspaceRoot).scrollByThread[selectedThreadId] = {
                                scrollTop: el.scrollTop,
                                nearBottom: true,
                              };
                            }
                          }
                        }}
                        style={{
                          position: "absolute",
                          right: 14,
                          bottom: 46,
                          zIndex: 10,
                          boxShadow: "var(--shadow-popover)",
                        }}
                      >
                        <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>{isInspectedRunning ? "Follow live" : "Scroll to latest"}</span>
                      </button>
                    )}

                    {/* Direct Lane Resume / Live Mid-Turn Steering Composer */}
                    <div
                      style={{
                        padding: "6px 10px",
                        borderTop: "1px solid var(--border-hairline)",
                        background: "var(--bg-void)",
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        flexShrink: 0,
                      }}
                    >
                      <input
                        ref={composerInputRef}
                        type="text"
                        className="field-input"
                        aria-label={
                          isInspectedRunning
                            ? "Send live mid-turn steering note to running lane"
                            : inspectedLane
                              ? `Resume or steer Lane ${inspectedLane.index}`
                              : isInspectedSubagent
                                ? `Send follow-up prompt to sub-agent ${inspectedThread?.title ?? ""}`
                                : "Follow up with Swarm Synthesis Coordinator"
                        }
                        placeholder={
                          isInspectedCompacting
                            ? "Compacting lane history…"
                            : isInspectedRunning
                              ? "Send live mid-turn steering note to running lane…"
                              : inspectedLane
                                ? `Resume or steer Lane ${inspectedLane.index} (leave blank to auto-continue)…`
                                : isInspectedSubagent
                                  ? "Send a follow-up prompt to this sub-agent…"
                                  : "Ask coordinator a synthesis follow-up (or leave blank to Re-Synthesize)…"
                        }
                        disabled={isInspectedCompacting || steeringLaneBusy}
                        value={followUpText}
                        onChange={(e) => setFollowUpText(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && !isImeComposing(e)) {
                            e.preventDefault();
                            void handleFollowUpSubmit();
                          }
                        }}
                        style={{ flex: 1, minWidth: 0 }}
                      />
                      <button
                        type="button"
                        className="pill-btn gold"
                        disabled={
                          isInspectedCompacting ||
                          steeringLaneBusy ||
                          ((isInspectedRunning || isInspectedSubagent) && !followUpText.trim())
                        }
                        onClick={() => void handleFollowUpSubmit()}
                        style={{ flexShrink: 0 }}
                      >
                        <Send size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>
                          {isInspectedCompacting
                            ? "Compacting…"
                            : isInspectedRunning
                              ? steeringLaneBusy
                                ? "Steering…"
                                : "Steer Live"
                              : inspectedLane
                                ? followUpText.trim()
                                  ? "Steer Lane"
                                  : "Resume"
                                : isInspectedSubagent
                                  ? "Send"
                                  : followUpText.trim()
                                    ? "Send"
                                    : "Synthesize"}
                        </span>
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}
      <ContextMenu
        open={Boolean(laneCtxMenu)}
        x={laneCtxMenu?.x ?? 0}
        y={laneCtxMenu?.y ?? 0}
        items={laneCtxMenu?.items ?? []}
        ariaLabel={laneCtxMenu?.label ?? "Swarm lane actions"}
        onClose={() => setLaneCtxMenu(null)}
      />
    </div>
  );
};
