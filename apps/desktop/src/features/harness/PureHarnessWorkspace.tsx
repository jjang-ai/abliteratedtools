// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowUpRight,
  Brain,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Circle,
  Clock,
  Copy,
  ExternalLink,
  FileCode,
  FileDiff,
  FolderOpen,
  Image as ImageIcon,
  Layers,
  ListChecks,
  Maximize2,
  PanelLeftOpen,
  PanelRightClose,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { useShallow } from "zustand/react/shallow";
import { resolvePathWithinWorkspaceOrMounts } from "@/lib/pathUtils";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { AgentDock } from "@/features/agent/AgentDock";
import { CenterWorkbench } from "@/features/workbench/CenterWorkbench";
import { WorkspaceTreeRail } from "@/features/workspaces/WorkspaceTreeRail";
import { ipc } from "@/lib/ipc";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { formatChordForDisplay, resolveChord } from "@/lib/keybindings";
import { joinPath, pathBasename, pathsEqualCrossPlatform, relativeToRoot } from "@/lib/pathUtils";
import { extractUniqueOutputFileLinks } from "@/lib/terminalFileLinks";
import { buildBgProcessContextChip } from "@/lib/contextChips";
import {
  extractBlockedScopeHost,
  formatToolPresentation,
  getPendingApprovalForThread,
} from "@/lib/toolPresentation";
import { useI18n } from "@/hooks/useI18n";
import { isImeComposing } from "@/lib/ime";
import type { ToolCallCard } from "@abliterated/contracts";

function isProcInCurrentWorkspace(
  procCwd: string,
  workspaceRoot: string,
  canonicalWorkspaceRoot?: string | null,
  mountedFolders?: ReadonlyArray<{ path: string; canonicalPath?: string | null }>
): boolean {
  if (!workspaceRoot || !procCwd) return true;
  if (pathsEqualCrossPlatform(procCwd, workspaceRoot)) return true;
  if (canonicalWorkspaceRoot && pathsEqualCrossPlatform(procCwd, canonicalWorkspaceRoot)) return true;
  return (
    resolvePathWithinWorkspaceOrMounts(
      workspaceRoot,
      canonicalWorkspaceRoot,
      mountedFolders ?? [],
      procCwd
    ) !== null
  );
}

type InspectorTabId = "trajectory" | "plan" | "changes" | "swarm";

interface TrajectoryStep {
  stepNumber: number;
  messageId: string;
  timestamp: string;
  tool: ToolCallCard;
}

export const PureHarnessWorkspace: React.FC = () => {
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    threads,
    activeThreadId,
    activeRunIdsByThread,
    swarmSessions,
    intentNodes,
    findings,
    sastDiagnostics,
    mountedFolders,
    scopeRules,
    checkpoints,
    gitSummary,
    auditRadarBatches,
    bgProcesses,
    workspaceMemories,
    blackboardEntries,
    bgLogRefreshNonce,
    agentActivity,
    compactingThreads,
    harnessInspectorTab,
    harnessLeftW,
    harnessRightW,
    setHarnessInspectorTab,
    setHarnessLeftWidth,
    setHarnessRightWidth,
    requestScrollToToolCall,
    mergeIntoActiveThread,
    postBlackboardNote,
    sendNoteToThread,
    deleteBlackboardEntry,
    clearBlackboard,
    openWorkspace,
    leftOpen,
    rightOpen,
    harnessPeekOpen,
    newFilePromptOpen,
    pendingCloseConfirm,
    openTabs,
    activeTabId,
    settings,
    setLeftOpen,
    setRightOpen,
    setShellMode,
    setHarnessPeekOpen,
    focusAgentStage,
    selectSwarmSession,
    deleteSwarmSession,
    stopSwarm,
    resumeSwarmLane,
    openWorkspaceFileRef,
    openDiffTab,
    openSpecialTab,
    setRepeaterDraft,
    setBottomOpen,
    setActiveBottomTab,
    setSelectedBgProcessId,
    startBgProcess,
    stopBgProcess,
    pruneExitedBgProcesses,
    refreshBgProcesses,
    revertCheckpointById,
    reapplyCheckpointById,
    mountExternalFolder,
    unmountExternalFolder,
    addScopeRule,
    updateScopeRule,
    toggleScopeRule,
    removeScopeRule,
    createFinding,
    promoteSastToFinding,
    deleteFinding,
    setSastDiagnostics,
    refreshWorkspaceSastDiagnostics,
    attachContextChip,
    refreshWorkspaceMemories,
    upsertWorkspaceMemory,
    deleteWorkspaceMemory,
    updateActiveAgentConfig,
    resolveToolApproval,
    approveAndEnableFullAuto,
    toggleThreadTodoItem,
    addThreadTodoItem,
    removeThreadTodoItem,
    clearCompletedThreadTodos,
    announce,
    pushToast,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      threads: s.threads,
      activeThreadId: s.activeThreadId,
      activeRunIdsByThread: s.activeRunIdsByThread,
      swarmSessions: s.swarmSessions,
      intentNodes: s.intentNodes,
      findings: s.findings,
      sastDiagnostics: s.sastDiagnostics,
      mountedFolders: s.mountedFolders,
      scopeRules: s.scopeRules,
      checkpoints: s.checkpoints,
      gitSummary: s.gitSummary,
      auditRadarBatches: s.auditRadarBatches,
      bgProcesses: s.bgProcesses,
      workspaceMemories: s.workspaceMemories,
      blackboardEntries: s.blackboardEntries,
      bgLogRefreshNonce: s.bgLogRefreshNonce,
      agentActivity: s.agentActivity,
      compactingThreads: s.compactingThreads,
      harnessInspectorTab: s.harnessInspectorTab,
      harnessLeftW: s.harnessLeftWidth,
      harnessRightW: s.harnessRightWidth,
      setHarnessInspectorTab: s.setHarnessInspectorTab,
      setHarnessLeftWidth: s.setHarnessLeftWidth,
      setHarnessRightWidth: s.setHarnessRightWidth,
      requestScrollToToolCall: s.requestScrollToToolCall,
      mergeIntoActiveThread: s.mergeIntoActiveThread,
      postBlackboardNote: s.postBlackboardNote,
      sendNoteToThread: s.sendNoteToThread,
      deleteBlackboardEntry: s.deleteBlackboardEntry,
      clearBlackboard: s.clearBlackboard,
      openWorkspace: s.openWorkspace,
      leftOpen: s.leftOpen,
      rightOpen: s.rightOpen,
      harnessPeekOpen: s.harnessPeekOpen,
      newFilePromptOpen: s.newFilePromptOpen,
      pendingCloseConfirm: s.pendingCloseConfirm,
      openTabs: s.openTabs,
      activeTabId: s.activeTabId,
      settings: s.settings,
      setLeftOpen: s.setLeftOpen,
      setRightOpen: s.setRightOpen,
      setShellMode: s.setShellMode,
      setHarnessPeekOpen: s.setHarnessPeekOpen,
      focusAgentStage: s.focusAgentStage,
      selectSwarmSession: s.selectSwarmSession,
      deleteSwarmSession: s.deleteSwarmSession,
      stopSwarm: s.stopSwarm,
      resumeSwarmLane: s.resumeSwarmLane,
      openWorkspaceFileRef: s.openWorkspaceFileRef,
      openDiffTab: s.openDiffTab,
      openSpecialTab: s.openSpecialTab,
      setRepeaterDraft: s.setRepeaterDraft,
      setBottomOpen: s.setBottomOpen,
      setActiveBottomTab: s.setActiveBottomTab,
      setSelectedBgProcessId: s.setSelectedBgProcessId,
      startBgProcess: s.startBgProcess,
      stopBgProcess: s.stopBgProcess,
      pruneExitedBgProcesses: s.pruneExitedBgProcesses,
      refreshBgProcesses: s.refreshBgProcesses,
      revertCheckpointById: s.revertCheckpointById,
      reapplyCheckpointById: s.reapplyCheckpointById,
      mountExternalFolder: s.mountExternalFolder,
      unmountExternalFolder: s.unmountExternalFolder,
      addScopeRule: s.addScopeRule,
      updateScopeRule: s.updateScopeRule,
      toggleScopeRule: s.toggleScopeRule,
      removeScopeRule: s.removeScopeRule,
      createFinding: s.createFinding,
      promoteSastToFinding: s.promoteSastToFinding,
      deleteFinding: s.deleteFinding,
      setSastDiagnostics: s.setSastDiagnostics,
      refreshWorkspaceSastDiagnostics: s.refreshWorkspaceSastDiagnostics,
      attachContextChip: s.attachContextChip,
      refreshWorkspaceMemories: s.refreshWorkspaceMemories,
      upsertWorkspaceMemory: s.upsertWorkspaceMemory,
      deleteWorkspaceMemory: s.deleteWorkspaceMemory,
      updateActiveAgentConfig: s.updateActiveAgentConfig,
      resolveToolApproval: s.resolveToolApproval,
      approveAndEnableFullAuto: s.approveAndEnableFullAuto,
      toggleThreadTodoItem: s.toggleThreadTodoItem,
      addThreadTodoItem: s.addThreadTodoItem,
      removeThreadTodoItem: s.removeThreadTodoItem,
      clearCompletedThreadTodos: s.clearCompletedThreadTodos,
      announce: s.announce,
      pushToast: s.pushToast,
    }))
  );

  const { t: tI18n } = useI18n();
  const [confirmRevertChkId, setConfirmRevertChkId] = useState<string | null>(null);
  const [revertingChkId, setRevertingChkId] = useState<string | null>(null);
  const inspectorTab = harnessInspectorTab;
  const setInspectorTab = setHarnessInspectorTab;
  const [expandedSteps, setExpandedSteps] = useState<Record<string, boolean>>({});
  const [memKeyDraft, setMemKeyDraft] = useState("");
  const [memContentDraft, setMemContentDraft] = useState("");
  const [addingMemory, setAddingMemory] = useState(false);
  const [savingMemory, setSavingMemory] = useState(false);
  const [editingMemKey, setEditingMemKey] = useState<string | null>(null);
  const [editingMemDraft, setEditingMemDraft] = useState("");
  const [confirmDeleteMemKey, setConfirmDeleteMemKey] = useState<string | null>(null);
  const [confirmDeleteScopeRuleId, setConfirmDeleteScopeRuleId] = useState<string | null>(null);
  const [approvingFullAutoIds, setApprovingFullAutoIds] = useState<Record<string, boolean>>({});
  const approvingFullAutoRef = useRef<Set<string>>(new Set());
  const [denyFeedbackApprovalId, setDenyFeedbackApprovalId] = useState<string | null>(null);
  const [denyFeedbackText, setDenyFeedbackText] = useState("");
  useEffect(() => {
    setDenyFeedbackApprovalId(null);
    setDenyFeedbackText("");
  }, [activeThreadId]);
  const [showAllSast, setShowAllSast] = useState(false);
  const [showAllSwarms, setShowAllSwarms] = useState(false);
  const [showAllBlackboard, setShowAllBlackboard] = useState(false);
  const [showAllFindings, setShowAllFindings] = useState(false);
  const [deletingMemKey, setDeletingMemKey] = useState<string | null>(null);
  const [confirmClearBlackboard, setConfirmClearBlackboard] = useState(false);
  const [expandedBlackboardIds, setExpandedBlackboardIds] = useState<Record<string, boolean>>({});
  const [addingBbNote, setAddingBbNote] = useState(false);
  const [bbTargetThreadId, setBbTargetThreadId] = useState<string>("*");
  const [bbTopicDraft, setBbTopicDraft] = useState("finding");
  const [bbTitleDraft, setBbTitleDraft] = useState("");
  const [bbContentDraft, setBbContentDraft] = useState("");
  const [postingBbNote, setPostingBbNote] = useState(false);
  const [gitChangesOpen, setGitChangesOpen] = useState(true);
  const [auditRadarOpen, setAuditRadarOpen] = useState(true);
  const [confirmDeleteSwarmId, setConfirmDeleteSwarmId] = useState<string | null>(null);
  const swarmDeleteBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [bgCmdDraft, setBgCmdDraft] = useState("");
  const [startingBg, setStartingBg] = useState(false);
  const [stoppingBgId, setStoppingBgId] = useState<string | null>(null);
  const [peekedBgLogId, setPeekedBgLogId] = useState<string | null>(null);
  const [scopePatternDraft, setScopePatternDraft] = useState("");
  const [scopeModeDraft, setScopeModeDraft] = useState<"allow" | "deny">("allow");
  const [editingScopeRuleId, setEditingScopeRuleId] = useState<string | null>(null);
  const [editingScopePatternDraft, setEditingScopePatternDraft] = useState("");
  const [editingScopeModeDraft, setEditingScopeModeDraft] = useState<"allow" | "deny">("allow");
  const [scanningHarnessSast, setScanningHarnessSast] = useState(false);
  const [peekedBgLogText, setPeekedBgLogText] = useState<string>("");
  const [loadingBgLog, setLoadingBgLog] = useState(false);
  const [todoDraft, setTodoDraft] = useState("");
  const [harnessViewportW, setHarnessViewportW] = useState(() =>
    typeof window !== "undefined" ? window.innerWidth : 1440
  );
  const [draggingHarnessPane, setDraggingHarnessPane] = useState<"left" | "right" | null>(null);
  const harnessDragRef = useRef<"left" | "right" | null>(null);
  const harnessLeftWRef = useRef(harnessLeftW);
  const harnessRightWRef = useRef(harnessRightW);
  harnessLeftWRef.current = harnessLeftW;
  harnessRightWRef.current = harnessRightW;

  const HARNESS_MIN_LEFT = 176;
  const HARNESS_MIN_RIGHT = 216;
  const HARNESS_MIN_CENTER = 300;
  const HARNESS_RESIZER_RESERVE = 10;

  const harnessDynMaxLeft = Math.max(
    HARNESS_MIN_LEFT,
    Math.min(380, harnessViewportW - (rightOpen ? HARNESS_MIN_RIGHT : 0) - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE)
  );
  const harnessDynMaxRight = Math.max(
    HARNESS_MIN_RIGHT,
    Math.min(460, harnessViewportW - (leftOpen ? HARNESS_MIN_LEFT : 0) - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE)
  );

  const setHarnessLeftClamped = useCallback((desired: number) => {
    const vw = typeof window !== "undefined" ? window.innerWidth : 1440;
    const st = useWorkbenchStore.getState();
    const absMax = Math.max(
      HARNESS_MIN_LEFT,
      Math.min(380, vw - (st.rightOpen ? HARNESS_MIN_RIGHT : 0) - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE)
    );
    const nextL = Math.max(HARNESS_MIN_LEFT, Math.min(absMax, Math.round(desired)));
    if (st.rightOpen && nextL + harnessRightWRef.current > vw - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE) {
      setHarnessRightWidth(Math.max(HARNESS_MIN_RIGHT, vw - nextL - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE));
    }
    setHarnessLeftWidth(nextL);
  }, [setHarnessLeftWidth, setHarnessRightWidth]);

  const setHarnessRightClamped = useCallback((desired: number) => {
    const vw = typeof window !== "undefined" ? window.innerWidth : 1440;
    const st = useWorkbenchStore.getState();
    const absMax = Math.max(
      HARNESS_MIN_RIGHT,
      Math.min(460, vw - (st.leftOpen ? HARNESS_MIN_LEFT : 0) - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE)
    );
    const nextR = Math.max(HARNESS_MIN_RIGHT, Math.min(absMax, Math.round(desired)));
    if (st.leftOpen && nextR + harnessLeftWRef.current > vw - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE) {
      setHarnessLeftWidth(Math.max(HARNESS_MIN_LEFT, vw - nextR - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE));
    }
    setHarnessRightWidth(nextR);
  }, [setHarnessLeftWidth, setHarnessRightWidth]);
  const tabBtnRefs = useRef<Record<InspectorTabId, HTMLButtonElement | null>>({
    trajectory: null,
    plan: null,
    changes: null,
    swarm: null,
  });
  const peekCloseBtnRef = useRef<HTMLButtonElement>(null);
  const peekTriggerBtnRef = useRef<HTMLButtonElement>(null);
  const peekReturnFocusRef = useRef<HTMLElement | null>(null);
  const wasPeekOpenRef = useRef(false);
  const todoInputRef = useRef<HTMLInputElement>(null);
  const revertChkBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const addMemoryBtnRef = useRef<HTMLButtonElement>(null);
  const memEditBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const addBbNoteBtnRef = useRef<HTMLButtonElement>(null);
  const mountedRef = useRef(true);
  const bgLogSeqRef = useRef(0);
  const focusRafRef = useRef<number | null>(null);

  const kb = settings.keybindingOverrides;
  const agentKey = formatChordForDisplay(resolveChord("toggleAgentDock", kb));
  const harnessKey = formatChordForDisplay(resolveChord("toggleHarnessMode", kb));

  const restoreHarnessFocus = useCallback((getTarget?: () => HTMLElement | null) => {
    if (focusRafRef.current !== null) cancelAnimationFrame(focusRafRef.current);
    focusRafRef.current = requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      const target = getTarget?.();
      if (target && document.contains(target) && !(target as HTMLButtonElement).disabled && target.getClientRects().length > 0) {
        target.focus({ preventScroll: true });
        return;
      }
      const active = document.activeElement as HTMLElement | null;
      if (active && active !== document.body && active !== document.documentElement && document.contains(active)) {
        return;
      }
      const fallback = document.querySelector<HTMLElement>(
        ".pure-harness-shell textarea:not(:disabled), .pure-harness-shell button:not(:disabled)"
      );
      fallback?.focus({ preventScroll: true });
    });
  }, []);

  const closePeekAndRestoreFocus = useCallback(() => {
    setHarnessPeekOpen(false);
    restoreHarnessFocus(() => {
      const saved = peekReturnFocusRef.current;
      if (saved && document.contains(saved) && !(saved as HTMLButtonElement).disabled && saved.getClientRects().length > 0) {
        return saved;
      }
      return peekTriggerBtnRef.current;
    });
  }, [setHarnessPeekOpen, restoreHarnessFocus]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
      }
    };
  }, []);

  // Smooth draggable splitters for Pure Harness Missions & Inspector rails (single width source + yield-on-tight-window + unlock guards)
  useEffect(() => {
    const clampSides = () => {
      const vw = window.innerWidth;
      setHarnessViewportW(vw);
      const avail = Math.max(0, vw - HARNESS_MIN_CENTER - HARNESS_RESIZER_RESERVE);
      const lOpen = useWorkbenchStore.getState().leftOpen;
      const rOpen = useWorkbenchStore.getState().rightOpen;
      const lUsed = lOpen ? harnessLeftWRef.current : 0;
      const rUsed = rOpen ? harnessRightWRef.current : 0;
      if (lUsed + rUsed > avail) {
        const nextR = rOpen ? Math.max(HARNESS_MIN_RIGHT, Math.min(rUsed, avail - lUsed)) : 0;
        const nextL = lOpen ? Math.max(HARNESS_MIN_LEFT, Math.min(lUsed, avail - nextR)) : 0;
        if (rOpen && nextR !== rUsed) setHarnessRightWidth(nextR);
        if (lOpen && nextL !== lUsed) setHarnessLeftWidth(nextL);
      }
    };
    let harnessDragRaf: number | null = null;
    let pendingHarnessX = 0;
    const onUp = () => {
      if (harnessDragRaf !== null) {
        cancelAnimationFrame(harnessDragRaf);
        harnessDragRaf = null;
      }
      if (!harnessDragRef.current) return;
      harnessDragRef.current = null;
      setDraggingHarnessPane(null);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
    const onMove = (e: MouseEvent) => {
      if (!harnessDragRef.current) return;
      if (e.buttons === 0) {
        onUp();
        return;
      }
      pendingHarnessX = e.clientX;
      if (harnessDragRaf === null) {
        harnessDragRaf = requestAnimationFrame(() => {
          harnessDragRaf = null;
          if (!harnessDragRef.current) return;
          if (harnessDragRef.current === "left") {
            setHarnessLeftClamped(pendingHarnessX);
          } else {
            setHarnessRightClamped(window.innerWidth - pendingHarnessX);
          }
        });
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && harnessDragRef.current) onUp();
    };
    const onVis = () => {
      if (document.hidden && harnessDragRef.current) onUp();
    };
    clampSides();
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    window.addEventListener("blur", onUp);
    window.addEventListener("keydown", onKey);
    document.addEventListener("visibilitychange", onVis);
    window.addEventListener("resize", clampSides);
    return () => {
      onUp();
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("blur", onUp);
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("resize", clampSides);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
  }, [leftOpen, rightOpen, setHarnessLeftClamped, setHarnessRightClamped]);

  useEffect(() => {
    setConfirmRevertChkId(null);
    void refreshWorkspaceMemories();
    void refreshBgProcesses();
  }, [workspaceRoot, activeThreadId, refreshWorkspaceMemories, refreshBgProcesses]);

  const activePeekTab = useMemo(
    () => openTabs.find((t) => t.id === activeTabId) ?? openTabs[0] ?? null,
    [openTabs, activeTabId]
  );
  const peekSheetVisible =
    harnessPeekOpen && Boolean(activePeekTab || newFilePromptOpen || pendingCloseConfirm);
  const newFilePromptOpenRef = useRef(newFilePromptOpen);
  newFilePromptOpenRef.current = newFilePromptOpen;

  // Capture return focus and move initial focus ONLY on Peek Sheet open/close transitions (never on keystroke tab updates!)
  useEffect(() => {
    const wasOpen = wasPeekOpenRef.current;
    wasPeekOpenRef.current = peekSheetVisible;
    if (!peekSheetVisible) {
      if (wasOpen) {
        restoreHarnessFocus(() => {
          const active = document.activeElement as HTMLElement | null;
          if (active && active !== document.body && active !== document.documentElement && document.contains(active)) {
            return null;
          }
          const saved = peekReturnFocusRef.current;
          if (saved && document.contains(saved) && !(saved as HTMLButtonElement).disabled && saved.getClientRects().length > 0) {
            return saved;
          }
          return peekTriggerBtnRef.current;
        });
      }
      return;
    }
    let raf: number | null = null;
    if (!wasOpen) {
      const sheetEl = document.getElementById("harness-peek-sheet");
      if (document.activeElement instanceof HTMLElement && !sheetEl?.contains(document.activeElement)) {
        peekReturnFocusRef.current = document.activeElement;
      }
      raf = requestAnimationFrame(() => {
        if (!mountedRef.current || newFilePromptOpenRef.current) return;
        const currentSheet = document.getElementById("harness-peek-sheet");
        if (currentSheet && document.activeElement && currentSheet.contains(document.activeElement)) {
          return;
        }
        peekCloseBtnRef.current?.focus();
      });
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented || e.isComposing) return;
      if (
        document.querySelector(
          '.modal-backdrop, [role="menu"], [role="dialog"], [role="alertdialog"], [data-dropdown-portal="true"], .find-widget.visible, .suggest-widget.visible, .rename-box.visible, .monaco-hover, .parameter-hints-widget.visible, #editor-git-hunk-peek, #editor-diagnostic-peek, #editor-quick-ask-dialog, #editor-symbol-peek-dialog, #new-workspace-file-bar, #titlebar-workspace-dialog, #status-update-popover'
        )
      ) {
        return;
      }
      e.preventDefault();
      closePeekAndRestoreFocus();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      if (raf !== null) cancelAnimationFrame(raf);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [peekSheetVisible, closePeekAndRestoreFocus, restoreHarnessFocus]);

  const agentStageWrapRef = useRef<HTMLDivElement>(null);
  const [inspectorCtx, setInspectorCtx] = useState<{
    x: number;
    y: number;
    label: string;
    items: ContextMenuItem[];
  } | null>(null);

  useEffect(() => {
    const el = agentStageWrapRef.current as (HTMLDivElement & { inert?: boolean }) | null;
    if (el) {
      el.inert = peekSheetVisible;
    }
  }, [peekSheetVisible]);

  // Reset workspace/thread-scoped inspector overlays, drafts, and destructive confirmations on switch
  useEffect(() => {
    setInspectorCtx(null);
    setEditingMemKey(null);
    setEditingMemDraft("");
    setConfirmDeleteMemKey(null);
    setAddingMemory(false);
    setMemKeyDraft("");
    setMemContentDraft("");
    setConfirmClearBlackboard(false);
    setAddingBbNote(false);
    setBbTitleDraft("");
    setBbContentDraft("");
    setConfirmDeleteSwarmId(null);
    setConfirmDeleteScopeRuleId(null);
    setConfirmRevertChkId(null);
    setTodoDraft("");
    setPeekedBgLogId(null);
    setPeekedBgLogText("");
    setScanningHarnessSast(false);
  }, [workspaceRoot, activeThreadId]);

  useEffect(() => {
    setConfirmDeleteSwarmId(null);
    setConfirmDeleteScopeRuleId(null);
    setConfirmDeleteMemKey(null);
    setConfirmRevertChkId(null);
    setConfirmClearBlackboard(false);
  }, [inspectorTab]);

  const activeThread = useMemo(
    () => threads.find((t) => t.id === activeThreadId) ?? threads[0],
    [threads, activeThreadId]
  );

  const anyThreadRunning = useMemo(
    () => Object.values(activeRunIdsByThread).some(Boolean),
    [activeRunIdsByThread]
  );

  const pendingApprovalThread = useMemo(
    () =>
      threads.find((t) =>
        t.messages.some((m) => m.toolCalls?.some((tc) => tc.status === "awaiting-approval"))
      ) ?? null,
    [threads]
  );

  const trajectorySteps = useMemo<TrajectoryStep[]>(() => {
    if (!activeThread) return [];
    const steps: TrajectoryStep[] = [];
    let seq = 1;
    for (const msg of activeThread.messages) {
      if (!msg.toolCalls?.length) continue;
      for (const tc of msg.toolCalls) {
        steps.push({
          stepNumber: seq++,
          messageId: msg.id,
          timestamp: msg.timestamp,
          tool: tc,
        });
      }
    }
    return steps;
  }, [activeThread]);

  const threadCheckpoints = useMemo(() => {
    if (!activeThread) return [];
    const familyIds = new Set<string>([activeThread.id]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const th of threads) {
        if (th.parentThreadId && familyIds.has(th.parentThreadId) && !familyIds.has(th.id)) {
          familyIds.add(th.id);
          grew = true;
        }
      }
    }
    return checkpoints.filter((c) => familyIds.has(c.threadId)).slice(0, 60);
  }, [checkpoints, activeThread, threads]);

  const auditRadarTotalMatches = useMemo(
    () => auditRadarBatches.reduce((sum, b) => sum + b.matches.length, 0),
    [auditRadarBatches]
  );

  const capturedScreenshots = useMemo(() => {
    if (!activeThread) return [];
    const seen = new Set<string>();
    const out: Array<{ id: string; filePath: string; label: string; timestamp: string }> = [];
    for (const msg of activeThread.messages) {
      if (!msg.toolCalls?.length) continue;
      for (const tc of msg.toolCalls) {
        if (!tc.filePath) continue;
        if (!/\.(png|jpe?g|webp|gif)$/i.test(tc.filePath)) continue;
        if (seen.has(tc.filePath)) continue;
        seen.add(tc.filePath);
        out.push({
          id: tc.id,
          filePath: tc.filePath,
          label: pathBasename(tc.filePath),
          timestamp: msg.timestamp,
        });
      }
    }
    return out.reverse().slice(0, 12);
  }, [activeThread]);

  const runningBgCount = useMemo(
    () => bgProcesses.filter((p) => p.status === "running").length,
    [bgProcesses]
  );

  const dirtyTabsCount = useMemo(
    () => openTabs.filter((t) => t.kind === "editor" && t.dirty).length,
    [openTabs]
  );

  const todoItems = activeThread?.todoItems ?? [];
  const completedTodos = todoItems.filter((i) => i.status === "completed").length;

  const loadInlineBgLogs = useCallback(async (procId: string) => {
    const seq = ++bgLogSeqRef.current;
    setLoadingBgLog(true);
    try {
      const payload = await ipc.readBgProcessLogs(procId, 120);
      if (!mountedRef.current || bgLogSeqRef.current !== seq) return;
      setPeekedBgLogText(payload.output || "(no stdout/stderr emitted yet)");
    } catch (e) {
      if (!mountedRef.current || bgLogSeqRef.current !== seq) return;
      setPeekedBgLogText(`Failed reading logs: ${String(e)}`);
    } finally {
      if (mountedRef.current && bgLogSeqRef.current === seq) {
        setLoadingBgLog(false);
      }
    }
  }, []);

  const peekedBgProc = useMemo(
    () => (peekedBgLogId ? bgProcesses.find((p) => p.id === peekedBgLogId) ?? null : null),
    [bgProcesses, peekedBgLogId]
  );
  const peekedBgProcExists = peekedBgProc !== null;
  const peekedBgProcStatus = peekedBgProc?.status ?? null;

  useEffect(() => {
    if (!peekedBgLogId || inspectorTab !== "changes" || !rightOpen) return;
    if (!peekedBgProcExists) {
      setPeekedBgLogId(null);
      return;
    }
    void loadInlineBgLogs(peekedBgLogId);
    if (peekedBgProcStatus !== "running") return;
    const timer = setInterval(() => {
      if (typeof document === "undefined" || document.visibilityState !== "hidden") {
        void loadInlineBgLogs(peekedBgLogId);
      }
    }, 1800);
    return () => clearInterval(timer);
  }, [peekedBgLogId, peekedBgProcExists, peekedBgProcStatus, inspectorTab, rightOpen, bgLogRefreshNonce, loadInlineBgLogs]);

  const inspectorTabs: Array<{
    id: InspectorTabId;
    label: string;
    hint: string;
    badge?: string | number;
  }> = [
    {
      id: "trajectory",
      label: tI18n("harness.tabSteps"),
      hint: "Live tool steps and approvals",
    },
    {
      id: "plan",
      label: tI18n("harness.tabPlan"),
      hint: "Plan steps and workspace notes",
    },
    {
      id: "changes",
      label: tI18n("harness.tabFiles"),
      hint: "Modified files and background processes",
    },
    {
      id: "swarm",
      label: tI18n("harness.tabSwarm"),
      hint: "Swarms, scope rules, and findings",
    },
  ];

  const handleInspectorTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    const order: InspectorTabId[] = ["trajectory", "plan", "changes", "swarm"];
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % order.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + order.length) % order.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = order.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      const nextTab = order[nextIdx]!;
      setInspectorTab(nextTab);
      tabBtnRefs.current[nextTab]?.focus();
    }
  };

  return (
    <div
      className="pure-harness-shell"
      role="region"
      aria-label="Pure Agentic Harness Workspace"
      style={{
        flex: 1,
        minWidth: 0,
        minHeight: 0,
        display: "flex",
        background: "var(--bg-canvas)",
        overflow: "hidden",
        position: "relative",
      }}
    >
      {/* 1. Left Harness Missions & Swarms Sidebar */}
      {leftOpen && (
        <>
        <aside
          aria-label="Workspaces and Agent Streams"
          style={{
            width: harnessLeftW,
            minWidth: HARNESS_MIN_LEFT,
            flexShrink: 0,
            display: "flex",
            flexDirection: "column",
            background: "var(--bg-surface)",
            borderRight: "1px solid var(--border-hairline)",
            overflow: "hidden",
          }}
        >
          <WorkspaceTreeRail host="harness" />
        </aside>
        <div
          className={`resizer-v ${draggingHarnessPane === "left" ? "dragging" : ""}`}
          role="separator"
          tabIndex={0}
          aria-orientation="vertical"
          aria-valuenow={harnessLeftW}
          aria-valuemin={HARNESS_MIN_LEFT}
          aria-valuemax={harnessDynMaxLeft}
          aria-valuetext={`${harnessLeftW} pixels`}
          aria-label="Resize Harness Missions sidebar (Drag or Arrow keys; double-click to reset)"
          title="Drag to resize rail, double-click to reset"
          onMouseDown={(e) => {
            if (e.button !== 0) return;
            e.preventDefault();
            harnessDragRef.current = "left";
            setDraggingHarnessPane("left");
            document.body.style.cursor = "col-resize";
            document.body.classList.add("resizing-pane");
          }}
          onDoubleClick={() => {
            setHarnessLeftClamped(252);
            announce("Reset Missions sidebar width to default", "verbose");
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowLeft") {
              e.preventDefault();
              setHarnessLeftClamped(harnessLeftW - 16);
            } else if (e.key === "ArrowRight") {
              e.preventDefault();
              setHarnessLeftClamped(harnessLeftW + 16);
            } else if (e.key === "Home") {
              e.preventDefault();
              setHarnessLeftClamped(252);
              announce("Reset Missions sidebar width to default", "verbose");
            }
          }}
        />
        </>
      )}

      {/* 2. Center Spacious Agentic Harness Stage (+ Unified Header & Seamless Inline Workbench Peek Sheet) */}
      <div
        style={{
          flex: 1,
          minWidth: 0,
          minHeight: 0,
          display: "flex",
          flexDirection: "column",
          position: "relative",
          overflow: "hidden",
        }}
      >
        <div style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", position: "relative" }}>
          <div
            ref={agentStageWrapRef}
            style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", isolation: "isolate", position: "relative", zIndex: 0 }}
          >
          <AgentDock
            harnessCenterStage
            harnessHeaderLeading={
              !leftOpen || openTabs.length > 0 ? (
                <div style={{ display: "inline-flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                  {!leftOpen && (
                    <button
                      type="button"
                      className="pill-btn"
                      style={{ flexShrink: 0 }}
                      onClick={() => setLeftOpen(true)}
                      aria-label={`Show ${tI18n("harness.missions")} sidebar`}
                      title={`Show ${tI18n("harness.missions")} & Workspaces sidebar`}
                    >
                      <PanelLeftOpen size={11} aria-hidden="true" />
                      <span className="pill-btn-label">{tI18n("harness.missions")}</span>
                    </button>
                  )}
                  {openTabs.length > 0 && (
                    <button
                      ref={peekTriggerBtnRef}
                      type="button"
                      className={`pill-btn ${peekSheetVisible ? "gold-outline" : ""}`}
                      style={{ flexShrink: 0 }}
                      aria-expanded={peekSheetVisible}
                      aria-controls={peekSheetVisible ? "harness-peek-sheet" : undefined}
                      onClick={() => {
                        if (harnessPeekOpen) {
                          closePeekAndRestoreFocus();
                        } else {
                          setHarnessPeekOpen(true);
                        }
                      }}
                      title={`Toggle Inline Workbench Peek (${activePeekTab?.title ?? "Workbench"}, ${openTabs.length} open${dirtyTabsCount > 0 ? `, ${dirtyTabsCount} unsaved` : ""})`}
                    >
                      <FileCode size={11} aria-hidden="true" color="var(--accent-gold)" />
                      <span className="pill-btn-label">
                        {peekSheetVisible ? tI18n("harness.hidePeek") : `${tI18n("harness.peek")} (${openTabs.length})`}
                      </span>
                      {dirtyTabsCount > 0 && (
                        <span className="sev-badge sev-medium mono">{dirtyTabsCount}</span>
                      )}
                    </button>
                  )}
                </div>
              ) : undefined
            }
          />
          </div>

          {/* Inline Workbench Peek Sheet (Files, Diffs, Settings, Swarm DAG, Repeater, New File) */}
          {peekSheetVisible && (() => {
            const peekTitle =
              activePeekTab?.title ??
              (newFilePromptOpen
                ? "Create New File"
                : pendingCloseConfirm
                  ? "Confirm Action"
                  : "Workbench");
            return (
            <div
              id="harness-peek-sheet"
              role="region"
              aria-label={`Workbench Peek: ${peekTitle}`}
              className="harness-peek-sheet"
              style={{
                position: "absolute",
                inset: 0,
                zIndex: 35,
                background: "var(--bg-canvas)",
                display: "flex",
                flexDirection: "column",
                boxShadow: "var(--shadow-popover)",
              }}
            >
              <div
                style={{
                  minHeight: "calc(36px * var(--ui-zoom, 1))",
                  padding: "4px 10px",
                  borderBottom: "1px solid var(--border-hairline)",
                  background: "var(--bg-surface)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  flexWrap: "wrap",
                  gap: 8,
                  flexShrink: 0,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                  <FileCode size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  <span
                    title={peekTitle}
                    style={{
                      fontSize: "var(--fs-xs)",
                      fontWeight: 600,
                      color: "var(--ink-primary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      minWidth: 0,
                      flexShrink: 1,
                    }}
                  >
                    {peekTitle}
                  </span>
                  {activePeekTab?.subtitle && (
                    <span
                      className="mono"
                      title={activePeekTab.subtitle}
                      style={{
                        fontSize: "var(--fs-2xs)",
                        color: "var(--ink-muted)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        minWidth: 0,
                        flexShrink: 2,
                      }}
                    >
                      {activePeekTab.subtitle}
                    </span>
                  )}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", maxWidth: "100%", flexShrink: 0 }}>
                  {pendingApprovalThread && (
                    <button
                      type="button"
                      className="pill-btn sev-high"
                      onClick={() => focusAgentStage({ threadId: pendingApprovalThread.id })}
                      title={`Tool approval pending in "${pendingApprovalThread.title}" — click to review`}
                    >
                      <ShieldAlert size={10} aria-hidden="true" />
                      <span>Approval needed</span>
                    </button>
                  )}
                  {activeThreadId && Boolean(activeRunIdsByThread[activeThreadId]) && (
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={closePeekAndRestoreFocus}
                      title="Active mission is streaming live — return to watch continuation"
                      style={{ color: "var(--accent-gold)" }}
                    >
                      <span className="streaming-dot" aria-hidden="true" style={{ width: 6, height: 6 }} />
                      <span>Live</span>
                    </button>
                  )}
                  {!pendingApprovalThread &&
                    activeThreadId &&
                    !activeRunIdsByThread[activeThreadId] &&
                    agentActivity.threadUnseen[activeThreadId] && (
                      <button
                        type="button"
                        className="pill-btn"
                        onClick={closePeekAndRestoreFocus}
                        title="Active mission has new output — return to mission"
                        style={{
                          color:
                            agentActivity.threadUnseen[activeThreadId]?.tone === "high"
                              ? "var(--sev-critical)"
                              : "var(--sev-ok)",
                        }}
                      >
                        <span>
                          {agentActivity.threadUnseen[activeThreadId]?.tone === "high" ? "Error" : "Updated"}
                        </span>
                      </button>
                    )}
                  <button
                    type="button"
                    className="pill-btn gold-outline"
                    onClick={() => setShellMode("ide")}
                    title={`Open in Full 4-Zone IDE Workbench (${harnessKey})`}
                  >
                    <Maximize2 size={10} aria-hidden="true" />
                    <span>{tI18n("harness.openFullIde")}</span>
                  </button>
                  <button
                    ref={peekCloseBtnRef}
                    type="button"
                    className="pill-btn"
                    onClick={closePeekAndRestoreFocus}
                    title="Return to Harness Conversation (Esc)"
                  >
                    <X size={11} aria-hidden="true" />
                    <span>{tI18n("harness.backToMission")}</span>
                  </button>
                </div>
              </div>
              <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
                <CenterWorkbench />
              </div>
            </div>
            );
          })()}
        </div>
      </div>

      {/* 3. Right Live Trajectory, Plan/Memory, Changes/BG & Swarm Inspector (`dsh` Trajectory View) */}
      {rightOpen && (
        <>
        <div
          className={`resizer-v ${draggingHarnessPane === "right" ? "dragging" : ""}`}
          role="separator"
          tabIndex={0}
          aria-orientation="vertical"
          aria-valuenow={harnessRightW}
          aria-valuemin={HARNESS_MIN_RIGHT}
          aria-valuemax={harnessDynMaxRight}
          aria-valuetext={`${harnessRightW} pixels`}
          aria-label="Resize Harness Inspector sidebar (Drag or Arrow keys; double-click to reset)"
          title="Drag to resize Inspector rail, double-click to reset"
          onMouseDown={(e) => {
            if (e.button !== 0) return;
            e.preventDefault();
            harnessDragRef.current = "right";
            setDraggingHarnessPane("right");
            document.body.style.cursor = "col-resize";
            document.body.classList.add("resizing-pane");
          }}
          onDoubleClick={() => {
            setHarnessRightClamped(308);
            announce("Reset Inspector sidebar width to default", "verbose");
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowLeft") {
              e.preventDefault();
              setHarnessRightClamped(harnessRightW + 16);
            } else if (e.key === "ArrowRight") {
              e.preventDefault();
              setHarnessRightClamped(harnessRightW - 16);
            } else if (e.key === "Home") {
              e.preventDefault();
              setHarnessRightClamped(308);
              announce("Reset Inspector sidebar width to default", "verbose");
            }
          }}
        />
        <aside
          aria-label="Live Agent Trajectory and Mission State Inspector"
          style={{
            width: harnessRightW,
            minWidth: HARNESS_MIN_RIGHT,
            flexShrink: 0,
            display: "flex",
            flexDirection: "column",
            background: "var(--bg-surface)",
            borderLeft: "1px solid var(--border-hairline)",
            overflow: "hidden",
          }}
        >
          {/* Inspector Header & Roving Tablist */}
          <div
            style={{
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-void)",
              display: "flex",
              flexDirection: "column",
            }}
          >
            <div
              style={{
                height: "calc(30px * var(--ui-zoom, 1))",
                padding: "0 8px",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 6,
              }}
            >
              <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <Activity size={11} aria-hidden="true" color="var(--accent-gold)" />
                <span>{tI18n("harness.inspector")}</span>
              </span>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setRightOpen(false)}
                title={`Collapse Inspector Panel (${agentKey})`}
                aria-label={`Collapse Inspector Panel (${agentKey})`}
                style={{
                  width: "calc(22px * var(--ui-zoom, 1))",
                  height: "calc(22px * var(--ui-zoom, 1))",
                }}
              >
                <PanelRightClose size={12} aria-hidden="true" />
              </button>
            </div>

            <div
              role="tablist"
              aria-label="Harness Inspector Views"
              className="scroll-strip"
              style={{
                display: "flex",
                alignItems: "center",
                gap: 3,
                padding: "0 6px 6px",
              }}
            >
              {inspectorTabs.map((t, idx) => {
                const active = inspectorTab === t.id;
                const unseen = !active ? agentActivity.harnessTabUnseen[t.id] : undefined;
                return (
                  <button
                    key={t.id}
                    ref={(el) => {
                      tabBtnRefs.current[t.id] = el;
                    }}
                    id={`harness-tab-${t.id}`}
                    type="button"
                    role="tab"
                    tabIndex={active ? 0 : -1}
                    aria-selected={active}
                    aria-controls={active ? `harness-panel-${t.id}` : undefined}
                    aria-label={`${t.label}${t.badge !== undefined ? ` (${t.badge})` : ""}${unseen ? ", updated by agent" : ""}`}
                    title={`${t.hint}${unseen ? " (Updated by agent)" : ""}`}
                    onClick={() => setInspectorTab(t.id)}
                    onKeyDown={(e) => handleInspectorTabKeyDown(e, idx)}
                    style={{
                      position: "relative",
                      flex: "1 0 auto",
                      padding: "4px 7px",
                      borderRadius: 5,
                      border: active
                        ? "1px solid var(--border-strong)"
                        : "1px solid transparent",
                      background: active
                        ? "var(--bg-elevated)"
                        : "transparent",
                      color: active ? "var(--ink-primary)" : "var(--ink-secondary)",
                      fontSize: "var(--fs-2xs)",
                      fontWeight: 500,
                      cursor: "pointer",
                      display: "inline-flex",
                      alignItems: "center",
                      justifyContent: "center",
                      gap: 4,
                      whiteSpace: "nowrap",
                    }}
                  >
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {t.label}
                    </span>
                    {t.badge !== undefined && (
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: active ? "var(--accent-gold)" : "var(--ink-muted)",
                          flexShrink: 0,
                        }}
                      >
                        {t.badge}
                      </span>
                    )}
                    {unseen && (
                      <span
                        className={`agent-activity-dot${unseen.tone === "high" ? " high" : unseen.tone === "ok" ? " ok" : ""}`}
                        aria-hidden="true"
                        style={{ position: "absolute", top: 3, right: 3 }}
                      />
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Tab Panel Body */}
          <div
            id={`harness-panel-${inspectorTab}`}
            role="tabpanel"
            tabIndex={0}
            aria-labelledby={`harness-tab-${inspectorTab}`}
            style={{
              flex: 1,
              minHeight: 0,
              overflowY: "auto",
              padding: "8px 9px",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            {/* TAB 1: TRAJECTORY TIMELINE */}
            {inspectorTab === "trajectory" && (
              <>
                {(() => {
                  const liveRetryMsg = [...(activeThread?.messages ?? [])]
                    .reverse()
                    .find((m) => m.retryNotice)?.retryNotice;
                  const isCompactingActive = Boolean(activeThread && compactingThreads[activeThread.id]);
                  if (!isCompactingActive && !activeThread?.lastCompactionNotice && !liveRetryMsg) {
                    return null;
                  }
                  return (
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 4,
                        padding: "6px 8px",
                        borderRadius: 5,
                        background: "var(--bg-void)",
                        border: "1px solid var(--border-hairline)",
                      }}
                    >
                      {(isCompactingActive || activeThread?.lastCompactionNotice) && (
                        <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-ok)" }}>
                          {isCompactingActive
                            ? "Auto-compacting trajectory to preserve headroom…"
                            : activeThread?.lastCompactionNotice}
                        </div>
                      )}
                      {liveRetryMsg && (
                        <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-high)" }}>
                          {liveRetryMsg}
                        </div>
                      )}
                    </div>
                  );
                })()}

                {trajectorySteps.length === 0 ? (
                  <div
                    role="status"
                    style={{
                      padding: "22px 10px",
                      textAlign: "center",
                      color: "var(--ink-muted)",
                      fontSize: "var(--fs-xs)",
                      lineHeight: 1.5,
                    }}
                  >
                    Live tool trajectory steps, execution latencies, file checkpoints, and sub-agent delegations appear here in real time as the agent works.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                    {trajectorySteps.map((step) => {
                      const tc = step.tool;
                      const isAwaiting = tc.status === "awaiting-approval" && Boolean(tc.approvalId);
                      const open = isAwaiting || Boolean(expandedSteps[tc.id]);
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
                          onContextMenu={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            setInspectorCtx({
                              x: e.clientX,
                              y: e.clientY,
                              label: `Step #${step.stepNumber} actions`,
                              items: [
                                {
                                  id: "locate",
                                  label: "Locate in Conversation Timeline",
                                  icon: <ArrowUpRight size={12} />,
                                  onSelect: () => requestScrollToToolCall(tc.id),
                                },
                                ...(tc.subThreadId && threads.some((t) => t.id === tc.subThreadId)
                                  ? [
                                      {
                                        id: "inspect-subagent",
                                        label:
                                          activeRunIdsByThread[tc.subThreadId] ||
                                          compactingThreads[tc.subThreadId]
                                            ? "Inspect / Steer Sub-Agent"
                                            : "Inspect Sub-Agent Transcript",
                                        icon: <ExternalLink size={12} />,
                                        onSelect: () => {
                                          useWorkbenchStore
                                            .getState()
                                            .focusAgentStage({ threadId: tc.subThreadId! });
                                          restoreHarnessFocus(
                                            () =>
                                              document.querySelector<HTMLElement>(
                                                ".agent-dock--harness-stage textarea"
                                              ) ?? tabBtnRefs.current.trajectory
                                          );
                                        },
                                      },
                                      ...(activeRunIdsByThread[tc.subThreadId] ||
                                      compactingThreads[tc.subThreadId]
                                        ? [
                                            {
                                              id: "stop-subagent",
                                              label: "Stop Sub-Agent",
                                              icon: <Square size={12} />,
                                              danger: true,
                                              onSelect: () =>
                                                useWorkbenchStore
                                                  .getState()
                                                  .stopThreadRun(tc.subThreadId!),
                                            },
                                          ]
                                        : []),
                                    ]
                                  : []),
                                ...(tc.filePath
                                  ? [
                                      {
                                        id: "open-file",
                                        label: `Open ${pathBasename(tc.filePath)}`,
                                        icon: <FileCode size={12} />,
                                        onSelect: () => void openWorkspaceFileRef(tc.filePath!),
                                      },
                                    ]
                                  : []),
                                {
                                  id: "copy-summary",
                                  label: "Copy Step Summary & Output",
                                  icon: <Copy size={12} />,
                                  onSelect: () => {
                                    const text = [
                                      `#${step.stepNumber} ${tc.toolName} (${tc.status})`,
                                      tc.summary,
                                      tc.outputPreview,
                                    ]
                                      .filter(Boolean)
                                      .join("\n");
                                    void copyTextToClipboard(text).then((ok) => {
                                      if (mountedRef.current) {
                                        pushToast(ok ? "info" : "error", ok ? "Copied step details" : "Copy failed");
                                      }
                                    });
                                  },
                                },
                              ],
                            });
                          }}
                          style={{
                            borderRadius: 5,
                            border: "1px solid var(--border-hairline)",
                            background: "var(--bg-elevated)",
                            overflow: "hidden",
                          }}
                        >
                          <button
                            type="button"
                            className="search-hit-row"
                            aria-expanded={!isAwaiting ? open : undefined}
                            aria-controls={!isAwaiting && open ? `traj-step-body-${tc.id}` : undefined}
                            onClick={() => {
                              if (!isAwaiting) {
                                setExpandedSteps((prev) => ({ ...prev, [tc.id]: !prev[tc.id] }));
                              }
                            }}
                            title={`${tc.toolName} · ${pres.verb}${pres.target ? ` ${pres.target}` : ""}`}
                            style={{
                              width: "100%",
                              padding: "5px 7px",
                              display: "flex",
                              alignItems: "center",
                              gap: 5,
                              color: "var(--ink-primary)",
                              textAlign: "left",
                              cursor: isAwaiting ? "default" : "pointer",
                            }}
                          >
                            {open ? (
                              <ChevronDown size={11} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                            ) : (
                              <ChevronRight size={11} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                            )}
                            <span className={`status-dot ${dotClass}`} aria-hidden="true" />
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                              #{step.stepNumber}
                            </span>
                            <span
                              style={{
                                fontSize: "var(--fs-xs)",
                                fontWeight: 500,
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                flex: 1,
                                minWidth: 0,
                              }}
                            >
                              {pres.verb}
                              {pres.target && (
                                <span className="mono" style={{ color: "var(--ink-secondary)", marginLeft: 4 }}>
                                  {pres.target}
                                </span>
                              )}
                            </span>
                            {tc.durationMs !== undefined && (
                              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                                {tc.durationMs}ms
                              </span>
                            )}
                            {tc.status === "awaiting-approval" && (
                              <span className="meta-chip" style={{ color: "var(--sev-medium)", borderColor: "var(--sev-medium)" }}>
                                Waiting
                              </span>
                            )}
                            {tc.status !== "awaiting-approval" &&
                              tc.subThreadId &&
                              Boolean(getPendingApprovalForThread(tc.subThreadId, threads)) && (
                                <span
                                  className="meta-chip"
                                  style={{ color: "var(--sev-medium)", borderColor: "var(--sev-medium)" }}
                                  title="Child sub-agent is awaiting tool approval"
                                >
                                  Approval
                                </span>
                              )}
                          </button>

                          {open && (
                            <div
                              id={`traj-step-body-${tc.id}`}
                              style={{
                                padding: "6px 8px",
                                borderTop: "1px solid var(--border-hairline)",
                                background: "var(--bg-void)",
                                display: "flex",
                                flexDirection: "column",
                                gap: 5,
                                fontSize: "var(--fs-2xs)",
                              }}
                            >
                              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--ink-muted)", fontSize: "var(--fs-2xs)" }}>
                                  <span className="mono">{tc.toolName}</span>
                                  <span>{tc.status}</span>
                                </span>
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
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
                                            restoreHarnessFocus(
                                              () =>
                                                document.querySelector<HTMLElement>(
                                                  ".agent-dock--harness-stage textarea"
                                                ) ?? tabBtnRefs.current.trajectory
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
                                              restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
                                            }}
                                          >
                                            Stop
                                          </button>
                                        )}
                                      </>
                                    );
                                  })()}
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    onClick={() => requestScrollToToolCall(tc.id)}
                                    title="Locate this step in the conversation timeline"
                                  >
                                    <ArrowUpRight size={10} aria-hidden="true" />
                                    Locate
                                  </button>
                                </span>
                              </div>
                              {tc.summary && (
                                <div style={{ color: "var(--ink-secondary)", lineHeight: 1.4 }}>{tc.summary}</div>
                              )}
                              {isAwaiting && tc.approvalId && (
                                <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                                  {tc.argsPreview && (
                                    <pre
                                      className="mono selectable"
                                      role="region"
                                      tabIndex={0}
                                      aria-label={`${tc.toolName} approval arguments preview`}
                                      style={{
                                        margin: 0,
                                        padding: "5px 6px",
                                        borderRadius: 4,
                                        background: "var(--bg-canvas)",
                                        border: "1px solid var(--border-hairline)",
                                        color: "var(--ink-secondary)",
                                        whiteSpace: "pre-wrap",
                                        overflowWrap: "anywhere",
                                        maxHeight: "calc(120px * var(--ui-zoom, 1))",
                                        overflowY: "auto",
                                      }}
                                    >
                                      {tc.argsPreview}
                                    </pre>
                                  )}
                                  <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                                    <button
                                      type="button"
                                      className="pill-btn gold-outline"
                                      onClick={() => {
                                        resolveToolApproval(tc.approvalId!, true);
                                        setDenyFeedbackApprovalId(null);
                                        setDenyFeedbackText("");
                                        restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
                                      }}
                                    >
                                      <Check size={10} aria-hidden="true" />
                                      <span>Allow once</span>
                                    </button>
                                    <button
                                      type="button"
                                      className="pill-btn"
                                      title={`Always allow ${tc.toolName} in this session`}
                                      onClick={() => {
                                        resolveToolApproval(tc.approvalId!, true, { alwaysAllowTool: true });
                                        setDenyFeedbackApprovalId(null);
                                        setDenyFeedbackText("");
                                        pushToast("info", `Always allowing ${tc.toolName} for this session`);
                                        restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
                                      }}
                                    >
                                      <Check size={10} aria-hidden="true" />
                                      <span>Always allow {tc.toolName}</span>
                                    </button>
                                    <button
                                      type="button"
                                      className="pill-btn sev-ok"
                                      disabled={Boolean(approvingFullAutoIds[tc.approvalId!])}
                                      title="Approve this tool AND switch mission to Full Auto (Always Allow)"
                                      onClick={() => {
                                        const aid = tc.approvalId!;
                                        if (approvingFullAutoRef.current.has(aid)) return;
                                        setDenyFeedbackApprovalId(null);
                                        setDenyFeedbackText("");
                                        approvingFullAutoRef.current.add(aid);
                                        setApprovingFullAutoIds((prev) => ({ ...prev, [aid]: true }));
                                        void approveAndEnableFullAuto(aid, activeThread.id)
                                          .then(() => {
                                            if (mountedRef.current) {
                                              pushToast("success", "Approved & switched mission to Full Auto");
                                            }
                                          })
                                          .finally(() => {
                                            approvingFullAutoRef.current.delete(aid);
                                            if (mountedRef.current) {
                                              setApprovingFullAutoIds((prev) => {
                                                const copy = { ...prev };
                                                delete copy[aid];
                                                return copy;
                                              });
                                            }
                                          });
                                        restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
                                      }}
                                    >
                                      <Check size={10} aria-hidden="true" />
                                      <span>{approvingFullAutoIds[tc.approvalId!] ? "Approving…" : "Allow & Full Auto"}</span>
                                    </button>
                                    <button
                                      type="button"
                                      className="pill-btn"
                                      onClick={() => {
                                        resolveToolApproval(tc.approvalId!, false);
                                        setDenyFeedbackApprovalId(null);
                                        setDenyFeedbackText("");
                                        restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
                                      }}
                                    >
                                      <X size={10} aria-hidden="true" />
                                      <span>Deny</span>
                                    </button>
                                    <button
                                      type="button"
                                      className={`pill-btn ${denyFeedbackApprovalId === tc.approvalId ? "gold-outline" : ""}`}
                                      aria-expanded={denyFeedbackApprovalId === tc.approvalId}
                                      aria-label={`Deny ${tc.toolName} with steering feedback`}
                                      title="Reject this tool call and tell the agent how to adjust"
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
                                            restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
                                          } else if (e.key === "Escape") {
                                            e.preventDefault();
                                            e.stopPropagation();
                                            e.nativeEvent.stopPropagation();
                                            setDenyFeedbackApprovalId(null);
                                            setDenyFeedbackText("");
                                            restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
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
                                          restoreHarnessFocus(() => tabBtnRefs.current.trajectory);
                                        }}
                                      >
                                        Deny &amp; steer
                                      </button>
                                    </div>
                                  )}
                                </div>
                              )}
                              {(() => {
                                const blockedHost = extractBlockedScopeHost(tc);
                                if (!blockedHost) return null;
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
                                        `Allowed from Pure Harness trajectory (${tc.toolName})`
                                      );
                                      pushToast("success", `Added ${blockedHost} to Rules of Engagement scope`);
                                      announce(`Added ${blockedHost} to authorized scope`);
                                      const retryMsg = `Authorized ${blockedHost} in Rules of Engagement scope. Please retry ${tc.toolName} and continue.`;
                                      if (activeThread && activeRunIdsByThread[activeThread.id]) {
                                        void stNow.steerActiveAgentRun(retryMsg, activeThread.id);
                                      } else if (activeThread && !compactingThreads[activeThread.id]) {
                                        stNow.sendUserMessage(retryMsg);
                                      }
                                    }}
                                  >
                                    <ShieldAlert size={10} aria-hidden="true" />
                                    <span>Allow {blockedHost} in Scope &amp; Retry</span>
                                  </button>
                                );
                              })()}
                              {tc.filePath && (
                                <button
                                  type="button"
                                  className="pill-btn"
                                  onClick={() => void openWorkspaceFileRef(tc.filePath!)}
                                  style={{ alignSelf: "flex-start" }}
                                >
                                  <FileCode size={10} aria-hidden="true" />
                                  <span>{relativeToRoot(workspaceRoot, tc.filePath)}</span>
                                </button>
                              )}
                              {tc.outputPreview && (
                                <>
                                  <pre
                                    role="region"
                                    tabIndex={0}
                                    aria-label={`Output preview for ${tc.toolName}`}
                                    className="mono selectable"
                                    style={{
                                      margin: 0,
                                      padding: "5px 6px",
                                      borderRadius: 4,
                                      background: "var(--bg-canvas)",
                                      border: "1px solid var(--border-hairline)",
                                      color: "var(--ink-secondary)",
                                      whiteSpace: "pre-wrap",
                                      overflowWrap: "anywhere",
                                      maxHeight: "calc(140px * var(--ui-zoom, 1))",
                                      overflowY: "auto",
                                    }}
                                  >
                                    {tc.outputPreview}
                                  </pre>
                                  {(() => {
                                    const outLinks = extractUniqueOutputFileLinks(
                                      tc.outputPreview,
                                      workspaceRoot,
                                      { maxLinks: 4, canonicalWorkspaceRoot, mountedFolders }
                                    );
                                    if (outLinks.length === 0) return null;
                                    return (
                                      <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                                        {outLinks.map((lnk) => (
                                          <button
                                            key={`${lnk.confinedPath}:${lnk.line}:${lnk.column}`}
                                            type="button"
                                            className="chat-file-link"
                                            title={`Open ${lnk.displayLabel}`}
                                            onClick={() => void openWorkspaceFileRef(lnk.confinedPath, lnk.line, lnk.column)}
                                          >
                                            <FileCode size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                            <span>{lnk.displayLabel}</span>
                                          </button>
                                        ))}
                                      </div>
                                    );
                                  })()}
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )}

            {/* TAB 2: MISSION PLAN & DURABLE WORKSPACE MEMORY */}
            {inspectorTab === "plan" && (
              <>
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <ListChecks size={11} aria-hidden="true" color="var(--accent-gold)" />
                      <span>{tI18n("harness.todoPlan")}</span>
                    </span>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      {completedTodos > 0 && activeThread && (
                        <button
                          type="button"
                          className="code-action-btn"
                          onClick={() => {
                            clearCompletedThreadTodos(activeThread.id);
                            restoreHarnessFocus(() => todoInputRef.current);
                          }}
                          title="Clear completed checklist steps"
                        >
                          Clear Done
                        </button>
                      )}
                      <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--accent-gold)", fontVariantNumeric: "tabular-nums" }}>
                        {completedTodos}/{todoItems.length}
                      </span>
                    </div>
                  </div>
                  {activeThread && (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        const clean = todoDraft.trim();
                        if (!clean) return;
                        addThreadTodoItem(activeThread.id, clean);
                        setTodoDraft("");
                        restoreHarnessFocus(() => todoInputRef.current);
                      }}
                      style={{ display: "flex", gap: 5 }}
                    >
                      <input
                        ref={todoInputRef}
                        type="text"
                        className="field-input"
                        placeholder="Add mission step (synced live to agent)…"
                        aria-label="Add mission checklist step"
                        value={todoDraft}
                        onChange={(e) => setTodoDraft(e.target.value)}
                        style={{ flex: 1, fontSize: "var(--fs-2xs)" }}
                      />
                      <button
                        type="submit"
                        className="pill-btn gold-outline"
                        disabled={!todoDraft.trim()}
                      >
                        <Plus size={10} aria-hidden="true" />
                        <span>Add step</span>
                      </button>
                    </form>
                  )}
                  {todoItems.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", lineHeight: 1.45 }}>
                      No steps yet.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {todoItems.map((item) => (
                        <div key={item.id} style={{ display: "flex", alignItems: "flex-start", gap: 4 }}>
                          <button
                            type="button"
                            role="checkbox"
                            aria-checked={item.status === "completed"}
                            onClick={() => activeThread && toggleThreadTodoItem(activeThread.id, item.id)}
                            title={item.status === "completed" ? "Click to reopen step" : "Click to mark step completed"}
                            className="search-hit-row"
                            style={{
                              flex: 1,
                              minWidth: 0,
                              textAlign: "left",
                              padding: "3px 4px",
                              borderRadius: 4,
                              display: "flex",
                              alignItems: "flex-start",
                              gap: 6,
                              fontSize: "var(--fs-xs)",
                              color:
                                item.status === "completed"
                                  ? "var(--ink-muted)"
                                  : "var(--ink-primary)",
                            }}
                          >
                            {item.status === "completed" ? (
                              <CheckCircle2 size={12} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0, marginTop: 2 }} />
                            ) : item.status === "in_progress" ? (
                              <Clock size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0, marginTop: 2 }} />
                            ) : (
                              <Circle size={12} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0, marginTop: 2 }} />
                            )}
                            <div style={{ minWidth: 0, flex: 1 }}>
                              <div style={{ textDecoration: item.status === "completed" ? "line-through" : undefined }}>
                                {item.title}
                              </div>
                              {item.note && (
                                <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                  {item.note}
                                </div>
                              )}
                            </div>
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label={`Remove step ${item.title}`}
                            title="Remove step"
                            onClick={() => {
                              if (activeThread) {
                                removeThreadTodoItem(activeThread.id, item.id);
                                restoreHarnessFocus(() => todoInputRef.current);
                              }
                            }}
                            style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", marginTop: 2, flexShrink: 0 }}
                          >
                            <X size={10} aria-hidden="true" />
                          </button>
                        </div>
                      ))}
                      {activeThread?.todoNotes && (
                        <div
                          className="mono"
                          style={{
                            marginTop: 4,
                            paddingTop: 5,
                            borderTop: "1px solid var(--border-hairline)",
                            fontSize: "var(--fs-2xs)",
                            color: "var(--ink-secondary)",
                            whiteSpace: "pre-wrap",
                          }}
                        >
                          {activeThread.todoNotes}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Durable Workspace Memory (`agent_memory`) */}
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <Brain size={11} aria-hidden="true" color="var(--accent-gold)" />
                      <span>{tI18n("harness.workspaceMemory")} ({workspaceMemories.length})</span>
                    </span>
                    <div style={{ display: "flex", gap: 4 }}>
                      <button
                        ref={addMemoryBtnRef}
                        type="button"
                        className="pill-btn"
                        aria-expanded={addingMemory}
                        aria-controls={addingMemory ? "harness-add-memory-form" : undefined}
                        onClick={() => setAddingMemory((v) => !v)}
                        disabled={!workspaceRoot}
                      >
                        <Plus size={10} aria-hidden="true" />
                        <span>Add note</span>
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        onClick={() => void refreshWorkspaceMemories()}
                        title="Refresh durable workspace memory"
                        aria-label="Refresh durable workspace memory"
                        style={{
                          width: "calc(20px * var(--ui-zoom, 1))",
                          height: "calc(20px * var(--ui-zoom, 1))",
                        }}
                      >
                        <RefreshCw size={10} aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  {addingMemory && (
                    <div
                      id="harness-add-memory-form"
                      style={{ display: "flex", flexDirection: "column", gap: 5 }}
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          setAddingMemory(false);
                          restoreHarnessFocus(() => addMemoryBtnRef.current);
                        }
                      }}
                    >
                      <input
                        type="text"
                        autoFocus
                        className="field-input"
                        placeholder="Key (e.g. build-cmd, margin-invariants)"
                        aria-label="Workspace memory key"
                        value={memKeyDraft}
                        onChange={(e) => setMemKeyDraft(e.target.value)}
                      />
                      <textarea
                        className="field-input"
                        rows={3}
                        placeholder="Durable fact or project convention preserved across compactions…"
                        aria-label="Workspace memory content"
                        value={memContentDraft}
                        onChange={(e) => setMemContentDraft(e.target.value)}
                        style={{ resize: "vertical", padding: "5px 7px" }}
                      />
                      <div style={{ display: "flex", justifyContent: "flex-end", gap: 5 }}>
                        <button
                          type="button"
                          className="pill-btn"
                          onClick={() => {
                            setAddingMemory(false);
                            restoreHarnessFocus(() => addMemoryBtnRef.current);
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="pill-btn gold-outline"
                          disabled={!memKeyDraft.trim() || !memContentDraft.trim() || savingMemory}
                          onClick={async () => {
                            if (savingMemory) return;
                            const keyToSave = memKeyDraft.trim();
                            const contentToSave = memContentDraft.trim();
                            setSavingMemory(true);
                            try {
                              await upsertWorkspaceMemory(keyToSave, contentToSave);
                              if (!mountedRef.current) return;
                              setMemKeyDraft("");
                              setMemContentDraft("");
                              setAddingMemory(false);
                              announce(`Saved workspace memory ${keyToSave}`);
                              restoreHarnessFocus(() => addMemoryBtnRef.current);
                            } finally {
                              if (mountedRef.current) setSavingMemory(false);
                            }
                          }}
                        >
                          {savingMemory ? "Saving…" : "Save Memory"}
                        </button>
                      </div>
                    </div>
                  )}

                  {workspaceMemories.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", lineHeight: 1.45 }}>
                      No saved notes yet.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                      {workspaceMemories.map((m, memIdx) => {
                        const isEditing = editingMemKey === m.key;
                        const editDomId = `harness-mem-edit-${m.key.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
                        return (
                        <div
                          key={m.key}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            setInspectorCtx({
                              x: e.clientX,
                              y: e.clientY,
                              label: `Memory ${m.key} actions`,
                              items: [
                                {
                                  id: "edit-mem",
                                  label: "Edit Memory",
                                  icon: <Pencil size={12} />,
                                  onSelect: () => {
                                    setEditingMemKey(m.key);
                                    setEditingMemDraft(m.content);
                                  },
                                },
                                {
                                  id: "copy-mem",
                                  label: "Copy Memory",
                                  icon: <Copy size={12} />,
                                  onSelect: () =>
                                    void copyTextToClipboard(`${m.key}: ${m.content}`).then((ok) => {
                                      if (mountedRef.current) {
                                        pushToast(ok ? "info" : "error", ok ? `Copied memory '${m.key}'` : "Copy failed");
                                      }
                                    }),
                                },
                                {
                                  id: "attach-mem",
                                  label: "Merge into Active Thread",
                                  icon: <ArrowUpRight size={12} />,
                                  onSelect: () => {
                                    mergeIntoActiveThread({
                                      label: `memory:${m.key}`,
                                      content: `${m.key}\n\n${m.content}`,
                                      sourceId: `mem:${m.key}`,
                                    });
                                    focusAgentStage();
                                  },
                                },
                                { id: "div-mem", divider: true },
                                {
                                  id: "del-mem",
                                  label: "Delete Memory…",
                                  icon: <Trash2 size={12} />,
                                  danger: true,
                                  disabled: Boolean(deletingMemKey),
                                  onSelect: () => {
                                    setConfirmDeleteMemKey(m.key);
                                  },
                                },
                              ],
                            });
                          }}
                          style={{
                            padding: "6px 7px",
                            borderRadius: 4,
                            background: "var(--bg-elevated)",
                            border: isEditing
                              ? "1px solid var(--accent-gold-edge)"
                              : "1px solid var(--border-hairline)",
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
                            <span className="mono" style={{ fontSize: "var(--fs-xs)", fontWeight: 600, color: "var(--accent-gold)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {m.key}
                            </span>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 2, flexShrink: 0 }}>
                              <button
                                ref={(el) => {
                                  memEditBtnRefs.current[m.key] = el;
                                }}
                                type="button"
                                className="icon-btn"
                                aria-expanded={isEditing}
                                aria-controls={isEditing ? editDomId : undefined}
                                onClick={() => {
                                  if (isEditing) {
                                    setEditingMemKey(null);
                                    setEditingMemDraft("");
                                  } else {
                                    setEditingMemKey(m.key);
                                    setEditingMemDraft(m.content);
                                  }
                                }}
                                title={isEditing ? "Cancel edit" : `Edit memory '${m.key}'`}
                                aria-label={isEditing ? `Cancel editing ${m.key}` : `Edit memory ${m.key}`}
                                style={{
                                  width: "calc(24px * var(--ui-zoom, 1))",
                                  height: "calc(24px * var(--ui-zoom, 1))",
                                }}
                              >
                                <Pencil size={10} aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                className="icon-btn"
                                onClick={() =>
                                  void copyTextToClipboard(`${m.key}: ${m.content}`).then((ok) => {
                                    if (!mountedRef.current) return;
                                    pushToast(ok ? "info" : "error", ok ? `Copied memory '${m.key}'` : "Clipboard write failed");
                                    if (ok) announce(`Copied memory ${m.key}`, "verbose");
                                  })
                                }
                                title={`Copy memory '${m.key}'`}
                                aria-label={`Copy memory ${m.key}`}
                                style={{
                                  width: "calc(24px * var(--ui-zoom, 1))",
                                  height: "calc(24px * var(--ui-zoom, 1))",
                                }}
                              >
                                <Copy size={10} aria-hidden="true" />
                              </button>
                              {confirmDeleteMemKey === m.key ? (
                                <>
                                  <button
                                    type="button"
                                    className="code-action-btn danger"
                                    disabled={deletingMemKey === m.key}
                                    aria-label={`Confirm deleting memory ${m.key}`}
                                    onClick={async () => {
                                      if (deletingMemKey) return;
                                      const neighborKey =
                                        workspaceMemories[memIdx + 1]?.key ??
                                        workspaceMemories[memIdx - 1]?.key ??
                                        null;
                                      setDeletingMemKey(m.key);
                                      setConfirmDeleteMemKey(null);
                                      try {
                                        await deleteWorkspaceMemory(m.key);
                                        if (!mountedRef.current) return;
                                        announce(`Deleted workspace memory ${m.key}`);
                                        restoreHarnessFocus(() =>
                                          (neighborKey ? memEditBtnRefs.current[neighborKey] : null) ??
                                          addMemoryBtnRef.current
                                        );
                                      } finally {
                                        if (mountedRef.current) setDeletingMemKey(null);
                                      }
                                    }}
                                  >
                                    Delete
                                  </button>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    onClick={() => setConfirmDeleteMemKey(null)}
                                  >
                                    Cancel
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  className="icon-btn"
                                  disabled={deletingMemKey === m.key}
                                  onClick={() => setConfirmDeleteMemKey(m.key)}
                                  title={`Delete memory '${m.key}'`}
                                  aria-label={`Delete memory ${m.key}`}
                                  style={{
                                    width: "calc(24px * var(--ui-zoom, 1))",
                                    height: "calc(24px * var(--ui-zoom, 1))",
                                  }}
                                >
                                  <Trash2 size={10} aria-hidden="true" />
                                </button>
                              )}
                            </div>
                          </div>
                          {isEditing ? (
                            <div
                              id={editDomId}
                              style={{ display: "flex", flexDirection: "column", gap: 4 }}
                              onKeyDown={(e) => {
                                if (e.key === "Escape") {
                                  e.preventDefault();
                                  e.stopPropagation();
                                  setEditingMemKey(null);
                                  setEditingMemDraft("");
                                  restoreHarnessFocus(() => memEditBtnRefs.current[m.key] ?? addMemoryBtnRef.current);
                                }
                              }}
                            >
                              <textarea
                                autoFocus
                                className="field-input"
                                rows={3}
                                aria-label={`Edit memory content for ${m.key}`}
                                value={editingMemDraft}
                                onChange={(e) => setEditingMemDraft(e.target.value)}
                                style={{ resize: "vertical", padding: "4px 6px", fontSize: "var(--fs-xs)" }}
                              />
                              <div style={{ display: "flex", justifyContent: "flex-end", gap: 4 }}>
                                <button
                                  type="button"
                                  className="code-action-btn"
                                  onClick={() => {
                                    setEditingMemKey(null);
                                    setEditingMemDraft("");
                                    restoreHarnessFocus(() => memEditBtnRefs.current[m.key] ?? addMemoryBtnRef.current);
                                  }}
                                >
                                  Cancel
                                </button>
                                <button
                                  type="button"
                                  className="code-action-btn gold"
                                  disabled={!editingMemDraft.trim() || savingMemory}
                                  onClick={async () => {
                                    if (savingMemory) return;
                                    setSavingMemory(true);
                                    try {
                                      await upsertWorkspaceMemory(m.key, editingMemDraft.trim());
                                      if (!mountedRef.current) return;
                                      setEditingMemKey(null);
                                      setEditingMemDraft("");
                                      announce(`Updated workspace memory ${m.key}`);
                                      restoreHarnessFocus(() => memEditBtnRefs.current[m.key] ?? addMemoryBtnRef.current);
                                    } finally {
                                      if (mountedRef.current) setSavingMemory(false);
                                    }
                                  }}
                                >
                                  {savingMemory ? "Saving…" : "Save"}
                                </button>
                              </div>
                            </div>
                          ) : (
                            <div className="selectable" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", whiteSpace: "pre-wrap", lineHeight: 1.4 }}>
                              {m.content}
                            </div>
                          )}
                        </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </>
            )}

            {/* TAB 3: FILE CHANGES, SCREENSHOTS & MANAGED BACKGROUND PROCESSES */}
            {inspectorTab === "changes" && (
              <>
                {/* 1. File Checkpoints (Prioritized First for Quick Review & Diff) */}
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <FileDiff size={11} aria-hidden="true" color="var(--accent-gold)" />
                    <span>Mission Checkpoints ({threadCheckpoints.length})</span>
                  </div>
                  {threadCheckpoints.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      Every file created or edited by the agent is automatically checkpointed for instant diff inspection or rollback.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {threadCheckpoints.map((chk) => {
                        const rel = relativeToRoot(workspaceRoot, chk.filePath);
                        const isConfirming = confirmRevertChkId === chk.id;
                        return (
                          <div
                            key={chk.id}
                            onContextMenu={(e) => {
                              e.preventDefault();
                              e.stopPropagation();
                              setInspectorCtx({
                                x: e.clientX,
                                y: e.clientY,
                                label: `Checkpoint ${rel} actions`,
                                items: [
                                  {
                                    id: "peek-file",
                                    label: `Open ${pathBasename(chk.filePath)}`,
                                    icon: <FileCode size={12} />,
                                    onSelect: () => void openWorkspaceFileRef(chk.filePath),
                                  },
                                  {
                                    id: "open-diff",
                                    label: "Inspect Checkpoint Diff",
                                    icon: <FileDiff size={12} />,
                                    onSelect: () =>
                                      openDiffTab(
                                        `Checkpoint: ${pathBasename(chk.filePath)}`,
                                        chk.filePath,
                                        chk.beforeContent ?? "",
                                        chk.afterContent,
                                        chk.id
                                      ),
                                  },
                                  {
                                    id: "copy-rel",
                                    label: "Copy Relative Path",
                                    icon: <Copy size={12} />,
                                    onSelect: () =>
                                      void copyTextToClipboard(rel).then((ok) => {
                                        if (mountedRef.current) {
                                          pushToast(ok ? "info" : "error", ok ? "Copied file path" : "Copy failed");
                                        }
                                      }),
                                  },
                                  ...(!chk.reverted
                                    ? [
                                        { id: "div-chk", divider: true } as ContextMenuItem,
                                        {
                                          id: "revert-chk",
                                          label: "Revert to Pre-Edit Checkpoint…",
                                          icon: <RefreshCw size={12} />,
                                          danger: true,
                                          disabled: revertingChkId !== null || anyThreadRunning,
                                          onSelect: () => setConfirmRevertChkId(chk.id),
                                        } as ContextMenuItem,
                                      ]
                                    : [
                                        { id: "div-chk-redo", divider: true } as ContextMenuItem,
                                        {
                                          id: "redo-chk",
                                          label: "Redo / Reapply Checkpoint",
                                          icon: <RefreshCw size={12} />,
                                          disabled: revertingChkId !== null || anyThreadRunning,
                                          onSelect: async () => {
                                            if (revertingChkId !== null || anyThreadRunning) return;
                                            setRevertingChkId(chk.id);
                                            try {
                                              await reapplyCheckpointById(chk.id);
                                            } finally {
                                              if (mountedRef.current) setRevertingChkId(null);
                                            }
                                          },
                                        } as ContextMenuItem,
                                      ]),
                                ],
                              });
                            }}
                            style={{
                              padding: "5px 7px",
                              borderRadius: 4,
                              background: "var(--bg-elevated)",
                              border: "1px solid var(--border-hairline)",
                              opacity: chk.reverted ? 0.65 : 1,
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 4,
                              flexWrap: "wrap",
                            }}
                          >
                            <button
                              type="button"
                              className="search-hit-row"
                              onClick={() => void openWorkspaceFileRef(chk.filePath)}
                              style={{
                                padding: "2px 4px",
                                borderRadius: 3,
                                color: chk.reverted ? "var(--ink-muted)" : "var(--ink-primary)",
                                textDecoration: chk.reverted ? "line-through" : undefined,
                                fontSize: "var(--fs-xs)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                textAlign: "left",
                                flex: 1,
                                minWidth: 80,
                              }}
                              title={chk.reverted ? `${rel} (reverted)` : `Peek ${rel}`}
                            >
                              {rel}
                            </button>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                              {chk.reverted && (
                                <button
                                  type="button"
                                  className="code-action-btn gold"
                                  disabled={revertingChkId !== null || anyThreadRunning}
                                  aria-label={`Redo / reapply checkpoint for ${rel}`}
                                  title={
                                    anyThreadRunning
                                      ? "Wait for active agent turns to finish before reapplying"
                                      : `Redo / reapply checkpoint edit to ${rel}`
                                  }
                                  onClick={async () => {
                                    if (revertingChkId !== null || anyThreadRunning) return;
                                    setRevertingChkId(chk.id);
                                    try {
                                      await reapplyCheckpointById(chk.id);
                                    } finally {
                                      if (mountedRef.current) {
                                        setRevertingChkId(null);
                                        restoreHarnessFocus(() => tabBtnRefs.current.changes);
                                      }
                                    }
                                  }}
                                >
                                  {revertingChkId === chk.id ? "…" : "Redo"}
                                </button>
                              )}
                              <button
                                type="button"
                                className="code-action-btn"
                                onClick={() =>
                                  openDiffTab(
                                    `Checkpoint: ${pathBasename(chk.filePath)}`,
                                    chk.filePath,
                                    chk.beforeContent ?? "",
                                    chk.afterContent,
                                    chk.id
                                  )
                                }
                              >
                                Diff
                              </button>
                              {!chk.reverted &&
                                (isConfirming ? (
                                  <span
                                    role="group"
                                    aria-label={`Confirm revert of ${rel}`}
                                    style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                                    onKeyDown={(e) => {
                                      if (e.key === "Escape") {
                                        e.preventDefault();
                                        e.stopPropagation();
                                        setConfirmRevertChkId(null);
                                        restoreHarnessFocus(() => revertChkBtnRefs.current[chk.id] ?? tabBtnRefs.current.changes);
                                      }
                                    }}
                                  >
                                    <button
                                      type="button"
                                      className="pill-btn danger"
                                      aria-label={`Confirm revert ${rel}`}
                                      disabled={revertingChkId !== null || anyThreadRunning}
                                      title={anyThreadRunning ? "Wait for active agent turns to finish before reverting" : `Confirm revert ${rel}`}
                                      onClick={async () => {
                                        if (revertingChkId !== null || anyThreadRunning) return;
                                        setRevertingChkId(chk.id);
                                        try {
                                          await revertCheckpointById(chk.id);
                                        } finally {
                                          if (mountedRef.current) {
                                            setRevertingChkId(null);
                                            setConfirmRevertChkId(null);
                                            restoreHarnessFocus(() => tabBtnRefs.current.changes);
                                          }
                                        }
                                      }}
                                    >
                                      {revertingChkId === chk.id ? "Reverting…" : "Revert file"}
                                    </button>
                                    <button
                                      type="button"
                                      autoFocus
                                      className="code-action-btn"
                                      aria-label={`Cancel revert ${rel}`}
                                      onClick={() => {
                                        setConfirmRevertChkId(null);
                                        restoreHarnessFocus(() => revertChkBtnRefs.current[chk.id] ?? tabBtnRefs.current.changes);
                                      }}
                                    >
                                      Cancel
                                    </button>
                                  </span>
                                ) : (
                                  <button
                                    ref={(el) => {
                                      revertChkBtnRefs.current[chk.id] = el;
                                    }}
                                    type="button"
                                    className="code-action-btn"
                                    disabled={revertingChkId !== null || anyThreadRunning}
                                    aria-label={`Revert ${rel} to pre-edit checkpoint`}
                                    title={
                                      anyThreadRunning
                                        ? "Wait for active agent turns to finish before reverting"
                                        : `Revert ${rel} to pre-edit checkpoint`
                                    }
                                    onClick={() => setConfirmRevertChkId(chk.id)}
                                  >
                                    Revert
                                  </button>
                                ))}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* 1a. Git Working Tree Changes (shown when repository has modified/untracked files) */}
                {workspaceRoot && gitSummary && gitSummary.files.length > 0 && (
                  <div
                    style={{
                      padding: "8px",
                      borderRadius: 5,
                      background: "var(--bg-void)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                    }}
                  >
                    <button
                      type="button"
                      className="search-hit-row"
                      aria-expanded={gitChangesOpen}
                      onClick={() => setGitChangesOpen((v) => !v)}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 6,
                        padding: 0,
                        width: "100%",
                      }}
                    >
                      <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                        {gitChangesOpen ? (
                          <ChevronDown size={10} aria-hidden="true" />
                        ) : (
                          <ChevronRight size={10} aria-hidden="true" />
                        )}
                        <span>
                          Git Changes ({gitSummary.files.length})
                          {gitSummary.branch ? ` · ${gitSummary.branch}` : ""}
                        </span>
                      </span>
                    </button>
                    {gitChangesOpen && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                        {gitSummary.files.slice(0, 30).map((gf) => {
                          const fullPath = joinPath(workspaceRoot, gf.path);
                          const statusCode = gf.worktreeStatus || gf.indexStatus || gf.status;
                          return (
                            <div
                              key={`${gf.path}:${gf.staged ? "s" : "u"}`}
                              style={{
                                display: "flex",
                                alignItems: "center",
                                justifyContent: "space-between",
                                gap: 5,
                                padding: "3px 6px",
                                borderRadius: 4,
                                background: "var(--bg-elevated)",
                                border: "1px solid var(--border-hairline)",
                              }}
                            >
                              <button
                                type="button"
                                className="search-hit-row"
                                onClick={() => void openWorkspaceFileRef(fullPath)}
                                title={`Open ${gf.path}`}
                                style={{
                                  flex: 1,
                                  minWidth: 0,
                                  padding: "1px 2px",
                                  fontSize: "var(--fs-xs)",
                                  color: "var(--ink-primary)",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                  textAlign: "left",
                                }}
                              >
                                <span className="mono" style={{ color: "var(--ink-muted)", marginRight: 5 }}>
                                  {statusCode}
                                </span>
                                {gf.path}
                              </button>
                              <button
                                type="button"
                                className="code-action-btn"
                                onClick={() => {
                                  void Promise.all([
                                    ipc.getGitHeadFile(workspaceRoot, gf.path).catch(() => ""),
                                    ipc.readFileText(fullPath).catch(() => ""),
                                  ]).then(([orig, mod]) => {
                                    if (!mountedRef.current) return;
                                    openDiffTab(`Git Diff: ${pathBasename(gf.path)}`, fullPath, orig, mod);
                                  });
                                }}
                              >
                                Diff
                              </button>
                            </div>
                          );
                        })}
                        {gitSummary.files.length > 30 && (
                          <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                            +{gitSummary.files.length - 30} more changed files
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* 1a-2. Audit Radar Hits (only visible when radar scan returned matches) */}
                {auditRadarTotalMatches > 0 && (
                  <div
                    style={{
                      padding: "8px",
                      borderRadius: 5,
                      background: "var(--bg-void)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                    }}
                  >
                    <button
                      type="button"
                      className="search-hit-row"
                      aria-expanded={auditRadarOpen}
                      onClick={() => setAuditRadarOpen((v) => !v)}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 6,
                        padding: 0,
                        width: "100%",
                      }}
                    >
                      <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                        {auditRadarOpen ? (
                          <ChevronDown size={10} aria-hidden="true" />
                        ) : (
                          <ChevronRight size={10} aria-hidden="true" />
                        )}
                        <ShieldAlert size={11} aria-hidden="true" color="var(--sev-high)" />
                        <span>Audit Radar ({auditRadarTotalMatches})</span>
                      </span>
                    </button>
                    {auditRadarOpen && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                        {auditRadarBatches
                          .filter((b) => b.matches.length > 0)
                          .flatMap((b) =>
                            b.matches.slice(0, 6).map((m, idx) => ({
                              key: `${b.categoryId}:${m.filePath}:${m.lineNumber}:${idx}`,
                              categoryId: b.categoryId,
                              match: m,
                            }))
                          )
                          .slice(0, 24)
                          .map(({ key, categoryId, match }) => {
                            const rel = match.relativePath || relativeToRoot(workspaceRoot, match.filePath);
                            return (
                              <button
                                key={key}
                                type="button"
                                className="search-hit-row"
                                onClick={() => void openWorkspaceFileRef(match.filePath, match.lineNumber)}
                                title={`${categoryId} — ${rel}:${match.lineNumber}`}
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "space-between",
                                  gap: 6,
                                  padding: "3px 6px",
                                  borderRadius: 4,
                                  background: "var(--bg-elevated)",
                                  border: "1px solid var(--border-hairline)",
                                  fontSize: "var(--fs-2xs)",
                                  color: "var(--ink-primary)",
                                  textAlign: "left",
                                }}
                              >
                                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: 1, minWidth: 0 }}>
                                  {rel}:{match.lineNumber}
                                </span>
                                <span className="mono" style={{ color: "var(--ink-muted)", flexShrink: 0 }}>
                                  {categoryId}
                                </span>
                              </button>
                            );
                          })}
                      </div>
                    )}
                  </div>
                )}

                {/* 1b. Mounted External Folders */}
                {workspaceRoot && (
                  <div
                    style={{
                      padding: "8px",
                      borderRadius: 5,
                      background: "var(--bg-void)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 6,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                      <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                        <FolderOpen size={11} aria-hidden="true" color="var(--accent-gold)" />
                        <span>Mounted Folders ({mountedFolders.length})</span>
                      </span>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                        <button
                          type="button"
                          className="code-action-btn"
                          onClick={() => void mountExternalFolder()}
                          title="Mount an external folder into this workspace for search, files, and agent access"
                        >
                          + Mount…
                        </button>
                        {mountedFolders.length > 0 && (
                          <button
                            type="button"
                            className="code-action-btn"
                            onClick={() => void unmountExternalFolder(null)}
                            title="Unmount all external directories"
                          >
                            Unmount All
                          </button>
                        )}
                      </div>
                    </div>
                    {mountedFolders.length === 0 ? (
                      <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        Mount another repo, SDK, or binary folder for cross-folder search &amp; agent tools.
                      </div>
                    ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {mountedFolders.map((m) => (
                        <div
                          key={m.path}
                          style={{
                            padding: "4px 6px",
                            borderRadius: 4,
                            background: "var(--bg-elevated)",
                            border: "1px solid var(--border-hairline)",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 6,
                          }}
                        >
                          <span
                            className="mono"
                            title={m.path}
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-primary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              minWidth: 0,
                              flex: 1,
                            }}
                          >
                            {pathBasename(m.path) || m.path}
                          </span>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                            <button
                              type="button"
                              className="code-action-btn"
                              title={m.writable ? "Switch mount to Read-Only" : "Switch mount to Read-Write"}
                              onClick={() => void mountExternalFolder(m.path, !m.writable)}
                            >
                              {m.writable ? "RW → RO" : "RO → RW"}
                            </button>
                            <button
                              type="button"
                              className="code-action-btn"
                              aria-label={`Unmount ${m.path}`}
                              onClick={() => void unmountExternalFolder(m.path)}
                            >
                              <X size={9} aria-hidden="true" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                    )}
                  </div>
                )}

                {/* 2. Captured Browser Screenshots */}
                {capturedScreenshots.length > 0 && (
                  <div
                    style={{
                      padding: "8px",
                      borderRadius: 5,
                      background: "var(--bg-void)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 6,
                    }}
                  >
                    <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                      <ImageIcon size={11} aria-hidden="true" color="var(--accent-gold)" />
                      <span>Captured Screenshots ({capturedScreenshots.length})</span>
                    </div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {capturedScreenshots.map((shot) => (
                        <button
                          key={shot.id}
                          type="button"
                          className="ide-card-btn"
                          onClick={() => void openWorkspaceFileRef(shot.filePath)}
                          title={`Preview ${relativeToRoot(workspaceRoot, shot.filePath)}`}
                          style={{
                            padding: "5px 7px",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 6,
                            textAlign: "left",
                          }}
                        >
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                            <ImageIcon size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                            <span className="mono" style={{ fontSize: "var(--fs-xs)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {shot.label}
                            </span>
                          </span>
                          <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                            Preview
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* 3. Managed Background Processes */}
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <Server size={11} aria-hidden="true" color="var(--accent-gold)" />
                    <span>Background Processes ({runningBgCount} running)</span>
                  </div>
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      const cmd = bgCmdDraft.trim();
                      if (!cmd || startingBg) return;
                      setStartingBg(true);
                      try {
                        const created = await startBgProcess(cmd);
                        if (!mountedRef.current) return;
                        if (created) {
                          setBgCmdDraft("");
                          setPeekedBgLogId(created.id);
                        }
                      } finally {
                        if (mountedRef.current) setStartingBg(false);
                      }
                    }}
                    style={{ display: "flex", gap: 5 }}
                  >
                    <input
                      type="text"
                      className="field-input mono"
                      placeholder="Start bg service (e.g. anvil, npm run dev)…"
                      aria-label="Start background service command"
                      value={bgCmdDraft}
                      disabled={startingBg}
                      onChange={(e) => setBgCmdDraft(e.target.value)}
                      style={{ flex: 1, fontSize: "var(--fs-2xs)" }}
                    />
                    <button
                      type="submit"
                      className="pill-btn gold-outline"
                      disabled={!bgCmdDraft.trim() || !workspaceRoot || startingBg}
                      aria-label="Run background command"
                      title={startingBg ? "Starting background process…" : "Start background service"}
                    >
                      <Play size={10} aria-hidden="true" />
                      {startingBg && <span>…</span>}
                    </button>
                  </form>

                  {bgProcesses.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      No background processes running.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {bgProcesses.map((proc) => {
                        const inCurrentWs = isProcInCurrentWorkspace(
                          proc.cwd,
                          workspaceRoot,
                          canonicalWorkspaceRoot,
                          mountedFolders
                        );
                        const isPeekingLogs = peekedBgLogId === proc.id;
                        return (
                        <div
                          key={proc.id}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            setInspectorCtx({
                              x: e.clientX,
                              y: e.clientY,
                              label: `Process ${proc.label} actions`,
                              items: [
                                {
                                  id: "tail",
                                  label: isPeekingLogs ? "Hide Live Output Tail" : "Show Live Output Tail",
                                  icon: <Terminal size={12} />,
                                  onSelect: () => setPeekedBgLogId((cur) => (cur === proc.id ? null : proc.id)),
                                },
                                {
                                  id: "open-drawer",
                                  label: "Open in IDE Processes Drawer",
                                  icon: <ExternalLink size={12} />,
                                  onSelect: () => {
                                    setSelectedBgProcessId(proc.id);
                                    setShellMode("ide");
                                    setBottomOpen(true);
                                    setActiveBottomTab("processes");
                                  },
                                },
                                {
                                  id: "copy-cmd",
                                  label: "Copy Command",
                                  icon: <Copy size={12} />,
                                  onSelect: () =>
                                    void copyTextToClipboard(proc.command).then((ok) => {
                                      if (mountedRef.current) {
                                        pushToast(ok ? "info" : "error", ok ? "Copied command" : "Copy failed");
                                      }
                                    }),
                                },
                                { id: "div-proc", divider: true },
                                ...(proc.status === "running"
                                  ? [
                                      {
                                        id: "stop-proc",
                                        label: "Stop Process (SIGTERM)",
                                        icon: <Square size={12} />,
                                        danger: true,
                                        onSelect: () => void stopBgProcess(proc.id, false),
                                      },
                                      {
                                        id: "kill-proc",
                                        label: "Force Kill (SIGKILL)",
                                        icon: <Trash2 size={12} />,
                                        danger: true,
                                        onSelect: () => void stopBgProcess(proc.id, true),
                                      },
                                    ]
                                  : [
                                      {
                                        id: "restart-proc",
                                        label: "Restart Command",
                                        icon: <Play size={12} />,
                                        disabled: !inCurrentWs,
                                        onSelect: () => {
                                          if (!inCurrentWs) return;
                                          void startBgProcess(proc.command, { label: proc.label, cwd: proc.cwd });
                                        },
                                      },
                                    ]),
                              ],
                            });
                          }}
                          style={{
                            padding: "6px 7px",
                            borderRadius: 4,
                            background: "var(--bg-elevated)",
                            border: isPeekingLogs
                              ? "1px solid var(--accent-gold-edge)"
                              : "1px solid var(--border-hairline)",
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, flex: 1 }}>
                              <span
                                className={`status-dot ${proc.status === "running" ? "ok" : proc.exitCode && proc.exitCode !== 0 ? "err" : "muted"}`}
                                aria-hidden="true"
                              />
                              <span
                                title={proc.label}
                                style={{
                                  fontSize: "var(--fs-xs)",
                                  fontWeight: 600,
                                  color: "var(--ink-primary)",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {proc.label}
                              </span>
                              {!inCurrentWs && (
                                <button
                                  type="button"
                                  className="code-action-btn"
                                  title={`Running in external workspace: ${proc.cwd} — click to switch workspace`}
                                  onClick={() => void openWorkspace(proc.cwd)}
                                >
                                  External: {pathBasename(proc.cwd) || "other"}
                                </button>
                              )}
                            </div>
                            <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                              {proc.detectedPorts.map((p) => (
                                <button
                                  key={p}
                                  type="button"
                                  className="code-action-btn"
                                  title={`Open http://127.0.0.1:${p}/ in HTTP Repeater Peek`}
                                  onClick={() => {
                                    const url = `http://127.0.0.1:${p}/`;
                                    setRepeaterDraft({ method: "GET", url });
                                    openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                                      subtitle: `127.0.0.1:${p}`,
                                    });
                                  }}
                                >
                                  :{p}
                                </button>
                              ))}
                              {proc.status === "running" ? (
                                <button
                                  type="button"
                                  className="code-action-btn"
                                  aria-label={`Stop background process ${proc.label}`}
                                  disabled={stoppingBgId === proc.id}
                                  onClick={async () => {
                                    if (stoppingBgId) return;
                                    setStoppingBgId(proc.id);
                                    try {
                                      await stopBgProcess(proc.id, false);
                                    } finally {
                                      if (mountedRef.current) {
                                        setStoppingBgId(null);
                                        restoreHarnessFocus(() => tabBtnRefs.current.changes);
                                      }
                                    }
                                  }}
                                  title="Stop process group"
                                >
                                  <Square size={9} aria-hidden="true" />
                                  <span>{stoppingBgId === proc.id ? "Stopping…" : "Stop"}</span>
                                </button>
                              ) : (
                                <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                                  <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                    {proc.exitCode === null ? "signal" : `exit ${proc.exitCode}`}
                                  </span>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    disabled={!inCurrentWs}
                                    aria-label={`Restart background process ${proc.label}`}
                                    title={
                                      inCurrentWs
                                        ? "Restart background command"
                                        : `Switch to workspace ${pathBasename(proc.cwd) || proc.cwd} before restarting`
                                    }
                                    onClick={() => {
                                      if (!inCurrentWs) return;
                                      void startBgProcess(proc.command, { label: proc.label, cwd: proc.cwd });
                                    }}
                                  >
                                    Restart
                                  </button>
                                </div>
                              )}
                            </div>
                          </div>
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                            <span
                              className="mono"
                              title={proc.command}
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--ink-muted)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {proc.command}
                            </span>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                              <button
                                type="button"
                                className={`code-action-btn ${isPeekingLogs ? "gold" : ""}`}
                                aria-expanded={isPeekingLogs}
                                aria-controls={isPeekingLogs ? `harness-bg-tail-${proc.id}` : undefined}
                                onClick={() =>
                                  setPeekedBgLogId((cur) => (cur === proc.id ? null : proc.id))
                                }
                                title="Toggle inline live stdout/stderr tail"
                              >
                                <Terminal size={9} aria-hidden="true" />
                                <span>{isPeekingLogs ? "Hide" : "Tail"}</span>
                              </button>
                              <button
                                type="button"
                                className="code-action-btn"
                                aria-label={`Attach ${proc.label} logs to Agent context`}
                                title="Attach process status & recent output to Agent context"
                                onClick={async () => {
                                  const startRoot = workspaceRoot;
                                  let tail = "";
                                  try {
                                    const res = await ipc.readBgProcessLogs(proc.id, 60);
                                    tail = res.output;
                                  } catch {
                                    // fallback to metadata only
                                  }
                                  if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) {
                                    return;
                                  }
                                  attachContextChip(buildBgProcessContextChip(proc, tail));
                                  setHarnessPeekOpen(false);
                                  pushToast("info", `Attached BG process ${proc.label} to Agent context`);
                                }}
                              >
                                <span>@Agent</span>
                              </button>
                              <button
                                type="button"
                                className="code-action-btn"
                                aria-label={`Open ${proc.label} in IDE Processes drawer`}
                                onClick={() => {
                                  setSelectedBgProcessId(proc.id);
                                  setShellMode("ide");
                                  setBottomOpen(true);
                                  setActiveBottomTab("processes");
                                }}
                                title="Inspect full interactive console in IDE Processes drawer"
                              >
                                <ExternalLink size={9} aria-hidden="true" />
                              </button>
                            </div>
                          </div>
                          {isPeekingLogs && (
                            <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                  Live stdout/stderr
                                </span>
                                <button
                                  type="button"
                                  className="code-action-btn"
                                  aria-label={`Copy live output for ${proc.label}`}
                                  onClick={() =>
                                    void copyTextToClipboard(peekedBgLogText).then((ok) => {
                                      if (!mountedRef.current) return;
                                      const msg = ok ? "Copied process log" : "Clipboard write failed";
                                      pushToast(ok ? "info" : "error", msg);
                                      announce(msg);
                                    })
                                  }
                                >
                                  <Copy size={9} aria-hidden="true" />
                                  Copy
                                </button>
                              </div>
                              <pre
                                id={`harness-bg-tail-${proc.id}`}
                                role="region"
                                tabIndex={0}
                                aria-label={`${proc.label} live process output`}
                                className="mono selectable"
                                aria-live="off"
                                style={{
                                  margin: 0,
                                  padding: "6px 7px",
                                  borderRadius: 4,
                                  background: "var(--bg-void)",
                                  border: "1px solid var(--border-hairline)",
                                  fontSize: "var(--fs-2xs)",
                                  color: "var(--ink-secondary)",
                                  maxHeight: "calc(140px * var(--ui-zoom, 1))",
                                  overflow: "auto",
                                  whiteSpace: "pre-wrap",
                                  wordBreak: "break-word",
                                }}
                              >
                                {loadingBgLog && !peekedBgLogText ? "Loading process output…" : peekedBgLogText}
                              </pre>
                            </div>
                          )}
                        </div>
                        );
                      })}
                      {bgProcesses.some((p) => p.status !== "running") && (
                        <button
                          type="button"
                          className="code-action-btn"
                          style={{ alignSelf: "flex-end" }}
                          onClick={async () => {
                            await pruneExitedBgProcesses();
                            if (mountedRef.current) {
                              restoreHarnessFocus(() => tabBtnRefs.current.changes);
                            }
                          }}
                        >
                          Clear Exited
                        </button>
                      )}
                    </div>
                  )}
                </div>

                {/* 4. Local SAST & Web3 Diagnostics */}
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                    <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <ShieldAlert size={11} aria-hidden="true" color="var(--accent-gold)" />
                      <span>SAST &amp; Web3 ({sastDiagnostics.length})</span>
                    </span>
                    <button
                      type="button"
                      className="code-action-btn"
                      disabled={!workspaceRoot || scanningHarnessSast}
                      onClick={async () => {
                        if (!workspaceRoot || scanningHarnessSast) return;
                        const startRoot = workspaceRoot;
                        setScanningHarnessSast(true);
                        try {
                          await refreshWorkspaceSastDiagnostics({ throwOnError: true });
                          if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                          const count = useWorkbenchStore.getState().sastDiagnostics.length;
                          pushToast("info", `SAST & Web3 scan complete (${count} diagnostics)`);
                        } catch (err) {
                          if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                            pushToast("error", `SAST & Web3 scan failed: ${String(err)}`);
                          }
                        } finally {
                          if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                            setScanningHarnessSast(false);
                          }
                        }
                      }}
                    >
                      <RefreshCw size={9} aria-hidden="true" className={scanningHarnessSast ? "spin" : undefined} />
                      <span>{scanningHarnessSast ? "Scanning…" : "Scan"}</span>
                    </button>
                  </div>
                  {sastDiagnostics.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      Run static security &amp; smart-contract checks (Solidity, Solana, Vyper, Move, Cairo, CosmWasm, Web/API) directly from Pure Harness.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {(showAllSast ? sastDiagnostics : sastDiagnostics.slice(0, 6)).map((d) => (
                        <button
                          key={d.id}
                          type="button"
                          className="ide-card-btn"
                          onClick={() => void openWorkspaceFileRef(d.filePath, d.lineNumber)}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            setInspectorCtx({
                              x: e.clientX,
                              y: e.clientY,
                              label: `Diagnostic ${d.ruleId} actions`,
                              items: [
                                {
                                  id: "open-sast-file",
                                  label: `Open ${pathBasename(d.filePath)}:${d.lineNumber}`,
                                  icon: <FileCode size={12} />,
                                  onSelect: () => void openWorkspaceFileRef(d.filePath, d.lineNumber),
                                },
                                {
                                  id: "promote-sast",
                                  label: "Promote to Findings Ledger",
                                  icon: <ShieldAlert size={12} />,
                                  onSelect: () => {
                                    promoteSastToFinding(d);
                                  },
                                },
                                {
                                  id: "send-sast-agent",
                                  label: "Send to Active Agent",
                                  icon: <ArrowUpRight size={12} />,
                                  onSelect: () => {
                                    attachContextChip({
                                      id: `sast:${d.id}`,
                                      kind: "finding",
                                      label: `@sast:${d.ruleId}`,
                                      detail: `${pathBasename(d.filePath)}:${d.lineNumber}`,
                                      payload: `[SAST ${d.severity.toUpperCase()} ${d.ruleId}] ${d.title}\nFile: ${d.filePath}:${d.lineNumber}\n${d.snippet}\n${d.remediation}`,
                                    });
                                    focusAgentStage();
                                  },
                                },
                                {
                                  id: "copy-sast",
                                  label: "Copy Diagnostic",
                                  icon: <Copy size={12} />,
                                  onSelect: () =>
                                    void copyTextToClipboard(
                                      `[${d.severity.toUpperCase()} ${d.ruleId}] ${d.title} (${d.filePath}:${d.lineNumber})\n${d.snippet}`
                                    ).then((ok) => {
                                      if (mountedRef.current) {
                                        pushToast(ok ? "info" : "error", ok ? "Copied diagnostic" : "Copy failed");
                                      }
                                    }),
                                },
                              ],
                            });
                          }}
                          title={`${d.ruleId}: ${d.title}`}
                          style={{
                            padding: "5px 6px",
                            display: "flex",
                            flexDirection: "column",
                            gap: 2,
                            textAlign: "left",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, width: "100%" }}>
                            <span className={`sev-badge sev-${d.severity}`}>{d.ruleId}</span>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {pathBasename(d.filePath)}:{d.lineNumber}
                            </span>
                          </div>
                          <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", width: "100%" }}>
                            {d.title}
                          </span>
                        </button>
                      ))}
                      {sastDiagnostics.length > 6 && (
                        <button
                          type="button"
                          className="code-action-btn"
                          style={{ alignSelf: "flex-end" }}
                          onClick={() => setShowAllSast((v) => !v)}
                        >
                          {showAllSast ? "Show fewer" : `Show all (${sastDiagnostics.length})`}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              </>
            )}

            {/* TAB 4: MULTI-AGENT SWARMS & SECURITY FINDINGS */}
            {inspectorTab === "swarm" && (
              <>
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                    <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <Layers size={11} aria-hidden="true" color="var(--accent-gold)" />
                      <span>Agent Swarms ({swarmSessions.length})</span>
                    </span>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="pill-btn"
                        onClick={() =>
                          openSpecialTab("telemetry", "special:telemetry", "Telemetry & Posture", {
                            subtitle: "Security & Agent Analytics",
                          })
                        }
                        title="Open Telemetry & Security Posture Hub in Peek"
                      >
                        <Activity size={10} aria-hidden="true" />
                        <span>Telemetry</span>
                      </button>
                      <button
                        type="button"
                        className="pill-btn"
                        onClick={() =>
                          openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                            subtitle: "Multi-Lane Harness & DAG",
                          })
                        }
                      >
                        <ExternalLink size={10} aria-hidden="true" />
                        <span>Swarm Hub</span>
                      </button>
                    </div>
                  </div>
                  {(() => {
                    const assetCount = intentNodes.filter((n) => n.role === "asset").length;
                    const refutedCount = intentNodes.filter((n) => n.status === "refuted").length;
                    if (assetCount === 0 && refutedCount === 0) return null;
                    return (
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", fontSize: "var(--fs-2xs)" }}>
                        {assetCount > 0 && (
                          <button
                            type="button"
                            className="code-action-btn"
                            title="Inspect discovered assets in Dual-Graph"
                            style={{ color: "var(--agent-think)" }}
                            onClick={() => {
                              useWorkbenchStore.getState().requestGraphRoute({ viewMode: "dag", nodeFilter: "assets" });
                              openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                                subtitle: "Multi-Lane Harness & DAG",
                              });
                            }}
                          >
                            Assets {assetCount}
                          </button>
                        )}
                        {refutedCount > 0 && (
                          <button
                            type="button"
                            className="code-action-btn"
                            title="Inspect refuted dead-ends in Dual-Graph"
                            style={{ color: "var(--ink-muted)" }}
                            onClick={() => {
                              useWorkbenchStore.getState().requestGraphRoute({ viewMode: "dag", nodeFilter: "refuted" });
                              openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                                subtitle: "Multi-Lane Harness & DAG",
                              });
                            }}
                          >
                            Refuted {refutedCount}
                          </button>
                        )}
                      </div>
                    );
                  })()}
                  {swarmSessions.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      No swarms in this workspace yet.
                    </div>
                  ) : (
                    <>
                    {(showAllSwarms ? swarmSessions : swarmSessions.slice(0, 6)).map((sw) => {
                      const isSwarmLive =
                        sw.status === "running" || sw.status === "planning" || sw.status === "synthesizing";
                      const isConfirmingDel = confirmDeleteSwarmId === sw.id;
                      const delConfirmId = `harness-swarm-del-${sw.id}`;
                      return (
                      <div
                        key={sw.id}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setInspectorCtx({
                            x: e.clientX,
                            y: e.clientY,
                            label: `Swarm ${sw.title} actions`,
                            items: [
                              {
                                id: "open-hub",
                                label: "Open in Swarm Hub",
                                icon: <ExternalLink size={12} />,
                                onSelect: () => {
                                  selectSwarmSession(sw.id);
                                  useWorkbenchStore.getState().requestGraphRoute({ viewMode: "lanes" });
                                  openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                                    subtitle: "Multi-Lane Harness & DAG",
                                  });
                                },
                              },
                              ...(sw.coordinatorThreadId
                                ? [
                                    {
                                      id: "focus-coord",
                                      label: "Focus Coordinator Stream",
                                      icon: <ArrowUpRight size={12} />,
                                      onSelect: () => focusAgentStage({ threadId: sw.coordinatorThreadId }),
                                    },
                                  ]
                                : []),
                              ...(isSwarmLive
                                ? [
                                    {
                                      id: "stop-sw",
                                      label: "Stop Running Lanes",
                                      icon: <Square size={12} />,
                                      danger: true,
                                      onSelect: () => stopSwarm(sw.id),
                                    },
                                  ]
                                : []),
                              { id: "div-sw", divider: true },
                              {
                                id: "del-sw",
                                label: "Delete Swarm Session…",
                                icon: <Trash2 size={12} />,
                                danger: true,
                                onSelect: () => setConfirmDeleteSwarmId(sw.id),
                              },
                            ],
                          });
                        }}
                        style={{
                          padding: "6px 7px",
                          borderRadius: 4,
                          background: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 4,
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, minWidth: 0 }}>
                          <button
                            type="button"
                            className="search-hit-row"
                            title={`Focus coordinator stream for ${sw.title}`}
                            onClick={() => {
                              if (sw.coordinatorThreadId) {
                                focusAgentStage({ threadId: sw.coordinatorThreadId });
                              }
                            }}
                            style={{
                              fontSize: "var(--fs-xs)",
                              fontWeight: 600,
                              color: "var(--ink-primary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              minWidth: 0,
                              flex: 1,
                              textAlign: "left",
                              padding: "1px 2px",
                            }}
                          >
                            {sw.title}
                          </button>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                            <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                              {sw.status.charAt(0).toUpperCase() + sw.status.slice(1)}
                            </span>
                            {isSwarmLive && (
                              <button
                                type="button"
                                className="code-action-btn danger"
                                aria-label={`Stop swarm ${sw.title}`}
                                title="Immediately stop running swarm lanes (lanes remain saved & resumable)"
                                onClick={() => {
                                  stopSwarm(sw.id);
                                  restoreHarnessFocus(
                                    () => swarmDeleteBtnRefs.current[sw.id] ?? tabBtnRefs.current.swarm
                                  );
                                }}
                              >
                                <Square size={8} aria-hidden="true" />
                                Stop
                              </button>
                            )}
                            <button
                              ref={(el) => {
                                swarmDeleteBtnRefs.current[sw.id] = el;
                              }}
                              type="button"
                              className="code-action-btn"
                              aria-label={`Delete swarm ${sw.title}`}
                              aria-expanded={isConfirmingDel}
                              aria-controls={isConfirmingDel ? delConfirmId : undefined}
                              title="Close and delete this Swarm session"
                              onClick={() =>
                                setConfirmDeleteSwarmId((cur) => (cur === sw.id ? null : sw.id))
                              }
                            >
                              <Trash2 size={9} aria-hidden="true" />
                            </button>
                          </div>
                        </div>
                        {isConfirmingDel && (
                          <div
                            id={delConfirmId}
                            role="alert"
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.preventDefault();
                                e.stopPropagation();
                                e.nativeEvent.stopPropagation();
                                setConfirmDeleteSwarmId(null);
                                restoreHarnessFocus(() => swarmDeleteBtnRefs.current[sw.id]);
                              }
                            }}
                            style={{
                              padding: "5px 6px",
                              borderRadius: 4,
                              background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-canvas))",
                              border: "1px solid color-mix(in srgb, var(--sev-critical) 40%, transparent)",
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 6,
                              flexWrap: "wrap",
                              fontSize: "var(--fs-2xs)",
                            }}
                          >
                            <span style={{ color: "var(--ink-primary)" }}>
                              Delete swarm ({sw.lanes.length} lanes)?
                            </span>
                            <div style={{ display: "inline-flex", gap: 4 }}>
                              <button
                                type="button"
                                autoFocus
                                className="code-action-btn"
                                onClick={() => {
                                  setConfirmDeleteSwarmId(null);
                                  restoreHarnessFocus(() => swarmDeleteBtnRefs.current[sw.id]);
                                }}
                              >
                                Cancel
                              </button>
                              <button
                                type="button"
                                className="pill-btn danger"
                                style={{ padding: "1px 6px", fontSize: "var(--fs-2xs)" }}
                                onClick={() => {
                                  setConfirmDeleteSwarmId(null);
                                  deleteSwarmSession(sw.id);
                                  restoreHarnessFocus(() => tabBtnRefs.current.swarm);
                                }}
                              >
                                Delete
                              </button>
                            </div>
                          </div>
                        )}
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                          {sw.lanes.map((lane) => {
                            const laneApproval = getPendingApprovalForThread(lane.threadId, threads);
                            const laneRunning = Boolean(activeRunIdsByThread[lane.threadId]) || lane.status === "running";
                            const isCurrentLane = activeThreadId === lane.threadId;
                            const canQuickResume = !laneRunning && (lane.status === "paused" || lane.status === "error");
                            const dotColor = laneApproval
                              ? "var(--sev-medium)"
                              : laneRunning
                                ? "var(--accent-gold)"
                                : lane.status === "completed"
                                  ? "var(--sev-ok)"
                                  : lane.status === "error"
                                    ? "var(--sev-critical)"
                                    : "var(--ink-muted)";
                            return (
                              <span
                                key={lane.id}
                                style={{ display: "inline-flex", alignItems: "center", gap: 2, maxWidth: "100%" }}
                              >
                                <button
                                  type="button"
                                  className={`pill-btn ${isCurrentLane ? "gold-outline" : ""}`}
                                  aria-current={isCurrentLane ? "true" : undefined}
                                  onClick={() =>
                                    focusAgentStage({
                                      threadId: laneApproval ? laneApproval.threadId : lane.threadId,
                                    })
                                  }
                                  title={
                                    laneApproval
                                      ? `${lane.focus} — awaiting approval (${laneApproval.toolCall.toolName})`
                                      : `${lane.focus} (${laneRunning ? "running" : lane.status})`
                                  }
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: 4,
                                    ...(laneApproval ? { borderColor: "var(--sev-medium)" } : {}),
                                  }}
                                >
                                  <span
                                    aria-hidden="true"
                                    style={{
                                      width: 6,
                                      height: 6,
                                      borderRadius: 99,
                                      background: dotColor,
                                      flexShrink: 0,
                                    }}
                                  />
                                  <span
                                    style={{
                                      maxWidth: "calc(130px * var(--ui-zoom, 1))",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    L{lane.index}: {lane.title}
                                    {laneApproval ? " (Approval)" : ""}
                                  </span>
                                </button>
                                {laneRunning && (
                                  <button
                                    type="button"
                                    className="code-action-btn danger"
                                    title={`Stop Lane ${lane.index}: ${lane.title}`}
                                    aria-label={`Stop Lane ${lane.index}: ${lane.title}`}
                                    onClick={() => {
                                      useWorkbenchStore.getState().stopThreadRun(lane.threadId);
                                      restoreHarnessFocus(
                                        () => swarmDeleteBtnRefs.current[sw.id] ?? tabBtnRefs.current.swarm
                                      );
                                    }}
                                    style={{ padding: "1px 4px", flexShrink: 0 }}
                                  >
                                    <Square size={8} aria-hidden="true" />
                                  </button>
                                )}
                                {canQuickResume && (
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    title={`Resume Lane ${lane.index}: ${lane.title}`}
                                    aria-label={`Resume Lane ${lane.index}: ${lane.title}`}
                                    onClick={() => resumeSwarmLane(sw.id, lane.id)}
                                    style={{ padding: "1px 4px", flexShrink: 0 }}
                                  >
                                    <Play size={9} aria-hidden="true" />
                                  </button>
                                )}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                      );
                    })}
                    {swarmSessions.length > 6 && (
                      <button
                        type="button"
                        className="code-action-btn"
                        style={{ alignSelf: "flex-end" }}
                        onClick={() => setShowAllSwarms((v) => !v)}
                      >
                        {showAllSwarms ? "Show fewer" : `Show all (${swarmSessions.length})`}
                      </button>
                    )}
                    </>
                  )}
                </div>

                {/* Shared Cross-Agent Blackboard (Live Sub-Agent & Swarm Peer Feed) */}
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <span>Shared Blackboard ({blackboardEntries.length})</span>
                    </span>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                      <button
                        ref={addBbNoteBtnRef}
                        type="button"
                        className="code-action-btn"
                        aria-expanded={addingBbNote}
                        aria-controls={addingBbNote ? "harness-add-bb-note-form" : undefined}
                        onClick={() => setAddingBbNote((v) => !v)}
                        disabled={!workspaceRoot}
                      >
                        <Plus size={10} aria-hidden="true" />
                        Note
                      </button>
                      {blackboardEntries.length > 0 && (
                        confirmClearBlackboard ? (
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                            <button
                              type="button"
                              className="code-action-btn danger"
                              aria-label="Confirm clearing shared workspace blackboard"
                              onClick={() => {
                                setConfirmClearBlackboard(false);
                                void clearBlackboard();
                                restoreHarnessFocus(() => tabBtnRefs.current.swarm);
                              }}
                            >
                              Confirm Clear
                            </button>
                            <button
                              type="button"
                              className="code-action-btn"
                              onClick={() => setConfirmClearBlackboard(false)}
                            >
                              Cancel
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="code-action-btn"
                            aria-label="Clear shared workspace blackboard"
                            onClick={() => setConfirmClearBlackboard(true)}
                          >
                            Clear
                          </button>
                        )
                      )}
                    </div>
                  </div>
                  {addingBbNote && (
                    <div
                      id="harness-add-bb-note-form"
                      style={{ display: "flex", flexDirection: "column", gap: 4 }}
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          setAddingBbNote(false);
                          restoreHarnessFocus(() => addBbNoteBtnRef.current);
                        }
                      }}
                    >
                      <div style={{ display: "flex", gap: 4 }}>
                        <select
                          aria-label="Target stream"
                          className="field-input"
                          value={bbTargetThreadId}
                          onChange={(e) => setBbTargetThreadId(e.target.value)}
                          style={{ width: "42%", fontSize: "var(--fs-2xs)", padding: "2px 4px" }}
                        >
                          <option value="*">All streams</option>
                          {threads
                            .filter((th) => th.id !== activeThreadId)
                            .map((th) => (
                              <option key={th.id} value={th.id}>
                                {th.title}
                              </option>
                            ))}
                        </select>
                        <input
                          type="text"
                          className="field-input mono"
                          aria-label="Blackboard topic"
                          placeholder="topic"
                          value={bbTopicDraft}
                          onChange={(e) => setBbTopicDraft(e.target.value)}
                          style={{ width: "26%", fontSize: "var(--fs-2xs)" }}
                        />
                        <input
                          type="text"
                          autoFocus
                          className="field-input"
                          aria-label="Blackboard note title"
                          placeholder="Handoff title…"
                          value={bbTitleDraft}
                          onChange={(e) => setBbTitleDraft(e.target.value)}
                          style={{ flex: 1, fontSize: "var(--fs-2xs)" }}
                        />
                      </div>
                      <textarea
                        className="field-input"
                        rows={2}
                        aria-label="Blackboard note content"
                        placeholder={
                          bbTargetThreadId === "*"
                            ? "Share finding, endpoint, or constraint with all running lanes…"
                            : "Send a targeted handoff note directly to the selected stream…"
                        }
                        value={bbContentDraft}
                        onChange={(e) => setBbContentDraft(e.target.value)}
                        style={{ resize: "vertical", padding: "4px 6px", fontSize: "var(--fs-2xs)" }}
                      />
                      <div style={{ display: "flex", justifyContent: "flex-end", gap: 4 }}>
                        <button
                          type="button"
                          className="code-action-btn"
                          onClick={() => {
                            setAddingBbNote(false);
                            setBbTargetThreadId("*");
                            restoreHarnessFocus(() => addBbNoteBtnRef.current);
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="code-action-btn gold"
                          disabled={!bbTitleDraft.trim() || !bbContentDraft.trim() || postingBbNote}
                          onClick={async () => {
                            if (postingBbNote) return;
                            const postedTitle = bbTitleDraft.trim();
                            const postedContent = bbContentDraft.trim();
                            const postedTopic = bbTopicDraft.trim() || "note";
                            setPostingBbNote(true);
                            try {
                              if (bbTargetThreadId !== "*" && threads.some((th) => th.id === bbTargetThreadId)) {
                                await sendNoteToThread(bbTargetThreadId, postedTitle, postedContent, postedTopic);
                                if (!mountedRef.current) return;
                                setBbTitleDraft("");
                                setBbContentDraft("");
                                setBbTargetThreadId("*");
                                setAddingBbNote(false);
                                announce(`Sent handoff note ${postedTitle}`);
                                restoreHarnessFocus(() => addBbNoteBtnRef.current);
                              } else {
                                const created = await postBlackboardNote({
                                  topic: postedTopic,
                                  title: postedTitle,
                                  content: postedContent,
                                  authorLabel: "Operator",
                                  authorThreadId: "operator",
                                  deliverLive: true,
                                });
                                if (!mountedRef.current || !created) return;
                                setBbTitleDraft("");
                                setBbContentDraft("");
                                setBbTargetThreadId("*");
                                setAddingBbNote(false);
                                announce(`Posted blackboard note ${postedTitle}`);
                                restoreHarnessFocus(() => addBbNoteBtnRef.current);
                              }
                            } finally {
                              if (mountedRef.current) setPostingBbNote(false);
                            }
                          }}
                        >
                          {postingBbNote
                            ? "Sending…"
                            : bbTargetThreadId === "*"
                              ? "Post note"
                              : "Send note"}
                        </button>
                      </div>
                    </div>
                  )}
                  {blackboardEntries.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      No shared notes yet.
                    </div>
                  ) : (
                    <>
                    {(showAllBlackboard ? [...blackboardEntries].reverse() : [...blackboardEntries].reverse().slice(0, 10)).map((entry) => {
                      const bbOpen = Boolean(expandedBlackboardIds[entry.id]);
                      const bbBodyId = `harness-bb-body-${entry.id}`;
                      const authorThreadExists = Boolean(
                        entry.authorThreadId && threads.some((t) => t.id === entry.authorThreadId)
                      );
                      const targetThreadExists = Boolean(
                        entry.targetThreadId && threads.some((t) => t.id === entry.targetThreadId)
                      );
                      const mergeBlackboardEntry = () => {
                        const refsBlock =
                          entry.fileRefs && entry.fileRefs.length > 0
                            ? `\n\nReferenced files:\n${entry.fileRefs
                                .map((fp) => `- ${relativeToRoot(workspaceRoot, fp)}`)
                                .join("\n")}`
                            : "";
                        mergeIntoActiveThread({
                          label: `${entry.topic}: ${entry.title}`,
                          content: `${entry.title} (${entry.authorLabel})\n\n${entry.content}${refsBlock}`,
                          sourceId: entry.id,
                        });
                        focusAgentStage();
                      };
                      return (
                      <div
                        key={entry.id}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setInspectorCtx({
                            x: e.clientX,
                            y: e.clientY,
                            label: `Blackboard note ${entry.title} actions`,
                            items: [
                              {
                                id: "merge-bb",
                                label: "Merge into Active Thread",
                                icon: <ArrowUpRight size={12} />,
                                onSelect: mergeBlackboardEntry,
                              },
                              {
                                id: "copy-bb",
                                label: "Copy Blackboard Note",
                                icon: <Copy size={12} />,
                                onSelect: () =>
                                  void copyTextToClipboard(`[${entry.topic}] ${entry.title}\n${entry.content}`).then((ok) => {
                                    if (mountedRef.current) {
                                      pushToast(ok ? "info" : "error", ok ? "Copied blackboard note" : "Copy failed");
                                    }
                                  }),
                              },
                              ...(authorThreadExists
                                ? [
                                    {
                                      id: "jump-author",
                                      label: `Jump to ${entry.authorLabel}`,
                                      icon: <ExternalLink size={12} />,
                                      onSelect: () => focusAgentStage({ threadId: entry.authorThreadId! }),
                                    },
                                  ]
                                : []),
                              ...(targetThreadExists
                                ? [
                                    {
                                      id: "jump-target",
                                      label: "Jump to Target Stream",
                                      icon: <ExternalLink size={12} />,
                                      onSelect: () => focusAgentStage({ threadId: entry.targetThreadId! }),
                                    },
                                  ]
                                : []),
                              { id: "div-bb-del", divider: true },
                              {
                                id: "del-bb-entry",
                                label: "Delete Blackboard Entry",
                                icon: <Trash2 size={12} />,
                                danger: true,
                                onSelect: () => void deleteBlackboardEntry(entry.id),
                              },
                            ],
                          });
                        }}
                        style={{
                          padding: "5px 7px",
                          borderRadius: 4,
                          background: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 4,
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
                          <button
                            type="button"
                            className="search-hit-row"
                            aria-expanded={bbOpen}
                            aria-controls={bbOpen ? bbBodyId : undefined}
                            onClick={() =>
                              setExpandedBlackboardIds((prev) => ({ ...prev, [entry.id]: !prev[entry.id] }))
                            }
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 4,
                              flex: 1,
                              minWidth: 0,
                              padding: "1px 2px",
                              textAlign: "left",
                            }}
                          >
                            {bbOpen ? (
                              <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                            ) : (
                              <ChevronRight size={10} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                            )}
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--ink-primary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              [{entry.topic}] {entry.title}
                            </span>
                          </button>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0 }}>
                            <button
                              type="button"
                              className="code-action-btn"
                              aria-label={`Copy blackboard entry ${entry.title}`}
                              onClick={() =>
                                void copyTextToClipboard(`[${entry.topic}] ${entry.title}\n${entry.content}`).then((ok) => {
                                  if (!mountedRef.current) return;
                                  pushToast(ok ? "info" : "error", ok ? "Copied blackboard note" : "Clipboard write failed");
                                  if (ok) announce(`Copied blackboard note ${entry.title}`, "verbose");
                                })
                              }
                            >
                              Copy
                            </button>
                            <button
                              type="button"
                              className="code-action-btn"
                              aria-label={`Merge blackboard entry ${entry.title} into active thread`}
                              onClick={mergeBlackboardEntry}
                            >
                              Attach to chat
                            </button>
                            <button
                              type="button"
                              className="icon-btn"
                              aria-label={`Delete blackboard entry ${entry.title}`}
                              title="Delete entry"
                              onClick={() => void deleteBlackboardEntry(entry.id)}
                              style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))" }}
                            >
                              <Trash2 size={9} aria-hidden="true" />
                            </button>
                          </div>
                        </div>
                        {(authorThreadExists || targetThreadExists) && (
                          <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                            {authorThreadExists && (
                              <button
                                type="button"
                                className="code-action-btn"
                                onClick={() => focusAgentStage({ threadId: entry.authorThreadId! })}
                                title={`Focus author stream: ${entry.authorLabel}`}
                              >
                                From: {entry.authorLabel}
                              </button>
                            )}
                            {targetThreadExists && (
                              <button
                                type="button"
                                className="code-action-btn"
                                onClick={() => focusAgentStage({ threadId: entry.targetThreadId! })}
                                title="Focus target peer stream"
                              >
                                → {threads.find((t) => t.id === entry.targetThreadId)?.title ?? "Target"}
                              </button>
                            )}
                          </div>
                        )}
                        <div
                          id={bbOpen ? bbBodyId : undefined}
                          className={bbOpen ? "selectable" : undefined}
                          style={{
                            fontSize: "var(--fs-2xs)",
                            color: bbOpen ? "var(--ink-secondary)" : "var(--ink-muted)",
                            whiteSpace: bbOpen ? "pre-wrap" : undefined,
                            lineHeight: 1.4,
                          }}
                        >
                          {bbOpen
                            ? `${entry.authorLabel}\n${entry.content}`
                            : `${entry.authorLabel} · ${entry.content.slice(0, 110)}${entry.content.length > 110 ? "…" : ""}`}
                        </div>
                        {bbOpen && entry.fileRefs && entry.fileRefs.length > 0 && (
                          <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                            {entry.fileRefs.map((refPath) => (
                              <button
                                key={refPath}
                                type="button"
                                className="code-action-btn"
                                onClick={() => void openWorkspaceFileRef(refPath)}
                              >
                                <FileCode size={9} aria-hidden="true" />
                                {relativeToRoot(workspaceRoot, refPath)}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                      );
                    })}
                    {blackboardEntries.length > 10 && (
                      <button
                        type="button"
                        className="code-action-btn"
                        style={{ alignSelf: "flex-end" }}
                        onClick={() => setShowAllBlackboard((v) => !v)}
                      >
                        {showAllBlackboard ? "Show fewer" : `Show all (${blackboardEntries.length})`}
                      </button>
                    )}
                    </>
                  )}
                </div>

                {/* Permanent RoE Scope Rules Card (Always Reachable) */}
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                    <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <Shield size={11} aria-hidden="true" color="var(--ink-muted)" />
                      <span>Scope ({scopeRules.filter((r) => r.enabled).length})</span>
                    </span>
                    <span style={{ fontSize: "var(--fs-2xs)", color: settings.mandatoryScopeAttestation ? "var(--sev-medium)" : "var(--ink-muted)" }}>
                      {settings.mandatoryScopeAttestation ? "Strict allowlist" : "Open"}
                    </span>
                  </div>
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      const pat = scopePatternDraft.trim();
                      if (!pat) return;
                      addScopeRule(pat, scopeModeDraft);
                      setScopePatternDraft("");
                      announce(`Added ${scopeModeDraft} scope rule ${pat}`);
                    }}
                    style={{ display: "flex", gap: 4, alignItems: "center" }}
                  >
                    <button
                      type="button"
                      className={`code-action-btn ${scopeModeDraft === "deny" ? "danger" : "gold"}`}
                      onClick={() => setScopeModeDraft((m) => (m === "allow" ? "deny" : "allow"))}
                      title="Toggle Allow or Deny rule mode"
                      style={{ flexShrink: 0 }}
                    >
                      {scopeModeDraft === "deny" ? "Deny" : "Allow"}
                    </button>
                    <input
                      type="text"
                      className="field-input mono"
                      aria-label="Add RoE scope pattern"
                      placeholder="*.target.local or /admin"
                      value={scopePatternDraft}
                      onChange={(e) => setScopePatternDraft(e.target.value)}
                      style={{ flex: 1, minWidth: 0, fontSize: "var(--fs-2xs)" }}
                    />
                    <button
                      type="submit"
                      className="code-action-btn gold"
                      disabled={!scopePatternDraft.trim()}
                      aria-label="Add RoE scope rule"
                    >
                      <Plus size={10} aria-hidden="true" />
                    </button>
                  </form>
                  {scopeRules.length === 0 ? (
                    <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      {settings.mandatoryScopeAttestation
                        ? "Strict allowlist active — add at least one ALLOW rule."
                        : "Open Lab mode — all non-metadata targets allowed unless explicitly DENY-listed."}
                    </div>
                  ) : (
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 3,
                        maxHeight: "calc(220px * var(--ui-zoom, 1))",
                        overflowY: "auto",
                      }}
                    >
                      {scopeRules.map((r) => (
                        <div
                          key={r.id}
                          className="mono"
                          style={{
                            padding: "3px 6px",
                            borderRadius: 4,
                            background: "var(--bg-elevated)",
                            border: "1px solid var(--border-hairline)",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 5,
                            opacity: r.enabled || editingScopeRuleId === r.id ? 1 : 0.5,
                            fontSize: "var(--fs-2xs)",
                          }}
                        >
                          {editingScopeRuleId === r.id ? (
                            <form
                              onSubmit={(e) => {
                                e.preventDefault();
                                const pat = editingScopePatternDraft.trim();
                                if (!pat) return;
                                updateScopeRule(r.id, { pattern: pat, mode: editingScopeModeDraft });
                                setEditingScopeRuleId(null);
                              }}
                              style={{ display: "flex", alignItems: "center", gap: 4, flex: 1, minWidth: 0 }}
                            >
                              <button
                                type="button"
                                className={`code-action-btn ${editingScopeModeDraft === "deny" ? "danger" : "gold"}`}
                                onClick={() => setEditingScopeModeDraft((m) => (m === "allow" ? "deny" : "allow"))}
                              >
                                {editingScopeModeDraft === "deny" ? "Deny" : "Allow"}
                              </button>
                              <input
                                type="text"
                                className="field-input mono"
                                autoFocus
                                value={editingScopePatternDraft}
                                onChange={(e) => setEditingScopePatternDraft(e.target.value)}
                                onKeyDown={(e) => {
                                  if (e.key === "Escape") {
                                    e.preventDefault();
                                    setEditingScopeRuleId(null);
                                  }
                                }}
                                style={{ flex: 1, minWidth: 0, fontSize: "var(--fs-2xs)" }}
                              />
                              <button type="submit" className="code-action-btn gold" disabled={!editingScopePatternDraft.trim()}>
                                Save
                              </button>
                              <button type="button" className="code-action-btn" onClick={() => setEditingScopeRuleId(null)}>
                                Cancel
                              </button>
                            </form>
                          ) : (
                            <>
                              <button
                                type="button"
                                className="search-hit-row"
                                onClick={() => toggleScopeRule(r.id)}
                                title={r.enabled ? "Click to disable rule" : "Click to enable rule"}
                                style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, flex: 1, padding: 0, textAlign: "left" }}
                              >
                                <span style={{ color: r.mode === "deny" ? "var(--sev-critical)" : "var(--sev-ok)", fontWeight: 500, flexShrink: 0 }}>
                                  {r.mode === "deny" ? "Deny" : "Allow"}
                                </span>
                                <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.pattern}</span>
                              </button>
                              {confirmDeleteScopeRuleId === r.id ? (
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0 }}>
                                  <button
                                    type="button"
                                    className="code-action-btn danger"
                                    aria-label={`Confirm remove scope rule ${r.pattern}`}
                                    onClick={() => {
                                      setConfirmDeleteScopeRuleId(null);
                                      removeScopeRule(r.id);
                                    }}
                                  >
                                    Remove rule
                                  </button>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    onClick={() => setConfirmDeleteScopeRuleId(null)}
                                  >
                                    Cancel
                                  </button>
                                </span>
                              ) : (
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 2, flexShrink: 0 }}>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    aria-label={`Edit scope rule ${r.pattern}`}
                                    title="Edit scope rule"
                                    onClick={() => {
                                      setConfirmDeleteScopeRuleId(null);
                                      setEditingScopeRuleId(r.id);
                                      setEditingScopePatternDraft(r.pattern);
                                      setEditingScopeModeDraft(r.mode);
                                    }}
                                  >
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    aria-label={`Remove scope rule ${r.pattern}`}
                                    onClick={() => setConfirmDeleteScopeRuleId(r.id)}
                                  >
                                    <X size={9} aria-hidden="true" />
                                  </button>
                                </span>
                              )}
                            </>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Security Findings */}
                <div
                  style={{
                    padding: "8px",
                    borderRadius: 5,
                    background: "var(--bg-void)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <ShieldAlert size={11} aria-hidden="true" color="var(--sev-critical)" />
                      <span>Findings Ledger ({findings.length})</span>
                    </span>
                    <button
                      type="button"
                      className="code-action-btn gold"
                      onClick={() => {
                        const created = createFinding();
                        openSpecialTab("finding", `finding:${created.id}`, created.title, {
                          findingId: created.id,
                          subtitle: created.severity.toUpperCase(),
                        });
                        announce(`Created finding ${created.id.toUpperCase()}`);
                      }}
                    >
                      <Plus size={10} aria-hidden="true" />
                      <span>New finding</span>
                    </button>
                  </div>
                  {findings.length === 0 ? (
                    <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      No findings yet.
                    </div>
                  ) : (
                    <>
                    {(showAllFindings ? findings : findings.slice(0, 20)).map((f) => (
                      <div
                        key={f.id}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setInspectorCtx({
                            x: e.clientX,
                            y: e.clientY,
                            label: `Finding ${f.title} actions`,
                            items: [
                              {
                                id: "inspect-f",
                                label: "Inspect & Edit Finding",
                                icon: <ExternalLink size={12} />,
                                onSelect: () =>
                                  openSpecialTab("finding", `finding:${f.id}`, f.title, {
                                    findingId: f.id,
                                    subtitle: f.severity.toUpperCase(),
                                  }),
                              },
                              ...(f.filePath
                                ? [
                                    {
                                      id: "open-f-file",
                                      label: `Open ${pathBasename(f.filePath)}${f.lineNumber ? `:${f.lineNumber}` : ""}`,
                                      icon: <FileCode size={12} />,
                                      onSelect: () => void openWorkspaceFileRef(f.filePath!, f.lineNumber),
                                    },
                                  ]
                                : []),
                              {
                                id: "send-f-agent",
                                label: "Send to Active Agent",
                                icon: <ArrowUpRight size={12} />,
                                onSelect: () => {
                                  attachContextChip({
                                    id: `finding:${f.id}`,
                                    kind: "finding",
                                    label: `@finding:${f.id}`,
                                    detail: f.title,
                                    payload: `[${f.severity.toUpperCase()} · CVSS ${f.cvss.toFixed(1)}] ${f.title}\n${f.description}${f.filePath ? `\nFile: ${f.filePath}${f.lineNumber ? `:${f.lineNumber}` : ""}` : ""}`,
                                  });
                                  focusAgentStage();
                                },
                              },
                              {
                                id: "copy-f",
                                label: "Copy Finding Summary",
                                icon: <Copy size={12} />,
                                onSelect: () =>
                                  void copyTextToClipboard(
                                    `[${f.severity.toUpperCase()} · CVSS ${f.cvss.toFixed(1)}] ${f.title}\n${f.description}`
                                  ).then((ok) => {
                                    if (mountedRef.current) {
                                      pushToast(ok ? "info" : "error", ok ? "Copied finding summary" : "Copy failed");
                                    }
                                  }),
                              },
                              { id: "div-f-del", divider: true },
                              {
                                id: "del-f",
                                label: "Delete Finding",
                                icon: <Trash2 size={12} />,
                                danger: true,
                                onSelect: () => {
                                  deleteFinding(f.id);
                                  announce(`Deleted finding ${f.title}`);
                                },
                              },
                            ],
                          });
                        }}
                        style={{
                          padding: "6px 7px",
                          borderRadius: 4,
                          background: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 3,
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                          <span
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 6,
                              fontSize: "var(--fs-2xs)",
                              fontWeight: 500,
                              color:
                                f.severity === "critical"
                                  ? "var(--sev-critical)"
                                  : f.severity === "high"
                                    ? "var(--sev-high)"
                                    : f.severity === "medium"
                                      ? "var(--sev-medium)"
                                      : "var(--sev-low)",
                            }}
                          >
                            <span>{f.severity.charAt(0).toUpperCase() + f.severity.slice(1)}</span>
                            <span className="mono" style={{ color: "var(--ink-secondary)" }}>CVSS {f.cvss.toFixed(1)}</span>
                          </span>
                          {f.filePath && (
                            <button
                              type="button"
                              className="pill-btn"
                              onClick={() => void openWorkspaceFileRef(f.filePath!, f.lineNumber)}
                            >
                              {pathBasename(f.filePath)}
                              {f.lineNumber ? `:${f.lineNumber}` : ""}
                            </button>
                          )}
                        </div>
                        <button
                          type="button"
                          className="search-hit-row"
                          onClick={() =>
                            openSpecialTab("finding", `finding:${f.id}`, f.title, {
                              findingId: f.id,
                              subtitle: f.severity.toUpperCase(),
                            })
                          }
                          title="Inspect & edit full Finding (CVSS, PoC, Remediation) in Peek Sheet"
                          style={{
                            width: "100%",
                            padding: "2px 4px",
                            borderRadius: 3,
                            textAlign: "left",
                            fontSize: "var(--fs-xs)",
                            fontWeight: 600,
                            color: "var(--ink-primary)",
                          }}
                        >
                          {f.title}
                        </button>
                      </div>
                    ))}
                    {findings.length > 20 && (
                      <button
                        type="button"
                        className="code-action-btn"
                        style={{ alignSelf: "flex-end" }}
                        onClick={() => setShowAllFindings((v) => !v)}
                      >
                        {showAllFindings ? "Show fewer" : `Show all (${findings.length})`}
                      </button>
                    )}
                    </>
                  )}
                </div>
              </>
            )}
          </div>
        </aside>
        </>
      )}
      <ContextMenu
        open={Boolean(inspectorCtx)}
        x={inspectorCtx?.x ?? 0}
        y={inspectorCtx?.y ?? 0}
        items={inspectorCtx?.items ?? []}
        onClose={() => setInspectorCtx(null)}
        ariaLabel={inspectorCtx?.label ?? "Harness inspector actions"}
      />
    </div>
  );
};
