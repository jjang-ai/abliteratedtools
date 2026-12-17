// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Copy,
  CornerDownRight,
  ExternalLink,
  FolderOpen,
  FolderPlus,
  GitFork,
  Globe,
  MessageSquare,
  MoreHorizontal,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Radar,
  Search,
  Send,
  Settings,
  Share2,
  Shield,
  Sparkles,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { useShallow } from "zustand/react/shallow";
import type { AgentThread, SwarmSession, WorkspaceSessionSummary, WorkspaceThreadSummary } from "@abliterated/contracts";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { useI18n } from "@/hooks/useI18n";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { ipc } from "@/lib/ipc";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { isImeComposing } from "@/lib/ime";
import { pathBasename, pathsEqualCrossPlatform } from "@/lib/pathUtils";
import { revealInFileManagerLabel } from "@/lib/platform";
import { sortThreadsPinnedFirst } from "@/lib/agentTelemetry";

// Preserve sidebar expansion & search state seamlessly across IDE <-> Pure Harness switches
const WORKSPACE_RAIL_MEMORY: {
  expandedWs: Record<string, boolean>;
  expandedSwarms: Record<string, boolean>;
  searchOpen: boolean;
  filterText: string;
} = {
  expandedWs: {},
  expandedSwarms: {},
  searchOpen: false,
  filterText: "",
};

interface WorkspaceTreeRailProps {
  /** Whether hosted inside Pure Harness left rail or IDE primary sidebar */
  host: "harness" | "ide";
  /** Whether this rail is currently visible (disables global Escape & clears transient dialogs when hidden) */
  active?: boolean;
}

interface WorkspaceNodeEntry {
  root: string;
  name: string;
  isActive: boolean;
  existsOnDisk: boolean;
  summary?: WorkspaceSessionSummary;
}

export const WorkspaceTreeRail: React.FC<WorkspaceTreeRailProps> = ({ host, active = true }) => {
  const {
    workspaceRoot,
    registeredWorkspaces,
    workspaceCatalog,
    threads,
    pendingApprovalsByThread,
    activeThreadId,
    activeRunIdsByThread,
    compactingThreads,
    swarmSessions,
    findings,
    scopeRules,
    proxyRunning,
    agentActivity,
    shellMode,
    openWorkspace,
    addWorkspaceFolders,
    removeWorkspaceFromList,
    relocateSavedWorkspace,
    refreshWorkspaceCatalog,
    focusAgentStage,
    createNewThread,
    renameThread,
    togglePinThread,
    deleteThread,
    deleteSwarmSession,
    stopThreadRun,
    stopSwarm,
    attachStreamContextChip,
    sendNoteToThread,
    openSpecialTab,
    openSettingsAtSection,
    focusHarnessInspectorTab,
    setActiveView,
    setBottomOpen,
    setActiveBottomTab,
    setShellMode,
    setLeftOpen,
    announce,
    pushToast,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      registeredWorkspaces: s.registeredWorkspaces,
      workspaceCatalog: s.workspaceCatalog,
      threads: s.threads,
      pendingApprovalsByThread: s.pendingApprovalsByThread,
      activeThreadId: s.activeThreadId,
      activeRunIdsByThread: s.activeRunIdsByThread,
      compactingThreads: s.compactingThreads,
      swarmSessions: s.swarmSessions,
      findings: s.findings,
      scopeRules: s.scopeRules,
      proxyRunning: s.proxyRunning,
      agentActivity: s.agentActivity,
      shellMode: s.shellMode,
      openWorkspace: s.openWorkspace,
      addWorkspaceFolders: s.addWorkspaceFolders,
      removeWorkspaceFromList: s.removeWorkspaceFromList,
      relocateSavedWorkspace: s.relocateSavedWorkspace,
      refreshWorkspaceCatalog: s.refreshWorkspaceCatalog,
      focusAgentStage: s.focusAgentStage,
      createNewThread: s.createNewThread,
      renameThread: s.renameThread,
      togglePinThread: s.togglePinThread,
      deleteThread: s.deleteThread,
      deleteSwarmSession: s.deleteSwarmSession,
      stopThreadRun: s.stopThreadRun,
      stopSwarm: s.stopSwarm,
      attachStreamContextChip: s.attachStreamContextChip,
      sendNoteToThread: s.sendNoteToThread,
      openSpecialTab: s.openSpecialTab,
      openSettingsAtSection: s.openSettingsAtSection,
      focusHarnessInspectorTab: s.focusHarnessInspectorTab,
      setActiveView: s.setActiveView,
      setBottomOpen: s.setBottomOpen,
      setActiveBottomTab: s.setActiveBottomTab,
      setShellMode: s.setShellMode,
      setLeftOpen: s.setLeftOpen,
      announce: s.announce,
      pushToast: s.pushToast,
    }))
  );

  const { t } = useI18n();
  const [expandedWs, setExpandedWs] = useState<Record<string, boolean>>(() => ({
    ...WORKSPACE_RAIL_MEMORY.expandedWs,
  }));
  const [expandedSwarms, setExpandedSwarms] = useState<Record<string, boolean>>(() => ({
    ...WORKSPACE_RAIL_MEMORY.expandedSwarms,
  }));
  const [searchOpen, setSearchOpen] = useState(() => WORKSPACE_RAIL_MEMORY.searchOpen);
  const [filterText, setFilterText] = useState(() => WORKSPACE_RAIL_MEMORY.filterText);
  useEffect(() => {
    WORKSPACE_RAIL_MEMORY.expandedWs = expandedWs;
  }, [expandedWs]);
  useEffect(() => {
    WORKSPACE_RAIL_MEMORY.expandedSwarms = expandedSwarms;
  }, [expandedSwarms]);
  useEffect(() => {
    WORKSPACE_RAIL_MEMORY.searchOpen = searchOpen;
  }, [searchOpen]);
  useEffect(() => {
    WORKSPACE_RAIL_MEMORY.filterText = filterText;
  }, [filterText]);
  const [pickingFolders, setPickingFolders] = useState(false);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [renamingThreadId, setRenamingThreadId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<
    | { kind: "thread"; threadId: string; title: string; isLast: boolean }
    | { kind: "swarm"; swarmId: string; title: string; laneCount: number }
    | { kind: "workspace"; root: string; name: string }
    | null
  >(null);
  const [peerNoteTarget, setPeerNoteTarget] = useState<{ threadId: string; title: string } | null>(null);
  const [peerNoteDraft, setPeerNoteDraft] = useState("");
  const [sendingNote, setSendingNote] = useState(false);
  const mountedRef = useRef(true);
  const railRootRef = useRef<HTMLDivElement>(null);
  const cancelRenameRef = useRef(false);
  const focusRafRef = useRef<number | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const searchToggleBtnRef = useRef<HTMLButtonElement>(null);
  const addWorkspaceBtnRef = useRef<HTMLButtonElement>(null);
  const bottomAddWorkspaceBtnRef = useRef<HTMLButtonElement>(null);
  const confirmCancelBtnRef = useRef<HTMLButtonElement>(null);

  const restoreRailFocus = (
    getEl: () => HTMLElement | null | undefined,
    opts?: { onlyIfDropped?: boolean }
  ) => {
    if (focusRafRef.current !== null) {
      cancelAnimationFrame(focusRafRef.current);
      focusRafRef.current = null;
    }
    focusRafRef.current = requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      if (opts?.onlyIfDropped) {
        const active = document.activeElement as HTMLElement | null;
        if (
          active &&
          active !== document.body &&
          active !== document.documentElement &&
          document.contains(active) &&
          !(active as HTMLButtonElement).disabled &&
          active.getClientRects().length > 0
        ) {
          return;
        }
      }
      const el = getEl();
      if (
        el &&
        document.contains(el) &&
        el.getClientRects().length > 0 &&
        !(el as HTMLButtonElement).disabled
      ) {
        el.focus();
      }
    });
  };

  useEffect(() => {
    mountedRef.current = true;
    void refreshWorkspaceCatalog();
    return () => {
      mountedRef.current = false;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, [refreshWorkspaceCatalog]);

  // Keep newly active workspace expanded and purge stale transient UI targeting previous workspace threads
  useEffect(() => {
    setPeerNoteTarget(null);
    setPeerNoteDraft("");
    setConfirmDelete(null);
    setRenamingThreadId(null);
    setCtxMenu(null);
    if (!workspaceRoot) return;
    setExpandedWs((prev) => ({ ...prev, [workspaceRoot]: true }));
  }, [workspaceRoot]);

  // Clear transient inline dialogs when hidden by lazy-mounted PrimarySidebar view switches
  useEffect(() => {
    if (!active) {
      setConfirmDelete(null);
      setPeerNoteTarget(null);
      setPeerNoteDraft("");
      setCtxMenu(null);
      setRenamingThreadId(null);
    }
  }, [active]);

  // Escape closes inline confirm / peer note / search cleanly (never fighting modals, menus, or Monaco popups)
  useEffect(() => {
    if (!active || (!confirmDelete && !peerNoteTarget && !searchOpen && !filterText)) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented || e.isComposing) return;
      if (ctxMenu) return;
      if (
        document.querySelector(
          '.modal-backdrop, [role="dialog"]:not([data-rail-inline-dialog="true"]):not(#harness-peek-sheet), [role="alertdialog"]:not([data-rail-inline-dialog="true"]), [role="menu"], [data-dropdown-portal="true"], .find-widget.visible, .suggest-widget.visible, .rename-box.visible, .monaco-hover'
        )
      ) {
        return;
      }
      if (confirmDelete) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setConfirmDelete(null);
        restoreRailFocus(() => addWorkspaceBtnRef.current);
        return;
      }
      if (peerNoteTarget) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setPeerNoteTarget(null);
        setPeerNoteDraft("");
        restoreRailFocus(() => addWorkspaceBtnRef.current);
        return;
      }
      if (
        (searchOpen || filterText) &&
        railRootRef.current?.contains(document.activeElement)
      ) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setSearchOpen(false);
        setFilterText("");
        restoreRailFocus(() => searchToggleBtnRef.current);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [active, confirmDelete, peerNoteTarget, searchOpen, filterText, ctxMenu]);

  // Move focus safely to Cancel button when inline delete alertdialog opens
  useEffect(() => {
    if (!confirmDelete) return;
    restoreRailFocus(() => confirmCancelBtnRef.current);
  }, [confirmDelete]);

  const workspaceEntries: WorkspaceNodeEntry[] = useMemo(() => {
    const out: WorkspaceNodeEntry[] = [];
    const seenRoots: string[] = [];
    const pushRoot = (root: string) => {
      const clean = root.trim();
      if (!clean) return;
      if (seenRoots.some((p) => pathsEqualCrossPlatform(p, clean))) return;
      seenRoots.push(clean);
      const summary = workspaceCatalog.find((w) => pathsEqualCrossPlatform(w.workspaceRoot, clean));
      const isActive = Boolean(workspaceRoot && pathsEqualCrossPlatform(workspaceRoot, clean));
      out.push({
        root: clean,
        name: pathBasename(clean) || clean,
        isActive,
        existsOnDisk: isActive ? true : summary?.existsOnDisk !== false,
        summary,
      });
    };
    if (workspaceRoot) pushRoot(workspaceRoot);
    for (const r of registeredWorkspaces) pushRoot(r);
    for (const w of workspaceCatalog) pushRoot(w.workspaceRoot);
    return out;
  }, [workspaceRoot, registeredWorkspaces, workspaceCatalog]);

  const normalizedQuery = filterText.trim().toLowerCase();

  const handleAddWorkspaceFolders = async (trigger: "top" | "bottom" = "top") => {
    if (pickingFolders) return;
    setPickingFolders(true);
    try {
      const picked = await ipc.pickWorkspaceFolders();
      if (!mountedRef.current) return;
      if (picked.length > 0) {
        await addWorkspaceFolders(picked, { switchToFirst: true });
      }
    } catch (err) {
      if (mountedRef.current) {
        pushToast("error", `Could not add workspace folder(s): ${String(err)}`);
      }
    } finally {
      if (mountedRef.current) {
        setPickingFolders(false);
        restoreRailFocus(
          () => (trigger === "bottom" ? bottomAddWorkspaceBtnRef.current : addWorkspaceBtnRef.current),
          { onlyIfDropped: true }
        );
      }
    }
  };

  const openWorkspaceContextMenu = (e: React.MouseEvent, ws: WorkspaceNodeEntry) => {
    e.preventDefault();
    e.stopPropagation();
    const items: ContextMenuItem[] = [
      {
        id: "new-chat",
        label: "New Chat",
        icon: <Plus size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => {
          if (ws.isActive) {
            createNewThread();
          } else {
            void openWorkspace(ws.root, { createNewThread: true });
          }
        },
      },
      {
        id: "launch-swarm",
        label: "Open Multi-Lane Swarm…",
        icon: <Sparkles size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => {
          if (ws.isActive) {
            openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
              subtitle: "Multi-Lane Harness & DAG",
            });
          } else {
            void openWorkspace(ws.root, { postSwitchAction: "open-swarm" });
          }
        },
      },
      {
        id: "open-explorer",
        label: "Browse Files in Explorer",
        icon: <FolderOpen size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => {
          if (ws.isActive) {
            if (shellMode === "harness") setShellMode("ide");
            setLeftOpen(true);
            setActiveView("explorer");
          } else {
            void openWorkspace(ws.root, { postSwitchAction: "open-explorer" });
          }
        },
      },
      {
        id: "edit-scope",
        label: "Edit Scope & RoE Rules…",
        icon: <Shield size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => {
          if (ws.isActive) {
            if (shellMode === "harness") {
              openSettingsAtSection("safety");
            } else {
              setLeftOpen(true);
              setActiveView("engagement");
            }
          } else {
            void openWorkspace(ws.root, { postSwitchAction: "open-scope" });
          }
        },
      },
      { id: "div-1", divider: true },
      {
        id: "add-folders",
        label: "Add Workspace Folder(s)…",
        icon: <FolderPlus size={12} />,
        onSelect: () => void handleAddWorkspaceFolders(),
      },
      {
        id: "reveal-finder",
        label: revealInFileManagerLabel(),
        icon: <ExternalLink size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => {
          ipc.revealInFileManager(ws.root).catch((err) => {
            if (mountedRef.current) {
              pushToast("error", `Failed revealing folder: ${String(err)}`);
            }
          });
        },
      },
      {
        id: "copy-path",
        label: "Copy Folder Path",
        icon: <Copy size={12} />,
        onSelect: () => {
          void copyTextToClipboard(ws.root).then((ok) => {
            if (!mountedRef.current) return;
            const msg = ok ? "Copied workspace path" : "Copy failed";
            pushToast(ok ? "info" : "error", msg);
            announce(msg, "verbose");
          });
        },
      },
      { id: "div-2", divider: true },
      {
        id: "remove-ws",
        label: "Remove from Workspaces…",
        icon: <Trash2 size={12} />,
        danger: true,
        onSelect: () => {
          setConfirmDelete({ kind: "workspace", root: ws.root, name: ws.name });
        },
      },
    ];
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  const openActiveThreadContextMenu = (
    e: React.MouseEvent,
    thread: AgentThread,
    swarm?: SwarmSession
  ) => {
    e.preventDefault();
    e.stopPropagation();
    const isRunning = Boolean(activeRunIdsByThread[thread.id]);
    const isCoord = Boolean(swarm && swarm.coordinatorThreadId === thread.id);
    const isCurrent = thread.id === activeThreadId;
    const isLastStandalone = !isCoord && threads.length <= 1;

    const items: ContextMenuItem[] = [
      {
        id: "open",
        label: "Open Stream",
        icon: <MessageSquare size={12} />,
        onSelect: () => focusAgentStage({ threadId: thread.id }),
      },
      {
        id: "rename",
        label: "Rename…",
        icon: <Pencil size={12} />,
        onSelect: () => {
          startInlineRename(thread.id, isCoord && swarm ? swarm.title : thread.title);
        },
      },
      {
        id: "pin",
        label: thread.pinned ? "Unpin" : "Pin to Top",
        icon: thread.pinned ? <PinOff size={12} /> : <Pin size={12} />,
        onSelect: () => togglePinThread(thread.id),
      },
      ...(swarm
        ? [
            {
              id: "open-swarm-view",
              label: "Open Swarm Board",
              icon: <GitFork size={12} />,
              onSelect: () => {
                useWorkbenchStore.getState().selectSwarmSession(swarm.id);
                openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                  subtitle: "Multi-Lane Harness & DAG",
                });
              },
            },
          ]
        : []),
      ...(!isCurrent
        ? [
            { id: "div-ctx", divider: true },
            {
              id: "share-context",
              label: "Attach Context to Active Chat (@stream)",
              icon: <Share2 size={12} />,
              onSelect: () => {
                attachStreamContextChip(thread.id);
              },
            },
            {
              id: "send-note",
              label: "Send Live Note to Stream…",
              icon: <Send size={12} />,
              onSelect: () => {
                setPeerNoteTarget({ threadId: thread.id, title: thread.title });
                setPeerNoteDraft("");
              },
            },
          ]
        : []),
      ...(isRunning ||
      Boolean(compactingThreads[thread.id]) ||
      (isCoord &&
        swarm &&
        (swarm.status === "planning" || swarm.status === "running" || swarm.status === "synthesizing"))
        ? [
            { id: "div-stop", divider: true },
            {
              id: "stop",
              label: isCoord && swarm ? "Stop Swarm" : "Stop Running Turn",
              icon: <Square size={12} />,
              danger: true,
              onSelect: () => {
                if (isCoord && swarm) stopSwarm(swarm.id);
                else stopThreadRun(thread.id);
              },
            },
          ]
        : []),
      { id: "div-del", divider: true },
      {
        id: "delete",
        label: isCoord && swarm
          ? "Delete Swarm & All Lanes…"
          : isLastStandalone
            ? "Reset Chat History…"
            : "Delete Chat…",
        icon: <Trash2 size={12} />,
        danger: true,
        onSelect: () => {
          if (isCoord && swarm) {
            setConfirmDelete({
              kind: "swarm",
              swarmId: swarm.id,
              title: swarm.title,
              laneCount: swarm.lanes.length,
            });
          } else {
            setConfirmDelete({
              kind: "thread",
              threadId: thread.id,
              title: thread.title,
              isLast: isLastStandalone,
            });
          }
        },
      },
    ];
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  const openSavedThreadContextMenu = (
    e: React.MouseEvent,
    ws: WorkspaceNodeEntry,
    saved: WorkspaceThreadSummary
  ) => {
    e.preventDefault();
    e.stopPropagation();
    const items: ContextMenuItem[] = [
      {
        id: "switch-open",
        label: "Switch Workspace & Open Chat",
        icon: <MessageSquare size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => void openWorkspace(ws.root, { targetThreadId: saved.id }),
      },
      {
        id: "switch-new",
        label: "Switch Workspace & New Chat",
        icon: <Plus size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => void openWorkspace(ws.root, { createNewThread: true }),
      },
      { id: "div-1", divider: true },
      {
        id: "reveal",
        label: revealInFileManagerLabel(),
        icon: <ExternalLink size={12} />,
        disabled: !ws.existsOnDisk,
        onSelect: () => {
          ipc.revealInFileManager(ws.root).catch((err) => {
            pushToast("error", `Failed revealing folder: ${String(err)}`);
          });
        },
      },
    ];
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  // Pre-partition active workspace threads into Swarm groups + standalone threads
  const activePartition = useMemo(() => {
    const swarmOwnedIds = new Set<string>();
    const swarmGroups: Array<{
      swarm: SwarmSession;
      coordinator: AgentThread | undefined;
      laneThreads: Array<{ laneId: string; index: number; title: string; status: string; thread: AgentThread }>;
    }> = [];

    for (const sw of swarmSessions) {
      const coord = threads.find((t) => t.id === sw.coordinatorThreadId);
      if (coord) swarmOwnedIds.add(coord.id);
      const laneThreads: Array<{ laneId: string; index: number; title: string; status: string; thread: AgentThread }> = [];
      for (const lane of sw.lanes) {
        const lt = threads.find((t) => t.id === lane.threadId);
        if (lt) {
          swarmOwnedIds.add(lt.id);
          laneThreads.push({
            laneId: lane.id,
            index: lane.index,
            title: lane.title || lt.title,
            status: lane.status,
            thread: lt,
          });
        }
      }
      swarmGroups.push({ swarm: sw, coordinator: coord, laneThreads });
    }

    const threadIdsSet = new Set(threads.map((t) => t.id));
    const subagentsByParentId = new Map<string, AgentThread[]>();
    const nestedSubagentIds = new Set<string>();
    for (const t of threads) {
      if (t.parentThreadId && threadIdsSet.has(t.parentThreadId)) {
        nestedSubagentIds.add(t.id);
        const list = subagentsByParentId.get(t.parentThreadId) ?? [];
        list.push(t);
        subagentsByParentId.set(t.parentThreadId, list);
      }
    }

    const standalone = sortThreadsPinnedFirst(
      threads.filter((t) => !swarmOwnedIds.has(t.id) && !nestedSubagentIds.has(t.id))
    ).sort((a, b) => {
      const aRun = activeRunIdsByThread[a.id] ? 1 : 0;
      const bRun = activeRunIdsByThread[b.id] ? 1 : 0;
      return bRun - aRun;
    });
    return { swarmGroups, standalone, subagentsByParentId };
  }, [threads, swarmSessions, activeRunIdsByThread]);

  const collectDescendantSubagents = React.useCallback(
    (rootId: string): AgentThread[] => {
      const out: AgentThread[] = [];
      const visited = new Set<string>([rootId]);
      const queue: Array<{ id: string; depth: number }> = [{ id: rootId, depth: 0 }];
      while (queue.length > 0) {
        const cur = queue.shift()!;
        if (cur.depth >= 4) continue;
        const kids = activePartition.subagentsByParentId.get(cur.id);
        if (!kids) continue;
        for (const k of kids) {
          if (visited.has(k.id)) continue;
          visited.add(k.id);
          out.push(k);
          queue.push({ id: k.id, depth: cur.depth + 1 });
        }
      }
      return out;
    },
    [activePartition.subagentsByParentId]
  );

  const threadMatchesSearchQuery = React.useCallback(
    (t: AgentThread, query: string): boolean => {
      if (!query) return true;
      const model = (t.config.customModelOverride.trim() || t.config.modelId).toLowerCase();
      return t.title.toLowerCase().includes(query) || model.includes(query);
    },
    []
  );

  const renderNestedSubagents = (
    parentId: string,
    parentModelId: string,
    depth = 0,
    visited: Set<string> = new Set([parentId]),
    parentMatchedFilter = true
  ): React.ReactNode => {
    if (depth >= 4) return null;
    const rawChildren = activePartition.subagentsByParentId.get(parentId);
    if (!rawChildren || rawChildren.length === 0) return null;
    const children = rawChildren.filter((c) => {
      if (visited.has(c.id)) return false;
      if (!normalizedQuery || parentMatchedFilter) return true;
      return (
        threadMatchesSearchQuery(c, normalizedQuery) ||
        collectDescendantSubagents(c.id).some((d) => threadMatchesSearchQuery(d, normalizedQuery))
      );
    });
    if (children.length === 0) return null;
    return (
      <div
        role="list"
        aria-label="Spawned sub-agent threads"
        style={{
          marginLeft: 12,
          paddingLeft: 6,
          borderLeft: "1px solid var(--border-hairline)",
          display: "flex",
          flexDirection: "column",
          gap: 1,
          marginTop: 1,
          marginBottom: 2,
        }}
      >
        {children.map((child) => {
          const childSelected = activeThreadId === child.id;
          const childRunning = Boolean(activeRunIdsByThread[child.id] || compactingThreads[child.id]);
          const childApproval = threadHasPendingApproval(child);
          const childUnseen = !childSelected && Boolean(agentActivity.threadUnseen[child.id]);
          const childModel = child.config.customModelOverride.trim() || child.config.modelId;
          const shortModel =
            childModel && childModel !== parentModelId
              ? childModel.split("/").pop()?.slice(0, 16)
              : null;
          const nextVisited = new Set(visited);
          nextVisited.add(child.id);
          const childMatchedFilter =
            parentMatchedFilter || threadMatchesSearchQuery(child, normalizedQuery);
          return (
            <div
              key={child.id}
              role="listitem"
              style={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}
            >
              {renamingThreadId === child.id ? (
                renderInlineRenameInput(child.id, `Rename sub-agent ${child.title}`)
              ) : (
                <div
                  className={`ws-tree-item-row ${childSelected ? "active" : ""}`}
                  onContextMenu={(e) => openActiveThreadContextMenu(e, child)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 4,
                    padding: "2px 5px",
                    borderRadius: 4,
                    background: childSelected ? "var(--accent-gold-wash)" : "transparent",
                    border: childSelected ? "1px solid var(--accent-gold-edge)" : "1px solid transparent",
                    minWidth: 0,
                  }}
                >
                  <button
                    type="button"
                    onClick={() => focusAgentStage({ threadId: child.id })}
                    onDoubleClick={() => startInlineRename(child.id, child.title)}
                    title={`${child.title} · ${child.config.provider}/${childModel || "auto"}${childRunning ? " (live)" : ""}`}
                    style={{
                      flex: 1,
                      minWidth: 0,
                      display: "flex",
                      alignItems: "center",
                      gap: 4,
                      background: "transparent",
                      border: "none",
                      padding: 0,
                      cursor: "pointer",
                      textAlign: "left",
                      color: childSelected ? "var(--ink-primary)" : "var(--ink-secondary)",
                    }}
                  >
                    {renderStatusDot(childRunning, childApproval, childUnseen) ?? (
                      <CornerDownRight size={9} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.65 }} />
                    )}
                    <span
                      style={{
                        fontSize: "var(--fs-2xs)",
                        fontWeight: childSelected ? 600 : 400,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        flex: 1,
                        minWidth: 0,
                      }}
                    >
                      {child.title}
                    </span>
                    {shortModel && (
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-muted)",
                          maxWidth: "min(calc(82px * var(--ui-zoom, 1)), 42%)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                          flexShrink: 0,
                        }}
                      >
                        {shortModel}
                      </span>
                    )}
                  </button>
                  <span className="ws-tree-row-actions">
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`Sub-agent actions for ${child.title}`}
                      onClick={(e) => openActiveThreadContextMenu(e, child)}
                      style={{ width: iconHitSize, height: iconHitSize, flexShrink: 0 }}
                    >
                      <MoreHorizontal size={10} aria-hidden="true" />
                    </button>
                  </span>
                </div>
              )}
              {renderNestedSubagents(child.id, childModel, depth + 1, nextVisited, childMatchedFilter)}
            </div>
          );
        })}
      </div>
    );
  };

  const threadHasPendingApproval = (t: AgentThread): boolean =>
    (pendingApprovalsByThread[t.id] ?? 0) > 0;

  const submitPeerNote = () => {
    if (!peerNoteTarget || !peerNoteDraft.trim() || sendingNote) return;
    const targetExists = useWorkbenchStore
      .getState()
      .threads.some((t) => t.id === peerNoteTarget.threadId);
    if (!targetExists) {
      pushToast("info", "Target stream is no longer available in this workspace");
      setPeerNoteTarget(null);
      setPeerNoteDraft("");
      restoreRailFocus(() => addWorkspaceBtnRef.current);
      return;
    }
    const targetId = peerNoteTarget.threadId;
    const body = peerNoteDraft.trim();
    setSendingNote(true);
    void sendNoteToThread(targetId, "Operator Cross-Stream Note", body).finally(() => {
      if (mountedRef.current) {
        setSendingNote(false);
        setPeerNoteTarget(null);
        setPeerNoteDraft("");
        restoreRailFocus(() => addWorkspaceBtnRef.current);
      }
    });
  };

  const startInlineRename = (threadId: string, currentTitle: string) => {
    cancelRenameRef.current = false;
    setRenamingThreadId(threadId);
    setRenameDraft(currentTitle);
  };

  const renderInlineRenameInput = (threadId: string, ariaLabel: string) => (
    <div key={`${threadId}-rename`} style={{ padding: "2px 4px" }}>
      <input
        type="text"
        className="field-input"
        autoFocus
        value={renameDraft}
        onChange={(e) => setRenameDraft(e.target.value)}
        aria-label={ariaLabel}
        style={{ width: "100%", fontSize: "var(--fs-xs)" }}
        onBlur={() => {
          const canceled = cancelRenameRef.current;
          cancelRenameRef.current = false;
          if (!canceled && renameDraft.trim()) {
            renameThread(threadId, renameDraft.trim());
          }
          setRenamingThreadId(null);
        }}
        onKeyDown={(e) => {
          if (isImeComposing(e)) return;
          if (e.key === "Enter") {
            e.preventDefault();
            cancelRenameRef.current = false;
            if (renameDraft.trim()) renameThread(threadId, renameDraft.trim());
            setRenamingThreadId(null);
            restoreRailFocus(() => addWorkspaceBtnRef.current);
          } else if (e.key === "Escape") {
            e.preventDefault();
            e.stopPropagation();
            cancelRenameRef.current = true;
            setRenamingThreadId(null);
            restoreRailFocus(() => addWorkspaceBtnRef.current);
          }
        }}
      />
    </div>
  );

  const renderStatusDot = (
    running: boolean,
    awaitingApproval: boolean,
    unseen: boolean,
    unseenTone?: "ok" | "high" | "gold"
  ) => {
    if (awaitingApproval) {
      return (
        <>
          <span
            aria-hidden="true"
            style={{
              width: 6,
              height: 6,
              borderRadius: "50%",
              background: "var(--sev-high)",
              flexShrink: 0,
            }}
          />
          <span className="sr-only">Awaiting approval</span>
        </>
      );
    }
    if (running) {
      return (
        <>
          <span className="streaming-dot" aria-hidden="true" style={{ width: 6, height: 6, flexShrink: 0 }} />
          <span className="sr-only">Running</span>
        </>
      );
    }
    if (unseen) {
      const toneColor =
        unseenTone === "high"
          ? "var(--sev-critical)"
          : unseenTone === "ok"
            ? "var(--sev-ok)"
            : "var(--accent-gold)";
      return (
        <>
          <span
            aria-hidden="true"
            style={{
              width: 5,
              height: 5,
              borderRadius: "50%",
              background: toneColor,
              flexShrink: 0,
            }}
          />
          <span className="sr-only">
            {unseenTone === "high" ? "Error update" : unseenTone === "ok" ? "Completed update" : "Unread update"}
          </span>
        </>
      );
    }
    return null;
  };

  const activeWsRollup = useMemo(() => {
    let running = false;
    let approval = false;
    let unseen = false;
    let unseenTone: "ok" | "high" | "gold" | undefined;
    for (const t of threads) {
      if (activeRunIdsByThread[t.id] || compactingThreads[t.id]) running = true;
      if (threadHasPendingApproval(t)) approval = true;
      if (t.id !== activeThreadId && agentActivity.threadUnseen[t.id]) {
        unseen = true;
        const tone = agentActivity.threadUnseen[t.id]?.tone;
        if (tone === "high" || (!unseenTone && tone)) unseenTone = tone;
      }
    }
    for (const sw of swarmSessions) {
      if (sw.status === "running" || sw.status === "planning" || sw.status === "synthesizing") {
        running = true;
      }
    }
    return { running, approval, unseen, unseenTone };
  }, [threads, swarmSessions, activeRunIdsByThread, compactingThreads, activeThreadId, agentActivity.threadUnseen]);

  const iconHitSize = "calc(18px * var(--ui-zoom, 1))";
  const chevronHitSize = "calc(16px * var(--ui-zoom, 1))";
  const visibleWorkspaceModels = useMemo(() => {
    return workspaceEntries
      .map((ws) => {
        const wsMatchesFilter =
          !normalizedQuery ||
          ws.name.toLowerCase().includes(normalizedQuery) ||
          ws.root.toLowerCase().includes(normalizedQuery);
        const savedThreads = ws.summary?.threads ?? [];
        const savedSwarms = ws.summary?.swarms ?? [];
        const savedSwarmTitleMatches =
          !ws.isActive && Boolean(normalizedQuery)
            ? savedSwarms.some((sw) => sw.title.toLowerCase().includes(normalizedQuery))
            : false;
        const activeSwarmMatches = ws.isActive
          ? activePartition.swarmGroups.filter((g) => {
              if (wsMatchesFilter || g.swarm.title.toLowerCase().includes(normalizedQuery)) {
                return true;
              }
              if (
                g.coordinator &&
                (threadMatchesSearchQuery(g.coordinator, normalizedQuery) ||
                  collectDescendantSubagents(g.coordinator.id).some((d) =>
                    threadMatchesSearchQuery(d, normalizedQuery)
                  ))
              ) {
                return true;
              }
              return g.laneThreads.some(
                (lt) =>
                  lt.title.toLowerCase().includes(normalizedQuery) ||
                  threadMatchesSearchQuery(lt.thread, normalizedQuery) ||
                  collectDescendantSubagents(lt.thread.id).some((d) =>
                    threadMatchesSearchQuery(d, normalizedQuery)
                  )
              );
            })
          : [];
        const activeStandaloneMatches = ws.isActive
          ? activePartition.standalone.filter(
              (t) =>
                wsMatchesFilter ||
                threadMatchesSearchQuery(t, normalizedQuery) ||
                collectDescendantSubagents(t.id).some((d) =>
                  threadMatchesSearchQuery(d, normalizedQuery)
                )
            )
          : [];
        const savedThreadsMatching = !ws.isActive
          ? (() => {
              if (!normalizedQuery || wsMatchesFilter) return savedThreads;
              const matchedIds = new Set<string>();
              const byId = new Map(savedThreads.map((t) => [t.id, t]));
              for (const st of savedThreads) {
                const sw = st.swarmId ? savedSwarms.find((s) => s.id === st.swarmId) : undefined;
                if (
                  st.title.toLowerCase().includes(normalizedQuery) ||
                  (sw && sw.title.toLowerCase().includes(normalizedQuery))
                ) {
                  let cur: WorkspaceThreadSummary | undefined = st;
                  const seen = new Set<string>();
                  while (cur && !seen.has(cur.id)) {
                    seen.add(cur.id);
                    matchedIds.add(cur.id);
                    cur = cur.parentThreadId ? byId.get(cur.parentThreadId) : undefined;
                  }
                }
              }
              return savedThreads.filter((st) => matchedIds.has(st.id));
            })()
          : [];
        const visible =
          !normalizedQuery ||
          wsMatchesFilter ||
          savedSwarmTitleMatches ||
          activeSwarmMatches.length > 0 ||
          activeStandaloneMatches.length > 0 ||
          savedThreadsMatching.length > 0;
        const hasChildMatch =
          Boolean(normalizedQuery) &&
          (savedSwarmTitleMatches ||
            activeSwarmMatches.length > 0 ||
            activeStandaloneMatches.length > 0 ||
            savedThreadsMatching.length > 0);
        return {
          ws,
          wsMatchesFilter,
          savedThreads,
          savedSwarms,
          activeSwarmMatches,
          activeStandaloneMatches,
          savedThreadsMatching,
          visible,
          hasChildMatch,
        };
      })
      .filter((entry) => entry.visible);
  }, [
    workspaceEntries,
    normalizedQuery,
    activePartition,
    collectDescendantSubagents,
    threadMatchesSearchQuery,
  ]);

  return (
    <div
      ref={railRootRef}
      role="region"
      className="workspace-tree-rail"
      aria-label="Workspaces and Streams"
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        minHeight: 0,
        minWidth: 0,
        background: host === "harness" ? "var(--bg-surface)" : "transparent",
      }}
    >
      {/* Clean Top Header */}
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: host === "harness" ? 8 : 0,
          padding: host === "harness" ? "10px 10px 8px" : "8px 10px 6px",
          borderBottom: "1px solid var(--border-hairline)",
          flexShrink: 0,
        }}
      >
        {host === "harness" && (
          <button
            type="button"
            className="pill-btn gold"
            onClick={() => createNewThread()}
            style={{
              width: "100%",
              justifyContent: "center",
              minHeight: "calc(30px * var(--ui-zoom, 1))",
              borderRadius: 8,
              fontSize: "var(--fs-sm)",
            }}
          >
            <Plus size={13} aria-hidden="true" />
            <span>{t("agent.newThread")}</span>
          </button>
        )}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
          <span className="eyebrow" style={{ color: "var(--ink-muted)", fontWeight: 600 }}>
            {t("workspaces.heading")}
          </span>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 3 }}>
            <button
              ref={searchToggleBtnRef}
              type="button"
              className={`icon-btn ${searchOpen || filterText ? "active" : ""}`}
              aria-expanded={searchOpen || filterText.length > 0}
              aria-controls={searchOpen || filterText.length > 0 ? "workspace-rail-filter-input" : undefined}
              aria-label="Filter workspaces and chats"
              title="Filter Workspaces & Chats"
              onClick={() => {
                setSearchOpen((prev) => {
                  const next = !prev;
                  if (!next) setFilterText("");
                  else restoreRailFocus(() => searchInputRef.current);
                  return next;
                });
              }}
            >
              <Search size={12} aria-hidden="true" />
            </button>
            <button
              ref={addWorkspaceBtnRef}
              type="button"
              className="icon-btn"
              disabled={pickingFolders}
              aria-label="Add workspace folder or multiple folders"
              title="Add Workspace Folder(s)…"
              onClick={() => void handleAddWorkspaceFolders()}
            >
              <FolderPlus size={13} aria-hidden="true" />
            </button>
          </div>
        </div>
      </div>

      {/* Optional Filter Input */}
      {(searchOpen || filterText.length > 0) && (
        <div style={{ padding: "6px 8px 4px", flexShrink: 0 }}>
          <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
            <input
              id="workspace-rail-filter-input"
              ref={searchInputRef}
              type="text"
              className="field-input"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder={t("workspaces.filterPlaceholder")}
              aria-label={t("workspaces.filterPlaceholder")}
              style={{ width: "100%", paddingRight: "calc(24px * var(--ui-zoom, 1))", fontSize: "var(--fs-xs)" }}
            />
            {filterText && (
              <button
                type="button"
                className="icon-btn"
                aria-label="Clear filter"
                onClick={() => {
                  setFilterText("");
                  restoreRailFocus(() => searchInputRef.current);
                }}
                style={{ position: "absolute", right: 2, width: iconHitSize, height: iconHitSize }}
              >
                <X size={10} aria-hidden="true" />
              </button>
            )}
          </div>
        </div>
      )}

      {/* Inline 2-Step Confirmation Banner (Zero modal blocking, Escape-safe) */}
      {confirmDelete && (
        <div
          role="alertdialog"
          data-rail-inline-dialog="true"
          aria-label="Confirm deletion"
          style={{
            margin: "6px 8px 2px",
            padding: "8px 9px",
            borderRadius: 6,
            background: "var(--bg-elevated)",
            border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
            flexShrink: 0,
          }}
        >
          <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-primary)", lineHeight: 1.35, overflowWrap: "anywhere" }}>
            {confirmDelete.kind === "swarm" ? (
              <>
                Delete swarm <strong>{confirmDelete.title}</strong> and its{" "}
                {confirmDelete.laneCount} lane{confirmDelete.laneCount === 1 ? "" : "s"}?
              </>
            ) : confirmDelete.kind === "thread" ? (
              confirmDelete.isLast ? (
                <>
                  Reset chat <strong>{confirmDelete.title}</strong>?
                </>
              ) : (
                <>
                  Delete chat <strong>{confirmDelete.title}</strong>?
                </>
              )
            ) : (
              <>
                Remove <strong>{confirmDelete.name}</strong> from Workspaces?{" "}
                <span style={{ color: "var(--ink-muted)" }}>(Disk files are never deleted.)</span>
              </>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
            {confirmDelete.kind === "workspace" ? (
              <>
                <button
                  type="button"
                  className="pill-btn danger"
                  onClick={() => {
                    const target = confirmDelete.root;
                    setConfirmDelete(null);
                    void removeWorkspaceFromList(target, { deleteSnapshot: false });
                    restoreRailFocus(() => addWorkspaceBtnRef.current);
                  }}
                >
                  Remove
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => {
                    const target = confirmDelete.root;
                    setConfirmDelete(null);
                    void removeWorkspaceFromList(target, { deleteSnapshot: true });
                    restoreRailFocus(() => addWorkspaceBtnRef.current);
                  }}
                >
                  Remove + Clear History
                </button>
              </>
            ) : (
              <button
                type="button"
                className="pill-btn danger"
                onClick={() => {
                  const target = confirmDelete;
                  setConfirmDelete(null);
                  if (target.kind === "swarm") {
                    deleteSwarmSession(target.swarmId);
                  } else {
                    deleteThread(target.threadId);
                  }
                  restoreRailFocus(() => addWorkspaceBtnRef.current);
                }}
              >
                {confirmDelete.kind === "thread" && confirmDelete.isLast ? "Reset" : "Delete"}
              </button>
            )}
            <button
              ref={confirmCancelBtnRef}
              type="button"
              className="pill-btn"
              onClick={() => {
                setConfirmDelete(null);
                restoreRailFocus(() => addWorkspaceBtnRef.current);
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Inline Cross-Stream Peer Note Composer */}
      {peerNoteTarget && (
        <div
          role="dialog"
          data-rail-inline-dialog="true"
          aria-label={`Send note to ${peerNoteTarget.title}`}
          style={{
            margin: "6px 8px 2px",
            padding: "8px 9px",
            borderRadius: 6,
            background: "var(--bg-elevated)",
            border: "1px solid var(--border-strong)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
            flexShrink: 0,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
            <span
              className="mono"
              title={`Note → ${peerNoteTarget.title}`}
              style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
            >
              Note → {peerNoteTarget.title}
            </span>
            <button
              type="button"
              className="icon-btn"
              aria-label="Cancel note"
              onClick={() => {
                setPeerNoteTarget(null);
                setPeerNoteDraft("");
                restoreRailFocus(() => addWorkspaceBtnRef.current);
              }}
            >
              <X size={10} aria-hidden="true" />
            </button>
          </div>
          <div style={{ display: "flex", gap: 4 }}>
            <input
              type="text"
              className="field-input"
              autoFocus
              value={peerNoteDraft}
              onChange={(e) => setPeerNoteDraft(e.target.value)}
              placeholder="Share finding or steer context…"
              aria-label={`Cross-stream note for ${peerNoteTarget.title}`}
              style={{ flex: 1, minWidth: 0, fontSize: "var(--fs-xs)" }}
              onKeyDown={(e) => {
                if (isImeComposing(e)) return;
                if (e.key === "Enter" && peerNoteDraft.trim() && !sendingNote) {
                  e.preventDefault();
                  submitPeerNote();
                }
              }}
            />
            <button
              type="button"
              className="pill-btn gold"
              disabled={!peerNoteDraft.trim() || sendingNote}
              onClick={submitPeerNote}
            >
              Send
            </button>
          </div>
        </div>
      )}

      {/* Main Workspaces → Streams / Swarms Tree */}
      <div
        role={visibleWorkspaceModels.length > 0 ? "list" : undefined}
        aria-label="Workspaces and agent streams"
        onContextMenu={(e) => {
          if (e.target !== e.currentTarget) return;
          e.preventDefault();
          setCtxMenu({
            x: e.clientX,
            y: e.clientY,
            items: [
              {
                id: "empty-add-ws",
                label: "Add Workspace Folder(s)…",
                icon: <FolderPlus size={12} />,
                onSelect: () => void handleAddWorkspaceFolders("top"),
              },
              ...(workspaceRoot
                ? [
                    {
                      id: "empty-new-chat",
                      label: "New Chat in Active Workspace",
                      icon: <Plus size={12} />,
                      onSelect: () => createNewThread(),
                    },
                  ]
                : []),
              { id: "empty-div", divider: true },
              {
                id: "empty-collapse-all",
                label: "Collapse All Workspaces",
                icon: <ChevronRight size={12} />,
                disabled: workspaceEntries.length === 0,
                onSelect: () => {
                  const collapsed: Record<string, boolean> = {};
                  for (const entry of workspaceEntries) collapsed[entry.root] = false;
                  setExpandedWs(collapsed);
                },
              },
            ],
          });
        }}
        style={{
          flex: 1,
          minHeight: 0,
          overflowY: "auto",
          padding: "6px 6px 10px",
          display: "flex",
          flexDirection: "column",
          gap: 4,
        }}
      >
        {workspaceEntries.length === 0 ? (
          <div style={{ padding: "14px 10px", display: "flex", flexDirection: "column", gap: 8 }}>
            <span role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
              {t("workspaces.empty")}
            </span>
            <button
              type="button"
              className="pill-btn gold"
              style={{ justifyContent: "center" }}
              onClick={() => void handleAddWorkspaceFolders("top")}
            >
              <FolderPlus size={12} aria-hidden="true" />
              <span>Add Folder(s)…</span>
            </button>
          </div>
        ) : visibleWorkspaceModels.length === 0 ? (
          <div style={{ padding: "14px 10px", display: "flex", flexDirection: "column", gap: 8 }}>
            <span role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
              No matching workspaces or chats.
            </span>
            <button
              type="button"
              className="pill-btn"
              style={{ justifyContent: "center" }}
              onClick={() => {
                setFilterText("");
                restoreRailFocus(() => searchInputRef.current ?? searchToggleBtnRef.current);
              }}
            >
              Clear filter
            </button>
          </div>
        ) : (
          visibleWorkspaceModels.map(
            (
              {
                ws,
                wsMatchesFilter,
                savedThreads,
                savedSwarms,
                activeSwarmMatches,
                activeStandaloneMatches,
                savedThreadsMatching,
                hasChildMatch,
              },
              wsIdx
            ) => {
              const isExpanded = hasChildMatch ? true : (expandedWs[ws.root] ?? ws.isActive);
              const wsChildrenId = `ws-children-${wsIdx}`;
              const totalChildCount = ws.isActive
                ? activePartition.swarmGroups.length + activePartition.standalone.length
                : (ws.summary?.threadCount ?? savedThreads.length);

              return (
                <div
                  key={ws.root}
                  role="listitem"
                  style={{ display: "flex", flexDirection: "column", gap: 2 }}
                >
                  {/* Workspace Group Row */}
                  <div
                    className={`ws-tree-group-row ${ws.isActive ? "active" : ""}`}
                    onContextMenu={(e) => openWorkspaceContextMenu(e, ws)}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 4,
                      padding: "4px 6px",
                      borderRadius: 6,
                      background: ws.isActive ? "var(--bg-elevated)" : "transparent",
                      border: ws.isActive
                        ? "1px solid var(--border-hairline)"
                        : "1px solid transparent",
                      minWidth: 0,
                    }}
                  >
                    <button
                      type="button"
                      className="icon-btn"
                      aria-expanded={isExpanded}
                      aria-controls={isExpanded ? wsChildrenId : undefined}
                      aria-label={`${isExpanded ? "Collapse" : "Expand"} ${ws.name}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setExpandedWs((prev) => ({ ...prev, [ws.root]: !isExpanded }));
                      }}
                      style={{ width: chevronHitSize, height: chevronHitSize, flexShrink: 0 }}
                    >
                      {isExpanded ? (
                        <ChevronDown size={11} aria-hidden="true" />
                      ) : (
                        <ChevronRight size={11} aria-hidden="true" />
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        if (!ws.existsOnDisk) {
                          setConfirmDelete({ kind: "workspace", root: ws.root, name: ws.name });
                          return;
                        }
                        setExpandedWs((prev) => ({ ...prev, [ws.root]: true }));
                        if (!ws.isActive) {
                          void openWorkspace(ws.root).then((switched) => {
                            if (switched && mountedRef.current) {
                              announce(`Switched workspace to ${ws.name}`, "verbose");
                            }
                          });
                        }
                      }}
                      title={`${ws.root}${ws.existsOnDisk ? "" : " (folder missing on disk)"}`}
                      style={{
                        flex: 1,
                        minWidth: 0,
                        display: "flex",
                        alignItems: "center",
                        gap: 5,
                        background: "transparent",
                        border: "none",
                        padding: "1px 0",
                        cursor: "pointer",
                        textAlign: "left",
                        color: ws.isActive ? "var(--ink-primary)" : "var(--ink-secondary)",
                      }}
                    >
                      {ws.isActive && (activeWsRollup.approval || activeWsRollup.running || (!isExpanded && activeWsRollup.unseen))
                        ? renderStatusDot(
                            activeWsRollup.running,
                            activeWsRollup.approval,
                            !isExpanded && activeWsRollup.unseen,
                            activeWsRollup.unseenTone
                          )
                        : (
                          <FolderOpen
                            size={12}
                            aria-hidden="true"
                            style={{
                              flexShrink: 0,
                              color: ws.isActive ? "var(--accent-gold)" : "var(--ink-muted)",
                            }}
                          />
                        )}
                      <span
                        style={{
                          fontSize: "var(--fs-xs)",
                          fontWeight: ws.isActive ? 600 : 500,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                          flex: 1,
                          minWidth: 0,
                        }}
                      >
                        {ws.name}
                      </span>
                      {!ws.existsOnDisk ? (
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                          <span
                            className="mono"
                            style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-high)" }}
                          >
                            missing
                          </span>
                          <span
                            role="button"
                            tabIndex={0}
                            className="code-action-btn"
                            title="Locate moved folder on disk to preserve all saved threads, findings & scope rules"
                            onClick={(e) => {
                              e.stopPropagation();
                              void relocateSavedWorkspace(ws.root);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                e.stopPropagation();
                                void relocateSavedWorkspace(ws.root);
                              }
                            }}
                          >
                            Locate…
                          </span>
                        </span>
                      ) : totalChildCount > 0 ? (
                        <span
                          className="mono"
                          style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}
                        >
                          {totalChildCount}
                        </span>
                      ) : null}
                    </button>

                    <span className="ws-tree-row-actions">
                      <button
                        type="button"
                        className="icon-btn"
                        disabled={!ws.existsOnDisk}
                        aria-label={`New chat in ${ws.name}`}
                        title={`New Chat in ${ws.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setExpandedWs((prev) => ({ ...prev, [ws.root]: true }));
                          if (ws.isActive) {
                            createNewThread();
                          } else {
                            void openWorkspace(ws.root, { createNewThread: true });
                          }
                        }}
                        style={{ width: iconHitSize, height: iconHitSize, flexShrink: 0 }}
                      >
                        <Plus size={11} aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`Workspace actions for ${ws.name}`}
                        title="Workspace Options"
                        onClick={(e) => openWorkspaceContextMenu(e, ws)}
                        style={{ width: iconHitSize, height: iconHitSize, flexShrink: 0 }}
                      >
                        <MoreHorizontal size={11} aria-hidden="true" />
                      </button>
                    </span>
                  </div>

                  {/* Nested Streams / Chats / Swarms Submenu */}
                  {isExpanded && (
                    <div
                      id={wsChildrenId}
                      role="list"
                      aria-label={`Streams in ${ws.name}`}
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 1,
                        paddingLeft: 14,
                        marginLeft: 10,
                        borderLeft: "1px solid var(--border-hairline)",
                      }}
                    >
                      {ws.isActive ? (
                        <>
                          {/* Active Workspace Swarm Groups (Coordinator + Expandable Worker Lanes) */}
                          {activeSwarmMatches.map(({ swarm, coordinator, laneThreads }, swIdx) => {
                            const swExpanded = normalizedQuery ? true : (expandedSwarms[swarm.id] ?? true);
                            const swChildrenId = `ws-${wsIdx}-sw-${swIdx}`;
                            const swDescendants: AgentThread[] = [
                              ...(coordinator ? collectDescendantSubagents(coordinator.id) : []),
                              ...laneThreads.flatMap((lt) => collectDescendantSubagents(lt.thread.id)),
                            ];
                            const swRunning =
                              swarm.status === "running" ||
                              swarm.status === "planning" ||
                              swarm.status === "synthesizing" ||
                              (coordinator
                                ? Boolean(activeRunIdsByThread[coordinator.id] || compactingThreads[coordinator.id])
                                : false) ||
                              laneThreads.some((lt) =>
                                Boolean(activeRunIdsByThread[lt.thread.id] || compactingThreads[lt.thread.id])
                              ) ||
                              swDescendants.some((d) =>
                                Boolean(activeRunIdsByThread[d.id] || compactingThreads[d.id])
                              );
                            const swApproval =
                              (coordinator ? threadHasPendingApproval(coordinator) : false) ||
                              laneThreads.some((lt) => threadHasPendingApproval(lt.thread)) ||
                              swDescendants.some((d) => threadHasPendingApproval(d));
                            const coordSelected = Boolean(coordinator && activeThreadId === coordinator.id);
                            const swUnseen = Boolean(
                              (coordinator && !coordSelected && agentActivity.threadUnseen[coordinator.id]) ||
                                (!swExpanded &&
                                  (laneThreads.some(
                                    (lt) => lt.thread.id !== activeThreadId && agentActivity.threadUnseen[lt.thread.id]
                                  ) ||
                                    swDescendants.some(
                                      (d) => d.id !== activeThreadId && agentActivity.threadUnseen[d.id]
                                    )))
                            );
                            const swTitleMatched =
                              !normalizedQuery ||
                              wsMatchesFilter ||
                              swarm.title.toLowerCase().includes(normalizedQuery) ||
                              (coordinator ? threadMatchesSearchQuery(coordinator, normalizedQuery) : false);
                            const isRenamingCoord = Boolean(coordinator && renamingThreadId === coordinator.id);

                            return (
                              <div key={swarm.id} role="listitem" style={{ display: "flex", flexDirection: "column", gap: 1 }}>
                                {isRenamingCoord && coordinator ? (
                                  renderInlineRenameInput(coordinator.id, `Rename swarm ${swarm.title}`)
                                ) : (
                                  <div
                                    className={`ws-tree-item-row ${coordSelected ? "active" : ""}`}
                                    onContextMenu={(e) => {
                                      if (coordinator) {
                                        openActiveThreadContextMenu(e, coordinator, swarm);
                                        return;
                                      }
                                      e.preventDefault();
                                      e.stopPropagation();
                                      setCtxMenu({
                                        x: e.clientX,
                                        y: e.clientY,
                                        items: [
                                          {
                                            id: "open-swarm-board",
                                            label: "Open Swarm Board",
                                            icon: <GitFork size={12} />,
                                            onSelect: () => {
                                              useWorkbenchStore.getState().selectSwarmSession(swarm.id);
                                              openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                                                subtitle: "Multi-Lane Harness & DAG",
                                              });
                                            },
                                          },
                                          {
                                            id: "del-orphan-swarm",
                                            label: "Delete Swarm…",
                                            icon: <Trash2 size={12} />,
                                            danger: true,
                                            onSelect: () =>
                                              setConfirmDelete({
                                                kind: "swarm",
                                                swarmId: swarm.id,
                                                title: swarm.title,
                                                laneCount: swarm.lanes.length,
                                              }),
                                          },
                                        ],
                                      });
                                    }}
                                    style={{
                                      display: "flex",
                                      alignItems: "center",
                                      gap: 4,
                                      padding: "4px 6px",
                                      borderRadius: 5,
                                      background: coordSelected ? "var(--accent-gold-wash)" : "transparent",
                                      border: coordSelected
                                        ? "1px solid var(--accent-gold-edge)"
                                        : "1px solid transparent",
                                      minWidth: 0,
                                    }}
                                  >
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      aria-expanded={swExpanded}
                                      aria-controls={swExpanded && laneThreads.length > 0 ? swChildrenId : undefined}
                                      aria-label={`${swExpanded ? "Collapse" : "Expand"} swarm ${swarm.title}`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setExpandedSwarms((prev) => ({ ...prev, [swarm.id]: !swExpanded }));
                                      }}
                                      style={{ width: chevronHitSize, height: chevronHitSize, flexShrink: 0 }}
                                    >
                                      {swExpanded ? (
                                        <ChevronDown size={10} aria-hidden="true" />
                                      ) : (
                                        <ChevronRight size={10} aria-hidden="true" />
                                      )}
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        if (coordinator) {
                                          focusAgentStage({ threadId: coordinator.id });
                                        } else {
                                          useWorkbenchStore.getState().selectSwarmSession(swarm.id);
                                          openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                                            subtitle: "Multi-Lane Harness & DAG",
                                          });
                                        }
                                      }}
                                      onDoubleClick={() => {
                                        if (coordinator) {
                                          startInlineRename(coordinator.id, swarm.title || coordinator.title);
                                        }
                                      }}
                                      title={`Swarm: ${swarm.title} (${laneThreads.length} lanes · ${swarm.status})`}
                                      style={{
                                        flex: 1,
                                        minWidth: 0,
                                        display: "flex",
                                        alignItems: "center",
                                        gap: 5,
                                        background: "transparent",
                                        border: "none",
                                        padding: 0,
                                        cursor: "pointer",
                                        textAlign: "left",
                                        color: coordSelected ? "var(--ink-primary)" : "var(--ink-secondary)",
                                      }}
                                    >
                                      {renderStatusDot(swRunning, swApproval, swUnseen) ?? (
                                        <Sparkles size={11} aria-hidden="true" style={{ flexShrink: 0, color: "var(--accent-gold)" }} />
                                      )}
                                      <span
                                        style={{
                                          fontSize: "var(--fs-xs)",
                                          fontWeight: coordSelected ? 600 : 500,
                                          overflow: "hidden",
                                          textOverflow: "ellipsis",
                                          whiteSpace: "nowrap",
                                          flex: 1,
                                          minWidth: 0,
                                        }}
                                      >
                                        {swarm.title}
                                      </span>
                                      <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                                        {laneThreads.length}L
                                      </span>
                                    </button>
                                    <span className="ws-tree-row-actions">
                                      <button
                                        type="button"
                                        className="icon-btn"
                                        aria-label={`Swarm options for ${swarm.title}`}
                                        onClick={(e) => {
                                          if (coordinator) {
                                            openActiveThreadContextMenu(e, coordinator, swarm);
                                          } else {
                                            e.preventDefault();
                                            e.stopPropagation();
                                            setCtxMenu({
                                              x: e.clientX,
                                              y: e.clientY,
                                              items: [
                                                {
                                                  id: "open-swarm-board",
                                                  label: "Open Swarm Board",
                                                  icon: <GitFork size={12} />,
                                                  onSelect: () => {
                                                    useWorkbenchStore.getState().selectSwarmSession(swarm.id);
                                                    openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                                                      subtitle: "Multi-Lane Harness & DAG",
                                                    });
                                                  },
                                                },
                                                {
                                                  id: "del-orphan-swarm",
                                                  label: "Delete Swarm…",
                                                  icon: <Trash2 size={12} />,
                                                  danger: true,
                                                  onSelect: () =>
                                                    setConfirmDelete({
                                                      kind: "swarm",
                                                      swarmId: swarm.id,
                                                      title: swarm.title,
                                                      laneCount: swarm.lanes.length,
                                                    }),
                                                },
                                              ],
                                            });
                                          }
                                        }}
                                        style={{ width: iconHitSize, height: iconHitSize, flexShrink: 0 }}
                                      >
                                        <MoreHorizontal size={11} aria-hidden="true" />
                                      </button>
                                    </span>
                                  </div>
                                )}

                                {/* Nested sub-agents spawned directly by the Swarm Coordinator */}
                                {swExpanded &&
                                  coordinator &&
                                  renderNestedSubagents(
                                    coordinator.id,
                                    coordinator.config.customModelOverride.trim() || coordinator.config.modelId,
                                    0,
                                    new Set([coordinator.id]),
                                    swTitleMatched
                                  )}

                                {/* Nested Worker Lanes */}
                                {swExpanded && laneThreads.length > 0 && (
                                  <div
                                    id={swChildrenId}
                                    role="list"
                                    aria-label={`Worker lanes in ${swarm.title}`}
                                    style={{
                                      display: "flex",
                                      flexDirection: "column",
                                      gap: 1,
                                      paddingLeft: 14,
                                      marginLeft: 8,
                                      borderLeft: "1px solid var(--border-hairline)",
                                    }}
                                  >
                                    {laneThreads.map((lt) => {
                                      const laneSelected = activeThreadId === lt.thread.id;
                                      const laneRunning = Boolean(
                                        activeRunIdsByThread[lt.thread.id] || compactingThreads[lt.thread.id]
                                      );
                                      const laneApproval = threadHasPendingApproval(lt.thread);
                                      const laneUnseen = !laneSelected && Boolean(agentActivity.threadUnseen[lt.thread.id]);
                                      const laneModel =
                                        lt.thread.config.customModelOverride.trim() || lt.thread.config.modelId;
                                      const laneMatchedFilter =
                                        swTitleMatched ||
                                        lt.title.toLowerCase().includes(normalizedQuery) ||
                                        threadMatchesSearchQuery(lt.thread, normalizedQuery);
                                      return (
                                        <div
                                          key={lt.thread.id}
                                          role="listitem"
                                          style={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}
                                        >
                                          {renamingThreadId === lt.thread.id ? (
                                            renderInlineRenameInput(lt.thread.id, `Rename lane ${lt.title}`)
                                          ) : (
                                            <div
                                              className={`ws-tree-item-row ${laneSelected ? "active" : ""}`}
                                              onContextMenu={(e) => openActiveThreadContextMenu(e, lt.thread, swarm)}
                                              style={{
                                                display: "flex",
                                                alignItems: "center",
                                                gap: 5,
                                                padding: "3px 6px",
                                                borderRadius: 5,
                                                background: laneSelected ? "var(--accent-gold-wash)" : "transparent",
                                                border: laneSelected
                                                  ? "1px solid var(--accent-gold-edge)"
                                                  : "1px solid transparent",
                                                minWidth: 0,
                                              }}
                                            >
                                              <button
                                                type="button"
                                                onClick={() => focusAgentStage({ threadId: lt.thread.id })}
                                                onDoubleClick={() => startInlineRename(lt.thread.id, lt.title)}
                                                title={`Lane ${lt.index}: ${lt.title}`}
                                                style={{
                                                  flex: 1,
                                                  minWidth: 0,
                                                  display: "flex",
                                                  alignItems: "center",
                                                  gap: 5,
                                                  background: "transparent",
                                                  border: "none",
                                                  padding: 0,
                                                  cursor: "pointer",
                                                  textAlign: "left",
                                                  color: laneSelected ? "var(--ink-primary)" : "var(--ink-secondary)",
                                                }}
                                              >
                                                {renderStatusDot(laneRunning, laneApproval, laneUnseen)}
                                                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                                                  L{lt.index}
                                                </span>
                                                <span
                                                  style={{
                                                    fontSize: "var(--fs-xs)",
                                                    fontWeight: laneSelected ? 600 : 400,
                                                    overflow: "hidden",
                                                    textOverflow: "ellipsis",
                                                    whiteSpace: "nowrap",
                                                    flex: 1,
                                                    minWidth: 0,
                                                  }}
                                                >
                                                  {lt.title}
                                                </span>
                                              </button>
                                              <span className="ws-tree-row-actions">
                                                <button
                                                  type="button"
                                                  className="icon-btn"
                                                  aria-label={`Lane options for ${lt.title}`}
                                                  onClick={(e) => openActiveThreadContextMenu(e, lt.thread, swarm)}
                                                  style={{ width: iconHitSize, height: iconHitSize, flexShrink: 0 }}
                                                >
                                                  <MoreHorizontal size={10} aria-hidden="true" />
                                                </button>
                                              </span>
                                            </div>
                                          )}
                                          {renderNestedSubagents(
                                            lt.thread.id,
                                            laneModel,
                                            0,
                                            new Set([lt.thread.id]),
                                            laneMatchedFilter
                                          )}
                                        </div>
                                      );
                                    })}
                                  </div>
                                )}
                              </div>
                            );
                          })}

                          {/* Active Workspace Standalone Chats / Streams */}
                          {activeStandaloneMatches.map((thread) => {
                            const isSelected = activeThreadId === thread.id;
                            const isRunning = Boolean(
                              activeRunIdsByThread[thread.id] || compactingThreads[thread.id]
                            );
                            const awaitingApproval = threadHasPendingApproval(thread);
                            const unseen = !isSelected && Boolean(agentActivity.threadUnseen[thread.id]);
                            const isRenaming = renamingThreadId === thread.id;
                            const threadModel =
                              thread.config.customModelOverride.trim() || thread.config.modelId;
                            const threadMatchedFilter =
                              !normalizedQuery ||
                              wsMatchesFilter ||
                              threadMatchesSearchQuery(thread, normalizedQuery);

                            return (
                              <div
                                key={thread.id}
                                role="listitem"
                                style={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}
                              >
                                {isRenaming ? (
                                  renderInlineRenameInput(thread.id, `Rename chat ${thread.title}`)
                                ) : (
                                  <div
                                    className={`ws-tree-item-row ${isSelected ? "active" : ""}`}
                                    onContextMenu={(e) => openActiveThreadContextMenu(e, thread)}
                                    style={{
                                      display: "flex",
                                      alignItems: "center",
                                      gap: 5,
                                      padding: "5px 7px",
                                      borderRadius: 7,
                                      background: isSelected ? "var(--bg-elevated)" : "transparent",
                                      border: isSelected
                                        ? "1px solid var(--border-hairline)"
                                        : "1px solid transparent",
                                      minWidth: 0,
                                    }}
                                  >
                                    <button
                                      type="button"
                                      onClick={() => focusAgentStage({ threadId: thread.id })}
                                      onDoubleClick={() => startInlineRename(thread.id, thread.title)}
                                      title={`${thread.title} · ${thread.messages.length} msg${thread.messages.length === 1 ? "" : "s"}`}
                                      style={{
                                        flex: 1,
                                        minWidth: 0,
                                        display: "flex",
                                        alignItems: "center",
                                        gap: 5,
                                        background: "transparent",
                                        border: "none",
                                        padding: 0,
                                        cursor: "pointer",
                                        textAlign: "left",
                                        color: isSelected ? "var(--ink-primary)" : "var(--ink-secondary)",
                                      }}
                                    >
                                      {renderStatusDot(isRunning, awaitingApproval, unseen) ?? (
                                        thread.pinned ? (
                                          <Pin size={10} aria-hidden="true" style={{ flexShrink: 0, color: "var(--accent-gold)" }} />
                                        ) : (
                                          <MessageSquare size={10} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.6 }} />
                                        )
                                      )}
                                      <span
                                        style={{
                                          fontSize: "var(--fs-xs)",
                                          fontWeight: isSelected ? 600 : 400,
                                          overflow: "hidden",
                                          textOverflow: "ellipsis",
                                          whiteSpace: "nowrap",
                                          flex: 1,
                                          minWidth: 0,
                                        }}
                                      >
                                        {thread.title}
                                      </span>
                                      {thread.messages.length > 0 && (
                                        <span
                                          className="mono"
                                          style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}
                                        >
                                          {thread.messages.length}
                                        </span>
                                      )}
                                    </button>
                                    <span className="ws-tree-row-actions">
                                      <button
                                        type="button"
                                        className="icon-btn"
                                        aria-label={`Chat actions for ${thread.title}`}
                                        onClick={(e) => openActiveThreadContextMenu(e, thread)}
                                        style={{ width: iconHitSize, height: iconHitSize, flexShrink: 0 }}
                                      >
                                        <MoreHorizontal size={10} aria-hidden="true" />
                                      </button>
                                    </span>
                                  </div>
                                )}
                                {renderNestedSubagents(
                                  thread.id,
                                  threadModel,
                                  0,
                                  new Set([thread.id]),
                                  threadMatchedFilter
                                )}
                              </div>
                            );
                          })}
                        </>
                      ) : (
                        /* Inactive / Saved Workspace Nested Chats from SQLite Catalog */
                        <>
                          {savedThreadsMatching.length === 0 ? (
                            <div role="listitem">
                              <button
                                type="button"
                                disabled={!ws.existsOnDisk}
                                onClick={() => void openWorkspace(ws.root, { createNewThread: true })}
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  gap: 5,
                                  padding: "4px 6px",
                                  borderRadius: 5,
                                  background: "transparent",
                                  border: "none",
                                  cursor: ws.existsOnDisk ? "pointer" : "not-allowed",
                                  color: "var(--ink-muted)",
                                  fontSize: "var(--fs-xs)",
                                  textAlign: "left",
                                  width: "100%",
                                }}
                              >
                                <Plus size={10} aria-hidden="true" />
                                <span>Start first chat…</span>
                              </button>
                            </div>
                          ) : (
                            (() => {
                              const idSet = new Set(savedThreadsMatching.map((t) => t.id));
                              const childrenByParent = new Map<string, WorkspaceThreadSummary[]>();
                              const roots: WorkspaceThreadSummary[] = [];
                              for (const st of savedThreadsMatching) {
                                if (st.parentThreadId && idSet.has(st.parentThreadId)) {
                                  const arr = childrenByParent.get(st.parentThreadId) ?? [];
                                  arr.push(st);
                                  childrenByParent.set(st.parentThreadId, arr);
                                } else {
                                  roots.push(st);
                                }
                              }
                              const renderSavedNode = (
                                st: WorkspaceThreadSummary,
                                depth: number,
                                visited: Set<string>
                              ): React.ReactNode => {
                                const matchedSwarm = st.swarmId
                                  ? savedSwarms.find((sw) => sw.id === st.swarmId)
                                  : undefined;
                                const isWorker = st.swarmLaneRole === "worker";
                                const isSubagent = depth > 0 || Boolean(st.parentThreadId);
                                const kids =
                                  depth < 3
                                    ? (childrenByParent.get(st.id) ?? []).filter((c) => !visited.has(c.id))
                                    : [];
                                const nextVisited = new Set(visited);
                                nextVisited.add(st.id);
                                const padLeft = isSubagent ? 6 + depth * 12 : isWorker ? 16 : 6;
                                return (
                                  <React.Fragment key={st.id}>
                                    <div
                                      role="listitem"
                                      className="ws-tree-item-row"
                                      onContextMenu={(e) => openSavedThreadContextMenu(e, ws, st)}
                                      style={{
                                        display: "flex",
                                        alignItems: "center",
                                        gap: 5,
                                        padding: `${isSubagent || isWorker ? 3 : 4}px 6px ${isSubagent || isWorker ? 3 : 4}px ${padLeft}px`,
                                        borderRadius: 5,
                                        minWidth: 0,
                                      }}
                                    >
                                      <button
                                        type="button"
                                        disabled={!ws.existsOnDisk}
                                        onClick={() => {
                                          if (!ws.existsOnDisk) return;
                                          void openWorkspace(ws.root, { targetThreadId: st.id }).then((switched) => {
                                            if (switched && mountedRef.current) {
                                              announce(`Opened ${st.title} in ${ws.name}`, "verbose");
                                            }
                                          });
                                        }}
                                        title={`${st.title} (${ws.name})${st.messageCount ? ` · ${st.messageCount} msgs` : ""}`}
                                        style={{
                                          flex: 1,
                                          minWidth: 0,
                                          display: "flex",
                                          alignItems: "center",
                                          gap: 5,
                                          background: "transparent",
                                          border: "none",
                                          padding: 0,
                                          cursor: ws.existsOnDisk ? "pointer" : "not-allowed",
                                          textAlign: "left",
                                          color: "var(--ink-secondary)",
                                        }}
                                      >
                                        {isSubagent ? (
                                          <CornerDownRight size={9} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.65 }} />
                                        ) : matchedSwarm && !isWorker ? (
                                          <Sparkles size={10} aria-hidden="true" style={{ flexShrink: 0, color: "var(--accent-gold)" }} />
                                        ) : (
                                          <MessageSquare size={10} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.5 }} />
                                        )}
                                        <span
                                          style={{
                                            fontSize: isSubagent ? "var(--fs-2xs)" : "var(--fs-xs)",
                                            overflow: "hidden",
                                            textOverflow: "ellipsis",
                                            whiteSpace: "nowrap",
                                            flex: 1,
                                            minWidth: 0,
                                          }}
                                        >
                                          {st.title}
                                        </span>
                                        {typeof st.messageCount === "number" && st.messageCount > 0 && (
                                          <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                                            {st.messageCount}
                                          </span>
                                        )}
                                      </button>
                                      <span className="ws-tree-row-actions">
                                        <button
                                          type="button"
                                          className="icon-btn"
                                          aria-label={`Saved chat actions for ${st.title}`}
                                          onClick={(e) => openSavedThreadContextMenu(e, ws, st)}
                                          style={{ width: iconHitSize, height: iconHitSize, flexShrink: 0 }}
                                        >
                                          <MoreHorizontal size={10} aria-hidden="true" />
                                        </button>
                                      </span>
                                    </div>
                                    {kids.map((child) => renderSavedNode(child, depth + 1, nextVisited))}
                                  </React.Fragment>
                                );
                              };
                              return roots.map((st) => renderSavedNode(st, 0, new Set([st.id])));
                            })()
                          )}
                          {!normalizedQuery &&
                            typeof ws.summary?.threadCount === "number" &&
                            ws.summary.threadCount > savedThreads.length && (
                              <div
                                role="listitem"
                                className="mono"
                                style={{
                                  padding: "2px 8px",
                                  fontSize: "var(--fs-2xs)",
                                  color: "var(--ink-muted)",
                                }}
                              >
                                +{ws.summary.threadCount - savedThreads.length} more in workspace — click workspace to view all
                              </div>
                            )}
                        </>
                      )}
                    </div>
                  )}
                </div>
              );
            }
          )
        )}
      </div>

      {/* Bottom Add Workspace button only when workspace list is empty (header '+' handles additions otherwise) */}
      {workspaceEntries.length === 0 && (
        <div
          style={{
            padding: "6px 8px",
            borderTop: "1px solid var(--border-hairline)",
            flexShrink: 0,
            display: "flex",
            alignItems: "center",
            gap: 5,
          }}
        >
          <button
            ref={bottomAddWorkspaceBtnRef}
            type="button"
            className="pill-btn"
            disabled={pickingFolders}
            onClick={() => void handleAddWorkspaceFolders("bottom")}
            style={{ flex: 1, justifyContent: "center" }}
            title="Select one or multiple folders to add to Workspaces"
          >
            <FolderPlus size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">{pickingFolders ? "…" : t("workspaces.addButton")}</span>
          </button>
        </div>
      )}

      {/* Serene Pure Harness Quick-Access Navigation + Pinned Settings Floor */}
      {host === "harness" && (() => {
        const enabledScopeCount = scopeRules.filter((r) => r.enabled).length;
        const engagementUnseen = agentActivity.railUnseen.engagement;
        const httpUnseen = agentActivity.railUnseen.http;
        const scannersUnseen = agentActivity.railUnseen.scanners;
        const scopeFindingsLabel =
          findings.length > 0 && enabledScopeCount > 0
            ? `Scope & Findings (${findings.length} finding${findings.length === 1 ? "" : "s"}, ${enabledScopeCount} scope rule${enabledScopeCount === 1 ? "" : "s"})`
            : findings.length > 0
              ? `Scope & Findings (${findings.length} finding${findings.length === 1 ? "" : "s"})`
              : enabledScopeCount > 0
                ? `Scope & Findings (${enabledScopeCount} active scope rule${enabledScopeCount === 1 ? "" : "s"})`
                : "Scope & Findings";
        const httpProxyLabel = proxyRunning ? "HTTP & Proxy (MITM proxy running)" : "HTTP & Proxy";
        const swarmDagLabel =
          swarmSessions.length > 0
            ? `Swarm & DAG (${swarmSessions.length} session${swarmSessions.length === 1 ? "" : "s"})`
            : "Swarm & DAG";
        return (
          <nav
            aria-label="Workbench tools and settings"
            style={{
              borderTop: "1px solid var(--border-hairline)",
              padding: "8px 8px 6px",
              display: "flex",
              flexDirection: "column",
              gap: 2,
              flexShrink: 0,
              maxHeight: "42%",
              minHeight: 0,
              overflowY: "auto",
            }}
          >
            <span className="eyebrow" style={{ padding: "0 8px 4px", fontSize: "var(--fs-2xs)" }}>
              Workbench
            </span>
            <button
              type="button"
              className="sidebar-nav-item"
              title={scopeFindingsLabel}
              aria-label={scopeFindingsLabel}
              onClick={() => {
                focusHarnessInspectorTab("swarm");
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <Shield size={13} aria-hidden="true" style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  Scope &amp; Findings
                </span>
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                {engagementUnseen && (
                  <span className={`agent-activity-dot ${engagementUnseen.tone}`} aria-hidden="true" />
                )}
                {(findings.length > 0 || enabledScopeCount > 0) && (
                  <span className="mono" aria-hidden="true" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                    {findings.length > 0 && enabledScopeCount > 0
                      ? `${findings.length}F·${enabledScopeCount}S`
                      : findings.length > 0
                        ? `${findings.length}F`
                        : `${enabledScopeCount}S`}
                  </span>
                )}
              </span>
            </button>
            <button
              type="button"
              className="sidebar-nav-item"
              title={httpProxyLabel}
              aria-label={httpProxyLabel}
              onClick={() => {
                openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                  subtitle: "Proxy, Intercept & HTTP Replay",
                });
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <Globe size={13} aria-hidden="true" style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  HTTP &amp; Proxy
                </span>
              </span>
              {proxyRunning ? (
                <span className="agent-activity-dot ok" aria-hidden="true" />
              ) : httpUnseen ? (
                <span className={`agent-activity-dot ${httpUnseen.tone}`} aria-hidden="true" />
              ) : null}
            </button>
            <button
              type="button"
              className="sidebar-nav-item"
              title="Scanners & Web3"
              aria-label="Open Scanners and Web3 Audit"
              onClick={() => {
                setLeftOpen(true);
                setActiveView("scanners");
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <Radar size={13} aria-hidden="true" style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  Scanners &amp; Web3
                </span>
              </span>
              {scannersUnseen && (
                <span className={`agent-activity-dot ${scannersUnseen.tone}`} aria-hidden="true" />
              )}
            </button>
            <button
              type="button"
              className="sidebar-nav-item"
              title={swarmDagLabel}
              aria-label={swarmDagLabel}
              onClick={() => {
                openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                  subtitle: "Multi-Lane Harness & DAG",
                });
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <GitFork size={13} aria-hidden="true" style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  Swarm &amp; DAG
                </span>
              </span>
              {swarmSessions.length > 0 && (
                <span className="mono" aria-hidden="true" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                  {swarmSessions.length}
                </span>
              )}
            </button>
            <button
              type="button"
              className="sidebar-nav-item"
              title="Terminal"
              aria-label="Open Integrated Terminal"
              onClick={() => {
                setBottomOpen(true);
                setActiveBottomTab("terminal");
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <Terminal size={13} aria-hidden="true" style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  Terminal
                </span>
              </span>
            </button>
            <div style={{ borderTop: "1px solid var(--border-hairline)", marginTop: 4, paddingTop: 4 }}>
              <button
                type="button"
                className="sidebar-nav-item"
                title={t("settings.title")}
                aria-label={t("settings.title")}
                onClick={() => openSettingsAtSection("providers")}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                  <Settings size={13} aria-hidden="true" style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
                  <span>{t("settings.title")}</span>
                </span>
              </button>
            </div>
          </nav>
        );
      })()}

      <ContextMenu
        open={Boolean(ctxMenu)}
        x={ctxMenu?.x ?? 0}
        y={ctxMenu?.y ?? 0}
        items={ctxMenu?.items ?? []}
        onClose={() => setCtxMenu(null)}
        ariaLabel="Workspace and stream actions"
      />
    </div>
  );
};
