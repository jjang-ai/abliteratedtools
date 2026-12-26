// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { applyThemeToDocument, sanitizeSafeCustomThemeOverrides } from "@abliterated/theme";
import {
  LYBER_AUTO_IMPORT_DISMISSED_KEY,
  countActiveWorkspaceScans,
  isWorkspaceHidden,
  loadLastActiveWorkspace,
  useWorkbenchStore,
} from "@/stores/useWorkbenchStore";
import { ipc, isTauriRuntime } from "@/lib/ipc";
import { isMacPlatform } from "@/lib/platform";
import { resolveUiLanguage } from "@/lib/i18n";
import { shouldRunAutoUpdateCheck } from "@/lib/updatePolicy";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";
import { doesWatchedEventMatchTab, workspaceRootsMatch } from "@/lib/fsWatchMatch";
import { pathBasename, relativeToRoot } from "@/lib/pathUtils";
import {
  eventMatchesChord,
  isAltGrPrintableEvent,
  isTerminalReservedChord,
  resolveChord,
} from "@/lib/keybindings";
import { Titlebar } from "@/features/titlebar/Titlebar";
import { ActivityRail } from "@/features/sidebar/ActivityRail";
import { PrimarySidebar } from "@/features/sidebar/PrimarySidebar";
import { CenterWorkbench } from "@/features/workbench/CenterWorkbench";
import { BottomDrawer } from "@/features/terminal/BottomDrawer";
import { AgentDock } from "@/features/agent/AgentDock";
import { PureHarnessWorkspace } from "@/features/harness/PureHarnessWorkspace";
import { StatusBar } from "@/features/statusbar/StatusBar";
import { CommandPalette } from "@/app/CommandPalette";
import { ToastHost } from "@/components/ui/ToastHost";

export const App: React.FC = () => {
  const {
    leftOpen,
    leftWidth,
    bottomOpen,
    bottomHeight,
    rightOpen,
    rightWidth,
    zenMode,
    shellMode,
    proxyRunning,
    dbHealth,
    sqliteCorruptColumns,
    acknowledgeCorruptColumnsAndResumeSave,
    pendingEditorDrafts,
    restoreEditorDrafts,
    discardEditorDrafts,
    openSettingsAtSection,
    activeThreadPolicy,
    settings,
    osLocale,
    srAnnouncement,
    workspaceRoot,
    mountedFoldersSignature,
    setOsLocale,
    setLeftWidth,
    setBottomHeight,
    setRightWidth,
    openWorkspace,
    handleAgentStreamEvent,
    addCapturedHttpRecord,
    addInterceptedRequest,
    removeInterceptedRequest,
    syncProviderModels,
    setDetectedTools,
    refreshCheckpoints,
  } = useWorkbenchStore(
    useShallow((s) => ({
      leftOpen: s.leftOpen,
      leftWidth: s.leftWidth,
      bottomOpen: s.bottomOpen,
      bottomHeight: s.bottomHeight,
      rightOpen: s.rightOpen,
      rightWidth: s.rightWidth,
      zenMode: s.zenMode,
      shellMode: s.shellMode,
      proxyRunning: s.proxyRunning,
      dbHealth: s.dbHealth,
      sqliteCorruptColumns: s.sqliteCorruptColumns,
      acknowledgeCorruptColumnsAndResumeSave: s.acknowledgeCorruptColumnsAndResumeSave,
      pendingEditorDrafts: s.pendingEditorDrafts,
      restoreEditorDrafts: s.restoreEditorDrafts,
      discardEditorDrafts: s.discardEditorDrafts,
      openSettingsAtSection: s.openSettingsAtSection,
      activeThreadPolicy:
        s.threads.find((t) => t.id === s.activeThreadId)?.config.policy ??
        s.settings.defaultExecutionPolicy ??
        "full-auto-lab",
      settings: s.settings,
      osLocale: s.osLocale,
      srAnnouncement: s.srAnnouncement,
      workspaceRoot: s.workspaceRoot,
      mountedFoldersSignature: s.mountedFolders
        .map((m) => m.path)
        .sort()
        .join("\0"),
      setOsLocale: s.setOsLocale,
      setLeftWidth: s.setLeftWidth,
      setBottomHeight: s.setBottomHeight,
      setRightWidth: s.setRightWidth,
      openWorkspace: s.openWorkspace,
      handleAgentStreamEvent: s.handleAgentStreamEvent,
      addCapturedHttpRecord: s.addCapturedHttpRecord,
      addInterceptedRequest: s.addInterceptedRequest,
      removeInterceptedRequest: s.removeInterceptedRequest,
      syncProviderModels: s.syncProviderModels,
      setDetectedTools: s.setDetectedTools,
      refreshCheckpoints: s.refreshCheckpoints,
    }))
  );

  const dragRef = useRef<"left" | "right" | "bottom" | null>(null);
  const watchSeqRef = useRef(0);
  const prevMountedWatchSigRef = useRef<string | null>(null);
  const appliedCustomThemeKeysRef = useRef<string[]>([]);
  const bypassCloseConfirmRef = useRef(false);
  const closingRef = useRef(false);
  const closeGuardOpenRef = useRef(false);
  const closeCancelBtnRef = useRef<HTMLButtonElement>(null);
  const [draggingPane, setDraggingPane] = useState<"left" | "right" | "bottom" | null>(null);
  const [menuSyncNonce, setMenuSyncNonce] = useState(0);
  const [closeGuardPrompt, setCloseGuardPrompt] = useState<{
    dirtyCount: number;
    activeRunCount: number;
    heldInterceptCount: number;
    activeScannerCount: number;
    fuzzRunning: boolean;
    runningBgCount: number;
    proxyRunning: boolean;
    isAppQuit?: boolean;
  } | null>(null);
  const [closingInProgress, setClosingInProgress] = useState(false);
  closeGuardOpenRef.current = Boolean(closeGuardPrompt);

  // Sync Theme, Accent Intensity, Zoom, Custom VS Code Theme Overrides & Accessibility CSS Variables
  useEffect(() => {
    for (const prevKey of appliedCustomThemeKeysRef.current) {
      document.documentElement.style.removeProperty(prevKey);
    }
    appliedCustomThemeKeysRef.current = [];
    applyThemeToDocument(settings.themeId, {
      accentIntensity: settings.accentIntensity,
      uiFontSize: settings.uiFontSize,
      uiZoom: settings.uiZoom,
      highContrastBorders: settings.highContrastBorders,
      reducedMotion: settings.reducedMotion,
      alwaysFocusRings: settings.alwaysFocusRings,
    });
    const safeOverrides = sanitizeSafeCustomThemeOverrides(settings.customThemeOverrides);
    if (safeOverrides) {
      const applied: string[] = [];
      for (const [k, v] of Object.entries(safeOverrides)) {
        if (settings.highContrastBorders && (k === "--border-hairline" || k === "--border-strong")) {
          continue;
        }
        document.documentElement.style.setProperty(k, v);
        applied.push(k);
      }
      appliedCustomThemeKeysRef.current = applied;
    }
  }, [
    settings.themeId,
    settings.accentIntensity,
    settings.uiFontSize,
    settings.uiZoom,
    settings.highContrastBorders,
    settings.reducedMotion,
    settings.alwaysFocusRings,
    settings.customThemeOverrides,
  ]);

  // Sync <html lang> with OS auto-detected or user-selected UI language
  useEffect(() => {
    const { lang } = resolveUiLanguage(settings.uiLanguage, osLocale ? [osLocale] : undefined);
    document.documentElement.lang = lang;
  }, [settings.uiLanguage, osLocale]);

  // Keep native macOS / desktop menu bar CheckMenuItem checkmarks in sync with live UI state
  useEffect(() => {
    if (!isTauriRuntime()) return;
    const approvalPolicy =
      activeThreadPolicy === "full-auto-lab"
        ? "full-auto"
        : activeThreadPolicy === "auto-in-scope"
          ? "auto-edits"
          : "ask";
    ipc
      .syncNativeMenuState({
        shellMode,
        zenMode,
        theme: settings.customThemeOverrides ? "" : settings.themeId,
        approvalPolicy,
        leftOpen,
        bottomOpen,
        rightOpen,
        proxyRunning,
      })
      .catch(() => {});
  }, [
    shellMode,
    zenMode,
    settings.themeId,
    settings.customThemeOverrides,
    activeThreadPolicy,
    leftOpen,
    bottomOpen,
    rightOpen,
    proxyRunning,
    menuSyncNonce,
  ]);

  // Initialize default workspace, SQLite hydration & live agent SSE event stream (StrictMode-safe)
  useEffect(() => {
    let cancelled = false;

    ipc
      .getPlatformInfo()
      .then((info) => {
        if (!cancelled && info?.osLocale) {
          setOsLocale(info.osLocale);
        }
      })
      .catch(() => {});

    // Auto-detect installed CLI tools on boot so tool tables never rely on stale/manual defaults
    ipc
      .discoverTools()
      .then((tools) => {
        if (!cancelled) setDetectedTools(tools);
      })
      .catch(() => {});

    // Immediately push persisted runtime safety & proxy TLS flags before awaiting workspace/keychain IPCs.
    // Omit quarantineTargetData & scrubWorkerEnv so per-thread config values are never shadowed globally.
    const stInitial = useWorkbenchStore.getState();
    ipc
      .updateLiveRuntimeSafety({
        mandatoryScopeAttestation: stInitial.settings.mandatoryScopeAttestation,
        maxAgentRps: Math.max(1, Math.min(120, Math.round(stInitial.settings.maxAgentRps || 15))),
        defaultSandboxRuntime: stInitial.settings.sandboxMode || "none",
      })
      .catch(() => {});
    if (stInitial.settings.proxyMitmEnabled) {
      ipc.setProxyMitm(true).catch(() => {});
    }
    if (stInitial.settings.proxyAllowInsecureTls) {
      ipc.setProxyAllowInsecureTls(true).catch(() => {});
    }
    if (stInitial.settings.customProviderAllowInsecureTls) {
      ipc.setCustomProviderAllowInsecureTls(true).catch(() => {});
    }
    void stInitial.refreshDbHealth();

    let unlistenOpenWs: (() => void) | null = null;
    const openWsListenerReady = ipc
      .onWorkspaceOpenRequest((wsPath) => {
        if (cancelled || !wsPath) return;
        void useWorkbenchStore.getState().openWorkspace(wsPath);
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenOpenWs = fn;
      })
      .catch(() => {});

    // Boot workspace hydration: await open-request listener first, then consume one-shot cold-launch folder ONCE
    (async () => {
      try {
        await openWsListenerReady;
        if (cancelled) return;
        const stBoot = useWorkbenchStore.getState();
        const launchWs = await ipc.consumeLaunchWorkspace().catch(() => null);
        const candidates: string[] = [];
        if (launchWs && !isWorkspaceHidden(launchWs)) {
          candidates.push(launchWs);
        }
        const lastActive = loadLastActiveWorkspace();
        if (lastActive && !isWorkspaceHidden(lastActive) && !candidates.includes(lastActive)) {
          candidates.push(lastActive);
        }
        for (const reg of stBoot.registeredWorkspaces) {
          if (reg && !isWorkspaceHidden(reg) && !candidates.includes(reg)) {
            candidates.push(reg);
          }
        }
        let opened = false;
        for (const cand of candidates) {
          if (cancelled) break;
          const ok = await openWorkspace(cand);
          if (ok) {
            opened = true;
            break;
          }
        }
        if (!opened && !cancelled && stBoot.registeredWorkspaces.length === 0) {
          const dir = await ipc.getDefaultWorkspace();
          if (!cancelled && dir && !isWorkspaceHidden(dir)) {
            await openWorkspace(dir);
          }
        }
      } catch {
        // ignore default workspace resolution error
      }
      if (cancelled) return;
      void useWorkbenchStore.getState().refreshWorkspaceCatalog();
      if (isTauriRuntime()) {
        void ipc
          .listPendingIntercepts()
          .then((pending) => {
            if (cancelled || !Array.isArray(pending)) return;
            for (const req of pending) {
              addInterceptedRequest(req);
            }
          })
          .catch(() => {});
      }

      try {
        let autoImportDismissed = false;
        try {
          autoImportDismissed = localStorage.getItem(LYBER_AUTO_IMPORT_DISMISSED_KEY) === "1";
        } catch {
          autoImportDismissed = false;
        }
        if (!autoImportDismissed) {
          const statuses = await ipc.listProviderKeyStatuses();
          const lyberSt = statuses.find((s) => s.providerId === "lyber");
          if (!lyberSt?.hasKey) {
            await ipc.importLyberLocalEnv().catch(() => {});
          }
        }
      } catch {
        // ignore if not in Tauri runtime or local env not present
      }
      if (cancelled) return;
      const st = useWorkbenchStore.getState();
      void st.refreshProviderKeyStatuses();
      void st.refreshMcpServers();
      void st.refreshLyberAccountStatus();
      const activeThread = st.threads.find((t) => t.id === st.activeThreadId);
      const activeProv = activeThread?.config.provider ?? "lyber";
      await syncProviderModels(activeProv);
      if (!cancelled && activeProv !== "lyber") {
        await syncProviderModels("lyber");
      }
    })();

    void useWorkbenchStore.getState().refreshBgProcesses();
    void useWorkbenchStore.getState().refreshProxyPool();
    void useWorkbenchStore.getState().refreshSandboxBrowserStatus();

    let unlistenAgent: (() => void) | null = null;
    let unlistenProxy: (() => void) | null = null;
    let unlistenIntercept: (() => void) | null = null;
    let unlistenInterceptResolved: (() => void) | null = null;
    let unlistenFs: (() => void) | null = null;
    let unlistenMenu: (() => void) | null = null;
    let gitRefreshTimer: ReturnType<typeof setTimeout> | null = null;
    let updateCheckTimer: ReturnType<typeof setTimeout> | null = null;
    if (isTauriRuntime()) {
      updateCheckTimer = setTimeout(() => {
        if (cancelled) return;
        const st = useWorkbenchStore.getState();
        if (shouldRunAutoUpdateCheck(st.settings, st.lastUpdateCheckAt)) {
          void st.checkForAppUpdates({ manual: false });
        }
      }, 4000);
    }
    ipc.onAgentEvent(handleAgentStreamEvent).then((fn) => {
      if (cancelled) fn();
      else unlistenAgent = fn;
    });
    ipc
      .onNativeMenuAction((action) => {
        dispatchWorkbenchMenuAction(action);
        if (
          action.startsWith("theme:") ||
          action.startsWith("mode:") ||
          action.startsWith("agent:policy-") ||
          action === "toggle-zen" ||
          action === "toggle-harness-mode" ||
          action === "toggle-left" ||
          action === "toggle-bottom" ||
          action === "toggle-right" ||
          action === "sec:toggle-proxy"
        ) {
          setMenuSyncNonce((n) => n + 1);
        }
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenMenu = fn;
      });
    ipc.onProxyCaptured(addCapturedHttpRecord).then((fn) => {
      if (cancelled) fn();
      else unlistenProxy = fn;
    });
    ipc.onProxyIntercepted(addInterceptedRequest).then((fn) => {
      if (cancelled) fn();
      else unlistenIntercept = fn;
    });
    ipc.onProxyInterceptResolved(removeInterceptedRequest).then((fn) => {
      if (cancelled) fn();
      else unlistenInterceptResolved = fn;
    });
    let sastFsTimer: ReturnType<typeof setTimeout> | null = null;
    const pendingSastFsPaths = new Set<string>();
    let pendingSastFull = false;
    ipc.onFsChanged((ev) => {
      if (cancelled) return;
      const st = useWorkbenchStore.getState();
      const targetRoot = st.workspaceRoot;
      if (!targetRoot) return;
      if (!workspaceRootsMatch(targetRoot, ev.workspaceRoot)) return;
      st.bumpExplorerRefresh();
      if (Array.isArray(ev.paths) && ev.paths.length > 0) {
        for (const tab of st.openTabs) {
          if (
            (tab.kind === "editor" || tab.kind === "image") &&
            tab.filePath &&
            doesWatchedEventMatchTab(targetRoot, ev.paths, tab.filePath)
          ) {
            void st.reloadOpenTabFromDisk(tab.filePath, false);
          } else if (
            tab.kind === "diff" &&
            !tab.checkpointId &&
            tab.filePath &&
            (tab.diffMode === "working" ||
              (!tab.diffMode &&
                !tab.title.startsWith("Staged Diff:") &&
                !tab.title.includes("↔") &&
                !tab.filePath.startsWith("git-commit:"))) &&
            doesWatchedEventMatchTab(targetRoot, ev.paths, tab.filePath)
          ) {
            const rel = relativeToRoot(targetRoot, tab.filePath);
            void Promise.all([
              ipc.getGitHeadFile(targetRoot, rel).catch(() => tab.diffOriginal ?? ""),
              ipc.readFileText(tab.filePath).catch(() => ""),
            ]).then(([orig, mod]) => {
              if (cancelled || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
              useWorkbenchStore.getState().refreshOpenDiffTab(tab.id, orig, mod);
            });
          }
        }
        if (ev.paths.length > 12) {
          pendingSastFull = true;
        } else {
          for (const p of ev.paths) {
            if (/(?:^|[\\/])\.abliteratedignore$/i.test(p)) {
              pendingSastFull = true;
            } else {
              pendingSastFsPaths.add(p);
            }
          }
          if (pendingSastFsPaths.size > 12) {
            pendingSastFull = true;
          }
        }
        if (sastFsTimer) clearTimeout(sastFsTimer);
        sastFsTimer = setTimeout(() => {
          sastFsTimer = null;
          if (cancelled || useWorkbenchStore.getState().workspaceRoot !== targetRoot) {
            pendingSastFsPaths.clear();
            pendingSastFull = false;
            return;
          }
          const latest = useWorkbenchStore.getState();
          if (pendingSastFull) {
            pendingSastFull = false;
            pendingSastFsPaths.clear();
            void latest.refreshWorkspaceSastDiagnostics();
          } else {
            const batch = Array.from(pendingSastFsPaths);
            pendingSastFsPaths.clear();
            for (const changedPath of batch) {
              void latest.refreshFileSastDiagnostics(changedPath);
            }
          }
        }, 700);
      }
      if (gitRefreshTimer) clearTimeout(gitRefreshTimer);
      gitRefreshTimer = setTimeout(() => {
        ipc
          .getGitSummary(targetRoot)
          .then((summary) => {
            if (!cancelled && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
              const st = useWorkbenchStore.getState();
              st.setGitSummary(summary);
              st.bumpGitRefresh();
            }
          })
          .catch(() => {});
      }, 450);
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenFs = fn;
    });
    const onOnline = () => {
      if (cancelled) return;
      const latest = useWorkbenchStore.getState();
      if (isTauriRuntime()) {
        void latest.refreshLyberAccountStatus();
        const activeThread = latest.threads.find((t) => t.id === latest.activeThreadId);
        if (activeThread && !latest.syncingProviders[activeThread.config.provider]) {
          void latest.syncProviderModels(activeThread.config.provider);
        }
      }
    };
    window.addEventListener("online", onOnline);
    return () => {
      cancelled = true;
      window.removeEventListener("online", onOnline);
      if (gitRefreshTimer) clearTimeout(gitRefreshTimer);
      if (sastFsTimer) clearTimeout(sastFsTimer);
      if (updateCheckTimer) clearTimeout(updateCheckTimer);
      if (unlistenAgent) unlistenAgent();
      if (unlistenProxy) unlistenProxy();
      if (unlistenIntercept) unlistenIntercept();
      if (unlistenInterceptResolved) unlistenInterceptResolved();
      if (unlistenFs) unlistenFs();
      if (unlistenMenu) unlistenMenu();
      if (unlistenOpenWs) unlistenOpenWs();
    };
  }, [
    openWorkspace,
    handleAgentStreamEvent,
    addCapturedHttpRecord,
    addInterceptedRequest,
    removeInterceptedRequest,
    syncProviderModels,
    setDetectedTools,
    refreshCheckpoints,
  ]);

  // Keep live OS filesystem watcher attached to active workspace root (StrictMode & switch safe via seq)
  useEffect(() => {
    if (!workspaceRoot) {
      prevMountedWatchSigRef.current = null;
      return;
    }
    const seq = ++watchSeqRef.current;
    prevMountedWatchSigRef.current = mountedFoldersSignature;
    ipc.watchWorkspace(workspaceRoot, seq).catch(() => {});
    return () => {
      ipc.stopWorkspaceWatcher(watchSeqRef.current).catch(() => {});
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspaceRoot]);

  // Atomically sync mounted-folder changes into the live watcher without tearing down first
  useEffect(() => {
    if (!workspaceRoot) return;
    if (prevMountedWatchSigRef.current === mountedFoldersSignature) return;
    prevMountedWatchSigRef.current = mountedFoldersSignature;
    const seq = ++watchSeqRef.current;
    ipc.watchWorkspace(workspaceRoot, seq).catch(() => {});
  }, [workspaceRoot, mountedFoldersSignature]);

  // Smart throttled auto-persistence to local SQLite WAL via store subscription:
  // - 500ms debounce on non-streaming structural/UI edits
  // - 8s throttle while agent text/reasoning tokens are actively streaming (eliminates 60fps JSON.stringify stalls)
  // - Immediate flush as soon as an active stream finishes
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    let streamThrottleTimer: ReturnType<typeof setTimeout> | null = null;
    const flushNow = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (streamThrottleTimer) {
        clearTimeout(streamThrottleTimer);
        streamThrottleTimer = null;
      }
      void useWorkbenchStore.getState().persistToSqlite();
    };
    const scheduleDebounced = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        void useWorkbenchStore.getState().persistToSqlite();
      }, 500);
    };
    const scheduleStreamingThrottle = () => {
      if (streamThrottleTimer) return;
      streamThrottleTimer = setTimeout(() => {
        streamThrottleTimer = null;
        void useWorkbenchStore.getState().persistToSqlite();
      }, 8000);
    };
    scheduleDebounced();
    const unsub = useWorkbenchStore.subscribe((next, prev) => {
      const prevStreaming = Object.values(prev.activeRunIdsByThread).some(Boolean);
      const nextStreaming = Object.values(next.activeRunIdsByThread).some(Boolean);
      if (prevStreaming && !nextStreaming) {
        flushNow();
        return;
      }
      const structuralChanged =
        next.workspaceRoot !== prev.workspaceRoot ||
        next.engagementName !== prev.engagementName ||
        next.scopeRules !== prev.scopeRules ||
        next.findings !== prev.findings ||
        next.swarmSessions !== prev.swarmSessions;
      const streamingNoiseChanged =
        next.httpRecords !== prev.httpRecords ||
        next.intentNodes !== prev.intentNodes;
      const threadsChanged = next.threads !== prev.threads;
      if (!structuralChanged && !streamingNoiseChanged && !threadsChanged) return;
      if (nextStreaming && !structuralChanged && next.threads.length === prev.threads.length) {
        scheduleStreamingThrottle();
      } else {
        scheduleDebounced();
      }
    });
    return () => {
      unsub();
      if (timer) clearTimeout(timer);
      if (streamThrottleTimer) clearTimeout(streamThrottleTimer);
    };
  }, []);

  // Ensure the main window is visible & focused whenever a quit/close guard dialog opens
  // (e.g. when the user chooses Quit from the Dock/taskbar while the window is minimized or hidden).
  useEffect(() => {
    if (!closeGuardPrompt || !isTauriRuntime()) return;
    void (async () => {
      try {
        const { getCurrentWindow } = await import("@tauri-apps/api/window");
        const curWin = getCurrentWindow();
        await curWin.unminimize().catch(() => {});
        await curWin.show().catch(() => {});
        await curWin.setFocus().catch(() => {});
      } catch {
        // ignore outside Tauri window API
      }
    })();
  }, [closeGuardPrompt]);

  // Flush pending workspace state to SQLite & guard against closing with unsaved editors or active agent runs
  useEffect(() => {
    const inspectCloseRisk = () => {
      const st = useWorkbenchStore.getState();
      const dirtyCount = st.openTabs.filter((t) => t.kind === "editor" && t.dirty).length;
      const activeRunCount =
        Object.values(st.activeRunIdsByThread).filter(Boolean).length +
        Object.keys(st.compactingThreads).length +
        st.swarmSessions.filter(
          (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
        ).length;
      const heldInterceptCount = st.interceptQueue.length;
      const activeScannerCount = countActiveWorkspaceScans(st);
      const fuzzRunning = st.fuzzRunning;
      const runningBgCount = st.bgProcesses.filter((p) => p.status === "running").length;
      const proxyRunningNow = st.proxyRunning;
      const hasRisk =
        dirtyCount > 0 ||
        activeRunCount > 0 ||
        heldInterceptCount > 0 ||
        activeScannerCount > 0 ||
        fuzzRunning ||
        runningBgCount > 0;
      return {
        dirtyCount,
        activeRunCount,
        heldInterceptCount,
        activeScannerCount,
        fuzzRunning,
        runningBgCount,
        proxyRunning: proxyRunningNow,
        hasRisk,
      };
    };

    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      void useWorkbenchStore.getState().persistToSqlite();
      if (bypassCloseConfirmRef.current) return;
      const risk = inspectCloseRisk();
      if (risk.hasRisk) {
        e.preventDefault();
        e.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    let unlistenClose: (() => void) | null = null;
    let unlistenQuit: (() => void) | null = null;
    let unlistenDragDrop: (() => void) | null = null;
    let disposed = false;
    void (async () => {
      try {
        if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
          const unQ = await ipc.onWindowQuitRequested(async () => {
            if (closingRef.current) return;
            const risk = inspectCloseRisk();
            if (risk.hasRisk) {
              setCloseGuardPrompt({ ...risk, isAppQuit: true });
              return;
            }
            closingRef.current = true;
            bypassCloseConfirmRef.current = true;
            let flushTimer: ReturnType<typeof setTimeout> | null = null;
            await Promise.race([
              useWorkbenchStore.getState().persistToSqlite().catch(() => {}),
              new Promise<void>((resolve) => {
                flushTimer = setTimeout(resolve, 6000);
              }),
            ]);
            if (flushTimer !== null) clearTimeout(flushTimer);
            await ipc.confirmAppQuit();
          });
          if (disposed) {
            unQ();
          } else {
            unlistenQuit = unQ;
            void ipc.setQuitGuardReady(true).catch(() => {});
          }

          const { getCurrentWindow } = await import("@tauri-apps/api/window");
          const curWin = getCurrentWindow();
          const un = await curWin.onCloseRequested(async (event) => {
            if (closingRef.current) {
              event.preventDefault();
              return;
            }
            if (!bypassCloseConfirmRef.current) {
              const risk = inspectCloseRisk();
              if (risk.hasRisk) {
                event.preventDefault();
                setCloseGuardPrompt(risk);
                return;
              }
            }
            // Prevent immediate OS window teardown while SQLite WAL flushes (up to 6s), then destroy cleanly
            event.preventDefault();
            closingRef.current = true;
            bypassCloseConfirmRef.current = true;
            let flushTimer: ReturnType<typeof setTimeout> | null = null;
            await Promise.race([
              useWorkbenchStore.getState().persistToSqlite().catch(() => {}),
              new Promise<void>((resolve) => {
                flushTimer = setTimeout(resolve, 6000);
              }),
            ]);
            if (flushTimer !== null) clearTimeout(flushTimer);
            await curWin.destroy().catch(() => {});
          });
          if (disposed) un();
          else unlistenClose = un;

          // Native OS file drag-and-drop: drop over Agent Dock / Harness attaches @file context chips; elsewhere opens editor tabs
          const unDrop = await curWin.onDragDropEvent(async (event) => {
            if (disposed || event.payload.type !== "drop") return;
            const rawPaths = (event.payload.paths ?? []).filter((p): p is string => typeof p === "string" && p.trim().length > 0);
            if (rawPaths.length === 0) return;
            const pos = event.payload.position;
            const scale = await curWin.scaleFactor().catch(() => window.devicePixelRatio || 1);
            const el =
              pos
                ? (document.elementFromPoint(pos.x / (scale || 1), pos.y / (scale || 1)) ??
                    document.elementFromPoint(pos.x, pos.y))
                : null;
            const droppedOverAgent =
              !el?.closest("#harness-peek-sheet") &&
              Boolean(el?.closest(".agent-dock, .pure-harness-shell, .agent-composer-card"));
            const droppedOverWorkspaceRail = Boolean(
              el?.closest(".workspace-tree-rail, [data-mounted-folders-drop='true']")
            );
            const st = useWorkbenchStore.getState();
            const startRoot = st.workspaceRoot;
            const startThreadId = st.activeThreadId;
            const pathsToHandle = rawPaths.slice(0, 6);
            void (async () => {
              let attached = 0;
              let failedFiles = 0;
              const imgExtRe = /\.(png|jpe?g|gif|webp)$/i;
              for (const filePath of pathsToHandle) {
                if (disposed) return;
                const dirCheck = await ipc.checkWorkspaceDir(filePath).catch(() => null);
                if (dirCheck?.exists) {
                  const cur = useWorkbenchStore.getState();
                  if (cur.workspaceRoot !== startRoot) return;
                  if (!cur.workspaceRoot) {
                    await cur.openWorkspace(filePath);
                  } else {
                    await cur.mountExternalFolder(filePath, false);
                  }
                  continue;
                }
                if (droppedOverAgent && !droppedOverWorkspaceRail) {
                  try {
                    const preSt = useWorkbenchStore.getState();
                    if (preSt.workspaceRoot !== startRoot || preSt.activeThreadId !== startThreadId) return;
                    const rel = startRoot ? relativeToRoot(startRoot, filePath) : pathBasename(filePath);
                    if (imgExtRe.test(filePath)) {
                      let dataUrl: string | null = null;
                      if (startRoot) {
                        dataUrl = await ipc.readWorkspaceImageDataUrl(startRoot, filePath).catch(() => null);
                      }
                      if (!dataUrl) {
                        dataUrl = await ipc.readDroppedImageDataUrl(filePath);
                      }
                      if (disposed) return;
                      const postSt = useWorkbenchStore.getState();
                      if (postSt.workspaceRoot !== startRoot || postSt.activeThreadId !== startThreadId) return;
                      postSt.attachContextChip({
                        id: `img:${filePath}`,
                        kind: "image",
                        label: pathBasename(filePath),
                        detail: rel,
                        imageDataUrl: dataUrl,
                        payload: `[Dropped image: ${rel}]`,
                      });
                      attached += 1;
                      continue;
                    }
                    const content = await ipc.readFileText(filePath);
                    if (disposed) return;
                    const postSt = useWorkbenchStore.getState();
                    if (postSt.workspaceRoot !== startRoot || postSt.activeThreadId !== startThreadId) return;
                    const bounded =
                      content.length > 24000
                        ? `${content.slice(0, 24000)}\n...[truncated ${content.length - 24000} chars]`
                        : content;
                    postSt.attachContextChip({
                      id: `file:${filePath}`,
                      kind: "file",
                      label: `@${pathBasename(filePath)}`,
                      detail: rel,
                      payload: `File: ${rel}\n\`\`\`\n${bounded}\n\`\`\``,
                    });
                    attached += 1;
                  } catch {
                    failedFiles += 1;
                  }
                } else {
                  if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                  await useWorkbenchStore.getState().openFileAtLine(filePath, 1);
                }
              }
              if (disposed) return;
              const finalSt = useWorkbenchStore.getState();
              if (finalSt.workspaceRoot !== startRoot || finalSt.activeThreadId !== startThreadId) return;
              if (attached > 0) {
                finalSt.pushToast("info", `Attached ${attached} dropped item${attached === 1 ? "" : "s"} to agent context`);
              } else if (failedFiles > 0) {
                finalSt.pushToast(
                  "warning",
                  "Dropped file(s) could not be attached (oversized image >6 MiB or unreadable binary)."
                );
              }
            })();
          });
          if (disposed) unDrop();
          else unlistenDragDrop = unDrop;
        }
      } catch {
        // ignore outside Tauri window API
      }
    })();
    return () => {
      disposed = true;
      window.removeEventListener("beforeunload", onBeforeUnload);
      if (unlistenClose) unlistenClose();
      if (unlistenQuit) {
        unlistenQuit();
        void ipc.setQuitGuardReady(false).catch(() => {});
      }
      if (unlistenDragDrop) unlistenDragDrop();
    };
  }, []);

  useEffect(() => {
    if (!closeGuardPrompt) return;
    const raf = requestAnimationFrame(() => closeCancelBtnRef.current?.focus());
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !closingInProgress) {
        e.preventDefault();
        e.stopPropagation();
        setCloseGuardPrompt(null);
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [closeGuardPrompt, closingInProgress]);

  const finalizeConfirmedWindowClose = async (saveDirtyFirst: boolean) => {
    if (closingInProgress) return;
    const isAppQuit = Boolean(closeGuardPrompt?.isAppQuit);
    setClosingInProgress(true);
    try {
      const st = useWorkbenchStore.getState();
      if (saveDirtyFirst) {
        await st.saveAllDirtyTabs();
        const latest = useWorkbenchStore.getState();
        const stillDirty = latest.openTabs.filter((t) => t.kind === "editor" && t.dirty);
        if (stillDirty.length > 0) {
          const activeRunCount =
            Object.values(latest.activeRunIdsByThread).filter(Boolean).length +
            Object.keys(latest.compactingThreads).length +
            latest.swarmSessions.filter(
              (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
            ).length;
          latest.setActiveTab(stillDirty[0].id);
          latest.pushToast(
            "warning",
            `${stillDirty.length} file${stillDirty.length === 1 ? "" : "s"} could not be saved (external conflict or write error) — resolve before closing.`
          );
          setCloseGuardPrompt({
            dirtyCount: stillDirty.length,
            activeRunCount,
            heldInterceptCount: latest.interceptQueue.length,
            activeScannerCount: countActiveWorkspaceScans(latest),
            fuzzRunning: latest.fuzzRunning,
            runningBgCount: latest.bgProcesses.filter((p) => p.status === "running").length,
            proxyRunning: latest.proxyRunning,
            isAppQuit,
          });
          setClosingInProgress(false);
          return;
        }
      }
      if (!saveDirtyFirst) {
        await st.discardOpenDirtyTabDrafts();
      }
      st.stopAllRuns();
      ipc.cancelActiveScanners().catch(() => {});
      ipc.cancelHttpBatch().catch(() => {});
      if (st.interceptQueue.length > 0) {
        await ipc.dropAllAndDisableIntercept().catch(() => {});
      }
      let flushTimer: ReturnType<typeof setTimeout> | null = null;
      await Promise.race([
        st.persistToSqlite().catch(() => {}),
        new Promise<void>((resolve) => {
          flushTimer = setTimeout(resolve, 6000);
        }),
      ]);
      if (flushTimer !== null) clearTimeout(flushTimer);
      bypassCloseConfirmRef.current = true;
      closingRef.current = true;
      if (isTauriRuntime()) {
        if (isAppQuit) {
          await ipc.confirmAppQuit();
        } else {
          const { getCurrentWindow } = await import("@tauri-apps/api/window");
          await getCurrentWindow().destroy();
        }
      } else {
        window.close();
      }
    } catch {
      closingRef.current = false;
      bypassCloseConfirmRef.current = false;
      setClosingInProgress(false);
    }
  };

  // Adaptive zero-idle-CPU background process monitor:
  // Polls `refreshBgProcesses()` ONLY while >=1 background process is actively running AND the window is visible.
  // Drops to 0 timers when idle or hidden so macOS App Nap & battery efficiency remain untouched.
  useEffect(() => {
    let timer: ReturnType<typeof setInterval> | null = null;
    const syncTimer = () => {
      const hasRunning = useWorkbenchStore
        .getState()
        .bgProcesses.some((p) => p.status === "running");
      const visible = typeof document === "undefined" || document.visibilityState !== "hidden";
      const shouldPoll = hasRunning && visible;
      if (shouldPoll && timer === null) {
        timer = setInterval(() => {
          void useWorkbenchStore.getState().refreshBgProcesses();
        }, 2500);
      } else if (!shouldPoll && timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    };
    const onVis = () => {
      syncTimer();
      if (
        typeof document !== "undefined" &&
        document.visibilityState === "visible" &&
        useWorkbenchStore.getState().bgProcesses.some((p) => p.status === "running")
      ) {
        void useWorkbenchStore.getState().refreshBgProcesses();
      }
    };
    syncTimer();
    const unsub = useWorkbenchStore.subscribe((next, prev) => {
      if (next.bgProcesses !== prev.bgProcesses) {
        syncTimer();
      }
    });
    document.addEventListener("visibilitychange", onVis);
    return () => {
      unsub();
      document.removeEventListener("visibilitychange", onVis);
      if (timer !== null) clearInterval(timer);
    };
  }, []);

  // Editor Auto-Save (After Delay) via store subscription — never auto-saves over unresolved external disk conflicts
  useEffect(() => {
    if (settings.autoSaveMode !== "afterDelay") return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const checkAndSchedule = (tabs: ReturnType<typeof useWorkbenchStore.getState>["openTabs"]) => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      const hasAutoSavable = tabs.some(
        (t) => t.kind === "editor" && t.dirty && t.filePath && t.externalDiskContent === undefined
      );
      if (!hasAutoSavable) return;
      timer = setTimeout(() => {
        timer = null;
        void useWorkbenchStore.getState().saveAllDirtyTabs({ silent: true });
      }, 1200);
    };
    checkAndSchedule(useWorkbenchStore.getState().openTabs);
    const unsub = useWorkbenchStore.subscribe((next, prev) => {
      if (next.openTabs !== prev.openTabs) {
        checkAndSchedule(next.openTabs);
      }
    });
    return () => {
      unsub();
      if (timer) clearTimeout(timer);
    };
  }, [settings.autoSaveMode]);

  // Editor Auto-Save (On Window Focus Change)
  useEffect(() => {
    if (settings.autoSaveMode !== "onFocusChange") return;
    const onBlur = () => {
      void useWorkbenchStore.getState().saveAllDirtyTabs({ silent: true });
    };
    window.addEventListener("blur", onBlur);
    return () => window.removeEventListener("blur", onBlur);
  }, [settings.autoSaveMode]);

  // Global Customizable Keyboard Shortcuts (macOS ⌘ ↔ Windows Ctrl parity) — bound once via getState()
  useEffect(() => {
    let focusRescueRaf = 0;
    const rescueFocusToWorkbench = () => {
      if (focusRescueRaf) cancelAnimationFrame(focusRescueRaf);
      focusRescueRaf = requestAnimationFrame(() => {
        focusRescueRaf = 0;
        const ae = document.activeElement as HTMLElement | null;
        if (
          !ae ||
          ae === document.body ||
          !document.contains(ae) ||
          Boolean((ae as HTMLButtonElement).disabled) ||
          ae.getClientRects().length === 0
        ) {
          const target = document.querySelector<HTMLElement>(
            '#harness-peek-sheet button:not(:disabled), .pure-harness-shell textarea:not(:disabled), .pure-harness-shell button:not(:disabled), .tab-item-btn[aria-selected="true"], .workbench-area button:not(:disabled), .titlebar button:not(:disabled)'
          );
          if (target && document.contains(target)) {
            target.focus();
          }
        }
      });
    };

    const onKeyDown = async (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) {
        return;
      }
      const activeEl = document.activeElement as HTMLElement | null;
      if (activeEl?.dataset?.recordingKeybinding === "true") {
        return;
      }
      if (!e.metaKey && !e.ctrlKey && !e.altKey) return;

      const isTextInput =
        activeEl !== null &&
        (activeEl.tagName === "INPUT" ||
          activeEl.tagName === "TEXTAREA" ||
          activeEl.isContentEditable);
      const isXtermFocused = Boolean(activeEl?.closest?.(".xterm"));
      const mac = isMacPlatform();
      // Never hijack Windows/Linux AltGr printable character input (e.g. @, {, }, [, ], \, ~, €, µ)
      if (isAltGrPrintableEvent(e, mac)) {
        return;
      }
      // Preserve macOS Option accents/word-nav & AltGr in text inputs and xterm terminals
      if (
        (isTextInput || isXtermFocused) &&
        e.altKey &&
        !e.metaKey &&
        !e.ctrlKey &&
        e.key.length === 1
      ) {
        return;
      }
      // Preserve unified terminal control/readline/SIGQUIT chords (including Ctrl+\) inside xterm on Windows/Linux
      if (isXtermFocused && isTerminalReservedChord(e, mac)) {
        return;
      }

      const st = useWorkbenchStore.getState();
      const overrides = st.settings.keybindingOverrides;
      const matches = (id: Parameters<typeof resolveChord>[0]) =>
        eventMatchesChord(e, resolveChord(id, overrides));
      const contextMenuOpen = Boolean(document.querySelector('[data-context-menu="true"]'));
      const modalBlocking =
        st.commandPaletteOpen ||
        st.symbolOutlineOpen ||
        st.newFilePromptOpen ||
        contextMenuOpen ||
        Boolean(st.pendingCloseConfirm) ||
        closeGuardOpenRef.current;
      const editorSurfaceVisible = st.shellMode === "ide" || st.harnessPeekOpen;
      const customChordSet = new Set(Object.values(overrides ?? {}));

      if (
        !st.pendingCloseConfirm &&
        !closeGuardOpenRef.current &&
        !customChordSet.has("Mod+Shift+P") &&
        eventMatchesChord(e, "Mod+Shift+P")
      ) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("abliterated:dismiss-portals"));
        st.setSymbolOutlineOpen(false);
        st.setCommandPaletteOpen(true, ">");
      } else if (
        !st.pendingCloseConfirm &&
        !closeGuardOpenRef.current &&
        (matches("commandPalette") ||
          (resolveChord("commandPalette", overrides) === "Mod+K" &&
            !customChordSet.has("Mod+P") &&
            eventMatchesChord(e, "Mod+P")))
      ) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("abliterated:dismiss-portals"));
        st.setSymbolOutlineOpen(false);
        st.setCommandPaletteOpen(true);
      } else if (!st.pendingCloseConfirm && !closeGuardOpenRef.current && matches("goToSymbol")) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("abliterated:dismiss-portals"));
        st.setCommandPaletteOpen(false);
        dispatchWorkbenchMenuAction("go-to-symbol");
      } else if (modalBlocking) {
        return;
      } else if (matches("toggleSidebar")) {
        e.preventDefault();
        const next = !st.leftOpen;
        st.setLeftOpen(next);
        st.announce(
          st.shellMode === "harness"
            ? next ? "Workspaces rail shown" : "Workspaces rail hidden"
            : next ? "Primary sidebar shown" : "Primary sidebar hidden",
          "verbose"
        );
        if (!next) rescueFocusToWorkbench();
      } else if (matches("toggleBottomDrawer")) {
        e.preventDefault();
        if (st.shellMode === "harness") {
          st.setShellMode("ide");
          st.setBottomOpen(true);
          st.announce("Opened Bottom Panel in IDE Workbench", "verbose");
        } else {
          const next = !st.bottomOpen;
          st.setBottomOpen(next);
          st.announce(next ? "Bottom panel shown" : "Bottom panel hidden", "verbose");
          if (!next) rescueFocusToWorkbench();
        }
      } else if (matches("toggleAgentDock")) {
        e.preventDefault();
        const next = !st.rightOpen;
        st.setRightOpen(next);
        st.announce(
          st.shellMode === "harness"
            ? next ? "Inspector shown" : "Inspector hidden"
            : next ? "Agent dock shown" : "Agent dock hidden",
          "verbose"
        );
        if (!next) rescueFocusToWorkbench();
      } else if (matches("toggleHarnessMode")) {
        e.preventDefault();
        st.toggleShellMode();
        rescueFocusToWorkbench();
      } else if (matches("zenMode")) {
        e.preventDefault();
        const entering = !st.zenMode;
        st.toggleZenMode();
        st.announce(entering ? "Zen focus mode enabled" : "Zen focus mode exited", "verbose");
        if (entering) rescueFocusToWorkbench();
      } else if (matches("splitEditor")) {
        e.preventDefault();
        const wasSplit = Boolean(st.splitTabId);
        dispatchWorkbenchMenuAction("split-editor");
        if (wasSplit) {
          rescueFocusToWorkbench();
        }
      } else if (matches("zoomIn")) {
        e.preventDefault();
        const nextZoom = Math.min(130, (st.settings.uiZoom ?? 100) + 5);
        st.updateSettings({ uiZoom: nextZoom });
        st.announce(`Window zoom ${nextZoom}%`, "verbose");
      } else if (matches("zoomOut")) {
        e.preventDefault();
        const nextZoom = Math.max(80, (st.settings.uiZoom ?? 100) - 5);
        st.updateSettings({ uiZoom: nextZoom });
        st.announce(`Window zoom ${nextZoom}%`, "verbose");
      } else if (matches("zoomReset")) {
        e.preventDefault();
        st.updateSettings({ uiZoom: 100 });
        st.announce("Window zoom reset to 100%", "verbose");
      } else if (matches("openSettings")) {
        e.preventDefault();
        st.openSpecialTab("settings", "special:settings", "Settings", { subtitle: "Preferences & Security" });
        rescueFocusToWorkbench();
      } else if (matches("newFile")) {
        e.preventDefault();
        if (!st.workspaceRoot) {
          st.pushToast("info", "Open a workspace folder first to create files");
        } else {
          st.setNewFilePromptOpen(true);
        }
      } else if (matches("closeActiveTab")) {
        e.preventDefault();
        dispatchWorkbenchMenuAction("close-tab");
        rescueFocusToWorkbench();
      } else if (matches("togglePinTab") && st.activeTabId) {
        if (st.shellMode === "ide" || st.harnessPeekOpen) {
          e.preventDefault();
          const targetTabId =
            st.splitTabId && st.focusedEditorPane === "split" ? st.splitTabId : st.activeTabId;
          st.togglePinTab(targetTabId);
        }
      } else if (matches("reopenClosedTab")) {
        e.preventDefault();
        void st.reopenLastClosedTab().finally(rescueFocusToWorkbench);
      } else if (matches("nextTab")) {
        if (st.shellMode === "ide" || st.harnessPeekOpen) {
          e.preventDefault();
          st.cycleActiveTab(1);
          rescueFocusToWorkbench();
        }
      } else if (matches("prevTab")) {
        if (st.shellMode === "ide" || st.harnessPeekOpen) {
          e.preventDefault();
          st.cycleActiveTab(-1);
          rescueFocusToWorkbench();
        }
      } else if (matches("navigateBack")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          void st.navigateEditorBack().finally(rescueFocusToWorkbench);
        }
      } else if (matches("navigateForward")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          void st.navigateEditorForward().finally(rescueFocusToWorkbench);
        }
      } else if (matches("goToDefinition")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          st.requestEditorAction("goToDefinition");
        }
      } else if (matches("peekReferences")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          st.requestEditorAction("peekReferences");
        }
      } else if (matches("toggleGitBlame")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          st.requestEditorAction("toggleGitBlame");
        }
      } else if (matches("nextGitChange")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          st.requestEditorAction("nextGitChange");
        }
      } else if (matches("prevGitChange")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          st.requestEditorAction("prevGitChange");
        }
      } else if (matches("nextProblem")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          st.requestEditorAction("nextProblem");
        }
      } else if (matches("prevProblem")) {
        if (editorSurfaceVisible) {
          e.preventDefault();
          st.requestEditorAction("prevProblem");
        }
      } else if (matches("saveActiveFile")) {
        e.preventDefault();
        dispatchWorkbenchMenuAction("save-file");
      } else if (matches("saveAllFiles")) {
        e.preventDefault();
        dispatchWorkbenchMenuAction("save-all");
      } else if (matches("openWorkspace")) {
        e.preventDefault();
        dispatchWorkbenchMenuAction("open-workspace");
      } else if (matches("viewExplorer")) {
        e.preventDefault();
        st.setActiveView("explorer");
      } else if (matches("viewSearch")) {
        e.preventDefault();
        st.setActiveView("search");
      } else if (matches("viewGit")) {
        e.preventDefault();
        st.setActiveView("git");
      } else if (matches("viewEngagement")) {
        e.preventDefault();
        st.setActiveView("engagement");
      } else if (matches("viewHttp")) {
        e.preventDefault();
        st.setActiveView("http");
      } else if (matches("viewScanners")) {
        e.preventDefault();
        st.setActiveView("scanners");
      } else if (matches("focusAgentComposer")) {
        e.preventDefault();
        st.focusAgentStage();
        requestAnimationFrame(() => {
          const input = document.querySelector<HTMLTextAreaElement>(
            ".composer-card-textarea:not(:disabled), .pure-harness-shell textarea:not(:disabled)"
          );
          input?.focus();
        });
      } else if (matches("newAgentThread")) {
        e.preventDefault();
        dispatchWorkbenchMenuAction("agent:new-thread");
      } else if (matches("stopAgentRun")) {
        e.preventDefault();
        dispatchWorkbenchMenuAction("agent:stop");
      } else if (matches("toggleLocalProxy")) {
        e.preventDefault();
        st.toggleProxyRunning();
      } else if (
        !st.newFilePromptOpen &&
        editorSurfaceVisible &&
        !e.altKey &&
        !e.shiftKey &&
        /^[1-9]$/.test(e.key) &&
        !customChordSet.has(`Mod+${e.key}`) &&
        eventMatchesChord(e, `Mod+${e.key}`)
      ) {
        if (st.openTabs.length > 0) {
          e.preventDefault();
          const digit = parseInt(e.key, 10);
          const targetTab =
            digit === 9 ? st.openTabs[st.openTabs.length - 1] : st.openTabs[digit - 1];
          if (targetTab) {
            st.setActiveTab(targetTab.id);
            st.announce(`Switched to tab ${targetTab.title}`, "verbose");
            rescueFocusToWorkbench();
          }
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    let lastPinchZoomAt = 0;
    const onWheelPinchZoom = (e: WheelEvent) => {
      if (!e.ctrlKey || e.metaKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      // Allow SVG/canvas graph views, Monaco editor, and xterm.js terminals to handle their own zoom/scroll
      if (
        target?.closest?.(
          ".graph-grid, .graph-canvas, .dag-canvas, .monaco-editor, .xterm, [data-custom-pinch-zoom='true']"
        )
      ) {
        return;
      }
      e.preventDefault();
      const now = Date.now();
      if (now - lastPinchZoomAt < 120) return;
      if (Math.abs(e.deltaY) < 1) return;
      lastPinchZoomAt = now;
      const st = useWorkbenchStore.getState();
      const cur = st.settings.uiZoom ?? 100;
      const next = e.deltaY < 0 ? Math.min(130, cur + 5) : Math.max(80, cur - 5);
      if (next !== cur) {
        st.updateSettings({ uiZoom: next });
      }
    };
    window.addEventListener("wheel", onWheelPinchZoom, { passive: false });
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("wheel", onWheelPinchZoom);
      if (focusRescueRaf) cancelAnimationFrame(focusRescueRaf);
    };
  }, []);

  // Shared viewport-safe pane clamping (matches .center-column min-width: 280px)
  const [viewportSize, setViewportSize] = useState(() => ({
    w: typeof window !== "undefined" ? window.innerWidth : 1440,
    h: typeof window !== "undefined" ? window.innerHeight : 900,
  }));
  const MIN_CENTER_W = 280;
  const MIN_LEFT_W = 180;
  const RESIZER_RESERVE = 6;
  const getMinRightW = (vw = window.innerWidth) => (vw < 820 ? 250 : 290);
  const getRailW = (zoomPct = useWorkbenchStore.getState().settings.uiZoom ?? 100) =>
    Math.max(34, Math.min(52, Math.round(40 * (zoomPct / 100))));
  const getVerticalReserve = () => {
    const zoom = (useWorkbenchStore.getState().settings.uiZoom ?? 100) / 100;
    return Math.round(240 * zoom);
  };
  const railW = getRailW(settings.uiZoom ?? 100);
  const dynMinRight = getMinRightW(viewportSize.w);
  const dynMaxLeft = Math.max(
    MIN_LEFT_W,
    Math.min(520, viewportSize.w - railW - RESIZER_RESERVE - (rightOpen ? rightWidth : 0) - MIN_CENTER_W)
  );
  const dynMaxRight = Math.max(
    dynMinRight,
    Math.min(680, viewportSize.w - railW - RESIZER_RESERVE - (leftOpen ? leftWidth : 0) - MIN_CENTER_W)
  );
  const dynMaxBottom = Math.max(
    120,
    Math.min(560, viewportSize.h - Math.round(240 * ((settings.uiZoom ?? 100) / 100)))
  );
  const clampLeftWidth = (desired: number) => {
    const state = useWorkbenchStore.getState();
    const rightReserve = state.rightOpen ? state.rightWidth : 0;
    const maxLeft = Math.max(
      MIN_LEFT_W,
      Math.min(520, window.innerWidth - getRailW(state.settings.uiZoom ?? 100) - RESIZER_RESERVE - rightReserve - MIN_CENTER_W)
    );
    return Math.max(MIN_LEFT_W, Math.min(maxLeft, desired));
  };
  const clampRightWidth = (desired: number) => {
    const state = useWorkbenchStore.getState();
    const minRight = getMinRightW();
    const leftReserve = state.leftOpen ? state.leftWidth : 0;
    const maxRight = Math.max(
      minRight,
      Math.min(680, window.innerWidth - getRailW(state.settings.uiZoom ?? 100) - RESIZER_RESERVE - leftReserve - MIN_CENTER_W)
    );
    return Math.max(minRight, Math.min(maxRight, desired));
  };
  const clampBottomHeight = (desired: number) => {
    // Always preserve zoom-scaled chrome + center workbench space above the bottom drawer
    const maxBottom = Math.max(120, Math.min(560, window.innerHeight - getVerticalReserve()));
    return Math.max(120, Math.min(maxBottom, desired));
  };

  const clampAllPanesToViewport = () => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const state = useWorkbenchStore.getState();
    const minRight = getMinRightW(vw);
    const maxBottom = Math.max(120, Math.min(560, vh - getVerticalReserve()));
    if (state.bottomHeight > maxBottom) {
      state.setBottomHeight(maxBottom);
    }
    const leftUsed = state.leftOpen ? state.leftWidth : 0;
    const rightUsed = state.rightOpen ? state.rightWidth : 0;
    const available = Math.max(0, vw - getRailW(state.settings.uiZoom ?? 100) - RESIZER_RESERVE - MIN_CENTER_W);
    if (leftUsed + rightUsed > available) {
      if (state.rightOpen) {
        const nextRight = Math.max(minRight, Math.min(state.rightWidth, available - leftUsed));
        if (nextRight !== state.rightWidth) {
          state.setRightWidth(nextRight);
        }
      }
      const latestRight = state.rightOpen ? useWorkbenchStore.getState().rightWidth : 0;
      const remainingForLeft = Math.max(MIN_LEFT_W, available - latestRight);
      if (state.leftOpen && state.leftWidth > remainingForLeft) {
        state.setLeftWidth(remainingForLeft);
      }
    }
  };

  // Re-clamp on mount, zoom changes, and when toggling sidebars open/closed on compact windows
  useEffect(() => {
    clampAllPanesToViewport();
  }, [leftOpen, rightOpen, bottomOpen, settings.uiZoom]);

  // Smooth Pane Splitters with Smart Yield-on-Drag (never lock in tight windows) & rAF coalescing
  useEffect(() => {
    let dragRafId: number | null = null;
    let pendingClientX = 0;
    let pendingClientY = 0;
    const onUp = () => {
      if (dragRafId !== null) {
        cancelAnimationFrame(dragRafId);
        dragRafId = null;
      }
      if (!dragRef.current) return;
      dragRef.current = null;
      setDraggingPane(null);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
    const applyDragFrame = () => {
      dragRafId = null;
      if (!dragRef.current) return;
      const clientX = pendingClientX;
      const clientY = pendingClientY;
      const state = useWorkbenchStore.getState();
      const vw = window.innerWidth;
      const rw = getRailW(state.settings.uiZoom ?? 100);
      const minRight = getMinRightW(vw);
      if (dragRef.current === "left") {
        const desired = clientX - rw;
        const maxWithCurrentRight = vw - rw - RESIZER_RESERVE - (state.rightOpen ? state.rightWidth : 0) - MIN_CENTER_W;
        if (state.rightOpen && desired > maxWithCurrentRight && state.rightWidth > minRight) {
          const absMaxLeft = Math.max(MIN_LEFT_W, Math.min(520, vw - rw - RESIZER_RESERVE - minRight - MIN_CENTER_W));
          const nextLeft = Math.max(MIN_LEFT_W, Math.min(absMaxLeft, desired));
          const yieldedRight = Math.max(minRight, vw - rw - RESIZER_RESERVE - nextLeft - MIN_CENTER_W);
          if (yieldedRight < state.rightWidth) {
            setRightWidth(yieldedRight);
          }
          setLeftWidth(nextLeft);
        } else {
          setLeftWidth(clampLeftWidth(desired));
        }
      } else if (dragRef.current === "right") {
        const desired = vw - clientX;
        const maxWithCurrentLeft = vw - rw - RESIZER_RESERVE - (state.leftOpen ? state.leftWidth : 0) - MIN_CENTER_W;
        if (state.leftOpen && desired > maxWithCurrentLeft && state.leftWidth > MIN_LEFT_W) {
          const absMaxRight = Math.max(minRight, Math.min(680, vw - rw - RESIZER_RESERVE - MIN_LEFT_W - MIN_CENTER_W));
          const nextRight = Math.max(minRight, Math.min(absMaxRight, desired));
          const yieldedLeft = Math.max(MIN_LEFT_W, vw - rw - RESIZER_RESERVE - nextRight - MIN_CENTER_W);
          if (yieldedLeft < state.leftWidth) {
            setLeftWidth(yieldedLeft);
          }
          setRightWidth(nextRight);
        } else {
          setRightWidth(clampRightWidth(desired));
        }
      } else if (dragRef.current === "bottom") {
        const statusH = Math.round(22 * ((state.settings.uiZoom ?? 100) / 100));
        setBottomHeight(clampBottomHeight(window.innerHeight - statusH - clientY));
      }
    };
    const onMove = (e: MouseEvent) => {
      if (!dragRef.current) return;
      // Auto-unlock if mouseup happened outside the webview / over native macOS chrome
      if (e.buttons === 0) {
        onUp();
        return;
      }
      pendingClientX = e.clientX;
      pendingClientY = e.clientY;
      if (dragRafId === null) {
        dragRafId = requestAnimationFrame(applyDragFrame);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && dragRef.current) onUp();
    };
    const onVis = () => {
      if (document.hidden && dragRef.current) onUp();
    };
    const onResize = () => {
      setViewportSize({ w: window.innerWidth, h: window.innerHeight });
      clampAllPanesToViewport();
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    window.addEventListener("blur", onUp);
    window.addEventListener("keydown", onKey);
    document.addEventListener("visibilitychange", onVis);
    window.addEventListener("resize", onResize);
    return () => {
      onUp();
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("blur", onUp);
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("resize", onResize);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
  }, [setLeftWidth, setRightWidth, setBottomHeight]);

  const startDrag = (kind: "left" | "right" | "bottom", e: React.MouseEvent) => {
    if (e.button !== 0) return;
    e.preventDefault();
    dragRef.current = kind;
    setDraggingPane(kind);
    document.body.style.cursor = kind === "bottom" ? "row-resize" : "col-resize";
    document.body.classList.add("resizing-pane");
  };

  return (
    <div className="ide-shell">
      <Titlebar />

      {(!dbHealth.ok || sqliteCorruptColumns.length > 0) && (
        <div
          role="alert"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            padding: "4px 12px",
            background: "color-mix(in srgb, var(--sev-high) 14%, var(--bg-elevated))",
            borderBottom: "1px solid color-mix(in srgb, var(--sev-high) 45%, var(--border-strong))",
            fontSize: "var(--fs-2xs)",
            color: "var(--ink-primary)",
            flexShrink: 0,
          }}
        >
          <span>
            {!dbHealth.ok
              ? `Session database error — changes are in-memory only: ${dbHealth.error ?? "unavailable"}`
              : `Autosave paused: corrupted saved session data (${sqliteCorruptColumns.join(", ")}) detected to protect existing sessions.`}
          </span>
          {!dbHealth.ok && (
            <button
              type="button"
              className="pill-btn gold"
              style={{ fontSize: "var(--fs-2xs)", padding: "2px 8px" }}
              onClick={() => openSettingsAtSection("sessions")}
            >
              Open DB Recovery
            </button>
          )}
          {dbHealth.ok && sqliteCorruptColumns.length > 0 && (
            <button
              type="button"
              className="pill-btn gold"
              style={{ fontSize: "var(--fs-2xs)", padding: "2px 8px" }}
              onClick={() => acknowledgeCorruptColumnsAndResumeSave()}
            >
              Acknowledge & Resume Autosave
            </button>
          )}
        </div>
      )}

      {shellMode === "harness" && pendingEditorDrafts.length > 0 && (
        <div
          role="status"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            padding: "4px 12px",
            background: "var(--accent-gold-wash)",
            borderBottom: "1px solid var(--accent-gold-edge)",
            fontSize: "var(--fs-2xs)",
            color: "var(--ink-primary)",
            flexShrink: 0,
            flexWrap: "wrap",
          }}
        >
          <span>
            Recovered <strong>{pendingEditorDrafts.length}</strong> unsaved editor draft
            {pendingEditorDrafts.length === 1 ? "" : "s"} from a prior session.
          </span>
          <div style={{ display: "inline-flex", gap: 6 }}>
            <button
              type="button"
              className="pill-btn gold-outline"
              style={{ fontSize: "var(--fs-2xs)", padding: "2px 8px" }}
              onClick={() => void restoreEditorDrafts()}
            >
              Restore Drafts
            </button>
            <button
              type="button"
              className="pill-btn"
              style={{ fontSize: "var(--fs-2xs)", padding: "2px 8px" }}
              onClick={() => void discardEditorDrafts()}
            >
              Discard
            </button>
          </div>
        </div>
      )}

      {shellMode === "harness" && <PureHarnessWorkspace />}

      <div
        className="ide-body"
        style={{ display: shellMode === "harness" ? "none" : undefined }}
        aria-hidden={shellMode === "harness" ? "true" : undefined}
      >
        {shellMode === "ide" && <ActivityRail />}

        {leftOpen && shellMode === "ide" && (
          <>
            <PrimarySidebar />
            <div
              className={`resizer-v ${draggingPane === "left" ? "dragging" : ""}`}
              role="separator"
              tabIndex={0}
              aria-orientation="vertical"
              aria-valuenow={leftWidth}
              aria-valuemin={MIN_LEFT_W}
              aria-valuemax={dynMaxLeft}
              aria-valuetext={`${leftWidth} pixels`}
              aria-label="Resize left sidebar (Arrow keys or drag; double-click to reset)"
              title="Drag to resize, double-click to reset"
              onMouseDown={(e) => startDrag("left", e)}
              onDoubleClick={() => {
                setLeftWidth(clampLeftWidth(264));
                useWorkbenchStore.getState().announce("Reset left sidebar width to default", "verbose");
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft") {
                  e.preventDefault();
                  setLeftWidth(clampLeftWidth(leftWidth - 16));
                } else if (e.key === "ArrowRight") {
                  e.preventDefault();
                  setLeftWidth(clampLeftWidth(leftWidth + 16));
                } else if (e.key === "Home") {
                  e.preventDefault();
                  setLeftWidth(clampLeftWidth(264));
                  useWorkbenchStore.getState().announce("Reset left sidebar width to default", "verbose");
                }
              }}
            />
          </>
        )}

        <div className="center-column">
          {shellMode === "ide" && <CenterWorkbench />}

          {bottomOpen && (
            <div
              className={`resizer-h ${draggingPane === "bottom" ? "dragging" : ""}`}
              role="separator"
              tabIndex={0}
              aria-orientation="horizontal"
              aria-valuenow={bottomHeight}
              aria-valuemin={120}
              aria-valuemax={dynMaxBottom}
              aria-valuetext={`${bottomHeight} pixels`}
              aria-label="Resize bottom panel (Arrow keys or drag; double-click to reset)"
              title="Drag to resize, double-click to reset"
              onMouseDown={(e) => startDrag("bottom", e)}
              onDoubleClick={() => {
                setBottomHeight(clampBottomHeight(235));
                useWorkbenchStore.getState().announce("Reset bottom panel height to default", "verbose");
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setBottomHeight(clampBottomHeight(bottomHeight + 16));
                } else if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setBottomHeight(clampBottomHeight(bottomHeight - 16));
                } else if (e.key === "Home") {
                  e.preventDefault();
                  setBottomHeight(clampBottomHeight(235));
                  useWorkbenchStore.getState().announce("Reset bottom panel height to default", "verbose");
                }
              }}
            />
          )}
          <BottomDrawer />
        </div>

        {rightOpen && shellMode === "ide" && (
          <>
            <div
              className={`resizer-v ${draggingPane === "right" ? "dragging" : ""}`}
              role="separator"
              tabIndex={0}
              aria-orientation="vertical"
              aria-valuenow={rightWidth}
              aria-valuemin={dynMinRight}
              aria-valuemax={dynMaxRight}
              aria-valuetext={`${rightWidth} pixels`}
              aria-label="Resize right agent dock (Arrow keys or drag; double-click to reset)"
              title="Drag to resize, double-click to reset"
              onMouseDown={(e) => startDrag("right", e)}
              onDoubleClick={() => {
                setRightWidth(clampRightWidth(416));
                useWorkbenchStore.getState().announce("Reset agent dock width to default", "verbose");
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft") {
                  e.preventDefault();
                  setRightWidth(clampRightWidth(rightWidth + 16));
                } else if (e.key === "ArrowRight") {
                  e.preventDefault();
                  setRightWidth(clampRightWidth(rightWidth - 16));
                } else if (e.key === "Home") {
                  e.preventDefault();
                  setRightWidth(clampRightWidth(416));
                  useWorkbenchStore.getState().announce("Reset agent dock width to default", "verbose");
                }
              }}
            />
            <AgentDock />
          </>
        )}
      </div>

      <StatusBar />
      <CommandPalette />
      <ToastHost />

      {closeGuardPrompt && (
        <div
          className="modal-backdrop"
          role="alertdialog"
          aria-modal="true"
          aria-labelledby="close-guard-title"
          aria-describedby="close-guard-desc"
          onClick={() => {
            if (!closingInProgress) setCloseGuardPrompt(null);
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(440px, calc(100vw - 32px))",
              padding: "16px 18px",
              display: "flex",
              flexDirection: "column",
              gap: 12,
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              borderRadius: 10,
              boxShadow: "var(--shadow-modal)",
            }}
          >
            <h2
              id="close-guard-title"
              style={{ margin: 0, fontSize: "var(--fs-md)", fontWeight: 600, color: "var(--ink-primary)" }}
            >
              Close abliterated.tools?
            </h2>
            <p
              id="close-guard-desc"
              style={{ margin: 0, fontSize: "var(--fs-sm)", lineHeight: 1.5, color: "var(--ink-secondary)" }}
            >
              {(() => {
                const items: string[] = [];
                if (closeGuardPrompt.dirtyCount > 0) {
                  items.push(`${closeGuardPrompt.dirtyCount} unsaved editor file${closeGuardPrompt.dirtyCount === 1 ? "" : "s"}`);
                }
                if (closeGuardPrompt.activeRunCount > 0) {
                  items.push(`${closeGuardPrompt.activeRunCount} active agent run${closeGuardPrompt.activeRunCount === 1 ? "" : "s"}`);
                }
                if (closeGuardPrompt.heldInterceptCount > 0) {
                  items.push(`${closeGuardPrompt.heldInterceptCount} held proxy intercept${closeGuardPrompt.heldInterceptCount === 1 ? "" : "s"}`);
                }
                if (closeGuardPrompt.activeScannerCount > 0) {
                  items.push("an active security scanner");
                }
                if (closeGuardPrompt.fuzzRunning) {
                  items.push("an active HTTP fuzz batch");
                }
                if (closeGuardPrompt.runningBgCount > 0) {
                  items.push(`${closeGuardPrompt.runningBgCount} running background process${closeGuardPrompt.runningBgCount === 1 ? "" : "es"}`);
                }
                if (closeGuardPrompt.proxyRunning) {
                  items.push("local MITM proxy listener active");
                }
                if (items.length === 0) {
                  return "All pending work has been resolved. Ready to close and save your session.";
                }
                return `Active work in progress: ${items.join(", ")}. Closing will stop active tasks and save your session.`;
              })()}
            </p>
            {closeGuardPrompt.heldInterceptCount > 0 && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                  Resolve held proxy intercepts:
                </span>
                <button
                  type="button"
                  className="pill-btn"
                  disabled={closingInProgress}
                  onClick={() => {
                    void useWorkbenchStore
                      .getState()
                      .resolvePendingInterceptsAndContinue("forward")
                      .then(() => {
                        const rem = useWorkbenchStore.getState().interceptQueue.length;
                        setCloseGuardPrompt((prev) => (prev ? { ...prev, heldInterceptCount: rem } : null));
                      });
                  }}
                >
                  Forward All ({closeGuardPrompt.heldInterceptCount})
                </button>
                <button
                  type="button"
                  className="pill-btn danger"
                  disabled={closingInProgress}
                  onClick={() => {
                    void useWorkbenchStore
                      .getState()
                      .resolvePendingInterceptsAndContinue("drop")
                      .then(() => {
                        const rem = useWorkbenchStore.getState().interceptQueue.length;
                        setCloseGuardPrompt((prev) => (prev ? { ...prev, heldInterceptCount: rem } : null));
                      });
                  }}
                >
                  Drop All
                </button>
              </div>
            )}
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, flexWrap: "wrap", paddingTop: 4 }}>
              <button
                ref={closeCancelBtnRef}
                type="button"
                className="pill-btn"
                disabled={closingInProgress}
                onClick={() => setCloseGuardPrompt(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="pill-btn danger"
                disabled={closingInProgress}
                onClick={() => void finalizeConfirmedWindowClose(false)}
              >
                {closingInProgress
                  ? "Closing…"
                  : closeGuardPrompt.dirtyCount > 0
                    ? "Discard & Close"
                    : "Stop Runs & Close"}
              </button>
              {closeGuardPrompt.dirtyCount > 0 && (
                <button
                  type="button"
                  className="pill-btn gold"
                  disabled={closingInProgress}
                  onClick={() => void finalizeConfirmedWindowClose(true)}
                >
                  {closingInProgress ? "Saving…" : "Save & Close"}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Screen-reader live region */}
      {settings.srVerbosity !== "off" && (
        <div role="status" className="sr-only" aria-live="polite" aria-atomic="true">
          {srAnnouncement}
        </div>
      )}
    </div>
  );
};
