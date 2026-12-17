// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  Check,
  ChevronDown,
  Code2,
  FolderOpen,
  FolderPlus,
  Minimize2,
  PanelBottom,
  PanelLeft,
  PanelRight,
  Radio,
  Search,
  Settings,
  ShieldAlert,
  Sparkles,
  Square,
  X,
} from "lucide-react";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { ipc } from "@/lib/ipc";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";
import { pathBasename, pathsEqualCrossPlatform } from "@/lib/pathUtils";
import { isMacPlatform } from "@/lib/platform";
import { formatChordForDisplay, resolveChord } from "@/lib/keybindings";
import { useI18n } from "@/hooks/useI18n";

export const Titlebar: React.FC = () => {
  const { t } = useI18n();
  const {
    workspaceRoot,
    registeredWorkspaces,
    workspaceCatalog,
    leftOpen,
    bottomOpen,
    rightOpen,
    zenMode,
    commandPaletteOpen,
    activeTabId,
    harnessPeekOpen,
    proxyRunning,
    activeProxyAddr,
    proxyIntercepting,
    proxyMitmEnabled,
    proxyPoolSnapshot,
    interceptQueue,
    pendingApprovalCount,
    activeSwarmCount,
    shellMode,
    agentActivity,
    settings,
    setShellMode,
    setLeftOpen,
    setBottomOpen,
    setRightOpen,
    toggleZenMode,
    setCommandPaletteOpen,
    openWorkspace,
    addWorkspaceFolders,
    refreshWorkspaceCatalog,
    setActiveBottomTab,
    openSettingsAtSection,
    openSpecialTab,
    stopAllActiveSwarms,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      registeredWorkspaces: s.registeredWorkspaces,
      workspaceCatalog: s.workspaceCatalog,
      leftOpen: s.leftOpen,
      bottomOpen: s.bottomOpen,
      rightOpen: s.rightOpen,
      zenMode: s.zenMode,
      commandPaletteOpen: s.commandPaletteOpen,
      activeTabId: s.activeTabId,
      harnessPeekOpen: s.harnessPeekOpen,
      proxyRunning: s.proxyRunning,
      activeProxyAddr: s.activeProxyAddr,
      proxyIntercepting: s.proxyIntercepting,
      proxyMitmEnabled: s.proxyMitmEnabled,
      proxyPoolSnapshot: s.proxyPoolSnapshot,
      interceptQueue: s.interceptQueue,
      pendingApprovalCount: s.pendingApprovalCount,
      activeSwarmCount: s.swarmSessions.filter(
        (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
      ).length,
      shellMode: s.shellMode,
      agentActivity: s.agentActivity,
      settings: s.settings,
      setShellMode: s.setShellMode,
      setLeftOpen: s.setLeftOpen,
      setBottomOpen: s.setBottomOpen,
      setRightOpen: s.setRightOpen,
      toggleZenMode: s.toggleZenMode,
      setCommandPaletteOpen: s.setCommandPaletteOpen,
      openWorkspace: s.openWorkspace,
      addWorkspaceFolders: s.addWorkspaceFolders,
      refreshWorkspaceCatalog: s.refreshWorkspaceCatalog,
      setActiveBottomTab: s.setActiveBottomTab,
      openSettingsAtSection: s.openSettingsAtSection,
      openSpecialTab: s.openSpecialTab,
      stopAllActiveSwarms: s.stopAllActiveSwarms,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const [wsOpen, setWsOpen] = useState(false);
  const [wsPos, setWsPos] = useState<{ top: number; left: number } | null>(null);
  const [recentLoading, setRecentLoading] = useState(false);
  const [pickingFolder, setPickingFolder] = useState(false);
  const [switchingWs, setSwitchingWs] = useState(false);
  const [confirmStopSwarm, setConfirmStopSwarm] = useState(false);
  const mountedRef = useRef(true);
  const focusRafRef = useRef<number | null>(null);
  const pickingFolderRef = useRef(false);
  const switchingWsRef = useRef(false);
  const workspaceMenuRef = useRef<HTMLDivElement>(null);
  const workspaceTriggerRef = useRef<HTMLButtonElement>(null);
  const workspaceCloseBtnRef = useRef<HTMLButtonElement>(null);
  const rightPaneToggleBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (activeSwarmCount === 0 && confirmStopSwarm) {
      setConfirmStopSwarm(false);
    }
  }, [activeSwarmCount, confirmStopSwarm]);

  useEffect(() => {
    if (!confirmStopSwarm) return;
    const t = setTimeout(() => setConfirmStopSwarm(false), 4500);
    return () => clearTimeout(t);
  }, [confirmStopSwarm]);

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

  const restoreFocusSafe = (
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

  useLayoutEffect(() => {
    if (!wsOpen) {
      setWsPos(null);
      return;
    }
    const updatePosition = () => {
      const rect = workspaceTriggerRef.current?.getBoundingClientRect();
      if (!rect) return;
      const zoom = (settings.uiZoom ?? 100) / 100;
      const popWidth = Math.min(Math.round(300 * zoom), Math.max(200, window.innerWidth - 16));
      const left = Math.max(8, Math.min(Math.round(rect.left), Math.max(8, window.innerWidth - popWidth - 8)));
      const top = Math.round(rect.bottom + 6);
      setWsPos({ top, left });
    };
    updatePosition();
    window.addEventListener("resize", updatePosition);
    return () => window.removeEventListener("resize", updatePosition);
  }, [wsOpen, settings.uiZoom]);

  useEffect(() => {
    if (commandPaletteOpen) setWsOpen(false);
  }, [commandPaletteOpen]);

  useEffect(() => {
    if (!wsOpen) return;
    let cancelled = false;
    setRecentLoading(true);
    void refreshWorkspaceCatalog().finally(() => {
      if (!cancelled) setRecentLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [wsOpen, refreshWorkspaceCatalog]);

  useEffect(() => {
    if (!wsOpen) return;
    const onDown = (e: MouseEvent) => {
      if (!workspaceMenuRef.current?.contains(e.target as Node)) {
        setWsOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (document.querySelector('[data-dropdown-portal="true"], [role="menu"], .modal-backdrop')) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setWsOpen(false);
        restoreFocusSafe(() => workspaceTriggerRef.current);
      }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [wsOpen]);

  useEffect(() => {
    if (!wsOpen) return;
    const raf = requestAnimationFrame(() => {
      const target = workspaceCloseBtnRef.current;
      if (target && document.contains(target) && !target.disabled && target.getClientRects().length > 0) {
        target.focus();
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [wsOpen]);

  const repoName = workspaceRoot ? pathBasename(workspaceRoot) : "workspace";
  const isMac = isMacPlatform();
  const kb = settings.keybindingOverrides;
  const cmdKey = formatChordForDisplay(resolveChord("commandPalette", kb));
  const sidebarKey = formatChordForDisplay(resolveChord("toggleSidebar", kb));
  const bottomKey = formatChordForDisplay(resolveChord("toggleBottomDrawer", kb));
  const agentKey = formatChordForDisplay(resolveChord("toggleAgentDock", kb));
  const zenKey = formatChordForDisplay(resolveChord("zenMode", kb));
  const settingsKey = formatChordForDisplay(resolveChord("openSettings", kb));
  const modeToggleKey = formatChordForDisplay(resolveChord("toggleHarnessMode", kb));

  const isSettingsActive = activeTabId === "special:settings" && (shellMode === "ide" || harnessPeekOpen);
  const runningAddr = proxyRunning && activeProxyAddr ? activeProxyAddr : null;
  const livePortLabel = runningAddr
    ? `:${runningAddr.slice(runningAddr.lastIndexOf(":") + 1)}`
    : `:${settings.proxyPort}`;
  const bottomUnseen = !bottomOpen && Object.keys(agentActivity.drawerUnseen).length > 0;
  const harnessRailEntries = (["workspaces", "engagement", "http", "scanners"] as const)
    .map((k) => agentActivity.railUnseen[k])
    .filter((u): u is NonNullable<typeof u> => Boolean(u));
  const relevantRailEntries =
    shellMode === "harness"
      ? harnessRailEntries
      : Object.values(agentActivity.railUnseen).filter((u): u is NonNullable<typeof u> => Boolean(u));
  const leftUnseen =
    !leftOpen &&
    (Object.keys(agentActivity.threadUnseen).length > 0 || relevantRailEntries.length > 0);
  const leftUnseenHigh =
    Object.values(agentActivity.threadUnseen).some((u) => u?.tone === "high") ||
    relevantRailEntries.some((u) => u.tone === "high");
  const harnessInspectorUnseen =
    !rightOpen && shellMode === "harness" && Object.keys(agentActivity.harnessTabUnseen).length > 0;

  const workspaceMenuEntries = useMemo(() => {
    const out: Array<{ workspaceRoot: string; threadCount: number; existsOnDisk: boolean }> = [];
    const seen: string[] = [];
    const pushRoot = (root: string) => {
      const clean = root.trim();
      if (!clean) return;
      if (seen.some((p) => pathsEqualCrossPlatform(p, clean))) return;
      seen.push(clean);
      const summary = workspaceCatalog.find((w) => pathsEqualCrossPlatform(w.workspaceRoot, clean));
      const isActive = Boolean(workspaceRoot && pathsEqualCrossPlatform(workspaceRoot, clean));
      out.push({
        workspaceRoot: clean,
        threadCount: summary?.threadCount ?? 0,
        existsOnDisk: isActive ? true : summary?.existsOnDisk !== false,
      });
    };
    if (workspaceRoot) pushRoot(workspaceRoot);
    for (const r of registeredWorkspaces) pushRoot(r);
    for (const w of workspaceCatalog) pushRoot(w.workspaceRoot);
    return out;
  }, [workspaceRoot, registeredWorkspaces, workspaceCatalog]);

  const handleAddFolders = async () => {
    if (pickingFolderRef.current || switchingWsRef.current) return;
    pickingFolderRef.current = true;
    setPickingFolder(true);
    try {
      const picked = await ipc.pickWorkspaceFolders();
      if (!mountedRef.current) return;
      if (picked.length > 0) {
        await addWorkspaceFolders(picked, { switchToFirst: true });
      }
    } catch (err) {
      if (mountedRef.current) {
        pushToast("error", `Failed opening workspace: ${String(err)}`);
      }
    } finally {
      pickingFolderRef.current = false;
      if (mountedRef.current) setPickingFolder(false);
    }
  };

  return (
    <header
      className="titlebar"
      role="banner"
      aria-label="Application titlebar"
      data-tauri-drag-region=""
      style={!isMac ? { paddingLeft: 12 } : undefined}
    >
      {/* Left: Brand + Clean Workspace Switcher */}
      <div
        data-tauri-drag-region=""
        style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: "0 1 auto" }}
      >
        <div className="brand-mark" data-tauri-drag-region="" title="abliterated.tools">
          <svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true" style={{ flexShrink: 0 }}>
            <rect x="1" y="1" width="22" height="22" rx="5.2" fill="var(--bg-elevated)" stroke="var(--border-strong)" strokeWidth="1.2" />
            <path d="M12.1 5.1H13.5L15.7 10.4L13.5 11.3L11.7 6.9L12.1 5.1Z" fill="var(--ink-secondary)" />
            <path d="M14.4 13.6L16.6 12.7L18.8 18.4H16.2L14.4 13.6Z" fill="var(--ink-secondary)" />
            <path d="M10.7 5.1H13.1L10.1 12.6L7.5 13.7L10.7 5.1Z" fill="var(--ink-primary)" />
            <path d="M6.8 15.5L9.4 14.4L7.9 18.4H5.3L6.8 15.5Z" fill="var(--ink-primary)" />
            <path d="M4.2 14.8L19.8 8.4L19.1 9.8L4.9 15.6L4.2 14.8Z" fill="var(--accent-gold)" />
            <circle cx="12" cy="11.9" r="1.2" fill="var(--bg-void)" stroke="var(--accent-gold)" strokeWidth="0.9" />
          </svg>
          <span className="brand-mark-text" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>abliterated.tools</span>
        </div>

        <div ref={workspaceMenuRef} style={{ position: "relative", minWidth: 0, flexShrink: 1 }}>
          <button
            ref={workspaceTriggerRef}
            type="button"
            className="pill-btn titlebar-nodrag"
            onClick={() => setWsOpen((v) => !v)}
            aria-expanded={wsOpen}
            aria-controls={wsOpen ? "titlebar-workspace-dialog" : undefined}
            aria-haspopup="dialog"
            aria-label={`Workspace switcher: ${repoName}`}
            style={{ maxWidth: "min(calc(176px * var(--ui-zoom, 1)), 18vw)", minWidth: 0 }}
            title={`Workspace: ${workspaceRoot} — Click to switch or add folders`}
          >
            <FolderOpen size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span
              style={{
                color: "var(--ink-primary)",
                fontWeight: 500,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
                flexShrink: 1,
              }}
            >
              {repoName}
            </span>
            <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
          </button>

          {wsOpen && (
            <div
              id="titlebar-workspace-dialog"
              role="dialog"
              aria-label="Recent workspaces switcher"
              aria-busy={recentLoading}
              className="floating-popover titlebar-nodrag"
              style={{
                position: "fixed",
                top: wsPos ? wsPos.top : 42,
                left: wsPos ? wsPos.left : 8,
                zIndex: 500,
                width: "min(calc(300px * var(--ui-zoom, 1)), calc(100vw - 16px))",
                maxWidth: "calc(100vw - 16px)",
                maxHeight: "min(calc(340px * var(--ui-zoom, 1)), 65vh)",
                overflowY: "auto",
                padding: 10,
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                <span className="eyebrow" style={{ color: "var(--ink-secondary)" }}>
                  {t("titlebar.recentWorkspaces")}
                </span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <button
                    type="button"
                    className="pill-btn gold"
                    disabled={pickingFolder}
                    onClick={() => {
                      setWsOpen(false);
                      restoreFocusSafe(() => workspaceTriggerRef.current);
                      void handleAddFolders();
                    }}
                  >
                    <FolderPlus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{pickingFolder ? "Adding…" : t("titlebar.openFolder")}</span>
                  </button>
                  <button
                    ref={workspaceCloseBtnRef}
                    type="button"
                    className="icon-btn"
                    aria-label="Close workspace switcher"
                    onClick={() => {
                      setWsOpen(false);
                      restoreFocusSafe(() => workspaceTriggerRef.current);
                    }}
                  >
                    <X size={11} aria-hidden="true" />
                  </button>
                </div>
              </div>

              {recentLoading ? (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: "8px 4px" }}>
                  Loading workspaces…
                </div>
              ) : workspaceMenuEntries.length === 0 ? (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: "6px 4px" }}>
                  No saved workspaces yet.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {workspaceMenuEntries.map((ws) => {
                    const isCurrent = Boolean(workspaceRoot && pathsEqualCrossPlatform(ws.workspaceRoot, workspaceRoot));
                    return (
                      <button
                        key={ws.workspaceRoot}
                        type="button"
                        className={`ide-card-btn ${isCurrent ? "active" : ""}`}
                        disabled={switchingWs || pickingFolder || !ws.existsOnDisk}
                        aria-current={isCurrent ? "true" : undefined}
                        title={ws.existsOnDisk ? ws.workspaceRoot : `${ws.workspaceRoot} (missing on disk)`}
                        onClick={async () => {
                          if (switchingWsRef.current || pickingFolderRef.current || !ws.existsOnDisk) return;
                          setWsOpen(false);
                          if (isCurrent) {
                            restoreFocusSafe(() => workspaceTriggerRef.current);
                            return;
                          }
                          switchingWsRef.current = true;
                          setSwitchingWs(true);
                          try {
                            const switched = await openWorkspace(ws.workspaceRoot);
                            if (switched && mountedRef.current) {
                              announce(`Switched workspace to ${pathBasename(ws.workspaceRoot)}`);
                            }
                          } catch (err) {
                            if (mountedRef.current) {
                              pushToast("error", `Workspace unavailable (${pathBasename(ws.workspaceRoot)}): ${String(err)}`);
                            }
                          } finally {
                            switchingWsRef.current = false;
                            if (mountedRef.current) {
                              setSwitchingWs(false);
                              restoreFocusSafe(() => workspaceTriggerRef.current, { onlyIfDropped: true });
                            }
                          }
                        }}
                        style={{
                          padding: "6px 8px",
                          display: "flex",
                          flexDirection: "column",
                          gap: 2,
                          textAlign: "left",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, minWidth: 0 }}>
                          <span
                            style={{
                              fontSize: "var(--fs-xs)",
                              fontWeight: 600,
                              color: "var(--ink-primary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {pathBasename(ws.workspaceRoot)}
                          </span>
                          <span
                            className="mono"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: !ws.existsOnDisk
                                ? "var(--sev-high)"
                                : isCurrent
                                  ? "var(--accent-gold)"
                                  : "var(--ink-secondary)",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 3,
                              flexShrink: 0,
                            }}
                          >
                            {!ws.existsOnDisk ? (
                              "missing"
                            ) : isCurrent ? (
                              <>
                                <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                Active
                              </>
                            ) : (
                              `${ws.threadCount} chat${ws.threadCount === 1 ? "" : "s"}`
                            )}
                          </span>
                        </div>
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
                          {ws.workspaceRoot}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Center: Command Palette Search */}
      <button
        type="button"
        className="cmd-trigger titlebar-nodrag"
        aria-haspopup="dialog"
        onClick={() => setCommandPaletteOpen(true)}
        aria-label={`Open Command Palette and Quick Search (${cmdKey})`}
      >
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, overflow: "hidden" }}>
          <Search size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {t("titlebar.searchPlaceholder")}
          </span>
        </span>
        <kbd className="cmd-trigger-kbd mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", flexShrink: 0 }}>
          {cmdKey}
        </kbd>
      </button>

      {/* Right: Contextual Active Pills (ONLY when live) + IDE/Harness + Layout + Settings */}
      <div
        className="titlebar-nodrag"
        style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}
      >
        {/* Contextual Proxy Intercept Pill — only shown when intercept is armed or requests are held (ambient MITM lives in StatusBar) */}
        {(interceptQueue.length > 0 || (proxyRunning && proxyIntercepting)) && (
          <button
            type="button"
            className="pill-btn sev-high"
            onClick={() => {
              if (shellMode === "harness") {
                openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                  subtitle: "Proxy, Intercept & HTTP Replay",
                });
              } else {
                setBottomOpen(true);
                setActiveBottomTab("proxy-stream");
              }
            }}
            aria-label={
              interceptQueue.length > 0
                ? `${interceptQueue.length} held proxy requests. Click to review`
                : `HTTP Proxy intercept armed on ${livePortLabel}. Click to inspect or disarm`
            }
            title={
              interceptQueue.length > 0
                ? `${interceptQueue.length} intercepted request(s) held — click to review`
                : `Intercept Queue ARMED on ${livePortLabel} — requests pause until forwarded/dropped`
            }
          >
            <Radio size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>{proxyMitmEnabled ? `MITM ${livePortLabel}` : livePortLabel}</span>
            {interceptQueue.length > 0 ? (
              <span className="mono">{interceptQueue.length} HELD</span>
            ) : (
              <span className="mono">INTERCEPT</span>
            )}
          </button>
        )}

        {/* Contextual Dead Proxy Pool Warning — only shown when rotation active and ALL enabled proxies failed health probes */}
        {proxyPoolSnapshot.strategy !== "off" &&
          proxyPoolSnapshot.enabledCount > 0 &&
          proxyPoolSnapshot.healthyCount === 0 &&
          proxyPoolSnapshot.entries.filter((e) => e.enabled).length > 0 &&
          proxyPoolSnapshot.entries.filter((e) => e.enabled).every((e) => e.healthy === false) && (
            <button
              type="button"
              className="pill-btn sev-high"
              onClick={() => openSettingsAtSection("proxy")}
              aria-label={`Proxy pool rotation (${proxyPoolSnapshot.strategy}) has 0 healthy proxies out of ${proxyPoolSnapshot.enabledCount}. Open Proxy Settings`}
              title={`Proxy Pool (${proxyPoolSnapshot.strategy}): 0/${proxyPoolSnapshot.enabledCount} healthy — outbound proxied requests may fail`}
            >
              <span className="mono">Pool 0/{proxyPoolSnapshot.enabledCount}</span>
            </button>
          )}

        {/* Contextual 2-Step Stop Swarm Pill — always visible in both Harness & IDE whenever any swarm is active */}
        {activeSwarmCount > 0 && (
          confirmStopSwarm ? (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 3 }}>
              <button
                type="button"
                className="pill-btn danger"
                onClick={() => {
                  setConfirmStopSwarm(false);
                  stopAllActiveSwarms();
                  restoreFocusSafe(() => rightPaneToggleBtnRef.current, { onlyIfDropped: true });
                }}
                aria-label={`Confirm stopping ${activeSwarmCount} active swarm${activeSwarmCount === 1 ? "" : "s"}`}
              >
                <Square size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Confirm Stop ({activeSwarmCount})</span>
              </button>
              <button
                type="button"
                className="icon-btn"
                aria-label="Cancel stop swarm"
                title="Cancel"
                onClick={() => setConfirmStopSwarm(false)}
              >
                <X size={10} aria-hidden="true" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              className="pill-btn danger"
              onClick={() => setConfirmStopSwarm(true)}
              aria-label={`Stop ${activeSwarmCount} active swarm${activeSwarmCount === 1 ? "" : "s"}`}
              title={`Click twice to stop all active swarm lanes (${activeSwarmCount} active)`}
            >
              <Square size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>{t("agent.stopSwarm")}</span>
            </button>
          )
        )}

        {/* Contextual Tool Approval Pill — hidden completely when 0 pending */}
        {pendingApprovalCount > 0 && (
          <button
            type="button"
            className="pill-btn sev-high"
            onClick={() => {
              useWorkbenchStore.getState().focusNextAwaitingApproval();
            }}
            aria-label={`${pendingApprovalCount} tool call${pendingApprovalCount === 1 ? "" : "s"} awaiting approval. Click to review`}
            title={`${pendingApprovalCount} pending tool approval(s) — click to review`}
          >
            <ShieldAlert size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="mono">{pendingApprovalCount}</span>
          </button>
        )}

        {/* Ambient running BG process count lives in StatusBar to keep Titlebar uncluttered */}

        {/* Seamless 1-Click Dual-Mode Switcher: IDE <-> Harness */}
        <div
          className="mode-segmented-pill titlebar-nodrag"
          role="group"
          aria-label="Shell Mode Switcher (IDE Workbench or Pure Agentic Harness)"
        >
          <button
            type="button"
            className={`mode-segmented-btn ${shellMode === "ide" ? "active" : ""}`}
            aria-pressed={shellMode === "ide"}
            onClick={() => {
              if (shellMode === "ide") announce("IDE Workbench mode active");
              else setShellMode("ide");
            }}
            title={`Full IDE Workbench (${modeToggleKey})`}
          >
            <Code2 size={11} aria-hidden="true" />
            <span>{t("titlebar.modeIde")}</span>
          </button>
          <button
            type="button"
            className={`mode-segmented-btn ${shellMode === "harness" ? "active" : ""}`}
            aria-pressed={shellMode === "harness"}
            onClick={() => {
              if (shellMode === "harness") announce("Pure Agentic Harness mode active");
              else setShellMode("harness");
            }}
            title={`Pure Agentic Harness Mode (${modeToggleKey})`}
          >
            <Sparkles size={10} aria-hidden="true" color={shellMode === "harness" ? "var(--accent-gold)" : undefined} />
            <span>{t("titlebar.modeHarness")}</span>
          </button>
        </div>

        {/* Clean Pane Layout Cluster */}
        <div
          role="toolbar"
          aria-label="Workbench layout toggles"
          onKeyDown={(e) => {
            if (e.key !== "ArrowLeft" && e.key !== "ArrowRight" && e.key !== "Home" && e.key !== "End") {
              return;
            }
            const buttons = Array.from(
              e.currentTarget.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")
            );
            if (buttons.length === 0) return;
            const curIdx = buttons.indexOf(document.activeElement as HTMLButtonElement);
            let nextIdx = 0;
            if (e.key === "Home") nextIdx = 0;
            else if (e.key === "End") nextIdx = buttons.length - 1;
            else if (e.key === "ArrowRight") nextIdx = curIdx >= 0 ? (curIdx + 1) % buttons.length : 0;
            else nextIdx = curIdx >= 0 ? (curIdx - 1 + buttons.length) % buttons.length : buttons.length - 1;
            e.preventDefault();
            buttons[nextIdx]?.focus();
          }}
          className="titlebar-pane-cluster"
        >
          <button
            type="button"
            className={`icon-btn ${leftOpen ? "active" : ""}`}
            style={{ position: "relative" }}
            onClick={() => {
              const next = !leftOpen;
              setLeftOpen(next);
              announce(
                shellMode === "harness"
                  ? next ? "Workspaces rail shown" : "Workspaces rail hidden"
                  : next ? "Left sidebar shown" : "Left sidebar hidden",
                "verbose"
              );
            }}
            aria-pressed={leftOpen}
            aria-label={
              shellMode === "harness"
                ? `Toggle Workspaces Rail (${sidebarKey})${leftUnseen ? ", unread updates" : ""}`
                : `Toggle Left Sidebar (${sidebarKey})${leftUnseen ? ", unread updates" : ""}`
            }
            title={
              shellMode === "harness"
                ? `Toggle Workspaces Rail (${sidebarKey})${leftUnseen ? " · Unread updates" : ""}`
                : `Toggle Left Sidebar (${sidebarKey})${leftUnseen ? " · Unread updates" : ""}`
            }
          >
            <PanelLeft size={13} aria-hidden="true" />
            {leftUnseen && (
              <span
                className={`agent-activity-dot${leftUnseenHigh ? " high" : ""}`}
                aria-hidden="true"
                style={{ position: "absolute", top: 3, right: 3 }}
              />
            )}
          </button>

          {shellMode === "ide" && (
            <button
              type="button"
              className={`icon-btn ${bottomOpen ? "active" : ""}`}
              style={{ position: "relative" }}
              onClick={() => {
                const next = !bottomOpen;
                setBottomOpen(next);
                announce(next ? "Bottom drawer shown" : "Bottom drawer hidden", "verbose");
              }}
              aria-pressed={bottomOpen}
              aria-label={`Toggle Bottom Drawer (${bottomKey})${bottomUnseen ? ", updated by agent" : ""}`}
              title={`Toggle Bottom Drawer (${bottomKey})${bottomUnseen ? " · Updated by agent" : ""}`}
            >
              <PanelBottom size={13} aria-hidden="true" />
              {bottomUnseen && (
                <span
                  className={`agent-activity-dot${Object.values(agentActivity.drawerUnseen).some((u) => u?.tone === "high") ? " high" : ""}`}
                  aria-hidden="true"
                  style={{ position: "absolute", top: 3, right: 3 }}
                />
              )}
            </button>
          )}

          <button
            ref={rightPaneToggleBtnRef}
            type="button"
            className={`icon-btn ${rightOpen ? "active" : ""}`}
            style={{ position: "relative" }}
            onClick={() => {
              const next = !rightOpen;
              setRightOpen(next);
              announce(
                shellMode === "harness"
                  ? next ? "Inspector shown" : "Inspector hidden"
                  : next ? "Agent dock shown" : "Agent dock hidden",
                "verbose"
              );
            }}
            aria-pressed={rightOpen}
            aria-label={
              shellMode === "harness"
                ? `Toggle Inspector (${agentKey})${harnessInspectorUnseen ? ", updated by agent" : ""}`
                : `Toggle Right Agent Dock (${agentKey})`
            }
            title={
              shellMode === "harness"
                ? `Toggle Inspector (${agentKey})${harnessInspectorUnseen ? " · Updated by agent" : ""}`
                : `Toggle Right Agent Dock (${agentKey})`
            }
          >
            <PanelRight size={13} aria-hidden="true" />
            {harnessInspectorUnseen && (
              <span
                className={`agent-activity-dot${Object.values(agentActivity.harnessTabUnseen).some((u) => u?.tone === "high") ? " high" : ""}`}
                aria-hidden="true"
                style={{ position: "absolute", top: 3, right: 3 }}
              />
            )}
          </button>

          {zenMode && (
            <button
              type="button"
              className="icon-btn active"
              onClick={() => {
                toggleZenMode();
                announce("Zen focus mode exited", "verbose");
                restoreFocusSafe(() => rightPaneToggleBtnRef.current, { onlyIfDropped: true });
              }}
              aria-pressed={true}
              aria-label={`Exit Zen Focus Mode (${zenKey})`}
              title={`Exit Zen Focus Mode (${zenKey})`}
            >
              <Minimize2 size={13} aria-hidden="true" />
            </button>
          )}
        </div>

        {/* Single Unified Settings Entry (IDE + Harness) */}
        <button
          type="button"
          className={`icon-btn ${isSettingsActive ? "active" : ""}`}
          aria-pressed={isSettingsActive}
          aria-label={`Open Settings (${settingsKey})`}
          title={`Settings & Preferences (${settingsKey})`}
          onClick={() => dispatchWorkbenchMenuAction("open-settings")}
        >
          <Settings size={13} aria-hidden="true" />
        </button>
      </div>
    </header>
  );
};
