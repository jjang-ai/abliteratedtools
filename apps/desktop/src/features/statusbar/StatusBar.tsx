// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  Activity,
  AlertTriangle,
  ArrowUpCircle,
  Copy,
  Cpu,
  Download,
  GitBranch,
  Layers,
  Loader2,
  Radio,
  Save,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { getFocusedVisibleEditorTab, useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { ipc, type LiveRuntimeTelemetry } from "@/lib/ipc";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { shouldShowUpdateIndicator } from "@/lib/updatePolicy";
import { formatChordForDisplay, resolveChord } from "@/lib/keybindings";
import { getEditorLanguageLabel } from "@/lib/editorLanguages";
import { useI18n } from "@/hooks/useI18n";

export const StatusBar: React.FC = () => {
  const {
    gitSummary,
    findings,
    sastDiagnostics,
    scopeRules,
    runningThreadCount,
    standaloneRunningCount,
    nextRunningThreadId,
    probeFocusThreadId,
    firstCompactingThreadId,
    activeSwarmCount,
    compactingCount,
    pendingApprovalCount,
    activeRuntimeProbes,
    runningBgCount,
    inFlightToolJobs,
    workspaceRoot,
    proxyRunning,
    activeProxyAddr,
    proxyIntercepting,
    proxyMitmEnabled,
    proxyPoolSnapshot,
    interceptQueueCount,
    shellMode,
    harnessPeekOpen,
    cursorLine,
    cursorCol,
    openTabs,
    activeTabId,
    splitTabId,
    focusedEditorPane,
    settings,
    setActiveView,
    setActiveBottomTab,
    setBottomOpen,
    setShellMode,
    focusHarnessInspectorTab,
    toggleShellMode,
    setCommandPaletteOpen,
    saveAllDirtyTabs,
    openSpecialTab,
    openSettingsAtSection,
    updateSettings,
    appUpdateInfo,
    updateNoticeManualReveal,
    dismissUpdateNoticeReveal,
    snoozeAppUpdate,
    skipAppUpdateVersion,
    disableAutoUpdateChecks,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => {
      const swarmThreadIds = new Set<string>();
      let liveSwarms = 0;
      for (const sw of s.swarmSessions) {
        swarmThreadIds.add(sw.coordinatorThreadId);
        for (const lane of sw.lanes) swarmThreadIds.add(lane.threadId);
        if (sw.status === "running" || sw.status === "planning" || sw.status === "synthesizing") {
          liveSwarms += 1;
        }
      }
      let runningCount = 0;
      let standaloneRunning = 0;
      const standaloneRunningIds: string[] = [];
      for (const [tid, rid] of Object.entries(s.activeRunIdsByThread)) {
        if (rid) {
          runningCount += 1;
          if (!swarmThreadIds.has(tid)) {
            standaloneRunning += 1;
            standaloneRunningIds.push(tid);
          }
        }
      }
      const nextRunningTid =
        standaloneRunningIds.find((tid) => tid !== s.activeThreadId) ?? standaloneRunningIds[0] ?? null;
      // Runtime Probe pills must prefer the active thread when it is running so clicks never jump into an unrelated Swarm lane
      const allRunningIds = Object.entries(s.activeRunIdsByThread)
        .filter(([, rid]) => Boolean(rid))
        .map(([tid]) => tid);
      const probeFocusTid =
        (s.activeThreadId && s.activeRunIdsByThread[s.activeThreadId] ? s.activeThreadId : null) ??
        standaloneRunningIds[0] ??
        allRunningIds[0] ??
        null;
      const inFlightJobs =
        (s.scannerRunning ? 1 : 0) +
        (s.sastScanRunning ? 1 : 0) +
        (s.web3ScanRunning ? 1 : 0) +
        (s.auditRadarRunning ? 1 : 0) +
        (s.lyberWorkflowRunning ? 1 : 0) +
        (s.repeaterSending ? 1 : 0) +
        (s.fuzzRunning ? 1 : 0);
      const compactingIds = Object.keys(s.compactingThreads);
      const firstCompactingTid =
        compactingIds.find((tid) => tid !== s.activeThreadId) ?? compactingIds[0] ?? null;
      return {
        gitSummary: s.gitSummary,
        findings: s.findings,
        sastDiagnostics: s.sastDiagnostics,
        scopeRules: s.scopeRules,
        runningThreadCount: runningCount,
        standaloneRunningCount: standaloneRunning,
        nextRunningThreadId: nextRunningTid,
        probeFocusThreadId: probeFocusTid,
        firstCompactingThreadId: firstCompactingTid,
        activeSwarmCount: liveSwarms,
        compactingCount: compactingIds.length,
        pendingApprovalCount: s.pendingApprovalCount,
        activeRuntimeProbes: s.agentActivity.activeRuntimeProbes,
        runningBgCount: s.bgProcesses.filter((p) => p.status === "running").length,
        inFlightToolJobs: inFlightJobs,
        workspaceRoot: s.workspaceRoot,
        proxyRunning: s.proxyRunning,
        activeProxyAddr: s.activeProxyAddr,
        proxyIntercepting: s.proxyIntercepting,
        proxyMitmEnabled: s.proxyMitmEnabled,
        proxyPoolSnapshot: s.proxyPoolSnapshot,
        interceptQueueCount: s.interceptQueue.length,
        shellMode: s.shellMode,
        harnessPeekOpen: s.harnessPeekOpen,
        cursorLine: s.cursorLine,
        cursorCol: s.cursorCol,
        openTabs: s.openTabs,
        activeTabId: s.activeTabId,
        splitTabId: s.splitTabId,
        focusedEditorPane: s.focusedEditorPane,
        settings: s.settings,
        setActiveView: s.setActiveView,
        setActiveBottomTab: s.setActiveBottomTab,
        setBottomOpen: s.setBottomOpen,
        setShellMode: s.setShellMode,
        focusHarnessInspectorTab: s.focusHarnessInspectorTab,
        toggleShellMode: s.toggleShellMode,
        setCommandPaletteOpen: s.setCommandPaletteOpen,
        saveAllDirtyTabs: s.saveAllDirtyTabs,
        openSpecialTab: s.openSpecialTab,
        openSettingsAtSection: s.openSettingsAtSection,
        updateSettings: s.updateSettings,
        appUpdateInfo: s.appUpdateInfo,
        updateNoticeManualReveal: s.updateNoticeManualReveal,
        dismissUpdateNoticeReveal: s.dismissUpdateNoticeReveal,
        snoozeAppUpdate: s.snoozeAppUpdate,
        skipAppUpdateVersion: s.skipAppUpdateVersion,
        disableAutoUpdateChecks: s.disableAutoUpdateChecks,
        pushToast: s.pushToast,
        announce: s.announce,
      };
    })
  );

  const { t } = useI18n();
  const gitBranchBtnRef = useRef<HTMLButtonElement>(null);
  const zoomBtnRef = useRef<HTMLButtonElement>(null);
  const updateBtnRef = useRef<HTMLButtonElement>(null);
  const updateCloseBtnRef = useRef<HTMLButtonElement>(null);
  const updatePopoverRef = useRef<HTMLDivElement>(null);
  const liveOpsBtnRef = useRef<HTMLButtonElement>(null);
  const liveOpsPopoverRef = useRef<HTMLDivElement>(null);
  const saveAllBtnRef = useRef<HTMLButtonElement>(null);
  const mountedRef = useRef(true);
  const focusRafRef = useRef<number | null>(null);
  const [savingAll, setSavingAll] = useState(false);
  const [updatePopoverOpen, setUpdatePopoverOpen] = useState(false);
  const [liveOpsOpen, setLiveOpsOpen] = useState(false);
  const [liveTelemetry, setLiveTelemetry] = useState<LiveRuntimeTelemetry | null>(null);
  const [liveTelemetryLoading, setLiveTelemetryLoading] = useState(false);
  const [sweepingTemp, setSweepingTemp] = useState(false);
  const [statusCtx, setStatusCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const liveTelemetrySeqRef = useRef(0);

  useEffect(() => {
    liveTelemetrySeqRef.current += 1;
    setLiveTelemetry(null);
  }, [workspaceRoot]);

  const refreshLiveTelemetry = async () => {
    const seq = ++liveTelemetrySeqRef.current;
    const targetRoot = workspaceRoot || "";
    setLiveTelemetryLoading(true);
    try {
      const snap = await ipc.getLiveRuntimeTelemetry(targetRoot || undefined);
      if (
        mountedRef.current &&
        liveTelemetrySeqRef.current === seq &&
        (useWorkbenchStore.getState().workspaceRoot || "") === targetRoot
      ) {
        setLiveTelemetry(snap);
      }
    } catch {
      // Ignore transient telemetry fetch errors cleanly without unhandled promise rejections
    } finally {
      if (mountedRef.current && liveTelemetrySeqRef.current === seq) {
        setLiveTelemetryLoading(false);
      }
    }
  };

  useEffect(() => {
    if (!liveOpsOpen) return;
    void refreshLiveTelemetry();
    const timer = setInterval(() => {
      void refreshLiveTelemetry();
    }, 3000);
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (
        target &&
        !liveOpsPopoverRef.current?.contains(target) &&
        !liveOpsBtnRef.current?.contains(target)
      ) {
        setLiveOpsOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (document.querySelector('.modal-backdrop, [role="menu"], [data-dropdown-portal="true"]')) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setLiveOpsOpen(false);
        restoreFocusSafe(() => liveOpsBtnRef.current ?? gitBranchBtnRef.current);
      }
    };
    document.addEventListener("mousedown", onPointerDown, true);
    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      clearInterval(timer);
      document.removeEventListener("mousedown", onPointerDown, true);
      document.removeEventListener("keydown", onKeyDown, true);
    };
  }, [liveOpsOpen, workspaceRoot]);

  const showUpdatePill = shouldShowUpdateIndicator(
    appUpdateInfo,
    settings,
    updateNoticeManualReveal
  );

  useEffect(() => {
    if (!showUpdatePill && updatePopoverOpen) {
      setUpdatePopoverOpen(false);
      restoreFocusSafe(() => gitBranchBtnRef.current, { onlyIfDropped: true });
    }
  }, [showUpdatePill, updatePopoverOpen]);

  useEffect(() => {
    if (!updatePopoverOpen) return;
    restoreFocusSafe(() => updateCloseBtnRef.current);
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (
        target &&
        !updatePopoverRef.current?.contains(target) &&
        !updateBtnRef.current?.contains(target)
      ) {
        setUpdatePopoverOpen(false);
        dismissUpdateNoticeReveal();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (document.querySelector('.modal-backdrop, [role="menu"], [data-dropdown-portal="true"]')) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setUpdatePopoverOpen(false);
        dismissUpdateNoticeReveal();
        restoreFocusSafe(() => updateBtnRef.current ?? gitBranchBtnRef.current);
      }
    };
    document.addEventListener("mousedown", onPointerDown, true);
    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("mousedown", onPointerDown, true);
      document.removeEventListener("keydown", onKeyDown, true);
    };
  }, [updatePopoverOpen]);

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

  const activeTab = getFocusedVisibleEditorTab({ openTabs, activeTabId, splitTabId, focusedEditorPane });
  const showEditorStatus = shellMode === "ide" || harnessPeekOpen;
  const dirtyCount = openTabs.filter((t) => t.kind === "editor" && t.dirty).length;

  const openFindings = findings.filter((f) => f.status !== "patched");
  const critCount =
    openFindings.filter((f) => f.severity === "critical").length +
    sastDiagnostics.filter((d) => d.severity === "critical").length;
  const highCount =
    openFindings.filter((f) => f.severity === "high").length +
    sastDiagnostics.filter((d) => d.severity === "high").length;
  const activeFindingsSevereCount = openFindings.filter(
    (f) => f.severity === "critical" || f.severity === "high"
  ).length;
  const kb = settings.keybindingOverrides;
  const zoomInKey = formatChordForDisplay(resolveChord("zoomIn", kb));
  const zoomOutKey = formatChordForDisplay(resolveChord("zoomOut", kb));
  const zoomResetKey = formatChordForDisplay(resolveChord("zoomReset", kb));

  const openStatusContextMenu = (e: React.MouseEvent) => {
    e.preventDefault();
    const items: ContextMenuItem[] = [
      ...(gitSummary.branch
        ? [
            {
              id: "copy-branch",
              label: `Copy Git Branch (${gitSummary.branch})`,
              icon: <Copy size={12} />,
              onSelect: () => {
                void copyTextToClipboard(gitSummary.branch).then((ok) => {
                  if (mountedRef.current) {
                    pushToast(ok ? "info" : "error", ok ? `Copied branch "${gitSummary.branch}"` : "Copy failed");
                  }
                });
              },
            },
          ]
        : []),
      {
        id: "toggle-mode",
        label: shellMode === "harness" ? t("harness.ideWorkbench") : t("titlebar.modeHarness"),
        icon: <Sparkles size={12} />,
        onSelect: () => toggleShellMode(),
      },
      {
        id: "open-telemetry",
        label: "Telemetry & Security Posture Hub",
        icon: <Activity size={12} />,
        onSelect: () =>
          openSpecialTab("telemetry", "special:telemetry", "Telemetry & Posture", {
            subtitle: "Security & Agent Analytics",
          }),
      },
      ...((settings.uiZoom ?? 100) !== 100
        ? [
            {
              id: "reset-zoom",
              label: `Reset UI Zoom (${settings.uiZoom ?? 100}% → 100%)`,
              onSelect: () => {
                updateSettings({ uiZoom: 100 });
                announce("Window zoom reset to 100%", "verbose");
              },
            },
          ]
        : []),
      { id: "div-1", divider: true },
      {
        id: "open-settings",
        label: "Open Settings…",
        icon: <Settings size={12} />,
        onSelect: () => openSettingsAtSection("appearance"),
      },
    ];
    setStatusCtx({ x: e.clientX, y: e.clientY, items });
  };

  return (
    <footer
      className="statusbar"
      role="contentinfo"
      aria-label="Workbench status bar"
      onContextMenu={openStatusContextMenu}
    >
      <div className="status-group" style={{ flexShrink: 0, maxWidth: "44%" }}>
        {(gitSummary.isRepo || Boolean(gitSummary.branch)) && (
          <button
            ref={gitBranchBtnRef}
            type="button"
            className="status-item"
            onClick={() => {
              if (shellMode === "harness") {
                focusHarnessInspectorTab("changes");
              } else {
                setActiveView("git");
              }
            }}
            aria-label={`Git branch ${gitSummary.branch}${gitSummary.files.length > 0 ? `, ${gitSummary.files.length} changed file${gitSummary.files.length === 1 ? "" : "s"}` : ""}. ${shellMode === "harness" ? "Open Harness Changes Inspector" : "Open Source Control"}`}
            title={
              shellMode === "harness"
                ? `Changes & Checkpoints (branch: ${gitSummary.branch})`
                : `Source Control & Worktrees (branch: ${gitSummary.branch})`
            }
            style={{ minWidth: 0, flexShrink: 1, overflow: "hidden" }}
          >
            <GitBranch size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
            <span
              style={{
                maxWidth: "min(calc(140px * var(--ui-zoom, 1)), 16vw)",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {gitSummary.branch}
            </span>
            {gitSummary.files.length > 0 && (
              <span style={{ color: "var(--sev-medium)", flexShrink: 0 }}>*{gitSummary.files.length}</span>
            )}
          </button>
        )}

        {(() => {
          const enabledRules = scopeRules.filter((r) => r.enabled);
          const allowCount = enabledRules.filter((r) => r.mode === "allow").length;
          const denyCount = enabledRules.filter((r) => r.mode === "deny").length;
          const label =
            enabledRules.length > 0
              ? `Scope: ${enabledRules.length}`
              : settings.mandatoryScopeAttestation
                ? "Scope: Strict"
                : "Scope: Lax";
          const tip =
            enabledRules.length > 0
              ? `Active workspace RoE scope: ${allowCount} allow, ${denyCount} deny — click to manage scope rules`
              : settings.mandatoryScopeAttestation
                ? "Strict RoE attestation enabled (0 allow rules) — click to configure scope"
                : "Lax RoE scope (agent can add target scope automatically from prompts; deny rules always enforced) — click to manage scope";
          return (
            <button
              type="button"
              className="status-item"
              onClick={() => openSettingsAtSection("safety")}
              aria-label={tip}
              title={tip}
              style={{
                color:
                  enabledRules.length === 0 && settings.mandatoryScopeAttestation
                    ? "var(--sev-medium)"
                    : "var(--ink-secondary)",
              }}
            >
              <Shield size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="mono">{label}</span>
            </button>
          );
        })()}

        {settings.sandboxMode !== "none" && (
          <button
            type="button"
            className="status-item"
            onClick={() => openSettingsAtSection("safety")}
            aria-label={`Optional sandbox_exec runtime enabled (${settings.sandboxMode === "container" ? "OCI Container" : "macOS Seatbelt"}; host pty_exec remains active). Click to configure`}
            title={`Optional sandbox_exec runtime: ${settings.sandboxMode === "container" ? "OCI Container" : "macOS Seatbelt"} (host pty_exec still runs on workspace) — click to configure`}
            style={{ color: "var(--sev-ok)" }}
          >
            <span className="mono">
              {settings.sandboxMode === "container" ? "sandbox_exec: OCI" : "sandbox_exec: Seatbelt"}
            </span>
          </button>
        )}

        {(critCount > 0 || highCount > 0) && (
          <button
            type="button"
            className="status-item"
            onClick={() => {
              if (shellMode === "harness") {
                if (activeFindingsSevereCount > 0) {
                  focusHarnessInspectorTab("swarm");
                } else {
                  setShellMode("ide");
                  setBottomOpen(true);
                  setActiveBottomTab("problems");
                }
              } else {
                setBottomOpen(true);
                setActiveBottomTab("problems");
              }
            }}
            aria-label={`${critCount} critical, ${highCount} high findings and SAST diagnostics`}
            title={
              shellMode === "harness"
                ? activeFindingsSevereCount > 0
                  ? "Inspect Findings Ledger in Harness Inspector (Swarm & Findings)"
                  : "Open SAST Diagnostics in IDE Problems"
                : "Findings & SAST Diagnostics"
            }
          >
            <AlertTriangle size={12} aria-hidden="true" color={critCount > 0 ? "var(--sev-critical)" : "var(--sev-high)"} style={{ flexShrink: 0 }} />
            {critCount > 0 && <span style={{ color: "var(--sev-critical)" }}>{critCount}C</span>}
            {highCount > 0 && <span style={{ color: "var(--sev-high)" }}>{highCount}H</span>}
          </button>
        )}
      </div>

      <div className="status-group">
        {(proxyRunning || interceptQueueCount > 0) && (
          <button
            type="button"
            className="status-item"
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
              interceptQueueCount > 0
                ? `${interceptQueueCount} held proxy requests. Open Proxy & Intercept`
                : proxyIntercepting
                  ? `Local ${proxyMitmEnabled ? "MITM" : "HTTP"} proxy intercept armed on ${activeProxyAddr ?? `:${settings.proxyPort}`}`
                  : `Local ${proxyMitmEnabled ? "MITM" : "HTTP"} proxy listening on ${activeProxyAddr ?? `:${settings.proxyPort}`}`
            }
            title={`Local ${proxyMitmEnabled ? "HTTPS MITM" : "HTTP"} Proxy ${activeProxyAddr ?? `127.0.0.1:${settings.proxyPort}`}${proxyIntercepting ? " · INTERCEPT ARMED" : ""}${interceptQueueCount > 0 ? ` · ${interceptQueueCount} held` : ""}`}
            style={{
              color:
                interceptQueueCount > 0 || proxyIntercepting
                  ? "var(--sev-high)"
                  : "var(--sev-ok)",
              fontWeight: interceptQueueCount > 0 || proxyIntercepting ? 600 : 500,
            }}
          >
            <Radio size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="mono">
              {interceptQueueCount > 0
                ? `INTERCEPT ${interceptQueueCount}`
                : proxyIntercepting
                  ? "INTERCEPT ON"
                  : `${proxyMitmEnabled ? "MITM" : "PROXY"} :${activeProxyAddr ? activeProxyAddr.slice(activeProxyAddr.lastIndexOf(":") + 1) : settings.proxyPort}`}
            </span>
          </button>
        )}

        {proxyPoolSnapshot.strategy !== "off" && proxyPoolSnapshot.enabledCount > 0 && (() => {
          const enabledEntries = proxyPoolSnapshot.entries.filter((e) => e.enabled);
          const allDead =
            proxyPoolSnapshot.healthyCount === 0 &&
            enabledEntries.length > 0 &&
            enabledEntries.every((e) => e.healthy === false);
          const poolTooltip = allDead
            ? `Proxy Pool (${proxyPoolSnapshot.strategy}): 0/${proxyPoolSnapshot.enabledCount} healthy — check proxies in Settings`
            : `Proxy Pool (${proxyPoolSnapshot.strategy}): ${proxyPoolSnapshot.healthyCount || proxyPoolSnapshot.enabledCount}/${proxyPoolSnapshot.enabledCount} ready`;
          return (
            <button
              type="button"
              className="status-item"
              onClick={() => openSettingsAtSection("proxy")}
              title={poolTooltip}
              aria-label={poolTooltip}
              style={{
                color: allDead ? "var(--sev-high)" : "var(--sev-ok)",
                fontWeight: allDead ? 600 : 500,
              }}
            >
              <span className="mono">
                {allDead
                  ? `Pool 0/${proxyPoolSnapshot.enabledCount}`
                  : `Pool:${proxyPoolSnapshot.enabledCount}`}
              </span>
            </button>
          );
        })()}

        {pendingApprovalCount > 0 && (
          <button
            type="button"
            className="status-item"
            onClick={() => {
              useWorkbenchStore.getState().focusNextAwaitingApproval();
            }}
            aria-label={`${pendingApprovalCount} tool call${pendingApprovalCount === 1 ? "" : "s"} awaiting approval. Click to review`}
            title={`${pendingApprovalCount} pending tool approval(s) — click to jump to thread`}
            style={{ color: "var(--sev-high)", fontWeight: 600 }}
          >
            <ShieldAlert size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>{pendingApprovalCount} approval{pendingApprovalCount === 1 ? "" : "s"}</span>
          </button>
        )}

        {(() => {
          const probeParts: string[] = [];
          if (activeRuntimeProbes.sandbox > 0) probeParts.push(`SBX×${activeRuntimeProbes.sandbox}`);
          if (activeRuntimeProbes.browser > 0) probeParts.push(`CDP×${activeRuntimeProbes.browser}`);
          if (activeRuntimeProbes.mcp > 0) probeParts.push(`MCP×${activeRuntimeProbes.mcp}`);
          if (activeRuntimeProbes.proxyPool > 0) probeParts.push(`PX×${activeRuntimeProbes.proxyPool}`);
          if (probeParts.length === 0) return null;
          return (
            <button
              type="button"
              className="status-item mono"
              onClick={() => {
                useWorkbenchStore
                  .getState()
                  .focusAgentStage(probeFocusThreadId ? { threadId: probeFocusThreadId } : undefined);
              }}
              aria-label={`Active runtime tool probes: ${probeParts.join(", ")}. Click to view active stream`}
              title={`Active runtime tool probes: ${probeParts.join(", ")} — click to view active stream`}
              style={{ color: "var(--accent-gold)", fontWeight: 600 }}
            >
              <Loader2 size={10} className="spin" aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>{probeParts.join(" · ")}</span>
            </button>
          );
        })()}

        {compactingCount > 0 && (
          <button
            type="button"
            className="status-item"
            onClick={() => {
              useWorkbenchStore
                .getState()
                .focusAgentStage(firstCompactingThreadId ? { threadId: firstCompactingThreadId } : undefined);
            }}
            aria-label={`Compacting context on ${compactingCount} thread${compactingCount === 1 ? "" : "s"}. Click to focus`}
            title={`Compacting context on ${compactingCount} thread${compactingCount === 1 ? "" : "s"} — click to focus`}
            style={{ color: "var(--accent-gold)" }}
          >
            <Loader2 size={11} className="spin" aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Compacting…</span>
          </button>
        )}

        {activeSwarmCount > 0 && (
          <button
            type="button"
            className="status-item"
            aria-label={`${activeSwarmCount} active agent swarm${activeSwarmCount === 1 ? "" : "s"}. Click to open Swarm Hub`}
            onClick={() => {
              openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                subtitle: "Multi-Lane Harness & DAG",
              });
            }}
            title={`${activeSwarmCount} active swarm(s), ${runningThreadCount} total active turn(s)`}
            style={{ color: "var(--accent-gold)", fontWeight: 600 }}
          >
            <Layers size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>{`${t("agent.swarm")}: ${activeSwarmCount}`}</span>
          </button>
        )}

        {standaloneRunningCount > 0 && (
          <button
            type="button"
            className="status-item"
            aria-label={`${standaloneRunningCount} running agent turn${standaloneRunningCount === 1 ? "" : "s"}. Click to focus running stream`}
            onClick={() => {
              useWorkbenchStore
                .getState()
                .focusAgentStage(nextRunningThreadId ? { threadId: nextRunningThreadId } : undefined);
            }}
            title={`${standaloneRunningCount} active agent turn(s) — click to jump to running stream`}
            style={{ color: "var(--accent-gold)", fontWeight: 600 }}
          >
            <span className="streaming-dot" aria-hidden="true" style={{ width: 6, height: 6, flexShrink: 0 }} />
            <span>{t("status.running", { count: standaloneRunningCount })}</span>
          </button>
        )}

        {runningBgCount > 0 && (
          <button
            type="button"
            className="status-item"
            aria-label={`${runningBgCount} running background process${runningBgCount === 1 ? "" : "es"}. Click to inspect`}
            onClick={() => {
              if (shellMode === "harness") {
                focusHarnessInspectorTab("changes");
              } else {
                setBottomOpen(true);
                setActiveBottomTab("processes");
              }
            }}
            title={`${runningBgCount} background service(s) running`}
            style={{ color: "var(--sev-ok)" }}
          >
            <Cpu size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="mono">{runningBgCount} bg</span>
          </button>
        )}

        {dirtyCount > 0 && (
          <button
            ref={saveAllBtnRef}
            type="button"
            className="status-item"
            disabled={savingAll}
            onClick={async () => {
              if (savingAll) return;
              setSavingAll(true);
              try {
                await saveAllDirtyTabs();
              } finally {
                if (mountedRef.current) {
                  setSavingAll(false);
                  const stillDirty = useWorkbenchStore
                    .getState()
                    .openTabs.some((t) => t.kind === "editor" && t.dirty);
                  if (!stillDirty) {
                    restoreFocusSafe(
                      () => zoomBtnRef.current ?? updateBtnRef.current ?? gitBranchBtnRef.current,
                      { onlyIfDropped: true }
                    );
                  } else {
                    restoreFocusSafe(() => saveAllBtnRef.current, { onlyIfDropped: true });
                  }
                }
              }
            }}
            aria-label={`${dirtyCount} unsaved file${dirtyCount === 1 ? "" : "s"}. Click to save all`}
            title="Save All Modified Files"
            style={{ color: "var(--accent-gold)" }}
          >
            <Save size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>{savingAll ? t("status.saving") : t("status.unsaved", { count: dirtyCount })}</span>
          </button>
        )}

        {showEditorStatus && activeTab?.kind === "editor" && (
          <>
            <button
              type="button"
              className="status-item"
              aria-haspopup="dialog"
              onClick={() => setCommandPaletteOpen(true, ":")}
              aria-label={`Line ${cursorLine}, column ${cursorCol}. Click to jump to line`}
              title="Go to Line (:line or :line:col)"
            >
              Ln {cursorLine}, Col {cursorCol}
            </button>
            <button
              type="button"
              className="status-item"
              aria-haspopup="dialog"
              onClick={() => setCommandPaletteOpen(true, "lang:")}
              aria-label={`Language mode ${getEditorLanguageLabel(activeTab.language)}. Click to change syntax highlighting`}
              title={`Select Language Mode (${activeTab.language ?? "plaintext"})`}
            >
              <span
                style={{
                  maxWidth: "min(calc(120px * var(--ui-zoom, 1)), 14vw)",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                {getEditorLanguageLabel(activeTab.language)}
              </span>
            </button>
          </>
        )}

        {(settings.uiZoom ?? 100) !== 100 && (
          <button
            ref={zoomBtnRef}
            type="button"
            className="status-item"
            aria-label={`Window UI zoom ${settings.uiZoom ?? 100}%. Click to reset to 100%`}
            onClick={() => {
              updateSettings({ uiZoom: 100 });
              announce("Window zoom reset to 100%", "verbose");
              restoreFocusSafe(() => updateBtnRef.current ?? gitBranchBtnRef.current, { onlyIfDropped: true });
            }}
            title={`Window UI Zoom (${zoomInKey} / ${zoomOutKey} / ${zoomResetKey}) · Click to reset to 100%`}
            style={{ color: "var(--accent-gold)" }}
          >
            <span>{settings.uiZoom ?? 100}%</span>
          </button>
        )}

        {(() => {
          const totalLiveOps =
            runningThreadCount +
            activeSwarmCount +
            inFlightToolJobs +
            runningBgCount +
            (proxyRunning ? 1 : 0);
          return (
            <button
              ref={liveOpsBtnRef}
              type="button"
              className="status-item"
              aria-haspopup="dialog"
              aria-expanded={liveOpsOpen}
              aria-controls={liveOpsOpen ? "status-live-ops-popover" : undefined}
              onClick={() => {
                setUpdatePopoverOpen(false);
                setLiveOpsOpen((v) => !v);
              }}
              aria-label={`Live runtime operations (${totalLiveOps} active). Open Live Ops telemetry`}
              title={`Live Ops: runs, swarms, scanners, fuzz, MCP, browsers, proxy & temp artifacts (${totalLiveOps} active)`}
              style={{ color: totalLiveOps > 0 ? "var(--accent-gold)" : "var(--ink-secondary)" }}
            >
              <Activity size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="mono">{totalLiveOps > 0 ? `Ops:${totalLiveOps}` : "Ops"}</span>
            </button>
          );
        })()}

        {showUpdatePill && appUpdateInfo?.latestVersion && (
          <button
            ref={updateBtnRef}
            id="status-update-btn"
            type="button"
            className="status-item"
            aria-haspopup="dialog"
            aria-expanded={updatePopoverOpen}
            aria-controls={updatePopoverOpen ? "status-update-popover" : undefined}
            aria-label={`Update v${appUpdateInfo.latestVersion} available. Open update options`}
            title={`abliterated.tools v${appUpdateInfo.latestVersion} available (current v${appUpdateInfo.currentVersion}) — click to view, snooze, or skip`}
            onClick={() => {
              setLiveOpsOpen(false);
              setUpdatePopoverOpen((v) => !v);
            }}
            style={{ color: "var(--accent-gold)" }}
          >
            <ArrowUpCircle size={12} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="mono">v{appUpdateInfo.latestVersion}</span>
          </button>
        )}
      </div>

      {liveOpsOpen && (
        <div
          ref={liveOpsPopoverRef}
          id="status-live-ops-popover"
          role="dialog"
          aria-label="Live runtime operations telemetry"
          style={{
            position: "fixed",
            right: 10,
            bottom: "calc(22px * var(--ui-zoom, 1) + 8px)",
            zIndex: 500,
            width: "min(calc(320px * var(--ui-zoom, 1)), calc(100vw - 20px))",
            maxHeight: "calc(100vh - (22px * var(--ui-zoom, 1) + 24px))",
            overflowY: "auto",
            padding: "11px 12px",
            borderRadius: 8,
            background: "var(--bg-elevated)",
            border: "1px solid var(--border-strong)",
            boxShadow: "var(--shadow-popover)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <Activity size={13} aria-hidden="true" color="var(--accent-gold)" />
              <span style={{ fontSize: "var(--fs-xs)", fontWeight: 600, color: "var(--ink-primary)" }}>
                Live Ops &amp; Runtime Health
              </span>
            </div>
            <button
              type="button"
              className="icon-btn"
              aria-label="Close Live Ops popover"
              onClick={() => {
                setLiveOpsOpen(false);
                restoreFocusSafe(() => liveOpsBtnRef.current ?? gitBranchBtnRef.current);
              }}
            >
              <X size={11} aria-hidden="true" />
            </button>
          </div>
          {(() => {
            const stNow = useWorkbenchStore.getState();
            const tempBytes =
              (liveTelemetry?.tempCdpBytes ?? 0) + (liveTelemetry?.browserShotsBytes ?? 0);
            const fmtBytes = (b: number) =>
              b >= 1024 * 1024
                ? `${(b / (1024 * 1024)).toFixed(1)} MiB`
                : b >= 1024
                  ? `${Math.round(b / 1024)} KiB`
                  : `${b} B`;
            const rows: Array<{ label: string; value: string; hot?: boolean }> = [
              { label: "Agent Runs / Swarms", value: `${runningThreadCount} runs · ${activeSwarmCount} swarms`, hot: runningThreadCount > 0 || activeSwarmCount > 0 },
              {
                label: "Scanners & SAST / Web3",
                value: [
                  stNow.scannerRunning ? "Scanner" : null,
                  stNow.sastScanRunning ? "SAST" : null,
                  stNow.web3ScanRunning ? "Web3" : null,
                  stNow.auditRadarRunning ? "Radar" : null,
                  stNow.lyberWorkflowRunning ? "Lyber" : null,
                ]
                  .filter(Boolean)
                  .join(", ") || "Idle",
                hot: stNow.scannerRunning || stNow.sastScanRunning || stNow.web3ScanRunning || stNow.auditRadarRunning || stNow.lyberWorkflowRunning,
              },
              {
                label: "HTTP Repeater / Fuzz",
                value: stNow.fuzzRunning ? "§FUZZ§ running" : stNow.repeaterSending ? "Sending" : "Idle",
                hot: stNow.fuzzRunning || stNow.repeaterSending,
              },
              {
                label: "MITM Proxy / Intercepts",
                value: proxyRunning
                  ? `${activeProxyAddr ?? `:${settings.proxyPort}`} · ${interceptQueueCount} held`
                  : "Stopped",
                hot: proxyRunning || interceptQueueCount > 0,
              },
              {
                label: "BG Processes / PTYs",
                value: `${liveTelemetry?.runningBgCount ?? runningBgCount} bg · ${liveTelemetry?.activePtyCount ?? 0} PTY`,
                hot: (liveTelemetry?.runningBgCount ?? runningBgCount) > 0,
              },
              {
                label: "MCP Servers / Browsers",
                value: `${liveTelemetry?.mcpServerCount ?? 0} MCP · ${activeRuntimeProbes.browser} CDP active`,
                hot: (liveTelemetry?.mcpServerCount ?? 0) > 0 || activeRuntimeProbes.browser > 0,
              },
              {
                label: "Temp Artifacts (CDP + Shots)",
                value: `${fmtBytes(tempBytes)} (${liveTelemetry?.tempCdpDirCount ?? 0} dirs)`,
                hot: tempBytes > 50 * 1024 * 1024,
              },
            ];
            return (
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                {rows.map((row) => (
                  <div
                    key={row.label}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      padding: "4px 6px",
                      borderRadius: 4,
                      background: "var(--bg-canvas)",
                      fontSize: "var(--fs-2xs)",
                    }}
                  >
                    <span style={{ color: "var(--ink-secondary)" }}>{row.label}</span>
                    <span
                      className="mono"
                      style={{ color: row.hot ? "var(--accent-gold)" : "var(--ink-muted)", fontWeight: row.hot ? 600 : 400 }}
                    >
                      {row.value}
                    </span>
                  </div>
                ))}
              </div>
            );
          })()}
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap", paddingTop: 4, borderTop: "1px solid var(--border-hairline)" }}>
            <button
              type="button"
              className="pill-btn"
              disabled={liveTelemetryLoading}
              onClick={() => void refreshLiveTelemetry()}
            >
              {liveTelemetryLoading ? "Refreshing…" : "Refresh"}
            </button>
            <button
              type="button"
              className="pill-btn gold-outline"
              disabled={sweepingTemp}
              onClick={async () => {
                if (sweepingTemp) return;
                setSweepingTemp(true);
                try {
                  const res = await ipc.sweepTempArtifacts(workspaceRoot || undefined);
                  if (mountedRef.current) {
                    const kb = Math.round(res.reclaimedBytes / 1024);
                    pushToast(
                      res.removedItems > 0 ? "success" : "info",
                      res.removedItems > 0
                        ? `Swept ${res.removedItems} temp item(s), reclaimed ${kb.toLocaleString()} KiB`
                        : "No stale temp browser profiles or oversized screenshots to sweep"
                    );
                    void refreshLiveTelemetry();
                  }
                } catch (e) {
                  if (mountedRef.current) pushToast("error", `Sweep failed: ${String(e)}`);
                } finally {
                  if (mountedRef.current) setSweepingTemp(false);
                }
              }}
            >
              {sweepingTemp ? "Sweeping…" : "Sweep Temp"}
            </button>
          </div>
        </div>
      )}

      {updatePopoverOpen && showUpdatePill && appUpdateInfo?.latestVersion && (
        <div
          ref={updatePopoverRef}
          id="status-update-popover"
          role="dialog"
          aria-label={`Update v${appUpdateInfo.latestVersion} available`}
          style={{
            position: "fixed",
            right: 10,
            bottom: "calc(22px * var(--ui-zoom, 1) + 8px)",
            zIndex: 500,
            width: "min(calc(324px * var(--ui-zoom, 1)), calc(100vw - 20px))",
            maxHeight: "calc(100vh - (22px * var(--ui-zoom, 1) + 24px))",
            overflowY: "auto",
            padding: "11px 12px",
            borderRadius: 8,
            background: "var(--bg-elevated)",
            border: "1px solid var(--border-strong)",
            boxShadow: "var(--shadow-popover)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap", flex: 1 }}>
              <ArrowUpCircle size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              <span style={{ fontSize: "var(--fs-xs)", fontWeight: 600, color: "var(--ink-primary)" }}>
                Update Available
              </span>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--accent-gold)" }}>
                v{appUpdateInfo.currentVersion} &rarr; v{appUpdateInfo.latestVersion}
              </span>
            </div>
            <button
              ref={updateCloseBtnRef}
              type="button"
              className="icon-btn"
              aria-label="Close update notice"
              onClick={() => {
                setUpdatePopoverOpen(false);
                dismissUpdateNoticeReveal();
                restoreFocusSafe(() => updateBtnRef.current ?? gitBranchBtnRef.current);
              }}
              style={{
                flexShrink: 0,
                width: "calc(20px * var(--ui-zoom, 1))",
                height: "calc(20px * var(--ui-zoom, 1))",
              }}
            >
              <X size={11} aria-hidden="true" />
            </button>
          </div>

          {appUpdateInfo.publishedAt && (
            <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
              Released {appUpdateInfo.publishedAt.slice(0, 10)}
            </div>
          )}

          {appUpdateInfo.releaseNotes && (
            <div
              role="region"
              tabIndex={0}
              aria-label="Release notes"
              className="selectable"
              style={{
                fontSize: "var(--fs-xs)",
                color: "var(--ink-secondary)",
                lineHeight: 1.45,
                whiteSpace: "pre-wrap",
                overflowWrap: "anywhere",
                maxHeight: "calc(112px * var(--ui-zoom, 1))",
                overflowY: "auto",
                padding: "6px 8px",
                borderRadius: 5,
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-hairline)",
              }}
            >
              {appUpdateInfo.releaseNotes}
            </div>
          )}

          {appUpdateInfo.sha256 && (
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
              <span
                className="mono"
                title={`SHA-256: ${appUpdateInfo.sha256}`}
                style={{
                  fontSize: "var(--fs-2xs)",
                  color: "var(--ink-muted)",
                  minWidth: 0,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                SHA-256: {appUpdateInfo.sha256.slice(0, 16)}…
              </span>
              <button
                type="button"
                className="code-action-btn"
                aria-label="Copy release SHA-256 checksum"
                onClick={() => {
                  void copyTextToClipboard(appUpdateInfo.sha256!).then((ok) => {
                    if (!mountedRef.current) return;
                    const msg = ok ? "Copied SHA-256 checksum" : "Failed copying checksum";
                    pushToast(ok ? "info" : "error", msg);
                    announce(msg, "verbose");
                  });
                }}
              >
                <Copy size={9} aria-hidden="true" />
                Copy
              </button>
            </div>
          )}

          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <button
              type="button"
              className="pill-btn gold"
              onClick={() => {
                const targetUrl =
                  appUpdateInfo.downloadUrl ||
                  appUpdateInfo.releaseUrl ||
                  "https://abliterated.tools/#platforms";
                setUpdatePopoverOpen(false);
                dismissUpdateNoticeReveal();
                restoreFocusSafe(() => updateBtnRef.current ?? gitBranchBtnRef.current);
                ipc.openExternalUrl(targetUrl).catch((err) => {
                  if (mountedRef.current) {
                    pushToast("error", `Could not open download link: ${String(err)}`);
                  }
                });
              }}
            >
              <Download size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Download v{appUpdateInfo.latestVersion}</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              onClick={() => {
                snoozeAppUpdate();
                setUpdatePopoverOpen(false);
                restoreFocusSafe(() => gitBranchBtnRef.current);
              }}
            >
              <span className="pill-btn-label">Later (7d)</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              onClick={() => {
                skipAppUpdateVersion(appUpdateInfo.latestVersion!);
                setUpdatePopoverOpen(false);
                restoreFocusSafe(() => gitBranchBtnRef.current);
              }}
            >
              <span className="pill-btn-label">Skip v{appUpdateInfo.latestVersion}</span>
            </button>
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap", borderTop: "1px solid var(--border-hairline)", paddingTop: 6 }}>
            <button
              type="button"
              className="code-action-btn"
              onClick={() => {
                disableAutoUpdateChecks();
                setUpdatePopoverOpen(false);
                restoreFocusSafe(() => gitBranchBtnRef.current);
              }}
            >
              Turn off auto-checks
            </button>
            <button
              type="button"
              className="code-action-btn"
              onClick={() => {
                setUpdatePopoverOpen(false);
                dismissUpdateNoticeReveal();
                openSettingsAtSection("about");
                restoreFocusSafe(
                  () => document.getElementById("settings-tab-system") ?? updateBtnRef.current ?? gitBranchBtnRef.current,
                  { onlyIfDropped: true }
                );
              }}
            >
              Update settings
            </button>
          </div>
        </div>
      )}
      <ContextMenu
        open={Boolean(statusCtx)}
        x={statusCtx?.x ?? 0}
        y={statusCtx?.y ?? 0}
        items={statusCtx?.items ?? []}
        onClose={() => setStatusCtx(null)}
        ariaLabel="Status bar actions"
      />
    </footer>
  );
};
