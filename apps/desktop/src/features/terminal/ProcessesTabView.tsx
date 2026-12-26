// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useCallback, useEffect, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  AtSign,
  Copy,
  ExternalLink,
  Globe,
  Play,
  RefreshCw,
  RotateCcw,
  Send,
  Square,
  Trash2,
  Zap,
} from "lucide-react";
import type { BgProcessInfo, BgProcessLogPayload } from "@abliterated/contracts";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { extractUniqueOutputFileLinks } from "@/lib/terminalFileLinks";
import { ipc } from "@/lib/ipc";
import { isImeComposing } from "@/lib/ime";
import {
  pathBasename,
  pathsEqualCrossPlatform,
  resolvePathWithinWorkspaceOrMounts,
} from "@/lib/pathUtils";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";

function isProcessInWorkspace(
  procCwd: string,
  workspaceRoot: string,
  canonicalWorkspaceRoot?: string | null,
  mountedFolders?: readonly { path: string }[] | null
): boolean {
  if (!workspaceRoot || !procCwd) return true;
  if (pathsEqualCrossPlatform(procCwd, workspaceRoot)) return true;
  if (canonicalWorkspaceRoot && pathsEqualCrossPlatform(procCwd, canonicalWorkspaceRoot)) return true;
  return (
    resolvePathWithinWorkspaceOrMounts(
      workspaceRoot,
      canonicalWorkspaceRoot,
      mountedFolders,
      procCwd
    ) !== null
  );
}

function formatUptime(ms: number): string {
  const sec = Math.max(0, Math.floor(ms / 1000));
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return `${m}m ${s}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export const ProcessesTabView: React.FC = () => {
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    shellMode,
    bottomOpen,
    activeBottomTab,
    bgProcesses,
    bgLogRefreshNonce,
    selectedBgProcessId,
    setSelectedBgProcessId,
    refreshBgProcesses,
    startBgProcess,
    stopBgProcess,
    pruneExitedBgProcesses,
    attachContextChip,
    focusAgentStage,
    setRepeaterDraft,
    openSpecialTab,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      shellMode: s.shellMode,
      bottomOpen: s.bottomOpen,
      activeBottomTab: s.activeBottomTab,
      bgProcesses: s.bgProcesses,
      bgLogRefreshNonce: s.bgLogRefreshNonce,
      selectedBgProcessId: s.selectedBgProcessId,
      setSelectedBgProcessId: s.setSelectedBgProcessId,
      refreshBgProcesses: s.refreshBgProcesses,
      startBgProcess: s.startBgProcess,
      stopBgProcess: s.stopBgProcess,
      pruneExitedBgProcesses: s.pruneExitedBgProcesses,
      attachContextChip: s.attachContextChip,
      focusAgentStage: s.focusAgentStage,
      setRepeaterDraft: s.setRepeaterDraft,
      openSpecialTab: s.openSpecialTab,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const [cmdInput, setCmdInput] = useState("");
  const [labelInput, setLabelInput] = useState("");
  const [selectedCwd, setSelectedCwd] = useState("");
  const [allWorkspaces, setAllWorkspaces] = useState(false);
  const [globalBgList, setGlobalBgList] = useState<BgProcessInfo[] | null>(null);
  const [logFilter, setLogFilter] = useState("");
  const [stdinInput, setStdinInput] = useState("");
  const [autoFollow, setAutoFollow] = useState(true);
  const [logPayload, setLogPayload] = useState<BgProcessLogPayload | null>(null);
  const [logError, setLogError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [restartingId, setRestartingId] = useState<string | null>(null);
  const [ctxMenu, setCtxMenu] = useState<{
    x: number;
    y: number;
    proc: BgProcessInfo;
  } | null>(null);

  const logPreRef = useRef<HTMLPreElement>(null);
  const cmdInputRef = useRef<HTMLInputElement>(null);
  const stdinInputRef = useRef<HTMLInputElement>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    void refreshBgProcesses();
    return () => {
      mountedRef.current = false;
    };
  }, [refreshBgProcesses]);

  useEffect(() => {
    if (!selectedCwd) return;
    const stillValid = mountedFolders.some((m) => m.path === selectedCwd);
    if (!stillValid) {
      setSelectedCwd("");
    }
  }, [workspaceRoot, mountedFolders, selectedCwd]);

  useEffect(() => {
    if (!allWorkspaces) {
      setGlobalBgList(null);
      return;
    }
    let cancelled = false;
    const fetchAll = () => {
      ipc
        .listBgProcesses(workspaceRoot || undefined, true)
        .then((list) => {
          if (!cancelled) setGlobalBgList(list);
        })
        .catch(() => {});
    };
    fetchAll();
    const timer = setInterval(fetchAll, 2000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [allWorkspaces, workspaceRoot, bgProcesses, bgLogRefreshNonce]);

  const displayedProcesses = allWorkspaces && globalBgList ? globalBgList : bgProcesses;

  const selectedProc =
    displayedProcesses.find((p) => p.id === selectedBgProcessId) ?? displayedProcesses[0] ?? null;
  const selectedId = selectedProc?.id ?? null;
  const selectedStatus = selectedProc?.status ?? null;
  const isVisiblePane =
    shellMode === "ide" && bottomOpen && activeBottomTab === "processes";

  const fetchSeqRef = useRef(0);

  const fetchLogs = useCallback(async () => {
    const seq = ++fetchSeqRef.current;
    if (!selectedId) {
      setLogPayload(null);
      return;
    }
    try {
      const payload = await ipc.readBgProcessLogs(
        selectedId,
        400,
        logFilter.trim() || undefined
      );
      if (!mountedRef.current || fetchSeqRef.current !== seq) return;
      setLogPayload(payload);
      setLogError(null);
    } catch (err) {
      if (mountedRef.current && fetchSeqRef.current === seq) {
        setLogError(String(err));
      }
    }
  }, [selectedId, logFilter]);

  useEffect(() => {
    if (!isVisiblePane) return;
    if (typeof document === "undefined" || document.visibilityState !== "hidden") {
      void fetchLogs();
    }
    if (selectedStatus !== "running") return;

    let interval: ReturnType<typeof setInterval> | null = setInterval(() => {
      if (typeof document === "undefined" || document.visibilityState !== "hidden") {
        void fetchLogs();
      }
    }, 1500);
    const onVis = () => {
      if (document.visibilityState === "visible") {
        void fetchLogs();
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVis);
    }
    return () => {
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVis);
      }
      if (interval) {
        clearInterval(interval);
        interval = null;
      }
    };
  }, [fetchLogs, isVisiblePane, selectedStatus, bgLogRefreshNonce]);

  const lastLogScrollTopRef = useRef(0);

  useEffect(() => {
    if (!autoFollow || !logPreRef.current) return;
    logPreRef.current.scrollTop = logPreRef.current.scrollHeight;
    lastLogScrollTopRef.current = logPreRef.current.scrollTop;
  }, [logPayload?.output, autoFollow]);

  const handleStart = async () => {
    const trimmed = cmdInput.trim();
    if (!trimmed || starting) return;
    setStarting(true);
    try {
      const created = await startBgProcess(trimmed, {
        label: labelInput.trim() || undefined,
        cwd: selectedCwd || undefined,
      });
      if (created && mountedRef.current) {
        setCmdInput("");
        setLabelInput("");
        requestAnimationFrame(() => cmdInputRef.current?.focus());
      }
    } finally {
      if (mountedRef.current) setStarting(false);
    }
  };

  const attachProcToAgent = useCallback(
    async (proc: BgProcessInfo) => {
      const startRoot = workspaceRoot;
      let logs = "";
      try {
        const res = await ipc.readBgProcessLogs(proc.id, 120);
        logs = res.output;
      } catch {
        logs = "";
      }
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) {
        return;
      }
      focusAgentStage();
      attachContextChip({
        id: `proc:${proc.id}`,
        kind: "process",
        label: `@proc:${proc.label}`,
        detail: `${proc.status} · pid=${proc.pid ?? "?"}${proc.detectedPorts.length ? ` · :${proc.detectedPorts.join(",")}` : ""}`,
        payload: `Background Process ${proc.id} (${proc.label})\nCommand: ${proc.command}\nStatus: ${proc.status} (exit=${proc.exitCode ?? "n/a"}, pid=${proc.pid ?? "n/a"})\nPorts: ${proc.detectedPorts.join(", ") || "none"}\nRecent Output:\n${logs.slice(-4000)}`,
      });
      pushToast("info", `Attached @proc:${proc.label} logs to Agent composer`);
      announce(`Attached background process ${proc.label} to Agent`);
    },
    [workspaceRoot, attachContextChip, focusAgentStage, pushToast, announce]
  );

  const openPortInRepeater = useCallback(
    (port: number) => {
      const url = `http://127.0.0.1:${port}/`;
      setRepeaterDraft({ method: "GET", url });
      openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
        subtitle: `127.0.0.1:${port}`,
      });
      pushToast("info", `Loaded ${url} into HTTP Repeater`);
    },
    [setRepeaterDraft, openSpecialTab, pushToast]
  );

  const handleRestart = useCallback(
    async (proc: BgProcessInfo) => {
      if (restartingId === proc.id) return;
      if (!isProcessInWorkspace(proc.cwd, workspaceRoot, canonicalWorkspaceRoot, mountedFolders)) {
        pushToast(
          "info",
          `Cannot restart external-workspace process (${pathBasename(proc.cwd) || proc.cwd}) — switch to that workspace first.`
        );
        return;
      }
      setRestartingId(proc.id);
      try {
        if (proc.status === "running") {
          await stopBgProcess(proc.id, false);
        }
        await startBgProcess(proc.command, { label: proc.label, cwd: proc.cwd });
      } finally {
        if (mountedRef.current) {
          setRestartingId((cur) => (cur === proc.id ? null : cur));
        }
      }
    },
    [restartingId, workspaceRoot, canonicalWorkspaceRoot, mountedFolders, stopBgProcess, startBgProcess, pushToast]
  );

  const handleSendStdin = async () => {
    if (!selectedProc || selectedProc.status !== "running" || !stdinInput) return;
    try {
      await ipc.writeBgProcessStdin(selectedProc.id, `${stdinInput}\n`);
      setStdinInput("");
      void fetchLogs();
      requestAnimationFrame(() => stdinInputRef.current?.focus());
    } catch (e) {
      pushToast("error", `Failed sending stdin: ${String(e)}`);
    }
  };

  const buildProcContextMenu = (proc: BgProcessInfo): ContextMenuItem[] => [
    {
      id: "attach-agent",
      label: "Attach Process Logs to Agent (@proc)",
      icon: <AtSign size={12} />,
      onSelect: () => void attachProcToAgent(proc),
    },
    ...(proc.detectedPorts.map((port) => ({
      id: `port-${port}`,
      label: `Open http://127.0.0.1:${port} in HTTP Repeater`,
      icon: <Globe size={12} />,
      onSelect: () => openPortInRepeater(port),
    })) as ContextMenuItem[]),
    { id: "div-1", divider: true },
    {
      id: "restart",
      label: proc.status === "running" ? "Restart Background Process" : "Re-Run Command",
      icon: <RotateCcw size={12} />,
      disabled:
        !isProcessInWorkspace(proc.cwd, workspaceRoot, canonicalWorkspaceRoot, mountedFolders) ||
        restartingId === proc.id,
      onSelect: () => void handleRestart(proc),
    },
    {
      id: "stop",
      label: "Stop Process (SIGTERM)",
      icon: <Square size={12} />,
      disabled: proc.status !== "running",
      onSelect: () => void stopBgProcess(proc.id, false),
    },
    {
      id: "kill",
      label: "Force Kill Process Group (SIGKILL)",
      icon: <Zap size={12} />,
      danger: true,
      disabled: proc.status !== "running",
      onSelect: () => void stopBgProcess(proc.id, true),
    },
    { id: "div-2", divider: true },
    {
      id: "copy-cmd",
      label: "Copy Command",
      icon: <Copy size={12} />,
      onSelect: () => {
        void copyTextToClipboard(proc.command).then((ok) => {
          if (mountedRef.current) {
            pushToast(ok ? "info" : "error", ok ? "Copied process command" : "Failed copying command");
          }
        });
      },
    },
    {
      id: "copy-id",
      label: `Copy Process ID & PID (${proc.id}${proc.pid ? ` / ${proc.pid}` : ""})`,
      icon: <Copy size={12} />,
      onSelect: () => {
        void copyTextToClipboard(`${proc.id}${proc.pid ? ` (pid ${proc.pid})` : ""}`).then((ok) => {
          if (mountedRef.current) {
            pushToast(ok ? "info" : "error", ok ? "Copied process ID" : "Failed copying process ID");
          }
        });
      },
    },
    {
      id: "prune",
      label: "Prune All Exited Processes",
      icon: <Trash2 size={12} />,
      disabled: !displayedProcesses.some((p) => p.status === "exited"),
      onSelect: () => void pruneExitedBgProcesses(),
    },
  ];

  const runningCount = displayedProcesses.filter((p) => p.status === "running").length;
  const exitedCount = displayedProcesses.length - runningCount;

  return (
    <div
      id="drawer-panel-processes"
      role="tabpanel"
      aria-labelledby="drawer-tab-processes"
      style={{
        flex: 1,
        minHeight: 0,
        display: "flex",
        flexDirection: "column",
        overflow: "hidden",
        background: "var(--bg-canvas)",
      }}
    >
      {/* Launch & Quick Controls Bar */}
      <div
        style={{
          padding: "5px 8px",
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
          ref={cmdInputRef}
          type="text"
          className="field-input mono"
          aria-label="Background process command"
          placeholder="Run background command (e.g. anvil --port 8545, npm run dev)…"
          value={cmdInput}
          onChange={(e) => setCmdInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !isImeComposing(e)) {
              e.preventDefault();
              void handleStart();
            }
          }}
          style={{ flex: "1 1 min(calc(220px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}
        />
        <input
          type="text"
          className="field-input"
          aria-label="Optional process label"
          placeholder="Label (opt)…"
          value={labelInput}
          onChange={(e) => setLabelInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !isImeComposing(e)) {
              e.preventDefault();
              void handleStart();
            }
          }}
          style={{ width: "calc(104px * var(--ui-zoom, 1))", maxWidth: "100%", flexShrink: 0 }}
        />
        {mountedFolders.length > 0 && (
          <select
            className="field-input mono"
            aria-label="Working directory for background process"
            value={selectedCwd}
            onChange={(e) => setSelectedCwd(e.target.value)}
            style={{ width: "calc(120px * var(--ui-zoom, 1))", maxWidth: "100%", flexShrink: 0, fontSize: "var(--fs-2xs)" }}
          >
            <option value="">Workspace Root</option>
            {mountedFolders.map((m) => (
              <option key={m.path} value={m.path}>
                Mount: {pathBasename(m.path) || m.path}
              </option>
            ))}
          </select>
        )}
        <button
          type="button"
          className={`code-action-btn ${allWorkspaces ? "gold" : ""}`}
          aria-pressed={allWorkspaces}
          title="Show background processes across all workspaces"
          onClick={() => setAllWorkspaces((v) => !v)}
          style={{ flexShrink: 0 }}
        >
          All Workspaces
        </button>
        <button
          type="button"
          className="pill-btn gold"
          disabled={!workspaceRoot || !cmdInput.trim() || starting}
          onClick={() => void handleStart()}
          style={{ flexShrink: 0 }}
        >
          <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
          <span>{starting ? "Starting…" : "Start process"}</span>
        </button>
        <button
          type="button"
          className="icon-btn"
          onClick={() => {
            void refreshBgProcesses();
            void fetchLogs();
          }}
          aria-label="Refresh process states and logs"
          title="Refresh process states & logs"
          style={{ flexShrink: 0 }}
        >
          <RefreshCw size={12} aria-hidden="true" />
        </button>
        {exitedCount > 0 && (
          <button
            type="button"
            className="pill-btn"
            onClick={() => {
              void pruneExitedBgProcesses().then(() => {
                requestAnimationFrame(() => cmdInputRef.current?.focus());
              });
            }}
            title="Clear exited processes from list"
            style={{ flexShrink: 0 }}
          >
            <Trash2 size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Clear Exited ({exitedCount})</span>
          </button>
        )}
      </div>

      {/* Split List + Live Log Viewer */}
      <div
        style={{
          flex: 1,
          minHeight: 0,
          display: "grid",
          gridTemplateColumns:
            displayedProcesses.length > 0
              ? "minmax(min(calc(200px * var(--ui-zoom, 1)), 45%), 36%) 1fr"
              : "1fr",
          overflow: "hidden",
        }}
      >
        {displayedProcesses.length === 0 ? (
          <div
            style={{
              padding: 18,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              gap: 6,
              color: "var(--ink-muted)",
              textAlign: "center",
            }}
          >
            <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-secondary)", fontWeight: 600 }}>
              No background processes running
            </div>
            <div style={{ fontSize: "var(--fs-xs)", maxWidth: 480 }}>
              Start a local dev server, listener, or watcher above, or let the agent launch and monitor services for you.
            </div>
          </div>
        ) : (
          <>
            {/* Left Process Roster */}
            <div
              role="list"
              aria-label="Managed background processes"
              tabIndex={0}
              style={{
                borderRight: "1px solid var(--border-hairline)",
                overflowY: "auto",
                padding: 6,
                display: "flex",
                flexDirection: "column",
                gap: 4,
              }}
            >
              {displayedProcesses.map((proc) => {
                const selected = selectedProc?.id === proc.id;
                const isRunning = proc.status === "running";
                const inCurrentWorkspace = isProcessInWorkspace(
                  proc.cwd,
                  workspaceRoot,
                  canonicalWorkspaceRoot,
                  mountedFolders
                );
                return (
                  <div
                    key={proc.id}
                    role="listitem"
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      setSelectedBgProcessId(proc.id);
                      setCtxMenu({ x: e.clientX, y: e.clientY, proc });
                    }}
                    style={{
                      padding: "6px 8px",
                      borderRadius: 4,
                      flexShrink: 0,
                      background: selected ? "var(--accent-gold-wash)" : "var(--bg-surface)",
                      border: selected
                        ? "1px solid var(--accent-gold-edge)"
                        : "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 4,
                    }}
                  >
                    <button
                      type="button"
                      aria-current={selected ? "true" : undefined}
                      onClick={() => setSelectedBgProcessId(proc.id)}
                      style={{
                        background: "transparent",
                        border: "none",
                        padding: 0,
                        margin: 0,
                        textAlign: "left",
                        cursor: "pointer",
                        display: "flex",
                        flexDirection: "column",
                        gap: 3,
                        width: "100%",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, width: "100%" }}>
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                          <span
                            className={`status-dot ${isRunning ? "ok" : proc.exitCode === 0 ? "muted" : "err"}`}
                            title={isRunning ? "Running" : `Exited (${proc.exitCode ?? "?"})`}
                            aria-hidden="true"
                          />
                          <span
                            style={{
                              fontSize: "var(--fs-xs)",
                              fontWeight: 600,
                              color: "var(--ink-primary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                            title={proc.label}
                          >
                            {proc.label}
                          </span>
                          {!isRunning && (
                            <span className="meta-chip" style={{ flexShrink: 0 }}>
                              {proc.exitCode === null ? "signal" : `exit ${proc.exitCode}`}
                            </span>
                          )}
                          {!inCurrentWorkspace && (
                            <span
                              className="meta-chip"
                              title={`Started in external workspace: ${proc.cwd}`}
                            >
                              External: {pathBasename(proc.cwd) || "other"}
                            </span>
                          )}
                        </div>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                          <span>{proc.startedBy === "agent" ? "Agent" : "User"}</span>
                          <span className="mono">{formatUptime(proc.uptimeMs)}</span>
                        </span>
                      </div>

                      <div
                        className="mono"
                        title={proc.command}
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-secondary)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                          width: "100%",
                        }}
                      >
                        {proc.command}
                      </div>
                    </button>

                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4, flexWrap: "wrap" }}>
                      <div className="mono" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        <span>{proc.id}</span>
                        {proc.pid && <span>PID {proc.pid}</span>}
                        {proc.detectedPorts.map((port) => (
                          <span key={port} style={{ display: "inline-flex", alignItems: "center", gap: 2 }}>
                            <button
                              type="button"
                              className="code-action-btn gold"
                              title={`Open http://127.0.0.1:${port}/ in HTTP Repeater`}
                              onClick={() => openPortInRepeater(port)}
                            >
                              :{port}
                            </button>
                            <button
                              type="button"
                              className="code-action-btn"
                              aria-label={`Open http://127.0.0.1:${port}/ in external browser`}
                              title={`Open http://127.0.0.1:${port}/ in browser`}
                              onClick={() => {
                                void ipc.openUserConfirmedUrl(`http://127.0.0.1:${port}/`).catch((e) => {
                                  pushToast("error", `Failed opening browser: ${String(e)}`);
                                });
                              }}
                            >
                              <ExternalLink size={9} aria-hidden="true" />
                            </button>
                          </span>
                        ))}
                      </div>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 3 }}>
                        <button
                          type="button"
                          className="code-action-btn"
                          title="Attach recent process output to Agent (@proc)"
                          onClick={() => void attachProcToAgent(proc)}
                        >
                          @Agent
                        </button>
                        {isRunning ? (
                          <button
                            type="button"
                            className="code-action-btn danger"
                            title="Stop background process (SIGTERM)"
                            onClick={() => {
                              void stopBgProcess(proc.id, false).then(() => {
                                requestAnimationFrame(() => logPreRef.current?.focus());
                              });
                            }}
                          >
                            Stop
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="code-action-btn"
                            disabled={!inCurrentWorkspace || restartingId === proc.id}
                            title={
                              !inCurrentWorkspace
                                ? `Switch to ${pathBasename(proc.cwd) || proc.cwd} to restart this external-workspace process`
                                : restartingId === proc.id
                                  ? "Restarting background command…"
                                  : "Re-run background command"
                            }
                            onClick={() => void handleRestart(proc)}
                          >
                            {restartingId === proc.id ? "Starting…" : "Restart"}
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Right Live Log & Stdin Pane */}
            <div style={{ display: "flex", flexDirection: "column", minWidth: 0, minHeight: 0, overflow: "hidden", position: "relative" }}>
              {selectedProc && (
                <>
                  <div
                    style={{
                      padding: "4px 8px",
                      borderBottom: "1px solid var(--border-hairline)",
                      background: "var(--bg-surface)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      flexWrap: "wrap",
                      flexShrink: 0,
                    }}
                  >
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                      <span>{selectedProc.label}</span>
                      <span className="mono" style={{ color: "var(--ink-muted)" }}>{selectedProc.id}</span>
                      <span className="mono" style={{ color: "var(--ink-muted)" }}>{((logPayload?.totalBytes ?? selectedProc.logBytes) / 1024).toFixed(1)} KiB</span>
                    </div>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                      <input
                        type="text"
                        className="field-input"
                        aria-label="Filter process logs"
                        placeholder="Filter logs…"
                        value={logFilter}
                        onChange={(e) => setLogFilter(e.target.value)}
                        style={{ width: "calc(132px * var(--ui-zoom, 1))", height: "calc(22px * var(--ui-zoom, 1))" }}
                      />
                      <button
                        type="button"
                        className={`code-action-btn ${autoFollow ? "gold" : ""}`}
                        aria-pressed={autoFollow}
                        onClick={() => setAutoFollow((v) => !v)}
                      >
                        Follow
                      </button>
                      <button
                        type="button"
                        className="code-action-btn"
                        onClick={() => {
                          void copyTextToClipboard(logPayload?.output ?? "").then((ok) => {
                            if (mountedRef.current) {
                              pushToast(ok ? "info" : "error", ok ? "Copied process logs" : "Failed copying logs");
                            }
                          });
                        }}
                      >
                        Copy
                      </button>
                      <button
                        type="button"
                        className="code-action-btn"
                        onClick={() => void attachProcToAgent(selectedProc)}
                      >
                        → Agent
                      </button>
                    </div>
                  </div>

                  {logError && (
                    <div
                      role="alert"
                      style={{
                        padding: "5px 10px",
                        fontSize: "var(--fs-xs)",
                        color: "var(--sev-high)",
                        background: "color-mix(in srgb, var(--sev-high) 12%, var(--bg-elevated))",
                        borderBottom: "1px solid var(--border-hairline)",
                        flexShrink: 0,
                        overflowWrap: "anywhere",
                      }}
                    >
                      Log read failed: {logError}
                    </div>
                  )}

                  {logPayload?.output && workspaceRoot && (() => {
                    const links = extractUniqueOutputFileLinks(logPayload.output, workspaceRoot, {
                      maxLinks: 8,
                      direction: "bottom-up",
                      canonicalWorkspaceRoot,
                      mountedFolders,
                    });
                    if (links.length === 0) return null;
                    return (
                      <div
                        style={{
                          padding: "3px 8px",
                          borderBottom: "1px solid var(--border-hairline)",
                          background: "var(--bg-void)",
                          display: "flex",
                          alignItems: "center",
                          gap: 4,
                          flexWrap: "wrap",
                          fontSize: "var(--fs-2xs)",
                          flexShrink: 0,
                        }}
                      >
                        <span className="eyebrow">Files:</span>
                        {links.map((lnk) => (
                          <button
                            key={`${lnk.confinedPath}:${lnk.line}`}
                            type="button"
                            className="code-action-btn mono"
                            title={`Open ${lnk.displayLabel}`}
                            onClick={() =>
                              void useWorkbenchStore.getState().openFileAtLine(lnk.confinedPath, lnk.line, lnk.column)
                            }
                          >
                            {lnk.displayLabel}
                          </button>
                        ))}
                      </div>
                    );
                  })()}

                  <pre
                    ref={logPreRef}
                    role="region"
                    tabIndex={0}
                    aria-label={`Live output for ${selectedProc.label}`}
                    className="mono selectable"
                    onWheel={(e) => {
                      if (e.deltaY < 0 && autoFollow) {
                        setAutoFollow(false);
                      }
                    }}
                    onScroll={() => {
                      const el = logPreRef.current;
                      if (!el) return;
                      const prevTop = lastLogScrollTopRef.current;
                      lastLogScrollTopRef.current = el.scrollTop;
                      if (el.scrollTop < prevTop - 2 && autoFollow) {
                        setAutoFollow(false);
                        return;
                      }
                      const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
                      if (dist < 24 && !autoFollow) {
                        setAutoFollow(true);
                      }
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      setCtxMenu({ x: e.clientX, y: e.clientY, proc: selectedProc });
                    }}
                    style={{
                      flex: 1,
                      minHeight: 0,
                      margin: 0,
                      padding: "8px 10px",
                      overflowY: "auto",
                      fontSize: "var(--fs-xs)",
                      lineHeight: 1.45,
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-word",
                      color: "var(--ink-primary)",
                    }}
                  >
                    {logPayload?.output
                      ? logPayload.output
                      : selectedProc.status === "running"
                        ? "(Waiting for stdout/stderr output…)"
                        : "(Process exited with no output)"}
                  </pre>

                  {!autoFollow && (
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={() => {
                        setAutoFollow(true);
                        if (logPreRef.current) {
                          logPreRef.current.scrollTop = logPreRef.current.scrollHeight;
                          lastLogScrollTopRef.current = logPreRef.current.scrollTop;
                        }
                      }}
                      style={{
                        position: "absolute",
                        right: 14,
                        bottom: selectedProc.status === "running" ? 42 : 12,
                        zIndex: 10,
                        boxShadow: "var(--shadow-popover)",
                      }}
                    >
                      <span>Scroll to latest</span>
                    </button>
                  )}

                  {selectedProc.status === "running" && (
                    <div
                      style={{
                        padding: "4px 8px",
                        borderTop: "1px solid var(--border-hairline)",
                        background: "var(--bg-surface)",
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        flexShrink: 0,
                      }}
                    >
                      <input
                        ref={stdinInputRef}
                        type="text"
                        className="field-input mono"
                        aria-label="Send stdin line to process"
                        placeholder={`Send stdin to ${selectedProc.label} (Enter)…`}
                        value={stdinInput}
                        onChange={(e) => setStdinInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && !isImeComposing(e)) {
                            e.preventDefault();
                            void handleSendStdin();
                          }
                        }}
                        style={{ flex: 1, minWidth: 0 }}
                      />
                      <button
                        type="button"
                        className="pill-btn"
                        disabled={!stdinInput}
                        onClick={() => void handleSendStdin()}
                      >
                        <Send size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Send input</span>
                      </button>
                    </div>
                  )}
                </>
              )}
            </div>
          </>
        )}
      </div>

      <ContextMenu
        open={Boolean(ctxMenu)}
        x={ctxMenu?.x ?? 0}
        y={ctxMenu?.y ?? 0}
        items={ctxMenu ? buildProcContextMenu(ctxMenu.proc) : []}
        onClose={() => setCtxMenu(null)}
        ariaLabel="Background process actions"
      />
    </div>
  );
};
