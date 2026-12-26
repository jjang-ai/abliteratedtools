// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  Activity,
  BookmarkCheck,
  Bot,
  Copy,
  Database,
  Download,
  FileCode,
  HardDrive,
  Layers,
  Package,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import type { WorkspaceSbomInventory } from "@abliterated/contracts";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { ipc, isTauriRuntime, type StorageStats } from "@/lib/ipc";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { pathBasename, joinPath } from "@/lib/pathUtils";
import { formatBytes } from "@/lib/chatFileLinks";
import { countBySeverity, computeSastFileHotspots } from "@/lib/analyticsData";
import {
  filterSbomComponents,
  formatSbomAgentContext,
  formatSbomMarkdownSummary,
  totalSbomRiskCount,
  type SbomEcosystemFilter,
} from "@/lib/sbomSummary";
import {
  clearWorkspaceSastBaseline,
  loadWorkspaceSastBaseline,
  partitionDiagnosticsByBaseline,
  saveWorkspaceSastBaseline,
} from "@/lib/sastBaseline";
import {
  computeCweBreakdown,
  parseAbliteratedIgnore,
  type AbliteratedIgnoreValidation,
} from "@/lib/policyAndReports";
import {
  buildPostureSnapshotJson,
  evaluateWorkspacePosture,
  formatPostureAgentContext,
  formatPostureMarkdown,
  type PostureCheckItem,
} from "@/lib/postureGate";
import {
  buildDiagnosticsSnapshotJson,
  computeWorkbenchTelemetry,
  exportAuditLogCsv,
  exportAuditLogJson,
  sortModelTelemetry,
  type ModelTelemetrySortBy,
} from "@/lib/workbenchTelemetry";
import { FileHotspotChart, SeverityBreakdownBar } from "@/components/ui/AnalyticsCharts";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";

export const TelemetryHubView: React.FC = () => {
  const {
    workspaceRoot,
    engagementName,
    threads,
    swarmSessions,
    findings,
    scopeRules,
    mandatoryScopeAttestation,
    sastDiagnostics,
    sastLastScannedAt,
    sastBaselineVersion,
    refreshWorkspaceSastDiagnostics,
    sastScanRunning,
    setPendingToolRunsFilter,
    bumpSastBaselineVersion,
    sbomInventory,
    setSbomInventory,
    explorerRefreshNonce,
    httpRecords,
    auditLogs,
    activeRunIdsByThread,
    shellMode,
    setActiveView,
    setLeftOpen,
    setBottomOpen,
    setActiveBottomTab,
    focusHarnessInspectorTab,
    focusAgentStage,
    openProblemsWithSeverity,
    openFileAtLine,
    openWorkspaceFileRef,
    openSpecialTab,
    openOrCreateWorkspacePolicyFile,
    exportExecutiveDefensiveReport,
    exportWorkspaceSbomCyclonedx,
    attachContextChip,
    seedComposerDraft,
    clearHttpRecords,
    clearAuditLogs,
    refreshCheckpoints,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      engagementName: s.engagementName,
      threads: s.threads,
      swarmSessions: s.swarmSessions,
      findings: s.findings,
      scopeRules: s.scopeRules,
      mandatoryScopeAttestation: s.settings.mandatoryScopeAttestation,
      sastDiagnostics: s.sastDiagnostics,
      sastLastScannedAt: s.sastLastScannedAt,
      sastBaselineVersion: s.sastBaselineVersion,
      refreshWorkspaceSastDiagnostics: s.refreshWorkspaceSastDiagnostics,
      sastScanRunning: s.sastScanRunning,
      setPendingToolRunsFilter: s.setPendingToolRunsFilter,
      bumpSastBaselineVersion: s.bumpSastBaselineVersion,
      sbomInventory: s.sbomInventory,
      setSbomInventory: s.setSbomInventory,
      explorerRefreshNonce: s.explorerRefreshNonce,
      httpRecords: s.httpRecords,
      auditLogs: s.auditLogs,
      activeRunIdsByThread: s.activeRunIdsByThread,
      shellMode: s.shellMode,
      setActiveView: s.setActiveView,
      setLeftOpen: s.setLeftOpen,
      setBottomOpen: s.setBottomOpen,
      setActiveBottomTab: s.setActiveBottomTab,
      focusHarnessInspectorTab: s.focusHarnessInspectorTab,
      focusAgentStage: s.focusAgentStage,
      openProblemsWithSeverity: s.openProblemsWithSeverity,
      openFileAtLine: s.openFileAtLine,
      openWorkspaceFileRef: s.openWorkspaceFileRef,
      openSpecialTab: s.openSpecialTab,
      openOrCreateWorkspacePolicyFile: s.openOrCreateWorkspacePolicyFile,
      exportExecutiveDefensiveReport: s.exportExecutiveDefensiveReport,
      exportWorkspaceSbomCyclonedx: s.exportWorkspaceSbomCyclonedx,
      attachContextChip: s.attachContextChip,
      seedComposerDraft: s.seedComposerDraft,
      clearHttpRecords: s.clearHttpRecords,
      clearAuditLogs: s.clearAuditLogs,
      refreshCheckpoints: s.refreshCheckpoints,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const [storageStats, setStorageStats] = useState<StorageStats | null>(null);
  const [storageLoading, setStorageLoading] = useState(false);
  const [storageBusyAction, setStorageBusyAction] = useState<string | null>(null);
  const [telemetryCtx, setTelemetryCtx] = useState<{
    x: number;
    y: number;
    items: ContextMenuItem[];
    label: string;
  } | null>(null);
  const prevWorkspaceRootRef = useRef<string>(workspaceRoot);
  const [sbomLoading, setSbomLoading] = useState(false);
  const [sbomExporting, setSbomExporting] = useState(false);
  const [sbomError, setSbomError] = useState<string | null>(null);
  const [sbomViewTab, setSbomViewTab] = useState<"manifests" | "dependencies">("manifests");
  const [sbomEcoFilter, setSbomEcoFilter] = useState<SbomEcosystemFilter>("all");
  const [sbomFlaggedOnly, setSbomFlaggedOnly] = useState(false);
  const [sbomQuery, setSbomQuery] = useState("");
  const [ignoreValidation, setIgnoreValidation] = useState<
    AbliteratedIgnoreValidation | null | undefined
  >(undefined);
  const sbomTabRefs = useRef<Partial<Record<"manifests" | "dependencies", HTMLButtonElement | null>>>({});
  const sbomQueryInputRef = useRef<HTMLInputElement>(null);
  const sbomSectionRef = useRef<HTMLElement>(null);
  const saveBaselineBtnRef = useRef<HTMLButtonElement>(null);
  const clearBaselineBtnRef = useRef<HTMLButtonElement>(null);
  const cancelClearBaselineBtnRef = useRef<HTMLButtonElement>(null);
  const postureExportBtnRef = useRef<HTMLButtonElement>(null);
  const [confirmClearBaseline, setConfirmClearBaseline] = useState(false);
  const ignoreReqSeqRef = useRef(0);
  const exportingReportRef = useRef(false);
  const [exportingReport, setExportingReport] = useState(false);
  const [modelSortBy, setModelSortBy] = useState<ModelTelemetrySortBy>("tokens");
  const [pendingHygieneAction, setPendingHygieneAction] = useState<null | "prune" | "http" | "audit">(null);
  const refreshStatsBtnRef = useRef<HTMLButtonElement>(null);
  const pruneBtnRef = useRef<HTMLButtonElement>(null);
  const clearHttpBtnRef = useRef<HTMLButtonElement>(null);
  const clearAuditBtnRef = useRef<HTMLButtonElement>(null);
  const sbomRescanBtnRef = useRef<HTMLButtonElement>(null);
  const sbomExportBtnRef = useRef<HTMLButtonElement>(null);
  const storageReqSeqRef = useRef(0);
  const sbomReqSeqRef = useRef(0);
  const storageBusyRef = useRef(false);
  const sbomExportingRef = useRef(false);
  const swarmHubBtnRef = useRef<HTMLButtonElement>(null);
  const exportDiagBtnRef = useRef<HTMLButtonElement>(null);
  const compactBtnRef = useRef<HTMLButtonElement>(null);
  const auditMdBtnRef = useRef<HTMLButtonElement>(null);
  const auditHtmlBtnRef = useRef<HTMLButtonElement>(null);
  const auditSarifBtnRef = useRef<HTMLButtonElement>(null);
  const exportAuditCsvBtnRef = useRef<HTMLButtonElement>(null);
  const exportAuditJsonBtnRef = useRef<HTMLButtonElement>(null);
  const focusRafRef = useRef<number | null>(null);

  const restoreFocusSafe = useCallback(
    (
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
        if (canFocus(el)) {
          el.focus();
          return;
        }
        const fb = fallback?.();
        if (canFocus(fb)) {
          fb.focus();
          return;
        }
        const safe = swarmHubBtnRef.current;
        if (canFocus(safe)) {
          safe.focus();
        }
      });
    },
    []
  );
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      storageReqSeqRef.current += 1;
      sbomReqSeqRef.current += 1;
      ignoreReqSeqRef.current += 1;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, []);

  const summary = useMemo(
    () => computeWorkbenchTelemetry(threads, swarmSessions, findings, activeRunIdsByThread),
    [threads, swarmSessions, findings, activeRunIdsByThread]
  );

  const sortedModels = useMemo(
    () => sortModelTelemetry(summary.modelBreakdown, modelSortBy),
    [summary.modelBreakdown, modelSortBy]
  );
  const maxModelTokens = Math.max(1, ...sortedModels.map((m) => m.totalTokens));

  const severityCounts = useMemo(
    () =>
      countBySeverity([
        ...findings.filter((f) => f.status !== "patched"),
        ...sastDiagnostics,
      ]),
    [findings, sastDiagnostics]
  );

  const fileHotspots = useMemo(
    () => computeSastFileHotspots(sastDiagnostics, 6),
    [sastDiagnostics]
  );

  const sastBaseline = useMemo(
    () => loadWorkspaceSastBaseline(workspaceRoot),
    [workspaceRoot, sastDiagnostics, sastBaselineVersion]
  );

  const baselinePart = useMemo(
    () => partitionDiagnosticsByBaseline(sastDiagnostics, sastBaseline),
    [sastDiagnostics, sastBaseline]
  );

  const cweBreakdown = useMemo(
    () => computeCweBreakdown(sastDiagnostics, 6),
    [sastDiagnostics]
  );

  const filteredSbomComponents = useMemo(
    () =>
      sbomViewTab === "dependencies" && sbomInventory
        ? filterSbomComponents(sbomInventory.components, {
            ecosystem: sbomEcoFilter,
            flaggedOnly: sbomFlaggedOnly,
            query: sbomQuery,
          })
        : [],
    [sbomViewTab, sbomInventory, sbomEcoFilter, sbomFlaggedOnly, sbomQuery]
  );

  const flaggedSbomComponentCount = useMemo(
    () => (sbomInventory ? sbomInventory.components.filter((c) => c.riskFlags.length > 0).length : 0),
    [sbomInventory]
  );

  const postureReport = useMemo(
    () =>
      evaluateWorkspacePosture({
        workspaceName: workspaceRoot || "workspace",
        engagementName,
        sastDiagnostics,
        sastScanned: Boolean(sastLastScannedAt || sastDiagnostics.length > 0),
        sastBaseline,
        findings,
        sbomInventory,
        ignoreValidation,
        scopeRules,
        mandatoryScopeAttestation,
      }),
    [
      workspaceRoot,
      engagementName,
      sastDiagnostics,
      sastLastScannedAt,
      sastBaseline,
      findings,
      sbomInventory,
      ignoreValidation,
      scopeRules,
      mandatoryScopeAttestation,
    ]
  );

  const loadIgnorePolicy = useCallback(async () => {
    const startRoot = workspaceRoot;
    const seq = ++ignoreReqSeqRef.current;
    if (!isTauriRuntime() || !startRoot) {
      if (mountedRef.current && ignoreReqSeqRef.current === seq) {
        setIgnoreValidation(undefined);
      }
      return;
    }
    try {
      const content = await ipc.readFileText(joinPath(startRoot, ".abliteratedignore"));
      if (
        mountedRef.current &&
        ignoreReqSeqRef.current === seq &&
        useWorkbenchStore.getState().workspaceRoot === startRoot
      ) {
        setIgnoreValidation(parseAbliteratedIgnore(content));
      }
    } catch (err) {
      if (
        mountedRef.current &&
        ignoreReqSeqRef.current === seq &&
        useWorkbenchStore.getState().workspaceRoot === startRoot
      ) {
        const msg = err instanceof Error ? err.message : String(err);
        const missing = /not\s*found|does\s*not\s*exist|no\s*such\s*file|enoent/i.test(msg);
        // Only attest "Default policy" (null) when .abliteratedignore is confirmed absent;
        // on unexpected I/O errors keep `undefined` ("Not inspected").
        setIgnoreValidation(missing ? null : undefined);
      }
    }
  }, [workspaceRoot]);

  useEffect(() => {
    setConfirmClearBaseline(false);
  }, [workspaceRoot, sastBaseline]);

  const handleSaveBaselineSnapshot = () => {
    if (!workspaceRoot) return;
    const snap = saveWorkspaceSastBaseline(workspaceRoot, sastDiagnostics);
    bumpSastBaselineVersion();
    const count = snap?.count ?? 0;
    pushToast(
      "success",
      count > 0
        ? `Saved SAST baseline (${count} fingerprint${count === 1 ? "" : "s"})`
        : "Saved clean SAST baseline (0 diagnostics)"
    );
    announce(`Saved SAST baseline with ${count} fingerprints`);
  };

  const handleClearBaselineSnapshot = () => {
    if (!workspaceRoot) return;
    setConfirmClearBaseline(false);
    clearWorkspaceSastBaseline(workspaceRoot);
    bumpSastBaselineVersion();
    pushToast("info", "Cleared workspace SAST baseline");
    announce("Cleared workspace SAST baseline");
    restoreFocusSafe(() => saveBaselineBtnRef.current, () => swarmHubBtnRef.current, false);
  };

  const handleCopyPostureMarkdown = async () => {
    const startRoot = workspaceRoot;
    const ok = await copyTextToClipboard(formatPostureMarkdown(postureReport));
    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
    if (ok) {
      pushToast("success", `Copied Security Posture Gate (${postureReport.status.toUpperCase()} ${postureReport.score}/100) to clipboard`);
      announce("Copied security posture gate Markdown summary");
    } else {
      pushToast("error", "Clipboard unavailable for copying Security Posture Gate");
    }
  };

  const handleExportPostureJson = async () => {
    if (exportingReportRef.current || exportingReport) return;
    const startRoot = workspaceRoot;
    const json = buildPostureSnapshotJson(postureReport);
    const defaultName = `abliterated-posture-gate-${new Date().toISOString().slice(0, 10)}.json`;
    if (isTauriRuntime()) {
      exportingReportRef.current = true;
      setExportingReport(true);
      try {
        const targetPath = await ipc.pickSaveReportPath(defaultName, "Export Security Posture Gate JSON");
        if (!targetPath) return;
        if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        await ipc.writeFileText(targetPath, json);
        if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        pushToast("success", `Exported Security Posture Gate JSON to ${pathBasename(targetPath)}`);
        announce("Exported security posture gate snapshot JSON");
      } catch (err) {
        if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
          pushToast("error", `Posture Gate export failed: ${String(err)}`);
        }
      } finally {
        exportingReportRef.current = false;
        if (mountedRef.current) {
          setExportingReport(false);
          restoreFocusSafe(() => postureExportBtnRef.current, () => swarmHubBtnRef.current, true);
        }
      }
      return;
    }
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = defaultName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    pushToast("success", "Exported Security Posture Gate JSON");
    announce("Exported security posture gate snapshot JSON");
  };

  const handleAttachPostureToAgent = () => {
    attachContextChip({
      id: "posture:workspace",
      kind: "file",
      label: `@POSTURE (${postureReport.status.toUpperCase()} ${postureReport.score}/100)`,
      detail: postureReport.verdictSummary,
      payload: formatPostureAgentContext(postureReport),
    });
    focusAgentStage();
    pushToast(
      "success",
      `Attached @POSTURE (${postureReport.status.toUpperCase()} ${postureReport.score}/100) to Agent context`
    );
    announce(`Attached workspace security posture gate (${postureReport.status}, ${postureReport.score} of 100) to agent context`);
  };

  const handleDraftPostureRemediation = () => {
    attachContextChip({
      id: "posture:workspace",
      kind: "file",
      label: `@POSTURE (${postureReport.status.toUpperCase()} ${postureReport.score}/100)`,
      detail: postureReport.verdictSummary,
      payload: formatPostureAgentContext(postureReport),
    });
    seedComposerDraft(
      "Review the attached @POSTURE Security Posture Gate report and draft a prioritized, minimal-diff defensive remediation plan to bring every FAIL and WARN check to PASS (verify with run_sast_scan / workspace_sbom as needed)."
    );
    focusAgentStage();
    pushToast("info", "Drafted Posture Remediation Plan in Agent — press Enter to run");
    announce("Drafted security posture remediation prompt in Agent");
  };

  const handlePostureCheckClick = (check: PostureCheckItem) => {
    if (check.id === "sast-delta") {
      if (shellMode === "harness") {
        focusHarnessInspectorTab("changes");
        announce("Opened SAST & Web3 diagnostics in Harness Inspector");
        return;
      }
      const targetSev =
        postureReport.counts.sastNewCritical > 0
          ? "critical"
          : postureReport.counts.sastNewHigh > 0
            ? "high"
            : postureReport.counts.sastNewMedium > 0
              ? "medium"
              : "all";
      openProblemsWithSeverity(targetSev);
      announce(`Opened Problems filtered to ${targetSev === "all" ? "all severities" : targetSev}`);
      return;
    }
    if (check.id === "findings" || check.id === "scope") {
      if (shellMode === "harness") {
        focusHarnessInspectorTab("swarm");
        announce(
          check.id === "findings"
            ? "Opened Findings Ledger in Harness Inspector"
            : "Opened RoE Scope Broker in Harness Inspector"
        );
        return;
      }
      setActiveView("engagement");
      setLeftOpen(true);
      announce(
        check.id === "findings"
          ? "Opened Engagement & Findings sidebar"
          : "Opened RoE Scope Broker sidebar"
      );
      return;
    }
    if (check.id === "sbom") {
      if (sbomInventory) {
        setSbomViewTab("dependencies");
        if (flaggedSbomComponentCount > 0) setSbomFlaggedOnly(true);
      } else {
        void loadSbom();
      }
      // Honor BOTH in-app Settings Reduced Motion AND OS prefers-reduced-motion
      const reduced =
        Boolean(useWorkbenchStore.getState().settings.reducedMotion) ||
        (typeof window !== "undefined" &&
          Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches));
      sbomSectionRef.current?.scrollIntoView({
        behavior: reduced ? "auto" : "smooth",
        block: "nearest",
      });
      // Move keyboard focus directly into the SBOM section so Tab never snaps back to top
      restoreFocusSafe(
        () => sbomTabRefs.current.dependencies ?? sbomRescanBtnRef.current,
        () => sbomRescanBtnRef.current
      );
      announce("Navigated to Supply-Chain SBOM Inventory section");
      return;
    }
    if (check.id === "policy") {
      void openOrCreateWorkspacePolicyFile("ignore");
      announce("Opened workspace .abliteratedignore policy file");
    }
  };

  const handleExportExecutiveAudit = async (format: "markdown" | "html" | "sarif") => {
    if (exportingReportRef.current || exportingReport) return;
    exportingReportRef.current = true;
    setExportingReport(true);
    try {
      await exportExecutiveDefensiveReport(format, { includeSast: true });
    } finally {
      exportingReportRef.current = false;
      if (mountedRef.current) {
        setExportingReport(false);
        restoreFocusSafe(
          () =>
            format === "markdown"
              ? auditMdBtnRef.current
              : format === "html"
                ? auditHtmlBtnRef.current
                : auditSarifBtnRef.current,
          () => swarmHubBtnRef.current,
          true
        );
      }
    }
  };

  const loadStorage = useCallback(async (opts?: { force?: boolean; restoreTrigger?: boolean }) => {
    if (!isTauriRuntime()) {
      if (mountedRef.current) setStorageStats(null);
      return;
    }
    if (!opts?.force && storageBusyRef.current) return;
    const seq = ++storageReqSeqRef.current;
    if (mountedRef.current) setStorageLoading(true);
    try {
      const stats = await ipc.getStorageStats();
      if (mountedRef.current && storageReqSeqRef.current === seq) {
        setStorageStats(stats);
      }
    } catch {
      // ignore transient errors in preview
    } finally {
      if (mountedRef.current && storageReqSeqRef.current === seq) {
        setStorageLoading(false);
        if (opts?.restoreTrigger) {
          restoreFocusSafe(() => refreshStatsBtnRef.current, () => swarmHubBtnRef.current, true);
        }
      }
    }
  }, [restoreFocusSafe]);

  const loadSbom = useCallback(
    async (opts?: { restoreTrigger?: boolean }) => {
      const startRoot = workspaceRoot;
      const seq = ++sbomReqSeqRef.current;
      if (!isTauriRuntime() || !startRoot) {
        if (mountedRef.current && sbomReqSeqRef.current === seq) {
          setSbomInventory(null);
          setSbomError(null);
          setSbomLoading(false);
        }
        return;
      }
      if (mountedRef.current) {
        setSbomLoading(true);
        setSbomError(null);
      }
      try {
        const inv = await ipc.inventoryWorkspaceSbom(startRoot);
        if (
          mountedRef.current &&
          sbomReqSeqRef.current === seq &&
          useWorkbenchStore.getState().workspaceRoot === startRoot
        ) {
          setSbomInventory(inv);
          if (opts?.restoreTrigger && inv) {
            announce(
              `Workspace SBOM rescanned: ${inv.manifestsScanned} manifest${inv.manifestsScanned === 1 ? "" : "s"}, ${inv.totalComponents} dependenc${inv.totalComponents === 1 ? "y" : "ies"}`
            );
          }
        }
      } catch (err) {
        if (
          mountedRef.current &&
          sbomReqSeqRef.current === seq &&
          useWorkbenchStore.getState().workspaceRoot === startRoot
        ) {
          setSbomInventory(null);
          setSbomError(err instanceof Error ? err.message : String(err));
          if (opts?.restoreTrigger) {
            announce("Workspace SBOM scan failed");
          }
        }
      } finally {
        if (mountedRef.current && sbomReqSeqRef.current === seq) {
          setSbomLoading(false);
          if (opts?.restoreTrigger) {
            restoreFocusSafe(() => sbomRescanBtnRef.current, () => swarmHubBtnRef.current, true);
          }
        }
      }
    },
    [announce, restoreFocusSafe, setSbomInventory, workspaceRoot]
  );

  const handleExportSbom = async () => {
    if (sbomExportingRef.current || sbomExporting || !workspaceRoot) return;
    sbomExportingRef.current = true;
    setSbomExporting(true);
    try {
      await exportWorkspaceSbomCyclonedx();
    } finally {
      sbomExportingRef.current = false;
      if (mountedRef.current) {
        setSbomExporting(false);
        restoreFocusSafe(() => sbomExportBtnRef.current, () => sbomRescanBtnRef.current, true);
      }
    }
  };

  const handleCopySbomSummary = async () => {
    if (!sbomInventory) return;
    const startRoot = workspaceRoot;
    const md = formatSbomMarkdownSummary(sbomInventory);
    const ok = await copyTextToClipboard(md);
    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
    if (ok) {
      pushToast("success", "Copied Workspace SBOM summary to clipboard");
      announce("Copied workspace SBOM Markdown summary");
    } else {
      pushToast("error", "Clipboard unavailable for copying SBOM summary");
    }
  };

  const handleAttachSbomToAgent = () => {
    if (!sbomInventory) return;
    const riskTotal = totalSbomRiskCount(sbomInventory);
    attachContextChip({
      id: "sbom:workspace",
      kind: "file",
      label: `@SBOM (${sbomInventory.totalComponents})`,
      detail: `${sbomInventory.manifestsScanned} manifest(s) · ${riskTotal} hygiene flag(s)`,
      payload: formatSbomAgentContext(sbomInventory),
    });
    focusAgentStage();
    pushToast(
      "success",
      `Attached @SBOM (${sbomInventory.totalComponents} dependencies) to Agent context`
    );
    announce(`Attached workspace SBOM with ${sbomInventory.totalComponents} dependencies to agent context`);
  };

  const handleDraftSbomAuditInAgent = () => {
    if (!sbomInventory) return;
    const riskTotal = totalSbomRiskCount(sbomInventory);
    attachContextChip({
      id: "sbom:workspace",
      kind: "file",
      label: `@SBOM (${sbomInventory.totalComponents})`,
      detail: `${sbomInventory.manifestsScanned} manifest(s) · ${riskTotal} hygiene flag(s)`,
      payload: formatSbomAgentContext(sbomInventory),
    });
    seedComposerDraft(
      "Audit the attached @SBOM workspace dependency inventory (and verify with workspace_sbom / run_sast_scan if needed). Prioritize any wildcard versions, unpinned Git dependencies, cleartext URLs, or risky manifest hooks, citing exact manifest paths, line numbers, PURLs, and minimal pinning diffs."
    );
    focusAgentStage();
    pushToast("info", "Drafted Supply-Chain SBOM Audit in Agent — press Enter to run");
    announce("Drafted workspace supply-chain SBOM audit prompt in Agent");
  };

  const handleCopySbomPurl = async (pkgName: string, purl: string) => {
    const startRoot = workspaceRoot;
    const ok = await copyTextToClipboard(purl);
    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
    if (ok) {
      pushToast("info", `Copied PURL for ${pkgName}`);
      announce(`Copied package URL for ${pkgName}`);
    } else {
      pushToast("error", "Clipboard unavailable for copying PURL");
    }
  };

  useEffect(() => {
    const workspaceChanged = prevWorkspaceRootRef.current !== workspaceRoot;
    prevWorkspaceRootRef.current = workspaceRoot;
    setPendingHygieneAction(null);
    if (workspaceChanged) {
      setSbomInventory(null);
      setSbomError(null);
      setSbomViewTab("manifests");
      setSbomEcoFilter("all");
      setSbomFlaggedOnly(false);
      setSbomQuery("");
      setIgnoreValidation(undefined);
    }
    void loadStorage();
    if (workspaceChanged || !useWorkbenchStore.getState().sbomInventory) {
      void loadSbom();
    }
    void loadIgnorePolicy();
  }, [loadStorage, loadSbom, loadIgnorePolicy, setSbomInventory, workspaceRoot]);

  // Re-read .abliteratedignore whenever workspace files refresh or SAST diagnostics update
  // without clearing existing state first (prevents flicker while keeping Policy Hygiene live).
  useEffect(() => {
    if (!workspaceRoot || !isTauriRuntime()) return;
    if (explorerRefreshNonce === 0 && sastDiagnostics.length === 0) return;
    void loadIgnorePolicy();
  }, [explorerRefreshNonce, sastDiagnostics, workspaceRoot, loadIgnorePolicy]);

  useEffect(() => {
    if (pendingHygieneAction === "prune" && (!storageStats || storageStats.revertedCheckpointCount === 0)) {
      setPendingHygieneAction(null);
    } else if (pendingHygieneAction === "http" && httpRecords.length === 0) {
      setPendingHygieneAction(null);
    } else if (pendingHygieneAction === "audit" && auditLogs.length === 0) {
      setPendingHygieneAction(null);
    }
  }, [pendingHygieneAction, storageStats, httpRecords.length, auditLogs.length]);

  const handleCompactDb = async () => {
    if (storageBusyRef.current || storageBusyAction) return;
    const startRoot = workspaceRoot;
    storageBusyRef.current = true;
    const seq = ++storageReqSeqRef.current;
    setStorageBusyAction("compact");
    try {
      const stats = await ipc.compactStorage();
      if (mountedRef.current && storageReqSeqRef.current === seq && stats) {
        setStorageStats(stats);
      }
      if (useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("success", "SQLite compacted & WAL truncated cleanly");
        announce("SQLite storage compacted");
      }
    } catch (err) {
      if (useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `SQLite compaction failed: ${String(err)}`);
      }
    } finally {
      storageBusyRef.current = false;
      if (mountedRef.current) {
        setStorageBusyAction(null);
        restoreFocusSafe(() => compactBtnRef.current, () => refreshStatsBtnRef.current, true);
      }
    }
  };

  const handlePruneReverted = async () => {
    if (storageBusyRef.current || storageBusyAction) return;
    const startRoot = workspaceRoot;
    storageBusyRef.current = true;
    storageReqSeqRef.current += 1;
    setStorageBusyAction("prune");
    try {
      const removed = await ipc.pruneCheckpoints(0, true);
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      await refreshCheckpoints();
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      if (mountedRef.current) {
        await loadStorage({ force: true });
      }
      if (useWorkbenchStore.getState().workspaceRoot === startRoot) {
        const pruneMsg =
          removed > 0
            ? `Pruned ${removed} reverted checkpoint${removed === 1 ? "" : "s"} from SQLite`
            : "No reverted checkpoints eligible for pruning";
        pushToast("info", pruneMsg);
        announce(pruneMsg);
      }
    } catch (err) {
      if (useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `Checkpoint prune failed: ${String(err)}`);
      }
    } finally {
      storageBusyRef.current = false;
      if (mountedRef.current) {
        setStorageBusyAction(null);
        restoreFocusSafe(() => pruneBtnRef.current, () => refreshStatsBtnRef.current, true);
      }
    }
  };

  const handleExportDiagnostics = async () => {
    if (exportingReportRef.current || exportingReport) return;
    const startRoot = workspaceRoot;
    const json = buildDiagnosticsSnapshotJson({
      workspaceName: workspaceRoot ? pathBasename(workspaceRoot) : "workspace",
      engagementName,
      summary,
      sastDiagnostics,
      storageStats: storageStats
        ? {
            totalDiskBytes: storageStats.totalDiskBytes,
            dbBytes: storageStats.dbBytes,
            walBytes: storageStats.walBytes,
            checkpointCount: storageStats.checkpointCount,
            revertedCheckpointCount: storageStats.revertedCheckpointCount,
            workspaceCount: storageStats.workspaceCount,
          }
        : null,
    });
    const defaultName = `abliterated-diagnostics-${new Date().toISOString().slice(0, 10)}.json`;
    if (isTauriRuntime()) {
      exportingReportRef.current = true;
      setExportingReport(true);
      try {
        const targetPath = await ipc.pickSaveReportPath(defaultName, "Export Diagnostics Snapshot JSON");
        if (!targetPath) return;
        if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        await ipc.writeFileText(targetPath, json);
        if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        pushToast("success", `Exported diagnostics snapshot to ${pathBasename(targetPath)}`);
        announce("Exported diagnostics snapshot");
      } catch (err) {
        if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
          pushToast("error", `Diagnostics export failed: ${String(err)}`);
        }
      } finally {
        exportingReportRef.current = false;
        if (mountedRef.current) {
          setExportingReport(false);
          restoreFocusSafe(() => exportDiagBtnRef.current, () => swarmHubBtnRef.current, true);
        }
      }
      return;
    }
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = defaultName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    pushToast("success", "Exported sanitized Diagnostics Snapshot JSON");
    announce("Exported diagnostics snapshot");
  };

  const handleExportAuditLog = async (format: "csv" | "json") => {
    if (auditLogs.length === 0 || exportingReportRef.current || exportingReport) return;
    const startRoot = workspaceRoot;
    const wsName = workspaceRoot ? pathBasename(workspaceRoot) : "workspace";
    const dateStamp = new Date().toISOString().slice(0, 10);
    const defaultName = `abliterated-audit-log-${dateStamp}.${format}`;
    const payload =
      format === "csv"
        ? exportAuditLogCsv(auditLogs)
        : exportAuditLogJson(auditLogs, { workspaceName: wsName, engagementName });
    if (isTauriRuntime()) {
      exportingReportRef.current = true;
      setExportingReport(true);
      try {
        const targetPath = await ipc.pickSaveReportPath(
          defaultName,
          format === "csv" ? "Export Audit Log CSV" : "Export Audit Log JSON"
        );
        if (!targetPath) return;
        if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        await ipc.writeFileText(targetPath, payload);
        if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        pushToast("success", `Exported ${auditLogs.length} audit log entries to ${pathBasename(targetPath)}`);
        announce(`Exported audit log as ${format.toUpperCase()}`);
      } catch (err) {
        if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
          pushToast("error", `Audit log export failed: ${String(err)}`);
        }
      } finally {
        exportingReportRef.current = false;
        if (mountedRef.current) {
          setExportingReport(false);
          restoreFocusSafe(
            () => (format === "csv" ? exportAuditCsvBtnRef.current : exportAuditJsonBtnRef.current),
            () => refreshStatsBtnRef.current,
            true
          );
        }
      }
      return;
    }
    const mime = format === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8";
    const blob = new Blob([payload], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = defaultName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    pushToast("success", `Exported ${auditLogs.length} audit log entries (${format.toUpperCase()})`);
    announce(`Exported audit log as ${format.toUpperCase()}`);
  };

  const PROVIDER_COLORS = [
    "var(--accent-gold)",
    "var(--sev-low)",
    "var(--agent-think)",
    "var(--sev-ok)",
    "var(--sev-medium)",
  ];

  const maxTurnTokens = Math.max(1, ...summary.recentTurns.map((t) => t.totalTokens));
  const maxToolCalls = Math.max(1, ...summary.toolStats.map((t) => t.calls));

  const funnelStages: Array<{ key: keyof typeof summary.findingsFunnel; label: string; color: string }> = [
    { key: "draft", label: "Draft", color: "var(--sev-medium)" },
    { key: "confirmed", label: "Confirmed", color: "var(--sev-high)" },
    { key: "reported", label: "Reported", color: "var(--accent-gold)" },
    { key: "patched", label: "Patched", color: "var(--sev-ok)" },
  ];

  return (
    <div
      role="region"
      aria-label="Telemetry, Analytics and Data Control Hub"
      tabIndex={0}
      style={{
        flex: 1,
        minHeight: 0,
        overflowY: "auto",
        background: "var(--bg-canvas)",
        padding: "16px 20px 28px",
      }}
    >
      <div style={{ maxWidth: 1120, margin: "0 auto", display: "flex", flexDirection: "column", gap: 16 }}>
        {/* Header */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
            paddingBottom: 12,
            borderBottom: "1px solid var(--border-hairline)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, maxWidth: "100%" }}>
            <div style={{ minWidth: 0 }}>
              <h1
                style={{
                  margin: 0,
                  fontSize: "var(--fs-lg)",
                  fontFamily: "var(--font-display)",
                  color: "var(--ink-primary)",
                }}
              >
                Telemetry
              </h1>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  fontSize: "var(--fs-xs)",
                  color: "var(--ink-muted)",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={`${workspaceRoot || "workspace"} — ${engagementName}`}
              >
                <span className="mono">{workspaceRoot ? pathBasename(workspaceRoot) : "workspace"}</span>
                <span>{engagementName}</span>
              </div>
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
            <button
              ref={swarmHubBtnRef}
              type="button"
              className="pill-btn"
              onClick={() =>
                openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                  subtitle: "Multi-Lane Harness & DAG",
                })
              }
            >
              <Layers size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Swarm Hub</span>
            </button>
            <button
              ref={refreshStatsBtnRef}
              type="button"
              className="pill-btn"
              disabled={storageLoading || storageBusyAction !== null}
              onClick={() => void loadStorage({ restoreTrigger: true })}
            >
              <RefreshCw size={11} aria-hidden="true" className={storageLoading ? "spin" : ""} style={{ flexShrink: 0 }} />
              <span>{storageLoading ? "Refreshing…" : "Refresh"}</span>
            </button>
            <button
              ref={exportDiagBtnRef}
              type="button"
              className="pill-btn gold"
              disabled={exportingReport}
              onClick={handleExportDiagnostics}
              title="Download sanitized diagnostics snapshot JSON (no API keys or file contents)"
            >
              <Download size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Export Snapshot JSON</span>
            </button>
          </div>
        </div>

        {/* Quick Section Jump Strip */}
        <nav aria-label="Jump to Telemetry Hub section" style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
          {[
            { id: "telemetry-posture", label: "Posture Gate" },
            { id: "telemetry-models", label: "Models & Tools" },
            { id: "telemetry-sbom", label: "Supply-Chain SBOM" },
            { id: "telemetry-storage", label: "Storage & WAL Hygiene" },
          ].map((sec) => (
            <button
              key={sec.id}
              type="button"
              className="code-action-btn"
              onClick={() => {
                const el = document.getElementById(sec.id);
                if (!el) return;
                const osReduced =
                  typeof window !== "undefined" &&
                  window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
                const reduced = useWorkbenchStore.getState().settings.reducedMotion || Boolean(osReduced);
                el.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
                el.focus({ preventScroll: true });
                announce(`Jumped to ${sec.label}`, "verbose");
              }}
            >
              {sec.label}
            </button>
          ))}
        </nav>

        {/* KPI Summary Strip */}
        <section
          aria-label="Workbench telemetry summary"
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(170px * var(--ui-zoom, 1)), 100%), 1fr))",
            gap: 10,
          }}
        >
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              minWidth: 0,
            }}
          >
            <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <span>Total tokens</span>
            </div>
            <div className="mono" style={{ fontSize: "var(--fs-lg)", fontWeight: 700, color: "var(--ink-primary)", marginTop: 4, overflowWrap: "anywhere" }}>
              {summary.totalTokens.toLocaleString()}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginTop: 2 }}>
              <span>{summary.totalTurns} turn{summary.totalTurns === 1 ? "" : "s"}</span>
              <span>{summary.totalThreads} chat{summary.totalThreads === 1 ? "" : "s"}</span>
            </div>
          </div>

          <div
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              minWidth: 0,
            }}
          >
            <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <Database size={10} aria-hidden="true" color="var(--sev-low)" style={{ flexShrink: 0 }} />
              <span>Prompt Cache Hit</span>
            </div>
            <div
              className="mono"
              style={{
                fontSize: "var(--fs-lg)",
                fontWeight: 700,
                color: summary.cacheHitPct !== null && summary.cacheHitPct > 0 ? "var(--sev-low)" : "var(--ink-primary)",
                marginTop: 4,
                overflowWrap: "anywhere",
              }}
            >
              {summary.cacheHitPct !== null ? `${summary.cacheHitPct}%` : "—"}
            </div>
            <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginTop: 2, overflowWrap: "anywhere" }}>
              {summary.totalCachedTokens.toLocaleString()} / {summary.totalPromptTokens.toLocaleString()} prompt tok
            </div>
          </div>

          <div
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              minWidth: 0,
            }}
          >
            <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <Activity size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              <span>Avg Latency &amp; Speed</span>
            </div>
            <div className="mono" style={{ fontSize: "var(--fs-lg)", fontWeight: 700, color: "var(--ink-primary)", marginTop: 4, overflowWrap: "anywhere" }}>
              {summary.avgTokensPerSec !== null ? `${summary.avgTokensPerSec} tok/s` : "—"}
            </div>
            <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginTop: 2, overflowWrap: "anywhere" }}>
              TTFT: {summary.avgTtftMs !== null ? `${summary.avgTtftMs} ms` : "—"}
            </div>
          </div>

          <div
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              minWidth: 0,
            }}
          >
            <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <Wrench size={10} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
              <span>Tool Reliability</span>
            </div>
            <div className="mono" style={{ fontSize: "var(--fs-lg)", fontWeight: 700, color: "var(--ink-primary)", marginTop: 4, overflowWrap: "anywhere" }}>
              {summary.toolSuccessRatePct !== null ? `${summary.toolSuccessRatePct}%` : "—"}
            </div>
            <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginTop: 2, overflowWrap: "anywhere" }}>
              {summary.totalToolCalls} call{summary.totalToolCalls === 1 ? "" : "s"} across {summary.toolStats.length} tool{summary.toolStats.length === 1 ? "" : "s"}
            </div>
          </div>

          <div
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              minWidth: 0,
            }}
          >
            <div className="eyebrow" style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <Bot size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              <span>Live Execution</span>
            </div>
            <div
              className="mono"
              style={{
                fontSize: "var(--fs-lg)",
                fontWeight: 700,
                color: summary.runningThreadCount > 0 || summary.activeSwarmCount > 0 ? "var(--accent-gold)" : "var(--ink-primary)",
                marginTop: 4,
                overflowWrap: "anywhere",
              }}
            >
              {summary.runningThreadCount} active
            </div>
            <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginTop: 2, overflowWrap: "anywhere" }}>
              {summary.activeSwarmCount} running / {swarmSessions.length} total swarm{swarmSessions.length === 1 ? "" : "s"}
            </div>
          </div>
        </section>

        {/* Defensive Workspace Security Posture Gate */}
        <section
          id="telemetry-posture"
          tabIndex={-1}
          aria-label="Workspace defensive security posture gate"
          style={{
            padding: 14,
            borderRadius: 6,
            background: "var(--bg-surface)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flexWrap: "wrap" }}>
              {postureReport.status === "pass" ? (
                <ShieldCheck
                  size={13}
                  aria-hidden="true"
                  color="var(--sev-ok)"
                  style={{ flexShrink: 0 }}
                />
              ) : (
                <ShieldAlert
                  size={13}
                  aria-hidden="true"
                  color={
                    postureReport.status === "fail"
                      ? "var(--sev-critical)"
                      : "var(--sev-medium)"
                  }
                  style={{ flexShrink: 0 }}
                />
              )}
              <span className="eyebrow" style={{ color: "var(--ink-primary)" }}>
                Workspace Security Posture Gate
              </span>
              <span
                role="status"
                className="mono"
                style={{
                  fontSize: "var(--fs-2xs)",
                  fontWeight: 700,
                  padding: "2px 7px",
                  borderRadius: 999,
                  color:
                    postureReport.status === "fail"
                      ? "var(--sev-critical)"
                      : postureReport.status === "warn"
                        ? "var(--sev-medium)"
                        : "var(--sev-ok)",
                  background:
                    postureReport.status === "fail"
                      ? "color-mix(in srgb, var(--sev-critical) 14%, var(--bg-canvas))"
                      : postureReport.status === "warn"
                        ? "color-mix(in srgb, var(--sev-medium) 14%, var(--bg-canvas))"
                        : "color-mix(in srgb, var(--sev-ok) 14%, var(--bg-canvas))",
                  border:
                    postureReport.status === "fail"
                      ? "1px solid color-mix(in srgb, var(--sev-critical) 42%, var(--border-hairline))"
                      : postureReport.status === "warn"
                        ? "1px solid color-mix(in srgb, var(--sev-medium) 42%, var(--border-hairline))"
                        : "1px solid color-mix(in srgb, var(--sev-ok) 42%, var(--border-hairline))",
                }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span>{postureReport.status.charAt(0).toUpperCase() + postureReport.status.slice(1)}</span>
                  <span>{postureReport.score}/100</span>
                </span>
              </span>
              <span
                className="mono"
                title={postureReport.verdictSummary}
                style={{
                  fontSize: "var(--fs-2xs)",
                  color: "var(--ink-secondary)",
                  minWidth: 0,
                  overflowWrap: "anywhere",
                }}
              >
                {postureReport.verdictSummary}
              </span>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
              {!sastLastScannedAt && sastDiagnostics.length === 0 && workspaceRoot && (
                <button
                  type="button"
                  className="code-action-btn gold"
                  disabled={sastScanRunning}
                  onClick={() => {
                    void refreshWorkspaceSastDiagnostics({ throwOnError: true })
                      .then(() => {
                        const count = useWorkbenchStore.getState().sastDiagnostics.length;
                        pushToast("info", `SAST & Web3 scan complete (${count} diagnostics)`);
                      })
                      .catch((err) => {
                        pushToast("error", `SAST & Web3 scan failed: ${String(err)}`);
                      });
                  }}
                  title="Run SAST & Web3 security sweep to verify workspace posture"
                >
                  {sastScanRunning ? "Scanning…" : "Run SAST & Web3 Sweep"}
                </button>
              )}
              <button
                ref={saveBaselineBtnRef}
                type="button"
                className="code-action-btn bordered"
                disabled={!workspaceRoot}
                onClick={handleSaveBaselineSnapshot}
                title={
                  sastBaseline
                    ? `Update workspace SAST baseline (${sastDiagnostics.length} current diagnostic(s))`
                    : `Save current ${sastDiagnostics.length} SAST diagnostic(s) as workspace baseline`
                }
              >
                <BookmarkCheck size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{sastBaseline ? "Update Baseline" : "Save Baseline"}</span>
              </button>
              {sastBaseline && (
                <button
                  ref={clearBaselineBtnRef}
                  type="button"
                  className={`code-action-btn bordered ${confirmClearBaseline ? "danger" : ""}`}
                  disabled={!workspaceRoot}
                  aria-expanded={confirmClearBaseline}
                  aria-controls={confirmClearBaseline ? "posture-clear-baseline-confirm" : undefined}
                  onClick={() => {
                    const next = !confirmClearBaseline;
                    setConfirmClearBaseline(next);
                    if (next) {
                      restoreFocusSafe(
                        () => cancelClearBaselineBtnRef.current,
                        () => clearBaselineBtnRef.current
                      );
                    } else {
                      restoreFocusSafe(() => clearBaselineBtnRef.current, () => saveBaselineBtnRef.current);
                    }
                  }}
                  title="Clear saved SAST baseline so all diagnostics count as new"
                >
                  <X size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Clear Baseline</span>
                </button>
              )}
              <button
                type="button"
                className="code-action-btn bordered"
                onClick={() => void handleCopyPostureMarkdown()}
                title="Copy sanitized Security Posture Gate summary as Markdown"
              >
                <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Copy MD</span>
              </button>
              <button
                ref={postureExportBtnRef}
                type="button"
                className="code-action-btn bordered"
                disabled={exportingReport}
                onClick={() => void handleExportPostureJson()}
                title="Export sanitized Security Posture Gate snapshot JSON (no secrets or host paths)"
              >
                <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Export JSON</span>
              </button>
              <button
                type="button"
                className="code-action-btn bordered"
                aria-label={`Attach @POSTURE Security Posture Gate (${postureReport.status.toUpperCase()} ${postureReport.score}/100) to Agent context`}
                onClick={handleAttachPostureToAgent}
                title="Attach bounded @POSTURE Security Posture Gate context chip to Agent Dock"
              >
                <Bot size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>→ Agent</span>
              </button>
              <button
                type="button"
                className="code-action-btn bordered gold"
                onClick={handleDraftPostureRemediation}
                title="Attach @POSTURE and draft a defensive remediation plan in Agent Dock"
              >
                <Wrench size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Draft remediation plan</span>
              </button>
            </div>
          </div>

          {confirmClearBaseline && sastBaseline && (
            <div
              id="posture-clear-baseline-confirm"
              role="alert"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  setConfirmClearBaseline(false);
                  restoreFocusSafe(() => clearBaselineBtnRef.current, () => saveBaselineBtnRef.current);
                }
              }}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
                flexWrap: "wrap",
                padding: "7px 10px",
                borderRadius: 5,
                background: "color-mix(in srgb, var(--sev-critical) 9%, var(--bg-canvas))",
                border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, var(--border-hairline))",
              }}
            >
              <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-primary)", minWidth: 0, flex: "1 1 min(calc(180px * var(--ui-zoom, 1)), 100%)" }}>
                Clear saved SAST baseline ({sastBaseline.count} fingerprint{sastBaseline.count === 1 ? "" : "s"})? All workspace diagnostics will count as new until saved again.
              </span>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <button
                  ref={cancelClearBaselineBtnRef}
                  type="button"
                  className="pill-btn"
                  onClick={() => {
                    setConfirmClearBaseline(false);
                    restoreFocusSafe(() => clearBaselineBtnRef.current, () => saveBaselineBtnRef.current);
                  }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="pill-btn danger"
                  onClick={handleClearBaselineSnapshot}
                >
                  Confirm Clear
                </button>
              </div>
            </div>
          )}

          <div
            style={{
              display: "grid",
              gridTemplateColumns:
                "repeat(auto-fit, minmax(min(calc(185px * var(--ui-zoom, 1)), 100%), 1fr))",
              gap: 8,
            }}
          >
            {postureReport.checks.map((check) => {
              const shortLabelMap: Record<string, string> = {
                "sast-delta": "SAST Delta",
                findings: "Findings",
                sbom: "SBOM",
                policy: "Policy",
                scope: "Scope",
              };
              const cardTitle = shortLabelMap[check.id] ?? check.label;
              const statusColor =
                check.status === "fail"
                  ? "var(--sev-critical)"
                  : check.status === "warn"
                    ? "var(--sev-medium)"
                    : "var(--sev-ok)";
              return (
                <button
                  key={check.id}
                  type="button"
                  className="ide-card-btn"
                  aria-label={`${check.label}: ${check.status.toUpperCase()}, ${check.summary}. ${check.detail}`}
                  title={`${check.label} (${check.status.toUpperCase()}): ${check.summary} — ${check.detail}`}
                  onClick={() => handlePostureCheckClick(check)}
                  style={{
                    padding: "8px 10px",
                    display: "flex",
                    flexDirection: "column",
                    alignItems: "flex-start",
                    gap: 4,
                    textAlign: "left",
                    minWidth: 0,
                  }}
                >
                  <div
                    style={{
                      width: "100%",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      minWidth: 0,
                    }}
                  >
                    <span
                      className="eyebrow"
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        minWidth: 0,
                      }}
                    >
                      {cardTitle}
                    </span>
                    <span
                      className="mono"
                      style={{
                        fontSize: "var(--fs-2xs)",
                        fontWeight: 700,
                        color: statusColor,
                        flexShrink: 0,
                      }}
                    >
                      {check.status.charAt(0).toUpperCase() + check.status.slice(1)}
                      {check.penalty > 0 ? ` -${check.penalty}` : ""}
                    </span>
                  </div>
                  <div
                    className="mono"
                    style={{
                      width: "100%",
                      fontSize: "var(--fs-xs)",
                      fontWeight: 600,
                      color: "var(--ink-primary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {check.summary}
                  </div>
                  <div
                    className="mono"
                    style={{
                      width: "100%",
                      fontSize: "var(--fs-2xs)",
                      color: "var(--ink-muted)",
                      overflowWrap: "anywhere",
                      lineHeight: 1.35,
                    }}
                  >
                    {check.detail}
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        {/* Per-Provider Token & Turn Share Bar */}
        {summary.providerBreakdown.length > 0 && (
          <section
            aria-label="Per-provider token and turn share"
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
              minWidth: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <span className="eyebrow">Provider Token &amp; Turn Share</span>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                {summary.providerBreakdown.length} provider{summary.providerBreakdown.length === 1 ? "" : "s"}
              </span>
            </div>
            <div
              aria-hidden="true"
              style={{
                height: 8,
                width: "100%",
                borderRadius: 4,
                background: "var(--border-strong)",
                border: "1px solid var(--border-hairline)",
                overflow: "hidden",
                display: "flex",
                gap: summary.providerBreakdown.length > 1 ? 1 : 0,
              }}
            >
              {summary.providerBreakdown.map((prov, idx) => {
                const denom = summary.totalTokens > 0 ? summary.totalTokens : Math.max(1, summary.totalTurns);
                const numer = summary.totalTokens > 0 ? prov.totalTokens : prov.turns;
                const widthPct = Math.max(2, (numer / denom) * 100);
                return (
                  <div
                    key={prov.providerId}
                    title={`${prov.providerId}: ${prov.sharePct}% (${prov.totalTokens.toLocaleString()} tok · ${prov.turns} turn${prov.turns === 1 ? "" : "s"})`}
                    style={{
                      width: `${widthPct}%`,
                      height: "100%",
                      background: PROVIDER_COLORS[idx % PROVIDER_COLORS.length],
                    }}
                  />
                );
              })}
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "6px 14px", alignItems: "center" }}>
              {summary.providerBreakdown.map((prov, idx) => {
                const cachePct =
                  prov.promptTokens > 0
                    ? Math.min(100, Math.round((prov.cachedTokens / prov.promptTokens) * 100))
                    : null;
                return (
                  <div
                    key={prov.providerId}
                    className="mono"
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 5,
                      fontSize: "var(--fs-2xs)",
                      color: "var(--ink-secondary)",
                      minWidth: 0,
                      overflowWrap: "anywhere",
                    }}
                  >
                    <span
                      aria-hidden="true"
                      style={{
                        width: 8,
                        height: 8,
                        borderRadius: 2,
                        background: PROVIDER_COLORS[idx % PROVIDER_COLORS.length],
                        flexShrink: 0,
                      }}
                    />
                    <strong style={{ color: "var(--ink-primary)" }}>{prov.providerId}</strong>
                    <span
                      title={`${prov.sharePct}% share, ${prov.totalTokens.toLocaleString()} tokens, ${prov.turns} turn${prov.turns === 1 ? "" : "s"}${cachePct !== null && cachePct > 0 ? `, ${cachePct}% cache hit` : ""}`}
                    >
                      <span aria-hidden="true" style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                        <span>{prov.sharePct}%</span>
                        <span>{prov.totalTokens.toLocaleString()} tok</span>
                        <span>{prov.turns}t</span>
                        {cachePct !== null && cachePct > 0 && <span>{cachePct}% cache</span>}
                      </span>
                      <span className="sr-only">
                        {prov.sharePct}% share, {prov.totalTokens.toLocaleString()} tokens, {prov.turns} turn{prov.turns === 1 ? "" : "s"}
                        {cachePct !== null && cachePct > 0 ? `, ${cachePct}% cache hit` : ""}
                      </span>
                    </span>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* Per-Model Latency, Throughput & Prompt-Cache Benchmark Comparison */}
        {sortedModels.length > 0 && (
          <section
            aria-label="Per-model latency, throughput, and prompt cache comparison"
            style={{
              padding: "10px 12px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 9,
              minWidth: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
                <span className="eyebrow">Model Benchmark</span>
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                  {sortedModels.length > 10
                    ? `Top 10 of ${sortedModels.length} models`
                    : `${sortedModels.length} model${sortedModels.length === 1 ? "" : "s"} observed`}
                </span>
                <span
                  className="mono"
                  style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexWrap: "wrap" }}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                    <span aria-hidden="true" style={{ width: 8, height: 8, borderRadius: 2, background: "var(--sev-low)" }} />
                    Cached
                  </span>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                    <span aria-hidden="true" style={{ width: 8, height: 8, borderRadius: 2, background: "var(--accent-gold)" }} />
                    Prompt
                  </span>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                    <span aria-hidden="true" style={{ width: 8, height: 8, borderRadius: 2, background: "var(--agent-think)" }} />
                    Output
                  </span>
                </span>
              </div>
              <div
                role="group"
                aria-label="Sort models by metric"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%" }}
              >
                {(
                  [
                    { id: "tokens", label: "Tokens", desc: "Sort observed models by total tokens descending" },
                    { id: "speed", label: "Speed", desc: "Sort observed models by average tokens per second descending" },
                    { id: "ttft", label: "TTFT", desc: "Sort observed models by fastest average time to first token" },
                    { id: "cache", label: "Cache %", desc: "Sort observed models by prompt cache hit percentage descending" },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    className={`pill-btn ${modelSortBy === opt.id ? "gold-outline" : ""}`}
                    aria-pressed={modelSortBy === opt.id}
                    aria-label={opt.desc}
                    onClick={() => {
                      setModelSortBy(opt.id);
                      announce(`Sorted model benchmark by ${opt.label}`);
                    }}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {sortedModels.slice(0, 10).map((m) => {
                const uncachedPrompt = Math.max(0, m.promptTokens - m.cachedTokens);
                const cachedW = (m.cachedTokens / maxModelTokens) * 100;
                const uncachedW = (uncachedPrompt / maxModelTokens) * 100;
                const outW = (m.completionTokens / maxModelTokens) * 100;
                const cacheColor =
                  m.cacheHitPct !== null && m.cacheHitPct >= 50
                    ? "var(--sev-ok)"
                    : m.cacheHitPct !== null && m.cacheHitPct >= 15
                      ? "var(--accent-gold)"
                      : "var(--ink-secondary)";
                const rowBody = (
                  <>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 8,
                        rowGap: 3,
                        flexWrap: "wrap",
                        minWidth: 0,
                        width: "100%",
                      }}
                    >
                      <div
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 6,
                          minWidth: 0,
                          flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)",
                        }}
                      >
                        <span
                          className="mono"
                          title={m.modelId}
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
                          {m.modelId}
                        </span>
                        {m.providers.length > 0 && (
                          <span
                            className="mono"
                            title={m.providers.join(", ")}
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-muted)",
                              padding: "0 5px",
                              borderRadius: 3,
                              background: "var(--bg-canvas)",
                              border: "1px solid var(--border-hairline)",
                              maxWidth: "45%",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              flexShrink: 0,
                            }}
                          >
                            {m.providers.join(", ")}
                          </span>
                        )}
                      </div>
                      <span
                        className="mono"
                        style={{
                          display: "inline-flex",
                          flexWrap: "wrap",
                          alignItems: "center",
                          gap: "2px 10px",
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-secondary)",
                          maxWidth: "100%",
                        }}
                      >
                        <span>{m.turns}t</span>
                        <span>{m.totalTokens.toLocaleString()} tok ({m.sharePct}%)</span>
                        {m.avgTokensPerSec !== null && <span>{m.avgTokensPerSec} tok/s</span>}
                        {m.avgTtftMs !== null && (
                          <span>TTFT {m.avgTtftMs}ms{m.p95TtftMs !== null && m.turns > 1 ? ` (p95 ${m.p95TtftMs}ms)` : ""}</span>
                        )}
                        {m.cacheHitPct !== null && (
                          <span style={{ color: cacheColor, fontWeight: m.cacheHitPct >= 15 ? 600 : 400 }}>
                            {m.cacheHitPct}% cache
                          </span>
                        )}
                      </span>
                    </div>
                    <div
                      aria-hidden="true"
                      style={{
                        height: 6,
                        width: "100%",
                        borderRadius: 3,
                        background: "var(--border-strong)",
                        border: "1px solid var(--border-hairline)",
                        overflow: "hidden",
                        display: "flex",
                      }}
                    >
                      {m.cachedTokens > 0 && (
                        <div style={{ width: `${Math.max(1.5, cachedW)}%`, background: "var(--sev-low)" }} />
                      )}
                      {uncachedPrompt > 0 && (
                        <div style={{ width: `${Math.max(1.5, uncachedW)}%`, background: "var(--accent-gold)" }} />
                      )}
                      {m.completionTokens > 0 && (
                        <div style={{ width: `${Math.max(1.5, outW)}%`, background: "var(--agent-think)" }} />
                      )}
                    </div>
                  </>
                );

                return m.latestThreadId ? (
                  <button
                    key={m.modelId}
                    type="button"
                    className="ide-card-btn"
                    aria-label={`Open latest thread using ${m.modelId}: ${m.turns} turns, ${m.totalTokens.toLocaleString()} tokens${m.avgTokensPerSec !== null ? `, ${m.avgTokensPerSec} tokens per second` : ""}${m.avgTtftMs !== null ? `, ${m.avgTtftMs} milliseconds average TTFT` : ""}`}
                    title={`Jump to latest thread using ${m.modelId} · ${m.promptTokens.toLocaleString()} prompt (${m.cachedTokens.toLocaleString()} cached) + ${m.completionTokens.toLocaleString()} completion`}
                    onClick={() => {
                      focusAgentStage({ threadId: m.latestThreadId! });
                      announce(`Opened latest thread using ${m.modelId}`);
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      const summaryText = `${m.modelId}: ${m.turns} turns, ${m.totalTokens.toLocaleString()} tok (${m.promptTokens.toLocaleString()} prompt, ${m.cachedTokens.toLocaleString()} cached, ${m.completionTokens.toLocaleString()} output)${m.avgTokensPerSec !== null ? `, ${m.avgTokensPerSec} tok/s` : ""}${m.avgTtftMs !== null ? `, ${m.avgTtftMs}ms TTFT` : ""}`;
                      setTelemetryCtx({
                        x: e.clientX,
                        y: e.clientY,
                        label: `Model ${m.modelId} telemetry actions`,
                        items: [
                          {
                            id: "jump",
                            label: "Open Latest Thread",
                            icon: <Bot size={12} />,
                            onSelect: () => focusAgentStage({ threadId: m.latestThreadId! }),
                          },
                          {
                            id: "copy",
                            label: "Copy Model Telemetry",
                            icon: <Copy size={12} />,
                            onSelect: () => {
                              void copyTextToClipboard(summaryText).then((ok) => {
                                if (mountedRef.current && ok) pushToast("info", `Copied ${m.modelId} telemetry`);
                              });
                            },
                          },
                          {
                            id: "attach",
                            label: "Attach Telemetry to Agent",
                            icon: <Bot size={12} />,
                            onSelect: () => {
                              attachContextChip({
                                id: `telemetry:model:${m.modelId}`,
                                kind: "target",
                                label: `@model:${m.modelId.slice(0, 22)}`,
                                detail: `${m.turns} turns · ${m.totalTokens.toLocaleString()} tok`,
                                payload: summaryText,
                              });
                              focusAgentStage();
                            },
                          },
                        ],
                      });
                    }}
                    style={{
                      padding: "6px 8px",
                      display: "flex",
                      flexDirection: "column",
                      gap: 4,
                      textAlign: "left",
                    }}
                  >
                    {rowBody}
                  </button>
                ) : (
                  <div
                    key={m.modelId}
                    style={{
                      padding: "6px 8px",
                      borderRadius: 5,
                      background: "var(--bg-canvas)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 4,
                    }}
                  >
                    {rowBody}
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* Charts Row 1: Turn Token/Cache History & Tool Reliability */}
        <div
          id="telemetry-models"
          tabIndex={-1}
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(320px * var(--ui-zoom, 1)), 100%), 1fr))",
            gap: 12,
          }}
        >
          {/* Recent Turns Token & Cache Breakdown */}
          <section
            aria-label="Recent agent turn token and cache breakdown"
            style={{
              padding: 12,
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 10,
              minWidth: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <span className="eyebrow">Recent Turns · Token &amp; Cache Efficiency</span>
              <span
                className="mono"
                style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexWrap: "wrap" }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <span aria-hidden="true" style={{ width: 8, height: 8, borderRadius: 2, background: "var(--sev-low)" }} />
                  Cached
                </span>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <span aria-hidden="true" style={{ width: 8, height: 8, borderRadius: 2, background: "var(--accent-gold)" }} />
                  Prompt
                </span>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <span aria-hidden="true" style={{ width: 8, height: 8, borderRadius: 2, background: "var(--agent-think)" }} />
                  Output
                </span>
              </span>
            </div>

            {summary.recentTurns.length === 0 ? (
              <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: "12px 0" }}>
                Run an Agent turn or Swarm lane to visualize per-turn token, cache-hit, and throughput telemetry.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                {summary.recentTurns.map((pt, idx) => {
                  const uncachedPrompt = Math.max(0, pt.promptTokens - pt.cachedTokens);
                  const cachedW = (pt.cachedTokens / maxTurnTokens) * 100;
                  const uncachedW = (uncachedPrompt / maxTurnTokens) * 100;
                  const outW = (pt.completionTokens / maxTurnTokens) * 100;
                  return (
                    <button
                      key={`${pt.threadId}:${pt.id}`}
                      type="button"
                      className="ide-card-btn"
                      aria-label={`Jump to thread ${pt.threadTitle}, ${pt.totalTokens.toLocaleString()} tokens${pt.tokensPerSec ? `, ${pt.tokensPerSec} tokens per second` : ""}`}
                      onClick={() => {
                        focusAgentStage({ threadId: pt.threadId });
                        announce(`Opened thread ${pt.threadTitle}`);
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const turnText = `Turn #${idx + 1} (${pt.threadTitle} · ${pt.modelId}): ${pt.totalTokens.toLocaleString()} tok (${pt.promptTokens.toLocaleString()} prompt, ${pt.cachedTokens.toLocaleString()} cached, ${pt.completionTokens.toLocaleString()} completion)${pt.tokensPerSec ? ` · ${pt.tokensPerSec} tok/s` : ""}`;
                        setTelemetryCtx({
                          x: e.clientX,
                          y: e.clientY,
                          label: `Turn #${idx + 1} telemetry actions`,
                          items: [
                            {
                              id: "jump",
                              label: `Open Thread: ${pt.threadTitle}`,
                              icon: <Bot size={12} />,
                              onSelect: () => focusAgentStage({ threadId: pt.threadId }),
                            },
                            {
                              id: "copy",
                              label: "Copy Turn Telemetry",
                              icon: <Copy size={12} />,
                              onSelect: () => {
                                void copyTextToClipboard(turnText).then((ok) => {
                                  if (mountedRef.current && ok) pushToast("info", "Copied turn telemetry");
                                });
                              },
                            },
                          ],
                        });
                      }}
                      title={`Jump to "${pt.threadTitle}" (${pt.modelId}) · ${pt.promptTokens.toLocaleString()} prompt (${pt.cachedTokens.toLocaleString()} cached) + ${pt.completionTokens.toLocaleString()} completion`}
                      style={{
                        padding: "6px 8px",
                        display: "flex",
                        flexDirection: "column",
                        gap: 4,
                        textAlign: "left",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, rowGap: 2, flexWrap: "wrap", minWidth: 0 }}>
                        <span
                          className="mono"
                          style={{
                            fontSize: "var(--fs-2xs)",
                            color: "var(--ink-primary)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            flex: "1 1 min(calc(90px * var(--ui-zoom, 1)), 100%)",
                            minWidth: 0,
                          }}
                        >
                          #{idx + 1} · {pt.threadTitle}
                        </span>
                        <span
                          className="mono"
                          style={{
                            fontSize: "var(--fs-2xs)",
                            color: "var(--ink-muted)",
                            maxWidth: "100%",
                            overflowWrap: "anywhere",
                          }}
                        >
                          {pt.totalTokens.toLocaleString()} tok
                          {pt.tokensPerSec ? ` · ${pt.tokensPerSec}/s` : ""}
                        </span>
                      </div>
                      <div
                        aria-hidden="true"
                        style={{
                          height: 7,
                          width: "100%",
                          borderRadius: 4,
                          background: "var(--border-strong)",
                          border: "1px solid var(--border-hairline)",
                          overflow: "hidden",
                          display: "flex",
                        }}
                      >
                        {pt.cachedTokens > 0 && (
                          <div style={{ width: `${Math.max(1.5, cachedW)}%`, background: "var(--sev-low)" }} />
                        )}
                        {uncachedPrompt > 0 && (
                          <div style={{ width: `${Math.max(1.5, uncachedW)}%`, background: "var(--accent-gold)" }} />
                        )}
                        {pt.completionTokens > 0 && (
                          <div style={{ width: `${Math.max(1.5, outW)}%`, background: "var(--agent-think)" }} />
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </section>

          {/* Tool Latency & Reliability Breakdown */}
          <section
            aria-label="Tool invocation reliability and average latency"
            style={{
              padding: 12,
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 10,
              minWidth: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <span className="eyebrow">Tool Execution Latency &amp; Reliability</span>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                {summary.toolStats.length > 8
                  ? `Top 8 of ${summary.toolStats.length} tools`
                  : `${summary.toolStats.length} tool${summary.toolStats.length === 1 ? "" : "s"}`}
              </span>
            </div>

            {summary.toolStats.length === 0 ? (
              <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: "12px 0" }}>
                No agent tool invocations recorded yet in this workspace.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {summary.toolStats.slice(0, 8).map((tool) => {
                  const pct = Math.max(4, Math.round((tool.calls / maxToolCalls) * 100));
                  const barColor =
                    tool.error > 0
                      ? "var(--sev-high)"
                      : tool.blocked > 0
                        ? "var(--sev-medium)"
                        : "var(--sev-ok)";
                  return (
                    <button
                      key={tool.toolName}
                      type="button"
                      className="ide-card-btn"
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setTelemetryCtx({
                          x: e.clientX,
                          y: e.clientY,
                          label: `Tool ${tool.toolName} stats actions`,
                          items: [
                            {
                              id: "inspect-tool",
                              label: `Inspect ${tool.toolName} Runs`,
                              icon: <Wrench size={12} />,
                              onSelect: () => {
                                setPendingToolRunsFilter(tool.toolName);
                                if (shellMode === "harness") {
                                  focusHarnessInspectorTab("trajectory");
                                } else {
                                  setBottomOpen(true);
                                  setActiveBottomTab("tool-runs");
                                }
                              },
                            },
                            {
                              id: "copy-tool-stats",
                              label: "Copy Tool Latency Metrics",
                              icon: <Copy size={12} />,
                              onSelect: () => {
                                const line = `${tool.toolName}: ${tool.calls} calls · ${tool.successRatePct}% ok · avg ${tool.avgDurationMs}ms · p50 ${tool.p50Ms}ms · p95 ${tool.p95Ms}ms (${tool.blocked} blk, ${tool.error} err)`;
                                void copyTextToClipboard(line).then((ok) => {
                                  if (!mountedRef.current) return;
                                  pushToast(ok ? "info" : "error", ok ? `Copied ${tool.toolName} stats` : "Copy failed");
                                });
                              },
                            },
                          ],
                        });
                      }}
                      onClick={() => {
                        setPendingToolRunsFilter(tool.toolName);
                        if (shellMode === "harness") {
                          focusHarnessInspectorTab("trajectory");
                        } else {
                          setBottomOpen(true);
                          setActiveBottomTab("tool-runs");
                        }
                        announce(`Opened tool execution history for ${tool.toolName}`, "verbose");
                      }}
                      title={`Inspect ${tool.toolName} runs (${tool.calls}× · avg ${tool.avgDurationMs}ms · p95 ${tool.p95Ms}ms)`}
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 3,
                        minWidth: 0,
                        padding: "5px 7px",
                        textAlign: "left",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, rowGap: 2, flexWrap: "wrap", minWidth: 0, width: "100%" }}>
                        <span
                          className="mono"
                          title={tool.toolName}
                          style={{
                            fontSize: "var(--fs-xs)",
                            color: "var(--ink-primary)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            flex: "1 1 min(calc(90px * var(--ui-zoom, 1)), 100%)",
                            minWidth: 0,
                          }}
                        >
                          {tool.toolName}
                        </span>
                        <span
                          className="mono"
                          style={{
                            fontSize: "var(--fs-2xs)",
                            color: "var(--ink-muted)",
                            maxWidth: "100%",
                            overflowWrap: "anywhere",
                          }}
                        >
                          {tool.calls}× · {tool.successRatePct}% ok · avg {tool.avgDurationMs}ms · p50 {tool.p50Ms}ms · p95 {tool.p95Ms}ms
                          {tool.blocked > 0 && (
                            <span style={{ color: "var(--sev-medium)", fontWeight: 600 }}> · {tool.blocked} blk</span>
                          )}
                          {tool.error > 0 && (
                            <span style={{ color: "var(--sev-critical)", fontWeight: 600 }}> · {tool.error} err</span>
                          )}
                        </span>
                      </div>
                      <div
                        aria-hidden="true"
                        style={{
                          height: 6,
                          width: "100%",
                          borderRadius: 3,
                          background: "var(--border-strong)",
                          border: "1px solid var(--border-hairline)",
                          overflow: "hidden",
                        }}
                      >
                        <div style={{ width: `${pct}%`, height: "100%", background: barColor }} />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </section>
        </div>

        {/* Charts Row 2: Defensive AppSec Posture, SAST Hotspots & Findings Funnel */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(280px * var(--ui-zoom, 1)), 100%), 1fr))",
            gap: 12,
          }}
        >
          <SeverityBreakdownBar
            title="Findings & SAST Severity Distribution"
            counts={severityCounts}
            surface="surface"
            onSelectSeverity={(sev) => {
              if (shellMode === "harness") {
                focusHarnessInspectorTab("swarm");
                announce(`Opened Findings Ledger in Harness Inspector (${sev})`);
              } else {
                openProblemsWithSeverity(sev);
                announce(`Opened Problems filtered to ${sev === "all" ? "all severities" : sev}`);
              }
            }}
          />

          <FileHotspotChart
            hotspots={fileHotspots}
            actionLabel="Open"
            surface="surface"
            onSelectFile={(h) => {
              const sevOrder: Record<string, number> = {
                critical: 0,
                high: 1,
                medium: 2,
                low: 3,
                info: 4,
              };
              const matching = sastDiagnostics
                .filter((d) => (d.relativePath || d.filePath).replace(/\\/g, "/") === h.relativePath)
                .sort(
                  (a, b) =>
                    (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9) ||
                    a.lineNumber - b.lineNumber
                );
              const diag = matching[0];
              if (diag) {
                void openFileAtLine(diag.filePath, diag.lineNumber, diag.column);
              }
            }}
          />

          {/* Findings Triage Funnel */}
          <section
            aria-label="Findings remediation status funnel"
            style={{
              padding: "8px 10px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
              minWidth: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
              <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <ShieldCheck size={10} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                <span>Findings Triage Funnel</span>
              </span>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                {summary.findingsFunnel.total} total
              </span>
            </div>

            {summary.findingsFunnel.total === 0 ? (
              <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                No findings logged yet. Promote a SAST diagnostic or create a finding to track remediation progress.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {funnelStages.map((st) => {
                  const val = summary.findingsFunnel[st.key];
                  const pct = Math.round((val / Math.max(1, summary.findingsFunnel.total)) * 100);
                  const firstInStage = findings.find((f) => {
                    if (f.status === st.key) return true;
                    if (st.key === "draft" && f.status === "triaged") return true;
                    if (st.key === "confirmed" && f.status === "validated") return true;
                    return false;
                  });
                  return (
                    <button
                      key={st.key}
                      type="button"
                      className="ide-card-btn"
                      disabled={val === 0}
                      onClick={() => {
                        if (firstInStage) {
                          openSpecialTab(
                            "finding",
                            `finding:${firstInStage.id}`,
                            `${firstInStage.id.toUpperCase()} · ${firstInStage.title.slice(0, 22)}`,
                            { findingId: firstInStage.id, subtitle: `CVSS ${firstInStage.cvss}` }
                          );
                        } else if (shellMode === "harness") {
                          focusHarnessInspectorTab("changes");
                        } else {
                          setLeftOpen(true);
                          setActiveView("engagement");
                        }
                      }}
                      title={
                        val > 0
                          ? `Inspect ${st.label} finding${val === 1 ? "" : "s"} (${val})`
                          : `No findings in ${st.label}`
                      }
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 3,
                        padding: "4px 6px",
                        textAlign: "left",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap", fontSize: "var(--fs-2xs)", width: "100%" }} className="mono">
                        <span style={{ color: "var(--ink-secondary)" }}>{st.label}</span>
                        <span style={{ color: "var(--ink-primary)", fontWeight: 600 }}>
                          {val} ({pct}%)
                        </span>
                      </div>
                      <div
                        aria-hidden="true"
                        style={{
                          height: 5,
                          width: "100%",
                          borderRadius: 3,
                          background: "var(--border-strong)",
                          border: "1px solid var(--border-hairline)",
                          overflow: "hidden",
                        }}
                      >
                        <div style={{ width: `${val > 0 ? Math.max(4, pct) : 0}%`, height: "100%", background: st.color }} />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </section>

          {/* SAST Baseline Delta, CWE Concentration & Executive Audit Export */}
          <section
            aria-label="SAST baseline delta, CWE concentration, and defensive audit exports"
            style={{
              padding: "8px 10px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
              minWidth: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
              <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <BookmarkCheck size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                <span>Baseline Delta &amp; CWE Posture</span>
              </span>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                {sastBaseline
                  ? `${baselinePart.fresh.length} new · ${baselinePart.baselined.length} baselined`
                  : "No baseline saved"}
              </span>
            </div>

            {cweBreakdown.length === 0 ? (
              <div role="status" style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                <span className="mono">
                  No CWE diagnostics currently flagged. Run a workspace SAST &amp; Web3 sweep or import SARIF 2.1.0 results.
                </span>
                <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="code-action-btn gold"
                    disabled={!workspaceRoot || sastScanRunning}
                    onClick={() => {
                      void refreshWorkspaceSastDiagnostics({ throwOnError: true })
                        .then(() => {
                          const count = useWorkbenchStore.getState().sastDiagnostics.length;
                          pushToast("info", `SAST & Web3 scan complete (${count} diagnostics)`);
                        })
                        .catch((err) => {
                          pushToast("error", `SAST & Web3 scan failed: ${String(err)}`);
                        });
                    }}
                  >
                    {sastScanRunning ? "Scanning…" : "Run SAST & Web3 Sweep"}
                  </button>
                  <button
                    type="button"
                    className="code-action-btn"
                    onClick={() => {
                      if (shellMode === "harness") {
                        focusHarnessInspectorTab("changes");
                      } else {
                        setBottomOpen(true);
                        setActiveBottomTab("problems");
                      }
                    }}
                  >
                    Open Problems / SARIF
                  </button>
                </div>
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                {cweBreakdown.map((row) => (
                  <button
                    key={row.cwe}
                    type="button"
                    className="ide-card-btn"
                    aria-label={`Filter Problems to ${row.maxSeverity} for ${row.cwe}: ${row.count} diagnostic${row.count === 1 ? "" : "s"}`}
                    onClick={() => {
                      if (shellMode === "harness") {
                        focusHarnessInspectorTab("changes");
                        announce(`Opened Changes & SAST inspector (${row.cwe})`);
                      } else {
                        openProblemsWithSeverity(row.maxSeverity, row.cwe);
                        announce(`Opened Problems filtered to ${row.maxSeverity} (${row.cwe})`);
                      }
                    }}
                    title={`${row.cwe}: ${row.count} diagnostic(s) across ${row.rules.join(", ")}`}
                    style={{
                      width: "100%",
                      minWidth: 0,
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      padding: "4px 7px",
                    }}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                      <span className={`sev-badge sev-${row.maxSeverity}`} style={{ flexShrink: 0 }}>
                        <ShieldAlert size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                        {row.cwe}
                      </span>
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-secondary)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {row.rules.join(", ")}
                      </span>
                    </span>
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--ink-primary)", flexShrink: 0 }}>
                      {row.count}
                    </span>
                  </button>
                ))}
              </div>
            )}

            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 5,
                flexWrap: "wrap",
                paddingTop: 6,
                borderTop: "1px solid var(--border-hairline)",
                marginTop: "auto",
              }}
            >
              <button
                ref={auditMdBtnRef}
                type="button"
                className="code-action-btn bordered gold"
                disabled={exportingReport}
                onClick={() => void handleExportExecutiveAudit("markdown")}
                title="Export Executive Defensive Audit report as Markdown (Findings + SAST + Baseline Delta)"
              >
                <Download size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Audit MD</span>
              </button>
              <button
                ref={auditHtmlBtnRef}
                type="button"
                className="code-action-btn bordered"
                disabled={exportingReport}
                onClick={() => void handleExportExecutiveAudit("html")}
                title="Export Executive Defensive Audit report as self-contained HTML"
              >
                <Download size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>HTML</span>
              </button>
              <button
                ref={auditSarifBtnRef}
                type="button"
                className="code-action-btn bordered"
                disabled={exportingReport}
                onClick={() => void handleExportExecutiveAudit("sarif")}
                title="Export Executive Defensive Audit report as SARIF 2.1.0"
              >
                <Download size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>SARIF</span>
              </button>
              <button
                type="button"
                className="code-action-btn bordered"
                style={{ maxWidth: "100%", minWidth: 0, overflow: "hidden" }}
                disabled={!workspaceRoot}
                onClick={() => void openOrCreateWorkspacePolicyFile("rules")}
                title="Open or create .abliteratedrules workspace agent policy"
              >
                <FileCode size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span className="pill-btn-label">.abliteratedrules</span>
              </button>
              <button
                type="button"
                className="code-action-btn bordered"
                style={{ maxWidth: "100%", minWidth: 0, overflow: "hidden" }}
                disabled={!workspaceRoot}
                onClick={() => void openOrCreateWorkspacePolicyFile("ignore")}
                title="Open or create .abliteratedignore SAST suppressions"
              >
                <FileCode size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span className="pill-btn-label">.abliteratedignore</span>
              </button>
            </div>
          </section>
        </div>

        {/* Supply-Chain Inventory & CycloneDX 1.5 SBOM */}
        <section
          id="telemetry-sbom"
          tabIndex={-1}
          ref={sbomSectionRef}
          aria-label="Workspace supply-chain inventory and CycloneDX 1.5 SBOM"
          aria-busy={sbomLoading || sbomExporting}
          style={{
            padding: 14,
            borderRadius: 6,
            background: "var(--bg-surface)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <Package size={13} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
              <span className="eyebrow" style={{ color: "var(--ink-primary)" }}>
                Dependencies &amp; SBOM
              </span>
            </div>
            <span
              role="status"
              aria-live="polite"
              className="mono"
              style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", minWidth: 0 }}
            >
              {sbomInventory
                ? `${sbomInventory.manifestsScanned} manifest${sbomInventory.manifestsScanned === 1 ? "" : "s"} · ${sbomInventory.totalComponents} deps (${sbomInventory.uniquePackages} unique)${sbomInventory.truncated ? " · capped" : ""}`
                : !workspaceRoot
                  ? "Open a workspace folder to inventory dependencies"
                  : !isTauriRuntime()
                    ? "Desktop SBOM inventory available in Tauri runtime"
                    : sbomLoading
                      ? "Scanning workspace manifests…"
                      : sbomError
                        ? "SBOM scan unavailable"
                        : "Ready"}
            </span>
          </div>

          {sbomError && (
            <div role="alert" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--sev-high)", overflowWrap: "anywhere" }}>
              {sbomError}
            </div>
          )}

          {sbomInventory && (
            <>
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(120px * var(--ui-zoom, 1)), 100%), 1fr))",
                  gap: 8,
                }}
              >
                {[
                  { label: "npm", eco: "npm" as SbomEcosystemFilter, value: String(sbomInventory.byEcosystem.npm), tone: "var(--ink-primary)" },
                  { label: "Cargo", eco: "cargo" as SbomEcosystemFilter, value: String(sbomInventory.byEcosystem.cargo), tone: "var(--ink-primary)" },
                  { label: "PyPI", eco: "pypi" as SbomEcosystemFilter, value: String(sbomInventory.byEcosystem.pypi), tone: "var(--ink-primary)" },
                  { label: "Go", eco: "golang" as SbomEcosystemFilter, value: String(sbomInventory.byEcosystem.golang), tone: "var(--ink-primary)" },
                  {
                    label: "Hygiene Flags",
                    eco: "all" as SbomEcosystemFilter,
                    flagged: true,
                    value: String(totalSbomRiskCount(sbomInventory)),
                    tone: totalSbomRiskCount(sbomInventory) > 0 ? "var(--sev-high)" : "var(--sev-ok)",
                    detail:
                      totalSbomRiskCount(sbomInventory) > 0
                        ? `${sbomInventory.riskCounts.wildcard} wild · ${sbomInventory.riskCounts.unpinnedGit} git · ${sbomInventory.riskCounts.cleartextUrl} http`
                        : "0 wildcard/git/http",
                  },
                ].map((tile) => (
                  <button
                    key={tile.label}
                    type="button"
                    className="ide-card-btn"
                    onClick={() => {
                      setSbomViewTab("dependencies");
                      setSbomEcoFilter(tile.eco);
                      setSbomFlaggedOnly(Boolean("flagged" in tile && tile.flagged));
                      announce(`Filtered SBOM dependencies to ${tile.label}`, "verbose");
                    }}
                    title={`Filter SBOM Dependencies to ${tile.label}`}
                    style={{
                      padding: "7px 9px",
                      minWidth: 0,
                      textAlign: "left",
                      display: "flex",
                      flexDirection: "column",
                    }}
                  >
                    <div className="eyebrow">{tile.label}</div>
                    <div
                      className="mono"
                      style={{
                        fontSize: "var(--fs-sm)",
                        color: tile.tone,
                        fontWeight: 600,
                        marginTop: 2,
                      }}
                    >
                      {tile.value}
                    </div>
                    {"detail" in tile && tile.detail && (
                      <div
                        className="mono"
                        title={tile.detail}
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-muted)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {tile.detail}
                      </div>
                    )}
                  </button>
                ))}
              </div>

              {sbomInventory.manifests.length === 0 ? (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                  No supported dependency manifests (package.json, Cargo.toml, pyproject.toml, requirements*.txt, go.mod) found in this workspace.
                </div>
              ) : (
                <>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      flexWrap: "wrap",
                    }}
                  >
                    <div
                      role="tablist"
                      aria-label="SBOM inventory views"
                      onKeyDown={(e) => {
                        const order: Array<"manifests" | "dependencies"> = ["manifests", "dependencies"];
                        const idx = order.indexOf(sbomViewTab);
                        let next: "manifests" | "dependencies" | null = null;
                        if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
                          next = order[(idx + 1) % order.length];
                        } else if (e.key === "Home") {
                          next = order[0];
                        } else if (e.key === "End") {
                          next = order[order.length - 1];
                        }
                        if (next) {
                          e.preventDefault();
                          setSbomViewTab(next);
                          sbomTabRefs.current[next]?.focus();
                        }
                      }}
                      style={{
                        display: "inline-flex",
                        gap: 2,
                        padding: 2,
                        borderRadius: 5,
                        background: "var(--bg-canvas)",
                        border: "1px solid var(--border-hairline)",
                        flexWrap: "wrap",
                        maxWidth: "100%",
                      }}
                    >
                      <button
                        ref={(el) => {
                          sbomTabRefs.current.manifests = el;
                        }}
                        id="sbom-tab-manifests"
                        type="button"
                        role="tab"
                        aria-selected={sbomViewTab === "manifests"}
                        aria-controls={sbomViewTab === "manifests" ? "sbom-panel-manifests" : undefined}
                        tabIndex={sbomViewTab === "manifests" ? 0 : -1}
                        className={`segmented-opt ${sbomViewTab === "manifests" ? "active" : ""}`}
                        onClick={() => setSbomViewTab("manifests")}
                      >
                        Manifests ({sbomInventory.manifests.length})
                      </button>
                      <button
                        ref={(el) => {
                          sbomTabRefs.current.dependencies = el;
                        }}
                        id="sbom-tab-dependencies"
                        type="button"
                        role="tab"
                        aria-selected={sbomViewTab === "dependencies"}
                        aria-controls={sbomViewTab === "dependencies" ? "sbom-panel-dependencies" : undefined}
                        tabIndex={sbomViewTab === "dependencies" ? 0 : -1}
                        className={`segmented-opt ${sbomViewTab === "dependencies" ? "active" : ""}`}
                        onClick={() => setSbomViewTab("dependencies")}
                      >
                        Dependencies ({sbomInventory.totalComponents})
                      </button>
                    </div>
                    {sbomViewTab === "dependencies" && (
                      <span
                        role="status"
                        aria-live="polite"
                        className="mono"
                        style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}
                      >
                        {filteredSbomComponents.length > 100
                          ? `Showing 100 of ${filteredSbomComponents.length} matching`
                          : `${filteredSbomComponents.length} matching`}
                      </span>
                    )}
                  </div>

                  {sbomViewTab === "manifests" ? (
                    <div
                      id="sbom-panel-manifests"
                      role="tabpanel"
                      aria-labelledby="sbom-tab-manifests"
                      tabIndex={0}
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 4,
                        maxHeight: "calc(180px * var(--ui-zoom, 1))",
                        overflowY: "auto",
                        padding: 2,
                        borderRadius: 5,
                      }}
                    >
                      {sbomInventory.manifests.map((m) => (
                        <button
                          key={m.relativePath}
                          type="button"
                          className="ide-card-btn"
                          aria-label={`Open ${m.relativePath} in editor — ${m.ecosystem}, ${m.componentCount} dependenc${m.componentCount === 1 ? "y" : "ies"}, ${m.riskCount} hygiene flag${m.riskCount === 1 ? "" : "s"}`}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            setTelemetryCtx({
                              x: e.clientX,
                              y: e.clientY,
                              label: `Manifest ${m.relativePath} actions`,
                              items: [
                                {
                                  id: "open-manifest",
                                  label: `Open ${pathBasename(m.relativePath)}`,
                                  icon: <FileCode size={12} />,
                                  onSelect: () => void openWorkspaceFileRef(m.relativePath, 1),
                                },
                                {
                                  id: "copy-manifest",
                                  label: "Copy Manifest Path",
                                  icon: <Copy size={12} />,
                                  onSelect: () =>
                                    void copyTextToClipboard(m.relativePath).then((ok) => {
                                      if (!mountedRef.current) return;
                                      pushToast(ok ? "info" : "error", ok ? "Copied manifest path" : "Copy failed");
                                    }),
                                },
                              ],
                            });
                          }}
                          onClick={() => {
                            void openWorkspaceFileRef(m.relativePath, 1);
                            announce(`Opened ${m.relativePath} in editor`);
                          }}
                          title={`Open ${m.relativePath} (${m.componentCount} dependencies, ${m.riskCount} hygiene flag${m.riskCount === 1 ? "" : "s"})`}
                          style={{
                            width: "100%",
                            minWidth: 0,
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            flexWrap: "wrap",
                            columnGap: 8,
                            rowGap: 4,
                            padding: "5px 8px",
                          }}
                        >
                          <span
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 6,
                              flex: "1 1 min(calc(140px * var(--ui-zoom, 1)), 100%)",
                              minWidth: 0,
                            }}
                          >
                            <FileCode size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                            <span
                              className="mono"
                              style={{
                                fontSize: "var(--fs-xs)",
                                color: "var(--ink-primary)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {m.relativePath}
                            </span>
                          </span>
                          <span
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 6,
                              flexWrap: "wrap",
                              maxWidth: "100%",
                              marginLeft: "auto",
                              flexShrink: 0,
                            }}
                          >
                            <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>{m.ecosystem}</span>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                              {m.componentCount} dep{m.componentCount === 1 ? "" : "s"}
                            </span>
                            {m.riskCount > 0 && (
                              <span className="sev-badge sev-high">
                                {m.riskCount} flag{m.riskCount === 1 ? "" : "s"}
                              </span>
                            )}
                          </span>
                        </button>
                      ))}
                    </div>
                  ) : (
                    <div
                      id="sbom-panel-dependencies"
                      role="tabpanel"
                      aria-labelledby="sbom-tab-dependencies"
                      style={{ display: "flex", flexDirection: "column", gap: 8 }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <div
                          style={{
                            position: "relative",
                            display: "flex",
                            alignItems: "center",
                            flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)",
                            minWidth: 0,
                          }}
                        >
                          <input
                            ref={sbomQueryInputRef}
                            type="text"
                            className="field-input"
                            aria-label="Filter SBOM dependencies by package name, PURL, or manifest"
                            placeholder="Filter package, PURL, or manifest…"
                            value={sbomQuery}
                            onChange={(e) => setSbomQuery(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Escape" && sbomQuery) {
                                e.preventDefault();
                                e.stopPropagation();
                                e.nativeEvent.stopPropagation();
                                setSbomQuery("");
                              }
                            }}
                            style={{
                              width: "100%",
                              minWidth: 0,
                              paddingRight: sbomQuery ? "calc(26px * var(--ui-zoom, 1))" : undefined,
                            }}
                          />
                          {sbomQuery && (
                            <button
                              type="button"
                              className="icon-btn"
                              aria-label="Clear SBOM dependency search"
                              title="Clear search (Esc)"
                              onClick={() => {
                                setSbomQuery("");
                                restoreFocusSafe(
                                  () => sbomQueryInputRef.current,
                                  () => sbomTabRefs.current.dependencies
                                );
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
                        <div
                          role="group"
                          aria-label="Filter SBOM dependencies by ecosystem"
                          style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%" }}
                        >
                          {(
                            [
                              { id: "all", label: "All" },
                              { id: "npm", label: "npm" },
                              { id: "cargo", label: "Cargo" },
                              { id: "pypi", label: "PyPI" },
                              { id: "golang", label: "Go" },
                            ] as const
                          ).map((opt) => (
                            <button
                              key={opt.id}
                              type="button"
                              className={`code-action-btn bordered ${sbomEcoFilter === opt.id ? "gold" : ""}`}
                              aria-pressed={sbomEcoFilter === opt.id}
                              onClick={() => setSbomEcoFilter(opt.id)}
                            >
                              {opt.label}
                            </button>
                          ))}
                        </div>
                        <button
                          type="button"
                          className={`code-action-btn bordered ${sbomFlaggedOnly ? "gold" : ""}`}
                          aria-pressed={sbomFlaggedOnly}
                          aria-label={`Filter to flagged dependencies only (${flaggedSbomComponentCount} flagged)`}
                          onClick={() => setSbomFlaggedOnly((v) => !v)}
                        >
                          <ShieldAlert size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>Flagged ({flaggedSbomComponentCount})</span>
                        </button>
                      </div>

                      {filteredSbomComponents.length === 0 ? (
                        <div
                          role="status"
                          className="mono"
                          style={{
                            fontSize: "var(--fs-xs)",
                            color: "var(--ink-muted)",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                            flexWrap: "wrap",
                          }}
                        >
                          <span>No dependencies match the active SBOM filter.</span>
                          {(sbomQuery || sbomEcoFilter !== "all" || sbomFlaggedOnly) && (
                            <button
                              type="button"
                              className="code-action-btn bordered"
                              onClick={() => {
                                setSbomQuery("");
                                setSbomEcoFilter("all");
                                setSbomFlaggedOnly(false);
                                announce("Cleared SBOM dependency filters");
                                restoreFocusSafe(
                                  () => sbomQueryInputRef.current,
                                  () => sbomTabRefs.current.dependencies
                                );
                              }}
                            >
                              Clear Filters
                            </button>
                          )}
                        </div>
                      ) : (
                        <div
                          role="region"
                          aria-label="Filtered workspace SBOM dependencies"
                          tabIndex={0}
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                            maxHeight: "calc(220px * var(--ui-zoom, 1))",
                            overflowY: "auto",
                            padding: 2,
                            borderRadius: 5,
                          }}
                        >
                          {filteredSbomComponents.slice(0, 100).map((c, idx) => (
                            <div
                              key={`${c.ecosystem}:${c.name}:${c.manifestPath}:${c.lineNumber}:${idx}`}
                              style={{ display: "flex", alignItems: "center", gap: 4, minWidth: 0 }}
                            >
                              <button
                                type="button"
                                className="ide-card-btn"
                                aria-label={`Jump to ${c.name} version ${c.version} in ${c.manifestPath} line ${c.lineNumber}${c.riskFlags.length > 0 ? `, flagged: ${c.riskFlags.join(", ")}` : ""}`}
                                title={`${c.purl} — Open ${c.manifestPath}:${c.lineNumber}`}
                                onContextMenu={(e) => {
                                  e.preventDefault();
                                  e.stopPropagation();
                                  setTelemetryCtx({
                                    x: e.clientX,
                                    y: e.clientY,
                                    label: `Dependency ${c.name} actions`,
                                    items: [
                                      {
                                        id: "open-dep",
                                        label: `Open ${pathBasename(c.manifestPath)}:${c.lineNumber}`,
                                        icon: <FileCode size={12} />,
                                        onSelect: () => void openWorkspaceFileRef(c.manifestPath, c.lineNumber),
                                      },
                                      {
                                        id: "copy-purl",
                                        label: "Copy Package PURL",
                                        icon: <Copy size={12} />,
                                        onSelect: () =>
                                          void copyTextToClipboard(c.purl || `${c.name}@${c.version}`).then((ok) => {
                                            if (!mountedRef.current) return;
                                            pushToast(ok ? "info" : "error", ok ? `Copied ${c.name} PURL` : "Copy failed");
                                          }),
                                      },
                                      {
                                        id: "ask-agent-dep",
                                        label: "Audit Dependency in Agent",
                                        icon: <Bot size={12} />,
                                        onSelect: () => {
                                          attachContextChip({
                                            id: `sbom-dep:${c.ecosystem}:${c.name}:${c.version}`,
                                            kind: "file",
                                            label: `@dep:${c.name}`,
                                            detail: `${c.manifestPath}:${c.lineNumber}`,
                                            payload: `Dependency: ${c.name} ${c.version} (${c.ecosystem})\nPURL: ${c.purl}\nManifest: ${c.manifestPath}:${c.lineNumber}\nRisk flags: ${c.riskFlags.join(", ") || "none"}`,
                                          });
                                          seedComposerDraft(
                                            `Audit dependency ${c.name} (${c.version}, ${c.ecosystem}) declared at ${c.manifestPath}:${c.lineNumber} for known security or supply-chain risks.`
                                          );
                                          focusAgentStage();
                                        },
                                      },
                                    ],
                                  });
                                }}
                                onClick={() => {
                                  void openWorkspaceFileRef(c.manifestPath, c.lineNumber);
                                  announce(`Opened ${c.manifestPath} line ${c.lineNumber}`);
                                }}
                                style={{
                                  flex: 1,
                                  minWidth: 0,
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "space-between",
                                  flexWrap: "wrap",
                                  columnGap: 8,
                                  rowGap: 4,
                                  padding: "5px 8px",
                                }}
                              >
                                <span
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: 6,
                                    flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)",
                                    minWidth: 0,
                                  }}
                                >
                                  <span
                                    className="mono"
                                    style={{
                                      fontSize: "var(--fs-xs)",
                                      fontWeight: 600,
                                      color: "var(--ink-primary)",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {c.name}
                                  </span>
                                  <span
                                    className="mono"
                                    style={{
                                      fontSize: "var(--fs-2xs)",
                                      color: "var(--ink-secondary)",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                      maxWidth: "min(calc(120px * var(--ui-zoom, 1)), 45%)",
                                    }}
                                  >
                                    {c.version}
                                  </span>
                                </span>
                                <span
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: 5,
                                    flexWrap: "wrap",
                                    minWidth: 0,
                                    maxWidth: "100%",
                                    marginLeft: "auto",
                                    flexShrink: 0,
                                  }}
                                >
                                  <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>{c.ecosystem}</span>
                                  <span
                                    className="mono"
                                    style={{
                                      fontSize: "var(--fs-2xs)",
                                      color: "var(--ink-secondary)",
                                      maxWidth: "min(calc(160px * var(--ui-zoom, 1)), 100%)",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {c.manifestPath}:{c.lineNumber}
                                  </span>
                                  {c.isLocalWorkspace && (
                                    <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>Local</span>
                                  )}
                                  {c.riskFlags.map((flag) => (
                                    <span key={flag} className="sev-badge sev-high">
                                      {flag}
                                    </span>
                                  ))}
                                </span>
                              </button>
                              <button
                                type="button"
                                className="icon-btn"
                                style={{
                                  width: "calc(24px * var(--ui-zoom, 1))",
                                  height: "calc(24px * var(--ui-zoom, 1))",
                                  flexShrink: 0,
                                }}
                                aria-label={`Copy PURL for ${c.name}`}
                                title={`Copy PURL: ${c.purl}`}
                                onClick={() => void handleCopySbomPurl(c.name, c.purl)}
                              >
                                <Copy size={11} aria-hidden="true" />
                              </button>
                            </div>
                          ))}
                          {filteredSbomComponents.length > 100 && (
                            <div
                              role="status"
                              className="mono"
                              style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", padding: "4px 6px" }}
                            >
                              Showing first 100 of {filteredSbomComponents.length} dependencies — narrow with search or export CycloneDX 1.5 JSON for the full list.
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </>
              )}
            </>
          )}

          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <button
              ref={sbomExportBtnRef}
              type="button"
              className="pill-btn gold-outline"
              disabled={!workspaceRoot || !isTauriRuntime() || sbomExporting}
              title="Export standards-compliant CycloneDX 1.5 JSON SBOM for this workspace"
              onClick={() => void handleExportSbom()}
            >
              <Download size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">
                {sbomExporting ? "Exporting SBOM…" : "Export CycloneDX 1.5 JSON"}
              </span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={!sbomInventory}
              title="Copy Markdown supply-chain inventory summary to clipboard"
              onClick={() => void handleCopySbomSummary()}
            >
              <Copy size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Copy Summary</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={!sbomInventory}
              aria-label="Attach workspace SBOM to Agent context"
              title="Attach bounded @SBOM dependency & risk inventory to the Right Agent Dock"
              onClick={handleAttachSbomToAgent}
            >
              <Bot size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">→ Agent (@SBOM)</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={!sbomInventory}
              aria-label="Attach workspace SBOM and draft a supply-chain security audit in Agent Dock"
              title="Attach @SBOM and draft a defensive supply-chain pinning & manifest hygiene audit in Agent Dock"
              onClick={handleDraftSbomAuditInAgent}
            >
              <ShieldCheck size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Draft SBOM Audit</span>
            </button>
            <button
              ref={sbomRescanBtnRef}
              type="button"
              className="pill-btn"
              disabled={!workspaceRoot || !isTauriRuntime() || sbomLoading}
              title="Rescan workspace manifests for dependency inventory"
              onClick={() => void loadSbom({ restoreTrigger: true })}
            >
              <RefreshCw
                size={11}
                aria-hidden="true"
                className={sbomLoading ? "spin" : undefined}
                style={{ flexShrink: 0 }}
              />
              <span className="pill-btn-label">{sbomLoading ? "Scanning…" : "Rescan Manifests"}</span>
            </button>
          </div>
        </section>

        {/* Storage, Cache & Log Hygiene Control Panel */}
        <section
          id="telemetry-storage"
          tabIndex={-1}
          aria-label="Storage, cache, and log hygiene controls"
          aria-busy={storageLoading || storageBusyAction !== null}
          style={{
            padding: 14,
            borderRadius: 6,
            background: "var(--bg-surface)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <HardDrive size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              <span className="eyebrow" style={{ color: "var(--ink-primary)" }}>
                Local Storage &amp; Log Hygiene
              </span>
            </div>
            <span
              role="status"
              aria-live="polite"
              className="mono"
              style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", minWidth: 0, overflowWrap: "anywhere" }}
            >
              {storageStats
                ? `Total on disk: ${formatBytes(storageStats.totalDiskBytes)}`
                : isTauriRuntime()
                  ? storageLoading
                    ? "Measuring storage…"
                    : "Storage stats unavailable"
                  : "Storage stats available in desktop app"}
            </span>
          </div>

          {storageStats && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(150px * var(--ui-zoom, 1)), 100%), 1fr))",
                gap: 8,
              }}
            >
              {[
                { label: "Database", value: formatBytes(storageStats.dbBytes) },
                { label: "WAL Sidecar", value: formatBytes(storageStats.walBytes) },
                { label: "Checkpoints", value: `${storageStats.checkpointCount} (${formatBytes(storageStats.checkpointPayloadBytes)})` },
                { label: "Reverted Checkpoints", value: String(storageStats.revertedCheckpointCount) },
                { label: "Workspaces Saved", value: String(storageStats.workspaceCount) },
                { label: "In-Memory Logs", value: `${httpRecords.length} HTTP, ${auditLogs.length} Audit` },
              ].map((tile) => (
                <div
                  key={tile.label}
                  style={{
                    padding: "7px 9px",
                    borderRadius: 4,
                    background: "var(--bg-canvas)",
                    border: "1px solid var(--border-hairline)",
                    minWidth: 0,
                  }}
                >
                  <div className="eyebrow">{tile.label}</div>
                  <div
                    className="mono"
                    title={tile.value}
                    style={{
                      fontSize: "var(--fs-xs)",
                      color: "var(--ink-primary)",
                      fontWeight: 600,
                      marginTop: 2,
                      overflowWrap: "anywhere",
                    }}
                  >
                    {tile.value}
                  </div>
                </div>
              ))}
            </div>
          )}

          {pendingHygieneAction && (
            <div
              id="telemetry-hygiene-confirm"
              role="alert"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  const action = pendingHygieneAction;
                  setPendingHygieneAction(null);
                  restoreFocusSafe(
                    () =>
                      action === "prune"
                        ? pruneBtnRef.current
                        : action === "http"
                          ? clearHttpBtnRef.current
                          : clearAuditBtnRef.current,
                    () => refreshStatsBtnRef.current
                  );
                }
              }}
              style={{
                padding: "7px 9px",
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
                {pendingHygieneAction === "prune"
                  ? "Permanently prune reverted file checkpoints?"
                  : pendingHygieneAction === "http"
                    ? `Clear all ${httpRecords.length} captured HTTP session record(s)?`
                    : `Clear all ${auditLogs.length} agent & scope audit log entries?`}
              </span>
              <div style={{ display: "inline-flex", gap: 5, flexWrap: "wrap", flexShrink: 0 }}>
                <button
                  type="button"
                  className="pill-btn"
                  autoFocus
                  onClick={() => {
                    const action = pendingHygieneAction;
                    setPendingHygieneAction(null);
                    restoreFocusSafe(
                      () =>
                        action === "prune"
                          ? pruneBtnRef.current
                          : action === "http"
                            ? clearHttpBtnRef.current
                            : clearAuditBtnRef.current,
                      () => refreshStatsBtnRef.current
                    );
                  }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="pill-btn danger"
                  onClick={() => {
                    const action = pendingHygieneAction;
                    setPendingHygieneAction(null);
                    if (action === "prune") {
                      void handlePruneReverted();
                    } else if (action === "http") {
                      clearHttpRecords();
                      void loadStorage();
                      announce("Cleared HTTP session history");
                      restoreFocusSafe(() => refreshStatsBtnRef.current);
                    } else if (action === "audit") {
                      clearAuditLogs();
                      void loadStorage();
                      announce("Cleared audit log buffer");
                      restoreFocusSafe(() => refreshStatsBtnRef.current);
                    }
                  }}
                >
                  {pendingHygieneAction === "prune" ? "Confirm Prune" : "Confirm Clear"}
                </button>
              </div>
            </div>
          )}

          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <button
              ref={compactBtnRef}
              type="button"
              className="pill-btn gold-outline"
              disabled={!isTauriRuntime() || storageBusyAction !== null}
              title="Compact local database and reclaim unused disk space"
              onClick={() => void handleCompactDb()}
            >
              <Database size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">
                {storageBusyAction === "compact" ? "Compacting…" : "Compact Database"}
              </span>
            </button>
            <button
              ref={pruneBtnRef}
              type="button"
              className="pill-btn"
              aria-expanded={pendingHygieneAction === "prune"}
              aria-controls={pendingHygieneAction === "prune" ? "telemetry-hygiene-confirm" : undefined}
              disabled={!isTauriRuntime() || storageBusyAction !== null || !storageStats || storageStats.revertedCheckpointCount === 0}
              title="Prune already-reverted agent file edit checkpoints"
              onClick={() => setPendingHygieneAction((cur) => (cur === "prune" ? null : "prune"))}
            >
              <Trash2 size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">
                {storageBusyAction === "prune"
                  ? "Pruning…"
                  : `Prune Reverted Checkpoints (${storageStats?.revertedCheckpointCount ?? 0})`}
              </span>
            </button>
            <button
              ref={clearHttpBtnRef}
              type="button"
              className="pill-btn"
              aria-expanded={pendingHygieneAction === "http"}
              aria-controls={pendingHygieneAction === "http" ? "telemetry-hygiene-confirm" : undefined}
              disabled={httpRecords.length === 0}
              title={`Clear all ${httpRecords.length} session HTTP records`}
              onClick={() => setPendingHygieneAction((cur) => (cur === "http" ? null : "http"))}
            >
              <Trash2 size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Clear HTTP History ({httpRecords.length})</span>
            </button>
            <button
              ref={clearAuditBtnRef}
              type="button"
              className="pill-btn"
              aria-expanded={pendingHygieneAction === "audit"}
              aria-controls={pendingHygieneAction === "audit" ? "telemetry-hygiene-confirm" : undefined}
              disabled={auditLogs.length === 0}
              title={`Clear all ${auditLogs.length} agent and scope audit logs`}
              onClick={() => setPendingHygieneAction((cur) => (cur === "audit" ? null : "audit"))}
            >
              <Trash2 size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Clear Audit Log ({auditLogs.length})</span>
            </button>
            <button
              ref={exportAuditCsvBtnRef}
              type="button"
              className="pill-btn"
              disabled={auditLogs.length === 0 || exportingReport}
              title="Export compliance audit log as OWASP-neutralized CSV"
              onClick={() => void handleExportAuditLog("csv")}
            >
              <Download size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Export Audit CSV</span>
            </button>
            <button
              ref={exportAuditJsonBtnRef}
              type="button"
              className="pill-btn"
              disabled={auditLogs.length === 0 || exportingReport}
              title="Export structured compliance audit log as JSON"
              onClick={() => void handleExportAuditLog("json")}
            >
              <Download size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Export Audit JSON</span>
            </button>
          </div>
        </section>
      </div>
      <ContextMenu
        open={Boolean(telemetryCtx)}
        x={telemetryCtx?.x ?? 0}
        y={telemetryCtx?.y ?? 0}
        items={telemetryCtx?.items ?? []}
        ariaLabel={telemetryCtx?.label ?? "Telemetry item actions"}
        onClose={() => setTelemetryCtx(null)}
      />
    </div>
  );
};
