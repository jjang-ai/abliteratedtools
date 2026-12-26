// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { ActivityViewId, ThemeId } from "@abliterated/contracts";
import { ipc } from "@/lib/ipc";
import { getFocusedVisibleEditorTab, useWorkbenchStore } from "@/stores/useWorkbenchStore";

/**
 * Unified command dispatcher shared by:
 * 1. Native macOS / desktop system menu bar (`menu:action` Tauri events)
 * 2. Command Palette, global keyboard shortcuts, and Titlebar / Shell actions
 */
export function dispatchWorkbenchMenuAction(actionId: string): void {
  const st = useWorkbenchStore.getState();
  const ensureIdeMode = () => {
    if (useWorkbenchStore.getState().shellMode === "harness") {
      useWorkbenchStore.getState().setShellMode("ide");
    }
  };

  switch (actionId) {
    case "open-about":
    case "help:open-about":
      st.openSettingsAtSection("about");
      return;
    case "check-updates":
    case "help:check-updates":
      st.openSettingsAtSection("about");
      void st.checkForAppUpdates({ manual: true });
      return;
    case "open-settings":
      st.openSpecialTab("settings", "special:settings", "Settings", { subtitle: "Preferences & Security" });
      return;
    case "open-language":
      st.openSettingsAtSection("appearance");
      return;
    case "open-permissions":
      st.openSettingsAtSection("system");
      return;
    case "open-keybindings":
      st.openSettingsAtSection("keybindings");
      return;
    case "new-file":
      if (!st.workspaceRoot) {
        st.pushToast("info", "Open a workspace folder first to create a file");
        return;
      }
      st.setNewFilePromptOpen(true);
      return;
    case "open-workspace":
      void ipc
        .pickWorkspaceFolders()
        .then((folders) => {
          if (folders.length > 0) {
            void useWorkbenchStore.getState().addWorkspaceFolders(folders, { switchToFirst: true });
          }
        })
        .catch((err) => {
          useWorkbenchStore.getState().pushToast("error", `Failed picking workspace: ${String(err)}`);
        });
      return;
    case "save-file": {
      if (st.shellMode === "harness" && !st.harnessPeekOpen) {
        st.pushToast("info", "No visible editor file in Pure Harness — open Peek to save files");
        return;
      }
      const targetTab = getFocusedVisibleEditorTab(st);
      if (targetTab?.kind === "editor" && targetTab.filePath) {
        void st.saveFocusedEditorTab();
      } else {
        st.pushToast("info", "No active editor file to save");
      }
      return;
    }
    case "save-all":
      void st.saveAllDirtyTabs();
      return;
    case "close-tab":
      if (st.shellMode === "harness") {
        if (!st.harnessPeekOpen) {
          return;
        }
        if (st.newFilePromptOpen) {
          st.setNewFilePromptOpen(false);
          return;
        }
        if (st.activeTabId) {
          const targetCloseId =
            st.splitTabId && st.focusedEditorPane === "split" ? st.splitTabId : st.activeTabId;
          st.requestCloseTab(targetCloseId);
        } else {
          st.setHarnessPeekOpen(false);
        }
        return;
      }
      if (st.newFilePromptOpen) {
        st.setNewFilePromptOpen(false);
        return;
      }
      if (st.activeTabId) {
        const targetCloseId =
          st.splitTabId && st.focusedEditorPane === "split" ? st.splitTabId : st.activeTabId;
        st.requestCloseTab(targetCloseId);
      }
      return;
    case "reopen-closed-tab":
      st.reopenLastClosedTab();
      return;
    case "export-report-md":
      void st.exportExecutiveDefensiveReport("markdown");
      return;
    case "export-report-html":
      void st.exportExecutiveDefensiveReport("html");
      return;
    case "export-report-sarif":
      void st.exportExecutiveDefensiveReport("sarif");
      return;
    case "export-sbom":
      void st.exportWorkspaceSbomCyclonedx();
      return;
    case "find-in-files":
      ensureIdeMode();
      st.setLeftOpen(true);
      st.setActiveView("search");
      return;
    case "go-to-symbol": {
      if (st.shellMode === "harness" && !st.harnessPeekOpen) {
        st.pushToast("info", "Open a file in Peek or switch to IDE mode first to jump to symbols");
        return;
      }
      const focused = getFocusedVisibleEditorTab(st);
      if (focused?.kind === "editor") {
        st.setSymbolOutlineOpen(true);
      } else {
        st.pushToast("info", "Open a code or Markdown file first to jump to symbols");
      }
      return;
    }
    case "command-palette":
      st.setCommandPaletteOpen(true);
      return;
    case "toggle-left":
      st.setLeftOpen(!st.leftOpen);
      return;
    case "toggle-bottom":
      if (st.shellMode === "harness") {
        st.setShellMode("ide");
        st.setBottomOpen(true);
      } else {
        st.setBottomOpen(!st.bottomOpen);
      }
      return;
    case "toggle-right":
      st.setRightOpen(!st.rightOpen);
      return;
    case "split-editor": {
      if (st.splitTabId) {
        ensureIdeMode();
        st.setSplitTab(null);
      } else {
        const editorTabs = st.openTabs.filter((t) => t.kind === "editor");
        if (editorTabs.length === 0) {
          st.pushToast("info", "Open a code file first to split the editor");
          return;
        }
        const activeTab = st.openTabs.find((t) => t.id === st.activeTabId);
        let primaryId = activeTab?.kind === "editor" ? activeTab.id : editorTabs[0].id;
        const candidate =
          editorTabs.find((t) => t.id !== primaryId) ??
          editorTabs[0];
        ensureIdeMode();
        if (activeTab?.kind !== "editor") {
          st.setActiveTab(primaryId);
        }
        st.setSplitTab(candidate.id);
      }
      return;
    }
    case "toggle-harness-mode":
      st.toggleShellMode();
      return;
    case "mode:ide":
      st.setShellMode("ide");
      return;
    case "mode:harness":
      st.setShellMode("harness");
      return;
    case "toggle-zen":
      st.toggleZenMode();
      return;
    case "zoom-in":
      st.updateSettings({ uiZoom: Math.min(130, (st.settings.uiZoom ?? 100) + 5) });
      return;
    case "zoom-out":
      st.updateSettings({ uiZoom: Math.max(80, (st.settings.uiZoom ?? 100) - 5) });
      return;
    case "zoom-reset":
      st.updateSettings({ uiZoom: 100 });
      return;
    case "tab:graph":
    case "agent:launch-swarm":
      st.openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
        subtitle: "Multi-Lane Harness & DAG",
      });
      return;
    case "tab:repeater":
      st.openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
        subtitle: "Scope-Brokered HTTP & Crypto",
      });
      return;
    case "tab:telemetry":
      st.openSpecialTab("telemetry", "special:telemetry", "Telemetry & Data Hub", {
        subtitle: "Security Posture & Benchmarks",
      });
      return;
    case "drawer:processes":
    case "sec:processes":
      if (st.shellMode === "harness") {
        st.focusHarnessInspectorTab("changes");
      } else {
        st.setBottomOpen(true);
        st.setActiveBottomTab("processes");
      }
      void st.refreshBgProcesses();
      return;
    case "sec:engagement":
      if (st.shellMode === "harness") {
        st.focusHarnessInspectorTab("swarm");
      } else {
        st.setLeftOpen(true);
        st.setActiveView("engagement");
      }
      return;
    case "drawer:terminal":
      ensureIdeMode();
      st.setBottomOpen(true);
      st.setActiveBottomTab("terminal");
      return;
    case "drawer:problems":
      if (st.shellMode === "harness") {
        st.focusHarnessInspectorTab("changes");
      } else {
        st.setBottomOpen(true);
        st.setActiveBottomTab("problems");
      }
      return;
    case "drawer:proxy":
      if (st.shellMode === "harness") {
        st.openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
          subtitle: "Scope-Brokered HTTP & Crypto",
        });
      } else {
        st.setBottomOpen(true);
        st.setActiveBottomTab("proxy-stream");
      }
      return;
    case "drawer:tools":
      if (st.shellMode === "harness") {
        st.focusHarnessInspectorTab("trajectory");
      } else {
        st.setBottomOpen(true);
        st.setActiveBottomTab("tool-runs");
      }
      return;
    case "agent:web3-audit": {
      if (!st.workspaceRoot) {
        st.pushToast("info", "Open a workspace folder first to run a Web3 / Smart-Contract audit");
        return;
      }
      st.updateActiveAgentConfig({ persona: "protocol-auditor" });
      const web3Prompt =
        "Run web3_detect_stack and web3_security_scan across this workspace, verify critical smart-contract & fixed-point math invariants (rounding, access control, reentrancy, CPI/signer checks, oracle staleness), and scaffold invariant tests for any high-severity issues.";
      const isBusy = Boolean(
        st.activeRunIdsByThread[st.activeThreadId] || st.compactingThreads[st.activeThreadId]
      );
      if (isBusy) {
        st.seedComposerDraft(web3Prompt);
        st.focusAgentStage();
        st.pushToast("info", "Prepared Smart-Contract / Web3 Protocol Audit prompt in composer");
      } else {
        st.focusAgentStage();
        void st.sendUserMessage(web3Prompt);
      }
      return;
    }
    case "agent:new-thread":
      st.createNewThread();
      return;
    case "agent:policy-full-auto":
      void st.setExecutionPolicyEverywhere("full-auto-lab", { unlimitedTurns: true, notify: true });
      return;
    case "agent:policy-semi-auto":
    case "agent:policy-auto-edit":
      void st.setExecutionPolicyEverywhere("auto-in-scope", { notify: true });
      return;
    case "agent:policy-ask":
      void st.setExecutionPolicyEverywhere("ask", { notify: true });
      return;
    case "agent:turns-unlimited":
      st.updateActiveAgentConfig({ maxToolRounds: 0 });
      st.updateSettings({ defaultMaxToolRounds: 0 });
      st.pushToast("success", "Turn limit set to Unlimited (∞)");
      return;
    case "agent:compact":
      void st.compactActiveThread();
      return;
    case "agent:stop": {
      const hasActiveOnCurrent = Boolean(
        st.activeRunIdsByThread[st.activeThreadId] || st.compactingThreads[st.activeThreadId]
      );
      const hasAnyActiveRun =
        Object.values(st.activeRunIdsByThread).some(Boolean) ||
        Object.keys(st.compactingThreads).length > 0;
      const hasActiveSwarm = st.swarmSessions.some(
        (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
      );
      if (!hasAnyActiveRun && !hasActiveSwarm) {
        st.pushToast("info", "No active agent run or swarm to stop");
        return;
      }
      if (hasActiveOnCurrent) {
        st.stopActiveRun();
      } else {
        st.stopAllRuns();
      }
      return;
    }
    case "agent:stop-swarms": {
      const hasActiveSwarm = st.swarmSessions.some(
        (sw) => sw.status === "planning" || sw.status === "running" || sw.status === "synthesizing"
      );
      if (!hasActiveSwarm) {
        st.pushToast("info", "No active swarms to stop");
        return;
      }
      st.stopAllActiveSwarms();
      return;
    }
    case "sec:sast-sweep":
      if (!st.workspaceRoot) {
        st.pushToast("info", "Open a workspace folder first to run a SAST sweep");
        return;
      }
      ensureIdeMode();
      void st
        .refreshWorkspaceSastDiagnostics({ throwOnError: true })
        .then(() => {
          const count = useWorkbenchStore.getState().sastDiagnostics.length;
          useWorkbenchStore.getState().setBottomOpen(true);
          useWorkbenchStore.getState().setActiveBottomTab("problems");
          useWorkbenchStore.getState().pushToast("info", `SAST sweep finished (${count} finding${count === 1 ? "" : "s"})`);
        })
        .catch((err) => {
          useWorkbenchStore.getState().pushToast("error", `SAST sweep failed: ${String(err)}`);
        });
      return;
    case "sec:audit-radar":
      if (!st.workspaceRoot) {
        st.pushToast("info", "Open a workspace folder first to run Attack-Surface & Sink Radar");
        return;
      }
      if (st.shellMode === "harness") {
        st.focusHarnessInspectorTab("changes");
      } else {
        st.setLeftOpen(true);
        st.setActiveView("scanners");
      }
      void st.runAuditRadarScanInStore();
      return;
    case "sec:toggle-proxy":
      st.toggleProxyRunning();
      return;
    case "window:reset-layout":
      st.resetLayout();
      st.pushToast("info", "Reset workbench panel geometry");
      return;
    case "ext:x-dealignai":
      ipc.openExternalUrl("https://x.com/dealignai").catch((err) => {
        st.pushToast("error", `Failed opening link: ${String(err)}`);
      });
      return;
    case "ext:dealign-site":
      ipc.openExternalUrl("https://dealign.ai").catch((err) => {
        st.pushToast("error", `Failed opening link: ${String(err)}`);
      });
      return;
    case "ext:github":
      ipc.openExternalUrl("https://github.com/jjang-ai/abliteratedtools").catch((err) => {
        st.pushToast("error", `Failed opening link: ${String(err)}`);
      });
      return;
    default:
      break;
  }

  if (actionId.startsWith("view:")) {
    const view = actionId.slice("view:".length) as ActivityViewId;
    if (view === "workspaces" && st.shellMode === "harness") {
      st.setLeftOpen(true);
      return;
    }
    ensureIdeMode();
    st.setLeftOpen(true);
    st.setActiveView(view);
    return;
  }

  if (actionId.startsWith("theme:")) {
    const themeId = actionId.slice("theme:".length) as ThemeId;
    st.updateSettings({ themeId });
    st.announce(`Switched theme to ${themeId}`);
  }
}
