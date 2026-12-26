// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useMemo, useRef, useState } from "react";
import { Bookmark, Clock, Command, FileCode, FileDiff, Globe, Hash, Keyboard, ListTree, Palette, Radar, Settings, SlidersHorizontal, Terminal, X } from "lucide-react";
import { useShallow } from "zustand/react/shallow";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { PROVIDER_PRESETS } from "@abliterated/contracts";
import { ipc, type GlobalSearchHit, type WorkspaceSymbol } from "@/lib/ipc";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";
import { joinPath, pathsEqualCrossPlatform, relativeToRoot, resolvePathWithinRoot } from "@/lib/pathUtils";
import { isMacPlatform } from "@/lib/platform";
import { parseAbliteratedIgnore } from "@/lib/policyAndReports";
import { useI18n } from "@/hooks/useI18n";
import { loadWorkspaceRecentFiles } from "@/lib/recentFiles";
import {
  DEFAULT_KEYBINDINGS,
  formatChordForDisplay,
  resolveChord,
  type KeybindingActionId,
} from "@/lib/keybindings";
import { extractDocumentSymbols, filterDocumentSymbols } from "@/lib/symbolOutline";
import { fuzzyScore } from "@/lib/fuzzyMatch";
import {
  formatEditorNavLabel,
  peekEffectiveEditorNavBack,
  peekEditorNavForward,
} from "@/lib/editorNavigation";
import {
  EDITOR_LANGUAGES,
  formatEditorBuffer,
  getEditorLanguageLabel,
} from "@/lib/editorLanguages";
import {
  buildBookmarksContextPayload,
  clampLineToBuffer,
  loadWorkspaceBookmarks,
} from "@/lib/bookmarks";
import {
  convertBufferIndentation,
  deduplicateBufferLines,
  joinBufferLines,
  minifyJsonBuffer,
  removeBlankBufferLines,
  reverseBufferLines,
  sortBufferLines,
  sortJsonKeysBuffer,
  transformBufferCase,
  trimTrailingWhitespaceBuffer,
  type BufferTransformResult,
} from "@/lib/editorTransforms";
import { listComparableEditorTabs } from "@/lib/editorCompare";
import { LANGUAGE_OPTIONS } from "@/lib/i18n";
import { isImeComposing } from "@/lib/ime";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { loadWorkspaceSastBaseline } from "@/lib/sastBaseline";
import {
  evaluateWorkspacePosture,
  formatPostureAgentContext,
  formatPostureMarkdown,
} from "@/lib/postureGate";

const PALETTE_MRU_KEY = "abliterated.palette.mru.v1";

function loadRecentCmdIds(): string[] {
  try {
    const raw = window.localStorage.getItem(PALETTE_MRU_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((x): x is string => typeof x === "string" && x.startsWith("cmd:")).slice(0, 5);
  } catch {
    return [];
  }
}

function saveRecentCmdIds(ids: string[]): void {
  try {
    window.localStorage.setItem(PALETTE_MRU_KEY, JSON.stringify(ids.slice(0, 5)));
  } catch {
    // ignore storage quota errors
  }
}

interface PaletteItem {
  id: string;
  group: string;
  label: string;
  detail: string;
  keepOpen?: boolean;
  restoreFocus?: boolean;
  run: () => void;
}

export const CommandPalette: React.FC = () => {
  const commandPaletteOpen = useWorkbenchStore((s) => s.commandPaletteOpen);
  const [stayMountedForFocusRestore, setStayMountedForFocusRestore] = useState(false);

  useEffect(() => {
    if (commandPaletteOpen) {
      setStayMountedForFocusRestore(true);
    }
  }, [commandPaletteOpen]);

  if (!commandPaletteOpen && !stayMountedForFocusRestore) {
    return null;
  }

  return (
    <CommandPaletteBody
      onFocusRestoreDone={() => setStayMountedForFocusRestore(false)}
    />
  );
};

const CommandPaletteBody: React.FC<{ onFocusRestoreDone: () => void }> = ({
  onFocusRestoreDone,
}) => {
  const { t } = useI18n();
  const {
    commandPaletteOpen,
    commandPaletteSeed,
    workspaceRoot,
    openTabs,
    activeTabId,
    splitTabId,
    focusedEditorPane,
    setCommandPaletteOpen,
    setSymbolOutlineOpen,
    setNewFilePromptOpen,
    cycleActiveTab,
    togglePinTab,
    setSplitTab,
    requestCloseTab,
    recentFilesVersion,
    clearRecentFiles,
    bookmarksVersion,
    toggleBookmark,
    clearBookmarks,
    attachContextChip,
    setLeftOpen,
    leftOpen,
    setBottomOpen,
    bottomOpen,
    setRightOpen,
    rightOpen,
    shellMode,
    harnessPeekOpen,
    toggleShellMode,
    zenMode,
    toggleZenMode,
    resetLayout,
    setActiveView,
    setActiveTab,
    openFileAtLine,
    openDiffTab,
    compareTabWithClipboard,
    compareEditorTabs,
    openSpecialTab,
    openSettingsAtSection,
    updateTabContent,
    setTabLanguage,
    requestEditorAction,
    settings,
    activeThreadProvider,
    remoteModelsByProvider,
    syncProviderModels,
    updateSettings,
    createNewThread,
    updateActiveAgentConfig,
    saveAllDirtyTabs,
    reopenLastClosedTab,
    cursorLine,
    editorNavHistory,
    navigateEditorBack,
    navigateEditorForward,
    openOrCreateWorkspacePolicyFile,
    exportExecutiveDefensiveReport,
    exportWorkspaceSbomCyclonedx,
    sbomInventory,
    announce,
    pushToast,
  } = useWorkbenchStore(
    useShallow((s) => ({
      commandPaletteOpen: s.commandPaletteOpen,
      commandPaletteSeed: s.commandPaletteSeed,
      workspaceRoot: s.workspaceRoot,
      openTabs: s.openTabs,
      activeTabId: s.activeTabId,
      splitTabId: s.splitTabId,
      focusedEditorPane: s.focusedEditorPane,
      setCommandPaletteOpen: s.setCommandPaletteOpen,
      setSymbolOutlineOpen: s.setSymbolOutlineOpen,
      setNewFilePromptOpen: s.setNewFilePromptOpen,
      cycleActiveTab: s.cycleActiveTab,
      togglePinTab: s.togglePinTab,
      setSplitTab: s.setSplitTab,
      requestCloseTab: s.requestCloseTab,
      recentFilesVersion: s.recentFilesVersion,
      clearRecentFiles: s.clearRecentFiles,
      bookmarksVersion: s.bookmarksVersion,
      toggleBookmark: s.toggleBookmark,
      clearBookmarks: s.clearBookmarks,
      attachContextChip: s.attachContextChip,
      setLeftOpen: s.setLeftOpen,
      leftOpen: s.leftOpen,
      setBottomOpen: s.setBottomOpen,
      bottomOpen: s.bottomOpen,
      setRightOpen: s.setRightOpen,
      rightOpen: s.rightOpen,
      shellMode: s.shellMode,
      harnessPeekOpen: s.harnessPeekOpen,
      toggleShellMode: s.toggleShellMode,
      zenMode: s.zenMode,
      toggleZenMode: s.toggleZenMode,
      resetLayout: s.resetLayout,
      setActiveView: s.setActiveView,
      setActiveTab: s.setActiveTab,
      openFileAtLine: s.openFileAtLine,
      openDiffTab: s.openDiffTab,
      compareTabWithClipboard: s.compareTabWithClipboard,
      compareEditorTabs: s.compareEditorTabs,
      openSpecialTab: s.openSpecialTab,
      openSettingsAtSection: s.openSettingsAtSection,
      updateTabContent: s.updateTabContent,
      setTabLanguage: s.setTabLanguage,
      requestEditorAction: s.requestEditorAction,
      settings: s.settings,
      activeThreadProvider:
        (s.threads.find((t) => t.id === s.activeThreadId) ?? s.threads[0])?.config.provider ??
        "lyber",
      remoteModelsByProvider: s.remoteModelsByProvider,
      syncProviderModels: s.syncProviderModels,
      updateSettings: s.updateSettings,
      createNewThread: s.createNewThread,
      updateActiveAgentConfig: s.updateActiveAgentConfig,
      saveAllDirtyTabs: s.saveAllDirtyTabs,
      reopenLastClosedTab: s.reopenLastClosedTab,
      cursorLine: s.cursorLine,
      editorNavHistory: s.editorNavHistory,
      navigateEditorBack: s.navigateEditorBack,
      navigateEditorForward: s.navigateEditorForward,
      openOrCreateWorkspacePolicyFile: s.openOrCreateWorkspacePolicyFile,
      exportExecutiveDefensiveReport: s.exportExecutiveDefensiveReport,
      exportWorkspaceSbomCyclonedx: s.exportWorkspaceSbomCyclonedx,
      sbomInventory: s.sbomInventory,
      announce: s.announce,
      pushToast: s.pushToast,
    }))
  );

  const [query, setQuery] = useState("");
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [files, setFiles] = useState<string[]>([]);
  const [wsSymbols, setWsSymbols] = useState<WorkspaceSymbol[]>([]);
  const [wsSymbolsLoading, setWsSymbolsLoading] = useState(false);
  const [globalHits, setGlobalHits] = useState<GlobalSearchHit[]>([]);
  const [globalHitsLoading, setGlobalHitsLoading] = useState(false);
  const [recentCmdIds, setRecentCmdIds] = useState<string[]>(() => loadRecentCmdIds());
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const paletteBoxRef = useRef<HTMLDivElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const skipRestoreFocusRef = useRef(false);
  const wasOpenRef = useRef(false);
  const restoreRafRef = useRef(0);
  const prefixFocusRafRef = useRef(0);

  useEffect(() => {
    return () => {
      if (restoreRafRef.current) cancelAnimationFrame(restoreRafRef.current);
      if (prefixFocusRafRef.current) cancelAnimationFrame(prefixFocusRafRef.current);
    };
  }, []);

  useEffect(() => {
    if (!commandPaletteOpen) {
      if (!wasOpenRef.current) {
        onFocusRestoreDone();
        return;
      }
      wasOpenRef.current = false;
      const explicitKeepMovedFocus = skipRestoreFocusRef.current;
      const prev = prevFocusRef.current;
      skipRestoreFocusRef.current = false;
      prevFocusRef.current = null;
      if (restoreRafRef.current) cancelAnimationFrame(restoreRafRef.current);
      restoreRafRef.current = requestAnimationFrame(() => {
        restoreRafRef.current = 0;
        const active = document.activeElement as HTMLElement | null;
        if (
          explicitKeepMovedFocus &&
          active &&
          active !== document.body &&
          active !== document.documentElement &&
          document.contains(active) &&
          !(active as HTMLButtonElement).disabled &&
          active.getClientRects().length > 0
        ) {
          onFocusRestoreDone();
          return;
        }
        if (
          prev &&
          document.contains(prev) &&
          !(prev as HTMLButtonElement).disabled &&
          prev.getClientRects().length > 0
        ) {
          prev.focus();
          onFocusRestoreDone();
          return;
        }
        const fallback = document.querySelector<HTMLElement>(
          '.pure-harness-shell textarea:not(:disabled), .pure-harness-shell button:not(:disabled), .tab-item-btn[aria-selected="true"], .workbench-area button:not(:disabled), .titlebar button:not(:disabled)'
        );
        if (fallback && document.contains(fallback)) {
          fallback.focus();
        }
        onFocusRestoreDone();
      });
      return;
    }
    let cancelled = false;
    wasOpenRef.current = true;
    skipRestoreFocusRef.current = false;
    prevFocusRef.current = document.activeElement as HTMLElement | null;
    setQuery(commandPaletteSeed || "");
    setSelectedIdx(0);
    const openRaf = requestAnimationFrame(() => {
      if (cancelled) return;
      const inp = inputRef.current;
      if (!inp || !document.contains(inp) || inp.disabled || inp.getClientRects().length === 0) return;
      inp.focus();
      if (commandPaletteSeed) {
        const len = commandPaletteSeed.length;
        inp.setSelectionRange(len, len);
      }
    });
    if (workspaceRoot) {
      ipc
        .listWorkspaceFiles(workspaceRoot, 2000)
        .then((list) => {
          if (!cancelled) setFiles(list);
        })
        .catch(() => {
          if (!cancelled) setFiles([]);
        });
    } else {
      setFiles([]);
    }
    return () => {
      cancelled = true;
      cancelAnimationFrame(openRaf);
    };
  }, [commandPaletteOpen, commandPaletteSeed, workspaceRoot]);

  useEffect(() => {
    if (!commandPaletteOpen || !listRef.current) return;
    const opts = listRef.current.querySelectorAll<HTMLButtonElement>('[role="option"]');
    const idx = Math.min(selectedIdx, Math.max(0, opts.length - 1));
    opts[idx]?.scrollIntoView({ block: "nearest" });
  }, [commandPaletteOpen, selectedIdx, query]);

  const editorSurfaceVisible = shellMode === "ide" || harnessPeekOpen;
  const primaryActiveTab = openTabs.find((t) => t.id === activeTabId) ?? null;
  const focusedEditorTabId =
    primaryActiveTab?.kind === "editor" && splitTabId && focusedEditorPane === "split"
      ? splitTabId
      : activeTabId;
  const activeEditorTab = useMemo(
    () =>
      editorSurfaceVisible
        ? (openTabs.find((t) => t.id === focusedEditorTabId && t.kind === "editor") ?? null)
        : null,
    [editorSurfaceVisible, openTabs, focusedEditorTabId]
  );

  const trimmedStart = query.trimStart();
  const paletteMode:
    | "line"
    | "symbol"
    | "ws-symbol"
    | "shortcuts"
    | "global-search"
    | "language"
    | "bookmarks"
    | "diff"
    | "command"
    | "all" =
    trimmedStart.startsWith(":")
      ? "line"
      : trimmedStart.startsWith("@")
        ? "symbol"
        : trimmedStart.startsWith("#")
          ? "ws-symbol"
          : trimmedStart.toLowerCase().startsWith("find:")
            ? "global-search"
            : trimmedStart.startsWith("?")
              ? "shortcuts"
              : trimmedStart.toLowerCase().startsWith("lang:")
                ? "language"
                : trimmedStart.toLowerCase().startsWith("bm:")
                  ? "bookmarks"
                  : trimmedStart.toLowerCase().startsWith("diff:")
                    ? "diff"
                    : trimmedStart.startsWith(">")
                      ? "command"
                      : "all";

  const wsSymQuery = paletteMode === "ws-symbol" ? trimmedStart.slice(1).trim() : "";
  const globalFtsQuery =
    paletteMode === "global-search"
      ? trimmedStart.slice(5).trim()
      : paletteMode === "shortcuts"
        ? trimmedStart.slice(1).trim()
        : "";

  useEffect(() => {
    if (
      !commandPaletteOpen ||
      (paletteMode !== "global-search" && paletteMode !== "shortcuts") ||
      globalFtsQuery.length < 2
    ) {
      setGlobalHits([]);
      setGlobalHitsLoading(false);
      return;
    }
    let cancelled = false;
    setGlobalHitsLoading(true);
    const timer = setTimeout(() => {
      ipc
        .searchGlobalIndex(globalFtsQuery, { limit: 30 })
        .then((hits) => {
          if (!cancelled) {
            setGlobalHits(hits);
            setGlobalHitsLoading(false);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setGlobalHits([]);
            setGlobalHitsLoading(false);
          }
        });
    }, 100);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [commandPaletteOpen, paletteMode, globalFtsQuery]);

  useEffect(() => {
    if (!commandPaletteOpen || paletteMode !== "ws-symbol" || !workspaceRoot) {
      setWsSymbols([]);
      setWsSymbolsLoading(false);
      return;
    }
    let cancelled = false;
    setWsSymbolsLoading(true);
    const timer = setTimeout(() => {
      ipc
        .searchWorkspaceSymbols(workspaceRoot, wsSymQuery, 60)
        .then((syms) => {
          if (!cancelled) {
            setWsSymbols(syms);
            setWsSymbolsLoading(false);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setWsSymbols([]);
            setWsSymbolsLoading(false);
          }
        });
    }, 80);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [commandPaletteOpen, paletteMode, workspaceRoot, wsSymQuery]);

  const activeSymbols = useMemo(() => {
    if (!commandPaletteOpen || paletteMode !== "symbol" || !activeEditorTab) return [];
    return extractDocumentSymbols(
      activeEditorTab.content ?? "",
      activeEditorTab.language,
      activeEditorTab.filePath
    );
  }, [commandPaletteOpen, paletteMode, activeEditorTab]);

  const workspaceBookmarks = useMemo(
    () => (commandPaletteOpen && workspaceRoot ? loadWorkspaceBookmarks(workspaceRoot) : []),
    [commandPaletteOpen, workspaceRoot, bookmarksVersion]
  );

  const comparableTabs = useMemo(() => {
    if (!commandPaletteOpen) return [];
    return listComparableEditorTabs(openTabs, activeEditorTab?.id ?? null).map((tab) => {
      const text = tab.content ?? "";
      let lineCount = 1;
      for (let pos = text.indexOf("\n"); pos !== -1; pos = text.indexOf("\n", pos + 1)) {
        lineCount += 1;
      }
      const rel = tab.filePath && workspaceRoot ? relativeToRoot(workspaceRoot, tab.filePath) : tab.title;
      return { tab, rel, lineCount };
    });
  }, [commandPaletteOpen, openTabs, activeEditorTab, workspaceRoot]);

  const setPrefixMode = (prefix: string) => {
    setQuery(prefix);
    setSelectedIdx(0);
    if (prefixFocusRafRef.current) cancelAnimationFrame(prefixFocusRafRef.current);
    prefixFocusRafRef.current = requestAnimationFrame(() => {
      prefixFocusRafRef.current = 0;
      const inp = inputRef.current;
      if (!inp || !document.contains(inp) || inp.disabled || inp.getClientRects().length === 0) return;
      inp.focus();
      inp.setSelectionRange(prefix.length, prefix.length);
    });
  };

  const recentWorkspaceFiles = useMemo(
    () => (commandPaletteOpen && workspaceRoot ? loadWorkspaceRecentFiles(workspaceRoot) : []),
    [commandPaletteOpen, workspaceRoot, recentFilesVersion]
  );

  const recentFileItems = useMemo<PaletteItem[]>(() => {
    const openFilePaths = openTabs
      .map((t) => t.filePath)
      .filter((fp): fp is string => typeof fp === "string" && fp.length > 0);
    return recentWorkspaceFiles
      .filter((entry) => !openFilePaths.some((fp) => pathsEqualCrossPlatform(fp, entry.filePath)))
      .map((entry) => ({
        id: `recent-file:${entry.filePath}`,
        group: "Recent File",
        label: entry.relativePath,
        detail: "Recent · Open",
        run: async () => {
          await openFileAtLine(entry.filePath, 1);
        },
      }));
  }, [recentWorkspaceFiles, openTabs, openFileAtLine]);

  const fileItems = useMemo<PaletteItem[]>(() => {
    const excludedPaths = [
      ...openTabs.map((t) => t.filePath).filter((fp): fp is string => typeof fp === "string" && fp.length > 0),
      ...recentWorkspaceFiles.map((e) => e.filePath),
    ];
    return files
      .filter((f) => !excludedPaths.some((ex) => pathsEqualCrossPlatform(ex, f)))
      .map((f) => {
        const rel = workspaceRoot ? relativeToRoot(workspaceRoot, f) : f;
        return {
          id: `file:${f}`,
          group: "File",
          label: rel,
          detail: "Open",
          run: async () => {
            await openFileAtLine(f, 1);
          },
        };
      });
  }, [files, openTabs, recentWorkspaceFiles, workspaceRoot, openFileAtLine]);

  const items = useMemo<PaletteItem[]>(() => {
    if (paletteMode === "line") {
      if (!activeEditorTab?.filePath) return [];
      const targetPane: "primary" | "split" =
        splitTabId && focusedEditorPane === "split" && activeEditorTab.id === splitTabId
          ? "split"
          : "primary";
      const totalLines = Math.max(1, (activeEditorTab.content ?? "").split("\n").length);
      const raw = trimmedStart.slice(1).trim();
      if (!raw) {
        return [
          {
            id: "line:hint",
            group: "Line",
            label: `Go to line in ${activeEditorTab.title} (1–${totalLines})`,
            detail: "Type :line or :line:col",
            run: () => {
              void openFileAtLine(activeEditorTab.filePath!, 1, 1, { pane: targetPane });
            },
          },
        ];
      }
      const m = /^(\d+)(?::(\d+))?$/.exec(raw);
      if (!m) return [];
      const lineNum = Math.max(1, Math.min(totalLines, parseInt(m[1], 10)));
      const colNum = Math.max(1, m[2] ? parseInt(m[2], 10) : 1);
      return [
        {
          id: `line:${lineNum}:${colNum}`,
          group: "Line",
          label: `Jump to ${activeEditorTab.title} · Line ${lineNum}, Column ${colNum}`,
          detail: `of ${totalLines} lines`,
          run: () => {
            void openFileAtLine(activeEditorTab.filePath!, lineNum, colNum, { pane: targetPane });
            announce(`Jumped to ${activeEditorTab.title} line ${lineNum}`);
          },
        },
      ];
    }

    if (paletteMode === "symbol") {
      if (!activeEditorTab?.filePath) return [];
      const targetPane: "primary" | "split" =
        splitTabId && focusedEditorPane === "split" && activeEditorTab.id === splitTabId
          ? "split"
          : "primary";
      const symQuery = trimmedStart.slice(1);
      const matched = filterDocumentSymbols(activeSymbols, symQuery).slice(0, 40);
      return matched.map((sym) => ({
        id: `sym:${sym.id}`,
        group: "Symbol",
        label: sym.name,
        detail: `${sym.kind} · Ln ${sym.lineNumber}`,
        run: () => {
          void openFileAtLine(activeEditorTab.filePath!, sym.lineNumber, sym.column, { pane: targetPane });
          announce(`Jumped to ${sym.kind} ${sym.name} at line ${sym.lineNumber}`);
        },
      }));
    }

    if (paletteMode === "ws-symbol") {
      if (!workspaceRoot) return [];
      return wsSymbols.map((sym, idx) => ({
        id: `wssym:${sym.filePath}:${sym.lineNumber}:${sym.column}:${idx}`,
        group: "Workspace",
        label: sym.name,
        detail: `${sym.kind} · ${sym.relativePath}:${sym.lineNumber}`,
        run: () => {
          void openFileAtLine(sym.filePath, sym.lineNumber, sym.column);
          announce(`Jumped to ${sym.kind} ${sym.name} in ${sym.relativePath} line ${sym.lineNumber}`);
        },
      }));
    }

    const shortcutLabel = (id: KeybindingActionId) =>
      formatChordForDisplay(resolveChord(id, settings.keybindingOverrides));

    if (paletteMode === "shortcuts") {
      const sq = trimmedStart.slice(1).trim();
      const runKeybindingAction = (id: KeybindingActionId) => {
        switch (id) {
          case "openSettings":
            openSpecialTab("settings", "special:settings", "Settings", { subtitle: "Preferences" });
            return;
          case "toggleSidebar":
            setLeftOpen(!leftOpen);
            return;
          case "toggleBottomDrawer":
            if (shellMode === "harness") {
              useWorkbenchStore.getState().setShellMode("ide");
              setBottomOpen(true);
            } else {
              setBottomOpen(!bottomOpen);
            }
            return;
          case "toggleHarnessMode":
            toggleShellMode();
            return;
          case "toggleAgentDock":
            setRightOpen(!rightOpen);
            return;
          case "zenMode":
            toggleZenMode();
            return;
          case "zoomIn":
            updateSettings({ uiZoom: Math.min(130, (settings.uiZoom ?? 100) + 5) });
            return;
          case "zoomOut":
            updateSettings({ uiZoom: Math.max(80, (settings.uiZoom ?? 100) - 5) });
            return;
          case "zoomReset":
            updateSettings({ uiZoom: 100 });
            return;
          case "saveActiveFile":
            dispatchWorkbenchMenuAction("save-file");
            return;
          case "newFile":
            setNewFilePromptOpen(true);
            return;
          case "splitEditor":
            dispatchWorkbenchMenuAction("split-editor");
            return;
          case "closeActiveTab":
            dispatchWorkbenchMenuAction("close-tab");
            return;
          case "togglePinTab": {
            const st = useWorkbenchStore.getState();
            const targetId = st.focusedEditorPane === "split" && st.splitTabId ? st.splitTabId : st.activeTabId;
            if (targetId) togglePinTab(targetId);
            else pushToast("info", "No active tab to pin or unpin");
            return;
          }
          case "reopenClosedTab":
            void reopenLastClosedTab();
            return;
          case "nextTab":
            cycleActiveTab(1);
            return;
          case "prevTab":
            cycleActiveTab(-1);
            return;
          case "navigateBack":
            void navigateEditorBack();
            return;
          case "navigateForward":
            void navigateEditorForward();
            return;
          case "goToSymbol":
            dispatchWorkbenchMenuAction("go-to-symbol");
            return;
          case "goToDefinition":
            if (activeEditorTab) {
              requestEditorAction("goToDefinition");
            } else {
              pushToast("info", "Open a code file first to jump to a symbol definition");
              announce("No active editor tab for go to definition");
            }
            return;
          case "peekReferences":
            if (activeEditorTab) {
              requestEditorAction("peekReferences");
            } else {
              pushToast("info", "Open a code file first to peek symbol references");
              announce("No active editor tab for peek references");
            }
            return;
          case "toggleGitBlame":
            if (activeEditorTab) {
              requestEditorAction("toggleGitBlame");
            } else {
              pushToast("info", "Open a tracked Git file first to toggle inline Git Blame");
              announce("No active editor tab for Git Blame");
            }
            return;
          case "nextGitChange":
            if (activeEditorTab) {
              requestEditorAction("nextGitChange");
            } else {
              pushToast("info", "Open a Git file first to navigate to the next change");
              announce("No active editor tab for Git change navigation");
            }
            return;
          case "prevGitChange":
            if (activeEditorTab) {
              requestEditorAction("prevGitChange");
            } else {
              pushToast("info", "Open a Git file first to navigate to the previous change");
              announce("No active editor tab for Git change navigation");
            }
            return;
          case "nextProblem":
            requestEditorAction("nextProblem");
            return;
          case "prevProblem":
            requestEditorAction("prevProblem");
            return;
          case "viewExplorer": {
            const cur = useWorkbenchStore.getState();
            if (cur.shellMode === "harness" || cur.activeView !== "explorer") setActiveView("explorer");
            else setLeftOpen(true);
            return;
          }
          case "viewSearch": {
            const cur = useWorkbenchStore.getState();
            if (cur.shellMode === "harness" || cur.activeView !== "search") setActiveView("search");
            else setLeftOpen(true);
            return;
          }
          case "viewGit": {
            const cur = useWorkbenchStore.getState();
            if (cur.shellMode === "harness" || cur.activeView !== "git") setActiveView("git");
            else setLeftOpen(true);
            return;
          }
          case "viewEngagement": {
            const cur = useWorkbenchStore.getState();
            if (cur.shellMode === "harness" || cur.activeView !== "engagement") setActiveView("engagement");
            else setLeftOpen(true);
            return;
          }
          case "viewHttp": {
            const cur = useWorkbenchStore.getState();
            if (cur.shellMode === "harness" || cur.activeView !== "http") setActiveView("http");
            else setLeftOpen(true);
            return;
          }
          case "viewScanners": {
            const cur = useWorkbenchStore.getState();
            if (cur.shellMode === "harness" || cur.activeView !== "scanners") setActiveView("scanners");
            else setLeftOpen(true);
            return;
          }
          case "focusAgentComposer": {
            useWorkbenchStore.getState().focusAgentStage();
            requestAnimationFrame(() => {
              document
                .querySelector<HTMLTextAreaElement>(
                  ".composer-card-textarea:not(:disabled), .pure-harness-shell textarea:not(:disabled)"
                )
                ?.focus();
            });
            return;
          }
          case "newAgentThread":
            dispatchWorkbenchMenuAction("agent:new-thread");
            return;
          case "stopAgentRun":
            dispatchWorkbenchMenuAction("agent:stop");
            return;
          case "toggleLocalProxy":
            useWorkbenchStore.getState().toggleProxyRunning();
            return;
          case "openWorkspace":
            dispatchWorkbenchMenuAction("open-workspace");
            return;
          case "saveAllFiles":
            dispatchWorkbenchMenuAction("save-all");
            return;
          case "commandPalette":
            setPrefixMode("");
            return;
          default:
            openSettingsAtSection("keybindings");
        }
      };
      const allShortcuts: PaletteItem[] = [
        ...DEFAULT_KEYBINDINGS.map((kb) => {
          const chord = shortcutLabel(kb.id);
          const isCustom = !!settings.keybindingOverrides?.[kb.id];
          return {
            id: `shortcut:${kb.id}`,
            group: "Shortcut" as const,
            label: kb.label,
            detail: `${kb.category} · ${chord}${isCustom ? " (Custom)" : ""}`,
            keepOpen: kb.id === "commandPalette",
            restoreFocus:
              kb.id === "toggleGitBlame" ||
              kb.id === "nextGitChange" ||
              kb.id === "prevGitChange" ||
              kb.id === "nextProblem" ||
              kb.id === "prevProblem" ||
              ((kb.id === "goToDefinition" || kb.id === "peekReferences") && !activeEditorTab),
            run: () => runKeybindingAction(kb.id),
          };
        }),
        {
          id: "shortcut:tab-index-jump",
          group: "Shortcut" as const,
          label: "Jump to Editor Tab 1–8 / Last Tab",
          detail: `Navigation · ${formatChordForDisplay("Mod+1")}..${formatChordForDisplay("Mod+9")} · Middle-Click closes tab`,
          run: () => {
            if (openTabs[0]) setActiveTab(openTabs[0].id);
          },
        },
      ];
      const mapGlobalHitToItem = (hit: GlobalSearchHit, idx: number, idPrefix = "fts"): PaletteItem => ({
        id: `${idPrefix}:${hit.entityKind}:${hit.entityId}:${idx}`,
        group: `Global Index (${hit.entityKind})`,
        label: hit.title || hit.entityId,
        detail: `${hit.snippet || hit.workspaceRoot}`,
        run: () => {
          const stNow = useWorkbenchStore.getState();
          const jumpInWorkspace = () => {
            const cur = useWorkbenchStore.getState();
            if (hit.entityKind === "finding") {
              const f = cur.findings.find((x) => x.id === hit.entityId);
              if (f) {
                cur.openSpecialTab("finding", `finding:${f.id}`, f.title, {
                  findingId: f.id,
                  subtitle: `${f.severity.charAt(0).toUpperCase() + f.severity.slice(1)} (${f.status})`,
                });
                return;
              }
            } else if (hit.entityKind === "thread") {
              const th = cur.threads.find((x) => x.id === hit.entityId);
              if (th) {
                cur.focusAgentStage({ threadId: th.id });
                return;
              }
            } else if (hit.entityKind === "http") {
              const rec = cur.httpRecords.find((r) => r.id === hit.entityId);
              if (rec) {
                cur.loadIntoRepeater(rec);
                return;
              }
              cur.setShellMode("ide");
              cur.setBottomOpen(true);
              cur.setActiveBottomTab("proxy-stream");
              return;
            } else if (hit.entityKind === "swarm") {
              cur.openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                subtitle: "Multi-Lane Harness & DAG",
              });
              return;
            } else if (hit.entityKind === "scope") {
              cur.openSettingsAtSection("safety");
              return;
            }
            cur.focusAgentStage();
          };
          if (
            hit.workspaceRoot &&
            (!stNow.workspaceRoot ||
              !pathsEqualCrossPlatform(stNow.workspaceRoot, hit.workspaceRoot))
          ) {
            void stNow.openWorkspace(hit.workspaceRoot).then((ok) => {
              if (ok) jumpInWorkspace();
            });
          } else {
            jumpInWorkspace();
          }
        },
      });
      if (!sq) return allShortcuts;
      const matchedShortcuts = allShortcuts
        .map((item) => ({ item, score: fuzzyScore(sq, `${item.label} ${item.detail}`) }))
        .filter((x): x is { item: PaletteItem; score: number } => x.score !== null)
        .sort((a, b) => b.score - a.score)
        .map((x) => x.item);
      const ftsItems = globalHits.map((hit, idx) => mapGlobalHitToItem(hit, idx, "fts"));
      return [...matchedShortcuts, ...ftsItems];
    }
    if (paletteMode === "global-search") {
      return globalHits.map((hit, idx) => ({
        id: `fts-mode:${hit.entityKind}:${hit.entityId}:${idx}`,
        group: `Global Index (${hit.entityKind})`,
        label: hit.title || hit.entityId,
        detail: `${hit.snippet || hit.workspaceRoot}`,
        run: () => {
          const stNow = useWorkbenchStore.getState();
          const jumpInWorkspace = () => {
            const cur = useWorkbenchStore.getState();
            if (hit.entityKind === "finding") {
              const f = cur.findings.find((x) => x.id === hit.entityId);
              if (f) {
                cur.openSpecialTab("finding", `finding:${f.id}`, f.title, {
                  findingId: f.id,
                  subtitle: `${f.severity.charAt(0).toUpperCase() + f.severity.slice(1)} (${f.status})`,
                });
                return;
              }
            } else if (hit.entityKind === "thread") {
              const th = cur.threads.find((x) => x.id === hit.entityId);
              if (th) {
                cur.focusAgentStage({ threadId: th.id });
                return;
              }
            } else if (hit.entityKind === "http") {
              const rec = cur.httpRecords.find((r) => r.id === hit.entityId);
              if (rec) {
                cur.loadIntoRepeater(rec);
                return;
              }
              cur.setShellMode("ide");
              cur.setBottomOpen(true);
              cur.setActiveBottomTab("proxy-stream");
              return;
            } else if (hit.entityKind === "swarm") {
              cur.openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                subtitle: "Multi-Lane Harness & DAG",
              });
              return;
            } else if (hit.entityKind === "scope") {
              cur.openSettingsAtSection("safety");
              return;
            }
            cur.focusAgentStage();
          };
          if (
            hit.workspaceRoot &&
            (!stNow.workspaceRoot ||
              !pathsEqualCrossPlatform(stNow.workspaceRoot, hit.workspaceRoot))
          ) {
            void stNow.openWorkspace(hit.workspaceRoot).then((ok) => {
              if (ok) jumpInWorkspace();
            });
          } else {
            jumpInWorkspace();
          }
        },
      }));
    }
    if (paletteMode === "language") {
      if (!activeEditorTab) return [];
      const lq = trimmedStart.slice(5).trim();
      const currentLang = activeEditorTab.language ?? "plaintext";
      const allLangs: PaletteItem[] = EDITOR_LANGUAGES.map((lang) => {
        const isCurrent = lang.id === currentLang;
        const extHint = lang.extensions.slice(0, 3).map((e) => `.${e}`).join(" ");
        return {
          id: `lang:${lang.id}`,
          group: "Language",
          label: `${lang.label} (${lang.id})`,
          detail: isCurrent ? "Current" : extHint || lang.id,
          restoreFocus: true,
          run: () => {
            setTabLanguage(activeEditorTab.id, lang.id);
            pushToast("info", `Language mode for ${activeEditorTab.title} set to ${lang.label}`);
            announce(`Language mode set to ${lang.label}`, "verbose");
          },
        };
      });
      if (!lq) {
        return [...allLangs].sort((a, b) => {
          const aCur = a.id === `lang:${currentLang}` ? 1 : 0;
          const bCur = b.id === `lang:${currentLang}` ? 1 : 0;
          return bCur - aCur;
        });
      }
      return EDITOR_LANGUAGES.map((lang, idx) => {
        const haystack = `${lang.label} ${lang.id} ${lang.extensions.join(" ")} ${(lang.aliases ?? []).join(" ")}`;
        return { item: allLangs[idx], score: fuzzyScore(lq, haystack) };
      })
        .filter((x): x is { item: PaletteItem; score: number } => x.score !== null)
        .sort((a, b) => b.score - a.score)
        .map((x) => x.item);
    }
    if (paletteMode === "bookmarks") {
      if (!workspaceRoot) return [];
      const bq = trimmedStart.slice(3).trim();
      const bmItems: PaletteItem[] = workspaceBookmarks.map((bm) => ({
        id: `bm-jump:${bm.id}`,
        group: "Bookmark",
        label: bm.label ? `${bm.relativePath}:${bm.line} — ${bm.label}` : `${bm.relativePath}:${bm.line}`,
        detail: `Ln ${bm.line}`,
        run: () => {
          void openFileAtLine(bm.filePath, bm.line, 1);
          announce(`Jumped to bookmark ${bm.relativePath} line ${bm.line}`);
        },
      }));
      const filtered = bq
        ? workspaceBookmarks
            .map((bm, idx) => ({
              item: bmItems[idx],
              score: fuzzyScore(bq, `${bm.relativePath} ${bm.title} ${bm.line} ${bm.label}`),
            }))
            .filter((x): x is { item: PaletteItem; score: number } => x.score !== null)
            .sort((a, b) => b.score - a.score)
            .map((x) => x.item)
        : bmItems;
      if (!bq && workspaceBookmarks.length > 0) {
        filtered.push({
          id: "bm-action:attach",
          group: "Bookmark",
          label: `Attach All ${workspaceBookmarks.length} Bookmark${workspaceBookmarks.length === 1 ? "" : "s"} to Agent (@BOOKMARKS)`,
          detail: "→ Agent",
          run: () => {
            const payload = buildBookmarksContextPayload(workspaceBookmarks);
            if (!payload) return;
            attachContextChip({
              id: "bookmarks:workspace",
              kind: "file",
              label: `@BOOKMARKS (${workspaceBookmarks.length})`,
              detail: `${workspaceBookmarks.length} pinned code location${workspaceBookmarks.length === 1 ? "" : "s"}`,
              payload,
            });
            pushToast("success", `Attached ${workspaceBookmarks.length} bookmark(s) to Agent context`);
            announce(`Attached ${workspaceBookmarks.length} bookmarks to agent context`);
          },
        });
      }
      return filtered;
    }
    if (paletteMode === "diff") {
      if (!activeEditorTab) return [];
      const dq = trimmedStart.slice(5).trim();
      const diffItems: PaletteItem[] = comparableTabs.map(({ tab: t, rel, lineCount }) => ({
        id: `diff-tab:${t.id}`,
        group: "Compare",
        label: `${rel} ↔ ${activeEditorTab.title}`,
        detail: `${lineCount} line${lineCount === 1 ? "" : "s"}${t.dirty ? " · Modified" : ""}`,
        run: () => {
          compareEditorTabs(t.id, activeEditorTab.id);
        },
      }));
      if (!dq) return diffItems;
      return comparableTabs
        .map(({ tab: t, rel }, idx) => ({
          item: diffItems[idx],
          score: fuzzyScore(dq, `${rel} ${t.title}`),
        }))
        .filter((x): x is { item: PaletteItem; score: number } => x.score !== null)
        .sort((a, b) => b.score - a.score)
        .map((x) => x.item);
    }
    const runEditorTransform = (transform: (content: string) => BufferTransformResult) => {
      if (!activeEditorTab) {
        pushToast("info", "Open an editor file to run buffer transforms");
        announce("No active editor file to transform");
        return;
      }
      const curSt = useWorkbenchStore.getState();
      if (
        activeEditorTab.filePath &&
        curSt.mountedFolders.some(
          (m) =>
            !m.writable &&
            (pathsEqualCrossPlatform(activeEditorTab.filePath!, m.path) ||
              activeEditorTab.filePath!.replace(/\\/g, "/").toLowerCase().startsWith(`${m.path.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase()}/`))
        )
      ) {
        pushToast("warning", "Cannot transform a file inside a Read-Only mount — switch mount to Read-Write first.");
        return;
      }
      const res = transform(activeEditorTab.content ?? "");
      if (res.error) {
        pushToast("error", res.error);
        announce(res.error);
        return;
      }
      if (res.changed) {
        updateTabContent(activeEditorTab.id, res.content);
        pushToast("success", `${activeEditorTab.title}: ${res.message}`);
        announce(res.message);
      } else {
        pushToast("info", `${activeEditorTab.title}: ${res.message}`);
        announce(res.message, "verbose");
      }
    };
    const activeBookmarkPos = activeEditorTab
      ? clampLineToBuffer(activeEditorTab.content, cursorLine)
      : null;
    const commands: PaletteItem[] = [
      {
        id: "cmd:new-file",
        group: "Command",
        label: "File: New File in Workspace…",
        detail: shortcutLabel("newFile"),
        run: () => {
          if (!useWorkbenchStore.getState().workspaceRoot) {
            pushToast("info", "Open a workspace folder first before creating a new file");
            return;
          }
          setNewFilePromptOpen(true);
        },
      },
      {
        id: "cmd:save-all",
        group: "Command",
        label: "File: Save All Modified Tabs",
        detail: "Save All",
        run: () => {
          saveAllDirtyTabs();
        },
      },
      {
        id: "cmd:diff-saved",
        group: "Command",
        label: "File: Compare Active File with Saved (Unsaved Diff)",
        detail: "Diff",
        run: () => {
          if (activeEditorTab?.filePath && activeEditorTab.dirty) {
            openDiffTab(
              `Saved ↔ ${activeEditorTab.title}`,
              activeEditorTab.filePath,
              activeEditorTab.savedContent ?? "",
              activeEditorTab.content ?? ""
            );
          } else if (activeEditorTab) {
            pushToast("info", `${activeEditorTab.title} has no unsaved changes`);
          } else {
            pushToast("info", "Open a modified code file to compare against saved disk state");
          }
        },
      },
      {
        id: "cmd:go-to-symbol",
        group: "Command",
        label: "Editor: Go to Symbol in Active File…",
        detail: shortcutLabel("goToSymbol"),
        run: () => {
          dispatchWorkbenchMenuAction("go-to-symbol");
        },
      },
      {
        id: "cmd:go-to-ws-symbol",
        group: "Command",
        label: "Editor: Go to Symbol in Workspace… (#)",
        detail: "# Workspace",
        keepOpen: true,
        run: () => {
          setPrefixMode("#");
        },
      },
      {
        id: "cmd:change-language-mode",
        group: "Command",
        label: "Editor: Change Language Mode…",
        detail: activeEditorTab ? getEditorLanguageLabel(activeEditorTab.language) : "Language",
        keepOpen: Boolean(activeEditorTab),
        run: () => {
          if (activeEditorTab) {
            setPrefixMode("lang:");
          } else {
            pushToast("info", "Open a code or text file to change its language mode");
          }
        },
      },
      {
        id: "cmd:format-document",
        group: "Command",
        label: "Editor: Format Active Document",
        detail: activeEditorTab?.language === "json" ? "Pretty JSON" : "Trim & Normalize",
        restoreFocus: true,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open an editor file to format its buffer");
            return;
          }
          if (
            activeEditorTab.filePath &&
            useWorkbenchStore
              .getState()
              .mountedFolders.some(
                (m) => !m.writable && Boolean(resolvePathWithinRoot(m.path, activeEditorTab.filePath!))
              )
          ) {
            pushToast("warning", `${activeEditorTab.title} is inside a Read-Only mounted folder — switch the mount to RW to edit`);
            return;
          }
          const res = formatEditorBuffer(
            activeEditorTab.content ?? "",
            activeEditorTab.language ?? "plaintext",
            settings.editorTabSize ?? 2,
            settings.editorInsertSpaces !== false
          );
          if (res.error) {
            pushToast("error", res.error);
            announce(res.error);
            return;
          }
          if (res.changed) {
            updateTabContent(activeEditorTab.id, res.content);
            pushToast("success", `${activeEditorTab.title}: ${res.message}`);
            announce(res.message);
          } else {
            pushToast("info", `${activeEditorTab.title}: ${res.message}`);
            announce(res.message, "verbose");
          }
        },
      },
      {
        id: "cmd:sort-lines-asc",
        group: "Command",
        label: "Editor: Sort Lines Ascending (A→Z)",
        detail: "Buffer",
        restoreFocus: true,
        run: () => runEditorTransform((c) => sortBufferLines(c, "asc")),
      },
      {
        id: "cmd:sort-lines-desc",
        group: "Command",
        label: "Editor: Sort Lines Descending (Z→A)",
        detail: "Buffer",
        restoreFocus: true,
        run: () => runEditorTransform((c) => sortBufferLines(c, "desc")),
      },
      {
        id: "cmd:dedupe-lines",
        group: "Command",
        label: "Editor: Deduplicate Lines (Keep Order)",
        detail: "Buffer",
        restoreFocus: true,
        run: () => runEditorTransform((c) => deduplicateBufferLines(c)),
      },
      {
        id: "cmd:remove-blank-lines",
        group: "Command",
        label: "Editor: Remove Empty / Whitespace Lines",
        detail: "Buffer",
        restoreFocus: true,
        run: () => runEditorTransform((c) => removeBlankBufferLines(c)),
      },
      {
        id: "cmd:indent-to-spaces",
        group: "Command",
        label: `Editor: Convert Indentation to Spaces (${settings.editorTabSize ?? 2}w)`,
        detail: "Indent",
        restoreFocus: true,
        run: () => runEditorTransform((c) => convertBufferIndentation(c, "spaces", settings.editorTabSize ?? 2)),
      },
      {
        id: "cmd:indent-to-tabs",
        group: "Command",
        label: `Editor: Convert Indentation to Tabs (${settings.editorTabSize ?? 2}w)`,
        detail: "Indent",
        restoreFocus: true,
        run: () => runEditorTransform((c) => convertBufferIndentation(c, "tabs", settings.editorTabSize ?? 2)),
      },
      {
        id: "cmd:trim-trailing-whitespace",
        group: "Command",
        label: "Editor: Trim Trailing Whitespace",
        detail: "Whitespace",
        restoreFocus: true,
        run: () => runEditorTransform((c) => trimTrailingWhitespaceBuffer(c)),
      },
      {
        id: "cmd:reverse-lines",
        group: "Command",
        label: "Editor: Reverse Line Order",
        detail: "Buffer",
        restoreFocus: true,
        run: () => runEditorTransform((c) => reverseBufferLines(c)),
      },
      {
        id: "cmd:join-lines",
        group: "Command",
        label: "Editor: Join All Lines",
        detail: "Buffer",
        restoreFocus: true,
        run: () => runEditorTransform((c) => joinBufferLines(c)),
      },
      {
        id: "cmd:transform-uppercase",
        group: "Command",
        label: "Editor: Transform Buffer to UPPERCASE",
        detail: "Case",
        restoreFocus: true,
        run: () => runEditorTransform((c) => transformBufferCase(c, "upper")),
      },
      {
        id: "cmd:transform-lowercase",
        group: "Command",
        label: "Editor: Transform Buffer to lowercase",
        detail: "Case",
        restoreFocus: true,
        run: () => runEditorTransform((c) => transformBufferCase(c, "lower")),
      },
      {
        id: "cmd:transform-titlecase",
        group: "Command",
        label: "Editor: Transform Buffer to Title Case",
        detail: "Case",
        restoreFocus: true,
        run: () => runEditorTransform((c) => transformBufferCase(c, "title")),
      },
      {
        id: "cmd:sort-json-keys",
        group: "Command",
        label: "Editor: Sort JSON Keys Recursively",
        detail: "JSON",
        restoreFocus: true,
        run: () =>
          runEditorTransform((c) =>
            sortJsonKeysBuffer(c, settings.editorTabSize ?? 2, settings.editorInsertSpaces !== false)
          ),
      },
      {
        id: "cmd:minify-json",
        group: "Command",
        label: "Editor: Minify JSON",
        detail: "JSON",
        restoreFocus: true,
        run: () => runEditorTransform((c) => minifyJsonBuffer(c)),
      },
      {
        id: "cmd:compare-clipboard",
        group: "Compare",
        label: "Editor: Compare Active File With Clipboard",
        detail: activeEditorTab ? activeEditorTab.title : "Editor",
        restoreFocus: true,
        run: () => {
          void compareTabWithClipboard(activeEditorTab?.id);
        },
      },
      {
        id: "cmd:compare-open-tab",
        group: "Compare",
        label: "Editor: Compare Active File With Another Open Tab… (diff:)",
        detail:
          activeEditorTab && comparableTabs.length > 0
            ? `${comparableTabs.length} open tab${comparableTabs.length === 1 ? "" : "s"}`
            : "Need 2+ tabs",
        keepOpen: Boolean(activeEditorTab && comparableTabs.length > 0),
        restoreFocus: !(activeEditorTab && comparableTabs.length > 0),
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a code or text file to compare against another tab");
            announce("No active editor tab to compare");
            return;
          }
          if (comparableTabs.length === 0) {
            pushToast("info", "Open at least two code tabs to compare files side-by-side");
            announce("Need at least two open editor tabs to compare");
            return;
          }
          setPrefixMode("diff:");
        },
      },
      {
        id: "cmd:fold-all",
        group: "Command",
        label: "Editor: Fold All Code Regions",
        detail: activeEditorTab ? activeEditorTab.title : "Editor",
        restoreFocus: !activeEditorTab,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a code or text file to fold code regions");
            announce("No active editor tab to fold");
            return;
          }
          requestEditorAction("foldAll");
        },
      },
      {
        id: "cmd:unfold-all",
        group: "Command",
        label: "Editor: Unfold All Code Regions",
        detail: activeEditorTab ? activeEditorTab.title : "Editor",
        restoreFocus: !activeEditorTab,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a code or text file to unfold code regions");
            announce("No active editor tab to unfold");
            return;
          }
          requestEditorAction("unfoldAll");
        },
      },
      {
        id: "cmd:fold-level-2",
        group: "Command",
        label: "Editor: Fold Code Regions to Level 2",
        detail: activeEditorTab ? activeEditorTab.title : "Editor",
        restoreFocus: !activeEditorTab,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a code or text file to fold code regions");
            announce("No active editor tab to fold");
            return;
          }
          requestEditorAction("foldLevel2");
        },
      },
      {
        id: "cmd:fold-level-3",
        group: "Command",
        label: "Editor: Fold Code Regions to Level 3",
        detail: activeEditorTab ? activeEditorTab.title : "Editor",
        restoreFocus: !activeEditorTab,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a code or text file to fold code regions");
            announce("No active editor tab to fold");
            return;
          }
          requestEditorAction("foldLevel3");
        },
      },
      {
        id: "cmd:toggle-sticky-scroll",
        group: "View",
        label: "View: Toggle Editor Sticky Scroll",
        detail: (settings.editorStickyScroll ?? true) ? "On → Off" : "Off → On",
        restoreFocus: true,
        run: () => {
          const next = !(settings.editorStickyScroll ?? true);
          updateSettings({ editorStickyScroll: next });
          announce(`Editor sticky scroll ${next ? "enabled" : "disabled"}`);
        },
      },
      {
        id: "cmd:cycle-render-whitespace",
        group: "View",
        label: "View: Cycle Editor Render Whitespace",
        detail: `Current: ${settings.editorRenderWhitespace ?? "selection"}`,
        restoreFocus: true,
        run: () => {
          const order = ["none", "selection", "boundary", "all"] as const;
          const cur = settings.editorRenderWhitespace ?? "selection";
          const next = order[(order.indexOf(cur) + 1) % order.length];
          updateSettings({ editorRenderWhitespace: next });
          pushToast("info", `Render whitespace: ${next}`);
          announce(`Editor render whitespace set to ${next}`);
        },
      },
      {
        id: "cmd:toggle-bracket-guides",
        group: "View",
        label: "View: Toggle Bracket Pair Guides & Colorization",
        detail: (settings.editorBracketPairGuides ?? true) ? "On → Off" : "Off → On",
        restoreFocus: true,
        run: () => {
          const next = !(settings.editorBracketPairGuides ?? true);
          updateSettings({ editorBracketPairGuides: next });
          announce(`Bracket pair guides ${next ? "enabled" : "disabled"}`);
        },
      },
      {
        id: "cmd:toggle-word-wrap",
        group: "View",
        label: "View: Toggle Editor Word Wrap",
        detail: settings.editorWordWrap ? "On → Off" : "Off → On",
        restoreFocus: true,
        run: () => {
          const next = !settings.editorWordWrap;
          updateSettings({ editorWordWrap: next });
          announce(`Editor word wrap ${next ? "enabled" : "disabled"}`);
        },
      },
      {
        id: "cmd:toggle-minimap",
        group: "View",
        label: "View: Toggle Editor Minimap",
        detail: settings.editorMinimap ? "On → Off" : "Off → On",
        restoreFocus: true,
        run: () => {
          const next = !settings.editorMinimap;
          updateSettings({ editorMinimap: next });
          announce(`Editor minimap ${next ? "enabled" : "disabled"}`);
        },
      },
      {
        id: "cmd:toggle-bookmark",
        group: "Bookmark",
        label: "Bookmarks: Toggle Bookmark on Current Line",
        detail: activeEditorTab?.filePath && activeBookmarkPos ? `Ln ${activeBookmarkPos.line}` : "Editor",
        restoreFocus: true,
        run: () => {
          if (!activeEditorTab?.filePath || !activeBookmarkPos) {
            pushToast("info", "Open a workspace file to pin a line bookmark");
            return;
          }
          toggleBookmark(activeEditorTab.filePath, activeBookmarkPos.line, activeBookmarkPos.preview);
        },
      },
      {
        id: "cmd:browse-bookmarks",
        group: "Bookmark",
        label: "Bookmarks: Browse Workspace Code Bookmarks… (bm:)",
        detail: workspaceBookmarks.length > 0 ? `${workspaceBookmarks.length} pinned` : "Empty",
        keepOpen: Boolean(workspaceRoot),
        run: () => {
          if (!workspaceRoot) {
            pushToast("info", "Open a workspace folder to browse code bookmarks");
            return;
          }
          setPrefixMode("bm:");
        },
      },
      {
        id: "cmd:attach-bookmarks-agent",
        group: "Bookmark",
        label: "Bookmarks: Attach All Bookmarks to Agent (@BOOKMARKS)",
        detail: workspaceBookmarks.length > 0 ? `${workspaceBookmarks.length} pinned` : "Empty",
        restoreFocus: workspaceBookmarks.length === 0,
        run: () => {
          if (workspaceBookmarks.length === 0) {
            pushToast("info", "No workspace bookmarks pinned yet");
            return;
          }
          const payload = buildBookmarksContextPayload(workspaceBookmarks);
          if (!payload) return;
          attachContextChip({
            id: "bookmarks:workspace",
            kind: "file",
            label: `@BOOKMARKS (${workspaceBookmarks.length})`,
            detail: `${workspaceBookmarks.length} pinned code location${workspaceBookmarks.length === 1 ? "" : "s"}`,
            payload,
          });
          pushToast("success", `Attached ${workspaceBookmarks.length} bookmark(s) to Agent context`);
          announce(`Attached ${workspaceBookmarks.length} bookmarks to agent context`);
        },
      },
      {
        id: "cmd:clear-bookmarks",
        group: "Bookmark",
        label: "Bookmarks: Clear All Workspace Bookmarks",
        detail: workspaceBookmarks.length > 0 ? `${workspaceBookmarks.length} pinned` : "Empty",
        restoreFocus: true,
        run: () => {
          if (workspaceBookmarks.length > 0) clearBookmarks();
          else pushToast("info", "Workspace bookmarks list is already empty");
        },
      },
      {
        id: "cmd:reopen-tab",
        group: "Command",
        label: "File: Reopen Last Closed Editor Tab",
        detail: shortcutLabel("reopenClosedTab"),
        run: () => {
          void reopenLastClosedTab();
        },
      },
      {
        id: "cmd:toggle-pin-tab",
        group: "Command",
        label: "View: Pin / Unpin Active Workbench Tab",
        detail: shortcutLabel("togglePinTab"),
        run: () => {
          const st = useWorkbenchStore.getState();
          if (st.shellMode === "harness" && !st.harnessPeekOpen) {
            pushToast("info", "Open Harness Peek or switch to IDE mode to pin or unpin tabs");
            return;
          }
          const targetId = st.focusedEditorPane === "split" && st.splitTabId ? st.splitTabId : st.activeTabId;
          if (targetId) togglePinTab(targetId);
          else pushToast("info", "No active tab to pin or unpin");
        },
      },
      {
        id: "cmd:clear-recent-files",
        group: "Command",
        label: "File: Clear Workspace Recent Files History",
        detail: recentWorkspaceFiles.length > 0 ? `${recentWorkspaceFiles.length} tracked` : "Empty",
        run: () => {
          if (recentWorkspaceFiles.length > 0) clearRecentFiles();
          else pushToast("info", "Recent files history is already empty");
        },
      },
      {
        id: "cmd:next-tab",
        group: "Command",
        label: "View: Switch to Next Open Tab",
        detail: shortcutLabel("nextTab"),
        run: () => cycleActiveTab(1),
      },
      {
        id: "cmd:prev-tab",
        group: "Command",
        label: "View: Switch to Previous Open Tab",
        detail: shortcutLabel("prevTab"),
        run: () => cycleActiveTab(-1),
      },
      {
        id: "cmd:go-to-definition",
        group: "Command",
        label: "Editor: Go to Definition (Symbol Under Cursor)",
        detail: `${shortcutLabel("goToDefinition")} · F12`,
        restoreFocus: !activeEditorTab,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a code file first to jump to a symbol definition");
            announce("No active editor tab for go to definition");
            return;
          }
          requestEditorAction("goToDefinition");
        },
      },
      {
        id: "cmd:peek-references",
        group: "Command",
        label: "Editor: Peek Symbol Definitions & References",
        detail: `${shortcutLabel("peekReferences")} · ${formatChordForDisplay("Shift+F12")}`,
        restoreFocus: !activeEditorTab,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a code file first to peek symbol references");
            announce("No active editor tab for peek references");
            return;
          }
          requestEditorAction("peekReferences");
        },
      },
      {
        id: "cmd:git-toggle-blame",
        group: "Command",
        label: "Git: Toggle Inline Line Blame & Commit Attribution",
        detail: shortcutLabel("toggleGitBlame"),
        restoreFocus: true,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a tracked Git file first to toggle inline Git Blame");
            announce("No active editor tab for Git Blame");
            return;
          }
          requestEditorAction("toggleGitBlame");
        },
      },
      {
        id: "cmd:git-next-change",
        group: "Command",
        label: "Git: Go to Next Change (Inline Hunk Peek)",
        detail: shortcutLabel("nextGitChange"),
        restoreFocus: true,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a Git file first to navigate to the next change");
            announce("No active editor tab for Git change navigation");
            return;
          }
          requestEditorAction("nextGitChange");
        },
      },
      {
        id: "cmd:git-prev-change",
        group: "Command",
        label: "Git: Go to Previous Change (Inline Hunk Peek)",
        detail: shortcutLabel("prevGitChange"),
        restoreFocus: true,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a Git file first to navigate to the previous change");
            announce("No active editor tab for Git change navigation");
            return;
          }
          requestEditorAction("prevGitChange");
        },
      },
      {
        id: "cmd:git-toggle-hunk-peek",
        group: "Command",
        label: "Git: Toggle Inline Hunk Diff Peek & Surgical Revert",
        detail: shortcutLabel("nextGitChange"),
        restoreFocus: true,
        run: () => {
          if (!activeEditorTab) {
            pushToast("info", "Open a Git file first to inspect inline Git hunks");
            announce("No active editor tab for Git hunk peek");
            return;
          }
          requestEditorAction("toggleGitHunkPeek");
        },
      },
      {
        id: "cmd:problem-next",
        group: "Command",
        label: "Problems: Go to Next Workspace Problem (Inline Diagnostic Peek)",
        detail: shortcutLabel("nextProblem"),
        restoreFocus: true,
        run: () => {
          requestEditorAction("nextProblem");
        },
      },
      {
        id: "cmd:problem-prev",
        group: "Command",
        label: "Problems: Go to Previous Workspace Problem (Inline Diagnostic Peek)",
        detail: shortcutLabel("prevProblem"),
        restoreFocus: true,
        run: () => {
          requestEditorAction("prevProblem");
        },
      },
      {
        id: "cmd:problem-toggle-peek",
        group: "Command",
        label: "Problems: Toggle Inline Diagnostic Quick-Fix Peek",
        detail: shortcutLabel("nextProblem"),
        restoreFocus: true,
        run: () => {
          requestEditorAction("toggleProblemPeek");
        },
      },
      {
        id: "cmd:nav-back",
        group: "Command",
        label: "Editor: Go Back in Navigation History",
        detail: (() => {
          const back = peekEffectiveEditorNavBack(
            editorNavHistory,
            activeEditorTab?.filePath,
            cursorLine
          );
          const chord = shortcutLabel("navigateBack");
          return back ? `${formatEditorNavLabel(back)} · ${chord}` : `${chord} (Empty)`;
        })(),
        run: () => {
          if (
            peekEffectiveEditorNavBack(
              editorNavHistory,
              activeEditorTab?.filePath,
              cursorLine
            )
          ) {
            void navigateEditorBack();
          } else {
            pushToast("info", "No previous editor location in navigation history");
          }
        },
      },
      {
        id: "cmd:nav-forward",
        group: "Command",
        label: "Editor: Go Forward in Navigation History",
        detail: (() => {
          const fwd = peekEditorNavForward(editorNavHistory);
          const chord = shortcutLabel("navigateForward");
          return fwd ? `${formatEditorNavLabel(fwd)} · ${chord}` : `${chord} (Empty)`;
        })(),
        run: () => {
          if (peekEditorNavForward(editorNavHistory)) {
            void navigateEditorForward();
          } else {
            pushToast("info", "No forward editor location in navigation history");
          }
        },
      },
      {
        id: "cmd:settings",
        group: "Command",
        label: "Open Settings (Appearance, Providers, Accessibility, Safety)",
        detail: shortcutLabel("openSettings"),
        run: () => openSpecialTab("settings", "special:settings", "Settings", { subtitle: "Preferences" }),
      },
      {
        id: "cmd:repeater",
        group: "Security",
        label: "Open HTTP Repeater & Decoder Workbench",
        detail: "Scope-Brokered",
        run: () => openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder"),
      },
      {
        id: "cmd:graph",
        group: "Security",
        label: "Open Agent Swarm & DAG (Planner → Workers)",
        detail: "Swarm DAG",
        run: () =>
          openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
            subtitle: "Multi-Lane Harness & DAG",
          }),
      },
      {
        id: "cmd:telemetry",
        group: "Command",
        label: "Open Telemetry, Analytics & Data Control Hub",
        detail: "Metrics & Storage",
        run: () => openSpecialTab("telemetry", "special:telemetry", "Telemetry & Data Hub", { subtitle: "Analytics & Storage" }),
      },
      {
        id: "cmd:open-workspace-folder",
        group: "File",
        label: "File: Open Workspace Folder…",
        detail: "Folder Picker",
        run: () => dispatchWorkbenchMenuAction("open-workspace"),
      },
      {
        id: "cmd:bg-processes",
        group: "Command",
        label: "Open Background Processes & Local Services Manager",
        detail: "Processes & Logs",
        run: () => dispatchWorkbenchMenuAction("drawer:processes"),
      },
      {
        id: "cmd:full-autonomous",
        group: "Agent",
        label: "Permission Mode: Full Auto (Always Allow · ∞ Unlimited Turns)",
        detail: "Full Auto",
        restoreFocus: true,
        run: () => dispatchWorkbenchMenuAction("agent:policy-full-auto"),
      },
      {
        id: "cmd:semi-auto-policy",
        group: "Agent",
        label: "Permission Mode: Semi-Auto (Auto Read/Edit/HTTP · Ask Shell & Delete)",
        detail: "Semi-Auto",
        restoreFocus: true,
        run: () => dispatchWorkbenchMenuAction("agent:policy-semi-auto"),
      },
      {
        id: "cmd:always-ask-policy",
        group: "Agent",
        label: "Permission Mode: Always Ask (Confirm Before Every Tool)",
        detail: "Always Ask",
        restoreFocus: true,
        run: () => dispatchWorkbenchMenuAction("agent:policy-ask"),
      },
      {
        id: "cmd:unlimited-turns",
        group: "Agent",
        label: "Set Agent Turn Limit: Unlimited (∞)",
        detail: "No Round Limit",
        restoreFocus: true,
        run: () => dispatchWorkbenchMenuAction("agent:turns-unlimited"),
      },
      {
        id: "cmd:compact-thread",
        group: "Agent",
        label: "Agent: Compact Active Thread Context",
        detail: "Context Hygiene",
        run: () => dispatchWorkbenchMenuAction("agent:compact"),
      },
      {
        id: "cmd:stop-active-run",
        group: "Agent",
        label: "Agent: Stop Active Autonomous Run",
        detail: "Cancel Stream",
        restoreFocus: true,
        run: () => dispatchWorkbenchMenuAction("agent:stop"),
      },
      {
        id: "cmd:web3-smart-contract-audit",
        group: "Security",
        label: "Security: Start Smart-Contract / Web3 Protocol Audit",
        detail: "EVM · Solana · Move · Cairo",
        run: () => dispatchWorkbenchMenuAction("agent:web3-audit"),
      },
      {
        id: "cmd:sast-sweep",
        group: "Security",
        label: "Security: Run Workspace Native Rust SAST Sweep",
        detail: "Problems & SAST",
        run: () => dispatchWorkbenchMenuAction("sec:sast-sweep"),
      },
      {
        id: "cmd:audit-radar",
        group: "Security",
        label: "Security: Open Attack-Surface & Sink Radar",
        detail: "12 Surfaces",
        run: () => dispatchWorkbenchMenuAction("sec:audit-radar"),
      },
      {
        id: "cmd:toggle-proxy",
        group: "Security",
        label: "Security: Start / Stop Local MITM HTTP Proxy",
        detail: "Local Proxy",
        restoreFocus: true,
        run: () => dispatchWorkbenchMenuAction("sec:toggle-proxy"),
      },
      {
        id: "cmd:system-permissions",
        group: "Security",
        label: isMacPlatform()
          ? "Settings: System & macOS Permissions Diagnostics"
          : "Settings: System & OS Permissions Diagnostics",
        detail: "Keychain, Sandbox, Shell",
        run: () => openSettingsAtSection("system"),
      },
      {
        id: "cmd:settings-providers",
        group: "Command",
        label: "Settings: Providers, Lyber.ai Sign-In & Keychain API Keys",
        detail: "Settings → Providers",
        run: () => openSettingsAtSection("providers"),
      },
      {
        id: "cmd:settings-protocol-lab",
        group: "Command",
        label: "Settings: Model Benchmark & Protocol Lab",
        detail: "Streaming & Parsers",
        run: () => openSettingsAtSection("protocol-lab"),
      },
      {
        id: "cmd:settings-mcp",
        group: "Command",
        label: "Settings: MCP Servers (Stdio) & Tool Discovery",
        detail: "Settings → MCP",
        run: () => openSettingsAtSection("mcp"),
      },
      {
        id: "cmd:settings-proxy-pool",
        group: "Security",
        label: "Settings: Local Proxy, Local CA & Upstream Proxy Pool (SOCKS5)",
        detail: "Settings → Proxy",
        run: () => openSettingsAtSection("proxy"),
      },
      {
        id: "cmd:settings-roe-sandbox",
        group: "Security",
        label: "Settings: Scope Rules, Sandbox Runtime & Security",
        detail: "Settings → Security",
        run: () => openSettingsAtSection("safety"),
      },
      {
        id: "cmd:settings-snippets",
        group: "Agent",
        label: "Settings: Agent Defaults & Custom Slash Prompt Snippets",
        detail: "Settings → Agent",
        run: () => openSettingsAtSection("agent-defaults"),
      },
      {
        id: "cmd:settings-custom-theme",
        group: "Theme",
        label: "Settings: Themes, Visual Presets & VS Code Theme JSON Import",
        detail: "Settings → Appearance",
        run: () => openSettingsAtSection("appearance"),
      },
      {
        id: "cmd:settings-keybindings",
        group: "Command",
        label: "Settings: Customize Keyboard Shortcuts & Keybindings",
        detail: "Settings → Keybindings",
        run: () => openSettingsAtSection("keybindings"),
      },
      {
        id: "cmd:split-editor",
        group: "Layout",
        label: "View: Toggle Split Editor",
        detail: shortcutLabel("splitEditor"),
        run: () => dispatchWorkbenchMenuAction("split-editor"),
      },
      {
        id: "cmd:add-workspaces",
        group: "Workspace",
        label: "Workspace: Add Folder(s) to Workspaces…",
        detail: "Multi-Folder",
        run: () => dispatchWorkbenchMenuAction("open-workspace"),
      },
      {
        id: "cmd:view-workspaces",
        group: "Workspace",
        label: "View: Open Workspaces & Chats Tree",
        detail: "Sidebar",
        run: () => {
          const st = useWorkbenchStore.getState();
          if (st.shellMode === "harness") {
            st.setLeftOpen(true);
          } else {
            st.setActiveView("workspaces");
          }
        },
      },
      {
        id: "cmd:new-thread",
        group: "Agent",
        label: "Agent: New Conversation Thread",
        detail: "Chat",
        run: () => createNewThread(),
      },
      {
        id: "cmd:mode-swarm",
        group: "Agent",
        label: "Agent: Switch to Planner → Workers Objective Mode",
        detail: "Multi-Agent DAG",
        run: () => {
          updateActiveAgentConfig({ orchestrationMode: "planner-workers" });
          useWorkbenchStore.getState().focusAgentStage();
        },
      },
      {
        id: "cmd:sync-models",
        group: "Agent",
        label: "Agent: Sync Live Models & Capabilities from Active Provider",
        detail: "Live /models",
        run: () => {
          void syncProviderModels(activeThreadProvider, { notify: true });
        },
      },
      ...PROVIDER_PRESETS.map((preset) => ({
        id: `cmd:provider-${preset.id}`,
        group: "Agent",
        label: `Agent: Switch Provider to ${preset.name}${preset.id === (settings.defaultProvider ?? "lyber") ? " (Default)" : ""}`,
        detail: activeThreadProvider === preset.id ? `${preset.wireFormat} (Active)` : preset.wireFormat,
        run: () => {
          const discovered = (remoteModelsByProvider[preset.id] ?? []).filter((m) => m.ready);
          const rememberedId = settings.defaultModelByProvider?.[preset.id];
          const preferred =
            (rememberedId ? discovered.find((m) => m.id === rememberedId) : undefined) ?? discovered[0];
          updateActiveAgentConfig({
            provider: preset.id,
            wireFormat: preferred?.recommendedWireFormat ?? preset.wireFormat,
            modelId: preferred?.id ?? rememberedId ?? "",
            customModelOverride: !preferred && rememberedId ? rememberedId : "",
          });
          useWorkbenchStore.getState().focusAgentStage();
          announce(`Switched active provider to ${preset.name}`);
        },
      })),
      {
        id: "cmd:proxy-intercept-toggle",
        group: "Security",
        label: "Proxy: Arm / Disarm Live Breakpoint Intercept",
        detail: "MITM Queue",
        run: () => {
          useWorkbenchStore.getState().toggleProxyIntercepting();
        },
      },
      {
        id: "cmd:proxy-launch-browser",
        group: "Security",
        label: "Proxy: Launch Isolated Lab Browser through Local Proxy",
        detail: "Chromium CDP",
        run: () => {
          const st = useWorkbenchStore.getState();
          if (!st.proxyRunning) {
            pushToast("warning", "Start the Local HTTP Proxy first before launching the Lab Browser.");
            return;
          }
          let effectiveHost = st.settings.proxyHost;
          let effectivePort = st.settings.proxyPort;
          if (st.activeProxyAddr) {
            const v6 = /^\[([^\]]+)\]:(\d+)$/.exec(st.activeProxyAddr);
            const v4 = /^([^:]+):(\d+)$/.exec(st.activeProxyAddr);
            const match = v6 ?? v4;
            if (match) {
              effectiveHost = match[1];
              effectivePort = Number.parseInt(match[2], 10) || st.settings.proxyPort;
            }
          }
          void ipc
            .launchLabBrowser(effectiveHost, effectivePort, "about:blank")
            .then((res) => {
              if (res.ok) pushToast("success", `Launched ${res.browserName} routed via ${res.proxyUrl}`);
              else pushToast("error", res.error || "Failed launching lab browser");
            })
            .catch((e) => pushToast("error", `Lab browser error: ${String(e)}`));
        },
      },
      {
        id: "cmd:web3-static-scan",
        group: "Security",
        label: "Web3: Run Static Multi-Chain Security Scan (EVM/Solana/Move/Cairo/CosmWasm)",
        detail: "abliterated-web3",
        run: () => {
          const st = useWorkbenchStore.getState();
          if (!st.workspaceRoot) {
            pushToast("info", "Open a workspace folder first to run a Web3 scan");
            return;
          }
          void st
            .runWeb3SecurityScanInStore({ family: "all" })
            .then((diags) => {
              if (diags === null) return;
              pushToast(diags.length > 0 ? "info" : "success", `Web3 static scan finished: ${diags.length} findings`);
            });
        },
      },
      {
        id: "cmd:mount-external-folder",
        group: "Workspace",
        label: "Workspace: Mount External Folder…",
        detail: "Read-Only / Read-Write",
        run: () => {
          void useWorkbenchStore.getState().mountExternalFolder();
        },
      },
      {
        id: "cmd:close-all-tabs",
        group: "Workbench",
        label: "Tabs: Close All Unpinned Tabs",
        detail: "Editor",
        run: () => {
          useWorkbenchStore.getState().closeAllTabs();
        },
      },
      {
        id: "cmd:clear-intent-graph",
        group: "Agent",
        label: "Graph: Clear Exploration & Intent Graph",
        detail: "Dual-Graph",
        run: () => {
          useWorkbenchStore.getState().clearIntentGraph();
          pushToast("info", "Cleared Exploration & Intent Graph");
        },
      },
      {
        id: "cmd:git-fetch",
        group: "Git",
        label: "Git: Fetch Remotes (--prune)",
        detail: "Source Control",
        run: () => {
          if (!workspaceRoot) {
            pushToast("info", "Open a workspace folder first to fetch Git remotes");
            return;
          }
          const targetRoot = workspaceRoot;
          void ipc
            .gitFetchRemotes(targetRoot)
            .then(() => {
              if (useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
              void useWorkbenchStore.getState().refreshGitSummary();
              pushToast("success", "Fetched Git remotes");
            })
            .catch((e) => {
              if (useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                pushToast("error", `Git fetch failed: ${String(e)}`);
              }
            });
        },
      },
      {
        id: "cmd:git-pull",
        group: "Git",
        label: "Git: Pull Remote Changes (--ff-only)",
        detail: "Source Control",
        run: () => {
          if (!workspaceRoot) {
            pushToast("info", "Open a workspace folder first to pull Git changes");
            return;
          }
          const targetRoot = workspaceRoot;
          void ipc
            .gitPullChanges(targetRoot)
            .then(() => {
              if (useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
              void useWorkbenchStore.getState().refreshGitSummary();
              useWorkbenchStore.getState().bumpExplorerRefresh();
              pushToast("success", "Pulled latest changes");
            })
            .catch((e) => {
              if (useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                pushToast("error", `Git pull failed: ${String(e)}`);
              }
            });
        },
      },
      {
        id: "cmd:git-push",
        group: "Git",
        label: "Git: Push Current Branch to Remote",
        detail: "Source Control",
        run: () => {
          if (!workspaceRoot) {
            pushToast("info", "Open a workspace folder first to push Git commits");
            return;
          }
          const targetRoot = workspaceRoot;
          void ipc
            .gitPushChanges(targetRoot, false)
            .then(() => {
              if (useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
              void useWorkbenchStore.getState().refreshGitSummary();
              pushToast("success", "Pushed branch to remote");
            })
            .catch((e) => {
              if (useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                pushToast("error", `Git push failed: ${String(e)}`);
              }
            });
        },
      },
      {
        id: "cmd:git-init",
        group: "Git",
        label: "Git: Initialize Repository in Active Workspace",
        detail: "Source Control",
        run: () => {
          if (!workspaceRoot) {
            pushToast("info", "Open a workspace folder first to initialize a Git repository");
            return;
          }
          const targetRoot = workspaceRoot;
          void ipc
            .gitInitRepo(targetRoot)
            .then(() => {
              if (useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
              void useWorkbenchStore.getState().refreshGitSummary();
              pushToast("success", "Initialized Git repository");
            })
            .catch((e) => {
              if (useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                pushToast("error", `Git init failed: ${String(e)}`);
              }
            });
        },
      },
      {
        id: "cmd:open-github-repo",
        group: "About",
        label: "Visit GitHub Repository (jjang-ai/abliteratedtools)",
        detail: "GitHub",
        restoreFocus: true,
        run: () => {
          ipc
            .openExternalUrl("https://github.com/jjang-ai/abliteratedtools")
            .then(() => announce("Opened GitHub repository"))
            .catch((err) => pushToast("error", `Failed opening link: ${String(err)}`));
        },
      },
      {
        id: "cmd:ops-sweep-temp",
        group: "Operations",
        label: "Ops: Sweep Temp Artifacts (Browser Profiles & Old Shots)",
        detail: "Disk Hygiene",
        run: () => {
          void ipc
            .sweepTempArtifacts(workspaceRoot || undefined)
            .then((res) => {
              const kb = Math.round(res.reclaimedBytes / 1024);
              pushToast(
                res.removedItems > 0 ? "success" : "info",
                res.removedItems > 0
                  ? `Swept ${res.removedItems} temp artifact(s), reclaimed ${kb.toLocaleString()} KiB`
                  : "No stale temp artifacts found"
              );
            })
            .catch((e) => pushToast("error", `Sweep failed: ${String(e)}`));
        },
      },
      {
        id: "cmd:ops-db-health",
        group: "Operations",
        label: "Database: Check Local Database Health & Integrity",
        detail: "Diagnostics",
        run: () => {
          void useWorkbenchStore
            .getState()
            .refreshDbHealth()
            .then((h) => {
              pushToast(
                h.ok ? "success" : "error",
                h.ok ? "Local database healthy" : `Database issue: ${h.error ?? "degraded"}`
              );
            });
        },
      },
      ...(() => {
        const stNow = useWorkbenchStore.getState();
        const activeTid = stNow.activeThreadId;
        const activeThreadBusy = Boolean(
          activeTid && (stNow.activeRunIdsByThread[activeTid] || stNow.compactingThreads[activeTid])
        );
        const turnChk = activeTid && !activeThreadBusy ? stNow.turnCheckpointsByThread[activeTid] : undefined;
        const out: PaletteItem[] = [];
        if (turnChk) {
          out.push({
            id: "cmd:resume-interrupted-turn",
            group: "Agent",
            label: `Agent: Resume Interrupted Turn (Round ${turnChk.roundIdx})`,
            detail: turnChk.reason || "Saved turn checkpoint",
            run: () => {
              void stNow.resumeTurnFromCheckpoint(activeTid);
            },
          });
        }
        const lastReverted = stNow.checkpoints.find((c) => c.threadId === activeTid && c.reverted);
        if (lastReverted) {
          out.push({
            id: "cmd:redo-last-checkpoint",
            group: "Agent",
            label: `Checkpoint: Redo Last Reverted Edit (${lastReverted.filePath.split(/[\\/]/).pop() ?? lastReverted.filePath})`,
            detail: lastReverted.toolName,
            run: () => {
              void stNow.reapplyCheckpointById(lastReverted.id);
            },
          });
        }
        return out;
      })(),
      ...(() => {
        const prov = activeThreadProvider;
        const discovered = (remoteModelsByProvider[prov] ?? []).filter((m) => m.ready);
        return discovered.slice(0, 12).map((m) => ({
          id: `cmd:model:${prov}:${m.id}`,
          group: "Agent",
          label: `Agent: Switch Model → ${m.id}`,
          detail: `${Math.round(m.contextLength / 1024)}k context, ${m.recommendedWireFormat ?? "chat"}`,
          run: () => {
            updateActiveAgentConfig({ modelId: m.id, customModelOverride: "" });
            useWorkbenchStore.getState().focusAgentStage();
            announce(`Switched active model to ${m.id}`);
          },
        }));
      })(),
      {
        id: "cmd:toggle-left",
        group: "Layout",
        label:
          shellMode === "harness"
            ? leftOpen ? "Hide Workspaces Rail" : "Show Workspaces Rail"
            : leftOpen ? "Hide Left Sidebar" : "Show Left Sidebar",
        detail: shortcutLabel("toggleSidebar"),
        run: () => setLeftOpen(!leftOpen),
      },
      {
        id: "cmd:toggle-bottom",
        group: "Layout",
        label:
          shellMode === "harness"
            ? "Open Bottom Drawer (Terminal & Processes in IDE)"
            : bottomOpen
              ? "Hide Bottom Drawer (Terminal)"
              : "Show Bottom Drawer (Terminal)",
        detail: shortcutLabel("toggleBottomDrawer"),
        run: () => {
          if (shellMode === "harness") {
            useWorkbenchStore.getState().setShellMode("ide");
            setBottomOpen(true);
          } else {
            setBottomOpen(!bottomOpen);
          }
        },
      },
      {
        id: "cmd:toggle-harness-mode",
        group: "Layout",
        label:
          shellMode === "harness"
            ? "View: Switch to 4-Zone IDE Workbench Mode"
            : "View: Switch to Pure Agentic Harness Mode",
        detail: shortcutLabel("toggleHarnessMode"),
        run: () => toggleShellMode(),
      },
      {
        id: "cmd:toggle-right",
        group: "Layout",
        label:
          shellMode === "harness"
            ? rightOpen ? "Hide Inspector" : "Show Inspector"
            : rightOpen ? "Hide Right Agent Dock" : "Show Right Agent Dock",
        detail: shortcutLabel("toggleAgentDock"),
        run: () => setRightOpen(!rightOpen),
      },
      {
        id: "cmd:zen-mode",
        group: "Layout",
        label: zenMode ? "View: Exit Zen Focus Mode (Restore Panels)" : "View: Enter Zen Focus Mode (Maximize Editor)",
        detail: shortcutLabel("zenMode"),
        run: () => toggleZenMode(),
      },
      {
        id: "cmd:reset-layout",
        group: "Layout",
        label: "View: Reset Workbench Layout (Default Panes)",
        detail: "Layout",
        run: () => {
          resetLayout();
          announce("Reset workbench layout to default pane sizes");
        },
      },
      {
        id: "cmd:zoom-in",
        group: "Layout",
        label: "View: Zoom In (+5%)",
        detail: shortcutLabel("zoomIn"),
        run: () => {
          const next = Math.min(130, (settings.uiZoom ?? 100) + 5);
          updateSettings({ uiZoom: next });
          announce(`Window zoom ${next}%`);
        },
      },
      {
        id: "cmd:zoom-out",
        group: "Layout",
        label: "View: Zoom Out (-5%)",
        detail: shortcutLabel("zoomOut"),
        run: () => {
          const next = Math.max(80, (settings.uiZoom ?? 100) - 5);
          updateSettings({ uiZoom: next });
          announce(`Window zoom ${next}%`);
        },
      },
      {
        id: "cmd:zoom-reset",
        group: "Layout",
        label: "View: Reset Window Zoom (100%)",
        detail: shortcutLabel("zoomReset"),
        run: () => {
          updateSettings({ uiZoom: 100 });
          announce("Window zoom reset to 100%");
        },
      },
      {
        id: "cmd:view-explorer",
        group: "View",
        label: "View: Show Explorer Sidebar",
        detail: shortcutLabel("viewExplorer"),
        run: () => setActiveView("explorer"),
      },
      {
        id: "cmd:view-search",
        group: "View",
        label: "View: Show Search & Replace Sidebar",
        detail: shortcutLabel("viewSearch"),
        run: () => setActiveView("search"),
      },
      {
        id: "cmd:view-git",
        group: "View",
        label: "View: Show Source Control & Checkpoints Sidebar",
        detail: shortcutLabel("viewGit"),
        run: () => setActiveView("git"),
      },
      {
        id: "cmd:view-engagement",
        group: "View",
        label: "View: Show Engagement, Scope & Findings Sidebar",
        detail: shortcutLabel("viewEngagement"),
        run: () => setActiveView("engagement"),
      },
      {
        id: "cmd:view-http",
        group: "View",
        label: "View: Show HTTP / API Proxy Workbench Sidebar",
        detail: shortcutLabel("viewHttp"),
        run: () => setActiveView("http"),
      },
      {
        id: "cmd:view-scanners",
        group: "View",
        label: "View: Show Scanners, Audit Radar & MCP Sidebar",
        detail: shortcutLabel("viewScanners"),
        run: () => setActiveView("scanners"),
      },
      {
        id: "cmd:policy-rules",
        group: "Policy",
        label: "Policy: Open or Create .abliteratedrules (Workspace Agent Rules)",
        detail: "16 KiB Cap",
        run: () => {
          void openOrCreateWorkspacePolicyFile("rules");
        },
      },
      {
        id: "cmd:policy-ignore",
        group: "Policy",
        label: "Policy: Open or Create .abliteratedignore (SAST Suppressions)",
        detail: "Auto-Rescans",
        run: () => {
          void openOrCreateWorkspacePolicyFile("ignore");
        },
      },
      {
        id: "cmd:export-audit-md",
        group: "Security",
        label: "Report: Export Executive Defensive Audit (Markdown)",
        detail: "Findings + SAST",
        run: () => {
          void exportExecutiveDefensiveReport("markdown");
        },
      },
      {
        id: "cmd:export-audit-html",
        group: "Security",
        label: "Report: Export Executive Defensive Audit (HTML)",
        detail: "Findings + SAST",
        run: () => {
          void exportExecutiveDefensiveReport("html");
        },
      },
      {
        id: "cmd:export-audit-sarif",
        group: "Security",
        label: "Report: Export Executive Defensive Audit (SARIF 2.1.0)",
        detail: "CI / GitHub",
        run: () => {
          void exportExecutiveDefensiveReport("sarif");
        },
      },
      {
        id: "cmd:export-sbom-cyclonedx",
        group: "Security",
        label: "Report: Export Workspace SBOM (CycloneDX 1.5 JSON)",
        detail: "Supply-Chain",
        run: () => {
          void exportWorkspaceSbomCyclonedx();
        },
      },
      {
        id: "cmd:posture-gate-open",
        group: "Security",
        label: "Security: Open Workspace Posture Gate & Telemetry Hub",
        detail: "Pass / Warn / Fail",
        run: () =>
          openSpecialTab("telemetry", "special:telemetry", "Telemetry & Data Hub", {
            subtitle: "Posture Gate & Storage",
          }),
      },
      {
        id: "cmd:posture-copy-md",
        group: "Security",
        label: "Security: Copy Posture Gate Summary (Markdown)",
        detail: "Clipboard",
        restoreFocus: true,
        run: () => {
          const st = useWorkbenchStore.getState();
          const startRoot = st.workspaceRoot;
          void (async () => {
            let ignoreValidation = undefined;
            if (startRoot) {
              try {
                const rawIgnore = await ipc.readFileText(joinPath(startRoot, ".abliteratedignore"));
                ignoreValidation = parseAbliteratedIgnore(rawIgnore);
              } catch {
                // .abliteratedignore absent — treat as uninspected
              }
            }
            const latestSt = useWorkbenchStore.getState();
            if (latestSt.workspaceRoot !== startRoot) return;
            const report = evaluateWorkspacePosture({
              workspaceName: startRoot || "workspace",
              engagementName: latestSt.engagementName,
              sastDiagnostics: latestSt.sastDiagnostics,
              sastBaseline: loadWorkspaceSastBaseline(startRoot),
              findings: latestSt.findings,
              sbomInventory: latestSt.sbomInventory,
              ignoreValidation,
              scopeRules: latestSt.scopeRules,
              mandatoryScopeAttestation: latestSt.settings.mandatoryScopeAttestation,
            });
            const ok = await copyTextToClipboard(formatPostureMarkdown(report));
            if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
            if (ok) {
              latestSt.pushToast(
                "success",
                `Copied Posture Gate (${report.status.toUpperCase()} ${report.score}/100) to clipboard`
              );
              latestSt.announce("Copied workspace security posture gate Markdown summary");
            } else {
              latestSt.pushToast("error", "Clipboard unavailable for copying Posture Gate summary");
            }
          })();
        },
      },
      {
        id: "cmd:posture-attach-agent",
        group: "Security",
        label: "Security: Attach @POSTURE Gate Summary to Agent Context",
        detail: "Right Dock",
        run: () => {
          const st = useWorkbenchStore.getState();
          const startRoot = st.workspaceRoot;
          void (async () => {
            let ignoreValidation = undefined;
            if (startRoot) {
              try {
                const rawIgnore = await ipc.readFileText(joinPath(startRoot, ".abliteratedignore"));
                ignoreValidation = parseAbliteratedIgnore(rawIgnore);
              } catch {
                // .abliteratedignore absent
              }
            }
            const latestSt = useWorkbenchStore.getState();
            if (latestSt.workspaceRoot !== startRoot) return;
            const report = evaluateWorkspacePosture({
              workspaceName: startRoot || "workspace",
              engagementName: latestSt.engagementName,
              sastDiagnostics: latestSt.sastDiagnostics,
              sastBaseline: loadWorkspaceSastBaseline(startRoot),
              findings: latestSt.findings,
              sbomInventory: latestSt.sbomInventory,
              ignoreValidation,
              scopeRules: latestSt.scopeRules,
              mandatoryScopeAttestation: latestSt.settings.mandatoryScopeAttestation,
            });
            latestSt.attachContextChip({
              id: "posture:workspace",
              kind: "file",
              label: `@POSTURE (${report.status.toUpperCase()} ${report.score}/100)`,
              detail: report.verdictSummary,
              payload: formatPostureAgentContext(report),
            });
            latestSt.pushToast(
              "success",
              `Attached @POSTURE (${report.status.toUpperCase()} ${report.score}/100) to Agent context`
            );
            latestSt.announce(
              `Attached workspace security posture gate (${report.status}, ${report.score} of 100) to agent context`
            );
          })();
        },
      },
      {
        id: "cmd:agent-toggle-swarm-mode",
        group: "Agent",
        label: "Agent: Toggle Direct Thread / Swarm Mode",
        detail: "Orchestration",
        restoreFocus: true,
        run: () => {
          const st = useWorkbenchStore.getState();
          const cur = st.threads.find((t) => t.id === st.activeThreadId) ?? st.threads[0];
          const nextMode = cur?.config.orchestrationMode === "planner-workers" ? "direct" : "planner-workers";
          updateActiveAgentConfig({ orchestrationMode: nextMode });
          pushToast(
            "info",
            nextMode === "planner-workers"
              ? "Swarm Mode enabled (sub-agents & multi-lane)"
              : "Direct Thread Mode enabled (single-thread focus)"
          );
          announce(
            nextMode === "planner-workers" ? "Swarm mode enabled" : "Switched to Direct Thread mode",
            "essential"
          );
        },
      },
      {
        id: "cmd:agent-cycle-sandbox",
        group: "Agent",
        label: `Security: Switch Sandbox Mode (current: ${
          settings.sandboxMode === "container"
            ? "OCI Container"
            : settings.sandboxMode === "macos-sandbox-exec"
              ? "Seatbelt"
              : "Off (Direct Host)"
        })`,
        detail: isMacPlatform() ? "Host / Seatbelt / OCI" : "Host / OCI",
        restoreFocus: true,
        run: () => {
          const order: Array<"none" | "macos-sandbox-exec" | "container"> = isMacPlatform()
            ? ["none", "macos-sandbox-exec", "container"]
            : ["none", "container"];
          const curMode = useWorkbenchStore.getState().settings.sandboxMode ?? "none";
          const idx = order.indexOf(curMode);
          const next = order[(idx + 1) % order.length];
          updateSettings({ sandboxMode: next });
          pushToast(
            "info",
            next === "none"
              ? "Sandbox Mode: Off (Direct Host Shell)"
              : next === "macos-sandbox-exec"
                ? "Sandbox Mode: macOS Seatbelt"
                : "Sandbox Mode: OCI Container"
          );
        },
      },
      {
        id: "cmd:agent-jump-next-running",
        group: "Agent",
        label: "Agent: Jump to Next Running Stream / Lane",
        detail: "Active Streams",
        run: () => {
          const st = useWorkbenchStore.getState();
          const runningIds = Object.keys(st.activeRunIdsByThread).filter(
            (tid) => Boolean(st.activeRunIdsByThread[tid]) && st.threads.some((t) => t.id === tid)
          );
          if (runningIds.length === 0) {
            pushToast("info", "No active agent streams are running right now");
            return;
          }
          const curIdx = runningIds.indexOf(st.activeThreadId);
          const nextTid = runningIds[(curIdx + 1) % runningIds.length];
          st.focusAgentStage({ threadId: nextTid });
          const nextThread = st.threads.find((t) => t.id === nextTid);
          announce(`Focused running stream ${nextThread?.title ?? nextTid}`, "essential");
        },
      },
      {
        id: "cmd:agent-stop-swarms",
        group: "Agent",
        label: "Agent: Stop All Running Swarms",
        detail: "Swarm Halt",
        restoreFocus: true,
        run: () => {
          const st = useWorkbenchStore.getState();
          const hasLive = st.swarmSessions.some(
            (sw) => sw.status === "running" || sw.status === "planning" || sw.status === "synthesizing"
          );
          if (!hasLive) {
            pushToast("info", "No running Swarm sessions to stop");
            return;
          }
          st.stopAllActiveSwarms();
        },
      },
      {
        id: "cmd:agent-stop-all",
        group: "Agent",
        label: "Agent: Stop All Active Runs & Swarms",
        detail: "Emergency Halt",
        restoreFocus: true,
        run: () => {
          useWorkbenchStore.getState().stopAllRuns();
          pushToast("info", "Stopped all active agent turns and swarms");
        },
      },
      {
        id: "cmd:pure-harness-mode",
        group: "Layout",
        label: "View: Switch to Pure Harness Mode (Focused Agent Console & Trajectory)",
        detail: "Harness Mode",
        run: () => {
          useWorkbenchStore.getState().setShellMode("harness");
        },
      },
      {
        id: "cmd:ide-workbench-mode",
        group: "Layout",
        label: "View: Switch to Full 4-Zone IDE Workbench Mode",
        detail: "IDE Mode",
        run: () => {
          useWorkbenchStore.getState().setShellMode("ide");
        },
      },
      {
        id: "cmd:git-precommit-guard",
        group: "Security",
        label: "Security: Run Pre-Commit Secret & SAST Hygiene Guard",
        detail: "Staged Diff",
        restoreFocus: !workspaceRoot,
        run: () => {
          const st = useWorkbenchStore.getState();
          if (!st.workspaceRoot) {
            st.pushToast("info", "Open a workspace folder before running Pre-Commit Guard");
            st.announce("Open a workspace folder before running Pre-Commit Guard");
            return;
          }
          st.setActiveView("git");
          st.requestPreCommitGuardScan();
        },
      },
      {
        id: "cmd:theme-carbon-obsidian",
        group: "Theme",
        label: "Theme: Carbon Obsidian (Matte Deep Charcoal + Crisp White)",
        detail: "Default",
        restoreFocus: true,
        run: () => {
          updateSettings({ themeId: "carbon-obsidian" });
          announce("Switched theme to Carbon Obsidian");
        },
      },
      {
        id: "cmd:theme-carbon-polar",
        group: "Theme",
        label: "Theme: Carbon Polar (Architectural Pure White + Crisp Graphite)",
        detail: "Light Mode",
        restoreFocus: true,
        run: () => {
          updateSettings({ themeId: "carbon-polar" });
          announce("Switched theme to Carbon Polar");
        },
      },
      {
        id: "cmd:theme-carbon-oled",
        group: "Theme",
        label: "Theme: Carbon Pure OLED (True Black + Crisp Monochrome)",
        detail: "High Contrast",
        restoreFocus: true,
        run: () => {
          updateSettings({ themeId: "carbon-oled" });
          announce("Switched theme to Carbon Pure OLED");
        },
      },
      {
        id: "cmd:theme-obsidian",
        group: "Theme",
        label: "Theme: Lyber Obsidian (Warm Charcoal + Burnished Gold)",
        detail: "Secondary",
        restoreFocus: true,
        run: () => {
          updateSettings({ themeId: "lyber-obsidian" });
          announce("Switched theme to Lyber Obsidian");
        },
      },
      {
        id: "cmd:theme-oled",
        group: "Theme",
        label: "Theme: Lyber Pure OLED (True Black + Gold)",
        detail: "Secondary OLED",
        restoreFocus: true,
        run: () => {
          updateSettings({ themeId: "lyber-oled" });
          announce("Switched theme to Lyber Pure OLED");
        },
      },
      ...LANGUAGE_OPTIONS.map((opt) => ({
        id: `cmd:lang-${opt.id}`,
        group: t("palette.groupLanguage"),
        label: t("palette.switchLanguage", { lang: `${opt.nativeLabel} (${opt.englishLabel})` }),
        detail: opt.code,
        restoreFocus: true,
        run: () => {
          updateSettings({ uiLanguage: opt.id });
          pushToast("success", `Interface language: ${opt.nativeLabel}`);
          announce(`Switched interface language to ${opt.englishLabel}`);
        },
      })),
      {
        id: "cmd:about-credits",
        group: "About",
        label: "About: abliterated.tools & Credits (Eric Jang · dealign.ai)",
        detail: "Proprietary · All Rights Reserved",
        run: () => openSettingsAtSection("about"),
      },
      {
        id: "cmd:check-updates",
        group: "About",
        label: "Check for Updates",
        detail: "Non-intrusive HTTPS release check",
        run: () => {
          openSettingsAtSection("about");
          void useWorkbenchStore.getState().checkForAppUpdates({ manual: true });
        },
      },
      {
        id: "cmd:open-abliterated-site",
        group: "About",
        label: "Visit Official Website: abliterated.tools",
        detail: "abliterated.tools",
        restoreFocus: true,
        run: () => {
          ipc
            .openExternalUrl("https://abliterated.tools")
            .then(() => announce("Opened abliterated.tools"))
            .catch((err) => pushToast("error", `Failed opening link: ${String(err)}`));
        },
      },
      {
        id: "cmd:open-x-dealignai",
        group: "About",
        label: "Follow @dealignai on X (x.com/dealignai)",
        detail: "Eric Jang",
        restoreFocus: true,
        run: () => {
          ipc
            .openExternalUrl("https://x.com/dealignai")
            .then(() => announce("Opened @dealignai on X"))
            .catch((err) => pushToast("error", `Failed opening link: ${String(err)}`));
        },
      },
      {
        id: "cmd:open-dealign-site",
        group: "About",
        label: "Visit dealign.ai",
        detail: "Eric Jang",
        restoreFocus: true,
        run: () => {
          ipc
            .openExternalUrl("https://dealign.ai")
            .then(() => announce("Opened dealign.ai"))
            .catch((err) => pushToast("error", `Failed opening link: ${String(err)}`));
        },
      },
    ];

    const recentOrder = new Map(recentCmdIds.map((id, idx) => [id, idx]));
    const promoteRecentCommands = (list: PaletteItem[]): PaletteItem[] => {
      if (recentOrder.size === 0) return list;
      const recent: PaletteItem[] = [];
      const rest: PaletteItem[] = [];
      for (const item of list) {
        if (recentOrder.has(item.id)) {
          recent.push({ ...item, group: "Recent" });
        } else {
          rest.push(item);
        }
      }
      recent.sort((a, b) => (recentOrder.get(a.id) ?? 99) - (recentOrder.get(b.id) ?? 99));
      return [...recent, ...rest];
    };

    if (paletteMode === "command") {
      const cmdQ = trimmedStart.slice(1).trim();
      if (!cmdQ) return promoteRecentCommands(commands);
      return commands
        .map((c) => ({ item: c, score: fuzzyScore(cmdQ, `${c.label} ${c.group}`) }))
        .filter((x): x is { item: PaletteItem; score: number } => x.score !== null)
        .sort((a, b) => b.score - a.score)
        .slice(0, 64)
        .map((x) => x.item);
    }

    const openTabItems: PaletteItem[] = openTabs
      .filter((t) => t.kind === "editor" && t.filePath)
      .map((t) => ({
        id: `open:${t.id}`,
        group: "Open",
        label: workspaceRoot ? relativeToRoot(workspaceRoot, t.filePath!) : t.title,
        detail: t.pinned
          ? t.dirty
            ? "Pinned · Modified"
            : "Pinned Tab"
          : t.dirty
            ? "Modified Tab"
            : "Open Tab",
        run: () => setActiveTab(t.id),
      }));

    const sbomItems: PaletteItem[] = (sbomInventory?.components ?? []).slice(0, 120).map((comp, idx) => ({
      id: `sbom:${comp.ecosystem}:${comp.name}:${comp.version}:${idx}`,
      group: "Security",
      label: `${comp.name}@${comp.version}`,
      detail: `SBOM · ${comp.ecosystem}${comp.manifestPath ? ` · ${comp.manifestPath}` : ""}`,
      run: () => {
        if (comp.manifestPath && workspaceRoot) {
          const isAbs =
            comp.manifestPath.startsWith("/") ||
            comp.manifestPath.startsWith("\\") ||
            /^[A-Za-z]:[\\/]/.test(comp.manifestPath);
          const full = isAbs ? comp.manifestPath : joinPath(workspaceRoot, comp.manifestPath);
          void openFileAtLine(full, 1);
        } else {
          setActiveView("scanners");
        }
      },
    }));

    const orderedCommands = promoteRecentCommands(commands);
    const all = [...openTabItems, ...recentFileItems, ...orderedCommands, ...sbomItems, ...fileItems];
    const q = query.trim();
    if (!q) return all.slice(0, 28);
    return all
      .map((item) => {
        const labelScore = fuzzyScore(q, item.label);
        const groupScore = fuzzyScore(q, `${item.group} ${item.label}`);
        const base =
          labelScore !== null && groupScore !== null
            ? Math.max(labelScore + 15, groupScore)
            : labelScore !== null
              ? labelScore + 15
              : groupScore;
        if (base === null) return null;
        // Slight recency boost for already-open and recently opened files
        const openBonus = item.group === "Open" ? 10 : item.group === "Recent File" ? 6 : 0;
        return { item, score: base + openBonus };
      })
      .filter((x): x is { item: PaletteItem; score: number } => x !== null)
      .sort((a, b) => b.score - a.score)
      .slice(0, 28)
      .map((x) => x.item);
  }, [
    paletteMode,
    trimmedStart,
    activeEditorTab,
    activeSymbols,
    wsSymbols,
    globalHits,
    recentWorkspaceFiles,
    recentFileItems,
    fileItems,
    query,
    workspaceRoot,
    openTabs,
    activeTabId,
    splitTabId,
    leftOpen,
    bottomOpen,
    rightOpen,
    shellMode,
    harnessPeekOpen,
    toggleShellMode,
    setActiveTab,
    openFileAtLine,
    openDiffTab,
    compareTabWithClipboard,
    compareEditorTabs,
    openSpecialTab,
    openSettingsAtSection,
    updateTabContent,
    setTabLanguage,
    requestEditorAction,
    setSymbolOutlineOpen,
    setNewFilePromptOpen,
    cycleActiveTab,
    togglePinTab,
    clearRecentFiles,
    workspaceBookmarks,
    comparableTabs,
    toggleBookmark,
    clearBookmarks,
    attachContextChip,
    setSplitTab,
    requestCloseTab,
    setLeftOpen,
    setBottomOpen,
    setRightOpen,
    zenMode,
    toggleZenMode,
    resetLayout,
    setActiveView,
    updateSettings,
    createNewThread,
    updateActiveAgentConfig,
    saveAllDirtyTabs,
    reopenLastClosedTab,
    cursorLine,
    editorNavHistory,
    navigateEditorBack,
    navigateEditorForward,
    openOrCreateWorkspacePolicyFile,
    exportExecutiveDefensiveReport,
    exportWorkspaceSbomCyclonedx,
    settings.uiZoom,
    settings.editorMinimap,
    settings.editorWordWrap,
    settings.editorStickyScroll,
    settings.editorRenderWhitespace,
    settings.editorBracketPairGuides,
    settings.editorTabSize,
    settings.editorInsertSpaces,
    settings.sandboxMode,
    settings.keybindingOverrides,
    settings.uiLanguage,
    t,
    activeThreadProvider,
    remoteModelsByProvider,
    syncProviderModels,
    sbomInventory,
    openFileAtLine,
    recentCmdIds,
    announce,
    pushToast,
  ]);

  if (!commandPaletteOpen) return null;

  const safeSelectedIdx = items.length > 0 ? Math.min(selectedIdx, items.length - 1) : 0;

  const execute = (item?: PaletteItem) => {
    if (!item) return;
    if (item.id.startsWith("cmd:")) {
      setRecentCmdIds((prev) => {
        const next = [item.id, ...prev.filter((id) => id !== item.id)].slice(0, 5);
        saveRecentCmdIds(next);
        return next;
      });
    }
    if (item.keepOpen) {
      item.run();
      return;
    }
    skipRestoreFocusRef.current = !item.restoreFocus;
    setCommandPaletteOpen(false);
    item.run();
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onClick={() => setCommandPaletteOpen(false)}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          e.nativeEvent.stopPropagation();
          setCommandPaletteOpen(false);
        } else if (e.key === "Tab") {
          e.preventDefault();
          const focusables = paletteBoxRef.current
            ? Array.from(
                paletteBoxRef.current.querySelectorAll<HTMLElement>(
                  'input:not([disabled]), button:not([disabled]):not([tabindex="-1"])'
                )
              )
            : [];
          if (focusables.length === 0) {
            inputRef.current?.focus();
            return;
          }
          const curIdx = focusables.indexOf(document.activeElement as HTMLElement);
          const nextIdx = e.shiftKey
            ? curIdx <= 0
              ? focusables.length - 1
              : curIdx - 1
            : curIdx < 0 || curIdx >= focusables.length - 1
              ? 0
              : curIdx + 1;
          focusables[nextIdx]?.focus();
        }
      }}
    >
      <div ref={paletteBoxRef} className="palette-box" onClick={(e) => e.stopPropagation()}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            padding: "10px 12px",
            borderBottom: "1px solid var(--border-hairline)",
            flexShrink: 0,
          }}
        >
          <Command size={15} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-label="Search commands, files, symbols, lines, languages, bookmarks, compare tabs, and shortcuts"
            aria-expanded={items.length > 0}
            aria-controls={items.length > 0 ? "cmd-palette-listbox" : undefined}
            aria-activedescendant={items[safeSelectedIdx] ? `palette-opt-${safeSelectedIdx}` : undefined}
            aria-autocomplete="list"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                setCommandPaletteOpen(false);
              }
              if (e.key === "ArrowDown") {
                e.preventDefault();
                if (items.length > 0) {
                  setSelectedIdx((safeSelectedIdx + 1) % items.length);
                }
              }
              if (e.key === "ArrowUp") {
                e.preventDefault();
                if (items.length > 0) {
                  setSelectedIdx((safeSelectedIdx - 1 + items.length) % items.length);
                }
              }
              if (e.key === "Enter" && !isImeComposing(e)) {
                e.preventDefault();
                execute(items[safeSelectedIdx]);
              }
            }}
            placeholder={t("palette.placeholder")}
            className="palette-input"
          />
          {paletteMode === "ws-symbol" && wsSymbolsLoading && (
            <span
              role="status"
              aria-live="polite"
              className="mono"
              style={{
                fontSize: "var(--fs-2xs)",
                color: "var(--accent-gold)",
                padding: "1px 5px",
                borderRadius: 3,
                background: "var(--accent-gold-wash)",
                border: "1px solid var(--accent-gold-edge)",
                flexShrink: 0,
              }}
            >
              Indexing…
            </span>
          )}
          {query.length > 0 && (
            <button
              type="button"
              className="icon-btn"
              aria-label="Clear command palette query"
              title="Clear search query"
              onClick={() => setPrefixMode("")}
              style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            >
              <X size={11} aria-hidden="true" />
            </button>
          )}
          <kbd className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", flexShrink: 0 }}>
            Esc
          </kbd>
        </div>

        {items.length === 0 ? (
          <div
            role="status"
            style={{
              flex: 1,
              minHeight: 0,
              padding: 16,
              textAlign: "center",
              color: "var(--ink-muted)",
              fontSize: "var(--fs-sm)",
            }}
          >
            {paletteMode === "line"
              ? activeEditorTab
                ? "Enter a valid line number such as :42 or :42:8."
                : "Open a code or Markdown file to jump by line number."
              : paletteMode === "symbol"
                ? activeEditorTab
                  ? "No matching symbols in active file."
                  : "Open a code or Markdown file to browse symbols."
                : paletteMode === "ws-symbol"
                  ? !workspaceRoot
                    ? "Open a workspace folder to search symbols."
                    : wsSymbolsLoading
                      ? "Indexing workspace symbols…"
                      : "No matching symbols in workspace."
                  : paletteMode === "global-search"
                    ? globalFtsQuery.length < 2
                      ? "Type at least 2 characters after find: to search findings, threads & captured HTTP across workspaces."
                      : globalHitsLoading
                        ? "Searching across workspaces…"
                        : "No cross-workspace matches found."
                    : paletteMode === "shortcuts"
                      ? globalHitsLoading
                        ? "Searching shortcuts & global index…"
                        : "No matching keyboard shortcuts or global index entries."
                    : paletteMode === "language"
                      ? activeEditorTab
                        ? "No matching language modes."
                        : "Open a code or text file to change its language mode."
                      : paletteMode === "bookmarks"
                        ? !workspaceRoot
                          ? "Open a workspace folder to browse code bookmarks."
                          : workspaceBookmarks.length === 0
                            ? "No code bookmarks pinned yet. Click Bookmark in the editor header or run \"Toggle Bookmark\"."
                            : "No matching bookmarks."
                        : paletteMode === "diff"
                          ? !activeEditorTab
                            ? "Open a code or text file to compare against another open tab."
                            : comparableTabs.length === 0
                              ? "Open at least two code tabs to compare files side-by-side."
                              : "No matching open editor tabs to compare."
                          : t("palette.noMatches")}
          </div>
        ) : (
          <div
            ref={listRef}
            id="cmd-palette-listbox"
            role="listbox"
            aria-label="Command palette results"
            aria-busy={paletteMode === "ws-symbol" && wsSymbolsLoading}
            style={{ flex: 1, minHeight: 0, maxHeight: "min(calc(360px * var(--ui-zoom, 1)), 58vh)", overflowY: "auto", padding: 6 }}
          >
            {items.map((item, idx) => (
              <button
                key={item.id}
                id={`palette-opt-${idx}`}
                type="button"
                role="option"
                aria-selected={idx === safeSelectedIdx}
                tabIndex={-1}
                onClick={() => execute(item)}
                onMouseEnter={() => setSelectedIdx(idx)}
                style={{
                  width: "100%",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  padding: "7px 10px",
                  borderRadius: 4,
                  border: "none",
                  cursor: "pointer",
                  textAlign: "left",
                  background: idx === safeSelectedIdx ? "var(--accent-gold-wash)" : "transparent",
                  color: idx === safeSelectedIdx ? "var(--ink-primary)" : "var(--ink-secondary)",
                }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                  {item.group === "Recent File" ? (
                    <Clock size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "Bookmark" ? (
                    <Bookmark size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "Compare" ? (
                    <FileDiff size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "File" || item.group === "Open" || item.group === "Policy" || item.group === "Language" ? (
                    <FileCode
                      size={13}
                      aria-hidden="true"
                      color={item.group === "Open" || item.group === "Policy" || item.group === "Language" ? "var(--accent-gold)" : "var(--ink-muted)"}
                      style={{ flexShrink: 0 }}
                    />
                  ) : item.group === "Symbol" || item.group === "Workspace" ? (
                    <ListTree size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "Line" ? (
                    <Hash size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "Shortcut" ? (
                    <Keyboard size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "Theme" ? (
                    <Palette size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "Security" ? (
                    <Radar size={13} aria-hidden="true" color="var(--sev-high)" style={{ flexShrink: 0 }} />
                  ) : item.group === "Command" ? (
                    <Settings size={13} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
                  ) : item.group === "View" ? (
                    <SlidersHorizontal size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : item.group === "About" || item.group === "Locale" ? (
                    <Globe size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : (
                    <Terminal size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  )}
                  <span
                    title={item.label}
                    style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                  >
                    {item.label}
                  </span>
                </span>
                <span
                  title={item.detail ? `${item.group} — ${item.detail}` : item.group}
                  style={{
                    fontSize: "var(--fs-xs)",
                    color: idx === safeSelectedIdx ? "var(--ink-secondary)" : "var(--ink-muted)",
                    flexShrink: 0,
                    maxWidth: "52%",
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 8,
                    overflow: "hidden",
                    whiteSpace: "nowrap",
                  }}
                >
                  <span>{item.group}</span>
                  {item.detail && (
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", opacity: 0.85 }}>
                      {item.detail}
                    </span>
                  )}
                </span>
              </button>
            ))}
          </div>
        )}

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            flexWrap: "wrap",
            padding: "5px 12px",
            borderTop: "1px solid var(--border-hairline)",
            background: "var(--bg-surface)",
            fontSize: "var(--fs-2xs)",
            color: "var(--ink-muted)",
            flexShrink: 0,
          }}
        >
          <div
            role="group"
            aria-label="Command palette search modes"
            style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}
          >
            <button
              type="button"
              aria-pressed={paletteMode === "command"}
              title="Filter workbench commands (>)"
              onMouseDown={(e) => e.preventDefault()}
              className={`code-action-btn ${paletteMode === "command" ? "gold" : ""}`}
              onClick={() => setPrefixMode(">")}
            >
              &gt; Commands
            </button>
            <button
              type="button"
              aria-pressed={paletteMode === "symbol"}
              title="Browse symbols in the active editor file (@)"
              onMouseDown={(e) => e.preventDefault()}
              className={`code-action-btn ${paletteMode === "symbol" ? "gold" : ""}`}
              onClick={() => setPrefixMode("@")}
            >
              @ Symbols
            </button>
            <button
              type="button"
              aria-pressed={paletteMode === "ws-symbol"}
              title="Search symbols across the entire workspace (#)"
              onMouseDown={(e) => e.preventDefault()}
              className={`code-action-btn ${paletteMode === "ws-symbol" ? "gold" : ""}`}
              onClick={() => setPrefixMode("#")}
            >
              # Workspace
            </button>
            <button
              type="button"
              aria-pressed={paletteMode === "line"}
              title="Jump to line or line:column in active file (:)"
              onMouseDown={(e) => e.preventDefault()}
              className={`code-action-btn ${paletteMode === "line" ? "gold" : ""}`}
              onClick={() => setPrefixMode(":")}
            >
              : Go to Line
            </button>
            <button
              type="button"
              aria-pressed={paletteMode === "global-search"}
              title="Search findings, threads & captured HTTP across all workspaces (find:)"
              onMouseDown={(e) => e.preventDefault()}
              className={`code-action-btn ${paletteMode === "global-search" ? "gold" : ""}`}
              onClick={() => setPrefixMode("find:")}
            >
              find: Global
            </button>
            <button
              type="button"
              aria-pressed={paletteMode === "shortcuts"}
              title="Browse & run live keyboard shortcuts (?)"
              onMouseDown={(e) => e.preventDefault()}
              className={`code-action-btn ${paletteMode === "shortcuts" ? "gold" : ""}`}
              onClick={() => setPrefixMode("?")}
            >
              ? Shortcuts
            </button>
            {workspaceRoot && (
              <button
                type="button"
                aria-pressed={paletteMode === "bookmarks"}
                title="Browse pinned workspace code bookmarks (bm:)"
                onMouseDown={(e) => e.preventDefault()}
                className={`code-action-btn ${paletteMode === "bookmarks" ? "gold" : ""}`}
                onClick={() => setPrefixMode("bm:")}
              >
                bm: Bookmarks{workspaceBookmarks.length > 0 ? ` (${workspaceBookmarks.length})` : ""}
              </button>
            )}
            {activeEditorTab && comparableTabs.length > 0 && (
              <button
                type="button"
                aria-pressed={paletteMode === "diff"}
                title="Compare the active editor file against another open tab (diff:)"
                onMouseDown={(e) => e.preventDefault()}
                className={`code-action-btn ${paletteMode === "diff" ? "gold" : ""}`}
                onClick={() => setPrefixMode("diff:")}
              >
                diff: Compare ({comparableTabs.length})
              </button>
            )}
            {activeEditorTab && (
              <button
                type="button"
                aria-pressed={paletteMode === "language"}
                title="Change syntax highlighting language mode for the active editor (lang:)"
                onMouseDown={(e) => e.preventDefault()}
                className={`code-action-btn ${paletteMode === "language" ? "gold" : ""}`}
                onClick={() => setPrefixMode("lang:")}
              >
                lang: Language
              </button>
            )}
          </div>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 10, color: "var(--ink-muted)", fontSize: "var(--fs-2xs)" }}>
            <span><kbd className="mono">↑↓</kbd> Navigate</span>
            <span><kbd className="mono">Enter</kbd> Open</span>
          </span>
        </div>
      </div>
    </div>
  );
};
