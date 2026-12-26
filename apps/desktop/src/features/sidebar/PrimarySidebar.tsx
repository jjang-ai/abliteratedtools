// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  AlertTriangle,
  Archive,
  Bookmark,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  Columns2,
  Copy,
  Crosshair,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileCode,
  FileDiff,
  FilePlus,
  Folder,
  FolderOpen,
  FolderPlus,
  GitBranch,
  GitCompare,
  Globe,
  Minus,
  Paperclip,
  Pencil,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Replace,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Terminal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  PROVIDER_PRESETS,
  type FileEntry,
  type FindingItem,
  type GitBranchInfo,
  type GitCommitEntry,
  type GitStashEntry,
  type HttpRecord,
  type SearchMatch,
  type Severity,
} from "@abliterated/contracts";
import { isImageFilePath, isPathInReadOnlyMount, resolveProviderBaseUrl, useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { WorkspaceTreeRail } from "@/features/workspaces/WorkspaceTreeRail";
import { buildFindingContextChip, buildHttpContextChip } from "@/lib/contextChips";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";
import { ipc, type GitWorktreeInfo } from "@/lib/ipc";
import { revealInFileManagerLabel } from "@/lib/platform";
import {
  ancestorDirsWithinRoot,
  isVirtualDiffPath,
  joinPath,
  pathBasename,
  pathsEqualCrossPlatform,
  relativeToRoot,
  resolvePathWithinRoot,
  resolvePathWithinWorkspace,
  resolvePathWithinWorkspaceOrMounts,
  stripWindowsVerbatimPrefix,
} from "@/lib/pathUtils";

async function attachWorkspaceFileWithContent(
  filePath: string,
  opts?: { lineNumber?: number; focusDock?: boolean }
): Promise<void> {
  const st = useWorkbenchStore.getState();
  const startRoot = st.workspaceRoot;
  const name = pathBasename(filePath);
  const rel = startRoot ? relativeToRoot(startRoot, filePath) : name;
  if (opts?.focusDock) {
    st.setRightOpen(true);
  }
  if (isImageFilePath(filePath)) {
    try {
      let dataUrl: string | null = null;
      if (startRoot) {
        dataUrl = await ipc.readWorkspaceImageDataUrl(startRoot, filePath).catch(() => null);
      }
      if (!dataUrl) {
        dataUrl = await ipc.readDroppedImageDataUrl(filePath);
      }
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const latest = useWorkbenchStore.getState();
      latest.attachContextChip({
        id: `img:${filePath}`,
        kind: "image",
        label: `IMG ${name}`,
        detail: rel,
        imageDataUrl: dataUrl,
        payload: `[Attached image: ${rel}]`,
      });
      latest.pushToast("info", `Attached image ${name} to Agent context`);
      latest.announce(`Attached image ${name} to Agent context`);
      return;
    } catch {
      // Fall through to path reference if unreadable
    }
  }
  try {
    const content = await ipc.readFileText(filePath);
    if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
    const bounded =
      content.length > 24000
        ? `${content.slice(0, 24000)}\n...[truncated ${content.length - 24000} chars]`
        : content;
    const lineTag = opts?.lineNumber && opts.lineNumber > 0 ? ` (L${opts.lineNumber})` : "";
    const latest = useWorkbenchStore.getState();
    latest.attachContextChip({
      id: `file:${filePath}`,
      kind: "file",
      label: `@${name}`,
      detail: `${filePath}${lineTag}`,
      payload: `File: ${rel}${lineTag}\n\`\`\`\n${bounded}\n\`\`\``,
    });
    latest.pushToast("info", `Attached @${name} to Agent context`);
    latest.announce(`Attached ${name} to Agent context`);
  } catch {
    if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
    const lineTag = opts?.lineNumber && opts.lineNumber > 0 ? ` (L${opts.lineNumber})` : "";
    const latest = useWorkbenchStore.getState();
    latest.attachContextChip({
      id: `file:${filePath}`,
      kind: "file",
      label: `@${name}`,
      detail: `${filePath}${lineTag}`,
      payload: `File path reference: ${rel}${lineTag}`,
    });
    latest.pushToast("info", `Attached @${name} path reference to Agent context`);
    latest.announce(`Attached ${name} to Agent context`);
  }
}
import { isImeComposing } from "@/lib/ime";
import { formatAsCurl, formatAsPythonRequests, formatAsRawHttp } from "@/lib/httpExport";
import {
  copyTextToClipboard,
  sanitizeMarkdownInline,
  sanitizeMarkdownTableCell,
} from "@/lib/agentSecurity";
import {
  SEARCH_SCOPE_PRESETS,
  detectActiveSearchPreset,
  pushSearchHistory,
  validateSearchRegex,
} from "@/lib/searchPresets";
import {
  enrichCheckpointWithStats,
  filterCheckpoints,
  orderCheckpointsForBatchRevert,
  summarizeCheckpointSelection,
} from "@/lib/checkpointReview";
import {
  buildBookmarksContextPayload,
  loadWorkspaceBookmarks,
} from "@/lib/bookmarks";
import {
  formatPreCommitGuardAgentContext,
  scanStagedPreCommitGuard,
  type PreCommitGuardReport,
} from "@/lib/preCommitGuard";
import { loadWorkspaceSastBaseline } from "@/lib/sastBaseline";
import { Dropdown, ToggleSwitch } from "@/components/ui/Controls";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { SeverityBreakdownBar, countBySeverity } from "@/components/ui/AnalyticsCharts";
import {
  buildExplorerSecurityHeatmap,
  formatExplorerHeatSummary,
  lookupExplorerDirHeat,
  lookupExplorerFileHeat,
} from "@/lib/explorerHeatmap";
import {
  AUDIT_RADAR_CATEGORIES,
  AUDIT_RADAR_DEFAULT_EXCLUDE_GLOB,
  buildAuditRadarItems,
  buildAuditRadarTracePayload,
  clearWorkspaceAuditReviews,
  loadWorkspaceAuditReviews,
  renderAuditRadarMarkdown,
  saveWorkspaceAuditReviewState,
  summarizeAuditRadar,
  type AuditRadarCategoryId,
  type AuditRadarItem,
  type AuditReviewState,
} from "@/lib/auditRadar";

function heatSeverityColor(sev: Severity | null | undefined): string {
  switch (sev) {
    case "critical":
      return "var(--sev-critical)";
    case "high":
      return "var(--sev-high)";
    case "medium":
      return "var(--sev-medium)";
    case "low":
    case "info":
      return "var(--sev-low)";
    default:
      return "var(--ink-secondary)";
  }
}

const MAX_AUTO_LOAD_DIRS = 60;

function useSafeSidebarFocusRestore() {
  const rafRef = useRef<number | null>(null);
  const hookMountedRef = useRef(true);

  useEffect(() => {
    hookMountedRef.current = true;
    return () => {
      hookMountedRef.current = false;
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, []);

  return React.useCallback(
    (
      primary: () => HTMLElement | null | undefined,
      fallback?: () => HTMLElement | null | undefined,
      opts?: { onlyIfDropped?: boolean; guardRef?: React.MutableRefObject<boolean> }
    ) => {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      rafRef.current = requestAnimationFrame(() => {
        rafRef.current = null;
        if (!hookMountedRef.current) return;
        if (opts?.guardRef && !opts.guardRef.current) return;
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
        const canFocus = (node: HTMLElement | null | undefined): node is HTMLElement =>
          Boolean(
            node &&
              document.contains(node) &&
              !(node as HTMLButtonElement).disabled &&
              node.getClientRects().length > 0
          );
        const el = primary();
        if (canFocus(el)) {
          el.focus();
          return;
        }
        const fb = fallback?.();
        if (canFocus(fb)) {
          fb.focus();
        }
      });
    },
    []
  );
}

/* ---------------- Explorer View ---------------- */
const ExplorerView: React.FC = () => {
  const restoreSidebarFocusSafe = useSafeSidebarFocusRestore();
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    mountExternalFolder,
    unmountExternalFolder,
    openTabs,
    activeTabId,
    sastDiagnostics,
    explorerRefreshNonce,
    bookmarksVersion,
    openFileTab,
    openFileAtLine,
    setSplitTab,
    setBottomOpen,
    setActiveBottomTab,
    requestTerminalPaste,
    removeBookmark,
    closeTabsUnderPath,
    renameOpenFileTab,
    attachContextChip,
    setRightOpen,
    openWorkspace,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      mountExternalFolder: s.mountExternalFolder,
      unmountExternalFolder: s.unmountExternalFolder,
      openTabs: s.openTabs,
      activeTabId: s.activeTabId,
      sastDiagnostics: s.sastDiagnostics,
      explorerRefreshNonce: s.explorerRefreshNonce,
      bookmarksVersion: s.bookmarksVersion,
      openFileTab: s.openFileTab,
      openFileAtLine: s.openFileAtLine,
      setSplitTab: s.setSplitTab,
      setBottomOpen: s.setBottomOpen,
      setActiveBottomTab: s.setActiveBottomTab,
      requestTerminalPaste: s.requestTerminalPaste,
      removeBookmark: s.removeBookmark,
      closeTabsUnderPath: s.closeTabsUnderPath,
      renameOpenFileTab: s.renameOpenFileTab,
      attachContextChip: s.attachContextChip,
      setRightOpen: s.setRightOpen,
      openWorkspace: s.openWorkspace,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );
  const activeFilePath = openTabs.find((t) => t.id === activeTabId)?.filePath;
  const [treeCache, setTreeCache] = useState<Record<string, FileEntry[]>>({});
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [showHidden, setShowHidden] = useState(false);
  const [createMode, setCreateMode] = useState<"file" | "folder" | null>(null);
  const [createBaseRoot, setCreateBaseRoot] = useState<string | null>(null);
  const [newEntryName, setNewEntryName] = useState("");
  const [renamingEntry, setRenamingEntry] = useState<FileEntry | null>(null);
  const [renameDraft, setRenameDraft] = useState("");
  const renameInFlightRef = useRef(false);
  const cancelRenameRef = useRef(false);
  const [pendingDelete, setPendingDelete] = useState<FileEntry | null>(null);
  const [creatingEntry, setCreatingEntry] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [pickingFolder, setPickingFolder] = useState(false);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; entry: FileEntry } | null>(null);
  const [treeFilter, setTreeFilter] = useState("");
  const [modifiedOnly, setModifiedOnly] = useState(false);
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [hotspotsOpen, setHotspotsOpen] = useState(true);
  const [gitModifiedRelPaths, setGitModifiedRelPaths] = useState<string[]>([]);
  const explorerHeatmap = React.useMemo(
    () => buildExplorerSecurityHeatmap(sastDiagnostics, workspaceRoot),
    [sastDiagnostics, workspaceRoot]
  );
  const [bookmarksOpen, setBookmarksOpen] = useState(true);
  const bookmarksToggleBtnRef = useRef<HTMLButtonElement>(null);
  const bookmarkRowRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const workspaceBookmarks = React.useMemo(
    () =>
      workspaceRoot
        ? loadWorkspaceBookmarks(
            workspaceRoot,
            mountedFolders.map((m) => m.path)
          )
        : [],
    [workspaceRoot, bookmarksVersion, mountedFolders]
  );
  const treeFilterRef = useRef<HTMLInputElement>(null);
  const newFileBtnRef = useRef<HTMLButtonElement>(null);
  const newFolderBtnRef = useRef<HTMLButtonElement>(null);
  const refreshExplorerBtnRef = useRef<HTMLButtonElement>(null);
  const openFolderBtnRef = useRef<HTMLButtonElement>(null);
  const treeListRef = useRef<HTMLDivElement>(null);
  const rowBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const activeFileRowRef = useRef<HTMLDivElement | null>(null);
  const pendingScrollActiveRef = useRef(false);
  const explorerMountedRef = useRef(true);
  const loadEpochRef = useRef(0);
  const loadedDirMetaRef = useRef<Record<string, { root: string; hidden: boolean; epoch: number }>>({});
  const creatingEntryRef = useRef(false);
  const createEntryInputRef = useRef<HTMLInputElement>(null);
  const deletingRef = useRef(false);
  const duplicatingRef = useRef(false);

  useEffect(() => {
    explorerMountedRef.current = true;
    return () => {
      explorerMountedRef.current = false;
      loadEpochRef.current += 1;
      loadedDirMetaRef.current = {};
    };
  }, []);

  const loadDir = async (
    dirPath: string,
    hidden = showHidden,
    expectedRoot = workspaceRoot,
    epoch = loadEpochRef.current
  ) => {
    const reqMeta = { root: expectedRoot, hidden, epoch };
    loadedDirMetaRef.current[dirPath] = reqMeta;
    try {
      const items = await ipc.listDirectory(dirPath, hidden);
      if (
        !explorerMountedRef.current ||
        loadEpochRef.current !== epoch ||
        (expectedRoot && useWorkbenchStore.getState().workspaceRoot !== expectedRoot)
      ) {
        return;
      }
      setTreeCache((prev) => ({ ...prev, [dirPath]: items }));
    } catch {
      if (loadedDirMetaRef.current[dirPath] === reqMeta) {
        delete loadedDirMetaRef.current[dirPath];
      }
      if (
        !explorerMountedRef.current ||
        loadEpochRef.current !== epoch ||
        (expectedRoot && useWorkbenchStore.getState().workspaceRoot !== expectedRoot)
      ) {
        return;
      }
      setTreeCache((prev) => ({ ...prev, [dirPath]: [] }));
    }
  };

  const refreshExpandedDirs = async (hidden = showHidden, epoch = loadEpochRef.current) => {
    if (!workspaceRoot) return;
    const targetRoot = workspaceRoot;
    const dirs = Array.from(
      new Set([targetRoot, ...Object.keys(expanded).filter((k) => expanded[k])])
    );
    await Promise.all(dirs.map((d) => loadDir(d, hidden, targetRoot, epoch)));
  };

  const prevRootRef = useRef<string | null>(null);

  useEffect(() => {
    const epoch = ++loadEpochRef.current;
    if (!workspaceRoot) {
      prevRootRef.current = "";
      loadedDirMetaRef.current = {};
      setTreeFilter("");
      setModifiedOnly(false);
      setIssuesOnly(false);
      setGitModifiedRelPaths([]);
      setTreeCache({});
      setExpanded({});
      setPendingDelete(null);
      setCreateMode(null);
      setNewEntryName("");
      setRenamingEntry(null);
      setCtxMenu(null);
      return;
    }
    const rootChanged = prevRootRef.current !== workspaceRoot;
    prevRootRef.current = workspaceRoot;
    if (rootChanged) {
      loadedDirMetaRef.current = {};
      setTreeFilter("");
      setModifiedOnly(false);
      setIssuesOnly(false);
      setGitModifiedRelPaths([]);
      setTreeCache({});
      setExpanded({ [workspaceRoot]: true });
      setPendingDelete(null);
      setCreateMode(null);
      setNewEntryName("");
      setRenamingEntry(null);
      setCtxMenu(null);
      void loadDir(workspaceRoot, showHidden, workspaceRoot, epoch);
    } else {
      void refreshExpandedDirs(showHidden, epoch);
    }
  }, [workspaceRoot, showHidden]);

  useEffect(() => {
    if (!workspaceRoot) {
      setGitModifiedRelPaths([]);
      return;
    }
    let cancelled = false;
    ipc
      .getGitSummary(workspaceRoot)
      .then((summary) => {
        if (cancelled) return;
        if (!summary.isRepo) {
          setGitModifiedRelPaths([]);
          return;
        }
        setGitModifiedRelPaths(
          summary.files.map((f) => f.path.replace(/\\/g, "/").replace(/^\/+/, ""))
        );
      })
      .catch(() => {
        if (!cancelled) setGitModifiedRelPaths([]);
      });
    return () => {
      cancelled = true;
    };
  }, [workspaceRoot, explorerRefreshNonce]);

  const modifiedRelSet = React.useMemo(() => {
    const set = new Set<string>(gitModifiedRelPaths);
    if (workspaceRoot) {
      for (const t of openTabs) {
        if (t.kind === "editor" && t.dirty && t.filePath) {
          const rel = relativeToRoot(workspaceRoot, t.filePath).replace(/\\/g, "/").replace(/^\/+/, "");
          if (rel && !rel.startsWith("..")) {
            set.add(rel);
          }
        }
      }
    }
    return set;
  }, [gitModifiedRelPaths, openTabs, workspaceRoot]);

  const modifiedDirPrefixes = React.useMemo(() => {
    const dirs = new Set<string>();
    for (const rel of modifiedRelSet) {
      const parts = rel.split("/");
      for (let i = 1; i < parts.length; i += 1) {
        dirs.add(parts.slice(0, i).join("/"));
      }
    }
    return dirs;
  }, [modifiedRelSet]);

  // When toggling Modified Only on, ensure ancestor folders of changed files are loaded & expanded
  useEffect(() => {
    if (!modifiedOnly || !workspaceRoot || modifiedRelSet.size === 0) return;
    const startRoot = workspaceRoot;
    const epoch = loadEpochRef.current;
    const dirsToExpand = new Set<string>();
    let count = 0;
    for (const rel of modifiedRelSet) {
      if (count >= 40 || dirsToExpand.size >= MAX_AUTO_LOAD_DIRS) break;
      count += 1;
      const abs = joinPath(startRoot, rel);
      for (const dir of ancestorDirsWithinRoot(startRoot, abs)) {
        if (dirsToExpand.size >= MAX_AUTO_LOAD_DIRS) break;
        dirsToExpand.add(dir);
      }
    }
    if (dirsToExpand.size === 0) return;
    const dirList = Array.from(dirsToExpand);
    setExpanded((prev) => {
      const next = { ...prev };
      for (const d of dirList) next[d] = true;
      return next;
    });
    const toFetch = dirList.filter((d) => {
      const meta = loadedDirMetaRef.current[d];
      return !meta || meta.root !== startRoot || meta.hidden !== showHidden || meta.epoch !== epoch;
    });
    if (toFetch.length > 0) {
      void Promise.all(toFetch.map((d) => loadDir(d, showHidden, startRoot, epoch)));
    }
  }, [modifiedOnly, workspaceRoot, modifiedRelSet, showHidden]);

  // When toggling Issues Only on, ensure ancestor folders of diagnostic hotspots are loaded & expanded
  useEffect(() => {
    if (!issuesOnly || !workspaceRoot || explorerHeatmap.hotspots.length === 0) return;
    const startRoot = workspaceRoot;
    const epoch = loadEpochRef.current;
    const dirsToExpand = new Set<string>();
    const sample = explorerHeatmap.hotspots.slice(0, 40);
    for (const h of sample) {
      if (dirsToExpand.size >= MAX_AUTO_LOAD_DIRS) break;
      for (const dir of ancestorDirsWithinRoot(startRoot, h.confinedPath)) {
        if (dirsToExpand.size >= MAX_AUTO_LOAD_DIRS) break;
        dirsToExpand.add(dir);
      }
    }
    if (dirsToExpand.size === 0) return;
    const dirList = Array.from(dirsToExpand);
    setExpanded((prev) => {
      const next = { ...prev };
      for (const d of dirList) next[d] = true;
      return next;
    });
    const toFetch = dirList.filter((d) => {
      const meta = loadedDirMetaRef.current[d];
      return !meta || meta.root !== startRoot || meta.hidden !== showHidden || meta.epoch !== epoch;
    });
    if (toFetch.length > 0) {
      void Promise.all(toFetch.map((d) => loadDir(d, showHidden, startRoot, epoch)));
    }
  }, [issuesOnly, workspaceRoot, explorerHeatmap, showHidden]);

  useEffect(() => {
    if (pendingScrollActiveRef.current && activeFileRowRef.current) {
      pendingScrollActiveRef.current = false;
      activeFileRowRef.current.scrollIntoView({ block: "nearest", behavior: "auto" });
    }
  }, [expanded, treeCache, activeFilePath, treeFilter]);

  const hasExpandedSubdirs = Object.entries(expanded).some(
    ([dir, open]) => open && dir !== workspaceRoot
  );

  const handleCollapseAll = () => {
    if (!workspaceRoot) return;
    setExpanded({ [workspaceRoot]: true });
    announce("Collapsed all explorer folders");
    restoreSidebarFocusSafe(
      () => treeFilterRef.current,
      () => refreshExplorerBtnRef.current,
      { guardRef: explorerMountedRef }
    );
  };

  const handleRevealActiveFile = async () => {
    if (!workspaceRoot || !activeFilePath) return;
    let dirs = ancestorDirsWithinRoot(workspaceRoot, activeFilePath);
    if (dirs.length === 0) {
      for (const m of mountedFolders) {
        const mDirs = ancestorDirsWithinRoot(m.path, activeFilePath);
        if (mDirs.length > 0) {
          dirs = mDirs;
          break;
        }
      }
    }
    if (dirs.length === 0) {
      pushToast("info", "Active file is outside the current workspace and mounted folders");
      return;
    }
    const startRoot = workspaceRoot;
    await Promise.all(dirs.map((d) => loadDir(d, showHidden, startRoot)));
    const liveState = useWorkbenchStore.getState();
    if (!explorerMountedRef.current || liveState.workspaceRoot !== startRoot) return;
    setTreeFilter("");
    if (modifiedOnly) {
      const rel = relativeToRoot(startRoot, activeFilePath).replace(/\\/g, "/").replace(/^\/+/, "");
      const isDirtyTab = liveState.openTabs.some(
        (t) => t.kind === "editor" && t.dirty && t.filePath === activeFilePath
      );
      if (!isDirtyTab && !modifiedRelSet.has(rel)) setModifiedOnly(false);
    }
    if (issuesOnly) {
      const liveHeatmap = buildExplorerSecurityHeatmap(liveState.sastDiagnostics, startRoot);
      if (!lookupExplorerFileHeat(liveHeatmap, startRoot, activeFilePath)) {
        setIssuesOnly(false);
      }
    }
    setExpanded((prev) => {
      const next = { ...prev };
      for (const d of dirs) next[d] = true;
      return next;
    });
    pendingScrollActiveRef.current = true;
    announce(`Revealed ${pathBasename(activeFilePath)} in Explorer`);
  };

  useEffect(() => {
    if (explorerRefreshNonce > 0) {
      refreshExpandedDirs();
    }
  }, [explorerRefreshNonce]);

  const toggleDir = async (dirPath: string, currentlyOpen = Boolean(expanded[dirPath])) => {
    const next = !currentlyOpen;
    setExpanded((prev) => ({ ...prev, [dirPath]: next }));
    if (next && !treeCache[dirPath]) {
      await loadDir(dirPath);
    }
  };

  const handleOpenFile = async (entry: FileEntry, opts?: { background?: boolean }) => {
    if (isImageFilePath(entry.path)) {
      await openFileAtLine(entry.path, 1, 1);
      return;
    }
    const startRoot = workspaceRoot;
    try {
      const content = await ipc.readFileText(entry.path);
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      openFileTab(entry.path, content, opts);
    } catch (err) {
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const msg = `Could not open ${entry.name}: ${String(err)}`;
      pushToast("error", msg);
      announce(msg);
    }
  };

  const handleCreateEntry = async () => {
    const clean = newEntryName.trim().replace(/^[/\\]+/, "");
    if (!workspaceRoot) {
      pushToast("info", "Open a workspace folder first.");
      return;
    }
    if (!clean || !createMode || creatingEntryRef.current) return;
    const startRoot = workspaceRoot;
    const effectiveRoot = createBaseRoot || startRoot;
    const wasFile = createMode === "file";
    if (
      clean.includes(":") ||
      clean.includes("\0") ||
      /[\\/]+$/.test(clean) ||
      clean
        .split(/[\\/]+/)
        .some((seg) => !seg || seg === "." || seg === ".." || seg.toLowerCase() === ".git")
    ) {
      pushToast("error", "Invalid path — must be a safe path inside the active workspace or RW mounted folder (not .git)");
      return;
    }
    const full = createBaseRoot
      ? resolvePathWithinRoot(effectiveRoot, clean)
      : resolvePathWithinWorkspace(startRoot, useWorkbenchStore.getState().canonicalWorkspaceRoot, clean);
    if (!full) {
      pushToast("error", "Blocked: target path escapes the active workspace or mounted folder root");
      return;
    }
    creatingEntryRef.current = true;
    setCreatingEntry(true);
    let createFailed = false;
    let createdFolder = false;
    try {
      await ipc.createEntry(full, !wasFile, startRoot);
      if (!explorerMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      setCreateMode(null);
      setCreateBaseRoot(null);
      setNewEntryName("");
      await refreshExpandedDirs();
      if (!explorerMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      if (wasFile) {
        openFileTab(full, "");
      } else {
        createdFolder = true;
        pushToast("success", `Created folder ${clean}`);
        announce(`Created folder ${clean}`, "verbose");
      }
      const stCreate = useWorkbenchStore.getState();
      void stCreate.refreshGitSummary();
      if (wasFile && /(?:^|[\\/])(package\.json|Cargo\.toml|pyproject\.toml|requirements\.txt|go\.mod|pom\.xml|Gemfile|composer\.json)$/i.test(full)) {
        void stCreate.refreshWorkspaceSbom();
      }
    } catch (e) {
      createFailed = true;
      if (explorerMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        const msg = `Create failed: ${String(e)}`;
        pushToast("error", msg);
        announce(msg);
      }
    } finally {
      creatingEntryRef.current = false;
      if (explorerMountedRef.current) {
        setCreatingEntry(false);
        if (createFailed) {
          restoreSidebarFocusSafe(
            () => createEntryInputRef.current,
            () => (wasFile ? newFileBtnRef.current : newFolderBtnRef.current),
            { onlyIfDropped: true, guardRef: explorerMountedRef }
          );
        } else if (createdFolder) {
          restoreSidebarFocusSafe(
            () => newFolderBtnRef.current,
            () => treeFilterRef.current,
            { onlyIfDropped: true, guardRef: explorerMountedRef }
          );
        }
      }
    }
  };

  const handleConfirmRename = async () => {
    if (!renamingEntry || !workspaceRoot || renameInFlightRef.current) return;
    const startRoot = workspaceRoot;
    const entry = renamingEntry;
    const trimmed = renameDraft.trim();
    setRenamingEntry(null);
    if (!trimmed || trimmed === entry.name) {
      restoreSidebarFocusSafe(
        () => rowBtnRefs.current[entry.path],
        () => treeFilterRef.current,
        { guardRef: explorerMountedRef }
      );
      return;
    }
    if (
      trimmed === "." ||
      trimmed === ".." ||
      trimmed.toLowerCase() === ".git" ||
      /[\\/:]/.test(trimmed) ||
      trimmed.includes("\0")
    ) {
      pushToast("error", "Invalid name — filenames cannot contain path separators, ':', '..', or '.git'");
      restoreSidebarFocusSafe(
        () => rowBtnRefs.current[entry.path],
        () => treeFilterRef.current,
        { guardRef: explorerMountedRef }
      );
      return;
    }
    renameInFlightRef.current = true;
    const parent = entry.path.slice(0, entry.path.length - entry.name.length);
    const nextPath = `${parent}${trimmed}`;
    let renamedPath: string | null = null;
    try {
      const rawActualPath = await ipc.renameEntry(entry.path, nextPath, startRoot);
      if (!explorerMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const stRen = useWorkbenchStore.getState();
      const actualPath =
        resolvePathWithinWorkspace(startRoot, stRen.canonicalWorkspaceRoot, rawActualPath) ?? rawActualPath;
      renamedPath = actualPath;
      renameOpenFileTab(entry.path, actualPath, entry.isDir);
      if (entry.isDir) {
        const cleanOldFwd = stripWindowsVerbatimPrefix(entry.path).replace(/\\/g, "/").replace(/\/+$/, "");
        const normNew = stripWindowsVerbatimPrefix(actualPath).replace(/[\\/]+$/, "");
        const newUsesBackslash = normNew.includes("\\") && !normNew.includes("/");
        const caseInsensitive = /^[A-Za-z]:\//.test(cleanOldFwd) || cleanOldFwd.startsWith("//");
        const cmpOld = caseInsensitive ? cleanOldFwd.toLowerCase() : cleanOldFwd;
        const remapDirKey = (k: string): string => {
          const cleanKFwd = stripWindowsVerbatimPrefix(k).replace(/\\/g, "/").replace(/\/+$/, "");
          const cmpK = caseInsensitive ? cleanKFwd.toLowerCase() : cleanKFwd;
          if (cmpK === cmpOld) return normNew;
          if (cmpK.startsWith(`${cmpOld}/`)) {
            const suffix = cleanKFwd.slice(cleanOldFwd.length);
            return newUsesBackslash ? `${normNew}${suffix.replace(/\//g, "\\")}` : `${normNew}${suffix}`;
          }
          return k;
        };
        setExpanded((prev) => {
          const next: Record<string, boolean> = {};
          for (const [k, v] of Object.entries(prev)) {
            next[remapDirKey(k)] = v;
          }
          return next;
        });
        setTreeCache((prev) => {
          const next: Record<string, FileEntry[]> = {};
          for (const [k, list] of Object.entries(prev)) {
            const mappedK = remapDirKey(k);
            next[mappedK] = list.map((item) => ({
              ...item,
              path: remapDirKey(item.path),
            }));
          }
          return next;
        });
      }
      void stRen.refreshFileSastDiagnostics(actualPath);
      void stRen.refreshGitSummary();
      if (
        entry.isDir ||
        /(?:^|[\\/])(package\.json|Cargo\.toml|pyproject\.toml|requirements\.txt|go\.mod|pom\.xml|Gemfile|composer\.json)$/i.test(entry.path) ||
        /(?:^|[\\/])(package\.json|Cargo\.toml|pyproject\.toml|requirements\.txt|go\.mod|pom\.xml|Gemfile|composer\.json)$/i.test(actualPath)
      ) {
        void stRen.refreshWorkspaceSbom();
      }
      await refreshExpandedDirs();
      if (!explorerMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("success", `Renamed to ${trimmed}`);
    } catch (e) {
      if (explorerMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `Rename failed: ${String(e)}`);
      }
    } finally {
      renameInFlightRef.current = false;
      if (explorerMountedRef.current) {
        restoreSidebarFocusSafe(
          () => rowBtnRefs.current[renamedPath ?? entry.path],
          () => treeFilterRef.current,
          { onlyIfDropped: true, guardRef: explorerMountedRef }
        );
      }
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete || !workspaceRoot || deletingRef.current) return;
    const startRoot = workspaceRoot;
    const target = pendingDelete;
    const cleanTargetFwd = stripWindowsVerbatimPrefix(target.path).replace(/\\/g, "/").replace(/\/+$/, "");
    const isWinTarget = /^[A-Za-z]:(\/|$)/.test(cleanTargetFwd) || cleanTargetFwd.startsWith("//");
    const cmpTarget = isWinTarget ? cleanTargetFwd.toLowerCase() : cleanTargetFwd;
    const dirtyTabs = useWorkbenchStore.getState().openTabs.filter((t) => {
      if (t.kind !== "editor" || !t.dirty || !t.filePath) return false;
      if (!target.isDir) return pathsEqualCrossPlatform(t.filePath, target.path);
      const cleanTabFwd = stripWindowsVerbatimPrefix(t.filePath).replace(/\\/g, "/");
      const cmpTab = isWinTarget ? cleanTabFwd.toLowerCase() : cleanTabFwd;
      return cmpTab === cmpTarget || cmpTab.startsWith(`${cmpTarget}/`);
    });
    if (dirtyTabs.length > 0) {
      setPendingDelete(null);
      const msg = `Cannot delete ${target.name} — save or close ${dirtyTabs.length} unsaved file${dirtyTabs.length === 1 ? "" : "s"} first`;
      pushToast("error", msg);
      announce(msg);
      restoreSidebarFocusSafe(
        () => rowBtnRefs.current[target.path],
        () => treeFilterRef.current,
        { onlyIfDropped: true, guardRef: explorerMountedRef }
      );
      return;
    }
    deletingRef.current = true;
    setDeleting(true);
    setPendingDelete(null);
    let deleted = false;
    try {
      await ipc.deleteEntry(target.path, startRoot);
      if (!explorerMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      deleted = true;
      closeTabsUnderPath(target.path, target.isDir);
      const stDel = useWorkbenchStore.getState();
      void stDel.refreshGitSummary();
      if (
        target.isDir ||
        /(?:^|[\\/])(package\.json|Cargo\.toml|pyproject\.toml|requirements\.txt|go\.mod|pom\.xml|Gemfile|composer\.json)$/i.test(target.path)
      ) {
        void stDel.refreshWorkspaceSbom();
      }
      await refreshExpandedDirs();
      if (!explorerMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("info", `Deleted ${target.name}`);
      announce(`Deleted ${target.name}`);
    } catch (e) {
      if (explorerMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `Delete failed: ${String(e)}`);
      }
    } finally {
      deletingRef.current = false;
      if (explorerMountedRef.current) {
        setDeleting(false);
        restoreSidebarFocusSafe(
          () => (deleted ? treeFilterRef.current : rowBtnRefs.current[target.path]),
          () => treeFilterRef.current,
          { onlyIfDropped: true, guardRef: explorerMountedRef }
        );
      }
    }
  };

  const buildEntryMenuItems = (entry: FileEntry): ContextMenuItem[] => {
    const fileHeat = !entry.isDir ? lookupExplorerFileHeat(explorerHeatmap, workspaceRoot, entry.path) : undefined;
    const roMount = Boolean(
      isPathInReadOnlyMount({ workspaceRoot, canonicalWorkspaceRoot, mountedFolders }, entry.path)
    );
    const isRootOrMountRoot = Boolean(
      (workspaceRoot && pathsEqualCrossPlatform(entry.path, workspaceRoot)) ||
        mountedFolders.some((m) => pathsEqualCrossPlatform(entry.path, m.path))
    );
    return [
      ...(!entry.isDir
        ? [
            {
              id: "open",
              label: "Open in Editor",
              icon: <FileCode size={12} />,
              onSelect: () => handleOpenFile(entry),
            },
            {
              id: "open-side",
              label: "Open to Side (Split)",
              icon: <Columns2 size={12} />,
              onSelect: async () => {
                await handleOpenFile(entry, { background: true });
                const latestTab = useWorkbenchStore
                  .getState()
                  .openTabs.find(
                    (t) => t.filePath && pathsEqualCrossPlatform(t.filePath, entry.path)
                  );
                if (latestTab) setSplitTab(latestTab.id);
              },
            },
            ...(fileHeat
              ? [
                  {
                    id: "jump-top-finding",
                    label: `Jump to Top Finding (L${fileHeat.topLineNumber})`,
                    icon: <ShieldAlert size={12} />,
                    onSelect: () => {
                      void openFileAtLine(fileHeat.confinedPath, fileHeat.topLineNumber, fileHeat.topColumn);
                      announce(
                        `Jumped to ${fileHeat.topDiagnostic.ruleId} in ${entry.name} at line ${fileHeat.topLineNumber}`,
                        "verbose"
                      );
                    },
                  },
                ]
              : []),
            {
              id: "agent",
              label: "Attach @file to Agent",
              icon: <Paperclip size={12} />,
              onSelect: () => {
                void attachWorkspaceFileWithContent(entry.path);
              },
            },
            { id: "div-1", divider: true },
          ]
        : [
            ...(!roMount
              ? [
                  {
                    id: "new-file-in-dir",
                    label: "New File in Folder…",
                    icon: <FilePlus size={12} />,
                    onSelect: () => {
                      const matchedMount = mountedFolders.find((m) =>
                        Boolean(resolvePathWithinRoot(m.path, entry.path))
                      );
                      const baseRoot = matchedMount ? matchedMount.path : workspaceRoot;
                      const relDir = pathsEqualCrossPlatform(baseRoot, entry.path)
                        ? ""
                        : relativeToRoot(baseRoot, entry.path).replace(/\\/g, "/").replace(/\/+$/, "");
                      setExpanded((prev) => ({ ...prev, [entry.path]: true }));
                      setCreateBaseRoot(matchedMount ? matchedMount.path : null);
                      setCreateMode("file");
                      setNewEntryName(relDir ? `${relDir}/` : "");
                      restoreSidebarFocusSafe(() => createEntryInputRef.current, () => newFileBtnRef.current, {
                        guardRef: explorerMountedRef,
                      });
                    },
                  },
                  {
                    id: "new-folder-in-dir",
                    label: "New Folder…",
                    icon: <FolderPlus size={12} />,
                    onSelect: () => {
                      const matchedMount = mountedFolders.find((m) =>
                        Boolean(resolvePathWithinRoot(m.path, entry.path))
                      );
                      const baseRoot = matchedMount ? matchedMount.path : workspaceRoot;
                      const relDir = pathsEqualCrossPlatform(baseRoot, entry.path)
                        ? ""
                        : relativeToRoot(baseRoot, entry.path).replace(/\\/g, "/").replace(/\/+$/, "");
                      setExpanded((prev) => ({ ...prev, [entry.path]: true }));
                      setCreateBaseRoot(matchedMount ? matchedMount.path : null);
                      setCreateMode("folder");
                      setNewEntryName(relDir ? `${relDir}/` : "");
                      restoreSidebarFocusSafe(() => createEntryInputRef.current, () => newFolderBtnRef.current, {
                        guardRef: explorerMountedRef,
                      });
                    },
                  },
                ]
              : []),
            {
              id: "open-terminal-here",
              label: "Open Terminal Here",
              icon: <Terminal size={12} />,
              onSelect: () => {
                setBottomOpen(true);
                setActiveBottomTab("terminal");
                const quotedPath = `'${entry.path.replace(/'/g, "'\\''")}'`;
                requestTerminalPaste(`cd ${quotedPath}`);
                pushToast("info", `Staged cd to ${entry.name} in terminal — press Enter to run`);
              },
            },
            ...(!isRootOrMountRoot ? [{ id: "div-dir-new", divider: true }] : []),
          ]),
    ...(!isRootOrMountRoot && !roMount
      ? [
          {
            id: "rename",
            label: "Rename…",
            icon: <Pencil size={12} />,
            onSelect: () => {
              cancelRenameRef.current = false;
              setRenamingEntry(entry);
              setRenameDraft(entry.name);
            },
          },
          {
            id: "duplicate",
            label: entry.isDir ? "Duplicate Folder" : "Duplicate File",
            icon: <Copy size={12} />,
            onSelect: async () => {
              const startRoot = workspaceRoot;
              if (!startRoot || duplicatingRef.current) return;
              duplicatingRef.current = true;
              try {
                const rawDupPath = await ipc.duplicateEntry(entry.path, startRoot);
                if (!explorerMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                const dupPath =
                  resolvePathWithinWorkspaceOrMounts(
                    startRoot,
                    useWorkbenchStore.getState().canonicalWorkspaceRoot,
                    useWorkbenchStore.getState().mountedFolders,
                    rawDupPath
                  ) ?? rawDupPath;
                await refreshExpandedDirs();
                if (!entry.isDir) {
                  try {
                    if (isImageFilePath(dupPath)) {
                      await openFileAtLine(dupPath, 1, 1);
                    } else {
                      const content = await ipc.readFileText(dupPath);
                      if (explorerMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                        openFileTab(dupPath, content);
                      }
                    }
                  } catch {
                    // Duplicated binary or >4 MiB file succeeded on disk; skip auto-opening in UTF-8 editor
                  }
                  void useWorkbenchStore.getState().refreshFileSastDiagnostics(dupPath);
                }
                void useWorkbenchStore.getState().refreshGitSummary();
                pushToast("success", `Duplicated as ${pathBasename(dupPath)}`);
              } catch (e) {
                if (explorerMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                  pushToast("error", `Duplicate failed: ${String(e)}`);
                }
              } finally {
                duplicatingRef.current = false;
              }
            },
          },
        ]
      : []),
    { id: "div-2", divider: true },
    {
      id: "copy-rel",
      label: "Copy Relative Path",
      icon: <Copy size={12} />,
      onSelect: () => {
        const rel = relativeToRoot(workspaceRoot, entry.path);
        void copyTextToClipboard(rel).then((ok) => {
          if (explorerMountedRef.current) {
            pushToast(ok ? "info" : "error", ok ? `Copied ${rel}` : "Clipboard write failed");
            if (ok) announce(`Copied relative path ${rel}`, "verbose");
          }
        });
      },
    },
    {
      id: "copy-abs",
      label: "Copy Absolute Path",
      icon: <Copy size={12} />,
      onSelect: () => {
        void copyTextToClipboard(entry.path).then((ok) => {
          if (explorerMountedRef.current) {
            pushToast(ok ? "info" : "error", ok ? "Copied absolute path" : "Clipboard write failed");
            if (ok) announce("Copied absolute path", "verbose");
          }
        });
      },
    },
    {
      id: "reveal",
      label: revealInFileManagerLabel(),
      icon: <ExternalLink size={12} />,
      onSelect: async () => {
        try {
          await ipc.revealInFileManager(entry.path);
        } catch (e) {
          pushToast("error", `Reveal failed: ${String(e)}`);
        }
      },
    },
    ...(!isRootOrMountRoot && !roMount
      ? [
          { id: "div-3", divider: true },
          {
            id: "delete",
            label: entry.isDir ? "Delete Folder…" : "Delete File…",
            icon: <Trash2 size={12} />,
            danger: true,
            onSelect: () => setPendingDelete(entry),
          },
        ]
      : []),
    ];
  };

  const normalizedTreeFilter = treeFilter.trim().toLowerCase();

  const visibleHotspots = React.useMemo(() => {
    if (!modifiedOnly && !normalizedTreeFilter) return explorerHeatmap.hotspots;
    const modLowerSet = explorerHeatmap.caseInsensitive
      ? new Set(Array.from(modifiedRelSet, (p) => p.toLowerCase()))
      : null;
    return explorerHeatmap.hotspots.filter((h) => {
      if (modifiedOnly) {
        const isMod = modLowerSet
          ? modLowerSet.has(h.relativePath.toLowerCase())
          : modifiedRelSet.has(h.relativePath);
        if (!isMod) return false;
      }
      if (normalizedTreeFilter && !h.relativePath.toLowerCase().includes(normalizedTreeFilter)) {
        return false;
      }
      return true;
    });
  }, [explorerHeatmap, modifiedOnly, modifiedRelSet, normalizedTreeFilter]);

  const visibleHotspotFindingsTotal = React.useMemo(
    () => visibleHotspots.reduce((sum, h) => sum + h.total, 0),
    [visibleHotspots]
  );
  const visibleHotspotsMaxSeverity = visibleHotspots[0]?.maxSeverity ?? explorerHeatmap.maxSeverity;
  const hasHiddenHotspots =
    issuesOnly &&
    !showHidden &&
    visibleHotspots.some((h) => h.relativePath.split("/").some((seg) => seg.startsWith(".")));
  const hotspotsPanelVisible = Boolean(workspaceRoot && issuesOnly && visibleHotspots.length > 0);
  const bookmarksPanelVisible = Boolean(workspaceRoot && workspaceBookmarks.length > 0);
  const bothLowerDrawersOpen = hotspotsPanelVisible && hotspotsOpen && bookmarksPanelVisible && bookmarksOpen;

  const entryRelPosix = (entry: FileEntry): string =>
    workspaceRoot ? relativeToRoot(workspaceRoot, entry.path).replace(/\\/g, "/").replace(/^\/+/, "") : entry.name;

  const matchesModifiedFilter = (entry: FileEntry): boolean => {
    if (!modifiedOnly) return true;
    const rel = entryRelPosix(entry);
    if (entry.isDir) return modifiedDirPrefixes.has(rel);
    return modifiedRelSet.has(rel);
  };

  const matchesIssuesFilter = (entry: FileEntry): boolean => {
    if (!issuesOnly) return true;
    if (!workspaceRoot) return false;
    return entry.isDir
      ? Boolean(lookupExplorerDirHeat(explorerHeatmap, workspaceRoot, entry.path))
      : Boolean(lookupExplorerFileHeat(explorerHeatmap, workspaceRoot, entry.path));
  };

  const matchesFilterTree = (entry: FileEntry, q: string, visited = new Set<string>()): boolean => {
    if (!matchesModifiedFilter(entry) || !matchesIssuesFilter(entry)) return false;
    if (!q) return true;
    if (entry.name.toLowerCase().includes(q)) return true;
    if (!entry.isDir || visited.has(entry.path)) return false;
    visited.add(entry.path);
    const children = treeCache[entry.path];
    if (!children) return false;
    return children.some((child) => matchesFilterTree(child, q, visited));
  };

  const renderNodes = (dirPath: string, depth: number): React.ReactNode => {
    const rawEntries = treeCache[dirPath] ?? [];
    const entries =
      normalizedTreeFilter || modifiedOnly || issuesOnly
        ? rawEntries.filter((entry) => matchesFilterTree(entry, normalizedTreeFilter))
        : rawEntries;
    return entries.map((entry) => {
      const isOpen =
        expanded[entry.path] === true ||
        (!!normalizedTreeFilter && expanded[entry.path] !== false && entry.isDir && !!treeCache[entry.path]);
      const isActiveFile = !entry.isDir && activeFilePath === entry.path;
      const isModifiedEntry = !entry.isDir && modifiedRelSet.has(entryRelPosix(entry));
      const dirHeat = entry.isDir ? lookupExplorerDirHeat(explorerHeatmap, workspaceRoot, entry.path) : undefined;
      const fileHeat = !entry.isDir ? lookupExplorerFileHeat(explorerHeatmap, workspaceRoot, entry.path) : undefined;
      const isRenaming = renamingEntry?.path === entry.path;
      return (
        <div key={entry.path}>
          <div
            ref={isActiveFile ? activeFileRowRef : undefined}
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              paddingLeft: 8 + depth * 12,
              paddingRight: 4,
              height: "calc(24px * var(--ui-zoom, 1))",
              borderRadius: 3,
            }}
            className={`tree-row ${isActiveFile ? "active-file" : ""}`}
            onContextMenu={(e) => {
              e.preventDefault();
              setCtxMenu({ x: e.clientX, y: e.clientY, entry });
            }}
          >
            {isRenaming ? (
              <div style={{ display: "flex", alignItems: "center", gap: 4, flex: 1, minWidth: 0 }}>
                <input
                  type="text"
                  className="field-input"
                  aria-label={`Rename ${entry.name}`}
                  style={{ height: "calc(20px * var(--ui-zoom, 1))", padding: "1px 5px", fontSize: "var(--fs-sm)" }}
                  value={renameDraft}
                  onChange={(e) => setRenameDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !isImeComposing(e)) {
                      e.preventDefault();
                      e.stopPropagation();
                      cancelRenameRef.current = true;
                      void handleConfirmRename();
                    } else if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      cancelRenameRef.current = true;
                      const prevPath = entry.path;
                      setRenamingEntry(null);
                      restoreSidebarFocusSafe(
                        () => rowBtnRefs.current[prevPath],
                        () => treeFilterRef.current
                      );
                    }
                  }}
                  onBlur={() => {
                    if (cancelRenameRef.current) {
                      cancelRenameRef.current = false;
                      return;
                    }
                    void handleConfirmRename();
                  }}
                  autoFocus
                />
              </div>
            ) : (
              <button
                ref={(el) => {
                  rowBtnRefs.current[entry.path] = el;
                }}
                type="button"
                data-tree-depth={depth}
                draggable={!entry.isDir}
                onDragStart={(e) => {
                  if (entry.isDir) return;
                  e.dataTransfer.setData("application/x-abliterated-file", entry.path);
                  e.dataTransfer.setData("text/plain", entry.path);
                  e.dataTransfer.effectAllowed = "copy";
                }}
                onClick={() => (entry.isDir ? toggleDir(entry.path, isOpen) : handleOpenFile(entry))}
                aria-expanded={entry.isDir ? isOpen : undefined}
                style={{
                  flex: 1,
                  minWidth: 0,
                  height: "100%",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 5,
                  background: "transparent",
                  border: "none",
                  padding: 0,
                  cursor: "pointer",
                  textAlign: "left",
                  fontSize: "var(--fs-base)",
                  color: isActiveFile
                    ? "var(--accent-gold)"
                    : entry.isDir
                      ? "var(--ink-primary)"
                      : "var(--ink-secondary)",
                }}
              >
                {entry.isDir ? (
                  isOpen ? (
                    <ChevronDown size={12} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
                  ) : (
                    <ChevronRight size={12} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
                  )
                ) : (
                  <FileCode size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                )}
                {entry.isDir &&
                  (isOpen ? (
                    <FolderOpen size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  ) : (
                    <Folder size={12} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
                  ))}
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {entry.name}
                </span>
                {isModifiedEntry && (
                  <span
                    className="mono"
                    role="img"
                    title="Modified in Git or unsaved"
                    aria-label="Modified"
                    style={{
                      fontSize: "var(--fs-2xs)",
                      fontWeight: 700,
                      color: "var(--accent-gold)",
                      flexShrink: 0,
                      marginLeft: 2,
                    }}
                  >
                    M
                  </span>
                )}
                {dirHeat && (
                  <span
                    className={`explorer-heat-pill sev-${dirHeat.maxSeverity}`}
                    title={formatExplorerHeatSummary(dirHeat)}
                    style={{ marginLeft: "auto" }}
                  >
                    <span aria-hidden="true">{dirHeat.total}</span>
                    <span className="sr-only">, {formatExplorerHeatSummary(dirHeat)}</span>
                  </span>
                )}
              </button>
            )}

            {!entry.isDir && !isRenaming && fileHeat && (
              <button
                type="button"
                className={`code-action-btn explorer-heat-btn sev-${fileHeat.maxSeverity}`}
                title={`Jump to ${fileHeat.topDiagnostic.ruleId} (line ${fileHeat.topLineNumber}) — ${formatExplorerHeatSummary(fileHeat)}`}
                aria-label={`Jump to highest-severity finding in ${entry.name} at line ${fileHeat.topLineNumber}: ${formatExplorerHeatSummary(fileHeat)}`}
                onClick={() => {
                  void openFileAtLine(fileHeat.confinedPath, fileHeat.topLineNumber, fileHeat.topColumn);
                  announce(
                    `Jumped to ${fileHeat.topDiagnostic.ruleId} in ${entry.name} at line ${fileHeat.topLineNumber}`,
                    "verbose"
                  );
                }}
              >
                <span aria-hidden="true">{fileHeat.total}</span>
              </button>
            )}

            {!entry.isDir && !isRenaming && (
              <button
                type="button"
                className="icon-btn row-hover-action"
                style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
                title="Attach @file to Right Agent Dock"
                aria-label={`Attach ${entry.name} to Agent`}
                onClick={() => {
                  void attachWorkspaceFileWithContent(entry.path);
                }}
              >
                <Paperclip size={11} aria-hidden="true" />
              </button>
            )}
          </div>
          {entry.isDir && isOpen && renderNodes(entry.path, depth + 1)}
        </div>
      );
    });
  };

  return (
    <>
      <div className="sidebar-header">
        <span className="eyebrow">Explorer</span>
        <div className="scroll-strip" style={{ display: "flex", gap: 1, flexShrink: 1, minWidth: 0 }}>
          <button
            ref={newFileBtnRef}
            type="button"
            className={`icon-btn ${createMode === "file" ? "active" : ""}`}
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            aria-expanded={createMode === "file"}
            aria-controls={createMode === "file" ? "explorer-create-entry-form" : undefined}
            disabled={!workspaceRoot}
            onClick={() => {
              if (!workspaceRoot) {
                pushToast("info", "Open a workspace folder first.");
                return;
              }
              setCreateBaseRoot(null);
              setCreateMode((m) => (m === "file" ? null : "file"));
            }}
            aria-label="New file in workspace root"
            title={workspaceRoot ? "New File" : "Open a workspace folder first"}
          >
            <FilePlus size={12} aria-hidden="true" />
          </button>
          <button
            ref={newFolderBtnRef}
            type="button"
            className={`icon-btn ${createMode === "folder" ? "active" : ""}`}
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            aria-expanded={createMode === "folder"}
            aria-controls={createMode === "folder" ? "explorer-create-entry-form" : undefined}
            disabled={!workspaceRoot}
            onClick={() => {
              if (!workspaceRoot) {
                pushToast("info", "Open a workspace folder first.");
                return;
              }
              setCreateBaseRoot(null);
              setCreateMode((m) => (m === "folder" ? null : "folder"));
            }}
            aria-label="New folder in workspace root"
            title={workspaceRoot ? "New Folder" : "Open a workspace folder first"}
          >
            <FolderPlus size={12} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={`icon-btn ${showHidden ? "active" : ""}`}
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            aria-pressed={showHidden}
            onClick={() => setShowHidden((v) => !v)}
            aria-label={showHidden ? "Hide dotfiles" : "Show hidden dotfiles"}
            title={showHidden ? "Showing Hidden Files" : "Show Hidden Files"}
          >
            {showHidden ? <Eye size={12} aria-hidden="true" /> : <EyeOff size={12} aria-hidden="true" />}
          </button>
          <button
            type="button"
            className="icon-btn"
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            disabled={!activeFilePath || !workspaceRoot}
            onClick={() => void handleRevealActiveFile()}
            aria-label="Reveal active file in explorer"
            title="Reveal Active File in Explorer"
          >
            <Crosshair size={12} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="icon-btn"
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            disabled={!hasExpandedSubdirs}
            onClick={handleCollapseAll}
            aria-label="Collapse all folders"
            title="Collapse All Folders"
          >
            <ChevronsDownUp size={12} aria-hidden="true" />
          </button>
          <button
            ref={refreshExplorerBtnRef}
            type="button"
            className="icon-btn"
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            onClick={() => refreshExpandedDirs()}
            aria-label="Refresh explorer"
            title="Refresh Explorer"
          >
            <RefreshCw size={12} aria-hidden="true" />
          </button>
          <button
            ref={openFolderBtnRef}
            type="button"
            className="icon-btn"
            disabled={pickingFolder}
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            onClick={async () => {
              if (pickingFolder) return;
              setPickingFolder(true);
              try {
                const p = await ipc.pickWorkspaceFolder();
                if (p) await openWorkspace(p);
              } catch (e) {
                if (explorerMountedRef.current) {
                  pushToast("error", `Open folder failed: ${String(e)}`);
                }
              } finally {
                if (explorerMountedRef.current) {
                  setPickingFolder(false);
                  restoreSidebarFocusSafe(
                    () => openFolderBtnRef.current,
                    () => refreshExplorerBtnRef.current,
                    { onlyIfDropped: true, guardRef: explorerMountedRef }
                  );
                }
              }
            }}
            aria-label="Open workspace folder"
            title="Open Folder..."
          >
            <FolderOpen size={12} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="icon-btn"
            disabled={!workspaceRoot}
            style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
            onClick={() => void mountExternalFolder()}
            aria-label="Mount external folder into workspace"
            title="Mount External Folder…"
          >
            <FolderPlus size={12} aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Quick Explorer Tree Filter */}
      <div
        style={{
          padding: "5px 8px 4px",
          borderBottom: "1px solid var(--border-hairline)",
          display: "flex",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 4,
          flexShrink: 0,
        }}
      >
        <div style={{ position: "relative", flex: "1 1 min(calc(96px * var(--ui-zoom, 1)), 100%)", minWidth: 0, display: "flex", alignItems: "center" }}>
          <Search
            size={11}
            color="var(--ink-muted)"
            aria-hidden="true"
            style={{ position: "absolute", left: 6, pointerEvents: "none", flexShrink: 0 }}
          />
          <input
            ref={treeFilterRef}
            type="text"
            className="field-input"
            aria-label="Filter files in explorer"
            placeholder="Filter files…"
            value={treeFilter}
            onChange={(e) => setTreeFilter(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape" && treeFilter) {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                setTreeFilter("");
              }
            }}
            style={{
              height: "calc(22px * var(--ui-zoom, 1))",
              paddingLeft: "calc(22px * var(--ui-zoom, 1))",
              paddingRight: treeFilter ? "calc(22px * var(--ui-zoom, 1))" : 6,
              fontSize: "var(--fs-xs)",
              width: "100%",
              minWidth: 0,
            }}
          />
          {treeFilter && (
            <button
              type="button"
              className="icon-btn"
              aria-label="Clear explorer filter"
              title="Clear filter (Esc)"
              onClick={() => {
                setTreeFilter("");
                restoreSidebarFocusSafe(
                  () => treeFilterRef.current,
                  () => refreshExplorerBtnRef.current,
                  { guardRef: explorerMountedRef }
                );
              }}
              style={{
                position: "absolute",
                right: 3,
                width: "calc(16px * var(--ui-zoom, 1))",
                height: "calc(16px * var(--ui-zoom, 1))",
                padding: 0,
              }}
            >
              <X size={10} aria-hidden="true" />
            </button>
          )}
        </div>
        <button
          type="button"
          className={`pill-btn ${modifiedOnly ? "gold-outline" : ""}`}
          aria-pressed={modifiedOnly}
          aria-label={
            modifiedOnly
              ? `Showing modified files only (${modifiedRelSet.size})`
              : `Filter to modified Git/dirty files (${modifiedRelSet.size})`
          }
          title={
            modifiedOnly
              ? "Showing modified & unsaved files only (click to show all)"
              : "Show only Git-modified and unsaved files"
          }
          onClick={() => setModifiedOnly((v) => !v)}
          style={{ flexShrink: 0, padding: "2px 6px" }}
        >
          <GitBranch size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
          <span>{modifiedRelSet.size > 0 ? `Mod (${modifiedRelSet.size})` : "Mod"}</span>
        </button>
        {(explorerHeatmap.totalDiagnostics > 0 || issuesOnly) && (() => {
          const filesLabel = `${explorerHeatmap.affectedFileCount} ${explorerHeatmap.affectedFileCount === 1 ? "file" : "files"}`;
          const findingsLabel = `${explorerHeatmap.totalDiagnostics} ${explorerHeatmap.totalDiagnostics === 1 ? "finding" : "findings"}`;
          return (
            <button
              type="button"
              className={`pill-btn ${issuesOnly ? "gold-outline" : explorerHeatmap.maxSeverity ? "issues-tint" : ""}`}
              aria-pressed={issuesOnly}
              aria-label={
                issuesOnly
                  ? `Showing files with security findings only (${filesLabel}, ${findingsLabel})`
                  : `Filter explorer to files with security findings (${filesLabel}, ${findingsLabel})`
              }
              title={
                explorerHeatmap.totalDiagnostics > 0
                  ? `${issuesOnly ? "Showing" : "Filter to"} files with security findings: ${findingsLabel} across ${filesLabel}`
                  : "Showing files with security findings only (click to show all)"
              }
              onClick={() => {
                const next = !issuesOnly;
                setIssuesOnly(next);
                if (next) setHotspotsOpen(true);
                announce(
                  next
                    ? `Filtered explorer to ${filesLabel} with security findings`
                    : "Showing all workspace files in explorer",
                  "verbose"
                );
                if (!next && explorerHeatmap.totalDiagnostics === 0) {
                  restoreSidebarFocusSafe(
                    () => treeFilterRef.current,
                    () => refreshExplorerBtnRef.current,
                    { guardRef: explorerMountedRef }
                  );
                }
              }}
              style={
                {
                  flexShrink: 0,
                  padding: "2px 6px",
                  ...(!issuesOnly && explorerHeatmap.maxSeverity
                    ? { "--issues-tint": heatSeverityColor(explorerHeatmap.maxSeverity) }
                    : {}),
                } as React.CSSProperties
              }
            >
              <ShieldAlert
                size={10}
                aria-hidden="true"
                color={explorerHeatmap.maxSeverity ? heatSeverityColor(explorerHeatmap.maxSeverity) : "var(--ink-muted)"}
                style={{ flexShrink: 0 }}
              />
              <span>
                {explorerHeatmap.totalDiagnostics > 0
                  ? `Issues (${explorerHeatmap.affectedFileCount})`
                  : "Issues"}
              </span>
            </button>
          );
        })()}
      </div>

      <div className="sidebar-scroll">
        {createMode && (
          <div id="explorer-create-entry-form" style={{ display: "flex", gap: 4, marginBottom: 6 }}>
            <input
              ref={createEntryInputRef}
              type="text"
              className="field-input"
              style={{ minWidth: 0, flex: 1 }}
              aria-label={`New ${createMode} path relative to workspace root`}
              placeholder={createMode === "file" ? "path/to/file.ts" : "path/to/folder"}
              value={newEntryName}
              disabled={creatingEntry}
              onChange={(e) => setNewEntryName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !isImeComposing(e)) {
                  e.preventDefault();
                  e.stopPropagation();
                  void handleCreateEntry();
                } else if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  const mode = createMode;
                  setCreateMode(null);
                  restoreSidebarFocusSafe(() => (mode === "folder" ? newFolderBtnRef : newFileBtnRef).current);
                }
              }}
              autoFocus
            />
            <button
              type="button"
              className="pill-btn gold"
              style={{ flexShrink: 0 }}
              disabled={creatingEntry || !newEntryName.trim()}
              onClick={handleCreateEntry}
            >
              {creatingEntry ? "…" : "Add"}
            </button>
          </div>
        )}
        {pendingDelete && (
          <div
            role="alert"
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                const prevPath = pendingDelete.path;
                setPendingDelete(null);
                restoreSidebarFocusSafe(
                  () => rowBtnRefs.current[prevPath],
                  () => treeFilterRef.current
                );
              }
            }}
            style={{
              marginBottom: 6,
              padding: "6px 7px",
              borderRadius: 4,
              background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
              border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
              display: "flex",
              flexDirection: "column",
              gap: 5,
            }}
          >
            <div className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-primary)", wordBreak: "break-word" }}>
              Delete <strong>{pendingDelete.name}</strong>?
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 4, flexWrap: "wrap" }}>
              <button
                type="button"
                className="pill-btn"
                autoFocus
                disabled={deleting}
                onClick={() => {
                  const prevPath = pendingDelete.path;
                  setPendingDelete(null);
                  restoreSidebarFocusSafe(
                    () => rowBtnRefs.current[prevPath],
                    () => treeFilterRef.current
                  );
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="pill-btn danger"
                disabled={deleting}
                onClick={handleConfirmDelete}
              >
                {deleting ? "Deleting…" : "Confirm Delete"}
              </button>
            </div>
          </div>
        )}
        <div
          className="mono"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 6,
            fontSize: "var(--fs-xs)",
            color: "var(--ink-muted)",
            padding: "2px 6px 6px",
          }}
        >
          <span
            title={workspaceRoot ? `${workspaceRoot} — right-click files for actions` : "Workspace"}
            style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
          >
            {workspaceRoot ? pathBasename(workspaceRoot) : "Workspace"}
          </span>
        </div>
        {workspaceRoot &&
          (() => {
            const rootEntries = treeCache[workspaceRoot] ?? [];
            const mountedHasMatches = mountedFolders.some((m) => {
              if (!normalizedTreeFilter && !modifiedOnly && !issuesOnly) return true;
              const mName = (pathBasename(m.path) || m.path).toLowerCase();
              if (normalizedTreeFilter && !modifiedOnly && !issuesOnly && mName.includes(normalizedTreeFilter)) {
                return true;
              }
              return (treeCache[m.path] ?? []).some((entry) => matchesFilterTree(entry, normalizedTreeFilter));
            });
            const hasMatches =
              (!normalizedTreeFilter && !modifiedOnly && !issuesOnly) ||
              rootEntries.some((entry) => matchesFilterTree(entry, normalizedTreeFilter)) ||
              mountedHasMatches;
            if (!hasMatches) {
              const emptyMsg =
                issuesOnly && explorerHeatmap.totalDiagnostics === 0
                  ? "No active security findings in this workspace."
                  : hasHiddenHotspots
                    ? "Matching security findings are in hidden dotfiles or dotfolders (e.g. .github, .env)."
                    : issuesOnly && modifiedOnly
                      ? normalizedTreeFilter
                        ? `No modified files with security findings matching "${treeFilter.trim()}".`
                        : "No modified files with active security findings."
                      : issuesOnly
                        ? normalizedTreeFilter
                          ? `No files with security findings matching "${treeFilter.trim()}".`
                          : "No loaded files with security findings in this workspace."
                        : modifiedOnly && !normalizedTreeFilter
                          ? "No Git-modified or unsaved files in this workspace."
                          : modifiedOnly
                            ? `No modified files matching "${treeFilter.trim()}".`
                            : `No loaded files matching "${treeFilter.trim()}".`;
              return (
                <div
                  role="status"
                  style={{
                    padding: "12px 8px",
                    fontSize: "var(--fs-xs)",
                    color: "var(--ink-muted)",
                    textAlign: "center",
                    overflowWrap: "anywhere",
                    display: "flex",
                    flexDirection: "column",
                    alignItems: "center",
                    gap: 6,
                  }}
                >
                  <span>{emptyMsg}</span>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: 6, flexWrap: "wrap" }}>
                    {hasHiddenHotspots && (
                      <button
                        type="button"
                        className="pill-btn gold-outline"
                        onClick={() => {
                          setShowHidden(true);
                          announce("Showing hidden dotfiles in explorer", "verbose");
                          restoreSidebarFocusSafe(() => treeFilterRef.current, () => refreshExplorerBtnRef.current, {
                            guardRef: explorerMountedRef,
                          });
                        }}
                      >
                        Show Hidden Files
                      </button>
                    )}
                    {(normalizedTreeFilter || modifiedOnly || issuesOnly) && (
                      <button
                        type="button"
                        className="pill-btn"
                        onClick={() => {
                          setTreeFilter("");
                          setModifiedOnly(false);
                          setIssuesOnly(false);
                          announce("Cleared explorer filters; showing all files", "verbose");
                          restoreSidebarFocusSafe(() => treeFilterRef.current, () => refreshExplorerBtnRef.current, {
                            guardRef: explorerMountedRef,
                          });
                        }}
                      >
                        Show All Files
                      </button>
                    )}
                  </div>
                </div>
              );
            }
            return (
              <div
                ref={treeListRef}
                role="region"
                aria-label="Workspace file tree"
                onKeyDown={(e) => {
                  const target = e.target as HTMLElement | null;
                  if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA")) return;
                  if (
                    e.key !== "ArrowDown" &&
                    e.key !== "ArrowUp" &&
                    e.key !== "ArrowRight" &&
                    e.key !== "ArrowLeft" &&
                    e.key !== "Home" &&
                    e.key !== "End"
                  ) {
                    return;
                  }
                  const rows = Array.from(
                    treeListRef.current?.querySelectorAll<HTMLButtonElement>(".tree-row > button:first-child") ?? []
                  );
                  if (rows.length === 0) return;
                  const activeEl = document.activeElement as HTMLElement | null;
                  const curIdx = rows.findIndex(
                    (btn) => btn === activeEl || (activeEl ? btn.closest(".tree-row")?.contains(activeEl) : false)
                  );
                  if (e.key === "ArrowRight") {
                    if (curIdx < 0) return;
                    const curBtn = rows[curIdx];
                    const exp = curBtn.getAttribute("aria-expanded");
                    if (exp === "false") {
                      e.preventDefault();
                      curBtn.click();
                    } else if (exp === "true") {
                      const curDepth = Number(curBtn.getAttribute("data-tree-depth") ?? "0");
                      const childBtn = rows[curIdx + 1];
                      const childDepth = Number(childBtn?.getAttribute("data-tree-depth") ?? "-1");
                      if (childBtn && childDepth > curDepth) {
                        e.preventDefault();
                        childBtn.focus();
                      }
                    }
                    return;
                  }
                  if (e.key === "ArrowLeft") {
                    if (curIdx < 0) return;
                    const curBtn = rows[curIdx];
                    const exp = curBtn.getAttribute("aria-expanded");
                    if (exp === "true") {
                      e.preventDefault();
                      curBtn.click();
                      return;
                    }
                    const curDepth = Number(curBtn.getAttribute("data-tree-depth") ?? "0");
                    if (curDepth > 0) {
                      for (let i = curIdx - 1; i >= 0; i -= 1) {
                        const d = Number(rows[i].getAttribute("data-tree-depth") ?? "0");
                        if (d < curDepth) {
                          e.preventDefault();
                          rows[i].focus();
                          return;
                        }
                      }
                    }
                    return;
                  }
                  let nextIdx = -1;
                  if (e.key === "ArrowDown") nextIdx = curIdx < 0 ? 0 : Math.min(rows.length - 1, curIdx + 1);
                  else if (e.key === "ArrowUp") nextIdx = curIdx < 0 ? rows.length - 1 : Math.max(0, curIdx - 1);
                  else if (e.key === "Home") nextIdx = 0;
                  else if (e.key === "End") nextIdx = rows.length - 1;
                  if (nextIdx >= 0) {
                    e.preventDefault();
                    rows[nextIdx]?.focus();
                  }
                }}
              >
                <div
                  style={{ minHeight: "100%" }}
                  onContextMenu={(e) => {
                    if ((e.target as HTMLElement | null)?.closest(".tree-row")) return;
                    if (!workspaceRoot) return;
                    e.preventDefault();
                    setCtxMenu({
                      x: e.clientX,
                      y: e.clientY,
                      entry: {
                        name: pathBasename(workspaceRoot) || "workspace",
                        path: workspaceRoot,
                        isDir: true,
                        size: 0,
                        extension: null,
                      },
                    });
                  }}
                >
                  {renderNodes(workspaceRoot, 0)}
                  {mountedFolders.length > 0 && (
                    <div style={{ marginTop: 8, paddingTop: 6, borderTop: "1px solid var(--border-hairline)" }}>
                      {mountedFolders.map((m) => {
                        const mOpen = Boolean(expanded[m.path]);
                        return (
                          <div key={m.path} style={{ display: "flex", flexDirection: "column" }}>
                            <div
                              className="tree-row"
                              onContextMenu={(e) => {
                                e.preventDefault();
                                e.stopPropagation();
                                const mountEntry: FileEntry = {
                                  name: pathBasename(m.path) || m.path,
                                  path: m.path,
                                  isDir: true,
                                  size: 0,
                                  extension: null,
                                };
                                setCtxMenu({
                                  x: e.clientX,
                                  y: e.clientY,
                                  entry: mountEntry,
                                });
                              }}
                              style={{
                                display: "flex",
                                alignItems: "center",
                                justifyContent: "space-between",
                                gap: 4,
                                padding: "2px 4px",
                                borderRadius: 3,
                              }}
                            >
                              <button
                                type="button"
                                aria-expanded={mOpen}
                                title={`${m.path} (${m.writable ? "Read-Write" : "Read-Only"} mount)`}
                                onClick={() => void toggleDir(m.path, mOpen)}
                                style={{
                                  flex: 1,
                                  minWidth: 0,
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 4,
                                  background: "transparent",
                                  border: "none",
                                  padding: "2px 2px",
                                  color: "var(--accent-gold)",
                                  fontSize: "var(--fs-xs)",
                                  fontWeight: 600,
                                  cursor: "pointer",
                                  textAlign: "left",
                                }}
                              >
                                {mOpen ? <ChevronDown size={11} aria-hidden="true" /> : <ChevronRight size={11} aria-hidden="true" />}
                                <Folder size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                  {pathBasename(m.path) || m.path}
                                </span>
                              </button>
                              <div style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0 }}>
                                <button
                                  type="button"
                                  className="code-action-btn"
                                  title={m.writable ? "Switch mount to Read-Only" : "Switch mount to Read-Write"}
                                  onClick={() => void mountExternalFolder(m.path, !m.writable)}
                                >
                                  {m.writable ? "RW" : "RO"}
                                </button>
                                <button
                                  type="button"
                                  className="icon-btn"
                                  style={{ width: "calc(16px * var(--ui-zoom, 1))", height: "calc(16px * var(--ui-zoom, 1))" }}
                                  aria-label={`Unmount ${m.path}`}
                                  title="Unmount external folder"
                                  onClick={() => void unmountExternalFolder(m.path)}
                                >
                                  <X size={10} aria-hidden="true" />
                                </button>
                              </div>
                            </div>
                            {mOpen && renderNodes(m.path, 1)}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            );
          })()}
      </div>

      {hotspotsPanelVisible && (
        <section
          id="explorer-security-hotspots"
          aria-label="Security hotspots"
          style={{
            borderTop: "1px solid var(--border-hairline)",
            background: "var(--bg-surface)",
            display: "flex",
            flexDirection: "column",
            flexShrink: 0,
            minHeight: 0,
            maxHeight: bothLowerDrawersOpen ? "22%" : "30%",
          }}
        >
          <div
            style={{
              padding: "4px 8px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              borderBottom: hotspotsOpen ? "1px solid var(--border-hairline)" : "none",
              flexShrink: 0,
            }}
          >
            <button
              type="button"
              className="search-hit-row"
              aria-expanded={hotspotsOpen}
              aria-controls={hotspotsOpen ? "explorer-security-hotspots-list" : undefined}
              onClick={() => setHotspotsOpen((v) => !v)}
              style={{
                border: "none",
                borderRadius: 4,
                padding: "2px 4px",
                margin: "-2px -4px",
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                cursor: "pointer",
                minWidth: 0,
                flex: 1,
                textAlign: "left",
              }}
            >
              {hotspotsOpen ? (
                <ChevronDown size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
              ) : (
                <ChevronRight size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
              )}
              <ShieldAlert
                size={10}
                aria-hidden="true"
                color={heatSeverityColor(visibleHotspotsMaxSeverity)}
                style={{ flexShrink: 0 }}
              />
              <span
                className="eyebrow"
                title={`Security Hotspots (${visibleHotspots.length} ${visibleHotspots.length === 1 ? "file" : "files"}, ${visibleHotspotFindingsTotal} ${visibleHotspotFindingsTotal === 1 ? "finding" : "findings"})`}
                style={{
                  color: "var(--ink-primary)",
                  minWidth: 0,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                Hotspots ({visibleHotspots.length})
              </span>
              <span className="sr-only">
                , {visibleHotspotFindingsTotal} total {visibleHotspotFindingsTotal === 1 ? "finding" : "findings"}
              </span>
            </button>
            <span
              className="mono"
              aria-hidden="true"
              style={{
                fontSize: "var(--fs-2xs)",
                color: "var(--ink-muted)",
                flexShrink: 0,
              }}
            >
              {visibleHotspotFindingsTotal} total
            </span>
          </div>
          {hotspotsOpen && (
            <div
              id="explorer-security-hotspots-list"
              role="region"
              aria-label="Security hotspot files"
              tabIndex={0}
              style={{
                flex: 1,
                minHeight: 0,
                overflowY: "auto",
                padding: "4px 6px",
                display: "flex",
                flexDirection: "column",
                gap: 2,
              }}
            >
              {visibleHotspots.slice(0, 12).map((h) => (
                <button
                  key={h.relativePath}
                  type="button"
                  className="search-hit-row"
                  aria-label={`Jump to ${h.relativePath} line ${h.topLineNumber}: ${formatExplorerHeatSummary(h)}`}
                  title={`${h.relativePath}:${h.topLineNumber} — ${h.topDiagnostic.ruleId} (${formatExplorerHeatSummary(h)})`}
                  onClick={() => {
                    void openFileAtLine(h.confinedPath, h.topLineNumber, h.topColumn);
                    announce(
                      `Jumped to ${h.topDiagnostic.ruleId} in ${h.relativePath} at line ${h.topLineNumber}`,
                      "verbose"
                    );
                  }}
                  style={{
                    border: "none",
                    borderRadius: 4,
                    padding: "3px 5px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                    textAlign: "left",
                    cursor: "pointer",
                    minWidth: 0,
                    width: "100%",
                  }}
                >
                  <span
                    className="mono"
                    style={{
                      minWidth: 0,
                      flex: 1,
                      fontSize: "var(--fs-2xs)",
                      color: "var(--ink-primary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {h.relativePath}
                    <span aria-hidden="true" style={{ color: "var(--ink-muted)" }}>
                      :{h.topLineNumber}
                    </span>
                  </span>
                  <span
                    className={`explorer-heat-pill sev-${h.maxSeverity}`}
                    aria-hidden="true"
                  >
                    {h.total}
                  </span>
                </button>
              ))}
              {visibleHotspots.length > 12 && (
                <div
                  className="mono"
                  style={{
                    padding: "2px 5px",
                    fontSize: "var(--fs-2xs)",
                    color: "var(--ink-muted)",
                  }}
                >
                  +{visibleHotspots.length - 12} more affected {visibleHotspots.length - 12 === 1 ? "file" : "files"} in tree
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {bookmarksPanelVisible && (
        <section
          aria-label="Workspace code bookmarks"
          style={{
            borderTop: "1px solid var(--border-hairline)",
            background: "var(--bg-surface)",
            display: "flex",
            flexDirection: "column",
            flexShrink: 0,
            minHeight: 0,
            maxHeight: bothLowerDrawersOpen ? "22%" : "34%",
          }}
        >
          <div
            style={{
              padding: "4px 8px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              borderBottom: bookmarksOpen ? "1px solid var(--border-hairline)" : "none",
              flexShrink: 0,
            }}
          >
            <button
              ref={bookmarksToggleBtnRef}
              type="button"
              className="search-hit-row"
              aria-expanded={bookmarksOpen}
              aria-controls={bookmarksOpen ? "explorer-bookmarks-list" : undefined}
              onClick={() => setBookmarksOpen((v) => !v)}
              style={{
                border: "none",
                borderRadius: 4,
                padding: "2px 4px",
                margin: "-2px -4px",
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                cursor: "pointer",
                minWidth: 0,
                flex: 1,
                textAlign: "left",
              }}
            >
              {bookmarksOpen ? (
                <ChevronDown size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
              ) : (
                <ChevronRight size={11} aria-hidden="true" color="var(--ink-muted)" style={{ flexShrink: 0 }} />
              )}
              <Bookmark size={10} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              <span
                className="eyebrow"
                title={`Bookmarks (${workspaceBookmarks.length})`}
                style={{
                  color: "var(--ink-primary)",
                  minWidth: 0,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                Bookmarks ({workspaceBookmarks.length})
              </span>
            </button>
            <button
              type="button"
              className="code-action-btn"
              style={{ flexShrink: 0 }}
              aria-label={`Attach all ${workspaceBookmarks.length} bookmarks to agent context`}
              title="Attach all bookmarks as @BOOKMARKS context chip in Agent Dock"
              onClick={() => {
                const payload = buildBookmarksContextPayload(workspaceBookmarks);
                if (!payload) return;
                attachContextChip({
                  id: "bookmarks:workspace",
                  kind: "file",
                  label: `@BOOKMARKS (${workspaceBookmarks.length})`,
                  detail: `${workspaceBookmarks.length} pinned code location${workspaceBookmarks.length === 1 ? "" : "s"}`,
                  payload,
                });
                setRightOpen(true);
                pushToast("success", `Attached ${workspaceBookmarks.length} bookmark(s) to Agent context`);
                announce(`Attached ${workspaceBookmarks.length} bookmarks to agent context`);
              }}
            >
              <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>→ Agent</span>
            </button>
          </div>
          {bookmarksOpen && (
            <div
              id="explorer-bookmarks-list"
              style={{
                flex: 1,
                minHeight: 0,
                overflowY: "auto",
                padding: "4px 6px",
                display: "flex",
                flexDirection: "column",
                gap: 2,
              }}
            >
              {workspaceBookmarks.map((bm, bmIdx) => (
                <div
                  key={bm.id}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 4,
                    minWidth: 0,
                  }}
                >
                  <button
                    ref={(el) => {
                      if (el) bookmarkRowRefs.current[bm.id] = el;
                      else delete bookmarkRowRefs.current[bm.id];
                    }}
                    type="button"
                    className="search-hit-row"
                    aria-label={`Jump to bookmark ${bm.relativePath} line ${bm.line}${bm.label ? `: ${bm.label}` : ""}`}
                    title={bm.label ? `${bm.relativePath}:${bm.line} — ${bm.label}` : `${bm.relativePath}:${bm.line}`}
                    onClick={() => {
                      void openFileAtLine(bm.filePath, bm.line, 1);
                      announce(`Jumped to bookmark ${bm.relativePath} line ${bm.line}`);
                    }}
                    style={{
                      flex: 1,
                      minWidth: 0,
                      border: "none",
                      borderRadius: 4,
                      padding: "3px 5px",
                      display: "flex",
                      flexDirection: "column",
                      alignItems: "flex-start",
                      gap: 1,
                      textAlign: "left",
                      cursor: "pointer",
                    }}
                  >
                    <span
                      className="mono"
                      style={{
                        width: "100%",
                        fontSize: "var(--fs-2xs)",
                        color: "var(--ink-primary)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {bm.relativePath}
                      <span style={{ color: "var(--accent-gold)", fontWeight: 600 }}>:{bm.line}</span>
                    </span>
                    {bm.label && (
                      <span
                        className="mono"
                        style={{
                          width: "100%",
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-secondary)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {bm.label}
                      </span>
                    )}
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label={`Remove bookmark at ${bm.relativePath} line ${bm.line}`}
                    title={`Remove bookmark (${bm.relativePath}:${bm.line})`}
                    style={{
                      width: "calc(18px * var(--ui-zoom, 1))",
                      height: "calc(18px * var(--ui-zoom, 1))",
                      flexShrink: 0,
                    }}
                    onClick={() => {
                      const nextBm = workspaceBookmarks[bmIdx + 1] ?? workspaceBookmarks[bmIdx - 1];
                      removeBookmark(bm.filePath, bm.line);
                      restoreSidebarFocusSafe(
                        () => (nextBm ? bookmarkRowRefs.current[nextBm.id] : bookmarksToggleBtnRef.current),
                        () => treeFilterRef.current
                      );
                    }}
                  >
                    <X size={10} aria-hidden="true" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      <ContextMenu
        open={!!ctxMenu}
        x={ctxMenu?.x ?? 0}
        y={ctxMenu?.y ?? 0}
        items={ctxMenu ? buildEntryMenuItems(ctxMenu.entry) : []}
        onClose={() => setCtxMenu(null)}
        ariaLabel="File explorer context menu"
      />
    </>
  );
};

/* ---------------- Ripgrep Search & Replace View ---------------- */
const SearchView: React.FC = () => {
  const restoreSidebarFocusSafe = useSafeSidebarFocusRestore();
  const { workspaceRoot, activeView, openFileAtLine, reloadOpenTabFromDisk, attachContextChip, setRightOpen, pushToast, announce } =
    useWorkbenchStore(
      useShallow((s) => ({
        workspaceRoot: s.workspaceRoot,
        activeView: s.activeView,
        openFileAtLine: s.openFileAtLine,
        reloadOpenTabFromDisk: s.reloadOpenTabFromDisk,
        attachContextChip: s.attachContextChip,
        setRightOpen: s.setRightOpen,
        pushToast: s.pushToast,
        announce: s.announce,
      }))
    );
  const [pattern, setPattern] = useState("");
  const [searchCtx, setSearchCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const openSearchHitContextMenu = (
    e: React.MouseEvent,
    m: { filePath: string; relativePath: string; lineNumber: number; column: number; linePreview: string }
  ) => {
    e.preventDefault();
    e.stopPropagation();
    setSearchCtx({
      x: e.clientX,
      y: e.clientY,
      items: [
        {
          id: "open",
          label: `Open ${m.relativePath}:${m.lineNumber}`,
          icon: <FileCode size={12} />,
          onSelect: () => void openFileAtLine(m.filePath, m.lineNumber, m.column),
        },
        {
          id: "attach",
          label: `Attach @${pathBasename(m.filePath)} to Agent`,
          icon: <Paperclip size={12} />,
          onSelect: () => {
            void attachWorkspaceFileWithContent(m.filePath, {
              lineNumber: m.lineNumber,
              focusDock: true,
            });
          },
        },
        { id: "div-1", divider: true },
        {
          id: "copy-loc",
          label: "Copy Path:Line",
          icon: <Copy size={12} />,
          onSelect: () => {
            void copyTextToClipboard(`${m.relativePath}:${m.lineNumber}`);
            pushToast("info", `Copied ${m.relativePath}:${m.lineNumber}`);
          },
        },
        {
          id: "copy-line",
          label: "Copy Matched Line",
          icon: <Copy size={12} />,
          onSelect: () => {
            void copyTextToClipboard(m.linePreview.trim());
            pushToast("info", "Copied matched line");
          },
        },
        {
          id: "reveal",
          label: revealInFileManagerLabel(),
          icon: <FolderOpen size={12} />,
          onSelect: () => {
            ipc.revealInFileManager(m.filePath).catch(() => {});
          },
        },
      ],
    });
  };
  const [replacement, setReplacement] = useState("");
  const [showReplace, setShowReplace] = useState(false);
  const [showFilters, setShowFilters] = useState(false);
  const [groupByFile, setGroupByFile] = useState(true);
  const [collapsedFiles, setCollapsedFiles] = useState<Record<string, boolean>>({});
  const [includeGlob, setIncludeGlob] = useState("");
  const [excludeGlob, setExcludeGlob] = useState("");
  const [isRegex, setIsRegex] = useState(false);
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [wholeWord, setWholeWord] = useState(false);
  const [results, setResults] = useState<SearchMatch[]>([]);
  const [hasSearched, setHasSearched] = useState(false);
  const [lastSearchMeta, setLastSearchMeta] = useState<{
    query: string;
    isRegex: boolean;
    caseSensitive: boolean;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [replacing, setReplacing] = useState(false);
  const [pendingReplaceConfirm, setPendingReplaceConfirm] = useState(false);
  const [searchHistory, setSearchHistory] = useState<string[]>([]);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const searchSubmitBtnRef = useRef<HTMLButtonElement>(null);
  const replaceAllBtnRef = useRef<HTMLButtonElement>(null);
  const searchSeqRef = useRef(0);
  const mountedRef = useRef(true);

  const regexError = React.useMemo(() => validateSearchRegex(pattern, isRegex), [pattern, isRegex]);
  const activeScopePreset = React.useMemo(
    () => detectActiveSearchPreset(includeGlob, excludeGlob),
    [includeGlob, excludeGlob]
  );

  const renderHighlightedPreview = (preview: string): React.ReactNode => {
    if (!lastSearchMeta || !lastSearchMeta.query || lastSearchMeta.isRegex) return preview;
    const q = lastSearchMeta.query;
    const hay = lastSearchMeta.caseSensitive ? preview : preview.toLowerCase();
    const needle = lastSearchMeta.caseSensitive ? q : q.toLowerCase();
    if (hay.length !== preview.length || needle.length === 0) return preview;
    const parts: React.ReactNode[] = [];
    let pos = 0;
    let hits = 0;
    while (pos < preview.length && hits < 8) {
      const found = hay.indexOf(needle, pos);
      if (found < 0) break;
      if (found > pos) parts.push(preview.slice(pos, found));
      parts.push(
        <mark key={`${found}-${hits}`} className="search-match-hl">
          {preview.slice(found, found + needle.length)}
        </mark>
      );
      pos = found + needle.length;
      hits += 1;
    }
    if (parts.length === 0) return preview;
    if (pos < preview.length) parts.push(preview.slice(pos));
    return parts;
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      searchSeqRef.current += 1;
    };
  }, []);

  useEffect(() => {
    searchSeqRef.current += 1;
    setSearchCtx(null);
    setPattern("");
    setReplacement("");
    setIncludeGlob("");
    setExcludeGlob("");
    setResults([]);
    setHasSearched(false);
    setLastSearchMeta(null);
    setCollapsedFiles({});
    setPendingReplaceConfirm(false);
    setSearchHistory([]);
    setLoading(false);
    setReplacing(false);
  }, [workspaceRoot]);

  useEffect(() => {
    setPendingReplaceConfirm(false);
  }, [pattern, isRegex, caseSensitive, wholeWord, includeGlob, excludeGlob, showReplace, regexError]);

  useEffect(() => {
    if (activeView === "search") {
      restoreSidebarFocusSafe(() => searchInputRef.current, undefined, { guardRef: mountedRef });
    }
  }, [activeView, restoreSidebarFocusSafe]);

  const runSearch = async (override?: { pattern?: string; includeGlob?: string; excludeGlob?: string }) => {
    const startRoot = workspaceRoot;
    const seq = ++searchSeqRef.current;
    const querySnapshot = override?.pattern ?? pattern;
    const includeSnapshot = override?.includeGlob ?? includeGlob;
    const excludeSnapshot = override?.excludeGlob ?? excludeGlob;
    const regexSnapshot = isRegex;
    const caseSnapshot = caseSensitive;
    const wholeWordSnapshot = wholeWord;
    if (!querySnapshot.trim() || !startRoot) {
      if (mountedRef.current) {
        setResults([]);
        setHasSearched(false);
        setLastSearchMeta(null);
        setCollapsedFiles({});
        setLoading(false);
      }
      return;
    }
    const validationErr = validateSearchRegex(querySnapshot, regexSnapshot);
    if (validationErr) {
      if (mountedRef.current) setLoading(false);
      return;
    }
    if (mountedRef.current) setLoading(true);
    try {
      const hits = await ipc.searchWorkspace(
        startRoot,
        querySnapshot,
        regexSnapshot,
        caseSnapshot,
        includeSnapshot,
        excludeSnapshot,
        wholeWordSnapshot
      );
      if (!mountedRef.current || searchSeqRef.current !== seq || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      setResults(hits);
      setHasSearched(true);
      setLastSearchMeta({ query: querySnapshot, isRegex: regexSnapshot, caseSensitive: caseSnapshot });
      setSearchHistory((prev) => pushSearchHistory(prev, querySnapshot));
      setCollapsedFiles({});
      const uniqueFileCount = new Set(hits.map((h) => h.relativePath)).size;
      announce(
        hits.length === 0
          ? `No search matches for ${querySnapshot}`
          : `Found ${hits.length} match${hits.length === 1 ? "" : "es"} in ${uniqueFileCount} file${uniqueFileCount === 1 ? "" : "s"}`,
        "verbose"
      );
    } catch (e) {
      if (!mountedRef.current || searchSeqRef.current !== seq || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("error", `Search failed: ${String(e)}`);
    } finally {
      if (mountedRef.current && searchSeqRef.current === seq) {
        setLoading(false);
        restoreSidebarFocusSafe(
          () => searchSubmitBtnRef.current,
          () => searchInputRef.current,
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const runReplaceAll = async () => {
    const startRoot = workspaceRoot;
    if (replacing || !pattern || !startRoot || regexError) return;
    const dirtyEditors = useWorkbenchStore
      .getState()
      .openTabs.filter((t) => t.kind === "editor" && t.dirty && t.filePath);
    if (dirtyEditors.length > 0) {
      pushToast(
        "warning",
        `Save ${dirtyEditors.length} unsaved editor tab${dirtyEditors.length === 1 ? "" : "s"} before running workspace Replace All.`
      );
      return;
    }
    setPendingReplaceConfirm(false);
    setReplacing(true);
    try {
      const res = await ipc.replaceInWorkspace({
        rootPath: startRoot,
        pattern,
        replacement,
        isRegex,
        caseSensitive,
        wholeWord,
        includeGlob,
        excludeGlob,
      });
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const canonForReplace = useWorkbenchStore.getState().canonicalWorkspaceRoot;
      const normalizedModifiedPaths = res.modifiedPaths.map(
        (p) => resolvePathWithinWorkspace(startRoot, canonForReplace, p) ?? p
      );
      await Promise.all(normalizedModifiedPaths.map((p) => reloadOpenTabFromDisk(p, false)));
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      if (normalizedModifiedPaths.length > 0) {
        const st = useWorkbenchStore.getState();
        for (const tab of st.openTabs) {
          if (
            tab.kind === "diff" &&
            !tab.checkpointId &&
            tab.filePath &&
            normalizedModifiedPaths.some((p) => pathsEqualCrossPlatform(tab.filePath!, p))
          ) {
            st.closeTab(tab.id);
          }
        }
        if (normalizedModifiedPaths.length <= 12) {
          for (const p of normalizedModifiedPaths) {
            void st.refreshFileSastDiagnostics(p);
          }
        } else {
          void st.refreshWorkspaceSastDiagnostics();
        }
      }
      const extraNotes: string[] = [];
      if (res.skippedReadOnlyMounts && res.skippedReadOnlyMounts > 0) {
        extraNotes.push(`${res.skippedReadOnlyMounts} read-only mount${res.skippedReadOnlyMounts === 1 ? "" : "s"} skipped`);
      }
      if (res.mountErrors && res.mountErrors.length > 0) {
        extraNotes.push(`${res.mountErrors.length} mount error${res.mountErrors.length === 1 ? "" : "s"}`);
      }
      pushToast(
        extraNotes.length > 0 ? "warning" : res.replacements > 0 ? "success" : "info",
        `Replaced ${res.replacements} occurrence(s) across ${res.filesModified} file(s)${extraNotes.length > 0 ? ` (${extraNotes.join("; ")})` : ""}`
      );
      if (mountedRef.current) {
        await runSearch();
      }
    } catch (e) {
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("error", `Replace failed: ${String(e)}`);
    } finally {
      if (mountedRef.current) {
        setReplacing(false);
        restoreSidebarFocusSafe(() => replaceAllBtnRef.current, () => searchInputRef.current, {
          onlyIfDropped: true,
          guardRef: mountedRef,
        });
      }
    }
  };

  const groupedResults = React.useMemo(() => {
    const map = new Map<string, { filePath: string; relativePath: string; hits: SearchMatch[] }>();
    for (const m of results) {
      const key = m.filePath || m.relativePath;
      const existing = map.get(key);
      if (existing) {
        existing.hits.push(m);
      } else {
        map.set(key, { filePath: m.filePath, relativePath: m.relativePath || m.filePath, hits: [m] });
      }
    }
    return Array.from(map.values());
  }, [results]);

  return (
    <>
      <div className="sidebar-header">
        <span className="eyebrow">Ripgrep Search</span>
        <div
          className="scroll-strip"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 2,
            maxWidth: "74%",
            overflowX: "auto",
            flexShrink: 0,
          }}
        >
          <span
            className="mono"
            title={`${results.length} hit(s) across ${groupedResults.length} file(s)`}
            style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", whiteSpace: "nowrap", flexShrink: 0 }}
          >
            <span aria-hidden="true">
              {results.length}{groupedResults.length > 0 ? `/${groupedResults.length}f` : ""}
            </span>
            <span className="sr-only">
              {results.length} match{results.length === 1 ? "" : "es"}
              {groupedResults.length > 0 ? ` across ${groupedResults.length} file${groupedResults.length === 1 ? "" : "s"}` : ""}
            </span>
          </span>
          <button
            type="button"
            className={`icon-btn ${groupByFile ? "active" : ""}`}
            aria-pressed={groupByFile}
            aria-label="Group search matches by file"
            title="Toggle Group by File"
            onClick={() => setGroupByFile((v) => !v)}
          >
            <FolderOpen size={12} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={`icon-btn ${showReplace ? "active" : ""}`}
            aria-expanded={showReplace}
            aria-controls={showReplace ? "search-replace-bar" : undefined}
            aria-label="Toggle workspace replace"
            title="Toggle Replace in Workspace"
            onClick={() => setShowReplace((v) => !v)}
          >
            <Replace size={12} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={`icon-btn ${showFilters ? "active" : ""}`}
            aria-expanded={showFilters}
            aria-controls={showFilters ? "search-glob-filters" : undefined}
            aria-label="Toggle include/exclude glob filters"
            title="Toggle File Glob Filters"
            onClick={() => setShowFilters((v) => !v)}
          >
            <SlidersHorizontal size={12} aria-hidden="true" />
          </button>
        </div>
      </div>
      <div className="sidebar-scroll" style={{ display: "flex", flexDirection: "column", gap: 7 }}>
        <div style={{ display: "flex", gap: 4 }}>
          <div style={{ position: "relative", minWidth: 0, flex: 1, display: "flex", alignItems: "center" }}>
            <input
              ref={searchInputRef}
              type="text"
              className="field-input"
              style={{
                width: "100%",
                minWidth: 0,
                paddingRight: pattern ? "calc(22px * var(--ui-zoom, 1))" : undefined,
              }}
              aria-label="Workspace ripgrep search pattern"
              aria-invalid={Boolean(regexError)}
              aria-describedby={regexError ? "search-regex-error" : undefined}
              placeholder="Search workspace…"
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !isImeComposing(e)) {
                  void runSearch();
                } else if (e.key === "Escape" && pattern) {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  setPattern("");
                }
              }}
            />
            {pattern && (
              <button
                type="button"
                className="icon-btn"
                aria-label="Clear search pattern"
                title="Clear search pattern (Esc)"
                onClick={() => {
                  setPattern("");
                  restoreSidebarFocusSafe(() => searchInputRef.current, undefined, { guardRef: mountedRef });
                }}
                style={{
                  position: "absolute",
                  right: 2,
                  width: "calc(18px * var(--ui-zoom, 1))",
                  height: "calc(18px * var(--ui-zoom, 1))",
                }}
              >
                <X size={10} aria-hidden="true" />
              </button>
            )}
          </div>
          <button
            ref={searchSubmitBtnRef}
            type="button"
            className="pill-btn gold"
            style={{ flexShrink: 0 }}
            disabled={loading || Boolean(regexError)}
            aria-label="Run workspace search"
            onClick={() => void runSearch()}
          >
            <Search size={11} aria-hidden="true" />
          </button>
        </div>
        {regexError && (
          <div
            id="search-regex-error"
            role="alert"
            className="mono"
            style={{
              padding: "4px 6px",
              borderRadius: 4,
              fontSize: "var(--fs-2xs)",
              color: "var(--sev-critical)",
              background: "color-mix(in srgb, var(--sev-critical) 10%, var(--bg-elevated))",
              border: "1px solid color-mix(in srgb, var(--sev-critical) 38%, transparent)",
              overflowWrap: "anywhere",
            }}
          >
            Invalid regex: {regexError}
          </div>
        )}
        {/* Single-Row File-Scope Quick Filter Presets */}
        <div
          className="scroll-strip"
          role="group"
          aria-label="Workspace search file scope presets"
          style={{ display: "flex", alignItems: "center", gap: 4 }}
        >
          {SEARCH_SCOPE_PRESETS.map((preset) => {
            const active = activeScopePreset === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                className={`code-action-btn bordered ${active ? "active" : ""}`}
                aria-pressed={active}
                title={preset.title}
                style={{ flexShrink: 0, whiteSpace: "nowrap" }}
                onClick={() => {
                  setIncludeGlob(preset.includeGlob);
                  setExcludeGlob(preset.excludeGlob);
                  announce(`Search scope set to ${preset.label}`, "verbose");
                  if (pattern.trim() && !regexError) {
                    void runSearch({
                      includeGlob: preset.includeGlob,
                      excludeGlob: preset.excludeGlob,
                    });
                  }
                }}
              >
                {preset.label}
              </button>
            );
          })}
        </div>
        {searchHistory.length > 0 && !pattern.trim() && (
          <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
              <span className="eyebrow">Recent Searches</span>
              <button
                type="button"
                className="code-action-btn"
                aria-label="Clear recent search queries"
                style={{ flexShrink: 0, whiteSpace: "nowrap" }}
                onClick={() => {
                  setSearchHistory([]);
                  restoreSidebarFocusSafe(() => searchInputRef.current);
                }}
              >
                Clear
              </button>
            </div>
            <div
              className="scroll-strip"
              role="group"
              aria-label="Recent workspace search queries"
              style={{ display: "flex", alignItems: "center", gap: 4 }}
            >
              {searchHistory.map((q) => (
                <button
                  key={q}
                  type="button"
                  className="code-action-btn bordered mono"
                  title={`Search "${q}"`}
                  style={{ flexShrink: 0, maxWidth: "min(calc(160px * var(--ui-zoom, 1)), 100%)", whiteSpace: "nowrap" }}
                  onClick={() => {
                    setPattern(q);
                    void runSearch({ pattern: q });
                    restoreSidebarFocusSafe(() => searchInputRef.current);
                  }}
                >
                  <span className="pill-btn-label">{q}</span>
                </button>
              ))}
            </div>
          </div>
        )}
        {showReplace && (
          <div id="search-replace-bar" style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            <div style={{ display: "flex", gap: 4 }}>
              <input
                type="text"
                className="field-input"
                style={{ minWidth: 0, flex: 1 }}
                aria-label="Workspace replacement string"
                placeholder="Replace with…"
                value={replacement}
                onChange={(e) => setReplacement(e.target.value)}
                onKeyDown={(e) =>
                  e.key === "Enter" && !isImeComposing(e) && pattern && !regexError && setPendingReplaceConfirm(true)
                }
              />
              <button
                ref={replaceAllBtnRef}
                type="button"
                className="pill-btn gold-outline"
                style={{ flexShrink: 0 }}
                aria-expanded={pendingReplaceConfirm}
                aria-controls={pendingReplaceConfirm ? "search-replace-confirm" : undefined}
                onClick={() => setPendingReplaceConfirm(true)}
                disabled={replacing || !pattern || Boolean(regexError)}
                title="Replace all matches across workspace"
              >
                {replacing ? "…" : "All"}
              </button>
            </div>
            {pendingReplaceConfirm && (
              <div
                id="search-replace-confirm"
                role="alert"
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setPendingReplaceConfirm(false);
                    restoreSidebarFocusSafe(() => replaceAllBtnRef.current);
                  }
                }}
                style={{
                  padding: "6px 7px",
                  borderRadius: 4,
                  background: "color-mix(in srgb, var(--sev-high) 12%, var(--bg-elevated))",
                  border: "1px solid color-mix(in srgb, var(--sev-high) 42%, transparent)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 5,
                }}
              >
                <div className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-primary)", wordBreak: "break-word" }}>
                  Replace <strong>{pattern}</strong> with{" "}
                  <strong>{replacement === "" ? "(empty)" : replacement}</strong> across workspace?
                </div>
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 4, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="pill-btn"
                    autoFocus
                    disabled={replacing}
                    onClick={() => {
                      setPendingReplaceConfirm(false);
                      restoreSidebarFocusSafe(() => replaceAllBtnRef.current);
                    }}
                  >
                    Cancel
                  </button>
                  <button type="button" className="pill-btn gold" disabled={replacing || !pattern || Boolean(regexError)} onClick={runReplaceAll}>
                    {replacing ? "Replacing…" : "Confirm Replace"}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
        {showFilters && (
          <div id="search-glob-filters" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <input
              type="text"
              className="field-input"
              aria-label="Files to include glob"
              placeholder="Include globs (e.g. *.ts, *.rs)"
              value={includeGlob}
              onChange={(e) => setIncludeGlob(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && !isImeComposing(e) && void runSearch()}
            />
            <input
              type="text"
              className="field-input"
              aria-label="Files to exclude glob"
              placeholder="Exclude globs (e.g. *.lock, *.test.*)"
              value={excludeGlob}
              onChange={(e) => setExcludeGlob(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && !isImeComposing(e) && void runSearch()}
            />
          </div>
        )}
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <ToggleSwitch checked={isRegex} onChange={setIsRegex} label="Regex" />
          <ToggleSwitch checked={caseSensitive} onChange={setCaseSensitive} label="Case" />
          <ToggleSwitch checked={wholeWord} onChange={setWholeWord} label="Word" />
        </div>
        {!loading && results.length >= 250 && (
          <div role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-medium)" }}>
            Showing first {results.length} matches — narrow pattern or globs to see more.
          </div>
        )}
        {loading && (
          <div role="status" aria-live="polite" className="mono" style={{ fontSize: "var(--fs-sm)", color: "var(--accent-gold)" }}>
            Scanning…
          </div>
        )}
        {!loading && groupByFile && groupedResults.length > 1 && (() => {
          const allCollapsed = groupedResults.every((g) => !!collapsedFiles[g.filePath || g.relativePath]);
          return (
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                {results.length} hits · {groupedResults.length} files
              </span>
              <button
                type="button"
                className="code-action-btn bordered"
                onClick={() => {
                  if (allCollapsed) {
                    setCollapsedFiles({});
                  } else {
                    const next: Record<string, boolean> = {};
                    for (const g of groupedResults) next[g.filePath || g.relativePath] = true;
                    setCollapsedFiles(next);
                  }
                }}
              >
                {allCollapsed ? "Expand All" : "Collapse All"}
              </button>
            </div>
          );
        })()}
        {!loading && hasSearched && results.length === 0 && (
          <div
            role="status"
            style={{
              padding: "9px 8px",
              borderRadius: 5,
              background: "var(--bg-canvas)",
              border: "1px dashed var(--border-hairline)",
              fontSize: "var(--fs-xs)",
              color: "var(--ink-muted)",
              overflowWrap: "anywhere",
            }}
          >
            No matches found for <strong style={{ color: "var(--ink-secondary)" }}>&ldquo;{lastSearchMeta?.query ?? ""}&rdquo;</strong>.
          </div>
        )}
        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          {groupByFile
            ? groupedResults.map((grp, grpIdx) => {
                const grpKey = grp.filePath || grp.relativePath;
                const isCollapsed = !!collapsedFiles[grpKey];
                const normRel = grp.relativePath.replace(/\\/g, "/");
                const fileName = pathBasename(normRel);
                const dirPart = normRel.includes("/") ? normRel.slice(0, normRel.lastIndexOf("/")) : "";
                const groupHitsId = `search-group-hits-${grpIdx}`;
                return (
                  <div
                    key={grpKey}
                    style={{
                      borderRadius: 4,
                      border: "1px solid var(--border-hairline)",
                      background: "var(--bg-canvas)",
                      overflow: "hidden",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 4,
                        padding: "3px 5px",
                        background: "var(--bg-surface)",
                        borderBottom: isCollapsed ? "none" : "1px solid var(--border-hairline)",
                      }}
                    >
                      <button
                        type="button"
                        className="search-hit-row"
                        aria-expanded={!isCollapsed}
                        aria-controls={!isCollapsed ? groupHitsId : undefined}
                        aria-label={`${isCollapsed ? "Expand" : "Collapse"} ${grp.hits.length} match${grp.hits.length === 1 ? "" : "es"} in ${normRel}`}
                        onClick={() =>
                          setCollapsedFiles((prev) => ({ ...prev, [grpKey]: !prev[grpKey] }))
                        }
                        title={normRel}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 4,
                          minWidth: 0,
                          flex: 1,
                          padding: "2px 3px",
                          borderRadius: 3,
                          color: "var(--ink-primary)",
                        }}
                      >
                        {isCollapsed ? (
                          <ChevronRight size={11} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                        ) : (
                          <ChevronDown size={11} aria-hidden="true" style={{ flexShrink: 0, color: "var(--ink-muted)" }} />
                        )}
                        <span
                          className="mono"
                          style={{
                            fontSize: "var(--fs-xs)",
                            fontWeight: 600,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            flexShrink: 0,
                            maxWidth: dirPart ? "60%" : "100%",
                          }}
                        >
                          {fileName}
                        </span>
                        {dirPart && (
                          <span
                            className="mono"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-muted)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              minWidth: 0,
                            }}
                          >
                            {dirPart}
                          </span>
                        )}
                      </button>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0 }}>
                        <span
                          className="mono"
                          style={{
                            fontSize: "var(--fs-2xs)",
                            padding: "0 4px",
                            borderRadius: 3,
                            background: "var(--bg-elevated)",
                            color: "var(--accent-gold)",
                            fontWeight: 600,
                          }}
                        >
                          {grp.hits.length}
                        </span>
                        <button
                          type="button"
                          className="icon-btn"
                          style={{
                            width: "calc(18px * var(--ui-zoom, 1))",
                            height: "calc(18px * var(--ui-zoom, 1))",
                            flexShrink: 0,
                          }}
                          aria-label={`Attach ${grp.hits.length} matches in ${fileName} to Agent Dock`}
                          title={`Attach matches in ${normRel} to Agent Dock`}
                          onClick={() => {
                            const payload = grp.hits
                              .slice(0, 25)
                              .map((h) => `L${h.lineNumber}: ${h.linePreview}`)
                              .join("\n");
                            attachContextChip({
                              id: `search:${normRel}:${pattern}`,
                              kind: "file",
                              label: `@${fileName} (${grp.hits.length})`,
                              detail: `${normRel} · search "${pattern}"`,
                              payload: `Search hits for "${pattern}" in ${normRel}:\n${payload}`,
                            });
                            setRightOpen(true);
                            pushToast("info", `Attached ${grp.hits.length} match(es) from ${fileName} to Agent Dock`);
                            announce(`Attached search matches from ${fileName} to Agent Dock`);
                          }}
                        >
                          <Paperclip size={10} aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                    {!isCollapsed && (
                      <div id={groupHitsId} style={{ display: "flex", flexDirection: "column" }}>
                        {grp.hits.map((m, i) => (
                          <button
                            key={`${m.filePath}:${m.lineNumber}:${m.column}:${i}`}
                            type="button"
                            className="search-hit-row"
                            onClick={() => openFileAtLine(m.filePath, m.lineNumber, m.column)}
                            onContextMenu={(e) => openSearchHitContextMenu(e, m)}
                            title={`${normRel}:${m.lineNumber} — ${m.linePreview}`}
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: 6,
                              padding: "3px 7px",
                              borderTop: i > 0 ? "1px solid var(--border-hairline)" : "none",
                              minWidth: 0,
                            }}
                          >
                            <span
                              className="mono"
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--accent-gold)",
                                flexShrink: 0,
                                minWidth: "calc(28px * var(--ui-zoom, 1))",
                              }}
                            >
                              L{m.lineNumber}
                            </span>
                            <span
                              className="mono"
                              style={{
                                fontSize: "var(--fs-xs)",
                                color: "var(--ink-secondary)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                minWidth: 0,
                              }}
                            >
                              {renderHighlightedPreview(m.linePreview)}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })
            : results.map((m, i) => (
                <button
                  key={`${m.filePath}:${m.lineNumber}:${i}`}
                  type="button"
                  className="ide-card-btn"
                  onClick={() => openFileAtLine(m.filePath, m.lineNumber, m.column)}
                  onContextMenu={(e) => openSearchHitContextMenu(e, m)}
                  style={{
                    padding: "5px 7px",
                  }}
                >
                  <div
                    className="mono"
                    title={`${m.relativePath}:${m.lineNumber}`}
                    style={{
                      fontSize: "var(--fs-xs)",
                      color: "var(--accent-gold)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {m.relativePath}:{m.lineNumber}
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: "var(--fs-sm)",
                      color: "var(--ink-secondary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {renderHighlightedPreview(m.linePreview)}
                  </div>
                </button>
              ))}
        </div>
      </div>
      <ContextMenu
        open={Boolean(searchCtx)}
        x={searchCtx?.x ?? 0}
        y={searchCtx?.y ?? 0}
        items={searchCtx?.items ?? []}
        onClose={() => setSearchCtx(null)}
        ariaLabel="Search result actions"
      />
    </>
  );
};

/* ---------------- Git, Commit, Worktrees & Checkpoints View ---------------- */
const GitView: React.FC = () => {
  const restoreSidebarFocusSafe = useSafeSidebarFocusRestore();
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    gitSummary,
    gitRefreshNonce,
    checkpoints,
    activeThreadId,
    activeRunIdsByThread,
    providerBaseUrls,
    remoteModelsByProvider,
    settings,
    syncProviderModels,
    setGitSummary,
    openFileTab,
    openFileAtLine,
    openDiffTab,
    openWorkspace,
    bumpExplorerRefresh,
    reloadOpenTabFromDisk,
    refreshCheckpoints,
    openCheckpointDiff,
    revertCheckpointById,
    reapplyCheckpointById,
    revertCheckpointsBatchLifo,
    attachContextChip,
    seedComposerDraft,
    setRightOpen,
    pendingPreCommitGuardScan,
    clearPreCommitGuardScan,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      gitSummary: s.gitSummary,
      gitRefreshNonce: s.gitRefreshNonce,
      checkpoints: s.checkpoints,
      activeThreadId: s.activeThreadId,
      activeRunIdsByThread: s.activeRunIdsByThread,
      providerBaseUrls: s.providerBaseUrls,
      remoteModelsByProvider: s.remoteModelsByProvider,
      settings: s.settings,
      syncProviderModels: s.syncProviderModels,
      setGitSummary: s.setGitSummary,
      openFileTab: s.openFileTab,
      openFileAtLine: s.openFileAtLine,
      openDiffTab: s.openDiffTab,
      openWorkspace: s.openWorkspace,
      bumpExplorerRefresh: s.bumpExplorerRefresh,
      reloadOpenTabFromDisk: s.reloadOpenTabFromDisk,
      refreshCheckpoints: s.refreshCheckpoints,
      openCheckpointDiff: s.openCheckpointDiff,
      revertCheckpointById: s.revertCheckpointById,
      reapplyCheckpointById: s.reapplyCheckpointById,
      revertCheckpointsBatchLifo: s.revertCheckpointsBatchLifo,
      attachContextChip: s.attachContextChip,
      seedComposerDraft: s.seedComposerDraft,
      setRightOpen: s.setRightOpen,
      pendingPreCommitGuardScan: s.pendingPreCommitGuardScan,
      clearPreCommitGuardScan: s.clearPreCommitGuardScan,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const [commitMsg, setCommitMsg] = useState("");
  const [amendCommit, setAmendCommit] = useState(false);
  const [commitLogLimit, setCommitLogLimit] = useState(15);
  const [committing, setCommitting] = useState(false);
  const [generatingMsg, setGeneratingMsg] = useState(false);
  const [guardReport, setGuardReport] = useState<PreCommitGuardReport | null>(null);
  const [guardScanning, setGuardScanning] = useState(false);
  const [worktrees, setWorktrees] = useState<GitWorktreeInfo[]>([]);
  const [branches, setBranches] = useState<GitBranchInfo[]>([]);
  const [commits, setCommits] = useState<GitCommitEntry[]>([]);
  const [stashes, setStashes] = useState<GitStashEntry[]>([]);
  const [showStashes, setShowStashes] = useState(true);
  const [creatingStash, setCreatingStash] = useState(false);
  const [stashMsgDraft, setStashMsgDraft] = useState("");
  const [stashIncludeUntracked, setStashIncludeUntracked] = useState(false);
  const [expandedStashKey, setExpandedStashKey] = useState<string | null>(null);
  const [stashDiffCache, setStashDiffCache] = useState<Record<string, string>>({});
  const [loadingStashKey, setLoadingStashKey] = useState<string | null>(null);
  const [pendingDropStash, setPendingDropStash] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(true);
  const [expandedCommitHash, setExpandedCommitHash] = useState<string | null>(null);
  const [commitDiffCache, setCommitDiffCache] = useState<Record<string, string>>({});
  const [loadingCommitHash, setLoadingCommitHash] = useState<string | null>(null);
  const [creatingBranch, setCreatingBranch] = useState(false);
  const [createBranchDraft, setCreateBranchDraft] = useState("");
  const [switchingBranch, setSwitchingBranch] = useState(false);
  const [gitBusy, setGitBusy] = useState(false);
  const [gitCtx, setGitCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [refreshingGit, setRefreshingGit] = useState(false);
  const [pendingDiscard, setPendingDiscard] = useState<string | null>(null);
  const [pendingDeleteBranch, setPendingDeleteBranch] = useState<string | null>(null);
  const [pendingRemoveWorktree, setPendingRemoveWorktree] = useState<GitWorktreeInfo | null>(null);
  const [pendingRevertCheckpointId, setPendingRevertCheckpointId] = useState<string | null>(null);
  const [revertingCheckpointId, setRevertingCheckpointId] = useState<string | null>(null);
  const [checkpointFilter, setCheckpointFilter] = useState("");
  const [checkpointStatusFilter, setCheckpointStatusFilter] = useState<"all" | "active" | "reverted">("all");
  const [selectedCheckpointIds, setSelectedCheckpointIds] = useState<string[]>([]);
  const [pendingBatchRevert, setPendingBatchRevert] = useState(false);
  const [revertingBatch, setRevertingBatch] = useState(false);
  const [newBranch, setNewBranch] = useState("");
  const mountedRef = useRef(true);
  const gitBusyRef = useRef(false);
  const refreshSeqRef = useRef(0);
  const stashMutationSeqRef = useRef(0);
  const guardScanSeqRef = useRef(0);
  const createBranchBtnRef = useRef<HTMLButtonElement>(null);
  const stageAllBtnRef = useRef<HTMLButtonElement>(null);
  const unstageAllBtnRef = useRef<HTMLButtonElement>(null);
  const refreshGitBtnRef = useRef<HTMLButtonElement>(null);
  const aiCommitMsgBtnRef = useRef<HTMLButtonElement>(null);
  const guardBtnRef = useRef<HTMLButtonElement>(null);
  const guardDismissBtnRef = useRef<HTMLButtonElement>(null);
  const commitBtnRef = useRef<HTMLButtonElement>(null);
  const commitInputRef = useRef<HTMLInputElement>(null);
  const stageFileBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const stashHeaderBtnRef = useRef<HTMLButtonElement>(null);
  const stashToggleBtnRef = useRef<HTMLButtonElement>(null);
  const stashMsgInputRef = useRef<HTMLInputElement>(null);
  const stashDropBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const worktreeInputRef = useRef<HTMLInputElement>(null);
  const worktreeTrashRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const discardBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const checkpointRevertBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const checkpointFilterInputRef = useRef<HTMLInputElement>(null);
  const batchRevertBtnRef = useRef<HTMLButtonElement>(null);
  const anyAgentRunning = Object.keys(activeRunIdsByThread).length > 0;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      refreshSeqRef.current += 1;
      stashMutationSeqRef.current += 1;
      guardScanSeqRef.current += 1;
    };
  }, []);

  const refresh = async (targetRoot = workspaceRoot) => {
    if (!targetRoot) return;
    const seq = ++refreshSeqRef.current;
    if (mountedRef.current) setRefreshingGit(true);
    try {
      const [summary, wts, brs, log, stashList] = await Promise.all([
        ipc.getGitSummary(targetRoot),
        ipc.listGitWorktrees(targetRoot).catch(() => []),
        ipc.listGitBranches(targetRoot).catch(() => []),
        ipc.listGitLog(targetRoot, commitLogLimit).catch(() => []),
        ipc.listGitStashes(targetRoot, 20).catch(() => []),
      ]);
      if (
        !mountedRef.current ||
        refreshSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== targetRoot
      ) {
        return;
      }
      setGitSummary(summary);
      setWorktrees(wts);
      setBranches(brs);
      setCommits(log);
      setStashes(stashList);
      await refreshCheckpoints();
    } finally {
      if (mountedRef.current && refreshSeqRef.current === seq) {
        setRefreshingGit(false);
        restoreSidebarFocusSafe(
          () => refreshGitBtnRef.current,
          () => createBranchBtnRef.current,
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const invalidateGuardScan = () => {
    guardScanSeqRef.current += 1;
    setGuardScanning(false);
    setGuardReport(null);
  };

  useEffect(() => {
    refreshSeqRef.current += 1;
    stashMutationSeqRef.current += 1;
    invalidateGuardScan();
    setGitCtx(null);
    setWorktrees([]);
    setBranches([]);
    setCommits([]);
    setStashes([]);
    setCommitMsg("");
    setCreateBranchDraft("");
    setNewBranch("");
    setLoadingCommitHash(null);
    setPendingDiscard(null);
    setPendingRemoveWorktree(null);
    setPendingRevertCheckpointId(null);
    setPendingBatchRevert(false);
    setPendingDropStash(null);
    setSelectedCheckpointIds([]);
    setCheckpointFilter("");
    setCheckpointStatusFilter("all");
    setCreatingBranch(false);
    setCreatingStash(false);
    setStashMsgDraft("");
    setStashIncludeUntracked(false);
    setExpandedStashKey(null);
    setStashDiffCache({});
    setLoadingStashKey(null);
    setExpandedCommitHash(null);
    setCommitDiffCache({});
    void refresh(workspaceRoot);
  }, [workspaceRoot]);

  useEffect(() => {
    if (gitRefreshNonce > 0 && workspaceRoot) {
      void refresh(workspaceRoot);
    }
  }, [gitRefreshNonce, workspaceRoot]);

  useEffect(() => {
    if (
      pendingDropStash &&
      !stashes.some((s) => `${s.reference}:${s.shortHash}` === pendingDropStash)
    ) {
      setPendingDropStash(null);
    }
  }, [stashes, pendingDropStash]);

  useEffect(() => {
    if (anyAgentRunning) {
      setPendingRevertCheckpointId(null);
      setPendingBatchRevert(false);
    }
  }, [anyAgentRunning]);

  useEffect(() => {
    if (
      pendingRevertCheckpointId &&
      !checkpoints.some((c) => c.id === pendingRevertCheckpointId && !c.reverted)
    ) {
      setPendingRevertCheckpointId(null);
    }
    const activeIds = new Set(checkpoints.filter((c) => !c.reverted).map((c) => c.id));
    setSelectedCheckpointIds((prev) => {
      const next = prev.filter((id) => activeIds.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [checkpoints, pendingRevertCheckpointId]);

  useEffect(() => {
    if (selectedCheckpointIds.length === 0 && pendingBatchRevert) {
      setPendingBatchRevert(false);
    }
  }, [selectedCheckpointIds.length, pendingBatchRevert]);

  const enrichedCheckpoints = React.useMemo(
    () =>
      checkpoints
        .filter(
          (c) =>
            !workspaceRoot ||
            resolvePathWithinWorkspaceOrMounts(
              workspaceRoot,
              canonicalWorkspaceRoot,
              mountedFolders,
              c.filePath
            ) !== null
        )
        .map((c) => enrichCheckpointWithStats(c, workspaceRoot)),
    [checkpoints, workspaceRoot, canonicalWorkspaceRoot, mountedFolders]
  );
  const activeCheckpointsCount = React.useMemo(
    () => enrichedCheckpoints.filter((e) => !e.checkpoint.reverted).length,
    [enrichedCheckpoints]
  );
  const filteredCheckpoints = React.useMemo(
    () =>
      filterCheckpoints(enrichedCheckpoints, {
        query: checkpointFilter,
        status: checkpointStatusFilter,
      }),
    [enrichedCheckpoints, checkpointFilter, checkpointStatusFilter]
  );
  const selectedEnrichedCheckpoints = React.useMemo(() => {
    const sel = new Set(selectedCheckpointIds);
    return enrichedCheckpoints.filter((e) => !e.checkpoint.reverted && sel.has(e.checkpoint.id));
  }, [enrichedCheckpoints, selectedCheckpointIds]);
  const selectedCheckpointSummary = React.useMemo(
    () => summarizeCheckpointSelection(selectedEnrichedCheckpoints),
    [selectedEnrichedCheckpoints]
  );

  const handleBatchRevertCheckpoints = async () => {
    if (anyAgentRunning || revertingBatch || revertingCheckpointId !== null) return;
    const startRoot = workspaceRoot;
    const ordered = orderCheckpointsForBatchRevert(
      selectedEnrichedCheckpoints.map((e) => e.checkpoint)
    );
    if (ordered.length === 0) return;
    setPendingBatchRevert(false);
    setRevertingBatch(true);
    try {
      const res = await revertCheckpointsBatchLifo(ordered.map((c) => c.id));
      if (!mountedRef.current || res.stale || useWorkbenchStore.getState().workspaceRoot !== startRoot) {
        return;
      }
      const revertedIds = new Set(
        useWorkbenchStore
          .getState()
          .checkpoints.filter((c) => c.reverted)
          .map((c) => c.id)
      );
      setSelectedCheckpointIds((prev) => prev.filter((id) => !revertedIds.has(id)));
      const msg = res.abortedByRun
        ? `Stopped batch revert after ${res.revertedCount} of ${ordered.length} (agent run started)`
        : res.error
          ? `Reverted ${res.revertedCount} of ${ordered.length} checkpoints (${res.error})`
          : `Reverted ${res.revertedCount} checkpoint${res.revertedCount === 1 ? "" : "s"} in reverse chronological order`;
      pushToast(res.abortedByRun || res.error ? "info" : "success", msg);
      announce(msg);
    } finally {
      if (mountedRef.current) {
        setRevertingBatch(false);
        restoreSidebarFocusSafe(
          () => batchRevertBtnRef.current,
          () => checkpointFilterInputRef.current ?? createBranchBtnRef.current,
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const handleToggleStashDiff = async (stash: GitStashEntry) => {
    const cacheKey = `${stash.reference}:${stash.shortHash}`;
    if (expandedStashKey === cacheKey) {
      setExpandedStashKey(null);
      return;
    }
    setExpandedStashKey(cacheKey);
    if (stashDiffCache[cacheKey] !== undefined) return;
    const targetRoot = workspaceRoot;
    if (!targetRoot) return;
    const mutSeq = stashMutationSeqRef.current;
    setLoadingStashKey(cacheKey);
    try {
      const diff = await ipc.showGitStashDiff(targetRoot, stash.reference);
      if (
        !mountedRef.current ||
        stashMutationSeqRef.current !== mutSeq ||
        useWorkbenchStore.getState().workspaceRoot !== targetRoot
      ) {
        return;
      }
      setStashDiffCache((prev) => ({ ...prev, [cacheKey]: diff || "(empty stash diff)" }));
    } catch (e) {
      if (
        !mountedRef.current ||
        stashMutationSeqRef.current !== mutSeq ||
        useWorkbenchStore.getState().workspaceRoot !== targetRoot
      ) {
        return;
      }
      pushToast("error", `Failed loading stash diff: ${String(e)}`);
    } finally {
      if (mountedRef.current) {
        setLoadingStashKey((cur) => (cur === cacheKey ? null : cur));
      }
    }
  };

  const handlePushStash = async () => {
    const targetRoot = workspaceRoot;
    if (!targetRoot || gitBusyRef.current || gitBusy) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    let succeeded = false;
    try {
      const summary = await ipc.pushGitStash(targetRoot, stashMsgDraft, stashIncludeUntracked);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      stashMutationSeqRef.current += 1;
      invalidateGuardScan();
      setGitSummary(summary);
      setCreatingStash(false);
      setStashMsgDraft("");
      setStashIncludeUntracked(false);
      setExpandedStashKey(null);
      setStashDiffCache({});
      setLoadingStashKey(null);
      setPendingDropStash(null);
      bumpExplorerRefresh();
      const stStash = useWorkbenchStore.getState();
      const openReloadableTabs = stStash.openTabs.filter(
        (t) => (t.kind === "editor" || t.kind === "image") && t.filePath
      );
      for (const dt of stStash.openTabs) {
        if (dt.kind === "diff" && !dt.checkpointId && dt.filePath && !isVirtualDiffPath(dt.filePath)) {
          stStash.closeTab(dt.id);
        }
      }
      await Promise.all(openReloadableTabs.map((t) => reloadOpenTabFromDisk(t.filePath!, false)));
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      if (useWorkbenchStore.getState().sastDiagnostics.some((d) => d.scanner === "abliterated-sast")) {
        void useWorkbenchStore.getState().refreshWorkspaceSastDiagnostics();
      }
      await refresh(targetRoot);
      pushToast("success", "Stashed working tree changes");
      announce("Stashed working tree changes");
      succeeded = true;
    } catch (e) {
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      pushToast("error", String(e));
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        if (succeeded) {
          restoreSidebarFocusSafe(() => stashHeaderBtnRef.current, () => createBranchBtnRef.current, {
            guardRef: mountedRef,
          });
        } else {
          restoreSidebarFocusSafe(
            () => stashMsgInputRef.current,
            () => stashHeaderBtnRef.current ?? createBranchBtnRef.current,
            { onlyIfDropped: true, guardRef: mountedRef }
          );
        }
      }
    }
  };

  const handleApplyOrPopStash = async (stashRef: string, pop: boolean) => {
    const targetRoot = workspaceRoot;
    if (!targetRoot || gitBusyRef.current || gitBusy) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    try {
      const summary = await ipc.applyGitStash(targetRoot, stashRef, pop);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      invalidateGuardScan();
      setGitSummary(summary);
      if (pop) {
        stashMutationSeqRef.current += 1;
        setExpandedStashKey(null);
        setStashDiffCache({});
        setLoadingStashKey(null);
        setPendingDropStash(null);
      }
      bumpExplorerRefresh();
      const stStash = useWorkbenchStore.getState();
      const openReloadableTabs = stStash.openTabs.filter(
        (t) => (t.kind === "editor" || t.kind === "image") && t.filePath
      );
      for (const dt of stStash.openTabs) {
        if (dt.kind === "diff" && !dt.checkpointId && dt.filePath && !isVirtualDiffPath(dt.filePath)) {
          stStash.closeTab(dt.id);
        }
      }
      await Promise.all(openReloadableTabs.map((t) => reloadOpenTabFromDisk(t.filePath!, false)));
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      if (useWorkbenchStore.getState().sastDiagnostics.some((d) => d.scanner === "abliterated-sast")) {
        void useWorkbenchStore.getState().refreshWorkspaceSastDiagnostics();
      }
      await refresh(targetRoot);
      const action = pop ? "Popped" : "Applied";
      pushToast("success", `${action} ${stashRef}`);
      announce(`${action} ${stashRef}`);
    } catch (e) {
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      pushToast("error", `Stash ${pop ? "pop" : "apply"} failed: ${String(e)}`);
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        restoreSidebarFocusSafe(() => stashHeaderBtnRef.current, () => createBranchBtnRef.current, {
          onlyIfDropped: true,
          guardRef: mountedRef,
        });
      }
    }
  };

  const handleDropStash = async (stashRef: string, cacheKey: string) => {
    const targetRoot = workspaceRoot;
    if (!targetRoot || gitBusyRef.current || gitBusy) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    let succeeded = false;
    try {
      const summary = await ipc.dropGitStash(targetRoot, stashRef);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      stashMutationSeqRef.current += 1;
      invalidateGuardScan();
      setGitSummary(summary);
      setPendingDropStash(null);
      setExpandedStashKey(null);
      setStashDiffCache({});
      setLoadingStashKey(null);
      await refresh(targetRoot);
      pushToast("info", `Dropped ${stashRef}`);
      announce(`Dropped ${stashRef}`);
      succeeded = true;
    } catch (e) {
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      pushToast("error", `Drop stash failed: ${String(e)}`);
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        if (succeeded) {
          restoreSidebarFocusSafe(() => stashHeaderBtnRef.current, () => createBranchBtnRef.current, {
            guardRef: mountedRef,
          });
        } else {
          restoreSidebarFocusSafe(
            () => stashDropBtnRefs.current[cacheKey],
            () => stashHeaderBtnRef.current ?? createBranchBtnRef.current,
            { onlyIfDropped: true, guardRef: mountedRef }
          );
        }
      }
    }
  };

  const handleCreateWorktree = async () => {
    const startRoot = workspaceRoot;
    const branch = newBranch.trim();
    if (!startRoot || !branch || gitBusyRef.current || gitBusy) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    try {
      const wt = await ipc.createGitWorktree(startRoot, branch);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      setNewBranch("");
      await refresh(startRoot);
      pushToast("success", `Created worktree '${wt.branch}'`);
    } catch (err) {
      if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `Worktree error: ${String(err)}`);
      }
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        restoreSidebarFocusSafe(() => worktreeInputRef.current, () => createBranchBtnRef.current, {
          onlyIfDropped: true,
          guardRef: mountedRef,
        });
      }
    }
  };

  const handleToggleCommitDiff = async (hash: string) => {
    if (expandedCommitHash === hash) {
      setExpandedCommitHash(null);
      return;
    }
    setExpandedCommitHash(hash);
    if (commitDiffCache[hash] !== undefined) return;
    const targetRoot = workspaceRoot;
    setLoadingCommitHash(hash);
    try {
      const diff = await ipc.showGitCommitDiff(targetRoot, hash);
      if (useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      setCommitDiffCache((prev) => ({ ...prev, [hash]: diff || "(empty commit diff)" }));
    } catch (e) {
      if (useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      pushToast("error", `Failed loading commit diff: ${String(e)}`);
    } finally {
      setLoadingCommitHash((cur) => (cur === hash ? null : cur));
    }
  };

  const handleCheckoutBranch = async (branchName: string, create = false) => {
    const clean = branchName.trim();
    const targetRoot = workspaceRoot;
    if (!clean || !targetRoot || gitBusyRef.current || gitBusy || switchingBranch) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    setSwitchingBranch(true);
    try {
      const summary = await ipc.checkoutGitBranch(targetRoot, clean, create);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      invalidateGuardScan();
      setGitSummary(summary);
      setCreatingBranch(false);
      setCreateBranchDraft("");
      bumpExplorerRefresh();
      // Refresh any unmodified open editor/image tabs from the newly checked-out branch and close stale Git diffs
      const stCheckout = useWorkbenchStore.getState();
      const openReloadableTabs = stCheckout.openTabs.filter(
        (t) => (t.kind === "editor" || t.kind === "image") && t.filePath
      );
      for (const dt of stCheckout.openTabs) {
        if (dt.kind === "diff" && !dt.checkpointId && dt.filePath && !isVirtualDiffPath(dt.filePath)) {
          stCheckout.closeTab(dt.id);
        }
      }
      await Promise.all(openReloadableTabs.map((t) => reloadOpenTabFromDisk(t.filePath!, false)));
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      if (useWorkbenchStore.getState().sastDiagnostics.some((d) => d.scanner === "abliterated-sast")) {
        void useWorkbenchStore.getState().refreshWorkspaceSastDiagnostics();
      }
      await refresh(targetRoot);
      pushToast("success", create ? `Created & switched to branch '${summary.branch}'` : `Switched to branch '${summary.branch}'`);
      announce(`Checked out branch ${summary.branch}`);
    } catch (e) {
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      pushToast("error", `Branch switch failed: ${String(e)}`);
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        setSwitchingBranch(false);
        restoreSidebarFocusSafe(
          () => createBranchBtnRef.current,
          () => checkpointFilterInputRef.current,
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const handleDiscardTracked = async (relPath: string) => {
    const targetRoot = workspaceRoot;
    if (!targetRoot || gitBusyRef.current || gitBusy) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    let discarded = false;
    try {
      const summary = await ipc.discardGitFile(targetRoot, relPath);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      discarded = true;
      invalidateGuardScan();
      setGitSummary(summary);
      setPendingDiscard(null);
      bumpExplorerRefresh();
      const discardedPath = joinPath(targetRoot, relPath);
      await reloadOpenTabFromDisk(discardedPath);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      const stAfterDiscard = useWorkbenchStore.getState();
      for (const tab of stAfterDiscard.openTabs) {
        if (
          tab.kind === "diff" &&
          !tab.checkpointId &&
          tab.filePath &&
          pathsEqualCrossPlatform(tab.filePath, discardedPath)
        ) {
          stAfterDiscard.closeTab(tab.id);
        }
      }
      void stAfterDiscard.refreshFileSastDiagnostics(discardedPath);
      await refresh(targetRoot);
      pushToast("info", `Discarded changes in ${relPath}`);
      announce(`Discarded changes in ${relPath}`);
    } catch (e) {
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      pushToast("error", String(e));
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        restoreSidebarFocusSafe(
          () => (discarded ? createBranchBtnRef.current : discardBtnRefs.current[relPath]),
          () => createBranchBtnRef.current,
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const handleOpenGitDiff = async (relPath: string, diffMode: "working" | "staged" = "working") => {
    const startRoot = workspaceRoot;
    const full = joinPath(startRoot, relPath);
    try {
      if (diffMode === "staged") {
        const [headText, indexText] = await Promise.all([
          ipc.getGitHeadFile(startRoot, relPath).catch(() => ""),
          ipc.getGitIndexFile(startRoot, relPath).catch(() => ""),
        ]);
        if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        openDiffTab(`Staged Diff: ${pathBasename(relPath)}`, full, headText, indexText);
        return;
      }
      const [baseText, workText] = await Promise.all([
        ipc
          .getGitIndexFile(startRoot, relPath)
          .catch(() => ipc.getGitHeadFile(startRoot, relPath).catch(() => "")),
        ipc.readFileText(full).catch(() => ""),
      ]);
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      openDiffTab(`Git Diff: ${pathBasename(relPath)}`, full, baseText, workText);
    } catch (e) {
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("error", `Diff failed: ${String(e)}`);
    }
  };

  const handleAiCommitMsg = async () => {
    const startRoot = workspaceRoot;
    setGeneratingMsg(true);
    try {
      const diff = await ipc.getGitCommitDiff(startRoot);
      const summaryText =
        diff.trim() ||
        gitSummary.files.map((f) => `${f.status} ${f.path}`).join("\n") ||
        "Minor workspace update";
      const storeState = useWorkbenchStore.getState();
      const activeThread = storeState.threads.find((t) => t.id === storeState.activeThreadId) ?? storeState.threads[0];
      if (!activeThread) {
        pushToast("error", "No active agent thread configured");
        return;
      }
      const cfg = activeThread.config;
      const preset = PROVIDER_PRESETS.find((p) => p.id === cfg.provider) ?? PROVIDER_PRESETS[0];
      let targetModel = cfg.customModelOverride.trim() || cfg.modelId.trim();
      if (!targetModel) {
        let ready = (remoteModelsByProvider[cfg.provider] ?? []).filter((m) => m.ready);
        if (ready.length === 0) {
          ready = (await syncProviderModels(cfg.provider)).filter((m) => m.ready);
        }
        targetModel = ready[0]?.id ?? "";
      }
      if (!targetModel) {
        pushToast("error", `No ready model discovered for ${preset.name}. Connect an API key in Settings.`);
        return;
      }
      const msg = await ipc.aiCommitMessage(
        cfg.provider,
        resolveProviderBaseUrl(providerBaseUrls, cfg.provider),
        cfg.wireFormat || preset.wireFormat,
        targetModel,
        summaryText,
        cfg.zdrEnabled
      );
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      setCommitMsg(msg);
      pushToast("success", "Generated commit message via active API model");
    } catch (e) {
      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("error", `AI commit message failed: ${String(e)}`);
    } finally {
      if (mountedRef.current) {
        setGeneratingMsg(false);
        restoreSidebarFocusSafe(
          () => aiCommitMsgBtnRef.current,
          () => commitInputRef.current ?? createBranchBtnRef.current,
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const runPreCommitGuard = async (opts?: { focusResult?: boolean; silentToast?: boolean }) => {
    const startRoot = useWorkbenchStore.getState().workspaceRoot;
    if (!startRoot) return null;
    const seq = ++guardScanSeqRef.current;
    if (mountedRef.current) setGuardScanning(true);
    try {
      const staged = await ipc.getGitStagedDiff(startRoot);
      if (
        !mountedRef.current ||
        guardScanSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== startRoot
      ) {
        return null;
      }
      await useWorkbenchStore.getState().refreshWorkspaceSastDiagnostics({ throwOnError: true });
      if (
        !mountedRef.current ||
        guardScanSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== startRoot
      ) {
        return null;
      }
      const st = useWorkbenchStore.getState();
      const report = scanStagedPreCommitGuard(
        staged,
        startRoot,
        st.sastDiagnostics,
        loadWorkspaceSastBaseline(startRoot)
      );
      setGuardReport(report);
      if (!opts?.silentToast) {
        if (report.stagedFileCount === 0) {
          pushToast("info", "No staged changes to scan — stage files first");
          announce("No staged changes to scan");
        } else if (report.status === "block") {
          pushToast(
            "error",
            `Pre-Commit Guard found ${report.counts.critical + report.counts.high} blocker(s) in staged changes`
          );
          announce(
            `Pre-Commit Guard found ${report.counts.critical + report.counts.high} security blockers`,
            "essential"
          );
        } else if (report.status === "warn") {
          pushToast(
            "info",
            `Pre-Commit Guard: 0 blockers, ${report.counts.medium} medium advisory note(s)`
          );
          announce(`Pre-Commit Guard passed with ${report.counts.medium} medium advisories`);
        } else {
          pushToast(
            "success",
            `Pre-Commit Guard clean across ${report.stagedFileCount} staged file${report.stagedFileCount === 1 ? "" : "s"}`
          );
          announce("Pre-Commit Guard passed with zero security findings");
        }
      }
      if (opts?.focusResult) {
        restoreSidebarFocusSafe(
          () => guardDismissBtnRef.current,
          () => guardBtnRef.current ?? commitInputRef.current,
          { guardRef: mountedRef }
        );
      }
      return report;
    } catch (e) {
      if (
        !mountedRef.current ||
        guardScanSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== startRoot
      ) {
        return null;
      }
      pushToast("error", `Pre-Commit Guard scan failed: ${String(e)}`);
      return null;
    } finally {
      if (mountedRef.current && guardScanSeqRef.current === seq) {
        setGuardScanning(false);
        if (!opts?.focusResult) {
          restoreSidebarFocusSafe(
            () => guardBtnRef.current,
            () => commitInputRef.current ?? createBranchBtnRef.current,
            { onlyIfDropped: true, guardRef: mountedRef }
          );
        }
      }
    }
  };

  useEffect(() => {
    if (!pendingPreCommitGuardScan) return;
    clearPreCommitGuardScan();
    if (!workspaceRoot) return;
    void runPreCommitGuard({ focusResult: true });
  }, [pendingPreCommitGuardScan, workspaceRoot]);

  const handleUnstageFromGuard = async (relPath: string) => {
    const targetRoot = workspaceRoot;
    if (!targetRoot || !relPath || gitBusyRef.current || gitBusy) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    let unstaged = false;
    try {
      await ipc.unstageGitFile(targetRoot, relPath);
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      await refresh(targetRoot);
      pushToast("info", `Unstaged ${relPath}`);
      announce(`Unstaged ${relPath}`);
      unstaged = true;
    } catch (e) {
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
      pushToast("error", `Unstage failed: ${String(e)}`);
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        if (!unstaged) {
          restoreSidebarFocusSafe(
            () => guardDismissBtnRef.current,
            () => guardBtnRef.current ?? commitInputRef.current,
            { onlyIfDropped: true, guardRef: mountedRef }
          );
        }
      }
    }
    if (unstaged && mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
      await runPreCommitGuard({ focusResult: true, silentToast: true });
    }
  };

  const handleCommit = async (bypassGuard = false) => {
    const msg = commitMsg.trim();
    const startRoot = workspaceRoot;
    if (!msg || !startRoot || committing || gitBusyRef.current || gitBusy) return;
    gitBusyRef.current = true;
    setGitBusy(true);
    setCommitting(true);
    let committed = false;
    let blockedByGuard = false;
    try {
      let mediumCount = 0;
      if (!bypassGuard) {
        let staged;
        try {
          staged = await ipc.getGitStagedDiff(startRoot);
        } catch (scanErr) {
          if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
          pushToast("error", `Pre-Commit Guard could not inspect staged diff — commit paused: ${String(scanErr)}`);
          return;
        }
        if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
        if (staged.stagedFiles.length > 0 || staged.truncated || staged.diff.length > 0) {
          await useWorkbenchStore.getState().refreshWorkspaceSastDiagnostics({ throwOnError: true });
          if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
          const st = useWorkbenchStore.getState();
          const report = scanStagedPreCommitGuard(
            staged,
            startRoot,
            st.sastDiagnostics,
            loadWorkspaceSastBaseline(startRoot)
          );
          mediumCount = report.counts.medium;
          if (report.status === "block") {
            guardScanSeqRef.current += 1;
            setGuardScanning(false);
            setGuardReport(report);
            blockedByGuard = true;
            const blockerCount = report.counts.critical + report.counts.high;
            pushToast(
              "error",
              `Commit paused: Pre-Commit Guard detected ${blockerCount} blocker${blockerCount === 1 ? "" : "s"}`
            );
            announce(
              `Commit paused: Pre-Commit Guard detected ${blockerCount} security blockers`,
              "essential"
            );
            return;
          }
        }
      }
      if (amendCommit) {
        await ipc.commitGitAmend(startRoot, msg);
      } else {
        await ipc.commitGitChanges(startRoot, msg);
      }
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      invalidateGuardScan();
      setCommitMsg("");
      setAmendCommit(false);
      await refresh(startRoot);
      if (mediumCount > 0 && !bypassGuard) {
        pushToast(
          "success",
          `Committed staged changes (${mediumCount} medium pre-commit advisory note${mediumCount === 1 ? "" : "s"})`
        );
      } else {
        pushToast("success", bypassGuard ? "Committed staged changes (Pre-Commit Guard overridden)" : "Committed staged changes");
      }
      announce("Committed staged changes");
      committed = true;
    } catch (e) {
      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("error", `Commit failed: ${String(e)}`);
    } finally {
      gitBusyRef.current = false;
      if (mountedRef.current) {
        setGitBusy(false);
        setCommitting(false);
        if (blockedByGuard) {
          restoreSidebarFocusSafe(
            () => guardDismissBtnRef.current,
            () => commitBtnRef.current ?? commitInputRef.current,
            { guardRef: mountedRef }
          );
        } else if (committed) {
          restoreSidebarFocusSafe(() => commitInputRef.current, () => createBranchBtnRef.current, {
            guardRef: mountedRef,
          });
        } else {
          restoreSidebarFocusSafe(
            () => commitBtnRef.current,
            () => commitInputRef.current ?? createBranchBtnRef.current,
            { onlyIfDropped: true, guardRef: mountedRef }
          );
        }
      }
    }
  };

  return (
    <>
      <div className="sidebar-header">
        <span className="eyebrow">Source Control</span>
        <div style={{ display: "flex", gap: 2, flexShrink: 0 }}>
          <button
            ref={stageAllBtnRef}
            type="button"
            className="icon-btn"
            disabled={!gitSummary.isRepo || !workspaceRoot || gitBusy}
            onClick={async () => {
              const startRoot = workspaceRoot;
              if (!startRoot || gitBusyRef.current || gitBusy) return;
              gitBusyRef.current = true;
              setGitBusy(true);
              try {
                await ipc.stageGitFile(startRoot, ".");
                if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                invalidateGuardScan();
                await refresh(startRoot);
                announce("Staged all changes");
              } catch (e) {
                if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                pushToast("error", `Stage all failed: ${String(e)}`);
              } finally {
                gitBusyRef.current = false;
                if (mountedRef.current) {
                  setGitBusy(false);
                  restoreSidebarFocusSafe(
                    () => stageAllBtnRef.current,
                    () => refreshGitBtnRef.current,
                    { onlyIfDropped: true, guardRef: mountedRef }
                  );
                }
              }
            }}
            aria-label="Stage all changes"
            title="Stage All Changes"
          >
            <Plus size={12} aria-hidden="true" />
          </button>
          <button
            ref={unstageAllBtnRef}
            type="button"
            className="icon-btn"
            disabled={!gitSummary.isRepo || !workspaceRoot || gitBusy}
            onClick={async () => {
              const startRoot = workspaceRoot;
              if (!startRoot || gitBusyRef.current || gitBusy) return;
              gitBusyRef.current = true;
              setGitBusy(true);
              try {
                await ipc.unstageGitFile(startRoot, ".");
                if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                invalidateGuardScan();
                await refresh(startRoot);
                announce("Unstaged all changes");
              } catch (e) {
                if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                pushToast("error", `Unstage all failed: ${String(e)}`);
              } finally {
                gitBusyRef.current = false;
                if (mountedRef.current) {
                  setGitBusy(false);
                  restoreSidebarFocusSafe(
                    () => unstageAllBtnRef.current,
                    () => refreshGitBtnRef.current,
                    { onlyIfDropped: true, guardRef: mountedRef }
                  );
                }
              }
            }}
            aria-label="Unstage all changes"
            title="Unstage All Changes"
          >
            <Minus size={12} aria-hidden="true" />
          </button>
          <button
            ref={refreshGitBtnRef}
            type="button"
            className="icon-btn"
            disabled={refreshingGit}
            onClick={() => void refresh()}
            aria-label="Refresh git status and checkpoints"
            title="Refresh Git & Checkpoints"
          >
            <RefreshCw size={12} aria-hidden="true" className={refreshingGit ? "spin" : ""} />
          </button>
        </div>
      </div>
      <div className="sidebar-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {/* Branch Switcher & Creator */}
        <div
          className="mono"
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 5,
            padding: "5px 7px",
            borderRadius: 4,
            background: "var(--bg-canvas)",
            border: "1px solid var(--border-hairline)",
            fontSize: "var(--fs-sm)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 5 }}>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, flex: 1 }}>
              <GitBranch size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              {gitSummary.isRepo && branches.length > 0 ? (
                <div style={{ minWidth: 0, flex: 1 }}>
                  <Dropdown
                    compact
                    disabled={switchingBranch || gitBusy}
                    ariaLabel="Switch active Git branch"
                    placeholder={gitSummary.branch === "HEAD" ? "HEAD (detached)" : gitSummary.branch || "Branch…"}
                    value={branches.some((b) => b.name === gitSummary.branch) ? gitSummary.branch : ""}
                    onChange={(nextBranch) => {
                      if (nextBranch && nextBranch !== gitSummary.branch && !switchingBranch && !gitBusyRef.current) {
                        void handleCheckoutBranch(nextBranch, false);
                      }
                    }}
                    options={[
                      ...(!branches.some((b) => b.name === gitSummary.branch)
                        ? [{ value: "", label: gitSummary.branch === "HEAD" ? "HEAD (detached)" : gitSummary.branch || "Detached HEAD" }]
                        : []),
                      ...branches.map((b) => ({
                        value: b.name,
                        label: b.name,
                        badge: b.current ? "Current" : undefined,
                      })),
                    ]}
                  />
                </div>
              ) : (
                <span
                  title={gitSummary.branch}
                  style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                >
                  {gitSummary.branch}
                </span>
              )}
            </div>
            {gitSummary.isRepo && (
              <button
                ref={createBranchBtnRef}
                type="button"
                className={`icon-btn ${creatingBranch ? "active" : ""}`}
                style={{ width: "calc(20px * var(--ui-zoom, 1))", height: "calc(20px * var(--ui-zoom, 1))", flexShrink: 0 }}
                aria-label="Create new Git branch"
                aria-expanded={creatingBranch}
                aria-controls={creatingBranch ? "git-create-branch-row" : undefined}
                title="Create & Checkout New Branch"
                onClick={() => setCreatingBranch((v) => !v)}
              >
                <Plus size={11} aria-hidden="true" />
              </button>
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 4, fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
            <span>
              {gitSummary.ahead > 0 || gitSummary.behind > 0 ? (
                <span style={{ display: "inline-flex", gap: 6 }}>
                  <span>↑{gitSummary.ahead} ahead</span>
                  <span>↓{gitSummary.behind} behind</span>
                </span>
              ) : gitSummary.isRepo ? (
                `${branches.length} local branch${branches.length === 1 ? "" : "es"}`
              ) : (
                "Not a Git repository"
              )}
            </span>
            <span>{gitSummary.files.length} changed</span>
          </div>

          {!gitSummary.isRepo && workspaceRoot ? (
            <div style={{ display: "flex", gap: 4 }}>
              <button
                type="button"
                className="pill-btn gold-outline"
                disabled={gitBusy}
                onClick={async () => {
                  const targetRoot = workspaceRoot;
                  if (!targetRoot || gitBusyRef.current) return;
                  gitBusyRef.current = true;
                  setGitBusy(true);
                  try {
                    await ipc.gitInitRepo(targetRoot);
                    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                    await refresh(targetRoot);
                    pushToast("success", "Initialized Git repository");
                  } catch (e) {
                    if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                      pushToast("error", `Git init failed: ${String(e)}`);
                    }
                  } finally {
                    gitBusyRef.current = false;
                    if (mountedRef.current) setGitBusy(false);
                  }
                }}
              >
                <GitBranch size={10} aria-hidden="true" />
                <span>Initialize Git Repository</span>
              </button>
            </div>
          ) : gitSummary.isRepo ? (
            <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
              <button
                type="button"
                className="code-action-btn"
                disabled={gitBusy}
                title="Fetch remote refs (git fetch --prune)"
                onClick={async () => {
                  const targetRoot = workspaceRoot;
                  if (!targetRoot || gitBusyRef.current) return;
                  gitBusyRef.current = true;
                  setGitBusy(true);
                  try {
                    await ipc.gitFetchRemotes(targetRoot);
                    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                    await refresh(targetRoot);
                    pushToast("success", "Fetched remotes");
                  } catch (e) {
                    if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                      pushToast("error", `Git fetch failed: ${String(e)}`);
                    }
                  } finally {
                    gitBusyRef.current = false;
                    if (mountedRef.current) setGitBusy(false);
                  }
                }}
              >
                <RefreshCw size={9} aria-hidden="true" />
                <span>Fetch</span>
              </button>
              <button
                type="button"
                className="code-action-btn"
                disabled={gitBusy}
                title="Pull remote changes (git pull --ff-only)"
                onClick={async () => {
                  const targetRoot = workspaceRoot;
                  if (!targetRoot || gitBusyRef.current) return;
                  gitBusyRef.current = true;
                  setGitBusy(true);
                  try {
                    const out = await ipc.gitPullChanges(targetRoot);
                    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                    await refresh(targetRoot);
                    bumpExplorerRefresh();
                    pushToast("success", out.trim() ? `Pull: ${out.trim().slice(0, 80)}` : "Pulled latest changes");
                  } catch (e) {
                    if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                      pushToast("error", `Git pull failed: ${String(e)}`);
                    }
                  } finally {
                    gitBusyRef.current = false;
                    if (mountedRef.current) setGitBusy(false);
                  }
                }}
              >
                <Download size={9} aria-hidden="true" />
                <span>Pull{gitSummary.behind > 0 ? ` (${gitSummary.behind})` : ""}</span>
              </button>
              <button
                type="button"
                className="code-action-btn"
                disabled={gitBusy}
                title="Push current branch to remote"
                onClick={async () => {
                  const targetRoot = workspaceRoot;
                  if (!targetRoot || gitBusyRef.current) return;
                  gitBusyRef.current = true;
                  setGitBusy(true);
                  try {
                    const out = await ipc.gitPushChanges(targetRoot, false);
                    if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                    await refresh(targetRoot);
                    pushToast("success", out.trim() ? `Push: ${out.trim().slice(0, 80)}` : "Pushed to remote");
                  } catch (e) {
                    if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                      pushToast("error", `Git push failed: ${String(e)}`);
                    }
                  } finally {
                    gitBusyRef.current = false;
                    if (mountedRef.current) setGitBusy(false);
                  }
                }}
              >
                <Upload size={9} aria-hidden="true" />
                <span>Push{gitSummary.ahead > 0 ? ` (${gitSummary.ahead})` : ""}</span>
              </button>
              {branches.length > 1 && (
                <Dropdown
                  compact
                  disabled={gitBusy}
                  ariaLabel="Delete a non-current local branch"
                  value=""
                  onChange={(brName) => {
                    if (!brName || !workspaceRoot || gitBusyRef.current) return;
                    setPendingDeleteBranch(brName);
                  }}
                  options={[
                    { value: "", label: "Delete Branch…" },
                    ...branches
                      .filter((b) => !b.current)
                      .map((b) => ({ value: b.name, label: `Delete ${b.name}` })),
                  ]}
                />
              )}
            </div>
          ) : null}
          {pendingDeleteBranch && (
            <div
              role="alertdialog"
              aria-label={`Confirm delete branch ${pendingDeleteBranch}`}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  setPendingDeleteBranch(null);
                }
              }}
              style={{
                padding: "6px 7px",
                borderRadius: 4,
                background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                display: "flex",
                flexDirection: "column",
                gap: 5,
                fontSize: "var(--fs-xs)",
              }}
            >
              <span style={{ color: "var(--ink-primary)", wordBreak: "break-word" }}>
                Delete local branch <strong>{pendingDeleteBranch}</strong>?
              </span>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 5 }}>
                <button type="button" className="pill-btn" autoFocus disabled={gitBusy} onClick={() => setPendingDeleteBranch(null)}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="pill-btn sev-high"
                  disabled={gitBusy}
                  onClick={async () => {
                    const brName = pendingDeleteBranch;
                    const targetRoot = workspaceRoot;
                    if (!brName || !targetRoot || gitBusyRef.current) return;
                    gitBusyRef.current = true;
                    setGitBusy(true);
                    try {
                      await ipc.gitDeleteBranch(targetRoot, brName, false);
                      if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                      setPendingDeleteBranch(null);
                      await refresh(targetRoot);
                      pushToast("info", `Deleted branch ${brName}`);
                    } catch (e) {
                      if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                        pushToast("error", `Delete branch failed: ${String(e)}`);
                      }
                    } finally {
                      gitBusyRef.current = false;
                      if (mountedRef.current) setGitBusy(false);
                    }
                  }}
                >
                  Delete
                </button>
              </div>
            </div>
          )}

          {creatingBranch && (
            <div id="git-create-branch-row" style={{ display: "flex", gap: 4, marginTop: 2, minWidth: 0 }}>
              <input
                type="text"
                className="field-input"
                aria-label="New Git branch name"
                autoFocus
                placeholder="feat/new-branch"
                value={createBranchDraft}
                onChange={(e) => setCreateBranchDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e) && createBranchDraft.trim()) {
                    e.preventDefault();
                    e.stopPropagation();
                    void handleCheckoutBranch(createBranchDraft, true);
                  } else if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setCreatingBranch(false);
                    restoreSidebarFocusSafe(() => createBranchBtnRef.current);
                  }
                }}
                style={{ minWidth: 0, flex: 1 }}
              />
              <button
                type="button"
                className="pill-btn gold-outline"
                style={{ flexShrink: 0 }}
                disabled={switchingBranch || gitBusy || !createBranchDraft.trim()}
                onClick={() => void handleCheckoutBranch(createBranchDraft, true)}
              >
                Create branch
              </button>
            </div>
          )}
        </div>

        {/* Commit Box with AI Message */}
        {gitSummary.isRepo && (
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <input
              ref={commitInputRef}
              type="text"
              className="field-input"
              aria-label="Git commit message"
              placeholder="Commit message…"
              value={commitMsg}
              onChange={(e) => setCommitMsg(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && !isImeComposing(e) && !gitBusy && !committing && void handleCommit(false)}
            />
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4, flexWrap: "wrap" }}>
              <ToggleSwitch
                checked={amendCommit}
                onChange={(next) => {
                  setAmendCommit(next);
                  if (next && !commitMsg.trim() && commits[0]?.subject) {
                    setCommitMsg(commits[0].subject);
                  }
                }}
                label="Amend previous commit"
              />
            </div>
            <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
              <button
                ref={commitBtnRef}
                type="button"
                className="pill-btn gold"
                style={{ flex: "1 1 min(calc(82px * var(--ui-zoom, 1)), 100%)", justifyContent: "center" }}
                disabled={committing || gitBusy || !commitMsg.trim()}
                onClick={() => void handleCommit(false)}
              >
                <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{committing ? "Committing…" : amendCommit ? "Amend" : "Commit"}</span>
              </button>
              <button
                ref={guardBtnRef}
                type="button"
                className="pill-btn"
                style={{ flexShrink: 0 }}
                disabled={guardScanning || committing || gitBusy || gitSummary.files.length === 0}
                onClick={() => void runPreCommitGuard({ focusResult: true })}
                aria-expanded={Boolean(guardReport)}
                aria-controls={guardReport ? "git-precommit-guard-panel" : undefined}
                aria-label="Run Pre-Commit Secret and SAST Hygiene Guard on staged changes"
                title="Scan staged diff for leaked secrets, private keys, .env files, and unresolved Critical/High SAST findings"
              >
                <ShieldCheck size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{guardScanning ? "Scan…" : "Guard"}</span>
              </button>
              <button
                ref={aiCommitMsgBtnRef}
                type="button"
                className="pill-btn gold-outline"
                style={{ flexShrink: 0 }}
                disabled={generatingMsg || gitSummary.files.length === 0}
                onClick={handleAiCommitMsg}
                title="Generate commit message via active API model"
              >
                <Bot size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{generatingMsg ? "…" : "Generate"}</span>
              </button>
            </div>

            {guardReport && (() => {
              const guardSummaryLabel =
                guardReport.stagedFileCount === 0
                  ? "No staged files"
                  : guardReport.status === "block"
                    ? `Commit Guard: ${guardReport.counts.critical + guardReport.counts.high} blocker${guardReport.counts.critical + guardReport.counts.high === 1 ? "" : "s"}`
                    : guardReport.status === "warn"
                      ? `Commit Guard: ${guardReport.counts.medium} advisory`
                      : `Commit Guard: Clean (${guardReport.stagedFileCount} staged)`;
              return (
              <div
                id="git-precommit-guard-panel"
                role="region"
                aria-label="Pre-Commit Security Hygiene Guard"
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setGuardReport(null);
                    restoreSidebarFocusSafe(
                      () => guardBtnRef.current,
                      () => commitInputRef.current ?? createBranchBtnRef.current,
                      { guardRef: mountedRef }
                    );
                  }
                }}
                style={{
                  marginTop: 4,
                  padding: "7px 8px",
                  borderRadius: 5,
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                  minWidth: 0,
                  background:
                    guardReport.status === "block"
                      ? "color-mix(in srgb, var(--sev-critical) 9%, var(--bg-canvas))"
                      : guardReport.status === "warn"
                        ? "color-mix(in srgb, var(--sev-medium) 9%, var(--bg-canvas))"
                        : "color-mix(in srgb, var(--sev-ok) 9%, var(--bg-canvas))",
                  border:
                    guardReport.status === "block"
                      ? "1px solid color-mix(in srgb, var(--sev-critical) 42%, var(--border-hairline))"
                      : guardReport.status === "warn"
                        ? "1px solid color-mix(in srgb, var(--sev-medium) 42%, var(--border-hairline))"
                        : "1px solid color-mix(in srgb, var(--sev-ok) 42%, var(--border-hairline))",
                }}
              >
                <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 6, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0, flex: 1 }}>
                    {guardReport.status === "pass" ? (
                      <ShieldCheck size={12} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                    ) : (
                      <ShieldAlert
                        size={12}
                        aria-hidden="true"
                        color={guardReport.status === "block" ? "var(--sev-critical)" : "var(--sev-medium)"}
                        style={{ flexShrink: 0 }}
                      />
                    )}
                    <span
                      role={guardReport.status === "block" ? "alert" : "status"}
                      title={guardSummaryLabel}
                      style={{
                        fontSize: "var(--fs-xs)",
                        fontWeight: 600,
                        color: "var(--ink-primary)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {guardSummaryLabel}
                    </span>
                  </div>
                  <button
                    ref={guardDismissBtnRef}
                    type="button"
                    className="icon-btn"
                    style={{
                      width: "calc(20px * var(--ui-zoom, 1))",
                      height: "calc(20px * var(--ui-zoom, 1))",
                      flexShrink: 0,
                    }}
                    aria-label="Dismiss Pre-Commit Guard report"
                    title="Dismiss (Esc)"
                    onClick={() => {
                      setGuardReport(null);
                      restoreSidebarFocusSafe(
                        () => guardBtnRef.current,
                        () => commitInputRef.current ?? createBranchBtnRef.current,
                        { guardRef: mountedRef }
                      );
                    }}
                  >
                    <X size={11} aria-hidden="true" />
                  </button>
                </div>

                {guardReport.findings.length > 0 && (
                  <div
                    role="region"
                    aria-label="Pre-Commit Guard findings list"
                    tabIndex={0}
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 4,
                      maxHeight: "calc(180px * var(--ui-zoom, 1))",
                      overflowY: "auto",
                      padding: 2,
                      borderRadius: 4,
                      minWidth: 0,
                    }}
                  >
                    {guardReport.findings.map((finding) => {
                      const sevColor =
                        finding.severity === "critical"
                          ? "var(--sev-critical)"
                          : finding.severity === "high"
                            ? "var(--sev-high)"
                            : "var(--sev-medium)";
                      const confinedPath =
                        workspaceRoot && finding.filePath
                          ? resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, finding.filePath)
                          : null;
                      return (
                        <div
                          key={finding.id}
                          style={{
                            padding: "5px 6px",
                            borderRadius: 4,
                            background: "var(--bg-canvas)",
                            border: "1px solid var(--border-hairline)",
                            display: "flex",
                            flexDirection: "column",
                            gap: 3,
                            minWidth: 0,
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4, minWidth: 0 }}>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, minWidth: 0, flex: 1 }}>
                              <span
                                style={{
                                  fontSize: "var(--fs-2xs)",
                                  fontWeight: 600,
                                  color: sevColor,
                                  flexShrink: 0,
                                }}
                              >
                                {finding.severity.charAt(0).toUpperCase() + finding.severity.slice(1)}
                              </span>
                              <span
                                className="mono"
                                style={{
                                  fontSize: "var(--fs-2xs)",
                                  color: "var(--ink-muted)",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                                title={finding.ruleId}
                              >
                                {finding.ruleId}
                              </span>
                            </div>
                            {finding.filePath && (
                              <button
                                type="button"
                                className="code-action-btn"
                                disabled={gitBusy || guardScanning}
                                aria-label={`Unstage ${finding.filePath}`}
                                title={`Unstage ${finding.filePath} and re-run Pre-Commit Guard`}
                                onClick={() => void handleUnstageFromGuard(finding.filePath)}
                                style={{ flexShrink: 0 }}
                              >
                                <Minus size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                                <span>Unstage</span>
                              </button>
                            )}
                          </div>
                          <div
                            style={{
                              fontSize: "var(--fs-xs)",
                              color: "var(--ink-primary)",
                              lineHeight: 1.3,
                              wordBreak: "break-word",
                            }}
                          >
                            {finding.title}
                          </div>
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, minWidth: 0 }}>
                            {confinedPath ? (
                              <button
                                type="button"
                                className="search-hit-row mono"
                                onClick={() => void openFileAtLine(confinedPath, finding.line ?? 1)}
                                title={`Open ${finding.filePath}${finding.line ? `:${finding.line}` : ""} in editor`}
                                style={{
                                  border: "none",
                                  padding: "1px 3px",
                                  borderRadius: 3,
                                  color: "var(--accent-gold)",
                                  fontSize: "var(--fs-2xs)",
                                  cursor: "pointer",
                                  textAlign: "left",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                  minWidth: 0,
                                  flex: 1,
                                }}
                              >
                                {finding.filePath}
                                {finding.line ? `:${finding.line}` : ""}
                              </button>
                            ) : (
                              <span
                                className="mono"
                                title={finding.filePath || "staged-diff"}
                                style={{
                                  fontSize: "var(--fs-2xs)",
                                  color: "var(--ink-muted)",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                  minWidth: 0,
                                  flex: 1,
                                }}
                              >
                                {finding.filePath || "staged-diff"}
                              </span>
                            )}
                            <span
                              className="mono"
                              title={finding.maskedPreview}
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--ink-muted)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                maxWidth: "52%",
                                flexShrink: 0,
                              }}
                            >
                              {finding.maskedPreview}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                    {guardReport.omittedCount > 0 && (
                      <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        +{guardReport.omittedCount} additional findings omitted
                      </div>
                    )}
                  </div>
                )}

                {guardReport.findings.length > 0 && (
                  <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="code-action-btn gold"
                      aria-label="Attach masked Pre-Commit Guard findings to Agent Dock"
                      title="Attach strictly masked @GUARD summary and draft a remediation plan in Agent Dock"
                      onClick={() => {
                        attachContextChip({
                          id: "guard:precommit",
                          kind: "file",
                          label: `@GUARD (${guardReport.status.toUpperCase()} · ${guardReport.counts.total})`,
                          detail: `${guardReport.counts.critical}C/${guardReport.counts.high}H/${guardReport.counts.medium}M in ${guardReport.stagedFileCount} staged file(s)`,
                          payload: formatPreCommitGuardAgentContext(guardReport),
                        });
                        seedComposerDraft(
                          "Remediate the staged Pre-Commit Guard findings in @GUARD: replace hardcoded secrets with environment variables or OS Keychain lookups, update .gitignore for sensitive files, and resolve any staged Critical/High SAST findings."
                        );
                        setRightOpen(true);
                        pushToast("info", "Attached masked @GUARD findings to Agent Dock");
                        announce("Attached masked Pre-Commit Guard findings to Agent Dock");
                      }}
                    >
                      <Paperclip size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>@GUARD Fix</span>
                    </button>
                    {guardReport.status === "block" && commitMsg.trim().length > 0 && (
                      <button
                        type="button"
                        className="code-action-btn danger bordered"
                        disabled={committing || gitBusy}
                        aria-label="Commit anyway despite Pre-Commit Guard blockers"
                        title="Override Pre-Commit Guard for intentional fixtures or verified false positives"
                        onClick={() => void handleCommit(true)}
                      >
                        <AlertTriangle size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Commit Anyway</span>
                      </button>
                    )}
                  </div>
                )}
              </div>
              );
            })()}
          </div>
        )}

        <div>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap", marginBottom: 4 }}>
            <span className="eyebrow">Working Tree</span>
            {gitSummary.isRepo && gitSummary.files.length > 0 && (
              <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="code-action-btn"
                  aria-label="Attach active git diff to Agent Dock"
                  title="Attach active git diff as @git-diff context chip in Agent Dock"
                  onClick={async () => {
                    const startRoot = workspaceRoot;
                    try {
                      const diff = await ipc.getGitCommitDiff(startRoot);
                      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                      const latestGit = useWorkbenchStore.getState().gitSummary;
                      const payload =
                        diff.trim() ||
                        latestGit.files.map((f) => `${f.status} ${f.path}`).join("\n");
                      attachContextChip({
                        id: `git-diff:${latestGit.branch}`,
                        kind: "git-diff",
                        label: `@git-diff (${latestGit.files.length})`,
                        detail: `${latestGit.branch} · ${latestGit.files.length} changed file(s)`,
                        payload: payload.slice(0, 12000),
                      });
                      setRightOpen(true);
                      pushToast("info", `Attached @git-diff (${latestGit.files.length} files) to Agent Dock`);
                      announce("Attached git diff to Agent Dock");
                    } catch (err) {
                      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                      pushToast("error", `Failed reading git diff: ${String(err)}`);
                    }
                  }}
                >
                  <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>@git-diff</span>
                </button>
                <button
                  type="button"
                  className="code-action-btn gold"
                  aria-label="Attach git diff and draft AI security review in Agent Dock"
                  title="Attach @git-diff and draft a defensive security & bug-regression review prompt in Agent Dock"
                  onClick={async () => {
                    const startRoot = workspaceRoot;
                    try {
                      const diff = await ipc.getGitCommitDiff(startRoot);
                      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                      const latestGit = useWorkbenchStore.getState().gitSummary;
                      const payload =
                        diff.trim() ||
                        latestGit.files.map((f) => `${f.status} ${f.path}`).join("\n");
                      attachContextChip({
                        id: `git-diff:${latestGit.branch}`,
                        kind: "git-diff",
                        label: `@git-diff (${latestGit.files.length})`,
                        detail: `${latestGit.branch} · ${latestGit.files.length} changed file(s)`,
                        payload: payload.slice(0, 12000),
                      });
                      seedComposerDraft(
                        `Perform a defensive code & security review of the attached @git-diff on branch \`${latestGit.branch}\`. Check for logic bugs, race conditions, input validation gaps, and missing tests, citing exact \`path:line\` locations.`
                      );
                      setRightOpen(true);
                      pushToast("info", "Drafted AI Diff Review in Agent Dock — press Enter to run");
                      announce("Drafted AI git diff review in Agent Dock");
                    } catch (err) {
                      if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                      pushToast("error", `Failed preparing diff review: ${String(err)}`);
                    }
                  }}
                >
                  <ShieldCheck size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Review Diff</span>
                </button>
              </div>
            )}
          </div>
          {gitSummary.files.length === 0 ? (
            <div role="status" style={{ fontSize: "var(--fs-sm)", color: "var(--ink-muted)" }}>Working tree clean.</div>
          ) : (() => {
            // git_ops.rs encodes untracked (`??`) as worktreeStatus="U" (single char) and real unmerged
            // conflicts as 2-char porcelain codes ("UU", "AA", "DD", "AU", "UA", "DU", "UD").
            const UNMERGED_CODES = new Set(["UU", "AA", "DD", "AU", "UA", "DU", "UD"]);
            const isConflictFile = (f: (typeof gitSummary.files)[number]) =>
              UNMERGED_CODES.has(f.worktreeStatus ?? "") ||
              UNMERGED_CODES.has(f.indexStatus ?? "") ||
              UNMERGED_CODES.has(f.status ?? "") ||
              (f.indexStatus === "A" && f.worktreeStatus === "A") ||
              (f.indexStatus === "D" && f.worktreeStatus === "D");
            const conflictFiles = gitSummary.files.filter(isConflictFile);
            const stagedFiles = gitSummary.files.filter((f) => !isConflictFile(f) && f.staged);
            const unstagedFiles = gitSummary.files.filter((f) => {
              if (isConflictFile(f)) return false;
              const wt = f.worktreeStatus ?? (f.staged ? " " : f.status);
              return !f.staged || (wt !== " " && wt !== "");
            });
            const sections: Array<{
              key: "conflicts" | "staged" | "changes";
              title: string;
              files: typeof gitSummary.files;
              mode: "staged" | "working";
            }> = [
              ...(conflictFiles.length > 0
                ? [{ key: "conflicts" as const, title: `Merge Conflicts (${conflictFiles.length})`, files: conflictFiles, mode: "working" as const }]
                : []),
              ...(stagedFiles.length > 0
                ? [{ key: "staged" as const, title: `Staged Changes (${stagedFiles.length})`, files: stagedFiles, mode: "staged" as const }]
                : []),
              ...(unstagedFiles.length > 0
                ? [{ key: "changes" as const, title: `Changes (${unstagedFiles.length})`, files: unstagedFiles, mode: "working" as const }]
                : []),
            ];
            return sections.map((sec) => (
              <div key={sec.key} style={{ display: "flex", flexDirection: "column", gap: 2, marginBottom: 4 }}>
                <div className="eyebrow" style={{ fontSize: "var(--fs-2xs)", color: sec.key === "conflicts" ? "var(--sev-critical)" : "var(--ink-muted)", padding: "2px 4px" }}>
                  {sec.title}
                </div>
                {sec.files.map((f, fIdx) => {
                  const rowKey = `${sec.key}:${f.path}`;
                  const discardConfirmId = `git-discard-confirm-${sec.key}-${fIdx}`;
                  const isStagedSection = sec.key === "staged";
                  const isConflict = sec.key === "conflicts";
                  const displayCode = isStagedSection
                    ? (f.indexStatus && f.indexStatus !== " " ? f.indexStatus : f.status)
                    : (f.worktreeStatus && f.worktreeStatus !== " " ? f.worktreeStatus : f.status);
                  const canDiscard =
                    !isConflict &&
                    !isStagedSection &&
                    displayCode !== "U" &&
                    displayCode !== "?" &&
                    f.status !== "A" &&
                    f.indexStatus !== "A";
                  return (
                  <React.Fragment key={rowKey}>
                    <div
                      className="tree-row"
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const full = joinPath(workspaceRoot, f.path);
                        setGitCtx({
                          x: e.clientX,
                          y: e.clientY,
                          items: [
                            {
                              id: "diff",
                              label: isStagedSection ? "Open Staged Diff (HEAD vs Index)" : "Open Side-by-Side Git Diff",
                              icon: <FileDiff size={12} />,
                              onSelect: () => handleOpenGitDiff(f.path, sec.mode),
                            },
                            {
                              id: "open",
                              label: `Open ${f.path} in Editor`,
                              icon: <FileCode size={12} />,
                              onSelect: () => void openFileAtLine(full, 1),
                            },
                            {
                              id: "stage",
                              label: isStagedSection ? "Unstage File" : "Stage File",
                              icon: <Plus size={12} />,
                              disabled: gitBusy,
                              onSelect: async () => {
                                const targetRoot = workspaceRoot;
                                if (!targetRoot || gitBusyRef.current || gitBusy) return;
                                gitBusyRef.current = true;
                                setGitBusy(true);
                                try {
                                  if (isStagedSection) {
                                    await ipc.unstageGitFile(targetRoot, f.path);
                                  } else {
                                    await ipc.stageGitFile(targetRoot, f.path);
                                  }
                                  if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                                  invalidateGuardScan();
                                  await refresh(targetRoot);
                                } catch (err) {
                                  if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
                                    pushToast("error", String(err));
                                  }
                                } finally {
                                  gitBusyRef.current = false;
                                  if (mountedRef.current) setGitBusy(false);
                                }
                              },
                            },
                            {
                              id: "attach",
                              label: `Attach @${pathBasename(f.path)} to Agent`,
                              icon: <Paperclip size={12} />,
                              onSelect: () => {
                                void attachWorkspaceFileWithContent(full, { focusDock: true });
                              },
                            },
                            { id: "div-1", divider: true },
                            {
                              id: "copy",
                              label: "Copy Relative Path",
                              icon: <Copy size={12} />,
                              onSelect: () => {
                                void copyTextToClipboard(f.path);
                                pushToast("info", `Copied ${f.path}`);
                              },
                            },
                            {
                              id: "reveal",
                              label: revealInFileManagerLabel(),
                              icon: <FolderOpen size={12} />,
                              onSelect: () => {
                                ipc.revealInFileManager(full).catch(() => {});
                              },
                            },
                          ],
                        });
                      }}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 4,
                        padding: "2px 4px",
                        borderRadius: 3,
                      }}
                    >
                      <button
                        type="button"
                        title={f.path}
                        onClick={async () => {
                          if (displayCode === "D") {
                            await handleOpenGitDiff(f.path, sec.mode);
                            return;
                          }
                          const startRoot = workspaceRoot;
                          const full = joinPath(startRoot, f.path);
                          if (isImageFilePath(full)) {
                            await openFileAtLine(full, 1, 1);
                            return;
                          }
                          try {
                            const txt = await ipc.readFileText(full);
                            if (useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                            openFileTab(full, txt);
                          } catch {
                            await handleOpenGitDiff(f.path, sec.mode);
                          }
                        }}
                        style={{
                          flex: 1,
                          minWidth: 0,
                          display: "flex",
                          alignItems: "center",
                          gap: 5,
                          background: "transparent",
                          border: "none",
                          padding: "2px 2px",
                          color: isConflict
                            ? "var(--sev-critical)"
                            : isStagedSection
                              ? "var(--sev-ok)"
                              : "var(--ink-secondary)",
                          fontSize: "var(--fs-sm)",
                          cursor: "pointer",
                          textAlign: "left",
                        }}
                      >
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", textDecoration: displayCode === "D" ? "line-through" : "none" }}>
                          {f.path}
                        </span>
                      </button>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 2, flexShrink: 0 }}>
                        <div className="row-hover-action" style={{ display: "inline-flex", alignItems: "center", gap: 2 }}>
                          <button
                            type="button"
                            className="icon-btn"
                            style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))" }}
                            aria-label={`View Git diff for ${f.path}`}
                            title={isStagedSection ? "Open Staged Diff (HEAD vs Index)" : "Open Working Diff"}
                            onClick={() => handleOpenGitDiff(f.path, sec.mode)}
                          >
                            <FileDiff size={10} aria-hidden="true" />
                          </button>
                          {canDiscard && (
                            <button
                              ref={(el) => {
                                discardBtnRefs.current[f.path] = el;
                              }}
                              type="button"
                              className={`icon-btn ${pendingDiscard === f.path ? "active" : ""}`}
                              aria-expanded={pendingDiscard === f.path}
                              aria-controls={pendingDiscard === f.path ? discardConfirmId : undefined}
                              disabled={gitBusy}
                              style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))" }}
                              aria-label={`Discard changes to ${f.path}`}
                              title="Discard Changes & Restore from HEAD"
                              onClick={() => setPendingDiscard((cur) => (cur === f.path ? null : f.path))}
                            >
                              <RotateCcw size={10} aria-hidden="true" />
                            </button>
                          )}
                          <button
                            ref={(el) => {
                              stageFileBtnRefs.current[rowKey] = el;
                            }}
                            type="button"
                            className="icon-btn"
                            disabled={gitBusy}
                            style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))" }}
                            aria-label={isStagedSection ? `Unstage ${f.path}` : `Stage ${f.path}`}
                            title={isStagedSection ? "Unstage file" : "Stage file"}
                            onClick={async () => {
                              const targetRoot = workspaceRoot;
                              if (!targetRoot || gitBusyRef.current || gitBusy) return;
                              gitBusyRef.current = true;
                              setGitBusy(true);
                              try {
                                if (isStagedSection) await ipc.unstageGitFile(targetRoot, f.path);
                                else await ipc.stageGitFile(targetRoot, f.path);
                                if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                                invalidateGuardScan();
                                await refresh(targetRoot);
                              } catch (e) {
                                if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== targetRoot) return;
                                pushToast("error", `${isStagedSection ? "Unstage" : "Stage"} failed: ${String(e)}`);
                              } finally {
                                gitBusyRef.current = false;
                                if (mountedRef.current) {
                                  setGitBusy(false);
                                  restoreSidebarFocusSafe(
                                    () => stageFileBtnRefs.current[rowKey],
                                    () => refreshGitBtnRef.current,
                                    { onlyIfDropped: true, guardRef: mountedRef }
                                  );
                                }
                              }
                            }}
                          >
                            {isStagedSection ? <Minus size={10} aria-hidden="true" /> : <Plus size={10} aria-hidden="true" />}
                          </button>
                        </div>
                        <span className="mono" style={{ color: isConflict ? "var(--sev-critical)" : "var(--accent-gold)", fontWeight: 600, fontSize: "var(--fs-xs)", minWidth: 14, flexShrink: 0, textAlign: "center" }}>
                          {displayCode}
                        </span>
                      </div>
                    </div>
                    {!isStagedSection && pendingDiscard === f.path && (
                      <div
                        id={discardConfirmId}
                        role="alert"
                        onKeyDown={(e) => {
                          if (e.key === "Escape") {
                            e.preventDefault();
                            e.stopPropagation();
                            e.nativeEvent.stopPropagation();
                            setPendingDiscard(null);
                            restoreSidebarFocusSafe(
                              () => discardBtnRefs.current[f.path],
                              () => createBranchBtnRef.current
                            );
                          }
                        }}
                        style={{
                          margin: "3px 0 6px",
                          padding: "6px 7px",
                          borderRadius: 4,
                          background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                          border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 5,
                          fontSize: "var(--fs-xs)",
                        }}
                      >
                        <span style={{ color: "var(--ink-primary)", wordBreak: "break-word" }}>
                          {f.staged
                            ? <>Discard <strong>staged &amp; working</strong> changes in <strong>{f.path}</strong> (reverts to HEAD)?</>
                            : <>Discard working changes in <strong>{f.path}</strong>?</>}
                        </span>
                        <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="pill-btn"
                            autoFocus
                            disabled={gitBusy}
                            onClick={() => {
                              setPendingDiscard(null);
                              restoreSidebarFocusSafe(
                                () => discardBtnRefs.current[f.path],
                                () => createBranchBtnRef.current
                              );
                            }}
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            className="pill-btn danger"
                            disabled={gitBusy}
                            onClick={() => {
                              void handleDiscardTracked(f.path);
                            }}
                          >
                            {gitBusy ? "Discarding…" : "Discard"}
                          </button>
                        </div>
                      </div>
                    )}
                  </React.Fragment>
                  );
                })}
              </div>
            ));
          })()}
        </div>

        {/* Git Stashes Drawer */}
        {gitSummary.isRepo && (
          <div>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 4,
                marginBottom: 4,
              }}
            >
              <button
                ref={stashHeaderBtnRef}
                type="button"
                className="search-hit-row"
                onClick={() => setShowStashes((v) => !v)}
                aria-expanded={showStashes}
                aria-controls={showStashes ? "git-stashes-list" : undefined}
                style={{
                  flex: 1,
                  minWidth: 0,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "4px 6px",
                  borderRadius: 4,
                }}
              >
                <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 4, minWidth: 0 }}>
                  {showStashes ? (
                    <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  ) : (
                    <ChevronRight size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  )}
                  <Archive size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    Stashes ({stashes.length})
                  </span>
                </span>
              </button>
              <button
                ref={stashToggleBtnRef}
                type="button"
                className={`icon-btn ${creatingStash ? "active" : ""}`}
                aria-expanded={creatingStash}
                aria-controls={creatingStash ? "git-stash-create-form" : undefined}
                aria-label="Create new git stash"
                title="Stash Working Tree Changes"
                disabled={gitBusy || gitSummary.files.length === 0}
                style={{
                  width: "calc(20px * var(--ui-zoom, 1))",
                  height: "calc(20px * var(--ui-zoom, 1))",
                  flexShrink: 0,
                }}
                onClick={() => {
                  const next = !creatingStash;
                  setCreatingStash(next);
                  if (next) {
                    setShowStashes(true);
                    restoreSidebarFocusSafe(() => stashMsgInputRef.current);
                  }
                }}
              >
                <Plus size={11} aria-hidden="true" />
              </button>
            </div>

            {creatingStash && (
              <div
                id="git-stash-create-form"
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setCreatingStash(false);
                    restoreSidebarFocusSafe(
                      () => stashToggleBtnRef.current,
                      () => stashHeaderBtnRef.current ?? createBranchBtnRef.current
                    );
                  }
                }}
                style={{
                  padding: "6px 7px",
                  marginBottom: 6,
                  borderRadius: 4,
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                }}
              >
                <input
                  ref={stashMsgInputRef}
                  type="text"
                  className="field-input"
                  aria-label="Optional git stash message"
                  placeholder="Optional stash message…"
                  value={stashMsgDraft}
                  maxLength={200}
                  onChange={(e) => setStashMsgDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (
                      e.key === "Enter" &&
                      !isImeComposing(e) &&
                      !gitBusy &&
                      gitSummary.files.length > 0
                    ) {
                      e.preventDefault();
                      void handlePushStash();
                    }
                  }}
                />
                <ToggleSwitch
                  checked={stashIncludeUntracked}
                  onChange={setStashIncludeUntracked}
                  disabled={gitBusy}
                  label="Include untracked (-u)"
                />
                <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end", gap: 4, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="pill-btn"
                    disabled={gitBusy}
                    onClick={() => {
                      setCreatingStash(false);
                      restoreSidebarFocusSafe(
                        () => stashToggleBtnRef.current,
                        () => stashHeaderBtnRef.current ?? createBranchBtnRef.current
                      );
                    }}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="pill-btn gold"
                    disabled={gitBusy || gitSummary.files.length === 0}
                    onClick={() => void handlePushStash()}
                  >
                    {gitBusy ? "Stashing…" : "Stash"}
                  </button>
                </div>
              </div>
            )}

            {showStashes && (
              <div id="git-stashes-list" style={{ display: "flex", flexDirection: "column", gap: 4, marginBottom: 6 }}>
                {stashes.length === 0 ? (
                  <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                    No stashes saved.
                  </div>
                ) : (
                  stashes.map((s) => {
                    const cacheKey = `${s.reference}:${s.shortHash}`;
                    const isOpen = expandedStashKey === cacheKey;
                    const diffText = stashDiffCache[cacheKey];
                    const isDropConfirm = pendingDropStash === cacheKey;
                    const dropConfirmId = `git-stash-drop-${s.reference.replace(/[^0-9]/g, "")}`;
                    const stashDiffId = `git-stash-diff-${s.reference.replace(/[^0-9]/g, "")}`;
                    return (
                      <div
                        key={cacheKey}
                        style={{
                          borderRadius: 4,
                          background: "var(--bg-canvas)",
                          border: "1px solid var(--border-hairline)",
                          overflow: "hidden",
                        }}
                      >
                        <div
                          className="tree-row"
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                            padding: "5px 6px",
                          }}
                        >
                          <button
                            type="button"
                            className="search-hit-row"
                            onClick={() => void handleToggleStashDiff(s)}
                            aria-expanded={isOpen}
                            aria-controls={isOpen ? stashDiffId : undefined}
                            title={`${s.reference} — ${s.message} (${s.relativeTime})`}
                            style={{
                              width: "100%",
                              minWidth: 0,
                              padding: "1px 2px",
                              borderRadius: 3,
                              textAlign: "left",
                              display: "flex",
                              alignItems: "center",
                              gap: 5,
                            }}
                          >
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--accent-gold)", flexShrink: 0 }}>
                              {s.reference}
                            </span>
                            <span
                              style={{
                                fontSize: "var(--fs-xs)",
                                color: "var(--ink-primary)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                minWidth: 0,
                              }}
                            >
                              {s.message || "(untitled stash)"}
                            </span>
                          </button>
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 4,
                              flexWrap: "wrap",
                              minWidth: 0,
                            }}
                          >
                            <span
                              className="mono"
                              title={`${s.shortHash} · ${s.relativeTime}`}
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--ink-muted)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                minWidth: 0,
                                flex: "1 1 min(calc(70px * var(--ui-zoom, 1)), 100%)",
                              }}
                            >
                              {s.shortHash} · {s.relativeTime}
                            </span>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0, flexWrap: "wrap", maxWidth: "100%" }}>
                              <button
                                type="button"
                                className="code-action-btn bordered"
                                disabled={gitBusy}
                                style={{ whiteSpace: "nowrap", flexShrink: 0 }}
                                aria-label={`Apply ${s.reference} keeping stash`}
                                title={`Apply ${s.reference} (keep stash)`}
                                onClick={() => void handleApplyOrPopStash(s.reference, false)}
                              >
                                Apply
                              </button>
                              <button
                                type="button"
                                className="code-action-btn bordered gold"
                                disabled={gitBusy}
                                style={{ whiteSpace: "nowrap", flexShrink: 0 }}
                                aria-label={`Pop ${s.reference} and remove from stash list`}
                                title={`Pop ${s.reference} (apply & remove)`}
                                onClick={() => void handleApplyOrPopStash(s.reference, true)}
                              >
                                Pop
                              </button>
                              <button
                                ref={(el) => {
                                  stashDropBtnRefs.current[cacheKey] = el;
                                }}
                                type="button"
                                className={`icon-btn ${isDropConfirm ? "active" : ""}`}
                                disabled={gitBusy}
                                aria-expanded={isDropConfirm}
                                aria-controls={isDropConfirm ? dropConfirmId : undefined}
                                aria-label={`Drop ${s.reference}`}
                                title={`Drop ${s.reference}`}
                                style={{
                                  width: "calc(18px * var(--ui-zoom, 1))",
                                  height: "calc(18px * var(--ui-zoom, 1))",
                                  flexShrink: 0,
                                }}
                                onClick={() =>
                                  setPendingDropStash((cur) => (cur === cacheKey ? null : cacheKey))
                                }
                              >
                                <Trash2 size={10} aria-hidden="true" />
                              </button>
                            </div>
                          </div>
                        </div>

                        {isDropConfirm && (
                          <div
                            id={dropConfirmId}
                            role="alert"
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.preventDefault();
                                e.stopPropagation();
                                e.nativeEvent.stopPropagation();
                                setPendingDropStash(null);
                                restoreSidebarFocusSafe(
                                  () => stashDropBtnRefs.current[cacheKey],
                                  () => stashHeaderBtnRef.current ?? createBranchBtnRef.current
                                );
                              }
                            }}
                            style={{
                              borderTop: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                              padding: "6px 7px",
                              background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                              display: "flex",
                              flexDirection: "column",
                              gap: 5,
                              fontSize: "var(--fs-xs)",
                            }}
                          >
                            <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                              Permanently drop <strong>{s.reference}</strong> ({s.shortHash})?
                            </span>
                            <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                              <button
                                type="button"
                                className="pill-btn"
                                autoFocus
                                disabled={gitBusy}
                                onClick={() => {
                                  setPendingDropStash(null);
                                  restoreSidebarFocusSafe(
                                    () => stashDropBtnRefs.current[cacheKey],
                                    () => stashHeaderBtnRef.current ?? createBranchBtnRef.current
                                  );
                                }}
                              >
                                Cancel
                              </button>
                              <button
                                type="button"
                                className="pill-btn danger"
                                disabled={gitBusy}
                                onClick={() => void handleDropStash(s.reference, cacheKey)}
                              >
                                {gitBusy ? "Dropping…" : "Drop Stash"}
                              </button>
                            </div>
                          </div>
                        )}

                        {isOpen && (
                          <div
                            id={stashDiffId}
                            style={{
                              borderTop: "1px solid var(--border-hairline)",
                              padding: 6,
                              background: "var(--bg-surface)",
                              display: "flex",
                              flexDirection: "column",
                              gap: 4,
                            }}
                          >
                            {loadingStashKey === cacheKey ? (
                              <div role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                Loading stash patch…
                              </div>
                            ) : (
                              <>
                                <pre
                                  className="mono selectable"
                                  tabIndex={0}
                                  role="region"
                                  aria-label={`Git stash patch for ${s.reference}`}
                                  style={{
                                    margin: 0,
                                    padding: "4px 6px",
                                    borderRadius: 3,
                                    background: "var(--bg-canvas)",
                                    border: "1px solid var(--border-hairline)",
                                    maxHeight: "calc(160px * var(--ui-zoom, 1))",
                                    overflow: "auto",
                                    fontSize: "var(--fs-2xs)",
                                    color: "var(--ink-secondary)",
                                    whiteSpace: "pre-wrap",
                                    overflowWrap: "anywhere",
                                  }}
                                >
                                  {diffText ?? ""}
                                </pre>
                                <div style={{ display: "flex", justifyContent: "flex-end" }}>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    style={{ whiteSpace: "nowrap", flexShrink: 0 }}
                                    aria-label={`Copy patch for ${s.reference}`}
                                    onClick={() => {
                                      void copyTextToClipboard(diffText ?? "").then((ok) => {
                                        if (mountedRef.current) {
                                          pushToast(
                                            ok ? "info" : "error",
                                            ok ? `Copied patch for ${s.reference}` : `Failed copying patch for ${s.reference}`
                                          );
                                          if (ok) announce(`Copied patch for ${s.reference}`, "verbose");
                                        }
                                      });
                                    }}
                                  >
                                    <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                    <span>Copy Patch</span>
                                  </button>
                                </div>
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </div>
        )}

        {/* Recent Commit History Log */}
        {gitSummary.isRepo && (
          <div>
            <button
              type="button"
              className="search-hit-row"
              onClick={() => setShowHistory((v) => !v)}
              aria-expanded={showHistory}
              aria-controls={showHistory ? "git-commits-list" : undefined}
              style={{
                width: "100%",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                padding: "4px 6px",
                borderRadius: 4,
                marginBottom: 4,
              }}
            >
              <span className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                {showHistory ? <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} /> : <ChevronRight size={10} aria-hidden="true" style={{ flexShrink: 0 }} />}
                <span>Recent Commits ({commits.length})</span>
              </span>
            </button>
            {showHistory && (
              <div id="git-commits-list" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                {commits.length === 0 ? (
                  <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>No commits yet.</div>
                ) : (
                  commits.map((c) => {
                    const isOpen = expandedCommitHash === c.hash;
                    const diffText = commitDiffCache[c.hash];
                    return (
                      <div
                        key={c.hash}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setGitCtx({
                            x: e.clientX,
                            y: e.clientY,
                            items: [
                              {
                                id: "toggle-diff",
                                label: isOpen ? "Collapse Commit Patch" : "Inspect Commit Patch",
                                icon: <FileDiff size={12} />,
                                onSelect: () => void handleToggleCommitDiff(c.hash),
                              },
                              {
                                id: "audit-commit",
                                label: `Audit Commit ${c.shortHash} with Agent`,
                                icon: <Bot size={12} />,
                                onSelect: () => {
                                  setRightOpen(true);
                                  seedComposerDraft(
                                    `Audit git commit ${c.shortHash} ("${c.subject}") via git_show for security regressions or logic bugs.`
                                  );
                                  pushToast("info", `Staged commit ${c.shortHash} audit prompt in Agent Dock`);
                                },
                              },
                              { id: "div-1", divider: true },
                              {
                                id: "copy-sha",
                                label: `Copy Commit SHA (${c.shortHash})`,
                                icon: <Copy size={12} />,
                                onSelect: () => {
                                  void copyTextToClipboard(c.hash);
                                  pushToast("info", `Copied ${c.shortHash}`);
                                },
                              },
                              {
                                id: "copy-subj",
                                label: "Copy Commit Subject",
                                icon: <Copy size={12} />,
                                onSelect: () => {
                                  void copyTextToClipboard(`${c.shortHash} ${c.subject}`);
                                  pushToast("info", "Copied commit subject");
                                },
                              },
                            ],
                          });
                        }}
                        style={{
                          borderRadius: 4,
                          background: "var(--bg-canvas)",
                          border: "1px solid var(--border-hairline)",
                          overflow: "hidden",
                        }}
                      >
                        <div
                          className="tree-row"
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 4,
                            padding: "4px 6px",
                          }}
                        >
                          <button
                            type="button"
                            className="search-hit-row"
                            onClick={() => void handleToggleCommitDiff(c.hash)}
                            aria-expanded={isOpen}
                            aria-controls={isOpen ? `git-commit-diff-${c.shortHash}` : undefined}
                            title={`${c.shortHash} — ${c.subject} (${c.author}, ${c.relativeTime})`}
                            style={{
                              flex: 1,
                              minWidth: 0,
                              padding: "2px 4px",
                              borderRadius: 3,
                              textAlign: "left",
                              display: "flex",
                              flexDirection: "column",
                              gap: 1,
                            }}
                          >
                            <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--accent-gold)", flexShrink: 0 }}>
                                {c.shortHash}
                              </span>
                              <span
                                style={{
                                  fontSize: "var(--fs-xs)",
                                  color: "var(--ink-primary)",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {c.subject}
                              </span>
                            </div>
                            <span
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--ink-muted)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {c.author} · {c.relativeTime}
                            </span>
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
                            aria-label={`Copy commit hash ${c.shortHash}`}
                            title={`Copy full hash (${c.shortHash})`}
                            onClick={() => {
                              void copyTextToClipboard(c.hash).then((ok) => {
                                if (mountedRef.current) {
                                  pushToast(
                                    ok ? "info" : "error",
                                    ok ? `Copied commit hash ${c.shortHash}` : "Clipboard write failed"
                                  );
                                  if (ok) announce(`Copied commit hash ${c.shortHash}`, "verbose");
                                }
                              });
                            }}
                          >
                            <Copy size={10} aria-hidden="true" />
                          </button>
                        </div>
                        {isOpen && (
                          <div
                            id={`git-commit-diff-${c.shortHash}`}
                            style={{
                              borderTop: "1px solid var(--border-hairline)",
                              padding: 6,
                              background: "var(--bg-surface)",
                              display: "flex",
                              flexDirection: "column",
                              gap: 4,
                            }}
                          >
                            {loadingCommitHash === c.hash ? (
                              <div role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                Loading commit patch…
                              </div>
                            ) : (
                              <>
                                <pre
                                  className="mono selectable"
                                  tabIndex={0}
                                  role="region"
                                  aria-label={`Git commit patch for ${c.shortHash}`}
                                  style={{
                                    margin: 0,
                                    maxHeight: "calc(160px * var(--ui-zoom, 1))",
                                    overflow: "auto",
                                    fontSize: "var(--fs-2xs)",
                                    color: "var(--ink-secondary)",
                                    whiteSpace: "pre-wrap",
                                    overflowWrap: "anywhere",
                                  }}
                                >
                                  {diffText ?? ""}
                                </pre>
                                <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    onClick={() => {
                                      openDiffTab(
                                        `Commit ${c.shortHash}: ${c.subject.slice(0, 24)}`,
                                        `git-commit:${c.shortHash}`,
                                        "",
                                        diffText ?? ""
                                      );
                                    }}
                                  >
                                    Open Patch
                                  </button>
                                  <button
                                    type="button"
                                    className="code-action-btn"
                                    aria-label={`Copy patch for commit ${c.shortHash}`}
                                    onClick={() => {
                                      void copyTextToClipboard(diffText ?? "").then((ok) => {
                                        if (mountedRef.current) {
                                          pushToast(
                                            ok ? "info" : "error",
                                            ok ? `Copied patch for ${c.shortHash}` : "Clipboard write failed"
                                          );
                                          if (ok) announce(`Copied patch for ${c.shortHash}`, "verbose");
                                        }
                                      });
                                    }}
                                  >
                                    <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                                    <span>Copy Patch</span>
                                  </button>
                                </div>
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </div>
        )}

        {/* Isolated Git Worktrees */}
        {gitSummary.isRepo && (
          <div>
            <div className="eyebrow" style={{ marginBottom: 4 }}>
              Git Worktrees ({worktrees.length})
            </div>
            <div style={{ display: "flex", gap: 4, marginBottom: 5 }}>
              <input
                ref={worktreeInputRef}
                type="text"
                className="field-input"
                style={{ minWidth: 0, flex: 1 }}
                aria-label="New isolated worktree branch name"
                placeholder="feat/isolated-poc"
                value={newBranch}
                disabled={gitBusy}
                onChange={(e) => setNewBranch(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e) && newBranch.trim() && !gitBusy) {
                    e.preventDefault();
                    void handleCreateWorktree();
                  } else if (e.key === "Escape" && newBranch) {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setNewBranch("");
                  }
                }}
              />
              <button
                type="button"
                className="pill-btn"
                aria-label="Create isolated Git worktree"
                disabled={gitBusy || !newBranch.trim()}
                onClick={() => void handleCreateWorktree()}
              >
                <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              </button>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
              {worktrees.map((wt, wtIdx) => {
                const wtConfirmId = `git-wt-remove-confirm-${wtIdx}`;
                const isActiveWorktree = Boolean(
                  (workspaceRoot && pathsEqualCrossPlatform(wt.path, workspaceRoot)) ||
                    (canonicalWorkspaceRoot && pathsEqualCrossPlatform(wt.path, canonicalWorkspaceRoot))
                );
                return (
                <React.Fragment key={wt.path}>
                  <div
                    className="mono tree-row"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 4,
                      padding: "4px 6px",
                      borderRadius: 4,
                      border: "1px solid var(--border-hairline)",
                      fontSize: "var(--fs-xs)",
                    }}
                  >
                    <button
                      type="button"
                      className="search-hit-row"
                      aria-current={isActiveWorktree ? "true" : undefined}
                      onClick={() => openWorkspace(wt.path)}
                      title={`Switch workspace to ${wt.path}`}
                      style={{
                        flex: 1,
                        minWidth: 0,
                        padding: "1px 3px",
                        borderRadius: 3,
                        textAlign: "left",
                        border: "none",
                        color: isActiveWorktree ? "var(--accent-gold)" : "var(--ink-secondary)",
                        font: "inherit",
                        cursor: "pointer",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {wt.branch} {wt.isMain ? "(main)" : ""}
                    </button>
                    {!wt.isMain && !isActiveWorktree && (
                      <button
                        ref={(el) => {
                          worktreeTrashRefs.current[wt.path] = el;
                        }}
                        type="button"
                        className={`icon-btn ${pendingRemoveWorktree?.path === wt.path ? "active" : ""}`}
                        aria-expanded={pendingRemoveWorktree?.path === wt.path}
                        aria-controls={pendingRemoveWorktree?.path === wt.path ? wtConfirmId : undefined}
                        style={{ width: "calc(16px * var(--ui-zoom, 1))", height: "calc(16px * var(--ui-zoom, 1))" }}
                        aria-label={`Remove worktree ${wt.branch}`}
                        onClick={() =>
                          setPendingRemoveWorktree((cur) => (cur?.path === wt.path ? null : wt))
                        }
                      >
                        <Trash2 size={10} aria-hidden="true" />
                      </button>
                    )}
                  </div>
                  {pendingRemoveWorktree?.path === wt.path && (
                    <div
                      id={wtConfirmId}
                      role="alert"
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          e.nativeEvent.stopPropagation();
                          setPendingRemoveWorktree(null);
                          restoreSidebarFocusSafe(
                            () => worktreeTrashRefs.current[wt.path],
                            () => createBranchBtnRef.current
                          );
                        }
                      }}
                      style={{
                        margin: "2px 0 4px",
                        padding: "6px 7px",
                        borderRadius: 4,
                        background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                        border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 5,
                        fontSize: "var(--fs-xs)",
                      }}
                    >
                      <span style={{ color: "var(--ink-primary)", wordBreak: "break-word" }}>
                        Remove worktree <strong>{wt.branch}</strong>?
                      </span>
                      <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="pill-btn"
                          autoFocus
                          disabled={gitBusy}
                          onClick={() => {
                            setPendingRemoveWorktree(null);
                            restoreSidebarFocusSafe(
                              () => worktreeTrashRefs.current[wt.path],
                              () => createBranchBtnRef.current
                            );
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="pill-btn danger"
                          disabled={gitBusy}
                          onClick={async () => {
                            if (gitBusyRef.current || gitBusy) return;
                            const startRoot = workspaceRoot;
                            if (!startRoot) return;
                            const neighborWt =
                              worktrees.find((item, idx) => idx > wtIdx && !item.isMain) ??
                              worktrees.slice(0, wtIdx).reverse().find((item) => !item.isMain) ??
                              null;
                            gitBusyRef.current = true;
                            setGitBusy(true);
                            setPendingRemoveWorktree(null);
                            let removed = false;
                            try {
                              await ipc.removeGitWorktree(startRoot, wt.path);
                              if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                              removed = true;
                              await refresh(startRoot);
                              pushToast("info", `Removed worktree ${wt.branch}`);
                              announce(`Removed worktree ${wt.branch}`);
                            } catch (err) {
                              if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                                pushToast("error", String(err));
                              }
                            } finally {
                              gitBusyRef.current = false;
                              if (mountedRef.current) {
                                setGitBusy(false);
                                restoreSidebarFocusSafe(
                                  () =>
                                    removed
                                      ? neighborWt
                                        ? worktreeTrashRefs.current[neighborWt.path]
                                        : null
                                      : worktreeTrashRefs.current[wt.path],
                                  () => createBranchBtnRef.current,
                                  { onlyIfDropped: true, guardRef: mountedRef }
                                );
                              }
                            }
                          }}
                        >
                          {gitBusy ? "Removing…" : "Remove"}
                        </button>
                      </div>
                    </div>
                  )}
                </React.Fragment>
                );
              })}
            </div>
          </div>
        )}

        {/* Agent File Edit Checkpoints Timeline & Selective Batch Rollback */}
        <div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              marginBottom: 5,
              flexWrap: "wrap",
            }}
          >
            <span className="eyebrow" style={{ margin: 0 }}>
              Agent Checkpoints ({activeCheckpointsCount}/{checkpoints.length})
            </span>
            {checkpoints.length > 0 && (
              <div
                role="group"
                aria-label="Filter checkpoints by status"
                style={{ display: "inline-flex", alignItems: "center", gap: 3 }}
              >
                {(["all", "active", "reverted"] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    className={`code-action-btn ${checkpointStatusFilter === mode ? "gold" : "bordered"}`}
                    aria-pressed={checkpointStatusFilter === mode}
                    onClick={() => setCheckpointStatusFilter(mode)}
                  >
                    {mode === "all" ? "All" : mode === "active" ? "Active" : "Reverted"}
                  </button>
                ))}
              </div>
            )}
          </div>
          {checkpoints.length === 0 ? (
            <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
              Automatic pre-edit snapshots appear here whenever the agent writes or patches a file.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
              <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                <input
                  ref={checkpointFilterInputRef}
                  type="text"
                  className="field-input mono"
                  aria-label="Filter agent checkpoints by file or tool"
                  placeholder="Filter file or tool…"
                  value={checkpointFilter}
                  onChange={(e) => setCheckpointFilter(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Escape" && checkpointFilter) {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setCheckpointFilter("");
                    }
                  }}
                  style={{
                    fontSize: "var(--fs-xs)",
                    paddingRight: checkpointFilter ? "calc(22px * var(--ui-zoom, 1))" : 7,
                  }}
                />
                {checkpointFilter && (
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Clear checkpoint filter"
                    title="Clear filter"
                    onClick={() => {
                      setCheckpointFilter("");
                      restoreSidebarFocusSafe(() => checkpointFilterInputRef.current);
                    }}
                    style={{
                      position: "absolute",
                      right: 2,
                      width: "calc(16px * var(--ui-zoom, 1))",
                      height: "calc(16px * var(--ui-zoom, 1))",
                    }}
                  >
                    <X size={10} aria-hidden="true" />
                  </button>
                )}
              </div>

              {activeCheckpointsCount > 0 && (() => {
                const visibleSlice = filteredCheckpoints.slice(0, 20);
                const visibleActiveIds = visibleSlice
                  .filter((e) => !e.checkpoint.reverted)
                  .map((e) => e.checkpoint.id);
                const hasSelection = selectedCheckpointIds.length > 0;
                return (
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="code-action-btn bordered"
                      disabled={
                        anyAgentRunning ||
                        revertingBatch ||
                        revertingCheckpointId !== null ||
                        (!hasSelection && visibleActiveIds.length === 0)
                      }
                      onClick={() => {
                        if (hasSelection) {
                          setSelectedCheckpointIds([]);
                          if (visibleActiveIds.length === 0) {
                            restoreSidebarFocusSafe(
                              () => checkpointFilterInputRef.current,
                              () => createBranchBtnRef.current,
                              { guardRef: mountedRef }
                            );
                          }
                        } else {
                          setSelectedCheckpointIds(visibleActiveIds);
                        }
                      }}
                    >
                      {hasSelection ? "Clear Selection" : "Select Active"}
                    </button>
                    {selectedCheckpointSummary.count > 0 && (
                      <button
                        ref={batchRevertBtnRef}
                        type="button"
                        className={`pill-btn ${pendingBatchRevert ? "gold" : "gold-outline"}`}
                        aria-expanded={pendingBatchRevert}
                        aria-controls={pendingBatchRevert ? "batch-revert-confirm" : undefined}
                        disabled={anyAgentRunning || revertingBatch || revertingCheckpointId !== null}
                        onClick={() => setPendingBatchRevert((v) => !v)}
                        title={`Batch revert ${selectedCheckpointSummary.count} selected checkpoint(s) newest-first`}
                      >
                        <RotateCcw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>
                          {revertingBatch
                            ? "Reverting…"
                            : `Revert Selected (${selectedCheckpointSummary.count})`}
                        </span>
                      </button>
                    )}
                  </div>
                );
              })()}

              {pendingBatchRevert && selectedCheckpointSummary.count > 0 && (
                <div
                  id="batch-revert-confirm"
                  role="alert"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setPendingBatchRevert(false);
                      restoreSidebarFocusSafe(
                        () => batchRevertBtnRef.current,
                        () => checkpointFilterInputRef.current ?? createBranchBtnRef.current
                      );
                    }
                  }}
                  style={{
                    padding: "6px 7px",
                    borderRadius: 4,
                    background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                    border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 5,
                    fontSize: "var(--fs-xs)",
                  }}
                >
                  <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                    Revert <strong>{selectedCheckpointSummary.count}</strong> checkpoint
                    {selectedCheckpointSummary.count === 1 ? "" : "s"} across{" "}
                    <strong>{selectedCheckpointSummary.uniqueFiles}</strong> file
                    {selectedCheckpointSummary.uniqueFiles === 1 ? "" : "s"} (+
                    {selectedCheckpointSummary.totalAdded} / −{selectedCheckpointSummary.totalRemoved} lines
                    {selectedCheckpointSummary.newFileDeletes > 0
                      ? `; ${selectedCheckpointSummary.newFileDeletes} new file${selectedCheckpointSummary.newFileDeletes === 1 ? "" : "s"} will be deleted`
                      : ""}
                    )? Applied newest-first.
                  </span>
                  <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="pill-btn"
                      autoFocus
                      disabled={revertingBatch}
                      onClick={() => {
                        setPendingBatchRevert(false);
                        restoreSidebarFocusSafe(
                          () => batchRevertBtnRef.current,
                          () => checkpointFilterInputRef.current ?? createBranchBtnRef.current
                        );
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn danger"
                      disabled={anyAgentRunning || revertingBatch || revertingCheckpointId !== null}
                      onClick={() => void handleBatchRevertCheckpoints()}
                    >
                      {revertingBatch
                        ? "Reverting…"
                        : `Confirm Revert (${selectedCheckpointSummary.count})`}
                    </button>
                  </div>
                </div>
              )}

              {filteredCheckpoints.length === 0 ? (
                <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                  No checkpoints match the active filter.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {filteredCheckpoints.slice(0, 20).map((item) => {
                    const chk = item.checkpoint;
                    const name = item.fileName;
                    const isConfirming = pendingRevertCheckpointId === chk.id;
                    const isReverting = revertingCheckpointId === chk.id;
                    const isSelected = selectedCheckpointIds.includes(chk.id);
                    return (
                      <div
                        key={chk.id}
                        style={{
                          padding: "6px 7px",
                          borderRadius: 4,
                          background: isSelected
                            ? "color-mix(in srgb, var(--accent-gold) 10%, var(--bg-canvas))"
                            : "var(--bg-canvas)",
                          border: `1px solid ${isSelected ? "var(--accent-gold-edge)" : "var(--border-hairline)"}`,
                          display: "flex",
                          flexDirection: "column",
                          gap: 4,
                        }}
                      >
                        <div className="mono" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 4, fontSize: "var(--fs-xs)" }}>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 5, minWidth: 0, flex: "1 1 min(calc(110px * var(--ui-zoom, 1)), 100%)" }}>
                            {!chk.reverted && (
                              <button
                                type="button"
                                role="checkbox"
                                aria-checked={isSelected}
                                className={`ui-checkbox ${isSelected ? "checked" : ""}`}
                                disabled={anyAgentRunning || revertingBatch || revertingCheckpointId !== null}
                                aria-label={`Select checkpoint ${name} (${chk.id}) for batch revert`}
                                onClick={() => {
                                  setSelectedCheckpointIds((prev) =>
                                    isSelected
                                      ? prev.filter((id) => id !== chk.id)
                                      : [...prev.filter((id) => id !== chk.id), chk.id]
                                  );
                                }}
                              >
                                {isSelected && <Check size={10} aria-hidden="true" strokeWidth={2.5} />}
                              </button>
                            )}
                            <span
                              title={item.relativePath}
                              style={{
                                color: chk.reverted ? "var(--ink-muted)" : "var(--ink-primary)",
                                fontWeight: 600,
                                textDecoration: chk.reverted ? "line-through" : "none",
                                minWidth: 0,
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {name}
                            </span>
                            {item.isNewFile && (
                              <span className="ui-mini-badge" style={{ flexShrink: 0 }} title="Checkpoint created a new file">
                                New
                              </span>
                            )}
                          </span>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0, fontSize: "var(--fs-2xs)" }}>
                            <span style={{ color: "var(--sev-ok)", fontWeight: 600 }}>+{item.addedLines}</span>
                            <span style={{ color: "var(--sev-critical)", fontWeight: 600 }}>−{item.removedLines}</span>
                            <span style={{ color: isSelected ? "var(--ink-secondary)" : "var(--ink-muted)" }}>{chk.createdAt}</span>
                          </span>
                        </div>
                        <div style={{ display: "flex", gap: 4, flexWrap: "wrap", alignItems: "center" }}>
                          <button type="button" className="pill-btn" onClick={() => openCheckpointDiff(chk.id)}>
                            Diff
                          </button>
                          {!chk.reverted ? (
                            <button
                              ref={(el) => {
                                checkpointRevertBtnRefs.current[chk.id] = el;
                              }}
                              type="button"
                              className={`pill-btn ${isConfirming ? "gold" : "gold-outline"}`}
                              aria-expanded={isConfirming}
                              aria-controls={isConfirming ? `chk-revert-confirm-${chk.id}` : undefined}
                              disabled={anyAgentRunning || revertingBatch || revertingCheckpointId !== null}
                              title={
                                anyAgentRunning
                                  ? "Wait for active agent turns to finish before reverting checkpoints"
                                  : `Revert ${name} to pre-edit checkpoint`
                              }
                              onClick={() => setPendingRevertCheckpointId((cur) => (cur === chk.id ? null : chk.id))}
                            >
                              {isReverting ? "Reverting…" : "Revert"}
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="pill-btn"
                              disabled={anyAgentRunning || revertingBatch || revertingCheckpointId !== null}
                              title={`Re-apply reverted checkpoint for ${name}`}
                              onClick={() => void reapplyCheckpointById(chk.id)}
                            >
                              Re-apply
                            </button>
                          )}
                          <span
                            className="mono"
                            style={{
                              marginLeft: "auto",
                              fontSize: "var(--fs-2xs)",
                              color: isSelected ? "var(--ink-secondary)" : "var(--ink-muted)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              maxWidth: "52%",
                            }}
                            title={`${chk.toolName} · ${item.relativePath}`}
                          >
                            {chk.toolName}
                          </span>
                        </div>
                        {isConfirming && !chk.reverted && (
                          <div
                            id={`chk-revert-confirm-${chk.id}`}
                            role="alert"
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.preventDefault();
                                e.stopPropagation();
                                e.nativeEvent.stopPropagation();
                                setPendingRevertCheckpointId(null);
                                restoreSidebarFocusSafe(
                                  () => checkpointRevertBtnRefs.current[chk.id],
                                  () => checkpointFilterInputRef.current ?? createBranchBtnRef.current
                                );
                              }
                            }}
                            style={{
                              marginTop: 2,
                              padding: "6px 7px",
                              borderRadius: 4,
                              background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                              border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                              display: "flex",
                              flexDirection: "column",
                              gap: 5,
                              fontSize: "var(--fs-xs)",
                            }}
                          >
                            <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                              Revert <strong>{name}</strong> to pre-edit checkpoint ({chk.id})?
                            </span>
                            <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                              <button
                                type="button"
                                className="pill-btn"
                                autoFocus
                                disabled={isReverting}
                                onClick={() => {
                                  setPendingRevertCheckpointId(null);
                                  restoreSidebarFocusSafe(
                                    () => checkpointRevertBtnRefs.current[chk.id],
                                    () => checkpointFilterInputRef.current ?? createBranchBtnRef.current
                                  );
                                }}
                              >
                                Cancel
                              </button>
                              <button
                                type="button"
                                className="pill-btn danger"
                                disabled={anyAgentRunning || revertingBatch || revertingCheckpointId !== null}
                                onClick={async () => {
                                  if (anyAgentRunning || revertingBatch || revertingCheckpointId !== null) return;
                                  setRevertingCheckpointId(chk.id);
                                  setPendingRevertCheckpointId(null);
                                  try {
                                    await revertCheckpointById(chk.id);
                                    const revertedNow = useWorkbenchStore
                                      .getState()
                                      .checkpoints.find((c) => c.id === chk.id)?.reverted;
                                    if (revertedNow) {
                                      announce(`Reverted checkpoint for ${name}`);
                                    }
                                  } finally {
                                    if (mountedRef.current) {
                                      setRevertingCheckpointId(null);
                                      restoreSidebarFocusSafe(
                                        () => checkpointRevertBtnRefs.current[chk.id],
                                        () => checkpointFilterInputRef.current ?? createBranchBtnRef.current,
                                        { onlyIfDropped: true, guardRef: mountedRef }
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
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
      <ContextMenu
        open={Boolean(gitCtx)}
        x={gitCtx?.x ?? 0}
        y={gitCtx?.y ?? 0}
        items={gitCtx?.items ?? []}
        onClose={() => setGitCtx(null)}
        ariaLabel="Git source control actions"
      />
    </>
  );
};

/* ---------------- Engagement, RoE Scope & Findings View ---------------- */
const EngagementView: React.FC = () => {
  const restoreSidebarFocusSafe = useSafeSidebarFocusRestore();
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    engagementName,
    scopeRules,
    findings,
    sastDiagnostics,
    settings,
    updateSettings,
    setEngagementName,
    addScopeRule,
    updateScopeRule,
    toggleScopeRule,
    removeScopeRule,
    createFinding,
    updateFinding,
    deleteFinding,
    openFileAtLine,
    attachContextChip,
    openSpecialTab,
    openProblemsWithSeverity,
    addAuditLog,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      engagementName: s.engagementName,
      scopeRules: s.scopeRules,
      findings: s.findings,
      sastDiagnostics: s.sastDiagnostics,
      settings: s.settings,
      updateSettings: s.updateSettings,
      setEngagementName: s.setEngagementName,
      addScopeRule: s.addScopeRule,
      updateScopeRule: s.updateScopeRule,
      toggleScopeRule: s.toggleScopeRule,
      removeScopeRule: s.removeScopeRule,
      createFinding: s.createFinding,
      updateFinding: s.updateFinding,
      deleteFinding: s.deleteFinding,
      openFileAtLine: s.openFileAtLine,
      attachContextChip: s.attachContextChip,
      openSpecialTab: s.openSpecialTab,
      openProblemsWithSeverity: s.openProblemsWithSeverity,
      addAuditLog: s.addAuditLog,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const [findingCtx, setFindingCtx] = useState<{ x: number; y: number; finding: FindingItem } | null>(null);
  const [scopeCtx, setScopeCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [pendingDeleteFinding, setPendingDeleteFinding] = useState<FindingItem | null>(null);
  const [pendingDeleteScopeRuleId, setPendingDeleteScopeRuleId] = useState<string | null>(null);
  const [exportingReport, setExportingReport] = useState(false);
  const engagementMountedRef = useRef(true);
  const exportingReportRef = useRef(false);
  const exportMdBtnRef = useRef<HTMLButtonElement>(null);
  const exportHtmlBtnRef = useRef<HTMLButtonElement>(null);
  const exportSarifBtnRef = useRef<HTMLButtonElement>(null);
  const scopePatternInputRef = useRef<HTMLInputElement>(null);
  const scopeTrashRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const findingCardRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const newFindingBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    engagementMountedRef.current = true;
    return () => {
      engagementMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setPendingDeleteFinding(null);
    setPendingDeleteScopeRuleId(null);
    setFindingCtx(null);
  }, [workspaceRoot]);

  useEffect(() => {
    if (pendingDeleteScopeRuleId && !scopeRules.some((r) => r.id === pendingDeleteScopeRuleId)) {
      setPendingDeleteScopeRuleId(null);
    }
  }, [scopeRules, pendingDeleteScopeRuleId]);

  useEffect(() => {
    if (pendingDeleteFinding && !findings.some((f) => f.id === pendingDeleteFinding.id)) {
      setPendingDeleteFinding(null);
    }
  }, [findings, pendingDeleteFinding]);

  const handleExportReport = async (format: "markdown" | "html" | "sarif" | "json") => {
    const startRoot = workspaceRoot;
    if (!startRoot) {
      pushToast("info", "Open a workspace folder first to export reports.");
      return;
    }
    if (exportingReportRef.current) return;
    exportingReportRef.current = true;
    setExportingReport(true);
    try {
      const ext = format === "html" ? "html" : format === "sarif" ? "sarif" : format === "json" ? "json" : "md";
      const path = await ipc.pickSaveReportPath(`abliterated-report.${ext}`);
      if (!path) return;
      if (!engagementMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const latest = useWorkbenchStore.getState();
      await ipc.exportReport({
        engagementName: latest.engagementName,
        workspaceRoot: startRoot,
        format,
        outputPath: path,
        scopeRules: latest.scopeRules,
        findings: latest.findings.map((f) => ({
          id: f.id,
          title: f.title,
          severity: f.severity,
          cvss: f.cvss,
          cvssVector: f.cvssVector ?? null,
          status: f.status,
          cwe: f.cwe ?? null,
          verificationStatus: f.verificationStatus ?? null,
          pocCommand: f.pocCommand ?? null,
          evidenceHttpIds: Array.isArray(f.evidenceHttpIds) ? f.evidenceHttpIds : [],
          snippet: f.poc ? f.poc.slice(0, 1200) : null,
          target: f.target ?? null,
          filePath: f.filePath ?? null,
          lineNumber: f.lineNumber ?? null,
          description: f.description,
          sourceSinkTrace: f.sourceSinkTrace,
          poc: f.poc,
          remediation: f.remediation,
        })),
      });
      if (!engagementMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("success", `Exported ${format.toUpperCase()} report to ${pathBasename(path)}`);
    } catch (e) {
      if (engagementMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `Report export failed: ${String(e)}`);
      }
    } finally {
      exportingReportRef.current = false;
      if (engagementMountedRef.current) {
        setExportingReport(false);
        restoreSidebarFocusSafe(
          () =>
            format === "markdown"
              ? exportMdBtnRef.current
              : format === "html"
                ? exportHtmlBtnRef.current
                : exportSarifBtnRef.current,
          () => newFindingBtnRef.current,
          { onlyIfDropped: true, guardRef: engagementMountedRef }
        );
      }
    }
  };

  const [newPattern, setNewPattern] = useState("");
  const [newMode, setNewMode] = useState<"allow" | "deny">("allow");
  const [newNote, setNewNote] = useState("");
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editRulePattern, setEditRulePattern] = useState("");
  const [editRuleMode, setEditRuleMode] = useState<"allow" | "deny">("allow");
  const [editRuleNote, setEditRuleNote] = useState("");
  const [bulkScopeOpen, setBulkScopeOpen] = useState(false);
  const [bulkScopeText, setBulkScopeText] = useState("");
  const [testTarget, setTestTarget] = useState("");
  const [testResult, setTestResult] = useState<{ allowed: boolean; reason: string } | null>(null);

  useEffect(() => {
    setTestResult(null);
    setScopeCtx(null);
    setFindingCtx(null);
  }, [workspaceRoot, scopeRules]);

  useEffect(() => {
    setTestTarget("");
  }, [workspaceRoot]);

  const runScopeTest = async () => {
    const startRoot = workspaceRoot;
    const target = testTarget.trim();
    if (!target) return;
    try {
      const res = await ipc.evaluateScopeTarget(
        target,
        scopeRules,
        useWorkbenchStore.getState().settings.mandatoryScopeAttestation
      );
      if (!engagementMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      setTestResult({ allowed: res.allowed, reason: res.reason });
      addAuditLog({
        kind: "scope",
        verdict: res.allowed ? "allowed" : "blocked",
        summary: `Scope check: ${target}`,
        detail: res.reason,
      });
    } catch (e) {
      if (!engagementMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      pushToast("error", `Scope check failed: ${String(e)}`);
    }
  };

  return (
    <>
      <div className="sidebar-header">
        <span className="eyebrow" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          Scope &amp; Findings
        </span>
        <button
          type="button"
          className="icon-btn"
          aria-label="Configure Scope Rules and Security in Settings"
          title="Configure Scope Rules & Security in Settings"
          onClick={() => useWorkbenchStore.getState().openSettingsAtSection("safety")}
        >
          <SlidersHorizontal size={12} aria-hidden="true" />
        </button>
      </div>

      <div className="sidebar-scroll" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div
          style={{
            padding: 8,
            borderRadius: 4,
            background: "var(--bg-canvas)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
            <span className="eyebrow">Active Engagement</span>
            <input
              type="text"
              className="field-input"
              aria-label="Active engagement name"
              value={engagementName}
              onChange={(e) => setEngagementName(e.target.value)}
              style={{ fontWeight: 600, fontFamily: "var(--font-ui)" }}
            />
          </label>
          <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
            <button
              ref={exportMdBtnRef}
              type="button"
              className="pill-btn"
              disabled={exportingReport || !workspaceRoot}
              aria-label="Export engagement report as Markdown"
              title={workspaceRoot ? "Export engagement report as Markdown" : "Open a workspace folder first"}
              onClick={() => void handleExportReport("markdown")}
            >
              <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>MD</span>
            </button>
            <button
              ref={exportHtmlBtnRef}
              type="button"
              className="pill-btn gold-outline"
              disabled={exportingReport || !workspaceRoot}
              aria-label="Export engagement report as HTML"
              title={workspaceRoot ? "Export engagement report as self-contained HTML" : "Open a workspace folder first"}
              onClick={() => void handleExportReport("html")}
            >
              <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>HTML</span>
            </button>
            <button
              ref={exportSarifBtnRef}
              type="button"
              className="pill-btn"
              disabled={exportingReport || !workspaceRoot}
              aria-label="Export engagement report as SARIF 2.1.0"
              onClick={() => void handleExportReport("sarif")}
              title={workspaceRoot ? "Export standard SARIF 2.1.0 JSON" : "Open a workspace folder first"}
            >
              <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>SARIF</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={exportingReport || !workspaceRoot}
              aria-label="Export engagement report as structured JSON"
              onClick={() => void handleExportReport("json")}
              title={workspaceRoot ? "Export structured JSON findings report" : "Open a workspace folder first"}
            >
              <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>JSON</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={exportingReport || !workspaceRoot}
              aria-label="Export CycloneDX 1.5 SBOM JSON"
              onClick={() => dispatchWorkbenchMenuAction("export-sbom")}
              title={workspaceRoot ? "Export workspace CycloneDX 1.5 dependency SBOM" : "Open a workspace folder first"}
            >
              <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>SBOM</span>
            </button>
          </div>
        </div>

        {/* Scope Rules */}
        <div>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, marginBottom: 6, flexWrap: "wrap" }}>
            <div className="eyebrow">Scope Rules</div>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
              <button
                type="button"
                className={`code-action-btn ${bulkScopeOpen ? "gold" : ""}`}
                onClick={() => setBulkScopeOpen((v) => !v)}
                title="Bulk import newline hosts/CIDRs or Burp Suite JSON scope"
              >
                Bulk Import
              </button>
              <ToggleSwitch
                checked={Boolean(settings.mandatoryScopeAttestation)}
                onChange={(mandatoryScopeAttestation) => updateSettings({ mandatoryScopeAttestation })}
                label="Strict"
                accent="gold"
              />
            </div>
          </div>
          {bulkScopeOpen && (
            <div
              style={{
                padding: 7,
                marginBottom: 6,
                borderRadius: 4,
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 5,
              }}
            >
              <textarea
                rows={3}
                className="field-textarea mono"
                placeholder={"Paste one host/CIDR/URL per line (prefix ! or - for Deny) OR Burp JSON scope…"}
                value={bulkScopeText}
                onChange={(e) => setBulkScopeText(e.target.value)}
                style={{ fontSize: "var(--fs-2xs)" }}
              />
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 4 }}>
                <button type="button" className="code-action-btn" onClick={() => setBulkScopeOpen(false)}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="code-action-btn gold"
                  disabled={!bulkScopeText.trim()}
                  onClick={() => {
                    const raw = bulkScopeText.trim();
                    let added = 0;
                    if (raw.startsWith("{")) {
                      try {
                        const parsed = JSON.parse(raw) as {
                          target?: {
                            scope?: {
                              include?: Array<{ host?: string; file?: string; enabled?: boolean }>;
                              exclude?: Array<{ host?: string; file?: string; enabled?: boolean }>;
                            };
                          };
                        };
                        const inc = parsed?.target?.scope?.include ?? [];
                        const exc = parsed?.target?.scope?.exclude ?? [];
                        const normalizeBurpPattern = (item: { host?: string; file?: string; protocol?: string }): string | null => {
                          let h = (item.host ?? "")
                            .trim()
                            .replace(/^\^|\$$/g, "")
                            .replace(/\\\./g, ".")
                            .replace(/^\.\*\./, "*.")
                            .replace(/^\(\?:\.\*\.\)\?/, "*.")
                            .replace(/^\.\*/, "*");
                          let f = (item.file ?? "")
                            .trim()
                            .replace(/^\^|\$$/g, "")
                            .replace(/\\\//g, "/")
                            .replace(/\\\./g, ".")
                            .replace(/\.\*$/, "");
                          if (f && !f.startsWith("/")) f = `/${f}`;
                          if (h && f && f !== "/") {
                            const proto = item.protocol === "http" ? "http" : "https";
                            return `${proto}://${h}${f}`;
                          }
                          if (h) return h;
                          if (f && f !== "/") return f;
                          return null;
                        };
                        for (const item of inc) {
                          if (item.enabled === false) continue;
                          const pat = normalizeBurpPattern(item);
                          if (pat) {
                            addScopeRule(pat, "allow", "Burp import");
                            added += 1;
                          }
                        }
                        for (const item of exc) {
                          if (item.enabled === false) continue;
                          const pat = normalizeBurpPattern(item);
                          if (pat) {
                            addScopeRule(pat, "deny", "Burp exclude");
                            added += 1;
                          }
                        }
                      } catch {
                        pushToast("error", "Invalid JSON scope payload");
                        return;
                      }
                    } else {
                      for (const line of raw.split(/\r?\n/)) {
                        const t = line.trim();
                        if (!t || t.startsWith("#")) continue;
                        if (t.startsWith("!") || (t.startsWith("-") && !t.startsWith("--"))) {
                          const pat = t.replace(/^[!-]\s*/, "").trim();
                          if (pat) {
                            addScopeRule(pat, "deny");
                            added += 1;
                          }
                        } else {
                          addScopeRule(t, "allow");
                          added += 1;
                        }
                      }
                    }
                    setBulkScopeText("");
                    setBulkScopeOpen(false);
                    pushToast("success", `Imported ${added} scope rule${added === 1 ? "" : "s"}`);
                  }}
                >
                  Import Rules
                </button>
              </div>
            </div>
          )}
          <div style={{ display: "flex", flexDirection: "column", gap: 4, marginBottom: 6 }}>
          <div style={{ display: "flex", gap: 4, flexWrap: "wrap", alignItems: "center" }}>
            <div style={{ flexShrink: 0, maxWidth: "100%" }}>
              <Dropdown
                compact
                width="min(calc(82px * var(--ui-zoom, 1)), 100%)"
                value={newMode}
                onChange={setNewMode}
                options={[
                  { value: "allow", label: "Allow" },
                  { value: "deny", label: "Deny" },
                ]}
                ariaLabel="Scope rule mode"
              />
            </div>
            <input
              ref={scopePatternInputRef}
              type="text"
              className="field-input"
              style={{ flex: "1 1 min(calc(110px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}
              aria-label="New scope rule pattern"
              placeholder="*.target.local or /logout"
              value={newPattern}
              onChange={(e) => setNewPattern(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !isImeComposing(e) && newPattern.trim()) {
                  const pat = newPattern.trim();
                  addScopeRule(pat, newMode, newNote.trim() || undefined);
                  setNewPattern("");
                  setNewNote("");
                  announce(`Added ${newMode.toUpperCase()} scope rule ${pat}`, "verbose");
                  restoreSidebarFocusSafe(() => scopePatternInputRef.current);
                }
              }}
            />
            <button
              type="button"
              className="pill-btn gold"
              style={{ flexShrink: 0 }}
              disabled={!newPattern.trim()}
              aria-label="Add scope rule"
              onClick={() => {
                const pat = newPattern.trim();
                if (pat) {
                  addScopeRule(pat, newMode, newNote.trim() || undefined);
                  setNewPattern("");
                  setNewNote("");
                  announce(`Added ${newMode.toUpperCase()} scope rule ${pat}`, "verbose");
                  restoreSidebarFocusSafe(() => scopePatternInputRef.current);
                }
              }}
            >
              <Plus size={11} aria-hidden="true" />
            </button>
          </div>
          <input
            type="text"
            className="field-input"
            aria-label="Optional scope rule note"
            placeholder="Optional note (e.g. staging API, exclude prod logout)…"
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            style={{ fontSize: "var(--fs-2xs)" }}
          />
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {scopeRules.map((rule, ruleIdx) => (
              <div
                key={rule.id}
                className="mono"
                onContextMenu={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setScopeCtx({
                    x: e.clientX,
                    y: e.clientY,
                    items: [
                      {
                        id: "toggle",
                        label: rule.enabled ? "Disable Scope Rule" : "Enable Scope Rule",
                        icon: <Check size={12} />,
                        onSelect: () => toggleScopeRule(rule.id),
                      },
                      {
                        id: "copy",
                        label: `Copy Pattern (${rule.pattern})`,
                        icon: <Copy size={12} />,
                        onSelect: () => {
                          void copyTextToClipboard(rule.pattern);
                          pushToast("info", `Copied ${rule.pattern}`);
                        },
                      },
                      { id: "div-1", divider: true },
                      {
                        id: "delete",
                        label: "Delete Scope Rule",
                        icon: <Trash2 size={12} />,
                        danger: true,
                        onSelect: () => setPendingDeleteScopeRuleId(rule.id),
                      },
                    ],
                  });
                }}
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                  padding: "5px 7px",
                  borderRadius: 4,
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--border-hairline)",
                  fontSize: "var(--fs-sm)",
                }}
              >
                {editingRuleId === rule.id ? (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      const pat = editRulePattern.trim();
                      if (!pat) return;
                      updateScopeRule(rule.id, {
                        pattern: pat,
                        mode: editRuleMode,
                        note: editRuleNote.trim() || undefined,
                      });
                      setEditingRuleId(null);
                    }}
                    style={{ display: "flex", flexDirection: "column", gap: 4 }}
                  >
                    <div style={{ display: "flex", gap: 4 }}>
                      <button
                        type="button"
                        className={`code-action-btn ${editRuleMode === "deny" ? "danger" : "gold"}`}
                        onClick={() => setEditRuleMode((m) => (m === "allow" ? "deny" : "allow"))}
                      >
                        {editRuleMode === "deny" ? "Deny" : "Allow"}
                      </button>
                      <input
                        type="text"
                        className="field-input mono"
                        autoFocus
                        value={editRulePattern}
                        onChange={(e) => setEditRulePattern(e.target.value)}
                        style={{ flex: 1, minWidth: 0, fontSize: "var(--fs-2xs)" }}
                      />
                    </div>
                    <input
                      type="text"
                      className="field-input"
                      placeholder="Optional note…"
                      value={editRuleNote}
                      onChange={(e) => setEditRuleNote(e.target.value)}
                      style={{ fontSize: "var(--fs-2xs)" }}
                    />
                    <div style={{ display: "flex", justifyContent: "flex-end", gap: 4 }}>
                      <button type="button" className="code-action-btn" onClick={() => setEditingRuleId(null)}>
                        Cancel
                      </button>
                      <button type="submit" className="code-action-btn gold" disabled={!editRulePattern.trim()}>
                        Save
                      </button>
                    </div>
                  </form>
                ) : (
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                  <div
                    className={rule.enabled ? undefined : "ui-toggle-muted"}
                    style={{
                      flex: 1,
                      minWidth: 0,
                    }}
                  >
                    <ToggleSwitch
                      checked={rule.enabled}
                      onChange={() => toggleScopeRule(rule.id)}
                      accent={rule.mode === "allow" ? "ok" : "gold"}
                      label={`${rule.mode === "allow" ? "+" : "−"} ${rule.pattern}`}
                      ariaLabel={`${rule.mode === "allow" ? "ALLOW" : "DENY"} scope rule ${rule.pattern}`}
                      description={rule.note}
                    />
                  </div>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 2, flexShrink: 0 }}>
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
                    aria-label={`Edit scope rule ${rule.pattern}`}
                    title="Edit scope rule"
                    onClick={() => {
                      setEditingRuleId(rule.id);
                      setEditRulePattern(rule.pattern);
                      setEditRuleMode(rule.mode);
                      setEditRuleNote(rule.note ?? "");
                    }}
                  >
                    <Pencil size={10} aria-hidden="true" />
                  </button>
                  <button
                    ref={(el) => {
                      scopeTrashRefs.current[rule.id] = el;
                    }}
                    type="button"
                    className={`icon-btn ${pendingDeleteScopeRuleId === rule.id ? "active" : ""}`}
                    aria-expanded={pendingDeleteScopeRuleId === rule.id}
                    aria-controls={
                      pendingDeleteScopeRuleId === rule.id ? `scope-rule-delete-confirm-${rule.id}` : undefined
                    }
                    style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
                    onClick={() =>
                      setPendingDeleteScopeRuleId((cur) => (cur === rule.id ? null : rule.id))
                    }
                    aria-label={`Delete scope rule ${rule.pattern}`}
                  >
                    <Trash2 size={11} aria-hidden="true" />
                  </button>
                  </div>
                </div>
                )}
                {pendingDeleteScopeRuleId === rule.id && (
                  <div
                    id={`scope-rule-delete-confirm-${rule.id}`}
                    role="alert"
                    onKeyDown={(e) => {
                      if (e.key === "Escape") {
                        e.preventDefault();
                        e.stopPropagation();
                        e.nativeEvent.stopPropagation();
                        setPendingDeleteScopeRuleId(null);
                        restoreSidebarFocusSafe(
                          () => scopeTrashRefs.current[rule.id],
                          () => scopePatternInputRef.current
                        );
                      }
                    }}
                    style={{
                      padding: "6px 7px",
                      borderRadius: 4,
                      background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                      border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                      fontSize: "var(--fs-xs)",
                    }}
                  >
                    <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                      Remove {rule.mode === "allow" ? "Allow" : "Deny"} rule <strong>{rule.pattern}</strong>?
                    </span>
                    <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="pill-btn"
                        autoFocus
                        onClick={() => {
                          setPendingDeleteScopeRuleId(null);
                          restoreSidebarFocusSafe(
                            () => scopeTrashRefs.current[rule.id],
                            () => scopePatternInputRef.current
                          );
                        }}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="pill-btn danger"
                        onClick={() => {
                          const neighborId = scopeRules[ruleIdx + 1]?.id ?? scopeRules[ruleIdx - 1]?.id ?? null;
                          setPendingDeleteScopeRuleId(null);
                          removeScopeRule(rule.id);
                          announce(`Removed scope rule ${rule.pattern}`);
                          restoreSidebarFocusSafe(
                            () => (neighborId ? scopeTrashRefs.current[neighborId] : null),
                            () => scopePatternInputRef.current
                          );
                        }}
                      >
                        Remove Rule
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>

          {/* Live Scope Tester */}
          <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="eyebrow">Test Target URL or Host</span>
            <div style={{ display: "flex", gap: 4 }}>
              <input
                type="text"
                className="field-input"
                style={{ minWidth: 0, flex: 1 }}
                aria-label="Target URL or hostname to test against scope rules"
                placeholder="https://target.internal/api or host"
                value={testTarget}
                onChange={(e) => setTestTarget(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e) && testTarget.trim()) {
                    void runScopeTest();
                  } else if (e.key === "Escape" && testTarget) {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setTestTarget("");
                  }
                }}
              />
              <button
                type="button"
                className="pill-btn"
                style={{ flexShrink: 0 }}
                disabled={!testTarget.trim()}
                onClick={() => void runScopeTest()}
              >
                Test
              </button>
            </div>
            {testResult && (
              <div
                role="status"
                className="mono"
                style={{
                  fontSize: "var(--fs-xs)",
                  padding: "4px 6px",
                  borderRadius: 4,
                  display: "flex",
                  alignItems: "center",
                  gap: 5,
                  color: testResult.allowed ? "var(--sev-ok)" : "var(--sev-critical)",
                  background: testResult.allowed
                    ? "color-mix(in srgb, var(--sev-ok) 12%, var(--bg-elevated))"
                    : "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                  border: testResult.allowed
                    ? "1px solid color-mix(in srgb, var(--sev-ok) 40%, transparent)"
                    : "1px solid color-mix(in srgb, var(--sev-critical) 40%, transparent)",
                }}
              >
                {testResult.allowed ? (
                  <ShieldCheck size={12} aria-hidden="true" style={{ flexShrink: 0 }} />
                ) : (
                  <ShieldAlert size={12} aria-hidden="true" style={{ flexShrink: 0 }} />
                )}
                <span style={{ minWidth: 0, overflowWrap: "anywhere", wordBreak: "break-word" }}>{testResult.reason}</span>
              </div>
            )}
          </div>
        </div>

        {/* Combined Open Findings + SAST Severity Posture Bar (excludes patched findings) */}
        <SeverityBreakdownBar
          title="Assessment & SAST Posture"
          counts={countBySeverity([
            ...findings.filter((f) => f.status !== "patched"),
            ...sastDiagnostics,
          ])}
          onSelectSeverity={(sev) => {
            openProblemsWithSeverity(sev);
            announce(`Opened Problems filtered to ${sev === "all" ? "all severities" : sev}`);
          }}
        />

        {/* Findings Ledger */}
        <div>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 6, marginBottom: 6 }}>
            <span className="eyebrow">Findings Ledger ({findings.length})</span>
            <button ref={newFindingBtnRef} type="button" className="pill-btn gold-outline" style={{ flexShrink: 0 }} onClick={() => createFinding()}>
              <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>New</span>
            </button>
          </div>
          {pendingDeleteFinding && (
            <div
              role="alert"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  const restoreId = pendingDeleteFinding.id;
                  setPendingDeleteFinding(null);
                  restoreSidebarFocusSafe(
                    () => findingCardRefs.current[restoreId],
                    () => newFindingBtnRef.current
                  );
                }
              }}
              style={{
                marginBottom: 6,
                padding: "6px 7px",
                borderRadius: 4,
                background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                border: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                display: "flex",
                flexDirection: "column",
                gap: 5,
                fontSize: "var(--fs-xs)",
              }}
            >
              <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                Delete finding <strong>{pendingDeleteFinding.id.toUpperCase()}</strong> ({pendingDeleteFinding.title})?
              </span>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 5, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="pill-btn"
                  autoFocus
                  onClick={() => {
                    const restoreId = pendingDeleteFinding.id;
                    setPendingDeleteFinding(null);
                    restoreSidebarFocusSafe(
                      () => findingCardRefs.current[restoreId],
                      () => newFindingBtnRef.current
                    );
                  }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="pill-btn danger"
                  onClick={() => {
                    const target = pendingDeleteFinding;
                    setPendingDeleteFinding(null);
                    deleteFinding(target.id);
                    pushToast("info", `Deleted ${target.id.toUpperCase()}`);
                    announce(`Deleted finding ${target.id}`);
                    restoreSidebarFocusSafe(() => newFindingBtnRef.current);
                  }}
                >
                  Delete
                </button>
              </div>
            </div>
          )}
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {findings.length === 0 ? (
              <div
                role="status"
                style={{
                  padding: "10px 8px",
                  borderRadius: 5,
                  background: "var(--bg-canvas)",
                  border: "1px dashed var(--border-hairline)",
                  fontSize: "var(--fs-xs)",
                  color: "var(--ink-muted)",
                  lineHeight: 1.45,
                }}
              >
                No findings logged yet. Click <strong style={{ color: "var(--ink-secondary)" }}>+ New</strong> or promote a SAST diagnostic to track CVSS, remediation, and SARIF exports.
              </div>
            ) : (
              findings.map((f) => (
                <button
                  key={f.id}
                  ref={(el) => {
                    findingCardRefs.current[f.id] = el;
                  }}
                  type="button"
                  className="ide-card-btn"
                  onClick={() =>
                    openSpecialTab("finding", `finding:${f.id}`, `${f.id.toUpperCase()} · ${f.title.slice(0, 22)}`, {
                      findingId: f.id,
                      subtitle: `CVSS ${f.cvss}`,
                    })
                  }
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setFindingCtx({ x: e.clientX, y: e.clientY, finding: f });
                  }}
                  style={{
                    padding: "7px 8px",
                    display: "flex",
                    flexDirection: "column",
                    gap: 4,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 4 }}>
                    <span className={`sev-badge sev-${f.severity}`}>
                      <AlertTriangle size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      {f.severity} {f.cvss}
                    </span>
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      {f.status.toUpperCase()}
                    </span>
                  </div>
                  <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-primary)", lineHeight: 1.35, overflowWrap: "anywhere", wordBreak: "break-word" }}>
                    {f.title}
                  </div>
                </button>
              ))
            )}
          </div>
        </div>
      </div>

      <ContextMenu
        open={!!findingCtx}
        x={findingCtx?.x ?? 0}
        y={findingCtx?.y ?? 0}
        ariaLabel="Finding actions context menu"
        onClose={() => setFindingCtx(null)}
        items={
          findingCtx
            ? [
                {
                  id: "open",
                  label: "Open Finding Editor",
                  icon: <AlertTriangle size={12} />,
                  onSelect: () =>
                    openSpecialTab(
                      "finding",
                      `finding:${findingCtx.finding.id}`,
                      `${findingCtx.finding.id.toUpperCase()} · ${findingCtx.finding.title.slice(0, 22)}`,
                      { findingId: findingCtx.finding.id, subtitle: `CVSS ${findingCtx.finding.cvss}` }
                    ),
                },
                ...(findingCtx.finding.filePath
                  ? [
                      {
                        id: "jump",
                        label: "Jump to Source File",
                        icon: <FileCode size={12} />,
                        onSelect: () => {
                          const fp = findingCtx.finding.filePath!;
                          const confined = resolvePathWithinWorkspaceOrMounts(
                            workspaceRoot,
                            canonicalWorkspaceRoot,
                            mountedFolders,
                            fp
                          );
                          if (!confined) {
                            pushToast("error", "Finding file path is outside the active workspace or mounted folders");
                            return;
                          }
                          openFileAtLine(confined, findingCtx.finding.lineNumber ?? 1);
                        },
                      },
                    ]
                  : []),
                {
                  id: "agent",
                  label: "Draft Patch in Agent",
                  icon: <Paperclip size={12} />,
                  onSelect: () => {
                    const f = findingCtx.finding;
                    const st = useWorkbenchStore.getState();
                    st.attachContextChip(buildFindingContextChip(f));
                    st.seedComposerDraft(
                      `Draft a safe, verified remediation patch for ${f.id.toUpperCase()} (${f.title}). Verify the root cause in source, propose a minimal fix, and add or run a regression check.`
                    );
                    st.focusAgentStage();
                    pushToast("info", `Prepared remediation draft for @${f.id.toUpperCase()} in Agent`);
                    announce(`Prepared remediation draft for finding ${f.id} in Agent`);
                  },
                },
                {
                  id: "copy-md",
                  label: "Copy as Markdown",
                  icon: <Copy size={12} />,
                  onSelect: () => {
                    const f = findingCtx.finding;
                    const vecStr = f.cvssVector ? ` · ${sanitizeMarkdownTableCell(f.cvssVector)}` : "";
                    const safeTitle = sanitizeMarkdownTableCell(f.title);
                    const safeDesc = sanitizeMarkdownInline(f.description || "");
                    const safeRem = sanitizeMarkdownInline(f.remediation || "");
                    const md = `### [${sanitizeMarkdownTableCell(f.severity.toUpperCase())} · CVSS ${f.cvss}${vecStr}] ${safeTitle}\n\n${safeDesc}\n\n**Remediation:** ${safeRem}`;
                    void copyTextToClipboard(md).then((ok) => {
                      if (engagementMountedRef.current) {
                        pushToast(
                          ok ? "info" : "error",
                          ok ? `Copied ${f.id.toUpperCase()} Markdown` : "Clipboard write failed"
                        );
                        if (ok) announce(`Copied finding ${f.id.toUpperCase()} as Markdown`, "verbose");
                      }
                    });
                  },
                },
                {
                  id: "mark-patched",
                  label: "Mark Status: Patched",
                  icon: <Check size={12} />,
                  onSelect: () => {
                    updateFinding(findingCtx.finding.id, { status: "patched" });
                    pushToast("success", `Marked ${findingCtx.finding.id.toUpperCase()} patched`);
                  },
                },
                { id: "div-del", divider: true },
                {
                  id: "delete",
                  label: "Delete Finding",
                  icon: <Trash2 size={12} />,
                  danger: true,
                  onSelect: () => {
                    setPendingDeleteFinding(findingCtx.finding);
                  },
                },
              ]
            : []
        }
      />
      <ContextMenu
        open={Boolean(scopeCtx)}
        x={scopeCtx?.x ?? 0}
        y={scopeCtx?.y ?? 0}
        items={scopeCtx?.items ?? []}
        onClose={() => setScopeCtx(null)}
        ariaLabel="RoE scope rule actions"
      />
    </>
  );
};

/* ---------------- HTTP / API Workbench (Rust HTTPQL + Repeater + Comparer) ---------------- */
const HTTPQL_PRESETS: Array<{ label: string; query: string }> = [
  { label: "All", query: "" },
  { label: "4xx/5xx", query: "resp.status >= 400" },
  { label: "POST", query: 'req.method == "POST"' },
  { label: "JWT", query: 'tag ~ "jwt"' },
  { label: "GraphQL", query: 'req.path ~ "graphql"' },
];

const HttpSidebarView: React.FC = () => {
  const restoreSidebarFocusSafe = useSafeSidebarFocusRestore();
  const {
    workspaceRoot,
    shellMode,
    leftOpen,
    activeView,
    httpRecords,
    sharedHttpqlFilter,
    setSharedHttpqlFilter,
    selectedHttpRecordId,
    setSelectedHttpRecordId,
    removeHttpRecord,
    clearHttpRecords,
    addScopeRule,
    sendToDecoder,
    setBottomOpen,
    setActiveBottomTab,
    compareBaseHttpId,
    proxyRunning,
    activeProxyAddr,
    proxyMitmEnabled,
    proxyPoolSnapshot,
    settings,
    toggleProxyRunning,
    loadIntoRepeater,
    selectHttpForCompare,
    attachContextChip,
    createFinding,
    updateFinding,
    openSpecialTab,
    openSettingsAtSection,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      shellMode: s.shellMode,
      leftOpen: s.leftOpen,
      activeView: s.activeView,
      httpRecords: s.httpRecords,
      sharedHttpqlFilter: s.sharedHttpqlFilter,
      setSharedHttpqlFilter: s.setSharedHttpqlFilter,
      selectedHttpRecordId: s.selectedHttpRecordId,
      setSelectedHttpRecordId: s.setSelectedHttpRecordId,
      removeHttpRecord: s.removeHttpRecord,
      clearHttpRecords: s.clearHttpRecords,
      addScopeRule: s.addScopeRule,
      sendToDecoder: s.sendToDecoder,
      setBottomOpen: s.setBottomOpen,
      setActiveBottomTab: s.setActiveBottomTab,
      compareBaseHttpId: s.compareBaseHttpId,
      proxyRunning: s.proxyRunning,
      activeProxyAddr: s.activeProxyAddr,
      proxyMitmEnabled: s.proxyMitmEnabled,
      proxyPoolSnapshot: s.proxyPoolSnapshot,
      settings: s.settings,
      toggleProxyRunning: s.toggleProxyRunning,
      loadIntoRepeater: s.loadIntoRepeater,
      selectHttpForCompare: s.selectHttpForCompare,
      attachContextChip: s.attachContextChip,
      createFinding: s.createFinding,
      updateFinding: s.updateFinding,
      openSpecialTab: s.openSpecialTab,
      openSettingsAtSection: s.openSettingsAtSection,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );
  const httpql = sharedHttpqlFilter;
  const setHttpql = setSharedHttpqlFilter;
  const [matchedIds, setMatchedIds] = useState<Set<string> | null>(null);
  const [httpqlError, setHttpqlError] = useState<string | null>(null);
  const [httpCtx, setHttpCtx] = useState<{ x: number; y: number; rec: HttpRecord } | null>(null);
  const [confirmClearHttp, setConfirmClearHttp] = useState(false);
  const httpqlInputRef = useRef<HTMLInputElement>(null);
  const httpMountedRef = useRef(true);

  useEffect(() => {
    setMatchedIds(null);
    setHttpqlError(null);
    setHttpCtx(null);
    setConfirmClearHttp(false);
  }, [workspaceRoot]);

  useEffect(() => {
    httpMountedRef.current = true;
    return () => {
      httpMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (shellMode !== "ide" || !leftOpen || activeView !== "http") return;
    const q = httpql.trim();
    if (!q) {
      setMatchedIds(null);
      setHttpqlError(null);
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      ipc
        .filterHttpql(httpRecords, q)
        .then((ids) => {
          if (!cancelled) {
            setMatchedIds(new Set(ids));
            setHttpqlError(null);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setMatchedIds(new Set());
            setHttpqlError(String(err ?? "Invalid HTTPQL syntax").replace(/^Error:\s*/i, ""));
          }
        });
    }, 160);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [shellMode, leftOpen, activeView, httpRecords, httpql]);

  const filtered = matchedIds ? httpRecords.filter((r) => matchedIds.has(r.id)) : httpRecords;

  return (
    <>
      <div className="sidebar-header">
        <span className="eyebrow">HTTP Traffic</span>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
          {httpRecords.length > 0 && (
            confirmClearHttp ? (
              <button
                type="button"
                className="code-action-btn danger"
                onClick={() => {
                  setConfirmClearHttp(false);
                  clearHttpRecords();
                  pushToast("info", "Cleared HTTP traffic history");
                }}
              >
                Confirm Clear
              </button>
            ) : (
              <button
                type="button"
                className="icon-btn"
                title="Clear HTTP traffic history"
                aria-label="Clear HTTP traffic history"
                onClick={() => setConfirmClearHttp(true)}
              >
                <Trash2 size={11} aria-hidden="true" />
              </button>
            )
          )}
          <button
            type="button"
            className="pill-btn gold-outline"
            onClick={() => openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder")}
          >
            Repeater
          </button>
        </div>
      </div>
      <div className="sidebar-scroll" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {/* Compact Proxy Listener & Upstream Pool Quick Bar */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 4,
            flexWrap: "wrap",
            padding: "5px 7px",
            borderRadius: 4,
            background: "var(--bg-canvas)",
            border: "1px solid var(--border-hairline)",
          }}
        >
          <button
            type="button"
            className={`code-action-btn ${proxyRunning ? "gold" : ""}`}
            aria-pressed={proxyRunning}
            onClick={() => toggleProxyRunning()}
            title={`Start / Stop Local ${proxyMitmEnabled ? "HTTPS MITM" : "HTTP"} Proxy Listener`}
          >
            {proxyRunning
              ? `${proxyMitmEnabled ? "MITM" : "Proxy"} ${activeProxyAddr ? activeProxyAddr.slice(activeProxyAddr.lastIndexOf(":")) : `:${settings.proxyPort}`} On`
              : `${proxyMitmEnabled ? "MITM" : "Proxy"} :${settings.proxyPort} Off`}
          </button>
          {(() => {
            const poolEntries = Array.isArray(proxyPoolSnapshot?.entries) ? proxyPoolSnapshot.entries : [];
            const enabledEntries = poolEntries.filter((e) => e.enabled);
            const poolAllDead =
              proxyPoolSnapshot.strategy !== "off" &&
              proxyPoolSnapshot.enabledCount > 0 &&
              proxyPoolSnapshot.healthyCount === 0 &&
              enabledEntries.length > 0 &&
              enabledEntries.every((e) => e.healthy === false);
            return (
              <button
                type="button"
                className={`code-action-btn ${poolAllDead ? "danger" : proxyPoolSnapshot.strategy !== "off" && proxyPoolSnapshot.enabledCount > 0 ? "gold" : ""}`}
                onClick={() => openSettingsAtSection("proxy")}
                title={
                  poolAllDead
                    ? `Upstream Proxy Pool (${proxyPoolSnapshot.strategy}): 0/${proxyPoolSnapshot.enabledCount} healthy — click to configure`
                    : `Upstream Proxy Pool: ${proxyPoolSnapshot.strategy} (${proxyPoolSnapshot.enabledCount}/${proxyPoolSnapshot.total})`
                }
              >
                {poolAllDead
                  ? `Pool 0/${proxyPoolSnapshot.enabledCount}`
                  : `Pool:${proxyPoolSnapshot.strategy !== "off" && proxyPoolSnapshot.enabledCount > 0 ? proxyPoolSnapshot.enabledCount : "Off"}`}
              </button>
            );
          })()}
        </div>
        <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
          <input
            ref={httpqlInputRef}
            type="text"
            className="field-input"
            value={httpql}
            onChange={(e) => setHttpql(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape" && httpql) {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                setHttpql("");
              }
            }}
            placeholder='Filter: req.method == "POST" && resp.status >= 400'
            aria-label="HTTP traffic filter"
            style={{ width: "100%", paddingRight: httpql ? "calc(22px * var(--ui-zoom, 1))" : 6 }}
          />
          {httpql && (
            <button
              type="button"
              className="icon-btn"
              aria-label="Clear traffic filter"
              title="Clear traffic filter"
              onClick={() => {
                setHttpql("");
                restoreSidebarFocusSafe(() => httpqlInputRef.current);
              }}
              style={{
                position: "absolute",
                right: 3,
                width: "calc(16px * var(--ui-zoom, 1))",
                height: "calc(16px * var(--ui-zoom, 1))",
              }}
            >
              <X size={10} aria-hidden="true" />
            </button>
          )}
        </div>
        {httpqlError && (
          <div
            role="alert"
            className="mono"
            style={{
              padding: "4px 7px",
              borderRadius: 4,
              fontSize: "var(--fs-2xs)",
              color: "var(--sev-high)",
              background: "color-mix(in srgb, var(--sev-high) 12%, var(--bg-canvas))",
              border: "1px solid color-mix(in srgb, var(--sev-high) 35%, transparent)",
              overflowWrap: "anywhere",
            }}
          >
            Filter syntax error: {httpqlError}
          </div>
        )}
        <div role="group" aria-label="Traffic filter presets" style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
          {HTTPQL_PRESETS.map((p) => (
            <button
              key={p.label}
              type="button"
              aria-pressed={httpql === p.query}
              className={`pill-btn ${httpql === p.query ? "gold-outline" : ""}`}
              onClick={() => setHttpql(p.query)}
            >
              {p.label}
            </button>
          ))}
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
          {filtered.length === 0 ? (
            <div
              role="status"
              style={{
                padding: "10px 8px",
                borderRadius: 5,
                background: "var(--bg-canvas)",
                border: "1px dashed var(--border-hairline)",
                fontSize: "var(--fs-xs)",
                color: "var(--ink-muted)",
                display: "flex",
                flexDirection: "column",
                gap: 6,
                lineHeight: 1.45,
              }}
            >
              {httpRecords.length === 0 ? (
                <span>
                  No HTTP traffic captured yet. Start the local Proxy or send a request in{" "}
                  <strong style={{ color: "var(--ink-secondary)" }}>Repeater</strong> to inspect and filter traffic here.
                </span>
              ) : (
                <>
                  <span>
                    {httpqlError
                      ? "Fix the filter syntax error above to filter captured requests."
                      : `No captured requests match your active filter (${httpRecords.length} total captured).`}
                  </span>
                  <div>
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={() => {
                        setHttpql("");
                        restoreSidebarFocusSafe(() => httpqlInputRef.current);
                      }}
                    >
                      Clear Filter
                    </button>
                  </div>
                </>
              )}
            </div>
          ) : (
            filtered.map((rec) => (
              <div
                key={rec.id}
                onClick={() => {
                  setSelectedHttpRecordId(rec.id);
                  setBottomOpen(true);
                  setActiveBottomTab("proxy-stream");
                }}
                onDoubleClick={() => loadIntoRepeater(rec, { newTab: true })}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setHttpCtx({ x: e.clientX, y: e.clientY, rec });
                }}
                style={{
                  padding: "7px 8px",
                  borderRadius: 4,
                  background: selectedHttpRecordId === rec.id ? "var(--accent-gold-wash)" : "var(--bg-canvas)",
                  border: selectedHttpRecordId === rec.id ? "1px solid var(--accent-gold-edge)" : "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 4,
                  cursor: "pointer",
                }}
              >
                <div
                  className="mono"
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    gap: 6,
                    fontSize: "var(--fs-sm)",
                  }}
                >
                  <span
                    title={`${rec.method} ${rec.url}`}
                    style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}
                  >
                    <strong style={{ color: "var(--accent-gold)" }}>{rec.method}</strong> {rec.path}
                  </span>
                  <span style={{ flexShrink: 0, color: rec.status >= 400 ? "var(--sev-high)" : "var(--sev-ok)" }}>
                    {rec.status}
                  </span>
                </div>
                <div className="mono" style={{ display: "flex", flexWrap: "wrap", gap: "2px 8px", fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                  <span>{rec.host}</span>
                  <span>{rec.durationMs}ms</span>
                  {rec.tags.length > 0 && <span>{rec.tags.join(", ")}</span>}
                </div>
                <div style={{ display: "flex", gap: 4, marginTop: 2, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="code-action-btn"
                    onClick={(e) => {
                      e.stopPropagation();
                      loadIntoRepeater(rec);
                    }}
                  >
                    <Globe size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    Repeater
                  </button>
                  <button
                    type="button"
                    aria-pressed={compareBaseHttpId === rec.id}
                    title="Compare two HTTP records side-by-side"
                    className={`code-action-btn ${compareBaseHttpId === rec.id ? "gold" : ""}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      selectHttpForCompare(rec);
                    }}
                  >
                    <GitCompare size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    {compareBaseHttpId === rec.id ? "Base" : "Diff"}
                  </button>
                  <button
                    type="button"
                    className="code-action-btn"
                    aria-label={`Attach ${rec.method} ${rec.path} to Agent context`}
                    title={`Attach ${rec.method} ${rec.url} to Agent Dock`}
                    onClick={(e) => {
                      e.stopPropagation();
                      attachContextChip(buildHttpContextChip(rec));
                      useWorkbenchStore.getState().focusAgentStage();
                      pushToast("info", `Attached @${rec.id.toUpperCase()} (full request/response) to Agent Dock`);
                      announce(`Attached ${rec.method} ${rec.path} to Agent Dock`);
                    }}
                  >
                    <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    → Agent
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      <ContextMenu
        open={!!httpCtx}
        x={httpCtx?.x ?? 0}
        y={httpCtx?.y ?? 0}
        ariaLabel="HTTP record actions context menu"
        onClose={() => setHttpCtx(null)}
        items={
          httpCtx
            ? [
                {
                  id: "repeater",
                  label: "Send to Repeater (New Tab)",
                  icon: <Globe size={12} />,
                  onSelect: () => loadIntoRepeater(httpCtx.rec, { newTab: true }),
                },
                {
                  id: "decoder",
                  label: "Send Body to Decoder",
                  icon: <FileCode size={12} />,
                  onSelect: () => {
                    sendToDecoder(httpCtx.rec.resBody || httpCtx.rec.reqBody || httpCtx.rec.url);
                    openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder");
                  },
                },
                {
                  id: "compare",
                  label: compareBaseHttpId === httpCtx.rec.id ? "Selected as Compare Base" : "Compare Diff (Comparer)",
                  icon: <GitCompare size={12} />,
                  onSelect: () => selectHttpForCompare(httpCtx.rec),
                },
                {
                  id: "agent",
                  label: "Attach @REQ to Agent",
                  icon: <Paperclip size={12} />,
                  onSelect: () => {
                    const r = httpCtx.rec;
                    attachContextChip(buildHttpContextChip(r));
                    useWorkbenchStore.getState().focusAgentStage();
                    pushToast("info", `Attached @${r.id.toUpperCase()} (full request/response) to Agent Dock`);
                    announce(`Attached ${r.method} ${r.path} to Agent Dock`);
                  },
                },
                { id: "div-1", divider: true },
                {
                  id: "copy-raw",
                  label: "Copy as Raw HTTP",
                  icon: <Copy size={12} />,
                  onSelect: () => {
                    const r = httpCtx.rec;
                    void copyTextToClipboard(formatAsRawHttp(r.method, r.url, r.reqHeaders, r.reqBody)).then((ok) => {
                      if (httpMountedRef.current) {
                        pushToast(ok ? "success" : "error", ok ? "Copied Raw HTTP request" : "Clipboard write failed");
                      }
                    });
                  },
                },
                {
                  id: "copy-curl",
                  label: "Copy as cURL",
                  icon: <Copy size={12} />,
                  onSelect: () => {
                    const r = httpCtx.rec;
                    void copyTextToClipboard(formatAsCurl(r.method, r.url, r.reqHeaders, r.reqBody)).then((ok) => {
                      if (httpMountedRef.current) {
                        pushToast(ok ? "success" : "error", ok ? "Copied HTTP record as cURL" : "Clipboard write failed");
                        if (ok) announce("Copied HTTP record as cURL", "verbose");
                      }
                    });
                  },
                },
                {
                  id: "copy-py",
                  label: "Copy as Python requests",
                  icon: <Copy size={12} />,
                  onSelect: () => {
                    const r = httpCtx.rec;
                    void copyTextToClipboard(
                      formatAsPythonRequests(r.method, r.url, r.reqHeaders, r.reqBody)
                    ).then((ok) => {
                      if (httpMountedRef.current) {
                        pushToast(
                          ok ? "success" : "error",
                          ok ? "Copied HTTP record as Python requests" : "Clipboard write failed"
                        );
                        if (ok) announce("Copied HTTP record as Python requests", "verbose");
                      }
                    });
                  },
                },
                {
                  id: "copy-url",
                  label: "Copy URL",
                  icon: <Copy size={12} />,
                  onSelect: () => {
                    void copyTextToClipboard(httpCtx.rec.url).then((ok) => {
                      if (httpMountedRef.current) {
                        pushToast(ok ? "info" : "error", ok ? "Copied URL" : "Clipboard write failed");
                        if (ok) announce("Copied HTTP record URL", "verbose");
                      }
                    });
                  },
                },
                { id: "div-scope", divider: true },
                {
                  id: "scope-allow",
                  label: `Allow ${httpCtx.rec.host} in Scope`,
                  icon: <ShieldCheck size={12} />,
                  onSelect: () => {
                    addScopeRule(httpCtx.rec.host, "allow", "Added from HTTP History");
                    pushToast("success", `Added ALLOW scope rule for ${httpCtx.rec.host}`);
                  },
                },
                {
                  id: "scope-deny",
                  label: `Deny ${httpCtx.rec.host} in Scope`,
                  icon: <ShieldAlert size={12} />,
                  onSelect: () => {
                    addScopeRule(httpCtx.rec.host, "deny", "Excluded from HTTP History");
                    pushToast("info", `Added DENY scope rule for ${httpCtx.rec.host}`);
                  },
                },
                { id: "div-2", divider: true },
                {
                  id: "promote",
                  label: "Promote to Finding",
                  icon: <Plus size={12} />,
                  onSelect: () => {
                    const r = httpCtx.rec;
                    const item = createFinding();
                    const curl = formatAsCurl(r.method, r.url, r.reqHeaders, r.reqBody);
                    updateFinding(item.id, {
                      title: `${r.method} ${r.path} (${r.status})`,
                      target: r.url,
                      poc: curl,
                      pocCommand: curl,
                      evidenceHttpIds: [r.id],
                      description: `Captured HTTP exchange ${r.id} returning HTTP ${r.status} (${r.tags.join(", ") || "untagged"}).`,
                    });
                    openSpecialTab("finding", `finding:${item.id}`, `${item.id.toUpperCase()} · ${r.method} ${r.path.slice(0, 18)}`, {
                      findingId: item.id,
                    });
                    pushToast("success", `Promoted ${r.id} to Finding ${item.id.toUpperCase()}`);
                  },
                },
                {
                  id: "delete-rec",
                  label: "Delete Record",
                  icon: <Trash2 size={12} />,
                  danger: true,
                  onSelect: () => removeHttpRecord(httpCtx.rec.id),
                },
              ]
            : []
        }
      />
    </>
  );
};

/* ---------------- Scanners, Static Audits & Structured CLI Profiles ---------------- */
const ScannersView: React.FC = () => {
  const restoreSidebarFocusSafe = useSafeSidebarFocusRestore();
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    scopeRules,
    addScopeRule,
    settings,
    detectedTools,
    sastDiagnostics,
    providerBaseUrls,
    activeThreadId,
    activeRunIdsByThread,
    compactingThreads,
    remoteModelsByProvider,
    syncProviderModels,
    setDetectedTools,
    addScannerRows,
    setActiveBottomTab,
    attachContextChip,
    sendUserMessage,
    seedComposerDraft,
    focusAgentStage,
    openWorkspaceFileRef,
    setRepeaterDraft,
    openSpecialTab,
    openOrCreateWorkspacePolicyFile,
    refreshSandboxBrowserStatus,
    scannerRunning,
    activeScannerRun,
    lastScannerResult,
    runScannerProfileInStore,
    clearScannerOutput,
    sastScanRunning,
    web3ScanRunning,
    auditRadarRunning,
    auditRadarReviewsVersion,
    runAuditRadarScanInStore,
    lyberWorkflowRunning,
    runLyberSecurityReviewInStore,
    auditRadarBatches: radarBatches,
    auditRadarHasScanned: radarHasScanned,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      scopeRules: s.scopeRules,
      addScopeRule: s.addScopeRule,
      settings: s.settings,
      detectedTools: s.detectedTools,
      sastDiagnostics: s.sastDiagnostics,
      providerBaseUrls: s.providerBaseUrls,
      activeThreadId: s.activeThreadId,
      activeRunIdsByThread: s.activeRunIdsByThread,
      compactingThreads: s.compactingThreads,
      remoteModelsByProvider: s.remoteModelsByProvider,
      syncProviderModels: s.syncProviderModels,
      setDetectedTools: s.setDetectedTools,
      addScannerRows: s.addScannerRows,
      setActiveBottomTab: s.setActiveBottomTab,
      attachContextChip: s.attachContextChip,
      sendUserMessage: s.sendUserMessage,
      seedComposerDraft: s.seedComposerDraft,
      focusAgentStage: s.focusAgentStage,
      openWorkspaceFileRef: s.openWorkspaceFileRef,
      setRepeaterDraft: s.setRepeaterDraft,
      openSpecialTab: s.openSpecialTab,
      openOrCreateWorkspacePolicyFile: s.openOrCreateWorkspacePolicyFile,
      refreshSandboxBrowserStatus: s.refreshSandboxBrowserStatus,
      scannerRunning: s.scannerRunning,
      activeScannerRun: s.activeScannerRun,
      lastScannerResult: s.lastScannerResult,
      runScannerProfileInStore: s.runScannerProfileInStore,
      clearScannerOutput: s.clearScannerOutput,
      sastScanRunning: s.sastScanRunning,
      web3ScanRunning: s.web3ScanRunning,
      auditRadarRunning: s.auditRadarRunning,
      auditRadarReviewsVersion: s.auditRadarReviewsVersion,
      runAuditRadarScanInStore: s.runAuditRadarScanInStore,
      lyberWorkflowRunning: s.lyberWorkflowRunning,
      runLyberSecurityReviewInStore: s.runLyberSecurityReviewInStore,
      auditRadarBatches: s.auditRadarBatches,
      auditRadarHasScanned: s.auditRadarHasScanned,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );
  const scanningSast = sastScanRunning;
  const runningCli = scannerRunning;
  const runningLyberWf = lyberWorkflowRunning;
  const scanningRadar = auditRadarRunning;
  const [probingTools, setProbingTools] = useState(false);
  const [web3Family, setWeb3Family] = useState("all");
  const [web3IncludeTests, setWeb3IncludeTests] = useState(false);
  const [scannerOptionsOpen, setScannerOptionsOpen] = useState(false);
  const [scannerExtraPorts, setScannerExtraPorts] = useState("");
  const [scannerServiceDetect, setScannerServiceDetect] = useState(false);
  const [scannerNucleiTags, setScannerNucleiTags] = useState("");
  const [scannerSemgrepConfig, setScannerSemgrepConfig] = useState("auto");
  const [scannerScanGit, setScannerScanGit] = useState(false);
  const [scannerTimeoutSecs, setScannerTimeoutSecs] = useState("180");
  const [scannerProfile, setScannerProfile] = useState<string>("semgrep");
  const isNetworkScannerProfile =
    scannerProfile === "nmap" ||
    scannerProfile === "nuclei" ||
    scannerProfile === "httpx" ||
    scannerProfile === "subfinder" ||
    scannerProfile === "katana";
  const [scannerTarget, setScannerTarget] = useState("");
  const [scannerBlockedHost, setScannerBlockedHost] = useState<string | null>(null);
  useEffect(() => {
    setScannerTarget("");
    setScannerBlockedHost(null);
  }, [workspaceRoot]);
  const [radarIncludeTests, setRadarIncludeTests] = useState(false);
  const [radarCategoryFilter, setRadarCategoryFilter] = useState<"all" | AuditRadarCategoryId>("all");
  const [radarReviewFilter, setRadarReviewFilter] = useState<"all" | AuditReviewState>("all");
  const [radarVisibleLimit, setRadarVisibleLimit] = useState(50);
  const [radarReviews, setRadarReviews] = useState<Record<string, AuditReviewState>>(() =>
    workspaceRoot ? loadWorkspaceAuditReviews(workspaceRoot) : Object.create(null)
  );
  const [confirmResetRadarReviews, setConfirmResetRadarReviews] = useState(false);
  const [radarCtx, setRadarCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const scannersMountedRef = useRef(true);
  const scanningSastRef = useRef(false);
  const runningCliRef = useRef(false);
  const runningLyberWfRef = useRef(false);
  const probingToolsRef = useRef(false);
  const scanningRadarRef = useRef(false);
  const radarScanEpochRef = useRef(0);
  const probeToolsBtnRef = useRef<HTMLButtonElement>(null);
  const sastSweepBtnRef = useRef<HTMLButtonElement>(null);
  const lyberWfBtnRef = useRef<HTMLButtonElement>(null);
  const runCliBtnRef = useRef<HTMLButtonElement>(null);
  const radarScanBtnRef = useRef<HTMLButtonElement>(null);
  const radarResetReviewsBtnRef = useRef<HTMLButtonElement>(null);
  const radarJumpBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const rescueSelfDisabledBtnFocus = (getEl: () => HTMLButtonElement | null) => {
    restoreSidebarFocusSafe(getEl, () => probeToolsBtnRef.current, {
      onlyIfDropped: true,
      guardRef: scannersMountedRef,
    });
  };
  const activeThreadBusy = Boolean(
    activeRunIdsByThread[activeThreadId] || compactingThreads[activeThreadId]
  );

  useEffect(() => {
    scannersMountedRef.current = true;
    return () => {
      scannersMountedRef.current = false;
      radarScanEpochRef.current += 1;
    };
  }, []);

  useEffect(() => {
    radarScanEpochRef.current += 1;
    scanningRadarRef.current = false;
    setRadarCtx(null);
    setRadarCategoryFilter("all");
    setRadarReviewFilter("all");
    setRadarVisibleLimit(50);
    setConfirmResetRadarReviews(false);
    radarJumpBtnRefs.current = {};
    setRadarReviews(workspaceRoot ? loadWorkspaceAuditReviews(workspaceRoot) : Object.create(null));
  }, [workspaceRoot]);

  useEffect(() => {
    if (workspaceRoot) {
      setRadarReviews(loadWorkspaceAuditReviews(workspaceRoot));
    }
  }, [workspaceRoot, auditRadarReviewsVersion]);

  const auditRadarItems = React.useMemo(
    () => buildAuditRadarItems(radarBatches, workspaceRoot, radarReviews, canonicalWorkspaceRoot),
    [radarBatches, workspaceRoot, radarReviews, canonicalWorkspaceRoot]
  );

  const auditRadarSummary = React.useMemo(
    () => summarizeAuditRadar(auditRadarItems),
    [auditRadarItems]
  );

  useEffect(() => {
    if (confirmResetRadarReviews && auditRadarSummary.reviewed + auditRadarSummary.flagged === 0) {
      setConfirmResetRadarReviews(false);
      restoreSidebarFocusSafe(
        () => radarScanBtnRef.current,
        () => probeToolsBtnRef.current,
        { onlyIfDropped: true, guardRef: scannersMountedRef }
      );
    }
  }, [
    confirmResetRadarReviews,
    auditRadarSummary.reviewed,
    auditRadarSummary.flagged,
    restoreSidebarFocusSafe,
  ]);

  const filteredRadarItems = React.useMemo(
    () =>
      auditRadarItems.filter((item) => {
        if (radarCategoryFilter !== "all" && item.categoryId !== radarCategoryFilter) return false;
        if (radarReviewFilter !== "all" && item.reviewState !== radarReviewFilter) return false;
        return true;
      }),
    [auditRadarItems, radarCategoryFilter, radarReviewFilter]
  );

  const handleScanAuditRadar = async () => {
    const startRoot = workspaceRoot;
    if (!startRoot || scanningRadarRef.current || auditRadarRunning) return;
    const myEpoch = ++radarScanEpochRef.current;
    scanningRadarRef.current = true;
    try {
      const results = await runAuditRadarScanInStore({ includeTests: radarIncludeTests });
      if (
        !scannersMountedRef.current ||
        radarScanEpochRef.current !== myEpoch ||
        useWorkbenchStore.getState().workspaceRoot !== startRoot
      ) {
        return;
      }
      radarJumpBtnRefs.current = {};
      setRadarVisibleLimit(50);
      const latestReviews = loadWorkspaceAuditReviews(startRoot);
      setRadarReviews(latestReviews);
      const built = buildAuditRadarItems(
        results,
        startRoot,
        latestReviews,
        useWorkbenchStore.getState().canonicalWorkspaceRoot
      );
      const msg = `Audit Radar mapped ${built.length} entrypoint${built.length === 1 ? "" : "s"} & sensitive sink${built.length === 1 ? "" : "s"}`;
      pushToast(built.length > 0 ? "info" : "success", msg);
      announce(msg);
    } finally {
      if (radarScanEpochRef.current === myEpoch) {
        scanningRadarRef.current = false;
        if (scannersMountedRef.current) {
          rescueSelfDisabledBtnFocus(() => radarScanBtnRef.current);
        }
      }
    }
  };

  const handleToggleRadarReview = (
    item: AuditRadarItem,
    targetState: "reviewed" | "flagged",
    visibleSlice: readonly AuditRadarItem[],
    idxInSlice: number
  ) => {
    if (!workspaceRoot) return;
    const nextState: AuditReviewState = item.reviewState === targetState ? "unreviewed" : targetState;
    const neighborKey = visibleSlice[idxInSlice + 1]?.key ?? visibleSlice[idxInSlice - 1]?.key ?? null;
    const updated = saveWorkspaceAuditReviewState(workspaceRoot, item.fingerprint, nextState);
    setRadarReviews(updated);
    const stateWord =
      nextState === "reviewed"
        ? "verified safe"
        : nextState === "flagged"
          ? "flagged for deep trace"
          : "unreviewed";
    announce(
      `Marked ${item.shortLabel} in ${item.displayFileName} line ${item.lineNumber} as ${stateWord}`,
      "verbose"
    );
    // Rescue focus if filtering or review-rank re-sorting moves this item out of `visibleSlice`
    restoreSidebarFocusSafe(
      () => (neighborKey ? radarJumpBtnRefs.current[neighborKey] : radarScanBtnRef.current),
      () => radarScanBtnRef.current,
      { onlyIfDropped: true, guardRef: scannersMountedRef }
    );
  };

  useEffect(() => {
    if (detectedTools.length === 0) {
      ipc
        .discoverTools()
        .then((tools) => {
          if (scannersMountedRef.current) setDetectedTools(tools);
        })
        .catch(() => {});
    }
    void refreshSandboxBrowserStatus();
  }, [detectedTools.length, setDetectedTools, refreshSandboxBrowserStatus, workspaceRoot]);

  const handleRunLocalSast = async () => {
    const startRoot = workspaceRoot;
    if (!startRoot) {
      pushToast("info", "Open a workspace folder first to run a SAST sweep.");
      return;
    }
    if (scanningSastRef.current || sastScanRunning) return;
    scanningSastRef.current = true;
    try {
      await useWorkbenchStore.getState().refreshWorkspaceSastDiagnostics({ throwOnError: true });
      if (!scannersMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const totalDiags = useWorkbenchStore.getState().sastDiagnostics.length;
      setActiveBottomTab("problems");
      const sastMsg = `SAST & Web3 scan complete: ${totalDiags} diagnostic${totalDiags === 1 ? "" : "s"} found`;
      pushToast(totalDiags > 0 ? "info" : "success", sastMsg);
      announce(sastMsg);
    } catch (e) {
      if (scannersMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("error", `SAST scan failed: ${String(e)}`);
      }
    } finally {
      scanningSastRef.current = false;
      if (scannersMountedRef.current) {
        rescueSelfDisabledBtnFocus(() => sastSweepBtnRef.current);
      }
    }
  };

  const handleRunStructuredCli = async () => {
    const curState = useWorkbenchStore.getState();
    const startRoot = curState.workspaceRoot;
    if (!startRoot || runningCliRef.current || curState.scannerRunning) return;
    runningCliRef.current = true;
    setScannerBlockedHost(null);
    const useHttpProxy =
      curState.proxyRunning &&
      (scannerProfile === "nuclei" || scannerProfile === "httpx" || scannerProfile === "katana");
    const rawProxyHost = (curState.settings.proxyHost || "127.0.0.1").trim();
    const safeProxyHost =
      rawProxyHost.includes(":") && !rawProxyHost.startsWith("[") ? `[${rawProxyHost}]` : rawProxyHost;
    const proxyBind = curState.activeProxyAddr || `${safeProxyHost}:${curState.settings.proxyPort || 8080}`;
    const proxyUrl = useHttpProxy
      ? proxyBind.startsWith("http://") || proxyBind.startsWith("https://")
        ? proxyBind
        : `http://${proxyBind}`
      : null;
    try {
      const parsedTimeout = Number.parseInt(scannerTimeoutSecs, 10);
      const res = await runScannerProfileInStore({
        toolId: scannerProfile,
        workspaceRoot: startRoot,
        target: isNetworkScannerProfile ? scannerTarget : null,
        scopeRules: curState.scopeRules,
        scrubEnv: settings.defaultScrubWorkerEnv,
        mandatoryScopeAttestation: settings.mandatoryScopeAttestation,
        maxRate: Math.max(1, Math.min(120, Math.round(curState.settings.maxAgentRps || 15))),
        proxyUrl,
        ports: scannerProfile === "nmap" && scannerExtraPorts.trim() ? scannerExtraPorts.trim() : null,
        serviceVersion: scannerProfile === "nmap" ? scannerServiceDetect : undefined,
        tags: scannerProfile === "nuclei" && scannerNucleiTags.trim() ? scannerNucleiTags.trim() : null,
        config: scannerProfile === "semgrep" && scannerSemgrepConfig.trim() ? scannerSemgrepConfig.trim() : null,
        scanGit: scannerProfile === "gitleaks" ? scannerScanGit : undefined,
        timeoutSecs: Number.isFinite(parsedTimeout) && parsedTimeout >= 10 ? parsedTimeout : undefined,
      });
      if (!res || !scannersMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      if (res.blockedByScope) {
        let host = scannerTarget.trim();
        try {
          if (/^https?:\/\//i.test(host)) host = new URL(host).host;
          else host = host.split("/")[0];
        } catch {
          // keep trimmed host
        }
        setScannerBlockedHost(host || null);
      } else {
        setScannerBlockedHost(null);
      }
    } finally {
      runningCliRef.current = false;
      if (scannersMountedRef.current) {
        rescueSelfDisabledBtnFocus(() => runCliBtnRef.current);
      }
    }
  };

  const handleLyberSecurityWorkflow = async () => {
    const startRoot = workspaceRoot;
    if (!startRoot) {
      pushToast("info", "Open a workspace folder first to run Lyber Security Review.");
      return;
    }
    if (runningLyberWfRef.current || lyberWorkflowRunning) return;
    runningLyberWfRef.current = true;
    try {
      await runLyberSecurityReviewInStore(startRoot);
    } finally {
      runningLyberWfRef.current = false;
      if (scannersMountedRef.current) {
        rescueSelfDisabledBtnFocus(() => lyberWfBtnRef.current);
      }
    }
  };

  return (
    <>
      <div className="sidebar-header">
        <span className="eyebrow">Scanners & Audits</span>
        <button
          ref={probeToolsBtnRef}
          type="button"
          className="icon-btn"
          disabled={probingTools}
          onClick={() => {
            if (probingToolsRef.current) return;
            probingToolsRef.current = true;
            setProbingTools(true);
            ipc
              .discoverTools()
              .then((tools) => {
                if (scannersMountedRef.current) setDetectedTools(tools);
                void useWorkbenchStore.getState().refreshSandboxBrowserStatus();
              })
              .catch((e) => {
                if (scannersMountedRef.current) pushToast("error", `Tool scan failed: ${String(e)}`);
              })
              .finally(() => {
                probingToolsRef.current = false;
                if (scannersMountedRef.current) {
                  setProbingTools(false);
                  rescueSelfDisabledBtnFocus(() => probeToolsBtnRef.current);
                }
              });
          }}
          aria-label="Re-scan local tool binaries"
          title="Re-scan local binary paths"
        >
          <RefreshCw size={13} aria-hidden="true" className={probingTools ? "spin" : ""} />
        </button>
      </div>
      <div className="sidebar-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {/* Built-in Rust SAST + Lyber Audit Modes */}
        <div
          style={{
            padding: 8,
            borderRadius: 4,
            background: "var(--bg-canvas)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          <div className="eyebrow">Static Analysis, Web3 &amp; Security Audits</div>
          <button
            ref={sastSweepBtnRef}
            type="button"
            className="pill-btn gold"
            style={{ justifyContent: "flex-start" }}
            disabled={scanningSast || !workspaceRoot}
            title={workspaceRoot ? `Run Workspace SAST Sweep (${sastDiagnostics.length})` : "Open a workspace folder first"}
            onClick={handleRunLocalSast}
          >
            <Play size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">
              {scanningSast
                ? "Scanning Workspace…"
                : `Run SAST & Web3 Sweep (${sastDiagnostics.length})`}
            </span>
          </button>
          <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
            <div style={{ flex: 1, minWidth: 100 }}>
              <Dropdown
                compact
                ariaLabel="Web3 static analyzer chain family"
                value={web3Family}
                onChange={setWeb3Family}
                options={[
                  { value: "all", label: "Web3: All Chains" },
                  { value: "evm", label: "EVM / Solidity" },
                  { value: "svm", label: "Solana / Anchor" },
                  { value: "move", label: "Sui / Aptos Move" },
                  { value: "cairo", label: "Starknet Cairo" },
                  { value: "cosmwasm", label: "CosmWasm" },
                  { value: "economic", label: "DeFi / Economic" },
                ]}
              />
            </div>
            <button
              type="button"
              className={`code-action-btn ${web3IncludeTests ? "gold" : ""}`}
              aria-pressed={web3IncludeTests}
              onClick={() => setWeb3IncludeTests((v) => !v)}
              title="Include test & script contracts in Web3 static scan"
            >
              Tests
            </button>
            <button
              type="button"
              className="code-action-btn gold"
              disabled={!workspaceRoot || web3ScanRunning}
              onClick={async () => {
                const diags = await useWorkbenchStore
                  .getState()
                  .runWeb3SecurityScanInStore({ family: web3Family, includeTests: web3IncludeTests });
                if (diags === null) return;
                setActiveBottomTab("problems");
                pushToast(diags.length > 0 ? "info" : "success", `Web3 scan (${web3Family}): ${diags.length} findings`);
              }}
            >
              {web3ScanRunning ? "Scanning…" : "Scan Web3"}
            </button>
          </div>
          <button
            type="button"
            className="pill-btn gold-outline"
            style={{ justifyContent: "flex-start" }}
            title="Prepare autonomous Smart-Contract / Web3 Protocol Audit (EVM, Solana, Move, Cairo, Kani/Foundry)"
            onClick={() => dispatchWorkbenchMenuAction("agent:web3-audit")}
          >
            <Shield size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">Smart-Contract / Web3 Audit</span>
          </button>
          <button
            type="button"
            className="pill-btn"
            style={{ justifyContent: "flex-start" }}
            title="Configure Model Context Protocol (MCP) Stdio Servers in Settings"
            onClick={() => useWorkbenchStore.getState().openSettingsAtSection("mcp")}
          >
            <SlidersHorizontal size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">Manage MCP Tool Servers…</span>
          </button>
          <button
            type="button"
            className="pill-btn gold-outline"
            style={{ justifyContent: "flex-start" }}
            title={
              activeThreadBusy
                ? "Active agent thread is busy — click to draft prompt in composer"
                : "Run Read-Only Diff Security Scan"
            }
            onClick={() => {
              const prompt =
                "Run a read-only Diff Security Scan on the current git changes and report reachable auth/validation regressions.";
              useWorkbenchStore.getState().focusAgentStage();
              if (activeThreadBusy) {
                seedComposerDraft(prompt);
                pushToast("info", "Active thread is currently busy — drafted Diff Security Scan in composer");
              } else {
                sendUserMessage(prompt);
              }
            }}
          >
            <Play size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">Run Read-Only Diff Security Scan</span>
          </button>
          <button
            type="button"
            className="pill-btn"
            style={{ justifyContent: "flex-start" }}
            title={
              activeThreadBusy
                ? "Active agent thread is busy — click to draft prompt in composer"
                : "Full-Repo Reachability Audit"
            }
            onClick={() => {
              const prompt =
                "Run a Full-Repository Reachability Audit and generate source→sink evidence traces.";
              useWorkbenchStore.getState().focusAgentStage();
              if (activeThreadBusy) {
                seedComposerDraft(prompt);
                pushToast("info", "Active thread is currently busy — drafted Reachability Audit in composer");
              } else {
                sendUserMessage(prompt);
              }
            }}
          >
            <Radar size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">Full-Repo Reachability Audit</span>
          </button>
          <button
            ref={lyberWfBtnRef}
            type="button"
            className="pill-btn"
            style={{ justifyContent: "flex-start" }}
            disabled={runningLyberWf || !workspaceRoot}
            title={workspaceRoot ? "Run Lyber /v1/workflows/security-review" : "Open a workspace folder first"}
            onClick={handleLyberSecurityWorkflow}
          >
            <ShieldCheck size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">
              {runningLyberWf ? "Running Lyber Workflow…" : "Lyber Security Review API"}
            </span>
          </button>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(138px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 5, marginTop: 2 }}>
            <button
              type="button"
              className="code-action-btn bordered"
              style={{ justifyContent: "center", minWidth: 0, maxWidth: "100%", overflow: "hidden" }}
              disabled={!workspaceRoot}
              onClick={() => void openOrCreateWorkspacePolicyFile("rules")}
              title="Open or create .abliteratedrules workspace agent policy"
            >
              <FileCode size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">.abliteratedrules</span>
            </button>
            <button
              type="button"
              className="code-action-btn bordered"
              style={{ justifyContent: "center", minWidth: 0, maxWidth: "100%", overflow: "hidden" }}
              disabled={!workspaceRoot}
              onClick={() => void openOrCreateWorkspacePolicyFile("ignore")}
              title="Open or create .abliteratedignore SAST suppressions (auto-rescans on save)"
            >
              <FileCode size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">.abliteratedignore</span>
            </button>
          </div>
        </div>

        {/* Defensive Attack-Surface Entrypoint & Sensitive Sink Mapper ("Code Audit Radar") */}
        <div
          style={{
            padding: 8,
            borderRadius: 4,
            background: "var(--bg-canvas)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
            <span className="eyebrow">Attack-Surface &amp; Sink Radar</span>
            <button
              type="button"
              className={`code-action-btn bordered ${radarIncludeTests ? "active" : ""}`}
              aria-pressed={radarIncludeTests}
              aria-label="Include test files in Attack-Surface and Sink Radar scan"
              title="Include __tests__, *.test.*, and *.spec.* files when mapping entrypoints and sinks"
              onClick={() => {
                const next = !radarIncludeTests;
                setRadarIncludeTests(next);
                announce(
                  next ? "Including test files in Audit Radar" : "Excluding test files from Audit Radar",
                  "verbose"
                );
              }}
            >
              <span>Include Tests</span>
            </button>
          </div>

          <button
            ref={radarScanBtnRef}
            type="button"
            className="pill-btn gold-outline"
            style={{ justifyContent: "flex-start" }}
            disabled={!workspaceRoot || scanningRadar}
            title="Map workspace trust-boundary entrypoints and sensitive command, SQL, deserialization, filesystem, SSRF, and unsafe/DOM sinks"
            onClick={() => void handleScanAuditRadar()}
          >
            <Radar size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span className="pill-btn-label">
              {scanningRadar
                ? "Mapping Entrypoints & Sinks…"
                : auditRadarItems.length > 0
                  ? `Re-Scan Entrypoints & Sinks (${auditRadarItems.length})`
                  : "Map Entrypoints & Sinks"}
            </span>
          </button>

          {auditRadarItems.length > 0 && (() => {
            const revPct = Math.min(100, Math.max(0, (auditRadarSummary.reviewed / auditRadarSummary.total) * 100));
            const flagPct = Math.min(
              100 - revPct,
              Math.max(0, (auditRadarSummary.flagged / auditRadarSummary.total) * 100)
            );
            const visibleSlice = filteredRadarItems.slice(0, radarVisibleLimit);
            const hasSavedReviews = auditRadarSummary.reviewed + auditRadarSummary.flagged > 0;
            return (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {/* Coverage progress bar + Checklist export / Reset */}
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <div
                    className="mono"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      flexWrap: "wrap",
                      fontSize: "var(--fs-2xs)",
                      color: "var(--ink-secondary)",
                    }}
                  >
                    <span>
                      Verified <strong style={{ color: "var(--sev-ok)" }}>{auditRadarSummary.reviewed}</strong>/
                      {auditRadarSummary.total} ({auditRadarSummary.reviewedPct}%)
                      {auditRadarSummary.flagged > 0 && (
                        <>
                          {" "}
                          · Flagged <strong style={{ color: "var(--sev-high)" }}>{auditRadarSummary.flagged}</strong>
                        </>
                      )}
                    </span>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="code-action-btn bordered"
                        aria-label="Copy Audit Radar checklist as Markdown"
                        title="Copy defensive Attack-Surface & Sink Audit Checklist (.md) to clipboard"
                        onClick={() => {
                          const wsName = workspaceRoot ? pathBasename(workspaceRoot) : "Workspace";
                          const md = renderAuditRadarMarkdown(auditRadarItems, wsName);
                          void copyTextToClipboard(md).then((ok) => {
                            if (!scannersMountedRef.current) return;
                            pushToast(
                              ok ? "success" : "error",
                              ok ? "Copied Audit Radar Markdown checklist" : "Clipboard write failed"
                            );
                            if (ok) announce("Copied Audit Radar Markdown checklist", "verbose");
                          });
                        }}
                      >
                        <Copy size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Checklist</span>
                      </button>
                      {hasSavedReviews && (
                        <button
                          ref={radarResetReviewsBtnRef}
                          type="button"
                          className={`code-action-btn bordered ${confirmResetRadarReviews ? "active" : ""}`}
                          aria-expanded={confirmResetRadarReviews}
                          aria-controls={confirmResetRadarReviews ? "audit-radar-reset-confirm" : undefined}
                          aria-label="Reset saved Audit Radar review states"
                          title="Reset Verified/Flagged review states for this workspace"
                          onClick={() => setConfirmResetRadarReviews((v) => !v)}
                        >
                          <RotateCcw size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>Reset</span>
                        </button>
                      )}
                    </div>
                  </div>

                  <div
                    role="img"
                    aria-label={`Audit coverage: ${auditRadarSummary.reviewed} of ${auditRadarSummary.total} verified (${auditRadarSummary.reviewedPct}%), ${auditRadarSummary.flagged} flagged, ${auditRadarSummary.unreviewed} unreviewed`}
                    style={{
                      height: "calc(6px * var(--ui-zoom, 1))",
                      borderRadius: 3,
                      background: "var(--border-strong)",
                      overflow: "hidden",
                      display: "flex",
                    }}
                  >
                    {revPct > 0 && (
                      <div style={{ width: `${revPct}%`, height: "100%", background: "var(--sev-ok)" }} />
                    )}
                    {flagPct > 0 && (
                      <div style={{ width: `${flagPct}%`, height: "100%", background: "var(--sev-high)" }} />
                    )}
                  </div>
                </div>

                {confirmResetRadarReviews && (() => {
                  const markCount = auditRadarSummary.reviewed + auditRadarSummary.flagged;
                  return (
                  <div
                    id="audit-radar-reset-confirm"
                    role="alert"
                    onKeyDown={(e) => {
                      if (e.key === "Escape") {
                        e.preventDefault();
                        e.stopPropagation();
                        e.nativeEvent.stopPropagation();
                        setConfirmResetRadarReviews(false);
                        restoreSidebarFocusSafe(
                          () => radarResetReviewsBtnRef.current,
                          () => radarScanBtnRef.current,
                          { guardRef: scannersMountedRef }
                        );
                      }
                    }}
                    style={{
                      padding: "5px 7px",
                      borderRadius: 4,
                      background: "color-mix(in srgb, var(--sev-high) 12%, var(--bg-elevated))",
                      border: "1px solid color-mix(in srgb, var(--sev-high) 40%, transparent)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      flexWrap: "wrap",
                    }}
                  >
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-primary)" }}>
                      Clear {markCount} review {markCount === 1 ? "mark" : "marks"}?
                    </span>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="pill-btn"
                        autoFocus
                        onClick={() => {
                          setConfirmResetRadarReviews(false);
                          restoreSidebarFocusSafe(
                            () => radarResetReviewsBtnRef.current,
                            () => radarScanBtnRef.current,
                            { guardRef: scannersMountedRef }
                          );
                        }}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="pill-btn danger"
                        onClick={() => {
                          if (!workspaceRoot) return;
                          setRadarReviews(clearWorkspaceAuditReviews(workspaceRoot));
                          setConfirmResetRadarReviews(false);
                          announce("Cleared Audit Radar review marks", "verbose");
                          restoreSidebarFocusSafe(
                            () => radarScanBtnRef.current,
                            () => probeToolsBtnRef.current,
                            { guardRef: scannersMountedRef }
                          );
                        }}
                      >
                        Clear
                      </button>
                    </div>
                  </div>
                  );
                })()}

                {/* Category dropdown + Review status filter pills */}
                <Dropdown
                  compact
                  ariaLabel="Filter Audit Radar by category"
                  value={radarCategoryFilter}
                  onChange={(v) => {
                    setRadarCategoryFilter(v as "all" | AuditRadarCategoryId);
                    setRadarVisibleLimit(50);
                  }}
                  options={[
                    { value: "all", label: `All Categories (${auditRadarSummary.total})` },
                    ...AUDIT_RADAR_CATEGORIES.map((c) => ({
                      value: c.id,
                      label: `${c.label} (${auditRadarSummary.byCategory[c.id] ?? 0})`,
                    })),
                  ]}
                />

                <div
                  role="group"
                  aria-label="Filter Audit Radar by review status"
                  style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}
                >
                  {(
                    [
                      { id: "all", label: `All (${auditRadarSummary.total})` },
                      { id: "unreviewed", label: `Todo (${auditRadarSummary.unreviewed})` },
                      { id: "flagged", label: `Flagged (${auditRadarSummary.flagged})` },
                      { id: "reviewed", label: `Verified (${auditRadarSummary.reviewed})` },
                    ] as const
                  ).map((f) => {
                    const active = radarReviewFilter === f.id;
                    return (
                      <button
                        key={f.id}
                        type="button"
                        className={`code-action-btn bordered ${active ? "active" : ""}`}
                        aria-pressed={active}
                        onClick={() => {
                          setRadarReviewFilter(f.id);
                          setRadarVisibleLimit(50);
                          announce(`Showing ${f.label} Audit Radar locations`, "verbose");
                        }}
                      >
                        <span>{f.label}</span>
                      </button>
                    );
                  })}
                </div>

                {/* Bounded scrollable results list */}
                <div
                  role="region"
                  aria-label="Mapped attack-surface entrypoints and sinks"
                  tabIndex={0}
                  style={{
                    maxHeight: "calc(260px * var(--ui-zoom, 1))",
                    overflowY: "auto",
                    display: "flex",
                    flexDirection: "column",
                    gap: 4,
                    padding: 2,
                  }}
                >
                  {visibleSlice.length === 0 ? (
                    <div
                      role="status"
                      className="mono"
                      style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", padding: "6px 4px", textAlign: "center" }}
                    >
                      No mapped locations match the current category and review filters.
                    </div>
                  ) : (
                    visibleSlice.map((item, idx) => (
                      <div
                        key={item.key}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setRadarCtx({
                            x: e.clientX,
                            y: e.clientY,
                            items: [
                              {
                                id: "open",
                                label: `Open ${item.displayRelativePath}:${item.lineNumber}`,
                                icon: <FileCode size={12} />,
                                onSelect: () => void openWorkspaceFileRef(item.confinedPath, item.lineNumber, item.column),
                              },
                              {
                                id: "trace",
                                label: "Audit Sink with Agent (@AUDIT)",
                                icon: <Radar size={12} />,
                                onSelect: () => {
                                  const { chip, tracePrompt } = buildAuditRadarTracePayload(item);
                                  focusAgentStage();
                                  attachContextChip(chip);
                                  seedComposerDraft(tracePrompt);
                                  pushToast("info", `Staged @AUDIT trace for ${item.displayRelativePath}:${item.lineNumber}`);
                                },
                              },
                              {
                                id: "promote-finding",
                                label: "Promote to Security Finding",
                                icon: <ShieldAlert size={12} />,
                                onSelect: () => {
                                  const st = useWorkbenchStore.getState();
                                  const f = st.createFinding();
                                  const title = `Audit Sink (${item.categoryLabel}): ${item.displayRelativePath}:${item.lineNumber}`;
                                  const severity = item.reviewState === "flagged" ? "high" : "medium";
                                  st.updateFinding(f.id, {
                                    title,
                                    severity,
                                    cvss: item.reviewState === "flagged" ? 7.5 : 5.3,
                                    status: "draft",
                                    filePath: item.confinedPath,
                                    lineNumber: item.lineNumber,
                                    description: `Promoted from Attack-Surface & Sink Radar (${item.categoryLabel}):\n${item.snippet}`,
                                    sourceSinkTrace: [`${item.displayRelativePath}:${item.lineNumber} — ${item.snippet}`],
                                    poc: "",
                                    remediation: item.auditGuidance || "",
                                  });
                                  st.openSpecialTab("finding", `finding:${f.id}`, title, {
                                    findingId: f.id,
                                    subtitle: severity.toUpperCase(),
                                  });
                                  pushToast("success", `Promoted ${item.displayRelativePath}:${item.lineNumber} to Finding`);
                                },
                              },
                              {
                                id: "verify",
                                label: item.reviewState === "reviewed" ? "Clear Verified Mark" : "Mark Verified",
                                icon: <Check size={12} />,
                                onSelect: () => handleToggleRadarReview(item, "reviewed", visibleSlice, idx),
                              },
                              {
                                id: "flag",
                                label: item.reviewState === "flagged" ? "Clear Flagged Mark" : "Flag Suspicious",
                                icon: <ShieldAlert size={12} />,
                                onSelect: () => handleToggleRadarReview(item, "flagged", visibleSlice, idx),
                              },
                              { id: "div-1", divider: true },
                              {
                                id: "copy",
                                label: "Copy Path:Line",
                                icon: <Copy size={12} />,
                                onSelect: () => {
                                  void copyTextToClipboard(`${item.displayRelativePath}:${item.lineNumber}`);
                                  pushToast("info", `Copied ${item.displayRelativePath}:${item.lineNumber}`);
                                },
                              },
                            ],
                          });
                        }}
                        style={{
                          padding: "6px 6px",
                          borderRadius: 4,
                          background: "var(--bg-surface)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 3,
                          minWidth: 0,
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4, flexWrap: "wrap" }}>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", minWidth: 0 }}>
                            <span className={`explorer-heat-pill sev-${item.severity}`}>{item.shortLabel}</span>
                            <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                              {item.cwe}
                            </span>
                          </span>
                          {item.reviewState === "reviewed" ? (
                            <span className="explorer-heat-pill sev-ok">Verified</span>
                          ) : item.reviewState === "flagged" ? (
                            <span className="explorer-heat-pill sev-high">Flagged</span>
                          ) : null}
                        </div>

                        <button
                          ref={(el) => {
                            if (el) radarJumpBtnRefs.current[item.key] = el;
                            else delete radarJumpBtnRefs.current[item.key];
                          }}
                          type="button"
                          className="search-hit-row"
                          aria-label={`Jump to ${item.shortLabel} in ${item.displayRelativePath} at line ${item.lineNumber}`}
                          title={`${item.displayRelativePath}:${item.lineNumber} — ${item.auditGuidance}`}
                          onClick={() => {
                            void openWorkspaceFileRef(item.confinedPath, item.lineNumber, item.column).then((ok) => {
                              if (ok) {
                                announce(
                                  `Opened ${item.displayRelativePath} line ${item.lineNumber}`,
                                  "verbose"
                                );
                              }
                            });
                          }}
                          style={{
                            border: "none",
                            borderRadius: 3,
                            padding: "2px 4px",
                            margin: "0 -2px",
                            textAlign: "left",
                            cursor: "pointer",
                            minWidth: 0,
                          }}
                        >
                          <div
                            className="mono"
                            style={{
                              display: "flex",
                              alignItems: "center",
                              minWidth: 0,
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-primary)",
                            }}
                          >
                            <span
                              style={{
                                minWidth: 0,
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {item.displayRelativePath}
                            </span>
                            <span style={{ color: "var(--accent-gold)", fontWeight: 600, flexShrink: 0 }}>
                              :{item.lineNumber}
                            </span>
                          </div>
                          <div
                            className="mono"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-secondary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {item.snippet}
                          </div>
                        </button>

                        <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap", marginTop: 1 }}>
                          <button
                            type="button"
                            className={`code-action-btn bordered ${item.reviewState === "reviewed" ? "active" : ""}`}
                            aria-pressed={item.reviewState === "reviewed"}
                            aria-label={`Verified safe status for ${item.displayFileName} line ${item.lineNumber}`}
                            title="Mark verified safe (persisted per workspace)"
                            onClick={() => handleToggleRadarReview(item, "reviewed", visibleSlice, idx)}
                          >
                            <Check size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Verify</span>
                          </button>
                          <button
                            type="button"
                            className={`code-action-btn bordered ${item.reviewState === "flagged" ? "active" : ""}`}
                            aria-pressed={item.reviewState === "flagged"}
                            aria-label={`Flag for deep audit on ${item.displayFileName} line ${item.lineNumber}`}
                            title="Flag for deep source-to-sink trace (persisted per workspace)"
                            onClick={() => handleToggleRadarReview(item, "flagged", visibleSlice, idx)}
                          >
                            <AlertTriangle size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Flag</span>
                          </button>
                          <button
                            type="button"
                            className="code-action-btn bordered"
                            aria-label={`Attach ${item.displayFileName} line ${item.lineNumber} to Agent for defensive taint trace`}
                            title="Attach quarantined @AUDIT chip & draft read-only source→sink verification prompt in Agent Dock"
                            onClick={() => {
                              const { chip, tracePrompt } = buildAuditRadarTracePayload(item);
                              attachContextChip(chip);
                              focusAgentStage();
                              seedComposerDraft(tracePrompt);
                              pushToast("info", `Attached ${chip.label} and drafted trace prompt`);
                              announce(`Attached ${item.displayFileName} line ${item.lineNumber} to Agent composer`, "verbose");
                            }}
                          >
                            <Bot size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Trace with Agent</span>
                          </button>
                        </div>
                      </div>
                    ))
                  )}

                  {filteredRadarItems.length > radarVisibleLimit && (
                    <button
                      type="button"
                      className="pill-btn"
                      style={{ justifyContent: "center" }}
                      onClick={() => {
                        const firstNewKey = filteredRadarItems[radarVisibleLimit]?.key ?? null;
                        setRadarVisibleLimit((n) => n + 50);
                        restoreSidebarFocusSafe(
                          () => (firstNewKey ? radarJumpBtnRefs.current[firstNewKey] : radarScanBtnRef.current),
                          () => radarScanBtnRef.current,
                          { onlyIfDropped: true, guardRef: scannersMountedRef }
                        );
                      }}
                    >
                      <span>Show More ({filteredRadarItems.length - radarVisibleLimit} remaining)</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })()}

          {radarHasScanned && auditRadarItems.length === 0 && !scanningRadar && (
            <div
              role="status"
              className="mono"
              style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", padding: "4px 2px" }}
            >
              No matching entrypoints or sensitive sinks detected under current test-exclusion settings.
            </div>
          )}
        </div>

        {/* Structured CLI Scanner Runner (RoE-Gated + Scrubbed Env -> Tool Runs) */}
        <div
          style={{
            padding: 8,
            borderRadius: 4,
            background: "var(--bg-canvas)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          {(() => {
            const toolStatusMap = new Map(
              detectedTools.map((dt) => [dt.id.toLowerCase(), dt])
            );
            const selectedToolMeta = toolStatusMap.get(scannerProfile);
            const badgeFor = (id: string, base: string) => {
              const dt = toolStatusMap.get(id);
              if (!dt) return base;
              return `${dt.installed ? "✓ " : "○ "}${base}`;
            };
            const targetUrlCandidate = scannerTarget.trim()
              ? /^https?:\/\//i.test(scannerTarget.trim())
                ? scannerTarget.trim()
                : `https://${scannerTarget.trim()}`
              : "";
            return (
              <>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                  <div className="eyebrow">Structured CLI Scanner Profile</div>
                  {selectedToolMeta && (
                    <span
                      title={selectedToolMeta.resolvedPath ?? "Scanner binary not installed"}
                      style={{
                        fontSize: "var(--fs-2xs)",
                        color: selectedToolMeta.installed ? "var(--sev-ok)" : "var(--sev-medium)",
                      }}
                    >
                      {selectedToolMeta.installed ? "Installed" : "Not installed"}
                    </span>
                  )}
                </div>
                <Dropdown
                  compact
                  ariaLabel="Structured CLI scanner profile"
                  value={scannerProfile}
                  onChange={(v) => setScannerProfile(v as typeof scannerProfile)}
                  options={[
                    { value: "semgrep", label: badgeFor("semgrep", "Semgrep (SAST)") },
                    { value: "gitleaks", label: badgeFor("gitleaks", "Gitleaks (secrets)") },
                    { value: "trivy", label: badgeFor("trivy", "Trivy (dependencies & IaC)") },
                    { value: "slither", label: badgeFor("slither", "Slither (Solidity / EVM)") },
                    { value: "aderyn", label: badgeFor("aderyn", "Aderyn (Solidity AST)") },
                    { value: "forge", label: badgeFor("forge", "Forge Test (Foundry fuzz/inv)") },
                    { value: "echidna", label: badgeFor("echidna", "Echidna (EVM property fuzzer)") },
                    { value: "medusa", label: badgeFor("medusa", "Medusa (parallel EVM fuzzer)") },
                    { value: "halmos", label: badgeFor("halmos", "Halmos (EVM symbolic tests)") },
                    { value: "anchor", label: badgeFor("anchor", "Anchor Test (Solana)") },
                    { value: "kani", label: badgeFor("kani", "Kani (Rust formal verifier)") },
                    { value: "sui", label: badgeFor("sui", "Sui Move Test") },
                    { value: "aptos", label: badgeFor("aptos", "Aptos Move Test / Prover") },
                    { value: "snforge", label: badgeFor("snforge", "Starknet Foundry (Cairo)") },
                    { value: "cosmwasm-check", label: badgeFor("cosmwasm-check", "CosmWasm Check") },
                    { value: "nmap", label: badgeFor("nmap", "Nmap (port scan)") },
                    { value: "nuclei", label: badgeFor("nuclei", "Nuclei (templates)") },
                    { value: "httpx", label: badgeFor("httpx", "httpx (HTTP probe)") },
                    { value: "subfinder", label: badgeFor("subfinder", "Subfinder (subdomains)") },
                    { value: "katana", label: badgeFor("katana", "Katana (web crawl)") },
                  ]}
                />
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <button
                    type="button"
                    className={`code-action-btn ${scannerOptionsOpen ? "gold" : ""}`}
                    onClick={() => setScannerOptionsOpen((v) => !v)}
                  >
                    {scannerOptionsOpen ? "Hide Options" : "Scanner Options…"}
                  </button>
                </div>
                {scannerOptionsOpen && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 5, padding: 6, borderRadius: 4, background: "var(--bg-surface)", border: "1px solid var(--border-hairline)" }}>
                    {scannerProfile === "nmap" && (
                      <>
                        <input
                          type="text"
                          className="field-input mono"
                          placeholder="Ports (e.g. 80,443,8080-8090)"
                          value={scannerExtraPorts}
                          onChange={(e) => setScannerExtraPorts(e.target.value)}
                        />
                        <ToggleSwitch checked={scannerServiceDetect} onChange={setScannerServiceDetect} label="Service version detection (-sV)" />
                      </>
                    )}
                    {scannerProfile === "nuclei" && (
                      <input
                        type="text"
                        className="field-input mono"
                        placeholder="Template tags/paths (e.g. cve,misconfig,exposure)"
                        value={scannerNucleiTags}
                        onChange={(e) => setScannerNucleiTags(e.target.value)}
                      />
                    )}
                    {scannerProfile === "semgrep" && (
                      <input
                        type="text"
                        className="field-input mono"
                        placeholder="Semgrep config (auto, p/security-audit, …)"
                        value={scannerSemgrepConfig}
                        onChange={(e) => setScannerSemgrepConfig(e.target.value)}
                      />
                    )}
                    {scannerProfile === "gitleaks" && (
                      <ToggleSwitch checked={scannerScanGit} onChange={setScannerScanGit} label="Scan full Git commit history" />
                    )}
                    <label style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, fontSize: "var(--fs-2xs)" }}>
                      <span className="eyebrow">Timeout (s)</span>
                      <input
                        type="number"
                        min={10}
                        max={600}
                        className="field-input mono"
                        style={{ width: 72 }}
                        value={scannerTimeoutSecs}
                        onChange={(e) => setScannerTimeoutSecs(e.target.value)}
                      />
                    </label>
                  </div>
                )}
                {isNetworkScannerProfile && (
                  <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
                    <input
                      type="text"
                      className="field-input"
                      style={{ flex: 1, minWidth: 0 }}
                      aria-label="Scanner network target"
                      placeholder="Target host or URL (checked against Scope Rules)"
                      value={scannerTarget}
                      onChange={(e) => setScannerTarget(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !isImeComposing(e) && !runningCli) {
                          e.preventDefault();
                          void handleRunStructuredCli();
                        }
                      }}
                    />
                    {targetUrlCandidate && (
                      <button
                        type="button"
                        className="code-action-btn"
                        title={`Open ${targetUrlCandidate} in HTTP Repeater`}
                        onClick={() => {
                          setRepeaterDraft({ method: "GET", url: targetUrlCandidate });
                          openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                            subtitle: scannerTarget.trim(),
                          });
                        }}
                      >
                        → Repeater
                      </button>
                    )}
                  </div>
                )}
              </>
            );
          })()}
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              ref={runCliBtnRef}
              type="button"
              className="pill-btn gold-outline"
              style={{ justifyContent: "center", flex: 1 }}
              disabled={runningCli || !workspaceRoot}
              title={
                !workspaceRoot
                  ? "Open a workspace folder before running CLI scanners"
                  : `Run ${scannerProfile} → Tool Runs`
              }
              onClick={handleRunStructuredCli}
            >
              <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">
                {runningCli
                  ? `Running ${activeScannerRun?.toolId ?? scannerProfile}…`
                  : !workspaceRoot
                    ? "Open Workspace to Scan"
                    : `Run ${scannerProfile} → Tool Runs`}
              </span>
            </button>
            {runningCli && (
              <button
                type="button"
                className="pill-btn danger"
                onClick={() => {
                  void ipc.cancelActiveScanners();
                  pushToast("info", "Cancelling active scanner process…");
                }}
              >
                <Square size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Stop</span>
              </button>
            )}
            {!runningCli && lastScannerResult && (
              <button
                type="button"
                className="pill-btn"
                title="Clear last CLI scanner output summary"
                onClick={() => clearScannerOutput()}
              >
                Clear Output
              </button>
            )}
          </div>
          {lastScannerResult && (
            <div
              role="status"
              className="mono"
              style={{
                padding: "5px 7px",
                borderRadius: 4,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                fontSize: "var(--fs-2xs)",
                color: lastScannerResult.error ? "var(--sev-high)" : "var(--ink-secondary)",
                overflowWrap: "anywhere",
              }}
            >
              Last run ({lastScannerResult.toolId}): {lastScannerResult.rows.length} row
              {lastScannerResult.rows.length === 1 ? "" : "s"} · {lastScannerResult.durationMs}ms
              {lastScannerResult.partial ? " (partial)" : ""}
              {lastScannerResult.error ? ` · ${lastScannerResult.error}` : ""}
            </div>
          )}
          {scannerBlockedHost && (
            <button
              type="button"
              className="pill-btn gold-outline"
              style={{ justifyContent: "center" }}
              onClick={() => {
                const host = scannerBlockedHost;
                addScopeRule(host, "allow", `Allowed for ${scannerProfile} CLI scanner`);
                setScannerBlockedHost(null);
                pushToast("success", `Added ${host} to Rules of Engagement scope`);
                void handleRunStructuredCli();
              }}
            >
              <Shield size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Allow {scannerBlockedHost} in Scope &amp; Retry</span>
            </button>
          )}
        </div>

        {/* Sandbox & Local CLI Toolchain moved canonically to Settings → Advanced & Diagnostics */}
        <button
          type="button"
          className="pill-btn"
          style={{ justifyContent: "space-between", width: "100%" }}
          onClick={() => useWorkbenchStore.getState().openSettingsAtSection("system")}
        >
          <span>Sandbox &amp; Local CLI Toolchain</span>
          <span className="mono" style={{ color: "var(--ink-muted)", fontSize: "var(--fs-2xs)" }}>
            Settings →
          </span>
        </button>
      </div>
      <ContextMenu
        open={Boolean(radarCtx)}
        x={radarCtx?.x ?? 0}
        y={radarCtx?.y ?? 0}
        items={radarCtx?.items ?? []}
        onClose={() => setRadarCtx(null)}
        ariaLabel="Attack-Surface Radar actions"
      />
    </>
  );
};

export const PrimarySidebar: React.FC = () => {
  const { activeView, leftWidth } = useWorkbenchStore(
    useShallow((s) => ({
      activeView: s.activeView,
      leftWidth: s.leftWidth,
    }))
  );
  // Lazy-mount visited sidebar views and hide inactive views with `display: none` so Explorer
  // tree state, Search queries, Git commit drafts, Scope/Findings forms, HTTPQL filters, and
  // in-flight CLI scanner runs survive every rail switch cleanly!
  const [visitedViews, setVisitedViews] = useState<Record<string, boolean>>(() => ({
    [activeView]: true,
  }));
  useEffect(() => {
    setVisitedViews((prev) => (prev[activeView] ? prev : { ...prev, [activeView]: true }));
  }, [activeView]);

  const panelStyle = (view: string): React.CSSProperties => ({
    display: activeView === view ? "flex" : "none",
    flexDirection: "column",
    flex: 1,
    minHeight: 0,
    minWidth: 0,
    overflow: "hidden",
  });

  return (
    <aside className="sidebar-pane" style={{ width: leftWidth }} aria-label="Primary Sidebar">
      {visitedViews.workspaces && (
        <div style={panelStyle("workspaces")} aria-hidden={activeView !== "workspaces"}>
          <WorkspaceTreeRail host="ide" active={activeView === "workspaces"} />
        </div>
      )}
      {visitedViews.explorer && (
        <div style={panelStyle("explorer")} aria-hidden={activeView !== "explorer"}>
          <ExplorerView />
        </div>
      )}
      {visitedViews.search && (
        <div style={panelStyle("search")} aria-hidden={activeView !== "search"}>
          <SearchView />
        </div>
      )}
      {visitedViews.git && (
        <div style={panelStyle("git")} aria-hidden={activeView !== "git"}>
          <GitView />
        </div>
      )}
      {visitedViews.engagement && (
        <div style={panelStyle("engagement")} aria-hidden={activeView !== "engagement"}>
          <EngagementView />
        </div>
      )}
      {visitedViews.http && (
        <div style={panelStyle("http")} aria-hidden={activeView !== "http"}>
          <HttpSidebarView />
        </div>
      )}
      {visitedViews.scanners && (
        <div style={panelStyle("scanners")} aria-hidden={activeView !== "scanners"}>
          <ScannersView />
        </div>
      )}
    </aside>
  );
};
