// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import Editor, { DiffEditor, useMonaco } from "@monaco-editor/react";
import { parseRepeaterPasteInput } from "@/lib/repeaterPaste";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowLeftRight,
  ArrowRight,
  Bookmark,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Clock,
  Columns2,
  Copy,
  ExternalLink,
  FileCode,
  FileDiff,
  FolderOpen,
  GitCompare,
  Globe,
  History,
  Image as ImageIcon,
  Layers,
  LayoutGrid,
  ListTree,
  Minus,
  Paperclip,
  Pencil,
  Pin,
  PinOff,
  Play,
  Bot,
  MessageSquare,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import { THEMES, buildMonacoTheme, mergeCustomOverridesIntoPalette } from "@abliterated/theme";
import type { FuzzResultRow, GitFileCommitEntry, IntentNode, Severity } from "@abliterated/contracts";
import { isPathInReadOnlyMount, useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { ipc, isTauriRuntime, type GitBlameLine, type RoleSessionSummary, type SymbolReference, type WorkspaceSymbol } from "@/lib/ipc";
import {
  decodeMonacoModelUri,
  isVirtualDiffPath,
  pathBasename,
  pathsEqualCrossPlatform,
  relativeToRoot,
  resolvePathWithinRoot,
  resolvePathWithinWorkspace,
  resolvePathWithinWorkspaceOrMounts,
  toMonacoFileUri,
} from "@/lib/pathUtils";
import { isImeComposing } from "@/lib/ime";
import {
  formatEditorNavLabel,
  peekEffectiveEditorNavBack,
  peekEditorNavForward,
} from "@/lib/editorNavigation";
import { buildSastIgnoreEdit } from "@/lib/sastQuickFix";
import {
  formatBlameAgentContext,
  formatBlameIsoDate,
  formatInlineBlameLabel,
  formatRelativeBlameTime,
  summarizeBlameLines,
} from "@/lib/gitBlame";
import {
  computeGitDiffHunks,
  findAdjacentGitHunk,
  formatGitHunkAgentContext,
  formatGitHunkPatch,
  revertGitDiffHunk,
  type GitDiffHunk,
} from "@/lib/gitHunkPeek";
import {
  buildWorkspaceIgnoreEntry,
  findAdjacentWorkspaceDiagnostic,
  formatDiagnosticAgentContext,
  hasExistingInlineSastSuppression,
  isHighOrCriticalSeverity,
  orderWorkspaceDiagnostics,
  type ProblemSeverityFilter,
} from "@/lib/problemNav";
import { formatChordForDisplay, resolveChord } from "@/lib/keybindings";
import { isMacPlatform, revealInFileManagerLabel } from "@/lib/platform";
import {
  CVSS31_METRIC_GROUPS,
  DEFAULT_CVSS31_METRICS,
  computeCvss31,
  parseCvss31Vector,
  type Cvss31Metrics,
} from "@/lib/cvss31";
import {
  GRAPH_NODE_H,
  GRAPH_NODE_W,
  computeGraphBounds,
  exportGraphToJson,
  exportGraphToMermaid,
  layoutIntentGraph,
  wouldCreateCycle,
} from "@/lib/graphLayout";
import {
  extractDocumentSymbols,
  filterDocumentSymbols,
  findActiveSymbolAtLine,
  type DocumentSymbol,
} from "@/lib/symbolOutline";
import {
  buildSymbolPeekItems,
  extractIdentifierAtPosition,
  filterSymbolPeekItems,
  formatSymbolPeekAgentContext,
  isValidSymbolIdentifier,
  type SymbolPeekFilterTab,
  type SymbolPeekItem,
} from "@/lib/symbolPeek";
import {
  extractBearerJwt,
  formatAsCurl,
  formatAsHttpie,
  formatAsJsFetch,
  formatAsPowerShellCurl,
  formatAsPythonRequests,
  parseHeadersText,
} from "@/lib/httpExport";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { buildFindingContextChip } from "@/lib/contextChips";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";
import { buildUnifiedDiffPatch, computeLineDiffStats } from "@/lib/diffStats";
import { loadWorkspaceRecentFiles } from "@/lib/recentFiles";
import { clampLineToBuffer, loadWorkspaceBookmarks } from "@/lib/bookmarks";
import { lintWorkspacePolicyBuffer } from "@/lib/policyAndReports";
import {
  canReorderTabs,
  getCloseOthersCandidates,
  getCloseSavedCandidates,
  getCloseToRightCandidates,
} from "@/lib/tabManagement";
import { Dropdown, ToggleSwitch } from "@/components/ui/Controls";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function createRetryableLazy<T extends React.ComponentType<any>>(
  loader: () => Promise<{ default: T }>
) {
  let Current = React.lazy(loader);
  return {
    getComponent: () => Current,
    reset: () => {
      Current = React.lazy(loader);
    },
  };
}

const lazySettingsHandle = createRetryableLazy(() =>
  import("@/features/settings/SettingsPage").then((m) => ({ default: m.SettingsPage }))
);
const lazySwarmHandle = createRetryableLazy(() =>
  import("@/features/workbench/SwarmWorkspaceView").then((m) => ({ default: m.SwarmWorkspaceView }))
);
const lazyTelemetryHandle = createRetryableLazy(() =>
  import("@/features/workbench/TelemetryHubView").then((m) => ({ default: m.TelemetryHubView }))
);

const WorkbenchLazyFallback: React.FC<{ label: string }> = ({ label }) => (
  <div
    role="status"
    aria-live="polite"
    className="mono"
    style={{
      flex: 1,
      minHeight: 0,
      minWidth: 0,
      display: "flex",
      overflowY: "auto",
      padding: 16,
      background: "var(--bg-canvas)",
      color: "var(--ink-muted)",
      fontSize: "var(--fs-xs)",
    }}
  >
    <div
      style={{
        margin: "auto 0",
        width: "100%",
        textAlign: "center",
        overflowWrap: "anywhere",
      }}
    >
      Loading {label}…
    </div>
  </div>
);

function isDroppedFocusElement(ae: Element | null): boolean {
  if (!ae || ae === document.body || !document.contains(ae)) return true;
  if (Boolean((ae as HTMLButtonElement).disabled)) return true;
  return (ae as HTMLElement).getClientRects().length === 0;
}

interface LazyViewBoundaryProps {
  label: string;
  onRetryReset: () => void;
  renderContent: () => React.ReactNode;
}

interface LazyViewBoundaryState {
  hasError: boolean;
  retryKey: number;
}

class LazyViewBoundary extends React.Component<LazyViewBoundaryProps, LazyViewBoundaryState> {
  state: LazyViewBoundaryState = { hasError: false, retryKey: 0 };
  private mounted = false;
  private focusRafId: number | null = null;
  private retryBtnRef = React.createRef<HTMLButtonElement>();

  static getDerivedStateFromError(): Partial<LazyViewBoundaryState> {
    return { hasError: true };
  }

  componentDidMount(): void {
    this.mounted = true;
    if (this.state.hasError) {
      this.rescueFocusToRetryButton();
    }
  }

  componentDidUpdate(_prevProps: LazyViewBoundaryProps, prevState: LazyViewBoundaryState): void {
    if (!prevState.hasError && this.state.hasError) {
      this.rescueFocusToRetryButton();
    }
  }

  componentWillUnmount(): void {
    this.mounted = false;
    if (this.focusRafId !== null) {
      cancelAnimationFrame(this.focusRafId);
      this.focusRafId = null;
    }
    if (this.state.hasError) {
      this.props.onRetryReset();
    }
  }

  private rescueFocusToRetryButton(): void {
    if (this.focusRafId !== null) {
      cancelAnimationFrame(this.focusRafId);
    }
    this.focusRafId = requestAnimationFrame(() => {
      this.focusRafId = null;
      if (!this.mounted || !this.state.hasError) return;
      if (isDroppedFocusElement(document.activeElement)) {
        const btn = this.retryBtnRef.current;
        if (btn && document.contains(btn) && btn.getClientRects().length > 0) {
          btn.focus();
        }
      }
    });
  }

  private handleRetry = () => {
    if (this.focusRafId !== null) {
      cancelAnimationFrame(this.focusRafId);
      this.focusRafId = null;
    }
    this.props.onRetryReset();
    useWorkbenchStore.getState().announce(`Retrying ${this.props.label}`, "verbose");
    this.setState(
      (prev) => ({ hasError: false, retryKey: prev.retryKey + 1 }),
      () => {
        this.focusRafId = requestAnimationFrame(() => {
          this.focusRafId = null;
          if (!this.mounted) return;
          if (isDroppedFocusElement(document.activeElement)) {
            const candidates = document.querySelectorAll<HTMLElement>(
              '.tab-item-btn[aria-selected="true"], .workbench-area button:not(:disabled), .titlebar button:not(:disabled)'
            );
            for (const el of Array.from(candidates)) {
              if (document.contains(el) && el.getClientRects().length > 0) {
                el.focus();
                break;
              }
            }
          }
        });
      }
    );
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          style={{
            flex: 1,
            minHeight: 0,
            minWidth: 0,
            display: "flex",
            overflowY: "auto",
            padding: 16,
            background: "var(--bg-canvas)",
            color: "var(--ink-primary)",
            fontSize: "var(--fs-xs)",
          }}
        >
          <div
            style={{
              margin: "auto 0",
              width: "100%",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              gap: 10,
              textAlign: "center",
              overflowWrap: "anywhere",
            }}
          >
            <div
              style={{
                display: "inline-flex",
                alignItems: "center",
                justifyContent: "center",
                flexWrap: "wrap",
                gap: 6,
                maxWidth: "100%",
              }}
            >
              <AlertTriangle
                size={14}
                aria-hidden="true"
                style={{ color: "var(--sev-critical)", flexShrink: 0 }}
              />
              <span>Could not load {this.props.label}.</span>
            </div>
            <button
              ref={this.retryBtnRef}
              type="button"
              className="pill-btn"
              onClick={this.handleRetry}
              style={{ maxWidth: "100%" }}
            >
              <RefreshCw size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span className="pill-btn-label">Retry Loading {this.props.label}</span>
            </button>
          </div>
        </div>
      );
    }
    return (
      <React.Suspense
        key={this.state.retryKey}
        fallback={<WorkbenchLazyFallback label={this.props.label} />}
      >
        {this.props.renderContent()}
      </React.Suspense>
    );
  }
}

const HTTP_METHODS = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
  "HEAD",
  "TRACE",
  "CONNECT",
  "PROPFIND",
  "PROPPATCH",
  "MKCOL",
  "COPY",
  "MOVE",
].map((m) => ({
  value: m,
  label: m,
}));

const DECODER_OPS = [
  { value: "jwt_decode", label: "JWT Decode (Pretty)" },
  { value: "base64_decode", label: "Base64 Decode" },
  { value: "base64_encode", label: "Base64 Encode" },
  { value: "url_decode", label: "URL Decode" },
  { value: "url_encode", label: "URL Encode" },
  { value: "html_decode", label: "HTML Entity Decode" },
  { value: "html_encode", label: "HTML Entity Encode" },
  { value: "unicode_unescape", label: "Unicode Unescape (\\uXXXX)" },
  { value: "unicode_escape", label: "Unicode Escape (\\uXXXX)" },
  { value: "hex_decode", label: "Hex Decode" },
  { value: "hex_encode", label: "Hex Encode" },
  { value: "sha256", label: "SHA-256 Hash" },
  { value: "keccak256", label: "Web3: Keccak-256 Hash" },
  { value: "evm_selector", label: "Web3: EVM 4-Byte Selector" },
  { value: "evm_decode_hex", label: "Web3: EVM Hex / ABI Word Decode" },
  { value: "eip55_checksum", label: "Web3: EIP-55 Address Checksum" },
  { value: "base58_decode", label: "Web3: Base58 Decode (Solana)" },
  { value: "base58_encode", label: "Web3: Base58 Encode (Solana)" },
  { value: "anchor_discriminator", label: "Web3: Anchor 8-Byte Discriminator" },
];

function toSafeDomId(raw: string): string {
  return raw.replace(/[^A-Za-z0-9_-]/g, "_");
}

function useSafeFocusRestore() {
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
      primary: HTMLElement | boolean | null | undefined | (() => HTMLElement | boolean | null | undefined),
      fallback?: (() => HTMLElement | null | undefined | void) | HTMLElement | null | undefined,
      opts?: { onlyIfDropped?: boolean; guardRef?: React.MutableRefObject<boolean> }
    ): void => {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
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
            document.contains(active) &&
            !(active as HTMLButtonElement).disabled &&
            active.getClientRects().length > 0
          ) {
            return;
          }
        }
        const canFocus = (node: HTMLElement | boolean | void | null | undefined): node is HTMLElement =>
          Boolean(
            node &&
              typeof node === "object" &&
              document.contains(node) &&
              !(node as HTMLButtonElement).disabled &&
              node.getClientRects().length > 0
          );
        const el = typeof primary === "function" ? primary() : primary;
        if (el === true) return;
        if (canFocus(el)) {
          el.focus();
          return;
        }
        const fb = typeof fallback === "function" ? fallback() : fallback;
        if (canFocus(fb)) {
          fb.focus();
        }
      });
    },
    []
  );
}

/* ---------------- Multi-Tab HTTP Repeater + Collapsible Rust Decoder Tab ---------------- */
const RepeaterAndDecoderView: React.FC = () => {
  const restoreFocusSafe = useSafeFocusRestore();
  const {
    workspaceRoot,
    repeaterDraft,
    repeaterTabs,
    activeRepeaterTabId,
    setRepeaterDraft,
    selectRepeaterTab,
    addRepeaterTab,
    closeRepeaterTab,
    setRepeaterTabResponse,
    settings,
    proxyRunning,
    activeProxyAddr,
    proxyMitmEnabled,
    proxyIntercepting,
    interceptQueue,
    proxyPoolSnapshot,
    toggleProxyRunning,
    toggleProxyMitm,
    toggleProxyIntercepting,
    resolveInterceptedRequest,
    setShellMode,
    setBottomOpen,
    setActiveBottomTab,
    pendingDecoderSeed,
    clearPendingDecoderSeed,
    addScopeRule,
    createFinding,
    promoteAndOpenFinding,
    updateFinding,
    openSpecialTab,
    openDiffTab,
    httpRecords,
    sharedHttpqlFilter,
    setSharedHttpqlFilter,
    loadIntoRepeater,
    attachContextChip,
    openSettingsAtSection,
    addAuditLog,
    repeaterSending,
    sendActiveRepeaterRequest,
    fuzzRunning,
    fuzzPayloadsText,
    fuzzResults,
    fuzzStatusMsg,
    setFuzzPayloadsText,
    runFuzzBatchInStore,
    cancelFuzzBatchInStore,
    clearFuzzResults,
    decoderInput,
    decoderOutput,
    decoderOp,
    setDecoderState,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      repeaterDraft: s.repeaterDraft,
      repeaterTabs: s.repeaterTabs,
      activeRepeaterTabId: s.activeRepeaterTabId,
      setRepeaterDraft: s.setRepeaterDraft,
      selectRepeaterTab: s.selectRepeaterTab,
      addRepeaterTab: s.addRepeaterTab,
      closeRepeaterTab: s.closeRepeaterTab,
      setRepeaterTabResponse: s.setRepeaterTabResponse,
      settings: s.settings,
      proxyRunning: s.proxyRunning,
      activeProxyAddr: s.activeProxyAddr,
      proxyMitmEnabled: s.proxyMitmEnabled,
      proxyIntercepting: s.proxyIntercepting,
      interceptQueue: s.interceptQueue,
      proxyPoolSnapshot: s.proxyPoolSnapshot,
      toggleProxyRunning: s.toggleProxyRunning,
      toggleProxyMitm: s.toggleProxyMitm,
      toggleProxyIntercepting: s.toggleProxyIntercepting,
      resolveInterceptedRequest: s.resolveInterceptedRequest,
      setShellMode: s.setShellMode,
      setBottomOpen: s.setBottomOpen,
      setActiveBottomTab: s.setActiveBottomTab,
      pendingDecoderSeed: s.pendingDecoderSeed,
      clearPendingDecoderSeed: s.clearPendingDecoderSeed,
      addScopeRule: s.addScopeRule,
      createFinding: s.createFinding,
      promoteAndOpenFinding: s.promoteAndOpenFinding,
      updateFinding: s.updateFinding,
      openSpecialTab: s.openSpecialTab,
      openDiffTab: s.openDiffTab,
      httpRecords: s.httpRecords,
      sharedHttpqlFilter: s.sharedHttpqlFilter,
      setSharedHttpqlFilter: s.setSharedHttpqlFilter,
      loadIntoRepeater: s.loadIntoRepeater,
      attachContextChip: s.attachContextChip,
      openSettingsAtSection: s.openSettingsAtSection,
      addAuditLog: s.addAuditLog,
      repeaterSending: s.repeaterSending,
      sendActiveRepeaterRequest: s.sendActiveRepeaterRequest,
      fuzzRunning: s.fuzzRunning,
      fuzzPayloadsText: s.fuzzPayloadsText,
      fuzzResults: s.fuzzResults,
      fuzzStatusMsg: s.fuzzStatusMsg,
      setFuzzPayloadsText: s.setFuzzPayloadsText,
      runFuzzBatchInStore: s.runFuzzBatchInStore,
      cancelFuzzBatchInStore: s.cancelFuzzBatchInStore,
      clearFuzzResults: s.clearFuzzResults,
      decoderInput: s.decoderInput,
      decoderOutput: s.decoderOutput,
      decoderOp: s.decoderOp,
      setDecoderState: s.setDecoderState,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const activeRep = repeaterTabs.find((t) => t.id === activeRepeaterTabId) ?? repeaterTabs[0];

  const parsedHeaders = parseHeadersText(repeaterDraft.headersText);
  const detectedJwt = extractBearerJwt(parsedHeaders);

  const handleCopyExport = (kind: "curl" | "powershell" | "python" | "fetch" | "httpie") => {
    const text =
      kind === "curl"
        ? formatAsCurl(repeaterDraft.method, repeaterDraft.url, parsedHeaders, repeaterDraft.body)
        : kind === "powershell"
          ? formatAsPowerShellCurl(repeaterDraft.method, repeaterDraft.url, parsedHeaders, repeaterDraft.body)
          : kind === "python"
            ? formatAsPythonRequests(repeaterDraft.method, repeaterDraft.url, parsedHeaders, repeaterDraft.body)
            : kind === "httpie"
              ? formatAsHttpie(repeaterDraft.method, repeaterDraft.url, parsedHeaders, repeaterDraft.body)
              : formatAsJsFetch(repeaterDraft.method, repeaterDraft.url, parsedHeaders, repeaterDraft.body);
    const label =
      kind === "curl"
        ? "cURL"
        : kind === "powershell"
          ? "PowerShell curl.exe"
          : kind === "python"
            ? "Python requests"
            : kind === "httpie"
              ? "HTTPie"
              : "JS fetch";
    void copyTextToClipboard(text).then((ok) => {
      if (mountedRef.current) {
        const msg = ok ? `Copied request as ${label}` : "Clipboard write failed";
        pushToast(ok ? "success" : "error", msg);
        announce(msg, "verbose");
      }
    });
  };

  const handlePrettyRequestJson = () => {
    try {
      const parsed = JSON.parse(repeaterDraft.body);
      setRepeaterDraft({ body: JSON.stringify(parsed, null, 2) });
      pushToast("info", "Formatted JSON request body");
      announce("Formatted JSON request body", "verbose");
    } catch {
      pushToast("info", "Request body is not valid JSON");
      announce("Request body is not valid JSON", "verbose");
    }
  };

  const enforceScope = activeRep?.enforceScope ?? true;
  const allowInsecureTls = activeRep?.allowInsecureTls ?? Boolean(settings.proxyAllowInsecureTls);
  const followRedirects = Boolean(activeRep?.followRedirects);
  const preserveRawPath = Boolean(activeRep?.preserveRawPath);
  const http1Only = Boolean(activeRep?.http1Only);
  const setEnforceScope = (v: boolean) => setRepeaterDraft({ enforceScope: v });
  const setAllowInsecureTls = (v: boolean) => setRepeaterDraft({ allowInsecureTls: v });
  const setFollowRedirects = (v: boolean) => setRepeaterDraft({ followRedirects: v });
  const setPreserveRawPath = (v: boolean) => setRepeaterDraft({ preserveRawPath: v });
  const setHttp1Only = (v: boolean) => setRepeaterDraft({ http1Only: v });
  const [historyOpen, setHistoryOpen] = useState(false);
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);
  const [historyViewMode, setHistoryViewMode] = useState<"raw" | "headers" | "body" | "hex">("raw");
  const [historyHttpqlMatches, setHistoryHttpqlMatches] = useState<Set<string> | null>(null);
  const [historyHttpqlError, setHistoryHttpqlError] = useState<string | null>(null);

  useEffect(() => {
    if (!historyOpen) return;
    const q = sharedHttpqlFilter.trim();
    if (!q) {
      setHistoryHttpqlMatches(null);
      setHistoryHttpqlError(null);
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      ipc
        .filterHttpql(httpRecords, q)
        .then((ids) => {
          if (!cancelled) {
            setHistoryHttpqlMatches(new Set(ids));
            setHistoryHttpqlError(null);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setHistoryHttpqlMatches(null);
            setHistoryHttpqlError(String(err));
          }
        });
    }, 120);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [historyOpen, httpRecords, sharedHttpqlFilter]);
  const [editingInterceptId, setEditingInterceptId] = useState<string | null>(null);
  const [interceptDraftsById, setInterceptDraftsById] = useState<
    Record<string, { method: string; url: string; headersText: string; body: string }>
  >({});
  const buildDefaultInterceptDraft = (item: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: string;
  }) => ({
    method: item.method,
    url: item.url,
    headersText: Object.entries(item.headers ?? {})
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n"),
    body: item.body ?? "",
  });
  const [fuzzResultFilter, setFuzzResultFilter] = useState("");
  const mandatoryScopeLocked = Boolean(settings.mandatoryScopeAttestation);
  const effectiveEnforceScope = mandatoryScopeLocked ? true : enforceScope;
  const sending = repeaterSending || fuzzRunning;
  const batchRunning = fuzzRunning;
  const [decoderOpen, setDecoderOpen] = useState(false);
  const [repCtx, setRepCtx] = useState<{ x: number; y: number; tabId: string } | null>(null);
  const [fuzzCtx, setFuzzCtx] = useState<{ x: number; y: number; row: FuzzResultRow } | null>(null);
  const [batchOpen, setBatchOpen] = useState(() => fuzzResults.length > 0 || fuzzRunning);
  const [pasteImportOpen, setPasteImportOpen] = useState(false);
  const [pasteImportText, setPasteImportText] = useState("");
  const [roleSessionsOpen, setRoleSessionsOpen] = useState(false);
  const [roleSessions, setRoleSessions] = useState<RoleSessionSummary[]>([]);
  const roleSessionsSeqRef = useRef(0);
  const activeThreadIdForRoles = useWorkbenchStore((s) => s.activeThreadId);
  const roleSessionsRefreshNonce = useWorkbenchStore((s) => s.roleSessionsRefreshNonce);

  const refreshRoleSessions = () => {
    const seq = ++roleSessionsSeqRef.current;
    if (!workspaceRoot) {
      setRoleSessions([]);
      return;
    }
    void ipc
      .listRoleSessions(workspaceRoot, activeThreadIdForRoles)
      .then((list) => {
        if (mountedRef.current && roleSessionsSeqRef.current === seq) {
          setRoleSessions(list);
        }
      })
      .catch(() => {});
  };

  useEffect(() => {
    refreshRoleSessions();
  }, [workspaceRoot, activeThreadIdForRoles, roleSessionsRefreshNonce]);

  useEffect(() => {
    if (roleSessionsOpen) {
      refreshRoleSessions();
    }
  }, [roleSessionsOpen]);

  const applyParsedRepeaterPaste = (raw: string): boolean => {
    const parsed = parseRepeaterPasteInput(raw);
    if (!parsed) return false;
    setRepeaterDraft({
      method: parsed.method,
      url: parsed.url,
      headersText: parsed.headersText,
      body: parsed.body,
    });
    pushToast(
      "success",
      `Imported ${parsed.source === "curl" ? "cURL" : "Raw HTTP"} (${parsed.method} ${parsed.url.slice(0, 60)})`
    );
    return true;
  };
  const [prettyResponse, setPrettyResponse] = useState(false);
  const payloadsText = fuzzPayloadsText;
  const setPayloadsText = setFuzzPayloadsText;
  const batchRows = fuzzResults;
  const [fuzzSortBy, setFuzzSortBy] = useState<"index" | "payload" | "status" | "length" | "durationMs">("index");
  const [fuzzSortDesc, setFuzzSortDesc] = useState(false);
  const [selectedFuzzIdx, setSelectedFuzzIdx] = useState<number | null>(null);
  const [selectedInterceptId, setSelectedInterceptId] = useState<string | null>(null);
  const [confirmDropAllIntercepts, setConfirmDropAllIntercepts] = useState(false);
  const repeaterTabRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const sendBtnRef = useRef<HTMLButtonElement>(null);
  const batchRunBtnRef = useRef<HTMLButtonElement>(null);
  const mountedRef = useRef(true);
  const sendingRef = useRef(false);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setSelectedFuzzIdx(null);
  }, [workspaceRoot, batchRows.length]);

  useEffect(() => {
    if (interceptQueue.length <= 1) {
      setConfirmDropAllIntercepts(false);
    }
    if (interceptQueue.length === 0) {
      setSelectedInterceptId(null);
    } else if (selectedInterceptId && !interceptQueue.some((i) => i.id === selectedInterceptId)) {
      setSelectedInterceptId(interceptQueue[0]?.id ?? null);
    }
  }, [interceptQueue, selectedInterceptId]);

  useEffect(() => {
    setAllowInsecureTls(Boolean(settings.proxyAllowInsecureTls));
  }, [settings.proxyAllowInsecureTls]);

  const response = activeRep?.response ?? null;

  const sortedBatchRows = useMemo(() => {
    const indexed = batchRows.map((row, idx) => ({ row, idx }));
    if (fuzzSortBy === "index") return indexed;
    indexed.sort((a, b) => {
      let cmp = 0;
      if (fuzzSortBy === "payload") cmp = a.row.payload.localeCompare(b.row.payload);
      else if (fuzzSortBy === "status") cmp = (a.row.status || 0) - (b.row.status || 0);
      else if (fuzzSortBy === "length") cmp = (a.row.length || 0) - (b.row.length || 0);
      else if (fuzzSortBy === "durationMs") cmp = (a.row.durationMs || 0) - (b.row.durationMs || 0);
      return fuzzSortDesc ? -cmp : cmp;
    });
    return indexed;
  }, [batchRows, fuzzSortBy, fuzzSortDesc]);

  const toggleFuzzSort = (col: "payload" | "status" | "length" | "durationMs") => {
    if (fuzzSortBy === col) {
      setFuzzSortDesc((d) => !d);
    } else {
      setFuzzSortBy(col);
      setFuzzSortDesc(col === "length" || col === "durationMs");
    }
  };

  const openFuzzRowInRepeater = (row: FuzzResultRow) => {
    addRepeaterTab();
    setRepeaterDraft({
      method: repeaterDraft.method,
      url: row.fullUrl || row.url || repeaterDraft.url.replaceAll("§FUZZ§", row.payload),
      headersText: row.reqHeaders
        ? Object.entries(row.reqHeaders)
            .map(([k, v]) => `${k}: ${v}`)
            .join("\n")
        : repeaterDraft.headersText.replaceAll("§FUZZ§", row.payload),
      body: row.reqBody ?? repeaterDraft.body.replaceAll("§FUZZ§", row.payload),
    });
    pushToast("info", `Opened §FUZZ§ payload "${row.payload.slice(0, 32)}" in new Repeater tab`);
  };

  const sendFuzzRowToAgent = (row: FuzzResultRow) => {
    const hdrText = row.resHeaders
      ? Object.entries(row.resHeaders)
          .slice(0, 16)
          .map(([k, v]) => `${k}: ${v}`)
          .join("\n")
      : "";
    attachContextChip({
      id: `fuzz:${Date.now()}:${row.payload.slice(0, 16)}`,
      kind: "http",
      label: `@FUZZ ${row.payload.slice(0, 18)}`,
      detail: `${row.status || "ERR"} · ${row.length}B · ${row.durationMs}ms`,
      payload: [
        `Fuzz Payload: ${row.payload}`,
        `URL: ${row.fullUrl || row.url}`,
        `Status: ${row.blockedByScope ? "BLOCKED" : row.status || "ERR"} (${row.length}B in ${row.durationMs}ms)`,
        hdrText ? `Response Headers:\n${hdrText}` : "",
        row.error ? `Error: ${row.error}` : row.responsePreview ? `Response Preview:\n${row.responsePreview}` : "",
      ]
        .filter(Boolean)
        .join("\n\n"),
    });
    useWorkbenchStore.getState().focusAgentStage();
    pushToast("info", `Attached §FUZZ§ result "${row.payload.slice(0, 24)}" to Agent`);
  };

  const promoteFuzzRowToFinding = (row: FuzzResultRow) => {
    promoteAndOpenFinding({
      title: `HTTP Fuzz Anomaly: ${repeaterDraft.method} ${row.payload.slice(0, 48)} (${row.status || "ERR"})`,
      severity: row.status >= 500 ? "high" : "medium",
      target: row.fullUrl || row.url || repeaterDraft.url,
      description: `Payload "${row.payload}" returned HTTP ${row.status || "ERR"} (${row.length}B in ${row.durationMs}ms) during §FUZZ§ batch testing.`,
      poc: [
        `Request: ${repeaterDraft.method} ${row.fullUrl || row.url}`,
        row.reqBody ? `Body:\n${row.reqBody.slice(0, 1500)}` : "",
        `Response (${row.status}):\n${row.responsePreview ?? row.error ?? ""}`,
      ]
        .filter(Boolean)
        .join("\n\n"),
    });
  };

  const handleRunBatch = async () => {
    if (sendingRef.current || fuzzRunning) return;
    if (!payloadsText.trim()) return;
    sendingRef.current = true;
    try {
      await runFuzzBatchInStore({
        enforceScope: effectiveEnforceScope,
        insecureTls: allowInsecureTls,
        followRedirects,
        preserveRawPath,
        http1Only,
      });
    } finally {
      sendingRef.current = false;
      if (mountedRef.current) {
        restoreFocusSafe(
          () => batchRunBtnRef.current,
          () => sendBtnRef.current,
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const decoderIn = decoderInput;
  const decoderOut = decoderOutput;
  const setDecoderOp = (op: string) => setDecoderState({ decoderOp: op });
  const setDecoderIn = (val: string) => setDecoderState({ decoderInput: val });
  const setDecoderOut = (val: string) => setDecoderState({ decoderOutput: val });

  useEffect(() => {
    if (!pendingDecoderSeed) return;
    setDecoderState({
      ...(pendingDecoderSeed.op ? { decoderOp: pendingDecoderSeed.op } : {}),
      decoderInput: pendingDecoderSeed.text,
    });
    setDecoderOpen(true);
    clearPendingDecoderSeed();
  }, [pendingDecoderSeed, clearPendingDecoderSeed, setDecoderState]);

  const handleSend = async () => {
    if (sendingRef.current || repeaterSending) return;
    sendingRef.current = true;
    const targetTabId = activeRepeaterTabId;
    try {
      await sendActiveRepeaterRequest({
        enforceScope: effectiveEnforceScope,
        insecureTls: allowInsecureTls,
        followRedirects,
        preserveRawPath,
        http1Only,
      });
    } finally {
      sendingRef.current = false;
      if (mountedRef.current) {
        restoreFocusSafe(
          () => sendBtnRef.current,
          () => repeaterTabRefs.current[targetTabId],
          { onlyIfDropped: true, guardRef: mountedRef }
        );
      }
    }
  };

  const formattedResponseBody = (() => {
    if (!response) return "";
    if (!prettyResponse) return response.body;
    try {
      return JSON.stringify(JSON.parse(response.body), null, 2);
    } catch {
      return response.body;
    }
  })();

  useEffect(() => {
    if (!decoderOpen) return;
    if (decoderIn === "") {
      setDecoderOut("");
      return;
    }
    let cancelled = false;
    ipc
      .runDecoder(decoderOp, decoderIn)
      .then((res) => {
        if (!cancelled) {
          setDecoderOut(res.ok ? res.output : `ERROR: ${res.error}`);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setDecoderOut(`ERROR: ${String(err)}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [decoderOpen, decoderOp, decoderIn]);

  return (
    <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", background: "var(--bg-canvas)" }}>
      {/* Multi-Tab Repeater Strip */}
      <div
        role="tablist"
        aria-label="HTTP Repeater request tabs"
        className="scroll-strip"
        style={{
          minHeight: "calc(26px * var(--ui-zoom, 1))",
          padding: "2px 8px",
          display: "flex",
          alignItems: "center",
          gap: 4,
          borderBottom: "1px solid var(--border-hairline)",
          background: "var(--bg-void)",
          overflowX: "auto",
          flexShrink: 0,
        }}
      >
        {repeaterTabs.map((t, idx) => {
          const isAct = t.id === activeRepeaterTabId;
          return (
            <div
              key={t.id}
              className="mono"
              onContextMenu={(e) => {
                e.preventDefault();
                e.stopPropagation();
                selectRepeaterTab(t.id);
                setRepCtx({ x: e.clientX, y: e.clientY, tabId: t.id });
              }}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                minHeight: "calc(20px * var(--ui-zoom, 1))",
                padding: "1px 6px",
                borderRadius: 3,
                fontSize: "var(--fs-2xs)",
                background: isAct ? "color-mix(in srgb, var(--accent-gold) 10%, var(--bg-canvas))" : "transparent",
                border: isAct ? "1px solid var(--accent-gold-edge)" : "1px solid transparent",
                color: isAct ? "var(--accent-gold)" : "var(--ink-secondary)",
                flexShrink: 0,
              }}
            >
              <button
                ref={(el) => {
                  repeaterTabRefs.current[t.id] = el;
                }}
                id={`repeater-tab-${toSafeDomId(t.id)}`}
                type="button"
                role="tab"
                className="search-hit-row"
                aria-selected={isAct}
                aria-controls={isAct ? "repeater-tabpanel" : undefined}
                tabIndex={isAct ? 0 : -1}
                onClick={() => selectRepeaterTab(t.id)}
                onKeyDown={(e) => {
                  if (repeaterTabs.length <= 1) return;
                  let nextIdx: number | null = null;
                  if (e.key === "ArrowRight") nextIdx = (idx + 1) % repeaterTabs.length;
                  else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + repeaterTabs.length) % repeaterTabs.length;
                  else if (e.key === "Home") nextIdx = 0;
                  else if (e.key === "End") nextIdx = repeaterTabs.length - 1;
                  if (nextIdx !== null) {
                    e.preventDefault();
                    const nextTab = repeaterTabs[nextIdx];
                    if (nextTab) {
                      selectRepeaterTab(nextTab.id);
                      repeaterTabRefs.current[nextTab.id]?.focus();
                    }
                  }
                }}
                title={`${t.label} · ${t.method}`}
                style={{
                  color: "inherit",
                  font: "inherit",
                  padding: "1px 4px",
                  borderRadius: 3,
                  maxWidth: "calc(160px * var(--ui-zoom, 1))",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                {t.label} · {t.method}
              </button>
              {repeaterTabs.length > 1 && (
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={`Close ${t.label}`}
                  style={{ width: "calc(16px * var(--ui-zoom, 1))", height: "calc(16px * var(--ui-zoom, 1))" }}
                  onClick={() => {
                    const remaining = repeaterTabs.filter((item) => item.id !== t.id);
                    const neighbor = remaining[Math.min(idx, remaining.length - 1)];
                    closeRepeaterTab(t.id);
                    if (neighbor) {
                      restoreFocusSafe(() => repeaterTabRefs.current[neighbor.id]);
                    }
                  }}
                >
                  <X size={9} aria-hidden="true" />
                </button>
              )}
            </div>
          );
        })}
        <button
          type="button"
          className="icon-btn"
          style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
          aria-label="New Repeater tab"
          title="Clone into New Repeater Tab"
          onClick={addRepeaterTab}
        >
          <Plus size={11} aria-hidden="true" />
        </button>
      </div>

      <div
        id="repeater-tabpanel"
        role="tabpanel"
        aria-labelledby={activeRep ? `repeater-tab-${toSafeDomId(activeRep.id)}` : undefined}
        style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", overflow: "hidden" }}
      >
      {/* Compact Local Proxy & Inline Intercept Bar — full proxy/MITM/intercept control in Pure Harness & IDE */}
      <div
        role="toolbar"
        aria-label="Local HTTP Proxy and Intercept Controls"
        style={{
          padding: "4px 10px",
          borderBottom: "1px solid var(--border-hairline)",
          background: "var(--bg-void)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 6,
          fontSize: "var(--fs-2xs)",
          flexShrink: 0,
        }}
      >
        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap", minWidth: 0 }}>
          <span
            className="mono"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 5,
              color: proxyRunning ? "var(--sev-ok)" : "var(--ink-muted)",
              fontWeight: 500,
            }}
          >
            <span
              aria-hidden="true"
              style={{
                width: 6,
                height: 6,
                borderRadius: "50%",
                background: proxyRunning ? "var(--sev-ok)" : "var(--ink-muted)",
                flexShrink: 0,
              }}
            />
            {proxyRunning
              ? `Proxy ${activeProxyAddr ?? `${settings.proxyHost}:${settings.proxyPort}`}`
              : `Local Proxy Off (:${settings.proxyPort})`}
          </span>
          <button
            type="button"
            className={`code-action-btn bordered ${proxyRunning ? "gold" : ""}`}
            onClick={() => toggleProxyRunning()}
          >
            {proxyRunning ? "Stop Proxy" : "Start Proxy"}
          </button>
          <button
            type="button"
            className={`code-action-btn bordered ${proxyMitmEnabled ? "gold" : ""}`}
            aria-pressed={proxyMitmEnabled}
            onClick={() => toggleProxyMitm()}
            title="Toggle HTTPS/TLS MITM inspection using Local Root CA"
          >
            MITM: {proxyMitmEnabled ? "On" : "Off"}
          </button>
          <button
            type="button"
            className={`code-action-btn bordered ${proxyIntercepting ? "danger" : ""}`}
            aria-pressed={proxyIntercepting}
            disabled={!proxyRunning && !proxyIntercepting}
            onClick={() => toggleProxyIntercepting()}
            title={
              !proxyRunning && !proxyIntercepting
                ? "Start the Local HTTP Proxy first before arming Intercept"
                : proxyIntercepting
                  ? "Disarm live intercept breakpoint queue"
                  : "Arm live intercept breakpoint queue"
            }
          >
            {proxyIntercepting ? "Intercept: Armed" : "Intercept: Off"}
          </button>
        </div>
        {interceptQueue.length > 0 && (() => {
          const front =
            (selectedInterceptId ? interceptQueue.find((q) => q.id === selectedInterceptId) : null) ??
            interceptQueue[0];
          return (
            <div
              role="status"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 5,
                flexWrap: "wrap",
                padding: "2px 7px",
                borderRadius: 4,
                background: "color-mix(in srgb, var(--sev-high) 12%, var(--bg-elevated))",
                border: "1px solid color-mix(in srgb, var(--sev-high) 38%, transparent)",
                maxWidth: "100%",
              }}
            >
              {interceptQueue.length > 1 && (
                <span style={{ display: "inline-flex", gap: 3, alignItems: "center" }}>
                  {interceptQueue.slice(0, 6).map((item, idx) => (
                    <button
                      key={item.id}
                      type="button"
                      className={`code-action-btn mono ${item.id === front.id ? "gold" : ""}`}
                      title={`${item.method} ${item.url}`}
                      onClick={() => {
                        setSelectedInterceptId(item.id);
                        if (editingInterceptId) {
                          setEditingInterceptId(item.id);
                          setInterceptDraftsById((prev) =>
                            prev[item.id] ? prev : { ...prev, [item.id]: buildDefaultInterceptDraft(item) }
                          );
                        }
                      }}
                    >
                      #{idx + 1}
                    </button>
                  ))}
                  {interceptQueue.length > 6 && (
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      +{interceptQueue.length - 6}
                    </span>
                  )}
                </span>
              )}
              <span
                className="mono"
                style={{
                  color: "var(--sev-high)",
                  fontWeight: 600,
                  maxWidth: "calc(210px * var(--ui-zoom, 1))",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={`${front.method} ${front.url}`}
              >
                HELD ({interceptQueue.length}): {front.method} {front.url}
              </span>
              <button
                type="button"
                className="code-action-btn bordered gold"
                onClick={() => {
                  const editedDraft = interceptDraftsById[front.id];
                  if (editedDraft && editingInterceptId === front.id) {
                    resolveInterceptedRequest(front.id, {
                      action: "forward",
                      method: editedDraft.method.trim() || front.method,
                      url: editedDraft.url.trim() || front.url,
                      headers: parseHeadersText(editedDraft.headersText),
                      body: editedDraft.body,
                    });
                    setEditingInterceptId(null);
                  } else {
                    resolveInterceptedRequest(front.id, { action: "forward" });
                  }
                  setInterceptDraftsById((prev) => {
                    if (!(front.id in prev)) return prev;
                    const next = { ...prev };
                    delete next[front.id];
                    return next;
                  });
                  announce(`Forwarded ${front.method} ${front.url}`, "verbose");
                  restoreFocusSafe(() => sendBtnRef.current, undefined, { onlyIfDropped: true });
                }}
              >
                Forward
              </button>
              <button
                type="button"
                className="code-action-btn bordered danger"
                onClick={() => {
                  resolveInterceptedRequest(front.id, { action: "drop" });
                  if (editingInterceptId === front.id) setEditingInterceptId(null);
                  setInterceptDraftsById((prev) => {
                    if (!(front.id in prev)) return prev;
                    const next = { ...prev };
                    delete next[front.id];
                    return next;
                  });
                  announce(`Dropped ${front.method} ${front.url}`, "verbose");
                  restoreFocusSafe(() => sendBtnRef.current, undefined, { onlyIfDropped: true });
                }}
              >
                Drop
              </button>
              {interceptQueue.length > 1 && (
                confirmDropAllIntercepts ? (
                  <span style={{ display: "inline-flex", gap: 3, alignItems: "center" }}>
                    <button
                      type="button"
                      className="code-action-btn bordered danger"
                      onClick={() => {
                        setConfirmDropAllIntercepts(false);
                        setEditingInterceptId(null);
                        setInterceptDraftsById({});
                        const snap = [...interceptQueue];
                        for (const item of snap) {
                          resolveInterceptedRequest(item.id, { action: "drop" });
                        }
                        announce(`Dropped all ${snap.length} held requests`);
                      }}
                    >
                      Confirm Drop ({interceptQueue.length})
                    </button>
                    <button
                      type="button"
                      className="code-action-btn"
                      onClick={() => setConfirmDropAllIntercepts(false)}
                    >
                      Cancel
                    </button>
                  </span>
                ) : (
                  <button
                    type="button"
                    className="code-action-btn bordered danger"
                    onClick={() => setConfirmDropAllIntercepts(true)}
                  >
                    Drop All
                  </button>
                )
              )}
              <button
                type="button"
                className={`code-action-btn bordered ${editingInterceptId === front.id ? "gold" : ""}`}
                onClick={() => {
                  if (editingInterceptId === front.id) {
                    setEditingInterceptId(null);
                  } else {
                    setEditingInterceptId(front.id);
                    setInterceptDraftsById((prev) =>
                      prev[front.id] ? prev : { ...prev, [front.id]: buildDefaultInterceptDraft(front) }
                    );
                  }
                }}
              >
                {editingInterceptId === front.id ? "Close Edit" : "Edit & Forward"}
              </button>
              <button
                type="button"
                className="code-action-btn bordered"
                onClick={() => {
                  setRepeaterDraft({
                    method: front.method,
                    url: front.url,
                    headersText: Object.entries(front.headers ?? {})
                      .map(([k, v]) => `${k}: ${v}`)
                      .join("\n"),
                    body: front.body ?? "",
                  });
                  pushToast("info", "Copied held request into Repeater draft");
                }}
              >
                Copy to Draft
              </button>
              <button
                type="button"
                className="code-action-btn"
                onClick={() => {
                  setShellMode("ide");
                  setBottomOpen(true);
                  setActiveBottomTab("proxy-stream");
                }}
                title="Open full IDE Proxy Stream drawer for bulk intercept editing"
              >
                IDE Queue
              </button>
            </div>
          );
        })()}
      </div>

      {/* Inline Intercept Edit & Forward Drawer (works identically in Pure Harness & IDE modes) */}
      {editingInterceptId && (() => {
        const targetHeld = interceptQueue.find((q) => q.id === editingInterceptId);
        if (!targetHeld) return null;
        const activeDraft = interceptDraftsById[targetHeld.id] ?? buildDefaultInterceptDraft(targetHeld);
        const updateDraft = (patch: Partial<typeof activeDraft>) =>
          setInterceptDraftsById((prev) => ({
            ...prev,
            [targetHeld.id]: { ...(prev[targetHeld.id] ?? buildDefaultInterceptDraft(targetHeld)), ...patch },
          }));
        return (
          <div
            style={{
              padding: "8px 10px",
              borderBottom: "1px solid var(--border-hairline)",
              background: "color-mix(in srgb, var(--sev-high) 8%, var(--bg-surface))",
              display: "flex",
              flexDirection: "column",
              gap: 6,
              flexShrink: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <span className="eyebrow" style={{ color: "var(--sev-high)" }}>Modify Held Request</span>
              <input
                type="text"
                className="field-input mono"
                style={{ width: "calc(76px * var(--ui-zoom, 1))" }}
                value={activeDraft.method}
                onChange={(e) => updateDraft({ method: e.target.value.toUpperCase() })}
                aria-label="Modified intercept method"
              />
              <input
                type="text"
                className="field-input mono"
                style={{ flex: 1, minWidth: 180 }}
                value={activeDraft.url}
                onChange={(e) => updateDraft({ url: e.target.value })}
                aria-label="Modified intercept URL"
              />
              <button
                type="button"
                className="pill-btn gold"
                onClick={() => {
                  const hdrs = parseHeadersText(activeDraft.headersText);
                  resolveInterceptedRequest(targetHeld.id, {
                    action: "forward",
                    method: activeDraft.method.trim() || targetHeld.method,
                    url: activeDraft.url.trim() || targetHeld.url,
                    headers: hdrs,
                    body: activeDraft.body,
                  });
                  setEditingInterceptId(null);
                  setInterceptDraftsById((prev) => {
                    const next = { ...prev };
                    delete next[targetHeld.id];
                    return next;
                  });
                  pushToast("success", `Forwarded modified ${activeDraft.method} request`);
                }}
              >
                Forward Modified
              </button>
              <button type="button" className="pill-btn" onClick={() => setEditingInterceptId(null)}>
                Cancel
              </button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
              <textarea
                rows={3}
                className="field-textarea mono"
                placeholder="Headers (Key: Value)"
                value={activeDraft.headersText}
                onChange={(e) => updateDraft({ headersText: e.target.value })}
              />
              <textarea
                rows={3}
                className="field-textarea mono"
                placeholder="Request body"
                value={activeDraft.body}
                onChange={(e) => updateDraft({ body: e.target.value })}
              />
            </div>
          </div>
        );
      })()}

      {/* Slim Top Request Bar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 6,
          padding: "6px 10px",
          borderBottom: "1px solid var(--border-hairline)",
          background: "var(--bg-surface)",
          flexShrink: 0,
          maxHeight: "26%",
          overflowY: "auto",
        }}
      >
        <Dropdown
          compact
          width="calc(88px * var(--ui-zoom, 1))"
          value={repeaterDraft.method}
          onChange={(method) => setRepeaterDraft({ method })}
          options={HTTP_METHODS}
          ariaLabel="HTTP Method"
        />

        <input
          type="text"
          className="field-input"
          style={{ minWidth: 0, flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)" }}
          aria-label="HTTP Repeater target URL"
          value={repeaterDraft.url}
          onChange={(e) => setRepeaterDraft({ url: e.target.value })}
          onPaste={(e) => {
            const raw = e.clipboardData?.getData("text/plain") ?? "";
            if (raw.trim() && applyParsedRepeaterPaste(raw)) {
              e.preventDefault();
            }
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !isImeComposing(e) && !sending) {
              e.preventDefault();
              void handleSend();
            }
          }}
          placeholder="https://example.internal/api/… (or paste cURL / raw HTTP)"
        />

        <div
          style={{ flexShrink: 0 }}
          title={
            mandatoryScopeLocked
              ? "Mandatory Scope Allowlist is locked on in Settings"
              : "Enforce workspace scope rules"
          }
        >
          <ToggleSwitch
            checked={effectiveEnforceScope}
            disabled={mandatoryScopeLocked}
            onChange={setEnforceScope}
            label={mandatoryScopeLocked ? "Scope Lock" : "Scope"}
            accent="ok"
          />
        </div>

        <div
          style={{ flexShrink: 0 }}
          title="Allow self-signed / lab TLS certificates for Repeater & Batch requests"
        >
          <ToggleSwitch
            checked={allowInsecureTls}
            onChange={setAllowInsecureTls}
            label="Self-Signed"
            accent="gold"
          />
        </div>

        <div
          style={{ flexShrink: 0 }}
          title="Follow HTTP 3xx redirects (each hop re-validated against scope rules)"
        >
          <ToggleSwitch
            checked={followRedirects}
            onChange={setFollowRedirects}
            label="Redirects"
            accent="ok"
          />
        </div>

        <div
          style={{ flexShrink: 0 }}
          title="Preserve literal dot-segments (/../, /%2e%2e/), custom Host, and raw HTTP/1.1 wire framing"
        >
          <ToggleSwitch
            checked={preserveRawPath}
            onChange={setPreserveRawPath}
            label="Raw Path"
            accent="gold"
          />
        </div>

        <div
          style={{ flexShrink: 0 }}
          title="Force HTTP/1.1 wire protocol (disable HTTP/2 ALPN)"
        >
          <ToggleSwitch
            checked={http1Only}
            onChange={setHttp1Only}
            label="HTTP/1.1"
            accent="gold"
          />
        </div>

        <button ref={sendBtnRef} type="button" className="pill-btn gold" onClick={handleSend} disabled={sending}>
          <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
          <span>{sending ? "Sending…" : "Send"}</span>
        </button>

        <button
          type="button"
          className={`pill-btn ${batchOpen ? "gold-outline" : ""}`}
          aria-expanded={batchOpen}
          aria-controls={batchOpen ? "repeater-batch-panel" : undefined}
          onClick={() => setBatchOpen((v) => !v)}
          title="Toggle Automate / Batch §FUZZ§ Runner"
        >
          <span>Automate</span>
        </button>

        <button
          type="button"
          className={`pill-btn ${pasteImportOpen ? "gold-outline" : ""}`}
          aria-expanded={pasteImportOpen}
          onClick={() => setPasteImportOpen((v) => !v)}
          title="Paste a raw HTTP/1.1 request or cURL command to populate Repeater"
        >
          <span>Paste HTTP/cURL</span>
        </button>

        <button
          type="button"
          className={`pill-btn ${historyOpen ? "gold-outline" : ""}`}
          aria-expanded={historyOpen}
          onClick={() => setHistoryOpen((v) => !v)}
          title="Browse & inspect captured HTTP proxy/agent traffic directly inside Repeater"
        >
          <span>Traffic ({httpRecords.length})</span>
        </button>

        <button
          type="button"
          className={`pill-btn ${roleSessionsOpen ? "gold-outline" : ""}`}
          aria-expanded={roleSessionsOpen}
          onClick={() => setRoleSessionsOpen((v) => !v)}
          title="Inspect & inject active agent http_role_session auth jars (cookies + Authorization headers)"
        >
          <span>Roles{roleSessions.length > 0 ? ` (${roleSessions.length})` : ""}</span>
        </button>

        <Dropdown
          compact
          width="calc(82px * var(--ui-zoom, 1))"
          value=""
          placeholder="Copy…"
          ariaLabel="Copy request as code snippet (cURL, PowerShell curl.exe, Python, HTTPie, or JS fetch)"
          onChange={(kind) => {
            if (
              kind === "curl" ||
              kind === "powershell" ||
              kind === "python" ||
              kind === "httpie" ||
              kind === "fetch"
            ) {
              handleCopyExport(kind);
            }
          }}
          options={[
            { value: "curl", label: "Copy cURL" },
            { value: "powershell", label: "Copy PowerShell curl.exe" },
            { value: "httpie", label: "Copy HTTPie" },
            { value: "python", label: "Copy Python" },
            { value: "fetch", label: "Copy JS fetch" },
          ]}
        />

        {proxyPoolSnapshot.strategy !== "off" && proxyPoolSnapshot.enabledCount > 0 && (() => {
          const enabledEntries = proxyPoolSnapshot.entries.filter((e) => e.enabled);
          const allDead =
            proxyPoolSnapshot.healthyCount === 0 &&
            enabledEntries.length > 0 &&
            enabledEntries.every((e) => e.healthy === false);
          const poolLabel = allDead
            ? `Upstream Proxy Pool (${proxyPoolSnapshot.strategy}): 0/${proxyPoolSnapshot.enabledCount} healthy — check proxies in Settings`
            : `Upstream Proxy Pool active (${proxyPoolSnapshot.strategy} · ${proxyPoolSnapshot.healthyCount || proxyPoolSnapshot.enabledCount}/${proxyPoolSnapshot.enabledCount} ready). Click to configure.`;
          return (
            <button
              type="button"
              className={`pill-btn ${allDead ? "danger" : "sev-ok"}`}
              onClick={() => openSettingsAtSection("proxy")}
              title={poolLabel}
              aria-label={poolLabel}
            >
              <span className="mono">
                {allDead
                  ? `Pool 0/${proxyPoolSnapshot.enabledCount}`
                  : `Pool:${proxyPoolSnapshot.enabledCount}`}
              </span>
            </button>
          );
        })()}

        {detectedJwt && (
          <button
            type="button"
            className="pill-btn gold-outline"
            aria-label="Decode detected Bearer JWT in Rust Decoder"
            title="Auto-detected Bearer JWT — click to decode in Rust Decoder"
            onClick={() => {
              setDecoderOp("jwt_decode");
              setDecoderIn(detectedJwt);
              setDecoderOpen(true);
            }}
          >
            <span>JWT</span>
          </button>
        )}

        <button
          type="button"
          className="pill-btn"
          aria-label={`Attach HTTP ${repeaterDraft.method} request to Right Agent Dock`}
          title="Attach current HTTP Repeater request & response to Right Agent Dock"
          onClick={() => {
            const payloadParts = [
              `HTTP ${repeaterDraft.method} ${repeaterDraft.url}`,
              repeaterDraft.headersText.trim() ? `--- Request Headers ---\n${repeaterDraft.headersText.trim().slice(0, 1400)}` : "",
              repeaterDraft.body.trim() ? `--- Request Body ---\n${repeaterDraft.body.trim().slice(0, 2200)}` : "",
              response
                ? `--- Response (${response.status} · ${response.durationMs}ms) ---\n${(response.body || "").slice(0, 3200)}`
                : "",
            ].filter(Boolean);
            attachContextChip({
              id: `rep:${Date.now()}`,
              kind: "http",
              label: `@REPEATER ${repeaterDraft.method}`,
              detail: repeaterDraft.url,
              payload: payloadParts.join("\n\n"),
            });
            useWorkbenchStore.getState().focusAgentStage();
            pushToast("info", `Attached @REPEATER ${repeaterDraft.method} to Agent`);
            announce(`Attached HTTP ${repeaterDraft.method} request to Agent`, "verbose");
          }}
        >
          <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
          <span>→ Agent</span>
        </button>
      </div>

      {/* Optional Raw HTTP / cURL Paste Importer */}
      {pasteImportOpen && (
        <div
          style={{
            padding: 10,
            borderBottom: "1px solid var(--border-hairline)",
            background: "var(--bg-surface)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
            flexShrink: 0,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span className="eyebrow">Import Raw HTTP Request or cURL Command</span>
            <button type="button" className="code-action-btn" onClick={() => setPasteImportOpen(false)}>
              Close
            </button>
          </div>
          <textarea
            rows={4}
            className="field-textarea selectable"
            placeholder={"curl -X POST 'https://api.example/v1/login' -H 'Content-Type: application/json' -d '{\"u\":\"admin\"}'\n\n— or raw HTTP/1.1:\nPOST /api/v1/login HTTP/1.1\nHost: api.example"}
            aria-label="Paste raw HTTP or cURL snippet"
            value={pasteImportText}
            onChange={(e) => setPasteImportText(e.target.value)}
          />
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
            <button
              type="button"
              className="pill-btn gold-outline"
              disabled={!pasteImportText.trim()}
              onClick={() => {
                if (applyParsedRepeaterPaste(pasteImportText)) {
                  setPasteImportText("");
                  setPasteImportOpen(false);
                } else {
                  pushToast("warning", "Could not recognize a cURL command or raw HTTP request");
                }
              }}
            >
              Parse into Repeater
            </button>
          </div>
        </div>
      )}

      {/* Optional Live Role Sessions Drawer (inspect & apply agent http_role_session jars) */}
      {roleSessionsOpen && (
        <div
          style={{
            padding: 10,
            borderBottom: "1px solid var(--border-hairline)",
            background: "var(--bg-surface)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
            flexShrink: 0,
            maxHeight: "28%",
            overflowY: "auto",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span className="eyebrow">Active HTTP Role Sessions ({roleSessions.length})</span>
            <div style={{ display: "inline-flex", gap: 6 }}>
              <button type="button" className="code-action-btn" onClick={refreshRoleSessions}>
                Refresh
              </button>
              {roleSessions.length > 0 && (
                <button
                  type="button"
                  className="code-action-btn danger"
                  onClick={async () => {
                    try {
                      await ipc.deleteRoleSession(workspaceRoot, { threadId: activeThreadIdForRoles });
                      refreshRoleSessions();
                      if (mountedRef.current) {
                        pushToast("info", "Cleared all HTTP role sessions for workspace");
                      }
                    } catch (err) {
                      if (mountedRef.current) {
                        pushToast("error", `Failed clearing role sessions: ${String(err)}`);
                      }
                    }
                  }}
                >
                  Clear All
                </button>
              )}
              <button type="button" className="code-action-btn" onClick={() => setRoleSessionsOpen(false)}>
                Close
              </button>
            </div>
          </div>
          {roleSessions.length === 0 ? (
            <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
              No active role session jars yet. Agents populate these automatically via <code>http_role_session</code> / <code>http_send_request(session_name)</code>.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              {roleSessions.map((rs) => (
                <div
                  key={`${rs.scope}:${rs.roleName}:${rs.origin}`}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: "5px 8px",
                    borderRadius: 4,
                    background: "var(--bg-elevated)",
                    border: "1px solid var(--border-hairline)",
                    fontSize: "var(--fs-xs)",
                    flexWrap: "wrap",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1, flexWrap: "wrap" }}>
                    <strong className="mono">{rs.roleName}</strong>
                    <span className="mono" style={{ color: "var(--ink-muted)" }}>{rs.origin}</span>
                    <span className="ui-mini-badge">{rs.cookieCount} cookie{rs.cookieCount === 1 ? "" : "s"}</span>
                    {rs.authHeaderPreview && <span className="ui-mini-badge">{rs.authHeaderPreview}</span>}
                  </div>
                  <div style={{ display: "inline-flex", gap: 4, flexShrink: 0 }}>
                    <button
                      type="button"
                      className="code-action-btn gold"
                      onClick={async () => {
                        const targetUrl = repeaterDraft.url.trim() || rs.origin;
                        try {
                          const hdrs = await ipc.getRoleSessionHeaders(
                            workspaceRoot,
                            rs.roleName,
                            targetUrl,
                            activeThreadIdForRoles
                          );
                          const existingLines = repeaterDraft.headersText
                            .split(/\r?\n/)
                            .filter((line) => {
                              const k = line.split(":")[0]?.trim().toLowerCase();
                              return k && !hdrs.some(([hk]) => hk.toLowerCase() === k);
                            });
                          const merged = [
                            ...existingLines,
                            ...hdrs.map(([hk, hv]) => `${hk}: ${hv}`),
                          ].join("\n");
                          setRepeaterDraft({ headersText: merged });
                          pushToast("success", `Injected ${hdrs.length} header(s) from role '${rs.roleName}' into Repeater`);
                        } catch (err) {
                          pushToast("warning", String(err));
                        }
                      }}
                    >
                      Apply Auth
                    </button>
                    <button
                      type="button"
                      className="code-action-btn danger"
                      onClick={async () => {
                        try {
                          await ipc.deleteRoleSession(workspaceRoot, {
                            threadId: activeThreadIdForRoles,
                            roleName: rs.roleName,
                            origin: rs.origin,
                          });
                          refreshRoleSessions();
                        } catch (err) {
                          if (mountedRef.current) {
                            pushToast("error", `Failed removing role session '${rs.roleName}': ${String(err)}`);
                          }
                        }
                      }}
                    >
                      Remove
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Captured Traffic Inspector (shared HTTPQL filter, accessible in both Pure Harness & IDE modes) */}
      {historyOpen && (() => {
        const q = sharedHttpqlFilter.trim().toLowerCase();
        const filteredRecs = !q
          ? httpRecords
          : historyHttpqlError
            ? []
            : historyHttpqlMatches !== null
              ? httpRecords.filter((r) => historyHttpqlMatches.has(r.id))
              : httpRecords.filter(
                  (r) =>
                    r.url.toLowerCase().includes(q) ||
                    r.method.toLowerCase().includes(q) ||
                    String(r.status).includes(q) ||
                    (r.reqBody ?? "").toLowerCase().includes(q) ||
                    (r.resBody ?? "").toLowerCase().includes(q)
                );
        const activeRec =
          filteredRecs.find((r) => r.id === selectedHistoryId) ?? filteredRecs[0] ?? null;
        const toHexDump = (str: string) => {
          const bytes = new TextEncoder().encode(str.slice(0, 1024));
          const lines: string[] = [];
          for (let i = 0; i < bytes.length; i += 16) {
            const slice = bytes.slice(i, i + 16);
            const hex = Array.from(slice)
              .map((b) => b.toString(16).padStart(2, "0"))
              .join(" ")
              .padEnd(47, " ");
            const ascii = Array.from(slice)
              .map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "."))
              .join("");
            lines.push(`${i.toString(16).padStart(4, "0")}  ${hex}  ${ascii}`);
          }
          return lines.join("\n") || "(empty)";
        };
        const formatRecInspector = (r: (typeof httpRecords)[number]) => {
          const reqHdrs = Object.entries(r.reqHeaders ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n");
          const resHdrs = Object.entries(r.resHeaders ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n");
          if (historyViewMode === "headers") {
            return `--- REQUEST HEADERS ---\n${r.method} ${r.url}\n${reqHdrs || "(none)"}\n\n--- RESPONSE HEADERS (${r.status}) ---\n${resHdrs || "(none)"}`;
          }
          if (historyViewMode === "body") {
            let body = r.resBody ?? "";
            try {
              body = JSON.stringify(JSON.parse(body), null, 2);
            } catch {
              // raw body
            }
            return `--- REQUEST BODY ---\n${r.reqBody || "(empty)"}\n\n--- RESPONSE BODY ---\n${body || "(empty)"}`;
          }
          if (historyViewMode === "hex") {
            return toHexDump(r.resBody || r.reqBody || "");
          }
          return `${r.method} ${r.url}\n${reqHdrs}\n\n${r.reqBody ?? ""}\n\n=== HTTP ${r.status} (${r.durationMs}ms · ${r.length}B) ===\n${resHdrs}\n\n${r.resBody ?? ""}`;
        };
        return (
          <div
            style={{
              padding: 8,
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-surface)",
              display: "flex",
              flexDirection: "column",
              gap: 6,
              maxHeight: "38%",
              overflow: "hidden",
              flexShrink: 0,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <span className="eyebrow">Captured Traffic ({filteredRecs.length}/{httpRecords.length})</span>
              <input
                type="text"
                className="field-input mono"
                style={{
                  flex: 1,
                  minWidth: 160,
                  fontSize: "var(--fs-2xs)",
                  ...(historyHttpqlError ? { borderColor: "var(--sev-high)" } : {}),
                }}
                placeholder='HTTPQL or substring (e.g. req.method == "POST" && resp.code >= 400)…'
                title={historyHttpqlError ? `HTTPQL error: ${historyHttpqlError}` : "Supports full HTTPQL expressions or plain text search"}
                value={sharedHttpqlFilter}
                onChange={(e) => setSharedHttpqlFilter(e.target.value)}
              />
              {historyHttpqlError && (
                <span role="alert" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-high)", width: "100%" }}>
                  HTTPQL syntax error: {historyHttpqlError}
                </span>
              )}
              {activeRec && (
                <div style={{ display: "inline-flex", gap: 3 }}>
                  {(["raw", "headers", "body", "hex"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={`code-action-btn ${historyViewMode === m ? "gold" : ""}`}
                      onClick={() => setHistoryViewMode(m)}
                    >
                      {m.toUpperCase()}
                    </button>
                  ))}
                  <button
                    type="button"
                    className="code-action-btn gold"
                    onClick={() => {
                      loadIntoRepeater(activeRec, { newTab: true });
                      setHistoryOpen(false);
                    }}
                  >
                    Open in New Tab
                  </button>
                </div>
              )}
              <button type="button" className="code-action-btn" onClick={() => setHistoryOpen(false)}>
                Close
              </button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "minmax(200px, 1fr) minmax(260px, 1.4fr)", gap: 8, minHeight: 0, flex: 1 }}>
              <div style={{ overflowY: "auto", maxHeight: "calc(160px * var(--ui-zoom, 1))", display: "flex", flexDirection: "column", gap: 2 }}>
                {filteredRecs.length === 0 ? (
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: 6 }}>
                    No captured requests match filter.
                  </div>
                ) : (
                  filteredRecs.slice(0, 120).map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      className="search-hit-row mono"
                      onClick={() => setSelectedHistoryId(r.id)}
                      onDoubleClick={() => {
                        loadIntoRepeater(r, { newTab: true });
                        setHistoryOpen(false);
                      }}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        padding: "3px 6px",
                        borderRadius: 3,
                        fontSize: "var(--fs-2xs)",
                        background: activeRec?.id === r.id ? "var(--accent-gold-wash)" : "transparent",
                        textAlign: "left",
                      }}
                    >
                      <span style={{ color: r.status >= 400 ? "var(--sev-high)" : "var(--sev-ok)", width: 28, flexShrink: 0 }}>{r.status}</span>
                      <span style={{ color: "var(--accent-gold)", width: 42, flexShrink: 0 }}>{r.method}</span>
                      <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: 1 }}>{r.path || r.url}</span>
                    </button>
                  ))
                )}
              </div>
              <pre
                className="mono selectable"
                style={{
                  margin: 0,
                  padding: 6,
                  borderRadius: 4,
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--border-hairline)",
                  fontSize: "var(--fs-2xs)",
                  maxHeight: "calc(160px * var(--ui-zoom, 1))",
                  overflow: "auto",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                }}
              >
                {activeRec ? formatRecInspector(activeRec) : "Select a captured request on the left to inspect."}
              </pre>
            </div>
          </div>
        );
      })()}

      {/* Optional Automate / §FUZZ§ Batch Runner */}
      {batchOpen && (
        <div
          id="repeater-batch-panel"
          style={{
            padding: 10,
            borderBottom: "1px solid var(--border-hairline)",
            background: "var(--bg-surface)",
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(200px * var(--ui-zoom, 1)), 100%), 1fr))",
            gap: 10,
            flexShrink: 0,
            maxHeight: "34%",
            overflowY: "auto",
          }}
        >
          <div style={{ display: "flex", flexDirection: "column", gap: 5, minWidth: 0 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
              <div className="eyebrow">Payloads (Replaces §FUZZ§)</div>
              <div style={{ display: "inline-flex", gap: 4, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="code-action-btn"
                  title="Append §FUZZ§ marker to the request URL"
                  onClick={() => {
                    const cur = repeaterDraft.url;
                    if (!cur.includes("§FUZZ§")) {
                      setRepeaterDraft({ url: cur.includes("?") ? `${cur}&q=§FUZZ§` : `${cur.replace(/\/+$/, "")}/§FUZZ§` });
                      pushToast("info", "Inserted §FUZZ§ marker into URL");
                    } else {
                      pushToast("info", "URL already contains §FUZZ§");
                    }
                  }}
                >
                  + §FUZZ§
                </button>
                <button
                  type="button"
                  className="code-action-btn"
                  title="Load wordlist file from disk"
                  onClick={async () => {
                    const picked = await ipc.pickOpenFile({
                      title: "Load Fuzz Wordlist",
                      filters: [{ name: "Wordlists", extensions: ["txt", "lst", "csv"] }],
                    });
                    if (!picked || !mountedRef.current) return;
                    try {
                      const txt = await ipc.readFileText(picked);
                      const allLines = txt.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
                      const lines = allLines.slice(0, 64);
                      setPayloadsText(lines.join("\n"));
                      pushToast(
                        allLines.length > 64 ? "info" : "success",
                        allLines.length > 64
                          ? `Loaded first 64 of ${allLines.length} payloads from ${pathBasename(picked)} (max 64 per batch)`
                          : `Loaded ${lines.length} payloads from ${pathBasename(picked)}`
                      );
                    } catch (e) {
                      pushToast("error", `Failed reading wordlist: ${String(e)}`);
                    }
                  }}
                >
                  Wordlist…
                </button>
                <Dropdown
                  compact
                  ariaLabel="Load curated fuzz payload preset"
                  value=""
                  onChange={(presetKey) => {
                    const presets: Record<string, string[]> = {
                      idor: ["1", "2", "0", "-1", "999999", "admin", "me", "null"],
                      traversal: ["../etc/passwd", "..%2f..%2fetc%2fpasswd", "..\\..\\windows\\win.ini", "/..;/admin"],
                      sqli: ["'", "\"", "' OR '1'='1", "1' UNION SELECT NULL--", "1; WAITFOR DELAY '0:0:2'--"],
                      xss: ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "javascript:alert(1)"],
                      paths: ["admin", "api/v1/users", "debug", "metrics", "graphql", ".env", "swagger.json", "health"],
                    };
                    if (presets[presetKey]) {
                      setPayloadsText(presets[presetKey].join("\n"));
                      pushToast("info", `Loaded ${presets[presetKey].length} ${presetKey.toUpperCase()} payloads`);
                    }
                  }}
                  options={[
                    { value: "", label: "Presets…" },
                    { value: "idor", label: "IDOR / Object IDs" },
                    { value: "traversal", label: "Path Traversal" },
                    { value: "sqli", label: "SQLi Probes" },
                    { value: "xss", label: "XSS Probes" },
                    { value: "paths", label: "Common Endpoints" },
                  ]}
                />
              </div>
            </div>
            <textarea
              className="field-textarea selectable"
              aria-label="Batch fuzz payloads (one per line)"
              placeholder="One payload per line to substitute for §FUZZ§…"
              rows={5}
              value={payloadsText}
              onChange={(e) => setPayloadsText(e.target.value)}
            />
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <button
                ref={batchRunBtnRef}
                type="button"
                className="pill-btn gold"
                onClick={handleRunBatch}
                disabled={sending || !payloadsText.trim()}
              >
                <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Run Scope-Brokered Batch</span>
              </button>
              {batchRunning && (
                <button
                  type="button"
                  className="pill-btn danger"
                  onClick={() => {
                    void cancelFuzzBatchInStore();
                    pushToast("info", "Stopping HTTP batch run…");
                  }}
                >
                  <Square size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Stop Batch</span>
                </button>
              )}
              {!batchRunning && batchRows.length > 0 && (
                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => {
                    clearFuzzResults();
                    setSelectedFuzzIdx(null);
                  }}
                >
                  <span>Clear ({batchRows.length})</span>
                </button>
              )}
            </div>
            {fuzzStatusMsg && (
              <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                {fuzzStatusMsg}
              </div>
            )}
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
          {batchRows.length > 0 && (
            <input
              type="text"
              className="field-input mono"
              placeholder="Filter batch results (status, payload, response preview)…"
              aria-label="Filter batch fuzz results"
              value={fuzzResultFilter}
              onChange={(e) => setFuzzResultFilter(e.target.value)}
              style={{ fontSize: "var(--fs-2xs)" }}
            />
          )}
          <div
            role="region"
            tabIndex={0}
            aria-label="Batch fuzz results"
            className="ide-table-wrap"
            style={{ maxHeight: "calc(165px * var(--ui-zoom, 1))", overflowY: "auto", minWidth: 0 }}
          >
            <table className="ide-table mono" style={{ fontSize: "var(--fs-xs)" }}>
              <thead>
                <tr>
                  <th scope="col">
                    <button type="button" className="code-action-btn" onClick={() => toggleFuzzSort("payload")}>
                      PAYLOAD{fuzzSortBy === "payload" ? (fuzzSortDesc ? " ↓" : " ↑") : ""}
                    </button>
                  </th>
                  <th scope="col">
                    <button type="button" className="code-action-btn" onClick={() => toggleFuzzSort("status")}>
                      STATUS{fuzzSortBy === "status" ? (fuzzSortDesc ? " ↓" : " ↑") : ""}
                    </button>
                  </th>
                  <th scope="col">
                    <button type="button" className="code-action-btn" onClick={() => toggleFuzzSort("length")}>
                      BYTES{fuzzSortBy === "length" ? (fuzzSortDesc ? " ↓" : " ↑") : ""}
                    </button>
                  </th>
                  <th scope="col">
                    <button type="button" className="code-action-btn" onClick={() => toggleFuzzSort("durationMs")}>
                      MS{fuzzSortBy === "durationMs" ? (fuzzSortDesc ? " ↓" : " ↑") : ""}
                    </button>
                  </th>
                  <th scope="col">PREVIEW / NOTE</th>
                </tr>
              </thead>
              <tbody>
                {sortedBatchRows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      style={{
                        color: "var(--ink-muted)",
                        textAlign: "center",
                        padding: "12px 8px",
                        fontFamily: "var(--font-ui)",
                      }}
                    >
                      Place §FUZZ§ in the URL, headers, or body, then click Run Scope-Brokered Batch.
                    </td>
                  </tr>
                ) : (() => {
                  const visibleBatchRows = sortedBatchRows.filter(({ row }) => {
                    const fq = fuzzResultFilter.trim().toLowerCase();
                    if (!fq) return true;
                    return (
                      row.payload.toLowerCase().includes(fq) ||
                      String(row.status).includes(fq) ||
                      (row.responsePreview ?? "").toLowerCase().includes(fq) ||
                      (row.error ?? "").toLowerCase().includes(fq)
                    );
                  });
                  if (visibleBatchRows.length === 0) {
                    return (
                      <tr>
                        <td
                          colSpan={5}
                          style={{
                            color: "var(--ink-muted)",
                            textAlign: "center",
                            padding: "12px 8px",
                            fontFamily: "var(--font-ui)",
                          }}
                        >
                          <span>No batch results match &ldquo;{fuzzResultFilter.trim()}&rdquo;. </span>
                          <button type="button" className="code-action-btn" onClick={() => setFuzzResultFilter("")}>
                            Clear Filter
                          </button>
                        </td>
                      </tr>
                    );
                  }
                  return visibleBatchRows.map(({ row, idx }) => {
                    const isSel = selectedFuzzIdx === idx;
                    return (
                      <tr
                        key={idx}
                        onClick={() => setSelectedFuzzIdx((cur) => (cur === idx ? null : idx))}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setSelectedFuzzIdx(idx);
                          setFuzzCtx({ x: e.clientX, y: e.clientY, row });
                        }}
                        style={{
                          cursor: "pointer",
                          background: isSel ? "color-mix(in srgb, var(--accent-gold) 12%, transparent)" : undefined,
                        }}
                      >
                        <td className="ide-table-cell-clip" title={row.payload} style={{ color: "var(--accent-gold)" }}>
                          {row.payload}
                        </td>
                        <td style={{ color: row.blockedByScope ? "var(--sev-critical)" : row.status >= 400 ? "var(--sev-high)" : "var(--sev-ok)" }}>
                          {row.blockedByScope ? "BLOCKED" : row.status || "ERR"}
                        </td>
                        <td>{row.length}</td>
                        <td style={{ color: "var(--ink-muted)" }}>{row.durationMs}ms</td>
                        <td
                          className="ide-table-cell-clip"
                          title={row.error ?? row.responsePreview ?? row.url}
                          style={{ color: "var(--ink-secondary)" }}
                        >
                          {row.error ?? row.responsePreview ?? row.url}
                        </td>
                      </tr>
                    );
                  });
                })()}
              </tbody>
            </table>
          </div>
          {selectedFuzzIdx !== null && batchRows[selectedFuzzIdx] && (() => {
            const selRow = batchRows[selectedFuzzIdx]!;
            return (
              <div
                style={{
                  padding: "6px 8px",
                  borderRadius: 4,
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--accent-gold-edge)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 5,
                  fontSize: "var(--fs-2xs)",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                  <span className="mono" style={{ color: "var(--accent-gold)", fontWeight: 600 }}>
                    {selRow.payload} · {selRow.blockedByScope ? "BLOCKED" : `HTTP ${selRow.status || "ERR"}`} · {selRow.length}B · {selRow.durationMs}ms
                  </span>
                  <div style={{ display: "inline-flex", gap: 4, flexWrap: "wrap" }}>
                    <button type="button" className="code-action-btn gold" onClick={() => openFuzzRowInRepeater(selRow)}>
                      Open in Repeater
                    </button>
                    <button type="button" className="code-action-btn" onClick={() => sendFuzzRowToAgent(selRow)}>
                      → Agent
                    </button>
                    <button type="button" className="code-action-btn" onClick={() => promoteFuzzRowToFinding(selRow)}>
                      Promote Finding
                    </button>
                    <button
                      type="button"
                      className="code-action-btn"
                      onClick={() =>
                        void copyTextToClipboard(selRow.payload).then((ok) =>
                          pushToast(ok ? "info" : "error", ok ? "Copied payload" : "Copy failed")
                        )
                      }
                    >
                      Copy Payload
                    </button>
                  </div>
                </div>
                <pre
                  className="mono selectable"
                  style={{
                    margin: 0,
                    maxHeight: "calc(110px * var(--ui-zoom, 1))",
                    overflow: "auto",
                    whiteSpace: "pre-wrap",
                    color: "var(--ink-secondary)",
                  }}
                >
                  {[
                    selRow.fullUrl ? `URL: ${selRow.fullUrl}` : "",
                    selRow.resHeaders
                      ? Object.entries(selRow.resHeaders)
                          .slice(0, 12)
                          .map(([k, v]) => `${k}: ${v}`)
                          .join("\n")
                      : "",
                    selRow.error ? `Error: ${selRow.error}` : selRow.responsePreview ?? "",
                  ]
                    .filter(Boolean)
                    .join("\n\n")}
                </pre>
              </div>
            );
          })()}
          </div>
        </div>
      )}

      {/* Responsive Request / Response Split (stacks cleanly when middle pane is narrow) */}
      <div
        style={{
          flex: 1,
          minHeight: "calc(110px * var(--ui-zoom, 1))",
          overflowY: "auto",
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(260px * var(--ui-zoom, 1)), 100%), 1fr))",
        }}
      >
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            padding: 10,
            gap: 7,
            minWidth: 0,
            borderRight: "1px solid var(--border-hairline)",
            borderBottom: "1px solid var(--border-hairline)",
            overflowY: "auto",
          }}
        >
          <div className="eyebrow">Request Headers</div>
          <textarea
            className="field-textarea selectable"
            aria-label="HTTP request headers"
            rows={4}
            value={repeaterDraft.headersText}
            onChange={(e) => setRepeaterDraft({ headersText: e.target.value })}
          />
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="eyebrow">Request Body</span>
            <button type="button" className="pill-btn" onClick={handlePrettyRequestJson}>
              Pretty JSON
            </button>
          </div>
          <textarea
            className="field-textarea selectable"
            aria-label="HTTP request body"
            style={{ flex: 1, minHeight: "calc(120px * var(--ui-zoom, 1))" }}
            value={repeaterDraft.body}
            onChange={(e) => setRepeaterDraft({ body: e.target.value })}
          />
        </div>

        <div style={{ display: "flex", flexDirection: "column", padding: 10, gap: 7, minWidth: 0, overflowY: "auto" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
            <span className="eyebrow">Response</span>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
              {response?.ok && (
                <>
                  {activeRep?.previousResponse && (
                    <button
                      type="button"
                      className="pill-btn"
                      title="Compare current HTTP response against the previous response in Monaco DiffEditor"
                      onClick={() => {
                        const prev = activeRep.previousResponse!;
                        const fmt = (r: typeof response) => {
                          const hdrs =
                            r.orderedHeaders && r.orderedHeaders.length > 0
                              ? r.orderedHeaders.map(([k, v]) => `${k}: ${v}`).join("\n")
                              : Object.entries(r.headers).map(([k, v]) => `${k}: ${v}`).join("\n");
                          return `HTTP ${r.status}\n${hdrs}\n\n${r.body}`;
                        };
                        openDiffTab(
                          `Response Diff: ${repeaterDraft.method} ${activeRep.label}`,
                          `repeater-diff:${activeRep.id}`,
                          fmt(prev),
                          fmt(response)
                        );
                      }}
                    >
                      <FileDiff size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Diff Prev</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className={`pill-btn ${prettyResponse ? "gold-outline" : ""}`}
                    aria-pressed={prettyResponse}
                    onClick={() => setPrettyResponse((v) => !v)}
                  >
                    Pretty JSON
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      const text = prettyResponse ? formattedResponseBody : response.body;
                      void copyTextToClipboard(text).then((ok) =>
                        pushToast(ok ? "info" : "error", ok ? "Copied response body" : "Clipboard write failed")
                      );
                    }}
                  >
                    <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>Copy Body</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn gold-outline"
                    title="Promote this HTTP exchange into a new Security Finding"
                    onClick={() => {
                      const created = createFinding();
                      const hdrPairs =
                        response.orderedHeaders && response.orderedHeaders.length > 0
                          ? response.orderedHeaders
                          : Object.entries(response.headers);
                      const hdrBlock = hdrPairs
                        .slice(0, 24)
                        .map(([k, v]) => `${k}: ${v}`)
                        .join("\n");
                      updateFinding(created.id, {
                        title: `HTTP ${repeaterDraft.method} ${repeaterDraft.url} (${response.status})`,
                        target: repeaterDraft.url,
                        severity: response.status >= 500 ? "high" : "medium",
                        description: `Captured via HTTP Repeater (${repeaterDraft.method} ${repeaterDraft.url}) returning HTTP ${response.status} (${response.sizeBytes} bytes in ${response.durationMs}ms).`,
                        evidenceHttpIds: activeRep?.lastCapturedHttpId ? [activeRep.lastCapturedHttpId] : undefined,
                        pocCommand: formatAsCurl(repeaterDraft.method, repeaterDraft.url, parsedHeaders, repeaterDraft.body),
                        poc: [
                          `Request:\n${repeaterDraft.method} ${repeaterDraft.url}`,
                          repeaterDraft.headersText.trim() ? `Headers:\n${repeaterDraft.headersText.trim()}` : "",
                          repeaterDraft.body.trim() ? `Body:\n${repeaterDraft.body.trim().slice(0, 2000)}` : "",
                          `Response: HTTP ${response.status}\n${hdrBlock}\n\n${(response.body || "").slice(0, 3000)}`,
                        ]
                          .filter(Boolean)
                          .join("\n\n"),
                      });
                      openSpecialTab("finding", `finding:${created.id}`, created.id.toUpperCase(), {
                        findingId: created.id,
                        subtitle: "Finding & PoC",
                      });
                      pushToast("success", `Promoted Repeater response to ${created.id.toUpperCase()}`);
                    }}
                  >
                    <ShieldAlert size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>Promote to Finding</span>
                  </button>
                </>
              )}
              {response?.blockedByScope && (() => {
                let targetHost = "";
                try {
                  targetHost = new URL(repeaterDraft.url.trim()).host;
                } catch {
                  const m = repeaterDraft.url.match(/^(?:https?:\/\/)?([^/\s]+)/i);
                  targetHost = m?.[1] ?? "";
                }
                if (!targetHost) return null;
                return (
                  <button
                    type="button"
                    className="pill-btn gold-outline"
                    onClick={() => {
                      addScopeRule(targetHost, "allow", "Allowed from HTTP Repeater");
                      pushToast("success", `Added ${targetHost} to Rules of Engagement scope`);
                      void handleSend();
                    }}
                  >
                    <ShieldCheck size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>Allow {targetHost} in Scope &amp; Retry</span>
                  </button>
                );
              })()}
              <span
                role="status"
                aria-live="polite"
                className="mono"
                style={{
                  fontSize: "var(--fs-xs)",
                  display: "inline-flex",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 6,
                  maxWidth: "100%",
                }}
              >
                {response && (
                  response.blockedByScope ? (
                    <span className="sev-badge sev-critical">
                      <ShieldAlert size={10} aria-hidden="true" style={{ flexShrink: 0 }} /> Blocked by scope
                    </span>
                  ) : response.ok ? (
                    <>
                      <span className="sev-badge sev-ok" style={{ gap: 6 }}>
                        <ShieldCheck size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span className="mono">{response.status}</span>
                        <span className="mono">{response.durationMs}ms</span>
                        <span className="mono">{response.sizeBytes}B</span>
                      </span>
                      {response.viaProxy && (
                        <span
                          className="sev-badge sev-info mono"
                          title={`Routed via upstream proxy ${response.viaProxy}`}
                          style={{
                            maxWidth: "min(calc(180px * var(--ui-zoom, 1)), 100%)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          via {response.viaProxy}
                        </span>
                      )}
                    </>
                  ) : (
                    <span className="sev-badge sev-high">ERROR</span>
                  )
                )}
              </span>
            </div>
          </div>
          <pre
            role="region"
            tabIndex={0}
            aria-label="HTTP Repeater response output"
            className="mono selectable"
            style={{
              flex: 1,
              margin: 0,
              padding: 9,
              borderRadius: 4,
              background: "var(--bg-surface)",
              border: "1px solid var(--border-hairline)",
              fontSize: "var(--fs-sm)",
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
              overflowY: "auto",
              color: response?.blockedByScope ? "var(--sev-critical)" : "var(--ink-secondary)",
            }}
          >
            {!response
              ? "Click Send to dispatch through Rust Scope Broker & reqwest."
              : response.blockedByScope
                ? `${response.error}\nReason: ${response.scopeReason}`
                : response.error
                  ? `Error: ${response.error}`
                  : `${(response.orderedHeaders && response.orderedHeaders.length > 0
                      ? response.orderedHeaders
                      : Object.entries(response.headers)
                    )
                      .map(([k, v]) => `${k}: ${v}`)
                      .join("\n")}\n\n${formattedResponseBody}`}
          </pre>
        </div>
      </div>

      {/* Collapsible Rust Decoder & JWT Inspector Strip */}
      <div
        style={{
          borderTop: "1px solid var(--border-hairline)",
          background: "var(--bg-surface)",
          flexShrink: 0,
          maxHeight: decoderOpen ? "34%" : undefined,
          overflowY: decoderOpen ? "auto" : undefined,
        }}
      >
        <div
          style={{
            minHeight: "calc(28px * var(--ui-zoom, 1))",
            padding: "2px 10px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 6,
          }}
        >
          <button
            type="button"
            className="breadcrumb-seg"
            aria-expanded={decoderOpen}
            aria-controls={decoderOpen ? "repeater-decoder-panel" : undefined}
            onClick={() => setDecoderOpen((v) => !v)}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 6,
              padding: "2px 5px",
            }}
          >
            <Wrench size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
            <span className="eyebrow" style={{ color: "var(--ink-primary)" }}>
              Decoder &amp; JWT Inspector
            </span>
            {decoderOpen ? <ChevronDown size={12} aria-hidden="true" style={{ flexShrink: 0 }} /> : <ChevronUp size={12} aria-hidden="true" style={{ flexShrink: 0 }} />}
          </button>

          {decoderOpen && (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
              <button
                type="button"
                className="code-action-btn"
                disabled={!decoderOut || decoderOut.startsWith("ERROR:")}
                title="Feed decoder output back into input for chained transforms"
                onClick={() => setDecoderIn(decoderOut)}
              >
                Chain → In
              </button>
              <button
                type="button"
                className="code-action-btn"
                disabled={!decoderOut}
                onClick={() =>
                  void copyTextToClipboard(decoderOut).then((ok) =>
                    pushToast(ok ? "info" : "error", ok ? "Copied decoder output" : "Copy failed")
                  )
                }
              >
                Copy
              </button>
              <button
                type="button"
                className="code-action-btn"
                disabled={!decoderOut || decoderOut.startsWith("ERROR:")}
                title="Replace Repeater request body with decoder output"
                onClick={() => {
                  setRepeaterDraft({ body: decoderOut });
                  pushToast("info", "Inserted decoder output into Repeater request body");
                }}
              >
                → Body
              </button>
              <button
                type="button"
                className="code-action-btn"
                disabled={!decoderIn && !decoderOut}
                onClick={() => {
                  setDecoderIn("");
                  setDecoderOut("");
                }}
              >
                Clear
              </button>
              <Dropdown
                compact
                direction="up"
                align="right"
                width="min(calc(190px * var(--ui-zoom, 1)), 100%)"
                value={decoderOp}
                onChange={setDecoderOp}
                options={DECODER_OPS}
                ariaLabel="Decoder Transform"
              />
            </div>
          )}
        </div>

        {decoderOpen && (
          <div id="repeater-decoder-panel" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(200px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8, padding: "0 10px 10px" }}>
            <textarea
              className="field-textarea selectable"
              aria-label="Decoder transform input"
              placeholder="Paste JWT, Base64, URL, or raw string to decode/transform…"
              rows={3}
              value={decoderIn}
              onChange={(e) => setDecoderIn(e.target.value)}
            />
            <pre
              className="mono selectable"
              role="status"
              tabIndex={0}
              aria-label="Rust decoder transform output"
              aria-live="polite"
              style={{
                margin: 0,
                padding: 7,
                borderRadius: 4,
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-hairline)",
                fontSize: "var(--fs-xs)",
                color: decoderOut.trimStart().startsWith("ERROR:") ? "var(--sev-critical)" : "var(--accent-gold)",
                maxHeight: "calc(86px * var(--ui-zoom, 1))",
                overflow: "auto",
                minWidth: 0,
              }}
            >
              {decoderOut}
            </pre>
          </div>
        )}
      </div>
      </div>
      <ContextMenu
        open={Boolean(repCtx)}
        x={repCtx?.x ?? 0}
        y={repCtx?.y ?? 0}
        onClose={() => setRepCtx(null)}
        ariaLabel="HTTP Repeater tab actions"
        items={
          repCtx
            ? [
                {
                  id: "clone",
                  label: "Clone into New Repeater Tab",
                  icon: <Plus size={12} />,
                  onSelect: () => addRepeaterTab(),
                },
                {
                  id: "curl",
                  label: "Copy Request as cURL",
                  icon: <Copy size={12} />,
                  onSelect: () => handleCopyExport("curl"),
                },
                {
                  id: "ps-curl",
                  label: "Copy as PowerShell curl.exe",
                  icon: <Copy size={12} />,
                  onSelect: () => handleCopyExport("powershell"),
                },
                {
                  id: "py",
                  label: "Copy as Python requests",
                  icon: <Copy size={12} />,
                  onSelect: () => handleCopyExport("python"),
                },
                {
                  id: "js",
                  label: "Copy as JS fetch()",
                  icon: <Copy size={12} />,
                  onSelect: () => handleCopyExport("fetch"),
                },
                { id: "div-1", divider: true },
                {
                  id: "close",
                  label: "Close Repeater Tab",
                  icon: <X size={12} />,
                  danger: true,
                  disabled: repeaterTabs.length <= 1,
                  onSelect: () => closeRepeaterTab(repCtx.tabId),
                },
              ]
            : []
        }
      />
      <ContextMenu
        open={Boolean(fuzzCtx)}
        x={fuzzCtx?.x ?? 0}
        y={fuzzCtx?.y ?? 0}
        onClose={() => setFuzzCtx(null)}
        ariaLabel="Fuzz result actions"
        items={
          fuzzCtx
            ? [
                {
                  id: "fuzz-open-rep",
                  label: "Open in New Repeater Tab",
                  icon: <ExternalLink size={12} />,
                  onSelect: () => openFuzzRowInRepeater(fuzzCtx.row),
                },
                {
                  id: "fuzz-agent",
                  label: "Send Result to Agent",
                  icon: <Paperclip size={12} />,
                  onSelect: () => sendFuzzRowToAgent(fuzzCtx.row),
                },
                {
                  id: "fuzz-finding",
                  label: "Promote to Security Finding",
                  icon: <ShieldAlert size={12} />,
                  onSelect: () => promoteFuzzRowToFinding(fuzzCtx.row),
                },
                {
                  id: "fuzz-copy",
                  label: "Copy Payload",
                  icon: <Copy size={12} />,
                  onSelect: () =>
                    void copyTextToClipboard(fuzzCtx.row.payload).then((ok) =>
                      pushToast(ok ? "info" : "error", ok ? "Copied payload" : "Copy failed")
                    ),
                },
              ]
            : []
        }
      />
    </div>
  );
};

/* ---------------- Interactive HTML/SVG Exploration & Intent DAG ---------------- */
const NODE_ROLE_OPTIONS: Array<{ value: IntentNode["role"]; label: string }> = [
  { value: "objective", label: "Objective" },
  { value: "planner", label: "Planner" },
  { value: "worker", label: "Worker" },
  { value: "asset", label: "Asset / Module" },
  { value: "finding", label: "Finding" },
];

const NODE_STATUS_OPTIONS: Array<{ value: IntentNode["status"]; label: string }> = [
  { value: "queued", label: "Queued" },
  { value: "active", label: "Active" },
  { value: "completed", label: "Completed" },
  { value: "blocked", label: "Blocked" },
  { value: "refuted", label: "Refuted (Dead-End)" },
];

const DAG_VIEW_MEMORY_BY_WORKSPACE: Record<
  string,
  {
    selectedId?: string;
    objectiveInput: string;
    nodeFilter: "all" | "assets" | "active" | "blocked" | "refuted" | "finding";
    graphSearch: string;
    zoom: number;
    pan: { x: number; y: number };
  }
> = {};

function readDagViewMemory(root: string) {
  const key = root || "__default__";
  if (!DAG_VIEW_MEMORY_BY_WORKSPACE[key]) {
    DAG_VIEW_MEMORY_BY_WORKSPACE[key] = {
      selectedId: undefined,
      objectiveInput: "",
      nodeFilter: "all",
      graphSearch: "",
      zoom: 1,
      pan: { x: 0, y: 0 },
    };
  }
  return DAG_VIEW_MEMORY_BY_WORKSPACE[key];
}

const ExplorationGraphView: React.FC<{ onInspectLaneThread?: (threadId: string) => void }> = ({
  onInspectLaneThread,
}) => {
  const restoreFocusSafe = useSafeFocusRestore();
  const {
    workspaceRoot,
    intentNodes,
    findings,
    threads,
    activeRunId,
    openSpecialTab,
    openDiffTab,
    httpRecords,
    sharedHttpqlFilter,
    setSharedHttpqlFilter,
    loadIntoRepeater,
    attachContextChip,
    updateActiveAgentConfig,
    sendUserMessage,
    stopActiveRun,
    createFinding,
    updateFinding,
    addIntentNode,
    updateIntentNode,
    moveIntentNode,
    deleteIntentNode,
    autoLayoutIntentGraph,
    loadStarterIntentGraph,
    clearIntentGraph,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      intentNodes: s.intentNodes,
      findings: s.findings,
      threads: s.threads,
      activeRunId: s.activeRunId,
      openSpecialTab: s.openSpecialTab,
      openDiffTab: s.openDiffTab,
      httpRecords: s.httpRecords,
      sharedHttpqlFilter: s.sharedHttpqlFilter,
      setSharedHttpqlFilter: s.setSharedHttpqlFilter,
      loadIntoRepeater: s.loadIntoRepeater,
      attachContextChip: s.attachContextChip,
      updateActiveAgentConfig: s.updateActiveAgentConfig,
      sendUserMessage: s.sendUserMessage,
      stopActiveRun: s.stopActiveRun,
      createFinding: s.createFinding,
      updateFinding: s.updateFinding,
      addIntentNode: s.addIntentNode,
      updateIntentNode: s.updateIntentNode,
      moveIntentNode: s.moveIntentNode,
      deleteIntentNode: s.deleteIntentNode,
      autoLayoutIntentGraph: s.autoLayoutIntentGraph,
      loadStarterIntentGraph: s.loadStarterIntentGraph,
      clearIntentGraph: s.clearIntentGraph,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );
  const pendingGraphRoute = useWorkbenchStore((s) => s.pendingGraphRoute);
  const clearPendingGraphRoute = useWorkbenchStore((s) => s.clearPendingGraphRoute);
  const initialDagMem = readDagViewMemory(workspaceRoot);
  const [selectedId, setSelectedId] = useState<string | undefined>(
    () => initialDagMem.selectedId ?? intentNodes[1]?.id ?? intentNodes[0]?.id
  );
  const nodeBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [objectiveInput, setObjectiveInput] = useState(() => initialDagMem.objectiveInput);
  const [nodeFilter, setNodeFilter] = useState<"all" | "assets" | "active" | "blocked" | "refuted" | "finding">(
    () =>
      pendingGraphRoute?.nodeFilter === "assets" ||
      pendingGraphRoute?.nodeFilter === "refuted" ||
      pendingGraphRoute?.nodeFilter === "finding" ||
      pendingGraphRoute?.nodeFilter === "all"
        ? pendingGraphRoute.nodeFilter
        : initialDagMem.nodeFilter
  );
  const [graphSearch, setGraphSearch] = useState(() => initialDagMem.graphSearch);
  const [confirmClearGraph, setConfirmClearGraph] = useState(false);
  const [zoom, setZoom] = useState(() => initialDagMem.zoom);
  const [pan, setPan] = useState(() => initialDagMem.pan);
  useEffect(() => {
    const mem = readDagViewMemory(workspaceRoot);
    mem.selectedId = selectedId;
    mem.objectiveInput = objectiveInput;
    mem.nodeFilter = nodeFilter;
    mem.graphSearch = graphSearch;
    mem.zoom = zoom;
    mem.pan = pan;
  }, [workspaceRoot, selectedId, objectiveInput, nodeFilter, graphSearch, zoom, pan]);
  useEffect(() => {
    if (!pendingGraphRoute?.nodeFilter) return;
    const f = pendingGraphRoute.nodeFilter;
    if (f === "assets" || f === "refuted" || f === "finding" || f === "all") {
      setNodeFilter(f);
    }
    clearPendingGraphRoute();
  }, [pendingGraphRoute, clearPendingGraphRoute]);
  const [isPanning, setIsPanning] = useState(false);
  const [draggingNodeId, setDraggingNodeId] = useState<string | null>(null);
  const [editingInspector, setEditingInspector] = useState(false);
  const [confirmDeleteNode, setConfirmDeleteNode] = useState(false);
  const [dagNodeCtx, setDagNodeCtx] = useState<{ x: number; y: number; node: IntentNode } | null>(null);
  const [inspectorHeight, setInspectorHeight] = useState(120);
  const [inspectorCollapsed, setInspectorCollapsed] = useState(false);
  const [draggingInspector, setDraggingInspector] = useState(false);
  const dagRootRef = useRef<HTMLDivElement>(null);
  const [dagPaneHeight, setDagPaneHeight] = useState(0);
  const dagInspectorMaxHRef = useRef(360);
  const canvasWrapRef = useRef<HTMLDivElement>(null);
  const objectiveInputRef = useRef<HTMLInputElement>(null);
  const addNodeBtnRef = useRef<HTMLButtonElement>(null);
  const editBtnRef = useRef<HTMLButtonElement>(null);
  const deleteNodeBtnRef = useRef<HTMLButtonElement>(null);
  const labelInputRef = useRef<HTMLInputElement>(null);
  const zoomRef = useRef(zoom);
  zoomRef.current = zoom;
  const intentNodeCountRef = useRef(intentNodes.length);
  intentNodeCountRef.current = intentNodes.length;
  useEffect(() => {
    const el = canvasWrapRef.current;
    if (!el) return;
    const onNativeWheel = (e: WheelEvent) => {
      if (intentNodeCountRef.current === 0) return;
      e.preventDefault();
      if (e.ctrlKey || e.metaKey) {
        const rect = el.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;
        const factor = e.deltaY < 0 ? 1.1 : 0.9;
        const prevZoom = zoomRef.current;
        const nextZoom = Math.min(2, Math.max(0.45, Number((prevZoom * factor).toFixed(3))));
        const scaleRatio = nextZoom / prevZoom;
        setZoom(nextZoom);
        setPan((p) => ({
          x: Math.round(mx - (mx - p.x) * scaleRatio),
          y: Math.round(my - (my - p.y) * scaleRatio),
        }));
      } else {
        setPan((p) => ({
          x: Math.round(p.x - e.deltaX),
          y: Math.round(p.y - e.deltaY),
        }));
      }
    };
    el.addEventListener("wheel", onNativeWheel, { passive: false });
    return () => {
      el.removeEventListener("wheel", onNativeWheel);
    };
  }, []);
  const suppressNodeClickRef = useRef(false);
  const panDragRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const nodeDragRef = useRef<{
    nodeId: string;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
    moved: boolean;
  } | null>(null);
  const inspectorDragRef = useRef<{ startY: number; origH: number } | null>(null);
  const selected = intentNodes.find((n) => n.id === selectedId) ?? intentNodes[0];
  const bounds = useMemo(() => computeGraphBounds(intentNodes), [intentNodes]);
  const isEditingAssetKindRef = useRef(false);
  const isEditingEvidenceRefsRef = useRef(false);
  const [assetKindDraft, setAssetKindDraft] = useState<string>(() => selected?.assetKind ?? "");
  const [evidenceRefsDraft, setEvidenceRefsDraft] = useState<string>(() =>
    (selected?.evidenceRefs ?? []).join(", ")
  );

  useEffect(() => {
    isEditingAssetKindRef.current = false;
    isEditingEvidenceRefsRef.current = false;
    setAssetKindDraft(selected?.assetKind ?? "");
    setEvidenceRefsDraft((selected?.evidenceRefs ?? []).join(", "));
  }, [selected?.id]);

  const selectedAssetKind = selected?.assetKind ?? "";
  useEffect(() => {
    if (isEditingAssetKindRef.current) return;
    setAssetKindDraft(selectedAssetKind);
  }, [selected?.id, selectedAssetKind]);

  const selectedEvidenceRefsSerialized = (selected?.evidenceRefs ?? []).join(", ");
  useEffect(() => {
    if (isEditingEvidenceRefsRef.current) return;
    setEvidenceRefsDraft(selectedEvidenceRefsSerialized);
  }, [selected?.id, selectedEvidenceRefsSerialized]);

  useEffect(() => {
    if (!selected && editingInspector) {
      setEditingInspector(false);
    }
  }, [selected, editingInspector]);

  useEffect(() => {
    setConfirmDeleteNode(false);
  }, [selected?.id]);

  useEffect(() => {
    if (editingInspector && !inspectorCollapsed) {
      const raf = requestAnimationFrame(() => {
        const el = labelInputRef.current;
        if (el && document.contains(el) && !el.disabled && el.getClientRects().length > 0) el.focus();
      });
      return () => cancelAnimationFrame(raf);
    }
  }, [editingInspector, inspectorCollapsed, selected?.id]);

  const fitGraphToView = React.useCallback(
    (overrideNodes?: IntentNode[]) => {
      const targetNodes = overrideNodes ?? intentNodes;
      const el = canvasWrapRef.current;
      if (!el || targetNodes.length === 0) {
        setZoom(1);
        setPan({ x: 0, y: 0 });
        return;
      }
      const b = computeGraphBounds(targetNodes);
      const contentW = Math.max(240, b.maxX - b.minX + 48);
      const contentH = Math.max(120, b.maxY - b.minY + 48);
      const viewW = Math.max(220, el.clientWidth);
      const viewH = Math.max(140, el.clientHeight);
      const nextZoom = Math.max(0.45, Math.min(1.15, Math.min(viewW / contentW, viewH / contentH)));
      const scaledW = (b.maxX - b.minX) * nextZoom;
      const scaledH = (b.maxY - b.minY) * nextZoom;
      const nextX = Math.round((viewW - scaledW) / 2 - b.minX * nextZoom);
      const nextY = Math.round(Math.max(12, (viewH - scaledH) / 2) - b.minY * nextZoom);
      setZoom(Number(nextZoom.toFixed(2)));
      setPan({ x: nextX, y: nextY });
    },
    [intentNodes]
  );

  // Fit graph once on initial mount if the center pane is narrower than the full DAG canvas
  const graphMountedRef = useRef(true);
  const didInitialFitRef = useRef(false);
  const starterFitRafRef = useRef<number | null>(null);
  useEffect(() => {
    graphMountedRef.current = true;
    return () => {
      graphMountedRef.current = false;
      if (starterFitRafRef.current !== null) {
        cancelAnimationFrame(starterFitRafRef.current);
        starterFitRafRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    const el = dagRootRef.current;
    if (!el) return;
    const update = () => {
      const h = Math.round(el.getBoundingClientRect().height);
      if (h > 0) setDagPaneHeight(h);
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const obs = new ResizeObserver(update);
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  useEffect(() => {
    setSelectedId(undefined);
    setNodeFilter("all");
    setConfirmDeleteNode(false);
    setEditingInspector(false);
    setZoom(1);
    setPan({ x: 0, y: 0 });
    nodeBtnRefs.current = {};
    didInitialFitRef.current = false;
  }, [workspaceRoot]);

  useEffect(() => {
    if (didInitialFitRef.current || !canvasWrapRef.current || intentNodes.length === 0) return;
    didInitialFitRef.current = true;
    if (canvasWrapRef.current.clientWidth < bounds.width) {
      fitGraphToView();
    }
  }, [fitGraphToView, intentNodes.length, bounds.width, workspaceRoot]);

  // Unified window mouse listeners for smooth node drag, canvas pan, and inspector resize
  useEffect(() => {
    const onUp = () => {
      if (inspectorDragRef.current) {
        inspectorDragRef.current = null;
        setDraggingInspector(false);
        document.body.style.cursor = "";
        document.body.classList.remove("resizing-pane");
      }
      if (nodeDragRef.current) {
        if (nodeDragRef.current.moved) {
          suppressNodeClickRef.current = true;
          setTimeout(() => {
            suppressNodeClickRef.current = false;
          }, 0);
        }
        nodeDragRef.current = null;
        setDraggingNodeId(null);
        document.body.classList.remove("resizing-pane");
      }
      if (panDragRef.current) {
        panDragRef.current = null;
        setIsPanning(false);
        document.body.classList.remove("resizing-pane");
      }
    };
    const onMove = (e: MouseEvent) => {
      if (e.buttons === 0 && (inspectorDragRef.current || nodeDragRef.current || panDragRef.current)) {
        onUp();
        return;
      }
      if (inspectorDragRef.current) {
        const delta = inspectorDragRef.current.startY - e.clientY;
        const nextH = Math.max(76, Math.min(dagInspectorMaxHRef.current, inspectorDragRef.current.origH + delta));
        setInspectorHeight(nextH);
        return;
      }
      if (nodeDragRef.current) {
        const drag = nodeDragRef.current;
        const dx = e.clientX - drag.startX;
        const dy = e.clientY - drag.startY;
        if (!drag.moved && Math.hypot(dx, dy) >= 4) {
          drag.moved = true;
          setDraggingNodeId(drag.nodeId);
          document.body.classList.add("resizing-pane");
        }
        if (drag.moved) {
          const scale = Math.max(0.25, zoomRef.current);
          moveIntentNode(drag.nodeId, drag.origX + dx / scale, drag.origY + dy / scale);
        }
        return;
      }
      if (panDragRef.current) {
        setPan({
          x: panDragRef.current.origX + (e.clientX - panDragRef.current.startX),
          y: panDragRef.current.origY + (e.clientY - panDragRef.current.startY),
        });
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onUp();
    };
    const onVis = () => {
      if (document.hidden) onUp();
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    window.addEventListener("blur", onUp);
    window.addEventListener("keydown", onKey);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("blur", onUp);
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("visibilitychange", onVis);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
  }, [moveIntentNode]);

  const handleLaunchSwarm = () => {
    const q = objectiveInput.trim();
    if (!q) return;
    const st = useWorkbenchStore.getState();
    const activeThread = st.threads.find((t) => t.id === st.activeThreadId) ?? st.threads[0];
    if (!activeThread) return;
    if (st.activeRunIdsByThread[activeThread.id] || st.compactingThreads[activeThread.id]) {
      st.pushToast("info", "Wait for the active agent run or compaction to finish before launching an objective.");
      return;
    }
    const effModel = activeThread.config.customModelOverride.trim() || activeThread.config.modelId.trim();
    if (!effModel && (st.remoteModelsByProvider[activeThread.config.provider] ?? []).length === 0) {
      st.pushToast("error", "No live model discovered yet for the active provider. Sync models in Settings first.");
      return;
    }
    useWorkbenchStore.getState().focusAgentStage();
    sendUserMessage(q, { orchestrationModeOverride: "planner-workers" });
    setObjectiveInput("");
    restoreFocusSafe(() => objectiveInputRef.current, () => addNodeBtnRef.current, { guardRef: graphMountedRef });
  };

  const handleAddNode = (parentId?: string) => {
    const created = addIntentNode({
      parentId,
      role: parentId ? "worker" : "objective",
      status: parentId ? "queued" : "active",
    });
    setSelectedId(created.id);
    setInspectorCollapsed(false);
    setEditingInspector(true);
    setInspectorHeight((h) => Math.max(h, 188));
    restoreFocusSafe(
      () => labelInputRef.current,
      () => editBtnRef.current ?? addNodeBtnRef.current,
      { guardRef: graphMountedRef }
    );
    announce(`Added node ${created.label}`, "essential");
  };

  const handleDeleteSelectedNode = () => {
    if (!selected) return;
    const removedLabel = selected.label;
    const remaining = intentNodes.filter((n) => n.id !== selected.id);
    const nextSel = selected.parentId && remaining.some((n) => n.id === selected.parentId)
      ? selected.parentId
      : remaining[0]?.id;
    setConfirmDeleteNode(false);
    deleteIntentNode(selected.id);
    setSelectedId(nextSel);
    if (remaining.length === 0) {
      setEditingInspector(false);
      restoreFocusSafe(() => addNodeBtnRef.current);
    } else {
      restoreFocusSafe(() => editBtnRef.current, () => addNodeBtnRef.current);
    }
    pushToast("info", `Deleted node "${removedLabel}"`);
    announce(`Deleted node ${removedLabel}`, "essential");
  };

  const handleAutoLayout = () => {
    if (intentNodes.length === 0) return;
    const laidOut = layoutIntentGraph(intentNodes);
    autoLayoutIntentGraph();
    fitGraphToView(laidOut);
    pushToast("info", `Auto-laid out ${laidOut.length} graph node${laidOut.length === 1 ? "" : "s"}`);
    announce(`Auto-laid out ${laidOut.length} graph nodes`, "verbose");
  };

  const handleCopyMermaid = () => {
    const mmd = exportGraphToMermaid(intentNodes);
    void copyTextToClipboard(mmd).then((ok) => {
      if (!graphMountedRef.current) return;
      pushToast(
        ok ? "success" : "error",
        ok ? "Copied Exploration DAG as Mermaid flowchart" : "Clipboard write failed"
      );
      if (ok) announce("Copied graph as Mermaid flowchart", "essential");
    });
  };

  const handleCopyJson = () => {
    const json = exportGraphToJson(intentNodes);
    void copyTextToClipboard(json).then((ok) => {
      if (!graphMountedRef.current) return;
      pushToast(
        ok ? "success" : "error",
        ok ? "Copied Exploration DAG as JSON" : "Clipboard write failed"
      );
      if (ok) announce("Copied graph as JSON", "essential");
    });
  };

  const handlePromoteNodeToFinding = () => {
    if (!selected) return;
    const item = createFinding();
    updateFinding(item.id, {
      title: selected.label,
      severity: selected.status === "blocked" ? "info" : "high",
      cvss: selected.status === "blocked" ? 0.0 : 7.5,
      description: selected.detail,
      sourceSinkTrace: [
        `Graph Node: ${selected.id} (${selected.role})`,
        `Model: ${selected.model ?? "Manual / Workspace DAG"}`,
        selected.detail,
      ],
    });
    updateIntentNode(selected.id, { linkedFindingId: item.id });
    openSpecialTab("finding", `finding:${item.id}`, `${item.id.toUpperCase()} · ${selected.label.slice(0, 22)}`, {
      findingId: item.id,
      subtitle: "Finding & PoC",
    });
    const msg = `Promoted graph node to Finding ${item.id.toUpperCase()}`;
    pushToast("success", msg);
    announce(msg, "verbose");
  };

  const matchesFilter = (node: IntentNode) => {
    const sq = graphSearch.trim().toLowerCase();
    if (sq) {
      const hay = `${node.label} ${node.detail ?? ""} ${node.hypothesis ?? ""} ${node.observation ?? ""} ${(node.evidenceRefs ?? []).join(" ")}`.toLowerCase();
      if (!hay.includes(sq)) return false;
    }
    if (nodeFilter === "all") return true;
    if (nodeFilter === "assets") return node.role === "asset";
    if (nodeFilter === "finding") return node.role === "finding";
    return node.status === nodeFilter;
  };

  const colorFor = (status: string, role: string) => {
    if (status === "blocked") return "var(--sev-critical)";
    if (status === "refuted") return "var(--ink-muted)";
    if (role === "finding") return "var(--sev-high)";
    if (role === "asset") return "var(--agent-think)";
    if (status === "active") return "var(--accent-gold)";
    if (status === "queued") return "var(--sev-low)";
    return "var(--sev-ok)";
  };

  const parentOptions = useMemo(() => {
    if (!selected) return [];
    return [
      { value: "", label: "None (Root Node)" },
      ...intentNodes
        .filter((n) => n.id !== selected.id && !wouldCreateCycle(intentNodes, selected.id, n.id))
        .map((n) => ({ value: n.id, label: `${n.label} (${n.role})` })),
    ];
  }, [intentNodes, selected]);

  const effectiveDagInspectorMaxH =
    dagPaneHeight > 0 ? Math.max(76, Math.min(360, Math.floor(dagPaneHeight * 0.48))) : 360;
  dagInspectorMaxHRef.current = effectiveDagInspectorMaxH;
  const effectiveInspectorH = Math.max(
    76,
    Math.min(effectiveDagInspectorMaxH, editingInspector ? Math.max(inspectorHeight, 188) : inspectorHeight)
  );

  return (
    <div
      ref={dagRootRef}
      style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", flexDirection: "column", overflow: "hidden" }}
    >
      <div
        role="region"
        aria-label="Planner to Workers DAG toolbar"
        tabIndex={0}
        style={{
          minHeight: "calc(36px * var(--ui-zoom, 1))",
          maxHeight: "36%",
          overflowY: "auto",
          padding: "5px 10px",
          borderBottom: "1px solid var(--border-hairline)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 6,
          background: "var(--bg-surface)",
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
          <Layers size={13} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
          <span
            title="Planner → Workers DAG"
            style={{
              fontWeight: 600,
              fontSize: "var(--fs-base)",
              whiteSpace: "nowrap",
              overflow: "hidden",
              textOverflow: "ellipsis",
            }}
          >
            Planner → Workers DAG
          </span>
          <span
            className="mono"
            style={{
              fontSize: "var(--fs-2xs)",
              color: "var(--ink-secondary)",
              padding: "1px 5px",
              borderRadius: 3,
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-hairline)",
              flexShrink: 0,
            }}
          >
            {intentNodes.length}
          </span>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 5,
            flex: "1 1 min(calc(180px * var(--ui-zoom, 1)), 100%)",
            minWidth: "min(calc(140px * var(--ui-zoom, 1)), 100%)",
            maxWidth: "min(calc(400px * var(--ui-zoom, 1)), 100%)",
          }}
        >
          <input
            ref={objectiveInputRef}
            type="text"
            className="field-input"
            aria-label="Planner to Workers swarm objective"
            placeholder="Launch live Planner → Workers objective…"
            value={objectiveInput}
            onChange={(e) => setObjectiveInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && !isImeComposing(e) && handleLaunchSwarm()}
          />
          {activeRunId ? (
            <button
              type="button"
              className="pill-btn danger"
              style={{ flexShrink: 0 }}
              onClick={() => {
                stopActiveRun();
                restoreFocusSafe(() => objectiveInputRef.current, () => addNodeBtnRef.current, {
                  guardRef: graphMountedRef,
                });
              }}
              title="Stop active Planner → Workers run"
            >
              <Square size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Stop</span>
            </button>
          ) : (
            <button
              type="button"
              className="pill-btn gold"
              style={{ flexShrink: 0 }}
              onClick={handleLaunchSwarm}
              disabled={!objectiveInput.trim()}
            >
              <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Run</span>
            </button>
          )}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
            <button
              ref={addNodeBtnRef}
              type="button"
              className="pill-btn gold-outline"
              aria-label={selected ? `Add child node under ${selected.label}` : "Add root objective node"}
              style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
              title={selected ? `Add child node under "${selected.label}"` : "Add root objective node"}
              onClick={() => handleAddNode(selected?.id)}
            >
              <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Node</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={intentNodes.length === 0}
              style={{ padding: "2px 7px", fontSize: "var(--fs-2xs)" }}
              title="Auto-arrange nodes into clean topological layers"
              onClick={handleAutoLayout}
            >
              <LayoutGrid size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Auto Layout</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={intentNodes.length === 0}
              style={{ padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
              title="Copy DAG as Mermaid flowchart LR"
              onClick={handleCopyMermaid}
            >
              <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Mermaid</span>
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={intentNodes.length === 0}
              aria-label="Copy DAG as JSON"
              style={{ padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
              title="Copy DAG as JSON"
              onClick={handleCopyJson}
            >
              JSON
            </button>
            {intentNodes.length > 0 && (
              confirmClearGraph ? (
                <span style={{ display: "inline-flex", gap: 3, alignItems: "center" }}>
                  <button
                    type="button"
                    className="pill-btn danger"
                    style={{ padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
                    onClick={() => {
                      clearIntentGraph();
                      setSelectedId(undefined);
                      setConfirmClearGraph(false);
                      pushToast("info", "Cleared Exploration & Intent Graph");
                    }}
                  >
                    Confirm Clear
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    style={{ padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
                    onClick={() => setConfirmClearGraph(false)}
                  >
                    Cancel
                  </button>
                </span>
              ) : (
                <button
                  type="button"
                  className="pill-btn"
                  style={{ padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
                  title="Clear all nodes from graph"
                  onClick={() => setConfirmClearGraph(true)}
                >
                  Clear
                </button>
              )
            )}
          </div>
          <input
            type="text"
            className="field-input"
            aria-label="Search graph nodes"
            placeholder="Search nodes…"
            value={graphSearch}
            onChange={(e) => setGraphSearch(e.target.value)}
            style={{ width: "calc(120px * var(--ui-zoom, 1))", padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
          />
          <div
            role="group"
            aria-label="Filter graph nodes"
            style={{ display: "inline-flex", alignItems: "center", gap: 3, flexWrap: "wrap" }}
          >
            {(["all", "assets", "active", "blocked", "refuted", "finding"] as const).map((f) => {
              const count =
                f === "all"
                  ? intentNodes.length
                  : f === "assets"
                    ? intentNodes.filter((n) => n.role === "asset").length
                    : f === "finding"
                      ? intentNodes.filter((n) => n.role === "finding").length
                      : intentNodes.filter((n) => n.status === f).length;
              return (
              <button
                key={f}
                type="button"
                className={`pill-btn ${nodeFilter === f ? "gold-outline" : ""}`}
                aria-pressed={nodeFilter === f}
                onClick={() => setNodeFilter(f)}
                style={{ padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
              >
                {f === "all"
                  ? "All"
                  : f === "assets"
                    ? "Assets"
                    : f === "finding"
                      ? "Findings"
                      : f[0].toUpperCase() + f.slice(1)}
                {count > 0 ? ` (${count})` : ""}
              </button>
              );
            })}
          </div>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 3 }}>
            <button
              type="button"
              className="icon-btn"
              aria-label="Zoom out graph"
              title="Zoom Out Graph"
              onClick={() => {
                const next = Math.max(0.45, Number((zoom - 0.1).toFixed(2)));
                setZoom(next);
                announce(`Graph zoom ${Math.round(next * 100)}%`, "verbose");
              }}
            >
              <Minus size={11} aria-hidden="true" />
            </button>
            <button
              type="button"
              className="pill-btn mono"
              aria-label={`Graph zoom ${Math.round(zoom * 100)}%. Click to reset zoom and pan`}
              style={{ padding: "2px 5px", fontSize: "var(--fs-2xs)" }}
              title="Reset zoom to 100% and origin"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
                announce("Reset graph zoom to 100%", "verbose");
              }}
            >
              {Math.round(zoom * 100)}%
            </button>
            <button
              type="button"
              className="icon-btn"
              aria-label="Zoom in graph"
              title="Zoom In Graph"
              onClick={() => {
                const next = Math.min(2, Number((zoom + 0.1).toFixed(2)));
                setZoom(next);
                announce(`Graph zoom ${Math.round(next * 100)}%`, "verbose");
              }}
            >
              <Plus size={11} aria-hidden="true" />
            </button>
            <button
              type="button"
              className="pill-btn"
              disabled={intentNodes.length === 0}
              style={{ padding: "2px 6px", fontSize: "var(--fs-2xs)" }}
              title="Fit entire exploration graph into visible middle pane (Shortcut: 0; cycle nodes: [ / ])"
              onClick={() => {
                fitGraphToView();
                announce("Fitted exploration graph to view", "verbose");
              }}
            >
              Fit
            </button>
          </div>
        </div>
      </div>

      {/* Dot-grid Canvas with Dynamic Bounds, Drag-to-Reposition Cards & Adaptive SVG Bezier Wires */}
      <div
        ref={canvasWrapRef}
        className="graph-grid"
        data-custom-pinch-zoom="true"
        role="region"
        tabIndex={intentNodes.length > 0 ? 0 : undefined}
        aria-label="Exploration and Intent DAG canvas (press [ or ] to cycle nodes, 0 to fit graph)"
        onKeyDown={(e) => {
          if (intentNodes.length === 0) return;
          const tag = (e.target as HTMLElement | null)?.tagName;
          if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
          if (e.key === "[" || e.key === "]") {
            e.preventDefault();
            const pool = intentNodes.filter(matchesFilter);
            const list = pool.length > 0 ? pool : intentNodes;
            const curIdx = list.findIndex((n) => n.id === selectedId);
            const delta = e.key === "]" ? 1 : -1;
            const nextIdx = curIdx < 0 ? 0 : (curIdx + delta + list.length) % list.length;
            const targetNode = list[nextIdx];
            if (targetNode) {
              setSelectedId(targetNode.id);
              announce(`Selected node ${targetNode.label} (${targetNode.role})`, "verbose");
              restoreFocusSafe(() => {
                const el = nodeBtnRefs.current[targetNode.id];
                if (el && document.contains(el) && !el.disabled) {
                  el.scrollIntoView({ block: "nearest", inline: "nearest" });
                  return el;
                }
                return null;
              }, () => addNodeBtnRef.current);
            }
          } else if (e.key === "0" && !e.metaKey && !e.ctrlKey && !e.altKey) {
            e.preventDefault();
            fitGraphToView();
            announce("Fitted exploration graph to view", "verbose");
          }
        }}
        style={{
          flex: 1,
          minHeight: 72,
          overflow: "hidden",
          position: "relative",
          backgroundColor: "var(--bg-surface)",
          cursor: draggingNodeId || isPanning ? "grabbing" : "grab",
        }}
        onMouseDown={(e) => {
          if (e.button !== 0) return;
          if (intentNodes.length === 0) return;
          if ((e.target as HTMLElement).closest("button")) return;
          e.preventDefault();
          document.body.classList.add("resizing-pane");
          panDragRef.current = { startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y };
          setIsPanning(true);
        }}
      >
        {intentNodes.length === 0 ? (
          <div
            style={{
              minHeight: "100%",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              textAlign: "center",
              padding: "16px 14px",
            }}
          >
            <div
              style={{
                margin: "auto 0",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                gap: 10,
                maxWidth: "100%",
              }}
            >
              <div
                style={{
                  width: "calc(42px * var(--ui-zoom, 1))",
                  height: "calc(42px * var(--ui-zoom, 1))",
                  borderRadius: 10,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border-strong)",
                }}
              >
                <Layers size={20} aria-hidden="true" color="var(--accent-gold)" />
              </div>
              <div style={{ maxWidth: "min(100%, calc(420px * var(--ui-zoom, 1)))" }}>
                <div style={{ fontWeight: 700, fontSize: "var(--fs-md)", color: "var(--ink-primary)" }}>
                  Exploration &amp; Intent Graph
                </div>
                <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-secondary)", marginTop: 4, lineHeight: 1.5 }}>
                  Launch a live Planner → Workers objective above, or build a workflow graph manually. Drag nodes to rearrange, export to Mermaid or JSON, and persist per workspace.
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: 8, flexWrap: "wrap", marginTop: 2 }}>
                <button
                  type="button"
                  className="pill-btn gold"
                  onClick={() => handleAddNode(undefined)}
                >
                  <Plus size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Add Root Objective</span>
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => {
                    loadStarterIntentGraph();
                    const seeded = useWorkbenchStore.getState().intentNodes;
                    const firstId = seeded[0]?.id;
                    setSelectedId(firstId);
                    if (starterFitRafRef.current !== null) {
                      cancelAnimationFrame(starterFitRafRef.current);
                    }
                    starterFitRafRef.current = requestAnimationFrame(() => {
                      starterFitRafRef.current = null;
                      if (!graphMountedRef.current) return;
                      fitGraphToView(useWorkbenchStore.getState().intentNodes);
                    });
                    restoreFocusSafe(
                      () => (firstId ? nodeBtnRefs.current[firstId] : null),
                      () => addNodeBtnRef.current,
                      { guardRef: graphMountedRef }
                    );
                    pushToast("success", "Loaded starter workspace review workflow");
                    announce("Loaded starter workspace review workflow");
                  }}
                >
                  <LayoutGrid size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Load Starter Workflow</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div
            style={{
              position: "relative",
              width: bounds.width,
              height: bounds.height,
              transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
              transformOrigin: "0 0",
            }}
          >
            <svg
              width={bounds.width}
              height={bounds.height}
              aria-hidden="true"
              style={{ position: "absolute", inset: 0, pointerEvents: "none", overflow: "visible" }}
            >
              <defs>
                <marker
                  id="dag-arrow"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ink-muted)" />
                </marker>
                <marker
                  id="dag-arrow-blocked"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--sev-critical)" />
                </marker>
              </defs>
              {intentNodes
                .filter((n) => n.parentId)
                .map((node) => {
                  const parent = intentNodes.find((p) => p.id === node.parentId);
                  if (!parent) return null;
                  const dimmed = !matchesFilter(node) && !matchesFilter(parent);
                  const startX = parent.x + GRAPH_NODE_W;
                  const startY = parent.y + GRAPH_NODE_H / 2;
                  const endX = node.x;
                  const endY = node.y + GRAPH_NODE_H / 2;
                  const forwardSpan = endX - startX;
                  const childAbove = node.y + GRAPH_NODE_H < parent.y;
                  const midX = Math.round((startX + endX) / 2);
                  const midY = childAbove
                    ? Math.round((parent.y + node.y + GRAPH_NODE_H) / 2)
                    : Math.round((parent.y + GRAPH_NODE_H + node.y) / 2);
                  const points =
                    forwardSpan >= 16
                      ? `${startX},${startY} ${midX},${startY} ${midX},${endY} ${endX},${endY}`
                      : childAbove
                        ? `${parent.x + GRAPH_NODE_W / 2},${parent.y} ${parent.x + GRAPH_NODE_W / 2},${midY} ${node.x + GRAPH_NODE_W / 2},${midY} ${node.x + GRAPH_NODE_W / 2},${node.y + GRAPH_NODE_H}`
                        : `${parent.x + GRAPH_NODE_W / 2},${parent.y + GRAPH_NODE_H} ${parent.x + GRAPH_NODE_W / 2},${midY} ${node.x + GRAPH_NODE_W / 2},${midY} ${node.x + GRAPH_NODE_W / 2},${node.y}`;
                  const isBlocked = node.status === "blocked";
                  const isRefuted = node.status === "refuted";
                  return (
                    <polyline
                      key={`${parent.id}->${node.id}`}
                      points={points}
                      fill="none"
                      stroke={isBlocked ? "var(--sev-critical)" : "var(--ink-muted)"}
                      strokeWidth={1.6}
                      strokeOpacity={dimmed ? 0.25 : isRefuted ? 0.5 : 0.85}
                      strokeDasharray={isBlocked || isRefuted ? "4 4" : undefined}
                      markerEnd={isBlocked ? "url(#dag-arrow-blocked)" : "url(#dag-arrow)"}
                    />
                  );
                })}
            </svg>

            {intentNodes.map((node) => {
              const isSel = node.id === selected?.id;
              const accent = colorFor(node.status, node.role);
              const matched = matchesFilter(node);
              const borderCol = isSel ? "var(--accent-gold)" : "var(--border-strong)";
              const isDraggingThis = draggingNodeId === node.id;
              return (
                <button
                  key={node.id}
                  ref={(el) => {
                    nodeBtnRefs.current[node.id] = el;
                  }}
                  type="button"
                  className={`dag-node-card ${isSel ? "selected" : ""}`}
                  aria-pressed={isSel}
                  title={`${node.label}${node.model ? ` — ${node.model}` : ""}`}
                  aria-label={`${node.label}, ${node.role}, ${node.status}. Drag or press Shift plus Arrow keys to reposition.`}
                  onMouseDown={(e) => {
                    if (e.button !== 0) return;
                    e.stopPropagation();
                    setSelectedId(node.id);
                    nodeDragRef.current = {
                      nodeId: node.id,
                      startX: e.clientX,
                      startY: e.clientY,
                      origX: node.x,
                      origY: node.y,
                      moved: false,
                    };
                  }}
                  onClick={() => {
                    if (suppressNodeClickRef.current) return;
                    setSelectedId(node.id);
                  }}
                  onDoubleClick={() => {
                    setSelectedId(node.id);
                    setInspectorCollapsed(false);
                    setEditingInspector(true);
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setSelectedId(node.id);
                    setDagNodeCtx({ x: e.clientX, y: e.clientY, node });
                  }}
                  onKeyDown={(e) => {
                    if (e.shiftKey) {
                      const step = 20;
                      let nx = node.x;
                      let ny = node.y;
                      if (e.key === "ArrowRight") nx = node.x + step;
                      else if (e.key === "ArrowLeft") nx = Math.max(12, node.x - step);
                      else if (e.key === "ArrowDown") ny = node.y + step;
                      else if (e.key === "ArrowUp") ny = Math.max(12, node.y - step);
                      else return;
                      e.preventDefault();
                      moveIntentNode(node.id, nx, ny);
                      announce(`Moved ${node.label} to ${nx}, ${ny}`, "verbose");
                    }
                  }}
                  style={{
                    position: "absolute",
                    left: node.x,
                    top: node.y,
                    width: GRAPH_NODE_W,
                    minHeight: GRAPH_NODE_H,
                    padding: "7px 10px",
                    borderRadius: 5,
                    textAlign: "left",
                    cursor: isDraggingThis ? "grabbing" : "grab",
                    opacity: matched ? 1 : 0.34,
                    background: "var(--bg-elevated)",
                    border: `1px solid ${borderCol}`,
                    outlineOffset: 2,
                    display: "flex",
                    flexDirection: "column",
                    gap: 3,
                    zIndex: isDraggingThis ? 10 : isSel ? 5 : 1,
                    userSelect: "none",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: "var(--fs-2xs)", fontWeight: 500, color: accent }}>
                    {node.role === "asset" && node.assetKind ? (
                      <>
                        <span>Asset</span>
                        <span style={{ color: "var(--ink-secondary)" }}>{node.assetKind}</span>
                      </>
                    ) : (
                      <>
                        <span>{node.role.charAt(0).toUpperCase() + node.role.slice(1)}</span>
                        <span style={{ color: "var(--ink-secondary)" }}>{node.status}</span>
                      </>
                    )}
                  </div>
                  <div
                    style={{
                      fontSize: "var(--fs-sm)",
                      fontWeight: 600,
                      color: node.status === "refuted" ? "var(--ink-muted)" : "var(--ink-primary)",
                      textDecoration: node.status === "refuted" ? "line-through" : undefined,
                      lineHeight: 1.3,
                      overflow: "hidden",
                      display: "-webkit-box",
                      WebkitLineClamp: 2,
                      WebkitBoxOrient: "vertical",
                      overflowWrap: "anywhere",
                    }}
                  >
                    {node.label}
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: "var(--fs-2xs)",
                      color: "var(--ink-muted)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      width: "100%",
                    }}
                  >
                    {node.model ?? "Workspace DAG"}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Resizable, Full-Width Selected Node Inspector with Inline Editing */}
      {selected && (
        <>
          {!inspectorCollapsed && (
            <div
              className={`resizer-h ${draggingInspector ? "dragging" : ""}`}
              role="separator"
              tabIndex={0}
              aria-orientation="horizontal"
              aria-valuenow={effectiveInspectorH}
              aria-valuetext={`${effectiveInspectorH} pixels`}
              aria-valuemin={76}
              aria-valuemax={effectiveDagInspectorMaxH}
              aria-label="Resize node inspector panel (Drag or Arrow keys; double-click to reset)"
              title="Drag to resize node inspector · Double-click to reset"
              onMouseDown={(e) => {
                if (e.button !== 0) return;
                e.preventDefault();
                inspectorDragRef.current = { startY: e.clientY, origH: effectiveInspectorH };
                setDraggingInspector(true);
                document.body.style.cursor = "row-resize";
                document.body.classList.add("resizing-pane");
              }}
              onDoubleClick={() => {
                const resetH = Math.min(120, effectiveDagInspectorMaxH);
                setInspectorHeight(resetH);
                announce(`Reset node inspector height to ${resetH} pixels`, "verbose");
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setInspectorHeight((h) => Math.min(effectiveDagInspectorMaxH, Math.min(h, effectiveDagInspectorMaxH) + 16));
                } else if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setInspectorHeight((h) => Math.max(76, Math.min(h, effectiveDagInspectorMaxH) - 16));
                } else if (e.key === "Home") {
                  e.preventDefault();
                  const resetH = Math.min(120, effectiveDagInspectorMaxH);
                  setInspectorHeight(resetH);
                  announce(`Reset node inspector height to ${resetH} pixels`, "verbose");
                }
              }}
            />
          )}
          <div
            style={{
              height: inspectorCollapsed ? "auto" : effectiveInspectorH,
              maxHeight: inspectorCollapsed ? undefined : "48%",
              flexShrink: 0,
              borderTop: "1px solid var(--border-hairline)",
              background: "var(--bg-surface)",
              display: "flex",
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            {/* Header Row: Node role/status badge + wrapping action cluster */}
            <div
              role={!inspectorCollapsed ? "region" : undefined}
              aria-label={!inspectorCollapsed ? "Selected node inspector actions" : undefined}
              tabIndex={!inspectorCollapsed ? 0 : undefined}
              style={{
                padding: "6px 12px",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 6,
                borderBottom: inspectorCollapsed ? "none" : "1px solid var(--border-hairline)",
                flexShrink: 0,
                maxHeight: inspectorCollapsed ? undefined : "46%",
                overflowY: inspectorCollapsed ? undefined : "auto",
              }}
            >
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap" }}>
                <span
                  className="eyebrow"
                  style={{
                    color: colorFor(selected.status, selected.role),
                    whiteSpace: "nowrap",
                  }}
                >
                  {selected.role.charAt(0).toUpperCase() + selected.role.slice(1)} ({selected.status.charAt(0).toUpperCase() + selected.status.slice(1)})
                </span>
                {selected.model && (
                  <span
                    className="mono"
                    title={selected.model}
                    style={{
                      fontSize: "var(--fs-2xs)",
                      color: "var(--ink-secondary)",
                      padding: "1px 5px",
                      borderRadius: 3,
                      background: "var(--bg-elevated)",
                      border: "1px solid var(--border-hairline)",
                      maxWidth: "100%",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {selected.model}
                  </span>
                )}
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
                {selected.linkedThreadId &&
                  onInspectLaneThread &&
                  threads.some((t) => t.id === selected.linkedThreadId) && (
                  <button
                    type="button"
                    className="pill-btn gold"
                    onClick={() => onInspectLaneThread(selected.linkedThreadId!)}
                    title="Inspect live transcript, context usage, or resume this swarm lane"
                  >
                    <ExternalLink size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>View / Resume Lane</span>
                  </button>
                )}
                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => handleAddNode(selected.id)}
                  title="Add child node connected to this node"
                >
                  <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Child</span>
                </button>
                <button
                  ref={editBtnRef}
                  type="button"
                  className={`pill-btn ${editingInspector ? "gold" : ""}`}
                  aria-pressed={editingInspector}
                  onClick={() => {
                    const next = !editingInspector;
                    setEditingInspector(next);
                    if (next) setInspectorCollapsed(false);
                  }}
                >
                  <Pencil size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>{editingInspector ? "Done" : "Edit"}</span>
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  title={`Attach node ${selected.label} to Right Agent Dock`}
                  onClick={() => {
                    attachContextChip({
                      id: `node:${selected.id}`,
                      kind: "target",
                      label: `@intent:${selected.id}`,
                      detail: selected.label,
                      payload: `Intent DAG Node [${selected.role}/${selected.status}]: ${selected.label}\n${selected.detail || ""}`.trim(),
                    });
                    useWorkbenchStore.getState().focusAgentStage();
                    pushToast("info", `Attached @intent:${selected.id} to Agent context`);
                    announce(`Attached node ${selected.label} to Agent context`, "verbose");
                  }}
                >
                  <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Steer in Agent</span>
                </button>
                {(() => {
                  const matched =
                    (selected.linkedFindingId
                      ? findings.find((f) => f.id === selected.linkedFindingId)
                      : undefined) ??
                    (selected.role === "finding"
                      ? findings.find(
                          (f) =>
                            selected.label.toLowerCase().includes(f.id.toLowerCase()) ||
                            selected.id.toLowerCase().includes(f.id.toLowerCase())
                        )
                      : undefined);
                  if (matched) {
                    return (
                      <button
                        type="button"
                        className="pill-btn gold"
                        onClick={() => {
                          openSpecialTab(
                            "finding",
                            `finding:${matched.id}`,
                            `${matched.id.toUpperCase()} · ${matched.title.slice(0, 22)}`,
                            { findingId: matched.id }
                          );
                        }}
                      >
                        Open Finding
                      </button>
                    );
                  }
                  return (
                    <button
                      type="button"
                      className="pill-btn gold-outline"
                      onClick={handlePromoteNodeToFinding}
                    >
                      <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Promote Finding</span>
                    </button>
                  );
                })()}
                <button
                  ref={deleteNodeBtnRef}
                  type="button"
                  className={`icon-btn ${confirmDeleteNode ? "active" : ""}`}
                  aria-expanded={confirmDeleteNode}
                  aria-controls={confirmDeleteNode ? "dag-delete-node-confirm" : undefined}
                  aria-label={`Delete node ${selected.label}`}
                  title="Delete Selected Node (re-parents children cleanly)"
                  style={{ color: "var(--sev-critical)" }}
                  onClick={() => {
                    const next = !confirmDeleteNode;
                    setConfirmDeleteNode(next);
                    if (next) setInspectorCollapsed(false);
                  }}
                >
                  <Trash2 size={11} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-expanded={!inspectorCollapsed}
                  aria-controls={!inspectorCollapsed ? "dag-node-inspector-body" : undefined}
                  aria-label={inspectorCollapsed ? "Expand node details" : "Collapse node details"}
                  title={inspectorCollapsed ? "Expand Node Details" : "Collapse Node Details"}
                  onClick={() => setInspectorCollapsed((v) => !v)}
                >
                  {inspectorCollapsed ? <ChevronUp size={12} aria-hidden="true" /> : <ChevronDown size={12} aria-hidden="true" />}
                </button>
              </div>
            </div>

            {confirmDeleteNode && (
              <div
                id="dag-delete-node-confirm"
                role="alert"
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setConfirmDeleteNode(false);
                    restoreFocusSafe(() => deleteNodeBtnRef.current, () => addNodeBtnRef.current);
                  }
                }}
                style={{
                  padding: "6px 10px",
                  borderBottom: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                  background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  flexWrap: "wrap",
                  fontSize: "var(--fs-xs)",
                  flexShrink: 0,
                }}
              >
                <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                  Delete node <strong>{selected.label}</strong> (children will be re-parented)?
                </span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0, flexWrap: "wrap", maxWidth: "100%" }}>
                  <button
                    type="button"
                    className="pill-btn"
                    autoFocus
                    onClick={() => {
                      setConfirmDeleteNode(false);
                      restoreFocusSafe(() => deleteNodeBtnRef.current, () => addNodeBtnRef.current);
                    }}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="pill-btn danger"
                    onClick={handleDeleteSelectedNode}
                  >
                    Confirm Delete
                  </button>
                </div>
              </div>
            )}

            {/* Full-Width Scrollable Node Inspector Body (View or Inline Edit) */}
            {!inspectorCollapsed && (
              <div
                id="dag-node-inspector-body"
                role="region"
                tabIndex={0}
                aria-label="Selected node details"
                className="selectable"
                style={{
                  flex: 1,
                  minHeight: 0,
                  overflowY: "auto",
                  padding: "8px 12px 10px",
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                }}
              >
                {editingInspector ? (
                  <div
                    onKeyDown={(e) => {
                      if (e.key === "Escape" && !e.defaultPrevented) {
                        e.preventDefault();
                        e.stopPropagation();
                        e.nativeEvent.stopPropagation();
                        if (!selected.label.trim()) {
                          updateIntentNode(selected.id, { label: "Untitled Node" });
                        }
                        setEditingInspector(false);
                        restoreFocusSafe(() => editBtnRef.current, () => addNodeBtnRef.current);
                      }
                    }}
                    style={{ display: "flex", flexDirection: "column", gap: 6 }}
                  >
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(145px * var(--ui-zoom, 1)), 100%), 1fr))",
                        gap: 8,
                        alignItems: "end",
                      }}
                    >
                      <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                        <span className="eyebrow">Node Label</span>
                        <input
                          ref={labelInputRef}
                          type="text"
                          className="field-input"
                          placeholder="Short descriptive title…"
                          value={selected.label}
                          onChange={(e) => updateIntentNode(selected.id, { label: e.target.value })}
                          onBlur={() => {
                            if (!selected.label.trim()) {
                              updateIntentNode(selected.id, { label: "Untitled Node" });
                            }
                          }}
                        />
                      </label>
                      <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                        <span className="eyebrow">Role</span>
                        <Dropdown
                          ariaLabel="Node role"
                          value={selected.role}
                          onChange={(role) => updateIntentNode(selected.id, { role })}
                          options={NODE_ROLE_OPTIONS}
                        />
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                        <span className="eyebrow">Status</span>
                        <Dropdown
                          ariaLabel="Node status"
                          value={selected.status}
                          onChange={(status) => updateIntentNode(selected.id, { status })}
                          options={NODE_STATUS_OPTIONS}
                        />
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                        <span className="eyebrow">Parent Node</span>
                        <Dropdown
                          ariaLabel="Parent node connection"
                          value={selected.parentId ?? ""}
                          onChange={(parentId) => updateIntentNode(selected.id, { parentId: parentId || undefined })}
                          options={parentOptions}
                        />
                      </div>
                      <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                        <span className="eyebrow">Asset Kind</span>
                        <input
                          type="text"
                          className="field-input"
                          placeholder="endpoint, host, contract, auth…"
                          value={assetKindDraft}
                          onFocus={() => {
                            isEditingAssetKindRef.current = true;
                          }}
                          onChange={(e) => {
                            const raw = e.target.value;
                            setAssetKindDraft(raw);
                            updateIntentNode(selected.id, { assetKind: raw.trim() || undefined });
                          }}
                          onBlur={() => {
                            isEditingAssetKindRef.current = false;
                            const clean = assetKindDraft.trim();
                            setAssetKindDraft(clean);
                            updateIntentNode(selected.id, { assetKind: clean || undefined });
                          }}
                        />
                      </label>
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                      <span className="eyebrow">Node Detail / Notes</span>
                      <textarea
                        className="field-textarea selectable"
                        rows={2}
                        placeholder="Describe objectives, inputs, checks, or key artifacts…"
                        value={selected.detail}
                        onChange={(e) => updateIntentNode(selected.id, { detail: e.target.value })}
                      />
                    </label>
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(180px * var(--ui-zoom, 1)), 100%), 1fr))",
                        gap: 8,
                      }}
                    >
                      <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                        <span className="eyebrow">Hypothesis</span>
                        <textarea
                          className="field-textarea selectable"
                          rows={2}
                          placeholder="Specific security hypothesis being tested…"
                          value={selected.hypothesis ?? ""}
                          onChange={(e) =>
                            updateIntentNode(selected.id, { hypothesis: e.target.value || undefined })
                          }
                        />
                      </label>
                      <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                        <span className="eyebrow">Observation / Outcome</span>
                        <textarea
                          className="field-textarea selectable"
                          rows={2}
                          placeholder="Observed result (or why refuted as a dead-end)…"
                          value={selected.observation ?? ""}
                          onChange={(e) =>
                            updateIntentNode(selected.id, { observation: e.target.value || undefined })
                          }
                        />
                      </label>
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                      <span className="eyebrow">Evidence Refs (comma or newline separated)</span>
                      <input
                        type="text"
                        className="field-input mono"
                        placeholder="src/auth.rs:42, http:req-123"
                        value={evidenceRefsDraft}
                        onFocus={() => {
                          isEditingEvidenceRefsRef.current = true;
                        }}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setEvidenceRefsDraft(raw);
                          const refs = raw
                            .split(/[,\n]+/)
                            .map((s) => s.trim())
                            .filter(Boolean);
                          updateIntentNode(selected.id, { evidenceRefs: refs.length > 0 ? refs : undefined });
                        }}
                        onBlur={() => {
                          isEditingEvidenceRefsRef.current = false;
                          const refs = evidenceRefsDraft
                            .split(/[,\n]+/)
                            .map((s) => s.trim())
                            .filter(Boolean);
                          setEvidenceRefsDraft(refs.join(", "));
                          updateIntentNode(selected.id, { evidenceRefs: refs.length > 0 ? refs : undefined });
                        }}
                      />
                    </label>
                  </div>
                ) : (
                  <>
                    <div
                      style={{
                        fontWeight: 600,
                        fontSize: "var(--fs-md)",
                        color: "var(--ink-primary)",
                        lineHeight: 1.35,
                        overflowWrap: "anywhere",
                        wordBreak: "break-word",
                      }}
                    >
                      {selected.label}
                    </div>
                    <div
                      style={{
                        fontSize: "var(--fs-sm)",
                        color: "var(--ink-secondary)",
                        lineHeight: 1.48,
                        overflowWrap: "anywhere",
                        wordBreak: "break-word",
                      }}
                    >
                      {selected.detail}
                    </div>
                    {selected.hypothesis && (
                      <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-primary)", lineHeight: 1.45, overflowWrap: "anywhere", wordBreak: "break-word" }}>
                        <strong className="mono" style={{ color: "var(--ink-muted)", marginRight: 6 }}>HYPOTHESIS:</strong>
                        {selected.hypothesis}
                      </div>
                    )}
                    {selected.observation && (
                      <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", lineHeight: 1.45, overflowWrap: "anywhere", wordBreak: "break-word" }}>
                        <strong className="mono" style={{ color: "var(--ink-muted)", marginRight: 6 }}>OBSERVATION:</strong>
                        {selected.observation}
                      </div>
                    )}
                    {selected.evidenceRefs && selected.evidenceRefs.length > 0 && (
                      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 4 }}>
                        <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                          Evidence:
                        </span>
                        {selected.evidenceRefs.map((refStr, idx) => {
                          const trimmed = refStr.trim();
                          const isHttpUrl = /^https?:\/\//i.test(trimmed);
                          const httpIdMatch = /^http[:-](.+)$/i.exec(trimmed);
                          const matchedHttpRec = useWorkbenchStore
                            .getState()
                            .httpRecords.find(
                              (r) =>
                                r.id === trimmed ||
                                (httpIdMatch && r.id === httpIdMatch[1])
                            );
                          return (
                            <button
                              key={`${refStr}-${idx}`}
                              type="button"
                              className="code-action-btn mono"
                              title={
                                matchedHttpRec
                                  ? `Open captured HTTP ${matchedHttpRec.method} ${matchedHttpRec.path} in Repeater`
                                  : isHttpUrl
                                    ? `Test ${trimmed} in HTTP Repeater`
                                    : `Open ${trimmed}`
                              }
                              onClick={() => {
                                const st = useWorkbenchStore.getState();
                                if (matchedHttpRec) {
                                  st.loadIntoRepeater(matchedHttpRec, { newTab: true });
                                } else if (isHttpUrl) {
                                  st.setRepeaterDraft({ method: "GET", url: trimmed });
                                  st.openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                                    subtitle: trimmed,
                                  });
                                  pushToast("info", `Loaded ${trimmed} into HTTP Repeater`);
                                } else {
                                  const match = trimmed.match(/^(.+?):(\d+)(?::\d+)?$/);
                                  const refPath = match ? match[1]! : trimmed;
                                  const refLine = match ? Number(match[2]) : undefined;
                                  void st.openWorkspaceFileRef(refPath, refLine);
                                }
                              }}
                            >
                              {refStr}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </div>
        </>
      )}
      <ContextMenu
        open={Boolean(dagNodeCtx)}
        x={dagNodeCtx?.x ?? 0}
        y={dagNodeCtx?.y ?? 0}
        onClose={() => setDagNodeCtx(null)}
        ariaLabel="Intent DAG node actions"
        items={
          dagNodeCtx
            ? (() => {
                const n = dagNodeCtx.node;
                const urlMatch = `${n.label} ${n.detail ?? ""}`.match(/https?:\/\/[^\s"'<>]+/i);
                const cleanLabel = n.label.trim();
                const isBareHostname =
                  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"'<>]*)?$/i.test(
                    cleanLabel
                  ) || /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:\/[^\s"'<>]*)?$/i.test(cleanLabel);
                const hostLike =
                  n.role === "asset" && (n.assetKind === "endpoint" || n.assetKind === "host")
                    ? urlMatch?.[0] ?? (isBareHostname ? cleanLabel : null)
                    : urlMatch?.[0] ?? null;
                const targetUrl = hostLike
                  ? /^https?:\/\//i.test(hostLike)
                    ? hostLike
                    : `https://${hostLike.replace(/^\/+/, "")}`
                  : null;
                return [
                  ...(targetUrl
                    ? [
                        {
                          id: "dag-open-rep",
                          label: "Open Asset in Repeater",
                          icon: <ExternalLink size={12} />,
                          onSelect: () => {
                            const st = useWorkbenchStore.getState();
                            st.setRepeaterDraft({ method: "GET", url: targetUrl });
                            st.openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                              subtitle: n.label,
                            });
                            pushToast("info", `Loaded ${targetUrl} into HTTP Repeater`);
                          },
                        },
                        {
                          id: "dag-scan-asset",
                          label: "Scan Asset with Agent",
                          icon: <ShieldAlert size={12} />,
                          onSelect: () => {
                            const st = useWorkbenchStore.getState();
                            st.attachContextChip({
                              id: `dag-asset:${n.id}`,
                              kind: "target",
                              label: `@asset:${n.label.slice(0, 28)}`,
                              detail: targetUrl,
                              payload: `Target Asset: ${n.label}\nURL: ${targetUrl}\n${n.detail ?? ""}`,
                            });
                            st.seedComposerDraft(
                              `Assess target asset ${targetUrl} (${n.label}) for authorization, injection, and configuration flaws. Record confirmed findings via engagement_upsert_finding.`
                            );
                            st.focusAgentStage();
                          },
                        },
                      ]
                    : []),
                  {
                    id: "dag-send-agent",
                    label: "Send Node Context to Agent",
                    icon: <Paperclip size={12} />,
                    onSelect: () => {
                      const st = useWorkbenchStore.getState();
                      st.attachContextChip({
                        id: `dag:${n.id}`,
                        kind: "target",
                        label: `@dag:${n.label.slice(0, 24)}`,
                        detail: `${n.role} · ${n.status}`,
                        payload: `[DAG ${n.role.toUpperCase()} / ${n.status.toUpperCase()}] ${n.label}\n${n.detail ?? ""}`,
                      });
                      st.focusAgentStage();
                    },
                  },
                  {
                    id: "dag-promote",
                    label: "Promote to Security Finding",
                    icon: <AlertTriangle size={12} />,
                    onSelect: () => {
                      const st = useWorkbenchStore.getState();
                      if (n.linkedFindingId && st.findings.some((f) => f.id === n.linkedFindingId)) {
                        const existing = st.findings.find((f) => f.id === n.linkedFindingId)!;
                        st.openSpecialTab(
                          "finding",
                          `finding:${existing.id}`,
                          `${existing.id.toUpperCase()} · ${existing.title.slice(0, 22)}`,
                          { findingId: existing.id, subtitle: `${existing.severity.toUpperCase()} · ${existing.status}` }
                        );
                        return;
                      }
                      const created = st.promoteAndOpenFinding({
                        title: n.label,
                        severity: "medium",
                        target: targetUrl ?? undefined,
                        description: n.detail || `Promoted from Dual-Graph node (${n.role} · ${n.status}).`,
                      });
                      st.updateIntentNode(n.id, { linkedFindingId: created.id });
                    },
                  },
                  {
                    id: "dag-copy",
                    label: "Copy Label",
                    icon: <Copy size={12} />,
                    onSelect: () =>
                      void copyTextToClipboard(n.label).then((ok) =>
                        pushToast(ok ? "info" : "error", ok ? "Copied node label" : "Copy failed")
                      ),
                  },
                  { id: "dag-div", divider: true },
                  {
                    id: "dag-refute",
                    label: n.status === "refuted" ? "Reopen Hypothesis (Active)" : "Mark Refuted / Dead-End",
                    icon: <X size={12} />,
                    onSelect: () =>
                      updateIntentNode(n.id, {
                        status: n.status === "refuted" ? "active" : "refuted",
                      }),
                  },
                  {
                    id: "dag-delete",
                    label: "Delete Node…",
                    icon: <Trash2 size={12} />,
                    danger: true,
                    onSelect: () => {
                      setSelectedId(n.id);
                      setInspectorCollapsed(false);
                      setConfirmDeleteNode(true);
                    },
                  },
                ];
              })()
            : []
        }
      />
    </div>
  );
};

/* ---------------- Editable Finding & PoC Editor Tab ---------------- */
const FindingDetailView: React.FC<{ findingId: string }> = ({ findingId }) => {
  const restoreFocusSafe = useSafeFocusRestore();
  const {
    findings,
    httpRecords,
    findingAgentUpdatedAt,
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    openWorkspaceFileRef,
    openFileAtLine,
    attachContextChip,
    loadIntoRepeater,
    setRepeaterDraft,
    openSpecialTab,
    requestTerminalPaste,
    setShellMode,
    setBottomOpen,
    setActiveBottomTab,
    createFinding,
    updateFinding,
    deleteFinding,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      findings: s.findings,
      httpRecords: s.httpRecords,
      findingAgentUpdatedAt: s.findingAgentUpdatedAt,
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      openWorkspaceFileRef: s.openWorkspaceFileRef,
      openFileAtLine: s.openFileAtLine,
      attachContextChip: s.attachContextChip,
      loadIntoRepeater: s.loadIntoRepeater,
      setRepeaterDraft: s.setRepeaterDraft,
      openSpecialTab: s.openSpecialTab,
      requestTerminalPaste: s.requestTerminalPaste,
      setShellMode: s.setShellMode,
      setBottomOpen: s.setBottomOpen,
      setActiveBottomTab: s.setActiveBottomTab,
      createFinding: s.createFinding,
      updateFinding: s.updateFinding,
      deleteFinding: s.deleteFinding,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );
  const finding = findings.find((f) => f.id === findingId) ?? findings[0];
  const agentUpdatedTs = finding ? findingAgentUpdatedAt[finding.id] ?? 0 : 0;
  const [ackAgentUpdatedTs, setAckAgentUpdatedTs] = useState<number>(agentUpdatedTs);
  useEffect(() => {
    setAckAgentUpdatedTs(finding ? useWorkbenchStore.getState().findingAgentUpdatedAt[finding.id] ?? 0 : 0);
  }, [finding?.id]);
  const hasUnackedAgentUpdate = Boolean(finding && agentUpdatedTs > ackAgentUpdatedTs);
  const [cvssOpen, setCvssOpen] = useState(false);
  const [cvssMetrics, setCvssMetrics] = useState<Cvss31Metrics>(() =>
    (finding?.cvssVector ? parseCvss31Vector(finding.cvssVector) : null) ?? DEFAULT_CVSS31_METRICS
  );
  const [cvssDraft, setCvssDraft] = useState<string>(() => (finding ? String(finding.cvss) : "0"));
  const [confirmDeleteFinding, setConfirmDeleteFinding] = useState(false);
  const deleteFindingBtnRef = useRef<HTMLButtonElement>(null);
  const findingTitleRef = useRef<HTMLInputElement>(null);
  const cvssToggleBtnRef = useRef<HTMLButtonElement>(null);
  const emptyCreateFindingBtnRef = useRef<HTMLButtonElement>(null);
  const findingMountedRef = useRef(true);
  const isEditingTraceRef = useRef(false);
  const [traceDraft, setTraceDraft] = useState<string>(() => (finding ? finding.sourceSinkTrace.join("\n") : ""));
  const isEditingEvidenceHttpIdsRef = useRef(false);
  const [evidenceHttpIdsDraft, setEvidenceHttpIdsDraft] = useState<string>(() =>
    finding ? (finding.evidenceHttpIds ?? []).join(", ") : ""
  );

  useEffect(() => {
    findingMountedRef.current = true;
    return () => {
      findingMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!finding) return;
    setCvssMetrics(
      (finding.cvssVector ? parseCvss31Vector(finding.cvssVector) : null) ?? DEFAULT_CVSS31_METRICS
    );
  }, [finding?.id, finding?.cvssVector]);

  useEffect(() => {
    if (!finding) return;
    setCvssDraft(String(finding.cvss));
  }, [finding?.id, finding?.cvss]);

  useEffect(() => {
    if (!finding) return;
    isEditingTraceRef.current = false;
    setTraceDraft(finding.sourceSinkTrace.join("\n"));
    isEditingEvidenceHttpIdsRef.current = false;
    setEvidenceHttpIdsDraft((finding.evidenceHttpIds ?? []).join(", "));
    setConfirmDeleteFinding(false);
  }, [finding?.id]);

  const traceSerialized = finding ? finding.sourceSinkTrace.join("\n") : "";
  useEffect(() => {
    if (!finding || isEditingTraceRef.current) return;
    setTraceDraft(traceSerialized);
  }, [finding?.id, traceSerialized]);

  const evidenceHttpIdsSerialized = finding ? (finding.evidenceHttpIds ?? []).join(", ") : "";
  useEffect(() => {
    if (!finding || isEditingEvidenceHttpIdsRef.current) return;
    setEvidenceHttpIdsDraft(evidenceHttpIdsSerialized);
  }, [finding?.id, evidenceHttpIdsSerialized]);

  if (!finding) {
    return (
      <div
        style={{
          flex: 1,
          minHeight: 0,
          overflowY: "auto",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "20px clamp(12px, 4%, 24px)",
        }}
      >
        <div
          style={{
            maxWidth: "min(100%, calc(360px * var(--ui-zoom, 1)))",
            padding: 16,
            borderRadius: 6,
            background: "var(--bg-surface)",
            border: "1px solid var(--border-hairline)",
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            gap: 10,
            textAlign: "center",
          }}
        >
          <ShieldCheck size={20} color="var(--accent-gold)" aria-hidden="true" />
          <div style={{ fontSize: "var(--fs-md)", fontWeight: 600, color: "var(--ink-primary)" }}>
            No Findings in Active Engagement
          </div>
          <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", lineHeight: 1.45 }}>
            Promote SAST diagnostics, SARIF imports, or agent discoveries — or create a new security finding below.
          </div>
          <button
            ref={emptyCreateFindingBtnRef}
            type="button"
            className="pill-btn gold"
            onClick={() => {
              createFinding();
              announce("Created new security finding");
              restoreFocusSafe(() => findingTitleRef.current, () => emptyCreateFindingBtnRef.current);
            }}
          >
            <Plus size={11} aria-hidden="true" />
            <span>Create New Finding</span>
          </button>
        </div>
      </div>
    );
  }

  const cvssCalc = computeCvss31(cvssMetrics);

  return (
    <div className="selectable" style={{ flex: 1, overflowY: "auto", padding: "12px clamp(10px, 3%, 20px)" }}>
      <div style={{ maxWidth: 840, display: "flex", flexDirection: "column", gap: 11 }}>
      {hasUnackedAgentUpdate && (
        <div
          role="status"
          style={{
            padding: "6px 9px",
            borderRadius: 5,
            background: "color-mix(in srgb, var(--accent-gold) 12%, var(--bg-elevated))",
            border: "1px solid var(--accent-gold-edge)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            flexWrap: "wrap",
            fontSize: "var(--fs-xs)",
          }}
        >
          <span style={{ color: "var(--ink-primary)" }}>
            An active agent updated <strong>{finding.id.toUpperCase()}</strong> in the background. Fields below reflect the latest saved state.
          </span>
          <button
            type="button"
            className="code-action-btn gold"
            onClick={() => {
              isEditingTraceRef.current = false;
              isEditingEvidenceHttpIdsRef.current = false;
              setTraceDraft(finding.sourceSinkTrace.join("\n"));
              setEvidenceHttpIdsDraft((finding.evidenceHttpIds ?? []).join(", "));
              setCvssDraft(String(finding.cvss));
              setAckAgentUpdatedTs(agentUpdatedTs);
            }}
          >
            Acknowledge &amp; Sync Drafts
          </button>
        </div>
      )}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
          <span className={`sev-badge sev-${finding.severity}`}>
            <AlertTriangle size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            {finding.severity} · CVSS {finding.cvss.toFixed(1)}
          </span>
          <span className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
            {finding.id.toUpperCase()}
          </span>
          {finding.cvssVector && (
            <span
              className="mono"
              title="CVSS v3.1 Vector String"
              style={{
                fontSize: "var(--fs-2xs)",
                color: "var(--ink-secondary)",
                overflowWrap: "anywhere",
                wordBreak: "break-all",
              }}
            >
              {finding.cvssVector}
            </span>
          )}
        </div>
        <div style={{ display: "flex", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
          <button
            ref={cvssToggleBtnRef}
            type="button"
            className={`pill-btn ${cvssOpen ? "gold" : ""}`}
            aria-expanded={cvssOpen}
            aria-controls={cvssOpen ? "cvss-calculator-panel" : undefined}
            onClick={() => setCvssOpen((v) => !v)}
            title="Open deterministic FIRST CVSS v3.1 Base Score Calculator"
          >
            <ShieldCheck size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>CVSS 3.1 Calc</span>
          </button>
          <button
            type="button"
            className="pill-btn"
            title="Copy finding PoC command or verification snippet"
            disabled={!((finding.pocCommand ?? "").trim() || (finding.poc ?? "").trim())}
            onClick={() => {
              const snippet = (finding.pocCommand ?? "").trim() || (finding.poc ?? "").trim();
              void copyTextToClipboard(snippet).then((ok) => {
                if (findingMountedRef.current) {
                  pushToast(ok ? "info" : "error", ok ? "Copied PoC to clipboard" : "Clipboard write failed");
                  if (ok) announce("Copied PoC to clipboard", "verbose");
                }
              });
            }}
          >
            <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Copy PoC</span>
          </button>
          <button
            type="button"
            className="pill-btn"
            title="Copy structured Markdown summary of this finding"
            onClick={() => {
              const lines = [
                `## [${finding.severity.toUpperCase()}] ${finding.title} (${finding.id.toUpperCase()})`,
                `- **Status:** ${finding.status}${finding.verificationStatus ? ` · **Verification:** ${finding.verificationStatus}` : ""}`,
                `- **CVSS:** ${finding.cvss.toFixed(1)}${finding.cvssVector ? ` (\`${finding.cvssVector}\`)` : ""}${finding.cwe ? ` · **CWE:** ${finding.cwe}` : ""}`,
                ...(finding.target ? [`- **Target:** \`${finding.target}\``] : []),
                ...(finding.filePath ? [`- **Location:** \`${finding.filePath}${finding.lineNumber ? `:${finding.lineNumber}` : ""}\``] : []),
                ...(finding.evidenceHttpIds?.length ? [`- **Evidence HTTP IDs:** ${finding.evidenceHttpIds.map((id) => `\`${id}\``).join(", ")}`] : []),
                "",
                "### Technical Description",
                finding.description || "_None_",
                ...(finding.sourceSinkTrace.length
                  ? ["", "### Source → Sink Trace", ...finding.sourceSinkTrace.map((step, i) => `${i + 1}. ${step}`)]
                  : []),
                ...(finding.pocCommand ? ["", "### Reproduction Command", "```sh", finding.pocCommand, "```"] : []),
                ...(finding.poc ? ["", "### Verification Evidence / PoC", "```", finding.poc, "```"] : []),
                ...(finding.remediation ? ["", "### Remediation", finding.remediation] : []),
              ];
              void copyTextToClipboard(lines.join("\n")).then((ok) => {
                if (findingMountedRef.current) {
                  pushToast(
                    ok ? "info" : "error",
                    ok ? `Copied ${finding.id.toUpperCase()} Markdown` : "Clipboard write failed"
                  );
                  if (ok) announce(`Copied finding ${finding.id.toUpperCase()} Markdown`, "verbose");
                }
              });
            }}
          >
            <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Copy Markdown</span>
          </button>
          <button
            type="button"
            className="pill-btn gold-outline"
            title={`Attach finding ${finding.id.toUpperCase()} to Agent composer to draft a fix`}
            onClick={() => {
              const st = useWorkbenchStore.getState();
              st.attachContextChip(buildFindingContextChip(finding));
              st.seedComposerDraft(
                `Draft a safe, verified remediation patch for ${finding.id.toUpperCase()} (${finding.title}). Verify the root cause in source, propose a minimal fix, and add or run a regression check.`
              );
              st.focusAgentStage();
              pushToast("info", `Prepared remediation draft for @${finding.id.toUpperCase()} in Agent`);
              announce(`Prepared remediation draft for finding ${finding.id.toUpperCase()} in Agent`, "verbose");
            }}
          >
            <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Draft Patch in Agent</span>
          </button>
          <button
            type="button"
            className="pill-btn"
            title={`Re-verify finding ${finding.id.toUpperCase()} dynamically or statically with active Agent`}
            onClick={() => {
              const st = useWorkbenchStore.getState();
              st.attachContextChip(buildFindingContextChip(finding));
              st.seedComposerDraft(
                `Re-verify finding ${finding.id.toUpperCase()} (${finding.title}) end-to-end. Confirm whether it is still reproducible or patched, and update its verificationStatus & evidence via engagement_upsert_finding.`
              );
              st.focusAgentStage();
              pushToast("info", `Staged re-verification prompt for @${finding.id.toUpperCase()}`);
            }}
          >
            <RefreshCw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Re-verify with Agent</span>
          </button>
          {(() => {
            const rawTarget = (finding.target ?? "").trim();
            const looksLikeSourceFile =
              /\.(?:ts|tsx|js|jsx|mjs|cjs|py|rs|go|sol|vy|move|cairo|c|h|cc|cpp|hpp|java|kt|rb|php|cs|swift|sh|bash|zsh|ps1|yaml|yml|toml|json|md|txt|xml|html|css|scss|sql|env|lock|cfg|ini|conf)(?::\d+(?::\d+)?)?$/i.test(
                rawTarget
              );
            const isRepeaterUrlTarget =
              rawTarget.length > 0 &&
              (/^https?:\/\//i.test(rawTarget) ||
                (!finding.filePath &&
                  !looksLikeSourceFile &&
                  !rawTarget.startsWith("/") &&
                  !rawTarget.startsWith("./") &&
                  !rawTarget.startsWith("../") &&
                  !/^[A-Za-z]:[\\/]/.test(rawTarget) &&
                  /^(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d{1,5})?(?:\/.*)?$/i.test(
                    rawTarget
                  )));
            if (!isRepeaterUrlTarget) return null;
            return (
              <button
                type="button"
                className="pill-btn"
                title={`Open ${rawTarget} in HTTP Repeater`}
                onClick={() => {
                  const targetUrl = /^https?:\/\//i.test(rawTarget) ? rawTarget : `https://${rawTarget}`;
                  setRepeaterDraft({ method: "GET", url: targetUrl });
                  openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder", {
                    subtitle: finding.id.toUpperCase(),
                  });
                }}
              >
                <ExternalLink size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Open Target in Repeater</span>
              </button>
            );
          })()}
          {(finding.pocCommand ?? "").trim() && (
            <button
              type="button"
              className="pill-btn"
              title="Paste this finding's reproduction command into the Integrated Terminal"
              onClick={() => {
                requestTerminalPaste((finding.pocCommand ?? "").trim());
                setShellMode("ide");
                setBottomOpen(true);
                setActiveBottomTab("terminal");
                pushToast("info", `Pasted PoC command for ${finding.id.toUpperCase()} into Terminal`);
              }}
            >
              <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Run PoC in Terminal</span>
            </button>
          )}
          <button
            ref={deleteFindingBtnRef}
            type="button"
            className={`icon-btn ${confirmDeleteFinding ? "active" : ""}`}
            aria-label={`Delete finding ${finding.id.toUpperCase()}`}
            aria-expanded={confirmDeleteFinding}
            aria-controls={confirmDeleteFinding ? "finding-delete-confirm" : undefined}
            title="Delete Finding"
            onClick={() => setConfirmDeleteFinding((v) => !v)}
          >
            <Trash2 size={12} aria-hidden="true" />
          </button>
        </div>
      </div>

      {confirmDeleteFinding && (
        <div
          id="finding-delete-confirm"
          role="alert"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              setConfirmDeleteFinding(false);
              restoreFocusSafe(() => deleteFindingBtnRef.current, () => findingTitleRef.current);
            }
          }}
          style={{
            padding: "7px 10px",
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
          <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
            Permanently delete finding <strong>{finding.id.toUpperCase()}</strong>?
          </span>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
            <button
              type="button"
              className="pill-btn"
              autoFocus
              onClick={() => {
                setConfirmDeleteFinding(false);
                restoreFocusSafe(() => deleteFindingBtnRef.current, () => findingTitleRef.current);
              }}
            >
              Cancel
            </button>
            <button
              type="button"
              className="pill-btn danger"
              onClick={() => {
                const deletedLabel = finding.id.toUpperCase();
                setConfirmDeleteFinding(false);
                deleteFinding(finding.id);
                pushToast("info", `Deleted finding ${deletedLabel}`);
                announce(`Deleted finding ${deletedLabel}`);
                restoreFocusSafe(() => findingTitleRef.current, () => emptyCreateFindingBtnRef.current);
              }}
            >
              Confirm Delete
            </button>
          </div>
        </div>
      )}

      {cvssOpen && (
        <div
          id="cvss-calculator-panel"
          role="region"
          aria-label="CVSS v3.1 Base Score Calculator"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              if (document.querySelector('[data-dropdown-portal="true"]')) return;
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              setCvssOpen(false);
              restoreFocusSafe(
                () => cvssToggleBtnRef.current,
                () => findingTitleRef.current,
                { guardRef: findingMountedRef }
              );
            }
          }}
          style={{
            padding: 11,
            borderRadius: 6,
            background: "var(--bg-surface)",
            border: "1px solid var(--border-strong)",
            display: "flex",
            flexDirection: "column",
            gap: 9,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
            <div
              role="status"
              aria-live="polite"
              style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap", minWidth: 0 }}
            >
              <span className="eyebrow">CVSS v3.1 Base Calculator</span>
              <span className={`sev-badge sev-${cvssCalc.severity}`}>
                {cvssCalc.score.toFixed(1)} · {cvssCalc.ratingLabel}
              </span>
              <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                Impact {cvssCalc.impactSubScore.toFixed(1)} · Exploitability {cvssCalc.exploitabilitySubScore.toFixed(1)}
              </span>
            </div>
            <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
              <button
                type="button"
                className="pill-btn"
                onClick={() => {
                  void copyTextToClipboard(cvssCalc.vector).then((ok) => {
                    if (findingMountedRef.current) {
                      pushToast(
                        ok ? "info" : "error",
                        ok ? "Copied CVSS v3.1 vector string" : "Clipboard write failed"
                      );
                      if (ok) announce("Copied CVSS v3.1 vector string", "verbose");
                    }
                  });
                }}
              >
                <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Copy Vector</span>
              </button>
              <button
                type="button"
                className="pill-btn gold"
                onClick={() => {
                  updateFinding(finding.id, {
                    cvss: cvssCalc.score,
                    severity: cvssCalc.severity,
                    cvssVector: cvssCalc.vector,
                  });
                  pushToast("success", `Applied CVSS ${cvssCalc.score.toFixed(1)} (${cvssCalc.ratingLabel})`);
                  announce(`Applied CVSS ${cvssCalc.score.toFixed(1)} (${cvssCalc.ratingLabel})`, "verbose");
                }}
              >
                <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Apply Score &amp; Severity</span>
              </button>
            </div>
          </div>

          <div
            className="mono"
            style={{
              padding: "5px 8px",
              borderRadius: 4,
              background: "var(--bg-canvas)",
              border: "1px solid var(--border-hairline)",
              fontSize: "var(--fs-xs)",
              color: "var(--accent-gold)",
              overflowWrap: "anywhere",
              wordBreak: "break-all",
            }}
          >
            {cvssCalc.vector}
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(180px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8 }}>
            {CVSS31_METRIC_GROUPS.map((group) => (
              <div
                key={group.key}
                role="group"
                aria-label={`${group.label} (${group.key})`}
                style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}
              >
                <span className="eyebrow">{group.label} ({group.key})</span>
                <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                  {group.options.map((opt) => {
                    const active = cvssMetrics[group.key] === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        aria-pressed={active}
                        title={opt.title}
                        className={`code-action-btn ${active ? "gold" : "bordered"}`}
                        onClick={() =>
                          setCvssMetrics((prev) => ({
                            ...prev,
                            [group.key]: opt.value,
                          }))
                        }
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <input
        ref={findingTitleRef}
        type="text"
        className="field-input"
        style={{ fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)", fontWeight: 700, padding: "6px 9px" }}
        value={finding.title}
        onChange={(e) => updateFinding(finding.id, { title: e.target.value })}
        aria-label="Finding Title"
      />

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(130px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8 }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
          <span className="eyebrow">Severity</span>
          <Dropdown
            ariaLabel="Finding severity"
            value={finding.severity}
            onChange={(severity) => updateFinding(finding.id, { severity: severity as Severity })}
            options={[
              { value: "critical", label: "Critical" },
              { value: "high", label: "High" },
              { value: "medium", label: "Medium" },
              { value: "low", label: "Low" },
              { value: "info", label: "Info" },
            ]}
          />
        </div>
        <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
          <span className="eyebrow">CVSS</span>
          <input
            type="number"
            step="0.1"
            min="0"
            max="10"
            className="field-input"
            value={cvssDraft}
            onChange={(e) => {
              const v = e.target.value;
              setCvssDraft(v);
              const parsed = parseFloat(v);
              if (v.trim() !== "" && Number.isFinite(parsed) && parsed >= 0 && parsed <= 10) {
                const rounded = Math.round(parsed * 10) / 10;
                if (rounded !== finding.cvss) {
                  updateFinding(finding.id, { cvss: rounded, cvssVector: undefined });
                }
              }
            }}
            onBlur={() => {
              const raw = cvssDraft.trim();
              const parsed = parseFloat(raw);
              if (!raw || !Number.isFinite(parsed)) {
                setCvssDraft(String(finding.cvss));
                return;
              }
              const clamped = Math.max(0, Math.min(10, Math.round(parsed * 10) / 10));
              setCvssDraft(String(clamped));
              if (clamped !== finding.cvss) {
                updateFinding(finding.id, { cvss: clamped, cvssVector: undefined });
              }
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !isImeComposing(e)) {
                e.currentTarget.blur();
              }
            }}
          />
        </label>
        <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
          <span className="eyebrow">Status</span>
          <Dropdown
            ariaLabel="Finding workflow status"
            value={finding.status}
            onChange={(status) => updateFinding(finding.id, { status: status as typeof finding.status })}
            options={[
              { value: "draft", label: "Draft" },
              { value: "triaged", label: "Triaged" },
              { value: "validated", label: "Validated" },
              { value: "confirmed", label: "Confirmed" },
              { value: "reported", label: "Reported" },
              { value: "patched", label: "Patched" },
            ]}
          />
        </div>
        <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
          <span className="eyebrow">Target / Endpoint</span>
          <input
            type="text"
            className="field-input"
            value={finding.target ?? ""}
            onChange={(e) => updateFinding(finding.id, { target: e.target.value })}
            placeholder="https://example.internal/..."
          />
        </label>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(150px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
          <span className="eyebrow">CWE</span>
          <input
            type="text"
            className="field-input mono"
            value={finding.cwe ?? ""}
            onChange={(e) => updateFinding(finding.id, { cwe: e.target.value.trim() || undefined })}
            placeholder="CWE-89"
          />
        </label>
        <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
          <span className="eyebrow">Verification</span>
          <Dropdown
            ariaLabel="Finding verification status"
            value={finding.verificationStatus ?? ""}
            onChange={(verificationStatus) =>
              updateFinding(finding.id, {
                verificationStatus: (verificationStatus || undefined) as typeof finding.verificationStatus,
              })
            }
            options={[
              { value: "", label: "Unset" },
              { value: "hypothesis", label: "Hypothesis" },
              { value: "static", label: "Static Analysis" },
              { value: "dynamically_verified", label: "Dynamically Verified" },
            ]}
          />
        </div>
        <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
          <span className="eyebrow">Evidence HTTP IDs</span>
          <input
            type="text"
            className="field-input mono"
            value={evidenceHttpIdsDraft}
            onFocus={() => {
              isEditingEvidenceHttpIdsRef.current = true;
            }}
            onChange={(e) => {
              const raw = e.target.value;
              setEvidenceHttpIdsDraft(raw);
              const ids = raw
                .split(/[,\s]+/)
                .map((s) => s.trim())
                .filter(Boolean);
              updateFinding(finding.id, { evidenceHttpIds: ids.length > 0 ? ids : undefined });
            }}
            onBlur={() => {
              isEditingEvidenceHttpIdsRef.current = false;
              const ids = evidenceHttpIdsDraft
                .split(/[,\s]+/)
                .map((s) => s.trim())
                .filter(Boolean);
              setEvidenceHttpIdsDraft(ids.join(", "));
              updateFinding(finding.id, { evidenceHttpIds: ids.length > 0 ? ids : undefined });
            }}
            placeholder="rep-..., prx-..."
          />
          {finding.evidenceHttpIds && finding.evidenceHttpIds.length > 0 && (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 3 }}>
              {finding.evidenceHttpIds.map((eid) => {
                const matched = httpRecords.find((r) => r.id === eid);
                return (
                  <button
                    key={eid}
                    type="button"
                    className={`code-action-btn mono ${matched ? "gold" : ""}`}
                    title={
                      matched
                        ? `Open captured HTTP exchange ${matched.method} ${matched.url} (${matched.status}) in Repeater`
                        : `Evidence HTTP ID ${eid} (not in current HTTP buffer)`
                    }
                    onClick={() => {
                      if (matched) {
                        loadIntoRepeater(matched);
                      } else {
                        pushToast("info", `HTTP exchange "${eid}" is not in the active capture buffer`);
                      }
                    }}
                  >
                    {matched ? `${eid} (${matched.method} ${matched.status})` : eid}
                  </button>
                );
              })}
            </div>
          )}
        </label>
      </div>

      <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
        <span className="eyebrow">Reproducible PoC Command</span>
        <input
          type="text"
          className="field-input mono"
          value={finding.pocCommand ?? ""}
          onChange={(e) => updateFinding(finding.id, { pocCommand: e.target.value || undefined })}
          placeholder="curl -sk https://target/api/... or forge test --match-test ..."
        />
      </label>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "minmax(180px, 1fr) 90px auto",
          alignItems: "end",
          gap: 6,
          padding: "6px 8px",
          borderRadius: 5,
          background: "var(--bg-surface)",
          border: "1px solid var(--border-hairline)",
        }}
      >
        <label style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
          <span className="eyebrow">Source File Path</span>
          <input
            type="text"
            className="field-input mono"
            placeholder="src/contracts/Vault.sol"
            value={finding.filePath ?? ""}
            onChange={(e) => updateFinding(finding.id, { filePath: e.target.value || undefined })}
          />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
          <span className="eyebrow">Line</span>
          <input
            type="number"
            min={1}
            className="field-input mono"
            placeholder="1"
            value={finding.lineNumber ?? ""}
            onChange={(e) => {
              const n = Number.parseInt(e.target.value, 10);
              updateFinding(finding.id, { lineNumber: Number.isFinite(n) && n > 0 ? n : undefined });
            }}
          />
        </label>
        {finding.filePath ? (
          <button
            type="button"
            className="pill-btn gold-outline"
            onClick={() => {
              const safe = resolvePathWithinWorkspaceOrMounts(
                workspaceRoot,
                canonicalWorkspaceRoot,
                mountedFolders,
                finding.filePath!
              );
              if (safe) {
                void openFileAtLine(safe, finding.lineNumber ?? 1);
              } else {
                void openWorkspaceFileRef(finding.filePath!, finding.lineNumber ?? 1);
              }
            }}
          >
            <FileCode size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Open{finding.lineNumber ? ` :${finding.lineNumber}` : ""}</span>
          </button>
        ) : (
          <span />
        )}
      </div>

      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        <span className="eyebrow">Technical Description</span>
        <textarea
          className="field-textarea"
          rows={3}
          style={{ fontFamily: "var(--font-ui)", fontSize: "var(--fs-base)" }}
          value={finding.description}
          onChange={(e) => updateFinding(finding.id, { description: e.target.value })}
        />
      </label>

      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        <span className="eyebrow">Source → Sink Trace (One step per line)</span>
        <textarea
          className="field-textarea"
          rows={4}
          value={traceDraft}
          onFocus={() => {
            isEditingTraceRef.current = true;
          }}
          onChange={(e) => {
            const raw = e.target.value;
            setTraceDraft(raw);
            updateFinding(finding.id, {
              sourceSinkTrace: raw.split("\n").filter((l) => l.trim().length > 0),
            });
          }}
          onBlur={() => {
            isEditingTraceRef.current = false;
            const cleaned = traceDraft.split("\n").filter((l) => l.trim().length > 0);
            setTraceDraft(cleaned.join("\n"));
            updateFinding(finding.id, { sourceSinkTrace: cleaned });
          }}
        />
      </label>

      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        <span className="eyebrow">Verification Evidence / PoC</span>
        <textarea
          className="field-textarea"
          rows={4}
          value={finding.poc}
          onChange={(e) => updateFinding(finding.id, { poc: e.target.value })}
        />
      </label>

      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        <span className="eyebrow">Remediation</span>
        <textarea
          className="field-textarea"
          rows={3}
          style={{ fontFamily: "var(--font-ui)", fontSize: "var(--fs-base)" }}
          value={finding.remediation}
          onChange={(e) => updateFinding(finding.id, { remediation: e.target.value })}
        />
      </label>
      </div>
    </div>
  );
};

/* ---------------- Main Center Workbench ---------------- */
// Preserves Monaco cursor, scroll, selection, and fold state per pane+filePath across IDE <-> Pure Harness switches
const MONACO_VIEW_STATE_CACHE = new Map<string, unknown>();
const MONACO_VIEW_STATE_TIMERS = new Map<string, ReturnType<typeof setTimeout>>();
const WORKSPACE_POLICY_FILE_RE = /(?:^|[\\/])(\.abliteratedrules|\.abliteratedignore)$/i;
function saveMonacoViewState(key: string | undefined, ed: { saveViewState?: () => unknown } | null) {
  if (!key || !ed?.saveViewState) return;
  const pending = MONACO_VIEW_STATE_TIMERS.get(key);
  if (pending) {
    clearTimeout(pending);
    MONACO_VIEW_STATE_TIMERS.delete(key);
  }
  try {
    const vs = ed.saveViewState();
    if (vs) {
      if (MONACO_VIEW_STATE_CACHE.size >= 64 && !MONACO_VIEW_STATE_CACHE.has(key)) {
        const oldest = MONACO_VIEW_STATE_CACHE.keys().next().value;
        if (oldest) MONACO_VIEW_STATE_CACHE.delete(oldest);
      }
      MONACO_VIEW_STATE_CACHE.set(key, vs);
    }
  } catch {
    // ignore disposed editor errors
  }
}
function scheduleSaveMonacoViewState(
  key: string | undefined,
  ed: {
    saveViewState?: () => unknown;
    getModel?: () => { uri?: { toString?: () => string } } | null;
  } | null
) {
  if (!key || !ed?.saveViewState) return;
  if (MONACO_VIEW_STATE_TIMERS.has(key)) return;
  const expectedUri = ed.getModel?.()?.uri?.toString?.();
  const t = setTimeout(() => {
    MONACO_VIEW_STATE_TIMERS.delete(key);
    if (expectedUri && ed.getModel?.()?.uri?.toString?.() !== expectedUri) {
      return;
    }
    saveMonacoViewState(key, ed);
  }, 200);
  MONACO_VIEW_STATE_TIMERS.set(key, t);
}
function restoreMonacoViewState(
  key: string | undefined,
  ed: { restoreViewState?: (s: never) => void } | null
) {
  if (!key || !ed?.restoreViewState) return;
  const saved = MONACO_VIEW_STATE_CACHE.get(key);
  if (saved) {
    try {
      (ed.restoreViewState as (s: unknown) => void)(saved);
    } catch {
      // ignore incompatible state
    }
  }
}

export const CenterWorkbench: React.FC = () => {
  const restoreFocusSafe = useSafeFocusRestore();
  const {
    workspaceRoot,
    canonicalWorkspaceRoot,
    mountedFolders,
    pendingEditorDrafts,
    restoreEditorDrafts,
    discardEditorDrafts,
    shellMode,
    openTabs,
    activeTabId,
    splitTabId,
    focusedEditorPane,
    newFilePromptOpen,
    pendingJump,
    pendingEditorInsert,
    pendingEditorAction,
    cursorLine,
    cursorCol,
    settings,
    sastDiagnostics,
    gitSummary,
    agentActivity,
    explorerRefreshNonce,
    recentFilesVersion,
    bookmarksVersion,
    toggleBookmark,
    setCommandPaletteOpen,
    symbolOutlineOpen,
    setSymbolOutlineOpen,
    setActiveTab,
    togglePinTab,
    setSplitTab,
    setFocusedEditorPane,
    setNewFilePromptOpen,
    createNewWorkspaceFile,
    resolveExternalDiskConflict,
    swapSplitWithActiveTab,
    reorderOpenTabs,
    clearRecentFiles,
    openFileAtLine,
    closedTabsHistory,
    pendingCloseConfirm,
    requestCloseTab,
    requestCloseOtherTabs,
    requestCloseTabsToRight,
    cancelPendingClose,
    confirmPendingClose,
    reopenLastClosedTab,
    closeSavedTabs,
    closeAllTabs,
    mountExternalFolder,
    clearPendingJump,
    clearEditorInsert,
    clearEditorAction,
    editorNavHistory,
    recordEditorNavigation,
    navigateEditorBack,
    navigateEditorForward,
    updateTabContent,
    markTabSaved,
    setCursorPos,
    setActiveEditorSelection,
    updateSettings,
    attachContextChip,
    openSpecialTab,
    openFileTab,
    openDiffTab,
    compareTabWithClipboard,
    compareEditorTabs,
    createFinding,
    updateFinding,
    checkpoints,
    activeRunId,
    activeRunIdsByThread,
    revertCheckpointById,
    reapplyCheckpointById,
    sendUserMessage,
    seedComposerDraft,
    focusAgentStage,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      workspaceRoot: s.workspaceRoot,
      canonicalWorkspaceRoot: s.canonicalWorkspaceRoot,
      mountedFolders: s.mountedFolders,
      pendingEditorDrafts: s.pendingEditorDrafts,
      restoreEditorDrafts: s.restoreEditorDrafts,
      discardEditorDrafts: s.discardEditorDrafts,
      shellMode: s.shellMode,
      openTabs: s.openTabs,
      activeTabId: s.activeTabId,
      splitTabId: s.splitTabId,
      focusedEditorPane: s.focusedEditorPane,
      newFilePromptOpen: s.newFilePromptOpen,
      pendingJump: s.pendingJump,
      pendingEditorInsert: s.pendingEditorInsert,
      pendingEditorAction: s.pendingEditorAction,
      cursorLine: s.cursorLine,
      cursorCol: s.cursorCol,
      settings: s.settings,
      sastDiagnostics: s.sastDiagnostics,
      gitSummary: s.gitSummary,
      agentActivity: s.agentActivity,
      explorerRefreshNonce: s.explorerRefreshNonce,
      recentFilesVersion: s.recentFilesVersion,
      bookmarksVersion: s.bookmarksVersion,
      toggleBookmark: s.toggleBookmark,
      setCommandPaletteOpen: s.setCommandPaletteOpen,
      symbolOutlineOpen: s.symbolOutlineOpen,
      setSymbolOutlineOpen: s.setSymbolOutlineOpen,
      setActiveTab: s.setActiveTab,
      togglePinTab: s.togglePinTab,
      setSplitTab: s.setSplitTab,
      setFocusedEditorPane: s.setFocusedEditorPane,
      setNewFilePromptOpen: s.setNewFilePromptOpen,
      createNewWorkspaceFile: s.createNewWorkspaceFile,
      resolveExternalDiskConflict: s.resolveExternalDiskConflict,
      swapSplitWithActiveTab: s.swapSplitWithActiveTab,
      reorderOpenTabs: s.reorderOpenTabs,
      clearRecentFiles: s.clearRecentFiles,
      openFileAtLine: s.openFileAtLine,
      closedTabsHistory: s.closedTabsHistory,
      pendingCloseConfirm: s.pendingCloseConfirm,
      requestCloseTab: s.requestCloseTab,
      requestCloseOtherTabs: s.requestCloseOtherTabs,
      requestCloseTabsToRight: s.requestCloseTabsToRight,
      cancelPendingClose: s.cancelPendingClose,
      confirmPendingClose: s.confirmPendingClose,
      reopenLastClosedTab: s.reopenLastClosedTab,
      closeSavedTabs: s.closeSavedTabs,
      closeAllTabs: s.closeAllTabs,
      mountExternalFolder: s.mountExternalFolder,
      clearPendingJump: s.clearPendingJump,
      clearEditorInsert: s.clearEditorInsert,
      clearEditorAction: s.clearEditorAction,
      editorNavHistory: s.editorNavHistory,
      recordEditorNavigation: s.recordEditorNavigation,
      navigateEditorBack: s.navigateEditorBack,
      navigateEditorForward: s.navigateEditorForward,
      updateTabContent: s.updateTabContent,
      markTabSaved: s.markTabSaved,
      setCursorPos: s.setCursorPos,
      setActiveEditorSelection: s.setActiveEditorSelection,
      updateSettings: s.updateSettings,
      attachContextChip: s.attachContextChip,
      openSpecialTab: s.openSpecialTab,
      openFileTab: s.openFileTab,
      openDiffTab: s.openDiffTab,
      compareTabWithClipboard: s.compareTabWithClipboard,
      compareEditorTabs: s.compareEditorTabs,
      createFinding: s.createFinding,
      updateFinding: s.updateFinding,
      checkpoints: s.checkpoints,
      activeRunId: s.activeRunId,
      activeRunIdsByThread: s.activeRunIdsByThread,
      revertCheckpointById: s.revertCheckpointById,
      reapplyCheckpointById: s.reapplyCheckpointById,
      sendUserMessage: s.sendUserMessage,
      seedComposerDraft: s.seedComposerDraft,
      focusAgentStage: s.focusAgentStage,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const monaco = useMonaco();
  const workbenchMountedRef = useRef(true);
  const busyDiffActionRef = useRef(false);
  const primaryEditorDisposablesRef = useRef<Array<{ dispose: () => void }>>([]);
  const splitEditorDisposablesRef = useRef<Array<{ dispose: () => void }>>([]);
  type MonacoEditorHandle = {
    getPosition?: () => { lineNumber: number; column: number } | null;
    getSelection: () => { startLineNumber: number; endLineNumber: number; startColumn?: number; endColumn?: number } | null;
    getModel: () => {
      uri?: { authority?: string; path?: string; toString?: () => string };
      isDisposed?: () => boolean;
      getValueInRange: (r: unknown) => string;
      getLineContent?: (lineNumber: number) => string;
      getLineCount?: () => number;
      getLineMaxColumn?: (lineNumber: number) => number;
    } | null;
    executeEdits?: (source: string, edits: Array<{ range: unknown; text: string }>) => boolean;
    pushUndoStop?: () => boolean;
    revealLineInCenter?: (line: number) => void;
    setPosition?: (pos: { lineNumber: number; column: number }) => void;
    focus?: () => void;
    getAction?: (id: string) => { run?: () => unknown } | null;
    createDecorationsCollection?: (decorations?: unknown[]) => {
      clear: () => void;
      set: (decorations: unknown[]) => void;
    };
  };
  const editorRef = useRef<MonacoEditorHandle | null>(null);
  const splitEditorRef = useRef<MonacoEditorHandle | null>(null);
  const [splitMountNonce, setSplitMountNonce] = useState(0);
  const gitGutterDecorationsRef = useRef<{
    editor: unknown;
    collection: { clear: () => void; set: (decorations: unknown[]) => void };
  } | null>(null);
  const gitBlameDecorationsRef = useRef<{
    editor: unknown;
    collection: { clear: () => void; set: (decorations: unknown[]) => void };
  } | null>(null);
  const gitHunkActiveDecoRef = useRef<{
    editor: unknown;
    collection: { clear: () => void; set: (decorations: unknown[]) => void };
  } | null>(null);
  const problemActiveDecoRef = useRef<{
    editor: unknown;
    collection: { clear: () => void; set: (decorations: unknown[]) => void };
  } | null>(null);
  const gitGutterSeqRef = useRef(0);
  const lastGitGutterPathRef = useRef<string | null>(null);
  const [quickAskOpen, setQuickAskOpen] = useState(false);
  const [quickAskText, setQuickAskText] = useState("");
  const quickAskRef = useRef<HTMLDivElement>(null);
  const quickAskBtnRef = useRef<HTMLButtonElement>(null);
  const [symbolPeekOpen, setSymbolPeekOpen] = useState(false);
  const [symbolPeekName, setSymbolPeekName] = useState("");
  const [symbolPeekLoading, setSymbolPeekLoading] = useState(false);
  const [symbolPeekError, setSymbolPeekError] = useState<string | null>(null);
  const [symbolPeekItems, setSymbolPeekItems] = useState<SymbolPeekItem[]>([]);
  const [symbolPeekTab, setSymbolPeekTab] = useState<SymbolPeekFilterTab>("all");
  const [symbolPeekQuery, setSymbolPeekQuery] = useState("");
  const [symbolPeekSelectedIdx, setSymbolPeekSelectedIdx] = useState(0);
  const symbolPeekRef = useRef<HTMLDivElement>(null);
  const symbolPeekBtnRef = useRef<HTMLButtonElement>(null);
  const symbolPeekInputRef = useRef<HTMLInputElement>(null);
  const symbolPeekListRef = useRef<HTMLDivElement>(null);
  const symbolPeekTabRefs = useRef<Partial<Record<SymbolPeekFilterTab, HTMLButtonElement | null>>>({});
  const symbolPeekSeqRef = useRef(0);
  const symbolPeekOpenerRef = useRef<"toolbar" | "editor">("editor");
  const runSymbolLookupRef = useRef<
    (mode: "definition" | "peek", opener: "editor" | "toolbar", explicitPane?: "primary" | "split") => void
  >(() => {});

  useEffect(() => {
    if (!quickAskOpen) return;
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (quickAskBtnRef.current?.contains(target)) return;
      if (quickAskRef.current && !quickAskRef.current.contains(target)) {
        setQuickAskOpen(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    return () => window.removeEventListener("mousedown", onDown);
  }, [quickAskOpen]);

  useEffect(() => {
    if (!symbolPeekOpen) return;
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (symbolPeekBtnRef.current?.contains(target)) return;
      if (symbolPeekRef.current && !symbolPeekRef.current.contains(target)) {
        symbolPeekSeqRef.current += 1;
        setSymbolPeekOpen(false);
        setSymbolPeekLoading(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    return () => window.removeEventListener("mousedown", onDown);
  }, [symbolPeekOpen]);

  useEffect(() => {
    symbolPeekSeqRef.current += 1;
    setSymbolPeekOpen(false);
    setSymbolPeekLoading(false);
  }, [workspaceRoot]);

  const filteredSymbolPeekItems = useMemo(
    () => filterSymbolPeekItems(symbolPeekItems, symbolPeekTab, symbolPeekQuery),
    [symbolPeekItems, symbolPeekTab, symbolPeekQuery]
  );

  const symbolPeekCounts = useMemo(() => {
    let defs = 0;
    let calls = 0;
    let refs = 0;
    for (const item of symbolPeekItems) {
      if (item.role === "definition") defs += 1;
      else if (item.role === "call") calls += 1;
      else refs += 1;
    }
    return { defs, calls, refs };
  }, [symbolPeekItems]);

  useEffect(() => {
    setSymbolPeekSelectedIdx(0);
  }, [symbolPeekTab, symbolPeekQuery, symbolPeekName]);

  useEffect(() => {
    if (!symbolPeekOpen || !symbolPeekListRef.current || filteredSymbolPeekItems.length === 0) return;
    const clamped = Math.min(symbolPeekSelectedIdx, filteredSymbolPeekItems.length - 1);
    const opts = symbolPeekListRef.current.querySelectorAll<HTMLButtonElement>('[role="option"]');
    opts[clamped]?.scrollIntoView({ block: "nearest" });
  }, [symbolPeekOpen, symbolPeekSelectedIdx, filteredSymbolPeekItems.length]);
  const [newFileDraft, setNewFileDraft] = useState("");
  const [creatingNewFile, setCreatingNewFile] = useState(false);
  const creatingNewFileRef = useRef(false);
  const newFileBtnRef = useRef<HTMLButtonElement>(null);
  const newFileInputRef = useRef<HTMLInputElement>(null);
  const [fileHistoryOpen, setFileHistoryOpen] = useState(false);
  const [imageZoom, setImageZoom] = useState<"fit" | number>("fit");
  const [imageNaturalWidth, setImageNaturalWidth] = useState<number | null>(null);
  const imageElRef = useRef<HTMLImageElement | null>(null);
  const activeTabForEffects = openTabs.find((t) => t.id === activeTabId) ?? null;

  useEffect(() => {
    setImageZoom("fit");
    const img = imageElRef.current;
    setImageNaturalWidth(img && img.complete && img.naturalWidth > 0 ? img.naturalWidth : null);
  }, [activeTabId, activeTabForEffects?.imageDataUrl]);

  useEffect(() => {
    if (!monaco?.editor?.getModels) return;
    const activePrimaryPaths = new Set<string>();
    const activeSplitPaths = new Set<string>();
    const activeUris = new Set<string>();
    for (const tab of openTabs) {
      if (tab.kind === "editor" && tab.filePath) {
        activePrimaryPaths.add(tab.filePath);
        try {
          activeUris.add(monaco.Uri.parse(toMonacoFileUri(tab.filePath, false)).toString());
        } catch {
          // ignore malformed URI
        }
        if (tab.id === splitTabId) {
          activeSplitPaths.add(tab.filePath);
        }
      }
    }
    const matchesAny = (set: Set<string>, candidate: string) => {
      for (const p of set) {
        if (pathsEqualCrossPlatform(p, candidate)) return true;
      }
      return false;
    };
    for (const model of monaco.editor.getModels()) {
      const scheme = model.uri?.scheme;
      if (scheme !== "file" && scheme !== "abliterated-split") continue;
      const uriStr = model.uri.toString();
      const keep = activeUris.has(uriStr);
      if (!keep && !model.isDisposed?.()) {
        try {
          model.dispose();
        } catch {
          // ignore disposal races
        }
      }
    }
    const isCacheKeyStale = (cacheKey: string) =>
      cacheKey.startsWith("primary:")
        ? !matchesAny(activePrimaryPaths, cacheKey.slice(8))
        : cacheKey.startsWith("split:")
          ? !matchesAny(activeSplitPaths, cacheKey.slice(6))
          : false;
    for (const cacheKey of Array.from(MONACO_VIEW_STATE_CACHE.keys())) {
      if (isCacheKeyStale(cacheKey)) {
        MONACO_VIEW_STATE_CACHE.delete(cacheKey);
      }
    }
    for (const [timerKey, handle] of Array.from(MONACO_VIEW_STATE_TIMERS.entries())) {
      if (isCacheKeyStale(timerKey)) {
        clearTimeout(handle);
        MONACO_VIEW_STATE_TIMERS.delete(timerKey);
      }
    }
  }, [monaco, openTabs, splitTabId, workspaceRoot]);
  const [fileHistoryLoading, setFileHistoryLoading] = useState(false);
  const [fileHistoryEntries, setFileHistoryEntries] = useState<GitFileCommitEntry[]>([]);
  const [fileHistoryError, setFileHistoryError] = useState<string | null>(null);
  const [loadingRevHash, setLoadingRevHash] = useState<string | null>(null);
  const fileHistoryRefreshBtnRef = useRef<HTMLButtonElement>(null);
  const historyCommitBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [gitBlameOpen, setGitBlameOpen] = useState(false);
  const gitBlameOpenRef = useRef(gitBlameOpen);
  gitBlameOpenRef.current = gitBlameOpen;
  const [gitBlameLoading, setGitBlameLoading] = useState(false);
  const [gitBlameLines, setGitBlameLines] = useState<GitBlameLine[]>([]);
  const [gitBlameTruncated, setGitBlameTruncated] = useState(false);
  const [gitBlameError, setGitBlameError] = useState<string | null>(null);
  const [gitBlameTargetKey, setGitBlameTargetKey] = useState<string | null>(null);
  const [primaryCursorLine, setPrimaryCursorLine] = useState(1);
  const gitBlameSeqRef = useRef(0);
  const gitBlameRefreshBtnRef = useRef<HTMLButtonElement>(null);
  const gitBlameCompareBtnRef = useRef<HTMLButtonElement>(null);
  const editorViewBtnRef = useRef<HTMLButtonElement>(null);
  const [editorViewMenu, setEditorViewMenu] = useState<{ x: number; y: number } | null>(null);
  const [gitHunkPeekOpen, setGitHunkPeekOpen] = useState(false);
  const gitHunkPeekOpenRef = useRef(gitHunkPeekOpen);
  gitHunkPeekOpenRef.current = gitHunkPeekOpen;
  const [gitHunkLoading, setGitHunkLoading] = useState(false);
  const [gitHunkHeadText, setGitHunkHeadText] = useState<string | null>(null);
  const [gitHunkHeadTargetKey, setGitHunkHeadTargetKey] = useState<string | null>(null);
  const [gitHunkError, setGitHunkError] = useState<string | null>(null);
  const [gitHunkActiveIdx, setGitHunkActiveIdx] = useState(0);
  const gitHunkSeqRef = useRef(0);
  const pendingHunkJumpDirRef = useRef<"next" | "prev" | null>(null);
  const gitHunkBtnRef = useRef<HTMLButtonElement>(null);
  const gitHunkRefreshBtnRef = useRef<HTMLButtonElement>(null);
  const gitHunkRevertBtnRef = useRef<HTMLButtonElement>(null);
  const [problemPeekOpen, setProblemPeekOpen] = useState(false);
  const problemPeekOpenRef = useRef(problemPeekOpen);
  problemPeekOpenRef.current = problemPeekOpen;
  const [activeProblemId, setActiveProblemId] = useState<string | null>(null);
  const activeProblemIdRef = useRef<string | null>(activeProblemId);
  activeProblemIdRef.current = activeProblemId;
  const resolvedActiveProblemIdRef = useRef<string | null>(null);
  const [problemSeverityFilter, setProblemSeverityFilter] = useState<ProblemSeverityFilter>("all");
  const problemSeverityFilterRef = useRef<ProblemSeverityFilter>(problemSeverityFilter);
  problemSeverityFilterRef.current = problemSeverityFilter;
  const [confirmIgnoreRule, setConfirmIgnoreRule] = useState(false);
  const [ignoringRuleBusy, setIgnoringRuleBusy] = useState(false);
  const ignoringRuleBusyRef = useRef(false);
  const problemNavSeqRef = useRef(0);
  const problemPeekBtnRef = useRef<HTMLButtonElement>(null);
  const problemIgnoreRuleBtnRef = useRef<HTMLButtonElement>(null);
  const jumpToWorkspaceProblemRef = useRef<(dir: "next" | "prev") => void>(() => {});
  const unsavedCancelBtnRef = useRef<HTMLButtonElement>(null);
  const recentFileBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const fileHistorySeqRef = useRef(0);
  const revLoadSeqRef = useRef(0);
  const pendingFileHistoryTabRef = useRef<{ tabId: string; filePath: string; root: string } | null>(null);
  const [sastCursorIdx, setSastCursorIdx] = useState(0);
  const [policyCursorIdx, setPolicyCursorIdx] = useState(0);
  const [diffSideBySide, setDiffSideBySide] = useState(true);
  const [diffWordWrap, setDiffWordWrap] = useState(() => Boolean(settings.editorWordWrap));
  useEffect(() => {
    setDiffWordWrap(Boolean(settings.editorWordWrap));
  }, [settings.editorWordWrap]);
  const [diffIgnoreWhitespace, setDiffIgnoreWhitespace] = useState(false);
  const [diffPatchCopied, setDiffPatchCopied] = useState(false);
  const diffPatchCopiedTimerRef = useRef<number | null>(null);
  const [splitRatio, setSplitRatio] = useState(0.5);
  const [draggingEditorSplit, setDraggingEditorSplit] = useState(false);
  const splitContainerRef = useRef<HTMLDivElement>(null);
  const splitEditorDragActiveRef = useRef(false);
  const diffEditorRef = useRef<{
    goToDiff?: (target: "next" | "previous") => void;
    getOriginalEditor?: () => {
      getModel?: () => { updateOptions?: (opts: { tabSize?: number; insertSpaces?: boolean }) => void } | null;
    } | null;
    getModifiedEditor?: () => {
      focus?: () => void;
      getModel?: () => { updateOptions?: (opts: { tabSize?: number; insertSpaces?: boolean }) => void } | null;
    } | null;
  } | null>(null);

  useEffect(() => {
    if (activeTabForEffects?.kind !== "diff") return;
    const ed = diffEditorRef.current;
    if (!ed) return;
    const indentOpts = {
      tabSize: settings.editorTabSize ?? 2,
      insertSpaces: settings.editorInsertSpaces ?? true,
    };
    ed.getOriginalEditor?.()?.getModel?.()?.updateOptions?.(indentOpts);
    ed.getModifiedEditor?.()?.getModel?.()?.updateOptions?.(indentOpts);
  }, [activeTabForEffects?.id, activeTabForEffects?.kind, settings.editorTabSize, settings.editorInsertSpaces]);
  const [editorMountNonce, setEditorMountNonce] = useState(0);
  const [tabCtxMenu, setTabCtxMenu] = useState<{ x: number; y: number; tabId: string } | null>(null);
  const [wbExtraCtx, setWbExtraCtx] = useState<{
    x: number;
    y: number;
    items: ContextMenuItem[];
    label: string;
  } | null>(null);
  const [savingPendingClose, setSavingPendingClose] = useState(false);
  const [pendingDiskReloadTabId, setPendingDiskReloadTabId] = useState<string | null>(null);
  const [pendingDiffAction, setPendingDiffAction] = useState<null | "apply" | "revert">(null);
  const [busyDiffAction, setBusyDiffAction] = useState<null | "apply" | "revert">(null);
  const reloadConflictBtnRef = useRef<HTMLButtonElement>(null);
  const splitReloadConflictBtnRef = useRef<HTMLButtonElement>(null);
  const applyModifiedBtnRef = useRef<HTMLButtonElement>(null);
  const revertDiffChkBtnRef = useRef<HTMLButtonElement>(null);
  const [draggingTabId, setDraggingTabId] = useState<string | null>(null);
  const [dragOverTabId, setDragOverTabId] = useState<string | null>(null);
  const [symbolQuery, setSymbolQuery] = useState("");
  const [symbolSelectedIdx, setSymbolSelectedIdx] = useState(0);
  const [docSymbols, setDocSymbols] = useState<DocumentSymbol[]>([]);
  const symbolInputRef = useRef<HTMLInputElement>(null);
  const symbolClearBtnRef = useRef<HTMLButtonElement>(null);
  const symbolListRef = useRef<HTMLDivElement>(null);
  const symbolPrevFocusRef = useRef<HTMLElement | null>(null);
  const tabBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const TAB_DRAG_MIME = "application/x-abliterated-tab-id";

  useEffect(() => {
    if (draggingTabId && !openTabs.some((t) => t.id === draggingTabId)) {
      setDraggingTabId(null);
      setDragOverTabId(null);
    } else if (dragOverTabId && !openTabs.some((t) => t.id === dragOverTabId)) {
      setDragOverTabId(null);
    }
  }, [openTabs, draggingTabId, dragOverTabId]);
  useEffect(() => {
    if (!draggingEditorSplit) return;
    const onUp = () => {
      splitEditorDragActiveRef.current = false;
      setDraggingEditorSplit(false);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
    const onMove = (e: MouseEvent) => {
      if (!splitEditorDragActiveRef.current || !splitContainerRef.current) return;
      if (e.buttons === 0) {
        onUp();
        return;
      }
      const rect = splitContainerRef.current.getBoundingClientRect();
      if (rect.width <= 0) return;
      const next = (e.clientX - rect.left) / rect.width;
      setSplitRatio(Math.max(0.25, Math.min(0.75, Math.round(next * 1000) / 1000)));
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onUp();
    };
    const onVis = () => {
      if (document.hidden) onUp();
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    window.addEventListener("blur", onUp);
    window.addEventListener("keydown", onKey);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("blur", onUp);
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("visibilitychange", onVis);
      document.body.style.cursor = "";
      document.body.classList.remove("resizing-pane");
    };
  }, [draggingEditorSplit]);

  const dirtyEditorCount = openTabs.filter((t) => t.kind === "editor" && t.dirty).length;
  const activeTab = openTabs.find((t) => t.id === activeTabId) ?? null;
  const splitTab =
    shellMode === "harness"
      ? null
      : splitTabId
        ? openTabs.find((t) => t.id === splitTabId) ?? null
        : null;
  const isSplitFocused =
    activeTab?.kind === "editor" &&
    Boolean(splitTab && splitTab.kind === "editor" && focusedEditorPane === "split");
  const focusedEditorTab = isSplitFocused ? splitTab : activeTab;
  const getFocusedEditor = () => (isSplitFocused && splitEditorRef.current ? splitEditorRef.current : editorRef.current);
  const anyAgentRunning = Boolean(activeRunId) || Object.keys(activeRunIdsByThread).length > 0;
  const effectiveReducedMotion =
    settings.reducedMotion ||
    (typeof window !== "undefined" &&
      Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches));
  const kb = settings.keybindingOverrides;
  const saveKey = formatChordForDisplay(resolveChord("saveActiveFile", kb));
  const newFileKey = formatChordForDisplay(resolveChord("newFile", kb));
  const splitKey = formatChordForDisplay(resolveChord("splitEditor", kb));
  const closeTabKey = formatChordForDisplay(resolveChord("closeActiveTab", kb));
  const togglePinKey = formatChordForDisplay(resolveChord("togglePinTab", kb));
  const reopenKey = formatChordForDisplay(resolveChord("reopenClosedTab", kb));
  const goToDefKey = formatChordForDisplay(resolveChord("goToDefinition", kb));
  const peekRefsKey = formatChordForDisplay(resolveChord("peekReferences", kb));
  const toggleBlameKey = formatChordForDisplay(resolveChord("toggleGitBlame", kb));
  const nextGitChangeKey = formatChordForDisplay(resolveChord("nextGitChange", kb));
  const prevGitChangeKey = formatChordForDisplay(resolveChord("prevGitChange", kb));
  const nextProblemKey = formatChordForDisplay(resolveChord("nextProblem", kb));
  const prevProblemKey = formatChordForDisplay(resolveChord("prevProblem", kb));
  const goToSymbolKey = formatChordForDisplay(resolveChord("goToSymbol", kb));
  const cmdPaletteKey = formatChordForDisplay(resolveChord("commandPalette", kb));
  const recentFiles = useMemo(
    () => (workspaceRoot ? loadWorkspaceRecentFiles(workspaceRoot) : []),
    [workspaceRoot, recentFilesVersion]
  );
  const workspaceBookmarks = useMemo(
    () => (workspaceRoot ? loadWorkspaceBookmarks(workspaceRoot) : []),
    [workspaceRoot, bookmarksVersion]
  );
  const bookmarkTargetTab =
    focusedEditorTab?.kind === "editor" && focusedEditorTab.filePath ? focusedEditorTab : activeTab;
  const canBookmarkTarget = Boolean(
    workspaceRoot &&
      bookmarkTargetTab?.kind === "editor" &&
      bookmarkTargetTab.filePath &&
      resolvePathWithinWorkspaceOrMounts(
        workspaceRoot,
        canonicalWorkspaceRoot,
        mountedFolders,
        bookmarkTargetTab.filePath
      )
  );
  const bookmarkTargetPos =
    canBookmarkTarget && bookmarkTargetTab?.kind === "editor"
      ? clampLineToBuffer(bookmarkTargetTab.content, cursorLine)
      : null;
  const isCurrentLineBookmarked = Boolean(
    canBookmarkTarget &&
      bookmarkTargetTab?.filePath &&
      bookmarkTargetPos &&
      workspaceBookmarks.some(
        (b) => b.line === bookmarkTargetPos.line && pathsEqualCrossPlatform(b.filePath, bookmarkTargetTab.filePath!)
      )
  );
  const activeFileSast =
    activeTab?.kind === "editor" && activeTab.filePath
      ? sastDiagnostics.filter((d) => pathsEqualCrossPlatform(d.filePath, activeTab.filePath!))
      : [];
  const activeSastItem =
    activeFileSast.length > 0 ? activeFileSast[sastCursorIdx % activeFileSast.length] : null;
  const activePolicyLint = useMemo(
    () =>
      activeTab?.kind === "editor" &&
      activeTab.filePath &&
      WORKSPACE_POLICY_FILE_RE.test(activeTab.filePath)
        ? lintWorkspacePolicyBuffer(activeTab.filePath, activeTab.content ?? "", workspaceRoot)
        : null,
    [activeTab?.kind, activeTab?.filePath, activeTab?.content, workspaceRoot]
  );
  const activePolicyIssue =
    activePolicyLint && activePolicyLint.issues.length > 0
      ? activePolicyLint.issues[policyCursorIdx % activePolicyLint.issues.length]
      : null;
  const diffLineStats = useMemo(
    () =>
      activeTab?.kind === "diff"
        ? computeLineDiffStats(activeTab.diffOriginal ?? "", activeTab.diffModified ?? "")
        : null,
    [activeTab?.kind, activeTab?.diffOriginal, activeTab?.diffModified]
  );

  const expectedBlameKey =
    workspaceRoot && activeTab?.kind === "editor" && activeTab.filePath
      ? `${workspaceRoot}\0${activeTab.id}\0${activeTab.filePath}`
      : null;
  const isBlameFreshForActiveTab = Boolean(
    expectedBlameKey && gitBlameTargetKey === expectedBlameKey && !gitBlameLoading && !gitBlameError
  );
  const gitBlameByLine = useMemo(() => {
    const map = new Map<number, GitBlameLine>();
    for (const row of gitBlameLines) {
      map.set(row.line, row);
    }
    return map;
  }, [gitBlameLines]);
  const gitBlameSummary = useMemo(() => summarizeBlameLines(gitBlameLines), [gitBlameLines]);
  const activeBlameLine = useMemo(() => {
    if (!gitBlameOpen || !isBlameFreshForActiveTab || activeTab?.kind !== "editor") return null;
    return gitBlameByLine.get(primaryCursorLine) ?? null;
  }, [gitBlameOpen, isBlameFreshForActiveTab, activeTab?.kind, gitBlameByLine, primaryCursorLine]);

  const isHunkHeadFresh = Boolean(
    expectedBlameKey &&
      gitHunkHeadTargetKey === expectedBlameKey &&
      gitHunkHeadText !== null &&
      !gitHunkLoading &&
      !gitHunkError
  );
  const gitDiffHunksResult = useMemo(() => {
    if (!isHunkHeadFresh || gitHunkHeadText === null || activeTab?.kind !== "editor") {
      return { hunks: [] as GitDiffHunk[], totalAdded: 0, totalRemoved: 0, exact: true };
    }
    return computeGitDiffHunks(gitHunkHeadText, activeTab.content ?? "");
  }, [isHunkHeadFresh, gitHunkHeadText, activeTab?.kind, activeTab?.content]);
  const clampedGitHunkIdx =
    gitDiffHunksResult.hunks.length > 0
      ? Math.min(Math.max(0, gitHunkActiveIdx), gitDiffHunksResult.hunks.length - 1)
      : 0;
  const activeGitHunk: GitDiffHunk | null =
    gitDiffHunksResult.hunks.length > 0 ? gitDiffHunksResult.hunks[clampedGitHunkIdx] : null;

  useEffect(() => {
    const ed = editorRef.current;
    const model = ed?.getModel?.();
    const rawUriPath = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
    const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
    const matchesActive = Boolean(
      activeTab?.filePath && cleanUriPath && pathsEqualCrossPlatform(cleanUriPath, activeTab.filePath)
    );
    setPrimaryCursorLine(matchesActive ? (ed?.getPosition?.()?.lineNumber ?? 1) : 1);
  }, [activeTab?.id, activeTab?.filePath]);

  const symbolTargetTab =
    focusedEditorTab?.kind === "editor"
      ? focusedEditorTab
      : activeTab?.kind === "editor"
        ? activeTab
        : null;

  // Debounced symbol outline extraction (instant when modal is open; 200ms debounce during active typing)
  useEffect(() => {
    if (!symbolTargetTab) {
      setDocSymbols([]);
      if (symbolOutlineOpen) setSymbolOutlineOpen(false);
      return;
    }
    const content = symbolTargetTab.content ?? "";
    const lang = symbolTargetTab.language;
    const fp = symbolTargetTab.filePath;
    if (symbolOutlineOpen) {
      setDocSymbols(extractDocumentSymbols(content, lang, fp));
      return;
    }
    const timer = setTimeout(() => {
      setDocSymbols(extractDocumentSymbols(content, lang, fp));
    }, 200);
    return () => clearTimeout(timer);
  }, [symbolTargetTab?.id, symbolTargetTab?.kind, symbolTargetTab?.content, symbolTargetTab?.language, symbolTargetTab?.filePath, symbolOutlineOpen, setSymbolOutlineOpen]);

  const activeSymbol = useMemo(
    () => findActiveSymbolAtLine(docSymbols, cursorLine),
    [docSymbols, cursorLine]
  );

  const filteredSymbols = useMemo(
    () => filterDocumentSymbols(docSymbols, symbolQuery),
    [docSymbols, symbolQuery]
  );
  const safeSymbolIdx =
    filteredSymbols.length > 0 ? Math.min(symbolSelectedIdx, filteredSymbols.length - 1) : 0;

  useEffect(() => {
    if (!symbolOutlineOpen) return;
    symbolPrevFocusRef.current = document.activeElement as HTMLElement | null;
    setSymbolQuery("");
    setSymbolSelectedIdx(0);
    const raf = requestAnimationFrame(() => {
      const el = symbolInputRef.current;
      if (el && document.contains(el) && !el.disabled && el.getClientRects().length > 0) el.focus();
    });
    return () => cancelAnimationFrame(raf);
  }, [symbolOutlineOpen]);

  useEffect(() => {
    if (!symbolOutlineOpen || !symbolListRef.current) return;
    const active = symbolListRef.current.querySelectorAll<HTMLButtonElement>('[role="option"]')[safeSymbolIdx];
    active?.scrollIntoView({ block: "nearest" });
  }, [symbolOutlineOpen, safeSymbolIdx]);

  const closeSymbolOutline = (restoreFocus: boolean) => {
    setSymbolOutlineOpen(false);
    if (restoreFocus) {
      const prev = symbolPrevFocusRef.current;
      symbolPrevFocusRef.current = null;
      restoreFocusSafe(prev, () => getFocusedEditor()?.focus?.());
    } else {
      symbolPrevFocusRef.current = null;
    }
  };

  const jumpToSymbol = (sym: DocumentSymbol) => {
    closeSymbolOutline(false);
    if (symbolTargetTab?.filePath) {
      const st = useWorkbenchStore.getState();
      recordEditorNavigation(symbolTargetTab.filePath, st.cursorLine || 1, st.cursorCol || 1);
      recordEditorNavigation(symbolTargetTab.filePath, sym.lineNumber, sym.column);
    }
    try {
      const targetEd = getFocusedEditor();
      targetEd?.revealLineInCenter?.(sym.lineNumber);
      targetEd?.setPosition?.({ lineNumber: sym.lineNumber, column: sym.column });
      targetEd?.focus?.();
      announce(`Jumped to ${sym.kind} ${sym.name} at line ${sym.lineNumber}`);
    } catch {
      // ignore if editor unmounted
    }
  };

  useEffect(() => {
    if (newFilePromptOpen) {
      setQuickAskOpen(false);
      symbolPeekSeqRef.current += 1;
      setSymbolPeekOpen(false);
      setSymbolPeekLoading(false);
    }
  }, [newFilePromptOpen]);

  useEffect(() => {
    setSastCursorIdx(0);
    setPolicyCursorIdx(0);
    setFileHistoryEntries([]);
    setFileHistoryError(null);
    setFileHistoryLoading(false);
    setLoadingRevHash(null);
    fileHistorySeqRef.current += 1;
    revLoadSeqRef.current += 1;
    symbolPeekSeqRef.current += 1;
    setSymbolPeekOpen(false);
    setSymbolPeekLoading(false);
    setSymbolOutlineOpen(false);
    setPendingDiskReloadTabId(null);
    setPendingDiffAction(null);
    setConfirmIgnoreRule(false);
    setDiffPatchCopied(false);
    if (diffPatchCopiedTimerRef.current !== null) {
      window.clearTimeout(diffPatchCopiedTimerRef.current);
      diffPatchCopiedTimerRef.current = null;
    }
    const pendingHist = pendingFileHistoryTabRef.current;
    if (
      pendingHist &&
      activeTab?.id === pendingHist.tabId &&
      workspaceRoot === pendingHist.root
    ) {
      pendingFileHistoryTabRef.current = null;
      setFileHistoryOpen(true);
      void loadFileGitHistory(pendingHist.tabId, pendingHist.filePath);
    } else {
      pendingFileHistoryTabRef.current = null;
      setFileHistoryOpen(false);
    }
  }, [activeTab?.id, workspaceRoot, setSymbolOutlineOpen]);

  useEffect(() => {
    setPendingDiskReloadTabId(null);
    symbolPeekSeqRef.current += 1;
    setSymbolPeekOpen(false);
    setSymbolPeekLoading(false);
  }, [splitTabId]);

  const activeDiffCheckpoint = activeTab?.checkpointId
    ? checkpoints.find((c) => c.id === activeTab.checkpointId)
    : undefined;
  const isDiffCheckpointReverted = Boolean(activeDiffCheckpoint?.reverted);
  const canApplyActiveDiff = Boolean(
    activeTab?.kind === "diff" && activeTab.filePath && !isVirtualDiffPath(activeTab.filePath)
  );
  const isConfirmingDiffApply = pendingDiffAction === "apply" && canApplyActiveDiff;
  const isConfirmingDiffRevert =
    pendingDiffAction === "revert" &&
    Boolean(activeTab?.kind === "diff" && activeTab.checkpointId) &&
    !isDiffCheckpointReverted &&
    !anyAgentRunning;

  useEffect(() => {
    if ((anyAgentRunning || isDiffCheckpointReverted) && pendingDiffAction === "revert") {
      setPendingDiffAction(null);
    }
  }, [anyAgentRunning, isDiffCheckpointReverted, pendingDiffAction]);

  // Clear stale Monaco ref & disposables immediately whenever leaving editor mode or closing split pane
  useEffect(() => {
    if (activeTab?.kind !== "editor") {
      gitGutterSeqRef.current += 1;
      gitBlameSeqRef.current += 1;
      gitHunkSeqRef.current += 1;
      pendingHunkJumpDirRef.current = null;
      gitGutterDecorationsRef.current?.collection.clear();
      gitGutterDecorationsRef.current = null;
      gitBlameDecorationsRef.current?.collection.clear();
      gitBlameDecorationsRef.current = null;
      gitHunkActiveDecoRef.current?.collection.clear();
      gitHunkActiveDecoRef.current = null;
      editorRef.current = null;
      primaryEditorDisposablesRef.current.forEach((d) => d.dispose());
      primaryEditorDisposablesRef.current = [];
      splitEditorRef.current = null;
      splitEditorDisposablesRef.current.forEach((d) => d.dispose());
      splitEditorDisposablesRef.current = [];
    }
    if (activeTab?.kind !== "diff") {
      diffEditorRef.current = null;
    }
  }, [activeTab?.kind]);

  // Rescue dropped focus when switching into a DiffEditor tab (e.g. async Clipboard Compare or ContextMenu Compare)
  useEffect(() => {
    if (activeTab?.kind !== "diff") return;
    restoreFocusSafe(
      () => {
        const modEd = diffEditorRef.current?.getModifiedEditor?.();
        if (modEd?.focus) {
          modEd.focus();
          return true;
        }
        return document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn");
      },
      () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
      { onlyIfDropped: true, guardRef: workbenchMountedRef }
    );
  }, [activeTab?.id, activeTab?.kind]);

  useEffect(() => {
    if (!splitTab) {
      splitEditorRef.current = null;
      splitEditorDisposablesRef.current.forEach((d) => d.dispose());
      splitEditorDisposablesRef.current = [];
    }
  }, [splitTab]);

  // Preserve & restore Monaco cursor/scroll/fold viewState across editor-to-editor tab switches
  // BEFORE @monaco-editor/react swaps the model (`useLayoutEffect` cleanup runs before next effect).
  const activePrimaryEditorPath = activeTab?.kind === "editor" ? activeTab.filePath : undefined;
  const activeSplitEditorPath = splitTab?.kind === "editor" ? splitTab.filePath : undefined;
  const primaryReadOnlyMount = useMemo(
    () =>
      Boolean(
        activePrimaryEditorPath &&
          isPathInReadOnlyMount(
            { workspaceRoot, canonicalWorkspaceRoot, mountedFolders },
            activePrimaryEditorPath
          )
      ),
    [activePrimaryEditorPath, workspaceRoot, canonicalWorkspaceRoot, mountedFolders]
  );
  const splitReadOnlyMount = useMemo(
    () =>
      Boolean(
        activeSplitEditorPath &&
          isPathInReadOnlyMount(
            { workspaceRoot, canonicalWorkspaceRoot, mountedFolders },
            activeSplitEditorPath
          )
      ),
    [activeSplitEditorPath, workspaceRoot, canonicalWorkspaceRoot, mountedFolders]
  );

  useLayoutEffect(() => {
    const fileKey = activePrimaryEditorPath ? `primary:${activePrimaryEditorPath}` : undefined;
    return () => {
      if (fileKey && editorRef.current) {
        const ed = editorRef.current as unknown as {
          saveViewState?: () => unknown;
          getModel?: () => { uri?: { path?: string; toString?: () => string } } | null;
        };
        const model = ed.getModel?.();
        const uriPath = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri as never) : null;
        if (!uriPath || !activePrimaryEditorPath || pathsEqualCrossPlatform(uriPath, activePrimaryEditorPath)) {
          saveMonacoViewState(fileKey, ed);
        }
      }
    };
  }, [activePrimaryEditorPath]);

  useEffect(() => {
    if (!activePrimaryEditorPath || !editorRef.current) return;
    const key = `primary:${activePrimaryEditorPath}`;
    const timer = setTimeout(() => {
      const ed = editorRef.current as unknown as {
        restoreViewState?: (s: never) => void;
        getModel?: () => { uri?: { path?: string; toString?: () => string } } | null;
        getPosition?: () => { lineNumber: number; column: number } | null;
      } | null;
      if (!ed) return;
      const model = ed.getModel?.();
      const uriPath = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri as never) : null;
      if (uriPath && !pathsEqualCrossPlatform(uriPath, activePrimaryEditorPath)) return;
      restoreMonacoViewState(key, ed);
      const pos = ed.getPosition?.();
      if (pos) setPrimaryCursorLine(pos.lineNumber);
    }, 0);
    return () => clearTimeout(timer);
  }, [activePrimaryEditorPath, editorMountNonce]);

  useLayoutEffect(() => {
    const fileKey = activeSplitEditorPath ? `split:${activeSplitEditorPath}` : undefined;
    return () => {
      if (fileKey && splitEditorRef.current) {
        const ed = splitEditorRef.current as unknown as {
          saveViewState?: () => unknown;
          getModel?: () => { uri?: { path?: string; toString?: () => string } } | null;
        };
        const model = ed.getModel?.();
        const uriPath = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri as never) : null;
        if (!uriPath || !activeSplitEditorPath || pathsEqualCrossPlatform(uriPath, activeSplitEditorPath)) {
          saveMonacoViewState(fileKey, ed);
        }
      }
    };
  }, [activeSplitEditorPath]);

  useEffect(() => {
    if (!activeSplitEditorPath || !splitEditorRef.current) return;
    const key = `split:${activeSplitEditorPath}`;
    const timer = setTimeout(() => {
      const ed = splitEditorRef.current as unknown as {
        restoreViewState?: (s: never) => void;
        getModel?: () => { uri?: { path?: string; toString?: () => string } } | null;
      } | null;
      if (!ed) return;
      const model = ed.getModel?.();
      const uriPath = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri as never) : null;
      if (uriPath && !pathsEqualCrossPlatform(uriPath, activeSplitEditorPath)) return;
      restoreMonacoViewState(key, ed);
    }, 0);
    return () => clearTimeout(timer);
  }, [activeSplitEditorPath, splitMountNonce]);

  // Execute pending Jump-to-Line ONLY after the matching Monaco editor instance is mounted (primary or split)
  useEffect(() => {
    if (!pendingJump) return;
    const isSplitTarget =
      pendingJump.pane === "split" &&
      Boolean(
        splitTab &&
          splitTab.kind === "editor" &&
          splitTab.filePath &&
          pathsEqualCrossPlatform(splitTab.filePath, pendingJump.filePath)
      );
    const targetTab = isSplitTarget ? splitTab : activeTab;
    const targetRef = isSplitTarget ? splitEditorRef : editorRef;
    if (
      !targetTab ||
      targetTab.kind !== "editor" ||
      !targetTab.filePath ||
      !pathsEqualCrossPlatform(targetTab.filePath, pendingJump.filePath)
    ) {
      return;
    }
    if (!targetRef.current) return;
    const expectedPath = targetTab.filePath;
    const timer = setTimeout(() => {
      const ed = targetRef.current;
      if (!ed) return;
      try {
        const model = ed.getModel?.();
        const modelUriPath =
          typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
        if (modelUriPath && !pathsEqualCrossPlatform(modelUriPath, expectedPath)) {
          return;
        }
        ed.revealLineInCenter?.(pendingJump.lineNumber);
        ed.setPosition?.({
          lineNumber: pendingJump.lineNumber,
          column: pendingJump.column ?? 1,
        });
        ed.focus?.();
        clearPendingJump();
      } catch {
        // ignore if Monaco unmounted
      }
    }, 30);
    return () => clearTimeout(timer);
  }, [
    pendingJump?.nonce,
    pendingJump?.pane,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    splitTab?.id,
    splitTab?.kind,
    splitTab?.filePath,
    editorMountNonce,
    splitMountNonce,
    clearPendingJump,
  ]);

  // Execute pending code snippet insert from Agent Dock into focused Monaco editor (primary or split)
  useEffect(() => {
    if (!pendingEditorInsert) return;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    const tryInsert = (attempt: number) => {
      const targetEd = getFocusedEditor();
      const targetTab = focusedEditorTab;
      if (!targetTab || targetTab.kind !== "editor") return;
      if (!targetEd || !targetEd.getModel?.()) {
        if (attempt < 8) {
          retryTimer = setTimeout(() => tryInsert(attempt + 1), 60);
        }
        return;
      }
      try {
        const curSt = useWorkbenchStore.getState();
        if (
          targetTab.filePath &&
          curSt.mountedFolders.some(
            (m) => !m.writable && Boolean(resolvePathWithinRoot(m.path, targetTab.filePath!))
          )
        ) {
          pushToast("warning", `${targetTab.title} is inside a Read-Only mounted folder — switch the mount to RW to insert`);
          clearEditorInsert();
          return;
        }
        const sel = targetEd.getSelection();
        const range = sel ?? { startLineNumber: 1, startColumn: 1, endLineNumber: 1, endColumn: 1 };
        const applied = targetEd.executeEdits?.("agent-insert", [{ range, text: pendingEditorInsert.code }]);
        if (applied === false) {
          pushToast("warning", `Could not insert snippet into ${targetTab.title} (buffer is read-only)`);
          clearEditorInsert();
          return;
        }
        targetEd.focus?.();
        pushToast("success", `Inserted snippet into ${targetTab.title}`);
        clearEditorInsert();
      } catch {
        pushToast("error", "Could not insert snippet into editor");
        clearEditorInsert();
      }
    };
    tryInsert(0);
    return () => {
      if (retryTimer !== null) clearTimeout(retryTimer);
    };
  }, [
    pendingEditorInsert?.nonce,
    focusedEditorTab?.id,
    focusedEditorTab?.kind,
    isSplitFocused,
    editorMountNonce,
    splitMountNonce,
    clearEditorInsert,
    pushToast,
  ]);

  // Execute pending Monaco code-folding / lookup / Git / problem action from Command Palette or keyboard chord
  useEffect(() => {
    if (!pendingEditorAction) return;
    if (
      pendingEditorAction.action === "nextProblem" ||
      pendingEditorAction.action === "prevProblem" ||
      pendingEditorAction.action === "toggleProblemPeek"
    ) {
      const act = pendingEditorAction.action;
      const fromSplit = pendingEditorAction.pane === "split";
      clearEditorAction();
      if (act === "toggleProblemPeek") {
        const next = !problemPeekOpenRef.current;
        if (next) {
          setGitHunkPeekOpen(false);
          if (fromSplit) {
            setFocusedEditorPane("primary");
            editorRef.current?.focus?.();
          }
          const cur = useWorkbenchStore.getState();
          const ordered = orderWorkspaceDiagnostics(
            cur.sastDiagnostics,
            cur.workspaceRoot,
            problemSeverityFilterRef.current
          );
          if (ordered.length === 0) {
            const msg =
              problemSeverityFilterRef.current === "high+" && cur.sastDiagnostics.length > 0
                ? "No Critical/High problems in workspace (switch filter to All to view lower-severity findings)"
                : "No workspace security problems detected";
            pushToast("info", msg);
            announce(msg);
            return;
          }
          const primaryTab = cur.openTabs.find((t) => t.id === cur.activeTabId);
          const primaryFileProblems =
            primaryTab?.kind === "editor" && primaryTab.filePath
              ? ordered.filter((o) => pathsEqualCrossPlatform(o.confinedPath, primaryTab.filePath!))
              : [];
          if (primaryFileProblems.length === 0) {
            jumpToWorkspaceProblemRef.current("next");
            return;
          }
          const initialDiag =
            primaryFileProblems.find((o) => o.lineNumber === primaryCursorLine) ?? primaryFileProblems[0];
          setActiveProblemId(initialDiag.diagnostic.id);
          setProblemPeekOpen(true);
          announce("Opened inline diagnostic quick-fix peek");
        } else {
          setProblemPeekOpen(false);
          setConfirmIgnoreRule(false);
          announce("Closed inline diagnostic quick-fix peek");
        }
        return;
      }
      jumpToWorkspaceProblemRef.current(act === "nextProblem" ? "next" : "prev");
      return;
    }
    const targetTab = focusedEditorTab;
    const currentPane: "primary" | "split" = isSplitFocused ? "split" : "primary";
    if (
      !targetTab ||
      targetTab.kind !== "editor" ||
      targetTab.id !== pendingEditorAction.tabId ||
      currentPane !== pendingEditorAction.pane
    ) {
      clearEditorAction();
      return;
    }
    const targetEd =
      pendingEditorAction.pane === "split" ? splitEditorRef.current : editorRef.current;
    const model = targetEd?.getModel?.() ?? null;
    if (!targetEd || !model || model.isDisposed?.()) {
      return;
    }
    const rawUriPath =
      typeof model.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
    const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
    if (
      targetTab.filePath &&
      cleanUriPath &&
      !pathsEqualCrossPlatform(cleanUriPath, targetTab.filePath)
    ) {
      return;
    }
    if (
      pendingEditorAction.action === "goToDefinition" ||
      pendingEditorAction.action === "peekReferences"
    ) {
      const mode = pendingEditorAction.action === "goToDefinition" ? "definition" : "peek";
      const pane = pendingEditorAction.pane;
      clearEditorAction();
      runSymbolLookupRef.current(mode, "editor", pane);
      return;
    }
    if (pendingEditorAction.action === "toggleGitBlame") {
      clearEditorAction();
      const cur = useWorkbenchStore.getState();
      const primaryTab = cur.openTabs.find((t) => t.id === cur.activeTabId);
      const canBlame = Boolean(
        cur.gitSummary.isRepo &&
          cur.workspaceRoot &&
          primaryTab?.kind === "editor" &&
          primaryTab.filePath &&
          resolvePathWithinWorkspace(cur.workspaceRoot, cur.canonicalWorkspaceRoot, primaryTab.filePath)
      );
      if (!canBlame) {
        pushToast("info", "Open a file inside a Git repository to inspect inline Git Blame");
        announce("Git Blame is only available for files inside a Git repository");
        return;
      }
      const next = !gitBlameOpenRef.current;
      setGitBlameOpen(next);
      announce(next ? "Enabled inline Git Blame attribution" : "Disabled inline Git Blame attribution");
      return;
    }
    if (
      pendingEditorAction.action === "nextGitChange" ||
      pendingEditorAction.action === "prevGitChange" ||
      pendingEditorAction.action === "toggleGitHunkPeek"
    ) {
      const act = pendingEditorAction.action;
      const fromSplit = pendingEditorAction.pane === "split";
      clearEditorAction();
      const cur = useWorkbenchStore.getState();
      const primaryTab = cur.openTabs.find((t) => t.id === cur.activeTabId);
      const canInspectHunks = Boolean(
        cur.gitSummary.isRepo &&
          cur.workspaceRoot &&
          primaryTab?.kind === "editor" &&
          primaryTab.filePath &&
          resolvePathWithinWorkspace(cur.workspaceRoot, cur.canonicalWorkspaceRoot, primaryTab.filePath)
      );
      if (!canInspectHunks || !primaryTab || primaryTab.kind !== "editor" || !primaryTab.filePath) {
        pushToast("info", "Open a file inside a Git repository to inspect Git hunks");
        announce("Git change navigation is only available for files inside a Git repository");
        return;
      }
      if (act === "toggleGitHunkPeek") {
        const next = !gitHunkPeekOpenRef.current;
        if (next) {
          setProblemPeekOpen(false);
          setConfirmIgnoreRule(false);
          if (fromSplit) {
            setFocusedEditorPane("primary");
            editorRef.current?.focus?.();
          }
        }
        setGitHunkPeekOpen(next);
        announce(next ? "Opened inline Git Hunk diff peek" : "Closed inline Git Hunk diff peek");
        return;
      }
      if (fromSplit) {
        setFocusedEditorPane("primary");
        editorRef.current?.focus?.();
      }
      setProblemPeekOpen(false);
      setConfirmIgnoreRule(false);
      const dir: "next" | "prev" = act === "nextGitChange" ? "next" : "prev";
      jumpToGitHunkRef.current(dir);
      return;
    }
    const actionMap: Record<
      "foldAll" | "unfoldAll" | "foldLevel2" | "foldLevel3",
      { id: string; label: string }
    > = {
      foldAll: { id: "editor.foldAll", label: "Folded all code regions" },
      unfoldAll: { id: "editor.unfoldAll", label: "Unfolded all code regions" },
      foldLevel2: { id: "editor.foldLevel2", label: "Folded code to level 2" },
      foldLevel3: { id: "editor.foldLevel3", label: "Folded code to level 3" },
    };
    const spec = actionMap[pendingEditorAction.action];
    const targetTitle = targetTab.title;
    clearEditorAction();
    try {
      const act = targetEd.getAction?.(spec.id);
      if (act?.run) {
        targetEd.focus?.();
        void Promise.resolve(act.run()).then(
          () => {
            if (workbenchMountedRef.current) {
              announce(`${spec.label} in ${targetTitle}`);
            }
          },
          () => {
            if (workbenchMountedRef.current) {
              pushToast("error", "Could not run editor folding command");
            }
          }
        );
      } else {
        targetEd.focus?.();
        pushToast("info", `Code folding action unavailable for ${targetTitle}`);
      }
    } catch {
      pushToast("error", "Could not run editor folding command");
    }
  }, [
    pendingEditorAction?.nonce,
    pendingEditorAction?.action,
    pendingEditorAction?.tabId,
    pendingEditorAction?.pane,
    focusedEditorTab?.id,
    focusedEditorTab?.kind,
    focusedEditorTab?.filePath,
    focusedEditorTab?.title,
    isSplitFocused,
    editorMountNonce,
    splitMountNonce,
    clearEditorAction,
    announce,
    pushToast,
  ]);

  const loadFileGitBlame = async (targetTabId: string, filePath: string, opts?: { manual?: boolean }) => {
    const startRoot = useWorkbenchStore.getState().workspaceRoot;
    if (!startRoot) return;
    const resolved = resolvePathWithinWorkspace(startRoot, useWorkbenchStore.getState().canonicalWorkspaceRoot, filePath);
    if (!resolved) {
      setGitBlameError("File is outside the active workspace root.");
      setGitBlameLines([]);
      setGitBlameTruncated(false);
      setGitBlameTargetKey(null);
      return;
    }
    const targetKey = `${startRoot}\0${targetTabId}\0${filePath}`;
    const rel = relativeToRoot(startRoot, resolved).replace(/\\/g, "/");
    const seq = ++gitBlameSeqRef.current;
    setGitBlameLoading(true);
    setGitBlameError(null);
    try {
      const res = await ipc.getGitFileBlame(startRoot, rel);
      const cur = useWorkbenchStore.getState();
      if (
        !workbenchMountedRef.current ||
        gitBlameSeqRef.current !== seq ||
        cur.workspaceRoot !== startRoot ||
        cur.activeTabId !== targetTabId
      ) {
        return;
      }
      setGitBlameLines(res.lines);
      setGitBlameTruncated(res.truncated);
      setGitBlameTargetKey(targetKey);
      if (opts?.manual) {
        pushToast("info", `Refreshed Git Blame (${res.lines.length} line${res.lines.length === 1 ? "" : "s"})`);
        announce(`Refreshed Git Blame for ${pathBasename(rel)}`, "verbose");
      }
    } catch (e) {
      const cur = useWorkbenchStore.getState();
      if (
        !workbenchMountedRef.current ||
        gitBlameSeqRef.current !== seq ||
        cur.workspaceRoot !== startRoot ||
        cur.activeTabId !== targetTabId
      ) {
        return;
      }
      setGitBlameLines([]);
      setGitBlameTruncated(false);
      setGitBlameTargetKey(null);
      setGitBlameError(e instanceof Error ? e.message : String(e));
    } finally {
      if (workbenchMountedRef.current && gitBlameSeqRef.current === seq) {
        setGitBlameLoading(false);
        if (opts?.manual) {
          restoreFocusSafe(
            () => gitBlameRefreshBtnRef.current,
            () => editorViewBtnRef.current,
            { onlyIfDropped: true, guardRef: workbenchMountedRef }
          );
        }
      }
    }
  };

  useEffect(() => {
    gitBlameSeqRef.current += 1;
    setGitBlameLoading(false);
    setGitBlameError(null);
    setGitBlameLines([]);
    setGitBlameTruncated(false);
    setGitBlameTargetKey(null);
    gitBlameDecorationsRef.current?.collection.clear();
    if (
      !gitBlameOpen ||
      !gitSummary.isRepo ||
      !workspaceRoot ||
      activeTab?.kind !== "editor" ||
      !activeTab.filePath ||
      !resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, activeTab.filePath)
    ) {
      return;
    }
    void loadFileGitBlame(activeTab.id, activeTab.filePath);
  }, [
    gitBlameOpen,
    gitSummary.isRepo,
    gitSummary.branch,
    gitSummary.files.length,
    workspaceRoot,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    activeTab?.savedContent,
  ]);

  useEffect(() => {
    const clearBlameDeco = () => {
      gitBlameDecorationsRef.current?.collection.clear();
    };
    if (
      !monaco ||
      !gitBlameOpen ||
      !activeBlameLine ||
      isSplitFocused ||
      activeTab?.kind !== "editor" ||
      !activeTab.filePath
    ) {
      clearBlameDeco();
      return;
    }
    const ed = editorRef.current;
    const model = ed?.getModel?.() ?? null;
    if (!ed || !model || model.isDisposed?.() || !ed.createDecorationsCollection) {
      clearBlameDeco();
      return;
    }
    const rawUriPath = typeof model.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
    const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
    if (cleanUriPath && !pathsEqualCrossPlatform(cleanUriPath, activeTab.filePath)) {
      clearBlameDeco();
      return;
    }
    const lineCount = typeof model.getLineCount === "function" ? model.getLineCount() : 0;
    if (primaryCursorLine < 1 || primaryCursorLine > lineCount) {
      clearBlameDeco();
      return;
    }
    const eolCol = typeof model.getLineMaxColumn === "function" ? model.getLineMaxColumn(primaryCursorLine) : 1;
    const inlineText = formatInlineBlameLabel(activeBlameLine);
    const decorations = [
      {
        range: new monaco.Range(primaryCursorLine, eolCol, primaryCursorLine, eolCol),
        options: {
          isWholeLine: false,
          after: {
            content: `   ${inlineText}`,
            inlineClassName: "monaco-inline-blame",
          },
        },
      },
    ];
    if (gitBlameDecorationsRef.current?.editor === ed) {
      gitBlameDecorationsRef.current.collection.set(decorations);
    } else {
      gitBlameDecorationsRef.current?.collection.clear();
      gitBlameDecorationsRef.current = {
        editor: ed,
        collection: ed.createDecorationsCollection(decorations),
      };
    }
  }, [
    monaco,
    gitBlameOpen,
    activeBlameLine,
    primaryCursorLine,
    isSplitFocused,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    editorMountNonce,
  ]);

  const getVerifiedPrimaryEditorLine = (filePath: string): number => {
    const ed = editorRef.current;
    const model = ed?.getModel?.() ?? null;
    if (ed && model && !model.isDisposed?.()) {
      const rawUriPath = typeof model.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
      const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
      if (cleanUriPath && pathsEqualCrossPlatform(cleanUriPath, filePath)) {
        return ed.getPosition?.()?.lineNumber ?? primaryCursorLine;
      }
    }
    return primaryCursorLine;
  };

  const revealGitHunkInEditor = (hunk: GitDiffHunk, total: number, filePath: string) => {
    setGitHunkActiveIdx(hunk.index);
    const wasSplit = useWorkbenchStore.getState().focusedEditorPane === "split";
    if (wasSplit) {
      setFocusedEditorPane("primary");
    }
    const ed = editorRef.current;
    const model = ed?.getModel?.() ?? null;
    if (ed && model && !model.isDisposed?.()) {
      const rawUriPath = typeof model.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
      const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
      if (!cleanUriPath || pathsEqualCrossPlatform(cleanUriPath, filePath)) {
        const maxLine = Math.max(1, model.getLineCount?.() ?? 1);
        const targetLine = Math.min(maxLine, Math.max(1, hunk.newStart));
        recordEditorNavigation(filePath, targetLine, 1);
        ed.revealLineInCenter?.(targetLine);
        ed.setPosition?.({ lineNumber: targetLine, column: 1 });
        if (wasSplit) {
          ed.focus?.();
        }
        setPrimaryCursorLine(targetLine);
      }
    }
    announce(
      `Git change ${hunk.index + 1} of ${total}, line ${hunk.newStart}, +${hunk.addedLines.length} -${hunk.removedLines.length}`
    );
  };

  const loadFileGitHeadForHunks = async (targetTabId: string, filePath: string, opts?: { manual?: boolean }) => {
    const startRoot = useWorkbenchStore.getState().workspaceRoot;
    if (!startRoot) return;
    const resolved = resolvePathWithinWorkspace(startRoot, useWorkbenchStore.getState().canonicalWorkspaceRoot, filePath);
    if (!resolved) {
      setGitHunkError("File is outside the active workspace root.");
      setGitHunkHeadText(null);
      setGitHunkHeadTargetKey(null);
      pendingHunkJumpDirRef.current = null;
      return;
    }
    const targetKey = `${startRoot}\0${targetTabId}\0${filePath}`;
    const rel = relativeToRoot(startRoot, resolved).replace(/\\/g, "/");
    const seq = ++gitHunkSeqRef.current;
    setGitHunkLoading(true);
    setGitHunkError(null);
    try {
      const headText = await ipc.getGitHeadFile(startRoot, rel);
      const cur = useWorkbenchStore.getState();
      const latestTab = cur.openTabs.find((t) => t.id === targetTabId && t.kind === "editor");
      if (
        !workbenchMountedRef.current ||
        gitHunkSeqRef.current !== seq ||
        cur.workspaceRoot !== startRoot ||
        cur.activeTabId !== targetTabId ||
        !latestTab
      ) {
        return;
      }
      setGitHunkHeadText(headText);
      setGitHunkHeadTargetKey(targetKey);
      const computed = computeGitDiffHunks(headText, latestTab.content ?? "");
      const pendingDir = pendingHunkJumpDirRef.current;
      pendingHunkJumpDirRef.current = null;
      if (pendingDir) {
        if (computed.hunks.length === 0) {
          pushToast("info", `No Git changes vs HEAD in ${latestTab.title}`);
          announce(`No Git changes in ${latestTab.title}`);
        } else {
          const curLine = getVerifiedPrimaryEditorLine(filePath);
          const adj = findAdjacentGitHunk(computed.hunks, curLine, pendingDir) ?? computed.hunks[0];
          revealGitHunkInEditor(adj, computed.hunks.length, filePath);
        }
      } else if (computed.hunks.length > 0) {
        const curLine = getVerifiedPrimaryEditorLine(filePath);
        const nearest =
          computed.hunks.find(
            (h) => curLine >= h.newStart && curLine <= h.newStart + Math.max(0, h.newCount - 1)
          ) ?? findAdjacentGitHunk(computed.hunks, curLine - 1, "next") ?? computed.hunks[0];
        setGitHunkActiveIdx(nearest.index);
      } else {
        setGitHunkActiveIdx(0);
      }
      if (opts?.manual) {
        pushToast(
          "info",
          `Refreshed HEAD diff (${computed.hunks.length} hunk${computed.hunks.length === 1 ? "" : "s"})`
        );
        announce(`Refreshed Git hunks for ${pathBasename(rel)}`, "verbose");
      }
    } catch (e) {
      const cur = useWorkbenchStore.getState();
      if (
        !workbenchMountedRef.current ||
        gitHunkSeqRef.current !== seq ||
        cur.workspaceRoot !== startRoot ||
        cur.activeTabId !== targetTabId
      ) {
        return;
      }
      pendingHunkJumpDirRef.current = null;
      setGitHunkHeadText(null);
      setGitHunkHeadTargetKey(null);
      setGitHunkError(e instanceof Error ? e.message : String(e));
    } finally {
      if (workbenchMountedRef.current && gitHunkSeqRef.current === seq) {
        setGitHunkLoading(false);
        if (opts?.manual) {
          restoreFocusSafe(
            () => gitHunkRefreshBtnRef.current,
            () => gitHunkBtnRef.current,
            { onlyIfDropped: true, guardRef: workbenchMountedRef }
          );
        }
      }
    }
  };

  const jumpToGitHunkRef = useRef<(dir: "next" | "prev") => void>(() => {});
  jumpToGitHunkRef.current = (dir: "next" | "prev") => {
    if (!activeTab || activeTab.kind !== "editor" || !activeTab.filePath) return;
    if (!gitHunkPeekOpen) {
      setGitHunkPeekOpen(true);
    }
    if (!isHunkHeadFresh) {
      pendingHunkJumpDirRef.current = dir;
      if (!gitHunkLoading && gitHunkPeekOpen) {
        void loadFileGitHeadForHunks(activeTab.id, activeTab.filePath);
      }
      return;
    }
    if (gitDiffHunksResult.hunks.length === 0) {
      pushToast("info", `No Git changes vs HEAD in ${activeTab.title}`);
      announce(`No Git changes in ${activeTab.title}`);
      return;
    }
    const baseLine =
      gitHunkPeekOpen && activeGitHunk
        ? activeGitHunk.newStart
        : primaryCursorLine;
    const activeIdxArg = gitHunkPeekOpen && activeGitHunk ? clampedGitHunkIdx : undefined;
    const adj = findAdjacentGitHunk(gitDiffHunksResult.hunks, baseLine, dir, activeIdxArg);
    if (adj) {
      revealGitHunkInEditor(adj, gitDiffHunksResult.hunks.length, activeTab.filePath);
    }
  };

  const handleRevertActiveGitHunk = () => {
    if (!activeTab || activeTab.kind !== "editor" || !activeTab.filePath || !isHunkHeadFresh || !activeGitHunk) {
      return;
    }
    const liveContent = activeTab.content ?? "";
    const nextContent = revertGitDiffHunk(liveContent, activeGitHunk);
    if (nextContent === liveContent) return;
    const hunkLabel = `Hunk ${activeGitHunk.index + 1} (L${activeGitHunk.newStart})`;
    const wasLastHunk = gitDiffHunksResult.hunks.length <= 1;

    const ed = editorRef.current;
    const model = ed?.getModel?.() ?? null;
    const rawUriPath = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
    const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
    const canUseMonacoEdit = Boolean(
      monaco &&
        ed &&
        model &&
        !model.isDisposed?.() &&
        typeof ed.executeEdits === "function" &&
        typeof model.getLineCount === "function" &&
        typeof model.getLineMaxColumn === "function" &&
        (!cleanUriPath || pathsEqualCrossPlatform(cleanUriPath, activeTab.filePath))
    );
    if (canUseMonacoEdit && monaco && ed && model) {
      const lineCount = Math.max(1, model.getLineCount!());
      const lastCol = Math.max(1, model.getLineMaxColumn!(lineCount));
      const fullRange = new monaco.Range(1, 1, lineCount, lastCol);
      ed.pushUndoStop?.();
      const applied = ed.executeEdits!("git-hunk-revert", [{ range: fullRange, text: nextContent }]);
      ed.pushUndoStop?.();
      if (!applied) {
        updateTabContent(activeTab.id, nextContent);
      }
    } else {
      updateTabContent(activeTab.id, nextContent);
    }
    pushToast("info", `Reverted ${hunkLabel} in buffer (${isMacPlatform() ? "⌘Z" : "Ctrl+Z"} to undo)`);
    announce(`Reverted ${hunkLabel} in editor buffer`);
    if (wasLastHunk) {
      restoreFocusSafe(
        () => gitHunkRefreshBtnRef.current,
        () => gitHunkBtnRef.current,
        { onlyIfDropped: true, guardRef: workbenchMountedRef }
      );
    }
  };

  useEffect(() => {
    gitHunkSeqRef.current += 1;
    setGitHunkLoading(false);
    setGitHunkError(null);
    setGitHunkHeadText(null);
    setGitHunkHeadTargetKey(null);
    setGitHunkActiveIdx(0);
    gitHunkActiveDecoRef.current?.collection.clear();
    if (
      !gitHunkPeekOpen ||
      !gitSummary.isRepo ||
      !workspaceRoot ||
      activeTab?.kind !== "editor" ||
      !activeTab.filePath ||
      !resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, activeTab.filePath)
    ) {
      pendingHunkJumpDirRef.current = null;
      return;
    }
    void loadFileGitHeadForHunks(activeTab.id, activeTab.filePath);
  }, [
    gitHunkPeekOpen,
    gitSummary.isRepo,
    gitSummary.branch,
    gitSummary.files.length,
    workspaceRoot,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
  ]);

  useEffect(() => {
    const clearHunkDeco = () => {
      gitHunkActiveDecoRef.current?.collection.clear();
    };
    if (
      !monaco ||
      !gitHunkPeekOpen ||
      !isHunkHeadFresh ||
      !activeGitHunk ||
      isSplitFocused ||
      activeTab?.kind !== "editor" ||
      !activeTab.filePath
    ) {
      clearHunkDeco();
      return;
    }
    const ed = editorRef.current;
    const model = ed?.getModel?.() ?? null;
    if (!ed || !model || model.isDisposed?.() || !ed.createDecorationsCollection) {
      clearHunkDeco();
      return;
    }
    const rawUriPath = typeof model.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
    const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
    if (cleanUriPath && !pathsEqualCrossPlatform(cleanUriPath, activeTab.filePath)) {
      clearHunkDeco();
      return;
    }
    const maxLine = Math.max(1, model.getLineCount?.() ?? 1);
    const startLine = Math.min(maxLine, Math.max(1, activeGitHunk.newStart));
    const endLine = Math.min(
      maxLine,
      Math.max(startLine, startLine + Math.max(0, activeGitHunk.newCount - 1))
    );
    const decorations = [
      {
        range: new monaco.Range(startLine, 1, endLine, 1),
        options: {
          isWholeLine: true,
          className: "monaco-git-hunk-active",
        },
      },
    ];
    if (gitHunkActiveDecoRef.current?.editor === ed) {
      gitHunkActiveDecoRef.current.collection.set(decorations);
    } else {
      gitHunkActiveDecoRef.current?.collection.clear();
      gitHunkActiveDecoRef.current = {
        editor: ed,
        collection: ed.createDecorationsCollection(decorations),
      };
    }
  }, [
    monaco,
    gitHunkPeekOpen,
    isHunkHeadFresh,
    activeGitHunk,
    isSplitFocused,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    editorMountNonce,
  ]);

  // Allow standard IDE `Alt+F5` -> `Escape` dismissal while focus is in Monaco or header controls
  useEffect(() => {
    if (!gitHunkPeekOpen) return;
    const onEsc = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      const st = useWorkbenchStore.getState();
      if (
        st.commandPaletteOpen ||
        st.newFilePromptOpen ||
        st.pendingCloseConfirm ||
        symbolOutlineOpen ||
        quickAskOpen ||
        symbolPeekOpen ||
        document.querySelector('[data-dropdown-portal="true"]')
      ) {
        return;
      }
      const tabpanel = document.getElementById("workbench-active-tabpanel");
      const activeEl = document.activeElement as HTMLElement | null;
      if (!tabpanel || !activeEl || !tabpanel.contains(activeEl)) return;
      const peekEl = document.getElementById("editor-git-hunk-peek");
      const wasInPeek = Boolean(peekEl && peekEl.contains(activeEl));
      e.preventDefault();
      e.stopPropagation();
      setGitHunkPeekOpen(false);
      announce("Closed inline Git Hunk diff peek");
      if (wasInPeek) {
        restoreFocusSafe(
          () => gitHunkBtnRef.current,
          () => editorRef.current?.focus?.(),
          { guardRef: workbenchMountedRef }
        );
      } else {
        restoreFocusSafe(
          () => {
            if (editorRef.current?.focus) {
              editorRef.current.focus();
              return true;
            }
            return gitHunkBtnRef.current;
          },
          () => gitHunkBtnRef.current,
          { onlyIfDropped: true, guardRef: workbenchMountedRef }
        );
      }
    };
    window.addEventListener("keydown", onEsc);
    return () => window.removeEventListener("keydown", onEsc);
  }, [gitHunkPeekOpen, symbolOutlineOpen, quickAskOpen, symbolPeekOpen, announce, restoreFocusSafe]);

  // Cross-File Workspace Problem Navigation (Alt+F8 / Alt+Shift+F8) & Inline Quick-Fix Peek
  const allWorkspaceProblems = useMemo(
    () => orderWorkspaceDiagnostics(sastDiagnostics, workspaceRoot, "all"),
    [sastDiagnostics, workspaceRoot]
  );
  const allWorkspaceProblemsCount = allWorkspaceProblems.length;
  const orderedWorkspaceProblems = useMemo(
    () =>
      problemSeverityFilter === "all"
        ? allWorkspaceProblems
        : allWorkspaceProblems.filter((o) => isHighOrCriticalSeverity(o.diagnostic.severity)),
    [allWorkspaceProblems, problemSeverityFilter]
  );
  const activeFileProblems = useMemo(() => {
    if (activeTab?.kind !== "editor" || !activeTab.filePath) return [];
    return orderedWorkspaceProblems.filter((o) =>
      pathsEqualCrossPlatform(o.confinedPath, activeTab.filePath!)
    );
  }, [orderedWorkspaceProblems, activeTab?.kind, activeTab?.filePath]);

  const resolvedActiveProblem = useMemo(() => {
    if (activeFileProblems.length === 0) return null;
    if (activeProblemId) {
      const exact = activeFileProblems.find((o) => o.diagnostic.id === activeProblemId);
      if (exact) return exact;
    }
    const atCursor = activeFileProblems.find((o) => o.lineNumber === primaryCursorLine);
    return atCursor ?? activeFileProblems[0];
  }, [activeFileProblems, activeProblemId, primaryCursorLine]);
  resolvedActiveProblemIdRef.current = resolvedActiveProblem?.diagnostic.id ?? null;

  const resolvedActiveProblemWorkspaceIdx = useMemo(() => {
    if (!resolvedActiveProblem) return -1;
    return orderedWorkspaceProblems.findIndex(
      (o) => o.diagnostic.id === resolvedActiveProblem.diagnostic.id
    );
  }, [orderedWorkspaceProblems, resolvedActiveProblem]);

  const resolvedActiveProblemFileIdx = useMemo(() => {
    if (!resolvedActiveProblem) return -1;
    return activeFileProblems.findIndex(
      (o) => o.diagnostic.id === resolvedActiveProblem.diagnostic.id
    );
  }, [activeFileProblems, resolvedActiveProblem]);

  useEffect(() => {
    problemNavSeqRef.current += 1;
    setProblemPeekOpen(false);
    setActiveProblemId(null);
    setConfirmIgnoreRule(false);
    problemActiveDecoRef.current?.collection.clear();
  }, [workspaceRoot]);

  useEffect(() => {
    setConfirmIgnoreRule(false);
  }, [activeProblemId, problemSeverityFilter]);

  jumpToWorkspaceProblemRef.current = (dir: "next" | "prev") => {
    const cur = useWorkbenchStore.getState();
    const ws = cur.workspaceRoot;
    if (!ws) {
      pushToast("info", "Open a workspace folder first to inspect workspace problems");
      announce("No open workspace for problem navigation");
      return;
    }
    let filterUsed: ProblemSeverityFilter = problemSeverityFilterRef.current;
    let ordered = orderWorkspaceDiagnostics(cur.sastDiagnostics, ws, filterUsed);
    if (ordered.length === 0 && filterUsed === "high+") {
      const fallbackAll = orderWorkspaceDiagnostics(cur.sastDiagnostics, ws, "all");
      if (fallbackAll.length > 0) {
        filterUsed = "all";
        ordered = fallbackAll;
        setProblemSeverityFilter("all");
      }
    }
    if (ordered.length === 0) {
      pushToast("info", "No workspace security problems detected");
      announce("No workspace security problems detected");
      return;
    }
    const primaryTab = cur.openTabs.find((t) => t.id === cur.activeTabId);
    const activePath = primaryTab?.kind === "editor" ? primaryTab.filePath ?? null : null;
    const ed = editorRef.current;
    const verifiedPos = (() => {
      if (!activePath) return { line: 1, col: 1 };
      const model = ed?.getModel?.() ?? null;
      const rawUri = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
      const cleanUri = rawUri ? rawUri.replace(/#split$/i, "") : null;
      if (model && !model.isDisposed?.() && (!cleanUri || pathsEqualCrossPlatform(cleanUri, activePath))) {
        const pos = ed?.getPosition?.();
        if (pos && Number.isFinite(pos.lineNumber) && pos.lineNumber >= 1) {
          return { line: pos.lineNumber, col: Math.max(1, pos.column || 1) };
        }
      }
      return { line: Math.max(1, primaryCursorLine), col: Math.max(1, cursorCol || 1) };
    })();

    const target = findAdjacentWorkspaceDiagnostic(
      ordered,
      activePath,
      verifiedPos.line,
      verifiedPos.col,
      dir,
      problemPeekOpenRef.current ? (activeProblemIdRef.current ?? resolvedActiveProblemIdRef.current) : null
    );
    if (!target) return;

    setGitHunkPeekOpen(false);
    setConfirmIgnoreRule(false);
    const diag = target.item.diagnostic;
    const seq = ++problemNavSeqRef.current;

    if (!target.crossFile && primaryTab?.kind === "editor" && primaryTab.filePath) {
      setFocusedEditorPane("primary");
      setActiveProblemId(diag.id);
      setProblemPeekOpen(true);
      if (activePath) {
        recordEditorNavigation(activePath, verifiedPos.line, verifiedPos.col);
      }
      const line = target.item.lineNumber;
      const col = target.item.column;
      setPrimaryCursorLine(line);
      setCursorPos(line, col);
      if (ed) {
        try {
          ed.revealLineInCenter?.(line);
          ed.setPosition?.({ lineNumber: line, column: col });
          ed.focus?.();
        } catch {
          // ignore unmounted editor
        }
      } else {
        void cur.openFileAtLine(target.item.confinedPath, line, col);
      }
      recordEditorNavigation(target.item.confinedPath, line, col);
      announce(
        `Problem ${target.workspaceIndex + 1} of ${target.workspaceTotal}: ${diag.severity.toUpperCase()} ${diag.ruleId} at ${target.item.basename} line ${line}`
      );
      return;
    }

    // Cross-file confined jump: open target file in primary pane and activate inline diagnostic peek on arrival
    setFocusedEditorPane("primary");
    void cur.openFileAtLine(target.item.confinedPath, target.item.lineNumber, target.item.column).then(() => {
      if (!workbenchMountedRef.current || problemNavSeqRef.current !== seq) return;
      const latest = useWorkbenchStore.getState();
      if (latest.workspaceRoot !== ws) return;
      const nowActive = latest.openTabs.find((t) => t.id === latest.activeTabId);
      if (
        nowActive?.kind !== "editor" ||
        !nowActive.filePath ||
        !pathsEqualCrossPlatform(nowActive.filePath, target.item.confinedPath)
      ) {
        return;
      }
      setGitHunkPeekOpen(false);
      setActiveProblemId(diag.id);
      setProblemPeekOpen(true);
      setPrimaryCursorLine(target.item.lineNumber);
      announce(
        `Problem ${target.workspaceIndex + 1} of ${target.workspaceTotal}: ${diag.severity.toUpperCase()} ${diag.ruleId} in ${target.item.basename} line ${target.item.lineNumber}`
      );
    });
  };

  const handleSuppressActiveProblemInline = () => {
    if (!resolvedActiveProblem || activeTab?.kind !== "editor" || !activeTab.filePath) return;
    if (primaryReadOnlyMount) {
      pushToast("warning", "Cannot insert inline suppression in a Read-Only mount — switch mount to Read-Write first.");
      return;
    }
    const diag = resolvedActiveProblem.diagnostic;
    const ed = editorRef.current;
    const model = ed?.getModel?.() ?? null;
    const rawUriPath = typeof model?.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
    const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
    const verifiedModel = Boolean(
      monaco &&
        ed &&
        model &&
        !model.isDisposed?.() &&
        typeof ed.executeEdits === "function" &&
        typeof model.getLineCount === "function" &&
        typeof model.getLineMaxColumn === "function" &&
        (!cleanUriPath || pathsEqualCrossPlatform(cleanUriPath, activeTab.filePath))
    );
    const bufferLines = (activeTab.content ?? "").replace(/\r\n?/g, "\n").split("\n");
    const lineCount = verifiedModel ? Math.max(1, model!.getLineCount!()) : Math.max(1, bufferLines.length);
    const targetLine = Math.min(lineCount, Math.max(1, resolvedActiveProblem.lineNumber));
    const lineText =
      verifiedModel && typeof model!.getLineContent === "function"
        ? model!.getLineContent(targetLine)
        : bufferLines[targetLine - 1] ?? "";
    const prevLineText =
      targetLine > 1
        ? verifiedModel && typeof model!.getLineContent === "function"
          ? model!.getLineContent(targetLine - 1)
          : bufferLines[targetLine - 2] ?? ""
        : null;

    if (hasExistingInlineSastSuppression(lineText, prevLineText, diag.ruleId)) {
      const msg = `${diag.ruleId} is already suppressed at line ${targetLine} — save file to re-scan`;
      pushToast("info", msg);
      announce(msg);
      return;
    }

    const editSpec = buildSastIgnoreEdit(activeTab.language, activeTab.filePath, diag.ruleId, lineText);
    if (!editSpec) {
      const msg = `Inline comment suppression is not supported for ${activeTab.title} / ${diag.ruleId} — use .abliteratedignore instead`;
      pushToast("info", msg);
      announce(msg);
      return;
    }

    if (verifiedModel && monaco && ed && model) {
      const maxCol = Math.max(1, model.getLineMaxColumn!(targetLine));
      const range =
        editSpec.placement === "above"
          ? new monaco.Range(targetLine, 1, targetLine, 1)
          : new monaco.Range(targetLine, maxCol, targetLine, maxCol);
      ed.pushUndoStop?.();
      const applied = ed.executeEdits!("abliterated.sastIgnore", [{ range, text: editSpec.text }]);
      ed.pushUndoStop?.();
      if (applied) {
        ed.focus?.();
        const msg = `Inserted inline suppression for ${diag.ruleId} at line ${targetLine} (Save to re-scan, ${isMacPlatform() ? "⌘Z" : "Ctrl+Z"} to undo)`;
        pushToast("success", msg);
        announce(msg);
        return;
      }
    }

    // Fallback buffer update when Monaco instance isn't mounted yet
    const eol = (activeTab.content ?? "").includes("\r\n") ? "\r\n" : "\n";
    const updatedLines = [...bufferLines];
    if (editSpec.placement === "above") {
      updatedLines.splice(targetLine - 1, 0, editSpec.text.replace(/\r?\n$/, ""));
    } else {
      updatedLines[targetLine - 1] = `${updatedLines[targetLine - 1] ?? ""}${editSpec.text}`;
    }
    updateTabContent(activeTab.id, updatedLines.join(eol));
    const msg = `Inserted inline suppression for ${diag.ruleId} at line ${targetLine} (Save to re-scan)`;
    pushToast("success", msg);
    announce(msg);
  };

  const handleIgnoreActiveProblemRule = async () => {
    if (ignoringRuleBusyRef.current || !resolvedActiveProblem || !workspaceRoot) return;
    const entry = buildWorkspaceIgnoreEntry(
      resolvedActiveProblem.diagnostic.ruleId,
      resolvedActiveProblem.relativePath
    );
    if (!entry) {
      const msg = "Cannot add an unsafe rule ID or file path to .abliteratedignore";
      pushToast("error", msg);
      announce(msg);
      return;
    }
    const startRoot = workspaceRoot;
    const targetPath = resolvedActiveProblem.confinedPath;
    ignoringRuleBusyRef.current = true;
    setIgnoringRuleBusy(true);
    setConfirmIgnoreRule(false);
    try {
      await ipc.appendSastIgnoreRule(startRoot, entry);
      if (!workbenchMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) {
        return;
      }
      useWorkbenchStore.getState().bumpExplorerRefresh();
      await useWorkbenchStore.getState().revalidateSastAfterIgnoreChange();
      if (!workbenchMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) {
        return;
      }
      const msg = `Added "${entry}" to .abliteratedignore and re-scanned ${resolvedActiveProblem.basename}`;
      pushToast("success", msg);
      announce(msg);
    } catch (e) {
      if (workbenchMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        const msg = `Failed updating .abliteratedignore: ${String(e)}`;
        pushToast("error", msg);
        announce(msg);
      }
    } finally {
      ignoringRuleBusyRef.current = false;
      if (workbenchMountedRef.current) {
        setIgnoringRuleBusy(false);
        restoreFocusSafe(
          () => problemIgnoreRuleBtnRef.current ?? problemPeekBtnRef.current,
          () => editorRef.current?.focus?.(),
          { onlyIfDropped: true, guardRef: workbenchMountedRef }
        );
      }
    }
  };

  useEffect(() => {
    const clearProblemDeco = () => {
      problemActiveDecoRef.current?.collection.clear();
    };
    if (
      !monaco ||
      !problemPeekOpen ||
      !resolvedActiveProblem ||
      isSplitFocused ||
      activeTab?.kind !== "editor" ||
      !activeTab.filePath
    ) {
      clearProblemDeco();
      return;
    }
    const ed = editorRef.current;
    const model = ed?.getModel?.() ?? null;
    if (!ed || !model || model.isDisposed?.() || !ed.createDecorationsCollection) {
      clearProblemDeco();
      return;
    }
    const rawUriPath = typeof model.uri?.path === "string" ? decodeMonacoModelUri(model.uri) : null;
    const cleanUriPath = rawUriPath ? rawUriPath.replace(/#split$/i, "") : null;
    if (cleanUriPath && !pathsEqualCrossPlatform(cleanUriPath, activeTab.filePath)) {
      clearProblemDeco();
      return;
    }
    const maxLine = Math.max(1, model.getLineCount?.() ?? 1);
    const line = Math.min(maxLine, Math.max(1, resolvedActiveProblem.lineNumber));
    const className =
      resolvedActiveProblem.diagnostic.severity === "critical"
        ? "monaco-problem-active-critical"
        : "monaco-problem-active";
    const decorations = [
      {
        range: new monaco.Range(line, 1, line, 1),
        options: {
          isWholeLine: true,
          className,
        },
      },
    ];
    if (problemActiveDecoRef.current?.editor === ed) {
      problemActiveDecoRef.current.collection.set(decorations);
    } else {
      problemActiveDecoRef.current?.collection.clear();
      problemActiveDecoRef.current = {
        editor: ed,
        collection: ed.createDecorationsCollection(decorations),
      };
    }
  }, [
    monaco,
    problemPeekOpen,
    resolvedActiveProblem,
    isSplitFocused,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    editorMountNonce,
  ]);

  // Allow standard IDE `Alt+F8` -> `Escape` dismissal while focus is in Monaco or problem peek bar (layered over ignore confirmation)
  useEffect(() => {
    if (!problemPeekOpen) return;
    const onEsc = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      const st = useWorkbenchStore.getState();
      if (
        st.commandPaletteOpen ||
        st.newFilePromptOpen ||
        st.pendingCloseConfirm ||
        symbolOutlineOpen ||
        quickAskOpen ||
        symbolPeekOpen ||
        document.querySelector('[data-dropdown-portal="true"]')
      ) {
        return;
      }
      const tabpanel = document.getElementById("workbench-active-tabpanel");
      const activeEl = document.activeElement as HTMLElement | null;
      if (!tabpanel || !activeEl || !tabpanel.contains(activeEl)) return;
      if (confirmIgnoreRule) {
        e.preventDefault();
        e.stopPropagation();
        setConfirmIgnoreRule(false);
        announce("Cancelled .abliteratedignore suppression");
        restoreFocusSafe(
          () => problemIgnoreRuleBtnRef.current,
          () => problemPeekBtnRef.current,
          { guardRef: workbenchMountedRef }
        );
        return;
      }
      const peekEl = document.getElementById("editor-diagnostic-peek");
      const wasInPeek = Boolean(peekEl && peekEl.contains(activeEl));
      e.preventDefault();
      e.stopPropagation();
      setProblemPeekOpen(false);
      setConfirmIgnoreRule(false);
      announce("Closed inline diagnostic quick-fix peek");
      if (wasInPeek) {
        restoreFocusSafe(
          () => problemPeekBtnRef.current,
          () => editorRef.current?.focus?.(),
          { guardRef: workbenchMountedRef }
        );
      } else {
        restoreFocusSafe(
          () => {
            if (editorRef.current?.focus) {
              editorRef.current.focus();
              return true;
            }
            return problemPeekBtnRef.current;
          },
          () => problemPeekBtnRef.current,
          { onlyIfDropped: true, guardRef: workbenchMountedRef }
        );
      }
    };
    window.addEventListener("keydown", onEsc);
    return () => window.removeEventListener("keydown", onEsc);
  }, [
    problemPeekOpen,
    confirmIgnoreRule,
    symbolOutlineOpen,
    quickAskOpen,
    symbolPeekOpen,
    announce,
    restoreFocusSafe,
  ]);

  const loadFileGitHistory = async (targetTabId: string, filePath: string) => {
    const startRoot = workspaceRoot;
    if (!startRoot) return;
    const resolved = resolvePathWithinWorkspace(startRoot, useWorkbenchStore.getState().canonicalWorkspaceRoot, filePath);
    if (!resolved) {
      setFileHistoryError("File is outside the active workspace root.");
      setFileHistoryEntries([]);
      return;
    }
    const rel = relativeToRoot(startRoot, resolved).replace(/\\/g, "/");
    const seq = ++fileHistorySeqRef.current;
    setFileHistoryLoading(true);
    setFileHistoryError(null);
    try {
      const entries = await ipc.listGitFileLog(startRoot, rel, 25);
      const cur = useWorkbenchStore.getState();
      if (
        !workbenchMountedRef.current ||
        fileHistorySeqRef.current !== seq ||
        cur.workspaceRoot !== startRoot ||
        cur.activeTabId !== targetTabId
      ) {
        return;
      }
      setFileHistoryEntries(entries);
    } catch (e) {
      const cur = useWorkbenchStore.getState();
      if (
        !workbenchMountedRef.current ||
        fileHistorySeqRef.current !== seq ||
        cur.workspaceRoot !== startRoot ||
        cur.activeTabId !== targetTabId
      ) {
        return;
      }
      setFileHistoryEntries([]);
      setFileHistoryError(e instanceof Error ? e.message : String(e));
    } finally {
      if (workbenchMountedRef.current && fileHistorySeqRef.current === seq) {
        setFileHistoryLoading(false);
        restoreFocusSafe(
          () => fileHistoryRefreshBtnRef.current,
          () => editorViewBtnRef.current,
          { onlyIfDropped: true, guardRef: workbenchMountedRef }
        );
      }
    }
  };

  const handleCompareTabWithCommit = async (
    entry: GitFileCommitEntry,
    source: "history" | "blame" = "history"
  ) => {
    const startRoot = workspaceRoot;
    const tab = activeTab;
    if (!startRoot || !tab || tab.kind !== "editor" || !tab.filePath || loadingRevHash) return;
    const seq = ++revLoadSeqRef.current;
    setLoadingRevHash(entry.hash);
    let openedDiff = false;
    try {
      const revContent = await ipc.getGitFileAtCommit(startRoot, entry.hash, entry.filePathAtCommit);
      const cur = useWorkbenchStore.getState();
      const latestTab = cur.openTabs.find((t) => t.id === tab.id && t.kind === "editor");
      if (
        !workbenchMountedRef.current ||
        revLoadSeqRef.current !== seq ||
        cur.workspaceRoot !== startRoot ||
        cur.activeTabId !== tab.id ||
        !latestTab
      ) {
        return;
      }
      const liveContent = latestTab.content ?? "";
      if (revContent === liveContent) {
        pushToast("info", `${latestTab.title} matches commit ${entry.shortHash} (no differences)`);
        announce(`${latestTab.title} matches commit ${entry.shortHash}`);
        return;
      }
      openedDiff = true;
      openDiffTab(`${entry.shortHash} ↔ ${latestTab.title}`, latestTab.filePath ?? tab.filePath, revContent, liveContent);
      announce(`Opened revision diff ${entry.shortHash} for ${latestTab.title}`);
    } catch (e) {
      const cur = useWorkbenchStore.getState();
      if (
        workbenchMountedRef.current &&
        revLoadSeqRef.current === seq &&
        cur.workspaceRoot === startRoot &&
        cur.activeTabId === tab.id
      ) {
        pushToast("error", `Could not load ${entry.shortHash}: ${e instanceof Error ? e.message : String(e)}`);
      }
    } finally {
      if (workbenchMountedRef.current && revLoadSeqRef.current === seq) {
        setLoadingRevHash(null);
        if (!openedDiff) {
          restoreFocusSafe(
            () => (source === "blame" ? gitBlameCompareBtnRef.current : historyCommitBtnRefs.current[entry.hash]),
            () =>
              source === "blame"
                ? (gitBlameRefreshBtnRef.current ?? editorViewBtnRef.current)
                : (fileHistoryRefreshBtnRef.current ?? editorViewBtnRef.current),
            { onlyIfDropped: true, guardRef: workbenchMountedRef }
          );
        }
      }
    }
  };

  const handleCompareTabWithGitHead = async (tabId: string) => {
    const startRoot = workspaceRoot;
    const tab = openTabs.find((t) => t.id === tabId);
    if (!startRoot || !tab || tab.kind !== "editor" || !tab.filePath) return;
    const resolved = resolvePathWithinWorkspace(startRoot, useWorkbenchStore.getState().canonicalWorkspaceRoot, tab.filePath);
    if (!resolved) {
      pushToast("error", "File is outside the active workspace root.");
      return;
    }
    const rel = relativeToRoot(startRoot, resolved).replace(/\\/g, "/");
    try {
      const headContent = await ipc.getGitHeadFile(startRoot, rel);
      if (!workbenchMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
      const latestTab = useWorkbenchStore.getState().openTabs.find((t) => t.id === tab.id);
      const liveContent = latestTab?.content ?? tab.content ?? "";
      if (headContent === liveContent) {
        pushToast("info", `${tab.title} matches Git HEAD (no differences)`);
        announce(`${tab.title} matches Git HEAD`);
        return;
      }
      openDiffTab(`HEAD ↔ ${tab.title}`, tab.filePath, headContent, liveContent);
      announce(`Opened Git HEAD diff for ${tab.title}`);
    } catch (e) {
      if (workbenchMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        pushToast("info", `No Git HEAD revision available for ${tab.title}: ${String(e)}`);
      }
    }
  };

  const buildTabContextItems = (tabId: string): ContextMenuItem[] => {
    const tabIdx = openTabs.findIndex((t) => t.id === tabId);
    const tab = tabIdx >= 0 ? openTabs[tabIdx] : undefined;
    if (!tab) return [];
    const activeEditorForCompare =
      activeTab?.kind === "editor" && splitTabId && focusedEditorPane === "split"
        ? openTabs.find((t) => t.id === splitTabId && t.kind === "editor") ?? activeTab
        : activeTab?.kind === "editor"
          ? activeTab
          : null;
    const isSplitCompareTarget = Boolean(
      activeTab?.kind === "editor" &&
        splitTabId &&
        focusedEditorPane === "split" &&
        activeEditorForCompare?.id === splitTabId &&
        splitTabId !== activeTab.id
    );
    const compactCompareTitle = (raw: string, maxLen = 24): string => {
      if (raw.length <= maxLen) return raw;
      const dot = raw.lastIndexOf(".");
      if (dot > 0 && raw.length - dot <= 8) {
        const tail = raw.slice(dot);
        const headMax = Math.max(4, maxLen - tail.length - 1);
        return `${raw.slice(0, headMax)}…${tail}`;
      }
      return `${raw.slice(0, Math.max(4, maxLen - 1))}…`;
    };
    const otherEditorCount = openTabs.filter((t) => t.kind === "editor" && t.id !== tab.id).length;
    const resolvedInsideRoot =
      tab.kind === "editor" && tab.filePath && workspaceRoot
        ? resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, tab.filePath)
        : null;
    const relWorkspacePath =
      resolvedInsideRoot && workspaceRoot
        ? relativeToRoot(workspaceRoot, resolvedInsideRoot).replace(/\\/g, "/")
        : null;
    return [
      {
        id: "toggle-pin",
        label: tab.pinned ? "Unpin Tab" : "Pin Tab",
        icon: tab.pinned ? <PinOff size={12} /> : <Pin size={12} />,
        shortcut: togglePinKey,
        onSelect: () => togglePinTab(tab.id),
      },
      { id: "div-pin", divider: true },
      ...(tab.kind === "editor" && tab.filePath
        ? [
            {
              id: "split",
              label: splitTabId === tab.id ? "Close Split" : "Split Editor Right",
              icon: <Columns2 size={12} />,
              shortcut: splitKey,
              onSelect: () => {
                const stNow = useWorkbenchStore.getState();
                if (stNow.shellMode === "harness") stNow.setShellMode("ide");
                setSplitTab(splitTabId === tab.id ? null : tab.id);
              },
            },
            ...(tab.dirty
              ? [
                  {
                    id: "diff-saved",
                    label: "Compare with Saved",
                    icon: <FileDiff size={12} />,
                    onSelect: () =>
                      openDiffTab(
                        `Saved ↔ ${tab.title}`,
                        tab.filePath!,
                        tab.savedContent ?? "",
                        tab.content ?? ""
                      ),
                  },
                ]
              : []),
            {
              id: "diff-clipboard",
              label: "Compare with Clipboard",
              icon: <FileDiff size={12} />,
              onSelect: () => {
                void compareTabWithClipboard(tab.id);
              },
            },
            ...(activeEditorForCompare && activeEditorForCompare.id !== tab.id
              ? [
                  {
                    id: "diff-with-active",
                    label: `Compare with ${isSplitCompareTarget ? "Split" : "Active"} (${compactCompareTitle(activeEditorForCompare.title)})`,
                    icon: <GitCompare size={12} />,
                    onSelect: () => {
                      compareEditorTabs(tab.id, activeEditorForCompare.id);
                    },
                  },
                ]
              : (!activeEditorForCompare || activeEditorForCompare.id === tab.id) && otherEditorCount > 0
                ? [
                    {
                      id: "diff-pick-tab",
                      label: "Compare with Open Tab…",
                      icon: <GitCompare size={12} />,
                      onSelect: () => {
                        if (!activeEditorForCompare) {
                          setActiveTab(tab.id);
                        }
                        setCommandPaletteOpen(true, "diff:");
                      },
                    },
                  ]
                : []),
            ...(resolvedInsideRoot && gitSummary.isRepo
              ? [
                  {
                    id: "diff-git-head",
                    label: "Compare with Git HEAD",
                    icon: <GitCompare size={12} />,
                    onSelect: () => {
                      void handleCompareTabWithGitHead(tab.id);
                    },
                  },
                  {
                    id: "file-git-history",
                    label: "View File Git History",
                    icon: <History size={12} />,
                    onSelect: () => {
                      if (tab.id === activeTab?.id) {
                        setFileHistoryOpen(true);
                        void loadFileGitHistory(tab.id, tab.filePath!);
                      } else {
                        pendingFileHistoryTabRef.current = {
                          tabId: tab.id,
                          filePath: tab.filePath!,
                          root: workspaceRoot,
                        };
                        setActiveTab(tab.id);
                      }
                    },
                  },
                ]
              : []),
            {
              id: "agent",
              label: "Attach @file to Agent",
              icon: <Paperclip size={12} />,
              onSelect: () =>
                attachContextChip({
                  id: `file:${tab.filePath}`,
                  kind: "file",
                  label: `@${tab.title}`,
                  detail: tab.filePath ?? tab.title,
                }),
            },
            {
              id: "copy-path",
              label: "Copy File Path",
              icon: <Copy size={12} />,
              onSelect: () => {
                void copyTextToClipboard(tab.filePath!).then((ok) => {
                  if (workbenchMountedRef.current) {
                    const msg = ok ? "Copied file path" : "Clipboard write failed";
                    pushToast(ok ? "info" : "error", msg);
                    announce(msg, "verbose");
                  }
                });
              },
            },
            ...(relWorkspacePath
              ? [
                  {
                    id: "copy-rel-path",
                    label: "Copy Relative Path",
                    icon: <Copy size={12} />,
                    onSelect: () => {
                      void copyTextToClipboard(relWorkspacePath).then((ok) => {
                        if (workbenchMountedRef.current) {
                          const msg = ok ? `Copied relative path: ${relWorkspacePath}` : "Clipboard write failed";
                          pushToast(ok ? "info" : "error", msg);
                          announce(msg, "verbose");
                        }
                      });
                    },
                  },
                ]
              : []),
            {
              id: "reveal",
              label: revealInFileManagerLabel(),
              icon: <ExternalLink size={12} />,
              onSelect: () => {
                ipc.revealInFileManager(tab.filePath!).catch((e) => pushToast("error", String(e)));
              },
            },
            { id: "div-1", divider: true },
          ]
        : []),
      {
        id: "close",
        label: "Close Tab",
        shortcut: closeTabKey,
        icon: <X size={12} />,
        onSelect: () => requestCloseTab(tab.id),
      },
      {
        id: "close-others",
        label: "Close Other Tabs",
        disabled: getCloseOthersCandidates(openTabs, tab.id).length === 0,
        onSelect: () => requestCloseOtherTabs(tab.id),
      },
      {
        id: "close-right",
        label: "Close Tabs to the Right",
        disabled: getCloseToRightCandidates(openTabs, tab.id).length === 0,
        onSelect: () => requestCloseTabsToRight(tab.id),
      },
      {
        id: "close-saved",
        label: "Close Saved Tabs",
        disabled: getCloseSavedCandidates(openTabs).length === 0,
        onSelect: () => closeSavedTabs(),
      },
      {
        id: "close-all",
        label: "Close All Tabs",
        disabled: openTabs.every((t) => t.pinned),
        onSelect: () => closeAllTabs(),
      },
      { id: "div-move", divider: true },
      {
        id: "move-left",
        label: "Move Tab Left",
        shortcut: isMacPlatform() ? "⌥←" : "Alt+←",
        icon: <ChevronLeft size={12} />,
        disabled: tabIdx <= 0 || !canReorderTabs(openTabs, tab.id, openTabs[tabIdx - 1].id),
        onSelect: () => {
          if (tabIdx > 0 && canReorderTabs(openTabs, tab.id, openTabs[tabIdx - 1].id)) {
            reorderOpenTabs(tab.id, openTabs[tabIdx - 1].id);
            announce(`Moved tab ${tab.title} left`);
          }
        },
      },
      {
        id: "move-right",
        label: "Move Tab Right",
        shortcut: isMacPlatform() ? "⌥→" : "Alt+→",
        icon: <ChevronRight size={12} />,
        disabled:
          tabIdx < 0 ||
          tabIdx >= openTabs.length - 1 ||
          !canReorderTabs(openTabs, tab.id, openTabs[tabIdx + 1].id),
        onSelect: () => {
          if (
            tabIdx >= 0 &&
            tabIdx < openTabs.length - 1 &&
            canReorderTabs(openTabs, tab.id, openTabs[tabIdx + 1].id)
          ) {
            reorderOpenTabs(tab.id, openTabs[tabIdx + 1].id);
            announce(`Moved tab ${tab.title} right`);
          }
        },
      },
      { id: "div-reopen", divider: true },
      {
        id: "reopen-closed",
        label: "Reopen Closed Tab",
        shortcut: reopenKey,
        icon: <RotateCcw size={12} />,
        disabled: closedTabsHistory.length === 0,
        onSelect: () => {
          void reopenLastClosedTab();
        },
      },
    ];
  };

  const jumpToSastDiagnostic = (idx: number) => {
    if (activeFileSast.length === 0) return;
    const normalized = ((idx % activeFileSast.length) + activeFileSast.length) % activeFileSast.length;
    setSastCursorIdx(normalized);
    const diag = activeFileSast[normalized];
    if (activeTab?.kind === "editor" && activeTab.filePath) {
      const st = useWorkbenchStore.getState();
      recordEditorNavigation(activeTab.filePath, st.cursorLine || 1, st.cursorCol || 1);
      recordEditorNavigation(activeTab.filePath, diag.lineNumber, diag.column || 1);
    }
    try {
      editorRef.current?.revealLineInCenter?.(diag.lineNumber);
      editorRef.current?.setPosition?.({ lineNumber: diag.lineNumber, column: diag.column || 1 });
      editorRef.current?.focus?.();
    } catch {
      // ignore if Monaco not mounted
    }
  };

  const jumpToPolicyIssue = (idx: number) => {
    if (!activePolicyLint || activePolicyLint.issues.length === 0) return;
    const total = activePolicyLint.issues.length;
    const normalized = ((idx % total) + total) % total;
    setPolicyCursorIdx(normalized);
    const issue = activePolicyLint.issues[normalized];
    let safeLine = Math.max(1, issue.line);
    try {
      const lineCount = editorRef.current?.getModel?.()?.getLineCount?.();
      if (typeof lineCount === "number" && Number.isFinite(lineCount) && lineCount >= 1) {
        safeLine = Math.min(lineCount, safeLine);
      }
      if (activeTab?.kind === "editor" && activeTab.filePath) {
        const st = useWorkbenchStore.getState();
        recordEditorNavigation(activeTab.filePath, st.cursorLine || 1, st.cursorCol || 1);
        recordEditorNavigation(activeTab.filePath, safeLine, 1);
      }
      editorRef.current?.revealLineInCenter?.(safeLine);
      editorRef.current?.setPosition?.({ lineNumber: safeLine, column: 1 });
      editorRef.current?.focus?.();
    } catch {
      // ignore if Monaco not mounted
    }
    announce(`Policy issue ${normalized + 1} of ${total} on line ${safeLine}: ${issue.code}`);
  };

  const handlePromoteSastToFinding = () => {
    if (!activeSastItem) return;
    useWorkbenchStore.getState().promoteSastToFinding(activeSastItem);
  };

  const handleAskAgentPatchSast = () => {
    if (!activeSastItem || !activeTab) return;
    attachContextChip({
      id: `sast:${activeSastItem.id}`,
      kind: "finding",
      label: `@SAST:${activeSastItem.ruleId} L${activeSastItem.lineNumber}`,
      detail: `${activeSastItem.relativePath}:${activeSastItem.lineNumber} — ${activeSastItem.title}`,
      payload: `Rule: ${activeSastItem.ruleId}\nTitle: ${activeSastItem.title}\nLine ${activeSastItem.lineNumber}: ${activeSastItem.snippet}\nRemediation: ${activeSastItem.remediation}`,
    });
    focusAgentStage();
    sendUserMessage(
      `Audit and propose a minimal, safe patch for SAST ${activeSastItem.ruleId} (${activeSastItem.title}) in ${activeSastItem.relativePath}:${activeSastItem.lineNumber}.`
    );
  };

  const handleSubmitQuickAsk = () => {
    const targetTab = focusedEditorTab;
    const targetEd = getFocusedEditor();
    if (!quickAskText.trim() || !targetTab) return;
    let selectionSnippet = "";
    let lineInfo = "";
    try {
      const sel = targetEd?.getSelection();
      const model = targetEd?.getModel();
      if (sel && model) {
        selectionSnippet = model.getValueInRange(sel) ?? "";
        lineInfo = ` (L${sel.startLineNumber}-L${sel.endLineNumber})`;
      }
    } catch {
      // ignore
    }
    attachContextChip({
      id: `inline:${targetTab.id}:${Date.now()}`,
      kind: "file",
      label: `@${targetTab.title}${lineInfo}`,
      detail: targetTab.filePath ?? targetTab.title,
      payload: selectionSnippet || targetTab.content?.slice(0, 2000),
    });
    focusAgentStage();
    sendUserMessage(quickAskText.trim());
    setQuickAskText("");
    setQuickAskOpen(false);
    restoreFocusSafe(
      () => {
        const ed = getFocusedEditor();
        if (ed?.focus) {
          ed.focus();
          return true;
        }
        return quickAskBtnRef.current;
      },
      () => quickAskBtnRef.current,
      { guardRef: workbenchMountedRef }
    );
  };

  // Dispose Monaco cursor/selection listeners cleanly on unmount
  useEffect(() => {
    workbenchMountedRef.current = true;
    return () => {
      workbenchMountedRef.current = false;
      gitGutterSeqRef.current += 1;
      gitBlameSeqRef.current += 1;
      gitHunkSeqRef.current += 1;
      pendingHunkJumpDirRef.current = null;
      fileHistorySeqRef.current += 1;
      revLoadSeqRef.current += 1;
      symbolPeekSeqRef.current += 1;
      if (diffPatchCopiedTimerRef.current !== null) {
        window.clearTimeout(diffPatchCopiedTimerRef.current);
        diffPatchCopiedTimerRef.current = null;
      }
      gitGutterDecorationsRef.current?.collection.clear();
      gitGutterDecorationsRef.current = null;
      gitBlameDecorationsRef.current?.collection.clear();
      gitBlameDecorationsRef.current = null;
      gitHunkActiveDecoRef.current?.collection.clear();
      gitHunkActiveDecoRef.current = null;
      splitEditorRef.current = null;
      primaryEditorDisposablesRef.current.forEach((d) => d.dispose());
      primaryEditorDisposablesRef.current = [];
      splitEditorDisposablesRef.current.forEach((d) => d.dispose());
      splitEditorDisposablesRef.current = [];
    };
  }, []);

  // Clear tracked selection snippet whenever switching tabs or leaving editor mode
  useEffect(() => {
    setActiveEditorSelection(null);
    if (activeTab?.kind !== "editor") {
      symbolPeekSeqRef.current += 1;
      setSymbolPeekOpen(false);
      setSymbolPeekLoading(false);
    }
  }, [activeTabId, splitTabId, activeTab?.kind, setActiveEditorSelection]);

  const closeSymbolPeek = (restoreFocus: boolean) => {
    symbolPeekSeqRef.current += 1;
    setSymbolPeekOpen(false);
    setSymbolPeekLoading(false);
    if (!restoreFocus) return;
    if (symbolPeekOpenerRef.current === "toolbar") {
      restoreFocusSafe(
        () => symbolPeekBtnRef.current,
        () => getFocusedEditor()?.focus?.(),
        { guardRef: workbenchMountedRef }
      );
    } else {
      restoreFocusSafe(
        () => {
          const ed = getFocusedEditor();
          if (ed?.focus) {
            ed.focus();
            return true;
          }
          return symbolPeekBtnRef.current;
        },
        () => symbolPeekBtnRef.current,
        { guardRef: workbenchMountedRef }
      );
    }
  };

  const handleJumpSymbolPeekItem = (item: SymbolPeekItem) => {
    closeSymbolPeek(false);
    void useWorkbenchStore.getState().openFileAtLine(item.filePath, item.lineNumber, item.column);
    announce(
      `Jumped to ${item.role} of ${symbolPeekName} in ${pathBasename(item.relativePath)} line ${item.lineNumber}`
    );
  };

  const handleAttachSymbolPeekToAgent = () => {
    if (!symbolPeekName) return;
    attachContextChip({
      id: `refs:${symbolPeekName}`,
      kind: "file",
      label: `@REFS ${symbolPeekName} (${symbolPeekItems.length})`,
      detail: `${symbolPeekCounts.defs} def · ${symbolPeekCounts.calls} call · ${symbolPeekCounts.refs} ref`,
      payload: formatSymbolPeekAgentContext(symbolPeekName, symbolPeekItems),
    });
    focusAgentStage();
    pushToast(
      "success",
      `Attached @REFS ${symbolPeekName} (${symbolPeekItems.length} hit${symbolPeekItems.length === 1 ? "" : "s"}) to Agent context`
    );
    announce(`Attached ${symbolPeekItems.length} references for ${symbolPeekName} to agent context`);
  };

  runSymbolLookupRef.current = (
    mode: "definition" | "peek",
    opener: "editor" | "toolbar",
    explicitPane?: "primary" | "split"
  ) => {
    const st = useWorkbenchStore.getState();
    const useSplit =
      explicitPane === "split"
        ? Boolean(st.splitTabId)
        : explicitPane === "primary"
          ? false
          : Boolean(st.splitTabId && st.focusedEditorPane === "split");
    const targetTab = useSplit
      ? st.openTabs.find((t) => t.id === st.splitTabId && t.kind === "editor") ?? null
      : st.openTabs.find((t) => t.id === st.activeTabId && t.kind === "editor") ?? null;
    if (!targetTab || targetTab.kind !== "editor") {
      pushToast("info", "Open a code file first to inspect symbol definitions and references");
      announce("No active editor tab for symbol lookup");
      return;
    }

    const ed = useSplit ? splitEditorRef.current : editorRef.current;
    const model = ed?.getModel?.() ?? null;
    let symbol: string | null = null;

    const sel = ed?.getSelection?.();
    if (
      sel &&
      model &&
      !model.isDisposed?.() &&
      sel.startLineNumber === sel.endLineNumber &&
      (sel.startColumn ?? 0) !== (sel.endColumn ?? 0)
    ) {
      const selected = model.getValueInRange(sel).trim();
      if (isValidSymbolIdentifier(selected)) {
        symbol = selected;
      }
    }

    const pos = ed?.getPosition?.() ?? { lineNumber: st.cursorLine, column: st.cursorCol };
    if (!symbol) {
      symbol = extractIdentifierAtPosition(targetTab.content ?? "", pos.lineNumber, pos.column);
    }

    if (!symbol) {
      pushToast(
        "info",
        mode === "definition"
          ? "Place cursor on a symbol identifier to jump to its definition"
          : "Place cursor on a symbol identifier to peek its definitions and references"
      );
      announce("No identifier found at editor cursor");
      return;
    }

    const startRoot = st.workspaceRoot;
    const seq = ++symbolPeekSeqRef.current;
    symbolPeekOpenerRef.current = opener;
    setQuickAskOpen(false);
    setNewFilePromptOpen(false);
    setSymbolPeekName(symbol);
    setSymbolPeekError(null);
    setSymbolPeekTab("all");
    setSymbolPeekQuery("");
    setSymbolPeekSelectedIdx(0);
    setSymbolPeekLoading(true);
    if (mode === "peek") {
      setSymbolPeekItems([]);
      setSymbolPeekOpen(true);
      restoreFocusSafe(() => symbolPeekInputRef.current, () => symbolPeekBtnRef.current, {
        guardRef: workbenchMountedRef,
      });
    }

    const runLocalFallback = (): { defs: WorkspaceSymbol[]; refs: SymbolReference[] } => {
      const defs: WorkspaceSymbol[] = [];
      const refs: SymbolReference[] = [];
      const esc = symbol.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const re = new RegExp(`(?<![A-Za-z0-9_$])${esc}(?![A-Za-z0-9_$])`, "g");
      for (const tab of useWorkbenchStore.getState().openTabs) {
        if (tab.kind !== "editor" || !tab.filePath || tab.content === undefined) continue;
        const rel = startRoot ? relativeToRoot(startRoot, tab.filePath) : tab.title;
        for (const sym of extractDocumentSymbols(tab.content, tab.language)) {
          if (sym.name.toLowerCase() === symbol.toLowerCase()) {
            defs.push({
              name: sym.name,
              kind: sym.kind,
              filePath: tab.filePath,
              relativePath: rel,
              lineNumber: sym.lineNumber,
              column: sym.column,
            });
          }
        }
        const lines = tab.content.split(/\r?\n/);
        for (let i = 0; i < lines.length && refs.length < 120; i += 1) {
          re.lastIndex = 0;
          const m = re.exec(lines[i]);
          if (m) {
            const after = lines[i].slice(m.index + symbol.length).trimStart();
            refs.push({
              filePath: tab.filePath,
              relativePath: rel,
              lineNumber: i + 1,
              column: m.index + 1,
              lineText: lines[i].trim(),
              isCallSite: after.startsWith("("),
            });
          }
        }
      }
      return { defs, refs };
    };

    void (async () => {
      try {
        let defs: WorkspaceSymbol[] = [];
        let refs: SymbolReference[] = [];
        if (isTauriRuntime() && startRoot) {
          const [defRes, refRes] = await Promise.all([
            ipc.searchWorkspaceSymbols(startRoot, symbol, 60).catch(() => [] as WorkspaceSymbol[]),
            ipc.findSymbolReferences(startRoot, symbol, 120),
          ]);
          defs = defRes;
          refs = refRes;
        } else {
          const local = runLocalFallback();
          defs = local.defs;
          refs = local.refs;
        }

        const curAfter = useWorkbenchStore.getState();
        const originStillActive = useSplit
          ? curAfter.splitTabId === targetTab.id
          : curAfter.activeTabId === targetTab.id;
        if (
          !workbenchMountedRef.current ||
          symbolPeekSeqRef.current !== seq ||
          curAfter.workspaceRoot !== startRoot ||
          !originStillActive
        ) {
          return;
        }

        const merged = buildSymbolPeekItems(symbol, defs, refs, targetTab.filePath, pos.lineNumber);
        setSymbolPeekLoading(false);
        setSymbolPeekItems(merged);

        if (mode === "definition") {
          const exactDefs = merged.filter((item) => item.role === "definition");
          const nonCurrentDefs = exactDefs.filter((item) => !item.isCurrentLocation);
          if (exactDefs.length === 1 && nonCurrentDefs.length === 1) {
            const target = nonCurrentDefs[0];
            setSymbolPeekOpen(false);
            void useWorkbenchStore
              .getState()
              .openFileAtLine(target.filePath, target.lineNumber, target.column);
            pushToast(
              "info",
              `Definition of ${symbol} → ${pathBasename(target.relativePath)}:${target.lineNumber}`
            );
            announce(
              `Jumped to definition of ${symbol} in ${pathBasename(target.relativePath)} line ${target.lineNumber}`
            );
            return;
          }
          if (merged.length === 0) {
            pushToast("info", `No definitions or references found for "${symbol}"`);
            announce(`No definitions or references found for ${symbol}`);
            return;
          }
          setSymbolPeekOpen(true);
          restoreFocusSafe(() => symbolPeekInputRef.current, () => symbolPeekBtnRef.current, {
            guardRef: workbenchMountedRef,
          });
          announce(
            `Showing ${merged.length} definition and reference hit${merged.length === 1 ? "" : "s"} for ${symbol}`
          );
          return;
        }

        announce(
          merged.length > 0
            ? `Found ${merged.length} definition and reference hit${merged.length === 1 ? "" : "s"} for ${symbol}`
            : `No references found for ${symbol}`
        );
      } catch (err) {
        const curErr = useWorkbenchStore.getState();
        const originStillActive = useSplit
          ? curErr.splitTabId === targetTab.id
          : curErr.activeTabId === targetTab.id;
        if (
          !workbenchMountedRef.current ||
          symbolPeekSeqRef.current !== seq ||
          curErr.workspaceRoot !== startRoot ||
          !originStillActive
        ) {
          return;
        }
        const msg = err instanceof Error ? err.message : String(err);
        setSymbolPeekLoading(false);
        setSymbolPeekItems([]);
        setSymbolPeekError(msg);
        if (mode === "definition") {
          setSymbolPeekOpen(true);
          restoreFocusSafe(() => symbolPeekInputRef.current, () => symbolPeekBtnRef.current, {
            guardRef: workbenchMountedRef,
          });
        }
        announce(`Symbol lookup failed for ${symbol}`);
      }
    })();
  };

  const resolvedThemeId = (THEMES[settings.themeId] ?? THEMES["carbon-obsidian"]).id;

  useEffect(() => {
    if (!monaco) return;
    const palette = mergeCustomOverridesIntoPalette(
      THEMES[resolvedThemeId],
      settings.customThemeOverrides
    );
    monaco.editor.defineTheme(
      `abliterated-${palette.id}`,
      buildMonacoTheme(palette, {
        accentIntensity: settings.accentIntensity,
        highContrastBorders: settings.highContrastBorders,
      })
    );
    monaco.editor.setTheme(`abliterated-${palette.id}`);
  }, [
    monaco,
    resolvedThemeId,
    settings.accentIntensity,
    settings.highContrastBorders,
    settings.customThemeOverrides,
  ]);

  // Paint live SAST diagnostic markers ONLY onto matching Monaco file models (both primary and split panes)
  useEffect(() => {
    if (!monaco) return;
    const targetPaths: string[] = [];
    if (activeTab?.kind === "editor" && activeTab.filePath) {
      targetPaths.push(activeTab.filePath);
    }
    if (
      splitTab?.kind === "editor" &&
      splitTab.filePath &&
      !targetPaths.some((p) => pathsEqualCrossPlatform(p, splitTab.filePath!))
    ) {
      targetPaths.push(splitTab.filePath);
    }
    if (targetPaths.length === 0) return;
    const models = monaco.editor.getModels();
    for (const model of models) {
      const modelPath = decodeMonacoModelUri(model.uri);
      const matchedPath = targetPaths.find((tp) => pathsEqualCrossPlatform(modelPath, tp));
      if (!matchedPath) continue;
      const fileDiags = sastDiagnostics.filter((d) => pathsEqualCrossPlatform(d.filePath, matchedPath));
      const markers = fileDiags.map((d) => ({
        startLineNumber: d.lineNumber,
        startColumn: d.column,
        endLineNumber: d.lineNumber,
        endColumn: d.column + 24,
        message: `[${d.ruleId}] ${d.title} — ${d.remediation}`,
        severity:
          d.severity === "critical" || d.severity === "high"
            ? monaco.MarkerSeverity.Error
            : monaco.MarkerSeverity.Warning,
      }));
      monaco.editor.setModelMarkers(model, "abliterated-sast", markers);
    }
  }, [
    monaco,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    splitTab?.id,
    splitTab?.kind,
    splitTab?.filePath,
    sastDiagnostics,
    editorMountNonce,
    splitMountNonce,
  ]);

  // Paint live Policy Linter markers (.abliteratedignore / .abliteratedrules) onto matching Monaco models
  useEffect(() => {
    if (!monaco) return;
    const editorTabs: Array<{ filePath: string; content: string; isActive: boolean }> = [];
    if (activeTab?.kind === "editor" && activeTab.filePath && WORKSPACE_POLICY_FILE_RE.test(activeTab.filePath)) {
      editorTabs.push({ filePath: activeTab.filePath, content: activeTab.content ?? "", isActive: true });
    }
    if (
      splitTab?.kind === "editor" &&
      splitTab.filePath &&
      WORKSPACE_POLICY_FILE_RE.test(splitTab.filePath) &&
      !editorTabs.some((t) => pathsEqualCrossPlatform(t.filePath, splitTab.filePath!))
    ) {
      editorTabs.push({ filePath: splitTab.filePath, content: splitTab.content ?? "", isActive: false });
    }
    if (editorTabs.length === 0) return;

    const timer = window.setTimeout(() => {
      const models = monaco.editor.getModels();
      for (const model of models) {
        if ((model as unknown as { isDisposed?: () => boolean }).isDisposed?.()) continue;
        const modelPath = decodeMonacoModelUri(model.uri);
        const tabMatch = editorTabs.find((t) => pathsEqualCrossPlatform(modelPath, t.filePath));
        if (!tabMatch) {
          if (monaco.editor.getModelMarkers({ resource: model.uri, owner: "abliterated-policy" }).length > 0) {
            monaco.editor.setModelMarkers(model, "abliterated-policy", []);
          }
          continue;
        }
        const report = tabMatch.isActive
          ? activePolicyLint
          : lintWorkspacePolicyBuffer(tabMatch.filePath, tabMatch.content, workspaceRoot);
        if (!report || report.issues.length === 0) {
          if (monaco.editor.getModelMarkers({ resource: model.uri, owner: "abliterated-policy" }).length > 0) {
            monaco.editor.setModelMarkers(model, "abliterated-policy", []);
          }
          continue;
        }
        const lineCount = Math.max(1, model.getLineCount());
        const markers = report.issues.map((iss) => {
          const safeLine = Math.max(1, Math.min(lineCount, iss.line));
          return {
            startLineNumber: safeLine,
            startColumn: 1,
            endLineNumber: safeLine,
            endColumn: Math.max(2, model.getLineMaxColumn(safeLine)),
            message: `[${iss.code}] ${iss.message}`,
            severity:
              iss.severity === "error"
                ? monaco.MarkerSeverity.Error
                : monaco.MarkerSeverity.Warning,
          };
        });
        monaco.editor.setModelMarkers(model, "abliterated-policy", markers);
      }
    }, 100);
    return () => window.clearTimeout(timer);
  }, [
    monaco,
    workspaceRoot,
    activePolicyLint,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    activeTab?.content,
    splitTab?.id,
    splitTab?.kind,
    splitTab?.filePath,
    splitTab?.content,
    editorMountNonce,
    splitMountNonce,
  ]);

  // Paint live Monaco Git Gutter diff decorations (added / modified / deleted) for the active workspace file
  useEffect(() => {
    const clearGutter = () => {
      gitGutterDecorationsRef.current?.collection.clear();
      lastGitGutterPathRef.current = null;
    };
    if (
      !monaco ||
      !workspaceRoot ||
      !activeTab ||
      activeTab.kind !== "editor" ||
      !activeTab.filePath ||
      !editorRef.current
    ) {
      gitGutterSeqRef.current += 1;
      clearGutter();
      return;
    }

    const targetPath = activeTab.filePath;
    if (lastGitGutterPathRef.current && !pathsEqualCrossPlatform(lastGitGutterPathRef.current, targetPath)) {
      // Synchronously clear previous file's gutter decorations before async IPC so Tab A never bleeds onto Tab B
      clearGutter();
    }
    if (!resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, targetPath)) {
      gitGutterSeqRef.current += 1;
      clearGutter();
      return;
    }
    const relPath = relativeToRoot(workspaceRoot, targetPath).replace(/\\/g, "/");
    if (!relPath || relPath === targetPath.replace(/\\/g, "/") || relPath.startsWith("/")) {
      gitGutterSeqRef.current += 1;
      clearGutter();
      return;
    }

    const seq = ++gitGutterSeqRef.current;
    let cancelled = false;
    const palette = THEMES[settings.themeId] ?? THEMES["carbon-obsidian"];

    ipc
      .getGitFileGutter(workspaceRoot, relPath)
      .then((hunks) => {
        if (cancelled || gitGutterSeqRef.current !== seq) return;
        const ed = editorRef.current;
        if (!ed || typeof ed.createDecorationsCollection !== "function") return;
        const model = ed.getModel();
        if (!model) return;
        const modelPath = model.uri?.path ? decodeMonacoModelUri(model.uri) : "";
        if (modelPath && !pathsEqualCrossPlatform(modelPath, targetPath)) {
          clearGutter();
          return;
        }

        const maxLine = Math.max(1, model.getLineCount?.() ?? 1);
        const decorations = hunks.map((h) => {
          const startLine = Math.min(maxLine, Math.max(1, h.startLine));
          const endLine = Math.min(maxLine, Math.max(startLine, h.endLine));
          const isAdded = h.kind === "added";
          const isDeleted = h.kind === "deleted";
          const cls = isAdded
            ? "git-gutter-added"
            : isDeleted
              ? "git-gutter-deleted"
              : "git-gutter-modified";
          const color = isAdded
            ? palette.tokens.sevOk
            : isDeleted
              ? palette.tokens.sevCritical
              : palette.tokens.sevLow;
          const hover = isAdded
            ? "Git: Added line(s) vs HEAD"
            : isDeleted
              ? "Git: Deleted line(s) vs HEAD"
              : "Git: Modified line(s) vs HEAD";
          return {
            range: new monaco.Range(startLine, 1, endLine, 1),
            options: {
              isWholeLine: true,
              linesDecorationsClassName: cls,
              linesDecorationsTooltip: hover,
              overviewRuler: {
                color,
                position: monaco.editor.OverviewRulerLane.Left,
              },
            },
          };
        });

        if (gitGutterDecorationsRef.current?.editor === ed) {
          gitGutterDecorationsRef.current.collection.set(decorations);
        } else {
          gitGutterDecorationsRef.current?.collection.clear();
          gitGutterDecorationsRef.current = {
            editor: ed,
            collection: ed.createDecorationsCollection(decorations),
          };
        }
        lastGitGutterPathRef.current = targetPath;
      })
      .catch(() => {
        if (!cancelled && gitGutterSeqRef.current === seq) {
          clearGutter();
        }
      });

    return () => {
      cancelled = true;
    };
  }, [
    monaco,
    workspaceRoot,
    activeTab?.id,
    activeTab?.kind,
    activeTab?.filePath,
    activeTab?.savedContent,
    gitSummary,
    explorerRefreshNonce,
    editorMountNonce,
    settings.themeId,
  ]);

  // Register Monaco Quick-Fix Lightbulb CodeActionProvider for abliterated-sast markers
  useEffect(() => {
    if (!monaco) return;
    const disposables: Array<{ dispose: () => void }> = [];
    const PATCH_CMD = "abliterated.sast.patchWithAgent";
    const PROMOTE_CMD = "abliterated.sast.promoteToFinding";

    const findDiagById = (diagId: unknown) =>
      typeof diagId === "string"
        ? useWorkbenchStore.getState().sastDiagnostics.find((d) => d.id === diagId) ?? null
        : null;

    if (typeof monaco.editor.registerCommand === "function") {
      disposables.push(
        monaco.editor.registerCommand(PATCH_CMD, (_accessor, diagId: unknown) => {
          const diag = findDiagById(diagId);
          if (!diag) return;
          const st = useWorkbenchStore.getState();
          st.attachContextChip({
            id: `sast:${diag.id}`,
            kind: "finding",
            label: `@SAST:${diag.ruleId} L${diag.lineNumber}`,
            detail: `${diag.relativePath}:${diag.lineNumber} — ${diag.title}`,
            payload: `Rule: ${diag.ruleId}\nTitle: ${diag.title}\nLine ${diag.lineNumber}: ${diag.snippet}\nRemediation: ${diag.remediation}`,
          });
          st.seedComposerDraft(
            `Audit and propose a minimal, safe defensive patch for SAST ${diag.ruleId} (${diag.title}) in ${diag.relativePath}:${diag.lineNumber}.`
          );
          st.focusAgentStage();
        })
      );
      disposables.push(
        monaco.editor.registerCommand(PROMOTE_CMD, (_accessor, diagId: unknown) => {
          const diag = findDiagById(diagId);
          if (!diag) return;
          useWorkbenchStore.getState().promoteSastToFinding(diag);
        })
      );
    }

    const provider = monaco.languages.registerCodeActionProvider("*", {
      provideCodeActions(model, range) {
        const modelPath = decodeMonacoModelUri(model.uri);
        const markers = monaco.editor
          .getModelMarkers({ resource: model.uri, owner: "abliterated-sast" })
          .filter((m) => m.startLineNumber <= range.endLineNumber && m.endLineNumber >= range.startLineNumber);
        if (markers.length === 0) return { actions: [], dispose: () => {} };

        const allDiags = useWorkbenchStore.getState().sastDiagnostics;
        const langId = typeof model.getLanguageId === "function" ? model.getLanguageId() : undefined;
        const actions: Array<{
          title: string;
          kind: string;
          isPreferred?: boolean;
          diagnostics?: typeof markers;
          edit?: {
            edits: Array<{
              resource: typeof model.uri;
              textEdit: { range: { startLineNumber: number; startColumn: number; endLineNumber: number; endColumn: number }; text: string };
              versionId: number | undefined;
            }>;
          };
          command?: { id: string; title: string; arguments?: unknown[] };
        }> = [];
        const seenRules = new Set<string>();

        for (const marker of markers) {
          const ruleMatch = /^\[([A-Z0-9_-]+)\]/i.exec(marker.message);
          const ruleId = ruleMatch?.[1];
          if (!ruleId) continue;
          const key = `${ruleId}:${marker.startLineNumber}`;
          if (seenRules.has(key)) continue;
          seenRules.add(key);

          const diag = allDiags.find(
            (d) =>
              d.ruleId === ruleId &&
              d.lineNumber === marker.startLineNumber &&
              pathsEqualCrossPlatform(d.filePath, modelPath)
          );

          if (diag) {
            actions.push({
              title: `Draft Defensive Fix in Agent (${diag.ruleId})`,
              kind: "quickfix",
              isPreferred: true,
              diagnostics: [marker],
              command: {
                id: PATCH_CMD,
                title: `Draft Defensive Fix in Agent (${diag.ruleId})`,
                arguments: [diag.id],
              },
            });
            actions.push({
              title: `Promote ${diag.ruleId} to Findings Ledger`,
              kind: "quickfix",
              diagnostics: [marker],
              command: {
                id: PROMOTE_CMD,
                title: `Promote ${diag.ruleId} to Findings Ledger`,
                arguments: [diag.id],
              },
            });
          }

          if (marker.startLineNumber < 1 || marker.startLineNumber > model.getLineCount()) continue;
          const lineText = model.getLineContent(marker.startLineNumber);
          const prevLineText =
            marker.startLineNumber > 1 ? model.getLineContent(marker.startLineNumber - 1) : "";
          const ignoreEdit = buildSastIgnoreEdit(langId, modelPath, ruleId, lineText);
          const prevIsStandaloneComment = /^\s*(?:#|\/\/|\/\*|--|<!--)/.test(prevLineText);
          const alreadySuppressed =
            lineText.toLowerCase().includes("abliterated-ignore") ||
            (prevIsStandaloneComment && prevLineText.toLowerCase().includes("abliterated-ignore"));
          if (ignoreEdit && !alreadySuppressed) {
            const isAbove = ignoreEdit.placement === "above";
            const col = isAbove ? 1 : model.getLineMaxColumn(marker.startLineNumber);
            actions.push({
              title: isAbove
                ? `Suppress ${ruleId} above this line (abliterated-ignore)`
                : `Suppress ${ruleId} on this line (abliterated-ignore)`,
              kind: "quickfix",
              diagnostics: [marker],
              edit: {
                edits: [
                  {
                    resource: model.uri,
                    versionId: model.getVersionId(),
                    textEdit: {
                      range: {
                        startLineNumber: marker.startLineNumber,
                        startColumn: col,
                        endLineNumber: marker.startLineNumber,
                        endColumn: col,
                      },
                      text: ignoreEdit.text,
                    },
                  },
                ],
              },
            });
          }
        }
        return { actions, dispose: () => {} };
      },
    });
    disposables.push(provider);

    return () => {
      disposables.forEach((d) => d.dispose());
    };
  }, [monaco]);

  const handleSaveActive = async () => {
    await useWorkbenchStore.getState().saveFocusedEditorTab();
  };

  return (
    <main className="workbench-area" aria-label="Center Code and Security Workbench">
      <div className="tabbar">
        <div
          className="tabbar-tabs scroll-strip"
          role="tablist"
          aria-label="Open workbench tabs"
          onContextMenu={(e) => {
            if (e.target !== e.currentTarget) return;
            e.preventDefault();
            setWbExtraCtx({
              x: e.clientX,
              y: e.clientY,
              label: "Workbench tab bar actions",
              items: [
                {
                  id: "tb-new-file",
                  label: "New File in Workspace…",
                  icon: <Plus size={12} />,
                  disabled: !workspaceRoot,
                  onSelect: () => dispatchWorkbenchMenuAction("new-file"),
                },
                {
                  id: "tb-reopen",
                  label: "Reopen Last Closed Tab",
                  icon: <RotateCcw size={12} />,
                  disabled: closedTabsHistory.length === 0,
                  onSelect: () => void reopenLastClosedTab(),
                },
                { id: "tb-div", divider: true },
                {
                  id: "tb-close-saved",
                  label: "Close Saved Tabs",
                  icon: <X size={12} />,
                  disabled: getCloseSavedCandidates(openTabs).length === 0,
                  onSelect: () => closeSavedTabs(),
                },
                {
                  id: "tb-close-all",
                  label: "Close All Tabs",
                  icon: <X size={12} />,
                  disabled: openTabs.every((t) => t.pinned),
                  onSelect: () => closeAllTabs(),
                },
              ],
            });
          }}
          onWheel={(e) => {
            if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
              e.currentTarget.scrollLeft += e.deltaY;
            }
          }}
        >
          {openTabs.map((tab, tabIdx) => {
            const isActive = tab.id === activeTabId;
            const isTabFocusStop = isActive || (!openTabs.some((t) => t.id === activeTabId) && tabIdx === 0);
            const isDropTarget =
              dragOverTabId === tab.id &&
              draggingTabId !== null &&
              draggingTabId !== tab.id &&
              canReorderTabs(openTabs, draggingTabId, tab.id);
            return (
              <div
                key={tab.id}
                draggable
                className={`tab-item ${isActive ? "active" : ""} ${tab.dirty ? "dirty" : ""} ${tab.pinned ? "pinned" : ""}`}
                style={{
                  opacity: draggingTabId === tab.id ? 0.55 : 1,
                  boxShadow: isDropTarget ? "inset 2px 0 0 var(--accent-gold)" : undefined,
                }}
                onDragStart={(e) => {
                  setDraggingTabId(tab.id);
                  e.dataTransfer.effectAllowed = "move";
                  try {
                    e.dataTransfer.setData(TAB_DRAG_MIME, tab.id);
                  } catch {
                    // ignore restricted drag dataTransfer
                  }
                }}
                onDragOver={(e) => {
                  if (!draggingTabId || !canReorderTabs(openTabs, draggingTabId, tab.id)) {
                    return;
                  }
                  e.preventDefault();
                  e.dataTransfer.dropEffect = "move";
                  if (dragOverTabId !== tab.id) setDragOverTabId(tab.id);
                }}
                onDragLeave={(e) => {
                  if (!e.currentTarget.contains(e.relatedTarget as Node | null) && dragOverTabId === tab.id) {
                    setDragOverTabId(null);
                  }
                }}
                onDrop={(e) => {
                  if (!draggingTabId) return;
                  e.preventDefault();
                  const fromId = draggingTabId;
                  if (canReorderTabs(openTabs, fromId, tab.id)) {
                    reorderOpenTabs(fromId, tab.id);
                  }
                  setDraggingTabId(null);
                  setDragOverTabId(null);
                }}
                onDragEnd={() => {
                  setDraggingTabId(null);
                  setDragOverTabId(null);
                }}
                onMouseDown={(e) => {
                  if (e.button === 1) {
                    e.preventDefault();
                    if (tab.pinned) togglePinTab(tab.id);
                    else requestCloseTab(tab.id);
                  }
                }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setTabCtxMenu({ x: e.clientX, y: e.clientY, tabId: tab.id });
                }}
              >
                <button
                  ref={(el) => {
                    if (el) tabBtnRefs.current[tab.id] = el;
                    else delete tabBtnRefs.current[tab.id];
                  }}
                  id={`workbench-tab-${toSafeDomId(tab.id)}`}
                  type="button"
                  role="tab"
                  tabIndex={isTabFocusStop ? 0 : -1}
                  aria-selected={isActive}
                  aria-controls={isActive ? "workbench-active-tabpanel" : undefined}
                  className="tab-item-btn"
                  onClick={() => setActiveTab(tab.id)}
                  onKeyDown={(e) => {
                    if (e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight")) {
                      const idx = openTabs.findIndex((t) => t.id === tab.id);
                      const targetIdx = e.key === "ArrowLeft" ? idx - 1 : idx + 1;
                      if (
                        idx >= 0 &&
                        targetIdx >= 0 &&
                        targetIdx < openTabs.length &&
                        canReorderTabs(openTabs, tab.id, openTabs[targetIdx].id)
                      ) {
                        e.preventDefault();
                        reorderOpenTabs(tab.id, openTabs[targetIdx].id);
                        announce(`Moved tab ${tab.title} ${e.key === "ArrowLeft" ? "left" : "right"}`);
                        restoreFocusSafe(() => {
                          const el = tabBtnRefs.current[tab.id];
                          el?.scrollIntoView({ block: "nearest", inline: "nearest" });
                          return el;
                        });
                      }
                      return;
                    }
                    if (!e.altKey && !e.metaKey && !e.ctrlKey && openTabs.length > 1) {
                      let nextIdx: number | null = null;
                      if (e.key === "ArrowRight") nextIdx = (tabIdx + 1) % openTabs.length;
                      else if (e.key === "ArrowLeft") nextIdx = (tabIdx - 1 + openTabs.length) % openTabs.length;
                      else if (e.key === "Home") nextIdx = 0;
                      else if (e.key === "End") nextIdx = openTabs.length - 1;
                      if (nextIdx !== null) {
                        e.preventDefault();
                        const nextTab = openTabs[nextIdx];
                        if (nextTab) {
                          setActiveTab(nextTab.id);
                          restoreFocusSafe(() => {
                            const el = tabBtnRefs.current[nextTab.id];
                            el?.scrollIntoView({ block: "nearest", inline: "nearest" });
                            return el;
                          });
                        }
                      }
                    }
                  }}
                  title={
                    (tab.pinned ? `Pinned · ${tab.subtitle ?? tab.title}` : (tab.subtitle ?? tab.title)) +
                    (!isActive && agentActivity.agentTouchedTabs[tab.id]?.unseen ? " · Updated by agent" : "")
                  }
                >
                  {tab.kind === "editor" && <FileCode size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />}
                  {tab.kind === "diff" && <FileDiff size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />}
                  {tab.kind === "image" && <ImageIcon size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />}
                  {tab.kind === "repeater" && <Globe size={12} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />}
                  {tab.kind === "graph" && <Layers size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />}
                  {tab.kind === "finding" && <AlertTriangle size={12} aria-hidden="true" color="var(--sev-critical)" style={{ flexShrink: 0 }} />}
                  {tab.kind === "telemetry" && <Activity size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />}
                  {tab.kind === "settings" && <SettingsIcon size={12} aria-hidden="true" color="var(--ink-secondary)" style={{ flexShrink: 0 }} />}
                  <span className="tab-item-label">{tab.title}</span>
                  {!isActive && agentActivity.agentTouchedTabs[tab.id]?.unseen && (
                    <>
                      <span className="tab-agent-dot" aria-hidden="true" />
                      <span className="sr-only">, updated by agent</span>
                    </>
                  )}
                </button>
                {tab.pinned ? (
                  <button
                    type="button"
                    aria-label={tab.dirty ? `Unpin ${tab.title} (unsaved changes)` : `Unpin ${tab.title}`}
                    title={
                      tab.dirty
                        ? `Pinned · Unsaved changes — click to unpin (${togglePinKey})`
                        : `Pinned tab — click to unpin (${togglePinKey})`
                    }
                    className="tab-close tab-pin-btn"
                    onClick={() => {
                      togglePinTab(tab.id);
                      restoreFocusSafe(() => tabBtnRefs.current[tab.id], () => newFileBtnRef.current, {
                        guardRef: workbenchMountedRef,
                      });
                    }}
                  >
                    {tab.dirty ? (
                      <>
                        <span className="tab-dirty-dot" aria-hidden="true" />
                        <span className="tab-close-x" aria-hidden="true">
                          <PinOff size={10} />
                        </span>
                      </>
                    ) : (
                      <>
                        <span className="tab-pin-rest" aria-hidden="true">
                          <Pin size={10} />
                        </span>
                        <span className="tab-pin-hover" aria-hidden="true">
                          <PinOff size={10} />
                        </span>
                      </>
                    )}
                  </button>
                ) : (
                  <button
                    type="button"
                    aria-label={tab.dirty ? `Close ${tab.title} (unsaved changes)` : `Close ${tab.title}`}
                    title={tab.dirty ? "Unsaved changes — click to close" : `Close ${tab.title}`}
                    className="tab-close"
                    onClick={() => {
                      const wasDirty = Boolean(tab.dirty);
                      requestCloseTab(tab.id);
                      if (!wasDirty) {
                        restoreFocusSafe(
                          () =>
                            document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn") ??
                            document.querySelector<HTMLButtonElement>('[data-empty-primary-action="true"]'),
                          () => newFileBtnRef.current
                        );
                      }
                    }}
                  >
                    {tab.dirty && <span className="tab-dirty-dot" aria-hidden="true" />}
                    <span className="tab-close-x" aria-hidden="true">
                      <X size={10} />
                    </span>
                  </button>
                )}
              </div>
            );
          })}
        </div>

        <div
          className="scroll-strip"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 4,
            padding: "0 7px",
            flexShrink: 0,
            maxWidth: "68%",
          }}
        >
          <button
            ref={newFileBtnRef}
            type="button"
            className={`icon-btn ${newFilePromptOpen ? "active" : ""}`}
            aria-expanded={newFilePromptOpen}
            aria-controls={newFilePromptOpen ? "new-workspace-file-bar" : undefined}
            aria-label={`New file in workspace (${newFileKey})`}
            title={`New File in Workspace (${newFileKey})`}
            style={{ flexShrink: 0 }}
            onClick={() => {
              const next = !newFilePromptOpen;
              if (next) {
                setQuickAskOpen(false);
                closeSymbolPeek(false);
              }
              setNewFileDraft("");
              setNewFilePromptOpen(next);
            }}
          >
            <Plus size={13} aria-hidden="true" />
          </button>
          {dirtyEditorCount >= 2 && (
            <button
              type="button"
              className="pill-btn gold-outline"
              style={{ flexShrink: 0 }}
              onClick={() => {
                void useWorkbenchStore
                  .getState()
                  .saveAllDirtyTabs()
                  .finally(() => {
                    restoreFocusSafe(
                      () =>
                        document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn") ??
                        newFileBtnRef.current,
                      () => getFocusedEditor()?.focus?.(),
                      { onlyIfDropped: true, guardRef: workbenchMountedRef }
                    );
                  });
              }}
              title={`Save all ${dirtyEditorCount} modified editor tabs`}
            >
              <Save size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Save All ({dirtyEditorCount})</span>
            </button>
          )}
          {activeTab?.kind === "editor" && (
            <>
              <button
                ref={quickAskBtnRef}
                type="button"
                className={`pill-btn ${quickAskOpen ? "gold" : "gold-outline"}`}
                style={{ flexShrink: 0 }}
                aria-expanded={quickAskOpen}
                aria-controls={quickAskOpen ? "editor-quick-ask-dialog" : undefined}
                aria-haspopup="dialog"
                onClick={() => {
                  const next = !quickAskOpen;
                  if (next) {
                    setNewFilePromptOpen(false);
                    closeSymbolPeek(false);
                  }
                  setQuickAskOpen(next);
                }}
                title="Inline Quick-Ask Agent on Selection"
              >
                <MessageSquare size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Ask</span>
              </button>
              <button
                ref={symbolPeekBtnRef}
                type="button"
                className={`icon-btn ${symbolPeekOpen ? "active" : ""}`}
                style={{ flexShrink: 0 }}
                aria-label="Peek Symbol Definitions and References"
                aria-expanded={symbolPeekOpen}
                aria-controls={symbolPeekOpen ? "editor-symbol-peek-dialog" : undefined}
                aria-haspopup="dialog"
                onClick={() => {
                  if (symbolPeekOpen) {
                    closeSymbolPeek(true);
                  } else {
                    runSymbolLookupRef.current("peek", "toolbar");
                  }
                }}
                title={`Peek Symbol Definitions & References (${peekRefsKey} · ⇧F12) · Go to Definition (${goToDefKey} · F12)`}
              >
                <Search size={12} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="icon-btn"
                style={{ flexShrink: 0 }}
                onClick={handleSaveActive}
                aria-label={`Save File (${saveKey})`}
                title={`Save File (${saveKey})`}
              >
                <Save size={12} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="pill-btn"
                style={{ flexShrink: 0 }}
                aria-label={`Attach ${(focusedEditorTab ?? activeTab).title} to Right Agent Dock`}
                onClick={() => {
                  const targetTab = focusedEditorTab ?? activeTab;
                  attachContextChip({
                    id: `file:${targetTab.filePath}`,
                    kind: "file",
                    label: `@${targetTab.title}`,
                    detail: targetTab.filePath ?? targetTab.title,
                  });
                  if (useWorkbenchStore.getState().shellMode === "harness") {
                    useWorkbenchStore.getState().setHarnessPeekOpen(false);
                  }
                  pushToast("info", `Attached @${targetTab.title} to Agent context`);
                  announce(`Attached ${targetTab.title} to Agent context`, "verbose");
                }}
                title="Send focused file to Right Agent Dock"
              >
                <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>@Agent</span>
              </button>
              {shellMode !== "harness" && (
                <button
                  type="button"
                  className={`icon-btn ${splitTab ? "active" : ""}`}
                  style={{ flexShrink: 0 }}
                  aria-pressed={!!splitTab}
                  onClick={() => dispatchWorkbenchMenuAction("split-editor")}
                  title={`Split Editor Right (${splitKey})`}
                  aria-label={`Split Editor Right (${splitKey})`}
                >
                  <Columns2 size={13} aria-hidden="true" />
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {/* Non-blocking New Workspace File Creation Strip */}
      {newFilePromptOpen && (
        <div
          id="new-workspace-file-bar"
          role="region"
          aria-label="Create new file in workspace"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              setNewFilePromptOpen(false);
              restoreFocusSafe(() => newFileBtnRef.current, () => editorRef.current?.focus?.());
            }
          }}
          style={{
            padding: "5px 10px",
            background: "var(--bg-elevated)",
            borderBottom: "1px solid var(--border-strong)",
            display: "flex",
            alignItems: "center",
            gap: 6,
            flexWrap: "wrap",
            flexShrink: 0,
          }}
        >
          <FileCode size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
          <input
            ref={newFileInputRef}
            type="text"
            autoFocus
            className="field-input mono"
            aria-label="Relative path for new workspace file"
            placeholder="New file path relative to workspace (e.g. src/helper.ts or notes.md)"
            value={newFileDraft}
            onChange={(e) => setNewFileDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !isImeComposing(e)) {
                e.preventDefault();
                if (newFileDraft.trim() && !creatingNewFileRef.current) {
                  creatingNewFileRef.current = true;
                  setCreatingNewFile(true);
                  void createNewWorkspaceFile(newFileDraft)
                    .then((created) => {
                      if (created && workbenchMountedRef.current) {
                        setNewFileDraft("");
                        restoreFocusSafe(
                          () => {
                            if (editorRef.current?.focus) {
                              editorRef.current.focus();
                              return true;
                            }
                            return newFileBtnRef.current;
                          },
                          () => newFileBtnRef.current,
                          { guardRef: workbenchMountedRef }
                        );
                      }
                    })
                    .finally(() => {
                      creatingNewFileRef.current = false;
                      if (workbenchMountedRef.current) setCreatingNewFile(false);
                    });
                }
              }
            }}
            style={{ flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)", minWidth: 0, fontSize: "var(--fs-sm)" }}
          />
          <button
            type="button"
            className="pill-btn gold"
            disabled={!newFileDraft.trim() || creatingNewFile}
            onClick={() => {
              if (!newFileDraft.trim() || creatingNewFileRef.current) return;
              creatingNewFileRef.current = true;
              setCreatingNewFile(true);
              void createNewWorkspaceFile(newFileDraft)
                .then((created) => {
                  if (created && workbenchMountedRef.current) {
                    setNewFileDraft("");
                    restoreFocusSafe(
                      () => {
                        if (editorRef.current?.focus) {
                          editorRef.current.focus();
                          return true;
                        }
                        return newFileBtnRef.current;
                      },
                      () => newFileBtnRef.current,
                      { guardRef: workbenchMountedRef }
                    );
                  }
                })
                .finally(() => {
                  creatingNewFileRef.current = false;
                  if (workbenchMountedRef.current) setCreatingNewFile(false);
                });
            }}
          >
            {creatingNewFile ? "Creating…" : "Create & Open"}
          </button>
          <button
            type="button"
            className="icon-btn"
            aria-label="Cancel new file"
            onClick={() => {
              setNewFilePromptOpen(false);
              restoreFocusSafe(() => newFileBtnRef.current, () => editorRef.current?.focus?.());
            }}
          >
            <X size={11} aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Non-blocking Unsaved Changes & Active Run / Proxy / Scanner Confirmation Banner */}
      {pendingCloseConfirm && (() => {
        const dirtyTabs = pendingCloseConfirm.tabIds
          .map((id) => openTabs.find((t) => t.id === id))
          .filter((t): t is NonNullable<typeof t> => !!t && !!t.dirty);
        const isWorkspaceSwitch = pendingCloseConfirm.mode === "switch-workspace";
        const isQuitApp = pendingCloseConfirm.mode === "quit-app";
        const activeRunCount = isWorkspaceSwitch || isQuitApp ? (pendingCloseConfirm.activeRunCount ?? 0) : 0;
        const heldInterceptCount = isWorkspaceSwitch || isQuitApp ? (pendingCloseConfirm.heldInterceptCount ?? 0) : 0;
        const activeScannerCount = isWorkspaceSwitch || isQuitApp ? (pendingCloseConfirm.activeScannerCount ?? 0) : 0;
        const fuzzRunningFlag = (isWorkspaceSwitch || isQuitApp) && Boolean(pendingCloseConfirm.fuzzRunning);
        const runningBgCount = isWorkspaceSwitch || isQuitApp ? (pendingCloseConfirm.runningBgCount ?? 0) : 0;
        const hasNonEditorBlockers =
          (isWorkspaceSwitch || isQuitApp) &&
          (activeRunCount > 0 ||
            heldInterceptCount > 0 ||
            activeScannerCount > 0 ||
            fuzzRunningFlag ||
            runningBgCount > 0);
        if (dirtyTabs.length === 0 && !hasNonEditorBlockers) return null;
        const switchTargetName = pendingCloseConfirm.targetWorkspaceRoot
          ? pathBasename(pendingCloseConfirm.targetWorkspaceRoot)
          : "another workspace";
        const dirtyLabel =
          dirtyTabs.length === 0
            ? ""
            : dirtyTabs.length === 1
              ? `"${dirtyTabs[0].title}" has unsaved changes.`
              : `${dirtyTabs.length} tabs have unsaved changes (${dirtyTabs.slice(0, 2).map((t) => t.title).join(", ")}${dirtyTabs.length > 2 ? "…" : ""}).`;
        const blockerParts: string[] = [];
        if (activeRunCount > 0) {
          blockerParts.push(`${activeRunCount} active agent run${activeRunCount === 1 ? "" : "s"}`);
        }
        if (heldInterceptCount > 0) {
          blockerParts.push(`${heldInterceptCount} held proxy intercept${heldInterceptCount === 1 ? "" : "s"}`);
        }
        if (activeScannerCount > 0) {
          blockerParts.push("an active security scanner");
        }
        if (fuzzRunningFlag) {
          blockerParts.push("an active HTTP fuzz batch");
        }
        if (runningBgCount > 0) {
          blockerParts.push(`${runningBgCount} running background process${runningBgCount === 1 ? "" : "es"}`);
        }
        const blockerLabel =
          blockerParts.length > 0
            ? isQuitApp
              ? `Active work (${blockerParts.join(", ")}) will be stopped when quitting.`
              : `Active work (${blockerParts.join(", ")}) will be interrupted when switching to ${switchTargetName}.`
            : "";
        const label = [dirtyLabel, blockerLabel].filter(Boolean).join(" ");
        const restoreWorkbenchFocus = () => {
          restoreFocusSafe(
            () => {
              if (editorRef.current?.focus) {
                editorRef.current.focus();
                return true;
              }
              return (
                document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn") ??
                document.querySelector<HTMLButtonElement>(".workbench-area button:not(:disabled)")
              );
            },
            () => newFileBtnRef.current,
            { guardRef: workbenchMountedRef }
          );
        };
        const restoreAfterCancel = () => {
          cancelPendingClose();
          restoreWorkbenchFocus();
        };
        return (
          <div
            role="alertdialog"
            aria-label="Unsaved changes confirmation"
            aria-describedby="unsaved-close-desc"
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                if (!savingPendingClose) {
                  restoreAfterCancel();
                }
              }
            }}
            style={{
              padding: "6px 10px",
              background: "color-mix(in srgb, var(--sev-medium) 14%, var(--bg-elevated))",
              borderBottom: "1px solid color-mix(in srgb, var(--sev-medium) 45%, transparent)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              flexWrap: "wrap",
              flexShrink: 0,
            }}
          >
            <span
              id="unsaved-close-desc"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                fontSize: "var(--fs-xs)",
                color: "var(--ink-primary)",
                minWidth: 0,
                overflowWrap: "anywhere",
              }}
            >
              <AlertTriangle size={12} aria-hidden="true" color="var(--sev-medium)" style={{ flexShrink: 0 }} />
              <span>
                {label}{" "}
                {dirtyTabs.length > 0
                  ? isQuitApp
                    ? "Save before quitting?"
                    : isWorkspaceSwitch
                      ? `Save before switching to ${switchTargetName}?`
                      : "Save before closing?"
                  : isQuitApp
                    ? "Quit abliterated.tools?"
                    : `Switch to ${switchTargetName}?`}
              </span>
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
              {heldInterceptCount > 0 && (
                <>
                  <button
                    type="button"
                    className="pill-btn"
                    disabled={savingPendingClose}
                    onClick={() => {
                      void useWorkbenchStore
                        .getState()
                        .resolvePendingInterceptsAndContinue("forward");
                    }}
                  >
                    Forward All ({heldInterceptCount})
                  </button>
                  <button
                    type="button"
                    className="pill-btn danger"
                    disabled={savingPendingClose}
                    onClick={() => {
                      void useWorkbenchStore
                        .getState()
                        .resolvePendingInterceptsAndContinue("drop");
                    }}
                  >
                    Drop All
                  </button>
                </>
              )}
              {dirtyTabs.length > 0 && (
              <button
                type="button"
                className="pill-btn gold"
                disabled={savingPendingClose}
                onClick={async () => {
                  setSavingPendingClose(true);
                  try {
                    await confirmPendingClose(true);
                  } finally {
                    if (workbenchMountedRef.current) {
                      setSavingPendingClose(false);
                      if (!useWorkbenchStore.getState().pendingCloseConfirm) {
                        restoreWorkbenchFocus();
                      } else {
                        restoreFocusSafe(() => unsavedCancelBtnRef.current, undefined, {
                          onlyIfDropped: true,
                          guardRef: workbenchMountedRef,
                        });
                      }
                    }
                  }
                }}
              >
                <Save size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>
                  {savingPendingClose
                    ? "Saving…"
                    : isQuitApp
                      ? "Save All & Quit"
                      : isWorkspaceSwitch
                        ? "Save All & Switch"
                        : "Save & Close"}
                </span>
              </button>
              )}
              <button
                type="button"
                className="pill-btn danger"
                disabled={savingPendingClose}
                onClick={async () => {
                  await confirmPendingClose(false);
                  restoreWorkbenchFocus();
                }}
              >
                {isQuitApp
                  ? dirtyTabs.length > 0
                    ? hasNonEditorBlockers
                      ? "Stop Tasks, Discard & Quit"
                      : "Discard & Quit"
                    : "Stop Tasks & Quit"
                  : isWorkspaceSwitch
                    ? dirtyTabs.length > 0
                      ? hasNonEditorBlockers
                        ? "Stop Tasks, Discard & Switch"
                        : "Discard & Switch"
                      : "Stop Tasks & Switch"
                    : "Discard"}
              </button>
              <button
                ref={unsavedCancelBtnRef}
                type="button"
                className="pill-btn"
                autoFocus
                disabled={savingPendingClose}
                onClick={restoreAfterCancel}
              >
                Cancel
              </button>
            </div>
          </div>
        );
      })()}

      {shellMode !== "harness" && pendingEditorDrafts.length > 0 && (
        <div
          role="status"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            padding: "5px 10px",
            background: "var(--accent-gold-wash)",
            borderBottom: "1px solid var(--accent-gold-edge)",
            fontSize: "var(--fs-xs)",
            flexWrap: "wrap",
            flexShrink: 0,
          }}
        >
          <span>
            Recovered <strong>{pendingEditorDrafts.length}</strong> unsaved editor draft{pendingEditorDrafts.length === 1 ? "" : "s"} from a prior session.
          </span>
          <div style={{ display: "inline-flex", gap: 6 }}>
            <button
              type="button"
              className="pill-btn gold-outline"
              onClick={() => void restoreEditorDrafts()}
            >
              Restore Drafts
            </button>
            <button
              type="button"
              className="pill-btn"
              onClick={() => void discardEditorDrafts()}
            >
              Discard
            </button>
          </div>
        </div>
      )}

      {!activeTab ? (
        <div
          style={{
            flex: 1,
            minHeight: 0,
            overflowY: "auto",
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            padding: "16px 14px",
            textAlign: "center",
            color: "var(--ink-muted)",
          }}
        >
          <div
            style={{
              margin: "auto 0",
              width: "100%",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              gap: 10,
            }}
          >
            <svg width="36" height="36" viewBox="0 0 24 24" aria-hidden="true" style={{ flexShrink: 0 }}>
              <rect x="1" y="1" width="22" height="22" rx="5.2" fill="var(--bg-elevated)" stroke="var(--border-strong)" strokeWidth="1.2" />
              <path d="M12.1 5.1H13.5L15.7 10.4L13.5 11.3L11.7 6.9L12.1 5.1Z" fill="var(--ink-secondary)" />
              <path d="M14.4 13.6L16.6 12.7L18.8 18.4H16.2L14.4 13.6Z" fill="var(--ink-secondary)" />
              <path d="M10.7 5.1H13.1L10.1 12.6L7.5 13.7L10.7 5.1Z" fill="var(--ink-primary)" />
              <path d="M6.8 15.5L9.4 14.4L7.9 18.4H5.3L6.8 15.5Z" fill="var(--ink-primary)" />
              <path d="M4.2 14.8L19.8 8.4L19.1 9.8L4.9 15.6L4.2 14.8Z" fill="var(--accent-gold)" />
              <circle cx="12" cy="11.9" r="1.2" fill="var(--bg-void)" stroke="var(--accent-gold)" strokeWidth="0.9" />
            </svg>
            <div style={{ fontSize: "var(--fs-lg)", fontWeight: 700, color: "var(--ink-primary)", fontFamily: "var(--font-display)" }}>
              abliterated.tools
            </div>
            <div style={{ fontSize: "var(--fs-base)" }}>
              Open a file from Explorer, press {cmdPaletteKey}, or launch a workbench tab.
            </div>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", justifyContent: "center", maxWidth: "100%" }}>
              {closedTabsHistory.length > 0 && (
                <button
                  type="button"
                  className="pill-btn gold-outline"
                  title={`Reopen ${closedTabsHistory[0].filePath} (${reopenKey})`}
                  onClick={() => void reopenLastClosedTab()}
                >
                  <RotateCcw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span className="pill-btn-label">
                    Reopen {closedTabsHistory[0].title} ({reopenKey})
                  </span>
                </button>
              )}
              <button
                type="button"
                className="pill-btn"
                onClick={() => dispatchWorkbenchMenuAction("open-workspace")}
              >
                <FolderOpen size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Open Folder…</span>
              </button>
              <button
                type="button"
                className="pill-btn gold"
                data-empty-primary-action="true"
                onClick={() =>
                  openSpecialTab("graph", "special:graph", "Agent Swarm & DAG", {
                    subtitle: "Multi-Lane Harness & DAG",
                  })
                }
              >
                Open Swarm
              </button>
              {shellMode !== "harness" && (
                <button
                  type="button"
                  className="pill-btn gold-outline"
                  onClick={() => useWorkbenchStore.getState().setShellMode("harness")}
                >
                  <Bot size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Harness</span>
                </button>
              )}
              <button
                type="button"
                className="pill-btn"
                onClick={() => openSpecialTab("repeater", "special:repeater", "HTTP Repeater & Decoder")}
              >
                Open HTTP Repeater
              </button>
            </div>
            {recentFiles.length > 0 && (
              <section
                aria-label="Recent workspace files"
                style={{
                  width: "100%",
                  maxWidth: "min(100%, calc(420px * var(--ui-zoom, 1)))",
                  marginTop: 8,
                  textAlign: "left",
                  border: "1px solid var(--border-hairline)",
                  borderRadius: 6,
                  background: "var(--bg-surface)",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: "6px 10px",
                    borderBottom: "1px solid var(--border-hairline)",
                  }}
                >
                  <span
                    className="eyebrow"
                    style={{ display: "inline-flex", alignItems: "center", gap: 5, margin: 0 }}
                  >
                    <Clock size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                    <span>Recent Files ({recentFiles.length})</span>
                  </span>
                  <button
                    type="button"
                    className="code-action-btn"
                    onClick={() => {
                      clearRecentFiles();
                      restoreFocusSafe(() =>
                        document.querySelector<HTMLButtonElement>('[data-empty-primary-action="true"]')
                      );
                    }}
                    title="Clear recent files history for this workspace"
                  >
                    Clear
                  </button>
                </div>
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    maxHeight: "calc(196px * var(--ui-zoom, 1))",
                    overflowY: "auto",
                  }}
                >
                  {recentFiles.slice(0, 6).map((entry, idx, arr) => (
                    <button
                      key={entry.filePath}
                      ref={(el) => {
                        if (el) recentFileBtnRefs.current[entry.filePath] = el;
                        else delete recentFileBtnRefs.current[entry.filePath];
                      }}
                      type="button"
                      className="search-hit-row"
                      title={entry.relativePath}
                      onClick={async () => {
                        const startRoot = workspaceRoot;
                        const neighborPath = (arr[idx + 1] ?? arr[idx - 1])?.filePath;
                        const ok = await openFileAtLine(entry.filePath, 1);
                        if (!ok && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                          restoreFocusSafe(
                            () =>
                              neighborPath
                                ? recentFileBtnRefs.current[neighborPath]
                                : document.querySelector<HTMLButtonElement>('[data-empty-primary-action="true"]'),
                            () => document.querySelector<HTMLButtonElement>('[data-empty-primary-action="true"]'),
                            { guardRef: workbenchMountedRef }
                          );
                        }
                      }}
                      style={{
                        width: "100%",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                        padding: "6px 10px",
                        borderRadius: 0,
                        borderBottom: idx < arr.length - 1 ? "1px solid var(--border-hairline)" : "none",
                      }}
                    >
                      <span
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 6,
                          minWidth: 0,
                          flexShrink: 0,
                          maxWidth: "46%",
                        }}
                      >
                        <FileCode size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                        <span
                          className="mono"
                          style={{
                            fontSize: "var(--fs-sm)",
                            color: "var(--ink-primary)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {entry.title}
                        </span>
                      </span>
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-xs)",
                          color: "var(--ink-muted)",
                          minWidth: 0,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {entry.relativePath}
                      </span>
                    </button>
                  ))}
                </div>
              </section>
            )}
          </div>
        </div>
      ) : (
        <div
          id="workbench-active-tabpanel"
          role="tabpanel"
          aria-labelledby={`workbench-tab-${toSafeDomId(activeTab.id)}`}
          style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", flexDirection: "column", overflow: "hidden" }}
        >
          {activeTab.kind === "editor" ? (
        <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", position: "relative" }}>
          <div
            className="mono"
            style={{
              minHeight: "calc(25px * var(--ui-zoom, 1))",
              padding: "2px 10px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 6,
              overflow: "hidden",
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-canvas)",
              fontSize: "var(--fs-xs)",
              color: "var(--ink-muted)",
            }}
          >
            {/* Compact Editor Navigation History (Back / Forward) */}
            {(() => {
              const backTarget = peekEffectiveEditorNavBack(
                editorNavHistory,
                activeTab.filePath,
                cursorLine
              );
              const forwardTarget = peekEditorNavForward(editorNavHistory);
              const backChord = formatChordForDisplay(resolveChord("navigateBack", settings.keybindingOverrides));
              const forwardChord = formatChordForDisplay(resolveChord("navigateForward", settings.keybindingOverrides));
              const backLabel = backTarget
                ? `Go Back to ${formatEditorNavLabel(backTarget)} (${backChord})`
                : `Go Back in Editor History (${backChord})`;
              const forwardLabel = forwardTarget
                ? `Go Forward to ${formatEditorNavLabel(forwardTarget)} (${forwardChord})`
                : `Go Forward in Editor History (${forwardChord})`;
              return (
                <>
                  <div
                    role="group"
                    aria-label="Editor navigation history"
                    style={{ display: "inline-flex", alignItems: "center", gap: 1, flexShrink: 0 }}
                  >
                    <button
                      type="button"
                      className="code-action-btn"
                      style={{ padding: "2px 3px", flexShrink: 0 }}
                      disabled={!backTarget}
                      aria-label={backLabel}
                      title={backLabel}
                      onClick={() => void navigateEditorBack()}
                    >
                      <ArrowLeft size={11} aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      className="code-action-btn"
                      style={{ padding: "2px 3px", flexShrink: 0 }}
                      disabled={!forwardTarget}
                      aria-label={forwardLabel}
                      title={forwardLabel}
                      onClick={() => void navigateEditorForward()}
                    >
                      <ArrowRight size={11} aria-hidden="true" />
                    </button>
                    <span
                      aria-hidden="true"
                      style={{
                        width: 1,
                        height: 12,
                        background: "var(--border-hairline)",
                        flexShrink: 0,
                        marginLeft: 3,
                      }}
                    />
                  </div>
                </>
              );
            })()}
            {/* Interactive File Breadcrumbs */}
            <nav
              aria-label="File breadcrumb"
              className="scroll-strip"
              style={{
                display: "flex",
                alignItems: "center",
                gap: 3,
                minWidth: 0,
                flex: 1,
                whiteSpace: "nowrap",
              }}
            >
              {(() => {
                const rawPath = activeTab.filePath ?? activeTab.title;
                const relPath =
                  workspaceRoot && activeTab.filePath
                    ? relativeToRoot(workspaceRoot, activeTab.filePath)
                    : rawPath;
                const norm = relPath.replace(/\\/g, "/");
                const allSegments = norm.split("/").filter(Boolean);
                const collapsed = allSegments.length > 4;
                const displayItems: Array<{ label: string; copyValue: string; title: string; isLast: boolean; isEllipsis?: boolean }> = collapsed
                  ? [
                      {
                        label: allSegments[0],
                        copyValue: allSegments[0],
                        title: `Copy relative path: ${allSegments[0]}`,
                        isLast: false,
                      },
                      {
                        label: "…",
                        copyValue: allSegments.slice(0, -1).join("/"),
                        title: `Hidden folders: ${allSegments.slice(1, -2).join("/")} (click to copy parent directory)`,
                        isLast: false,
                        isEllipsis: true,
                      },
                      {
                        label: allSegments[allSegments.length - 2],
                        copyValue: allSegments.slice(0, -1).join("/"),
                        title: `Copy relative path: ${allSegments.slice(0, -1).join("/")}`,
                        isLast: false,
                      },
                      {
                        label: allSegments[allSegments.length - 1],
                        copyValue: rawPath,
                        title: `Copy path: ${rawPath}`,
                        isLast: true,
                      },
                    ]
                  : allSegments.map((seg, idx) => {
                      const isLast = idx === allSegments.length - 1;
                      const segPath = allSegments.slice(0, idx + 1).join("/");
                      return {
                        label: seg,
                        copyValue: isLast ? rawPath : segPath,
                        title: isLast ? `Copy path: ${rawPath}` : `Copy relative path: ${segPath}`,
                        isLast,
                      };
                    });

                return displayItems.map((item, idx) => (
                  <React.Fragment key={`${item.copyValue}-${idx}`}>
                    {idx > 0 && (
                      <ChevronRight size={10} color="var(--ink-muted)" style={{ flexShrink: 0 }} aria-hidden="true" />
                    )}
                    <button
                      type="button"
                      className={`breadcrumb-seg ${item.isLast ? "current" : ""}`}
                      title={item.title}
                      aria-label={item.isEllipsis ? `Collapsed path segments (${allSegments.slice(1, -2).join("/")})` : undefined}
                      onClick={() => {
                        void copyTextToClipboard(item.copyValue).then((ok) => {
                          if (workbenchMountedRef.current) {
                            pushToast(
                              ok ? "info" : "error",
                              ok ? `Copied ${item.isLast ? "file path" : item.copyValue}` : "Clipboard write failed"
                            );
                            if (ok) {
                              announce(
                                `Copied ${item.isLast ? "file path" : item.copyValue} to clipboard`,
                                "verbose"
                              );
                            }
                          }
                        });
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const fullFile = activeTab.filePath;
                        setWbExtraCtx({
                          x: e.clientX,
                          y: e.clientY,
                          label: "Breadcrumb path actions",
                          items: [
                            {
                              id: "copy-rel",
                              label: `Copy Relative Path (${relPath})`,
                              icon: <Copy size={12} />,
                              onSelect: () => {
                                void copyTextToClipboard(relPath).then((ok) => {
                                  if (!workbenchMountedRef.current) return;
                                  pushToast(ok ? "info" : "error", ok ? `Copied ${relPath}` : "Clipboard write failed");
                                });
                              },
                            },
                            ...(fullFile
                              ? [
                                  {
                                    id: "copy-abs",
                                    label: "Copy Absolute Path",
                                    icon: <Copy size={12} />,
                                    onSelect: () => {
                                      void copyTextToClipboard(fullFile).then((ok) => {
                                        if (!workbenchMountedRef.current) return;
                                        pushToast(ok ? "info" : "error", ok ? "Copied absolute file path" : "Clipboard write failed");
                                      });
                                    },
                                  },
                                  {
                                    id: "attach-agent",
                                    label: `Attach @${pathBasename(fullFile)} to Agent`,
                                    icon: <Paperclip size={12} />,
                                    onSelect: () => {
                                      useWorkbenchStore.getState().focusAgentStage();
                                      attachContextChip({
                                        id: `file:${fullFile}`,
                                        kind: "file",
                                        label: `@${pathBasename(fullFile)}`,
                                        detail: relPath,
                                      });
                                      pushToast("info", `Attached @${pathBasename(fullFile)} to Agent`);
                                    },
                                  },
                                  {
                                    id: "split",
                                    label: splitTabId === activeTab.id ? "Close Split Pane" : "Open in Split Pane",
                                    icon: <Columns2 size={12} />,
                                    onSelect: () => dispatchWorkbenchMenuAction("split-editor"),
                                  },
                                  {
                                    id: "sast-file",
                                    label: "Run SAST Scan on This File",
                                    icon: <ShieldAlert size={12} />,
                                    onSelect: () => {
                                      void useWorkbenchStore
                                        .getState()
                                        .refreshFileSastDiagnostics(fullFile)
                                        .then(() => pushToast("info", `Refreshed SAST diagnostics for ${pathBasename(fullFile)}`));
                                    },
                                  },
                                  { id: "div-1", divider: true },
                                  {
                                    id: "reveal",
                                    label: revealInFileManagerLabel(),
                                    icon: <FolderOpen size={12} />,
                                    onSelect: () => {
                                      ipc.revealInFileManager(fullFile).catch(() => {});
                                    },
                                  },
                                ]
                              : []),
                          ],
                        });
                      }}
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        flexShrink: 0,
                        maxWidth: item.isLast
                          ? "calc(220px * var(--ui-zoom, 1))"
                          : item.isEllipsis
                            ? "none"
                            : "calc(140px * var(--ui-zoom, 1))",
                      }}
                    >
                      {item.label}
                    </button>
                  </React.Fragment>
                ));
              })()}
              {activeTab.dirty && (
                <span
                  role="img"
                  title="Unsaved changes"
                  aria-label="Unsaved changes"
                  style={{
                    width: 6,
                    height: 6,
                    borderRadius: "50%",
                    background: "var(--accent-gold)",
                    flexShrink: 0,
                    marginLeft: 3,
                  }}
                />
              )}
            </nav>

            {/* Quick Editor Controls: Compare Saved, Symbol Outline, Go-to-Line, Wrap, Minimap, Copy Path */}
            <div className="scroll-strip" style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0, maxWidth: "56%" }}>
              {activeTab.dirty && activeTab.filePath && (
                <button
                  type="button"
                  className="code-action-btn gold"
                  aria-label="Compare unsaved changes with saved file"
                  title="Compare unsaved buffer with saved disk file"
                  onClick={() =>
                    openDiffTab(
                      `Saved ↔ ${activeTab.title}`,
                      activeTab.filePath!,
                      activeTab.savedContent ?? "",
                      activeTab.content ?? ""
                    )
                  }
                  style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0 }}
                >
                  <FileDiff size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Diff</span>
                </button>
              )}
              {gitSummary.isRepo &&
                workspaceRoot &&
                activeTab.filePath &&
                resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, activeTab.filePath) && (
                  <>
                    <button
                      ref={gitHunkBtnRef}
                      type="button"
                      className={`code-action-btn ${gitHunkPeekOpen ? "active" : ""}`}
                      aria-expanded={gitHunkPeekOpen}
                      aria-controls={gitHunkPeekOpen ? "editor-git-hunk-peek" : undefined}
                      aria-label={`Toggle inline Git Hunk diff peek for ${activeTab.title} (${nextGitChangeKey})`}
                      title={`Inline Git Change Navigation & Surgical Hunk Revert (${nextGitChangeKey} / ${prevGitChangeKey})`}
                      onClick={() => {
                        const next = !gitHunkPeekOpen;
                        if (next) {
                          setProblemPeekOpen(false);
                          setFileHistoryOpen(false);
                          setConfirmIgnoreRule(false);
                        }
                        setGitHunkPeekOpen(next);
                        announce(next ? "Opened inline Git Hunk diff peek" : "Closed inline Git Hunk diff peek");
                      }}
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 3,
                        flexShrink: 0,
                      }}
                    >
                      <GitCompare size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>
                        Hunks
                        {isHunkHeadFresh && gitDiffHunksResult.hunks.length > 0
                          ? ` (${gitDiffHunksResult.hunks.length})`
                          : ""}
                      </span>
                    </button>
                  </>
                )}
              {workspaceRoot && allWorkspaceProblemsCount > 0 && (() => {
                const fileCount = activeFileProblems.length;
                const filteredWsCount = orderedWorkspaceProblems.length;
                const sevSource =
                  fileCount > 0
                    ? activeFileProblems
                    : filteredWsCount > 0
                      ? orderedWorkspaceProblems
                      : allWorkspaceProblems;
                const highestProblem = sevSource.reduce(
                  (best, cur) => (cur.severityRank < best.severityRank ? cur : best),
                  sevSource[0]
                );
                const highestSev = highestProblem?.diagnostic.severity;
                const sevColor =
                  highestSev === "critical"
                    ? "var(--sev-critical)"
                    : highestSev === "high"
                      ? "var(--sev-high)"
                      : highestSev === "medium"
                        ? "var(--sev-medium)"
                        : "var(--sev-low)";
                const isPeekRendered = problemPeekOpen && Boolean(activeTab.filePath);
                const countLabel =
                  fileCount > 0
                    ? `${fileCount}/${filteredWsCount}`
                    : filteredWsCount > 0
                      ? `${filteredWsCount}`
                      : `0/${allWorkspaceProblemsCount}`;
                const pillAriaLabel =
                  fileCount > 0
                    ? `Toggle inline diagnostic quick-fix peek (${fileCount} problem${fileCount === 1 ? "" : "s"} in file, ${filteredWsCount} in workspace, ${nextProblemKey})`
                    : filteredWsCount > 0
                      ? `Jump to next workspace problem (${filteredWsCount} in workspace, ${nextProblemKey})`
                      : `0 Critical or High problems (${allWorkspaceProblemsCount} total in workspace); activate to show all and jump (${nextProblemKey})`;
                return (
                  <button
                    ref={problemPeekBtnRef}
                    type="button"
                    className={`code-action-btn ${isPeekRendered ? "active" : ""}`}
                    aria-expanded={isPeekRendered}
                    aria-controls={isPeekRendered ? "editor-diagnostic-peek" : undefined}
                    aria-label={pillAriaLabel}
                    title={`Inline Diagnostic Peek & Cross-File Problem Navigation (${nextProblemKey} / ${prevProblemKey})`}
                    onClick={() => {
                      if (isPeekRendered) {
                        setProblemPeekOpen(false);
                        setConfirmIgnoreRule(false);
                        announce("Closed inline diagnostic quick-fix peek");
                      } else if (fileCount > 0 && activeTab.filePath) {
                        setGitHunkPeekOpen(false);
                        setFileHistoryOpen(false);
                        const initial =
                          activeFileProblems.find((o) => o.lineNumber === primaryCursorLine) ??
                          activeFileProblems[0];
                        if (initial) setActiveProblemId(initial.diagnostic.id);
                        setProblemPeekOpen(true);
                        announce("Opened inline diagnostic quick-fix peek");
                      } else {
                        jumpToWorkspaceProblemRef.current("next");
                      }
                    }}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 3,
                      flexShrink: 0,
                    }}
                  >
                    <ShieldAlert size={10} aria-hidden="true" color={sevColor} style={{ flexShrink: 0 }} />
                    <span>{countLabel}</span>
                  </button>
                );
              })()}
              <button
                type="button"
                className={`code-action-btn ${symbolOutlineOpen ? "gold" : ""}`}
                aria-haspopup="dialog"
                aria-expanded={symbolOutlineOpen}
                aria-controls={symbolOutlineOpen ? "symbol-outline-dialog" : undefined}
                aria-label={`Document symbol outline (${docSymbols.length} symbols, ${goToSymbolKey})`}
                title={`${activeSymbol ? `${activeSymbol.name} — ` : ""}Go to Symbol in File (${goToSymbolKey}) — ${docSymbols.length} symbol${docSymbols.length === 1 ? "" : "s"}`}
                onClick={() => setSymbolOutlineOpen(true)}
                style={{
                  maxWidth: "calc(132px * var(--ui-zoom, 1))",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 3,
                  flexShrink: 0,
                }}
              >
                <ListTree size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {activeSymbol ? activeSymbol.name : `${docSymbols.length}`}
                </span>
              </button>

              <button
                ref={editorViewBtnRef}
                type="button"
                className={`code-action-btn ${editorViewMenu || gitBlameOpen || fileHistoryOpen || isCurrentLineBookmarked ? "active" : ""}`}
                aria-haspopup="menu"
                aria-expanded={Boolean(editorViewMenu)}
                aria-label="Editor view and Git tools menu (Blame, History, Bookmarks, Word Wrap, Minimap)"
                title="Editor Tools & View Options (Blame, History, Bookmarks, Wrap, Minimap)"
                onClick={(e) => {
                  const rect = e.currentTarget.getBoundingClientRect();
                  setEditorViewMenu((prev) =>
                    prev ? null : { x: Math.max(8, rect.right - 210), y: rect.bottom + 4 }
                  );
                }}
                style={{ display: "inline-flex", alignItems: "center", gap: 3, flexShrink: 0 }}
              >
                <SlidersHorizontal size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>View</span>
              </button>
            </div>
          </div>

          {/* Inline Git Blame Attribution Bar */}
          {gitBlameOpen &&
            gitSummary.isRepo &&
            workspaceRoot &&
            activeTab.filePath &&
            resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, activeTab.filePath) && (() => {
              const blameRel = relativeToRoot(workspaceRoot, activeTab.filePath!).replace(/\\/g, "/");
              const blameIso = activeBlameLine ? formatBlameIsoDate(activeBlameLine.authorTime) : "";
              const blameRelTime = activeBlameLine ? formatRelativeBlameTime(activeBlameLine.authorTime) : "";
              return (
                <section
                  id="editor-git-blame-bar"
                  aria-label="Inline Git Blame attribution"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setGitBlameOpen(false);
                      announce("Closed inline Git Blame bar");
                      restoreFocusSafe(
                        () => editorViewBtnRef.current,
                        () => editorRef.current?.focus?.(),
                        { guardRef: workbenchMountedRef }
                      );
                    }
                  }}
                  style={{
                    padding: "4px 10px",
                    borderBottom: "1px solid var(--border-hairline)",
                    background: "var(--bg-surface)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                    flexShrink: 0,
                    maxHeight: "22%",
                    overflowY: "auto",
                  }}
                >
                  <div
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 6,
                      minWidth: 0,
                      flex: "1 1 min(calc(220px * var(--ui-zoom, 1)), 100%)",
                      flexWrap: "wrap",
                    }}
                  >
                    <Clock size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                    <span className="eyebrow" style={{ color: "var(--ink-primary)", flexShrink: 0 }}>
                      Blame · L{primaryCursorLine}
                    </span>
                    {gitBlameLoading ? (
                      <span role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        Loading attribution…
                      </span>
                    ) : gitBlameError ? (
                      <span
                        role="alert"
                        className="mono"
                        style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)", overflowWrap: "anywhere" }}
                      >
                        {gitBlameError}
                      </span>
                    ) : !isBlameFreshForActiveTab ? (
                      <span role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        Loading attribution…
                      </span>
                    ) : gitBlameLines.length === 0 ? (
                      <span role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        No Git blame history (untracked file or unborn HEAD)
                      </span>
                    ) : !activeBlameLine ? (
                      <span role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        Line {primaryCursorLine} has unsaved local edits
                      </span>
                    ) : (
                      <>
                        {activeBlameLine.uncommitted ? (
                          <span
                            className="mono"
                            title="Uncommitted working-tree edit (not yet in HEAD)"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--accent-gold)",
                              padding: "0 5px",
                              borderRadius: 3,
                              background: "var(--bg-canvas)",
                              border: "1px solid var(--border-hairline)",
                              flexShrink: 0,
                            }}
                          >
                            uncommitted
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="code-action-btn bordered mono"
                            aria-label={`Copy commit hash ${activeBlameLine.shortHash}`}
                            title={`Copy full commit hash (${activeBlameLine.hash})`}
                            onClick={() => {
                              void copyTextToClipboard(activeBlameLine.hash).then((ok) => {
                                if (!workbenchMountedRef.current) return;
                                pushToast(
                                  ok ? "info" : "error",
                                  ok ? `Copied commit hash ${activeBlameLine.shortHash}` : "Clipboard write failed"
                                );
                                if (ok) {
                                  announce(`Copied commit hash ${activeBlameLine.shortHash} to clipboard`, "verbose");
                                }
                              });
                            }}
                            style={{ flexShrink: 0 }}
                          >
                            <Copy size={9} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>{activeBlameLine.shortHash}</span>
                          </button>
                        )}
                        <span
                          className="mono"
                          title={activeBlameLine.author}
                          style={{
                            fontSize: "var(--fs-2xs)",
                            fontWeight: 600,
                            color: "var(--ink-primary)",
                            maxWidth: "min(calc(140px * var(--ui-zoom, 1)), 100%)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            flexShrink: 0,
                          }}
                        >
                          {activeBlameLine.author}
                        </span>
                        {!activeBlameLine.uncommitted && (
                          <span
                            className="mono"
                            title={blameIso || blameRelTime}
                            style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}
                          >
                            {blameRelTime}
                            {blameIso ? ` (${blameIso})` : ""}
                          </span>
                        )}
                        {activeBlameLine.summary && (
                          <span
                            title={activeBlameLine.summary}
                            style={{
                              fontSize: "var(--fs-xs)",
                              color: "var(--ink-secondary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              minWidth: 0,
                              flex: "1 1 min(calc(120px * var(--ui-zoom, 1)), 100%)",
                            }}
                          >
                            {activeBlameLine.summary}
                          </span>
                        )}
                        {activeTab.dirty && (
                          <span
                            className="mono"
                            title="File has unsaved buffer changes; save to refresh disk blame"
                            style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-medium)", flexShrink: 0 }}
                          >
                            (unsaved)
                          </span>
                        )}
                        {gitBlameTruncated && (
                          <span
                            className="mono"
                            title="Blame output reached safety cap (4 MiB / 20,000 lines)"
                            style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-medium)", flexShrink: 0 }}
                          >
                            (partial)
                          </span>
                        )}
                      </>
                    )}
                  </div>

                  <div
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 4,
                      flexWrap: "wrap",
                      flexShrink: 0,
                      maxWidth: "100%",
                      minWidth: 0,
                    }}
                  >
                    {isBlameFreshForActiveTab && gitBlameSummary.uniqueCommits > 0 && (
                      <span
                        className="mono"
                        title={[
                          ...gitBlameSummary.topAuthors.map(
                            (a) => `${a.author}: ${a.lines} line${a.lines === 1 ? "" : "s"}`
                          ),
                          ...(gitBlameSummary.uncommittedLines > 0
                            ? [
                                `Uncommitted: ${gitBlameSummary.uncommittedLines} line${
                                  gitBlameSummary.uncommittedLines === 1 ? "" : "s"
                                }`,
                              ]
                            : []),
                        ].join(" · ")}
                        style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}
                      >
                        {gitBlameSummary.uniqueCommits} commit{gitBlameSummary.uniqueCommits === 1 ? "" : "s"}
                      </span>
                    )}
                    {isBlameFreshForActiveTab && activeBlameLine && !activeBlameLine.uncommitted && (
                      <button
                        ref={gitBlameCompareBtnRef}
                        type="button"
                        className="code-action-btn bordered"
                        disabled={loadingRevHash !== null}
                        aria-label={`Compare ${activeTab.title} against commit ${activeBlameLine.shortHash}`}
                        title={`Compare live buffer against ${activeBlameLine.shortHash} (${activeBlameLine.filePathAtCommit})`}
                        onClick={() =>
                          void handleCompareTabWithCommit(
                            {
                              hash: activeBlameLine.hash,
                              shortHash: activeBlameLine.shortHash,
                              author: activeBlameLine.author,
                              relativeTime: blameRelTime || blameIso,
                              subject: activeBlameLine.summary,
                              filePathAtCommit: activeBlameLine.filePathAtCommit || blameRel,
                            },
                            "blame"
                          )
                        }
                      >
                        <FileDiff size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>{loadingRevHash === activeBlameLine.hash ? "Loading…" : "Compare"}</span>
                      </button>
                    )}
                    {isBlameFreshForActiveTab && activeBlameLine && (
                      <button
                        type="button"
                        className="code-action-btn bordered gold"
                        aria-label={`Attach Git Blame context for ${blameRel} line ${activeBlameLine.line} to Agent Dock`}
                        title="Attach quarantined @BLAME commit attribution and draft regression review in Agent Dock"
                        onClick={() => {
                          const contentLines = (activeTab.content ?? "").replace(/\r\n?/g, "\n").split("\n");
                          const snippet = contentLines[activeBlameLine.line - 1] ?? "";
                          const safeDraftPath = blameRel
                            .replace(/[\u0000-\u001f\u007f-\u009f]/g, "")
                            .replace(/`/g, "'");
                          attachContextChip({
                            id: `blame:${blameRel}:${activeBlameLine.line}`,
                            kind: "file",
                            label: `@BLAME ${pathBasename(blameRel)}:${activeBlameLine.line} (${activeBlameLine.shortHash})`,
                            detail: `${activeBlameLine.author} · ${activeBlameLine.summary || "Uncommitted"}`,
                            payload: formatBlameAgentContext(blameRel, activeBlameLine, snippet),
                          });
                          seedComposerDraft(
                            `Inspect the attached @BLAME attribution for \`${safeDraftPath}:${activeBlameLine.line}\` (${activeBlameLine.uncommitted ? "uncommitted edit" : `commit ${activeBlameLine.shortHash}`}). Explain why this line was written and check for logic bugs, edge cases, or security regressions.`
                          );
                          focusAgentStage();
                          pushToast("info", `Attached @BLAME (${activeBlameLine.shortHash}) to Agent`);
                          announce(`Attached Git Blame attribution for line ${activeBlameLine.line} to Agent`);
                        }}
                      >
                        <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>@BLAME</span>
                      </button>
                    )}
                    <button
                      ref={gitBlameRefreshBtnRef}
                      type="button"
                      className="icon-btn"
                      disabled={gitBlameLoading}
                      aria-label="Refresh Git Blame attribution"
                      title="Refresh Git Blame"
                      onClick={() => {
                        if (activeTab.filePath) {
                          void loadFileGitBlame(activeTab.id, activeTab.filePath, { manual: true });
                        }
                      }}
                      style={{
                        width: "calc(20px * var(--ui-zoom, 1))",
                        height: "calc(20px * var(--ui-zoom, 1))",
                        flexShrink: 0,
                      }}
                    >
                      <RefreshCw size={10} aria-hidden="true" className={gitBlameLoading ? "spin" : ""} />
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Close Git Blame attribution bar"
                      title="Close Git Blame (Esc)"
                      onClick={() => {
                        setGitBlameOpen(false);
                        announce("Closed inline Git Blame bar");
                        restoreFocusSafe(
                          () => editorViewBtnRef.current,
                          () => editorRef.current?.focus?.(),
                          { guardRef: workbenchMountedRef }
                        );
                      }}
                      style={{
                        width: "calc(20px * var(--ui-zoom, 1))",
                        height: "calc(20px * var(--ui-zoom, 1))",
                        flexShrink: 0,
                      }}
                    >
                      <X size={10} aria-hidden="true" />
                    </button>
                  </div>
                </section>
              );
            })()}

          {/* Inline Git Change Navigation & Surgical Hunk Peek Bar */}
          {gitHunkPeekOpen &&
            gitSummary.isRepo &&
            workspaceRoot &&
            activeTab.filePath &&
            resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, activeTab.filePath) &&
            (() => {
              const hunkRel = relativeToRoot(workspaceRoot, activeTab.filePath).replace(/\\/g, "/");
              const hunks = gitDiffHunksResult.hunks;
              const MAX_PREVIEW_LINES = 120;
              type PreviewRow = { kind: "ctx" | "del" | "add"; text: string };
              const previewRows: PreviewRow[] = activeGitHunk
                ? [
                    ...activeGitHunk.beforeContext.map((text) => ({ kind: "ctx" as const, text })),
                    ...activeGitHunk.removedLines.map((text) => ({ kind: "del" as const, text })),
                    ...activeGitHunk.addedLines.map((text) => ({ kind: "add" as const, text })),
                    ...activeGitHunk.afterContext.map((text) => ({ kind: "ctx" as const, text })),
                  ]
                : [];
              const hiddenPreviewCount = Math.max(0, previewRows.length - MAX_PREVIEW_LINES);
              const visiblePreviewRows =
                hiddenPreviewCount > 0 ? previewRows.slice(0, MAX_PREVIEW_LINES) : previewRows;
              return (
                <section
                  id="editor-git-hunk-peek"
                  aria-label={`Inline Git Hunk diff peek for ${activeTab.title}`}
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setGitHunkPeekOpen(false);
                      announce("Closed inline Git Hunk diff peek");
                      restoreFocusSafe(
                        () => gitHunkBtnRef.current,
                        () => editorRef.current?.focus?.(),
                        { guardRef: workbenchMountedRef }
                      );
                    }
                  }}
                  style={{
                    borderBottom: "1px solid var(--border-hairline)",
                    background: "var(--bg-surface)",
                    display: "flex",
                    flexDirection: "column",
                    flexShrink: 0,
                    maxHeight: "34%",
                    minHeight: 0,
                    overflow: "hidden",
                  }}
                >
                  <div
                    style={{
                      padding: "4px 10px",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      flexWrap: "wrap",
                      flexShrink: 0,
                      borderBottom:
                        isHunkHeadFresh && activeGitHunk ? "1px solid var(--border-hairline)" : "none",
                    }}
                  >
                    <div
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        minWidth: 0,
                        flex: "1 1 min(calc(200px * var(--ui-zoom, 1)), 100%)",
                        flexWrap: "wrap",
                      }}
                    >
                      <GitCompare size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                      <span className="eyebrow" style={{ color: "var(--ink-primary)", flexShrink: 0 }}>
                        Git Hunks
                      </span>
                      {gitHunkLoading || (!isHunkHeadFresh && !gitHunkError) ? (
                        <span role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                          Loading HEAD revision…
                        </span>
                      ) : gitHunkError ? (
                        <span
                          role="alert"
                          className="mono"
                          style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)", overflowWrap: "anywhere" }}
                        >
                          {gitHunkError}
                        </span>
                      ) : hunks.length === 0 || !activeGitHunk ? (
                        <span role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                          Working buffer matches HEAD (0 changes)
                        </span>
                      ) : (
                        <>
                          <span
                            className="mono"
                            style={{ fontSize: "var(--fs-2xs)", fontWeight: 600, color: "var(--ink-primary)", flexShrink: 0 }}
                          >
                            Change {clampedGitHunkIdx + 1}/{hunks.length} · L{activeGitHunk.newStart}
                          </span>
                          <span
                            className="mono"
                            style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-ok)", flexShrink: 0 }}
                            title={`${gitDiffHunksResult.totalAdded} total added line${gitDiffHunksResult.totalAdded === 1 ? "" : "s"} in file`}
                          >
                            +{activeGitHunk.addedLines.length}
                          </span>
                          <span
                            className="mono"
                            style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)", flexShrink: 0 }}
                            title={`${gitDiffHunksResult.totalRemoved} total removed line${gitDiffHunksResult.totalRemoved === 1 ? "" : "s"} in file`}
                          >
                            -{activeGitHunk.removedLines.length}
                          </span>
                          <span
                            className="mono"
                            title={activeGitHunk.header}
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-muted)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              maxWidth: "min(calc(160px * var(--ui-zoom, 1)), 100%)",
                            }}
                          >
                            {activeGitHunk.header}
                          </span>
                          {!gitDiffHunksResult.exact && (
                            <span
                              className="mono"
                              title="Large diff exceeded exact LCS cell budget; grouped as a single region"
                              style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-medium)", flexShrink: 0 }}
                            >
                              (coarse)
                            </span>
                          )}
                        </>
                      )}
                    </div>

                    <div
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 4,
                        flexWrap: "wrap",
                        flexShrink: 0,
                        maxWidth: "100%",
                        minWidth: 0,
                      }}
                    >
                      {isHunkHeadFresh && hunks.length > 0 && activeGitHunk && (
                        <>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label={`Previous Git change (${prevGitChangeKey})`}
                            title={`Previous Git Change (${prevGitChangeKey})`}
                            onClick={() => jumpToGitHunkRef.current("prev")}
                            style={{
                              width: "calc(20px * var(--ui-zoom, 1))",
                              height: "calc(20px * var(--ui-zoom, 1))",
                              flexShrink: 0,
                            }}
                          >
                            <ChevronUp size={11} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label={`Next Git change (${nextGitChangeKey})`}
                            title={`Next Git Change (${nextGitChangeKey})`}
                            onClick={() => jumpToGitHunkRef.current("next")}
                            style={{
                              width: "calc(20px * var(--ui-zoom, 1))",
                              height: "calc(20px * var(--ui-zoom, 1))",
                              flexShrink: 0,
                            }}
                          >
                            <ChevronDown size={11} aria-hidden="true" />
                          </button>
                          <button
                            ref={gitHunkRevertBtnRef}
                            type="button"
                            className="code-action-btn danger bordered"
                            aria-label={`Revert Git change ${clampedGitHunkIdx + 1} at line ${activeGitHunk.newStart}`}
                            title={`Surgically revert only this hunk in the editor buffer (${isMacPlatform() ? "⌘Z" : "Ctrl+Z"} to undo)`}
                            onClick={handleRevertActiveGitHunk}
                          >
                            <RotateCcw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Revert Hunk</span>
                          </button>
                          <button
                            type="button"
                            className="code-action-btn bordered"
                            aria-label={`Copy unified patch for Git change ${clampedGitHunkIdx + 1}`}
                            title="Copy unified diff patch for this hunk"
                            onClick={() => {
                              const patch = formatGitHunkPatch(hunkRel, activeGitHunk);
                              void copyTextToClipboard(patch).then((ok) => {
                                if (!workbenchMountedRef.current) return;
                                pushToast(
                                  ok ? "info" : "error",
                                  ok ? `Copied patch for hunk ${clampedGitHunkIdx + 1}/${hunks.length}` : "Clipboard write failed"
                                );
                                if (ok) {
                                  announce(`Copied Git hunk ${clampedGitHunkIdx + 1} patch to clipboard`, "verbose");
                                }
                              });
                            }}
                          >
                            <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Patch</span>
                          </button>
                          <button
                            type="button"
                            className="code-action-btn bordered gold"
                            aria-label={`Attach Git hunk ${clampedGitHunkIdx + 1} at line ${activeGitHunk.newStart} to Agent Dock`}
                            title="Attach quarantined @HUNK unified diff to Agent Dock for focused review"
                            onClick={() => {
                              const safeDraftPath = hunkRel
                                .replace(/[\u0000-\u001f\u007f-\u009f]/g, "")
                                .replace(/`/g, "'");
                              attachContextChip({
                                id: `hunk:${hunkRel}:${activeGitHunk.newStart}`,
                                kind: "file",
                                label: `@HUNK ${pathBasename(hunkRel)}:L${activeGitHunk.newStart} (+${activeGitHunk.addedLines.length}/-${activeGitHunk.removedLines.length})`,
                                detail: `${activeGitHunk.header} (${clampedGitHunkIdx + 1}/${hunks.length})`,
                                payload: formatGitHunkAgentContext(hunkRel, activeGitHunk, hunks.length),
                              });
                              seedComposerDraft(
                                `Review the attached @HUNK diff in \`${safeDraftPath}:${activeGitHunk.newStart}\` (${activeGitHunk.kind}, +${activeGitHunk.addedLines.length}/-${activeGitHunk.removedLines.length}). Check for logic bugs, edge cases, regressions, or security issues.`
                              );
                              focusAgentStage();
                              pushToast("info", `Attached @HUNK (${clampedGitHunkIdx + 1}/${hunks.length}) to Agent`);
                              announce(`Attached Git hunk ${clampedGitHunkIdx + 1} to Agent`);
                            }}
                          >
                            <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>@HUNK</span>
                          </button>
                        </>
                      )}
                      <button
                        ref={gitHunkRefreshBtnRef}
                        type="button"
                        className="icon-btn"
                        disabled={gitHunkLoading}
                        aria-label="Refresh Git HEAD baseline for hunks"
                        title="Refresh HEAD Revision"
                        onClick={() => {
                          if (activeTab.filePath) {
                            void loadFileGitHeadForHunks(activeTab.id, activeTab.filePath, { manual: true });
                          }
                        }}
                        style={{
                          width: "calc(20px * var(--ui-zoom, 1))",
                          height: "calc(20px * var(--ui-zoom, 1))",
                          flexShrink: 0,
                        }}
                      >
                        <RefreshCw size={10} aria-hidden="true" className={gitHunkLoading ? "spin" : ""} />
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label="Close inline Git Hunk diff peek"
                        title="Close Hunk Peek (Esc)"
                        onClick={() => {
                          setGitHunkPeekOpen(false);
                          announce("Closed inline Git Hunk diff peek");
                          restoreFocusSafe(
                            () => gitHunkBtnRef.current,
                            () => editorRef.current?.focus?.(),
                            { guardRef: workbenchMountedRef }
                          );
                        }}
                        style={{
                          width: "calc(20px * var(--ui-zoom, 1))",
                          height: "calc(20px * var(--ui-zoom, 1))",
                          flexShrink: 0,
                        }}
                      >
                        <X size={10} aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  {isHunkHeadFresh && activeGitHunk && (
                    <div
                      className="mono selectable"
                      tabIndex={0}
                      role="region"
                      aria-label={`Unified diff preview for hunk ${clampedGitHunkIdx + 1} of ${hunks.length}`}
                      style={{
                        flex: 1,
                        minHeight: 0,
                        maxHeight: "calc(132px * var(--ui-zoom, 1))",
                        overflowY: "auto",
                        padding: "2px 0",
                        background: "var(--bg-canvas)",
                        fontSize: "var(--fs-2xs)",
                        lineHeight: 1.45,
                      }}
                    >
                      {visiblePreviewRows.map((row, rIdx) => {
                        const prefix = row.kind === "del" ? "-" : row.kind === "add" ? "+" : " ";
                        const prefixColor =
                          row.kind === "del"
                            ? "var(--sev-critical)"
                            : row.kind === "add"
                              ? "var(--sev-ok)"
                              : "var(--ink-muted)";
                        const textColor =
                          row.kind === "ctx" ? "var(--ink-secondary)" : "var(--ink-primary)";
                        const bg =
                          row.kind === "del"
                            ? "color-mix(in srgb, var(--sev-critical) 11%, var(--bg-canvas))"
                            : row.kind === "add"
                              ? "color-mix(in srgb, var(--sev-ok) 11%, var(--bg-canvas))"
                              : "transparent";
                        return (
                          <div
                            key={rIdx}
                            style={{
                              padding: "0 10px",
                              background: bg,
                              color: textColor,
                              whiteSpace: "pre-wrap",
                              overflowWrap: "anywhere",
                            }}
                          >
                            <span
                              style={{
                                color: prefixColor,
                                fontWeight: row.kind === "ctx" ? 400 : 700,
                                marginRight: 6,
                                userSelect: "none",
                              }}
                            >
                              {prefix}
                            </span>
                            {row.text}
                          </div>
                        );
                      })}
                      {hiddenPreviewCount > 0 && (
                        <div
                          style={{
                            padding: "2px 10px",
                            color: "var(--ink-muted)",
                            borderTop: "1px solid var(--border-hairline)",
                          }}
                        >
                          … {hiddenPreviewCount} more line{hiddenPreviewCount === 1 ? "" : "s"} hidden — copy Patch or open Diff tab for full hunk
                        </div>
                      )}
                    </div>
                  )}
                </section>
              );
            })()}

          {/* Sticky Inline Diagnostic Quick-Fix Peek Bar (Alt+F8 / Alt+Shift+F8) */}
          {problemPeekOpen &&
            activeTab.filePath &&
            workspaceRoot &&
            (() => {
              const item = resolvedActiveProblem;
              const diag = item?.diagnostic ?? null;
              const canIgnoreRule = Boolean(
                item && buildWorkspaceIgnoreEntry(item.diagnostic.ruleId, item.relativePath)
              );
              const canSuppressInline = Boolean(
                item &&
                  buildSastIgnoreEdit(
                    activeTab.language,
                    activeTab.filePath,
                    item.diagnostic.ruleId,
                    ""
                  )
              );
              const isConfirmingIgnore = Boolean(confirmIgnoreRule && item && canIgnoreRule);
              const sevClass =
                diag?.severity === "critical"
                  ? "sev-critical"
                  : diag?.severity === "high"
                    ? "sev-high"
                    : diag?.severity === "medium"
                      ? "sev-medium"
                      : diag?.severity === "low"
                        ? "sev-low"
                        : "sev-info";
              const closeProblemPeek = () => {
                setProblemPeekOpen(false);
                setConfirmIgnoreRule(false);
                announce("Closed inline diagnostic quick-fix peek");
                restoreFocusSafe(
                  () => problemPeekBtnRef.current,
                  () => editorRef.current?.focus?.(),
                  { guardRef: workbenchMountedRef }
                );
              };
              return (
                <section
                  id="editor-diagnostic-peek"
                  aria-label={`Inline diagnostic quick-fix peek for ${activeTab.title}`}
                  style={{
                    borderBottom: "1px solid var(--border-hairline)",
                    background: "var(--bg-elevated)",
                    display: "flex",
                    flexDirection: "column",
                    maxHeight: "36%",
                    minHeight: 0,
                    overflow: "hidden",
                    flexShrink: 0,
                  }}
                >
                  <div
                    style={{
                      padding: "5px 10px",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      flexWrap: "wrap",
                      flexShrink: 0,
                      borderBottom: item ? "1px solid var(--border-hairline)" : "none",
                    }}
                  >
                    <div
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        flexWrap: "wrap",
                        minWidth: 0,
                        flex: "1 1 min(calc(200px * var(--ui-zoom, 1)), 100%)",
                      }}
                    >
                      <ShieldAlert
                        size={12}
                        aria-hidden="true"
                        color={
                          diag?.severity === "critical"
                            ? "var(--sev-critical)"
                            : diag?.severity === "high"
                              ? "var(--sev-high)"
                              : diag?.severity === "medium"
                                ? "var(--sev-medium)"
                                : diag
                                  ? "var(--sev-low)"
                                  : "var(--accent-gold)"
                        }
                        style={{ flexShrink: 0 }}
                      />
                      {item && diag ? (
                        <>
                          <span className={`sev-badge ${sevClass}`}>
                            {diag.severity.toUpperCase()}
                          </span>
                          <span
                            className="mono"
                            style={{
                              fontSize: "var(--fs-xs)",
                              fontWeight: 600,
                              color: "var(--ink-primary)",
                              flexShrink: 0,
                            }}
                          >
                            {diag.ruleId}
                          </span>
                          {diag.cwe && (
                            <span
                              className="mono"
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--ink-secondary)",
                                flexShrink: 0,
                              }}
                            >
                              {diag.cwe}
                            </span>
                          )}
                          <span
                            className="mono"
                            title={`Problem ${resolvedActiveProblemFileIdx + 1} of ${activeFileProblems.length} in file, ${resolvedActiveProblemWorkspaceIdx + 1} of ${orderedWorkspaceProblems.length} in workspace`}
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-muted)",
                              flexShrink: 0,
                            }}
                          >
                            <span aria-hidden="true">
                              {resolvedActiveProblemFileIdx + 1}/{activeFileProblems.length} in file ·{" "}
                              {resolvedActiveProblemWorkspaceIdx + 1}/{orderedWorkspaceProblems.length} ws
                            </span>
                            <span className="sr-only">
                              Problem {resolvedActiveProblemFileIdx + 1} of {activeFileProblems.length} in file,{" "}
                              {resolvedActiveProblemWorkspaceIdx + 1} of {orderedWorkspaceProblems.length} in workspace
                            </span>
                          </span>
                        </>
                      ) : (
                        <span
                          role="status"
                          style={{
                            fontSize: "var(--fs-xs)",
                            color: "var(--ink-secondary)",
                            minWidth: 0,
                            overflowWrap: "anywhere",
                          }}
                        >
                          {orderedWorkspaceProblems.length > 0
                            ? `No ${problemSeverityFilter === "high+" ? "Critical/High " : ""}problems in ${activeTab.title} (${orderedWorkspaceProblems.length} in workspace)`
                            : problemSeverityFilter === "high+" && allWorkspaceProblemsCount > 0
                              ? `No Critical/High problems (${allWorkspaceProblemsCount} lower-severity in workspace)`
                              : "No active problems in workspace"}
                        </span>
                      )}
                    </div>

                    <div
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 4,
                        flexWrap: "wrap",
                        flexShrink: 0,
                        maxWidth: "100%",
                        minWidth: 0,
                      }}
                    >
                      <button
                        type="button"
                        className={`code-action-btn bordered ${problemSeverityFilter === "high+" ? "active" : ""}`}
                        aria-pressed={problemSeverityFilter === "high+"}
                        aria-label={
                          problemSeverityFilter === "high+"
                            ? "Showing Critical and High problems only; switch to all severities"
                            : "Showing all severities; filter to Critical and High only"
                        }
                        title="Toggle problem navigation filter between All severities and Critical/High only"
                        onClick={() => {
                          const next: ProblemSeverityFilter =
                            problemSeverityFilter === "all" ? "high+" : "all";
                          setProblemSeverityFilter(next);
                          announce(
                            next === "high+"
                              ? "Filtered problem navigation to Critical and High only"
                              : "Showing all workspace problem severities",
                            "verbose"
                          );
                        }}
                      >
                        <span>{problemSeverityFilter === "high+" ? "High+" : "All"}</span>
                      </button>

                      {orderedWorkspaceProblems.length > 0 && (
                        <>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label={`Previous workspace problem (${prevProblemKey})`}
                            title={`Previous Workspace Problem (${prevProblemKey})`}
                            onClick={() => jumpToWorkspaceProblemRef.current("prev")}
                            style={{
                              width: "calc(20px * var(--ui-zoom, 1))",
                              height: "calc(20px * var(--ui-zoom, 1))",
                              flexShrink: 0,
                            }}
                          >
                            <ChevronUp size={11} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label={`Next workspace problem (${nextProblemKey})`}
                            title={`Next Workspace Problem (${nextProblemKey})`}
                            onClick={() => jumpToWorkspaceProblemRef.current("next")}
                            style={{
                              width: "calc(20px * var(--ui-zoom, 1))",
                              height: "calc(20px * var(--ui-zoom, 1))",
                              flexShrink: 0,
                            }}
                          >
                            <ChevronDown size={11} aria-hidden="true" />
                          </button>
                        </>
                      )}

                      {item && diag && (
                        <>
                          <button
                            type="button"
                            className="code-action-btn bordered gold"
                            aria-label={`Fix ${diag.ruleId} at line ${item.lineNumber} with Agent Dock`}
                            title="Attach quarantined @SAST diagnostic to Agent Dock and seed defensive fix prompt"
                            onClick={() => {
                              const safeRel = item.relativePath
                                .replace(/[\u0000-\u001f\u007f-\u009f]/g, "")
                                .replace(/`/g, "'");
                              const safeRule = (diag.ruleId || "SAST")
                                .replace(/[\u0000-\u001f\u007f-\u009f]/g, "")
                                .replace(/`/g, "'");
                              const bufLines = (activeTab.content ?? "").replace(/\r\n?/g, "\n").split("\n");
                              const snippetStart = Math.max(0, item.lineNumber - 3);
                              const snippetEnd = Math.min(bufLines.length, item.lineNumber + 3);
                              const liveSnippet = bufLines
                                .slice(snippetStart, snippetEnd)
                                .map((l, idx) => `${snippetStart + idx + 1}: ${l}`)
                                .join("\n");
                              attachContextChip({
                                id: `sast:${item.relativePath}:${item.lineNumber}`,
                                kind: "file",
                                label: `@SAST ${safeRule} ${item.basename}:L${item.lineNumber}`,
                                detail: `${diag.severity.toUpperCase()} · ${diag.title}`,
                                payload: formatDiagnosticAgentContext(diag, item.relativePath, liveSnippet),
                              });
                              seedComposerDraft(
                                `Fix the attached @SAST finding (${safeRule}) in \`${safeRel}:${item.lineNumber}\` with a minimal, defensive patch while preserving existing behavior and tests.`
                              );
                              focusAgentStage();
                              pushToast("success", `Seeded @SAST fix for ${safeRule} in Agent`);
                              announce(`Seeded defensive fix for ${safeRule} in Agent`);
                            }}
                          >
                            <Wrench size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Fix issue</span>
                          </button>

                          {canSuppressInline && (
                            <button
                              type="button"
                              className="code-action-btn bordered"
                              aria-label={`Insert inline abliterated-ignore suppression for ${diag.ruleId} at line ${item.lineNumber}`}
                              title={`Insert syntax-safe inline abliterated-ignore comment (${isMacPlatform() ? "⌘Z" : "Ctrl+Z"} to undo)`}
                              onClick={handleSuppressActiveProblemInline}
                            >
                              <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                              <span>Suppress</span>
                            </button>
                          )}

                          {canIgnoreRule && (
                            <button
                              ref={problemIgnoreRuleBtnRef}
                              type="button"
                              className={`code-action-btn bordered ${isConfirmingIgnore ? "danger" : ""}`}
                              disabled={ignoringRuleBusy}
                              aria-expanded={isConfirmingIgnore}
                              aria-controls={isConfirmingIgnore ? "editor-problem-ignore-confirm" : undefined}
                              aria-label={`Add ${diag.ruleId} for ${item.relativePath} to .abliteratedignore`}
                              title="Add scoped rule suppression to workspace .abliteratedignore"
                              onClick={() => setConfirmIgnoreRule((v) => !v)}
                            >
                              <span>{ignoringRuleBusy ? "Saving…" : ".abliteratedignore"}</span>
                            </button>
                          )}

                          <button
                            type="button"
                            className="code-action-btn bordered"
                            aria-label={`Promote ${diag.ruleId} to structured security finding`}
                            title="Promote this diagnostic into the Engagement Findings ledger"
                            onClick={() => {
                              const created = useWorkbenchStore.getState().promoteSastToFinding(diag);
                              const msg = `Promoted ${diag.ruleId} to Finding ${created.id.toUpperCase()}`;
                              pushToast("success", msg);
                              announce(msg);
                            }}
                          >
                            <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Promote</span>
                          </button>
                        </>
                      )}

                      <button
                        type="button"
                        className="icon-btn"
                        aria-label="Close inline diagnostic quick-fix peek (Escape)"
                        title="Close Inline Diagnostic Peek (Esc)"
                        onClick={closeProblemPeek}
                        style={{
                          width: "calc(20px * var(--ui-zoom, 1))",
                          height: "calc(20px * var(--ui-zoom, 1))",
                          flexShrink: 0,
                        }}
                      >
                        <X size={11} aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  {isConfirmingIgnore && item && diag && (
                    <div
                      id="editor-problem-ignore-confirm"
                      role="alert"
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          e.nativeEvent.stopPropagation();
                          setConfirmIgnoreRule(false);
                          restoreFocusSafe(
                            () => problemIgnoreRuleBtnRef.current,
                            () => problemPeekBtnRef.current,
                            { guardRef: workbenchMountedRef }
                          );
                        }
                      }}
                      style={{
                        padding: "5px 10px",
                        borderBottom: "1px solid var(--border-hairline)",
                        background: "color-mix(in srgb, var(--sev-medium) 12%, var(--bg-elevated))",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        flexWrap: "wrap",
                        flexShrink: 0,
                        fontSize: "var(--fs-2xs)",
                      }}
                    >
                      <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                        Add scoped suppression{" "}
                        <code className="mono">{buildWorkspaceIgnoreEntry(diag.ruleId, item.relativePath)}</code> to{" "}
                        <code className="mono">.abliteratedignore</code>?
                      </span>
                      <div
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 4,
                          flexShrink: 0,
                          flexWrap: "wrap",
                          maxWidth: "100%",
                        }}
                      >
                        <button
                          type="button"
                          className="code-action-btn bordered"
                          autoFocus
                          disabled={ignoringRuleBusy}
                          onClick={() => {
                            setConfirmIgnoreRule(false);
                            restoreFocusSafe(
                              () => problemIgnoreRuleBtnRef.current,
                              () => problemPeekBtnRef.current,
                              { guardRef: workbenchMountedRef }
                            );
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="code-action-btn bordered danger"
                          disabled={ignoringRuleBusy}
                          onClick={() => void handleIgnoreActiveProblemRule()}
                        >
                          Confirm Ignore
                        </button>
                      </div>
                    </div>
                  )}

                  {item && diag && (
                    <div
                      tabIndex={0}
                      role="region"
                      aria-label={`Diagnostic details for ${diag.ruleId} at line ${item.lineNumber}`}
                      style={{
                        padding: "6px 10px",
                        background: "var(--bg-canvas)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 3,
                        fontSize: "var(--fs-xs)",
                        flex: 1,
                        minHeight: 0,
                        maxHeight: "calc(120px * var(--ui-zoom, 1))",
                        overflowY: "auto",
                      }}
                    >
                      <div
                        style={{
                          color: "var(--ink-primary)",
                          fontWeight: 600,
                          overflowWrap: "anywhere",
                          lineHeight: 1.35,
                        }}
                      >
                        {diag.title}
                        <span
                          className="mono"
                          style={{
                            marginLeft: 6,
                            fontSize: "var(--fs-2xs)",
                            fontWeight: 400,
                            color: "var(--ink-muted)",
                          }}
                        >
                          {item.relativePath}:{item.lineNumber}:{item.column}
                          {diag.scanner ? ` · ${diag.scanner}` : ""}
                        </span>
                      </div>
                      {diag.remediation && (
                        <div
                          style={{
                            color: "var(--ink-secondary)",
                            fontSize: "var(--fs-2xs)",
                            overflowWrap: "anywhere",
                            lineHeight: 1.4,
                          }}
                        >
                          {diag.remediation}
                        </div>
                      )}
                    </div>
                  )}
                </section>
              );
            })()}

          {/* Per-File Git Commit History & Revision Compare Drawer */}
          {fileHistoryOpen && activeTab.filePath && (() => {
            const currentRel =
              workspaceRoot && activeTab.filePath
                ? relativeToRoot(workspaceRoot, activeTab.filePath).replace(/\\/g, "/")
                : activeTab.title;
            const closeFileHistory = () => {
              setFileHistoryOpen(false);
              restoreFocusSafe(
                () => editorViewBtnRef.current,
                () => editorRef.current?.focus?.()
              );
            };
            return (
              <section
                id="editor-file-history-panel"
                aria-label={`Git commit history for ${activeTab.title}`}
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    closeFileHistory();
                  }
                }}
                style={{
                  borderBottom: "1px solid var(--border-strong)",
                  background: "var(--bg-surface)",
                  display: "flex",
                  flexDirection: "column",
                  maxHeight: "38%",
                  minHeight: 0,
                  flexShrink: 0,
                }}
              >
                <div
                  className="scroll-strip"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "nowrap",
                    overflowX: "auto",
                    padding: "4px 10px",
                    borderBottom: "1px solid var(--border-hairline)",
                    background: "var(--bg-elevated)",
                    flexShrink: 0,
                  }}
                >
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0, whiteSpace: "nowrap" }}>
                    <History size={11} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                    <span className="mono" style={{ fontSize: "var(--fs-xs)", fontWeight: 600, color: "var(--ink-primary)" }}>
                      Git File History
                    </span>
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      ({fileHistoryLoading ? "loading…" : `${fileHistoryEntries.length} commit${fileHistoryEntries.length === 1 ? "" : "s"}`})
                    </span>
                  </div>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                    <button
                      ref={fileHistoryRefreshBtnRef}
                      type="button"
                      className="code-action-btn bordered"
                      disabled={fileHistoryLoading}
                      onClick={() => void loadFileGitHistory(activeTab.id, activeTab.filePath!)}
                      title="Refresh file Git history"
                    >
                      <RefreshCw size={10} aria-hidden="true" className={fileHistoryLoading ? "spin" : ""} style={{ flexShrink: 0 }} />
                      <span>Refresh</span>
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
                      aria-label="Close file Git history"
                      title="Close Git history (Esc)"
                      onClick={closeFileHistory}
                    >
                      <X size={10} aria-hidden="true" />
                    </button>
                  </div>
                </div>
                <div
                  style={{
                    flex: 1,
                    minHeight: 0,
                    maxHeight: "calc(168px * var(--ui-zoom, 1))",
                    overflowY: "auto",
                    display: "flex",
                    flexDirection: "column",
                  }}
                >
                  {fileHistoryLoading ? (
                    <div role="status" className="mono" style={{ padding: "8px 10px", fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      Loading commit history for {activeTab.title}…
                    </div>
                  ) : fileHistoryError ? (
                    <div role="alert" className="mono" style={{ padding: "8px 10px", fontSize: "var(--fs-xs)", color: "var(--sev-critical)" }}>
                      {fileHistoryError}
                    </div>
                  ) : fileHistoryEntries.length === 0 ? (
                    <div role="status" className="mono" style={{ padding: "8px 10px", fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      No Git commits found for {activeTab.title} yet (untracked or unborn branch).
                    </div>
                  ) : (
                    fileHistoryEntries.map((entry, idx) => {
                      const renamedFrom =
                        entry.filePathAtCommit && entry.filePathAtCommit !== currentRel
                          ? entry.filePathAtCommit
                          : null;
                      const isBusyRev = loadingRevHash === entry.hash;
                      return (
                        <div
                          key={`${entry.hash}:${idx}`}
                          style={{
                            display: "flex",
                            alignItems: "center",
                            gap: 4,
                            borderBottom:
                              idx < fileHistoryEntries.length - 1
                                ? "1px solid var(--border-hairline)"
                                : "none",
                          }}
                        >
                          <button
                            ref={(el) => {
                              if (el) historyCommitBtnRefs.current[entry.hash] = el;
                              else delete historyCommitBtnRefs.current[entry.hash];
                            }}
                            type="button"
                            className="search-hit-row"
                            disabled={loadingRevHash !== null}
                            onClick={() => void handleCompareTabWithCommit(entry)}
                            title={`Compare ${entry.shortHash} vs current buffer — ${entry.subject} (${entry.author}, ${entry.relativeTime})`}
                            style={{
                              flex: 1,
                              minWidth: 0,
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 8,
                              padding: "5px 10px",
                              borderRadius: 0,
                            }}
                          >
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                              <span
                                className="mono"
                                style={{
                                  fontSize: "var(--fs-2xs)",
                                  fontWeight: 600,
                                  color: "var(--accent-gold)",
                                  flexShrink: 0,
                                }}
                              >
                                {isBusyRev ? "…" : entry.shortHash}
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
                                {entry.subject}
                              </span>
                              {renamedFrom && (
                                <span
                                  className="ui-mini-badge"
                                  title={`File path at ${entry.shortHash}: ${renamedFrom}`}
                                  style={{
                                    flexShrink: 0,
                                    maxWidth: "calc(110px * var(--ui-zoom, 1))",
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  was {pathBasename(renamedFrom)}
                                </span>
                              )}
                            </span>
                            <span
                              className="mono"
                              style={{
                                fontSize: "var(--fs-2xs)",
                                color: "var(--ink-muted)",
                                flexShrink: 0,
                                maxWidth: "38%",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {entry.author} · {entry.relativeTime}
                            </span>
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            style={{
                              width: "calc(20px * var(--ui-zoom, 1))",
                              height: "calc(20px * var(--ui-zoom, 1))",
                              marginRight: 6,
                              flexShrink: 0,
                            }}
                            aria-label={`Copy commit hash ${entry.shortHash}`}
                            title={`Copy full commit hash (${entry.shortHash})`}
                            onClick={() => {
                              void copyTextToClipboard(entry.hash).then((ok) => {
                                if (workbenchMountedRef.current) {
                                  pushToast(
                                    ok ? "info" : "error",
                                    ok ? `Copied commit hash ${entry.shortHash}` : "Clipboard write failed"
                                  );
                                  if (ok) announce(`Copied commit hash ${entry.shortHash} to clipboard`, "verbose");
                                }
                              });
                            }}
                          >
                            <Copy size={10} aria-hidden="true" />
                          </button>
                        </div>
                      );
                    })
                  )}
                </div>
              </section>
            );
          })()}

          {/* Inline SAST Diagnostic Action Bar when active file has findings (hidden while full Diagnostic Peek is open) */}
          {!problemPeekOpen && activeSastItem && (
            <div
              role="region"
              aria-label="Inline SAST diagnostics quick actions"
              style={{
                minHeight: "calc(28px * var(--ui-zoom, 1))",
                maxHeight: "26%",
                overflowY: "auto",
                padding: "3px 10px",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 8,
                borderBottom: "1px solid var(--border-hairline)",
                background: "var(--bg-surface)",
                flexShrink: 0,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: "1 1 min(calc(160px * var(--ui-zoom, 1)), 100%)", maxWidth: "100%" }}>
                <span className={`sev-badge sev-${activeSastItem.severity}`}>
                  <AlertTriangle size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  {activeSastItem.ruleId} · L{activeSastItem.lineNumber}
                </span>
                <span
                  className="mono"
                  style={{
                    fontSize: "var(--fs-xs)",
                    color: "var(--ink-primary)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                  title={`${activeSastItem.title} — ${activeSastItem.remediation}`}
                >
                  {activeSastItem.title}
                </span>
              </div>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%" }}>
                {activeFileSast.length > 1 && (
                  <>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Previous SAST diagnostic"
                      onClick={() => jumpToSastDiagnostic(sastCursorIdx - 1)}
                    >
                      <ChevronLeft size={11} aria-hidden="true" />
                    </button>
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      {(sastCursorIdx % activeFileSast.length) + 1}/{activeFileSast.length}
                    </span>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Next SAST diagnostic"
                      onClick={() => jumpToSastDiagnostic(sastCursorIdx + 1)}
                    >
                      <ChevronRight size={11} aria-hidden="true" />
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => jumpToSastDiagnostic(sastCursorIdx)}
                  title="Jump editor cursor to diagnostic line"
                >
                  Jump
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  onClick={handlePromoteSastToFinding}
                  title="Promote SAST diagnostic into Findings Ledger"
                >
                  + Finding
                </button>
                <button
                  type="button"
                  className="pill-btn gold-outline"
                  onClick={handleAskAgentPatchSast}
                  title="Ask active API model to draft a surgical patch"
                >
                  <Wrench size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Patch with Agent</span>
                </button>
              </div>
            </div>
          )}

          {/* Read-Only Mounted Folder Banner with 1-Click Read-Write Upgrade */}
          {primaryReadOnlyMount && activePrimaryEditorPath && (() => {
            const roMountObj = isPathInReadOnlyMount(
              { workspaceRoot, canonicalWorkspaceRoot, mountedFolders },
              activePrimaryEditorPath
            );
            if (!roMountObj) return null;
            return (
              <div
                role="status"
                style={{
                  padding: "4px 10px",
                  borderBottom: "1px solid var(--border-hairline)",
                  background: "var(--bg-surface)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  fontSize: "var(--fs-2xs)",
                  flexShrink: 0,
                }}
              >
                <span style={{ color: "var(--ink-secondary)" }}>
                  Read-Only Mount (<span className="mono">{pathBasename(roMountObj.path) || roMountObj.path}</span>) — editing is disabled.
                </span>
                <button
                  type="button"
                  className="code-action-btn gold"
                  onClick={() => void mountExternalFolder(roMountObj.path, true)}
                >
                  Switch to Read-Write
                </button>
              </div>
            );
          })()}

          {/* Live Workspace Policy Linter Bar (.abliteratedignore / .abliteratedrules) */}
          {activePolicyLint && (
            <div
              role="region"
              aria-label={`Live policy linter for ${activePolicyLint.fileName}`}
              style={{
                padding: "5px 10px",
                maxHeight: "22%",
                overflowY: "auto",
                background:
                  activePolicyLint.issues.some((i) => i.severity === "error")
                    ? "color-mix(in srgb, var(--sev-critical) 11%, var(--bg-elevated))"
                    : activePolicyLint.issues.length > 0
                      ? "color-mix(in srgb, var(--sev-medium) 11%, var(--bg-elevated))"
                      : "color-mix(in srgb, var(--sev-ok) 9%, var(--bg-elevated))",
                borderBottom: "1px solid var(--border-hairline)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
                flexWrap: "wrap",
                fontSize: "var(--fs-xs)",
                flexShrink: 0,
              }}
            >
              <div
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                  minWidth: 0,
                  flex: "1 1 min(calc(220px * var(--ui-zoom, 1)), 100%)",
                  flexWrap: "wrap",
                }}
              >
                {activePolicyLint.issues.length === 0 ? (
                  <ShieldCheck size={12} aria-hidden="true" color="var(--sev-ok)" style={{ flexShrink: 0 }} />
                ) : (
                  <AlertTriangle
                    size={12}
                    aria-hidden="true"
                    color={
                      activePolicyLint.issues.some((i) => i.severity === "error")
                        ? "var(--sev-critical)"
                        : "var(--sev-medium)"
                    }
                    style={{ flexShrink: 0 }}
                  />
                )}
                <span className="eyebrow" style={{ color: "var(--ink-primary)", flexShrink: 0 }}>
                  POLICY · {activePolicyLint.fileName}
                </span>
                <span
                  role="status"
                  aria-live="polite"
                  className="mono"
                  style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}
                >
                  {activePolicyLint.summary}
                  {activePolicyLint.issues.length > 0
                    ? ` · ${activePolicyLint.issues.length} issue${activePolicyLint.issues.length === 1 ? "" : "s"}`
                    : " · valid"}
                </span>
                {activePolicyIssue && (
                  <span
                    className="mono"
                    style={{
                      fontSize: "var(--fs-2xs)",
                      color:
                        activePolicyIssue.severity === "error"
                          ? "var(--sev-critical)"
                          : "var(--sev-medium)",
                      overflowWrap: "anywhere",
                    }}
                  >
                    [{activePolicyIssue.code}] Ln {activePolicyIssue.line}: {activePolicyIssue.message}
                  </span>
                )}
              </div>
              {activePolicyLint.issues.length > 0 && activePolicyIssue && (
                <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", flexShrink: 0, maxWidth: "100%" }}>
                  <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                    {(policyCursorIdx % activePolicyLint.issues.length) + 1}/{activePolicyLint.issues.length}
                  </span>
                  {activePolicyLint.issues.length > 1 && (
                    <>
                      <button
                        type="button"
                        className="code-action-btn bordered"
                        aria-label="Previous policy issue"
                        title="Previous Policy Issue"
                        onClick={() => jumpToPolicyIssue(policyCursorIdx - 1)}
                      >
                        Prev
                      </button>
                      <button
                        type="button"
                        className="code-action-btn bordered"
                        aria-label="Next policy issue"
                        title="Next Policy Issue"
                        onClick={() => jumpToPolicyIssue(policyCursorIdx + 1)}
                      >
                        Next
                      </button>
                    </>
                  )}
                  <button
                    type="button"
                    className="code-action-btn gold"
                    aria-label={`Jump to policy issue on line ${activePolicyIssue.line}`}
                    title={`Jump to line ${activePolicyIssue.line}`}
                    onClick={() => jumpToPolicyIssue(policyCursorIdx)}
                  >
                    Ln {activePolicyIssue.line}
                  </button>
                </div>
              )}
            </div>
          )}

          {quickAskOpen && (
            <div
              id="editor-quick-ask-dialog"
              ref={quickAskRef}
              role="dialog"
              aria-label="Quick ask agent"
              className="floating-popover"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  setQuickAskOpen(false);
                  restoreFocusSafe(() => quickAskBtnRef.current, () => getFocusedEditor()?.focus?.());
                }
              }}
              style={{
                top: "calc(32px * var(--ui-zoom, 1))",
                left: 16,
                right: 16,
                maxWidth: "min(calc(540px * var(--ui-zoom, 1)), calc(100% - 32px))",
                maxHeight: "calc(100% - (36px * var(--ui-zoom, 1) + 12px))",
                overflowY: "auto",
                zIndex: 30,
                padding: 8,
                display: "flex",
                flexWrap: "wrap",
                gap: 6,
                alignItems: "center",
              }}
            >
              <MessageSquare size={12} aria-hidden="true" color="var(--ink-secondary)" style={{ flexShrink: 0 }} />
              <input
                type="text"
                className="field-input"
                style={{ flex: "1 1 min(calc(140px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}
                aria-label="Quick ask agent about active editor file"
                autoFocus
                placeholder={`Ask agent about ${activeTab.title} or selected lines…`}
                value={quickAskText}
                onChange={(e) => setQuickAskText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e) && quickAskText.trim()) handleSubmitQuickAsk();
                }}
              />
              <button
                type="button"
                className="pill-btn gold"
                style={{ flexShrink: 0 }}
                disabled={!quickAskText.trim()}
                onClick={handleSubmitQuickAsk}
              >
                Send
              </button>
              <button
                type="button"
                className="icon-btn"
                style={{ flexShrink: 0 }}
                aria-label="Close quick ask"
                onClick={() => {
                  setQuickAskOpen(false);
                  restoreFocusSafe(() => quickAskBtnRef.current, () => getFocusedEditor()?.focus?.());
                }}
              >
                <X size={11} aria-hidden="true" />
              </button>
            </div>
          )}

          {symbolPeekOpen && (
            <div
              id="editor-symbol-peek-dialog"
              ref={symbolPeekRef}
              role="dialog"
              aria-label={`Peek definitions and references for ${symbolPeekName || "symbol"}`}
              aria-busy={symbolPeekLoading}
              className="floating-popover"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  e.nativeEvent.stopPropagation();
                  closeSymbolPeek(true);
                }
              }}
              style={{
                top: "calc(32px * var(--ui-zoom, 1))",
                left: 16,
                right: 16,
                maxWidth: "min(calc(640px * var(--ui-zoom, 1)), calc(100% - 32px))",
                maxHeight: "min(calc(400px * var(--ui-zoom, 1)), calc(100% - (36px * var(--ui-zoom, 1) + 12px)))",
                zIndex: 31,
                padding: 10,
                display: "flex",
                flexDirection: "column",
                gap: 8,
                overflow: "hidden",
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  flexWrap: "wrap",
                  minWidth: 0,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap" }}>
                  <Search size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
                  <span
                    className="mono"
                    title={symbolPeekName}
                    style={{
                      fontSize: "var(--fs-sm)",
                      fontWeight: 700,
                      color: "var(--ink-primary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      maxWidth: "min(calc(240px * var(--ui-zoom, 1)), 100%)",
                    }}
                  >
                    {symbolPeekName}
                  </span>
                  <span
                    role="status"
                    aria-live="polite"
                    className="mono"
                    style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}
                  >
                    {symbolPeekLoading
                      ? "Searching workspace…"
                      : `${symbolPeekCounts.defs} def · ${symbolPeekCounts.calls} call · ${symbolPeekCounts.refs} ref`}
                  </span>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  <button
                    type="button"
                    className="code-action-btn bordered"
                    disabled={symbolPeekLoading || symbolPeekItems.length === 0}
                    aria-label={`Attach ${symbolPeekItems.length} references for ${symbolPeekName} to Agent context`}
                    title="Attach bounded @REFS symbol definitions & call sites to Right Agent Dock"
                    onClick={handleAttachSymbolPeekToAgent}
                  >
                    <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>→ Agent</span>
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Close peek references"
                    onClick={() => closeSymbolPeek(true)}
                  >
                    <X size={11} aria-hidden="true" />
                  </button>
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 6,
                  flexWrap: "wrap",
                  minWidth: 0,
                }}
              >
                <div
                  role="group"
                  aria-label="Filter symbol references by kind"
                  onKeyDown={(e) => {
                    const order: SymbolPeekFilterTab[] = ["all", "definitions", "calls"];
                    const idx = order.indexOf(symbolPeekTab);
                    let next: SymbolPeekFilterTab | null = null;
                    if (e.key === "ArrowRight") next = order[(idx + 1) % order.length];
                    else if (e.key === "ArrowLeft") next = order[(idx - 1 + order.length) % order.length];
                    else if (e.key === "Home") next = order[0];
                    else if (e.key === "End") next = order[order.length - 1];
                    if (next) {
                      e.preventDefault();
                      setSymbolPeekTab(next);
                      symbolPeekTabRefs.current[next]?.focus();
                    }
                  }}
                  style={{
                    display: "inline-flex",
                    flexWrap: "wrap",
                    maxWidth: "100%",
                    gap: 2,
                    padding: 2,
                    borderRadius: 5,
                    background: "var(--bg-canvas)",
                    border: "1px solid var(--border-hairline)",
                    flexShrink: 0,
                  }}
                >
                  {(
                    [
                      { id: "all", label: `All (${symbolPeekItems.length})` },
                      { id: "definitions", label: `Defs (${symbolPeekCounts.defs})` },
                      { id: "calls", label: `Calls (${symbolPeekCounts.calls})` },
                    ] as const
                  ).map((tab) => {
                    const active = symbolPeekTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        ref={(el) => {
                          symbolPeekTabRefs.current[tab.id] = el;
                        }}
                        type="button"
                        aria-pressed={active}
                        className={`code-action-btn ${active ? "gold" : ""}`}
                        onClick={() => setSymbolPeekTab(tab.id)}
                      >
                        {tab.label}
                      </button>
                    );
                  })}
                </div>

                <div
                  style={{
                    position: "relative",
                    flex: "1 1 min(calc(150px * var(--ui-zoom, 1)), 100%)",
                    minWidth: 0,
                    display: "flex",
                    alignItems: "center",
                  }}
                >
                  <input
                    ref={symbolPeekInputRef}
                    type="text"
                    role="combobox"
                    aria-expanded={filteredSymbolPeekItems.length > 0}
                    aria-autocomplete="list"
                    className="field-input"
                    style={{
                      width: "100%",
                      paddingRight: symbolPeekQuery ? "calc(26px * var(--ui-zoom, 1))" : undefined,
                    }}
                    aria-label={`Filter references for ${symbolPeekName}`}
                    aria-controls={filteredSymbolPeekItems.length > 0 ? "editor-symbol-peek-listbox" : undefined}
                    aria-activedescendant={
                      filteredSymbolPeekItems.length > 0
                        ? `symbol-peek-opt-${Math.min(symbolPeekSelectedIdx, filteredSymbolPeekItems.length - 1)}`
                        : undefined
                    }
                    placeholder="Filter by file, line, or snippet… (↑↓ · Enter)"
                    value={symbolPeekQuery}
                    onChange={(e) => setSymbolPeekQuery(e.target.value)}
                    onKeyDown={(e) => {
                      const len = filteredSymbolPeekItems.length;
                      if (len === 0) return;
                      if (e.key === "ArrowDown") {
                        e.preventDefault();
                        setSymbolPeekSelectedIdx((i) => (i + 1) % len);
                      } else if (e.key === "ArrowUp") {
                        e.preventDefault();
                        setSymbolPeekSelectedIdx((i) => (i - 1 + len) % len);
                      } else if (e.key === "Enter" && !isImeComposing(e)) {
                        e.preventDefault();
                        const target = filteredSymbolPeekItems[Math.min(symbolPeekSelectedIdx, len - 1)];
                        if (target) handleJumpSymbolPeekItem(target);
                      }
                    }}
                  />
                  {symbolPeekQuery && (
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Clear reference filter"
                      onClick={() => {
                        setSymbolPeekQuery("");
                        restoreFocusSafe(
                          () => symbolPeekInputRef.current,
                          () => symbolPeekBtnRef.current,
                          { guardRef: workbenchMountedRef }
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
              </div>

              {symbolPeekError ? (
                <div
                  role="alert"
                  className="mono"
                  style={{ fontSize: "var(--fs-xs)", color: "var(--sev-critical)", padding: "6px 2px", overflowWrap: "anywhere" }}
                >
                  {symbolPeekError}
                </div>
              ) : symbolPeekLoading ? (
                <div
                  role="status"
                  className="mono"
                  style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: "10px 2px" }}
                >
                  Scanning workspace symbols and references for {symbolPeekName}…
                </div>
              ) : filteredSymbolPeekItems.length === 0 ? (
                <div
                  role="status"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                    padding: "8px 2px",
                  }}
                >
                  <span className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                    {symbolPeekItems.length === 0
                      ? `No definitions or references found for "${symbolPeekName}".`
                      : "No references match the current filter."}
                  </span>
                  {(symbolPeekTab !== "all" || symbolPeekQuery) && (
                    <button
                      type="button"
                      className="code-action-btn bordered"
                      onClick={() => {
                        setSymbolPeekTab("all");
                        setSymbolPeekQuery("");
                        restoreFocusSafe(
                          () => symbolPeekInputRef.current,
                          () => symbolPeekBtnRef.current,
                          { guardRef: workbenchMountedRef }
                        );
                      }}
                    >
                      Clear Filters
                    </button>
                  )}
                </div>
              ) : (
                <div
                  id="editor-symbol-peek-listbox"
                  ref={symbolPeekListRef}
                  role="listbox"
                  aria-label={`Symbol definitions and references for ${symbolPeekName}`}
                  style={{
                    flex: 1,
                    minHeight: 0,
                    overflowY: "auto",
                    display: "flex",
                    flexDirection: "column",
                    gap: 4,
                    paddingRight: 2,
                  }}
                >
                  {filteredSymbolPeekItems.map((item, idx) => {
                    const selected = idx === Math.min(symbolPeekSelectedIdx, filteredSymbolPeekItems.length - 1);
                    const badgeColor =
                      item.role === "definition"
                        ? "var(--accent-gold)"
                        : item.role === "call"
                          ? "var(--sev-low)"
                          : "var(--ink-secondary)";
                    const badgeLabel =
                      item.role === "definition"
                        ? `DEF · ${item.kind}`
                        : item.role === "call"
                          ? "CALL"
                          : "REF";
                    return (
                      <button
                        key={item.id}
                        id={`symbol-peek-opt-${idx}`}
                        type="button"
                        role="option"
                        tabIndex={-1}
                        aria-selected={selected}
                        className="ide-card-btn"
                        onMouseEnter={() => setSymbolPeekSelectedIdx(idx)}
                        onClick={() => handleJumpSymbolPeekItem(item)}
                        title={`${item.relativePath}:${item.lineNumber} — ${item.preview}`}
                        style={{
                          padding: "6px 8px",
                          display: "flex",
                          flexDirection: "column",
                          alignItems: "flex-start",
                          gap: 3,
                          textAlign: "left",
                          minWidth: 0,
                          borderColor: selected ? "var(--accent-gold-edge)" : undefined,
                          background: selected
                            ? "color-mix(in srgb, var(--accent-gold) 12%, var(--bg-canvas))"
                            : undefined,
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
                            className="mono"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              color: "var(--ink-primary)",
                              fontWeight: 600,
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              minWidth: 0,
                            }}
                          >
                            {item.relativePath}:{item.lineNumber}
                            {item.isCurrentLocation ? " (current)" : ""}
                          </span>
                          <span
                            className="mono"
                            style={{
                              fontSize: "var(--fs-2xs)",
                              fontWeight: 500,
                              color: badgeColor,
                              flexShrink: 0,
                            }}
                          >
                            {badgeLabel}
                          </span>
                        </div>
                        <div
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
                          {item.preview}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* Non-destructive External Disk Edit Conflict Banner */}
          {activeTab.externalDiskContent !== undefined && (
            <div
              role="alert"
              style={{
                padding: "6px 10px",
                background: "color-mix(in srgb, var(--sev-medium) 14%, var(--bg-elevated))",
                borderBottom: "1px solid color-mix(in srgb, var(--sev-medium) 48%, transparent)",
                display: "flex",
                flexDirection: "column",
                gap: 6,
                flexShrink: 0,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: "1 1 min(calc(220px * var(--ui-zoom, 1)), 100%)" }}>
                  <AlertTriangle size={13} aria-hidden="true" color="var(--sev-medium)" style={{ flexShrink: 0 }} />
                  <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                    <strong>{activeTab.title}</strong>{" "}
                    {activeTab.deletedOnDisk
                      ? "was deleted on disk while you have unsaved edits."
                      : "changed on disk while you have unsaved edits."}
                  </span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
                  {!activeTab.deletedOnDisk && (
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() =>
                      openDiffTab(
                        `Disk ↔ Local (${activeTab.title})`,
                        activeTab.filePath ?? activeTab.title,
                        activeTab.externalDiskContent ?? "",
                        activeTab.content ?? ""
                      )
                    }
                  >
                    <FileDiff size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>Compare Diff</span>
                  </button>
                  )}
                  <button
                    ref={reloadConflictBtnRef}
                    type="button"
                    className={`pill-btn ${pendingDiskReloadTabId === activeTab.id ? "gold-outline" : "gold"}`}
                    aria-expanded={pendingDiskReloadTabId === activeTab.id}
                    aria-controls={
                      pendingDiskReloadTabId === activeTab.id ? "editor-primary-reload-confirm" : undefined
                    }
                    onClick={() =>
                      setPendingDiskReloadTabId((cur) => (cur === activeTab.id ? null : activeTab.id))
                    }
                  >
                    <RotateCcw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{activeTab.deletedOnDisk ? "Discard & Close" : "Reload from Disk"}</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      setPendingDiskReloadTabId(null);
                      resolveExternalDiskConflict(activeTab.id, "keep");
                      restoreFocusSafe(
                        () => {
                          if (editorRef.current?.focus) {
                            editorRef.current.focus();
                            return true;
                          }
                          return newFileBtnRef.current;
                        },
                        () => newFileBtnRef.current
                      );
                    }}
                  >
                    Keep Mine
                  </button>
                </div>
              </div>
              {pendingDiskReloadTabId === activeTab.id && (
                <div
                  id="editor-primary-reload-confirm"
                  role="alert"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setPendingDiskReloadTabId(null);
                      restoreFocusSafe(() => reloadConflictBtnRef.current, () => editorRef.current?.focus?.());
                    }
                  }}
                  style={{
                    padding: "5px 8px",
                    borderRadius: 4,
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
                  <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                    {activeTab.deletedOnDisk ? (
                      <>
                        Discard unsaved edits in <strong>{activeTab.title}</strong> and close deleted file?
                      </>
                    ) : (
                      <>
                        Discard unsaved edits in <strong>{activeTab.title}</strong> and reload disk version?
                      </>
                    )}
                  </span>
                  <div style={{ display: "inline-flex", gap: 5, flexShrink: 0, flexWrap: "wrap", maxWidth: "100%" }}>
                    <button
                      type="button"
                      className="pill-btn"
                      autoFocus
                      onClick={() => {
                        setPendingDiskReloadTabId(null);
                        restoreFocusSafe(() => reloadConflictBtnRef.current, () => editorRef.current?.focus?.());
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn danger"
                      onClick={() => {
                        const title = activeTab.title;
                        const wasDeleted = Boolean(activeTab.deletedOnDisk);
                        setPendingDiskReloadTabId(null);
                        resolveExternalDiskConflict(activeTab.id, "reload");
                        announce(wasDeleted ? `Closed deleted file ${title}` : `Reloaded ${title} from disk`);
                        restoreFocusSafe(
                          () => {
                            if (editorRef.current?.focus) {
                              editorRef.current.focus();
                              return true;
                            }
                            return newFileBtnRef.current;
                          },
                          () => newFileBtnRef.current
                        );
                      }}
                    >
                      {activeTab.deletedOnDisk ? "Confirm Close" : "Confirm Reload"}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          <div
            ref={splitContainerRef}
            style={{
              flex: 1,
              minHeight: 0,
              display: "grid",
              gridTemplateColumns: splitTab
                ? `minmax(0, ${splitRatio}fr) 1px minmax(0, ${1 - splitRatio}fr)`
                : "minmax(0, 1fr)",
            }}
          >
            <div
              style={{ minWidth: 0, height: "100%" }}
              onFocusCapture={() => setFocusedEditorPane("primary")}
              onMouseDownCapture={() => setFocusedEditorPane("primary")}
            >
              <Editor
                height="100%"
                keepCurrentModel={true}
                saveViewState={false}
                path={activeTab.filePath ? toMonacoFileUri(activeTab.filePath, false) : undefined}
                language={activeTab.language ?? "plaintext"}
                value={activeTab.content ?? ""}
                theme={`abliterated-${resolvedThemeId}`}
                onChange={(val) => updateTabContent(activeTab.id, val ?? "")}
                onMount={(editor, monacoInstance) => {
                  editorRef.current = editor as unknown as typeof editorRef.current;
                  const mountedModel = editor.getModel();
                  const expectedContent = activeTab.content ?? "";
                  if (mountedModel && mountedModel.getValue() !== expectedContent) {
                    if (activeTab.dirty) {
                      mountedModel.pushStackElement();
                      mountedModel.pushEditOperations(
                        [],
                        [{ range: mountedModel.getFullModelRange(), text: expectedContent }],
                        () => null
                      );
                      mountedModel.pushStackElement();
                    } else {
                      mountedModel.setValue(expectedContent);
                    }
                  }
                  restoreMonacoViewState(activeTab.filePath ? `primary:${activeTab.filePath}` : undefined, editor);
                  setPrimaryCursorLine(editor.getPosition()?.lineNumber ?? 1);
                  setEditorMountNonce((n) => n + 1);
                  primaryEditorDisposablesRef.current.forEach((d) => d.dispose());
                  const dSaveVs = editor.onDidDispose(() => {
                    const model = editor.getModel();
                    const uriPath = model?.uri ? decodeMonacoModelUri(model.uri) : null;
                    const curFile =
                      uriPath ??
                      useWorkbenchStore
                        .getState()
                        .openTabs.find((t) => t.id === useWorkbenchStore.getState().activeTabId)?.filePath;
                    saveMonacoViewState(curFile ? `primary:${curFile}` : undefined, editor);
                  });
                  const dScrollVs = editor.onDidScrollChange(() => {
                    const st = useWorkbenchStore.getState();
                    const curFile = st.openTabs.find((t) => t.id === st.activeTabId)?.filePath;
                    const model = editor.getModel();
                    const uriPath = model?.uri ? decodeMonacoModelUri(model.uri) : null;
                    if (!curFile || (uriPath && !pathsEqualCrossPlatform(uriPath, curFile))) return;
                    scheduleSaveMonacoViewState(`primary:${curFile}`, editor);
                  });
                  const d1 = editor.onDidChangeCursorPosition((ev) => {
                    setPrimaryCursorLine(ev.position.lineNumber);
                    const st = useWorkbenchStore.getState();
                    const curFile = st.openTabs.find((t) => t.id === st.activeTabId)?.filePath;
                    const model = editor.getModel();
                    const uriPath = model?.uri ? decodeMonacoModelUri(model.uri) : null;
                    if (curFile && (!uriPath || pathsEqualCrossPlatform(uriPath, curFile))) {
                      scheduleSaveMonacoViewState(`primary:${curFile}`, editor);
                    }
                    if (st.focusedEditorPane !== "split") {
                      st.setCursorPos(ev.position.lineNumber, ev.position.column);
                    }
                  });
                  const d2 = editor.onDidChangeCursorSelection((ev) => {
                    const sel = ev.selection;
                    const isEmpty =
                      sel.startLineNumber === sel.endLineNumber &&
                      sel.startColumn === sel.endColumn;
                    const st = useWorkbenchStore.getState();
                    const curTab = st.openTabs.find((t) => t.id === st.activeTabId);
                    if (isEmpty || !curTab || curTab.kind !== "editor" || !curTab.filePath) {
                      if (st.activeEditorSelection) st.setActiveEditorSelection(null);
                      return;
                    }
                    const model = editor.getModel();
                    const rawText = model ? model.getValueInRange(sel) : "";
                    if (!rawText.trim()) {
                      if (st.activeEditorSelection) st.setActiveEditorSelection(null);
                      return;
                    }
                    st.setActiveEditorSelection({
                      filePath: curTab.filePath,
                      title: curTab.title,
                      startLine: sel.startLineNumber,
                      endLine: sel.endLineNumber,
                      text: rawText.slice(0, 6000),
                    });
                  });
                  const d3 = editor.addAction({
                    id: "abliterated.goToDefinition",
                    label: "Go to Definition (Workspace)",
                    keybindings: [monacoInstance.KeyCode.F12],
                    contextMenuGroupId: "navigation",
                    contextMenuOrder: 1.1,
                    run: () => runSymbolLookupRef.current("definition", "editor", "primary"),
                  });
                  const d4 = editor.addAction({
                    id: "abliterated.peekReferences",
                    label: "Peek Definitions & References",
                    keybindings: [monacoInstance.KeyMod.Shift | monacoInstance.KeyCode.F12],
                    contextMenuGroupId: "navigation",
                    contextMenuOrder: 1.2,
                    run: () => runSymbolLookupRef.current("peek", "editor", "primary"),
                  });
                  const attachSelectionForPane = (askPrompt: boolean) => {
                    const st = useWorkbenchStore.getState();
                    const curTab = st.openTabs.find((t) => t.id === st.activeTabId);
                    if (!curTab || curTab.kind !== "editor" || !curTab.filePath) return;
                    const model = editor.getModel();
                    if (!model) return;
                    const sel = editor.getSelection();
                    const pos = editor.getPosition();
                    const startLine = sel ? sel.startLineNumber : (pos?.lineNumber ?? 1);
                    const endLine = sel ? sel.endLineNumber : startLine;
                    const rawText =
                      sel && !sel.isEmpty()
                        ? model.getValueInRange(sel)
                        : model.getLineContent(startLine);
                    const lineTag = startLine === endLine ? `L${startLine}` : `L${startLine}-L${endLine}`;
                    st.attachContextChip({
                      id: `sel:${curTab.filePath}:${startLine}-${endLine}`,
                      kind: "file",
                      label: `@${curTab.title}:${lineTag}`,
                      detail: `${curTab.filePath} (${lineTag})`,
                      payload: rawText.slice(0, 6000),
                    });
                    if (askPrompt) {
                      const rel = st.workspaceRoot
                        ? relativeToRoot(st.workspaceRoot, curTab.filePath)
                        : curTab.title;
                      st.seedComposerDraft(
                        `Analyze \`${rel}:${lineTag}\` for bugs, security risks, or edge cases and propose minimal verified improvements.`
                      );
                    }
                    st.focusAgentStage();
                    st.pushToast(
                      "info",
                      askPrompt
                        ? `Drafted agent prompt for ${curTab.title} (${lineTag})`
                        : `Attached ${curTab.title} (${lineTag}) to Agent context`
                    );
                  };
                  const d5 = editor.addAction({
                    id: "abliterated.askAgentSelection",
                    label: "Ask Agent about Selection",
                    contextMenuGroupId: "abliterated",
                    contextMenuOrder: 1.1,
                    run: () => attachSelectionForPane(true),
                  });
                  const d6 = editor.addAction({
                    id: "abliterated.attachSelection",
                    label: "Attach Selection to Agent (@file)",
                    contextMenuGroupId: "abliterated",
                    contextMenuOrder: 1.2,
                    run: () => attachSelectionForPane(false),
                  });
                  primaryEditorDisposablesRef.current = [dSaveVs, dScrollVs, d1, d2, d3, d4, d5, d6];
                }}
                options={{
                  readOnly: primaryReadOnlyMount,
                  fontFamily: settings.editorFontFamily,
                  fontSize: Math.round(settings.editorFontSize * ((settings.uiZoom ?? 100) / 100) * 2) / 2,
                  lineHeight: Math.round(settings.editorFontSize * ((settings.uiZoom ?? 100) / 100) * 1.52),
                  tabSize: settings.editorTabSize ?? 2,
                  insertSpaces: settings.editorInsertSpaces ?? true,
                  detectIndentation: false,
                  minimap: { enabled: settings.editorMinimap },
                  wordWrap: settings.editorWordWrap ? "on" : "off",
                  stickyScroll: { enabled: settings.editorStickyScroll ?? true },
                  renderWhitespace: settings.editorRenderWhitespace ?? "selection",
                  guides: {
                    bracketPairs: settings.editorBracketPairGuides ?? true,
                    indentation: true,
                  },
                  bracketPairColorization: { enabled: settings.editorBracketPairGuides ?? true },
                  scrollBeyondLastLine: false,
                  smoothScrolling: !effectiveReducedMotion,
                  cursorBlinking: effectiveReducedMotion ? "solid" : "blink",
                  cursorSmoothCaretAnimation: "off",
                  renderLineHighlight: "line",
                  padding: { top: 6 },
                }}
              />
            </div>

            {splitTab && (
              <>
                <div
                  className={`resizer-v split-divider ${draggingEditorSplit ? "dragging" : ""}`}
                  role="separator"
                  tabIndex={0}
                  aria-orientation="vertical"
                  aria-valuenow={Math.round(splitRatio * 100)}
                  aria-valuetext={`${Math.round(splitRatio * 100)} percent`}
                  aria-valuemin={25}
                  aria-valuemax={75}
                  aria-label="Resize split editor panes (Arrow keys or drag; double-click for 50/50)"
                  title="Drag to resize split editor · Double-click for 50/50"
                  onMouseDown={(e) => {
                    if (e.button !== 0) return;
                    e.preventDefault();
                    splitEditorDragActiveRef.current = true;
                    setDraggingEditorSplit(true);
                    document.body.style.cursor = "col-resize";
                    document.body.classList.add("resizing-pane");
                  }}
                  onDoubleClick={() => {
                    setSplitRatio(0.5);
                    announce("Reset split editor ratio to 50/50", "verbose");
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "ArrowLeft") {
                      e.preventDefault();
                      setSplitRatio((r) => Math.max(0.25, Math.round((r - 0.05) * 100) / 100));
                    } else if (e.key === "ArrowRight") {
                      e.preventDefault();
                      setSplitRatio((r) => Math.min(0.75, Math.round((r + 0.05) * 100) / 100));
                    } else if (e.key === "Home") {
                      e.preventDefault();
                      setSplitRatio(0.5);
                      announce("Reset split editor ratio to 50/50", "verbose");
                    }
                  }}
                />
                <div
                  onFocusCapture={() => setFocusedEditorPane("split")}
                  onMouseDownCapture={() => setFocusedEditorPane("split")}
                style={{
                  minWidth: 0,
                  height: "100%",
                  boxShadow: focusedEditorPane === "split" ? "inset 2px 0 0 var(--accent-gold)" : undefined,
                  display: "flex",
                  flexDirection: "column",
                }}
              >
                <div
                  className="mono"
                  style={{
                    minHeight: "calc(24px * var(--ui-zoom, 1))",
                    padding: "2px 8px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                    minWidth: 0,
                    overflow: "hidden",
                    background:
                      focusedEditorPane === "split" ? "var(--accent-gold-wash)" : "var(--bg-surface)",
                    borderBottom: "1px solid var(--border-hairline)",
                    fontSize: "var(--fs-2xs)",
                    color: "var(--accent-gold)",
                    flexShrink: 0,
                  }}
                >
                  <span
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 5,
                      minWidth: 0,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                    title={splitTab.filePath ?? splitTab.title}
                  >
                    <span
                      style={{
                        color: focusedEditorPane === "split" ? "var(--ink-primary)" : "var(--ink-secondary)",
                        fontWeight: 600,
                        flexShrink: 0,
                      }}
                    >
                      SPLIT
                    </span>
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {splitTab.title}
                    </span>
                    {splitTab.dirty && (
                      <span
                        role="img"
                        aria-label="Unsaved changes"
                        style={{ width: 5, height: 5, borderRadius: "50%", background: "var(--accent-gold)", flexShrink: 0 }}
                      />
                    )}
                    {splitTab.externalDiskContent !== undefined && (
                      <span
                        className="sev-badge sev-medium"
                        title={
                          splitTab.deletedOnDisk
                            ? "File was deleted on disk while you have unsaved edits"
                            : "File changed on disk while you have unsaved edits"
                        }
                        style={{ flexShrink: 0 }}
                      >
                        {splitTab.deletedOnDisk ? "DELETED" : "CONFLICT"}
                      </span>
                    )}
                  </span>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 2, flexShrink: 0 }}>
                    {splitTab.externalDiskContent !== undefined && (
                      <>
                        {!splitTab.deletedOnDisk && (
                        <button
                          type="button"
                          className="code-action-btn"
                          aria-label={`Compare disk changes for ${splitTab.title}`}
                          style={{ flexShrink: 0 }}
                          onClick={() =>
                            openDiffTab(
                              `Disk ↔ Local (${splitTab.title})`,
                              splitTab.filePath ?? splitTab.title,
                              splitTab.externalDiskContent ?? "",
                              splitTab.content ?? ""
                            )
                          }
                        >
                          Diff
                        </button>
                        )}
                        <button
                          ref={splitReloadConflictBtnRef}
                          type="button"
                          className="code-action-btn gold"
                          aria-expanded={pendingDiskReloadTabId === `split:${splitTab.id}`}
                          aria-controls={
                            pendingDiskReloadTabId === `split:${splitTab.id}`
                              ? "editor-split-reload-confirm"
                              : undefined
                          }
                          aria-label={
                            splitTab.deletedOnDisk
                              ? `Discard unsaved edits and close deleted file ${splitTab.title}`
                              : `Reload ${splitTab.title} from disk`
                          }
                          style={{ flexShrink: 0 }}
                          onClick={() =>
                            setPendingDiskReloadTabId((cur) =>
                              cur === `split:${splitTab.id}` ? null : `split:${splitTab.id}`
                            )
                          }
                        >
                          {splitTab.deletedOnDisk ? "Close" : "Reload"}
                        </button>
                        <button
                          type="button"
                          className="code-action-btn"
                          aria-label={`Keep local edits for ${splitTab.title}`}
                          style={{ flexShrink: 0 }}
                          onClick={() => {
                            setPendingDiskReloadTabId(null);
                            resolveExternalDiskConflict(splitTab.id, "keep");
                            announce(`Kept local edits in ${splitTab.title}`);
                            restoreFocusSafe(
                              () => {
                                const ed = splitEditorRef.current ?? editorRef.current;
                                if (ed?.focus) {
                                  ed.focus();
                                  return true;
                                }
                                return newFileBtnRef.current;
                              },
                              () => newFileBtnRef.current
                            );
                          }}
                        >
                          Keep
                        </button>
                      </>
                    )}
                    {splitTab.id !== activeTab.id && (
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label="Swap split editor with primary editor"
                        title="Swap Split ↔ Primary"
                        style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))" }}
                        onClick={() => {
                          swapSplitWithActiveTab();
                          announce(`Swapped ${splitTab.title} to primary editor`);
                        }}
                      >
                        <ArrowLeftRight size={10} aria-hidden="true" />
                      </button>
                    )}
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Close split editor"
                      title="Close Split Editor"
                      style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))" }}
                      onClick={() => {
                        setPendingDiskReloadTabId(null);
                        setSplitTab(null);
                        restoreFocusSafe(
                          () => {
                            if (editorRef.current?.focus) {
                              editorRef.current.focus();
                              return true;
                            }
                            return newFileBtnRef.current;
                          },
                          () => newFileBtnRef.current
                        );
                      }}
                    >
                      <X size={10} aria-hidden="true" />
                    </button>
                  </div>
                </div>
                {splitTab.externalDiskContent !== undefined && pendingDiskReloadTabId === `split:${splitTab.id}` && (
                  <div
                    id="editor-split-reload-confirm"
                    role="alert"
                    onKeyDown={(e) => {
                      if (e.key === "Escape") {
                        e.preventDefault();
                        e.stopPropagation();
                        e.nativeEvent.stopPropagation();
                        setPendingDiskReloadTabId(null);
                        restoreFocusSafe(() => splitReloadConflictBtnRef.current, () => editorRef.current?.focus?.());
                      }
                    }}
                    style={{
                      padding: "4px 8px",
                      background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                      borderBottom: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      flexWrap: "wrap",
                      fontSize: "var(--fs-2xs)",
                      flexShrink: 0,
                    }}
                  >
                    <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                      {splitTab.deletedOnDisk ? (
                        <>
                          Discard unsaved edits in <strong>{splitTab.title}</strong> and close deleted file?
                        </>
                      ) : (
                        <>
                          Discard unsaved edits in <strong>{splitTab.title}</strong> and reload?
                        </>
                      )}
                    </span>
                    <div style={{ display: "inline-flex", gap: 4, flexShrink: 0, flexWrap: "wrap", maxWidth: "100%" }}>
                      <button
                        type="button"
                        className="code-action-btn bordered"
                        autoFocus
                        onClick={() => {
                          setPendingDiskReloadTabId(null);
                          restoreFocusSafe(() => splitReloadConflictBtnRef.current, () => editorRef.current?.focus?.());
                        }}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="code-action-btn danger bordered"
                        onClick={() => {
                          const title = splitTab.title;
                          const wasDeleted = Boolean(splitTab.deletedOnDisk);
                          setPendingDiskReloadTabId(null);
                          resolveExternalDiskConflict(splitTab.id, "reload");
                          announce(wasDeleted ? `Closed deleted file ${title}` : `Reloaded ${title} from disk`);
                          restoreFocusSafe(
                            () => {
                              const ed = splitEditorRef.current ?? editorRef.current;
                              if (ed?.focus) {
                                ed.focus();
                                return true;
                              }
                              return newFileBtnRef.current;
                            },
                            () => newFileBtnRef.current
                          );
                        }}
                      >
                        {splitTab.deletedOnDisk ? "Confirm Close" : "Confirm Reload"}
                      </button>
                    </div>
                  </div>
                )}
                {splitReadOnlyMount && splitTab.filePath && (() => {
                  const roSplitMount = isPathInReadOnlyMount(
                    { workspaceRoot, canonicalWorkspaceRoot, mountedFolders },
                    splitTab.filePath
                  );
                  if (!roSplitMount) return null;
                  return (
                    <div
                      role="status"
                      style={{
                        padding: "4px 10px",
                        borderBottom: "1px solid var(--border-hairline)",
                        background: "var(--bg-surface)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        fontSize: "var(--fs-2xs)",
                        flexShrink: 0,
                      }}
                    >
                      <span style={{ color: "var(--ink-secondary)" }}>
                        Read-Only Mount (<span className="mono">{pathBasename(roSplitMount.path) || roSplitMount.path}</span>) — editing is disabled.
                      </span>
                      <button
                        type="button"
                        className="code-action-btn gold"
                        onClick={() => void mountExternalFolder(roSplitMount.path, true)}
                      >
                        Switch to Read-Write
                      </button>
                    </div>
                  );
                })()}
                <div style={{ flex: 1, minHeight: 0 }}>
                  <Editor
                    height="100%"
                    keepCurrentModel={true}
                    saveViewState={false}
                    path={splitTab.filePath ? toMonacoFileUri(splitTab.filePath, false) : undefined}
                    language={splitTab.language ?? "plaintext"}
                    value={splitTab.content ?? ""}
                    theme={`abliterated-${resolvedThemeId}`}
                    onChange={(val) => updateTabContent(splitTab.id, val ?? "")}
                    onMount={(editor, monacoInstance) => {
                      splitEditorRef.current = editor as unknown as MonacoEditorHandle;
                      const mountedSplitModel = editor.getModel();
                      const expectedSplitContent = splitTab.content ?? "";
                      if (mountedSplitModel && mountedSplitModel.getValue() !== expectedSplitContent) {
                        if (splitTab.dirty) {
                          mountedSplitModel.pushStackElement();
                          mountedSplitModel.pushEditOperations(
                            [],
                            [{ range: mountedSplitModel.getFullModelRange(), text: expectedSplitContent }],
                            () => null
                          );
                          mountedSplitModel.pushStackElement();
                        } else {
                          mountedSplitModel.setValue(expectedSplitContent);
                        }
                      }
                      restoreMonacoViewState(splitTab.filePath ? `split:${splitTab.filePath}` : undefined, editor);
                      setSplitMountNonce((n) => n + 1);
                      splitEditorDisposablesRef.current.forEach((d) => d.dispose());
                      const dSplitSaveVs = editor.onDidDispose(() => {
                        const model = editor.getModel();
                        const uriPath = model?.uri ? decodeMonacoModelUri(model.uri) : null;
                        const st = useWorkbenchStore.getState();
                        const curSplitFile =
                          uriPath ?? st.openTabs.find((t) => t.id === st.splitTabId)?.filePath;
                        saveMonacoViewState(curSplitFile ? `split:${curSplitFile}` : undefined, editor);
                      });
                      const dSplitScroll = editor.onDidScrollChange(() => {
                        const st = useWorkbenchStore.getState();
                        const curSplitFile = st.openTabs.find((t) => t.id === st.splitTabId)?.filePath;
                        const model = editor.getModel();
                        const uriPath = model?.uri ? decodeMonacoModelUri(model.uri) : null;
                        if (!curSplitFile || (uriPath && !pathsEqualCrossPlatform(uriPath, curSplitFile))) return;
                        scheduleSaveMonacoViewState(`split:${curSplitFile}`, editor);
                      });
                      const dPos = editor.onDidChangeCursorPosition((e) => {
                        const st = useWorkbenchStore.getState();
                        const curSplitFile = st.openTabs.find((t) => t.id === st.splitTabId)?.filePath;
                        const model = editor.getModel();
                        const uriPath = model?.uri ? decodeMonacoModelUri(model.uri) : null;
                        if (curSplitFile && (!uriPath || pathsEqualCrossPlatform(uriPath, curSplitFile))) {
                          scheduleSaveMonacoViewState(`split:${curSplitFile}`, editor);
                        }
                        if (st.focusedEditorPane === "split") {
                          st.setCursorPos(e.position.lineNumber, e.position.column);
                        }
                      });
                      const dSel = editor.onDidChangeCursorSelection((ev) => {
                        const sel = ev.selection;
                        const isEmpty =
                          sel.startLineNumber === sel.endLineNumber &&
                          sel.startColumn === sel.endColumn;
                        const st = useWorkbenchStore.getState();
                        const curSplit = st.openTabs.find((t) => t.id === st.splitTabId);
                        if (isEmpty || !curSplit || curSplit.kind !== "editor" || !curSplit.filePath) {
                          if (st.activeEditorSelection) st.setActiveEditorSelection(null);
                          return;
                        }
                        const model = editor.getModel();
                        const rawText = model ? model.getValueInRange(sel) : "";
                        if (!rawText.trim()) {
                          if (st.activeEditorSelection) st.setActiveEditorSelection(null);
                          return;
                        }
                        st.setActiveEditorSelection({
                          filePath: curSplit.filePath,
                          title: curSplit.title,
                          startLine: sel.startLineNumber,
                          endLine: sel.endLineNumber,
                          text: rawText.slice(0, 6000),
                        });
                      });
                      const dDef = editor.addAction({
                        id: "abliterated.goToDefinition",
                        label: "Go to Definition (Workspace)",
                        keybindings: [monacoInstance.KeyCode.F12],
                        contextMenuGroupId: "navigation",
                        contextMenuOrder: 1.1,
                        run: () => runSymbolLookupRef.current("definition", "editor", "split"),
                      });
                      const dPeek = editor.addAction({
                        id: "abliterated.peekReferences",
                        label: "Peek Definitions & References",
                        keybindings: [monacoInstance.KeyMod.Shift | monacoInstance.KeyCode.F12],
                        contextMenuGroupId: "navigation",
                        contextMenuOrder: 1.2,
                        run: () => runSymbolLookupRef.current("peek", "editor", "split"),
                      });
                      const attachSplitSelection = (askPrompt: boolean) => {
                        const st = useWorkbenchStore.getState();
                        const curSplit = st.openTabs.find((t) => t.id === st.splitTabId);
                        if (!curSplit || curSplit.kind !== "editor" || !curSplit.filePath) return;
                        const model = editor.getModel();
                        if (!model) return;
                        const sel = editor.getSelection();
                        const pos = editor.getPosition();
                        const startLine = sel ? sel.startLineNumber : (pos?.lineNumber ?? 1);
                        const endLine = sel ? sel.endLineNumber : startLine;
                        const rawText =
                          sel && !sel.isEmpty()
                            ? model.getValueInRange(sel)
                            : model.getLineContent(startLine);
                        const lineTag = startLine === endLine ? `L${startLine}` : `L${startLine}-L${endLine}`;
                        st.attachContextChip({
                          id: `sel:${curSplit.filePath}:${startLine}-${endLine}`,
                          kind: "file",
                          label: `@${curSplit.title}:${lineTag}`,
                          detail: `${curSplit.filePath} (${lineTag})`,
                          payload: rawText.slice(0, 6000),
                        });
                        if (askPrompt) {
                          const rel = st.workspaceRoot
                            ? relativeToRoot(st.workspaceRoot, curSplit.filePath)
                            : curSplit.title;
                          st.seedComposerDraft(
                            `Analyze \`${rel}:${lineTag}\` for bugs, security risks, or edge cases and propose minimal verified improvements.`
                          );
                        }
                        st.focusAgentStage();
                        st.pushToast(
                          "info",
                          askPrompt
                            ? `Drafted agent prompt for ${curSplit.title} (${lineTag})`
                            : `Attached ${curSplit.title} (${lineTag}) to Agent context`
                        );
                      };
                      const dAskSplit = editor.addAction({
                        id: "abliterated.askAgentSelection.split",
                        label: "Ask Agent about Selection",
                        contextMenuGroupId: "abliterated",
                        contextMenuOrder: 1.1,
                        run: () => attachSplitSelection(true),
                      });
                      const dAttachSplit = editor.addAction({
                        id: "abliterated.attachSelection.split",
                        label: "Attach Selection to Agent (@file)",
                        contextMenuGroupId: "abliterated",
                        contextMenuOrder: 1.2,
                        run: () => attachSplitSelection(false),
                      });
                      splitEditorDisposablesRef.current = [dSplitSaveVs, dSplitScroll, dPos, dSel, dDef, dPeek, dAskSplit, dAttachSplit];
                    }}
                    options={{
                      readOnly: splitReadOnlyMount,
                      fontFamily: settings.editorFontFamily,
                      fontSize: Math.round(settings.editorFontSize * ((settings.uiZoom ?? 100) / 100) * 2) / 2,
                      lineHeight: Math.round(settings.editorFontSize * ((settings.uiZoom ?? 100) / 100) * 1.52),
                      tabSize: settings.editorTabSize ?? 2,
                      insertSpaces: settings.editorInsertSpaces ?? true,
                      detectIndentation: false,
                      minimap: { enabled: false },
                      wordWrap: settings.editorWordWrap ? "on" : "off",
                      stickyScroll: { enabled: settings.editorStickyScroll ?? true },
                      renderWhitespace: settings.editorRenderWhitespace ?? "selection",
                      guides: {
                        bracketPairs: settings.editorBracketPairGuides ?? true,
                        indentation: true,
                      },
                      bracketPairColorization: { enabled: settings.editorBracketPairGuides ?? true },
                      scrollBeyondLastLine: false,
                      smoothScrolling: !effectiveReducedMotion,
                      cursorBlinking: effectiveReducedMotion ? "solid" : "blink",
                      cursorSmoothCaretAnimation: "off",
                      padding: { top: 6 },
                    }}
                  />
                </div>
              </div>
              </>
            )}
          </div>
        </div>
      ) : activeTab.kind === "diff" ? (
        <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
          <div
            className="mono"
            style={{
              minHeight: "calc(28px * var(--ui-zoom, 1))",
              maxHeight: "30%",
              overflowY: "auto",
              padding: "3px 10px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 6,
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-surface)",
              fontSize: "var(--fs-xs)",
              color: "var(--ink-secondary)",
              flexShrink: 0,
            }}
          >
            <span
              title={isVirtualDiffPath(activeTab.filePath) ? activeTab.title : activeTab.filePath}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 8,
                minWidth: 0,
                flex: "1 1 auto",
              }}
            >
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}>
                {isVirtualDiffPath(activeTab.filePath) ? activeTab.title : activeTab.filePath}
              </span>
              {isVirtualDiffPath(activeTab.filePath) && (
                <span className="meta-chip" style={{ flexShrink: 0 }}>
                  Virtual
                </span>
              )}
              {diffLineStats && (
                <span
                  aria-label={`${diffLineStats.added} lines added, ${diffLineStats.removed} lines removed`}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 5,
                    flexShrink: 0,
                    padding: "1px 6px",
                    borderRadius: 3,
                    background: "var(--bg-canvas)",
                    border: "1px solid var(--border-hairline)",
                    fontSize: "var(--fs-2xs)",
                    fontWeight: 600,
                  }}
                >
                  <span style={{ color: "var(--sev-ok)" }}>+{diffLineStats.added}</span>
                  <span style={{ color: "var(--sev-critical)" }}>-{diffLineStats.removed}</span>
                </span>
              )}
            </span>
            <div style={{ display: "inline-flex", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
              <button
                type="button"
                className="pill-btn"
                aria-label="Jump to previous diff hunk"
                title="Previous Change"
                onClick={() => {
                  diffEditorRef.current?.goToDiff?.("previous");
                  announce("Jumped to previous diff change", "verbose");
                }}
              >
                <ChevronUp size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Prev</span>
              </button>
              <button
                type="button"
                className="pill-btn"
                aria-label="Jump to next diff hunk"
                title="Next Change"
                onClick={() => {
                  diffEditorRef.current?.goToDiff?.("next");
                  announce("Jumped to next diff change", "verbose");
                }}
              >
                <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>Next</span>
              </button>
              <button
                type="button"
                className={`pill-btn ${!diffSideBySide ? "gold-outline" : ""}`}
                aria-pressed={!diffSideBySide}
                aria-label={diffSideBySide ? "Switch to unified inline diff view" : "Switch to side-by-side diff view"}
                onClick={() => {
                  const next = !diffSideBySide;
                  setDiffSideBySide(next);
                  announce(next ? "Switched to side-by-side diff view" : "Switched to unified inline diff view");
                }}
                title="Toggle Side-by-Side vs Unified Inline Diff"
              >
                {diffSideBySide ? "Inline View" : "Side-by-Side"}
              </button>
              <button
                type="button"
                className={`pill-btn ${diffWordWrap ? "gold-outline" : ""}`}
                aria-pressed={diffWordWrap}
                aria-label={diffWordWrap ? "Disable word wrap in diff view" : "Enable word wrap in diff view"}
                onClick={() => {
                  const next = !diffWordWrap;
                  setDiffWordWrap(next);
                  announce(next ? "Diff word wrap enabled" : "Diff word wrap disabled");
                }}
                title="Toggle word wrap in diff panes"
              >
                Wrap
              </button>
              <button
                type="button"
                className={`pill-btn ${diffIgnoreWhitespace ? "gold-outline" : ""}`}
                aria-pressed={diffIgnoreWhitespace}
                aria-label={
                  diffIgnoreWhitespace
                    ? "Show leading and trailing whitespace differences"
                    : "Ignore leading and trailing whitespace differences"
                }
                onClick={() => {
                  const next = !diffIgnoreWhitespace;
                  setDiffIgnoreWhitespace(next);
                  announce(next ? "Ignoring whitespace differences" : "Showing whitespace differences");
                }}
                title="Ignore leading/trailing whitespace changes in diff view"
              >
                Ignore WS
              </button>
              <button
                type="button"
                className={`pill-btn ${diffPatchCopied ? "sev-ok" : ""}`}
                aria-label="Copy unified diff patch to clipboard"
                title="Copy git-apply compatible unified diff patch"
                onClick={() => {
                  const startTabId = activeTab.id;
                  const patchPath =
                    workspaceRoot && activeTab.filePath && !isVirtualDiffPath(activeTab.filePath)
                      ? relativeToRoot(workspaceRoot, activeTab.filePath)
                      : (activeTab.filePath ?? activeTab.title);
                  const res = buildUnifiedDiffPatch(
                    activeTab.diffOriginal ?? "",
                    activeTab.diffModified ?? "",
                    patchPath
                  );
                  if (!res.patch) {
                    const msg = res.truncated
                      ? "Diff hunk exceeds 256 KB clipboard patch limit"
                      : "No line differences to copy";
                    pushToast("info", msg);
                    announce(msg);
                    return;
                  }
                  void copyTextToClipboard(res.patch).then((ok) => {
                    if (!workbenchMountedRef.current) return;
                    if (!ok) {
                      pushToast("error", "Clipboard write failed while copying unified patch");
                      return;
                    }
                    if (useWorkbenchStore.getState().activeTabId === startTabId) {
                      setDiffPatchCopied(true);
                      if (diffPatchCopiedTimerRef.current !== null) {
                        window.clearTimeout(diffPatchCopiedTimerRef.current);
                      }
                      diffPatchCopiedTimerRef.current = window.setTimeout(() => {
                        diffPatchCopiedTimerRef.current = null;
                        if (workbenchMountedRef.current) setDiffPatchCopied(false);
                      }, 1800);
                    }
                    const suffix = res.truncated ? " (truncated at 256 KB)" : "";
                    pushToast(
                      "success",
                      `Copied unified patch (${res.hunkCount} hunk${res.hunkCount === 1 ? "" : "s"}, +${res.added}/-${res.removed})${suffix}`
                    );
                    announce(`Copied unified diff patch${suffix}`);
                  });
                }}
              >
                {diffPatchCopied ? (
                  <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                ) : (
                  <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                )}
                <span>{diffPatchCopied ? "Copied" : "Copy Patch"}</span>
              </button>
              <button
                type="button"
                className="pill-btn"
                aria-label={`Attach diff ${activeTab.title} to Right Agent Dock`}
                title={`Attach diff ${activeTab.title} to Right Agent Dock`}
                onClick={() => {
                  attachContextChip({
                    id: `diff:${activeTab.id}`,
                    kind: "file",
                    label: `@DIFF:${activeTab.title.slice(0, 20)}`,
                    detail: activeTab.filePath ?? activeTab.title,
                    payload: `--- ORIGINAL ---\n${(activeTab.diffOriginal ?? "").slice(0, 2000)}\n\n+++ MODIFIED +++\n${(activeTab.diffModified ?? "").slice(0, 2000)}`,
                  });
                  pushToast("info", `Attached diff ${activeTab.title} to Agent context`);
                  announce(`Attached diff ${activeTab.title} to Agent context`, "verbose");
                }}
              >
                <Paperclip size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>→ Agent</span>
              </button>
              {activeTab.filePath && !isVirtualDiffPath(activeTab.filePath) && (
                <>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={async () => {
                      const targetPath = activeTab.filePath!;
                      const startRoot = useWorkbenchStore.getState().workspaceRoot;
                      try {
                        const txt = await ipc.readFileText(targetPath);
                        if (!workbenchMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                        openFileTab(targetPath, txt);
                      } catch (e) {
                        if (workbenchMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                          pushToast("error", `Failed to open file: ${String(e)}`);
                        }
                      }
                    }}
                  >
                    Open File
                  </button>
                  <button
                    ref={applyModifiedBtnRef}
                    type="button"
                    className={`pill-btn ${pendingDiffAction === "apply" ? "gold-outline" : "gold"}`}
                    disabled={busyDiffAction !== null}
                    aria-expanded={isConfirmingDiffApply}
                    aria-controls={isConfirmingDiffApply ? "diff-action-confirm" : undefined}
                    onClick={() => setPendingDiffAction((cur) => (cur === "apply" ? null : "apply"))}
                  >
                    <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{busyDiffAction === "apply" ? "Applying…" : "Apply Modified"}</span>
                  </button>
                </>
              )}
              {activeTab.checkpointId && (
                <button
                  ref={revertDiffChkBtnRef}
                  type="button"
                  className="pill-btn gold-outline"
                  disabled={busyDiffAction !== null || anyAgentRunning}
                  aria-expanded={!isDiffCheckpointReverted ? isConfirmingDiffRevert : undefined}
                  aria-controls={!isDiffCheckpointReverted && isConfirmingDiffRevert ? "diff-action-confirm" : undefined}
                  title={
                    isDiffCheckpointReverted
                      ? "Re-apply this reverted checkpoint edit"
                      : anyAgentRunning
                        ? "Wait for active agent run to finish before reverting"
                        : "Revert file to pre-edit checkpoint snapshot"
                  }
                  onClick={() => {
                    if (isDiffCheckpointReverted) {
                      void useWorkbenchStore.getState().reapplyCheckpointById(activeTab.checkpointId!);
                    } else {
                      setPendingDiffAction((cur) => (cur === "revert" ? null : "revert"));
                    }
                  }}
                >
                  <RotateCcw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>
                    {isDiffCheckpointReverted
                      ? "Re-apply Checkpoint"
                      : busyDiffAction === "revert"
                        ? "Reverting…"
                        : "Revert Checkpoint"}
                  </span>
                </button>
              )}
            </div>
          </div>
          {(isConfirmingDiffApply || isConfirmingDiffRevert) && (() => {
            const activeConfirmAction = isConfirmingDiffApply ? "apply" : "revert";
            const diffTargetName = activeTab.filePath ? pathBasename(activeTab.filePath) : activeTab.title;
            const triggerBtn = activeConfirmAction === "apply" ? applyModifiedBtnRef : revertDiffChkBtnRef;
            return (
              <div
                id="diff-action-confirm"
                role="alert"
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setPendingDiffAction(null);
                    restoreFocusSafe(
                      () => triggerBtn.current,
                      () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                      { guardRef: workbenchMountedRef }
                    );
                  }
                }}
                style={{
                  padding: "6px 10px",
                  background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                  borderBottom: "1px solid color-mix(in srgb, var(--sev-critical) 42%, transparent)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  flexWrap: "wrap",
                  fontSize: "var(--fs-xs)",
                  flexShrink: 0,
                }}
              >
                <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                  {activeConfirmAction === "apply" ? (
                    <>Overwrite <strong>{diffTargetName}</strong> on disk with the modified diff?</>
                  ) : (
                    <>Revert <strong>{diffTargetName}</strong> to pre-edit checkpoint snapshot?</>
                  )}
                </span>
                <div style={{ display: "inline-flex", gap: 5, flexShrink: 0, flexWrap: "wrap", maxWidth: "100%" }}>
                  <button
                    type="button"
                    className="pill-btn"
                    autoFocus
                    disabled={busyDiffAction !== null}
                    onClick={() => {
                      setPendingDiffAction(null);
                      restoreFocusSafe(
                        () => triggerBtn.current,
                        () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                        { guardRef: workbenchMountedRef }
                      );
                    }}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="pill-btn danger"
                    disabled={busyDiffAction !== null || (activeConfirmAction === "revert" && anyAgentRunning)}
                    onClick={async () => {
                      if (busyDiffActionRef.current) return;
                      const action = activeConfirmAction;
                      setPendingDiffAction(null);
                      if (action === "apply" && activeTab.filePath && !isVirtualDiffPath(activeTab.filePath)) {
                        const targetPath = activeTab.filePath;
                        const curApplySt = useWorkbenchStore.getState();
                        const startRoot = curApplySt.workspaceRoot;
                        const safePath = startRoot
                          ? resolvePathWithinWorkspaceOrMounts(
                              startRoot,
                              curApplySt.canonicalWorkspaceRoot,
                              curApplySt.mountedFolders,
                              targetPath
                            )
                          : null;
                        if (!safePath) {
                          curApplySt.pushToast("error", "Refusing to apply diff outside the active workspace or mounted folders");
                          restoreFocusSafe(
                            () => applyModifiedBtnRef.current,
                            () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                            { onlyIfDropped: true, guardRef: workbenchMountedRef }
                          );
                          return;
                        }
                        const dirtyTargetTab = curApplySt.openTabs.find(
                          (t) =>
                            t.kind === "editor" &&
                            t.dirty &&
                            t.filePath &&
                            pathsEqualCrossPlatform(t.filePath, safePath)
                        );
                        if (dirtyTargetTab && dirtyTargetTab.content !== (activeTab.diffModified ?? "")) {
                          curApplySt.pushToast(
                            "warning",
                            `Save or discard unsaved editor edits in ${dirtyTargetTab.title} before applying diff.`
                          );
                          restoreFocusSafe(
                            () => applyModifiedBtnRef.current,
                            () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                            { onlyIfDropped: true, guardRef: workbenchMountedRef }
                          );
                          return;
                        }
                        const roMount = isPathInReadOnlyMount(curApplySt, safePath);
                        if (roMount) {
                          curApplySt.pushToast(
                            "warning",
                            `Cannot apply diff into read-only mount "${pathBasename(roMount.path) || roMount.path}". Re-mount as read_write first.`
                          );
                          restoreFocusSafe(
                            () => applyModifiedBtnRef.current,
                            () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                            { onlyIfDropped: true, guardRef: workbenchMountedRef }
                          );
                          return;
                        }
                        busyDiffActionRef.current = true;
                        setBusyDiffAction("apply");
                        try {
                          const modText = activeTab.diffModified ?? "";
                          await ipc.writeFileText(safePath, modText, null, startRoot);
                          const cur = useWorkbenchStore.getState();
                          if (!workbenchMountedRef.current || cur.workspaceRoot !== startRoot) return;
                          const existingTab = cur.openTabs.find(
                            (t) =>
                              t.kind === "editor" &&
                              Boolean(t.filePath) &&
                              pathsEqualCrossPlatform(t.filePath!, safePath)
                          );
                          if (existingTab) {
                            cur.markTabSaved(existingTab.id, modText, true);
                          }
                          cur.bumpExplorerRefresh();
                          void cur.refreshFileSastDiagnostics(safePath);
                          cur.pushToast("success", `Applied modified diff to ${diffTargetName}`);
                          announce(`Applied modified diff to ${diffTargetName}`);
                        } catch (e) {
                          if (workbenchMountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                            useWorkbenchStore.getState().pushToast("error", `Apply failed: ${String(e)}`);
                          }
                        } finally {
                          busyDiffActionRef.current = false;
                          if (workbenchMountedRef.current) {
                            setBusyDiffAction(null);
                            restoreFocusSafe(
                              () => applyModifiedBtnRef.current,
                              () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                              { onlyIfDropped: true, guardRef: workbenchMountedRef }
                            );
                          }
                        }
                      } else if (action === "revert" && activeTab.checkpointId) {
                        busyDiffActionRef.current = true;
                        setBusyDiffAction("revert");
                        const startRoot = useWorkbenchStore.getState().workspaceRoot;
                        let revertedNow = false;
                        try {
                          const res = await revertCheckpointById(activeTab.checkpointId);
                          if (!workbenchMountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                          revertedNow = Boolean(
                            res.ok ||
                              useWorkbenchStore
                                .getState()
                                .checkpoints.find((c) => c.id === activeTab.checkpointId)?.reverted
                          );
                          if (revertedNow) {
                            announce(`Reverted checkpoint for ${diffTargetName}`);
                          }
                        } finally {
                          busyDiffActionRef.current = false;
                          if (workbenchMountedRef.current) {
                            setBusyDiffAction(null);
                            restoreFocusSafe(
                              () =>
                                revertedNow
                                  ? applyModifiedBtnRef.current
                                  : revertDiffChkBtnRef.current ?? applyModifiedBtnRef.current,
                              () =>
                                applyModifiedBtnRef.current ??
                                document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                              { onlyIfDropped: true, guardRef: workbenchMountedRef }
                            );
                          }
                        }
                      }
                    }}
                  >
                    {activeConfirmAction === "apply" ? "Confirm Overwrite" : "Confirm Revert"}
                  </button>
                </div>
              </div>
            );
          })()}
          <div style={{ flex: 1, minHeight: 0 }}>
            <DiffEditor
              height="100%"
              language={activeTab.language ?? "plaintext"}
              original={activeTab.diffOriginal ?? ""}
              modified={activeTab.diffModified ?? ""}
              theme={`abliterated-${resolvedThemeId}`}
              onMount={(ed) => {
                const typed = ed as unknown as {
                  goToDiff?: (target: "next" | "previous") => void;
                  getOriginalEditor?: () => {
                    getModel?: () => { updateOptions?: (opts: { tabSize?: number; insertSpaces?: boolean }) => void } | null;
                  } | null;
                  getModifiedEditor?: () => {
                    focus?: () => void;
                    getModel?: () => { updateOptions?: (opts: { tabSize?: number; insertSpaces?: boolean }) => void } | null;
                  } | null;
                };
                diffEditorRef.current = typed;
                const indentOpts = {
                  tabSize: settings.editorTabSize ?? 2,
                  insertSpaces: settings.editorInsertSpaces ?? true,
                };
                typed.getOriginalEditor?.()?.getModel?.()?.updateOptions?.(indentOpts);
                typed.getModifiedEditor?.()?.getModel?.()?.updateOptions?.(indentOpts);
                restoreFocusSafe(
                  () => {
                    const modEd = typed.getModifiedEditor?.();
                    if (modEd?.focus) {
                      modEd.focus();
                      return true;
                    }
                    return document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn");
                  },
                  () => document.querySelector<HTMLButtonElement>(".tab-item.active .tab-item-btn"),
                  { onlyIfDropped: true, guardRef: workbenchMountedRef }
                );
              }}
              options={{
                readOnly: true,
                renderSideBySide: diffSideBySide,
                wordWrap: diffWordWrap ? "on" : "off",
                diffWordWrap: diffWordWrap ? "on" : "off",
                ignoreTrimWhitespace: diffIgnoreWhitespace,
                minimap: { enabled: settings.editorMinimap },
                stickyScroll: { enabled: settings.editorStickyScroll ?? true },
                renderWhitespace: settings.editorRenderWhitespace ?? "selection",
                guides: {
                  bracketPairs: settings.editorBracketPairGuides ?? true,
                  indentation: true,
                },
                bracketPairColorization: { enabled: settings.editorBracketPairGuides ?? true },
                fontFamily: settings.editorFontFamily,
                fontSize: Math.round(settings.editorFontSize * ((settings.uiZoom ?? 100) / 100) * 2) / 2,
                lineHeight: Math.round(settings.editorFontSize * ((settings.uiZoom ?? 100) / 100) * 1.52),
                smoothScrolling: !effectiveReducedMotion,
                cursorBlinking: effectiveReducedMotion ? "solid" : "blink",
                cursorSmoothCaretAnimation: "off",
                scrollBeyondLastLine: false,
              }}
            />
          </div>
        </div>
      ) : activeTab.kind === "image" ? (
        <div
          style={{
            flex: 1,
            minHeight: 0,
            display: "flex",
            flexDirection: "column",
            background: "var(--bg-canvas)",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              padding: "6px 12px",
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-surface)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
              <span className="eyebrow" style={{ color: "var(--accent-gold)" }}>Image Preview</span>
              <span
                className="mono"
                style={{
                  fontSize: "var(--fs-xs)",
                  color: "var(--ink-secondary)",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={activeTab.filePath ?? activeTab.subtitle ?? activeTab.title}
              >
                {activeTab.subtitle ?? activeTab.title}
              </span>
            </div>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 5, flexWrap: "wrap", flexShrink: 0, maxWidth: "100%" }}>
              <button
                type="button"
                className={`code-action-btn ${imageZoom === "fit" ? "gold" : ""}`}
                aria-pressed={imageZoom === "fit"}
                onClick={() => setImageZoom("fit")}
                title="Fit image to viewport"
              >
                Fit
              </button>
              <button
                type="button"
                className={`code-action-btn ${imageZoom === 100 ? "gold" : ""}`}
                aria-pressed={imageZoom === 100}
                onClick={() => setImageZoom(100)}
                title="Actual size (100%)"
              >
                100%
              </button>
              <button
                type="button"
                className="code-action-btn"
                aria-label="Zoom image out"
                title="Zoom Out"
                onClick={() => setImageZoom((z) => Math.max(25, (z === "fit" ? 100 : z) - 25))}
              >
                −
              </button>
              <button
                type="button"
                className="code-action-btn"
                aria-label="Zoom image in"
                title="Zoom In"
                onClick={() => setImageZoom((z) => Math.min(300, (z === "fit" ? 100 : z) + 25))}
              >
                +
              </button>
              {imageZoom !== "fit" && (
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                  {imageZoom}%
                </span>
              )}
              {activeTab.filePath && (
                <>
                  <button
                    type="button"
                    className="code-action-btn"
                    onClick={() =>
                      void copyTextToClipboard(activeTab.filePath!).then((ok) =>
                        pushToast(ok ? "info" : "error", ok ? "Copied image path" : "Clipboard write failed")
                      )
                    }
                    title="Copy full image file path"
                  >
                    <Copy size={10} aria-hidden="true" />
                    <span>Copy Path</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      attachContextChip({
                        id: `img:${activeTab.filePath}`,
                        kind: activeTab.imageDataUrl ? "image" : "file",
                        label: `@${activeTab.title}`,
                        detail: activeTab.subtitle ?? activeTab.filePath ?? activeTab.title,
                        payload: `Image artifact path: ${activeTab.subtitle ?? activeTab.filePath}`,
                        imageDataUrl: activeTab.imageDataUrl,
                      });
                      useWorkbenchStore.getState().focusAgentStage();
                      pushToast(
                        "info",
                        activeTab.imageDataUrl
                          ? `Attached ${activeTab.title} image to Agent`
                          : `Attached ${activeTab.title} path to Agent`
                      );
                      announce(`Attached ${activeTab.title} to Agent`, "verbose");
                    }}
                  >
                    <Paperclip size={10} aria-hidden="true" />
                    <span>{activeTab.imageDataUrl ? "Attach Image → Agent" : "Attach Path → Agent"}</span>
                  </button>
                </>
              )}
            </div>
          </div>
          <div
            role="region"
            aria-label={`Image preview: ${activeTab.title}`}
            tabIndex={0}
            style={{
              flex: 1,
              minHeight: 0,
              overflow: "auto",
              display: "flex",
              alignItems: imageZoom === "fit" ? "center" : "flex-start",
              justifyContent: imageZoom === "fit" ? "center" : "flex-start",
              padding: 16,
              background: "var(--bg-void)",
            }}
          >
            {activeTab.imageDataUrl ? (
              <img
                key={activeTab.id}
                ref={imageElRef}
                src={activeTab.imageDataUrl}
                alt={activeTab.subtitle ?? activeTab.title}
                onLoad={(e) => {
                  const nw = e.currentTarget.naturalWidth;
                  if (nw > 0) setImageNaturalWidth(nw);
                }}
                style={{
                  maxWidth: imageZoom === "fit" ? "100%" : "none",
                  maxHeight: imageZoom === "fit" ? "100%" : "none",
                  width:
                    imageZoom === "fit"
                      ? undefined
                      : imageNaturalWidth
                        ? `${Math.round((imageNaturalWidth * imageZoom) / 100)}px`
                        : `${imageZoom}%`,
                  objectFit: "contain",
                  borderRadius: 6,
                  border: "1px solid var(--border-hairline)",
                  boxShadow: "var(--shadow-popover)",
                  margin: imageZoom === "fit" ? undefined : "auto",
                }}
              />
            ) : (
              <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                Image preview unavailable.
              </div>
            )}
          </div>
        </div>
      ) : activeTab.kind === "repeater" ? (
        <RepeaterAndDecoderView />
      ) : activeTab.kind === "graph" ? (
        <LazyViewBoundary
          key="lazy-graph"
          label="Agent Swarm & DAG"
          onRetryReset={lazySwarmHandle.reset}
          renderContent={() =>
            React.createElement(lazySwarmHandle.getComponent(), {
              renderDagCanvas: (onInspectLaneThread) => (
                <ExplorationGraphView onInspectLaneThread={onInspectLaneThread} />
              ),
            })
          }
        />
      ) : activeTab.kind === "finding" ? (
        <FindingDetailView findingId={activeTab.findingId ?? "f-001"} />
      ) : activeTab.kind === "telemetry" ? (
        <LazyViewBoundary
          key="lazy-telemetry"
          label="Telemetry & Data Hub"
          onRetryReset={lazyTelemetryHandle.reset}
          renderContent={() => React.createElement(lazyTelemetryHandle.getComponent())}
        />
      ) : (
        <LazyViewBoundary
          key="lazy-settings"
          label="Settings"
          onRetryReset={lazySettingsHandle.reset}
          renderContent={() => React.createElement(lazySettingsHandle.getComponent())}
        />
      )}
        </div>
      )}
      <ContextMenu
        open={!!wbExtraCtx}
        x={wbExtraCtx?.x ?? 0}
        y={wbExtraCtx?.y ?? 0}
        items={wbExtraCtx?.items ?? []}
        onClose={() => setWbExtraCtx(null)}
        ariaLabel={wbExtraCtx?.label ?? "Workbench context menu"}
      />
      <ContextMenu
        open={!!tabCtxMenu}
        x={tabCtxMenu?.x ?? 0}
        y={tabCtxMenu?.y ?? 0}
        items={tabCtxMenu ? buildTabContextItems(tabCtxMenu.tabId) : []}
        onClose={() => setTabCtxMenu(null)}
        ariaLabel="Editor tab context menu"
      />
      <ContextMenu
        open={Boolean(editorViewMenu && activeTab?.kind === "editor")}
        x={editorViewMenu?.x ?? 0}
        y={editorViewMenu?.y ?? 0}
        onClose={() => {
          setEditorViewMenu(null);
          restoreFocusSafe(() => editorViewBtnRef.current, () => newFileBtnRef.current, { onlyIfDropped: true });
        }}
        ariaLabel="Editor tools and view options"
        items={
          activeTab?.kind === "editor"
            ? [
                ...(gitSummary.isRepo &&
                workspaceRoot &&
                activeTab.filePath &&
                resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, activeTab.filePath)
                  ? [
                      {
                        id: "git-blame",
                        label: gitBlameOpen ? `Hide Git Blame (${toggleBlameKey})` : `Inline Git Blame (${toggleBlameKey})`,
                        icon: <Clock size={12} />,
                        onSelect: () => {
                          const next = !gitBlameOpen;
                          setGitBlameOpen(next);
                          announce(next ? "Enabled inline Git Blame attribution" : "Disabled inline Git Blame attribution");
                        },
                      },
                      {
                        id: "git-history",
                        label: fileHistoryOpen ? "Hide Git File History" : "Git Commit History",
                        icon: <History size={12} />,
                        onSelect: () => {
                          const next = !fileHistoryOpen;
                          if (next) {
                            setGitHunkPeekOpen(false);
                            setProblemPeekOpen(false);
                            setConfirmIgnoreRule(false);
                          }
                          setFileHistoryOpen(next);
                          if (next && activeTab.filePath) {
                            void loadFileGitHistory(activeTab.id, activeTab.filePath);
                          }
                        },
                      },
                      { id: "sep-git", divider: true as const },
                    ]
                  : []),
                ...(canBookmarkTarget && bookmarkTargetTab?.filePath && bookmarkTargetPos
                  ? [
                      {
                        id: "toggle-bm",
                        label: isCurrentLineBookmarked
                          ? `Remove Bookmark (L${bookmarkTargetPos.line})`
                          : `Bookmark Line ${bookmarkTargetPos.line}`,
                        icon: <Bookmark size={12} />,
                        onSelect: () => {
                          toggleBookmark(
                            bookmarkTargetTab.filePath!,
                            bookmarkTargetPos.line,
                            bookmarkTargetPos.preview
                          );
                        },
                      },
                    ]
                  : []),
                ...(workspaceRoot && workspaceBookmarks.length > 0
                  ? [
                      {
                        id: "browse-bm",
                        label: `Browse Bookmarks (${workspaceBookmarks.length})`,
                        icon: <Bookmark size={12} />,
                        onSelect: () => setCommandPaletteOpen(true, "bm:"),
                      },
                    ]
                  : []),
                ...(canBookmarkTarget || (workspaceRoot && workspaceBookmarks.length > 0)
                  ? [{ id: "sep-bm", divider: true as const }]
                  : []),
                {
                  id: "word-wrap",
                  label: settings.editorWordWrap ? "✓ Word Wrap: On" : "Word Wrap: Off",
                  icon: <Columns2 size={12} />,
                  onSelect: () => {
                    const next = !settings.editorWordWrap;
                    updateSettings({ editorWordWrap: next });
                    announce(`Word wrap ${next ? "enabled" : "disabled"}`);
                  },
                },
                {
                  id: "minimap",
                  label: settings.editorMinimap ? "✓ Minimap: On" : "Minimap: Off",
                  icon: <LayoutGrid size={12} />,
                  onSelect: () => {
                    const next = !settings.editorMinimap;
                    updateSettings({ editorMinimap: next });
                    announce(`Editor minimap ${next ? "enabled" : "disabled"}`);
                  },
                },
              ]
            : []
        }
      />

      {/* Quick Document Symbol Outline Modal (Mod+Shift+O) */}
      {symbolOutlineOpen && symbolTargetTab && (
        <div
          id="symbol-outline-dialog"
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={`Go to symbol in ${symbolTargetTab.title}`}
          onClick={() => closeSymbolOutline(true)}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              e.nativeEvent.stopPropagation();
              closeSymbolOutline(true);
            } else if (e.key === "Tab") {
              e.preventDefault();
              if (symbolQuery.length > 0 && symbolClearBtnRef.current) {
                if (document.activeElement === symbolInputRef.current) {
                  symbolClearBtnRef.current.focus();
                } else {
                  symbolInputRef.current?.focus();
                }
              } else {
                symbolInputRef.current?.focus();
              }
            }
          }}
        >
          <div className="palette-box" onClick={(e) => e.stopPropagation()}>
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
              <ListTree size={15} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />
              <input
                ref={symbolInputRef}
                type="text"
                role="combobox"
                aria-label="Filter document symbols"
                aria-expanded={filteredSymbols.length > 0}
                aria-controls={filteredSymbols.length > 0 ? "symbol-outline-listbox" : undefined}
                aria-activedescendant={
                  filteredSymbols[safeSymbolIdx] ? `symbol-opt-${safeSymbolIdx}` : undefined
                }
                aria-autocomplete="list"
                value={symbolQuery}
                onChange={(e) => {
                  setSymbolQuery(e.target.value);
                  setSymbolSelectedIdx(0);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    closeSymbolOutline(true);
                  } else if (e.key === "Tab") {
                    e.preventDefault();
                    e.stopPropagation();
                    if (symbolQuery.length > 0 && symbolClearBtnRef.current) {
                      symbolClearBtnRef.current.focus();
                    }
                  } else if (e.key === "ArrowDown") {
                    e.preventDefault();
                    if (filteredSymbols.length > 0) {
                      setSymbolSelectedIdx((safeSymbolIdx + 1) % filteredSymbols.length);
                    }
                  } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    if (filteredSymbols.length > 0) {
                      setSymbolSelectedIdx(
                        (safeSymbolIdx - 1 + filteredSymbols.length) % filteredSymbols.length
                      );
                    }
                  } else if (e.key === "Enter" && !isImeComposing(e)) {
                    e.preventDefault();
                    const picked = filteredSymbols[safeSymbolIdx] ?? filteredSymbols[0];
                    if (picked) jumpToSymbol(picked);
                  }
                }}
                placeholder={`Go to symbol in ${symbolTargetTab.title} (${docSymbols.length} found)…`}
                className="palette-input"
              />
              {symbolQuery.length > 0 && (
                <button
                  ref={symbolClearBtnRef}
                  type="button"
                  className="icon-btn"
                  aria-label="Clear symbol filter"
                  title="Clear filter"
                  onClick={() => {
                    setSymbolQuery("");
                    setSymbolSelectedIdx(0);
                    restoreFocusSafe(() => symbolInputRef.current, undefined, { guardRef: workbenchMountedRef });
                  }}
                  style={{
                    width: "calc(18px * var(--ui-zoom, 1))",
                    height: "calc(18px * var(--ui-zoom, 1))",
                    flexShrink: 0,
                  }}
                >
                  <X size={10} aria-hidden="true" />
                </button>
              )}
              <kbd className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", flexShrink: 0 }}>
                ESC
              </kbd>
            </div>

            {filteredSymbols.length === 0 ? (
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
                {docSymbols.length === 0
                  ? "No functions, types, structs, or headings detected in this file."
                  : `No symbols matching "${symbolQuery}".`}
              </div>
            ) : (
              <div
                ref={symbolListRef}
                id="symbol-outline-listbox"
                role="listbox"
                aria-label="Document symbols"
                style={{
                  flex: 1,
                  minHeight: 0,
                  maxHeight: "min(calc(360px * var(--ui-zoom, 1)), 60vh)",
                  overflowY: "auto",
                  padding: 6,
                }}
              >
                {filteredSymbols.map((sym, idx) => (
                  <button
                    key={sym.id}
                    id={`symbol-opt-${idx}`}
                    type="button"
                    role="option"
                    aria-selected={idx === safeSymbolIdx}
                    tabIndex={-1}
                    onClick={() => jumpToSymbol(sym)}
                    onMouseEnter={() => setSymbolSelectedIdx(idx)}
                    style={{
                      width: "100%",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                      padding: "6px 10px",
                      borderRadius: 4,
                      border: "none",
                      cursor: "pointer",
                      textAlign: "left",
                      background: idx === safeSymbolIdx ? "var(--accent-gold-wash)" : "transparent",
                      color: idx === safeSymbolIdx ? "var(--ink-primary)" : "var(--ink-secondary)",
                    }}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                      <span
                        className="meta-chip"
                        style={{ flexShrink: 0, minWidth: "calc(46px * var(--ui-zoom, 1))", justifyContent: "center" }}
                      >
                        {sym.kind}
                      </span>
                      <span
                        className="mono"
                        title={sym.name}
                        style={{
                          fontSize: "var(--fs-sm)",
                          fontWeight: 500,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {sym.name}
                      </span>
                      {sym.detail && (
                        <span
                          className="mono"
                          title={sym.detail}
                          style={{
                            fontSize: "var(--fs-2xs)",
                            color: idx === safeSymbolIdx ? "var(--ink-secondary)" : "var(--ink-muted)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {sym.detail}
                        </span>
                      )}
                    </span>
                    <span
                      className="mono"
                      style={{
                        fontSize: "var(--fs-xs)",
                        color: idx === safeSymbolIdx ? "var(--ink-secondary)" : "var(--ink-muted)",
                        flexShrink: 0,
                      }}
                    >
                      Ln {sym.lineNumber}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </main>
  );
};
