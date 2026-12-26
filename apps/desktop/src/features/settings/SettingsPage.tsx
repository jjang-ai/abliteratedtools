// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Database,
  Download,
  FolderOpen,
  FlaskConical,
  Globe,
  KeyRound,
  Keyboard,
  Lock,
  Palette,
  Pencil,
  Play,
  Plug,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Shield,
  SlidersHorizontal,
  Square,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import {
  PROVIDER_PRESETS,
  type AgentConfig,
  type AgentPersonaId,
  type CustomPromptSnippet,
  type OrchestrationMode,
  type ProviderDiagnosticResult,
  type ProviderId,
  type RemoteModelDescriptor,
  type ProxyPoolSnapshot,
  type ProxyRotationStrategy,
  type ReasoningEffort,
  type SystemPermissionsReport,
  type ThemeId,
  type WireFormat,
  type WorkspaceSessionSummary,
} from "@abliterated/contracts";
import { THEMES, applyThemeToDocument } from "@abliterated/theme";
import { useShallow } from "zustand/react/shallow";
import {
  LYBER_AUTO_IMPORT_DISMISSED_KEY,
  resolveProviderBaseUrl,
  useWorkbenchStore,
} from "@/stores/useWorkbenchStore";
import { Dropdown, ToggleSwitch } from "@/components/ui/Controls";
import {
  ipc,
  type LocalCaStatus,
  type McpDiscoveryResult,
  type McpServerConfig,
  type McpToolInfo,
  type ProviderKeyStatus,
  type StorageStats,
} from "@/lib/ipc";
import { formatBytes } from "@/lib/chatFileLinks";
import { isMacPlatform, modKey } from "@/lib/platform";
import { isImeComposing } from "@/lib/ime";
import { joinPath, pathBasename, pathsEqualCrossPlatform } from "@/lib/pathUtils";
import {
  MAX_COST_MICRO_USDC,
  MAX_THINKING_TOKEN_BUDGET,
  clampMaxCostMicroUsdc,
  clampThinkingTokenBudget,
  copyTextToClipboard,
  formatProxyUrlForShell,
  isProxyAddrDiverged,
  formatShellArgsQuoteAware,
  parseShellArgsQuoteAware,
  sanitizeMarkdownTableCell,
} from "@/lib/agentSecurity";
import {
  exportSanitizedSettingsProfile,
  parseSanitizedSettingsProfile,
} from "@/lib/settingsProfile";
import { APP_VERSION, compareSemver } from "@/lib/updatePolicy";
import {
  MAX_CUSTOM_SNIPPETS,
  MAX_SNIPPET_PROMPT_LEN,
  normalizeSlashCmd,
  sanitizeCustomPromptSnippets,
  validateCustomSnippetDraft,
} from "@/lib/promptSnippets";
import { auditLiveThemeContrast, formatCssColor, parseCssColor, type ContrastAuditRow } from "@/lib/contrastAudit";
import { searchSettingsCatalog, type SettingsSectionId } from "@/lib/settingsSearch";
import { LANGUAGE_OPTIONS, getLanguageMeta, resolveUiLanguage, translate, type I18nKey } from "@/lib/i18n";
import { useI18n } from "@/hooks/useI18n";
import {
  DEFAULT_KEYBINDINGS,
  MODIFIER_ONLY_KEYS,
  chordFromKeyboardEvent,
  findKeybindingConflicts,
  findReservedChordConflict,
  formatChordForDisplay,
  resolveChord,
  sanitizeKeybindingOverrides,
  type KeybindingActionId,
} from "@/lib/keybindings";

type CanonicalSettingsTab =
  | "appearance"
  | "providers"
  | "agent-defaults"
  | "safety"
  | "proxy"
  | "keybindings"
  | "system";

const CANONICAL_TAB_MEMBERS: Record<CanonicalSettingsTab, SettingsSectionId[]> = {
  appearance: ["appearance", "accessibility", "terminal"],
  providers: ["providers"],
  "agent-defaults": ["agent-defaults", "mcp"],
  safety: ["safety"],
  proxy: ["proxy"],
  keybindings: ["keybindings", "sessions"],
  system: ["system", "protocol-lab", "about"],
};

function resolveCanonicalTab(id: string): CanonicalSettingsTab {
  switch (id) {
    case "appearance":
    case "accessibility":
    case "terminal":
      return "appearance";
    case "providers":
      return "providers";
    case "agent-defaults":
    case "mcp":
      return "agent-defaults";
    case "safety":
    case "security":
      return "safety";
    case "proxy":
      return "proxy";
    case "keybindings":
    case "sessions":
    case "data":
      return "keybindings";
    case "system":
    case "protocol-lab":
    case "about":
      return "system";
    default:
      return "providers";
  }
}

const SECTIONS: Array<{
  id: CanonicalSettingsTab;
  label: string;
  labelKey: I18nKey;
  Icon: React.FC<{ size?: number; "aria-hidden"?: boolean | "true" | "false" }>;
}> = [
  { id: "appearance", label: "General", labelKey: "settings.sec.appearance", Icon: Palette },
  { id: "providers", label: "Providers & Models", labelKey: "settings.sec.providers", Icon: Bot },
  { id: "agent-defaults", label: "Agent & Harness", labelKey: "settings.sec.agentDefaults", Icon: SlidersHorizontal },
  { id: "safety", label: "Security & Scope", labelKey: "settings.sec.safety", Icon: Shield },
  { id: "proxy", label: "Network & Proxy", labelKey: "settings.sec.proxy", Icon: Globe },
  { id: "keybindings", label: "Keybindings & Data", labelKey: "settings.sec.keybindings", Icon: Keyboard },
  { id: "system", label: "Advanced & Diagnostics", labelKey: "settings.sec.system", Icon: Cpu },
];

const WIRE_FORMAT_OPTIONS: Array<{ value: WireFormat; label: string }> = [
  { value: "openai-chat", label: "Chat Completions (/v1/chat/completions)" },
  { value: "openai-responses", label: "Responses API (/v1/responses)" },
  { value: "anthropic-messages", label: "Anthropic Messages (/v1/messages)" },
  { value: "gemini", label: "Gemini OpenAI-Compat (/openai/chat/completions)" },
];

export const SettingsPage: React.FC = () => {
  const { lang: activeUiLang, detected: detectedSystemLang, isAuto: isAutoLanguage, preference: uiLangPref, t } = useI18n();
  const {
    settings,
    workspaceRoot,
    providerBaseUrls,
    remoteModelsByProvider,
    syncingProviders,
    activeThreadConfig,
    activeThreadId,
    httpRecords,
    auditLogs,
    scopeRules,
    addScopeRule,
    toggleScopeRule,
    removeScopeRule,
    mountedFolders,
    mountExternalFolder,
    unmountExternalFolder,
    detectedTools,
    setDetectedTools,
    proxyRunning,
    proxyIntercepting,
    proxyMitmEnabled,
    proxyAllowInsecureTls,
    activeProxyAddr,
    toggleProxyRunning,
    toggleProxyIntercepting,
    toggleProxyMitm,
    toggleProxyAllowInsecureTls,
    proxyPoolSnapshot: proxyPool,
    sandboxBrowserStatus,
    refreshProxyPool,
    setProxyPoolStrategy,
    importProxyPoolList,
    probeProxyPool,
    setProxyPoolEntryEnabled,
    removeProxyPoolEntry,
    clearProxyPool,
    refreshSandboxBrowserStatus,
    restartProxyOnConfiguredPort,
    lyberAccountStatus,
    signingInLyber,
    reopeningLyber,
    refreshLyberAccountStatus,
    signInWithLyberAccount,
    reopenLyberSignInAccount,
    cancelLyberSignInAccount,
    disconnectLyberAccount,
    providerKeyStatuses,
    refreshProviderKeyStatuses,
    appUpdateInfo,
    checkingForUpdates,
    lastUpdateCheckAt,
    checkForAppUpdates,
    skipAppUpdateVersion,
    disableAutoUpdateChecks,
    updateSettings,
    setProviderBaseUrl,
    setProviderKeyStatus,
    refreshMcpServers,
    mcpServerHealth,
    setMcpServerHealth,
    setRemoteModels,
    syncProviderModels,
    updateActiveAgentConfig,
    setExecutionPolicyEverywhere,
    removeMcpServerFromAllThreads,
    openFileTab,
    reloadOpenTabFromDisk,
    openWorkspace,
    removeWorkspaceFromList,
    hydrateFromSqlite,
    persistToSqlite,
    drainPendingPersist,
    refreshCheckpoints,
    clearHttpRecords,
    clearAuditLogs,
    pendingSettingsSection,
    clearPendingSettingsSection,
    pushToast,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      settings: s.settings,
      workspaceRoot: s.workspaceRoot,
      providerBaseUrls: s.providerBaseUrls,
      remoteModelsByProvider: s.remoteModelsByProvider,
      syncingProviders: s.syncingProviders,
      activeThreadConfig: (s.threads.find((t) => t.id === s.activeThreadId) ?? s.threads[0])?.config,
      activeThreadId: s.activeThreadId,
      httpRecords: s.httpRecords,
      auditLogs: s.auditLogs,
      scopeRules: s.scopeRules,
      addScopeRule: s.addScopeRule,
      toggleScopeRule: s.toggleScopeRule,
      removeScopeRule: s.removeScopeRule,
      mountedFolders: s.mountedFolders,
      mountExternalFolder: s.mountExternalFolder,
      unmountExternalFolder: s.unmountExternalFolder,
      detectedTools: s.detectedTools,
      setDetectedTools: s.setDetectedTools,
      proxyRunning: s.proxyRunning,
      proxyIntercepting: s.proxyIntercepting,
      proxyMitmEnabled: s.proxyMitmEnabled,
      proxyAllowInsecureTls: s.proxyAllowInsecureTls,
      activeProxyAddr: s.activeProxyAddr,
      toggleProxyRunning: s.toggleProxyRunning,
      toggleProxyIntercepting: s.toggleProxyIntercepting,
      toggleProxyMitm: s.toggleProxyMitm,
      toggleProxyAllowInsecureTls: s.toggleProxyAllowInsecureTls,
      proxyPoolSnapshot: s.proxyPoolSnapshot,
      sandboxBrowserStatus: s.sandboxBrowserStatus,
      refreshProxyPool: s.refreshProxyPool,
      setProxyPoolStrategy: s.setProxyPoolStrategy,
      importProxyPoolList: s.importProxyPoolList,
      probeProxyPool: s.probeProxyPool,
      setProxyPoolEntryEnabled: s.setProxyPoolEntryEnabled,
      removeProxyPoolEntry: s.removeProxyPoolEntry,
      clearProxyPool: s.clearProxyPool,
      refreshSandboxBrowserStatus: s.refreshSandboxBrowserStatus,
      restartProxyOnConfiguredPort: s.restartProxyOnConfiguredPort,
      lyberAccountStatus: s.lyberAccountStatus,
      signingInLyber: s.signingInLyber,
      reopeningLyber: s.reopeningLyber,
      refreshLyberAccountStatus: s.refreshLyberAccountStatus,
      signInWithLyberAccount: s.signInWithLyberAccount,
      reopenLyberSignInAccount: s.reopenLyberSignInAccount,
      cancelLyberSignInAccount: s.cancelLyberSignInAccount,
      disconnectLyberAccount: s.disconnectLyberAccount,
      providerKeyStatuses: s.providerKeyStatuses,
      refreshProviderKeyStatuses: s.refreshProviderKeyStatuses,
      appUpdateInfo: s.appUpdateInfo,
      checkingForUpdates: s.checkingForUpdates,
      lastUpdateCheckAt: s.lastUpdateCheckAt,
      checkForAppUpdates: s.checkForAppUpdates,
      skipAppUpdateVersion: s.skipAppUpdateVersion,
      disableAutoUpdateChecks: s.disableAutoUpdateChecks,
      updateSettings: s.updateSettings,
      setProviderBaseUrl: s.setProviderBaseUrl,
      setProviderKeyStatus: s.setProviderKeyStatus,
      refreshMcpServers: s.refreshMcpServers,
      mcpServerHealth: s.mcpServerHealth,
      setMcpServerHealth: s.setMcpServerHealth,
      setRemoteModels: s.setRemoteModels,
      syncProviderModels: s.syncProviderModels,
      updateActiveAgentConfig: s.updateActiveAgentConfig,
      setExecutionPolicyEverywhere: s.setExecutionPolicyEverywhere,
      removeMcpServerFromAllThreads: s.removeMcpServerFromAllThreads,
      openFileTab: s.openFileTab,
      reloadOpenTabFromDisk: s.reloadOpenTabFromDisk,
      openWorkspace: s.openWorkspace,
      removeWorkspaceFromList: s.removeWorkspaceFromList,
      hydrateFromSqlite: s.hydrateFromSqlite,
      persistToSqlite: s.persistToSqlite,
      drainPendingPersist: s.drainPendingPersist,
      refreshCheckpoints: s.refreshCheckpoints,
      clearHttpRecords: s.clearHttpRecords,
      clearAuditLogs: s.clearAuditLogs,
      pendingSettingsSection: s.pendingSettingsSection,
      clearPendingSettingsSection: s.clearPendingSettingsSection,
      pushToast: s.pushToast,
      announce: s.announce,
    }))
  );

  const [section, setSection] = useState<CanonicalSettingsTab>("providers");
  const awaitingTopUpRefreshRef = useRef(false);
  useEffect(() => {
    if (section === "providers") {
      void refreshLyberAccountStatus();
    }
  }, [section, refreshLyberAccountStatus]);

  useEffect(() => {
    const onWinFocus = () => {
      if (awaitingTopUpRefreshRef.current) {
        awaitingTopUpRefreshRef.current = false;
        void refreshLyberAccountStatus();
      }
    };
    window.addEventListener("focus", onWinFocus);
    return () => window.removeEventListener("focus", onWinFocus);
  }, [refreshLyberAccountStatus]);
  const [filter, setFilter] = useState("");
  const [searchIdx, setSearchIdx] = useState(0);
  const [matchedBanner, setMatchedBanner] = useState<{ title: string; description: string; sectionLabel: string } | null>(null);
  const [compactSettings, setCompactSettings] = useState(false);
  const settingsRootRef = useRef<HTMLDivElement>(null);
  const settingsContentRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const checkUpdatesBtnRef = useRef<HTMLButtonElement>(null);

  // Custom Slash Prompt Snippets state
  const [editingSnippetId, setEditingSnippetId] = useState<string | null>(null);
  const [snippetCmd, setSnippetCmd] = useState("");
  const [snippetLabel, setSnippetLabel] = useState("");
  const [snippetPrompt, setSnippetPrompt] = useState("");
  const [snippetError, setSnippetError] = useState<string | null>(null);
  const snippetCmdRef = useRef<HTMLInputElement>(null);

  // Live 5-Theme WCAG 2.1 Contrast Diagnostics state
  const [contrastRows, setContrastRows] = useState<ContrastAuditRow[]>([]);
  const [contrastCheckNonce, setContrastCheckNonce] = useState(0);

  useEffect(() => {
    if (section !== "appearance") return;
    const raf = requestAnimationFrame(() => {
      setContrastRows(auditLiveThemeContrast());
    });
    return () => cancelAnimationFrame(raf);
  }, [
    section,
    settings.themeId,
    settings.accentIntensity,
    settings.highContrastBorders,
    settings.customThemeOverrides,
    contrastCheckNonce,
  ]);

  useEffect(() => {
    const el = settingsRootRef.current;
    if (!el) return;
    const compactThreshold = Math.round(740 * ((settings.uiZoom ?? 100) / 100));
    setCompactSettings((el.clientWidth || 900) < compactThreshold);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width;
      if (w && w > 0) setCompactSettings(w < compactThreshold);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [settings.uiZoom]);
  const keyStatuses = providerKeyStatuses;
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [savingProvider, setSavingProvider] = useState<string | null>(null);
  const [syncingCatalog, setSyncingCatalog] = useState<string | null>(null);
  const [catalogMsg, setCatalogMsg] = useState<string | null>(null);
  const [expandedProviders, setExpandedProviders] = useState<Record<string, boolean>>({});
  const [customHeaderSummaries, setCustomHeaderSummaries] = useState<
    Record<string, Array<{ name: string; maskedHint: string }>>
  >({});
  const [openHeaderEditorProvider, setOpenHeaderEditorProvider] = useState<string | null>(null);
  const [headerDraftsByProvider, setHeaderDraftsByProvider] = useState<Record<string, string>>({});
  const [savingHeadersProvider, setSavingHeadersProvider] = useState<string | null>(null);
  const [labBrowserSessions, setLabBrowserSessions] = useState<Array<{ pid: number; browserName: string; proxyUrl: string }>>([]);
  const [confirmQuarantineDb, setConfirmQuarantineDb] = useState(false);
  const [confirmClearHeadersProvider, setConfirmClearHeadersProvider] = useState<string | null>(null);

  const refreshLabBrowserSessions = () => {
    void ipc
      .listLabBrowserSessions()
      .then((list) => {
        if (mountedRef.current) setLabBrowserSessions(list);
      })
      .catch(() => {});
  };

  useEffect(() => {
    refreshLabBrowserSessions();
    const onFocus = () => refreshLabBrowserSessions();
    window.addEventListener("focus", onFocus);
    return () => {
      window.removeEventListener("focus", onFocus);
    };
  }, []);

  useEffect(() => {
    if (section === "proxy") {
      refreshLabBrowserSessions();
    }
  }, [section]);

  useEffect(() => {
    let active = true;
    void ipc
      .listProviderCustomHeaders()
      .then((res) => {
        if (active && res) setCustomHeaderSummaries(res);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const handleSaveCustomHeaders = async (providerId: string, providerName: string, clearAll = false) => {
    if (savingHeadersProvider === providerId) return;
    const raw = clearAll ? "" : (headerDraftsByProvider[providerId] ?? "");
    const parsed: Array<{ name: string; value: string }> = [];
    if (!clearAll) {
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const idx = trimmed.indexOf(":");
        if (idx <= 0) {
          pushToast("error", `Invalid header line (expected "Header-Name: value"): ${trimmed.slice(0, 60)}`);
          return;
        }
        const k = trimmed.slice(0, idx).trim();
        const v = trimmed.slice(idx + 1).trim();
        if (!k || !v) {
          pushToast("error", `Header name and value must both be non-empty on: ${trimmed.slice(0, 60)}`);
          return;
        }
        parsed.push({ name: k, value: v });
      }
      if (parsed.length === 0) {
        pushToast("warning", "Enter at least one Header-Name: value line, or click Clear All Headers.");
        return;
      }
    }
    setSavingHeadersProvider(providerId);
    try {
      const updated = await ipc.setProviderCustomHeaders(providerId, parsed);
      if (!mountedRef.current) return;
      setCustomHeaderSummaries((prev) => ({ ...prev, [providerId]: updated }));
      setHeaderDraftsByProvider((prev) => {
        const copy = { ...prev };
        delete copy[providerId];
        return copy;
      });
      setConfirmClearHeadersProvider(null);
      setOpenHeaderEditorProvider(null);
      pushToast(
        "success",
        updated.length > 0
          ? `Saved ${updated.length} custom header${updated.length === 1 ? "" : "s"} for ${providerName}`
          : `Cleared all custom headers for ${providerName}`
      );
      announce(`Updated custom HTTP headers for ${providerName}`);
    } catch (err) {
      if (mountedRef.current) {
        pushToast("error", `Failed saving headers for ${providerName}: ${String(err)}`);
      }
    } finally {
      if (mountedRef.current) {
        setSavingHeadersProvider((cur) => (cur === providerId ? null : cur));
      }
    }
  };

  // Protocol & Parser Live Test Bench State (auto-populated from live model discovery)
  const [labProvider, setLabProvider] = useState<ProviderId>("lyber");
  const [labWireFormat, setLabWireFormat] = useState<WireFormat>("openai-chat");
  const [labModel, setLabModel] = useState("");
  const [labEffort, setLabEffort] = useState<ReasoningEffort>("low");
  const [labBudget, setLabBudget] = useState("");
  const [labMaxTokens, setLabMaxTokens] = useState(512);
  const [labMaxTokensDraft, setLabMaxTokensDraft] = useState("512");
  const [labTestTool, setLabTestTool] = useState(false);
  const [labKwargs, setLabKwargs] = useState("");
  const [labPrompt, setLabPrompt] = useState("Reply with exactly: ABLITERATED_OK");
  const [labRunning, setLabRunning] = useState(false);
  const [labResults, setLabResults] = useState<ProviderDiagnosticResult[]>([]);
  const [matrixProgress, setMatrixProgress] = useState<string | null>(null);
  const [matrixCancelling, setMatrixCancelling] = useState(false);
  const [matrixSort, setMatrixSort] = useState<"recent" | "ttft" | "tps">("recent");
  const matrixAbortRef = useRef(false);
  const singleProbeSeqRef = useRef(0);
  const mountedRef = useRef(true);
  const focusRafRef = useRef<number | null>(null);
  const scrollJumpRafRef = useRef<number | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      matrixAbortRef.current = true;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
      if (scrollJumpRafRef.current !== null) {
        cancelAnimationFrame(scrollJumpRafRef.current);
        scrollJumpRafRef.current = null;
      }
    };
  }, []);

  // MCP State
  const [mcpServers, setMcpServers] = useState<McpServerConfig[]>([]);
  const [mcpName, setMcpName] = useState("");
  const [mcpCmd, setMcpCmd] = useState("npx");
  const [mcpArgs, setMcpArgs] = useState("-y @modelcontextprotocol/server-filesystem /tmp");
  const [mcpEnvDraft, setMcpEnvDraft] = useState("");
  const [mcpStartupTimeoutDraft, setMcpStartupTimeoutDraft] = useState("");
  const [mcpCallTimeoutDraft, setMcpCallTimeoutDraft] = useState("");
  const [editingMcpId, setEditingMcpId] = useState<string | null>(null);
  const [mcpCachedTools, setMcpCachedTools] = useState<Record<string, McpToolInfo[]>>({});
  const [mcpDiscoveries, setMcpDiscoveries] = useState<Record<string, McpDiscoveryResult>>({});
  const [mcpConnecting, setMcpConnecting] = useState(false);
  const [showPublicLyberCatalog, setShowPublicLyberCatalog] = useState(false);
  const [ignoreDraft, setIgnoreDraft] = useState("");
  const [ignoreSaved, setIgnoreSaved] = useState("");
  const [ignoreSaving, setIgnoreSaving] = useState(false);
  const ignoreLoadedRootRef = useRef<string | null>(null);
  const ignoreDirtyRef = useRef(false);
  ignoreDirtyRef.current = ignoreDraft !== ignoreSaved;
  const [notifPerm, setNotifPerm] = useState<string>(() =>
    typeof Notification !== "undefined" ? Notification.permission : "unsupported"
  );
  const mcpNameInputRef = useRef<HTMLInputElement>(null);
  const mcpRemoveBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const mcpTestBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  // Local CA & Upstream Proxy Pool State
  const [caStatus, setCaStatus] = useState<LocalCaStatus | null>(null);
  const [generatingCa, setGeneratingCa] = useState(false);
  const [confirmRegenCa, setConfirmRegenCa] = useState(false);
  const generateCaBtnRef = useRef<HTMLButtonElement>(null);
  const [proxyPoolExpanded, setProxyPoolExpanded] = useState(false);
  const [proxyPoolDraft, setProxyPoolDraft] = useState("");
  const [proxyPoolBusy, setProxyPoolBusy] = useState(false);
  const [confirmClearProxyPool, setConfirmClearProxyPool] = useState(false);
  const [confirmReplaceProxyPool, setConfirmReplaceProxyPool] = useState(false);
  const proxyPoolToggleBtnRef = useRef<HTMLButtonElement>(null);
  const [launchingLabBrowser, setLaunchingLabBrowser] = useState(false);

  // RoE Scope Broker Editor & Live Tester State (canonical home in Security & Scope)
  const [newScopePattern, setNewScopePattern] = useState("");
  const [newScopeMode, setNewScopeMode] = useState<"allow" | "deny">("allow");
  const [pendingDeleteScopeRuleId, setPendingDeleteScopeRuleId] = useState<string | null>(null);
  const [confirmUnmountAll, setConfirmUnmountAll] = useState(false);
  const [scopeTestTarget, setScopeTestTarget] = useState("");
  const [scopeTestBusy, setScopeTestBusy] = useState(false);
  const [scopeTestResult, setScopeTestResult] = useState<{ allowed: boolean; reason: string } | null>(null);
  const [pruneAllWorkspaces, setPruneAllWorkspaces] = useState(false);
  const [baseUrlDrafts, setBaseUrlDrafts] = useState<Record<string, string>>({});
  const [refreshingLyberBalance, setRefreshingLyberBalance] = useState(false);
  useEffect(() => {
    setScopeTestResult(null);
  }, [scopeRules, workspaceRoot]);
  const [probingLocalTools, setProbingLocalTools] = useState(false);
  const probeProxyPoolBtnRef = useRef<HTMLButtonElement>(null);
  const clearProxyPoolBtnRef = useRef<HTMLButtonElement>(null);
  const proxyPoolDraftRef = useRef<HTMLTextAreaElement>(null);
  const proxyPoolEntryBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const proxyPortInputRef = useRef<HTMLInputElement>(null);
  const [proxyPortDraft, setProxyPortDraft] = useState<string>(() => String(settings.proxyPort));
  const [defaultMaxRoundsDraft, setDefaultMaxRoundsDraft] = useState<string>(() =>
    String(activeThreadConfig?.maxToolRounds ?? 0)
  );
  const [maxCostMicroUsdcDraft, setMaxCostMicroUsdcDraft] = useState<string>(() => {
    const val = activeThreadConfig?.maxCostMicroUsdc;
    return val === null || val === undefined ? "" : String(val);
  });
  const [maxRpsDraft, setMaxRpsDraft] = useState<string>(() => String(settings.maxAgentRps));

  useEffect(() => {
    setProxyPortDraft(String(settings.proxyPort));
  }, [settings.proxyPort, section]);

  useEffect(() => {
    setMaxRpsDraft(String(settings.maxAgentRps));
  }, [settings.maxAgentRps, section]);

  useEffect(() => {
    setLabMaxTokensDraft(String(labMaxTokens));
  }, [labMaxTokens, section]);

  // VS Code Theme JSON Import State
  const [vscodeThemeJson, setVscodeThemeJson] = useState("");

  // System & macOS Permissions Diagnostics State
  const [sysReport, setSysReport] = useState<SystemPermissionsReport | null>(null);
  const [sysError, setSysError] = useState<string | null>(null);
  const [sysChecking, setSysChecking] = useState(false);

  // Multi-Workspace SQLite Sessions & Bundle Export/Import State
  const [sessions, setSessions] = useState<WorkspaceSessionSummary[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [storageStats, setStorageStats] = useState<StorageStats | null>(null);
  const [storageBusy, setStorageBusy] = useState(false);
  const [savingSnapshot, setSavingSnapshot] = useState(false);
  const [switchingSessionRoot, setSwitchingSessionRoot] = useState<string | null>(null);
  const [deletingSessionRoot, setDeletingSessionRoot] = useState<string | null>(null);
  const [exportingSessionRoot, setExportingSessionRoot] = useState<string | null>(null);
  const [exportingProfile, setExportingProfile] = useState(false);
  const [pendingDeleteSession, setPendingDeleteSession] = useState<string | null>(null);
  const [importBundleJson, setImportBundleJson] = useState("");
  const [confirmImportBundle, setConfirmImportBundle] = useState(false);
  const [importingBundle, setImportingBundle] = useState(false);
  const [profileImportJson, setProfileImportJson] = useState("");
  const [profileImportError, setProfileImportError] = useState<string | null>(null);
  const [confirmImportProfile, setConfirmImportProfile] = useState(false);
  const [fontFamilyDraft, setFontFamilyDraft] = useState(settings.editorFontFamily);
  const skipFontBlurCommitRef = useRef(false);
  useEffect(() => {
    setFontFamilyDraft(settings.editorFontFamily);
  }, [settings.editorFontFamily]);
  const [pendingDeleteKeyProvider, setPendingDeleteKeyProvider] = useState<{ id: ProviderId; name: string } | null>(null);
  const [pendingHygieneAction, setPendingHygieneAction] = useState<
    null | "prune-reverted" | "keep-30" | "clear-http" | "clear-audit"
  >(null);
  const [pendingDeleteSnippet, setPendingDeleteSnippet] = useState<{ id: string; cmd: string } | null>(null);
  const [pendingRemoveMcpServer, setPendingRemoveMcpServer] = useState<{ id: string; name: string } | null>(null);
  const [confirmResetKeybindings, setConfirmResetKeybindings] = useState(false);
  const resetKeybindingsBtnRef = useRef<HTMLButtonElement>(null);
  const importBundleBtnRef = useRef<HTMLButtonElement>(null);
  const bundleTextareaRef = useRef<HTMLTextAreaElement>(null);
  const importProfileBtnRef = useRef<HTMLButtonElement>(null);
  const profileTextareaRef = useRef<HTMLTextAreaElement>(null);
  const labRunBtnRef = useRef<HTMLButtonElement>(null);
  const labBenchmarkBtnRef = useRef<HTMLButtonElement>(null);
  const labMatrixBtnRef = useRef<HTMLButtonElement>(null);
  const lyberSignInBtnRef = useRef<HTMLButtonElement>(null);
  const refreshLyberBalanceBtnRef = useRef<HTMLButtonElement>(null);
  const importLyberEnvBtnRef = useRef<HTMLButtonElement>(null);
  const syncLyberTopBtnRef = useRef<HTMLButtonElement>(null);
  const providerSyncBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const mcpConnectBtnRef = useRef<HTMLButtonElement>(null);
  const saveRulesBtnRef = useRef<HTMLButtonElement>(null);
  const saveSnapshotBtnRef = useRef<HTMLButtonElement>(null);
  const sessionsRefreshBtnRef = useRef<HTMLButtonElement>(null);
  const compactStorageBtnRef = useRef<HTMLButtonElement>(null);
  const exportProfileDiskBtnRef = useRef<HTMLButtonElement>(null);
  const exportProfileCopyBtnRef = useRef<HTMLButtonElement>(null);
  const switchSessionBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const exportSessionDiskBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const exportSessionCopyBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const reRunSysCheckBtnRef = useRef<HTMLButtonElement>(null);
  const rulesTextareaRef = useRef<HTMLTextAreaElement>(null);
  const uiZoomSliderRef = useRef<HTMLInputElement>(null);
  const starterTemplateBtnRef = useRef<HTMLButtonElement>(null);
  const deleteSessionBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const providerKeyInputRefs = useRef<Record<string, HTMLInputElement | null>>({});
  const deleteKeyBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const hygieneBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const storageRefreshBtnRef = useRef<HTMLButtonElement>(null);
  const deleteSnippetBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const settingsNavBtnRefs = useRef<Partial<Record<CanonicalSettingsTab, HTMLButtonElement | null>>>({});
  const scopeInputRef = useRef<HTMLInputElement>(null);
  const labBrowserBtnRef = useRef<HTMLButtonElement>(null);
  const refreshToolchainBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (section !== "providers") setPendingDeleteKeyProvider(null);
    if (section !== "safety") {
      setPendingDeleteScopeRuleId(null);
      setConfirmUnmountAll(false);
    }
    if (section !== "proxy") {
      setConfirmRegenCa(false);
      setConfirmClearProxyPool(false);
      setConfirmReplaceProxyPool(false);
    }
    if (section !== "keybindings") {
      setPendingHygieneAction(null);
      setPruneAllWorkspaces(false);
      setPendingDeleteSession(null);
      setConfirmImportProfile(false);
      setConfirmImportBundle(false);
      setConfirmResetKeybindings(false);
    }
    if (section !== "agent-defaults") {
      setPendingDeleteSnippet(null);
      setPendingRemoveMcpServer(null);
    }
  }, [section]);

  useEffect(() => {
    setPendingDeleteScopeRuleId(null);
    setConfirmUnmountAll(false);
    setConfirmReplaceProxyPool(false);
    setPendingHygieneAction(null);
    setPruneAllWorkspaces(false);
  }, [workspaceRoot]);

  useEffect(() => {
    setPruneAllWorkspaces(false);
  }, [pendingHygieneAction]);

  const restoreFocusSafe = React.useCallback(
    (
      target: () => HTMLElement | null | undefined,
      fallback?: () => HTMLElement | null | undefined,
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
        const el = target();
        if (
          el &&
          document.contains(el) &&
          el.getClientRects().length > 0 &&
          !(el as HTMLButtonElement).disabled
        ) {
          el.focus();
          return;
        }
        const fb = fallback?.();
        if (
          fb &&
          document.contains(fb) &&
          fb.getClientRects().length > 0 &&
          !(fb as HTMLButtonElement).disabled
        ) {
          fb.focus();
        }
      });
    },
    []
  );

  const openVerifiedLink = React.useCallback(
    (url: string) => {
      ipc.openExternalUrl(url).catch((err) => {
        if (mountedRef.current) {
          pushToast("error", `Failed opening link: ${String(err)}`);
        }
      });
    },
    [pushToast]
  );

  useEffect(() => {
    if (!pendingSettingsSection) return;
    const rawTarget = pendingSettingsSection;
    const targetTab = resolveCanonicalTab(rawTarget);
    setSection(targetTab);
    setMatchedBanner(null);
    restoreFocusSafe(
      () => settingsNavBtnRefs.current[targetTab] ?? settingsContentRef.current,
      () => searchInputRef.current,
      { onlyIfDropped: true }
    );
    if (scrollJumpRafRef.current !== null) {
      cancelAnimationFrame(scrollJumpRafRef.current);
    }
    scrollJumpRafRef.current = requestAnimationFrame(() => {
      scrollJumpRafRef.current = requestAnimationFrame(() => {
        scrollJumpRafRef.current = null;
        if (!mountedRef.current) return;
        const anchorKey = rawTarget === "data" ? "sessions" : rawTarget;
        const anchor = document.getElementById(`settings-anchor-${anchorKey}`);
        if (anchor) {
          anchor.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
        } else {
          settingsContentRef.current?.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
        }
      });
    });
    clearPendingSettingsSection();
  }, [pendingSettingsSection, clearPendingSettingsSection, restoreFocusSafe]);

  const prefersReducedMotion = React.useCallback(
    () =>
      settings.reducedMotion ||
      (typeof window !== "undefined" &&
        Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches)),
    [settings.reducedMotion]
  );

  // Interactive Keybinding Remapper State
  const [recordingActionId, setRecordingActionId] = useState<KeybindingActionId | null>(null);
  const recordBtnRefs = useRef<Partial<Record<KeybindingActionId, HTMLButtonElement | null>>>({});
  const storageSeqRef = useRef(0);
  const storageBusyRef = useRef(false);
  const rulesSeqRef = useRef(0);
  const rulesSavingRef = useRef(false);
  const sysCheckSeqRef = useRef(0);
  const mcpRemoveInFlightRef = useRef<Set<string>>(new Set());

  const loadStorageStats = async (
    isCancelled?: () => boolean,
    opts?: { force?: boolean; manual?: boolean }
  ) => {
    if (!opts?.force && storageBusyRef.current) return;
    const seq = ++storageSeqRef.current;
    if (opts?.manual) {
      storageBusyRef.current = true;
      setStorageBusy(true);
    }
    try {
      const st = await ipc.getStorageStats();
      if (!isCancelled?.() && mountedRef.current && storageSeqRef.current === seq) {
        setStorageStats(st);
        if (opts?.manual) {
          pushToast("info", "Refreshed SQLite & cache storage metrics");
          announce("Refreshed SQLite and cache storage metrics");
        }
      }
    } catch (e) {
      if (opts?.manual && !isCancelled?.() && mountedRef.current) {
        pushToast("error", `Failed refreshing storage stats: ${String(e)}`);
        announce("Failed refreshing storage stats");
      }
    } finally {
      if (opts?.manual) {
        storageBusyRef.current = false;
        if (mountedRef.current) {
          setStorageBusy(false);
          restoreFocusSafe(
            () => storageRefreshBtnRef.current,
            () => searchInputRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const handleCompactStorage = async () => {
    if (storageBusyRef.current || storageBusy) return;
    storageBusyRef.current = true;
    const seq = ++storageSeqRef.current;
    setStorageBusy(true);
    try {
      const updated = await ipc.compactStorage();
      if (mountedRef.current) {
        if (updated && storageSeqRef.current === seq) setStorageStats(updated);
        pushToast("success", "Compacted SQLite database (WAL truncated + VACUUM complete)");
        announce("Compacted SQLite database");
      }
    } catch (e) {
      if (mountedRef.current) pushToast("error", `SQLite compaction failed: ${String(e)}`);
    } finally {
      storageBusyRef.current = false;
      if (mountedRef.current) {
        setStorageBusy(false);
        restoreFocusSafe(
          () => compactStorageBtnRef.current,
          () => storageRefreshBtnRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const handlePruneCheckpoints = async (
    keepLatest: number,
    onlyReverted: boolean,
    allWorkspaces = false
  ) => {
    if (storageBusyRef.current || storageBusy) return;
    const startRoot = workspaceRoot;
    storageBusyRef.current = true;
    const seq = ++storageSeqRef.current;
    setStorageBusy(true);
    try {
      const targetWs = allWorkspaces ? undefined : startRoot || undefined;
      const deleted = await ipc.pruneCheckpoints(keepLatest, onlyReverted, targetWs);
      if (useWorkbenchStore.getState().workspaceRoot === startRoot) {
        await refreshCheckpoints();
      }
      const updated = await ipc.getStorageStats();
      if (mountedRef.current) {
        if (updated && storageSeqRef.current === seq) setStorageStats(updated);
        const scopeLabel = targetWs ? " in active workspace" : " across all workspaces";
        const msg =
          deleted > 0
            ? `Pruned ${deleted} checkpoint${deleted === 1 ? "" : "s"}${scopeLabel}`
            : `No matching checkpoints to prune${scopeLabel}`;
        pushToast(deleted > 0 ? "success" : "info", msg);
        announce(msg);
      }
    } catch (e) {
      if (mountedRef.current) {
        const msg = `Checkpoint prune failed: ${String(e)}`;
        pushToast("error", msg);
        announce(msg);
      }
    } finally {
      storageBusyRef.current = false;
      if (mountedRef.current) {
        setStorageBusy(false);
        restoreFocusSafe(() => storageRefreshBtnRef.current, () => searchInputRef.current, {
          onlyIfDropped: true,
        });
      }
    }
  };

  const loadWorkspaceSessions = async (isCancelled?: () => boolean, restoreFocus = false) => {
    setSessionsLoading(true);
    try {
      const list = await ipc.listWorkspaceSnapshots();
      if (!isCancelled?.() && mountedRef.current) {
        setSessions(list);
      }
    } catch (e) {
      if (!isCancelled?.() && mountedRef.current) {
        pushToast("error", `Failed loading saved sessions: ${String(e)}`);
      }
    } finally {
      if (!isCancelled?.() && mountedRef.current) {
        setSessionsLoading(false);
        if (restoreFocus) {
          restoreFocusSafe(
            () => sessionsRefreshBtnRef.current,
            () => storageRefreshBtnRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const handleSaveCurrentSnapshot = async () => {
    const targetRoot = workspaceRoot;
    if (!targetRoot) return;
    setSavingSnapshot(true);
    try {
      const hydrated = useWorkbenchStore.getState().hydratedWorkspaceRoot;
      if (!hydrated || !pathsEqualCrossPlatform(hydrated, targetRoot)) {
        pushToast("info", "Workspace is still initializing — please try again in a moment.");
        return;
      }
      const saved = await persistToSqlite();
      if (!mountedRef.current || !saved) return;
      await loadWorkspaceSessions();
      if (mountedRef.current) {
        pushToast("success", "Saved current workspace snapshot to SQLite");
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Save snapshot failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setSavingSnapshot(false);
        restoreFocusSafe(
          () => saveSnapshotBtnRef.current,
          () => sessionsRefreshBtnRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const handleSwitchSession = async (wsRoot: string) => {
    setSwitchingSessionRoot(wsRoot);
    try {
      // Verify the saved workspace directory still exists on disk before switching
      await ipc.listDirectory(wsRoot, false);
      if (!mountedRef.current) return;
      const switched = await openWorkspace(wsRoot);
      if (!mountedRef.current || !switched) return;
      pushToast("success", `Switched to workspace ${pathBasename(wsRoot)}`);
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Cannot open workspace '${wsRoot}': ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setSwitchingSessionRoot((cur) => (cur === wsRoot ? null : cur));
        restoreFocusSafe(
          () => switchSessionBtnRefs.current[wsRoot],
          () => sessionsRefreshBtnRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const handleExportSessionBundle = async (wsRoot: string, toDisk: boolean) => {
    if (exportingSessionRoot !== null) return;
    setExportingSessionRoot(wsRoot);
    try {
      if (workspaceRoot && pathsEqualCrossPlatform(wsRoot, workspaceRoot)) {
        await persistToSqlite();
      }
      const json = await ipc.exportWorkspaceBundle(wsRoot);
      if (!mountedRef.current) return;
      if (toDisk) {
        const defaultName = `${pathBasename(wsRoot) || "workspace"}-session-bundle.json`;
        const outPath = await ipc.pickSaveReportPath(defaultName);
        if (!outPath) return;
        await ipc.writeFileText(outPath, json);
        if (mountedRef.current) {
          pushToast("success", `Exported sanitized bundle to ${pathBasename(outPath)}`);
        }
      } else {
        const ok = await copyTextToClipboard(json);
        if (mountedRef.current) {
          pushToast(
            ok ? "success" : "error",
            ok
              ? "Copied sanitized workspace bundle JSON to clipboard"
              : "Failed to copy workspace bundle JSON to clipboard"
          );
        }
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Bundle export failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setExportingSessionRoot(null);
        restoreFocusSafe(
          () => (toDisk ? exportSessionDiskBtnRefs.current[wsRoot] : exportSessionCopyBtnRefs.current[wsRoot]),
          () => sessionsRefreshBtnRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const handleImportSessionBundle = async () => {
    const targetRoot = workspaceRoot;
    const rawJson = importBundleJson.trim();
    if (!targetRoot || !rawJson) return;
    setImportingBundle(true);
    let imported = false;
    try {
      // Delegate bundle import to the store so unmounting SettingsPage mid-import can never
      // leave `hydratedWorkspaceRoot` disarmed or skip SQLite re-hydration.
      imported = await useWorkbenchStore.getState().importSessionBundle(rawJson);
      if (!mountedRef.current) return;
      if (imported) {
        setImportBundleJson("");
        setConfirmImportBundle(false);
        await loadWorkspaceSessions();
      }
    } finally {
      if (mountedRef.current) {
        setImportingBundle(false);
        if (imported) {
          restoreFocusSafe(() => bundleTextareaRef.current, () => storageRefreshBtnRef.current);
        } else {
          restoreFocusSafe(
            () => importBundleBtnRef.current,
            () => bundleTextareaRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const handleDeleteSavedSession = async (wsRoot: string) => {
    if (deletingSessionRoot !== null || switchingSessionRoot !== null) return;
    setDeletingSessionRoot(wsRoot);
    let deleted = false;
    try {
      await removeWorkspaceFromList(wsRoot, { deleteSnapshot: true });
      if (!mountedRef.current) return;
      setPendingDeleteSession(null);
      await loadWorkspaceSessions();
      if (mountedRef.current) {
        deleted = true;
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Delete session failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setDeletingSessionRoot(null);
        if (deleted) {
          restoreFocusSafe(() => storageRefreshBtnRef.current, () => searchInputRef.current);
        } else {
          restoreFocusSafe(
            () => deleteSessionBtnRefs.current[wsRoot],
            () => storageRefreshBtnRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const handleExportSettingsProfile = async (toDisk: boolean) => {
    if (exportingProfile) return;
    setExportingProfile(true);
    try {
      const json = exportSanitizedSettingsProfile(settings);
      if (toDisk) {
        const outPath = await ipc.pickSaveReportPath("abliterated-settings-profile.json");
        if (!outPath) return;
        await ipc.writeFileText(outPath, json);
        if (mountedRef.current) {
          pushToast("success", `Exported IDE preferences profile to ${pathBasename(outPath)}`);
        }
      } else {
        const ok = await copyTextToClipboard(json);
        if (mountedRef.current) {
          pushToast(
            ok ? "success" : "error",
            ok
              ? "Copied sanitized IDE preferences profile JSON to clipboard"
              : "Failed to copy IDE preferences profile JSON to clipboard"
          );
        }
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Profile export failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setExportingProfile(false);
        restoreFocusSafe(
          () => (toDisk ? exportProfileDiskBtnRef.current : exportProfileCopyBtnRef.current),
          () => profileTextareaRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const handleConfirmImportSettingsProfile = () => {
    const parsed = parseSanitizedSettingsProfile(profileImportJson);
    if (!parsed.ok) {
      setProfileImportError(parsed.error);
      setConfirmImportProfile(false);
      pushToast("error", parsed.error);
      restoreFocusSafe(() => importProfileBtnRef.current, () => profileTextareaRef.current);
      return;
    }
    updateSettings(parsed.patch);
    if (parsed.patch.defaultExecutionPolicy !== undefined) {
      void setExecutionPolicyEverywhere(parsed.patch.defaultExecutionPolicy, {
        notify: false,
      });
    }
    const stNow = useWorkbenchStore.getState();
    const activeIdle =
      !stNow.activeRunIdsByThread[stNow.activeThreadId] &&
      !stNow.compactingThreads[stNow.activeThreadId];
    if (activeIdle) {
      const threadPatch: Partial<AgentConfig> = {};
      if (parsed.patch.defaultProvider !== undefined) {
        threadPatch.provider = parsed.patch.defaultProvider;
        const importedModel = parsed.patch.defaultModelByProvider?.[parsed.patch.defaultProvider];
        if (importedModel) threadPatch.modelId = importedModel;
      }
      if (parsed.patch.defaultPersona !== undefined) threadPatch.persona = parsed.patch.defaultPersona;
      if (parsed.patch.defaultOrchestrationMode !== undefined) {
        threadPatch.orchestrationMode = parsed.patch.defaultOrchestrationMode;
      }
      if (parsed.patch.defaultMaxToolRounds !== undefined) {
        threadPatch.maxToolRounds = parsed.patch.defaultMaxToolRounds;
      }
      if (parsed.patch.defaultIncludeStreamUsage !== undefined) {
        threadPatch.includeStreamUsage = parsed.patch.defaultIncludeStreamUsage;
      }
      if (parsed.patch.defaultSendStoreFalse !== undefined) threadPatch.sendStoreFalse = parsed.patch.defaultSendStoreFalse;
      if (parsed.patch.defaultZdrEnabled !== undefined) threadPatch.zdrEnabled = parsed.patch.defaultZdrEnabled;
      if (parsed.patch.defaultScrubWorkerEnv !== undefined) threadPatch.scrubWorkerEnv = parsed.patch.defaultScrubWorkerEnv;
      if (parsed.patch.defaultQuarantineUntrusted !== undefined) threadPatch.quarantineTargetData = parsed.patch.defaultQuarantineUntrusted;
      if (parsed.patch.defaultAutoCompactEnabled !== undefined) threadPatch.autoCompactEnabled = parsed.patch.defaultAutoCompactEnabled;
      if (parsed.patch.defaultAutoCompactThresholdPct !== undefined) threadPatch.autoCompactThresholdPct = parsed.patch.defaultAutoCompactThresholdPct;
      if (parsed.patch.defaultPreserveReasoningInHistory !== undefined) threadPatch.preserveReasoningInHistory = parsed.patch.defaultPreserveReasoningInHistory;
      if (parsed.patch.defaultMaxCostMicroUsdc !== undefined) threadPatch.maxCostMicroUsdc = parsed.patch.defaultMaxCostMicroUsdc;
      if (Object.keys(threadPatch).length > 0) {
        stNow.updateActiveAgentConfig(threadPatch, { syncDefault: false });
      }
    }
    setProfileImportJson("");
    setProfileImportError(null);
    setConfirmImportProfile(false);
    pushToast("success", `Applied ${parsed.appliedCount} IDE preference setting${parsed.appliedCount === 1 ? "" : "s"}`);
    announce(`Applied ${parsed.appliedCount} imported IDE preference settings`);
    restoreFocusSafe(() => profileTextareaRef.current, () => searchInputRef.current);
  };

  const cleanOverrides = React.useMemo(
    () => sanitizeKeybindingOverrides(settings.keybindingOverrides),
    [settings.keybindingOverrides]
  );
  const keybindingConflicts = React.useMemo(
    () => findKeybindingConflicts(cleanOverrides),
    [cleanOverrides]
  );
  const customBindingCount = Object.keys(cleanOverrides).length;
  const isConfirmingResetKb = confirmResetKeybindings && customBindingCount > 0;

  useEffect(() => {
    if (customBindingCount === 0 && confirmResetKeybindings) {
      setConfirmResetKeybindings(false);
    }
  }, [customBindingCount, confirmResetKeybindings]);

  const setKeybindingOverride = (id: KeybindingActionId, chord: string | null) => {
    const next = { ...(settings.keybindingOverrides ?? {}) };
    const def = DEFAULT_KEYBINDINGS.find((d) => d.id === id);
    if (!chord || (def && chord === def.defaultChord)) {
      delete next[id];
    } else {
      next[id] = chord;
    }
    updateSettings({ keybindingOverrides: next });
  };

  // Workspace Rules (.abliteratedrules) State
  const [rulesDraft, setRulesDraft] = useState("");
  const [rulesSavedContent, setRulesSavedContent] = useState("");
  const [rulesPath, setRulesPath] = useState("");
  const [rulesExists, setRulesExists] = useState(false);
  const [rulesTruncated, setRulesTruncated] = useState(false);
  const [rulesSaving, setRulesSaving] = useState(false);
  const [confirmStarterTemplate, setConfirmStarterTemplate] = useState(false);
  const [rulesExternalConflict, setRulesExternalConflict] = useState(false);
  const rulesLoadedRootRef = useRef<string | null>(null);
  const rulesDirtyRef = useRef(false);

  const rulesDirty = rulesDraft !== rulesSavedContent;
  rulesDirtyRef.current = rulesDirty;

  const STARTER_RULES_TEMPLATE = [
    "# Workspace Rules (.abliteratedrules)",
    "- Prefer minimal, idiomatic diffs with unit tests.",
    "- Never hardcode secrets, tokens, or absolute machine paths.",
    "- Preserve accessibility (ARIA labels, focus management, WCAG contrast) and CSS theme variables.",
    "- Run workspace typecheck, linter, and unit test suite before declaring completion.",
  ].join("\n");

  const loadWorkspaceRules = async (targetRoot: string, isCancelled?: () => boolean) => {
    if (!targetRoot) return;
    const seq = ++rulesSeqRef.current;
    try {
      const payload = await ipc.readWorkspaceRules(targetRoot);
      if (
        !mountedRef.current ||
        isCancelled?.() ||
        rulesSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== targetRoot
      ) {
        return;
      }
      setRulesDraft(payload.content);
      setRulesSavedContent(payload.content);
      setRulesPath(payload.path);
      setRulesExists(payload.exists);
      setRulesTruncated(payload.truncated);
      setConfirmStarterTemplate(false);
      setRulesExternalConflict(false);
      rulesLoadedRootRef.current = targetRoot;
    } catch (e) {
      if (
        !mountedRef.current ||
        isCancelled?.() ||
        rulesSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== targetRoot
      ) {
        return;
      }
      pushToast("error", `Failed loading .abliteratedrules: ${String(e)}`);
    }
  };

  const saveWorkspaceRules = async (forceOverwrite = false) => {
    const targetRoot = workspaceRoot;
    if (!targetRoot || rulesSavingRef.current || rulesSaving) return;
    if (rulesTruncated) {
      pushToast("error", "File exceeds 16,384 chars on disk — click 'Open in Editor' to trim safely without data loss.");
      return;
    }
    rulesSavingRef.current = true;
    const seq = ++rulesSeqRef.current;
    setRulesSaving(true);
    let saved = false;
    try {
      // Check on-disk baseline before writing so edits or external file creations aren't silently clobbered
      if (!forceOverwrite) {
        try {
          const latestOnDisk = await ipc.readWorkspaceRules(targetRoot);
          if (
            !mountedRef.current ||
            rulesSeqRef.current !== seq ||
            useWorkbenchStore.getState().workspaceRoot !== targetRoot
          ) {
            return;
          }
          const externalChanged = rulesExists
            ? latestOnDisk.exists && latestOnDisk.content !== rulesSavedContent
            : latestOnDisk.exists;
          if (externalChanged) {
            setRulesExternalConflict(true);
            pushToast(
              "warning",
              ".abliteratedrules changed on disk since you opened Settings — choose Reload or Overwrite Disk."
            );
            announce("Workspace rules changed on disk; review conflict before saving");
            return;
          }
        } catch {
          // proceed if baseline check cannot read
        }
      }
      const payload = await ipc.writeWorkspaceRules(targetRoot, rulesDraft);
      if (
        !mountedRef.current ||
        rulesSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== targetRoot
      ) {
        return;
      }
      saved = true;
      setRulesSavedContent(payload.content);
      setRulesPath(payload.path);
      setRulesExists(payload.exists);
      setRulesTruncated(payload.truncated);
      setConfirmStarterTemplate(false);
      setRulesExternalConflict(false);
      if (payload.path) {
        void reloadOpenTabFromDisk(payload.path, true);
      }
      pushToast("success", "Saved .abliteratedrules — injected into active agent turns");
      announce("Saved workspace rules");
    } catch (e) {
      if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === targetRoot) {
        pushToast("error", `Failed saving .abliteratedrules: ${String(e)}`);
      }
    } finally {
      rulesSavingRef.current = false;
      if (mountedRef.current) {
        setRulesSaving(false);
        if (saved) {
          restoreFocusSafe(() => rulesTextareaRef.current, () => starterTemplateBtnRef.current);
        } else {
          restoreFocusSafe(
            () => saveRulesBtnRef.current,
            () => rulesTextareaRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const runSystemCheck = async (showToast = false, targetRoot?: string, isCancelled?: () => boolean) => {
    const rootToCheck = targetRoot ?? workspaceRoot;
    const seq = ++sysCheckSeqRef.current;
    if (mountedRef.current) {
      setSysChecking(true);
      setSysError(null);
    }
    try {
      const report = await ipc.checkSystemPermissions(rootToCheck || undefined);
      if (
        !mountedRef.current ||
        isCancelled?.() ||
        sysCheckSeqRef.current !== seq ||
        useWorkbenchStore.getState().workspaceRoot !== rootToCheck
      ) {
        return;
      }
      setSysReport(report);
      if (showToast) {
        const errs = report.checks.filter((c) => c.status === "error").length;
        pushToast(
          errs === 0 ? "success" : "error",
          errs === 0
            ? `System check passed (${report.checks.length} checks inspected)`
            : `System check found ${errs} permission issue(s)`
        );
      }
    } catch (e) {
      if (!mountedRef.current || isCancelled?.() || sysCheckSeqRef.current !== seq) return;
      const msg = String(e);
      setSysError(msg);
      pushToast("error", `System diagnostics failed: ${msg}`);
    } finally {
      if (mountedRef.current && !isCancelled?.() && sysCheckSeqRef.current === seq) {
        setSysChecking(false);
        if (showToast) {
          restoreFocusSafe(
            () => reRunSysCheckBtnRef.current,
            () => searchInputRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  useEffect(() => {
    let cancelled = false;
    const isCancelled = () => cancelled;
    if (section === "proxy") {
      ipc
        .getLocalCaStatus()
        .then((st) => {
          if (!cancelled) setCaStatus(st);
        })
        .catch(() => {});
      void refreshProxyPool().then(() => {
        if (!cancelled) {
          const snap = useWorkbenchStore.getState().proxyPoolSnapshot;
          if (snap.total > 0 || snap.strategy !== "off") {
            setProxyPoolExpanded(true);
          }
        }
      });
      void refreshSandboxBrowserStatus();
    }
    if (section === "safety") {
      void refreshSandboxBrowserStatus();
    }
    if (section === "agent-defaults") {
      ipc
        .listMcpServers()
        .then((list) => {
          if (!cancelled) setMcpServers(list);
        })
        .catch(() => {});
      ipc
        .listMcpCachedTools()
        .then((cached) => {
          if (!cancelled) setMcpCachedTools(cached);
        })
        .catch(() => {});
      const ignoreWorkspaceChanged = ignoreLoadedRootRef.current !== workspaceRoot;
      if (ignoreWorkspaceChanged || !ignoreDirtyRef.current) {
        if (workspaceRoot) {
          ipc
            .readFileText(joinPath(workspaceRoot, ".abliteratedignore"))
            .then((txt) => {
              if (!cancelled) {
                ignoreLoadedRootRef.current = workspaceRoot;
                setIgnoreDraft(txt);
                setIgnoreSaved(txt);
              }
            })
            .catch(() => {
              if (!cancelled) {
                ignoreLoadedRootRef.current = workspaceRoot;
                setIgnoreDraft("");
                setIgnoreSaved("");
              }
            });
        } else {
          ignoreLoadedRootRef.current = workspaceRoot;
          setIgnoreDraft("");
          setIgnoreSaved("");
        }
      }
      // Preserve unsaved .abliteratedrules drafts across internal Settings section switches;
      // only reload from disk when the workspace changes or no local edits exist!
      const workspaceChanged = rulesLoadedRootRef.current !== workspaceRoot;
      if (workspaceChanged || !rulesDirtyRef.current) {
        if (workspaceChanged) {
          setRulesDraft("");
          setRulesSavedContent("");
          setRulesPath("");
          setRulesExists(false);
          setRulesTruncated(false);
          setConfirmStarterTemplate(false);
        }
        void loadWorkspaceRules(workspaceRoot, isCancelled);
      }
    }
    if (section === "system") {
      void runSystemCheck(false, workspaceRoot, isCancelled);
      void refreshSandboxBrowserStatus();
      if (detectedTools.length === 0) {
        ipc
          .discoverTools()
          .then((tools) => {
            if (!cancelled) setDetectedTools(tools);
          })
          .catch(() => {});
      }
    }
    if (section === "keybindings") {
      setPendingDeleteSession(null);
      setConfirmImportBundle(false);
      void loadWorkspaceSessions(isCancelled);
      void loadStorageStats(isCancelled);
    } else {
      setRecordingActionId(null);
    }
    return () => {
      cancelled = true;
    };
  }, [section, workspaceRoot]);

  // Keep Local CA status fresh when HTTPS MITM is toggled on
  useEffect(() => {
    if (section !== "proxy") return;
    let cancelled = false;
    ipc
      .getLocalCaStatus()
      .then((st) => {
        if (!cancelled) setCaStatus(st);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [section, proxyMitmEnabled]);

  const handleAddAndDiscoverMcp = async () => {
    const cleanName = mcpName.trim() || mcpCmd.trim();
    if (!cleanName || !mcpCmd.trim() || mcpConnecting) return;
    const startRoot = workspaceRoot;
    setMcpConnecting(true);
    try {
      const envEntries: Record<string, string> = {};
      let malformedEnvLines = 0;
      for (const rawLine of mcpEnvDraft.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        const eq = line.indexOf("=");
        if (eq > 0) {
          const k = line.slice(0, eq).trim();
          const v = line.slice(eq + 1).trim();
          if (k) envEntries[k] = v;
          else malformedEnvLines += 1;
        } else {
          malformedEnvLines += 1;
        }
      }
      if (malformedEnvLines > 0) {
        pushToast(
          "warning",
          `Skipped ${malformedEnvLines} malformed MCP env line${malformedEnvLines === 1 ? "" : "s"} (expected KEY=VALUE)`
        );
      }
      const startupSecsRaw = Number.parseInt(mcpStartupTimeoutDraft.trim(), 10);
      const callSecsRaw = Number.parseInt(mcpCallTimeoutDraft.trim(), 10);
      const existingMcp = editingMcpId ? mcpServers.find((s) => s.id === editingMcpId) : undefined;
      const keepEnabled = existingMcp ? existingMcp.enabled : true;
      const cfg: McpServerConfig = {
        id: editingMcpId || cleanName.toLowerCase().replace(/[^a-z0-9_-]/g, "-"),
        name: cleanName,
        command: mcpCmd.trim(),
        args: parseShellArgsQuoteAware(mcpArgs),
        env: Object.keys(envEntries).length > 0 ? envEntries : undefined,
        startupTimeoutSecs: Number.isFinite(startupSecsRaw) ? Math.max(5, Math.min(120, startupSecsRaw)) : undefined,
        callTimeoutSecs: Number.isFinite(callSecsRaw) ? Math.max(5, Math.min(300, callSecsRaw)) : undefined,
        enabled: keepEnabled,
      };
      const res = await ipc.discoverMcpServer(cfg, workspaceRoot || null);
      if (!mountedRef.current) return;
      const canonicalId = res.serverId || cfg.id;
      setMcpDiscoveries((prev) => ({ ...prev, [canonicalId]: res }));
      setMcpServerHealth(canonicalId, {
        ok: res.ok,
        toolCount: res.tools.length,
        error: res.error,
        checkedAt: new Date().toISOString(),
      });
      const list = await refreshMcpServers();
      if (!mountedRef.current) return;
      setMcpServers(list);
      ipc
        .listMcpCachedTools()
        .then((cached) => {
          if (mountedRef.current) setMcpCachedTools(cached);
        })
        .catch(() => {});
      if (res.ok && keepEnabled && useWorkbenchStore.getState().workspaceRoot === startRoot) {
        const curThread = useWorkbenchStore.getState().threads.find(
          (t) => t.id === useWorkbenchStore.getState().activeThreadId
        );
        const curServers = curThread?.config.activeMcpServers ?? [];
        if (!curServers.includes(canonicalId)) {
          updateActiveAgentConfig({ activeMcpServers: [...curServers, canonicalId] });
        }
      }
      pushToast(
        res.ok ? "success" : "error",
        res.ok
          ? `MCP '${cfg.name}' ${editingMcpId ? "updated" : "connected"} & enabled (${res.tools.length} tools)`
          : `MCP error: ${res.error}`
      );
      announce(
        res.ok
          ? `Connected MCP server ${cfg.name} with ${res.tools.length} tools`
          : `MCP server ${cfg.name} connection failed`,
        res.ok ? "verbose" : "essential"
      );
      if (res.ok) {
        setMcpName("");
        setMcpEnvDraft("");
        setMcpStartupTimeoutDraft("");
        setMcpCallTimeoutDraft("");
        setEditingMcpId(null);
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `MCP discovery failed: ${String(e)}`);
        announce("MCP discovery failed", "essential");
      }
    } finally {
      if (mountedRef.current) {
        setMcpConnecting(false);
        restoreFocusSafe(
          () => mcpConnectBtnRef.current,
          () => mcpNameInputRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const customSnippets = sanitizeCustomPromptSnippets(settings.customPromptSnippets);

  const handleSaveSnippet = () => {
    const res = validateCustomSnippetDraft(
      { cmd: snippetCmd, label: snippetLabel, prompt: snippetPrompt },
      customSnippets,
      editingSnippetId
    );
    if (!res.ok) {
      setSnippetError(res.error);
      return;
    }
    const nextList: CustomPromptSnippet[] = editingSnippetId
      ? customSnippets.map((s) =>
          s.id === editingSnippetId ? { ...s, cmd: res.cmd, label: res.label, prompt: res.prompt } : s
        )
      : [
          ...customSnippets,
          { id: `snip-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`, cmd: res.cmd, label: res.label, prompt: res.prompt },
        ];
    updateSettings({ customPromptSnippets: nextList });
    setEditingSnippetId(null);
    setSnippetCmd("");
    setSnippetLabel("");
    setSnippetPrompt("");
    setSnippetError(null);
    pushToast("success", editingSnippetId ? `Updated ${res.cmd} snippet` : `Saved custom slash snippet ${res.cmd}`);
    announce(`Saved custom slash snippet ${res.cmd}`);
  };

  const handleDeleteSnippet = (id: string, cmd: string) => {
    updateSettings({ customPromptSnippets: customSnippets.filter((s) => s.id !== id) });
    if (editingSnippetId === id) {
      setEditingSnippetId(null);
      setSnippetCmd("");
      setSnippetLabel("");
      setSnippetPrompt("");
      setSnippetError(null);
    }
    pushToast("info", `Removed custom snippet ${cmd}`);
    announce(`Removed custom snippet ${cmd}`);
    restoreFocusSafe(() => snippetCmdRef.current, () => searchInputRef.current);
  };

  const handleInstallStarterSnippets = () => {
    const starters: CustomPromptSnippet[] = [
      {
        id: "starter-review-diff",
        cmd: "/review-diff",
        label: "Code Quality & Edge-Case Diff Review",
        prompt: "Review the active git diff for logic bugs, unhandled error paths, race conditions, and maintainability improvements. Cite exact file paths and line numbers.",
      },
      {
        id: "starter-write-tests",
        cmd: "/write-tests",
        label: "Generate Focused Unit Tests",
        prompt: "Write concise, deterministic unit tests covering happy paths, boundary conditions, and error handling for the currently open file.",
      },
      {
        id: "starter-explain-arch",
        cmd: "/explain-arch",
        label: "Trace Architecture & Data Flow",
        prompt: "Trace the data flow, state ownership, and key abstractions of the attached file or active workspace module in a crisp structured summary.",
      },
    ];
    const merged = sanitizeCustomPromptSnippets([...customSnippets, ...starters]);
    updateSettings({ customPromptSnippets: merged });
    pushToast("success", "Added 3 starter engineering slash snippets");
    announce("Added 3 starter engineering slash snippets");
    restoreFocusSafe(() => snippetCmdRef.current, () => searchInputRef.current);
  };

  const handleApplyVscodeTheme = () => {
    try {
      if (vscodeThemeJson.length > 128 * 1024) {
        pushToast("error", "VS Code theme JSON exceeds 128 KiB limit");
        return;
      }
      const parsed: unknown = JSON.parse(vscodeThemeJson);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Theme JSON root must be an object");
      }
      const obj = parsed as { name?: unknown; colors?: unknown };
      const colors =
        obj.colors && typeof obj.colors === "object" && !Array.isArray(obj.colors)
          ? (obj.colors as Record<string, unknown>)
          : {};
      const root = document.documentElement;
      const mappings: Array<[string, string]> = [
        ["editor.background", "--bg-canvas"],
        ["sideBar.background", "--bg-surface"],
        ["activityBar.background", "--bg-void"],
        ["titleBar.activeBackground", "--chrome-bar-bg"],
        ["editorWidget.background", "--bg-elevated"],
        ["list.hoverBackground", "--bg-hover"],
        ["editor.foreground", "--ink-primary"],
        ["descriptionForeground", "--ink-secondary"],
        ["focusBorder", "--accent-gold"],
      ];
      let applied = 0;
      const appliedOverrides: Record<string, string> = {};
      let baseBgLuminance: number | null = null;
      for (const [k, cssVar] of mappings) {
        const val = colors[k];
        if (typeof val === "string") {
          const parsedColor = parseCssColor(val);
          if (parsedColor) {
            const formatted = formatCssColor(parsedColor);
            appliedOverrides[cssVar] = formatted;
            applied += 1;
            if (baseBgLuminance === null && (k === "editor.background" || k === "sideBar.background")) {
              const lin = (c: number) => {
                const s = c / 255;
                return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
              };
              baseBgLuminance = 0.2126 * lin(parsedColor.r) + 0.7152 * lin(parsedColor.g) + 0.0722 * lin(parsedColor.b);
            }
          }
        }
      }
      if (applied === 0) {
        pushToast("error", "No valid hex/rgb theme colors found in 'colors' object");
        return;
      }
      const targetBaseTheme: ThemeId | undefined =
        baseBgLuminance !== null
          ? baseBgLuminance > 0.42
            ? "carbon-polar"
            : "carbon-obsidian"
          : undefined;
      for (const [cssVar, formatted] of Object.entries(appliedOverrides)) {
        root.style.setProperty(cssVar, formatted);
      }
      const themeName =
        typeof obj.name === "string" && obj.name.trim() ? obj.name.trim().slice(0, 64) : "Custom JSON";
      updateSettings({
        ...(targetBaseTheme ? { themeId: targetBaseTheme } : {}),
        customThemeName: themeName,
        customThemeOverrides: appliedOverrides,
      });
      setContrastCheckNonce((n) => n + 1);
      const okMsg = `Applied & persisted ${applied} VS Code theme override(s) (${themeName})`;
      pushToast("success", okMsg);
      announce(okMsg, "verbose");
    } catch (e) {
      const errMsg = `Invalid VS Code theme JSON: ${String(e)}`;
      pushToast("error", errMsg);
      announce(errMsg, "verbose");
    }
  };

  const activeThread = {
    id: activeThreadId,
    config: activeThreadConfig ?? useWorkbenchStore.getState().threads[0].config,
  };

  useEffect(() => {
    if (activeThread) {
      setDefaultMaxRoundsDraft(String(activeThread.config.maxToolRounds));
      setMaxCostMicroUsdcDraft(
        activeThread.config.maxCostMicroUsdc === null || activeThread.config.maxCostMicroUsdc === undefined
          ? ""
          : String(activeThread.config.maxCostMicroUsdc)
      );
    }
  }, [activeThread?.id, activeThread?.config.maxToolRounds, activeThread?.config.maxCostMicroUsdc, section]);

  const refreshKeyStatuses = async () => {
    try {
      await refreshProviderKeyStatuses();
    } catch {
      // ignore key status poll failures
    }
  };

  useEffect(() => {
    if (section === "providers" || section === "system") {
      refreshKeyStatuses();
      if ((remoteModelsByProvider[labProvider] ?? []).length === 0 && !syncingProviders[labProvider]) {
        void syncProviderModels(labProvider);
      }
    }
  }, [section, labProvider]);

  const prevLabProviderRef = useRef<ProviderId>(labProvider);
  useEffect(() => {
    const providerChanged = prevLabProviderRef.current !== labProvider;
    prevLabProviderRef.current = labProvider;
    const discovered = (remoteModelsByProvider[labProvider] ?? []).filter((m) => m.ready);
    if (discovered.length === 0) {
      if (providerChanged && labModel !== "") setLabModel("");
      return;
    }
    const current = discovered.find((m) => m.id === labModel);
    if (!current && (providerChanged || !labModel.trim())) {
      const preferred = discovered[0];
      const labPreset = PROVIDER_PRESETS.find((p) => p.id === labProvider);
      setLabModel(preferred.id);
      const nextWire = preferred.recommendedWireFormat ?? labPreset?.wireFormat ?? "openai-chat";
      const supported = labPreset?.supportedWireFormats;
      setLabWireFormat(supported && !supported.includes(nextWire) ? supported[0] : nextWire);
      setLabEffort(preferred.defaultReasoningEffort ?? "default");
    }
  }, [labProvider, remoteModelsByProvider, labModel]);

  const flushBaseUrlDraft = (providerId: ProviderId) => {
    if (providerId in baseUrlDrafts) {
      const committed = baseUrlDrafts[providerId];
      setBaseUrlDrafts((prev) => {
        const copy = { ...prev };
        delete copy[providerId];
        return copy;
      });
      setProviderBaseUrl(providerId, committed);
    }
  };

  const activateProviderOnThread = (
    providerId: ProviderId,
    discoveredModels?: readonly RemoteModelDescriptor[],
    autoNote?: string
  ) => {
    const stNow = useWorkbenchStore.getState();
    const preset = PROVIDER_PRESETS.find((pr) => pr.id === providerId);
    const catalog = discoveredModels ?? stNow.remoteModelsByProvider[providerId] ?? [];
    const preferred = catalog.find((m) => m.ready) ?? catalog[0];
    const wire = preferred?.recommendedWireFormat ?? preset?.wireFormat ?? "openai-chat";
    const supported = preset?.supportedWireFormats;
    const safeWire = supported && !supported.includes(wire) ? supported[0] : wire;
    updateActiveAgentConfig(
      {
        provider: providerId,
        wireFormat: safeWire,
        modelId: preferred?.id ?? "",
        customModelOverride: "",
      },
      { syncDefault: false }
    );
    setLabProvider(providerId);
    if (preferred?.id) setLabModel(preferred.id);
    setLabWireFormat(safeWire);
    if (preferred?.defaultReasoningEffort) setLabEffort(preferred.defaultReasoningEffort);
    const label = preset?.name ?? providerId;
    pushToast(
      "success",
      autoNote ??
        (preferred
          ? `Active agent switched to ${label} (${preferred.id})`
          : `Active provider switched to ${label}`)
    );
    announce(`Active provider set to ${label}`);
  };

  const maybeAutoSwitchUnconfiguredActiveThread = (
    providerId: ProviderId,
    discoveredModels: readonly RemoteModelDescriptor[]
  ) => {
    const stNow = useWorkbenchStore.getState();
    const curThread = stNow.threads.find((t) => t.id === stNow.activeThreadId) ?? stNow.threads[0];
    if (!curThread) return;
    const curProv = curThread.config.provider;
    const curHasKey = Boolean(
      stNow.providerKeyStatuses[curProv]?.hasKey || keyStatuses[curProv]?.hasKey
    );
    const curHasModels = (stNow.remoteModelsByProvider[curProv] ?? []).some((m) => m.ready);
    const curSelectedModel = Boolean(
      curThread.config.modelId.trim() || curThread.config.customModelOverride.trim()
    );
    const curIsKeyless = curProv === "ollama" || curProv === "lmstudio" || curProv === "custom";
    const curReady = (curHasKey || curIsKeyless) && (curHasModels || curSelectedModel);
    if (!curReady || curProv === providerId) {
      const preferred = discoveredModels.find((m) => m.ready) ?? discoveredModels[0];
      if (!curReady || (!curSelectedModel && preferred)) {
        const preset = PROVIDER_PRESETS.find((pr) => pr.id === providerId);
        activateProviderOnThread(
          providerId,
          discoveredModels,
          preferred
            ? `Active chat auto-switched to ${preset?.name ?? providerId} (${preferred.id})`
            : `Active chat auto-switched to ${preset?.name ?? providerId}`
        );
      }
    }
  };

  const handleSaveKey = async (providerId: ProviderId) => {
    flushBaseUrlDraft(providerId);
    setSavingProvider(providerId);
    let saved = false;
    try {
      const status = await ipc.setProviderApiKey(providerId, keyDrafts[providerId] ?? "");
      if (!mountedRef.current) return;
      saved = true;
      setProviderKeyStatus(status);
      setKeyDrafts((prev) => ({ ...prev, [providerId]: "" }));
      if (providerId === "lyber") {
        try {
          if (status.hasKey) {
            localStorage.removeItem(LYBER_AUTO_IMPORT_DISMISSED_KEY);
          } else {
            localStorage.setItem(LYBER_AUTO_IMPORT_DISMISSED_KEY, "1");
          }
        } catch {
          // ignore storage unavailability
        }
        if (status.hasKey) {
          void refreshLyberAccountStatus();
        }
      }
      if (
        !status.hasKey &&
        providerId !== "ollama" &&
        providerId !== "lmstudio" &&
        providerId !== "custom"
      ) {
        setRemoteModels(providerId, []);
      }
      pushToast(
        status.hasKey ? "success" : "info",
        status.hasKey ? `Saved ${providerId} API key to Keychain` : `Cleared ${providerId} API key`
      );
      announce(status.hasKey ? `Saved ${providerId} key to Keychain` : `Cleared ${providerId} key`);
      if (status.hasKey) {
        const discovered = await handleSyncCatalog(providerId, { skipFocusRestore: true });
        if (mountedRef.current) {
          maybeAutoSwitchUnconfiguredActiveThread(providerId, discovered);
        }
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Failed saving ${providerId} key: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setSavingProvider(null);
        restoreFocusSafe(
          () => providerKeyInputRefs.current[providerId],
          () => searchInputRef.current,
          saved ? undefined : { onlyIfDropped: true }
        );
      }
    }
  };

  const handleSaveUrlAndTest = async (providerId: ProviderId) => {
    flushBaseUrlDraft(providerId);
    const discovered = await handleSyncCatalog(providerId, {
      restoreTarget: () => providerSyncBtnRefs.current[providerId],
    });
    if (mountedRef.current && discovered.length > 0) {
      maybeAutoSwitchUnconfiguredActiveThread(providerId, discovered);
    }
  };

  const handleImportLyberEnv = async () => {
    if (savingProvider === "lyber") return;
    setSavingProvider("lyber");
    try {
      const st = await ipc.importLyberLocalEnv();
      if (!mountedRef.current) return;
      try {
        localStorage.removeItem(LYBER_AUTO_IMPORT_DISMISSED_KEY);
      } catch {
        // ignore
      }
      setProviderKeyStatus(st);
      void refreshLyberAccountStatus();
      setCatalogMsg(`Imported Lyber.ai key into Keychain (${st.maskedHint}) — discovering live models…`);
      await handleSyncCatalog("lyber", { skipFocusRestore: true });
    } catch (e) {
      if (mountedRef.current) {
        setCatalogMsg(`Import error: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        setSavingProvider(null);
        restoreFocusSafe(
          () => importLyberEnvBtnRef.current,
          () => syncLyberTopBtnRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const handleSyncCatalog = async (
    providerId: ProviderId,
    opts?: { restoreTarget?: () => HTMLElement | null | undefined; skipFocusRestore?: boolean }
  ): Promise<RemoteModelDescriptor[]> => {
    flushBaseUrlDraft(providerId);
    setSyncingCatalog(providerId);
    setCatalogMsg(null);
    try {
      const models = await syncProviderModels(providerId);
      if (!mountedRef.current) return models;
      const syncErr = useWorkbenchStore.getState().providerSyncErrorsByProvider[providerId];
      const readyCount = models.filter((m) => m.ready).length;
      setCatalogMsg(
        models.length > 0
          ? `Discovered ${models.length} models from ${providerId} (${readyCount} ready) with parser & parameter defaults`
          : syncErr
            ? `${providerId}: ${syncErr}`
            : `No ready models returned from ${providerId} — verify Base URL and API key`
      );
      return models;
    } catch (e) {
      if (mountedRef.current) {
        setCatalogMsg(`Catalog sync error: ${String(e)}`);
      }
      return [];
    } finally {
      if (mountedRef.current) {
        setSyncingCatalog(null);
        if (!opts?.skipFocusRestore) {
          restoreFocusSafe(
            () => opts?.restoreTarget?.() ?? providerSyncBtnRefs.current[providerId] ?? syncLyberTopBtnRef.current,
            () => searchInputRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const labKwargsError = React.useMemo(() => {
    const raw = labKwargs.trim();
    if (!raw) return null;
    try {
      const parsed: unknown = JSON.parse(raw);
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return 'Must be a JSON object, e.g. {"thinking": false}';
      }
      return null;
    } catch {
      return "Invalid JSON syntax";
    }
  }, [labKwargs]);

  const parseThinkingBudget = (raw: string): number | null => {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    return clampThinkingTokenBudget(Number(trimmed));
  };

  const runSingleProbe = async () => {
    if (labKwargsError) {
      pushToast("error", `Invalid chat_template_kwargs JSON: ${labKwargsError}`);
      return;
    }
    const preset = PROVIDER_PRESETS.find((p) => p.id === labProvider);
    const probeSeq = ++singleProbeSeqRef.current;
    matrixAbortRef.current = false;
    setMatrixCancelling(false);
    setLabRunning(true);
    setMatrixProgress(`Running live probe (${labModel.trim() || labProvider})…`);
    try {
      let modelToRun = labModel.trim();
      let catalogForProvider = remoteModelsByProvider[labProvider] ?? [];
      if (!modelToRun) {
        const synced = await syncProviderModels(labProvider);
        if (!mountedRef.current || singleProbeSeqRef.current !== probeSeq || matrixAbortRef.current) return;
        catalogForProvider = synced;
        const pref = synced.find((m) => m.ready);
        if (!pref) {
          pushToast("error", `No ready live models discovered for ${preset?.name ?? labProvider}`);
          return;
        }
        modelToRun = pref.id;
        setLabModel(pref.id);
      }
      const selectedLabDesc = catalogForProvider.find((m) => m.id === modelToRun);
      const res = await ipc.runProviderDiagnostic({
        providerId: labProvider,
        baseUrl: resolveProviderBaseUrl(providerBaseUrls, labProvider),
        wireFormat: labWireFormat,
        modelId: modelToRun,
        reasoningEffort: labEffort,
        thinkingTokenBudget: parseThinkingBudget(labBudget),
        maxTokens: labMaxTokens,
        temperature: null,
        testToolCall: labTestTool,
        prompt: labPrompt.trim() || null,
        chatTemplateKwargsJson: labKwargs.trim() || null,
        reasoningEffortOptions: selectedLabDesc?.reasoningEffortOptions ?? [],
        reasoningEffortAliases: selectedLabDesc?.reasoningEffortAliases ?? {},
      });
      if (mountedRef.current && singleProbeSeqRef.current === probeSeq && !matrixAbortRef.current) {
        setLabResults((prev) => [res, ...prev.slice(0, 29)]);
      }
    } catch (e) {
      if (mountedRef.current && singleProbeSeqRef.current === probeSeq && !matrixAbortRef.current) {
        pushToast("error", `Diagnostic probe failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current && singleProbeSeqRef.current === probeSeq) {
        setMatrixProgress(null);
        setMatrixCancelling(false);
        setLabRunning(false);
        restoreFocusSafe(
          () => labRunBtnRef.current,
          () => searchInputRef.current,
          { onlyIfDropped: true }
        );
      }
    }
  };

  const computeTokPerSec = (r: ProviderDiagnosticResult): { value: number; approx: boolean } | null => {
    if (!r.ok || r.totalMs <= 0) return null;
    if (r.completionTokens !== null && r.completionTokens > 0) {
      return { value: r.completionTokens / (r.totalMs / 1000), approx: false };
    }
    const chars = r.contentChars + r.reasoningChars;
    if (chars > 0) {
      return { value: (chars / 4) / (r.totalMs / 1000), approx: true };
    }
    return null;
  };

  const runDynamicVerificationMatrix = async () => {
    matrixAbortRef.current = false;
    setMatrixCancelling(false);
    setLabRunning(true);
    try {
      const preset = PROVIDER_PRESETS.find((p) => p.id === labProvider);
      const baseUrl = resolveProviderBaseUrl(providerBaseUrls, labProvider);
      let discovered = remoteModelsByProvider[labProvider] ?? [];
      if (discovered.length === 0) {
        setMatrixProgress(`Discovering live models from ${preset?.name ?? labProvider}…`);
        discovered = await syncProviderModels(labProvider);
        if (!mountedRef.current || matrixAbortRef.current) return;
      }
      const ready = discovered.filter((m) => m.ready);
      const pool = ready.slice(0, 4);
      if (pool.length === 0) {
        pushToast("info", `No ready live models discovered from ${baseUrl}`);
        return;
      }

      const matrix: Array<{ model: string; wire: WireFormat; effort: ReasoningEffort; tool: boolean }> = pool.map((m) => {
        const opts = m.reasoningEffortOptions ?? [];
        const fastEffort: ReasoningEffort = opts.includes("none")
          ? "none"
          : opts.includes("low")
            ? "low"
            : (m.defaultReasoningEffort ?? "default");
        return {
          model: m.id,
          wire: m.recommendedWireFormat ?? labWireFormat,
          effort: fastEffort,
          tool: false,
        };
      });
      const toolModel = pool.find((m) => m.supportsTools !== false) ?? pool[0];
      if (toolModel) {
        const opts = toolModel.reasoningEffortOptions ?? [];
        matrix.splice(1, 0, {
          model: toolModel.id,
          wire: toolModel.recommendedWireFormat ?? labWireFormat,
          effort: opts.includes("low") ? "low" : (toolModel.defaultReasoningEffort ?? "default"),
          tool: true,
        });
      }

      for (let i = 0; i < matrix.length; i++) {
        if (matrixAbortRef.current || !mountedRef.current) break;
        const item = matrix[i];
        const itemDesc = discovered.find((m) => m.id === item.model);
        setMatrixProgress(`Running ${i + 1}/${matrix.length}: ${item.model} (${item.effort}${item.tool ? " · tool" : ""})…`);
        const res = await ipc.runProviderDiagnostic({
          providerId: labProvider,
          baseUrl,
          wireFormat: item.wire,
          modelId: item.model,
          reasoningEffort: item.effort,
          thinkingTokenBudget: null,
          maxTokens: 1024,
          temperature: null,
          testToolCall: item.tool,
          prompt: item.tool ? null : "Reply with exactly: ABLITERATED_OK",
          chatTemplateKwargsJson: null,
          reasoningEffortOptions: itemDesc?.reasoningEffortOptions ?? [],
          reasoningEffortAliases: itemDesc?.reasoningEffortAliases ?? {},
        });
        if (!mountedRef.current) break;
        setLabResults((prev) => [res, ...prev.slice(0, 29)]);
      }
      if (mountedRef.current) {
        announce(
          matrixAbortRef.current
            ? "Benchmark matrix cancelled"
            : `Completed ${matrix.length}-test dynamic verification matrix for ${labProvider}`
        );
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Verification matrix failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        const wasCancelled = matrixAbortRef.current;
        setMatrixProgress(null);
        setMatrixCancelling(false);
        setLabRunning(false);
        if (wasCancelled) {
          restoreFocusSafe(() => labRunBtnRef.current, () => searchInputRef.current);
        } else {
          restoreFocusSafe(
            () => labMatrixBtnRef.current,
            () => labRunBtnRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const runActiveProviderMatrix = async () => {
    if (labKwargsError) {
      pushToast("error", `Invalid chat_template_kwargs JSON: ${labKwargsError}`);
      return;
    }
    matrixAbortRef.current = false;
    setMatrixCancelling(false);
    setLabRunning(true);
    try {
      const preset = PROVIDER_PRESETS.find((p) => p.id === labProvider);
      let discovered = remoteModelsByProvider[labProvider] ?? [];
      if (discovered.length === 0) {
        setMatrixProgress(`Discovering live models from ${preset?.name ?? labProvider}…`);
        discovered = await syncProviderModels(labProvider);
        if (!mountedRef.current || matrixAbortRef.current) return;
      }
      const remoteReady = discovered.filter((m) => m.ready);
      const targets = remoteReady.slice(0, 8);
      if (targets.length === 0) {
        pushToast("info", `No ready models discovered for ${labProvider}`);
        return;
      }
      for (let i = 0; i < targets.length; i++) {
        if (matrixAbortRef.current || !mountedRef.current) break;
        const model = targets[i];
        setMatrixProgress(`Benchmarking ${i + 1}/${targets.length}: ${model.id}…`);
        const res = await ipc.runProviderDiagnostic({
          providerId: labProvider,
          baseUrl: resolveProviderBaseUrl(providerBaseUrls, labProvider),
          wireFormat: model.recommendedWireFormat ?? labWireFormat,
          modelId: model.id,
          reasoningEffort: labEffort,
          thinkingTokenBudget: parseThinkingBudget(labBudget),
          maxTokens: labMaxTokens,
          temperature: null,
          testToolCall: labTestTool,
          prompt: labTestTool ? null : labPrompt.trim() || "Reply with exactly: ABLITERATED_OK",
          chatTemplateKwargsJson: labKwargs.trim() || null,
          reasoningEffortOptions: model.reasoningEffortOptions ?? [],
          reasoningEffortAliases: model.reasoningEffortAliases ?? {},
        });
        if (!mountedRef.current) break;
        setLabResults((prev) => [res, ...prev.slice(0, 29)]);
      }
      if (mountedRef.current) {
        announce(
          matrixAbortRef.current
            ? "Provider matrix benchmark cancelled"
            : `Completed ${targets.length}-model benchmark for ${labProvider}`
        );
      }
    } catch (e) {
      if (mountedRef.current) {
        pushToast("error", `Provider benchmark failed: ${String(e)}`);
      }
    } finally {
      if (mountedRef.current) {
        const wasCancelled = matrixAbortRef.current;
        setMatrixProgress(null);
        setMatrixCancelling(false);
        setLabRunning(false);
        if (wasCancelled) {
          restoreFocusSafe(() => labRunBtnRef.current, () => searchInputRef.current);
        } else {
          restoreFocusSafe(
            () => labBenchmarkBtnRef.current,
            () => labRunBtnRef.current,
            { onlyIfDropped: true }
          );
        }
      }
    }
  };

  const sortedLabResults = React.useMemo(() => {
    const copy = [...labResults];
    if (matrixSort === "ttft") {
      copy.sort((a, b) => {
        if (a.ok !== b.ok) return a.ok ? -1 : 1;
        return a.ttftMs - b.ttftMs;
      });
    } else if (matrixSort === "tps") {
      copy.sort((a, b) => {
        const ta = computeTokPerSec(a)?.value ?? -1;
        const tb = computeTokPerSec(b)?.value ?? -1;
        return tb - ta;
      });
    }
    return copy;
  }, [labResults, matrixSort]);

  const handleCopyBenchmarkMarkdown = () => {
    const header = "| Model | Wire | Effort | Status | TTFT (ms) | Total (ms) | Tok/s | Reasoning | Tools | Rev |\n| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |";
    const rows = sortedLabResults.map((r) => {
      const tps = computeTokPerSec(r);
      const tpsStr = tps ? `${tps.approx ? "~" : ""}${tps.value.toFixed(1)}` : "—";
      const status = r.ok ? `OK (${r.httpStatus})` : `ERR (${r.httpStatus})`;
      return `| ${sanitizeMarkdownTableCell(r.modelId)} | ${sanitizeMarkdownTableCell(r.wireFormat)} | ${sanitizeMarkdownTableCell(r.reasoningEffortSent)} | ${status} | ${r.ttftMs} | ${r.totalMs} | ${tpsStr} | ${r.reasoningChars}c | ${r.toolCallsParsed} | ${sanitizeMarkdownTableCell(r.lyberRevision ?? "—")} |`;
    });
    void copyTextToClipboard([header, ...rows].join("\n")).then((ok) => {
      if (mountedRef.current) {
        const msg = ok
          ? `Copied ${rows.length} benchmark row(s) as Markdown table`
          : "Failed to copy benchmark table to clipboard";
        pushToast(ok ? "success" : "error", msg);
        announce(msg, "verbose");
      }
    });
  };

  const catalogSearch = React.useMemo(() => searchSettingsCatalog(filter), [filter]);
  const visibleMatches = React.useMemo(() => catalogSearch.matches.slice(0, 8), [catalogSearch.matches]);
  const safeSearchIdx = visibleMatches.length > 0 ? Math.min(searchIdx, visibleMatches.length - 1) : 0;
  const visibleSections = SECTIONS.filter((s) => {
    if (!filter.trim()) return true;
    const q = filter.trim().toLowerCase();
    return (
      s.label.toLowerCase().includes(q) ||
      t(s.labelKey).toLowerCase().includes(q) ||
      CANONICAL_TAB_MEMBERS[s.id].some((memberId) => catalogSearch.matchedSections.has(memberId))
    );
  });

  useEffect(() => {
    setSearchIdx(0);
  }, [filter]);

  useEffect(() => {
    if (!filter.trim() || visibleMatches.length === 0) return;
    document.getElementById(`settings-hit-${safeSearchIdx}`)?.scrollIntoView({ block: "nearest" });
  }, [filter, safeSearchIdx, visibleMatches.length]);

  const jumpToSettingMatch = (entry: (typeof catalogSearch.matches)[number]["entry"]) => {
    const targetTab = resolveCanonicalTab(entry.section);
    setSection(targetTab);
    setMatchedBanner({
      title: entry.title,
      description: entry.description,
      sectionLabel: entry.sectionLabel,
    });
    announce(`Opened ${entry.sectionLabel}: ${entry.title}`, "verbose");
    if (scrollJumpRafRef.current !== null) {
      cancelAnimationFrame(scrollJumpRafRef.current);
    }
    scrollJumpRafRef.current = requestAnimationFrame(() => {
      scrollJumpRafRef.current = null;
      if (!mountedRef.current) return;
      const anchor = document.getElementById(`settings-anchor-${entry.section}`);
      if (anchor) {
        anchor.scrollIntoView({
          behavior: prefersReducedMotion() ? "auto" : "smooth",
          block: "start",
        });
      } else {
        settingsContentRef.current?.scrollTo({
          top: 0,
          behavior: prefersReducedMotion() ? "auto" : "smooth",
        });
      }
    });
  };

  const discoveredCatalogEntries = PROVIDER_PRESETS
    .map((p) => ({ preset: p, models: (remoteModelsByProvider[p.id] ?? []).filter((m) => m.ready) }))
    .filter((entry) => entry.models.length > 0);
  const labModelList = (remoteModelsByProvider[labProvider] ?? [])
    .filter((m) => m.ready)
    .map((m) => ({
      value: m.id,
      label: m.label || m.id,
      sublabel: `${Math.round(m.contextLength / 1024)}k · ${m.recommendedWireFormat ?? "chat"} · ${m.reasoningParser ?? "auto"}`,
      badge: "LIVE",
    }));

  const activeSettingsTabVisible = visibleSections.some((s) => s.id === section);
  const activeSettingsSectionLabel = SECTIONS.find((s) => s.id === section)?.label ?? "Settings";

  return (
    <div
      ref={settingsRootRef}
      style={{
        flex: 1,
        minHeight: 0,
        minWidth: 0,
        display: "flex",
        flexDirection: compactSettings ? "column" : "row",
        background: "var(--bg-canvas)",
        overflow: "hidden",
      }}
    >
      {/* Responsive Settings Nav (sidebar >=740px, compact top strip <740px so narrow center panes never crush content) */}
      <nav
        aria-label="Settings sections"
        style={
          compactSettings
            ? {
                flexShrink: 0,
                maxHeight: "48%",
                overflowY: "auto",
                borderBottom: "1px solid var(--border-hairline)",
                background: "var(--bg-surface)",
                padding: "6px 8px",
                display: "flex",
                flexDirection: "column",
                gap: 6,
              }
            : {
                width: "clamp(calc(188px * var(--ui-zoom, 1)), 24%, calc(228px * var(--ui-zoom, 1)))",
                flexShrink: 0,
                minHeight: 0,
                overflow: "hidden",
                borderRight: "1px solid var(--border-hairline)",
                background: "var(--bg-surface)",
                padding: 8,
                display: "flex",
                flexDirection: "column",
                gap: 5,
              }
        }
      >
        <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
          <Search
            size={11}
            color="var(--ink-muted)"
            aria-hidden="true"
            style={{ position: "absolute", left: 7, pointerEvents: "none", flexShrink: 0 }}
          />
          <input
            ref={searchInputRef}
            type="text"
            className="field-input"
            role="combobox"
            aria-expanded={filter.trim().length > 0 && visibleMatches.length > 0}
            aria-controls={filter.trim().length > 0 && visibleMatches.length > 0 ? "settings-search-listbox" : undefined}
            aria-activedescendant={
              filter.trim().length > 0 && visibleMatches[safeSearchIdx]
                ? `settings-hit-${safeSearchIdx}`
                : undefined
            }
            aria-autocomplete="list"
            placeholder={t("settings.searchPlaceholder")}
            aria-label="Search settings, keywords, or sections"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape" && filter) {
                e.preventDefault();
                e.stopPropagation();
                e.nativeEvent.stopPropagation();
                setFilter("");
              } else if (e.key === "ArrowDown" && visibleMatches.length > 0) {
                e.preventDefault();
                setSearchIdx((safeSearchIdx + 1) % visibleMatches.length);
              } else if (e.key === "ArrowUp" && visibleMatches.length > 0) {
                e.preventDefault();
                setSearchIdx((safeSearchIdx - 1 + visibleMatches.length) % visibleMatches.length);
              } else if (e.key === "Enter" && !isImeComposing(e) && visibleMatches.length > 0) {
                e.preventDefault();
                jumpToSettingMatch((visibleMatches[safeSearchIdx] ?? visibleMatches[0]).entry);
              }
            }}
            style={{
              width: "100%",
              paddingLeft: "calc(23px * var(--ui-zoom, 1))",
              paddingRight: filter ? "calc(26px * var(--ui-zoom, 1))" : 8,
            }}
          />
          {filter && (
            <button
              type="button"
              className="icon-btn"
              aria-label="Clear settings search"
              title="Clear search (Esc)"
              onClick={() => {
                setFilter("");
                restoreFocusSafe(() => searchInputRef.current);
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
        {filter.trim().length > 0 && (
          <div
            role="region"
            aria-label="Matching settings"
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 3,
              maxHeight: compactSettings
                ? "min(calc(110px * var(--ui-zoom, 1)), 28vh)"
                : "min(calc(185px * var(--ui-zoom, 1)), 38%)",
              overflowY: "auto",
              padding: "4px 2px",
              borderBottom: "1px solid var(--border-hairline)",
              flexShrink: 0,
            }}
          >
            <div className="eyebrow" role="status" aria-live="polite" style={{ padding: "0 4px" }}>
              {visibleMatches.length > 0
                ? catalogSearch.matches.length > visibleMatches.length
                  ? `Matches (showing ${visibleMatches.length} of ${catalogSearch.matches.length})`
                  : `Matches (${catalogSearch.matches.length})`
                : visibleSections.length > 0
                  ? `Matching Sections (${visibleSections.length})`
                  : "Matches (0)"}
            </div>
            {visibleMatches.length === 0 ? (
              visibleSections.length > 0 ? (
                <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  {visibleSections.map((sec) => (
                    <button
                      key={`loc-hit-${sec.id}`}
                      type="button"
                      className="settings-nav-btn"
                      onClick={() => {
                        setSection(sec.id);
                        setFilter("");
                      }}
                    >
                      <span>{t(sec.labelKey)}</span>
                    </button>
                  ))}
                </div>
              ) : (
                <div
                  className="mono"
                  role="status"
                  aria-live="polite"
                  style={{
                    fontSize: "var(--fs-2xs)",
                    color: "var(--ink-muted)",
                    padding: "4px 6px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                  }}
                >
                  <span>No matching settings</span>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      setFilter("");
                      restoreFocusSafe(() => searchInputRef.current);
                    }}
                  >
                    Clear
                  </button>
                </div>
              )
            ) : (
              <div
                id="settings-search-listbox"
                role="listbox"
                aria-label="Matching settings results"
                style={{ display: "flex", flexDirection: "column", gap: 3 }}
              >
                {visibleMatches.map(({ entry }, idx) => {
                  const isActiveHit = idx === safeSearchIdx;
                  return (
                    <button
                      key={entry.id}
                      id={`settings-hit-${idx}`}
                      type="button"
                      role="option"
                      tabIndex={-1}
                      aria-selected={isActiveHit}
                      title={`${entry.title} — ${entry.sectionLabel}`}
                      className={`ide-card-btn ${isActiveHit ? "active" : ""}`}
                      onMouseEnter={() => setSearchIdx(idx)}
                      onClick={() => jumpToSettingMatch(entry)}
                      style={{
                        textAlign: "left",
                        padding: "4px 6px",
                        display: "flex",
                        flexDirection: "column",
                        gap: 1,
                        minWidth: 0,
                      }}
                    >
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
                        {entry.title}
                      </span>
                      <span
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: "var(--accent-gold)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {entry.sectionLabel}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}
        <div
          role="tablist"
          aria-orientation={compactSettings ? "horizontal" : "vertical"}
          aria-label="Settings sections"
          className={compactSettings ? "scroll-strip" : undefined}
          onKeyDown={(e) => {
            if (visibleSections.length === 0) return;
            const focusedIdx = visibleSections.findIndex(
              (s) => settingsNavBtnRefs.current[s.id] === document.activeElement
            );
            const curIdx = focusedIdx >= 0 ? focusedIdx : visibleSections.findIndex((s) => s.id === section);
            const idx = curIdx >= 0 ? curIdx : 0;
            let nextIdx = -1;
            if (e.key === "ArrowDown" || e.key === "ArrowRight") {
              nextIdx = (idx + 1) % visibleSections.length;
            } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
              nextIdx = (idx - 1 + visibleSections.length) % visibleSections.length;
            } else if (e.key === "Home") {
              nextIdx = 0;
            } else if (e.key === "End") {
              nextIdx = visibleSections.length - 1;
            }
            if (nextIdx >= 0) {
              e.preventDefault();
              const nextSec = visibleSections[nextIdx].id;
              setSection(nextSec);
              setMatchedBanner(null);
              restoreFocusSafe(() => settingsNavBtnRefs.current[nextSec], () => searchInputRef.current);
            }
          }}
          style={
            compactSettings
              ? {
                  display: "flex",
                  flexDirection: "row",
                  alignItems: "center",
                  gap: 4,
                  paddingBottom: 2,
                }
              : {
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                  marginTop: 3,
                  flex: 1,
                  minHeight: 0,
                  overflowY: "auto",
                }
          }
        >
          {visibleSections.map(({ id, labelKey, Icon }, secIdx) => {
            const label = t(labelKey);
            const members = CANONICAL_TAB_MEMBERS[id];
            const matchCount = filter.trim()
              ? catalogSearch.matches.filter((m) => members.includes(m.entry.section)).length
              : 0;
            const activeVisible = visibleSections.some((s) => s.id === section);
            const isTabStop = section === id || (!activeVisible && secIdx === 0);
            const groupHeading =
              !compactSettings && !filter.trim()
                ? id === "appearance"
                  ? t("settings.group.workspace")
                  : id === "safety"
                    ? t("settings.group.securityNetwork")
                    : id === "keybindings"
                      ? t("settings.group.system")
                      : null
                : null;
            return (
              <React.Fragment key={id}>
                {groupHeading && (
                  <div
                    role="presentation"
                    aria-hidden="true"
                    className="eyebrow"
                    style={{
                      padding: secIdx === 0 ? "2px 8px 2px" : "9px 8px 2px",
                      fontSize: "var(--fs-2xs)",
                      color: "var(--ink-muted)",
                    }}
                  >
                    {groupHeading}
                  </div>
                )}
                <button
                  id={`settings-tab-${id}`}
                  ref={(el) => {
                    settingsNavBtnRefs.current[id] = el;
                  }}
                  type="button"
                  role="tab"
                  tabIndex={isTabStop ? 0 : -1}
                  aria-selected={section === id}
                  aria-controls={section === id ? `settings-panel-${id}` : undefined}
                  title={label}
                  className={`settings-nav-btn ${section === id ? "active" : ""}`}
                  onClick={() => {
                    setSection(id);
                    setMatchedBanner(null);
                  }}
                  style={compactSettings ? { width: "auto", flexShrink: 0, padding: "4px 8px" } : undefined}
                >
                  <span style={{ display: "inline-flex", flexShrink: 0 }}>
                    <Icon size={13} aria-hidden="true" />
                  </span>
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: 1, textAlign: "left" }}>
                    {label}
                  </span>
                  {matchCount > 0 && (
                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--accent-gold)", flexShrink: 0 }}>
                      {matchCount}
                    </span>
                  )}
                </button>
              </React.Fragment>
            );
          })}
        </div>
        {!compactSettings && (
          <div
            style={{
              marginTop: 6,
              paddingTop: 6,
              borderTop: "1px solid var(--border-hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 4,
              flexShrink: 0,
              fontSize: "var(--fs-2xs)",
              color: "var(--ink-muted)",
            }}
          >
            <span style={{ color: "var(--ink-secondary)", fontWeight: 500 }}>
              by Eric Jang
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
              <button
                type="button"
                className="code-action-btn"
                title="Visit dealign.ai (https://dealign.ai)"
                aria-label="Visit dealign.ai"
                onClick={() => openVerifiedLink("https://dealign.ai")}
                style={{ flexShrink: 0 }}
              >
                dealign.ai
              </button>
              <button
                type="button"
                className="code-action-btn"
                title="Follow @dealignai on X (https://x.com/dealignai)"
                aria-label="Follow @dealignai on X"
                onClick={() => openVerifiedLink("https://x.com/dealignai")}
                style={{ flexShrink: 0 }}
              >
                @dealignai
              </button>
            </div>
          </div>
        )}
      </nav>

      {/* Main Content (scrollbar pinned to right edge, inner content constrained to 920px) */}
      <div
        ref={settingsContentRef}
        role="tabpanel"
        tabIndex={0}
        id={`settings-panel-${section}`}
        aria-labelledby={activeSettingsTabVisible ? `settings-tab-${section}` : undefined}
        aria-label={!activeSettingsTabVisible ? `${activeSettingsSectionLabel} settings` : undefined}
        className="selectable"
        style={{
          flex: 1,
          minWidth: 0,
          overflowY: "auto",
          padding: compactSettings ? "12px 14px" : "16px 22px",
        }}
      >
        <div style={{ maxWidth: 920, display: "flex", flexDirection: "column" }}>
        {matchedBanner && (
          <div
            role="status"
            style={{
              marginBottom: 12,
              padding: "6px 10px",
              borderRadius: 5,
              background: "var(--accent-gold-wash)",
              border: "1px solid var(--accent-gold-edge)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              flexWrap: "wrap",
            }}
          >
            <div style={{ minWidth: 0, flex: "1 1 min(calc(200px * var(--ui-zoom, 1)), 100%)", overflowWrap: "anywhere", wordBreak: "break-word" }}>
              <div style={{ fontSize: "var(--fs-sm)", fontWeight: 600, color: "var(--ink-primary)" }}>
                {matchedBanner.title}
              </div>
              <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)" }}>
                {matchedBanner.description}
              </div>
            </div>
            <button
              type="button"
              className="icon-btn"
              aria-label="Dismiss matched setting highlight"
              onClick={() => {
                setMatchedBanner(null);
                restoreFocusSafe(() => searchInputRef.current);
              }}
            >
              <X size={11} aria-hidden="true" />
            </button>
          </div>
        )}
        {/* 4. APPEARANCE & LANGUAGE */}
        {section === "appearance" && (
          <div id="settings-anchor-appearance" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                {t("settings.sec.appearance")}
              </h2>
            </div>

            {/* Default Startup Workspace Mode */}
            <div
              style={{
                padding: "11px 13px",
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                flexWrap: "wrap",
              }}
            >
              <div style={{ minWidth: 0 }} title="Choose whether fresh launches open in Harness, IDE, or your last active workspace mode.">
                <span className="eyebrow">Startup mode</span>
              </div>
              <div
                className="segmented-control"
                role="group"
                aria-label="Default startup workspace mode"
              >
                {[
                  { id: "harness" as const, label: "Harness" },
                  { id: "remember" as const, label: "Last used" },
                  { id: "ide" as const, label: "IDE" },
                ].map((opt) => {
                  const active = (settings.defaultStartupMode ?? "remember") === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      className={`segmented-opt ${active ? "active" : ""}`}
                      aria-pressed={active}
                      onClick={() => {
                        updateSettings({ defaultStartupMode: opt.id });
                        announce(`Startup workspace mode set to ${opt.label}`);
                      }}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Interface Language & OS Auto-Detection */}
            <div
              style={{
                padding: "11px 13px",
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 9,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                    <Globe size={11} aria-hidden="true" color="var(--accent-gold)" />
                    <span>{t("settings.language.heading")}</span>
                  </div>
                </div>
              </div>
              <div
                role="group"
                aria-label={t("settings.language.heading")}
                style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}
              >
                {LANGUAGE_OPTIONS.map((opt) => {
                  const selected = uiLangPref === opt.id;
                  const label =
                    opt.id === "auto"
                      ? t("settings.language.autoOption", {
                          lang: getLanguageMeta(detectedSystemLang).nativeLabel,
                        })
                      : `${opt.nativeLabel}`;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      className={`pill-btn ${selected ? "gold-outline" : ""}`}
                      aria-pressed={selected}
                      onClick={() => {
                        updateSettings({ uiLanguage: opt.id });
                        const osLoc = useWorkbenchStore.getState().osLocale;
                        const nextLang = resolveUiLanguage(opt.id, osLoc ? [osLoc] : undefined).lang;
                        const resolvedLabel =
                          opt.id === "auto"
                            ? translate(nextLang, "settings.language.autoOption", {
                                lang: getLanguageMeta(detectedSystemLang).nativeLabel,
                              })
                            : opt.nativeLabel;
                        pushToast("success", `${translate(nextLang, "status.language")}: ${resolvedLabel}`);
                        announce(`Switched interface language to ${resolvedLabel}`);
                      }}
                      title={`${opt.englishLabel}${opt.id === "auto" && isAutoLanguage ? " (active)" : ""}`}
                    >
                      <span>{label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* 1-Click Visual Workspace Presets */}
            <div
              style={{
                padding: "9px 11px",
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <div style={{ minWidth: 0 }} title="Apply balanced typography, zoom, border, and focus presets.">
                <div className="eyebrow">Display presets</div>
              </div>
              <div
                role="group"
                aria-label="One-click visual presets"
                style={{ display: "inline-flex", alignItems: "center", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}
              >
                {(() => {
                  const isDefaultStudio =
                    settings.themeId === "carbon-obsidian" &&
                    !settings.customThemeOverrides &&
                    settings.accentIntensity === "standard" &&
                    settings.uiFontSize === 12 &&
                    settings.uiZoom === 100 &&
                    !settings.highContrastBorders &&
                    !settings.alwaysFocusRings;
                  const isA11y =
                    settings.highContrastBorders &&
                    settings.alwaysFocusRings &&
                    settings.uiZoom >= 115;
                  const isCompactPower =
                    settings.accentIntensity === "subtle" &&
                    settings.uiZoom <= 90 &&
                    !settings.editorMinimap;
                  return (
                    <>
                      <button
                        type="button"
                        aria-pressed={isDefaultStudio}
                        className={`pill-btn ${isDefaultStudio ? "gold-outline" : ""}`}
                        onClick={() => {
                          updateSettings({
                            themeId: "carbon-obsidian",
                            accentIntensity: "standard",
                            uiFontSize: 12,
                            uiZoom: 100,
                            editorFontSize: 12.5,
                            terminalFontSize: 12,
                            highContrastBorders: false,
                            alwaysFocusRings: false,
                            reducedMotion: false,
                          });
                          pushToast("success", "Applied Default Studio preset");
                          announce("Applied Default Studio visual preset");
                        }}
                      >
                        Default Studio
                      </button>
                      <button
                        type="button"
                        aria-pressed={isA11y}
                        className={`pill-btn ${isA11y ? "gold-outline" : ""}`}
                        onClick={() => {
                          updateSettings({
                            accentIntensity: "vivid",
                            uiFontSize: 13.5,
                            uiZoom: 115,
                            editorFontSize: 14,
                            terminalFontSize: 13,
                            highContrastBorders: true,
                            alwaysFocusRings: true,
                            reducedMotion: true,
                          });
                          pushToast("success", "Applied High-Visibility A11y preset (115% zoom + HC borders)");
                          announce("Applied High-Visibility Accessibility visual preset");
                        }}
                      >
                        High-Visibility A11y
                      </button>
                      <button
                        type="button"
                        aria-pressed={isCompactPower}
                        className={`pill-btn ${isCompactPower ? "gold-outline" : ""}`}
                        onClick={() => {
                          updateSettings({
                            accentIntensity: "subtle",
                            uiFontSize: 11.5,
                            uiZoom: 90,
                            editorFontSize: 12,
                            terminalFontSize: 11.5,
                            editorMinimap: false,
                            highContrastBorders: false,
                            alwaysFocusRings: false,
                            reducedMotion: false,
                          });
                          pushToast("success", "Applied Compact Power-User preset (90% density)");
                          announce("Applied Compact Power-User visual preset");
                        }}
                      >
                        Compact Power-User
                      </button>
                    </>
                  );
                })()}
              </div>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(160px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 9 }}>
              {(Object.keys(THEMES) as ThemeId[]).map((tid) => {
                const th = THEMES[tid];
                const active = settings.themeId === tid;
                return (
                  <button
                    key={tid}
                    type="button"
                    className={`theme-card-btn ${active ? "active" : ""}`}
                    aria-pressed={active}
                    onClick={() => updateSettings({ themeId: tid })}
                    style={{
                      background: th.tokens.bgCanvas,
                      color: th.tokens.inkPrimary,
                      border: active ? `1.5px solid ${th.tokens.accentGold}` : `1px solid ${th.tokens.borderStrong}`,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, marginBottom: 7 }}>
                      <div style={{ height: 3, width: 32, borderRadius: 2, background: th.tokens.accentGold }} />
                      {active && (
                        <CheckCircle2 size={13} aria-hidden="true" color={th.tokens.accentGold} style={{ flexShrink: 0 }} />
                      )}
                    </div>
                    <div style={{ fontWeight: 500, fontSize: "var(--fs-base)" }}>{th.name}</div>
                    <div style={{ fontSize: "var(--fs-xs)", color: th.tokens.inkSecondary, marginTop: 3, lineHeight: 1.4 }}>
                      {th.description}
                    </div>
                  </button>
                );
              })}
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(170px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 14 }}>
              <label style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
                <span className="eyebrow">UI Font Size ({settings.uiFontSize}px)</span>
                <input
                  type="range"
                  className="ui-slider"
                  min={10}
                  max={16}
                  step={0.5}
                  aria-valuetext={`${settings.uiFontSize}px`}
                  value={settings.uiFontSize}
                  onChange={(e) => updateSettings({ uiFontSize: parseFloat(e.target.value) })}
                />
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
                <span className="eyebrow">Editor Font Size ({settings.editorFontSize}px)</span>
                <input
                  type="range"
                  className="ui-slider"
                  min={10}
                  max={20}
                  step={0.5}
                  aria-valuetext={`${settings.editorFontSize}px`}
                  value={settings.editorFontSize}
                  onChange={(e) => updateSettings({ editorFontSize: parseFloat(e.target.value) })}
                />
              </label>
            </div>

            <label style={{ display: "flex", flexDirection: "column", gap: 5, minWidth: 0 }}>
              <span className="eyebrow">Editor &amp; Terminal Monospace Font Family</span>
              <input
                type="text"
                className="field-input mono"
                aria-label="Editor and terminal monospace font family"
                placeholder="'JetBrains Mono', 'SF Mono', Menlo, monospace"
                value={fontFamilyDraft}
                onChange={(e) => setFontFamilyDraft(e.target.value)}
                onBlur={() => {
                  if (skipFontBlurCommitRef.current) {
                    skipFontBlurCommitRef.current = false;
                    return;
                  }
                  const trimmed = fontFamilyDraft.trim();
                  if (!trimmed) {
                    setFontFamilyDraft(settings.editorFontFamily);
                    return;
                  }
                  if (trimmed !== settings.editorFontFamily) {
                    updateSettings({ editorFontFamily: trimmed });
                    const latest = useWorkbenchStore.getState().settings.editorFontFamily;
                    setFontFamilyDraft(latest);
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  } else if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    skipFontBlurCommitRef.current = true;
                    setFontFamilyDraft(settings.editorFontFamily);
                    e.currentTarget.blur();
                  }
                }}
              />
            </label>

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow">Window UI Zoom ({settings.uiZoom}%)</div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                    Scale workbench density smoothly (80%–130%) · Shortcuts: {formatChordForDisplay(resolveChord("zoomIn", cleanOverrides))} / {formatChordForDisplay(resolveChord("zoomOut", cleanOverrides))} / {formatChordForDisplay(resolveChord("zoomReset", cleanOverrides))}
                  </div>
                </div>
                <button
                  type="button"
                  className="pill-btn"
                  style={{ flexShrink: 0 }}
                  disabled={settings.uiZoom === 100}
                  onClick={() => {
                    updateSettings({ uiZoom: 100 });
                    announce("Window zoom reset to 100%");
                    restoreFocusSafe(() => uiZoomSliderRef.current, () => searchInputRef.current);
                  }}
                >
                  Reset 100%
                </button>
              </div>
              <input
                ref={uiZoomSliderRef}
                type="range"
                aria-label="Window UI Zoom percentage"
                aria-valuetext={`${settings.uiZoom}%`}
                className="ui-slider"
                min={80}
                max={130}
                step={5}
                value={settings.uiZoom}
                onChange={(e) => updateSettings({ uiZoom: parseInt(e.target.value, 10) || 100 })}
              />
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <ToggleSwitch
                checked={settings.editorMinimap}
                onChange={(editorMinimap) => updateSettings({ editorMinimap })}
                label="Show Editor Minimap"
                description="Overview rail on the right edge of code tabs"
              />
              <ToggleSwitch
                checked={settings.editorWordWrap}
                onChange={(editorWordWrap) => updateSettings({ editorWordWrap })}
                label="Editor Word Wrap"
                description="Wrap long lines cleanly inside viewport"
              />
              <ToggleSwitch
                checked={settings.editorStickyScroll ?? true}
                onChange={(editorStickyScroll) => updateSettings({ editorStickyScroll })}
                label="Editor Sticky Scroll"
                description="Pin enclosing functions, classes, and headings at the top while scrolling"
              />
              <ToggleSwitch
                checked={settings.editorBracketPairGuides ?? true}
                onChange={(editorBracketPairGuides) => updateSettings({ editorBracketPairGuides })}
                label="Bracket Pair Guides & Colorization"
                description="Highlight matching bracket scopes and vertical indentation guides"
              />
              <ToggleSwitch
                checked={settings.editorInsertSpaces ?? true}
                onChange={(editorInsertSpaces) => updateSettings({ editorInsertSpaces })}
                label="Insert Spaces on Tab"
                description="Uses spaces instead of hard tab characters in the editor"
              />
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(168px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 10 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Accent Intensity</span>
                  <Dropdown
                    ariaLabel="Accent intensity level"
                    value={settings.accentIntensity}
                    onChange={(accentIntensity) => updateSettings({ accentIntensity })}
                    options={[
                      { value: "subtle", label: "Subtle (Restrained Wash)" },
                      { value: "standard", label: "Standard (Balanced)" },
                      { value: "vivid", label: "Vivid (High Emphasis)" },
                    ]}
                  />
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Editor Tab Size</span>
                  <Dropdown
                    ariaLabel="Editor tab size"
                    value={String(settings.editorTabSize ?? 2)}
                    onChange={(val) => updateSettings({ editorTabSize: val === "4" ? 4 : 2 })}
                    options={[
                      { value: "2", label: "2 Spaces / Columns" },
                      { value: "4", label: "4 Spaces / Columns" },
                    ]}
                  />
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Render Whitespace</span>
                  <Dropdown
                    ariaLabel="Editor render whitespace mode"
                    value={settings.editorRenderWhitespace ?? "selection"}
                    onChange={(editorRenderWhitespace) => updateSettings({ editorRenderWhitespace })}
                    options={[
                      { value: "none", label: "None (Hidden)" },
                      { value: "selection", label: "Selection Only" },
                      { value: "boundary", label: "Boundary (Skip Single)" },
                      { value: "all", label: "All Whitespace" },
                    ]}
                  />
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Auto-Save Mode</span>
                  <Dropdown
                    ariaLabel="Editor auto-save mode"
                    value={settings.autoSaveMode ?? "off"}
                    onChange={(autoSaveMode) => updateSettings({ autoSaveMode })}
                    options={[
                      { value: "off", label: "Off (Manual Save)" },
                      { value: "afterDelay", label: "After Delay (1.2s)" },
                      { value: "onFocusChange", label: "On Window Blur" },
                    ]}
                  />
                </div>
              </div>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 7,
              }}
            >
              <div className="eyebrow">Import VS Code Theme JSON (Experimental Live Skin)</div>
              <textarea
                className="field-textarea"
                aria-label="VS Code theme JSON"
                rows={3}
                placeholder='Paste VS Code theme JSON (e.g. {"name":"My Theme","colors":{"editor.background":"#0E0F12","focusBorder":"#E4E7EE"}})'
                value={vscodeThemeJson}
                onChange={(e) => setVscodeThemeJson(e.target.value)}
              />
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 6, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => {
                    updateSettings({ customThemeName: null, customThemeOverrides: null });
                    applyThemeToDocument(settings.themeId, {
                      accentIntensity: settings.accentIntensity,
                      uiFontSize: settings.uiFontSize,
                      uiZoom: settings.uiZoom,
                      highContrastBorders: settings.highContrastBorders,
                      reducedMotion: settings.reducedMotion,
                      alwaysFocusRings: settings.alwaysFocusRings,
                    });
                    setVscodeThemeJson("");
                    setContrastCheckNonce((n) => n + 1);
                    const resetMsg = `Reset custom overrides to ${THEMES[settings.themeId]?.name ?? settings.themeId}`;
                    pushToast("info", resetMsg);
                    announce(resetMsg, "verbose");
                  }}
                >
                  Reset to Active Theme
                </button>
                <button
                  type="button"
                  className="pill-btn gold-outline"
                  disabled={!vscodeThemeJson.trim()}
                  onClick={handleApplyVscodeTheme}
                >
                  Apply VS Code Theme JSON
                </button>
              </div>
            </div>

            {/* Live WCAG 2.1 Theme Contrast Diagnostics */}
            {(() => {
              const failedCount = contrastRows.filter((r) => r.ratio < r.minTarget).length;
              return (
                <div
                  style={{
                    padding: 12,
                    borderRadius: 6,
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 8,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ minWidth: 0 }}>
                      <div className="eyebrow" style={{ color: "var(--accent-gold)" }}>
                        Live WCAG 2.1 Contrast Diagnostics ({THEMES[settings.themeId]?.name ?? settings.themeId})
                      </div>
                      <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", marginTop: 2 }}>
                        Measures real computed CSS tokens on the active document — updates automatically when switching themes or importing VS Code theme JSON.
                      </div>
                    </div>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                      {contrastRows.length > 0 && (
                        <span className={`sev-badge ${failedCount === 0 ? "sev-ok" : "sev-critical"}`}>
                          {failedCount === 0 ? "ALL TARGETS PASS" : `${failedCount} BELOW TARGET`}
                        </span>
                      )}
                      <button
                        type="button"
                        className="pill-btn"
                        onClick={() => {
                          setContrastCheckNonce((n) => n + 1);
                          announce("Re-checked live theme WCAG contrast ratios");
                        }}
                      >
                        <RefreshCw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Re-check</span>
                      </button>
                    </div>
                  </div>

                  {contrastRows.length > 0 && (
                    <div
                      className="ide-table-wrap"
                      tabIndex={0}
                      role="region"
                      aria-label="Live WCAG 2.1 contrast diagnostics"
                    >
                      <table className="ide-table">
                        <thead>
                          <tr>
                            <th scope="col">Semantic Pair</th>
                            <th scope="col">Swatches</th>
                            <th scope="col" style={{ textAlign: "right" }}>Ratio</th>
                            <th scope="col">WCAG</th>
                          </tr>
                        </thead>
                        <tbody>
                          {contrastRows.map((row) => {
                            const meetsTarget = row.ratio >= row.minTarget;
                            const badgeCls =
                              row.grade === "AAA" || row.grade === "AA"
                                ? "sev-ok"
                                : row.grade === "AA Large" && meetsTarget
                                  ? "sev-medium"
                                  : "sev-critical";
                            return (
                              <tr key={row.id}>
                                <td>
                                  <div style={{ color: "var(--ink-primary)", fontWeight: 500 }}>{row.label}</div>
                                  <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                    {row.fgToken} / {row.bgToken}
                                    {row.backdropToken ? ` over ${row.backdropToken}` : ""}
                                  </div>
                                </td>
                                <td>
                                  <span style={{ display: "inline-flex", alignItems: "center", gap: 5, whiteSpace: "nowrap" }}>
                                    <span
                                      aria-hidden="true"
                                      title={`Foreground ${row.fgHex}`}
                                      style={{
                                        width: "calc(14px * var(--ui-zoom, 1))",
                                        height: "calc(14px * var(--ui-zoom, 1))",
                                        borderRadius: 3,
                                        background: row.fgHex,
                                        border: "1px solid var(--border-strong)",
                                        display: "inline-block",
                                        flexShrink: 0,
                                      }}
                                    />
                                    <span
                                      aria-hidden="true"
                                      title={`Background ${row.bgHex}`}
                                      style={{
                                        width: "calc(14px * var(--ui-zoom, 1))",
                                        height: "calc(14px * var(--ui-zoom, 1))",
                                        borderRadius: 3,
                                        background: row.bgHex,
                                        border: "1px solid var(--border-strong)",
                                        display: "inline-block",
                                        flexShrink: 0,
                                      }}
                                    />
                                    <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                                      {row.fgHex} / {row.bgHex}
                                    </span>
                                  </span>
                                </td>
                                <td className="mono" style={{ textAlign: "right", fontWeight: 600, color: "var(--ink-primary)", whiteSpace: "nowrap" }}>
                                  {row.ratio.toFixed(1)}:1
                                </td>
                                <td style={{ whiteSpace: "nowrap" }}>
                                  <span className={`sev-badge ${badgeCls}`}>{row.grade}</span>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              );
            })()}
          </div>
        )}

        {/* 5. ACCESSIBILITY — merged under General */}
        {section === "appearance" && (
          <div id="settings-anchor-accessibility" style={{ display: "flex", flexDirection: "column", gap: 14, marginTop: 18, paddingTop: 16, borderTop: "1px solid var(--border-hairline)" }}>
            <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>Accessibility (WCAG AA+)</h2>
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 12,
              }}
            >
              <ToggleSwitch
                checked={settings.highContrastBorders}
                onChange={(highContrastBorders) => updateSettings({ highContrastBorders })}
                label="High-Contrast Pane Borders"
                description="Elevates 1px hairlines to strong architectural borders"
              />
              <ToggleSwitch
                checked={settings.reducedMotion}
                onChange={(reducedMotion) => updateSettings({ reducedMotion })}
                label="Reduced Motion"
                description="Disables popover transitions and smooth scrolling animations"
              />
              <ToggleSwitch
                checked={settings.alwaysFocusRings}
                onChange={(alwaysFocusRings) => updateSettings({ alwaysFocusRings })}
                label="Always-Visible Accent Focus Outlines"
                description="Displays clear keyboard focus rings on every interactive control"
              />
              <div style={{ maxWidth: "min(calc(260px * var(--ui-zoom, 1)), 100%)", display: "flex", flexDirection: "column", gap: 4 }}>
                <span className="eyebrow">Screen-Reader Live Announcements</span>
                <Dropdown
                  ariaLabel="Screen-reader announcement verbosity"
                  value={settings.srVerbosity}
                  onChange={(srVerbosity) => updateSettings({ srVerbosity })}
                  options={[
                    { value: "off", label: "Off" },
                    { value: "essential", label: "Essential (saves, blocks, turns)" },
                    { value: "verbose", label: "Verbose" },
                  ]}
                />
              </div>
            </div>
          </div>
        )}

        {/* 7. TERMINAL — merged under General */}
        {section === "appearance" && (
          <div id="settings-anchor-terminal" style={{ display: "flex", flexDirection: "column", gap: 14, marginTop: 18, paddingTop: 16, borderTop: "1px solid var(--border-hairline)" }}>
            <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>Terminal & Portable-PTY</h2>
            <label style={{ display: "flex", flexDirection: "column", gap: 6, maxWidth: "min(calc(250px * var(--ui-zoom, 1)), 100%)" }}>
              <span className="eyebrow">Terminal Font Size ({settings.terminalFontSize}px)</span>
              <input
                type="range"
                className="ui-slider"
                min={10}
                max={18}
                step={0.5}
                aria-valuetext={`${settings.terminalFontSize}px`}
                value={settings.terminalFontSize}
                onChange={(e) => updateSettings({ terminalFontSize: parseFloat(e.target.value) })}
              />
            </label>
            <ToggleSwitch
              checked={settings.terminalVisibleToAgentByDefault}
              onChange={(terminalVisibleToAgentByDefault) => updateSettings({ terminalVisibleToAgentByDefault })}
              label="Visible to Agent by Default"
              description="Allows Right-Side Agent to read new PTY buffers when needed"
            />
          </div>
        )}

        {/* 1. PROVIDERS & KEYCHAIN */}
        {section === "providers" && (
          <div
            id="settings-anchor-providers"
            aria-busy={Boolean(savingProvider || syncingCatalog)}
            style={{ display: "flex", flexDirection: "column", gap: 11 }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
              <div style={{ minWidth: 0, flex: "1 1 min(calc(220px * var(--ui-zoom, 1)), 100%)" }}>
                <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                  Providers &amp; Models
                </h2>
              </div>
              <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                <button
                  ref={syncLyberTopBtnRef}
                  type="button"
                  className="pill-btn"
                  onClick={() => {
                    const targetPid: ProviderId = activeThreadConfig?.provider ?? (settings.defaultProvider ?? "lyber");
                    void handleSyncCatalog(targetPid, { restoreTarget: () => syncLyberTopBtnRef.current });
                  }}
                  disabled={
                    syncingCatalog !== null ||
                    Boolean(syncingProviders[activeThreadConfig?.provider ?? (settings.defaultProvider ?? "lyber")])
                  }
                >
                  <RefreshCw
                    size={10}
                    aria-hidden="true"
                    className={syncingCatalog !== null ? "spin" : undefined}
                    style={{ flexShrink: 0 }}
                  />
                  <span>
                    {syncingCatalog !== null
                      ? "Refreshing…"
                      : `Refresh ${(PROVIDER_PRESETS.find((pr) => pr.id === (activeThreadConfig?.provider ?? settings.defaultProvider ?? "lyber"))?.name ?? "Models")}`}
                  </span>
                </button>
              </div>
            </div>

            {/* Lyber.ai Account Connection Card */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-strong)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
                  <KeyRound size={14} aria-hidden="true" color="var(--ink-secondary)" style={{ flexShrink: 0 }} />
                  <strong style={{ fontSize: "var(--fs-base)", fontWeight: 600, color: "var(--ink-primary)" }}>
                    Lyber.ai
                  </strong>
                  {lyberAccountStatus?.connected ? (
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: "var(--fs-xs)", color: "var(--sev-ok)" }}>
                      <CheckCircle2 size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Connected</span>
                      {lyberAccountStatus.maskedHint && (
                        <span className="mono" style={{ color: "var(--ink-muted)" }}>{lyberAccountStatus.maskedHint}</span>
                      )}
                    </span>
                  ) : lyberAccountStatus?.detectedLocalHint ? (
                    <span style={{ fontSize: "var(--fs-xs)", color: "var(--sev-medium)" }}>
                      Local key detected ({lyberAccountStatus.detectedLocalHint})
                    </span>
                  ) : null}
                  {lyberAccountStatus?.plan && (
                    <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      {lyberAccountStatus.plan}
                    </span>
                  )}
                </div>

                {lyberAccountStatus?.connected && (
                  <div className="mono" style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: "var(--fs-xs)" }}>
                    {lyberAccountStatus.email && (
                      <span style={{ color: "var(--ink-secondary)" }}>{lyberAccountStatus.email}</span>
                    )}
                    {lyberAccountStatus.availableMicroUsdc != null && (
                      <span
                        style={{
                          fontWeight: 700,
                          fontVariantNumeric: "tabular-nums",
                          color:
                            lyberAccountStatus.availableMicroUsdc > 0
                              ? "var(--sev-ok)"
                              : "var(--sev-medium)",
                        }}
                      >
                        ${(lyberAccountStatus.availableMicroUsdc / 1_000_000).toFixed(2)} USDC
                      </span>
                    )}
                    {lyberAccountStatus.rpm != null && (
                      <span style={{ color: "var(--ink-muted)", fontVariantNumeric: "tabular-nums" }}>
                        {lyberAccountStatus.rpm} RPM
                        {lyberAccountStatus.maxConcurrent ? ` · ${lyberAccountStatus.maxConcurrent}x` : ""}
                      </span>
                    )}
                  </div>
                )}
              </div>

              <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", lineHeight: 1.45 }}>
                {lyberAccountStatus?.connected
                  ? "Authenticated directly over pure HTTPS/SSE against api.lyber.ai with automatic model/reasoning/tool-parser discovery and Keychain protection."
                  : lyberAccountStatus?.detectedLocalSource
                    ? `Existing Lyber.ai credential detected in ${lyberAccountStatus.detectedLocalSource}. Connect it in 1 click or sign in with your Lyber.ai account to auto-provision a dedicated Keychain key.`
                    : "Sign in with Google, Touch ID Passkey, Email, or Web3 Wallet to automatically provision and bind an encrypted Keychain API key — no copy-pasting required."}
              </div>

              {signingInLyber && (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)" }}>
                  Waiting for browser approval. If Google or Email login landed on &ldquo;link expired&rdquo;, click{" "}
                  <strong style={{ color: "var(--ink-primary)" }}>Re-open Approval</strong> now that you&apos;re signed in.
                </div>
              )}

              {lyberAccountStatus?.error && (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-medium)" }}>
                  {lyberAccountStatus.error}
                </div>
              )}

              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <button
                  ref={lyberSignInBtnRef}
                  type="button"
                  className="pill-btn gold"
                  disabled={signingInLyber}
                  onClick={async () => {
                    try {
                      const ok = await signInWithLyberAccount();
                      if (ok && mountedRef.current) {
                        await refreshProviderKeyStatuses().catch(() => {});
                      }
                    } finally {
                      if (mountedRef.current) {
                        restoreFocusSafe(() => lyberSignInBtnRef.current, () => searchInputRef.current, {
                          onlyIfDropped: true,
                        });
                      }
                    }
                  }}
                >
                  <KeyRound size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span className="pill-btn-label">
                    {signingInLyber
                      ? "Waiting for Browser Approval…"
                      : lyberAccountStatus?.connected
                        ? "Reconnect / Switch Lyber Account"
                        : "Sign in with Lyber.ai"}
                  </span>
                </button>

                {signingInLyber && (
                  <>
                    <button
                      type="button"
                      className="pill-btn"
                      disabled={reopeningLyber}
                      onClick={() => {
                        void reopenLyberSignInAccount().finally(() => {
                          if (mountedRef.current) {
                            restoreFocusSafe(() => lyberSignInBtnRef.current, () => searchInputRef.current, {
                              onlyIfDropped: true,
                            });
                          }
                        });
                      }}
                      title="Already signed into Lyber.ai via Google/Email and saw 'link expired'? Re-open the active approval page."
                    >
                      <span className="pill-btn-label">Re-open Approval</span>
                    </button>
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={() => {
                        void cancelLyberSignInAccount().finally(() => {
                          if (mountedRef.current) {
                            restoreFocusSafe(() => lyberSignInBtnRef.current, () => searchInputRef.current, {
                              onlyIfDropped: true,
                            });
                          }
                        });
                      }}
                    >
                      <span className="pill-btn-label">Cancel Sign-In</span>
                    </button>
                  </>
                )}

                {(!lyberAccountStatus?.connected || lyberAccountStatus?.detectedLocalSource) && (
                  <button
                    ref={importLyberEnvBtnRef}
                    type="button"
                    className={`pill-btn ${!lyberAccountStatus?.connected && lyberAccountStatus?.detectedLocalSource ? "sev-ok" : ""}`}
                    disabled={savingProvider === "lyber"}
                    onClick={handleImportLyberEnv}
                    title="Auto-detect & import key from $LYBER_API_KEY, ~/.codex/lyber-api-key, ~/.hermes/.env, ~/.config/opencode/opencode.json, ~/.claude/settings.json, ~/.config/lyber/mcp.json, or ~/.config/lyber/api.env"
                  >
                    <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span className="pill-btn-label">
                      {savingProvider === "lyber"
                        ? "Connecting…"
                        : lyberAccountStatus?.detectedLocalSource
                          ? `Connect Local Key (${lyberAccountStatus.detectedLocalSource})`
                          : "Auto-Detect Local Key"}
                    </span>
                  </button>
                )}

                {lyberAccountStatus?.connected &&
                  typeof lyberAccountStatus.availableMicroUsdc === "number" &&
                  lyberAccountStatus.availableMicroUsdc <= 0 && (
                  <button
                    type="button"
                    className="pill-btn gold-outline"
                    onClick={() => {
                      awaitingTopUpRefreshRef.current = true;
                      openVerifiedLink("https://www.lyber.ai/dashboard/billing/");
                    }}
                  >
                    <Globe size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span className="pill-btn-label">Add Credit / Plan ($15/mo → $20) ↗</span>
                  </button>
                )}

                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => openVerifiedLink("https://www.lyber.ai/dashboard/")}
                >
                  <Globe size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span className="pill-btn-label">Lyber Dashboard ↗</span>
                </button>

                {lyberAccountStatus?.hasStoredKey && (
                  <button
                    type="button"
                    className="pill-btn danger"
                    onClick={() => void disconnectLyberAccount()}
                    title="Sign out of Lyber.ai and remove the stored API key from Vault & Keychain"
                  >
                    <span className="pill-btn-label">Sign Out</span>
                  </button>
                )}

                {lyberAccountStatus?.hasStoredKey && (
                  <button
                    ref={refreshLyberBalanceBtnRef}
                    type="button"
                    className="pill-btn"
                    disabled={refreshingLyberBalance}
                    onClick={async () => {
                      if (refreshingLyberBalance) return;
                      setRefreshingLyberBalance(true);
                      try {
                        const acct = await refreshLyberAccountStatus();
                        if (mountedRef.current) {
                          if (acct?.connected) {
                            const bal =
                              acct.availableMicroUsdc != null
                                ? `$${(acct.availableMicroUsdc / 1_000_000).toFixed(2)}`
                                : "connected";
                            pushToast("success", `Lyber.ai balance refreshed (${bal})`);
                          } else if (acct?.error) {
                            pushToast("warning", `Lyber.ai check: ${acct.error}`);
                          }
                        }
                      } finally {
                        if (mountedRef.current) {
                          setRefreshingLyberBalance(false);
                          restoreFocusSafe(
                            () => refreshLyberBalanceBtnRef.current,
                            () => lyberSignInBtnRef.current,
                            { onlyIfDropped: true }
                          );
                        }
                      }
                    }}
                    title="Refresh Lyber.ai credit balance & serving tier"
                  >
                    <RefreshCw
                      size={10}
                      aria-hidden="true"
                      className={refreshingLyberBalance ? "spin" : undefined}
                      style={{ flexShrink: 0 }}
                    />
                    <span className="pill-btn-label">
                      {refreshingLyberBalance ? "Refreshing…" : "Refresh Balance"}
                    </span>
                  </button>
                )}
              </div>
            </div>

            {catalogMsg && (
              <div
                role="status"
                className="mono"
                style={{
                  padding: "6px 9px",
                  borderRadius: 4,
                  fontSize: "var(--fs-xs)",
                  background: "var(--accent-gold-wash)",
                  border: "1px solid var(--accent-gold-edge)",
                  color: "var(--accent-gold)",
                  overflowWrap: "anywhere",
                }}
              >
                {catalogMsg}
              </div>
            )}

            {/* Live Discovered Model & Parser Capability Tables (collapsed when Lyber isn't signed in yet) */}
            {discoveredCatalogEntries.map(({ preset, models }) => {
              const isUnauthLyber = preset.id === "lyber" && !keyStatuses.lyber?.hasKey && !lyberAccountStatus?.connected;
              if (isUnauthLyber && !showPublicLyberCatalog) {
                return (
                  <div
                    key={`cat-${preset.id}`}
                    style={{
                      padding: "8px 10px",
                      borderRadius: 5,
                      background: "var(--bg-surface)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      flexWrap: "wrap",
                      fontSize: "var(--fs-xs)",
                    }}
                  >
                    <span style={{ color: "var(--ink-secondary)" }}>
                      Lyber public catalog available ({models.length} ready models) — sign in above or preview models
                    </span>
                    <button
                      type="button"
                      className="code-action-btn"
                      onClick={() => setShowPublicLyberCatalog(true)}
                    >
                      Show Catalog ({models.length})
                    </button>
                  </div>
                );
              }
              return (
              <div
                key={`cat-${preset.id}`}
                style={{
                  padding: 10,
                  borderRadius: 5,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-strong)",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, marginBottom: 6 }}>
                  <div className="eyebrow" style={{ color: "var(--accent-gold)" }}>
                    Live {preset.name} Discovered Catalog ({models.length} Models)
                  </div>
                  {isUnauthLyber && (
                    <button
                      type="button"
                      className="code-action-btn"
                      onClick={() => setShowPublicLyberCatalog(false)}
                    >
                      Hide
                    </button>
                  )}
                </div>
                <div
                  className="ide-table-wrap"
                  tabIndex={0}
                  role="region"
                  aria-label={`Live ${preset.name} discovered model catalog`}
                >
                  <table className="ide-table" style={{ fontSize: "var(--fs-xs)" }}>
                    <thead>
                      <tr>
                        <th scope="col">Model</th>
                        <th scope="col">Status</th>
                        <th scope="col">Context / Output</th>
                        <th scope="col">Parsers</th>
                        <th scope="col">Reasoning</th>
                        <th scope="col">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {models.map((m) => (
                        <tr key={m.id}>
                          <td className="ide-table-cell-clip mono" title={m.id} style={{ color: "var(--ink-primary)", maxWidth: "calc(220px * var(--ui-zoom, 1))" }}>
                            <span>{m.id}</span>
                            {m.imageInput === true && (
                              <span className="ui-mini-badge" style={{ marginLeft: 5 }}>
                                Vision
                              </span>
                            )}
                            {typeof m.inputMicroUsdcPerMillion === "number" &&
                              typeof m.outputMicroUsdcPerMillion === "number" && (
                                <span
                                  style={{
                                    marginLeft: 6,
                                    fontSize: "var(--fs-2xs)",
                                    color: "var(--ink-muted)",
                                    fontVariantNumeric: "tabular-nums",
                                  }}
                                  title="Input / Output price per 1M tokens"
                                >
                                  ${(m.inputMicroUsdcPerMillion / 1_000_000).toFixed(2)}/$
                                  {(m.outputMicroUsdcPerMillion / 1_000_000).toFixed(2)}
                                </span>
                              )}
                          </td>
                          <td style={{ whiteSpace: "nowrap" }}>
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: m.ready ? "var(--ink-secondary)" : "var(--sev-medium)" }}>
                              <span className={`status-dot ${m.ready ? "ok" : "warn"}`} aria-hidden="true" />
                              {m.ready ? "Ready" : "Paused"}
                            </span>
                          </td>
                          <td className="mono" style={{ color: "var(--ink-secondary)", whiteSpace: "nowrap" }}>
                            {Math.round(m.contextLength / 1024)}k / {Math.round(m.maxOutputTokens / 1024)}k
                          </td>
                          <td className="mono" style={{ color: "var(--ink-secondary)", whiteSpace: "normal", overflowWrap: "anywhere", maxWidth: "calc(240px * var(--ui-zoom, 1))" }}>
                            {[m.recommendedWireFormat ?? preset.wireFormat, m.reasoningParser ?? "auto", m.toolParser ?? "auto"].join(", ")}
                          </td>
                          <td className="mono" style={{ color: "var(--accent-gold)" }}>{(m.reasoningEffortOptions ?? []).join(", ") || "default"}</td>
                          <td style={{ whiteSpace: "nowrap" }}>
                            <button
                              type="button"
                              className="pill-btn"
                              aria-label={`Use ${m.id} from ${preset.name}`}
                              onClick={() => {
                                updateActiveAgentConfig(
                                  {
                                    provider: preset.id,
                                    modelId: m.id,
                                    customModelOverride: "",
                                  },
                                  { syncDefault: false }
                                );
                                setLabProvider(preset.id);
                                setLabModel(m.id);
                                if (m.recommendedWireFormat) setLabWireFormat(m.recommendedWireFormat);
                                if (m.defaultReasoningEffort) setLabEffort(m.defaultReasoningEffort);
                                pushToast("success", `Active agent switched to ${preset.name} / ${m.id}`);
                                announce(`Active agent model switched to ${m.id} on ${preset.name}`);
                              }}
                            >
                              Use
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
              );
            })}

            {PROVIDER_PRESETS.map((p) => {
              const st = keyStatuses[p.id];
              const isKeylessProvider = p.id === "ollama" || p.id === "lmstudio" || p.id === "custom";
              const isActiveProvider = activeThreadConfig?.provider === p.id;
              const isConfigured =
                Boolean(st?.hasKey) ||
                p.id === "lyber" ||
                isActiveProvider ||
                Boolean(keyDrafts[p.id]?.trim()) ||
                (isKeylessProvider && (remoteModelsByProvider[p.id]?.length ?? 0) > 0) ||
                (providerBaseUrls[p.id] && providerBaseUrls[p.id] !== p.baseUrl);
              const isDefaultProvider = (settings.defaultProvider ?? "lyber") === p.id;
              const isExpanded = isConfigured || Boolean(expandedProviders[p.id]);
              return (
                <div
                  key={p.id}
                  style={{
                    padding: isExpanded ? 10 : "7px 10px",
                    borderRadius: 5,
                    background: "var(--bg-surface)",
                    border: isActiveProvider
                      ? "1px solid var(--accent-gold)"
                      : isDefaultProvider
                        ? "1px solid var(--accent-gold-edge)"
                        : "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                    <div style={{ minWidth: 0, display: "flex", alignItems: "baseline", flexWrap: "wrap", columnGap: 8, rowGap: 2 }}>
                      <strong style={{ color: "var(--ink-primary)", fontSize: "var(--fs-base)" }}>{p.name}</strong>
                      <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        {p.supportedWireFormats ? p.supportedWireFormats.join(", ") : p.wireFormat}
                      </span>
                    </div>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                      {st?.hasKey && (
                        <span className="meta-chip">
                          <span className="status-dot ok" aria-hidden="true" />
                          Keychain {st.maskedHint}
                        </span>
                      )}
                      {isDefaultProvider ? (
                        <span className="meta-chip">Default</span>
                      ) : (
                        <button
                          type="button"
                          className="code-action-btn"
                          title={`Make ${p.name} the default provider for new threads`}
                          onClick={() => {
                            updateSettings({ defaultProvider: p.id });
                            pushToast("success", `${p.name} set as default provider for new threads`);
                          }}
                        >
                          Set Default
                        </button>
                      )}
                      {isActiveProvider ? (
                        <span className="meta-chip" style={{ borderColor: "var(--accent-gold)", color: "var(--accent-gold)" }}>
                          Active
                        </span>
                      ) : (
                        <button
                          type="button"
                          className="code-action-btn"
                          title={`Switch active agent thread to ${p.name}`}
                          onClick={() => activateProviderOnThread(p.id)}
                        >
                          Set Active
                        </button>
                      )}
                      {!isConfigured && (
                        <button
                          type="button"
                          className="code-action-btn"
                          aria-expanded={isExpanded}
                          aria-controls={isExpanded ? `settings-provider-body-${p.id}` : undefined}
                          onClick={() =>
                            setExpandedProviders((prev) => ({ ...prev, [p.id]: !prev[p.id] }))
                          }
                        >
                          {isExpanded ? "Hide" : "Configure"}
                        </button>
                      )}
                    </div>
                  </div>
                  {isExpanded && (
                  <div id={`settings-provider-body-${p.id}`} style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)" }}>{p.tagline}</div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                    <input
                      type="text"
                      className="field-input"
                      style={{ flex: "1 1 200px", minWidth: 0 }}
                      value={
                        p.id in baseUrlDrafts
                          ? baseUrlDrafts[p.id]
                          : (providerBaseUrls[p.id] ?? p.baseUrl)
                      }
                      onChange={(e) =>
                        setBaseUrlDrafts((prev) => ({ ...prev, [p.id]: e.target.value }))
                      }
                      onBlur={() => {
                        if (p.id in baseUrlDrafts) {
                          const committed = baseUrlDrafts[p.id];
                          setBaseUrlDrafts((prev) => {
                            const copy = { ...prev };
                            delete copy[p.id];
                            return copy;
                          });
                          setProviderBaseUrl(p.id, committed);
                        }
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !isImeComposing(e)) {
                          e.preventDefault();
                          if (p.id in baseUrlDrafts) {
                            const committed = baseUrlDrafts[p.id];
                            setBaseUrlDrafts((prev) => {
                              const copy = { ...prev };
                              delete copy[p.id];
                              return copy;
                            });
                            setProviderBaseUrl(p.id, committed);
                          }
                          void handleSyncCatalog(p.id);
                        }
                      }}
                      placeholder={p.baseUrl || "https://your-endpoint.example/v1"}
                      aria-label={`${p.name} Base URL`}
                    />
                    <input
                      ref={(el) => {
                        providerKeyInputRefs.current[p.id] = el;
                      }}
                      type="password"
                      className="field-input"
                      style={{ flex: "1 1 200px", minWidth: 0 }}
                      value={keyDrafts[p.id] ?? ""}
                      onChange={(e) => setKeyDrafts((prev) => ({ ...prev, [p.id]: e.target.value }))}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !isImeComposing(e) && (keyDrafts[p.id] ?? "").trim()) {
                          e.preventDefault();
                          void handleSaveKey(p.id);
                        }
                      }}
                      placeholder={
                        st?.hasKey
                          ? "Enter new key to replace…"
                          : isKeylessProvider
                            ? "Optional local/custom API key…"
                            : "Paste API key…"
                      }
                      aria-label={`${p.name} API Key`}
                    />
                    <div style={{ display: "inline-flex", gap: 4, flexWrap: "wrap", flexShrink: 0 }}>
                      {((isKeylessProvider ||
                        (p.id in baseUrlDrafts && baseUrlDrafts[p.id] !== (providerBaseUrls[p.id] ?? p.baseUrl)) ||
                        Boolean(providerBaseUrls[p.id] && providerBaseUrls[p.id] !== p.baseUrl)) &&
                        !(keyDrafts[p.id] ?? "").trim()) ? (
                        <button
                          type="button"
                          className="pill-btn gold-outline"
                          disabled={syncingCatalog === p.id || !!syncingProviders[p.id]}
                          title={`Save ${p.name} Base URL and discover live models`}
                          onMouseDown={(e) => e.preventDefault()}
                          onClick={() => void handleSaveUrlAndTest(p.id)}
                        >
                          <RefreshCw
                            size={10}
                            aria-hidden="true"
                            className={syncingCatalog === p.id || syncingProviders[p.id] ? "spin" : undefined}
                            style={{ flexShrink: 0 }}
                          />
                          <span>
                            {syncingCatalog === p.id || syncingProviders[p.id]
                              ? "Testing…"
                              : "Save URL & Test"}
                          </span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="pill-btn gold-outline"
                          disabled={savingProvider === p.id || !(keyDrafts[p.id] ?? "").trim()}
                          onClick={() => handleSaveKey(p.id)}
                        >
                          <KeyRound size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>{savingProvider === p.id ? "Saving…" : "Save"}</span>
                        </button>
                      )}
                        <button
                          type="button"
                          className={`pill-btn ${openHeaderEditorProvider === p.id ? "gold-outline" : ""}`}
                          aria-expanded={openHeaderEditorProvider === p.id}
                          title={`Configure extra HTTP headers sent to ${p.name} (e.g. api-key, HTTP-Referer, X-Title, gateway auth)`}
                          onClick={() => {
                            setConfirmClearHeadersProvider(null);
                            setOpenHeaderEditorProvider((cur) => (cur === p.id ? null : p.id));
                          }}
                        >
                          <span>
                            Headers
                            {(customHeaderSummaries[p.id]?.length ?? 0) > 0
                              ? ` (${customHeaderSummaries[p.id].length})`
                              : ""}
                          </span>
                        </button>
                      <button
                        ref={(el) => {
                          providerSyncBtnRefs.current[p.id] = el;
                        }}
                        type="button"
                        className="icon-btn"
                        disabled={syncingCatalog === p.id || !!syncingProviders[p.id]}
                        aria-label={`Sync models from ${p.name}`}
                        title={`Discover live models & parsers from ${p.name}`}
                        onClick={() =>
                          handleSyncCatalog(p.id, {
                            restoreTarget: () => providerSyncBtnRefs.current[p.id],
                          })
                        }
                      >
                        <RefreshCw size={11} aria-hidden="true" className={syncingCatalog === p.id || syncingProviders[p.id] ? "spin" : undefined} />
                      </button>
                      {st?.hasKey && (
                        <button
                          ref={(el) => {
                            deleteKeyBtnRefs.current[p.id] = el;
                          }}
                          type="button"
                          className="icon-btn"
                          disabled={savingProvider === p.id}
                          aria-expanded={pendingDeleteKeyProvider?.id === p.id}
                          aria-controls={pendingDeleteKeyProvider?.id === p.id ? `settings-del-key-${p.id}` : undefined}
                          aria-label={`Delete ${p.name} API key`}
                          title={`Delete ${p.name} key from Vault & Keychain`}
                          onClick={() =>
                            setPendingDeleteKeyProvider((cur) =>
                              cur?.id === p.id ? null : { id: p.id, name: p.name }
                            )
                          }
                        >
                          <Trash2 size={11} aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </div>
                  {p.id === "custom" && (
                    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(180px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 6 }}>
                      <label style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
                        <span className="eyebrow">Custom Endpoint Model ID</span>
                        <input
                          type="text"
                          className="field-input mono"
                          placeholder="e.g. deepseek-chat or my-vllm-model"
                          value={
                            activeThreadConfig?.provider === "custom"
                              ? activeThreadConfig.customModelOverride || activeThreadConfig.modelId
                              : (settings.defaultModelByProvider?.custom ?? "")
                          }
                          onChange={(e) => {
                            const val = e.target.value;
                            updateSettings({
                              defaultModelByProvider: {
                                ...(settings.defaultModelByProvider ?? {}),
                                custom: val.trim(),
                              },
                            });
                            if (activeThreadConfig?.provider === "custom") {
                              updateActiveAgentConfig({ customModelOverride: val, modelId: val.trim() });
                            }
                          }}
                        />
                      </label>
                      <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
                        <span className="eyebrow">Wire Format</span>
                        <Dropdown
                          ariaLabel="Custom endpoint wire format"
                          value={
                            activeThreadConfig?.provider === "custom"
                              ? activeThreadConfig.wireFormat
                              : (settings.customWireFormat ?? "openai-chat")
                          }
                          onChange={(v) => {
                            const wf = v as WireFormat;
                            updateSettings({ customWireFormat: wf });
                            if (activeThreadConfig?.provider === "custom") {
                              updateActiveAgentConfig({ wireFormat: wf }, { syncDefault: false });
                            }
                            pushToast("info", `Saved Custom endpoint wire format (${wf})`);
                          }}
                          options={[
                            { value: "openai-chat", label: "OpenAI Chat Completions" },
                            { value: "openai-responses", label: "OpenAI Responses API" },
                            { value: "anthropic-messages", label: "Anthropic Messages API" },
                            { value: "gemini", label: "Gemini GenerateContent" },
                          ]}
                        />
                      </div>
                    </div>
                  )}
                  {openHeaderEditorProvider === p.id && (
                    <div
                      style={{
                        padding: "8px 10px",
                        borderRadius: 5,
                        background: "var(--bg-elevated)",
                        border: "1px solid var(--border-hairline)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 6,
                        fontSize: "var(--fs-xs)",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                        <span className="eyebrow">Custom HTTP Headers ({p.name})</span>
                        <span style={{ color: "var(--ink-muted)" }}>
                          Stored locally (0600) · one <code>Header-Name: value</code> per line
                        </span>
                      </div>
                      {(customHeaderSummaries[p.id]?.length ?? 0) > 0 && (
                        <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                          {customHeaderSummaries[p.id].map((h) => (
                            <span key={h.name} className="ui-mini-badge" title={`${h.name}: ${h.maskedHint}`}>
                              {h.name}: {h.maskedHint}
                            </span>
                          ))}
                        </div>
                      )}
                      <textarea
                        rows={3}
                        className="field-input"
                        style={{ fontFamily: "var(--font-mono)", fontSize: "var(--fs-xs)", resize: "vertical" }}
                        placeholder={"HTTP-Referer: https://abliterated.tools\nX-Title: abliterated.tools\napi-key: <azure-or-gateway-token>"}
                        aria-label={`${p.name} custom HTTP headers`}
                        value={headerDraftsByProvider[p.id] ?? ""}
                        onChange={(e) =>
                          setHeaderDraftsByProvider((prev) => ({ ...prev, [p.id]: e.target.value }))
                        }
                      />
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span style={{ color: "var(--ink-muted)" }}>
                          Replaces all saved headers for {p.name} — include every header you want to keep.
                        </span>
                        <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap" }}>
                          {(customHeaderSummaries[p.id]?.length ?? 0) > 0 &&
                            (confirmClearHeadersProvider === p.id ? (
                              <span
                                role="alertdialog"
                                aria-label={`Confirm clear all custom headers for ${p.name}`}
                                onKeyDown={(e) => {
                                  if (e.key === "Escape") {
                                    e.preventDefault();
                                    e.stopPropagation();
                                    setConfirmClearHeadersProvider(null);
                                  }
                                }}
                                style={{ display: "inline-flex", gap: 6, flexWrap: "wrap" }}
                              >
                                <button
                                  type="button"
                                  className="pill-btn"
                                  autoFocus
                                  onClick={() => setConfirmClearHeadersProvider(null)}
                                >
                                  Keep
                                </button>
                                <button
                                  type="button"
                                  className="pill-btn danger"
                                  disabled={savingHeadersProvider === p.id}
                                  onClick={() => void handleSaveCustomHeaders(p.id, p.name, true)}
                                >
                                  Confirm Clear All
                                </button>
                              </span>
                            ) : (
                              <button
                                type="button"
                                className="pill-btn danger"
                                disabled={savingHeadersProvider === p.id}
                                onClick={() => setConfirmClearHeadersProvider(p.id)}
                              >
                                Clear All Headers
                              </button>
                            ))}
                          <button
                            type="button"
                            className="pill-btn"
                            onClick={() => {
                              setConfirmClearHeadersProvider(null);
                              setOpenHeaderEditorProvider(null);
                            }}
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            className="pill-btn gold-outline"
                            disabled={
                              savingHeadersProvider === p.id ||
                              !(headerDraftsByProvider[p.id] ?? "").trim()
                            }
                            onClick={() => void handleSaveCustomHeaders(p.id, p.name, false)}
                          >
                            {savingHeadersProvider === p.id ? "Saving…" : "Save Headers"}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                  {pendingDeleteKeyProvider?.id === p.id && st?.hasKey && (
                    <div
                      id={`settings-del-key-${p.id}`}
                      role="alert"
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          e.nativeEvent.stopPropagation();
                          setPendingDeleteKeyProvider(null);
                          restoreFocusSafe(() => deleteKeyBtnRefs.current[p.id], () => providerKeyInputRefs.current[p.id]);
                        }
                      }}
                      style={{
                        padding: "7px 9px",
                        borderRadius: 5,
                        background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                        border: "1px solid color-mix(in srgb, var(--sev-critical) 40%, transparent)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        flexWrap: "wrap",
                        fontSize: "var(--fs-xs)",
                      }}
                    >
                      <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                        Delete saved <strong>{p.name}</strong> API key from local vault &amp; OS Keychain?
                      </span>
                      <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
                        <button
                          type="button"
                          autoFocus
                          className="pill-btn"
                          onClick={() => {
                            setPendingDeleteKeyProvider(null);
                            restoreFocusSafe(() => deleteKeyBtnRefs.current[p.id], () => providerKeyInputRefs.current[p.id]);
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="pill-btn danger"
                          disabled={savingProvider === p.id}
                          onClick={async () => {
                            if (savingProvider === p.id) return;
                            setSavingProvider(p.id);
                            let deleted = false;
                            try {
                              const cleared = await ipc.setProviderApiKey(p.id, "");
                              if (!mountedRef.current) return;
                              deleted = true;
                              setProviderKeyStatus(cleared);
                              if (isKeylessProvider) {
                                void handleSyncCatalog(p.id);
                              } else {
                                setRemoteModels(p.id, []);
                              }
                              if (p.id === "lyber") {
                                try {
                                  localStorage.setItem(LYBER_AUTO_IMPORT_DISMISSED_KEY, "1");
                                } catch {
                                  // ignore
                                }
                              }
                              setPendingDeleteKeyProvider(null);
                              pushToast("info", `Deleted ${p.name} API key from Vault & Keychain`);
                              announce(`Deleted ${p.name} API key`);
                            } catch (err) {
                              if (mountedRef.current) {
                                pushToast("error", `Failed deleting ${p.name} key: ${String(err)}`);
                              }
                            } finally {
                              if (mountedRef.current) {
                                setSavingProvider((cur) => (cur === p.id ? null : cur));
                                if (deleted) {
                                  restoreFocusSafe(() => providerKeyInputRefs.current[p.id], () => searchInputRef.current);
                                } else {
                                  restoreFocusSafe(
                                    () => deleteKeyBtnRefs.current[p.id],
                                    () => providerKeyInputRefs.current[p.id],
                                    { onlyIfDropped: true }
                                  );
                                }
                              }
                            }
                          }}
                        >
                          {savingProvider === p.id ? "Deleting…" : "Delete Key"}
                        </button>
                      </div>
                    </div>
                  )}
                  </div>
                  )}
                </div>
              );
            })}

            {/* Independent TLS Setting for Custom / Local LLM Endpoints (decoupled from MITM Proxy TLS) */}
            <div
              style={{
                padding: 10,
                borderRadius: 5,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                flexWrap: "wrap",
              }}
            >
              <div style={{ minWidth: 0, flex: "1 1 240px" }}>
                <div style={{ fontSize: "var(--fs-sm)", fontWeight: 600, color: "var(--ink-primary)" }}>
                  Allow Self-Signed TLS for Custom / Local LLM Endpoints
                </div>
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                  Applies only to <code className="inline-code">custom</code>,{" "}
                  <code className="inline-code">ollama</code>, and{" "}
                  <code className="inline-code">lmstudio</code> inference endpoints (independent of MITM Proxy lab TLS).
                </div>
              </div>
              <button
                type="button"
                aria-pressed={Boolean(settings.customProviderAllowInsecureTls)}
                aria-label={`Allow self-signed TLS for custom LLM endpoints: ${settings.customProviderAllowInsecureTls ? "On" : "Off"}`}
                className={`pill-btn ${settings.customProviderAllowInsecureTls ? "gold-outline" : ""}`}
                onClick={() => {
                  const nextVal = !settings.customProviderAllowInsecureTls;
                  updateSettings({ customProviderAllowInsecureTls: nextVal });
                  announce(`Custom LLM self-signed TLS ${nextVal ? "enabled" : "disabled"}`);
                }}
              >
                <span>Custom LLM TLS: {settings.customProviderAllowInsecureTls ? "Insecure Allowed" : "Strict (Default)"}</span>
              </button>
            </div>
          </div>
        )}

        {/* 3. AGENT DEFAULTS & PROTOCOL WIRING */}
        {section === "agent-defaults" && (
          <div id="settings-anchor-agent-defaults" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
              Agent &amp; Budgets
            </h2>
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="eyebrow">
                  Tool Permission Mode (Active Thread &amp; Default for New Missions)
                </span>
                <div
                  role="group"
                  aria-label="Tool Permission Mode"
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(168px * var(--ui-zoom, 1)), 100%), 1fr))",
                    gap: 6,
                  }}
                >
                  {[
                    {
                      id: "full-auto-lab" as const,
                      title: "Full Auto (Always Allow)",
                      Icon: Zap,
                      desc: "Zero permission prompts + unlimited autonomous continuation.",
                    },
                    {
                      id: "auto-in-scope" as const,
                      title: "Semi-Auto",
                      Icon: Shield,
                      desc: "Auto-allow reads, workspace edits & in-scope HTTP; ask before shell, BG process, delete & MCP.",
                    },
                    {
                      id: "ask" as const,
                      title: "Always Ask",
                      Icon: Lock,
                      desc: "Prompt before every mutating file, shell, background, or network tool call.",
                    },
                  ].map((opt) => {
                    const active = activeThread.config.policy === opt.id;
                    const PolicyIcon = opt.Icon;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        aria-pressed={active}
                        className={`ide-card-btn ${active ? "active" : ""}`}
                        onClick={() => {
                          if (opt.id === "full-auto-lab") {
                            setDefaultMaxRoundsDraft("0");
                          }
                          void setExecutionPolicyEverywhere(opt.id, {
                            unlimitedTurns: opt.id === "full-auto-lab",
                          });
                          announce(`Tool permission mode set to ${opt.title}`);
                        }}
                        style={{
                          padding: "8px 10px",
                          borderRadius: 5,
                          textAlign: "left",
                          display: "flex",
                          flexDirection: "column",
                          gap: 3,
                        }}
                      >
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 5,
                            fontSize: "var(--fs-xs)",
                            fontWeight: 700,
                            color: active ? "var(--accent-gold)" : "var(--ink-primary)",
                          }}
                        >
                          <PolicyIcon size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span>{opt.title}</span>
                        </span>
                        <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", lineHeight: 1.35 }}>
                          {opt.desc}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(180px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 10 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Default Agent Persona</span>
                  <Dropdown
                    ariaLabel="Default agent persona for active and new threads"
                    value={activeThread.config.persona}
                    onChange={(v) => {
                      const persona = v as AgentPersonaId;
                      updateSettings({ defaultPersona: persona });
                      updateActiveAgentConfig({ persona });
                    }}
                    options={[
                      { value: "offensive-operator", label: "Offensive Security Operator" },
                      { value: "code-auditor", label: "Source Code Security Auditor" },
                      { value: "protocol-auditor", label: "Web3 / Smart-Contract Auditor" },
                      { value: "exploit-poc", label: "Exploit & PoC Verifier" },
                      { value: "appsec-patcher", label: "AppSec Remediator & Patcher" },
                      { value: "software-engineer", label: "Autonomous Software Engineer" },
                    ]}
                  />
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Default Orchestration Mode</span>
                  <Dropdown
                    ariaLabel="Default orchestration mode for active and new threads"
                    value={activeThread.config.orchestrationMode}
                    onChange={(v) => {
                      const orchestrationMode = v as OrchestrationMode;
                      updateSettings({ defaultOrchestrationMode: orchestrationMode });
                      updateActiveAgentConfig({ orchestrationMode });
                    }}
                    options={[
                      { value: "direct", label: "Direct Agent Loop — Swarm Off (Default)" },
                      { value: "planner-workers", label: "Swarm Mode — Planner + Parallel Workers" },
                    ]}
                  />
                </div>
              </div>

              <ToggleSwitch
                checked={activeThread.config.autoCompactEnabled}
                onChange={(autoCompactEnabled) => {
                  updateSettings({ defaultAutoCompactEnabled: autoCompactEnabled });
                  updateActiveAgentConfig({ autoCompactEnabled });
                }}
                label="Auto-compact older turns near max context"
                description="Automatically summarizes older messages before hitting discovered context_length and recovers on overflow"
              />
              <ToggleSwitch
                checked={activeThread.config.preserveReasoningInHistory}
                onChange={(preserveReasoningInHistory) => {
                  updateSettings({ defaultPreserveReasoningInHistory: preserveReasoningInHistory });
                  updateActiveAgentConfig({ preserveReasoningInHistory });
                }}
                label="Preserve assistant reasoning_content across tool round trips"
                description="Matches open-weight reasoning-model (DeepSeek, Qwen, Kimi) native intra-turn replay contract"
              />
              <ToggleSwitch
                checked={activeThread.config.includeStreamUsage}
                onChange={(includeStreamUsage) => {
                  updateSettings({ defaultIncludeStreamUsage: includeStreamUsage });
                  updateActiveAgentConfig({ includeStreamUsage });
                }}
                label="Request stream_options.include_usage"
                description="Reports exact prompt, cached, and completion tokens on every turn"
              />
              <ToggleSwitch
                checked={activeThread.config.zdrEnabled}
                onChange={(zdrEnabled) => {
                  updateSettings({ defaultZdrEnabled: zdrEnabled });
                  updateActiveAgentConfig({ zdrEnabled });
                }}
                label="Zero Data Retention (ZDR) routing"
                description="Requests ZDR-only upstream inference endpoints on Lyber.ai and compatible routers"
              />
              <ToggleSwitch
                checked={activeThread.config.sendStoreFalse}
                onChange={(sendStoreFalse) => {
                  updateSettings({ defaultSendStoreFalse: sendStoreFalse });
                  updateActiveAgentConfig({ sendStoreFalse });
                }}
                label="Send store: false compatibility hint"
                description="Stateless privacy hint accepted by Chat Completions & Responses"
              />
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(180px * var(--ui-zoom, 1)), 100%), 1fr))", alignItems: "end", gap: 10 }}>
                <label style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span
                    className="eyebrow"
                    style={{ color: activeThread.config.autoCompactEnabled ? undefined : "var(--ink-muted)" }}
                  >
                    Auto-Compact Threshold ({activeThread.config.autoCompactThresholdPct}%)
                  </span>
                  <input
                    type="range"
                    className="ui-slider"
                    min={60}
                    max={95}
                    step={5}
                    disabled={!activeThread.config.autoCompactEnabled}
                    aria-valuetext={`${activeThread.config.autoCompactThresholdPct}%`}
                    value={activeThread.config.autoCompactThresholdPct}
                    onChange={(e) => {
                      const pct = Number(e.target.value) || 85;
                      updateSettings({ defaultAutoCompactThresholdPct: pct });
                      updateActiveAgentConfig({ autoCompactThresholdPct: pct });
                    }}
                  />
                </label>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <div className="eyebrow" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                    <label htmlFor="settings-default-max-rounds">Max Tool-Loop Rounds (0 = ∞ Unlimited, 2–5000)</label>
                    <span style={{ display: "inline-flex", gap: 3, flexWrap: "wrap" }}>
                      {[
                        { label: "∞ Unlimited", val: 0 },
                        { label: "100", val: 100 },
                        { label: "500", val: 500 },
                      ].map((p) => (
                        <button
                          key={p.val}
                          type="button"
                          aria-pressed={activeThread.config.maxToolRounds === p.val}
                          aria-label={`Set max tool rounds to ${p.val === 0 ? "unlimited" : p.val}`}
                          className={`code-action-btn ${activeThread.config.maxToolRounds === p.val ? "gold" : ""}`}
                          onClick={() => {
                            setDefaultMaxRoundsDraft(String(p.val));
                            updateActiveAgentConfig({ maxToolRounds: p.val });
                            updateSettings({ defaultMaxToolRounds: p.val });
                          }}
                        >
                          {p.label}
                        </button>
                      ))}
                    </span>
                  </div>
                  <input
                    id="settings-default-max-rounds"
                    type="number"
                    className="field-input"
                    min={0}
                    max={5000}
                    placeholder="0 = Unlimited (∞)"
                    value={defaultMaxRoundsDraft}
                    onChange={(e) => {
                      const v = e.target.value;
                      setDefaultMaxRoundsDraft(v);
                      const n = Number(v);
                      if (v.trim() !== "" && Number.isFinite(n) && (n === 0 || (n >= 2 && n <= 5000))) {
                        const rounded = Math.round(n);
                        updateActiveAgentConfig({ maxToolRounds: rounded });
                        updateSettings({ defaultMaxToolRounds: rounded });
                      }
                    }}
                    onBlur={() => {
                      const raw = defaultMaxRoundsDraft.trim();
                      const n = Number(raw);
                      if (!raw || !Number.isFinite(n) || n < 0) {
                        setDefaultMaxRoundsDraft(String(activeThread.config.maxToolRounds));
                        return;
                      }
                      const rounded = Math.round(n);
                      const clamped = rounded === 0 ? 0 : Math.min(5000, Math.max(2, rounded));
                      setDefaultMaxRoundsDraft(String(clamped));
                      if (clamped !== activeThread.config.maxToolRounds) {
                        updateActiveAgentConfig({ maxToolRounds: clamped });
                        updateSettings({ defaultMaxToolRounds: clamped });
                      }
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !isImeComposing(e)) {
                        e.currentTarget.blur();
                      }
                    }}
                  />
                </div>
                <label style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Per-Request Budget Cap (micro-USDC)</span>
                  <input
                    type="number"
                    className="field-input"
                    min={0}
                    max={MAX_COST_MICRO_USDC}
                    placeholder="Default (1,000,000 = $1.00)"
                    value={maxCostMicroUsdcDraft}
                    onChange={(e) => {
                      const v = e.target.value;
                      setMaxCostMicroUsdcDraft(v);
                      const raw = v.trim();
                      if (!raw) {
                        updateActiveAgentConfig({ maxCostMicroUsdc: null });
                        updateSettings({ defaultMaxCostMicroUsdc: null });
                        return;
                      }
                      const clamped = clampMaxCostMicroUsdc(Number(raw));
                      if (clamped !== null) {
                        updateActiveAgentConfig({ maxCostMicroUsdc: clamped });
                        updateSettings({ defaultMaxCostMicroUsdc: clamped });
                      }
                    }}
                    onBlur={() => {
                      const raw = maxCostMicroUsdcDraft.trim();
                      if (!raw) {
                        updateActiveAgentConfig({ maxCostMicroUsdc: null });
                        updateSettings({ defaultMaxCostMicroUsdc: null });
                        setMaxCostMicroUsdcDraft("");
                        return;
                      }
                      const clamped = clampMaxCostMicroUsdc(Number(raw));
                      if (clamped === null) {
                        const fallback = activeThread.config.maxCostMicroUsdc;
                        setMaxCostMicroUsdcDraft(
                          fallback === null || fallback === undefined ? "" : String(fallback)
                        );
                      } else {
                        updateActiveAgentConfig({ maxCostMicroUsdc: clamped });
                        updateSettings({ defaultMaxCostMicroUsdc: clamped });
                        setMaxCostMicroUsdcDraft(String(clamped));
                      }
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !isImeComposing(e)) {
                        e.currentTarget.blur();
                      }
                    }}
                  />
                </label>
              </div>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                <div style={{ minWidth: 0, flex: "1 1 min(calc(180px * var(--ui-zoom, 1)), 100%)" }}>
                  <div className="eyebrow">Persistent Workspace Rules (.abliteratedrules)</div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                    Project coding conventions and architectural guardrails injected automatically into every pure-API turn.
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  {rulesTruncated && <span className="sev-badge sev-medium">Truncated &gt; 16K</span>}
                  {rulesDirty && !rulesTruncated && <span className="sev-badge sev-medium">Unsaved</span>}
                  <span className="meta-chip">
                    <span className={`status-dot ${rulesExists ? "ok" : "muted"}`} aria-hidden="true" />
                    {rulesExists ? "Active" : "Not created"}
                  </span>
                </div>
              </div>

              {!workspaceRoot && (
                <div role="status" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                  Open a project workspace folder to create or edit its `.abliteratedrules` file.
                </div>
              )}

              {rulesTruncated && (
                <div role="alert" style={{ fontSize: "var(--fs-xs)", color: "var(--sev-medium)" }}>
                  Your on-disk .abliteratedrules exceeds 16,384 characters. Inline saving is locked to prevent accidental truncation — open it in the editor to edit the full file.
                </div>
              )}

              {confirmStarterTemplate && (
                <div
                  id="settings-starter-rules-confirm"
                  role="alert"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setConfirmStarterTemplate(false);
                      restoreFocusSafe(() => starterTemplateBtnRef.current, () => searchInputRef.current);
                    }
                  }}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                    padding: "6px 8px",
                    borderRadius: 4,
                    background: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                    fontSize: "var(--fs-xs)",
                    color: "var(--ink-primary)",
                  }}
                >
                  <span>Replace existing rules text with the starter template?</span>
                  <div style={{ display: "flex", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
                    <button
                      type="button"
                      className="pill-btn"
                      autoFocus
                      onClick={() => {
                        setConfirmStarterTemplate(false);
                        restoreFocusSafe(() => starterTemplateBtnRef.current, () => searchInputRef.current);
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn gold-outline"
                      onClick={() => {
                        setRulesDraft(STARTER_RULES_TEMPLATE);
                        setConfirmStarterTemplate(false);
                        restoreFocusSafe(() => starterTemplateBtnRef.current, () => searchInputRef.current);
                      }}
                    >
                      Replace Draft
                    </button>
                  </div>
                </div>
              )}

              <textarea
                ref={rulesTextareaRef}
                className="field-textarea mono"
                aria-label="Workspace .abliteratedrules content"
                rows={7}
                readOnly={rulesTruncated || !workspaceRoot}
                placeholder="# Project Rules (.abliteratedrules)&#10;- Follow strict TypeScript and idiomatic Rust error handling&#10;- Run `cargo test --workspace` and `npm run typecheck` before finishing changes&#10;- Preserve theme CSS custom properties across all 5 themes"
                value={rulesDraft}
                onChange={(e) => {
                  setRulesDraft(e.target.value);
                  if (confirmStarterTemplate) setConfirmStarterTemplate(false);
                }}
                style={{ fontSize: "var(--fs-xs)", lineHeight: 1.5 }}
              />

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div
                  className="mono"
                  title={rulesPath || undefined}
                  style={{
                    fontSize: "var(--fs-2xs)",
                    color: rulesDraft.length > 16384 ? "var(--sev-critical)" : "var(--ink-muted)",
                    minWidth: 0,
                    flex: "1 1 min(calc(200px * var(--ui-zoom, 1)), 100%)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {rulesDraft.length.toLocaleString()} / 16,384 chars{rulesPath ? ` · ${rulesPath}` : ""}
                </div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                  <button
                    ref={starterTemplateBtnRef}
                    type="button"
                    className="pill-btn"
                    disabled={!workspaceRoot || rulesTruncated}
                    aria-expanded={confirmStarterTemplate}
                    aria-controls={confirmStarterTemplate ? "settings-starter-rules-confirm" : undefined}
                    onClick={() => {
                      if (rulesDraft.trim().length > 0) {
                        setConfirmStarterTemplate(true);
                      } else {
                        setRulesDraft(STARTER_RULES_TEMPLATE);
                      }
                    }}
                  >
                    Insert Starter Template
                  </button>
                  {rulesExternalConflict && (
                    <div
                      role="alert"
                      style={{
                        width: "100%",
                        padding: "7px 9px",
                        borderRadius: 5,
                        background: "color-mix(in srgb, var(--sev-high) 12%, var(--bg-elevated))",
                        border: "1px solid color-mix(in srgb, var(--sev-high) 42%, transparent)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        flexWrap: "wrap",
                        fontSize: "var(--fs-xs)",
                      }}
                    >
                      <span style={{ color: "var(--ink-primary)" }}>
                        <code className="inline-code">.abliteratedrules</code> changed on disk externally. Reload to merge or overwrite disk?
                      </span>
                      <div style={{ display: "inline-flex", gap: 6 }}>
                        <button
                          type="button"
                          className="pill-btn"
                          onClick={() => {
                            setRulesExternalConflict(false);
                            void loadWorkspaceRules(workspaceRoot);
                          }}
                        >
                          Reload from Disk
                        </button>
                        <button
                          type="button"
                          className="pill-btn danger"
                          disabled={rulesSaving}
                          onClick={() => void saveWorkspaceRules(true)}
                        >
                          Overwrite Disk
                        </button>
                      </div>
                    </div>
                  )}
                  <button
                    type="button"
                    className="pill-btn"
                    disabled={!workspaceRoot || rulesSaving}
                    title="Refresh .abliteratedrules from disk"
                    onClick={() => {
                      void loadWorkspaceRules(workspaceRoot);
                      restoreFocusSafe(() => rulesTextareaRef.current, () => starterTemplateBtnRef.current);
                    }}
                  >
                    <RefreshCw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{rulesDirty ? "Reload" : "Refresh"}</span>
                  </button>
                  {rulesExists && rulesPath && (
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={async () => {
                        const startRoot = workspaceRoot;
                        const targetPath = rulesPath;
                        try {
                          const full = await ipc.readFileText(targetPath);
                          if (!mountedRef.current || useWorkbenchStore.getState().workspaceRoot !== startRoot) return;
                          openFileTab(targetPath, full);
                        } catch (e) {
                          if (mountedRef.current && useWorkbenchStore.getState().workspaceRoot === startRoot) {
                            pushToast("error", `Failed opening .abliteratedrules: ${String(e)}`);
                          }
                        }
                      }}
                    >
                      Open in Editor
                    </button>
                  )}
                  <button
                    ref={saveRulesBtnRef}
                    type="button"
                    className="pill-btn gold"
                    disabled={
                      !workspaceRoot ||
                      rulesSaving ||
                      rulesTruncated ||
                      rulesDraft.length > 16384 ||
                      (rulesExists && !rulesDirty)
                    }
                    onClick={() => void saveWorkspaceRules()}
                  >
                    {rulesSaving ? "Saving…" : "Save .abliteratedrules"}
                  </button>
                </div>
              </div>
            </div>

            {/* Workspace Ignore Rules (.abliteratedignore) */}
            <div
              id="settings-anchor-abliteratedignore"
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow" style={{ color: "var(--ink-primary)" }}>
                    Scanner &amp; Radar Ignore (.abliteratedignore)
                  </div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                    Suppress false-positive paths or CWE rules (e.g. <code>vendor/**</code> or <code>CWE-798</code>) across SAST &amp; Audit Radar.
                  </div>
                </div>
              </div>
              <textarea
                rows={4}
                className="field-textarea mono"
                aria-label="Workspace .abliteratedignore rules"
                readOnly={!workspaceRoot}
                placeholder={"# Ignore paths or CWE IDs (one per line)\ntest/**\nfixtures/**\nCWE-798:mocks/sample.env"}
                value={ignoreDraft}
                onChange={(e) => setIgnoreDraft(e.target.value)}
                style={{ fontSize: "var(--fs-xs)", lineHeight: 1.45 }}
              />
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 6, flexWrap: "wrap" }}>
                {workspaceRoot && ignoreSaved.length > 0 && (
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      const p = joinPath(workspaceRoot, ".abliteratedignore");
                      openFileTab(p, ignoreSaved);
                    }}
                  >
                    Open in Editor
                  </button>
                )}
                <button
                  type="button"
                  className="pill-btn gold"
                  disabled={!workspaceRoot || ignoreSaving || ignoreDraft === ignoreSaved}
                  onClick={async () => {
                    if (!workspaceRoot || ignoreSaving) return;
                    setIgnoreSaving(true);
                    try {
                      const p = joinPath(workspaceRoot, ".abliteratedignore");
                      await ipc.writeFileText(p, ignoreDraft);
                      if (!mountedRef.current) return;
                      setIgnoreSaved(ignoreDraft);
                      void reloadOpenTabFromDisk(p, true);
                      pushToast("success", "Saved .abliteratedignore");
                    } catch (e) {
                      if (mountedRef.current) pushToast("error", `Failed saving .abliteratedignore: ${String(e)}`);
                    } finally {
                      if (mountedRef.current) setIgnoreSaving(false);
                    }
                  }}
                >
                  {ignoreSaving ? "Saving…" : "Save .abliteratedignore"}
                </button>
              </div>
            </div>

            {/* Custom Slash Prompt Snippets Manager */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow" style={{ color: "var(--ink-primary)", display: "inline-flex", alignItems: "center", gap: 5 }}>
                    <span>Custom slash snippets (/)</span>
                  </div>
                </div>
                <span className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", flexShrink: 0 }}>
                  {customSnippets.length}/{MAX_CUSTOM_SNIPPETS}
                </span>
              </div>

              {customSnippets.length === 0 ? (
                <div
                  style={{
                    padding: "10px 12px",
                    borderRadius: 5,
                    background: "var(--bg-canvas)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                  }}
                >
                  <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                    No custom slash snippets yet. Create one below or load 3 engineering starter snippets.
                  </span>
                  <button
                    type="button"
                    className="pill-btn gold-outline"
                    onClick={handleInstallStarterSnippets}
                  >
                    <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>Add Starter Snippets</span>
                  </button>
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {customSnippets.map((snip) => (
                    <div
                      key={snip.id}
                      style={{
                        padding: "8px 10px",
                        borderRadius: 5,
                        background: "var(--bg-canvas)",
                        border:
                          editingSnippetId === snip.id
                            ? "1px solid var(--accent-gold-edge)"
                            : "1px solid var(--border-hairline)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 4,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap" }}>
                          <span className="mono" style={{ fontSize: "var(--fs-sm)", fontWeight: 600, color: "var(--accent-gold)" }}>
                            {snip.cmd}
                          </span>
                          <span style={{ fontSize: "var(--fs-sm)", fontWeight: 500, color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                            {snip.label}
                          </span>
                        </div>
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap", maxWidth: "100%" }}>
                          <button
                            type="button"
                            className="pill-btn"
                            aria-label={`Edit custom snippet ${snip.cmd}`}
                            onClick={() => {
                              setEditingSnippetId(snip.id);
                              setSnippetCmd(snip.cmd);
                              setSnippetLabel(snip.label);
                              setSnippetPrompt(snip.prompt);
                              setSnippetError(null);
                              restoreFocusSafe(() => snippetCmdRef.current);
                            }}
                          >
                            <Pencil size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Edit</span>
                          </button>
                          <button
                            ref={(el) => {
                              deleteSnippetBtnRefs.current[snip.id] = el;
                            }}
                            type="button"
                            className="pill-btn danger"
                            aria-expanded={pendingDeleteSnippet?.id === snip.id}
                            aria-controls={pendingDeleteSnippet?.id === snip.id ? `settings-del-snip-${snip.id}` : undefined}
                            aria-label={`Delete custom snippet ${snip.cmd}`}
                            onClick={() =>
                              setPendingDeleteSnippet((cur) =>
                                cur?.id === snip.id ? null : { id: snip.id, cmd: snip.cmd }
                              )
                            }
                          >
                            <Trash2 size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Delete</span>
                          </button>
                        </div>
                      </div>
                      {pendingDeleteSnippet?.id === snip.id && (
                        <div
                          id={`settings-del-snip-${snip.id}`}
                          role="alert"
                          onKeyDown={(e) => {
                            if (e.key === "Escape") {
                              e.preventDefault();
                              e.stopPropagation();
                              e.nativeEvent.stopPropagation();
                              setPendingDeleteSnippet(null);
                              restoreFocusSafe(() => deleteSnippetBtnRefs.current[snip.id], () => snippetCmdRef.current);
                            }
                          }}
                          style={{
                            padding: "6px 8px",
                            borderRadius: 5,
                            background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                            border: "1px solid color-mix(in srgb, var(--sev-critical) 40%, transparent)",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                            flexWrap: "wrap",
                            fontSize: "var(--fs-xs)",
                          }}
                        >
                          <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                            Delete custom slash snippet <strong>{snip.cmd}</strong>?
                          </span>
                          <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
                            <button
                              type="button"
                              autoFocus
                              className="pill-btn"
                              onClick={() => {
                                setPendingDeleteSnippet(null);
                                restoreFocusSafe(() => deleteSnippetBtnRefs.current[snip.id], () => snippetCmdRef.current);
                              }}
                            >
                              Cancel
                            </button>
                            <button
                              type="button"
                              className="pill-btn danger"
                              onClick={() => {
                                setPendingDeleteSnippet(null);
                                handleDeleteSnippet(snip.id, snip.cmd);
                              }}
                            >
                              Confirm Delete
                            </button>
                          </div>
                        </div>
                      )}
                      <div
                        className="mono"
                        style={{
                          fontSize: "var(--fs-2xs)",
                          color: "var(--ink-muted)",
                          overflow: "hidden",
                          display: "-webkit-box",
                          WebkitLineClamp: 2,
                          WebkitBoxOrient: "vertical",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {snip.prompt}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* Add / Edit Snippet Form */}
              <div
                style={{
                  padding: 10,
                  borderRadius: 5,
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                }}
              >
                <div className="eyebrow">
                  {editingSnippetId ? "Edit Custom Slash Snippet" : "New Custom Slash Snippet"}
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(170px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8 }}>
                  <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                    <span className="eyebrow">
                      Slash Command{" "}
                      {snippetCmd.trim() && (
                        <span style={{ color: "var(--accent-gold)" }}>
                          ({normalizeSlashCmd(snippetCmd) || "invalid"})
                        </span>
                      )}
                    </span>
                    <input
                      ref={snippetCmdRef}
                      type="text"
                      className="field-input mono"
                      placeholder="/review-pr"
                      aria-invalid={!!snippetError}
                      aria-describedby={snippetError ? "custom-snippet-error" : undefined}
                      value={snippetCmd}
                      onChange={(e) => {
                        setSnippetCmd(e.target.value);
                        if (snippetError) setSnippetError(null);
                      }}
                    />
                  </label>
                  <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                    <span className="eyebrow">Short Label</span>
                    <input
                      type="text"
                      className="field-input"
                      placeholder="Review current diff for edge cases"
                      aria-invalid={!!snippetError}
                      aria-describedby={snippetError ? "custom-snippet-error" : undefined}
                      value={snippetLabel}
                      onChange={(e) => {
                        setSnippetLabel(e.target.value);
                        if (snippetError) setSnippetError(null);
                      }}
                    />
                  </label>
                </div>

                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Prompt Template ({snippetPrompt.length.toLocaleString()} / {MAX_SNIPPET_PROMPT_LEN.toLocaleString()})</span>
                  <textarea
                    className="field-textarea mono"
                    rows={3}
                    placeholder="Enter the prompt instructions sent when you trigger this /command in Agent Dock…"
                    aria-invalid={!!snippetError}
                    aria-describedby={snippetError ? "custom-snippet-error" : undefined}
                    value={snippetPrompt}
                    onChange={(e) => {
                      setSnippetPrompt(e.target.value);
                      if (snippetError) setSnippetError(null);
                    }}
                    style={{ fontSize: "var(--fs-xs)", lineHeight: 1.48 }}
                  />
                </label>

                {snippetError && (
                  <div
                    id="custom-snippet-error"
                    role="alert"
                    style={{ fontSize: "var(--fs-xs)", color: "var(--sev-critical)", overflowWrap: "anywhere" }}
                  >
                    {snippetError}
                  </div>
                )}

                <div style={{ display: "flex", justifyContent: "flex-end", gap: 6, flexWrap: "wrap" }}>
                  {editingSnippetId && (
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={() => {
                        setEditingSnippetId(null);
                        setSnippetCmd("");
                        setSnippetLabel("");
                        setSnippetPrompt("");
                        setSnippetError(null);
                        restoreFocusSafe(() => snippetCmdRef.current, () => searchInputRef.current);
                      }}
                    >
                      Cancel Edit
                    </button>
                  )}
                  <button
                    type="button"
                    className="pill-btn gold"
                    onClick={handleSaveSnippet}
                  >
                    <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{editingSnippetId ? "Update Snippet" : "Save Slash Snippet"}</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* 2.5 MCP SERVERS (STDIO) — merged under Agent & Harness */}
        {section === "agent-defaults" && (
          <div id="settings-anchor-mcp" style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 18, paddingTop: 16, borderTop: "1px solid var(--border-hairline)" }}>
            <div>
              <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                MCP Servers (Stdio JSON-RPC 2.0)
              </h2>
              <p style={{ margin: "2px 0 0", color: "var(--ink-secondary)", fontSize: "var(--fs-sm)" }}>
                Connect local Model Context Protocol servers with scrubbed environments. Discovered tools automatically become callable by your Lyber/provider agent loop.
              </p>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(140px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 7 }}>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Server Name</span>
                  <input
                    ref={mcpNameInputRef}
                    type="text"
                    className="field-input"
                    placeholder="e.g. fs-lab"
                    value={mcpName}
                    onChange={(e) => setMcpName(e.target.value)}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Command</span>
                  <input
                    type="text"
                    className="field-input"
                    value={mcpCmd}
                    onChange={(e) => setMcpCmd(e.target.value)}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Arguments</span>
                  <input
                    type="text"
                    className="field-input"
                    value={mcpArgs}
                    onChange={(e) => setMcpArgs(e.target.value)}
                  />
                </label>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(150px, 100%), 1fr))", gap: 7 }}>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Environment Variables (KEY=VALUE)</span>
                  <textarea
                    rows={2}
                    className="field-textarea mono"
                    placeholder={"GITHUB_TOKEN=ghp_...\nAPI_BASE=https://..."}
                    value={mcpEnvDraft}
                    onChange={(e) => setMcpEnvDraft(e.target.value)}
                    style={{ fontSize: "var(--fs-2xs)" }}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Startup Timeout (5–120s)</span>
                  <input
                    type="number"
                    min={5}
                    max={120}
                    className="field-input"
                    placeholder="20"
                    value={mcpStartupTimeoutDraft}
                    onChange={(e) => setMcpStartupTimeoutDraft(e.target.value)}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Call Timeout (5–300s)</span>
                  <input
                    type="number"
                    min={5}
                    max={300}
                    className="field-input"
                    placeholder="60"
                    value={mcpCallTimeoutDraft}
                    onChange={(e) => setMcpCallTimeoutDraft(e.target.value)}
                  />
                </label>
              </div>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 6, flexWrap: "wrap" }}>
                {editingMcpId && (
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      setEditingMcpId(null);
                      setMcpName("");
                      setMcpCmd("npx");
                      setMcpArgs("-y @modelcontextprotocol/server-filesystem /tmp");
                      setMcpEnvDraft("");
                      setMcpStartupTimeoutDraft("");
                      setMcpCallTimeoutDraft("");
                    }}
                  >
                    Cancel Edit
                  </button>
                )}
                <button
                  ref={mcpConnectBtnRef}
                  type="button"
                  className="pill-btn gold"
                  onClick={handleAddAndDiscoverMcp}
                  disabled={mcpConnecting || !mcpCmd.trim()}
                >
                  <Plug size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>
                    {mcpConnecting
                      ? "Discovering…"
                      : editingMcpId
                        ? "Update & Re-Discover"
                        : "Connect & Discover Tools"}
                  </span>
                </button>
              </div>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {mcpServers.length === 0 ? (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                  No MCP servers registered yet. Add any stdio MCP server above.
                </div>
              ) : (
                mcpServers.map((srv) => {
                  const disc = mcpDiscoveries[srv.id];
                  const persistedHealth = mcpServerHealth[srv.id];
                  return (
                    <div
                      key={srv.id}
                      style={{
                        padding: 10,
                        borderRadius: 5,
                        background: "var(--bg-surface)",
                        border: "1px solid var(--border-hairline)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 5,
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                        <div className="mono" style={{ fontSize: "var(--fs-sm)", minWidth: 0, flex: "1 1 min(calc(180px * var(--ui-zoom, 1)), 100%)", overflowWrap: "anywhere", wordBreak: "break-word" }}>
                          <strong
                            style={{
                              color: srv.enabled ? "var(--accent-gold)" : "var(--ink-muted)",
                              textDecoration: srv.enabled ? "none" : "line-through",
                            }}
                          >
                            {srv.name}
                          </strong>{" "}
                          <span style={{ color: "var(--ink-muted)" }}>
                            ({srv.command} {srv.args.join(" ")})
                          </span>
                          {!srv.enabled && (
                            <span className="meta-chip" style={{ marginLeft: 6 }}>Disabled</span>
                          )}
                        </div>
                        <div style={{ display: "inline-flex", alignItems: "center", flexWrap: "wrap", gap: 4 }}>
                          <button
                            type="button"
                            className="code-action-btn"
                            disabled={mcpConnecting}
                            aria-label={`Edit MCP server ${srv.name}`}
                            title="Load server config into editor above"
                            onClick={() => {
                              setEditingMcpId(srv.id);
                              setMcpName(srv.name);
                              setMcpCmd(srv.command);
                              setMcpArgs(formatShellArgsQuoteAware(srv.args));
                              setMcpEnvDraft(
                                srv.env
                                  ? Object.entries(srv.env)
                                      .map(([k, v]) => `${k}=${v}`)
                                      .join("\n")
                                  : ""
                              );
                              setMcpStartupTimeoutDraft(srv.startupTimeoutSecs ? String(srv.startupTimeoutSecs) : "");
                              setMcpCallTimeoutDraft(srv.callTimeoutSecs ? String(srv.callTimeoutSecs) : "");
                              mcpNameInputRef.current?.focus();
                            }}
                          >
                            <Pencil size={10} aria-hidden="true" />
                            <span>Edit</span>
                          </button>
                          <button
                            type="button"
                            className="code-action-btn"
                            disabled={mcpConnecting}
                            aria-label={`${srv.enabled ? "Disable" : "Enable"} MCP server ${srv.name}`}
                            title={srv.enabled ? "Disable MCP server" : "Enable MCP server"}
                            onClick={async () => {
                              try {
                                const nextList = await ipc.setMcpServerEnabled(srv.id, !srv.enabled);
                                if (!mountedRef.current) return;
                                setMcpServers(nextList);
                                await refreshMcpServers();
                                const msg = `${srv.name} ${srv.enabled ? "disabled" : "enabled"}`;
                                pushToast("info", msg);
                                announce(`MCP server ${msg}`, "essential");
                              } catch (e) {
                                if (mountedRef.current) pushToast("error", `Toggle failed: ${String(e)}`);
                              }
                            }}
                          >
                            {srv.enabled ? "Disable" : "Enable"}
                          </button>
                          <button
                            ref={(el) => {
                              mcpTestBtnRefs.current[srv.id] = el;
                            }}
                            type="button"
                            className="code-action-btn"
                            disabled={mcpConnecting}
                            aria-label={`Test MCP server ${srv.name}`}
                            title="Test connection & refresh discovered MCP tools"
                            onClick={async () => {
                              if (mcpConnecting) return;
                              setMcpConnecting(true);
                              try {
                                const res = await ipc.discoverMcpServer(srv, workspaceRoot || null);
                                if (!mountedRef.current) return;
                                const cid = res.serverId || srv.id;
                                setMcpDiscoveries((prev) => ({ ...prev, [cid]: res }));
                                setMcpServerHealth(cid, {
                                  ok: res.ok,
                                  toolCount: res.tools.length,
                                  error: res.error,
                                  checkedAt: new Date().toISOString(),
                                });
                                const nextList = await refreshMcpServers();
                                if (mountedRef.current) setMcpServers(nextList);
                                const msg = res.ok
                                  ? `MCP '${srv.name}' ready (${res.tools.length} tools)`
                                  : `MCP '${srv.name}' error: ${res.error}`;
                                pushToast(res.ok ? "success" : "error", msg);
                                announce(msg, "essential");
                              } catch (e) {
                                if (mountedRef.current) pushToast("error", `Reconnect failed: ${String(e)}`);
                              } finally {
                                if (mountedRef.current) {
                                  setMcpConnecting(false);
                                  restoreFocusSafe(
                                    () => mcpTestBtnRefs.current[srv.id],
                                    () => mcpConnectBtnRef.current,
                                    { onlyIfDropped: true }
                                  );
                                }
                              }
                            }}
                          >
                            <RefreshCw size={10} aria-hidden="true" />
                            <span>Test</span>
                          </button>
                          <button
                            ref={(el) => {
                              mcpRemoveBtnRefs.current[srv.id] = el;
                            }}
                            type="button"
                            className={`icon-btn ${pendingRemoveMcpServer?.id === srv.id ? "active" : ""}`}
                            aria-expanded={pendingRemoveMcpServer?.id === srv.id}
                            aria-controls={pendingRemoveMcpServer?.id === srv.id ? `settings-rm-mcp-${srv.id}` : undefined}
                            aria-label={`Remove MCP server ${srv.name}`}
                            onClick={() =>
                              setPendingRemoveMcpServer((cur) =>
                                cur?.id === srv.id ? null : { id: srv.id, name: srv.name }
                              )
                            }
                          >
                            <Trash2 size={11} aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                      {pendingRemoveMcpServer?.id === srv.id && (
                        <div
                          id={`settings-rm-mcp-${srv.id}`}
                          role="alert"
                          onKeyDown={(e) => {
                            if (e.key === "Escape") {
                              e.preventDefault();
                              e.stopPropagation();
                              e.nativeEvent.stopPropagation();
                              setPendingRemoveMcpServer(null);
                              restoreFocusSafe(() => mcpRemoveBtnRefs.current[srv.id], () => mcpNameInputRef.current);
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
                          <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                            Remove MCP server <strong>{srv.name}</strong>?
                          </span>
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                            <button
                              type="button"
                              className="pill-btn"
                              autoFocus
                              onClick={() => {
                                setPendingRemoveMcpServer(null);
                                restoreFocusSafe(() => mcpRemoveBtnRefs.current[srv.id], () => mcpNameInputRef.current);
                              }}
                            >
                              Cancel
                            </button>
                            <button
                              type="button"
                              className="pill-btn danger"
                              onClick={async () => {
                                if (mcpRemoveInFlightRef.current.has(srv.id)) return;
                                mcpRemoveInFlightRef.current.add(srv.id);
                                const startRoot = workspaceRoot;
                                setPendingRemoveMcpServer(null);
                                try {
                                  const removedIdx = mcpServers.findIndex((item) => item.id === srv.id);
                                  await ipc.removeMcpServer(srv.id);
                                  const nextList = await refreshMcpServers();
                                  if (!mountedRef.current) return;
                                  setMcpServers(nextList);
                                  if (editingMcpId === srv.id) {
                                    setEditingMcpId(null);
                                    setMcpName("");
                                    setMcpCmd("npx");
                                    setMcpArgs("");
                                    setMcpEnvDraft("");
                                    setMcpStartupTimeoutDraft("");
                                    setMcpCallTimeoutDraft("");
                                  }
                                  delete mcpRemoveBtnRefs.current[srv.id];
                                  if (useWorkbenchStore.getState().workspaceRoot === startRoot) {
                                    removeMcpServerFromAllThreads(srv.id);
                                  }
                                  pushToast("info", `Removed MCP server ${srv.name}`);
                                  announce(`Removed MCP server ${srv.name}`);
                                  const neighbor = nextList[Math.min(Math.max(0, removedIdx), nextList.length - 1)];
                                  restoreFocusSafe(
                                    () => (neighbor ? mcpRemoveBtnRefs.current[neighbor.id] : mcpNameInputRef.current),
                                    () => mcpNameInputRef.current
                                  );
                                } catch (err) {
                                  if (mountedRef.current) {
                                    pushToast("error", `Failed to remove MCP server ${srv.name}: ${String(err)}`);
                                    restoreFocusSafe(() => mcpRemoveBtnRefs.current[srv.id], () => mcpNameInputRef.current);
                                  }
                                } finally {
                                  mcpRemoveInFlightRef.current.delete(srv.id);
                                }
                              }}
                            >
                              Remove Server
                            </button>
                          </div>
                        </div>
                      )}
                      {disc ? (
                        <div className="mono" style={{ fontSize: "var(--fs-xs)", color: disc.ok ? "var(--sev-ok)" : "var(--sev-critical)", overflowWrap: "anywhere" }}>
                          {disc.ok
                            ? `Discovered ${disc.tools.length} tool(s): ${disc.tools.map((t) => t.name).join(", ")}`
                            : `Error: ${disc.error}`}
                        </div>
                      ) : (mcpCachedTools[srv.id]?.length ?? 0) > 0 ? (
                        <div className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--sev-ok)", overflowWrap: "anywhere" }}>
                          Cached {mcpCachedTools[srv.id].length} tool(s): {mcpCachedTools[srv.id].map((t) => t.name).join(", ")}
                        </div>
                      ) : persistedHealth ? (
                        <div className="mono" style={{ fontSize: "var(--fs-xs)", color: persistedHealth.ok ? "var(--sev-ok)" : "var(--sev-critical)", overflowWrap: "anywhere" }}>
                          {persistedHealth.ok
                            ? `Last probe: ${persistedHealth.toolCount} tool(s) ready`
                            : `Last error: ${persistedHealth.error ?? "Disconnected"}`}
                        </div>
                      ) : null}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}

        {/* 6. SAFETY & ROE */}
        {section === "safety" && (
          <div id="settings-anchor-safety" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
              Scope &amp; Security
            </h2>
            {/* Canonical Rules of Engagement Scope Rules Editor & Live Rust Tester */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow">Scope Allowlist &amp; Denylist</div>
                </div>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  {workspaceRoot && (
                    <span className="meta-chip mono" title={`Scope applies to workspace: ${workspaceRoot}`}>
                      {workspaceRoot.split(/[\\/]/).filter(Boolean).pop() || workspaceRoot}
                    </span>
                  )}
                  <span className="meta-chip">
                    {scopeRules.filter((r) => r.enabled && r.mode === "allow").length} allow,{" "}
                    {scopeRules.filter((r) => r.enabled && r.mode === "deny").length} deny
                  </span>
                </div>
              </div>

              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                <input
                  ref={scopeInputRef}
                  type="text"
                  className="field-input mono"
                  aria-label="New scope rule pattern"
                  placeholder="e.g. 127.0.0.1, *.staging.local, 10.0.0.0/24"
                  value={newScopePattern}
                  onChange={(e) => setNewScopePattern(e.target.value)}
                  onKeyDown={(e) => {
                    if (isImeComposing(e)) return;
                    if (e.key === "Enter" && newScopePattern.trim()) {
                      e.preventDefault();
                      const pattern = newScopePattern.trim();
                      addScopeRule(pattern, newScopeMode);
                      setNewScopePattern("");
                      announce(`Added ${newScopeMode.toUpperCase()} scope rule ${pattern}`);
                    }
                  }}
                  style={{ flex: "1 1 200px", minWidth: 0 }}
                />
                <div style={{ width: 108, flexShrink: 0 }}>
                  <Dropdown
                    ariaLabel="New scope rule mode"
                    value={newScopeMode}
                    onChange={(v) => setNewScopeMode(v as "allow" | "deny")}
                    options={[
                      { value: "allow", label: "Allow" },
                      { value: "deny", label: "Deny" },
                    ]}
                  />
                </div>
                <button
                  type="button"
                  className="pill-btn gold"
                  disabled={!newScopePattern.trim()}
                  onClick={() => {
                    if (!newScopePattern.trim()) return;
                    const pattern = newScopePattern.trim();
                    addScopeRule(pattern, newScopeMode);
                    setNewScopePattern("");
                    announce(`Added ${newScopeMode.toUpperCase()} scope rule ${pattern}`);
                    restoreFocusSafe(() => scopeInputRef.current);
                  }}
                >
                  <Plus size={11} aria-hidden="true" />
                  <span>Add Rule</span>
                </button>
              </div>

              {scopeRules.length === 0 ? (
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                  No active scope rules for this workspace yet. Add target hostnames, wildcards, or CIDRs above.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {scopeRules.map((rule) => (
                    <div
                      key={rule.id}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                        padding: "5px 8px",
                        borderRadius: 4,
                        background: "var(--bg-canvas)",
                        border: "1px solid var(--border-hairline)",
                      }}
                    >
                      <button
                        type="button"
                        aria-pressed={rule.enabled}
                        aria-label={`${rule.mode.toUpperCase()} scope rule ${rule.pattern}, ${rule.enabled ? "enabled" : "disabled"}. Toggle`}
                        className={`pill-btn ${rule.enabled ? (rule.mode === "allow" ? "sev-ok" : "danger") : ""}`}
                        style={{ padding: "1px 6px", fontSize: "var(--fs-2xs)" }}
                        onClick={() => {
                          toggleScopeRule(rule.id);
                          announce(`${rule.enabled ? "Disabled" : "Enabled"} scope rule ${rule.pattern}`, "verbose");
                        }}
                        title={rule.enabled ? "Click to disable rule" : "Click to enable rule"}
                      >
                        {rule.mode.toUpperCase()} {rule.enabled ? "ON" : "OFF"}
                      </button>
                      <span
                        className="mono"
                        style={{
                          flex: 1,
                          minWidth: 0,
                          overflowWrap: "anywhere",
                          fontSize: "var(--fs-xs)",
                          color: rule.enabled ? "var(--ink-primary)" : "var(--ink-muted)",
                          textDecoration: rule.enabled ? undefined : "line-through",
                        }}
                      >
                        {rule.pattern}
                      </span>
                      {pendingDeleteScopeRuleId === rule.id ? (
                        <div
                          role="alertdialog"
                          aria-label={`Confirm remove scope rule ${rule.pattern}`}
                          onKeyDown={(e) => {
                            if (e.key === "Escape") {
                              e.preventDefault();
                              e.stopPropagation();
                              setPendingDeleteScopeRuleId(null);
                            }
                          }}
                          style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}
                        >
                          <button
                            type="button"
                            className="code-action-btn"
                            autoFocus
                            onClick={() => setPendingDeleteScopeRuleId(null)}
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            className="code-action-btn"
                            style={{ color: "var(--sev-critical)", borderColor: "var(--sev-critical)" }}
                            aria-label={`Confirm remove scope rule ${rule.pattern}`}
                            onClick={() => {
                              removeScopeRule(rule.id);
                              setPendingDeleteScopeRuleId(null);
                              announce(`Removed scope rule ${rule.pattern}`);
                              restoreFocusSafe(() => scopeInputRef.current, () => searchInputRef.current, { onlyIfDropped: true });
                            }}
                          >
                            Confirm
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label={`Remove scope rule ${rule.pattern}`}
                          title="Remove rule"
                          onClick={() => setPendingDeleteScopeRuleId(rule.id)}
                        >
                          <Trash2 size={11} aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}

              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", paddingTop: 6, borderTop: "1px solid var(--border-hairline)" }}>
                <input
                  type="text"
                  className="field-input mono"
                  aria-label="Test target URL or host against RoE scope broker"
                  placeholder="Test URL or host (e.g. https://127.0.0.1:8080/api)"
                  value={scopeTestTarget}
                  onChange={(e) => setScopeTestTarget(e.target.value)}
                  style={{ flex: "1 1 200px", minWidth: 0 }}
                />
                <button
                  type="button"
                  className="pill-btn"
                  disabled={!scopeTestTarget.trim() || scopeTestBusy}
                  onClick={async () => {
                    if (!scopeTestTarget.trim() || scopeTestBusy) return;
                    setScopeTestBusy(true);
                    try {
                      const decision = await ipc.evaluateScopeTarget(
                        scopeTestTarget.trim(),
                        scopeRules,
                        settings.mandatoryScopeAttestation
                      );
                      if (mountedRef.current) {
                        setScopeTestResult({ allowed: decision.allowed, reason: decision.reason });
                      }
                    } catch (err) {
                      if (mountedRef.current) {
                        setScopeTestResult({ allowed: false, reason: String(err) });
                      }
                    } finally {
                      if (mountedRef.current) setScopeTestBusy(false);
                    }
                  }}
                >
                  <Shield size={11} aria-hidden="true" />
                  <span>{scopeTestBusy ? "Evaluating…" : "Evaluate Target"}</span>
                </button>
              </div>
              {scopeTestResult && (
                <div
                  role="status"
                  className="mono"
                  style={{
                    fontSize: "var(--fs-xs)",
                    padding: "5px 8px",
                    borderRadius: 4,
                    background: "var(--bg-canvas)",
                    border: `1px solid ${scopeTestResult.allowed ? "var(--sev-ok)" : "var(--sev-critical)"}`,
                    color: scopeTestResult.allowed ? "var(--sev-ok)" : "var(--sev-critical)",
                  }}
                >
                  {scopeTestResult.allowed ? "ALLOWED" : "BLOCKED"} — {scopeTestResult.reason}
                </div>
              )}
            </div>

            {/* Mounted External Folders */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow">Mounted External Folders ({mountedFolders.length})</div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                    External directories attached to this workspace via <strong>+ Mount Folder…</strong> or agent <code className="inline-code">workbench_control(mount_folder)</code>.
                  </div>
                </div>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="pill-btn gold-outline"
                    disabled={!workspaceRoot}
                    onClick={() => void mountExternalFolder()}
                    title="Select an external directory to mount read-only into this workspace"
                  >
                    <span>+ Mount Folder…</span>
                  </button>
                {mountedFolders.length > 0 && (
                  confirmUnmountAll ? (
                    <div
                      role="alertdialog"
                      aria-label={`Confirm unmount all ${mountedFolders.length} external folders`}
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          setConfirmUnmountAll(false);
                        }
                      }}
                      style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                    >
                      <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)" }}>
                        Unmount all {mountedFolders.length}?
                      </span>
                      <button
                        type="button"
                        className="pill-btn"
                        autoFocus
                        onClick={() => setConfirmUnmountAll(false)}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="pill-btn danger"
                        onClick={() => {
                          setConfirmUnmountAll(false);
                          void unmountExternalFolder(null);
                        }}
                      >
                        Confirm Unmount All
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      className="pill-btn danger"
                      onClick={() => setConfirmUnmountAll(true)}
                    >
                      Unmount All
                    </button>
                  )
                )}
                </div>
              </div>
              {mountedFolders.length === 0 ? (
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                  No external folders mounted for this workspace.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {mountedFolders.map((m) => (
                    <div
                      key={m.path}
                      className="mono"
                      style={{
                        padding: "5px 8px",
                        borderRadius: 4,
                        background: "var(--bg-canvas)",
                        border: "1px solid var(--border-hairline)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        fontSize: "var(--fs-xs)",
                      }}
                    >
                      <span
                        title={m.path}
                        style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0, flex: 1 }}
                      >
                        {m.path}
                      </span>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                        <button
                          type="button"
                          className="code-action-btn"
                          title={m.writable ? "Switch mount to Read-Only" : "Switch mount to Read-Write"}
                          onClick={() => void mountExternalFolder(m.path, !m.writable)}
                        >
                          {m.writable ? "RW → RO" : "RO → RW"}
                        </button>
                        <button
                          type="button"
                          className="code-action-btn"
                          onClick={() => void unmountExternalFolder(m.path)}
                        >
                          Unmount
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 12,
              }}
            >
              <ToggleSwitch
                checked={settings.defaultScrubWorkerEnv}
                onChange={(defaultScrubWorkerEnv) => {
                  updateSettings({ defaultScrubWorkerEnv });
                  updateActiveAgentConfig({ scrubWorkerEnv: defaultScrubWorkerEnv });
                }}
                accent="ok"
                label="Scrub Worker Shell Environments"
                description="Strips *_API_KEY, *_SECRET, *_TOKEN, AWS_*, LYBER_*, OPENAI_*, ANTHROPIC_* before spawning PTYs"
              />
              <ToggleSwitch
                checked={settings.defaultQuarantineUntrusted}
                onChange={(defaultQuarantineUntrusted) => {
                  updateSettings({ defaultQuarantineUntrusted });
                  updateActiveAgentConfig({ quarantineTargetData: defaultQuarantineUntrusted });
                }}
                accent="ok"
                label="Untrusted Data Quarantine Envelopes"
                description="Wraps external HTTP responses and target files before entering model context"
              />
              <ToggleSwitch
                checked={settings.mandatoryScopeAttestation}
                onChange={(mandatoryScopeAttestation) => updateSettings({ mandatoryScopeAttestation })}
                accent="gold"
                label="Require Explicit Scope Allowlist"
                description="Off by default (lax mode): agent can add targets mentioned in your prompt and probe immediately while always honoring explicit DENY rules. Turn on to block probes until targets are manually allowlisted."
              />
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(155px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 10, alignItems: "end" }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Optional Sandbox Runtime (sandbox_exec)</span>
                  <Dropdown
                    ariaLabel="Optional sandbox_exec execution runtime"
                    value={settings.sandboxMode}
                    onChange={(sandboxMode) => updateSettings({ sandboxMode })}
                    options={[
                      {
                        value: "none",
                        label: "Off — Direct Host Shell (Default)",
                      },
                      ...(isMacPlatform() || settings.sandboxMode === "macos-sandbox-exec"
                        ? [
                            {
                              value: "macos-sandbox-exec" as const,
                              label: `macOS Seatbelt for sandbox_exec (${sandboxBrowserStatus?.seatbeltAvailable ? "Ready" : "macOS only"})`,
                            },
                          ]
                        : []),
                      {
                        value: "container",
                        label: `OCI Container for sandbox_exec (${
                          sandboxBrowserStatus?.dockerRunning
                            ? "Docker Running"
                            : sandboxBrowserStatus?.podmanRunning
                              ? "Podman Running"
                              : sandboxBrowserStatus
                                ? "Daemon Not Running"
                                : "Docker/Podman"
                        })`,
                      },
                    ]}
                  />
                  {settings.sandboxMode === "container" &&
                    sandboxBrowserStatus &&
                    !sandboxBrowserStatus.dockerRunning &&
                    !sandboxBrowserStatus.podmanRunning && (
                      <span role="alert" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-medium)" }}>
                        Docker/Podman daemon is not running — start Docker Desktop or Podman before running{" "}
                        <code>sandbox_exec</code>, or switch back to Off / macOS Seatbelt.
                      </span>
                    )}
                  <span style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                    Applies to the optional <code>sandbox_exec</code> tool for untrusted scripts; host <code>pty_exec</code> remains available unless Terminal tools are disabled.
                  </span>
                </div>
                <label style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <span className="eyebrow">Max Agent RPS (1–120)</span>
                  <input
                    type="number"
                    min={1}
                    max={120}
                    className="field-input"
                    value={maxRpsDraft}
                    onChange={(e) => {
                      const v = e.target.value;
                      setMaxRpsDraft(v);
                      const n = Number(v);
                      if (v.trim() !== "" && Number.isFinite(n) && n >= 1 && n <= 120) {
                        updateSettings({ maxAgentRps: Math.round(n) });
                      }
                    }}
                    onBlur={() => {
                      const raw = maxRpsDraft.trim();
                      const n = Number(raw);
                      if (!raw || !Number.isFinite(n)) {
                        setMaxRpsDraft(String(settings.maxAgentRps));
                        return;
                      }
                      const clamped = Math.max(1, Math.min(120, Math.round(n)));
                      setMaxRpsDraft(String(clamped));
                      if (clamped !== settings.maxAgentRps) {
                        updateSettings({ maxAgentRps: clamped });
                      }
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !isImeComposing(e)) {
                        e.currentTarget.blur();
                      }
                    }}
                  />
                </label>
              </div>
            </div>
          </div>
        )}

        {/* 8. PROXY & LOCAL CA */}
        {section === "proxy" && (
          <div id="settings-anchor-proxy" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
              HTTP Proxy &amp; Local CA
            </h2>
            {/* Canonical Live Proxy Controls (moved from Titlebar) */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                  <span className={`status-dot ${proxyRunning ? "ok" : "warn"}`} aria-hidden="true" />
                  <span style={{ fontSize: "var(--fs-sm)", fontWeight: 600 }}>
                    {proxyRunning ? `Listener Active on ${activeProxyAddr ?? `${settings.proxyHost}:${settings.proxyPort}`}` : "Loopback HTTP Proxy Stopped"}
                  </span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className={`pill-btn ${proxyRunning ? "danger" : "gold"}`}
                    onClick={toggleProxyRunning}
                  >
                    {proxyRunning ? <Square size={10} aria-hidden="true" /> : <Radio size={10} aria-hidden="true" />}
                    <span>{proxyRunning ? "Stop Proxy" : "Start Proxy"}</span>
                  </button>
                  <button
                    type="button"
                    aria-pressed={proxyIntercepting}
                    aria-label={`HTTP proxy request interception: ${proxyIntercepting ? "Armed" : "Off"}`}
                    className={`pill-btn ${proxyIntercepting ? "gold-outline" : ""}`}
                    disabled={!proxyRunning}
                    onClick={toggleProxyIntercepting}
                  >
                    <span>Intercept: {proxyIntercepting ? "Armed" : "Off"}</span>
                  </button>
                  <button
                    type="button"
                    aria-pressed={proxyMitmEnabled}
                    aria-label={`HTTPS MITM TLS inspection: ${proxyMitmEnabled ? "On" : "Off"}`}
                    className={`pill-btn ${proxyMitmEnabled ? "gold-outline" : ""}`}
                    onClick={toggleProxyMitm}
                  >
                    <span>HTTPS MITM: {proxyMitmEnabled ? "On" : "Off"}</span>
                  </button>
                  <button
                    type="button"
                    aria-pressed={proxyAllowInsecureTls}
                    aria-label={`Allow self-signed upstream TLS certificates: ${proxyAllowInsecureTls ? "On" : "Off"}`}
                    className={`pill-btn ${proxyAllowInsecureTls ? "gold-outline" : ""}`}
                    title="Accept self-signed / lab TLS certificates on upstream HTTPS targets (for local test labs & internal hosts)"
                    onClick={toggleProxyAllowInsecureTls}
                  >
                    <span>Self-Signed TLS: {proxyAllowInsecureTls ? "On" : "Off"}</span>
                  </button>
                  <button
                    ref={labBrowserBtnRef}
                    type="button"
                    className="pill-btn"
                    disabled={!proxyRunning || launchingLabBrowser}
                    onClick={async () => {
                      if (!proxyRunning || launchingLabBrowser) return;
                      setLaunchingLabBrowser(true);
                      try {
                        let effectiveHost = settings.proxyHost;
                        let effectivePort = settings.proxyPort;
                        if (activeProxyAddr) {
                          const v6 = /^\[([^\]]+)\]:(\d+)$/.exec(activeProxyAddr);
                          const v4 = /^([^:]+):(\d+)$/.exec(activeProxyAddr);
                          const match = v6 ?? v4;
                          if (match) {
                            effectiveHost = match[1];
                            effectivePort = Number.parseInt(match[2], 10) || settings.proxyPort;
                          }
                        }
                        const res = await ipc.launchLabBrowser(
                          effectiveHost,
                          effectivePort,
                          "about:blank"
                        );
                        if (mountedRef.current) {
                          if (res.ok) {
                            pushToast("success", `Launched isolated ${res.browserName} via ${res.proxyUrl}`);
                            refreshLabBrowserSessions();
                          } else {
                            pushToast("error", res.error || "Failed launching lab browser");
                          }
                        }
                      } catch (err) {
                        if (mountedRef.current) {
                          pushToast("error", `Failed launching lab browser: ${String(err)}`);
                        }
                      } finally {
                        if (mountedRef.current) {
                          setLaunchingLabBrowser(false);
                          restoreFocusSafe(() => labBrowserBtnRef.current, () => searchInputRef.current, { onlyIfDropped: true });
                        }
                      }
                    }}
                  >
                    <Globe size={10} aria-hidden="true" />
                    <span>{launchingLabBrowser ? "Launching…" : "Launch Lab Browser"}</span>
                  </button>
                  {labBrowserSessions.length > 0 && (
                    <button
                      type="button"
                      className="pill-btn danger"
                      title={`Terminate ${labBrowserSessions.length} running Lab Browser instance(s)`}
                      onClick={async () => {
                        const killed = await ipc.killLabBrowserSessions(null).catch(() => 0);
                        refreshLabBrowserSessions();
                        pushToast("info", `Closed ${killed} Lab Browser instance${killed === 1 ? "" : "s"}`);
                      }}
                    >
                      <span>Kill Browser ({labBrowserSessions.length})</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="pill-btn"
                    title={
                      workspaceRoot
                        ? "Close any active Lab Browser for this workspace and wipe its isolated cookies/storage profile"
                        : "Close any active default Lab Browser and wipe its isolated default profile"
                    }
                    onClick={async () => {
                      try {
                        await ipc.resetLabBrowserProfile(workspaceRoot || null);
                        refreshLabBrowserSessions();
                        pushToast(
                          "success",
                          workspaceRoot
                            ? "Reset isolated Lab Browser profile for active workspace"
                            : "Reset isolated default Lab Browser profile"
                        );
                      } catch (err) {
                        pushToast("error", `Failed resetting browser profile: ${String(err)}`);
                      }
                    }}
                  >
                    <span>Reset Profile</span>
                  </button>
                </div>
              </div>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(130px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 10, maxWidth: "min(calc(380px * var(--ui-zoom, 1)), 100%)" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                <span className="eyebrow">Listen Host</span>
                <Dropdown
                  ariaLabel="HTTP proxy listen host"
                  value={settings.proxyHost}
                  onChange={(v) => updateSettings({ proxyHost: v })}
                  options={[
                    { value: "127.0.0.1", label: "127.0.0.1 (IPv4 Loopback)" },
                    { value: "localhost", label: "localhost" },
                    { value: "::1", label: "::1 (IPv6 Loopback)" },
                  ]}
                />
              </div>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                <span className="eyebrow">Listen Port (1024–65535)</span>
                <input
                  ref={proxyPortInputRef}
                  type="number"
                  min={1024}
                  max={65535}
                  className="field-input"
                  value={proxyPortDraft}
                  onChange={(e) => {
                    const v = e.target.value;
                    setProxyPortDraft(v);
                    const n = Number(v);
                    if (v.trim() !== "" && Number.isFinite(n) && n >= 1024 && n <= 65535) {
                      updateSettings({ proxyPort: Math.round(n) });
                    }
                  }}
                  onBlur={() => {
                    const raw = proxyPortDraft.trim();
                    const n = Number(raw);
                    if (!raw || !Number.isFinite(n)) {
                      setProxyPortDraft(String(settings.proxyPort));
                      return;
                    }
                    const clamped = Math.max(1024, Math.min(65535, Math.round(n)));
                    setProxyPortDraft(String(clamped));
                    if (clamped !== settings.proxyPort) {
                      updateSettings({ proxyPort: clamped });
                    }
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !isImeComposing(e)) {
                      e.currentTarget.blur();
                    }
                  }}
                />
              </label>
            </div>

            {proxyRunning && activeProxyAddr && isProxyAddrDiverged(activeProxyAddr, settings.proxyHost, settings.proxyPort) && (
              <div
                role="status"
                style={{
                  padding: "8px 10px",
                  borderRadius: 6,
                  background: "var(--accent-gold-wash)",
                  border: "1px solid var(--accent-gold-edge)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  flexWrap: "wrap",
                  fontSize: "var(--fs-xs)",
                }}
              >
                <span>
                  Listener currently bound on <strong className="mono">{activeProxyAddr}</strong>. Restart to apply{" "}
                  <strong className="mono">{settings.proxyHost}:{settings.proxyPort}</strong>.
                </span>
                <button
                  type="button"
                  className="pill-btn gold"
                  onClick={() => {
                    restartProxyOnConfiguredPort();
                    restoreFocusSafe(() => proxyPortInputRef.current, () => generateCaBtnRef.current);
                  }}
                >
                  Restart on :{settings.proxyPort}
                </button>
              </div>
            )}

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
              }}
            >
              <ToggleSwitch
                checked={settings.proxyAutoIntercept}
                onChange={(proxyAutoIntercept) => updateSettings({ proxyAutoIntercept })}
                accent="gold"
                label="Auto-Arm Breakpoint Intercept on Proxy Start"
                description="Automatically pauses captured in-scope HTTP requests in the Intercept Queue whenever the proxy listener starts"
              />
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                <span className="eyebrow">Pure-Rust Local Root CA (rcgen · macOS & Windows)</span>
                <span className="meta-chip" style={{ flexShrink: 0 }}>
                  <span className={`status-dot ${caStatus?.exists ? "ok" : "warn"}`} aria-hidden="true" />
                  {caStatus?.exists ? "Generated" : "Not generated"}
                </span>
              </div>
              {caStatus && (
                <div className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", wordBreak: "break-all" }}>
                  <div>Cert: {caStatus.certPath}</div>
                  {caStatus.fingerprintSha256 && (
                    <div style={{ color: "var(--ink-muted)", marginTop: 2 }}>
                      SHA-256: {caStatus.fingerprintSha256.slice(0, 32)}…
                    </div>
                  )}
                </div>
              )}
              {confirmRegenCa && caStatus?.exists && (
                <div
                  id="settings-regen-ca-confirm"
                  role="alert"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setConfirmRegenCa(false);
                      restoreFocusSafe(() => generateCaBtnRef.current, () => searchInputRef.current);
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
                    Overwrite existing Local Root CA keypair? Previously trusted certificates will need to be re-imported.
                  </span>
                  <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
                    <button
                      type="button"
                      className="pill-btn"
                      autoFocus
                      disabled={generatingCa}
                      onClick={() => {
                        setConfirmRegenCa(false);
                        restoreFocusSafe(() => generateCaBtnRef.current, () => searchInputRef.current);
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn danger"
                      disabled={generatingCa}
                      onClick={async () => {
                        if (generatingCa) return;
                        setGeneratingCa(true);
                        setConfirmRegenCa(false);
                        try {
                          const st = await ipc.generateLocalCa(true);
                          if (!mountedRef.current) return;
                          setCaStatus(st);
                          pushToast("success", "Regenerated local abliterated.tools Root CA certificate");
                          announce("Regenerated local Root CA certificate");
                        } catch (e) {
                          if (mountedRef.current) {
                            pushToast("error", `CA generation failed: ${String(e)}`);
                          }
                        } finally {
                          if (mountedRef.current) {
                            setGeneratingCa(false);
                            restoreFocusSafe(
                              () => generateCaBtnRef.current,
                              () => searchInputRef.current,
                              { onlyIfDropped: true }
                            );
                          }
                        }
                      }}
                    >
                      Confirm Regenerate
                    </button>
                  </div>
                </div>
              )}
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <button
                  ref={generateCaBtnRef}
                  type="button"
                  className="pill-btn gold"
                  disabled={generatingCa}
                  aria-expanded={caStatus?.exists ? confirmRegenCa : undefined}
                  aria-controls={caStatus?.exists && confirmRegenCa ? "settings-regen-ca-confirm" : undefined}
                  onClick={async () => {
                    if (generatingCa) return;
                    if (caStatus?.exists) {
                      setConfirmRegenCa((v) => !v);
                      return;
                    }
                    setGeneratingCa(true);
                    try {
                      const st = await ipc.generateLocalCa(false);
                      if (!mountedRef.current) return;
                      setCaStatus(st);
                      pushToast("success", "Generated local abliterated.tools Root CA certificate");
                      announce("Generated local Root CA certificate");
                    } catch (e) {
                      if (mountedRef.current) {
                        pushToast("error", `CA generation failed: ${String(e)}`);
                      }
                    } finally {
                      if (mountedRef.current) {
                        setGeneratingCa(false);
                        restoreFocusSafe(
                          () => generateCaBtnRef.current,
                          () => searchInputRef.current,
                          { onlyIfDropped: true }
                        );
                      }
                    }
                  }}
                >
                  {generatingCa
                    ? "Generating…"
                    : caStatus?.exists
                      ? "Regenerate Local CA"
                      : "Generate Local CA"}
                </button>
                {caStatus?.exists && (
                  <>
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={async () => {
                        try {
                          const dest = await ipc.pickSaveCaCertPath();
                          if (!dest || !mountedRef.current) return;
                          const saved = await ipc.exportLocalCaCert(dest);
                          if (mountedRef.current) {
                            pushToast("success", `Exported Local Root CA to ${pathBasename(saved)}`);
                          }
                        } catch (err) {
                          if (mountedRef.current) {
                            pushToast("error", `Failed exporting CA certificate: ${String(err)}`);
                          }
                        }
                      }}
                    >
                      <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Export CA (.pem)</span>
                    </button>
                    <button
                      type="button"
                      className="pill-btn"
                      onClick={() => {
                        void copyTextToClipboard(caStatus.certPath).then((ok) => {
                          if (mountedRef.current) {
                            pushToast(ok ? "success" : "error", ok ? "Copied Local CA certificate path" : "Copy failed");
                          }
                        });
                      }}
                    >
                      <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Copy CA Path</span>
                    </button>
                    <button
                      type="button"
                      className="pill-btn"
                      title="Copy OS command to trust the Local Root CA for MITM inspection"
                      onClick={() => {
                        const isWin =
                          typeof navigator !== "undefined" &&
                          /win/i.test(navigator.platform || navigator.userAgent);
                        const trustCmd = isMacPlatform()
                          ? `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db "${caStatus.certPath}"`
                          : isWin
                            ? `certutil -user -addstore Root "${caStatus.certPath}"`
                            : `sudo cp "${caStatus.certPath}" /usr/local/share/ca-certificates/abliterated-local-ca.crt && sudo update-ca-certificates`;
                        void copyTextToClipboard(trustCmd).then((ok) => {
                          if (mountedRef.current) {
                            pushToast(ok ? "success" : "error", ok ? "Copied OS CA trust command" : "Copy failed");
                          }
                        });
                      }}
                    >
                      <Shield size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Copy Trust Cmd</span>
                    </button>
                    {caStatus.spkiSha256Pin && (
                      <button
                        type="button"
                        className="pill-btn"
                        title={`Copy Chromium SPKI pin (--ignore-certificate-errors-spki-list=${caStatus.spkiSha256Pin})`}
                        onClick={() => {
                          void copyTextToClipboard(`--ignore-certificate-errors-spki-list=${caStatus.spkiSha256Pin}`).then((ok) => {
                            if (mountedRef.current) {
                              pushToast(ok ? "success" : "error", ok ? "Copied Chromium SPKI pin flag" : "Copy failed");
                            }
                          });
                        }}
                      >
                        <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Copy SPKI Pin</span>
                      </button>
                    )}
                    <button
                      type="button"
                      className="pill-btn"
                      title="Copy curl --cacert & --proxy invocation for CLI testing through local MITM proxy"
                      onClick={() => {
                        const url = formatProxyUrlForShell(settings.proxyHost, settings.proxyPort);
                        const cmd = `curl --proxy "${url}" --cacert "${caStatus.certPath}" https://example.com`;
                        void copyTextToClipboard(cmd).then((ok) => {
                          if (mountedRef.current) {
                            pushToast(ok ? "success" : "error", ok ? "Copied curl --cacert command" : "Copy failed");
                          }
                        });
                      }}
                    >
                      <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Copy curl --cacert</span>
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="pill-btn"
                  onClick={() => {
                    const isWin =
                      typeof navigator !== "undefined" &&
                      /win/i.test(navigator.platform || navigator.userAgent);
                    const url = formatProxyUrlForShell(settings.proxyHost, settings.proxyPort);
                    const caPath = caStatus?.exists ? caStatus.certPath : "";
                    const cmd = isWin
                      ? caPath
                        ? `$env:HTTP_PROXY='${url}'; $env:HTTPS_PROXY='${url}'; $env:SSL_CERT_FILE='${caPath.replace(/'/g, "''")}'; $env:REQUESTS_CA_BUNDLE='${caPath.replace(/'/g, "''")}'; $env:NODE_EXTRA_CA_CERTS='${caPath.replace(/'/g, "''")}'`
                        : `$env:HTTP_PROXY='${url}'; $env:HTTPS_PROXY='${url}'`
                      : caPath
                        ? `export HTTP_PROXY='${url}' HTTPS_PROXY='${url}' SSL_CERT_FILE="${caPath}" REQUESTS_CA_BUNDLE="${caPath}" NODE_EXTRA_CA_CERTS="${caPath}"`
                        : `export HTTP_PROXY='${url}' HTTPS_PROXY='${url}'`;
                    void copyTextToClipboard(cmd).then((ok) => {
                      if (mountedRef.current) {
                        const msg = ok
                          ? isWin
                            ? "Copied PowerShell HTTP_PROXY + CA snippet"
                            : "Copied HTTP_PROXY + CA shell export"
                          : "Failed to copy proxy shell snippet to clipboard";
                        pushToast(ok ? "success" : "error", msg);
                        announce(msg, "verbose");
                      }
                    });
                  }}
                >
                  <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Copy Shell Proxy Export</span>
                </button>
              </div>
            </div>

            {/* Collapsible Upstream Proxy Pool & Proxy Lists (zero main-chrome clutter) */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <button
                ref={proxyPoolToggleBtnRef}
                type="button"
                aria-expanded={proxyPoolExpanded}
                aria-controls={proxyPoolExpanded ? "settings-proxy-pool-panel" : undefined}
                onClick={() => setProxyPoolExpanded((v) => !v)}
                style={{
                  background: "transparent",
                  border: "none",
                  padding: 0,
                  width: "100%",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  flexWrap: "wrap",
                  gap: 6,
                  textAlign: "left",
                  color: "var(--ink-primary)",
                }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                  {proxyPoolExpanded ? (
                    <ChevronDown size={13} aria-hidden="true" style={{ flexShrink: 0 }} />
                  ) : (
                    <ChevronRight size={13} aria-hidden="true" style={{ flexShrink: 0 }} />
                  )}
                  <span className="eyebrow">Upstream Proxy Pool &amp; Proxy Lists (HTTP / HTTPS / SOCKS5)</span>
                </span>
                <span
                  className="meta-chip"
                  style={{ flexShrink: 0 }}
                >
                  <span className={`status-dot ${proxyPool.strategy !== "off" && proxyPool.enabledCount > 0 ? "ok" : "muted"}`} aria-hidden="true" />
                  {proxyPool.strategy} · {proxyPool.enabledCount}/{proxyPool.total} active
                </span>
              </button>

              {proxyPoolExpanded && (
                <div
                  id="settings-proxy-pool-panel"
                  style={{ display: "flex", flexDirection: "column", gap: 10, paddingTop: 4 }}
                >
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", overflowWrap: "anywhere" }}>
                    Shared seamlessly across Repeater, Batch Fuzzer, <code>http_send_request</code>, <code>http_security_audit</code>, <code>web3_rpc_call</code>, and <code>headless_browser</code> (<code>proxy_mode: "proxy-pool"</code>). Credentials are masked in UI &amp; logs and dead proxies automatically fail over.
                  </div>

                  <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(160px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8, alignItems: "end" }}>
                    <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                      <span className="eyebrow">Rotation Strategy</span>
                      <Dropdown
                        ariaLabel="Upstream proxy rotation strategy"
                        value={proxyPool.strategy}
                        disabled={proxyPoolBusy}
                        onChange={(v) => {
                          const strat = v as ProxyRotationStrategy;
                          setProxyPoolBusy(true);
                          void setProxyPoolStrategy(strat)
                            .then((snap) => {
                              if (!mountedRef.current) return;
                              pushToast("success", `Proxy pool strategy set to ${snap.strategy}`);
                              announce(`Proxy pool strategy set to ${snap.strategy}`);
                            })
                            .catch((e) => {
                              if (mountedRef.current) pushToast("error", `Strategy update failed: ${String(e)}`);
                            })
                            .finally(() => {
                              if (mountedRef.current) setProxyPoolBusy(false);
                            });
                        }}
                        options={[
                          { value: "off", label: "Off (Direct / Local MITM)" },
                          { value: "round-robin", label: "Round-Robin (Rotate)" },
                          { value: "random", label: "Random" },
                          { value: "sticky", label: "Sticky (First Healthy)" },
                        ]}
                      />
                    </div>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                      <button
                        ref={probeProxyPoolBtnRef}
                        type="button"
                        className="pill-btn"
                        disabled={proxyPoolBusy || proxyPool.enabledCount === 0}
                        onClick={() => {
                          if (proxyPoolBusy) return;
                          setProxyPoolBusy(true);
                          void probeProxyPool()
                            .then((snap) => {
                              if (!mountedRef.current) return;
                              pushToast(
                                "info",
                                `Health check complete: ${snap.healthyCount}/${snap.enabledCount} reachable`
                              );
                              announce(`Proxy health check: ${snap.healthyCount} of ${snap.enabledCount} reachable`);
                            })
                            .catch((e) => {
                              if (mountedRef.current) pushToast("error", `Proxy probe failed: ${String(e)}`);
                            })
                            .finally(() => {
                              if (mountedRef.current) {
                                setProxyPoolBusy(false);
                                restoreFocusSafe(
                                  () => probeProxyPoolBtnRef.current,
                                  () => proxyPoolToggleBtnRef.current,
                                  { onlyIfDropped: true }
                                );
                              }
                            });
                        }}
                      >
                        <RefreshCw size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>{proxyPoolBusy ? "Probing…" : "Probe Health"}</span>
                      </button>
                      <button
                        ref={clearProxyPoolBtnRef}
                        type="button"
                        className="pill-btn danger"
                        disabled={proxyPoolBusy || proxyPool.total === 0}
                        aria-expanded={confirmClearProxyPool}
                        aria-controls={confirmClearProxyPool ? "settings-clear-proxy-pool-confirm" : undefined}
                        onClick={() => setConfirmClearProxyPool((v) => !v)}
                      >
                        <Trash2 size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                        <span>Clear Pool</span>
                      </button>
                    </div>
                  </div>

                  {confirmClearProxyPool && proxyPool.total > 0 && (
                    <div
                      id="settings-clear-proxy-pool-confirm"
                      role="alert"
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          e.nativeEvent.stopPropagation();
                          setConfirmClearProxyPool(false);
                          restoreFocusSafe(() => clearProxyPoolBtnRef.current, () => searchInputRef.current);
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
                        Remove all {proxyPool.total} proxies and reset rotation to Off?
                      </span>
                      <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
                        <button
                          type="button"
                          className="pill-btn"
                          autoFocus
                          disabled={proxyPoolBusy}
                          onClick={() => {
                            setConfirmClearProxyPool(false);
                            restoreFocusSafe(() => clearProxyPoolBtnRef.current, () => searchInputRef.current);
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="pill-btn danger"
                          disabled={proxyPoolBusy}
                          onClick={() => {
                            if (proxyPoolBusy) return;
                            setProxyPoolBusy(true);
                            setConfirmClearProxyPool(false);
                            void clearProxyPool()
                              .then(() => {
                                if (!mountedRef.current) return;
                                pushToast("success", "Cleared upstream proxy pool");
                                announce("Cleared upstream proxy pool");
                              })
                              .catch((e) => {
                                if (mountedRef.current) pushToast("error", `Clear failed: ${String(e)}`);
                              })
                              .finally(() => {
                                if (mountedRef.current) {
                                  setProxyPoolBusy(false);
                                  restoreFocusSafe(
                                    () => proxyPoolDraftRef.current,
                                    () => proxyPoolToggleBtnRef.current,
                                    { onlyIfDropped: true }
                                  );
                                }
                              });
                          }}
                        >
                          Confirm Clear
                        </button>
                      </div>
                    </div>
                  )}

                  <label style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                    <span className="eyebrow">Import Proxy List (1 per line: http://, socks5://, host:port, or host:port:user:pass)</span>
                    <textarea
                      ref={proxyPoolDraftRef}
                      className="field-input mono"
                      rows={3}
                      placeholder={"http://127.0.0.1:8080\nsocks5h://user:pass@10.0.0.5:1080\n192.168.1.20:3128:alice:secret"}
                      value={proxyPoolDraft}
                      onChange={(e) => setProxyPoolDraft(e.target.value)}
                      style={{
                        resize: "vertical",
                        fontSize: "var(--fs-xs)",
                        minHeight: "calc(64px * var(--ui-zoom, 1))",
                      }}
                    />
                  </label>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="pill-btn gold"
                      disabled={proxyPoolBusy || !proxyPoolDraft.trim()}
                      onClick={() => {
                        if (proxyPoolBusy || !proxyPoolDraft.trim()) return;
                        const prevTotal = useWorkbenchStore.getState().proxyPoolSnapshot?.total ?? 0;
                        setProxyPoolBusy(true);
                        void importProxyPoolList(proxyPoolDraft, false)
                          .then((snap) => {
                            if (!mountedRef.current) return;
                            const added = Math.max(0, snap.total - prevTotal);
                            if (added === 0) {
                              pushToast(
                                "info",
                                "No new valid proxies added — check format (http://, https://, socks5://) or duplicates."
                              );
                              announce("No new valid proxies added");
                              return;
                            }
                            setProxyPoolDraft("");
                            pushToast("success", `Imported ${added} proxies (${snap.total} total, strategy: ${snap.strategy})`);
                            announce(`Imported ${added} proxies, ${snap.total} total`);
                          })
                          .catch((e) => {
                            if (mountedRef.current) pushToast("error", `Import failed: ${String(e)}`);
                          })
                          .finally(() => {
                            if (mountedRef.current) {
                              setProxyPoolBusy(false);
                              restoreFocusSafe(
                                () => proxyPoolDraftRef.current,
                                () => proxyPoolToggleBtnRef.current,
                                { onlyIfDropped: true }
                              );
                            }
                          });
                      }}
                    >
                      <Plus size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Append Proxies</span>
                    </button>
                    {confirmReplaceProxyPool && proxyPool.total > 0 ? (
                      <div
                        role="alertdialog"
                        aria-label={`Confirm replace ${proxyPool.total} existing proxies`}
                        onKeyDown={(e) => {
                          if (e.key === "Escape") {
                            e.preventDefault();
                            e.stopPropagation();
                            setConfirmReplaceProxyPool(false);
                          }
                        }}
                        style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                      >
                        <span style={{ fontSize: "var(--fs-xs)", color: "var(--sev-high)" }}>
                          Replace {proxyPool.total} existing prox{proxyPool.total === 1 ? "y" : "ies"}?
                        </span>
                        <button
                          type="button"
                          className="pill-btn"
                          autoFocus
                          onClick={() => setConfirmReplaceProxyPool(false)}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="pill-btn danger"
                          disabled={proxyPoolBusy || !proxyPoolDraft.trim()}
                          onClick={() => {
                            if (proxyPoolBusy || !proxyPoolDraft.trim()) return;
                            setConfirmReplaceProxyPool(false);
                            setProxyPoolBusy(true);
                            void importProxyPoolList(proxyPoolDraft, true)
                              .then((snap) => {
                                if (!mountedRef.current) return;
                                if (snap.total === 0) {
                                  pushToast(
                                    "error",
                                    "No valid proxy URLs parsed — draft preserved (use http://, https://, or socks5://)."
                                  );
                                  announce("No valid proxy URLs parsed");
                                  return;
                                }
                                setProxyPoolDraft("");
                                pushToast("success", `Replaced proxy list (${snap.total} total, strategy: ${snap.strategy})`);
                                announce(`Replaced proxy list, ${snap.total} total`);
                              })
                              .catch((e) => {
                                if (mountedRef.current) pushToast("error", `Replace failed: ${String(e)}`);
                              })
                              .finally(() => {
                                if (mountedRef.current) {
                                  setProxyPoolBusy(false);
                                  restoreFocusSafe(
                                    () => proxyPoolDraftRef.current,
                                    () => proxyPoolToggleBtnRef.current,
                                    { onlyIfDropped: true }
                                  );
                                }
                              });
                          }}
                        >
                          Confirm Replace
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        className="pill-btn"
                        disabled={proxyPoolBusy || !proxyPoolDraft.trim()}
                        onClick={() => {
                          if (proxyPoolBusy || !proxyPoolDraft.trim()) return;
                          if (proxyPool.total > 0) {
                            setConfirmReplaceProxyPool(true);
                            return;
                          }
                          setProxyPoolBusy(true);
                          void importProxyPoolList(proxyPoolDraft, true)
                            .then((snap) => {
                              if (!mountedRef.current) return;
                              if (snap.total === 0) {
                                pushToast(
                                  "error",
                                  "No valid proxy URLs parsed — draft preserved (use http://, https://, or socks5://)."
                                );
                                announce("No valid proxy URLs parsed");
                                return;
                              }
                              setProxyPoolDraft("");
                              pushToast("success", `Replaced proxy list (${snap.total} total, strategy: ${snap.strategy})`);
                              announce(`Replaced proxy list, ${snap.total} total`);
                            })
                            .catch((e) => {
                              if (mountedRef.current) pushToast("error", `Replace failed: ${String(e)}`);
                            })
                            .finally(() => {
                              if (mountedRef.current) {
                                setProxyPoolBusy(false);
                                restoreFocusSafe(
                                  () => proxyPoolDraftRef.current,
                                  () => proxyPoolToggleBtnRef.current,
                                  { onlyIfDropped: true }
                                );
                              }
                            });
                        }}
                      >
                        <span>Replace Pool</span>
                      </button>
                    )}
                  </div>

                  {Array.isArray(proxyPool?.entries) && proxyPool.entries.length > 0 && (
                    <div
                      role="region"
                      aria-label="Configured upstream proxies"
                      tabIndex={0}
                      style={{
                        maxHeight: "calc(196px * var(--ui-zoom, 1))",
                        overflowY: "auto",
                        display: "flex",
                        flexDirection: "column",
                        gap: 4,
                        padding: 2,
                      }}
                    >
                      {proxyPool.entries.map((px) => (
                        <div
                          key={px.id}
                          style={{
                            padding: "6px 8px",
                            borderRadius: 4,
                            background: "var(--bg-canvas)",
                            border: "1px solid var(--border-hairline)",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            flexWrap: "wrap",
                            gap: 6,
                          }}
                        >
                          <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0, flex: "1 1 calc(180px * var(--ui-zoom, 1))" }}>
                            <span
                              className="mono"
                              style={{
                                fontSize: "var(--fs-xs)",
                                color: px.enabled ? "var(--ink-primary)" : "var(--ink-muted)",
                                textDecoration: px.enabled ? "none" : "line-through",
                                overflowWrap: "anywhere",
                              }}
                            >
                              {px.maskedUrl}
                            </span>
                            <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", overflowWrap: "anywhere" }}>
                              {px.healthy === true
                                ? `Healthy (${px.latencyMs ?? 0}ms)`
                                : px.healthy === false
                                  ? `Unhealthy${px.lastError ? `: ${px.lastError}` : ""}`
                                  : "Unprobed"}
                              {` · ok ${px.successCount} / fail ${px.failureCount}`}
                            </span>
                          </div>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                            <button
                              ref={(el) => {
                                proxyPoolEntryBtnRefs.current[px.id] = el;
                              }}
                              type="button"
                              className="pill-btn"
                              disabled={proxyPoolBusy}
                              aria-pressed={px.enabled}
                              aria-label={`${px.enabled ? "Disable" : "Enable"} proxy ${px.maskedUrl}`}
                              onClick={() => {
                                setProxyPoolBusy(true);
                                void setProxyPoolEntryEnabled(px.id, !px.enabled)
                                  .then(() => {
                                    if (!mountedRef.current) return;
                                    announce(`${px.maskedUrl} ${px.enabled ? "disabled" : "enabled"}`, "verbose");
                                  })
                                  .catch((e) => {
                                    if (mountedRef.current) pushToast("error", `Proxy toggle failed: ${String(e)}`);
                                  })
                                  .finally(() => {
                                    if (mountedRef.current) {
                                      setProxyPoolBusy(false);
                                      restoreFocusSafe(
                                        () => proxyPoolEntryBtnRefs.current[px.id],
                                        () => proxyPoolToggleBtnRef.current,
                                        { onlyIfDropped: true }
                                      );
                                    }
                                  });
                              }}
                            >
                              {px.enabled ? "Enabled" : "Disabled"}
                            </button>
                            <button
                              type="button"
                              className="icon-btn"
                              disabled={proxyPoolBusy}
                              aria-label={`Remove proxy ${px.maskedUrl}`}
                              title={`Remove ${px.maskedUrl} from pool`}
                              onClick={() => {
                                setProxyPoolBusy(true);
                                void removeProxyPoolEntry(px.id)
                                  .then(() => {
                                    if (!mountedRef.current) return;
                                    pushToast("info", `Removed ${px.maskedUrl}`);
                                    announce(`Removed proxy ${px.maskedUrl}`, "verbose");
                                  })
                                  .catch((e) => {
                                    if (mountedRef.current) pushToast("error", `Remove failed: ${String(e)}`);
                                  })
                                  .finally(() => {
                                    if (mountedRef.current) {
                                      setProxyPoolBusy(false);
                                      restoreFocusSafe(
                                        () => proxyPoolDraftRef.current,
                                        () => proxyPoolToggleBtnRef.current,
                                        { onlyIfDropped: true }
                                      );
                                    }
                                  });
                              }}
                            >
                              <Trash2 size={11} aria-hidden="true" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* 11. CUSTOM KEYBINDINGS REMAPPER */}
        {section === "keybindings" && (
          <div id="settings-anchor-keybindings" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <div style={{ minWidth: 0 }}>
                <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                  Keyboard Shortcuts &amp; Custom Remapper
                </h2>
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                  Click &ldquo;Record&rdquo; and press any {modKey("Key")} or {isMacPlatform() ? "⌥Key" : "Alt+Key"} combination. Persisted across macOS and Windows.
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                {customBindingCount > 0 && (
                  <span className="meta-chip">{customBindingCount} custom</span>
                )}
                <button
                  ref={resetKeybindingsBtnRef}
                  type="button"
                  className={`pill-btn ${isConfirmingResetKb ? "gold-outline" : ""}`}
                  aria-expanded={isConfirmingResetKb}
                  aria-controls={isConfirmingResetKb ? "settings-reset-kb-confirm" : undefined}
                  disabled={customBindingCount === 0}
                  onClick={() => setConfirmResetKeybindings((v) => !v)}
                >
                  Reset All Defaults
                </button>
              </div>
            </div>

            {isConfirmingResetKb && (
              <div
                id="settings-reset-kb-confirm"
                role="alert"
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    e.nativeEvent.stopPropagation();
                    setConfirmResetKeybindings(false);
                    restoreFocusSafe(() => resetKeybindingsBtnRef.current, () => searchInputRef.current);
                  }
                }}
                style={{
                  padding: "8px 10px",
                  borderRadius: 6,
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
                  Reset all <strong>{customBindingCount}</strong> custom keyboard shortcut{customBindingCount === 1 ? "" : "s"} back to defaults?
                </span>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                  <button
                    type="button"
                    className="pill-btn"
                    autoFocus
                    onClick={() => {
                      setConfirmResetKeybindings(false);
                      restoreFocusSafe(() => resetKeybindingsBtnRef.current, () => searchInputRef.current);
                    }}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="pill-btn danger"
                    onClick={() => {
                      setConfirmResetKeybindings(false);
                      updateSettings({ keybindingOverrides: {} });
                      setRecordingActionId(null);
                      pushToast("info", "Reset all keyboard shortcuts to defaults");
                      announce("Reset all keyboard shortcuts to defaults");
                      restoreFocusSafe(
                        () => {
                          const firstId = DEFAULT_KEYBINDINGS[0]?.id;
                          return firstId ? recordBtnRefs.current[firstId] : null;
                        },
                        () => searchInputRef.current
                      );
                    }}
                  >
                    Reset Defaults
                  </button>
                </div>
              </div>
            )}

            {Object.keys(keybindingConflicts).length > 0 && (
              <div
                role="alert"
                style={{
                  padding: "7px 10px",
                  borderRadius: 5,
                  background: "color-mix(in srgb, var(--sev-medium) 12%, var(--bg-elevated))",
                  border: "1px solid color-mix(in srgb, var(--sev-medium) 42%, transparent)",
                  fontSize: "var(--fs-xs)",
                  color: "var(--ink-primary)",
                }}
              >
                Shortcut conflict detected: multiple actions share the same key chord. Rebind or reset highlighted rows below.
              </div>
            )}

            <div
              className="ide-table-wrap"
              tabIndex={0}
              role="region"
              aria-label="Customizable keyboard shortcuts"
            >
              <table
                className="ide-table mono"
                aria-label="Customizable keyboard shortcuts"
                style={{ fontSize: "var(--fs-xs)" }}
              >
                <thead>
                  <tr>
                    <th scope="col">Action</th>
                    <th scope="col">Group</th>
                    <th scope="col">Shortcut</th>
                    <th scope="col" style={{ textAlign: "right" }}>Customize</th>
                  </tr>
                </thead>
                <tbody>
                  {DEFAULT_KEYBINDINGS.map((def) => {
                    const effectiveChord = resolveChord(def.id, cleanOverrides);
                    const isCustom = effectiveChord !== def.defaultChord;
                    const conflicting = keybindingConflicts[def.id];
                    const reservedConflict = findReservedChordConflict(effectiveChord);
                    const conflictLabels = conflicting
                      ? conflicting
                          .map((cid) => DEFAULT_KEYBINDINGS.find((d) => d.id === cid)?.label ?? cid)
                          .join(", ")
                      : "";
                    const isRecording = recordingActionId === def.id;
                    return (
                      <tr key={def.id}>
                        <td style={{ color: "var(--ink-primary)", fontFamily: "var(--font-ui)" }}>
                          {def.label}
                        </td>
                        <td style={{ color: "var(--ink-muted)", whiteSpace: "nowrap" }}>{def.category}</td>
                        <td style={{ whiteSpace: "nowrap" }}>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                            <span style={{ color: conflicting ? "var(--sev-critical)" : reservedConflict ? "var(--sev-medium)" : "var(--accent-gold)", fontWeight: 600 }}>
                              {formatChordForDisplay(effectiveChord)}
                            </span>
                            {conflicting && (
                              <span
                                className="sev-badge sev-critical"
                                title={`Conflicts with: ${conflictLabels}`}
                                aria-label={`Shortcut conflict with ${conflictLabels}`}
                              >
                                CONFLICT
                              </span>
                            )}
                            {!conflicting && reservedConflict && (
                              <span
                                className="sev-badge sev-medium"
                                title={`Overrides built-in shortcut: ${reservedConflict}`}
                                aria-label={`Overrides built-in ${reservedConflict}`}
                              >
                                OVERRIDES
                              </span>
                            )}
                            {isCustom && !conflicting && !reservedConflict && <span className="meta-chip">Custom</span>}
                          </div>
                        </td>
                        <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                            {isRecording ? (
                              <button
                                type="button"
                                autoFocus
                                data-recording-keybinding="true"
                                className="pill-btn gold"
                                aria-label={`Recording shortcut for ${def.label}. Press a key chord, Tab to move away, or Escape to cancel`}
                                onBlur={() => setRecordingActionId(null)}
                                onKeyDown={(e) => {
                                  // Never trap plain Tab / Shift+Tab navigation (WCAG 2.1.2)
                                  if (e.key === "Tab" && !e.metaKey && !e.ctrlKey && !e.altKey) {
                                    setRecordingActionId(null);
                                    return;
                                  }
                                  e.preventDefault();
                                  e.stopPropagation();
                                  e.nativeEvent.stopPropagation();
                                  if (e.key === "Escape") {
                                    setRecordingActionId(null);
                                    restoreFocusSafe(() => recordBtnRefs.current[def.id], () => searchInputRef.current);
                                    return;
                                  }
                                  // Ignore bare modifier presses silently while user holds ⌘/Ctrl/Alt/Shift
                                  if (MODIFIER_ONLY_KEYS.has(e.key)) {
                                    return;
                                  }
                                  const captured = chordFromKeyboardEvent(e.nativeEvent);
                                  if (!captured) {
                                    pushToast(
                                      "info",
                                      `Include ${isMacPlatform() ? "⌘ or ⌥ (Option)" : "Ctrl or Alt"} with a key (Esc to cancel)`
                                    );
                                    return;
                                  }
                                  setKeybindingOverride(def.id, captured);
                                  setRecordingActionId(null);
                                  announce(`Bound ${def.label} to ${formatChordForDisplay(captured)}`);
                                  restoreFocusSafe(() => recordBtnRefs.current[def.id], () => searchInputRef.current);
                                }}
                              >
                                Press keys… (Esc)
                              </button>
                            ) : (
                              <button
                                ref={(el) => {
                                  recordBtnRefs.current[def.id] = el;
                                }}
                                type="button"
                                className="pill-btn"
                                aria-label={`Record custom shortcut for ${def.label}`}
                                onClick={() => setRecordingActionId(def.id)}
                              >
                                Record
                              </button>
                            )}
                            {isCustom && (
                              <button
                                type="button"
                                className="pill-btn"
                                aria-label={`Reset ${def.label} shortcut to default`}
                                onClick={() => {
                                  setKeybindingOverride(def.id, null);
                                  announce(`Reset ${def.label} to ${formatChordForDisplay(def.defaultChord)}`);
                                  restoreFocusSafe(() => recordBtnRefs.current[def.id], () => searchInputRef.current);
                                }}
                              >
                                Reset
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* 9. WORKSPACE SESSIONS & SANITIZED BUNDLES — merged under Keybindings & Data */}
        {section === "keybindings" && (
          <div id="settings-anchor-sessions" style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 18, paddingTop: 16, borderTop: "1px solid var(--border-hairline)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <div style={{ minWidth: 0 }}>
                <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                  Sessions &amp; Data
                </h2>
              </div>
              <div style={{ display: "flex", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
                <button
                  ref={saveSnapshotBtnRef}
                  type="button"
                  className="pill-btn"
                  disabled={!workspaceRoot || savingSnapshot}
                  onClick={() => void handleSaveCurrentSnapshot()}
                >
                  {savingSnapshot ? "Saving…" : "Save Current Snapshot"}
                </button>
                <button
                  ref={sessionsRefreshBtnRef}
                  type="button"
                  className="pill-btn gold-outline"
                  disabled={sessionsLoading}
                  onClick={() => void loadWorkspaceSessions(undefined, true)}
                >
                  <RefreshCw size={11} aria-hidden="true" className={sessionsLoading ? "spin" : ""} style={{ flexShrink: 0 }} />
                  <span>Refresh</span>
                </button>
              </div>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {sessionsLoading && sessions.length === 0 ? (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: 10 }}>
                  Loading saved workspace sessions…
                </div>
              ) : sessions.length === 0 ? (
                <div role="status" className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", padding: 10 }}>
                  No saved snapshots yet. Click &ldquo;Save Current Snapshot&rdquo; to persist your active workspace session.
                </div>
              ) : (
                sessions.map((s, sIdx) => {
                  const isActive = s.workspaceRoot === workspaceRoot;
                  const isSwitching = switchingSessionRoot === s.workspaceRoot;
                  return (
                    <div
                      key={s.workspaceRoot}
                      style={{
                        padding: 10,
                        borderRadius: 6,
                        background: "var(--bg-surface)",
                        border: `1px solid ${isActive ? "var(--accent-gold-edge)" : "var(--border-hairline)"}`,
                        display: "flex",
                        flexDirection: "column",
                        gap: 6,
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0, flex: "1 1 min(calc(180px * var(--ui-zoom, 1)), 100%)" }}>
                          <strong
                            title={s.engagementName}
                            style={{
                              fontSize: "var(--fs-sm)",
                              color: "var(--ink-primary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {s.engagementName}
                          </strong>
                          {isActive && (
                            <span className="meta-chip" style={{ flexShrink: 0 }}>
                              <span className="status-dot ok" aria-hidden="true" />
                              Active
                            </span>
                          )}
                        </div>
                        <div style={{ display: "flex", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
                          {!isActive && (
                            <button
                              ref={(el) => {
                                switchSessionBtnRefs.current[s.workspaceRoot] = el;
                              }}
                              type="button"
                              className="pill-btn gold-outline"
                              aria-label={`Switch to workspace ${s.engagementName}`}
                              disabled={switchingSessionRoot !== null}
                              onClick={() => void handleSwitchSession(s.workspaceRoot)}
                            >
                              <FolderOpen size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                              <span>{isSwitching ? "Switching…" : "Switch"}</span>
                            </button>
                          )}
                          <button
                            ref={(el) => {
                              exportSessionDiskBtnRefs.current[s.workspaceRoot] = el;
                            }}
                            type="button"
                            className="pill-btn"
                            aria-label={`Export session bundle for ${s.engagementName}`}
                            disabled={exportingSessionRoot !== null}
                            onClick={() => void handleExportSessionBundle(s.workspaceRoot, true)}
                            title="Export sanitized JSON bundle to disk"
                          >
                            <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>{exportingSessionRoot === s.workspaceRoot ? "Exporting…" : "Export .json"}</span>
                          </button>
                          <button
                            ref={(el) => {
                              exportSessionCopyBtnRefs.current[s.workspaceRoot] = el;
                            }}
                            type="button"
                            className="pill-btn"
                            aria-label={`Copy session bundle for ${s.engagementName}`}
                            disabled={exportingSessionRoot !== null}
                            onClick={() => void handleExportSessionBundle(s.workspaceRoot, false)}
                            title="Copy sanitized JSON bundle to clipboard"
                          >
                            <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                            <span>Copy</span>
                          </button>
                          <button
                            ref={(el) => {
                              deleteSessionBtnRefs.current[s.workspaceRoot] = el;
                            }}
                            type="button"
                            className={`icon-btn ${pendingDeleteSession === s.workspaceRoot ? "active" : ""}`}
                            disabled={switchingSessionRoot !== null || deletingSessionRoot !== null}
                            aria-expanded={pendingDeleteSession === s.workspaceRoot}
                            aria-controls={pendingDeleteSession === s.workspaceRoot ? `settings-rm-session-${sIdx}` : undefined}
                            aria-label={`Remove saved session for ${s.engagementName}`}
                            title="Remove saved SQLite snapshot (keeps disk files)"
                            onClick={() =>
                              setPendingDeleteSession((cur) => (cur === s.workspaceRoot ? null : s.workspaceRoot))
                            }
                          >
                            <Trash2 size={11} aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                      <div
                        className="mono"
                        title={s.workspaceRoot}
                        style={{
                          fontSize: "var(--fs-xs)",
                          color: "var(--ink-secondary)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {s.workspaceRoot}
                      </div>
                      <div className="mono" style={{ display: "flex", gap: 12, flexWrap: "wrap", fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                        <span>{s.threadCount} thread{s.threadCount === 1 ? "" : "s"}</span>
                        <span>{s.findingCount} finding{s.findingCount === 1 ? "" : "s"}</span>
                        <span>{s.scopeRuleCount} rule{s.scopeRuleCount === 1 ? "" : "s"}</span>
                        <span>Updated {s.updatedAt.slice(0, 19).replace("T", " ")}</span>
                      </div>
                      {pendingDeleteSession === s.workspaceRoot && (
                        <div
                          id={`settings-rm-session-${sIdx}`}
                          role="alert"
                          onKeyDown={(e) => {
                            if (e.key === "Escape") {
                              e.preventDefault();
                              e.stopPropagation();
                              e.nativeEvent.stopPropagation();
                              setPendingDeleteSession(null);
                              restoreFocusSafe(
                                () => deleteSessionBtnRefs.current[s.workspaceRoot],
                                () => storageRefreshBtnRef.current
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
                          <span style={{ color: "var(--ink-primary)", overflowWrap: "anywhere" }}>
                            Remove saved SQLite snapshot for <strong>{s.engagementName}</strong>? (Project files on disk are not affected.)
                          </span>
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                            <button
                              type="button"
                              className="pill-btn"
                              autoFocus
                              onClick={() => {
                                setPendingDeleteSession(null);
                                restoreFocusSafe(
                                  () => deleteSessionBtnRefs.current[s.workspaceRoot],
                                  () => storageRefreshBtnRef.current
                                );
                              }}
                            >
                              Cancel
                            </button>
                            <button
                              type="button"
                              className="pill-btn danger"
                              disabled={switchingSessionRoot !== null || deletingSessionRoot !== null}
                              onClick={() => void handleDeleteSavedSession(s.workspaceRoot)}
                            >
                              {deletingSessionRoot === s.workspaceRoot ? "Removing…" : "Remove Snapshot"}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>

            {/* Storage, Cache & Data Hygiene Dashboard */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 9,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow">Storage, Cache &amp; Log Hygiene</div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                    Monitor local SQLite + WAL disk footprint, prune old file checkpoints, compact storage, and clear session telemetry buffers.
                  </div>
                </div>
                <button
                  ref={storageRefreshBtnRef}
                  type="button"
                  className="pill-btn"
                  disabled={storageBusy}
                  onClick={() => void loadStorageStats(undefined, { manual: true })}
                >
                  <RefreshCw size={10} aria-hidden="true" className={storageBusy ? "spin" : ""} style={{ flexShrink: 0 }} />
                  <span>{storageBusy ? "Refreshing…" : "Refresh Stats"}</span>
                </button>
              </div>

              <div
                className="mono"
                aria-busy={storageBusy}
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(132px * var(--ui-zoom, 1)), 100%), 1fr))",
                  gap: 6,
                }}
              >
                <div style={{ padding: "6px 8px", borderRadius: 4, background: "var(--bg-canvas)", border: "1px solid var(--border-hairline)", minWidth: 0, overflowWrap: "anywhere" }}>
                  <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>SQLITE + WAL DISK</div>
                  <div style={{ fontSize: "var(--fs-sm)", fontWeight: 700, color: "var(--ink-primary)", marginTop: 2 }}>
                    {storageStats ? formatBytes(storageStats.totalDiskBytes) : "—"}
                  </div>
                  {storageStats && (
                    <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      DB {formatBytes(storageStats.dbBytes)} · WAL {formatBytes(storageStats.walBytes)}
                    </div>
                  )}
                </div>
                <div style={{ padding: "6px 8px", borderRadius: 4, background: "var(--bg-canvas)", border: "1px solid var(--border-hairline)", minWidth: 0, overflowWrap: "anywhere" }}>
                  <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>CHECKPOINTS</div>
                  <div style={{ fontSize: "var(--fs-sm)", fontWeight: 700, color: "var(--ink-primary)", marginTop: 2 }}>
                    {storageStats ? `${storageStats.checkpointCount} (${storageStats.revertedCheckpointCount} rev)` : "—"}
                  </div>
                  {storageStats && (
                    <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      Payload {formatBytes(storageStats.checkpointPayloadBytes)}
                    </div>
                  )}
                </div>
                <div style={{ padding: "6px 8px", borderRadius: 4, background: "var(--bg-canvas)", border: "1px solid var(--border-hairline)", minWidth: 0, overflowWrap: "anywhere" }}>
                  <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>PERSISTED DATA</div>
                  <div style={{ fontSize: "var(--fs-sm)", fontWeight: 700, color: "var(--ink-primary)", marginTop: 2 }}>
                    {storageStats
                      ? `${storageStats.totalThreads}t · ${storageStats.totalSwarmSessions}sw · ${storageStats.totalFindings}f`
                      : "—"}
                  </div>
                  {storageStats && (
                    <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      Snapshots {formatBytes(storageStats.snapshotPayloadBytes)}
                    </div>
                  )}
                </div>
                <div style={{ padding: "6px 8px", borderRadius: 4, background: "var(--bg-canvas)", border: "1px solid var(--border-hairline)", minWidth: 0, overflowWrap: "anywhere" }}>
                  <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>SESSION BUFFERS</div>
                  <div style={{ fontSize: "var(--fs-sm)", fontWeight: 700, color: "var(--ink-primary)", marginTop: 2 }}>
                    {httpRecords.length} HTTP · {auditLogs.length} Logs
                  </div>
                  <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                    {Object.values(remoteModelsByProvider).reduce((n, list) => n + list.length, 0)} cached models
                  </div>
                </div>
              </div>

              {storageStats?.dbPath && (
                <div
                  className="mono"
                  title={storageStats.dbPath}
                  style={{
                    fontSize: "var(--fs-2xs)",
                    color: "var(--ink-muted)",
                    overflowWrap: "anywhere",
                    wordBreak: "break-all",
                  }}
                >
                  DB Path: {storageStats.dbPath}
                </div>
              )}

              {pendingHygieneAction && (
                <div
                  id="settings-hygiene-confirm"
                  role="alert"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      const prev = pendingHygieneAction;
                      setPendingHygieneAction(null);
                      setPruneAllWorkspaces(false);
                      restoreFocusSafe(() => hygieneBtnRefs.current[prev], () => storageRefreshBtnRef.current);
                    }
                  }}
                  style={{
                    padding: "7px 9px",
                    borderRadius: 5,
                    background: "color-mix(in srgb, var(--sev-critical) 12%, var(--bg-elevated))",
                    border: "1px solid color-mix(in srgb, var(--sev-critical) 40%, transparent)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                    fontSize: "var(--fs-xs)",
                  }}
                >
                  <span style={{ color: "var(--ink-primary)", minWidth: 0, overflowWrap: "anywhere" }}>
                    {pendingHygieneAction === "prune-reverted" &&
                      (pruneAllWorkspaces || !workspaceRoot
                        ? "Permanently prune all reverted file checkpoints across ALL workspaces in local SQLite?"
                        : "Permanently prune all reverted file checkpoints in the active workspace?")}
                    {pendingHygieneAction === "keep-30" &&
                      (pruneAllWorkspaces || !workspaceRoot
                        ? "Permanently prune older file checkpoints across ALL workspaces, keeping only the latest 30?"
                        : "Permanently prune older file checkpoints in the active workspace, keeping only the latest 30?")}
                    {pendingHygieneAction === "clear-http" &&
                      `Clear all ${httpRecords.length} captured HTTP buffer record${httpRecords.length === 1 ? "" : "s"}?`}
                    {pendingHygieneAction === "clear-audit" &&
                      `Clear all ${auditLogs.length} session audit log entr${auditLogs.length === 1 ? "y" : "ies"}?`}
                  </span>
                  <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", flexShrink: 0, alignItems: "center" }}>
                    {(pendingHygieneAction === "prune-reverted" || pendingHygieneAction === "keep-30") && workspaceRoot && (
                      <label style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: "var(--fs-2xs)", color: "var(--ink-secondary)", cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          checked={pruneAllWorkspaces}
                          onChange={(e) => setPruneAllWorkspaces(e.target.checked)}
                        />
                        <span>All Workspaces</span>
                      </label>
                    )}
                    <button
                      type="button"
                      autoFocus
                      className="pill-btn"
                      onClick={() => {
                        const prev = pendingHygieneAction;
                        setPendingHygieneAction(null);
                        setPruneAllWorkspaces(false);
                        restoreFocusSafe(() => hygieneBtnRefs.current[prev], () => storageRefreshBtnRef.current);
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn danger"
                      disabled={storageBusy}
                      onClick={async () => {
                        const act = pendingHygieneAction;
                        const allWs = pruneAllWorkspaces;
                        setPendingHygieneAction(null);
                        setPruneAllWorkspaces(false);
                        if (act === "prune-reverted") {
                          await handlePruneCheckpoints(0, true, allWs);
                        } else if (act === "keep-30") {
                          await handlePruneCheckpoints(30, false, allWs);
                        } else if (act === "clear-http") {
                          clearHttpRecords();
                          announce("Cleared HTTP capture buffer");
                          restoreFocusSafe(() => storageRefreshBtnRef.current, () => searchInputRef.current);
                        } else if (act === "clear-audit") {
                          clearAuditLogs();
                          announce("Cleared session audit logs");
                          restoreFocusSafe(() => storageRefreshBtnRef.current, () => searchInputRef.current);
                        }
                      }}
                    >
                      Confirm
                    </button>
                  </div>
                </div>
              )}

              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <button
                  ref={compactStorageBtnRef}
                  type="button"
                  className="pill-btn gold-outline"
                  disabled={storageBusy || !storageStats}
                  onClick={() => void handleCompactStorage()}
                  title="Compact local database and reclaim disk space"
                >
                  <Database size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Compact Database</span>
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  disabled={storageBusy || !storageStats}
                  title="Write a consistent local database backup (.db)"
                  onClick={async () => {
                    if (storageBusyRef.current || storageBusy) return;
                    storageBusyRef.current = true;
                    setStorageBusy(true);
                    try {
                      const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
                      const dest = await ipc.pickSaveReportPath(
                        `abliterated-backup-${stamp}.db`,
                        "Save Database Backup"
                      );
                      if (!dest) return;
                      const bytes = await ipc.backupDatabase(dest);
                      if (mountedRef.current) {
                        pushToast("success", `Saved database backup (${formatBytes(bytes)})`);
                      }
                    } catch (err) {
                      if (mountedRef.current) {
                        pushToast("error", `Database backup failed: ${String(err)}`);
                      }
                    } finally {
                      storageBusyRef.current = false;
                      if (mountedRef.current) setStorageBusy(false);
                    }
                  }}
                >
                  <Database size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Back Up Database…</span>
                </button>
                {confirmQuarantineDb ? (
                  <span
                    role="alertdialog"
                    aria-label="Confirm quarantine and reset SQLite database"
                    onKeyDown={(e) => {
                      if (e.key === "Escape") {
                        e.preventDefault();
                        e.stopPropagation();
                        setConfirmQuarantineDb(false);
                      }
                    }}
                    style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                  >
                    <button
                      type="button"
                      className="pill-btn"
                      autoFocus
                      disabled={storageBusy}
                      onClick={() => setConfirmQuarantineDb(false)}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn danger"
                      disabled={storageBusy}
                      onClick={async () => {
                        if (storageBusyRef.current || storageBusy) return;
                        setConfirmQuarantineDb(false);
                        storageBusyRef.current = true;
                        setStorageBusy(true);
                        try {
                          const qPath = await ipc.quarantineAndReinitDatabase();
                          const st = useWorkbenchStore.getState();
                          useWorkbenchStore.setState({
                            sqliteCorruptColumns: [],
                            pendingEditorDrafts: [],
                            checkpoints: [],
                            turnCheckpointsByThread: {},
                            hydratedWorkspaceRoot: st.workspaceRoot || null,
                          });
                          await st.refreshDbHealth();
                          if (st.workspaceRoot) {
                            await st.persistToSqlite().catch(() => false);
                          }
                          await st.refreshWorkspaceCatalog();
                          await loadWorkspaceSessions();
                          const refreshedStats = await ipc.getStorageStats().catch(() => null);
                          if (mountedRef.current && refreshedStats) {
                            setStorageStats(refreshedStats);
                          }
                          if (mountedRef.current) {
                            pushToast("success", `Quarantined DB to ${qPath.split(/[\\/]/).pop()} and initialized fresh SQLite cleanly`);
                          }
                        } catch (err) {
                          void useWorkbenchStore.getState().refreshDbHealth();
                          if (mountedRef.current) {
                            pushToast("error", `DB quarantine failed: ${String(err)}`);
                          }
                        } finally {
                          storageBusyRef.current = false;
                          if (mountedRef.current) setStorageBusy(false);
                        }
                      }}
                    >
                      Confirm Quarantine &amp; Reset
                    </button>
                  </span>
                ) : (
                  <button
                    type="button"
                    className="pill-btn"
                    disabled={storageBusy}
                    title="Emergency recovery: quarantine corrupt SQLite DB to .corrupt-<timestamp> and reinitialize fresh DB live"
                    onClick={() => setConfirmQuarantineDb(true)}
                  >
                    <span>Quarantine &amp; Re-init DB</span>
                  </button>
                )}
                <button
                  ref={(el) => {
                    hygieneBtnRefs.current["prune-reverted"] = el;
                  }}
                  type="button"
                  className="pill-btn"
                  aria-expanded={pendingHygieneAction === "prune-reverted"}
                  aria-controls={pendingHygieneAction === "prune-reverted" ? "settings-hygiene-confirm" : undefined}
                  disabled={storageBusy || !storageStats || storageStats.revertedCheckpointCount === 0}
                  onClick={() =>
                    setPendingHygieneAction((cur) => (cur === "prune-reverted" ? null : "prune-reverted"))
                  }
                >
                  <span>Prune Reverted Checkpoints</span>
                </button>
                <button
                  ref={(el) => {
                    hygieneBtnRefs.current["keep-30"] = el;
                  }}
                  type="button"
                  className="pill-btn"
                  aria-expanded={pendingHygieneAction === "keep-30"}
                  aria-controls={pendingHygieneAction === "keep-30" ? "settings-hygiene-confirm" : undefined}
                  disabled={storageBusy || !storageStats || storageStats.checkpointCount <= 30}
                  onClick={() =>
                    setPendingHygieneAction((cur) => (cur === "keep-30" ? null : "keep-30"))
                  }
                >
                  <span>Keep Latest 30 Checkpoints</span>
                </button>
                <button
                  ref={(el) => {
                    hygieneBtnRefs.current["clear-http"] = el;
                  }}
                  type="button"
                  className="pill-btn"
                  aria-expanded={pendingHygieneAction === "clear-http"}
                  aria-controls={pendingHygieneAction === "clear-http" ? "settings-hygiene-confirm" : undefined}
                  disabled={httpRecords.length === 0}
                  onClick={() =>
                    setPendingHygieneAction((cur) => (cur === "clear-http" ? null : "clear-http"))
                  }
                >
                  <span>Clear HTTP Buffer ({httpRecords.length})</span>
                </button>
                <button
                  ref={(el) => {
                    hygieneBtnRefs.current["clear-audit"] = el;
                  }}
                  type="button"
                  className="pill-btn"
                  aria-expanded={pendingHygieneAction === "clear-audit"}
                  aria-controls={pendingHygieneAction === "clear-audit" ? "settings-hygiene-confirm" : undefined}
                  disabled={auditLogs.length === 0}
                  onClick={() =>
                    setPendingHygieneAction((cur) => (cur === "clear-audit" ? null : "clear-audit"))
                  }
                >
                  <span>Clear Audit Logs ({auditLogs.length})</span>
                </button>
              </div>
            </div>

            {/* Import Sanitized Workspace Bundle */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div className="eyebrow">Import Sanitized Session Bundle (JSON) into Active Workspace</div>
              <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", overflowWrap: "anywhere", wordBreak: "break-word" }}>
                {workspaceRoot
                  ? `Target workspace: ${workspaceRoot}. Importing validates schemaVersion=1, enforces safety flags, and replaces the active workspace's saved threads, findings, and rules.`
                  : "Open a workspace folder before importing a session bundle."}
              </div>
              <textarea
                ref={bundleTextareaRef}
                className="field-textarea mono"
                aria-label="Workspace session bundle JSON"
                rows={4}
                readOnly={!workspaceRoot}
                placeholder='Paste exported abliterated.tools session bundle JSON ({"schemaVersion":1,...})'
                value={importBundleJson}
                onChange={(e) => {
                  setImportBundleJson(e.target.value);
                  if (confirmImportBundle) setConfirmImportBundle(false);
                }}
                style={{ fontSize: "var(--fs-xs)", lineHeight: 1.45 }}
              />
              {confirmImportBundle && (
                <div
                  id="settings-import-bundle-confirm"
                  role="alert"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setConfirmImportBundle(false);
                      restoreFocusSafe(() => importBundleBtnRef.current, () => bundleTextareaRef.current);
                    }
                  }}
                  style={{
                    padding: "7px 9px",
                    borderRadius: 5,
                    background: "color-mix(in srgb, var(--sev-medium) 14%, var(--bg-elevated))",
                    border: "1px solid color-mix(in srgb, var(--sev-medium) 42%, transparent)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                    fontSize: "var(--fs-xs)",
                  }}
                >
                  <span style={{ color: "var(--ink-primary)" }}>
                    Replace the active workspace&apos;s saved threads, findings, and rules with this bundle?
                  </span>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                    <button
                      type="button"
                      className="pill-btn"
                      autoFocus
                      onClick={() => {
                        setConfirmImportBundle(false);
                        restoreFocusSafe(() => importBundleBtnRef.current, () => bundleTextareaRef.current);
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn gold"
                      disabled={importingBundle}
                      onClick={() => void handleImportSessionBundle()}
                    >
                      {importingBundle ? "Importing…" : "Confirm Overwrite & Import"}
                    </button>
                  </div>
                </div>
              )}
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="pill-btn"
                  disabled={!workspaceRoot}
                  onClick={async () => {
                    const picked = await ipc.pickOpenFile({
                      title: "Select Session Bundle (.json)",
                      filters: [{ name: "JSON Files", extensions: ["json"] }],
                    });
                    if (!picked || !mountedRef.current) return;
                    try {
                      const txt = await ipc.readFileText(picked);
                      if (!mountedRef.current) return;
                      setImportBundleJson(txt);
                      setConfirmImportBundle(false);
                      pushToast("info", `Loaded ${pathBasename(picked)} — click Import Bundle to apply`);
                    } catch (e) {
                      if (mountedRef.current) pushToast("error", `Failed reading file: ${String(e)}`);
                    }
                  }}
                >
                  <FolderOpen size={10} aria-hidden="true" />
                  <span>Open .json File…</span>
                </button>
                <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="pill-btn"
                  disabled={!importBundleJson.trim()}
                  onClick={() => {
                    setImportBundleJson("");
                    setConfirmImportBundle(false);
                    restoreFocusSafe(() => bundleTextareaRef.current, () => searchInputRef.current);
                  }}
                >
                  Clear
                </button>
                <button
                  ref={importBundleBtnRef}
                  type="button"
                  className="pill-btn gold"
                  aria-expanded={confirmImportBundle}
                  aria-controls={confirmImportBundle ? "settings-import-bundle-confirm" : undefined}
                  disabled={!workspaceRoot || !importBundleJson.trim() || importingBundle || confirmImportBundle}
                  onClick={() => setConfirmImportBundle(true)}
                >
                  Import Bundle
                </button>
                </div>
              </div>
            </div>

            {/* Portable IDE Preferences Profile (macOS <-> Windows Sync, Zero Secrets) */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow" style={{ color: "var(--accent-gold)" }}>
                    Portable IDE Preferences Profile (JSON · Zero Secrets)
                  </div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                    Export or import your theme, zoom, editor/terminal typography, accessibility toggles, and custom keybindings across macOS and Windows. API keys, endpoints, and security guardrails are never exported.
                  </div>
                </div>
                <div style={{ display: "flex", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
                  <button
                    ref={exportProfileDiskBtnRef}
                    type="button"
                    className="pill-btn gold-outline"
                    disabled={exportingProfile}
                    onClick={() => void handleExportSettingsProfile(true)}
                  >
                    <Download size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>{exportingProfile ? "Exporting…" : "Export Profile .json"}</span>
                  </button>
                  <button
                    ref={exportProfileCopyBtnRef}
                    type="button"
                    className="pill-btn"
                    disabled={exportingProfile}
                    onClick={() => void handleExportSettingsProfile(false)}
                  >
                    <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span>Copy JSON</span>
                  </button>
                </div>
              </div>

              <textarea
                ref={profileTextareaRef}
                className="field-textarea mono"
                aria-label="IDE preferences profile JSON"
                aria-invalid={!!profileImportError}
                aria-describedby={profileImportError ? "profile-import-err" : undefined}
                rows={4}
                placeholder='Paste exported abliterated.tools preferences profile JSON ({"schemaVersion":1,"preferences":{...}})'
                value={profileImportJson}
                onChange={(e) => {
                  setProfileImportJson(e.target.value);
                  if (profileImportError) setProfileImportError(null);
                  if (confirmImportProfile) setConfirmImportProfile(false);
                }}
                style={{ fontSize: "var(--fs-xs)", lineHeight: 1.45 }}
              />

              {profileImportError && (
                <div
                  id="profile-import-err"
                  role="alert"
                  className="mono"
                  style={{
                    fontSize: "var(--fs-xs)",
                    color: "var(--sev-critical)",
                    overflowWrap: "anywhere",
                  }}
                >
                  {profileImportError}
                </div>
              )}

              {confirmImportProfile && (
                <div
                  id="settings-import-profile-confirm"
                  role="alert"
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      e.preventDefault();
                      e.stopPropagation();
                      e.nativeEvent.stopPropagation();
                      setConfirmImportProfile(false);
                      restoreFocusSafe(() => importProfileBtnRef.current, () => profileTextareaRef.current);
                    }
                  }}
                  style={{
                    padding: "7px 9px",
                    borderRadius: 5,
                    background: "color-mix(in srgb, var(--sev-medium) 14%, var(--bg-elevated))",
                    border: "1px solid color-mix(in srgb, var(--sev-medium) 42%, transparent)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                    fontSize: "var(--fs-xs)",
                  }}
                >
                  <span style={{ color: "var(--ink-primary)" }}>
                    Apply imported theme, zoom, typography, accessibility, and keybinding preferences now?
                  </span>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxWidth: "100%" }}>
                    <button
                      type="button"
                      className="pill-btn"
                      autoFocus
                      onClick={() => {
                        setConfirmImportProfile(false);
                        restoreFocusSafe(() => importProfileBtnRef.current, () => profileTextareaRef.current);
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="pill-btn gold"
                      onClick={handleConfirmImportSettingsProfile}
                    >
                      Confirm Apply Profile
                    </button>
                  </div>
                </div>
              )}

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="pill-btn"
                  onClick={async () => {
                    const picked = await ipc.pickOpenFile({
                      title: "Select Preferences Profile (.json)",
                      filters: [{ name: "JSON Files", extensions: ["json"] }],
                    });
                    if (!picked || !mountedRef.current) return;
                    try {
                      const txt = await ipc.readFileText(picked);
                      if (!mountedRef.current) return;
                      setProfileImportJson(txt);
                      setProfileImportError(null);
                      setConfirmImportProfile(false);
                      pushToast("info", `Loaded ${pathBasename(picked)} — click Apply Profile to import`);
                    } catch (e) {
                      if (mountedRef.current) pushToast("error", `Failed reading file: ${String(e)}`);
                    }
                  }}
                >
                  <FolderOpen size={10} aria-hidden="true" />
                  <span>Open .json File…</span>
                </button>
                <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="pill-btn"
                  disabled={!profileImportJson.trim()}
                  onClick={() => {
                    setProfileImportJson("");
                    setProfileImportError(null);
                    setConfirmImportProfile(false);
                    restoreFocusSafe(() => profileTextareaRef.current, () => searchInputRef.current);
                  }}
                >
                  Clear
                </button>
                <button
                  ref={importProfileBtnRef}
                  type="button"
                  className="pill-btn gold"
                  disabled={!profileImportJson.trim() || confirmImportProfile}
                  aria-expanded={confirmImportProfile}
                  aria-controls={confirmImportProfile ? "settings-import-profile-confirm" : undefined}
                  onClick={() => {
                    const check = parseSanitizedSettingsProfile(profileImportJson);
                    if (!check.ok) {
                      setProfileImportError(check.error);
                      pushToast("error", check.error);
                      return;
                    }
                    setProfileImportError(null);
                    setConfirmImportProfile(true);
                  }}
                >
                  Import Profile
                </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* 10. SYSTEM & OS PERMISSIONS DIAGNOSTICS */}
        {section === "system" && (
          <div id="settings-anchor-system" aria-busy={sysChecking} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {/* Canonical Sandbox, Headless Browser & Local CLI Toolchain Diagnostics (moved from Scanners) */}
            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="eyebrow" style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                    <Activity size={11} aria-hidden="true" color="var(--accent-gold)" />
                    <span>Sandbox, Headless Browser &amp; Local CLI Toolchain</span>
                  </div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 2 }}>
                    Live probe of container/Seatbelt sandboxes, Chromium CDP / Playwright, and local security CLIs on PATH.
                  </div>
                </div>
                <button
                  ref={refreshToolchainBtnRef}
                  type="button"
                  className="pill-btn"
                  disabled={probingLocalTools}
                  onClick={async () => {
                    setProbingLocalTools(true);
                    try {
                      await refreshSandboxBrowserStatus();
                      const tools = await ipc.discoverTools();
                      if (mountedRef.current) {
                        setDetectedTools(tools);
                        announce("Refreshed sandbox, browser, and local CLI toolchain status");
                      }
                    } catch (err) {
                      if (mountedRef.current) {
                        pushToast("error", `Toolchain probe failed: ${String(err)}`);
                        announce(`Toolchain probe failed: ${String(err)}`);
                      }
                    } finally {
                      if (mountedRef.current) {
                        setProbingLocalTools(false);
                        restoreFocusSafe(
                          () => refreshToolchainBtnRef.current,
                          () => searchInputRef.current,
                          { onlyIfDropped: true }
                        );
                      }
                    }
                  }}
                >
                  <RefreshCw size={10} aria-hidden="true" className={probingLocalTools ? "spin" : ""} />
                  <span>{probingLocalTools ? "Probing…" : "Refresh Toolchain"}</span>
                </button>
              </div>
              {sandboxBrowserStatus && (
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(220px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8 }}>
                  <div style={{ padding: "7px 9px", borderRadius: 5, background: "var(--bg-canvas)", border: "1px solid var(--border-hairline)" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "var(--fs-xs)", fontWeight: 600 }}>
                      <span>sandbox_exec</span>
                      <span
                        className="mono"
                        style={{
                          color:
                            settings.sandboxMode === "none"
                              ? "var(--ink-muted)"
                              : settings.sandboxMode === "container"
                                ? sandboxBrowserStatus.dockerRunning || sandboxBrowserStatus.podmanRunning
                                  ? "var(--sev-ok)"
                                  : "var(--ink-muted)"
                                : sandboxBrowserStatus.seatbeltAvailable
                                  ? "var(--sev-ok)"
                                  : "var(--ink-muted)",
                        }}
                      >
                        {settings.sandboxMode === "none"
                          ? "OFF (DIRECT HOST)"
                          : settings.sandboxMode === "container"
                            ? sandboxBrowserStatus.dockerRunning
                              ? "DOCKER"
                              : sandboxBrowserStatus.podmanRunning
                                ? "PODMAN"
                                : "UNAVAILABLE"
                            : sandboxBrowserStatus.seatbeltAvailable
                              ? "SEATBELT"
                              : "UNAVAILABLE"}
                      </span>
                    </div>
                    <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginTop: 3 }}>
                      Docker ({sandboxBrowserStatus.dockerRunning ? "daemon ok" : sandboxBrowserStatus.dockerInstalled ? "stopped" : "no"}) · Seatbelt ({sandboxBrowserStatus.seatbeltAvailable ? "ready" : "n/a"})
                    </div>
                  </div>
                  <div style={{ padding: "7px 9px", borderRadius: 5, background: "var(--bg-canvas)", border: "1px solid var(--border-hairline)" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "var(--fs-xs)", fontWeight: 600 }}>
                      <span>headless_browser</span>
                      <span className="mono" style={{ color: sandboxBrowserStatus.chromiumAvailable ? "var(--sev-ok)" : "var(--ink-muted)" }}>
                        {sandboxBrowserStatus.chromiumAvailable ? "CDP READY" : "NO CHROMIUM"}
                      </span>
                    </div>
                    <div style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", marginTop: 3, overflowWrap: "anywhere" }}>
                      {sandboxBrowserStatus.chromiumName ?? "Chromium"} · Playwright ({sandboxBrowserStatus.playwrightDetected ? "detected" : "native CDP"}) · MITM ({sandboxBrowserStatus.activeProxyAddr ?? "off"})
                    </div>
                  </div>
                </div>
              )}
              {detectedTools.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 5 }}>
                  {detectedTools.map((tool) =>
                    !tool.installed && tool.installHint ? (
                      <button
                        key={tool.id}
                        type="button"
                        className="meta-chip mono"
                        title={`${tool.description} — Click to copy install command: ${tool.installHint}`}
                        style={{
                          borderColor: "var(--border-hairline)",
                          color: "var(--ink-muted)",
                          cursor: "pointer",
                          background: "transparent",
                        }}
                        onClick={() => {
                          void copyTextToClipboard(tool.installHint!).then((ok) => {
                            if (mountedRef.current) {
                              pushToast(
                                ok ? "info" : "error",
                                ok ? `Copied install command for ${tool.name}: ${tool.installHint}` : "Copy failed"
                              );
                            }
                          });
                        }}
                      >
                        ○ {tool.name}
                      </button>
                    ) : (
                      <span
                        key={tool.id}
                        className="meta-chip mono"
                        title={tool.resolvedPath ? `${tool.description} — ${tool.resolvedPath}` : tool.description}
                        style={{
                          borderColor: tool.installed ? "var(--sev-ok)" : "var(--border-hairline)",
                          color: tool.installed ? "var(--ink-primary)" : "var(--ink-muted)",
                        }}
                      >
                        {tool.installed ? "✓ " : "○ "}
                        {tool.name}
                      </span>
                    )
                  )}
                </div>
              )}
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <div style={{ minWidth: 0 }}>
                <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                  {isMacPlatform()
                    ? "System Environment & macOS Permissions Diagnostics"
                    : "System Environment & OS Permissions Diagnostics"}
                </h2>
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)", marginTop: 3 }}>
                  Verifies app data writability, active workspace folder access, credential vault readiness, and local developer toolchains.
                </div>
              </div>
              <button
                ref={reRunSysCheckBtnRef}
                type="button"
                className="pill-btn gold-outline"
                style={{ flexShrink: 0 }}
                disabled={sysChecking}
                onClick={() => void runSystemCheck(true)}
              >
                <RefreshCw size={11} aria-hidden="true" className={sysChecking ? "spin" : ""} style={{ flexShrink: 0 }} />
                <span>{sysChecking ? "Checking…" : "Re-Run Checks"}</span>
              </button>
            </div>

            {!sysReport && (
              <div
                role={sysError ? "alert" : "status"}
                style={{
                  padding: 12,
                  borderRadius: 6,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-hairline)",
                  fontSize: "var(--fs-xs)",
                  color: sysError ? "var(--sev-critical)" : "var(--ink-secondary)",
                }}
              >
                {sysError
                  ? `Unable to load system diagnostics: ${sysError}`
                  : "Inspecting local environment, storage permissions, and developer toolchains…"}
              </div>
            )}

            {sysReport && (
              <>
                <div
                  className="mono"
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(170px * var(--ui-zoom, 1)), 100%), 1fr))",
                    gap: 8,
                    padding: 10,
                    borderRadius: 6,
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border-hairline)",
                    fontSize: "var(--fs-xs)",
                  }}
                >
                  <div>
                    <div className="eyebrow">Host Platform</div>
                    <div style={{ color: "var(--ink-primary)", marginTop: 2 }}>
                      {sysReport.os} / {sysReport.arch}
                    </div>
                  </div>
                  <div>
                    <div className="eyebrow">Default Shell</div>
                    <div style={{ color: "var(--ink-primary)", marginTop: 2, wordBreak: "break-all" }}>
                      {sysReport.defaultShell}
                    </div>
                  </div>
                  <div>
                    <div className="eyebrow">App Data Storage</div>
                    <div style={{ color: "var(--ink-secondary)", marginTop: 2, wordBreak: "break-all" }}>
                      {sysReport.appDataDir}
                    </div>
                  </div>
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {sysReport.checks.map((item) => {
                    const badgeClass =
                      item.status === "ok"
                        ? "sev-ok"
                        : item.status === "error"
                          ? "sev-critical"
                          : item.status === "warn"
                            ? "sev-medium"
                            : "sev-info";
                    return (
                      <div
                        key={item.id}
                        style={{
                          padding: 10,
                          borderRadius: 6,
                          background: "var(--bg-surface)",
                          border: "1px solid var(--border-hairline)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 4,
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0, flexWrap: "wrap" }}>
                            <span style={{ fontWeight: 600, fontSize: "var(--fs-sm)", color: "var(--ink-primary)" }}>
                              {item.label}
                            </span>
                            <span
                              className="eyebrow"
                              style={{
                                padding: "1px 5px",
                                borderRadius: 3,
                                border: "1px solid var(--border-hairline)",
                                background: "var(--bg-elevated)",
                              }}
                            >
                              {item.category}
                            </span>
                          </div>
                          <span className={`sev-badge ${badgeClass}`} style={{ flexShrink: 0 }}>
                            {item.status.toUpperCase()}
                          </span>
                        </div>
                        <div
                          className="mono"
                          style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", wordBreak: "break-all" }}
                        >
                          {item.detail}
                        </div>
                        {item.remediation && (
                          <div style={{ fontSize: "var(--fs-xs)", color: "var(--accent-gold)", marginTop: 2 }}>
                            Hint: {item.remediation}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>

                <div
                  style={{
                    padding: 12,
                    borderRadius: 6,
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border-hairline)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div className="eyebrow">
                    {sysReport.isMacos ? "macOS Privacy & TCC Checklist" : "OS Permissions & Storage Checklist"}
                  </div>
                  <ul
                    style={{
                      margin: 0,
                      paddingLeft: 18,
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                      fontSize: "var(--fs-xs)",
                      color: "var(--ink-secondary)",
                      lineHeight: 1.45,
                    }}
                  >
                    {sysReport.macosGuidance.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                </div>
              </>
            )}
          </div>
        )}

        {/* 2. LIVE PROTOCOL, REASONING & PARSER TEST LAB (Advanced & Diagnostics) */}
        {section === "system" && (
          <div id="settings-anchor-protocol-lab" aria-busy={labRunning} style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 18, paddingTop: 16, borderTop: "1px solid var(--border-hairline)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <div style={{ minWidth: 0 }}>
                <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                  Model Benchmark
                </h2>
              </div>
              <div style={{ display: "flex", gap: 5, flexWrap: "wrap", maxWidth: "100%" }}>
                {(labRunning || matrixProgress) && (
                  <button
                    type="button"
                    className="pill-btn"
                    disabled={matrixCancelling}
                    onClick={() => {
                      matrixAbortRef.current = true;
                      singleProbeSeqRef.current += 1;
                      setMatrixCancelling(false);
                      setMatrixProgress(null);
                      setLabRunning(false);
                      pushToast("info", "Cancelled active benchmark probe");
                      restoreFocusSafe(() => labRunBtnRef.current, () => searchInputRef.current);
                    }}
                  >
                    Cancel
                  </button>
                )}
                <button ref={labBenchmarkBtnRef} type="button" className="pill-btn" onClick={runActiveProviderMatrix} disabled={labRunning || Boolean(labKwargsError)}>
                  <FlaskConical size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Benchmark Ready Models</span>
                </button>
                <button ref={labMatrixBtnRef} type="button" className="pill-btn gold-outline" onClick={runDynamicVerificationMatrix} disabled={labRunning}>
                  <FlaskConical size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>Run Live Matrix + Tool Probe</span>
                </button>
                <button ref={labRunBtnRef} type="button" className="pill-btn gold" onClick={runSingleProbe} disabled={labRunning || Boolean(labKwargsError)}>
                  <Play size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>{labRunning ? "Running…" : "Run Live Probe"}</span>
                </button>
              </div>
            </div>

            {matrixProgress && (
              <div
                role="status"
                className="mono"
                style={{
                  padding: "7px 10px",
                  borderRadius: 5,
                  background: "var(--accent-gold-wash)",
                  border: "1px solid var(--accent-gold-edge)",
                  color: "var(--accent-gold)",
                  fontSize: "var(--fs-xs)",
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                }}
              >
                <RefreshCw size={11} aria-hidden="true" className="spin" style={{ flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{matrixProgress}</span>
              </div>
            )}

            <div
              style={{
                padding: 12,
                borderRadius: 6,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-hairline)",
                display: "flex",
                flexDirection: "column",
                gap: 9,
              }}
            >
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(150px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Provider</span>
                  <Dropdown
                    ariaLabel="Diagnostic probe provider"
                    value={labProvider}
                    onChange={(p) => {
                      const nextP = p as ProviderId;
                      setLabProvider(nextP);
                      setLabBudget("");
                      setLabKwargs("");
                      const pr = PROVIDER_PRESETS.find((x) => x.id === nextP);
                      const discovered = (remoteModelsByProvider[nextP] ?? []).filter((m) => m.ready);
                      const pref = discovered[0];
                      const supported = pr?.supportedWireFormats;
                      if (pref) {
                        setLabModel(pref.id);
                        const w = pref.recommendedWireFormat ?? pr?.wireFormat ?? "openai-chat";
                        setLabWireFormat(supported && !supported.includes(w) ? supported[0] : w);
                        setLabEffort(pref.defaultReasoningEffort ?? "default");
                      } else {
                        setLabModel("");
                        if (pr) setLabWireFormat(pr.wireFormat);
                        setLabEffort("default");
                        void syncProviderModels(nextP);
                      }
                    }}
                    options={PROVIDER_PRESETS.map((p) => ({ value: p.id, label: p.name }))}
                  />
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Wire Format</span>
                  <Dropdown
                    ariaLabel="Diagnostic probe wire format"
                    value={labWireFormat}
                    onChange={setLabWireFormat}
                    options={(() => {
                      const pr = PROVIDER_PRESETS.find((x) => x.id === labProvider);
                      const supported = pr?.supportedWireFormats;
                      return supported && supported.length > 0
                        ? WIRE_FORMAT_OPTIONS.filter((opt) => supported.includes(opt.value))
                        : WIRE_FORMAT_OPTIONS;
                    })()}
                  />
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Model ID ({labModelList.length} live)</span>
                  {labModelList.length > 0 ? (
                    <Dropdown
                      ariaLabel="Diagnostic probe model ID"
                      value={labModel}
                      onChange={(id) => {
                        setLabModel(id);
                        const pr = PROVIDER_PRESETS.find((x) => x.id === labProvider);
                        const meta = (remoteModelsByProvider[labProvider] ?? []).find((m) => m.id === id);
                        if (meta?.recommendedWireFormat) {
                          const supported = pr?.supportedWireFormats;
                          setLabWireFormat(
                            supported && !supported.includes(meta.recommendedWireFormat)
                              ? supported[0]
                              : meta.recommendedWireFormat
                          );
                        }
                        setLabEffort(meta?.defaultReasoningEffort ?? "default");
                      }}
                      options={labModelList}
                    />
                  ) : (
                    <input
                      type="text"
                      className="field-input"
                      aria-label="Diagnostic probe model ID"
                      placeholder="Syncing live models or enter model slug…"
                      value={labModel}
                      onChange={(e) => setLabModel(e.target.value)}
                    />
                  )}
                </div>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(calc(130px * var(--ui-zoom, 1)), 100%), 1fr))", gap: 8 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Reasoning Effort</span>
                  <Dropdown
                    ariaLabel="Diagnostic probe reasoning effort"
                    value={labEffort}
                    onChange={setLabEffort}
                    options={[
                      { value: "default", label: "Route Default (Omit)" },
                      { value: "none", label: "none" },
                      { value: "minimal", label: "minimal" },
                      { value: "low", label: "low" },
                      { value: "medium", label: "medium" },
                      { value: "high", label: "high" },
                      { value: "xhigh", label: "xhigh" },
                      { value: "max", label: "max" },
                    ]}
                  />
                </div>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Think Budget</span>
                  <input
                    type="number"
                    min={0}
                    max={MAX_THINKING_TOKEN_BUDGET}
                    className="field-input"
                    placeholder="auto"
                    value={labBudget}
                    onChange={(e) => setLabBudget(e.target.value)}
                    onBlur={() => {
                      const raw = labBudget.trim();
                      if (!raw) {
                        setLabBudget("");
                        return;
                      }
                      const clamped = clampThinkingTokenBudget(Number(raw));
                      if (clamped === null) {
                        setLabBudget("");
                      } else {
                        setLabBudget(String(clamped));
                      }
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !isImeComposing(e)) {
                        e.currentTarget.blur();
                      }
                    }}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Max Tokens</span>
                  <input
                    type="number"
                    min={16}
                    max={65536}
                    className="field-input"
                    value={labMaxTokensDraft}
                    onChange={(e) => {
                      const v = e.target.value;
                      setLabMaxTokensDraft(v);
                      const n = Number(v);
                      if (v.trim() !== "" && Number.isFinite(n) && n >= 16 && n <= 65536) {
                        setLabMaxTokens(Math.round(n));
                      }
                    }}
                    onBlur={() => {
                      const raw = labMaxTokensDraft.trim();
                      const n = Number(raw);
                      if (!raw || !Number.isFinite(n)) {
                        setLabMaxTokensDraft(String(labMaxTokens));
                        return;
                      }
                      const clamped = Math.max(16, Math.min(65536, Math.round(n)));
                      setLabMaxTokens(clamped);
                      setLabMaxTokensDraft(String(clamped));
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !isImeComposing(e)) {
                        e.currentTarget.blur();
                      }
                    }}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">chat_template_kwargs JSON</span>
                  <input
                    type="text"
                    className="field-input"
                    aria-invalid={Boolean(labKwargsError)}
                    aria-describedby={labKwargsError ? "lab-kwargs-error" : undefined}
                    placeholder='{"thinking": false}'
                    value={labKwargs}
                    onChange={(e) => setLabKwargs(e.target.value)}
                  />
                  {labKwargsError && (
                    <span id="lab-kwargs-error" role="alert" style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-critical)" }}>
                      {labKwargsError}
                    </span>
                  )}
                </label>
              </div>

              <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
                <input
                  type="text"
                  className="field-input"
                  style={{ flex: "1 1 min(calc(180px * var(--ui-zoom, 1)), 100%)", minWidth: 0 }}
                  aria-label="Diagnostic probe prompt"
                  value={labPrompt}
                  onChange={(e) => setLabPrompt(e.target.value)}
                  placeholder="Probe prompt…"
                />
                <div style={{ flexShrink: 0 }}>
                  <ToggleSwitch
                    checked={labTestTool}
                    onChange={setLabTestTool}
                    label="Verify Tool-Call Parser"
                  />
                </div>
              </div>
            </div>

            {/* Live Benchmark Comparison Matrix Table */}
            {sortedLabResults.length > 0 && (
              <div
                style={{
                  padding: 10,
                  borderRadius: 6,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <span className="eyebrow">Benchmark Matrix ({sortedLabResults.length} run{sortedLabResults.length === 1 ? "" : "s"})</span>
                    <div role="group" aria-label="Sort benchmark results" style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                      {(["recent", "ttft", "tps"] as const).map((mode) => (
                        <button
                          key={mode}
                          type="button"
                          className={`code-action-btn ${matrixSort === mode ? "gold" : ""}`}
                          aria-pressed={matrixSort === mode}
                          onClick={() => setMatrixSort(mode)}
                        >
                          {mode === "recent" ? "Recent" : mode === "ttft" ? "Fastest TTFT" : "Highest Tok/s"}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 5, flexShrink: 0, flexWrap: "wrap", maxWidth: "100%" }}>
                    <button type="button" className="pill-btn" onClick={handleCopyBenchmarkMarkdown}>
                      <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span>Copy Markdown</span>
                    </button>
                    <button
                      type="button"
                      className="pill-btn"
                      disabled={labRunning}
                      onClick={() => {
                        setLabResults([]);
                        restoreFocusSafe(() => labRunBtnRef.current, () => searchInputRef.current);
                      }}
                    >
                      Clear
                    </button>
                  </div>
                </div>

                <div
                  className="ide-table-wrap"
                  tabIndex={0}
                  role="region"
                  aria-label="Multi-model benchmark results"
                >
                  <table
                    className="ide-table mono"
                    aria-label="Multi-model benchmark results"
                    style={{ fontSize: "var(--fs-xs)" }}
                  >
                    <thead>
                      <tr>
                        <th scope="col">Model</th>
                        <th scope="col">Wire / Effort</th>
                        <th scope="col">Status</th>
                        <th scope="col" style={{ textAlign: "right" }}>TTFT</th>
                        <th scope="col" style={{ textAlign: "right" }}>Total</th>
                        <th scope="col" style={{ textAlign: "right" }}>Tok/s</th>
                        <th scope="col" style={{ textAlign: "right" }}>Reasoning</th>
                        <th scope="col" style={{ textAlign: "right" }}>Tools</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sortedLabResults.map((r, idx) => {
                        const tps = computeTokPerSec(r);
                        return (
                          <tr key={`row-${r.modelId}-${idx}`}>
                            <td
                              className="ide-table-cell-clip"
                              title={r.modelId}
                              style={{ color: "var(--ink-primary)", fontWeight: 600, maxWidth: "calc(240px * var(--ui-zoom, 1))" }}
                            >
                              {r.modelId}
                            </td>
                            <td style={{ color: "var(--ink-secondary)", whiteSpace: "nowrap" }}>
                              {r.wireFormat} · {r.reasoningEffortSent}
                            </td>
                            <td style={{ whiteSpace: "nowrap" }}>
                              <span className={`sev-badge ${r.ok ? "sev-ok" : "sev-critical"}`}>
                                {r.ok ? `OK ${r.httpStatus}` : `ERR ${r.httpStatus}`}
                              </span>
                            </td>
                            <td style={{ textAlign: "right", color: "var(--accent-gold)", whiteSpace: "nowrap" }}>
                              {r.ttftMs}ms
                            </td>
                            <td style={{ textAlign: "right", color: "var(--ink-secondary)", whiteSpace: "nowrap" }}>
                              {r.totalMs}ms
                            </td>
                            <td style={{ textAlign: "right", color: "var(--sev-ok)", whiteSpace: "nowrap" }}>
                              {tps ? `${tps.approx ? "~" : ""}${tps.value.toFixed(1)}` : "—"}
                            </td>
                            <td style={{ textAlign: "right", color: "var(--ink-muted)", whiteSpace: "nowrap" }}>
                              {r.reasoningChars}c
                            </td>
                            <td style={{ textAlign: "right", color: "var(--ink-secondary)", whiteSpace: "nowrap" }}>
                              {r.toolCallsParsed}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Live Verification Receipts */}
            <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
              {sortedLabResults.length === 0 ? (
                <div role="status" className="mono" style={{ padding: 14, color: "var(--ink-muted)", fontSize: "var(--fs-xs)" }}>
                  No live probes run yet. Click &ldquo;Run Live Probe&rdquo;, &ldquo;Benchmark Ready Models&rdquo;, or &ldquo;Run Live Matrix + Tool Probe&rdquo; above to dynamically discover models and compare live SSE latency, tok/s throughput, reasoning tokens, and tool-call parsing.
                </div>
              ) : (
                sortedLabResults.map((r, idx) => (
                  <div
                    key={`${r.modelId}-${idx}`}
                    style={{
                      padding: 10,
                      borderRadius: 5,
                      background: "var(--bg-surface)",
                      border: `1px solid ${
                        r.ok
                          ? "color-mix(in srgb, var(--sev-ok) 38%, transparent)"
                          : "color-mix(in srgb, var(--sev-critical) 42%, transparent)"
                      }`,
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                    }}
                  >
                    <div className="mono" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: "var(--fs-xs)" }}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span className={`sev-badge ${r.ok ? "sev-ok" : "sev-critical"}`}>
                          {r.ok ? <CheckCircle2 size={9} aria-hidden="true" style={{ flexShrink: 0 }} /> : <AlertTriangle size={9} aria-hidden="true" style={{ flexShrink: 0 }} />}
                          HTTP {r.httpStatus}
                        </span>
                        <strong style={{ color: "var(--ink-primary)" }}>{r.modelId}</strong>
                        <span style={{ color: "var(--accent-gold)" }}>[{r.wireFormat} · effort:{r.reasoningEffortSent}]</span>
                      </span>
                      <span style={{ color: "var(--ink-muted)" }}>
                        TTFT {r.ttftMs}ms · Total {r.totalMs}ms · {r.finishReason ?? "n/a"}
                      </span>
                    </div>

                    <div className="mono" style={{ fontSize: "var(--fs-2xs)", color: "var(--ink-muted)", display: "flex", gap: 12, flexWrap: "wrap" }}>
                      <span>reasoning: {r.reasoningChars}c</span>
                      <span>content: {r.contentChars}c</span>
                      <span>tool_calls: {r.toolCallsParsed}</span>
                      {r.promptTokens !== null && (
                        <span>
                          tokens: {r.promptTokens} in ({r.cachedTokens ?? 0} cached) / {r.completionTokens ?? 0} out
                        </span>
                      )}
                      {r.lyberRevision && <span>rev: {r.lyberRevision}</span>}
                    </div>

                    {r.error ? (
                      <pre
                        className="mono"
                        style={{
                          margin: 0,
                          fontSize: "var(--fs-xs)",
                          color: "var(--sev-critical)",
                          whiteSpace: "pre-wrap",
                          minWidth: 0,
                          overflowWrap: "anywhere",
                          wordBreak: "break-word",
                        }}
                      >
                        {r.error}
                      </pre>
                    ) : (
                      <div style={{ display: "grid", gridTemplateColumns: r.reasoningPreview ? "repeat(auto-fit, minmax(min(calc(220px * var(--ui-zoom, 1)), 100%), 1fr))" : "minmax(0, 1fr)", gap: 6 }}>
                        {r.reasoningPreview && (
                          <pre
                            className="mono"
                            style={{
                              margin: 0,
                              padding: 6,
                              borderRadius: 4,
                              background: "var(--bg-canvas)",
                              fontSize: "var(--fs-2xs)",
                              color: "var(--agent-think)",
                              whiteSpace: "pre-wrap",
                              minWidth: 0,
                              overflowWrap: "anywhere",
                              wordBreak: "break-word",
                            }}
                          >
                            [thinking] {r.reasoningPreview}
                          </pre>
                        )}
                        <pre
                          className="mono"
                          style={{
                            margin: 0,
                            padding: 6,
                            borderRadius: 4,
                            background: "var(--bg-canvas)",
                            fontSize: "var(--fs-xs)",
                            color: "var(--ink-primary)",
                            whiteSpace: "pre-wrap",
                            minWidth: 0,
                            overflowWrap: "anywhere",
                            wordBreak: "break-word",
                          }}
                        >
                          {r.contentPreview || (r.toolCallsParsed > 0 ? `[Parsed ${r.toolCallsParsed} valid tool call(s)]` : "(empty content)")}
                        </pre>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* 13. ABOUT & CREDITS — merged under Advanced & Diagnostics */}
        {section === "system" && (
          <div id="settings-anchor-about" style={{ display: "flex", flexDirection: "column", gap: 16, marginTop: 18, paddingTop: 16, borderTop: "1px solid var(--border-hairline)" }}>
            <div>
              <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", fontFamily: "var(--font-display)" }}>
                About
              </h2>
            </div>

            <div
              style={{
                padding: "16px 18px",
                borderRadius: 8,
                background: "var(--bg-surface)",
                display: "flex",
                flexDirection: "column",
                gap: 14,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                <svg width="36" height="36" viewBox="0 0 24 24" aria-hidden="true" style={{ flexShrink: 0 }}>
                  <rect x="1" y="1" width="22" height="22" rx="5.2" fill="var(--bg-elevated)" stroke="var(--border-strong)" strokeWidth="1.2" />
                  <path d="M12.1 5.1H13.5L15.7 10.4L13.5 11.3L11.7 6.9L12.1 5.1Z" fill="var(--ink-secondary)" />
                  <path d="M14.4 13.6L16.6 12.7L18.8 18.4H16.2L14.4 13.6Z" fill="var(--ink-secondary)" />
                  <path d="M10.7 5.1H13.1L10.1 12.6L7.5 13.7L10.7 5.1Z" fill="var(--ink-primary)" />
                  <path d="M6.8 15.5L9.4 14.4L7.9 18.4H5.3L6.8 15.5Z" fill="var(--ink-primary)" />
                  <path d="M4.2 14.8L19.8 8.4L19.1 9.8L4.9 15.6L4.2 14.8Z" fill="var(--accent-gold)" />
                  <circle cx="12" cy="11.9" r="1.2" fill="var(--bg-void)" stroke="var(--accent-gold)" strokeWidth="0.9" />
                </svg>
                <div style={{ minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                    <span style={{ fontSize: "var(--fs-md)", fontWeight: 600, fontFamily: "var(--font-display)", color: "var(--ink-primary)" }}>
                      abliterated.tools
                    </span>
                    <span className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      {`v${appUpdateInfo?.currentVersion ?? APP_VERSION}`}
                    </span>
                    <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-muted)" }}>
                      Proprietary, all rights reserved
                    </span>
                  </div>
                  <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", marginTop: 2 }}>
                    Desktop IDE and autonomous agent for security engineering and smart-contract audits.
                  </div>
                </div>
              </div>

              <div
                style={{
                  padding: "12px 14px",
                  borderRadius: 6,
                  background: "var(--bg-canvas)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                  <div
                    role="status"
                    aria-live="polite"
                    style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}
                  >
                    <span className="eyebrow">Software Updates</span>
                    {appUpdateInfo?.updateAvailable && appUpdateInfo.latestVersion ? (
                      <span className="mono ui-mini-badge" style={{ color: "var(--accent-gold)", borderColor: "var(--accent-gold-edge)" }}>
                        v{appUpdateInfo.latestVersion} available
                      </span>
                    ) : appUpdateInfo?.error ? (
                      <span
                        className="mono ui-mini-badge"
                        title={appUpdateInfo.error}
                        style={{ color: "var(--sev-critical)" }}
                      >
                        Feed unreachable
                      </span>
                    ) : appUpdateInfo ? (
                      <span className="mono ui-mini-badge" style={{ color: "var(--sev-ok)" }}>
                        Up to date
                      </span>
                    ) : settings.autoCheckUpdates === false ? (
                      <span className="mono ui-mini-badge">Manual only</span>
                    ) : null}
                  </div>
                  <button
                    ref={checkUpdatesBtnRef}
                    type="button"
                    className="pill-btn"
                    disabled={checkingForUpdates}
                    onClick={() => {
                      void (async () => {
                        try {
                          await checkForAppUpdates({ manual: true });
                        } finally {
                          if (mountedRef.current) {
                            restoreFocusSafe(
                              () => checkUpdatesBtnRef.current,
                              () => searchInputRef.current,
                              { onlyIfDropped: true }
                            );
                          }
                        }
                      })();
                    }}
                  >
                    <RefreshCw
                      size={11}
                      aria-hidden="true"
                      className={checkingForUpdates ? "spin" : undefined}
                      style={{ flexShrink: 0 }}
                    />
                    <span className="pill-btn-label">
                      {checkingForUpdates ? "Checking…" : "Check for Updates"}
                    </span>
                  </button>
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <ToggleSwitch
                    checked={settings.desktopNotificationsEnabled !== false}
                    onChange={(next) => {
                      updateSettings({ desktopNotificationsEnabled: next });
                      if (
                        next &&
                        typeof Notification !== "undefined" &&
                        Notification.permission === "default"
                      ) {
                        void Notification.requestPermission()
                          .then((perm) => {
                            if (mountedRef.current) setNotifPerm(perm);
                          })
                          .catch(() => {});
                      }
                      announce(next ? "Unfocused desktop notifications enabled" : "Desktop notifications muted", "essential");
                    }}
                    label="Desktop notifications when window is unfocused"
                    description="Notify natively when an autonomous agent awaits tool approval or finishes a long turn while the app is in the background."
                  />
                  {settings.desktopNotificationsEnabled !== false && typeof Notification !== "undefined" && (
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                      <span>
                        OS Permission:{" "}
                        <strong style={{ color: notifPerm === "granted" ? "var(--sev-ok)" : notifPerm === "denied" ? "var(--sev-critical)" : "var(--ink-primary)" }}>
                          {notifPerm === "granted" ? "Granted" : notifPerm === "denied" ? "Blocked in OS Settings" : "Not requested"}
                        </strong>
                      </span>
                      <button
                        type="button"
                        className="code-action-btn"
                        onClick={async () => {
                          try {
                            const perm =
                              Notification.permission === "granted"
                                ? "granted"
                                : await Notification.requestPermission();
                            if (mountedRef.current) setNotifPerm(perm);
                            if (perm === "granted") {
                              new Notification("abliterated.tools", {
                                body: "Desktop notifications are active.",
                                silent: true,
                              });
                              pushToast("success", "Sent test desktop notification");
                            } else {
                              pushToast("warning", "Notifications are blocked — allow abliterated.tools in System Settings → Notifications");
                            }
                          } catch (e) {
                            pushToast("error", `Notification test failed: ${String(e)}`);
                          }
                        }}
                      >
                        {notifPerm === "granted" ? "Send Test Notification" : "Enable & Test"}
                      </button>
                    </div>
                  )}
                </div>

                <ToggleSwitch
                  checked={settings.autoCheckUpdates !== false}
                  onChange={(next) => {
                    if (!next) {
                      disableAutoUpdateChecks();
                    } else {
                      updateSettings({ autoCheckUpdates: true });
                      announce("Automatic update checks enabled", "essential");
                    }
                  }}
                  label="Automatically check for updates (quietly every 24h)"
                  description="HTTPS-only check against abliterated.tools with zero telemetry and no modal popups. Declined or skipped versions never nag again."
                />

                <ToggleSwitch
                  checked={Boolean(settings.includeBetaUpdates)}
                  onChange={(next) => {
                    updateSettings({ includeBetaUpdates: next });
                    if (!next && appUpdateInfo?.isPrerelease) {
                      useWorkbenchStore.setState({ appUpdateInfo: null });
                    }
                    announce(next ? "Beta prerelease channel enabled" : "Switched to stable release channel", "essential");
                  }}
                  label="Include beta / prerelease builds"
                  description={
                    APP_VERSION.includes("-") && !settings.includeBetaUpdates
                      ? "Opted out of further beta builds — update checks will only notify when the next stable release ships."
                      : "Opt into signed beta prereleases before general release. Turn off at any time to graduate cleanly to stable releases."
                  }
                />

                {appUpdateInfo?.error && (
                  <div
                    role="alert"
                    className="mono"
                    style={{
                      padding: "6px 8px",
                      borderRadius: 5,
                      fontSize: "var(--fs-2xs)",
                      color: "var(--sev-high)",
                      background: "color-mix(in srgb, var(--sev-high) 10%, var(--bg-surface))",
                      border: "1px solid color-mix(in srgb, var(--sev-high) 35%, transparent)",
                      overflowWrap: "anywhere",
                    }}
                  >
                    Update check error: {appUpdateInfo.error}
                  </div>
                )}

                {appUpdateInfo?.updateAvailable && appUpdateInfo.latestVersion && (
                  <div
                    style={{
                      padding: "8px 10px",
                      borderRadius: 5,
                      background: "var(--bg-surface)",
                      border: "1px solid var(--border-hairline)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 7,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                      <span style={{ fontSize: "var(--fs-xs)", fontWeight: 600, color: "var(--ink-primary)" }}>
                        Version {appUpdateInfo.latestVersion} is ready
                        {appUpdateInfo.publishedAt ? ` · ${appUpdateInfo.publishedAt.slice(0, 10)}` : ""}
                      </span>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="pill-btn gold"
                          onClick={() =>
                            openVerifiedLink(
                              appUpdateInfo.downloadUrl ||
                                appUpdateInfo.releaseUrl ||
                                "https://abliterated.tools/#platforms"
                            )
                          }
                        >
                          <Download size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                          <span className="pill-btn-label">Download Update</span>
                        </button>
                        {(!settings.skippedUpdateVersion ||
                          compareSemver(appUpdateInfo.latestVersion, settings.skippedUpdateVersion) === 1) && (
                          <button
                            type="button"
                            className="pill-btn"
                            onClick={() => {
                              skipAppUpdateVersion(appUpdateInfo.latestVersion!);
                              restoreFocusSafe(
                                () => checkUpdatesBtnRef.current,
                                () => searchInputRef.current
                              );
                            }}
                          >
                            <span className="pill-btn-label">Skip v{appUpdateInfo.latestVersion}</span>
                          </button>
                        )}
                      </div>
                    </div>
                    {appUpdateInfo.sha256 && (
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 6,
                          flexWrap: "wrap",
                          padding: "4px 6px",
                          borderRadius: 4,
                          background: "var(--bg-canvas)",
                          border: "1px solid var(--border-hairline)",
                          fontSize: "var(--fs-2xs)",
                        }}
                      >
                        <span
                          className="mono"
                          style={{
                            color: "var(--ink-secondary)",
                            overflowWrap: "anywhere",
                            wordBreak: "break-all",
                            flex: 1,
                            minWidth: 0,
                          }}
                        >
                          SHA-256: {appUpdateInfo.sha256}
                        </span>
                        <button
                          type="button"
                          className="code-action-btn"
                          onClick={() => {
                            void copyTextToClipboard(appUpdateInfo.sha256!).then((ok) => {
                              if (mountedRef.current) {
                                pushToast(
                                  ok ? "info" : "error",
                                  ok ? "Copied installer SHA-256 digest" : "Clipboard write failed"
                                );
                              }
                            });
                          }}
                        >
                          Copy SHA-256
                        </button>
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
                          whiteSpace: "pre-wrap",
                          overflowWrap: "anywhere",
                          lineHeight: 1.45,
                          maxHeight: "calc(140px * var(--ui-zoom, 1))",
                          overflowY: "auto",
                        }}
                      >
                        {appUpdateInfo.releaseNotes}
                      </div>
                    )}
                  </div>
                )}

                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", fontSize: "var(--fs-2xs)", color: "var(--ink-muted)" }}>
                  <span className="mono">
                    {lastUpdateCheckAt
                      ? `Last checked: ${new Date(lastUpdateCheckAt).toLocaleString()}`
                      : "Not checked yet"}
                    {settings.skippedUpdateVersion ? ` · Skipped v${settings.skippedUpdateVersion}` : ""}
                    {settings.updateSnoozedUntil && settings.updateSnoozedUntil > Date.now()
                      ? ` · Snoozed until ${new Date(settings.updateSnoozedUntil).toLocaleDateString()}`
                      : ""}
                  </span>
                  {(settings.skippedUpdateVersion ||
                    (settings.updateSnoozedUntil && settings.updateSnoozedUntil > Date.now())) && (
                    <button
                      type="button"
                      className="code-action-btn"
                      onClick={() => {
                        updateSettings({ skippedUpdateVersion: null, updateSnoozedUntil: null });
                        announce("Reset skipped and snoozed update preferences", "verbose");
                        restoreFocusSafe(
                          () => checkUpdatesBtnRef.current,
                          () => searchInputRef.current
                        );
                      }}
                    >
                      Reset declined
                    </button>
                  )}
                </div>
              </div>

              <div
                style={{
                  padding: "10px 14px",
                  borderRadius: 6,
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 4,
                }}
              >
                <div className="eyebrow">Proprietary Software License</div>
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)", lineHeight: 1.5 }}>
                  Copyright &copy; 2026 Eric Jang (<span className="mono">dealign.ai</span>). All Rights Reserved. Unauthorized copying, cloning, modification, white-labeling, reverse engineering, or redistribution of <span className="mono">abliterated.tools</span> or its source and assets is strictly prohibited without prior written authorization.
                </div>
              </div>

              <div
                style={{
                  padding: "12px 14px",
                  borderRadius: 6,
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--border-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                <div className="eyebrow">Creator &amp; Maintainer</div>
                <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-primary)", fontWeight: 600 }}>
                  Eric Jang &middot; <span style={{ color: "var(--accent-gold)" }}>dealign.ai</span>
                </div>
                <div className="mono" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-secondary)" }}>
                  Contact: eric@dealign.ai &middot; X: @dealignai
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap", marginTop: 2 }}>
                  <button
                    type="button"
                    className="pill-btn gold"
                    onClick={() => openVerifiedLink("https://abliterated.tools")}
                  >
                    <Globe size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span className="pill-btn-label">abliterated.tools</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn gold-outline"
                    onClick={() => openVerifiedLink("https://x.com/dealignai")}
                  >
                    <Globe size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span className="pill-btn-label">Follow @dealignai on X</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => openVerifiedLink("https://dealign.ai")}
                  >
                    <Globe size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span className="pill-btn-label">dealign.ai</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => openVerifiedLink("mailto:eric@dealign.ai")}
                  >
                    <span className="pill-btn-label">Email eric@dealign.ai</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => {
                      void copyTextToClipboard("eric@dealign.ai").then((ok) => {
                        if (mountedRef.current) {
                          pushToast(ok ? "success" : "error", ok ? "Copied eric@dealign.ai to clipboard" : "Failed copying email");
                          announce(ok ? "Copied eric@dealign.ai to clipboard" : "Failed copying email", "verbose");
                        }
                      });
                    }}
                  >
                    <Copy size={11} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <span className="pill-btn-label">Copy Email</span>
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    onClick={() => openVerifiedLink("https://github.com/jjang-ai/abliteratedtools")}
                  >
                    <span className="pill-btn-label">GitHub Repository</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
        </div>
      </div>
    </div>
  );
};
