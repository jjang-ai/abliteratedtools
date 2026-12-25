// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { AgentThread, ToolCallCard } from "@abliterated/contracts";
import { pathBasename } from "./pathUtils";

export type ToolCategory =
  | "read"
  | "search"
  | "edit"
  | "shell"
  | "browser"
  | "http"
  | "security"
  | "web3"
  | "state"
  | "swarm"
  | "mcp";

export interface ToolPresentation {
  category: ToolCategory;
  verb: string;
  target: string;
  compactSummary: string;
  groupableRead: boolean;
  isImageArtifact: boolean;
}

const IMAGE_EXT_RE = /\.(png|jpe?g|webp|gif)$/i;

export const GROUPABLE_READ_TOOL_NAMES = new Set<string>([
  "fs_read_file",
  "fs_read_batch",
  "fs_list_dir",
  "fs_stat",
  "find_files",
  "search_workspace",
  "workspace_symbols",
  "find_references",
  "git_status",
  "git_diff",
  "git_log",
  "git_show",
  "git_branches",
  "read_terminal_output",
  "bg_process_list",
  "bg_process_logs",
  "scope_check",
  "scope_list_rules",
  "decode_transform",
  "workspace_sbom",
  "run_sast_scan",
  "audit_surface_radar",
  "proxy_query_traffic",
  "engagement_query_findings",
  "engagement_list_checkpoints",
  "intent_dag_query",
  "web3_detect_stack",
  "web3_security_scan",
  "web3_crypto_toolkit",
  "web3_invariant_scaffold",
]);

function stripLeadingVerb(summary: string, prefixes: string[]): string {
  const trimmed = summary.trim();
  const lower = trimmed.toLowerCase();
  for (const p of prefixes) {
    if (lower.startsWith(p.toLowerCase())) {
      const rest = trimmed.slice(p.length).trim();
      if (rest) return rest;
    }
  }
  return trimmed;
}

export function isGroupableReadTool(tc: ToolCallCard): boolean {
  if (tc.checkpointId) return false;
  if (tc.status === "error" || tc.status === "blocked" || tc.status === "awaiting-approval") {
    return false;
  }
  if (GROUPABLE_READ_TOOL_NAMES.has(tc.toolName)) return true;
  if (
    (tc.toolName === "agent_memory" ||
      tc.toolName === "agent_blackboard" ||
      tc.toolName === "scope_manage_rules" ||
      tc.toolName === "workbench_control" ||
      tc.toolName === "proxy_pool" ||
      tc.toolName === "local_proxy_control" ||
      tc.toolName === "sandbox_exec" ||
      tc.toolName === "headless_browser") &&
    /^(listed|read|status|checked|roe scope:|workbench status|proxy status|proxy pool:|local root ca|local mitm proxy|sandbox status:|browser status:|workspace memory empty|memory ['"]|no sibling streams|shared blackboard empty)/i.test(
      tc.summary.trim()
    )
  ) {
    return true;
  }
  return false;
}

export function summarizeReadGroup(items: readonly ToolCallCard[]): string {
  let reads = 0;
  let searches = 0;
  let gitOps = 0;
  let secChecks = 0;
  let other = 0;
  let anyRunning = false;
  let runningTarget = "";

  for (const tc of items) {
    if (tc.status === "running") {
      anyRunning = true;
      runningTarget = tc.filePath ? pathBasename(tc.filePath) : tc.summary.slice(0, 40);
    }
    if (tc.toolName.startsWith("fs_") || tc.toolName === "find_files") {
      reads += 1;
    } else if (
      tc.toolName === "search_workspace" ||
      tc.toolName === "workspace_symbols" ||
      tc.toolName === "find_references"
    ) {
      searches += 1;
    } else if (tc.toolName.startsWith("git_")) {
      gitOps += 1;
    } else if (
      tc.toolName.startsWith("web3_") ||
      tc.toolName.startsWith("scope_") ||
      tc.toolName === "run_sast_scan" ||
      tc.toolName === "workspace_sbom" ||
      tc.toolName === "audit_surface_radar" ||
      tc.toolName === "proxy_query_traffic" ||
      tc.toolName === "engagement_query_findings" ||
      tc.toolName === "engagement_list_checkpoints"
    ) {
      secChecks += 1;
    } else {
      other += 1;
    }
  }

  if (anyRunning) {
    return runningTarget
      ? `Exploring (${items.length}) · ${runningTarget}…`
      : `Exploring ${items.length} workspace items…`;
  }

  const parts: string[] = [];
  if (reads > 0) parts.push(`${reads} file${reads === 1 ? "" : "s"}`);
  if (searches > 0) parts.push(`${searches} search${searches === 1 ? "" : "es"}`);
  if (gitOps > 0) parts.push(`${gitOps} git`);
  if (secChecks > 0) parts.push(`${secChecks} check${secChecks === 1 ? "" : "s"}`);
  if (other > 0) parts.push(`${other} item${other === 1 ? "" : "s"}`);

  return parts.length > 0 ? `Explored ${parts.join(", ")}` : `Explored ${items.length} items`;
}

export function formatToolPresentation(tc: ToolCallCard): ToolPresentation {
  const name = tc.toolName;
  const rawSummary = (tc.summary || name).trim();
  const baseFile = tc.filePath ? pathBasename(tc.filePath) : "";
  const isImageArtifact = Boolean(tc.filePath && IMAGE_EXT_RE.test(tc.filePath));
  const running = tc.status === "running";

  if (name === "fs_read_file" || name === "fs_read_batch" || name === "fs_stat") {
    const verb = running ? "Reading" : "Read";
    const target = baseFile || stripLeadingVerb(rawSummary, ["Read ", "Reading ", "Inspected "]);
    return {
      category: "read",
      verb,
      target,
      compactSummary: target,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (name === "fs_list_dir" || name === "find_files") {
    const verb = running ? "Listing" : "Listed";
    const target = stripLeadingVerb(rawSummary, ["Listed ", "Found ", "Listing "]);
    return {
      category: "read",
      verb,
      target,
      compactSummary: target,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (name === "search_workspace" || name === "workspace_symbols" || name === "find_references") {
    const verb = running ? "Searching" : "Searched";
    const target = stripLeadingVerb(rawSummary, ["Searched ", "Found ", "Searching "]);
    return {
      category: "search",
      verb,
      target,
      compactSummary: target,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (
    name === "fs_edit_patch" ||
    name === "fs_edit_lines" ||
    name === "fs_multi_edit" ||
    name === "fs_write_file" ||
    name === "fs_create_dir" ||
    name === "fs_move_file" ||
    name === "fs_delete_file"
  ) {
    const verb =
      name === "fs_delete_file"
        ? running ? "Deleting" : "Deleted"
        : name === "fs_move_file"
          ? running ? "Moving" : "Moved"
          : name === "fs_create_dir"
            ? running ? "Creating dir" : "Created dir"
            : name === "fs_write_file"
              ? running ? "Writing" : "Wrote"
              : running ? "Editing" : "Edited";
    const target = baseFile || stripLeadingVerb(rawSummary, ["Patched ", "Edited ", "Wrote ", "Created ", "Deleted ", "Moved "]);
    return {
      category: "edit",
      verb,
      target,
      compactSummary: rawSummary,
      groupableRead: false,
      isImageArtifact,
    };
  }
  if (
    name === "pty_exec" ||
    name === "sandbox_exec" ||
    name.startsWith("bg_process_") ||
    name === "read_terminal_output"
  ) {
    const verb =
      name === "sandbox_exec"
        ? running ? "Sandbox" : "Sandboxed"
        : name === "bg_process_start"
          ? running ? "Starting BG" : "Started BG"
          : name === "bg_process_stop"
            ? "Stopped BG"
            : name === "bg_process_list"
              ? "BG List"
              : name === "bg_process_logs"
                ? "BG Logs"
                : name === "bg_process_write_stdin"
                  ? "BG Input"
                  : name === "read_terminal_output"
                    ? "Terminal"
                    : "$";
    const target = stripLeadingVerb(rawSummary, ["Executed ", "Ran ", "Running ", "Started background process "]);
    return {
      category: "shell",
      verb,
      target,
      compactSummary: rawSummary,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (name === "headless_browser") {
    const verb = isImageArtifact
      ? running ? "Capturing" : "Screenshot"
      : running ? "Browsing" : "Browser";
    return {
      category: "browser",
      verb,
      target: rawSummary,
      compactSummary: rawSummary,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (
    name === "http_send_request" ||
    name === "http_fuzz_batch" ||
    name === "http_security_audit" ||
    name === "proxy_pool" ||
    name === "local_proxy_control" ||
    name === "proxy_query_traffic"
  ) {
    const verb =
      name === "proxy_pool"
        ? "Proxy Pool"
        : name === "local_proxy_control"
          ? "MITM Proxy"
          : name === "proxy_query_traffic"
            ? "HTTPQL"
            : name === "http_fuzz_batch"
              ? "HTTP Fuzz"
              : name === "http_security_audit"
                ? "HTTP Audit"
                : "HTTP";
    return {
      category: "http",
      verb,
      target: stripLeadingVerb(rawSummary, ["HTTP security audit ", "HTTP "]),
      compactSummary: rawSummary,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (name.startsWith("web3_")) {
    const verb =
      name === "web3_detect_stack"
        ? "Web3 Stack"
        : name === "web3_security_scan"
          ? "Web3 Scan"
          : name === "web3_crypto_toolkit"
            ? "Web3 Crypto"
            : name === "web3_invariant_scaffold"
              ? "Invariant"
              : "Web3 RPC";
    return {
      category: "web3",
      verb,
      target: stripLeadingVerb(rawSummary, ["Web3 security scan ", "Detected ", "Generated ", "JSON-RPC "]),
      compactSummary: rawSummary,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (
    name === "run_sast_scan" ||
    name === "run_scanner" ||
    name === "audit_surface_radar" ||
    name === "workspace_sbom" ||
    name === "scope_check" ||
    name === "scope_list_rules" ||
    name === "scope_manage_rules" ||
    name === "engagement_upsert_finding" ||
    name === "engagement_prove_goal" ||
    name === "engagement_query_findings" ||
    name === "engagement_list_checkpoints" ||
    name === "decode_transform"
  ) {
    const verb =
      name === "run_sast_scan"
        ? "SAST"
        : name === "run_scanner"
          ? "Scanner"
          : name === "audit_surface_radar"
            ? "Radar"
            : name === "workspace_sbom"
              ? "SBOM"
              : name === "engagement_upsert_finding"
                ? "Finding"
                : name === "engagement_prove_goal"
                  ? "Prove Goal"
                  : name.startsWith("scope_")
                    ? "RoE Scope"
                    : name === "decode_transform"
                      ? "Decode"
                      : "Engagement";
    return {
      category: "security",
      verb,
      target: stripLeadingVerb(rawSummary, ["SAST sweep ", "SBOM inventory: ", "RoE Scope: "]),
      compactSummary: rawSummary,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (
    name === "agent_todo_plan" ||
    name === "agent_memory" ||
    name === "agent_blackboard" ||
    name === "intent_dag_upsert_node" ||
    name === "intent_dag_query" ||
    name === "workbench_control"
  ) {
    const verb =
      name === "agent_todo_plan"
        ? "Plan"
        : name === "workbench_control"
          ? "Workbench"
          : name === "agent_memory"
          ? "Memory"
          : name === "intent_dag_upsert_node" || name === "intent_dag_query"
            ? "Intent DAG"
            : "Blackboard";
    return {
      category: "state",
      verb,
      target: stripLeadingVerb(rawSummary, ["Updated DAG node ", "Updated plan "]),
      compactSummary: rawSummary,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  if (name === "spawn_subagent_task" || name.startsWith("worker_")) {
    return {
      category: "swarm",
      verb: running ? "Sub-Agent…" : "Sub-Agent",
      target: rawSummary,
      compactSummary: rawSummary,
      groupableRead: false,
      isImageArtifact,
    };
  }
  if (name.startsWith("mcp__")) {
    const parts = name.slice(5).split("__");
    const label = parts.length >= 2 ? `${parts[0]}/${parts[1]}` : name.slice(5);
    return {
      category: "mcp",
      verb: label,
      target: rawSummary,
      compactSummary: rawSummary,
      groupableRead: false,
      isImageArtifact,
    };
  }
  if (name.startsWith("git_")) {
    return {
      category: "read",
      verb: name.replace("git_", "git "),
      target: rawSummary,
      compactSummary: rawSummary,
      groupableRead: isGroupableReadTool(tc),
      isImageArtifact,
    };
  }
  return {
    category: "state",
    verb: name,
    target: rawSummary,
    compactSummary: rawSummary,
    groupableRead: isGroupableReadTool(tc),
    isImageArtifact,
  };
}

/**
 * Extracts a blocked hostname / host:port from a scope-blocked tool card so every
 * execution surface (IDE AgentDock, Pure Harness Trajectory, Swarm Lane Inspector)
 * offers a consistent one-click `Allow <host> in Scope & Retry` action.
 */
export function extractBlockedScopeHost(tc: ToolCallCard): string | null {
  if (tc.status !== "blocked") return null;
  const hay = `${tc.summary ?? ""}\n${tc.outputPreview ?? ""}`;
  if (!/scope|rules of engagement|out[- ]of[- ]scope|not authorized/i.test(hay)) return null;
  const full = `${hay}\n${tc.argsPreview ?? ""}`;
  const rawUrlMatch = full.match(/(?:https?|wss?):\/\/[^\s"'<>)}\]]+/i);
  if (rawUrlMatch?.[0]) {
    try {
      const parsed = new URL(rawUrlMatch[0]);
      if (parsed.host) return parsed.host;
    } catch {
      // fall through to regex fallback
    }
  }
  const urlMatch = full.match(/(?:https?|wss?):\/\/(?:[^@\s"'/]+@)?(\[[0-9a-fA-F:]+\](?::\d+)?|[a-zA-Z0-9._-]+(?::\d+)?)/i);
  if (urlMatch?.[1]) return urlMatch[1];
  const hostMatch = full.match(
    /(?:target|host|domain|url)["']?\s*[:=]\s*["']?(\[[0-9a-fA-F:]+\](?::\d+)?|[a-zA-Z0-9._-]+(?::\d+)?)/i
  );
  if (
    hostMatch?.[1] &&
    (/[a-zA-Z0-9]\.[a-zA-Z0-9]|localhost|^\d+\.\d+\.\d+\.\d+|^\[[0-9a-fA-F:]+\]/.test(hostMatch[1]))
  ) {
    return hostMatch[1];
  }
  return null;
}

/**
 * Unified compaction eligibility predicate shared across IDE AgentDock, Pure Harness,
 * Settings, and native menu commands (must match backend `compactActiveThread` threshold).
 */
export function canCompactThread(thread: AgentThread | null | undefined): boolean {
  return Boolean(thread && thread.messages.length >= 2);
}

export interface PendingThreadApprovalMatch {
  threadId: string;
  threadTitle: string;
  messageId: string;
  toolCall: ToolCallCard;
  isDescendant: boolean;
}

/**
 * Finds the first pending `awaiting-approval` tool call on `threadId` OR any nested
 * child subagent thread (cycle-safe BFS) so parent subagent cards, Swarm lanes, Harness
 * pills, and the Workspace Rail never mask a waiting approval as "running".
 */
export function getPendingApprovalForThread(
  threadId: string,
  threads: readonly AgentThread[]
): PendingThreadApprovalMatch | null {
  if (!threadId || threads.length === 0) return null;
  const byId = new Map<string, AgentThread>();
  const childrenByParent = new Map<string, AgentThread[]>();
  for (const t of threads) {
    byId.set(t.id, t);
    if (t.parentThreadId) {
      const list = childrenByParent.get(t.parentThreadId) ?? [];
      list.push(t);
      childrenByParent.set(t.parentThreadId, list);
    }
  }
  const visited = new Set<string>();
  const queue: Array<{ id: string; isDescendant: boolean }> = [{ id: threadId, isDescendant: false }];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (visited.has(cur.id)) continue;
    visited.add(cur.id);
    const thread = byId.get(cur.id);
    if (!thread) continue;
    for (let mi = thread.messages.length - 1; mi >= 0; mi -= 1) {
      const m = thread.messages[mi];
      if (!m.toolCalls || m.toolCalls.length === 0) continue;
      for (const tc of m.toolCalls) {
        if (tc.status === "awaiting-approval" && tc.approvalId) {
          return {
            threadId: thread.id,
            threadTitle: thread.title,
            messageId: m.id,
            toolCall: tc,
            isDescendant: cur.isDescendant,
          };
        }
      }
    }
    const kids = childrenByParent.get(cur.id);
    if (kids) {
      for (const kid of kids) {
        if (!visited.has(kid.id)) {
          queue.push({ id: kid.id, isDescendant: true });
        }
      }
    }
  }
  return null;
}
