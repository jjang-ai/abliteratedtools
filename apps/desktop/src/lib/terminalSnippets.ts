// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { stripWindowsVerbatimPrefix } from "./pathUtils";

export const TERMINAL_SNIPPETS_STORAGE_KEY = "abliterated.termSnippets.v1";
const MAX_SNIPPET_WORKSPACES = 50;
export const MAX_CUSTOM_SNIPPETS_PER_WORKSPACE = 30;
const MAX_SNIPPET_CMD_CHARS = 1024;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export type TerminalSnippetCategory = "custom" | "git" | "rust" | "node" | "python" | "go" | "make";

export interface TerminalSnippet {
  id: string;
  label: string;
  command: string;
  category: TerminalSnippetCategory;
  builtin?: boolean;
  createdAt?: string;
}

export function normalizeSnippetWorkspaceKey(rootPath: string): string {
  return stripWindowsVerbatimPrefix(rootPath.trim())
    .replace(/\\/g, "/")
    .replace(/\/+$/, "")
    .toLowerCase();
}

export function sanitizeSnippetLabel(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(/[\x00-\x1f\x7f-\x9f\u0085\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.length > 48 ? `${cleaned.slice(0, 47)}…` : cleaned;
}

/**
 * Strips 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/2-byte escape sequences (including unterminated
 * sequences to EOL), ALL C0/C1 control chars, Unicode line breaks, and Trojan Source BiDi /
 * zero-width characters so staged commands NEVER auto-execute and cannot visually spoof payloads.
 */
export function sanitizeTerminalCommand(
  raw: string,
  shellPrefix: "sh" | "ps" | "zsh" | "bash" | string = "zsh"
): string {
  if (typeof raw !== "string" || !raw) return "";
  const stripLine = (line: string) =>
    line
      // 1. 7-bit & 8-bit CSI sequences (disjoint character classes -> linear time)
      .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, "")
      // 2. 7-bit & 8-bit OSC sequences (including unterminated payloads through EOL)
      .replace(/(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)/g, "")
      // 3. 7-bit & 8-bit DCS/SOS/PM/APC sequences (including unterminated payloads through EOL)
      .replace(/(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|$)/g, "")
      // 4. 2-byte ESC sequences
      .replace(/\x1b[@-Z\\-_]/g, "")
      // 5. All remaining C0/C1 controls + BiDi overrides/isolates + zero-width/BOM characters
      .replace(/[\x00-\x1f\x7f-\x9f\u0085\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, "")
      .trim();

  const joiner = shellPrefix === "ps" ? "; " : " && ";
  const joined = raw
    .split(/\r\n?|\n|\u0085|\u2028|\u2029/g)
    .map(stripLine)
    .filter((l) => l.length > 0 && !l.startsWith("#"))
    .join(joiner);

  if (joined.length <= MAX_SNIPPET_CMD_CHARS) return joined;
  // Truncate cleanly without splitting a UTF-16 surrogate pair
  let cut = MAX_SNIPPET_CMD_CHARS;
  const lastCode = joined.charCodeAt(cut - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    cut -= 1;
  }
  return joined.slice(0, cut).trimEnd();
}

/**
 * Dynamically detects workspace-relevant verification & inspection commands based strictly on
 * manifests actually present at the workspace root (zero hardcoded project paths).
 */
export function detectWorkspaceBuiltinSnippets(
  rootFileNames: readonly string[],
  isGitRepo: boolean
): TerminalSnippet[] {
  const names = new Set(rootFileNames.map((n) => n.trim().toLowerCase()));
  const out: TerminalSnippet[] = [];

  if (isGitRepo) {
    out.push(
      { id: "builtin:git-status", label: "Git Status", command: "git status -sb", category: "git", builtin: true },
      { id: "builtin:git-diff-stat", label: "Git Diff Stat", command: "git diff --stat", category: "git", builtin: true },
      { id: "builtin:git-log", label: "Recent Commits", command: "git log --oneline -n 15", category: "git", builtin: true }
    );
  }

  if (names.has("cargo.toml")) {
    out.push(
      { id: "builtin:cargo-test", label: "Cargo Test", command: "cargo test --workspace", category: "rust", builtin: true },
      {
        id: "builtin:cargo-clippy",
        label: "Cargo Clippy",
        command: "cargo clippy --workspace --all-targets -- -D warnings",
        category: "rust",
        builtin: true,
      },
      { id: "builtin:cargo-check", label: "Cargo Check", command: "cargo check --workspace", category: "rust", builtin: true }
    );
  }

  if (names.has("package.json")) {
    out.push(
      { id: "builtin:npm-test", label: "NPM Test", command: "npm test", category: "node", builtin: true },
      { id: "builtin:npm-build", label: "NPM Build", command: "npm run build", category: "node", builtin: true }
    );
    if (names.has("tsconfig.json")) {
      out.push({
        id: "builtin:tsc-check",
        label: "TypeScript Check",
        command: "npx tsc --noEmit",
        category: "node",
        builtin: true,
      });
    }
  }

  if (names.has("pyproject.toml") || names.has("requirements.txt") || names.has("setup.py")) {
    out.push(
      { id: "builtin:pytest", label: "Pytest", command: "pytest -q", category: "python", builtin: true },
      { id: "builtin:ruff", label: "Ruff Check", command: "ruff check .", category: "python", builtin: true }
    );
  }

  if (names.has("go.mod")) {
    out.push(
      { id: "builtin:go-test", label: "Go Test", command: "go test ./...", category: "go", builtin: true },
      { id: "builtin:go-vet", label: "Go Vet", command: "go vet ./...", category: "go", builtin: true }
    );
  }

  if (names.has("makefile") || names.has("gnumakefile")) {
    out.push({ id: "builtin:make-test", label: "Make Test", command: "make test", category: "make", builtin: true });
  }

  return out;
}

export function sanitizeTerminalSnippetsMap(
  raw: unknown,
  shellPrefix = "zsh"
): Record<string, TerminalSnippet[]> {
  const out: Record<string, TerminalSnippet[]> = Object.create(null);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const entries = Object.entries(raw as Record<string, unknown>).slice(0, MAX_SNIPPET_WORKSPACES);

  for (const [key, val] of entries) {
    const cleanKey = normalizeSnippetWorkspaceKey(key);
    if (!cleanKey || FORBIDDEN_KEYS.has(cleanKey) || !Array.isArray(val)) continue;
    const cleanList: TerminalSnippet[] = [];
    const seenIds = new Set<string>();
    let restoredSeq = 0;
    for (const item of val) {
      if (cleanList.length >= MAX_CUSTOM_SNIPPETS_PER_WORKSPACE) break;
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const rec = item as Record<string, unknown>;
      const label = sanitizeSnippetLabel(rec.label);
      const command = sanitizeTerminalCommand(typeof rec.command === "string" ? rec.command : "", shellPrefix);
      if (!label || !command) continue;
      if (
        cleanList.some(
          (e) => e.label.toLowerCase() === label.toLowerCase() || e.command === command
        )
      ) {
        continue;
      }
      const rawId = typeof rec.id === "string" ? rec.id.replace(/[\x00-\x1f\x7f]/g, "").trim() : "";
      let id = rawId && rawId.length <= 96 && !seenIds.has(rawId) ? rawId : "";
      if (!id) {
        do {
          restoredSeq += 1;
          id = `custom:restored-${restoredSeq}`;
        } while (seenIds.has(id));
      }
      seenIds.add(id);
      const createdAt =
        typeof rec.createdAt === "string" && !Number.isNaN(Date.parse(rec.createdAt))
          ? rec.createdAt
          : new Date(0).toISOString();
      cleanList.push({ id, label, command, category: "custom", builtin: false, createdAt });
    }
    if (cleanList.length > 0) {
      out[cleanKey] = cleanList;
    }
  }
  return out;
}

function readMapFromStorage(shellPrefix = "zsh"): Record<string, TerminalSnippet[]> {
  if (typeof localStorage === "undefined") return Object.create(null);
  try {
    const raw = localStorage.getItem(TERMINAL_SNIPPETS_STORAGE_KEY);
    if (!raw) return Object.create(null);
    return sanitizeTerminalSnippetsMap(JSON.parse(raw), shellPrefix);
  } catch {
    return Object.create(null);
  }
}

function writeMapToStorage(map: Record<string, TerminalSnippet[]>): void {
  if (typeof localStorage === "undefined") return;
  try {
    const sorted = Object.entries(map)
      .filter(([, list]) => list.length > 0)
      .sort((a, b) => {
        const latestA = a[1].reduce((m, x) => ((x.createdAt ?? "") > m ? (x.createdAt ?? "") : m), "");
        const latestB = b[1].reduce((m, x) => ((x.createdAt ?? "") > m ? (x.createdAt ?? "") : m), "");
        return latestB.localeCompare(latestA);
      })
      .slice(0, MAX_SNIPPET_WORKSPACES);
    localStorage.setItem(TERMINAL_SNIPPETS_STORAGE_KEY, JSON.stringify(Object.fromEntries(sorted)));
  } catch {
    // ignore storage quota errors
  }
}

export function loadWorkspaceTerminalSnippets(rootPath: string, shellPrefix = "zsh"): TerminalSnippet[] {
  const key = normalizeSnippetWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return [];
  const map = readMapFromStorage(shellPrefix);
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : [];
}

export interface AddSnippetResult {
  added: boolean;
  reason?: "empty" | "duplicate" | "capped" | "invalid-workspace";
  snippet: TerminalSnippet | null;
  snippets: TerminalSnippet[];
}

export function addWorkspaceTerminalSnippet(
  rootPath: string,
  rawLabel: string,
  rawCommand: string,
  shellPrefix = "zsh",
  createdAt = new Date().toISOString()
): AddSnippetResult {
  const key = normalizeSnippetWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) {
    return { added: false, reason: "invalid-workspace", snippet: null, snippets: [] };
  }
  const label = sanitizeSnippetLabel(rawLabel);
  const command = sanitizeTerminalCommand(rawCommand, shellPrefix);
  const map = readMapFromStorage(shellPrefix);
  const prev = Object.prototype.hasOwnProperty.call(map, key) ? map[key] : [];

  if (!label || !command) {
    return { added: false, reason: "empty", snippet: null, snippets: prev };
  }
  if (prev.some((s) => s.label.toLowerCase() === label.toLowerCase() || s.command === command)) {
    return { added: false, reason: "duplicate", snippet: null, snippets: prev };
  }
  if (prev.length >= MAX_CUSTOM_SNIPPETS_PER_WORKSPACE) {
    return { added: false, reason: "capped", snippet: null, snippets: prev };
  }

  const rand =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const snippet: TerminalSnippet = {
    id: `custom:${rand}`,
    label,
    command,
    category: "custom",
    builtin: false,
    createdAt,
  };
  const next = [snippet, ...prev];
  map[key] = next;
  writeMapToStorage(map);
  return { added: true, snippet, snippets: next };
}

export function removeWorkspaceTerminalSnippet(
  rootPath: string,
  snippetId: string,
  shellPrefix = "zsh"
): TerminalSnippet[] {
  const key = normalizeSnippetWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return [];
  const map = readMapFromStorage(shellPrefix);
  if (!Object.prototype.hasOwnProperty.call(map, key)) return [];
  const next = map[key].filter((s) => s.id !== snippetId);
  if (next.length === 0) {
    delete map[key];
  } else {
    map[key] = next;
  }
  writeMapToStorage(map);
  return next;
}

export function clearWorkspaceTerminalSnippets(rootPath: string): void {
  const key = normalizeSnippetWorkspaceKey(rootPath);
  if (!key || FORBIDDEN_KEYS.has(key)) return;
  const map = readMapFromStorage();
  if (Object.prototype.hasOwnProperty.call(map, key)) {
    delete map[key];
    writeMapToStorage(map);
  }
}
