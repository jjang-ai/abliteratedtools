// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { CustomPromptSnippet } from "@abliterated/contracts";

export const BUILTIN_SLASH_CMDS = new Set([
  "/audit",
  "/autonomous-build",
  "/smart-contract-audit",
  "/invariant-campaign",
  "/diff-scan",
  "/sbom",
  "/swarm",
  "/repeater",
  "/scope",
  "/compact",
  "/new",
]);

export const MAX_CUSTOM_SNIPPETS = 40;
export const MAX_SNIPPET_CMD_LEN = 32;
export const MAX_SNIPPET_LABEL_LEN = 64;
export const MAX_SNIPPET_PROMPT_LEN = 4000;

/** Normalizes a slash command to lowercase `/[a-z0-9][a-z0-9_-]*`. */
export function normalizeSlashCmd(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^\/+/, "")
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, MAX_SNIPPET_CMD_LEN);
  return cleaned ? `/${cleaned}` : "";
}

export function validateCustomSnippetDraft(
  draft: { cmd: string; label: string; prompt: string },
  existing: CustomPromptSnippet[],
  editingId?: string | null
): { ok: true; cmd: string; label: string; prompt: string } | { ok: false; error: string } {
  const cmd = normalizeSlashCmd(draft.cmd);
  if (!cmd || !/^\/[a-z0-9][a-z0-9_-]{0,31}$/.test(cmd)) {
    return {
      ok: false,
      error: "Command must start with a letter or digit (e.g. /review-pr or /rust-tests).",
    };
  }
  if (BUILTIN_SLASH_CMDS.has(cmd)) {
    return {
      ok: false,
      error: `${cmd} is a built-in slash command. Choose a different command name.`,
    };
  }
  const duplicate = existing.find((s) => s.cmd === cmd && s.id !== editingId);
  if (duplicate) {
    return {
      ok: false,
      error: `A custom snippet for ${cmd} already exists.`,
    };
  }
  if (!editingId && existing.length >= MAX_CUSTOM_SNIPPETS) {
    return {
      ok: false,
      error: `Maximum of ${MAX_CUSTOM_SNIPPETS} custom slash snippets reached.`,
    };
  }

  const label = draft.label.trim().slice(0, MAX_SNIPPET_LABEL_LEN);
  if (!label) {
    return { ok: false, error: "Snippet label is required." };
  }

  const prompt = draft.prompt.trim().slice(0, MAX_SNIPPET_PROMPT_LEN);
  if (!prompt) {
    return { ok: false, error: "Prompt body cannot be empty." };
  }
  if (/^__[A-Z0-9_]+__$/.test(prompt)) {
    return {
      ok: false,
      error: "Prompt body cannot use reserved internal directive syntax.",
    };
  }

  return { ok: true, cmd, label, prompt };
}

/** Validates and strips malformed, duplicate, or reserved entries from persisted/imported custom snippets. */
export function sanitizeCustomPromptSnippets(raw: unknown): CustomPromptSnippet[] {
  if (!Array.isArray(raw)) return [];
  const seenCmds = new Set<string>();
  const seenIds = new Set<string>();
  const out: CustomPromptSnippet[] = [];

  for (let i = 0; i < raw.length && out.length < MAX_CUSTOM_SNIPPETS; i += 1) {
    const entry = raw[i];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    const obj = entry as Record<string, unknown>;
    if (typeof obj.cmd !== "string" || typeof obj.label !== "string" || typeof obj.prompt !== "string") {
      continue;
    }

    const cmd = normalizeSlashCmd(obj.cmd);
    if (!cmd || !/^\/[a-z0-9][a-z0-9_-]{0,31}$/.test(cmd)) continue;
    if (BUILTIN_SLASH_CMDS.has(cmd) || seenCmds.has(cmd)) continue;

    const label = obj.label.trim().slice(0, MAX_SNIPPET_LABEL_LEN);
    const prompt = obj.prompt.trim().slice(0, MAX_SNIPPET_PROMPT_LEN);
    if (!label || !prompt || /^__[A-Z0-9_]+__$/.test(prompt)) continue;

    const rawId = typeof obj.id === "string" ? obj.id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 48) : "";
    let id = rawId || `snip-${cmd.slice(1)}-${i}`;
    while (seenIds.has(id)) {
      id = `${id}-${out.length}`;
    }

    seenCmds.add(cmd);
    seenIds.add(id);
    out.push({ id, cmd, label, prompt });
  }

  return out;
}
