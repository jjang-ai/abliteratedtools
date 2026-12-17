// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

const SAFE_RULE_ID = /^[A-Z0-9_-]{2,36}$/i;

export interface SastIgnoreEdit {
  placement: "inline" | "above";
  text: string;
}

function isContainerFileContext(language: string | undefined, filePath: string | undefined): boolean {
  const lang = (language ?? "").toLowerCase();
  const base = (filePath ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
  return (
    lang === "dockerfile" ||
    lang === "containerfile" ||
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base.endsWith(".dockerfile") ||
    base === "containerfile" ||
    base.startsWith("containerfile.") ||
    base.endsWith(".containerfile")
  );
}

function isJsonFileContext(language: string | undefined, filePath: string | undefined): boolean {
  const lang = (language ?? "").toLowerCase();
  if (lang === "jsonc") return false;
  if (lang === "json") return true;
  const base = (filePath ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
  return base.endsWith(".json");
}

function isLineOnlyHashManifest(filePath: string | undefined): boolean {
  const base = (filePath ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
  return (
    base === ".npmrc" ||
    base === "pip.conf" ||
    base === "pip.ini" ||
    /^requirements(?:[._-][a-z0-9_-]+)*\.txt$/i.test(base) ||
    /^constraints(?:[._-][a-z0-9_-]+)*\.txt$/i.test(base)
  );
}

/**
 * Builds a language-appropriate inline `abliterated-ignore: <RULE_ID>` suffix comment
 * matching `crates/abliterated-security/src/sast.rs`'s `is_suppressed_inline` matcher.
 * Returns `null` if `ruleId` fails strict validation or the file format forbids comments (JSON).
 */
export function buildInlineSastIgnoreComment(
  language: string | undefined,
  filePath: string | undefined,
  ruleId: string
): string | null {
  const cleanRule = ruleId.trim();
  if (!SAFE_RULE_ID.test(cleanRule) || cleanRule.toLowerCase() === "all") return null;
  if (isJsonFileContext(language, filePath)) return null;

  const lang = (language ?? "").toLowerCase();
  const base = (filePath ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
  const ext = base.includes(".") ? base.slice(base.lastIndexOf(".") + 1) : base;
  const key = lang && lang !== "plaintext" ? lang : ext;

  if (
    isContainerFileContext(language, filePath) ||
    isLineOnlyHashManifest(filePath) ||
    key === "python" ||
    key === "py" ||
    key === "vyper" ||
    key === "vy" ||
    key === "ruby" ||
    key === "rb" ||
    key === "shell" ||
    key === "sh" ||
    key === "bash" ||
    key === "zsh" ||
    key === "yaml" ||
    key === "yml" ||
    key === "toml" ||
    key === "makefile" ||
    key === "ini" ||
    key === "tf" ||
    key === "tfvars" ||
    key === "hcl" ||
    key === "terraform"
  ) {
    return `  # abliterated-ignore: ${cleanRule}`;
  }
  if (key === "html" || key === "xml" || key === "svg" || key === "markdown" || key === "md") {
    return ` <!-- abliterated-ignore: ${cleanRule} -->`;
  }
  if (key === "css" || key === "scss" || key === "less") {
    return ` /* abliterated-ignore: ${cleanRule} */`;
  }
  if (key === "sql" || key === "lua" || key === "haskell") {
    return ` -- abliterated-ignore: ${cleanRule}`;
  }
  return ` // abliterated-ignore: ${cleanRule}`;
}

/**
 * Builds a syntax-safe SAST suppression edit for Monaco Quick Fix.
 * Dockerfiles / Containerfiles forbid end-of-line `#` comments, so they receive a
 * standalone preceding-line comment (`placement: "above"`) honored by `sast.rs`.
 */
export function buildSastIgnoreEdit(
  language: string | undefined,
  filePath: string | undefined,
  ruleId: string,
  lineText = ""
): SastIgnoreEdit | null {
  const cleanRule = ruleId.trim();
  if (!SAFE_RULE_ID.test(cleanRule) || cleanRule.toLowerCase() === "all") return null;
  if (isJsonFileContext(language, filePath)) return null;

  if (isContainerFileContext(language, filePath) || isLineOnlyHashManifest(filePath)) {
    const indent = lineText.match(/^[ \t]*/)?.[0] ?? "";
    return {
      placement: "above",
      text: `${indent}# abliterated-ignore: ${cleanRule}\n`,
    };
  }
  const inline = buildInlineSastIgnoreComment(language, filePath, cleanRule);
  if (!inline) return null;
  return { placement: "inline", text: inline };
}
