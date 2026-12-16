// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export type SearchScopePresetId = "all" | "code" | "tests" | "config" | "docs" | "security";

export interface SearchScopePreset {
  id: SearchScopePresetId;
  label: string;
  title: string;
  includeGlob: string;
  excludeGlob: string;
}

export const SEARCH_SCOPE_PRESETS: readonly SearchScopePreset[] = [
  {
    id: "all",
    label: "All",
    title: "Search all workspace files (clear include/exclude globs)",
    includeGlob: "",
    excludeGlob: "",
  },
  {
    id: "code",
    label: "Code",
    title: "Source code files excluding tests",
    includeGlob: "*.ts, *.tsx, *.js, *.jsx, *.rs, *.py, *.go, *.java, *.c, *.cpp, *.h",
    excludeGlob: "*.test.*, *.spec.*, *_test.*",
  },
  {
    id: "tests",
    label: "Tests",
    title: "Unit & integration test files only",
    includeGlob: "*.test.*, *.spec.*, *_test.*, *tests*",
    excludeGlob: "",
  },
  {
    id: "config",
    label: "Config",
    title: "Manifests, YAML, TOML, JSON, and Dockerfiles (excluding lockfiles)",
    includeGlob: "*.json, *.toml, *.yaml, *.yml, *.ini, *.conf, Dockerfile*",
    excludeGlob: "*lock*, package-lock.json",
  },
  {
    id: "docs",
    label: "Docs",
    title: "Markdown and plain-text documentation",
    includeGlob: "*.md, *.mdx, *.txt, *.rst",
    excludeGlob: "",
  },
  {
    id: "security",
    label: "Policy & CI",
    title: "CI workflows, containers, policy rules, IaC, and SARIF reports",
    includeGlob: "*.yml, *.yaml, Dockerfile*, .abliterated*, *.tf, *.sarif",
    excludeGlob: "",
  },
] as const;

function normGlob(raw: string): string {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .join(", ");
}

/**
 * Identifies which built-in SearchScopePreset matches the current include/exclude glob pair.
 */
export function detectActiveSearchPreset(
  includeGlob: string,
  excludeGlob: string
): SearchScopePresetId | null {
  const inc = normGlob(includeGlob);
  const exc = normGlob(excludeGlob);
  for (const preset of SEARCH_SCOPE_PRESETS) {
    if (normGlob(preset.includeGlob) === inc && normGlob(preset.excludeGlob) === exc) {
      return preset.id;
    }
  }
  return null;
}

const MAX_SEARCH_REGEX_LEN = 1000;

const RUST_FLAG_SET_RE = /^(?:[imsxUuR]+(?:-[imsxUuR]+)?|-[imsxUuR]+)$/;
const RUST_NAMED_CAPTURE_RE = /^([A-Za-z_][A-Za-z0-9_]*)>/;

/**
 * Normalizes Rust `regex` constructs outside `[...]` character classes so JS `RegExp`
 * can perform syntax validation without false-blocking valid Rust patterns like
 * `(?i)`, `foo(?i)bar`, `(?i:auth)`, `(?R)^line$`, or `(?P<id>\\d+)`, while still
 * rejecting invalid flag groups such as bare `(?-)` or `(?-:foo)`.
 */
function normalizeRustRegexForJsCheck(pattern: string): string {
  let out = "";
  let i = 0;
  let inCharClass = false;
  let charClassStart = -1;

  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === "\\") {
      out += ch;
      if (i + 1 < pattern.length) {
        out += pattern[i + 1];
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }

    if (inCharClass) {
      out += ch;
      if (ch === "]" && i > charClassStart) {
        inCharClass = false;
      }
      i += 1;
      continue;
    }

    if (ch === "[") {
      inCharClass = true;
      charClassStart = pattern[i + 1] === "^" ? i + 2 : i + 1;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "(" && pattern[i + 1] === "?") {
      // Rust / Python named capture group `(?P<name>...)`
      if (pattern[i + 2] === "P" && pattern[i + 3] === "<") {
        const rest = pattern.slice(i + 4);
        const m = RUST_NAMED_CAPTURE_RE.exec(rest);
        if (m) {
          out += "(?:";
          i += 4 + m[0].length;
          continue;
        }
      }

      // Inline flag group `(?flags)` or scoped flag group `(?flags:...)`
      let j = i + 2;
      while (j < pattern.length && /[imsxUuR-]/.test(pattern[j])) {
        j += 1;
      }
      if (j > i + 2 && (pattern[j] === ")" || pattern[j] === ":")) {
        const flags = pattern.slice(i + 2, j);
        if (RUST_FLAG_SET_RE.test(flags)) {
          if (pattern[j] === ")") {
            // Standalone inline flag modifier: strip cleanly
            i = j + 1;
            continue;
          }
          // Scoped flag non-capturing group `(?flags:...)` -> `(?:...)`
          out += "(?:";
          i = j + 1;
          continue;
        }
      }
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Validates regex syntax client-side before sending to Rust workspace search.
 * Accepts valid Rust ripgrep constructs like `(?i)`, `foo(?i)bar`, `(?i:auth)`, `(?R)`,
 * and `(?P<id>\\d+)` without false errors while rejecting invalid groups such as `(?-)`.
 * Returns `null` when valid (or when `isRegex` is false / pattern empty), or a concise error message.
 */
export function validateSearchRegex(pattern: string, isRegex: boolean): string | null {
  if (!isRegex || !pattern.trim()) return null;
  if (pattern.length > MAX_SEARCH_REGEX_LEN) {
    return `Regex exceeds maximum length of ${MAX_SEARCH_REGEX_LEN} characters`;
  }
  const normalized = normalizeRustRegexForJsCheck(pattern);
  try {
    new RegExp(normalized);
    return null;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return msg.replace(/^Invalid regular expression:\s*/i, "").slice(0, 140);
  }
}

/**
 * Records a non-empty search pattern into a bounded deduplicated MRU list (newest first).
 */
export function pushSearchHistory(
  history: readonly string[],
  rawQuery: string,
  maxItems = 8
): string[] {
  const clean = rawQuery.trim();
  if (!clean) return [...history];
  const cap = Math.max(1, Math.min(20, Math.floor(maxItems)));
  const filtered = history.filter((item) => item !== clean);
  return [clean, ...filtered].slice(0, cap);
}
