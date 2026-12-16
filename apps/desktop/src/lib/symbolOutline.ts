// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { fuzzyScore } from "./fuzzyMatch";

export type SymbolKind =
  | "function"
  | "class"
  | "interface"
  | "type"
  | "struct"
  | "enum"
  | "trait"
  | "impl"
  | "mod"
  | "const"
  | "heading"
  | "section";

export interface DocumentSymbol {
  id: string;
  name: string;
  kind: SymbolKind;
  detail?: string;
  lineNumber: number;
  column: number;
}

const MAX_SCAN_LINES = 15_000;
const MAX_LINE_LEN = 1_000;
const MAX_SYMBOLS = 400;

function inferLang(language?: string, filePath?: string): string {
  const l = (language ?? "").toLowerCase();
  if (l && l !== "plaintext") return l;
  const raw = (filePath ?? "").trim();
  const base = raw.split(/[\\/]/).pop() ?? "";
  const dotIdx = base.lastIndexOf(".");
  const ext = dotIdx > 0 && dotIdx < base.length - 1 ? base.slice(dotIdx + 1).toLowerCase() : "";
  switch (ext) {
    case "ts":
    case "tsx":
    case "mts":
    case "cts":
      return "typescript";
    case "js":
    case "jsx":
    case "mjs":
    case "cjs":
      return "javascript";
    case "rs":
      return "rust";
    case "py":
    case "pyi":
      return "python";
    case "go":
      return "go";
    case "md":
    case "mdx":
      return "markdown";
    case "toml":
    case "ini":
    case "cfg":
      return "toml";
    case "css":
    case "scss":
      return "css";
    case "sh":
    case "bash":
    case "zsh":
      return "shell";
    default:
      return l || ext;
  }
}

function parseMarkdownFenceLine(trimmed: string): { ch: "`" | "~"; len: number; hasInfo: boolean } | null {
  const first = trimmed[0];
  if (first !== "`" && first !== "~") return null;
  let len = 0;
  while (len < trimmed.length && trimmed[len] === first) len += 1;
  if (len < 3) return null;
  const rest = trimmed.slice(len).trim();
  if (first === "`" && rest.includes("`")) return null;
  return { ch: first, len, hasInfo: rest.length > 0 };
}

function findSymbolColumn(rawLine: string, name: string, kind: SymbolKind): number {
  if (kind !== "heading" && kind !== "section" && /^[A-Za-z_$][A-Za-z0-9_$-]*$/.test(name)) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`(?:^|[^A-Za-z0-9_$])(${escaped})(?=$|[^A-Za-z0-9_$])`);
    const m = re.exec(rawLine);
    if (m) {
      const idx = m.index + m[0].length - m[1].length;
      return idx + 1;
    }
  }
  const colIdx = rawLine.indexOf(name);
  return colIdx >= 0 ? colIdx + 1 : 1;
}

/**
 * Fast, linear-time, ReDoS-safe document symbol extractor for the Monaco Quick Outline (`Mod+Shift+O`).
 * Caps scanned lines, line length, and emitted symbols so large or minified files remain instantaneous.
 */
export function extractDocumentSymbols(
  content: string,
  language?: string,
  filePath?: string
): DocumentSymbol[] {
  if (!content) return [];
  const lang = inferLang(language, filePath);
  const lines = content.split("\n");
  const limit = Math.min(lines.length, MAX_SCAN_LINES);
  const out: DocumentSymbol[] = [];

  const pushSym = (name: string, kind: SymbolKind, lineIdx: number, rawLine: string, detail?: string) => {
    if (!name || out.length >= MAX_SYMBOLS) return;
    out.push({
      id: `${lineIdx + 1}:${kind}:${name}:${out.length}`,
      name,
      kind,
      detail,
      lineNumber: lineIdx + 1,
      column: findSymbolColumn(rawLine, name, kind),
    });
  };

  let openFence: { ch: "`" | "~"; len: number } | null = null;

  for (let i = 0; i < limit && out.length < MAX_SYMBOLS; i += 1) {
    const raw = lines[i];
    if (!raw || raw.length > MAX_LINE_LEN) continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;

    if (lang === "markdown") {
      const fence = parseMarkdownFenceLine(trimmed);
      if (fence) {
        if (openFence === null) {
          openFence = { ch: fence.ch, len: fence.len };
        } else if (openFence.ch === fence.ch && fence.len >= openFence.len && !fence.hasInfo) {
          openFence = null;
        }
        continue;
      }
      if (openFence !== null) continue;
      const hm = /^(#{1,4})\s+(.+)$/.exec(trimmed);
      if (hm) {
        const headingText = hm[2].replace(/\s*#+$/, "").trim();
        if (headingText) {
          pushSym(headingText, "heading", i, raw, `H${hm[1].length}`);
        }
      }
      continue;
    }

    if (lang === "toml" || lang === "ini") {
      const tm = /^\[{1,2}([A-Za-z0-9_."'-]+)\]{1,2}$/.exec(trimmed);
      if (tm) pushSym(tm[1], "section", i, raw);
      continue;
    }

    if (lang === "css" || lang === "scss") {
      const km = /^@(keyframes|media)\s+([^{]+)\{/.exec(trimmed);
      if (km) {
        pushSym(`@${km[1]} ${km[2].trim().slice(0, 48)}`, "section", i, raw);
      } else if (/^\.[A-Za-z_][A-Za-z0-9_-]*\s*\{$/.test(trimmed)) {
        const cls = trimmed.slice(0, trimmed.indexOf("{")).trim();
        pushSym(cls, "section", i, raw, "class");
      }
      continue;
    }

    if (lang === "rust") {
      if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) continue;
      let m: RegExpExecArray | null;
      if ((m = /^(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]+"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed))) {
        pushSym(m[1], "function", i, raw);
      } else if ((m = /^(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed))) {
        pushSym(m[1], "struct", i, raw);
      } else if ((m = /^(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed))) {
        pushSym(m[1], "enum", i, raw);
      } else if ((m = /^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed))) {
        pushSym(m[1], "trait", i, raw);
      } else if ((m = /^(?:unsafe\s+)?impl(?:<[^>]*>)?\s+([A-Za-z0-9_:<>\s]+?)\s*(?:where|\{)/.exec(trimmed))) {
        pushSym(m[1].trim().slice(0, 56), "impl", i, raw);
      } else if ((m = /^(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed))) {
        pushSym(m[1], "mod", i, raw);
      } else if ((m = /^(?:pub(?:\([^)]*\))?\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed))) {
        pushSym(m[1], "type", i, raw);
      } else if ((m = /^(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+([A-Z_][A-Z0-9_]*)\s*:/.exec(trimmed))) {
        pushSym(m[1], "const", i, raw);
      }
      continue;
    }

    if (lang === "python") {
      if (trimmed.startsWith("#")) continue;
      let m: RegExpExecArray | null;
      if ((m = /^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(trimmed))) {
        pushSym(m[1], "function", i, raw);
      } else if ((m = /^class\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed))) {
        pushSym(m[1], "class", i, raw);
      }
      continue;
    }

    if (lang === "go") {
      if (trimmed.startsWith("//")) continue;
      let m: RegExpExecArray | null;
      if ((m = /^func\s+(?:\(([^)]+)\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(trimmed))) {
        pushSym(m[2], "function", i, raw, m[1] ? `(${m[1].trim()})` : undefined);
      } else if ((m = /^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\b/.exec(trimmed))) {
        pushSym(m[1], "struct", i, raw);
      } else if ((m = /^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+interface\b/.exec(trimmed))) {
        pushSym(m[1], "interface", i, raw);
      } else if ((m = /^type\s+([A-Za-z_][A-Za-z0-9_]*)\b/.exec(trimmed))) {
        pushSym(m[1], "type", i, raw);
      }
      continue;
    }

    if (lang === "shell") {
      if (trimmed.startsWith("#")) continue;
      let m: RegExpExecArray | null;
      if ((m = /^(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\)\s*\{?/.exec(trimmed))) {
        pushSym(m[1], "function", i, raw);
      }
      continue;
    }

    // TypeScript / JavaScript / TSX / JSX / C-family fallback
    if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) continue;
    let m: RegExpExecArray | null;
    if ((m = /^(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)/.exec(trimmed))) {
      pushSym(m[1], "function", i, raw);
    } else if ((m = /^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(trimmed))) {
      pushSym(m[1], "class", i, raw);
    } else if ((m = /^(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(trimmed))) {
      pushSym(m[1], "interface", i, raw);
    } else if ((m = /^(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<|=)/.exec(trimmed))) {
      pushSym(m[1], "type", i, raw);
    } else if ((m = /^(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(trimmed))) {
      pushSym(m[1], "enum", i, raw);
    } else if ((m = /^export\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>/.exec(trimmed))) {
      pushSym(m[1], "function", i, raw, "arrow");
    } else if ((m = /^const\s+([A-Z][A-Za-z0-9_$]*)\s*(?::\s*React\.FC[^=]*)?=\s*(?:async\s*)?\([^)]*\)\s*=>/.exec(trimmed))) {
      pushSym(m[1], "function", i, raw, "component");
    } else if ((m = /^export\s+const\s+([A-Z_][A-Z0-9_]*)\s*(?::[^=]+)?=/.exec(trimmed))) {
      pushSym(m[1], "const", i, raw);
    }
  }

  return out;
}

/** Finds the closest symbol declared at or above the current 1-based cursor line. */
export function findActiveSymbolAtLine(symbols: DocumentSymbol[], lineNumber: number): DocumentSymbol | null {
  let active: DocumentSymbol | null = null;
  for (const sym of symbols) {
    if (sym.lineNumber <= lineNumber) {
      active = sym;
    } else {
      break;
    }
  }
  return active;
}

export function filterDocumentSymbols(symbols: DocumentSymbol[], rawQuery: string): DocumentSymbol[] {
  const q = rawQuery.trim();
  if (!q) return symbols;
  const scored: Array<{ sym: DocumentSymbol; score: number }> = [];
  for (const sym of symbols) {
    const nameScore = fuzzyScore(q, sym.name);
    const kindScore = fuzzyScore(q, `${sym.kind} ${sym.name} ${sym.detail ?? ""}`);
    const best =
      nameScore !== null && kindScore !== null
        ? Math.max(nameScore + 25, kindScore)
        : nameScore !== null
          ? nameScore + 25
          : kindScore;
    if (best !== null) {
      scored.push({ sym, score: best });
    }
  }
  scored.sort((a, b) => b.score - a.score || a.sym.lineNumber - b.sym.lineNumber);
  return scored.map((x) => x.sym);
}
