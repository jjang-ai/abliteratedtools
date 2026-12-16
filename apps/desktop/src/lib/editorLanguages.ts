// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { pathBasename } from "./pathUtils";
import { detectLineEnding } from "./diffStats";

export interface EditorLanguageSpec {
  id: string;
  label: string;
  extensions: readonly string[];
  aliases?: readonly string[];
}

export const EDITOR_LANGUAGES: readonly EditorLanguageSpec[] = [
  { id: "plaintext", label: "Plain Text", extensions: ["txt", "log"], aliases: ["text", "plain"] },
  { id: "typescript", label: "TypeScript", extensions: ["ts", "tsx", "mts", "cts"], aliases: ["ts", "tsx"] },
  { id: "javascript", label: "JavaScript", extensions: ["js", "jsx", "mjs", "cjs"], aliases: ["js", "jsx", "node"] },
  { id: "rust", label: "Rust", extensions: ["rs"], aliases: ["rs", "cargo"] },
  { id: "python", label: "Python", extensions: ["py", "pyi", "pyw"], aliases: ["py"] },
  { id: "go", label: "Go", extensions: ["go"], aliases: ["golang"] },
  { id: "json", label: "JSON", extensions: ["json", "jsonc", "sarif"], aliases: ["sarif", "jsonc"] },
  { id: "yaml", label: "YAML", extensions: ["yaml", "yml"], aliases: ["yml", "k8s", "ci"] },
  { id: "ini", label: "INI / TOML / Config", extensions: ["ini", "toml", "cfg", "conf", "env", "properties"], aliases: ["toml", "dotenv", "env", "conf"] },
  { id: "markdown", label: "Markdown", extensions: ["md", "mdx", "markdown"], aliases: ["md", "docs"] },
  { id: "html", label: "HTML", extensions: ["html", "htm"], aliases: ["htm"] },
  { id: "css", label: "CSS", extensions: ["css"], aliases: ["style"] },
  { id: "scss", label: "SCSS / Less", extensions: ["scss", "less"], aliases: ["sass", "less"] },
  { id: "shell", label: "Shell Script", extensions: ["sh", "bash", "zsh", "fish"], aliases: ["bash", "zsh", "sh"] },
  { id: "sql", label: "SQL", extensions: ["sql"], aliases: ["postgres", "sqlite"] },
  { id: "dockerfile", label: "Dockerfile", extensions: ["dockerfile"], aliases: ["docker", "containerfile"] },
  { id: "xml", label: "XML / SVG", extensions: ["xml", "svg", "plist", "csproj", "pom"], aliases: ["svg", "plist"] },
  { id: "c", label: "C", extensions: ["c", "h"], aliases: ["header"] },
  { id: "cpp", label: "C++", extensions: ["cpp", "cc", "cxx", "hpp", "hh", "hxx"], aliases: ["cxx", "c++"] },
  { id: "csharp", label: "C#", extensions: ["cs"], aliases: ["c#", "dotnet"] },
  { id: "java", label: "Java", extensions: ["java"], aliases: ["jvm"] },
  { id: "kotlin", label: "Kotlin", extensions: ["kt", "kts"], aliases: ["kt"] },
  { id: "ruby", label: "Ruby", extensions: ["rb", "rake", "gemspec"], aliases: ["rb"] },
  { id: "php", label: "PHP", extensions: ["php", "phtml"], aliases: ["php"] },
  { id: "swift", label: "Swift", extensions: ["swift"], aliases: ["ios", "macos"] },
  { id: "powershell", label: "PowerShell", extensions: ["ps1", "psm1", "psd1"], aliases: ["pwsh", "ps1"] },
  { id: "graphql", label: "GraphQL", extensions: ["graphql", "gql"], aliases: ["gql"] },
  { id: "hcl", label: "Terraform / HCL", extensions: ["tf", "tfvars", "hcl"], aliases: ["terraform", "tf"] },
  { id: "lua", label: "Lua", extensions: ["lua"], aliases: ["lua"] },
  { id: "perl", label: "Perl", extensions: ["pl", "pm"], aliases: ["pl"] },
  { id: "bat", label: "Windows Batch", extensions: ["bat", "cmd"], aliases: ["cmd", "dos"] },
];

const LANGUAGE_ID_SET = new Set(EDITOR_LANGUAGES.map((l) => l.id));
const LANGUAGE_LABEL_MAP = new Map(EDITOR_LANGUAGES.map((l) => [l.id, l.label]));
const EXT_TO_LANGUAGE = new Map<string, string>();
for (const lang of EDITOR_LANGUAGES) {
  for (const ext of lang.extensions) {
    if (!EXT_TO_LANGUAGE.has(ext)) {
      EXT_TO_LANGUAGE.set(ext, lang.id);
    }
  }
}

export function isValidEditorLanguageId(id: string): boolean {
  return LANGUAGE_ID_SET.has(id);
}

export function getEditorLanguageLabel(id?: string): string {
  if (!id) return "Plain Text";
  return LANGUAGE_LABEL_MAP.get(id) ?? id.toUpperCase();
}

export function detectEditorLanguage(filePath: string): string {
  const base = pathBasename(filePath).toLowerCase();
  if (!base) return "plaintext";
  if (base === ".abliteratedrules") return "markdown";
  if (base === ".abliteratedignore" || base === ".gitignore" || base === ".dockerignore" || base === ".editorconfig") {
    return "ini";
  }
  if (base === ".env" || base.startsWith(".env.")) return "ini";
  if (base === "dockerfile" || base === "containerfile" || base.startsWith("dockerfile.") || base.endsWith(".dockerfile")) {
    return "dockerfile";
  }
  if (base === "makefile" || base === "gnumakefile") return "shell";
  if (base === "cargo.lock" || base === "cargo.toml") return "ini";

  const dotIdx = base.lastIndexOf(".");
  if (dotIdx <= 0 || dotIdx === base.length - 1) return "plaintext";
  const ext = base.slice(dotIdx + 1);
  return EXT_TO_LANGUAGE.get(ext) ?? "plaintext";
}

export interface FormatBufferResult {
  changed: boolean;
  content: string;
  message: string;
  error?: string;
}

const MAX_FORMAT_BYTES = 2 * 1024 * 1024;
const UTF8_ENCODER = new TextEncoder();

/**
 * Deterministic, safe, zero-subprocess local buffer formatter for the active Monaco editor.
 * - Formats JSON strictly using the editor's active indentation & EOL convention (preserving UTF-8 BOM if present).
 * - Normalizes whitespace (trailing spaces per line, preserving Markdown 2-space hard breaks),
 *   dominant EOL consistency, and single trailing newline for all other text languages.
 */
export function formatEditorBuffer(
  rawContent: string,
  language: string,
  tabSize = 2,
  insertSpaces = true
): FormatBufferResult {
  const safeTab = Math.max(1, Math.min(8, Math.floor(Number.isFinite(tabSize) ? tabSize : 2)));
  if (rawContent.length > MAX_FORMAT_BYTES || UTF8_ENCODER.encode(rawContent).length > MAX_FORMAT_BYTES) {
    return {
      changed: false,
      content: rawContent,
      message: "File exceeds 2 MiB local formatting limit",
      error: "File exceeds 2 MiB local formatting limit",
    };
  }

  const eol = detectLineEnding(rawContent) === "CRLF" ? "\r\n" : "\n";

  if (language === "json") {
    const hasBom = rawContent.startsWith("\uFEFF");
    const jsonSource = hasBom ? rawContent.slice(1) : rawContent;
    const trimmed = jsonSource.trim();
    if (!trimmed) {
      return { changed: false, content: rawContent, message: "Buffer is empty" };
    }
    try {
      const parsed: unknown = JSON.parse(jsonSource);
      const indent: string | number = insertSpaces ? safeTab : "\t";
      let formatted = JSON.stringify(parsed, null, indent);
      if (eol === "\r\n") {
        formatted = formatted.replace(/\n/g, "\r\n");
      }
      formatted = `${hasBom ? "\uFEFF" : ""}${formatted}${eol}`;
      if (formatted === rawContent) {
        return { changed: false, content: rawContent, message: "JSON is already formatted" };
      }
      return {
        changed: true,
        content: formatted,
        message: insertSpaces
          ? `Formatted JSON (${safeTab} spaces)`
          : "Formatted JSON (tabs)",
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        changed: false,
        content: rawContent,
        message: `JSON syntax error: ${msg}`,
        error: `JSON syntax error: ${msg}`,
      };
    }
  }

  if (rawContent.length === 0) {
    return { changed: false, content: rawContent, message: "Buffer is empty" };
  }

  const isMarkdown = language === "markdown";
  const normalizedLines = rawContent
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n")
    .map((line) => {
      if (isMarkdown) {
        // Preserve intentional 2-space Markdown hard line breaks when preceded by non-space content
        if (/\S  $/.test(line)) {
          return line;
        }
        return line.replace(/[ \t]+$/, "");
      }
      return line.replace(/[ \t]+$/, "");
    });

  // Collapse excess trailing blank lines to a single trailing newline
  while (normalizedLines.length > 1 && normalizedLines[normalizedLines.length - 1] === "") {
    normalizedLines.pop();
  }
  const formatted = normalizedLines.join(eol) + eol;

  if (formatted === rawContent) {
    return { changed: false, content: rawContent, message: "Document is already clean" };
  }
  return {
    changed: true,
    content: formatted,
    message: "Trimmed trailing whitespace & normalized line endings",
  };
}
