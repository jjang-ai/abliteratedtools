// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export interface ParsedFileReference {
  path: string;
  line?: number;
  column?: number;
  endLine?: number;
}

const KNOWN_CODE_EXTENSIONS = new Set([
  "ts",
  "tsx",
  "js",
  "jsx",
  "mjs",
  "cjs",
  "rs",
  "py",
  "go",
  "java",
  "kt",
  "kts",
  "c",
  "h",
  "cc",
  "cpp",
  "hpp",
  "cs",
  "rb",
  "php",
  "swift",
  "m",
  "mm",
  "sql",
  "json",
  "jsonc",
  "toml",
  "yaml",
  "yml",
  "md",
  "mdx",
  "css",
  "scss",
  "less",
  "html",
  "htm",
  "xml",
  "svg",
  "png",
  "jpg",
  "jpeg",
  "webp",
  "gif",
  "bmp",
  "sh",
  "bash",
  "zsh",
  "ps1",
  "bat",
  "cmd",
  "txt",
  "log",
  "csv",
  "sarif",
  "env",
  "ini",
  "conf",
  "cfg",
  "lock",
  "tf",
  "tfvars",
  "proto",
  "graphql",
  "gql",
  "vue",
  "svelte",
  "astro",
  "prisma",
  "dockerfile",
  "sol",
  "vy",
  "move",
  "cairo",
  "circom",
  "nr",
  "yul",
  "zig",
  "lua",
  "ex",
  "exs",
  "dart",
  "scala",
  "gradle",
  "cmake",
  "nix",
  "hcl",
]);

const KNOWN_EXACT_FILENAMES = new Set([
  "dockerfile",
  "makefile",
  "cargo.toml",
  "cargo.lock",
  "package.json",
  "tsconfig.json",
  "vite.config.ts",
  "readme.md",
  "license",
  ".gitignore",
  ".abliteratedignore",
  ".abliteratedrules",
  ".env.example",
]);

// Matches explicit URI schemes (`scheme://` or known opaque schemes like `javascript:`, `data:`, `mailto:`, `tel:`)
// while deliberately allowing 1-letter Windows drive prefixes (`C:\`, `D:/`) AND bare `filename.ext:line(:col|-endLine)` tokens.
const EXPLICIT_URI_SCHEME_RE =
  /^(?:[A-Za-z][A-Za-z0-9+.-]+:\/\/|(?:javascript|vbscript|data|mailto|tel|about|blob|chrome|edge|file|ftp|sftp|ssh|git|svn|ws|wss|http|https|smb|ldap|ldaps):)/i;
const ANY_URI_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]+:/;
const BARE_FILE_LINE_SUFFIX_RE = /^[^:/\\]+:\d+(?:(?::\d+)|(?:-\d+))?$/;

/**
 * Parses an inline code token or Markdown link target into a local workspace file reference
 * (`path`, optional 1-based `line`, `endLine`, `column`).
 * Strictly rejects non-file URI schemes, whitespace/control chars (including post-decode), `..` traversal, shell flags, and version numbers.
 */
export function parseFileReferenceToken(rawInput: string): ParsedFileReference | null {
  const trimmed = rawInput.trim();
  if (
    !trimmed ||
    trimmed.length > 320 ||
    /[\x00-\x1f\x7f-\x9f\s<>|"'`*?]/u.test(trimmed) ||
    /^(?:\\\\[?.]\\|\/\/[?.]\/)/.test(trimmed)
  ) {
    return null;
  }
  const isFileScheme = /^file:\/\//i.test(trimmed);
  if (
    !isFileScheme &&
    (EXPLICIT_URI_SCHEME_RE.test(trimmed) ||
      (/^[A-Za-z]:(?![\\/])/.test(trimmed) && !BARE_FILE_LINE_SUFFIX_RE.test(trimmed)) ||
      (ANY_URI_SCHEME_RE.test(trimmed) && !BARE_FILE_LINE_SUFFIX_RE.test(trimmed)))
  ) {
    return null;
  }

  let candidate = trimmed;
  if (isFileScheme) {
    // Strictly require local file:///... or file://localhost/... authority (reject remote hosts like file://attacker.example/...)
    if (/^file:\/\/localhost\//i.test(candidate)) {
      candidate = candidate.slice("file://localhost".length);
    } else if (/^file:\/\/\//i.test(candidate)) {
      candidate = candidate.slice("file://".length);
    } else {
      return null;
    }
    try {
      candidate = decodeURIComponent(candidate);
    } catch {
      return null;
    }
    // Re-validate after percent-decoding to block %00, %0a, %0d, C0/C1 control chars, Win32 device prefixes, unsafe delimiters, and smuggled schemes
    if (
      !candidate ||
      /[\x00-\x1f\x7f-\x9f<>|"'`*?]/.test(candidate) ||
      /^(?:\\\\[?.]\\|\/\/[?.]\/)/.test(candidate.replace(/^\/+/, "")) ||
      /^(?:\\\\[?.]\\|\/\/[?.]\/)/.test(candidate)
    ) {
      return null;
    }
    // Normalize file:///C%3A/... or file:///C:/... -> C:/... AFTER decoding
    if (/^\/[A-Za-z]:[\\/]/.test(candidate)) {
      candidate = candidate.slice(1);
    }
    if (
      candidate.startsWith("//") ||
      ANY_URI_SCHEME_RE.test(candidate) ||
      ANY_URI_SCHEME_RE.test(candidate.replace(/^\/+/, ""))
    ) {
      return null;
    }
  }

  let line: number | undefined;
  let endLine: number | undefined;
  let column: number | undefined;

  // Strip #L123 or #L123-L145 fragment
  const hashMatch = /#L(\d+)(?:-L?(\d+))?$/i.exec(candidate);
  if (hashMatch) {
    const start = Number.parseInt(hashMatch[1], 10);
    if (Number.isFinite(start) && start >= 1 && start <= 1_000_000) {
      line = start;
      if (hashMatch[2]) {
        const end = Number.parseInt(hashMatch[2], 10);
        if (Number.isFinite(end) && end >= start && end <= 1_000_000) {
          endLine = end;
        }
      }
    }
    candidate = candidate.slice(0, hashMatch.index);
  } else {
    // Strip trailing :line or :line:col or :line-endLine (preserving Windows drive C:\)
    const colonMatch = /:(\d+)(?:(?::(\d+))|(?:-(\d+)))?$/.exec(candidate);
    if (colonMatch && colonMatch.index > 1) {
      const start = Number.parseInt(colonMatch[1], 10);
      if (Number.isFinite(start) && start >= 1 && start <= 1_000_000) {
        line = start;
        if (colonMatch[2]) {
          const col = Number.parseInt(colonMatch[2], 10);
          if (Number.isFinite(col) && col >= 1 && col <= 10_000) column = col;
        } else if (colonMatch[3]) {
          const end = Number.parseInt(colonMatch[3], 10);
          if (Number.isFinite(end) && end >= start && end <= 1_000_000) endLine = end;
        }
      }
      candidate = candidate.slice(0, colonMatch.index);
    }
  }

  candidate = candidate.replace(/^(?:\.[\\/])+/, "");
  if (
    !candidate ||
    candidate.startsWith("-") ||
    candidate.endsWith("/") ||
    candidate.endsWith("\\") ||
    /^[A-Za-z]:(?![\\/])/.test(candidate) ||
    candidate.indexOf(":", 2) !== -1 ||
    (candidate.includes(":") && !/^[A-Za-z]:[\\/]/.test(candidate))
  ) {
    return null;
  }

  const fwd = candidate.replace(/\\/g, "/");
  const segments = fwd.split("/").filter(Boolean);
  if (
    segments.length === 0 ||
    segments.some(
      (seg) =>
        seg === ".." ||
        seg.trim() === ".." ||
        (seg !== "." && (seg.endsWith(" ") || seg.endsWith(".")))
    )
  ) {
    return null;
  }

  const base = segments[segments.length - 1];
  const baseLow = base.toLowerCase();
  const hasSlash = fwd.includes("/");

  // Reject pure numbers / semantic versions like 1.2.3 or v0.1.0
  if (/^v?\d+(?:\.\d+)+$/i.test(base)) {
    return null;
  }

  if (KNOWN_EXACT_FILENAMES.has(baseLow)) {
    return { path: candidate, line, column, endLine };
  }

  const dotIdx = baseLow.lastIndexOf(".");
  if (dotIdx <= 0 || dotIdx === baseLow.length - 1) {
    return null;
  }
  const ext = baseLow.slice(dotIdx + 1);
  if (!KNOWN_CODE_EXTENSIONS.has(ext)) {
    return null;
  }

  // Require either a path separator OR a valid filename stem (prevents false positives like `console.log` when bare? Wait: `.log` is a log extension, so reject bare `console.log`!)
  if (!hasSlash && baseLow === "console.log") {
    return null;
  }

  return { path: candidate, line, column, endLine };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
