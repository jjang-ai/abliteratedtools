// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

/**
 * Returns true for ephemeral in-memory comparison diff tabs (HTTP, Swarm, Thread, Clipboard, or Tab comparisons)
 * that do not correspond to an on-disk file and must never expose "Open File" or "Apply Modified".
 */
export function isVirtualDiffPath(filePath: string | undefined | null): boolean {
  if (!filePath) return false;
  const clean = filePath.trim();
  if (!clean || clean.includes("/") || clean.includes("\\")) return false;
  return /^(?:http-compare-|swarm-compare-|thread-compare-|clipboard-compare-|tab-compare-|git-commit:)/i.test(clean);
}

/**
 * Cross-platform path helpers (macOS POSIX + Windows backslash parity).
 */
export function pathBasename(filePath: string): string {
  const trimmed = filePath.replace(/[\\/]+$/, "");
  if (!trimmed) return filePath;
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] || trimmed;
}

function trimTrailingSepPreserveRoot(raw: string): string {
  if (!raw) return "";
  if (/^\/+$/.test(raw)) return "/";
  const driveRoot = /^([A-Za-z]:)[\\/]+$/.exec(raw);
  if (driveRoot) return `${driveRoot[1]}${raw.includes("\\") ? "\\" : "/"}`;
  const uncRoot = /^([\\/]{2}[^\\/]+[\\/][^\\/]+)[\\/]+$/.exec(raw);
  if (uncRoot) return uncRoot[1];
  return raw.replace(/[\\/]+$/, "");
}

export function joinPath(base: string, ...segments: string[]): string {
  const sep = base.includes("\\") && !base.includes("/") ? "\\" : "/";
  let out = trimTrailingSepPreserveRoot(base);
  for (const seg of segments) {
    const clean = seg.replace(/^[\\/]+|[\\/]+$/g, "");
    if (clean) {
      if (!out) {
        out = clean;
      } else if (out.endsWith("/") || out.endsWith("\\")) {
        out = `${out}${clean}`;
      } else {
        out = `${out}${sep}${clean}`;
      }
    }
  }
  return out;
}

export function relativeToRoot(root: string, fullPath: string): string {
  const cleanRoot = trimTrailingSepPreserveRoot(stripWindowsVerbatimPrefix(root));
  const cleanFull = stripWindowsVerbatimPrefix(fullPath);
  if (!cleanRoot) return cleanFull;
  const rootFwd = cleanRoot.replace(/\\/g, "/");
  const fullFwd = cleanFull.replace(/\\/g, "/");
  const isWindowsDrive = /^[A-Za-z]:(\/|$)/.test(rootFwd) || rootFwd.startsWith("//");
  const cmpRoot = isWindowsDrive ? rootFwd.toLowerCase() : rootFwd;
  const cmpFull = isWindowsDrive ? fullFwd.toLowerCase() : fullFwd;
  const prefix = cmpRoot.endsWith("/") ? cmpRoot : `${cmpRoot}/`;
  if (cmpFull.startsWith(prefix)) {
    const offset = rootFwd.endsWith("/") ? cleanRoot.length : cleanRoot.length + 1;
    return cleanFull.slice(offset);
  }
  return fullPath;
}

/**
 * Decodes a Monaco `model.uri.path` (which percent-encodes spaces/UTF-8 and prefixes `/C:` on Windows)
 * into a normalized forward-slash filesystem path safe for cross-platform comparison.
 */
export function decodeMonacoModelPath(uriPath: string): string {
  let decoded = uriPath;
  try {
    decoded = decodeURIComponent(uriPath);
  } catch {
    // Keep raw path if URI contains a malformed percent escape
  }
  return stripWindowsVerbatimPrefix(decoded)
    .replace(/^\/([A-Za-z]:)/, "$1")
    .replace(/\\/g, "/");
}

/**
 * Extracts a normalized filesystem path directly from a parsed Monaco `URI` object (`{ authority, path }`).
 * Unlike `decodeMonacoModelPath(uri.path)`, this preserves Windows UNC host `authority` (`//server/share/...`)
 * and does NOT double-decode `uri.path` (which Monaco's `URI.parse` has already percent-decoded once),
 * so filenames containing literal `%20` / `%XX` sequences match their on-disk paths accurately.
 */
export function decodeMonacoModelUri(
  uri: { authority?: string | null; path?: string | null } | null | undefined
): string {
  if (!uri || typeof uri.path !== "string" || !uri.path) return "";
  const rawPath = uri.path;
  const auth = typeof uri.authority === "string" ? uri.authority.trim() : "";
  const combined = auth ? `//${auth}${rawPath.startsWith("/") ? rawPath : `/${rawPath}`}` : rawPath;
  return stripWindowsVerbatimPrefix(combined)
    .replace(/^\/([A-Za-z]:)/, "$1")
    .replace(/\\/g, "/");
}

/**
 * Cross-platform path equality (handles Windows verbatim prefixes, `\` vs `/`,
 * trailing slashes, and Windows drive/UNC case-insensitivity).
 */
export function pathsEqualCrossPlatform(a: string, b: string): boolean {
  if (!a || !b) return false;
  const norm = (p: string) => {
    const fwd = stripWindowsVerbatimPrefix(p).replace(/\\/g, "/");
    const stripped = fwd.length > 1 && !/^[A-Za-z]:\/$/.test(fwd) ? fwd.replace(/\/+$/, "") : fwd;
    const isWin = /^[A-Za-z]:(\/|$)/.test(stripped) || stripped.startsWith("//");
    return isWin ? stripped.toLowerCase() : stripped;
  };
  return norm(a) === norm(b);
}

/**
 * Returns ordered ancestor directory paths from `root` down to the parent directory of `filePath`.
 * Handles POSIX and Windows mixed-separator / drive-letter case parity.
 * Returns `[]` if `filePath` is not strictly inside `root`.
 */
export function ancestorDirsWithinRoot(root: string, filePath: string): string[] {
  const cleanRoot = stripWindowsVerbatimPrefix(root.trim());
  const cleanFile = stripWindowsVerbatimPrefix(filePath.trim());
  const normRoot = trimTrailingSepPreserveRoot(cleanRoot);
  if (!normRoot || !cleanFile) return [];
  const rootFwd = normRoot.replace(/\\/g, "/");
  const fileFwd = cleanFile.replace(/\\/g, "/");
  const isCaseInsensitive =
    /^[A-Za-z]:\//.test(rootFwd) || /^[A-Za-z]:$/.test(rootFwd) || rootFwd.startsWith("//");
  const cmpRoot = isCaseInsensitive ? rootFwd.toLowerCase() : rootFwd;
  const cmpFile = isCaseInsensitive ? fileFwd.toLowerCase() : fileFwd;
  const prefix = cmpRoot.endsWith("/") ? cmpRoot : `${cmpRoot}/`;
  if (!cmpFile.startsWith(prefix)) return [];
  const rel = fileFwd.slice(rootFwd.endsWith("/") ? rootFwd.length : rootFwd.length + 1);
  const parts = rel.split("/").filter(Boolean);
  if (parts.length <= 1) return [normRoot];
  const dirs = [normRoot];
  let cur = normRoot;
  for (let i = 0; i < parts.length - 1; i += 1) {
    cur = joinPath(cur, parts[i]);
    dirs.push(cur);
  }
  return dirs;
}

/**
 * Strips Windows extended-length verbatim and Win32 device-namespace prefixes
 * (`\\?\UNC\` / `\\.\UNC\` / `//?/UNC/` / `//./UNC/` -> `\\` / `//`,
 * `\\?\` / `\\.\` / `//?/` / `//./` -> ``) matching Rust `abliterated-platform`.
 */
export function stripWindowsVerbatimPrefix(rawPath: string): string {
  if (/^\\\\[?.]\\UNC\\/i.test(rawPath)) {
    return `\\\\${rawPath.slice(8)}`;
  }
  if (/^\/\/[?.]\/UNC\//i.test(rawPath)) {
    return `//${rawPath.slice(8)}`;
  }
  if (
    rawPath.startsWith("\\\\?\\") ||
    rawPath.startsWith("\\\\.\\") ||
    rawPath.startsWith("//?/") ||
    rawPath.startsWith("//./")
  ) {
    return rawPath.slice(4);
  }
  return rawPath;
}

function normalizeLexicalPosix(fwdPath: string): { prefix: string; segments: string[]; isAbs: boolean } {
  const driveMatch = /^([A-Za-z]:)(\/|$)/.exec(fwdPath);
  if (driveMatch) {
    const prefix = `${driveMatch[1]}/`;
    const rest = fwdPath.slice(driveMatch[1].length).replace(/^\/+/, "");
    return { prefix, segments: collapseDotSegments(rest, true), isAbs: true };
  }
  if (fwdPath.startsWith("//")) {
    const rest = fwdPath.slice(2);
    const parts = rest.split("/").filter(Boolean);
    if (parts.length < 2) {
      return { prefix: "//", segments: [], isAbs: true };
    }
    const prefix = `//${parts[0]}/${parts[1]}/`;
    const tail = parts.slice(2).join("/");
    return { prefix, segments: collapseDotSegments(tail, true), isAbs: true };
  }
  if (fwdPath.startsWith("/")) {
    return { prefix: "/", segments: collapseDotSegments(fwdPath.slice(1), true), isAbs: true };
  }
  return { prefix: "", segments: collapseDotSegments(fwdPath, false), isAbs: false };
}

function collapseDotSegments(rel: string, clampAtRoot: boolean): string[] {
  const out: string[] = [];
  for (const seg of rel.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (out.length > 0 && out[out.length - 1] !== "..") {
        out.pop();
      } else if (!clampAtRoot) {
        out.push("..");
      }
    } else {
      out.push(seg);
    }
  }
  return out;
}

/**
 * Safely resolves `rawPath` (relative, absolute, or Windows `\\?\` verbatim) strictly inside `workspaceRoot`.
 * Returns `null` if `rawPath` escapes `workspaceRoot`, equals `workspaceRoot`, or is empty/invalid.
 */
export function resolvePathWithinRoot(workspaceRoot: string, rawPath: string): string | null {
  const cleanRoot = stripWindowsVerbatimPrefix(workspaceRoot.trim());
  const cleanRaw = stripWindowsVerbatimPrefix(rawPath.trim());
  if (!cleanRoot || !cleanRaw || cleanRaw.includes("\0")) return null;

  const sep = cleanRoot.includes("\\") && !cleanRoot.includes("/") ? "\\" : "/";
  const rootFwd = cleanRoot.replace(/\\/g, "/");
  const rawFwd = cleanRaw.replace(/\\/g, "/");

  // Reject Windows drive-relative paths (e.g., `C:secret.txt` without a leading slash)
  if (/^[A-Za-z]:(?![/]|$)/.test(rawFwd)) return null;

  const rootParsed = normalizeLexicalPosix(rootFwd);
  if (!rootParsed.isAbs) return null;

  const isCaseInsensitive = /^[A-Za-z]:\/$/.test(rootParsed.prefix) || rootParsed.prefix.startsWith("//");
  const rawParsed = normalizeLexicalPosix(rawFwd);
  let candidatePrefix: string;
  let candidateSegments: string[];
  if (rawParsed.isAbs) {
    if (isCaseInsensitive && rawFwd.slice(Math.min(rawFwd.length, rawParsed.prefix.length)).includes(":")) {
      return null;
    }
    candidatePrefix = rawParsed.prefix;
    candidateSegments = rawParsed.segments;
  } else {
    // Join relative path against root and lexically collapse `.` and `..`
    const combined = [...rootParsed.segments];
    for (const seg of rawFwd.split("/")) {
      if (!seg || seg === ".") continue;
      if (isCaseInsensitive && seg.includes(":")) return null;
      if (seg === "..") {
        if (combined.length === 0) return null;
        combined.pop();
      } else {
        combined.push(seg);
      }
    }
    candidatePrefix = rootParsed.prefix;
    candidateSegments = combined;
  }

  if (isCaseInsensitive && candidateSegments.some((seg) => seg.includes(":"))) {
    return null;
  }

  const normCmp = (s: string) => (isCaseInsensitive ? s.toLowerCase() : s);

  if (normCmp(candidatePrefix) !== normCmp(rootParsed.prefix)) return null;
  if (candidateSegments.length <= rootParsed.segments.length) return null;
  for (let i = 0; i < rootParsed.segments.length; i += 1) {
    if (normCmp(candidateSegments[i]) !== normCmp(rootParsed.segments[i])) {
      return null;
    }
  }

  const rebuilt = `${candidatePrefix}${candidateSegments.join("/")}`;
  if (sep === "\\") {
    return rebuilt.replace(/\//g, "\\");
  }
  return rebuilt;
}

/**
 * Converts an OS filesystem path (POSIX or Windows drive/UNC) into a valid RFC 8089 `file://` URI
 * safe for Monaco Editor's `path` prop (percent-encoding `#`, `?`, `%`, and spaces so paths like
 * `C:\repo\src\issue#1.ts` or `/tmp/c#/foo.cs` never break URI parsing or model lookup).
 * Pass `isSplit = true` to use an isolated `abliterated-split://` scheme with identical `.path`
 * so split panes keep independent models while `decodeMonacoModelPath(uri.path)` stays identical.
 */
export function toMonacoFileUri(filePath: string, isSplit = false): string {
  const clean = stripWindowsVerbatimPrefix(filePath.trim()).replace(/\\/g, "/");
  const scheme = isSplit ? "abliterated-split" : "file";
  const encodeSeg = (seg: string) =>
    encodeURIComponent(seg).replace(/%3A/gi, (m, offset, str) => (offset === 1 && /^[A-Za-z]%3A$/.test(str) ? ":" : m));
  if (/^[A-Za-z]:(\/|$)/.test(clean)) {
    const drive = clean.slice(0, 2);
    const rest = clean.slice(2).replace(/^\/+/, "");
    const encoded = rest ? rest.split("/").map((s) => encodeURIComponent(s)).join("/") : "";
    return `${scheme}:///${drive}/${encoded}`;
  }
  if (clean.startsWith("//")) {
    const parts = clean.slice(2).split("/");
    const host = parts[0] ?? "";
    const rest = parts.slice(1).map((s) => encodeURIComponent(s)).join("/");
    return `${scheme}://${host}/${rest}`;
  }
  const trimmedLeading = clean.replace(/^\/+/, "");
  const encoded = trimmedLeading ? trimmedLeading.split("/").map(encodeSeg).join("/") : "";
  return `${scheme}:///${encoded}`;
}

/**
 * Resolves `rawPath` inside `workspaceRoot`, falling back to `canonicalWorkspaceRoot`
 * (e.g. macOS `/private/var/...` or symlinked workspace directories) and remapping matched
 * canonical paths back onto `workspaceRoot` so clicks & editor tabs always stay unified.
 */
export function resolvePathWithinWorkspace(
  workspaceRoot: string,
  canonicalWorkspaceRoot: string | null | undefined,
  rawPath: string
): string | null {
  const direct = resolvePathWithinRoot(workspaceRoot, rawPath);
  if (direct) return direct;
  const cleanCanon = canonicalWorkspaceRoot?.trim();
  if (!cleanCanon || pathsEqualCrossPlatform(workspaceRoot, cleanCanon)) return null;
  const viaCanon = resolvePathWithinRoot(cleanCanon, rawPath);
  if (!viaCanon) return null;
  const rel = relativeToRoot(cleanCanon, viaCanon);
  if (!rel || rel === viaCanon) return viaCanon;
  return resolvePathWithinRoot(workspaceRoot, rel) ?? viaCanon;
}

/**
 * Resolves `rawPath` inside `workspaceRoot`, `canonicalWorkspaceRoot`, OR any currently
 * mounted external folder (`mountedFolders`), so citations, checkpoints, diffs, and SAST
 * navigation work seamlessly across mounted external folders too.
 */
export function resolvePathWithinWorkspaceOrMounts(
  workspaceRoot: string,
  canonicalWorkspaceRoot: string | null | undefined,
  mountedFolders: readonly { path: string }[] | null | undefined,
  rawPath: string
): string | null {
  const inWs = resolvePathWithinWorkspace(workspaceRoot, canonicalWorkspaceRoot, rawPath);
  if (inWs) return inWs;
  if (!mountedFolders || mountedFolders.length === 0) return null;
  for (const m of mountedFolders) {
    if (!m?.path) continue;
    const inMount = resolvePathWithinRoot(m.path, rawPath);
    if (inMount) return inMount;
  }
  return null;
}
