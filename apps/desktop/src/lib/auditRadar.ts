// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SearchMatch, Severity } from "@abliterated/contracts";
import { normalizePathDedupKey } from "./agentSecurity";
import {
  pathBasename,
  relativeToRoot,
  resolvePathWithinWorkspace,
  stripWindowsVerbatimPrefix,
} from "./pathUtils";

export const AUDIT_RADAR_STORAGE_KEY = "abliterated.auditRadar.v1";
export const MAX_AUDIT_RADAR_ITEMS = 400;
const MAX_SCAN_PER_CATEGORY = 500;
const MIN_PER_CATEGORY_FLOOR = 25;
const MAX_RADAR_WORKSPACES = 50;
const MAX_REVIEWS_PER_WORKSPACE = 1500;
const MAX_STORAGE_UTF8_BYTES = 512 * 1024;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export type AuditRadarCategoryId =
  | "entrypoints"
  | "command-exec"
  | "sql-query"
  | "deser-eval"
  | "fs-path"
  | "outbound-http"
  | "unsafe-dom"
  | "auth-session"
  | "crypto-random"
  | "template-xxe"
  | "web3-svm"
  | "web3-evm-econ";

export type AuditReviewState = "unreviewed" | "reviewed" | "flagged";

export interface AuditRadarCategorySpec {
  id: AuditRadarCategoryId;
  label: string;
  shortLabel: string;
  cwe: string;
  severity: Severity;
  /** Rust `regex` + JS `RegExp` compatible linear-time DFA pattern (zero lookaround/backrefs) */
  pattern: string;
  auditGuidance: string;
}

export const AUDIT_RADAR_DEFAULT_EXCLUDE_GLOB =
  "**/__tests__/**, **/*.test.*, **/*.spec.*, **/*.t.sol, **/*.s.sol, **/lib/**, **/out/**, **/cache/**, **/target/**, **/dist/**, **/node_modules/**, **/*.lock, **/*.md";

export const AUDIT_RADAR_CATEGORIES: readonly AuditRadarCategorySpec[] = [
  {
    id: "entrypoints",
    label: "Trust-Boundary Entrypoints",
    shortLabel: "Entrypoint",
    cwe: "CWE-20",
    severity: "medium",
    pattern:
      String.raw`#\[tauri::command\]|Router::new\s*\(|\.route\s*\(|\bapp\.(?:get|post|put|delete|patch|use)\s*\(|@(?:Get|Post|Put|Delete|Patch|RequestMapping)\b|export\s+async\s+function\s+(?:GET|POST|PUT|DELETE|PATCH)\b`,
    auditGuidance:
      "Verify authentication, authorization, strict schema/type validation, payload size bounds, and workspace/origin confinement at this entrypoint.",
  },
  {
    id: "command-exec",
    label: "Command & Process Sinks",
    shortLabel: "Cmd Sink",
    cwe: "CWE-78",
    severity: "critical",
    pattern:
      String.raw`\bCommand::new\s*\(|\b(?:execSync|spawnSync|execFile|execFileSync)\s*\(|\bchild_process\b|\bsubprocess\.(?:run|Popen|call|check_output)\s*\(|\bos\.system\s*\(|\bRuntime\.getRuntime\(\)\.exec\s*\(`,
    auditGuidance:
      "Confirm argv-array execution (no shell string interpolation), trusted absolute binary resolution, `--` option termination, and scrubbed environment variables.",
  },
  {
    id: "sql-query",
    label: "Database & Raw Query Sinks",
    shortLabel: "SQL Sink",
    cwe: "CWE-89",
    severity: "high",
    pattern:
      String.raw`\b(?:query_raw|rawQuery)\s*\(|\bprisma\.\$(?:queryRawUnsafe|executeRawUnsafe)\b|\bsequelize\.query\s*\(|\bsqlx::query\s*\(|\bconn\.execute(?:_batch)?\s*\(`,
    auditGuidance:
      "Verify parameterized bind placeholders for all dynamic values and ensure table/column/order identifiers are strictly allowlisted.",
  },
  {
    id: "deser-eval",
    label: "Dynamic Code & Deserialization",
    shortLabel: "Deser/Eval",
    cwe: "CWE-502",
    severity: "critical",
    pattern:
      String.raw`\bnew\s+Function\s*\(|\beval\s*\(|\bpickle\.loads?\s*\(|\byaml\.(?:load|unsafe_load)\s*\(|\bunserialize\s*\(|\bObjectInputStream\b|\bvm\.runIn(?:New|This)?Context\s*\(`,
    auditGuidance:
      "Eliminate dynamic code evaluation or untrusted object deserialization in favor of safe, schema-validated data parsers.",
  },
  {
    id: "fs-path",
    label: "Filesystem Mutation & Path Sinks",
    shortLabel: "FS Sink",
    cwe: "CWE-22",
    severity: "high",
    pattern:
      String.raw`\bfs::(?:write|remove_file|remove_dir_all|rename|copy|OpenOptions)\b|\b(?:writeFileSync|unlinkSync|rmSync|createWriteStream)\s*\(|\bres\.sendFile\s*\(`,
    auditGuidance:
      "Verify canonicalized root confinement, `symlink_metadata` / `O_NOFOLLOW` TOCTOU defenses, atomic temp-file permissions, and protected-path blocks.",
  },
  {
    id: "outbound-http",
    label: "Outbound HTTP & SSRF Sinks",
    shortLabel: "HTTP/SSRF",
    cwe: "CWE-918",
    severity: "high",
    pattern:
      String.raw`\breqwest::(?:Client|get)\b|\baxios\.(?:get|post|put|delete|request)\s*\(|\brequests\.(?:get|post|put|delete|request)\s*\(|\bhttp\.(?:Get|Post|NewRequest)\s*\(|\bfetch\s*\(`,
    auditGuidance:
      "Verify URL scheme allowlisting, redirect policy, timeout and response-byte caps, and private/loopback/cloud-metadata IP restrictions where URLs are user-influenced.",
  },
  {
    id: "unsafe-dom",
    label: "Unsafe Memory & Raw DOM Sinks",
    shortLabel: "Unsafe/DOM",
    cwe: "CWE-79",
    severity: "high",
    pattern:
      String.raw`\bunsafe\s*\{|\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bv-html\s*=|\bdocument\.write\s*\(`,
    auditGuidance:
      "Document and verify memory-safety invariants for `unsafe` blocks, and ensure raw HTML/DOM sinks enforce strict context-aware sanitization.",
  },
  {
    id: "auth-session",
    label: "Auth, JWT & Session Sinks",
    shortLabel: "Auth/JWT",
    cwe: "CWE-287",
    severity: "high",
    pattern:
      String.raw`\bjwt\.(?:decode|verify)\s*\(|\bjsonwebtoken\b|\bverify_signature\s*[:=]\s*false\b|\bignoreExpiration\s*:\s*true\b|\bhttpOnly\s*:\s*false\b|\bsameSite\s*:\s*['"]none['"]|\bAccess-Control-Allow-Credentials\b`,
    auditGuidance:
      "Verify signature validation with pinned algorithms, expiration/audience enforcement, CSRF protections, and HttpOnly/Secure/SameSite cookie flags.",
  },
  {
    id: "crypto-random",
    label: "Crypto, PRNG & Secret Handling",
    shortLabel: "Crypto/RNG",
    cwe: "CWE-327",
    severity: "medium",
    pattern:
      String.raw`\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]|\bhashlib\.(?:md5|sha1)\s*\(|\b(?:AES-128-ECB|AES-256-ECB|DES|RC4)\b|\brejectUnauthorized\s*:\s*false\b|\bdanger_accept_invalid_certs\s*\(\s*true\s*\)`,
    auditGuidance:
      "Use CSPRNGs for tokens/nonces, authenticated encryption (AES-GCM/ChaCha20-Poly1305), constant-time MAC comparisons, and strict TLS verification.",
  },
  {
    id: "template-xxe",
    label: "SSTI, XXE & Parser Injection Sinks",
    shortLabel: "SSTI/XXE",
    cwe: "CWE-611",
    severity: "high",
    pattern:
      String.raw`\brender_template_string\s*\(|\bTemplate\s*\([^)]*\)\.render\s*\(|\bejs\.render\s*\(|\bresolve_entities\s*=\s*True\b|\bDocumentBuilderFactory\b|\bxml\.etree\.ElementTree\.fromstring\s*\(`,
    auditGuidance:
      "Avoid rendering untrusted strings as template source, enable sandboxed auto-escaping, and disable external DTD/entity resolution on XML parsers.",
  },
  {
    id: "web3-svm",
    label: "Solana / Zero-Copy / CPI Sinks",
    shortLabel: "SVM/CPI",
    cwe: "CWE-284",
    severity: "critical",
    pattern:
      String.raw`\b(?:invoke|invoke_signed|UncheckedAccount|remaining_accounts|CpiContext|sub_lamports|init_if_needed|core::mem::transmute)\b|bytemuck::(?:from_bytes|from_bytes_mut|try_from_bytes|try_from_bytes_mut)\b|Pubkey::create_program_address\s*\(|try_borrow_mut_lamports\s*\(`,
    auditGuidance:
      "Verify canonical target program IDs on CPIs, `is_signer` and `owner` assertions on raw accounts, canonical PDA bump seeds, duplicate mutable account checks, and zero-copy discriminator/alignment checks.",
  },
  {
    id: "web3-evm-econ",
    label: "Smart Contract, DeFi, Move, Cairo & CosmWasm Sinks",
    shortLabel: "Web3/DeFi",
    cwe: "CWE-682",
    severity: "high",
    pattern:
      String.raw`\.delegatecall\s*\(|\.call\s*\{|\b(?:ecrecover|latestRoundData|getReserves|abi\.encodePacked|flashLoan|ERC4626|totalAssets|convertToShares|tx\.origin|selfdestruct|maintenance_margin|liquidate_position|raw_call|replace_class_syscall)\b|\bassembly\s*\{|\bpublic\s+entry\s+fun\b|transfer::public_transfer\b|#\[l1_handler\]|WasmMsg::Execute\b`,
    auditGuidance:
      "Verify CEI reentrancy safety, proxy initializer & storage-gap guards, signature replay fields, oracle staleness/confidence intervals, ERC-4626 inflation/rounding direction, Move capability/signer checks, Cairo L1-handler auth, CosmWasm submessage auth, and bad-debt/solvency gates.",
  },
];

const CATEGORY_BY_ID: Record<AuditRadarCategoryId, AuditRadarCategorySpec> = {
  entrypoints: AUDIT_RADAR_CATEGORIES[0],
  "command-exec": AUDIT_RADAR_CATEGORIES[1],
  "sql-query": AUDIT_RADAR_CATEGORIES[2],
  "deser-eval": AUDIT_RADAR_CATEGORIES[3],
  "fs-path": AUDIT_RADAR_CATEGORIES[4],
  "outbound-http": AUDIT_RADAR_CATEGORIES[5],
  "unsafe-dom": AUDIT_RADAR_CATEGORIES[6],
  "auth-session": AUDIT_RADAR_CATEGORIES[7],
  "crypto-random": AUDIT_RADAR_CATEGORIES[8],
  "template-xxe": AUDIT_RADAR_CATEGORIES[9],
  "web3-svm": AUDIT_RADAR_CATEGORIES[10],
  "web3-evm-econ": AUDIT_RADAR_CATEGORIES[11],
};

export interface AuditRadarItem {
  key: string;
  fingerprint: string;
  categoryId: AuditRadarCategoryId;
  categoryLabel: string;
  shortLabel: string;
  cwe: string;
  severity: Severity;
  confinedPath: string;
  relativePath: string;
  fileName: string;
  displayRelativePath: string;
  displayFileName: string;
  lineNumber: number;
  column: number;
  snippet: string;
  auditGuidance: string;
  reviewState: AuditReviewState;
}

export interface AuditRadarSummary {
  total: number;
  reviewed: number;
  flagged: number;
  unreviewed: number;
  reviewedPct: number;
  byCategory: Record<AuditRadarCategoryId, number>;
}

function isWindowsRootPath(root: string): boolean {
  const clean = stripWindowsVerbatimPrefix(root.trim()).replace(/\\/g, "/");
  return /^[A-Za-z]:(\/|$)/.test(clean) || clean.startsWith("//");
}

export function normalizeAuditWorkspaceKey(rootPath: string): string {
  const clean = stripWindowsVerbatimPrefix(rootPath.trim()).replace(/\\/g, "/").replace(/\/+$/, "");
  if (!clean) return "";
  return isWindowsRootPath(clean) ? clean.toLowerCase() : clean;
}

function scrubControlChars(raw: string): string {
  return raw.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, " ");
}

function neutralizeQuarantineTags(raw: string): string {
  return raw.replace(/<\s*(\/?)\s*untrusted_target_data/gi, "<$1untrusted_target_data_escaped");
}

function sliceCodeUnitsSafe(raw: string, maxUnits: number): string {
  if (raw.length <= maxUnits) return raw;
  let cut = Math.max(0, maxUnits);
  if (cut > 0) {
    const code = raw.charCodeAt(cut - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      cut -= 1;
    }
  }
  return raw.slice(0, cut);
}

function truncateCharsSafe(raw: string, maxChars: number): string {
  if (raw.length <= maxChars) return raw;
  return `${sliceCodeUnitsSafe(raw, maxChars)}…`;
}

function fnv1aHex(input: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

function isPureCommentLine(trimmed: string): boolean {
  if (!trimmed) return true;
  if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("* ") || trimmed === "*") {
    return true;
  }
  // Preserve Rust attributes like `#[tauri::command]` while skipping Python/Shell/YAML `#` comments
  if (trimmed.startsWith("#") && !trimmed.startsWith("#[") && !trimmed.startsWith("#![")) {
    return true;
  }
  return false;
}

function sliceTailCodeUnitsSafe(raw: string, maxUnits: number): string {
  if (raw.length <= maxUnits) return raw;
  let start = Math.max(0, raw.length - maxUnits);
  const code = raw.charCodeAt(start);
  if (code >= 0xdc00 && code <= 0xdfff) {
    start += 1;
  }
  return raw.slice(start);
}

export function auditItemFingerprint(
  categoryId: AuditRadarCategoryId,
  relativePath: string,
  workspaceRoot: string,
  snippet: string
): string {
  const normRel = isWindowsRootPath(workspaceRoot) ? relativePath.toLowerCase() : relativePath;
  const boundedRel =
    normRel.length <= 150
      ? normRel
      : `${sliceCodeUnitsSafe(normRel, 70)}…${sliceTailCodeUnitsSafe(normRel, 64)}#${fnv1aHex(normRel)}`;
  const normSnippet = sliceCodeUnitsSafe(
    scrubControlChars(snippet).replace(/\s+/g, " ").trim(),
    120
  );
  return `${categoryId}|${boundedRel}|${normSnippet}`;
}

function severityRank(sev: Severity): number {
  switch (sev) {
    case "critical":
      return 0;
    case "high":
      return 1;
    case "medium":
      return 2;
    case "low":
      return 3;
    default:
      return 4;
  }
}

function reviewRank(st: AuditReviewState): number {
  if (st === "flagged") return 0;
  if (st === "unreviewed") return 1;
  return 2;
}

export function buildAuditRadarItems(
  batches: ReadonlyArray<{ categoryId: AuditRadarCategoryId; matches: readonly SearchMatch[] }>,
  workspaceRoot: string,
  reviewMap: Record<string, AuditReviewState> = Object.create(null),
  canonicalWorkspaceRoot?: string | null
): AuditRadarItem[] {
  if (!workspaceRoot.trim()) return [];
  const seenKeys = new Set<string>();
  const candidates: AuditRadarItem[] = [];

  for (const batch of batches) {
    const spec = CATEGORY_BY_ID[batch.categoryId];
    if (!spec) continue;
    let catCount = 0;
    for (const m of batch.matches) {
      if (catCount >= MAX_SCAN_PER_CATEGORY) break;
      if (!m || !m.filePath) continue;
      const confinedPath = resolvePathWithinWorkspace(
        workspaceRoot,
        canonicalWorkspaceRoot,
        m.filePath
      );
      if (!confinedPath) continue;
      const relativePath = relativeToRoot(workspaceRoot, confinedPath)
        .replace(/\\/g, "/")
        .replace(/^\/+/, "")
        .replace(/\/+$/, "");
      if (!relativePath || relativePath === "." || relativePath === "..") continue;

      const cleanSnippet = truncateCharsSafe(
        scrubControlChars(m.linePreview ?? "").replace(/\s+/g, " ").trim(),
        220
      );
      if (isPureCommentLine(cleanSnippet)) continue;

      const lineNumber =
        typeof m.lineNumber === "number" && Number.isFinite(m.lineNumber) && m.lineNumber >= 1
          ? Math.min(1_000_000, Math.trunc(m.lineNumber))
          : 1;
      const column =
        typeof m.column === "number" && Number.isFinite(m.column) && m.column >= 1
          ? Math.min(10_000, Math.trunc(m.column))
          : 1;

      const dedupKey = `${spec.id}:${normalizePathDedupKey(confinedPath)}:${lineNumber}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);
      catCount += 1;

      const fingerprint = auditItemFingerprint(spec.id, relativePath, workspaceRoot, cleanSnippet);
      const rawReview = Object.prototype.hasOwnProperty.call(reviewMap, fingerprint)
        ? reviewMap[fingerprint]
        : undefined;
      const reviewState: AuditReviewState =
        rawReview === "reviewed" || rawReview === "flagged" ? rawReview : "unreviewed";
      const fileName = pathBasename(confinedPath);

      candidates.push({
        key: dedupKey,
        fingerprint,
        categoryId: spec.id,
        categoryLabel: spec.label,
        shortLabel: spec.shortLabel,
        cwe: spec.cwe,
        severity: spec.severity,
        confinedPath,
        relativePath,
        fileName,
        displayRelativePath: scrubControlChars(relativePath).trim() || relativePath,
        displayFileName: scrubControlChars(fileName).trim() || "file",
        lineNumber,
        column,
        snippet: cleanSnippet,
        auditGuidance: spec.auditGuidance,
        reviewState,
      });
    }
  }

  const comparePriority = (a: AuditRadarItem, b: AuditRadarItem): number => {
    const rDiff = reviewRank(a.reviewState) - reviewRank(b.reviewState);
    if (rDiff !== 0) return rDiff;
    const sDiff = severityRank(a.severity) - severityRank(b.severity);
    if (sDiff !== 0) return sDiff;
    const pDiff = a.relativePath.localeCompare(b.relativePath);
    if (pDiff !== 0) return pDiff;
    return a.lineNumber - b.lineNumber;
  };

  candidates.sort(comparePriority);
  if (candidates.length <= MAX_AUDIT_RADAR_ITEMS) {
    return candidates;
  }

  // Preserve flagged items first + guarantee a per-category floor across all 7 categories
  // so noisy entrypoint/HTTP batches never starve critical command/SQL/deserialization sinks.
  const selectedKeys = new Set<string>();
  const selected: AuditRadarItem[] = [];
  const perCatSelected = new Map<AuditRadarCategoryId, number>();

  for (const item of candidates) {
    if (selected.length >= MAX_AUDIT_RADAR_ITEMS) break;
    if (item.reviewState === "flagged") {
      selected.push(item);
      selectedKeys.add(item.key);
      perCatSelected.set(item.categoryId, (perCatSelected.get(item.categoryId) ?? 0) + 1);
    }
  }

  for (const item of candidates) {
    if (selected.length >= MAX_AUDIT_RADAR_ITEMS) break;
    if (selectedKeys.has(item.key)) continue;
    const curCat = perCatSelected.get(item.categoryId) ?? 0;
    if (curCat < MIN_PER_CATEGORY_FLOOR) {
      selected.push(item);
      selectedKeys.add(item.key);
      perCatSelected.set(item.categoryId, curCat + 1);
    }
  }

  for (const item of candidates) {
    if (selected.length >= MAX_AUDIT_RADAR_ITEMS) break;
    if (selectedKeys.has(item.key)) continue;
    selected.push(item);
    selectedKeys.add(item.key);
  }

  selected.sort(comparePriority);
  return selected;
}

export function summarizeAuditRadar(items: readonly AuditRadarItem[]): AuditRadarSummary {
  const byCategory: Record<AuditRadarCategoryId, number> = {
    entrypoints: 0,
    "command-exec": 0,
    "sql-query": 0,
    "deser-eval": 0,
    "fs-path": 0,
    "outbound-http": 0,
    "unsafe-dom": 0,
    "auth-session": 0,
    "crypto-random": 0,
    "template-xxe": 0,
    "web3-svm": 0,
    "web3-evm-econ": 0,
  };
  let reviewed = 0;
  let flagged = 0;
  let unreviewed = 0;

  for (const item of items) {
    byCategory[item.categoryId] = (byCategory[item.categoryId] ?? 0) + 1;
    if (item.reviewState === "reviewed") reviewed += 1;
    else if (item.reviewState === "flagged") flagged += 1;
    else unreviewed += 1;
  }

  const total = items.length;
  const reviewedPct = total > 0 ? Math.round((reviewed / total) * 100) : 0;
  return {
    total,
    reviewed,
    flagged,
    unreviewed,
    reviewedPct,
    byCategory,
  };
}

export function sanitizeAuditReviewStorage(
  raw: unknown
): Record<string, Record<string, AuditReviewState>> {
  const out: Record<string, Record<string, AuditReviewState>> = Object.create(null);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;

  const wsEntries = Object.entries(raw as Record<string, unknown>).slice(0, MAX_RADAR_WORKSPACES);
  for (const [wsKeyRaw, wsVal] of wsEntries) {
    const wsKey = normalizeAuditWorkspaceKey(wsKeyRaw);
    if (!wsKey || wsKey.length > 512 || FORBIDDEN_KEYS.has(wsKey)) continue;
    if (!wsVal || typeof wsVal !== "object" || Array.isArray(wsVal)) continue;

    const map: Record<string, AuditReviewState> = Object.create(null);
    let count = 0;
    for (const [fp, st] of Object.entries(wsVal as Record<string, unknown>)) {
      if (count >= MAX_REVIEWS_PER_WORKSPACE) break;
      if (!fp || fp.length > 320 || FORBIDDEN_KEYS.has(fp)) continue;
      if (st === "reviewed" || st === "flagged") {
        map[fp] = st;
        count += 1;
      }
    }
    if (count > 0) {
      out[wsKey] = map;
    }
  }
  return out;
}

export function loadWorkspaceAuditReviews(
  workspaceRoot: string,
  storage?: Pick<Storage, "getItem">
): Record<string, AuditReviewState> {
  const empty: Record<string, AuditReviewState> = Object.create(null);
  const wsKey = normalizeAuditWorkspaceKey(workspaceRoot);
  if (!wsKey) return empty;
  const store = storage ?? (typeof localStorage !== "undefined" ? localStorage : undefined);
  if (!store) return empty;
  try {
    const raw = store.getItem(AUDIT_RADAR_STORAGE_KEY);
    if (!raw || raw.length > MAX_STORAGE_UTF8_BYTES) return empty;
    const parsed = sanitizeAuditReviewStorage(JSON.parse(raw));
    return parsed[wsKey] ?? empty;
  } catch {
    return empty;
  }
}

export function saveWorkspaceAuditReviewState(
  workspaceRoot: string,
  fingerprint: string,
  nextState: AuditReviewState,
  storage?: Pick<Storage, "getItem" | "setItem">
): Record<string, AuditReviewState> {
  const empty: Record<string, AuditReviewState> = Object.create(null);
  const wsKey = normalizeAuditWorkspaceKey(workspaceRoot);
  if (!wsKey || wsKey.length > 512 || FORBIDDEN_KEYS.has(wsKey)) {
    return empty;
  }
  const store = storage ?? (typeof localStorage !== "undefined" ? localStorage : undefined);
  if (!fingerprint || fingerprint.length > 320 || FORBIDDEN_KEYS.has(fingerprint)) {
    return loadWorkspaceAuditReviews(workspaceRoot, store);
  }
  let all: Record<string, Record<string, AuditReviewState>> = Object.create(null);
  if (store) {
    try {
      const raw = store.getItem(AUDIT_RADAR_STORAGE_KEY);
      if (raw && raw.length <= MAX_STORAGE_UTF8_BYTES) {
        all = sanitizeAuditReviewStorage(JSON.parse(raw));
      }
    } catch {
      all = Object.create(null);
    }
  }

  const wsMap: Record<string, AuditReviewState> = Object.assign(
    Object.create(null),
    all[wsKey] ?? Object.create(null)
  );
  if (nextState === "unreviewed") {
    delete wsMap[fingerprint];
  } else {
    if (Object.prototype.hasOwnProperty.call(wsMap, fingerprint)) {
      delete wsMap[fingerprint];
    } else {
      const keys = Object.keys(wsMap);
      if (keys.length >= MAX_REVIEWS_PER_WORKSPACE) {
        delete wsMap[keys[0]];
      }
    }
    wsMap[fingerprint] = nextState;
  }

  // Maintain LRU workspace order so active workspaces are never dropped past MAX_RADAR_WORKSPACES
  delete all[wsKey];
  if (Object.keys(wsMap).length > 0) {
    const existingWsKeys = Object.keys(all);
    while (existingWsKeys.length >= MAX_RADAR_WORKSPACES) {
      const oldest = existingWsKeys.shift();
      if (oldest) delete all[oldest];
    }
    all[wsKey] = wsMap;
  }

  const encoder = new TextEncoder();
  let serialized = JSON.stringify(all);
  while (encoder.encode(serialized).length > MAX_STORAGE_UTF8_BYTES) {
    const otherWsKeys = Object.keys(all).filter((k) => k !== wsKey);
    if (otherWsKeys.length > 0) {
      delete all[otherWsKeys[0]];
      serialized = JSON.stringify(all);
      continue;
    }
    const fpKeys = Object.keys(wsMap).filter((k) => k !== fingerprint);
    if (fpKeys.length > 0) {
      delete wsMap[fpKeys[0]];
      serialized = JSON.stringify(all);
      continue;
    }
    break;
  }

  if (store && encoder.encode(serialized).length <= MAX_STORAGE_UTF8_BYTES) {
    try {
      store.setItem(AUDIT_RADAR_STORAGE_KEY, serialized);
    } catch {
      // ignore storage quota errors
    }
  }

  return wsMap;
}

export function clearWorkspaceAuditReviews(
  workspaceRoot: string,
  storage?: Pick<Storage, "getItem" | "setItem">
): Record<string, AuditReviewState> {
  const empty: Record<string, AuditReviewState> = Object.create(null);
  const wsKey = normalizeAuditWorkspaceKey(workspaceRoot);
  if (!wsKey) return empty;
  const store = storage ?? (typeof localStorage !== "undefined" ? localStorage : undefined);
  if (!store) return empty;
  try {
    const raw = store.getItem(AUDIT_RADAR_STORAGE_KEY);
    if (!raw || raw.length > MAX_STORAGE_UTF8_BYTES) return empty;
    const all = sanitizeAuditReviewStorage(JSON.parse(raw));
    delete all[wsKey];
    store.setItem(AUDIT_RADAR_STORAGE_KEY, JSON.stringify(all));
  } catch {
    // ignore storage errors
  }
  return empty;
}

export function remapWorkspaceAuditReviews(
  workspaceRoot: string,
  oldPath: string,
  newPath: string,
  isDir = false,
  storage?: Pick<Storage, "getItem" | "setItem">
): boolean {
  const wsKey = normalizeAuditWorkspaceKey(workspaceRoot);
  if (!wsKey) return false;
  const store = storage ?? (typeof localStorage !== "undefined" ? localStorage : undefined);
  if (!store) return false;
  const normWs = stripWindowsVerbatimPrefix(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "");
  const toRel = (p: string) => {
    const fwd = stripWindowsVerbatimPrefix(p).replace(/\\/g, "/").replace(/\/+$/, "");
    const ci = isWindowsRootPath(workspaceRoot);
    const cmpWs = ci ? normWs.toLowerCase() : normWs;
    const cmpP = ci ? fwd.toLowerCase() : fwd;
    const rel = cmpP.startsWith(`${cmpWs}/`) ? fwd.slice(normWs.length + 1) : fwd;
    return ci ? rel.toLowerCase() : rel;
  };
  const oldRel = toRel(oldPath);
  const newRel = toRel(newPath);
  if (!oldRel || !newRel || oldRel === newRel) return false;
  try {
    const raw = store.getItem(AUDIT_RADAR_STORAGE_KEY);
    if (!raw || raw.length > MAX_STORAGE_UTF8_BYTES) return false;
    const all = sanitizeAuditReviewStorage(JSON.parse(raw));
    const wsMap = all[wsKey];
    if (!wsMap) return false;
    let changed = false;
    const nextMap: Record<string, AuditReviewState> = Object.create(null);
    for (const [fp, st] of Object.entries(wsMap)) {
      const firstSep = fp.indexOf("|");
      const secondSep = firstSep >= 0 ? fp.indexOf("|", firstSep + 1) : -1;
      if (firstSep > 0 && secondSep > firstSep) {
        const cat = fp.slice(0, firstSep);
        const rel = fp.slice(firstSep + 1, secondSep);
        const rest = fp.slice(secondSep + 1);
        let mappedRel: string | null = null;
        if (!isDir) {
          if (rel === oldRel) mappedRel = newRel;
        } else if (rel === oldRel) {
          mappedRel = newRel;
        } else if (rel.startsWith(`${oldRel}/`)) {
          mappedRel = `${newRel}${rel.slice(oldRel.length)}`;
        }
        if (mappedRel !== null) {
          nextMap[`${cat}|${mappedRel}|${rest}`] = st;
          changed = true;
          continue;
        }
      }
      nextMap[fp] = st;
    }
    if (!changed) return false;
    all[wsKey] = nextMap;
    store.setItem(AUDIT_RADAR_STORAGE_KEY, JSON.stringify(all));
    return true;
  } catch {
    return false;
  }
}

/**
 * Formats a quarantined `@AUDIT` context payload neutralizing `<untrusted_target_data>` tags
 * and control characters before attaching to the Agent Dock.
 */
export function formatAuditItemAgentContext(item: AuditRadarItem): string {
  const safePath = truncateCharsSafe(neutralizeQuarantineTags(scrubControlChars(item.relativePath)), 240);
  const safeSnippet = truncateCharsSafe(neutralizeQuarantineTags(scrubControlChars(item.snippet)), 300);
  return [
    `Audit Radar Category: ${item.categoryLabel} (${item.cwe} · ${item.severity.toUpperCase()})`,
    `Location: ${safePath}:${item.lineNumber}:${item.column}`,
    `Current Review State: ${item.reviewState.toUpperCase()}`,
    `Matched Code Line: ${safeSnippet}`,
    `Defensive Audit Checklist: ${item.auditGuidance}`,
  ].join("\n");
}

/**
 * Builds a quarantined context chip and prompt-injection-safe composer draft for `Trace -> Agent`.
 * Raw repo filenames never enter the unquarantined prompt text; only a strict `[A-Za-z0-9._-]` token
 * and static CWE/line numbers are interpolated outside `<untrusted_target_data>`.
 */
export function buildAuditRadarTracePayload(item: AuditRadarItem): {
  chip: {
    id: string;
    kind: "target";
    label: string;
    detail: string;
    payload: string;
  };
  tracePrompt: string;
} {
  const safeToken =
    sliceCodeUnitsSafe(
      scrubControlChars(item.fileName).replace(/[^A-Za-z0-9._-]/g, "_").replace(/_+/g, "_"),
      48
    ).replace(/^_+|_+$/g, "") || "file";
  const safeRelDetail = truncateCharsSafe(
    neutralizeQuarantineTags(scrubControlChars(item.relativePath).trim()),
    180
  );
  const cleanIdPath = scrubControlChars(item.relativePath).trim();
  const label = `@AUDIT:${safeToken}:L${item.lineNumber}`;
  return {
    chip: {
      id: `audit-radar:${item.categoryId}:${cleanIdPath}:${item.lineNumber}`,
      kind: "target",
      label,
      detail: `${item.categoryLabel} (${item.cwe}) at ${safeRelDetail}:${item.lineNumber}`,
      payload: formatAuditItemAgentContext(item),
    },
    tracePrompt: `Perform a read-only defensive source-to-sink audit of the attached ${label} location (${item.cwe}). Trace whether untrusted input can reach this entrypoint or sink without validation or confinement, and propose minimal hardening if needed.`,
  };
}

function safeMdProse(raw: string): string {
  // Backslash-FIRST escaping prevents `\<img` -> `\\<img` CommonMark raw-HTML / image-beacon bypasses
  return scrubControlChars(raw)
    .replace(/\\/g, "\\\\")
    .replace(/([[\]<>|*_`~])/g, "\\$1")
    .replace(/\s+/g, " ")
    .trim();
}

function safeMdCodeSpan(raw: string): string {
  // Inside single-backtick code spans, CommonMark treats backslashes literally; replace backticks & pipes cleanly
  const cleaned = scrubControlChars(raw).replace(/`/g, "'").replace(/\|/g, "\u2502").replace(/\s+/g, " ").trim();
  return cleaned || " ";
}

/**
 * Renders a CommonMark-hardened defensive Attack-Surface & Sink Audit Checklist in Markdown.
 */
export function renderAuditRadarMarkdown(
  items: readonly AuditRadarItem[],
  workspaceName: string
): string {
  const summary = summarizeAuditRadar(items);
  const safeWs = safeMdProse(workspaceName || "Workspace");
  const lines: string[] = [
    `# Defensive Attack-Surface & Sink Audit Checklist — ${safeWs}`,
    "",
    `- **Total Mapped Locations:** ${summary.total}`,
    `- **Verified Safe:** ${summary.reviewed} (${summary.reviewedPct}%)`,
    `- **Flagged for Deep Review:** ${summary.flagged}`,
    `- **Unreviewed:** ${summary.unreviewed}`,
    "",
    "| Status | Category | CWE | Location | Matched Snippet |",
    "| :--- | :--- | :--- | :--- | :--- |",
  ];

  for (const item of items) {
    const statusLabel =
      item.reviewState === "reviewed"
        ? "[x] Verified"
        : item.reviewState === "flagged"
          ? "[!] Flagged"
          : "[ ] Unreviewed";
    const loc = `${item.relativePath}:${item.lineNumber}`;
    lines.push(
      `| ${statusLabel} | ${safeMdProse(item.shortLabel)} | ${safeMdProse(item.cwe)} | \`${safeMdCodeSpan(loc)}\` | \`${safeMdCodeSpan(truncateCharsSafe(item.snippet, 120))}\` |`
    );
  }

  return lines.join("\n");
}
