// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

function escapeSingleQuoteSh(s: string): string {
  return s.replace(/'/g, "'\\''");
}

const FORBIDDEN_HEADER_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const STRIPPED_EXPORT_HEADERS = new Set([
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
]);

// Strip ANSI CSI / OSC / single-char ESC terminal sequences
const ANSI_ESCAPE_RE =
  /\u001b(?:\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])/g;

function stripTerminalControlChars(raw: string): string {
  return raw
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/[\u0000-\u001f\u007f-\u009f]+/g, "");
}

function sanitizeHttpMethod(method: unknown): string {
  const s = typeof method === "string" ? method : "";
  return s.replace(/\0/g, "").trim().replace(/[^A-Za-z0-9_-]/g, "").toUpperCase() || "GET";
}

function sanitizeHttpUrl(url: unknown): string {
  const s = typeof url === "string" ? url : "";
  return stripTerminalControlChars(s).trim();
}

function sanitizeHttpHeaders(headers: Record<string, string> | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers || typeof headers !== "object") return out;
  for (const [k, v] of Object.entries(headers)) {
    const ck = stripTerminalControlChars(String(k)).trim();
    if (!ck) continue;
    const low = ck.toLowerCase();
    if (FORBIDDEN_HEADER_KEYS.has(low) || STRIPPED_EXPORT_HEADERS.has(low)) continue;
    const cv = stripTerminalControlChars(v === undefined || v === null ? "" : String(v)).trim();
    out[ck] = cv;
  }
  return out;
}

/**
 * Formats an HTTP body safely for a single-line cURL `--data-raw` argument.
 * Strips ANSI/OSC terminal escapes and C0/C1 control chars (except CR/LF/TAB);
 * when CR/LF/TAB are present, emits POSIX ANSI-C `$'...'` quoting so the exported
 * cURL snippet is strictly single-line and free of raw terminal control bytes.
 */
function formatCurlDataArg(body: string): string {
  const cleaned = body
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "");
  if (!/[\r\n\t]/.test(cleaned)) {
    return `'${escapeSingleQuoteSh(cleaned)}'`;
  }
  const escaped = cleaned
    .replace(/\\/g, "\\\\")
    .replace(/'/g, "\\'")
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/\t/g, "\\t");
  return `$'${escaped}'`;
}

export function parseHeadersText(raw: string): Record<string, string> {
  const headers: Record<string, string> = {};
  const keyByLower = new Map<string, string>();
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx > 0) {
      const k = stripTerminalControlChars(line.slice(0, idx)).trim();
      const v = stripTerminalControlChars(line.slice(idx + 1)).trim();
      if (!k) continue;
      const low = k.toLowerCase();
      if (FORBIDDEN_HEADER_KEYS.has(low)) continue;
      const existingKey = keyByLower.get(low);
      if (existingKey !== undefined) {
        headers[existingKey] = `${headers[existingKey]}${low === "cookie" ? "; " : ", "}${v}`;
      } else {
        keyByLower.set(low, k);
        headers[k] = v;
      }
    }
  }
  return headers;
}

export function formatAsCurl(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string
): string {
  const safeMethod = sanitizeHttpMethod(method);
  const safeUrl = sanitizeHttpUrl(url);
  const cleanHeaders = sanitizeHttpHeaders(headers);
  const headerFlags = Object.entries(cleanHeaders)
    .map(([ck, cv]) => `-H '${escapeSingleQuoteSh(`${ck}: ${cv}`)}'`)
    .join(" ");
  const rawBody = typeof body === "string" ? body : "";
  const hasVisibleBody = rawBody.replace(ANSI_ESCAPE_RE, "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "").trim().length > 0;
  // Use -g (--globoff) to disable URL globbing fan-out and --data-raw so '@' never reads local files
  const bodyFlag = hasVisibleBody ? `--data-raw ${formatCurlDataArg(rawBody)}` : "";
  const parts = [`curl -i -g -X '${escapeSingleQuoteSh(safeMethod)}'`];
  if (headerFlags) parts.push(headerFlags);
  if (bodyFlag) parts.push(bodyFlag);
  parts.push(`-- '${escapeSingleQuoteSh(safeUrl)}'`);
  return parts.join(" ");
}

function escapeSingleQuotePs(s: string): string {
  // PowerShell treats Unicode typographic single quotes (U+2018..U+201B) as string delimiters too.
  return s.replace(/['\u2018\u2019\u201a\u201b]/g, (ch) => ch + ch);
}

function escapeHttpieHeaderArg(ck: string, cv: string): string {
  // HTTPie treats `Header:@file` as reading a local file; escape leading `@` with `\@`
  const safeVal = cv.startsWith("@") ? `\\${cv}` : cv;
  return `'${escapeSingleQuoteSh(`${ck}:${safeVal}`)}'`;
}

export function formatAsHttpie(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string
): string {
  const safeMethod = sanitizeHttpMethod(method);
  const safeUrl = sanitizeHttpUrl(url);
  const cleanHeaders = sanitizeHttpHeaders(headers);
  const headerArgs = Object.entries(cleanHeaders).map(([ck, cv]) => escapeHttpieHeaderArg(ck, cv));
  const rawBody = typeof body === "string" ? body : "";
  const hasVisibleBody = rawBody.replace(ANSI_ESCAPE_RE, "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "").trim().length > 0;
  // Terminate option parsing with `--` so attacker-controlled URLs/headers starting with `-` cannot inject flags
  const cmdParts = ["http", "--print=HhBb", "--", safeMethod, `'${escapeSingleQuoteSh(safeUrl)}'`, ...headerArgs];
  if (hasVisibleBody) {
    return `printf %s ${formatCurlDataArg(rawBody)} | ${cmdParts.join(" ")}`;
  }
  return cmdParts.join(" ");
}

/**
 * Formats an HTTP request for Windows PowerShell using explicit `curl.exe` (never PowerShell's
 * `Invoke-WebRequest` alias), single-quoted literal strings, `--data-raw`, and `--` option termination.
 */
export function formatAsPowerShellCurl(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string
): string {
  const safeMethod = sanitizeHttpMethod(method);
  const safeUrl = sanitizeHttpUrl(url);
  const cleanHeaders = sanitizeHttpHeaders(headers);
  const parts = [`curl.exe -i -g -X '${escapeSingleQuotePs(safeMethod)}'`];
  for (const [ck, cv] of Object.entries(cleanHeaders)) {
    parts.push(`-H '${escapeSingleQuotePs(`${ck}: ${cv}`)}'`);
  }
  const rawBody = typeof body === "string" ? body : "";
  const cleanedBody = rawBody
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "");
  if (cleanedBody.trim().length > 0) {
    if (/[\r\n]/.test(cleanedBody)) {
      // PowerShell treats Unicode curly double quotes (U+201C..U+201E) as double-quote delimiters too.
      const psEscaped = cleanedBody
        .replace(/`/g, "``")
        .replace(/["\u201c\u201d\u201e]/g, (ch) => "`" + ch)
        .replace(/\$/g, "`$")
        .replace(/\r/g, "`r")
        .replace(/\n/g, "`n");
      parts.push(`--data-raw "${psEscaped}"`);
    } else {
      parts.push(`--data-raw '${escapeSingleQuotePs(cleanedBody)}'`);
    }
  }
  parts.push(`-- '${escapeSingleQuotePs(safeUrl)}'`);
  return parts.join(" ");
}

export function formatAsPythonRequests(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string
): string {
  const safeMethod = sanitizeHttpMethod(method);
  const safeUrl = sanitizeHttpUrl(url);
  const cleanHeaders = sanitizeHttpHeaders(headers);
  const safeBody = typeof body === "string" ? body.replace(/\0/g, "") : "";
  const lines = [
    "import requests",
    "",
    `resp = requests.request(`,
    `    ${JSON.stringify(safeMethod)},`,
    `    ${JSON.stringify(safeUrl)},`,
    `    headers=${JSON.stringify(cleanHeaders, null, 4)},`,
  ];
  if (safeBody.trim()) {
    const hasNonAscii = /[^\x00-\x7f]/.test(safeBody);
    lines.push(`    data=${JSON.stringify(safeBody)}${hasNonAscii ? '.encode("utf-8")' : ""},`);
  }
  lines.push("    allow_redirects=False,");
  lines.push("    timeout=20,");
  lines.push(")");
  lines.push("print(resp.status_code, resp.text[:500])");
  return lines.join("\n");
}

export function formatAsJsFetch(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string
): string {
  const upperMethod = sanitizeHttpMethod(method);
  const safeUrl = sanitizeHttpUrl(url);
  const cleanHeaders = sanitizeHttpHeaders(headers);
  const safeBody = typeof body === "string" ? body.replace(/\0/g, "") : "";
  const init: Record<string, unknown> = {
    method: upperMethod,
    headers: cleanHeaders,
    redirect: "manual",
  };
  if (safeBody.trim() && upperMethod !== "GET" && upperMethod !== "HEAD") {
    init.body = safeBody;
  }
  return `const res = await fetch(${JSON.stringify(safeUrl)}, ${JSON.stringify(init, null, 2)});\nconsole.log(res.status, await res.text());`;
}

export function formatAsRawHttp(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string
): string {
  const safeMethod = sanitizeHttpMethod(method);
  const safeUrl = sanitizeHttpUrl(url);
  let hostHeader = "";
  let requestTarget = "/";
  try {
    const parsed = new URL(safeUrl);
    hostHeader = parsed.host;
    requestTarget = `${parsed.pathname || "/"}${parsed.search || ""}`;
  } catch {
    requestTarget = safeUrl || "/";
  }
  const cleanHeaders = sanitizeHttpHeaders(headers);
  const lines: string[] = [`${safeMethod} ${requestTarget} HTTP/1.1`];
  const hasHost = Object.keys(cleanHeaders).some((k) => k.toLowerCase() === "host");
  if (!hasHost && hostHeader) {
    lines.push(`Host: ${hostHeader}`);
  }
  for (const [ck, cv] of Object.entries(cleanHeaders)) {
    lines.push(`${ck}: ${cv}`);
  }
  const safeBody = typeof body === "string" ? body.replace(/\0/g, "") : "";
  lines.push("");
  if (safeBody.length > 0) {
    lines.push(safeBody);
  }
  return lines.join("\r\n");
}

export function extractBearerJwt(headers: Record<string, string>): string | null {
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "authorization") {
      const m = /bearer\s+(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)/i.exec(v);
      if (m) return m[1];
    }
  }
  return null;
}
