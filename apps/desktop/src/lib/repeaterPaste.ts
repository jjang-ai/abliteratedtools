// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export interface ParsedRepeaterRequest {
  source: "curl" | "raw-http";
  method: string;
  url: string;
  headersText: string;
  body: string;
}

const HTTP_METHODS = new Set([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
  "TRACE",
  "CONNECT",
  "PROPFIND",
  "MKCOL",
  "MOVE",
  "COPY",
]);

function tokenizeShellCommand(raw: string): string[] {
  // Collapse backslash or cmd.exe caret line continuations before tokenizing
  const normalized = raw
    .replace(/\\\r?\n/g, " ")
    .replace(/\^\r?\n/g, " ")
    .trim();
  const tokens: string[] = [];
  let cur = "";
  let inTok = false;
  let i = 0;

  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      if (inTok) {
        tokens.push(cur);
        cur = "";
        inTok = false;
      }
      i += 1;
      continue;
    }

    // ANSI-C quoting: $'...'
    if (ch === "$" && normalized[i + 1] === "'") {
      inTok = true;
      i += 2;
      while (i < normalized.length && normalized[i] !== "'") {
        if (normalized[i] === "\\" && i + 1 < normalized.length) {
          const nxt = normalized[i + 1];
          if (nxt === "n") cur += "\n";
          else if (nxt === "r") cur += "\r";
          else if (nxt === "t") cur += "\t";
          else if (nxt === "'" || nxt === '"' || nxt === "\\") cur += nxt;
          else cur += "\\" + nxt;
          i += 2;
        } else {
          cur += normalized[i];
          i += 1;
        }
      }
      if (normalized[i] === "'") i += 1;
      continue;
    }

    if (ch === "'") {
      inTok = true;
      i += 1;
      while (i < normalized.length && normalized[i] !== "'") {
        cur += normalized[i];
        i += 1;
      }
      if (normalized[i] === "'") i += 1;
      continue;
    }

    if (ch === '"') {
      inTok = true;
      i += 1;
      while (i < normalized.length && normalized[i] !== '"') {
        if (normalized[i] === "\\" && i + 1 < normalized.length) {
          const nxt = normalized[i + 1];
          if (nxt === '"' || nxt === "\\" || nxt === "$" || nxt === "`") {
            cur += nxt;
            i += 2;
            continue;
          }
        }
        cur += normalized[i];
        i += 1;
      }
      if (normalized[i] === '"') i += 1;
      continue;
    }

    if (ch === "\\" && i + 1 < normalized.length) {
      inTok = true;
      cur += normalized[i + 1];
      i += 2;
      continue;
    }

    inTok = true;
    cur += ch;
    i += 1;
  }

  if (inTok) {
    tokens.push(cur);
  }
  return tokens;
}

function encodeBasicAuthBase64(creds: string): string {
  const bytes = new TextEncoder().encode(creds);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function parseCurlCommand(raw: string): ParsedRepeaterRequest | null {
  const tokens = tokenizeShellCommand(raw);
  if (tokens.length < 2) return null;
  const cmdName = tokens[0].toLowerCase().replace(/^.*[/\\]/, "");
  if (cmdName !== "curl" && cmdName !== "curl.exe") return null;

  let explicitMethod: string | null = null;
  let url = "";
  let forceGet = false;
  let headOnly = false;
  const headers: string[] = [];
  const dataParts: string[] = [];
  const cookies: string[] = [];

  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const nextVal = (): string => {
      i += 1;
      return tokens[i] ?? "";
    };

    if (tok === "-X" || tok === "--request") {
      explicitMethod = nextVal().trim().toUpperCase();
    } else if (tok.startsWith("-X") && tok.length > 2) {
      explicitMethod = tok.slice(2).trim().toUpperCase();
    } else if (tok.startsWith("--request=")) {
      explicitMethod = tok.slice("--request=".length).trim().toUpperCase();
    } else if (tok === "-H" || tok === "--header") {
      const h = nextVal().trim();
      if (h) headers.push(h);
    } else if (tok.startsWith("--header=")) {
      const h = tok.slice("--header=".length).trim();
      if (h) headers.push(h);
    } else if (tok === "-A" || tok === "--user-agent") {
      const ua = nextVal().trim();
      if (ua) headers.push(`User-Agent: ${ua}`);
    } else if (tok === "-e" || tok === "--referer") {
      const rf = nextVal().trim();
      if (rf) headers.push(`Referer: ${rf}`);
    } else if (tok === "-b" || tok === "--cookie") {
      const ck = nextVal().trim();
      if (ck) cookies.push(ck);
    } else if (tok === "-u" || tok === "--user") {
      const creds = nextVal();
      if (creds) {
        headers.push(`Authorization: Basic ${encodeBasicAuthBase64(creds)}`);
      }
    } else if (
      tok === "-d" ||
      tok === "--data" ||
      tok === "--data-raw" ||
      tok === "--data-binary" ||
      tok === "--data-ascii" ||
      tok === "--data-urlencode" ||
      tok === "--json"
    ) {
      const val = nextVal();
      dataParts.push(val);
      if (tok === "--json" && !headers.some((h) => /^content-type\s*:/i.test(h))) {
        headers.push("Content-Type: application/json");
      }
    } else if (
      tok.startsWith("--data=") ||
      tok.startsWith("--data-raw=") ||
      tok.startsWith("--data-binary=") ||
      tok.startsWith("--json=")
    ) {
      const eq = tok.indexOf("=");
      dataParts.push(tok.slice(eq + 1));
      if (tok.startsWith("--json=") && !headers.some((h) => /^content-type\s*:/i.test(h))) {
        headers.push("Content-Type: application/json");
      }
    } else if (tok === "--url") {
      url = nextVal().trim();
    } else if (tok.startsWith("--url=")) {
      url = tok.slice("--url=".length).trim();
    } else if (tok === "-G" || tok === "--get") {
      forceGet = true;
    } else if (tok === "-I" || tok === "--head") {
      headOnly = true;
    } else if (
      tok === "-o" ||
      tok === "--output" ||
      tok === "-x" ||
      tok === "--proxy" ||
      tok === "--resolve" ||
      tok === "--connect-to" ||
      tok === "--connect-timeout" ||
      tok === "-m" ||
      tok === "--max-time" ||
      tok === "--cacert" ||
      tok === "--capath" ||
      tok === "-c" ||
      tok === "--cookie-jar" ||
      tok === "--cert" ||
      tok === "--key" ||
      tok === "--max-redirs" ||
      tok === "--retry" ||
      tok === "-F" ||
      tok === "--form" ||
      tok === "--interface" ||
      tok === "--ciphers"
    ) {
      // Skip known flags that take a single argument
      i += 1;
    } else if (!tok.startsWith("-")) {
      if (!url || /^https?:\/\//i.test(tok)) {
        url = tok.trim();
      }
    }
  }

  if (!url) return null;
  if (!/^https?:\/\//i.test(url)) {
    url = `https://${url}`;
  }
  if (cookies.length > 0) {
    const existingCookieIdx = headers.findIndex((h) => /^cookie\s*:/i.test(h));
    if (existingCookieIdx >= 0) {
      const existingVal = headers[existingCookieIdx].replace(/^cookie\s*:\s*/i, "").trim();
      const merged = [existingVal, ...cookies].filter(Boolean).join("; ");
      headers[existingCookieIdx] = `Cookie: ${merged}`;
    } else {
      headers.push(`Cookie: ${cookies.join("; ")}`);
    }
  }

  let body = dataParts.join("&");
  let method = explicitMethod || (headOnly ? "HEAD" : dataParts.length > 0 && !forceGet ? "POST" : "GET");
  if (forceGet && body) {
    const sep = url.includes("?") ? "&" : "?";
    url = `${url}${sep}${body}`;
    body = "";
    method = "GET";
  }

  return {
    source: "curl",
    method: HTTP_METHODS.has(method) ? method : "GET",
    url,
    headersText: headers.join("\n"),
    body,
  };
}

function parseRawHttpRequest(raw: string): ParsedRepeaterRequest | null {
  const normalized = raw.replace(/\r\n/g, "\n");
  const trimmedStart = normalized.replace(/^\n+/, "");
  const splitIdx = trimmedStart.indexOf("\n\n");
  const headSection = splitIdx >= 0 ? trimmedStart.slice(0, splitIdx) : trimmedStart;
  const body = splitIdx >= 0 ? trimmedStart.slice(splitIdx + 2) : "";
  const lines = headSection.split("\n").filter((l) => l.length > 0);
  if (lines.length === 0) return null;

  const first = lines[0].trim();
  // Support raw HTTP/2 pseudo-header request blocks copied from Chrome/Firefox DevTools
  // (e.g. `:authority: api.example.com\n:method: POST\n:path: /v2/login\n:scheme: https\n...`)
  if (/^:[a-z-]+:\s*.+/i.test(first)) {
    let h2Method = "";
    let h2Path = "";
    let h2Authority = "";
    let h2Scheme = "";
    const h2Headers: string[] = [];
    for (let i = 0; i < lines.length; i += 1) {
      const trimmedLine = lines[i].trim();
      const colon = trimmedLine.startsWith(":") ? trimmedLine.indexOf(":", 1) : trimmedLine.indexOf(":");
      if (colon <= 0) continue;
      const key = trimmedLine.slice(0, colon).trim();
      const val = trimmedLine.slice(colon + 1).trim();
      if (!key) continue;
      const lowerKey = key.toLowerCase();
      if (lowerKey === ":method") {
        h2Method = val.toUpperCase();
        continue;
      }
      if (lowerKey === ":path") {
        h2Path = val;
        continue;
      }
      if (lowerKey === ":authority" || lowerKey === "host") {
        if (!h2Authority) h2Authority = val;
        if (lowerKey === "host" && h2Authority && val.toLowerCase() !== h2Authority.toLowerCase()) {
          h2Headers.push(`${key}: ${val}`);
        }
        continue;
      }
      if (lowerKey === ":scheme") {
        h2Scheme = val.toLowerCase();
        continue;
      }
      if (lowerKey === "content-length" || lowerKey.startsWith(":")) {
        continue;
      }
      h2Headers.push(`${key}: ${val}`);
    }
    if (!h2Method || !HTTP_METHODS.has(h2Method) || !h2Authority) return null;
    const isPlainLocal =
      /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(h2Authority) ||
      h2Authority.endsWith(":80") ||
      h2Authority.endsWith(":8080") ||
      h2Authority.endsWith(":3000") ||
      h2Authority.endsWith(":5000");
    const scheme = h2Scheme === "http" || h2Scheme === "https" ? h2Scheme : isPlainLocal ? "http" : "https";
    const cleanPath = !h2Path ? "/" : h2Path.startsWith("/") ? h2Path : `/${h2Path}`;
    return {
      source: "raw-http",
      method: h2Method,
      url: `${scheme}://${h2Authority}${cleanPath}`,
      headersText: h2Headers.join("\n"),
      body,
    };
  }

  const hasRealHeaderLine = lines
    .slice(1)
    .some((l) => /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+:\s*.+/.test(l) || /^:[a-z-]+:\s*.+/i.test(l));
  // Require either an explicit UPPERCASE HTTP method (`GET https://...`), an explicit `HTTP/x.y`
  // version suffix, OR at least one valid HTTP `Header-Name: value` line so multiline plain prose
  // like `"Copy https://example.com/doc\nNotes for review"` never triggers a false positive.
  const reqLineMatch = /^([A-Za-z]{3,12})\s+(\S+)(\s+HTTP\/[0-9.]+)?$/i.exec(first);
  if (!reqLineMatch) return null;

  const rawMethodToken = reqLineMatch[1];
  const hasHttpVersion = Boolean(reqLineMatch[3]);
  if (!hasRealHeaderLine && !hasHttpVersion && rawMethodToken !== rawMethodToken.toUpperCase()) {
    return null;
  }
  const method = rawMethodToken.toUpperCase();
  if (!HTTP_METHODS.has(method)) return null;
  const rawTarget = reqLineMatch[2].trim();
  const isAbsoluteTarget = /^https?:\/\//i.test(rawTarget);

  let hostHeader = "";
  let schemeHint = "";
  const headers: string[] = [];
  for (let i = 1; i < lines.length; i += 1) {
    const trimmedLine = lines[i].trim();
    const colon = trimmedLine.startsWith(":") ? trimmedLine.indexOf(":", 1) : trimmedLine.indexOf(":");
    if (colon <= 0) continue;
    const key = trimmedLine.slice(0, colon).trim();
    const val = trimmedLine.slice(colon + 1).trim();
    if (!key) continue;
    const lowerKey = key.toLowerCase();
    if (lowerKey === "host" || lowerKey === ":authority") {
      hostHeader = val;
      // Preserve explicit Host header when the request line already specifies an absolute URL
      // (critical for Host Header Injection testing in Repeater).
      if (isAbsoluteTarget && lowerKey === "host" && val) {
        headers.push(`${key}: ${val}`);
      }
      continue;
    }
    if (lowerKey === ":scheme") {
      schemeHint = val.toLowerCase();
      continue;
    }
    if (lowerKey === "content-length" || lowerKey.startsWith(":")) {
      continue;
    }
    headers.push(`${key}: ${val}`);
  }

  let url = rawTarget;
  if (!/^https?:\/\//i.test(rawTarget)) {
    if (!hostHeader) return null;
    const isPlainLocal =
      /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(hostHeader) ||
      hostHeader.endsWith(":80") ||
      hostHeader.endsWith(":8080") ||
      hostHeader.endsWith(":3000") ||
      hostHeader.endsWith(":5000");
    const scheme = schemeHint === "http" || schemeHint === "https"
      ? schemeHint
      : isPlainLocal
        ? "http"
        : "https";
    const cleanPath = rawTarget.startsWith("/") ? rawTarget : `/${rawTarget}`;
    url = `${scheme}://${hostHeader}${cleanPath}`;
  }

  return {
    source: "raw-http",
    method,
    url,
    headersText: headers.join("\n"),
    body,
  };
}

/**
 * Parses either a copied `curl` command (DevTools / Burp / terminal) OR a raw HTTP/1.1 request
 * (`METHOD /path HTTP/1.1\r\nHost: ...\r\n\r\nbody`) into structured Repeater fields.
 */
export function parseRepeaterPasteInput(raw: string): ParsedRepeaterRequest | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  // Match bare `curl`, `curl.exe`, unquoted paths, or quoted paths containing spaces (e.g. `"C:\Program Files\curl\bin\curl.exe"`)
  if (
    /^(?:curl(?:\.exe)?|[^\s"']*[/\\]curl(?:\.exe)?|"[^"]*[/\\]curl(?:\.exe)?"|'[^']*[/\\]curl(?:\.exe)?')\s+/i.test(
      trimmed
    )
  ) {
    return parseCurlCommand(trimmed);
  }
  return parseRawHttpRequest(raw);
}
