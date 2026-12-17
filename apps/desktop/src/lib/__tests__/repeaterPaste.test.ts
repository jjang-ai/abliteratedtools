// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { parseRepeaterPasteInput } from "../repeaterPaste";

test("parseRepeaterPasteInput parses DevTools cURL commands with headers, cookies, auth, and multiline JSON", () => {
  const curl = `curl -X PATCH 'https://api.example.test/v1/accounts/42?role=admin' \\
    -H 'Authorization: Bearer tok_123' \\
    -H "X-Custom: val" \\
    -b 'session=abc; csrf=xyz' \\
    --data-raw '{"email":"a@b.test","active":true}'`;
  const parsed = parseRepeaterPasteInput(curl);
  assert.ok(parsed);
  assert.equal(parsed.source, "curl");
  assert.equal(parsed.method, "PATCH");
  assert.equal(parsed.url, "https://api.example.test/v1/accounts/42?role=admin");
  assert.match(parsed.headersText, /Authorization: Bearer tok_123/);
  assert.match(parsed.headersText, /X-Custom: val/);
  assert.match(parsed.headersText, /Cookie: session=abc; csrf=xyz/);
  assert.equal(parsed.body, '{"email":"a@b.test","active":true}');
});

test("parseRepeaterPasteInput handles curl -G query append, -u Basic auth, and --json implicit POST", () => {
  const curlJson = `curl https://target.local/login -u admin:secret --json '{"mfa":false}'`;
  const r1 = parseRepeaterPasteInput(curlJson);
  assert.ok(r1);
  assert.equal(r1.method, "POST");
  assert.match(r1.headersText, /Authorization: Basic YWRtaW46c2VjcmV0/);
  assert.match(r1.headersText, /Content-Type: application\/json/);

  const curlGet = `curl -G https://target.local/search -d 'q=xss' -d 'page=2'`;
  const r2 = parseRepeaterPasteInput(curlGet);
  assert.ok(r2);
  assert.equal(r2.method, "GET");
  assert.equal(r2.url, "https://target.local/search?q=xss&page=2");
  assert.equal(r2.body, "");
});

test("parseRepeaterPasteInput parses raw HTTP/1.1 requests with Host header and body", () => {
  const rawHttp = [
    "POST /api/v2/transfer HTTP/1.1",
    "Host: bank.example.test",
    "Content-Type: application/json",
    "X-CSRF-Token: deadbeef",
    "Content-Length: 27",
    "",
    '{"to":"acct_2","amount":50}',
  ].join("\r\n");
  const parsed = parseRepeaterPasteInput(rawHttp);
  assert.ok(parsed);
  assert.equal(parsed.source, "raw-http");
  assert.equal(parsed.method, "POST");
  assert.equal(parsed.url, "https://bank.example.test/api/v2/transfer");
  assert.match(parsed.headersText, /Content-Type: application\/json/);
  assert.match(parsed.headersText, /X-CSRF-Token: deadbeef/);
  assert.ok(!/Content-Length/i.test(parsed.headersText));
  assert.equal(parsed.body, '{"to":"acct_2","amount":50}');

  // Localhost raw HTTP defaults to http://
  const localHttp = "GET /health HTTP/1.1\nHost: 127.0.0.1:8080\nAccept: */*";
  const localParsed = parseRepeaterPasteInput(localHttp);
  assert.ok(localParsed);
  assert.equal(localParsed.url, "http://127.0.0.1:8080/health");
});

test("parseRepeaterPasteInput returns null for plain URLs or unrelated text", () => {
  assert.equal(parseRepeaterPasteInput("https://example.com/api"), null);
  assert.equal(parseRepeaterPasteInput("hello world"), null);
  assert.equal(parseRepeaterPasteInput("Copy https://example.com/doc"), null);
  assert.equal(parseRepeaterPasteInput("Copy https://example.com/doc\nNotes for review"), null);
  assert.equal(parseRepeaterPasteInput("Get https://example.com"), null);
  assert.equal(parseRepeaterPasteInput(""), null);
});

test("parseRepeaterPasteInput handles homebrew/Windows curl paths, merged -b + -H Cookie, and extra flags", () => {
  const brewCurl = `/opt/homebrew/bin/curl -c cookies.txt --retry 2 -H 'Cookie: a=1' -b 'b=2' https://api.example.test/v1`;
  const parsed = parseRepeaterPasteInput(brewCurl);
  assert.ok(parsed);
  assert.equal(parsed.source, "curl");
  assert.equal(parsed.url, "https://api.example.test/v1");
  assert.match(parsed.headersText, /Cookie: a=1; b=2/);

  const winCurl = `"C:\\Program Files\\curl\\bin\\curl.exe" -X POST https://api.example.test/v2 -d 'a=1'`;
  const winParsed = parseRepeaterPasteInput(winCurl);
  assert.ok(winParsed);
  assert.equal(winParsed.source, "curl");
  assert.equal(winParsed.method, "POST");
  assert.equal(winParsed.url, "https://api.example.test/v2");

  // Raw HTTP/2 request with `:authority:` and `:scheme:` pseudo-headers
  const rawH2 = [
    "GET /v1/status HTTP/2",
    ":authority: internal.example.test",
    ":scheme: http",
    "Accept: application/json",
  ].join("\n");
  const h2Parsed = parseRepeaterPasteInput(rawH2);
  assert.ok(h2Parsed);
  assert.equal(h2Parsed.source, "raw-http");
  assert.equal(h2Parsed.url, "http://internal.example.test/v1/status");
  assert.equal(h2Parsed.headersText, "Accept: application/json");
});
