// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  computeLineDiffStats,
  convertLineEnding,
  detectLineEnding,
} from "../diffStats";
import {
  buildSastBaselineSnapshot,
  normalizeBaselineWorkspaceKey,
  partitionDiagnosticsByBaseline,
  sanitizeBaselineMap,
  sastDiagnosticFingerprint,
} from "../sastBaseline";
import { computePromptContextBreakdown } from "../contextBudget";
import type { SastDiagnostic } from "@abliterated/contracts";

test("diffStats computes exact line delta counts and handles LF/CRLF detection & conversion", () => {
  assert.deepEqual(computeLineDiffStats("a\nb\nc", "a\nb\nc"), {
    added: 0,
    removed: 0,
    unchanged: 3,
  });

  assert.deepEqual(computeLineDiffStats("line1\nold\nline3", "line1\nnew1\nnew2\nline3"), {
    added: 2,
    removed: 1,
    unchanged: 2,
  });

  assert.deepEqual(computeLineDiffStats("", "first\nsecond"), {
    added: 2,
    removed: 0,
    unchanged: 0,
  });

  // Large-file linear fallback (> 1,200 changed lines) still completes cleanly & accurately
  const largeA = Array.from({ length: 700 }, (_, i) => `old-${i}`).join("\n");
  const largeB = Array.from({ length: 700 }, (_, i) => (i < 100 ? `old-${i}` : `new-${i}`)).join("\n");
  const largeRes = computeLineDiffStats(largeA, largeB);
  assert.equal(largeRes.unchanged, 100);
  assert.equal(largeRes.added, 600);
  assert.equal(largeRes.removed, 600);

  assert.equal(detectLineEnding("a\nb\nc"), "LF");
  assert.equal(detectLineEnding("a\r\nb\r\nc"), "CRLF");
  assert.equal(convertLineEnding("a\r\nb\rc\n", "LF"), "a\nb\nc\n");
  assert.equal(convertLineEnding("a\nb\r\nc", "CRLF"), "a\r\nb\r\nc");
});

test("sastBaseline computes line-shift-stable fingerprints, partitions new findings, and sanitizes persisted maps", () => {
  const mkDiag = (id: string, lineNumber: number, relativePath: string, snippet: string): SastDiagnostic => ({
    id,
    scanner: "builtin-sast",
    ruleId: "SEC-001",
    title: "SQL Injection",
    severity: "high",
    cwe: "CWE-89",
    filePath: `/repo/${relativePath}`,
    relativePath,
    lineNumber,
    column: 1,
    snippet,
    remediation: "Use parameterized queries.",
  });

  const oldFinding = mkDiag("d1", 10, "src\\db.ts", "  db.query(  userInput ); ");
  const shiftedSameFinding = mkDiag("d2", 42, "src/db.ts", "db.query( userInput );");
  const newFinding = mkDiag("d3", 55, "src/auth.ts", "eval(payload)");

  assert.equal(
    sastDiagnosticFingerprint(oldFinding),
    sastDiagnosticFingerprint(shiftedSameFinding),
    "Line shifts, slashes, and whitespace changes must preserve baseline fingerprint"
  );

  const baseline = buildSastBaselineSnapshot([oldFinding]);
  const part = partitionDiagnosticsByBaseline([shiftedSameFinding, newFinding], baseline);
  assert.equal(part.baselined.length, 1);
  assert.equal(part.fresh.length, 1);
  assert.equal(part.fresh[0].id, "d3");

  // Clean zero-finding baseline flags any future diagnostic as fresh
  const cleanBaseline = buildSastBaselineSnapshot([]);
  assert.equal(cleanBaseline.count, 0);
  const cleanPart = partitionDiagnosticsByBaseline([newFinding], cleanBaseline);
  assert.equal(cleanPart.fresh.length, 1);
  assert.equal(cleanPart.baselined.length, 0);

  assert.equal(normalizeBaselineWorkspaceKey("C:\\Users\\Dev\\Repo\\"), "c:/users/dev/repo");

  const clean = sanitizeBaselineMap({
    "/repo/": { savedAt: "2026-12-15T00:00:00Z", fingerprints: ["fp1", "fp1", 123, ""] },
    bad: "nope",
  });
  assert.deepEqual(clean["/repo"]?.fingerprints, ["fp1"]);
  assert.equal("bad" in clean, false);
});

test("computePromptContextBreakdown allocates system, tools, chips, history, output reserve, and headroom", () => {
  const br = computePromptContextBreakdown({
    messages: [
      { content: "a".repeat(360), reasoningTrace: "r".repeat(180) },
    ],
    reportedContextTokens: 0,
    maxContextTokens: 32000,
    requestedMaxTokens: 4096,
    modelMaxOutputTokens: 8192,
    enabledTools: {
      filesystem: true,
      git: true,
      terminal: false,
      httpWorkbench: false,
      scanners: true,
      engagementDb: true,
    },
    activeMcpCount: 2,
    attachedChips: [
      { label: "@auth.ts", detail: "src/auth.ts", payload: "x".repeat(720) },
    ],
    workspaceRulesChars: 360,
  });

  assert.equal(br.systemAndRulesTokens, 620);
  assert.equal(br.activeToolsetCount, 4);
  assert.equal(br.activeMcpCount, 2);
  assert.equal(br.toolSchemasTokens, 920 + 1350 + 520 + 920 + 380 + 480);
  assert.ok(br.attachedChipsTokens >= 200);
  assert.ok(br.historyTokens >= 150);
  assert.equal(br.outputReserveTokens, 4096);
  assert.equal(
    br.totalEstimatedInputTokens + br.outputReserveTokens + br.freeHeadroomTokens,
    br.maxContextTokens
  );
});
