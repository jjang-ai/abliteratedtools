// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { SastDiagnostic } from "@abliterated/contracts";
import {
  extractAgentMoveSourcePath,
  invalidateSastRefreshKeysUnderPath,
  normalizeSastRefreshKey,
  pruneDiagnosticsUnderPath,
  remapDiagnosticsPaths,
  replaceBuiltinDiagnosticsUnderPath,
} from "@/lib/sastLifecycle";

function makeDiag(
  id: string,
  filePath: string,
  relativePath: string,
  scanner = "abliterated-sast"
): SastDiagnostic {
  return {
    id,
    ruleId: "SEC-001",
    severity: "high",
    title: "Finding",
    remediation: "Fix",
    cwe: "CWE-89",
    filePath,
    relativePath,
    lineNumber: 12,
    column: 4,
    scanner,
    snippet: "exec(cmd)",
  };
}

test("pruneDiagnosticsUnderPath removes deleted files and subtrees across POSIX & Windows while preserving reference identity on no-op", () => {
  const diags: SastDiagnostic[] = [
    makeDiag("d1", "/repo/src/auth/jwt.ts", "src/auth/jwt.ts"),
    makeDiag("d2", "/repo/src/auth/login.ts", "src/auth/login.ts"),
    makeDiag("d3", "/repo/src/auth_extra/other.ts", "src/auth_extra/other.ts"),
  ];

  // Unmatched path & bare filesystem roots preserve exact array reference
  assert.equal(pruneDiagnosticsUnderPath(diags, "/repo/src/missing.ts", false), diags);
  assert.equal(pruneDiagnosticsUnderPath(diags, "/", true), diags);
  assert.equal(pruneDiagnosticsUnderPath(diags, "C:\\", true), diags);

  // Single file delete
  const afterSingle = pruneDiagnosticsUnderPath(diags, "/repo/src/auth/jwt.ts", false);
  assert.deepEqual(
    afterSingle.map((d) => d.id),
    ["d2", "d3"]
  );

  // Directory delete must NOT collide with sibling prefix `src/auth_extra`
  const afterDir = pruneDiagnosticsUnderPath(diags, "/repo/src/auth", true);
  assert.deepEqual(
    afterDir.map((d) => d.id),
    ["d3"]
  );

  // Windows verbatim prefix & case-insensitive subtree delete
  const winDiags = [
    makeDiag("w1", "\\\\?\\C:\\Repo\\Src\\Auth\\Token.ts", "Src/Auth/Token.ts"),
    makeDiag("w2", "C:\\Repo\\Src\\Core\\Main.ts", "Src/Core/Main.ts"),
  ];
  const afterWinDir = pruneDiagnosticsUnderPath(winDiags, "c:\\repo\\src\\auth", true);
  assert.deepEqual(
    afterWinDir.map((d) => d.id),
    ["w2"]
  );
});

test("remapDiagnosticsPaths updates filePath and relativePath and enforces workspace confinement", () => {
  const diags: SastDiagnostic[] = [
    makeDiag("d1", "/repo/src/old_auth/jwt.ts", "src/old_auth/jwt.ts"),
    makeDiag("d2", "/repo/src/core/app.ts", "src/core/app.ts"),
  ];

  // Unmatched rename preserves exact array reference
  assert.equal(
    remapDiagnosticsPaths(diags, "/repo/src/none", "/repo/src/next", true, "/repo"),
    diags
  );

  // Directory rename updates nested filePath + relativePath
  const dirRemapped = remapDiagnosticsPaths(
    diags,
    "/repo/src/old_auth",
    "/repo/src/identity",
    true,
    "/repo"
  );
  assert.equal(dirRemapped[0].filePath, "/repo/src/identity/jwt.ts");
  assert.equal(dirRemapped[0].relativePath, "src/identity/jwt.ts");
  assert.equal(dirRemapped[1], diags[1]);

  // Out-of-workspace destination is dropped instead of forging an in-root relativePath
  const escaped = remapDiagnosticsPaths(
    diags,
    "/repo/src/old_auth/jwt.ts",
    "/etc/passwd",
    false,
    "/repo"
  );
  assert.deepEqual(
    escaped.map((d) => d.id),
    ["d2"]
  );

  // Windows backslash preservation & case-insensitive file rename
  const winDiags = [makeDiag("w1", "C:\\Repo\\Src\\Old.ts", "Src/Old.ts")];
  const winRemapped = remapDiagnosticsPaths(
    winDiags,
    "c:\\repo\\src\\old.ts",
    "C:\\Repo\\Src\\New.ts",
    false,
    "C:\\Repo"
  );
  assert.equal(winRemapped[0].filePath, "C:\\Repo\\Src\\New.ts");
  assert.equal(winRemapped[0].relativePath, "Src/New.ts");
});

test("directory SAST replacement, in-flight sequence invalidation, and >420-char move source extraction", () => {
  // Moving & rescanning a directory replaces all nested builtin diagnostics without duplicating or dropping external SARIF
  const existing: SastDiagnostic[] = [
    makeDiag("b1", "/repo/src/new_dir/a.ts", "src/new_dir/a.ts", "abliterated-sast"),
    makeDiag("b2", "/repo/src/new_dir/sub/b.ts", "src/new_dir/sub/b.ts", "abliterated-sast"),
    makeDiag("b_sib", "/repo/src/new_dir_other/c.ts", "src/new_dir_other/c.ts", "abliterated-sast"),
    makeDiag("sarif1", "/repo/src/new_dir/a.ts", "src/new_dir/a.ts", "semgrep-sarif"),
  ];
  const freshDir = [makeDiag("b1_fresh", "/repo/src/new_dir/a.ts", "src/new_dir/a.ts", "abliterated-sast")];
  const replaced = replaceBuiltinDiagnosticsUnderPath(existing, "/repo/src/new_dir", freshDir);
  assert.deepEqual(
    replaced.map((d) => d.id),
    ["b1_fresh", "b_sib", "sarif1"]
  );

  // In-flight SAST refresh sequence invalidation handles exact, child-in-dir, and ancestor-dir scans
  const seqMap = new Map<string, number>([
    [normalizeSastRefreshKey("/repo/src/auth"), 1],
    [normalizeSastRefreshKey("/repo/src/auth/jwt.ts"), 3],
    [normalizeSastRefreshKey("/repo/src/auth_extra/x.ts"), 5],
  ]);
  invalidateSastRefreshKeysUnderPath(seqMap, "/repo/src/auth/jwt.ts", false);
  // Both exact `/repo/src/auth/jwt.ts` AND ancestor dir scan `/repo/src/auth` are invalidated; sibling untouched
  assert.equal(seqMap.get(normalizeSastRefreshKey("/repo/src/auth")), 2);
  assert.equal(seqMap.get(normalizeSastRefreshKey("/repo/src/auth/jwt.ts")), 4);
  assert.equal(seqMap.get(normalizeSastRefreshKey("/repo/src/auth_extra/x.ts")), 5);

  // Directory delete invalidates nested child file scan too
  invalidateSastRefreshKeysUnderPath(seqMap, "/repo/src/auth", true);
  assert.equal(seqMap.get(normalizeSastRefreshKey("/repo/src/auth")), 3);
  assert.equal(seqMap.get(normalizeSastRefreshKey("/repo/src/auth/jwt.ts")), 5);
  assert.equal(seqMap.get(normalizeSastRefreshKey("/repo/src/auth_extra/x.ts")), 5);

  // >420-char truncated outputPreview falls back cleanly to untruncated relative summary
  const deepSeg = "packages/enterprise-security-module/subsystems/authentication/handlers";
  const wsRoot = `/Volumes/EncryptedWorkspace/monorepo/${"nested/".repeat(25)}project`;
  const destAbs = `${wsRoot}/${deepSeg}/newHandler -> v2.ts`;
  const truncatedPreview = `Moved ${wsRoot}/${deepSeg}/oldHandler -> v1.ts -> ${destAbs}`.slice(0, 420) + "…";
  const untruncatedSummary = `Moved ${deepSeg}/oldHandler -> v1.ts -> ${deepSeg}/newHandler -> v2.ts`;
  assert.equal(
    extractAgentMoveSourcePath(wsRoot, destAbs, truncatedPreview, untruncatedSummary),
    `${wsRoot}/${deepSeg}/oldHandler -> v1.ts`
  );

  // Out-of-workspace move source injection in summary is rejected
  assert.equal(
    extractAgentMoveSourcePath(
      "/repo",
      "/repo/src/new.ts",
      undefined,
      "Moved ../../etc/passwd -> src/new.ts"
    ),
    null
  );

  // Windows case-only rename (`Src/App.ts` -> `Src/app.ts`) is NOT skipped
  assert.equal(
    extractAgentMoveSourcePath(
      "C:\\Repo",
      "C:\\Repo\\Src\\app.ts",
      undefined,
      "Moved Src/App.ts -> Src/app.ts"
    ),
    "C:\\Repo\\Src\\App.ts"
  );
});
