// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { SastDiagnostic } from "@abliterated/contracts";
import {
  buildExplorerSecurityHeatmap,
  formatExplorerHeatSummary,
  lookupExplorerDirHeat,
  lookupExplorerFileHeat,
} from "@/lib/explorerHeatmap";

const WS = "/workspace/app";

function makeDiag(overrides: Partial<SastDiagnostic> & { id: string; filePath: string; lineNumber: number }): SastDiagnostic {
  return {
    ruleId: "SEC-001",
    severity: "high",
    title: "Security finding",
    remediation: "Fix defensively",
    cwe: "CWE-89",
    relativePath: overrides.filePath.replace(`${WS}/`, ""),
    column: 1,
    scanner: "builtin",
    snippet: "code()",
    ...overrides,
  };
}

test("buildExplorerSecurityHeatmap rolls up nested dirs, ranks hotspots, and enforces confinement", () => {
  const diags: SastDiagnostic[] = [
    makeDiag({ id: "outside", filePath: "/etc/passwd", lineNumber: 1, severity: "critical" }),
    makeDiag({ id: "d1", filePath: `${WS}/src/auth/jwt.ts`, lineNumber: 40, severity: "medium" }),
    makeDiag({ id: "d2", filePath: `${WS}/src/auth/jwt.ts`, lineNumber: 12, severity: "critical", ruleId: "SEC-002" }),
    makeDiag({ id: "d3", filePath: `${WS}/src/auth/login.ts`, lineNumber: 8, severity: "high" }),
    makeDiag({ id: "d4", filePath: `${WS}/src/db/query.ts`, lineNumber: 25, severity: "high" }),
    makeDiag({ id: "d5", filePath: `${WS}/src/db/query.ts`, lineNumber: 30, severity: "high" }),
  ];

  const hm = buildExplorerSecurityHeatmap(diags, WS);
  assert.equal(hm.totalDiagnostics, 5, "outside-workspace diagnostic must be excluded");
  assert.equal(hm.affectedFileCount, 3);
  assert.equal(hm.maxSeverity, "critical");

  // Hotspot ordering: critical jwt.ts first, then db/query.ts (2 high), then auth/login.ts (1 high)
  assert.deepEqual(
    hm.hotspots.map((h) => h.relativePath),
    ["src/auth/jwt.ts", "src/db/query.ts", "src/auth/login.ts"]
  );

  // Per-file topDiagnostic picks highest severity (critical line 12, not medium line 40)
  const jwtHeat = lookupExplorerFileHeat(hm, WS, `${WS}/src/auth/jwt.ts`)!;
  assert.equal(jwtHeat.total, 2);
  assert.equal(jwtHeat.critical, 1);
  assert.equal(jwtHeat.medium, 1);
  assert.equal(jwtHeat.maxSeverity, "critical");
  assert.equal(jwtHeat.topDiagnostic.id, "d2");
  assert.equal(jwtHeat.topLineNumber, 12);

  // Recursive directory rollup on `src/auth` and `src`
  const authDir = lookupExplorerDirHeat(hm, WS, `${WS}/src/auth`)!;
  assert.equal(authDir.total, 3);
  assert.equal(authDir.fileCount, 2);
  assert.equal(authDir.maxSeverity, "critical");
  assert.equal(authDir.critical, 1);
  assert.equal(authDir.high, 1);
  assert.equal(authDir.medium, 1);

  const srcDir = lookupExplorerDirHeat(hm, WS, `${WS}/src`)!;
  assert.equal(srcDir.total, 5);
  assert.equal(srcDir.fileCount, 3);
  assert.equal(srcDir.maxSeverity, "critical");
  assert.equal(lookupExplorerDirHeat(hm, WS, `${WS}/docs`), undefined);
});

test("explorerHeatmap handles Windows verbatim/device prefixes and case-insensitive lookups", () => {
  const winRoot = "C:\\repo\\demo";
  const hm = buildExplorerSecurityHeatmap(
    [
      makeDiag({
        id: "w1",
        filePath: "\\\\.\\C:\\repo\\demo\\SRC\\Auth\\Token.ts",
        relativePath: "",
        lineNumber: 19,
        severity: "high",
      }),
    ],
    winRoot
  );
  assert.equal(hm.caseInsensitive, true);
  assert.equal(hm.totalDiagnostics, 1);

  const fileHeat = lookupExplorerFileHeat(hm, winRoot, "C:\\repo\\demo\\src\\auth\\token.ts");
  assert.ok(fileHeat);
  assert.equal(fileHeat.total, 1);
  assert.equal(fileHeat.topLineNumber, 19);

  const dirHeat = lookupExplorerDirHeat(hm, winRoot, "C:\\repo\\demo\\src\\auth");
  assert.ok(dirHeat);
  assert.equal(dirHeat.fileCount, 1);

  assert.equal(
    formatExplorerHeatSummary({ total: 3, critical: 1, high: 2, medium: 0, low: 0, info: 0, fileCount: 2 }),
    "3 findings across 2 files (1 critical, 2 high)"
  );
  assert.equal(
    formatExplorerHeatSummary({ total: 1, critical: 0, high: 0, medium: 1, low: 0, info: 0 }),
    "1 finding (1 medium)"
  );
});

test("lookupExplorerFileHeat/DirHeat reject outside-workspace collision paths and tie-break deterministically", () => {
  const hm = buildExplorerSecurityHeatmap(
    [
      makeDiag({ id: "z-later", filePath: `${WS}/etc/passwd`, lineNumber: 10, column: 8, severity: "high" }),
      makeDiag({ id: "a-earlier", filePath: `${WS}/etc/passwd`, lineNumber: 10, column: 2, severity: "high" }),
      makeDiag({ id: "m-top", filePath: `${WS}/etc/passwd`, lineNumber: 4, column: 9, severity: "high" }),
    ],
    WS
  );

  // In-workspace path resolves and selects earliest line on same severity
  const inWs = lookupExplorerFileHeat(hm, WS, `${WS}/etc/passwd`);
  assert.ok(inWs);
  assert.equal(inWs.topDiagnostic.id, "m-top");
  assert.equal(inWs.topLineNumber, 4);
  assert.equal(inWs.topColumn, 9);

  // Out-of-workspace `/etc/passwd` MUST NOT collide with `${WS}/etc/passwd`
  assert.equal(lookupExplorerFileHeat(hm, WS, "/etc/passwd"), undefined);
  assert.equal(lookupExplorerDirHeat(hm, WS, "/etc"), undefined);
  assert.equal(lookupExplorerDirHeat(hm, WS, WS), undefined);

  // Case-insensitive & whitespace-padded severity strings preserve severity instead of collapsing to info
  const mixed = buildExplorerSecurityHeatmap(
    [
      makeDiag({
        id: "uc-crit",
        filePath: `${WS}/src/app.ts`,
        lineNumber: 7,
        severity: " CRITICAL " as SastDiagnostic["severity"],
      }),
      makeDiag({
        id: "uc-high",
        filePath: `${WS}/src/app.ts`,
        lineNumber: 12,
        severity: "High" as SastDiagnostic["severity"],
      }),
    ],
    WS
  );
  const appHeat = lookupExplorerFileHeat(mixed, WS, `${WS}/src/app.ts`);
  assert.ok(appHeat);
  assert.equal(appHeat.critical, 1);
  assert.equal(appHeat.high, 1);
  assert.equal(appHeat.info, 0);
  assert.equal(appHeat.maxSeverity, "critical");
  assert.equal(appHeat.topDiagnostic.id, "uc-crit");
});
