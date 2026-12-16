// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { SastDiagnostic, Severity } from "@abliterated/contracts";
import {
  THEMES,
  applyThemeToDocument,
  cssColorToMonacoHex,
  resolveAccentIntensityTokens,
} from "@abliterated/theme";
import {
  isHorizontalRuleLine,
  splitMarkdownBlocks,
  splitMarkdownTableCells,
  tokenizeInlineMarkdown,
} from "@/lib/markdownBlocks";
import { computeSastFileHotspots, countBySeverity } from "@/lib/analyticsData";
import { buildDiagnosticsSnapshotJson, computeWorkbenchTelemetry } from "@/lib/workbenchTelemetry";

test("inline Markdown tokenizer is strict O(N) and table split preserves escaped pipes", () => {
  const tokens = tokenizeInlineMarkdown(
    "See [auth.ts:12](src/auth.ts:12) for **strict** `verify()` and *notes*."
  );
  assert.deepEqual(tokens, [
    { kind: "text", text: "See " },
    { kind: "link", label: "auth.ts:12", target: "src/auth.ts:12" },
    { kind: "text", text: " for " },
    { kind: "bold", text: "strict" },
    { kind: "text", text: " " },
    { kind: "code", text: "verify()" },
    { kind: "text", text: " and " },
    { kind: "italic", text: "notes" },
    { kind: "text", text: "." },
  ]);

  // Multiline unclosed link followed by valid link on next line
  const multi = tokenizeInlineMarkdown("[broken](no-close\n[good](src/ok.ts)");
  assert.equal(multi.some((t) => t.kind === "link" && t.target === "src/ok.ts"), true);

  // Adversarial polynomial backtracking traps must finish in linear time (< 250ms)
  const t0 = Date.now();
  const trap1 = tokenizeInlineMarkdown("[a](".repeat(40_000));
  const trap2 = tokenizeInlineMarkdown(`${"[".repeat(40_000)}]`);
  const trap3 = tokenizeInlineMarkdown(`**${"a ".repeat(40_000)}`);
  const trap4 = tokenizeInlineMarkdown(`${"**a ".repeat(20_000)}*end`);
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 250, `Expected linear-time tokenization, took ${elapsed}ms`);
  assert.equal(trap1.length, 1);
  assert.equal(trap1[0].kind, "text");
  assert.equal(trap2.length, 1);
  assert.equal(trap3.length, 1);
  assert.equal(trap4.length, 20_000);

  // Allocation-free fence closing and horizontal rule checks
  const bigCodeLine = "x".repeat(60_000);
  const blocks = splitMarkdownBlocks(`\`\`\`json\n${bigCodeLine}\n\`\`\``);
  assert.equal(blocks.length, 1);
  const firstBlock = blocks[0];
  assert.equal(firstBlock.kind, "code");
  if (firstBlock.kind === "code") {
    assert.equal(firstBlock.streaming, false);
  }
  assert.equal(isHorizontalRuleLine("- - -"), true);
  assert.equal(isHorizontalRuleLine("---x"), false);

  // escaped pipes stay inside cells and paired backslashes before interior pipes split cleanly
  assert.deepEqual(splitMarkdownTableCells("| a \\| b | c \\| d \\| e |"), ["a | b", "c | d | e"]);
  assert.equal(splitMarkdownTableCells("| trailing escaped \\|"), null);
  assert.deepEqual(splitMarkdownTableCells("| ok \\\\|"), ["ok \\\\"]);
  assert.deepEqual(splitMarkdownTableCells("| a \\\\| b |"), ["a \\\\", "b"]);
  assert.deepEqual(splitMarkdownTableCells("| a \\\\\\| b |"), ["a \\\\| b"]);
});

test("severity counters reject prototype/property keys and clamp maxFiles", () => {
  const maliciousItems = [
    { severity: "high" as Severity },
    { severity: "total" as unknown as Severity },
    { severity: "constructor" as unknown as Severity },
    { severity: "toString" as unknown as Severity },
    { severity: "filePath" as unknown as Severity },
  ];
  const counts = countBySeverity(maliciousItems);
  assert.deepEqual(counts, { critical: 0, high: 1, medium: 0, low: 0, info: 0 });
  assert.equal(typeof counts.toString, "function");

  const makeDiag = (file: string, sev: unknown): SastDiagnostic => ({
    id: `${file}-${String(sev)}`,
    ruleId: "R1",
    title: "Test",
    severity: sev as Severity,
    filePath: `/repo/${file}`,
    relativePath: file,
    lineNumber: 1,
    column: 1,
    snippet: "x",
    cwe: "CWE-79",
    remediation: "fix",
    scanner: "builtin",
  });

  const diags: SastDiagnostic[] = [
    makeDiag("src/a.ts", "high"),
    makeDiag("src/a.ts", "total"),
    makeDiag("src/a.ts", "constructor"),
    makeDiag("src/a.ts", "filePath"),
  ];
  const hotspots = computeSastFileHotspots(diags, 5);
  assert.equal(hotspots.length, 1);
  assert.equal(hotspots[0].total, 4); // total is NOT double-incremented by severity="total"
  assert.equal(hotspots[0].high, 1);
  assert.equal(hotspots[0].filePath, "/repo/src/a.ts");
  assert.equal(typeof hotspots[0].toString, "function");

  // Negative & zero maxFiles clamp cleanly to []
  assert.deepEqual(computeSastFileHotspots(diags, -3), []);
  assert.deepEqual(computeSastFileHotspots(diags, 0), []);
  assert.equal(computeSastFileHotspots(diags, Number.NaN).length, 1);

  // buildDiagnosticsSnapshotJson also uses strict allowlist
  const summary = computeWorkbenchTelemetry([], [], [], {});
  const snap = JSON.parse(
    buildDiagnosticsSnapshotJson({
      workspaceName: "demo",
      engagementName: "audit",
      summary,
      sastDiagnostics: diags,
      storageStats: null,
    })
  );
  assert.deepEqual(snap.sastSummary.bySeverity, { critical: 0, high: 1, medium: 0, low: 0, info: 0 });
});

test("theme color parser rejects NaN/invalid hex/rgba and preserves defaults on null zoom/font", () => {
  assert.equal(cssColorToMonacoHex("#ZZZZZZ"), "#000000");
  assert.equal(cssColorToMonacoHex("#GGG"), "#000000");
  assert.equal(cssColorToMonacoHex("rgba(1.2.3, 0, 0, 0.5)"), "#000000");
  assert.equal(cssColorToMonacoHex("#FFFFFF", Number.NaN), "#FFFFFF");
  assert.equal(cssColorToMonacoHex("#E8C547", 0.5), "#E8C54780");
  assert.equal(cssColorToMonacoHex("rgba(255, 128, 0, 0.5)"), "#FF800080");

  // Accent intensity tokens never contain NaN across all themes
  for (const palette of Object.values(THEMES)) {
    for (const intensity of ["subtle", "standard", "vivid"] as const) {
      const tokens = resolveAccentIntensityTokens(palette, intensity);
      assert.equal(tokens.accentGoldWash.includes("NaN"), false);
      assert.equal(tokens.accentGoldEdge.includes("NaN"), false);
    }
  }

  // applyThemeToDocument does not coerce null uiZoom/uiFontSize to 0 -> 80% / 10px
  const setProps = new Map<string, string>();
  const prevDoc = (globalThis as unknown as { document?: unknown }).document;
  (globalThis as unknown as { document?: unknown }).document = {
    documentElement: {
      dataset: {} as Record<string, string>,
      style: {
        setProperty(k: string, v: string) {
          setProps.set(k, v);
        },
      },
    },
  };
  try {
    applyThemeToDocument("lyber-obsidian", {
      uiZoom: null as unknown as number,
      uiFontSize: null as unknown as number,
    });
    assert.equal(setProps.get("--ui-zoom"), "1.00");
    assert.equal(setProps.get("--ui-font-size"), "12.00px");
  } finally {
    (globalThis as unknown as { document?: unknown }).document = prevDoc;
  }
});
