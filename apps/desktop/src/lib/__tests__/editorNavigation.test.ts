// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  createEmptyEditorNavState,
  formatEditorNavLabel,
  peekEditorNavBack,
  peekEditorNavForward,
  peekEffectiveEditorNavBack,
  pruneEditorNavForDeletedFile,
  pushEditorNavEntry,
  remapEditorNavPaths,
  stepEditorNavBack,
  stepEditorNavForward,
} from "../editorNavigation";
import {
  buildThreadTurnOutline,
  classifyTtftGrade,
  formatTurnTokenShort,
} from "../turnInspector";
import {
  DEFAULT_KEYBINDINGS,
  findKeybindingConflicts,
  formatChordForDisplay,
  normalizeChord,
} from "../keybindings";
import type { AgentMessage } from "@abliterated/contracts";

test("editorNavigation tracks history, dedups nearby lines, truncates forward stack, and caps length", () => {
  let nav = createEmptyEditorNavState();
  assert.equal(peekEditorNavBack(nav), null);
  assert.equal(peekEditorNavForward(nav), null);

  // Reject invalid paths with NUL or blank
  nav = pushEditorNavEntry(nav, { filePath: "", line: 10 });
  nav = pushEditorNavEntry(nav, { filePath: "/repo/a.ts\0bad", line: 10 });
  assert.equal(nav.entries.length, 0);

  // Nearby lines within 5 lines dedup in-place (even across Windows case/slash normalization)
  nav = pushEditorNavEntry(nav, { filePath: "C:\\Work\\Repo\\src\\auth.ts", line: 10 });
  nav = pushEditorNavEntry(nav, { filePath: "c:/work/repo/src/auth.ts", line: 14 });
  assert.equal(nav.entries.length, 1);
  assert.equal(nav.entries[0].line, 14);
  assert.equal(formatEditorNavLabel(nav.entries[0]), "auth.ts:14");

  // Jump > 5 lines in same file pushes distinct entry
  nav = pushEditorNavEntry(nav, { filePath: "C:\\Work\\Repo\\src\\auth.ts", line: 80 });
  nav = pushEditorNavEntry(nav, { filePath: "C:\\Work\\Repo\\src\\db.ts", line: 22 });
  assert.equal(nav.entries.length, 3);
  assert.equal(nav.index, 2);

  // Step Back twice, verify peek Forward, then push a new location truncating Forward stack
  const b1 = stepEditorNavBack(nav);
  assert.equal(b1.target?.line, 80);
  assert.equal(peekEditorNavForward(b1.state)?.label, "db.ts");

  const b2 = stepEditorNavBack(b1.state);
  assert.equal(b2.target?.line, 14);
  assert.equal(peekEditorNavBack(b2.state), null);

  const f1 = stepEditorNavForward(b2.state);
  assert.equal(f1.target?.line, 80);

  // New jump truncates db.ts from forward history
  const branched = pushEditorNavEntry(f1.state, { filePath: "C:\\Work\\Repo\\src\\routes.ts", line: 5 });
  assert.equal(branched.entries.length, 3);
  assert.equal(peekEditorNavForward(branched), null);
  assert.equal(branched.entries[2].label, "routes.ts");

  // Cap maxEntries cleanly
  let capped = createEmptyEditorNavState();
  for (let i = 1; i <= 12; i += 1) {
    capped = pushEditorNavEntry(capped, { filePath: `/repo/f${i}.ts`, line: i * 10 }, 5);
  }
  assert.equal(capped.entries.length, 5);
  assert.equal(capped.index, 4);
  assert.equal(capped.entries[0].label, "f8.ts");
  assert.equal(capped.entries[4].label, "f12.ts");
});

test("editorNavigation peekEffectiveBack, directory pruning, and path remapping work cross-platform", () => {
  let nav = createEmptyEditorNavState();
  nav = pushEditorNavEntry(nav, { filePath: "/repo/src/a.ts", line: 10 });
  // Only 1 entry, cursor nearby -> Back is null
  assert.equal(peekEffectiveEditorNavBack(nav, "/repo/src/a.ts", 12), null);
  // Operator scrolled manually far down in same file -> Back lights up pointing to tip a.ts:10
  assert.equal(peekEffectiveEditorNavBack(nav, "/repo/src/a.ts", 140)?.line, 10);

  // Directory deletion prunes nested entries (including Windows verbatim prefix) and collapses adjacent duplicates
  let winNav = createEmptyEditorNavState();
  winNav = pushEditorNavEntry(winNav, { filePath: "C:\\Repo\\main.ts", line: 10 });
  winNav = pushEditorNavEntry(winNav, { filePath: "\\\\?\\C:\\Repo\\sub\\x.ts", line: 40 });
  winNav = pushEditorNavEntry(winNav, { filePath: "C:\\Repo\\main.ts", line: 12 });
  const pruned = pruneEditorNavForDeletedFile(winNav, "c:/repo/sub", true);
  assert.equal(pruned.entries.length, 1);
  assert.equal(pruned.entries[0].label, "main.ts");
  assert.equal(pruned.index, 0);

  // Remapping renamed file updates path and basename label
  const remapped = remapEditorNavPaths(pruned, (fp) =>
    fp.endsWith("main.ts") ? "C:\\Repo\\index.ts" : null
  );
  assert.equal(remapped.entries[0].filePath, "C:\\Repo\\index.ts");
  assert.equal(remapped.entries[0].label, "index.ts");
});

test("turnInspector builds NaN-safe per-turn telemetry outlines, cache hit %, and TTFT grades", () => {
  const messages: AgentMessage[] = [
    // Static welcome greeting without telemetry -> skipped
    {
      id: "m-welcome",
      role: "assistant",
      timestamp: "09:59",
      content: "Welcome to abliterated.tools",
    },
    {
      id: "m-u1",
      role: "user",
      timestamp: "10:00",
      content: "Audit src/auth.ts\n\x1b[31mfor JWT bypasses",
    },
    {
      id: "m-a1",
      role: "assistant",
      timestamp: "10:00",
      modelUsed: "deepseek-v3",
      reasoningEffortUsed: "high",
      reasoningDurationSec: 3.4,
      content: "Found missing audience check.",
      promptTokens: 2000,
      cachedTokens: 1500,
      completionTokens: 500,
      ttftMs: 620,
      totalMs: 4200,
      tokensPerSec: 64.5,
      toolCalls: [
        { id: "tc1", toolName: "read_file", summary: "auth.ts", status: "success", durationMs: 45 },
        { id: "tc2", toolName: "run_sast", summary: "semgrep", status: "error", durationMs: 310 },
      ],
    },
    {
      id: "m-u2",
      role: "user",
      timestamp: "10:02",
      content: "Verify patch and handle NaN telemetry safely",
    },
    {
      id: "m-a2",
      role: "assistant",
      timestamp: "10:02",
      content: "Streaming response…",
      promptTokens: NaN,
      cachedTokens: Infinity,
      completionTokens: -50,
      tokensUsed: NaN,
      ttftMs: NaN,
      tokensPerSec: Infinity,
    },
  ];

  const outline = buildThreadTurnOutline(messages, true);
  assert.equal(outline.turns.length, 2);

  const t1 = outline.turns[0];
  assert.equal(t1.turnNumber, 1);
  assert.equal(t1.jumpMessageId, "m-u1");
  assert.equal(t1.promptPreview.includes("\x1b"), false);
  assert.equal(t1.promptPreview.includes("\n"), false);
  assert.equal(t1.cacheHitPct, 75);
  assert.equal(t1.totalTokens, 2500);
  assert.equal(t1.ttftMs, 620);
  assert.equal(t1.toolCount, 2);
  assert.equal(t1.toolErrors, 1);
  assert.equal(t1.totalToolDurationMs, 355);
  assert.equal(t1.reasoningDurationSec, 3.4);
  assert.equal(t1.status, "completed");

  const t2 = outline.turns[1];
  assert.equal(t2.turnNumber, 2);
  assert.equal(t2.status, "streaming");
  assert.equal(t2.totalTokens, 0);
  assert.equal(t2.cacheHitPct, null);
  assert.equal(t2.ttftMs, null);
  assert.equal(t2.tokensPerSec, null);

  assert.equal(outline.totalTokens, 2500);
  assert.equal(outline.overallCacheHitPct, 75);
  assert.equal(outline.avgTtftMs, 620);
  assert.equal(outline.avgTokensPerSec, 64.5);
  assert.equal(outline.totalToolCalls, 2);

  assert.equal(classifyTtftGrade(450), "fast");
  assert.equal(classifyTtftGrade(1800), "moderate");
  assert.equal(classifyTtftGrade(3200), "slow");
  assert.equal(classifyTtftGrade(null), null);
  assert.equal(classifyTtftGrade(NaN), null);
  assert.equal(formatTurnTokenShort(12500), "12.5k");
  assert.equal(formatTurnTokenShort(NaN), "0");

  // Runtime/API error turns with zero tool errors must still classify as "error"
  const errOutline = buildThreadTurnOutline(
    [
      { id: "eu1", role: "user", timestamp: "10:05", content: "Run diagnostics" },
      { id: "ea1", role: "assistant", timestamp: "10:05", content: "**Runtime Error:** HTTP 429 rate limited" },
    ],
    false
  );
  assert.equal(errOutline.turns.length, 1);
  assert.equal(errOutline.turns[0].status, "error");
});

test("keybindings add navigateBack/navigateForward arrow chords with zero conflicts", () => {
  const ids = new Set(DEFAULT_KEYBINDINGS.map((k) => k.id));
  assert.equal(ids.has("navigateBack"), true);
  assert.equal(ids.has("navigateForward"), true);
  assert.deepEqual(findKeybindingConflicts(), {});
  assert.equal(normalizeChord("Mod+Alt+left"), "Mod+Alt+ArrowLeft");
  assert.equal(normalizeChord("Mod+Alt+right"), "Mod+Alt+ArrowRight");
  assert.ok(formatChordForDisplay("Mod+Alt+ArrowLeft").includes("←"));
  assert.ok(formatChordForDisplay("Mod+Alt+ArrowRight").includes("→"));
});
