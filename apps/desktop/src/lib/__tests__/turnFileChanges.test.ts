// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { CheckpointRecord, ToolCallCard } from "@abliterated/contracts";
import {
  buildTurnCheckpointMap,
  buildTurnUnifiedDiffBundle,
  summarizeTurnFileChanges,
} from "@/lib/turnFileChanges";

const WS = "/workspace/app";

function makeCp(overrides: Partial<CheckpointRecord> & { id: string; filePath: string }): CheckpointRecord {
  return {
    threadId: "t1",
    toolName: "fs_edit_patch",
    beforeContent: "a\nb\n",
    afterContent: "a\nb2\n",
    createdAt: "2026-12-15T10:00:00Z",
    reverted: false,
    ...overrides,
  };
}

function makeTc(overrides: Partial<ToolCallCard> & { id: string; toolName: string }): ToolCallCard {
  return {
    summary: "ok",
    status: "success",
    ...overrides,
  };
}

test("summarizeTurnFileChanges coalesces multi-edit files into true net diffs and strict LIFO rollback order", () => {
  const checkpoints: CheckpointRecord[] = [
    makeCp({
      id: "cp1",
      filePath: `${WS}/src/auth.ts`,
      beforeContent: "const a = 1;\nconst b = 2;\n",
      afterContent: "const a = 1;\nconst b = 3;\n",
    }),
    makeCp({
      id: "cp2",
      filePath: `${WS}/src/new.ts`,
      toolName: "fs_write_file",
      beforeContent: null,
      afterContent: "export const created = true;\nexport const v = 2;\n",
    }),
    makeCp({
      id: "cp3",
      filePath: `${WS}/src/auth.ts`,
      beforeContent: "const a = 1;\nconst b = 3;\n",
      afterContent: "const a = 1;\nconst b = 3;\nconst c = 4;\n",
    }),
  ];

  const toolCalls: ToolCallCard[] = [
    makeTc({ id: "tc1", toolName: "fs_read_file", filePath: `${WS}/src/auth.ts` }),
    makeTc({ id: "tc2", toolName: "fs_edit_patch", filePath: `${WS}/src/auth.ts`, checkpointId: "cp1" }),
    makeTc({ id: "tc3", toolName: "fs_write_file", filePath: `${WS}/src/new.ts`, checkpointId: "cp2" }),
    makeTc({ id: "tc4", toolName: "fs_edit_patch", filePath: `${WS}/src/auth.ts`, checkpointId: "cp3" }),
    makeTc({ id: "tc5", toolName: "fs_write_file", filePath: `${WS}/src/fail.ts`, status: "error" }),
  ];

  const summary = summarizeTurnFileChanges(toolCalls, checkpoints, WS, "t1");
  assert.equal(summary.files.length, 2);
  assert.deepEqual(summary.revertibleCheckpointIdsLifo, ["cp3", "cp2", "cp1"]);
  assert.equal(summary.revertibleFileCount, 2);
  assert.equal(summary.allReverted, false);

  const auth = summary.files[0];
  assert.equal(auth.relativePath, "src/auth.ts");
  assert.equal(auth.actionKind, "modified");
  assert.equal(auth.editCount, 2);
  assert.equal(auth.beforeContent, "const a = 1;\nconst b = 2;\n");
  assert.equal(auth.afterContent, "const a = 1;\nconst b = 3;\nconst c = 4;\n");
  assert.equal(auth.added, 2);
  assert.equal(auth.removed, 1);
  assert.deepEqual(auth.checkpointIdsLifo, ["cp3", "cp1"]);

  const created = summary.files[1];
  assert.equal(created.relativePath, "src/new.ts");
  assert.equal(created.actionKind, "created");
  assert.equal(created.beforeContent, null);
  assert.equal(created.added, 2);
  assert.equal(created.removed, 0);
  assert.equal(summary.totalAdded, 4);
  assert.equal(summary.totalRemoved, 1);
});

test("summarizeTurnFileChanges enforces workspace confinement, thread isolation, and reverted state", () => {
  const checkpoints: CheckpointRecord[] = [
    makeCp({ id: "cp-outside", filePath: "/etc/passwd", threadId: "t1" }),
    makeCp({ id: "cp-other-thread", filePath: `${WS}/src/other.ts`, threadId: "t2" }),
    makeCp({ id: "cp-reverted", filePath: `${WS}/src/done.ts`, threadId: "t1", reverted: true }),
  ];

  const toolCalls: ToolCallCard[] = [
    makeTc({ id: "tc1", toolName: "fs_write_file", filePath: "/etc/passwd", checkpointId: "cp-outside" }),
    makeTc({ id: "tc2", toolName: "fs_edit_patch", filePath: `${WS}/src/other.ts`, checkpointId: "cp-other-thread" }),
    makeTc({ id: "tc3", toolName: "fs_edit_patch", filePath: `${WS}/src/done.ts`, checkpointId: "cp-reverted" }),
    makeTc({ id: "tc4", toolName: "fs_delete_file", filePath: `${WS}/src/removed.ts` }),
  ];

  const summary = summarizeTurnFileChanges(toolCalls, checkpoints, WS, "t1");
  // cp-outside is rejected by confinement; cp-other-thread is not matched to t1 (falls back to tool call without cp? Wait: tc2 has mutating toolName!)
  // Wait: verify outside path is strictly excluded, done.ts is marked allReverted, removed.ts is deleted
  assert.equal(summary.files.some((f) => f.filePath.includes("/etc/passwd")), false);
  const crossThread = summary.files.find((f) => f.relativePath === "src/other.ts");
  assert.ok(crossThread);
  assert.equal(crossThread.hasCheckpoint, false, "cross-thread checkpoint content must never leak into thread t1");
  const done = summary.files.find((f) => f.relativePath === "src/done.ts");
  assert.ok(done);
  assert.equal(done.allReverted, true);
  assert.deepEqual(done.checkpointIdsLifo, []);
  const deleted = summary.files.find((f) => f.relativePath === "src/removed.ts");
  assert.ok(deleted);
  assert.equal(deleted.actionKind, "deleted");
  assert.equal(deleted.hasCheckpoint, false);
  assert.deepEqual(summary.revertibleCheckpointIdsLifo, []);
  assert.equal(summary.allReverted, true);
});

test("buildTurnUnifiedDiffBundle emits clean multi-file unified diff and enforces byte cap", () => {
  const checkpoints: CheckpointRecord[] = [
    makeCp({
      id: "cp1",
      filePath: `${WS}/src/a.ts`,
      beforeContent: "export const a = 1;\n",
      afterContent: "export const a = 2;\n",
    }),
    makeCp({
      id: "cp2",
      filePath: `${WS}/src/b.ts`,
      beforeContent: "export const b = 'old';\n",
      afterContent: "export const b = 'new';\n",
    }),
  ];
  const toolCalls: ToolCallCard[] = [
    makeTc({ id: "tc1", toolName: "fs_edit_patch", filePath: `${WS}/src/a.ts`, checkpointId: "cp1" }),
    makeTc({ id: "tc2", toolName: "fs_edit_patch", filePath: `${WS}/src/b.ts`, checkpointId: "cp2" }),
  ];

  const summary = summarizeTurnFileChanges(toolCalls, checkpoints, WS, "t1");
  const bundle = buildTurnUnifiedDiffBundle(summary);
  assert.equal(bundle.fileCount, 2);
  assert.equal(bundle.truncated, false);
  assert.ok(bundle.patch.includes("--- a/src/a.ts\n+++ b/src/a.ts"));
  assert.ok(bundle.patch.includes("--- a/src/b.ts\n+++ b/src/b.ts"));
  assert.ok(bundle.patch.includes("-export const a = 1;"));
  assert.ok(bundle.patch.includes("+export const a = 2;"));

  // Enforce overall byte cap cleanly on large multi-file turn patches
  const hugeCp = makeCp({
    id: "cp-huge",
    filePath: `${WS}/src/huge.ts`,
    beforeContent: "",
    afterContent: Array.from({ length: 400 }, (_, i) => `export const row_${i} = "${"x".repeat(40)}";`).join("\n") + "\n",
  });
  const hugeSummary = summarizeTurnFileChanges(
    [makeTc({ id: "tc-h", toolName: "fs_write_file", filePath: `${WS}/src/huge.ts`, checkpointId: "cp-huge" })],
    [hugeCp],
    WS,
    "t1"
  );
  const capped = buildTurnUnifiedDiffBundle(hugeSummary, 2048);
  assert.equal(capped.truncated, true);
  assert.ok(capped.patch.length > 0 && new TextEncoder().encode(capped.patch).length <= 2200);
});

test("create-then-delete in same turn preserves beforeContent=null and exact LIFO rollback chain", () => {
  const checkpoints: CheckpointRecord[] = [
    makeCp({
      id: "cp-create",
      filePath: `${WS}/src/temp.ts`,
      toolName: "fs_write_file",
      beforeContent: null,
      afterContent: "export const tmp = 1;\n",
    }),
    makeCp({
      id: "cp-del",
      filePath: `${WS}/src/temp.ts`,
      toolName: "fs_delete_file",
      beforeContent: "export const tmp = 1;\n",
      afterContent: "",
    }),
  ];
  const toolCalls: ToolCallCard[] = [
    makeTc({ id: "tc1", toolName: "fs_write_file", filePath: `${WS}/src/temp.ts`, checkpointId: "cp-create" }),
    makeTc({ id: "tc2", toolName: "fs_delete_file", filePath: `${WS}/src/temp.ts`, checkpointId: "cp-del" }),
  ];

  const summary = summarizeTurnFileChanges(toolCalls, checkpoints, WS, "t1");
  assert.equal(summary.files.length, 1);
  const f = summary.files[0];
  assert.equal(f.actionKind, "deleted");
  assert.equal(f.beforeContent, null);
  assert.equal(f.afterContent, "");
  assert.equal(f.editCount, 2);
  assert.deepEqual(f.checkpointIdsLifo, ["cp-del", "cp-create"]);
  assert.deepEqual(summary.revertibleCheckpointIdsLifo, ["cp-del", "cp-create"]);
});

test("uncheckpointed delete clears afterContent; uncheckpointed write suppresses stale net diff while keeping rollback", () => {
  const cp1 = makeCp({
    id: "cp-a1",
    filePath: `${WS}/src/a.ts`,
    beforeContent: "line1\nline2\n",
    afterContent: "line1\nline2-edited\n",
  });
  const cp2 = makeCp({
    id: "cp-b1",
    filePath: `${WS}/src/b.ts`,
    beforeContent: "orig\n",
    afterContent: "mid\n",
  });

  const toolCalls: ToolCallCard[] = [
    makeTc({ id: "tc1", toolName: "fs_edit_patch", filePath: `${WS}/src/a.ts`, checkpointId: "cp-a1" }),
    // Uncheckpointed delete after checkpointed edit on src/a.ts
    makeTc({ id: "tc2", toolName: "fs_delete_file", filePath: `${WS}/src/a.ts` }),
    makeTc({ id: "tc3", toolName: "fs_edit_patch", filePath: `${WS}/src/b.ts`, checkpointId: "cp-b1" }),
    // Uncheckpointed write after checkpointed edit on src/b.ts
    makeTc({ id: "tc4", toolName: "fs_write_file", filePath: `${WS}/src/b.ts` }),
  ];

  const cpMap = buildTurnCheckpointMap([cp1, cp2], "t1");
  const summary = summarizeTurnFileChanges(toolCalls, [cp1, cp2], WS, "t1", cpMap);
  assert.equal(summary.files.length, 2);

  const fileA = summary.files.find((f) => f.relativePath === "src/a.ts")!;
  assert.equal(fileA.actionKind, "deleted");
  assert.equal(fileA.afterContent, "");
  assert.equal(fileA.hasNetDiff, true);
  assert.equal(fileA.added, 0);
  assert.equal(fileA.removed, 2);
  assert.deepEqual(fileA.checkpointIdsLifo, ["cp-a1"]);

  const fileB = summary.files.find((f) => f.relativePath === "src/b.ts")!;
  assert.equal(fileB.actionKind, "modified");
  assert.equal(fileB.hasCheckpoint, true);
  assert.equal(fileB.hasNetDiff, false, "stale afterContent after uncheckpointed write must suppress net diff");
  assert.equal(fileB.added, 0);
  assert.equal(fileB.removed, 0);
  assert.deepEqual(fileB.checkpointIdsLifo, ["cp-b1"], "earlier checkpoint stays revertible");

  const bundle = buildTurnUnifiedDiffBundle(summary);
  assert.equal(bundle.fileCount, 1);
  assert.ok(bundle.patch.includes("--- a/src/a.ts"));
  assert.ok(!bundle.patch.includes("src/b.ts"));
});

test("buildTurnUnifiedDiffBundle skips trailing no-ops, propagates empty oversized truncation, and uses clean separators", () => {
  // 1. Trailing no-op file must NOT falsely mark bundle truncated when remaining < 1024
  const fillBody = Array.from({ length: 28 }, (_, i) => `export const line_${i} = "${"v".repeat(36)}";`).join("\n") + "\n";
  const cpFill = makeCp({
    id: "cp-fill",
    filePath: `${WS}/src/fill.ts`,
    beforeContent: "",
    afterContent: fillBody,
  });
  const cpNoop = makeCp({
    id: "cp-noop",
    filePath: `${WS}/src/noop.ts`,
    beforeContent: "same\n",
    afterContent: "same\n",
  });
  const summaryNoop = summarizeTurnFileChanges(
    [
      makeTc({ id: "tc1", toolName: "fs_write_file", filePath: `${WS}/src/fill.ts`, checkpointId: "cp-fill" }),
      makeTc({ id: "tc2", toolName: "fs_edit_patch", filePath: `${WS}/src/noop.ts`, checkpointId: "cp-noop" }),
    ],
    [cpFill, cpNoop],
    WS,
    "t1"
  );
  const resNoop = buildTurnUnifiedDiffBundle(summaryNoop, 2048);
  assert.equal(resNoop.fileCount, 1);
  assert.equal(resNoop.truncated, false, "trailing no-op file must not mark bundle truncated");

  // 2. Single massive line exceeding cap so first hunk doesn't fit -> truncated=true even when patch is empty
  const cpGiantLine = makeCp({
    id: "cp-giant",
    filePath: `${WS}/src/giant.ts`,
    beforeContent: "",
    afterContent: `${"A".repeat(4000)}\n`,
  });
  const summaryGiant = summarizeTurnFileChanges(
    [makeTc({ id: "tc3", toolName: "fs_write_file", filePath: `${WS}/src/giant.ts`, checkpointId: "cp-giant" })],
    [cpGiantLine],
    WS,
    "t1"
  );
  const resGiant = buildTurnUnifiedDiffBundle(summaryGiant, 2048);
  assert.equal(resGiant.truncated, true);
  assert.equal(resGiant.patch, "");
  assert.equal(resGiant.fileCount, 0);

  // 3. Multi-file separator must NOT produce triple newlines (\n\n\n)
  const summaryPair = summarizeTurnFileChanges(
    [
      makeTc({ id: "tca", toolName: "fs_edit_patch", filePath: `${WS}/src/a.ts`, checkpointId: "cpa" }),
      makeTc({ id: "tcb", toolName: "fs_edit_patch", filePath: `${WS}/src/b.ts`, checkpointId: "cpb" }),
    ],
    [
      makeCp({ id: "cpa", filePath: `${WS}/src/a.ts`, beforeContent: "x\n", afterContent: "y\n" }),
      makeCp({ id: "cpb", filePath: `${WS}/src/b.ts`, beforeContent: "p\n", afterContent: "q\n" }),
    ],
    WS,
    "t1"
  );
  const resPair = buildTurnUnifiedDiffBundle(summaryPair);
  assert.equal(resPair.fileCount, 2);
  assert.equal(resPair.patch.includes("\n\n\n"), false);
});
