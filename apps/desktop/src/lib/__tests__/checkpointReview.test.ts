// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { CheckpointRecord } from "@abliterated/contracts";
import {
  enrichCheckpointWithStats,
  filterCheckpoints,
  orderCheckpointsForBatchRevert,
  summarizeCheckpointSelection,
} from "@/lib/checkpointReview";

function makeCheckpoint(overrides: Partial<CheckpointRecord>): CheckpointRecord {
  return {
    id: overrides.id ?? "chk-1",
    threadId: overrides.threadId ?? "thread-1",
    filePath: overrides.filePath ?? "/repo/src/app.ts",
    toolName: overrides.toolName ?? "fs_patch_file",
    beforeContent: overrides.beforeContent !== undefined ? overrides.beforeContent : "line1\nline2\n",
    afterContent: overrides.afterContent ?? "line1\nline2-mod\nline3\n",
    createdAt: overrides.createdAt ?? "2026-12-15T10:00:00Z",
    reverted: overrides.reverted ?? false,
  };
}

test("enrichCheckpointWithStats computes exact line deltas, relative path, and new-file flag", () => {
  const edited = enrichCheckpointWithStats(
    makeCheckpoint({
      id: "chk-edit",
      filePath: "/repo/src/auth/login.ts",
      beforeContent: "const a = 1;\nconst b = 2;\n",
      afterContent: "const a = 1;\nconst b = 3;\nconst c = 4;\n",
    }),
    "/repo"
  );
  assert.equal(edited.fileName, "login.ts");
  assert.equal(edited.relativePath, "src/auth/login.ts");
  assert.equal(edited.isNewFile, false);
  assert.equal(edited.addedLines, 2);
  assert.equal(edited.removedLines, 1);

  const created = enrichCheckpointWithStats(
    makeCheckpoint({
      id: "chk-new",
      filePath: "/repo/src/new.ts",
      beforeContent: null,
      afterContent: "export const x = 1;\nexport const y = 2;\n",
    }),
    "/repo"
  );
  assert.equal(created.isNewFile, true);
  assert.equal(created.addedLines, 2);
  assert.equal(created.removedLines, 0);
});

test("filterCheckpoints filters by status and substring across filename, path, tool, and id", () => {
  const items = [
    enrichCheckpointWithStats(
      makeCheckpoint({ id: "chk-a1", filePath: "/repo/src/db.ts", toolName: "fs_write_file", reverted: false }),
      "/repo"
    ),
    enrichCheckpointWithStats(
      makeCheckpoint({ id: "chk-b2", filePath: "/repo/src/ui.tsx", toolName: "fs_patch_file", reverted: true }),
      "/repo"
    ),
    enrichCheckpointWithStats(
      makeCheckpoint({ id: "chk-c3", filePath: "/repo/docs/guide.md", toolName: "fs_patch_file", reverted: false }),
      "/repo"
    ),
  ];

  assert.deepEqual(
    filterCheckpoints(items, { status: "active" }).map((i) => i.checkpoint.id),
    ["chk-a1", "chk-c3"]
  );
  assert.deepEqual(
    filterCheckpoints(items, { status: "reverted" }).map((i) => i.checkpoint.id),
    ["chk-b2"]
  );
  assert.deepEqual(
    filterCheckpoints(items, { status: "all", query: "fs_write" }).map((i) => i.checkpoint.id),
    ["chk-a1"]
  );
  assert.deepEqual(
    filterCheckpoints(items, { status: "active", query: "docs/" }).map((i) => i.checkpoint.id),
    ["chk-c3"]
  );
});

test("orderCheckpointsForBatchRevert strictly orders newest-first, skips reverted, deduplicates, and preserves SQLite tie order", () => {
  const oldest = makeCheckpoint({ id: "chk-1", createdAt: "2026-12-15T10:00:01Z" });
  const middle = makeCheckpoint({ id: "chk-2", createdAt: "2026-12-15T10:00:05Z" });
  const newestA = makeCheckpoint({ id: "chk-3b", createdAt: "2026-12-15T10:00:09Z" });
  const newestB = makeCheckpoint({ id: "chk-3a", createdAt: "2026-12-15T10:00:09Z" });
  const alreadyReverted = makeCheckpoint({
    id: "chk-rev",
    createdAt: "2026-12-15T10:00:99Z",
    reverted: true,
  });

  // Pass newestA before newestB (as SQLite rowid DESC returns) plus an invalid-timestamp entry
  const invalidTs = makeCheckpoint({ id: "chk-nan", createdAt: "not-a-timestamp" });
  const ordered = orderCheckpointsForBatchRevert([
    oldest,
    alreadyReverted,
    invalidTs,
    newestA,
    middle,
    newestB,
    middle, // duplicate
  ]);

  assert.deepEqual(
    ordered.map((c) => c.id),
    ["chk-3b", "chk-3a", "chk-2", "chk-1", "chk-nan"]
  );
});

test("summarizeCheckpointSelection aggregates unique files, line deltas, and new-file deletes", () => {
  const items = [
    enrichCheckpointWithStats(
      makeCheckpoint({
        id: "chk-1",
        filePath: "/repo/src/app.ts",
        beforeContent: "a\n",
        afterContent: "a\nb\nc\n",
      }),
      "/repo"
    ),
    enrichCheckpointWithStats(
      makeCheckpoint({
        id: "chk-2",
        filePath: "/repo/src/app.ts",
        beforeContent: "a\nb\nc\n",
        afterContent: "a\nd\n",
      }),
      "/repo"
    ),
    enrichCheckpointWithStats(
      makeCheckpoint({
        id: "chk-3",
        filePath: "/repo/src/fresh.ts",
        beforeContent: null,
        afterContent: "x\n",
      }),
      "/repo"
    ),
    enrichCheckpointWithStats(
      makeCheckpoint({
        id: "chk-reverted",
        filePath: "/repo/src/ignored.ts",
        beforeContent: null,
        afterContent: "y\n",
        reverted: true,
      }),
      "/repo"
    ),
  ];

  const summary = summarizeCheckpointSelection(items);
  assert.equal(summary.count, 3);
  assert.equal(summary.uniqueFiles, 2);
  assert.equal(summary.newFileDeletes, 1);
  assert.equal(summary.totalAdded, 4); // 2 + 1 + 1
  assert.equal(summary.totalRemoved, 2); // 0 + 2 + 0
});
