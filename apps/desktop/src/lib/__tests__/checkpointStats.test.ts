// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import type { CheckpointRecord } from "@abliterated/contracts";
import {
  enrichCheckpointWithStats,
  summarizeCheckpointSelection,
} from "@/lib/checkpointReview";

function makeChk(overrides: Partial<CheckpointRecord>): CheckpointRecord {
  return {
    id: overrides.id ?? "chk-w34",
    threadId: overrides.threadId ?? "thread-w34",
    filePath: overrides.filePath ?? "/workspace/app/src/index.ts",
    toolName: overrides.toolName ?? "fs_write_file",
    beforeContent: overrides.beforeContent !== undefined ? overrides.beforeContent : "",
    afterContent: overrides.afterContent ?? "",
    createdAt: overrides.createdAt ?? "2026-12-15T12:00:00Z",
    reverted: overrides.reverted ?? false,
  };
}

test("enrichCheckpointWithStats avoids phantom trailing-LF line on modified files", () => {
  // Existing 0-byte file updated with a single LF-terminated line must report +1/-0 (matching isNewFile)
  const modEmptyToOne = enrichCheckpointWithStats(
    makeChk({ beforeContent: "", afterContent: "hello\n" }),
    "/workspace/app"
  );
  assert.equal(modEmptyToOne.isNewFile, false);
  assert.equal(modEmptyToOne.addedLines, 1);
  assert.equal(modEmptyToOne.removedLines, 0);

  // Existing single LF-terminated line emptied must report +0/-1
  const modOneToEmpty = enrichCheckpointWithStats(
    makeChk({ beforeContent: "hello\n", afterContent: "" }),
    "/workspace/app"
  );
  assert.equal(modOneToEmpty.addedLines, 0);
  assert.equal(modOneToEmpty.removedLines, 1);

  // CRLF-normalized single line replacement reports +1/-1
  const crlfEdit = enrichCheckpointWithStats(
    makeChk({ beforeContent: "a\r\nb\r\n", afterContent: "a\nb-mod\n" }),
    "/workspace/app"
  );
  assert.equal(crlfEdit.addedLines, 1);
  assert.equal(crlfEdit.removedLines, 1);

  // Single blank line (`"\n"`) modified to `"a\n"` reports +1/-1, and `""` -> `"\n"` reports +1/-0
  const blankToText = enrichCheckpointWithStats(
    makeChk({ beforeContent: "\n", afterContent: "a\n" }),
    "/workspace/app"
  );
  assert.equal(blankToText.addedLines, 1);
  assert.equal(blankToText.removedLines, 1);

  const emptyToBlank = enrichCheckpointWithStats(
    makeChk({ beforeContent: "", afterContent: "\n" }),
    "/workspace/app"
  );
  assert.equal(emptyToBlank.addedLines, 1);
  assert.equal(emptyToBlank.removedLines, 0);
});

test("summarizeCheckpointSelection preserves POSIX case-distinct paths and folds Windows paths", () => {
  const posixItems = [
    enrichCheckpointWithStats(
      makeChk({ id: "p1", filePath: "/workspace/app/src/App.ts", beforeContent: "a\n", afterContent: "b\n" }),
      "/workspace/app"
    ),
    enrichCheckpointWithStats(
      makeChk({ id: "p2", filePath: "/workspace/app/src/app.ts", beforeContent: "x\n", afterContent: "y\n" }),
      "/workspace/app"
    ),
  ];
  const posixSummary = summarizeCheckpointSelection(posixItems);
  assert.equal(posixSummary.uniqueFiles, 2, "distinct case paths on POSIX must not collapse");

  const winItems = [
    enrichCheckpointWithStats(
      makeChk({ id: "w1", filePath: "C:\\Repo\\Src\\App.ts", beforeContent: "a\n", afterContent: "b\n" }),
      "C:\\Repo"
    ),
    enrichCheckpointWithStats(
      makeChk({ id: "w2", filePath: "\\\\?\\c:\\repo\\src\\app.ts", beforeContent: "b\n", afterContent: "c\n" }),
      "C:\\Repo"
    ),
  ];
  const winSummary = summarizeCheckpointSelection(winItems);
  assert.equal(winSummary.uniqueFiles, 1, "case/prefix variants on Windows must dedup to 1 file");
});
