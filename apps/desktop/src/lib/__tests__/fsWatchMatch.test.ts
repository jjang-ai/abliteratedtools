// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { doesWatchedEventMatchTab, workspaceRootsMatch } from "@/lib/fsWatchMatch";

test("matches POSIX workspace-relative watcher paths against absolute open tab paths", () => {
  assert.equal(workspaceRootsMatch("/Users/operator/repo", "/Users/operator/repo/"), true);
  assert.equal(workspaceRootsMatch("/Users/operator/repo", "/Users/operator/other"), false);

  assert.equal(
    doesWatchedEventMatchTab("/Users/operator/repo", ["src/app/App.tsx"], "/Users/operator/repo/src/app/App.tsx"),
    true
  );
  assert.equal(
    doesWatchedEventMatchTab("/Users/operator/repo/", ["./src/app/App.tsx"], "/Users/operator/repo/src/app/App.tsx"),
    true
  );
  assert.equal(
    doesWatchedEventMatchTab("/Users/operator/repo", ["src/other.ts"], "/Users/operator/repo/src/app/App.tsx"),
    false
  );
  // Absolute path emitted by watcher also matches cleanly
  assert.equal(
    doesWatchedEventMatchTab("/Users/operator/repo", ["/Users/operator/repo/README.md"], "/Users/operator/repo/README.md"),
    true
  );
});

test("matches Windows drive and UNC roots and paths case-insensitively", () => {
  assert.equal(workspaceRootsMatch("C:\\Users\\Operator\\Repo", "c:/users/operator/repo/"), true);
  assert.equal(
    doesWatchedEventMatchTab("C:\\Users\\Operator\\Repo", ["src/App.tsx"], "c:\\users\\operator\\repo\\src\\app.tsx"),
    true
  );
  assert.equal(
    doesWatchedEventMatchTab("\\\\server\\share\\repo", ["crates\\ide\\src\\lib.rs"], "\\\\SERVER\\share\\repo\\crates\\ide\\src\\lib.rs"),
    true
  );
  assert.equal(
    doesWatchedEventMatchTab("C:\\Users\\Operator\\Repo", ["src/App.tsx"], "D:\\Other\\src\\App.tsx"),
    false
  );
});
