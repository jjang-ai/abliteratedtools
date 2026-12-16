// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { parseFileReferenceToken } from "@/lib/chatFileLinks";
import { resolvePathWithinWorkspace } from "@/lib/pathUtils";
import { isImeComposing } from "@/lib/ime";
import { parseAbliteratedIgnore } from "@/lib/policyAndReports";
import { sanitizeAgentMessage, sanitizeIntentNodes } from "@/lib/snapshotSanitizer";
import { applyStreamOpsToMessage } from "@/lib/agentTimeline";
import { shouldAutoCompact } from "@/lib/contextBudget";

test("parseFileReferenceToken supports bare filename:line and Web3/polyglot extensions while blocking URI schemes", () => {
  assert.deepEqual(parseFileReferenceToken("App.tsx:486"), {
    path: "App.tsx",
    line: 486,
    column: undefined,
    endLine: undefined,
  });
  assert.deepEqual(parseFileReferenceToken("Vault.sol:42:5"), {
    path: "Vault.sol",
    line: 42,
    column: 5,
    endLine: undefined,
  });
  assert.deepEqual(parseFileReferenceToken("contracts/Pool.vy:18-30"), {
    path: "contracts/Pool.vy",
    line: 18,
    column: undefined,
    endLine: 30,
  });
  assert.deepEqual(parseFileReferenceToken("Dockerfile:12"), {
    path: "Dockerfile",
    line: 12,
    column: undefined,
    endLine: undefined,
  });
  assert.deepEqual(parseFileReferenceToken("src/lib.cairo:88"), {
    path: "src/lib.cairo",
    line: 88,
    column: undefined,
    endLine: undefined,
  });
  assert.equal(parseFileReferenceToken("javascript:alert(1)"), null);
  assert.equal(parseFileReferenceToken("tel:12345"), null);
  assert.equal(parseFileReferenceToken("data:123"), null);
  assert.equal(parseFileReferenceToken("https://example.com/App.tsx:10"), null);
  assert.equal(parseFileReferenceToken("vscode:extension/foo"), null);
});

test("resolvePathWithinWorkspace maps macOS symlinked canonical paths back inside workspaceRoot", () => {
  const resolved = resolvePathWithinWorkspace(
    "/var/folders/ws",
    "/private/var/folders/ws",
    "/private/var/folders/ws/src/main.rs"
  );
  assert.equal(resolved, "/var/folders/ws/src/main.rs");
  assert.equal(
    resolvePathWithinWorkspace("/var/folders/ws", "/private/var/folders/ws", "/etc/passwd"),
    null
  );
});

test("isImeComposing detects native, React, keyCode 229, and Process IME states", () => {
  assert.equal(isImeComposing({ isComposing: true }), true);
  assert.equal(isImeComposing({ nativeEvent: { isComposing: true } }), true);
  assert.equal(isImeComposing({ keyCode: 229 }), true);
  assert.equal(isImeComposing({ key: "Process" }), true);
  assert.equal(isImeComposing({ isComposing: false, keyCode: 13, key: "Enter" }), false);
});

test("parseAbliteratedIgnore accepts WEB3-* and structured scanner rule IDs while still rejecting BOGUS", () => {
  const res = parseAbliteratedIgnore(
    [
      "WEB3-VYPER-001:contracts/vault.vy",
      "WEB3-CAIRO-002",
      "SEMGREP-SQLI-01:api/query.py",
      "BOGUS:api/query.py",
    ].join("\n")
  );
  assert.equal(res.ruleScopedCount, 2);
  assert.equal(res.ruleGlobalCount, 1);
  assert.equal(res.warnings.length, 1);
  assert.ok(res.warnings[0].reason.includes("Unrecognized rule ID"));
});

test("snapshotSanitizer settles ALL active intentNodes regardless of swarmId and clears retryNotice", () => {
  const nodes = sanitizeIntentNodes([
    { id: "n1", label: "Standalone Worker", role: "worker", status: "active" },
    { id: "n2", label: "Swarm Lane", role: "worker", status: "active", swarmId: "sw-1" },
  ]);
  assert.equal(nodes?.length, 2);
  assert.equal(nodes?.[0].status, "queued");
  assert.equal(nodes?.[1].status, "queued");

  const msg = sanitizeAgentMessage({
    id: "m1",
    role: "assistant",
    content: "Done",
    retryNotice: "Retrying 2/5...",
  });
  assert.equal(msg?.retryNotice, undefined);
});

test("applyStreamOpsToMessage separates distinct reasoning blocks and shouldAutoCompact triggers emergency 2-msg overflow", () => {
  const base = {
    id: "m1",
    role: "assistant" as const,
    timestamp: "10:00",
    content: "",
    reasoningTrace: "First thought",
    timeline: [{ kind: "reasoning" as const, id: "m1:r0", text: "First thought", streaming: false }],
  };
  const next = applyStreamOpsToMessage(base, [{ kind: "reasoning", delta: "Second thought" }]);
  assert.equal(next.reasoningTrace, "First thought\n\nSecond thought");

  assert.equal(shouldAutoCompact(110000, 128000, 85, 2), false);
  assert.equal(shouldAutoCompact(125000, 128000, 85, 2), true);
});
