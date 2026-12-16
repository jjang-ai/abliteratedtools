// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  MAX_CUSTOM_SNIPPETS_PER_WORKSPACE,
  TERMINAL_SNIPPETS_STORAGE_KEY,
  addWorkspaceTerminalSnippet,
  detectWorkspaceBuiltinSnippets,
  loadWorkspaceTerminalSnippets,
  removeWorkspaceTerminalSnippet,
  sanitizeTerminalCommand,
  sanitizeTerminalSnippetsMap,
} from "@/lib/terminalSnippets";

function installMockLocalStorage(): () => void {
  const store = new Map<string, string>();
  const prev = (globalThis as unknown as { localStorage?: Storage }).localStorage;
  const mock = {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(idx: number) {
      return Array.from(store.keys())[idx] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, val: string) {
      store.set(key, String(val));
    },
  } as Storage;
  (globalThis as unknown as { localStorage?: Storage }).localStorage = mock;
  return () => {
    (globalThis as unknown as { localStorage?: Storage }).localStorage = prev;
  };
}

test("sanitizeTerminalCommand strips ANSI escapes, comments, and all newline auto-exec vectors", () => {
  const dirty = "# comment line\n\x1b[31mgit status\x1b[0m\r\n\x1b]0;spoof\x07cargo test\u2028\x1b[2J";
  assert.equal(sanitizeTerminalCommand(dirty, "zsh"), "git status && cargo test");
  assert.equal(sanitizeTerminalCommand(dirty, "ps"), "git status; cargo test");

  // unterminated OSC/DCS/APC, 8-bit C1 CSI/OSC, Unicode line separators, and Trojan Source BiDi/ZW
  assert.equal(sanitizeTerminalCommand("\x1b]0;spoof;rm -rf /", "zsh"), "");
  assert.equal(sanitizeTerminalCommand("\x9d0;unterminated-c1;evil", "zsh"), "");
  assert.equal(sanitizeTerminalCommand("\x1bP+q544e\x1b\\ls", "zsh"), "ls");
  assert.equal(sanitizeTerminalCommand("\x1b_unterminated-apc;evil", "zsh"), "");
  assert.equal(sanitizeTerminalCommand("\x9b31mgit status\x9b0m", "zsh"), "git status");
  assert.equal(sanitizeTerminalCommand("echo \u202Eevil\u200B\ufeff", "zsh"), "echo evil");
  assert.equal(sanitizeTerminalCommand("echo ok\u2028git status", "zsh"), "echo ok && git status");

  // Never splits a UTF-16 surrogate pair at the 1024-char cap
  const longEmojiCmd = `echo ${"🔒".repeat(600)}`;
  const capped = sanitizeTerminalCommand(longEmojiCmd, "zsh");
  assert.ok(capped.length <= 1024);
  const lastCode = capped.charCodeAt(capped.length - 1);
  assert.equal(lastCode >= 0xd800 && lastCode <= 0xdbff, false);
});

test("detectWorkspaceBuiltinSnippets dynamically adapts to root manifests", () => {
  assert.deepEqual(detectWorkspaceBuiltinSnippets([], false), []);
  const rustNode = detectWorkspaceBuiltinSnippets(["Cargo.toml", "PACKAGE.JSON", "tsconfig.json"], true);
  const ids = rustNode.map((s) => s.id);
  assert.ok(ids.includes("builtin:git-status"));
  assert.ok(ids.includes("builtin:cargo-test"));
  assert.ok(ids.includes("builtin:cargo-clippy"));
  assert.ok(ids.includes("builtin:npm-test"));
  assert.ok(ids.includes("builtin:tsc-check"));
  assert.equal(ids.includes("builtin:pytest"), false);
  assert.equal(ids.includes("builtin:go-test"), false);

  const pyGoMake = detectWorkspaceBuiltinSnippets(["pyproject.toml", "go.mod", "Makefile"], false);
  assert.deepEqual(
    pyGoMake.map((s) => s.id),
    ["builtin:pytest", "builtin:ruff", "builtin:go-test", "builtin:go-vet", "builtin:make-test"]
  );
});

test("custom terminal snippets guard prototype pollution, re-sanitize on read, dedup, and cap", () => {
  const restore = installMockLocalStorage();
  try {
    const raw = JSON.parse(
      JSON.stringify({
        __proto__: [{ id: "bad", label: "x", command: "ls" }],
        constructor: [{ id: "bad2", label: "x", command: "ls" }],
        "/repo": [
          { id: "c1", label: "Build\n\u202ESafe", command: "npm run build\r\nrm -rf /" },
          { id: "c1", label: "Unique Label Same ID", command: "cargo check" },
          { id: "c3", label: "Build Safe", command: "different cmd deduped by label" },
          { id: "c2", label: "Empty", command: "\x1b[31m\n# only comment" },
        ],
      })
    );
    const sanitized = sanitizeTerminalSnippetsMap(raw, "zsh");
    assert.equal(Object.prototype.hasOwnProperty.call(sanitized, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(sanitized, "constructor"), false);
    assert.equal(sanitized["/repo"].length, 2); // c1 + unique-label-same-id (gets distinct restored id); dup-label & empty dropped
    assert.ok(sanitized["/repo"][0].id !== sanitized["/repo"][1].id);
    assert.equal(sanitized["/repo"][0].label, "Build Safe");
    assert.equal(sanitized["/repo"][0].command, "npm run build && rm -rf /");
    assert.equal(sanitized["/repo"][0].command.includes("\n"), false);
    assert.equal(sanitized["/repo"][0].command.includes("\r"), false);

    localStorage.setItem(TERMINAL_SNIPPETS_STORAGE_KEY, JSON.stringify(raw));
    const loaded = loadWorkspaceTerminalSnippets("/repo", "zsh");
    assert.equal(loaded.length, 2);

    // Duplicate label or duplicate command rejected
    const dupLabel = addWorkspaceTerminalSnippet("/repo", "build safe", "echo hi", "zsh");
    assert.equal(dupLabel.added, false);
    assert.equal(dupLabel.reason, "duplicate");

    const dupCmd = addWorkspaceTerminalSnippet("/repo", "Other Name", "npm run build && rm -rf /", "zsh");
    assert.equal(dupCmd.added, false);
    assert.equal(dupCmd.reason, "duplicate");

    // Remove & cap enforcement (remove both restored entries cleanly)
    let afterRemove = removeWorkspaceTerminalSnippet("/repo", loaded[0].id, "zsh");
    assert.equal(afterRemove.length, 1);
    afterRemove = removeWorkspaceTerminalSnippet("/repo", loaded[1].id, "zsh");
    assert.equal(afterRemove.length, 0);

    for (let i = 1; i <= MAX_CUSTOM_SNIPPETS_PER_WORKSPACE; i += 1) {
      const r = addWorkspaceTerminalSnippet("/repo", `Task ${i}`, `echo task_${i}`, "zsh");
      assert.equal(r.added, true);
    }
    const overCap = addWorkspaceTerminalSnippet("/repo", "Overflow", "echo overflow", "zsh");
    assert.equal(overCap.added, false);
    assert.equal(overCap.reason, "capped");
  } finally {
    restore();
  }
});
