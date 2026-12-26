// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { isVirtualDiffPath } from "../pathUtils";
import { chordFromKeyboardEvent, eventMatchesChord } from "../keybindings";
import { parseRepeaterPasteInput } from "../repeaterPaste";
import { loadWorkspaceBookmarks, toggleWorkspaceBookmark } from "../bookmarks";

test("isVirtualDiffPath recognizes git-commit patches so Apply Modified is blocked", () => {
  assert.equal(isVirtualDiffPath("git-commit:a1b2c3d"), true);
  assert.equal(isVirtualDiffPath("GIT-COMMIT:deadbeef"), true);
  assert.equal(isVirtualDiffPath("src/git-commit.ts"), false);
});

test("keybinding recorder and matcher agree on AZERTY/Dvorak Latin letters", () => {
  const prevNav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { platform: "MacIntel", userAgent: "Mac OS X" },
  });
  try {
    const azertyEvent = {
      key: "a",
      code: "KeyQ",
      metaKey: true,
      ctrlKey: false,
      altKey: false,
      shiftKey: false,
    } as unknown as KeyboardEvent;
    const recorded = chordFromKeyboardEvent(azertyEvent);
    assert.equal(recorded, "Mod+A");
    assert.equal(eventMatchesChord(azertyEvent, recorded!), true);
  } finally {
    if (prevNav) Object.defineProperty(globalThis, "navigator", prevNav);
    else delete (globalThis as Record<string, unknown>).navigator;
  }
});

test("parseRepeaterPasteInput supports raw HTTP/2 pseudo-headers and preserves custom Host on absolute URLs", () => {
  const h2 = [
    ":authority: api.example.com",
    ":method: POST",
    ":path: /v2/login",
    ":scheme: https",
    "content-type: application/json",
    "",
    '{"user":"alice"}',
  ].join("\n");
  const parsedH2 = parseRepeaterPasteInput(h2);
  assert.ok(parsedH2);
  assert.equal(parsedH2.method, "POST");
  assert.equal(parsedH2.url, "https://api.example.com/v2/login");
  assert.match(parsedH2.headersText, /content-type: application\/json/i);
  assert.equal(parsedH2.body, '{"user":"alice"}');

  const absHost = [
    "GET http://target.local/reset HTTP/1.1",
    "Host: attacker.com",
    "X-Test: 1",
  ].join("\n");
  const parsedAbs = parseRepeaterPasteInput(absHost);
  assert.ok(parsedAbs);
  assert.equal(parsedAbs.url, "http://target.local/reset");
  assert.match(parsedAbs.headersText, /Host: attacker\.com/);
});

test("bookmarks support mounted external folders alongside active workspace", () => {
  const mem = new Map<string, string>();
  const prevLs = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      getItem: (k: string) => (mem.has(k) ? mem.get(k)! : null),
      setItem: (k: string, v: string) => {
        mem.set(k, v);
      },
      removeItem: (k: string) => {
        mem.delete(k);
      },
    },
  });
  try {
    const ws = "/tmp/ws-main";
    const mount = "/tmp/ext-contracts";
    const file = "/tmp/ext-contracts/src/Vault.sol";
    const res = toggleWorkspaceBookmark(ws, file, 42, "reentrancy check", "2026-12-26T00:00:00Z", [mount]);
    assert.equal(res.added, true);
    assert.ok(res.bookmark);
    assert.equal(res.bookmark.relativePath, "[ext-contracts]/src/Vault.sol");
    const loaded = loadWorkspaceBookmarks(ws, [mount]);
    assert.equal(loaded.length, 1);
    assert.equal(loaded[0].line, 42);
  } finally {
    if (prevLs) Object.defineProperty(globalThis, "localStorage", prevLs);
    else delete (globalThis as Record<string, unknown>).localStorage;
  }
});
