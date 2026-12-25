// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  extractTerminalFileLinks,
  extractUniqueOutputFileLinks,
  stripAnsiSequences,
} from "@/lib/terminalFileLinks";

const WS = "/workspace/app";

test("extractTerminalFileLinks parses Rust, TypeScript, Node V8, file://, and Python stack traces", () => {
  // 1. Rust / Cargo / Clippy arrow diagnostic
  const rustLinks = extractTerminalFileLinks(
    "  --> crates/abliterated-ide/src/git_ops.rs:1066:13:",
    WS
  );
  assert.equal(rustLinks.length, 1);
  assert.equal(rustLinks[0].rawText, "crates/abliterated-ide/src/git_ops.rs:1066:13");
  assert.equal(rustLinks[0].confinedPath, `${WS}/crates/abliterated-ide/src/git_ops.rs`);
  assert.equal(rustLinks[0].line, 1066);
  assert.equal(rustLinks[0].column, 13);
  assert.equal(rustLinks[0].displayLabel, "crates/abliterated-ide/src/git_ops.rs:1066:13");

  // 2. TypeScript / MSBuild `path(line,col): error TS...`
  const tsLinks = extractTerminalFileLinks(
    "src/features/agent/AgentDock.tsx(1949,13): error TS2322: Type mismatch.",
    WS
  );
  assert.equal(tsLinks.length, 1);
  assert.equal(tsLinks[0].rawText, "src/features/agent/AgentDock.tsx(1949,13)");
  assert.equal(tsLinks[0].confinedPath, `${WS}/src/features/agent/AgentDock.tsx`);
  assert.equal(tsLinks[0].line, 1949);
  assert.equal(tsLinks[0].column, 13);

  // 3. Node V8 parenthesized absolute path & file:/// URI
  const nodeLinks = extractTerminalFileLinks(
    `    at verify (${WS}/src/auth/jwt.ts:42:9)`,
    WS
  );
  assert.equal(nodeLinks.length, 1);
  assert.equal(nodeLinks[0].rawText, `${WS}/src/auth/jwt.ts:42:9`);
  assert.equal(nodeLinks[0].relativePath, "src/auth/jwt.ts");
  assert.equal(nodeLinks[0].line, 42);
  assert.equal(nodeLinks[0].column, 9);

  const fileUriLinks = extractTerminalFileLinks(
    `    at run (file://${WS}/scripts/build.mjs:18:5)`,
    WS
  );
  assert.equal(fileUriLinks.length, 1);
  assert.equal(fileUriLinks[0].relativePath, "scripts/build.mjs");
  assert.equal(fileUriLinks[0].line, 18);
  assert.equal(fileUriLinks[0].column, 5);

  // 4. Python traceback `File "...", line N` (including space in subdir and file:/// URI)
  const pyLinks = extractTerminalFileLinks(
    `  File "${WS}/services/api gateway/handler.py", line 88, in dispatch`,
    WS
  );
  assert.equal(pyLinks.length, 1);
  assert.equal(pyLinks[0].relativePath, "services/api gateway/handler.py");
  assert.equal(pyLinks[0].line, 88);
  assert.equal(pyLinks[0].column, 1);

  const pyUriLinks = extractTerminalFileLinks(
    `  File "file://${WS}/services/api%20gateway/handler.py", line 91, in dispatch`,
    WS
  );
  assert.equal(pyUriLinks.length, 1);
  assert.equal(pyUriLinks[0].confinedPath, `${WS}/services/api gateway/handler.py`);
  assert.equal(pyUriLinks[0].line, 91);

  // Win32 trailing-space / trailing-dot segment smuggling & C1 controls & device prefixes must be rejected
  assert.equal(
    extractTerminalFileLinks('  File "services/.. /outside.py", line 4', WS).length,
    0
  );
  assert.equal(
    extractTerminalFileLinks('  File "services/.. ./outside.py", line 4', WS).length,
    0
  );
  assert.equal(
    extractTerminalFileLinks(`file://${WS}/services/..%20/outside.py:10`, WS).length,
    0
  );
  assert.equal(
    extractTerminalFileLinks(`  File "file://${WS}/services/..%20/outside.py", line 10`, WS).length,
    0
  );
  assert.equal(
    extractTerminalFileLinks(`file://${WS}/src/%C2%9Bevil.ts:10`, WS).length,
    0
  );
  assert.equal(
    extractTerminalFileLinks("\\\\.\\pipe\\foo.ts:10", "C:\\repo").length,
    0
  );
});

test("extractTerminalFileLinks enforces workspace confinement, blocks URLs/traversal, and avoids prose noise", () => {
  const hostile = [
    "/etc/passwd:1:1",
    "../../outside/secret.ts:12:1",
    "https://api.lyber.ai/v1/models.json:443",
    "localhost:8080",
    "127.0.0.1:8080",
    "file://attacker.example/workspace/app/src/a.ts:10",
    "Running on node.js v22.4.0 with error.log enabled",
  ].join("  ");

  const links = extractTerminalFileLinks(hostile, WS);
  assert.equal(links.length, 0, "must reject outside-workspace paths, remote URIs, traversals, and bare prose words");

  // Bare filename WITH explicit :line or exact manifest name IS linked
  const explicitBare = extractTerminalFileLinks("app.ts:19 and Cargo.toml", WS);
  assert.equal(explicitBare.length, 2);
  assert.equal(explicitBare[0].displayLabel, "app.ts:19");
  assert.equal(explicitBare[1].displayLabel, "Cargo.toml");
});

test("extractUniqueOutputFileLinks strips ANSI SGR/OSC codes, deduplicates, and supports bottom-up order", () => {
  const ansiOutput = [
    "\x1b[36msrc/first.ts\x1b[0m:\x1b[33m10\x1b[0m:\x1b[33m2\x1b[0m - error TS1005",
    "\x1b[36msrc/first.ts\x1b[0m:\x1b[33m10\x1b[0m:\x1b[33m2\x1b[0m - duplicate frame",
    "\x1b]8;;https://unclosed-osc-on-this-line",
    "\x9b31msrc/c1_styled.rs:55:3\x9b0m",
    "\x1b]0;title\x07\x1b[31msrc/latest.rs:99:4\x1b[0m",
  ].join("\n");

  assert.equal(stripAnsiSequences("\x1b[32mOK\x1b[0m"), "OK");
  assert.equal(
    stripAnsiSequences("\x1b]8;;https://truncated\nsrc/keep.ts:12\n\x1b]0;done\x07"),
    "\nsrc/keep.ts:12\n"
  );

  const topDown = extractUniqueOutputFileLinks(ansiOutput, WS, { direction: "top-down" });
  assert.deepEqual(
    topDown.map((l) => l.displayLabel),
    ["src/first.ts:10:2", "src/c1_styled.rs:55:3", "src/latest.rs:99:4"]
  );

  const bottomUp = extractUniqueOutputFileLinks(ansiOutput, WS, { direction: "bottom-up" });
  assert.deepEqual(
    bottomUp.map((l) => l.displayLabel),
    ["src/latest.rs:99:4", "src/c1_styled.rs:55:3", "src/first.ts:10:2"]
  );
});

test("mapLogicalTerminalRowLinks computes exact 1-based cell coordinates across CJK glyphs and wrapped rows", async () => {
  const { mapLogicalTerminalRowLinks } = await import("@/lib/terminalFileLinks");

  // Helper building mock xterm rows where CJK chars occupy 2 columns (width=2 followed by width=0 cell)
  function makeRow(str: string, cols: number, isWrapped: boolean) {
    const cells: Array<{ chars: string; width: number }> = [];
    for (const ch of Array.from(str)) {
      const code = ch.codePointAt(0) ?? 0;
      const wide = code >= 0x4e00;
      cells.push({ chars: ch, width: wide ? 2 : 1 });
      if (wide) cells.push({ chars: "", width: 0 });
    }
    while (cells.length < cols) {
      cells.push({ chars: "", width: 1 });
    }
    return {
      isWrapped,
      length: cells.length + 10, // simulate un-trimmed resize slack beyond `cols`
      getCell(x: number) {
        const c = cells[x];
        if (!c) return undefined;
        return { getChars: () => c.chars, getWidth: () => c.width };
      },
    };
  }

  // Row 0: "错误: src/auth/" (2 CJK chars = 4 cols, ": " = 2 cols, "src/auth/" = 9 cols -> 15 cols total)
  // Row 1 (wrapped): "jwt.ts:42:9 ok"
  const rows = [
    makeRow("错误: src/auth/", 15, false),
    makeRow("jwt.ts:42:9 ok", 15, true),
  ];
  const mockBuf = {
    length: rows.length,
    getLine: (y: number) => rows[y],
    getNullCell: () => ({ getChars: () => "", getWidth: () => 1 }),
  };

  // Querying either physical row 1 or wrapped row 2 resolves the wrapped link with exact 1-based cells:
  // "错误" = cols 1..4, ": " = cols 5..6, so "src/auth/" starts at col 7 on row 1
  // and "jwt.ts:42:9" (11 chars) ends at col 11 on row 2!
  const linksRow1 = mapLogicalTerminalRowLinks(mockBuf, 1, 15, WS);
  assert.equal(linksRow1.length, 1);
  assert.equal(linksRow1[0].span.displayLabel, "src/auth/jwt.ts:42:9");
  assert.deepEqual(linksRow1[0].range, {
    start: { x: 7, y: 1 },
    end: { x: 11, y: 2 },
  });

  const linksRow2 = mapLogicalTerminalRowLinks(mockBuf, 2, 15, WS);
  assert.equal(linksRow2.length, 1);
  assert.deepEqual(linksRow2[0].range, linksRow1[0].range);
});

test("extractUniqueOutputFileLinks resolves paths inside mountedFolders while rejecting external paths", () => {
  const mounts = [{ path: "/mnt/shared-contracts", writable: false }];
  const output = [
    "error[E0308]: mismatched types",
    " --> /mnt/shared-contracts/src/Vault.sol:88:12",
    " --> /etc/passwd:1:1",
    " --> /workspace/app/src/main.ts:14:3",
  ].join("\n");
  const links = extractUniqueOutputFileLinks(output, WS, {
    maxLinks: 10,
    mountedFolders: mounts,
  });
  const paths = links.map((l) => l.confinedPath);
  assert.ok(paths.includes("/mnt/shared-contracts/src/Vault.sol"));
  assert.ok(paths.includes("/workspace/app/src/main.ts"));
  assert.ok(!paths.some((p) => p.includes("/etc/passwd")));
});
