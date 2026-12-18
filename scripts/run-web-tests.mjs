#!/usr/bin/env node
// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const testsDir = path.join(repoRoot, "apps/desktop/src/lib/__tests__");

const testFiles = fs
  .readdirSync(testsDir)
  .filter((f) => f.endsWith(".test.ts"))
  .sort()
  .map((f) => path.join(testsDir, f));

if (testFiles.length === 0) {
  console.error("No .test.ts files found in", testsDir);
  process.exit(1);
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "abliterated-web-tests-"));

const aliasPlugin = {
  name: "workspace-aliases",
  setup(b) {
    b.onResolve({ filter: /^@\// }, (args) => ({
      path: resolveTsPath(path.join(repoRoot, "apps/desktop/src", args.path.slice(2))),
    }));
    b.onResolve({ filter: /^@abliterated\/contracts$/ }, () => ({
      path: path.join(repoRoot, "packages/contracts/src/index.ts"),
    }));
    b.onResolve({ filter: /^@abliterated\/theme$/ }, () => ({
      path: path.join(repoRoot, "packages/theme/src/index.ts"),
    }));
  },
};

function resolveTsPath(basePath) {
  for (const cand of [basePath, `${basePath}.ts`, `${basePath}.tsx`, path.join(basePath, "index.ts")]) {
    if (fs.existsSync(cand) && fs.statSync(cand).isFile()) return cand;
  }
  return basePath;
}

try {
  const outFiles = [];
  for (const entry of testFiles) {
    const outFile = path.join(tmpDir, `${path.basename(entry, ".ts")}.mjs`);
    await build({
      entryPoints: [entry],
      outfile: outFile,
      bundle: true,
      platform: "node",
      format: "esm",
      target: "node20",
      external: ["node:*"],
      plugins: [aliasPlugin],
    });
    outFiles.push(outFile);
  }

  const res = spawnSync(process.execPath, ["--test", ...outFiles], {
    cwd: repoRoot,
    stdio: "inherit",
  });
  process.exitCode = res.status ?? 1;
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
