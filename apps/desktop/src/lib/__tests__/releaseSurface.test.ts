// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { ipc, isAllowedExternalBrandUrl } from "../ipc";

function findRepoRoot(): string {
  let cur = process.cwd();
  for (let i = 0; i < 6; i += 1) {
    if (fs.existsSync(path.join(cur, "Cargo.toml")) && fs.existsSync(path.join(cur, "apps/desktop"))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return process.cwd();
}

test("repository release surface excludes private docs, signing secrets, internal sprint artifacts, and personal paths", () => {
  const repoRoot = findRepoRoot();
  const trackedFiles = execFileSync("git", ["ls-files"], {
    cwd: repoRoot,
    encoding: "utf8",
  })
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);

  assert.ok(trackedFiles.includes("LICENSE"), "Root Proprietary LICENSE file must be tracked");
  assert.ok(trackedFiles.includes("README.md"), "Root README.md must be tracked");
  assert.ok(trackedFiles.includes("SECURITY.md"), "Root SECURITY.md must be tracked");
  assert.ok(trackedFiles.includes("CHANGELOG.md"), "Root CHANGELOG.md must be tracked");
  const licenseText = fs.readFileSync(path.join(repoRoot, "LICENSE"), "utf8");
  assert.ok(licenseText.includes("All Rights Reserved"), "LICENSE must assert All Rights Reserved proprietary protection");
  assert.equal(/MIT License/i.test(licenseText), false, "LICENSE must not be MIT");

  // 1. Forbidden directories, internal docs, or signing/certificate artifacts
  const forbiddenPathPatterns: Array<{ re: RegExp; reason: string }> = [
    { re: /^docs\//i, reason: "internal docs/ directory must not be tracked" },
    { re: /^notes\//i, reason: "internal notes/ directory must not be tracked" },
    { re: /^\.release/i, reason: "local release directory must not be tracked" },
    { re: /(?:^|\/)(?:frontierZ\d+|wave\d+|milestone\d+Batch\d+|deepClash)/i, reason: "internal sprint/wave/milestone filenames must not be tracked" },
    { re: /\.(?:p12|p8|mobileprovision|key|pem|crt|dmg|blockmap|db|db-wal|db-shm)$/i, reason: "binary/secret/signing artifacts must not be tracked" },
    { re: /(?:^|\/)(?:signing\.env|\.env(?:\..+)?|[^/]+\.local\.json|mcp_servers\.json)$/i, reason: "local environment/key/vault files must not be tracked" },
    { re: /notary/i, reason: "notarization receipts or configs must not be tracked" },
  ];

  for (const file of trackedFiles) {
    for (const { re, reason } of forbiddenPathPatterns) {
      assert.equal(re.test(file), false, `Forbidden tracked path '${file}': ${reason}`);
    }
  }

  // 2. Version parity across all workspace & bundle manifests
  const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8"));
  const desktopPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "apps/desktop/package.json"), "utf8"));
  const contractsPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "packages/contracts/package.json"), "utf8"));
  const themePkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "packages/theme/package.json"), "utf8"));
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(repoRoot, "apps/desktop/src-tauri/tauri.conf.json"), "utf8")
  );
  const rootCargo = fs.readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8");
  const memberCargos = [
    "apps/desktop/src-tauri/Cargo.toml",
    "crates/abliterated-agent/Cargo.toml",
    "crates/abliterated-db/Cargo.toml",
    "crates/abliterated-ide/Cargo.toml",
    "crates/abliterated-platform/Cargo.toml",
    "crates/abliterated-security/Cargo.toml",
  ];
  const pypiToml = fs.readFileSync(path.join(repoRoot, "pypi/pyproject.toml"), "utf8");
  const pypiInit = fs.readFileSync(path.join(repoRoot, "pypi/src/abliterated_tools/__init__.py"), "utf8");
  const pypiLicense = fs.readFileSync(path.join(repoRoot, "pypi/LICENSE"), "utf8");
  const changelogText = fs.readFileSync(path.join(repoRoot, "CHANGELOG.md"), "utf8");

  const expectedVersion = rootPkg.version;
  assert.match(expectedVersion, /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/);
  const semverToPep440 = (v: string): string => {
    const m = /^(\d+\.\d+\.\d+)(?:-(alpha|a|beta|b|rc)\.?(\d+))?$/i.exec(v);
    if (!m) return v;
    if (!m[2]) return m[1];
    const kind = m[2].toLowerCase();
    const tag = kind === "alpha" || kind === "a" ? "a" : kind === "beta" || kind === "b" ? "b" : "rc";
    return `${m[1]}${tag}${m[3]}`;
  };
  const expectedPypiVersion = semverToPep440(expectedVersion);
  assert.equal(desktopPkg.version, expectedVersion, "apps/desktop/package.json version must match root");
  assert.equal(contractsPkg.version, expectedVersion, "packages/contracts/package.json version must match root");
  assert.equal(themePkg.version, expectedVersion, "packages/theme/package.json version must match root");
  assert.equal(tauriConf.version, expectedVersion, "tauri.conf.json version must match root");
  assert.ok(
    rootCargo.includes(`version = "${expectedVersion}"`),
    "Cargo.toml workspace version must match root"
  );
  for (const memberPath of memberCargos) {
    const raw = fs.readFileSync(path.join(repoRoot, memberPath), "utf8");
    assert.ok(
      raw.includes(`version = "${expectedVersion}"`) || raw.includes("version.workspace = true"),
      `${memberPath} version must match root`
    );
    assert.ok(raw.includes("license.workspace = true"), `${memberPath} must inherit workspace license`);
    assert.ok(raw.includes("authors.workspace = true"), `${memberPath} must inherit workspace authors`);
    assert.ok(raw.includes("homepage.workspace = true"), `${memberPath} must inherit workspace homepage`);
    assert.ok(raw.includes("repository.workspace = true"), `${memberPath} must inherit workspace repository`);
  }
  assert.ok(
    pypiToml.includes(`version = "${expectedPypiVersion}"`),
    `pypi/pyproject.toml version must match PEP 440 (${expectedPypiVersion}) for ${expectedVersion}`
  );
  assert.ok(
    pypiInit.includes(`__version__ = "${expectedPypiVersion}"`),
    `pypi/src/abliterated_tools/__init__.py version must match PEP 440 (${expectedPypiVersion}) for ${expectedVersion}`
  );
  assert.equal(pypiLicense.trim(), licenseText.trim(), "pypi/LICENSE must match root LICENSE");
  assert.ok(
    changelogText.includes(`## [${expectedVersion}]`),
    `CHANGELOG.md must contain a "## [${expectedVersion}]" section`
  );

  // Ensure tauri.conf.json never embeds Apple signing identity, Team ID, or providerShortName
  const tauriConfRaw = JSON.stringify(tauriConf);
  assert.equal(/signingIdentity/i.test(tauriConfRaw) && tauriConf?.bundle?.macOS?.signingIdentity != null, false);
  assert.equal(tauriConf?.bundle?.macOS?.providerShortName == null, true);
  assert.equal(/Developer ID Application/i.test(tauriConfRaw), false);

  // 3. Content hygiene across all tracked non-lock text files
  const forbiddenContentRe = new RegExp(
    [
      "\\/Users\\/(?!(?:dev|operator|alice|bob|test|demo|shared|user|example)(?:\\/|\\b))[A-Za-z0-9][A-Za-z0-9._-]*",
      "\\/home\\/(?!(?:linuxbrew|dev|operator|alice|bob|test|demo|shared|user|example)(?:\\/|\\b))[A-Za-z0-9][A-Za-z0-9._-]*",
      "C:\\\\\\\\Users\\\\\\\\(?!(?:dev|operator|alice|bob|test|demo|shared|user|example)(?:\\\\\\\\|\\b))[A-Za-z0-9][A-Za-z0-9._-]*",
      "Developer ID Application:",
      "Apple Development:",
      "com\\.apple\\.developer\\.team-identifier",
      "\\bnotarytool\\b",
      "\\bhinoki\\b",
      "\\bpercolator\\b",
      "Sprint Z\\d+",
      "\\bsprint_z\\d+_",
      "\\bsz\\d+\\b",
      "\\bM\\d+-\\d+\\b",
      "\\bw\\d+[su]_[chml]\\d+_",
      "\\bW\\d+[SU]-[CHML]\\d+\\b",
      "\\bSZ\\d+U?-[CHML]\\d+\\b",
      "\\bSEAM-[CHML]\\d+\\b",
      "\\b[CHML]-(?:SX|FA\\d+)-\\d+\\b",
    ].join("|"),
    "i"
  );

  // Case-sensitive live-credential leak guard (never triggers on lowercase placeholder tables)
  const secretLeakRe = new RegExp(
    [
      "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
      "lyber_prepaid_[0-9a-f]{64}",
      "\\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\\b",
      "\\bgithub_pat_[A-Za-z0-9_]{20,}\\b",
      "\\bAKIA[0-9A-Z]{16}\\b",
      "\\bsk-ant-(?:api|admin)\\d*-[A-Za-z0-9_-]{20,}\\b",
      "\\bpypi-AgEI[A-Za-z0-9_-]{20,}\\b",
      "\\bAIza[0-9A-Za-z_-]{35}\\b",
    ].join("|")
  );

  for (const file of trackedFiles) {
    if (
      file === "package-lock.json" ||
      file === "Cargo.lock" ||
      file.endsWith("releaseSurface.test.ts") ||
      /\.(?:png|icns|ico|ttf|woff2?|jpg|jpeg|webp)$/i.test(file)
    ) {
      continue;
    }
    const full = path.join(repoRoot, file);
    if (!fs.existsSync(full)) continue;
    const text = fs.readFileSync(full, "utf8");
    const checkText =
      file === ".github/workflows/release.yml"
        ? text.replace(/\bxcrun notarytool\b/g, "xcrun apple-notarizer")
        : text;
    const hit = forbiddenContentRe.exec(checkText) ?? secretLeakRe.exec(text);
    assert.equal(
      hit,
      null,
      `Forbidden internal/private reference '${hit?.[0] ?? ""}' found in tracked file '${file}'`
    );
  }

  // 4. Author copyright & proprietary attribution header present on all first-party source files
  const headerRequiredRe = /\.(?:rs|ts|tsx|js|mjs|py|css|html|toml|ya?ml)$/i;
  for (const file of trackedFiles) {
    if (!headerRequiredRe.test(file)) continue;
    const full = path.join(repoRoot, file);
    if (!fs.existsSync(full)) continue;
    const head = fs.readFileSync(full, "utf8").slice(0, 400);
    assert.ok(
      head.includes("Copyright (c) 2026 Eric Jang (eric@dealign.ai)"),
      `Missing author copyright header in tracked source file '${file}'`
    );
  }
});

test("ipc.openExternalUrl strictly enforces exact allowlist before browser fallback or Tauri invoke", async () => {
  for (const allowed of [
    "https://abliterated.tools",
    "https://x.com/dealignai",
    "  https://dealign.ai  ",
    "https://github.com/jjang-ai/abliteratedtools",
    "https://github.com/jjang-ai",
    "https://lyber.ai",
    "https://www.lyber.ai",
    "https://www.lyber.ai/dashboard/",
    "https://www.lyber.ai/dashboard/billing/",
    "https://www.lyber.ai/dashboard/keys/",
    "https://www.lyber.ai/access/",
    "mailto:eric@dealign.ai",
  ]) {
    assert.equal(isAllowedExternalBrandUrl(allowed), true, `Expected '${allowed}' to be allowlisted`);
  }

  for (const blocked of [
    "",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "https://x.com/dealignai/evil",
    "https://evil.example.com",
    "mailto:attacker@example.com",
  ]) {
    assert.equal(isAllowedExternalBrandUrl(blocked), false, `Expected '${blocked}' to be blocked`);
    await assert.rejects(() => ipc.openExternalUrl(blocked), /Blocked opening non-allowlisted external URL/);
  }
});
