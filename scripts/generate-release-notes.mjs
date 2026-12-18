// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const STRICT_SEMVER_RE =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*)?$/;
const STRICT_TAG_RE = new RegExp(`^v${STRICT_SEMVER_RE.source.slice(1)}`);
const SAFE_BASENAME_RE = /^[A-Za-z0-9._-]+$/;
const SHA256_RE = /^[0-9a-fA-F]{64}$/;

function sanitizeMarkdownLine(raw) {
  return String(raw ?? "")
    .replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, " ")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replace(/\s+/g, " ")
    .trim();
}

function parseArgs(argv) {
  const out = {
    version: "",
    sha256: "",
    dmgName: "",
    extraNotes: "",
    outPath: "",
    changelogPath: "CHANGELOG.md",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const k = argv[i];
    const v = argv[i + 1] ?? "";
    if (k === "--version") { out.version = v.replace(/^v/i, "").trim(); i += 1; }
    else if (k === "--sha256") { out.sha256 = v.trim(); i += 1; }
    else if (k === "--dmg") { out.dmgName = v.trim(); i += 1; }
    else if (k === "--extra") { out.extraNotes = v; i += 1; }
    else if (k === "--out") { out.outPath = v; i += 1; }
    else if (k === "--changelog") { out.changelogPath = v; i += 1; }
  }
  return out;
}

function extractChangelogSection(changelogText, version) {
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const headerRe = new RegExp(`^##\\s+\\[${escaped}\\][^\\n]*$`, "m");
  const match = headerRe.exec(changelogText);
  if (!match) return "";
  const rest = changelogText.slice(match.index + match[0].length);
  const nextIdx = rest.search(/^##\s+\[/m);
  return (nextIdx >= 0 ? rest.slice(0, nextIdx) : rest).trim();
}

function collectCategorizedCommits(version) {
  const curTag = `v${version}`;
  let prevTag = "";
  try {
    const tags = execFileSync("git", ["-c", "versionsort.suffix=-", "tag", "--merged", "HEAD", "--sort=-v:refname"], {
      encoding: "utf8",
    })
      .split("\n")
      .map((s) => s.trim())
      .filter((t) => STRICT_TAG_RE.test(t) && t !== curTag);
    prevTag = tags[0] ?? "";
  } catch {
    prevTag = "";
  }
  if (!prevTag) return "";
  let raw = "";
  try {
    raw = execFileSync("git", ["log", `${prevTag}..HEAD`, "--pretty=format:%s (%h)"], {
      encoding: "utf8",
    }).trim();
  } catch {
    return "";
  }
  if (!raw) return "";
  const lines = raw
    .split("\n")
    .map((s) => sanitizeMarkdownLine(s))
    .filter(Boolean);
  const features = [];
  const security = [];
  const fixes = [];
  const other = [];
  for (const line of lines) {
    const low = line.toLowerCase();
    // Prioritize explicit conventional-commit prefixes before fallback keyword matching.
    if (/^(feat|feature)[:(]/.test(low)) features.push(line);
    else if (/^(sec|security)[:(]/.test(low)) security.push(line);
    else if (/^(fix|bug)[:(]/.test(low)) fixes.push(line);
    else if (/\badd(ed)?\b|\bnew\b/.test(low)) features.push(line);
    else if (/\bharden|\bquarantine|\bscope|\bsandbox/.test(low)) security.push(line);
    else if (/\bfix(ed)?\b|\bresolve/.test(low)) fixes.push(line);
    else other.push(line);
  }
  const chunks = [`### Changes Since \`${prevTag}\``];
  if (features.length) chunks.push(`#### New Features\n${features.map((l) => `- ${l}`).join("\n")}`);
  if (security.length) chunks.push(`#### Security & Hardening\n${security.map((l) => `- ${l}`).join("\n")}`);
  if (fixes.length) chunks.push(`#### Fixes\n${fixes.map((l) => `- ${l}`).join("\n")}`);
  if (other.length) chunks.push(`#### Maintenance\n${other.map((l) => `- ${l}`).join("\n")}`);
  return chunks.join("\n\n");
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.version || !STRICT_SEMVER_RE.test(args.version)) {
    console.error("Usage: node scripts/generate-release-notes.mjs --version <x.y.z> [--sha256 <hex>] [--dmg <name>] [--out <path>]");
    process.exit(2);
  }
  const dmgName = args.dmgName || `abliterated.tools-${args.version}-arm64.dmg`;
  if (!SAFE_BASENAME_RE.test(dmgName) || dmgName.includes("..")) {
    console.error(`Invalid --dmg filename: ${dmgName}`);
    process.exit(2);
  }
  if (args.sha256 && !SHA256_RE.test(args.sha256)) {
    console.error("Invalid --sha256 digest (must be 64 hex chars)");
    process.exit(2);
  }
  const parts = [
    `# abliterated.tools v${args.version}`,
    `**Agent-First Security Engineering, Smart-Contract Audit & Autonomous Harness IDE** — by Eric Jang ([dealign.ai](https://dealign.ai) · [@dealignai](https://x.com/dealignai)).`,
  ];

  const cleanExtra = args.extraNotes
    ? args.extraNotes
        .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "")
        .trim()
    : "";
  if (cleanExtra) {
    parts.push(`### Release Highlights\n${cleanExtra}`);
  }

  if (fs.existsSync(args.changelogPath)) {
    let section = extractChangelogSection(fs.readFileSync(args.changelogPath, "utf8"), args.version);
    if (section) {
      // Avoid duplicating the lead intro sentence already printed in the release header
      section = section.replace(/^Initial public-ready release of \*\*abliterated\.tools\*\*[^\n]*\n+/i, "").trim();
      if (section) parts.push(section);
    }
  }

  const commitsSection = collectCategorizedCommits(args.version);
  if (commitsSection) parts.push(commitsSection);

  const isPrerelease = args.version.includes("-");
  const installLines = [
    "### Install & Verify (macOS Apple Silicon)",
    "Signed with Apple Developer ID, Apple Notarized, and Gatekeeper-verified (`source=Notarized Developer ID`).",
    ...(isPrerelease
      ? [
          "",
          "> **Beta Prerelease:** Stable users remain on the latest GA release unless they opt into **Include beta / prerelease builds** in **Settings → Advanced & Diagnostics** or install this signed beta DMG directly.",
        ]
      : []),
    "",
    "**Direct Signed DMG:**",
    `- https://abliterated.tools/downloads/${dmgName}`,
    "",
    ...(isPrerelease
      ? [
          "**Python CLI Installer & Launcher (Beta Channel):**",
          "```bash",
          "pip install --pre abliterated-tools",
          "abliterated-tools install --beta",
          "abliterated-tools .",
          "```",
        ]
      : [
          "**Homebrew Cask:**",
          "```bash",
          "brew install --cask jjang-ai/abliterated/abliterated-tools",
          "```",
          "",
          "**Python CLI Installer & Launcher (PyPI):**",
          "```bash",
          "pip install abliterated-tools",
          "abliterated-tools install",
          "abliterated-tools .",
          "```",
        ]),
  ];
  if (args.sha256) {
    installLines.push("", "**SHA-256 Checksum:**", "```text", `${args.sha256.toLowerCase()}  ${dmgName}`, "```");
  }
  parts.push(installLines.join("\n"));

  const md = `${parts.join("\n\n")}\n`;
  if (args.outPath) {
    fs.mkdirSync(path.dirname(path.resolve(args.outPath)), { recursive: true });
    fs.writeFileSync(args.outPath, md, "utf8");
  } else {
    process.stdout.write(md);
  }
}

main();
