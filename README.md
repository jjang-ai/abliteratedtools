<div align="center">
  <img src="apps/desktop/public/logo.svg" alt="abliterated.tools logo" width="116" height="116" />

  <h1>abliterated.tools</h1>

  <p>
    <strong>Agent-First Security Engineering, Smart-Contract Audit &amp; Autonomous Harness IDE</strong><br />
    Native Tauri v2 + Rust core · Live <code>IDE ⇄ Pure Harness</code> Mode · Universal Open-Weight &amp; Frontier Streaming · SAST, Web3 &amp; Risk-Engine Suite, Attack-Surface Radar, HTTPQL Workbench, SARIF 2.1.0 &amp; CycloneDX 1.5 SBOM
  </p>

  <p>
    <a href="https://github.com/jjang-ai/abliteratedtools/releases/latest"><img src="https://img.shields.io/badge/download-Latest%20macOS%20DMG-E4E7EE?style=flat-square&logo=apple&logoColor=09090B" alt="Download Latest macOS Signed DMG" /></a>
    <img src="https://img.shields.io/badge/platform-macOS%20Apple%20Silicon%20%7C%20Windows%20(Source)-15161A?style=flat-square&logo=apple&logoColor=white" alt="Platform: macOS Apple Silicon (Signed DMG) & Windows (Build from Source)" />
    <img src="https://img.shields.io/badge/core-Rust%20%2B%20Tauri%20v2-272A32?style=flat-square&logo=rust&logoColor=white" alt="Rust + Tauri v2" />
    <img src="https://img.shields.io/badge/ui-React%2019%20%2B%20Monaco%20%2B%20xterm.js-3A3E48?style=flat-square&logo=react&logoColor=white" alt="React 19 + Monaco + xterm.js" />
    <img src="https://img.shields.io/badge/i18n-EN%20%7C%20ES%20%7C%20%E4%B8%AD%E6%96%87%20%7C%20KR%20%7C%20JP%20%7C%20RU-15161A?style=flat-square" alt="Languages: EN, ES, ZH, KO, JA, RU" />
    <img src="https://img.shields.io/badge/WCAG%202.1-AA%2B%20Verified-166534?style=flat-square" alt="WCAG 2.1 AA+ Verified" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Proprietary%20%C2%B7%20All%20Rights%20Reserved-272A32?style=flat-square" alt="Proprietary — All Rights Reserved" /></a>
    <a href="https://abliterated.tools"><img src="https://img.shields.io/badge/web-abliterated.tools-E4E7EE?style=flat-square&logoColor=09090B" alt="abliterated.tools" /></a>
    <a href="https://dealign.ai"><img src="https://img.shields.io/badge/by-Eric%20Jang%20%C2%B7%20dealign.ai-15161A?style=flat-square" alt="By Eric Jang · dealign.ai" /></a>
    <a href="https://x.com/dealignai"><img src="https://img.shields.io/badge/X-%40dealignai-09090B?style=flat-square&logo=x&logoColor=white" alt="X: @dealignai" /></a>
  </p>
</div>

<p align="center">
  <img src="apps/desktop/screenshots/pure-harness-web3.png" alt="abliterated.tools — Pure Agentic Harness Mode in Matte Carbon Obsidian" width="100%" />
</p>

---

## Overview

**`abliterated.tools`** is a high-density, low-memory desktop IDE and security audit harness built on **Tauri v2** and a five-crate **Rust** backend. It pairs daily code-editing ergonomics—offline Monaco split editors, native `portable-pty` terminals, ripgrep workspace search/replace, and hardened Git workflows—with a permanent **Right-Side Agent Dock**, **Multi-Lane Agent Swarms**, and an integrated **AppSec & HTTP Inspection Suite**.

Every LLM turn runs directly over **pure HTTP/SSE APIs** (`https://api.lyber.ai/v1` `#1 Recommended` default with native **1-Click Lyber.ai Sign-In**, automatic OS Keychain key provisioning, live USDC balance & RPM tier status, and local CLI/Codex key auto-detection—alongside OpenAI, Anthropic, Google Gemini, DeepSeek, OpenRouter, local Ollama, LM Studio, and custom OpenAI/Anthropic-compatible endpoints) with live `/v1/models` capability discovery and zero hardcoded model IDs or CLI wrappers.

---

## Key Capabilities

### 1. Autonomous Long-Horizon Agent Runtime, Universal Model Recovery & Pure Harness Mode

<p align="center">
  <img src="apps/desktop/screenshots/workbench-hero.png" alt="4-Zone IDE Workbench — Monaco Split Editors, PTY Terminals & Right-Side Agent Dock" width="100%" />
</p>

- **Zero-Friction Pure Harness Default (`⇧⌘M` ⇄ 4-Zone IDE) & Unified Workspaces Tree:** Launches directly into a clean **Pure Agentic Harness** console (unified multi-folder **Workspaces** tree with nested Swarms, Live Subagents, and Chats, floating composer card, spacious Center-Stage Agent Stream with live **Runtime Strip** + Inline Workbench Peek Sheet, and Steps / Plan / Files / Swarm inspector) with 1-click live switching to the full 4-zone IDE workbench—preserving live streams, unsent drafts, scroll reading positions, todo plans, and stateful PTY sessions. Safe default workspace resolution never traps operators inside app install/release directories, and agents can safely mount/unmount external target folders (`workbench_control(action="mount_folder"|"unmount_folder")`) with fail-closed credential & ancestor confinement.
- **SDK-Minimal Tool Schemas (67% Lower Prompt Tax), Dual-Graph Pentesting & Failure Reflection Gate:** Compact tool definitions cut schema description token overhead by **67%** (`~3,005 tokens/turn` saved) with zero tools removed and 100% KV-cache prefix stability. Offensive engagements separate deterministic **Assets Map** nodes (`endpoint`, `auth_role`, `host`, `service`) from the **Exploration, Hypothesis & Findings Graph** (`hypothesis`, `observation`, `refuted` dead-ends), feeding a Dual-Graph-informed Swarm Planner and a zero-overhead backward-edge failure reflection gate that nudges hypothesis pivoting only after consecutive failed rounds.
- **Durable Full Auto Defaults (`⚡ Full Auto` · `◐ Semi-Auto` · `🔒 Always Ask`), Sandbox OFF & Opt-In Swarm:** Starts in Full Auto (Always Allow, `∞` turns, Sandbox OFF, Swarm opt-in) and durably persists your execution policy, persona, and orchestration defaults across restarts. Agents can manage Rules of Engagement live (`scope_manage_rules`) while fail-closed DNS-rebinding & cloud metadata SSRF guards run unconditionally, hot-swap tool execution policy mid-turn from the unified composer card or Settings, queue FIFO **Mid-Turn Steering** nudges (`Steer`), or stop an active swarm in one click (**Stop Swarm**).
- **Native Lyber.ai 1-Click Sign-In & Zero-Click Local Key Auto-Detection:** Sign in via Google OAuth, Touch ID Passkey, Email, or Web3 Wallet in your system browser (single-use `127.0.0.1` loopback pairing with 1-click **Re-open Approval** recovery) to automatically mint and bind a dedicated `abliterated.tools` Keychain credential, or auto-connect existing keys from `$LYBER_API_KEY`, `~/.codex/lyber-api-key`, `~/.hermes/.env`, `~/.config/opencode/opencode.json`, `~/.claude/settings.json`, `~/.config/lyber/mcp.json`, or `~/.config/lyber/api.env`.
- **True Chronological Interleaved Reasoning, Calm Trace Rows & Ambient Live Wiring:** Reasoning blocks, tool invocations, peer exchanges, and prose stream and render strictly in arrival/execution order (`Reasoning 1 → Tools → Peer Handoff → Reasoning 2 → Final Answer`), expandable and collapsible live during streaming and after completion with real elapsed timers across **IDE Mode**, **Pure Harness Mode**, and the **Swarm Lane Inspector**. Loud per-call `SUCCESS` badges are replaced by calm single-line trace rows (`Read`, `Patched`, `Explored N checks`, `Ran`, `Audited`), while every agent tool action live-syncs its workbench view (HTTPQL, Scanners, SBOM, Findings, Proxy, Processes, Intent DAG, Blackboard) with subtle, auto-clearing ambient activity dots—never hijacking your active tab or page.
- **Live Inspectable Multi-Model Subagents & Inter-Agent Peer Mesh:** Parent agents can delegate bounded research or verification work to the same model or any configured cross-provider / cross-model specialist (`spawn_subagent_task`) with full live visibility, expandable interleaved reasoning/tool traces, mid-turn steering (`Steer`), and approval forwarding across IDE Mode, Pure Harness, and Swarm views. Independent chats, sub-agents, and Swarm lanes discover active sibling streams (`list_streams`), pull bounded context digests (`read_stream`), and exchange live mid-turn handoffs (`send` direct or `*` broadcast) with strict workspace confinement, real multi-hop echo-loop caps (`max depth 2`), per-pair rate limits, `<peer_agent_context>` prompt-injection quarantine, and KV-cache prefix preservation.
- **DeepSeek Harness / Codex Frontier Runtime (`∞` Rounds Default) & Stateful PTY:** Prefix-stable static KV-cache system prompt assembly with dynamic per-turn runtime context envelopes, canonical lexicographically ordered tool schemas, smart **head+tail** tool output truncation (preserving both stack headers and final errors/exit summaries), lenient JSON repair + schema-aware type coercion for open-weight models, CRLF-safe `fs_edit_patch` with nearest-line hints, persistent stateful `pty_exec` (preserving `cwd`, environment, and virtualenvs across calls), per-path file mutation locks & atomic linked rename rollback checkpoints, built-in **Image & Screenshot Viewer** for `headless_browser` captures, collapsible read-only tool call grouping (`Explored N checks`), permissionless todo-driven continuation (`agent_todo_plan`), provenance-gated goal completion (`engagement_prove_goal`), durable workspace memory (`agent_memory`), workspace-wide **Shared Agent Blackboard & Peer Mesh** (`agent_blackboard`), live PTY terminal reading (`read_terminal_output`), managed background servers/validators/watchers (`bg_process_*`), mid-stream transient recovery, ZDR-preserving optional-parameter retry, and proactive/reactive 3-wire (`openai-chat`, `openai-responses`, `anthropic-messages`) mid-turn trajectory auto-compaction preserving the latest user objective.
- **Universal Frontier & Open-Weight Parser + Reasoning Recovery:** Queries `/v1/models` live and automatically recovers inline tool calls and reasoning traces (`<think>`, `<thought>`, `<seed:think>`, `reasoning_details`, and pre-filled `</think>`) across **Qwen3 / Qwen4 XML & JSON**, **Kimi K2 / K2.5 / Kimi3**, **MiniMax M1 / M2 / 3 / 4**, **GLM-4.5 / 4.7 / 5**, **DeepSeek DSML & V3 / V3.1 / R1**, **Mistral / Devstral**, **Llama 3 / 4**, and **Gemma 3 / 4**—even on gateways running without server-side `--tool-call-parser` or `--reasoning-parser`.
- **Granular Live Controls & Atomic Rollback:** Switch provider, model ID, reasoning effort, thinking token budget, sampling parameters, persona (`software-engineer`, `offensive-operator`, `code-auditor`, `protocol-auditor`, `exploit-poc`, `appsec-patcher`), MCP servers, and execution policy mid-thread, with SQLite WAL file checkpoints and 1-click LIFO turn rollback.

### 2. Multi-Lane Agent Swarms & Topological Intent DAG
<table>
  <tr>
    <td width="50%" align="center">
      <strong>Multi-Lane Cross-Chain Agent Swarm</strong><br /><br />
      <img src="apps/desktop/screenshots/agent-swarm-dag.png" alt="Multi-Lane Agent Swarm with Coordinator Synthesis" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Interactive Topological Intent DAG Canvas</strong><br /><br />
      <img src="apps/desktop/screenshots/intent-dag-canvas.png" alt="Interactive Topological Intent DAG Canvas" width="100%" />
    </td>
  </tr>
</table>

- **Parallel Read-Only Worker Lanes:** Decompose complex code audits or architecture reviews into `2–4` concurrent read-only lanes, each tracking its own live context window meter, tool execution trace, and throughput stats.
- **Interactive Inspection, Live Interleaved Trace & Lane Resumption:** Click into any running or completed lane to inspect its chronological interleaved reasoning, tool calls, and peer handoffs live during streaming, steer or resume that specific lane with follow-up prompts, broadcast swarm-scoped updates across active lanes, compare lanes side-by-side, and run context-bounded coordinator synthesis.
- **Topological Dual-Graph (Assets Map + Exploration & Findings DAG):** Synchronized DAG canvas with separate **Assets Map** (`endpoint`, `auth_role`) and **Exploration / Hypothesis / Refuted Dead-End / Findings** tracking (`All | Assets | Active | Blocked | Refuted | Findings` filters), cycle-safe authoring, live agent node updates (`intent_dag_upsert_node`), automatic layered layout, and 1-click Mermaid / JSON export.

### 3. Security Audit, HTTPQL, Telemetry & Policy Workbench
<table>
  <tr>
    <td width="50%" align="center">
      <strong>HTTPQL MITM Proxy &amp; Scope-Brokered Repeater</strong><br /><br />
      <img src="apps/desktop/screenshots/http-security-workbench.png" alt="HTTPQL Workbench, Repeater/Decoder & RoE Scope Audit Log" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Attack-Surface Radar, SAST &amp; CVSS v3.1 Findings</strong><br /><br />
      <img src="apps/desktop/screenshots/sast-audit-radar.png" alt="Attack-Surface Radar, SAST Findings & CVSS 9.1 Editor" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Telemetry Hub, Posture Gate &amp; CycloneDX SBOM</strong><br /><br />
      <img src="apps/desktop/screenshots/telemetry-sbom-hub.png" alt="Telemetry Hub, Security Posture Gate & Model Speed Benchmarks" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Live Tool Permission Modes &amp; <code>.abliteratedrules</code></strong><br /><br />
      <img src="apps/desktop/screenshots/protocol-parser-lab.png" alt="3-Mode Live Tool Permission Policy & Workspace Rules Editor" width="100%" />
    </td>
  </tr>
</table>

- **Native Rust SAST Engine:** Multi-language static analysis across source code, hardcoded secrets, Dockerfiles, Kubernetes manifests, Terraform/IaC, GitHub Actions workflows, and package manifests (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`), complete with `.abliteratedignore` and inline suppression support.
- **Attack-Surface & Sink Radar:** Maps 12 security-critical code surfaces (`entrypoints`, `auth-session`, `command-exec`, `sql-query`, `deser-eval`, `fs-path`, `outbound-http`, `unsafe-dom`, `crypto-random`, `template-xxe`, `web3-svm`, `web3-evm-econ`) with persistent per-workspace `verified` / `flagged` coverage tracking, CommonMark checklist export, and quarantined `@AUDIT:` Agent handoff.
- **Multi-Chain Smart-Contract & Risk-Engine Security Suite:** Native Rust tools for ecosystem & toolchain detection (`web3_detect_stack` across Foundry, Hardhat, Anchor/Solana, Move, Cairo, CosmWasm, Kani, Lean), 29-rule multi-chain vulnerability scanning (`web3_security_scan` across Solidity/EVM, Solana/Anchor, Vyper, Cairo, Move, CosmWasm, Yul, Huff, and Circom — covering zero-copy/account/CPI/signer checks, ERC-4626 inflation/rounding, proxy storage collision, fee-on-transfer, oracle manipulation, and upgrade guards), pure-Rust 256-bit fixed-point / Storage Slot / CREATE2 / EIP-55 / ABI Calldata / Curve25519 Solana PDA / Keccak-256 / Anchor error decoding (`web3_crypto_toolkit`), executable Foundry/Echidna/Proptest/Kani invariant scaffolding (`web3_invariant_scaffold`), and RoE-brokered JSON-RPC inspection with read-only allowlist & contract Assets Map wiring (`web3_rpc_call`).
- **Live File Explorer Security Heatmap & Pre-Commit Guard:** Recursive severity rollups across workspace folders, `Issues (N)` hotspot filtering, and a Source Control Pre-Commit Guard that scans staged diffs for leaked secrets and SAST regressions before commit.
- **HTTP/TLS Proxy, HTTPQL, Fail-Closed Upstream Proxy Pool & Repeater/Decoder:** Local Rust proxy with dynamic local CA generation (supporting HTTP/HTTPS and `wss://` WebSocket MITM), expressive **HTTPQL** traffic filtering (`req.method == "POST" && resp.status >= 400`), request interception queue, passive tagging (`JWT`, `CORS`, `AUTH`), multi-tab HTTP Repeater + role-scoped session jars (`http_role_session`) with `viaProxy` routing badges and `Copy…` export menu, response comparer, inline JWT/Base64/Hex/URL/SHA-256 decoder, and a persistent (`0600`) **Upstream Proxy Pool / Proxy Lists** engine (`proxy_pool`: `http://`, `https://`, `socks5://`, `socks5h://`, `host:port`, `host:port:user:pass`) with credential masking, `off | round-robin | random | sticky` rotation, smart loopback bypass (preserving local Anvil/Solana/dev servers), parallel TCP health probing, DNS-rebinding & metadata IP guards, and fail-closed failover across Local Proxy, Repeater, Batch Fuzzer, HTTP/Web3 tools, and Chrome CDP.
- **Headless & Headed Chrome CDP / Playwright Automation (`headless_browser`) & Isolated Sandbox (`sandbox_exec`):** Pure-Rust RFC 6455 Chromium CDP driver supporting both `headless: true` and visible headed Chrome (`headless: false`), interactive DOM/form/cookie/screenshot automation, per-request CDP `Fetch` RoE Scope Broker enforcement (blocking out-of-scope redirects & cloud metadata SSRF), and live proxy routing (`local-mitm`, `proxy-pool`, `auto`, `direct`); paired with hardened Docker/Podman (`--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--network=none` default) and macOS Seatbelt OS sandboxes (`sandbox_exec`) denying host credentials and `.git/` writes—all wired with arg-aware `Full Auto / Semi-Auto / Always Ask` permission parity.
- **SARIF 2.1.0, CycloneDX 1.5 SBOM & Posture Gate:** Ingest and diff external SARIF 2.1.0 runs, generate workspace CycloneDX 1.5 dependency inventories, score findings with an official FIRST.org **CVSS v3.1** calculator, and export executive Markdown, standalone HTML, or SARIF reports.

### 4. Defense-in-Depth & Operator Safety
- **Deterministic Rust RoE Scope, Proxy & Scanner Control:** Mediates every outbound HTTP request and scoped tool call against explicit domain/CIDR allow & deny rules (`scope_manage_rules`, `scope_list_rules`, `scope_check`), unconditional multi-IP DNS-rebinding / cloud-metadata SSRF pinning, and a sliding-window RPS ceiling before packets leave the host, with full agent-accessible local MITM proxy control (`local_proxy_control`: start, CA status/generate/export, intercept list/resolve/drop) and 11 structured RoE-brokered CLI scanner profiles (`semgrep`, `gitleaks`, `trivy`, `slither`, `aderyn`, `forge`, `nmap`, `nuclei`, `httpx`, `subfinder`, `katana`) preserving partial findings on timeout and streaming live into the workbench.
- **Zero-Secret Worker Environments:** API keys reside in the OS Keychain / `0600` local vault inside the Rust host process; PTY shells, tool runners, and MCP stdio subprocesses launch with an allowlist-scrubbed environment.
- **Prompt-Injection Quarantine Envelopes:** External HTTP responses, scanner output, and untrusted repository snippets are isolated inside `<untrusted_target_data>` structural boundaries with closing-tag neutralization.
- **Hardened Filesystem & Git Confinement:** Canonical symlink-no-follow workspace path confinement, `.git/` & hook/GPG/editor neutralization on Git invocations, and strict zero-CDN offline Content Security Policy.

### 5. True-IDE Code, Git & Terminal Ergonomics
- **Monaco Code & Diff Suite:** Side-by-side split editor panes, Go-to-Definition (`F12`), Peek References (`⇧F12`), Document & Workspace Symbol Outline (`⌘⇧O`), Cross-File Problem Navigation (`⌥F8` / `⇧⌥F8`) with inline Quick-Fix Peek, Inline Git Blame, and Surgical Git Hunk Peek/Stage/Revert (`⌥F5`).
- **Smart `file:line(:col)` Click-to-Jump:** Clickable workspace-confined file/line links across Agent chat transcripts, Tool Execution Waterfalls, and wrapped `xterm.js` PTY output (Cargo/Rust, TypeScript, Node V8, Python tracebacks, and `file://` URIs).

---

## Visual System, Themes & 6-Language Localization

`abliterated.tools` ships with a **Flat Matte Carbon** primary theme family (**Carbon Obsidian** `#09090B` seamless matte dark, **Carbon Polar** `#FFFFFF` crisp architectural light, and **Carbon Pure OLED** `#000000`), alongside **Lyber Obsidian** and **Lyber Pure OLED** (warm obsidian & burnished gold) as secondary themes—plus a sanitized **VS Code Theme JSON Importer** and automatic OS language detection (macOS `AppleLanguages` + Windows/system locale) across **English (`en`)**, **Español (`es`)**, **中文 (`zh`)**, **한국어 (`ko`)**, **日本語 (`ja`)**, and **Русский (`ru`)** in **Settings → General**. Every theme is verified against automated **WCAG 2.1 AA+** contrast gates across `subtle`, `standard`, and `vivid` accent intensities and `80%–130%` UI zoom.

<table>
  <tr>
    <td width="50%" align="center">
      <strong>Carbon Polar</strong> <em>(Primary Light — Gallery White / Ash Silver / Dark Graphite)</em><br /><br />
      <img src="apps/desktop/screenshots/theme-carbon-polar.png" alt="Carbon Polar Light Theme" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Lyber Obsidian</strong> <em>(Secondary — Warm Black / Burnished Gold)</em><br /><br />
      <img src="apps/desktop/screenshots/theme-lyber-obsidian.png" alt="Lyber Obsidian Secondary Theme" width="100%" />
    </td>
  </tr>
</table>

---

## Keyboard Shortcuts

All shortcuts adapt automatically between **macOS (`⌘` / `⌥`)** and **Windows (`Ctrl` / `Alt`)** and can be remapped live in **Settings → Keybindings & Data**.

| Action | macOS | Windows |
| :--- | :--- | :--- |
| Toggle `IDE ⇄ Pure Harness` Mode | `⇧⌘M` | `Ctrl+Shift+M` |
| Focus Agent Composer / New Thread / Stop Run | `⇧⌘L` / `⇧⌘N` / `⇧⌘⌫` | `Ctrl+Shift+L` / `Ctrl+Shift+N` / `Ctrl+Shift+Backspace` |
| Toggle Local MITM Proxy | `⌥⇧⌘P` | `Ctrl+Alt+Shift+P` |
| Command Palette & Quick Open (`>`, `@`, `#`, `:`) | `⌘K` / `⌘P` / `⌘⇧P` | `Ctrl+K` / `Ctrl+P` / `Ctrl+Shift+P` |
| Go to Symbol in File | `⌘⇧O` | `Ctrl+Shift+O` |
| Go to Definition / Peek References | `⌥⌘D` / `⌥⌘R` (`F12` / `⇧F12` in editor) | `Ctrl+Alt+D` / `Ctrl+Alt+R` (`F12` / `Shift+F12`) |
| Next / Previous Workspace Problem Peek | `⌥F8` / `⇧⌥F8` | `Alt+F8` / `Shift+Alt+F8` |
| Next / Previous Inline Git Hunk Peek | `⌥F5` / `⇧⌥F5` | `Alt+F5` / `Shift+Alt+F5` |
| Toggle Primary Sidebar / Bottom Drawer / Agent Dock | `⌘B` / ``⌘` `` / `⌘L` | `Ctrl+B` / ``Ctrl+` `` / `Ctrl+L` |
| Split Editor Right / Cycle Open Tabs | `⌘\` / `⌘⇧[` `⌘⇧]` | `Ctrl+\` / `Ctrl+Shift+[` `Ctrl+Shift+]` |
| Reopen Closed Editor Tab | `⌘⌥T` | `Ctrl+Alt+T` |
| Zoom In / Zoom Out / Reset UI Zoom (`80%–130%`) | `⌘=` / `⌘-` / `⌘0` | `Ctrl+=` / `Ctrl+-` / `Ctrl+0` |
| Open Settings | `⌘,` | `Ctrl+,` |

---

## Repository Architecture

```text
abliteratedtools/
├── apps/
│   └── desktop/                 # React 19 + TypeScript + Vite workbench & Tauri v2 shell (src-tauri)
├── packages/
│   ├── contracts/               # Shared TypeScript IPC contracts, schemas & provider presets
│   └── theme/                   # Matte Carbon & Lyber theme tokens + Monaco/xterm builders
├── crates/
│   ├── abliterated-agent/       # Pure-API streaming loop, live subagent delegation, Peer Bus, Swarm, Web3 & MCP
│   ├── abliterated-security/    # RoE Scope Broker, Rust SAST, CycloneDX SBOM, TLS/WSS Proxy, HTTPQL & Repeater
│   ├── abliterated-ide/         # Confined FS ops, notify watcher, ripgrep search/replace, hardened Git & PTY
│   ├── abliterated-db/          # SQLite WAL workspace snapshots, linked atomic checkpoints & sanitized bundles
│   └── abliterated-platform/    # OS Keychain, scrubbed worker environments & cross-platform path security
├── pypi/                        # Official verified Python CLI installer & launcher (`pip install abliterated-tools`)
└── scripts/
    ├── generate-release-notes.mjs # Structured SemVer + Changelog + SHA-256 release note generator
    └── run-web-tests.mjs          # Fast esbuild + node:test frontend & release-surface test runner
```

---

## Downloads & Getting Started

### Official Signed & Notarized macOS Release
Download the latest Developer-ID signed & Apple Notarized `.dmg` and `SHA256SUMS.txt` directly from [**abliterated.tools**](https://abliterated.tools/downloads/abliterated.tools-latest-arm64.dmg), install via **Homebrew Cask**, or use the verified **PyPI CLI**:

```bash
# Homebrew Cask (macOS Apple Silicon)
brew install --cask jjang-ai/abliterated/abliterated-tools

# Or verified Python CLI installer & workspace launcher
pip install abliterated-tools
abliterated-tools install
abliterated-tools .
```

Inside the app, a quiet HTTPS-only update checker (`abliterated.tools/version.json`, zero telemetry, no modal popups) surfaces a subtle StatusBar indicator only when a newer release drops—with 1-click **Later (7d)**, **Skip Version**, and **Turn off auto-checks** controls in the popover and **Settings → Advanced & Diagnostics**.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [CHANGELOG.md](CHANGELOG.md) for release notes.

### Building from Source (Prerequisites)
- **Rust** (`1.91+` stable via `rustup`)
- **Node.js** (`20+` LTS) & `npm`
- **Platform SDKs:** Xcode Command Line Tools on macOS (`xcode-select --install`); WebView2 + MSVC Build Tools on Windows.

### Development & Verification

```bash
# Install workspace dependencies
npm install

# Launch native Tauri v2 desktop IDE in development mode
npm run dev

# Run full TypeScript + WCAG contrast + Rust workspace test suites
npm test

# Typecheck & build production desktop bundle
npm run typecheck
npm run build
```

---

## Author & Credits

Created and maintained by **Eric Jang** at [**dealign.ai**](https://dealign.ai).

- **Official Site:** [https://abliterated.tools](https://abliterated.tools)
- **Website:** [https://dealign.ai](https://dealign.ai)
- **X (Twitter):** [@dealignai](https://x.com/dealignai)
- **GitHub:** [@jjang-ai](https://github.com/jjang-ai)
- **Contact:** [eric@dealign.ai](mailto:eric@dealign.ai)

---

## License

**Proprietary — All Rights Reserved.** Copyright © 2026 Eric Jang (`eric@dealign.ai` · [dealign.ai](https://dealign.ai)).

Unauthorized copying, cloning, forking, modification, white-labeling, reverse engineering, or redistribution of this software, its source code, or associated assets—in whole or in part—is strictly prohibited without prior written authorization. See [LICENSE](LICENSE) for full terms.
