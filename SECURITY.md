# Security Policy

## Reporting a Vulnerability

**abliterated.tools** is built for offensive security researchers, AppSec engineers, and smart-contract auditors. We take vulnerabilities in the IDE, agent runtime, sandbox boundaries, or update/release pipeline seriously.

- **Contact:** [eric@dealign.ai](mailto:eric@dealign.ai)
- **Author:** Eric Jang · [dealign.ai](https://dealign.ai) · [@dealignai](https://x.com/dealignai)
- **Security Metadata:** [https://abliterated.tools/.well-known/security.txt](https://abliterated.tools/.well-known/security.txt)
- **Preferred Languages:** `en`, `es`, `zh`, `ko`, `ja`, `ru`

Please include reproduction steps, affected component (e.g., `abliterated-agent`, `abliterated-security`, `abliterated-ide`, `abliterated-platform`, or desktop WebView), and impact assessment. Do not disclose unpatched vulnerabilities publicly before coordinated remediation.

## Built-In Defense-in-Depth Architecture

- **Deterministic Rust RoE Scope & Rate-Limit Broker:** Mediates scoped HTTP replays, JSON-RPC calls, and scanner invocations against explicit allow/deny rules and sliding-window RPS ceilings before egress.
- **OS Keychain & Owner-Only `0600` Credential Vault:** Provider API keys remain inside the Rust host process and never enter WebView `localStorage`, PTY shells, tool runners, or MCP stdio subprocesses (allowlist-scrubbed environments).
- **Prompt-Injection Quarantine Envelopes:** External HTTP responses, scanner output, and untrusted repository artifacts wrap inside `<untrusted_target_data>` boundaries with closing-tag neutralization.
- **Hardened Workspace & Git Confinement:** Canonical symlink-no-follow workspace path confinement, neutralized Git hooks/GPG/editor flags, ephemeral incognito OAuth sheets, and strict offline Content Security Policy.
- **Signed & Apple Notarized macOS Releases:** Official macOS builds are Developer-ID signed with Hardened Runtime, notarized via Apple Notary Service, stapled, and published with verified `SHA256SUMS.txt`.
