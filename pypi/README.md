# abliterated-tools (CLI Installer & Launcher)

Official verified Python CLI installer and launcher for [**abliterated.tools**](https://abliterated.tools) — the agent-first security engineering, smart-contract audit, and autonomous harness IDE by **Eric Jang** ([dealign.ai](https://dealign.ai) · [@dealignai](https://x.com/dealignai)).

## Quick Start

```bash
# Install via pip or run directly with uvx
pip install abliterated-tools

# Install the Apple-Notarized macOS Apple Silicon app (SHA-256 + codesign verified)
abliterated-tools install

# Upgrade in place (or opt into the prerelease beta channel)
abliterated-tools upgrade
abliterated-tools upgrade --beta

# Install to a custom folder or force reinstall
abliterated-tools install --dir ~/Applications --force

# Launch abliterated.tools (optionally opening a workspace folder)
abliterated-tools .

# Quietly check if a newer stable or beta version is available
abliterated-tools check
abliterated-tools check --beta
```

## Security Guarantees
- Fetches the signed release manifest strictly over HTTPS from `https://abliterated.tools/version.json` (64 KiB cap, allowlisted HTTPS origins with bounded redirects, zero telemetry).
- Verifies the downloaded `.dmg` against its exact `SHA-256` checksum and runs Apple `codesign --verify --deep --strict` plus Gatekeeper `spctl --assess` before atomically installing or upgrading `abliterated.tools.app` (upgrading writable `/Applications` installs in place, or defaulting to `~/Applications` / explicit `--dir`).

## License
Proprietary — All Rights Reserved. Copyright © 2026 Eric Jang (`eric@dealign.ai`).
