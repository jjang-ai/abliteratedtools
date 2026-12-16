# abliterated-tools (CLI Installer & Launcher)

Official verified Python CLI installer and launcher for [**abliterated.tools**](https://abliterated.tools) — the agent-first security engineering, smart-contract audit, and autonomous harness IDE by **Eric Jang** ([dealign.ai](https://dealign.ai) · [@dealignai](https://x.com/dealignai)).

## Quick Start

```bash
# Install via pip or run directly with uvx
pip install abliterated-tools

# Install the Apple-Notarized macOS Apple Silicon app (SHA-256 + codesign verified)
abliterated-tools install

# Launch abliterated.tools (optionally opening a workspace folder)
abliterated-tools .

# Quietly check if a newer version is available
abliterated-tools check
```

## Security Guarantees
- Fetches the signed release manifest strictly over HTTPS from `https://abliterated.tools/version.json` (64 KiB cap, zero redirects to untrusted origins, zero telemetry).
- Verifies the downloaded `.dmg` against its exact `SHA-256` checksum and runs Apple `codesign --verify --deep --strict` before copying `abliterated.tools.app` into `~/Applications`.

## License
Proprietary — All Rights Reserved. Copyright © 2026 Eric Jang (`eric@dealign.ai`).
