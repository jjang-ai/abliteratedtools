# Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
# Proprietary — All Rights Reserved. See LICENSE for terms.

from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

from . import __version__

MANIFEST_URL = "https://abliterated.tools/version.json"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_DMG_BYTES = 256 * 1024 * 1024
DIRECT_DOWNLOAD_HOSTS = frozenset({"abliterated.tools", "www.abliterated.tools"})
ALLOWED_HOSTS = frozenset({"abliterated.tools", "www.abliterated.tools", "github.com"})
SEMVER_RE = re.compile(
    r"^v?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*)?$"
)
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
UNSAFE_CHAR_RE = re.compile(r"[\x00-\x20\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
APP_BUNDLE_NAME = "abliterated.tools.app"
EXPECTED_BUNDLE_ID = "tools.abliterated.desktop"


MAX_ALLOWED_REDIRECTS = 3


class SafeAllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, *, allow_github: bool = False) -> None:
        super().__init__()
        self._allow_github = allow_github
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self._hops += 1
        if self._hops > MAX_ALLOWED_REDIRECTS:
            raise urllib.error.HTTPError(
                req.full_url, code, f"Too many redirects (> {MAX_ALLOWED_REDIRECTS})", headers, fp
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not is_safe_download_url(resolved, allow_github=self._allow_github):
            raise urllib.error.HTTPError(
                req.full_url, code, f"Blocked redirect to untrusted URL: {resolved}", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _is_apple_silicon() -> bool:
    if platform.machine().lower() in ("arm64", "aarch64"):
        return True
    # Detect Apple Silicon even when running under Rosetta (x86_64 Python / Conda / legacy brew)
    try:
        res = subprocess.run(
            ["/usr/sbin/sysctl", "-in", "hw.optional.arm64"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return res.returncode == 0 and res.stdout.strip() == "1"
    except Exception:
        return False


def _is_app_bundle_running(app_path: Path) -> bool:
    try:
        needle = str(app_path.resolve())
    except OSError:
        needle = str(app_path)
    if not needle:
        return False
    # Use plain substring matching against `ps -eo command=` rather than `pgrep -f`
    # so ERE metacharacters (., [, (, +) in custom --dir paths never mis-match or return exit code 2.
    try:
        res = subprocess.run(
            ["/bin/ps", "-eo", "command="],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode != 0:
            return False
        for line in res.stdout.splitlines():
            if needle in line:
                return True
        return False
    except Exception:
        return False


def _extract_entry_download_and_sha(entry: dict[str, Any]) -> tuple[str, str]:
    dl_url = str(
        entry.get("macosArm64DmgUrl")
        or entry.get("macosDmgUrl")
        or entry.get("downloadUrl")
        or ""
    ).strip()
    expected_sha = str(
        entry.get("macosArm64Sha256")
        or entry.get("sha256")
        or ""
    ).strip()
    return dl_url, expected_sha


def is_safe_download_url(raw: str, *, allow_github: bool = True) -> bool:
    if not isinstance(raw, str):
        return False
    clean = raw.strip()
    if not clean or len(clean) > 512 or UNSAFE_CHAR_RE.search(clean):
        return False
    low_raw = clean.lower()
    if ".." in clean or "\\" in clean or "%2e" in low_raw or "%2f" in low_raw or "%5c" in low_raw:
        return False
    try:
        parsed = urllib.parse.urlparse(clean)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.username or parsed.password or port is not None:
        return False
    host = (parsed.hostname or "").lower()
    allowed = ALLOWED_HOSTS if allow_github else DIRECT_DOWNLOAD_HOSTS
    if host not in allowed:
        return False
    path = parsed.path or ""
    if host == "github.com":
        return path.startswith("/jjang-ai/abliteratedtools/releases/")
    return True


def fetch_manifest(url: str = MANIFEST_URL, timeout: float = 10.0) -> dict[str, Any]:
    if not is_safe_download_url(url, allow_github=False):
        raise ValueError(f"Refusing untrusted manifest URL: {url}")
    opener = urllib.request.build_opener(SafeAllowlistRedirectHandler(allow_github=False))
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": f"abliterated-tools-cli/{__version__}",
        },
    )
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("Update manifest exceeded 64 KiB safety limit")
    parsed = json.loads(data.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Invalid manifest payload")
    ver = parsed.get("version")
    if not isinstance(ver, str) or not SEMVER_RE.match(ver.strip()):
        raise ValueError("Manifest missing valid semantic version")
    return parsed


def find_installed_app(preferred_dir: Optional[Path] = None) -> Optional[Path]:
    if preferred_dir is not None:
        preferred = preferred_dir / APP_BUNDLE_NAME
        if not preferred.is_symlink() and preferred.is_dir():
            return preferred

    # Inspect both ~/Applications (default install dir) and /Applications; pick highest SemVer
    # (preferring ~/Applications on ties so CLI upgrades are never shadowed by an older /Applications copy).
    candidates = [
        Path.home() / "Applications" / APP_BUNDLE_NAME,
        Path("/Applications") / APP_BUNDLE_NAME,
    ]
    best_path: Optional[Path] = None
    best_ver: Optional[str] = None
    for path in candidates:
        if path.is_symlink() or not path.is_dir():
            continue
        ver = read_installed_app_version(path)
        if best_path is None:
            best_path = path
            best_ver = ver
            continue
        if ver is not None and (best_ver is None or compare_semver(ver, best_ver) > 0):
            best_path = path
            best_ver = ver
    return best_path


def read_installed_app_version(app_path: Path) -> Optional[str]:
    if app_path.is_symlink() or not app_path.is_dir():
        return None
    info_plist = app_path / "Contents" / "Info.plist"
    if info_plist.is_symlink() or not info_plist.is_file():
        return None
    try:
        with info_plist.open("rb") as f:
            plist = plistlib.load(f)
    except Exception:
        return None
    ver = plist.get("CFBundleShortVersionString")
    if isinstance(ver, str):
        clean = ver.strip().lstrip("v")
        if SEMVER_RE.match(clean):
            return clean
    return None


def _parse_semver(raw: str) -> tuple[int, int, int, tuple[tuple[int, int | str], ...]]:
    clean = raw.strip().lstrip("v")
    if not SEMVER_RE.match(clean):
        raise ValueError(f"Invalid semantic version: {raw!r}")
    core, _, pre = clean.partition("-")
    major, minor, patch = (int(part) for part in core.split("."))
    if not pre:
        return (major, minor, patch, ())
    pre_parts: list[tuple[int, int | str]] = []
    for ident in pre.split("."):
        if ident.isdigit():
            pre_parts.append((0, int(ident)))
        else:
            pre_parts.append((1, ident.lower()))
    return (major, minor, patch, tuple(pre_parts))


def compare_semver(a: str, b: str) -> int:
    """Return -1 if a < b, 0 if a == b, 1 if a > b per SemVer 2.0.0."""
    am, an, ap, apre = _parse_semver(a)
    bm, bn, bp, bpre = _parse_semver(b)
    if (am, an, ap) != (bm, bn, bp):
        return -1 if (am, an, ap) < (bm, bn, bp) else 1
    if apre == bpre:
        return 0
    if not apre:
        return 1
    if not bpre:
        return -1
    for left, right in zip(apre, bpre):
        if left != right:
            return -1 if left < right else 1
    return -1 if len(apre) < len(bpre) else 1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def download_verified_dmg(url: str, expected_sha256: str, dest: Path) -> Path:
    # Verified binary downloads must originate strictly from abliterated.tools (with bounded allowlisted redirects)
    if not is_safe_download_url(url, allow_github=False):
        raise ValueError(f"Blocked untrusted or redirect-only download URL: {url}")
    if not SHA256_RE.match(expected_sha256.strip()):
        raise ValueError("Release manifest missing valid SHA-256 checksum; refusing unverified download")

    opener = urllib.request.build_opener(SafeAllowlistRedirectHandler(allow_github=False))
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"abliterated-tools-cli/{__version__}"},
    )
    total = 0
    h = hashlib.sha256()
    try:
        with opener.open(req, timeout=60.0) as resp, dest.open("wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DMG_BYTES:
                    raise ValueError("Downloaded DMG exceeded 256 MiB safety cap")
                out.write(chunk)
                h.update(chunk)
        actual = h.hexdigest().lower()
        if actual != expected_sha256.strip().lower():
            raise ValueError(f"SHA-256 mismatch! Expected {expected_sha256.lower()}, got {actual}")
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return dest


def verify_app_bundle_identity(app_path: Path) -> None:
    if app_path.is_symlink() or not app_path.is_dir():
        raise RuntimeError(f"Refusing non-directory or symlinked app bundle: {app_path}")
    info_plist = app_path / "Contents" / "Info.plist"
    if info_plist.is_symlink() or not info_plist.is_file():
        raise RuntimeError("Mounted app bundle missing Contents/Info.plist")
    with info_plist.open("rb") as f:
        plist = plistlib.load(f)
    bundle_id = plist.get("CFBundleIdentifier")
    if bundle_id != EXPECTED_BUNDLE_ID:
        raise RuntimeError(
            f"Bundle identifier mismatch: expected '{EXPECTED_BUNDLE_ID}', got '{bundle_id}'"
        )


def install_macos(
    target_dir: Optional[Path] = None, force: bool = False, beta: bool = False
) -> Path:
    if platform.system() != "Darwin":
        raise RuntimeError(
            "Native macOS .dmg installation is supported on macOS Apple Silicon. "
            "Windows builds are coming soon — see https://abliterated.tools"
        )
    if not _is_apple_silicon():
        raise RuntimeError("abliterated.tools currently targets Apple Silicon (arm64) Macs.")

    manifest = fetch_manifest()
    entry = manifest
    if beta:
        beta_entry = manifest.get("beta")
        if isinstance(beta_entry, dict) and isinstance(beta_entry.get("version"), str) and SEMVER_RE.match(beta_entry["version"].strip()):
            if compare_semver(beta_entry["version"], manifest["version"]) > 0:
                entry = beta_entry
    ver = str(entry["version"]).strip().lstrip("v")
    dl_url, expected_sha = _extract_entry_download_and_sha(entry)

    # When --dir is omitted and an existing installation is writable (e.g. /Applications via Homebrew),
    # upgrade it in place rather than creating a split-brain second copy in ~/Applications.
    explicit_dir = target_dir is not None
    if target_dir is None:
        detected = find_installed_app()
        if detected is not None and detected.parent.exists():
            import os
            if os.access(detected.parent, os.W_OK):
                target_dir = detected.parent
            else:
                target_dir = Path.home() / "Applications"
        else:
            target_dir = Path.home() / "Applications"

    dest_app = target_dir / APP_BUNDLE_NAME
    if dest_app.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlink at {dest_app}")
    existing_app = (
        (dest_app if dest_app.exists() else None)
        if explicit_dir
        else (dest_app if dest_app.exists() else find_installed_app())
    )
    if existing_app is not None and not force:
        installed_ver = read_installed_app_version(existing_app)
        if installed_ver is not None and compare_semver(installed_ver, ver) >= 0:
            print(
                f"abliterated.tools v{installed_ver} is already up to date at {existing_app} "
                f"(pass --force to reinstall v{ver})."
            )
            return existing_app
        if installed_ver is not None:
            print(f"Upgrading abliterated.tools v{installed_ver} -> v{ver} at {dest_app}...")
        elif existing_app == dest_app:
            print(
                f"abliterated.tools is already installed at {dest_app} "
                f"(pass --force to reinstall v{ver})."
            )
            return dest_app

    if dest_app.exists() and _is_app_bundle_running(dest_app):
        raise RuntimeError(
            f"abliterated.tools is currently running from {dest_app}. "
            "Please quit the app first and re-run `abliterated-tools upgrade`."
        )

    print(f"Downloading abliterated.tools v{ver} (Apple Notarized macOS arm64 DMG)...")
    with tempfile.TemporaryDirectory(prefix="abliterated-install-") as tmp:
        tmp_path = Path(tmp)
        dmg_path = tmp_path / f"abliterated.tools-{ver}-arm64.dmg"
        mnt_dir = tmp_path / "mnt"
        mnt_dir.mkdir(mode=0o700)

        download_verified_dmg(dl_url, expected_sha, dmg_path)
        print(f"SHA-256 verified ({expected_sha[:16]}...). Mounting DMG...")

        subprocess.run(
            ["/usr/bin/hdiutil", "attach", str(dmg_path), "-nobrowse", "-readonly", "-mountpoint", str(mnt_dir)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        staging_dir: Optional[Path] = None
        try:
            src_app = mnt_dir / APP_BUNDLE_NAME
            verify_app_bundle_identity(src_app)
            subprocess.run(
                ["/usr/bin/codesign", "--verify", "--deep", "--strict", str(src_app)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            spctl_res = subprocess.run(
                ["/usr/sbin/spctl", "--assess", "--type", "exec", str(src_app)],
                capture_output=True,
                text=True,
                check=False,
            )
            if spctl_res.returncode == 3 and "assessments disabled" in (spctl_res.stderr or "").lower():
                print("note: macOS Gatekeeper assessments are disabled on this host; codesign & SHA-256 verified.")
            elif spctl_res.returncode != 0:
                raise RuntimeError(
                    f"Gatekeeper spctl assessment failed (exit {spctl_res.returncode}): "
                    f"{(spctl_res.stderr or spctl_res.stdout or '').strip()}"
                )
            target_dir.mkdir(parents=True, exist_ok=True)
            staging_dir = Path(tempfile.mkdtemp(prefix=f".{APP_BUNDLE_NAME}.staging-", dir=str(target_dir)))
            staged_app = staging_dir / APP_BUNDLE_NAME
            backup_app = staging_dir / f"backup-{APP_BUNDLE_NAME}"
            subprocess.run(["/usr/bin/ditto", str(src_app), str(staged_app)], check=True)

            moved_existing = False
            try:
                if dest_app.is_symlink():
                    raise RuntimeError(f"Refusing to overwrite symlink at {dest_app}")
                if dest_app.exists():
                    dest_app.rename(backup_app)
                    moved_existing = True
                staged_app.rename(dest_app)
            except BaseException:
                if moved_existing and backup_app.exists() and not dest_app.exists():
                    backup_app.rename(dest_app)
                raise
        finally:
            if staging_dir is not None:
                shutil.rmtree(staging_dir, ignore_errors=True)
            subprocess.run(
                ["/usr/bin/hdiutil", "detach", str(mnt_dir), "-force"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    print(f"Installed abliterated.tools v{ver} to {dest_app}")
    for other_dir in (Path("/Applications"), Path.home() / "Applications"):
        other_app = other_dir / APP_BUNDLE_NAME
        try:
            if other_app.resolve() == dest_app.resolve():
                continue
        except OSError:
            continue
        if not other_app.is_symlink() and other_app.is_dir():
            other_ver = read_installed_app_version(other_app)
            if other_ver is None or compare_semver(other_ver, ver) < 0:
                print(
                    f"note: an older copy remains at {other_app} (v{other_ver or 'unknown'}); "
                    f"`abliterated-tools` will prefer the newer v{ver} installation."
                )
    return dest_app


def cmd_check(include_beta: bool = False) -> int:
    manifest = fetch_manifest()
    ver = str(manifest["version"]).strip().lstrip("v")
    published = manifest.get("publishedAt") or ""
    beta_entry = manifest.get("beta")
    beta_ver = (
        str(beta_entry["version"]).strip().lstrip("v")
        if isinstance(beta_entry, dict)
        and isinstance(beta_entry.get("version"), str)
        and SEMVER_RE.match(beta_entry["version"].strip())
        else None
    )
    use_beta = bool(include_beta and beta_ver and compare_semver(beta_ver, ver) > 0)
    active_entry = beta_entry if (use_beta and isinstance(beta_entry, dict)) else manifest
    dl_raw, active_sha = _extract_entry_download_and_sha(active_entry)
    dl = dl_raw or "https://abliterated.tools/#platforms"
    installed_app = find_installed_app() if platform.system() == "Darwin" else None
    installed_ver = read_installed_app_version(installed_app) if installed_app is not None else None
    print(f"Latest release: v{ver}" + (f" ({published})" if published else ""))
    if beta_ver and compare_semver(beta_ver, ver) > 0:
        beta_pub = beta_entry.get("publishedAt") or ""
        print(f"Latest beta:    v{beta_ver}" + (f" ({beta_pub})" if beta_pub else "") + " (install with `--beta`)")
    target_ver = beta_ver if use_beta and beta_ver else ver
    if installed_app is not None and installed_ver is not None:
        if compare_semver(installed_ver, target_ver) >= 0:
            status = "up to date"
        else:
            flag = " --beta" if target_ver == beta_ver and target_ver != ver else ""
            status = f"update available -> v{target_ver} (run `abliterated-tools upgrade{flag}`)"
        print(f"Installed:      v{installed_ver} at {installed_app} ({status})")
    elif installed_app is not None:
        print(f"Installed:      {installed_app}")
    else:
        print("Installed:      not found in /Applications or ~/Applications")
    print(f"Download:       {dl}")
    if active_sha:
        print(f"SHA-256:        {active_sha}")
    if manifest.get("homebrew"):
        print(f"Homebrew:       {manifest['homebrew']}")
    return 0


def cmd_launch(workspace: Optional[str]) -> int:
    if platform.system() != "Darwin":
        raise RuntimeError(
            "Launching abliterated.tools.app via CLI is currently supported on macOS Apple Silicon. "
            "Windows builds are coming soon — see https://abliterated.tools/#platforms"
        )
    app = find_installed_app()
    if app is None:
        print("abliterated.tools.app is not installed yet. Run `abliterated-tools install` or:")
        print("  brew install --cask jjang-ai/abliterated/abliterated-tools")
        return 1
    args = ["/usr/bin/open", "-a", str(app)]
    if workspace:
        ws_path = Path(workspace).expanduser().resolve()
        if not ws_path.exists():
            raise RuntimeError(f"Workspace path does not exist: {ws_path}")
        if ws_path.is_file():
            ws_path = ws_path.parent
        if not ws_path.is_dir():
            raise RuntimeError(f"Workspace path must be a directory or file: {ws_path}")
        # Pass the directory directly so macOS LaunchServices dispatches public.folder via
        # CFBundleDocumentTypes -> RunEvent::Opened for BOTH cold and already-running warm launches.
        args.append(str(ws_path))
    subprocess.run(args, check=True)
    return 0


KNOWN_SUBCOMMANDS = frozenset({"install", "upgrade", "update", "check", "open"})


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="abliterated-tools",
        description="Verified CLI installer & launcher for abliterated.tools",
        epilog="Shorthand: `abliterated-tools <path>` (e.g. `abliterated-tools .`) opens that workspace directly.",
    )
    parser.add_argument("--version", action="version", version=f"abliterated-tools {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_install = sub.add_parser(
        "install",
        aliases=["upgrade", "update"],
        help="Download, SHA-256 verify, and install/upgrade abliterated.tools.app",
    )
    p_install.add_argument(
        "--dir",
        default=None,
        help="Destination Applications directory (default: existing writable install dir, or ~/Applications)",
    )
    p_install.add_argument("--force", action="store_true", help="Reinstall even if already installed")
    p_install.add_argument("--beta", action="store_true", help="Install latest signed beta prerelease if newer than stable")

    p_check = sub.add_parser("check", help="Check latest signed release version from abliterated.tools")
    p_check.add_argument("--beta", action="store_true", help="Compare installed version against beta channel when newer")

    p_open = sub.add_parser("open", help="Launch abliterated.tools (optionally with a workspace path)")
    p_open.add_argument("workspace", nargs="?", default=None)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and not raw_argv[0].startswith("-") and raw_argv[0] not in KNOWN_SUBCOMMANDS:
        raw_argv = ["open", *raw_argv]

    ns = parser.parse_args(raw_argv)
    try:
        if ns.command in ("install", "upgrade", "update"):
            target_dir = Path(ns.dir).expanduser() if ns.dir else None
            install_macos(target_dir, force=bool(ns.force), beta=bool(ns.beta))
            return 0
        if ns.command == "check":
            return cmd_check(include_beta=bool(ns.beta))
        if ns.command == "open":
            return cmd_launch(ns.workspace)
        return cmd_launch(None)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
