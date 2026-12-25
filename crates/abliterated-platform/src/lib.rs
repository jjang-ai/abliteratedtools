// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

static CACHED_OS_LOCALE: OnceLock<Option<String>> = OnceLock::new();
#[cfg(not(test))]
static CACHED_PLATFORM_INFO: OnceLock<PlatformInfo> = OnceLock::new();
#[cfg(not(test))]
static CACHED_PROTECTED_CREDENTIAL_DIRS: OnceLock<Vec<PathBuf>> = OnceLock::new();

/// Win32 process creation flag suppressing flashing `conhost.exe` console windows in GUI builds.
pub const WINDOWS_CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Configures a `std::process::Command` with `CREATE_NO_WINDOW` on Windows (no-op on Unix)
/// so non-interactive child processes never flash black console windows over the desktop GUI.
pub fn configure_no_window_std(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(WINDOWS_CREATE_NO_WINDOW);
    }
    cmd
}

#[derive(Default)]
struct ActiveChildRegistry {
    /// Detached Unix process group leader PIDs (or Windows PIDs) for headless Chrome,
    /// sandbox commands, MCP servers, scanners, and Lab Browser.
    pgids: HashSet<u32>,
    /// Active sandbox container `(runtime_bin, container_name)` entries to force-remove on exit.
    containers: HashMap<String, String>,
}

static ACTIVE_CHILDREN: OnceLock<Mutex<ActiveChildRegistry>> = OnceLock::new();

fn active_children() -> &'static Mutex<ActiveChildRegistry> {
    ACTIVE_CHILDREN.get_or_init(|| Mutex::new(ActiveChildRegistry::default()))
}

/// Registers a detached child process/process-group PID for guaranteed synchronous cleanup on app exit.
pub fn register_active_child_pgid(pid: u32) {
    if pid == 0 {
        return;
    }
    let mut reg = match active_children().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    reg.pgids.insert(pid);
}

/// Unregisters a detached child process/process-group PID once it has exited and been reaped.
pub fn unregister_active_child_pgid(pid: u32) {
    if pid == 0 {
        return;
    }
    let mut reg = match active_children().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    reg.pgids.remove(&pid);
}

/// Registers an active Docker/Podman sandbox container for guaranteed `rm -f` cleanup on app exit.
pub fn register_active_container_name(runtime_bin: &str, container_name: &str) {
    let name = container_name.trim();
    let rt = runtime_bin.trim();
    if name.is_empty() || rt.is_empty() {
        return;
    }
    let mut reg = match active_children().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    reg.containers.insert(name.to_string(), rt.to_string());
}

/// Unregisters a completed Docker/Podman sandbox container.
pub fn unregister_active_container_name(container_name: &str) {
    let name = container_name.trim();
    if name.is_empty() {
        return;
    }
    let mut reg = match active_children().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    reg.containers.remove(name);
}

#[cfg(unix)]
fn is_live_unix_socket(sock: &Path) -> bool {
    if !sock.exists() {
        return false;
    }
    std::os::unix::net::UnixStream::connect(sock).is_ok()
}

#[cfg(unix)]
fn extract_json_string_field(json_text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut cursor = 0usize;
    while let Some(rel) = json_text[cursor..].find(&needle) {
        let after_key = cursor + rel + needle.len();
        let rest = json_text[after_key..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let trimmed_val = after_colon.trim_start();
            if let Some(after_quote) = trimmed_val.strip_prefix('"') {
                let mut out = String::new();
                let mut escaped = false;
                for ch in after_quote.chars() {
                    if escaped {
                        out.push(ch);
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        return Some(out);
                    } else {
                        out.push(ch);
                    }
                }
                return None;
            }
        }
        cursor = after_key;
    }
    None
}

#[cfg(unix)]
fn detect_docker_context_socket(home: &Path) -> Option<PathBuf> {
    let config_dir = std::env::var("DOCKER_CONFIG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".docker"));
    let active_ctx = std::env::var("DOCKER_CONTEXT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let cfg_raw = std::fs::read_to_string(config_dir.join("config.json")).ok()?;
            extract_json_string_field(&cfg_raw, "currentContext")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s != "default")
        })?;
    let meta_root = config_dir.join("contexts").join("meta");
    let entries = std::fs::read_dir(meta_root).ok()?;
    for entry in entries.flatten() {
        let meta_path = entry.path().join("meta.json");
        let Ok(raw) = std::fs::read_to_string(&meta_path) else {
            continue;
        };
        if extract_json_string_field(&raw, "Name").as_deref() == Some(active_ctx.as_str()) {
            if let Some(host) = extract_json_string_field(&raw, "Host") {
                if let Some(sock_path) = host.strip_prefix("unix://") {
                    return Some(PathBuf::from(sock_path));
                }
            }
        }
    }
    None
}

/// Detects the container runtime Unix socket URI (`unix:///...`) for Docker Desktop, OrbStack,
/// Colima, Lima, Rancher Desktop, or rootless Podman when `DOCKER_HOST` is not explicitly set.
/// Probes socket liveness so stale leftover socket files never shadow a running daemon.
pub fn detect_container_socket_host(runtime_bin: &str) -> Option<String> {
    let bin_lower = Path::new(runtime_bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(runtime_bin)
        .to_ascii_lowercase();
    let is_podman = bin_lower.contains("podman");
    let env_order: &[&str] = if is_podman {
        &["CONTAINER_HOST", "PODMAN_HOST", "DOCKER_HOST"]
    } else {
        &["DOCKER_HOST"]
    };
    for var in env_order {
        if let Ok(v) = std::env::var(var) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    #[cfg(unix)]
    {
        let home = PathBuf::from(resolve_home_dir());
        let mut candidates: Vec<PathBuf> = Vec::new();
        if is_podman {
            if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
                candidates.push(PathBuf::from(xdg).join("podman/podman.sock"));
            }
            candidates.push(home.join(".local/share/containers/podman/machine/podman.sock"));
            if let Ok(entries) = std::fs::read_dir(home.join(".local/share/containers/podman/machine")) {
                for e in entries.flatten() {
                    let s = e.path().join("podman.sock");
                    if s.exists() {
                        candidates.push(s);
                    }
                }
            }
            candidates.push(PathBuf::from("/var/run/podman/podman.sock"));
        } else {
            if let Some(ctx_sock) = detect_docker_context_socket(&home) {
                candidates.push(ctx_sock);
            }
            candidates.push(PathBuf::from("/var/run/docker.sock"));
            candidates.push(home.join(".orbstack/run/docker.sock"));
            candidates.push(home.join(".colima/default/docker.sock"));
            candidates.push(home.join(".config/colima/default/docker.sock"));
            for colima_root in [home.join(".colima"), home.join(".config/colima")] {
                if let Ok(entries) = std::fs::read_dir(colima_root) {
                    for e in entries.flatten() {
                        let s = e.path().join("docker.sock");
                        if s.exists() {
                            candidates.push(s);
                        }
                    }
                }
            }
            if let Ok(entries) = std::fs::read_dir(home.join(".lima")) {
                for e in entries.flatten() {
                    let s = e.path().join("sock/docker.sock");
                    if s.exists() {
                        candidates.push(s);
                    }
                }
            }
            candidates.push(home.join(".rd/docker.sock"));
            candidates.push(home.join(".docker/run/docker.sock"));
        }
        // Pass 1: prefer a live socket that accepts connections (avoids dead Colima/OrbStack remnants)
        let mut first_existing: Option<PathBuf> = None;
        for sock in candidates {
            if is_live_unix_socket(&sock) {
                return Some(format!("unix://{}", sock.to_string_lossy()));
            }
            if first_existing.is_none() && sock.exists() {
                first_existing = Some(sock);
            }
        }
        if let Some(sock) = first_existing {
            return Some(format!("unix://{}", sock.to_string_lossy()));
        }
    }
    None
}

/// Returns the container socket environment variable name appropriate for `runtime_bin`
/// (`CONTAINER_HOST` for Podman, `DOCKER_HOST` for Docker/Nerdctl).
pub fn container_socket_env_var(runtime_bin: &str) -> &'static str {
    let bin_lower = Path::new(runtime_bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(runtime_bin)
        .to_ascii_lowercase();
    if bin_lower.contains("podman") {
        "CONTAINER_HOST"
    } else {
        "DOCKER_HOST"
    }
}

/// Strips ANSI/VT100 CSI, OSC, and single-ESC sequences plus `\r` progress-bar overwrites
/// (while preserving `\r\n` newlines) so LLM tool outputs stay clean and token-efficient.
pub fn strip_ansi_escape_sequences(raw: &str) -> String {
    if !raw.contains('\x1b') && !raw.contains('\r') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut cleaned = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                b'[' => {
                    // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                    i += 2;
                    while i < bytes.len() {
                        let b = bytes[i];
                        i += 1;
                        if (0x40..=0x7e).contains(&b) {
                            break;
                        }
                    }
                    continue;
                }
                b']' | b'P' | b'^' | b'_' => {
                    // OSC / DCS / PM / APC: terminated by BEL (0x07) or ST (ESC \)
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                b'(' | b')' | b'*' | b'+' => {
                    i = (i + 3).min(bytes.len());
                    continue;
                }
                _ => {
                    i += 2;
                    continue;
                }
            }
        }
        cleaned.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8_lossy(&cleaned);
    if !text.contains('\r') {
        return text.into_owned();
    }
    // Collapse spinner carriage-returns (`foo\rbar` -> `bar`) while preserving `\r\n` line breaks
    let normalized = text.replace("\r\n", "\n");
    if !normalized.contains('\r') {
        return normalized;
    }
    let mut out = String::with_capacity(normalized.len());
    for (idx, line) in normalized.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some((_, tail)) = line.rsplit_once('\r') {
            out.push_str(tail);
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Synchronously terminates every registered detached child process group and sandbox container.
/// Intended to be called from `tauri::RunEvent::Exit` so no orphaned headless Chrome, MCP server,
/// scanner, or container survives app shutdown.
pub fn kill_all_active_child_processes() {
    let (pgids, containers): (Vec<u32>, Vec<(String, String)>) = {
        let mut reg = match active_children().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        (
            reg.pgids.drain().collect(),
            reg.containers.drain().collect(),
        )
    };
    for pid in pgids {
        #[cfg(unix)]
        if pid > 0 && pid <= i32::MAX as u32 {
            unsafe {
                // Signal both process group and direct PID (covers non-pgid GUI launchers too)
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(tk_bin) = resolve_in_path("taskkill.exe") {
                let mut tk = std::process::Command::new(tk_bin);
                configure_no_window_std(&mut tk);
                let _ = tk
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
    }
    // Run container `rm -f` cleanup with a strict bounded deadline so a hung/exited
    // Docker/Podman daemon can never stall `RunEvent::Exit` or block SQLite WAL checkpointing.
    let container_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut container_children: Vec<std::process::Child> = Vec::with_capacity(containers.len());
    for (name, runtime_bin) in containers {
        let mut cmd = std::process::Command::new(&runtime_bin);
        configure_no_window_std(&mut cmd);
        if let Some(host_uri) = detect_container_socket_host(&runtime_bin) {
            cmd.env(container_socket_env_var(&runtime_bin), host_uri);
        }
        if let Ok(child) = cmd
            .args(["rm", "-f", &name])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            container_children.push(child);
        }
    }
    while !container_children.is_empty() && std::time::Instant::now() < container_deadline {
        container_children.retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_)) | Err(_)));
        if !container_children.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
    for mut child in container_children {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn parse_numeric_version_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

fn is_safe_path_dir_candidate(p: &Path) -> bool {
    if !p.is_absolute() {
        return false;
    }
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(p) {
            if meta.is_dir() {
                let mode = meta.permissions().mode();
                // Refuse world-writable non-sticky directories (e.g. chmod 0777) to block PATH planting
                if (mode & 0o002 != 0) && (mode & 0o1000 == 0) {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(unix)]
fn is_base_unix_system_dir(p: &Path) -> bool {
    matches!(
        p.to_str(),
        Some("/usr/bin" | "/bin" | "/usr/sbin" | "/sbin")
    )
}

/// Builds the canonical deduplicated list of trusted absolute binary directories, hydrating
/// Homebrew, Cargo, Go, Foundry, Solana, Anchor, Bun, Deno, Volta, fnm, NVM, Pyenv, Conda,
/// rbenv, asdf/mise, and Docker/Podman directories that macOS Finder/LaunchServices GUI `.app`
/// launches omit from `$PATH`.
///
/// Ordering guarantees that base OS system directories (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`)
/// come AFTER user-configured and Homebrew/toolchain directories so macOS Finder's minimal
/// `PATH=/usr/bin:/bin:/usr/sbin:/sbin` never shadows Homebrew Python/Git/Bash or pyenv/nvm/cargo.
pub fn augmented_safe_path_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !is_safe_path_dir_candidate(&p) {
            return;
        }
        if !dirs.iter().any(|existing| paths_equal_platform(existing, &p)) {
            dirs.push(p);
        }
    };

    #[cfg(unix)]
    let mut deferred_sys_dirs: Vec<PathBuf> = Vec::new();

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            #[cfg(unix)]
            if is_base_unix_system_dir(&dir) {
                deferred_sys_dirs.push(dir);
                continue;
            }
            push_unique(dir);
        }
    }

    // Explicit env-configured toolchain bin dirs (honored ahead of default locations)
    for (var, suffix) in [
        ("GOBIN", None),
        ("GOPATH", Some("bin")),
        ("CARGO_HOME", Some("bin")),
        ("VOLTA_HOME", Some("bin")),
        ("PNPM_HOME", None),
        ("BUN_INSTALL", Some("bin")),
        ("DENO_INSTALL", Some("bin")),
        ("PYENV_ROOT", Some("shims")),
        ("ASDF_DATA_DIR", Some("shims")),
        ("MISE_DATA_DIR", Some("shims")),
        ("NODENV_ROOT", Some("shims")),
        ("FOUNDRY_DIR", Some("bin")),
        ("PDTM_HOME", Some("go/bin")),
        ("ELAN_HOME", Some("bin")),
        ("SOLANA_HOME", Some("bin")),
        ("AVM_HOME", Some("bin")),
        ("STARKLI_DIR", Some("bin")),
        ("SNFOUNDRY_HOME", Some("bin")),
        ("JAVA_HOME", Some("bin")),
        ("VIRTUAL_ENV", Some("bin")),
        ("CONDA_PREFIX", Some("bin")),
        ("MAMBA_ROOT_PREFIX", Some("condabin")),
        ("POETRY_HOME", Some("bin")),
        ("UV_TOOL_BIN_DIR", None),
        ("XDG_BIN_HOME", None),
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let p = match suffix {
                    Some(sub) => PathBuf::from(trimmed).join(sub),
                    None => PathBuf::from(trimmed),
                };
                push_unique(p);
            }
        }
    }

    #[cfg(unix)]
    {
        let home_str = resolve_home_dir();
        if !home_str.is_empty() && home_str != "." {
            let home = PathBuf::from(&home_str);
            if home.is_absolute() {
                for rel in [
                    ".local/bin",
                    ".cargo/bin",
                    "go/bin",
                    ".pdtm/go/bin",
                    ".foundry/bin",
                    ".local/share/solana/install/active_release/bin",
                    ".avm/bin",
                    ".elan/bin",
                    ".sui/bin",
                    ".aptoscli/bin",
                    ".nargo/bin",
                    ".local/share/scarb-install/bin",
                    ".starkli/bin",
                    ".starknet-foundry/bin",
                    ".snfoundry/bin",
                    ".ghcup/bin",
                    ".cabal/bin",
                    ".heimdall/bin",
                    ".huff/bin",
                    ".bun/bin",
                    ".deno/bin",
                    ".volta/bin",
                    ".fnm/current/bin",
                    "Library/Application Support/fnm/aliases/default/bin",
                    ".local/share/fnm/aliases/default/bin",
                    "Library/pnpm",
                    ".local/share/pnpm",
                    ".npm-global/bin",
                    ".yarn/bin",
                    ".config/yarn/global/node_modules/.bin",
                    ".nodenv/shims",
                    ".pyenv/shims",
                    ".rbenv/shims",
                    ".asdf/shims",
                    ".local/share/mise/shims",
                    ".mise/shims",
                    ".rye/shims",
                    ".pixi/bin",
                    ".poetry/bin",
                    "Library/Application Support/pypoetry/venv/bin",
                    "miniconda3/bin",
                    "anaconda3/bin",
                    "miniforge3/bin",
                    "mambaforge/bin",
                    ".sdkman/candidates/java/current/bin",
                    ".nix-profile/bin",
                    ".orbstack/bin",
                    ".rd/bin",
                ] {
                    push_unique(home.join(rel));
                }

                // NVM: prefer ~/.nvm/alias/default if it resolves to an installed version,
                // otherwise pick highest numeric SemVer (avoiding lexicographic 'v9' > 'v22' bug).
                let nvm_root = std::env::var("NVM_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .unwrap_or_else(|| home.join(".nvm"));
                let nvm_versions = nvm_root.join("versions").join("node");
                if nvm_versions.is_dir() {
                    let mut picked_nvm: Option<PathBuf> = None;
                    if let Ok(default_raw) = std::fs::read_to_string(nvm_root.join("alias/default"))
                    {
                        let mut want = default_raw.trim().to_string();
                        // Follow 1-hop NVM aliases such as `lts/*` -> `alias/lts/*` -> `lts/jod` -> `v22.x.y`
                        for _ in 0..3 {
                            if want.starts_with("lts/") {
                                let lts_name = want.trim_start_matches("lts/");
                                if !lts_name.contains("..") && !lts_name.contains('\\') {
                                    if let Ok(next_raw) = std::fs::read_to_string(nvm_root.join("alias/lts").join(lts_name)) {
                                        let next = next_raw.trim();
                                        if !next.is_empty() {
                                            want = next.to_string();
                                            continue;
                                        }
                                    }
                                }
                            }
                            break;
                        }
                        if !want.is_empty() && !want.contains(['/', '\\', '\0']) {
                            let direct = nvm_versions.join(&want).join("bin");
                            if direct.is_dir() {
                                picked_nvm = Some(direct);
                            } else {
                                let v_pref = format!("v{}", want.trim_start_matches(['v', 'V']));
                                let prefixed = nvm_versions.join(&v_pref).join("bin");
                                if prefixed.is_dir() {
                                    picked_nvm = Some(prefixed);
                                } else if let Ok(want_major) = want.trim_start_matches(['v', 'V']).parse::<u64>() {
                                    // Major-only alias like `20` or `22`: pick highest installed v<major>.*
                                    if let Ok(entries) = std::fs::read_dir(&nvm_versions) {
                                        let mut matches: Vec<((u64, u64, u64), PathBuf)> = entries
                                            .flatten()
                                            .filter_map(|e| {
                                                let bin = e.path().join("bin");
                                                if !bin.is_dir() {
                                                    return None;
                                                }
                                                let ver = parse_numeric_version_tuple(&e.file_name().to_string_lossy())?;
                                                (ver.0 == want_major).then_some((ver, bin))
                                            })
                                            .collect();
                                        matches.sort_by_key(|(ver, _)| *ver);
                                        picked_nvm = matches.pop().map(|(_, p)| p);
                                    }
                                }
                            }
                        }
                    }
                    if picked_nvm.is_none() {
                        if let Ok(entries) = std::fs::read_dir(&nvm_versions) {
                            let mut versions: Vec<((u64, u64, u64), PathBuf)> = entries
                                .flatten()
                                .filter_map(|e| {
                                    let bin = e.path().join("bin");
                                    if !bin.is_dir() {
                                        return None;
                                    }
                                    let name = e.file_name().to_string_lossy().to_string();
                                    let ver = parse_numeric_version_tuple(&name)?;
                                    Some((ver, bin))
                                })
                                .collect();
                            versions.sort_by_key(|(ver, _)| *ver);
                            picked_nvm = versions.pop().map(|(_, p)| p);
                        }
                    }
                    if let Some(nvm_bin) = picked_nvm {
                        push_unique(nvm_bin);
                    }
                }

                // macOS user pip/semgrep/slither installs under ~/Library/Python/<major>.<minor>/bin
                // Sorted numerically descending so Python 3.13 > 3.12 > 3.9.
                #[cfg(target_os = "macos")]
                {
                    let py_lib = home.join("Library").join("Python");
                    if let Ok(entries) = std::fs::read_dir(&py_lib) {
                        let mut py_bins: Vec<((u64, u64, u64), PathBuf)> = entries
                            .flatten()
                            .filter_map(|e| {
                                let bin = e.path().join("bin");
                                if !bin.is_dir() {
                                    return None;
                                }
                                let name = e.file_name().to_string_lossy().to_string();
                                let ver = parse_numeric_version_tuple(&name).unwrap_or((0, 0, 0));
                                Some((ver, bin))
                            })
                            .collect();
                        py_bins.sort_by_key(|(ver, _)| *ver);
                        for (_, b) in py_bins.into_iter().rev() {
                            push_unique(b);
                        }
                    }
                    // Official python.org macOS framework installers (/Library/Frameworks/Python.framework/Versions/*/bin)
                    let sys_py = Path::new("/Library/Frameworks/Python.framework/Versions");
                    if let Ok(entries) = std::fs::read_dir(sys_py) {
                        let mut fw_bins: Vec<((u64, u64, u64), PathBuf)> = entries
                            .flatten()
                            .filter_map(|e| {
                                let bin = e.path().join("bin");
                                if !bin.is_dir() {
                                    return None;
                                }
                                let name = e.file_name().to_string_lossy().to_string();
                                let ver = parse_numeric_version_tuple(&name).unwrap_or((0, 0, 0));
                                Some((ver, bin))
                            })
                            .collect();
                        fw_bins.sort_by_key(|(ver, _)| *ver);
                        for (_, b) in fw_bins.into_iter().rev() {
                            push_unique(b);
                        }
                    }
                }
            }
        }

        // Package manager & container tool directories (prioritized BEFORE base /usr/bin)
        for pkg_dir in [
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/opt/homebrew/opt/python/libexec/bin",
            "/opt/homebrew/opt/ruby/bin",
            "/opt/homebrew/Caskroom/miniconda/base/bin",
            "/opt/anaconda3/bin",
            "/home/linuxbrew/.linuxbrew/bin",
            "/home/linuxbrew/.linuxbrew/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/go/bin",
            "/opt/local/bin",
            "/opt/metasploit-framework/bin",
            "/opt/podman/bin",
            "/Applications/Docker.app/Contents/Resources/bin",
            "/nix/var/nix/profiles/default/bin",
            "/snap/bin",
        ] {
            push_unique(PathBuf::from(pkg_dir));
        }

        // Base OS system directories LAST so Finder's default /usr/bin never shadows Homebrew/pyenv/nvm
        for d in deferred_sys_dirs {
            push_unique(d);
        }
        for sys in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            push_unique(PathBuf::from(sys));
        }
    }

    #[cfg(target_os = "windows")]
    {
        let home_str = resolve_home_dir();
        if !home_str.is_empty() && home_str != "." {
            let home = PathBuf::from(&home_str);
            if home.is_absolute() {
                for rel in [
                    ".cargo\\bin",
                    "go\\bin",
                    ".pdtm\\go\\bin",
                    ".foundry\\bin",
                    ".local\\share\\solana\\install\\active_release\\bin",
                    ".avm\\bin",
                    ".elan\\bin",
                    ".sui\\bin",
                    ".starkli\\bin",
                    ".local\\bin",
                    ".poetry\\bin",
                    ".bun\\bin",
                    ".deno\\bin",
                    ".volta\\bin",
                    "miniconda3\\Scripts",
                    "anaconda3\\Scripts",
                    "scoop\\shims",
                ] {
                    push_unique(home.join(rel));
                }
            }
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                let la = PathBuf::from(&local_app);
                push_unique(la.join("pnpm"));
                push_unique(la.join("mise").join("shims"));
                push_unique(la.join("Microsoft").join("WinGet").join("Links"));
                if let Ok(py_dirs) = std::fs::read_dir(la.join("Programs").join("Python")) {
                    for entry in py_dirs.flatten() {
                        push_unique(entry.path());
                        push_unique(entry.path().join("Scripts"));
                    }
                }
            }
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                let ad = PathBuf::from(&appdata);
                push_unique(ad.join("npm"));
                push_unique(ad.join("nvm"));
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            if !pf.trim().is_empty() {
                let pfb = PathBuf::from(&pf);
                push_unique(pfb.join("Git").join("cmd"));
                push_unique(pfb.join("nodejs"));
                push_unique(pfb.join("Nmap"));
                push_unique(pfb.join("Docker").join("Docker").join("resources").join("bin"));
                push_unique(pfb.join("RedHat").join("Podman"));
            }
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            if !pf86.trim().is_empty() {
                push_unique(PathBuf::from(&pf86).join("Nmap"));
            }
        }
        push_unique(PathBuf::from(r"C:\ProgramData\chocolatey\bin"));
    }

    dirs
}

/// Detects workspace-local virtualenv and Node binary directories (`.venv/bin`, `venv/bin`,
/// `node_modules/.bin`) strictly confined inside `workspace_root` (rejecting symlink escapes).
/// Returned pairs are `(label, canonical_dir)`.
pub fn detect_workspace_local_bins(workspace_root: &Path) -> Vec<(String, PathBuf)> {
    let Ok(canon_ws) = std::fs::canonicalize(workspace_root) else {
        return Vec::new();
    };
    let norm_ws = normalize_path_for_compare(&canon_ws);
    let mut found = Vec::new();
    #[cfg(target_os = "windows")]
    let candidates: &[(&str, &str)] = &[
        (".venv/Scripts", ".venv\\Scripts"),
        ("venv/Scripts", "venv\\Scripts"),
        ("node_modules/.bin", "node_modules\\.bin"),
    ];
    #[cfg(not(target_os = "windows"))]
    let candidates: &[(&str, &str)] = &[
        (".venv/bin", ".venv/bin"),
        ("venv/bin", "venv/bin"),
        ("node_modules/.bin", "node_modules/.bin"),
    ];
    for (label, rel) in candidates {
        let candidate = norm_ws.join(rel);
        if !candidate.is_dir() {
            continue;
        }
        let Ok(canon_dir) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        let norm_dir = normalize_path_for_compare(&canon_dir);
        if path_starts_with_platform(&norm_dir, &norm_ws) && is_safe_path_dir_candidate(&norm_dir) {
            found.push(((*label).to_string(), norm_dir));
        }
    }
    found
}

/// Safely APPENDS (never prepends) workspace-confined `.venv/bin`, `venv/bin`, and
/// `node_modules/.bin` directories to `env["PATH"]` so project-local tools (`pytest`, `ruff`,
/// `uvicorn`, `tsc`, `vitest`, `hardhat`, `slither`) work directly without allowing untrusted
/// workspaces to shadow trusted system/user executables (`sh`, `git`, `curl`, `ls`, `rm`).
fn has_env_key_platform(env: &HashMap<String, String>, key: &str) -> bool {
    #[cfg(windows)]
    {
        env.keys().any(|k| k.eq_ignore_ascii_case(key))
    }
    #[cfg(not(windows))]
    {
        env.contains_key(key)
    }
}

fn get_env_key_platform<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    #[cfg(windows)]
    {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
    #[cfg(not(windows))]
    {
        env.get(key).map(String::as_str)
    }
}

fn set_env_key_platform(env: &mut HashMap<String, String>, key: &str, value: String) {
    #[cfg(windows)]
    {
        env.retain(|k, _| !k.eq_ignore_ascii_case(key));
    }
    env.insert(key.to_string(), value);
}

fn remove_env_key_platform(env: &mut HashMap<String, String>, key: &str) {
    #[cfg(windows)]
    {
        env.retain(|k, _| !k.eq_ignore_ascii_case(key));
    }
    #[cfg(not(windows))]
    {
        env.remove(key);
    }
}

pub fn append_workspace_local_bins_to_env(env: &mut HashMap<String, String>, workspace_root: &Path) {
    let ws_local_bins = detect_workspace_local_bins(workspace_root);
    if ws_local_bins.is_empty() {
        return;
    }
    let mut path_entries: Vec<PathBuf> = get_env_key_platform(env, "PATH")
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();
    for (label, bin_dir) in &ws_local_bins {
        if !path_entries
            .iter()
            .any(|existing| paths_equal_platform(existing, bin_dir))
        {
            path_entries.push(bin_dir.clone());
        }
        if !has_env_key_platform(env, "VIRTUAL_ENV")
            && (*label == ".venv/bin" || *label == "venv/bin" || *label == ".venv/Scripts" || *label == "venv/Scripts")
        {
            if let Some(venv_root) = bin_dir.parent() {
                set_env_key_platform(env, "VIRTUAL_ENV", venv_root.to_string_lossy().to_string());
            }
        }
    }
    if let Ok(joined) = std::env::join_paths(&path_entries) {
        set_env_key_platform(env, "PATH", joined.to_string_lossy().to_string());
    }
}

/// Joins `augmented_safe_path_dirs()` using the platform path separator (`:` on Unix, `;` on Windows),
/// keeping only existing directories (plus standard system directories) so child shells remain lean.
pub fn augmented_safe_path() -> String {
    let dirs: Vec<PathBuf> = augmented_safe_path_dirs()
        .into_iter()
        .filter(|d| d.is_dir())
        .collect();
    std::env::join_paths(&dirs)
        .map(|os| os.to_string_lossy().to_string())
        .unwrap_or_else(|_| std::env::var("PATH").unwrap_or_default())
}

const MAX_SECURITY_SYMLINK_HOPS: u8 = 40;

static PERM_PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemCheckItem {
    pub id: String,
    pub label: String,
    pub category: String,
    pub status: String,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemPermissionsReport {
    pub os: String,
    pub arch: String,
    pub is_macos: bool,
    pub default_shell: String,
    pub app_data_dir: String,
    pub checks: Vec<SystemCheckItem>,
    pub macos_guidance: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
    pub default_shell: String,
    pub home_dir: String,
    pub app_data_dir: String,
    pub is_macos: bool,
    pub os_locale: Option<String>,
}

/// Parses a colon-separated locale candidate string (e.g. `C:ja_JP.UTF-8:en_US`), skipping empty,
/// `C`, `POSIX`, and `C.*` entries and returning the first valid normalized BCP-47 tag.
pub fn parse_locale_candidate_list(raw: &str) -> Option<String> {
    for entry in raw.split(':') {
        let trimmed = entry.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("C")
            || trimmed.eq_ignore_ascii_case("POSIX")
            || trimmed.to_ascii_uppercase().starts_with("C.")
        {
            continue;
        }
        let base = trimmed
            .split(['.', '@'])
            .next()
            .unwrap_or(trimmed)
            .trim()
            .replace('_', "-");
        if !base.is_empty()
            && base.len() <= 32
            && !base.eq_ignore_ascii_case("C")
            && !base.eq_ignore_ascii_case("POSIX")
            && base.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Some(base);
        }
    }
    None
}

/// Parses macOS `defaults read -g AppleLanguages` plist output (e.g. `(\n    "ko-US",\n    "en-US"\n)`)
/// and returns the first valid normalized BCP-47 language tag.
pub fn parse_apple_languages_plist(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line
            .trim()
            .trim_matches(|c| matches!(c, '(' | ')' | ',' | '"' | '\'' | ';'))
            .trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(found) = parse_locale_candidate_list(trimmed) {
            return Some(found);
        }
    }
    None
}

/// Detects the user's preferred OS locale (`LC_ALL`/`LC_MESSAGES`/`LANG`/`LANGUAGE`,
/// macOS `AppleLanguages` preferred UI language list, or `AppleLocale`)
/// safely without shell expansion, cached once per process via `OnceLock`.
pub fn detect_os_locale() -> Option<String> {
    CACHED_OS_LOCALE
        .get_or_init(|| {
            for var in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
                if let Ok(raw) = std::env::var(var) {
                    if let Some(found) = parse_locale_candidate_list(&raw) {
                        return Some(found);
                    }
                }
            }

            #[cfg(target_os = "macos")]
            {
                if let Ok(out) = std::process::Command::new("/usr/bin/defaults")
                    .args(["read", "-g", "AppleLanguages"])
                    .output()
                {
                    if out.status.success() {
                        let raw = String::from_utf8_lossy(&out.stdout);
                        if let Some(found) = parse_apple_languages_plist(&raw) {
                            return Some(found);
                        }
                    }
                }
                if let Ok(out) = std::process::Command::new("/usr/bin/defaults")
                    .args(["read", "-g", "AppleLocale"])
                    .output()
                {
                    if out.status.success() {
                        let raw = String::from_utf8_lossy(&out.stdout);
                        if let Some(found) = parse_locale_candidate_list(&raw) {
                            return Some(found);
                        }
                    }
                }
            }

            #[cfg(target_os = "windows")]
            if let Some(reg_bin) = resolve_in_path("reg.exe") {
                let mut reg_cmd = std::process::Command::new(reg_bin);
                configure_no_window_std(&mut reg_cmd);
                if let Ok(out) = reg_cmd
                    .args([
                        "query",
                        r"HKCU\Control Panel\International",
                        "/v",
                        "LocaleName",
                    ])
                    .output()
                {
                    if out.status.success() {
                        let raw = String::from_utf8_lossy(&out.stdout);
                        for line in raw.lines() {
                            if line.contains("LocaleName") {
                                if let Some(val) = line.split_whitespace().last() {
                                    if let Some(found) = parse_locale_candidate_list(val) {
                                        return Some(found);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            None
        })
        .clone()
}

/// Resolves the user's home directory with platform-native precedence
/// (`USERPROFILE` before `HOME` on Windows to avoid Git Bash `/c/Users/...` corruption).
pub fn resolve_home_dir() -> String {
    if cfg!(target_os = "windows") {
        std::env::var("USERPROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| ".".to_string())
    } else {
        std::env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| ".".to_string())
    }
}

/// Returns cross-platform host details. macOS-first, with explicit Windows parity paths.
/// Cached per process in non-test builds so hot-path checks never re-scan `$PATH` or spawn OS tools.
pub fn platform_info() -> PlatformInfo {
    #[cfg(not(test))]
    {
        CACHED_PLATFORM_INFO.get_or_init(compute_platform_info).clone()
    }
    #[cfg(test)]
    {
        compute_platform_info()
    }
}

fn compute_platform_info() -> PlatformInfo {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let is_macos = cfg!(target_os = "macos");

    let default_shell = if cfg!(target_os = "windows") {
        resolve_windows_shell()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "powershell.exe".to_string())
    } else if cfg!(target_os = "macos") {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".to_string())
    } else {
        std::env::var("SHELL").unwrap_or_else(|_| {
            resolve_in_path("/bin/bash")
                .or_else(|| resolve_in_path("/bin/sh"))
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "/bin/sh".to_string())
        })
    };

    let home_dir = resolve_home_dir();

    let app_data_dir = app_data_path(&home_dir).to_string_lossy().to_string();
    let os_locale = detect_os_locale();

    PlatformInfo {
        os,
        arch,
        default_shell,
        home_dir,
        app_data_dir,
        is_macos,
        os_locale,
    }
}

pub fn app_data_path(home: &str) -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("abliterated.tools")
    } else if cfg!(target_os = "windows") {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(home))
            .join("abliterated.tools")
    } else {
        PathBuf::from(home).join(".config").join("abliterated.tools")
    }
}

/// Anti-reverse-compromise defense: builds a strict allowlist-scrubbed environment for
/// agent/worker shells so API keys, SSH agent sockets, DB URLs, and cloud creds never leak.
pub fn scrubbed_worker_env(scrub_secrets: bool) -> HashMap<String, String> {
    let safe_allowlist = [
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "COLORTERM",
        "NO_COLOR",
        "LANG",
        "TMPDIR",
        "TEMP",
        "TMP",
        "PWD",
        "SHLVL",
        "EDITOR",
        "VISUAL",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        // Safe non-secret developer toolchain & proxy vars (virtualenvs, Rust, Go, Java, Node, Python, C/C++, CA bundles)
        "VIRTUAL_ENV",
        "VIRTUAL_ENV_PROMPT",
        "CONDA_PREFIX",
        "CONDA_DEFAULT_ENV",
        "CONDA_EXE",
        "MAMBA_ROOT_PREFIX",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "GOPATH",
        "GOBIN",
        "GOROOT",
        "GOMODCACHE",
        "HOMEBREW_PREFIX",
        "HOMEBREW_CELLAR",
        "HOMEBREW_REPOSITORY",
        "PYENV_ROOT",
        "VOLTA_HOME",
        "NVM_DIR",
        "NODENV_ROOT",
        "FNM_DIR",
        "PNPM_HOME",
        "COREPACK_HOME",
        "BUN_INSTALL",
        "DENO_INSTALL",
        "ASDF_DATA_DIR",
        "MISE_DATA_DIR",
        "FOUNDRY_DIR",
        "FOUNDRY_PROFILE",
        "SOLC_VERSION",
        "ELAN_HOME",
        "SOLANA_HOME",
        "AVM_HOME",
        "PDTM_HOME",
        "NUCLEI_TEMPLATES_PATH",
        "PLAYWRIGHT_BROWSERS_PATH",
        "POETRY_HOME",
        "XDG_BIN_HOME",
        "UV_CACHE_DIR",
        "UV_TOOL_BIN_DIR",
        "UV_PYTHON_INSTALL_DIR",
        "SDKMAN_DIR",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "JAVA_HOME",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "PIP_CACHE_DIR",
        "CC",
        "CXX",
        "CFLAGS",
        "CXXFLAGS",
        "LDFLAGS",
        "PKG_CONFIG_PATH",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        // Windows standard runtime vars
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "LOCALAPPDATA",
        "APPDATA",
    ];

    let mut env = HashMap::new();
    for (k, v) in std::env::vars() {
        if scrub_secrets {
            let upper = k.to_uppercase();
            let allowed = safe_allowlist.iter().any(|&a| upper == a) || upper.starts_with("LC_");
            if !allowed {
                continue;
            }
            // Strip proxy env vars that contain embedded userinfo credentials (user:pass@host)
            if matches!(upper.as_str(), "HTTP_PROXY" | "HTTPS_PROXY") && v.contains('@') {
                continue;
            }
        }
        env.insert(k, v);
    }

    let hydrated_path = augmented_safe_path();
    if !hydrated_path.is_empty() {
        set_env_key_platform(&mut env, "PATH", hydrated_path);
    }
    // Hydrate container runtime socket only for non-scrubbed interactive user shells;
    // scrubbed agent workers never inherit host Docker/Podman daemon access (`sandbox_exec` hydrates explicitly).
    if !scrub_secrets {
        if !has_env_key_platform(&env, "DOCKER_HOST") {
            if let Some(sock_uri) = detect_container_socket_host("docker") {
                set_env_key_platform(&mut env, "DOCKER_HOST", sock_uri);
            }
        }
        if !has_env_key_platform(&env, "CONTAINER_HOST") && !has_env_key_platform(&env, "PODMAN_HOST") {
            if let Some(pod_uri) = detect_container_socket_host("podman") {
                set_env_key_platform(&mut env, "CONTAINER_HOST", pod_uri);
            }
        }
    }
    // macOS Finder/LaunchServices omits LANG, causing Python Click/Semgrep/Slither/sed UTF-8 crashes
    #[cfg(unix)]
    if !env.contains_key("LANG") && !env.contains_key("LC_ALL") {
        env.insert("LANG".to_string(), "en_US.UTF-8".to_string());
    }
    if !has_env_key_platform(&env, "TERM") {
        set_env_key_platform(&mut env, "TERM", "xterm-256color".to_string());
    }
    if !has_env_key_platform(&env, "COLORTERM") {
        set_env_key_platform(&mut env, "COLORTERM", "truecolor".to_string());
    }
    set_env_key_platform(&mut env, "ABLITERATED_TOOLS_SHELL", "1".to_string());
    env
}

/// Non-TTY variant of `scrubbed_worker_env` for headless agent tools (`pty_exec`, `sandbox_exec`)
/// that disables ANSI color noise and interactive pagers/prompts while keeping toolchain paths & UTF-8 intact.
pub fn scrubbed_non_tty_worker_env(scrub_secrets: bool) -> HashMap<String, String> {
    let mut env = scrubbed_worker_env(scrub_secrets);
    set_env_key_platform(&mut env, "TERM", "dumb".to_string());
    remove_env_key_platform(&mut env, "COLORTERM");
    set_env_key_platform(&mut env, "NO_COLOR", "1".to_string());
    set_env_key_platform(&mut env, "CLICOLOR", "0".to_string());
    set_env_key_platform(&mut env, "PAGER", "cat".to_string());
    set_env_key_platform(&mut env, "GIT_PAGER", "cat".to_string());
    set_env_key_platform(&mut env, "MANPAGER", "cat".to_string());
    set_env_key_platform(&mut env, "SYSTEMD_PAGER", "cat".to_string());
    set_env_key_platform(&mut env, "AWS_PAGER", String::new());
    set_env_key_platform(&mut env, "GIT_TERMINAL_PROMPT", "0".to_string());
    set_env_key_platform(&mut env, "GCM_INTERACTIVE", "never".to_string());
    set_env_key_platform(&mut env, "GIT_ASKPASS", String::new());
    set_env_key_platform(&mut env, "SSH_ASKPASS", String::new());
    set_env_key_platform(&mut env, "CI", "1".to_string());
    set_env_key_platform(&mut env, "PIP_NO_INPUT", "1".to_string());
    set_env_key_platform(&mut env, "NPM_CONFIG_YES", "true".to_string());
    set_env_key_platform(&mut env, "DEBIAN_FRONTEND", "noninteractive".to_string());
    set_env_key_platform(&mut env, "GH_PROMPT_DISABLED", "1".to_string());
    set_env_key_platform(&mut env, "HOMEBREW_NO_AUTO_UPDATE", "1".to_string());
    set_env_key_platform(&mut env, "COREPACK_ENABLE_DOWNLOAD_PROMPT", "0".to_string());
    set_env_key_platform(&mut env, "PYTHONUTF8", "1".to_string());
    set_env_key_platform(&mut env, "PYTHONIOENCODING", "utf-8".to_string());
    env
}

/// Unified Windows shell discovery (`pwsh` -> `powershell` -> `COMSPEC` -> `cmd.exe`).
pub fn resolve_windows_shell() -> Option<PathBuf> {
    resolve_in_path("pwsh")
        .or_else(|| resolve_in_path("pwsh.exe"))
        .or_else(|| resolve_in_path("powershell"))
        .or_else(|| resolve_in_path("powershell.exe"))
        .or_else(|| {
            std::env::var("COMSPEC")
                .ok()
                .and_then(|c| resolve_in_path(&c))
        })
        .or_else(|| resolve_in_path("cmd.exe"))
}

/// Checks whether a single filename component is a reserved Windows DOS device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, with or without extensions/trailing dots).
pub fn is_windows_reserved_device_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    // Win32 strips trailing spaces before the first '.' or NTFS ADS ':' (e.g. "CON .txt", "CON:stream").
    let stem = trimmed
        .split(['.', ':'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Rejects Win32 reserved DOS device filenames (`CON`, `NUL`, `AUX`, `PRN`, `COM1-9`, `LPT1-9`)
/// and (on Windows) trailing dots/spaces in normal path components that silently alias files or hang I/O.
pub fn validate_no_reserved_device_components(path: &Path) -> Result<(), String> {
    for comp in path.components() {
        if let std::path::Component::Normal(os) = comp {
            let s = os.to_string_lossy();
            if is_windows_reserved_device_name(&s) {
                return Err(format!(
                    "Refusing reserved Windows device filename component: '{s}'"
                ));
            }
            #[cfg(windows)]
            if s.ends_with('.') || s.ends_with(' ') {
                return Err(format!(
                    "Refusing Windows path component with trailing dot or space: '{s}'"
                ));
            }
        }
    }
    Ok(())
}

static ATOMIC_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Cross-platform atomic file replacement (`fs::rename` on Unix; symlink-checked backup-swap on Windows).
pub fn replace_file_atomically(tmp_path: &Path, target_path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(target_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Refusing to overwrite symlink or non-regular file",
                    ));
                }
                let seq = ATOMIC_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let bak_name = format!(
                    ".{}.abliterated.bak.{}.{nonce}.{seq}",
                    target_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file"),
                    std::process::id()
                );
                let bak_path = target_path
                    .parent()
                    .map(|p| p.join(&bak_name))
                    .unwrap_or_else(|| PathBuf::from(&bak_name));
                std::fs::rename(target_path, &bak_path)?;
                match std::fs::rename(tmp_path, target_path) {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&bak_path);
                        Ok(())
                    }
                    Err(e) => {
                        let _ = std::fs::rename(&bak_path, target_path);
                        Err(e)
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::rename(tmp_path, target_path)
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(tmp_path, target_path)
    }
}

/// Atomically writes a private file (`0600` on Unix, unique PID/nonce tmp name, `sync_all`,
/// symlink-refusing replacement on Windows & Unix).
pub fn write_private_file_atomically(target_path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = target_path
        .parent()
        .ok_or_else(|| "Target file path has no parent directory".to_string())?;
    ensure_private_dir(parent, "private config directory")?;
    if let Ok(meta) = std::fs::symlink_metadata(target_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("Refusing to overwrite symlink or non-regular file".to_string());
        }
    }
    let seq = ATOMIC_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data");
    let tmp_path = parent.join(format!(
        ".{fname}.{}.{nonce}.{seq}.tmp",
        std::process::id()
    ));

    let write_res: std::io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        replace_file_atomically(&tmp_path, target_path)
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed writing private file: {e}"));
    }
    Ok(())
}

/// Strips Windows verbatim (`\\?\`, `//?/`, `\\?\UNC\`, `//?/UNC/`) and Win32 device-namespace
/// (`\\.\`, `//./`, `\\.\UNC\`, `//./UNC/`) prefixes case-insensitively so canonical and lexical
/// paths compare consistently across platforms.
pub fn normalize_path_for_compare(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.len() >= 8 {
        if bytes[..8].eq_ignore_ascii_case(br"\\?\UNC\")
            || bytes[..8].eq_ignore_ascii_case(br"\\.\UNC\")
        {
            return PathBuf::from(format!(r"\\{}", &raw[8..]));
        }
        if bytes[..8].eq_ignore_ascii_case(b"//?/UNC/")
            || bytes[..8].eq_ignore_ascii_case(b"//./UNC/")
        {
            return PathBuf::from(format!("//{}", &raw[8..]));
        }
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\").or_else(|| raw.strip_prefix(r"\\.\")) {
        return PathBuf::from(rest);
    }
    if let Some(rest) = raw.strip_prefix("//?/").or_else(|| raw.strip_prefix("//./")) {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// Resolves a path for security checks even when the leaf (or intermediate directories) do not
/// exist yet, or when the leaf is a dangling symlink pointing into a protected directory.
/// Returns `Err(...)` if a symlink cycle or excessive (>40-hop) symlink chain is encountered so
/// security predicates can fail closed.
pub fn try_resolve_path_for_security_check(path: &Path) -> Result<PathBuf, &'static str> {
    let mut visited = HashSet::new();
    resolve_path_inner(path, 0, &mut visited)
}

/// Non-failing wrapper around `try_resolve_path_for_security_check` for display/best-effort callers.
/// Security predicates MUST use `try_resolve_path_for_security_check` and fail closed on `Err(...)`.
pub fn resolve_path_for_security_check(path: &Path) -> PathBuf {
    try_resolve_path_for_security_check(path).unwrap_or_else(|_| normalize_path_for_compare(path))
}

fn absolutize_lexical(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// Strips non-root trailing path separators (and trailing `.`) so POSIX `lstat` (`symlink_metadata`)
/// inspects a symbolic link itself rather than dereferencing it through a trailing `/`.
pub fn strip_non_root_trailing_separators(path: &Path) -> PathBuf {
    let rebuilt: PathBuf = path.components().collect();
    if rebuilt.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        rebuilt
    }
}

fn is_eloop_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn resolve_path_inner(
    path: &Path,
    depth: u8,
    visited: &mut HashSet<PathBuf>,
) -> Result<PathBuf, &'static str> {
    use std::path::Component;

    if depth >= MAX_SECURITY_SYMLINK_HOPS {
        return Err("Symlink chain exceeded maximum security hop limit");
    }

    let cleaned = strip_non_root_trailing_separators(path);
    let path = cleaned.as_path();

    // Fast path: path exists and canonicalizes cleanly
    match std::fs::canonicalize(path) {
        Ok(canon) => return Ok(normalize_path_for_compare(&canon)),
        Err(e) if is_eloop_error(&e) => {
            return Err("Symlink cycle (ELOOP) detected during security path resolution");
        }
        Err(_) => {}
    }

    // Dangling symlink or cycle check: if the entry itself is a symlink whose target doesn't exist
    // (or cycles), follow the link target with cycle/hop detection so dangling chains into a
    // credential dir or ELOOP cycles are caught and fail closed.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let link_key = normalize_path_for_compare(&absolutize_lexical(path));
            if !visited.insert(link_key) {
                return Err("Symlink cycle detected during security path resolution");
            }
            let link_target =
                std::fs::read_link(path).map_err(|_| "Failed to read symlink target")?;
            let next = if link_target.is_absolute() {
                link_target
            } else {
                path.parent()
                    .map(|p| p.join(&link_target))
                    .unwrap_or(link_target)
            };
            return resolve_path_inner(&next, depth + 1, visited);
        }
        Err(e) if is_eloop_error(&e) => {
            return Err("Symlink cycle (ELOOP) detected during security path resolution");
        }
        _ => {}
    }

    // Walk up to the nearest existing ancestor, canonicalize it, then apply remaining lexical components
    let abs = strip_non_root_trailing_separators(&absolutize_lexical(path));

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = abs.as_path();
    let mut base: Option<PathBuf> = None;

    loop {
        match std::fs::canonicalize(cursor) {
            Ok(canon) => {
                base = Some(normalize_path_for_compare(&canon));
                break;
            }
            Err(e) if is_eloop_error(&e) => {
                return Err("Symlink cycle (ELOOP) detected along ancestor chain");
            }
            Err(_) => {}
        }
        // Check if cursor itself is a dangling/cyclic symlink along the ancestor chain
        match std::fs::symlink_metadata(cursor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_key = normalize_path_for_compare(cursor);
                if !visited.insert(link_key) {
                    return Err("Symlink cycle detected along ancestor chain");
                }
                let link_target =
                    std::fs::read_link(cursor).map_err(|_| "Failed to read ancestor symlink")?;
                let resolved_link = if link_target.is_absolute() {
                    link_target
                } else {
                    cursor
                        .parent()
                        .map(|p| p.join(&link_target))
                        .unwrap_or(link_target)
                };
                let mut rebased = resolve_path_inner(&resolved_link, depth + 1, visited)?;
                for seg in tail.into_iter().rev() {
                    rebased.push(seg);
                }
                return resolve_path_inner(&rebased, depth + 1, visited);
            }
            Err(e) if is_eloop_error(&e) => {
                return Err("Symlink cycle (ELOOP) detected along ancestor chain");
            }
            _ => {}
        }
        match cursor.components().next_back() {
            Some(Component::Normal(name)) => {
                tail.push(name.to_os_string());
                match cursor.parent() {
                    Some(parent) if parent != cursor => cursor = parent,
                    _ => break,
                }
            }
            Some(Component::ParentDir) => {
                tail.push(std::ffi::OsString::from(".."));
                match cursor.parent() {
                    Some(parent) if parent != cursor => cursor = parent,
                    _ => break,
                }
            }
            Some(Component::CurDir) => match cursor.parent() {
                Some(parent) if parent != cursor => cursor = parent,
                _ => break,
            },
            _ => break,
        }
    }

    let mut out = base.unwrap_or_else(|| normalize_path_for_compare(cursor));
    let mut saw_parent_dir = false;
    for seg in tail.into_iter().rev() {
        let seg_path = Path::new(&seg);
        for comp in seg_path.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    saw_parent_dir = true;
                    out.pop();
                }
                Component::Normal(s) => out.push(s),
                Component::RootDir | Component::Prefix(_) => {}
            }
        }
    }
    let normalized = normalize_path_for_compare(&out);
    if saw_parent_dir && normalized != abs {
        return resolve_path_inner(&normalized, depth + 1, visited);
    }
    Ok(normalized)
}

/// Returns the canonicalized, prefix-normalized list of protected credential directories
/// (app data vault / SQLite / CA keys, `~/.config/lyber`, and host keystores `~/.ssh`, `~/.aws`,
/// `~/.gnupg`, `~/.kube`). Cached per process in production builds to avoid repeated `canonicalize()` syscalls.
pub fn protected_credential_dirs() -> Vec<PathBuf> {
    #[cfg(not(test))]
    {
        CACHED_PROTECTED_CREDENTIAL_DIRS
            .get_or_init(compute_protected_credential_dirs)
            .clone()
    }
    #[cfg(test)]
    {
        compute_protected_credential_dirs()
    }
}

fn compute_protected_credential_dirs() -> Vec<PathBuf> {
    let info = platform_info();
    let home = PathBuf::from(&info.home_dir);
    let mut dirs = vec![
        PathBuf::from(&info.app_data_dir),
        home.join(".config").join("lyber"),
        home.join(".config").join("opencode"),
        home.join(".codex"),
        home.join(".hermes"),
        home.join(".claude"),
        home.join(".ssh"),
        home.join(".aws"),
        home.join(".azure"),
        home.join(".gnupg"),
        home.join(".kube"),
    ];
    for env_key in ["CODEX_HOME", "HERMES_HOME"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                dirs.push(PathBuf::from(trimmed));
            }
        }
    }
    dirs.into_iter()
        .map(|p| resolve_path_for_security_check(&p))
        .collect()
}

/// Checks whether `path` resolves inside any directory in `protected_dirs`.
/// Fails closed (`true`) if symlink resolution hits a cycle or exceeds the hop limit.
/// Uses case-insensitive comparison on Windows and macOS (case-insensitive APFS default).
pub fn is_path_in_protected_dirs(path: &Path, protected_dirs: &[PathBuf]) -> bool {
    let Ok(resolved) = try_resolve_path_for_security_check(path) else {
        return true;
    };
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let norm_target = PathBuf::from(resolved.to_string_lossy().to_lowercase());
        protected_dirs.iter().any(|d| {
            let norm_d = PathBuf::from(d.to_string_lossy().to_lowercase());
            norm_target.starts_with(&norm_d)
        })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        protected_dirs.iter().any(|d| resolved.starts_with(d))
    }
}

/// Convenience helper checking whether `path` falls inside any protected credential directory.
pub fn is_protected_credential_path(path: &Path) -> bool {
    let protected = protected_credential_dirs();
    is_path_in_protected_dirs(path, &protected)
}

/// Returns true if `candidate_root` resolves to an ancestor of (or equal to) any target directory.
/// Fails closed (`true`) if symlink resolution hits a cycle or exceeds the hop limit.
/// Uses symlink resolution, verbatim-prefix normalization, and case-insensitive matching on Windows & macOS.
pub fn is_ancestor_of_any_dir(candidate_root: &Path, targets: &[PathBuf]) -> bool {
    let Ok(norm_root) = try_resolve_path_for_security_check(candidate_root) else {
        return true;
    };
    targets.iter().any(|target| {
        let Ok(norm_target) = try_resolve_path_for_security_check(target) else {
            return true;
        };
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let root_lower = PathBuf::from(norm_root.to_string_lossy().to_lowercase());
            let target_lower = PathBuf::from(norm_target.to_string_lossy().to_lowercase());
            target_lower.starts_with(&root_lower)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            norm_target.starts_with(&norm_root)
        }
    })
}

fn path_cmp_key_platform(path: &Path) -> String {
    let norm = normalize_path_for_compare(path)
        .to_string_lossy()
        .replace('\\', "/");
    let trimmed = if norm.len() > 1
        && !(norm.len() == 3 && norm.as_bytes()[1] == b':' && norm.ends_with('/'))
    {
        norm.trim_end_matches('/').to_string()
    } else {
        norm
    };
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed
    }
}

/// Cross-platform path equality (normalizing Windows verbatim prefixes and folding ASCII case on
/// Windows and macOS case-insensitive filesystems).
pub fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    path_cmp_key_platform(a) == path_cmp_key_platform(b)
}

/// Cross-platform ancestor/prefix check (normalizing Windows verbatim prefixes and folding ASCII
/// case on Windows and macOS).
pub fn path_starts_with_platform(path: &Path, base: &Path) -> bool {
    let p = path_cmp_key_platform(path);
    let b = path_cmp_key_platform(base);
    if p == b {
        return true;
    }
    if b.ends_with('/') {
        p.starts_with(&b)
    } else {
        p.starts_with(&format!("{b}/"))
    }
}

/// Cross-platform `strip_prefix` returning the original-casing relative remainder when `path` is
/// equal to or contained inside `base` (case-insensitive on Windows and macOS).
pub fn strip_prefix_platform(path: &Path, base: &Path) -> Option<PathBuf> {
    let norm_path = normalize_path_for_compare(path);
    let norm_base = normalize_path_for_compare(base);
    if let Ok(rel) = norm_path.strip_prefix(&norm_base) {
        return Some(rel.to_path_buf());
    }
    if !cfg!(any(target_os = "windows", target_os = "macos")) {
        return None;
    }
    let p_comps: Vec<std::path::Component<'_>> = norm_path.components().collect();
    let b_comps: Vec<std::path::Component<'_>> = norm_base.components().collect();
    if b_comps.len() > p_comps.len() {
        return None;
    }
    for (pc, bc) in p_comps.iter().zip(b_comps.iter()) {
        if !pc
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&bc.as_os_str().to_string_lossy())
        {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for c in &p_comps[b_comps.len()..] {
        rel.push(c.as_os_str());
    }
    Some(rel)
}

/// Creates or verifies a private app-owned directory with mode `0o700` on Unix, rejecting symlinks,
/// non-directories, and foreign ownership before and after creation (zero `0o755` umask window).
pub fn ensure_private_dir(dir: &Path, label: &str) -> Result<(), String> {
    // Strip non-root trailing separators so POSIX lstat inspects a symlinked leaf itself
    // instead of dereferencing through it, and fail closed on non-NotFound metadata errors.
    let norm_dir = strip_non_root_trailing_separators(dir);
    match std::fs::symlink_metadata(&norm_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("Refusing symlinked or non-directory {label}"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting {label}: {e}")),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&norm_dir)
            .map_err(|e| format!("Failed creating {label}: {e}"))?;
        let post_meta = std::fs::symlink_metadata(&norm_dir)
            .map_err(|e| format!("Failed inspecting {label}: {e}"))?;
        if post_meta.file_type().is_symlink() || !post_meta.is_dir() {
            return Err(format!("Refusing symlinked or non-directory {label}"));
        }
        let euid = unsafe { libc::geteuid() };
        if post_meta.uid() != euid {
            return Err(format!("Refusing {label} owned by another user"));
        }
        std::fs::set_permissions(&norm_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed setting 0700 permissions on {label}: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&norm_dir).map_err(|e| format!("Failed creating {label}: {e}"))?;
        let post_meta = std::fs::symlink_metadata(&norm_dir)
            .map_err(|e| format!("Failed inspecting {label}: {e}"))?;
        if post_meta.file_type().is_symlink() || !post_meta.is_dir() {
            return Err(format!("Refusing symlinked or non-directory {label}"));
        }
    }
    Ok(())
}

/// UTF-8 safe prefix truncation (never panics on multi-byte character boundaries).
pub fn safe_truncate_prefix(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars).collect();
        format!("{head}…")
    }
}

/// Codex / DeepSeek-Harness style UTF-8 safe Head + Tail truncation.
/// Preserves ~35% beginning context AND ~65% ending context (where compiler errors,
/// failing test summaries, and stack traces actually live) with an explicit omission marker,
/// snapping cuts to nearby newline boundaries when available so lines aren't sheared mid-token.
pub fn safe_truncate_head_tail(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_string();
    }
    if max_chars < 64 {
        return safe_truncate_prefix(s, max_chars);
    }
    let marker_reserve = 48usize;
    let budget = max_chars.saturating_sub(marker_reserve);
    let target_head = (budget * 35) / 100;
    let target_tail = budget.saturating_sub(target_head);

    let char_offsets: Vec<usize> = s.char_indices().map(|(i, _)| i).collect();
    let mut head_chars = target_head.min(total);
    // Snap head cut backward to nearest newline within 120 chars if we still keep at least half the head.
    let head_min = target_head / 2;
    let head_search_start = head_chars.saturating_sub(120).max(head_min);
    if head_chars > head_search_start {
        let head_slice = &s[char_offsets[head_search_start]..char_offsets[head_chars]];
        if let Some(rel_nl) = head_slice.rfind('\n') {
            let abs_byte = char_offsets[head_search_start] + rel_nl;
            if let Ok(idx) = char_offsets.binary_search(&abs_byte) {
                head_chars = idx;
            }
        }
    }

    let mut tail_start_char = total.saturating_sub(target_tail);
    // Snap tail start forward to the line right after a newline within 120 chars if we keep at least half the tail.
    let tail_max_start = total.saturating_sub(target_tail / 2);
    let tail_search_end = (tail_start_char + 120).min(tail_max_start).min(total);
    if tail_search_end > tail_start_char {
        let end_byte = if tail_search_end < total {
            char_offsets[tail_search_end]
        } else {
            s.len()
        };
        let tail_slice = &s[char_offsets[tail_start_char]..end_byte];
        if let Some(rel_nl) = tail_slice.find('\n') {
            let abs_byte = char_offsets[tail_start_char] + rel_nl + 1;
            if abs_byte < s.len() {
                if let Ok(idx) = char_offsets.binary_search(&abs_byte) {
                    if idx > head_chars {
                        tail_start_char = idx;
                    }
                }
            }
        }
    }

    let head = if head_chars < total {
        &s[..char_offsets[head_chars]]
    } else {
        s
    };
    let tail = if tail_start_char < total {
        &s[char_offsets[tail_start_char]..]
    } else {
        ""
    };
    let tail_chars = total.saturating_sub(tail_start_char);
    let omitted = total.saturating_sub(head_chars + tail_chars);
    format!("{head}\n[... {omitted} chars omitted ...]\n{tail}")
}

/// UTF-8 safe suffix truncation (never panics on multi-byte character boundaries).
pub fn safe_truncate_suffix(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        s.to_string()
    } else {
        s.chars().skip(total - max_chars).collect()
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
        let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // Verify effective user can actually execute (rejects root-only 0o700 binaries)
        unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(target_os = "windows")]
    {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return false;
        };
        let dot_ext = format!(".{}", ext.to_ascii_lowercase());
        let pathext = std::env::var("PATHEXT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ".EXE;.CMD;.BAT;.COM".to_string());
        pathext
            .split(';')
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(&dot_ext))
    }
    #[cfg(all(not(unix), not(target_os = "windows")))]
    {
        true
    }
}

/// Resolves an executable name along the current `PATH` plus common macOS/Unix user install paths
/// without spawning a subprocess. Ignores relative PATH entries (e.g. `.` or empty segments) and
/// rejects path separators / traversal in bare binary names to prevent CWD binary hijacking.
pub fn resolve_in_path(binary: &str) -> Option<PathBuf> {
    let trimmed = binary.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let candidate_path = Path::new(trimmed);
    if candidate_path.is_absolute() {
        let has_unsafe_comp = candidate_path.components().any(|c| match c {
            std::path::Component::ParentDir => true,
            #[cfg(windows)]
            std::path::Component::Normal(s) => s.to_string_lossy().contains(':'),
            _ => false,
        });
        if has_unsafe_comp {
            return None;
        }
        return is_executable_file(candidate_path).then(|| candidate_path.to_path_buf());
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
    {
        return None;
    }

    let extensions: Vec<String> = {
        #[cfg(target_os = "windows")]
        {
            if candidate_path.extension().is_some() {
                vec![String::new()]
            } else {
                let pathext = std::env::var("PATHEXT")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| ".EXE;.CMD;.BAT;.COM".to_string());
                pathext
                    .split(';')
                    .map(|ext| ext.trim().to_lowercase())
                    .filter(|ext| {
                        ext.starts_with('.')
                            && ext.len() > 1
                            && !ext.contains(['/', '\\', ':', '\0'])
                    })
                    .collect()
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            vec![String::new()]
        }
    };

    let search_dirs = augmented_safe_path_dirs();

    for dir in search_dirs {
        for ext in &extensions {
            let name = if ext.is_empty() {
                trimmed.to_string()
            } else {
                format!("{trimmed}{ext}")
            };
            let full = dir.join(name);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }
    None
}

fn probe_private_dir_writable(dir: &Path) -> Result<(), String> {
    ensure_private_dir(dir, "app data directory")?;
    let seq = PERM_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let unique = format!(
        ".abliterated-perm-probe-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        seq
    );
    let probe = dir.join(unique);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&probe).map_err(|e| e.to_string())?;
    drop(file);
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Runs non-intrusive IDE environment, filesystem permission, and developer toolchain checks.
/// Avoids probing untouched macOS TCC folders (Desktop/Documents/Downloads) unless they are
/// the active workspace so macOS never shows spurious system permission prompts.
pub fn check_system_permissions(workspace_root: Option<&str>) -> SystemPermissionsReport {
    let info = platform_info();
    let mut checks = Vec::new();

    // 1. App Data Directory writability
    let app_data_path = PathBuf::from(&info.app_data_dir);
    match probe_private_dir_writable(&app_data_path) {
        Ok(()) => checks.push(SystemCheckItem {
            id: "app-data-dir".into(),
            label: "Application Data & SQLite Storage".into(),
            category: "storage".into(),
            status: "ok".into(),
            detail: format!("Writable: {}", info.app_data_dir),
            remediation: None,
        }),
        Err(err) => checks.push(SystemCheckItem {
            id: "app-data-dir".into(),
            label: "Application Data & SQLite Storage".into(),
            category: "storage".into(),
            status: "error".into(),
            detail: format!("Cannot write to {}: {err}", info.app_data_dir),
            remediation: Some(
                "Verify directory ownership and macOS Privacy & Security → Files and Folders permissions."
                    .into(),
            ),
        }),
    }

    // 2. Active Workspace Readability / TCC status
    if let Some(root) = workspace_root.filter(|s| !s.trim().is_empty()) {
        let ws_path = Path::new(root);
        if is_protected_credential_path(ws_path) {
            checks.push(SystemCheckItem {
                id: "workspace-access".into(),
                label: "Active Workspace Folder Access".into(),
                category: "permissions".into(),
                status: "error".into(),
                detail: format!("Protected credential directory refused: {root}"),
                remediation: Some(
                    "Select a non-credential project folder as the active workspace.".into(),
                ),
            });
        } else {
            match std::fs::read_dir(ws_path) {
                Ok(_) => checks.push(SystemCheckItem {
                    id: "workspace-access".into(),
                    label: "Active Workspace Folder Access".into(),
                    category: "permissions".into(),
                    status: "ok".into(),
                    detail: format!("Readable: {root}"),
                    remediation: None,
                }),
                Err(err) => {
                    let is_denied = err.kind() == std::io::ErrorKind::PermissionDenied;
                    checks.push(SystemCheckItem {
                        id: "workspace-access".into(),
                        label: "Active Workspace Folder Access".into(),
                        category: "permissions".into(),
                        status: "error".into(),
                        detail: format!("Cannot read {root}: {err}"),
                        remediation: Some(if info.is_macos && is_denied {
                            "Grant access in System Settings → Privacy & Security → Files and Folders (or Full Disk Access) for abliterated.tools."
                                .into()
                        } else {
                            "Verify the folder exists and your user account has read/write permissions."
                                .into()
                        }),
                    });
                }
            }
        }
    } else {
        checks.push(SystemCheckItem {
            id: "workspace-access".into(),
            label: "Active Workspace Folder Access".into(),
            category: "permissions".into(),
            status: "info".into(),
            detail: "No workspace folder currently selected.".into(),
            remediation: Some("Open a project folder from the titlebar or File Explorer.".into()),
        });
    }

    // 3. Default Shell Readiness
    let shell_ok = is_executable_file(Path::new(&info.default_shell))
        || resolve_in_path(&info.default_shell).is_some();
    checks.push(SystemCheckItem {
        id: "default-shell".into(),
        label: "Integrated Terminal Shell".into(),
        category: "shell".into(),
        status: if shell_ok { "ok".into() } else { "warn".into() },
        detail: if shell_ok {
            format!("Ready: {}", info.default_shell)
        } else {
            format!("Shell executable not verified: {}", info.default_shell)
        },
        remediation: if shell_ok {
            None
        } else {
            Some("Check your SHELL (macOS/Linux) or COMSPEC (Windows) environment variable.".into())
        },
    });

    // 4. Platform Secret Storage Backend
    if info.is_macos {
        let has_security_cli = resolve_in_path("security").is_some();
        checks.push(SystemCheckItem {
            id: "secret-storage".into(),
            label: "macOS Keychain Integration".into(),
            category: "permissions".into(),
            status: if has_security_cli {
                "ok".into()
            } else {
                "warn".into()
            },
            detail: if has_security_cli {
                "macOS Keychain Services available for API key storage.".into()
            } else {
                "Keychain utility not found on PATH; fallback storage may be used.".into()
            },
            remediation: if has_security_cli {
                None
            } else {
                Some("Ensure /usr/bin is on PATH and login Keychain is unlocked.".into())
            },
        });
    } else if info.os == "linux" {
        let has_dbus = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        let has_secret_tool = resolve_in_path("secret-tool").is_some()
            || resolve_in_path("gnome-keyring-daemon").is_some()
            || resolve_in_path("kwalletd6").is_some()
            || resolve_in_path("kwalletd5").is_some();
        let ready = has_dbus && has_secret_tool;
        checks.push(SystemCheckItem {
            id: "secret-storage".into(),
            label: "Linux Secret Service Keyring".into(),
            category: "permissions".into(),
            status: if ready { "ok".into() } else { "warn".into() },
            detail: if ready {
                "D-Bus session bus and Secret Service keyring daemon detected.".into()
            } else if !has_dbus {
                "DBUS_SESSION_BUS_ADDRESS is unset; falling back to local 0600 file storage.".into()
            } else {
                "No Secret Service daemon (gnome-keyring / kwallet) detected on PATH; local 0600 fallback may be used.".into()
            },
            remediation: if ready {
                None
            } else {
                Some("Install and unlock gnome-keyring or KWallet with an active D-Bus user session for OS-keyring storage.".into())
            },
        });
    } else {
        checks.push(SystemCheckItem {
            id: "secret-storage".into(),
            label: "Platform Credential Storage".into(),
            category: "permissions".into(),
            status: "ok".into(),
            detail: format!("Using {} native credential manager.", info.os),
            remediation: None,
        });
    }

    // 5. Core Developer Toolchain Readiness (pure PATH lookup, no subprocess execution)
    let dev_tools: &[(&[&str], &str, &str, bool, &str)] = &[
        (
            &["git"],
            "git",
            "Git VCS",
            true,
            "Install Xcode Command Line Tools (`xcode-select --install`) or Git.",
        ),
        (
            &["node"],
            "node",
            "Node.js Runtime",
            false,
            "Install Node.js for JS/TS workspaces and MCP servers.",
        ),
        (
            &["cargo"],
            "cargo",
            "Rust Cargo Toolchain",
            false,
            "Install Rust via rustup if developing Rust workspaces.",
        ),
        (
            if cfg!(target_os = "windows") {
                &["python", "python3"]
            } else {
                &["python3", "python"]
            },
            "python3",
            "Python 3 Runtime",
            false,
            "Install Python 3 for Python projects and MCP servers.",
        ),
        (
            &["rg"],
            "rg",
            "ripgrep (rg)",
            false,
            "Optional: install ripgrep for faster external CLI searches.",
        ),
    ];

    for (bins, id_key, label, required, hint) in dev_tools {
        match bins.iter().find_map(|b| resolve_in_path(b)) {
            Some(path) => checks.push(SystemCheckItem {
                id: format!("tool-{id_key}"),
                label: (*label).into(),
                category: "toolchain".into(),
                status: "ok".into(),
                detail: path.to_string_lossy().to_string(),
                remediation: None,
            }),
            None => checks.push(SystemCheckItem {
                id: format!("tool-{id_key}"),
                label: (*label).into(),
                category: "toolchain".into(),
                status: if *required {
                    "warn".into()
                } else {
                    "info".into()
                },
                detail: format!("`{}` not found on PATH", bins[0]),
                remediation: Some((*hint).into()),
            }),
        }
    }

    let macos_guidance = if info.is_macos {
        vec![
            "Files & Folders (TCC): When opening workspaces in Desktop, Documents, or Downloads, macOS prompts once based on Info.plist usage descriptions.".into(),
            "Local Network: Allow Local Network access in System Settings → Privacy & Security → Local Network when connecting to local dev servers or loopback MCP hosts.".into(),
            "Keychain Access: Provider API keys are stored natively in your login Keychain and are scrubbed from integrated worker terminal environments.".into(),
            "Gatekeeper / Developer Tools: Keep Xcode Command Line Tools installed (`xcode-select --install`) for native Git and compiler support.".into(),
        ]
    } else {
        vec![
            "Credential Storage: Provider API keys are stored using your OS native credential vault and scrubbed from agent shell environments.".into(),
            "Workspace Paths: Open project folders where your user account has standard read/write permissions.".into(),
        ]
    };

    SystemPermissionsReport {
        os: info.os,
        arch: info.arch,
        is_macos: info.is_macos,
        default_shell: info.default_shell,
        app_data_dir: info.app_data_dir,
        checks,
        macos_guidance,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_api_keys_and_sensitive_vars_via_allowlist() {
        std::env::set_var("LYBER_API_KEY", "sk-test-secret");
        std::env::set_var("DATABASE_URL", "postgres://user:pass@localhost/db");
        std::env::set_var("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock");
        let clean = scrubbed_worker_env(true);
        assert!(!clean.contains_key("LYBER_API_KEY"));
        assert!(!clean.contains_key("DATABASE_URL"));
        assert!(!clean.contains_key("SSH_AUTH_SOCK"));
        assert_eq!(
            clean.get("ABLITERATED_TOOLS_SHELL").map(String::as_str),
            Some("1")
        );
        std::env::remove_var("LYBER_API_KEY");
        std::env::remove_var("DATABASE_URL");
        std::env::remove_var("SSH_AUTH_SOCK");
    }

    #[test]
    fn safe_truncation_handles_multibyte_utf8() {
        let s = "Planner → Workers §FUZZ§ 🚀";
        assert!(!safe_truncate_prefix(s, 10).is_empty());
        assert!(!safe_truncate_suffix(s, 6).is_empty());
    }

    #[test]
    fn system_permissions_report_covers_core_checks() {
        let cwd = std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().to_string());
        let report = check_system_permissions(cwd.as_deref());
        assert!(!report.os.is_empty());
        assert!(report.checks.iter().any(|c| c.id == "app-data-dir"));
        assert!(report.checks.iter().any(|c| c.id == "workspace-access" && c.status == "ok"));
        assert!(report.checks.iter().any(|c| c.id == "default-shell"));
        assert!(report.checks.iter().any(|c| c.id == "secret-storage"));
        assert!(!report.macos_guidance.is_empty());
    }

    #[test]
    fn normalizes_windows_verbatim_prefixes_and_blocks_protected_paths() {
        assert_eq!(
            normalize_path_for_compare(Path::new(r"\\?\C:\Users\dev\.config\lyber")),
            PathBuf::from(r"C:\Users\dev\.config\lyber")
        );
        assert_eq!(
            normalize_path_for_compare(Path::new(r"\\?\UNC\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("abliterated-sec-check-{nonce}"));
        let vault_dir = tmp.join("vault");
        let work_dir = tmp.join("work");
        std::fs::create_dir_all(&work_dir).unwrap();

        // Even before `vault_dir` exists on disk, nested paths and `..` traversals must match
        let protected = vec![resolve_path_for_security_check(&vault_dir)];
        let nested_new = vault_dir.join("sub").join("deep").join("keys.json");
        assert!(is_path_in_protected_dirs(&nested_new, &protected));

        let traversal = work_dir.join("..").join("vault").join("nested").join("new.txt");
        assert!(is_path_in_protected_dirs(&traversal, &protected));

        let safe_file = work_dir.join("notes.txt");
        assert!(!is_path_in_protected_dirs(&safe_file, &protected));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Dangling symlink pointing into non-existent protected vault path must be caught
            let dangling = work_dir.join("evil_link");
            symlink(vault_dir.join("dangling_new.txt"), &dangling).unwrap();
            assert!(is_path_in_protected_dirs(&dangling, &protected));
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_home_dir_and_ancestor_checks_work_consistently() {
        let home = resolve_home_dir();
        assert!(!home.is_empty());

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("abliterated-anc-{nonce}"));
        let parent = tmp.join("parent");
        let child = parent.join("secret_vault");
        let sibling = tmp.join("other");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        let protected = vec![resolve_path_for_security_check(&child)];
        assert!(is_ancestor_of_any_dir(&parent, &protected));
        assert!(is_ancestor_of_any_dir(&tmp, &protected));
        assert!(is_ancestor_of_any_dir(&child, &protected));
        assert!(!is_ancestor_of_any_dir(&sibling, &protected));

        // macOS/Windows case-insensitive protected checks & relative binary rejection in resolve_in_path
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let upper_new = parent.join("SECRET_VAULT").join("future-key.json");
            assert!(is_path_in_protected_dirs(&upper_new, &protected));
            let upper_parent = tmp.join("PARENT");
            assert!(is_ancestor_of_any_dir(&upper_parent, &protected));
        }
        assert!(resolve_in_path("./git").is_none());
        assert!(resolve_in_path("../bin/sh").is_none());
        assert!(resolve_in_path("C:evil.exe").is_none());
        assert!(resolve_in_path("foo:bar").is_none());
        assert!(resolve_in_path("").is_none());

        // case-insensitive \\?\UNC\ and forward-slash //?/ normalization
        assert_eq!(
            normalize_path_for_compare(Path::new(r"\\?\unc\fileserver\share\repo")),
            PathBuf::from(r"\\fileserver\share\repo")
        );
        assert_eq!(
            normalize_path_for_compare(Path::new("//?/UNC/fileserver/share/repo")),
            PathBuf::from("//fileserver/share/repo")
        );
        assert_eq!(
            normalize_path_for_compare(Path::new("//?/C:/Projects/demo")),
            PathBuf::from("C:/Projects/demo")
        );

        // >8-hop dangling symlink chains and symlink cycles must fail closed
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let chain_dir = tmp.join("chain");
            std::fs::create_dir_all(&chain_dir).unwrap();
            let target_in_vault = child.join("future_secret.key");
            let mut prev = target_in_vault;
            for i in (1..=10).rev() {
                let link = chain_dir.join(format!("hop_{i}"));
                symlink(&prev, &link).unwrap();
                prev = link;
            }
            assert!(
                is_path_in_protected_dirs(&prev, &protected),
                "10-hop dangling symlink chain into protected dir must be caught"
            );

            // Symlink cycle must fail closed (true) rather than failing open
            let cyc_a = chain_dir.join("cyc_a");
            let cyc_b = chain_dir.join("cyc_b");
            symlink(&cyc_b, &cyc_a).unwrap();
            symlink(&cyc_a, &cyc_b).unwrap();
            assert!(
                is_path_in_protected_dirs(&cyc_a, &protected),
                "symlink cycle must fail closed"
            );
            assert!(
                is_ancestor_of_any_dir(&cyc_a, &protected),
                "symlink cycle in ancestor check must fail closed"
            );

            // POSIX trailing slash ('/' or '/.') must NEVER bypass dangling-symlink or cycle checks
            let trailing_dangling = PathBuf::from(format!("{}/", prev.display()));
            let trailing_dot_dangling = PathBuf::from(format!("{}/.", prev.display()));
            assert!(
                is_path_in_protected_dirs(&trailing_dangling, &protected),
                "trailing slash on dangling symlink into protected dir must fail closed"
            );
            assert!(
                is_path_in_protected_dirs(&trailing_dot_dangling, &protected),
                "trailing '/.' on dangling symlink into protected dir must fail closed"
            );
            let trailing_cycle = PathBuf::from(format!("{}/", cyc_a.display()));
            assert!(
                try_resolve_path_for_security_check(&trailing_cycle).is_err(),
                "trailing slash on symlink cycle must fail closed (Err)"
            );
            assert!(
                is_path_in_protected_dirs(&trailing_cycle, &protected),
                "trailing slash on symlink cycle must fail closed in protected dir check"
            );
            assert_eq!(strip_non_root_trailing_separators(Path::new("/")), PathBuf::from("/"));

            // probe_private_dir_writable creates Unix dir with 0o700
            use std::os::unix::fs::PermissionsExt;
            let priv_dir = tmp.join("private_app_data");
            probe_private_dir_writable(&priv_dir).unwrap();
            let mode = std::fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);

            // ensure_private_dir enforces 0o700 and refuses pre-planted symlinks
            let priv_dir2 = tmp.join("private_dir_w18");
            ensure_private_dir(&priv_dir2, "test private dir").unwrap();
            let mode2 = std::fs::metadata(&priv_dir2).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode2, 0o700);
            let sym_priv = tmp.join("sym_private_dir");
            symlink(&priv_dir2, &sym_priv).unwrap();
            assert!(
                ensure_private_dir(&sym_priv, "symlinked dir").is_err(),
                "ensure_private_dir must refuse symlinked directories"
            );
            // Trailing slash on symlinked directory must not bypass ensure_private_dir lstat check
            let sym_priv_slash = PathBuf::from(format!("{}/", sym_priv.to_string_lossy()));
            assert!(
                ensure_private_dir(&sym_priv_slash, "trailing-slash symlinked dir").is_err(),
                "ensure_private_dir must refuse symlinked directory with trailing slash"
            );

            // Lexical '..' collapse exposing a symlink must re-resolve the revealed symlink
            let real_secret_dir = tmp.join("real_secret_dir");
            std::fs::create_dir_all(&real_secret_dir).unwrap();
            let link_to_secret = tmp.join("link_to_secret");
            symlink(&real_secret_dir, &link_to_secret).unwrap();
            let collapsed = tmp
                .join("nonexistent_branch")
                .join("..")
                .join("link_to_secret")
                .join("new_file.txt");
            let resolved = try_resolve_path_for_security_check(&collapsed).expect("resolve collapsed path");
            let canon_secret = normalize_path_for_compare(&std::fs::canonicalize(&real_secret_dir).unwrap());
            assert_eq!(
                resolved,
                canon_secret.join("new_file.txt"),
                "symlink revealed after '..' collapse must be resolved"
            );
        }

        // strip_prefix_platform / paths_equal_platform fold case on macOS & Windows
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            assert!(paths_equal_platform(Path::new("/Repo/Sub"), Path::new("/repo/sub/")));
            assert_eq!(
                strip_prefix_platform(Path::new("/REPO/Src/Main.rs"), Path::new("/repo")),
                Some(PathBuf::from("Src/Main.rs"))
            );
        }

        // resolve_in_path rejects '..' traversal inside absolute paths
        assert!(resolve_in_path("/bin/../bin/sh").is_none());

        // check_system_permissions refuses protected credential paths without reading them
        let ssh_dir = PathBuf::from(resolve_home_dir()).join(".ssh");
        let report = check_system_permissions(Some(&ssh_dir.to_string_lossy()));
        let ws_item = report
            .checks
            .iter()
            .find(|c| c.id == "workspace-access")
            .expect("workspace-access check present");
        assert_eq!(ws_item.status, "error");
        assert!(ws_item.detail.contains("Protected credential directory refused"));

        // Windows Win32 device-namespace prefixes normalize identically to verbatim prefixes
        assert_eq!(
            normalize_path_for_compare(Path::new(r"\\.\C:\Users\dev\.ssh\id_ed25519")),
            PathBuf::from(r"C:\Users\dev\.ssh\id_ed25519")
        );
        assert_eq!(
            normalize_path_for_compare(Path::new("//./C:/Users/dev/.ssh/id_ed25519")),
            PathBuf::from("C:/Users/dev/.ssh/id_ed25519")
        );
        assert_eq!(
            normalize_path_for_compare(Path::new(r"\\.\UNC\server\share\.ssh\id_rsa")),
            PathBuf::from(r"\\server\share\.ssh\id_rsa")
        );
        assert_eq!(
            normalize_path_for_compare(Path::new("//./unc/server/share/.ssh/id_rsa")),
            PathBuf::from("//server/share/.ssh/id_rsa")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_locale_candidate_list_skips_posix_and_normalizes_bcp47() {
        assert_eq!(parse_locale_candidate_list("C:ja_JP.UTF-8:en_US"), Some("ja-JP".to_string()));
        assert_eq!(parse_locale_candidate_list("POSIX:C.UTF-8:ko_KR.UTF-8"), Some("ko-KR".to_string()));
        assert_eq!(parse_locale_candidate_list("zh_CN.UTF-8@euro"), Some("zh-CN".to_string()));
        assert_eq!(parse_locale_candidate_list("C"), None);
        assert_eq!(parse_locale_candidate_list("POSIX:C.UTF-8"), None);
        assert_eq!(parse_locale_candidate_list("bad;rm -rf /"), None);
    }

    #[test]
    fn path_ordering_numeric_semver_utf8_hygiene_and_workspace_local_bins() {
        // 1. Numeric version tuple fixes lexicographic 'v9' > 'v22' and '3.9' > '3.13' bugs
        assert!(
            parse_numeric_version_tuple("v22.14.0") > parse_numeric_version_tuple("v9.11.2")
        );
        assert!(
            parse_numeric_version_tuple("3.13") > parse_numeric_version_tuple("3.9")
        );

        // 2. Under Unix, Homebrew & user toolchain dirs appear BEFORE base /usr/bin even if inherited PATH is stripped
        #[cfg(unix)]
        {
            let dirs = augmented_safe_path_dirs();
            let hb_idx = dirs.iter().position(|d| d == Path::new("/opt/homebrew/bin"));
            let usr_idx = dirs.iter().position(|d| d == Path::new("/usr/bin"));
            if let (Some(h), Some(u)) = (hb_idx, usr_idx) {
                assert!(
                    h < u,
                    "/opt/homebrew/bin ({h}) must precede /usr/bin ({u}) so Finder PATH never shadows Homebrew"
                );
            }
        }

        // 3. Non-TTY worker env enforces UTF-8 locale and disables interactive pagers/prompts
        let non_tty = scrubbed_non_tty_worker_env(true);
        assert_eq!(non_tty.get("PAGER").map(String::as_str), Some("cat"));
        assert_eq!(non_tty.get("GIT_PAGER").map(String::as_str), Some("cat"));
        assert_eq!(non_tty.get("GIT_TERMINAL_PROMPT").map(String::as_str), Some("0"));
        assert_eq!(non_tty.get("PYTHONUTF8").map(String::as_str), Some("1"));
        #[cfg(unix)]
        assert!(
            non_tty.contains_key("LANG") || non_tty.contains_key("LC_ALL"),
            "Unix worker env must always carry a UTF-8 locale"
        );

        // 4. detect_workspace_local_bins finds confined .venv/bin & node_modules/.bin and rejects symlink escapes
        let base = std::env::temp_dir().join(format!("ablit-localbins-{}", std::process::id()));
        let ws = base.join("repo");
        let outside = base.join("outside-bin");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(ws.join(".venv/bin")).unwrap();
        std::fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        #[cfg(unix)]
        {
            std::fs::create_dir_all(ws.join("venv")).unwrap();
            std::os::unix::fs::symlink(&outside, ws.join("venv/bin")).unwrap();
        }
        let detected = detect_workspace_local_bins(&ws);
        let labels: Vec<&str> = detected.iter().map(|(l, _)| l.as_str()).collect();
        #[cfg(not(target_os = "windows"))]
        {
            assert!(labels.contains(&".venv/bin"), "Expected .venv/bin in {labels:?}");
            assert!(labels.contains(&"node_modules/.bin"), "Expected node_modules/.bin in {labels:?}");
            assert!(
                !labels.contains(&"venv/bin"),
                "Symlink-escaped venv/bin must be rejected: {labels:?}"
            );
        }

        // 5. append_workspace_local_bins_to_env APPENDS (never prepends) after system dirs
        let mut env = scrubbed_non_tty_worker_env(true);
        append_workspace_local_bins_to_env(&mut env, &ws);
        let final_dirs: Vec<PathBuf> = std::env::split_paths(env.get("PATH").unwrap()).collect();
        #[cfg(unix)]
        {
            let usr_pos = final_dirs.iter().position(|d| d == Path::new("/usr/bin"));
            let venv_canon = normalize_path_for_compare(&std::fs::canonicalize(ws.join(".venv/bin")).unwrap());
            let venv_pos = final_dirs.iter().position(|d| paths_equal_platform(d, &venv_canon));
            if let (Some(u), Some(v)) = (usr_pos, venv_pos) {
                assert!(
                    u < v,
                    "Workspace .venv/bin ({v}) must be APPENDED after /usr/bin ({u}) so untrusted repos cannot shadow system tools"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_apple_languages_plist_extracts_primary_ui_language() {
        assert_eq!(
            parse_apple_languages_plist("(\n    \"ko-US\",\n    \"en-US\"\n)\n"),
            Some("ko-US".to_string())
        );
        assert_eq!(
            parse_apple_languages_plist("(\n    \"zh-Hans-CN\",\n    \"en\"\n)"),
            Some("zh-Hans-CN".to_string())
        );
        assert_eq!(
            parse_apple_languages_plist("(\n    \"ja-JP\"\n)"),
            Some("ja-JP".to_string())
        );
        assert_eq!(parse_apple_languages_plist("(\n    \"C\"\n)"), None);
    }
}
