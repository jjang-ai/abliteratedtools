// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{
    ensure_private_dir, is_ancestor_of_any_dir, is_protected_credential_path,
    path_starts_with_platform, platform_info, protected_credential_dirs, resolve_home_dir,
    safe_truncate_prefix, scrubbed_worker_env,
};
use abliterated_security::browser::find_chromium_browser;
use abliterated_security::proxy_pool::{global_proxy_pool, is_loopback_url, ProxyRotationStrategy};
use abliterated_security::scope::{evaluate_scope_with_policy, ScopeRule};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use url::Url;
use uuid::Uuid;

use crate::tools::{
    enforce_http_rate_limit, resolve_confined_workspace_path, wrap_quarantine, EnabledTools,
    ToolExecutionExtras, ToolExecutionResult,
};

const MAX_SANDBOX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_CDP_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCREENSHOT_BYTES: usize = 12 * 1024 * 1024;
const MAX_INTERACT_STEPS: usize = 25;
const MAX_STARTUP_STDERR_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxBrowserStatus {
    pub docker_installed: bool,
    pub docker_running: bool,
    pub docker_path: Option<String>,
    pub podman_installed: bool,
    pub podman_running: bool,
    pub podman_path: Option<String>,
    pub seatbelt_available: bool,
    pub recommended_sandbox: Option<String>,
    pub chromium_available: bool,
    pub chromium_name: Option<String>,
    pub chromium_path: Option<String>,
    pub playwright_detected: bool,
    pub active_proxy_addr: Option<String>,
    pub proxy_pool_count: usize,
    pub proxy_pool_strategy: String,
}

fn find_safe_binary(name: &str, extra_dirs: &[&str]) -> Option<PathBuf> {
    if let Some(found) = abliterated_platform::resolve_in_path(name) {
        return Some(found);
    }
    for dir in extra_dirs {
        let p = PathBuf::from(dir);
        if !p.is_absolute() {
            continue;
        }
        let candidate = p.join(name);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    use std::os::unix::fs::PermissionsExt;
                    if meta.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                    let Ok(c_path) = std::ffi::CString::new(candidate.as_os_str().as_bytes()) else {
                        continue;
                    };
                    if unsafe { libc::access(c_path.as_ptr(), libc::X_OK) } != 0 {
                        continue;
                    }
                }
                return Some(candidate);
            }
        }
    }
    None
}

/// Applies safe container-runtime socket/context environment variables identically for both
/// daemon reachability probes and actual `docker run` / `podman run` executions (fixing Colima,
/// OrbStack, Rancher Desktop, Lima, and rootless Podman asymmetry).
fn apply_safe_container_socket_env(cmd: &mut Command, is_docker: bool) {
    for var in [
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "CONTAINER_HOST",
        "XDG_RUNTIME_DIR",
    ] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() && !val.chars().any(char::is_control) {
                cmd.env(var, val);
            }
        }
    }
    let runtime_hint = if is_docker { "docker" } else { "podman" };
    let env_key = abliterated_platform::container_socket_env_var(runtime_hint);
    if std::env::var(env_key).map(|s| s.trim().is_empty()).unwrap_or(true) {
        if let Some(uri) = abliterated_platform::detect_container_socket_host(runtime_hint) {
            cmd.env(env_key, uri);
        }
    }
}

async fn check_daemon_reachable(bin: &Path, subcmd: &[&str], is_docker: bool) -> bool {
    let mut cmd = Command::new(bin);
    #[cfg(windows)]
    cmd.creation_flags(abliterated_platform::WINDOWS_CREATE_NO_WINDOW);
    cmd.env_clear();
    for (k, v) in scrubbed_worker_env(true) {
        cmd.env(k, v);
    }
    apply_safe_container_socket_env(&mut cmd, is_docker);
    cmd.args(subcmd)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(3), cmd.status()).await {
        Ok(Ok(st)) => st.success(),
        _ => false,
    }
}

fn detect_playwright_installed(workspace_root: Option<&str>) -> bool {
    if let Some(ws) = workspace_root {
        let ws_path = Path::new(ws);
        let p = ws_path.join("node_modules");
        if p.join("playwright").exists() || p.join("playwright-core").exists() {
            return true;
        }
        for (_, bin_dir) in abliterated_platform::detect_workspace_local_bins(ws_path) {
            if bin_dir.join("playwright").exists() || bin_dir.join("playwright.exe").exists() {
                return true;
            }
        }
    }
    if abliterated_platform::resolve_in_path("playwright").is_some() {
        return true;
    }
    if let Ok(custom_pw) = std::env::var("PLAYWRIGHT_BROWSERS_PATH") {
        let trimmed = custom_pw.trim();
        if !trimmed.is_empty() && trimmed != "0" && Path::new(trimmed).exists() {
            return true;
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(la) = std::env::var("LOCALAPPDATA") {
        if !la.trim().is_empty() && PathBuf::from(la).join("ms-playwright").exists() {
            return true;
        }
    }
    let home = resolve_home_dir();
    if !home.is_empty() && home != "." {
        let h = PathBuf::from(home);
        if h.join("Library/Caches/ms-playwright").exists()
            || h.join(".cache/ms-playwright").exists()
        {
            return true;
        }
    }
    false
}

pub async fn detect_sandbox_browser_status(
    workspace_root: Option<&str>,
    active_proxy_addr: Option<String>,
) -> SandboxBrowserStatus {
    #[cfg(target_os = "windows")]
    let docker_dirs: &[&str] = &[
        r"C:\Program Files\Docker\Docker\resources\bin",
        r"C:\ProgramData\chocolatey\bin",
    ];
    #[cfg(not(target_os = "windows"))]
    let docker_dirs: &[&str] = &[
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/usr/bin",
        "/Applications/Docker.app/Contents/Resources/bin",
    ];
    let docker_path = find_safe_binary("docker", docker_dirs);
    #[cfg(target_os = "windows")]
    let podman_dirs: &[&str] = &[
        r"C:\Program Files\RedHat\Podman",
        r"C:\ProgramData\chocolatey\bin",
    ];
    #[cfg(not(target_os = "windows"))]
    let podman_dirs: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/opt/podman/bin"];
    let podman_path = find_safe_binary("podman", podman_dirs);
    let (docker_running, podman_running) = tokio::join!(
        async {
            match docker_path.as_deref() {
                Some(p) => check_daemon_reachable(p, &["info", "--format", "{{.ServerVersion}}"], true).await,
                None => false,
            }
        },
        async {
            match podman_path.as_deref() {
                Some(p) => check_daemon_reachable(p, &["info", "--format", "json"], false).await,
                None => false,
            }
        }
    );

    #[cfg(target_os = "macos")]
    let seatbelt_available = Path::new("/usr/bin/sandbox-exec").is_file();
    #[cfg(not(target_os = "macos"))]
    let seatbelt_available = false;

    let recommended_sandbox = if docker_running {
        Some("docker".into())
    } else if podman_running {
        Some("podman".into())
    } else if seatbelt_available {
        Some("seatbelt".into())
    } else {
        None
    };

    let chromium = find_chromium_browser();
    let playwright_detected = detect_playwright_installed(workspace_root);
    let pool_snap = global_proxy_pool().snapshot();

    SandboxBrowserStatus {
        docker_installed: docker_path.is_some(),
        docker_running,
        docker_path: docker_path.map(|p| p.to_string_lossy().to_string()),
        podman_installed: podman_path.is_some(),
        podman_running,
        podman_path: podman_path.map(|p| p.to_string_lossy().to_string()),
        seatbelt_available,
        recommended_sandbox,
        chromium_available: chromium.is_some(),
        chromium_name: chromium.as_ref().map(|(n, _)| (*n).to_string()),
        chromium_path: chromium.map(|(_, p)| p.to_string_lossy().to_string()),
        playwright_detected,
        active_proxy_addr,
        proxy_pool_count: pool_snap.enabled_count,
        proxy_pool_strategy: pool_snap.strategy.as_str().to_string(),
    }
}

pub fn sandbox_browser_tool_definitions(enabled: &EnabledTools, read_only_only: bool) -> Vec<Value> {
    let mut defs = Vec::new();
    if enabled.terminal || enabled.scanners {
        if read_only_only {
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "sandbox_exec",
                    "description": "Check available sandbox runtimes (Docker, Podman, Seatbelt).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["status"] }
                        },
                        "required": ["action"]
                    }
                }
            }));
        } else {
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "sandbox_exec",
                    "description": "Run commands in an isolated Docker/Podman container or macOS Seatbelt sandbox (no network/creds by default).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["status", "run"] },
                            "runtime": { "type": "string", "enum": ["auto", "docker", "podman", "seatbelt"] },
                            "command": { "type": "string" },
                            "cwd": { "type": "string" },
                            "image": { "type": "string", "description": "Default alpine:3.20" },
                            "allow_network": { "type": "boolean" },
                            "read_only_workspace": { "type": "boolean", "description": "Default true" },
                            "memory_mb": { "type": "integer", "description": "64..=4096, default 512" },
                            "timeout_secs": { "type": "integer", "description": "5..=300, default 90" }
                        },
                        "required": ["action"]
                    }
                }
            }));
        }
    }
    if enabled.http_workbench {
        if read_only_only {
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "headless_browser",
                    "description": "Check Chromium CDP, Playwright, and proxy status.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["status"] }
                        },
                        "required": ["action"]
                    }
                }
            }));
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "proxy_pool",
                    "description": "Inspect upstream Proxy Pool (credentials masked).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["status", "list"] }
                        },
                        "required": ["action"]
                    }
                }
            }));
        } else {
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "headless_browser",
                    "description": "Drive Chromium via CDP (headless=true default, false for visible window) with per-request RoE enforcement & proxy routing.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["status", "inspect", "screenshot", "interact"] },
                            "url": { "type": "string" },
                            "headless": { "type": "boolean" },
                            "keep_open": { "type": "boolean" },
                            "proxy_mode": { "type": "string", "enum": ["auto", "direct", "local-mitm", "proxy-pool"] },
                            "use_local_proxy": { "type": "boolean" },
                            "proxy_port": { "type": "integer" },
                            "insecure_tls": { "type": "boolean", "description": "Ignore invalid self-signed TLS certs on lab targets (default false)" },
                            "wait_ms": { "type": "integer", "description": "0..=10000, default 600" },
                            "screenshot_name": { "type": "string" },
                            "timeout_secs": { "type": "integer", "description": "5..=120, default 45" },
                            "headers": { "type": "object", "description": "Extra HTTP headers (auth/CSRF)" },
                            "cookies": { "type": "array", "items": { "type": "object" }, "description": "Cookies [{name,value,url|domain,path}]" },
                            "session_name": { "type": "string", "description": "Inject role jar cookies/auth header" },
                            "steps": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "op": { "type": "string", "enum": ["goto", "wait_selector", "click", "fill", "press", "wait_ms", "eval_js", "screenshot", "get_cookies", "extract_dom"] },
                                        "url": { "type": "string" },
                                        "selector": { "type": "string" },
                                        "value": { "type": "string" },
                                        "key": { "type": "string" },
                                        "ms": { "type": "integer" },
                                        "expression": { "type": "string" },
                                        "name": { "type": "string" },
                                        "timeout_ms": { "type": "integer" }
                                    },
                                    "required": ["op"]
                                }
                            }
                        },
                        "required": ["action"]
                    }
                }
            }));
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "proxy_pool",
                    "description": "Manage upstream Proxy Pool (rotation, health checks, failover).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["status", "list", "import", "set_strategy", "health_check", "toggle", "remove", "clear"] },
                            "proxies_text": { "type": "string" },
                            "replace": { "type": "boolean" },
                            "strategy": { "type": "string", "enum": ["off", "round-robin", "random", "sticky"] },
                            "entry_id": { "type": "string" },
                            "enabled": { "type": "boolean" }
                        },
                        "required": ["action"]
                    }
                }
            }));
        }
    }
    defs
}

#[allow(clippy::too_many_arguments)]
pub async fn maybe_execute_sandbox_browser_tool(
    tool_name: &str,
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    read_only_mode: bool,
    scope_rules: &[ScopeRule],
    quarantine_target_data: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> Option<ToolExecutionResult> {
    match tool_name {
        "sandbox_exec" => Some(
            exec_sandbox_tool(
                args,
                workspace_root,
                read_only_mode,
                quarantine_target_data,
                extras,
                started,
            )
            .await,
        ),
        "headless_browser" => Some(
            exec_headless_browser_tool(
                args,
                workspace_root,
                thread_id,
                read_only_mode,
                scope_rules,
                quarantine_target_data,
                extras,
                started,
            )
            .await,
        ),
        "proxy_pool" => Some(exec_proxy_pool_tool(args, thread_id, read_only_mode, started).await),
        _ => None,
    }
}

fn ok_res(
    scope_status: &str,
    summary: String,
    output: String,
    started: Instant,
    file_path: Option<String>,
) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: true,
        blocked: false,
        scope_status: scope_status.into(),
        summary,
        output,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path,
    }
}

fn err_res(msg: String, blocked: bool, scope_status: &str, started: Instant) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: false,
        blocked,
        scope_status: scope_status.into(),
        summary: safe_truncate_prefix(&msg, 120),
        output: msg,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

// ============================================================================
// Process Group, Container & Temp Cleanup Guards (SBX-M2 hardened!)
// ============================================================================

struct PgKillGuard {
    child: Option<tokio::process::Child>,
    pid: Option<u32>,
    container_cleanup: Option<(PathBuf, String)>,
    cleanup_dir: Option<PathBuf>,
}

impl PgKillGuard {
    fn register_exit_hooks(&self) {
        if let Some(pid) = self.pid {
            abliterated_platform::register_active_child_pgid(pid);
        }
        if let Some((ref bin, ref cname)) = self.container_cleanup {
            abliterated_platform::register_active_container_name(&bin.to_string_lossy(), cname);
        }
    }

    /// Cleanly disarms the guard after a child process / container has exited normally,
    /// immediately unregistering its PID and container name from the global `RunEvent::Exit`
    /// registries so an OS-reused PID can NEVER later receive a stray `SIGKILL` on app exit.
    fn disarm(&mut self) {
        if let Some(pid) = self.pid.take() {
            abliterated_platform::unregister_active_child_pgid(pid);
        }
        if let Some((_, cname)) = self.container_cleanup.take() {
            abliterated_platform::unregister_active_container_name(&cname);
        }
    }

    /// Detaches a visible headed Chrome window so the operator can interact with it after the
    /// tool call returns; keeps the PID registered for `RunEvent::Exit` cleanup and reaps + removes
    /// the ephemeral profile dir automatically once the operator closes the browser window.
    fn detach_headed_for_user(
        mut self,
        browser_name: String,
        proxy_url: String,
        workspace_root: Option<String>,
    ) {
        let pid = self.pid.take();
        let dir = self.cleanup_dir.take();
        if let Some(p) = pid {
            let profile_str = dir
                .as_ref()
                .map(|d| d.to_string_lossy().to_string())
                .unwrap_or_default();
            abliterated_security::browser::register_detached_cdp_browser(
                p,
                format!("{browser_name} (CDP)"),
                proxy_url,
                profile_str,
                workspace_root,
            );
        }
        if let Some(mut child) = self.child.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = child.wait().await;
                    if let Some(p) = pid {
                        abliterated_security::browser::unregister_detached_cdp_browser(p);
                        abliterated_platform::unregister_active_child_pgid(p);
                    }
                    if let Some(d) = dir {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = fs::remove_dir_all(&d);
                        })
                        .await;
                    }
                });
            } else {
                let _ = std::thread::Builder::new()
                    .name("ablit-headed-reap".into())
                    .spawn(move || {
                        loop {
                            if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(250));
                        }
                        if let Some(p) = pid {
                            abliterated_security::browser::unregister_detached_cdp_browser(p);
                            abliterated_platform::unregister_active_child_pgid(p);
                        }
                        if let Some(d) = dir {
                            let _ = fs::remove_dir_all(&d);
                        }
                    });
            }
        }
    }
}

impl Drop for PgKillGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            abliterated_platform::unregister_active_child_pgid(pid);
            #[cfg(unix)]
            if pid > 0 && pid <= i32::MAX as u32 {
                unsafe {
                    let _ = libc::killpg(pid as libc::pid_t, libc::SIGKILL);
                }
            }
            #[cfg(windows)]
            if pid > 0 {
                if let Some(taskkill) = abliterated_platform::resolve_in_path("taskkill.exe") {
                    let mut tk = std::process::Command::new(taskkill);
                    abliterated_platform::configure_no_window_std(&mut tk);
                    let _ = tk
                        .args(["/PID", &pid.to_string(), "/T", "/F"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
        // Reap child handle BEFORE deleting its ephemeral profile directory (fixes SBX-M2 & SBX-R3 drop race)
        let cleanup_dir = self.cleanup_dir.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let dir_for_reap = cleanup_dir;
            let spawned = std::thread::Builder::new()
                .name("ablit-child-reap".into())
                .spawn(move || {
                    for _ in 0..24 {
                        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    if let Some(dir) = dir_for_reap {
                        let _ = fs::remove_dir_all(&dir);
                    }
                });
            if spawned.is_err() {
                // Fallback if OS thread spawn fails
            }
        } else if let Some(dir) = cleanup_dir {
            let _ = fs::remove_dir_all(&dir);
        }
        if let Some((bin, cname)) = self.container_cleanup.take() {
            abliterated_platform::unregister_active_container_name(&cname);
            let _ = std::thread::Builder::new()
                .name("ablit-container-rm".into())
                .spawn(move || {
                    let mut rm_cmd = std::process::Command::new(&bin);
                    abliterated_platform::configure_no_window_std(&mut rm_cmd);
                    let bin_str = bin.to_string_lossy().to_ascii_lowercase();
                    let is_docker = bin_str.contains("docker");
                    let runtime_hint = if is_docker { "docker" } else { "podman" };
                    let env_key = abliterated_platform::container_socket_env_var(runtime_hint);
                    let has_explicit_socket = std::env::var(env_key)
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false)
                        || (is_docker
                            && std::env::var("DOCKER_CONTEXT")
                                .map(|s| !s.trim().is_empty())
                                .unwrap_or(false));
                    if !has_explicit_socket {
                        if let Some(host_uri) = abliterated_platform::detect_container_socket_host(runtime_hint) {
                            rm_cmd.env(env_key, host_uri);
                        }
                    }
                    let _ = rm_cmd
                        .args(["rm", "-f", &cname])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                });
        }
    }
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.0.is_dir() {
            let _ = fs::remove_dir_all(&self.0);
        } else {
            let _ = fs::remove_file(&self.0);
        }
    }
}

#[derive(Default)]
struct SharedDrainBuf {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    dropped: usize,
}

impl SharedDrainBuf {
    fn snapshot(&self) -> (Vec<u8>, bool) {
        let mut out = self.head.clone();
        if self.dropped == 0 {
            out.extend(self.tail.iter().copied());
            (out, false)
        } else {
            let marker = format!(
                "\n... [{} bytes omitted from middle of sandbox output] ...\n",
                self.dropped
            );
            out.extend_from_slice(marker.as_bytes());
            out.extend(self.tail.iter().copied());
            (out, true)
        }
    }
}

type DrainTaskHandle = (tokio::task::JoinHandle<()>, Arc<std::sync::Mutex<SharedDrainBuf>>);

/// Captures bounded HEAD + TAIL bytes (`head_cap` + remaining tail up to `cap`) into a shared
/// buffer so even if the drain task times out (e.g., an orphan descendant still holds the pipe FD),
/// already-captured stdout/stderr bytes are preserved instead of returning empty output.
fn spawn_drain_capped<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    cap: usize,
) -> DrainTaskHandle {
    let shared = Arc::new(std::sync::Mutex::new(SharedDrainBuf::default()));
    let shared_bg = Arc::clone(&shared);
    let handle = tokio::spawn(async move {
        let head_cap = (cap / 4).min(64 * 1024);
        let tail_cap = cap.saturating_sub(head_cap);
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let mut slice = &buf[..n];
                    let mut guard = shared_bg.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.head.len() < head_cap {
                        let take = (head_cap - guard.head.len()).min(slice.len());
                        guard.head.extend_from_slice(&slice[..take]);
                        slice = &slice[take..];
                    }
                    if !slice.is_empty() && tail_cap > 0 {
                        if slice.len() >= tail_cap {
                            let tail_len = guard.tail.len();
                            guard.dropped = guard
                                .dropped
                                .saturating_add(tail_len + (slice.len() - tail_cap));
                            guard.tail.clear();
                            guard.tail.extend(&slice[slice.len() - tail_cap..]);
                        } else {
                            let overflow = (guard.tail.len() + slice.len()).saturating_sub(tail_cap);
                            if overflow > 0 {
                                guard.tail.drain(..overflow);
                                guard.dropped = guard.dropped.saturating_add(overflow);
                            }
                            guard.tail.extend(slice);
                        }
                    } else if !slice.is_empty() {
                        guard.dropped = guard.dropped.saturating_add(slice.len());
                    }
                }
                Err(_) => break,
            }
        }
    });
    (handle, shared)
}

async fn finish_drain_bounded(
    handle: Option<DrainTaskHandle>,
    timed_out: bool,
) -> (Vec<u8>, bool) {
    let Some((h, shared)) = handle else {
        return (Vec::new(), false);
    };
    let wait_dur = if timed_out {
        Duration::from_secs(2)
    } else {
        Duration::from_secs(5)
    };
    let abort_h = h.abort_handle();
    let timed_out_drain = tokio::time::timeout(wait_dur, h).await.is_err();
    if timed_out_drain {
        abort_h.abort();
    }
    let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
    let (bytes, truncated) = guard.snapshot();
    (bytes, truncated || timed_out_drain)
}

// ============================================================================
// 1. SANDBOX EXEC (Docker / Podman / macOS Seatbelt — SBX-H3 hardened!)
// ============================================================================

pub fn is_safe_oci_image(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 160 || s.starts_with('-') || s.contains("..") {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '-'))
}

#[cfg(target_os = "macos")]
fn is_safe_sbpl_path(p: &str) -> bool {
    !p.is_empty() && !p.chars().any(|c| c == '"' || c == '\\' || c.is_control())
}

#[cfg(target_os = "macos")]
fn build_macos_seatbelt_profile(
    confined_ws: &str,
    scratch_tmp: &Path,
    read_only_workspace: bool,
    allow_network: bool,
    mounted_folders: &[crate::tools::MountedWorkspaceFolder],
) -> Result<String, String> {
    let canonical_ws = fs::canonicalize(confined_ws)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| confined_ws.to_string());
    if !is_safe_sbpl_path(&canonical_ws) {
        return Err("Workspace path contains unsafe characters for Seatbelt profile".into());
    }
    let canonical_tmp = fs::canonicalize(scratch_tmp)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| scratch_tmp.to_string_lossy().to_string());
    if !is_safe_sbpl_path(&canonical_tmp) {
        return Err("Scratch temp path contains unsafe characters for Seatbelt profile".into());
    }

    // Gather and canonicalize ALL protected credential directories (SBX-H3!)
    let mut deny_dirs: Vec<String> = Vec::new();
    let mut push_dir = |p: PathBuf| {
        let raw = p.to_string_lossy().to_string();
        if is_safe_sbpl_path(&raw) && !deny_dirs.contains(&raw) {
            deny_dirs.push(raw);
        }
        if let Ok(canon) = fs::canonicalize(&p) {
            let cs = canon.to_string_lossy().to_string();
            if is_safe_sbpl_path(&cs) && !deny_dirs.contains(&cs) {
                deny_dirs.push(cs);
            }
        }
    };
    for p in protected_credential_dirs() {
        push_dir(p);
    }
    let home = resolve_home_dir();
    if !home.is_empty() && home != "." {
        let h = PathBuf::from(&home);
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".codex",
            ".claude",
            ".hermes",
            ".config/opencode",
            ".config/lyber",
            ".config/abliterated-release",
            ".config/gh",
            ".config/gcloud",
            ".azure",
            ".zsh_history",
            ".bash_history",
            ".python_history",
            "Library/Keychains",
            // Developer token & keystore files (must remain unreadable even when CARGO_HOME/FOUNDRY_DIR are readable)
            ".cargo/credentials",
            ".cargo/credentials.toml",
            ".foundry/keystores",
            ".npmrc",
            ".netrc",
            ".pypirc",
            ".git-credentials",
            ".docker/config.json",
        ] {
            push_dir(h.join(rel));
        }
    }
    for env_key in ["CODEX_HOME", "HERMES_HOME"] {
        if let Ok(custom_dir) = std::env::var(env_key) {
            let trimmed = custom_dir.trim();
            if !trimmed.is_empty() {
                push_dir(PathBuf::from(trimmed));
            }
        }
    }
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        let trimmed = cargo_home.trim();
        if !trimmed.is_empty() {
            let ch = PathBuf::from(trimmed);
            push_dir(ch.join("credentials"));
            push_dir(ch.join("credentials.toml"));
        }
    }
    if let Ok(foundry_dir) = std::env::var("FOUNDRY_DIR") {
        let trimmed = foundry_dir.trim();
        if !trimmed.is_empty() {
            push_dir(PathBuf::from(trimmed).join("keystores"));
        }
    }
    push_dir(PathBuf::from(platform_info().app_data_dir));

    // SBPL uses LAST-MATCH-WINS: emit allows first, then ALL explicit denies LAST so nothing overrides them!
    let mut sb = String::from(
        "(version 1)\n\
         (allow default)\n\
         ;; Deny all writes globally, then allow only dedicated per-run scratch tmp + /dev/null\n\
         (deny file-write* (subpath \"/\"))\n",
    );
    sb.push_str(&format!(
        "(allow file-write* (subpath \"{canonical_tmp}\") (literal \"/dev/null\") (literal \"/dev/tty\"))\n"
    ));
    let escape_sbpl_regex = |s: &str| -> String {
        let mut out = String::with_capacity(s.len() + 16);
        for c in s.chars() {
            if matches!(c, '\\' | '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '"') {
                out.push('\\');
            }
            out.push(c);
        }
        out
    };
    if !read_only_workspace {
        sb.push_str(&format!("(allow file-write* (subpath \"{canonical_ws}\"))\n"));
        // Prevent sandboxed writes from poisoning .git/hooks or .git/config even on case-insensitive APFS (SBX-H3)
        sb.push_str(&format!("(deny file-write* (subpath \"{canonical_ws}/.git\"))\n"));
        sb.push_str(&format!(
            "(deny file-write* (regex #\"^{}/\\.[gG][iI][tT](/|$)\"))\n",
            escape_sbpl_regex(&canonical_ws)
        ));
        for m in mounted_folders {
            if !m.writable {
                continue;
            }
            let canon_m = fs::canonicalize(&m.path)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| m.path.to_string_lossy().to_string());
            if is_safe_sbpl_path(&canon_m) {
                sb.push_str(&format!("(allow file-write* (subpath \"{canon_m}\"))\n"));
                sb.push_str(&format!("(deny file-write* (subpath \"{canon_m}/.git\"))\n"));
                sb.push_str(&format!(
                    "(deny file-write* (regex #\"^{}/\\.[gG][iI][tT](/|$)\"))\n",
                    escape_sbpl_regex(&canon_m)
                ));
            }
        }
    } else {
        sb.push_str(&format!("(deny file-write* (subpath \"{canonical_ws}\"))\n"));
    }
    sb.push_str(
        ";; Deny high-risk macOS IPC services (Keychain SecurityServer, Pasteboard, LaunchServices)\n\
         (deny mach-lookup\n\
           (global-name \"com.apple.SecurityServer\")\n\
           (global-name \"com.apple.securityd.xpc\")\n\
           (global-name \"com.apple.pasteboard.1\")\n\
           (global-name \"com.apple.pboard\")\n\
           (global-name \"com.apple.coreservices.launchservicesd\"))\n",
    );
    sb.push_str(";; Final override: strictly deny BOTH read and write to all credential stores\n");
    for p in &deny_dirs {
        sb.push_str(&format!("(deny file-read* (subpath \"{p}\"))\n"));
        sb.push_str(&format!("(deny file-write* (subpath \"{p}\"))\n"));
    }
    // Permit read-only access to the single PUBLIC MITM CA cert (never the private key!)
    let public_ca = PathBuf::from(platform_info().app_data_dir)
        .join("ca")
        .join("abliterated-ca.pem");
    if let Ok(canon_ca) = fs::canonicalize(&public_ca) {
        let ca_str = canon_ca.to_string_lossy().to_string();
        if is_safe_sbpl_path(&ca_str) {
            sb.push_str(&format!("(allow file-read* (literal \"{ca_str}\"))\n"));
        }
    }
    if !allow_network {
        // Block all inbound & remote IP networking while permitting local AF_UNIX IPC sockets
        // (needed by Node, Python multiprocessing, pytest), EXCEPT host container/daemon sockets!
        sb.push_str("(deny network-inbound)\n");
        sb.push_str("(deny network-outbound (remote ip))\n");
        sb.push_str("(allow network* (local unix))\n");
    }
    // Always deny container/daemon Unix sockets unconditionally (even when allow_network=true)
    // so sandboxed code cannot talk to host Docker/Podman/Colima/OrbStack/Rancher daemons!
    let mut deny_unix_paths: Vec<String> = vec![
        "/var/run/docker.sock".into(),
        "/private/var/run/docker.sock".into(),
    ];
    for raw_sock in ["/var/run/docker.sock", "/private/var/run/docker.sock"] {
        if let Ok(canon) = fs::canonicalize(raw_sock) {
            let s = canon.to_string_lossy().to_string();
            if is_safe_sbpl_path(&s) && !deny_unix_paths.contains(&s) {
                deny_unix_paths.push(s);
            }
        }
    }
    for sock_path in &deny_unix_paths {
        sb.push_str(&format!(
            "(deny network-outbound (remote unix-socket (literal \"{sock_path}\")))\n"
        ));
    }
    if !home.is_empty() && home != "." {
        let home_p = PathBuf::from(&home);
        for sock_rel in [
            ".docker/run/docker.sock",
            ".colima",
            ".orbstack/run",
            ".rd/docker.sock",
            ".local/share/containers/podman/machine",
            "Library/Containers/com.docker.docker/Data",
        ] {
            let joined = home_p.join(sock_rel);
            for cand in [Some(joined.clone()), fs::canonicalize(&joined).ok()]
                .into_iter()
                .flatten()
            {
                let sock_str = cand.to_string_lossy().to_string();
                if is_safe_sbpl_path(&sock_str) {
                    sb.push_str(&format!(
                        "(deny network-outbound (remote unix-socket (subpath \"{sock_str}\")))\n"
                    ));
                }
            }
        }
    }
    Ok(sb)
}

async fn exec_sandbox_tool(
    args: &Value,
    workspace_root: &str,
    read_only_mode: bool,
    quarantine_target_data: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> ToolExecutionResult {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("status")
        .trim()
        .to_ascii_lowercase();

    if action == "status" {
        let live_proxy_addr = match extras.live_proxy {
            Some(p) => p.running_bind_addr_for_workspace(workspace_root),
            None => extras.active_proxy_addr.map(str::to_string),
        };
        let status = detect_sandbox_browser_status(
            Some(workspace_root),
            live_proxy_addr,
        )
        .await;
        let json_out = serde_json::to_string_pretty(&status).unwrap_or_default();
        let summary = format!(
            "Sandbox status: recommended={} (docker={}, podman={}, seatbelt={})",
            status.recommended_sandbox.as_deref().unwrap_or("none"),
            status.docker_running,
            status.podman_running,
            status.seatbelt_available
        );
        return ok_res("local", summary, json_out, started, None);
    }

    if action != "run" {
        return err_res(
            format!("Unsupported sandbox_exec action '{action}'. Use 'status' or 'run'."),
            false,
            "local",
            started,
        );
    }

    if read_only_mode {
        return err_res(
            "sandbox_exec action='run' is blocked in read-only sub-agent/lane mode (only action='status' is allowed).".into(),
            true,
            "local",
            started,
        );
    }

    let command = args
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if command.is_empty() {
        return err_res("sandbox_exec requires non-empty 'command'".into(), false, "local", started);
    }
    if command.len() > 8_192 {
        return err_res("sandbox_exec command exceeds 8 KiB safety cap".into(), false, "local", started);
    }

    let confined_ws = match resolve_confined_workspace_path(workspace_root, "") {
        Ok(p) => p,
        Err(e) => return err_res(e, true, "local", started),
    };
    let req_cwd = args
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (effective_host_cwd, container_workdir) = if let Some(rel) = req_cwd {
        let resolved = match resolve_confined_workspace_path(workspace_root, rel) {
            Ok(p) => p,
            Err(e) => return err_res(e, true, "local", started),
        };
        if !abliterated_platform::path_starts_with_platform(
            Path::new(&resolved),
            Path::new(&confined_ws),
        ) {
            return err_res(
                "BLOCKED: sandbox_exec cwd must stay inside the active workspace root (external mounted folders are not mounted into sandboxes).".into(),
                true,
                "local",
                started,
            );
        }
        if !Path::new(&resolved).is_dir() {
            return err_res(
                format!("sandbox_exec cwd '{rel}' is not an existing directory inside the workspace."),
                false,
                "local",
                started,
            );
        }
        let rel_inside = abliterated_platform::strip_prefix_platform(
            Path::new(&resolved),
            Path::new(&confined_ws),
        )
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
        let ctr_wd = if rel_inside.is_empty() {
            "/workspace".to_string()
        } else {
            format!("/workspace/{rel_inside}")
        };
        (resolved, ctr_wd)
    } else {
        (confined_ws.clone(), "/workspace".to_string())
    };

    let req_runtime_raw = args
        .get("runtime")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase();
    let policy_runtime = extras.default_sandbox_runtime.unwrap_or("none").trim();
    if policy_runtime.is_empty()
        || policy_runtime.eq_ignore_ascii_case("none")
        || policy_runtime.eq_ignore_ascii_case("off")
    {
        return err_res(
            "Sandbox isolation is OFF by default (Settings → Security & Scope → Sandbox Mode). Run commands directly with pty_exec, or enable macOS Seatbelt / Container sandbox in Settings.".into(),
            true,
            "local",
            started,
        );
    }
    let req_runtime = if policy_runtime == "container" {
        match req_runtime_raw.as_str() {
            "auto" | "container" => "container".to_string(),
            "docker" => "docker".to_string(),
            "podman" => "podman".to_string(),
            other => {
                return err_res(
                    format!(
                        "Blocked: strict OCI container sandbox policy is active in Settings → Security & Scope (refusing requested runtime '{other}'). Start Docker or Podman or change the sandbox policy."
                    ),
                    true,
                    "local",
                    started,
                );
            }
        }
    } else if req_runtime_raw == "auto" {
        match policy_runtime {
            "macos-sandbox-exec" | "seatbelt" => "seatbelt".to_string(),
            "docker" => "docker".to_string(),
            "podman" => "podman".to_string(),
            _ => "auto".to_string(),
        }
    } else {
        req_runtime_raw
    };
    let allow_network = args.get("allow_network").and_then(Value::as_bool).unwrap_or(false);
    let read_only_ws = args.get("read_only_workspace").and_then(Value::as_bool).unwrap_or(true);
    let memory_mb = args
        .get("memory_mb")
        .and_then(Value::as_u64)
        .unwrap_or(512)
        .clamp(64, 4096);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(90)
        .clamp(5, 300);

    // Fast-path: avoid spawning 3–6s `docker info` / `podman info` probes when seatbelt is explicitly requested!
    let (chosen, status_opt) = if req_runtime == "seatbelt" {
        ("seatbelt".to_string(), None)
    } else {
        let st = detect_sandbox_browser_status(
            Some(workspace_root),
            extras.active_proxy_addr.map(str::to_string),
        )
        .await;
        let pick = if req_runtime == "auto" {
            st.recommended_sandbox.clone().unwrap_or_default()
        } else if req_runtime == "container" {
            if st.docker_running {
                "docker".to_string()
            } else if st.podman_running {
                "podman".to_string()
            } else {
                "container_unavailable".to_string()
            }
        } else {
            req_runtime
        };
        (pick, Some(st))
    };

    if chosen == "container_unavailable" {
        return err_res(
            "Strict OCI container sandbox is configured, but neither Docker nor Podman daemon is running. Start Docker Desktop / Colima / Podman or switch sandbox mode in Settings → Security & Scope.".into(),
            true,
            "local",
            started,
        );
    }

    match chosen.as_str() {
        "docker" | "podman" => {
            // SBX-H3: Never bind-mount $HOME or any ancestor of protected credential dirs into an untrusted container!
            let protected = protected_credential_dirs();
            if is_ancestor_of_any_dir(Path::new(&confined_ws), &protected) {
                return err_res(
                    "Refusing to mount workspace into container sandbox because it contains operator credential directories (e.g. $HOME). Open a dedicated project subfolder first.".into(),
                    true,
                    "local",
                    started,
                );
            }
            #[cfg(unix)]
            if confined_ws.contains(':') {
                return err_res(
                    "Refusing container bind-mount: Unix workspace path contains ':' which conflicts with Docker -v syntax.".into(),
                    true,
                    "local",
                    started,
                );
            }

            let bin_opt = if chosen == "docker" {
                let st = status_opt.as_ref();
                if !st.is_some_and(|s| s.docker_running) {
                    return err_res(
                        "Docker daemon is not running. Start Docker Desktop or use runtime='seatbelt' on macOS.".into(),
                        false,
                        "local",
                        started,
                    );
                }
                st.and_then(|s| s.docker_path.as_deref()).map(PathBuf::from)
            } else {
                let st = status_opt.as_ref();
                if !st.is_some_and(|s| s.podman_running) {
                    return err_res(
                        "Podman machine/daemon is not running. Start Podman or use runtime='seatbelt' on macOS.".into(),
                        false,
                        "local",
                        started,
                    );
                }
                st.and_then(|s| s.podman_path.as_deref()).map(PathBuf::from)
            };
            let Some(bin) = bin_opt else {
                return err_res(
                    format!("Container runtime '{chosen}' not installed."),
                    false,
                    "local",
                    started,
                );
            };
            let image = args
                .get("image")
                .and_then(Value::as_str)
                .unwrap_or("alpine:3.20")
                .trim();
            if !is_safe_oci_image(image) {
                return err_res(
                    format!("Rejected unsafe container image name '{image}'."),
                    true,
                    "local",
                    started,
                );
            }
            let strip_win_verbatim = |raw: &str| -> String {
                raw.strip_prefix(r"\\?\UNC\")
                    .map(|r| format!(r"\\{r}"))
                    .or_else(|| raw.strip_prefix(r"\\?\").map(String::from))
                    .unwrap_or_else(|| raw.to_string())
            };
            let host_ws_mount = strip_win_verbatim(&confined_ws);
            let cname = format!("ablit-sbx-{}", &Uuid::new_v4().to_string()[..12]);
            let mount_spec = format!(
                "{host_ws_mount}:/workspace:{}",
                if read_only_ws { "ro" } else { "rw" }
            );
            let net_mode = if allow_network { "bridge" } else { "none" };
            let mem_arg = format!("{memory_mb}m");

            let mut cmd = Command::new(&bin);
            #[cfg(windows)]
            cmd.creation_flags(abliterated_platform::WINDOWS_CREATE_NO_WINDOW);
            cmd.env_clear();
            for (k, v) in abliterated_platform::scrubbed_non_tty_worker_env(true) {
                cmd.env(k, v);
            }
            apply_safe_container_socket_env(&mut cmd, chosen == "docker");
            let mut docker_args: Vec<String> = vec![
                "run".into(),
                "--rm".into(),
                "--name".into(),
                cname.clone(),
                "--cap-drop=ALL".into(),
                "--security-opt=no-new-privileges:true".into(),
                "--pids-limit=256".into(),
                "--cpus=2".into(),
                "--memory".into(),
                mem_arg,
                "--network".into(),
                net_mode.into(),
                "-e".into(),
                "CI=1".into(),
                "-e".into(),
                "DEBIAN_FRONTEND=noninteractive".into(),
                "-e".into(),
                "PIP_NO_INPUT=1".into(),
                "-e".into(),
                "NPM_CONFIG_YES=true".into(),
                "-e".into(),
                "TERM=dumb".into(),
                "-e".into(),
                "NO_COLOR=1".into(),
                "-v".into(),
                mount_spec,
            ];
            // Protect host `.git` from container writes (hook/config RCE parity with Seatbelt)
            // Fail closed if `.git` is a symlink so an untrusted repo cannot bind-mount host secrets.
            let git_dir = Path::new(&confined_ws).join(".git");
            if !read_only_ws {
                match std::fs::symlink_metadata(&git_dir) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return err_res(
                            "BLOCKED sandbox_exec: refusing container mount because workspace .git is a symlink".into(),
                            true,
                            "blocked",
                            started,
                        );
                    }
                    Ok(_) => {
                        docker_args.push("-v".into());
                        let host_git = strip_win_verbatim(&git_dir.to_string_lossy());
                        docker_args.push(format!("{host_git}:/workspace/.git:ro"));
                    }
                    Err(_) => {}
                }
            }
            // Also bind-mount any operator/agent-mounted external workspace folders to deterministic POSIX
            // `/mnt/abliterated-mount-{idx}` paths (honoring ro/rw + fail-closed .git symlink protection)
            for (idx, m) in crate::tools::list_mounted_workspace_folders(workspace_root)
                .into_iter()
                .enumerate()
            {
                let Ok(canon_m) = std::fs::canonicalize(&m.path) else {
                    continue;
                };
                if is_protected_credential_path(&canon_m)
                    || is_ancestor_of_any_dir(&canon_m, &protected)
                {
                    continue;
                }
                let host_m = strip_win_verbatim(&canon_m.to_string_lossy());
                #[cfg(unix)]
                if host_m.contains(':') {
                    continue;
                }
                let m_ro = read_only_ws || !m.writable;
                let container_m = format!("/mnt/abliterated-mount-{idx}");
                docker_args.push("-v".into());
                docker_args.push(format!("{host_m}:{container_m}:{}", if m_ro { "ro" } else { "rw" }));
                if !m_ro {
                    let m_git = canon_m.join(".git");
                    match std::fs::symlink_metadata(&m_git) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return err_res(
                                format!(
                                    "BLOCKED sandbox_exec: refusing container mount because mounted folder '{}' has symlinked .git",
                                    canon_m.display()
                                ),
                                true,
                                "blocked",
                                started,
                            );
                        }
                        Ok(_) => {
                            let host_m_git = strip_win_verbatim(&m_git.to_string_lossy());
                            docker_args.push("-v".into());
                            docker_args.push(format!("{host_m_git}:{container_m}/.git:ro"));
                        }
                        Err(_) => {}
                    }
                }
            }
            docker_args.extend([
                "-w".into(),
                container_workdir.clone(),
                "--entrypoint=".into(),
                image.to_string(),
                "sh".into(),
                "-c".into(),
                command.to_string(),
            ]);
            cmd.args(&docker_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

            #[cfg(unix)]
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::setpgid(0, 0);
                    Ok(())
                });
            }

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    return err_res(
                        format!("Failed launching {chosen} sandbox: {e}"),
                        false,
                        "local",
                        started,
                    )
                }
            };
            let mut guard = PgKillGuard {
                child: None,
                pid: child.id(),
                container_cleanup: Some((bin.clone(), cname.clone())),
                cleanup_dir: None,
            };
            guard.register_exit_hooks();

            let stdout_h = child
                .stdout
                .take()
                .map(|r| spawn_drain_capped(r, MAX_SANDBOX_OUTPUT_BYTES));
            let stderr_h = child
                .stderr
                .take()
                .map(|r| spawn_drain_capped(r, MAX_SANDBOX_OUTPUT_BYTES));

            let wait_res = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await;
            let (exit_code, timed_out) = match wait_res {
                Ok(Ok(st)) => {
                    guard.disarm();
                    (st.code().unwrap_or(-1), false)
                }
                Ok(Err(e)) => {
                    drop(guard);
                    return err_res(format!("Sandbox wait error: {e}"), false, "local", started);
                }
                Err(_) => {
                    let _ = child.kill().await;
                    drop(guard);
                    (-1, true)
                }
            };
            let (stdout_b, out_trunc) = finish_drain_bounded(stdout_h, timed_out).await;
            let (stderr_b, err_trunc) = finish_drain_bounded(stderr_h, timed_out).await;
            let clean_stdout = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(&stdout_b));
            let clean_stderr = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(&stderr_b));
            let body = format!(
                "runtime={chosen} image={image} cwd={container_workdir} network={net_mode} workspace={} exit={exit_code}{}\n--- STDOUT ---\n{}{}\n--- STDERR ---\n{}{}",
                if read_only_ws { "ro" } else { "rw" },
                if timed_out { format!(" [TIMED OUT after {timeout_secs}s]") } else { String::new() },
                clean_stdout,
                if out_trunc { "\n[stdout compacted with head+tail cap at 256 KiB]" } else { "" },
                clean_stderr,
                if err_trunc { "\n[stderr compacted with head+tail cap at 256 KiB]" } else { "" },
            );
            let wrapped = wrap_quarantine("sandbox_exec", &body, quarantine_target_data);
            if timed_out {
                return err_res(wrapped, false, "local", started);
            }
            ToolExecutionResult {
                ok: exit_code == 0,
                blocked: false,
                scope_status: "local".into(),
                summary: format!("Sandbox ({chosen}/{image}) exited {exit_code}"),
                output: wrapped,
                duration_ms: started.elapsed().as_millis() as u64,
                file_path: None,
                checkpoint_id: None,
            }
        }
        "seatbelt" => {
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (confined_ws, allow_network, read_only_ws, timeout_secs);
                return err_res(
                    "macOS Seatbelt sandbox is only available on macOS.".into(),
                    false,
                    "local",
                    started,
                );
            }
            #[cfg(target_os = "macos")]
            {
                // Dedicated per-run scratch tmp directory instead of opening all of /private/var/folders (SBX-H3)
                let scratch_tmp =
                    std::env::temp_dir().join(format!("ablit-sbx-tmp-{}", Uuid::new_v4()));
                if let Err(e) = ensure_private_dir(&scratch_tmp, "seatbelt scratch temp") {
                    return err_res(e, false, "local", started);
                }
                let _tmp_guard = TempPathGuard(scratch_tmp.clone());

                let mounted_folders = crate::tools::list_mounted_workspace_folders(workspace_root);
                let profile = match build_macos_seatbelt_profile(
                    &confined_ws,
                    &scratch_tmp,
                    read_only_ws,
                    allow_network,
                    &mounted_folders,
                ) {
                    Ok(p) => p,
                    Err(e) => return err_res(e, true, "local", started),
                };
                let sb_path =
                    std::env::temp_dir().join(format!("ablit-sbx-{}.sb", Uuid::new_v4()));
                let _sb_guard = TempPathGuard(sb_path.clone());
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut opts = fs::OpenOptions::new();
                    opts.write(true).create_new(true).mode(0o600);
                    let mut f = match opts.open(&sb_path) {
                        Ok(f) => f,
                        Err(e) => {
                            return err_res(
                                format!("Failed writing Seatbelt profile: {e}"),
                                false,
                                "local",
                                started,
                            )
                        }
                    };
                    if let Err(e) = f.write_all(profile.as_bytes()) {
                        return err_res(
                            format!("Failed saving Seatbelt profile: {e}"),
                            false,
                            "local",
                            started,
                        );
                    }
                }

                let mut cmd = Command::new("/usr/bin/sandbox-exec");
                cmd.env_clear();
                let mut sbx_env = abliterated_platform::scrubbed_non_tty_worker_env(true);
                abliterated_platform::append_workspace_local_bins_to_env(&mut sbx_env, Path::new(&effective_host_cwd));
                abliterated_platform::append_workspace_local_bins_to_env(&mut sbx_env, Path::new(workspace_root));
                for (k, v) in sbx_env {
                    cmd.env(k, v);
                }
                let sbx_home = scratch_tmp.join("home");
                let sbx_cache = scratch_tmp.join("cache");
                let _ = fs::create_dir_all(&sbx_home);
                let _ = fs::create_dir_all(&sbx_cache);
                // Preserve read-only host toolchain roots so rustup/cargo/pyenv/volta/nvm/go/foundry/bun/deno/mise
                // still locate installed runtimes even though HOME is isolated to scratch_tmp/home.
                // Seatbelt continues to deny all writes outside workspace/scratch_tmp and all credential reads.
                let real_home = resolve_home_dir();
                if !real_home.is_empty() && real_home != "." {
                    let rh = PathBuf::from(&real_home);
                    for (env_key, rel_dir) in [
                        ("RUSTUP_HOME", ".rustup"),
                        ("CARGO_HOME", ".cargo"),
                        ("PYENV_ROOT", ".pyenv"),
                        ("VOLTA_HOME", ".volta"),
                        ("NVM_DIR", ".nvm"),
                        ("FNM_DIR", ".fnm"),
                        ("BUN_INSTALL", ".bun"),
                        ("DENO_INSTALL", ".deno"),
                        ("ASDF_DATA_DIR", ".asdf"),
                        ("MISE_DATA_DIR", ".local/share/mise"),
                        ("PNPM_HOME", "Library/pnpm"),
                        ("GOPATH", "go"),
                        ("FOUNDRY_DIR", ".foundry"),
                        ("ELAN_HOME", ".elan"),
                        ("SOLANA_HOME", ".local/share/solana"),
                        ("AVM_HOME", ".avm"),
                        ("PDTM_HOME", ".pdtm"),
                        ("PLAYWRIGHT_BROWSERS_PATH", "Library/Caches/ms-playwright"),
                    ] {
                        if std::env::var_os(env_key).is_none() {
                            let candidate = rh.join(rel_dir);
                            if candidate.is_dir() {
                                cmd.env(env_key, candidate);
                            }
                        }
                    }
                }
                if read_only_ws {
                    cmd.env("CARGO_TARGET_DIR", sbx_cache.join("cargo-target"));
                }
                cmd.env("TMPDIR", &scratch_tmp)
                    .env("HOME", &sbx_home)
                    .env("XDG_CACHE_HOME", &sbx_cache)
                    .env("XDG_CONFIG_HOME", &sbx_home)
                    .env("XDG_DATA_HOME", &sbx_home)
                    .env("NPM_CONFIG_CACHE", sbx_cache.join("npm"))
                    .env("GOCACHE", sbx_cache.join("go"))
                    .env("PIP_CACHE_DIR", sbx_cache.join("pip"))
                    .env("UV_CACHE_DIR", sbx_cache.join("uv"))
                    .env("PYTHONDONTWRITEBYTECODE", "1");
                cmd.current_dir(&effective_host_cwd)
                    .arg("-f")
                    .arg(&sb_path)
                    .args(["/bin/sh", "-c", command])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);

                unsafe {
                    cmd.pre_exec(|| {
                        let _ = libc::setpgid(0, 0);
                        Ok(())
                    });
                }

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        return err_res(
                            format!("Failed launching macOS Seatbelt sandbox: {e}"),
                            false,
                            "local",
                            started,
                        )
                    }
                };
                let mut guard = PgKillGuard {
                    child: None,
                    pid: child.id(),
                    container_cleanup: None,
                    cleanup_dir: None,
                };
                guard.register_exit_hooks();
                let stdout_h = child
                    .stdout
                    .take()
                    .map(|r| spawn_drain_capped(r, MAX_SANDBOX_OUTPUT_BYTES));
                let stderr_h = child
                    .stderr
                    .take()
                    .map(|r| spawn_drain_capped(r, MAX_SANDBOX_OUTPUT_BYTES));

                let wait_res =
                    tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await;
                let (exit_code, timed_out) = match wait_res {
                    Ok(Ok(st)) => {
                        // Terminate any stray background descendants left in the Seatbelt process
                        // group before disarming so pipe FDs close promptly and orphans don't leak.
                        if let Some(pid) = guard.pid {
                            if pid > 0 && pid <= i32::MAX as u32 {
                                unsafe {
                                    let _ = libc::killpg(pid as libc::pid_t, libc::SIGKILL);
                                }
                            }
                        }
                        guard.disarm();
                        (st.code().unwrap_or(-1), false)
                    }
                    Ok(Err(e)) => {
                        drop(guard);
                        return err_res(format!("Seatbelt wait error: {e}"), false, "local", started);
                    }
                    Err(_) => {
                        let _ = child.kill().await;
                        drop(guard);
                        (-1, true)
                    }
                };
                let (stdout_b, out_trunc) = finish_drain_bounded(stdout_h, timed_out).await;
                let (stderr_b, err_trunc) = finish_drain_bounded(stderr_h, timed_out).await;
                let clean_stdout = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(&stdout_b));
                let clean_stderr = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(&stderr_b));
                let body = format!(
                    "runtime=macos-seatbelt cwd={effective_host_cwd} network={} workspace={} exit={exit_code}{}\n--- STDOUT ---\n{}{}\n--- STDERR ---\n{}{}",
                    if allow_network { "allowed" } else { "denied" },
                    if read_only_ws { "ro" } else { "rw" },
                    if timed_out { format!(" [TIMED OUT after {timeout_secs}s]") } else { String::new() },
                    clean_stdout,
                    if out_trunc { "\n[stdout compacted with head+tail cap at 256 KiB]" } else { "" },
                    clean_stderr,
                    if err_trunc { "\n[stderr compacted with head+tail cap at 256 KiB]" } else { "" },
                );
                let wrapped = wrap_quarantine("sandbox_exec", &body, quarantine_target_data);
                if timed_out {
                    return err_res(wrapped, false, "local", started);
                }
                ToolExecutionResult {
                    ok: exit_code == 0,
                    blocked: false,
                    scope_status: "local".into(),
                    summary: format!("Sandbox (seatbelt) exited {exit_code}"),
                    output: wrapped,
                    duration_ms: started.elapsed().as_millis() as u64,
                    file_path: None,
                    checkpoint_id: None,
                }
            }
        }
        other => err_res(
            format!(
                "No usable sandbox runtime for '{other}'. Install/start Docker or Podman (or use macOS Seatbelt)."
            ),
            false,
            "local",
            started,
        ),
    }
}

// ============================================================================
// 2. PROXY POOL AGENT TOOL (Upstream Proxy Lists, Rotation & Health Probing)
// ============================================================================

async fn exec_proxy_pool_tool(
    args: &Value,
    thread_id: &str,
    read_only_mode: bool,
    started: Instant,
) -> ToolExecutionResult {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("status")
        .trim()
        .to_ascii_lowercase();
    let pool = global_proxy_pool();
    let emit_pool_update = |snap: &abliterated_security::proxy_pool::ProxyPoolSnapshot| {
        if let Ok(val) = serde_json::to_value(snap) {
            crate::autonomous_tools::push_pending_ui_event(
                thread_id,
                crate::autonomous_tools::AutonomousUiNotification::ProxyPoolUpdated { snapshot: val },
            );
        }
    };

    match action.as_str() {
        "status" | "list" => {
            let snap = pool.snapshot();
            let out = serde_json::to_string_pretty(&snap).unwrap_or_default();
            ok_res(
                "local",
                format!(
                    "Proxy pool: strategy={} ({} total, {} enabled, {} healthy)",
                    snap.strategy.as_str(),
                    snap.total,
                    snap.enabled_count,
                    snap.healthy_count
                ),
                out,
                started,
                None,
            )
        }
        "import" => {
            if read_only_mode {
                return err_res(
                    "proxy_pool action='import' is blocked in read-only mode.".into(),
                    true,
                    "local",
                    started,
                );
            }
            let raw = args
                .get("proxies_text")
                .and_then(Value::as_str)
                .unwrap_or("");
            if raw.trim().is_empty() {
                return err_res(
                    "proxy_pool action='import' requires non-empty 'proxies_text'.".into(),
                    false,
                    "local",
                    started,
                );
            }
            let replace = args.get("replace").and_then(Value::as_bool).unwrap_or(false);
            let (snap, added, skipped) = pool.import_list(raw, replace);
            emit_pool_update(&snap);
            let out = serde_json::to_string_pretty(&json!({
                "added": added,
                "skipped": skipped,
                "pool": snap,
            }))
            .unwrap_or_default();
            ok_res(
                "local",
                format!(
                    "Imported {added} proxy entries ({skipped} skipped) · strategy={}",
                    snap.strategy.as_str()
                ),
                out,
                started,
                None,
            )
        }
        "set_strategy" => {
            if read_only_mode {
                return err_res(
                    "proxy_pool action='set_strategy' is blocked in read-only mode.".into(),
                    true,
                    "local",
                    started,
                );
            }
            let raw = args
                .get("strategy")
                .and_then(Value::as_str)
                .unwrap_or("off");
            let strat = ProxyRotationStrategy::parse(raw);
            let snap = pool.set_strategy(strat);
            emit_pool_update(&snap);
            ok_res(
                "local",
                format!("Proxy pool rotation strategy set to '{}'", snap.strategy.as_str()),
                serde_json::to_string_pretty(&snap).unwrap_or_default(),
                started,
                None,
            )
        }
        "toggle" => {
            if read_only_mode {
                return err_res(
                    "proxy_pool action='toggle' is blocked in read-only mode.".into(),
                    true,
                    "local",
                    started,
                );
            }
            let entry_id = args
                .get("entry_id")
                .or_else(|| args.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if entry_id.is_empty() {
                return err_res(
                    "proxy_pool action='toggle' requires 'entry_id'.".into(),
                    false,
                    "local",
                    started,
                );
            }
            let current_snap = pool.snapshot();
            let Some(existing) = current_snap.entries.iter().find(|e| e.id == entry_id) else {
                return err_res(
                    format!("Proxy pool entry '{entry_id}' not found."),
                    false,
                    "local",
                    started,
                );
            };
            let next_enabled = args
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(!existing.enabled);
            let snap = pool.set_entry_enabled(entry_id, next_enabled);
            emit_pool_update(&snap);
            ok_res(
                "local",
                format!(
                    "Proxy pool entry '{entry_id}' {}",
                    if next_enabled { "enabled" } else { "disabled" }
                ),
                serde_json::to_string_pretty(&snap).unwrap_or_default(),
                started,
                None,
            )
        }
        "remove" => {
            if read_only_mode {
                return err_res(
                    "proxy_pool action='remove' is blocked in read-only mode.".into(),
                    true,
                    "local",
                    started,
                );
            }
            let entry_id = args
                .get("entry_id")
                .or_else(|| args.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if entry_id.is_empty() {
                return err_res(
                    "proxy_pool action='remove' requires 'entry_id'.".into(),
                    false,
                    "local",
                    started,
                );
            }
            let before_total = pool.snapshot().total;
            let snap = pool.remove_entry(entry_id);
            if snap.total == before_total {
                return err_res(
                    format!("Proxy pool entry '{entry_id}' not found."),
                    false,
                    "local",
                    started,
                );
            }
            emit_pool_update(&snap);
            ok_res(
                "local",
                format!("Removed proxy pool entry '{entry_id}' ({} remaining)", snap.total),
                serde_json::to_string_pretty(&snap).unwrap_or_default(),
                started,
                None,
            )
        }
        "health_check" => {
            if read_only_mode {
                return err_res(
                    "proxy_pool action='health_check' is blocked in read-only mode.".into(),
                    true,
                    "local",
                    started,
                );
            }
            let snap = pool.probe_all().await;
            emit_pool_update(&snap);
            ok_res(
                "local",
                format!(
                    "Probed proxy pool: {}/{} healthy",
                    snap.healthy_count, snap.enabled_count
                ),
                serde_json::to_string_pretty(&snap).unwrap_or_default(),
                started,
                None,
            )
        }
        "clear" => {
            if read_only_mode {
                return err_res(
                    "proxy_pool action='clear' is blocked in read-only mode.".into(),
                    true,
                    "local",
                    started,
                );
            }
            let snap = pool.clear();
            emit_pool_update(&snap);
            ok_res(
                "local",
                "Cleared upstream proxy pool".into(),
                serde_json::to_string_pretty(&snap).unwrap_or_default(),
                started,
                None,
            )
        }
        other => err_res(
            format!("Unsupported proxy_pool action '{other}'. Use status | list | import | set_strategy | toggle | remove | health_check | clear."),
            false,
            "local",
            started,
        ),
    }
}

// ============================================================================
// 3. HEADLESS / HEADED BROWSER (Cancel-Safe RFC 6455 CDP + Per-Request Fetch RoE)
// ============================================================================

/// Minimal RFC 3174 / FIPS 180-4 SHA-1 solely for RFC 6455 Sec-WebSocket-Accept handshake verification.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn ws_accept_key(client_key_b64: &str) -> String {
    let mut combined = client_key_b64.as_bytes().to_vec();
    combined.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(sha1_digest(&combined))
}

/// Cancel-safe RFC 6455 loopback CDP client with per-request Fetch RoE Scope Broker enforcement!
struct CdpSession {
    stream: TcpStream,
    read_buf: Vec<u8>,
    assembled: Vec<u8>,
    next_id: u64,
    scope_rules: Vec<ScopeRule>,
    mandatory_scope_attestation: bool,
    skip_host_dns: bool,
    main_frame_id: Option<String>,
    dns_cache: HashMap<(String, u16), bool>,
    origin_scoped_headers: Option<(String, Vec<(String, String)>)>,
    network_log: Vec<Value>,
    blocked_requests: Vec<String>,
    console_errors: Vec<String>,
    dialogs: Vec<Value>,
    last_doc_status: Option<u16>,
    last_doc_headers: HashMap<String, String>,
}

impl CdpSession {
    async fn connect(
        ws_url: &str,
        scope_rules: Vec<ScopeRule>,
        mandatory_scope_attestation: bool,
        skip_host_dns: bool,
    ) -> Result<Self, String> {
        let parsed = Url::parse(ws_url).map_err(|e| format!("Invalid CDP WS URL: {e}"))?;
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Err("Refusing non-loopback CDP WebSocket target".into());
        }
        let port = parsed.port().ok_or("CDP WebSocket URL missing port")?;
        let mut path = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("Failed connecting to Chromium CDP at {host}:{port}: {e}"))?;
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("RNG error: {e}"))?;
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(nonce);
        let expected_accept = ws_accept_key(&key_b64);

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key_b64}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("CDP handshake write failed: {e}"))?;

        let mut hdr_buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while hdr_buf.len() < 8192 {
            let n = stream
                .read(&mut byte)
                .await
                .map_err(|e| format!("CDP handshake read failed: {e}"))?;
            if n == 0 {
                return Err("CDP closed during WebSocket handshake".into());
            }
            hdr_buf.push(byte[0]);
            if hdr_buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !hdr_buf.ends_with(b"\r\n\r\n") {
            return Err("CDP WebSocket handshake headers exceeded 8 KiB".into());
        }
        let hdr_str = String::from_utf8_lossy(&hdr_buf);
        if !hdr_str.starts_with("HTTP/1.1 101") || !hdr_str.contains(&expected_accept) {
            return Err(format!(
                "Unexpected CDP WebSocket handshake response: {}",
                safe_truncate_prefix(&hdr_str, 160)
            ));
        }
        Ok(Self {
            stream,
            read_buf: Vec::with_capacity(8192),
            assembled: Vec::new(),
            next_id: 1,
            scope_rules,
            mandatory_scope_attestation,
            skip_host_dns,
            main_frame_id: None,
            dns_cache: HashMap::new(),
            origin_scoped_headers: None,
            network_log: Vec::new(),
            blocked_requests: Vec::new(),
            console_errors: Vec::new(),
            dialogs: Vec::new(),
            last_doc_status: None,
            last_doc_headers: HashMap::new(),
        })
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        getrandom::getrandom(&mut mask).map_err(|e| format!("RNG error: {e}"))?;
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| format!("CDP write error: {e}"))
    }

    /// Tries to parse one complete WebSocket frame from `self.read_buf` without touching the socket.
    fn try_parse_buffered_frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>, String> {
        if self.read_buf.len() < 2 {
            return Ok(None);
        }
        let fin = (self.read_buf[0] & 0x80) != 0;
        let opcode = self.read_buf[0] & 0x0F;
        let masked = (self.read_buf[1] & 0x80) != 0;
        let len7 = (self.read_buf[1] & 0x7F) as u64;
        let mut pos = 2usize;
        let payload_len_u64: u64 = if len7 == 126 {
            if self.read_buf.len() < pos + 2 {
                return Ok(None);
            }
            let v = u16::from_be_bytes([self.read_buf[pos], self.read_buf[pos + 1]]) as u64;
            pos += 2;
            v
        } else if len7 == 127 {
            if self.read_buf.len() < pos + 8 {
                return Ok(None);
            }
            let v = u64::from_be_bytes([
                self.read_buf[pos],
                self.read_buf[pos + 1],
                self.read_buf[pos + 2],
                self.read_buf[pos + 3],
                self.read_buf[pos + 4],
                self.read_buf[pos + 5],
                self.read_buf[pos + 6],
                self.read_buf[pos + 7],
            ]);
            pos += 8;
            v
        } else {
            len7
        };

        // SBX-H2: validate u64 BEFORE cast and enforce RFC 6455 control frame bounds
        if matches!(opcode, 0x8..=0xA) && (!fin || payload_len_u64 > 125) {
            return Err("Invalid RFC 6455 control frame (fragmented or >125B)".into());
        }
        if payload_len_u64 > MAX_CDP_FRAME_BYTES as u64 {
            return Err("CDP WebSocket frame exceeded 16 MiB safety bound".into());
        }
        let payload_len = payload_len_u64 as usize;
        if self.assembled.len().saturating_add(payload_len) > MAX_CDP_FRAME_BYTES {
            return Err("CDP WebSocket assembled message exceeded 16 MiB safety bound".into());
        }
        let mask_len = if masked { 4 } else { 0 };
        let total_needed = pos
            .checked_add(mask_len)
            .and_then(|v| v.checked_add(payload_len))
            .ok_or("CDP frame length overflow")?;
        if self.read_buf.len() < total_needed {
            return Ok(None);
        }
        let mask_key = if masked {
            let m = [
                self.read_buf[pos],
                self.read_buf[pos + 1],
                self.read_buf[pos + 2],
                self.read_buf[pos + 3],
            ];
            pos += 4;
            Some(m)
        } else {
            None
        };
        let mut payload = self.read_buf[pos..pos + payload_len].to_vec();
        self.read_buf.drain(..total_needed);
        if let Some(m) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        Ok(Some((fin, opcode, payload)))
    }

    /// 100% cancel-safe message reader: dropping a `tokio::time::timeout` never loses partial bytes!
    async fn read_text_message(&mut self) -> Result<String, String> {
        loop {
            while let Some((fin, opcode, payload)) = self.try_parse_buffered_frame()? {
                match opcode {
                    0x8 => return Err("CDP WebSocket closed by Chromium".into()),
                    0x9 => {
                        let _ = self.send_frame(0xA, &payload).await;
                    }
                    0xA => {}
                    0x0..=0x2 => {
                        self.assembled.extend_from_slice(&payload);
                        if fin {
                            let done = std::mem::take(&mut self.assembled);
                            return String::from_utf8(done)
                                .map_err(|e| format!("Invalid UTF-8 in CDP message: {e}"));
                        }
                    }
                    _ => {}
                }
            }
            if self.read_buf.len() > MAX_CDP_FRAME_BYTES + 1024 {
                return Err("CDP read buffer exceeded 16 MiB safety bound".into());
            }
            let mut tmp = [0u8; 8192];
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("CDP read error: {e}"))?;
            if n == 0 {
                return Err("CDP WebSocket EOF".into());
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn send_fire_and_forget_session(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) {
        let id = self.next_id;
        self.next_id += 1;
        let mut req = json!({ "id": id, "method": method, "params": params });
        if let Some(sid) = session_id {
            req["sessionId"] = Value::String(sid.to_string());
        }
        let _ = self.send_frame(0x1, req.to_string().as_bytes()).await;
    }

    async fn handle_event(&mut self, msg: &Value) {
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return;
        };
        let session_id = msg
            .get("sessionId")
            .and_then(Value::as_str)
            .map(String::from);
        let params = msg.get("params").unwrap_or(&Value::Null);
        match method {
            // Auto-arm Fetch & Page dialog interception on attached OOPIFs / popups / workers
            "Target.attachedToTarget" => {
                if let Some(child_sid) = params.get("sessionId").and_then(Value::as_str) {
                    self.send_fire_and_forget_session(
                        Some(child_sid),
                        "Fetch.enable",
                        json!({ "patterns": [{ "urlPattern": "*" }] }),
                    )
                    .await;
                    self.send_fire_and_forget_session(
                        Some(child_sid),
                        "Page.enable",
                        json!({}),
                    )
                    .await;
                    self.send_fire_and_forget_session(
                        Some(child_sid),
                        "Runtime.runIfWaitingForDebugger",
                        json!({}),
                    )
                    .await;
                }
            }
            // Capture and auto-dismiss alert/confirm/prompt/beforeunload dialogs so XSS payloads
            // never deadlock CDP calls AND produce structured XSS verification evidence!
            "Page.javascriptDialogOpening" => {
                let dtype = params.get("type").and_then(Value::as_str).unwrap_or("alert");
                let message = params.get("message").and_then(Value::as_str).unwrap_or("");
                let url = params.get("url").and_then(Value::as_str).unwrap_or("");
                let default_prompt = params.get("defaultPrompt").and_then(Value::as_str).unwrap_or("");
                if self.dialogs.len() < 20 {
                    self.dialogs.push(json!({
                        "type": dtype,
                        "message": safe_truncate_prefix(message, 500),
                        "url": safe_truncate_prefix(url, 240),
                        "defaultPrompt": safe_truncate_prefix(default_prompt, 120),
                    }));
                }
                self.send_fire_and_forget_session(
                    session_id.as_deref(),
                    "Page.handleJavaScriptDialog",
                    json!({ "accept": false }),
                )
                .await;
            }
            // SBX-H1: Intercept EVERY browser network request (redirects, links, XHR, fetch, subresources)
            // and enforce RoE Scope Broker BEFORE Chromium touches the wire!
            "Fetch.requestPaused" => {
                let req_id = params
                    .get("requestId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let url = params
                    .pointer("/request/url")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let allow_non_network = url == "about:blank" || url.starts_with("data:") || url.starts_with("blob:");
                let mut allowed = allow_non_network
                    || validate_browser_url(url, &self.scope_rules, self.mandatory_scope_attestation)
                        .is_ok();
                if allowed && !allow_non_network {
                    if let Ok(parsed) = Url::parse(url) {
                        if let (Some(h), Some(p)) = (parsed.host_str(), parsed.port_or_known_default()) {
                            let clean_h = h.trim_start_matches('[').trim_end_matches(']');
                            if let Ok(ip) = clean_h.parse::<std::net::IpAddr>() {
                                // Always enforce literal IP / IMDS / DENY CIDR checks (including path-scoped IP DENY) even under proxy-pool
                                if abliterated_security::scope::validate_resolved_ips_for_path_against_scope(
                                    &[ip],
                                    Some(p),
                                    parsed.path(),
                                    &self.scope_rules,
                                )
                                .is_err()
                                {
                                    allowed = false;
                                }
                            } else if !self.skip_host_dns {
                                let cache_key = (clean_h.to_ascii_lowercase(), p);
                                let dns_ok = if let Some(&cached) = self.dns_cache.get(&cache_key) {
                                    cached
                                } else {
                                    let ok = abliterated_security::scope::enforce_dns_deny_scope(
                                        clean_h,
                                        p,
                                        &self.scope_rules,
                                    )
                                    .await
                                    .is_ok();
                                    if self.dns_cache.len() < 128 {
                                        self.dns_cache.insert(cache_key, ok);
                                    }
                                    ok
                                };
                                if !dns_ok {
                                    allowed = false;
                                }
                            }
                        } else {
                            allowed = false;
                        }
                    } else {
                        allowed = false;
                    }
                }
                if allowed {
                    let mut continue_params = json!({ "requestId": req_id });
                    if let Some((ref auth_origin, ref scoped_hdrs)) = self.origin_scoped_headers {
                        let req_origin = Url::parse(url).ok().and_then(|u| {
                            Some(format!(
                                "{}://{}:{}",
                                u.scheme().to_ascii_lowercase(),
                                u.host_str()?.to_ascii_lowercase(),
                                u.port_or_known_default()?
                            ))
                        });
                        if req_origin.as_deref() == Some(auth_origin.as_str()) {
                            let mut merged: Vec<Value> = Vec::new();
                            let mut seen_lower: HashSet<String> = HashSet::new();
                            for (hk, hv) in scoped_hdrs {
                                seen_lower.insert(hk.to_ascii_lowercase());
                                merged.push(json!({ "name": hk, "value": hv }));
                            }
                            if let Some(orig_hdrs) =
                                params.pointer("/request/headers").and_then(Value::as_object)
                            {
                                for (hk, hv) in orig_hdrs {
                                    if !seen_lower.contains(&hk.to_ascii_lowercase()) {
                                        if let Some(vs) = hv.as_str() {
                                            merged.push(json!({ "name": hk, "value": vs }));
                                        }
                                    }
                                }
                            }
                            continue_params["headers"] = Value::Array(merged);
                        }
                    }
                    self.send_fire_and_forget_session(
                        session_id.as_deref(),
                        "Fetch.continueRequest",
                        continue_params,
                    )
                    .await;
                } else {
                    if self.blocked_requests.len() < 30 {
                        self.blocked_requests.push(safe_truncate_prefix(url, 220));
                    }
                    self.send_fire_and_forget_session(
                        session_id.as_deref(),
                        "Fetch.failRequest",
                        json!({ "requestId": req_id, "errorReason": "BlockedByClient" }),
                    )
                    .await;
                }
            }
            "Network.responseReceived" => {
                if let Some(resp) = params.get("response") {
                    let url = resp.get("url").and_then(Value::as_str).unwrap_or("");
                    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0) as u16;
                    let mime = resp.get("mimeType").and_then(Value::as_str).unwrap_or("");
                    let rtype = params.get("type").and_then(Value::as_str).unwrap_or("");
                    let frame_id = params.get("frameId").and_then(Value::as_str);
                    let is_main_frame = self
                        .main_frame_id
                        .as_deref()
                        .is_none_or(|mf| frame_id.is_none_or(|fid| fid == mf));
                    if rtype == "Document"
                        && is_main_frame
                        && (url.starts_with("http://") || url.starts_with("https://"))
                    {
                        self.last_doc_status = Some(status);
                        self.last_doc_headers.clear();
                        if let Some(obj) = resp.get("headers").and_then(Value::as_object) {
                            for (k, v) in obj.iter().take(40) {
                                if let Some(sv) = v.as_str() {
                                    self.last_doc_headers
                                        .insert(k.clone(), safe_truncate_prefix(sv, 240));
                                }
                            }
                        }
                    }
                    if url.starts_with("http://") || url.starts_with("https://") {
                        let is_high_priority = matches!(
                            rtype,
                            "XHR" | "Fetch" | "Document" | "WebSocket" | "EventSource"
                        );
                        let entry = json!({
                            "type": rtype,
                            "status": status,
                            "mime": safe_truncate_prefix(mime, 48),
                            "url": safe_truncate_prefix(url, 240),
                        });
                        if self.network_log.len() < 40 {
                            self.network_log.push(entry);
                        } else if is_high_priority {
                            // Evict a low-signal static asset so API/XHR/Fetch/Document traffic is never crowded out
                            if let Some(evict_idx) = self.network_log.iter().position(|it| {
                                matches!(
                                    it.get("type").and_then(Value::as_str),
                                    Some("Image" | "Font" | "Stylesheet" | "Media" | "Manifest" | "Other")
                                )
                            }) {
                                self.network_log.remove(evict_idx);
                                self.network_log.push(entry);
                            }
                        }
                    }
                }
            }
            "Log.entryAdded" => {
                if self.console_errors.len() < 20 {
                    if let Some(entry) = params.get("entry") {
                        let level = entry.get("level").and_then(Value::as_str).unwrap_or("");
                        if matches!(level, "error" | "warning") {
                            let txt = entry.get("text").and_then(Value::as_str).unwrap_or("");
                            if !txt.is_empty() {
                                self.console_errors
                                    .push(format!("[log:{level}] {}", safe_truncate_prefix(txt, 220)));
                            }
                        }
                    }
                }
            }
            "Runtime.exceptionThrown" => {
                if self.console_errors.len() < 20 {
                    let txt = params
                        .pointer("/exceptionDetails/exception/description")
                        .or_else(|| params.pointer("/exceptionDetails/text"))
                        .and_then(Value::as_str)
                        .unwrap_or("Uncaught JS exception");
                    self.console_errors.push(safe_truncate_prefix(txt, 240));
                }
            }
            "Runtime.consoleAPICalled" => {
                let kind = params.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(kind, "error" | "warning") && self.console_errors.len() < 20 {
                    let text = params
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|a| {
                                    if let Some(v) = a.get("value") {
                                        if let Some(s) = v.as_str() {
                                            return Some(s.to_string());
                                        }
                                        if !v.is_null() {
                                            return Some(v.to_string());
                                        }
                                    }
                                    a.get("description")
                                        .and_then(Value::as_str)
                                        .or_else(|| a.get("unserializableValue").and_then(Value::as_str))
                                        .map(String::from)
                                })
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    if !text.is_empty() {
                        self.console_errors
                            .push(format!("[{kind}] {}", safe_truncate_prefix(&text, 220)));
                    }
                }
            }
            _ => {}
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({ "id": id, "method": method, "params": params });
        self.send_frame(0x1, req.to_string().as_bytes()).await?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("CDP call '{method}' timed out"));
            }
            let raw = tokio::time::timeout(rem, self.read_text_message())
                .await
                .map_err(|_| format!("CDP call '{method}' timed out"))??;
            let val: Value =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid JSON from CDP: {e}"))?;
            if val.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = val.get("error") {
                    return Err(format!("CDP {method} error: {err}"));
                }
                return Ok(val.get("result").cloned().unwrap_or(Value::Null));
            }
            self.handle_event(&val).await;
        }
    }

    async fn wait_for_load_or_drain(&mut self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        let mut saw_load = false;
        while Instant::now() < deadline {
            let step = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(if saw_load { 150 } else { 350 }));
            match tokio::time::timeout(step, self.read_text_message()).await {
                Ok(Ok(raw)) => {
                    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                        if val.get("method").and_then(Value::as_str) == Some("Page.loadEventFired") {
                            saw_load = true;
                        }
                        self.handle_event(&val).await;
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    if saw_load {
                        break;
                    }
                }
            }
        }
    }

    async fn eval_json(&mut self, expression: &str) -> Result<Value, String> {
        let res = self
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "awaitPromise": true,
                    "returnByValue": true
                }),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let desc = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("JS evaluation exception");
            return Err(safe_truncate_prefix(desc, 300));
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }
}

fn validate_browser_url(
    raw_url: &str,
    scope_rules: &[ScopeRule],
    mandatory_scope_attestation: bool,
) -> Result<String, (String, bool, &'static str)> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(("Invalid or empty URL".into(), false, "local"));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| (format!("Malformed browser URL '{trimmed}': {e}"), false, "local"))?;
    if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
        return Err((
            format!("Blocked non-HTTP(S)/WS(S) browser URL scheme '{}://'", parsed.scheme()),
            true,
            "out-of-scope",
        ));
    }
    if mandatory_scope_attestation
        && !scope_rules
            .iter()
            .any(|r| r.enabled && r.mode.eq_ignore_ascii_case("allow"))
    {
        return Err((
            "Mandatory RoE Scope Attestation: add at least one enabled ALLOW rule before running headless_browser against network targets.".into(),
            true,
            "out-of-scope",
        ));
    }
    // Evaluate WebSocket URLs against RoE Scope Broker using their equivalent http(s) origin
    let scope_probe = match parsed.scheme() {
        "ws" => parsed.as_str().replacen("ws://", "http://", 1),
        "wss" => parsed.as_str().replacen("wss://", "https://", 1),
        _ => parsed.as_str().to_string(),
    };
    let scope = evaluate_scope_with_policy(&scope_probe, scope_rules, mandatory_scope_attestation);
    if !scope.allowed {
        return Err((
            format!(
                "RoE Scope Broker blocked headless_browser navigation to '{}': {}",
                parsed.as_str(),
                scope.reason
            ),
            true,
            "out-of-scope",
        ));
    }
    Ok(parsed.to_string())
}

fn validate_loopback_proxy_addr(raw: &str) -> Result<String, String> {
    let parsed: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| "Local MITM proxy address must be a valid loopback SocketAddr".to_string())?;
    if !parsed.ip().is_loopback() || parsed.port() == 0 {
        return Err("Local MITM proxy address must be loopback with non-zero port".into());
    }
    Ok(format!("http://{parsed}"))
}

fn sanitize_shot_stem(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("capture")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "capture".into()
    } else {
        cleaned
    }
}

/// SBX-M1 hardened screenshot writer: fail-closed symlink check, post-mkdir canonical re-confinement, O_NOFOLLOW.
fn save_browser_screenshot(
    workspace_root: &str,
    stem: Option<&str>,
    png_bytes: &[u8],
) -> Result<String, String> {
    if png_bytes.is_empty() || png_bytes.len() > MAX_SCREENSHOT_BYTES {
        return Err("Captured screenshot size out of bounds".into());
    }
    let confined_ws = resolve_confined_workspace_path(workspace_root, "")?;
    let canon_ws = fs::canonicalize(&confined_ws)
        .map_err(|e| format!("Failed canonicalizing workspace root: {e}"))?;
    let dot_dir = canon_ws.join(".abliterated");
    let shots_dir = dot_dir.join("browser-shots");
    for d in [&dot_dir, &shots_dir] {
        match fs::symlink_metadata(d) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.is_dir() {
                    return Err("Refusing symlinked or non-directory .abliterated/browser-shots".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Failed inspecting screenshot dir: {e}")),
        }
    }
    fs::create_dir_all(&shots_dir).map_err(|e| format!("Failed creating browser-shots dir: {e}"))?;
    let canon_shots = fs::canonicalize(&shots_dir)
        .map_err(|e| format!("Failed canonicalizing browser-shots dir: {e}"))?;
    if !path_starts_with_platform(&canon_shots, &canon_ws) || is_protected_credential_path(&canon_shots) {
        return Err("Refusing screenshot write outside confined workspace".into());
    }
    // Keep `.abliterated/.gitignore` in place so automated screenshots never dirty git status
    let dot_gitignore = dot_dir.join(".gitignore");
    if fs::symlink_metadata(&dot_gitignore).is_err() {
        let _ = fs::write(&dot_gitignore, "browser-shots/\n");
    }
    // Cap retained screenshots per workspace to 60 (FIFO by mtime)
    if let Ok(entries) = fs::read_dir(&canon_shots) {
        let mut pngs: Vec<(std::time::SystemTime, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) == Some("png") {
                    let mt = e
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    Some((mt, p))
                } else {
                    None
                }
            })
            .collect();
        if pngs.len() >= 60 {
            pngs.sort_by_key(|(t, _)| *t);
            let remove_n = pngs.len().saturating_sub(59);
            for (_, old_p) in pngs.into_iter().take(remove_n) {
                let _ = fs::remove_file(old_p);
            }
        }
    }
    let safe_stem = sanitize_shot_stem(stem);
    let fname = format!("{safe_stem}-{}.png", &Uuid::new_v4().to_string()[..8]);
    let target = canon_shots.join(&fname);
    let tmp = canon_shots.join(format!(".shot-{}.tmp", Uuid::new_v4()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("Failed creating screenshot tmp: {e}"))?;
        f.write_all(png_bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Failed writing screenshot: {e}"))?;
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed finalizing screenshot: {e}"));
    }
    Ok(format!(".abliterated/browser-shots/{fname}"))
}

/// Formats a validated proxy URL for Chromium `--proxy-server=` (strips trailing `/`, maps `socks5h` -> `socks5`).
fn format_chromium_proxy_arg(raw_url: &str) -> Result<String, String> {
    let parsed = Url::parse(raw_url).map_err(|e| format!("Invalid Chromium proxy URL: {e}"))?;
    let scheme = match parsed.scheme().to_ascii_lowercase().as_str() {
        "http" => "http",
        "https" => "https",
        "socks5" | "socks5h" => "socks5",
        other => return Err(format!("Unsupported Chromium proxy scheme '{other}'")),
    };
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("Chromium proxy URL missing host")?;
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p > 0)
        .ok_or("Chromium proxy URL missing port")?;
    let host_disp = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok(format!("{scheme}://{host_disp}:{port}"))
}

#[allow(clippy::too_many_arguments)]
async fn spawn_chromium_cdp(
    bin: &Path,
    headless: bool,
    proxy_url: Option<&str>,
    uses_local_mitm: bool,
    explicit_insecure_tls: bool,
    skip_host_dns: bool,
    scope_rules: Vec<ScopeRule>,
    mandatory_scope_attestation: bool,
) -> Result<(CdpSession, PgKillGuard), String> {
    let profile_dir = std::env::temp_dir().join(format!("ablit-cdp-{}", Uuid::new_v4()));
    ensure_private_dir(&profile_dir, "browser ephemeral profile")?;

    let mut cmd = Command::new(bin);
    #[cfg(windows)]
    if headless {
        cmd.creation_flags(abliterated_platform::WINDOWS_CREATE_NO_WINDOW);
    }
    cmd.env_clear();
    for (k, v) in scrubbed_worker_env(true) {
        cmd.env(k, v);
    }
    if !headless {
        for gui_var in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "DBUS_SESSION_BUS_ADDRESS",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
        ] {
            if let Ok(val) = std::env::var(gui_var) {
                cmd.env(gui_var, val);
            }
        }
    }
    if headless {
        cmd.arg("--headless=new");
        cmd.arg("--disable-gpu");
    }
    cmd.args([
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        &format!("--user-data-dir={}", profile_dir.to_string_lossy()),
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-extensions",
        "--disable-sync",
        "--mute-audio",
        "--window-size=1440,900",
    ]);
    if let Some(px) = proxy_url {
        cmd.arg(format!("--proxy-server={px}"));
        cmd.arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
        // Ensure Chromium routes loopback targets through the local MITM/RoE proxy too
        if uses_local_mitm || abliterated_security::proxy_pool::is_loopback_url(px) {
            cmd.arg("--proxy-bypass-list=<-loopback>");
        }
        // Prefer pinning ONLY the local abliterated.tools MITM CA SPKI rather than disabling TLS globally,
        // unless caller explicitly opted into `insecure_tls=true` for a self-signed lab target.
        if explicit_insecure_tls {
            cmd.arg("--ignore-certificate-errors");
        } else if uses_local_mitm {
            if let Some(spki_pin) = abliterated_security::ca::local_ca_spki_sha256_pin() {
                cmd.arg(format!("--ignore-certificate-errors-spki-list={spki_pin}"));
            } else {
                cmd.arg("--ignore-certificate-errors");
            }
        }
    } else if explicit_insecure_tls {
        cmd.arg("--ignore-certificate-errors");
    }
    cmd.arg("about:blank")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setpgid(0, 0);
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_dir_all(&profile_dir);
            return Err(format!("Failed spawning Chromium: {e}"));
        }
    };
    let Some(mut stderr) = child.stderr.take() else {
        let _ = child.start_kill();
        let _ = fs::remove_dir_all(&profile_dir);
        return Err("Chromium stderr unavailable".into());
    };
    let pg_guard = PgKillGuard {
        pid: child.id(),
        child: Some(child),
        container_cleanup: None,
        cleanup_dir: Some(profile_dir),
    };
    pg_guard.register_exit_hooks();

    // SBX-M2: Bounded rolling 64 KiB tail window so noisy Chromium startup logs never abort port discovery early
    let mut stderr_acc = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let mut cdp_port: Option<u16> = None;
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, stderr.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                stderr_acc.extend_from_slice(&chunk[..n]);
                if stderr_acc.len() > MAX_STARTUP_STDERR_BYTES {
                    let excess = stderr_acc.len() - MAX_STARTUP_STDERR_BYTES;
                    stderr_acc.drain(..excess);
                }
                let text = String::from_utf8_lossy(&stderr_acc);
                if let Some(pos) = text.rfind("ws://127.0.0.1:") {
                    let rest = &text[pos + "ws://127.0.0.1:".len()..];
                    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                    let next_byte = rest.as_bytes().get(digits_len).copied();
                    // Wait for trailing `/` or whitespace so split pipe reads never truncate the port
                    if digits_len > 0 && matches!(next_byte, Some(b'/' | b'\r' | b'\n' | b' ')) {
                        if let Ok(p) = rest[..digits_len].parse::<u16>() {
                            cdp_port = Some(p);
                            break;
                        }
                    }
                }
            }
            _ => break,
        }
    }
    let Some(port) = cdp_port else {
        return Err("Timed out waiting for Chromium DevTools listening port".into());
    };
    tokio::spawn(async move {
        let mut sink = [0u8; 1024];
        while stderr.read(&mut sink).await.unwrap_or(0) > 0 {}
    });

    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let list_url = format!("http://127.0.0.1:{port}/json/list");
    let targets: Value = http
        .get(&list_url)
        .send()
        .await
        .map_err(|e| format!("CDP /json/list failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Invalid CDP /json/list JSON: {e}"))?;

    let page_ws = targets
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))
                .or_else(|| arr.first())
                .and_then(|t| t.get("webSocketDebuggerUrl").and_then(Value::as_str))
        })
        .map(str::to_string)
        .ok_or("No CDP page target found")?;

    let mut session = CdpSession::connect(
        &page_ws,
        scope_rules,
        mandatory_scope_attestation,
        skip_host_dns,
    )
    .await?;
    let _ = session.call("Page.enable", json!({})).await;
    if let Ok(tree) = session.call("Page.getFrameTree", json!({})).await {
        if let Some(fid) = tree.pointer("/frameTree/frame/id").and_then(Value::as_str) {
            session.main_frame_id = Some(fid.to_string());
        }
    }
    let _ = session.call("Runtime.enable", json!({})).await;
    let _ = session.call("Log.enable", json!({})).await;
    let _ = session.call("Network.enable", json!({})).await;
    let _ = session
        .call(
            "Target.setAutoAttach",
            json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
        )
        .await;
    // SBX-H1 & SBX-R2: Fail closed if per-request CDP Fetch interception cannot be armed!
    session
        .call("Fetch.enable", json!({ "patterns": [{ "urlPattern": "*" }] }))
        .await
        .map_err(|e| format!("Failed to arm CDP Fetch RoE Scope Broker (failing closed): {e}"))?;
    Ok((session, pg_guard))
}

const INSPECT_DOM_JS: &str = r#"(() => {
  const txt = (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').trim().slice(0, 6000);
  const forms = Array.from(document.forms || []).slice(0, 15).map(f => ({
    action: f.getAttribute('action') || '',
    method: (f.getAttribute('method') || 'GET').toUpperCase(),
    inputs: Array.from(f.elements || []).slice(0, 20).map(el => ({
      tag: el.tagName.toLowerCase(),
      name: el.getAttribute('name') || el.id || '',
      type: el.getAttribute('type') || ''
    }))
  }));
  const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 30).map(a => a.href);
  const scripts = Array.from(document.querySelectorAll('script[src]')).slice(0, 20).map(s => s.src);
  let lsKeys = [], ssKeys = [];
  try { lsKeys = Object.keys(localStorage).slice(0, 25); } catch {}
  try { ssKeys = Object.keys(sessionStorage).slice(0, 25); } catch {}
  return {
    finalUrl: location.href,
    title: document.title || '',
    textExcerpt: txt,
    forms,
    links,
    scripts,
    localStorageKeys: lsKeys,
    sessionStorageKeys: ssKeys,
    cookiePresent: Boolean(document.cookie && document.cookie.length > 0)
  };
})()"#;

#[allow(clippy::too_many_arguments)]
async fn exec_headless_browser_tool(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    read_only_mode: bool,
    scope_rules: &[ScopeRule],
    quarantine_target_data: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> ToolExecutionResult {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("status")
        .trim()
        .to_ascii_lowercase();

    if action == "status" {
        let live_proxy_addr = match extras.live_proxy {
            Some(p) => p.running_bind_addr_for_workspace(workspace_root),
            None => extras.active_proxy_addr.map(str::to_string),
        };
        let status = detect_sandbox_browser_status(
            Some(workspace_root),
            live_proxy_addr,
        )
        .await;
        let out = serde_json::to_string_pretty(&status).unwrap_or_default();
        return ok_res(
            "local",
            format!(
                "Browser status: chromium={} ({}), playwright={}, mitm_proxy={}, proxy_pool={}({})",
                status.chromium_available,
                status.chromium_name.as_deref().unwrap_or("none"),
                status.playwright_detected,
                status.active_proxy_addr.as_deref().unwrap_or("off"),
                status.proxy_pool_count,
                status.proxy_pool_strategy
            ),
            out,
            started,
            None,
        );
    }

    if read_only_mode {
        return err_res(
            "headless_browser active navigation is blocked in read-only mode (only action='status' is allowed).".into(),
            true,
            "local",
            started,
        );
    }

    if !matches!(action.as_str(), "inspect" | "screenshot" | "interact") {
        return err_res(
            format!("Unsupported headless_browser action '{action}'. Use status | inspect | screenshot | interact."),
            false,
            "local",
            started,
        );
    }

    let Some((browser_name, bin)) = find_chromium_browser() else {
        return err_res(
            "No Chromium-based browser installed (checked Chrome, Chromium, Brave, Arc, Edge).".into(),
            false,
            "local",
            started,
        );
    };

    let headless = args.get("headless").and_then(Value::as_bool).unwrap_or(true);

    // Resolve proxy routing: local-mitm | proxy-pool | direct | auto (SBX-H1 validated!)
    let use_local_proxy = args
        .get("use_local_proxy")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let proxy_mode = args
        .get("proxy_mode")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| if use_local_proxy { "local-mitm".into() } else { "auto".into() });

    let initial_url_raw = args
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let first_goto_step_url = if initial_url_raw.is_empty() {
        args.get("steps")
            .and_then(Value::as_array)
            .and_then(|steps| {
                steps.iter().find_map(|step| {
                    let kind = step
                        .get("op")
                        .or_else(|| step.get("action"))
                        .or_else(|| step.get("type"))
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase());
                    if matches!(kind.as_deref(), Some("goto" | "navigate")) {
                        step.get("url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                    } else {
                        None
                    }
                })
            })
    } else {
        None
    };
    let effective_target_url = if !initial_url_raw.is_empty() {
        Some(initial_url_raw)
    } else {
        first_goto_step_url
    };
    let target_is_loopback = effective_target_url.is_some_and(is_loopback_url);

    let live_proxy_addr_owned: Option<String> = match extras.live_proxy {
        Some(p) => p.running_bind_addr_for_workspace(workspace_root),
        None => extras.active_proxy_addr.map(String::from),
    };
    let explicit_insecure_tls = args
        .get("insecure_tls")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (proxy_url, proxy_label, uses_local_mitm, selected_pool_id): (
        Option<String>,
        Option<String>,
        bool,
        Option<String>,
    ) = match proxy_mode.as_str() {
        "direct" => (None, None, false, None),
        "local-mitm" => {
            if let Some(p) = args.get("proxy_port").and_then(Value::as_u64) {
                if p == 0 || p > 65535 {
                    return err_res("proxy_port must be 1..=65535".into(), false, "local", started);
                }
                let expected_port = live_proxy_addr_owned
                    .as_deref()
                    .and_then(|a| a.parse::<SocketAddr>().ok().map(|s| s.port()))
                    .or_else(abliterated_security::proxy::active_local_proxy_port);
                if expected_port != Some(p as u16) {
                    return err_res(
                        format!(
                            "BLOCKED proxy_port={p}: must match the active local MITM proxy port ({})",
                            expected_port
                                .map(|ep| ep.to_string())
                                .unwrap_or_else(|| "not running".into())
                        ),
                        true,
                        "local",
                        started,
                    );
                }
                let u = format!("http://127.0.0.1:{p}");
                (Some(u.clone()), Some(u), true, None)
            } else if let Some(active) = live_proxy_addr_owned.as_deref() {
                match validate_loopback_proxy_addr(active) {
                    Ok(u) => (Some(u.clone()), Some(u), true, None),
                    Err(e) => return err_res(e, true, "local", started),
                }
            } else {
                return err_res(
                    "proxy_mode='local-mitm' requested, but the local HTTPQL MITM Proxy is not running. Start it with local_proxy_control(action='start') or Settings → Network & Proxy, or pass proxy_mode='direct'.".into(),
                    false,
                    "local",
                    started,
                );
            }
        }
        "proxy-pool" => match global_proxy_pool().select_next_for_target(true, target_is_loopback) {
            Some(sel) => match format_chromium_proxy_arg(&sel.raw_url) {
                Ok(arg) => (Some(arg), Some(sel.masked_url), false, Some(sel.id)),
                Err(e) => return err_res(e, false, "local", started),
            },
            None => {
                return err_res(
                    "proxy_mode='proxy-pool' requested, but no enabled unauthenticated proxy is active for this target in Proxy Pool (note: Chromium --proxy-server does not accept inline user:pass; use http_send_request/Repeater or route via Local MITM Proxy which chains authenticated upstream proxies).".into(),
                    false,
                    "local",
                    started,
                );
            }
        },
        _ => {
            // "auto": prefer running Local MITM Proxy FIRST (it captures into HTTPQL AND automatically
            // chains through any active Upstream Proxy Pool including authenticated proxies!), then
            // fallback to direct unauthenticated Upstream Proxy Pool, then direct.
            if let Some(active) = live_proxy_addr_owned.as_deref() {
                match validate_loopback_proxy_addr(active) {
                    Ok(u) => (Some(u.clone()), Some(u), true, None),
                    Err(_) => (None, None, false, None),
                }
            } else if let Some(sel) =
                global_proxy_pool().select_next_for_target(true, target_is_loopback)
            {
                match format_chromium_proxy_arg(&sel.raw_url) {
                    Ok(arg) => (Some(arg), Some(sel.masked_url), false, Some(sel.id)),
                    Err(e) => return err_res(e, false, "local", started),
                }
            } else {
                (None, None, false, None)
            }
        }
    };
    let skip_host_dns = uses_local_mitm || selected_pool_id.is_some();

    // Validate initial URL if supplied
    let initial_url = match args
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_browser_url(raw, scope_rules, extras.mandatory_scope_attestation)
        {
            Ok(u) => Some(u),
            Err((msg, blocked, scope_st)) => return err_res(msg, blocked, scope_st, started),
        },
        None => {
            if action != "interact" {
                return err_res(
                    format!("headless_browser action='{action}' requires 'url'."),
                    false,
                    "local",
                    started,
                );
            }
            None
        }
    };

    let wait_ms = args
        .get("wait_ms")
        .and_then(Value::as_u64)
        .unwrap_or(600)
        .clamp(0, 10_000);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(45)
        .clamp(5, 120);

    let keep_open = !headless
        && args
            .get("keep_open")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let session_fut = async {
        let map_transport = |e: String| (e, false, "in-scope");
        let (mut cdp, pg_guard) = spawn_chromium_cdp(
            &bin,
            headless,
            proxy_url.as_deref(),
            uses_local_mitm,
            explicit_insecure_tls,
            skip_host_dns,
            scope_rules.to_vec(),
            extras.mandatory_scope_attestation,
        )
        .await
        .map_err(map_transport)?;
        let mut saved_shots: Vec<String> = Vec::new();
        let mut step_results: Vec<Value> = Vec::new();

        // Inject authenticated role-session jar AND explicit caller headers strictly scoped to the
        // target origin via Fetch.continueRequest (never leaking Authorization/Cookie to 3rd-party CDNs!)
        let mut session_scoped_headers: Vec<(String, String)> = Vec::new();
        let mut cdp_cookies: Vec<Value> = Vec::new();
        let seed_url_for_auth = initial_url
            .as_deref()
            .or(effective_target_url)
            .unwrap_or("");
        let requested_session_name = args
            .get("session_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(ref sname) = requested_session_name {
            if !seed_url_for_auth.is_empty() {
                if let Some(snap) =
                    crate::tools::snapshot_http_session_jar(workspace_root, thread_id, sname, seed_url_for_auth)
                {
                    for (hk, hv) in snap.extra_headers {
                        session_scoped_headers.push((hk, hv));
                    }
                    for c in snap.cookies {
                        let mut cobj = json!({
                            "name": c.name,
                            "value": c.value,
                            "url": seed_url_for_auth,
                            "secure": c.secure,
                        });
                        if let Some(d) = c.domain {
                            cobj["domain"] = Value::String(d);
                        }
                        if let Some(p) = c.path {
                            cobj["path"] = Value::String(p);
                        }
                        cdp_cookies.push(cobj);
                    }
                }
            }
        }
        if let Some(hdr_obj) = args.get("headers").and_then(Value::as_object) {
            for (hk, hv) in hdr_obj {
                if let Some(s) = hv.as_str() {
                    if !hk.trim().is_empty() && !hk.chars().any(char::is_control) && !s.chars().any(char::is_control) {
                        session_scoped_headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(hk));
                        session_scoped_headers.push((hk.clone(), s.to_string()));
                    }
                }
            }
        }
        if !session_scoped_headers.is_empty() {
            if let Ok(u) = Url::parse(seed_url_for_auth) {
                if let (Some(h), Some(p)) = (u.host_str(), u.port_or_known_default()) {
                    let origin_key = format!(
                        "{}://{}:{}",
                        u.scheme().to_ascii_lowercase(),
                        h.to_ascii_lowercase(),
                        p
                    );
                    cdp.origin_scoped_headers = Some((origin_key, session_scoped_headers));
                }
            }
        }
        if let Some(raw_cookies) = args.get("cookies").and_then(Value::as_array) {
            for raw_c in raw_cookies.iter().take(40) {
                let Some(obj) = raw_c.as_object() else { continue };
                let Some(name) = obj.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                let value = obj.get("value").and_then(Value::as_str).unwrap_or("");
                let c_url = obj
                    .get("url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(seed_url_for_auth);
                let mut cobj = json!({
                    "name": name,
                    "value": value,
                });
                if !c_url.is_empty() {
                    cobj["url"] = Value::String(c_url.to_string());
                }
                if let Some(d) = obj.get("domain").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    cobj["domain"] = Value::String(d.to_string());
                }
                if let Some(p) = obj.get("path").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    cobj["path"] = Value::String(p.to_string());
                }
                if let Some(sec) = obj.get("secure").and_then(Value::as_bool) {
                    cobj["secure"] = Value::Bool(sec);
                }
                if let Some(ho) = obj.get("httpOnly").or_else(|| obj.get("http_only")).and_then(Value::as_bool) {
                    cobj["httpOnly"] = Value::Bool(ho);
                }
                cdp_cookies.push(cobj);
            }
        }
        if !cdp_cookies.is_empty() {
            let _ = cdp
                .call("Network.setCookies", json!({ "cookies": cdp_cookies }))
                .await;
        }

        if let Some(ref url) = initial_url {
            if !skip_host_dns {
                if let Ok(parsed_u) = url::Url::parse(url) {
                    if let Some(h) = parsed_u.host_str() {
                        let p = parsed_u.port_or_known_default().unwrap_or(80);
                        if let Err(dns_err) =
                            abliterated_security::scope::enforce_dns_deny_scope(h, p, scope_rules).await
                        {
                            return Err((
                                format!("BLOCKED headless_browser {url} — {dns_err}"),
                                true,
                                "out-of-scope",
                            ));
                        }
                    }
                }
            }
            enforce_http_rate_limit(extras.max_agent_rps).await;
            cdp.call("Page.navigate", json!({ "url": url }))
                .await
                .map_err(map_transport)?;
            cdp.wait_for_load_or_drain(Duration::from_millis(wait_ms.max(400) + 1500))
                .await;
            if wait_ms > 0 {
                cdp.wait_for_load_or_drain(Duration::from_millis(wait_ms))
                    .await;
            }
        }

        if action == "interact" {
            let steps = args
                .get("steps")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if steps.len() > MAX_INTERACT_STEPS {
                return Err((
                    format!(
                        "headless_browser interact supports at most {MAX_INTERACT_STEPS} steps per call"
                    ),
                    false,
                    "in-scope",
                ));
            }
            for (idx, step) in steps.iter().enumerate() {
                let op = step
                    .get("op")
                    .or_else(|| step.get("action"))
                    .or_else(|| step.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                match op.as_str() {
                    "goto" | "navigate" => {
                        let raw = step.get("url").and_then(Value::as_str).unwrap_or("");
                        // SBX-R2: Preserve (msg, blocked, scope_status) verbatim on out-of-scope goto steps!
                        let safe_u = validate_browser_url(
                            raw,
                            scope_rules,
                            extras.mandatory_scope_attestation,
                        )?;
                        if proxy_url.is_none() {
                            if let Ok(parsed_u) = url::Url::parse(&safe_u) {
                                if let Some(h) = parsed_u.host_str() {
                                    let p = parsed_u.port_or_known_default().unwrap_or(80);
                                    if let Err(dns_err) =
                                        abliterated_security::scope::enforce_dns_deny_scope(
                                            h,
                                            p,
                                            scope_rules,
                                        )
                                        .await
                                    {
                                        return Err((
                                            format!("BLOCKED headless_browser goto {safe_u} — {dns_err}"),
                                            true,
                                            "out-of-scope",
                                        ));
                                    }
                                }
                            }
                        }
                        enforce_http_rate_limit(extras.max_agent_rps).await;
                        cdp.call("Page.navigate", json!({ "url": safe_u }))
                            .await
                            .map_err(map_transport)?;
                        cdp.wait_for_load_or_drain(Duration::from_millis(2000)).await;
                        step_results.push(json!({ "step": idx, "op": "goto", "url": safe_u, "ok": true }));
                    }
                    "wait_ms" | "wait" => {
                        let ms = step
                            .get("ms")
                            .or_else(|| step.get("duration_ms"))
                            .or_else(|| step.get("timeout_ms"))
                            .and_then(Value::as_u64)
                            .unwrap_or(500)
                            .clamp(50, 10_000);
                        cdp.wait_for_load_or_drain(Duration::from_millis(ms)).await;
                        step_results.push(json!({ "step": idx, "op": "wait_ms", "ms": ms }));
                    }
                    "wait_selector" => {
                        let sel = step.get("selector").and_then(Value::as_str).unwrap_or("");
                        let ms = step
                            .get("timeout_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(5000)
                            .clamp(200, 15_000);
                        let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                        let js = format!(
                            "new Promise((resolve, reject) => {{ const q = (s, r = document) => {{ const d = r.querySelector(s); if (d) return d; for (const el of r.querySelectorAll('*')) {{ if (el.shadowRoot) {{ const f = q(s, el.shadowRoot); if (f) return f; }} }} return null; }}; const end = Date.now() + {ms}; const check = () => {{ if (q({sel_json})) return resolve(true); if (Date.now() > end) return reject('Selector timeout: ' + {sel_json}); setTimeout(check, 100); }}; check(); }})"
                        );
                        cdp.eval_json(&js).await.map_err(map_transport)?;
                        step_results.push(json!({ "step": idx, "op": "wait_selector", "selector": sel, "ok": true }));
                    }
                    "click" => {
                        let sel = step.get("selector").and_then(Value::as_str).unwrap_or("");
                        let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                        let js = format!(
                            "(() => {{ const q = (s, r = document) => {{ const d = r.querySelector(s); if (d) return d; for (const el of r.querySelectorAll('*')) {{ if (el.shadowRoot) {{ const f = q(s, el.shadowRoot); if (f) return f; }} }} return null; }}; const el = q({sel_json}); if (!el) throw new Error('Element not found: ' + {sel_json}); el.click(); return true; }})()"
                        );
                        cdp.eval_json(&js).await.map_err(map_transport)?;
                        cdp.wait_for_load_or_drain(Duration::from_millis(250)).await;
                        step_results.push(json!({ "step": idx, "op": "click", "selector": sel, "ok": true }));
                    }
                    "fill" | "type" => {
                        let sel = step.get("selector").and_then(Value::as_str).unwrap_or("");
                        let val = step
                            .get("value")
                            .or_else(|| step.get("text"))
                            .or_else(|| step.get("input"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                        let val_json = serde_json::to_string(val).unwrap_or_else(|_| "\"\"".into());
                        let js = format!(
                            "(() => {{ const q = (s, r = document) => {{ const d = r.querySelector(s); if (d) return d; for (const el of r.querySelectorAll('*')) {{ if (el.shadowRoot) {{ const f = q(s, el.shadowRoot); if (f) return f; }} }} return null; }}; const el = q({sel_json}); if (!el) throw new Error('Input not found: ' + {sel_json}); el.focus(); const targetProto = el instanceof window.HTMLTextAreaElement ? window.HTMLTextAreaElement.prototype : el instanceof window.HTMLSelectElement ? window.HTMLSelectElement.prototype : window.HTMLInputElement.prototype; const desc = Object.getOwnPropertyDescriptor(targetProto, 'value'); if (desc && desc.set) desc.set.call(el, {val_json}); else if ('value' in el) el.value = {val_json}; else if (el.isContentEditable) el.textContent = {val_json}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); el.dispatchEvent(new Event('change', {{ bubbles: true }})); return true; }})()"
                        );
                        cdp.eval_json(&js).await.map_err(map_transport)?;
                        step_results.push(json!({ "step": idx, "op": "fill", "selector": sel, "ok": true }));
                    }
                    "press" => {
                        let key = step.get("key").and_then(Value::as_str).unwrap_or("Enter");
                        let (code, vk, text_opt): (&str, u32, Option<&str>) = match key {
                            "Enter" | "Return" => ("Enter", 13, Some("\r")),
                            "Tab" => ("Tab", 9, Some("\t")),
                            "Escape" | "Esc" => ("Escape", 27, None),
                            "Backspace" => ("Backspace", 8, None),
                            "Delete" => ("Delete", 46, None),
                            "ArrowUp" => ("ArrowUp", 38, None),
                            "ArrowDown" => ("ArrowDown", 40, None),
                            "ArrowLeft" => ("ArrowLeft", 37, None),
                            "ArrowRight" => ("ArrowRight", 39, None),
                            " " | "Space" => ("Space", 32, Some(" ")),
                            other if other.chars().count() == 1 => {
                                let ch = other.chars().next().unwrap_or(' ');
                                (other, ch.to_ascii_uppercase() as u32, Some(other))
                            }
                            other => (other, 0, None),
                        };
                        let mut down_params = json!({
                            "type": if text_opt.is_some() { "rawKeyDown" } else { "keyDown" },
                            "key": key,
                            "code": code,
                            "windowsVirtualKeyCode": vk,
                            "nativeVirtualKeyCode": vk
                        });
                        if let Some(txt) = text_opt {
                            down_params["text"] = json!(txt);
                            down_params["unmodifiedText"] = json!(txt);
                        }
                        cdp.call("Input.dispatchKeyEvent", down_params)
                            .await
                            .map_err(map_transport)?;
                        if let Some(txt) = text_opt {
                            cdp.call(
                                "Input.dispatchKeyEvent",
                                json!({
                                    "type": "char",
                                    "key": key,
                                    "code": code,
                                    "text": txt,
                                    "unmodifiedText": txt,
                                    "windowsVirtualKeyCode": vk,
                                    "nativeVirtualKeyCode": vk
                                }),
                            )
                            .await
                            .map_err(map_transport)?;
                        }
                        cdp.call(
                            "Input.dispatchKeyEvent",
                            json!({
                                "type": "keyUp",
                                "key": key,
                                "code": code,
                                "windowsVirtualKeyCode": vk,
                                "nativeVirtualKeyCode": vk
                            }),
                        )
                        .await
                        .map_err(map_transport)?;
                        cdp.wait_for_load_or_drain(Duration::from_millis(200)).await;
                        step_results.push(json!({ "step": idx, "op": "press", "key": key, "ok": true }));
                    }
                    "eval_js" => {
                        let expr = step
                            .get("expression")
                            .and_then(Value::as_str)
                            .unwrap_or("null");
                        let val = cdp.eval_json(expr).await.map_err(map_transport)?;
                        step_results.push(json!({ "step": idx, "op": "eval_js", "result": val }));
                    }
                    "extract_dom" => {
                        let sel = step.get("selector").and_then(Value::as_str).unwrap_or("body");
                        let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"body\"".into());
                        let js = format!(
                            "(() => {{ const q = (s, r = document) => {{ const d = r.querySelector(s); if (d) return d; for (const el of r.querySelectorAll('*')) {{ if (el.shadowRoot) {{ const f = q(s, el.shadowRoot); if (f) return f; }} }} return null; }}; const el = q({sel_json}); return el ? {{ text: (el.innerText || '').slice(0, 6000), html: (el.outerHTML || '').slice(0, 6000) }} : null; }})()"
                        );
                        let val = cdp.eval_json(&js).await.map_err(map_transport)?;
                        step_results.push(json!({ "step": idx, "op": "extract_dom", "selector": sel, "result": val }));
                    }
                    "get_cookies" => {
                        let cks = cdp
                            .call("Network.getCookies", json!({}))
                            .await
                            .map_err(map_transport)?;
                        step_results.push(json!({ "step": idx, "op": "get_cookies", "cookies": cks.get("cookies").cloned().unwrap_or(json!([])) }));
                    }
                    "screenshot" => {
                        let shot_res = cdp
                            .call("Page.captureScreenshot", json!({ "format": "png" }))
                            .await
                            .map_err(map_transport)?;
                        let b64 = shot_res.get("data").and_then(Value::as_str).unwrap_or("");
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| map_transport(format!("Invalid PNG base64 from CDP: {e}")))?;
                        let rel = save_browser_screenshot(
                            workspace_root,
                            step.get("name").and_then(Value::as_str),
                            &bytes,
                        )
                        .map_err(map_transport)?;
                        saved_shots.push(rel.clone());
                        step_results.push(json!({ "step": idx, "op": "screenshot", "path": rel, "bytes": bytes.len() }));
                    }
                    other => {
                        return Err(map_transport(format!(
                            "Unsupported headless_browser step op '{other}'"
                        )));
                    }
                }
            }
        }

        if action == "screenshot" {
            let shot_res = cdp
                .call("Page.captureScreenshot", json!({ "format": "png" }))
                .await
                .map_err(map_transport)?;
            let b64 = shot_res.get("data").and_then(Value::as_str).unwrap_or("");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| map_transport(format!("Invalid PNG base64 from CDP: {e}")))?;
            let rel = save_browser_screenshot(
                workspace_root,
                args.get("screenshot_name").and_then(Value::as_str),
                &bytes,
            )
            .map_err(map_transport)?;
            saved_shots.push(rel);
        }

        let dom_summary = cdp.eval_json(INSPECT_DOM_JS).await.unwrap_or(Value::Null);
        // SBX-H1 finalUrl re-verification before returning extracted DOM/cookies!
        let final_url = dom_summary
            .get("finalUrl")
            .and_then(Value::as_str)
            .unwrap_or("about:blank");
        let final_in_scope = final_url == "about:blank"
            || validate_browser_url(final_url, scope_rules, extras.mandatory_scope_attestation)
                .is_ok();
        let (safe_dom, safe_cookies, safe_steps, safe_shots) = if final_in_scope {
            let cks = cdp
                .call("Network.getCookies", json!({}))
                .await
                .ok()
                .and_then(|v| v.get("cookies").cloned())
                .unwrap_or(json!([]));
            if let Some(ref sname) = requested_session_name {
                if final_url.starts_with("http://") || final_url.starts_with("https://") {
                    crate::tools::record_cdp_cookies_into_http_session_jar(
                        workspace_root,
                        thread_id,
                        sname,
                        final_url,
                        &cks,
                    );
                }
            }
            (dom_summary, cks, step_results, saved_shots)
        } else {
            // Remove any screenshots taken during out-of-scope navigation so no out-of-scope artifact remains on disk.
            for shot_rel in &saved_shots {
                let p = std::path::Path::new(workspace_root).join(shot_rel);
                let _ = std::fs::remove_file(p);
            }
            (
                json!({
                    "finalUrl": safe_truncate_prefix(final_url, 180),
                    "blockedByScope": true,
                    "note": "Final navigated URL failed RoE Scope Broker check; DOM, cookies, and interact outputs redacted."
                }),
                json!([]),
                vec![json!({
                    "blockedByScope": true,
                    "note": "Interact step outputs redacted because final navigated URL failed RoE Scope Broker check."
                })],
                Vec::new(),
            )
        };
        let last_safe_shot = safe_shots.last().cloned();

        let capped_cookies = match safe_cookies {
            Value::Array(arr) => {
                let total = arr.len();
                let mut trimmed: Vec<Value> = arr.into_iter().take(40).collect();
                if total > 40 {
                    trimmed.push(json!({ "note": format!("... +{} additional cookies omitted", total - 40) }));
                }
                Value::Array(trimmed)
            }
            other => other,
        };

        // Populate Dual-Graph Assets Map from in-scope Document/XHR/Fetch/WebSocket traffic
        if final_in_scope {
            let mut recorded_assets = 0usize;
            for entry in &cdp.network_log {
                if recorded_assets >= 16 {
                    break;
                }
                let rtype = entry.get("type").and_then(Value::as_str).unwrap_or("");
                if !matches!(rtype, "Document" | "XHR" | "Fetch" | "WebSocket" | "EventSource") {
                    continue;
                }
                let raw_u = entry.get("url").and_then(Value::as_str).unwrap_or("");
                if raw_u.is_empty()
                    || validate_browser_url(raw_u, scope_rules, extras.mandatory_scope_attestation).is_err()
                {
                    continue;
                }
                if let Ok(parsed) = Url::parse(raw_u) {
                    if let Some(host) = parsed.host_str() {
                        let status = entry.get("status").and_then(Value::as_u64).unwrap_or(0);
                        let label = format!("{}{}", host, parsed.path());
                        let detail = format!("Browser {rtype} (HTTP {status}) via {browser_name}");
                        let _ = crate::autonomous_tools::record_discovered_asset(
                            workspace_root,
                            Some(thread_id),
                            "endpoint",
                            &label,
                            &detail,
                            None,
                        );
                        recorded_assets += 1;
                    }
                }
            }
        }

        let actually_kept_open = keep_open && final_in_scope && cdp.last_doc_status.is_some();

        // Place high-signal navigation/network/step outputs BEFORE capped cookies so output truncation never loses them.
        let report = json!({
            "browser": browser_name,
            "headless": headless,
            "keptOpen": actually_kept_open,
            "action": action,
            "proxiedVia": proxy_label,
            "httpStatus": cdp.last_doc_status,
            "responseHeaders": cdp.last_doc_headers,
            "steps": safe_steps,
            "screenshots": safe_shots,
            "networkLog": cdp.network_log,
            "consoleErrors": cdp.console_errors,
            "dialogs": cdp.dialogs,
            "blockedOutOfScopeRequests": cdp.blocked_requests,
            "dom": safe_dom,
            "cookies": capped_cookies,
        });
        if actually_kept_open {
            // Release Fetch interception only when final navigation stayed in-scope and loaded cleanly
            let _ = cdp.call("Fetch.disable", json!({})).await;
            drop(cdp);
            pg_guard.detach_headed_for_user(
                browser_name.to_string(),
                proxy_label.clone().unwrap_or_else(|| "direct".to_string()),
                Some(workspace_root.to_string()),
            );
        }
        Ok::<(Value, Option<String>), (String, bool, &'static str)>((report, last_safe_shot))
    };

    match tokio::time::timeout(Duration::from_secs(timeout_secs), session_fut).await {
        Ok(Ok((report, last_shot))) => {
            if let Some(ref pid) = selected_pool_id {
                let ok_status = report.get("httpStatus").and_then(Value::as_u64).is_some();
                global_proxy_pool().record_outcome(
                    pid,
                    ok_status,
                    Some(started.elapsed().as_millis() as u64),
                    if ok_status { None } else { Some("No main document HTTP response via proxy".into()) },
                );
            }
            let raw = serde_json::to_string_pretty(&report).unwrap_or_default();
            let bounded = if raw.chars().count() > 36_000 {
                format!(
                    "{}\n[... truncated at 36,000 chars ...]",
                    safe_truncate_prefix(&raw, 36_000)
                )
            } else {
                raw
            };
            let blocked_reqs: Vec<&str> = report
                .get("blockedOutOfScopeRequests")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let main_nav_blocked = !blocked_reqs.is_empty()
                && (report.get("httpStatus").is_none_or(Value::is_null)
                    || report.pointer("/dom/blockedByScope").and_then(Value::as_bool) == Some(true));
            let mode_tag = if headless { "headless" } else { "headed" };
            if main_nav_blocked {
                let first_blocked = safe_truncate_prefix(blocked_reqs[0], 120);
                return ToolExecutionResult {
                    ok: false,
                    blocked: true,
                    scope_status: "out-of-scope".into(),
                    summary: format!(
                        "BLOCKED Browser {action} [{mode_tag}] — out-of-scope redirect/navigation ({first_blocked})"
                    ),
                    output: wrap_quarantine("headless_browser", &bounded, quarantine_target_data),
                    duration_ms: started.elapsed().as_millis() as u64,
                    checkpoint_id: None,
                    file_path: last_shot,
                };
            }
            let title = report
                .pointer("/dom/title")
                .and_then(Value::as_str)
                .unwrap_or("");
            let status_code = report
                .get("httpStatus")
                .and_then(Value::as_u64)
                .map(|s| format!("HTTP {s}"))
                .unwrap_or_else(|| "CDP ok".into());
            let summary = format!(
                "Browser {action} [{mode_tag}] ({status_code}{})",
                if title.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", safe_truncate_prefix(title, 48))
                }
            );
            ok_res(
                "in-scope",
                summary,
                wrap_quarantine("headless_browser", &bounded, quarantine_target_data),
                started,
                last_shot,
            )
        }
        Ok(Err((msg, blocked, scope_st))) => {
            if let Some(ref pid) = selected_pool_id {
                if !blocked {
                    global_proxy_pool().record_outcome(pid, false, None, Some(msg.clone()));
                }
            }
            err_res(msg, blocked, scope_st, started)
        }
        Err(_) => {
            if let Some(ref pid) = selected_pool_id {
                global_proxy_pool().record_outcome(pid, false, None, Some("Browser session timed out".into()));
            }
            err_res(
                format!("headless_browser session timed out after {timeout_secs}s"),
                false,
                "in-scope",
                started,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn validates_oci_images_loopback_proxy_and_rfc6455_sha1_vector() {
        assert!(is_safe_oci_image("alpine:3.20"));
        assert!(is_safe_oci_image("ghcr.io/org/scanner:v1.2@sha256:abcdef0123456789"));
        assert!(!is_safe_oci_image("--privileged"));
        assert!(!is_safe_oci_image("alpine; rm -rf /"));
        assert!(!is_safe_oci_image("../escape"));

        assert!(validate_loopback_proxy_addr("127.0.0.1:8080").is_ok());
        assert!(validate_loopback_proxy_addr("[::1]:8080").is_ok());
        assert!(validate_loopback_proxy_addr("0.0.0.0:8080").is_err());
        assert!(validate_loopback_proxy_addr("127.0.0.1:8080;https=evil.com:443").is_err());

        // SBX-R1: Chromium --proxy-server formatting strips trailing slash and maps socks5h -> socks5
        assert_eq!(
            format_chromium_proxy_arg("http://10.0.0.5:3128/").unwrap(),
            "http://10.0.0.5:3128"
        );
        assert_eq!(
            format_chromium_proxy_arg("socks5h://127.0.0.1:9050/").unwrap(),
            "socks5://127.0.0.1:9050"
        );
        assert_eq!(
            format_chromium_proxy_arg("http://[::1]:8080/").unwrap(),
            "http://[::1]:8080"
        );

        // Official RFC 6455 Section 1.3 WebSocket handshake test vector
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn browser_enforces_scope_redirects_and_sandbox_and_proxy_pool_work_live() {
        let ws = std::env::temp_dir().join(format!("ablit-sbx-test-{}", Uuid::new_v4()));
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        let ws_str = ws.to_string_lossy().to_string();

        // 1. Non-HTTP schemes and out-of-scope URLs fail closed
        let file_block = exec_headless_browser_tool(
            &json!({ "action": "inspect", "url": "file:///etc/passwd" }),
            &ws_str,
            "t-test",
            false,
            &[],
            true,
            ToolExecutionExtras::default(),
            Instant::now(),
        )
        .await;
        assert!(!file_block.ok && file_block.blocked);

        let oos_block = exec_headless_browser_tool(
            &json!({ "action": "inspect", "url": "https://example.com/" }),
            &ws_str,
            "t-test",
            false,
            &[],
            true,
            ToolExecutionExtras {
                mandatory_scope_attestation: true,
                ..ToolExecutionExtras::default()
            },
            Instant::now(),
        )
        .await;
        assert!(!oos_block.ok && oos_block.blocked);

        // 2. Proxy pool tool roundtrip masks passwords and blocks write in read-only mode
        let ro_pool = exec_proxy_pool_tool(
            &json!({ "action": "import", "proxies_text": "http://u:p@127.0.0.1:9999" }),
            "t-test",
            true,
            Instant::now(),
        )
        .await;
        assert!(!ro_pool.ok && ro_pool.blocked);
        let imp = exec_proxy_pool_tool(
            &json!({ "action": "import", "proxies_text": "http://alice:topsecret@127.0.0.1:9999", "replace": true }),
            "t-test",
            false,
            Instant::now(),
        )
        .await;
        assert!(imp.ok);
        assert!(!imp.output.contains("topsecret"));
        assert!(!imp.output.contains("alice"));
        assert!(imp.output.contains("••••:••••@127.0.0.1:9999"));
        let _ = exec_proxy_pool_tool(&json!({ "action": "clear" }), "t-test", false, Instant::now()).await;

        // 3. Sandbox status works in read-only mode, run is blocked in read-only mode
        let ro_status = exec_sandbox_tool(
            &json!({ "action": "status" }),
            &ws_str,
            true,
            true,
            ToolExecutionExtras::default(),
            Instant::now(),
        )
        .await;
        assert!(ro_status.ok);
        let ro_run = exec_sandbox_tool(
            &json!({ "action": "run", "command": "echo hi" }),
            &ws_str,
            true,
            true,
            ToolExecutionExtras::default(),
            Instant::now(),
        )
        .await;
        assert!(!ro_run.ok && ro_run.blocked);

        // 4. On macOS, verify sandbox defaults to OFF when policy is None/none, and Seatbelt denies
        //    read_only writes AND denies .git/hooks overwrite even when rw when macos-sandbox-exec is enabled!
        #[cfg(target_os = "macos")]
        {
            let off_by_default = exec_sandbox_tool(
                &json!({
                    "action": "run",
                    "runtime": "seatbelt",
                    "command": "echo SHOULD_BLOCK"
                }),
                &ws_str,
                false,
                true,
                ToolExecutionExtras::default(),
                Instant::now(),
            )
            .await;
            assert!(!off_by_default.ok && off_by_default.blocked, "Sandbox must default to OFF when runtime policy is unset");

            let seatbelt_extras = ToolExecutionExtras {
                default_sandbox_runtime: Some("macos-sandbox-exec"),
                ..Default::default()
            };
            let run_ro = exec_sandbox_tool(
                &json!({
                    "action": "run",
                    "runtime": "seatbelt",
                    "command": "echo SANDBOX_OK && (touch blocked_write.txt 2>/dev/null && echo WROTE || echo WRITE_DENIED)",
                    "read_only_workspace": true,
                    "allow_network": false
                }),
                &ws_str,
                false,
                true,
                seatbelt_extras,
                Instant::now(),
            )
            .await;
            assert!(run_ro.ok, "seatbelt ro failed: {}", run_ro.output);
            assert!(run_ro.output.contains("SANDBOX_OK"));
            assert!(run_ro.output.contains("WRITE_DENIED"));
            assert!(!ws.join("blocked_write.txt").exists());

            // SBX-H3: Even with read_only_workspace=false, .git/hooks MUST stay unwritable!
            let run_rw = exec_sandbox_tool(
                &json!({
                    "action": "run",
                    "runtime": "seatbelt",
                    "command": "(touch .git/hooks/pre-commit 2>/dev/null && echo GIT_WROTE || echo GIT_DENIED) && touch ok_file.txt && echo WS_OK",
                    "read_only_workspace": false,
                    "allow_network": false
                }),
                &ws_str,
                false,
                true,
                ToolExecutionExtras {
                    default_sandbox_runtime: Some("macos-sandbox-exec"),
                    ..Default::default()
                },
                Instant::now(),
            )
            .await;
            assert!(run_rw.ok, "seatbelt rw failed: {}", run_rw.output);
            assert!(run_rw.output.contains("GIT_DENIED"), "Expected .git/hooks denied: {}", run_rw.output);
            assert!(run_rw.output.contains("WS_OK"));
            assert!(!ws.join(".git/hooks/pre-commit").exists());
        }

        // 5. Real live Chromium CDP: interact + cookie + screenshot + SBX-H1 Fetch redirect scope block!
        if find_chromium_browser().is_some() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                for _ in 0..12 {
                    if let Ok((mut sock, _)) = listener.accept().await {
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req_txt = String::from_utf8_lossy(&buf[..n]);
                        let resp = if req_txt.starts_with("GET /redirect-oos") {
                            "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let html = r#"<!doctype html><html><head><title>Abliterated Lab Target</title></head><body><h1 id="hdr">Login Lab</h1><form action="/login" method="POST"><input id="user" name="username" /><button id="go" type="button" onclick="document.getElementById('hdr').textContent='HELLO:' + document.getElementById('user').value">Submit</button></form></body></html>"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: lab_sid=abc123; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                html.len(),
                                html
                            )
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    }
                }
            });
            let allow_local = vec![ScopeRule {
                id: "local".into(),
                pattern: "127.0.0.1".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            }];
            let res = exec_headless_browser_tool(
                &json!({
                    "action": "interact",
                    "url": format!("http://127.0.0.1:{port}/"),
                    "proxy_mode": "direct",
                    "steps": [
                        { "op": "fill", "selector": "#user", "value": "auditor" },
                        { "op": "click", "selector": "#go" },
                        { "op": "extract_dom", "selector": "#hdr" },
                        { "op": "screenshot", "name": "lab-login" },
                        { "op": "get_cookies" }
                    ]
                }),
                &ws_str,
                "t-test",
                false,
                &allow_local,
                true,
                ToolExecutionExtras::default(),
                Instant::now(),
            )
            .await;
            assert!(res.ok, "headless_browser live CDP failed: {}", res.output);
            assert!(res.output.contains("HELLO:auditor"));
            assert!(res.output.contains("lab_sid"));
            let shot_rel = res.file_path.expect("screenshot path should be returned");
            assert!(ws.join(&shot_rel).is_file());

            // SBX-H1: Redirect to cloud metadata 169.254.169.254 MUST be blocked by CDP Fetch interception!
            let redir = exec_headless_browser_tool(
                &json!({
                    "action": "inspect",
                    "url": format!("http://127.0.0.1:{port}/redirect-oos"),
                    "proxy_mode": "direct"
                }),
                &ws_str,
                "t-test",
                false,
                &allow_local,
                true,
                ToolExecutionExtras::default(),
                Instant::now(),
            )
            .await;
            srv.abort();
            assert!(
                redir.blocked
                    && redir.scope_status == "out-of-scope"
                    && redir.output.contains("169.254.169.254")
                    && redir.output.contains("blockedOutOfScopeRequests"),
                "Expected out-of-scope redirect blocked by CDP Fetch: {:?}",
                redir
            );
        }

        let _ = fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn strict_container_policy_blocks_seatbelt_downgrade() {
        let ws = std::env::temp_dir().join(format!("abliterated-sbx-policy-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&ws).expect("create temp ws");
        let ws_str = ws.to_string_lossy().to_string();
        let extras = ToolExecutionExtras {
            default_sandbox_runtime: Some("container"),
            ..ToolExecutionExtras::default()
        };
        let res = exec_sandbox_tool(
            &json!({
                "action": "run",
                "command": "echo should-not-run",
                "runtime": "seatbelt"
            }),
            &ws_str,
            false,
            true,
            extras,
            Instant::now(),
        )
        .await;
        let _ = fs::remove_dir_all(&ws);
        assert!(
            res.blocked && !res.ok && res.output.contains("strict OCI container sandbox policy"),
            "Expected strict container policy to block seatbelt downgrade, got: {:?}",
            res
        );
    }
}
