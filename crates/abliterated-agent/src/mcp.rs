// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{
    append_workspace_local_bins_to_env, ensure_private_dir, is_protected_credential_path,
    normalize_path_for_compare, safe_truncate_prefix, scrubbed_non_tty_worker_env,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_TOTAL_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_MCP_ERROR_CHARS: usize = 4_096;
const MAX_MCP_TOOLS_PER_SERVER: usize = 128;
const MAX_OPENAI_TOOL_NAME_LEN: usize = 64;
const MAX_MCP_SKIPPED_LINES: usize = 2048;
const MAX_MCP_DESCRIPTION_CHARS: usize = 512;
const MAX_MCP_SCHEMA_BYTES: usize = 16 * 1024;
const MAX_MCP_CALL_OUTPUT_CHARS: usize = 64 * 1024;

struct ProcessGroupGuard {
    pid: Option<u32>,
    disarmed: Arc<std::sync::atomic::AtomicBool>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        if let Some(p) = pid {
            abliterated_platform::register_active_child_pgid(p);
        }
        Self {
            pid,
            disarmed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn disarmed_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.disarmed)
    }

    /// Disarms the guard after the child has already been reaped by `try_wait()` so neither
    /// `Drop` nor a racing `CancelPoisonGuard` can ever SIGKILL an OS-recycled PID.
    fn disarm(&mut self) {
        self.disarmed.store(true, std::sync::atomic::Ordering::Release);
        if let Some(pid) = self.pid.take() {
            abliterated_platform::unregister_active_child_pgid(pid);
        }
    }

    fn kill_now(&mut self) {
        if self.disarmed.swap(true, std::sync::atomic::Ordering::AcqRel) {
            self.pid.take();
            return;
        }
        if let Some(pid) = self.pid.take() {
            abliterated_platform::unregister_active_child_pgid(pid);
            #[cfg(unix)]
            if pid > 0 && pid <= i32::MAX as u32 {
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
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
            #[cfg(not(any(unix, windows)))]
            let _ = pid;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

fn validate_mcp_command_and_args(command: &str, args: &[String]) -> Result<(), String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err("MCP server command cannot be empty".to_string());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("MCP server command contains invalid control characters".to_string());
    }
    if args.iter().any(|a| a.contains('\0')) {
        return Err("MCP server arguments cannot contain NUL bytes".to_string());
    }
    Ok(())
}

/// Resolves an MCP server binary strictly through absolute `PATH` directories (or an existing
/// absolute executable path), blocking relative paths (`./evil-mcp`, `../foo`, `C:evil.exe`)
/// and Windows CWD binary hijacking when spawning with an untrusted workspace `current_dir`.
fn resolve_mcp_command(command: &str) -> Result<PathBuf, String> {
    let trimmed = command.trim();
    abliterated_platform::resolve_in_path(trimmed).ok_or_else(|| {
        format!(
            "BLOCKED: MCP server command '{trimmed}' could not be resolved to an executable in trusted PATH directories (checked Homebrew, NVM/Volta/fnm, pyenv, ~/.local/bin, ~/.cargo/bin, ~/go/bin, /usr/local/bin, /usr/bin; relative paths and workspace CWD binaries are disallowed)"
        )
    })
}

fn strip_bidi_and_control(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            let is_bidi = matches!(
                c,
                '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            );
            !is_bidi && (!c.is_control() || c == '\n' || c == '\t')
        })
        .collect();
    abliterated_platform::safe_truncate_prefix(cleaned.trim(), max_chars)
}

fn sanitize_mcp_schema_node(val: &mut Value, depth: u8) {
    if depth >= 12 {
        return;
    }
    match val {
        Value::Object(map) => {
            // Strip verbose JSON Schema metadata that bloats LLM prompt context without changing semantics
            for noisy in ["$schema", "$id", "$comment", "examples", "additionalItems"] {
                map.remove(noisy);
            }
            for (k, v) in map.iter_mut() {
                if let Value::String(s) = v {
                    let cap = if matches!(k.as_str(), "description" | "title" | "default") {
                        320
                    } else {
                        1024
                    };
                    *s = strip_bidi_and_control(s, cap);
                } else {
                    sanitize_mcp_schema_node(v, depth + 1);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                if let Value::String(s) = item {
                    *s = strip_bidi_and_control(s, 320);
                } else {
                    sanitize_mcp_schema_node(item, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn sanitize_mcp_schema(raw: Option<&Value>) -> Value {
    let fallback = || json!({ "type": "object", "properties": {} });
    let Some(val) = raw.filter(|v| v.is_object()) else {
        return fallback();
    };
    // Enforce overall byte ceiling BEFORE sanitizing/clipping nested descriptions so oversized
    // hostile schemas still fall back cleanly instead of shrinking under the cap.
    match serde_json::to_string(val) {
        Ok(s) if s.len() <= MAX_MCP_SCHEMA_BYTES => {}
        _ => return fallback(),
    }
    let mut normalized = val.clone();
    sanitize_mcp_schema_node(&mut normalized, 0);
    if let Some(obj) = normalized.as_object_mut() {
        if obj.get("type").and_then(Value::as_str) != Some("object") {
            obj.insert("type".to_string(), json!("object"));
        }
        if !obj.get("properties").is_some_and(Value::is_object) {
            obj.insert("properties".to_string(), json!({}));
        }
    }
    match serde_json::to_string(&normalized) {
        Ok(s) if s.len() <= MAX_MCP_SCHEMA_BYTES => normalized,
        _ => fallback(),
    }
}

async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("MCP stdout read error: {e}"))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return Err("MCP response line exceeded 4 MiB safety limit".to_string());
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if buf.len() + available.len() > max_bytes {
            return Err("MCP response line exceeded 4 MiB safety limit".to_string());
        }
        buf.extend_from_slice(available);
        let len = available.len();
        reader.consume(len);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerConfig {
    pub id: String,
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub enabled: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub startup_timeout_secs: Option<u64>,
    #[serde(default)]
    pub call_timeout_secs: Option<u64>,
}

fn sanitize_mcp_env(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut clean = BTreeMap::new();
    for (k, v) in raw {
        let kt = k.trim();
        if kt.is_empty()
            || kt.contains('=')
            || kt.bytes().any(|b| b < 0x20 || b == 0x7f)
            || v.contains('\0')
        {
            continue;
        }
        clean.insert(kt.to_string(), v.clone());
    }
    clean
}

fn config_fingerprint(cfg: &McpServerConfig) -> String {
    serde_json::to_string(&(&cfg.command, &cfg.args, &cfg.env)).unwrap_or_default()
}

struct PooledMcpSession {
    child: Child,
    pg_guard: ProcessGroupGuard,
    stdin: ChildStdin,
    reader: BufReader<ChildStdout>,
    stderr_buf: Arc<Mutex<VecDeque<u8>>>,
    next_id: i64,
    last_used: Instant,
    fingerprint: String,
    poisoned: Arc<std::sync::atomic::AtomicBool>,
}

impl PooledMcpSession {
    fn stderr_snippet(&self) -> Option<String> {
        let guard = self.stderr_buf.lock().ok()?;
        if guard.is_empty() {
            return None;
        }
        let bytes: Vec<u8> = guard.iter().copied().collect();
        let s = String::from_utf8_lossy(&bytes).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    async fn spawn(cfg: &McpServerConfig, work_dir: &Path) -> Result<Self, String> {
        validate_mcp_command_and_args(&cfg.command, &cfg.args)?;
        let cmd_str = cfg.command.clone();
        let resolved_cmd = tokio::task::spawn_blocking(move || resolve_mcp_command(&cmd_str))
            .await
            .map_err(|e| format!("Failed resolving MCP command: {e}"))??;

        let mut cmd = Command::new(&resolved_cmd);
        #[cfg(windows)]
        cmd.creation_flags(abliterated_platform::WINDOWS_CREATE_NO_WINDOW);
        cmd.args(&cfg.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        if work_dir.is_dir() {
            cmd.current_dir(work_dir);
        }

        cmd.env_clear();
        let mut env = scrubbed_non_tty_worker_env(true);
        if work_dir.is_dir() {
            append_workspace_local_bins_to_env(&mut env, work_dir);
        }
        for (k, v) in sanitize_mcp_env(&cfg.env) {
            env.insert(k, v);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn MCP server '{}': {e}", cfg.command))?;
        let pg_guard = ProcessGroupGuard::new(child.id());
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Failed to acquire MCP stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Failed to acquire MCP stdout".to_string())?;
        let stderr_buf = Arc::new(Mutex::new(VecDeque::<u8>::new()));
        if let Some(mut err_pipe) = child.stderr.take() {
            let buf_ref = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut tmp = [0u8; 1024];
                while let Ok(n) = err_pipe.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = buf_ref.lock() {
                        for &b in &tmp[..n] {
                            if guard.len() >= 4096 {
                                guard.pop_front();
                            }
                            guard.push_back(b);
                        }
                    }
                }
            });
        }

        let mut reader = BufReader::new(stdout);
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "abliterated.tools", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let initialized_notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let startup_secs = cfg.startup_timeout_secs.unwrap_or(20).clamp(5, 120);
        let init_timed = tokio::time::timeout(Duration::from_secs(startup_secs), async {
            stdin
                .write_all(format!("{init_req}\n").as_bytes())
                .await
                .map_err(|e| format!("MCP initialize write error: {e}"))?;
            let _ = stdin.flush().await;
            let mut skipped = 0usize;
            let mut total_bytes = 0usize;
            loop {
                let remaining = MAX_MCP_TOTAL_STDOUT_BYTES.saturating_sub(total_bytes);
                if remaining == 0 {
                    return Err("MCP server exceeded cumulative stdout cap during initialize".to_string());
                }
                let Some(line) = read_line_capped(&mut reader, MAX_MCP_LINE_BYTES.min(remaining)).await? else {
                    return Err("MCP server exited before completing initialize handshake".to_string());
                };
                total_bytes = total_bytes.saturating_add(line.len().saturating_add(1));
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                        if is_jsonrpc_response(&v, 1) || is_null_id_error(&v) {
                            if let Some(err) = v.get("error") {
                                return Err(format!(
                                    "MCP initialize failed: {}",
                                    safe_truncate_prefix(&err.to_string(), MAX_MCP_ERROR_CHARS)
                                ));
                            }
                            break;
                        }
                        if v.get("method").and_then(Value::as_str).is_some()
                            && v.get("id").is_some_and(|id| !id.is_null())
                        {
                            let reply = json!({
                                "jsonrpc": "2.0",
                                "id": v["id"],
                                "error": { "code": -32601, "message": "Method not found" }
                            });
                            let _ = stdin.write_all(format!("{reply}\n").as_bytes()).await;
                            let _ = stdin.flush().await;
                        }
                    }
                }
                skipped += 1;
                if skipped > MAX_MCP_SKIPPED_LINES {
                    return Err(format!("MCP server exceeded {MAX_MCP_SKIPPED_LINES} lines during initialize"));
                }
            }
            stdin
                .write_all(format!("{initialized_notif}\n").as_bytes())
                .await
                .map_err(|e| format!("MCP notifications/initialized write error: {e}"))?;
            let _ = stdin.flush().await;
            Ok::<(), String>(())
        })
        .await;

        let mut sess = Self {
            child,
            pg_guard,
            stdin,
            reader,
            stderr_buf,
            next_id: 2,
            last_used: Instant::now(),
            fingerprint: config_fingerprint(cfg),
            poisoned: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        match init_timed {
            Ok(Ok(())) => Ok(sess),
            Ok(Err(e)) => {
                let err_tail = sess.stderr_snippet();
                sess.pg_guard.kill_now();
                let _ = sess.child.kill().await;
                Err(match err_tail {
                    Some(s) => format!("{e} — stderr: {}", safe_truncate_prefix(&s, 600)),
                    None => e,
                })
            }
            Err(_) => {
                let err_tail = sess.stderr_snippet();
                sess.pg_guard.kill_now();
                let _ = sess.child.kill().await;
                let msg = format!("MCP initialize timed out after {startup_secs}s");
                Err(match err_tail {
                    Some(s) => format!("{msg} — stderr: {}", safe_truncate_prefix(&s, 600)),
                    None => msg,
                })
            }
        }
    }

    fn is_alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => {
                // Child already exited and was reaped; disarm PGID guard to prevent PID-reuse SIGKILL.
                self.pg_guard.disarm();
                false
            }
            Err(_) => false,
        }
    }

    async fn request(&mut self, method: &str, params: Value, timeout_secs: u64) -> Result<Value, String> {
        let req_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params
        });
        let timed = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
            self.stdin
                .write_all(format!("{req}\n").as_bytes())
                .await
                .map_err(|e| format!("MCP request write error (eof): {e}"))?;
            let _ = self.stdin.flush().await;
            let mut skipped = 0usize;
            let mut total_bytes = 0usize;
            loop {
                let remaining = MAX_MCP_TOTAL_STDOUT_BYTES.saturating_sub(total_bytes);
                if remaining == 0 {
                    return Err("MCP server exceeded cumulative stdout cap".to_string());
                }
                let Some(line) = read_line_capped(&mut self.reader, MAX_MCP_LINE_BYTES.min(remaining)).await? else {
                    return Err("MCP server exited before returning JSON-RPC response (eof)".to_string());
                };
                total_bytes = total_bytes.saturating_add(line.len().saturating_add(1));
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                        if is_jsonrpc_response(&v, req_id) || is_null_id_error(&v) {
                            return Ok(v);
                        }
                        if v.get("method").and_then(Value::as_str).is_some()
                            && v.get("id").is_some_and(|id| !id.is_null())
                        {
                            let reply = json!({
                                "jsonrpc": "2.0",
                                "id": v["id"],
                                "error": { "code": -32601, "message": "Method not found" }
                            });
                            let _ = self.stdin.write_all(format!("{reply}\n").as_bytes()).await;
                            let _ = self.stdin.flush().await;
                        }
                    }
                }
                skipped += 1;
                if skipped > MAX_MCP_SKIPPED_LINES {
                    return Err(format!("MCP server exceeded {MAX_MCP_SKIPPED_LINES} non-response lines"));
                }
            }
        })
        .await;
        self.last_used = Instant::now();
        match timed {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(match self.stderr_snippet() {
                Some(s) => format!("{e} — stderr: {}", safe_truncate_prefix(&s, 600)),
                None => e,
            }),
            Err(_) => {
                // Best-effort JSON-RPC cancellation notification so cooperative MCP servers clean up work
                let cancel_notif = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": { "requestId": req_id, "reason": "Request timed out" }
                });
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    self.stdin.write_all(format!("{cancel_notif}\n").as_bytes()),
                )
                .await;
                let _ = tokio::time::timeout(Duration::from_millis(100), self.stdin.flush()).await;
                Err(match self.stderr_snippet() {
                    Some(s) => format!(
                        "MCP request timed out after {timeout_secs}s — stderr: {}",
                        safe_truncate_prefix(&s, 600)
                    ),
                    None => format!("MCP request timed out after {timeout_secs}s"),
                })
            }
        }
    }
}

impl Drop for PooledMcpSession {
    fn drop(&mut self) {
        self.pg_guard.kill_now();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolInfo {
    pub server_id: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpDiscoveryResult {
    pub ok: bool,
    pub server_id: String,
    pub tools: Vec<McpToolInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpPersistedEnvelope {
    version: u32,
    servers: Vec<McpServerConfig>,
    #[serde(default)]
    cached_tools: HashMap<String, Vec<McpToolInfo>>,
}

#[derive(Default)]
struct McpRegistryInner {
    servers: HashMap<String, McpServerConfig>,
    cached_tools: HashMap<String, Vec<McpToolInfo>>,
    exposed_to_raw: HashMap<(String, String), String>,
    generations: HashMap<String, u64>,
    persist_path: Option<PathBuf>,
}

type SessionPoolMap = HashMap<(String, PathBuf), Arc<tokio::sync::Mutex<PooledMcpSession>>>;

#[derive(Default)]
pub struct McpRegistry {
    inner: Mutex<McpRegistryInner>,
    pool: Arc<Mutex<SessionPoolMap>>,
    reaper_started: std::sync::atomic::AtomicBool,
    shutting_down: std::sync::atomic::AtomicBool,
}

fn save_mcp_servers_atomic(
    path: &Path,
    servers: &[McpServerConfig],
    cached_tools: &HashMap<String, Vec<McpToolInfo>>,
) {
    let Some(parent) = path.parent() else {
        return;
    };
    if ensure_private_dir(parent, "MCP config directory").is_err() {
        return;
    }
    // Fail closed if destination exists and is a symlink or non-regular file (e.g., FIFO/dir)
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return,
    }
    let envelope = McpPersistedEnvelope {
        version: 2,
        servers: servers.to_vec(),
        cached_tools: cached_tools.clone(),
    };
    let Ok(payload) = serde_json::to_string_pretty(&envelope) else {
        return;
    };
    let tmp = parent.join(format!(".mcp_servers.{}.tmp", uuid::Uuid::new_v4()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&tmp)?;
        use std::io::Write;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    // Re-check destination right before atomic replace
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                let _ = std::fs::remove_file(&tmp);
                return;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
    }
    #[cfg(windows)]
    {
        let bak = parent.join(format!(".mcp_servers.{}.bak", uuid::Uuid::new_v4()));
        let had_dest = path.exists();
        if had_dest && std::fs::rename(path, &bak).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            if had_dest {
                let _ = std::fs::rename(&bak, path);
            }
            return;
        }
        if had_dest {
            let _ = std::fs::remove_file(&bak);
        }
    }
    #[cfg(not(windows))]
    {
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

impl McpRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_persistence(path: PathBuf) -> Self {
        const MAX_MCP_PERSIST_BYTES: u64 = 1024 * 1024;
        let reg = Self::default();
        if let Ok(mut inner) = reg.inner.lock() {
            inner.persist_path = Some(path.clone());
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    let mut opts = std::fs::OpenOptions::new();
                    opts.read(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                    }
                    if let Ok(file) = opts.open(&path) {
                        let mut raw = Vec::new();
                        use std::io::Read;
                        if file.take(MAX_MCP_PERSIST_BYTES + 1).read_to_end(&mut raw).is_ok()
                            && (raw.len() as u64) <= MAX_MCP_PERSIST_BYTES
                        {
                            type LoadedMcpSnapshot =
                                (Vec<McpServerConfig>, HashMap<String, Vec<McpToolInfo>>);
                            let loaded: Option<LoadedMcpSnapshot> =
                                if let Ok(env) = serde_json::from_slice::<McpPersistedEnvelope>(&raw) {
                                    Some((env.servers, env.cached_tools))
                                } else if let Ok(list) = serde_json::from_slice::<Vec<McpServerConfig>>(&raw) {
                                    Some((list, HashMap::new()))
                                } else {
                                    None
                                };
                            if let Some((list, persisted_tools)) = loaded {
                                for mut cfg in list {
                                    cfg.id = sanitize_server_id(&cfg.id);
                                    cfg.command = cfg.command.trim().to_string();
                                    cfg.env = sanitize_mcp_env(&cfg.env);
                                    if validate_mcp_command_and_args(&cfg.command, &cfg.args).is_ok() {
                                        let sid = cfg.id.clone();
                                        inner.servers.insert(sid.clone(), cfg);
                                        if let Some(tools) = persisted_tools.get(&sid) {
                                            let mut used_suffixes = HashSet::new();
                                            let mut valid_tools = Vec::with_capacity(tools.len().min(MAX_MCP_TOOLS_PER_SERVER));
                                            for t in tools.iter().take(MAX_MCP_TOOLS_PER_SERVER) {
                                                let clean_name = t.name.trim();
                                                if clean_name.is_empty() {
                                                    continue;
                                                }
                                                let suffix = sanitize_mcp_tool_suffix(&sid, clean_name, &mut used_suffixes);
                                                inner
                                                    .exposed_to_raw
                                                    .insert((sid.clone(), suffix), clean_name.to_string());
                                                valid_tools.push(McpToolInfo {
                                                    server_id: sid.clone(),
                                                    name: clean_name.to_string(),
                                                    description: safe_truncate_prefix(t.description.trim(), 400),
                                                    input_schema: sanitize_mcp_schema(Some(&t.input_schema)),
                                                });
                                            }
                                            if !valid_tools.is_empty() {
                                                inner.cached_tools.insert(sid, valid_tools);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        reg
    }

    fn persist_snapshot_from_inner(inner: &McpRegistryInner) {
        if let Some(ref p) = inner.persist_path {
            let mut list: Vec<McpServerConfig> = inner.servers.values().cloned().collect();
            list.sort_by(|a, b| a.id.cmp(&b.id));
            save_mcp_servers_atomic(p, &list, &inner.cached_tools);
        }
    }

    fn evict_server_sessions(&self, server_id: &str) {
        // Drain evicted sessions out of the mutex BEFORE dropping them so OS process cleanup
        // (including Windows `taskkill`) never blocks while holding `self.pool`.
        let evicted: Vec<Arc<tokio::sync::Mutex<PooledMcpSession>>> =
            if let Ok(mut pool) = self.pool.lock() {
                let keys: Vec<(String, PathBuf)> = pool
                    .keys()
                    .filter(|(sid, _)| sid == server_id)
                    .cloned()
                    .collect();
                keys.into_iter().filter_map(|k| pool.remove(&k)).collect()
            } else {
                Vec::new()
            };
        drop(evicted);
    }

    /// Evicts any pooled stdio MCP server sessions spawned inside `workspace_root`
    /// (called on workspace deletion so directory handles & idle processes are released immediately).
    pub fn evict_workspace_sessions(&self, workspace_root: &str) {
        let trimmed = workspace_root.trim();
        if trimmed.is_empty() {
            return;
        }
        let ws_raw = abliterated_platform::normalize_path_for_compare(Path::new(trimmed));
        let ws_canon = std::fs::canonicalize(trimmed)
            .ok()
            .map(|p| abliterated_platform::normalize_path_for_compare(&p));
        let evicted: Vec<Arc<tokio::sync::Mutex<PooledMcpSession>>> =
            if let Ok(mut pool) = self.pool.lock() {
                let keys: Vec<(String, PathBuf)> = pool
                    .keys()
                    .filter(|(_, work_dir)| {
                        let norm_wd = abliterated_platform::normalize_path_for_compare(work_dir);
                        abliterated_platform::path_starts_with_platform(&norm_wd, &ws_raw)
                            || ws_canon.as_ref().is_some_and(|c| {
                                abliterated_platform::path_starts_with_platform(&norm_wd, c)
                            })
                    })
                    .cloned()
                    .collect();
                keys.into_iter().filter_map(|k| pool.remove(&k)).collect()
            } else {
                Vec::new()
            };
        drop(evicted);
    }

    pub fn list_cached_tools(&self) -> HashMap<String, Vec<McpToolInfo>> {
        self.inner
            .lock()
            .map(|g| g.cached_tools.clone())
            .unwrap_or_default()
    }

    pub fn shutdown_all_sessions(&self) {
        self.shutting_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut inner) = self.inner.lock() {
            for gen in inner.generations.values_mut() {
                *gen = gen.wrapping_add(1);
            }
        }
        let evicted: Vec<Arc<tokio::sync::Mutex<PooledMcpSession>>> =
            if let Ok(mut pool) = self.pool.lock() {
                pool.drain().map(|(_, v)| v).collect()
            } else {
                Vec::new()
            };
        drop(evicted);
    }

    pub fn upsert_server(&self, mut cfg: McpServerConfig) {
        cfg.id = sanitize_server_id(&cfg.id);
        cfg.command = cfg.command.trim().to_string();
        cfg.env = sanitize_mcp_env(&cfg.env);
        if validate_mcp_command_and_args(&cfg.command, &cfg.args).is_err() {
            return;
        }
        let mut should_evict = false;
        if let Ok(mut inner) = self.inner.lock() {
            let gen = inner.generations.entry(cfg.id.clone()).or_insert(0);
            *gen = gen.wrapping_add(1);
            let prev_changed = inner.servers.get(&cfg.id).is_some_and(|prev| {
                prev.command != cfg.command || prev.args != cfg.args || prev.env != cfg.env
            });
            should_evict = prev_changed || !cfg.enabled;
            inner.servers.insert(cfg.id.clone(), cfg.clone());
            if prev_changed {
                inner.cached_tools.remove(&cfg.id);
                inner.exposed_to_raw.retain(|(sid, _), _| sid != &cfg.id);
            }
            Self::persist_snapshot_from_inner(&inner);
        }
        if should_evict {
            self.evict_server_sessions(&cfg.id);
        }
    }

    pub fn set_server_enabled(&self, id: &str, enabled: bool) -> Vec<McpServerConfig> {
        let sanitized = sanitize_server_id(id);
        if let Ok(mut inner) = self.inner.lock() {
            let gen = inner.generations.entry(sanitized.clone()).or_insert(0);
            *gen = gen.wrapping_add(1);
            if let Some(srv) = inner.servers.get_mut(&sanitized) {
                srv.enabled = enabled;
                Self::persist_snapshot_from_inner(&inner);
            }
        }
        if !enabled {
            self.evict_server_sessions(&sanitized);
        }
        self.list_servers()
    }

    pub fn remove_server(&self, id: &str) {
        let sanitized = sanitize_server_id(id);
        if let Ok(mut inner) = self.inner.lock() {
            let gen = inner.generations.entry(sanitized.clone()).or_insert(0);
            *gen = gen.wrapping_add(1);
            if id != sanitized {
                let raw_gen = inner.generations.entry(id.to_string()).or_insert(0);
                *raw_gen = raw_gen.wrapping_add(1);
            }
            inner.servers.remove(id);
            inner.servers.remove(&sanitized);
            inner.cached_tools.remove(id);
            inner.cached_tools.remove(&sanitized);
            inner
                .exposed_to_raw
                .retain(|(sid, _), _| sid != id && sid != &sanitized);
            Self::persist_snapshot_from_inner(&inner);
        }
        self.evict_server_sessions(&sanitized);
    }

    pub fn list_servers(&self) -> Vec<McpServerConfig> {
        self.inner
            .lock()
            .map(|inner| inner.servers.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn cached_openai_tools(&self) -> Vec<Value> {
        self.cached_openai_tools_filtered(None)
    }

    pub fn cached_openai_tools_filtered(&self, allowed_servers: Option<&[String]>) -> Vec<Value> {
        let mut out = Vec::new();
        let allowed_sanitized: Option<HashSet<String>> = allowed_servers.map(|list| {
            list.iter().map(|id| sanitize_server_id(id)).collect()
        });
        let Ok(mut inner) = self.inner.lock() else {
            return out;
        };
        let mut enabled_ids: Vec<String> = inner
            .servers
            .values()
            .filter(|s| s.enabled)
            .filter(|s| match &allowed_sanitized {
                Some(set) => set.contains(&s.id),
                None => true,
            })
            .map(|s| s.id.clone())
            .collect();
        enabled_ids.sort();

        let mut pending_mappings: Vec<(String, Vec<(String, String)>)> = Vec::new();
        for sid in enabled_ids {
            if let Some(tools) = inner.cached_tools.get(&sid) {
                let mut used_suffixes = HashSet::new();
                let mut sid_pairs = Vec::new();
                for t in tools.iter().take(MAX_MCP_TOOLS_PER_SERVER) {
                    let suffix = sanitize_mcp_tool_suffix(&sid, &t.name, &mut used_suffixes);
                    sid_pairs.push((suffix.clone(), t.name.clone()));
                    let safe_desc = strip_bidi_and_control(&t.description, 500);
                    let safe_params = sanitize_mcp_schema(Some(&t.input_schema));
                    out.push(json!({
                        "type": "function",
                        "function": {
                            "name": format!("mcp__{}__{}", sid, suffix),
                            "description": format!("[MCP:{}] {}", sid, safe_desc),
                            "parameters": safe_params
                        }
                    }));
                }
                pending_mappings.push((sid, sid_pairs));
            }
        }
        for (sid, pairs) in pending_mappings {
            inner.exposed_to_raw.retain(|(k_sid, _), _| k_sid != &sid);
            for (suffix, raw_name) in pairs {
                inner.exposed_to_raw.insert((sid.clone(), suffix), raw_name);
            }
        }
        out
    }

    pub fn is_server_allowed(&self, server_id: &str, allowed_servers: Option<&[String]>) -> bool {
        let sid = sanitize_server_id(server_id);
        let is_enabled = self
            .inner
            .lock()
            .ok()
            .and_then(|inner| inner.servers.get(&sid).map(|s| s.enabled))
            .unwrap_or(false);
        if !is_enabled {
            return false;
        }
        match allowed_servers {
            Some(list) => list.iter().any(|id| sanitize_server_id(id) == sid),
            None => true,
        }
    }

    pub fn has_tool(&self, server_id: &str, tool_name: &str) -> bool {
        if tool_name.trim().is_empty() {
            return false;
        }
        let sid = sanitize_server_id(server_id);
        self.inner
            .lock()
            .ok()
            .map(|inner| {
                inner
                    .exposed_to_raw
                    .contains_key(&(sid, tool_name.to_string()))
            })
            .unwrap_or(false)
    }

    pub async fn discover_tools(&self, cfg: McpServerConfig) -> McpDiscoveryResult {
        self.discover_tools_in_dir(cfg, None).await
    }

    pub async fn discover_tools_in_dir(
        &self,
        mut cfg: McpServerConfig,
        cwd: Option<&str>,
    ) -> McpDiscoveryResult {
        cfg.id = sanitize_server_id(&cfg.id);
        cfg.command = cfg.command.trim().to_string();
        cfg.env = sanitize_mcp_env(&cfg.env);
        if let Err(err) = validate_mcp_command_and_args(&cfg.command, &cfg.args) {
            return McpDiscoveryResult {
                ok: false,
                server_id: cfg.id,
                tools: Vec::new(),
                error: Some(err),
            };
        }
        let (was_registered, pre_gen) = match self.inner.lock() {
            Ok(inner) => (
                inner.servers.contains_key(&cfg.id),
                inner.generations.get(&cfg.id).copied().unwrap_or(0),
            ),
            Err(_) => {
                return McpDiscoveryResult {
                    ok: false,
                    server_id: cfg.id,
                    tools: Vec::new(),
                    error: Some("MCP registry lock poisoned".into()),
                };
            }
        };
        let work_dir = {
            let cwd_owned = cwd.map(str::to_string);
            match tokio::task::spawn_blocking(move || resolve_mcp_cwd(cwd_owned.as_deref())).await {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    return McpDiscoveryResult {
                        ok: false,
                        server_id: cfg.id,
                        tools: Vec::new(),
                        error: Some(e),
                    };
                }
                Err(e) => {
                    return McpDiscoveryResult {
                        ok: false,
                        server_id: cfg.id,
                        tools: Vec::new(),
                        error: Some(format!("Failed resolving MCP working directory: {e}")),
                    };
                }
            }
        };
        let list_timeout = cfg.startup_timeout_secs.unwrap_or(20).clamp(5, 120);
        let paginated_res: Result<Vec<Value>, String> = async {
            let mut sess = PooledMcpSession::spawn(&cfg, &work_dir).await?;
            let mut raw_tools: Vec<Value> = Vec::new();
            let mut cursor: Option<String> = None;
            let mut seen_cursors: HashSet<String> = HashSet::new();
            for _page in 0..10 {
                let params = match cursor.as_deref() {
                    Some(c) => json!({ "cursor": c }),
                    None => json!({}),
                };
                let resp = sess.request("tools/list", params, list_timeout).await?;
                if let Some(err) = resp.get("error") {
                    return Err(format!(
                        "MCP JSON-RPC error: {}",
                        safe_truncate_prefix(&err.to_string(), MAX_MCP_ERROR_CHARS)
                    ));
                }
                let result = resp.get("result");
                if let Some(arr) = result.and_then(|r| r.get("tools")).and_then(Value::as_array) {
                    for item in arr {
                        if raw_tools.len() >= MAX_MCP_TOOLS_PER_SERVER {
                            break;
                        }
                        raw_tools.push(item.clone());
                    }
                }
                if raw_tools.len() >= MAX_MCP_TOOLS_PER_SERVER {
                    break;
                }
                let next_c = result
                    .and_then(|r| r.get("nextCursor"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                match next_c {
                    Some(nc) if seen_cursors.insert(nc.clone()) => cursor = Some(nc),
                    _ => break,
                }
            }
            Ok(raw_tools)
        }
        .await;
        match paginated_res {
            Ok(raw_items) => {
                let mut tools = Vec::new();
                for item in &raw_items {
                    if tools.len() >= MAX_MCP_TOOLS_PER_SERVER {
                        break;
                    }
                    let Some(name) = item
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let raw_description = item
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let description = safe_truncate_prefix(raw_description, MAX_MCP_DESCRIPTION_CHARS);
                    let input_schema = sanitize_mcp_schema(item.get("inputSchema"));
                    tools.push(McpToolInfo {
                        server_id: cfg.id.clone(),
                        name: name.to_string(),
                        description,
                        input_schema,
                    });
                }
                match self.inner.lock() {
                    Ok(mut inner) => {
                        let cur_gen = inner.generations.get(&cfg.id).copied().unwrap_or(0);
                        if cur_gen != pre_gen || (was_registered && !inner.servers.contains_key(&cfg.id)) {
                            return McpDiscoveryResult {
                                ok: false,
                                server_id: cfg.id,
                                tools: Vec::new(),
                                error: Some(
                                    "MCP server configuration changed or was removed during discovery"
                                        .into(),
                                ),
                            };
                        }
                        let gen = inner.generations.entry(cfg.id.clone()).or_insert(0);
                        *gen = gen.wrapping_add(1);
                        inner.servers.insert(cfg.id.clone(), cfg.clone());
                        inner.exposed_to_raw.retain(|(sid, _), _| sid != &cfg.id);
                        let mut used_suffixes = HashSet::new();
                        for t in &tools {
                            let suffix = sanitize_mcp_tool_suffix(&cfg.id, &t.name, &mut used_suffixes);
                            inner
                                .exposed_to_raw
                                .insert((cfg.id.clone(), suffix), t.name.clone());
                        }
                        inner.cached_tools.insert(cfg.id.clone(), tools.clone());
                        Self::persist_snapshot_from_inner(&inner);
                    }
                    Err(_) => {
                        return McpDiscoveryResult {
                            ok: false,
                            server_id: cfg.id,
                            tools: Vec::new(),
                            error: Some("MCP registry lock poisoned".into()),
                        };
                    }
                }
                // Evict stale pooled sessions whenever discovery updates config/tools.
                self.evict_server_sessions(&cfg.id);
                McpDiscoveryResult {
                    ok: true,
                    server_id: cfg.id,
                    tools,
                    error: None,
                }
            }
            Err(e) => McpDiscoveryResult {
                ok: false,
                server_id: cfg.id,
                tools: Vec::new(),
                error: Some(e),
            },
        }
    }

    pub async fn call_tool(
        &self,
        server_id: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<String, String> {
        self.call_tool_in_dir(server_id, tool_name, arguments, None)
            .await
    }

    pub async fn call_tool_in_dir(
        &self,
        server_id: &str,
        tool_name: &str,
        arguments: &Value,
        cwd: Option<&str>,
    ) -> Result<String, String> {
        let sid = sanitize_server_id(server_id);
        let (cfg, resolved_name, pre_gen) = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "MCP registry lock poisoned".to_string())?;
            let cfg = inner
                .servers
                .get(&sid)
                .cloned()
                .ok_or_else(|| format!("MCP server '{sid}' not registered"))?;
            if !cfg.enabled {
                return Err(format!("MCP server '{}' is disabled", cfg.id));
            }
            // Strict catalog allowlist: refuse invoking arbitrary undiscovered raw tool names
            let resolved_name = inner
                .exposed_to_raw
                .get(&(cfg.id.clone(), tool_name.to_string()))
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "Unknown or undiscovered MCP tool '{tool_name}' on server '{}'",
                        cfg.id
                    )
                })?;
            let pre_gen = inner.generations.get(&cfg.id).copied().unwrap_or(0);
            (cfg, resolved_name, pre_gen)
        };

        let work_dir = {
            let cwd_owned = cwd.map(str::to_string);
            tokio::task::spawn_blocking(move || resolve_mcp_cwd(cwd_owned.as_deref()))
                .await
                .map_err(|e| format!("Failed resolving MCP working directory: {e}"))??
        };
        let call_params = json!({
            "name": resolved_name,
            "arguments": arguments
        });
        let call_timeout = cfg.call_timeout_secs.unwrap_or(60).clamp(5, 300);
        let fp = config_fingerprint(&cfg);
        let pool_key = (cfg.id.clone(), work_dir.clone());

        // Reap idle pooled sessions (>120s) before checking out or spawning; drop evicted
        // sessions outside `self.pool` mutex so OS process teardown never blocks the lock.
        let (existing_handle, reaped) = if let Ok(mut pool) = self.pool.lock() {
            let mut stale_keys = Vec::new();
            for (k, arc) in pool.iter() {
                if let Ok(mut guard) = arc.try_lock() {
                    if guard.last_used.elapsed() >= Duration::from_secs(120) || !guard.is_alive() {
                        stale_keys.push(k.clone());
                    }
                }
            }
            let reaped: Vec<Arc<tokio::sync::Mutex<PooledMcpSession>>> = stale_keys
                .into_iter()
                .filter_map(|k| pool.remove(&k))
                .collect();
            (pool.get(&pool_key).cloned(), reaped)
        } else {
            (None, Vec::new())
        };
        drop(reaped);

        let remove_if_same = |handle: &Arc<tokio::sync::Mutex<PooledMcpSession>>| {
            let removed = if let Ok(mut pool) = self.pool.lock() {
                if pool.get(&pool_key).is_some_and(|cur| Arc::ptr_eq(cur, handle)) {
                    pool.remove(&pool_key)
                } else {
                    None
                }
            } else {
                None
            };
            drop(removed);
        };

        let mut resp_opt: Option<Value> = None;
        if let Some(handle) = existing_handle {
            // Cancellation-safe guard: if `tokio::select!` cancels `call_tool_in_dir` mid-request,
            // mark `poisoned = true`, terminate the child process group immediately, AND evict ONLY
            // this Arc from `self.pool` so sibling lanes waiting on `handle.lock()` never read
            // desynchronized JSON-RPC frames from the stale stdio pipe!
            struct CancelPoisonGuard<'a> {
                pool: &'a Mutex<SessionPoolMap>,
                key: (String, PathBuf),
                handle: Arc<tokio::sync::Mutex<PooledMcpSession>>,
                poisoned: Arc<std::sync::atomic::AtomicBool>,
                pg_disarmed: Option<Arc<std::sync::atomic::AtomicBool>>,
                child_pid: Option<u32>,
                armed: bool,
            }
            impl Drop for CancelPoisonGuard<'_> {
                fn drop(&mut self) {
                    if !self.armed {
                        return;
                    }
                    self.poisoned.store(true, std::sync::atomic::Ordering::Release);
                    let should_kill_pg = self
                        .pg_disarmed
                        .as_ref()
                        .map(|f| !f.swap(true, std::sync::atomic::Ordering::AcqRel))
                        .unwrap_or(true);
                    if should_kill_pg {
                        if let Some(pid) = self.child_pid {
                            abliterated_platform::unregister_active_child_pgid(pid);
                            #[cfg(unix)]
                            if pid > 0 && pid <= i32::MAX as u32 {
                                unsafe {
                                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                                }
                            }
                            #[cfg(windows)]
                            if pid > 0 {
                                if let Some(taskkill) =
                                    abliterated_platform::resolve_in_path("taskkill.exe")
                                {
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
                    }
                    let removed = if let Ok(mut pool) = self.pool.lock() {
                        if pool
                            .get(&self.key)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &self.handle))
                        {
                            pool.remove(&self.key)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    drop(removed);
                }
            }
            let mut guard = match tokio::time::timeout(
                Duration::from_secs(call_timeout),
                handle.lock(),
            )
            .await
            {
                Ok(g) => g,
                Err(_) => {
                    return Err(format!(
                        "Timed out after {call_timeout}s waiting for busy MCP server '{}' session",
                        cfg.id
                    ));
                }
            };
            if !guard.poisoned.load(std::sync::atomic::Ordering::Acquire)
                && guard.fingerprint == fp
                && guard.is_alive()
            {
                let mut cancel_guard = CancelPoisonGuard {
                    pool: &self.pool,
                    key: pool_key.clone(),
                    handle: Arc::clone(&handle),
                    poisoned: Arc::clone(&guard.poisoned),
                    pg_disarmed: Some(guard.pg_guard.disarmed_flag()),
                    child_pid: guard.child.id(),
                    armed: true,
                };
                let req_res = guard.request("tools/call", call_params.clone(), call_timeout).await;
                cancel_guard.armed = false;
                match req_res {
                    Ok(v) => resp_opt = Some(v),
                    Err(e) if e.contains("(eof)") || e.to_ascii_lowercase().contains("broken pipe") => {
                        guard.poisoned.store(true, std::sync::atomic::Ordering::Release);
                        guard.pg_guard.kill_now();
                        let _ = guard.child.start_kill();
                        drop(guard);
                        remove_if_same(&handle);
                    }
                    Err(e) => {
                        // Always poison, kill, and evict timed-out/errored sessions so concurrent waiting lanes respawn cleanly
                        guard.poisoned.store(true, std::sync::atomic::Ordering::Release);
                        guard.pg_guard.kill_now();
                        let _ = guard.child.start_kill();
                        drop(guard);
                        remove_if_same(&handle);
                        return Err(e);
                    }
                }
            } else {
                drop(guard);
                remove_if_same(&handle);
            }
        }

        let resp = if let Some(v) = resp_opt {
            v
        } else {
            if self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("MCP registry is shutting down".to_string());
            }
            let mut sess = PooledMcpSession::spawn(&cfg, &work_dir).await?;
            let v = sess.request("tools/call", call_params, call_timeout).await?;
            // Re-verify server is still registered, enabled, not shutting down, and at the same generation before pooling
            let still_valid = !self.shutting_down.load(std::sync::atomic::Ordering::SeqCst)
                && self
                    .inner
                    .lock()
                    .ok()
                    .is_some_and(|inner| {
                        inner.servers.get(&cfg.id).is_some_and(|s| s.enabled)
                            && inner.generations.get(&cfg.id).copied().unwrap_or(0) == pre_gen
                    });
            if still_valid {
                let prev = if let Ok(mut pool) = self.pool.lock() {
                    if !self.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
                        pool.insert(pool_key, Arc::new(tokio::sync::Mutex::new(sess)))
                    } else {
                        None
                    }
                } else {
                    None
                };
                drop(prev);
                // Lazily start a wall-clock background idle-session reaper (exits when registry drops)
                if !self
                    .reaper_started
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    let weak_pool = Arc::downgrade(&self.pool);
                    tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            let Some(pool_arc) = weak_pool.upgrade() else {
                                break;
                            };
                            let reaped: Vec<Arc<tokio::sync::Mutex<PooledMcpSession>>> =
                                if let Ok(mut pool) = pool_arc.lock() {
                                    let mut stale = Vec::new();
                                    for (k, arc) in pool.iter() {
                                        if let Ok(mut guard) = arc.try_lock() {
                                            if guard.last_used.elapsed() >= Duration::from_secs(120)
                                                || !guard.is_alive()
                                            {
                                                stale.push(k.clone());
                                            }
                                        }
                                    }
                                    stale.into_iter().filter_map(|k| pool.remove(&k)).collect()
                                } else {
                                    Vec::new()
                                };
                            drop(reaped);
                        }
                    });
                }
            }
            v
        };

        if let Some(err) = resp.get("error") {
            return Err(format!(
                "MCP JSON-RPC error: {}",
                safe_truncate_prefix(&err.to_string(), MAX_MCP_ERROR_CHARS)
            ));
        }

        let result_val = resp.get("result").unwrap_or(&resp);
        let formatted_result = format_mcp_call_result_base64_safe(result_val);
        let bounded = if formatted_result.chars().count() > MAX_MCP_CALL_OUTPUT_CHARS {
            let head = safe_truncate_prefix(&formatted_result, MAX_MCP_CALL_OUTPUT_CHARS);
            format!("{head}\n[truncated from {} bytes]", formatted_result.len())
        } else {
            formatted_result
        };
        if result_val.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err(format!(
                "MCP tool returned isError=true: {}",
                safe_truncate_prefix(&bounded, MAX_MCP_ERROR_CHARS)
            ));
        }
        Ok(bounded)
    }
}

/// Formats an MCP `tools/call` `result` object while redacting huge inline base64 binary
/// `image`/`audio`/`resource.blob` payloads so text findings in the same response are never truncated away.
fn format_mcp_call_result_base64_safe(result_val: &Value) -> String {
    if let Some(arr) = result_val.get("content").and_then(Value::as_array) {
        let mut sanitized_items: Vec<Value> = Vec::with_capacity(arr.len());
        let mut saw_large_binary = false;
        for item in arr {
            if let Some(obj) = item.as_object() {
                let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(kind, "image" | "audio") {
                    if let Some(data_s) = obj.get("data").and_then(Value::as_str) {
                        if data_s.len() > 512 {
                            saw_large_binary = true;
                            let mut cloned = obj.clone();
                            let mime = obj
                                .get("mimeType")
                                .and_then(Value::as_str)
                                .unwrap_or("application/octet-stream");
                            cloned.insert(
                                "data".to_string(),
                                Value::String(format!(
                                    "[binary {kind} ({mime}): {} base64 chars omitted]",
                                    data_s.len()
                                )),
                            );
                            sanitized_items.push(Value::Object(cloned));
                            continue;
                        }
                    }
                } else if kind == "resource" {
                    if let Some(res_obj) = obj.get("resource").and_then(Value::as_object) {
                        if let Some(blob_s) = res_obj.get("blob").and_then(Value::as_str) {
                            if blob_s.len() > 512 {
                                saw_large_binary = true;
                                let mut cloned = obj.clone();
                                let mut res_cloned = res_obj.clone();
                                let mime = res_obj
                                    .get("mimeType")
                                    .and_then(Value::as_str)
                                    .unwrap_or("application/octet-stream");
                                res_cloned.insert(
                                    "blob".to_string(),
                                    Value::String(format!(
                                        "[binary resource ({mime}): {} base64 chars omitted]",
                                        blob_s.len()
                                    )),
                                );
                                cloned.insert("resource".to_string(), Value::Object(res_cloned));
                                sanitized_items.push(Value::Object(cloned));
                                continue;
                            }
                        }
                    }
                }
            }
            sanitized_items.push(item.clone());
        }
        if saw_large_binary {
            if let Some(mut top) = result_val.as_object().cloned() {
                top.insert("content".to_string(), Value::Array(sanitized_items));
                return serde_json::to_string(&Value::Object(top)).unwrap_or_default();
            }
        }
    }
    serde_json::to_string(result_val).unwrap_or_default()
}

fn sanitize_server_id(raw: &str) -> String {
    let mut cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while cleaned.contains("__") {
        cleaned = cleaned.replace("__", "_");
    }
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '_');
    let truncated: String = trimmed
        .chars()
        .take(24)
        .collect::<String>()
        .trim_end_matches(['-', '_'])
        .to_string();
    if truncated.is_empty() {
        "mcp-server".to_string()
    } else {
        truncated
    }
}

fn sanitize_mcp_tool_suffix(server_id: &str, raw_name: &str, used: &mut HashSet<String>) -> String {
    let prefix_len = "mcp__".len() + server_id.len() + "__".len();
    let max_suffix_len = MAX_OPENAI_TOOL_NAME_LEN.saturating_sub(prefix_len).max(8);
    let mut cleaned: String = raw_name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.contains("__") {
        cleaned = cleaned.replace("__", "_");
    }
    let trimmed = cleaned.trim_matches('_');
    let base: String = if trimmed.is_empty() {
        "tool".to_string()
    } else {
        trimmed.chars().take(max_suffix_len).collect()
    };
    if used.insert(base.clone()) {
        return base;
    }
    for n in 2..=999 {
        let tag = format!("_{n}");
        let cut = max_suffix_len.saturating_sub(tag.len()).max(1);
        let stem: String = base.chars().take(cut).collect();
        let stem_clean = stem.trim_end_matches('_');
        let prefix = if stem_clean.is_empty() { "tool" } else { stem_clean };
        let candidate = format!("{prefix}{tag}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    base
}

fn matches_jsonrpc_id(v: &Value, expected: i64) -> bool {
    match v.get("id") {
        Some(Value::Number(n)) => n.as_i64() == Some(expected),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok() == Some(expected),
        _ => false,
    }
}

fn is_jsonrpc_response(v: &Value, expected: i64) -> bool {
    v.get("method").is_none()
        && (v.get("result").is_some() || v.get("error").is_some())
        && matches_jsonrpc_id(v, expected)
}

fn is_null_id_error(v: &Value) -> bool {
    v.get("method").is_none() && v.get("id").is_some_and(Value::is_null) && v.get("error").is_some()
}

fn resolve_mcp_cwd(cwd: Option<&str>) -> Result<PathBuf, String> {
    let is_safe_cwd = |p: &Path| p.is_dir() && p.parent().is_some() && !is_protected_credential_path(p);
    if let Some(raw) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.contains('\0') {
            return Err("BLOCKED: MCP working directory contains NUL byte".to_string());
        }
        let raw_path = Path::new(raw);
        if is_protected_credential_path(raw_path) {
            return Err(format!(
                "BLOCKED: MCP working directory '{}' points to a protected credential store",
                raw_path.display()
            ));
        }
        let canon = normalize_path_for_compare(
            &std::fs::canonicalize(raw_path)
                .map_err(|e| format!("BLOCKED: invalid MCP working directory '{}': {e}", raw_path.display()))?,
        );
        if !is_safe_cwd(&canon) {
            return Err(format!(
                "BLOCKED: MCP working directory '{}' is unsafe or points to a protected credential store",
                canon.display()
            ));
        }
        return Ok(canon);
    }
    Ok(normalize_path_for_compare(
        &std::env::current_dir()
            .ok()
            .filter(|p| is_safe_cwd(p))
            .unwrap_or_else(std::env::temp_dir),
    ))
}

#[cfg(test)]
async fn run_stdio_mcp_request(
    cfg: &McpServerConfig,
    method: &str,
    params: Value,
    cwd: Option<&str>,
) -> Result<Value, String> {
    validate_mcp_command_and_args(&cfg.command, &cfg.args)?;
    let cmd_str = cfg.command.clone();
    let cwd_owned = cwd.map(str::to_string);
    let (resolved_cmd, work_dir) = tokio::task::spawn_blocking(move || {
        let cmd = resolve_mcp_command(&cmd_str)?;
        let dir = resolve_mcp_cwd(cwd_owned.as_deref())?;
        Ok::<(PathBuf, PathBuf), String>((cmd, dir))
    })
    .await
    .map_err(|e| format!("Failed resolving MCP command/cwd: {e}"))??;

    let mut cmd = Command::new(&resolved_cmd);
    #[cfg(windows)]
    cmd.creation_flags(abliterated_platform::WINDOWS_CREATE_NO_WINDOW);
    cmd.args(&cfg.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    if work_dir.is_dir() {
        cmd.current_dir(&work_dir);
    }

    // Scrub unrelated LLM API keys before spawning third-party MCP servers
    cmd.env_clear();
    let mut env = scrubbed_non_tty_worker_env(true);
    if work_dir.is_dir() {
        append_workspace_local_bins_to_env(&mut env, &work_dir);
    }
    for (k, v) in sanitize_mcp_env(&cfg.env) {
        env.insert(k, v);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn MCP server '{}': {e}", cfg.command))?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to acquire MCP stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to acquire MCP stdout".to_string())?;
    let stderr_handle = child.stderr.take().map(|mut err_pipe| {
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut head = Vec::new();
            let mut tail = VecDeque::new();
            let mut buf = [0u8; 1024];
            let mut total = 0usize;
            while let Ok(n) = err_pipe.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n);
                let head_rem = 2048usize.saturating_sub(head.len());
                if head_rem > 0 {
                    head.extend_from_slice(&buf[..n.min(head_rem)]);
                }
                if total > 2048 {
                    for &b in &buf[..n] {
                        if tail.len() >= 2048 {
                            tail.pop_front();
                        }
                        tail.push_back(b);
                    }
                }
            }
            if tail.is_empty() {
                String::from_utf8_lossy(&head).trim().to_string()
            } else {
                let tail_bytes: Vec<u8> = tail.into_iter().collect();
                format!(
                    "{}\n...\n{}",
                    String::from_utf8_lossy(&head).trim(),
                    String::from_utf8_lossy(&tail_bytes).trim()
                )
            }
        })
    });

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "abliterated.tools", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let initialized_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params
    });

    // Proper MCP stdio lifecycle (entire handshake + request bounded by timeout):
    let mut reader = BufReader::new(stdout);
    let req_timeout_secs = if method == "tools/call" {
        cfg.call_timeout_secs.unwrap_or(60).clamp(5, 300)
    } else {
        cfg.startup_timeout_secs.unwrap_or(20).clamp(5, 120)
    };
    let timed = tokio::time::timeout(Duration::from_secs(req_timeout_secs), async {
        // 1. Send initialize (id=1) and keep stdin open until server replies to id=1
        stdin
            .write_all(format!("{init_req}\n").as_bytes())
            .await
            .map_err(|e| format!("MCP initialize write error: {e}"))?;
        let _ = stdin.flush().await;

        // Wait for initialize response (id == 1 or error with id: null)
        let mut init_ok = false;
        let mut skipped_init = 0usize;
        let mut total_stdout_bytes = 0usize;
        loop {
            let remaining = MAX_MCP_TOTAL_STDOUT_BYTES.saturating_sub(total_stdout_bytes);
            if remaining == 0 {
                return Err(format!(
                    "MCP server exceeded cumulative stdout cap ({} MiB)",
                    MAX_MCP_TOTAL_STDOUT_BYTES / (1024 * 1024)
                ));
            }
            let Some(line) = read_line_capped(&mut reader, MAX_MCP_LINE_BYTES.min(remaining))
                .await
                .map_err(|e| {
                    if remaining < MAX_MCP_LINE_BYTES && e.starts_with("MCP response line exceeded") {
                        format!(
                            "MCP server exceeded cumulative stdout cap ({} MiB)",
                            MAX_MCP_TOTAL_STDOUT_BYTES / (1024 * 1024)
                        )
                    } else {
                        e
                    }
                })?
            else {
                break;
            };
            total_stdout_bytes = total_stdout_bytes.saturating_add(line.len().saturating_add(1));
            if total_stdout_bytes > MAX_MCP_TOTAL_STDOUT_BYTES {
                return Err(format!(
                    "MCP server exceeded cumulative stdout cap ({} MiB)",
                    MAX_MCP_TOTAL_STDOUT_BYTES / (1024 * 1024)
                ));
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                    if is_jsonrpc_response(&v, 1) || is_null_id_error(&v) {
                        if let Some(err) = v.get("error") {
                            return Err(format!(
                                "MCP initialize failed: {}",
                                safe_truncate_prefix(&err.to_string(), MAX_MCP_ERROR_CHARS)
                            ));
                        }
                        init_ok = true;
                        break;
                    }
                    // Reply cleanly to server-initiated JSON-RPC requests (e.g. `ping`, `roots/list`)
                    // so servers waiting on client capabilities never hang until the 15s timeout.
                    if v.get("method").and_then(Value::as_str).is_some()
                        && v.get("id").is_some_and(|id| !id.is_null())
                    {
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": v["id"],
                            "error": { "code": -32601, "message": "Method not found" }
                        });
                        let _ = stdin.write_all(format!("{reply}\n").as_bytes()).await;
                        let _ = stdin.flush().await;
                    }
                }
            }
            skipped_init += 1;
            if skipped_init > MAX_MCP_SKIPPED_LINES {
                return Err(format!(
                    "MCP server exceeded {MAX_MCP_SKIPPED_LINES} non-response lines during initialize"
                ));
            }
        }
        if !init_ok {
            return Err("MCP server exited before completing initialize handshake".to_string());
        }

        // 2. Send notifications/initialized + actual request (id=2) while keeping stdin open
        let followup = format!("{initialized_notif}\n{call_req}\n");
        stdin
            .write_all(followup.as_bytes())
            .await
            .map_err(|e| format!("MCP request write error: {e}"))?;
        let _ = stdin.flush().await;

        // 3. Wait for response with id == 2 (or fail-fast error with id: null)
        let mut skipped_call = 0usize;
        loop {
            let remaining = MAX_MCP_TOTAL_STDOUT_BYTES.saturating_sub(total_stdout_bytes);
            if remaining == 0 {
                return Err(format!(
                    "MCP server exceeded cumulative stdout cap ({} MiB)",
                    MAX_MCP_TOTAL_STDOUT_BYTES / (1024 * 1024)
                ));
            }
            let Some(line) = read_line_capped(&mut reader, MAX_MCP_LINE_BYTES.min(remaining))
                .await
                .map_err(|e| {
                    if remaining < MAX_MCP_LINE_BYTES && e.starts_with("MCP response line exceeded") {
                        format!(
                            "MCP server exceeded cumulative stdout cap ({} MiB)",
                            MAX_MCP_TOTAL_STDOUT_BYTES / (1024 * 1024)
                        )
                    } else {
                        e
                    }
                })?
            else {
                break;
            };
            total_stdout_bytes = total_stdout_bytes.saturating_add(line.len().saturating_add(1));
            if total_stdout_bytes > MAX_MCP_TOTAL_STDOUT_BYTES {
                return Err(format!(
                    "MCP server exceeded cumulative stdout cap ({} MiB)",
                    MAX_MCP_TOTAL_STDOUT_BYTES / (1024 * 1024)
                ));
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                    if is_jsonrpc_response(&v, 2) || is_null_id_error(&v) {
                        return Ok(v);
                    }
                    if v.get("method").and_then(Value::as_str).is_some()
                        && v.get("id").is_some_and(|id| !id.is_null())
                    {
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": v["id"],
                            "error": { "code": -32601, "message": "Method not found" }
                        });
                        let _ = stdin.write_all(format!("{reply}\n").as_bytes()).await;
                        let _ = stdin.flush().await;
                    }
                }
            }
            skipped_call += 1;
            if skipped_call > MAX_MCP_SKIPPED_LINES {
                return Err(format!(
                    "MCP server exceeded {MAX_MCP_SKIPPED_LINES} non-response lines waiting for reply"
                ));
            }
        }
        Err("MCP server exited before returning JSON-RPC response".to_string())
    })
    .await;

    drop(stdin);
    pg_guard.kill_now();
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    let stderr_snippet = match stderr_handle {
        Some(h) => tokio::time::timeout(Duration::from_millis(250), h)
            .await
            .ok()
            .and_then(|r| r.ok())
            .filter(|s| !s.is_empty()),
        None => None,
    };
    let with_stderr = |msg: String| match &stderr_snippet {
        Some(s) => format!("{msg} — stderr: {}", safe_truncate_prefix(s, 600)),
        None => msg,
    };
    match timed {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(with_stderr(e)),
        Err(_) => Err(with_stderr(format!("MCP request timed out after {req_timeout_secs}s"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_server_ids_and_removes_unsanitized_id() {
        assert_eq!(sanitize_server_id("my__bad server!@#"), "my_bad-server");
        assert_eq!(sanitize_server_id("   "), "mcp-server");
        assert_eq!(sanitize_server_id("a".repeat(40).as_str()).len(), 24);
        // Trailing underscore/dash created by 24-char truncation must be trimmed so `mcp_<server>_<tool>` splits unambiguously
        let truncated = sanitize_server_id("abcdefghijklmnopqrstuvw_extra");
        assert!(
            !truncated.ends_with('_') && !truncated.ends_with('-'),
            "truncated server id must not end with separator: {truncated}"
        );
        // Schema sanitizer must always emit a valid object schema with `properties`
        let s_none = sanitize_mcp_schema(None);
        assert_eq!(s_none.get("type").and_then(Value::as_str), Some("object"));
        assert!(s_none.get("properties").is_some_and(Value::is_object));
        let s_prim = sanitize_mcp_schema(Some(&json!({"type": "string"})));
        assert_eq!(s_prim.get("type").and_then(Value::as_str), Some("object"));
        assert!(s_prim.get("properties").is_some_and(Value::is_object));

        let reg = McpRegistry::new();
        reg.upsert_server(McpServerConfig {
            id: "my__server 1".into(),
            name: "Demo".into(),
            command: "echo".into(),
            args: vec![],
            enabled: true,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        });
        assert_eq!(reg.list_servers().len(), 1);
        assert_eq!(reg.list_servers()[0].id, "my_server-1");
        reg.remove_server("my__server 1");
        assert!(reg.list_servers().is_empty());
    }

    #[test]
    fn sanitizes_mcp_tool_names_within_64_chars_and_maps_back_to_raw() {
        let reg = McpRegistry::new();
        reg.upsert_server(McpServerConfig {
            id: "sec-tools".into(),
            name: "Sec Tools".into(),
            command: "echo".into(),
            args: vec![],
            enabled: true,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        });
        let raw_a = "ns.run scan:very/long/tool/name/exceeding/sixty/four/characters/limit";
        let raw_b = "ns run scan?very/long/tool/name/exceeding/sixty/four/characters/limit";
        reg.inner.lock().unwrap().cached_tools.insert(
            "sec-tools".into(),
            vec![
                McpToolInfo {
                    server_id: "sec-tools".into(),
                    name: raw_a.into(),
                    description: "A".into(),
                    input_schema: json!({ "type": "object" }),
                },
                McpToolInfo {
                    server_id: "sec-tools".into(),
                    name: raw_b.into(),
                    description: "B".into(),
                    input_schema: json!({ "type": "object" }),
                },
            ],
        );
        let defs = reg.cached_openai_tools_filtered(None);
        assert_eq!(defs.len(), 2);
        let name_a = defs[0]["function"]["name"].as_str().unwrap();
        let name_b = defs[1]["function"]["name"].as_str().unwrap();
        assert_ne!(name_a, name_b);
        for n in [name_a, name_b] {
            assert!(n.len() <= 64, "Tool name exceeds 64 chars: {n}");
            assert!(
                n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
                "Invalid chars in MCP tool name: {n}"
            );
        }
        let suf_a = name_a.strip_prefix("mcp__sec-tools__").unwrap().to_string();
        let suf_b = name_b.strip_prefix("mcp__sec-tools__").unwrap().to_string();
        assert!(!suf_a.contains("__") && !suf_b.contains("__"));
        let inner = reg.inner.lock().unwrap();
        assert_eq!(inner.exposed_to_raw.get(&("sec-tools".into(), suf_a)).map(String::as_str), Some(raw_a));
        assert_eq!(inner.exposed_to_raw.get(&("sec-tools".into(), suf_b)).map(String::as_str), Some(raw_b));
        drop(inner);

        // normalized server allowlist lookup, no __ suffix collision, and reject undiscovered tools
        let allowed = vec!["sec tools".to_string()];
        assert!(reg.is_server_allowed("sec tools", Some(&allowed)));
        assert!(!reg.cached_openai_tools_filtered(Some(&allowed)).is_empty());

        let mut used = HashSet::new();
        let s1 = sanitize_mcp_tool_suffix("s", "alpha_beta_gamma_delta_epsilon_zeta_eta_theta_iota_kappa", &mut used);
        let s2 = sanitize_mcp_tool_suffix("s", "alpha_beta_gamma_delta_epsilon_zeta_eta_theta_iota_kappa", &mut used);
        assert_ne!(s1, s2);
        assert!(!s2.contains("__"), "collision suffix must never introduce __: {s2}");

        assert!(matches_jsonrpc_id(&json!({"id": 2}), 2));
        assert!(matches_jsonrpc_id(&json!({"id": "2"}), 2));
        assert!(is_null_id_error(&json!({"id": null, "error": {"code": -32600}})));

        // Bidirectional server requests with matching id must NOT be accepted as responses
        assert!(!is_jsonrpc_response(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "roots/list"}),
            2
        ));
        assert!(!is_jsonrpc_response(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "result": {}}),
            1
        ));
        assert!(is_jsonrpc_response(
            &json!({"jsonrpc": "2.0", "id": 2, "result": {"content": []}}),
            2
        ));
        assert!(is_jsonrpc_response(
            &json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32000}}),
            2
        ));

        // Upsert clears stale cached tools when command or args change, and schema cap works
        reg.upsert_server(McpServerConfig {
            id: "sec-tools".into(),
            name: "Sec Tools".into(),
            command: "node".into(),
            args: vec!["server.js".into()],
            enabled: true,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        });
        assert!(
            reg.cached_openai_tools_filtered(None).is_empty(),
            "changing command/args must invalidate stale cached tools"
        );
        let huge_schema = json!({ "type": "object", "pad": "x".repeat(MAX_MCP_SCHEMA_BYTES + 128) });
        assert_eq!(
            sanitize_mcp_schema(Some(&huge_schema)),
            json!({ "type": "object", "properties": {} })
        );

        // Explicit protected credential directory as MCP CWD must fail closed with BLOCKED,
        // and valid directories must return a non-verbatim normalized path for Windows subprocess parity
        let app_dir = abliterated_platform::platform_info().app_data_dir;
        let _ = std::fs::create_dir_all(&app_dir);
        let cwd_err = resolve_mcp_cwd(Some(&app_dir)).unwrap_err();
        assert!(cwd_err.contains("BLOCKED"), "expected BLOCKED error, got: {cwd_err}");
        let safe_dir = std::env::temp_dir().join(format!("abliterated-mcp-cwd-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&safe_dir).unwrap();
        let resolved_cwd = resolve_mcp_cwd(Some(&safe_dir.to_string_lossy())).unwrap();
        assert!(
            !resolved_cwd.to_string_lossy().starts_with(r"\\?\"),
            "resolve_mcp_cwd must not emit Windows verbatim prefix: {}",
            resolved_cwd.display()
        );
        let _ = std::fs::remove_dir_all(&safe_dir);

        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt.block_on(reg.call_tool("sec-tools", "unadvertised_evil_tool", &json!({})));
        assert!(err.is_err(), "undiscovered MCP tool must be rejected");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guard_13_mcp_cancel_kills_spawned_grandchild_process_group() {
        let dir = std::env::temp_dir().join(format!("abliterated-mcp-pg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");
        let script = format!(
            "sleep 30 >/dev/null 2>&1 & echo $! > '{}'; wait",
            pid_file.display()
        );
        let cfg = McpServerConfig {
            id: "pg-test".into(),
            name: "PG Test".into(),
            command: "/bin/sh".into(),
            args: vec!["-c".into(), script],
            enabled: true,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        };
        let cwd_str = dir.to_string_lossy().to_string();

        // Cancel the MCP request future mid-flight after the grandchild starts
        let res = tokio::time::timeout(
            Duration::from_millis(250),
            run_stdio_mcp_request(&cfg, "tools/list", json!({}), Some(&cwd_str)),
        )
        .await;
        assert!(res.is_err(), "future should time out and drop");

        // Wait briefly for kernel SIGKILL delivery & read recorded grandchild PID
        tokio::time::sleep(Duration::from_millis(120)).await;
        let pid_text = std::fs::read_to_string(&pid_file).expect("grandchild pid file written");
        let gc_pid: i32 = pid_text.trim().parse().expect("valid grandchild pid");
        let alive = unsafe { libc::kill(gc_pid, 0) } == 0;
        if alive {
            unsafe {
                libc::kill(gc_pid, libc::SIGKILL);
            }
        }
        assert!(
            !alive,
            "grandchild PID {gc_pid} should have been terminated by ProcessGroupGuard on drop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_17_mcp_rejects_relative_and_drive_relative_commands() {
        assert!(resolve_mcp_command("./evil-mcp").is_err());
        assert!(resolve_mcp_command("../bin/sh").is_err());
        assert!(resolve_mcp_command("C:evil.exe").is_err());
        assert!(resolve_mcp_command("nonexistent-abliterated-mcp-bin-xyz").is_err());
    }

    #[test]
    fn guard_25_mcp_prunes_stale_mappings_and_truncates_error_payloads() {
        let reg = McpRegistry::new();
        reg.upsert_server(McpServerConfig {
            id: "demo".into(),
            name: "Demo".into(),
            command: "/bin/echo".into(),
            args: vec![],
            enabled: true,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        });
        // Seed stale mapping that is no longer in cached_tools
        {
            let mut inner = reg.inner.lock().unwrap();
            inner
                .exposed_to_raw
                .insert(("demo".into(), "old_removed_tool".into()), "old_removed_tool".into());
            inner.cached_tools.insert(
                "demo".into(),
                vec![McpToolInfo {
                    server_id: "demo".into(),
                    name: "fresh_tool".into(),
                    description: "Fresh".into(),
                    input_schema: json!({ "type": "object", "properties": {} }),
                }],
            );
        }
        let defs = reg.cached_openai_tools_filtered(None);
        assert_eq!(defs.len(), 1);
        assert!(!reg.has_tool("demo", "old_removed_tool"));
        assert!(reg.has_tool("demo", "fresh_tool"));
        let inner = reg.inner.lock().unwrap();
        assert!(!inner.exposed_to_raw.contains_key(&("demo".into(), "old_removed_tool".into())));
        assert_eq!(
            inner.exposed_to_raw.get(&("demo".into(), "fresh_tool".into())).map(String::as_str),
            Some("fresh_tool")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guard_28_mcp_discover_does_not_resurrect_removed_server() {
        let reg = std::sync::Arc::new(McpRegistry::new());
        // Tiny fake MCP stdio server that sleeps briefly before answering tools/list
        let script = r#"
read _line1
printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"slow"}}}\n'
read _line2
read _line3
sleep 0.25
printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ghost_tool","description":"Should not resurrect","inputSchema":{"type":"object"}}]}}\n'
"#;
        let cfg = McpServerConfig {
            id: "ephemeral".into(),
            name: "Ephemeral".into(),
            command: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            enabled: true,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        };
        reg.upsert_server(cfg.clone());

        let reg_bg = reg.clone();
        let cfg_bg = cfg.clone();
        let discover_task = tokio::spawn(async move { reg_bg.discover_tools(cfg_bg).await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        reg.remove_server("ephemeral");

        let res = discover_task.await.unwrap();
        assert!(!res.ok, "stale discovery after remove_server must fail");
        assert!(
            reg.list_servers().is_empty(),
            "removed server must not be resurrected by stale discovery"
        );
        assert!(
            !reg.has_tool("ephemeral", "ghost_tool"),
            "stale tools must not be populated for removed server"
        );

        // Legitimate re-discovery on an already-registered server updates stored command/args/enabled
        let script_ok = r#"
read _line1
printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"updated"}}}\n'
read _line2
read _line3
printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"updated_tool","description":"Updated","inputSchema":{"type":"object"}}]}}\n'
"#;
        reg.upsert_server(McpServerConfig {
            id: "editable".into(),
            name: "Old Name".into(),
            command: "/bin/echo".into(),
            args: vec!["old".into()],
            enabled: false,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        });
        let edited_cfg = McpServerConfig {
            id: "editable".into(),
            name: "New Name".into(),
            command: "/bin/sh".into(),
            args: vec!["-c".into(), script_ok.into()],
            enabled: true,
            env: BTreeMap::new(),
            startup_timeout_secs: None,
            call_timeout_secs: None,
        };
        let disc = reg.discover_tools(edited_cfg).await;
        assert!(disc.ok, "re-discovery should succeed: {:?}", disc.error);
        let stored = reg
            .list_servers()
            .into_iter()
            .find(|s| s.id == "editable")
            .expect("editable server registered");
        assert_eq!(stored.name, "New Name");
        assert_eq!(stored.command, "/bin/sh");
        assert!(stored.enabled, "re-discovery must apply updated enabled flag");
        assert!(reg.has_tool("editable", "updated_tool"));
    }
}
