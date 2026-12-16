// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{
    is_protected_credential_path, normalize_path_for_compare, safe_truncate_prefix,
    scrubbed_worker_env,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_TOTAL_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_MCP_ERROR_CHARS: usize = 4_096;
const MAX_MCP_TOOLS_PER_SERVER: usize = 128;
const MAX_OPENAI_TOOL_NAME_LEN: usize = 64;
const MAX_MCP_SKIPPED_LINES: usize = 2048;
const MAX_MCP_DESCRIPTION_CHARS: usize = 512;
const MAX_MCP_SCHEMA_BYTES: usize = 16 * 1024;
const MAX_MCP_CALL_OUTPUT_CHARS: usize = 64 * 1024;

struct ProcessGroupGuard(Option<u32>);

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        if let Some(p) = pid {
            abliterated_platform::register_active_child_pgid(p);
        }
        Self(pid)
    }

    fn kill_now(&mut self) {
        if let Some(pid) = self.0.take() {
            abliterated_platform::unregister_active_child_pgid(pid);
            #[cfg(unix)]
            if pid > 0 && pid <= i32::MAX as u32 {
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            #[cfg(windows)]
            if pid > 0 {
                let _ = std::process::Command::new("taskkill")
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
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

fn sanitize_mcp_schema(raw: Option<&Value>) -> Value {
    let fallback = || json!({ "type": "object", "properties": {} });
    let Some(val) = raw.filter(|v| v.is_object()) else {
        return fallback();
    };
    let mut normalized = val.clone();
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

#[derive(Default)]
struct McpRegistryInner {
    servers: HashMap<String, McpServerConfig>,
    cached_tools: HashMap<String, Vec<McpToolInfo>>,
    exposed_to_raw: HashMap<(String, String), String>,
    generations: HashMap<String, u64>,
}

#[derive(Default)]
pub struct McpRegistry {
    inner: Mutex<McpRegistryInner>,
}

impl McpRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_server(&self, mut cfg: McpServerConfig) {
        cfg.id = sanitize_server_id(&cfg.id);
        cfg.command = cfg.command.trim().to_string();
        if validate_mcp_command_and_args(&cfg.command, &cfg.args).is_err() {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            let gen = inner.generations.entry(cfg.id.clone()).or_insert(0);
            *gen = gen.wrapping_add(1);
            let prev_changed = inner
                .servers
                .get(&cfg.id)
                .is_some_and(|prev| prev.command != cfg.command || prev.args != cfg.args);
            inner.servers.insert(cfg.id.clone(), cfg.clone());
            if prev_changed {
                inner.cached_tools.remove(&cfg.id);
                inner.exposed_to_raw.retain(|(sid, _), _| sid != &cfg.id);
            }
        }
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
        }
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
                    out.push(json!({
                        "type": "function",
                        "function": {
                            "name": format!("mcp__{}__{}", sid, suffix),
                            "description": format!("[MCP:{}] {}", sid, t.description),
                            "parameters": if t.input_schema.is_object() { t.input_schema.clone() } else { json!({ "type": "object", "properties": {} }) }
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

    pub async fn discover_tools(&self, mut cfg: McpServerConfig) -> McpDiscoveryResult {
        cfg.id = sanitize_server_id(&cfg.id);
        cfg.command = cfg.command.trim().to_string();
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
        match run_stdio_mcp_request(&cfg, "tools/list", json!({}), None).await {
            Ok(resp) => {
                if let Some(err) = resp.get("error") {
                    return McpDiscoveryResult {
                        ok: false,
                        server_id: cfg.id,
                        tools: Vec::new(),
                        error: Some(format!(
                            "MCP JSON-RPC error: {}",
                            safe_truncate_prefix(&err.to_string(), MAX_MCP_ERROR_CHARS)
                        )),
                    };
                }
                let mut tools = Vec::new();
                if let Some(arr) = resp
                    .get("result")
                    .and_then(|r| r.get("tools"))
                    .and_then(Value::as_array)
                {
                    for item in arr {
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
        let (cfg, resolved_name) = {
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
            (cfg, resolved_name)
        };

        let resp = run_stdio_mcp_request(
            &cfg,
            "tools/call",
            json!({
                "name": resolved_name,
                "arguments": arguments
            }),
            cwd,
        )
        .await?;

        if let Some(err) = resp.get("error") {
            return Err(format!(
                "MCP JSON-RPC error: {}",
                safe_truncate_prefix(&err.to_string(), MAX_MCP_ERROR_CHARS)
            ));
        }

        let compact = serde_json::to_string(resp.get("result").unwrap_or(&resp)).unwrap_or_default();
        if compact.chars().count() > MAX_MCP_CALL_OUTPUT_CHARS {
            let head = safe_truncate_prefix(&compact, MAX_MCP_CALL_OUTPUT_CHARS);
            Ok(format!("{head}\n[truncated from {} bytes]", compact.len()))
        } else {
            Ok(compact)
        }
    }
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
    for (k, v) in scrubbed_worker_env(true) {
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
            let mut out = Vec::new();
            let mut buf = [0u8; 1024];
            while let Ok(n) = err_pipe.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let rem = 2048usize.saturating_sub(out.len());
                if rem > 0 {
                    out.extend_from_slice(&buf[..n.min(rem)]);
                }
            }
            String::from_utf8_lossy(&out).trim().to_string()
        })
    });

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "abliterated.tools", "version": "0.1.0" }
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
    let timed = tokio::time::timeout(Duration::from_secs(15), async {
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
        Err(_) => Err(with_stderr("MCP request timed out after 15s".to_string())),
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
        });
        let edited_cfg = McpServerConfig {
            id: "editable".into(),
            name: "New Name".into(),
            command: "/bin/sh".into(),
            args: vec!["-c".into(), script_ok.into()],
            enabled: true,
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
