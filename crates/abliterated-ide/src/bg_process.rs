// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{
    is_protected_credential_path, normalize_path_for_compare, platform_info, resolve_in_path,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_RUNNING_BG_PROCESSES: usize = 24;
const MAX_TOTAL_BG_ENTRIES: usize = 64;
const MAX_LOG_RING_BYTES: usize = 256 * 1024;
const MAX_COMMAND_BYTES: usize = 16 * 1024;
const MAX_STDIN_WRITE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BgProcessStartRequest {
    pub command: String,
    pub label: Option<String>,
    pub cwd: String,
    pub scrub_secrets: bool,
    #[serde(default = "default_started_by")]
    pub started_by: String,
    #[serde(default)]
    pub extra_env: HashMap<String, String>,
}

fn default_started_by() -> String {
    "user".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BgProcessInfo {
    pub id: String,
    pub label: String,
    pub command: String,
    pub cwd: String,
    pub pid: Option<u32>,
    pub status: String, // "running" | "exited"
    pub exit_code: Option<i32>,
    pub started_at_epoch_ms: u64,
    pub uptime_ms: u64,
    pub log_bytes: usize,
    pub detected_ports: Vec<u16>,
    pub started_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BgProcessLogPayload {
    pub id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub total_bytes: usize,
    pub truncated: bool,
    pub detected_ports: Vec<u16>,
    pub output: String,
}

struct BgLogBuffer {
    ring: VecDeque<u8>,
    total_written: usize,
    truncated: bool,
    detected_ports: Vec<u16>,
    /// Rolling ANSI-stripped tail window (~256 chars) so port banners split across 4 KiB
    /// read chunks or styled with ANSI escape codes (e.g. Vite `\x1b[1m5173\x1b[22m`) still match.
    port_scan_tail: String,
}

impl Default for BgLogBuffer {
    fn default() -> Self {
        Self {
            ring: VecDeque::with_capacity(16 * 1024),
            total_written: 0,
            truncated: false,
            detected_ports: Vec::new(),
            port_scan_tail: String::new(),
        }
    }
}

struct BgProcessEntry {
    id: String,
    label: String,
    command: String,
    cwd: String,
    cwd_canon: PathBuf,
    pid: Option<u32>,
    started_by: String,
    started_at_epoch_ms: u64,
    finished_uptime_ms: Option<u64>,
    exit_code: Option<i32>,
    exited: bool,
    stopping: bool,
    child: Option<Child>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    logs: Arc<Mutex<BgLogBuffer>>,
    seq: u64,
}

#[derive(Default)]
pub struct BgProcessManager {
    entries: Arc<Mutex<HashMap<String, BgProcessEntry>>>,
    seq_counter: Arc<Mutex<u64>>,
}

pub fn global_bg_process_manager() -> &'static Arc<BgProcessManager> {
    static GLOBAL: OnceLock<Arc<BgProcessManager>> = OnceLock::new();
    GLOBAL.get_or_init(|| Arc::new(BgProcessManager::new()))
}

fn port_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:(?:127\.0\.0\.1|0\.0\.0\.0|localhost|\[::1?\]):|(?:listening\s+on\s+(?:port\s+)?|port\s+):?)(\d{2,5})\b",
        )
        .expect("valid port detection regex")
    })
}

fn extract_ports_into(text: &str, ports: &mut Vec<u16>) {
    if ports.len() >= 8 {
        return;
    }
    for cap in port_regex().captures_iter(text) {
        if let Some(m) = cap.get(1) {
            if let Ok(p) = m.as_str().parse::<u16>() {
                if p >= 80 && !ports.contains(&p) {
                    ports.push(p);
                    if ports.len() >= 8 {
                        break;
                    }
                }
            }
        }
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn append_log_chunk(buf: &Arc<Mutex<BgLogBuffer>>, chunk: &[u8]) {
    if chunk.is_empty() {
        return;
    }
    let Ok(mut guard) = buf.lock() else {
        return;
    };
    let text_sample = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(chunk));
    let mut scan_window = String::with_capacity(guard.port_scan_tail.len() + text_sample.len());
    scan_window.push_str(&guard.port_scan_tail);
    scan_window.push_str(&text_sample);
    let mut ports = std::mem::take(&mut guard.detected_ports);
    extract_ports_into(&scan_window, &mut ports);
    guard.detected_ports = ports;
    // Retain up to 256 trailing chars for cross-chunk port detection.
    let total_chars = scan_window.chars().count();
    guard.port_scan_tail = if total_chars > 256 {
        scan_window.chars().skip(total_chars - 256).collect()
    } else {
        scan_window
    };

    guard.total_written = guard.total_written.saturating_add(chunk.len());
    if chunk.len() >= MAX_LOG_RING_BYTES {
        guard.ring.clear();
        guard
            .ring
            .extend(&chunk[chunk.len() - MAX_LOG_RING_BYTES..]);
        guard.truncated = true;
        return;
    }
    let overflow = (guard.ring.len() + chunk.len()).saturating_sub(MAX_LOG_RING_BYTES);
    if overflow > 0 {
        guard.ring.drain(..overflow);
        guard.truncated = true;
    }
    guard.ring.extend(chunk);
}

fn derive_short_label(cmd: &str) -> String {
    let trimmed = cmd.trim();
    let first_line = trimmed.lines().next().unwrap_or(trimmed).trim();
    if first_line.chars().count() <= 44 {
        first_line.to_string()
    } else {
        let head: String = first_line.chars().take(41).collect();
        format!("{head}...")
    }
}

fn refresh_entry_status(entry: &mut BgProcessEntry) {
    if entry.exited || entry.stopping {
        return;
    }
    if let Some(child) = entry.child.as_mut() {
        if let Ok(Some(status)) = child.try_wait() {
            entry.exited = true;
            entry.exit_code = status.code();
            entry.finished_uptime_ms = Some(now_epoch_ms().saturating_sub(entry.started_at_epoch_ms));
            if let Ok(mut guard) = entry.stdin.lock() {
                *guard = None;
            }
            entry.child = None;
        }
    } else {
        entry.exited = true;
        if entry.finished_uptime_ms.is_none() {
            entry.finished_uptime_ms = Some(now_epoch_ms().saturating_sub(entry.started_at_epoch_ms));
        }
    }
}

fn entry_to_info(entry: &BgProcessEntry) -> BgProcessInfo {
    let (log_bytes, detected_ports) = match entry.logs.lock() {
        Ok(g) => (g.total_written, g.detected_ports.clone()),
        Err(_) => (0, Vec::new()),
    };
    let uptime_ms = entry
        .finished_uptime_ms
        .unwrap_or_else(|| now_epoch_ms().saturating_sub(entry.started_at_epoch_ms));
    BgProcessInfo {
        id: entry.id.clone(),
        label: entry.label.clone(),
        command: entry.command.clone(),
        cwd: entry.cwd.clone(),
        pid: entry.pid,
        status: if entry.exited {
            "exited".to_string()
        } else {
            "running".to_string()
        },
        exit_code: entry.exit_code,
        started_at_epoch_ms: entry.started_at_epoch_ms,
        uptime_ms,
        log_bytes,
        detected_ports,
        started_by: entry.started_by.clone(),
    }
}

fn validate_bg_cwd(raw_cwd: &str, workspace_root: Option<&str>) -> Result<PathBuf, String> {
    let trimmed = raw_cwd.trim();
    if trimmed.is_empty() {
        return Err("Background process cwd cannot be empty".into());
    }
    if is_protected_credential_path(Path::new(trimmed)) {
        return Err("Refusing to start background process in protected credential directory".into());
    }
    let canon = normalize_path_for_compare(
        &std::fs::canonicalize(trimmed)
            .map_err(|e| format!("Invalid background process cwd '{trimmed}': {e}"))?,
    );
    if !canon.is_dir() || is_protected_credential_path(&canon) {
        return Err("Background process cwd must be an existing non-protected directory".into());
    }
    if let Some(ws_raw) = workspace_root {
        let ws_trimmed = ws_raw.trim();
        if ws_trimmed.is_empty() {
            return Err("Workspace root is required to confine background process cwd".into());
        }
        let canon_ws = normalize_path_for_compare(
            &std::fs::canonicalize(ws_trimmed)
                .map_err(|e| format!("Invalid workspace root '{ws_trimmed}': {e}"))?,
        );
        if is_protected_credential_path(&canon_ws) {
            return Err("Refusing protected credential directory as workspace root".into());
        }
        if !abliterated_platform::path_starts_with_platform(&canon, &canon_ws) {
            return Err(format!(
                "Background process cwd '{}' escapes workspace root '{}'",
                canon.display(),
                canon_ws.display()
            ));
        }
    }
    Ok(canon)
}

fn terminate_os_process_tree(mut child: Child, pid: Option<u32>, force: bool) -> Option<i32> {
    #[cfg(unix)]
    {
        if let Some(p) = pid.filter(|&p| p > 1 && p <= i32::MAX as u32) {
            let pgid = -(p as i32);
            if force {
                unsafe {
                    let _ = libc::kill(pgid, libc::SIGKILL);
                }
            } else {
                unsafe {
                    let _ = libc::kill(pgid, libc::SIGTERM);
                }
                let deadline = Instant::now() + Duration::from_millis(350);
                while Instant::now() < deadline {
                    if let Ok(Some(st)) = child.try_wait() {
                        return st.code();
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                unsafe {
                    let _ = libc::kill(pgid, libc::SIGKILL);
                }
            }
        }
        let _ = child.kill();
        child.wait().ok().and_then(|s| s.code())
    }
    #[cfg(windows)]
    {
        let _ = force;
        if let Some(p) = pid {
            if let Some(taskkill) = resolve_in_path("taskkill.exe") {
                let mut tk = Command::new(taskkill);
                abliterated_platform::configure_no_window_std(&mut tk);
                let _ = tk
                    .args(["/T", "/F", "/PID", &p.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _ = child.kill();
        child.wait().ok().and_then(|s| s.code())
    }
}

impl BgProcessManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn start(
        &self,
        req: BgProcessStartRequest,
        workspace_root: Option<&str>,
    ) -> Result<BgProcessInfo, String> {
        let cmd_trimmed = req.command.trim();
        if cmd_trimmed.is_empty() {
            return Err("Background process command cannot be empty".into());
        }
        if cmd_trimmed.len() > MAX_COMMAND_BYTES || cmd_trimmed.contains('\0') {
            return Err("Background process command exceeds 16 KiB or contains NUL bytes".into());
        }
        let canon_cwd = validate_bg_cwd(&req.cwd, workspace_root)?;
        let cwd_str = canon_cwd.to_string_lossy().to_string();

        {
            let mut map = self
                .entries
                .lock()
                .map_err(|_| "Background process lock poisoned".to_string())?;
            for entry in map.values_mut() {
                refresh_entry_status(entry);
            }
            let running_count = map.values().filter(|e| !e.exited).count();
            if running_count >= MAX_RUNNING_BG_PROCESSES {
                return Err(format!(
                    "Maximum concurrent running background processes ({MAX_RUNNING_BG_PROCESSES}) reached; stop an existing process first."
                ));
            }
            while map.len() >= MAX_TOTAL_BG_ENTRIES {
                let oldest_exited = map
                    .values()
                    .filter(|e| e.exited)
                    .min_by_key(|e| e.seq)
                    .map(|e| e.id.clone());
                if let Some(victim) = oldest_exited {
                    map.remove(&victim);
                } else {
                    break;
                }
            }
        }

        let ws_root_opt = workspace_root
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(Path::new);
        let mut cmd = build_shell_command(cmd_trimmed, &canon_cwd, ws_root_opt, req.scrub_secrets)?;
        for (k, v) in &req.extra_env {
            let tk = k.trim();
            if !tk.is_empty() && !tk.contains('\0') && !v.contains('\0') {
                cmd.env(tk, v);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed spawning background process: {e}"))?;
        let pid = Some(child.id());
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let logs = Arc::new(Mutex::new(BgLogBuffer::default()));
        if let Some(mut out_reader) = stdout {
            let logs_clone = Arc::clone(&logs);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = out_reader.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    append_log_chunk(&logs_clone, &buf[..n]);
                }
            });
        }
        if let Some(mut err_reader) = stderr {
            let logs_clone = Arc::clone(&logs);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = err_reader.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    append_log_chunk(&logs_clone, &buf[..n]);
                }
            });
        }

        let short_uuid = Uuid::new_v4().to_string();
        let id = format!("bg-{}", &short_uuid[..8]);
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(64).collect::<String>())
            .unwrap_or_else(|| derive_short_label(cmd_trimmed));
        let started_by = if req.started_by == "agent" {
            "agent".to_string()
        } else {
            "user".to_string()
        };
        let started_at_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let seq = {
            let mut g = self
                .seq_counter
                .lock()
                .map_err(|_| "Sequence lock poisoned".to_string())?;
            *g += 1;
            *g
        };

        let cwd_canon = {
            let p = Path::new(&cwd_str);
            normalize_path_for_compare(&std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        };
        let entry = BgProcessEntry {
            id: id.clone(),
            label,
            command: cmd_trimmed.to_string(),
            cwd: cwd_str,
            cwd_canon,
            pid,
            started_by,
            started_at_epoch_ms,
            finished_uptime_ms: None,
            exit_code: None,
            exited: false,
            stopping: false,
            child: Some(child),
            stdin: Arc::new(Mutex::new(stdin)),
            logs,
            seq,
        };
        let info = entry_to_info(&entry);
        let overflow_kill: Option<(Child, Option<u32>)> = {
            let mut map = self
                .entries
                .lock()
                .map_err(|_| "Background process lock poisoned".to_string())?;
            for existing in map.values_mut() {
                refresh_entry_status(existing);
            }
            let running_count = map.values().filter(|e| !e.exited).count();
            if running_count >= MAX_RUNNING_BG_PROCESSES {
                let mut rejected = entry;
                if let Ok(mut g) = rejected.stdin.lock() {
                    *g = None;
                }
                rejected.child.take().map(|c| (c, rejected.pid))
            } else {
                while map.len() >= MAX_TOTAL_BG_ENTRIES {
                    let oldest_exited = map
                        .values()
                        .filter(|e| e.exited && !e.stopping)
                        .min_by_key(|e| e.seq)
                        .map(|e| e.id.clone());
                    if let Some(victim) = oldest_exited {
                        map.remove(&victim);
                    } else {
                        break;
                    }
                }
                map.insert(id, entry);
                None
            }
        };
        if let Some((c, p)) = overflow_kill {
            let _ = terminate_os_process_tree(c, p, true);
            return Err(format!(
                "Maximum concurrent running background processes ({MAX_RUNNING_BG_PROCESSES}) reached; stop an existing process first."
            ));
        }
        Ok(info)
    }

    pub fn list(&self) -> Result<Vec<BgProcessInfo>, String> {
        self.list_for_workspace(None)
    }

    pub fn list_for_workspace(
        &self,
        workspace_root: Option<&str>,
    ) -> Result<Vec<BgProcessInfo>, String> {
        self.list_for_workspace_and_mounts(workspace_root, &[])
    }

    pub fn list_for_workspace_and_mounts(
        &self,
        workspace_root: Option<&str>,
        extra_roots: &[PathBuf],
    ) -> Result<Vec<BgProcessInfo>, String> {
        let mut allowed_roots: Vec<PathBuf> = Vec::new();
        if let Some(ws) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) {
            let p = Path::new(ws);
            allowed_roots.push(normalize_path_for_compare(
                &std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()),
            ));
        }
        if !allowed_roots.is_empty() {
            for r in extra_roots {
                allowed_roots.push(normalize_path_for_compare(
                    &std::fs::canonicalize(r).unwrap_or_else(|_| r.clone()),
                ));
            }
        }
        let mut map = self
            .entries
            .lock()
            .map_err(|_| "Background process lock poisoned".to_string())?;
        let mut items: Vec<(u64, BgProcessInfo)> = Vec::with_capacity(map.len());
        for entry in map.values_mut() {
            refresh_entry_status(entry);
            if !allowed_roots.is_empty()
                && !allowed_roots
                    .iter()
                    .any(|root| abliterated_platform::path_starts_with_platform(&entry.cwd_canon, root))
            {
                continue;
            }
            items.push((entry.seq, entry_to_info(entry)));
        }
        items.sort_by_key(|b| std::cmp::Reverse(b.0));
        Ok(items.into_iter().map(|(_, info)| info).collect())
    }

    pub fn get(&self, id: &str) -> Result<BgProcessInfo, String> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| "Background process lock poisoned".to_string())?;
        let entry = map
            .get_mut(id.trim())
            .ok_or_else(|| format!("Background process '{}' not found", id.trim()))?;
        refresh_entry_status(entry);
        Ok(entry_to_info(entry))
    }

    pub fn read_logs(
        &self,
        id: &str,
        tail_lines: Option<usize>,
        grep: Option<&str>,
    ) -> Result<BgProcessLogPayload, String> {
        let (status, exit_code, logs_arc) = {
            let mut map = self
                .entries
                .lock()
                .map_err(|_| "Background process lock poisoned".to_string())?;
            let entry = map
                .get_mut(id.trim())
                .ok_or_else(|| format!("Background process '{}' not found", id.trim()))?;
            refresh_entry_status(entry);
            (
                if entry.exited {
                    "exited".to_string()
                } else {
                    "running".to_string()
                },
                entry.exit_code,
                Arc::clone(&entry.logs),
            )
        };

        let (raw_bytes, total_bytes, truncated, detected_ports) = {
            let guard = logs_arc
                .lock()
                .map_err(|_| "Background log lock poisoned".to_string())?;
            let bytes: Vec<u8> = guard.ring.iter().copied().collect();
            (
                bytes,
                guard.total_written,
                guard.truncated,
                guard.detected_ports.clone(),
            )
        };

        let decoded = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(
            &raw_bytes,
        ));
        let needle = grep
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_lowercase());
        let mut lines: Vec<&str> = decoded.lines().collect();
        if let Some(ref q) = needle {
            lines.retain(|l| l.to_lowercase().contains(q));
        }
        let max_lines = tail_lines.unwrap_or(200).clamp(1, 2000);
        let tail_truncated = lines.len() > max_lines;
        if tail_truncated {
            lines = lines[lines.len() - max_lines..].to_vec();
        }

        Ok(BgProcessLogPayload {
            id: id.trim().to_string(),
            status,
            exit_code,
            total_bytes,
            truncated: truncated || tail_truncated,
            detected_ports,
            output: lines.join("\n"),
        })
    }

    pub fn write_stdin(&self, id: &str, input: &str) -> Result<(), String> {
        if input.len() > MAX_STDIN_WRITE_BYTES {
            return Err("Background process stdin payload exceeds 64 KiB cap".into());
        }
        let stdin_arc = {
            let mut map = self
                .entries
                .lock()
                .map_err(|_| "Background process lock poisoned".to_string())?;
            let entry = map
                .get_mut(id.trim())
                .ok_or_else(|| format!("Background process '{}' not found", id.trim()))?;
            refresh_entry_status(entry);
            if entry.exited || entry.stopping {
                return Err(format!("Background process '{}' has already exited", entry.id));
            }
            Arc::clone(&entry.stdin)
        };
        let mut guard = stdin_arc
            .lock()
            .map_err(|_| "Background process stdin lock poisoned".to_string())?;
        let stdin = guard
            .as_mut()
            .ok_or_else(|| "Background process stdin is closed".to_string())?;
        stdin
            .write_all(input.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("Failed writing to background process stdin: {e}"))
    }

    pub fn stop(&self, id: &str, force: bool) -> Result<BgProcessInfo, String> {
        let (child_opt, pid, stdin_arc, already_stopping_info) = {
            let mut map = self
                .entries
                .lock()
                .map_err(|_| "Background process lock poisoned".to_string())?;
            let entry = map
                .get_mut(id.trim())
                .ok_or_else(|| format!("Background process '{}' not found", id.trim()))?;
            refresh_entry_status(entry);
            if entry.exited {
                return Ok(entry_to_info(entry));
            }
            if entry.stopping {
                (None, entry.pid, Arc::clone(&entry.stdin), Some(entry_to_info(entry)))
            } else {
                entry.stopping = true;
                (entry.child.take(), entry.pid, Arc::clone(&entry.stdin), None)
            }
        };

        // If another stop() call is already terminating this process, optionally escalate to SIGKILL
        // without mutating `stopping`/`exited` out from under the in-flight reaper.
        if let Some(info) = already_stopping_info {
            if force {
                signal_force_kill_pid(pid);
            }
            return Ok(info);
        }

        // Terminate the OS process tree FIRST so any thread blocked inside write_stdin() on a full
        // pipe buffer receives EPIPE and releases `stdin_arc` cleanly (prevents stop/shutdown deadlock).
        let code = child_opt.and_then(|child| terminate_os_process_tree(child, pid, force));
        if let Ok(mut g) = stdin_arc.lock() {
            *g = None;
        }

        let mut map = self
            .entries
            .lock()
            .map_err(|_| "Background process lock poisoned".to_string())?;
        if let Some(entry) = map.get_mut(id.trim()) {
            entry.stopping = false;
            entry.exited = true;
            if entry.exit_code.is_none() {
                entry.exit_code = code;
            }
            if entry.finished_uptime_ms.is_none() {
                entry.finished_uptime_ms = Some(now_epoch_ms().saturating_sub(entry.started_at_epoch_ms));
            }
            Ok(entry_to_info(entry))
        } else {
            Err(format!("Background process '{}' was removed", id.trim()))
        }
    }

    pub fn prune_exited(&self) -> Result<usize, String> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| "Background process lock poisoned".to_string())?;
        for entry in map.values_mut() {
            refresh_entry_status(entry);
        }
        let before = map.len();
        map.retain(|_, e| !e.exited || e.stopping);
        Ok(before.saturating_sub(map.len()))
    }

    /// Terminates all background processes whose `cwd` lies inside `workspace_root`
    /// (used when deleting or removing an inactive workspace so OS processes never leak).
    pub fn stop_for_workspace(&self, workspace_root: &str) -> usize {
        self.stop_for_workspace_and_mounts(workspace_root, &[])
    }

    /// Terminates all background processes whose `cwd` lies inside `workspace_root` or any `mounted_roots`.
    pub fn stop_for_workspace_and_mounts(
        &self,
        workspace_root: &str,
        mounted_roots: &[String],
    ) -> usize {
        let mut allowed_roots: Vec<PathBuf> = Vec::new();
        let trimmed = workspace_root.trim();
        if !trimmed.is_empty() {
            allowed_roots.push(abliterated_platform::normalize_path_for_compare(Path::new(
                trimmed,
            )));
            if let Ok(c) = std::fs::canonicalize(trimmed) {
                allowed_roots.push(abliterated_platform::normalize_path_for_compare(&c));
            }
        }
        for m in mounted_roots {
            let mt = m.trim();
            if !mt.is_empty() {
                allowed_roots.push(abliterated_platform::normalize_path_for_compare(Path::new(mt)));
                if let Ok(c) = std::fs::canonicalize(mt) {
                    allowed_roots.push(abliterated_platform::normalize_path_for_compare(&c));
                }
            }
        }
        if allowed_roots.is_empty() {
            return 0;
        }
        let matches_ws = |cwd_canon: &Path| -> bool {
            allowed_roots
                .iter()
                .any(|root| abliterated_platform::path_starts_with_platform(cwd_canon, root))
        };

        type StdinHandle = Arc<Mutex<Option<ChildStdin>>>;
        type StopBatch = (
            Vec<(Child, Option<u32>)>,
            Vec<Option<u32>>,
            Vec<StdinHandle>,
            usize,
        );
        let (children, stopping_pids, stdins, stopped_count): StopBatch = {
            let Ok(mut map) = self.entries.lock() else {
                return 0;
            };
            let matching_ids: Vec<String> = map
                .iter()
                .filter(|(_, e)| matches_ws(&e.cwd_canon))
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::new();
            let mut in_flight_pids = Vec::new();
            let mut sin = Vec::new();
            let count = matching_ids.len();
            for id in matching_ids {
                if let Some(mut entry) = map.remove(&id) {
                    sin.push(Arc::clone(&entry.stdin));
                    if let Some(child) = entry.child.take() {
                        out.push((child, entry.pid));
                    } else if entry.stopping && entry.pid.is_some() {
                        in_flight_pids.push(entry.pid);
                    }
                }
            }
            (out, in_flight_pids, sin, count)
        };
        for pid in stopping_pids {
            signal_force_kill_pid(pid);
        }
        let mut live_children: Vec<Child> = Vec::with_capacity(children.len());
        for (mut child, pid) in children {
            signal_force_kill_pid(pid);
            let _ = child.kill();
            live_children.push(child);
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        for mut child in live_children {
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => thread::sleep(Duration::from_millis(20)),
                }
            }
        }
        for s in stdins {
            if let Ok(mut g) = s.lock() {
                *g = None;
            }
        }
        stopped_count
    }

    pub fn kill_all(&self) {
        type StdinHandle = Arc<Mutex<Option<ChildStdin>>>;
        type KillBatch = (Vec<(Child, Option<u32>)>, Vec<Option<u32>>, Vec<StdinHandle>);
        let (children, stopping_pids, stdins): KillBatch = {
            let Ok(mut map) = self.entries.lock() else {
                return;
            };
            let mut out = Vec::new();
            let mut in_flight_pids = Vec::new();
            let mut sin = Vec::new();
            for entry in map.values_mut() {
                sin.push(Arc::clone(&entry.stdin));
                let was_stopping = entry.stopping;
                entry.stopping = false;
                entry.exited = true;
                if let Some(child) = entry.child.take() {
                    out.push((child, entry.pid));
                } else if was_stopping && entry.pid.is_some() {
                    in_flight_pids.push(entry.pid);
                }
            }
            (out, in_flight_pids, sin)
        };
        // Signal all process trees FIRST under a shared 500ms reap deadline so a single hung
        // child never blocks RunEvent::Exit before SQLite WAL checkpointing runs.
        for pid in stopping_pids {
            signal_force_kill_pid(pid);
        }
        let mut live_children: Vec<Child> = Vec::with_capacity(children.len());
        for (mut child, pid) in children {
            signal_force_kill_pid(pid);
            let _ = child.kill();
            live_children.push(child);
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        for mut child in live_children {
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => thread::sleep(Duration::from_millis(20)),
                }
            }
        }
        for s in stdins {
            if let Ok(mut g) = s.lock() {
                *g = None;
            }
        }
    }
}

fn signal_force_kill_pid(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(p) = pid.filter(|&p| p > 1 && p <= i32::MAX as u32) {
        unsafe {
            let _ = libc::kill(-(p as i32), libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    if let Some(p) = pid {
        if let Some(taskkill) = resolve_in_path("taskkill.exe") {
            let mut tk = Command::new(taskkill);
            abliterated_platform::configure_no_window_std(&mut tk);
            let _ = tk
                .args(["/T", "/F", "/PID", &p.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn build_shell_command(
    command: &str,
    cwd: &Path,
    workspace_root: Option<&Path>,
    scrub_secrets: bool,
) -> Result<Command, String> {
    #[cfg(windows)]
    {
        let shell_bin = abliterated_platform::resolve_windows_shell()
            .ok_or_else(|| "Neither pwsh, powershell.exe, nor cmd.exe found in trusted PATH".to_string())?;
        let base_low = shell_bin
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_ps = base_low == "pwsh.exe" || base_low == "pwsh" || base_low == "powershell.exe" || base_low == "powershell";
        let mut cmd = Command::new(&shell_bin);
        abliterated_platform::configure_no_window_std(&mut cmd);
        if is_ps {
            let wrapped = format!(
                "$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); {command}"
            );
            cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", &wrapped]);
        } else {
            cmd.args(["/D", "/S", "/C", command]);
        }
        cmd.current_dir(cwd);
        cmd.env_clear();
        let mut env = abliterated_platform::scrubbed_non_tty_worker_env(scrub_secrets);
        abliterated_platform::append_workspace_local_bins_to_env(&mut env, cwd);
        if let Some(ws) = workspace_root {
            abliterated_platform::append_workspace_local_bins_to_env(&mut env, ws);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        Ok(cmd)
    }
    #[cfg(not(windows))]
    {
        let default_shell = platform_info().default_shell;
        let shell_bin = resolve_in_path(&default_shell)
            .or_else(|| resolve_in_path("/bin/bash"))
            .or_else(|| resolve_in_path("/bin/zsh"))
            .or_else(|| resolve_in_path("/bin/sh"))
            .ok_or_else(|| "No POSIX shell found in trusted system paths".to_string())?;
        let base = shell_bin
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sh")
            .to_ascii_lowercase();
        let mut cmd = Command::new(&shell_bin);
        if scrub_secrets {
            match base.as_str() {
                "zsh" | "csh" | "tcsh" => {
                    cmd.arg("-f");
                }
                "bash" => {
                    cmd.args(["--noprofile", "--norc"]);
                }
                "fish" => {
                    cmd.arg("--no-config");
                }
                _ => {}
            }
        }
        // Populate via non-TTY scrubbed worker env so background daemons disable pagers/interactive prompts
        // while keeping Finder-hydrated toolchain PATH intact.
        cmd.env_clear();
        let mut env = abliterated_platform::scrubbed_non_tty_worker_env(scrub_secrets);
        abliterated_platform::append_workspace_local_bins_to_env(&mut env, cwd);
        if let Some(ws) = workspace_root {
            abliterated_platform::append_workspace_local_bins_to_env(&mut env, ws);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.arg("-c").arg(command).current_dir(cwd);
        Ok(cmd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bg_process_spawns_detects_ports_filters_logs_scrubs_secrets_and_stops_cleanly() {
        let dir = std::env::temp_dir().join(format!("abliterated-bg-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let outside = std::env::temp_dir().join(format!("abliterated-bg-out-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&outside).unwrap();

        let mgr = BgProcessManager::new();

        // 1. Confined workspace check rejects outside cwd
        let escaped = mgr.start(
            BgProcessStartRequest {
                command: "echo hi".into(),
                label: Some("escape".into()),
                cwd: outside.to_string_lossy().to_string(),
                scrub_secrets: true,
                started_by: "agent".into(),
                extra_env: HashMap::new(),
            },
            Some(&dir.to_string_lossy()),
        );
        assert!(escaped.is_err(), "Outside-workspace cwd must be blocked");

        // 2. Spawn long-lived server simulator that prints listening port & checks scrubbed env
        std::env::set_var("OPENAI_API_KEY", "sk-secret-must-not-leak");
        let info = mgr
            .start(
                BgProcessStartRequest {
                    command: "echo 'Server listening on http://127.0.0.1:18443'; echo \"KEY=${OPENAI_API_KEY:-SCRUBBED}\"; sleep 10".into(),
                    label: Some("demo-http".into()),
                    cwd: dir.to_string_lossy().to_string(),
                    scrub_secrets: true,
                    started_by: "agent".into(),
                    extra_env: HashMap::new(),
                },
                Some(&dir.to_string_lossy()),
            )
            .expect("background process starts");
        assert_eq!(info.status, "running");
        assert_eq!(info.label, "demo-http");

        // Wait briefly for stdout lines
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut logs = mgr.read_logs(&info.id, Some(50), None).unwrap();
        while !logs.output.contains("KEY=") && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(30));
            logs = mgr.read_logs(&info.id, Some(50), None).unwrap();
        }
        assert!(logs.output.contains("KEY=SCRUBBED"), "Secrets must be scrubbed: {}", logs.output);
        assert!(logs.detected_ports.contains(&18443), "Listening port 18443 must be detected");

        let filtered = mgr.read_logs(&info.id, Some(50), Some("18443")).unwrap();
        assert!(filtered.output.contains("18443"));
        assert!(!filtered.output.contains("KEY="));

        // 3. Stop process group cleanly & prune
        let stopped = mgr.stop(&info.id, false).expect("stops cleanly");
        assert_eq!(stopped.status, "exited");
        let pruned = mgr.prune_exited().unwrap();
        assert_eq!(pruned, 1);
        assert!(mgr.list().unwrap().is_empty());

        // 4. Terminating a silent child via kill_all must not deadlock stdin lock
        let sleeper = mgr
            .start(
                BgProcessStartRequest {
                    command: "sleep 30".into(),
                    label: Some("sleeper".into()),
                    cwd: dir.to_string_lossy().to_string(),
                    scrub_secrets: true,
                    started_by: "agent".into(),
                    extra_env: HashMap::new(),
                },
                Some(&dir.to_string_lossy()),
            )
            .expect("sleeper starts");
        let started_kill = Instant::now();
        mgr.kill_all();
        assert!(
            started_kill.elapsed() < Duration::from_secs(5),
            "kill_all must complete quickly without stdin mutex deadlock"
        );
        let after = mgr.list().unwrap();
        let entry = after.iter().find(|p| p.id == sleeper.id).expect("sleeper tracked");
        assert_eq!(entry.status, "exited");

        // 5. list_for_workspace must isolate entries by canonical workspace path (no prefix collision)
        let matching = mgr.list_for_workspace(Some(&dir.to_string_lossy())).unwrap();
        assert!(matching.iter().any(|p| p.id == sleeper.id));
        let other = mgr.list_for_workspace(Some(&outside.to_string_lossy())).unwrap();
        assert!(
            !other.iter().any(|p| p.id == sleeper.id),
            "Background process from Workspace A must never appear in Workspace B list"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
