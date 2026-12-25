// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{
    is_protected_credential_path, normalize_path_for_compare, platform_info, resolve_in_path,
    safe_truncate_suffix, scrubbed_worker_env,
};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

const MAX_BUFFER_BYTES: usize = 64 * 1024;
const MAX_PTY_SESSIONS: usize = 24;
const MAX_PTY_COLS: u16 = 500;
const MAX_PTY_ROWS: u16 = 200;
const MAX_PTY_WRITE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtySpawnRequest {
    pub cwd: String,
    pub cols: u16,
    pub rows: u16,
    pub shell: Option<String>,
    pub scrub_secrets: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtySessionInfo {
    pub session_id: String,
    pub shell: String,
    pub cwd: String,
    pub scrub_secrets: bool,
}

struct PtySession {
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child: Box<dyn Child + Send + Sync>,
    ring_buffer: Arc<Mutex<VecDeque<u8>>>,
    cwd_canon: std::path::PathBuf,
}

#[derive(Default)]
pub struct PtyManager {
    sessions: Arc<Mutex<HashMap<String, PtySession>>>,
}

fn evict_exited_sessions_locked(map: &mut HashMap<String, PtySession>) -> Vec<PtySession> {
    let exited_ids: Vec<String> = map
        .iter_mut()
        .filter_map(|(id, session)| {
            if matches!(session.child.try_wait(), Ok(Some(_))) {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect();
    let mut evicted = Vec::with_capacity(exited_ids.len());
    for id in exited_ids {
        if let Some(session) = map.remove(&id) {
            evicted.push(session);
        }
    }
    evicted
}

impl PtyManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn spawn<F>(
        &self,
        req: PtySpawnRequest,
        on_output: F,
    ) -> Result<PtySessionInfo, String>
    where
        F: Fn(String, String) + Send + 'static,
    {
        self.spawn_with_exit(req, on_output, |_, _| {})
    }

    pub fn spawn_with_exit<F, E>(
        &self,
        req: PtySpawnRequest,
        on_output: F,
        on_exit: E,
    ) -> Result<PtySessionInfo, String>
    where
        F: Fn(String, String) + Send + 'static,
        E: Fn(String, Option<u32>) + Send + 'static,
    {
        let pre_evicted = {
            let mut map = self
                .sessions
                .lock()
                .map_err(|_| "PTY lock poisoned".to_string())?;
            let evicted = evict_exited_sessions_locked(&mut map);
            if map.len() >= MAX_PTY_SESSIONS {
                drop(map);
                for evicted_session in evicted {
            terminate_session(evicted_session);
        }
                return Err(format!(
                    "Maximum concurrent terminal sessions ({MAX_PTY_SESSIONS}) reached; close an existing shell first."
                ));
            }
            evicted
        };
        drop(pre_evicted);
        let cwd_trimmed = req.cwd.trim();
        if cwd_trimmed.is_empty() || is_protected_credential_path(Path::new(cwd_trimmed)) {
            return Err("Refusing to spawn terminal in empty or protected credential directory".into());
        }
        let canon_cwd = normalize_path_for_compare(
            &std::fs::canonicalize(cwd_trimmed)
                .map_err(|e| format!("Invalid terminal cwd '{cwd_trimmed}': {e}"))?,
        );
        if !canon_cwd.is_dir() || is_protected_credential_path(&canon_cwd) {
            return Err("Terminal cwd must be an existing non-protected directory".into());
        }
        let cwd_str = canon_cwd.to_string_lossy().to_string();

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: req.rows.clamp(8, MAX_PTY_ROWS),
                cols: req.cols.clamp(20, MAX_PTY_COLS),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("Failed to open PTY: {e}"))?;

        let info = platform_info();
        let raw_shell = req.shell.unwrap_or(info.default_shell);
        let trimmed_shell = raw_shell.trim();
        if trimmed_shell.is_empty() || trimmed_shell.chars().any(char::is_control) {
            return Err("Invalid shell executable requested for terminal".into());
        }
        let resolved_shell = resolve_in_path(trimmed_shell)
            .ok_or_else(|| format!("Shell executable '{trimmed_shell}' was not found or is not executable"))?;
        let shell_bin = resolved_shell.to_string_lossy().to_string();

        let mut cmd = CommandBuilder::new(&shell_bin);
        let shell_basename = Path::new(&shell_bin)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&shell_bin)
            .to_ascii_lowercase();
        // When scrubbing secrets, prevent login AND interactive RC files (~/.zshrc, ~/.bashrc, $PROFILE)
        // from re-exporting developer API keys or cloud credentials into the scrubbed shell.
        if cfg!(target_os = "windows") {
            if req.scrub_secrets {
                if shell_basename.starts_with("pwsh") || shell_basename.starts_with("powershell") {
                    cmd.arg("-NoProfile");
                } else if shell_basename == "cmd.exe" || shell_basename == "cmd" {
                    cmd.arg("/D");
                }
            }
        } else if req.scrub_secrets {
            match shell_basename.as_str() {
                "zsh" => {
                    cmd.arg("-f");
                }
                "bash" => {
                    cmd.arg("--noprofile");
                    cmd.arg("--norc");
                }
                "fish" => {
                    cmd.arg("--no-config");
                }
                "csh" | "tcsh" => {
                    cmd.arg("-f");
                }
                _ => {}
            }
        } else if matches!(
            shell_basename.as_str(),
            "zsh" | "bash" | "sh" | "dash" | "fish" | "ksh" | "mksh"
        ) {
            cmd.arg("-l");
        }
        cmd.cwd(&cwd_str);

        // Rebuild environment cleanly so secret scrubbing is enforced when requested
        cmd.env_clear();
        let mut pty_env = scrubbed_worker_env(req.scrub_secrets);
        abliterated_platform::append_workspace_local_bins_to_env(&mut pty_env, Path::new(&cwd_str));
        for (k, v) in pty_env {
            cmd.env(k, v);
        }

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("Failed to spawn shell '{shell_bin}': {e}"))?;
        // Close parent's slave handle immediately after spawning so EOF & cleanup work reliably on error paths
        drop(pair.slave);

        let mut reader = match pair.master.try_clone_reader() {
            Ok(r) => r,
            Err(e) => {
                drop(pair.master);
                kill_and_reap_child(&mut child);
                return Err(format!("Failed to clone PTY reader: {e}"));
            }
        };
        let writer = match pair.master.take_writer() {
            Ok(w) => w,
            Err(e) => {
                drop(reader);
                drop(pair.master);
                kill_and_reap_child(&mut child);
                return Err(format!("Failed to acquire PTY writer: {e}"));
            }
        };

        let session_id = Uuid::new_v4().to_string();
        let ring_buffer = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_BUFFER_BYTES)));
        let reader_buf_ref = Arc::clone(&ring_buffer);

        let session = PtySession {
            master: Arc::new(Mutex::new(pair.master)),
            writer: Arc::new(Mutex::new(writer)),
            child,
            ring_buffer,
            cwd_canon: canon_cwd.clone(),
        };

        // Insert into `self.sessions` BEFORE spawning the reader thread so concurrent overflow races
        // can never emit `pty:output` for an uncommitted session ID.
        let (rejected, evicted) = {
            let mut map = self
                .sessions
                .lock()
                .map_err(|_| "PTY lock poisoned".to_string())?;
            let evicted = evict_exited_sessions_locked(&mut map);
            if map.len() >= MAX_PTY_SESSIONS {
                (Some(session), evicted)
            } else {
                map.insert(session_id.clone(), session);
                (None, evicted)
            }
        };
        for evicted_session in evicted {
            terminate_session(evicted_session);
        }
        if let Some(overflow_session) = rejected {
            drop(reader);
            terminate_session(overflow_session);
            return Err(format!(
                "Maximum concurrent terminal sessions ({MAX_PTY_SESSIONS}) reached; close an existing shell first."
            ));
        }

        let sid_clone = session_id.clone();
        let sessions_weak: Weak<Mutex<HashMap<String, PtySession>>> = Arc::downgrade(&self.sessions);

        // Bounded channel applies kernel PTY backpressure on high-rate floods (preventing unbounded OOM)
        // while keeping 0ms first-byte latency for interactive typing via a dedicated flusher thread.
        let (emit_tx, emit_rx) = std::sync::mpsc::sync_channel::<String>(256);
        let sid_for_emit = session_id.clone();
        let flusher_handle = thread::spawn(move || {
            const COALESCE_WINDOW: Duration = Duration::from_millis(12);
            const COALESCE_MAX_BYTES: usize = 32 * 1024;
            let mut batch = String::new();
            let mut last_emit: Option<Instant> = None;
            loop {
                if batch.is_empty() {
                    match emit_rx.recv() {
                        Ok(chunk) => {
                            let window_elapsed = last_emit.is_none_or(|t| t.elapsed() >= COALESCE_WINDOW);
                            if window_elapsed || chunk.len() >= COALESCE_MAX_BYTES {
                                on_output(sid_for_emit.clone(), chunk);
                                last_emit = Some(Instant::now());
                            } else {
                                batch.push_str(&chunk);
                            }
                        }
                        Err(_) => break,
                    }
                } else {
                    let wait = last_emit
                        .map(|t| COALESCE_WINDOW.saturating_sub(t.elapsed()))
                        .unwrap_or(Duration::ZERO);
                    match emit_rx.recv_timeout(wait) {
                        Ok(chunk) => {
                            batch.push_str(&chunk);
                            let window_elapsed = last_emit.is_none_or(|t| t.elapsed() >= COALESCE_WINDOW);
                            if batch.len() >= COALESCE_MAX_BYTES || window_elapsed {
                                on_output(sid_for_emit.clone(), std::mem::take(&mut batch));
                                last_emit = Some(Instant::now());
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            on_output(sid_for_emit.clone(), std::mem::take(&mut batch));
                            last_emit = Some(Instant::now());
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            if !batch.is_empty() {
                                on_output(sid_for_emit.clone(), std::mem::take(&mut batch));
                            }
                            break;
                        }
                    }
                }
            }
        });

        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            let mut utf8_carry: Vec<u8> = Vec::new();
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => {
                        if !utf8_carry.is_empty() {
                            let tail = String::from_utf8_lossy(&utf8_carry).to_string();
                            utf8_carry.clear();
                            if !tail.is_empty() {
                                let _ = emit_tx.send(tail);
                            }
                        }
                        break;
                    }
                    Ok(n) => {
                        let slice = &chunk[..n];
                        if let Ok(mut buf) = reader_buf_ref.lock() {
                            let keep = if slice.len() > MAX_BUFFER_BYTES {
                                &slice[slice.len() - MAX_BUFFER_BYTES..]
                            } else {
                                slice
                            };
                            let overflow = buf
                                .len()
                                .saturating_add(keep.len())
                                .saturating_sub(MAX_BUFFER_BYTES);
                            if overflow > 0 {
                                let drain_n = overflow.min(buf.len());
                                buf.drain(..drain_n);
                            }
                            buf.extend(keep.iter().copied());
                        }
                        let text = decode_utf8_stream_chunk(&mut utf8_carry, slice);
                        if !text.is_empty() {
                            let _ = emit_tx.send(text);
                        }
                    }
                    Err(_) => break,
                }
            }
            drop(emit_tx);
            // Join the coalescing flusher before reaping / emitting on_exit so trailing buffered bytes are never lost or reordered.
            let _ = flusher_handle.join();
            // Reap naturally exited shells on EOF so they do not leak session slots, FDs, or Unix zombies,
            // and notify the UI with the shell's exit code so dead tabs show a clear Restart Shell prompt (Fixes Status H5).
            let mut exit_code: Option<u32> = None;
            let mut reaped = false;
            for _ in 0..10 {
                let Some(sessions_arc) = sessions_weak.upgrade() else {
                    reaped = true;
                    break;
                };
                let (done, removed) = match sessions_arc.lock() {
                    Ok(mut map) => match map.get_mut(&sid_clone) {
                        Some(s) => match s.child.try_wait() {
                            Ok(Some(st)) => {
                                exit_code = Some(st.exit_code());
                                (true, map.remove(&sid_clone))
                            }
                            Ok(None) => (false, None),
                            Err(_) => (true, map.remove(&sid_clone)),
                        },
                        None => (true, None),
                    },
                    Err(_) => (true, None),
                };
                drop(removed);
                if done {
                    reaped = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            // If the shell closed its PTY slave but lingered >200ms, always remove the session slot
            // and terminate outside the lock so MAX_PTY_SESSIONS slots and scrollback buffers never leak.
            if !reaped {
                if let Some(sessions_arc) = sessions_weak.upgrade() {
                    let removed = sessions_arc
                        .lock()
                        .ok()
                        .and_then(|mut map| map.remove(&sid_clone));
                    if let Some(sess) = removed {
                        terminate_session(sess);
                    }
                }
            }
            on_exit(sid_clone, exit_code);
        });

        Ok(PtySessionInfo {
            session_id,
            shell: shell_bin,
            cwd: cwd_str,
            scrub_secrets: req.scrub_secrets,
        })
    }

    pub fn write(&self, session_id: &str, data: &str) -> Result<(), String> {
        if data.len() > MAX_PTY_WRITE_BYTES {
            return Err(format!(
                "PTY write payload ({} bytes) exceeds 1 MiB safety limit",
                data.len()
            ));
        }
        // Clone per-session writer handle and release global map lock immediately so a
        // stalled/XOFF shell never deadlocks other PTY tabs.
        let writer_arc = {
            let map = self
                .sessions
                .lock()
                .map_err(|_| "PTY lock poisoned".to_string())?;
            let session = map
                .get(session_id)
                .ok_or_else(|| format!("PTY session not found: {session_id}"))?;
            Arc::clone(&session.writer)
        };
        let mut writer = writer_arc
            .lock()
            .map_err(|_| "PTY writer lock poisoned".to_string())?;
        writer
            .write_all(data.as_bytes())
            .and_then(|_| writer.flush())
            .map_err(|e| format!("PTY write failed: {e}"))
    }

    pub fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), String> {
        // Release global sessions lock before issuing OS PTY resize ioctl
        let master_arc = {
            let map = self
                .sessions
                .lock()
                .map_err(|_| "PTY lock poisoned".to_string())?;
            let session = map
                .get(session_id)
                .ok_or_else(|| format!("PTY session not found: {session_id}"))?;
            Arc::clone(&session.master)
        };
        let master = master_arc
            .lock()
            .map_err(|_| "PTY master lock poisoned".to_string())?;
        master
            .resize(PtySize {
                rows: rows.clamp(4, MAX_PTY_ROWS),
                cols: cols.clamp(10, MAX_PTY_COLS),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("PTY resize failed: {e}"))
    }

    pub fn read_recent_output(&self, session_id: &str, max_chars: usize) -> Result<String, String> {
        // Clone the per-session ring buffer Arc and drop the global sessions lock immediately.
        let ring_arc = {
            let map = self
                .sessions
                .lock()
                .map_err(|_| "PTY lock poisoned".to_string())?;
            let session = map
                .get(session_id)
                .ok_or_else(|| format!("PTY session not found: {session_id}"))?;
            Arc::clone(&session.ring_buffer)
        };
        let buf = ring_arc
            .lock()
            .map_err(|_| "Buffer lock poisoned".to_string())?;
        let bytes: Vec<u8> = buf.iter().copied().collect();
        drop(buf);
        let text = String::from_utf8_lossy(&bytes).to_string();
        Ok(safe_truncate_suffix(&text, max_chars))
    }

    pub fn clear_buffer(&self, session_id: &str) -> Result<(), String> {
        let ring_arc = {
            let map = self
                .sessions
                .lock()
                .map_err(|_| "PTY lock poisoned".to_string())?;
            let session = map
                .get(session_id)
                .ok_or_else(|| format!("PTY session not found: {session_id}"))?;
            Arc::clone(&session.ring_buffer)
        };
        let mut buf = ring_arc
            .lock()
            .map_err(|_| "Buffer lock poisoned".to_string())?;
        buf.clear();
        Ok(())
    }

    pub fn kill(&self, session_id: &str) -> Result<(), String> {
        let removed = {
            let mut map = self
                .sessions
                .lock()
                .map_err(|_| "PTY lock poisoned".to_string())?;
            map.remove(session_id)
        };
        if let Some(session) = removed {
            terminate_session(session);
        }
        Ok(())
    }

    pub fn active_session_count(&self) -> usize {
        let Ok(mut map) = self.sessions.lock() else {
            return 0;
        };
        let evicted = evict_exited_sessions_locked(&mut map);
        let n = map.len();
        drop(map);
        for evicted_session in evicted {
            terminate_session(evicted_session);
        }
        n
    }

    /// Terminates all PTY sessions whose initial cwd lies inside `workspace_root` or any `mounted_roots`.
    pub fn kill_for_workspace(&self, workspace_root: &str, mounted_roots: &[String]) -> usize {
        let mut roots: Vec<std::path::PathBuf> = Vec::new();
        let trimmed = workspace_root.trim();
        if !trimmed.is_empty() {
            roots.push(normalize_path_for_compare(Path::new(trimmed)));
            if let Ok(c) = std::fs::canonicalize(trimmed) {
                roots.push(normalize_path_for_compare(&c));
            }
        }
        for m in mounted_roots {
            let mt = m.trim();
            if !mt.is_empty() {
                roots.push(normalize_path_for_compare(Path::new(mt)));
                if let Ok(c) = std::fs::canonicalize(mt) {
                    roots.push(normalize_path_for_compare(&c));
                }
            }
        }
        if roots.is_empty() {
            return 0;
        }
        let matching: Vec<PtySession> = {
            let Ok(mut map) = self.sessions.lock() else {
                return 0;
            };
            let ids: Vec<String> = map
                .iter()
                .filter(|(_, sess)| {
                    roots.iter().any(|r| {
                        abliterated_platform::path_starts_with_platform(&sess.cwd_canon, r)
                    })
                })
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(s) = map.remove(&id) {
                    out.push(s);
                }
            }
            out
        };
        let count = matching.len();
        for s in matching {
            terminate_session(s);
        }
        count
    }

    pub fn kill_all(&self) {
        let drained: Vec<PtySession> = match self.sessions.lock() {
            Ok(mut map) => map.drain().map(|(_, s)| s).collect(),
            Err(poisoned) => poisoned.into_inner().drain().map(|(_, s)| s).collect(),
        };
        if drained.is_empty() {
            return;
        }
        // Close all PTY handles and signal/kill every child in parallel first,
        // then reap all children under one shared 500 ms deadline so shutdown never stalls up to 12s.
        let mut children: Vec<Box<dyn Child + Send + Sync>> = Vec::with_capacity(drained.len());
        for mut session in drained {
            drop(session.writer);
            drop(session.master);
            signal_kill_child(&mut session.child);
            children.push(session.child);
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        while !children.is_empty() && Instant::now() < deadline {
            children.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
            if !children.is_empty() {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

impl Drop for PtyManager {
    fn drop(&mut self) {
        self.kill_all();
    }
}

fn signal_kill_child(child: &mut Box<dyn Child + Send + Sync>) {
    #[cfg(unix)]
    if let Some(pid) = child.process_id() {
        if pid > 0 && pid <= i32::MAX as u32 {
            // SAFETY: PTY shells are session/process-group leaders; signal -pid to clean up backgrounded children.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGHUP);
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
    #[cfg(windows)]
    if let Some(pid) = child.process_id() {
        if pid > 0 {
            if let Some(taskkill) = resolve_in_path("taskkill.exe") {
                let mut tk = std::process::Command::new(taskkill);
                abliterated_platform::configure_no_window_std(&mut tk);
                let _ = tk
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
    }
    let _ = child.kill();
}

fn kill_and_reap_child(child: &mut Box<dyn Child + Send + Sync>) {
    signal_kill_child(child);
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn terminate_session(mut session: PtySession) {
    // Close writer & master handles first so shells waiting on EOF exit cleanly before/during kill.
    drop(session.writer);
    drop(session.master);
    kill_and_reap_child(&mut session.child);
}

/// Decodes streaming PTY output while carrying incomplete trailing multi-byte UTF-8 sequences
/// across read boundaries so emoji, box-drawing, and CJK characters are never corrupted into U+FFFD.
fn decode_utf8_stream_chunk(carry: &mut Vec<u8>, incoming: &[u8]) -> String {
    carry.extend_from_slice(incoming);
    let mut out = String::new();
    let mut cursor = 0usize;

    while cursor < carry.len() {
        match std::str::from_utf8(&carry[cursor..]) {
            Ok(valid) => {
                out.push_str(valid);
                cursor = carry.len();
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    if let Ok(valid) = std::str::from_utf8(&carry[cursor..cursor + valid_len]) {
                        out.push_str(valid);
                    }
                    cursor += valid_len;
                }
                match err.error_len() {
                    Some(bad_len) => {
                        out.push('\u{FFFD}');
                        cursor += bad_len;
                    }
                    None => {
                        // Incomplete trailing UTF-8 sequence — keep in `carry` until next read()
                        break;
                    }
                }
            }
        }
    }

    if cursor > 0 {
        carry.drain(..cursor);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_split_multibyte_utf8_without_corruption() {
        let sample = "├── 🚀 abliterated.tools — 日本語 ✓";
        let bytes = sample.as_bytes();
        let mut carry = Vec::new();
        let mut rebuilt = String::new();
        // Feed 1 byte at a time to stress every possible multi-byte boundary
        for b in bytes.chunks(1) {
            rebuilt.push_str(&decode_utf8_stream_chunk(&mut carry, b));
        }
        assert!(carry.is_empty());
        assert_eq!(rebuilt, sample);
        assert!(!rebuilt.contains('\u{FFFD}'));
    }
}
