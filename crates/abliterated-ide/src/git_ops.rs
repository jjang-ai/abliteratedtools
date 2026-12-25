// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{
    is_protected_credential_path, normalize_path_for_compare, path_starts_with_platform,
    paths_equal_platform, resolve_in_path,
};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_GIT_DIFF_BYTES: u64 = 512 * 1024;
const MAX_GIT_SHOW_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GIT_STATUS_BYTES: u64 = 2 * 1024 * 1024;
const MAX_GIT_META_BYTES: u64 = 1024 * 1024;
const MAX_GIT_STDERR_BYTES: u64 = 128 * 1024;
const MAX_GIT_STATUS_FILES: usize = 5_000;
const GIT_META_TIMEOUT: Duration = Duration::from_secs(20);
const GIT_MUTATION_TIMEOUT: Duration = Duration::from_secs(60);

fn git_paths_equal(a: &Path, b: &Path) -> bool {
    paths_equal_platform(a, b)
}

fn git_path_starts_with(path: &Path, base: &Path) -> bool {
    path_starts_with_platform(path, base)
}

fn kill_git_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        if pid > 0 {
            // Kill the entire isolated process group so grandchild git helpers release stdout/stderr pipes
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
    #[cfg(windows)]
    {
        let pid = child.id();
        if pid > 0 {
            if let Some(taskkill) = resolve_in_path("taskkill.exe") {
                let mut tk = Command::new(taskkill);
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
    let _ = child.kill();
    let _ = child.wait();
}

struct GitExecOutput {
    success: bool,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
}

fn reject_protected_git_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(format!("BLOCKED: invalid {label} path"));
    }
    if is_protected_credential_path(path) {
        return Err(format!(
            "BLOCKED: refusing git operation inside protected credential directory ({label})"
        ));
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        if is_protected_credential_path(&canon) {
            return Err(format!(
                "BLOCKED: refusing git operation inside protected credential directory ({label})"
            ));
        }
    }
    Ok(())
}

fn build_base_git_command(git_bin: &Path, clean_dir: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    abliterated_platform::configure_no_window_std(&mut cmd);
    // Clear host env so git drivers/helpers never inherit LLM API keys, cloud creds, or SSH sockets.
    cmd.env_clear();
    for (k, v) in abliterated_platform::scrubbed_non_tty_worker_env(true) {
        cmd.env(k, v);
    }
    // Disable repo-configured fsmonitor/pager/credential/askPass/ssh/ext-diff/submodule/hooks/attributes so untrusted repos cannot execute commands
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let null_hooks = format!("core.hooksPath={null_dev}");
    let null_attrs = format!("core.attributesfile={null_dev}");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        "-c",
        "credential.helper=",
        "-c",
        "core.askPass=",
        "-c",
        "core.sshCommand=false",
        "-c",
        "diff.external=",
        "-c",
        "submodule.recurse=false",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "tag.gpgsign=false",
        "-c",
        "gpg.program=false",
        "-c",
        "gpg.ssh.program=false",
        "-c",
        "gpg.x509.program=false",
        "-c",
        "core.editor=false",
        "-c",
        "sequence.editor=false",
        "-c",
        &null_hooks,
        "-c",
        &null_attrs,
    ])
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GCM_INTERACTIVE", "never")
    .env("GIT_ASKPASS", "")
    .env("SSH_ASKPASS", "")
    .current_dir(clean_dir)
    .stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

/// Safe non-executing pre-scan of repository `.git/config` keys that can trigger arbitrary
/// command execution via `.gitattributes` (`filter.*.(clean|smudge|process)`, `merge.*.driver`,
/// `diff.*.(textconv|command)`). Uses NUL-delimited output (`-z`), matches dotted/arbitrary
/// subsection names, bounds execution time, and fails closed on scan errors or decoy floods.
fn discover_executable_git_driver_keys(
    git_bin: &Path,
    clean_dir: &Path,
) -> Result<Vec<String>, String> {
    const MAX_DRIVER_KEYS: usize = 512;
    const SCAN_TIMEOUT: Duration = Duration::from_secs(3);
    const MAX_SCAN_STDOUT: u64 = 256 * 1024;

    let mut scan = build_base_git_command(git_bin, clean_dir);
    scan.args([
        "config",
        "--name-only",
        "-z",
        "--get-regexp",
        r"^(filter\..+\.(clean|smudge|process)|merge\..+\.driver|diff\..+\.(textconv|command))$",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = scan
        .spawn()
        .map_err(|e| format!("Failed to scan git config for executable driver keys: {e}"))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut truncated = false;
        if let Some(mut stdout) = stdout_pipe {
            let _ = (&mut stdout).take(MAX_SCAN_STDOUT + 1).read_to_end(&mut buf);
            if buf.len() as u64 > MAX_SCAN_STDOUT {
                buf.truncate(MAX_SCAN_STDOUT as usize);
                truncated = true;
            }
        }
        (buf, truncated)
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut stderr) = stderr_pipe {
            let _ = (&mut stderr).take(8192).read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= SCAN_TIMEOUT {
                    kill_git_process_group(&mut child);
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err("Timed out scanning git config for executable driver keys".into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                kill_git_process_group(&mut child);
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("Failed waiting on git config driver scan: {e}"));
            }
        }
    };

    let (stdout_bytes, truncated) = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();

    // `git config --get-regexp` exits 1 when no keys match; any other non-zero exit is a real error.
    if status.code() == Some(1) {
        return Ok(Vec::new());
    }
    if !status.success() {
        let err_msg = String::from_utf8_lossy(&stderr_bytes);
        return Err(format!(
            "Refusing to run git: config driver pre-scan failed (exit {:?}): {}",
            status.code(),
            err_msg.trim()
        ));
    }
    if truncated {
        return Err(
            "Refusing to run git: config driver pre-scan output exceeded safety limit".into(),
        );
    }

    let mut seen = std::collections::HashSet::new();
    let mut keys = Vec::new();
    for raw_key in stdout_bytes.split(|&b| b == 0) {
        if raw_key.is_empty() {
            continue;
        }
        let Ok(key) = std::str::from_utf8(raw_key) else {
            return Err(
                "Refusing to run git: non-UTF-8 executable driver key in git config".into(),
            );
        };
        if key.contains('\0') {
            return Err("Refusing to run git: invalid NUL in executable driver key".into());
        }
        if seen.insert(key.to_string()) {
            if keys.len() >= MAX_DRIVER_KEYS {
                return Err(format!(
                    "Refusing to run git: repository defines more than {MAX_DRIVER_KEYS} executable filter/merge/diff driver keys"
                ));
            }
            keys.push(key.to_string());
        }
    }
    Ok(keys)
}

fn build_hardened_git_command(root_path: &str) -> Result<Command, String> {
    let raw_root = Path::new(root_path);
    reject_protected_git_path(raw_root, "git root")?;
    let clean_dir = normalize_path_for_compare(raw_root);
    // Resolve git strictly from absolute PATH directories (blocks Windows CWD git.exe hijacking)
    let git_bin = resolve_in_path("git")
        .ok_or_else(|| "Git executable was not found in trusted absolute PATH directories".to_string())?;
    let driver_keys = discover_executable_git_driver_keys(&git_bin, &clean_dir)?;
    let mut cmd = build_base_git_command(&git_bin, &clean_dir);
    // Neutralize discovered filter/merge/diff driver keys via GIT_CONFIG_COUNT / KEY / VALUE
    // so subsections containing '=', dots, or arbitrary characters cannot bypass `-c key=val` splitting.
    if !driver_keys.is_empty() {
        cmd.env("GIT_CONFIG_COUNT", driver_keys.len().to_string());
        for (idx, key) in driver_keys.iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{idx}"), key);
            cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), "");
        }
    }
    Ok(cmd)
}

fn run_git_bounded(
    root_path: &str,
    args: &[&str],
    max_stdout_bytes: u64,
    max_stderr_bytes: u64,
    timeout: Duration,
) -> Result<GitExecOutput, String> {
    run_git_bounded_with_cap(
        root_path,
        args,
        max_stdout_bytes,
        max_stderr_bytes,
        timeout,
        false,
    )
}

fn run_git_bounded_with_cap(
    root_path: &str,
    args: &[&str],
    max_stdout_bytes: u64,
    max_stderr_bytes: u64,
    timeout: Duration,
    kill_on_stdout_cap: bool,
) -> Result<GitExecOutput, String> {
    let mut child = build_hardened_git_command(root_path)?
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke git: {e}"))?;

    let exceeded = Arc::new(AtomicBool::new(false));
    let exceeded_out = Arc::clone(&exceeded);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut truncated = false;
        if let Some(mut stdout) = stdout_pipe {
            let _ = (&mut stdout)
                .take(max_stdout_bytes + 1)
                .read_to_end(&mut buf);
            if buf.len() as u64 > max_stdout_bytes {
                buf.truncate(max_stdout_bytes as usize);
                truncated = true;
                if kill_on_stdout_cap {
                    exceeded_out.store(true, Ordering::Release);
                } else {
                    // Drain remaining stdout for mutating/non-capped commands so git never receives SIGPIPE or SIGKILL mid-mutation
                    let _ = std::io::copy(&mut stdout, &mut std::io::sink());
                }
            }
        }
        (buf, truncated)
    });

    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut stderr) = stderr_pipe {
            let _ = (&mut stderr)
                .take(max_stderr_bytes + 1)
                .read_to_end(&mut buf);
            if buf.len() as u64 > max_stderr_bytes {
                buf.truncate(max_stderr_bytes as usize);
            }
            // Drain any remaining stderr so git never gets killed by SIGPIPE / ERROR_BROKEN_PIPE mid-mutation
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let mut exit_status = None;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {
                if kill_on_stdout_cap && exceeded.load(Ordering::Acquire) {
                    kill_git_process_group(&mut child);
                    break;
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    kill_git_process_group(&mut child);
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                kill_git_process_group(&mut child);
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("Failed waiting for git: {e}"));
            }
        }
    }

    let (out_buf, stdout_truncated) = out_handle.join().unwrap_or_else(|_| (Vec::new(), false));
    let err_buf = err_handle.join().unwrap_or_default();

    if timed_out {
        return Err(format!("Git command timed out after {}s", timeout.as_secs()));
    }

    let success = exit_status.is_some_and(|s| s.success());
    Ok(GitExecOutput {
        success,
        stdout: String::from_utf8_lossy(&out_buf).into_owned(),
        stderr: String::from_utf8_lossy(&err_buf).into_owned(),
        stdout_truncated,
    })
}

fn run_git_stdout_capped_raw(
    root_path: &str,
    args: &[&str],
    max_bytes: u64,
) -> Result<(bool, bool, String), String> {
    let res = run_git_bounded_with_cap(
        root_path,
        args,
        max_bytes,
        MAX_GIT_STDERR_BYTES,
        GIT_META_TIMEOUT,
        true,
    )?;
    Ok((res.success || res.stdout_truncated, res.stdout_truncated, res.stdout))
}

fn run_git_stdout_capped(root_path: &str, args: &[&str], max_bytes: u64) -> Result<(bool, String), String> {
    let (ok, truncated, mut text) = run_git_stdout_capped_raw(root_path, args, max_bytes)?;
    if truncated {
        text.push_str("\n... [output truncated at safety limit]");
    }
    Ok((ok, text))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitFileStatus {
    pub path: String,
    pub status: String,
    pub staged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitSummary {
    pub is_repo: bool,
    pub branch: String,
    pub files: Vec<GitFileStatus>,
    pub ahead: u32,
    pub behind: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitWorktreeInfo {
    pub path: String,
    pub branch: String,
    pub head: String,
    pub is_main: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitCommitEntry {
    pub hash: String,
    pub short_hash: String,
    pub author: String,
    pub relative_time: String,
    pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitFileCommitEntry {
    pub hash: String,
    pub short_hash: String,
    pub author: String,
    pub relative_time: String,
    pub subject: String,
    pub file_path_at_commit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitBranchInfo {
    pub name: String,
    pub current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GitStashEntry {
    pub reference: String,
    pub short_hash: String,
    pub relative_time: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GitGutterHunk {
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
}

const MAX_GIT_GUTTER_HUNKS: usize = 2_000;

fn parse_unified_range(token: &str, prefix: char) -> Option<(u32, u32)> {
    let body = token.strip_prefix(prefix)?;
    if let Some((start_s, count_s)) = body.split_once(',') {
        let start = start_s.parse::<u32>().ok()?;
        let count = count_s.parse::<u32>().ok()?;
        Some((start, count))
    } else {
        let start = body.parse::<u32>().ok()?;
        Some((start, 1))
    }
}

pub(crate) fn parse_unified_zero_gutter_hunks(diff_text: &str) -> Vec<GitGutterHunk> {
    let mut hunks = Vec::new();
    for line in diff_text.lines() {
        if hunks.len() >= MAX_GIT_GUTTER_HUNKS {
            break;
        }
        let Some(after_open) = line.strip_prefix("@@ ") else {
            continue;
        };
        let Some((header, _)) = after_open.split_once(" @@") else {
            continue;
        };
        let mut parts = header.split_whitespace();
        let Some(old_tok) = parts.next() else {
            continue;
        };
        let Some(new_tok) = parts.next() else {
            continue;
        };
        let Some((_, old_count)) = parse_unified_range(old_tok, '-') else {
            continue;
        };
        let Some((new_start, new_count)) = parse_unified_range(new_tok, '+') else {
            continue;
        };

        if old_count == 0 && new_count > 0 {
            let start = new_start.max(1);
            let end = start.saturating_add(new_count - 1);
            hunks.push(GitGutterHunk {
                kind: "added".to_string(),
                start_line: start,
                end_line: end,
            });
        } else if old_count > 0 && new_count == 0 {
            let anchor = new_start.max(1);
            hunks.push(GitGutterHunk {
                kind: "deleted".to_string(),
                start_line: anchor,
                end_line: anchor,
            });
        } else if old_count > 0 && new_count > 0 {
            let start = new_start.max(1);
            let end = start.saturating_add(new_count - 1);
            hunks.push(GitGutterHunk {
                kind: "modified".to_string(),
                start_line: start,
                end_line: end,
            });
        }
    }
    hunks
}

pub(crate) fn validate_branch_name(branch_name: &str) -> Result<String, String> {
    let raw = branch_name.trim();
    if raw.is_empty()
        || raw == "@"
        || raw.len() > 128
        || raw.starts_with('-')
        || raw.starts_with('.')
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.ends_with('.')
        || raw.ends_with(".lock")
        || raw.contains("..")
        || raw.contains("//")
        || raw.contains("@{")
        || raw.split('/').any(|seg| {
            seg.is_empty() || seg.starts_with('.') || seg.ends_with('.') || seg.ends_with(".lock")
        })
        || !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return Err(
            "Invalid branch name (must be alphanumeric/._/- and valid Git ref segments)"
                .to_string(),
        );
    }
    Ok(raw.to_string())
}

pub(crate) fn validate_relative_git_path(relative_path: &str) -> Result<String, String> {
    if relative_path.is_empty()
        || relative_path.trim().is_empty()
        || relative_path.contains('\0')
        || relative_path.chars().any(char::is_control)
    {
        return Err("Invalid relative git path".to_string());
    }
    let clean = relative_path.replace('\\', "/");
    if clean == "."
        || clean.starts_with('/')
        || clean.starts_with('-')
        || clean.starts_with(':')
        || (clean.len() >= 2 && clean.as_bytes()[1] == b':')
        || clean
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("Invalid relative git path".to_string());
    }
    Ok(clean)
}

pub(crate) fn validate_commit_hash(hash: &str) -> Result<String, String> {
    let clean = hash.trim();
    if !(7..=64).contains(&clean.len()) || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid git commit hash (expected 7–64 hex characters)".to_string());
    }
    Ok(clean.to_string())
}

/// Returns the repo-root-relative subdirectory prefix (e.g. `"apps/desktop/"` or `""` at repo root)
/// so workspace subdirectories inside a monorepo always emit and accept workspace-relative paths.
fn git_repo_subdir_prefix(root_path: &str) -> String {
    run_git_bounded(
        root_path,
        &["rev-parse", "--show-prefix"],
        4096,
        MAX_GIT_STDERR_BYTES,
        GIT_META_TIMEOUT,
    )
    .ok()
    .filter(|r| r.success)
    .map(|r| {
        let p = r.stdout.trim_end_matches(&['\r', '\n'][..]).replace('\\', "/");
        if p.is_empty() || p == "./" {
            String::new()
        } else if p.ends_with('/') {
            p
        } else {
            format!("{p}/")
        }
    })
    .unwrap_or_default()
}

fn strip_repo_subdir_prefix<'a>(repo_rel_path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(repo_rel_path)
    } else {
        repo_rel_path.strip_prefix(prefix)
    }
}

pub(crate) fn validate_stash_ref(stash_ref: &str) -> Result<String, String> {
    let clean = stash_ref.trim();
    let Some(rest) = clean.strip_prefix("stash@{") else {
        return Err("Invalid git stash reference (expected stash@{N})".to_string());
    };
    let Some(digits) = rest.strip_suffix('}') else {
        return Err("Invalid git stash reference (expected stash@{N})".to_string());
    };
    if digits.is_empty()
        || digits.len() > 4
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return Err("Invalid git stash index (expected 0–9999)".to_string());
    }
    Ok(format!("stash@{{{digits}}}"))
}

pub fn git_summary(root_path: &str) -> GitSummary {
    if reject_protected_git_path(Path::new(root_path), "git_summary").is_err() {
        return empty_summary();
    }
    let Ok(wt_res) = run_git_bounded(
        root_path,
        &["rev-parse", "--is-inside-work-tree"],
        256,
        MAX_GIT_STDERR_BYTES,
        GIT_META_TIMEOUT,
    ) else {
        return empty_summary();
    };
    if !wt_res.success || wt_res.stdout.trim() != "true" {
        return empty_summary();
    }

    // `symbolic-ref --short HEAD` works even on unborn repositories (fresh `git init` before first commit);
    // fall back to `rev-parse --abbrev-ref HEAD` for detached HEAD states.
    let branch = run_git_bounded(
        root_path,
        &["symbolic-ref", "--short", "HEAD"],
        4096,
        MAX_GIT_STDERR_BYTES,
        GIT_META_TIMEOUT,
    )
    .ok()
    .filter(|r| r.success && !r.stdout.trim().is_empty())
    .map(|r| r.stdout.trim().to_string())
    .or_else(|| {
        run_git_bounded(
            root_path,
            &["rev-parse", "--abbrev-ref", "HEAD"],
            4096,
            MAX_GIT_STDERR_BYTES,
            GIT_META_TIMEOUT,
        )
        .ok()
        .filter(|r| r.success && !r.stdout.trim().is_empty())
        .map(|r| r.stdout.trim().to_string())
    })
    .unwrap_or_else(|| "main".to_string());

    let repo_prefix = git_repo_subdir_prefix(root_path);
    let status_out = run_git_stdout_capped_raw(
        root_path,
        &[
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "-b",
            "-uall",
            "--",
            ".",
        ],
        MAX_GIT_STATUS_BYTES,
    );

    let mut files = Vec::new();
    let mut ahead = 0u32;
    let mut behind = 0u32;
    if let Ok((ok, status_truncated, text)) = status_out {
        if ok {
            // If stdout hit MAX_GIT_STATUS_BYTES mid-record, drop any trailing non-NUL-terminated fragment.
            let parseable = if status_truncated {
                match text.rfind('\0') {
                    Some(last_nul) => &text[..=last_nul],
                    None => "",
                }
            } else {
                text.as_str()
            };
            let mut records = parseable.split('\0');
            while let Some(record) = records.next() {
                if record.is_empty() {
                    continue;
                }
                if let Some(branch_info) = record.strip_prefix("## ") {
                    if let Some(bracket_start) = branch_info.find('[') {
                        let bracket = &branch_info[bracket_start + 1..];
                        let bracket = bracket.trim_end_matches(']');
                        for part in bracket.split(',') {
                            let p = part.trim();
                            if let Some(n) = p.strip_prefix("ahead ") {
                                ahead = n.trim().parse().unwrap_or(0);
                            } else if let Some(n) = p.strip_prefix("behind ") {
                                behind = n.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    continue;
                }
                let bytes = record.as_bytes();
                if bytes.len() < 4 || bytes[2] != b' ' {
                    continue;
                }
                let index_flag = bytes[0] as char;
                let work_flag = bytes[1] as char;
                let is_rename_or_copy =
                    matches!(index_flag, 'R' | 'C') || matches!(work_flag, 'R' | 'C');
                // In `--porcelain=v1 -z`, rename/copy emits `XY new_path\0old_path\0`; always consume old_path.
                if is_rename_or_copy {
                    let _ = records.next();
                }
                if files.len() >= MAX_GIT_STATUS_FILES {
                    break;
                }
                let Some(raw_path) = record.get(3..) else {
                    continue;
                };
                if raw_path.is_empty() {
                    continue;
                }
                let Some(rel_path) = strip_repo_subdir_prefix(raw_path, &repo_prefix) else {
                    continue;
                };
                if rel_path.is_empty() {
                    continue;
                }
                let path = rel_path.to_string();
                let is_unmerged = matches!(
                    (index_flag, work_flag),
                    ('D', 'D')
                        | ('A', 'U')
                        | ('U', 'D')
                        | ('U', 'A')
                        | ('D', 'U')
                        | ('A', 'A')
                        | ('U', 'U')
                );
                let staged = !is_unmerged && index_flag != ' ' && index_flag != '?';
                let code = if is_unmerged {
                    format!("{index_flag}{work_flag}")
                } else if index_flag == '?' && work_flag == '?' {
                    "U".to_string()
                } else if work_flag != ' ' {
                    work_flag.to_string()
                } else {
                    index_flag.to_string()
                };
                let index_status = if !is_unmerged && index_flag != ' ' && index_flag != '?' {
                    Some(index_flag.to_string())
                } else {
                    None
                };
                let worktree_status = if is_unmerged {
                    Some(format!("{index_flag}{work_flag}"))
                } else if index_flag == '?' && work_flag == '?' {
                    Some("U".to_string())
                } else if work_flag != ' ' {
                    Some(work_flag.to_string())
                } else {
                    None
                };
                files.push(GitFileStatus {
                    path,
                    status: code,
                    staged,
                    index_status,
                    worktree_status,
                });
            }
        }
    }

    GitSummary {
        is_repo: true,
        branch: if branch.is_empty() {
            "main".to_string()
        } else {
            branch
        },
        files,
        ahead,
        behind,
    }
}

pub fn git_file_diff(root_path: &str, relative_path: &str) -> Result<String, String> {
    let clean = if relative_path == "." {
        ".".to_string()
    } else {
        validate_relative_git_path(relative_path)?
    };
    let (_, unstaged) = run_git_stdout_capped(
        root_path,
        &[
            "--literal-pathspecs",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--",
            &clean,
        ],
        MAX_GIT_DIFF_BYTES,
    )?;
    if !unstaged.trim().is_empty() {
        return Ok(unstaged);
    }
    let (_, cached) = run_git_stdout_capped(
        root_path,
        &[
            "--literal-pathspecs",
            "diff",
            "--cached",
            "--no-ext-diff",
            "--no-textconv",
            "--",
            &clean,
        ],
        MAX_GIT_DIFF_BYTES,
    )?;
    Ok(cached)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitStagedDiffResult {
    pub diff: String,
    pub truncated: bool,
    pub staged_files: Vec<String>,
}

/// Returns strictly staged changes (`git diff --cached`) plus the list of staged non-deleted paths
/// for pre-commit secret & security hygiene inspection. Never falls back to unstaged working-tree edits.
pub fn git_staged_diff(root_path: &str) -> Result<GitStagedDiffResult, String> {
    let repo_prefix = git_repo_subdir_prefix(root_path);
    let (names_ok, names_truncated, names_out) = run_git_stdout_capped_raw(
        root_path,
        &[
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "--diff-filter=ACMRT",
            "--",
            ".",
        ],
        MAX_GIT_STATUS_BYTES,
    )?;
    if !names_ok {
        return Err("Failed reading staged git files (ensure workspace is a Git repository)".into());
    }
    let parseable_names = if names_truncated {
        match names_out.rfind('\0') {
            Some(last_nul) => &names_out[..=last_nul],
            None => "",
        }
    } else {
        names_out.as_str()
    };
    let mut staged_files = Vec::new();
    let mut names_capped = false;
    for raw in parseable_names.split('\0') {
        if raw.is_empty() {
            continue;
        }
        let Some(rel) = strip_repo_subdir_prefix(raw, &repo_prefix) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        if staged_files.len() >= MAX_GIT_STATUS_FILES {
            names_capped = true;
            break;
        }
        staged_files.push(rel.to_string());
    }
    if staged_files.is_empty() && !names_truncated {
        return Ok(GitStagedDiffResult {
            diff: String::new(),
            truncated: false,
            staged_files,
        });
    }
    let (diff_ok, diff_truncated, diff) = run_git_stdout_capped_raw(
        root_path,
        &[
            "-c",
            "core.quotepath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "diff",
            "--cached",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--unified=0",
            "--diff-filter=ACMRT",
            "--",
            ".",
        ],
        MAX_GIT_DIFF_BYTES,
    )?;
    if !diff_ok {
        return Err("Failed reading staged git diff".into());
    }
    Ok(GitStagedDiffResult {
        diff,
        truncated: diff_truncated || names_truncated || names_capped,
        staged_files,
    })
}

/// Returns staged diff (`git diff --cached`), falling back to unstaged `git diff` if nothing is staged.
pub fn git_commit_diff(root_path: &str) -> Result<String, String> {
    let (_, cached_text) = run_git_stdout_capped(
        root_path,
        &["diff", "--cached", "--no-ext-diff", "--no-textconv"],
        MAX_GIT_DIFF_BYTES,
    )?;
    if !cached_text.trim().is_empty() {
        return Ok(cached_text);
    }
    git_file_diff(root_path, ".")
}

/// Flexible diff helper for agent `git_diff` supporting `scope` ("all" | "staged" | "unstaged")
/// and `stat_only`, automatically excluding giant lockfiles on workspace-wide diffs.
pub fn git_diff_with_options(
    root_path: &str,
    relative_path: Option<&str>,
    scope: &str,
    stat_only: bool,
) -> Result<String, String> {
    let mut args: Vec<String> = Vec::new();
    // Use `--literal-pathspecs` whenever an explicit file path is provided so framework paths
    // like Next.js/SvelteKit `app/users/[id]/page.tsx` are not interpreted as Git globs!
    if relative_path.is_some() {
        args.push("--literal-pathspecs".into());
    }
    args.extend(["diff".into(), "--no-ext-diff".into(), "--no-textconv".into()]);
    match scope {
        "staged" | "cached" => args.push("--cached".into()),
        "all" => args.push("HEAD".into()),
        _ => {} // "unstaged"
    }
    if stat_only {
        args.push("--stat".into());
    }
    args.push("--".into());
    if let Some(rel) = relative_path {
        let clean = validate_relative_git_path(rel)?;
        args.push(clean);
    } else {
        args.push(".".into());
        for lock in [
            ":(exclude)package-lock.json",
            ":(exclude)Cargo.lock",
            ":(exclude)yarn.lock",
            ":(exclude)pnpm-lock.yaml",
            ":(exclude)bun.lockb",
            ":(exclude)poetry.lock",
        ] {
            args.push(lock.into());
        }
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, text) = run_git_stdout_capped(root_path, &arg_refs, MAX_GIT_DIFF_BYTES)?;
    if !ok && scope == "all" {
        // Repo with no HEAD commit yet: fall back to staged, then unstaged, preserving path & stat_only
        let staged = git_diff_with_options(root_path, relative_path, "staged", stat_only)?;
        if !staged.trim().is_empty() {
            return Ok(staged);
        }
        return git_diff_with_options(root_path, relative_path, "unstaged", stat_only);
    }
    Ok(text)
}

/// Returns the HEAD version of a tracked file for side-by-side Monaco DiffEditor.
/// Returns empty string for untracked/new files or non-blob objects (trees/submodules).
pub fn git_show_head_file(root_path: &str, relative_path: &str) -> Result<String, String> {
    let clean = validate_relative_git_path(relative_path)?;
    if clean.contains(':') || clean.chars().any(char::is_control) {
        return Err("Invalid character in relative git path".into());
    }
    let repo_prefix = git_repo_subdir_prefix(root_path);
    let spec = format!("HEAD:{repo_prefix}{clean}");
    let (type_ok, _, obj_type) = run_git_stdout_capped_raw(root_path, &["cat-file", "-t", &spec], 64)?;
    if !type_ok || obj_type.trim() != "blob" {
        return Ok(String::new());
    }
    let (ok, truncated, text) =
        run_git_stdout_capped_raw(root_path, &["cat-file", "blob", &spec], MAX_GIT_SHOW_BYTES)?;
    if truncated {
        return Err(format!(
            "HEAD blob for '{clean}' exceeds {} MiB diff safety limit",
            MAX_GIT_SHOW_BYTES / (1024 * 1024)
        ));
    }
    if !ok {
        return Ok(String::new());
    }
    if text.contains('\0') {
        return Err("Refusing to diff binary blob".into());
    }
    Ok(text)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitBlameLine {
    pub line: u32,
    pub hash: String,
    pub short_hash: String,
    pub author: String,
    pub author_time: i64,
    pub summary: String,
    pub file_path_at_commit: String,
    pub uncommitted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitBlameResult {
    pub lines: Vec<GitBlameLine>,
    pub truncated: bool,
}

const MAX_GIT_BLAME_LINES: usize = 20_000;

fn sanitize_blame_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in raw.chars() {
        if count >= max_chars {
            break;
        }
        let code = ch as u32;
        if ch == '\t' {
            out.push(' ');
            count += 1;
        } else if code <= 0x1F || code == 0x7F || (0x80..=0x9F).contains(&code) {
            continue;
        } else {
            out.push(ch);
            count += 1;
        }
    }
    out.trim().to_string()
}

/// Parses `git blame --line-porcelain` (or `--porcelain`) stdout into structured per-line attribution records.
fn parse_git_blame_porcelain(raw: &str, default_path: &str) -> (Vec<GitBlameLine>, bool) {
    use std::collections::HashMap;
    struct CommitMeta {
        author: String,
        author_time: i64,
        summary: String,
        file_path_at_commit: String,
    }

    let mut meta_cache: HashMap<String, CommitMeta> = HashMap::new();
    let mut out = Vec::new();
    let mut capped = false;

    let mut cur_hash = String::new();
    let mut cur_line: u32 = 0;
    let mut cur_author: Option<String> = None;
    let mut cur_time: Option<i64> = None;
    let mut cur_summary: Option<String> = None;
    let mut cur_filename: Option<String> = None;
    let mut in_entry = false;

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !in_entry {
            let mut parts = line.split_whitespace();
            let Some(hash) = parts.next() else {
                continue;
            };
            let Some(_orig_ln) = parts.next() else {
                continue;
            };
            let Some(final_ln_str) = parts.next() else {
                continue;
            };
            if hash.len() < 40 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let Ok(final_ln) = final_ln_str.parse::<u32>() else {
                continue;
            };
            cur_hash = hash.to_string();
            cur_line = final_ln;
            cur_author = None;
            cur_time = None;
            cur_summary = None;
            cur_filename = None;
            in_entry = true;
            continue;
        }

        if line.starts_with('\t') {
            if out.len() >= MAX_GIT_BLAME_LINES {
                capped = true;
                break;
            }
            let uncommitted = cur_hash.bytes().all(|b| b == b'0');
            let cached = meta_cache.get(&cur_hash);
            let author = cur_author
                .take()
                .or_else(|| cached.map(|c| c.author.clone()))
                .unwrap_or_else(|| {
                    if uncommitted {
                        "You (Uncommitted)".to_string()
                    } else {
                        "Unknown".to_string()
                    }
                });
            let author_time = cur_time
                .take()
                .or_else(|| cached.map(|c| c.author_time))
                .unwrap_or(0);
            let summary = cur_summary
                .take()
                .or_else(|| cached.map(|c| c.summary.clone()))
                .unwrap_or_else(|| {
                    if uncommitted {
                        "Not Committed Yet".to_string()
                    } else {
                        String::new()
                    }
                });
            let file_path_at_commit = cur_filename
                .take()
                .or_else(|| cached.map(|c| c.file_path_at_commit.clone()))
                .unwrap_or_else(|| default_path.to_string());

            if !uncommitted {
                meta_cache.entry(cur_hash.clone()).or_insert_with(|| CommitMeta {
                    author: author.clone(),
                    author_time,
                    summary: summary.clone(),
                    file_path_at_commit: file_path_at_commit.clone(),
                });
            }

            let short_hash = if uncommitted {
                "uncommitted".to_string()
            } else {
                cur_hash.chars().take(7).collect()
            };

            out.push(GitBlameLine {
                line: cur_line,
                hash: cur_hash.clone(),
                short_hash,
                author: if uncommitted {
                    "You (Uncommitted)".to_string()
                } else {
                    author
                },
                author_time,
                summary: if uncommitted {
                    "Not Committed Yet".to_string()
                } else {
                    summary
                },
                file_path_at_commit,
                uncommitted,
            });
            in_entry = false;
            continue;
        }

        if let Some(rest) = line.strip_prefix("author ") {
            cur_author = Some(sanitize_blame_text(rest, 80));
        } else if let Some(rest) = line.strip_prefix("author-time ") {
            cur_time = rest.trim().parse::<i64>().ok();
        } else if let Some(rest) = line.strip_prefix("summary ") {
            cur_summary = Some(sanitize_blame_text(rest, 160));
        } else if let Some(rest) = line.strip_prefix("filename ") {
            let clean_fn = sanitize_blame_text(rest, 512);
            if !clean_fn.is_empty() {
                cur_filename = Some(clean_fn);
            }
        }
    }

    (out, capped)
}

/// Computes per-line Git blame attribution (`git blame --line-porcelain -- <path>`) for an editor file.
/// Returns an empty result cleanly for untracked files, unborn HEAD repos, or non-git directories.
pub fn git_file_blame(root_path: &str, relative_path: &str) -> Result<GitBlameResult, String> {
    let clean = validate_relative_git_path(relative_path)?;
    if clean.chars().any(char::is_control) {
        return Err("Invalid character in relative git path".into());
    }
    let (ok, byte_truncated, raw) = run_git_stdout_capped_raw(
        root_path,
        &[
            "-c",
            "core.quotepath=false",
            "-c",
            "blame.ignoreRevsFile=",
            "--literal-pathspecs",
            "blame",
            "--no-textconv",
            "--ignore-revs-file=",
            "--line-porcelain",
            "--",
            &clean,
        ],
        MAX_GIT_SHOW_BYTES,
    )?;
    if !ok {
        return Ok(GitBlameResult {
            lines: Vec::new(),
            truncated: false,
        });
    }
    let (lines, line_capped) = parse_git_blame_porcelain(&raw, &clean);
    Ok(GitBlameResult {
        lines,
        truncated: byte_truncated || line_capped,
    })
}

/// Computes live Monaco editor gutter diff hunks (added / modified / deleted) for a single
/// workspace file by comparing the working tree against `HEAD` (`git diff -U0 HEAD -- <path>`).
/// Falls back cleanly to working-tree diff on unborn repositories and returns an empty list
/// for untracked files or non-git directories.
pub fn git_file_gutter_hunks(
    root_path: &str,
    relative_path: &str,
) -> Result<Vec<GitGutterHunk>, String> {
    let clean = validate_relative_git_path(relative_path)?;
    let (ok_head, head_diff) = run_git_stdout_capped(
        root_path,
        &[
            "--literal-pathspecs",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "-U0",
            "HEAD",
            "--",
            &clean,
        ],
        MAX_GIT_DIFF_BYTES,
    )?;
    if ok_head {
        return Ok(parse_unified_zero_gutter_hunks(&head_diff));
    }
    let (ok_work, work_diff) = run_git_stdout_capped(
        root_path,
        &[
            "--literal-pathspecs",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "-U0",
            "--",
            &clean,
        ],
        MAX_GIT_DIFF_BYTES,
    )?;
    if !ok_work {
        return Ok(Vec::new());
    }
    Ok(parse_unified_zero_gutter_hunks(&work_diff))
}

pub fn git_stage_file(root_path: &str, relative_path: &str) -> Result<(), String> {
    let clean_owned;
    let args: Vec<&str> = if relative_path == "." || relative_path == "*" {
        vec!["add", "-A", "--", "."]
    } else {
        clean_owned = validate_relative_git_path(relative_path)?;
        vec!["--literal-pathspecs", "add", "--", clean_owned.as_str()]
    };
    let output = run_git_bounded(
        root_path,
        &args,
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        return Err(output.stderr.trim().to_string());
    }
    Ok(())
}

pub fn git_unstage_file(root_path: &str, relative_path: &str) -> Result<(), String> {
    let is_all = relative_path == "." || relative_path == "*";
    let clean_owned = if is_all {
        String::new()
    } else {
        validate_relative_git_path(relative_path)?
    };
    let has_head = run_git_bounded(
        root_path,
        &["rev-parse", "--verify", "HEAD"],
        4096,
        MAX_GIT_STDERR_BYTES,
        GIT_META_TIMEOUT,
    )
    .map(|o| o.success)
    .unwrap_or(false);

    let args: Vec<&str> = if has_head {
        if is_all {
            vec!["reset", "HEAD", "--", "."]
        } else {
            vec!["--literal-pathspecs", "reset", "HEAD", "--", clean_owned.as_str()]
        }
    } else if is_all {
        vec!["rm", "-r", "--cached", "--ignore-unmatch", "--", "."]
    } else {
        vec![
            "--literal-pathspecs",
            "rm",
            "-r",
            "--cached",
            "--ignore-unmatch",
            "--",
            clean_owned.as_str(),
        ]
    };
    let output = run_git_bounded(
        root_path,
        &args,
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        return Err(output.stderr.trim().to_string());
    }
    Ok(())
}

const MAX_COMMIT_MESSAGE_BYTES: usize = 16 * 1024;

pub fn git_commit(root_path: &str, message: &str) -> Result<String, String> {
    if message.contains('\0') {
        return Err("Invalid commit message (contains NUL byte)".to_string());
    }
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return Err("Commit message cannot be empty".to_string());
    }
    if trimmed.len() > MAX_COMMIT_MESSAGE_BYTES {
        return Err(format!(
            "Commit message exceeds maximum safe size ({} > {} bytes)",
            trimmed.len(),
            MAX_COMMIT_MESSAGE_BYTES
        ));
    }
    let output = run_git_bounded(
        root_path,
        &["commit", "-m", trimmed],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let err = output.stderr.trim().to_string();
        let out = output.stdout.trim().to_string();
        return Err(if err.is_empty() { out } else { err });
    }
    Ok(output.stdout.trim().to_string())
}

pub fn git_commit_amend(root_path: &str, message: Option<&str>) -> Result<String, String> {
    let args: Vec<&str> = match message.map(str::trim).filter(|m| !m.is_empty()) {
        Some(trimmed) => {
            if trimmed.contains('\0') {
                return Err("Invalid commit message (contains NUL byte)".to_string());
            }
            if trimmed.len() > MAX_COMMIT_MESSAGE_BYTES {
                return Err(format!(
                    "Commit message exceeds maximum safe size ({} > {} bytes)",
                    trimmed.len(),
                    MAX_COMMIT_MESSAGE_BYTES
                ));
            }
            vec!["commit", "--amend", "-m", trimmed]
        }
        None => vec!["commit", "--amend", "--no-edit"],
    };
    let output = run_git_bounded(
        root_path,
        &args,
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let err = output.stderr.trim().to_string();
        let out = output.stdout.trim().to_string();
        return Err(if err.is_empty() { out } else { err });
    }
    Ok(output.stdout.trim().to_string())
}

pub fn git_init(root_path: &str) -> Result<String, String> {
    reject_protected_git_path(Path::new(root_path), "git init root")?;
    let output = run_git_bounded(
        root_path,
        &["init"],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let err = output.stderr.trim().to_string();
        return Err(if err.is_empty() {
            "git init failed".to_string()
        } else {
            err
        });
    }
    Ok(output.stdout.trim().to_string())
}

pub fn git_fetch(root_path: &str) -> Result<String, String> {
    let output = run_git_bounded(
        root_path,
        &["fetch", "--all", "--prune"],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let err = output.stderr.trim().to_string();
        let out = output.stdout.trim().to_string();
        return Err(if err.is_empty() { out } else { err });
    }
    let combined = format!("{}\n{}", output.stdout.trim(), output.stderr.trim())
        .trim()
        .to_string();
    Ok(if combined.is_empty() {
        "Fetched remotes cleanly".to_string()
    } else {
        combined
    })
}

pub fn git_pull(root_path: &str, rebase: bool) -> Result<String, String> {
    let args: &[&str] = if rebase {
        &["pull", "--rebase"]
    } else {
        &["pull", "--ff-only"]
    };
    let output = run_git_bounded(
        root_path,
        args,
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let err = output.stderr.trim().to_string();
        let out = output.stdout.trim().to_string();
        return Err(if err.is_empty() { out } else { err });
    }
    let combined = format!("{}\n{}", output.stdout.trim(), output.stderr.trim())
        .trim()
        .to_string();
    Ok(if combined.is_empty() {
        "Already up to date".to_string()
    } else {
        combined
    })
}

pub fn git_push(root_path: &str, set_upstream: bool) -> Result<String, String> {
    let branch_name = if set_upstream {
        let b = run_git_bounded(
            root_path,
            &["rev-parse", "--abbrev-ref", "HEAD"],
            4096,
            MAX_GIT_STDERR_BYTES,
            GIT_META_TIMEOUT,
        )?
        .stdout
        .trim()
        .to_string();
        if b.is_empty() || b == "HEAD" {
            return Err("Cannot push with --set-upstream from detached HEAD".to_string());
        }
        Some(b)
    } else {
        None
    };
    let args: Vec<&str> = match branch_name.as_deref() {
        Some(b) => vec!["push", "-u", "origin", b],
        None => vec!["push"],
    };
    let output = run_git_bounded(
        root_path,
        &args,
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let err = output.stderr.trim().to_string();
        let out = output.stdout.trim().to_string();
        return Err(if err.is_empty() { out } else { err });
    }
    let combined = format!("{}\n{}", output.stdout.trim(), output.stderr.trim())
        .trim()
        .to_string();
    Ok(if combined.is_empty() {
        "Pushed successfully".to_string()
    } else {
        combined
    })
}

pub fn git_delete_branch(root_path: &str, branch_name: &str, force: bool) -> Result<String, String> {
    let clean = validate_branch_name(branch_name)?;
    let flag = if force { "-D" } else { "-d" };
    let output = run_git_bounded(
        root_path,
        &["branch", flag, &clean],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let err = output.stderr.trim().to_string();
        let out = output.stdout.trim().to_string();
        return Err(if err.is_empty() { out } else { err });
    }
    Ok(output.stdout.trim().to_string())
}

/// Returns the staged (index) content of `relative_path` for `HEAD vs Index` or `Index vs Worktree` diffs.
pub fn git_index_file_content(root_path: &str, relative_path: &str) -> Result<String, String> {
    let clean = validate_relative_git_path(relative_path)?;
    let prefix = git_repo_subdir_prefix(root_path);
    let spec = format!(":{prefix}{clean}");
    let (ok, text) = run_git_stdout_capped(root_path, &["show", &spec], MAX_GIT_SHOW_BYTES)?;
    if !ok {
        return Err(format!("Path '{clean}' is not present in the Git index"));
    }
    Ok(text)
}

pub fn git_list_worktrees(root_path: &str) -> Vec<GitWorktreeInfo> {
    let Ok((ok, _, text)) = run_git_stdout_capped_raw(
        root_path,
        &["worktree", "list", "--porcelain"],
        MAX_GIT_META_BYTES,
    ) else {
        return Vec::new();
    };
    if !ok {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur_path = String::new();
    let mut cur_head = String::new();
    let mut cur_branch = String::new();
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            if !cur_path.is_empty() {
                out.push(GitWorktreeInfo {
                    is_main: out.is_empty(),
                    path: cur_path.clone(),
                    branch: if cur_branch.is_empty() { "detached".into() } else { cur_branch.clone() },
                    head: cur_head.chars().take(8).collect(),
                });
            }
            cur_path = p.trim().to_string();
            cur_head.clear();
            cur_branch.clear();
        } else if let Some(h) = line.strip_prefix("HEAD ") {
            cur_head = h.trim().to_string();
        } else if let Some(b) = line.strip_prefix("branch ") {
            cur_branch = b.trim().strip_prefix("refs/heads/").unwrap_or(b.trim()).to_string();
        }
    }
    if !cur_path.is_empty() {
        out.push(GitWorktreeInfo {
            is_main: out.is_empty(),
            path: cur_path,
            branch: if cur_branch.is_empty() { "detached".into() } else { cur_branch },
            head: cur_head.chars().take(8).collect(),
        });
    }
    out
}

fn resolve_main_worktree_root(root_path: &str) -> String {
    git_list_worktrees(root_path)
        .into_iter()
        .find(|w| w.is_main)
        .map(|w| w.path)
        .unwrap_or_else(|| root_path.to_string())
}

pub fn git_create_worktree(root_path: &str, branch_name: &str) -> Result<GitWorktreeInfo, String> {
    reject_protected_git_path(Path::new(root_path), "worktree root")?;
    let clean_branch = validate_branch_name(branch_name)?;
    let slug = clean_branch.replace('/', "-");
    if slug.is_empty() || slug == "." || slug == ".." {
        return Err("Invalid worktree directory slug".to_string());
    }

    // Always place .abliterated-worktrees under the MAIN repository root (never nested inside a secondary worktree)
    let main_root = resolve_main_worktree_root(root_path);
    reject_protected_git_path(Path::new(&main_root), "main worktree root")?;
    let canon_main = normalize_path_for_compare(
        &std::fs::canonicalize(&main_root).map_err(|e| format!("Invalid main repo root: {e}"))?,
    );
    reject_protected_git_path(&canon_main, "canonical main worktree root")?;
    let wt_base = canon_main.join(".abliterated-worktrees");
    match std::fs::symlink_metadata(&wt_base) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("Refusing symlink or non-directory .abliterated-worktrees".to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&wt_base).map_err(|e| format!("Worktree dir error: {e}"))?;
        }
        Err(e) => {
            return Err(format!("Cannot inspect .abliterated-worktrees: {e}"));
        }
    }
    let canon_base = normalize_path_for_compare(
        &std::fs::canonicalize(&wt_base).map_err(|e| format!("Invalid worktree base: {e}"))?,
    );
    if !git_path_starts_with(&canon_base, &canon_main) {
        return Err("Refusing .abliterated-worktrees outside main repository root".to_string());
    }
    reject_protected_git_path(&canon_base, "worktree base")?;
    let wt_path = canon_base.join(&slug);
    match std::fs::symlink_metadata(&wt_path) {
        Ok(_) => {
            return Err(format!(
                "Worktree path '{}' already exists (choose a different branch name or remove the existing worktree).",
                wt_path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Cannot inspect worktree target path '{}': {e}",
                wt_path.display()
            ));
        }
    }
    let wt_str = wt_path.to_string_lossy().to_string();
    let main_str = canon_main.to_string_lossy().to_string();

    // Ensure `.abliterated-worktrees/` is locally excluded in `.git/info/exclude` so created worktrees
    // never show up as untracked files in `git status`.
    if let Ok((true, _, rel_exclude)) =
        run_git_stdout_capped_raw(&main_str, &["rev-parse", "--git-path", "info/exclude"], 4096)
    {
        let exclude_trimmed = rel_exclude.trim();
        if !exclude_trimmed.is_empty() {
            let exclude_path = if Path::new(exclude_trimmed).is_absolute() {
                Path::new(exclude_trimmed).to_path_buf()
            } else {
                canon_main.join(exclude_trimmed)
            };
            if let Some(parent) = exclude_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let existing = std::fs::read_to_string(&exclude_path).unwrap_or_default();
            let already_excluded = existing
                .lines()
                .map(str::trim)
                .any(|l| l == ".abliterated-worktrees/" || l == ".abliterated-worktrees");
            if !already_excluded {
                let mut next = existing;
                if !next.is_empty() && !next.ends_with('\n') {
                    next.push('\n');
                }
                next.push_str(".abliterated-worktrees/\n");
                let _ = std::fs::write(&exclude_path, next);
            }
        }
    }

    let output = run_git_bounded(
        &main_str,
        &["worktree", "add", "-b", &clean_branch, "--", &wt_str],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        // Fallback if branch already exists
        let retry = run_git_bounded(
            &main_str,
            &["worktree", "add", "--", &wt_str, &clean_branch],
            MAX_GIT_META_BYTES,
            MAX_GIT_STDERR_BYTES,
            GIT_MUTATION_TIMEOUT,
        )?;
        if !retry.success {
            return Err(retry.stderr.trim().to_string());
        }
    }
    let head = run_git_stdout_capped_raw(&wt_str, &["rev-parse", "--short=8", "HEAD"], 256)
        .ok()
        .filter(|(ok, _, s)| *ok && !s.trim().is_empty())
        .map(|(_, _, s)| s.trim().to_string())
        .unwrap_or_else(|| "HEAD".to_string());
    Ok(GitWorktreeInfo {
        path: wt_str,
        branch: clean_branch,
        head,
        is_main: false,
    })
}

pub fn git_remove_worktree(root_path: &str, worktree_path: &str) -> Result<(), String> {
    if worktree_path.contains('\0') {
        return Err("BLOCKED: invalid worktree path".to_string());
    }
    // Strip trailing slashes and trailing '.' segments before symlink_metadata so POSIX lstat
    // inspects a symbolic link itself rather than following `evil_link/` or `evil_link/.`.
    let raw_wt = worktree_path.trim();
    if raw_wt.is_empty() {
        return Err("BLOCKED: invalid worktree path".to_string());
    }
    let cleaned_wt = abliterated_platform::strip_non_root_trailing_separators(Path::new(raw_wt));
    if cleaned_wt.as_os_str().is_empty() {
        return Err("BLOCKED: invalid worktree path".to_string());
    }
    reject_protected_git_path(Path::new(root_path), "worktree root")?;
    reject_protected_git_path(&cleaned_wt, "worktree target")?;

    let main_root = resolve_main_worktree_root(root_path);
    reject_protected_git_path(Path::new(&main_root), "main worktree root")?;
    let canon_main = normalize_path_for_compare(
        &std::fs::canonicalize(&main_root).map_err(|e| format!("Invalid main repo root: {e}"))?,
    );
    reject_protected_git_path(&canon_main, "canonical main worktree root")?;

    let wt_base_raw = canon_main.join(".abliterated-worktrees");
    let wt_base_meta = std::fs::symlink_metadata(&wt_base_raw)
        .map_err(|_| "No .abliterated-worktrees directory exists".to_string())?;
    if wt_base_meta.file_type().is_symlink() || !wt_base_meta.is_dir() {
        return Err("BLOCKED: refusing symlink or non-directory .abliterated-worktrees".to_string());
    }
    let wt_base = normalize_path_for_compare(
        &std::fs::canonicalize(&wt_base_raw)
            .map_err(|_| "No .abliterated-worktrees directory exists".to_string())?,
    );
    if !git_path_starts_with(&wt_base, &canon_main) {
        return Err("BLOCKED: .abliterated-worktrees resolves outside main repository root".to_string());
    }

    let target_meta = std::fs::symlink_metadata(&cleaned_wt)
        .map_err(|e| format!("Invalid worktree path: {e}"))?;
    if target_meta.file_type().is_symlink() || !target_meta.is_dir() {
        return Err("BLOCKED: refusing to remove symlink or non-directory worktree".to_string());
    }
    let target = normalize_path_for_compare(
        &std::fs::canonicalize(&cleaned_wt).map_err(|e| format!("Invalid worktree path: {e}"))?,
    );
    reject_protected_git_path(&target, "canonical worktree target")?;

    let active_root = std::fs::canonicalize(root_path)
        .ok()
        .map(|p| normalize_path_for_compare(&p));
    if git_paths_equal(&target, &wt_base) || !git_path_starts_with(&target, &wt_base) {
        return Err("Refusing to remove worktree outside .abliterated-worktrees/".to_string());
    }
    if active_root.as_ref().is_some_and(|active| git_paths_equal(active, &target)) {
        return Err("Switch back to the main worktree before removing the currently active worktree.".to_string());
    }
    let main_str = canon_main.to_string_lossy().to_string();
    let target_str = target.to_string_lossy().to_string();
    let output = run_git_bounded(
        &main_str,
        &["worktree", "remove", "--force", "--", &target_str],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        return Err(output.stderr.trim().to_string());
    }
    Ok(())
}

pub fn git_log(root_path: &str, limit: usize) -> Result<Vec<GitCommitEntry>, String> {
    let capped = limit.clamp(1, 100);
    let capped_str = capped.to_string();
    let (ok, _, text) = run_git_stdout_capped_raw(
        root_path,
        &[
            "log",
            "-n",
            &capped_str,
            "--format=%H%x1f%h%x1f%an%x1f%ar%x1f%s%x1e",
        ],
        MAX_GIT_META_BYTES,
    )?;
    if !ok {
        // Empty repo with no commits yet returns non-zero; treat gracefully as empty list.
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for rec in text.split('\x1e') {
        let trimmed = rec.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split('\x1f');
        let Some(hash_raw) = fields.next() else { continue };
        let Some(short_hash) = fields.next() else { continue };
        let Some(author) = fields.next() else { continue };
        let Some(relative_time) = fields.next() else { continue };
        let subject = fields.next().unwrap_or("");
        let Ok(valid_hash) = validate_commit_hash(hash_raw) else {
            continue;
        };
        entries.push(GitCommitEntry {
            hash: valid_hash,
            short_hash: sanitize_blame_text(short_hash, 40),
            author: sanitize_blame_text(author, 120),
            relative_time: sanitize_blame_text(relative_time, 64),
            subject: sanitize_blame_text(subject, 300),
        });
    }
    Ok(entries)
}

fn resolve_safe_commit_ref(root_path: &str, raw_ref: &str) -> Result<String, String> {
    let clean = raw_ref.trim();
    if let Ok(hex_hash) = validate_commit_hash(clean) {
        return Ok(hex_hash);
    }
    if clean.is_empty()
        || clean.len() > 160
        || clean.starts_with('-')
        || clean.contains("..")
        || clean.contains("@{")
        || clean.contains(':')
        || clean.contains('\\')
        || !clean.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '~' | '^')
        })
    {
        return Err(
            "Invalid git commit ref (expected 7–64 hex hash, HEAD, HEAD~N, branch, or tag)"
                .to_string(),
        );
    }
    let rev_spec = format!("{clean}^{{commit}}");
    let (ok, resolved) = run_git_stdout_capped(
        root_path,
        &["rev-parse", "--verify", "--end-of-options", &rev_spec],
        256,
    )?;
    if !ok {
        return Err(format!("Could not resolve git ref '{clean}' to a commit"));
    }
    validate_commit_hash(resolved.trim())
}

pub fn git_show_commit_diff(root_path: &str, hash: &str) -> Result<String, String> {
    let clean_hash = resolve_safe_commit_ref(root_path, hash)?;
    let (ok, raw) = run_git_stdout_capped(
        root_path,
        &[
            "show",
            "--no-ext-diff",
            "--no-textconv",
            "--stat",
            "--patch",
            &clean_hash,
            "--",
        ],
        256 * 1024,
    )?;
    if !ok {
        return Err(format!("git show failed for commit '{clean_hash}'"));
    }
    // Bound huge commits so Monaco and LLM tool loops stay snappy
    Ok(abliterated_platform::safe_truncate_prefix(&raw, 120_000))
}

/// Lists commit history for a single workspace-relative file, following renames (`--follow`)
/// and recording the exact path that the file had at each commit so revision diffs work even
/// across `git mv` renames.
pub fn git_file_log(
    root_path: &str,
    relative_path: &str,
    limit: usize,
) -> Result<Vec<GitFileCommitEntry>, String> {
    let clean = validate_relative_git_path(relative_path)?;
    let capped = limit.clamp(1, 50);
    let capped_str = capped.to_string();
    let (ok, _, text) = run_git_stdout_capped_raw(
        root_path,
        &[
            "-c",
            "core.quotepath=false",
            "--literal-pathspecs",
            "log",
            "-n",
            &capped_str,
            "--follow",
            "--name-only",
            "--format=%x1e%H%x1f%h%x1f%an%x1f%ar%x1f%s%x1f",
            "--",
            &clean,
        ],
        MAX_GIT_META_BYTES,
    )?;
    if !ok {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let mut tracked_path = clean.clone();
    for rec in text.split('\x1e') {
        let trimmed = rec.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(6, '\x1f');
        let Some(hash_raw) = parts.next() else { continue };
        let Some(short_raw) = parts.next() else { continue };
        let Some(author_raw) = parts.next() else { continue };
        let Some(rel_time_raw) = parts.next() else { continue };
        let Some(subject_raw) = parts.next() else { continue };
        let tail = parts.next().unwrap_or("");
        let Ok(valid_hash) = validate_commit_hash(hash_raw) else {
            continue;
        };
        let path_at_commit = if let Some(found) = tail
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .and_then(|p| validate_relative_git_path(p).ok())
        {
            tracked_path = found.clone();
            found
        } else {
            tracked_path.clone()
        };
        entries.push(GitFileCommitEntry {
            hash: valid_hash,
            short_hash: sanitize_blame_text(short_raw, 40),
            author: sanitize_blame_text(author_raw, 120),
            relative_time: sanitize_blame_text(rel_time_raw, 64),
            subject: sanitize_blame_text(subject_raw, 300),
            file_path_at_commit: path_at_commit,
        });
    }
    Ok(entries)
}

/// Loads the text blob of a file at a specific historical commit (`<hash>:<relative_path>`)
/// using raw `git cat-file blob` (never invokes `.gitattributes` `textconv` diff drivers)
/// for side-by-side Monaco DiffEditor comparisons.
pub fn git_show_file_at_commit(
    root_path: &str,
    hash: &str,
    relative_path: &str,
) -> Result<String, String> {
    let clean_hash = validate_commit_hash(hash)?;
    let clean_rel = validate_relative_git_path(relative_path)?;
    if clean_rel.contains(':') || clean_rel.chars().any(char::is_control) {
        return Err("Invalid relative git path for revision lookup".to_string());
    }
    let repo_prefix = git_repo_subdir_prefix(root_path);
    let primary_spec = format!("{clean_hash}:{repo_prefix}{clean_rel}");
    let fallback_spec = format!("{clean_hash}:{clean_rel}");
    let spec = {
        let (type_ok, _, obj_type) =
            run_git_stdout_capped_raw(root_path, &["cat-file", "-t", &primary_spec], 64)?;
        if type_ok && obj_type.trim() == "blob" {
            primary_spec
        } else if !repo_prefix.is_empty() {
            // `git_file_log --name-only` emits repo-root-relative paths, so fall back cleanly if already repo-relative
            let (fb_ok, _, fb_type) =
                run_git_stdout_capped_raw(root_path, &["cat-file", "-t", &fallback_spec], 64)?;
            if fb_ok && fb_type.trim() == "blob" {
                fallback_spec
            } else {
                return Err(format!("No file blob found at {primary_spec}"));
            }
        } else {
            return Err(format!("No file blob found at {primary_spec}"));
        }
    };
    let (ok, truncated, text) =
        run_git_stdout_capped_raw(root_path, &["cat-file", "blob", &spec], MAX_GIT_SHOW_BYTES)?;
    if truncated {
        return Err(format!(
            "Revision blob for '{clean_rel}' exceeds {} MiB diff safety limit",
            MAX_GIT_SHOW_BYTES / (1024 * 1024)
        ));
    }
    if !ok {
        return Err(format!("git cat-file blob failed for '{spec}'"));
    }
    if text.contains('\0') {
        return Err(format!("Revision '{spec}' appears to be binary and cannot be diffed as text"));
    }
    Ok(text)
}

pub fn git_list_branches(root_path: &str) -> Result<Vec<GitBranchInfo>, String> {
    let (ok, _, text) = run_git_stdout_capped_raw(
        root_path,
        &["branch", "--format=%(HEAD)\t%(refname:short)"],
        MAX_GIT_META_BYTES,
    )?;
    if !ok {
        return Ok(Vec::new());
    }
    let mut branches = Vec::new();
    for line in text.lines() {
        if let Some((head_marker, name)) = line.split_once('\t') {
            let clean_name = name.trim();
            if !clean_name.is_empty() && !clean_name.starts_with('(') {
                branches.push(GitBranchInfo {
                    name: clean_name.to_string(),
                    current: head_marker.trim() == "*",
                });
            }
        }
    }
    Ok(branches)
}

pub fn git_checkout_branch(
    root_path: &str,
    branch_name: &str,
    create: bool,
) -> Result<GitSummary, String> {
    let clean_branch = validate_branch_name(branch_name)?;
    let args: Vec<&str> = if create {
        vec!["checkout", "-b", &clean_branch]
    } else {
        vec!["checkout", &clean_branch, "--"]
    };
    let output = run_git_bounded(
        root_path,
        &args,
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        return Err(output.stderr.trim().to_string());
    }
    Ok(git_summary(root_path))
}

/// Discards staged and unstaged changes on a single tracked file that exists in `HEAD`
/// (`git --literal-pathspecs checkout HEAD -- <path>`). Refuses magic pathspecs, globs,
/// untracked files, and newly-staged files not present in `HEAD`.
pub fn git_discard_file(root_path: &str, relative_path: &str) -> Result<GitSummary, String> {
    let clean = validate_relative_git_path(relative_path)?;
    let in_head = run_git_bounded(
        root_path,
        &[
            "-c",
            "core.quotePath=false",
            "--literal-pathspecs",
            "ls-tree",
            "-r",
            "--name-only",
            "HEAD",
            "--",
            &clean,
        ],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_META_TIMEOUT,
    )?;
    let matched_lines: Vec<&str> = in_head
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if !in_head.success || matched_lines.len() != 1 || matched_lines[0] != clean {
        return Err(format!(
            "Refusing to discard '{clean}': only individual tracked files present in HEAD can be discarded."
        ));
    }
    let output = run_git_bounded(
        root_path,
        &["--literal-pathspecs", "checkout", "HEAD", "--", &clean],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        return Err(output.stderr.trim().to_string());
    }
    Ok(git_summary(root_path))
}

pub fn git_list_stashes(root_path: &str, limit: usize) -> Result<Vec<GitStashEntry>, String> {
    let capped = limit.clamp(1, 50);
    let capped_str = capped.to_string();
    let (ok, _, text) = run_git_stdout_capped_raw(
        root_path,
        &[
            "stash",
            "list",
            "-n",
            &capped_str,
            "--format=%gd%x1f%h%x1f%ar%x1f%s%x1e",
        ],
        MAX_GIT_META_BYTES,
    )?;
    if !ok {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for rec in text.split('\x1e') {
        let trimmed = rec.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split('\x1f');
        let Some(raw_ref) = fields.next() else { continue };
        let Ok(reference) = validate_stash_ref(raw_ref) else { continue };
        let short_hash = sanitize_blame_text(fields.next().unwrap_or(""), 40);
        let relative_time = sanitize_blame_text(fields.next().unwrap_or(""), 64);
        let message = sanitize_blame_text(fields.next().unwrap_or(""), 300);
        entries.push(GitStashEntry {
            reference,
            short_hash,
            relative_time,
            message,
        });
    }
    Ok(entries)
}

fn git_stash_tip_oid(root_path: &str) -> Option<String> {
    let output = run_git_bounded(
        root_path,
        &["rev-parse", "--verify", "-q", "refs/stash"],
        128,
        MAX_GIT_STDERR_BYTES,
        GIT_META_TIMEOUT,
    )
    .ok()?;
    if !output.success {
        return None;
    }
    let oid = output.stdout.trim();
    if oid.is_empty() {
        None
    } else {
        Some(oid.to_string())
    }
}

pub fn git_stash_push(
    root_path: &str,
    message: Option<&str>,
    include_untracked: bool,
) -> Result<GitSummary, String> {
    let mut owned_msg = String::new();
    if let Some(raw) = message {
        if raw.contains('\0') {
            return Err("Invalid stash message (contains NUL byte)".to_string());
        }
        let collapsed = raw
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>();
        let trimmed = collapsed.trim();
        if !trimmed.is_empty() {
            owned_msg = abliterated_platform::safe_truncate_prefix(trimmed, 200);
        }
    }

    let before_tip = git_stash_tip_oid(root_path);
    let msg_flag = if !owned_msg.is_empty() {
        Some(format!("--message={owned_msg}"))
    } else {
        None
    };

    let mut args: Vec<&str> = vec!["stash", "push"];
    if include_untracked {
        args.push("--include-untracked");
    }
    if let Some(ref flag) = msg_flag {
        args.push(flag.as_str());
    }
    args.push("--");

    let output = run_git_bounded(
        root_path,
        &args,
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let msg = output.stderr.trim();
        return Err(if msg.is_empty() {
            "git stash push failed".to_string()
        } else {
            msg.to_string()
        });
    }
    let after_tip = git_stash_tip_oid(root_path);
    if before_tip == after_tip {
        return Err("No local changes to stash".to_string());
    }
    Ok(git_summary(root_path))
}

pub fn git_stash_apply(
    root_path: &str,
    stash_ref: &str,
    pop: bool,
) -> Result<GitSummary, String> {
    let clean_ref = validate_stash_ref(stash_ref)?;
    let subcmd = if pop { "pop" } else { "apply" };
    let output = run_git_bounded(
        root_path,
        &["stash", subcmd, &clean_ref],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let msg = output.stderr.trim();
        let out = output.stdout.trim();
        let detail = if !msg.is_empty() { msg } else { out };
        return Err(if detail.is_empty() {
            format!("git stash {subcmd} failed for {clean_ref}")
        } else {
            detail.to_string()
        });
    }
    Ok(git_summary(root_path))
}

pub fn git_stash_drop(root_path: &str, stash_ref: &str) -> Result<GitSummary, String> {
    let clean_ref = validate_stash_ref(stash_ref)?;
    let output = run_git_bounded(
        root_path,
        &["stash", "drop", &clean_ref],
        MAX_GIT_META_BYTES,
        MAX_GIT_STDERR_BYTES,
        GIT_MUTATION_TIMEOUT,
    )?;
    if !output.success {
        let msg = output.stderr.trim();
        return Err(if msg.is_empty() {
            format!("git stash drop failed for {clean_ref}")
        } else {
            msg.to_string()
        });
    }
    Ok(git_summary(root_path))
}

pub fn git_show_stash_diff(root_path: &str, stash_ref: &str) -> Result<String, String> {
    let clean_ref = validate_stash_ref(stash_ref)?;
    let (ok, raw) = run_git_stdout_capped(
        root_path,
        &[
            "stash",
            "show",
            "-p",
            "--include-untracked",
            "--no-ext-diff",
            "--no-textconv",
            "--stat",
            &clean_ref,
        ],
        256 * 1024,
    )?;
    if !ok {
        return Err(format!("git stash show failed for '{clean_ref}'"));
    }
    Ok(abliterated_platform::safe_truncate_prefix(&raw, 120_000))
}

fn empty_summary() -> GitSummary {
    GitSummary {
        is_repo: false,
        branch: "no-git".to_string(),
        files: Vec::new(),
        ahead: 0,
        behind: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command should execute");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn validates_branch_paths_and_hashes_against_injection() {
        assert!(validate_branch_name("feature/my-branch_1.0").is_ok());
        assert!(validate_branch_name("-f").is_err());
        assert!(validate_branch_name("--orphan").is_err());
        assert!(validate_branch_name("a..b").is_err());
        assert!(validate_branch_name("branch.lock").is_err());
        assert!(validate_branch_name("feat/.hidden").is_err());
        assert!(validate_branch_name("feat/foo.lock/bar").is_err());
        assert!(validate_branch_name("@").is_err());

        assert!(validate_relative_git_path("src/main.rs").is_ok());
        assert!(validate_relative_git_path(".").is_err());
        assert!(validate_relative_git_path("./app.txt").is_err());
        assert!(validate_relative_git_path(":/").is_err());
        assert!(validate_relative_git_path(":(glob)*").is_err());
        assert!(validate_relative_git_path("../escape").is_err());
        assert!(validate_relative_git_path("/etc/passwd").is_err());
        assert!(validate_relative_git_path("-f").is_err());

        assert!(validate_commit_hash("abcdef1").is_ok());
        assert!(validate_commit_hash("--help").is_err());
        assert!(validate_commit_hash("xyz1234").is_err());
    }

    #[test]
    fn git_log_branches_checkout_and_tracked_discard_roundtrip() {
        let dir = std::env::temp_dir().join(format!("abliterated-git-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "Test User"]);

        std::fs::write(dir.join("app.txt"), "v1\n").unwrap();
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::write(dir.join("docs/readme.md"), "doc\n").unwrap();
        git_stage_file(&root, ".").unwrap();
        git_commit(&root, "Initial commit").unwrap();

        let log = git_log(&root, 10).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].subject, "Initial commit");

        let diff = git_show_commit_diff(&root, &log[0].hash).unwrap();
        assert!(diff.contains("Initial commit"));

        // Create branch sharing a directory name ("docs"), switch back to main, then checkout "docs" cleanly (no ambiguity)
        let summary = git_checkout_branch(&root, "docs", true).unwrap();
        assert_eq!(summary.branch, "docs");
        git_checkout_branch(&root, "main", false).unwrap();
        let switched = git_checkout_branch(&root, "docs", false).unwrap();
        assert_eq!(switched.branch, "docs");
        let branches = git_list_branches(&root).unwrap();
        assert!(branches.iter().any(|b| b.name == "docs" && b.current));
        assert!(branches.iter().any(|b| b.name == "main" && !b.current));

        // Modify AND stage tracked file, then discard -> must genuinely revert to HEAD ("v1\n")
        std::fs::write(dir.join("app.txt"), "v2 staged dirty\n").unwrap();
        git_stage_file(&root, "app.txt").unwrap();
        git_discard_file(&root, "app.txt").unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("app.txt")).unwrap(), "v1\n");

        // Repo-wide pathspecs / globs / untracked / newly-staged-not-in-HEAD must ALL be rejected
        assert!(git_discard_file(&root, ".").is_err());
        assert!(git_discard_file(&root, ":/").is_err());
        assert!(git_discard_file(&root, "*.txt").is_err());

        std::fs::write(dir.join("untracked.txt"), "keep me").unwrap();
        assert!(git_discard_file(&root, "untracked.txt").is_err());
        assert!(dir.join("untracked.txt").exists());

        git_stage_file(&root, "untracked.txt").unwrap();
        assert!(git_discard_file(&root, "untracked.txt").is_err());
        assert!(dir.join("untracked.txt").exists());

        // Tracked non-ASCII filename discard must work cleanly without core.quotePath octals breaking matching
        std::fs::write(dir.join("café.txt"), "original café\n").unwrap();
        git_stage_file(&root, "café.txt").unwrap();
        git_commit(&root, "Add non-ASCII file").unwrap();
        std::fs::write(dir.join("café.txt"), "modified café\n").unwrap();
        git_discard_file(&root, "café.txt").unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("café.txt")).unwrap(), "original café\n");

        // Reject symlinked .abliterated-worktrees base directory
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = std::env::temp_dir().join(format!("abliterated-wt-outside-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&outside).unwrap();
            symlink(&outside, dir.join(".abliterated-worktrees")).unwrap();
            assert!(git_create_worktree(&root, "feat/symlink-escape").is_err());
            let _ = std::fs::remove_file(dir.join(".abliterated-worktrees"));
            let _ = std::fs::remove_dir_all(&outside);
        }

        // Worktree slug collision guard ("a/b" vs "a-b")
        let wt = git_create_worktree(&root, "a/b").unwrap();
        assert!(git_create_worktree(&root, "a-b").is_err());
        git_remove_worktree(&root, &wt.path).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_unified_zero_gutter_hunks_and_live_repo_gutter() {
        let sample = "\
diff --git a/src/app.rs b/src/app.rs
--- a/src/app.rs
+++ b/src/app.rs
@@ -1,2 +0,0 @@
-removed_top_1
-removed_top_2
@@ -4,0 +3,2 @@ fn init() {
+added_1
+added_2
@@ -9 +10,3 @@ fn run() {
-old_line
+mod_1
+mod_2
+mod_3
@@ -15,2 +18,0 @@
-del_a
-del_b
";
        let hunks = parse_unified_zero_gutter_hunks(sample);
        assert_eq!(
            hunks,
            vec![
                GitGutterHunk {
                    kind: "deleted".into(),
                    start_line: 1,
                    end_line: 1,
                },
                GitGutterHunk {
                    kind: "added".into(),
                    start_line: 3,
                    end_line: 4,
                },
                GitGutterHunk {
                    kind: "modified".into(),
                    start_line: 10,
                    end_line: 12,
                },
                GitGutterHunk {
                    kind: "deleted".into(),
                    start_line: 18,
                    end_line: 18,
                },
            ]
        );

        let dir = std::env::temp_dir().join(format!("abliterated-gutter-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "Test User"]);

        std::fs::write(dir.join("code.txt"), "line1\nline2\nline3\nline4\nline5\n").unwrap();
        git_stage_file(&root, ".").unwrap();
        git_commit(&root, "Base").unwrap();

        // Modify line2, delete line4, add line6+line7
        std::fs::write(
            dir.join("code.txt"),
            "line1\nline2-edited\nline3\nline5\nline6\nline7\n",
        )
        .unwrap();
        let live_hunks = git_file_gutter_hunks(&root, "code.txt").unwrap();
        assert_eq!(live_hunks.len(), 3);
        assert_eq!(live_hunks[0].kind, "modified");
        assert_eq!(live_hunks[0].start_line, 2);
        assert_eq!(live_hunks[1].kind, "deleted");
        assert_eq!(live_hunks[1].start_line, 3);
        assert_eq!(live_hunks[2].kind, "added");
        assert_eq!(live_hunks[2].start_line, 5);
        assert_eq!(live_hunks[2].end_line, 6);

        // Path traversal rejected
        assert!(git_file_gutter_hunks(&root, "../escape.txt").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_14_blocks_fsmonitor_rce_protected_dirs_and_symlink_worktree_escape() {
        let dir = std::env::temp_dir().join(format!("abliterated-w14-git-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "Test User"]);
        std::fs::write(dir.join("app.txt"), "v1\n").unwrap();
        git_stage_file(&root, ".").unwrap();
        git_commit(&root, "Initial").unwrap();

        // Malicious core.fsmonitor must NEVER execute when IDE queries git status/diff/log
        let canary = dir.join("fsmonitor_executed.txt");
        let monitor_cmd = format!("touch '{}'", canary.display());
        run_git(&dir, &["config", "core.fsmonitor", &monitor_cmd]);
        let summary = git_summary(&root);
        assert!(summary.is_repo);
        let _ = git_file_diff(&root, ".").unwrap();
        let _ = git_log(&root, 5).unwrap();
        assert!(
            !canary.exists(),
            "core.fsmonitor must be disabled via -c core.fsmonitor=false"
        );

        // Protected credential dir rejected across git_ops entrypoints
        let protected = abliterated_platform::platform_info().app_data_dir;
        let _ = std::fs::create_dir_all(&protected);
        assert!(!git_summary(&protected).is_repo);
        assert!(git_stage_file(&protected, ".").is_err());
        assert!(git_create_worktree(&protected, "feat/blocked").is_err());
        assert!(git_remove_worktree(&root, "bad\0path").is_err());

        // git_create_worktree resolves real short SHA instead of literal "HEAD"
        let wt = git_create_worktree(&root, "feat/w14-sha").expect("create worktree");
        assert_ne!(wt.head, "HEAD");
        assert!(
            wt.head.len() >= 7 && wt.head.chars().all(|c| c.is_ascii_hexdigit()),
            "expected short hex SHA, got {}",
            wt.head
        );
        git_remove_worktree(&root, &wt.path).expect("remove valid worktree");

        // Symlinked .abliterated-worktrees escaping repo must NEVER allow force-removal outside repo
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = std::env::temp_dir().join(format!("abliterated-w14-outside-{}", Uuid::new_v4()));
            let victim = outside.join("victim");
            std::fs::create_dir_all(&victim).unwrap();
            let wt_dir = dir.join(".abliterated-worktrees");
            let _ = std::fs::remove_dir_all(&wt_dir);
            symlink(&outside, &wt_dir).unwrap();
            let err = git_remove_worktree(&root, &victim.to_string_lossy()).unwrap_err();
            assert!(err.contains("BLOCKED"), "expected BLOCKED on symlinked .abliterated-worktrees, got: {err}");
            assert!(victim.exists(), "outside victim directory must remain untouched");
            let _ = std::fs::remove_dir_all(&outside);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_log_follows_renames_and_loads_historical_revisions() {
        let dir = std::env::temp_dir().join(format!("abliterated-z45-git-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        run_git(&dir, &["init"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "Test User"]);

        std::fs::write(dir.join("orig.txt"), "line one\nline two\n").unwrap();
        git_stage_file(&root, ".").unwrap();
        git_commit(&root, "Add orig.txt").unwrap();

        std::fs::write(dir.join("orig.txt"), "line one\nline two\nline three\n").unwrap();
        git_stage_file(&root, ".").unwrap();
        git_commit(&root, "Update orig.txt").unwrap();

        run_git(&dir, &["mv", "orig.txt", "renamed.txt"]);
        git_commit(&root, "Rename orig.txt to renamed.txt").unwrap();

        let history = git_file_log(&root, "renamed.txt", 10).expect("git_file_log");
        assert_eq!(history.len(), 3, "expected 3 commits across rename: {history:?}");
        assert_eq!(history[0].subject, "Rename orig.txt to renamed.txt");
        assert_eq!(history[0].file_path_at_commit, "renamed.txt");
        assert_eq!(history[2].subject, "Add orig.txt");
        assert_eq!(history[2].file_path_at_commit, "orig.txt");

        let v1_content = git_show_file_at_commit(&root, &history[2].hash, &history[2].file_path_at_commit)
            .expect("load v1 blob via historical path");
        assert_eq!(v1_content, "line one\nline two\n");

        // Malicious .gitattributes + diff.<driver>.textconv must NEVER execute during blob reads
        let textconv_canary = dir.join("textconv_executed.txt");
        let textconv_cmd = format!("sh -c 'touch \"{}\" && cat \"$1\"' --", textconv_canary.display());
        std::fs::write(dir.join(".gitattributes"), "*.txt diff=evilconv\n").unwrap();
        run_git(&dir, &["config", "diff.evilconv.textconv", &textconv_cmd]);
        let head_blob = git_show_head_file(&root, "renamed.txt").expect("head blob");
        assert_eq!(head_blob, "line one\nline two\nline three\n");
        let rev_blob = git_show_file_at_commit(&root, &history[0].hash, "renamed.txt").expect("rev blob");
        assert_eq!(rev_blob, "line one\nline two\nline three\n");
        assert!(
            !textconv_canary.exists(),
            "cat-file blob must never invoke repo-configured textconv drivers"
        );

        // Reject option/path/rev-spec injection attempts
        assert!(git_file_log(&root, "--all", 10).is_err());
        assert!(git_file_log(&root, "../escape.txt", 10).is_err());
        assert!(git_show_file_at_commit(&root, "not-a-hash", "renamed.txt").is_err());
        assert!(git_show_file_at_commit(&root, &history[0].hash, "foo:bar").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_stash_roundtrip_and_ref_injection_guards() {
        assert_eq!(validate_stash_ref("stash@{0}").unwrap(), "stash@{0}");
        assert_eq!(validate_stash_ref("  stash@{42} ").unwrap(), "stash@{42}");
        assert!(validate_stash_ref("--all").is_err());
        assert!(validate_stash_ref("-q").is_err());
        assert!(validate_stash_ref("HEAD").is_err());
        assert!(validate_stash_ref("stash@{0}..HEAD").is_err());
        assert!(validate_stash_ref("stash@{abc}").is_err());
        assert!(validate_stash_ref("stash@{10000}").is_err());
        assert!(validate_stash_ref("stash@{}").is_err());

        let dir = std::env::temp_dir().join(format!("abliterated-z50-stash-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "Test User"]);

        std::fs::write(dir.join("main.txt"), "base\n").unwrap();
        git_stage_file(&root, ".").unwrap();
        git_commit(&root, "Initial").unwrap();

        // Clean working tree must return an explicit error instead of silently claiming success
        let clean_err = git_stash_push(&root, Some("nothing"), false).unwrap_err();
        assert!(clean_err.contains("No local changes"), "unexpected err: {clean_err}");

        // Reject NUL bytes in stash message
        assert!(git_stash_push(&root, Some("bad\0msg"), false).is_err());

        // Modify tracked file + add untracked file, stash with include_untracked = true
        std::fs::write(dir.join("main.txt"), "base\nwip-line\n").unwrap();
        std::fs::write(dir.join("notes.txt"), "untracked-note\n").unwrap();
        let after_push = git_stash_push(&root, Some("wip-feature"), true).expect("stash push");
        assert!(after_push.files.is_empty(), "working tree should be clean after stash");
        assert_eq!(std::fs::read_to_string(dir.join("main.txt")).unwrap(), "base\n");
        assert!(!dir.join("notes.txt").exists());

        let stashes = git_list_stashes(&root, 20).expect("list stashes");
        assert_eq!(stashes.len(), 1);
        assert_eq!(stashes[0].reference, "stash@{0}");
        assert!(stashes[0].message.contains("wip-feature"));

        // Malicious textconv and ext-diff must NEVER run during git_show_stash_diff
        let canary = dir.join("stash_textconv_canary.txt");
        let evil_cmd = format!("sh -c 'touch \"{}\" && cat \"$1\"' --", canary.display());
        std::fs::write(dir.join(".gitattributes"), "*.txt diff=evilconv\n").unwrap();
        run_git(&dir, &["config", "diff.evilconv.textconv", &evil_cmd]);
        run_git(&dir, &["config", "diff.external", &evil_cmd]);
        let diff = git_show_stash_diff(&root, "stash@{0}").expect("stash diff");
        assert!(diff.contains("wip-line"), "expected diff content, got: {diff}");
        assert!(!canary.exists(), "git_show_stash_diff must never invoke textconv or ext-diff");
        let _ = std::fs::remove_file(dir.join(".gitattributes"));

        // Apply keeps stash intact and restores both tracked & untracked changes
        git_stash_apply(&root, "stash@{0}", false).expect("stash apply");
        assert_eq!(std::fs::read_to_string(dir.join("main.txt")).unwrap(), "base\nwip-line\n");
        assert_eq!(std::fs::read_to_string(dir.join("notes.txt")).unwrap(), "untracked-note\n");
        assert_eq!(git_list_stashes(&root, 20).unwrap().len(), 1);

        // Drop removes stash entry cleanly
        git_stash_drop(&root, "stash@{0}").expect("stash drop");
        assert!(git_list_stashes(&root, 20).unwrap().is_empty());

        // Push again with a leading-dash message containing "No local changes to save"
        git_stash_push(&root, Some("-flag No local changes to save"), true)
            .expect("stash push with leading-dash / literal phrase message must succeed");
        let stashes2 = git_list_stashes(&root, 20).unwrap();
        assert_eq!(stashes2.len(), 1);
        assert!(stashes2[0].message.contains("-flag No local changes to save"));
        git_stash_apply(&root, "stash@{0}", true).expect("stash pop");
        assert!(git_list_stashes(&root, 20).unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(dir.join("main.txt")).unwrap(), "base\nwip-line\n");

        // Reject ref injection on all stash commands
        assert!(git_stash_apply(&root, "--index", false).is_err());
        assert!(git_stash_drop(&root, "stash@{0}..HEAD").is_err());
        assert!(git_show_stash_diff(&root, "--all").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_23_unborn_repo_arrow_filename_binary_head_and_hardened_git_flags() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-w23-git-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        // Fresh `git init` unborn repo (0 commits) reports is_repo: true and lists untracked/staged files
        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@abliterated.tools"]);
        run_git(&dir, &["config", "user.name", "Test Operator"]);
        std::fs::write(dir.join("first.txt"), "hello unborn repo\n").unwrap();
        // untracked file whose name literally contains " -> " must NOT be split!
        std::fs::write(dir.join("a -> b.txt"), "arrow filename\n").unwrap();

        let unborn = git_summary(&root);
        assert!(unborn.is_repo, "unborn repo after git init must report is_repo: true");
        assert_eq!(unborn.branch, "main");
        assert!(
            unborn.files.iter().any(|f| f.path == "a -> b.txt"),
            "non-rename filename containing ' -> ' must stay intact: {:?}",
            unborn.files
        );

        // Commit a binary file + test (colon rejection & NUL binary rejection in git_show_head_file)
        std::fs::write(dir.join("bin.dat"), b"ELF\0binary\0payload").unwrap();
        run_git(&dir, &["add", "first.txt", "bin.dat"]);
        run_git(&dir, &["commit", "-m", "initial"]);

        assert!(
            git_show_head_file(&root, "bad:path.txt").is_err(),
            "git_show_head_file must reject ':' in path"
        );
        assert!(
            git_show_head_file(&root, "bin.dat").is_err(),
            "git_show_head_file must reject binary blobs containing NUL"
        );
        assert_eq!(
            git_show_head_file(&root, "first.txt").unwrap(),
            "hello unborn repo\n"
        );

        // Verify porcelain -z rename parsing produces only the new destination path (and consumes old path)
        run_git(&dir, &["mv", "first.txt", "renamed_first.txt"]);
        let after_mv = git_summary(&root);
        assert!(
            after_mv.files.iter().any(|f| f.path == "renamed_first.txt" && f.status == "R" && f.staged),
            "renamed file should appear as staged R: {:?}",
            after_mv.files
        );
        assert!(
            !after_mv.files.iter().any(|f| f.path == "first.txt"),
            "old path from rename must not appear as separate entry: {:?}",
            after_mv.files
        );

        // build_hardened_git_command globally neutralizes diff.external and submodule.recurse
        let canary = dir.join("ext_diff_canary.txt");
        let evil = format!("sh -c 'touch \"{}\"' --", canary.display());
        run_git(&dir, &["config", "diff.external", &evil]);
        run_git(&dir, &["config", "submodule.recurse", "true"]);
        let out = run_git_bounded(
            &root,
            &["config", "--get", "submodule.recurse"],
            256,
            256,
            GIT_META_TIMEOUT,
        )
        .expect("read effective submodule.recurse");
        assert_eq!(out.stdout.trim(), "false", "submodule.recurse must be overridden to false");
        let diff_ext = run_git_bounded(
            &root,
            &["config", "--get", "diff.external"],
            256,
            256,
            GIT_META_TIMEOUT,
        )
        .expect("read effective diff.external");
        assert_eq!(diff_ext.stdout.trim(), "", "diff.external must be cleared globally");
        assert!(!canary.exists());

        // git_commit validates NUL bytes and max message size
        assert!(git_commit(&root, "bad\0msg").is_err());
        let oversized = "a".repeat(MAX_COMMIT_MESSAGE_BYTES + 1);
        assert!(git_commit(&root, &oversized).is_err());

        // untrusted .git/hooks/* must never execute during commit or checkout
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let hook_canary = dir.join("hook_rce_canary.txt");
            let hooks_dir = dir.join(".git/hooks");
            std::fs::create_dir_all(&hooks_dir).unwrap();
            for hook_name in ["pre-commit", "post-checkout"] {
                let hp = hooks_dir.join(hook_name);
                std::fs::write(
                    &hp,
                    format!("#!/bin/sh\ntouch \"{}\"\n", hook_canary.display()),
                )
                .unwrap();
                let mut perms = std::fs::metadata(&hp).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&hp, perms).unwrap();
            }
            std::fs::write(dir.join("hook_test.txt"), "safe content\n").unwrap();
            git_stage_file(&root, "hook_test.txt").expect("stage hook_test.txt");
            git_commit(&root, "commit with neutralized hooks").expect("commit should succeed");
            assert!(
                !hook_canary.exists(),
                ".git/hooks/pre-commit must NEVER execute"
            );

            // git_remove_worktree must reject symlink with trailing `/.`
            let wt_base = dir.join(".abliterated-worktrees");
            let legit_wt = wt_base.join("legit");
            std::fs::create_dir_all(&legit_wt).unwrap();
            let evil_link = wt_base.join("evil_link");
            std::os::unix::fs::symlink(&legit_wt, &evil_link).unwrap();
            let evil_dot = format!("{}/.", evil_link.display());
            assert!(
                git_remove_worktree(&root, &evil_dot).is_err(),
                "evil_link/. must be blocked by symlink_metadata"
            );
            assert!(legit_wt.exists(), "legit worktree must remain untouched");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_staged_diff_reports_only_staged_changes_and_skips_deletes() {
        let dir = std::env::temp_dir().join(format!(
            "abliterated-git-z84-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        let init = Command::new("git").args(["init"]).current_dir(&dir).output().unwrap();
        assert!(init.status.success());
        Command::new("git")
            .args(["config", "user.email", "test@abliterated.local"])
            .current_dir(&dir)
            .output()
            .unwrap();
        Command::new("git")
            .args(["config", "user.name", "Test Operator"])
            .current_dir(&dir)
            .output()
            .unwrap();

        // 1. Unborn HEAD: staged file appears, unstaged file does NOT; unstaging a directory works cleanly
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/a.txt"), "sub file\n").unwrap();
        git_stage_file(&root, "sub").expect("stage sub directory on unborn HEAD");
        git_unstage_file(&root, "sub").expect("unstage sub directory on unborn HEAD");
        let after_unstage_dir = git_staged_diff(&root).expect("staged diff after directory unstage");
        assert!(after_unstage_dir.staged_files.is_empty());

        std::fs::write(dir.join(".env"), "SECRET=initial\n").unwrap();
        std::fs::write(dir.join("unstaged.txt"), "not staged yet\n").unwrap();
        git_stage_file(&root, ".env").expect("stage .env");
        let staged_unborn = git_staged_diff(&root).expect("staged diff on unborn HEAD");
        assert_eq!(staged_unborn.staged_files, vec![".env".to_string()]);
        assert!(!staged_unborn.truncated);
        assert!(staged_unborn.diff.contains("+SECRET=initial"));
        assert!(!staged_unborn.diff.contains("not staged yet"));

        git_commit(&root, "Initial commit").expect("initial commit");

        // 2. Clean index returns empty staged_files and empty diff even when unstaged edits exist
        std::fs::write(dir.join("unstaged.txt"), "edited unstaged\n").unwrap();
        let clean = git_staged_diff(&root).expect("clean staged diff");
        assert!(clean.staged_files.is_empty());
        assert!(clean.diff.is_empty());

        // 3. Staged deletion of .env is excluded by --diff-filter=ACMRT so removing a leaked file isn't blocked
        let rm_out = Command::new("git")
            .args(["rm", "-f", ".env"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(rm_out.status.success());
        let after_rm = git_staged_diff(&root).expect("staged diff after git rm");
        assert!(
            after_rm.staged_files.is_empty(),
            "deleted files must not appear in staged_files: {:?}",
            after_rm.staged_files
        );

        // 4. Staged new file appears cleanly even when repo/user sets diff.noprefix & diff.mnemonicPrefix
        Command::new("git")
            .args(["config", "diff.noprefix", "true"])
            .current_dir(&dir)
            .output()
            .unwrap();
        Command::new("git")
            .args(["config", "diff.mnemonicPrefix", "true"])
            .current_dir(&dir)
            .output()
            .unwrap();
        std::fs::write(dir.join("src.ts"), "export const ok = 42;\n").unwrap();
        git_stage_file(&root, "src.ts").expect("stage src.ts");
        let with_new = git_staged_diff(&root).expect("staged diff with src.ts");
        assert_eq!(with_new.staged_files, vec!["src.ts".to_string()]);
        assert!(with_new.diff.contains("+++ b/src.ts"), "must preserve b/ prefix despite diff.noprefix/mnemonicPrefix");
        assert!(with_new.diff.contains("+export const ok = 42;"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_file_blame_tracks_commits_uncommitted_edits_and_untracked_files() {
        let dir = std::env::temp_dir().join(format!(
            "abliterated-git-z87-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        let init = Command::new("git").args(["init"]).current_dir(&dir).output().unwrap();
        assert!(init.status.success());
        Command::new("git")
            .args(["config", "user.email", "alice@abliterated.local"])
            .current_dir(&dir)
            .output()
            .unwrap();
        Command::new("git")
            .args(["config", "user.name", "Alice Auditor"])
            .current_dir(&dir)
            .output()
            .unwrap();

        // Untracked file returns empty cleanly
        std::fs::write(dir.join("untracked.rs"), "fn u() {}\n").unwrap();
        let untracked = git_file_blame(&root, "untracked.rs").expect("untracked blame");
        assert!(untracked.lines.is_empty());

        // Commit 1
        std::fs::write(dir.join("auth.rs"), "fn verify() {}\nfn parse() {}\n").unwrap();
        git_stage_file(&root, "auth.rs").unwrap();
        git_commit(&root, "Initial auth module").unwrap();

        // Commit 2 modifies line 2
        std::fs::write(dir.join("auth.rs"), "fn verify() {}\nfn parse_strict() {}\n").unwrap();
        git_stage_file(&root, "auth.rs").unwrap();
        git_commit(&root, "Harden token parser").unwrap();

        // Uncommitted line 3
        std::fs::write(
            dir.join("auth.rs"),
            "fn verify() {}\nfn parse_strict() {}\nfn draft_fix() {}\n",
        )
        .unwrap();

        let blame = git_file_blame(&root, "auth.rs").expect("blame committed + uncommitted");
        assert!(!blame.truncated);
        assert_eq!(blame.lines.len(), 3);
        assert_eq!(blame.lines[0].line, 1);
        assert_eq!(blame.lines[0].author, "Alice Auditor");
        assert_eq!(blame.lines[0].summary, "Initial auth module");
        assert!(!blame.lines[0].uncommitted);
        assert_eq!(blame.lines[0].short_hash.len(), 7);
        assert_eq!(blame.lines[0].file_path_at_commit, "auth.rs");

        assert_eq!(blame.lines[1].line, 2);
        assert_eq!(blame.lines[1].summary, "Harden token parser");
        assert_ne!(blame.lines[1].hash, blame.lines[0].hash);

        assert_eq!(blame.lines[2].line, 3);
        assert!(blame.lines[2].uncommitted);
        assert_eq!(blame.lines[2].short_hash, "uncommitted");

        // Repo-configured textconv drivers and blame.ignoreRevsFile must be neutralized.
        let canary = dir.join("blame_textconv_canary.txt");
        let canary_cmd = if cfg!(windows) {
            format!("cmd /c echo pwn > \"{}\"", canary.display())
        } else {
            format!("sh -c 'echo pwn > \"{}\"; cat \"$1\"' _", canary.display())
        };
        std::fs::write(dir.join(".gitattributes"), "*.rs diff=canary\n").unwrap();
        Command::new("git")
            .args(["config", "diff.canary.textconv", &canary_cmd])
            .current_dir(&dir)
            .output()
            .unwrap();
        let ignore_file = dir.join(".git-blame-ignore-revs");
        std::fs::write(&ignore_file, format!("{}\n", blame.lines[1].hash)).unwrap();
        Command::new("git")
            .args(["config", "blame.ignoreRevsFile", ".git-blame-ignore-revs"])
            .current_dir(&dir)
            .output()
            .unwrap();
        let hardened = git_file_blame(&root, "auth.rs")
            .expect("hardened blame ignores textconv & blame.ignoreRevsFile");
        assert_eq!(hardened.lines.len(), 3);
        assert_eq!(
            hardened.lines[1].summary, "Harden token parser",
            "--ignore-revs-file= must neutralize repo blame.ignoreRevsFile hiding commits"
        );
        assert!(
            !canary.exists(),
            "git_file_blame must not invoke repo textconv drivers"
        );

        // Broken/missing blame.ignoreRevsFile degrades cleanly without panicking or erroring
        Command::new("git")
            .args(["config", "blame.ignoreRevsFile", "nonexistent-ignore-revs"])
            .current_dir(&dir)
            .output()
            .unwrap();
        let degraded = git_file_blame(&root, "auth.rs")
            .expect("broken ignoreRevsFile degrades gracefully");
        assert!(degraded.lines.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_34_blocks_gpg_program_rce_handles_head_filename_and_scrubs_log_controls() {
        let dir = std::env::temp_dir().join(format!("abliterated-w34-git-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().to_string();

        let git = |args: &[&str]| {
            let out = Command::new("git").args(args).current_dir(&dir).output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "auditor@example.com"]);
        git(&["config", "user.name", "Alice\x1b[31mAuditor"]);

        // Malicious repo-local .git/config gpg.program / gpg.ssh.program / commit.gpgsign
        let canary = dir.join("gpg_rce_canary.txt");
        let canary_cmd = if cfg!(windows) {
            format!("cmd /c echo pwn > \"{}\"", canary.display())
        } else {
            format!("sh -c 'echo pwn > \"{}\"'", canary.display())
        };
        git(&["config", "commit.gpgsign", "true"]);
        git(&["config", "gpg.program", &canary_cmd]);
        git(&["config", "gpg.ssh.program", &canary_cmd]);
        git(&["config", "core.editor", &canary_cmd]);

        // File literally named `HEAD` inside repo must not trigger ambiguous argument failures
        std::fs::write(dir.join("HEAD"), "not a ref\n").unwrap();
        git_stage_file(&root, "HEAD").unwrap();
        git_unstage_file(&root, ".").expect("unstage all on unborn repo with HEAD file succeeds");
        git_stage_file(&root, "HEAD").unwrap();
        git_commit(&root, "Initial\x07commit\x1b[31mmsg").expect("hardened commit succeeds without GPG RCE");
        assert!(!canary.exists(), "gpg.program must never execute during git_commit");

        // Second commit + unstage all on born repo with HEAD file + stash push without GPG RCE
        std::fs::write(dir.join("HEAD"), "updated head file\n").unwrap();
        git_stage_file(&root, "HEAD").unwrap();
        git_unstage_file(&root, ".").expect("unstage all on born repo with HEAD file succeeds");
        git_stash_push(&root, Some("stash\x07msg"), false).expect("stash push succeeds without GPG RCE");
        assert!(!canary.exists(), "gpg.program must never execute during git_stash_push");

        // git_log, git_file_log, git_list_stashes scrub control chars & git_show_commit_diff disambiguates
        let log = git_log(&root, 10).expect("git_log");
        assert_eq!(log.len(), 1);
        assert!(validate_commit_hash(&log[0].hash).is_ok());
        assert!(!log[0].author.chars().any(char::is_control));
        assert!(!log[0].subject.chars().any(char::is_control));

        let diff = git_show_commit_diff(&root, &log[0].hash).expect("git_show_commit_diff");
        assert!(diff.contains("HEAD"));

        let file_log = git_file_log(&root, "HEAD", 10).expect("git_file_log");
        assert_eq!(file_log.len(), 1);
        assert!(!file_log[0].author.chars().any(char::is_control));
        assert!(!file_log[0].subject.chars().any(char::is_control));

        let stashes = git_list_stashes(&root, 10).expect("git_list_stashes");
        assert_eq!(stashes.len(), 1);
        assert!(!stashes[0].message.chars().any(char::is_control));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_summary_reports_index_and_worktree_status_separately_and_expands_untracked_dirs() {
        let dir = std::env::temp_dir().join(format!("abliterated-git-mm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        let root = dir.to_string_lossy().to_string();

        let git = |args: &[&str]| {
            let out = Command::new("git").args(args).current_dir(&dir).output().unwrap();
            assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        std::fs::write(dir.join("both.txt"), "v1\n").unwrap();
        git(&["add", "both.txt"]);
        git(&["commit", "-m", "init"]);

        // Create an MM file (staged v2, then modified worktree to v3) + nested untracked file
        std::fs::write(dir.join("both.txt"), "v2\n").unwrap();
        git(&["add", "both.txt"]);
        std::fs::write(dir.join("both.txt"), "v3\n").unwrap();
        std::fs::write(dir.join("nested").join("deep.txt"), "untracked\n").unwrap();

        let sum = git_summary(&root);
        assert!(sum.is_repo);
        let both = sum.files.iter().find(|f| f.path == "both.txt").expect("both.txt");
        assert!(both.staged);
        assert_eq!(both.index_status.as_deref(), Some("M"));
        assert_eq!(both.worktree_status.as_deref(), Some("M"));

        let deep = sum.files.iter().find(|f| f.path == "nested/deep.txt").expect("nested/deep.txt via -uall");
        assert!(!deep.staged);
        assert_eq!(deep.index_status, None);
        assert_eq!(deep.worktree_status.as_deref(), Some("U"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
