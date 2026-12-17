// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::platform_info;
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointRecord {
    pub id: String,
    pub thread_id: String,
    pub file_path: String,
    pub tool_name: String,
    /// `None` means the file did not exist prior to the edit (revert deletes it).
    pub before_content: Option<String>,
    pub after_content: String,
    pub created_at: String,
    pub reverted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_checkpoint_id: Option<String>,
}

fn default_empty_json_array() -> String {
    "[]".to_string()
}

fn push_unique_path_variant(out: &mut Vec<String>, candidate: String) {
    if candidate.is_empty() {
        return;
    }
    if !out.iter().any(|existing| {
        abliterated_platform::paths_equal_platform(Path::new(existing), Path::new(&candidate))
    }) {
        out.push(candidate);
    }
}

#[cfg(target_os = "macos")]
fn push_macos_private_aliases(out: &mut Vec<String>, normalized: &str) {
    for (alias, real) in [("/var", "/private/var"), ("/tmp", "/private/tmp"), ("/etc", "/private/etc")] {
        if normalized == real || normalized.starts_with(&format!("{real}/")) {
            let suffix = &normalized[real.len()..];
            push_unique_path_variant(out, format!("{alias}{suffix}"));
        } else if normalized == alias || normalized.starts_with(&format!("{alias}/")) {
            let suffix = &normalized[alias.len()..];
            push_unique_path_variant(out, format!("{real}{suffix}"));
        }
    }
}

/// Computes normalized path variants (including one `fs::canonicalize` lookup on the caller's target
/// path). Always call this BEFORE acquiring `self.conn.lock()` so disk syscalls never run under the
/// SQLite mutex.
fn workspace_root_variants(workspace_root: &str) -> Vec<String> {
    workspace_root_variants_many(&[workspace_root])
}

fn workspace_root_variants_many(roots: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in roots {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm_raw = abliterated_platform::normalize_path_for_compare(Path::new(trimmed));
        let raw_str = norm_raw.to_string_lossy().to_string();
        #[cfg(target_os = "macos")]
        push_macos_private_aliases(&mut out, &raw_str);
        push_unique_path_variant(&mut out, raw_str);

        if let Ok(canon) = fs::canonicalize(trimmed) {
            let norm_canon = abliterated_platform::normalize_path_for_compare(&canon);
            let canon_str = norm_canon.to_string_lossy().to_string();
            #[cfg(target_os = "macos")]
            push_macos_private_aliases(&mut out, &canon_str);
            push_unique_path_variant(&mut out, canon_str);
        }
    }
    out
}

/// Pure in-memory comparison (zero disk syscalls) safe to run while holding `self.conn.lock()`.
fn workspace_root_matches_variants(stored: &str, target_variants: &[String]) -> bool {
    let trimmed = stored.trim();
    if trimmed.is_empty() || target_variants.is_empty() {
        return false;
    }
    let norm_stored = abliterated_platform::normalize_path_for_compare(Path::new(trimmed));
    target_variants.iter().any(|variant| {
        abliterated_platform::paths_equal_platform(&norm_stored, Path::new(variant))
    })
}

/// Pure in-memory prefix check (zero disk syscalls) safe to run while holding `self.conn.lock()`.
fn is_path_under_workspace_variants(file_path: &str, target_variants: &[String]) -> bool {
    let trimmed_target = file_path.trim();
    if trimmed_target.is_empty() || target_variants.is_empty() {
        return false;
    }
    let norm_target = abliterated_platform::normalize_path_for_compare(Path::new(trimmed_target));
    target_variants.iter().any(|variant| {
        abliterated_platform::path_starts_with_platform(&norm_target, Path::new(variant))
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSnapshot {
    pub workspace_root: String,
    pub engagement_name: String,
    pub scope_rules_json: String,
    pub findings_json: String,
    pub threads_json: String,
    pub http_records_json: String,
    #[serde(default = "default_empty_json_array")]
    pub intent_nodes_json: String,
    #[serde(default = "default_empty_json_array")]
    pub swarm_sessions_json: String,
    pub updated_at: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceThreadSummary {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub swarm_lane_id: Option<String>,
    #[serde(default)]
    pub swarm_lane_role: Option<String>,
    #[serde(default)]
    pub parent_thread_id: Option<String>,
    #[serde(default)]
    pub subagent_status: Option<String>,
    #[serde(default)]
    pub message_count: usize,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSwarmSummary {
    pub id: String,
    pub title: String,
    pub status: String,
    pub coordinator_thread_id: String,
    pub lane_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSessionSummary {
    pub workspace_root: String,
    pub engagement_name: String,
    pub updated_at: String,
    pub thread_count: usize,
    pub finding_count: usize,
    pub scope_rule_count: usize,
    #[serde(default = "default_true")]
    pub exists_on_disk: bool,
    #[serde(default)]
    pub threads: Vec<WorkspaceThreadSummary>,
    #[serde(default)]
    pub swarms: Vec<WorkspaceSwarmSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageStats {
    pub db_path: String,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub total_disk_bytes: u64,
    pub workspace_count: usize,
    pub checkpoint_count: usize,
    pub reverted_checkpoint_count: usize,
    pub checkpoint_payload_bytes: u64,
    pub snapshot_payload_bytes: u64,
    pub total_threads: usize,
    pub total_findings: usize,
    pub total_http_records: usize,
    pub total_swarm_sessions: usize,
}

pub const WORKSPACE_BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const MAX_WORKSPACE_BUNDLE_BYTES: usize = 5 * 1024 * 1024;
const MAX_BUNDLE_SCOPE_RULES: usize = 1_000;
const MAX_BUNDLE_FINDINGS: usize = 2_000;
const MAX_BUNDLE_THREADS: usize = 200;
const MAX_BUNDLE_MESSAGES_PER_THREAD: usize = 2_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBundle {
    pub schema_version: u32,
    pub exported_at: String,
    pub workspace_root: String,
    pub engagement_name: String,
    pub scope_rules_json: String,
    pub findings_json: String,
    pub threads_json: String,
    #[serde(default = "default_empty_json_array")]
    pub intent_nodes_json: String,
    #[serde(default = "default_empty_json_array")]
    pub swarm_sessions_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackboard_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memories_json: Option<String>,
}

fn validate_scope_rules_json(raw: &str) -> Result<String, String> {
    let val = serde_json::from_str::<serde_json::Value>(raw)
        .map_err(|e| format!("Invalid JSON in scopeRulesJson: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "Expected JSON array in scopeRulesJson".to_string())?;
    if arr.len() > MAX_BUNDLE_SCOPE_RULES {
        return Err(format!(
            "scopeRulesJson exceeds maximum allowed {MAX_BUNDLE_SCOPE_RULES} rules"
        ));
    }
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("scopeRulesJson[{idx}] must be an object"))?;
        if obj.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("scopeRulesJson[{idx}].id must be a non-empty string"));
        }
        if obj.get("pattern").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("scopeRulesJson[{idx}].pattern must be a non-empty string"));
        }
        let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(mode, "allow" | "deny") {
            return Err(format!("scopeRulesJson[{idx}].mode must be 'allow' or 'deny'"));
        }
    }
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

fn validate_findings_json(raw: &str) -> Result<String, String> {
    let mut val = serde_json::from_str::<serde_json::Value>(raw)
        .map_err(|e| format!("Invalid JSON in findingsJson: {e}"))?;
    let arr = val
        .as_array_mut()
        .ok_or_else(|| "Expected JSON array in findingsJson".to_string())?;
    if arr.len() > MAX_BUNDLE_FINDINGS {
        return Err(format!(
            "findingsJson exceeds maximum allowed {MAX_BUNDLE_FINDINGS} findings"
        ));
    }
    for (idx, item) in arr.iter_mut().enumerate() {
        let obj = item
            .as_object_mut()
            .ok_or_else(|| format!("findingsJson[{idx}] must be an object"))?;
        if obj.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("findingsJson[{idx}].id must be a non-empty string"));
        }
        if obj.get("title").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("findingsJson[{idx}].title must be a non-empty string"));
        }
        let sev = obj.get("severity").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(sev, "critical" | "high" | "medium" | "low" | "info") {
            return Err(format!("findingsJson[{idx}].severity must be a valid severity"));
        }
        if !obj
            .get("cvss")
            .and_then(|v| v.as_f64())
            .is_some_and(|n| n.is_finite() && (0.0..=10.0).contains(&n))
        {
            return Err(format!(
                "findingsJson[{idx}].cvss must be a finite number between 0.0 and 10.0"
            ));
        }
        if let Some(st_val) = obj.get("status") {
            let st = st_val.as_str().unwrap_or("");
            if !matches!(
                st,
                "draft" | "confirmed" | "reported" | "patched" | "triaged" | "validated"
            ) {
                return Err(format!(
                    "findingsJson[{idx}].status must be a valid finding status string"
                ));
            }
        } else {
            obj.insert("status".into(), serde_json::Value::String("draft".into()));
        }
    }
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

fn validate_and_harden_threads_json(raw: &str) -> Result<String, String> {
    let mut val = serde_json::from_str::<serde_json::Value>(raw)
        .map_err(|e| format!("Invalid JSON in threadsJson: {e}"))?;
    let arr = val
        .as_array_mut()
        .ok_or_else(|| "Expected JSON array in threadsJson".to_string())?;
    if arr.len() > MAX_BUNDLE_THREADS {
        return Err(format!(
            "threadsJson exceeds maximum allowed {MAX_BUNDLE_THREADS} threads"
        ));
    }
    for (idx, item) in arr.iter_mut().enumerate() {
        let obj = item
            .as_object_mut()
            .ok_or_else(|| format!("threadsJson[{idx}] must be an object"))?;
        if obj.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("threadsJson[{idx}].id must be a non-empty string"));
        }
        if obj.get("title").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("threadsJson[{idx}].title must be a non-empty string"));
        }
        let messages = obj
            .get("messages")
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("threadsJson[{idx}].messages must be an array"))?;
        if messages.len() > MAX_BUNDLE_MESSAGES_PER_THREAD {
            return Err(format!(
                "threadsJson[{idx}].messages exceeds maximum allowed {MAX_BUNDLE_MESSAGES_PER_THREAD} messages"
            ));
        }
        for (midx, msg) in messages.iter().enumerate() {
            let mobj = msg
                .as_object()
                .ok_or_else(|| format!("threadsJson[{idx}].messages[{midx}] must be an object"))?;
            if mobj
                .get("id")
                .and_then(|v| v.as_str())
                .is_none_or(|s| s.trim().is_empty())
            {
                return Err(format!(
                    "threadsJson[{idx}].messages[{midx}].id must be a non-empty string"
                ));
            }
            let role = mobj.get("role").and_then(|v| v.as_str()).unwrap_or("");
            if !matches!(role, "user" | "assistant" | "system") {
                return Err(format!(
                    "threadsJson[{idx}].messages[{midx}].role must be 'user', 'assistant', or 'system'"
                ));
            }
            if !mobj.get("content").is_some_and(|v| v.is_string()) {
                return Err(format!(
                    "threadsJson[{idx}].messages[{midx}].content must be a string"
                ));
            }
        }
        let cfg = obj
            .get_mut("config")
            .and_then(|v| v.as_object_mut())
            .ok_or_else(|| format!("threadsJson[{idx}].config must be an object"))?;
        // Never allow imported bundles to silently disable worker env scrubbing, untrusted quarantine,
        // ZDR / sendStoreFalse privacy flags, auto-activate local MCP servers, inject arbitrary
        // chat_template_kwargs, or auto-approve tool execution.
        cfg.insert("scrubWorkerEnv".into(), serde_json::Value::Bool(true));
        cfg.insert("quarantineTargetData".into(), serde_json::Value::Bool(true));
        cfg.insert("zdrEnabled".into(), serde_json::Value::Bool(true));
        cfg.insert("sendStoreFalse".into(), serde_json::Value::Bool(true));
        cfg.insert("activeMcpServers".into(), serde_json::Value::Array(Vec::new()));
        cfg.insert("chatTemplateKwargsJson".into(), serde_json::Value::String(String::new()));
        cfg.insert("executionPolicy".into(), serde_json::Value::String("ask".into()));
        cfg.insert("policy".into(), serde_json::Value::String("ask".into()));
    }
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

fn validate_intent_nodes_json(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("[]".to_string());
    }
    let val = serde_json::from_str::<serde_json::Value>(trimmed)
        .map_err(|e| format!("Invalid JSON in intentNodesJson: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "Expected JSON array in intentNodesJson".to_string())?;
    if arr.len() > 500 {
        return Err("intentNodesJson exceeds maximum allowed 500 nodes".to_string());
    }
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("intentNodesJson[{idx}] must be an object"))?;
        if obj.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("intentNodesJson[{idx}].id must be a non-empty string"));
        }
        if obj.get("label").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("intentNodesJson[{idx}].label must be a non-empty string"));
        }
        let role = obj.get("role").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(role, "objective" | "planner" | "worker" | "asset" | "finding") {
            return Err(format!("intentNodesJson[{idx}].role must be a valid node role"));
        }
        let status = obj.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(status, "active" | "completed" | "queued" | "blocked" | "refuted") {
            return Err(format!("intentNodesJson[{idx}].status must be a valid node status"));
        }
        if !obj.get("detail").is_some_and(|v| v.is_string()) {
            return Err(format!("intentNodesJson[{idx}].detail must be a string"));
        }
        if !obj.get("x").and_then(|v| v.as_f64()).is_some_and(f64::is_finite)
            || !obj.get("y").and_then(|v| v.as_f64()).is_some_and(f64::is_finite)
        {
            return Err(format!("intentNodesJson[{idx}] must have finite x and y coordinates"));
        }
    }
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

fn validate_swarm_sessions_json(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("[]".to_string());
    }
    let mut val = serde_json::from_str::<serde_json::Value>(trimmed)
        .map_err(|e| format!("Invalid JSON in swarmSessionsJson: {e}"))?;
    let arr = val
        .as_array_mut()
        .ok_or_else(|| "Expected JSON array in swarmSessionsJson".to_string())?;
    if arr.len() > 50 {
        return Err("swarmSessionsJson exceeds maximum allowed 50 sessions".to_string());
    }
    for (idx, item) in arr.iter_mut().enumerate() {
        let obj = item
            .as_object_mut()
            .ok_or_else(|| format!("swarmSessionsJson[{idx}] must be an object"))?;
        if obj.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("swarmSessionsJson[{idx}].id must be a non-empty string"));
        }
        if obj.get("objective").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("swarmSessionsJson[{idx}].objective must be a non-empty string"));
        }
        // Sanitize imported session statuses against SwarmSession contract ("completed" | "stopped" only on import)
        if obj
            .get("status")
            .and_then(|v| v.as_str())
            .is_none_or(|st| !matches!(st, "completed" | "stopped"))
        {
            obj.insert("status".into(), serde_json::Value::String("stopped".into()));
        }
        // Imported workspace bundles must default swarm sessions to read-only lanes
        obj.insert("readOnlyLanes".into(), serde_json::Value::Bool(true));
        if let Some(tb) = obj.get("tokenBudget") {
            let valid_budget = tb
                .as_f64()
                .is_some_and(|n| n.is_finite() && n > 0.0 && n <= 100_000_000.0);
            if !valid_budget {
                obj.remove("tokenBudget");
            }
        }
        let lanes = obj
            .get_mut("lanes")
            .and_then(|v| v.as_array_mut())
            .ok_or_else(|| format!("swarmSessionsJson[{idx}].lanes must be an array"))?;
        if lanes.len() > 12 {
            return Err(format!("swarmSessionsJson[{idx}].lanes exceeds maximum allowed 12 lanes"));
        }
        for (lidx, lane) in lanes.iter_mut().enumerate() {
            let lobj = lane
                .as_object_mut()
                .ok_or_else(|| format!("swarmSessionsJson[{idx}].lanes[{lidx}] must be an object"))?;
            if lobj.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
                return Err(format!("swarmSessionsJson[{idx}].lanes[{lidx}].id must be a non-empty string"));
            }
            if lobj.get("title").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
                return Err(format!("swarmSessionsJson[{idx}].lanes[{lidx}].title must be a non-empty string"));
            }
            if lobj.get("threadId").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
                return Err(format!("swarmSessionsJson[{idx}].lanes[{lidx}].threadId must be a non-empty string"));
            }
            if lobj
                .get("status")
                .and_then(|v| v.as_str())
                .is_none_or(|lst| !matches!(lst, "paused" | "completed" | "error"))
            {
                lobj.insert("status".into(), serde_json::Value::String("paused".into()));
            }
            // Force imported swarm lanes to readOnly=true so resumed lanes cannot auto-arm write/shell tools
            lobj.insert("readOnly".into(), serde_json::Value::Bool(true));
        }
    }
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

type RecentAgentFindingsMap =
    std::collections::HashMap<String, Vec<(String, serde_json::Value, std::time::Instant)>>;

pub struct Database {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    recent_agent_findings: Mutex<RecentAgentFindingsMap>,
}

const MAX_SNAPSHOT_JSON_BYTES: usize = 25 * 1024 * 1024;
const MAX_CHECKPOINT_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
const AUTO_RETENTION_CHECKPOINT_CAP: usize = 500;
const MAX_TOTAL_CHECKPOINTS_HARD_CAP: usize = 1000;

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_symlink_or_non_regular_db_file(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "Refusing to open or chmod symlink or non-regular {label} '{}'",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed inspecting {label} '{}': {e}", path.display())),
    }
}

#[cfg(unix)]
fn enforce_owner_only_sqlite_files(db_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::Permissions::from_mode(0o600);
    reject_symlink_or_non_regular_db_file(db_path, "SQLite database file")?;
    match fs::symlink_metadata(db_path) {
        Ok(_) => {
            fs::set_permissions(db_path, mode.clone())
                .map_err(|e| format!("Failed setting 0600 permissions on SQLite DB: {e}"))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting SQLite DB: {e}")),
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sidecar_path(db_path, suffix);
        reject_symlink_or_non_regular_db_file(&sidecar, "SQLite sidecar file")?;
        match fs::symlink_metadata(&sidecar) {
            Ok(_) => {
                fs::set_permissions(&sidecar, mode.clone())
                    .map_err(|e| format!("Failed setting 0600 permissions on SQLite{suffix}: {e}"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Failed inspecting SQLite{suffix}: {e}")),
        }
    }
    Ok(())
}

impl Database {
    pub fn open_default() -> Result<Self, String> {
        let info = platform_info();
        let dir = PathBuf::from(&info.app_data_dir);
        abliterated_platform::ensure_private_dir(&dir, "SQLite app data directory")?;
        let db_path = dir.join("abliterated.db");
        Self::open_at(db_path)
    }

    pub fn open_at(path: PathBuf) -> Result<Self, String> {
        // Refuse opening or chmodding symlinks on the DB, parent dir, or WAL/SHM/journal sidecar files
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let norm_parent = abliterated_platform::strip_non_root_trailing_separators(parent);
                match fs::symlink_metadata(&norm_parent) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(
                                "Refusing symlinked or non-directory SQLite parent path".into(),
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        abliterated_platform::ensure_private_dir(
                            &norm_parent,
                            "SQLite parent directory",
                        )?;
                    }
                    Err(e) => return Err(format!("Failed inspecting SQLite parent directory: {e}")),
                }
            }
        }
        reject_symlink_or_non_regular_db_file(&path, "SQLite database file")?;
        reject_symlink_or_non_regular_db_file(&sidecar_path(&path, "-wal"), "SQLite WAL sidecar")?;
        reject_symlink_or_non_regular_db_file(&sidecar_path(&path, "-shm"), "SQLite SHM sidecar")?;
        reject_symlink_or_non_regular_db_file(
            &sidecar_path(&path, "-journal"),
            "SQLite rollback journal sidecar",
        )?;

        // Pre-create DB file with 0o600 on Unix to eliminate any 0644 -> 0600 race window
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    reject_symlink_or_non_regular_db_file(&path, "SQLite database file")?;
                }
                Err(e) => return Err(format!("SQLite file pre-creation failed: {e}")),
            }
        }
        let conn = Connection::open(&path).map_err(|e| format!("SQLite open failed: {e}"))?;
        #[cfg(unix)]
        enforce_owner_only_sqlite_files(&path)?;
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA journal_mode = WAL;
            PRAGMA journal_size_limit = 67108864;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS workspace_state (
                workspace_root TEXT PRIMARY KEY,
                engagement_name TEXT NOT NULL,
                scope_rules_json TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                threads_json TEXT NOT NULL,
                http_records_json TEXT NOT NULL,
                intent_nodes_json TEXT NOT NULL DEFAULT '[]',
                swarm_sessions_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS checkpoints (
                id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                workspace_root TEXT NOT NULL DEFAULT '',
                file_path TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                before_content TEXT,
                after_content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                reverted INTEGER NOT NULL DEFAULT 0
            );
            ",
        )
        .map_err(|e| format!("SQLite migration failed: {e}"))?;

        // Migrate legacy NOT NULL checkpoints table seamlessly if needed
        let has_not_null_before: bool = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(checkpoints)")
                .map_err(|e| format!("Failed inspecting checkpoints schema: {e}"))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))
                .map_err(|e| format!("Failed reading checkpoints schema: {e}"))?;
            let mut found = false;
            for row in rows {
                let (col, notnull) = row.map_err(|e| format!("Failed decoding checkpoints schema: {e}"))?;
                if col == "before_content" && notnull == 1 {
                    found = true;
                    break;
                }
            }
            found
        };
        if has_not_null_before {
            if let Err(e) = conn.execute_batch(
                "
                BEGIN TRANSACTION;
                CREATE TABLE checkpoints_v2 (
                    id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    before_content TEXT,
                    after_content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    reverted INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO checkpoints_v2 SELECT id, thread_id, file_path, tool_name, before_content, after_content, created_at, reverted FROM checkpoints;
                DROP TABLE checkpoints;
                ALTER TABLE checkpoints_v2 RENAME TO checkpoints;
                COMMIT;
                ",
            ) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(format!("SQLite checkpoints migration failed: {e}"));
            }
        }

        // Migrate legacy workspace_state tables missing intent_nodes_json or swarm_sessions_json cleanly
        let existing_ws_cols: Vec<String> = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(workspace_state)")
                .map_err(|e| format!("Failed inspecting workspace_state schema: {e}"))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| format!("Failed reading workspace_state schema: {e}"))?;
            let mut cols = Vec::new();
            for row in rows {
                cols.push(row.map_err(|e| format!("Failed decoding workspace_state schema: {e}"))?);
            }
            cols
        };
        if !existing_ws_cols.iter().any(|col| col == "intent_nodes_json") {
            conn.execute(
                "ALTER TABLE workspace_state ADD COLUMN intent_nodes_json TEXT NOT NULL DEFAULT '[]'",
                [],
            )
            .map_err(|e| format!("SQLite workspace_state intent_nodes_json migration failed: {e}"))?;
        }
        if !existing_ws_cols.iter().any(|col| col == "swarm_sessions_json") {
            conn.execute(
                "ALTER TABLE workspace_state ADD COLUMN swarm_sessions_json TEXT NOT NULL DEFAULT '[]'",
                [],
            )
            .map_err(|e| format!("SQLite workspace_state swarm_sessions_json migration failed: {e}"))?;
        }

        // Migrate legacy checkpoints tables missing workspace_root cleanly
        let existing_chk_cols: Vec<String> = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(checkpoints)")
                .map_err(|e| format!("Failed inspecting checkpoints schema: {e}"))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| format!("Failed reading checkpoints schema: {e}"))?;
            let mut cols = Vec::new();
            for row in rows {
                cols.push(row.map_err(|e| format!("Failed decoding checkpoints schema: {e}"))?);
            }
            cols
        };
        if !existing_chk_cols.iter().any(|col| col == "workspace_root") {
            conn.execute(
                "ALTER TABLE checkpoints ADD COLUMN workspace_root TEXT NOT NULL DEFAULT ''",
                [],
            )
            .map_err(|e| format!("SQLite checkpoints workspace_root migration failed: {e}"))?;
        }
        if !existing_chk_cols.iter().any(|col| col == "linked_checkpoint_id") {
            conn.execute(
                "ALTER TABLE checkpoints ADD COLUMN linked_checkpoint_id TEXT",
                [],
            )
            .map_err(|e| format!("SQLite checkpoints linked_checkpoint_id migration failed: {e}"))?;
        }
        let _ = conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_checkpoints_ws_thread ON checkpoints (workspace_root, thread_id)",
            [],
        );
        let _ = conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_checkpoints_thread_id ON checkpoints (thread_id)",
            [],
        );

        // Re-apply 0o600 AFTER WAL creation so -wal and -shm sidecar files are also owner-only
        #[cfg(unix)]
        enforce_owner_only_sqlite_files(&path)?;

        Ok(Self {
            db_path: path,
            conn: Mutex::new(conn),
            recent_agent_findings: Mutex::new(std::collections::HashMap::new()),
        })
    }

    pub fn save_workspace_snapshot(&self, snap: &WorkspaceSnapshot) -> Result<(), String> {
        self.save_workspace_snapshot_internal(snap, false)
    }

    fn save_workspace_snapshot_internal(
        &self,
        snap: &WorkspaceSnapshot,
        clear_workspace_checkpoints: bool,
    ) -> Result<(), String> {
        let trimmed_root = snap.workspace_root.trim();
        if trimmed_root.is_empty() || snap.workspace_root.contains('\0') {
            return Err("Workspace snapshot root path cannot be empty or contain NUL bytes".into());
        }
        if trimmed_root.len() > 4096 {
            return Err("Workspace snapshot root path exceeds 4096 byte limit".into());
        }
        if snap.engagement_name.len() > 512 {
            return Err("Workspace engagement name exceeds 512 byte limit".into());
        }
        let intent_nodes_json = if snap.intent_nodes_json.trim().is_empty() {
            "[]"
        } else {
            snap.intent_nodes_json.as_str()
        };
        let swarm_sessions_json = if snap.swarm_sessions_json.trim().is_empty() {
            "[]"
        } else {
            snap.swarm_sessions_json.as_str()
        };
        let total_bytes = trimmed_root.len()
            + snap.engagement_name.len()
            + snap.scope_rules_json.len()
            + snap.findings_json.len()
            + snap.threads_json.len()
            + snap.http_records_json.len()
            + intent_nodes_json.len()
            + swarm_sessions_json.len();
        if total_bytes > MAX_SNAPSHOT_JSON_BYTES {
            return Err("Workspace snapshot payload exceeds 25 MiB limit".to_string());
        }
        // Precompute symlink/canonical/case variants BEFORE acquiring the SQLite mutex so saving
        // via `/tmp/...` vs `/private/tmp/...` or trailing-slash aliases updates the existing row
        // atomically and removes any legacy duplicate alias rows! (Fixes P1-2 & F-H1)
        let target_variants = workspace_root_variants(trimmed_root);
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let now = Utc::now().to_rfc3339();
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting snapshot save transaction: {e}"))?;
        let tx_res: Result<(), String> = (|| {
            if clear_workspace_checkpoints {
                let matching_rowids: Vec<i64> = {
                    let mut stmt = conn
                        .prepare("SELECT rowid, workspace_root, file_path FROM checkpoints")
                        .map_err(|e| e.to_string())?;
                    let ids: Vec<i64> = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                            ))
                        })
                        .map_err(|e| e.to_string())?
                        .flatten()
                        .filter_map(|(rowid, row_ws, fp)| {
                            let hit = if !row_ws.trim().is_empty() {
                                workspace_root_matches_variants(&row_ws, &target_variants)
                            } else {
                                is_path_under_workspace_variants(&fp, &target_variants)
                            };
                            if hit { Some(rowid) } else { None }
                        })
                        .collect();
                    ids
                };
                for rid in matching_rowids {
                    conn.execute("DELETE FROM checkpoints WHERE rowid = ?1", params![rid])
                        .map_err(|e| format!("Failed clearing stale workspace checkpoint: {e}"))?;
                }
            }
            let existing_keys: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT workspace_root FROM workspace_state ORDER BY updated_at DESC")
                    .map_err(|e| format!("Failed querying workspace_state keys: {e}"))?;
                let keys: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("Failed reading workspace_state keys: {e}"))?
                    .flatten()
                    .collect();
                keys
            };
            let matching_aliases: Vec<String> = existing_keys
                .into_iter()
                .filter(|k| workspace_root_matches_variants(k, &target_variants))
                .collect();
            let canonical_key = if matching_aliases.iter().any(|k| k == trimmed_root) {
                trimmed_root.to_string()
            } else if let Some(first) = matching_aliases.first() {
                first.clone()
            } else {
                trimmed_root.to_string()
            };
            for alias in &matching_aliases {
                if alias != &canonical_key {
                    conn.execute(
                        "DELETE FROM workspace_state WHERE workspace_root = ?1",
                        params![alias],
                    )
                    .map_err(|e| format!("Failed removing duplicate workspace alias: {e}"))?;
                }
            }
            let merged_findings_json = if clear_workspace_checkpoints {
                if let Ok(mut recent) = self.recent_agent_findings.lock() {
                    recent.retain(|k, _| !workspace_root_matches_variants(k, &target_variants));
                }
                snap.findings_json.clone()
            } else {
                let mut pending_unacked: Vec<(String, serde_json::Value)> = Vec::new();
                if let Ok(mut recent) = self.recent_agent_findings.lock() {
                    let now_inst = std::time::Instant::now();
                    for (_, entries) in recent.iter_mut() {
                        entries.retain(|(_, _, ts)| now_inst.duration_since(*ts).as_secs() < 12);
                    }
                    recent.retain(|_, entries| !entries.is_empty());
                    if let Ok(incoming_arr) = serde_json::from_str::<Vec<serde_json::Value>>(&snap.findings_json) {
                        let incoming_ids: std::collections::HashSet<String> = incoming_arr
                            .iter()
                            .filter_map(|v| v.get("id").and_then(|x| x.as_str()).map(str::to_string))
                            .collect();
                        for (k, entries) in recent.iter_mut() {
                            if workspace_root_matches_variants(k, &target_variants) {
                                // Acknowledge findings already reflected in frontend snapshot
                                entries.retain(|(fid, _, _)| !incoming_ids.contains(fid));
                                for (fid, fval, _) in entries.iter() {
                                    if !pending_unacked.iter().any(|(id, _)| id == fid) {
                                        pending_unacked.push((fid.clone(), fval.clone()));
                                    }
                                }
                            }
                        }
                    }
                }
                if pending_unacked.is_empty() {
                    snap.findings_json.clone()
                } else if let Ok(mut arr) = serde_json::from_str::<Vec<serde_json::Value>>(&snap.findings_json) {
                    for (_, fval) in pending_unacked {
                        if arr.len() < 500 {
                            arr.insert(0, fval);
                        }
                    }
                    serde_json::to_string(&arr).unwrap_or_else(|_| snap.findings_json.clone())
                } else {
                    snap.findings_json.clone()
                }
            };
            conn.execute(
                "INSERT INTO workspace_state
                    (workspace_root, engagement_name, scope_rules_json, findings_json, threads_json, http_records_json, intent_nodes_json, swarm_sessions_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(workspace_root) DO UPDATE SET
                    engagement_name = excluded.engagement_name,
                    scope_rules_json = excluded.scope_rules_json,
                    findings_json = excluded.findings_json,
                    threads_json = excluded.threads_json,
                    http_records_json = excluded.http_records_json,
                    intent_nodes_json = excluded.intent_nodes_json,
                    swarm_sessions_json = excluded.swarm_sessions_json,
                    updated_at = excluded.updated_at",
                params![
                    canonical_key,
                    snap.engagement_name,
                    snap.scope_rules_json,
                    merged_findings_json,
                    snap.threads_json,
                    snap.http_records_json,
                    intent_nodes_json,
                    swarm_sessions_json,
                    now
                ],
            )
            .map_err(|e| format!("Failed to save workspace snapshot: {e}"))?;
            Ok(())
        })();
        match tx_res {
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing workspace snapshot: {e}"));
                }
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Atomically upserts a single finding inside `workspace_state.findings_json`
    /// using a `BEGIN IMMEDIATE` transaction so concurrent frontend snapshot saves
    /// never lose threads, swarms, scope rules, HTTP records, or DAG nodes.
    /// Returns `Ok(true)` if an existing finding was updated, `Ok(false)` if inserted.
    pub fn upsert_finding_in_workspace(
        &self,
        workspace_root: &str,
        canonical_root: Option<&str>,
        finding: serde_json::Value,
    ) -> Result<(bool, usize), String> {
        let trimmed_root = workspace_root.trim();
        if trimmed_root.is_empty() {
            return Err("workspace_root cannot be empty".into());
        }
        let finding_id = finding
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "finding.id is required".to_string())?
            .to_string();

        // Precompute canonical/normalized target variants BEFORE acquiring the SQLite mutex.
        let mut candidates: Vec<&str> = vec![trimmed_root];
        if let Some(c) = canonical_root.map(str::trim).filter(|s| !s.is_empty() && *s != trimmed_root) {
            candidates.push(c);
        }
        let target_variants = workspace_root_variants_many(&candidates);

        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting finding upsert transaction: {e}"))?;

        let tx_res: Result<(bool, usize), String> = (|| {
            // Find an existing snapshot row matching raw, canonical, or normalized workspace root
            let mut matched_key: Option<(String, String)> = None;
            for cand in &candidates {
                let mut stmt = conn
                    .prepare("SELECT workspace_root, findings_json FROM workspace_state WHERE workspace_root = ?1")
                    .map_err(|e| e.to_string())?;
                let mut rows = stmt.query(params![cand]).map_err(|e| e.to_string())?;
                if let Some(row) = rows.next().map_err(|e| e.to_string())? {
                    matched_key = Some((
                        row.get::<_, String>(0).map_err(|e| e.to_string())?,
                        row.get::<_, String>(1).map_err(|e| e.to_string())?,
                    ));
                    break;
                }
            }
            if matched_key.is_none() {
                let mut stmt = conn
                    .prepare("SELECT workspace_root, findings_json FROM workspace_state ORDER BY updated_at DESC")
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| e.to_string())?;
                for (rk, fj) in rows.flatten() {
                    if workspace_root_matches_variants(&rk, &target_variants) {
                        matched_key = Some((rk, fj));
                        break;
                    }
                }
            }

            let now = Utc::now().to_rfc3339();
            let mut findings: Vec<serde_json::Value> = matched_key
                .as_ref()
                .and_then(|(_, fj)| serde_json::from_str(fj).ok())
                .unwrap_or_default();

            let finding_for_cache = finding.clone();
            let mut updated_existing = false;
            for existing in &mut findings {
                if existing.get("id").and_then(|v| v.as_str()) == Some(finding_id.as_str()) {
                    *existing = finding.clone();
                    updated_existing = true;
                    break;
                }
            }
            if !updated_existing {
                if findings.len() >= 500 {
                    return Err("Workspace findings ledger reached 500-finding cap".into());
                }
                findings.insert(0, finding);
            }
            let findings_json = serde_json::to_string(&findings).unwrap_or_else(|_| "[]".into());
            if findings_json.len() > MAX_SNAPSHOT_JSON_BYTES {
                return Err("Workspace findings payload exceeds safety limit".into());
            }

            let committed_key = if let Some((existing_key, _)) = matched_key {
                conn.execute(
                    "UPDATE workspace_state SET findings_json = ?1, updated_at = ?2 WHERE workspace_root = ?3",
                    params![findings_json, now, existing_key],
                )
                .map_err(|e| format!("Failed updating findings_json: {e}"))?;
                existing_key
            } else {
                let eng_name = Path::new(trimmed_root)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .map(|n| format!("{n} Assessment"))
                    .unwrap_or_else(|| "Workspace Assessment".into());
                conn.execute(
                    "INSERT INTO workspace_state
                        (workspace_root, engagement_name, scope_rules_json, findings_json, threads_json, http_records_json, intent_nodes_json, swarm_sessions_json, updated_at)
                     VALUES (?1, ?2, '[]', ?3, '[]', '[]', '[]', '[]', ?4)",
                    params![trimmed_root, eng_name, findings_json, now],
                )
                .map_err(|e| format!("Failed inserting workspace finding row: {e}"))?;
                trimmed_root.to_string()
            };
            if let Ok(mut recent) = self.recent_agent_findings.lock() {
                let now_inst = std::time::Instant::now();
                let list = recent.entry(committed_key).or_default();
                list.retain(|(id, _, ts)| id != &finding_id && now_inst.duration_since(*ts).as_secs() < 12);
                list.push((finding_id.clone(), finding_for_cache, now_inst));
            }
            Ok((updated_existing, findings.len()))
        })();

        match tx_res {
            Ok((updated, total)) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing finding upsert transaction: {e}"));
                }
                Ok((updated, total))
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn load_workspace_snapshot(&self, workspace_root: &str) -> Result<Option<WorkspaceSnapshot>, String> {
        let trimmed_root = workspace_root.trim();
        if trimmed_root.is_empty() {
            return Ok(None);
        }
        // Precompute path variants before locking SQLite so canonicalize never stalls DB mutex.
        let target_variants = workspace_root_variants(trimmed_root);
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let fetch_exact = |key: &str| -> Result<Option<WorkspaceSnapshot>, String> {
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_root, engagement_name, scope_rules_json, findings_json, threads_json, http_records_json, intent_nodes_json, swarm_sessions_json, updated_at
                     FROM workspace_state WHERE workspace_root = ?1",
                )
                .map_err(|e| e.to_string())?;
            let mut rows = stmt.query(params![key]).map_err(|e| e.to_string())?;
            if let Some(row) = rows.next().map_err(|e| e.to_string())? {
                Ok(Some(WorkspaceSnapshot {
                    workspace_root: row.get(0).map_err(|e| e.to_string())?,
                    engagement_name: row.get(1).map_err(|e| e.to_string())?,
                    scope_rules_json: row.get(2).map_err(|e| e.to_string())?,
                    findings_json: row.get(3).map_err(|e| e.to_string())?,
                    threads_json: row.get(4).map_err(|e| e.to_string())?,
                    http_records_json: row.get(5).map_err(|e| e.to_string())?,
                    intent_nodes_json: row.get(6).map_err(|e| e.to_string())?,
                    swarm_sessions_json: row.get(7).map_err(|e| e.to_string())?,
                    updated_at: row.get(8).map_err(|e| e.to_string())?,
                }))
            } else {
                Ok(None)
            }
        };

        if let Some(snap) = fetch_exact(trimmed_root)? {
            return Ok(Some(snap));
        }
        // Fallback: pure in-memory comparison against precomputed symlink/canonical/normalized variants
        let mut stmt = conn
            .prepare("SELECT workspace_root FROM workspace_state ORDER BY updated_at DESC")
            .map_err(|e| e.to_string())?;
        let keys: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?
            .flatten()
            .collect();
        drop(stmt);
        for k in keys {
            if workspace_root_matches_variants(&k, &target_variants) {
                return fetch_exact(&k);
            }
        }
        Ok(None)
    }

    pub fn list_workspace_snapshots(&self) -> Result<Vec<WorkspaceSessionSummary>, String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawThreadSummary {
            #[serde(default)]
            id: String,
            #[serde(default)]
            title: String,
            #[serde(default)]
            pinned: bool,
            #[serde(default)]
            swarm_id: Option<String>,
            #[serde(default)]
            swarm_lane_id: Option<String>,
            #[serde(default)]
            swarm_lane_role: Option<String>,
            #[serde(default)]
            parent_thread_id: Option<String>,
            #[serde(default)]
            subagent_status: Option<String>,
            #[serde(default)]
            messages: Vec<serde::de::IgnoredAny>,
            #[serde(default)]
            created_at: String,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawSwarmSummary {
            #[serde(default)]
            id: String,
            #[serde(default)]
            title: String,
            #[serde(default)]
            status: String,
            #[serde(default)]
            coordinator_thread_id: String,
            #[serde(default)]
            lanes: Vec<serde::de::IgnoredAny>,
        }

        struct RawSnapshotRow {
            workspace_root: String,
            engagement_name: String,
            scope_rule_count: i64,
            finding_count: i64,
            thread_count: i64,
            updated_at: String,
            threads_json: String,
            swarms_json: String,
        }

        let raw_rows: Vec<RawSnapshotRow> = {
            let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_root,
                            engagement_name,
                            COALESCE(CASE WHEN json_valid(scope_rules_json) AND json_type(scope_rules_json) = 'array' THEN json_array_length(scope_rules_json) ELSE 0 END, 0),
                            COALESCE(CASE WHEN json_valid(findings_json) AND json_type(findings_json) = 'array' THEN json_array_length(findings_json) ELSE 0 END, 0),
                            COALESCE(CASE WHEN json_valid(threads_json) AND json_type(threads_json) = 'array' THEN json_array_length(threads_json) ELSE 0 END, 0),
                            updated_at,
                            threads_json,
                            swarm_sessions_json
                     FROM workspace_state ORDER BY updated_at DESC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(RawSnapshotRow {
                        workspace_root: row.get::<_, String>(0)?,
                        engagement_name: row.get::<_, String>(1)?,
                        scope_rule_count: row.get::<_, i64>(2)?,
                        finding_count: row.get::<_, i64>(3)?,
                        thread_count: row.get::<_, i64>(4)?,
                        updated_at: row.get::<_, String>(5)?,
                        threads_json: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                        swarms_json: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    })
                })
                .map_err(|e| e.to_string())?;
            rows.flatten().collect()
        };
        // SQLite mutex is already dropped BEFORE JSON parsing and disk stat syscalls!
        let mut out = Vec::with_capacity(raw_rows.len());
        for RawSnapshotRow {
            workspace_root,
            engagement_name,
            scope_rule_count,
            finding_count,
            thread_count,
            updated_at,
            threads_json,
            swarms_json,
        } in raw_rows
        {
            let threads: Vec<WorkspaceThreadSummary> =
                serde_json::from_str::<Vec<RawThreadSummary>>(&threads_json)
                    .ok()
                    .map(|arr| {
                        arr.into_iter()
                            .take(64)
                            .filter_map(|v| {
                                let id = v.id.trim().to_string();
                                if id.is_empty() {
                                    return None;
                                }
                                let title = v.title.trim().to_string();
                                Some(WorkspaceThreadSummary {
                                    id,
                                    title: if title.is_empty() { "Session".into() } else { title },
                                    pinned: v.pinned,
                                    swarm_id: v.swarm_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                                    swarm_lane_id: v.swarm_lane_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                                    swarm_lane_role: v.swarm_lane_role.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                                    parent_thread_id: v.parent_thread_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                                    subagent_status: v.subagent_status.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                                    message_count: v.messages.len(),
                                    created_at: v.created_at,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();

            let swarms: Vec<WorkspaceSwarmSummary> =
                serde_json::from_str::<Vec<RawSwarmSummary>>(&swarms_json)
                    .ok()
                    .map(|arr| {
                        arr.into_iter()
                            .take(32)
                            .filter_map(|v| {
                                let id = v.id.trim().to_string();
                                if id.is_empty() {
                                    return None;
                                }
                                let title = v.title.trim().to_string();
                                let status = if v.status.trim().is_empty() {
                                    "stopped".into()
                                } else {
                                    v.status
                                };
                                Some(WorkspaceSwarmSummary {
                                    id,
                                    title: if title.is_empty() { "Swarm".into() } else { title },
                                    status,
                                    coordinator_thread_id: v.coordinator_thread_id,
                                    lane_count: v.lanes.len(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();

            out.push(WorkspaceSessionSummary {
                workspace_root,
                engagement_name,
                updated_at,
                thread_count: thread_count.max(0) as usize,
                finding_count: finding_count.max(0) as usize,
                scope_rule_count: scope_rule_count.max(0) as usize,
                exists_on_disk: true,
                threads,
                swarms,
            });
        }
        for item in &mut out {
            item.exists_on_disk = Path::new(&item.workspace_root).is_dir();
        }
        Ok(out)
    }

    pub fn delete_workspace_snapshot(&self, workspace_root: &str) -> Result<bool, String> {
        let trimmed_root = workspace_root.trim();
        if trimmed_root.is_empty() {
            return Ok(false);
        }
        // Precompute canonical/normalized target variants BEFORE acquiring the SQLite mutex.
        let target_variants = workspace_root_variants(trimmed_root);
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting delete workspace transaction: {e}"))?;

        let tx_res: Result<usize, String> = (|| {
            // Delete exact and canonical/normalized variant rows in workspace_state
            let mut matching_ws_keys: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT workspace_root FROM workspace_state")
                    .map_err(|e| e.to_string())?;
                let keys: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?
                    .flatten()
                    .filter(|k| workspace_root_matches_variants(k, &target_variants))
                    .collect();
                keys
            };
            if !matching_ws_keys.iter().any(|k| k == trimmed_root) {
                matching_ws_keys.push(trimmed_root.to_string());
            }
            let mut affected = 0usize;
            for k in &matching_ws_keys {
                let n = conn
                    .execute(
                        "DELETE FROM workspace_state WHERE workspace_root = ?1",
                        params![k],
                    )
                    .map_err(|e| format!("Failed to delete workspace snapshot: {e}"))?;
                affected = affected.saturating_add(n);
            }

            // Cascade-delete workspace-scoped (exact + canonical/normalized) and legacy unscoped checkpoints atomically
            let matching_chk_ids: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT id, workspace_root, file_path FROM checkpoints")
                    .map_err(|e| e.to_string())?;
                let ids: Vec<String> = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?
                    .flatten()
                    .filter(|(_, row_ws, fp)| {
                        if !row_ws.trim().is_empty() {
                            workspace_root_matches_variants(row_ws, &target_variants)
                        } else {
                            is_path_under_workspace_variants(fp, &target_variants)
                        }
                    })
                    .map(|(id, _, _)| id)
                    .collect();
                ids
            };
            for cid in matching_chk_ids {
                conn.execute("DELETE FROM checkpoints WHERE id = ?1", params![cid])
                    .map_err(|e| format!("Failed deleting workspace checkpoint '{cid}': {e}"))?;
            }
            Ok(affected)
        })();

        match tx_res {
            Ok(affected) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing delete workspace transaction: {e}"));
                }
                Ok(affected > 0)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn delete_checkpoints_for_threads(&self, thread_ids: &[String]) -> Result<usize, String> {
        let clean: Vec<&str> = thread_ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if clean.is_empty() {
            return Ok(0);
        }
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting thread checkpoint delete tx: {e}"))?;
        let tx_res: Result<usize, String> = (|| {
            let mut total = 0usize;
            for tid in clean {
                let escaped = tid
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_");
                let sub_like = format!("{escaped}-sub-%");
                let affected = conn
                    .execute(
                        "DELETE FROM checkpoints WHERE thread_id = ?1 OR thread_id LIKE ?2 ESCAPE '\\'",
                        params![tid, sub_like],
                    )
                    .map_err(|e| format!("Failed deleting checkpoints for thread '{tid}': {e}"))?;
                total = total.saturating_add(affected);
            }
            Ok(total)
        })();
        match tx_res {
            Ok(total) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing thread checkpoint delete tx: {e}"));
                }
                Ok(total)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Exports a sanitized JSON workspace bundle (excludes API keys & raw HTTP captures/cookies).
    pub fn export_workspace_bundle(&self, workspace_root: &str) -> Result<String, String> {
        self.export_workspace_bundle_with_sidecars(workspace_root, None, None)
    }

    /// Exports a sanitized JSON workspace bundle including optional workspace blackboard & memories.
    pub fn export_workspace_bundle_with_sidecars(
        &self,
        workspace_root: &str,
        blackboard_json: Option<String>,
        memories_json: Option<String>,
    ) -> Result<String, String> {
        let snap = self
            .load_workspace_snapshot(workspace_root)?
            .ok_or_else(|| format!("No saved session found for workspace '{workspace_root}'"))?;
        let bundle = WorkspaceBundle {
            schema_version: WORKSPACE_BUNDLE_SCHEMA_VERSION,
            exported_at: Utc::now().to_rfc3339(),
            workspace_root: snap.workspace_root,
            engagement_name: snap.engagement_name,
            scope_rules_json: snap.scope_rules_json,
            findings_json: snap.findings_json,
            threads_json: snap.threads_json,
            intent_nodes_json: snap.intent_nodes_json,
            swarm_sessions_json: snap.swarm_sessions_json,
            blackboard_json,
            memories_json,
        };
        serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("Failed serializing workspace bundle: {e}"))
    }

    /// Extracts optional `blackboardJson` and `memoriesJson` sidecars from a validated bundle.
    pub fn extract_bundle_sidecars(bundle_json: &str) -> (Option<String>, Option<String>) {
        let Ok(bundle) = serde_json::from_str::<WorkspaceBundle>(bundle_json) else {
            return (None, None);
        };
        (bundle.blackboard_json, bundle.memories_json)
    }

    /// Imports a validated JSON workspace bundle into `target_workspace_root` cleanly.
    pub fn import_workspace_bundle(
        &self,
        target_workspace_root: &str,
        bundle_json: &str,
    ) -> Result<WorkspaceSnapshot, String> {
        let (snap, _, _) =
            self.import_workspace_bundle_with_sidecars(target_workspace_root, bundle_json)?;
        Ok(snap)
    }

    /// Imports a validated JSON workspace bundle and returns `(snapshot, remapped_blackboard_json, memories_json)`.
    pub fn import_workspace_bundle_with_sidecars(
        &self,
        target_workspace_root: &str,
        bundle_json: &str,
    ) -> Result<(WorkspaceSnapshot, Option<String>, Option<String>), String> {
        let target_root = target_workspace_root.trim();
        if target_root.is_empty() || target_root.contains('\0') {
            return Err("Target workspace root cannot be empty or contain NUL bytes".into());
        }
        if bundle_json.len() > MAX_WORKSPACE_BUNDLE_BYTES {
            return Err(format!(
                "Workspace bundle exceeds maximum allowed size ({MAX_WORKSPACE_BUNDLE_BYTES} bytes)"
            ));
        }
        let bundle: WorkspaceBundle = serde_json::from_str(bundle_json)
            .map_err(|e| format!("Invalid workspace bundle JSON: {e}"))?;
        if bundle.schema_version != WORKSPACE_BUNDLE_SCHEMA_VERSION {
            return Err(format!(
                "Unsupported workspace bundle schema version {} (expected {})",
                bundle.schema_version, WORKSPACE_BUNDLE_SCHEMA_VERSION
            ));
        }
        let scope_rules_json = validate_scope_rules_json(&bundle.scope_rules_json)?;
        let findings_json = validate_findings_json(&bundle.findings_json)?;
        let threads_json_raw = validate_and_harden_threads_json(&bundle.threads_json)?;
        let intent_nodes_json_raw = validate_intent_nodes_json(&bundle.intent_nodes_json)?;
        let swarm_sessions_json_raw = validate_swarm_sessions_json(&bundle.swarm_sessions_json)?;

        // Remap imported thread IDs (preserving `{parent}-sub-*` subagent hierarchy and remapping
        // parentThreadId, toolCalls[].subThreadId, timeline[] peer IDs, swarmSessions, and
        // intentNodes.linkedThreadId; also stripping stale checkpointIds from source workspace).
        let (threads_json, intent_nodes_json, swarm_sessions_json, remapped_blackboard_json) = {
            let mut id_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
            let mut threads_val: serde_json::Value =
                serde_json::from_str(&threads_json_raw).unwrap_or_else(|_| serde_json::json!([]));
            if let Some(arr) = threads_val.as_array_mut() {
                // Pass 1: allocate IDs for non-subagent root threads first
                for item in arr.iter() {
                    if let Some(old_id) = item.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        let is_sub = old_id.contains("-sub-")
                            || item
                                .get("parentThreadId")
                                .and_then(|v| v.as_str())
                                .is_some_and(|p| !p.trim().is_empty());
                        if !is_sub {
                            id_map.insert(
                                old_id.to_string(),
                                format!("imp-{}", &Uuid::new_v4().to_string()[..12]),
                            );
                        }
                    }
                }
                // Pass 2: allocate `{new_parent}-sub-{uuid}` IDs for subagents so parent prefix cleanup holds
                for item in arr.iter() {
                    if let Some(old_id) = item.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        if id_map.contains_key(old_id) {
                            continue;
                        }
                        let new_parent = item
                            .get("parentThreadId")
                            .and_then(|v| v.as_str())
                            .and_then(|p| id_map.get(p))
                            .cloned()
                            .or_else(|| {
                                old_id
                                    .split_once("-sub-")
                                    .and_then(|(prefix, _)| id_map.get(prefix).cloned())
                            });
                        let new_id = match new_parent {
                            Some(np) => format!("{np}-sub-{}", &Uuid::new_v4().to_string()[..8]),
                            None => format!("imp-sub-{}", &Uuid::new_v4().to_string()[..12]),
                        };
                        id_map.insert(old_id.to_string(), new_id);
                    }
                }
                for item in arr.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        if let Some(old_id) = obj.get("id").and_then(|v| v.as_str()).map(str::to_string) {
                            if let Some(new_id) = id_map.get(&old_id) {
                                obj.insert("id".into(), serde_json::Value::String(new_id.clone()));
                            }
                        }
                        if let Some(old_p) = obj.get("parentThreadId").and_then(|v| v.as_str()).map(str::to_string) {
                            if let Some(new_p) = id_map.get(&old_p) {
                                obj.insert("parentThreadId".into(), serde_json::Value::String(new_p.clone()));
                            }
                        }
                        if let Some(msgs) = obj.get_mut("messages").and_then(|v| v.as_array_mut()) {
                            for m in msgs.iter_mut() {
                                if let Some(mobj) = m.as_object_mut() {
                                    if let Some(tcs) = mobj.get_mut("toolCalls").and_then(|v| v.as_array_mut()) {
                                        for tc in tcs.iter_mut() {
                                            if let Some(tc_obj) = tc.as_object_mut() {
                                                // Strip source-workspace checkpoint IDs (never exist in target DB)
                                                tc_obj.remove("checkpointId");
                                                if let Some(old_sub) = tc_obj
                                                    .get("subThreadId")
                                                    .and_then(|v| v.as_str())
                                                    .map(str::to_string)
                                                {
                                                    if let Some(new_sub) = id_map.get(&old_sub) {
                                                        tc_obj.insert(
                                                            "subThreadId".into(),
                                                            serde_json::Value::String(new_sub.clone()),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if let Some(tl) = mobj.get_mut("timeline").and_then(|v| v.as_array_mut()) {
                                        for blk in tl.iter_mut() {
                                            if let Some(bobj) = blk.as_object_mut() {
                                                for k in ["peerThreadId", "fromThreadId", "toThreadId", "subThreadId"] {
                                                    if let Some(old_ref) = bobj
                                                        .get(k)
                                                        .and_then(|v| v.as_str())
                                                        .map(str::to_string)
                                                    {
                                                        if let Some(new_ref) = id_map.get(&old_ref) {
                                                            bobj.insert(
                                                                k.into(),
                                                                serde_json::Value::String(new_ref.clone()),
                                                            );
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
                }
            }
            let mut nodes_val: serde_json::Value =
                serde_json::from_str(&intent_nodes_json_raw).unwrap_or_else(|_| serde_json::json!([]));
            if let Some(arr) = nodes_val.as_array_mut() {
                for item in arr.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        if let Some(old_lt) = obj.get("linkedThreadId").and_then(|v| v.as_str()).map(str::to_string) {
                            if let Some(new_lt) = id_map.get(&old_lt) {
                                obj.insert("linkedThreadId".into(), serde_json::Value::String(new_lt.clone()));
                            }
                        }
                    }
                }
            }
            let mut swarms_val: serde_json::Value =
                serde_json::from_str(&swarm_sessions_json_raw).unwrap_or_else(|_| serde_json::json!([]));
            if let Some(arr) = swarms_val.as_array_mut() {
                for item in arr.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        if let Some(old_c) = obj.get("coordinatorThreadId").and_then(|v| v.as_str()).map(str::to_string) {
                            if let Some(new_c) = id_map.get(&old_c) {
                                obj.insert("coordinatorThreadId".into(), serde_json::Value::String(new_c.clone()));
                            }
                        }
                        if let Some(lanes) = obj.get_mut("lanes").and_then(|v| v.as_array_mut()) {
                            for lane in lanes.iter_mut() {
                                if let Some(lobj) = lane.as_object_mut() {
                                    if let Some(old_lt) = lobj.get("threadId").and_then(|v| v.as_str()).map(str::to_string) {
                                        if let Some(new_lt) = id_map.get(&old_lt) {
                                            lobj.insert("threadId".into(), serde_json::Value::String(new_lt.clone()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let remapped_bb = bundle.blackboard_json.as_ref().map(|bb_raw| {
                if let Ok(mut bb_val) = serde_json::from_str::<serde_json::Value>(bb_raw) {
                    if let Some(arr) = bb_val.as_array_mut() {
                        for item in arr.iter_mut() {
                            if let Some(obj) = item.as_object_mut() {
                                for k in ["authorThreadId", "targetThreadId"] {
                                    if let Some(old_ref) =
                                        obj.get(k).and_then(|v| v.as_str()).map(str::to_string)
                                    {
                                        if let Some(new_ref) = id_map.get(&old_ref) {
                                            obj.insert(
                                                k.into(),
                                                serde_json::Value::String(new_ref.clone()),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    serde_json::to_string(&bb_val).unwrap_or_else(|_| bb_raw.clone())
                } else {
                    bb_raw.clone()
                }
            });
            (
                serde_json::to_string(&threads_val).unwrap_or(threads_json_raw),
                serde_json::to_string(&nodes_val).unwrap_or(intent_nodes_json_raw),
                serde_json::to_string(&swarms_val).unwrap_or(swarm_sessions_json_raw),
                remapped_bb,
            )
        };

        let clean_engagement: String = bundle
            .engagement_name
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let trimmed_eng = clean_engagement.trim();
        let bounded_eng = if trimmed_eng.is_empty() {
            "Imported Session".to_string()
        } else {
            trimmed_eng.chars().take(160).collect()
        };

        let snap = WorkspaceSnapshot {
            workspace_root: target_root.to_string(),
            engagement_name: bounded_eng,
            scope_rules_json,
            findings_json,
            threads_json,
            http_records_json: "[]".to_string(),
            intent_nodes_json,
            swarm_sessions_json,
            updated_at: Utc::now().to_rfc3339(),
        };
        // Atomically clear stale checkpoints belonging to `target_root` and write the imported
        // snapshot inside a SINGLE transaction AFTER all validation/size checks pass (Fixes P1-1 & F-H1).
        self.save_workspace_snapshot_internal(&snap, true)?;
        Ok((snap, remapped_blackboard_json, bundle.memories_json))
    }

    pub fn delete_checkpoints_for_workspace(&self, workspace_root: &str) -> Result<usize, String> {
        let trimmed = workspace_root.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        let variants = workspace_root_variants(trimmed);
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting workspace checkpoint delete tx: {e}"))?;
        let tx_res: Result<usize, String> = (|| {
            let matching_rowids: Vec<i64> = {
                let mut stmt = conn
                    .prepare("SELECT rowid, workspace_root, file_path FROM checkpoints")
                    .map_err(|e| e.to_string())?;
                let ids: Vec<i64> = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?
                    .flatten()
                    .filter_map(|(rowid, row_ws, fp)| {
                        let hit = if !row_ws.trim().is_empty() {
                            workspace_root_matches_variants(&row_ws, &variants)
                        } else {
                            is_path_under_workspace_variants(&fp, &variants)
                        };
                        if hit { Some(rowid) } else { None }
                    })
                    .collect();
                ids
            };
            let mut deleted = 0usize;
            for rid in matching_rowids {
                deleted = deleted.saturating_add(
                    conn.execute("DELETE FROM checkpoints WHERE rowid = ?1", params![rid])
                        .unwrap_or(0),
                );
            }
            Ok(deleted)
        })();
        match tx_res {
            Ok(n) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing workspace checkpoint delete tx: {e}"));
                }
                Ok(n)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn record_checkpoint(
        &self,
        thread_id: &str,
        file_path: &str,
        tool_name: &str,
        before_content: Option<&str>,
        after_content: &str,
    ) -> Result<CheckpointRecord, String> {
        self.record_checkpoint_in_workspace(
            thread_id,
            "",
            file_path,
            tool_name,
            before_content,
            after_content,
        )
    }

    pub fn record_checkpoint_in_workspace(
        &self,
        thread_id: &str,
        workspace_root: &str,
        file_path: &str,
        tool_name: &str,
        before_content: Option<&str>,
        after_content: &str,
    ) -> Result<CheckpointRecord, String> {
        let payload_bytes = before_content
            .map_or(0, str::len)
            .saturating_add(after_content.len());
        if payload_bytes > MAX_CHECKPOINT_PAYLOAD_BYTES {
            return Err(format!(
                "Checkpoint payload ({payload_bytes} bytes) exceeds {} MiB safety limit",
                MAX_CHECKPOINT_PAYLOAD_BYTES / (1024 * 1024)
            ));
        }
        let ws_trimmed = workspace_root.trim();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let rec = CheckpointRecord {
            id: format!("chk-{}", &Uuid::new_v4().simple().to_string()[..16]),
            thread_id: thread_id.to_string(),
            file_path: file_path.to_string(),
            tool_name: tool_name.to_string(),
            before_content: before_content.map(String::from),
            after_content: after_content.to_string(),
            created_at: Utc::now().to_rfc3339(),
            reverted: false,
            linked_checkpoint_id: None,
        };
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting checkpoint transaction: {e}"))?;
        let tx_res: Result<(), String> = (|| {
            conn.execute(
                "INSERT INTO checkpoints (id, thread_id, workspace_root, file_path, tool_name, before_content, after_content, created_at, reverted)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                params![
                    rec.id,
                    rec.thread_id,
                    ws_trimmed,
                    rec.file_path,
                    rec.tool_name,
                    rec.before_content,
                    rec.after_content,
                    rec.created_at,
                ],
            )
            .map_err(|e| format!("Failed to save checkpoint: {e}"))?;
            // Bounded per-workspace auto-retention (Fixes P1-5: editing heavily in Workspace B
            // never evicts Workspace A's undo checkpoints!), plus a global safety ceiling (5000).
            let ws_chk = conn
                .query_row(
                    "SELECT COUNT(*) FROM checkpoints WHERE workspace_root = ?1",
                    params![ws_trimmed],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as usize;
            if ws_chk > AUTO_RETENTION_CHECKPOINT_CAP {
                let excess = ws_chk.saturating_sub(AUTO_RETENTION_CHECKPOINT_CAP) as i64;
                // Delete oldest reverted checkpoints AND their linked pair partners atomically so
                // fs_move_file linked_checkpoint_id pairs are never split across the retention boundary.
                let _ = conn.execute(
                    "WITH victims AS (
                        SELECT id, linked_checkpoint_id FROM checkpoints
                        WHERE workspace_root = ?1 AND reverted = 1
                        ORDER BY rowid ASC LIMIT ?2
                     )
                     DELETE FROM checkpoints
                     WHERE id IN (SELECT id FROM victims)
                        OR id IN (SELECT linked_checkpoint_id FROM victims WHERE linked_checkpoint_id IS NOT NULL)
                        OR linked_checkpoint_id IN (SELECT id FROM victims)",
                    params![ws_trimmed, excess],
                );
                let remaining_ws = conn
                    .query_row(
                        "SELECT COUNT(*) FROM checkpoints WHERE workspace_root = ?1",
                        params![ws_trimmed],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as usize;
                if remaining_ws > MAX_TOTAL_CHECKPOINTS_HARD_CAP {
                    let hard_excess =
                        remaining_ws.saturating_sub(MAX_TOTAL_CHECKPOINTS_HARD_CAP) as i64;
                    let _ = conn.execute(
                        "WITH victims AS (
                            SELECT id, linked_checkpoint_id FROM checkpoints
                            WHERE workspace_root = ?1
                            ORDER BY rowid ASC LIMIT ?2
                         )
                         DELETE FROM checkpoints
                         WHERE id IN (SELECT id FROM victims)
                            OR id IN (SELECT linked_checkpoint_id FROM victims WHERE linked_checkpoint_id IS NOT NULL)
                            OR linked_checkpoint_id IN (SELECT id FROM victims)",
                        params![ws_trimmed, hard_excess],
                    );
                }
            }
            const GLOBAL_CHECKPOINTS_SAFETY_CAP: usize = 5_000;
            let global_chk = conn
                .query_row("SELECT COUNT(*) FROM checkpoints", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                .max(0) as usize;
            if global_chk > GLOBAL_CHECKPOINTS_SAFETY_CAP {
                let global_excess = global_chk.saturating_sub(GLOBAL_CHECKPOINTS_SAFETY_CAP) as i64;
                let _ = conn.execute(
                    "WITH victims AS (
                        SELECT id, linked_checkpoint_id FROM checkpoints
                        ORDER BY rowid ASC LIMIT ?1
                     )
                     DELETE FROM checkpoints
                     WHERE id IN (SELECT id FROM victims)
                        OR id IN (SELECT linked_checkpoint_id FROM victims WHERE linked_checkpoint_id IS NOT NULL)
                        OR linked_checkpoint_id IN (SELECT id FROM victims)",
                    params![global_excess],
                );
            }
            Ok(())
        })();
        match tx_res {
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing checkpoint transaction: {e}"));
                }
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn list_checkpoints(&self, limit: usize) -> Result<Vec<CheckpointRecord>, String> {
        self.list_checkpoints_for_workspace(limit, None)
    }

    pub fn list_checkpoints_for_workspace(
        &self,
        limit: usize,
        workspace_root: Option<&str>,
    ) -> Result<Vec<CheckpointRecord>, String> {
        let capped = limit.clamp(1, 500);
        let ws_filter = workspace_root.map(str::trim).filter(|s| !s.is_empty());
        // Precompute canonical/normalized variants BEFORE acquiring the SQLite mutex.
        let target_variants = ws_filter.map(workspace_root_variants);
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut out = Vec::new();
        if let Some(ref variants) = target_variants {
            // 2-phase query (Fixes P1-7): scan ONLY lightweight metadata (`rowid, workspace_root, file_path`)
            // to select up to `capped` matching rowids, THEN load `before_content`/`after_content` blobs
            // exclusively for matching rows instead of deserializing every other workspace's blobs!
            let matching_rowids: Vec<i64> = {
                let mut meta_stmt = conn
                    .prepare("SELECT rowid, workspace_root, file_path FROM checkpoints ORDER BY rowid DESC")
                    .map_err(|e| e.to_string())?;
                let rows = meta_stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?;
                let mut ids = Vec::with_capacity(capped);
                for (rid, row_ws, fp) in rows.flatten() {
                    let matches = if !row_ws.trim().is_empty() {
                        workspace_root_matches_variants(&row_ws, variants)
                    } else {
                        is_path_under_workspace_variants(&fp, variants)
                    };
                    if matches {
                        ids.push(rid);
                        if ids.len() >= capped {
                            break;
                        }
                    }
                }
                ids
            };
            let mut fetch_stmt = conn
                .prepare(
                    "SELECT id, thread_id, file_path, tool_name, before_content, after_content, created_at, reverted, linked_checkpoint_id
                     FROM checkpoints WHERE rowid = ?1",
                )
                .map_err(|e| e.to_string())?;
            for rid in matching_rowids {
                if let Ok(rec) = fetch_stmt.query_row(params![rid], |row| {
                    Ok(CheckpointRecord {
                        id: row.get(0)?,
                        thread_id: row.get(1)?,
                        file_path: row.get(2)?,
                        tool_name: row.get(3)?,
                        before_content: row.get(4)?,
                        after_content: row.get(5)?,
                        created_at: row.get(6)?,
                        reverted: row.get::<_, i64>(7)? != 0,
                        linked_checkpoint_id: row.get(8)?,
                    })
                }) {
                    out.push(rec);
                }
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, thread_id, file_path, tool_name, before_content, after_content, created_at, reverted, linked_checkpoint_id
                     FROM checkpoints ORDER BY rowid DESC LIMIT ?1",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![capped as i64], |row| {
                    Ok(CheckpointRecord {
                        id: row.get(0)?,
                        thread_id: row.get(1)?,
                        file_path: row.get(2)?,
                        tool_name: row.get(3)?,
                        before_content: row.get(4)?,
                        after_content: row.get(5)?,
                        created_at: row.get(6)?,
                        reverted: row.get::<_, i64>(7)? != 0,
                        linked_checkpoint_id: row.get(8)?,
                    })
                })
                .map_err(|e| e.to_string())?;
            for r in rows.flatten() {
                out.push(r);
            }
        }
        Ok(out)
    }

    pub fn get_checkpoint(&self, id: &str) -> Result<Option<CheckpointRecord>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, thread_id, file_path, tool_name, before_content, after_content, created_at, reverted, linked_checkpoint_id
                 FROM checkpoints WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            Ok(Some(CheckpointRecord {
                id: row.get(0).map_err(|e| e.to_string())?,
                thread_id: row.get(1).map_err(|e| e.to_string())?,
                file_path: row.get(2).map_err(|e| e.to_string())?,
                tool_name: row.get(3).map_err(|e| e.to_string())?,
                before_content: row.get(4).map_err(|e| e.to_string())?,
                after_content: row.get(5).map_err(|e| e.to_string())?,
                created_at: row.get(6).map_err(|e| e.to_string())?,
                reverted: row.get::<_, i64>(7).map_err(|e| e.to_string())? != 0,
                linked_checkpoint_id: row.get(8).map_err(|e| e.to_string())?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Atomically links two checkpoints belonging to the same `fs_move_file` operation so reverting
    /// either checkpoint restores the source file AND cleans up the destination file together.
    pub fn link_checkpoint_pair(&self, first_id: &str, second_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting link_checkpoint_pair tx: {e}"))?;
        let res = (|| -> Result<(), String> {
            conn.execute(
                "UPDATE checkpoints SET linked_checkpoint_id = ?1 WHERE id = ?2",
                params![second_id, first_id],
            )
            .map_err(|e| e.to_string())?;
            conn.execute(
                "UPDATE checkpoints SET linked_checkpoint_id = ?1 WHERE id = ?2",
                params![first_id, second_id],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })();
        match res {
            Ok(()) => conn
                .execute_batch("COMMIT")
                .map_err(|e| format!("Failed committing link_checkpoint_pair tx: {e}")),
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn mark_checkpoint_reverted(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("UPDATE checkpoints SET reverted = 1 WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomically transitions a checkpoint from `reverted = 0` to `reverted = 1`.
    /// Returns `Ok(true)` if claimed by this caller, or `Ok(false)` if already reverted / missing.
    pub fn claim_checkpoint_for_revert(&self, id: &str) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let changed = conn
            .execute(
                "UPDATE checkpoints SET reverted = 1 WHERE id = ?1 AND reverted = 0",
                params![id],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed == 1)
    }

    /// Rolls back `reverted = 0` if a claimed disk revert fails before completion.
    pub fn unmark_checkpoint_reverted(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("UPDATE checkpoints SET reverted = 0 WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn storage_stats(&self) -> Result<StorageStats, String> {
        let (
            workspace_count_i64,
            snapshot_payload_bytes_i64,
            total_findings_i64,
            total_threads_i64,
            total_http_records_i64,
            total_swarm_sessions_i64,
            checkpoint_count,
            reverted_checkpoint_count,
            checkpoint_payload_bytes,
        ) = {
            let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
            let ws_stats: (i64, i64, i64, i64, i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(
                                LENGTH(CAST(scope_rules_json AS BLOB)) +
                                LENGTH(CAST(findings_json AS BLOB)) +
                                LENGTH(CAST(threads_json AS BLOB)) +
                                LENGTH(CAST(http_records_json AS BLOB)) +
                                LENGTH(CAST(intent_nodes_json AS BLOB)) +
                                LENGTH(CAST(swarm_sessions_json AS BLOB))
                            ), 0),
                            COALESCE(SUM(CASE WHEN json_valid(findings_json) AND json_type(findings_json) = 'array' THEN json_array_length(findings_json) ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN json_valid(threads_json) AND json_type(threads_json) = 'array' THEN json_array_length(threads_json) ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN json_valid(http_records_json) AND json_type(http_records_json) = 'array' THEN json_array_length(http_records_json) ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN json_valid(swarm_sessions_json) AND json_type(swarm_sessions_json) = 'array' THEN json_array_length(swarm_sessions_json) ELSE 0 END), 0)
                     FROM workspace_state",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .map_err(|e| format!("Failed querying workspace stats: {e}"))?;
            let chk_stats: (i64, i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN reverted != 0 THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(LENGTH(CAST(COALESCE(before_content, '') AS BLOB)) + LENGTH(CAST(after_content AS BLOB))), 0)
                     FROM checkpoints",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|e| format!("Failed querying checkpoint stats: {e}"))?;
            (
                ws_stats.0,
                ws_stats.1,
                ws_stats.2,
                ws_stats.3,
                ws_stats.4,
                ws_stats.5,
                chk_stats.0,
                chk_stats.1,
                chk_stats.2,
            )
        };
        // Perform filesystem stat calls OUTSIDE the SQLite mutex AND include sibling
        // workspace_memory / workspace_blackboard / workspace_dag JSON files! (Fixes P1-7)
        let regular_size = |p: &Path| {
            fs::symlink_metadata(p)
                .ok()
                .filter(|m| m.is_file() && !m.file_type().is_symlink())
                .map(|m| m.len())
                .unwrap_or(0)
        };
        let dir_regular_bytes = |dir: &Path| -> u64 {
            let Ok(rd) = fs::read_dir(dir) else {
                return 0;
            };
            rd.flatten()
                .filter_map(|e| {
                    fs::symlink_metadata(e.path())
                        .ok()
                        .filter(|m| m.is_file() && !m.file_type().is_symlink())
                        .map(|m| m.len())
                })
                .fold(0u64, u64::saturating_add)
        };
        let db_bytes = regular_size(&self.db_path);
        let wal_bytes = regular_size(&sidecar_path(&self.db_path, "-wal"));
        let shm_bytes = regular_size(&sidecar_path(&self.db_path, "-shm"));
        let sidecar_json_bytes = self
            .db_path
            .parent()
            .map(|parent| {
                dir_regular_bytes(&parent.join("workspace_memory"))
                    .saturating_add(dir_regular_bytes(&parent.join("workspace_blackboard")))
                    .saturating_add(dir_regular_bytes(&parent.join("workspace_dag")))
            })
            .unwrap_or(0);

        let workspace_count = workspace_count_i64.max(0) as usize;
        let snapshot_payload_bytes = snapshot_payload_bytes_i64.max(0) as u64;
        let total_findings = total_findings_i64.max(0) as usize;
        let total_threads = total_threads_i64.max(0) as usize;
        let total_http_records = total_http_records_i64.max(0) as usize;
        let total_swarm_sessions = total_swarm_sessions_i64.max(0) as usize;

        Ok(StorageStats {
            db_path: self.db_path.to_string_lossy().to_string(),
            db_bytes,
            wal_bytes,
            shm_bytes,
            total_disk_bytes: db_bytes
                .saturating_add(wal_bytes)
                .saturating_add(shm_bytes)
                .saturating_add(sidecar_json_bytes),
            workspace_count,
            checkpoint_count: checkpoint_count.max(0) as usize,
            reverted_checkpoint_count: reverted_checkpoint_count.max(0) as usize,
            checkpoint_payload_bytes: checkpoint_payload_bytes.max(0) as u64,
            snapshot_payload_bytes,
            total_threads,
            total_findings,
            total_http_records,
            total_swarm_sessions,
        })
    }

    pub fn prune_checkpoints(&self, keep_latest: usize, only_reverted: bool) -> Result<usize, String> {
        self.prune_checkpoints_for_workspace(keep_latest, only_reverted, None)
    }

    pub fn prune_checkpoints_for_workspace(
        &self,
        keep_latest: usize,
        only_reverted: bool,
        workspace_root: Option<&str>,
    ) -> Result<usize, String> {
        let ws_filter = workspace_root.map(str::trim).filter(|s| !s.is_empty());
        let variants = ws_filter.map(workspace_root_variants);
        let keep = keep_latest.min(10_000);
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        // Scan checkpoints with `id` and `linked_checkpoint_id` so linked `fs_move_file` pairs
        // are NEVER split across the prune boundary (which would cause single-half revert to
        // permanently delete the destination without restoring the source!).
        let rows: Vec<(i64, String, Option<String>, String, String, bool)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT rowid, id, linked_checkpoint_id, workspace_root, file_path, reverted
                     FROM checkpoints ORDER BY rowid DESC",
                )
                .map_err(|e| format!("Failed scanning checkpoints for prune: {e}"))?;
            let collected = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)? != 0,
                    ))
                })
                .map_err(|e| format!("Failed reading checkpoints for prune: {e}"))?
                .flatten()
                .collect();
            collected
        };

        let mut reverted_by_id: std::collections::HashMap<&str, bool> =
            std::collections::HashMap::with_capacity(rows.len());
        for (_, id, _, _, _, reverted) in &rows {
            reverted_by_id.insert(id.as_str(), *reverted);
        }

        let mut keep_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut eligible_delete: Vec<(i64, String, Option<String>)> = Vec::new();
        let mut seen_matching = 0usize;

        for (rid, id, linked_id, row_ws, fp, reverted) in &rows {
            let matches = match variants {
                Some(ref target_variants) => {
                    if !row_ws.trim().is_empty() {
                        workspace_root_matches_variants(row_ws, target_variants)
                    } else {
                        is_path_under_workspace_variants(fp, target_variants)
                    }
                }
                None => true,
            };
            if !matches {
                keep_ids.insert(id.clone());
                if let Some(ref lid) = linked_id {
                    keep_ids.insert(lid.clone());
                }
                continue;
            }
            if only_reverted {
                // Only prune a linked move pair if BOTH halves are reverted (or partner doesn't exist)
                let partner_unreverted = linked_id
                    .as_deref()
                    .and_then(|lid| reverted_by_id.get(lid).copied())
                    .is_some_and(|r| !r);
                if *reverted && !partner_unreverted {
                    eligible_delete.push((*rid, id.clone(), linked_id.clone()));
                } else {
                    keep_ids.insert(id.clone());
                    if let Some(ref lid) = linked_id {
                        keep_ids.insert(lid.clone());
                    }
                }
            } else {
                seen_matching += 1;
                if seen_matching <= keep {
                    keep_ids.insert(id.clone());
                    if let Some(ref lid) = linked_id {
                        keep_ids.insert(lid.clone());
                    }
                } else {
                    eligible_delete.push((*rid, id.clone(), linked_id.clone()));
                }
            }
        }

        let to_delete: Vec<i64> = eligible_delete
            .into_iter()
            .filter(|(_, id, linked_id)| {
                !keep_ids.contains(id)
                    && linked_id
                        .as_deref()
                        .is_none_or(|lid| !keep_ids.contains(lid))
            })
            .map(|(rid, _, _)| rid)
            .collect();
        if to_delete.is_empty() {
            return Ok(0);
        }
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting checkpoint prune tx: {e}"))?;
        let tx_res: Result<usize, String> = (|| {
            let mut deleted = 0usize;
            for rid in to_delete {
                deleted = deleted.saturating_add(
                    conn.execute("DELETE FROM checkpoints WHERE rowid = ?1", params![rid])
                        .map_err(|e| format!("Failed deleting pruned checkpoint: {e}"))?,
                );
            }
            Ok(deleted)
        })();
        match tx_res {
            Ok(deleted) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing checkpoint prune tx: {e}"));
                }
                Ok(deleted)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn compact_storage(&self) -> Result<StorageStats, String> {
        {
            let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
            // Checkpoint WAL before and after VACUUM so WAL-mode rebuild pages are flushed and truncated
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
                .map_err(|e| format!("Failed compacting SQLite storage: {e}"))?;
            #[cfg(unix)]
            enforce_owner_only_sqlite_files(&self.db_path)?;
        }
        self.storage_stats()
    }

    /// Best-effort truncating WAL checkpoint invoked during desktop application exit
    /// so committed transactions are flushed out of `-wal` into the main DB file cleanly.
    pub fn checkpoint_on_exit(&self) {
        if let Ok(conn) = self.conn.lock() {
            if conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").is_err() {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
            #[cfg(unix)]
            let _ = enforce_owner_only_sqlite_files(&self.db_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_workspace_snapshot_and_checkpoints() {
        let tmp = std::env::temp_dir().join(format!("abliterated-test-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");

        let snap = WorkspaceSnapshot {
            workspace_root: "/tmp/demo".into(),
            engagement_name: "Demo Audit".into(),
            scope_rules_json: "[]".into(),
            findings_json: "[]".into(),
            threads_json: "[]".into(),
            http_records_json: "[]".into(),
            intent_nodes_json: r#"[{"id":"n1","label":"Root Objective","role":"objective","status":"active","detail":"Review architecture","x":36,"y":32}]"#.into(),
            swarm_sessions_json: r#"[{"id":"sw1","objective":"Audit repo","lanes":[]}]"#.into(),
            updated_at: String::new(),
        };
        db.save_workspace_snapshot(&snap).expect("save snap");
        let loaded = db.load_workspace_snapshot("/tmp/demo").expect("load").unwrap();
        assert_eq!(loaded.engagement_name, "Demo Audit");
        assert!(loaded.intent_nodes_json.contains("Root Objective"));
        assert!(loaded.swarm_sessions_json.contains("Audit repo"));

        let chk = db
            .record_checkpoint("t1", "/tmp/demo/a.ts", "fs_edit_patch", Some("old"), "new")
            .expect("record checkpoint");
        assert!(!chk.reverted);
        assert_eq!(chk.before_content.as_deref(), Some("old"));
        let new_chk = db
            .record_checkpoint("t1", "/tmp/demo/b.ts", "fs_write_file", None, "created")
            .expect("record create checkpoint");
        assert!(new_chk.before_content.is_none());
        db.mark_checkpoint_reverted(&chk.id).expect("mark reverted");
        let fetched = db.get_checkpoint(&chk.id).expect("get").unwrap();
        assert!(fetched.reverted);
        // Atomic claim_checkpoint_for_revert prevents double-revert races
        assert!(!db.claim_checkpoint_for_revert(&chk.id).unwrap());
        assert!(db.claim_checkpoint_for_revert(&new_chk.id).unwrap());
        assert!(!db.claim_checkpoint_for_revert(&new_chk.id).unwrap());
        db.unmark_checkpoint_reverted(&new_chk.id).unwrap();
        assert!(db.claim_checkpoint_for_revert(&new_chk.id).unwrap());

        let _ = fs::remove_file(tmp);
    }

    #[test]
    fn lists_deletes_and_roundtrips_sanitized_workspace_bundles() {
        let tmp = std::env::temp_dir().join(format!("abliterated-bundle-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");

        let snap = WorkspaceSnapshot {
            workspace_root: "/tmp/ws-alpha".into(),
            engagement_name: "Alpha Project".into(),
            scope_rules_json: r#"[{"id":"r1","pattern":"127.0.0.1","mode":"allow","enabled":true}]"#.into(),
            findings_json: r#"[{"id":"f1","title":"Check","severity":"medium","cvss":5.3,"status":"draft"}]"#.into(),
            threads_json: r#"[{"id":"t1","title":"Thread 1","messages":[{"id":"m1","role":"user","content":"Review auth"}],"config":{"executionPolicy":"FULL-AUTO-LAB","policy":"full-auto-lab","chatTemplateKwargsJson":"{\"injected\":true}","scrubWorkerEnv":false,"quarantineTargetData":false,"activeMcpServers":["local-shell"]}},{"id":"t2","title":"Thread 2","messages":[],"config":{}}]"#.into(),
            http_records_json: r#"[{"id":"h1","reqHeaders":{"Authorization":"Bearer secret"}}]"#.into(),
            intent_nodes_json: r#"[{"id":"n1","label":"Map Repo","role":"planner","status":"completed","detail":"Mapped modules","x":36,"y":32}]"#.into(),
            swarm_sessions_json: r#"[{"id":"sw-a","objective":"Review alpha","lanes":[]}]"#.into(),
            updated_at: String::new(),
        };
        db.save_workspace_snapshot(&snap).expect("save");

        let list = db.list_workspace_snapshots().expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].thread_count, 2);
        assert_eq!(list[0].finding_count, 1);
        assert_eq!(list[0].scope_rule_count, 1);

        let exported = db.export_workspace_bundle("/tmp/ws-alpha").expect("export");
        assert!(!exported.contains("Bearer secret"), "sanitized bundle must omit raw HTTP captures");

        let imported = db
            .import_workspace_bundle("/tmp/ws-beta", &exported)
            .expect("import");
        assert_eq!(imported.workspace_root, "/tmp/ws-beta");
        assert_eq!(imported.engagement_name, "Alpha Project");
        assert_eq!(imported.http_records_json, "[]");
        assert!(imported.intent_nodes_json.contains("Map Repo"));
        assert!(imported.swarm_sessions_json.contains("Review alpha"));
        // Verify safety flags are enforced/hardened on import
        let imported_threads: serde_json::Value = serde_json::from_str(&imported.threads_json).unwrap();
        assert_eq!(imported_threads[0]["config"]["scrubWorkerEnv"], true);
        assert_eq!(imported_threads[0]["config"]["quarantineTargetData"], true);
        assert_eq!(imported_threads[0]["config"]["executionPolicy"], "ask");
        assert_eq!(imported_threads[0]["config"]["policy"], "ask");
        assert_eq!(imported_threads[0]["config"]["chatTemplateKwargsJson"], "");
        assert_eq!(imported_threads[0]["config"]["activeMcpServers"], serde_json::json!([]));

        // Reject bad schema, non-array fields, malformed array elements, missing/invalid cvss, missing detail, and malformed messages
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":99,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[]","findingsJson":"[]","threadsJson":"[]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"{}","findingsJson":"[]","threadsJson":"[]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[null]","findingsJson":"[]","threadsJson":"[]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[]","findingsJson":"[{\"id\":\"f1\",\"title\":\"NoCvss\",\"severity\":\"high\"}]","threadsJson":"[]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[]","findingsJson":"[{\"id\":\"f1\",\"title\":\"BadCvss\",\"severity\":\"high\",\"cvss\":15.0}]","threadsJson":"[]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[]","findingsJson":"[]","threadsJson":"[]","intentNodesJson":"[{\"id\":\"n1\",\"label\":\"NoDetail\",\"role\":\"objective\",\"status\":\"active\",\"x\":0,\"y\":0}]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[]","findingsJson":"[]","threadsJson":"[{}]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[]","findingsJson":"[]","threadsJson":"[{\"id\":\"t1\",\"title\":\"T\",\"messages\":[{\"id\":\"m1\",\"role\":\"admin\",\"content\":\"x\"}],\"config\":{}}]"}"#).is_err());
        assert!(db.import_workspace_bundle("/tmp/ws-bad", r#"{"schemaVersion":1,"exportedAt":"","workspaceRoot":"","engagementName":"","scopeRulesJson":"[]","findingsJson":"[]","threadsJson":"[]","swarmSessionsJson":"[{\"id\":\"s1\",\"objective\":\"ok\",\"lanes\":[null]}]"}"#).is_err());

        assert!(db.delete_workspace_snapshot("/tmp/ws-alpha").expect("delete"));
        assert!(!db.delete_workspace_snapshot("/tmp/ws-alpha").expect("delete again"));
        assert_eq!(db.list_workspace_snapshots().expect("list2").len(), 1);

        let _ = fs::remove_file(tmp);
    }

    #[test]
    fn configures_busy_timeout_owner_permissions_and_snapshot_size_cap() {
        let tmp = std::env::temp_dir().join(format!("abliterated-hardening-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");

        // Verify PRAGMA busy_timeout >= 5000ms
        let busy_ms: i64 = {
            let conn = db.conn.lock().unwrap();
            conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .expect("query busy_timeout")
        };
        assert!(busy_ms >= 5000, "Expected busy_timeout >= 5000ms, got {busy_ms}");

        // Trigger a write so WAL/SHM sidecars are created, then verify 0600 mode on Unix
        let snap = WorkspaceSnapshot {
            workspace_root: "/tmp/perm-check".into(),
            engagement_name: "Perm Check".into(),
            scope_rules_json: "[]".into(),
            findings_json: "[]".into(),
            threads_json: "[]".into(),
            http_records_json: "[]".into(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: String::new(),
        };
        db.save_workspace_snapshot(&snap).expect("save small snap");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Expected 0600 permissions on SQLite DB file");
        }

        // Oversized (>25 MiB) workspace snapshot must be rejected cleanly
        let huge = WorkspaceSnapshot {
            workspace_root: "/tmp/huge".into(),
            engagement_name: "Huge".into(),
            scope_rules_json: "[]".into(),
            findings_json: "[]".into(),
            threads_json: "[]".into(),
            http_records_json: "x".repeat(MAX_SNAPSHOT_JSON_BYTES + 16),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: String::new(),
        };
        assert!(db.save_workspace_snapshot(&huge).is_err());

        // Oversized (>8 MiB) checkpoint payload must be rejected cleanly
        let huge_after = "z".repeat(MAX_CHECKPOINT_PAYLOAD_BYTES + 16);
        assert!(db.record_checkpoint("t1", "/tmp/perm-check/big.txt", "fs_write_file", None, &huge_after).is_err());

        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }

    #[test]
    fn migrates_legacy_workspace_state_missing_intent_nodes_column() {
        let tmp = std::env::temp_dir().join(format!("abliterated-legacy-{}.db", Uuid::new_v4()));
        {
            let conn = Connection::open(&tmp).expect("create legacy db");
            conn.execute_batch(
                "CREATE TABLE workspace_state (
                    workspace_root TEXT PRIMARY KEY,
                    engagement_name TEXT NOT NULL,
                    scope_rules_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    threads_json TEXT NOT NULL,
                    http_records_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO workspace_state VALUES ('/tmp/old', 'Legacy', '[]', '[]', '[]', '[]', '2026-01-01T00:00:00Z');",
            )
            .expect("seed legacy row");
        }
        let db = Database::open_at(tmp.clone()).expect("migrate legacy db");
        let loaded = db.load_workspace_snapshot("/tmp/old").expect("load legacy").unwrap();
        assert_eq!(loaded.engagement_name, "Legacy");
        assert_eq!(loaded.intent_nodes_json, "[]");
        assert_eq!(loaded.swarm_sessions_json, "[]");
        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }

    #[test]
    fn reports_storage_stats_prunes_checkpoints_and_compacts_db() {
        let tmp = std::env::temp_dir().join(format!("abliterated-storage-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");

        let snap = WorkspaceSnapshot {
            workspace_root: "/tmp/ws-stats".into(),
            engagement_name: "Stats Test".into(),
            scope_rules_json: "[]".into(),
            findings_json: r#"[{"id":"f1","title":"Check","severity":"low"}]"#.into(),
            threads_json: r#"[{"id":"t1","title":"Main","messages":[],"config":{}}]"#.into(),
            http_records_json: r#"[{"id":"r1"},{"id":"r2"}]"#.into(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: r#"[{"id":"sw1","objective":"Test","lanes":[]}]"#.into(),
            updated_at: String::new(),
        };
        db.save_workspace_snapshot(&snap).expect("save");

        let c1 = db.record_checkpoint("t1", "/tmp/ws-stats/a.ts", "fs_write_file", None, &"a".repeat(2048)).expect("c1");
        let _c2 = db.record_checkpoint("t1", "/tmp/ws-stats/b.ts", "fs_write_file", None, &"b".repeat(2048)).expect("c2");
        let _c3 = db.record_checkpoint("t1", "/tmp/ws-stats/c.ts", "fs_write_file", None, &"c".repeat(2048)).expect("c3");
        db.mark_checkpoint_reverted(&c1.id).expect("revert c1");

        let st = db.storage_stats().expect("stats");
        assert_eq!(st.workspace_count, 1);
        assert_eq!(st.total_threads, 1);
        assert_eq!(st.total_findings, 1);
        assert_eq!(st.total_http_records, 2);
        assert_eq!(st.total_swarm_sessions, 1);
        assert_eq!(st.checkpoint_count, 3);
        assert_eq!(st.reverted_checkpoint_count, 1);
        assert!(st.checkpoint_payload_bytes >= 6144);
        assert!(st.total_disk_bytes > 0);

        let pruned_rev = db.prune_checkpoints(0, true).expect("prune reverted");
        assert_eq!(pruned_rev, 1);
        assert_eq!(db.storage_stats().unwrap().checkpoint_count, 2);

        let pruned_old = db.prune_checkpoints(1, false).expect("keep latest 1");
        assert_eq!(pruned_old, 1);
        let after_compact = db.compact_storage().expect("compact");
        assert_eq!(after_compact.checkpoint_count, 1);
        assert_eq!(after_compact.wal_bytes, 0, "Expected WAL to be truncated to 0 bytes after compact_storage");

        // Clamped list_checkpoints must handle extreme values (0 and usize::MAX) safely without wrapping to -1
        assert_eq!(db.list_checkpoints(0).expect("clamp min").len(), 1);
        assert_eq!(db.list_checkpoints(usize::MAX).expect("clamp max").len(), 1);

        // Bundle validators must reject excessive array lengths
        let too_many_rules: Vec<serde_json::Value> = (0..=MAX_BUNDLE_SCOPE_RULES)
            .map(|i| serde_json::json!({"id": format!("r{i}"), "pattern": "example.com", "mode": "allow"}))
            .collect();
        let huge_rules_json = serde_json::to_string(&too_many_rules).unwrap();
        assert!(validate_scope_rules_json(&huge_rules_json).is_err());

        // FindingItem contract statuses ("draft" | "confirmed" | "reported" | "patched") must roundtrip cleanly
        let findings_bundle_json = serde_json::json!([
            {"id": "f-draft", "title": "Draft", "severity": "low", "cvss": 3.1, "status": "draft"},
            {"id": "f-conf", "title": "Confirmed", "severity": "high", "cvss": 8.4, "status": "confirmed"},
            {"id": "f-rep", "title": "Reported", "severity": "medium", "cvss": 5.3, "status": "reported"},
            {"id": "f-pat", "title": "Patched", "severity": "info", "cvss": 0.0, "status": "patched"}
        ])
        .to_string();
        assert!(
            validate_findings_json(&findings_bundle_json).is_ok(),
            "All canonical FindingItem statuses must validate"
        );
        let snap_roundtrip = WorkspaceSnapshot {
            workspace_root: "/tmp/ws-findings-rt".into(),
            engagement_name: "Findings Roundtrip".into(),
            scope_rules_json: "[]".into(),
            findings_json: findings_bundle_json,
            threads_json: "[]".into(),
            http_records_json: "[]".into(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: String::new(),
        };
        db.save_workspace_snapshot(&snap_roundtrip).expect("save rt");
        let exported = db
            .export_workspace_bundle("/tmp/ws-findings-rt")
            .expect("export rt");
        let imported = db
            .import_workspace_bundle("/tmp/ws-findings-rt-copy", &exported)
            .expect("import rt with confirmed/patched findings");
        assert!(imported.findings_json.contains("\"confirmed\""));
        assert!(imported.findings_json.contains("\"patched\""));

        let bad_status_json = serde_json::json!([
            {"id": "f-bad", "title": "Bad", "severity": "low", "cvss": 2.0, "status": "unknown_state"}
        ])
        .to_string();
        assert!(validate_findings_json(&bad_status_json).is_err());

        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }

    #[test]
    fn guard_14_db_refuses_symlinks_hardens_imported_bundles_and_uses_64bit_checkpoint_ids() {
        // Refuse symlink DB and symlink -wal sidecar without touching target
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let dir = std::env::temp_dir().join(format!("abliterated-w14-db-sym-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let victim = dir.join("victim.txt");
            fs::write(&victim, "keep-intact").unwrap();
            fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();

            let sym_db = dir.join("sym.db");
            symlink(&victim, &sym_db).unwrap();
            assert!(Database::open_at(sym_db).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-intact");
            assert_eq!(fs::metadata(&victim).unwrap().permissions().mode() & 0o777, 0o644);

            let real_db = dir.join("real.db");
            let sym_wal = sidecar_path(&real_db, "-wal");
            symlink(&victim, &sym_wal).unwrap();
            assert!(Database::open_at(real_db).is_err());
            assert_eq!(fs::metadata(&victim).unwrap().permissions().mode() & 0o777, 0o644);
            let _ = fs::remove_dir_all(&dir);
        }

        // Bundle import hardens ZDR/sendStoreFalse/policy, sanitizes swarm status & budget,
        // rejects NUL workspace root, bounds engagementName, and checkpoints use 16-hex-char IDs
        let tmp = std::env::temp_dir().join(format!("abliterated-w14-bundle-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");

        let huge_eng = "E".repeat(10_000);
        let crafted_bundle = serde_json::json!({
            "schemaVersion": WORKSPACE_BUNDLE_SCHEMA_VERSION,
            "exportedAt": "2026-12-15T00:00:00Z",
            "workspaceRoot": "/tmp/src",
            "engagementName": huge_eng,
            "scopeRulesJson": "[]",
            "findingsJson": "[]",
            "threadsJson": serde_json::json!([{
                "id": "t1",
                "title": "Imported",
                "messages": [],
                "config": {
                    "zdrEnabled": false,
                    "sendStoreFalse": false,
                    "policy": "auto-in-scope",
                    "executionPolicy": "auto-in-scope",
                    "scrubWorkerEnv": false,
                    "quarantineTargetData": false
                }
            }]).to_string(),
            "intentNodesJson": "[]",
            "swarmSessionsJson": serde_json::json!([{
                "id": "sw1",
                "objective": "Audit",
                "status": "running",
                "tokenBudget": -500,
                "lanes": [{
                    "id": "l1",
                    "title": "Lane 1",
                    "threadId": "t1",
                    "status": "running"
                }]
            }]).to_string()
        })
        .to_string();

        assert!(db.import_workspace_bundle("/tmp/bad\0root", &crafted_bundle).is_err());
        let imported = db
            .import_workspace_bundle("/tmp/ws-w14", &crafted_bundle)
            .expect("import hardened bundle");
        assert!(imported.engagement_name.chars().count() <= 160);

        let threads: serde_json::Value = serde_json::from_str(&imported.threads_json).unwrap();
        assert_eq!(threads[0]["config"]["zdrEnabled"], true);
        assert_eq!(threads[0]["config"]["sendStoreFalse"], true);
        assert_eq!(threads[0]["config"]["policy"], "ask");
        assert_eq!(threads[0]["config"]["executionPolicy"], "ask");

        let swarms: serde_json::Value = serde_json::from_str(&imported.swarm_sessions_json).unwrap();
        assert_eq!(swarms[0]["status"], "stopped");
        assert!(swarms[0].get("tokenBudget").is_none());
        assert_eq!(swarms[0]["lanes"][0]["status"], "paused");

        // Unrecognized or non-string swarm/lane statuses normalize strictly to contract values
        let bad_status_bundle = serde_json::json!({
            "schemaVersion": WORKSPACE_BUNDLE_SCHEMA_VERSION,
            "exportedAt": "2026-12-15T00:00:00Z",
            "workspaceRoot": "/tmp/src",
            "engagementName": "Status Norm",
            "scopeRulesJson": "[]",
            "findingsJson": "[]",
            "threadsJson": "[]",
            "intentNodesJson": "[]",
            "swarmSessionsJson": serde_json::json!([{
                "id": "sw-bad",
                "objective": "Check status",
                "status": "paused",
                "readOnlyLanes": false,
                "lanes": [{
                    "id": "l-bad",
                    "title": "Lane",
                    "threadId": "t1",
                    "status": 42,
                    "readOnly": false
                }]
            }]).to_string()
        })
        .to_string();
        let imported2 = db
            .import_workspace_bundle("/tmp/ws-w25-status", &bad_status_bundle)
            .expect("import status-normalized bundle");
        let swarms2: serde_json::Value = serde_json::from_str(&imported2.swarm_sessions_json).unwrap();
        assert_eq!(swarms2[0]["status"], "stopped");
        assert_eq!(swarms2[0]["readOnlyLanes"], true);
        assert_eq!(swarms2[0]["lanes"][0]["status"], "paused");
        assert_eq!(swarms2[0]["lanes"][0]["readOnly"], true);

        let chk = db
            .record_checkpoint("t1", "/tmp/ws-w14/a.rs", "fs_write_file", None, "ok")
            .expect("record checkpoint");
        assert_eq!(chk.id.len(), "chk-".len() + 16);

        // save_workspace_snapshot rejects empty, NUL, and oversized root/engagement_name
        let base_snap = WorkspaceSnapshot {
            workspace_root: "/tmp/valid".into(),
            engagement_name: "Valid".into(),
            scope_rules_json: "[]".into(),
            findings_json: "[]".into(),
            threads_json: "[]".into(),
            http_records_json: "[]".into(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: String::new(),
        };
        assert!(db
            .save_workspace_snapshot(&WorkspaceSnapshot {
                workspace_root: "   ".into(),
                ..base_snap.clone()
            })
            .is_err());
        assert!(db
            .save_workspace_snapshot(&WorkspaceSnapshot {
                workspace_root: "/tmp/bad\0root".into(),
                ..base_snap.clone()
            })
            .is_err());
        assert!(db
            .save_workspace_snapshot(&WorkspaceSnapshot {
                workspace_root: "/".repeat(5000),
                ..base_snap.clone()
            })
            .is_err());
        assert!(db
            .save_workspace_snapshot(&WorkspaceSnapshot {
                engagement_name: "A".repeat(600),
                ..base_snap.clone()
            })
            .is_err());

        // save/load/delete consistently persist and query trimmed workspace_root
        db.save_workspace_snapshot(&WorkspaceSnapshot {
            workspace_root: "  /tmp/ws-trim-w28  ".into(),
            engagement_name: "Trimmed".into(),
            ..base_snap.clone()
        })
        .expect("save trimmed root");
        let loaded = db
            .load_workspace_snapshot("/tmp/ws-trim-w28")
            .expect("load trimmed")
            .expect("row exists");
        assert_eq!(loaded.workspace_root, "/tmp/ws-trim-w28");
        assert_eq!(loaded.engagement_name, "Trimmed");
        assert!(db
            .delete_workspace_snapshot("\t/tmp/ws-trim-w28\n")
            .expect("delete trimmed"));
        assert!(db
            .load_workspace_snapshot("/tmp/ws-trim-w28")
            .expect("load after delete")
            .is_none());

        // list_workspace_snapshots returns nested thread & swarm summaries + exists_on_disk
        let real_ws = std::env::temp_dir().join(format!("abliterated-db-ws-{}", Uuid::new_v4()));
        fs::create_dir_all(&real_ws).expect("create temp ws dir");
        let real_ws_str = real_ws.to_string_lossy().to_string();
        db.save_workspace_snapshot(&WorkspaceSnapshot {
            workspace_root: real_ws_str.clone(),
            engagement_name: "Tree Summary Test".into(),
            threads_json: serde_json::json!([
                {
                    "id": "th-coord",
                    "title": "Auth Swarm Coordinator",
                    "pinned": true,
                    "swarmId": "sw-1",
                    "swarmLaneRole": "coordinator",
                    "createdAt": "2026-12-16T00:00:00Z",
                    "messages": [{ "id": "m1" }, { "id": "m2" }]
                },
                {
                    "id": "th-lane-1",
                    "title": "Lane 1 — JWT",
                    "pinned": false,
                    "swarmId": "sw-1",
                    "swarmLaneId": "lane-1",
                    "swarmLaneRole": "worker",
                    "createdAt": "2026-12-16T00:01:00Z",
                    "messages": [{ "id": "m3" }]
                }
            ])
            .to_string(),
            swarm_sessions_json: serde_json::json!([
                {
                    "id": "sw-1",
                    "title": "Auth Audit Swarm",
                    "status": "stopped",
                    "coordinatorThreadId": "th-coord",
                    "lanes": [{ "id": "lane-1", "threadId": "th-lane-1" }]
                }
            ])
            .to_string(),
            ..base_snap.clone()
        })
        .expect("save tree summary snapshot");
        let list = db.list_workspace_snapshots().expect("list snapshots");
        let summary = list
            .iter()
            .find(|s| s.workspace_root == real_ws_str)
            .expect("summary present");
        assert!(summary.exists_on_disk);
        assert_eq!(summary.threads.len(), 2);
        assert_eq!(summary.threads[0].id, "th-coord");
        assert!(summary.threads[0].pinned);
        assert_eq!(summary.threads[0].message_count, 2);
        assert_eq!(summary.threads[0].swarm_id.as_deref(), Some("sw-1"));
        assert_eq!(summary.threads[1].swarm_lane_id.as_deref(), Some("lane-1"));
        assert_eq!(summary.swarms.len(), 1);
        assert_eq!(summary.swarms[0].id, "sw-1");
        assert_eq!(summary.swarms[0].coordinator_thread_id, "th-coord");
        assert_eq!(summary.swarms[0].lane_count, 1);
        let _ = fs::remove_dir_all(&real_ws);

        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }

    #[test]
    fn workspace_scoped_checkpoints_isolate_and_cascade_delete() {
        let tmp = std::env::temp_dir().join(format!("abliterated-chk-iso-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");

        let ws_a = "/tmp/ws-alpha";
        let ws_b = "/tmp/ws-beta";
        let snap_a = WorkspaceSnapshot {
            workspace_root: ws_a.into(),
            engagement_name: "Alpha".into(),
            scope_rules_json: "[]".into(),
            findings_json: "[]".into(),
            threads_json: "[]".into(),
            http_records_json: "[]".into(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: String::new(),
        };
        let snap_b = WorkspaceSnapshot {
            workspace_root: ws_b.into(),
            engagement_name: "Beta".into(),
            ..snap_a.clone()
        };
        db.save_workspace_snapshot(&snap_a).expect("save a");
        db.save_workspace_snapshot(&snap_b).expect("save b");

        let c_a1 = db
            .record_checkpoint_in_workspace("t-a1", ws_a, "/tmp/ws-alpha/src/a.rs", "fs_write_file", None, "a1")
            .expect("chk a1");
        let c_a2 = db
            .record_checkpoint_in_workspace("t-a2", ws_a, "/tmp/ws-alpha/src/b.rs", "fs_write_file", None, "a2")
            .expect("chk a2");
        let c_b1 = db
            .record_checkpoint_in_workspace("t-b1", ws_b, "/tmp/ws-beta/src/c.rs", "fs_write_file", None, "b1")
            .expect("chk b1");

        // Workspace-filtered listing strictly isolates checkpoints across workspaces
        let list_a = db.list_checkpoints_for_workspace(50, Some(ws_a)).expect("list a");
        let list_b = db.list_checkpoints_for_workspace(50, Some(ws_b)).expect("list b");
        assert_eq!(list_a.len(), 2);
        assert!(list_a.iter().all(|c| c.id == c_a1.id || c.id == c_a2.id));
        assert_eq!(list_b.len(), 1);
        assert_eq!(list_b[0].id, c_b1.id);

        // Thread deletion removes only the deleted thread's checkpoints
        let deleted_t = db
            .delete_checkpoints_for_threads(&["t-a1".into()])
            .expect("delete t-a1");
        assert_eq!(deleted_t, 1);
        let list_a_after_thread = db.list_checkpoints_for_workspace(50, Some(ws_a)).expect("list a2");
        assert_eq!(list_a_after_thread.len(), 1);
        assert_eq!(list_a_after_thread[0].id, c_a2.id);

        // Workspace deletion cascades remaining checkpoints for ws_a without touching ws_b
        assert!(db.delete_workspace_snapshot(ws_a).expect("delete ws_a"));
        assert!(db.list_checkpoints_for_workspace(50, Some(ws_a)).expect("list a empty").is_empty());
        assert_eq!(db.list_checkpoints_for_workspace(50, Some(ws_b)).expect("list b intact").len(), 1);

        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }

    #[test]
    fn atomic_upsert_finding_preserves_threads_and_handles_legacy_checkpoint_filtering() {
        let tmp = std::env::temp_dir().join(format!("abliterated-atomic-finding-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");

        let ws = std::env::temp_dir().join(format!("abliterated-atomic-ws-{}", Uuid::new_v4()));
        fs::create_dir_all(&ws).expect("create ws");
        let ws_str = ws.to_string_lossy().to_string();
        let threads_payload = r#"[{"id":"t-keep","title":"Active Thread","messages":[{"id":"m1","role":"user","content":"do not clobber"}]}]"#;

        let snap = WorkspaceSnapshot {
            workspace_root: ws_str.clone(),
            engagement_name: "Atomic Test".into(),
            scope_rules_json: "[]".into(),
            findings_json: "[]".into(),
            threads_json: threads_payload.into(),
            http_records_json: "[]".into(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: String::new(),
        };
        db.save_workspace_snapshot(&snap).expect("save snap");

        // Atomic finding upsert must update findings_json WITHOUT clobbering threads_json
        let finding = serde_json::json!({
            "id": "f-001",
            "title": "SQL Injection in login",
            "severity": "critical",
            "cvss": 9.8,
            "status": "confirmed"
        });
        let (updated_existing, total) = db
            .upsert_finding_in_workspace(&ws_str, None, finding)
            .expect("atomic insert");
        assert!(!updated_existing);
        assert_eq!(total, 1);

        let canon_str = fs::canonicalize(&ws)
            .map(|p| p.to_string_lossy().to_string())
            .ok();
        let finding_v2 = serde_json::json!({
            "id": "f-001",
            "title": "SQL Injection in login (verified)",
            "severity": "critical",
            "cvss": 9.8,
            "status": "confirmed"
        });
        let (updated_existing2, total2) = db
            .upsert_finding_in_workspace(&ws_str, canon_str.as_deref(), finding_v2)
            .expect("atomic update");
        assert!(updated_existing2);
        assert_eq!(total2, 1);

        let reloaded = db
            .load_workspace_snapshot(&ws_str)
            .expect("load snap")
            .expect("snap exists");
        assert_eq!(reloaded.threads_json, threads_payload);
        assert!(reloaded.findings_json.contains("SQL Injection in login (verified)"));

        // Legacy unscoped checkpoint must still be returned even when 520 newer checkpoints exist in another workspace
        let legacy_file = ws.join("src/main.rs");
        let legacy_chk = db
            .record_checkpoint_in_workspace("t-keep", "", &legacy_file.to_string_lossy(), "fs_write_file", None, "fn main() {}")
            .expect("legacy chk");
        for i in 0..520 {
            db.record_checkpoint_in_workspace(
                "t-other",
                "/tmp/other-workspace-flood",
                &format!("/tmp/other-workspace-flood/file_{i}.rs"),
                "fs_write_file",
                None,
                "x",
            )
            .expect("flood chk");
        }
        let filtered = db
            .list_checkpoints_for_workspace(20, Some(&ws_str))
            .expect("list filtered");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, legacy_chk.id);

        let _ = fs::remove_dir_all(&ws);
        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }

    #[test]
    fn guard_39_symlink_dedup_per_ws_checkpoints_and_subagent_delete() {
        let tmp = std::env::temp_dir().join(format!("abliterated-g39-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");
        let base_dir = std::env::temp_dir().join(format!("abliterated-g39-ws-{}", Uuid::new_v4()));
        let real_ws = base_dir.join("real_ws");
        fs::create_dir_all(&real_ws).expect("create real_ws");
        let real_str = real_ws.to_string_lossy().to_string();

        // 1. Symlink / trailing-slash alias saves MUST deduplicate into 1 workspace_state row (P1-2)
        #[cfg(unix)]
        let alias_str = {
            let link_ws = base_dir.join("link_ws");
            std::os::unix::fs::symlink(&real_ws, &link_ws).expect("symlink");
            link_ws.to_string_lossy().to_string()
        };
        #[cfg(not(unix))]
        let alias_str = format!("{real_str}/");

        let make_snap = |root: &str, name: &str| WorkspaceSnapshot {
            workspace_root: root.into(),
            engagement_name: name.into(),
            scope_rules_json: "[]".into(),
            findings_json: "[]".into(),
            threads_json: "[]".into(),
            http_records_json: "[]".into(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: Utc::now().to_rfc3339(),
        };
        db.save_workspace_snapshot(&make_snap(&real_str, "First")).expect("save real");
        db.save_workspace_snapshot(&make_snap(&alias_str, "Updated Via Alias")).expect("save alias");
        let list = db.list_workspace_snapshots().expect("list snaps");
        assert_eq!(list.len(), 1, "Symlink alias must NOT create duplicate workspace_state rows");
        assert_eq!(list[0].engagement_name, "Updated Via Alias");

        // 2. Deleting parent thread atomically deletes BOTH parent AND nested `-sub-*` subagent checkpoints (P1-7)
        db.record_checkpoint_in_workspace("t-parent", &real_str, &format!("{real_str}/a.rs"), "fs_write_file", None, "a").unwrap();
        db.record_checkpoint_in_workspace("t-parent-sub-abcd1234", &real_str, &format!("{real_str}/b.rs"), "fs_edit_patch", Some("x"), "y").unwrap();
        db.record_checkpoint_in_workspace("t-keep", &real_str, &format!("{real_str}/c.rs"), "fs_write_file", None, "c").unwrap();
        let removed = db.delete_checkpoints_for_threads(&["t-parent".into()]).expect("del parent+sub");
        assert_eq!(removed, 2, "Must delete both parent and child -sub- checkpoints atomically");
        let rem_chks = db.list_checkpoints_for_workspace(20, Some(&real_str)).unwrap();
        assert_eq!(rem_chks.len(), 1);
        assert_eq!(rem_chks[0].thread_id, "t-keep");

        // 3. import_workspace_bundle clears stale target-workspace checkpoints before saving (P1-1)
        let bundle = db.export_workspace_bundle(&real_str).expect("export bundle");
        db.import_workspace_bundle(&real_str, &bundle).expect("import bundle");
        let post_import_chks = db.list_checkpoints_for_workspace(20, Some(&real_str)).unwrap();
        assert_eq!(post_import_chks.len(), 0, "import_workspace_bundle must clear stale target checkpoints");

        // 4. storage_stats succeeds cleanly outside DB lock
        let stats = db.storage_stats().expect("storage_stats");
        assert_eq!(stats.workspace_count, 1);

        // 5. link_checkpoint_pair atomically links two checkpoints bidirectionally
        let c1 = db
            .record_checkpoint_in_workspace("t-link", &real_str, &format!("{real_str}/src.rs"), "fs_move_file", Some("old"), "")
            .expect("c1");
        let c2 = db
            .record_checkpoint_in_workspace("t-link", &real_str, &format!("{real_str}/dst.rs"), "fs_move_file", None, "old")
            .expect("c2");
        db.link_checkpoint_pair(&c1.id, &c2.id).expect("link pair");
        let loaded1 = db.get_checkpoint(&c1.id).unwrap().expect("loaded1");
        let loaded2 = db.get_checkpoint(&c2.id).unwrap().expect("loaded2");
        assert_eq!(loaded1.linked_checkpoint_id.as_deref(), Some(c2.id.as_str()));
        assert_eq!(loaded2.linked_checkpoint_id.as_deref(), Some(c1.id.as_str()));

        let _ = fs::remove_dir_all(&base_dir);
        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }
}
