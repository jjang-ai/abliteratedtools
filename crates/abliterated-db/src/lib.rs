// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::platform_info;
use chrono::Utc;
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnCheckpointRecord {
    pub workspace_root: String,
    pub thread_id: String,
    pub round_idx: u32,
    pub reason: String,
    pub payload_json: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditorDraftRecord {
    pub workspace_root: String,
    pub file_path: String,
    pub content: String,
    pub saved_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalSearchHit {
    pub workspace_root: String,
    pub entity_kind: String,
    pub entity_id: String,
    pub title: String,
    pub snippet: String,
}

fn secret_scrub_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?x)
            \b(?:
                lyber_[A-Za-z0-9_-]{8,}
                | sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{16,}
                | sk-(?:proj|svcacct|live)-[A-Za-z0-9_-]{16,}
                | sk-[A-Za-z0-9]{24,}
                | ghp_[A-Za-z0-9]{20,}
                | github_pat_[A-Za-z0-9_]{20,}
                | AKIA[0-9A-Z]{16}
                | AIza[0-9A-Za-z_-]{30,}
                | pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{32,}
                | xox[baprs]-[0-9A-Za-z-]{10,}
                | glpat-[0-9A-Za-z_-]{20,}
                | npm_[A-Za-z0-9]{36}
            )\b
            | (?s:-----BEGIN\ [A-Z0-9\ ]{0,32}PRIVATE\ KEY-----.*?-----END\ [A-Z0-9\ ]{0,32}PRIVATE\ KEY-----)
            ",
        )
        .expect("valid secret scrub regex")
    })
}

fn header_secret_scrub_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)([^\r\n]{4,})")
            .expect("valid header scrub regex")
    })
}

/// Scrubs known API keys, PEM private keys, and sensitive HTTP header values from shareable exports.
pub fn scrub_secrets_for_export(raw: &str) -> String {
    let pass1 = secret_scrub_regex().replace_all(raw, "[REDACTED_SECRET]");
    header_secret_scrub_regex()
        .replace_all(&pass1, "${1}[REDACTED]")
        .into_owned()
}

/// Parses a JSON blob and scrubs secrets inside every unescaped `Value::String` leaf,
/// ensuring `\n`-escaped HTTP headers and multi-line PEM keys inside compact JSON are
/// properly redacted without corrupting JSON syntax.
fn scrub_json_string_leaves(raw_json: &str) -> String {
    fn walk(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::String(s) => {
                *s = scrub_secrets_for_export(s);
            }
            serde_json::Value::Array(arr) => {
                for item in arr.iter_mut() {
                    walk(item);
                }
            }
            serde_json::Value::Object(map) => {
                for item in map.values_mut() {
                    walk(item);
                }
            }
            _ => {}
        }
    }
    match serde_json::from_str::<serde_json::Value>(raw_json) {
        Ok(mut val) => {
            walk(&mut val);
            serde_json::to_string(&val).unwrap_or_else(|_| scrub_secrets_for_export(raw_json))
        }
        Err(_) => scrub_secrets_for_export(raw_json),
    }
}

fn hash_json_value(v: &serde_json::Value) -> String {
    let serialized = serde_json::to_string(v).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(serialized.as_bytes());
    hex::encode(h.finalize())
}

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
pub const MAX_WORKSPACE_BUNDLE_BYTES: usize = 25 * 1024 * 1024;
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

fn is_risky_imported_allow_pattern(pattern: &str) -> bool {
    let low = pattern.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "*" | "*.*" | "0.0.0.0/0" | "::/0" | "http://*" | "https://*"
    ) {
        return true;
    }
    low.contains("169.254.")
        || low.contains("100.100.100.200")
        || low.contains("metadata.google.internal")
        || low.contains("metadata.azure.internal")
        || low.contains("::ffff:169.")
        || low.contains("a9fe:a9fe")
}

fn validate_scope_rules_json(raw: &str) -> Result<String, String> {
    let mut val = serde_json::from_str::<serde_json::Value>(raw)
        .map_err(|e| format!("Invalid JSON in scopeRulesJson: {e}"))?;
    let arr = val
        .as_array_mut()
        .ok_or_else(|| "Expected JSON array in scopeRulesJson".to_string())?;
    if arr.len() > MAX_BUNDLE_SCOPE_RULES {
        return Err(format!(
            "scopeRulesJson exceeds maximum allowed {MAX_BUNDLE_SCOPE_RULES} rules"
        ));
    }
    let mut seen_ids = std::collections::HashSet::new();
    let mut deduped = Vec::with_capacity(arr.len());
    for (idx, item) in arr.drain(..).enumerate() {
        let mut item = item;
        let obj = item
            .as_object_mut()
            .ok_or_else(|| format!("scopeRulesJson[{idx}] must be an object"))?;
        let id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("scopeRulesJson[{idx}].id must be a non-empty string"))?
            .to_string();
        let pat = obj
            .get("pattern")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("scopeRulesJson[{idx}].pattern must be a non-empty string"))?
            .to_string();
        let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(mode, "allow" | "deny") {
            return Err(format!("scopeRulesJson[{idx}].mode must be 'allow' or 'deny'"));
        }
        // Imported bundles must never silently arm blanket wildcards or cloud IMDS ALLOW rules.
        if mode == "allow" && is_risky_imported_allow_pattern(&pat) {
            obj.insert("enabled".into(), serde_json::Value::Bool(false));
        }
        if seen_ids.insert(id) {
            deduped.push(item);
        }
    }
    *arr = deduped;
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
    let mut seen_ids = std::collections::HashSet::new();
    let mut deduped = Vec::with_capacity(arr.len());
    for (idx, mut item) in arr.drain(..).enumerate() {
        let obj = item
            .as_object_mut()
            .ok_or_else(|| format!("findingsJson[{idx}] must be an object"))?;
        let id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("findingsJson[{idx}].id must be a non-empty string"))?
            .to_string();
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
        // Strip cross-workspace checkpoint and HTTP capture references on import
        obj.remove("checkpointId");
        obj.remove("evidenceHttpIds");
        if seen_ids.insert(id) {
            deduped.push(item);
        }
    }
    *arr = deduped;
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
    let mut seen_ids = std::collections::HashSet::new();
    let mut deduped = Vec::with_capacity(arr.len());
    for (idx, mut item) in arr.drain(..).enumerate() {
        let obj = item
            .as_object_mut()
            .ok_or_else(|| format!("threadsJson[{idx}] must be an object"))?;
        let id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("threadsJson[{idx}].id must be a non-empty string"))?
            .to_string();
        if obj.get("title").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
            obj.insert("title".into(), serde_json::Value::String("Session".into()));
        }
        if obj.get("subagentStatus").and_then(|v| v.as_str()) == Some("running") {
            obj.insert(
                "subagentStatus".into(),
                serde_json::Value::String("cancelled".into()),
            );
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
        if seen_ids.insert(id) {
            deduped.push(item);
        }
    }
    *arr = deduped;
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
        if lanes.len() > 16 {
            return Err(format!("swarmSessionsJson[{idx}].lanes exceeds maximum allowed 16 lanes"));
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

#[derive(Debug, Clone)]
struct RecentAgentFindingEntry {
    finding_id: String,
    payload_hash: String,
    prior_hashes: Vec<String>,
    finding: serde_json::Value,
    recorded_at: std::time::Instant,
}

type RecentAgentFindingsMap = std::collections::HashMap<String, Vec<RecentAgentFindingEntry>>;

pub struct Database {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    db_unavailable: AtomicBool,
    recent_agent_findings: Mutex<RecentAgentFindingsMap>,
}

impl Database {
    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        if self.db_unavailable.load(Ordering::Acquire) {
            return Err(
                "SQLite database is unavailable after a failed recovery; restart the application or re-run recovery."
                    .to_string(),
            );
        }
        self.conn.lock().map_err(|_| "DB lock poisoned".to_string())
    }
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
        // Run all schema creation, legacy migrations, FTS5 index, and turn_checkpoints inside a
        // single BEGIN IMMEDIATE transaction so concurrent launches never race on ALTER TABLE.
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA journal_mode = WAL;
            PRAGMA journal_size_limit = 67108864;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            ",
        )
        .map_err(|e| format!("SQLite pragma initialization failed: {e}"))?;

        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("SQLite migration lock failed: {e}"))?;
        let migrate_res: Result<(), String> = (|| {
            conn.execute_batch(
                "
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
                    reverted INTEGER NOT NULL DEFAULT 0,
                    linked_checkpoint_id TEXT
                );

                CREATE TABLE IF NOT EXISTS turn_checkpoints (
                    workspace_root TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    round_idx INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_root, thread_id)
                );

                CREATE TABLE IF NOT EXISTS editor_drafts (
                    workspace_root TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    content TEXT NOT NULL,
                    saved_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_root, file_path)
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS abliterated_fts USING fts5(
                    workspace_root UNINDEXED,
                    entity_kind UNINDEXED,
                    entity_id UNINDEXED,
                    title,
                    body,
                    tokenize='unicode61 remove_diacritics 2'
                );
                ",
            )
            .map_err(|e| format!("SQLite migration failed: {e}"))?;

            // Migrate legacy NOT NULL checkpoints table seamlessly if needed (preserving any newer columns)
            let (has_not_null_before, legacy_chk_cols): (bool, Vec<String>) = {
                let mut stmt = conn
                    .prepare("PRAGMA table_info(checkpoints)")
                    .map_err(|e| format!("Failed inspecting checkpoints schema: {e}"))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))
                    .map_err(|e| format!("Failed reading checkpoints schema: {e}"))?;
                let mut found = false;
                let mut cols = Vec::new();
                for row in rows {
                    let (col, notnull) =
                        row.map_err(|e| format!("Failed decoding checkpoints schema: {e}"))?;
                    if col == "before_content" && notnull == 1 {
                        found = true;
                    }
                    cols.push(col);
                }
                (found, cols)
            };
            if has_not_null_before {
                let ws_expr = if legacy_chk_cols.iter().any(|c| c == "workspace_root") {
                    "workspace_root"
                } else {
                    "''"
                };
                let link_expr = if legacy_chk_cols.iter().any(|c| c == "linked_checkpoint_id") {
                    "linked_checkpoint_id"
                } else {
                    "NULL"
                };
                let sql = format!(
                    "
                    CREATE TABLE checkpoints_v2 (
                        id TEXT PRIMARY KEY,
                        thread_id TEXT NOT NULL,
                        workspace_root TEXT NOT NULL DEFAULT '',
                        file_path TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        before_content TEXT,
                        after_content TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        reverted INTEGER NOT NULL DEFAULT 0,
                        linked_checkpoint_id TEXT
                    );
                    INSERT INTO checkpoints_v2 (id, thread_id, workspace_root, file_path, tool_name, before_content, after_content, created_at, reverted, linked_checkpoint_id)
                    SELECT id, thread_id, {ws_expr}, file_path, tool_name, before_content, after_content, created_at, reverted, {link_expr} FROM checkpoints;
                    DROP TABLE checkpoints;
                    ALTER TABLE checkpoints_v2 RENAME TO checkpoints;
                    "
                );
                conn.execute_batch(&sql)
                    .map_err(|e| format!("SQLite checkpoints migration failed: {e}"))?;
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

            // Migrate legacy checkpoints tables missing workspace_root or linked_checkpoint_id cleanly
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
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoints_ws_thread ON checkpoints (workspace_root, thread_id)",
                [],
            )
            .map_err(|e| format!("SQLite index idx_checkpoints_ws_thread failed: {e}"))?;
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoints_thread_id ON checkpoints (thread_id)",
                [],
            )
            .map_err(|e| format!("SQLite index idx_checkpoints_thread_id failed: {e}"))?;
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoints_linked_id ON checkpoints (linked_checkpoint_id) WHERE linked_checkpoint_id IS NOT NULL",
                [],
            )
            .map_err(|e| format!("SQLite index idx_checkpoints_linked_id failed: {e}"))?;
            // Backfill FTS5 cross-workspace index on upgrade if existing workspaces haven't been indexed yet.
            let fts_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM abliterated_fts", [], |r| r.get(0))
                .unwrap_or(0);
            if fts_count == 0 {
                let mut rows_to_index: Vec<(String, String, String, String)> = Vec::new();
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT workspace_root, findings_json, threads_json, http_records_json FROM workspace_state",
                ) {
                    if let Ok(iter) = stmt.query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    }) {
                        for row in iter.flatten() {
                            rows_to_index.push(row);
                        }
                    }
                }
                for (ws, findings, threads, http) in rows_to_index {
                    Self::refresh_fts_for_workspace_tx(&conn, &ws, &findings, &threads, &http);
                }
            }
            let existing_user_version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap_or(0);
            if existing_user_version < 8 {
                conn.execute_batch("PRAGMA user_version = 8;")
                    .map_err(|e| format!("SQLite user_version update failed: {e}"))?;
            }
            Ok(())
        })();
        match migrate_res {
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("SQLite migration COMMIT failed: {e}"));
                }
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }

        // Re-apply 0o600 AFTER WAL creation so -wal and -shm sidecar files are also owner-only
        #[cfg(unix)]
        enforce_owner_only_sqlite_files(&path)?;

        Ok(Self {
            db_path: path,
            conn: Mutex::new(conn),
            db_unavailable: AtomicBool::new(false),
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
        let conn = self.lock_conn()?;
        let now = Utc::now().to_rfc3339();
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting snapshot save transaction: {e}"))?;
        let tx_res: Result<Vec<String>, String> = (|| {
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
                // Also clear stale pre-import turn checkpoints and editor drafts for this workspace
                for tbl in ["turn_checkpoints", "editor_drafts"] {
                    let existing_ws: Vec<String> = {
                        let mut stmt = conn
                            .prepare(&format!("SELECT DISTINCT workspace_root FROM {tbl}"))
                            .map_err(|e| e.to_string())?;
                        let rows: Vec<String> = stmt
                            .query_map([], |r| r.get::<_, String>(0))
                            .map_err(|e| e.to_string())?
                            .flatten()
                            .filter(|k| workspace_root_matches_variants(k, &target_variants))
                            .collect();
                        rows
                    };
                    for ws_key in existing_ws {
                        conn.execute(
                            &format!("DELETE FROM {tbl} WHERE workspace_root = ?1"),
                            params![ws_key],
                        )
                        .map_err(|e| format!("Failed clearing stale {tbl}: {e}"))?;
                    }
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
                    let _ = conn.execute(
                        "DELETE FROM abliterated_fts WHERE workspace_root = ?1",
                        params![alias],
                    );
                }
            }
            let mut acked_finding_ids: Vec<String> = Vec::new();
            let merged_findings_json = if clear_workspace_checkpoints {
                snap.findings_json.clone()
            } else {
                // Read pending unacknowledged agent findings without mutating the cache BEFORE COMMIT!
                let mut pending_inserts: Vec<(String, serde_json::Value)> = Vec::new();
                let mut pending_updates: std::collections::HashMap<String, serde_json::Value> =
                    std::collections::HashMap::new();
                if let Ok(recent) = self.recent_agent_findings.lock() {
                    let now_inst = std::time::Instant::now();
                    if let Ok(incoming_arr) =
                        serde_json::from_str::<Vec<serde_json::Value>>(&snap.findings_json)
                    {
                        let incoming_by_id: std::collections::HashMap<String, String> = incoming_arr
                            .iter()
                            .filter_map(|v| {
                                let fid = v.get("id").and_then(|x| x.as_str())?;
                                Some((fid.to_string(), hash_json_value(v)))
                            })
                            .collect();
                        for (k, entries) in recent.iter() {
                            if !workspace_root_matches_variants(k, &target_variants) {
                                continue;
                            }
                            for entry in entries {
                                if now_inst.duration_since(entry.recorded_at).as_secs() >= 30 {
                                    continue;
                                }
                                match incoming_by_id.get(&entry.finding_id) {
                                    Some(inc_hash) if inc_hash == &entry.payload_hash => {
                                        // Frontend already reflects this exact agent revision!
                                        acked_finding_ids.push(entry.finding_id.clone());
                                    }
                                    Some(inc_hash)
                                        if entry.prior_hashes.iter().any(|h| h == inc_hash) =>
                                    {
                                        // Frontend still holds a stale pre-update revision — keep agent's update!
                                        pending_updates
                                            .insert(entry.finding_id.clone(), entry.finding.clone());
                                    }
                                    Some(_) => {
                                        // User modified the finding after agent write — acknowledge & keep user's edit.
                                        acked_finding_ids.push(entry.finding_id.clone());
                                    }
                                    None => {
                                        // Finding not yet reflected in frontend snapshot (unless explicitly deleted via acknowledge_finding_deleted)
                                        if !pending_inserts
                                            .iter()
                                            .any(|(id, _)| id == &entry.finding_id)
                                        {
                                            pending_inserts.push((
                                                entry.finding_id.clone(),
                                                entry.finding.clone(),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if pending_inserts.is_empty() && pending_updates.is_empty() {
                    snap.findings_json.clone()
                } else if let Ok(mut arr) =
                    serde_json::from_str::<Vec<serde_json::Value>>(&snap.findings_json)
                {
                    if !pending_updates.is_empty() {
                        for item in &mut arr {
                            if let Some(fid) = item.get("id").and_then(|v| v.as_str()) {
                                if let Some(fresh) = pending_updates.get(fid) {
                                    *item = fresh.clone();
                                }
                            }
                        }
                    }
                    for (_, fval) in pending_inserts {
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
            // Keep FTS5 cross-workspace search index synchronized atomically inside the same tx
            Self::refresh_fts_for_workspace_tx(
                &conn,
                &canonical_key,
                &merged_findings_json,
                &snap.threads_json,
                &snap.http_records_json,
            );
            Ok(acked_finding_ids)
        })();
        match tx_res {
            Ok(acked_finding_ids) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing workspace snapshot: {e}"));
                }
                // Mutate in-memory recent_agent_findings cache ONLY AFTER COMMIT succeeds!
                if let Ok(mut recent) = self.recent_agent_findings.lock() {
                    let now_inst = std::time::Instant::now();
                    if clear_workspace_checkpoints {
                        recent.retain(|k, _| !workspace_root_matches_variants(k, &target_variants));
                    } else {
                        for (k, entries) in recent.iter_mut() {
                            if workspace_root_matches_variants(k, &target_variants) {
                                entries.retain(|e| {
                                    !acked_finding_ids.contains(&e.finding_id)
                                        && now_inst.duration_since(e.recorded_at).as_secs() < 30
                                });
                            } else {
                                entries.retain(|e| {
                                    now_inst.duration_since(e.recorded_at).as_secs() < 30
                                });
                            }
                        }
                        recent.retain(|_, entries| !entries.is_empty());
                    }
                }
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Removes `finding_id` from the in-memory unacknowledged agent-finding cache when the user
    /// explicitly deletes a finding in the UI so it can never be resurrected on the next autosave.
    pub fn acknowledge_finding_deleted(&self, workspace_root: &str, finding_id: &str) {
        let trimmed_root = workspace_root.trim();
        let trimmed_id = finding_id.trim();
        if trimmed_root.is_empty() || trimmed_id.is_empty() {
            return;
        }
        let target_variants = workspace_root_variants(trimmed_root);
        if let Ok(mut recent) = self.recent_agent_findings.lock() {
            for (k, entries) in recent.iter_mut() {
                if workspace_root_matches_variants(k, &target_variants) {
                    entries.retain(|e| e.finding_id != trimmed_id);
                }
            }
            recent.retain(|_, entries| !entries.is_empty());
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

        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting finding upsert transaction: {e}"))?;

        struct UpsertCommitInfo {
            updated: bool,
            total: usize,
            committed_key: String,
            payload_hash: String,
            prior_hash: Option<String>,
            finding_for_cache: serde_json::Value,
        }

        let tx_res: Result<UpsertCommitInfo, String> = (|| {
            // Find an existing snapshot row matching raw, canonical, or normalized workspace root
            let mut matched_key: Option<(String, String, usize)> = None;
            for cand in &candidates {
                let mut stmt = conn
                    .prepare(
                        "SELECT workspace_root, findings_json,
                                LENGTH(CAST(scope_rules_json AS BLOB))
                                + LENGTH(CAST(threads_json AS BLOB))
                                + LENGTH(CAST(http_records_json AS BLOB))
                                + LENGTH(CAST(intent_nodes_json AS BLOB))
                                + LENGTH(CAST(swarm_sessions_json AS BLOB))
                         FROM workspace_state WHERE workspace_root = ?1",
                    )
                    .map_err(|e| e.to_string())?;
                let mut rows = stmt.query(params![cand]).map_err(|e| e.to_string())?;
                if let Some(row) = rows.next().map_err(|e| e.to_string())? {
                    matched_key = Some((
                        row.get::<_, String>(0).map_err(|e| e.to_string())?,
                        row.get::<_, String>(1).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(2).unwrap_or(0).max(0) as usize,
                    ));
                    break;
                }
            }
            if matched_key.is_none() {
                let mut stmt = conn
                    .prepare(
                        "SELECT workspace_root, findings_json,
                                LENGTH(CAST(scope_rules_json AS BLOB))
                                + LENGTH(CAST(threads_json AS BLOB))
                                + LENGTH(CAST(http_records_json AS BLOB))
                                + LENGTH(CAST(intent_nodes_json AS BLOB))
                                + LENGTH(CAST(swarm_sessions_json AS BLOB))
                         FROM workspace_state ORDER BY updated_at DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2).unwrap_or(0).max(0) as usize,
                        ))
                    })
                    .map_err(|e| e.to_string())?;
                for (rk, fj, other_bytes) in rows.flatten() {
                    if workspace_root_matches_variants(&rk, &target_variants) {
                        matched_key = Some((rk, fj, other_bytes));
                        break;
                    }
                }
            }

            let now = Utc::now().to_rfc3339();
            let other_cols_bytes = matched_key.as_ref().map(|(_, _, b)| *b).unwrap_or(0);
            let mut findings: Vec<serde_json::Value> = match matched_key.as_ref() {
                Some((_, fj, _)) if !fj.trim().is_empty() => {
                    serde_json::from_str(fj).map_err(|e| {
                        format!(
                            "Refusing to overwrite corrupt findings_json in workspace_state ({e}); repair or back up the workspace first"
                        )
                    })?
                }
                _ => Vec::new(),
            };

            let finding_for_cache = finding.clone();
            let payload_hash = hash_json_value(&finding_for_cache);
            let mut prior_hash: Option<String> = None;
            let mut updated_existing = false;
            for existing in &mut findings {
                if existing.get("id").and_then(|v| v.as_str()) == Some(finding_id.as_str()) {
                    prior_hash = Some(hash_json_value(existing));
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
            let findings_json = serde_json::to_string(&findings)
                .map_err(|e| format!("Failed serializing findings ledger: {e}"))?;
            if findings_json.len().saturating_add(other_cols_bytes) > MAX_SNAPSHOT_JSON_BYTES {
                return Err("Workspace snapshot payload would exceed 25 MiB safety limit".into());
            }

            let committed_key = if let Some((existing_key, _, _)) = matched_key {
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
            // Keep FTS5 finding index synchronized with Rust-side finding upserts
            let _ = conn.execute(
                "DELETE FROM abliterated_fts WHERE workspace_root = ?1 AND entity_kind = 'finding'",
                params![&committed_key],
            );
            if let Ok(mut fts_stmt) = conn.prepare(
                "INSERT INTO abliterated_fts (workspace_root, entity_kind, entity_id, title, body)
                 VALUES (?1, 'finding', ?2, ?3, ?4)",
            ) {
                for f in findings.iter().take(500) {
                    let Some(fid) = f.get("id").and_then(|v| v.as_str()) else { continue };
                    let title = f.get("title").and_then(|v| v.as_str()).unwrap_or("");
                    let desc = f.get("description").and_then(|v| v.as_str()).unwrap_or("");
                    let target = f.get("target").and_then(|v| v.as_str()).unwrap_or("");
                    let cwe = f.get("cwe").and_then(|v| v.as_str()).unwrap_or("");
                    let body = abliterated_platform::safe_truncate_prefix(
                        &format!("{target} {cwe} {desc}"),
                        2000,
                    );
                    let _ = fts_stmt.execute(params![&committed_key, fid, title, body]);
                }
            }
            Ok(UpsertCommitInfo {
                updated: updated_existing,
                total: findings.len(),
                committed_key,
                payload_hash,
                prior_hash,
                finding_for_cache,
            })
        })();

        match tx_res {
            Ok(UpsertCommitInfo {
                updated,
                total,
                committed_key,
                payload_hash,
                prior_hash,
                finding_for_cache,
            }) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing finding upsert transaction: {e}"));
                }
                // Update in-memory recent_agent_findings cache strictly AFTER COMMIT succeeds!
                // Retain all unacknowledged ancestor hashes across consecutive agent updates (H0 -> H1 -> H2)
                // so a stale frontend snapshot still holding H0 never clobbers H2.
                if let Ok(mut recent) = self.recent_agent_findings.lock() {
                    let now_inst = std::time::Instant::now();
                    let list = recent.entry(committed_key).or_default();
                    let mut carried_priors: Vec<String> = Vec::new();
                    for existing in list.iter() {
                        if existing.finding_id == finding_id
                            && now_inst.duration_since(existing.recorded_at).as_secs() < 30
                        {
                            for h in &existing.prior_hashes {
                                if !carried_priors.contains(h) {
                                    carried_priors.push(h.clone());
                                }
                            }
                            if !carried_priors.contains(&existing.payload_hash) {
                                carried_priors.push(existing.payload_hash.clone());
                            }
                        }
                    }
                    if let Some(ph) = prior_hash {
                        if !carried_priors.contains(&ph) {
                            carried_priors.push(ph);
                        }
                    }
                    if carried_priors.len() > 16 {
                        let excess = carried_priors.len() - 16;
                        // Preserve the earliest ancestor hash at index 0 while trimming middle revisions.
                        carried_priors.drain(1..=excess);
                    }
                    list.retain(|e| {
                        e.finding_id != finding_id
                            && now_inst.duration_since(e.recorded_at).as_secs() < 30
                    });
                    list.push(RecentAgentFindingEntry {
                        finding_id,
                        payload_hash,
                        prior_hashes: carried_priors,
                        finding: finding_for_cache,
                        recorded_at: now_inst,
                    });
                }
                Ok((updated, total))
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Lightweight targeted query returning `(findings_json, scope_rules_json)` without loading
    /// up to 25 MiB of `threads_json` / `swarm_sessions_json` / `http_records_json`.
    pub fn load_workspace_findings_and_scope(
        &self,
        workspace_root: &str,
    ) -> Result<Option<(String, String)>, String> {
        let trimmed_root = workspace_root.trim();
        if trimmed_root.is_empty() {
            return Ok(None);
        }
        let target_variants = workspace_root_variants(trimmed_root);
        let conn = self.lock_conn()?;
        if let Ok(pair) = conn.query_row(
            "SELECT findings_json, scope_rules_json FROM workspace_state WHERE workspace_root = ?1",
            params![trimmed_root],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        ) {
            return Ok(Some(pair));
        }
        let mut stmt = conn
            .prepare("SELECT workspace_root, findings_json, scope_rules_json FROM workspace_state ORDER BY updated_at DESC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
            })
            .map_err(|e| e.to_string())?;
        for (rk, fj, sj) in rows.flatten() {
            if workspace_root_matches_variants(&rk, &target_variants) {
                return Ok(Some((fj, sj)));
            }
        }
        Ok(None)
    }

    /// Extracts all thread IDs stored inside a workspace snapshot so inactive workspace deletion
    /// can clean up every per-thread Rust runtime map (`live_policies`, `steering_inbox`, etc.).
    pub fn extract_workspace_thread_ids(&self, workspace_root: &str) -> Vec<String> {
        let trimmed_root = workspace_root.trim();
        if trimmed_root.is_empty() {
            return Vec::new();
        }
        let target_variants = workspace_root_variants(trimmed_root);
        let threads_json_opt: Option<String> = {
            let Ok(conn) = self.lock_conn() else {
                return Vec::new();
            };
            if let Ok(tj) = conn.query_row(
                "SELECT threads_json FROM workspace_state WHERE workspace_root = ?1",
                params![trimmed_root],
                |r| r.get::<_, String>(0),
            ) {
                Some(tj)
            } else {
                let mut out = None;
                if let Ok(mut stmt) = conn.prepare("SELECT workspace_root, threads_json FROM workspace_state") {
                    if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                        for (rk, tj) in rows.flatten() {
                            if workspace_root_matches_variants(&rk, &target_variants) {
                                out = Some(tj);
                                break;
                            }
                        }
                    }
                }
                out
            }
        };
        let Some(tj) = threads_json_opt else {
            return Vec::new();
        };
        let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(&tj) else {
            return Vec::new();
        };
        arr.into_iter()
            .filter_map(|v| {
                v.get("id")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .collect()
    }

    pub fn load_workspace_snapshot(&self, workspace_root: &str) -> Result<Option<WorkspaceSnapshot>, String> {
        let trimmed_root = workspace_root.trim();
        if trimmed_root.is_empty() {
            return Ok(None);
        }
        // Precompute path variants before locking SQLite so canonicalize never stalls DB mutex.
        let target_variants = workspace_root_variants(trimmed_root);
        let conn = self.lock_conn()?;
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
            let conn = self.lock_conn()?;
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
            // Parse element-by-element via serde_json::Value so a single malformed/null field
            // never blanks the entire workspace thread or swarm list, prioritizing pinned threads up to 200.
            let mut threads: Vec<WorkspaceThreadSummary> =
                serde_json::from_str::<Vec<serde_json::Value>>(&threads_json)
                    .ok()
                    .map(|arr| {
                        arr.into_iter()
                            .filter_map(|v| {
                                let obj = v.as_object()?;
                                let id = obj.get("id")?.as_str()?.trim().to_string();
                                if id.is_empty() {
                                    return None;
                                }
                                let title = obj
                                    .get("title")
                                    .and_then(|x| x.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("Session")
                                    .to_string();
                                let str_opt = |k: &str| {
                                    obj.get(k)
                                        .and_then(|x| x.as_str())
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                };
                                Some(WorkspaceThreadSummary {
                                    id,
                                    title,
                                    pinned: obj.get("pinned").and_then(|x| x.as_bool()).unwrap_or(false),
                                    swarm_id: str_opt("swarmId"),
                                    swarm_lane_id: str_opt("swarmLaneId"),
                                    swarm_lane_role: str_opt("swarmLaneRole"),
                                    parent_thread_id: str_opt("parentThreadId"),
                                    subagent_status: str_opt("subagentStatus"),
                                    message_count: obj
                                        .get("messages")
                                        .and_then(|x| x.as_array())
                                        .map(Vec::len)
                                        .unwrap_or(0),
                                    created_at: obj
                                        .get("createdAt")
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("")
                                        .to_string(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
            if threads.len() > 200 {
                threads.sort_by_key(|t| !t.pinned);
                threads.truncate(200);
            }

            let swarms: Vec<WorkspaceSwarmSummary> =
                serde_json::from_str::<Vec<serde_json::Value>>(&swarms_json)
                    .ok()
                    .map(|arr| {
                        arr.into_iter()
                            .take(64)
                            .filter_map(|v| {
                                let obj = v.as_object()?;
                                let id = obj.get("id")?.as_str()?.trim().to_string();
                                if id.is_empty() {
                                    return None;
                                }
                                let title = obj
                                    .get("title")
                                    .and_then(|x| x.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("Swarm")
                                    .to_string();
                                let status = obj
                                    .get("status")
                                    .and_then(|x| x.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("stopped")
                                    .to_string();
                                Some(WorkspaceSwarmSummary {
                                    id,
                                    title,
                                    status,
                                    coordinator_thread_id: obj
                                        .get("coordinatorThreadId")
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("")
                                        .to_string(),
                                    lane_count: obj
                                        .get("lanes")
                                        .and_then(|x| x.as_array())
                                        .map(Vec::len)
                                        .unwrap_or(0),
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
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting delete workspace transaction: {e}"))?;

        let tx_res: Result<usize, String> = (|| {
            // Delete exact and canonical/normalized variant rows across primary and secondary tables
            let mut matching_ws_keys: Vec<String> = Vec::new();
            for tbl in ["workspace_state", "turn_checkpoints", "editor_drafts", "abliterated_fts"] {
                let mut stmt = conn
                    .prepare(&format!("SELECT DISTINCT workspace_root FROM {tbl}"))
                    .map_err(|e| e.to_string())?;
                let keys: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?
                    .flatten()
                    .filter(|k| workspace_root_matches_variants(k, &target_variants))
                    .collect();
                for k in keys {
                    if !matching_ws_keys.iter().any(|existing| existing == &k) {
                        matching_ws_keys.push(k);
                    }
                }
            }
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
                let _ = conn.execute(
                    "DELETE FROM turn_checkpoints WHERE workspace_root = ?1",
                    params![k],
                );
                let _ = conn.execute(
                    "DELETE FROM editor_drafts WHERE workspace_root = ?1",
                    params![k],
                );
                let _ = conn.execute(
                    "DELETE FROM abliterated_fts WHERE workspace_root = ?1",
                    params![k],
                );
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
                // Clear unacknowledged agent findings for the deleted workspace strictly AFTER COMMIT
                if let Ok(mut recent) = self.recent_agent_findings.lock() {
                    recent.retain(|k, _| !workspace_root_matches_variants(k, &target_variants));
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
        self.delete_checkpoints_for_threads_in_workspace(thread_ids, None)
    }

    pub fn delete_checkpoints_for_threads_in_workspace(
        &self,
        thread_ids: &[String],
        workspace_root: Option<&str>,
    ) -> Result<usize, String> {
        let clean: Vec<&str> = thread_ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if clean.is_empty() {
            return Ok(0);
        }
        let ws_variants = workspace_root
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(workspace_root_variants);
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting thread checkpoint delete tx: {e}"))?;
        let tx_res: Result<usize, String> = (|| {
            let mut total = 0usize;
            for tid in clean {
                // Index-friendly case-sensitive range predicate (`'-'` = 0x2D, `'.'` = 0x2E)
                // avoids SQLite full-table scan caused by `LIKE ... ESCAPE`.
                let sub_lo = format!("{tid}-sub-");
                let sub_hi = format!("{tid}-sub.");
                let affected = if let Some(ref variants) = ws_variants {
                    let mut rowids = Vec::new();
                    {
                        let mut stmt = conn
                            .prepare(
                                "SELECT rowid, workspace_root, file_path FROM checkpoints
                                 WHERE thread_id = ?1 OR (thread_id >= ?2 AND thread_id < ?3)",
                            )
                            .map_err(|e| e.to_string())?;
                        let rows = stmt
                            .query_map(params![tid, sub_lo, sub_hi], |r| {
                                Ok((
                                    r.get::<_, i64>(0)?,
                                    r.get::<_, String>(1)?,
                                    r.get::<_, String>(2)?,
                                ))
                            })
                            .map_err(|e| e.to_string())?;
                        for (rid, row_ws, fp) in rows.flatten() {
                            let ok = if !row_ws.trim().is_empty() {
                                workspace_root_matches_variants(&row_ws, variants)
                            } else {
                                is_path_under_workspace_variants(&fp, variants)
                            };
                            if ok {
                                rowids.push(rid);
                            }
                        }
                    }
                    let mut n = 0usize;
                    for rid in rowids {
                        n = n.saturating_add(
                            conn.execute("DELETE FROM checkpoints WHERE rowid = ?1", params![rid])
                                .map_err(|e| {
                                    format!("Failed deleting checkpoints for thread '{tid}': {e}")
                                })?,
                        );
                    }
                    n
                } else {
                    conn.execute(
                        "DELETE FROM checkpoints WHERE thread_id = ?1 OR (thread_id >= ?2 AND thread_id < ?3)",
                        params![tid, sub_lo, sub_hi],
                    )
                    .map_err(|e| format!("Failed deleting checkpoints for thread '{tid}': {e}"))?
                };
                total = total.saturating_add(affected);
                if let Some(ref variants) = ws_variants {
                    let matching_tc_keys: Vec<String> = {
                        let mut stmt = conn
                            .prepare(
                                "SELECT DISTINCT workspace_root FROM turn_checkpoints
                                 WHERE thread_id = ?1 OR (thread_id >= ?2 AND thread_id < ?3)",
                            )
                            .map_err(|e| e.to_string())?;
                        let rows: Vec<String> = stmt
                            .query_map(params![tid, sub_lo, sub_hi], |r| r.get::<_, String>(0))
                            .map_err(|e| e.to_string())?
                            .flatten()
                            .filter(|row_ws| workspace_root_matches_variants(row_ws, variants))
                            .collect();
                        rows
                    };
                    for ws_key in matching_tc_keys {
                        let _ = conn.execute(
                            "DELETE FROM turn_checkpoints
                             WHERE workspace_root = ?1 AND (thread_id = ?2 OR (thread_id >= ?3 AND thread_id < ?4))",
                            params![ws_key, tid, sub_lo, sub_hi],
                        );
                    }
                } else {
                    let _ = conn.execute(
                        "DELETE FROM turn_checkpoints WHERE thread_id = ?1 OR (thread_id >= ?2 AND thread_id < ?3)",
                        params![tid, sub_lo, sub_hi],
                    );
                }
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
    /// Automatically scrubs known secret tokens/private keys and uses compact JSON for large bundles.
    pub fn export_workspace_bundle_with_sidecars(
        &self,
        workspace_root: &str,
        blackboard_json: Option<String>,
        memories_json: Option<String>,
    ) -> Result<String, String> {
        let snap = self
            .load_workspace_snapshot(workspace_root)?
            .ok_or_else(|| format!("No saved session found for workspace '{workspace_root}'"))?;
        let display_root = Path::new(&snap.workspace_root)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(|name| format!("<workspace>/{name}"))
            .unwrap_or_else(|| "<workspace>".to_string());
        let bundle = WorkspaceBundle {
            schema_version: WORKSPACE_BUNDLE_SCHEMA_VERSION,
            exported_at: Utc::now().to_rfc3339(),
            workspace_root: display_root,
            engagement_name: scrub_secrets_for_export(&snap.engagement_name),
            scope_rules_json: snap.scope_rules_json,
            findings_json: scrub_json_string_leaves(&snap.findings_json),
            threads_json: scrub_json_string_leaves(&snap.threads_json),
            intent_nodes_json: scrub_json_string_leaves(&snap.intent_nodes_json),
            swarm_sessions_json: scrub_json_string_leaves(&snap.swarm_sessions_json),
            blackboard_json: blackboard_json.map(|s| scrub_json_string_leaves(&s)),
            memories_json: memories_json.map(|s| scrub_json_string_leaves(&s)),
        };
        let approx_len = bundle.findings_json.len()
            + bundle.threads_json.len()
            + bundle.intent_nodes_json.len()
            + bundle.swarm_sessions_json.len();
        if approx_len > 2 * 1024 * 1024 {
            serde_json::to_string(&bundle)
                .map_err(|e| format!("Failed serializing workspace bundle: {e}"))
        } else {
            serde_json::to_string_pretty(&bundle)
                .map_err(|e| format!("Failed serializing workspace bundle: {e}"))
        }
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
                // Pass 2: topologically allocate `{new_parent}-sub-{uuid}` IDs for nested multi-depth subagents
                for _depth in 0..8 {
                    let mut progress = false;
                    for item in arr.iter() {
                        if let Some(old_id) = item
                            .get("id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                        {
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
                                        .rsplit_once("-sub-")
                                        .and_then(|(prefix, _)| id_map.get(prefix).cloned())
                                });
                            if let Some(np) = new_parent {
                                id_map.insert(
                                    old_id.to_string(),
                                    format!("{np}-sub-{}", &Uuid::new_v4().to_string()[..8]),
                                );
                                progress = true;
                            }
                        }
                    }
                    if !progress {
                        break;
                    }
                }
                // Pass 3: fallback for any orphaned subagents whose parent wasn't present in the bundle
                for item in arr.iter() {
                    if let Some(old_id) = item
                        .get("id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        if !id_map.contains_key(old_id) {
                            id_map.insert(
                                old_id.to_string(),
                                format!("imp-sub-{}", &Uuid::new_v4().to_string()[..12]),
                            );
                        }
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
                                    if let Some(chips) = mobj.get_mut("contextChips").and_then(|v| v.as_array_mut()) {
                                        for chip in chips.iter_mut() {
                                            if let Some(cobj) = chip.as_object_mut() {
                                                if cobj.get("kind").and_then(|v| v.as_str()) == Some("peer") {
                                                    if let Some(cid) = cobj.get("id").and_then(|v| v.as_str()).map(str::to_string) {
                                                        if let Some(old_tid) = cid.strip_prefix("stream:") {
                                                            if let Some(new_tid) = id_map.get(old_tid) {
                                                                cobj.insert("id".into(), serde_json::Value::String(format!("stream:{new_tid}")));
                                                            }
                                                        }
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
            let remapped_bb = bundle.blackboard_json.as_ref().and_then(|bb_raw| {
                let mut bb_val = serde_json::from_str::<serde_json::Value>(bb_raw).ok()?;
                let arr = bb_val.as_array_mut()?;
                arr.retain(|v| v.is_object());
                arr.truncate(120);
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
                serde_json::to_string(&bb_val).ok()
            });
            (
                serde_json::to_string(&threads_val).unwrap_or(threads_json_raw),
                serde_json::to_string(&nodes_val).unwrap_or(intent_nodes_json_raw),
                serde_json::to_string(&swarms_val).unwrap_or(swarm_sessions_json_raw),
                remapped_bb,
            )
        };
        let validated_memories = bundle.memories_json.as_ref().and_then(|mem_raw| {
            let mut mv = serde_json::from_str::<serde_json::Value>(mem_raw).ok()?;
            let arr = mv.as_array_mut()?;
            arr.retain(|v| v.is_object());
            arr.truncate(120);
            serde_json::to_string(&mv).ok()
        });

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
        Ok((snap, remapped_blackboard_json, validated_memories))
    }

    pub fn delete_checkpoints_for_workspace(&self, workspace_root: &str) -> Result<usize, String> {
        let trimmed = workspace_root.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        let variants = workspace_root_variants(trimmed);
        let conn = self.lock_conn()?;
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
                        .map_err(|e| format!("Failed deleting workspace checkpoint row {rid}: {e}"))?,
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
        let conn = self.lock_conn()?;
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
            Self::prune_checkpoints_tx(&conn, ws_trimmed)?;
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

    fn prune_checkpoints_tx(conn: &Connection, ws_trimmed: &str) -> Result<(), String> {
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
            // Delete oldest reverted checkpoints ONLY when their linked pair partner (if any)
            // is ALSO reverted, so unreverted fs_move_file halves are never evicted.
            conn.execute(
                "WITH victims AS (
                    SELECT c.id, c.linked_checkpoint_id FROM checkpoints c
                    LEFT JOIN checkpoints p ON p.id = c.linked_checkpoint_id
                    WHERE c.workspace_root = ?1 AND c.reverted = 1
                      AND (c.linked_checkpoint_id IS NULL OR p.id IS NULL OR p.reverted = 1)
                    ORDER BY c.rowid ASC LIMIT ?2
                 )
                 DELETE FROM checkpoints
                 WHERE id IN (SELECT id FROM victims)
                    OR id IN (SELECT linked_checkpoint_id FROM victims WHERE linked_checkpoint_id IS NOT NULL)
                    OR linked_checkpoint_id IN (SELECT id FROM victims)",
                params![ws_trimmed, excess],
            )
            .map_err(|e| format!("Failed pruning reverted workspace checkpoints: {e}"))?;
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
                conn.execute(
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
                )
                .map_err(|e| format!("Failed enforcing workspace checkpoint hard cap: {e}"))?;
            }
        }
        const GLOBAL_CHECKPOINTS_SAFETY_CAP: usize = 5_000;
        let global_chk = conn
            .query_row("SELECT COUNT(*) FROM checkpoints", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as usize;
        if global_chk > GLOBAL_CHECKPOINTS_SAFETY_CAP {
            let global_excess = global_chk.saturating_sub(GLOBAL_CHECKPOINTS_SAFETY_CAP) as i64;
            conn.execute(
                "WITH victims AS (
                    SELECT id, linked_checkpoint_id FROM checkpoints
                    ORDER BY rowid ASC LIMIT ?1
                 )
                 DELETE FROM checkpoints
                 WHERE id IN (SELECT id FROM victims)
                    OR id IN (SELECT linked_checkpoint_id FROM victims WHERE linked_checkpoint_id IS NOT NULL)
                    OR linked_checkpoint_id IN (SELECT id FROM victims)",
                params![global_excess],
            )
            .map_err(|e| format!("Failed enforcing global checkpoint safety cap: {e}"))?;
        }
        Ok(())
    }

    /// Atomically inserts a pre-linked pair of checkpoints (e.g., `fs_move_file` source + destination)
    /// inside a single `BEGIN IMMEDIATE ... COMMIT` transaction so a crash or busy timeout can never
    /// produce an unlinked single half whose revert would delete the moved file without restoring source.
    #[allow(clippy::too_many_arguments)]
    pub fn record_linked_checkpoint_pair(
        &self,
        thread_id: &str,
        workspace_root: &str,
        src_file_path: &str,
        src_tool_name: &str,
        src_before: Option<&str>,
        src_after: &str,
        dst_file_path: &str,
        dst_tool_name: &str,
        dst_before: Option<&str>,
        dst_after: &str,
    ) -> Result<(CheckpointRecord, CheckpointRecord), String> {
        let src_bytes = src_before.map_or(0, str::len).saturating_add(src_after.len());
        let dst_bytes = dst_before.map_or(0, str::len).saturating_add(dst_after.len());
        if src_bytes > MAX_CHECKPOINT_PAYLOAD_BYTES || dst_bytes > MAX_CHECKPOINT_PAYLOAD_BYTES {
            return Err(format!(
                "Linked checkpoint payload exceeds {} MiB safety limit",
                MAX_CHECKPOINT_PAYLOAD_BYTES / (1024 * 1024)
            ));
        }
        let ws_trimmed = workspace_root.trim();
        let now = Utc::now().to_rfc3339();
        let src_id = format!("chk-{}", &Uuid::new_v4().simple().to_string()[..16]);
        let dst_id = format!("chk-{}", &Uuid::new_v4().simple().to_string()[..16]);
        let src_rec = CheckpointRecord {
            id: src_id.clone(),
            thread_id: thread_id.to_string(),
            file_path: src_file_path.to_string(),
            tool_name: src_tool_name.to_string(),
            before_content: src_before.map(String::from),
            after_content: src_after.to_string(),
            created_at: now.clone(),
            reverted: false,
            linked_checkpoint_id: Some(dst_id.clone()),
        };
        let dst_rec = CheckpointRecord {
            id: dst_id.clone(),
            thread_id: thread_id.to_string(),
            file_path: dst_file_path.to_string(),
            tool_name: dst_tool_name.to_string(),
            before_content: dst_before.map(String::from),
            after_content: dst_after.to_string(),
            created_at: now,
            reverted: false,
            linked_checkpoint_id: Some(src_id.clone()),
        };
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting linked checkpoint tx: {e}"))?;
        let tx_res: Result<(), String> = (|| {
            conn.execute(
                "INSERT INTO checkpoints (id, thread_id, workspace_root, file_path, tool_name, before_content, after_content, created_at, reverted, linked_checkpoint_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
                params![
                    src_rec.id,
                    src_rec.thread_id,
                    ws_trimmed,
                    src_rec.file_path,
                    src_rec.tool_name,
                    src_rec.before_content,
                    src_rec.after_content,
                    src_rec.created_at,
                    src_rec.linked_checkpoint_id,
                ],
            )
            .map_err(|e| format!("Failed inserting source linked checkpoint: {e}"))?;
            conn.execute(
                "INSERT INTO checkpoints (id, thread_id, workspace_root, file_path, tool_name, before_content, after_content, created_at, reverted, linked_checkpoint_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
                params![
                    dst_rec.id,
                    dst_rec.thread_id,
                    ws_trimmed,
                    dst_rec.file_path,
                    dst_rec.tool_name,
                    dst_rec.before_content,
                    dst_rec.after_content,
                    dst_rec.created_at,
                    dst_rec.linked_checkpoint_id,
                ],
            )
            .map_err(|e| format!("Failed inserting destination linked checkpoint: {e}"))?;
            Self::prune_checkpoints_tx(&conn, ws_trimmed)?;
            Ok(())
        })();
        match tx_res {
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing linked checkpoint tx: {e}"));
                }
                Ok((src_rec, dst_rec))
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
        let conn = self.lock_conn()?;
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
        let conn = self.lock_conn()?;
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

    /// Fetches a checkpoint while enforcing workspace/mount confinement so cross-workspace
    /// bundles carrying foreign `checkpointId`s cannot disclose files from another workspace.
    pub fn get_checkpoint_for_workspace(
        &self,
        id: &str,
        workspace_root: Option<&str>,
        mounted_roots: &[String],
    ) -> Result<Option<CheckpointRecord>, String> {
        let Some(ws) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.get_checkpoint(id);
        };
        let mut all_roots: Vec<&str> = vec![ws];
        for m in mounted_roots {
            let mt = m.trim();
            if !mt.is_empty() {
                all_roots.push(mt);
            }
        }
        let variants = workspace_root_variants_many(&all_roots);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, thread_id, workspace_root, file_path, tool_name, before_content, after_content, created_at, reverted, linked_checkpoint_id
                 FROM checkpoints WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let row_ws: String = row.get(2).map_err(|e| e.to_string())?;
            let fp: String = row.get(3).map_err(|e| e.to_string())?;
            let allowed = if !row_ws.trim().is_empty() {
                workspace_root_matches_variants(&row_ws, &variants)
            } else {
                is_path_under_workspace_variants(&fp, &variants)
            };
            if !allowed {
                return Err("Refusing to read checkpoint belonging to a different workspace".into());
            }
            Ok(Some(CheckpointRecord {
                id: row.get(0).map_err(|e| e.to_string())?,
                thread_id: row.get(1).map_err(|e| e.to_string())?,
                file_path: fp,
                tool_name: row.get(4).map_err(|e| e.to_string())?,
                before_content: row.get(5).map_err(|e| e.to_string())?,
                after_content: row.get(6).map_err(|e| e.to_string())?,
                created_at: row.get(7).map_err(|e| e.to_string())?,
                reverted: row.get::<_, i64>(8).map_err(|e| e.to_string())? != 0,
                linked_checkpoint_id: row.get(9).map_err(|e| e.to_string())?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn link_checkpoint_pair(&self, first_id: &str, second_id: &str) -> Result<(), String> {
        let conn = self.lock_conn()?;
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
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing link_checkpoint_pair tx: {e}"));
                }
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn mark_checkpoint_reverted(&self, id: &str) -> Result<(), String> {
        let conn = self.lock_conn()?;
        conn.execute("UPDATE checkpoints SET reverted = 1 WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomically transitions a checkpoint from `reverted = 0` to `reverted = 1`.
    /// Returns `Ok(true)` if claimed by this caller, or `Ok(false)` if already reverted / missing.
    pub fn claim_checkpoint_for_revert(&self, id: &str) -> Result<bool, String> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE checkpoints SET reverted = 1 WHERE id = ?1 AND reverted = 0",
                params![id],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed == 1)
    }

    /// Atomically transitions a reverted checkpoint from `reverted = 1` back to `reverted = 0` for Redo.
    pub fn claim_checkpoint_for_reapply(&self, id: &str) -> Result<bool, String> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE checkpoints SET reverted = 0 WHERE id = ?1 AND reverted = 1",
                params![id],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed == 1)
    }

    /// Rolls back `reverted = 0` if a claimed disk revert fails before completion.
    pub fn unmark_checkpoint_reverted(&self, id: &str) -> Result<(), String> {
        let conn = self.lock_conn()?;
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
            let conn = self.lock_conn()?;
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
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting checkpoint prune tx: {e}"))?;
        let tx_res: Result<usize, String> = (|| {
            // Scan AND delete inside the same BEGIN IMMEDIATE transaction (eliminates TOCTOU).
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
            let conn = self.lock_conn()?;
            let pre_busy: i64 = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
                .map_err(|e| format!("Failed checkpointing SQLite WAL before compaction: {e}"))?;
            if pre_busy != 0 {
                return Err(
                    "SQLite WAL is busy (another reader or app instance is active); close other readers and retry compaction."
                        .into(),
                );
            }
            conn.execute_batch("VACUUM;")
                .map_err(|e| format!("Failed compacting SQLite storage: {e}"))?;
            let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0));
            #[cfg(unix)]
            enforce_owner_only_sqlite_files(&self.db_path)?;
        }
        self.storage_stats()
    }

    /// Saves or updates a lightweight round-level checkpoint for an active agent turn so interrupted
    /// runs (app crash, quit, laptop sleep/network drop) can offer one-click Resume on reload.
    pub fn save_turn_checkpoint(
        &self,
        workspace_root: &str,
        thread_id: &str,
        round_idx: u32,
        reason: &str,
        payload_json: &str,
    ) -> Result<(), String> {
        let ws = workspace_root.trim();
        let tid = thread_id.trim();
        if ws.is_empty() || tid.is_empty() {
            return Ok(());
        }
        let capped_payload = if payload_json.len() > 256 * 1024 {
            // Preserve valid JSON rather than slicing mid-string at the byte cap.
            let fallback = || {
                serde_json::json!({
                    "round": round_idx,
                    "reason": reason,
                    "truncated": true,
                    "progressTail": abliterated_platform::safe_truncate_prefix(payload_json, 4096),
                })
                .to_string()
            };
            match serde_json::from_str::<serde_json::Value>(payload_json) {
                Ok(mut val) => {
                    fn trim_json_strings(v: &mut serde_json::Value, max_leaf: usize) {
                        match v {
                            serde_json::Value::String(s) => {
                                if s.len() > max_leaf {
                                    *s = abliterated_platform::safe_truncate_prefix(s, max_leaf);
                                }
                            }
                            serde_json::Value::Array(arr) => {
                                for item in arr.iter_mut() {
                                    trim_json_strings(item, max_leaf);
                                }
                            }
                            serde_json::Value::Object(map) => {
                                for item in map.values_mut() {
                                    trim_json_strings(item, max_leaf);
                                }
                            }
                            _ => {}
                        }
                    }
                    trim_json_strings(&mut val, 8 * 1024);
                    match serde_json::to_string(&val) {
                        Ok(s) if s.len() <= 256 * 1024 => s,
                        _ => fallback(),
                    }
                }
                Err(_) => fallback(),
            }
        } else {
            payload_json.to_string()
        };
        let variants = workspace_root_variants(ws);
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting turn checkpoint tx: {e}"))?;
        let tx_res: Result<(), String> = (|| {
            // Remove any prior alias rows for this (workspace_variants, thread_id) so duplicates cannot accumulate
            let prior_aliases: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT workspace_root FROM turn_checkpoints WHERE thread_id = ?1")
                    .map_err(|e| e.to_string())?;
                let rows: Vec<String> = stmt
                    .query_map(params![tid], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?
                    .flatten()
                    .filter(|k| k != ws && workspace_root_matches_variants(k, &variants))
                    .collect();
                rows
            };
            for alias in prior_aliases {
                conn.execute(
                    "DELETE FROM turn_checkpoints WHERE workspace_root = ?1 AND thread_id = ?2",
                    params![alias, tid],
                )
                .map_err(|e| format!("Failed clearing alias turn checkpoint: {e}"))?;
            }
            conn.execute(
                "INSERT INTO turn_checkpoints (workspace_root, thread_id, round_idx, reason, payload_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(workspace_root, thread_id) DO UPDATE SET
                   round_idx = excluded.round_idx,
                   reason = excluded.reason,
                   payload_json = excluded.payload_json,
                   updated_at = excluded.updated_at",
                params![ws, tid, round_idx as i64, reason, capped_payload, Utc::now().to_rfc3339()],
            )
            .map_err(|e| format!("Failed saving turn checkpoint: {e}"))?;
            Ok(())
        })();
        match tx_res {
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing turn checkpoint tx: {e}"));
                }
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn clear_turn_checkpoint(&self, workspace_root: &str, thread_id: &str) -> Result<(), String> {
        let ws = workspace_root.trim();
        let tid = thread_id.trim();
        if tid.is_empty() {
            return Ok(());
        }
        let variants = if ws.is_empty() {
            Vec::new()
        } else {
            workspace_root_variants(ws)
        };
        let conn = self.lock_conn()?;
        if ws.is_empty() {
            conn.execute("DELETE FROM turn_checkpoints WHERE thread_id = ?1", params![tid])
                .map_err(|e| e.to_string())?;
        } else {
            let matching_keys: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT workspace_root FROM turn_checkpoints WHERE thread_id = ?1")
                    .map_err(|e| e.to_string())?;
                let rows: Vec<String> = stmt
                    .query_map(params![tid], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?
                    .flatten()
                    .filter(|k| workspace_root_matches_variants(k, &variants))
                    .collect();
                rows
            };
            for k in matching_keys {
                conn.execute(
                    "DELETE FROM turn_checkpoints WHERE workspace_root = ?1 AND thread_id = ?2",
                    params![k, tid],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub fn get_turn_checkpoint(
        &self,
        workspace_root: &str,
        thread_id: &str,
    ) -> Result<Option<TurnCheckpointRecord>, String> {
        let tid = thread_id.trim();
        if tid.is_empty() {
            return Ok(None);
        }
        let all = self.list_turn_checkpoints_for_workspace(workspace_root)?;
        Ok(all.into_iter().find(|rec| rec.thread_id == tid))
    }

    pub fn list_turn_checkpoints_for_workspace(
        &self,
        workspace_root: &str,
    ) -> Result<Vec<TurnCheckpointRecord>, String> {
        let trimmed = workspace_root.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let variants = workspace_root_variants(trimmed);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT workspace_root, thread_id, round_idx, reason, payload_json, updated_at
                 FROM turn_checkpoints ORDER BY updated_at DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(TurnCheckpointRecord {
                    workspace_root: r.get(0)?,
                    thread_id: r.get(1)?,
                    round_idx: r.get::<_, i64>(2)?.max(0) as u32,
                    reason: r.get(3)?,
                    payload_json: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows
            .flatten()
            .filter(|rec| workspace_root_matches_variants(&rec.workspace_root, &variants))
            .collect())
    }

    fn refresh_fts_for_workspace_tx(
        conn: &Connection,
        workspace_root: &str,
        findings_json: &str,
        threads_json: &str,
        http_records_json: &str,
    ) {
        let _ = conn.execute(
            "DELETE FROM abliterated_fts WHERE workspace_root = ?1",
            params![workspace_root],
        );
        let Ok(mut stmt) = conn.prepare(
            "INSERT INTO abliterated_fts (workspace_root, entity_kind, entity_id, title, body)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        ) else {
            return;
        };
        if let Ok(serde_json::Value::Array(findings)) = serde_json::from_str::<serde_json::Value>(findings_json) {
            for f in findings.iter().take(500) {
                let Some(id) = f.get("id").and_then(|v| v.as_str()) else { continue };
                let title = f.get("title").and_then(|v| v.as_str()).unwrap_or("");
                let desc = f.get("description").and_then(|v| v.as_str()).unwrap_or("");
                let target = f.get("target").and_then(|v| v.as_str()).unwrap_or("");
                let cwe = f.get("cwe").and_then(|v| v.as_str()).unwrap_or("");
                let body = abliterated_platform::safe_truncate_prefix(
                    &format!("{target} {cwe} {desc}"),
                    2000,
                );
                let _ = stmt.execute(params![workspace_root, "finding", id, title, body]);
            }
        }
        if let Ok(serde_json::Value::Array(threads)) = serde_json::from_str::<serde_json::Value>(threads_json) {
            for t in threads.iter().take(200) {
                let Some(tid) = t.get("id").and_then(|v| v.as_str()) else { continue };
                let title = t.get("title").and_then(|v| v.as_str()).unwrap_or("Session");
                let mut combined = String::new();
                if let Some(msgs) = t.get("messages").and_then(|v| v.as_array()) {
                    for m in msgs.iter().rev().take(30).rev() {
                        if let Some(c) = m.get("content").and_then(|v| v.as_str()) {
                            if !c.is_empty() {
                                combined.push_str(&abliterated_platform::safe_truncate_prefix(c, 500));
                                combined.push('\n');
                            }
                        }
                        if combined.len() >= 4000 {
                            break;
                        }
                    }
                }
                let body = abliterated_platform::safe_truncate_prefix(&combined, 4000);
                let _ = stmt.execute(params![workspace_root, "thread", tid, title, body]);
            }
        }
        if let Ok(serde_json::Value::Array(records)) = serde_json::from_str::<serde_json::Value>(http_records_json) {
            for r in records.iter().take(300) {
                let Some(rid) = r.get("id").and_then(|v| v.as_str()) else { continue };
                let method = r.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
                let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
                let status = r.get("status").and_then(|v| v.as_i64()).unwrap_or(0);
                let title = format!("{method} {status} {url}");
                let tags = r
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                let _ = stmt.execute(params![workspace_root, "http", rid, title, tags]);
            }
        }
    }

    /// Searches across threads, findings, and captured HTTP records via SQLite FTS5.
    pub fn search_global_index(
        &self,
        query: &str,
        workspace_filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<GlobalSearchHit>, String> {
        let tokens: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .filter(|s| !s.is_empty() && s.chars().any(char::is_alphanumeric))
            .take(8)
            .map(|s| format!("\"{}\"*", s.replace('"', "")))
            .collect();
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let fts_query = tokens.join(" AND ");
        let capped = limit.clamp(1, 100) as i64;
        let ws_variants = workspace_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(workspace_root_variants);
        let kind_clean = kind_filter.map(str::trim).filter(|s| !s.is_empty());

        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<GlobalSearchHit> {
            Ok(GlobalSearchHit {
                workspace_root: r.get(0)?,
                entity_kind: r.get(1)?,
                entity_id: r.get(2)?,
                title: r.get(3)?,
                snippet: r.get(4)?,
            })
        };
        // Push `entity_kind` into SQL and stream without premature global `LIMIT 400` truncation
        // when workspace filtering is active (so common tokens in other workspaces never starve hits).
        if let Some(kf) = kind_clean {
            if ws_variants.is_some() {
                let mut stmt = conn
                    .prepare(
                        "SELECT workspace_root, entity_kind, entity_id, title,
                                snippet(abliterated_fts, -1, '[', ']', '…', 18)
                         FROM abliterated_fts
                         WHERE abliterated_fts MATCH ?1 AND entity_kind = ?2
                         ORDER BY bm25(abliterated_fts)",
                    )
                    .map_err(|e| format!("FTS5 search query failed: {e}"))?;
                let rows = stmt
                    .query_map(params![fts_query, kf], map_row)
                    .map_err(|e| format!("FTS5 search failed: {e}"))?;
                for hit in rows.flatten() {
                    if let Some(ref variants) = ws_variants {
                        if !workspace_root_matches_variants(&hit.workspace_root, variants) {
                            continue;
                        }
                    }
                    out.push(hit);
                    if out.len() >= capped as usize {
                        break;
                    }
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT workspace_root, entity_kind, entity_id, title,
                                snippet(abliterated_fts, -1, '[', ']', '…', 18)
                         FROM abliterated_fts
                         WHERE abliterated_fts MATCH ?1 AND entity_kind = ?2
                         ORDER BY bm25(abliterated_fts)
                         LIMIT ?3",
                    )
                    .map_err(|e| format!("FTS5 search query failed: {e}"))?;
                let rows = stmt
                    .query_map(params![fts_query, kf, capped], map_row)
                    .map_err(|e| format!("FTS5 search failed: {e}"))?;
                for hit in rows.flatten() {
                    out.push(hit);
                }
            }
        } else if ws_variants.is_some() {
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_root, entity_kind, entity_id, title,
                            snippet(abliterated_fts, -1, '[', ']', '…', 18)
                     FROM abliterated_fts
                     WHERE abliterated_fts MATCH ?1
                     ORDER BY bm25(abliterated_fts)",
                )
                .map_err(|e| format!("FTS5 search query failed: {e}"))?;
            let rows = stmt
                .query_map(params![fts_query], map_row)
                .map_err(|e| format!("FTS5 search failed: {e}"))?;
            for hit in rows.flatten() {
                if let Some(ref variants) = ws_variants {
                    if !workspace_root_matches_variants(&hit.workspace_root, variants) {
                        continue;
                    }
                }
                out.push(hit);
                if out.len() >= capped as usize {
                    break;
                }
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_root, entity_kind, entity_id, title,
                            snippet(abliterated_fts, -1, '[', ']', '…', 18)
                     FROM abliterated_fts
                     WHERE abliterated_fts MATCH ?1
                     ORDER BY bm25(abliterated_fts)
                     LIMIT ?2",
                )
                .map_err(|e| format!("FTS5 search query failed: {e}"))?;
            let rows = stmt
                .query_map(params![fts_query, capped], map_row)
                .map_err(|e| format!("FTS5 search failed: {e}"))?;
            for hit in rows.flatten() {
                out.push(hit);
            }
        }
        Ok(out)
    }

    /// Saves an unsaved editor buffer draft to SQLite so dirty edits survive crashes or power loss.
    pub fn save_editor_draft(
        &self,
        workspace_root: &str,
        file_path: &str,
        content: &str,
    ) -> Result<(), String> {
        let ws_raw = workspace_root.trim();
        let fp = file_path.trim();
        if ws_raw.is_empty() || fp.is_empty() {
            return Err("workspace_root and file_path are required".into());
        }
        const MAX_DRAFT_BYTES: usize = 4 * 1024 * 1024;
        if content.len() > MAX_DRAFT_BYTES {
            return Err("Editor draft exceeds 4 MiB safety limit".into());
        }
        let canon_ws = fs::canonicalize(ws_raw)
            .map(|p| abliterated_platform::normalize_path_for_compare(&p))
            .unwrap_or_else(|_| abliterated_platform::normalize_path_for_compare(Path::new(ws_raw)))
            .to_string_lossy()
            .to_string();
        let variants = workspace_root_variants(ws_raw);
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting editor draft tx: {e}"))?;
        let tx_res: Result<(), String> = (|| {
            // Remove any stale alias rows matching this workspace under any normalized/case/symlink variant
            let alias_keys: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT DISTINCT workspace_root FROM editor_drafts WHERE file_path = ?1")
                    .map_err(|e| format!("Failed querying editor draft aliases: {e}"))?;
                let rows: Vec<String> = stmt
                    .query_map(params![fp], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("Failed scanning editor draft aliases: {e}"))?
                    .flatten()
                    .filter(|k| k != &canon_ws && workspace_root_matches_variants(k, &variants))
                    .collect();
                rows
            };
            for alias in alias_keys {
                conn.execute(
                    "DELETE FROM editor_drafts WHERE workspace_root = ?1 AND file_path = ?2",
                    params![alias, fp],
                )
                .map_err(|e| format!("Failed removing alias editor draft: {e}"))?;
            }
            conn.execute(
                "INSERT INTO editor_drafts (workspace_root, file_path, content, saved_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(workspace_root, file_path) DO UPDATE SET
                   content = excluded.content,
                   saved_at = excluded.saved_at",
                params![&canon_ws, fp, content, now],
            )
            .map_err(|e| format!("Failed saving editor draft: {e}"))?;
            // Keep at most 50 newest drafts per workspace
            conn.execute(
                "DELETE FROM editor_drafts
                 WHERE workspace_root = ?1
                   AND file_path NOT IN (
                     SELECT file_path FROM editor_drafts
                     WHERE workspace_root = ?1
                     ORDER BY saved_at DESC
                     LIMIT 50
                   )",
                params![&canon_ws],
            )
            .map_err(|e| format!("Failed pruning old editor drafts: {e}"))?;
            Ok(())
        })();
        match tx_res {
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing editor draft tx: {e}"));
                }
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn list_editor_drafts(&self, workspace_root: &str) -> Result<Vec<EditorDraftRecord>, String> {
        let variants = workspace_root_variants(workspace_root);
        if variants.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let matching_keys: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT DISTINCT workspace_root FROM editor_drafts")
                .map_err(|e| format!("Failed scanning editor draft workspaces: {e}"))?;
            let rows: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| format!("Failed reading editor draft workspaces: {e}"))?
                .flatten()
                .filter(|k| workspace_root_matches_variants(k, &variants))
                .collect();
            rows
        };
        let mut all_rows: Vec<EditorDraftRecord> = Vec::new();
        for key in matching_keys {
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_root, file_path, content, saved_at
                     FROM editor_drafts
                     WHERE workspace_root = ?1
                     ORDER BY saved_at DESC
                     LIMIT 50",
                )
                .map_err(|e| format!("Failed preparing editor drafts query: {e}"))?;
            let rows = stmt
                .query_map(params![key], |r| {
                    Ok(EditorDraftRecord {
                        workspace_root: r.get(0)?,
                        file_path: r.get(1)?,
                        content: r.get(2)?,
                        saved_at: r.get(3)?,
                    })
                })
                .map_err(|e| format!("Failed querying editor drafts: {e}"))?;
            for row in rows {
                all_rows.push(row.map_err(|e| format!("Failed decoding editor draft: {e}"))?);
            }
        }
        // Sort globally newest-first across all path variants before deduplicating so an older
        // alias row can never shadow a newer draft saved under another alias.
        all_rows.sort_by(|a, b| b.saved_at.cmp(&a.saved_at));
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for rec in all_rows {
            if seen.insert(rec.file_path.clone()) {
                out.push(rec);
                if out.len() >= 50 {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn delete_editor_draft(&self, workspace_root: &str, file_path: Option<&str>) -> Result<usize, String> {
        let variants = workspace_root_variants(workspace_root);
        if variants.is_empty() {
            return Ok(0);
        }
        let conn = self.lock_conn()?;
        let matching_keys: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT DISTINCT workspace_root FROM editor_drafts")
                .map_err(|e| format!("Failed scanning editor draft workspaces: {e}"))?;
            let rows: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| format!("Failed reading editor draft workspaces: {e}"))?
                .flatten()
                .filter(|k| workspace_root_matches_variants(k, &variants))
                .collect();
            rows
        };
        let mut total = 0usize;
        for key in matching_keys {
            let n = if let Some(fp) = file_path.map(str::trim).filter(|s| !s.is_empty()) {
                conn.execute(
                    "DELETE FROM editor_drafts WHERE workspace_root = ?1 AND file_path = ?2",
                    params![key, fp],
                )
                .map_err(|e| format!("Failed deleting editor draft: {e}"))?
            } else {
                conn.execute("DELETE FROM editor_drafts WHERE workspace_root = ?1", params![key])
                    .map_err(|e| format!("Failed clearing editor drafts: {e}"))?
            };
            total += n;
        }
        Ok(total)
    }

    /// Atomically relocates a moved/renamed workspace across `workspace_state`, `checkpoints`,
    /// `turn_checkpoints`, `editor_drafts`, and `abliterated_fts` so engagement history survives
    /// folder moves without losing threads, findings, scope rules, or checkpoints.
    pub fn relocate_workspace(&self, old_root: &str, new_root: &str) -> Result<bool, String> {
        let old_trimmed = old_root.trim();
        let new_trimmed = new_root.trim();
        if old_trimmed.is_empty() || new_trimmed.is_empty() {
            return Err("Both old_root and new_root are required".into());
        }
        let new_path = Path::new(new_trimmed);
        if abliterated_platform::is_protected_credential_path(new_path) {
            return Err("Refusing to relocate workspace into a protected credential directory.".into());
        }
        if !new_path.is_dir() {
            return Err(format!("Target folder does not exist on disk: {new_trimmed}"));
        }
        let canon_new = fs::canonicalize(new_path)
            .map(|p| abliterated_platform::normalize_path_for_compare(&p))
            .unwrap_or_else(|_| abliterated_platform::normalize_path_for_compare(new_path))
            .to_string_lossy()
            .to_string();
        let old_variants = workspace_root_variants(old_trimmed);
        let new_variants = workspace_root_variants(&canon_new);
        if old_variants.iter().any(|ov| workspace_root_matches_variants(ov, &new_variants)) {
            return Ok(false);
        }

        let rewrite_path_prefix = |fp: &str| -> Option<String> {
            let trimmed_fp = fp.trim();
            let fp_path = Path::new(trimmed_fp);
            for ov in &old_variants {
                let base = ov.trim_end_matches(['/', '\\']);
                if base.is_empty() {
                    continue;
                }
                let base_path = Path::new(base);
                if abliterated_platform::paths_equal_platform(fp_path, base_path) {
                    return Some(canon_new.clone());
                }
                if let Some(rel) = abliterated_platform::strip_prefix_platform(fp_path, base_path) {
                    if !rel.as_os_str().is_empty() {
                        return Some(Path::new(&canon_new).join(rel).to_string_lossy().to_string());
                    }
                }
            }
            None
        };

        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("Failed starting workspace relocation tx: {e}"))?;
        let tx_res: Result<usize, String> = (|| {
            // Check destination existence INSIDE the transaction using platform-aware variant matching
            let existing_ws_rows: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT workspace_root FROM workspace_state ORDER BY updated_at DESC")
                    .map_err(|e| format!("Failed checking destination workspace_state: {e}"))?;
                let rows: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("Failed reading workspace_state rows: {e}"))?
                    .flatten()
                    .collect();
                rows
            };
            if existing_ws_rows
                .iter()
                .any(|k| workspace_root_matches_variants(k, &new_variants))
            {
                return Err(format!(
                    "A saved engagement already exists for target folder {canon_new}."
                ));
            }

            // Clear any orphaned destination rows in secondary tables (including FTS5) before moving
            for tbl in ["turn_checkpoints", "editor_drafts", "abliterated_fts"] {
                let orphan_keys: Vec<String> = {
                    let mut stmt = conn
                        .prepare(&format!("SELECT DISTINCT workspace_root FROM {tbl}"))
                        .map_err(|e| format!("Failed scanning destination {tbl}: {e}"))?;
                    let rows: Vec<String> = stmt
                        .query_map([], |r| r.get::<_, String>(0))
                        .map_err(|e| format!("Failed reading destination {tbl}: {e}"))?
                        .flatten()
                        .filter(|k| workspace_root_matches_variants(k, &new_variants))
                        .collect();
                    rows
                };
                for k in orphan_keys {
                    conn.execute(
                        &format!("DELETE FROM {tbl} WHERE workspace_root = ?1"),
                        params![k],
                    )
                    .map_err(|e| format!("Failed clearing orphaned destination {tbl}: {e}"))?;
                }
            }

            // Pick newest matching old `workspace_state` row and delete any stale duplicate alias rows
            // before updating to `canon_new` so UNIQUE(workspace_root) cannot fail.
            let old_ws_matches: Vec<String> = existing_ws_rows
                .into_iter()
                .filter(|k| workspace_root_matches_variants(k, &old_variants))
                .collect();
            let mut moved_ws = 0usize;
            if let Some((newest, duplicates)) = old_ws_matches.split_first() {
                for dup in duplicates {
                    conn.execute(
                        "DELETE FROM workspace_state WHERE workspace_root = ?1",
                        params![dup],
                    )
                    .map_err(|e| format!("Failed removing duplicate old workspace alias: {e}"))?;
                    let _ = conn.execute(
                        "DELETE FROM abliterated_fts WHERE workspace_root = ?1",
                        params![dup],
                    );
                }
                moved_ws = conn
                    .execute(
                        "UPDATE workspace_state SET workspace_root = ?1, updated_at = ?2 WHERE workspace_root = ?3",
                        params![&canon_new, Utc::now().to_rfc3339(), newest],
                    )
                    .map_err(|e| format!("Failed updating workspace_state: {e}"))?;
            }

            // Migrate both scoped and legacy unscoped (`workspace_root = ''`) checkpoints under old_variants
            let chk_rows: Vec<(String, String)> = {
                let mut stmt = conn
                    .prepare("SELECT id, workspace_root, file_path FROM checkpoints")
                    .map_err(|e| format!("Failed querying checkpoints for relocation: {e}"))?;
                let mapped = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| format!("Failed reading checkpoints for relocation: {e}"))?;
                let mut v = Vec::new();
                for r in mapped {
                    let (id, row_ws, fp) =
                        r.map_err(|e| format!("Failed decoding checkpoint row: {e}"))?;
                    let hit = if !row_ws.trim().is_empty() {
                        workspace_root_matches_variants(&row_ws, &old_variants)
                    } else {
                        is_path_under_workspace_variants(&fp, &old_variants)
                    };
                    if hit {
                        v.push((id, fp));
                    }
                }
                v
            };
            for (chk_id, old_fp) in chk_rows {
                let next_fp = rewrite_path_prefix(&old_fp).unwrap_or(old_fp);
                conn.execute(
                    "UPDATE checkpoints SET workspace_root = ?1, file_path = ?2 WHERE id = ?3",
                    params![&canon_new, &next_fp, &chk_id],
                )
                .map_err(|e| format!("Failed updating checkpoints: {e}"))?;
            }

            // Migrate turn_checkpoints, editor_drafts, and abliterated_fts for all matching old keys
            for tbl in ["turn_checkpoints", "editor_drafts", "abliterated_fts"] {
                let old_keys: Vec<String> = {
                    let mut stmt = conn
                        .prepare(&format!("SELECT DISTINCT workspace_root FROM {tbl}"))
                        .map_err(|e| format!("Failed scanning {tbl} for relocation: {e}"))?;
                    let rows: Vec<String> = stmt
                        .query_map([], |r| r.get::<_, String>(0))
                        .map_err(|e| format!("Failed reading {tbl} keys for relocation: {e}"))?
                        .flatten()
                        .filter(|k| workspace_root_matches_variants(k, &old_variants))
                        .collect();
                    rows
                };
                for ov in old_keys {
                    if tbl == "turn_checkpoints" {
                        let tc_rows: Vec<(String, i64, String, String, String)> = {
                            let mut stmt = conn
                                .prepare(
                                    "SELECT thread_id, round_idx, reason, payload_json, updated_at
                                     FROM turn_checkpoints WHERE workspace_root = ?1",
                                )
                                .map_err(|e| format!("Failed querying turn_checkpoints for relocation: {e}"))?;
                            let mapped = stmt
                                .query_map(params![&ov], |r| {
                                    Ok((
                                        r.get::<_, String>(0)?,
                                        r.get::<_, i64>(1)?,
                                        r.get::<_, String>(2)?,
                                        r.get::<_, String>(3)?,
                                        r.get::<_, String>(4)?,
                                    ))
                                })
                                .map_err(|e| format!("Failed reading turn_checkpoints for relocation: {e}"))?;
                            let mut v = Vec::new();
                            for r in mapped {
                                v.push(r.map_err(|e| format!("Failed decoding turn_checkpoint row: {e}"))?);
                            }
                            v
                        };
                        if !tc_rows.is_empty() {
                            conn.execute(
                                "DELETE FROM turn_checkpoints WHERE workspace_root = ?1",
                                params![&ov],
                            )
                            .map_err(|e| format!("Failed migrating turn_checkpoints: {e}"))?;
                            for (tid, round_idx, reason, payload_json, updated_at) in tc_rows {
                                conn.execute(
                                    "INSERT INTO turn_checkpoints (workspace_root, thread_id, round_idx, reason, payload_json, updated_at)
                                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                                     ON CONFLICT(workspace_root, thread_id) DO UPDATE SET
                                       round_idx = CASE WHEN excluded.updated_at >= turn_checkpoints.updated_at THEN excluded.round_idx ELSE turn_checkpoints.round_idx END,
                                       reason = CASE WHEN excluded.updated_at >= turn_checkpoints.updated_at THEN excluded.reason ELSE turn_checkpoints.reason END,
                                       payload_json = CASE WHEN excluded.updated_at >= turn_checkpoints.updated_at THEN excluded.payload_json ELSE turn_checkpoints.payload_json END,
                                       updated_at = CASE WHEN excluded.updated_at >= turn_checkpoints.updated_at THEN excluded.updated_at ELSE turn_checkpoints.updated_at END",
                                    params![&canon_new, &tid, round_idx, &reason, &payload_json, &updated_at],
                                )
                                .map_err(|e| format!("Failed inserting relocated turn_checkpoint: {e}"))?;
                            }
                        }
                    } else if tbl == "abliterated_fts" {
                        conn.execute(
                            "UPDATE abliterated_fts SET workspace_root = ?1 WHERE workspace_root = ?2",
                            params![&canon_new, &ov],
                        )
                        .map_err(|e| format!("Failed updating abliterated_fts: {e}"))?;
                    } else {
                        let draft_rows: Vec<(String, String, String)> = {
                            let mut stmt = conn
                                .prepare(
                                    "SELECT file_path, content, saved_at FROM editor_drafts WHERE workspace_root = ?1",
                                )
                                .map_err(|e| format!("Failed querying editor_drafts for relocation: {e}"))?;
                            let mapped = stmt
                                .query_map(params![&ov], |r| {
                                    Ok((
                                        r.get::<_, String>(0)?,
                                        r.get::<_, String>(1)?,
                                        r.get::<_, String>(2)?,
                                    ))
                                })
                                .map_err(|e| format!("Failed reading editor_drafts for relocation: {e}"))?;
                            let mut v = Vec::new();
                            for r in mapped {
                                v.push(r.map_err(|e| format!("Failed decoding editor_draft row: {e}"))?);
                            }
                            v
                        };
                        if !draft_rows.is_empty() {
                            conn.execute(
                                "DELETE FROM editor_drafts WHERE workspace_root = ?1",
                                params![&ov],
                            )
                            .map_err(|e| format!("Failed migrating editor_drafts: {e}"))?;
                            for (old_fp, content, saved_at) in draft_rows {
                                let next_fp = rewrite_path_prefix(&old_fp).unwrap_or(old_fp);
                                conn.execute(
                                    "INSERT INTO editor_drafts (workspace_root, file_path, content, saved_at)
                                     VALUES (?1, ?2, ?3, ?4)
                                     ON CONFLICT(workspace_root, file_path) DO UPDATE SET
                                       content = CASE WHEN excluded.saved_at >= editor_drafts.saved_at THEN excluded.content ELSE editor_drafts.content END,
                                       saved_at = CASE WHEN excluded.saved_at >= editor_drafts.saved_at THEN excluded.saved_at ELSE editor_drafts.saved_at END",
                                    params![&canon_new, &next_fp, &content, &saved_at],
                                )
                                .map_err(|e| format!("Failed inserting relocated editor_draft: {e}"))?;
                            }
                        }
                    }
                }
            }
            Ok(moved_ws)
        })();

        match tx_res {
            Ok(moved) => {
                if let Err(e) = conn.execute_batch("COMMIT") {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(format!("Failed committing workspace relocation: {e}"));
                }
                if let Ok(mut cache) = self.recent_agent_findings.lock() {
                    cache.retain(|k, _| !workspace_root_matches_variants(k, &old_variants));
                }
                Ok(moved > 0)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Creates a hot, WAL-consistent SQLite snapshot backup at `dest_path` using `VACUUM INTO`.
    /// Stages into a private 0700 directory first so any previous backup at `dest_path` is never
    /// destroyed if `VACUUM INTO` fails and backup data is never transiently world-readable.
    pub fn backup_database_to(&self, dest_path: &Path) -> Result<u64, String> {
        if abliterated_platform::is_protected_credential_path(dest_path) {
            return Err("Refusing to write database backup into a protected credential directory.".into());
        }
        let norm_path = |p: &Path| -> PathBuf {
            if let Ok(c) = fs::canonicalize(p) {
                return abliterated_platform::normalize_path_for_compare(&c);
            }
            if let (Some(parent), Some(name)) = (p.parent().filter(|d| !d.as_os_str().is_empty()), p.file_name()) {
                if let Ok(canon_parent) = fs::canonicalize(parent) {
                    return abliterated_platform::normalize_path_for_compare(&canon_parent.join(name));
                }
            }
            abliterated_platform::normalize_path_for_compare(p)
        };
        let norm_dest = norm_path(dest_path);
        let forbidden_live = [
            norm_path(&self.db_path),
            norm_path(&sidecar_path(&self.db_path, "-wal")),
            norm_path(&sidecar_path(&self.db_path, "-shm")),
            norm_path(&sidecar_path(&self.db_path, "-journal")),
        ];
        if forbidden_live
            .iter()
            .any(|live| abliterated_platform::paths_equal_platform(&norm_dest, live))
        {
            return Err("Backup destination cannot be the active live database or its WAL/SHM/journal sidecar.".into());
        }
        if let Ok(meta) = fs::symlink_metadata(dest_path) {
            if meta.file_type().is_symlink() {
                return Err("Refusing symlink target for database backup.".into());
            }
            if !meta.is_file() {
                return Err("Backup destination path is not a file.".into());
            }
        }
        let dest_parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| "Backup destination has no parent directory.".to_string())?;
        if let Ok(pmeta) = fs::symlink_metadata(dest_parent) {
            if pmeta.file_type().is_symlink() {
                return Err("Refusing symlink parent directory for database backup.".into());
            }
        }
        fs::create_dir_all(dest_parent)
            .map_err(|e| format!("Failed creating backup directory: {e}"))?;

        let staging_parent = self
            .db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(dest_parent)
            .join(".backup-staging");
        abliterated_platform::ensure_private_dir(&staging_parent, "SQLite backup staging directory")?;
        let staged_file = staging_parent.join(format!("backup-{}.db", Uuid::new_v4().simple()));
        let staged_str = staged_file.to_string_lossy().to_string();

        {
            let conn = self.lock_conn()?;
            if let Err(e) = conn.execute("VACUUM INTO ?1", params![staged_str]) {
                let _ = fs::remove_file(&staged_file);
                return Err(format!("SQLite VACUUM INTO backup failed: {e}"));
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = fs::set_permissions(&staged_file, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&staged_file);
                return Err(format!("Failed securing backup file permissions (0600): {e}"));
            }
        }

        // Re-verify destination isn't a symlink right before swap
        if let Ok(meta) = fs::symlink_metadata(dest_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                let _ = fs::remove_file(&staged_file);
                return Err("Refusing invalid or symlink backup target.".into());
            }
        }

        // Attempt atomic rename first; if cross-filesystem (EXDEV), copy into a 0600 sibling temp
        // next to `dest_path` and rename atomically so any prior backup remains intact on failure.
        if fs::rename(&staged_file, dest_path).is_err() {
            let sibling_tmp = dest_parent.join(format!(
                ".abliterated-backup-{}.tmp",
                Uuid::new_v4().simple()
            ));
            let copy_res: Result<(), String> = (|| {
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut dst = opts
                    .open(&sibling_tmp)
                    .map_err(|e| format!("Failed creating temporary backup target: {e}"))?;
                let mut src = fs::File::open(&staged_file)
                    .map_err(|e| format!("Failed opening staged backup: {e}"))?;
                std::io::copy(&mut src, &mut dst)
                    .map_err(|e| format!("Failed copying staged backup to destination: {e}"))?;
                dst.sync_all()
                    .map_err(|e| format!("Failed syncing backup file to disk: {e}"))?;
                drop(dst);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&sibling_tmp, fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("Failed setting 0600 permissions on backup: {e}"))?;
                }
                fs::rename(&sibling_tmp, dest_path)
                    .map_err(|e| format!("Failed finalizing backup at destination: {e}"))?;
                Ok(())
            })();
            let _ = fs::remove_file(&staged_file);
            if let Err(e) = copy_res {
                let _ = fs::remove_file(&sibling_tmp);
                return Err(e);
            }
        }

        let bytes = fs::metadata(dest_path).map(|m| m.len()).unwrap_or(0);
        Ok(bytes)
    }

    fn quarantine_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn move_db_files_to_quarantine(db_path: &Path) -> Result<(PathBuf, Vec<(PathBuf, PathBuf)>), String> {
        let ts = Utc::now().format("%Y%m%d-%H%M%S").to_string();
        let uniq = &Uuid::new_v4().simple().to_string()[..8];
        let quarantine_path = db_path.with_extension(format!("db.corrupt-{ts}-{uniq}"));
        let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();

        let move_one = |src: &Path, dst: &Path, moved: &mut Vec<(PathBuf, PathBuf)>| -> Result<(), String> {
            match fs::symlink_metadata(src) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "Refusing to quarantine symlink database file: {}",
                            src.display()
                        ));
                    }
                    fs::rename(src, dst).map_err(|e| {
                        format!(
                            "Failed moving {} to quarantine {}: {e}",
                            src.display(),
                            dst.display()
                        )
                    })?;
                    moved.push((src.to_path_buf(), dst.to_path_buf()));
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("Failed inspecting {}: {e}", src.display())),
            }
        };

        move_one(db_path, &quarantine_path, &mut moved)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = sidecar_path(db_path, suffix);
            let q_sidecar = sidecar_path(&quarantine_path, suffix);
            if let Err(e) = move_one(&sidecar, &q_sidecar, &mut moved) {
                // Roll back already-moved files so we never leave a split DB + stale WAL on disk!
                for (orig, q) in moved.iter().rev() {
                    let _ = fs::rename(q, orig);
                }
                return Err(e);
            }
        }
        Ok((quarantine_path, moved))
    }

    /// Quarantines a corrupted SQLite DB (renaming `.db`/`.db-wal`/`.db-shm`/`.db-journal` to
    /// `.corrupt-<ts>-<id>`) and re-initializes a fresh clean database in place on the SAME
    /// `Database` instance without requiring an application restart.
    pub fn quarantine_and_reinit(&self) -> Result<String, String> {
        let _q_guard = Self::quarantine_lock()
            .lock()
            .map_err(|_| "Quarantine lock poisoned".to_string())?;
        let mut conn_guard = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;

        // Temporarily swap to an in-memory connection so OS file handles on the corrupt DB are closed
        // (essential on Windows before renaming files). Mark `db_unavailable = true` until a real
        // on-disk DB is opened or restored so callers never silently execute against a schema-less handle.
        let mem_conn = Connection::open_in_memory()
            .map_err(|e| format!("Failed preparing temporary recovery handle: {e}"))?;
        self.db_unavailable.store(true, Ordering::Release);
        let old_conn = std::mem::replace(&mut *conn_guard, mem_conn);
        drop(old_conn);

        let (quarantine_path, moved) = match Self::move_db_files_to_quarantine(&self.db_path) {
            Ok(pair) => pair,
            Err(err) => {
                // Best-effort reopen previous DB handle so caller doesn't observe an unavailable DB
                if let Ok(restored) = Self::open_at(self.db_path.clone()) {
                    if let Ok(c) = restored.conn.into_inner() {
                        *conn_guard = c;
                        self.db_unavailable.store(false, Ordering::Release);
                    }
                }
                return Err(err);
            }
        };

        let reopened = match Self::open_at(self.db_path.clone()) {
            Ok(db) => db,
            Err(err) => {
                // Roll back moved files and try to restore prior DB handle before returning Err
                for (orig, q) in moved.iter().rev() {
                    let _ = fs::rename(q, orig);
                }
                if let Ok(restored) = Self::open_at(self.db_path.clone()) {
                    if let Ok(c) = restored.conn.into_inner() {
                        *conn_guard = c;
                        self.db_unavailable.store(false, Ordering::Release);
                    }
                }
                return Err(err);
            }
        };
        let fresh_conn = reopened
            .conn
            .into_inner()
            .map_err(|_| "Reopened DB lock poisoned".to_string())?;
        *conn_guard = fresh_conn;
        self.db_unavailable.store(false, Ordering::Release);
        if let Ok(mut recent) = self.recent_agent_findings.lock() {
            recent.clear();
        }
        Ok(quarantine_path.to_string_lossy().to_string())
    }

    /// Quarantines a corrupt default database on disk when initial boot `Database::open_default()`
    /// failed (so no live `Database` handle exists yet) and opens a clean fresh database.
    pub fn quarantine_default_db_and_open() -> Result<(Self, String), String> {
        let _q_guard = Self::quarantine_lock()
            .lock()
            .map_err(|_| "Quarantine lock poisoned".to_string())?;
        let info = platform_info();
        let dir = PathBuf::from(&info.app_data_dir);
        abliterated_platform::ensure_private_dir(&dir, "SQLite app data directory")?;
        let db_path = dir.join("abliterated.db");
        let (quarantine_path, moved) = Self::move_db_files_to_quarantine(&db_path)?;
        let db = match Self::open_at(db_path) {
            Ok(db) => db,
            Err(err) => {
                for (orig, q) in moved.iter().rev() {
                    let _ = fs::rename(q, orig);
                }
                return Err(err);
            }
        };
        Ok((db, quarantine_path.to_string_lossy().to_string()))
    }

    /// Best-effort truncating WAL checkpoint invoked during desktop application exit
    /// so committed transactions are flushed out of `-wal` into the main DB file cleanly.
    pub fn checkpoint_on_exit(&self) {
        if let Ok(conn) = self.lock_conn() {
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

    #[test]
    fn finding_merge_tombstone_fts5_turn_checkpoint_and_atomic_pair() {
        let tmp = std::env::temp_dir().join(format!("abliterated-m8-{}.db", Uuid::new_v4()));
        let db = Database::open_at(tmp.clone()).expect("open db");
        let ws = "/tmp/ws-m8-test";

        // 1. Seed snapshot with a draft finding + a thread with a null title (resilient catalog)
        let f_draft = serde_json::json!({
            "id": "f-1", "title": "IDOR in billing", "severity": "high",
            "cvss": 8.1, "status": "draft", "description": "Initial draft", "target": "/api/billing"
        });
        let snap = WorkspaceSnapshot {
            workspace_root: ws.into(),
            engagement_name: "M8 Audit".into(),
            scope_rules_json: "[]".into(),
            findings_json: serde_json::to_string(&vec![f_draft.clone()]).unwrap(),
            threads_json: serde_json::json!([
                { "id": "t-ok", "title": "Primary Pentest", "pinned": true, "messages": [{ "id": "m1", "role": "user", "content": "Check billing IDOR token leak" }] },
                { "id": "t-null", "title": null, "messages": [] }
            ]).to_string(),
            http_records_json: serde_json::json!([
                { "id": "http-1", "method": "GET", "url": "https://api.example.com/v1/billing", "status": 200, "tags": ["idor"] }
            ]).to_string(),
            intent_nodes_json: "[]".into(),
            swarm_sessions_json: "[]".into(),
            updated_at: Utc::now().to_rfc3339(),
        };
        db.save_workspace_snapshot(&snap).expect("save seed");

        // 2. Agent upgrades f-1 to confirmed; stale frontend snapshot with f_draft must NOT clobber it!
        let f_confirmed = serde_json::json!({
            "id": "f-1", "title": "IDOR in billing", "severity": "critical",
            "cvss": 9.1, "status": "confirmed", "description": "Verified PoC", "target": "/api/billing"
        });
        db.upsert_finding_in_workspace(ws, None, f_confirmed).expect("agent update");
        db.save_workspace_snapshot(&snap).expect("stale frontend save");
        let loaded = db.load_workspace_snapshot(ws).unwrap().expect("loaded");
        assert!(loaded.findings_json.contains("\"confirmed\""), "stale frontend save must not clobber agent update");

        // 3. Explicit user deletion tombstones f-1 so autosave does NOT resurrect it
        db.acknowledge_finding_deleted(ws, "f-1");
        let mut snap_deleted = snap.clone();
        snap_deleted.findings_json = "[]".into();
        db.save_workspace_snapshot(&snap_deleted).expect("save after delete");
        let after_del = db.load_workspace_snapshot(ws).unwrap().expect("after_del");
        assert_eq!(after_del.findings_json, "[]");

        // 4. Resilient catalog survives null thread title
        let list = db.list_workspace_snapshots().expect("list");
        let ws_sum = list.iter().find(|s| s.workspace_root == ws).expect("ws_sum");
        assert_eq!(ws_sum.threads.len(), 2);

        // 5. FTS5 global search matches threads & HTTP records
        let hits = db.search_global_index("billing", Some(ws), None, 20).expect("fts search");
        assert!(hits.iter().any(|h| h.entity_kind == "thread" && h.entity_id == "t-ok"));

        // 6. Turn checkpoints roundtrip
        db.save_turn_checkpoint(ws, "t-ok", 7, "network_lost", "{\"round\":7}").expect("save turn chk");
        let tcs = db.list_turn_checkpoints_for_workspace(ws).expect("list turn chks");
        assert_eq!(tcs.len(), 1);
        assert_eq!(tcs[0].round_idx, 7);
        db.clear_turn_checkpoint(ws, "t-ok").expect("clear turn chk");
        assert!(db.list_turn_checkpoints_for_workspace(ws).unwrap().is_empty());

        // 7. Single-tx atomic linked checkpoint pair + workspace confinement + Redo
        let (src_c, dst_c) = db
            .record_linked_checkpoint_pair(
                "t-ok", ws, "/tmp/ws-m8-test/a.rs", "fs_move_file_src", Some("orig"), "",
                "/tmp/ws-m8-test/b.rs", "fs_move_file", None, "orig",
            )
            .expect("atomic pair");
        assert_eq!(src_c.linked_checkpoint_id.as_deref(), Some(dst_c.id.as_str()));
        assert!(db.get_checkpoint_for_workspace(&src_c.id, Some("/tmp/other-ws"), &[]).is_err());
        assert!(db.claim_checkpoint_for_revert(&src_c.id).unwrap());
        assert!(db.claim_checkpoint_for_reapply(&src_c.id).unwrap());

        // 8. Editor drafts, hot VACUUM INTO backup, workspace relocation, and live quarantine+reinit
        db.save_editor_draft(ws, "/tmp/ws-m8-test/a.rs", "fn draft_v1() {}").expect("save draft");
        // Multi-byte UTF-8 draft path outside old prefix must never panic on char boundary checks
        db.save_editor_draft(ws, "/tmp/日本語フォルダ/b.rs", "fn utf8_ok() {}").expect("save utf8 draft");
        let drafts = db.list_editor_drafts(ws).expect("list drafts");
        assert_eq!(drafts.len(), 2);
        assert!(drafts.iter().any(|d| d.content == "fn draft_v1() {}"));

        let backup_file = std::env::temp_dir().join(format!("abliterated-m9-bak-{}.db", Uuid::new_v4()));
        let bak_bytes = db.backup_database_to(&backup_file).expect("backup db");
        assert!(bak_bytes > 0 && backup_file.is_file());
        // Reject live DB self-overwrite (A1-M1)
        assert!(db.backup_database_to(&tmp).is_err());
        let _ = fs::remove_file(&backup_file);

        let moved_dir = std::env::temp_dir().join(format!("abliterated-m9-moved-{}", Uuid::new_v4()));
        fs::create_dir_all(&moved_dir).unwrap();
        let moved_str = moved_dir.to_string_lossy().to_string();
        assert!(db.relocate_workspace(ws, &moved_str).expect("relocate"));
        let moved_canon = fs::canonicalize(&moved_dir).unwrap().to_string_lossy().to_string();
        assert!(db.load_workspace_snapshot(&moved_canon).unwrap().is_some());
        let relocated_drafts = db.list_editor_drafts(&moved_canon).unwrap();
        assert_eq!(relocated_drafts.len(), 2);
        // Verify file_path prefix was rewritten to moved_canon (A1-M2) while unrelated UTF-8 path stayed intact
        assert!(
            relocated_drafts.iter().any(|d| d.file_path.starts_with(&moved_canon) && d.file_path.ends_with("/a.rs")),
            "expected rewritten file_path under {moved_canon}, got {relocated_drafts:?}"
        );
        assert!(
            relocated_drafts.iter().any(|d| d.file_path == "/tmp/日本語フォルダ/b.rs"),
            "expected unrelated UTF-8 path preserved, got {relocated_drafts:?}"
        );
        // Verify delete_workspace_snapshot cascades editor_drafts (A2-H3 DB)
        assert!(db.delete_workspace_snapshot(&moved_canon).unwrap());
        assert!(db.list_editor_drafts(&moved_canon).unwrap().is_empty());
        let _ = fs::remove_dir_all(&moved_dir);

        let q_path = db.quarantine_and_reinit().expect("quarantine and reinit");
        assert!(Path::new(&q_path).is_file());
        assert!(db.list_workspace_snapshots().unwrap().is_empty());
        let _ = fs::remove_file(&q_path);
        let _ = fs::remove_file(format!("{q_path}-wal"));
        let _ = fs::remove_file(format!("{q_path}-shm"));

        drop(db);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    }
}
