// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::tools::{
    enforce_http_rate_limit, resolve_confined_workspace_path, wrap_quarantine,
    wrap_quarantine_with_limit, ToolExecutionExtras, ToolExecutionResult,
};
use abliterated_db::Database;
use abliterated_ide::bg_process::{global_bg_process_manager, BgProcessStartRequest};
use abliterated_ide::search::{self, SearchQuery};
use abliterated_platform::{normalize_path_for_compare, path_starts_with_platform, safe_truncate_prefix};
use abliterated_security::httpql::{matches_httpql, HttpRecordSummary};
use abliterated_security::repeater::{send_repeater_request_with_pool, RepeaterRequest};
use abliterated_security::scope::{evaluate_scope_with_policy, ScopeRule};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum AutonomousUiNotification {
    TodoPlanUpdated {
        items: Value,
        notes: Option<String>,
    },
    FindingUpserted {
        finding: Value,
    },
    BlackboardUpdated {
        entry: Value,
    },
    HttpExchangeRecorded {
        record: Value,
    },
    SastDiagnosticsUpdated {
        source: String,
        replace_source: bool,
        scanned_path: Option<String>,
        diagnostics: Value,
    },
    ProxyPoolUpdated {
        snapshot: Value,
    },
    SbomUpdated {
        inventory: Value,
    },
    BgProcessChanged {
        process_id: String,
        status: String,
    },
    ScannerRowsRecorded {
        scanner: String,
        rows: Value,
    },
    SwarmNodeUpserted {
        node: Value,
    },
    ProxyStateChanged {
        running: bool,
        bind_addr: Option<String>,
        mitm_enabled: bool,
        intercept_enabled: bool,
        allow_insecure_tls: bool,
    },
    AuditSurfaceRadarUpdated {
        batches: Value,
    },
    PeerExchangeRecorded {
        exchange_id: String,
        direction: String,
        from_thread_id: String,
        from_label: String,
        to_thread_id: Option<String>,
        to_label: String,
        topic: String,
        title: String,
        content: String,
        file_refs: Vec<String>,
        delivered_live: bool,
        timestamp: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerStreamDescriptor {
    pub thread_id: String,
    #[serde(default)]
    pub workspace_root: String,
    pub title: String,
    #[serde(default)]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub swarm_lane_role: Option<String>,
    #[serde(default)]
    pub model_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub active_tool: Option<String>,
    #[serde(default)]
    pub last_summary: String,
    #[serde(default)]
    pub touched_files: Vec<String>,
    #[serde(default)]
    pub recent_digest: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerMessageEnvelope {
    pub id: String,
    pub from_thread_id: String,
    pub from_label: String,
    pub to_thread_id: Option<String>,
    pub to_label: String,
    pub topic: String,
    pub title: String,
    pub content: String,
    pub file_refs: Vec<String>,
    pub timestamp: String,
    pub hop_depth: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerDeliveryOutcome {
    pub entry: BlackboardEntry,
    pub delivered_live_targets: Vec<String>,
    pub delivered_live: bool,
    pub target_label: String,
    #[serde(default = "default_true_bool")]
    pub persisted: bool,
}

fn default_true_bool() -> bool {
    true
}

static WORKSPACE_MUTATION_GEN: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

fn workspace_mutation_gen_store() -> &'static Mutex<HashMap<String, u64>> {
    WORKSPACE_MUTATION_GEN.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Increments a shared per-workspace mutation generation counter so concurrent streams'
/// `TurnToolCache` read caches invalidate immediately when a sibling stream writes files,
/// mounts/unmounts folders, or updates findings.
pub fn bump_workspace_mutation_generation(workspace_root: &str) {
    let key = canonical_ws_key(workspace_root);
    if key.is_empty() {
        return;
    }
    let mut guard = match workspace_mutation_gen_store().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if guard.len() >= 128 && !guard.contains_key(&key) {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    let next = guard.get(&key).copied().unwrap_or(0).wrapping_add(1);
    guard.insert(key, next);
}

pub fn workspace_mutation_generation(workspace_root: &str) -> u64 {
    let key = canonical_ws_key(workspace_root);
    if key.is_empty() {
        return 0;
    }
    let guard = match workspace_mutation_gen_store().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.get(&key).copied().unwrap_or(0)
}

#[derive(Default)]
struct BoundedIdRing {
    order: std::collections::VecDeque<String>,
    set: std::collections::HashSet<String>,
}

impl BoundedIdRing {
    const CAP: usize = 512;

    fn insert(&mut self, id: String) {
        if self.set.contains(&id) {
            return;
        }
        while self.order.len() >= Self::CAP {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            } else {
                break;
            }
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
    }

    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }
}

#[derive(Default)]
struct PeerStreamBusState {
    streams: HashMap<String, PeerStreamDescriptor>,
    running_threads: HashMap<String, String>,
    deleted_thread_ids: std::collections::HashSet<String>,
    inboxes: HashMap<String, Vec<PeerMessageEnvelope>>,
    dropped_inbox_counts: HashMap<String, usize>,
    received_hop_depth: HashMap<String, u8>,
    direct_send_counts: HashMap<(String, String), usize>,
    broadcast_counts: HashMap<String, usize>,
    consumed_blackboard_ids: HashMap<String, BoundedIdRing>,
    sync_seq_by_workspace: HashMap<String, u64>,
    dag_sync_seq_by_workspace: HashMap<String, u64>,
}

pub(crate) fn is_bidi_override_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) fn strip_bidi_controls(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !is_bidi_override_char(c) && (!c.is_control() || c == '\n' || c == '\t'))
        .collect()
}

pub(crate) fn sanitize_peer_inline_meta(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut prev_space = true;
    for c in raw.chars() {
        if is_bidi_override_char(c) {
            continue;
        }
        let mapped = if c.is_control() || matches!(c, '<' | '>' | '"' | '\'' | '&' | '`') {
            ' '
        } else {
            c
        };
        if mapped.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    let trimmed = out.trim();
    safe_truncate_prefix(trimmed, max_chars)
}

fn peer_stream_bus() -> &'static Mutex<PeerStreamBusState> {
    static BUS: OnceLock<Mutex<PeerStreamBusState>> = OnceLock::new();
    BUS.get_or_init(|| Mutex::new(PeerStreamBusState::default()))
}

fn canonical_ws_key(workspace_root: &str) -> String {
    let trimmed = workspace_root.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let resolved = std::fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
    normalize_path_for_compare(&resolved)
        .to_string_lossy()
        .to_string()
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn sync_peer_stream_directory(workspace_root: &str, incoming: Vec<PeerStreamDescriptor>) {
    sync_peer_stream_directory_with_seq(workspace_root, incoming, 0);
}

/// Synchronizes the workspace peer stream directory with monotonic sequence protection (`sync_seq > 0`
/// rejects out-of-order async syncs so deleted threads can never be resurrected by a slow earlier task;
/// Fixes Comms C5 & H3).
pub fn sync_peer_stream_directory_with_seq(
    workspace_root: &str,
    incoming: Vec<PeerStreamDescriptor>,
    sync_seq: u64,
) {
    let ws_key = canonical_ws_key(workspace_root);
    if ws_key.is_empty() {
        return;
    }
    let now_ms = now_epoch_ms();
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if sync_seq > 0 {
        let last_seq = bus.sync_seq_by_workspace.get(&ws_key).copied().unwrap_or(0);
        if sync_seq < last_seq {
            return;
        }
        bus.sync_seq_by_workspace.insert(ws_key.clone(), sync_seq);
    }
    let incoming_ids: std::collections::HashSet<String> = incoming
        .iter()
        .map(|s| s.thread_id.trim().to_string())
        .filter(|id| !id.is_empty())
        .collect();
    // Prune deleted idle threads belonging strictly to this workspace, and mark
    // deleted currently-running threads so `mark_peer_stream_idle` removes them on unwind.
    {
        let bus_ref = &mut *bus;
        for id in &incoming_ids {
            bus_ref.deleted_thread_ids.remove(id);
        }
        // Only infer deletion of running threads when the frontend sent the COMPLETE thread directory
        // (below the 64-entry slice cap); workspaces with >64 threads must NEVER falsely tombstone live runs!
        let directory_is_truncated = incoming.len() >= 64;
        if !directory_is_truncated {
            for (tid, running_ws) in &bus_ref.running_threads {
                if running_ws == &ws_key && !tid.contains("-sub-") && !incoming_ids.contains(tid) {
                    bus_ref.deleted_thread_ids.insert(tid.clone());
                }
            }
        }
        let running_threads = &bus_ref.running_threads;
        bus_ref.streams.retain(|tid, desc| {
            desc.workspace_root != ws_key
                || incoming_ids.contains(tid)
                || running_threads.get(tid).is_some_and(|w| w == &ws_key)
        });
    }
    for raw in incoming.into_iter().take(64) {
        let tid = safe_truncate_prefix(raw.thread_id.trim(), 96);
        if tid.is_empty() {
            continue;
        }
        // Refuse to re-parent a thread actively running in a different workspace
        if bus.running_threads.get(&tid).is_some_and(|w| w != &ws_key) {
            continue;
        }
        if bus.streams.len() >= 256 && !bus.streams.contains_key(&tid) {
            if let Some(evict) = bus
                .streams
                .iter()
                .filter(|(k, _)| !bus.running_threads.contains_key(*k))
                .min_by_key(|(_, v)| v.updated_at_ms)
                .map(|(k, _)| k.clone())
            {
                bus.streams.remove(&evict);
            }
        }
        let is_running_live = bus.running_threads.get(&tid).is_some_and(|w| w == &ws_key);
        let prev_live = if is_running_live {
            bus.streams.get(&tid).cloned()
        } else {
            None
        };
        let mut touched: Vec<String> = raw
            .touched_files
            .into_iter()
            .map(|f| safe_truncate_prefix(f.trim(), 180))
            .filter(|f| !f.is_empty())
            .take(24)
            .collect();
        // Preserve live backend-recorded touched files, active_tool, last_summary, recent_digest,
        // and swarm_lane_role whenever the thread is actively running live so frontend Date.now()
        // directory syncs NEVER clobber real-time backend progress or subagent roles (Fixes Comms H3).
        let mut live_summary = safe_truncate_prefix(raw.last_summary.trim(), 400);
        let mut live_digest = safe_truncate_prefix(raw.recent_digest.trim(), 8_000);
        let mut live_role = raw.swarm_lane_role.map(|s| safe_truncate_prefix(s.trim(), 32));
        if let Some(ref prev) = prev_live {
            for pf in &prev.touched_files {
                if !touched.contains(pf) {
                    touched.push(pf.clone());
                }
            }
            if touched.len() > 24 {
                let excess = touched.len() - 24;
                touched.drain(..excess);
            }
            if !prev.last_summary.trim().is_empty() {
                live_summary = prev.last_summary.clone();
            }
            if !prev.recent_digest.trim().is_empty() {
                live_digest = prev.recent_digest.clone();
            }
            if live_role.as_deref().map(str::trim).unwrap_or("").is_empty() {
                live_role = prev.swarm_lane_role.clone();
            }
        }
        let entry = PeerStreamDescriptor {
            thread_id: tid.clone(),
            workspace_root: ws_key.clone(),
            title: safe_truncate_prefix(
                if raw.title.trim().is_empty() {
                    "Untitled Mission"
                } else {
                    raw.title.trim()
                },
                120,
            ),
            swarm_id: raw.swarm_id.map(|s| safe_truncate_prefix(s.trim(), 96)),
            swarm_lane_role: live_role,
            model_id: safe_truncate_prefix(raw.model_id.trim(), 120),
            status: if is_running_live {
                "running".to_string()
            } else {
                "idle".to_string()
            },
            active_tool: prev_live.as_ref().and_then(|p| p.active_tool.clone()),
            last_summary: live_summary,
            touched_files: touched,
            recent_digest: live_digest,
            updated_at_ms: prev_live
                .as_ref()
                .map(|p| p.updated_at_ms.max(raw.updated_at_ms))
                .unwrap_or_else(|| if raw.updated_at_ms > 0 { raw.updated_at_ms } else { now_ms }),
        };
        bus.streams.insert(tid, entry);
    }
}

pub fn mark_peer_stream_running(
    workspace_root: &str,
    thread_id: &str,
    fallback_title: Option<&str>,
    model_id: Option<&str>,
) {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return;
    }
    let ws_key = canonical_ws_key(workspace_root);
    let now_ms = now_epoch_ms();
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    bus.running_threads.insert(tid.to_string(), ws_key.clone());
    bus.deleted_thread_ids.remove(tid);
    bus.inboxes.remove(tid);
    bus.received_hop_depth.remove(tid);
    bus.direct_send_counts.retain(|(from, _), _| from != tid);
    bus.broadcast_counts.remove(tid);
    if let Some(existing) = bus.streams.get_mut(tid) {
        if !ws_key.is_empty() {
            existing.workspace_root = ws_key;
        }
        existing.status = "running".to_string();
        if let Some(m) = model_id.filter(|s| !s.trim().is_empty()) {
            existing.model_id = safe_truncate_prefix(m.trim(), 120);
        }
        existing.updated_at_ms = now_ms;
    } else if !ws_key.is_empty() {
        if bus.streams.len() >= 256 {
            if let Some(evict) = bus
                .streams
                .iter()
                .filter(|(k, _)| !bus.running_threads.contains_key(*k))
                .min_by_key(|(_, v)| v.updated_at_ms)
                .map(|(k, _)| k.clone())
            {
                bus.streams.remove(&evict);
            }
        }
        bus.streams.insert(
            tid.to_string(),
            PeerStreamDescriptor {
                thread_id: tid.to_string(),
                workspace_root: ws_key,
                title: safe_truncate_prefix(
                    fallback_title.filter(|s| !s.trim().is_empty()).unwrap_or(tid),
                    120,
                ),
                swarm_id: None,
                swarm_lane_role: if tid.contains("-sub-") {
                    Some("subagent".to_string())
                } else {
                    None
                },
                model_id: model_id.map(|m| safe_truncate_prefix(m.trim(), 120)).unwrap_or_default(),
                status: "running".to_string(),
                active_tool: None,
                last_summary: String::new(),
                touched_files: Vec::new(),
                recent_digest: String::new(),
                updated_at_ms: now_ms,
            },
        );
    }
}

pub fn update_peer_stream_activity(
    thread_id: &str,
    active_tool: Option<&str>,
    touched_file: Option<&str>,
) {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return;
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(desc) = bus.streams.get_mut(tid) {
        desc.active_tool = active_tool.map(|t| safe_truncate_prefix(t.trim(), 64));
        if let Some(fp) = touched_file.map(str::trim).filter(|s| !s.is_empty()) {
            let short = safe_truncate_prefix(fp, 180);
            if !desc.touched_files.contains(&short) {
                desc.touched_files.push(short);
                if desc.touched_files.len() > 24 {
                    desc.touched_files.remove(0);
                }
            }
        }
        desc.updated_at_ms = now_epoch_ms();
    }
}

/// Continuously appends mid-turn narrative or tool progress onto a running stream's live
/// `PeerStreamBus` descriptor so concurrent sibling streams & sub-agents calling `read_stream`
/// always see fresh live discoveries instead of empty pre-turn snapshots.
pub fn update_peer_stream_progress(
    thread_id: &str,
    summary_snippet: Option<&str>,
    digest_line: Option<&str>,
) {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return;
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(desc) = bus.streams.get_mut(tid) {
        if let Some(s) = summary_snippet.map(str::trim).filter(|v| !v.is_empty()) {
            desc.last_summary = safe_truncate_prefix(s, 400);
        }
        if let Some(line) = digest_line.map(str::trim).filter(|v| !v.is_empty()) {
            let entry = safe_truncate_prefix(line, 600);
            if !desc.recent_digest.is_empty() {
                desc.recent_digest.push('\n');
            }
            desc.recent_digest.push_str(&entry);
            // Keep the newest ~7.5 KiB of rolling live progress (tail-biased so recent discoveries stay visible)
            if desc.recent_digest.len() > 8_000 {
                let mut start = desc.recent_digest.len().saturating_sub(7_200);
                while start < desc.recent_digest.len() && !desc.recent_digest.is_char_boundary(start) {
                    start += 1;
                }
                desc.recent_digest = format!("…\n{}", &desc.recent_digest[start..]);
            }
        }
        desc.updated_at_ms = now_epoch_ms();
    }
}

/// Marks a blackboard entry as already consumed by `thread_id` (both in-memory AND on disk when
/// `workspace_root` is provided so app restarts never duplicate-deliver it; Fixes Comms C4).
pub fn mark_blackboard_entry_consumed(thread_id: &str, entry_id: &str) {
    let tid = thread_id.trim();
    let eid = entry_id.trim();
    if tid.is_empty() || eid.is_empty() {
        return;
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let ring = bus
        .consumed_blackboard_ids
        .entry(tid.to_string())
        .or_default();
    ring.insert(eid.to_string());
}

pub fn commit_consumed_blackboard_entries(
    workspace_root: &str,
    thread_id: &str,
    entry_ids: &[String],
) {
    let tid = thread_id.trim();
    if tid.is_empty() || entry_ids.is_empty() {
        return;
    }
    {
        let mut bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let ring = bus
            .consumed_blackboard_ids
            .entry(tid.to_string())
            .or_default();
        for id in entry_ids {
            if !id.trim().is_empty() {
                ring.insert(id.clone());
            }
        }
    }
    if !workspace_root.trim().is_empty() {
        mark_blackboard_entries_consumed_on_disk(workspace_root, entry_ids);
    }
}

/// Directly enqueues a peer message envelope into another live thread's peer inbox without
/// elevating it into trusted operator steering (used when a Swarm coordinator/worker forwards
/// an untrusted peer message to active sibling lanes).
pub fn enqueue_peer_envelope_for_thread(target_thread_id: &str, envelope: PeerMessageEnvelope) {
    let tid = target_thread_id.trim();
    if tid.is_empty() {
        return;
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if !bus.running_threads.contains_key(tid) {
        return;
    }
    if bus
        .consumed_blackboard_ids
        .get(tid)
        .is_some_and(|seen| seen.contains(&envelope.id))
    {
        return;
    }
    let evicted = {
        let inbox = bus.inboxes.entry(tid.to_string()).or_default();
        if inbox.iter().any(|existing| existing.id == envelope.id) {
            return;
        }
        let did_evict = if inbox.len() >= 32 {
            inbox.remove(0);
            true
        } else {
            false
        };
        inbox.push(envelope);
        did_evict
    };
    if evicted {
        *bus.dropped_inbox_counts.entry(tid.to_string()).or_insert(0) += 1;
    }
}

/// Drains any undelivered inbox envelopes at turn exit (final round, error, or cancel) WITHOUT
/// marking them consumed so the next turn will still receive them from the blackboard AND the UI
/// can surface them as queued `"received"` cards (Fixes Comms C1).
pub fn drain_undrained_peer_inbox_for_exit(thread_id: &str) -> Vec<PeerMessageEnvelope> {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return Vec::new();
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let raw = bus.inboxes.remove(tid).unwrap_or_default();
    match bus.consumed_blackboard_ids.get(tid) {
        Some(seen) if !seen.set.is_empty() => raw
            .into_iter()
            .filter(|e| !seen.contains(&e.id))
            .collect(),
        _ => raw,
    }
}

pub fn mark_peer_stream_idle(thread_id: &str) {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return;
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    bus.running_threads.remove(tid);
    bus.inboxes.remove(tid);
    bus.dropped_inbox_counts.remove(tid);
    bus.received_hop_depth.remove(tid);
    bus.direct_send_counts.retain(|(from, _), _| from != tid);
    bus.broadcast_counts.remove(tid);
    let was_deleted = bus.deleted_thread_ids.remove(tid);
    if was_deleted {
        bus.streams.remove(tid);
    } else if let Some(desc) = bus.streams.get_mut(tid) {
        desc.status = "idle".to_string();
        desc.active_tool = None;
        desc.updated_at_ms = now_epoch_ms();
    }
}

pub fn unregister_peer_streams(thread_ids: &[String]) {
    if thread_ids.is_empty() {
        return;
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    for raw in thread_ids {
        let tid = raw.trim();
        if tid.is_empty() {
            continue;
        }
        bus.inboxes.remove(tid);
        bus.dropped_inbox_counts.remove(tid);
        bus.received_hop_depth.remove(tid);
        bus.direct_send_counts.retain(|(from, to), _| from != tid && to != tid);
        bus.broadcast_counts.remove(tid);
        bus.consumed_blackboard_ids.remove(tid);
        if bus.running_threads.contains_key(tid) {
            bus.deleted_thread_ids.insert(tid.to_string());
        } else {
            bus.deleted_thread_ids.remove(tid);
            bus.streams.remove(tid);
        }
    }
}

pub fn cleanup_subagent_ephemeral_state(thread_id: &str) {
    let trimmed = thread_id.trim();
    if trimmed.is_empty() {
        return;
    }
    mark_peer_stream_idle(trimmed);
    crate::tools::clear_thread_shell_state(trimmed);
    if let Ok(mut todos) = active_todo_projections().lock() {
        todos.remove(trimmed);
    }
    if let Ok(mut events) = pending_ui_events().lock() {
        events.remove(trimmed);
    }
}

pub fn cleanup_thread_tool_state(thread_ids: &[String]) {
    if thread_ids.is_empty() {
        return;
    }
    unregister_peer_streams(thread_ids);
    for tid in thread_ids {
        let trimmed = tid.trim();
        if !trimmed.is_empty() {
            crate::tools::clear_thread_shell_state(trimmed);
        }
    }
    if let Ok(mut todos) = active_todo_projections().lock() {
        for tid in thread_ids {
            let trimmed = tid.trim();
            if !trimmed.is_empty() {
                todos.remove(trimmed);
            }
        }
    }
    if let Ok(mut events) = pending_ui_events().lock() {
        for tid in thread_ids {
            let trimmed = tid.trim();
            if !trimmed.is_empty() {
                events.remove(trimmed);
            }
        }
    }
}

pub fn clear_all_peer_inboxes() {
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    bus.running_threads.clear();
    bus.inboxes.clear();
    bus.dropped_inbox_counts.clear();
    bus.received_hop_depth.clear();
    bus.direct_send_counts.clear();
    bus.broadcast_counts.clear();
    bus.consumed_blackboard_ids.clear();
    let tombstoned: Vec<String> = bus.deleted_thread_ids.drain().collect();
    for tid in tombstoned {
        bus.streams.remove(&tid);
    }
    for desc in bus.streams.values_mut() {
        desc.status = "idle".to_string();
        desc.active_tool = None;
    }
}

pub fn list_peer_streams_for_workspace(
    workspace_root: &str,
    exclude_thread_id: Option<&str>,
) -> Vec<PeerStreamDescriptor> {
    let ws_key = canonical_ws_key(workspace_root);
    if ws_key.is_empty() {
        return Vec::new();
    }
    let bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let mut list: Vec<PeerStreamDescriptor> = bus
        .streams
        .values()
        .filter(|d| {
            d.workspace_root == ws_key
                && !bus.deleted_thread_ids.contains(&d.thread_id)
                && exclude_thread_id.is_none_or(|ex| d.thread_id != ex)
        })
        .cloned()
        .collect();
    list.sort_by(|a, b| {
        let a_run = a.status == "running";
        let b_run = b.status == "running";
        b_run
            .cmp(&a_run)
            .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
            .then_with(|| a.thread_id.cmp(&b.thread_id))
    });
    list
}

pub fn read_peer_stream_digest(
    workspace_root: &str,
    target_thread_id: &str,
) -> Result<PeerStreamDescriptor, String> {
    let ws_key = canonical_ws_key(workspace_root);
    let tid = target_thread_id.trim();
    if ws_key.is_empty() || tid.is_empty() {
        return Err("target_thread_id and workspace_root are required".into());
    }
    let bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if bus.deleted_thread_ids.contains(tid) {
        return Err(format!("Peer stream '{tid}' was deleted"));
    }
    let Some(desc) = bus.streams.get(tid) else {
        return Err(format!("Peer stream '{tid}' not found in this workspace"));
    };
    if desc.workspace_root != ws_key {
        return Err("BLOCKED cross-workspace stream read: target thread belongs to another workspace".into());
    }
    Ok(desc.clone())
}

fn ephemeral_worker_parent_thread_id(tid: &str) -> Option<&str> {
    let (parent, suffix) = tid.rsplit_once("-sub-w")?;
    if !parent.is_empty() && suffix.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        Some(parent)
    } else {
        None
    }
}

fn resolve_peer_stream_title(thread_id: &str) -> Option<String> {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return None;
    }
    let bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    bus.streams
        .get(tid)
        .map(|s| s.title.clone())
        .filter(|s| !s.trim().is_empty())
}

#[allow(clippy::too_many_arguments)]
pub fn deliver_peer_message(
    workspace_root: &str,
    from_thread_id: &str,
    from_label: &str,
    target_thread_id: &str,
    topic: &str,
    title: &str,
    content: &str,
    file_refs: Vec<String>,
    severity: Option<&str>,
    hop_depth: u8,
    is_operator: bool,
    scoped_targets: Option<&[String]>,
) -> Result<PeerDeliveryOutcome, String> {
    const MAX_DIRECT_SENDS_PER_PAIR: usize = 4;
    const MAX_BROADCASTS_PER_TURN: usize = 6;
    const MAX_INBOX_ENVELOPES: usize = 16;

    let ws_key = canonical_ws_key(workspace_root);
    let raw_target = target_thread_id.trim();
    let sender_tid = from_thread_id.trim();
    if ws_key.is_empty() {
        return Err("workspace_root is required for peer delivery".into());
    }
    if raw_target.is_empty() {
        return Err("target_thread_id is required (pass a peer thread ID or '*' to broadcast)".into());
    }
    if title.trim().is_empty() || content.trim().is_empty() {
        return Err("Both title and content are required for peer messages.".into());
    }
    if raw_target == sender_tid {
        return Err("Cannot send a peer message to your own thread; use agent_todo_plan or agent_memory instead.".into());
    }
    if !is_operator && hop_depth > 2 {
        return Err("Peer handoff hop limit reached (max depth 2) to prevent echo loops.".into());
    }

    let scoped_allowlist: Option<std::collections::HashSet<String>> = scoped_targets.map(|list| {
        list.iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });

    let is_broadcast = raw_target == "*" || raw_target.eq_ignore_ascii_case("all");
    let (resolved_from_label, resolved_target_tid, target_label, live_targets) = {
        let mut bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let sender_title = if !from_label.trim().is_empty() {
            safe_truncate_prefix(from_label.trim(), 64)
        } else {
            bus.streams
                .get(sender_tid)
                .map(|s| s.title.clone())
                .unwrap_or_else(|| {
                    if sender_tid.contains("-sub-") {
                        "Sub-Agent".to_string()
                    } else {
                        "Agent".to_string()
                    }
                })
        };

        if is_broadcast {
            if !is_operator {
                let cnt = bus.broadcast_counts.entry(sender_tid.to_string()).or_insert(0);
                if *cnt >= MAX_BROADCASTS_PER_TURN {
                    return Err(format!(
                        "Peer broadcast rate limit reached ({MAX_BROADCASTS_PER_TURN} per turn). Consolidate updates instead of flooding sibling streams."
                    ));
                }
                *cnt += 1;
            }
            let targets: Vec<String> = bus
                .running_threads
                .iter()
                .filter(|(tid, ws)| {
                    *ws == &ws_key
                        && tid.as_str() != sender_tid
                        && !bus.deleted_thread_ids.contains(tid.as_str())
                        && scoped_allowlist
                            .as_ref()
                            .is_none_or(|allow| allow.contains(tid.as_str()))
                })
                .map(|(tid, _)| tid.clone())
                .collect();
            let bcast_label = if scoped_allowlist.is_some() {
                "Swarm Lanes".to_string()
            } else {
                "All Active Streams".to_string()
            };
            (sender_title, raw_target.to_string(), bcast_label, targets)
        } else {
            // If targeting an ephemeral planner-worker that already finished and was cleaned up,
            // fall back cleanly to its persistent parent thread in the same workspace.
            let target_str: String = if !bus.streams.contains_key(raw_target)
                && !bus.running_threads.contains_key(raw_target)
            {
                if let Some(parent_tid) = ephemeral_worker_parent_thread_id(raw_target) {
                    if parent_tid != sender_tid
                        && !bus.deleted_thread_ids.contains(parent_tid)
                        && bus
                            .streams
                            .get(parent_tid)
                            .is_some_and(|d| d.workspace_root == ws_key)
                    {
                        parent_tid.to_string()
                    } else {
                        raw_target.to_string()
                    }
                } else {
                    raw_target.to_string()
                }
            } else {
                raw_target.to_string()
            };
            let target = target_str.as_str();
            if bus.deleted_thread_ids.contains(target) {
                return Err(format!("Peer stream '{target}' was deleted"));
            }
            // Workspace confinement & existence check: reject cross-workspace or hallucinated agent thread IDs
            if let Some(target_desc) = bus.streams.get(target) {
                if target_desc.workspace_root != ws_key {
                    return Err("BLOCKED cross-workspace peer delivery: target stream belongs to another workspace".into());
                }
            } else if let Some(run_ws) = bus.running_threads.get(target) {
                if run_ws != &ws_key {
                    return Err("BLOCKED cross-workspace peer delivery: target stream belongs to another workspace".into());
                }
            } else if !is_operator {
                return Err(format!(
                    "Unknown peer stream '{target}' in active workspace. Call agent_blackboard(action='list_streams') to list valid sibling thread IDs, or use target_thread_id='*' to broadcast."
                ));
            }
            if !is_operator {
                let pair_key = (sender_tid.to_string(), target.to_string());
                let cnt = bus.direct_send_counts.entry(pair_key).or_insert(0);
                if *cnt >= MAX_DIRECT_SENDS_PER_PAIR {
                    return Err(format!(
                        "Peer delivery limit reached ({MAX_DIRECT_SENDS_PER_PAIR} direct messages to '{target}' this turn) to prevent agent ping-pong loops."
                    ));
                }
                *cnt += 1;
            }
            let tgt_lbl = bus
                .streams
                .get(target)
                .map(|d| d.title.clone())
                .unwrap_or_else(|| safe_truncate_prefix(target, 64));
            let is_live = bus.running_threads.get(target).is_some_and(|w| w == &ws_key);
            let targets = if is_live {
                vec![target.to_string()]
            } else {
                Vec::new()
            };
            (sender_title, target_str, tgt_lbl, targets)
        }
    };
    let target = resolved_target_tid.as_str();
    // When an ephemeral planner-worker addresses an external workspace stream (not its parent
    // and not a sibling worker), record its persistent parent thread ID as `author_thread_id`
    // while keeping its `Worker #N: ...` `author_label` so UI jump links and replies never break
    // after the worker finishes.
    let effective_author_tid = match ephemeral_worker_parent_thread_id(sender_tid) {
        Some(parent_tid) => {
            let sibling_prefix = format!("{parent_tid}-sub-w");
            let is_internal_swarm_msg = !is_broadcast
                && (target == parent_tid || target.starts_with(&sibling_prefix));
            if is_internal_swarm_msg {
                sender_tid
            } else {
                parent_tid
            }
        }
        None => sender_tid,
    };

    // Persist durably to workspace blackboard:
    // - For scoped Swarm broadcasts (`scoped_allowlist.is_some()`), NEVER post with `target = None`
    //   (which would leak Swarm-only chatter into unrelated workspace threads!). Instead, post a
    //   targeted entry ONLY for each IDLE Swarm lane in `scoped_allowlist`, while live Swarm lanes
    //   receive direct inbox delivery without double-delivery.
    let (entry, persisted_to_disk) = if let (true, Some(allow)) = (is_broadcast, scoped_allowlist.as_ref()) {
        let live_set: std::collections::HashSet<&str> =
            live_targets.iter().map(String::as_str).collect();
        let idle_scoped: Vec<String> = allow
            .iter()
            .filter(|tid| tid.as_str() != sender_tid && !live_set.contains(tid.as_str()))
            .cloned()
            .collect();
        let mut first_entry: Option<BlackboardEntry> = None;
        for idle_tid in &idle_scoped {
            let posted = post_workspace_blackboard(
                workspace_root,
                effective_author_tid,
                &resolved_from_label,
                topic,
                title,
                content,
                Some(idle_tid.as_str()),
                file_refs.clone(),
                severity,
            )?;
            if first_entry.is_none() {
                first_entry = Some(posted);
            }
        }
        match first_entry {
            Some(e) => (e, true),
            None => (
                BlackboardEntry {
                    id: format!("bb-{}", Uuid::new_v4()),
                    author_thread_id: effective_author_tid.to_string(),
                    author_label: resolved_from_label.clone(),
                    topic: topic.to_string(),
                    title: safe_truncate_prefix(title.trim(), 160),
                    content: safe_truncate_prefix(content.trim(), 4_000),
                    target_thread_id: None,
                    file_refs: file_refs.clone(),
                    severity: severity.map(String::from),
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    consumed_by_target: false,
                },
                false,
            ),
        }
    } else {
        let bb_target = if is_broadcast { None } else { Some(target) };
        (
            post_workspace_blackboard(
                workspace_root,
                effective_author_tid,
                &resolved_from_label,
                topic,
                title,
                content,
                bb_target,
                file_refs,
                severity,
            )?,
            true,
        )
    };

    let mut actually_delivered_live: Vec<String> = Vec::new();
    let mut transitioned_to_idle: Vec<String> = Vec::new();
    if !live_targets.is_empty() {
        let mut bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for tgt_tid in &live_targets {
            if bus.deleted_thread_ids.contains(tgt_tid) {
                continue;
            }
            if bus.running_threads.get(tgt_tid).is_none_or(|w| w != &ws_key) {
                // Target finished between snapshot and push: fall back to durable targeted blackboard entry!
                if is_broadcast && scoped_allowlist.is_some() {
                    transitioned_to_idle.push(tgt_tid.clone());
                }
                continue;
            }
            let tgt_name = bus
                .streams
                .get(tgt_tid)
                .map(|d| d.title.clone())
                .unwrap_or_else(|| tgt_tid.clone());
            let env = PeerMessageEnvelope {
                id: entry.id.clone(),
                from_thread_id: entry.author_thread_id.clone(),
                from_label: entry.author_label.clone(),
                to_thread_id: Some(tgt_tid.clone()),
                to_label: tgt_name,
                topic: entry.topic.clone(),
                title: entry.title.clone(),
                content: safe_truncate_prefix(&entry.content, 2_400),
                file_refs: entry.file_refs.clone(),
                timestamp: entry.timestamp.clone(),
                hop_depth,
            };
            let mut dropped_one = false;
            {
                let q = bus.inboxes.entry(tgt_tid.clone()).or_default();
                if q.len() >= MAX_INBOX_ENVELOPES {
                    q.remove(0);
                    dropped_one = true;
                }
                q.push(env);
            }
            if dropped_one {
                *bus.dropped_inbox_counts.entry(tgt_tid.clone()).or_insert(0) += 1;
            }
            actually_delivered_live.push(tgt_tid.clone());
        }
    }
    let mut persisted_any = persisted_to_disk;
    for idle_tid in transitioned_to_idle {
        if post_workspace_blackboard(
            workspace_root,
            sender_tid,
            &resolved_from_label,
            topic,
            title,
            content,
            Some(idle_tid.as_str()),
            entry.file_refs.clone(),
            severity,
        )
        .is_ok()
        {
            persisted_any = true;
        }
    }

    Ok(PeerDeliveryOutcome {
        entry,
        delivered_live: !actually_delivered_live.is_empty(),
        delivered_live_targets: actually_delivered_live,
        target_label,
        persisted: persisted_any,
    })
}

pub fn current_peer_hop_depth(thread_id: &str) -> u8 {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return 0;
    }
    let bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    *bus.received_hop_depth.get(tid).unwrap_or(&0)
}

pub fn drain_peer_inbox(thread_id: &str) -> Vec<PeerMessageEnvelope> {
    drain_peer_inbox_with_workspace("", thread_id)
}

/// Two-phase mid-turn peer inbox drain: removes queued envelopes (plus any overflow drop count)
/// WITHOUT permanently committing `consumed_by_target` on disk until `commit_peer_inbox_drained`
/// is called after the LLM round succeeds; if the round fails, call `requeue_peer_inbox_envelopes`
/// so messages are never silently lost on transient provider errors.
pub fn drain_peer_inbox_deferred(
    thread_id: &str,
) -> (Vec<PeerMessageEnvelope>, usize) {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return (Vec::new(), 0);
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let raw_envelopes = bus.inboxes.remove(tid).unwrap_or_default();
    let envelopes: Vec<PeerMessageEnvelope> = match bus.consumed_blackboard_ids.get(tid) {
        Some(seen) if !seen.set.is_empty() => raw_envelopes
            .into_iter()
            .filter(|e| !seen.contains(&e.id))
            .collect(),
        _ => raw_envelopes,
    };
    let dropped = bus.dropped_inbox_counts.remove(tid).unwrap_or(0);
    if let Some(max_hop) = envelopes.iter().map(|e| e.hop_depth).max() {
        let cur = bus.received_hop_depth.entry(tid.to_string()).or_insert(0);
        *cur = (*cur).max(max_hop);
    }
    (envelopes, dropped)
}

pub fn requeue_peer_inbox_envelopes(
    thread_id: &str,
    mut envelopes: Vec<PeerMessageEnvelope>,
    dropped: usize,
) {
    let tid = thread_id.trim();
    if tid.is_empty() || (envelopes.is_empty() && dropped == 0) {
        return;
    }
    let mut bus = match peer_stream_bus().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if !bus.running_threads.contains_key(tid) {
        return;
    }
    if dropped > 0 {
        *bus.dropped_inbox_counts.entry(tid.to_string()).or_insert(0) += dropped;
    }
    let mut overflow = 0usize;
    {
        let q = bus.inboxes.entry(tid.to_string()).or_default();
        envelopes.append(q);
        if envelopes.len() > 32 {
            overflow = envelopes.len() - 32;
            envelopes.drain(..overflow);
        }
        *q = envelopes;
    }
    if overflow > 0 {
        *bus.dropped_inbox_counts.entry(tid.to_string()).or_insert(0) += overflow;
    }
}

pub fn commit_peer_inbox_drained(
    workspace_root: &str,
    thread_id: &str,
    envelopes: &[PeerMessageEnvelope],
) {
    let tid = thread_id.trim();
    if tid.is_empty() || envelopes.is_empty() {
        return;
    }
    {
        let mut bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let seen = bus
            .consumed_blackboard_ids
            .entry(tid.to_string())
            .or_default();
        for env in envelopes {
            seen.insert(env.id.clone());
        }
    }
    if !workspace_root.trim().is_empty() {
        let direct_ids: Vec<String> = envelopes
            .iter()
            .filter(|e| e.to_thread_id.as_deref() == Some(tid))
            .map(|e| e.id.clone())
            .collect();
        if !direct_ids.is_empty() {
            mark_blackboard_entries_consumed_on_disk(workspace_root, &direct_ids);
        }
    }
}

pub fn drain_peer_inbox_with_workspace(
    workspace_root: &str,
    thread_id: &str,
) -> Vec<PeerMessageEnvelope> {
    let (mut envelopes, dropped) = drain_peer_inbox_deferred(thread_id);
    if dropped > 0 {
        envelopes.insert(
            0,
            PeerMessageEnvelope {
                id: format!("overflow-{}", Uuid::new_v4().simple()),
                from_thread_id: "system".to_string(),
                from_label: "PeerBus".to_string(),
                to_thread_id: Some(thread_id.to_string()),
                to_label: thread_id.to_string(),
                topic: "notice".to_string(),
                title: format!("{dropped} older peer message(s) dropped due to inbox cap (16)"),
                content: "Check `agent_blackboard(action='list')` if you need earlier sibling updates.".to_string(),
                file_refs: Vec::new(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                hop_depth: 0,
            },
        );
    }
    commit_peer_inbox_drained(workspace_root, thread_id, &envelopes);
    envelopes
}

/// Formats peer streams & pending direct handoffs for turn Round-0 context WITHOUT prematurely
/// committing `consumed_by_target` on disk — returns `(context_text, pending_entry_ids)` so the
/// runtime only commits consumption once Round 0 succeeds (Fixes Comms C4).
pub fn format_peer_streams_for_turn_context_deferred(
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
) -> (Option<String>, Vec<String>) {
    let peers = list_peer_streams_for_workspace(workspace_root, Some(thread_id));
    // Read full MAX_BLACKBOARD_ENTRIES (120) before filtering so active sibling traffic never
    // hides an idle stream's unconsumed direct handoff beyond the last 20 global posts (Comms C4).
    let raw_addressed: Vec<BlackboardEntry> =
        list_workspace_blackboard(workspace_root, None, MAX_BLACKBOARD_ENTRIES)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.target_thread_id.as_deref() == Some(thread_id) && !e.consumed_by_target)
            .collect();
    let fresh_all: Vec<BlackboardEntry> = if raw_addressed.is_empty() {
        Vec::new()
    } else {
        let bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let seen = bus.consumed_blackboard_ids.get(thread_id);
        raw_addressed
            .into_iter()
            .filter(|e| seen.is_none_or(|s| !s.contains(&e.id)))
            .collect()
    };
    // Slice to the newest 6 rendered handoffs BEFORE recording pending IDs so unrendered overflow
    // entries are never silently marked consumed! (Fixes Comms C4)
    let addressed: Vec<BlackboardEntry> = fresh_all
        .into_iter()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let pending_ids: Vec<String> = addressed.iter().map(|e| e.id.clone()).collect();
    if peers.is_empty() && addressed.is_empty() {
        return (None, Vec::new());
    }
    let mut lines: Vec<String> = Vec::new();
    if !peers.is_empty() {
        lines.push(format!(
            "### Peer Workspace Streams ({} sibling chat/swarm stream(s) — use `agent_blackboard` actions `list_streams`, `read_stream`, or `send` to coordinate)",
            peers.len()
        ));
        for p in peers.iter().take(10) {
            let role_tag = p
                .swarm_lane_role
                .as_deref()
                .map(|r| sanitize_peer_inline_meta(r, 32))
                .filter(|r| !r.is_empty())
                .map(|r| format!(" · {r}"))
                .unwrap_or_default();
            let tool_tag = p
                .active_tool
                .as_deref()
                .map(|t| sanitize_peer_inline_meta(t, 48))
                .filter(|t| !t.is_empty())
                .map(|t| format!(" · running {t}"))
                .unwrap_or_default();
            let safe_tid = sanitize_peer_inline_meta(&p.thread_id, 96);
            let safe_title = sanitize_peer_inline_meta(&p.title, 120);
            let safe_status = sanitize_peer_inline_meta(&p.status, 24);
            let safe_model = if p.model_id.trim().is_empty() {
                "default".to_string()
            } else {
                sanitize_peer_inline_meta(&p.model_id, 80)
            };
            lines.push(format!(
                "- `{safe_tid}` | {safe_title} [{safe_status}]{role_tag}{tool_tag} (model: {safe_model})"
            ));
        }
    }
    if !addressed.is_empty() {
        lines.push(format!(
            "### Direct Peer Handoffs Addressed to This Stream ({})",
            addressed.len()
        ));
        for e in &addressed {
            let refs = if e.file_refs.is_empty() {
                String::new()
            } else {
                let clean_refs: Vec<String> = e
                    .file_refs
                    .iter()
                    .map(|r| sanitize_peer_inline_meta(r, 140))
                    .filter(|r| !r.is_empty())
                    .collect();
                if clean_refs.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", clean_refs.join(", "))
                }
            };
            let author_tid = sanitize_peer_inline_meta(&e.author_thread_id, 96);
            let from_tag = if author_tid.is_empty() {
                sanitize_peer_inline_meta(&e.author_label, 64)
            } else {
                format!(
                    "{} (`{}`)",
                    sanitize_peer_inline_meta(&e.author_label, 64),
                    author_tid
                )
            };
            lines.push(format!(
                "- From {} [{}]: {} — {}{}",
                from_tag,
                sanitize_peer_inline_meta(&e.topic, 24),
                sanitize_peer_inline_meta(&e.title, 120),
                sanitize_peer_inline_meta(&e.content, 2_400),
                refs
            ));
        }
    }
    let joined = lines.join("\n");
    (
        Some(wrap_quarantine_with_limit(
            "peer_streams_context",
            &joined,
            quarantine_target_data,
            12_000,
        )),
        pending_ids,
    )
}

pub fn format_peer_streams_for_turn_context(
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
) -> Option<String> {
    let (ctx, ids) =
        format_peer_streams_for_turn_context_deferred(workspace_root, thread_id, quarantine_target_data);
    if !ids.is_empty() {
        commit_consumed_blackboard_entries(workspace_root, thread_id, &ids);
    }
    ctx
}

#[derive(Debug, Clone)]
pub struct ThreadTodoProjection {
    pub items: Vec<Value>,
    pub notes: Option<String>,
    pub revision: u64,
    pub completed_count: usize,
    pub unresolved_count: usize,
}

fn active_todo_projections() -> &'static Mutex<HashMap<String, ThreadTodoProjection>> {
    static STORE: OnceLock<Mutex<HashMap<String, ThreadTodoProjection>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn sanitize_todo_items_slice(raw_items: &[Value]) -> (Vec<Value>, usize, Option<String>) {
    let mut cleaned: Vec<Value> = Vec::new();
    let mut completed = 0usize;
    let mut in_progress_title: Option<String> = None;

    for (idx, item) in raw_items.iter().take(40).enumerate() {
        let Some(title) = item
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let status = match item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "completed" | "done" | "cancelled" | "canceled" | "skipped" => {
                completed += 1;
                "completed"
            }
            "in_progress" | "active" | "running" => {
                if in_progress_title.is_none() {
                    in_progress_title = Some(safe_truncate_prefix(title, 64));
                }
                "in_progress"
            }
            "blocked" => "blocked",
            _ => "pending",
        };
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 64))
            .unwrap_or_else(|| format!("step-{}", idx + 1));
        let note = item
            .get("note")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 300));
        let mut obj = json!({
            "id": id,
            "title": safe_truncate_prefix(title, 260),
            "status": status,
        });
        if let Some(n) = note {
            obj["note"] = Value::String(n);
        }
        cleaned.push(obj);
    }

    (cleaned, completed, in_progress_title)
}

fn upsert_thread_todo_projection_inner(
    thread_id: &str,
    items: &[Value],
    notes: Option<String>,
    bump_revision: bool,
) {
    let completed_count = items
        .iter()
        .filter(|it| it.get("status").and_then(Value::as_str) == Some("completed"))
        .count();
    let unresolved_count = items
        .iter()
        .filter(|it| {
            matches!(
                it.get("status").and_then(Value::as_str),
                Some("pending" | "in_progress")
            )
        })
        .count();
    if let Ok(mut map) = active_todo_projections().lock() {
        let next_rev = match (map.get(thread_id), bump_revision) {
            (Some(p), true) => p.revision.saturating_add(1),
            (Some(p), false) => p.revision,
            (None, true) => 1,
            (None, false) => 0,
        };
        if map.len() >= 256 && !map.contains_key(thread_id) {
            if let Some(evict_key) = map.keys().next().cloned() {
                map.remove(&evict_key);
            }
        }
        map.insert(
            thread_id.to_string(),
            ThreadTodoProjection {
                items: items.to_vec(),
                notes,
                revision: next_rev,
                completed_count,
                unresolved_count,
            },
        );
    }
}

fn record_thread_todo_projection(thread_id: &str, items: &[Value], notes: Option<String>) {
    upsert_thread_todo_projection_inner(thread_id, items, notes, true);
}

/// Synchronizes a thread's persisted SQLite/UI `todoItems` & `todoNotes` into the backend
/// projection cache at the start of a turn without inflating `revision` (so conversational
/// 0-tool turns never falsely auto-continue, while mid-turn compaction, system prompts, and
/// active tool turns always retain full todo continuity across restarts and operator UI toggles).
pub fn sync_thread_todo_projection_from_request(
    thread_id: &str,
    raw_items: Option<&[Value]>,
    raw_notes: Option<&str>,
) {
    let Some(slice) = raw_items else {
        return;
    };
    let clean_notes = raw_notes
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 4000));
    let (cleaned, _, _) = sanitize_todo_items_slice(slice);
    if cleaned.is_empty() && clean_notes.is_none() {
        if let Ok(mut map) = active_todo_projections().lock() {
            map.remove(thread_id);
        }
        return;
    }
    upsert_thread_todo_projection_inner(thread_id, &cleaned, clean_notes, false);
}

pub fn format_todo_projection_for_system_prompt(
    thread_id: &str,
    _quarantine_target_data: bool,
) -> Option<String> {
    let proj = get_thread_todo_projection(thread_id)?;
    if proj.items.is_empty() && proj.notes.is_none() {
        return None;
    }
    let md = format_todo_projection_markdown(&proj)
        .replace("</mission_todo_plan", "&lt;/mission_todo_plan");
    Some(format!("<mission_todo_plan>\n{md}\n</mission_todo_plan>"))
}

pub fn get_thread_todo_projection(thread_id: &str) -> Option<ThreadTodoProjection> {
    active_todo_projections()
        .lock()
        .ok()
        .and_then(|m| m.get(thread_id).cloned())
}

pub fn format_todo_projection_markdown(proj: &ThreadTodoProjection) -> String {
    let mut lines = Vec::with_capacity(proj.items.len() + 3);
    lines.push(format!(
        "### Active Mission Todo Plan ({}/{} completed, {} remaining)",
        proj.completed_count,
        proj.items.len(),
        proj.unresolved_count
    ));
    for it in &proj.items {
        let st = it.get("status").and_then(Value::as_str).unwrap_or("pending");
        let mark = match st {
            "completed" => "[x]",
            "in_progress" => "[>]",
            "blocked" => "[!]",
            _ => "[ ]",
        };
        let id = it.get("id").and_then(Value::as_str).unwrap_or("step");
        let title = it.get("title").and_then(Value::as_str).unwrap_or("");
        let note_sfx = it
            .get("note")
            .and_then(Value::as_str)
            .map(|n| format!(" — {n}"))
            .unwrap_or_default();
        lines.push(format!("- {mark} ({id}) {title}{note_sfx}"));
    }
    if let Some(ref notes) = proj.notes {
        lines.push(format!("Working Notes: {notes}"));
    }
    lines.join("\n")
}

pub fn format_unfinished_todo_continuation_prompt(proj: &ThreadTodoProjection) -> Option<String> {
    if proj.unresolved_count == 0 {
        return None;
    }
    let mut remaining = Vec::new();
    for it in &proj.items {
        let st = it.get("status").and_then(Value::as_str).unwrap_or("pending");
        if st == "pending" || st == "in_progress" {
            let id = it.get("id").and_then(Value::as_str).unwrap_or("step");
            let title = it.get("title").and_then(Value::as_str).unwrap_or("");
            remaining.push(format!("- [{st}] ({id}) {title}"));
        }
    }
    if remaining.is_empty() {
        return None;
    }
    Some(format!(
        "<mission_state status=\"open_steps\" done=\"{}/{}\">\n{}\n</mission_state>\nProceed with the next open item and mark it completed (or blocked if externally blocked).",
        proj.completed_count,
        proj.items.len(),
        remaining.join("\n")
    ))
}

fn pending_ui_events() -> &'static Mutex<HashMap<String, Vec<AutonomousUiNotification>>> {
    static QUEUE: OnceLock<Mutex<HashMap<String, Vec<AutonomousUiNotification>>>> = OnceLock::new();
    QUEUE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn push_pending_ui_event(thread_id: &str, ev: AutonomousUiNotification) {
    if let Ok(mut map) = pending_ui_events().lock() {
        if !map.contains_key(thread_id) && map.len() >= 256 {
            // Reap empty buckets first, then evict one stale key so memory stays strictly bounded
            map.retain(|_, v| !v.is_empty());
            if map.len() >= 256 {
                if let Some(evict_key) = map.keys().next().cloned() {
                    map.remove(&evict_key);
                }
            }
        }
        let entry = map.entry(thread_id.to_string()).or_default();
        if entry.len() < 128 {
            entry.push(ev);
        }
    }
}

fn is_sensitive_http_header(name: &str) -> bool {
    let lk = name.to_ascii_lowercase();
    matches!(
        lk.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-session-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-secret-key"
            | "x-amz-security-token"
    ) || lk.contains("token")
        || lk.contains("secret")
        || lk.contains("cookie")
        || lk.contains("api-key")
        || lk.contains("apikey")
        || lk.contains("auth")
}

/// Builds a `CapturedHttpRecord`-compatible JSON payload from a completed Repeater/agent HTTP exchange
/// so agent HTTP/RPC requests stream live into HTTPQL Workbench & Proxy Stream.
pub(crate) fn build_captured_http_record(
    workspace_root: &str,
    method: &str,
    url: &str,
    req_headers: &HashMap<String, String>,
    req_body: &str,
    resp: &abliterated_security::repeater::RepeaterResponse,
    extra_tags: &[&str],
) -> Value {
    let parsed = url::Url::parse(url).ok();
    let host = parsed
        .as_ref()
        .and_then(|u| u.host_str())
        .map(|h| {
            if let Some(p) = parsed.as_ref().and_then(|u| u.port()) {
                format!("{h}:{p}")
            } else {
                h.to_string()
            }
        })
        .unwrap_or_else(|| "unknown".to_string());
    let path = parsed
        .as_ref()
        .map(|u| {
            if let Some(q) = u.query() {
                format!("{}?{}", u.path(), q)
            } else {
                u.path().to_string()
            }
        })
        .unwrap_or_else(|| "/".to_string());
    let mut tags: Vec<String> = extra_tags.iter().map(|s| (*s).to_string()).collect();
    if resp.via_proxy.is_some() && !tags.iter().any(|t| t == "proxy-pool") {
        tags.push("proxy-pool".to_string());
    }
    let has_auth = req_headers.keys().any(|k| is_sensitive_http_header(k));
    if has_auth && !tags.iter().any(|t| t == "AUTH") {
        tags.push("AUTH".to_string());
    }
    // Redact sensitive request AND response headers (incl. Set-Cookie & tokens) before streaming into UI / SQLite
    let safe_req_headers: HashMap<String, String> = req_headers
        .iter()
        .take(64)
        .map(|(k, v)| {
            if is_sensitive_http_header(k) {
                (k.clone(), "[redacted]".to_string())
            } else {
                (k.clone(), safe_truncate_prefix(v, 512))
            }
        })
        .collect();
    let safe_res_headers: HashMap<String, String> = resp
        .headers
        .iter()
        .take(64)
        .map(|(k, v)| {
            if is_sensitive_http_header(k) {
                (k.clone(), "[redacted]".to_string())
            } else {
                (k.clone(), safe_truncate_prefix(v, 512))
            }
        })
        .collect();
    json!({
        "id": format!("http-agent-{}", &Uuid::new_v4().to_string()[..10]),
        "method": method.to_ascii_uppercase(),
        "host": host,
        "path": safe_truncate_prefix(&path, 512),
        "url": safe_truncate_prefix(url, 1024),
        "status": resp.status,
        "length": resp.size_bytes,
        "durationMs": resp.duration_ms,
        "tags": tags,
        "timestamp": chrono::Local::now().format("%H:%M:%S").to_string(),
        "reqHeaders": safe_req_headers,
        "reqBody": safe_truncate_prefix(req_body, 16_000),
        "resHeaders": safe_res_headers,
        "resBody": safe_truncate_prefix(&resp.body, 16_000),
        "workspaceRoot": (!workspace_root.trim().is_empty()).then_some(workspace_root),
    })
}

/// Mirrors a captured agent HTTP exchange (`http_send_request`, `http_security_audit`, `web3_rpc_call`)
/// into the workspace-scoped in-process live capture buffer so same-turn `proxy_query_traffic` and
/// `engagement_prove_goal` provenance checks see it immediately without cross-workspace leakage (`F-H4`, `F-H6`).
#[cfg(test)]
pub(crate) fn record_agent_http_capture(workspace_root: &str, record_json: &Value) {
    record_agent_http_capture_for_thread(workspace_root, None, record_json);
}

pub(crate) fn record_agent_http_capture_for_thread(
    workspace_root: &str,
    thread_id: Option<&str>,
    record_json: &Value,
) {
    if let Ok(rec) = serde_json::from_value::<abliterated_security::proxy::CapturedHttpRecord>(record_json.clone()) {
        abliterated_security::proxy::record_live_http_capture(Some(workspace_root), &rec);
        // Deterministically enrich the separate Workspace Assets Map (0 extra LLM turns/tokens)
        let clean_path = rec.path.split('?').next().unwrap_or(&rec.path);
        let label = format!("{} {}{}", rec.method.to_ascii_uppercase(), rec.host, clean_path);
        let tags_sfx = if rec.tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", rec.tags.join(", "))
        };
        let detail = format!("HTTP {} ({}B, {}ms){tags_sfx}", rec.status, rec.length, rec.duration_ms);
        let _ = record_discovered_asset(
            workspace_root,
            thread_id,
            "endpoint",
            &label,
            &detail,
            Some(&rec.id),
        );
    }
}

pub fn drain_pending_ui_events(thread_id: &str) -> Vec<AutonomousUiNotification> {
    if let Ok(mut map) = pending_ui_events().lock() {
        return map.remove(thread_id).unwrap_or_default();
    }
    Vec::new()
}

fn finding_upsert_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn ok_local_or_scope(
    scope_status: &str,
    summary: String,
    output: String,
    started: Instant,
) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: true,
        blocked: false,
        scope_status: scope_status.into(),
        summary,
        output,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

fn err_local(msg: String, started: Instant) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: false,
        blocked: false,
        scope_status: "local".into(),
        summary: msg.clone(),
        output: msg,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

fn blocked_with_scope(scope_status: &str, msg: String, started: Instant) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: false,
        blocked: true,
        scope_status: scope_status.into(),
        summary: msg.clone(),
        output: msg,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

fn bg_process_within_workspace(proc_cwd: &str, workspace_root: &str) -> Result<(), String> {
    let confined_ws = resolve_confined_workspace_path(workspace_root, "")?;
    let norm_ws = normalize_path_for_compare(Path::new(&confined_ws));
    let norm_proc = normalize_path_for_compare(Path::new(proc_cwd));
    if path_starts_with_platform(&norm_proc, &norm_ws) {
        return Ok(());
    }
    for m in crate::tools::list_mounted_workspace_folders(workspace_root) {
        if path_starts_with_platform(&norm_proc, &m.path) {
            return Ok(());
        }
    }
    Err("Background process belongs to a different workspace".into())
}

pub fn push_autonomous_tool_definitions(
    defs: &mut Vec<Value>,
    enabled: &crate::tools::EnabledTools,
    read_only_only: bool,
) {
    defs.push(json!({
        "type": "function",
        "function": {
            "name": "agent_todo_plan",
            "description": "Update live mission checklist (`pending`|`in_progress`|`completed`|`blocked`).",
            "parameters": {
                "type": "object",
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "title": { "type": "string" },
                                "status": { "type": "string", "enum": ["pending", "in_progress", "completed", "blocked"] },
                                "note": { "type": "string" }
                            },
                            "required": ["title", "status"]
                        }
                    },
                    "notes": { "type": "string" }
                },
                "required": ["items"]
            }
        }
    }));

    defs.push(json!({
        "type": "function",
        "function": {
            "name": "agent_memory",
            "description": "Persist/recall durable workspace facts, commands, and invariants across compactions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": if read_only_only { json!(["list", "read"]) } else { json!(["list", "read", "write", "delete"]) }
                    },
                    "key": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["action"]
            }
        }
    }));

    defs.push(json!({
        "type": "function",
        "function": {
            "name": "agent_blackboard",
            "description": "Cross-stream peer bus & shared blackboard (`list_streams`, `read_stream`, `send` to target_thread_id or '*', `post`, `read`, `merge_completed`, `clear`).",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": if read_only_only {
                            json!(["post", "read", "merge_completed", "list_streams", "read_stream", "send"])
                        } else {
                            json!(["post", "read", "merge_completed", "list_streams", "read_stream", "send", "clear"])
                        }
                    },
                    "topic": { "type": "string" },
                    "title": { "type": "string" },
                    "content": { "type": "string" },
                    "author_label": { "type": "string" },
                    "target_thread_id": { "type": "string" },
                    "notify_peers": { "type": "boolean" },
                    "file_refs": { "type": "array", "items": { "type": "string" } },
                    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                    "since_id": { "type": "string" },
                    "limit": { "type": "integer", "description": "Default 30, max 80" }
                },
                "required": ["action"]
            }
        }
    }));

    if !read_only_only {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "spawn_subagent_task",
                "description": "Spawn an independent sub-agent stream (only when parallelizing independent subsystems or delegating to another model).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "objective": { "type": "string" },
                        "title": { "type": "string" },
                        "focus_paths": { "type": "array", "items": { "type": "string" } },
                        "model_id": { "type": "string" },
                        "provider_id": { "type": "string" },
                        "reasoning_effort": { "type": "string", "enum": ["default", "minimal", "low", "medium", "high", "xhigh"] },
                        "read_only": { "type": "boolean", "description": "Default true" },
                        "max_rounds": { "type": "integer", "description": "2..=40, default 16" }
                    },
                    "required": ["objective"]
                }
            }
        }));
    }

    if enabled.terminal {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "bg_process_list",
                "description": "List managed background processes with PIDs and detected ports.",
                "parameters": { "type": "object", "properties": {} }
            }
        }));
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "bg_process_logs",
                "description": "Read trailing stdout/stderr from a background process.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "process_id": { "type": "string" },
                        "tail_lines": { "type": "integer", "description": "Default 120, max 1000" },
                        "grep": { "type": "string" }
                    },
                    "required": ["process_id"]
                }
            }
        }));
        if !read_only_only {
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "bg_process_start",
                    "description": "Start a long-running background server/watcher with scrubbed env & port detection.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": { "type": "string" },
                            "label": { "type": "string" },
                            "cwd": { "type": "string" },
                            "use_local_proxy": { "type": "boolean", "description": "Inject HTTP_PROXY/HTTPS_PROXY + local CA env vars when Local MITM Proxy is running" },
                            "startup_wait_ms": { "type": "integer", "description": "Default 1200, max 5000" },
                            "ready_pattern": { "type": "string" }
                        },
                        "required": ["command"]
                    }
                }
            }));
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "bg_process_write_stdin",
                    "description": "Write stdin to a running background process.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "process_id": { "type": "string" },
                            "input": { "type": "string" }
                        },
                        "required": ["process_id", "input"]
                    }
                }
            }));
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "bg_process_stop",
                    "description": "Stop a managed background process group.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "process_id": { "type": "string" },
                            "force": { "type": "boolean" }
                        },
                        "required": ["process_id"]
                    }
                }
            }));
        }
    }

    if enabled.scanners {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "audit_surface_radar",
                "description": "Map attack entrypoints & dangerous sinks (command-exec, sql-query, deser-eval, fs-path, outbound-http, unsafe-dom, auth-session, crypto-random, template-xxe).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "category": { "type": "string" },
                        "include_tests": { "type": "boolean" },
                        "limit": { "type": "integer", "description": "Default 80, max 200" }
                    }
                }
            }
        }));
    }

    if enabled.http_workbench {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "proxy_query_traffic",
                "description": "Query captured proxy HTTP traffic with HTTPQL (e.g. `req.method == \"POST\" && resp.status >= 400`).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "httpql": { "type": "string" },
                        "limit": { "type": "integer", "description": "Default 25, max 100" },
                        "include_bodies": { "type": "boolean" },
                        "include_headers": { "type": "boolean" }
                    }
                }
            }
        }));
        if !read_only_only {
            defs.push(json!({
                "type": "function",
                "function": {
                    "name": "http_security_audit",
                    "description": "RoE-gated HTTP security header, cookie, and CORS audit.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": { "type": "string" },
                            "method": { "type": "string" },
                            "headers": { "type": "object" },
                            "session_name": { "type": "string", "description": "Named HTTP role session jar to include cookies/auth headers" },
                            "check_cors": { "type": "boolean" },
                            "insecure_tls": { "type": "boolean" },
                            "use_proxy_pool": { "type": "boolean" }
                        },
                        "required": ["url"]
                    }
                }
            }));
        }
    }

    defs.push(json!({
        "type": "function",
        "function": {
            "name": "intent_dag_query",
            "description": "Query separated Workspace Assets Map (`graph='assets'`) and Exploration/Hypotheses/Findings Graph (`graph='exploration'` or `'both'`).",
            "parameters": {
                "type": "object",
                "properties": {
                    "graph": { "type": "string", "enum": ["both", "assets", "exploration"] },
                    "node_id": { "type": "string" },
                    "status": { "type": "string", "enum": ["all", "queued", "active", "completed", "blocked", "refuted"] },
                    "role": { "type": "string", "enum": ["all", "objective", "planner", "worker", "asset", "finding"] },
                    "limit": { "type": "integer", "description": "Default 40, max 120" }
                }
            }
        }
    }));
    if !read_only_only {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "intent_dag_upsert_node",
                "description": "Upsert a node on the Dual-Graph: Assets Map (`role='asset'`, `asset_kind`) or Exploration/Findings (`hypothesis`, `observation`, `status='refuted'|'completed'`).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "label": { "type": "string" },
                        "role": { "type": "string", "enum": ["objective", "planner", "worker", "asset", "finding"] },
                        "asset_kind": { "type": "string", "enum": ["host", "service", "endpoint", "auth_role", "parameter", "contract"] },
                        "status": { "type": "string", "enum": ["queued", "active", "completed", "blocked", "refuted"] },
                        "detail": { "type": "string" },
                        "parent_id": { "type": "string" },
                        "edge_kind": { "type": "string", "enum": ["spawns", "yields", "derived_from", "proves", "refutes"] },
                        "hypothesis": { "type": "string" },
                        "observation": { "type": "string" },
                        "confidence": { "type": "number" },
                        "evidence_refs": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["label"]
                }
            }
        }));
    }

    if enabled.engagement_db && !read_only_only {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "engagement_upsert_finding",
                "description": "Create/update an evidence-backed vulnerability finding in SQLite (defaults 'draft' without PoC/HTTP evidence).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "title": { "type": "string" },
                        "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "status": { "type": "string", "enum": ["draft", "triaged", "validated", "confirmed", "reported", "patched"] },
                        "cwe": { "type": "string" },
                        "verification_status": { "type": "string", "enum": ["hypothesis", "static", "dynamically_verified"] },
                        "cvss": { "type": "number" },
                        "cvss_vector": { "type": "string" },
                        "target": { "type": "string" },
                        "file_path": { "type": "string" },
                        "line_number": { "type": "integer" },
                        "description": { "type": "string" },
                        "source_sink_trace": { "type": "array", "items": { "type": "string" } },
                        "poc": { "type": "string" },
                        "poc_command": { "type": "string" },
                        "evidence_http_ids": { "type": "array", "items": { "type": "string" } },
                        "checkpoint_id": { "type": "string" },
                        "remediation": { "type": "string" }
                    },
                    "required": ["title", "severity", "description", "remediation"]
                }
            }
        }));
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "engagement_prove_goal",
                "description": "Verify cited finding_ids, http_record_ids, or evidence_files exist before marking a goal/DAG node proven.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "goal": { "type": "string" },
                        "summary": { "type": "string" },
                        "finding_ids": { "type": "array", "items": { "type": "string" } },
                        "http_record_ids": { "type": "array", "items": { "type": "string" } },
                        "evidence_files": { "type": "array", "items": { "type": "string" } },
                        "dag_node_id": { "type": "string" },
                        "poc_command": { "type": "string" }
                    },
                    "required": ["goal", "summary"]
                }
            }
        }));
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_autonomous_tool(
    name: &str,
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    read_only_only: bool,
    scope_rules: &[ScopeRule],
    quarantine_target_data: bool,
    scrub_worker_env: bool,
    db: Option<Arc<Database>>,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> Option<ToolExecutionResult> {
    match name {
        "agent_todo_plan" => Some(exec_agent_todo_plan(args, thread_id, started)),
        "agent_blackboard" => Some(exec_agent_blackboard(
            args,
            workspace_root,
            thread_id,
            quarantine_target_data,
            read_only_only,
            started,
        )),
        "agent_memory" => Some(exec_agent_memory(
            args,
            workspace_root,
            quarantine_target_data,
            read_only_only,
            started,
        )),
        "bg_process_start" => Some(
            exec_bg_process_start(
                args,
                workspace_root,
                thread_id,
                quarantine_target_data,
                scrub_worker_env,
                extras,
                started,
            )
            .await,
        ),
        "bg_process_list" => Some(exec_bg_process_list(workspace_root, started)),
        "bg_process_logs" => Some(exec_bg_process_logs(
            args,
            workspace_root,
            quarantine_target_data,
            started,
        )),
        "bg_process_write_stdin" => {
            Some(exec_bg_process_write_stdin(args, workspace_root, thread_id, started).await)
        }
        "bg_process_stop" => Some(exec_bg_process_stop(args, workspace_root, thread_id, started).await),
        "audit_surface_radar" => {
            Some(exec_audit_surface_radar(args, workspace_root, thread_id, quarantine_target_data, started).await)
        }
        "http_security_audit" => Some(
            exec_http_security_audit(args, workspace_root, thread_id, scope_rules, quarantine_target_data, extras, started).await,
        ),
        "proxy_query_traffic" => {
            Some(exec_proxy_query_traffic(args, workspace_root, quarantine_target_data, db, started).await)
        }
        "intent_dag_query" => Some(exec_intent_dag_query(args, workspace_root, quarantine_target_data, started)),
        "intent_dag_upsert_node" => Some(exec_intent_dag_upsert_node(args, workspace_root, thread_id, started)),
        "engagement_upsert_finding" => {
            Some(exec_engagement_upsert_finding(args, workspace_root, thread_id, db, started).await)
        }
        "engagement_prove_goal" => {
            Some(exec_engagement_prove_goal(args, workspace_root, thread_id, db, started).await)
        }
        _ => None,
    }
}

fn exec_agent_todo_plan(args: &Value, thread_id: &str, started: Instant) -> ToolExecutionResult {
    let Some(raw_items) = args.get("items").and_then(Value::as_array) else {
        return err_local("agent_todo_plan requires an 'items' array".into(), started);
    };
    let (cleaned, completed, in_progress_title) = sanitize_todo_items_slice(raw_items);

    let notes = args
        .get("notes")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 4000));

    let total = cleaned.len();
    let summary = match in_progress_title {
        Some(cur) => format!("Mission plan updated ({completed}/{total} done · active: {cur})"),
        None => format!("Mission plan updated ({completed}/{total} completed)"),
    };
    let mut lines: Vec<String> = cleaned
        .iter()
        .map(|it| {
            let st = it["status"].as_str().unwrap_or("pending");
            let mark = match st {
                "completed" => "[x]",
                "in_progress" => "[>]",
                "blocked" => "[!]",
                _ => "[ ]",
            };
            let note_sfx = it
                .get("note")
                .and_then(Value::as_str)
                .map(|n| format!(" — {n}"))
                .unwrap_or_default();
            format!("{mark} {}{note_sfx}", it["title"].as_str().unwrap_or(""))
        })
        .collect();
    if let Some(ref n) = notes {
        lines.push(format!("\nNotes: {n}"));
    }
    record_thread_todo_projection(thread_id, &cleaned, notes.clone());
    push_pending_ui_event(
        thread_id,
        AutonomousUiNotification::TodoPlanUpdated {
            items: Value::Array(cleaned),
            notes,
        },
    );
    ok_local_or_scope("local", summary, lines.join("\n"), started)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMemoryEntry {
    pub key: String,
    pub content: String,
    pub updated_at: String,
}

fn workspace_memory_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Removes on-disk workspace memory/blackboard JSON files and in-memory peer streams
/// for a removed workspace (checks both raw and canonicalized path hashes safely even if
/// the workspace directory was already deleted from disk).
pub fn cleanup_workspace_disk_artifacts(workspace_root: &str) {
    let trimmed = workspace_root.trim();
    if trimmed.is_empty() {
        return;
    }
    crate::tools::bump_workspace_generation(trimmed);
    let mut path_variants: Vec<PathBuf> = vec![normalize_path_for_compare(Path::new(trimmed))];
    if let Ok(canon) = fs::canonicalize(trimmed) {
        let norm_canon = normalize_path_for_compare(&canon);
        if !path_variants.iter().any(|p| abliterated_platform::paths_equal_platform(p, &norm_canon)) {
            path_variants.push(norm_canon);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let snapshot = path_variants.clone();
        for p in snapshot {
            let s = p.to_string_lossy();
            for (short_p, priv_p) in [("/tmp/", "/private/tmp/"), ("/var/", "/private/var/"), ("/etc/", "/private/etc/")] {
                let alt = if let Some(rest) = s.strip_prefix(short_p) {
                    Some(PathBuf::from(format!("{priv_p}{rest}")))
                } else {
                    s.strip_prefix(priv_p).map(|rest| PathBuf::from(format!("{short_p}{rest}")))
                };
                if let Some(a) = alt {
                    let norm_a = normalize_path_for_compare(&a);
                    if !path_variants.iter().any(|v| abliterated_platform::paths_equal_platform(v, &norm_a)) {
                        path_variants.push(norm_a);
                    }
                }
            }
        }
    }
    let app_dir = PathBuf::from(abliterated_platform::platform_info().app_data_dir);
    let mem_dir = app_dir.join("workspace_memory");
    let bb_dir = app_dir.join("workspace_blackboard");
    let dag_dir = app_dir.join("workspace_dag");

    {
        let _guard = workspace_memory_lock().lock().unwrap_or_else(|p| p.into_inner());
        for norm in &path_variants {
            let ws_hash = hex::encode(Sha256::digest(norm.to_string_lossy().as_bytes()));
            let p = mem_dir.join(format!("{ws_hash}.json"));
            if fs::symlink_metadata(&p).map(|m| m.is_file() && !m.file_type().is_symlink()).unwrap_or(false) {
                let _ = fs::remove_file(&p);
            }
        }
    }
    {
        let _guard = workspace_blackboard_lock().lock().unwrap_or_else(|p| p.into_inner());
        for norm in &path_variants {
            let ws_hash = hex::encode(Sha256::digest(norm.to_string_lossy().as_bytes()));
            let p = bb_dir.join(format!("{ws_hash}.json"));
            if fs::symlink_metadata(&p).map(|m| m.is_file() && !m.file_type().is_symlink()).unwrap_or(false) {
                let _ = fs::remove_file(&p);
            }
        }
    }
    {
        let _guard = workspace_dag_lock().lock().unwrap_or_else(|p| p.into_inner());
        for norm in &path_variants {
            let ws_hash = hex::encode(Sha256::digest(norm.to_string_lossy().as_bytes()));
            let p = dag_dir.join(format!("{ws_hash}.json"));
            if fs::symlink_metadata(&p).map(|m| m.is_file() && !m.file_type().is_symlink()).unwrap_or(false) {
                let _ = fs::remove_file(&p);
            }
        }
    }
    let drop_tids: Vec<String> = {
        let mut bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let matches_ws = |ws_str: &str| {
            let norm_desc = normalize_path_for_compare(Path::new(ws_str));
            path_variants
                .iter()
                .any(|v| abliterated_platform::paths_equal_platform(&norm_desc, v))
        };
        let mut tids: Vec<String> = bus
            .streams
            .iter()
            .filter(|(_, desc)| matches_ws(&desc.workspace_root))
            .map(|(tid, _)| tid.clone())
            .collect();
        for (tid, run_ws) in &bus.running_threads {
            if matches_ws(run_ws) && !tids.contains(tid) {
                tids.push(tid.clone());
            }
        }
        bus.running_threads.retain(|_, run_ws| !matches_ws(run_ws));
        bus.sync_seq_by_workspace.retain(|ws, _| !matches_ws(ws));
        bus.dag_sync_seq_by_workspace.retain(|ws, _| !matches_ws(ws));
        tids
    };
    if !drop_tids.is_empty() {
        cleanup_thread_tool_state(&drop_tids);
    }
    crate::tools::clear_workspace_http_sessions(workspace_root);
}

/// Migrates on-disk workspace memory, blackboard, and Dual-Graph DAG JSON sidecars when a
/// workspace directory is relocated/renamed.
pub fn relocate_workspace_disk_artifacts(old_root: &str, new_root: &str) {
    let old_trimmed = old_root.trim();
    let new_trimmed = new_root.trim();
    if old_trimmed.is_empty() || new_trimmed.is_empty() {
        return;
    }
    let mut old_variants: Vec<PathBuf> = vec![normalize_path_for_compare(Path::new(old_trimmed))];
    if let Ok(canon) = fs::canonicalize(old_trimmed) {
        let norm_canon = normalize_path_for_compare(&canon);
        if !old_variants
            .iter()
            .any(|p| abliterated_platform::paths_equal_platform(p, &norm_canon))
        {
            old_variants.push(norm_canon);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let snapshot = old_variants.clone();
        for p in snapshot {
            let s = p.to_string_lossy();
            for (short_p, priv_p) in [
                ("/tmp/", "/private/tmp/"),
                ("/var/", "/private/var/"),
                ("/etc/", "/private/etc/"),
            ] {
                let alt = if let Some(rest) = s.strip_prefix(short_p) {
                    Some(PathBuf::from(format!("{priv_p}{rest}")))
                } else {
                    s.strip_prefix(priv_p)
                        .map(|rest| PathBuf::from(format!("{short_p}{rest}")))
                };
                if let Some(a) = alt {
                    let norm_a = normalize_path_for_compare(&a);
                    if !old_variants
                        .iter()
                        .any(|v| abliterated_platform::paths_equal_platform(v, &norm_a))
                    {
                        old_variants.push(norm_a);
                    }
                }
            }
        }
    }
    let norm_new = fs::canonicalize(new_trimmed)
        .map(|p| normalize_path_for_compare(&p))
        .unwrap_or_else(|_| normalize_path_for_compare(Path::new(new_trimmed)));
    let new_hash = hex::encode(Sha256::digest(norm_new.to_string_lossy().as_bytes()));
    let app_dir = PathBuf::from(abliterated_platform::platform_info().app_data_dir);
    let relocate_dir = |dir: PathBuf, lock: &Mutex<()>| {
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        let dest = dir.join(format!("{new_hash}.json"));
        let mut migrated = dest.exists();
        for norm in &old_variants {
            let old_hash = hex::encode(Sha256::digest(norm.to_string_lossy().as_bytes()));
            if old_hash == new_hash {
                continue;
            }
            let src = dir.join(format!("{old_hash}.json"));
            let is_regular = fs::symlink_metadata(&src)
                .map(|m| m.is_file() && !m.file_type().is_symlink())
                .unwrap_or(false);
            if !is_regular {
                continue;
            }
            if !migrated {
                let _ = fs::create_dir_all(&dir);
                if fs::rename(&src, &dest).is_ok() {
                    migrated = true;
                    continue;
                }
            }
            let _ = fs::remove_file(&src);
        }
    };
    relocate_dir(app_dir.join("workspace_memory"), workspace_memory_lock());
    relocate_dir(app_dir.join("workspace_blackboard"), workspace_blackboard_lock());
    relocate_dir(app_dir.join("workspace_dag"), workspace_dag_lock());
    // Also migrate in-memory PeerStreamBus workspace keys & reset stale sequence watermarks
    let new_ws_key = canonical_ws_key(new_trimmed);
    if !new_ws_key.is_empty() {
        let mut bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let matches_old = |ws: &str| {
            let p = normalize_path_for_compare(Path::new(ws));
            old_variants
                .iter()
                .any(|v| abliterated_platform::paths_equal_platform(v, &p))
        };
        for desc in bus.streams.values_mut() {
            if matches_old(&desc.workspace_root) {
                desc.workspace_root = new_ws_key.clone();
            }
        }
        for run_ws in bus.running_threads.values_mut() {
            if matches_old(run_ws) {
                *run_ws = new_ws_key.clone();
            }
        }
        bus.sync_seq_by_workspace.retain(|ws, _| !matches_old(ws));
        bus.dag_sync_seq_by_workspace.retain(|ws, _| !matches_old(ws));
    }
    bump_workspace_mutation_generation(new_trimmed);
}

/// Exports workspace blackboard entries as a JSON array string for `WorkspaceBundle` export.
pub fn export_workspace_blackboard_json(workspace_root: &str) -> Option<String> {
    let entries = list_workspace_blackboard(workspace_root, None, MAX_BLACKBOARD_ENTRIES).ok()?;
    if entries.is_empty() {
        return None;
    }
    serde_json::to_string(&entries).ok()
}

/// Exports workspace memories as a JSON array string for `WorkspaceBundle` export.
pub fn export_workspace_memories_json(workspace_root: &str) -> Option<String> {
    let items = list_workspace_memories(workspace_root).ok()?;
    if items.is_empty() {
        return None;
    }
    serde_json::to_string(&items).ok()
}

/// Imports validated blackboard entries from a `WorkspaceBundle` into `workspace_root` in 1 atomic write.
pub fn import_workspace_blackboard_json(workspace_root: &str, raw_json: &str) {
    let Ok(raw_vals) = serde_json::from_str::<Vec<Value>>(raw_json) else {
        return;
    };
    let incoming: Vec<BlackboardEntry> = raw_vals
        .into_iter()
        .take(MAX_BLACKBOARD_ENTRIES)
        .filter_map(|v| serde_json::from_value::<BlackboardEntry>(v).ok())
        .filter(|e| !e.title.trim().is_empty() && !e.content.trim().is_empty())
        .collect();
    if incoming.is_empty() {
        return;
    }
    let Ok(path) = workspace_blackboard_file_path(workspace_root) else {
        return;
    };
    let Ok(_guard) = workspace_blackboard_lock().lock() else {
        return;
    };
    let mut existing = load_blackboard_unlocked(&path).unwrap_or_default();
    let mut seen_ids: std::collections::HashSet<String> =
        existing.iter().map(|e| e.id.clone()).collect();
    for mut e in incoming {
        if e.id.trim().is_empty() || !seen_ids.insert(e.id.clone()) {
            e.id = format!("bb-{}", Uuid::new_v4());
        }
        e.title = safe_truncate_prefix(e.title.trim(), 160);
        e.content = safe_truncate_prefix(e.content.trim(), 4_000);
        existing.push(e);
    }
    if existing.len() > MAX_BLACKBOARD_ENTRIES {
        let excess = existing.len() - MAX_BLACKBOARD_ENTRIES;
        existing.drain(..excess);
    }
    let _ = save_blackboard_unlocked(&path, &existing);
}

/// Imports validated agent memories from a `WorkspaceBundle` into `workspace_root` in 1 atomic write.
pub fn import_workspace_memories_json(workspace_root: &str, raw_json: &str) {
    let Ok(raw_vals) = serde_json::from_str::<Vec<Value>>(raw_json) else {
        return;
    };
    let incoming: Vec<WorkspaceMemoryEntry> = raw_vals
        .into_iter()
        .take(64)
        .filter_map(|v| serde_json::from_value::<WorkspaceMemoryEntry>(v).ok())
        .filter(|m| !m.key.trim().is_empty() && !m.content.trim().is_empty())
        .collect();
    if incoming.is_empty() {
        return;
    }
    let Ok(path) = workspace_memory_file_path(workspace_root) else {
        return;
    };
    let Ok(_guard) = workspace_memory_lock().lock() else {
        return;
    };
    let mut existing = load_workspace_memories_unlocked(&path).unwrap_or_default();
    let now = chrono::Utc::now().to_rfc3339();
    for m in incoming {
        let key = safe_truncate_prefix(m.key.trim(), 120);
        let content = safe_truncate_prefix(m.content.trim(), 4_000);
        if let Some(slot) = existing.iter_mut().find(|e| e.key == key) {
            slot.content = content;
            slot.updated_at = if m.updated_at.trim().is_empty() { now.clone() } else { m.updated_at };
        } else {
            existing.push(WorkspaceMemoryEntry {
                key,
                content,
                updated_at: if m.updated_at.trim().is_empty() { now.clone() } else { m.updated_at },
            });
        }
    }
    if existing.len() > 64 {
        let excess = existing.len() - 64;
        existing.drain(..excess);
    }
    let _ = save_workspace_memories_unlocked(&path, &existing);
}

fn workspace_memory_file_path(workspace_root: &str) -> Result<PathBuf, String> {
    let confined_ws = resolve_confined_workspace_path(workspace_root, "")?;
    let norm_ws = normalize_path_for_compare(Path::new(&confined_ws));
    let ws_hash = hex::encode(Sha256::digest(norm_ws.to_string_lossy().as_bytes()));
    let app_dir = PathBuf::from(abliterated_platform::platform_info().app_data_dir);
    abliterated_platform::ensure_private_dir(&app_dir, "app data directory")?;
    let mem_dir = app_dir.join("workspace_memory");
    abliterated_platform::ensure_private_dir(&mem_dir, "workspace memory directory")?;
    Ok(mem_dir.join(format!("{ws_hash}.json")))
}

fn load_workspace_memories_unlocked(path: &Path) -> Result<Vec<WorkspaceMemoryEntry>, String> {
    use std::io::Read;
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing symlinked or non-regular workspace memory file".into());
            }
            if meta.len() > 512 * 1024 {
                return Err("Workspace memory file exceeds 512 KiB safety bound".into());
            }
            meta
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Failed checking workspace memory file: {e}")),
    };
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts
        .open(path)
        .map_err(|e| format!("Failed opening workspace memory: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting workspace memory: {e}"))?;
    if !meta.is_file() {
        return Err("Workspace memory must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
            return Err("Refusing workspace memory file swapped concurrently during open".into());
        }
    }
    let mut buf = Vec::new();
    file.take(512 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading workspace memory: {e}"))?;
    if buf.len() > 512 * 1024 {
        return Err("Workspace memory file exceeds 512 KiB safety bound".into());
    }
    let raw = String::from_utf8_lossy(&buf);
    let parsed: Vec<WorkspaceMemoryEntry> = serde_json::from_str::<Vec<Value>>(&raw)
        .map(|arr| {
            arr.into_iter()
                .filter_map(|v| serde_json::from_value::<WorkspaceMemoryEntry>(v).ok())
                .collect()
        })
        .unwrap_or_default();
    Ok(parsed)
}

fn save_workspace_memories_unlocked(path: &Path, entries: &[WorkspaceMemoryEntry]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing to overwrite symlinked or non-regular workspace memory file".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting workspace memory file: {e}")),
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid workspace memory parent path".to_string())?;
    let tmp_path = parent.join(format!(".mem-{}.tmp", Uuid::new_v4()));
    let payload = serde_json::to_string_pretty(entries)
        .map_err(|e| format!("Failed serializing workspace memory: {e}"))?;
    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp workspace memory file: {e}"))?;
        f.write_all(payload.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Failed writing temp workspace memory file: {e}"))?;
        drop(f);

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err("Refusing to overwrite symlinked or non-regular workspace memory file".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Failed inspecting workspace memory file: {e}")),
        }

        #[cfg(windows)]
        {
            match fs::symlink_metadata(path) {
                Ok(_) => {
                    let bak_path = parent.join(format!(".mem-{}.bak", Uuid::new_v4()));
                    fs::rename(path, &bak_path)
                        .map_err(|e| format!("Failed staging backup workspace memory file: {e}"))?;
                    if let Err(e) = fs::rename(&tmp_path, path) {
                        let _ = fs::rename(&bak_path, path);
                        return Err(format!("Failed replacing workspace memory file: {e}"));
                    }
                    let _ = fs::remove_file(&bak_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::rename(&tmp_path, path)
                        .map_err(|e| format!("Failed committing workspace memory file: {e}"))?;
                }
                Err(e) => return Err(format!("Failed inspecting workspace memory file: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            fs::rename(&tmp_path, path)
                .map_err(|e| format!("Failed committing workspace memory file: {e}"))?;
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn list_workspace_memories(workspace_root: &str) -> Result<Vec<WorkspaceMemoryEntry>, String> {
    let path = workspace_memory_file_path(workspace_root)?;
    let _guard = workspace_memory_lock()
        .lock()
        .map_err(|_| "Workspace memory lock poisoned".to_string())?;
    load_workspace_memories_unlocked(&path)
}

pub fn upsert_workspace_memory(
    workspace_root: &str,
    key: &str,
    content: &str,
) -> Result<WorkspaceMemoryEntry, String> {
    let clean_key = safe_truncate_prefix(key.trim(), 64);
    if clean_key.is_empty() {
        return Err("Memory key cannot be empty".into());
    }
    let clean_content = safe_truncate_prefix(content.trim(), 2000);
    if clean_content.is_empty() {
        return Err("Memory content cannot be empty".into());
    }
    let path = workspace_memory_file_path(workspace_root)?;
    let _guard = workspace_memory_lock()
        .lock()
        .map_err(|_| "Workspace memory lock poisoned".to_string())?;
    let mut entries = load_workspace_memories_unlocked(&path)?;
    let entry = WorkspaceMemoryEntry {
        key: clean_key.clone(),
        content: clean_content,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Some(existing) = entries.iter_mut().find(|e| e.key == clean_key) {
        *existing = entry.clone();
    } else {
        if entries.len() >= 64 {
            entries.remove(0);
        }
        entries.push(entry.clone());
    }
    save_workspace_memories_unlocked(&path, &entries)?;
    Ok(entry)
}

pub fn delete_workspace_memory(workspace_root: &str, key: &str) -> Result<bool, String> {
    let clean_key = key.trim();
    if clean_key.is_empty() {
        return Err("Memory key cannot be empty".into());
    }
    let path = workspace_memory_file_path(workspace_root)?;
    let _guard = workspace_memory_lock()
        .lock()
        .map_err(|_| "Workspace memory lock poisoned".to_string())?;
    let mut entries = load_workspace_memories_unlocked(&path)?;
    let before = entries.len();
    entries.retain(|e| e.key != clean_key);
    let removed = entries.len() < before;
    if removed {
        save_workspace_memories_unlocked(&path, &entries)?;
    }
    Ok(removed)
}

pub fn format_workspace_memory_projection(
    workspace_root: &str,
    quarantine_target_data: bool,
) -> Option<String> {
    let entries = list_workspace_memories(workspace_root).ok()?;
    if entries.is_empty() {
        return None;
    }
    let total = entries.len();
    let shown = total.min(12);
    let header = if total > shown {
        format!("### Durable Workspace Memory (showing {shown} of {total}; call `agent_memory` to inspect all)")
    } else {
        format!("### Durable Workspace Memory ({total} note(s))")
    };
    let mut lines = vec![header];
    for e in entries.iter().take(12) {
        lines.push(format!("- **{}**: {}", e.key, safe_truncate_prefix(&e.content, 200)));
    }
    let joined = lines.join("\n");
    Some(wrap_quarantine("agent_memory", &joined, quarantine_target_data))
}

// ============================================================================
// Shared Cross-Agent Blackboard & Peer Communication Bus
// ============================================================================

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackboardEntry {
    pub id: String,
    pub timestamp: String,
    pub author_thread_id: String,
    pub author_label: String,
    pub topic: String,
    pub title: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_thread_id: Option<String>,
    #[serde(default)]
    pub file_refs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub consumed_by_target: bool,
}

const MAX_BLACKBOARD_ENTRIES: usize = 120;
const MAX_BLACKBOARD_FILE_BYTES: usize = 512 * 1024;
const MAX_BLACKBOARD_TOOL_OUTPUT_CHARS: usize = 32_000;

fn workspace_blackboard_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn workspace_blackboard_file_path(workspace_root: &str) -> Result<PathBuf, String> {
    let confined_ws = resolve_confined_workspace_path(workspace_root, "")?;
    let norm_ws = normalize_path_for_compare(Path::new(&confined_ws));
    let ws_hash = hex::encode(Sha256::digest(norm_ws.to_string_lossy().as_bytes()));
    let app_dir = PathBuf::from(abliterated_platform::platform_info().app_data_dir);
    abliterated_platform::ensure_private_dir(&app_dir, "app data directory")?;
    let bb_dir = app_dir.join("workspace_blackboard");
    abliterated_platform::ensure_private_dir(&bb_dir, "workspace blackboard directory")?;
    Ok(bb_dir.join(format!("{ws_hash}.json")))
}

fn load_blackboard_unlocked(path: &Path) -> Result<Vec<BlackboardEntry>, String> {
    use std::io::Read;
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing symlinked or non-regular blackboard file".into());
            }
            if meta.len() > 512 * 1024 {
                return Err("Workspace blackboard file exceeds 512 KiB safety bound".into());
            }
            meta
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Failed checking workspace blackboard file: {e}")),
    };
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts
        .open(path)
        .map_err(|e| format!("Failed opening workspace blackboard: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting workspace blackboard: {e}"))?;
    if !meta.is_file() {
        return Err("Workspace blackboard must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
            return Err("Refusing workspace blackboard file swapped concurrently during open".into());
        }
    }
    let mut buf = Vec::new();
    file.take(512 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading workspace blackboard: {e}"))?;
    if buf.len() > 512 * 1024 {
        return Err("Workspace blackboard file exceeds 512 KiB safety bound".into());
    }
    let raw = String::from_utf8_lossy(&buf);
    let parsed: Vec<BlackboardEntry> = serde_json::from_str::<Vec<Value>>(&raw)
        .map(|arr| {
            arr.into_iter()
                .filter_map(|v| serde_json::from_value::<BlackboardEntry>(v).ok())
                .collect()
        })
        .unwrap_or_default();
    Ok(parsed)
}

fn save_blackboard_unlocked(path: &Path, entries: &[BlackboardEntry]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing to overwrite symlinked or non-regular blackboard file".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting blackboard file: {e}")),
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid blackboard parent path".to_string())?;
    let tmp_path = parent.join(format!(".bb-{}.tmp", Uuid::new_v4()));
    let mut bounded_entries = entries.to_vec();
    let mut payload = serde_json::to_string_pretty(&bounded_entries)
        .map_err(|e| format!("Failed serializing workspace blackboard: {e}"))?;
    while payload.len() > MAX_BLACKBOARD_FILE_BYTES && bounded_entries.len() > 1 {
        bounded_entries.remove(0);
        payload = serde_json::to_string_pretty(&bounded_entries)
            .map_err(|e| format!("Failed serializing workspace blackboard: {e}"))?;
    }
    if payload.len() > MAX_BLACKBOARD_FILE_BYTES {
        return Err("Single blackboard entry exceeds 512 KiB safety bound".into());
    }
    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp blackboard file: {e}"))?;
        f.write_all(payload.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Failed writing temp blackboard file: {e}"))?;
        drop(f);
        #[cfg(windows)]
        {
            if fs::symlink_metadata(path).is_ok() {
                let bak_path = parent.join(format!(".bb-{}.bak", Uuid::new_v4()));
                fs::rename(path, &bak_path)
                    .map_err(|e| format!("Failed staging backup blackboard file: {e}"))?;
                if let Err(e) = fs::rename(&tmp_path, path) {
                    let _ = fs::rename(&bak_path, path);
                    return Err(format!("Failed replacing blackboard file: {e}"));
                }
                let _ = fs::remove_file(&bak_path);
                return Ok(());
            }
        }
        fs::rename(&tmp_path, path).map_err(|e| format!("Failed replacing blackboard file: {e}"))
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn normalize_blackboard_topic(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "finding" | "vuln" | "vulnerability" => "finding".into(),
        "endpoint" | "route" | "api" => "endpoint".into(),
        "invariant" | "math" | "web3" => "invariant".into(),
        "handoff" | "report" | "summary" => "handoff".into(),
        "question" | "request" | "ask" => "question".into(),
        "blocker" | "blocked" => "blocker".into(),
        "artifact" | "poc" | "evidence" => "artifact".into(),
        _ => "discovery".into(),
    }
}

fn normalize_blackboard_severity(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    match s.as_str() {
        "critical" | "high" | "medium" | "low" | "info" => Some(s),
        _ => None,
    }
}

pub fn list_workspace_blackboard(
    workspace_root: &str,
    topic: Option<&str>,
    limit: usize,
) -> Result<Vec<BlackboardEntry>, String> {
    let path = workspace_blackboard_file_path(workspace_root)?;
    let _guard = workspace_blackboard_lock()
        .lock()
        .map_err(|_| "Workspace blackboard lock poisoned".to_string())?;
    let mut entries = load_blackboard_unlocked(&path)?;
    if let Some(t) = topic.map(str::trim).filter(|s| !s.is_empty() && *s != "all") {
        let norm = normalize_blackboard_topic(t);
        entries.retain(|e| e.topic == norm);
    }
    let cap = limit.clamp(1, MAX_BLACKBOARD_ENTRIES);
    if entries.len() > cap {
        entries = entries.split_off(entries.len() - cap);
    }
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
pub fn post_workspace_blackboard(
    workspace_root: &str,
    author_thread_id: &str,
    author_label: &str,
    topic: &str,
    title: &str,
    content: &str,
    target_thread_id: Option<&str>,
    file_refs: Vec<String>,
    severity: Option<&str>,
) -> Result<BlackboardEntry, String> {
    let clean_title = safe_truncate_prefix(title.trim(), 180);
    let clean_content = safe_truncate_prefix(content.trim(), 4000);
    if clean_title.is_empty() || clean_content.is_empty() {
        return Err("Blackboard entry requires non-empty title and content".into());
    }
    let clean_label = safe_truncate_prefix(
        if author_label.trim().is_empty() {
            "Agent"
        } else {
            author_label.trim()
        },
        64,
    );
    let clean_refs: Vec<String> = file_refs
        .into_iter()
        .map(|r| safe_truncate_prefix(r.trim(), 180))
        .filter(|r| !r.is_empty())
        .take(12)
        .collect();
    let entry = BlackboardEntry {
        id: format!("bb-{}", &Uuid::new_v4().to_string()[..8]),
        timestamp: chrono::Utc::now().to_rfc3339(),
        author_thread_id: safe_truncate_prefix(author_thread_id.trim(), 96),
        author_label: clean_label,
        topic: normalize_blackboard_topic(topic),
        title: clean_title,
        content: clean_content,
        target_thread_id: target_thread_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96)),
        file_refs: clean_refs,
        severity: normalize_blackboard_severity(severity),
        consumed_by_target: false,
    };
    let path = workspace_blackboard_file_path(workspace_root)?;
    let _guard = workspace_blackboard_lock()
        .lock()
        .map_err(|_| "Workspace blackboard lock poisoned".to_string())?;
    let mut entries = load_blackboard_unlocked(&path)?;
    entries.push(entry.clone());
    if entries.len() > MAX_BLACKBOARD_ENTRIES {
        let drop_n = entries.len() - MAX_BLACKBOARD_ENTRIES;
        entries.drain(0..drop_n);
    }
    save_blackboard_unlocked(&path, &entries)?;
    Ok(entry)
}

pub fn clear_workspace_blackboard(workspace_root: &str) -> Result<(), String> {
    let path = workspace_blackboard_file_path(workspace_root)?;
    let _guard = workspace_blackboard_lock()
        .lock()
        .map_err(|_| "Workspace blackboard lock poisoned".to_string())?;
    save_blackboard_unlocked(&path, &[])
}

pub fn delete_workspace_blackboard_entry(workspace_root: &str, entry_id: &str) -> Result<bool, String> {
    let clean_id = entry_id.trim();
    if clean_id.is_empty() {
        return Ok(false);
    }
    let path = workspace_blackboard_file_path(workspace_root)?;
    let _guard = workspace_blackboard_lock()
        .lock()
        .map_err(|_| "Workspace blackboard lock poisoned".to_string())?;
    let mut entries = load_blackboard_unlocked(&path)?;
    let before = entries.len();
    entries.retain(|e| e.id != clean_id);
    if entries.len() != before {
        save_blackboard_unlocked(&path, &entries)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Removes blackboard entries authored by or directly addressed to any deleted thread ID
/// (including nested `"{tid}-sub-*"` child subagent threads) so deleted chats/swarms never
/// leave ghost notes on disk after app restart.
pub fn prune_workspace_blackboard_for_threads(
    workspace_root: &str,
    thread_ids: &[String],
) -> Result<usize, String> {
    let clean_ids: Vec<String> = thread_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if clean_ids.is_empty() {
        return Ok(0);
    }
    let path = workspace_blackboard_file_path(workspace_root)?;
    let _guard = workspace_blackboard_lock()
        .lock()
        .map_err(|_| "Workspace blackboard lock poisoned".to_string())?;
    let mut entries = load_blackboard_unlocked(&path)?;
    let before = entries.len();
    let matches_any = |candidate: &str| -> bool {
        clean_ids.iter().any(|tid| {
            candidate == tid
                || candidate
                    .strip_prefix(tid.as_str())
                    .is_some_and(|rest| rest.starts_with("-sub-"))
        })
    };
    entries.retain(|e| {
        let target_hit = e.target_thread_id.as_deref().is_some_and(matches_any);
        if target_hit {
            return false;
        }
        let author_hit = matches_any(&e.author_thread_id);
        if !author_hit {
            return true;
        }
        // Preserve unconsumed direct handoffs addressed to still-alive sibling threads so
        // deleting a sender thread never silently drops queued context already shown in target B.
        e.target_thread_id.is_some() && !e.consumed_by_target
    });
    let removed = before.saturating_sub(entries.len());
    if removed > 0 {
        save_blackboard_unlocked(&path, &entries)?;
    }
    Ok(removed)
}

fn mark_blackboard_entries_consumed_on_disk(workspace_root: &str, entry_ids: &[String]) {
    if entry_ids.is_empty() {
        return;
    }
    let Ok(path) = workspace_blackboard_file_path(workspace_root) else {
        return;
    };
    let Ok(_guard) = workspace_blackboard_lock().lock() else {
        return;
    };
    let Ok(mut entries) = load_blackboard_unlocked(&path) else {
        return;
    };
    let mut changed = false;
    for entry in &mut entries {
        // Never mark shared workspace-wide broadcast entries (`target_thread_id.is_none()`)
        // consumed on disk when a single live recipient drains them.
        if entry.target_thread_id.is_some()
            && !entry.consumed_by_target
            && entry_ids.iter().any(|id| id == &entry.id)
        {
            entry.consumed_by_target = true;
            changed = true;
        }
    }
    if changed {
        let _ = save_blackboard_unlocked(&path, &entries);
    }
}

pub fn format_blackboard_for_system_prompt(
    workspace_root: &str,
    quarantine_target_data: bool,
) -> Option<String> {
    format_blackboard_for_system_prompt_for_thread(workspace_root, None, quarantine_target_data)
}

/// Formats recent workspace-wide broadcast notes for turn context while strictly excluding
/// targeted direct messages (which belong exclusively to `format_peer_streams_for_turn_context_deferred`
/// for the addressed thread) as well as self-authored or already-consumed notes.
pub fn format_blackboard_for_system_prompt_for_thread(
    workspace_root: &str,
    thread_id: Option<&str>,
    quarantine_target_data: bool,
) -> Option<String> {
    format_blackboard_for_system_prompt_for_thread_deferred(
        workspace_root,
        thread_id,
        quarantine_target_data,
    )
    .0
}

pub fn format_blackboard_for_system_prompt_for_thread_deferred(
    workspace_root: &str,
    thread_id: Option<&str>,
    quarantine_target_data: bool,
) -> (Option<String>, Vec<String>) {
    let tid_opt = thread_id.map(str::trim).filter(|s| !s.is_empty());
    let consumed_set: std::collections::HashSet<String> = tid_opt
        .map(|tid| {
            let bus = match peer_stream_bus().lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            bus.consumed_blackboard_ids
                .get(tid)
                .map(|r| r.set.clone())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let Ok(raw) = list_workspace_blackboard(workspace_root, None, 32) else {
        return (None, Vec::new());
    };
    let mut entries: Vec<BlackboardEntry> = raw
        .into_iter()
        .filter(|e| {
            e.target_thread_id.is_none()
                && tid_opt.is_none_or(|tid| e.author_thread_id != tid)
                && !consumed_set.contains(&e.id)
        })
        .collect();
    if entries.len() > 8 {
        entries = entries.split_off(entries.len() - 8);
    }
    if entries.is_empty() {
        return (None, Vec::new());
    }
    let rendered_ids: Vec<String> = entries.iter().map(|e| e.id.clone()).collect();
    let mut lines = vec![format!(
        "### Shared Cross-Agent Blackboard ({} recent peer/sub-agent note(s))",
        entries.len()
    )];
    for e in &entries {
        let sev = e
            .severity
            .as_deref()
            .map(|s| format!("[{}] ", s.to_ascii_uppercase()))
            .unwrap_or_default();
        let refs = if e.file_refs.is_empty() {
            String::new()
        } else {
            format!(" ({})", e.file_refs.join(", "))
        };
        lines.push(format!(
            "- [{} · {}] {}{}: {}{}",
            e.topic,
            e.author_label,
            sev,
            e.title,
            safe_truncate_prefix(&e.content, 240),
            refs
        ));
    }
    let joined = lines.join("\n");
    (
        Some(wrap_quarantine("agent_blackboard", &joined, quarantine_target_data)),
        rendered_ids,
    )
}

fn extract_blackboard_target_thread_id(args: &Value) -> Option<&str> {
    args.get("target_thread_id")
        .or_else(|| args.get("to_thread_id"))
        .or_else(|| args.get("recipient"))
        .or_else(|| args.get("peer_id"))
        .or_else(|| args.get("stream_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn exec_agent_blackboard(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
    read_only_only: bool,
    started: Instant,
) -> ToolExecutionResult {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("read")
        .trim()
        .to_ascii_lowercase();
    match action.as_str() {
        "list_streams" => {
            let peers = list_peer_streams_for_workspace(workspace_root, Some(thread_id));
            if peers.is_empty() {
                ok_local_or_scope(
                    "local",
                    "No sibling streams or swarm lanes active in this workspace".into(),
                    "No other chats, swarm lanes, or sub-agents are registered for this workspace yet.".into(),
                    started,
                )
            } else {
                let running_n = peers.iter().filter(|p| p.status == "running").count();
                let raw_out = peers
                    .iter()
                    .map(|p| {
                        let role = p.swarm_lane_role.as_deref().unwrap_or("chat");
                        let tool = p
                            .active_tool
                            .as_deref()
                            .map(|t| format!(" | tool={t}"))
                            .unwrap_or_default();
                        let files = if p.touched_files.is_empty() {
                            String::new()
                        } else {
                            format!(" | files=[{}]", p.touched_files.iter().take(6).cloned().collect::<Vec<_>>().join(", "))
                        };
                        let sum = if p.last_summary.is_empty() {
                            String::new()
                        } else {
                            format!("\n  Last: {}", safe_truncate_prefix(&p.last_summary, 220))
                        };
                        format!(
                            "- thread_id=`{}` | title=\"{}\" | status={} | role={} | model={}{}{}{}",
                            p.thread_id, p.title, p.status, role, p.model_id, tool, files, sum
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                ok_local_or_scope(
                    "local",
                    format!("Listed {} peer stream(s) ({running_n} running)", peers.len()),
                    wrap_quarantine("agent_blackboard", &raw_out, quarantine_target_data),
                    started,
                )
            }
        }
        "read_stream" => {
            let target = extract_blackboard_target_thread_id(args).unwrap_or("");
            if target.is_empty() {
                return err_local("agent_blackboard action 'read_stream' requires 'target_thread_id' (call action='list_streams' first)".into(), started);
            }
            match read_peer_stream_digest(workspace_root, target) {
                Ok(desc) => {
                    let peer_notes: Vec<BlackboardEntry> = list_workspace_blackboard(workspace_root, None, 30)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|e| e.author_thread_id == desc.thread_id)
                        .collect();
                    let mut parts = vec![format!(
                        "Stream: {} (`{}`)\nStatus: {} | Role: {} | Model: {}",
                        desc.title,
                        desc.thread_id,
                        desc.status,
                        desc.swarm_lane_role.as_deref().unwrap_or("chat"),
                        desc.model_id
                    )];
                    if let Some(t) = desc.active_tool.as_deref() {
                        parts.push(format!("Active Tool: {t}"));
                    }
                    if !desc.touched_files.is_empty() {
                        parts.push(format!("Touched Files: {}", desc.touched_files.join(", ")));
                    }
                    if !desc.recent_digest.is_empty() {
                        parts.push(format!("Recent Context Digest:\n{}", desc.recent_digest));
                    } else if !desc.last_summary.is_empty() {
                        parts.push(format!("Latest Summary:\n{}", desc.last_summary));
                    } else {
                        parts.push("Recent Context Digest: (no assistant output recorded yet)".into());
                    }
                    if !peer_notes.is_empty() {
                        let notes_str = peer_notes
                            .iter()
                            .rev()
                            .take(6)
                            .rev()
                            .map(|e| format!("- [{}] {}: {}", e.topic, e.title, safe_truncate_prefix(&e.content, 360)))
                            .collect::<Vec<_>>()
                            .join("\n");
                        parts.push(format!("Published Blackboard Notes:\n{notes_str}"));
                    }
                    let joined = parts.join("\n\n");
                    ok_local_or_scope(
                        "local",
                        format!("Read context from '{}' ({})", desc.title, desc.status),
                        wrap_quarantine_with_limit("agent_blackboard", &joined, quarantine_target_data, 10_000),
                        started,
                    )
                }
                Err(e) => err_local(e, started),
            }
        }
        "send" => {
            let target = extract_blackboard_target_thread_id(args).unwrap_or("*");
            let topic = args.get("topic").and_then(Value::as_str).unwrap_or("handoff");
            let title = args.get("title").and_then(Value::as_str).unwrap_or("");
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            let author_label = args.get("author_label").and_then(Value::as_str).unwrap_or("");
            let severity = args.get("severity").and_then(Value::as_str);
            let file_refs: Vec<String> = args
                .get("file_refs")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
            let is_broadcast = target == "*" || target.eq_ignore_ascii_case("all");
            let next_hop = current_peer_hop_depth(thread_id).saturating_add(1);
            match deliver_peer_message(
                workspace_root,
                thread_id,
                author_label,
                target,
                topic,
                title,
                content,
                file_refs,
                severity,
                next_hop,
                false,
                None,
            ) {
                Ok(outcome) => {
                    if outcome.persisted {
                        if let Ok(val) = serde_json::to_value(&outcome.entry) {
                            push_pending_ui_event(
                                thread_id,
                                AutonomousUiNotification::BlackboardUpdated { entry: val },
                            );
                        }
                    }
                    push_pending_ui_event(
                        thread_id,
                        AutonomousUiNotification::PeerExchangeRecorded {
                            exchange_id: outcome.entry.id.clone(),
                            direction: if is_broadcast { "broadcast".into() } else { "sent".into() },
                            from_thread_id: outcome.entry.author_thread_id.clone(),
                            from_label: outcome.entry.author_label.clone(),
                            to_thread_id: if is_broadcast { None } else { Some(target.to_string()) },
                            to_label: outcome.target_label.clone(),
                            topic: outcome.entry.topic.clone(),
                            title: outcome.entry.title.clone(),
                            content: outcome.entry.content.clone(),
                            file_refs: outcome.entry.file_refs.clone(),
                            delivered_live: outcome.delivered_live,
                            timestamp: outcome.entry.timestamp.clone(),
                        },
                    );
                    let delivery_note = if is_broadcast {
                        if outcome.delivered_live_targets.is_empty() {
                            "Published to shared blackboard (no other sibling streams currently running).".to_string()
                        } else {
                            format!(
                                "Delivered live mid-turn to {} active sibling stream(s) ({}) and stored on blackboard.",
                                outcome.delivered_live_targets.len(),
                                outcome.delivered_live_targets.join(", ")
                            )
                        }
                    } else if outcome.delivered_live {
                        format!(
                            "Delivered live mid-turn into running stream '{}' ({}) and persisted to blackboard.",
                            outcome.target_label, target
                        )
                    } else {
                        format!(
                            "Queued for '{}' ({}) on shared blackboard (stream is currently idle; will receive context automatically on its next turn).",
                            outcome.target_label, target
                        )
                    };
                    ok_local_or_scope(
                        "local",
                        format!(
                            "{} '{}' → {}",
                            if is_broadcast { "Broadcast" } else { "Sent" },
                            outcome.entry.title,
                            outcome.target_label
                        ),
                        delivery_note,
                        started,
                    )
                }
                Err(e) => err_local(e, started),
            }
        }
        "post" => {
            let topic = args.get("topic").and_then(Value::as_str).unwrap_or("discovery");
            let title = args.get("title").and_then(Value::as_str).unwrap_or("");
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            let author_label = args.get("author_label").and_then(Value::as_str).unwrap_or("");
            let target_thread_id = extract_blackboard_target_thread_id(args);
            let notify_peers = args
                .get("notify_peers")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let severity = args.get("severity").and_then(Value::as_str);
            let file_refs: Vec<String> = args
                .get("file_refs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            if target_thread_id.is_some() || notify_peers {
                let effective_target = target_thread_id.unwrap_or("*");
                let is_bcast = effective_target == "*" || effective_target.eq_ignore_ascii_case("all");
                let next_hop = current_peer_hop_depth(thread_id).saturating_add(1);
                match deliver_peer_message(
                    workspace_root,
                    thread_id,
                    author_label,
                    effective_target,
                    topic,
                    title,
                    content,
                    file_refs,
                    severity,
                    next_hop,
                    false,
                    None,
                ) {
                    Ok(outcome) => {
                        if outcome.persisted {
                            if let Ok(val) = serde_json::to_value(&outcome.entry) {
                                push_pending_ui_event(
                                    thread_id,
                                    AutonomousUiNotification::BlackboardUpdated { entry: val },
                                );
                            }
                        }
                        push_pending_ui_event(
                            thread_id,
                            AutonomousUiNotification::PeerExchangeRecorded {
                                exchange_id: outcome.entry.id.clone(),
                                direction: if is_bcast { "broadcast".into() } else { "sent".into() },
                                from_thread_id: outcome.entry.author_thread_id.clone(),
                                from_label: outcome.entry.author_label.clone(),
                                to_thread_id: if is_bcast { None } else { Some(effective_target.to_string()) },
                                to_label: outcome.target_label.clone(),
                                topic: outcome.entry.topic.clone(),
                                title: outcome.entry.title.clone(),
                                content: outcome.entry.content.clone(),
                                file_refs: outcome.entry.file_refs.clone(),
                                delivered_live: outcome.delivered_live,
                                timestamp: outcome.entry.timestamp.clone(),
                            },
                        );
                        return ok_local_or_scope(
                            "local",
                            format!(
                                "Published [{}] '{}' → {} ({})",
                                outcome.entry.topic, outcome.entry.title, outcome.target_label, outcome.entry.id
                            ),
                            if outcome.delivered_live {
                                format!(
                                    "Blackboard entry {} stored and pushed live to {} active peer stream(s).",
                                    outcome.entry.id,
                                    outcome.delivered_live_targets.len()
                                )
                            } else {
                                format!("Blackboard entry {} stored and addressed to {}.", outcome.entry.id, outcome.target_label)
                            },
                            started,
                        );
                    }
                    Err(e) => return err_local(e, started),
                }
            }
            let resolved_label_owned: String = if !author_label.trim().is_empty() {
                safe_truncate_prefix(author_label.trim(), 64)
            } else if let Some(title) = resolve_peer_stream_title(thread_id) {
                title
            } else if thread_id.contains("-sub-") {
                "Sub-Agent".to_string()
            } else {
                "Agent".to_string()
            };
            let effective_author_tid = ephemeral_worker_parent_thread_id(thread_id).unwrap_or(thread_id);
            match post_workspace_blackboard(
                workspace_root,
                effective_author_tid,
                &resolved_label_owned,
                topic,
                title,
                content,
                None,
                file_refs,
                severity,
            ) {
                Ok(entry) => {
                    if let Ok(val) = serde_json::to_value(&entry) {
                        push_pending_ui_event(
                            thread_id,
                            AutonomousUiNotification::BlackboardUpdated { entry: val },
                        );
                    }
                    ok_local_or_scope(
                        "local",
                        format!("Published [{}] '{}' to shared blackboard ({})", entry.topic, entry.title, entry.id),
                        format!("Blackboard entry {} stored on shared blackboard (pass notify_peers=true or use action='send' to push live mid-turn to running sibling streams).", entry.id),
                        started,
                    )
                }
                Err(e) => err_local(e, started),
            }
        }
        "merge_completed" => match list_workspace_blackboard(workspace_root, None, 60) {
            Ok(entries) => {
                let relevant: Vec<&BlackboardEntry> = entries
                    .iter()
                    .filter(|e| {
                        matches!(
                            e.topic.as_str(),
                            "handoff" | "finding" | "discovery" | "invariant" | "endpoint" | "artifact"
                        )
                    })
                    .collect();
                if relevant.is_empty() {
                    ok_local_or_scope(
                        "local",
                        "Shared blackboard has no completed peer handoffs yet".into(),
                        "No sub-agent or sibling lane entries have been published to the workspace blackboard yet.".into(),
                        started,
                    )
                } else {
                    let raw_body = relevant
                        .iter()
                        .map(|e| {
                            let sev = e
                                .severity
                                .as_deref()
                                .map(|s| format!(" [{}]", s.to_ascii_uppercase()))
                                .unwrap_or_default();
                            let refs = if e.file_refs.is_empty() {
                                String::new()
                            } else {
                                format!("\n  Refs: {}", e.file_refs.join(", "))
                            };
                            format!(
                                "### {} ({} · {}){}\n{}{}",
                                e.title, e.author_label, e.topic, sev, e.content, refs
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n\n");
                    let body = if raw_body.chars().count() > MAX_BLACKBOARD_TOOL_OUTPUT_CHARS {
                        format!(
                            "{}\n\n[... truncated at {} chars; query with topic/limit/since_id for targeted entries ...]",
                            safe_truncate_prefix(&raw_body, MAX_BLACKBOARD_TOOL_OUTPUT_CHARS),
                            MAX_BLACKBOARD_TOOL_OUTPUT_CHARS
                        )
                    } else {
                        raw_body
                    };
                    ok_local_or_scope(
                        "local",
                        format!("Merged {} peer/sub-agent blackboard entries", relevant.len()),
                        wrap_quarantine("agent_blackboard", &body, quarantine_target_data),
                        started,
                    )
                }
            }
            Err(e) => err_local(e, started),
        },
        "read" | "list" => {
            let topic = args.get("topic").and_then(Value::as_str);
            let target_filter = extract_blackboard_target_thread_id(args);
            let since_id = args
                .get("since_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 80) as usize;
            match list_workspace_blackboard(workspace_root, topic, MAX_BLACKBOARD_ENTRIES) {
                Ok(mut entries) => {
                    if let Some(cursor_id) = since_id {
                        if let Some(pos) = entries.iter().position(|e| e.id == cursor_id) {
                            entries = entries.split_off(pos + 1);
                        }
                    }
                    if let Some(tgt) = target_filter {
                        entries.retain(|e| {
                            e.target_thread_id.is_none()
                                || e.target_thread_id.as_deref() == Some(tgt)
                        });
                    }
                    if entries.len() > limit {
                        entries = entries.split_off(entries.len() - limit);
                    }
                    if entries.is_empty() {
                        ok_local_or_scope(
                            "local",
                            "Shared blackboard empty (0 matching entries)".into(),
                            "No matching cross-agent blackboard entries found.".into(),
                            started,
                        )
                    } else {
                        let raw_body = entries
                            .iter()
                            .map(|e| {
                                let tgt = e
                                    .target_thread_id
                                    .as_deref()
                                    .map(|t| format!(" -> {t}"))
                                    .unwrap_or_default();
                                let refs = if e.file_refs.is_empty() {
                                    String::new()
                                } else {
                                    format!(" [refs: {}]", e.file_refs.join(", "))
                                };
                                format!(
                                    "- [{} | {} | {}{}] {}: {}{}",
                                    e.id, e.topic, e.author_label, tgt, e.title, e.content, refs
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        let body = if raw_body.chars().count() > MAX_BLACKBOARD_TOOL_OUTPUT_CHARS {
                            format!(
                                "{}\n\n[... truncated at {} chars; narrow with topic/limit/since_id ...]",
                                safe_truncate_prefix(&raw_body, MAX_BLACKBOARD_TOOL_OUTPUT_CHARS),
                                MAX_BLACKBOARD_TOOL_OUTPUT_CHARS
                            )
                        } else {
                            raw_body
                        };
                        ok_local_or_scope(
                            "local",
                            format!("Read {} shared blackboard entries", entries.len()),
                            wrap_quarantine("agent_blackboard", &body, quarantine_target_data),
                            started,
                        )
                    }
                }
                Err(e) => err_local(e, started),
            }
        }
        "clear" => {
            if read_only_only {
                return blocked_with_scope(
                    "local",
                    "agent_blackboard 'clear' is disabled in read-only mode".into(),
                    started,
                );
            }
            match clear_workspace_blackboard(workspace_root) {
                Ok(()) => ok_local_or_scope(
                    "local",
                    "Cleared workspace shared blackboard".into(),
                    "Cleared all entries from the workspace shared blackboard.".into(),
                    started,
                ),
                Err(e) => err_local(e, started),
            }
        }
        other => err_local(
            format!("Unsupported agent_blackboard action '{other}'. Use post | read | merge_completed | list_streams | read_stream | send | clear."),
            started,
        ),
    }
}

pub fn exec_agent_memory(
    args: &Value,
    workspace_root: &str,
    quarantine_target_data: bool,
    read_only_only: bool,
    started: Instant,
) -> ToolExecutionResult {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();
    let key = args.get("key").and_then(Value::as_str).unwrap_or("").trim();
    let content = args.get("content").and_then(Value::as_str).unwrap_or("").trim();

    if read_only_only && matches!(action.as_str(), "write" | "delete") {
        return blocked_with_scope(
            "local",
            format!("agent_memory '{action}' is disabled inside read-only worker lanes"),
            started,
        );
    }

    match action.as_str() {
        "list" => match list_workspace_memories(workspace_root) {
            Ok(entries) => {
                if entries.is_empty() {
                    ok_local_or_scope(
                        "local",
                        "Workspace memory empty (0 entries)".into(),
                        "No durable workspace memory entries saved yet.".into(),
                        started,
                    )
                } else {
                    let body = entries
                        .iter()
                        .map(|e| format!("- [{}] {}: {}", e.updated_at, e.key, e.content))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ok_local_or_scope(
                        "local",
                        format!("Listed {} workspace memory note(s)", entries.len()),
                        wrap_quarantine("agent_memory", &body, quarantine_target_data),
                        started,
                    )
                }
            }
            Err(e) => err_local(e, started),
        },
        "read" => {
            if key.is_empty() {
                return err_local("agent_memory 'read' requires 'key'".into(), started);
            }
            match list_workspace_memories(workspace_root) {
                Ok(entries) => match entries.into_iter().find(|e| e.key == key) {
                    Some(entry) => ok_local_or_scope(
                        "local",
                        format!("Read memory '{}'", entry.key),
                        wrap_quarantine(
                            "agent_memory",
                            &format!("[{}] {}\n{}", entry.updated_at, entry.key, entry.content),
                            quarantine_target_data,
                        ),
                        started,
                    ),
                    None => ok_local_or_scope(
                        "local",
                        format!("Memory '{key}' not found"),
                        format!("No workspace memory entry found for key '{key}'."),
                        started,
                    ),
                },
                Err(e) => err_local(e, started),
            }
        }
        "write" => match upsert_workspace_memory(workspace_root, key, content) {
            Ok(entry) => ok_local_or_scope(
                "local",
                format!("Saved durable memory '{}'", entry.key),
                format!("Saved workspace memory '{}' ({} chars).", entry.key, entry.content.len()),
                started,
            ),
            Err(e) => err_local(e, started),
        },
        "delete" => match delete_workspace_memory(workspace_root, key) {
            Ok(removed) => ok_local_or_scope(
                "local",
                if removed {
                    format!("Deleted memory '{key}'")
                } else {
                    format!("Memory '{key}' did not exist")
                },
                if removed {
                    format!("Removed workspace memory '{key}'.")
                } else {
                    format!("No entry existed for '{key}'.")
                },
                started,
            ),
            Err(e) => err_local(e, started),
        },
        other => err_local(
            format!("Unknown agent_memory action '{other}'. Expected list | read | write | delete"),
            started,
        ),
    }
}

async fn exec_bg_process_start(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
    scrub_worker_env: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> ToolExecutionResult {
    let command = args
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if command.is_empty() {
        return err_local("bg_process_start requires a non-empty 'command'".into(), started);
    }
    let rel_cwd = args.get("cwd").and_then(Value::as_str).unwrap_or("").trim();
    let target_cwd = match resolve_confined_workspace_path(workspace_root, rel_cwd) {
        Ok(p) => p,
        Err(reason) => return blocked_with_scope("local", reason, started),
    };
    let effective_root = crate::tools::effective_confining_root_for_read_path(workspace_root, &target_cwd);
    let mut extra_env = HashMap::new();
    if args.get("use_local_proxy").and_then(Value::as_bool).unwrap_or(false) {
        let proxy_addr = match extras.live_proxy {
            Some(p) => p.running_bind_addr_for_workspace(workspace_root),
            None => extras.active_proxy_addr.map(str::to_string),
        };
        if let Some(addr) = proxy_addr {
            let proxy_url = if addr.starts_with("http://") || addr.starts_with("https://") {
                addr
            } else {
                format!("http://{addr}")
            };
            extra_env.insert("HTTP_PROXY".into(), proxy_url.clone());
            extra_env.insert("HTTPS_PROXY".into(), proxy_url.clone());
            extra_env.insert("http_proxy".into(), proxy_url.clone());
            extra_env.insert("https_proxy".into(), proxy_url.clone());
            extra_env.insert("ALL_PROXY".into(), proxy_url);
            let ca = abliterated_security::ca::get_local_ca_status();
            if ca.exists && !ca.cert_path.is_empty() {
                let ca_path_for_bundle = ca.cert_path.clone();
                let merged_bundle = tokio::task::spawn_blocking(move || {
                    crate::tools::ensure_merged_proxy_ca_bundle(&ca_path_for_bundle)
                })
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| ca.cert_path.clone());
                extra_env.insert("SSL_CERT_FILE".into(), merged_bundle.clone());
                extra_env.insert("REQUESTS_CA_BUNDLE".into(), merged_bundle.clone());
                extra_env.insert("CURL_CA_BUNDLE".into(), merged_bundle);
                extra_env.insert("NODE_EXTRA_CA_CERTS".into(), ca.cert_path);
            }
        }
    }
    let label = args
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let wait_ms = args
        .get("startup_wait_ms")
        .and_then(Value::as_u64)
        .unwrap_or(1200)
        .min(5000);
    let ready_pattern = args
        .get("ready_pattern")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    let mgr = global_bg_process_manager();
    let info = match mgr.start(
        BgProcessStartRequest {
            command,
            label,
            cwd: target_cwd,
            scrub_secrets: scrub_worker_env,
            started_by: "agent".into(),
            extra_env,
        },
        Some(&effective_root),
    ) {
        Ok(i) => i,
        Err(e) => return err_local(e, started),
    };

    if wait_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(60)).await;
            if let Ok(logs) = mgr.read_logs(&info.id, Some(80), None) {
                if logs.status == "exited" {
                    break;
                }
                if let Some(ref pat) = ready_pattern {
                    if logs.output.to_lowercase().contains(pat) {
                        break;
                    }
                }
            }
        }
    }

    let latest = mgr.get(&info.id).unwrap_or(info);
    push_pending_ui_event(
        thread_id,
        AutonomousUiNotification::BgProcessChanged {
            process_id: latest.id.clone(),
            status: latest.status.clone(),
        },
    );
    let logs = mgr
        .read_logs(&latest.id, Some(80), None)
        .map(|l| l.output)
        .unwrap_or_default();
    let ports_note = if latest.detected_ports.is_empty() {
        String::new()
    } else {
        format!(
            " · ports: {}",
            latest
                .detected_ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let summary = format!(
        "Background process {} ({}) is {} (pid={:?}{ports_note})",
        latest.id, latest.label, latest.status, latest.pid
    );
    let raw_out = format!(
        "Process ID: {}\nLabel: {}\nPID: {:?}\nStatus: {} (exit_code={:?})\nDetected Ports: {:?}\nCWD: {}\n\nStartup Output:\n{}",
        latest.id,
        latest.label,
        latest.pid,
        latest.status,
        latest.exit_code,
        latest.detected_ports,
        latest.cwd,
        if logs.trim().is_empty() { "(no stdout/stderr emitted yet)" } else { &logs }
    );
    let safe = wrap_quarantine("bg_process_start", &raw_out, quarantine_target_data);
    ok_local_or_scope("local", summary, safe, started)
}

pub fn list_workspace_bg_processes_summary(workspace_root: &str) -> Vec<Value> {
    let Ok(confined_ws) = resolve_confined_workspace_path(workspace_root, "") else {
        return Vec::new();
    };
    let norm_ws = normalize_path_for_compare(Path::new(&confined_ws));
    let mounted = crate::tools::list_mounted_workspace_folders(workspace_root);
    let Ok(list) = global_bg_process_manager().list() else {
        return Vec::new();
    };
    list.into_iter()
        .filter(|p| {
            let norm_p = normalize_path_for_compare(Path::new(&p.cwd));
            path_starts_with_platform(&norm_p, &norm_ws)
                || mounted.iter().any(|m| path_starts_with_platform(&norm_p, &m.path))
        })
        .take(24)
        .map(|p| {
            json!({
                "id": p.id,
                "label": p.label,
                "pid": p.pid,
                "status": p.status,
                "exitCode": p.exit_code,
                "detectedPorts": p.detected_ports,
                "uptimeMs": p.uptime_ms,
            })
        })
        .collect()
}

fn exec_bg_process_list(
    workspace_root: &str,
    started: Instant,
) -> ToolExecutionResult {
    let confined_ws = match resolve_confined_workspace_path(workspace_root, "") {
        Ok(p) => p,
        Err(reason) => return blocked_with_scope("local", reason, started),
    };
    let norm_ws = normalize_path_for_compare(Path::new(&confined_ws));
    let mounted = crate::tools::list_mounted_workspace_folders(workspace_root);
    let mgr = global_bg_process_manager();
    match mgr.list() {
        Ok(list) => {
            let scoped: Vec<_> = list
                .into_iter()
                .filter(|p| {
                    let norm_p = normalize_path_for_compare(Path::new(&p.cwd));
                    path_starts_with_platform(&norm_p, &norm_ws)
                        || mounted.iter().any(|m| path_starts_with_platform(&norm_p, &m.path))
                })
                .collect();
            let running = scoped.iter().filter(|p| p.status == "running").count();
            let summary = format!("{} background process(es) ({running} running)", scoped.len());
            let body = if scoped.is_empty() {
                "No background processes recorded in this workspace.".to_string()
            } else {
                scoped
                    .iter()
                    .map(|p| {
                        format!(
                            "{} | {} | pid={:?} | {} (exit={:?}) | ports={:?} | uptime={}ms | cmd={}",
                            p.id, p.label, p.pid, p.status, p.exit_code, p.detected_ports, p.uptime_ms, p.command
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ok_local_or_scope("local", summary, body, started)
        }
        Err(e) => err_local(e, started),
    }
}

fn exec_bg_process_logs(
    args: &Value,
    workspace_root: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let id = args.get("process_id").and_then(Value::as_str).unwrap_or("").trim();
    if id.is_empty() {
        return err_local("bg_process_logs requires 'process_id'".into(), started);
    }
    let tail_lines = args
        .get("tail_lines")
        .and_then(Value::as_u64)
        .map(|n| n.clamp(1, 1000) as usize);
    let grep = args.get("grep").and_then(Value::as_str);
    let mgr = global_bg_process_manager();
    let info = match mgr.get(id) {
        Ok(i) => i,
        Err(e) => return err_local(e, started),
    };
    if let Err(reason) = bg_process_within_workspace(&info.cwd, workspace_root) {
        return blocked_with_scope("local", reason, started);
    }
    match mgr.read_logs(id, tail_lines, grep) {
        Ok(payload) => {
            let summary = format!(
                "Read logs for {} ({}, ports={:?}, {} bytes)",
                payload.id, payload.status, payload.detected_ports, payload.total_bytes
            );
            let raw = format!(
                "Process {} | status={} | exit_code={:?} | ports={:?}\n{}",
                payload.id,
                payload.status,
                payload.exit_code,
                payload.detected_ports,
                if payload.output.is_empty() {
                    "(no matching output lines)"
                } else {
                    &payload.output
                }
            );
            let safe = wrap_quarantine("bg_process_logs", &raw, quarantine_target_data);
            ok_local_or_scope("local", summary, safe, started)
        }
        Err(e) => err_local(e, started),
    }
}

async fn exec_bg_process_write_stdin(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    started: Instant,
) -> ToolExecutionResult {
    let id = args.get("process_id").and_then(Value::as_str).unwrap_or("").trim();
    let input = args.get("input").and_then(Value::as_str).unwrap_or("");
    if id.is_empty() {
        return err_local("bg_process_write_stdin requires 'process_id'".into(), started);
    }
    let mgr = global_bg_process_manager();
    let info = match mgr.get(id) {
        Ok(i) => i,
        Err(e) => return err_local(e, started),
    };
    if let Err(reason) = bg_process_within_workspace(&info.cwd, workspace_root) {
        return blocked_with_scope("local", reason, started);
    }
    let id_owned = id.to_string();
    let input_owned = input.to_string();
    let write_res = tokio::task::spawn_blocking(move || mgr.write_stdin(&id_owned, &input_owned))
        .await
        .map_err(|e| format!("bg_process_write_stdin task failed: {e}"))
        .and_then(|r| r);
    match write_res {
        Ok(()) => {
            push_pending_ui_event(
                thread_id,
                AutonomousUiNotification::BgProcessChanged {
                    process_id: id.to_string(),
                    status: info.status.clone(),
                },
            );
            ok_local_or_scope(
                "local",
                format!("Sent {} bytes to {} stdin", input.len(), id),
                format!("Wrote {} bytes to background process '{}'.", input.len(), id),
                started,
            )
        }
        Err(e) => err_local(e, started),
    }
}

async fn exec_bg_process_stop(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    started: Instant,
) -> ToolExecutionResult {
    let id = args
        .get("process_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
    if id.is_empty() {
        return err_local("bg_process_stop requires 'process_id'".into(), started);
    }
    let mgr = global_bg_process_manager();
    let info = match mgr.get(&id) {
        Ok(i) => i,
        Err(e) => return err_local(e, started),
    };
    if let Err(reason) = bg_process_within_workspace(&info.cwd, workspace_root) {
        return blocked_with_scope("local", reason, started);
    }
    let id_for_stop = id.clone();
    let stop_res = tokio::task::spawn_blocking(move || mgr.stop(&id_for_stop, force))
        .await
        .map_err(|e| format!("bg_process_stop task failed: {e}"))
        .and_then(|r| r);
    match stop_res {
        Ok(stopped) => {
            push_pending_ui_event(
                thread_id,
                AutonomousUiNotification::BgProcessChanged {
                    process_id: stopped.id.clone(),
                    status: stopped.status.clone(),
                },
            );
            ok_local_or_scope(
                "local",
                format!("Stopped background process {} ({})", stopped.id, stopped.label),
                format!(
                    "Terminated {} ({}) · exit_code={:?} · runtime={}ms",
                    stopped.id, stopped.label, stopped.exit_code, stopped.uptime_ms
                ),
                started,
            )
        }
        Err(e) => err_local(e, started),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedDagNode {
    id: String,
    label: String,
    role: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    detail: String,
    x: i32,
    y: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edge_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hypothesis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asset_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    swarm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lane_id: Option<String>,
    updated_at: String,
}

fn workspace_dag_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn workspace_dag_file_path(workspace_root: &str) -> Result<PathBuf, String> {
    let confined_ws = resolve_confined_workspace_path(workspace_root, "")?;
    let norm_ws = normalize_path_for_compare(Path::new(&confined_ws));
    let ws_hash = hex::encode(Sha256::digest(norm_ws.to_string_lossy().as_bytes()));
    let app_dir = PathBuf::from(abliterated_platform::platform_info().app_data_dir);
    abliterated_platform::ensure_private_dir(&app_dir, "app data directory")?;
    let dag_dir = app_dir.join("workspace_dag");
    abliterated_platform::ensure_private_dir(&dag_dir, "workspace dag directory")?;
    Ok(dag_dir.join(format!("{ws_hash}.json")))
}

const MAX_DAG_FILE_BYTES: usize = 512 * 1024;

fn load_dag_nodes_unlocked(path: &Path) -> Result<Vec<PersistedDagNode>, String> {
    use std::io::Read;
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing symlinked or non-regular workspace DAG file".into());
            }
            if meta.len() > MAX_DAG_FILE_BYTES as u64 {
                return Err("Workspace DAG file exceeds 512 KiB safety bound".into());
            }
            meta
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Failed checking workspace DAG file: {e}")),
    };
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts
        .open(path)
        .map_err(|e| format!("Failed opening workspace DAG: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting workspace DAG: {e}"))?;
    if !meta.is_file() {
        return Err("Workspace DAG must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
            return Err("Refusing workspace DAG file swapped concurrently during open".into());
        }
    }
    let mut buf = Vec::new();
    file.take((MAX_DAG_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading workspace DAG: {e}"))?;
    if buf.len() > MAX_DAG_FILE_BYTES {
        return Err("Workspace DAG file exceeds 512 KiB safety bound".into());
    }
    match serde_json::from_slice::<Vec<Value>>(&buf) {
        Ok(arr) => Ok(arr
            .into_iter()
            .filter_map(|v| serde_json::from_value::<PersistedDagNode>(v).ok())
            .collect()),
        Err(e) => Err(format!("Corrupt workspace DAG JSON: {e}")),
    }
}

fn save_dag_nodes_unlocked(path: &Path, nodes: &[PersistedDagNode]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing to overwrite symlinked or non-regular workspace DAG file".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting workspace DAG file: {e}")),
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid workspace DAG parent path".to_string())?;
    let tmp_path = parent.join(format!(".dag-{}.tmp", Uuid::new_v4()));
    let mut bounded_nodes = nodes.to_vec();
    let mut payload = serde_json::to_string_pretty(&bounded_nodes)
        .map_err(|e| format!("Failed serializing workspace DAG: {e}"))?;
    while payload.len() > MAX_DAG_FILE_BYTES && bounded_nodes.len() > 1 {
        bounded_nodes.remove(0);
        payload = serde_json::to_string_pretty(&bounded_nodes)
            .map_err(|e| format!("Failed serializing workspace DAG: {e}"))?;
    }
    if payload.len() > MAX_DAG_FILE_BYTES {
        return Err("Single workspace DAG node exceeds 512 KiB safety bound".into());
    }
    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp DAG file: {e}"))?;
        f.write_all(payload.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Failed writing temp DAG file: {e}"))?;
        drop(f);
        #[cfg(windows)]
        {
            if fs::symlink_metadata(path).is_ok() {
                let bak_path = parent.join(format!(".dag-{}.bak", Uuid::new_v4()));
                fs::rename(path, &bak_path)
                    .map_err(|e| format!("Failed staging backup DAG file: {e}"))?;
                if let Err(e) = fs::rename(&tmp_path, path) {
                    let _ = fs::rename(&bak_path, path);
                    return Err(format!("Failed committing DAG file: {e}"));
                }
                let _ = fs::remove_file(&bak_path);
                return Ok(());
            }
        }
        fs::rename(&tmp_path, path).map_err(|e| format!("Failed committing DAG file: {e}"))
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn persist_dag_node(
    workspace_root: &str,
    node: &PersistedDagNode,
    preserve_existing_role: bool,
) -> Result<PersistedDagNode, String> {
    let path = workspace_dag_file_path(workspace_root)?;
    let _guard = workspace_dag_lock()
        .lock()
        .map_err(|_| "Workspace DAG lock poisoned".to_string())?;
    let mut nodes = load_dag_nodes_unlocked(&path)?;
    let final_node = if let Some(existing) = nodes.iter_mut().find(|n| n.id == node.id) {
        let mut merged_refs = existing.evidence_refs.clone();
        for r in &node.evidence_refs {
            if !merged_refs.contains(r) {
                merged_refs.push(r.clone());
            }
        }
        if merged_refs.len() > 24 {
            let excess = merged_refs.len() - 24;
            merged_refs.drain(..excess);
        }
        let merged = PersistedDagNode {
            id: existing.id.clone(),
            label: if node.label.trim().is_empty() {
                existing.label.clone()
            } else {
                node.label.clone()
            },
            role: if preserve_existing_role && !existing.role.trim().is_empty() {
                existing.role.clone()
            } else {
                node.role.clone()
            },
            status: node.status.clone(),
            model: node.model.clone().or_else(|| existing.model.clone()),
            detail: if node.detail.trim().is_empty() {
                existing.detail.clone()
            } else {
                node.detail.clone()
            },
            x: existing.x,
            y: existing.y,
            parent_id: node.parent_id.clone().or_else(|| existing.parent_id.clone()),
            edge_kind: node.edge_kind.clone().or_else(|| existing.edge_kind.clone()),
            hypothesis: node.hypothesis.clone().or_else(|| existing.hypothesis.clone()),
            observation: node.observation.clone().or_else(|| existing.observation.clone()),
            asset_kind: node.asset_kind.clone().or_else(|| existing.asset_kind.clone()),
            confidence: node.confidence.or(existing.confidence),
            evidence_refs: merged_refs,
            linked_thread_id: node
                .linked_thread_id
                .clone()
                .or_else(|| existing.linked_thread_id.clone()),
            linked_finding_id: node
                .linked_finding_id
                .clone()
                .or_else(|| existing.linked_finding_id.clone()),
            swarm_id: node.swarm_id.clone().or_else(|| existing.swarm_id.clone()),
            lane_id: node.lane_id.clone().or_else(|| existing.lane_id.clone()),
            updated_at: node.updated_at.clone(),
        };
        *existing = merged.clone();
        merged
    } else {
        if nodes.len() >= 256 {
            nodes.remove(0);
        }
        nodes.push(node.clone());
        node.clone()
    };
    save_dag_nodes_unlocked(&path, &nodes)?;
    Ok(final_node)
}

/// Deterministically records a discovered target entity into the Workspace Assets Map (`role = "asset"`)
/// with a stable deduplicated ID so HTTP probes, scanners, browser sessions, and Web3 stack detectors
/// continuously enrich the Assets Map without extra LLM turns or token burn.
pub(crate) fn record_discovered_asset(
    workspace_root: &str,
    thread_id: Option<&str>,
    asset_kind: &str,
    label: &str,
    detail: &str,
    evidence_ref: Option<&str>,
) -> Result<(), String> {
    let trimmed_label = label.trim();
    if trimmed_label.is_empty() || workspace_root.trim().is_empty() {
        return Ok(());
    }
    let clean_kind = match asset_kind.trim().to_ascii_lowercase().as_str() {
        "host" | "service" | "endpoint" | "auth_role" | "parameter" | "contract" => {
            asset_kind.trim().to_ascii_lowercase()
        }
        _ => "endpoint".to_string(),
    };
    let norm_label = safe_truncate_prefix(trimmed_label, 84);
    let mut hasher = Sha256::new();
    hasher.update(clean_kind.as_bytes());
    hasher.update(b"::");
    hasher.update(norm_label.to_ascii_lowercase().as_bytes());
    let digest = hex::encode(hasher.finalize());
    let stable_id = format!("asset-{}-{}", &clean_kind[..clean_kind.len().min(3)], &digest[..8]);
    let hash_slot = u32::from_str_radix(&digest[..4], 16).unwrap_or(0) as i32;
    let node = PersistedDagNode {
        id: stable_id,
        label: norm_label,
        role: "asset".to_string(),
        status: "completed".to_string(),
        model: None,
        detail: safe_truncate_prefix(detail.trim(), 220),
        x: 44 + (hash_slot % 2) * 230,
        y: 64 + ((hash_slot / 2) % 8) * 96,
        parent_id: None,
        edge_kind: Some("discovers".to_string()),
        hypothesis: None,
        observation: None,
        asset_kind: Some(clean_kind),
        confidence: Some(1.0),
        evidence_refs: evidence_ref
            .map(|r| vec![safe_truncate_prefix(r.trim(), 160)])
            .unwrap_or_default(),
        linked_thread_id: thread_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96)),
        linked_finding_id: None,
        swarm_id: None,
        lane_id: None,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    let path = workspace_dag_file_path(workspace_root)?;
    let merged = {
        let _guard = workspace_dag_lock()
            .lock()
            .map_err(|_| "Workspace DAG lock poisoned".to_string())?;
        let mut nodes = load_dag_nodes_unlocked(&path)?;
        let merged = if let Some(existing) = nodes.iter_mut().find(|n| n.id == node.id) {
            let mut merged_refs = existing.evidence_refs.clone();
            for r in &node.evidence_refs {
                if !merged_refs.contains(r) {
                    merged_refs.push(r.clone());
                }
            }
            if merged_refs.len() > 24 {
                let excess = merged_refs.len() - 24;
                merged_refs.drain(..excess);
            }
            let updated = PersistedDagNode {
                id: existing.id.clone(),
                label: if node.label.trim().is_empty() {
                    existing.label.clone()
                } else {
                    node.label.clone()
                },
                role: node.role.clone(),
                status: node.status.clone(),
                model: node.model.clone().or_else(|| existing.model.clone()),
                detail: if node.detail.trim().is_empty() {
                    existing.detail.clone()
                } else {
                    node.detail.clone()
                },
                x: existing.x,
                y: existing.y,
                parent_id: node.parent_id.clone().or_else(|| existing.parent_id.clone()),
                edge_kind: node.edge_kind.clone().or_else(|| existing.edge_kind.clone()),
                hypothesis: node.hypothesis.clone().or_else(|| existing.hypothesis.clone()),
                observation: node.observation.clone().or_else(|| existing.observation.clone()),
                asset_kind: node.asset_kind.clone().or_else(|| existing.asset_kind.clone()),
                confidence: node.confidence.or(existing.confidence),
                evidence_refs: merged_refs,
                linked_thread_id: node
                    .linked_thread_id
                    .clone()
                    .or_else(|| existing.linked_thread_id.clone()),
                linked_finding_id: node
                    .linked_finding_id
                    .clone()
                    .or_else(|| existing.linked_finding_id.clone()),
                swarm_id: node.swarm_id.clone().or_else(|| existing.swarm_id.clone()),
                lane_id: node.lane_id.clone().or_else(|| existing.lane_id.clone()),
                updated_at: node.updated_at.clone(),
            };
            *existing = updated.clone();
            updated
        } else {
            if nodes.len() >= 256 {
                nodes.remove(0);
            }
            nodes.push(node.clone());
            node.clone()
        };
        save_dag_nodes_unlocked(&path, &nodes)?;
        merged
    };
    if let Some(tid) = thread_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(val) = serde_json::to_value(&merged) {
            push_pending_ui_event(tid, AutonomousUiNotification::SwarmNodeUpserted { node: val });
        }
    }
    Ok(())
}

/// Loads the workspace Dual-Graph JSON sidecar nodes for frontend/DB reconciliation.
pub fn load_workspace_dag_nodes(workspace_root: &str) -> Result<Vec<Value>, String> {
    if workspace_root.trim().is_empty() {
        return Ok(Vec::new());
    }
    let path = workspace_dag_file_path(workspace_root)?;
    let _guard = workspace_dag_lock()
        .lock()
        .map_err(|_| "Workspace DAG lock poisoned".to_string())?;
    let nodes = load_dag_nodes_unlocked(&path)?;
    Ok(nodes
        .into_iter()
        .filter_map(|n| serde_json::to_value(n).ok())
        .collect())
}

/// Synchronizes frontend/SQLite `intentNodes` back into `workspace_dag/{hash}.json` so manual
/// UI edits, node deletions, clears, and workspace bundle imports stay strictly consistent with
/// `format_dual_graph_summary` and `intent_dag_query` (eliminating Dual-Graph split-brain).
pub fn sync_workspace_dag_nodes(workspace_root: &str, nodes_json: &str) -> Result<usize, String> {
    sync_workspace_dag_nodes_with_seq(workspace_root, nodes_json, 0)
}

pub fn sync_workspace_dag_nodes_with_seq(
    workspace_root: &str,
    nodes_json: &str,
    sync_seq: u64,
) -> Result<usize, String> {
    if workspace_root.trim().is_empty() {
        return Ok(0);
    }
    if sync_seq > 0 {
        let ws_key = canonical_ws_key(workspace_root);
        let mut bus = match peer_stream_bus().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let last = bus.dag_sync_seq_by_workspace.get(&ws_key).copied().unwrap_or(0);
        if sync_seq < last {
            return Ok(0);
        }
        bus.dag_sync_seq_by_workspace.insert(ws_key, sync_seq);
    }
    let parsed: Vec<Value> = serde_json::from_str(nodes_json)
        .map_err(|e| format!("Invalid intent nodes JSON: {e}"))?;
    let mut sanitized: Vec<PersistedDagNode> = Vec::with_capacity(parsed.len().min(256));
    let mut seen_ids = std::collections::HashSet::new();
    let now = chrono::Utc::now().to_rfc3339();
    for item in parsed.into_iter().take(256) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96));
        let Some(id) = id else {
            continue;
        };
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let label = obj
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 120))
            .unwrap_or_else(|| id.clone());
        let role = match obj.get("role").and_then(Value::as_str).unwrap_or("worker") {
            r @ ("objective" | "planner" | "worker" | "asset" | "finding") => r.to_string(),
            _ => "worker".to_string(),
        };
        let status = match obj.get("status").and_then(Value::as_str).unwrap_or("active") {
            s @ ("active" | "completed" | "queued" | "blocked" | "refuted") => s.to_string(),
            _ => "active".to_string(),
        };
        let detail = obj
            .get("detail")
            .and_then(Value::as_str)
            .map(|s| safe_truncate_prefix(s.trim(), 320))
            .unwrap_or_default();
        let x = obj
            .get("x")
            .and_then(|v| v.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64))
            .unwrap_or(120)
            .clamp(-4000, 8000) as i32;
        let y = obj
            .get("y")
            .and_then(|v| v.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64))
            .unwrap_or(120)
            .clamp(-4000, 8000) as i32;
        let parent_id = obj
            .get("parentId")
            .or_else(|| obj.get("parent_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != id)
            .map(|s| safe_truncate_prefix(s, 96));
        let edge_kind = obj
            .get("edgeKind")
            .or_else(|| obj.get("edge_kind"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 32));
        let hypothesis = obj
            .get("hypothesis")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 260));
        let observation = obj
            .get("observation")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 260));
        let asset_kind = obj
            .get("assetKind")
            .or_else(|| obj.get("asset_kind"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 32));
        let confidence = obj
            .get("confidence")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .map(|v| v.clamp(0.0, 1.0));
        let evidence_refs = obj
            .get("evidenceRefs")
            .or_else(|| obj.get("evidence_refs"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .take(24)
                    .map(|s| safe_truncate_prefix(s, 160))
                    .collect()
            })
            .unwrap_or_default();
        let model = obj
            .get("model")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96));
        let linked_thread_id = obj
            .get("linkedThreadId")
            .or_else(|| obj.get("linked_thread_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96));
        let linked_finding_id = obj
            .get("linkedFindingId")
            .or_else(|| obj.get("linked_finding_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96));
        let swarm_id = obj
            .get("swarmId")
            .or_else(|| obj.get("swarm_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96));
        let lane_id = obj
            .get("laneId")
            .or_else(|| obj.get("lane_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe_truncate_prefix(s, 96));
        let updated_at = obj
            .get("updatedAt")
            .or_else(|| obj.get("updated_at"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| now.clone());
        sanitized.push(PersistedDagNode {
            id,
            label,
            role,
            status,
            model,
            detail,
            x,
            y,
            parent_id,
            edge_kind,
            hypothesis,
            observation,
            asset_kind,
            confidence,
            evidence_refs,
            linked_thread_id,
            linked_finding_id,
            swarm_id,
            lane_id,
            updated_at,
        });
    }
    let count = sanitized.len();
    let path = workspace_dag_file_path(workspace_root)?;
    let _guard = workspace_dag_lock()
        .lock()
        .map_err(|_| "Workspace DAG lock poisoned".to_string())?;
    save_dag_nodes_unlocked(&path, &sanitized)?;
    Ok(count)
}

/// Compact, compaction-proof Dual-Graph summary separating the **Assets Map** from the
/// **Exploration / Hypothesis / Findings Graph** (including `refuted` dead-ends so neither the
/// main loop nor Swarm workers repeat disproved paths). Returns `None` when empty (0 token tax).
pub(crate) fn format_dual_graph_summary(
    workspace_root: &str,
    quarantine_target_data: bool,
) -> Option<String> {
    let path = workspace_dag_file_path(workspace_root).ok()?;
    let nodes = {
        let _guard = workspace_dag_lock().lock().unwrap_or_else(|p| p.into_inner());
        load_dag_nodes_unlocked(&path).ok()?
    };
    if nodes.is_empty() {
        return None;
    }
    let assets: Vec<&PersistedDagNode> = nodes.iter().filter(|n| n.role == "asset").collect();
    let confirmed_findings: Vec<&PersistedDagNode> = nodes
        .iter()
        .filter(|n| n.role == "finding" && n.status != "refuted")
        .collect();
    let refuted_nodes: Vec<&PersistedDagNode> = nodes
        .iter()
        .filter(|n| n.role != "asset" && n.status == "refuted")
        .collect();
    let active_exploration: Vec<&PersistedDagNode> = nodes
        .iter()
        .filter(|n| n.role != "asset" && n.role != "finding" && n.status != "refuted")
        .collect();

    let format_exp_line = |e: &PersistedDagNode| -> String {
        let obs = e
            .observation
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|o| format!(" | obs: {}", safe_truncate_prefix(o, 70)))
            .unwrap_or_default();
        format!(
            "- [{}] {} ({}/{}){obs}",
            e.id,
            safe_truncate_prefix(&e.label, 58),
            e.role,
            e.status
        )
    };

    // Dedicated per-section budgets prioritizing confirmed findings & refuted dead-ends so
    // large recon asset maps can never crowd out verified vulnerabilities or disproved paths.
    let mut sections: Vec<String> = Vec::new();
    if !confirmed_findings.is_empty() {
        let lines: Vec<String> = confirmed_findings.iter().rev().take(8).map(|e| format_exp_line(e)).collect();
        let sec = format!(
            "Confirmed Findings ({} total):\n{}",
            confirmed_findings.len(),
            lines.join("\n")
        );
        sections.push(safe_truncate_prefix(&sec, 700));
    }
    if !refuted_nodes.is_empty() {
        let lines: Vec<String> = refuted_nodes.iter().rev().take(6).map(|e| format_exp_line(e)).collect();
        let sec = format!(
            "Refuted Dead-Ends — DO NOT RETRY ({} total):\n{}",
            refuted_nodes.len(),
            lines.join("\n")
        );
        sections.push(safe_truncate_prefix(&sec, 550));
    }
    if !active_exploration.is_empty() {
        let lines: Vec<String> = active_exploration.iter().rev().take(6).map(|e| format_exp_line(e)).collect();
        let sec = format!(
            "Active Exploration Intents ({} total):\n{}",
            active_exploration.len(),
            lines.join("\n")
        );
        sections.push(safe_truncate_prefix(&sec, 480));
    }
    if !assets.is_empty() {
        let mut lines = Vec::new();
        for a in assets.iter().rev().take(8) {
            let kind = a.asset_kind.as_deref().unwrap_or("asset");
            let det = if a.detail.is_empty() {
                String::new()
            } else {
                format!(" — {}", safe_truncate_prefix(&a.detail, 64))
            };
            lines.push(format!("- [{kind}] {}{det}", safe_truncate_prefix(&a.label, 58)));
        }
        let sec = format!("Assets Map ({} total):\n{}", assets.len(), lines.join("\n"));
        sections.push(safe_truncate_prefix(&sec, 650));
    }
    let joined = sections.join("\n\n");
    Some(wrap_quarantine("workspace_dual_graph", &joined, quarantine_target_data))
}

fn format_dag_node_line(n: &PersistedDagNode) -> String {
    let parent = n
        .parent_id
        .as_deref()
        .map(|p| {
            let ek = n.edge_kind.as_deref().unwrap_or("yields");
            format!(" <-[{ek}]- {p}")
        })
        .unwrap_or_default();
    let kind_sfx = n
        .asset_kind
        .as_deref()
        .map(|k| format!("/{k}"))
        .unwrap_or_default();
    let conf = n
        .confidence
        .map(|c| format!(" conf={c:.2}"))
        .unwrap_or_default();
    let hyp = n
        .hypothesis
        .as_deref()
        .map(|h| format!("\n  hypothesis: {h}"))
        .unwrap_or_default();
    let obs = n
        .observation
        .as_deref()
        .map(|o| format!("\n  observation: {o}"))
        .unwrap_or_default();
    let refs = if n.evidence_refs.is_empty() {
        String::new()
    } else {
        format!("\n  evidence: [{}]", n.evidence_refs.join(", "))
    };
    format!(
        "- [{}] {} ({}{kind_sfx}/{}{conf}){parent}: {}{hyp}{obs}{refs}",
        n.id, n.label, n.role, n.status, n.detail
    )
}

fn exec_intent_dag_query(
    args: &Value,
    workspace_root: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let graph_filter = args
        .get("graph")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "both".to_string());
    let node_id = args
        .get("node_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let status_filter = args
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let role_filter = args
        .get("role")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(40)
        .clamp(1, 120) as usize;

    let path = match workspace_dag_file_path(workspace_root) {
        Ok(p) => p,
        Err(e) => return err_local(e, started),
    };
    let nodes = {
        let _guard = workspace_dag_lock().lock().unwrap_or_else(|p| p.into_inner());
        load_dag_nodes_unlocked(&path).unwrap_or_default()
    };
    let filtered: Vec<&PersistedDagNode> = nodes
        .iter()
        .filter(|n| {
            if graph_filter == "assets" && n.role != "asset" {
                return false;
            }
            if graph_filter == "exploration" && n.role == "asset" {
                return false;
            }
            if let Some(id) = node_id {
                if n.id != id {
                    return false;
                }
            }
            if let Some(ref st) = status_filter {
                if n.status != *st {
                    return false;
                }
            }
            if let Some(ref rl) = role_filter {
                if n.role != *rl {
                    return false;
                }
            }
            true
        })
        .take(limit)
        .collect();
    if filtered.is_empty() {
        return ok_local_or_scope(
            "local",
            format!("0 matching Dual-Graph nodes ({} total)", nodes.len()),
            "No Dual-Graph nodes match the query yet. Use `intent_dag_upsert_node` to record assets, hypotheses, refuted dead-ends, and findings.".into(),
            started,
        );
    }
    let asset_lines: Vec<String> = filtered
        .iter()
        .filter(|n| n.role == "asset")
        .map(|n| format_dag_node_line(n))
        .collect();
    let exp_lines: Vec<String> = filtered
        .iter()
        .filter(|n| n.role != "asset")
        .map(|n| format_dag_node_line(n))
        .collect();
    let mut parts = Vec::new();
    if !asset_lines.is_empty() {
        parts.push(format!("## Assets Map ({})\n{}", asset_lines.len(), asset_lines.join("\n")));
    }
    if !exp_lines.is_empty() {
        parts.push(format!(
            "## Exploration & Findings Graph ({})\n{}",
            exp_lines.len(),
            exp_lines.join("\n")
        ));
    }
    let body = format!(
        "Dual-Graph ({} shown / {} total):\n{}",
        filtered.len(),
        nodes.len(),
        parts.join("\n\n")
    );
    ok_local_or_scope(
        "local",
        format!("Queried {} Dual-Graph node(s)", filtered.len()),
        wrap_quarantine("intent_dag_query", &body, quarantine_target_data),
        started,
    )
}

fn exec_intent_dag_upsert_node(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    started: Instant,
) -> ToolExecutionResult {
    let label = args
        .get("label")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if label.is_empty() {
        return err_local("intent_dag_upsert_node requires a non-empty 'label'".into(), started);
    }
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 64))
        .unwrap_or_else(|| format!("dag-{}", &Uuid::new_v4().to_string()[..8]));
    let role = match args
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("worker")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "objective" => "objective",
        "planner" | "synthesizer" => "planner",
        "asset" | "surface" => "asset",
        "finding" => "finding",
        _ => "worker",
    };
    let status = match args
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("active")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "queued" => "queued",
        "completed" | "done" | "confirmed" | "verified" => "completed",
        "blocked" => "blocked",
        "refuted" | "disproved" | "dead_end" | "false_positive" => "refuted",
        _ => "active",
    };
    let detail = args
        .get("detail")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(|s| safe_truncate_prefix(s, 220))
        .unwrap_or_default();
    let parent_id = args
        .get("parent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 64));
    let edge_kind = args
        .get("edge_kind")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            matches!(
                s.as_str(),
                "spawns"
                    | "yields"
                    | "derived_from"
                    | "proves"
                    | "refutes"
                    | "delegates"
                    | "discovers"
                    | "confirms"
                    | "feeds"
                    | "depends"
            )
        });
    let hypothesis = args
        .get("hypothesis")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 280));
    let observation = args
        .get("observation")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 320));
    let asset_kind = args
        .get("asset_kind")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            matches!(
                s.as_str(),
                "host" | "service" | "endpoint" | "auth_role" | "parameter" | "contract"
            )
        });
    let confidence = args
        .get("confidence")
        .and_then(Value::as_f64)
        .filter(|c| c.is_finite())
        .map(|c| c.clamp(0.0, 1.0));
    let evidence_refs: Vec<String> = args
        .get("evidence_refs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .take(16)
                .map(|s| safe_truncate_prefix(s.trim(), 160))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    static DAG_SLOT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let slot = DAG_SLOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let col = (slot % 3) as i32;
    let row = ((slot / 3) % 6) as i32;
    let clean_label = safe_truncate_prefix(label, 84);
    let explicit_role = args
        .get("role")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let linked_finding_id = args
        .get("linked_finding_id")
        .or_else(|| args.get("linkedFindingId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 96));
    let persisted = PersistedDagNode {
        id: id.clone(),
        label: clean_label.clone(),
        role: role.to_string(),
        status: status.to_string(),
        model: None,
        detail: detail.clone(),
        x: 96 + col * 240,
        y: 120 + row * 124,
        parent_id: parent_id.clone(),
        edge_kind: edge_kind.clone(),
        hypothesis: hypothesis.clone(),
        observation: observation.clone(),
        asset_kind: asset_kind.clone(),
        confidence,
        evidence_refs: evidence_refs.clone(),
        linked_thread_id: Some(safe_truncate_prefix(thread_id.trim(), 96)),
        linked_finding_id,
        swarm_id: None,
        lane_id: None,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    let merged_node = match persist_dag_node(workspace_root, &persisted, explicit_role.is_none()) {
        Ok(n) => n,
        Err(e) => return err_local(format!("Failed persisting intent DAG node: {e}"), started),
    };
    let node_val = serde_json::to_value(&merged_node).unwrap_or_else(|_| {
        json!({
            "id": merged_node.id,
            "label": merged_node.label,
            "role": merged_node.role,
            "status": merged_node.status,
            "detail": merged_node.detail,
            "x": merged_node.x,
            "y": merged_node.y,
            "parentId": merged_node.parent_id,
        })
    });
    push_pending_ui_event(
        thread_id,
        AutonomousUiNotification::SwarmNodeUpserted {
            node: node_val.clone(),
        },
    );
    ok_local_or_scope(
        "local",
        format!("Updated DAG node '{}' ({status})", safe_truncate_prefix(label, 52)),
        serde_json::to_string_pretty(&node_val).unwrap_or_default(),
        started,
    )
}

async fn exec_audit_surface_radar(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let rel_sub = args
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let cat_filter = args
        .get("category")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let include_tests = args.get("include_tests").and_then(Value::as_bool).unwrap_or(false);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(80)
        .clamp(1, 200) as usize;
    let ws_root = workspace_root.to_string();
    let thread_id_owned = thread_id.to_string();

    tokio::task::spawn_blocking(move || {
        let target_dir = match resolve_confined_workspace_path(&ws_root, &rel_sub) {
            Ok(p) => p,
            Err(reason) => return blocked_with_scope("local", reason, started),
        };
        let categories: &[(&str, &str)] = &[
            (
                "entrypoints",
                r"#\[tauri::command\]|\b(?:router|app)\.(?:get|post|put|delete|patch|use|ws)\s*\(|@(?:app|router|bp)\.(?:route|get|post|put|delete|patch|websocket)\b|@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping)\b|\b(?:http\.HandleFunc|gin\.Default|r\.(?:GET|POST|PUT|DELETE)|export\s+async\s+function\s+(?:GET|POST|PUT|DELETE|PATCH))\b|\baxum::routing::(?:get|post|put|delete)\b",
            ),
            (
                "command-exec",
                r"\b(?:Command::new|child_process|execSync|execFile|spawnSync|os\.system|subprocess\.(?:Popen|run|call)|exec\.Command|Runtime\.getRuntime\(\)\.exec)\b",
            ),
            (
                "sql-query",
                r"\b(?:rusqlite|sqlx::query|SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|prisma\.\$queryRaw|knex\.raw|sequelize\.query)\b",
            ),
            (
                "deser-eval",
                r"\b(?:eval\s*\(|new\s+Function\s*\(|pickle\.loads|yaml\.(?:load|unsafe_load)|serde_yaml::from_|unserialize\s*\(|ObjectInputStream|BinaryFormatter)\b",
            ),
            (
                "fs-path",
                r"\b(?:fs::(?:write|remove_file|remove_dir_all|rename|OpenOptions)|fs\.(?:writeFile|unlink|rmSync|createWriteStream)|os\.OpenFile|send_file|sendFile)\b",
            ),
            (
                "outbound-http",
                r"\b(?:reqwest::Client|fetch\s*\(|axios\.(?:get|post|request)|requests\.(?:get|post|request)|http\.NewRequest|urllib\.request\.urlopen)\b",
            ),
            (
                "unsafe-dom",
                r"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|v-html|\{\{\{)\b",
            ),
            (
                "auth-session",
                r"\b(?:jwt\.(?:decode|verify)|jsonwebtoken|verify_signature|set_cookie|Set-Cookie|session\[|req\.user|allow_anonymous|skip_auth|bypass_auth)\b",
            ),
            (
                "crypto-random",
                r"\b(?:Math\.random|md5|sha1|AES/ECB|DES|RC4|InsecureSkipVerify|danger_accept_invalid_certs|verify\s*=\s*False|rejectUnauthorized\s*:\s*false)\b",
            ),
            (
                "template-xxe",
                r"\b(?:render_template_string|Template\s*\(|ejs\.render|pug\.render|DocumentBuilderFactory|xml\.etree|lxml\.etree|__proto__|constructor\.prototype)\b",
            ),
            (
                "web3-svm",
                r"\b(?:AccountInfo|UncheckedAccount|remaining_accounts|invoke_signed|invoke\s*\(|CpiContext|try_borrow_mut_lamports|sub_lamports|init_if_needed|create_program_address|find_program_address|solana_program|anchor_lang|pinocchio|core::mem::transmute)\b",
            ),
            (
                "web3-evm-econ",
                r"\b(?:delegatecall|selfdestruct|tx\.origin|abi\.encodePacked|latestRoundData|getReserves|flashLoan|ERC4626|totalAssets|convertToShares|safeTransferFrom|transferFrom|permit\s*\(|ecrecover|assembly\s*\{)\b",
            ),
        ];

        let exclude = if include_tests {
            None
        } else {
            Some("*.test.*,*.spec.*,**/__tests__/**,**/tests/**".to_string())
        };

        let mut lines: Vec<String> = Vec::new();
        let mut ui_batches: Vec<Value> = Vec::new();
        let mut total_hits = 0usize;
        for (cat_id, pat) in categories {
            if let Some(ref want) = cat_filter {
                if want != cat_id {
                    continue;
                }
            }
            let per_cat_cap = (limit / 2).clamp(12, 80);
            let q = SearchQuery {
                root_path: target_dir.clone(),
                pattern: (*pat).to_string(),
                is_regex: true,
                case_sensitive: false,
                max_results: Some(per_cat_cap),
                include_glob: None,
                exclude_glob: exclude.clone(),
                whole_word: false,
            };
            let mut cat_matches: Vec<Value> = Vec::new();
            if let Ok(matches) = search::search_workspace(&q) {
                for m in matches {
                    let trimmed = m.line_preview.trim_start();
                    if trimmed.starts_with("//")
                        || (trimmed.starts_with('#') && !trimmed.starts_with("#["))
                        || trimmed.starts_with("/*")
                        || trimmed == "*"
                        || trimmed.starts_with("* ")
                        || trimmed.starts_with("*/")
                    {
                        continue;
                    }
                    total_hits += 1;
                    if cat_matches.len() < per_cat_cap {
                        if let Ok(mv) = serde_json::to_value(&m) {
                            cat_matches.push(mv);
                        }
                    }
                    if lines.len() < limit {
                        let norm_ws = normalize_path_for_compare(
                            &std::fs::canonicalize(&ws_root).unwrap_or_else(|_| PathBuf::from(&ws_root)),
                        );
                        let norm_file = normalize_path_for_compare(Path::new(&m.file_path));
                        let ws_rel = abliterated_platform::strip_prefix_platform(&norm_file, &norm_ws)
                            .map(|p| p.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_else(|| m.file_path.replace('\\', "/"));
                        lines.push(format!(
                            "[{}] {}:{} — {}",
                            cat_id,
                            ws_rel,
                            m.line_number,
                            safe_truncate_prefix(trimmed, 160)
                        ));
                    }
                }
            }
            ui_batches.push(json!({
                "categoryId": cat_id,
                "matches": cat_matches,
            }));
        }

        push_pending_ui_event(
            &thread_id_owned,
            AutonomousUiNotification::AuditSurfaceRadarUpdated {
                batches: Value::Array(ui_batches),
            },
        );

        let summary = format!("Attack-Surface Radar mapped {} sink/entrypoint location(s)", lines.len());
        let body = if lines.is_empty() {
            "No matching attack-surface entrypoints or dangerous sinks found in target scope.".to_string()
        } else {
            format!(
                "Mapped {} location(s) (showing {}):\n{}",
                total_hits,
                lines.len(),
                lines.join("\n")
            )
        };
        let safe = wrap_quarantine("audit_surface_radar", &body, quarantine_target_data);
        ok_local_or_scope("local", summary, safe, started)
    })
    .await
    .unwrap_or_else(|e| err_local(format!("audit_surface_radar task failed: {e}"), started))
}

async fn exec_http_security_audit(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    scope_rules: &[ScopeRule],
    quarantine_target_data: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> ToolExecutionResult {
    let has_allow_rule = scope_rules.iter().any(|r| r.enabled && r.mode == "allow");
    if extras.mandatory_scope_attestation && !has_allow_rule {
        return blocked_with_scope(
            "out-of-scope",
            "BLOCKED: Mandatory RoE Scope Attestation is enabled — add an enabled ALLOW rule before auditing HTTP endpoints.".into(),
            started,
        );
    }
    let url = args.get("url").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let method = args
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .trim()
        .to_uppercase();
    let check_cors = args.get("check_cors").and_then(Value::as_bool).unwrap_or(true);

    let pre_scope =
        evaluate_scope_with_policy(&url, scope_rules, extras.mandatory_scope_attestation);
    if !pre_scope.allowed {
        return blocked_with_scope(
            "out-of-scope",
            format!("BLOCKED {} {} — {}", method, url, pre_scope.reason),
            started,
        );
    }

    enforce_http_rate_limit(extras.max_agent_rps).await;
    let mut headers = HashMap::new();
    if let Some(obj) = args.get("headers").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(vs) = v.as_str() {
                headers.insert(k.clone(), vs.to_string());
            }
        }
    }
    let session_name = args
        .get("session_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if let Some(ref sname) = session_name {
        let _ = crate::tools::apply_http_session_jar(workspace_root, thread_id, sname, &url, &mut headers);
    }
    let caller_origin = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
        .map(|(_, v)| v.trim().to_string());

    let use_proxy_pool = args
        .get("use_proxy_pool")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let audit_req_headers = headers.clone();
    let insecure_tls = args
        .get("insecure_tls")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Keep the baseline request clean (without injecting a synthetic Origin) so servers that
    // reject unknown Origin with 403 do not distort HSTS/CSP/cookie/cache baseline findings.
    let resp = send_repeater_request_with_pool(
        RepeaterRequest {
            method: method.clone(),
            url: url.clone(),
            headers,
            body: None,
            enforce_scope: true,
            scope_rules: scope_rules.to_vec(),
            mandatory_scope_attestation: extras.mandatory_scope_attestation,
            insecure_tls,
            timeout_secs: None,
            ..Default::default()
        },
        use_proxy_pool,
    )
    .await;

    if resp.blocked_by_scope {
        return blocked_with_scope(
            "out-of-scope",
            format!("BLOCKED {} {} — {}", method, url, resp.scope_reason),
            started,
        );
    }
    if !resp.ok {
        let err_detail = resp
            .error
            .unwrap_or_else(|| "Target unreachable or returned transport error.".into());
        return ToolExecutionResult {
            ok: false,
            blocked: false,
            scope_status: "in-scope".into(),
            summary: format!("HTTP security audit failed for {}: {}", url, err_detail),
            output: format!(
                "HTTP security audit failed for {method} {url}: {err_detail}{}",
                resp.via_proxy
                    .as_deref()
                    .map(|p| format!(" (via {p})"))
                    .unwrap_or_default()
            ),
            duration_ms: started.elapsed().as_millis() as u64,
            checkpoint_id: None,
            file_path: None,
        };
    }
    if let Some(ref sname) = session_name {
        crate::tools::record_http_session_jar(workspace_root, thread_id, sname, &url, &audit_req_headers, &resp.headers);
    }

    let get_hdr = |want: &str| -> Option<&str> {
        resp.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(want))
            .map(|(_, v)| v.as_str())
    };

    let mut risks: Vec<String> = Vec::new();
    let mut controls_ok: Vec<String> = Vec::new();

    let content_type_lower = get_hdr("content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_html_response = content_type_lower.contains("text/html")
        || content_type_lower.contains("application/xhtml+xml")
        || (content_type_lower.is_empty()
            && resp
                .body
                .trim_start()
                .chars()
                .take(32)
                .collect::<String>()
                .to_ascii_lowercase()
                .starts_with("<"));

    if url.to_ascii_lowercase().starts_with("https://") {
        let hsts_max_age = get_hdr("strict-transport-security").and_then(|v| {
            v.split(';').find_map(|part| {
                let t = part.trim();
                let lower = t.to_ascii_lowercase();
                lower
                    .strip_prefix("max-age=")
                    .and_then(|num| num.trim().trim_matches('"').parse::<u64>().ok())
            })
        });
        match (get_hdr("strict-transport-security"), hsts_max_age) {
            (Some(v), Some(age)) if age > 0 => controls_ok.push(format!("HSTS present ({v})")),
            (Some(v), Some(0)) => {
                risks.push(format!("[MEDIUM] Strict-Transport-Security disabled via max-age=0 ({v})"))
            }
            (Some(v), None) => {
                risks.push(format!("[MEDIUM] Malformed Strict-Transport-Security header without valid max-age ({v})"))
            }
            _ => risks.push("[MEDIUM] Missing Strict-Transport-Security (HSTS) on HTTPS endpoint".into()),
        }
    }

    let csp_hdr = get_hdr("content-security-policy");
    match csp_hdr {
        Some(csp) => {
            let lower = csp.to_ascii_lowercase();
            if lower.contains("'unsafe-eval'") || lower.contains("'unsafe-inline'") {
                risks.push(format!(
                    "[MEDIUM] Content-Security-Policy permits unsafe-inline/unsafe-eval: {}",
                    safe_truncate_prefix(csp, 140)
                ));
            } else {
                controls_ok.push("CSP header present without unsafe-inline/eval".into());
            }
        }
        None if is_html_response => risks.push("[LOW] Missing Content-Security-Policy header on HTML response".into()),
        None => {}
    }

    match get_hdr("x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => controls_ok.push("X-Content-Type-Options: nosniff".into()),
        _ => risks.push("[LOW] Missing X-Content-Type-Options: nosniff".into()),
    }

    let xfo_valid = get_hdr("x-frame-options").is_some_and(|v| {
        let up = v.trim().to_ascii_uppercase();
        up == "DENY" || up == "SAMEORIGIN"
    });
    let xfo_weak = get_hdr("x-frame-options").is_some_and(|v| {
        let up = v.trim().to_ascii_uppercase();
        up == "ALLOWALL" || (!up.is_empty() && up != "DENY" && up != "SAMEORIGIN")
    });
    let csp_frame_ancestors_directive = csp_hdr.and_then(|c| {
        c.split(';').find_map(|d| {
            let trimmed = d.trim();
            trimmed
                .to_ascii_lowercase()
                .strip_prefix("frame-ancestors")
                .map(|rest| rest.trim().to_string())
        })
    });
    let csp_frame_wildcard = csp_frame_ancestors_directive
        .as_deref()
        .is_some_and(|vals| vals.split_whitespace().any(|tok| tok == "*" || tok == "http:" || tok == "https:"));
    let csp_frame_valid = csp_frame_ancestors_directive.is_some() && !csp_frame_wildcard;
    if csp_frame_wildcard {
        risks.push("[MEDIUM] CSP frame-ancestors allows wildcard/unrestricted framing".into());
    } else if xfo_weak && !csp_frame_valid {
        risks.push(format!(
            "[MEDIUM] Weak or non-standard X-Frame-Options header ({})",
            get_hdr("x-frame-options").unwrap_or("")
        ));
    } else if xfo_valid || csp_frame_valid {
        controls_ok.push("Clickjacking frame guard present".into());
    } else if is_html_response {
        risks.push("[LOW] Missing X-Frame-Options (DENY/SAMEORIGIN) or CSP frame-ancestors on HTML response".into());
    }

    match get_hdr("referrer-policy") {
        Some(rp) if !rp.trim().is_empty() => {
            if rp.to_ascii_lowercase().contains("unsafe-url") {
                risks.push(format!("[LOW] Weak Referrer-Policy ({rp}) leaks full URLs"));
            } else {
                controls_ok.push(format!("Referrer-Policy present ({rp})"));
            }
        }
        _ if is_html_response => risks.push("[INFO] Missing Referrer-Policy header".into()),
        _ => {}
    }

    let is_authed_req = audit_req_headers.keys().any(|k| {
        k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("cookie")
            || k.eq_ignore_ascii_case("x-api-key")
    });
    if is_authed_req {
        let cc = get_hdr("cache-control").unwrap_or("").to_ascii_lowercase();
        if !cc.contains("no-store") && !cc.contains("private") {
            risks.push("[LOW] Authenticated response missing Cache-Control: no-store or private".into());
        } else {
            controls_ok.push(format!("Authenticated Cache-Control set ({})", get_hdr("cache-control").unwrap_or("")));
        }
    }

    if let Some(acao) = get_hdr("access-control-allow-origin") {
        let acac = get_hdr("access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let trimmed_acao = acao.trim();
        if let Some(ref origin) = caller_origin {
            if trimmed_acao.eq_ignore_ascii_case(origin) && acac {
                risks.push(format!(
                    "[CRITICAL] Arbitrary CORS Origin '{origin}' reflected with Access-Control-Allow-Credentials: true"
                ));
            } else if trimmed_acao.eq_ignore_ascii_case(origin) {
                risks.push(format!(
                    "[HIGH] Arbitrary untrusted CORS Origin '{origin}' reflected in Access-Control-Allow-Origin"
                ));
            }
        }
        if trimmed_acao == "*" && acac {
            risks.push("[HIGH] Misconfigured wildcard Access-Control-Allow-Origin with Credentials: true".into());
        }
    }
    if check_cors {
        // Run separate CORS probes (arbitrary Origin, null, suffix/subdomain bypass) PLUS an
        // explicit OPTIONS preflight probe without polluting the baseline HSTS/CSP/cookie request!
        let cors_probe_method = if matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            method.clone()
        } else {
            "OPTIONS".to_string()
        };
        let mut cors_probes: Vec<(&str, String, &str)> = vec![
            ("arbitrary-origin", "https://cors-audit.invalid".to_string(), cors_probe_method.as_str()),
            ("null", "null".to_string(), cors_probe_method.as_str()),
            ("options-preflight", "https://cors-audit.invalid".to_string(), "OPTIONS"),
        ];
        if let Ok(parsed_u) = url::Url::parse(&url) {
            if let Some(host) = parsed_u.host_str() {
                if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
                    cors_probes.push(("prefix-suffix", format!("https://{host}.evil.invalid"), cors_probe_method.as_str()));
                    cors_probes.push(("subdomain", format!("https://evil.{host}"), cors_probe_method.as_str()));
                }
            }
        }
        for (probe_label, probe_origin, probe_method) in cors_probes {
            enforce_http_rate_limit(extras.max_agent_rps).await;
            let mut probe_headers = audit_req_headers.clone();
            probe_headers.retain(|k, _| !k.eq_ignore_ascii_case("origin"));
            probe_headers.insert("Origin".into(), probe_origin.clone());
            if probe_method == "OPTIONS" {
                probe_headers.insert(
                    "Access-Control-Request-Method".into(),
                    if method == "OPTIONS" { "POST".into() } else { method.clone() },
                );
                probe_headers.insert(
                    "Access-Control-Request-Headers".into(),
                    "authorization, content-type".into(),
                );
            }
            let probe_resp = send_repeater_request_with_pool(
                RepeaterRequest {
                    method: probe_method.to_string(),
                    url: url.clone(),
                    headers: probe_headers,
                    body: None,
                    enforce_scope: true,
                    scope_rules: scope_rules.to_vec(),
                    mandatory_scope_attestation: extras.mandatory_scope_attestation,
                    insecure_tls,
                    timeout_secs: Some(10),
                    ..Default::default()
                },
                use_proxy_pool,
            )
            .await;
            if probe_resp.ok {
                let p_acao = probe_resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
                    .map(|(_, v)| v.trim());
                let p_acac = probe_resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-credentials"))
                    .is_some_and(|(_, v)| v.eq_ignore_ascii_case("true"));
                if p_acao.is_some_and(|a| a.eq_ignore_ascii_case(&probe_origin)) {
                    if p_acac {
                        risks.push(format!(
                            "[CRITICAL] CORS ({probe_method}) reflects Origin '{probe_origin}' ({probe_label}) with Access-Control-Allow-Credentials: true"
                        ));
                    } else {
                        risks.push(format!(
                            "[HIGH] CORS ({probe_method}) reflects Origin '{probe_origin}' ({probe_label}) in Access-Control-Allow-Origin"
                        ));
                    }
                }
            }
        }
    }

    if let Some(raw_cookies) = get_hdr("set-cookie") {
        let is_https = url.to_ascii_lowercase().starts_with("https://");
        for cookie_line in raw_cookies.lines() {
            let trimmed_cookie = cookie_line.trim();
            if trimmed_cookie.is_empty() {
                continue;
            }
            let mut parts = trimmed_cookie.split(';');
            let first_pair = parts.next().unwrap_or("").trim();
            let (cookie_name, cookie_val) = first_pair
                .split_once('=')
                .map(|(n, v)| (n.trim(), v.trim()))
                .unwrap_or(("(unnamed)", ""));
            let cookie_name = if cookie_name.is_empty() { "(unnamed)" } else { cookie_name };
            let attrs: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
            let is_deletion = cookie_val.is_empty()
                || attrs.iter().any(|a| {
                    a.strip_prefix("max-age=")
                        .and_then(|v| v.trim().parse::<i64>().ok())
                        .is_some_and(|secs| secs <= 0)
                        || (a.starts_with("expires=") && a.contains("1970"))
                });
            if is_deletion {
                continue;
            }
            let has_httponly = attrs.iter().any(|a| a == "httponly");
            let has_secure = attrs.iter().any(|a| a == "secure");
            let has_samesite = attrs.iter().any(|a| a.starts_with("samesite="));
            if !has_httponly {
                risks.push(format!("[MEDIUM] Set-Cookie '{cookie_name}' missing HttpOnly attribute"));
            }
            if is_https && !has_secure {
                risks.push(format!("[MEDIUM] Set-Cookie '{cookie_name}' missing Secure attribute over HTTPS"));
            }
            if !has_samesite {
                risks.push(format!("[LOW] Set-Cookie '{cookie_name}' missing SameSite attribute"));
            }
        }
    }

    for leak_hdr in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(val) = get_hdr(leak_hdr) {
            if val.chars().any(|c| c.is_ascii_digit()) {
                risks.push(format!("[INFO] Version disclosure in '{leak_hdr}': {val}"));
            }
        }
    }

    let via_tag = resp
        .via_proxy
        .as_deref()
        .map(|p| format!(" via {p}"))
        .unwrap_or_default();
    let record = build_captured_http_record(
        workspace_root,
        &method,
        &url,
        &audit_req_headers,
        "",
        &resp,
        &["agent", "http-audit"],
    );
    record_agent_http_capture_for_thread(workspace_root, Some(thread_id), &record);
    push_pending_ui_event(
        thread_id,
        AutonomousUiNotification::HttpExchangeRecorded { record },
    );
    let summary = format!(
        "HTTP security audit {} {} -> {} ({} risk(s), {} control(s) verified{})",
        method,
        url,
        resp.status,
        risks.len(),
        controls_ok.len(),
        via_tag
    );
    let report = format!(
        "Target: {} {}\nStatus: {} ({}ms, {} bytes{})\n\nIdentified Posture Risks ({}):\n{}\n\nVerified Controls ({}):\n{}\n\nResponse Headers:\n{}\n\nBody Preview:\n{}",
        method,
        url,
        resp.status,
        resp.duration_ms,
        resp.size_bytes,
        via_tag,
        risks.len(),
        if risks.is_empty() { "- None detected".to_string() } else { risks.join("\n") },
        controls_ok.len(),
        if controls_ok.is_empty() { "- None".to_string() } else { controls_ok.join("\n") },
        serde_json::to_string_pretty(&resp.headers).unwrap_or_default(),
        safe_truncate_prefix(&resp.body, 1200)
    );
    let safe = wrap_quarantine(&url, &report, quarantine_target_data);
    ok_local_or_scope("in-scope", summary, safe, started)
}

async fn exec_proxy_query_traffic(
    args: &Value,
    workspace_root: &str,
    quarantine_target_data: bool,
    db: Option<Arc<Database>>,
    started: Instant,
) -> ToolExecutionResult {
    let httpql = args
        .get("httpql")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(25)
        .clamp(1, 100) as usize;
    let include_bodies = args.get("include_bodies").and_then(Value::as_bool).unwrap_or(false);
    let include_headers = args.get("include_headers").and_then(Value::as_bool).unwrap_or(false);
    let raw_root = workspace_root.to_string();

    tokio::task::spawn_blocking(move || {
        let confined_root = match resolve_confined_workspace_path(&raw_root, "") {
            Ok(p) => p,
            Err(reason) => return blocked_with_scope("local", reason, started),
        };
        // 1. Live in-process workspace-scoped capture ring FIRST (zero lag vs SQLite flush, zero cross-workspace leak!)
        // Redact sensitive session headers/cookies/query params before handing captured traffic to an LLM tool.
        let mut records: Vec<Value> = abliterated_security::proxy::recent_live_proxy_captures_for_workspace(Some(&confined_root), 200)
            .into_iter()
            .map(abliterated_security::proxy::redact_captured_http_record)
            .filter_map(|r| serde_json::to_value(r).ok())
            .collect();
        let mut seen_ids: std::collections::HashSet<String> = records
            .iter()
            .filter_map(|v| v.get("id").and_then(Value::as_str).map(String::from))
            .collect();
        // 2. Merge persisted SQLite workspace httpRecords (deduplicated by id)
        if let Some(database) = db {
            let snap_opt = match database.load_workspace_snapshot(&confined_root) {
                Ok(Some(s)) => Some(s),
                Ok(None) if raw_root != confined_root => {
                    database.load_workspace_snapshot(&raw_root).ok().flatten()
                }
                _ => None,
            };
            if let Some(snap) = snap_opt {
                let saved: Vec<Value> =
                    serde_json::from_str(&snap.http_records_json).unwrap_or_default();
                for rec in saved {
                    let id = rec
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if id.is_empty() || seen_ids.insert(id) {
                        records.push(rec);
                    }
                }
            }
        }
        if records.is_empty() {
            return ok_local_or_scope(
                "local",
                "0 captured HTTP proxy records".into(),
                "No captured HTTP proxy records recorded in live proxy buffer or workspace SQLite yet.".into(),
                started,
            );
        }
        let stringify_headers = |val: Option<&Value>| -> String {
            match val {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Object(map)) => map
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or("")))
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            }
        };
        let mut matched: Vec<String> = Vec::new();
        for rec in &records {
            let summary_rec = HttpRecordSummary {
                id: rec.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
                method: rec.get("method").and_then(Value::as_str).unwrap_or("GET").to_string(),
                host: rec.get("host").and_then(Value::as_str).unwrap_or("").to_string(),
                path: rec.get("path").and_then(Value::as_str).unwrap_or("/").to_string(),
                status: rec.get("status").and_then(Value::as_u64).unwrap_or(0) as u16,
                length: rec.get("length").and_then(Value::as_u64).unwrap_or(0) as usize,
                duration_ms: rec.get("durationMs").and_then(Value::as_u64).unwrap_or(0),
                tags: rec
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default(),
                req_headers: stringify_headers(
                    rec.get("requestHeaders").or_else(|| rec.get("reqHeaders")),
                ),
                res_headers: stringify_headers(
                    rec.get("responseHeaders").or_else(|| rec.get("resHeaders")),
                ),
                req_body: rec
                    .get("requestBody")
                    .or_else(|| rec.get("reqBody"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                res_body: rec
                    .get("responseBody")
                    .or_else(|| rec.get("resBody"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            };
            if !matches_httpql(&summary_rec, &httpql) {
                continue;
            }
            let mut row = format!(
                "{} | {} {}{} -> {} ({}B, {}ms) tags={:?}",
                summary_rec.id,
                summary_rec.method,
                summary_rec.host,
                summary_rec.path,
                summary_rec.status,
                summary_rec.length,
                summary_rec.duration_ms,
                summary_rec.tags
            );
            if include_headers {
                if !summary_rec.req_headers.is_empty() {
                    row.push_str(&format!(
                        "\n  reqHeaders: {}",
                        safe_truncate_prefix(&summary_rec.req_headers, 400)
                    ));
                }
                if !summary_rec.res_headers.is_empty() {
                    row.push_str(&format!(
                        "\n  resHeaders: {}",
                        safe_truncate_prefix(&summary_rec.res_headers, 400)
                    ));
                }
            }
            if include_bodies {
                if !summary_rec.req_body.is_empty() {
                    row.push_str(&format!(
                        "\n  reqBody: {}",
                        safe_truncate_prefix(&summary_rec.req_body, 500)
                    ));
                }
                if !summary_rec.res_body.is_empty() {
                    row.push_str(&format!(
                        "\n  resBody: {}",
                        safe_truncate_prefix(&summary_rec.res_body, 700)
                    ));
                }
            }
            matched.push(row);
            if matched.len() >= limit {
                break;
            }
        }
        let sum = format!(
            "Matched {} of {} captured HTTP record(s)",
            matched.len(),
            records.len()
        );
        let body = if matched.is_empty() {
            format!("{sum}\nNo proxy traffic matched HTTPQL query '{httpql}'.")
        } else {
            format!("{sum}\n{}", matched.join("\n"))
        };
        let safe = wrap_quarantine("proxy_query_traffic", &body, quarantine_target_data);
        ok_local_or_scope("local", sum, safe, started)
    })
    .await
    .unwrap_or_else(|e| err_local(format!("proxy_query_traffic failed: {e}"), started))
}

async fn exec_engagement_upsert_finding(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    db: Option<Arc<Database>>,
    started: Instant,
) -> ToolExecutionResult {
    let Some(database) = db else {
        return err_local("Local SQLite engagement database is unavailable".into(), started);
    };
    let title = args
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if title.is_empty() {
        return err_local("engagement_upsert_finding requires a non-empty 'title'".into(), started);
    }
    let severity = match args
        .get("severity")
        .and_then(Value::as_str)
        .unwrap_or("medium")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        "info" => "info",
        other => {
            return err_local(
                format!("Invalid severity '{other}' — expected critical | high | medium | low | info"),
                started,
            )
        }
    };
    let poc = args
        .get("poc")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 6000))
        .unwrap_or_default();
    let poc_command = args
        .get("poc_command")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 2000))
        .filter(|s| !s.is_empty());
    let cwe = args
        .get("cwe")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 48))
        .filter(|s| !s.is_empty());
    let checkpoint_id = args
        .get("checkpoint_id")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 80))
        .filter(|s| !s.is_empty());
    let evidence_http_ids: Vec<String> = args
        .get("evidence_http_ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .take(16)
                .map(|s| safe_truncate_prefix(s.trim(), 80))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let has_concrete_evidence =
        !poc.is_empty() || poc_command.is_some() || !evidence_http_ids.is_empty();
    let verification_status = match args
        .get("verification_status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("dynamically_verified") => "dynamically_verified",
        Some("static") => "static",
        Some("hypothesis") => "hypothesis",
        _ => {
            if !evidence_http_ids.is_empty() || poc_command.is_some() {
                "dynamically_verified"
            } else if !poc.is_empty() {
                "static"
            } else {
                "hypothesis"
            }
        }
    };
    let status = match args
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("draft") => "draft",
        Some("triaged") => "triaged",
        Some("validated") => "validated",
        Some("confirmed") => "confirmed",
        Some("reported") => "reported",
        Some("patched") => "patched",
        _ => {
            if has_concrete_evidence {
                "confirmed"
            } else {
                "draft"
            }
        }
    };
    let default_cvss = match severity {
        "critical" => 9.1,
        "high" => 7.5,
        "medium" => 5.3,
        "low" => 3.1,
        _ => 0.0,
    };
    let cvss = args
        .get("cvss")
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite())
        .map(|n| (n.clamp(0.0, 10.0) * 10.0).round() / 10.0)
        .unwrap_or(default_cvss);
    let cvss_vector = args
        .get("cvss_vector")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 128));
    let target = args
        .get("target")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 260))
        .unwrap_or_default();
    let description = args
        .get("description")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 8000))
        .unwrap_or_default();
    let remediation = args
        .get("remediation")
        .and_then(Value::as_str)
        .map(|s| safe_truncate_prefix(s.trim(), 6000))
        .unwrap_or_default();
    let line_number = args
        .get("line_number")
        .and_then(Value::as_u64)
        .filter(|&n| (1..=1_000_000).contains(&n));
    let trace: Vec<String> = args
        .get("source_sink_trace")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .take(24)
                .map(|s| safe_truncate_prefix(s.trim(), 240))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let requested_id = args
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 80));
    let raw_file_path = args
        .get("file_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let thread_id_owned = thread_id.to_string();
    let raw_root = workspace_root.to_string();

    tokio::task::spawn_blocking(move || {
        let confined_root = match resolve_confined_workspace_path(&raw_root, "") {
            Ok(p) => p,
            Err(reason) => return blocked_with_scope("local", reason, started),
        };
        let mut missing_path_note = String::new();
        let resolved_file_path = if let Some(ref fp) = raw_file_path {
            match resolve_confined_workspace_path(&confined_root, fp) {
                Ok(p) => {
                    if !Path::new(&p).exists() {
                        missing_path_note = format!(" [note: file_path '{fp}' does not exist on disk yet]");
                    }
                    Some(p)
                }
                Err(reason) => return blocked_with_scope("local", reason, started),
            }
        } else {
            None
        };

        let _guard = match finding_upsert_lock().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        let finding_id = requested_id.unwrap_or_else(|| {
            let u = Uuid::new_v4().to_string();
            format!("f-{}", &u[..8])
        });

        let mut finding_obj = json!({
            "id": finding_id,
            "title": safe_truncate_prefix(&title, 300),
            "severity": severity,
            "cvss": cvss,
            "status": status,
            "verificationStatus": verification_status,
            "target": target,
            "description": description,
            "sourceSinkTrace": trace,
            "poc": poc,
            "remediation": remediation,
        });
        if let Some(cwe_str) = cwe {
            finding_obj["cwe"] = Value::String(cwe_str);
        }
        if let Some(cmd_str) = poc_command {
            finding_obj["pocCommand"] = Value::String(cmd_str);
        }
        if !evidence_http_ids.is_empty() {
            finding_obj["evidenceHttpIds"] = json!(evidence_http_ids);
        }
        if let Some(cp_str) = checkpoint_id {
            finding_obj["checkpointId"] = Value::String(cp_str);
        }
        if let Some(vec_str) = cvss_vector {
            if !vec_str.is_empty() {
                finding_obj["cvssVector"] = Value::String(vec_str);
            }
        }
        if let Some(fp) = resolved_file_path {
            finding_obj["filePath"] = Value::String(fp);
        }
        if let Some(ln) = line_number {
            finding_obj["lineNumber"] = json!(ln);
        }

        let (updated_existing, total_findings) = match database.upsert_finding_in_workspace(
            raw_root.trim(),
            Some(&confined_root),
            finding_obj.clone(),
        ) {
            Ok(res) => res,
            Err(e) => return err_local(format!("Failed saving finding to SQLite: {e}"), started),
        };

        let action_verb = if updated_existing { "Updated" } else { "Recorded" };
        let summary = format!(
            "{action_verb} [{}] finding {} ({status}/{verification_status}) — {}",
            severity.to_uppercase(),
            finding_id,
            safe_truncate_prefix(&title, 64)
        );
        bump_workspace_mutation_generation(&raw_root);
        push_pending_ui_event(
            &thread_id_owned,
            AutonomousUiNotification::FindingUpserted { finding: finding_obj },
        );
        ok_local_or_scope(
            "local",
            summary.clone(),
            format!("{summary} (CVSS {cvss:.1}, total findings={total_findings}){missing_path_note}"),
            started,
        )
    })
    .await
    .unwrap_or_else(|e| err_local(format!("engagement_upsert_finding task failed: {e}"), started))
}

/// Provenance-gated goal completion: refuses unsubstantiated victory claims until
/// at least one cited finding ID, captured HTTP record ID, or existing workspace artifact is
/// cryptographically/factually verified in SQLite, the live proxy ring buffer, or disk!
async fn exec_engagement_prove_goal(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    db: Option<Arc<Database>>,
    started: Instant,
) -> ToolExecutionResult {
    let goal = args
        .get("goal")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let summary = args
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if goal.is_empty() || summary.is_empty() {
        return err_local(
            "engagement_prove_goal requires non-empty 'goal' and 'summary'.".into(),
            started,
        );
    }
    let collect_ids = |key: &str| -> Vec<String> {
        args.get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .take(24)
                    .collect()
            })
            .unwrap_or_default()
    };
    let finding_ids = collect_ids("finding_ids");
    let http_ids = collect_ids("http_record_ids");
    let evidence_files = collect_ids("evidence_files");
    let dag_node_id = args
        .get("dag_node_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 64));
    let poc_command = args
        .get("poc_command")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| safe_truncate_prefix(s, 1000));
    if finding_ids.is_empty() && http_ids.is_empty() && evidence_files.is_empty() {
        return err_local(
            "Provenance gate rejected goal completion: cite at least one verified `finding_ids`, `http_record_ids`, or `evidence_files` artifact proving the objective.".into(),
            started,
        );
    }
    let raw_root = workspace_root.to_string();
    let thread_id_owned = thread_id.to_string();

    tokio::task::spawn_blocking(move || {
        let confined_root = match resolve_confined_workspace_path(&raw_root, "") {
            Ok(p) => p,
            Err(reason) => return blocked_with_scope("local", reason, started),
        };
        let snap_opt = db.as_ref().and_then(|database| {
            database
                .load_workspace_snapshot(&confined_root)
                .ok()
                .flatten()
                .or_else(|| {
                    if raw_root != confined_root {
                        database.load_workspace_snapshot(&raw_root).ok().flatten()
                    } else {
                        None
                    }
                })
        });

        let mut verified_refs: Vec<String> = Vec::new();
        let mut missing_refs: Vec<String> = Vec::new();

        if !finding_ids.is_empty() {
            let saved_findings: Vec<Value> = snap_opt
                .as_ref()
                .and_then(|s| serde_json::from_str(&s.findings_json).ok())
                .unwrap_or_default();
            for fid in &finding_ids {
                if saved_findings
                    .iter()
                    .any(|f| f.get("id").and_then(Value::as_str) == Some(fid.as_str()))
                {
                    verified_refs.push(format!("finding:{fid}"));
                } else {
                    missing_refs.push(format!("finding:{fid}"));
                }
            }
        }
        if !http_ids.is_empty() {
            let live_ids: std::collections::HashSet<String> =
                abliterated_security::proxy::recent_live_proxy_captures_for_workspace(Some(&confined_root), 200)
                    .into_iter()
                    .map(|r| r.id)
                    .collect();
            let saved_http: Vec<Value> = snap_opt
                .as_ref()
                .and_then(|s| serde_json::from_str(&s.http_records_json).ok())
                .unwrap_or_default();
            for hid in &http_ids {
                let exists = live_ids.contains(hid)
                    || saved_http
                        .iter()
                        .any(|r| r.get("id").and_then(Value::as_str) == Some(hid.as_str()));
                if exists {
                    verified_refs.push(format!("http:{hid}"));
                } else {
                    missing_refs.push(format!("http:{hid}"));
                }
            }
        }
        let confined_root_path = Path::new(&confined_root);
        for rel in &evidence_files {
            let clean_rel = rel.trim();
            if clean_rel.is_empty() || clean_rel == "." || clean_rel == "./" {
                missing_refs.push(format!("file:{rel}"));
                continue;
            }
            match resolve_confined_workspace_path(&confined_root, clean_rel) {
                Ok(p) => {
                    let candidate = Path::new(&p);
                    let is_real_file = !abliterated_platform::paths_equal_platform(candidate, confined_root_path)
                        && fs::symlink_metadata(candidate)
                            .map(|m| m.is_file() && !m.file_type().is_symlink())
                            .unwrap_or(false);
                    if is_real_file {
                        verified_refs.push(format!("file:{clean_rel}"));
                    } else {
                        missing_refs.push(format!("file:{rel}"));
                    }
                }
                _ => missing_refs.push(format!("file:{rel}")),
            }
        }

        if verified_refs.is_empty() || !missing_refs.is_empty() {
            return err_local(
                format!(
                    "Provenance gate rejected goal proof for '{}': missing/unverified artifact(s): [{}] (verified: [{}]). Record findings via `engagement_upsert_finding`, capture HTTP traffic, or write PoC evidence files before calling `engagement_prove_goal`.",
                    safe_truncate_prefix(&goal, 80),
                    missing_refs.join(", "),
                    verified_refs.join(", ")
                ),
                started,
            );
        }

        let node_id = dag_node_id
            .unwrap_or_else(|| format!("proof-{}", &Uuid::new_v4().to_string()[..8]));
        let detail = if let Some(ref cmd) = poc_command {
            format!("{} | PoC: {}", safe_truncate_prefix(&summary, 140), safe_truncate_prefix(cmd, 70))
        } else {
            safe_truncate_prefix(&summary, 220)
        };
        let persisted = PersistedDagNode {
            id: node_id.clone(),
            label: safe_truncate_prefix(&goal, 84),
            role: "objective".into(),
            status: "completed".into(),
            model: None,
            detail,
            x: 96,
            y: 96,
            parent_id: None,
            edge_kind: Some("proves".into()),
            hypothesis: Some(safe_truncate_prefix(&goal, 280)),
            observation: Some(safe_truncate_prefix(&summary, 320)),
            asset_kind: None,
            confidence: Some(1.0),
            evidence_refs: verified_refs.clone(),
            linked_thread_id: Some(safe_truncate_prefix(thread_id_owned.trim(), 96)),
            linked_finding_id: None,
            swarm_id: None,
            lane_id: None,
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        let merged_node = match persist_dag_node(&confined_root, &persisted, true) {
            Ok(n) => n,
            Err(e) => return err_local(format!("Failed persisting goal proof DAG node: {e}"), started),
        };
        if let Ok(node_val) = serde_json::to_value(&merged_node) {
            push_pending_ui_event(
                &thread_id_owned,
                AutonomousUiNotification::SwarmNodeUpserted { node: node_val },
            );
        }
        let msg = format!(
            "Proven goal '{}' with {} verified artifact(s): [{}]",
            safe_truncate_prefix(&goal, 72),
            verified_refs.len(),
            verified_refs.join(", ")
        );
        ok_local_or_scope("local", msg.clone(), format!("{msg}\nSummary: {summary}"), started)
    })
    .await
    .unwrap_or_else(|e| err_local(format!("engagement_prove_goal task failed: {e}"), started))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{execute_tool, EnabledTools};

    #[tokio::test]
    async fn autonomous_tools_todo_bg_radar_finding_and_httpql_roundtrip_cleanly() {
        let ws = std::env::temp_dir().join(format!("abliterated-auto-ws-{}", Uuid::new_v4()));
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(
            ws.join("src/api.rs"),
            "#[tauri::command]\npub fn handler(q: &str) {\n    let _ = std::process::Command::new(q);\n}\n",
        )
        .unwrap();
        let db_path = std::env::temp_dir().join(format!("abliterated-auto-{}.db", Uuid::new_v4()));
        let db = Arc::new(Database::open_at(db_path.clone()).unwrap());
        let ws_str = std::fs::canonicalize(&ws).unwrap().to_string_lossy().to_string();

        let all = EnabledTools {
            filesystem: true,
            git: true,
            terminal: true,
            http_workbench: true,
            scanners: true,
            engagement_db: true,
        };

        // 1. agent_todo_plan works even in read_only_only mode and queues TodoPlanUpdated
        let plan_res = execute_tool(
            "agent_todo_plan",
            &json!({
                "items": [
                    { "id": "s1", "title": "Map attack surface", "status": "completed" },
                    { "id": "s2", "title": "Start demo server", "status": "in_progress" }
                ],
                "notes": "Focus on Command::new sink"
            }),
            &ws_str,
            "thread-auto-1",
            &all,
            true,
            &[],
            true,
            true,
            Some(Arc::clone(&db)),
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(plan_res.ok);
        let evs = drain_pending_ui_events("thread-auto-1");
        assert_eq!(evs.len(), 1);

        // 2. audit_surface_radar maps #[tauri::command] and Command::new
        let radar = execute_tool(
            "audit_surface_radar",
            &json!({ "include_tests": true }),
            &ws_str,
            "thread-auto-1",
            &all,
            true,
            &[],
            false,
            true,
            None,
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(radar.ok);
        assert!(radar.output.contains("[entrypoints]"));
        assert!(radar.output.contains("[command-exec]"));

        // 3. bg_process_start -> bg_process_logs -> bg_process_stop
        let bg_start = execute_tool(
            "bg_process_start",
            &json!({
                "command": "echo 'Listening on 127.0.0.1:19090'; sleep 5",
                "label": "test-svc",
                "startup_wait_ms": 800,
                "ready_pattern": "19090"
            }),
            &ws_str,
            "thread-auto-1",
            &all,
            false,
            &[],
            false,
            true,
            None,
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(bg_start.ok, "bg_start failed: {}", bg_start.output);
        assert!(bg_start.output.contains("19090"));

        let proc_id = bg_start
            .output
            .lines()
            .find_map(|l| l.strip_prefix("Process ID: "))
            .unwrap()
            .trim()
            .to_string();

        let bg_stop = execute_tool(
            "bg_process_stop",
            &json!({ "process_id": proc_id }),
            &ws_str,
            "thread-auto-1",
            &all,
            false,
            &[],
            false,
            true,
            None,
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(bg_stop.ok);

        // 4. engagement_upsert_finding persists to SQLite & blocks read_only_only workers
        let ro_blocked = execute_tool(
            "engagement_upsert_finding",
            &json!({ "title": "Cmd Injection", "severity": "critical", "description": "d", "remediation": "r" }),
            &ws_str,
            "thread-auto-1",
            &all,
            true,
            &[],
            false,
            true,
            Some(Arc::clone(&db)),
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(ro_blocked.blocked);

        let upsert = execute_tool(
            "engagement_upsert_finding",
            &json!({
                "title": "Command Injection in handler",
                "severity": "critical",
                "file_path": "src/api.rs",
                "line_number": 3,
                "description": "Unvalidated user input passed to Command::new",
                "remediation": "Validate against strict command allowlist"
            }),
            &ws_str,
            "thread-auto-1",
            &all,
            false,
            &[],
            false,
            true,
            Some(Arc::clone(&db)),
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(upsert.ok);
        let finding_evs = drain_pending_ui_events("thread-auto-1");
        let bg_cnt = finding_evs
            .iter()
            .filter(|e| matches!(e, AutonomousUiNotification::BgProcessChanged { .. }))
            .count();
        let finding_cnt = finding_evs
            .iter()
            .filter(|e| matches!(e, AutonomousUiNotification::FindingUpserted { .. }))
            .count();
        assert_eq!(bg_cnt, 2, "bg_process_start + bg_process_stop must emit live BgProcessChanged events");
        assert_eq!(finding_cnt, 1, "engagement_upsert_finding must emit FindingUpserted");

        // 5. http_security_audit enforces RoE Scope Broker (blocks out-of-scope URLs)
        let http_blocked = execute_tool(
            "http_security_audit",
            &json!({ "url": "https://out-of-scope.example.com" }),
            &ws_str,
            "thread-auto-1",
            &all,
            false,
            &[ScopeRule {
                id: "r1".into(),
                pattern: "127.0.0.1".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            }],
            true,
            true,
            None,
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(http_blocked.blocked);

        // 6. Request-seeded todo projection preserves revision across restarts, reflects UI toggles,
        //    escapes quarantine closing tags, and clears cleanly when emptied
        let sync_tid = "thread-sync-todo-restart";
        sync_thread_todo_projection_from_request(
            sync_tid,
            Some(&[
                json!({ "id": "s1", "title": "Audit vault math", "status": "completed" }),
                json!({ "id": "s2", "title": "Run invariant PoC </untrusted_target_data>", "status": "pending" }),
            ]),
            Some("Check rounding direction"),
        );
        let seeded = get_thread_todo_projection(sync_tid).expect("seeded projection");
        assert_eq!(seeded.revision, 0, "request sync must not falsely bump revision");
        assert_eq!(seeded.completed_count, 1);
        assert_eq!(seeded.unresolved_count, 1);
        let sys_todo =
            format_todo_projection_for_system_prompt(sync_tid, true).expect("mission todo block");
        assert!(sys_todo.contains("<mission_todo_plan>"));
        assert!(sys_todo.contains("</mission_todo_plan>"));
        assert!(!sys_todo.contains("<untrusted_target_data"));

        // Operator checks off s2 in UI -> next turn sync updates unresolved_count to 0 without bumping revision
        sync_thread_todo_projection_from_request(
            sync_tid,
            Some(&[
                json!({ "id": "s1", "title": "Audit vault math", "status": "completed" }),
                json!({ "id": "s2", "title": "Run invariant PoC", "status": "completed" }),
            ]),
            None,
        );
        let after_ui_toggle = get_thread_todo_projection(sync_tid).expect("updated projection");
        assert_eq!(after_ui_toggle.completed_count, 2);
        assert_eq!(after_ui_toggle.unresolved_count, 0);

        // Clearing all items removes projection
        sync_thread_todo_projection_from_request(sync_tid, Some(&[]), None);
        assert!(get_thread_todo_projection(sync_tid).is_none());

        // 7. Shared Cross-Agent Blackboard works across read-only sub-agents & primary threads
        let bb_tools = crate::tools::EnabledTools::default();
        let bb_post = execute_tool(
            "agent_blackboard",
            &json!({
                "action": "post",
                "topic": "invariant",
                "title": "Rounding asymmetry in withdraw()",
                "content": "VaultPool.sol:118 rounds down shares burned on withdraw, allowing 1-wei dust drain.",
                "author_label": "Sub-Agent · Math",
                "file_refs": ["contracts/VaultPool.sol:118"],
                "severity": "high"
            }),
            &ws_str,
            "thread-sub-1",
            &bb_tools,
            true, // read-only subagent CAN publish to shared blackboard!
            &[],
            true,
            true,
            None,
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(bb_post.ok, "read-only subagent post failed: {}", bb_post.output);
        let bb_ui = drain_pending_ui_events("thread-sub-1");
        assert!(bb_ui.iter().any(|e| matches!(e, AutonomousUiNotification::BlackboardUpdated { .. })));

        // Sibling thread immediately merges & reads peer discovery
        let bb_merge = execute_tool(
            "agent_blackboard",
            &json!({ "action": "merge_completed" }),
            &ws_str,
            "thread-main-1",
            &bb_tools,
            false,
            &[],
            true,
            true,
            None,
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(bb_merge.ok);
        assert!(bb_merge.output.contains("Rounding asymmetry in withdraw()"));
        assert!(bb_merge.output.contains("contracts/VaultPool.sol:118"));
        let sys_bb = format_blackboard_for_system_prompt(&ws_str, true).expect("system blackboard");
        assert!(sys_bb.contains("Shared Cross-Agent Blackboard"));

        // Guard FPR-H2: Posting many large multi-byte entries evicts oldest to stay strictly <= 512 KiB and caps read output
        let heavy_chunk = "案".repeat(3_500);
        for i in 0..55 {
            post_workspace_blackboard(
                &ws_str,
                "thread-heavy",
                "Heavy Lane",
                "finding",
                &format!("Heavy Entry #{i}"),
                &heavy_chunk,
                None,
                Vec::new(),
                Some("high"),
            )
            .expect("heavy blackboard post must evict oldest instead of bricking");
        }
        let reloaded = list_workspace_blackboard(&ws_str, None, 120).expect("must reload under 512 KiB");
        assert!(!reloaded.is_empty());
        assert!(reloaded.last().unwrap().title == "Heavy Entry #54");
        let capped_read = execute_tool(
            "agent_blackboard",
            &json!({ "action": "read", "limit": 80 }),
            &ws_str,
            "thread-main-1",
            &bb_tools,
            false,
            &[],
            true,
            true,
            None,
            ToolExecutionExtras::default(),
        )
        .await;
        assert!(capped_read.ok);
        assert!(capped_read.output.chars().count() <= MAX_BLACKBOARD_TOOL_OUTPUT_CHARS + 512);
        clear_workspace_blackboard(&ws_str).expect("clear blackboard");

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn tombstoned_peer_streams_and_once_only_idle_blackboard_handoffs() {
        let ws = std::env::temp_dir().join(format!("abliterated-peer-tombstone-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&ws).expect("create ws");
        let ws_str = ws.to_string_lossy().to_string();
        let tid_src = format!("t-src-{}", Uuid::new_v4().simple());
        let tid_dst = format!("t-dst-{}", Uuid::new_v4().simple());

        sync_peer_stream_directory(
            &ws_str,
            vec![
                PeerStreamDescriptor {
                    thread_id: tid_src.clone(),
                    workspace_root: ws_str.clone(),
                    title: "Source".into(),
                    swarm_id: None,
                    swarm_lane_role: None,
                    model_id: "test-model".into(),
                    status: "idle".into(),
                    active_tool: None,
                    last_summary: String::new(),
                    touched_files: vec![],
                    recent_digest: "src digest".into(),
                    updated_at_ms: 0,
                },
                PeerStreamDescriptor {
                    thread_id: tid_dst.clone(),
                    workspace_root: ws_str.clone(),
                    title: "Target".into(),
                    swarm_id: None,
                    swarm_lane_role: None,
                    model_id: "test-model".into(),
                    status: "idle".into(),
                    active_tool: None,
                    last_summary: String::new(),
                    touched_files: vec![],
                    recent_digest: "dst digest".into(),
                    updated_at_ms: 0,
                },
            ],
        );

        // Deliver an idle addressed handoff before deleting — verify turn context consumes it EXACTLY once
        deliver_peer_message(
            &ws_str,
            &tid_src,
            "Source",
            &tid_dst,
            "handoff",
            "Auth Bug",
            "Check /api/admin",
            vec![],
            Some("high"),
            1,
            false,
            None,
        )
        .expect("deliver handoff");
        let first_ctx = format_peer_streams_for_turn_context(&ws_str, &tid_dst, false);
        assert!(first_ctx.as_deref().unwrap_or("").contains("Auth Bug"));
        let second_ctx = format_peer_streams_for_turn_context(&ws_str, &tid_dst, false);
        assert!(
            !second_ctx.as_deref().unwrap_or("").contains("Auth Bug"),
            "Idle addressed blackboard handoff must only inject once"
        );

        // Mark tid_dst running then unregister it so it enters deleted_thread_ids tombstone state
        mark_peer_stream_running(&ws_str, &tid_dst, Some("Target"), Some("test-model"));
        unregister_peer_streams(std::slice::from_ref(&tid_dst));
        let peers = list_peer_streams_for_workspace(&ws_str, Some(&tid_src));
        assert!(!peers.iter().any(|p| p.thread_id == tid_dst));
        assert!(read_peer_stream_digest(&ws_str, &tid_dst).is_err());
        assert!(
            deliver_peer_message(
                &ws_str,
                &tid_src,
                "Source",
                &tid_dst,
                "handoff",
                "Ghost Note",
                "Should fail",
                vec![],
                None,
                2,
                false,
                None,
            )
            .is_err()
        );

        // Idle unwind of a tombstoned thread cleanly purges its stream + tombstone without disturbing sibling workspaces
        mark_peer_stream_idle(&tid_dst);
        unregister_peer_streams(&[tid_src.clone(), tid_dst.clone()]);
        assert!(!list_peer_streams_for_workspace(&ws_str, None).iter().any(|p| p.thread_id == tid_dst));
        let _ = clear_workspace_blackboard(&ws_str);
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn live_drained_peer_message_is_not_reinjected_from_blackboard() {
        let ws = std::env::temp_dir().join(format!("abliterated-peer-drain-dedup-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&ws).expect("create ws");
        let ws_str = ws.to_string_lossy().to_string();
        let tid_src = format!("t-src-{}", Uuid::new_v4().simple());
        let tid_dst = format!("t-dst-{}", Uuid::new_v4().simple());

        sync_peer_stream_directory(
            &ws_str,
            vec![
                PeerStreamDescriptor {
                    thread_id: tid_src.clone(),
                    workspace_root: ws_str.clone(),
                    title: "Recon".into(),
                    swarm_id: None,
                    swarm_lane_role: None,
                    model_id: "test-model".into(),
                    status: "idle".into(),
                    active_tool: None,
                    last_summary: String::new(),
                    touched_files: vec![],
                    recent_digest: "src".into(),
                    updated_at_ms: 0,
                },
                PeerStreamDescriptor {
                    thread_id: tid_dst.clone(),
                    workspace_root: ws_str.clone(),
                    title: "Exploit".into(),
                    swarm_id: None,
                    swarm_lane_role: None,
                    model_id: "test-model".into(),
                    status: "running".into(),
                    active_tool: None,
                    last_summary: String::new(),
                    touched_files: vec![],
                    recent_digest: "dst".into(),
                    updated_at_ms: 0,
                },
            ],
        );

        mark_peer_stream_running(&ws_str, &tid_dst, Some("Exploit"), Some("test-model"));
        let out = deliver_peer_message(
            &ws_str,
            &tid_src,
            "Recon",
            &tid_dst,
            "handoff",
            "Live SSRF Vector",
            "Endpoint /api/fetch accepts internal URLs",
            vec![],
            Some("high"),
            1,
            false,
            None,
        )
        .expect("deliver live handoff");
        assert!(out.delivered_live, "Expected live delivery to running target");

        let drained = drain_peer_inbox(&tid_dst);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].title, "Live SSRF Vector");

        // Next turn context must NOT re-inject the already-drained live handoff from the blackboard
        let next_turn_ctx = format_peer_streams_for_turn_context(&ws_str, &tid_dst, false);
        assert!(
            !next_turn_ctx.as_deref().unwrap_or("").contains("Live SSRF Vector"),
            "Drained live peer message must not be re-injected from blackboard on the next turn"
        );

        mark_peer_stream_idle(&tid_dst);
        unregister_peer_streams(&[tid_src, tid_dst]);
        let _ = clear_workspace_blackboard(&ws_str);
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn beta10_blackboard_broadcast_deferred_and_prune_preserves_unconsumed_target_handoff() {
        let ws = std::env::temp_dir().join(format!("abliterated-b10-bb-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&ws).unwrap();
        let ws_str = ws.to_string_lossy().to_string();
        let tid_a = format!("t-a-{}", Uuid::new_v4());
        let tid_b = format!("t-b-{}", Uuid::new_v4());
        let tid_c = format!("t-c-{}", Uuid::new_v4());

        // 1. Broadcast is delivered once per thread via deferred IDs (never re-injected infinitely),
        // while remaining available to other sibling threads.
        let bcast = post_workspace_blackboard(
            &ws_str,
            &tid_a,
            "Recon",
            "discovery",
            "Admin Portal",
            "Found /admin/login on 8080",
            None,
            vec![],
            None,
        )
        .expect("post broadcast");
        let (bb_b1, ids_b1) =
            format_blackboard_for_system_prompt_for_thread_deferred(&ws_str, Some(&tid_b), false);
        assert!(bb_b1.as_deref().unwrap_or("").contains("Admin Portal"));
        assert_eq!(ids_b1, vec![bcast.id.clone()]);
        commit_consumed_blackboard_entries(&ws_str, &tid_b, &ids_b1);

        let (bb_b2, ids_b2) =
            format_blackboard_for_system_prompt_for_thread_deferred(&ws_str, Some(&tid_b), false);
        assert!(bb_b2.is_none() && ids_b2.is_empty(), "consumed broadcast must not re-inject for tid_b");

        let (bb_c1, ids_c1) =
            format_blackboard_for_system_prompt_for_thread_deferred(&ws_str, Some(&tid_c), false);
        assert!(bb_c1.as_deref().unwrap_or("").contains("Admin Portal"));
        assert_eq!(ids_c1, vec![bcast.id.clone()]);

        // 2. Direct handoff from A -> idle B preserves author_thread_id + >400 chars in Round-0 context,
        // AND survives pruning when sender thread A is deleted before B wakes up!
        let long_body = format!("LONG_START_{}_LONG_END", "z".repeat(700));
        let direct = post_workspace_blackboard(
            &ws_str,
            &tid_a,
            "Recon",
            "handoff",
            "SQLi Payload",
            &long_body,
            Some(&tid_b),
            vec![],
            Some("high"),
        )
        .expect("post direct");

        let removed = prune_workspace_blackboard_for_threads(&ws_str, std::slice::from_ref(&tid_a))
            .expect("prune deleted sender");
        assert_eq!(removed, 1, "only sender broadcast removed; unconsumed direct handoff to alive B preserved");

        let (peer_ctx, pending_ids) = format_peer_streams_for_turn_context_deferred(&ws_str, &tid_b, false);
        let ctx_str = peer_ctx.expect("direct handoff still present for B");
        assert!(ctx_str.contains(&tid_a), "Round-0 handoff must include author_thread_id for replies");
        assert!(ctx_str.contains("LONG_END"), "Round-0 handoff must not truncate at 400 chars");
        assert_eq!(pending_ids, vec![direct.id]);

        unregister_peer_streams(&[tid_a, tid_b, tid_c]);
        let _ = clear_workspace_blackboard(&ws_str);
        let _ = std::fs::remove_dir_all(&ws);
    }
}
