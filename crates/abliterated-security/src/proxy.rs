// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::ca::{generate_local_ca, normalize_connect_host, LocalCaSigner};
use crate::proxy_pool::{
    global_proxy_pool, is_forbidden_proxy_ip, is_loopback_url, percent_decode_lossy,
    sanitize_proxy_error, SelectedProxy,
};
use crate::scope::{
    evaluate_connect_scope_with_policy, evaluate_scope_with_policy,
    validate_resolved_ips_for_path_against_scope, ScopeRule,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

const MAX_PROXY_REQ_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_PROXY_CONNS: usize = 128;
const MAX_PENDING_INTERCEPTS: usize = 64;
const MAX_CAPTURED_BODY_CHARS: usize = 16_000;
const MAX_LIVE_CAPTURE_RING: usize = 200;
const MAX_PINNED_CLIENT_CACHE: usize = 64;
const PINNED_CLIENT_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PinnedClientKey {
    insecure_tls: bool,
    http1_only: bool,
    proxy_url: Option<String>,
    pin_host: Option<String>,
    pin_addrs: Vec<SocketAddr>,
}

struct PinnedClientCache {
    map: HashMap<PinnedClientKey, (reqwest::Client, Instant)>,
    order: VecDeque<PinnedClientKey>,
}

impl PinnedClientCache {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(MAX_PINNED_CLIENT_CACHE),
            order: VecDeque::with_capacity(MAX_PINNED_CLIENT_CACHE),
        }
    }

    fn get(&mut self, key: &PinnedClientKey) -> Option<reqwest::Client> {
        let now = Instant::now();
        if let Some((client, created)) = self.map.get(key) {
            if now.duration_since(*created) <= PINNED_CLIENT_TTL {
                let cloned = client.clone();
                if let Some(pos) = self.order.iter().position(|k| k == key) {
                    self.order.remove(pos);
                    self.order.push_back(key.clone());
                }
                return Some(cloned);
            }
        }
        self.map.remove(key);
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        None
    }

    fn insert(&mut self, key: PinnedClientKey, client: reqwest::Client) {
        let now = Instant::now();
        if let Some(slot) = self.map.get_mut(&key) {
            *slot = (client, now);
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
                self.order.push_back(key);
            }
            return;
        }
        while self.map.len() >= MAX_PINNED_CLIENT_CACHE {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, (client, now));
    }
}

static PINNED_CLIENT_CACHE: OnceLock<Mutex<PinnedClientCache>> = OnceLock::new();

/// Retrieves or constructs a pooled `reqwest::Client` pinned to verified DNS `SocketAddr`s
/// (and optional upstream proxy / HTTP/1.1 mode), avoiding per-request TLS root-store reloads
/// and preserving HTTP connection keep-alive across requests.
pub(crate) fn get_or_build_pinned_client(
    insecure_tls: bool,
    http1_only: bool,
    proxy_url: Option<&str>,
    pin_host: Option<&str>,
    pin_addrs: &[SocketAddr],
) -> Result<reqwest::Client, reqwest::Error> {
    let key = PinnedClientKey {
        insecure_tls,
        http1_only,
        proxy_url: proxy_url.map(String::from),
        pin_host: pin_host.map(String::from),
        pin_addrs: pin_addrs.to_vec(),
    };
    let cache = PINNED_CLIENT_CACHE.get_or_init(|| Mutex::new(PinnedClientCache::new()));
    if let Ok(mut guard) = cache.lock() {
        if let Some(existing) = guard.get(&key) {
            return Ok(existing);
        }
    }
    let mut cb = reqwest::Client::builder()
        .danger_accept_invalid_certs(insecure_tls)
        .connect_timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(8);
    if http1_only {
        cb = cb.http1_only();
    }
    if let Some(px_url) = proxy_url {
        cb = cb.proxy(reqwest::Proxy::all(px_url)?);
    } else {
        cb = cb.no_proxy();
    }
    if let (Some(h), false) = (pin_host, pin_addrs.is_empty()) {
        cb = cb.resolve_to_addrs(h, pin_addrs);
    }
    let built = cb.build()?;
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, built.clone());
    }
    Ok(built)
}

fn is_sensitive_capture_header(name: &str) -> bool {
    let lk = name.trim().to_ascii_lowercase();
    matches!(
        lk.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
    ) || lk.contains("token")
        || lk.contains("secret")
        || lk.contains("cookie")
        || lk.contains("api-key")
        || lk.contains("apikey")
        || lk.contains("auth")
}

fn redact_query_secrets(raw: &str) -> String {
    let Some((prefix, query)) = raw.split_once('?') else {
        return raw.to_string();
    };
    let mut changed = false;
    let parts: Vec<String> = query
        .split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                let lk = k.to_ascii_lowercase();
                if !v.is_empty()
                    && (lk.contains("token")
                        || lk.contains("secret")
                        || lk.contains("password")
                        || lk.contains("passwd")
                        || lk == "api_key"
                        || lk == "apikey"
                        || lk == "key"
                        || lk == "auth")
                {
                    changed = true;
                    return format!("{k}=[redacted]");
                }
            }
            pair.to_string()
        })
        .collect();
    if changed {
        format!("{prefix}?{}", parts.join("&"))
    } else {
        raw.to_string()
    }
}

pub fn redact_captured_http_record(mut rec: CapturedHttpRecord) -> CapturedHttpRecord {
    for (k, v) in rec.req_headers.iter_mut() {
        if is_sensitive_capture_header(k) {
            *v = "[redacted]".to_string();
        }
    }
    for (k, v) in rec.res_headers.iter_mut() {
        if is_sensitive_capture_header(k) {
            *v = "[redacted]".to_string();
        }
    }
    rec.url = redact_query_secrets(&rec.url);
    rec.path = redact_query_secrets(&rec.path);
    rec
}

type LiveCaptureEntry = (Option<std::path::PathBuf>, CapturedHttpRecord);
static LIVE_PROXY_CAPTURES: OnceLock<Mutex<VecDeque<LiveCaptureEntry>>> = OnceLock::new();
static ACTIVE_PROXY_WORKSPACE: OnceLock<Mutex<Option<std::path::PathBuf>>> = OnceLock::new();
static ACTIVE_LOCAL_PROXY_PORT: AtomicU16 = AtomicU16::new(0);

/// Returns the currently bound local MITM proxy loopback port if the proxy is running.
pub fn active_local_proxy_port() -> Option<u16> {
    let p = ACTIVE_LOCAL_PROXY_PORT.load(Ordering::SeqCst);
    if p > 0 { Some(p) } else { None }
}

fn live_capture_ring() -> &'static Mutex<VecDeque<LiveCaptureEntry>> {
    LIVE_PROXY_CAPTURES.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_LIVE_CAPTURE_RING)))
}

fn active_proxy_workspace_cell() -> &'static Mutex<Option<std::path::PathBuf>> {
    ACTIVE_PROXY_WORKSPACE.get_or_init(|| Mutex::new(None))
}

fn canonicalize_workspace_tag(workspace_root: &str) -> Option<std::path::PathBuf> {
    let trimmed = workspace_root.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = std::path::Path::new(trimmed);
    let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    Some(abliterated_platform::strip_non_root_trailing_separators(
        &abliterated_platform::normalize_path_for_compare(&resolved),
    ))
}

/// Binds the local MITM proxy's live in-process capture ring to the currently active engagement
/// workspace so multi-workspace traffic never leaks across client engagements (`F-H4`).
pub fn set_active_proxy_workspace(workspace_root: Option<&str>) {
    let normalized = workspace_root.and_then(canonicalize_workspace_tag);
    if let Ok(mut guard) = active_proxy_workspace_cell().lock() {
        *guard = normalized;
    }
}

fn current_active_proxy_workspace() -> Option<std::path::PathBuf> {
    active_proxy_workspace_cell()
        .lock()
        .ok()
        .and_then(|g| g.clone())
}

pub(crate) fn current_active_proxy_workspace_str() -> Option<String> {
    current_active_proxy_workspace().map(|p| p.to_string_lossy().to_string())
}

/// Records an HTTP capture (from either the MITM proxy or direct agent HTTP tools like
/// `http_send_request` / `http_security_audit`) tagged with its engagement workspace so same-turn
/// `proxy_query_traffic` and `engagement_prove_goal` verification work immediately while staying
/// strictly isolated per workspace (`F-H4`, `F-H6`).
pub fn record_live_http_capture(workspace_root: Option<&str>, rec: &CapturedHttpRecord) {
    let tag = workspace_root
        .and_then(canonicalize_workspace_tag)
        .or_else(current_active_proxy_workspace);
    if let Ok(mut guard) = live_capture_ring().lock() {
        while guard.len() >= MAX_LIVE_CAPTURE_RING {
            guard.pop_front();
        }
        guard.push_back((tag, rec.clone()));
    }
}

fn record_live_proxy_capture(rec: &CapturedHttpRecord) {
    record_live_http_capture(rec.workspace_root.as_deref(), rec);
}

/// Returns up to `limit` most-recent live captures from the in-process ring buffer filtered to
/// `workspace_root` (newest first). Entries tagged with a different workspace are never returned.
pub fn recent_live_proxy_captures_for_workspace(
    workspace_root: Option<&str>,
    limit: usize,
) -> Vec<CapturedHttpRecord> {
    let take = limit.clamp(1, MAX_LIVE_CAPTURE_RING);
    let req_tag = workspace_root.and_then(canonicalize_workspace_tag);
    let active_ws = current_active_proxy_workspace();
    live_capture_ring()
        .lock()
        .map(|g| {
            g.iter()
                .rev()
                .filter(|(entry_tag, _)| match (&req_tag, entry_tag) {
                    (Some(req_p), Some(entry_p)) => {
                        abliterated_platform::paths_equal_platform(req_p, entry_p)
                    }
                    // Untagged proxy records are only visible in standalone/test sessions where
                    // no active Tauri workspace binding has been established.
                    (Some(_), None) => active_ws.is_none(),
                    (None, None) => true,
                    (None, Some(_)) => false,
                })
                .take(take)
                .map(|(_, rec)| rec.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// Backward-compatible helper returning untagged or all live captures for non-workspace callers.
pub fn recent_live_proxy_captures(limit: usize) -> Vec<CapturedHttpRecord> {
    let take = limit.clamp(1, MAX_LIVE_CAPTURE_RING);
    live_capture_ring()
        .lock()
        .map(|g| g.iter().rev().take(take).map(|(_, rec)| rec.clone()).collect())
        .unwrap_or_default()
}

/// Purges live captures belonging to `workspace_root` (used on workspace deletion & bundle import).
pub fn clear_live_proxy_captures_for_workspace(workspace_root: &str) {
    let Some(target) = canonicalize_workspace_tag(workspace_root) else {
        return;
    };
    if let Ok(mut guard) = live_capture_ring().lock() {
        guard.retain(|(tag, _)| match tag {
            Some(p) => !abliterated_platform::paths_equal_platform(p, &target),
            None => true,
        });
    }
}

pub fn clear_live_proxy_captures() {
    if let Ok(mut guard) = live_capture_ring().lock() {
        guard.clear();
    }
}
const MAX_INTERCEPT_PREVIEW_BYTES: usize = 64 * 1024;
const MAX_PASSIVE_SCAN_BYTES: usize = 256 * 1024;
const MAX_HTTP_READ_DURATION: Duration = Duration::from_secs(30);
const MAX_HTTP_CHUNKS: usize = 16_384;
const PASSTHROUGH_CONNECT_TIMEOUT: Duration = Duration::from_secs(300);

fn preview_bytes_utf8_chars(bytes: &[u8], max_chars: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_chars.saturating_mul(4))];
    String::from_utf8_lossy(slice).chars().take(max_chars).collect()
}

fn preview_bytes_utf8_bounded(bytes: &[u8], max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    String::from_utf8_lossy(slice).into_owned()
}

/// Validates RFC 9110 `authority-form` CONNECT target (`host:port` with explicit port `1..=65535`,
/// rejecting userinfo, paths, queries, fragments, wildcards, and malformed IPv6 brackets).
pub(crate) fn validate_connect_authority(target: &str) -> Result<String, String> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '@' | '/' | '\\' | '?' | '#' | '*' | ',')
        })
    {
        return Err("Invalid CONNECT authority".into());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((_inner, after)) = rest.split_once(']') else {
            return Err("Malformed IPv6 CONNECT authority".into());
        };
        let Some(port_str) = after.strip_prefix(':') else {
            return Err("CONNECT authority requires explicit port".into());
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| "Invalid port in CONNECT authority".to_string())?;
        if port == 0 {
            return Err("Port 0 is invalid in CONNECT authority".into());
        }
        let host = normalize_connect_host(trimmed)?;
        return Ok(format!("[{host}]:{port}"));
    }
    let Some((raw_host, port_str)) = trimmed.rsplit_once(':') else {
        return Err("CONNECT authority requires explicit host:port".into());
    };
    if raw_host.is_empty() || raw_host.contains(':') {
        return Err("Invalid host in CONNECT authority".into());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "Invalid port in CONNECT authority".to_string())?;
    if port == 0 {
        return Err("Port 0 is invalid in CONNECT authority".into());
    }
    let host = normalize_connect_host(trimmed)?;
    Ok(format!("{host}:{port}"))
}

enum HttpReadError {
    BadRequest(String),
    TooLarge(String),
    Io(String),
}

enum InterceptWaitOutcome {
    Resolved(InterceptResolution),
    TimedOut,
}

struct ListenerDropSignal(Option<oneshot::Sender<()>>);

impl Drop for ListenerDropSignal {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

struct RunningProxy {
    bind_addr: String,
    shutdown_tx: watch::Sender<bool>,
    accept_handle: JoinHandle<()>,
    listener_closed_rx: oneshot::Receiver<()>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterceptedRequest {
    pub id: String,
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: String,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterceptResolution {
    pub action: String, // "forward" | "drop"
    pub method: Option<String>,
    pub url: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturedHttpRecord {
    pub id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub url: String,
    pub status: u16,
    pub length: usize,
    pub duration_ms: u64,
    pub tags: Vec<String>,
    pub timestamp: String,
    pub req_headers: HashMap<String, String>,
    pub req_body: String,
    pub res_headers: HashMap<String, String>,
    pub res_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
}

struct PendingInterceptEntry {
    request: InterceptedRequest,
    tx: oneshot::Sender<InterceptResolution>,
}

type PendingInterceptMap = Arc<Mutex<HashMap<String, PendingInterceptEntry>>>;

#[derive(Clone)]
struct DefaultProxyEventHooks {
    on_capture: Arc<dyn Fn(CapturedHttpRecord) + Send + Sync>,
    on_intercept: Arc<dyn Fn(InterceptedRequest) + Send + Sync>,
    on_intercept_resolved: Arc<dyn Fn(String) + Send + Sync>,
}

pub struct ProxyManager {
    lifecycle_lock: tokio::sync::Mutex<()>,
    running: Mutex<Option<RunningProxy>>,
    draining: Mutex<Vec<(JoinHandle<()>, oneshot::Receiver<()>)>>,
    scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    mandatory_scope_attestation: Arc<AtomicBool>,
    intercept_enabled: Arc<AtomicBool>,
    mitm_enabled: Arc<AtomicBool>,
    allow_insecure_upstream_tls: Arc<AtomicBool>,
    ca_signer: Arc<RwLock<Option<Arc<LocalCaSigner>>>>,
    pending_intercepts: PendingInterceptMap,
    default_event_hooks: Mutex<Option<DefaultProxyEventHooks>>,
}

impl Default for ProxyManager {
    fn default() -> Self {
        Self {
            lifecycle_lock: tokio::sync::Mutex::new(()),
            running: Mutex::new(None),
            draining: Mutex::new(Vec::new()),
            scope_rules: Arc::new(RwLock::new(Vec::new())),
            // Fail closed by default until operator preferences explicitly switch to lax mode
            mandatory_scope_attestation: Arc::new(AtomicBool::new(true)),
            intercept_enabled: Arc::new(AtomicBool::new(false)),
            mitm_enabled: Arc::new(AtomicBool::new(false)),
            allow_insecure_upstream_tls: Arc::new(AtomicBool::new(false)),
            ca_signer: Arc::new(RwLock::new(None)),
            pending_intercepts: Arc::new(Mutex::new(HashMap::new())),
            default_event_hooks: Mutex::new(None),
        }
    }
}

impl ProxyManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_scope_rules(&self, rules: Vec<ScopeRule>) {
        if let Ok(mut guard) = self.scope_rules.write() {
            *guard = rules;
        }
    }

    pub fn set_mandatory_scope_attestation(&self, mandatory: bool) {
        self.mandatory_scope_attestation.store(mandatory, Ordering::SeqCst);
    }

    pub fn is_mandatory_scope_attestation(&self) -> bool {
        self.mandatory_scope_attestation.load(Ordering::SeqCst)
    }

    /// Enables or disables dynamic HTTPS/TLS MITM decryption on CONNECT tunnels.
    /// Automatically provisions the local `abliterated.tools` Root CA if missing.
    pub fn set_mitm_enabled(&self, enabled: bool) -> Result<bool, String> {
        if enabled {
            let _ = generate_local_ca(false)?;
            let signer = Arc::new(LocalCaSigner::load_default()?);
            if let Ok(mut guard) = self.ca_signer.write() {
                *guard = Some(signer);
            }
            self.mitm_enabled.store(true, Ordering::SeqCst);
            Ok(true)
        } else {
            self.mitm_enabled.store(false, Ordering::SeqCst);
            Ok(false)
        }
    }

    pub fn reload_ca_signer(&self) {
        if let Ok(signer) = LocalCaSigner::load_default() {
            if let Ok(mut guard) = self.ca_signer.write() {
                *guard = Some(Arc::new(signer));
            }
        }
    }

    pub fn register_default_event_hooks<F, G, H>(
        &self,
        on_capture: F,
        on_intercept: G,
        on_intercept_resolved: H,
    ) where
        F: Fn(CapturedHttpRecord) + Send + Sync + 'static,
        G: Fn(InterceptedRequest) + Send + Sync + 'static,
        H: Fn(String) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.default_event_hooks.lock() {
            *guard = Some(DefaultProxyEventHooks {
                on_capture: Arc::new(on_capture),
                on_intercept: Arc::new(on_intercept),
                on_intercept_resolved: Arc::new(on_intercept_resolved),
            });
        }
    }

    pub async fn start_with_default_hooks(
        &self,
        host: String,
        port: u16,
        scope_rules: Vec<ScopeRule>,
        initial_mitm: Option<bool>,
        initial_insecure_tls: Option<bool>,
    ) -> Result<String, String> {
        let hooks = self
            .default_event_hooks
            .lock()
            .ok()
            .and_then(|g| g.clone());
        match hooks {
            Some(h) => {
                let on_cap = Arc::clone(&h.on_capture);
                let on_int = Arc::clone(&h.on_intercept);
                let on_res = Arc::clone(&h.on_intercept_resolved);
                self.start_with_options(
                    host,
                    port,
                    scope_rules,
                    initial_mitm,
                    initial_insecure_tls,
                    move |rec| on_cap(rec),
                    move |req| on_int(req),
                    move |id| on_res(id),
                )
                .await
            }
            None => {
                self.start_with_options(
                    host,
                    port,
                    scope_rules,
                    initial_mitm,
                    initial_insecure_tls,
                    |_| {},
                    |_| {},
                    |_| {},
                )
                .await
            }
        }
    }

    pub fn list_pending_intercepts(&self) -> Vec<InterceptedRequest> {
        if let Ok(map) = self.pending_intercepts.lock() {
            let mut items: Vec<InterceptedRequest> =
                map.values().map(|e| e.request.clone()).collect();
            items.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));
            items
        } else {
            Vec::new()
        }
    }

    /// Lists only pending intercepts belonging to `workspace_root` (or untagged intercepts).
    pub fn list_pending_intercepts_for_workspace(&self, workspace_root: &str) -> Vec<InterceptedRequest> {
        let want_ws = canonicalize_workspace_tag(workspace_root);
        if let Ok(map) = self.pending_intercepts.lock() {
            let mut items: Vec<InterceptedRequest> = map
                .values()
                .filter(|e| match (&e.request.workspace_root, &want_ws) {
                    (None, _) => true,
                    (Some(ws), Some(want)) => canonicalize_workspace_tag(ws)
                        .is_some_and(|c| abliterated_platform::paths_equal_platform(&c, want)),
                    (Some(_), None) => false,
                })
                .map(|e| e.request.clone())
                .collect();
            items.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));
            items
        } else {
            Vec::new()
        }
    }

    pub fn drop_all_pending_intercepts(&self) {
        if let Ok(mut map) = self.pending_intercepts.lock() {
            for (_, entry) in map.drain() {
                let _ = entry.tx.send(InterceptResolution {
                    action: "drop".to_string(),
                    method: None,
                    url: None,
                    headers: None,
                    body: None,
                });
            }
        }
    }

    /// Drops only pending intercepts belonging to `workspace_root` (or untagged), returning dropped count.
    pub fn drop_all_pending_intercepts_for_workspace(&self, workspace_root: &str) -> usize {
        let want_ws = canonicalize_workspace_tag(workspace_root);
        let mut dropped = 0usize;
        if let Ok(mut map) = self.pending_intercepts.lock() {
            let drop_ids: Vec<String> = map
                .iter()
                .filter(|(_, e)| match (&e.request.workspace_root, &want_ws) {
                    (None, _) => true,
                    (Some(ws), Some(want)) => canonicalize_workspace_tag(ws)
                        .is_some_and(|c| abliterated_platform::paths_equal_platform(&c, want)),
                    (Some(_), None) => false,
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in drop_ids {
                if let Some(entry) = map.remove(&id) {
                    dropped += 1;
                    let _ = entry.tx.send(InterceptResolution {
                        action: "drop".to_string(),
                        method: None,
                        url: None,
                        headers: None,
                        body: None,
                    });
                }
            }
        }
        dropped
    }

    /// Atomically disables Breakpoint Intercept AND drops all currently held requests (fail-closed),
    /// eliminating the window where disabling intercept first could auto-forward destructive requests
    /// across workspace switches or removals.
    pub fn drop_all_and_disable_intercept(&self) {
        if let Ok(mut map) = self.pending_intercepts.lock() {
            self.intercept_enabled.store(false, Ordering::SeqCst);
            for (_, entry) in map.drain() {
                let _ = entry.tx.send(InterceptResolution {
                    action: "drop".to_string(),
                    method: None,
                    url: None,
                    headers: None,
                    body: None,
                });
            }
        } else {
            self.intercept_enabled.store(false, Ordering::SeqCst);
        }
    }

    pub fn set_intercept_enabled(&self, enabled: bool) {
        if !enabled {
            // Acquire pending_intercepts BEFORE flipping intercept_enabled so no worker can insert
            // between the flag flip and map drain (Fixes TOCTOU race).
            if let Ok(mut map) = self.pending_intercepts.lock() {
                self.intercept_enabled.store(false, Ordering::SeqCst);
                for (_, entry) in map.drain() {
                    let _ = entry.tx.send(InterceptResolution {
                        action: "forward".to_string(),
                        method: None,
                        url: None,
                        headers: None,
                        body: None,
                    });
                }
            } else {
                self.intercept_enabled.store(false, Ordering::SeqCst);
            }
        } else {
            self.intercept_enabled.store(true, Ordering::SeqCst);
        }
    }

    pub fn resolve_intercept(&self, id: &str, resolution: InterceptResolution) -> bool {
        if let Ok(mut map) = self.pending_intercepts.lock() {
            if let Some(entry) = map.remove(id) {
                let _ = entry.tx.send(resolution);
                return true;
            }
        }
        false
    }

    /// Resolves a pending intercept only if it belongs to `workspace_root` (or is untagged).
    pub fn resolve_intercept_for_workspace(
        &self,
        id: &str,
        workspace_root: &str,
        resolution: InterceptResolution,
    ) -> bool {
        let want_ws = canonicalize_workspace_tag(workspace_root);
        if let Ok(mut map) = self.pending_intercepts.lock() {
            let allowed = map.get(id).is_some_and(|e| match (&e.request.workspace_root, &want_ws) {
                (None, _) => true,
                (Some(ws), Some(want)) => canonicalize_workspace_tag(ws)
                    .is_some_and(|c| abliterated_platform::paths_equal_platform(&c, want)),
                (Some(_), None) => false,
            });
            if !allowed {
                return false;
            }
            if let Some(entry) = map.remove(id) {
                let _ = entry.tx.send(resolution);
                return true;
            }
        }
        false
    }

    pub fn is_running(&self) -> bool {
        self.running
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|r| !*r.shutdown_tx.borrow() && !r.accept_handle.is_finished()))
            .unwrap_or(false)
    }

    pub fn is_mitm_enabled(&self) -> bool {
        self.mitm_enabled.load(Ordering::SeqCst)
    }

    pub fn is_intercept_enabled(&self) -> bool {
        self.intercept_enabled.load(Ordering::SeqCst)
    }

    pub fn set_allow_insecure_upstream_tls(&self, enabled: bool) {
        self.allow_insecure_upstream_tls
            .store(enabled, Ordering::SeqCst);
    }

    pub fn is_allow_insecure_upstream_tls(&self) -> bool {
        self.allow_insecure_upstream_tls.load(Ordering::SeqCst)
    }

    /// Returns `true` when the global proxy is unbound OR bound to `workspace_root` (canonicalized).
    pub fn is_workspace_owner(&self, workspace_root: &str) -> bool {
        let Some(active) = current_active_proxy_workspace() else {
            return true;
        };
        let Some(candidate) = canonicalize_workspace_tag(workspace_root) else {
            return false;
        };
        abliterated_platform::paths_equal_platform(&active, &candidate)
    }

    pub fn running_bind_addr(&self) -> Option<String> {
        self.running.lock().ok().and_then(|g| {
            g.as_ref().and_then(|r| {
                if !*r.shutdown_tx.borrow() && !r.accept_handle.is_finished() {
                    Some(r.bind_addr.clone())
                } else {
                    None
                }
            })
        })
    }

    pub fn running_bind_addr_for_workspace(&self, workspace_root: &str) -> Option<String> {
        if workspace_root.trim().is_empty() || !self.is_workspace_owner(workspace_root) {
            return None;
        }
        self.running_bind_addr()
    }

    /// Synchronously stops the proxy, failing CLOSED by dropping all held breakpoint requests
    /// and queueing the aborted accept task so a subsequent `start()` / `stop_async()` awaits full socket release.
    pub fn stop(&self) {
        ACTIVE_LOCAL_PROXY_PORT.store(0, Ordering::SeqCst);
        self.drop_all_and_disable_intercept();
        if let Ok(mut guard) = self.running.lock() {
            if let Some(prev) = guard.take() {
                let _ = prev.shutdown_tx.send(true);
                prev.accept_handle.abort();
                if let Ok(mut draining) = self.draining.lock() {
                    if draining.len() > 16 {
                        draining.retain(|(h, _)| !h.is_finished());
                    }
                    draining.push((prev.accept_handle, prev.listener_closed_rx));
                }
            }
        }
    }

    async fn stop_locked(&self) {
        ACTIVE_LOCAL_PROXY_PORT.store(0, Ordering::SeqCst);
        self.drop_all_and_disable_intercept();
        // Always take `self.running` BEFORE draining `self.draining` to match `stop()`'s
        // lock order (`running` -> `draining`) and eliminate the race window where a concurrent
        // `stop()` moves `prev` into `draining` after `stop_locked()` already drained it.
        let prev = self.running.lock().ok().and_then(|mut guard| guard.take());
        let mut handles_to_await: Vec<(JoinHandle<()>, oneshot::Receiver<()>)> = self
            .draining
            .lock()
            .ok()
            .map(|mut d| d.drain(..).collect())
            .unwrap_or_default();
        if let Some(mut prev) = prev {
            let _ = prev.shutdown_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(2), &mut prev.accept_handle)
                .await
                .is_err()
            {
                prev.accept_handle.abort();
                handles_to_await.push((prev.accept_handle, prev.listener_closed_rx));
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(1), prev.listener_closed_rx).await;
            }
        }
        for (handle, closed_rx) in handles_to_await {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(1), closed_rx).await;
        }
    }

    /// Stops the proxy, fails CLOSED on all held intercepts, and awaits listener release so an immediate restart never hits EADDRINUSE.
    pub async fn stop_async(&self) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await;
    }

    /// Starts a loopback-only local HTTP proxy gated by the active RoE Scope Broker,
    /// with optional live Breakpoint Intercept Queue (`Forward` / `Modify` / `Drop`).
    pub async fn start<F, G, H>(
        &self,
        host: String,
        port: u16,
        scope_rules: Vec<ScopeRule>,
        on_capture: F,
        on_intercept: G,
        on_intercept_resolved: H,
    ) -> Result<String, String>
    where
        F: Fn(CapturedHttpRecord) + Send + Sync + 'static,
        G: Fn(InterceptedRequest) + Send + Sync + 'static,
        H: Fn(String) + Send + Sync + 'static,
    {
        self.start_with_options(
            host,
            port,
            scope_rules,
            None,
            None,
            on_capture,
            on_intercept,
            on_intercept_resolved,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_options<F, G, H>(
        &self,
        host: String,
        port: u16,
        scope_rules: Vec<ScopeRule>,
        initial_mitm: Option<bool>,
        initial_insecure_tls: Option<bool>,
        on_capture: F,
        on_intercept: G,
        on_intercept_resolved: H,
    ) -> Result<String, String>
    where
        F: Fn(CapturedHttpRecord) + Send + Sync + 'static,
        G: Fn(InterceptedRequest) + Send + Sync + 'static,
        H: Fn(String) + Send + Sync + 'static,
    {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await;
        if let Some(insecure) = initial_insecure_tls {
            self.allow_insecure_upstream_tls.store(insecure, Ordering::SeqCst);
        }
        if let Some(mitm) = initial_mitm {
            if mitm {
                self.set_mitm_enabled(true)?;
            } else {
                self.mitm_enabled.store(false, Ordering::SeqCst);
            }
        }

        // Restrict bind host to loopback so the local proxy can never be exposed as an open LAN relay
        let clean_host = host.trim();
        let is_loopback = matches!(clean_host, "127.0.0.1" | "localhost" | "::1");
        if !is_loopback {
            return Err(format!(
                "Refusing to bind unauthenticated local proxy on non-loopback address '{clean_host}'. Use 127.0.0.1 or ::1."
            ));
        }

        let addr = if clean_host.contains(':') && !clean_host.starts_with('[') {
            format!("[{clean_host}]:{port}")
        } else {
            format!("{clean_host}:{port}")
        };
        let mut listener_res = TcpListener::bind(&addr).await;
        if let Err(ref e) = listener_res {
            if e.kind() == std::io::ErrorKind::AddrInUse && port != 0 {
                // Brief bounded backoff absorbs transient OS socket-teardown / Darwin pre-FIOCLEX fd inheritance races
                for _ in 0..8 {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    listener_res = TcpListener::bind(&addr).await;
                    if listener_res.is_ok() {
                        break;
                    }
                }
            }
        }
        let listener = listener_res
            .map_err(|e| format!("Failed to bind proxy listener on {addr}: {e}"))?;
        let local_addr = listener.local_addr().ok();
        let bound_port = local_addr.map(|a| a.port()).unwrap_or(port);
        let bound_addr = local_addr.map(|a| a.to_string()).unwrap_or(addr);
        ACTIVE_LOCAL_PROXY_PORT.store(bound_port, Ordering::SeqCst);

        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("Proxy HTTP client init failed: {e}"))?;
        let insecure_client = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .connect_timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("Proxy insecure HTTP client init failed: {e}"))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        self.update_scope_rules(scope_rules);
        // Opportunistically load existing CA signer off the Tokio async worker thread
        if self.ca_signer.read().map(|g| g.is_none()).unwrap_or(true) {
            let loaded = tokio::task::spawn_blocking(LocalCaSigner::load_default)
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(Arc::new);
            if let Some(signer) = loaded {
                if let Ok(mut guard) = self.ca_signer.write() {
                    if guard.is_none() {
                        *guard = Some(signer);
                    }
                }
            }
        }
        let cb = Arc::new(move |rec: CapturedHttpRecord| {
            // Preserve raw headers/cookies/query params in local operator captures so Repeater replay,
            // cURL export, JWT auto-decode, Set-Cookie inspection, and HTTPQL work faithfully.
            // Secret redaction is enforced strictly at export, bundle, and LLM tool/context boundaries.
            record_live_proxy_capture(&rec);
            on_capture(rec);
        });
        let intercept_cb = Arc::new(on_intercept);
        let resolved_cb = Arc::new(on_intercept_resolved);
        let rules = Arc::clone(&self.scope_rules);
        let mandatory_scope_flag = Arc::clone(&self.mandatory_scope_attestation);
        let intercept_flag = Arc::clone(&self.intercept_enabled);
        let mitm_flag = Arc::clone(&self.mitm_enabled);
        let insecure_tls_flag = Arc::clone(&self.allow_insecure_upstream_tls);
        let ca_signer = Arc::clone(&self.ca_signer);
        let pending_map = Arc::clone(&self.pending_intercepts);
        let conn_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));

        let (closed_tx, listener_closed_rx) = oneshot::channel();
        let accept_handle = tokio::spawn(async move {
            // Declared BEFORE `listener` is moved so Rust LIFO drop order guarantees `close(fd)`
            // completes BEFORE `closed_tx` fires — even if the accept task is aborted.
            let _drop_signal = ListenerDropSignal(Some(closed_tx));
            let listener = listener;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut stream, _peer)) => {
                                let Ok(permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                                    tokio::spawn(async move {
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(1),
                                            stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nProxy connection limit reached."),
                                        )
                                        .await;
                                    });
                                    continue;
                                };
                                let cb_clone = Arc::clone(&cb);
                                let icb_clone = Arc::clone(&intercept_cb);
                                let rcb_clone = Arc::clone(&resolved_cb);
                                let client_clone = client.clone();
                                let insecure_client_clone = insecure_client.clone();
                                let rules_clone = Arc::clone(&rules);
                                let mand_clone = Arc::clone(&mandatory_scope_flag);
                                let iflag_clone = Arc::clone(&intercept_flag);
                                let mflag_clone = Arc::clone(&mitm_flag);
                                let itls_clone = Arc::clone(&insecure_tls_flag);
                                let ca_clone = Arc::clone(&ca_signer);
                                let pmap_clone = Arc::clone(&pending_map);
                                let conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_proxy_conn(
                                        stream,
                                        bound_port,
                                        client_clone,
                                        insecure_client_clone,
                                        rules_clone,
                                        mand_clone,
                                        iflag_clone,
                                        mflag_clone,
                                        itls_clone,
                                        ca_clone,
                                        pmap_clone,
                                        conn_shutdown,
                                        cb_clone,
                                        icb_clone,
                                        rcb_clone,
                                    )
                                    .await;
                                });
                            }
                            Err(_) => {
                                tokio::select! {
                                    biased;
                                    _ = shutdown_rx.changed() => {
                                        if *shutdown_rx.borrow() {
                                            break;
                                        }
                                    }
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                }
                            }
                        }
                    }
                }
            }
            drop(listener);
        });

        if let Ok(mut guard) = self.running.lock() {
            if let Some(prev) = guard.replace(RunningProxy {
                bind_addr: bound_addr.clone(),
                shutdown_tx,
                accept_handle,
                listener_closed_rx,
            }) {
                let _ = prev.shutdown_tx.send(true);
                prev.accept_handle.abort();
            }
        }

        Ok(bound_addr)
    }
}

impl Drop for ProxyManager {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn write_simple_http_error<S>(stream: &mut S, status_line: &str, body: &str)
where
    S: AsyncWrite + Unpin,
{
    let msg = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(msg.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn read_with_deadline<S>(
    stream: &mut S,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
    timeout_msg: &str,
) -> Result<usize, HttpReadError>
where
    S: AsyncRead + Unpin,
{
    let now = tokio::time::Instant::now();
    let Some(remaining) = deadline.checked_duration_since(now) else {
        return Err(HttpReadError::Io(timeout_msg.to_string()));
    };
    let step = remaining.min(Duration::from_secs(10));
    tokio::time::timeout(step, stream.read(buf))
        .await
        .map_err(|_| HttpReadError::Io(timeout_msg.to_string()))?
        .map_err(|e| HttpReadError::Io(e.to_string()))
}

async fn read_chunked_body_with_leftover<S>(
    stream: &mut S,
    mut raw: Vec<u8>,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<(Vec<u8>, Vec<u8>), HttpReadError>
where
    S: AsyncRead + Unpin,
{
    const MAX_LINE_OR_TRAILER_BYTES: usize = 16 * 1024;
    let mut decoded = Vec::new();
    let mut temp = [0u8; 4096];
    let mut chunk_count = 0usize;

    loop {
        // 1. Read until CRLF for the chunk-size line
        let crlf_pos = loop {
            if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if raw.len() > MAX_LINE_OR_TRAILER_BYTES {
                return Err(HttpReadError::BadRequest(
                    "Chunk size header exceeded safety limit".to_string(),
                ));
            }
            let n = read_with_deadline(stream, &mut temp, deadline, "Chunked body read timed out")
                .await?;
            if n == 0 {
                return Err(HttpReadError::BadRequest(
                    "Unexpected EOF reading chunked transfer header".to_string(),
                ));
            }
            raw.extend_from_slice(&temp[..n]);
        };

        let size_bytes = &raw[..crlf_pos];
        if size_bytes
            .iter()
            .any(|&b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(HttpReadError::BadRequest(
                "Invalid bare CR/LF or control byte in chunk size line".to_string(),
            ));
        }
        let size_line = std::str::from_utf8(size_bytes)
            .map_err(|_| HttpReadError::BadRequest("Invalid UTF-8 in chunk size line".to_string()))?;
        let hex_part = match size_line.split_once(';') {
            Some((raw_size, _ext)) => raw_size.trim_end_matches([' ', '\t']),
            None => size_line,
        };
        if hex_part.is_empty()
            || hex_part.starts_with([' ', '\t'])
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(HttpReadError::BadRequest(format!(
                "Invalid chunked transfer size '{hex_part}'"
            )));
        }
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| HttpReadError::BadRequest("Chunk size overflow".to_string()))?;
        raw.drain(..crlf_pos + 2);

        if chunk_size == 0 {
            // Drain optional trailer headers until terminating empty line (\r\n)
            let mut trailer_bytes = 0usize;
            loop {
                let line_end = loop {
                    if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    if raw.len() > MAX_LINE_OR_TRAILER_BYTES {
                        return Err(HttpReadError::BadRequest(
                            "Chunked trailers exceeded safety limit".to_string(),
                        ));
                    }
                    let n = read_with_deadline(
                        stream,
                        &mut temp,
                        deadline,
                        "Chunked trailer read timed out",
                    )
                    .await?;
                    if n == 0 {
                        return Err(HttpReadError::BadRequest(
                            "Unexpected EOF reading chunked terminator".to_string(),
                        ));
                    }
                    raw.extend_from_slice(&temp[..n]);
                };
                if line_end == 0 {
                    raw.drain(..2);
                    return Ok((decoded, raw));
                }
                let trailer_line = &raw[..line_end];
                if trailer_line
                    .iter()
                    .any(|&b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
                {
                    return Err(HttpReadError::BadRequest(
                        "Invalid bare CR/LF or control byte in chunked trailer".to_string(),
                    ));
                }
                trailer_bytes = trailer_bytes.saturating_add(line_end + 2);
                if trailer_bytes > MAX_LINE_OR_TRAILER_BYTES {
                    return Err(HttpReadError::BadRequest(
                        "Chunked trailers exceeded safety limit".to_string(),
                    ));
                }
                raw.drain(..line_end + 2);
            }
        }

        chunk_count += 1;
        if chunk_count > MAX_HTTP_CHUNKS {
            return Err(HttpReadError::BadRequest(format!(
                "Chunked request exceeded maximum of {MAX_HTTP_CHUNKS} chunks"
            )));
        }

        if decoded.len().saturating_add(chunk_size) > max_bytes {
            return Err(HttpReadError::TooLarge(format!(
                "Chunked request body exceeded {} MiB limit",
                max_bytes / (1024 * 1024)
            )));
        }

        let needed = chunk_size + 2;
        while raw.len() < needed {
            let n = read_with_deadline(
                stream,
                &mut temp,
                deadline,
                "Chunked body payload read timed out",
            )
            .await?;
            if n == 0 {
                return Err(HttpReadError::BadRequest(
                    "Unexpected EOF reading chunked payload".to_string(),
                ));
            }
            raw.extend_from_slice(&temp[..n]);
        }

        if &raw[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(HttpReadError::BadRequest(
                "Malformed chunked transfer framing (missing CRLF)".to_string(),
            ));
        }
        decoded.extend_from_slice(&raw[..chunk_size]);
        raw.drain(..needed);
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_http_tchar)
}

fn has_illegal_http_header_value_bytes(val: &str) -> bool {
    val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

#[cfg(test)]
async fn read_full_http_request<S>(stream: &mut S) -> Result<(String, Vec<u8>), HttpReadError>
where
    S: AsyncRead + Unpin,
{
    let mut leftover = Vec::new();
    read_full_http_request_buffered(stream, &mut leftover).await
}

async fn read_full_http_request_buffered<S>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
) -> Result<(String, Vec<u8>), HttpReadError>
where
    S: AsyncRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + MAX_HTTP_READ_DURATION;
    let mut buf = std::mem::take(leftover);
    if buf.capacity() < 8192 {
        buf.reserve(8192 - buf.capacity());
    }
    let mut temp = [0u8; 4096];
    let mut header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");

    // 1. Read until \r\n\r\n (cap headers at 64 KiB within overall request deadline)
    while header_end.is_none() {
        if buf.len() > 65_536 {
            return Err(HttpReadError::BadRequest(
                "HTTP request headers exceeded 64 KiB".to_string(),
            ));
        }
        let n = read_with_deadline(
            stream,
            &mut temp,
            deadline,
            "Proxy request header read timed out",
        )
        .await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
        if buf.len() > 65_536 {
            return Err(HttpReadError::BadRequest(
                "HTTP request headers exceeded 64 KiB".to_string(),
            ));
        }
    }

    let Some(end_idx) = header_end else {
        if buf.is_empty() {
            // Clean idle EOF with zero bytes transmitted
            return Ok((String::new(), Vec::new()));
        }
        return Err(HttpReadError::BadRequest(
            "Incomplete HTTP request headers before client EOF".to_string(),
        ));
    };

    let head = String::from_utf8_lossy(&buf[..end_idx]).to_string();
    let mut body_bytes = buf[end_idx + 4..].to_vec();

    // Split strictly on CRLF and enforce RFC 9110 header syntax (reject bare CR/LF,
    // obs-fold continuation lines, whitespace before ':', missing ':', and non-tchar header names).
    let mut head_lines = head.split("\r\n");
    let req_line = head_lines.next().unwrap_or("");
    if req_line.is_empty() || req_line.contains('\r') || req_line.contains('\n') {
        return Err(HttpReadError::BadRequest(
            "Malformed HTTP request line (bare CR/LF rejected)".to_string(),
        ));
    }

    let mut content_len: Option<usize> = None;
    let mut transfer_codings: Vec<String> = Vec::new();
    for line in head_lines {
        if line.contains('\r') || line.contains('\n') {
            return Err(HttpReadError::BadRequest(
                "Malformed HTTP header framing (bare CR/LF rejected)".to_string(),
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpReadError::BadRequest(
                "Obsolete HTTP header line folding (obs-fold) rejected".to_string(),
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpReadError::BadRequest(
                "Malformed HTTP header line missing ':' separator".to_string(),
            ));
        };
        if !is_valid_http_header_name(k) {
            return Err(HttpReadError::BadRequest(
                "Malformed HTTP header field-name rejected".to_string(),
            ));
        }
        if has_illegal_http_header_value_bytes(v) {
            return Err(HttpReadError::BadRequest(
                "Malformed HTTP header field-value control characters rejected".to_string(),
            ));
        }
        let key = k;
        let val = v.trim_matches(|c| c == ' ' || c == '\t');
        if key.eq_ignore_ascii_case("content-length") {
            for part in val.split(',') {
                let p = part.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HttpReadError::BadRequest(format!(
                        "Invalid Content-Length header '{val}'"
                    )));
                }
                let parsed = p.parse::<usize>().map_err(|_| {
                    HttpReadError::TooLarge("Content-Length overflow".to_string())
                })?;
                if let Some(prev) = content_len {
                    if prev != parsed {
                        return Err(HttpReadError::BadRequest(
                            "Conflicting duplicate Content-Length headers rejected".to_string(),
                        ));
                    }
                } else {
                    content_len = Some(parsed);
                }
            }
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            for coding in val.split(',') {
                let c = coding.trim().to_ascii_lowercase();
                if !c.is_empty() {
                    transfer_codings.push(c);
                }
            }
        }
    }

    if !transfer_codings.is_empty() && content_len.is_some() {
        return Err(HttpReadError::BadRequest(
            "Conflicting Transfer-Encoding and Content-Length headers rejected".to_string(),
        ));
    }

    if !transfer_codings.is_empty() {
        if transfer_codings.len() != 1 || transfer_codings[0] != "chunked" {
            return Err(HttpReadError::BadRequest(format!(
                "Unsupported Transfer-Encoding '{}'",
                transfer_codings.join(", ")
            )));
        }
        let (decoded, rem) =
            read_chunked_body_with_leftover(stream, body_bytes, MAX_PROXY_REQ_BYTES, deadline).await?;
        *leftover = rem;
        return Ok((head, decoded));
    }

    let expected_len = content_len.unwrap_or(0);
    if expected_len > MAX_PROXY_REQ_BYTES {
        return Err(HttpReadError::TooLarge(format!(
            "HTTP request body exceeded {} MiB limit",
            MAX_PROXY_REQ_BYTES / (1024 * 1024)
        )));
    }

    while body_bytes.len() < expected_len {
        let n = read_with_deadline(
            stream,
            &mut temp,
            deadline,
            "Proxy request body read timed out",
        )
        .await?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "Truncated HTTP request body before Content-Length satisfied".to_string(),
            ));
        }
        body_bytes.extend_from_slice(&temp[..n]);
    }
    if body_bytes.len() > expected_len {
        *leftover = body_bytes.split_off(expected_len);
    }

    Ok((head, body_bytes))
}

fn is_loopback_host(raw_host: &str) -> bool {
    let trimmed = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed == "localhost" || trimmed.ends_with(".localhost") {
        return true;
    }
    let check_ip = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    };
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return check_ip(ip);
    }
    // Canonicalize alternative WHATWG IPv4 encodings (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`, `0`)
    if let Ok(parsed) = url::Url::parse(&format!("http://{trimmed}")) {
        match parsed.host() {
            Some(url::Host::Ipv4(v4)) => return check_ip(std::net::IpAddr::V4(v4)),
            Some(url::Host::Ipv6(v6)) => return check_ip(std::net::IpAddr::V6(v6)),
            Some(url::Host::Domain(dom)) => {
                let d = dom.trim_end_matches('.');
                return d.eq_ignore_ascii_case("localhost") || d.ends_with(".localhost");
            }
            None => {}
        }
    }
    false
}

fn is_proxy_self_authority(clean_authority: &str, bound_port: u16) -> bool {
    if bound_port == 0 {
        return false;
    }
    let parsed_host_port = if let Some(rest) = clean_authority.strip_prefix('[') {
        rest.split_once(']')
            .and_then(|(h, tail)| tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).map(|p| (h, p)))
    } else {
        clean_authority
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h, port)))
    };
    parsed_host_port.is_some_and(|(host, port)| port == bound_port && is_loopback_host(host))
}

fn is_proxy_self_url(raw_url: &str, bound_port: u16) -> bool {
    if bound_port == 0 {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    parsed.port_or_known_default() == Some(bound_port) && is_loopback_host(host)
}

#[derive(Debug)]
struct InsecureUpstreamCertVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureUpstreamCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

static UPSTREAM_TLS_STRICT: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
static UPSTREAM_TLS_INSECURE: OnceLock<Result<TlsConnector, String>> = OnceLock::new();

pub(crate) fn build_upstream_tls_connector(allow_insecure: bool) -> Result<TlsConnector, String> {
    let cell = if allow_insecure {
        &UPSTREAM_TLS_INSECURE
    } else {
        &UPSTREAM_TLS_STRICT
    };
    cell.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = if allow_insecure {
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol config failed: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureUpstreamCertVerifier))
                .with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol config failed: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        Ok(TlsConnector::from(Arc::new(cfg)))
    })
    .clone()
}

pub(crate) enum UpstreamTunnelStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamTunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamTunnelStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamTunnelStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamTunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamTunnelStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamTunnelStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamTunnelStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamTunnelStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamTunnelStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamTunnelStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

fn split_authority_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("Invalid IPv6 authority '{authority}'"))?;
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in authority '{authority}'"))?
        } else {
            default_port
        };
        Ok((h.to_string(), port))
    } else if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in authority '{authority}'"))?;
        Ok((h.to_string(), port))
    } else {
        Ok((trimmed.to_string(), default_port))
    }
}

async fn perform_http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target_authority: &str,
    username: &str,
    password: Option<&str>,
) -> Result<(), String> {
    let mut connect_req = format!(
        "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\n"
    );
    if !username.is_empty() || password.is_some() {
        let dec_user = percent_decode_lossy(username);
        let dec_pass = password.map(percent_decode_lossy).unwrap_or_default();
        let creds = format!("{dec_user}:{dec_pass}");
        connect_req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            BASE64_STD.encode(creds.as_bytes())
        ));
    }
    connect_req.push_str("\r\n");
    stream
        .write_all(connect_req.as_bytes())
        .await
        .map_err(|e| format!("Upstream CONNECT write failed: {e}"))?;
    let mut resp_buf = [0u8; 2048];
    let mut total = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    // Read 1 byte at a time until `\r\n\r\n` so server-first tunnel bytes coalesced in the
    // same TCP segment are never consumed and discarded.
    while total < resp_buf.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("Upstream CONNECT handshake timed out".to_string());
        }
        match tokio::time::timeout(rem, stream.read(&mut resp_buf[total..total + 1])).await {
            Ok(Ok(0)) => return Err("Upstream proxy closed connection during CONNECT".to_string()),
            Ok(Err(e)) => return Err(format!("Upstream CONNECT read error: {e}")),
            Err(_) => return Err("Upstream CONNECT handshake timed out".to_string()),
            Ok(Ok(n)) => {
                total += n;
                if total >= 4 && &resp_buf[total - 4..total] == b"\r\n\r\n" {
                    let head = String::from_utf8_lossy(&resp_buf[..total]);
                    let first_line = head.lines().next().unwrap_or("").trim();
                    let mut parts = first_line.split_whitespace();
                    let is_http_200 = parts
                        .next()
                        .is_some_and(|v| v.starts_with("HTTP/1."))
                        && parts.next() == Some("200");
                    if is_http_200 {
                        return Ok(());
                    }
                    let shown = if first_line.is_empty() { "non-200" } else { first_line };
                    return Err(format!("Upstream CONNECT rejected ({shown})"));
                }
            }
        }
    }
    Err("Upstream CONNECT response headers exceeded 2 KiB".to_string())
}

async fn perform_socks5_connect_handshake(
    stream: &mut TcpStream,
    target_authority: &str,
    username: &str,
    password: Option<&str>,
) -> Result<(), String> {
    let has_auth = !username.is_empty() || password.is_some();
    let greeting: Vec<u8> = if has_auth {
        vec![0x05, 0x02, 0x00, 0x02]
    } else {
        vec![0x05, 0x01, 0x00]
    };
    stream
        .write_all(&greeting)
        .await
        .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;
    let mut method_resp = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut method_resp))
        .await
        .map_err(|_| "SOCKS5 greeting timed out".to_string())?
        .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
    if method_resp[0] != 0x05 {
        return Err("Invalid SOCKS5 server version".to_string());
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            if !has_auth {
                return Err("SOCKS5 proxy requires username/password authentication".to_string());
            }
            let u = percent_decode_lossy(username).into_bytes();
            let p = password.map(percent_decode_lossy).unwrap_or_default().into_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err("SOCKS5 credentials exceed 255-byte RFC 1929 limit".to_string());
            }
            let mut auth_buf = Vec::with_capacity(3 + u.len() + p.len());
            auth_buf.push(0x01);
            auth_buf.push(u.len() as u8);
            auth_buf.extend_from_slice(&u);
            auth_buf.push(p.len() as u8);
            auth_buf.extend_from_slice(&p);
            stream
                .write_all(&auth_buf)
                .await
                .map_err(|e| format!("SOCKS5 auth write failed: {e}"))?;
            let mut auth_resp = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut auth_resp))
                .await
                .map_err(|_| "SOCKS5 auth timed out".to_string())?
                .map_err(|e| format!("SOCKS5 auth read failed: {e}"))?;
            if auth_resp[1] != 0x00 {
                return Err("SOCKS5 authentication rejected".to_string());
            }
        }
        _ => return Err("SOCKS5 proxy rejected authentication methods".to_string()),
    }

    let (target_host, target_port) = split_authority_host_port(target_authority, 443)?;
    let mut req_buf = Vec::with_capacity(64);
    req_buf.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req_buf.push(0x01);
                req_buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req_buf.push(0x04);
                req_buf.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err("SOCKS5 target hostname invalid or exceeds 255 bytes".to_string());
        }
        req_buf.push(0x03); // ATYP=DOMAINNAME (remote DNS for socks5/socks5h)
        req_buf.push(host_bytes.len() as u8);
        req_buf.extend_from_slice(host_bytes);
    }
    req_buf.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req_buf)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT write failed: {e}"))?;

    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hdr))
        .await
        .map_err(|_| "SOCKS5 CONNECT response timed out".to_string())?
        .map_err(|e| format!("SOCKS5 CONNECT read failed: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT failed (reply code 0x{:02x})", hdr[1]));
    }
    let drain_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len_b = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_b))
                .await
                .map_err(|_| "SOCKS5 bind-addr length timed out".to_string())?
                .map_err(|e| format!("SOCKS5 bind-addr length read failed: {e}"))?;
            (len_b[0] as usize) + 2
        }
        _ => return Err("SOCKS5 returned unsupported address type".to_string()),
    };
    let mut tail = vec![0u8; drain_len];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut tail))
        .await
        .map_err(|_| "SOCKS5 bind-addr tail timed out".to_string())?
        .map_err(|e| format!("SOCKS5 bind-addr tail read failed: {e}"))?;
    Ok(())
}

/// Opens a tunnel stream to `target_authority` (`host:port`), chaining via an active Upstream
/// Proxy Pool (`http://`, TLS-wrapped `https://`, or `socks5://`/`socks5h://`) with failover across
/// up to 3 proxies, credential percent-decoding, self-loop protection, and DNS/CIDR DENY validation.
/// Fails CLOSED if the upstream proxy pool is active and all candidates fail (never leaking egress IP).
pub(crate) async fn connect_tcp_via_optional_pool(
    target_authority: &str,
    bound_port: u16,
    scope_rules: &[ScopeRule],
    allow_insecure_tls: bool,
) -> Result<UpstreamTunnelStream, String> {
    connect_tcp_via_optional_pool_with_options(
        target_authority,
        bound_port,
        scope_rules,
        true,
        "/",
        allow_insecure_tls,
    )
    .await
    .map(|(stream, _label)| stream)
}

#[allow(dead_code)]
pub(crate) async fn connect_tcp_via_optional_pool_with_label(
    target_authority: &str,
    bound_port: u16,
    scope_rules: &[ScopeRule],
    allow_insecure_tls: bool,
) -> Result<(UpstreamTunnelStream, Option<String>), String> {
    connect_tcp_via_optional_pool_with_options(
        target_authority,
        bound_port,
        scope_rules,
        true,
        "/",
        allow_insecure_tls,
    )
    .await
}

pub(crate) async fn connect_tcp_via_optional_pool_with_options(
    target_authority: &str,
    bound_port: u16,
    scope_rules: &[ScopeRule],
    enforce_scope: bool,
    target_path: &str,
    allow_insecure_tls: bool,
) -> Result<(UpstreamTunnelStream, Option<String>), String> {
    // Validate literal target IPs against DENY CIDR & IMDS SSRF guards BEFORE consulting any proxy pool!
    let (target_host_str, target_port_num) = split_authority_host_port(target_authority, 443)?;
    let clean_target_host = target_host_str
        .trim_start_matches('[')
        .trim_end_matches(']');
    if enforce_scope {
        if let Ok(ip) = clean_target_host.parse::<IpAddr>() {
            validate_resolved_ips_for_path_against_scope(
                &[ip],
                Some(target_port_num),
                target_path,
                scope_rules,
            )?;
        }
    }

    let target_is_loopback = is_loopback_url(&format!("https://{target_authority}"));
    let mut tried_proxy_ids: Vec<String> = Vec::new();
    let mut attempted_pool = false;
    let mut last_pool_err: Option<String> = None;

    for _attempt in 0..3 {
        let Some(sel) = global_proxy_pool().select_next_excluding_for_target(
            false,
            target_is_loopback,
            &tried_proxy_ids,
        ) else {
            break;
        };
        // For non-socks5h proxies (where local DNS does not defeat remote-DNS OPSEC), also reject
        // domain targets that resolve locally to forbidden IMDS or RoE DENY CIDR ranges.
        if enforce_scope && sel.scheme != "socks5h" && clean_target_host.parse::<IpAddr>().is_err() {
            if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::lookup_host((clean_target_host, target_port_num)),
            )
            .await
            {
                let ips: Vec<IpAddr> = addrs.map(|s| s.ip()).collect();
                if !ips.is_empty() {
                    validate_resolved_ips_for_path_against_scope(
                        &ips,
                        Some(target_port_num),
                        target_path,
                        scope_rules,
                    )?;
                }
            }
        }
        attempted_pool = true;
        tried_proxy_ids.push(sel.id.clone());

        if is_proxy_self_url(&sel.raw_url, bound_port) {
            let msg = "Skipped upstream proxy pointing to local proxy listener itself".to_string();
            global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
            last_pool_err = Some(msg);
            continue;
        }
        let Ok(pu) = url::Url::parse(&sel.raw_url) else {
            let msg = format!("Upstream proxy '{}' has invalid URL", sel.masked_url);
            global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
            last_pool_err = Some(msg);
            continue;
        };
        let (Some(ph), Some(pp)) = (pu.host_str(), pu.port_or_known_default()) else {
            let msg = format!("Upstream proxy '{}' missing host or port", sel.masked_url);
            global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
            last_pool_err = Some(msg);
            continue;
        };
        let clean_ph = ph.trim_start_matches('[').trim_end_matches(']');
        // Resolve upstream proxy DNS and reject metadata/link-local targets
        let proxy_sock: Vec<SocketAddr> = match tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host((clean_ph, pp)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                let resolved: Vec<SocketAddr> = addrs.collect();
                if let Some(bad) = resolved.iter().find(|a| is_forbidden_proxy_ip(a.ip())) {
                    let msg = format!(
                        "Upstream proxy '{}' resolved to forbidden metadata/link-local IP {}",
                        sel.masked_url,
                        bad.ip()
                    );
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                    last_pool_err = Some(msg);
                    continue;
                }
                if resolved.is_empty() {
                    let msg = format!("Upstream proxy '{}' DNS returned no addresses", sel.masked_url);
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                    last_pool_err = Some(msg);
                    continue;
                }
                resolved
            }
            Ok(Err(e)) => {
                let clean = sanitize_proxy_error(&e.to_string(), &sel);
                global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean.clone()));
                last_pool_err = Some(format!("Upstream proxy '{}' DNS failed: {clean}", sel.masked_url));
                continue;
            }
            Err(_) => {
                let msg = format!("Upstream proxy '{}' DNS lookup timed out", sel.masked_url);
                global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                last_pool_err = Some(msg);
                continue;
            }
        };

        let started = Instant::now();
        let mut connect_res: Result<TcpStream, String> = Err("No validated proxy addresses".into());
        for sock in proxy_sock.iter().copied() {
            match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(sock)).await {
                Ok(Ok(s)) => {
                    connect_res = Ok(s);
                    break;
                }
                Ok(Err(e)) => {
                    connect_res = Err(sanitize_proxy_error(&e.to_string(), &sel));
                }
                Err(_) => {
                    connect_res = Err("Upstream proxy connect timeout".to_string());
                }
            }
        }
        let mut tcp_stream = match connect_res {
            Ok(s) => s,
            Err(clean) => {
                global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean.clone()));
                last_pool_err = Some(format!("Upstream proxy '{}' unreachable: {clean}", sel.masked_url));
                continue;
            }
        };

        let tunnel_res: Result<UpstreamTunnelStream, String> = match pu.scheme() {
            "http" => {
                perform_http_connect_handshake(
                    &mut tcp_stream,
                    target_authority,
                    pu.username(),
                    pu.password(),
                )
                .await
                .map(|()| UpstreamTunnelStream::Plain(tcp_stream))
            }
            "https" => {
                match build_upstream_tls_connector(allow_insecure_tls).and_then(|conn| {
                    rustls_pki_types::ServerName::try_from(clean_ph.to_string())
                        .map(|sn| (conn, sn))
                        .map_err(|_| format!("Invalid TLS proxy server name '{clean_ph}'"))
                }) {
                    Ok((connector, server_name)) => {
                        match tokio::time::timeout(
                            Duration::from_secs(10),
                            connector.connect(server_name, tcp_stream),
                        )
                        .await
                        {
                            Ok(Ok(mut tls_stream)) => perform_http_connect_handshake(
                                &mut tls_stream,
                                target_authority,
                                pu.username(),
                                pu.password(),
                            )
                            .await
                            .map(|()| UpstreamTunnelStream::Tls(Box::new(tls_stream))),
                            Ok(Err(e)) => Err(format!("HTTPS proxy TLS handshake failed: {e}")),
                            Err(_) => Err("HTTPS proxy TLS handshake timed out".to_string()),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            "socks5" | "socks5h" => perform_socks5_connect_handshake(
                &mut tcp_stream,
                target_authority,
                pu.username(),
                pu.password(),
            )
            .await
            .map(|()| UpstreamTunnelStream::Plain(tcp_stream)),
            other => Err(format!(
                "Unsupported upstream proxy scheme '{other}' for CONNECT tunnel"
            )),
        };

        match tunnel_res {
            Ok(stream) => {
                global_proxy_pool().record_outcome(
                    &sel.id,
                    true,
                    Some(started.elapsed().as_millis() as u64),
                    None,
                );
                return Ok((stream, Some(sel.masked_url.clone())));
            }
            Err(e) => {
                let clean = sanitize_proxy_error(&e, &sel);
                global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean.clone()));
                last_pool_err = Some(format!(
                    "Upstream proxy '{}' failed for {target_authority}: {clean}",
                    sel.masked_url
                ));
            }
        }
    }

    if attempted_pool {
        return Err(last_pool_err.unwrap_or_else(|| {
            format!("All upstream proxies failed for {target_authority} (fail-closed)")
        }));
    }

    // Direct TCP connect: resolve DNS once, validate every IP against RoE CIDR/IP DENY rules, and pin SocketAddr
    let (host_str, port) = split_authority_host_port(target_authority, 443)?;
    let resolved: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host_str.as_str(), port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timeout for {target_authority}"))?
    .map_err(|e| format!("DNS lookup failed for {target_authority}: {e}"))?
    .collect();
    if resolved.is_empty() {
        return Err(format!("DNS returned no addresses for {target_authority}"));
    }
    if enforce_scope {
        let ips: Vec<IpAddr> = resolved.iter().map(|s| s.ip()).collect();
        validate_resolved_ips_for_path_against_scope(&ips, Some(port), target_path, scope_rules)?;
    }
    // Try all validated resolved addresses (e.g. IPv6 ::1 + IPv4 127.0.0.1 for `localhost`, or dual-stack hosts)
    let mut last_conn_err: Option<String> = None;
    for addr in resolved.into_iter().take(6) {
        match tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => return Ok((UpstreamTunnelStream::Plain(s), None)),
            Ok(Err(e)) => last_conn_err = Some(format!("CONNECT failed to {target_authority}: {e}")),
            Err(_) => last_conn_err = Some(format!("CONNECT timeout to {target_authority}")),
        }
    }
    Err(last_conn_err.unwrap_or_else(|| format!("CONNECT failed to {target_authority}")))
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy_conn<F, G, H>(
    mut stream: TcpStream,
    bound_port: u16,
    client: reqwest::Client,
    insecure_client: reqwest::Client,
    scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    mandatory_scope_attestation: Arc<AtomicBool>,
    intercept_enabled: Arc<AtomicBool>,
    mitm_enabled: Arc<AtomicBool>,
    allow_insecure_upstream_tls: Arc<AtomicBool>,
    ca_signer: Arc<RwLock<Option<Arc<LocalCaSigner>>>>,
    pending_intercepts: PendingInterceptMap,
    mut shutdown_rx: watch::Receiver<bool>,
    on_capture: Arc<F>,
    on_intercept: Arc<G>,
    on_intercept_resolved: Arc<H>,
) -> Result<(), String>
where
    F: Fn(CapturedHttpRecord) + Send + Sync,
    G: Fn(InterceptedRequest) + Send + Sync,
    H: Fn(String) + Send + Sync,
{
    let mut plain_leftover: Vec<u8> = Vec::new();
    let (head_part, body_part) = match read_full_http_request_buffered(&mut stream, &mut plain_leftover).await {
        Ok(parsed) => parsed,
        Err(HttpReadError::BadRequest(msg)) => {
            write_simple_http_error(&mut stream, "400 Bad Request", &msg).await;
            return Ok(());
        }
        Err(HttpReadError::TooLarge(msg)) => {
            write_simple_http_error(&mut stream, "413 Payload Too Large", &msg).await;
            return Ok(());
        }
        Err(HttpReadError::Io(msg)) => return Err(msg),
    };
    if head_part.is_empty() {
        return Ok(());
    }
    let mut lines = head_part.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }

    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let current_rules = scope_rules.read().map(|g| g.clone()).unwrap_or_default();

    // RoE Scope Broker gate on CONNECT tunnels (blocks arbitrary SSRF/open relay)
    if method.eq_ignore_ascii_case("CONNECT") {
        let clean_target = match validate_connect_authority(&target) {
            Ok(auth) => auth,
            Err(msg) => {
                write_simple_http_error(&mut stream, "400 Bad Request", &msg).await;
                return Ok(());
            }
        };
        if is_proxy_self_authority(&clean_target, bound_port) {
            write_simple_http_error(
                &mut stream,
                "508 Loop Detected",
                "Refusing CONNECT tunnel targeting the local proxy listener itself.",
            )
            .await;
            return Ok(());
        }
        let maybe_signer = if mitm_enabled.load(Ordering::SeqCst) {
            ca_signer.read().ok().and_then(|g| g.clone())
        } else {
            None
        };
        let decision = evaluate_connect_scope_with_policy(
            &clean_target,
            &current_rules,
            maybe_signer.is_some(),
            mandatory_scope_attestation.load(Ordering::SeqCst),
        );
        if !decision.allowed {
            let msg = format!(
                "Blocked by abliterated.tools RoE Scope Broker: {}",
                decision.reason
            );
            write_simple_http_error(&mut stream, "403 Forbidden", &msg).await;
            return Ok(());
        }

        // Dynamic HTTPS/TLS MITM Decryption when armed & Local CA signer is ready
        if let Some(signer) = maybe_signer {
            let server_cfg = match signer.cached_server_config(&clean_target) {
                Ok(Some(cached)) => cached,
                Ok(None) => {
                    let signer_bg = Arc::clone(&signer);
                    let target_bg = clean_target.clone();
                    match tokio::task::spawn_blocking(move || signer_bg.server_config_for_host(&target_bg)).await {
                        Ok(Ok(cfg)) => cfg,
                        Ok(Err(e)) => {
                            write_simple_http_error(
                                &mut stream,
                                "502 Bad Gateway",
                                &format!("MITM certificate generation failed for {clean_target}: {e}"),
                            )
                            .await;
                            return Ok(());
                        }
                        Err(e) => {
                            write_simple_http_error(
                                &mut stream,
                                "502 Bad Gateway",
                                &format!("MITM cert signing task failed: {e}"),
                            )
                            .await;
                            return Ok(());
                        }
                    }
                }
                Err(e) => {
                    write_simple_http_error(
                        &mut stream,
                        "502 Bad Gateway",
                        &format!("MITM certificate lookup failed for {clean_target}: {e}"),
                    )
                    .await;
                    return Ok(());
                }
            };
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|e| e.to_string())?;
            let acceptor = TlsAcceptor::from(server_cfg);
            let mut tls_stream = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                .await
                .map_err(|_| format!("MITM TLS handshake timed out for {clean_target}"))?
                .map_err(|e| format!("MITM TLS handshake failed for {clean_target}: {e}"))?;

            // Support HTTP/1.1 keep-alive inside MITM TLS tunnels (up to 64 requests per tunnel)
            let mut tls_leftover: Vec<u8> = Vec::new();
            for _ in 0..64 {
                if *shutdown_rx.borrow() {
                    break;
                }
                let (inner_head, inner_body) =
                    match read_full_http_request_buffered(&mut tls_stream, &mut tls_leftover).await {
                    Ok((h, _)) if h.is_empty() => break,
                    Ok(parsed) => parsed,
                    Err(HttpReadError::BadRequest(msg)) => {
                        write_simple_http_error(&mut tls_stream, "400 Bad Request", &msg).await;
                        break;
                    }
                    Err(HttpReadError::TooLarge(msg)) => {
                        write_simple_http_error(&mut tls_stream, "413 Payload Too Large", &msg).await;
                        break;
                    }
                    Err(HttpReadError::Io(_)) => break,
                };
                let keep_alive = process_http_exchange(
                    &mut tls_stream,
                    &mut tls_leftover,
                    bound_port,
                    inner_head,
                    inner_body,
                    "https",
                    Some(&clean_target),
                    client.clone(),
                    insecure_client.clone(),
                    Arc::clone(&allow_insecure_upstream_tls),
                    Arc::clone(&scope_rules),
                    Arc::clone(&mandatory_scope_attestation),
                    Arc::clone(&intercept_enabled),
                    Arc::clone(&pending_intercepts),
                    shutdown_rx.clone(),
                    Arc::clone(&on_capture),
                    Arc::clone(&on_intercept),
                    Arc::clone(&on_intercept_resolved),
                )
                .await?;
                if !keep_alive {
                    break;
                }
            }
            let _ = tls_stream.shutdown().await;
            return Ok(());
        }

        // Fallback: bounded transparent passthrough TCP tunnel (chaining Upstream Proxy Pool if active)
        let mut upstream = match connect_tcp_via_optional_pool(
            &clean_target,
            bound_port,
            &current_rules,
            allow_insecure_upstream_tls.load(Ordering::SeqCst),
        )
        .await
        {
            Ok(s) => s,
            Err(msg) => {
                let status = if msg.contains("RoE") || msg.contains("forbidden") || msg.contains("metadata") {
                    "403 Forbidden"
                } else {
                    "502 Bad Gateway"
                };
                write_simple_http_error(&mut stream, status, &msg).await;
                return Ok(());
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        if !plain_leftover.is_empty() {
            let pending = std::mem::take(&mut plain_leftover);
            if upstream.write_all(&pending).await.is_err() {
                return Ok(());
            }
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {}
            _ = tokio::time::timeout(PASSTHROUGH_CONNECT_TIMEOUT, tokio::io::copy_bidirectional(&mut stream, &mut upstream)) => {}
        }
        return Ok(());
    }

    // Plain HTTP connection: handle initial request + up to 63 subsequent keep-alive requests
    let mut next_req = Some((head_part, body_part));
    for _ in 0..64 {
        let (h, b) = match next_req.take() {
            Some(pair) => pair,
            None => {
                if *shutdown_rx.borrow() {
                    break;
                }
                match read_full_http_request_buffered(&mut stream, &mut plain_leftover).await {
                    Ok((hd, _)) if hd.is_empty() => break,
                    Ok(pair) => pair,
                    Err(HttpReadError::BadRequest(msg)) => {
                        write_simple_http_error(&mut stream, "400 Bad Request", &msg).await;
                        break;
                    }
                    Err(HttpReadError::TooLarge(msg)) => {
                        write_simple_http_error(&mut stream, "413 Payload Too Large", &msg).await;
                        break;
                    }
                    Err(HttpReadError::Io(_)) => break,
                }
            }
        };
        let keep_alive = process_http_exchange(
            &mut stream,
            &mut plain_leftover,
            bound_port,
            h,
            b,
            "http",
            None,
            client.clone(),
            insecure_client.clone(),
            Arc::clone(&allow_insecure_upstream_tls),
            Arc::clone(&scope_rules),
            Arc::clone(&mandatory_scope_attestation),
            Arc::clone(&intercept_enabled),
            Arc::clone(&pending_intercepts),
            shutdown_rx.clone(),
            Arc::clone(&on_capture),
            Arc::clone(&on_intercept),
            Arc::clone(&on_intercept_resolved),
        )
        .await?;
        if !keep_alive {
            break;
        }
    }
    let _ = stream.shutdown().await;
    Ok(())
}

fn evaluate_http_or_ws_scope(
    url: &str,
    req_headers: &HashMap<String, String>,
    rules: &[ScopeRule],
    mandatory_roe: bool,
) -> crate::scope::ScopeDecision {
    let is_ws_upgrade = req_headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.to_ascii_lowercase().contains("websocket"))
        && req_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("upgrade"));
    if !is_ws_upgrade {
        return evaluate_scope_with_policy(url, rules, mandatory_roe);
    }
    let ws_url = if let Some(rest) = url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        url.to_string()
    };
    let ws_dec = evaluate_scope_with_policy(&ws_url, rules, mandatory_roe);
    let http_dec = evaluate_scope_with_policy(url, rules, mandatory_roe);
    // Any explicit DENY rule or hard SSRF/metadata/default-deny gate on either scheme fails closed;
    // avoid substring-matching target hostnames embedded inside "Host '...' is outside active RoE scope".
    let explicitly_denied = |d: &crate::scope::ScopeDecision| {
        !d.allowed
            && (d.matched_rule.is_some()
                || d.reason.starts_with("BLOCKED:")
                || d.reason.starts_with("Explicitly excluded")
                || d.reason.contains("default deny"))
    };
    if explicitly_denied(&ws_dec) {
        ws_dec
    } else if explicitly_denied(&http_dec) {
        http_dec
    } else if ws_dec.allowed {
        ws_dec
    } else {
        http_dec
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_http_exchange<S, F, G, H>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
    bound_port: u16,
    head_part: String,
    mut body_bytes: Vec<u8>,
    default_scheme: &str,
    connect_authority: Option<&str>,
    client: reqwest::Client,
    insecure_client: reqwest::Client,
    allow_insecure_upstream_tls: Arc<AtomicBool>,
    scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    mandatory_scope_attestation: Arc<AtomicBool>,
    intercept_enabled: Arc<AtomicBool>,
    pending_intercepts: PendingInterceptMap,
    mut shutdown_rx: watch::Receiver<bool>,
    on_capture: Arc<F>,
    on_intercept: Arc<G>,
    on_intercept_resolved: Arc<H>,
) -> Result<bool, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(CapturedHttpRecord) + Send + Sync,
    G: Fn(InterceptedRequest) + Send + Sync,
    H: Fn(String) + Send + Sync,
{
    // Capture origin workspace at request ingress so mid-flight workspace switches cannot leak captures/intercepts
    let origin_workspace_root =
        current_active_proxy_workspace().map(|p| p.to_string_lossy().to_string());
    let mut lines = head_part.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(false);
    }
    let mut method = parts[0].to_string();
    if method.parse::<reqwest::Method>().is_err() {
        write_simple_http_error(stream, "400 Bad Request", "Invalid HTTP request method").await;
        return Ok(false);
    }
    let target = parts[1].to_string();
    let current_rules = scope_rules.read().map(|g| g.clone()).unwrap_or_default();

    let mut req_headers: HashMap<String, String> = HashMap::new();
    let mut header_key_by_lower: HashMap<String, String> = HashMap::new();
    let mut host_count = 0usize;
    for line in lines {
        if line.contains('\r')
            || line.contains('\n')
            || line.starts_with(' ')
            || line.starts_with('\t')
        {
            write_simple_http_error(
                stream,
                "400 Bad Request",
                "Malformed HTTP header framing rejected",
            )
            .await;
            return Ok(false);
        }
        let Some((k, v)) = line.split_once(':') else {
            write_simple_http_error(
                stream,
                "400 Bad Request",
                "Malformed HTTP header line missing ':' separator",
            )
            .await;
            return Ok(false);
        };
        if !is_valid_http_header_name(k) || has_illegal_http_header_value_bytes(v) {
            write_simple_http_error(
                stream,
                "400 Bad Request",
                "Malformed HTTP header field rejected",
            )
            .await;
            return Ok(false);
        }
        let key = k;
        let val = v.trim_matches(|c| c == ' ' || c == '\t');
        let low = key.to_ascii_lowercase();
        if low == "host" {
            host_count += 1;
            if host_count > 1 {
                write_simple_http_error(
                    stream,
                    "400 Bad Request",
                    "Duplicate Host headers rejected",
                )
                .await;
                return Ok(false);
            }
        }
        if let Some(existing_key) = header_key_by_lower.get(&low) {
            if let Some(existing_val) = req_headers.get_mut(existing_key) {
                if low == "cookie" {
                    existing_val.push_str("; ");
                } else {
                    existing_val.push_str(", ");
                }
                existing_val.push_str(val);
            }
        } else {
            header_key_by_lower.insert(low, key.to_string());
            req_headers.insert(key.to_string(), val.to_string());
        }
    }

    let is_http_abs = target
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"));
    let is_https_abs = target
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"));
    if connect_authority.is_some() && is_http_abs {
        write_simple_http_error(
            stream,
            "400 Bad Request",
            "Plaintext http:// request target is not permitted inside an HTTPS CONNECT tunnel",
        )
        .await;
        return Ok(false);
    }
    let mut url = if is_http_abs || is_https_abs {
        target.clone()
    } else {
        let host_hdr = req_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str());
        let raw_authority = resolve_request_authority(host_hdr, connect_authority, default_scheme);
        let authority = match validate_request_authority(&raw_authority, default_scheme) {
            Ok(valid) => valid,
            Err(msg) => {
                write_simple_http_error(stream, "400 Bad Request", &msg).await;
                return Ok(false);
            }
        };
        let normalized_target = if target == "*" && method.eq_ignore_ascii_case("OPTIONS") {
            "/".to_string()
        } else if target.starts_with('/') {
            target.clone()
        } else {
            write_simple_http_error(
                stream,
                "400 Bad Request",
                "Invalid origin-form request target (must start with '/')",
            )
            .await;
            return Ok(false);
        };
        format!("{default_scheme}://{authority}{normalized_target}")
    };

    if is_proxy_self_url(&url, bound_port) {
        write_simple_http_error(
            stream,
            "508 Loop Detected",
            "Refusing to forward HTTP request back into the local proxy listener itself.",
        )
        .await;
        return Ok(false);
    }

    // Enforce RoE Scope Broker on forwarded HTTP & WebSocket requests (evaluating ws(s):// before http(s)://)
    let mandatory_roe = mandatory_scope_attestation.load(Ordering::SeqCst);
    let decision = evaluate_http_or_ws_scope(&url, &req_headers, &current_rules, mandatory_roe);
    if !decision.allowed {
        let err_body = format!(
            "Blocked by abliterated.tools RoE Scope Broker: {}",
            decision.reason
        );
        write_simple_http_error(stream, "403 Forbidden", &err_body).await;
        return Ok(false);
    }

    // Live Breakpoint Intercept Queue (when enabled, pause until operator clicks Forward / Modify / Drop)
    // Check `intercept_enabled` & `shutdown_rx` strictly INSIDE `pending_intercepts.lock()` to eliminate
    // TOCTOU races where disarming/stopping leaves an orphaned request stuck for 120s.
    let mut intercept_edited_headers = false;
    if intercept_enabled.load(Ordering::SeqCst) && !*shutdown_rx.borrow() {
        let intercept_id = format!("int-{}", &Uuid::new_v4().to_string()[..8]);
        let (tx, rx) = oneshot::channel();
        enum QueueAttempt {
            Queued,
            SkippedDisarmed,
            QueueFull,
        }
        let initial_body_preview =
            preview_bytes_utf8_bounded(&body_bytes, MAX_INTERCEPT_PREVIEW_BYTES);
        let intercepted_req = InterceptedRequest {
            id: intercept_id.clone(),
            method: method.clone(),
            url: url.clone(),
            headers: req_headers.clone(),
            body: initial_body_preview.clone(),
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            workspace_root: origin_workspace_root.clone(),
        };
        let attempt = if let Ok(mut map) = pending_intercepts.lock() {
            if !intercept_enabled.load(Ordering::SeqCst) || *shutdown_rx.borrow() {
                QueueAttempt::SkippedDisarmed
            } else if map.len() >= MAX_PENDING_INTERCEPTS {
                QueueAttempt::QueueFull
            } else {
                map.insert(
                    intercept_id.clone(),
                    PendingInterceptEntry {
                        request: intercepted_req.clone(),
                        tx,
                    },
                );
                QueueAttempt::Queued
            }
        } else {
            QueueAttempt::QueueFull
        };
        if matches!(attempt, QueueAttempt::QueueFull) {
            write_simple_http_error(
                stream,
                "503 Service Unavailable",
                "Intercept queue is full (64 pending requests) — resolve or drop queued requests first.",
            )
            .await;
            return Ok(false);
        }
        if matches!(attempt, QueueAttempt::Queued) {
            on_intercept(intercepted_req);

            let wait_outcome = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if let Ok(mut map) = pending_intercepts.lock() {
                        map.remove(&intercept_id);
                    }
                    InterceptWaitOutcome::Resolved(InterceptResolution {
                        action: "drop".to_string(),
                        method: None,
                        url: None,
                        headers: None,
                        body: None,
                    })
                }
                res = tokio::time::timeout(Duration::from_secs(120), rx) => match res {
                    Ok(Ok(r)) => InterceptWaitOutcome::Resolved(r),
                    _ => {
                        if let Ok(mut map) = pending_intercepts.lock() {
                            map.remove(&intercept_id);
                        }
                        InterceptWaitOutcome::TimedOut
                    }
                }
            };
            // Always notify frontend so resolved, dropped, or timed-out items are cleared from the queue
            on_intercept_resolved(intercept_id);

            let resolution = match wait_outcome {
                InterceptWaitOutcome::TimedOut => {
                    // Fail CLOSED on timeout so unattended held requests never fire against live targets
                    write_simple_http_error(
                        stream,
                        "408 Request Timeout",
                        "Dropped by abliterated.tools Intercept Queue: breakpoint timed out after 120s (fail-closed).",
                    )
                    .await;
                    return Ok(false);
                }
                InterceptWaitOutcome::Resolved(res) => res,
            };

            if resolution.action.eq_ignore_ascii_case("drop") {
                write_simple_http_error(
                    stream,
                    "403 Forbidden",
                    "Dropped by operator in abliterated.tools Intercept Queue.",
                )
                .await;
                return Ok(false);
            }
            if let Some(m) = resolution.method {
                if !m.trim().is_empty() {
                    let cand = m.trim().to_uppercase();
                    if cand.parse::<reqwest::Method>().is_err()
                        || cand.bytes().any(|b| b <= 0x20 || b == 0x7f)
                    {
                        write_simple_http_error(
                            stream,
                            "400 Bad Request",
                            "Invalid HTTP request method in intercept resolution",
                        )
                        .await;
                        return Ok(false);
                    }
                    method = cand;
                }
            }
            if let Some(u) = resolution.url {
                if !u.trim().is_empty() {
                    url = u.trim().to_string();
                }
            }
            if let Some(h) = resolution.headers {
                intercept_edited_headers = true;
                req_headers = h;
            }
            if let Some(b) = resolution.body {
                // Preserve raw binary bytes unless operator actually edited the body text
                if b != initial_body_preview {
                    if b.len() > MAX_PROXY_REQ_BYTES {
                        write_simple_http_error(
                            stream,
                            "413 Payload Too Large",
                            "Modified request body exceeds 4 MiB proxy limit",
                        )
                        .await;
                        return Ok(false);
                    }
                    body_bytes = b.into_bytes();
                    // Drop any stale Content-Length header after body edit so framing stays exact
                    req_headers.retain(|k, _| !k.eq_ignore_ascii_case("content-length"));
                }
            }

            if is_proxy_self_url(&url, bound_port) {
                write_simple_http_error(
                    stream,
                    "508 Loop Detected",
                    "Refusing to forward intercepted HTTP request back into the local proxy listener itself.",
                )
                .await;
                return Ok(false);
            }

            // Re-read live RoE scope rules after waiting in intercept queue (covers edited URLs, WS upgrades, and mid-pause rule updates)
            let latest_rules = scope_rules.read().map(|g| g.clone()).unwrap_or_default();
            let final_decision = evaluate_http_or_ws_scope(
                &url,
                &req_headers,
                &latest_rules,
                mandatory_scope_attestation.load(Ordering::SeqCst),
            );
            if !final_decision.allowed {
                let msg = format!(
                    "Blocked by RoE Scope Broker after intercept: {}",
                    final_decision.reason
                );
                write_simple_http_error(stream, "403 Forbidden", &msg).await;
                return Ok(false);
            }
            // If operator modified `Host` during Intercept, verify every Host entry (and reject duplicate Host keys)
            if intercept_edited_headers {
                let host_entries: Vec<&str> = req_headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.trim())
                    .filter(|v| !v.is_empty())
                    .collect();
                if host_entries.len() > 1 {
                    write_simple_http_error(
                        stream,
                        "400 Bad Request",
                        "Blocked duplicate Host headers in intercept-modified request",
                    )
                    .await;
                    return Ok(false);
                }
                if let Some(&edited_host) = host_entries.first() {
                    if let Ok(parsed_for_host) = url::Url::parse(&url) {
                        let scheme_str = parsed_for_host.scheme();
                        match validate_request_authority(edited_host, scheme_str) {
                            Ok(_) => {
                                let host_check_url =
                                    format!("{scheme_str}://{edited_host}{}", parsed_for_host.path());
                                let host_decision = evaluate_scope_with_policy(
                                    &host_check_url,
                                    &latest_rules,
                                    mandatory_scope_attestation.load(Ordering::SeqCst),
                                );
                                if !host_decision.allowed {
                                    let msg = format!(
                                        "Blocked by RoE Scope Broker: intercept-modified Host '{}' is out of scope ({})",
                                        edited_host, host_decision.reason
                                    );
                                    write_simple_http_error(stream, "403 Forbidden", &msg).await;
                                    return Ok(false);
                                }
                            }
                            Err(reason) => {
                                let msg = format!(
                                    "Blocked invalid intercept-modified Host '{}': {}",
                                    edited_host, reason
                                );
                                write_simple_http_error(stream, "400 Bad Request", &msg).await;
                                return Ok(false);
                            }
                        }
                    }
                }
            }
        }
    }

    let parsed = match url::Url::parse(&url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
        _ => {
            write_simple_http_error(
                stream,
                "400 Bad Request",
                "Invalid HTTP/HTTPS request URL (must include http:// or https:// scheme and valid host)",
            )
            .await;
            return Ok(false);
        }
    };
    let raw_host = parsed.host_str().unwrap_or("");
    let host = match parsed.port() {
        Some(p) => {
            if raw_host.contains(':') && !raw_host.starts_with('[') {
                format!("[{raw_host}]:{p}")
            } else {
                format!("{raw_host}:{p}")
            }
        }
        None => raw_host.to_string(),
    };
    let path = match parsed.query() {
        Some(q) if !q.is_empty() => format!("{}?{q}", parsed.path()),
        _ => parsed.path().to_string(),
    };

    // WebSocket Upgrade support on both plaintext HTTP (`ws://`) and MITM HTTPS (`wss://`): RoE-scoped bidirectional tunnel
    let is_ws_upgrade = req_headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.to_ascii_lowercase().contains("websocket"))
        && req_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("upgrade"));
    if is_ws_upgrade && matches!(parsed.scheme(), "http" | "https") {
        // RFC 6455 / HTTP request smuggling defense: WebSocket upgrade handshakes MUST NOT carry
        // a request body, non-zero Content-Length, or Transfer-Encoding. Rejecting here prevents
        // writing smuggled HTTP bytes after stripping framing headers!
        let has_ws_te = req_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("transfer-encoding"));
        let has_nonzero_ws_cl = req_headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-length")
                && v.trim().parse::<usize>().map(|n| n > 0).unwrap_or(true)
        });
        if !body_bytes.is_empty() || has_ws_te || has_nonzero_ws_cl {
            write_simple_http_error(
                stream,
                "400 Bad Request",
                "WebSocket upgrade requests must not contain a request body, non-zero Content-Length, or Transfer-Encoding",
            )
            .await;
            return Ok(false);
        }
        let port = parsed.port_or_known_default().unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let upstream_auth = if raw_host.contains(':') && !raw_host.starts_with('[') {
            format!("[{raw_host}]:{port}")
        } else {
            format!("{raw_host}:{port}")
        };
        let is_default_ws_port = (parsed.scheme() == "https" && port == 443)
            || (parsed.scheme() == "http" && port == 80);
        let ws_host_header = if is_default_ws_port {
            if raw_host.contains(':') && !raw_host.starts_with('[') {
                format!("[{raw_host}]")
            } else {
                raw_host.to_string()
            }
        } else {
            upstream_auth.clone()
        };
        let ws_rules = scope_rules.read().map(|g| g.clone()).unwrap_or_default();
        let ws_insecure = allow_insecure_upstream_tls.load(Ordering::SeqCst);
        let started = Instant::now();
        let safe_ws_path: String = path
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
            .collect();
        let ws_host_override = if intercept_edited_headers {
            req_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty() && validate_request_authority(v, parsed.scheme()).is_ok())
                .map(String::from)
        } else {
            None
        };
        let effective_ws_host = ws_host_override.as_deref().unwrap_or(&ws_host_header);
        let mut raw_upgrade = format!("{method} {safe_ws_path} HTTP/1.1\r\nHost: {effective_ws_host}\r\n");
        for (k, v) in &req_headers {
            let kt = k.trim();
            if kt.is_empty()
                || kt.eq_ignore_ascii_case("host")
                || kt.eq_ignore_ascii_case("proxy-connection")
                || kt.eq_ignore_ascii_case("proxy-authorization")
                || kt.eq_ignore_ascii_case("proxy-authenticate")
                || kt.eq_ignore_ascii_case("keep-alive")
                || kt.eq_ignore_ascii_case("te")
                || kt.eq_ignore_ascii_case("trailer")
                || kt.eq_ignore_ascii_case("transfer-encoding")
                || kt.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            // Enforce strict RFC 9110 header name token chars & strip CR/LF/NUL to block header injection
            if !kt.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
            }) {
                continue;
            }
            let safe_v: String = v.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect();
            raw_upgrade.push_str(&format!("{kt}: {safe_v}\r\n"));
        }
        raw_upgrade.push_str("\r\n");

        let connect_res = connect_tcp_via_optional_pool_with_options(
            &upstream_auth,
            bound_port,
            &ws_rules,
            true,
            parsed.path(),
            ws_insecure,
        )
        .await
        .map(|(s, _)| s);
        match connect_res {
            Ok(mut base_upstream) => {
                if parsed.scheme() == "https" {
                    let clean_sni = raw_host.trim_start_matches('[').trim_end_matches(']').to_string();
                    match build_upstream_tls_connector(ws_insecure).and_then(|c| {
                        rustls_pki_types::ServerName::try_from(clean_sni.clone())
                            .map(|sn| (c, sn))
                            .map_err(|_| format!("Invalid WebSocket TLS SNI '{clean_sni}'"))
                    }) {
                        Ok((connector, sn)) => match tokio::time::timeout(
                            Duration::from_secs(10),
                            connector.connect(sn, base_upstream),
                        )
                        .await
                        {
                            Ok(Ok(mut wss_upstream)) => {
                                if wss_upstream.write_all(raw_upgrade.as_bytes()).await.is_ok() {
                                    match read_ws_upgrade_response(&mut wss_upstream).await {
                                        Ok((ws_status, ws_res_headers, raw_resp_bytes, body_preview)) => {
                                            let write_ok = stream.write_all(&raw_resp_bytes).await.is_ok()
                                                && stream.flush().await.is_ok();
                                            on_capture(CapturedHttpRecord {
                                                id: format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]),
                                                method,
                                                host,
                                                path,
                                                url,
                                                status: ws_status,
                                                length: raw_resp_bytes.len(),
                                                duration_ms: started.elapsed().as_millis() as u64,
                                                tags: vec!["HTTPS-MITM".into(), "WEBSOCKET".into()],
                                                timestamp: Local::now().format("%H:%M:%S").to_string(),
                                                req_headers,
                                                req_body: String::new(),
                                                res_headers: ws_res_headers,
                                                res_body: if ws_status == 101 {
                                                    "[WSS WebSocket upgrade tunnelled]".into()
                                                } else if !body_preview.is_empty() {
                                                    body_preview
                                                } else {
                                                    format!("[WSS upgrade returned HTTP {ws_status}]")
                                                },
                                                workspace_root: origin_workspace_root.clone(),
                                            });
                                            if write_ok && ws_status == 101 {
                                                // Forward any client WebSocket frames coalesced behind the HTTP upgrade headers
                                                let pending_frames = std::mem::take(leftover);
                                                if pending_frames.is_empty()
                                                    || wss_upstream.write_all(&pending_frames).await.is_ok()
                                                {
                                                    tokio::select! {
                                                        _ = shutdown_rx.changed() => {}
                                                        _ = tokio::time::timeout(PASSTHROUGH_CONNECT_TIMEOUT, tokio::io::copy_bidirectional(stream, &mut wss_upstream)) => {}
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            write_simple_http_error(stream, "502 Bad Gateway", &format!("WSS upstream handshake error: {e}")).await;
                                        }
                                    }
                                }
                            }
                            Ok(Err(e)) => {
                                write_simple_http_error(stream, "502 Bad Gateway", &format!("WSS upstream TLS error: {e}")).await;
                            }
                            Err(_) => {
                                write_simple_http_error(stream, "504 Gateway Timeout", "WSS upstream TLS handshake timed out").await;
                            }
                        },
                        Err(e) => {
                            write_simple_http_error(stream, "502 Bad Gateway", &format!("WSS TLS init error: {e}")).await;
                        }
                    }
                } else if base_upstream.write_all(raw_upgrade.as_bytes()).await.is_ok() {
                    match read_ws_upgrade_response(&mut base_upstream).await {
                        Ok((ws_status, ws_res_headers, raw_resp_bytes, body_preview)) => {
                            let write_ok = stream.write_all(&raw_resp_bytes).await.is_ok()
                                && stream.flush().await.is_ok();
                            on_capture(CapturedHttpRecord {
                                id: format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]),
                                method,
                                host,
                                path,
                                url,
                                status: ws_status,
                                length: raw_resp_bytes.len(),
                                duration_ms: started.elapsed().as_millis() as u64,
                                tags: vec!["WEBSOCKET".into()],
                                timestamp: Local::now().format("%H:%M:%S").to_string(),
                                req_headers,
                                req_body: String::new(),
                                res_headers: ws_res_headers,
                                res_body: if ws_status == 101 {
                                    "[WebSocket upgrade tunnelled]".into()
                                } else if !body_preview.is_empty() {
                                    body_preview
                                } else {
                                    format!("[WebSocket upgrade returned HTTP {ws_status}]")
                                },
                                workspace_root: origin_workspace_root.clone(),
                            });
                            if write_ok && ws_status == 101 {
                                let pending_frames = std::mem::take(leftover);
                                if pending_frames.is_empty()
                                    || base_upstream.write_all(&pending_frames).await.is_ok()
                                {
                                    tokio::select! {
                                        _ = shutdown_rx.changed() => {}
                                        _ = tokio::time::timeout(PASSTHROUGH_CONNECT_TIMEOUT, tokio::io::copy_bidirectional(stream, &mut base_upstream)) => {}
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            write_simple_http_error(stream, "502 Bad Gateway", &format!("WebSocket upstream handshake error: {e}")).await;
                        }
                    }
                }
            }
            Err(e) => {
                write_simple_http_error(stream, "502 Bad Gateway", &format!("WebSocket upstream error: {e}")).await;
            }
        }
        return Ok(false);
    }

    let req_method = match method.parse::<reqwest::Method>() {
        Ok(m) => m,
        Err(_) => {
            write_simple_http_error(stream, "400 Bad Request", "Invalid HTTP request method").await;
            return Ok(false);
        }
    };
    let is_head_request = req_method == reqwest::Method::HEAD;
    let client_wants_close = req_headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("close"));
    let req_connection_nominated = collect_connection_nominated_headers(
        req_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
            .map(|(_, v)| v.as_str()),
    );

    let insecure_tls = allow_insecure_upstream_tls.load(Ordering::SeqCst);
    let target_is_loopback = is_loopback_url(&url);
    let req_body_preview = preview_bytes_utf8_chars(&body_bytes, MAX_CAPTURED_BODY_CHARS);
    let started = Instant::now();

    // Validate literal target IPs against RoE DENY CIDR & IMDS SSRF rules BEFORE connecting
    // (applies both to direct connections AND upstream proxy pool paths!)
    let latest_rules_ingress = scope_rules.read().map(|g| g.clone()).unwrap_or_default();
    let clean_target_host = raw_host.trim_start_matches('[').trim_end_matches(']');
    let target_port_ingress = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = clean_target_host.parse::<IpAddr>() {
        if let Err(deny_reason) = validate_resolved_ips_for_path_against_scope(
            &[ip],
            Some(target_port_ingress),
            parsed.path(),
            &latest_rules_ingress,
        ) {
            write_simple_http_error(
                stream,
                "403 Forbidden",
                &format!("Blocked by RoE Scope Broker (IP check): {deny_reason}"),
            )
            .await;
            return Ok(false);
        }
    }

    // Chain outbound proxy traffic through active Upstream Proxy Pool (with automatic failover
    // and smart loopback bypass) so operators never leak their egress IP when using Local MITM.
    let mut tried_proxy_ids: Vec<String> = Vec::new();
    let mut send_result: Option<Result<reqwest::Response, String>> = None;
    let mut via_proxy_tag: Option<String> = None;
    let mut active_proxy: Option<SelectedProxy> = None;
    let force_http1_for_host = intercept_edited_headers
        && req_headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("host")
                && !v.trim().is_empty()
                && !v.trim().eq_ignore_ascii_case(&host)
        });
    for attempt in 0..3 {
        let selected_proxy: Option<SelectedProxy> =
            global_proxy_pool().select_next_excluding_for_target(false, target_is_loopback, &tried_proxy_ids);
        if attempt > 0 && selected_proxy.is_none() {
            break;
        }
        if let Some(ref sel) = selected_proxy {
            tried_proxy_ids.push(sel.id.clone());
        }
        let mut pinned_direct_client: Option<reqwest::Client> = None;
        let proxied_client_owned = if let Some(ref sel) = selected_proxy {
            if is_proxy_self_url(&sel.raw_url, bound_port) {
                let msg = "Skipped upstream proxy pointing to local proxy listener itself".to_string();
                global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                send_result = Some(Err(msg));
                continue;
            }
            // For non-socks5h proxies, also check local DNS against RoE DENY CIDR / IMDS rules
            if sel.scheme != "socks5h" && clean_target_host.parse::<IpAddr>().is_err() {
                if let Ok(Ok(addrs)) = tokio::time::timeout(
                    Duration::from_millis(1500),
                    tokio::net::lookup_host((clean_target_host, target_port_ingress)),
                )
                .await
                {
                    let ips: Vec<IpAddr> = addrs.map(|s| s.ip()).collect();
                    if !ips.is_empty() {
                        if let Err(deny_reason) = validate_resolved_ips_for_path_against_scope(
                            &ips,
                            Some(target_port_ingress),
                            parsed.path(),
                            &latest_rules_ingress,
                        ) {
                            write_simple_http_error(
                                stream,
                                "403 Forbidden",
                                &format!("Blocked by RoE Scope Broker (DNS IP check): {deny_reason}"),
                            )
                            .await;
                            return Ok(false);
                        }
                    }
                }
            }
            // Resolve upstream proxy hostname & block cloud-metadata / link-local / unspecified IPs before connecting
            let mut proxy_pin: Option<(String, Vec<SocketAddr>)> = None;
            let parsed_px = match url::Url::parse(&sel.raw_url) {
                Ok(u) => u,
                Err(_) => {
                    let msg = format!("Upstream proxy '{}' has invalid URL", sel.masked_url);
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                    send_result = Some(Err(msg));
                    continue;
                }
            };
            let Some(ph) = parsed_px.host_str() else {
                let msg = format!("Upstream proxy '{}' missing host", sel.masked_url);
                global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                send_result = Some(Err(msg));
                continue;
            };
            let pp = parsed_px.port_or_known_default().unwrap_or(8080);
            let clean_ph = ph.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = clean_ph.parse::<IpAddr>() {
                if crate::proxy_pool::is_forbidden_proxy_ip(ip) {
                    let msg = format!(
                        "Blocked upstream proxy '{}' targeting forbidden metadata/link-local IP",
                        sel.masked_url
                    );
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                    send_result = Some(Err(msg));
                    continue;
                }
            } else {
                let resolved_px: Vec<SocketAddr> = match tokio::time::timeout(
                    Duration::from_secs(4),
                    tokio::net::lookup_host((clean_ph, pp)),
                )
                .await
                {
                    Ok(Ok(iter)) => iter.collect(),
                    Ok(Err(e)) => {
                        let clean = sanitize_proxy_error(&e.to_string(), sel);
                        let msg = format!("Upstream proxy '{}' DNS resolution failed: {clean}", sel.masked_url);
                        global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                        send_result = Some(Err(msg));
                        continue;
                    }
                    Err(_) => {
                        let msg = format!("Upstream proxy '{}' DNS resolution timed out", sel.masked_url);
                        global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                        send_result = Some(Err(msg));
                        continue;
                    }
                };
                if resolved_px.is_empty() {
                    let msg = format!("Upstream proxy '{}' DNS returned no addresses", sel.masked_url);
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                    send_result = Some(Err(msg));
                    continue;
                }
                if resolved_px
                    .iter()
                    .any(|a| crate::proxy_pool::is_forbidden_proxy_ip(a.ip()))
                {
                    let msg = format!(
                        "Blocked upstream proxy '{}' resolving to forbidden metadata/link-local IP",
                        sel.masked_url
                    );
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(msg.clone()));
                    send_result = Some(Err(msg));
                    continue;
                }
                proxy_pin = Some((clean_ph.to_string(), resolved_px));
            }
            let (pin_h, pin_a) = match proxy_pin.as_ref() {
                Some((h, a)) => (Some(h.as_str()), a.as_slice()),
                None => (None, &[][..]),
            };
            match get_or_build_pinned_client(
                insecure_tls,
                force_http1_for_host,
                Some(&sel.raw_url),
                pin_h,
                pin_a,
            ) {
                Ok(c) => Some(c),
                Err(e) => {
                    let clean = sanitize_proxy_error(&e.to_string(), sel);
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean.clone()));
                    send_result = Some(Err(format!("Upstream proxy '{}' init failed: {clean}", sel.masked_url)));
                    continue;
                }
            }
        } else {
            // Direct request DNS rebinding / CIDR DENY & IMDS SSRF check + pooled pinned SocketAddr (fail-closed!)
            if clean_target_host.parse::<IpAddr>().is_err() {
                let resolved: Vec<SocketAddr> = match tokio::time::timeout(
                    Duration::from_secs(4),
                    tokio::net::lookup_host((clean_target_host, target_port_ingress)),
                )
                .await
                {
                    Ok(Ok(iter)) => iter.collect(),
                    Ok(Err(e)) => {
                        write_simple_http_error(
                            stream,
                            "502 Bad Gateway",
                            &format!("Failed closed: DNS lookup failed before RoE IP/CIDR deny check: {e}"),
                        )
                        .await;
                        return Ok(false);
                    }
                    Err(_) => {
                        write_simple_http_error(
                            stream,
                            "504 Gateway Timeout",
                            "Failed closed: DNS lookup timed out before RoE IP/CIDR deny check",
                        )
                        .await;
                        return Ok(false);
                    }
                };
                if resolved.is_empty() {
                    write_simple_http_error(
                        stream,
                        "502 Bad Gateway",
                        "Failed closed: DNS returned no addresses before RoE IP/CIDR deny check",
                    )
                    .await;
                    return Ok(false);
                }
                let ips: Vec<IpAddr> = resolved.iter().map(|s| s.ip()).collect();
                if let Err(deny_reason) = validate_resolved_ips_for_path_against_scope(
                    &ips,
                    Some(target_port_ingress),
                    parsed.path(),
                    &latest_rules_ingress,
                ) {
                    write_simple_http_error(
                        stream,
                        "403 Forbidden",
                        &format!("Blocked by RoE Scope Broker (DNS IP check): {deny_reason}"),
                    )
                    .await;
                    return Ok(false);
                }
                match get_or_build_pinned_client(
                    insecure_tls,
                    force_http1_for_host,
                    None,
                    Some(clean_target_host),
                    &resolved,
                ) {
                    Ok(c) => {
                        pinned_direct_client = Some(c);
                    }
                    Err(e) => {
                        write_simple_http_error(
                            stream,
                            "502 Bad Gateway",
                            &format!("Failed closed: could not build pinned DNS client: {e}"),
                        )
                        .await;
                        return Ok(false);
                    }
                }
            } else if force_http1_for_host {
                if let Ok(c) = get_or_build_pinned_client(insecure_tls, true, None, None, &[]) {
                    pinned_direct_client = Some(c);
                }
            }
            None
        };
        let active_client: &reqwest::Client = match proxied_client_owned.as_ref().or(pinned_direct_client.as_ref()) {
            Some(c) => c,
            None => {
                if insecure_tls {
                    &insecure_client
                } else {
                    &client
                }
            }
        };
        let mut builder = active_client.request(req_method.clone(), &url);
        for (k, v) in &req_headers {
            // Preserve operator-modified `Host` headers from Proxy Intercept (virtual-host / Host header testing),
            // while stripping normal `Host` so reqwest derives canonical authority from URL.
            if k.eq_ignore_ascii_case("host") {
                if intercept_edited_headers {
                    let vt = v.trim();
                    if !vt.is_empty()
                        && !vt.eq_ignore_ascii_case(&host)
                        && validate_request_authority(vt, parsed.scheme()).is_ok()
                    {
                        builder = builder.header("Host", vt);
                    }
                }
                continue;
            }
            // Strip `accept-encoding` so reqwest transparently negotiates & decompresses gzip/deflate/br
            // bodies for both downstream clients and passive workflows / HTTPQL search.
            if !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("accept-encoding")
                && !is_hop_by_hop_header(k, &req_connection_nominated)
            {
                builder = builder.header(k, v);
            }
        }
        if !body_bytes.is_empty() {
            builder = builder.body(body_bytes.clone());
        }
        match tokio::time::timeout(Duration::from_secs(20), builder.send()).await {
            Ok(Ok(resp)) => {
                if let Some(ref sel) = selected_proxy {
                    global_proxy_pool().record_outcome(
                        &sel.id,
                        true,
                        Some(started.elapsed().as_millis() as u64),
                        None,
                    );
                    via_proxy_tag = Some("UPSTREAM-POOL".to_string());
                    active_proxy = Some(sel.clone());
                }
                send_result = Some(Ok(resp));
                break;
            }
            Ok(Err(e)) => {
                if let Some(ref sel) = selected_proxy {
                    let clean = sanitize_proxy_error(&e.to_string(), sel);
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean.clone()));
                    send_result = Some(Err(format!("Upstream proxy '{}' error: {clean}", sel.masked_url)));
                    if e.is_connect() || e.is_timeout() {
                        continue;
                    }
                    break;
                }
                send_result = Some(Err(e.to_string()));
                break;
            }
            Err(_) => {
                if let Some(ref sel) = selected_proxy {
                    global_proxy_pool().record_outcome(
                        &sel.id,
                        false,
                        None,
                        Some("Upstream proxy response headers timed out".to_string()),
                    );
                    send_result = Some(Err(format!("Upstream proxy '{}' timed out", sel.masked_url)));
                    continue;
                }
                send_result = Some(Err("Upstream request timed out after 20s".to_string()));
                break;
            }
        }
    }

    const STREAM_THRESHOLD_BYTES: usize = 512 * 1024;
    let mut keep_alive_ok = false;
    match send_result.unwrap_or_else(|| Err("No upstream transport available".to_string())) {
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            let reason = resp.status().canonical_reason().unwrap_or("OK");
            let resp_connection_nominated = collect_connection_nominated_headers(
                resp.headers()
                    .get_all("connection")
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
            );
            let mut res_headers = HashMap::new();
            let mut raw_resp = format!("HTTP/1.1 {status} {reason}\r\n");
            let mut upstream_content_length: Option<String> = None;
            let mut is_sse_stream = false;
            for (k, v) in resp.headers() {
                let raw_val = String::from_utf8_lossy(v.as_bytes());
                let safe_val: String = raw_val
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                let key_str = k.to_string();
                if k.as_str().eq_ignore_ascii_case("content-type")
                    && safe_val.to_ascii_lowercase().contains("text/event-stream")
                {
                    is_sse_stream = true;
                }
                if k.as_str().eq_ignore_ascii_case("content-length")
                    && !safe_val.trim().is_empty()
                    && safe_val.trim().bytes().all(|b| b.is_ascii_digit())
                {
                    upstream_content_length = Some(safe_val.trim().to_string());
                }
                if k.as_str().eq_ignore_ascii_case("set-cookie") {
                    // Preserve all Set-Cookie lines so multi-cookie passive checks inspect every cookie
                    res_headers
                        .entry(key_str)
                        .and_modify(|existing: &mut String| {
                            existing.push('\n');
                            existing.push_str(&safe_val);
                        })
                        .or_insert_with(|| safe_val.clone());
                } else {
                    res_headers
                        .entry(key_str)
                        .and_modify(|existing: &mut String| {
                            existing.push_str(", ");
                            existing.push_str(&safe_val);
                        })
                        .or_insert_with(|| safe_val.clone());
                }
                // Strip RFC 9110 hop-by-hop & content-length headers before emitting controlled framing.
                // Only strip `content-encoding` on non-HEAD/non-bodyless responses when the codec is one
                // reqwest transparently decompressed (gzip/deflate/br) — preserve `zstd` & HEAD metadata!
                let is_decoded_ce = k.as_str().eq_ignore_ascii_case("content-encoding")
                    && !is_head_request
                    && !((100..=199).contains(&status) || status == 204 || status == 304)
                    && {
                        let codings: Vec<&str> = safe_val
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect();
                        !codings.is_empty()
                            && codings.iter().all(|c| {
                                matches!(c.to_ascii_lowercase().as_str(), "gzip" | "x-gzip" | "deflate" | "br")
                            })
                    };
                if !k.as_str().eq_ignore_ascii_case("content-length")
                    && !is_decoded_ce
                    && !is_hop_by_hop_header(k.as_str(), &resp_connection_nominated)
                {
                    raw_resp.push_str(&format!("{k}: {safe_val}\r\n"));
                }
            }

            let bodyless_status = (100..=199).contains(&status) || status == 204 || status == 304;
            let declared_large = upstream_content_length
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|n| n as usize > STREAM_THRESHOLD_BYTES);

            // Live streaming pass-through (`text/event-stream` or known >512 KiB downloads/streams):
            // forwards chunks directly to client with bounded 256 KiB capture tap (zero 502 OOM crashes)
            // and enforces both a 60s idle chunk timeout AND a total 300s max stream cap.
            if !bodyless_status && !is_head_request && (is_sse_stream || declared_large) {
                raw_resp.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(raw_resp.as_bytes()).await;
                let _ = stream.flush().await;
                let mut capture_buf = Vec::new();
                let mut total_bytes = 0usize;
                let mut stream_err: Option<String> = None;
                let mut local_shutdown = false;
                let mut client_closed = false;
                let stream_deadline = tokio::time::Instant::now() + PASSTHROUGH_CONNECT_TIMEOUT;
                loop {
                    let now = tokio::time::Instant::now();
                    if now >= stream_deadline {
                        stream_err = Some("Upstream stream exceeded 300s max duration".to_string());
                        break;
                    }
                    let wait_for = Duration::from_secs(60).min(stream_deadline.saturating_duration_since(now));
                    let next_chunk = tokio::select! {
                        _ = shutdown_rx.changed() => {
                            local_shutdown = true;
                            stream_err = Some("Proxy shutting down".to_string());
                            break;
                        }
                        c = tokio::time::timeout(wait_for, resp.chunk()) => c,
                    };
                    match next_chunk {
                        Ok(Ok(Some(chunk))) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            total_bytes = total_bytes.saturating_add(chunk.len());
                            let rem = MAX_PASSIVE_SCAN_BYTES.saturating_sub(capture_buf.len());
                            if rem > 0 {
                                capture_buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                            }
                            let hdr = format!("{:x}\r\n", chunk.len());
                            if stream.write_all(hdr.as_bytes()).await.is_err()
                                || stream.write_all(&chunk).await.is_err()
                                || stream.write_all(b"\r\n").await.is_err()
                                || stream.flush().await.is_err()
                            {
                                client_closed = true;
                                break;
                            }
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            stream_err = Some(e.to_string());
                            break;
                        }
                        Err(_) => {
                            stream_err = Some("Upstream stream idle timeout".to_string());
                            break;
                        }
                    }
                }
                if stream_err.is_none() && !client_closed {
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                    let _ = stream.flush().await;
                }
                let _ = stream.shutdown().await;
                if !local_shutdown {
                    if let Some(ref raw_err_msg) = stream_err {
                        if let Some(ref sel) = active_proxy {
                            let clean = sanitize_proxy_error(raw_err_msg, sel);
                            global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean));
                        }
                    }
                }
                let passive_body = preview_bytes_utf8_bounded(&capture_buf, MAX_PASSIVE_SCAN_BYTES);
                let mut tags = run_passive_workflows(&path, &req_headers, &res_headers, &passive_body, status);
                tags.push(if is_sse_stream { "SSE".into() } else { "STREAMED".into() });
                if stream_err.is_some() && !tags.iter().any(|t| t == "BODY-STREAM-ERR") {
                    tags.push("BODY-STREAM-ERR".into());
                }
                if default_scheme == "https" && !tags.iter().any(|t| t == "HTTPS-MITM") {
                    tags.insert(0, "HTTPS-MITM".into());
                }
                if let Some(t) = via_proxy_tag {
                    tags.push(t);
                }
                on_capture(CapturedHttpRecord {
                    id: format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    method,
                    host,
                    path,
                    url,
                    status,
                    length: total_bytes,
                    duration_ms: started.elapsed().as_millis() as u64,
                    tags,
                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                    req_headers,
                    req_body: req_body_preview,
                    res_headers,
                    res_body: preview_bytes_utf8_chars(&capture_buf, MAX_CAPTURED_BODY_CHARS),
                    workspace_root: origin_workspace_root.clone(),
                });
                return Ok(false);
            }

            // Hybrid response handling: buffer up to 512 KiB to preserve exact Content-Length + HTTP/1.1
            // keep-alive for normal API/HTML responses, and seamlessly switch to chunked streaming
            // pass-through if an unknown-length response grows past 512 KiB (eliminating 10 MiB 502 errors!).
            let mut body_bytes = Vec::new();
            let mut switched_to_streaming = false;
            let mut total_streamed_bytes = 0usize;
            let mut stream_err: Option<String> = None;
            let mut local_shutdown = false;
            let mut client_closed = false;
            let stream_deadline = tokio::time::Instant::now() + PASSTHROUGH_CONNECT_TIMEOUT;
            if !bodyless_status && !is_head_request {
                loop {
                    let now = tokio::time::Instant::now();
                    if now >= stream_deadline {
                        stream_err = Some("Upstream response exceeded 300s max stream duration".to_string());
                        break;
                    }
                    let wait_for = Duration::from_secs(if switched_to_streaming { 60 } else { 20 })
                        .min(stream_deadline.saturating_duration_since(now));
                    let next_chunk = tokio::select! {
                        _ = shutdown_rx.changed() => {
                            local_shutdown = true;
                            stream_err = Some("Proxy shutting down".to_string());
                            break;
                        }
                        c = tokio::time::timeout(wait_for, resp.chunk()) => c,
                    };
                    match next_chunk {
                        Ok(Ok(Some(chunk))) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            if switched_to_streaming {
                                total_streamed_bytes = total_streamed_bytes.saturating_add(chunk.len());
                                let rem = MAX_PASSIVE_SCAN_BYTES.saturating_sub(body_bytes.len());
                                if rem > 0 {
                                    body_bytes.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                                }
                                let hdr = format!("{:x}\r\n", chunk.len());
                                if stream.write_all(hdr.as_bytes()).await.is_err()
                                    || stream.write_all(&chunk).await.is_err()
                                    || stream.write_all(b"\r\n").await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    client_closed = true;
                                    break;
                                }
                            } else if body_bytes.len().saturating_add(chunk.len()) > STREAM_THRESHOLD_BYTES {
                                // Seamlessly transition to chunked pass-through!
                                switched_to_streaming = true;
                                raw_resp.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                                let mut write_ok = stream.write_all(raw_resp.as_bytes()).await.is_ok();
                                if write_ok && !body_bytes.is_empty() {
                                    let hdr0 = format!("{:x}\r\n", body_bytes.len());
                                    write_ok = stream.write_all(hdr0.as_bytes()).await.is_ok()
                                        && stream.write_all(&body_bytes).await.is_ok()
                                        && stream.write_all(b"\r\n").await.is_ok();
                                }
                                if write_ok {
                                    let hdr1 = format!("{:x}\r\n", chunk.len());
                                    write_ok = stream.write_all(hdr1.as_bytes()).await.is_ok()
                                        && stream.write_all(&chunk).await.is_ok()
                                        && stream.write_all(b"\r\n").await.is_ok()
                                        && stream.flush().await.is_ok();
                                }
                                total_streamed_bytes = body_bytes.len().saturating_add(chunk.len());
                                body_bytes.truncate(MAX_PASSIVE_SCAN_BYTES);
                                if !write_ok {
                                    client_closed = true;
                                    break;
                                }
                            } else {
                                body_bytes.extend_from_slice(&chunk);
                            }
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            stream_err = Some(e.to_string());
                            break;
                        }
                        Err(_) => {
                            stream_err = Some("Upstream response body read timed out".to_string());
                            break;
                        }
                    }
                }
            }

            if switched_to_streaming {
                if stream_err.is_none() && !client_closed {
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                    let _ = stream.flush().await;
                } else if !local_shutdown {
                    if let Some(ref raw_err_msg) = stream_err {
                        if let Some(ref sel) = active_proxy {
                            let clean = sanitize_proxy_error(raw_err_msg, sel);
                            global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean));
                        }
                    }
                }
                let _ = stream.shutdown().await;
                let passive_body = preview_bytes_utf8_bounded(&body_bytes, MAX_PASSIVE_SCAN_BYTES);
                let mut tags = run_passive_workflows(&path, &req_headers, &res_headers, &passive_body, status);
                tags.push("STREAMED".into());
                if stream_err.is_some() && !tags.iter().any(|t| t == "BODY-STREAM-ERR") {
                    tags.push("BODY-STREAM-ERR".into());
                }
                if default_scheme == "https" && !tags.iter().any(|t| t == "HTTPS-MITM") {
                    tags.insert(0, "HTTPS-MITM".into());
                }
                if let Some(t) = via_proxy_tag {
                    tags.push(t);
                }
                on_capture(CapturedHttpRecord {
                    id: format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    method,
                    host,
                    path,
                    url,
                    status,
                    length: total_streamed_bytes,
                    duration_ms: started.elapsed().as_millis() as u64,
                    tags,
                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                    req_headers,
                    req_body: req_body_preview,
                    res_headers,
                    res_body: preview_bytes_utf8_chars(&body_bytes, MAX_CAPTURED_BODY_CHARS),
                    workspace_root: origin_workspace_root.clone(),
                });
                return Ok(false);
            }

            if let Some(raw_err_msg) = stream_err {
                let err_msg = if let Some(ref sel) = active_proxy {
                    let clean = sanitize_proxy_error(&raw_err_msg, sel);
                    if !local_shutdown {
                        global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean.clone()));
                    }
                    clean
                } else {
                    raw_err_msg
                };
                let gw_body = format!("Upstream response stream interrupted: {err_msg}");
                let gw_msg = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    gw_body.len(),
                    gw_body
                );
                let _ = stream.write_all(gw_msg.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;

                let passive_body = preview_bytes_utf8_bounded(&body_bytes, MAX_PASSIVE_SCAN_BYTES);
                let mut res_body = preview_bytes_utf8_chars(&body_bytes, MAX_CAPTURED_BODY_CHARS);
                res_body.push_str(&format!("\n\n[abliterated.tools: upstream stream error: {err_msg}]"));
                let mut tags = run_passive_workflows(&path, &req_headers, &res_headers, &passive_body, status);
                if !tags.iter().any(|t| t == "BODY-STREAM-ERR") {
                    tags.push("BODY-STREAM-ERR".into());
                }
                if default_scheme == "https" && !tags.iter().any(|t| t == "HTTPS-MITM") {
                    tags.insert(0, "HTTPS-MITM".into());
                }
                on_capture(CapturedHttpRecord {
                    id: format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    method,
                    host,
                    path,
                    url,
                    status: 502,
                    length: body_bytes.len(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    tags,
                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                    req_headers,
                    req_body: req_body_preview.clone(),
                    res_headers,
                    res_body: res_body.chars().take(MAX_CAPTURED_BODY_CHARS).collect(),
                    workspace_root: origin_workspace_root.clone(),
                });
                return Ok(false);
            }

            let conn_hdr = if !client_wants_close && !bodyless_status {
                "keep-alive"
            } else {
                "close"
            };
            let write_ok = if bodyless_status {
                raw_resp.push_str("Connection: close\r\n\r\n");
                stream.write_all(raw_resp.as_bytes()).await.is_ok()
            } else if is_head_request {
                if let Some(cl) = upstream_content_length {
                    raw_resp.push_str(&format!("Content-Length: {cl}\r\n"));
                }
                raw_resp.push_str(&format!("Connection: {conn_hdr}\r\n\r\n"));
                stream.write_all(raw_resp.as_bytes()).await.is_ok()
            } else {
                raw_resp.push_str(&format!(
                    "Content-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
                    body_bytes.len()
                ));
                stream.write_all(raw_resp.as_bytes()).await.is_ok()
                    && stream.write_all(&body_bytes).await.is_ok()
            };
            let flush_ok = write_ok && stream.flush().await.is_ok();
            keep_alive_ok = flush_ok && conn_hdr == "keep-alive";
            if !keep_alive_ok {
                let _ = stream.shutdown().await;
            }

            let passive_body = preview_bytes_utf8_bounded(&body_bytes, MAX_PASSIVE_SCAN_BYTES);
            let mut tags = run_passive_workflows(&path, &req_headers, &res_headers, &passive_body, status);
            if default_scheme == "https" && !tags.iter().any(|t| t == "HTTPS-MITM") {
                tags.insert(0, "HTTPS-MITM".into());
            }
            if let Some(t) = via_proxy_tag {
                tags.push(t);
            }

            on_capture(CapturedHttpRecord {
                id: format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]),
                method,
                host,
                path,
                url,
                status,
                length: body_bytes.len(),
                duration_ms: started.elapsed().as_millis() as u64,
                tags,
                timestamp: Local::now().format("%H:%M:%S").to_string(),
                req_headers,
                req_body: req_body_preview,
                res_headers,
                res_body: preview_bytes_utf8_chars(&body_bytes, MAX_CAPTURED_BODY_CHARS),
                workspace_root: origin_workspace_root.clone(),
            });
        }
        Err(e) => {
            let err_body = format!("Upstream proxy error: {e}");
            let msg = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            let _ = stream.write_all(msg.as_bytes()).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
    }

    Ok(keep_alive_ok)
}

/// Reads the upstream HTTP response header block for a WebSocket upgrade handshake,
/// and for non-101 rejection responses finishes reading the HTTP body (up to 512 KiB) so
/// clients and HTTP History receive the complete error payload.
/// Returns `(status_code, parsed_headers, raw_wire_bytes, body_preview)`.
async fn read_ws_upgrade_response<S>(
    upstream: &mut S,
) -> Result<(u16, HashMap<String, String>, Vec<u8>, String), String>
where
    S: AsyncRead + Unpin,
{
    const MAX_WS_ERR_BODY_BYTES: usize = 512 * 1024;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut buf = Vec::with_capacity(2048);
    let mut temp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32_768 {
            return Err("WebSocket upstream handshake headers exceeded 32 KiB".into());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("Timed out waiting for WebSocket upstream handshake response".into());
        }
        let rem = deadline.saturating_duration_since(now);
        let n = tokio::time::timeout(rem, upstream.read(&mut temp))
            .await
            .map_err(|_| "Timed out waiting for WebSocket upstream handshake response".to_string())?
            .map_err(|e| format!("WebSocket upstream read error: {e}"))?;
        if n == 0 {
            return Err("WebSocket upstream closed before completing HTTP handshake".into());
        }
        buf.extend_from_slice(&temp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let mut headers = HashMap::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if !key.is_empty() {
                if key.eq_ignore_ascii_case("content-length") {
                    if let Ok(cl) = val.parse::<usize>() {
                        content_length = Some(cl);
                    }
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
                headers
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }
        }
    }

    let body_start = header_end + 4;
    if status != 101 && !(100..=199).contains(&status) && status != 204 && status != 304 {
        let max_total = body_start + MAX_WS_ERR_BODY_BYTES;
        let target_total = if !is_chunked {
            content_length.map(|cl| (body_start.saturating_add(cl)).min(max_total))
        } else {
            None
        };
        let mut read_buf = [0u8; 4096];
        loop {
            if buf.len() >= max_total {
                break;
            }
            if let Some(target) = target_total {
                if buf.len() >= target {
                    break;
                }
            }
            if is_chunked {
                let body_slice = &buf[body_start..];
                if body_slice.ends_with(b"0\r\n\r\n")
                    || body_slice.windows(7).any(|w| w == b"\r\n0\r\n\r\n")
                {
                    break;
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let rem = deadline.saturating_duration_since(now).min(Duration::from_secs(2));
            match tokio::time::timeout(rem, upstream.read(&mut read_buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    let take = n.min(max_total.saturating_sub(buf.len()));
                    buf.extend_from_slice(&read_buf[..take]);
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
    }

    let body_preview = if status == 101 || buf.len() <= body_start {
        String::new()
    } else {
        preview_bytes_utf8_chars(&buf[body_start..], MAX_CAPTURED_BODY_CHARS)
    };
    Ok((status, headers, buf, body_preview))
}

/// Passive traffic tagging workflows running in Rust on every proxied record.
pub fn run_passive_workflows(
    path: &str,
    req_headers: &HashMap<String, String>,
    res_headers: &HashMap<String, String>,
    res_body: &str,
    status: u16,
) -> Vec<String> {
    let mut tags = Vec::new();
    let lower_path = path.to_lowercase();
    if lower_path.contains("graphql") {
        tags.push("GRAPHQL".into());
    }
    if lower_path.contains("auth") || lower_path.contains("login") || lower_path.contains("token") {
        tags.push("AUTH".into());
    }
    let has_bearer_jwt = req_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("authorization")
            && v.to_ascii_lowercase().contains("bearer ")
            && v.split('.').count() >= 3
    });
    let has_body_jwt = res_body.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.').any(|tok| {
        if !tok.starts_with("eyJ") {
            return false;
        }
        let mut parts = tok.split('.');
        matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if a.len() >= 10 && b.len() >= 10 && c.len() >= 10 && b.starts_with("eyJ")
        )
    });
    if has_bearer_jwt || has_body_jwt {
        tags.push("JWT".into());
    }
    let acao_val = res_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
        .map(|(_, v)| v.trim());
    let acac_true = res_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("access-control-allow-credentials")
            && v.trim().eq_ignore_ascii_case("true")
    });
    if acao_val == Some("*") {
        tags.push("CORS*".into());
    }
    if acac_true && acao_val.is_some_and(|v| v == "*" || v.eq_ignore_ascii_case("null") || !v.is_empty()) {
        tags.push("CORS-CREDS".into());
    }
    if res_headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.to_lowercase().contains("json"))
    {
        tags.push("JSON".into());
    }
    if status >= 500 {
        tags.push("5XX".into());
    } else if status >= 400 {
        tags.push(format!("{status}"));
    }
    let is_html = res_headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.to_lowercase().contains("text/html"));
    if is_html
        && !res_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-security-policy"))
    {
        tags.push("NO-CSP".into());
    }
    if res_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("set-cookie")
            && v.lines().any(|cookie| {
                let trimmed = cookie.trim();
                if trimmed.is_empty() {
                    return false;
                }
                let mut has_httponly = false;
                let mut has_secure = false;
                // Skip the leading `name=value` pair so cookie names like `secure_sid=1` cannot spoof flags
                for attr in trimmed.split(';').skip(1) {
                    let token = attr.trim();
                    if token.eq_ignore_ascii_case("httponly") {
                        has_httponly = true;
                    } else if token.eq_ignore_ascii_case("secure") {
                        has_secure = true;
                    }
                }
                !has_httponly || !has_secure
            })
    }) {
        tags.push("WEAK-COOKIE".into());
    }
    let lower_body = res_body.to_lowercase();
    if lower_body.contains("sqlstate")
        || lower_body.contains("syntax error at or near")
        || lower_body.contains("traceback (most recent call last)")
        || lower_body.contains("ora-0")
    {
        tags.push("ERR-LEAK".into());
    }
    let has_aws_key = res_body.match_indices("AKIA").any(|(idx, _)| {
        res_body.as_bytes()[idx + 4..]
            .get(..16)
            .map(|b| b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
            .unwrap_or(false)
    });
    let has_gh_pat = res_body.match_indices("ghp_").any(|(idx, _)| {
        res_body.as_bytes()[idx + 4..]
            .get(..20)
            .map(|b| b.iter().all(|c| c.is_ascii_alphanumeric()))
            .unwrap_or(false)
    });
    let has_priv_key = res_body.contains("-----BEGIN ") && res_body.contains("PRIVATE KEY-----");
    if has_aws_key || has_gh_pat || has_priv_key {
        tags.push("SECRET-LEAK".into());
    }
    tags
}

fn extract_port(auth: &str) -> Option<&str> {
    let t = auth.trim();
    if let Some(rest) = t.strip_prefix('[') {
        rest.split_once("]:").map(|(_, p)| p)
    } else {
        t.rsplit_once(':').map(|(_, p)| p)
    }
}

/// Resolves the effective upstream authority (`host` or `host:port`), preserving any explicit
/// non-default port from a CONNECT tunnel when the inner HTTP `Host` header omits the port.
fn resolve_request_authority(
    host_header: Option<&str>,
    connect_authority: Option<&str>,
    default_scheme: &str,
) -> String {
    let default_port = if default_scheme == "https" { "443" } else { "80" };

    let raw_host = host_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| connect_authority.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("");

    let mut authority = if extract_port(raw_host).is_none() {
        if let Some(conn) = connect_authority {
            if let Some(port) = extract_port(conn) {
                if !port.is_empty() && port != default_port {
                    format!("{raw_host}:{port}")
                } else {
                    raw_host.to_string()
                }
            } else {
                raw_host.to_string()
            }
        } else {
            raw_host.to_string()
        }
    } else {
        raw_host.to_string()
    };

    let suffix = format!(":{default_port}");
    if let Some(stripped) = authority.strip_suffix(&suffix) {
        authority = stripped.to_string();
    }
    authority
}

/// Strictly validates a resolved HTTP `Host` / request authority before embedding it into a URL,
/// rejecting userinfo (`@`), path/query/fragment delimiters, whitespace/control chars, and invalid hosts/ports.
fn validate_request_authority(raw_authority: &str, default_scheme: &str) -> Result<String, String> {
    let trimmed = raw_authority.trim();
    if trimmed.is_empty() {
        return Err("Missing Host header".into());
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '@' | '/' | '\\' | '?' | '#' | '*' | ',')
    }) {
        return Err("Invalid Host header authority".into());
    }
    let default_port: u16 = if default_scheme == "https" { 443 } else { 80 };
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((_inner, after)) = rest.split_once(']') else {
            return Err("Malformed IPv6 Host header authority".into());
        };
        let port = if after.is_empty() {
            None
        } else {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err("Invalid suffix after IPv6 Host header".into());
            };
            let p: u16 = port_str
                .parse()
                .map_err(|_| "Invalid port in IPv6 Host header".to_string())?;
            if p == 0 {
                return Err("Port 0 is invalid in Host header".into());
            }
            Some(p)
        };
        let host = normalize_connect_host(trimmed)?;
        return Ok(match port {
            Some(p) if p != default_port => format!("[{host}]:{p}"),
            _ => format!("[{host}]"),
        });
    }
    let port = if let Some((raw_host, port_str)) = trimmed.rsplit_once(':') {
        if raw_host.is_empty() || raw_host.contains(':') {
            return Err("Invalid host or unbracketed IPv6 in Host header".into());
        }
        let p: u16 = port_str
            .parse()
            .map_err(|_| "Invalid port in Host header".to_string())?;
        if p == 0 {
            return Err("Port 0 is invalid in Host header".into());
        }
        Some(p)
    } else {
        None
    };
    let host = normalize_connect_host(trimmed)?;
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(match port {
        Some(p) if p != default_port => format!("{formatted_host}:{p}"),
        _ => formatted_host,
    })
}

fn collect_connection_nominated_headers<'a, I>(values: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut out = Vec::new();
    for val in values {
        for tok in val.split(',') {
            let clean = tok.trim().to_ascii_lowercase();
            if !clean.is_empty() && !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
    out
}

fn is_hop_by_hop_header(name: &str, connection_nominated: &[String]) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || connection_nominated.iter().any(|h| h == &low)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_non_443_connect_port_when_inner_host_omits_port() {
        assert_eq!(
            resolve_request_authority(Some("127.0.0.1"), Some("127.0.0.1:8443"), "https"),
            "127.0.0.1:8443"
        );
        assert_eq!(
            resolve_request_authority(Some("api.acme-lab.local:443"), Some("api.acme-lab.local:443"), "https"),
            "api.acme-lab.local"
        );
        assert_eq!(
            resolve_request_authority(Some("[::1]"), Some("[::1]:8443"), "https"),
            "[::1]:8443"
        );
    }

    #[test]
    fn passive_workflows_tag_jwt_cors_and_graphql() {
        let mut req_h = HashMap::new();
        req_h.insert("Authorization".into(), "Bearer eyJabc.def.ghi".into());
        let mut res_h = HashMap::new();
        res_h.insert("Access-Control-Allow-Origin".into(), "*".into());
        res_h.insert("Content-Type".into(), "application/json".into());
        let tags = run_passive_workflows("/v2/graphql", &req_h, &res_h, "{}", 200);
        assert!(tags.contains(&"GRAPHQL".to_string()));
        assert!(tags.contains(&"JWT".to_string()));
        assert!(tags.contains(&"CORS*".to_string()));

        let mut weak_h = HashMap::new();
        weak_h.insert("Content-Type".into(), "text/html".into());
        weak_h.insert(
            "Set-Cookie".into(),
            "sid=abc123; Path=/\nhardened=1; HttpOnly; Secure".into(),
        );
        let leak_tags = run_passive_workflows(
            "/login",
            &HashMap::new(),
            &weak_h,
            "SLOVAKIA SQLSTATE[42000]: Syntax error at or near 'SELECT'",
            500,
        );
        assert!(leak_tags.contains(&"NO-CSP".to_string()));
        assert!(leak_tags.contains(&"WEAK-COOKIE".to_string()));
        assert!(leak_tags.contains(&"ERR-LEAK".to_string()));
        assert!(!leak_tags.contains(&"SECRET-LEAK".to_string()));
    }

    #[tokio::test]
    async fn decodes_chunked_preserves_binary_rejects_smuggling_and_fails_closed_on_stop() {
        // 1. Multi-chunk + chunk-extension + trailer decoding
        let chunked_raw = b"POST /api HTTP/1.1\r\nHOST: example.internal\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let mut cursor = std::io::Cursor::new(chunked_raw.as_slice());
        let (_head, decoded) = read_full_http_request(&mut cursor).await.ok().expect("chunked should decode");
        assert_eq!(decoded, b"hello world");

        // 2. Binary body preservation without UTF-8 lossy corruption
        let mut bin_req = b"POST /upload HTTP/1.1\r\nHost: example.internal\r\nContent-Length: 4\r\n\r\n".to_vec();
        bin_req.extend_from_slice(&[0x00, 0xFF, 0x80, 0xFE]);
        let mut bin_cursor = std::io::Cursor::new(bin_req.as_slice());
        let (_head, bin_body) = read_full_http_request(&mut bin_cursor).await.ok().expect("binary body should read");
        assert_eq!(bin_body, vec![0x00, 0xFF, 0x80, 0xFE]);

        // 3. Smuggling rejections: CL + TE and conflicting duplicate CL
        let smuggle_cl_te = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut c1 = std::io::Cursor::new(smuggle_cl_te.as_slice());
        assert!(matches!(read_full_http_request(&mut c1).await, Err(HttpReadError::BadRequest(_))));

        let smuggle_dup_cl = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n1234";
        let mut c2 = std::io::Cursor::new(smuggle_dup_cl.as_slice());
        assert!(matches!(read_full_http_request(&mut c2).await, Err(HttpReadError::BadRequest(_))));

        // Premature EOF on partial headers or truncated body must be rejected (while idle 0-byte EOF stays clean)
        let mut idle_eof = std::io::Cursor::new(b"".as_slice());
        let (empty_h, empty_b) = read_full_http_request(&mut idle_eof).await.ok().expect("idle EOF ok");
        assert!(empty_h.is_empty() && empty_b.is_empty());

        let mut partial_hdr = std::io::Cursor::new(b"GET /api HTTP/1.1\r\nHost: a".as_slice());
        assert!(matches!(read_full_http_request(&mut partial_hdr).await, Err(HttpReadError::BadRequest(_))));

        let mut trunc_body = std::io::Cursor::new(b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n1234".as_slice());
        assert!(matches!(read_full_http_request(&mut trunc_body).await, Err(HttpReadError::BadRequest(_))));

        // RFC 9110 hop-by-hop + Proxy-Authorization + Connection-nominated header stripping
        let nominated = collect_connection_nominated_headers(["keep-alive, X-Custom-Hop"]);
        assert!(is_hop_by_hop_header("Proxy-Authorization", &nominated));
        assert!(is_hop_by_hop_header("Keep-Alive", &nominated));
        assert!(is_hop_by_hop_header("x-custom-hop", &nominated));
        assert!(!is_hop_by_hop_header("Authorization", &nominated));

        // 4. Fail-closed on ProxyManager::stop() — pending intercepts receive "drop", NEVER "forward"
        let mgr = ProxyManager::new();
        mgr.set_intercept_enabled(true);
        let (tx, rx) = oneshot::channel();
        mgr.pending_intercepts.lock().unwrap().insert(
            "int-test".to_string(),
            PendingInterceptEntry {
                request: InterceptedRequest {
                    id: "int-test".to_string(),
                    method: "GET".to_string(),
                    url: "http://127.0.0.1/test".to_string(),
                    headers: HashMap::new(),
                    body: String::new(),
                    timestamp: "00:00:00".to_string(),
                    workspace_root: None,
                },
                tx,
            },
        );
        mgr.stop();
        let res = rx.await.expect("pending intercept should resolve on stop");
        assert_eq!(res.action, "drop");

        // 5. Immediate stop_async() -> start() AND synchronous stop() -> start() rebind
        //    on the exact same port outside the OS ephemeral range (avoiding parallel test collisions)
        let mut bound1 = None;
        for candidate_port in 28_100u16..=38_000u16 {
            if let Ok(addr) = mgr
                .start("127.0.0.1".into(), candidate_port, vec![], |_| {}, |_| {}, |_| {})
                .await
            {
                bound1 = Some(addr);
                break;
            }
        }
        let bound1 = bound1.expect("should bind an available non-ephemeral test port");
        let port: u16 = bound1.rsplit_once(':').unwrap().1.parse().unwrap();
        mgr.stop_async().await;
        let bound2 = mgr
            .start("127.0.0.1".into(), port, vec![], |_| {}, |_| {}, |_| {})
            .await
            .expect("immediate rebind after stop_async() must succeed");
        assert_eq!(bound2, bound1);
        // Synchronous stop() must queue the aborted accept task so immediate start() drains it before bind
        mgr.stop();
        let bound3 = mgr
            .start("127.0.0.1".into(), port, vec![], |_| {}, |_| {}, |_| {})
            .await
            .expect("immediate rebind after synchronous stop() must succeed without EADDRINUSE");
        assert_eq!(bound3, bound1);
        mgr.stop_async().await;

        // Strict RFC 9110 header framing rejects bare LF, bare CR, obs-fold, whitespace before ':', and missing ':'
        for bad_req in [
            b"POST / HTTP/1.1\r\nHost: a\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a\rContent-Length: 4\r\n\r\n1234".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a\r\n Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 4\r\n\r\n1234".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a\r\nMalformedHeaderWithoutColon\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a\r\nBad(Name): 1\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a\r\nX-Ctrl: ok\x07bad\r\n\r\n".as_slice(),
        ] {
            let mut cur = std::io::Cursor::new(bad_req);
            assert!(
                matches!(read_full_http_request(&mut cur).await, Err(HttpReadError::BadRequest(_))),
                "Expected 400 Bad Request for malformed framing: {:?}",
                String::from_utf8_lossy(bad_req)
            );
        }

        // Strict CONNECT authority validation
        assert!(validate_connect_authority("user@host:443").is_err());
        assert!(validate_connect_authority("host:443/path").is_err());
        assert!(validate_connect_authority("host:443#frag").is_err());
        assert!(validate_connect_authority("host").is_err());
        assert!(validate_connect_authority("host:0").is_err());
        assert!(validate_connect_authority("*.acme-lab.local:443").is_err());
        assert_eq!(
            validate_connect_authority("API.ACME-LAB.LOCAL:443").unwrap(),
            "api.acme-lab.local:443"
        );
        assert_eq!(validate_connect_authority("[::1]:8443").unwrap(), "[::1]:8443");

        // Reject excessive tiny chunks & bound captured body preview
        let mut tiny_chunks =
            b"POST /chunks HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..(MAX_HTTP_CHUNKS + 2) {
            tiny_chunks.extend_from_slice(b"1\r\na\r\n");
        }
        tiny_chunks.extend_from_slice(b"0\r\n\r\n");
        let mut c_flood = std::io::Cursor::new(tiny_chunks.as_slice());
        assert!(matches!(
            read_full_http_request(&mut c_flood).await,
            Err(HttpReadError::BadRequest(_))
        ));
        let large_buf = vec![b'x'; MAX_CAPTURED_BODY_CHARS * 4];
        assert_eq!(
            preview_bytes_utf8_chars(&large_buf, MAX_CAPTURED_BODY_CHARS).chars().count(),
            MAX_CAPTURED_BODY_CHARS
        );

        // Self-loop protection blocks loopback requests/CONNECT targeting bound_port
        assert!(is_proxy_self_authority("127.0.0.1:8080", 8080));
        assert!(is_proxy_self_authority("localhost:8080", 8080));
        assert!(is_proxy_self_authority("[::1]:8080", 8080));
        assert!(is_proxy_self_authority("[::ffff:127.0.0.1]:8080", 8080));
        assert!(is_proxy_self_authority("0.0.0.0:8080", 8080));
        assert!(!is_proxy_self_authority("127.0.0.1:3000", 8080));
        assert!(is_proxy_self_url("http://127.0.0.1:8080/admin", 8080));
        assert!(is_proxy_self_url("http://localhost:8080/test", 8080));
        assert!(is_proxy_self_url("http://[::1]:8080/", 8080));
        assert!(!is_proxy_self_url("http://127.0.0.1:9000/", 8080));

        // Alternative IPv4 encodings must be caught by self-loop protection & canonicalized by CONNECT validator
        for alias in ["127.1:8080", "2130706433:8080", "0x7f000001:8080", "0177.0.0.1:8080"] {
            assert!(is_proxy_self_authority(alias, 8080), "expected self-loop block for {alias}");
            assert_eq!(validate_connect_authority(alias).unwrap(), "127.0.0.1:8080");
        }

        // Host header authority validation rejects injection delimiters
        assert!(validate_request_authority("user@api.acme-lab.local", "https").is_err());
        assert!(validate_request_authority("api.acme-lab.local?x=1", "https").is_err());
        assert!(validate_request_authority("api.acme-lab.local/public", "https").is_err());
        assert!(validate_request_authority("api.acme-lab.local:0", "https").is_err());
        assert_eq!(
            validate_request_authority("API.ACME-LAB.LOCAL:443", "https").unwrap(),
            "api.acme-lab.local"
        );
        assert_eq!(
            validate_request_authority("[::1]:8443", "https").unwrap(),
            "[::1]:8443"
        );

        // WEAK-COOKIE must inspect semicolon-delimited attributes, not cookie names
        let mut cookie_hdrs = HashMap::new();
        cookie_hdrs.insert("set-cookie".into(), "secure_sid=abc; HttpOnly; Path=/".into());
        let cookie_tags = run_passive_workflows("/", &HashMap::new(), &cookie_hdrs, "", 200);
        assert!(
            cookie_tags.iter().any(|t| t == "WEAK-COOKIE"),
            "cookie named `secure_sid` without Secure attribute must trigger WEAK-COOKIE"
        );
        cookie_hdrs.insert("set-cookie".into(), "sid=abc; HttpOnly; Secure; Path=/".into());
        let safe_cookie_tags = run_passive_workflows("/", &HashMap::new(), &cookie_hdrs, "", 200);
        assert!(!safe_cookie_tags.iter().any(|t| t == "WEAK-COOKIE"));

        // Reject bare CR/LF and leading/invalid whitespace in chunked size, extensions, and trailers
        for bad_chunked in [
            b"POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\n5\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=a\nb\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: a\nb\r\n\r\n".as_slice(),
        ] {
            let mut cur = std::io::Cursor::new(bad_chunked);
            assert!(
                matches!(read_full_http_request(&mut cur).await, Err(HttpReadError::BadRequest(_))),
                "malformed chunked payload must be rejected"
            );
        }
        let valid_ext = b"POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5 ;ext=1\r\nhello\r\n0\r\nX-Ok: 1\r\n\r\n";
        let mut cur_ok = std::io::Cursor::new(valid_ext.as_slice());
        let Ok((_ok_hdrs, ok_body)) = read_full_http_request(&mut cur_ok).await else {
            panic!("RFC 9112 BWS before ; must be accepted");
        };
        assert_eq!(ok_body, b"hello");

        // WebSocket scope helper matches wss:// allow rules even when host contains "deny"/"blocked",
        // and still enforces explicit wss:// DENY precedence over https:// ALLOW.
        let mut ws_hdrs = HashMap::new();
        ws_hdrs.insert("Upgrade".into(), "websocket".into());
        ws_hdrs.insert("Connection".into(), "Upgrade".into());
        let allow_wss_only = vec![ScopeRule {
            id: "r1".into(),
            mode: "allow".into(),
            pattern: "wss://deny-test.example.com".into(),
            enabled: true,
            note: None,
        }];
        let allowed_dec = evaluate_http_or_ws_scope(
            "https://deny-test.example.com/ws",
            &ws_hdrs,
            &allow_wss_only,
            true,
        );
        assert!(allowed_dec.allowed, "wss:// ALLOW rule must match even if host contains 'deny'");

        let deny_wss_rules = vec![
            ScopeRule {
                id: "r1".into(),
                mode: "allow".into(),
                pattern: "https://ws.example.com".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "r2".into(),
                mode: "deny".into(),
                pattern: "wss://ws.example.com".into(),
                enabled: true,
                note: None,
            },
        ];
        let denied_dec = evaluate_http_or_ws_scope(
            "https://ws.example.com/socket",
            &ws_hdrs,
            &deny_wss_rules,
            true,
        );
        assert!(!denied_dec.allowed, "explicit wss:// DENY must override https:// ALLOW");
    }
}
