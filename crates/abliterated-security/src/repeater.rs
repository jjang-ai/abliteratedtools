// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::proxy::{
    build_upstream_tls_connector, connect_tcp_via_optional_pool_with_options,
    get_or_build_pinned_client,
};
use crate::proxy_pool::{
    global_proxy_pool, is_forbidden_proxy_ip, is_loopback_url, sanitize_proxy_error, SelectedProxy,
};
use crate::scope::{
    evaluate_scope_with_policy, validate_resolved_ips_for_path_against_scope, ScopeRule,
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

const MAX_REPEATER_REQ_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPEATER_RESP_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPEATER_URL_BYTES: usize = 64 * 1024;
const MAX_REPEATER_HEADERS: usize = 128;
const MAX_REPEATER_TOTAL_HEADER_BYTES: usize = 64 * 1024;
const MAX_BATCH_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_BATCH_PAYLOADS: usize = 64;
const MAX_BATCH_DURATION: Duration = Duration::from_secs(90);
static REPEATER_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static REPEATER_INSECURE_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

#[derive(Default)]
pub struct BatchCancelToken {
    cancelled: AtomicBool,
    notify: Notify,
}

impl BatchCancelToken {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.notify.notified().await;
    }
}

static UI_BATCH_TOKENS: OnceLock<Mutex<Vec<Arc<BatchCancelToken>>>> = OnceLock::new();

fn ui_batch_tokens() -> &'static Mutex<Vec<Arc<BatchCancelToken>>> {
    UI_BATCH_TOKENS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Signals any in-flight UI `run_repeater_batch` fuzzer loop to stop immediately without
/// interfering with concurrent agent `http_fuzz_batch` runs.
pub fn cancel_repeater_batch() {
    if let Ok(guard) = ui_batch_tokens().lock() {
        for tok in guard.iter() {
            tok.cancel();
        }
    }
}

fn is_stripped_repeater_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "content-length" | "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection"
    )
}

/// Replaces `marker` in `template` with `replacement` while enforcing `max_bytes` BEFORE allocation,
/// preventing memory amplification when templates repeat `§FUZZ§` thousands of times.
fn bounded_replace_marker(
    template: &str,
    marker: &str,
    replacement: &str,
    max_bytes: usize,
) -> Result<String, String> {
    if marker.is_empty() {
        if template.len() > max_bytes {
            return Err(format!("Expanded value exceeds {max_bytes}-byte safety limit"));
        }
        return Ok(template.to_string());
    }
    let count = template.matches(marker).count();
    let base_len = template.len().saturating_sub(count.saturating_mul(marker.len()));
    let expanded_len = count
        .checked_mul(replacement.len())
        .and_then(|added| base_len.checked_add(added))
        .unwrap_or(usize::MAX);
    if expanded_len > max_bytes {
        return Err(format!(
            "Expanded template exceeds {max_bytes}-byte safety limit"
        ));
    }
    if count == 0 {
        return Ok(template.to_string());
    }
    let mut out = String::with_capacity(expanded_len);
    let mut rest = template;
    while let Some(idx) = rest.find(marker) {
        out.push_str(&rest[..idx]);
        out.push_str(replacement);
        rest = &rest[idx + marker.len()..];
    }
    out.push_str(rest);
    Ok(out)
}

fn shared_repeater_client(insecure_tls: bool) -> Result<&'static reqwest::Client, String> {
    if insecure_tls {
        if let Some(client) = REPEATER_INSECURE_CLIENT.get() {
            return Ok(client);
        }
        let built = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(90))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        return Ok(REPEATER_INSECURE_CLIENT.get_or_init(|| built));
    }
    if let Some(client) = REPEATER_CLIENT.get() {
        return Ok(client);
    }
    let built = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    Ok(REPEATER_CLIENT.get_or_init(|| built))
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeaterRequest {
    pub method: String,
    pub url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub headers: HashMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub ordered_headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub body_base64: Option<String>,
    pub enforce_scope: bool,
    #[serde(default)]
    pub scope_rules: Vec<ScopeRule>,
    #[serde(default)]
    pub mandatory_scope_attestation: bool,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub preserve_raw_path: bool,
    #[serde(default)]
    pub http1_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeaterResponse {
    pub ok: bool,
    pub blocked_by_scope: bool,
    pub scope_reason: String,
    pub status: u16,
    pub headers: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ordered_headers: Vec<(String, String)>,
    pub body: String,
    #[serde(default)]
    pub is_binary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
    pub duration_ms: u64,
    pub size_bytes: usize,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_proxy: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchTestRequest {
    pub method: String,
    pub url_template: String,
    pub headers: HashMap<String, String>,
    pub body_template: Option<String>,
    pub payloads: Vec<String>,
    pub enforce_scope: bool,
    pub scope_rules: Vec<ScopeRule>,
    #[serde(default)]
    pub mandatory_scope_attestation: bool,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub use_proxy_pool: Option<bool>,
    #[serde(default)]
    pub follow_redirects: bool,
    #[serde(default)]
    pub preserve_raw_path: bool,
    #[serde(default)]
    pub http1_only: bool,
    #[serde(default)]
    pub ordered_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchResultRow {
    pub payload: String,
    pub url: String,
    pub status: u16,
    pub length: usize,
    pub duration_ms: u64,
    pub blocked_by_scope: bool,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_headers: Option<HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub res_headers: Option<HashMap<String, String>>,
}

/// Scope-brokered parameter variation runner (Automate / Fuzzer) replacing `§FUZZ§` markers.
/// UI callers use `run_repeater_batch` / `run_repeater_batch_with_rps` (cancellable via `cancel_repeater_batch`);
/// agent callers use `run_repeater_batch_with_control` with isolated cancel tokens and per-request RPS pacing.
pub async fn run_repeater_batch(req: BatchTestRequest) -> Vec<BatchResultRow> {
    run_repeater_batch_with_rps(req, None).await
}

pub async fn run_repeater_batch_with_rps(
    req: BatchTestRequest,
    max_rps: Option<u32>,
) -> Vec<BatchResultRow> {
    let token = BatchCancelToken::new();
    if let Ok(mut guard) = ui_batch_tokens().lock() {
        guard.push(Arc::clone(&token));
    }
    struct UiTokenDrop(Arc<BatchCancelToken>);
    impl Drop for UiTokenDrop {
        fn drop(&mut self) {
            if let Ok(mut guard) = ui_batch_tokens().lock() {
                guard.retain(|t| !Arc::ptr_eq(t, &self.0));
            }
        }
    }
    let _guard = UiTokenDrop(Arc::clone(&token));
    run_repeater_batch_with_control(req, Some(token), max_rps).await
}

pub async fn run_repeater_batch_with_control(
    req: BatchTestRequest,
    cancel_token: Option<Arc<BatchCancelToken>>,
    max_rps: Option<u32>,
) -> Vec<BatchResultRow> {
    let cancel_tok = cancel_token.unwrap_or_default();
    let batch_started = Instant::now();
    let total_payloads = req.payloads.len();
    let min_interval = max_rps
        .filter(|&rps| rps > 0)
        .map(|rps| Duration::from_secs_f64(1.0 / (rps as f64)));
    let mut last_send_at: Option<Instant> = None;
    let mut rows = Vec::new();
    for payload in req.payloads.into_iter().take(MAX_BATCH_PAYLOADS) {
        if cancel_tok.is_cancelled() {
            rows.push(BatchResultRow {
                payload: "(cancelled)".to_string(),
                url: req.url_template.chars().take(256).collect(),
                duration_ms: batch_started.elapsed().as_millis() as u64,
                error: Some("Batch run cancelled by operator".to_string()),
                ..Default::default()
            });
            break;
        }
        if batch_started.elapsed() >= MAX_BATCH_DURATION {
            rows.push(BatchResultRow {
                payload: payload.chars().take(120).collect(),
                url: req.url_template.chars().take(256).collect(),
                duration_ms: batch_started.elapsed().as_millis() as u64,
                error: Some("Batch run exceeded 90s aggregate safety timeout".to_string()),
                ..Default::default()
            });
            break;
        }
        if payload.len() > MAX_BATCH_PAYLOAD_BYTES {
            rows.push(BatchResultRow {
                payload: payload.chars().take(120).collect(),
                url: req.url_template.chars().take(256).collect(),
                error: Some("Batch payload exceeds 64 KiB safety cap".to_string()),
                ..Default::default()
            });
            continue;
        }
        if req.headers.len() > MAX_REPEATER_HEADERS {
            rows.push(BatchResultRow {
                payload: payload.chars().take(120).collect(),
                url: req.url_template.chars().take(256).collect(),
                error: Some(format!(
                    "Request exceeds maximum {MAX_REPEATER_HEADERS} headers safety limit"
                )),
                ..Default::default()
            });
            continue;
        }
        let url = match bounded_replace_marker(
            &req.url_template,
            "§FUZZ§",
            &payload,
            MAX_REPEATER_URL_BYTES,
        ) {
            Ok(u) => u,
            Err(err) => {
                rows.push(BatchResultRow {
                    payload: payload.chars().take(120).collect(),
                    url: req.url_template.chars().take(256).collect(),
                    error: Some(format!("Expanded URL exceeds 64 KiB safety limit ({err})")),
                    ..Default::default()
                });
                continue;
            }
        };
        let mut headers: HashMap<String, String> = HashMap::with_capacity(req.headers.len());
        let mut total_hdr_bytes = 0usize;
        let mut hdr_err: Option<String> = None;
        for (k, v) in &req.headers {
            let remaining_k = MAX_REPEATER_TOTAL_HEADER_BYTES.saturating_sub(total_hdr_bytes);
            let expanded_k = match bounded_replace_marker(k, "§FUZZ§", &payload, remaining_k) {
                Ok(ek) => ek,
                Err(_) => {
                    hdr_err = Some("Expanded headers exceed 64 KiB safety limit".to_string());
                    break;
                }
            };
            let remaining_v = MAX_REPEATER_TOTAL_HEADER_BYTES
                .saturating_sub(total_hdr_bytes)
                .saturating_sub(expanded_k.len());
            if total_hdr_bytes.saturating_add(expanded_k.len()) > MAX_REPEATER_TOTAL_HEADER_BYTES {
                hdr_err = Some("Expanded headers exceed 64 KiB safety limit".to_string());
                break;
            }
            match bounded_replace_marker(v, "§FUZZ§", &payload, remaining_v) {
                Ok(expanded_v) => {
                    total_hdr_bytes = total_hdr_bytes
                        .saturating_add(expanded_k.len())
                        .saturating_add(expanded_v.len());
                    headers.insert(expanded_k, expanded_v);
                }
                Err(_) => {
                    hdr_err = Some("Expanded headers exceed 64 KiB safety limit".to_string());
                    break;
                }
            }
        }
        let mut expanded_ordered_headers: Vec<(String, String)> =
            Vec::with_capacity(req.ordered_headers.len());
        if !req.ordered_headers.is_empty() {
            let mut ord_bytes = 0usize;
            for (k, v) in &req.ordered_headers {
                let rem_k = MAX_REPEATER_TOTAL_HEADER_BYTES.saturating_sub(ord_bytes);
                let ek = match bounded_replace_marker(k, "§FUZZ§", &payload, rem_k) {
                    Ok(s) => s,
                    Err(_) => {
                        hdr_err = Some("Expanded headers exceed 64 KiB safety limit".to_string());
                        break;
                    }
                };
                let rem_v = MAX_REPEATER_TOTAL_HEADER_BYTES
                    .saturating_sub(ord_bytes)
                    .saturating_sub(ek.len());
                match bounded_replace_marker(v, "§FUZZ§", &payload, rem_v) {
                    Ok(ev) => {
                        ord_bytes = ord_bytes.saturating_add(ek.len()).saturating_add(ev.len());
                        expanded_ordered_headers.push((ek, ev));
                    }
                    Err(_) => {
                        hdr_err = Some("Expanded headers exceed 64 KiB safety limit".to_string());
                        break;
                    }
                }
            }
        }
        if let Some(err) = hdr_err {
            rows.push(BatchResultRow {
                payload: payload.chars().take(120).collect(),
                url: url.chars().take(256).collect(),
                status: 0,
                length: 0,
                duration_ms: 0,
                blocked_by_scope: false,
                error: Some(err),
                response_preview: None,
                ..Default::default()
            });
            continue;
        }
        let body = match req.body_template.as_ref() {
            Some(tmpl) => match bounded_replace_marker(
                tmpl,
                "§FUZZ§",
                &payload,
                MAX_REPEATER_REQ_BYTES,
            ) {
                Ok(expanded_b) => Some(expanded_b),
                Err(_) => {
                    rows.push(BatchResultRow {
                        payload: payload.chars().take(120).collect(),
                        url: url.chars().take(256).collect(),
                        status: 0,
                        length: 0,
                        duration_ms: 0,
                        blocked_by_scope: false,
                        error: Some("Expanded request body exceeds 4 MiB safety limit".to_string()),
                        response_preview: None,
                        ..Default::default()
                    });
                    continue;
                }
            },
            None => None,
        };
        // Enforce per-request max_rps pacing cleanly while remaining preemptively cancellable
        if let (Some(interval), Some(prev)) = (min_interval, last_send_at) {
            let elapsed = prev.elapsed();
            if elapsed < interval {
                let wait = interval - elapsed;
                let was_cancelled = tokio::select! {
                    _ = cancel_tok.cancelled() => true,
                    _ = tokio::time::sleep(wait) => false,
                };
                if was_cancelled {
                    rows.push(BatchResultRow {
                        payload: "(cancelled)".to_string(),
                        url: url.chars().take(256).collect(),
                        status: 0,
                        length: 0,
                        duration_ms: batch_started.elapsed().as_millis() as u64,
                        blocked_by_scope: false,
                        error: Some("Batch run cancelled by operator".to_string()),
                        response_preview: None,
                        ..Default::default()
                    });
                    break;
                }
            }
        }
        last_send_at = Some(Instant::now());
        let use_pool = req.use_proxy_pool.unwrap_or(true);
        let req_headers_for_row = headers.clone();
        let req_body_for_row = body.clone();
        let resp_opt = tokio::select! {
            _ = cancel_tok.cancelled() => None,
            r = send_repeater_request_with_redirects(RepeaterRequest {
                method: req.method.clone(),
                url: url.clone(),
                headers,
                ordered_headers: expanded_ordered_headers,
                body,
                enforce_scope: req.enforce_scope,
                scope_rules: req.scope_rules.clone(),
                mandatory_scope_attestation: req.mandatory_scope_attestation,
                insecure_tls: req.insecure_tls,
                timeout_secs: req.timeout_secs,
                preserve_raw_path: req.preserve_raw_path,
                http1_only: req.http1_only,
                ..Default::default()
            }, use_pool, req.follow_redirects) => Some(r),
        };
        let Some(resp) = resp_opt else {
            rows.push(BatchResultRow {
                payload: "(cancelled)".to_string(),
                url: url.chars().take(256).collect(),
                status: 0,
                length: 0,
                duration_ms: batch_started.elapsed().as_millis() as u64,
                blocked_by_scope: false,
                error: Some("Batch run cancelled by operator".to_string()),
                response_preview: None,
                ..Default::default()
            });
            break;
        };
        let preview = if resp.body.is_empty() {
            None
        } else {
            Some(resp.body.chars().take(1024).collect())
        };
        rows.push(BatchResultRow {
            payload: payload.chars().take(120).collect(),
            url: url.chars().take(256).collect(),
            status: resp.status,
            length: resp.size_bytes,
            duration_ms: resp.duration_ms,
            blocked_by_scope: resp.blocked_by_scope,
            error: resp.error,
            response_preview: preview,
            full_url: Some(url.chars().take(4096).collect()),
            req_headers: Some(req_headers_for_row),
            req_body: req_body_for_row.map(|b| b.chars().take(16_384).collect()),
            res_headers: Some(resp.headers),
        });
    }
    if total_payloads > MAX_BATCH_PAYLOADS && !cancel_tok.is_cancelled() {
        rows.push(BatchResultRow {
            payload: format!("(+{} truncated)", total_payloads - MAX_BATCH_PAYLOADS),
            url: req.url_template.chars().take(256).collect(),
            error: Some(format!(
                "Batch capped at {MAX_BATCH_PAYLOADS} payloads ({total_payloads} supplied); split into smaller batches to run the rest."
            )),
            ..Default::default()
        });
    }
    rows
}

pub async fn send_repeater_request(req: RepeaterRequest) -> RepeaterResponse {
    send_repeater_request_with_pool(req, true).await
}

/// Scope-brokered Repeater request with optional multi-hop redirect following (up to 6 hops,
/// checking RoE scope on every redirect hop and stripping credentials on cross-origin hops).
pub async fn send_repeater_request_with_redirects(
    mut req: RepeaterRequest,
    use_proxy_pool: bool,
    follow_redirects: bool,
) -> RepeaterResponse {
    if !follow_redirects {
        return send_repeater_request_with_pool(req, use_proxy_pool).await;
    }
    let initial_origin = url::Url::parse(req.url.trim())
        .ok()
        .map(|u| (u.scheme().to_ascii_lowercase(), u.host_str().unwrap_or("").to_ascii_lowercase(), u.port_or_known_default()));
    let mut hops = 0usize;
    loop {
        let resp = send_repeater_request_with_pool(req.clone(), use_proxy_pool).await;
        if !resp.ok || resp.blocked_by_scope || hops >= 6 || !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            return resp;
        }
        let loc = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let Some(loc_raw) = loc else {
            return resp;
        };
        let Some(next_url) = url::Url::parse(req.url.trim()).ok().and_then(|base| base.join(&loc_raw).ok()) else {
            return resp;
        };
        let next_origin = Some((
            next_url.scheme().to_ascii_lowercase(),
            next_url.host_str().unwrap_or("").to_ascii_lowercase(),
            next_url.port_or_known_default(),
        ));
        if next_origin != initial_origin {
            let is_sensitive = |k: &str| {
                let kt = k.trim();
                kt.eq_ignore_ascii_case("authorization")
                    || kt.eq_ignore_ascii_case("proxy-authorization")
                    || kt.eq_ignore_ascii_case("cookie")
                    || kt.eq_ignore_ascii_case("x-api-key")
                    || kt.eq_ignore_ascii_case("x-auth-token")
                    || kt.eq_ignore_ascii_case("x-csrf-token")
                    || kt.eq_ignore_ascii_case("x-xsrf-token")
                    || kt.eq_ignore_ascii_case("host")
            };
            req.headers.retain(|k, _| !is_sensitive(k));
            req.ordered_headers.retain(|(k, _)| !is_sensitive(k));
        }
        if matches!(resp.status, 301..=303) && !req.method.eq_ignore_ascii_case("HEAD") {
            req.method = "GET".to_string();
            req.body = None;
            req.body_base64 = None;
            let is_body_hdr = |k: &str| {
                let kt = k.trim();
                kt.eq_ignore_ascii_case("content-type") || kt.eq_ignore_ascii_case("content-length")
            };
            req.headers.retain(|k, _| !is_body_hdr(k));
            req.ordered_headers.retain(|(k, _)| !is_body_hdr(k));
        }
        req.url = next_url.to_string();
        hops += 1;
    }
}

pub async fn send_repeater_request_with_pool(
    req: RepeaterRequest,
    use_proxy_pool: bool,
) -> RepeaterResponse {
    let err_resp = |blocked_by_scope: bool, scope_reason: String, error: String| RepeaterResponse {
        ok: false,
        blocked_by_scope,
        scope_reason,
        status: 0,
        headers: HashMap::new(),
        ordered_headers: Vec::new(),
        body: String::new(),
        is_binary: false,
        body_base64: None,
        duration_ms: 0,
        size_bytes: 0,
        error: Some(error),
        via_proxy: None,
    };

    let trimmed_url = req.url.trim();
    if trimmed_url.len() > MAX_REPEATER_URL_BYTES {
        return err_resp(
            false,
            "Target URL exceeds 64 KiB safety limit".to_string(),
            "Target URL exceeds 64 KiB safety limit".to_string(),
        );
    }
    let effective_headers: Vec<(String, String)> = if !req.ordered_headers.is_empty() {
        req.ordered_headers.clone()
    } else {
        req.headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    if effective_headers.len() > MAX_REPEATER_HEADERS
        || effective_headers
            .iter()
            .fold(0usize, |acc, (k, v)| acc.saturating_add(k.len()).saturating_add(v.len()))
            > MAX_REPEATER_TOTAL_HEADER_BYTES
    {
        return err_resp(
            false,
            "Request headers exceed safety limit".to_string(),
            format!(
                "Request headers exceed {MAX_REPEATER_HEADERS}-header / 64 KiB safety limit"
            ),
        );
    }
    let parsed_url = match url::Url::parse(trimmed_url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
        _ => {
            return err_resp(
                false,
                "Invalid HTTP/HTTPS target URL".to_string(),
                "Target URL must use http:// or https:// with a valid host".to_string(),
            );
        }
    };

    let req_body_bytes: Vec<u8> = if let Some(ref b64) = req.body_base64 {
        let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        if cleaned.len() > (MAX_REPEATER_REQ_BYTES * 4 / 3 + 16) {
            return err_resp(
                false,
                "Request body exceeds 4 MiB safety limit".to_string(),
                "Request body_base64 exceeds 4 MiB safety limit".to_string(),
            );
        }
        match base64::engine::general_purpose::STANDARD.decode(&cleaned) {
            Ok(bytes) if bytes.len() <= MAX_REPEATER_REQ_BYTES => bytes,
            Ok(_) => {
                return err_resp(
                    false,
                    "Request body exceeds 4 MiB safety limit".to_string(),
                    "Decoded body_base64 exceeds 4 MiB safety limit".to_string(),
                );
            }
            Err(e) => {
                return err_resp(
                    false,
                    "Invalid base64 request body".to_string(),
                    format!("Invalid body_base64 encoding: {e}"),
                );
            }
        }
    } else if let Some(ref b) = req.body {
        if b.len() > MAX_REPEATER_REQ_BYTES {
            return err_resp(
                false,
                "Request body exceeds 4 MiB safety limit".to_string(),
                "Request body exceeds 4 MiB safety limit".to_string(),
            );
        }
        b.as_bytes().to_vec()
    } else {
        Vec::new()
    };

    let scope_reason = if req.enforce_scope {
        let decision = evaluate_scope_with_policy(
            trimmed_url,
            &req.scope_rules,
            req.mandatory_scope_attestation,
        );
        if !decision.allowed {
            return err_resp(
                true,
                decision.reason,
                "Request blocked by active RoE Scope Broker".to_string(),
            );
        }
        decision.reason
    } else {
        "Scope enforcement disabled by operator".to_string()
    };

    let method_norm = req.method.trim().to_ascii_uppercase();
    let method = match method_norm.parse::<reqwest::Method>() {
        Ok(m) if !method_norm.is_empty() => m,
        _ => {
            return err_resp(
                false,
                "Invalid HTTP method".to_string(),
                format!("Invalid HTTP request method: '{}'", req.method),
            );
        }
    };

    let url_raw_host = parsed_url.host_str().unwrap_or("");
    let clean_target_host = url_raw_host.trim_start_matches('[').trim_end_matches(']');
    let target_port = parsed_url.port_or_known_default().unwrap_or(80);
    let url_host_header = match parsed_url.port() {
        Some(p) => {
            if clean_target_host.contains(':') {
                format!("[{clean_target_host}]:{p}")
            } else {
                format!("{clean_target_host}:{p}")
            }
        }
        None => {
            if clean_target_host.contains(':') {
                format!("[{clean_target_host}]")
            } else {
                clean_target_host.to_string()
            }
        }
    };

    let raw_target_for_scope = extract_raw_request_target(trimmed_url).ok();
    let scope_check_path = raw_target_for_scope
        .as_deref()
        .map(|t| t.split_once('?').map(|(p, _)| p).unwrap_or(t))
        .unwrap_or_else(|| parsed_url.path());

    // Always validate literal target IPs against RoE DENY CIDR & IMDS SSRF rules (both direct & proxied!)
    if req.enforce_scope {
        if let Ok(ip) = clean_target_host.parse::<IpAddr>() {
            if let Err(deny_reason) = validate_resolved_ips_for_path_against_scope(
                &[ip],
                Some(target_port),
                scope_check_path,
                &req.scope_rules,
            ) {
                return err_resp(
                    true,
                    deny_reason,
                    "Request blocked by active RoE Scope Broker (IP & SSRF check)".to_string(),
                );
            }
        }
    }

    let eff_timeout = Duration::from_secs(req.timeout_secs.unwrap_or(20).clamp(1, 90));
    // Raw-wire HTTP/1.1 mode: preserves exact request-target (`/../../`, `/%2e%2e/`), custom `Host`,
    // duplicate headers, and exact header casing over a direct DNS-pinned (or proxy-tunnelled) socket.
    if req.preserve_raw_path {
        return send_raw_wire_http1(
            &method_norm,
            trimmed_url,
            &parsed_url,
            clean_target_host,
            target_port,
            &url_host_header,
            &effective_headers,
            &req_body_bytes,
            &req,
            use_proxy_pool,
            eff_timeout,
            scope_reason,
        )
        .await;
    }

    let has_custom_host_header = effective_headers.iter().any(|(k, v)| {
        k.trim().eq_ignore_ascii_case("host")
            && !v.trim().is_empty()
            && !v.trim().eq_ignore_ascii_case(&url_host_header)
            && !v.trim().eq_ignore_ascii_case(clean_target_host)
    });
    let force_http1 = req.http1_only || has_custom_host_header;

    // Route through active Upstream Proxy Pool if configured & enabled for this call,
    // with automatic connect-failure failover across up to 3 proxies and credential scrubbing.
    // Smart loopback bypass: when targeting localhost/127.0.0.1/::1 (e.g. local Anvil :8545,
    // Solana test validator :8899, or local dev servers), automatically skip remote non-loopback
    // proxies so local RPC/HTTP workflows never break when an external proxy pool is active.
    let target_is_loopback = is_loopback_url(trimmed_url);
    let mut tried_proxy_ids: Vec<String> = Vec::new();
    let max_attempts = if use_proxy_pool { 3 } else { 1 };
    let mut last_err_resp: Option<RepeaterResponse> = None;

    for attempt in 0..max_attempts {
        let selected_proxy: Option<SelectedProxy> = if use_proxy_pool {
            global_proxy_pool().select_next_excluding_for_target(
                false,
                target_is_loopback,
                &tried_proxy_ids,
            )
        } else {
            None
        };
        if attempt > 0 && selected_proxy.is_none() {
            break;
        }
        if let Some(ref sel) = selected_proxy {
            tried_proxy_ids.push(sel.id.clone());
        }

        let mut pinned_direct_client: Option<reqwest::Client> = None;
        let proxied_client_owned: Option<reqwest::Client> = if let Some(ref sel) = selected_proxy {
            // For non-socks5h proxies, also check local DNS against RoE DENY CIDR / IMDS SSRF rules
            if req.enforce_scope
                && sel.scheme != "socks5h"
                && clean_target_host.parse::<IpAddr>().is_err()
            {
                if let Ok(Ok(addrs)) = tokio::time::timeout(
                    Duration::from_millis(1500),
                    tokio::net::lookup_host((clean_target_host, target_port)),
                )
                .await
                {
                    let ips: Vec<IpAddr> = addrs.map(|s| s.ip()).collect();
                    if !ips.is_empty() {
                        if let Err(deny_reason) = validate_resolved_ips_for_path_against_scope(
                            &ips,
                            Some(target_port),
                            scope_check_path,
                            &req.scope_rules,
                        ) {
                            return err_resp(
                                true,
                                deny_reason,
                                "Request blocked by active RoE Scope Broker (DNS IP & SSRF check)"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
            // Fail-closed + IP-pin upstream proxy hostname DNS resolution against forbidden metadata/link-local IPs
            let mut proxy_pin: Option<(String, Vec<SocketAddr>)> = None;
            let proxy_dns_err: Option<String> = if let Ok(pu) = url::Url::parse(&sel.raw_url) {
                if let (Some(ph), Some(pp)) = (pu.host_str(), pu.port_or_known_default()) {
                    let clean_ph = ph.trim_start_matches('[').trim_end_matches(']');
                    if let Ok(ip) = clean_ph.parse::<IpAddr>() {
                        if is_forbidden_proxy_ip(ip) {
                            Some(format!("proxy IP {ip} is forbidden"))
                        } else {
                            None
                        }
                    } else {
                        match tokio::time::timeout(
                            Duration::from_secs(3),
                            tokio::net::lookup_host((clean_ph, pp)),
                        )
                        .await
                        {
                            Ok(Ok(iter)) => {
                                let resolved_px: Vec<SocketAddr> = iter.collect();
                                if resolved_px.is_empty() {
                                    Some(format!("proxy host '{clean_ph}' returned no DNS addresses (fail-closed)"))
                                } else if let Some(bad) =
                                    resolved_px.iter().find(|a| is_forbidden_proxy_ip(a.ip()))
                                {
                                    Some(format!("proxy host resolved to forbidden IP {}", bad.ip()))
                                } else {
                                    proxy_pin = Some((clean_ph.to_string(), resolved_px));
                                    None
                                }
                            }
                            Ok(Err(e)) => Some(format!(
                                "proxy host DNS lookup failed (fail-closed): {}",
                                sanitize_proxy_error(&e.to_string(), sel)
                            )),
                            Err(_) => Some("proxy host DNS lookup timed out (fail-closed)".to_string()),
                        }
                    }
                } else {
                    Some("invalid upstream proxy host/port".to_string())
                }
            } else {
                Some("invalid upstream proxy URL".to_string())
            };
            if let Some(bad_msg) = proxy_dns_err {
                global_proxy_pool().record_outcome(&sel.id, false, None, Some(bad_msg.clone()));
                last_err_resp = Some(RepeaterResponse {
                    ok: false,
                    blocked_by_scope: true,
                    scope_reason: scope_reason.clone(),
                    status: 0,
                    headers: HashMap::new(),
                    ordered_headers: Vec::new(),
                    body: String::new(),
                    is_binary: false,
                    body_base64: None,
                    duration_ms: 0,
                    size_bytes: 0,
                    error: Some(format!("Upstream proxy '{}' blocked: {bad_msg}", sel.masked_url)),
                    via_proxy: Some(sel.masked_url.clone()),
                });
                continue;
            }
            let (pin_h, pin_a) = match proxy_pin.as_ref() {
                Some((h, a)) => (Some(h.as_str()), a.as_slice()),
                None => (None, &[][..]),
            };
            match get_or_build_pinned_client(
                req.insecure_tls,
                force_http1,
                Some(&sel.raw_url),
                pin_h,
                pin_a,
            ) {
                Ok(c) => Some(c),
                Err(e) => {
                    let clean_e = sanitize_proxy_error(&e.to_string(), sel);
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(clean_e.clone()));
                    last_err_resp = Some(RepeaterResponse {
                        ok: false,
                        blocked_by_scope: false,
                        scope_reason: scope_reason.clone(),
                        status: 0,
                        headers: HashMap::new(),
                        ordered_headers: Vec::new(),
                        body: String::new(),
                        is_binary: false,
                        body_base64: None,
                        duration_ms: 0,
                        size_bytes: 0,
                        error: Some(format!("Upstream proxy '{}' init failed: {clean_e}", sel.masked_url)),
                        via_proxy: Some(sel.masked_url.clone()),
                    });
                    continue;
                }
            }
        } else {
            // Direct request DNS-rebinding & CIDR-DENY guard: resolve once, validate all IPs, and reuse pooled pinned SocketAddr client
            if req.enforce_scope && clean_target_host.parse::<IpAddr>().is_err() {
                let resolved: Vec<SocketAddr> = match tokio::time::timeout(
                    Duration::from_secs(4),
                    tokio::net::lookup_host((clean_target_host, target_port)),
                )
                .await
                {
                    Ok(Ok(iter)) => iter.collect(),
                    Ok(Err(e)) => {
                        return err_resp(
                            true,
                            format!("DNS resolution failed during RoE & SSRF verification: {e}"),
                            "Request failed closed: unable to verify resolved target IP against active RoE & SSRF rules".to_string(),
                        );
                    }
                    Err(_) => {
                        return err_resp(
                            true,
                            "DNS resolution timed out during RoE & SSRF verification".to_string(),
                            "Request failed closed: DNS lookup timed out before RoE & SSRF verification".to_string(),
                        );
                    }
                };
                if resolved.is_empty() {
                    return err_resp(
                        true,
                        format!("DNS returned no addresses for '{clean_target_host}' during RoE & SSRF verification"),
                        "Request failed closed: empty DNS result during RoE & SSRF verification".to_string(),
                    );
                }
                let ips: Vec<IpAddr> = resolved.iter().map(|s| s.ip()).collect();
                if let Err(deny_reason) = validate_resolved_ips_for_path_against_scope(
                    &ips,
                    Some(target_port),
                    scope_check_path,
                    &req.scope_rules,
                ) {
                    return err_resp(
                        true,
                        deny_reason,
                        "Request blocked by active RoE Scope Broker (DNS IP & SSRF check)".to_string(),
                    );
                }
                match get_or_build_pinned_client(
                    req.insecure_tls,
                    force_http1,
                    None,
                    Some(clean_target_host),
                    &resolved,
                ) {
                    Ok(c) => {
                        pinned_direct_client = Some(c);
                    }
                    Err(e) => {
                        return err_resp(
                            true,
                            format!("Pinned DNS client build failed: {e}"),
                            "Request failed closed: could not pin verified target IP".to_string(),
                        );
                    }
                }
            } else if force_http1 {
                if let Ok(c) = get_or_build_pinned_client(req.insecure_tls, true, None, None, &[]) {
                    pinned_direct_client = Some(c);
                }
            }
            None
        };

        let client: &reqwest::Client = match proxied_client_owned.as_ref().or(pinned_direct_client.as_ref()) {
            Some(c) => c,
            None => match shared_repeater_client(req.insecure_tls) {
                Ok(c) => c,
                Err(e) => return err_resp(false, "Client init failed".to_string(), e),
            },
        };

        let mut builder = client.request(method.clone(), trimmed_url).timeout(eff_timeout);
        for (k, v) in &effective_headers {
            if !k.trim().is_empty() && !is_stripped_repeater_header(k) {
                builder = builder.header(k.trim(), v.trim());
            }
        }
        if !req_body_bytes.is_empty() {
            builder = builder.body(req_body_bytes.clone());
        }

        let via_proxy = selected_proxy.as_ref().map(|s| s.masked_url.clone());
        let started = Instant::now();
        match builder.send().await {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let mut headers: HashMap<String, String> = HashMap::new();
                let mut ordered_headers: Vec<(String, String)> = Vec::new();
                let mut content_type_low = String::new();
                for (k, v) in resp.headers() {
                    let key = k.to_string();
                    let val = String::from_utf8_lossy(v.as_bytes()).into_owned();
                    if k.as_str().eq_ignore_ascii_case("content-type") {
                        content_type_low = val.to_ascii_lowercase();
                    }
                    if ordered_headers.len() < 128 {
                        ordered_headers.push((key.clone(), val.clone()));
                    }
                    headers
                        .entry(key)
                        .and_modify(|existing| {
                            let sep = if k.as_str().eq_ignore_ascii_case("set-cookie") {
                                "\n"
                            } else {
                                ", "
                            };
                            existing.push_str(sep);
                            existing.push_str(&val);
                        })
                        .or_insert(val);
                }
                let mut buf = Vec::new();
                let mut truncated = false;
                let mut stream_err: Option<String> = None;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            let remaining = MAX_REPEATER_RESP_BYTES.saturating_sub(buf.len());
                            if remaining == 0 {
                                truncated = true;
                                break;
                            }
                            if chunk.len() > remaining {
                                buf.extend_from_slice(&chunk[..remaining]);
                                truncated = true;
                                break;
                            }
                            buf.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let raw_e = e.to_string();
                            stream_err = Some(match selected_proxy.as_ref() {
                                Some(sel) => sanitize_proxy_error(&raw_e, sel),
                                None => raw_e,
                            });
                            break;
                        }
                    }
                }
                let size_bytes = buf.len();
                let binary_ct = content_type_low.starts_with("image/")
                    || content_type_low.starts_with("audio/")
                    || content_type_low.starts_with("video/")
                    || content_type_low.starts_with("font/")
                    || content_type_low.starts_with("application/octet-stream")
                    || content_type_low.starts_with("application/pdf")
                    || content_type_low.starts_with("application/wasm")
                    || content_type_low.starts_with("application/zip")
                    || content_type_low.starts_with("application/gzip");
                let is_binary = !buf.is_empty() && (binary_ct || std::str::from_utf8(&buf).is_err() || buf.contains(&0));
                let body_base64 = if is_binary {
                    use base64::Engine;
                    let cap = buf.len().min(2 * 1024 * 1024);
                    Some(base64::engine::general_purpose::STANDARD.encode(&buf[..cap]))
                } else {
                    None
                };
                let mut body = if is_binary {
                    let hex_preview: String = buf
                        .iter()
                        .take(96)
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!(
                        "[binary response: {size_bytes} bytes, content-type: {}]\nHex preview (first {} bytes): {hex_preview}",
                        if content_type_low.is_empty() { "unknown" } else { &content_type_low },
                        buf.len().min(96)
                    )
                } else {
                    String::from_utf8_lossy(&buf).into_owned()
                };
                if truncated {
                    body.push_str("\n\n[abliterated.tools: response body truncated at 4 MiB limit]");
                }
                if let Some(ref err_msg) = stream_err {
                    body.push_str(&format!("\n\n[abliterated.tools: upstream stream error: {err_msg}]"));
                }
                let duration_ms = started.elapsed().as_millis() as u64;
                if let Some(ref sel) = selected_proxy {
                    global_proxy_pool().record_outcome(
                        &sel.id,
                        stream_err.is_none(),
                        Some(duration_ms),
                        stream_err.clone(),
                    );
                }
                return RepeaterResponse {
                    ok: stream_err.is_none(),
                    blocked_by_scope: false,
                    scope_reason,
                    status,
                    headers,
                    ordered_headers,
                    body,
                    is_binary,
                    body_base64,
                    duration_ms,
                    size_bytes,
                    error: stream_err,
                    via_proxy,
                };
            }
            Err(e) => {
                let raw_err = e.to_string();
                let err_msg = match selected_proxy.as_ref() {
                    Some(sel) => sanitize_proxy_error(&raw_err, sel),
                    None => raw_err,
                };
                if let Some(ref sel) = selected_proxy {
                    global_proxy_pool().record_outcome(&sel.id, false, None, Some(err_msg.clone()));
                }
                let can_failover = selected_proxy.is_some() && (e.is_connect() || e.is_timeout());
                last_err_resp = Some(RepeaterResponse {
                    ok: false,
                    blocked_by_scope: false,
                    scope_reason: scope_reason.clone(),
                    status: 0,
                    headers: HashMap::new(),
                    ordered_headers: Vec::new(),
                    body: String::new(),
                    is_binary: false,
                    body_base64: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                    size_bytes: 0,
                    error: Some(err_msg),
                    via_proxy,
                });
                if !can_failover {
                    break;
                }
            }
        }
    }

    last_err_resp.unwrap_or_else(|| err_resp(false, scope_reason, "HTTP request failed".into()))
}

fn extract_raw_request_target(raw_url: &str) -> Result<String, String> {
    // Require an exact ASCII http:// or https:// prefix rather than `split_once("://")` so
    // WHATWG single-slash (`https:/host?x=://...`) or extra-slash (`https:///host/path`) URLs
    // can never desync authority/path between `url::Url` RoE checks and the raw HTTP/1.1 wire target.
    let after_scheme = if raw_url
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
    {
        &raw_url[8..]
    } else if raw_url
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
    {
        &raw_url[7..]
    } else {
        return Err("Raw-wire URL must begin with http:// or https://".to_string());
    };
    let no_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    if no_frag.is_empty() || no_frag.starts_with(['/', '?', '\\']) {
        return Err("Raw-wire URL authority cannot be empty or start with extra delimiters".to_string());
    }
    // Find the EARLIEST delimiter among '/', '?', and '\\' so `https://host?x=/admin` resolves to `/?x=/admin`
    // and `https://host\public/admin` fails closed (preventing WHATWG '\' vs raw-wire '/' RoE desync).
    let target: String = match no_frag.find(['/', '?', '\\']) {
        Some(idx) if no_frag.as_bytes()[idx] == b'\\' => {
            return Err("Raw-wire URL authority cannot contain '\\' delimiter".to_string());
        }
        Some(idx) if no_frag.as_bytes()[idx] == b'?' => format!("/{}", &no_frag[idx..]),
        Some(idx) => no_frag[idx..].to_string(),
        None => "/".to_string(),
    };
    if target.split('?').next().unwrap_or(&target).contains('\\') {
        return Err("Raw request target path cannot contain '\\' delimiter".to_string());
    }
    if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Raw request target contains whitespace or control bytes".to_string());
    }
    Ok(target)
}

fn is_rfc9110_tchar(b: u8) -> bool {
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

/// Scans `buf` past any interim `1xx` response header blocks (except `101 Switching Protocols`)
/// and returns `(block_start, hdr_end, status, is_chunked, content_length)` for the final response header block.
fn find_final_raw_header_block(buf: &[u8]) -> Option<(usize, usize, u16, bool, Option<usize>)> {
    let mut cursor = 0usize;
    for _ in 0..8 {
        let rel = buf.get(cursor..)?.windows(4).position(|w| w == b"\r\n\r\n")?;
        let hdr_end = cursor + rel;
        let head = String::from_utf8_lossy(&buf[cursor..hdr_end]);
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if (100..=199).contains(&status) && status != 101 {
            cursor = hdr_end + 4;
            continue;
        }
        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kt = k.trim();
                let vt = v.trim();
                if kt.eq_ignore_ascii_case("transfer-encoding")
                    && vt.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if kt.eq_ignore_ascii_case("content-length") {
                    if let Ok(n) = vt.parse::<usize>() {
                        content_length = Some(n);
                    }
                }
            }
        }
        return Some((cursor, hdr_end, status, is_chunked, content_length));
    }
    None
}

fn has_complete_chunked_body(raw: &[u8]) -> bool {
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(rel_crlf) = raw[cursor..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let size_line = String::from_utf8_lossy(&raw[cursor..cursor + rel_crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            return false;
        };
        cursor += rel_crlf + 2;
        if chunk_len == 0 {
            // Terminal chunk followed by empty trailer (`\r\n`) or trailer lines ending in `\r\n\r\n`.
            let rem = &raw[cursor..];
            return rem.starts_with(b"\r\n") || rem.windows(4).any(|w| w == b"\r\n\r\n");
        }
        let Some(next) = cursor.checked_add(chunk_len).and_then(|v| v.checked_add(2)) else {
            return false;
        };
        if next > raw.len() {
            return false;
        }
        if &raw[cursor + chunk_len..next] != b"\r\n" {
            return false;
        }
        cursor = next;
    }
    false
}

fn decode_chunked_bytes(raw: &[u8], max_out: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut truncated = false;
    while cursor < raw.len() {
        let Some(rel_crlf) = raw[cursor..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[cursor..cursor + rel_crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        cursor += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let avail = raw.len().saturating_sub(cursor);
        let take = chunk_len.min(avail);
        let rem = max_out.saturating_sub(out.len());
        if take > rem {
            out.extend_from_slice(&raw[cursor..cursor + rem]);
            truncated = true;
            break;
        }
        out.extend_from_slice(&raw[cursor..cursor + take]);
        cursor += take;
        if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        } else {
            break;
        }
    }
    (out, truncated)
}

async fn run_raw_wire_io<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    raw_request: &[u8],
    eff_timeout: Duration,
    is_head: bool,
) -> Result<(u16, HashMap<String, String>, Vec<(String, String)>, Vec<u8>, bool), String> {
    tokio::time::timeout(eff_timeout, stream.write_all(raw_request))
        .await
        .map_err(|_| "Raw-wire HTTP write timed out".to_string())?
        .map_err(|e| format!("Raw-wire HTTP write error: {e}"))?;
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.flush()).await;

    let deadline = tokio::time::Instant::now() + eff_timeout;
    let mut raw_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut truncated = false;
    let mut mid_stream_err: Option<String> = None;
    let cap = MAX_REPEATER_RESP_BYTES + 65_536;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            if raw_buf.is_empty() {
                return Err("Raw-wire HTTP response timed out".to_string());
            }
            mid_stream_err = Some("Raw-wire HTTP response timed out mid-stream".to_string());
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let space = cap.saturating_sub(raw_buf.len());
                if space == 0 {
                    truncated = true;
                    break;
                }
                let take = n.min(space);
                raw_buf.extend_from_slice(&tmp[..take]);
                if take < n {
                    truncated = true;
                    break;
                }
                if let Some((_, hdr_end, status, is_chunked, content_length)) =
                    find_final_raw_header_block(&raw_buf)
                {
                    let body_slice = &raw_buf[hdr_end + 4..];
                    if is_head || (100..=199).contains(&status) || status == 204 || status == 304 {
                        break;
                    }
                    if is_chunked {
                        if has_complete_chunked_body(body_slice) {
                            break;
                        }
                    } else if let Some(cl) = content_length {
                        if body_slice.len() >= cl {
                            break;
                        }
                    }
                }
            }
            Ok(Err(e)) => {
                if raw_buf.is_empty() {
                    return Err(format!("Raw-wire HTTP read error: {e}"));
                }
                mid_stream_err = Some(format!("Raw-wire HTTP read error mid-stream: {e}"));
                break;
            }
            Err(_) => {
                if raw_buf.is_empty() {
                    return Err("Raw-wire HTTP response timed out".to_string());
                }
                mid_stream_err = Some("Raw-wire HTTP response timed out mid-stream".to_string());
                break;
            }
        }
    }

    let Some((block_start, hdr_end, _, _, parsed_cl)) = find_final_raw_header_block(&raw_buf) else {
        if let Some(err) = mid_stream_err {
            return Err(err);
        }
        return Err("Malformed raw-wire HTTP response (missing CRLF header terminator)".to_string());
    };
    let head = String::from_utf8_lossy(&raw_buf[block_start..hdr_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Malformed HTTP status line: '{status_line}'"))?;
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut ordered_headers: Vec<(String, String)> = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            if ordered_headers.len() < 128 {
                ordered_headers.push((key.clone(), val.clone()));
            }
            let lower_key = key.to_ascii_lowercase();
            headers
                .entry(lower_key)
                .and_modify(|existing| {
                    let sep = if key.eq_ignore_ascii_case("set-cookie") {
                        "\n"
                    } else {
                        ", "
                    };
                    existing.push_str(sep);
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }
    let raw_body_slice = &raw_buf[hdr_end + 4..];
    let no_body_response = is_head || (100..=199).contains(&status) || status == 204 || status == 304;
    if let Some(err) = mid_stream_err {
        if !no_body_response && !truncated {
            let body_complete = if is_chunked {
                has_complete_chunked_body(raw_body_slice)
            } else if let Some(cl) = parsed_cl {
                raw_body_slice.len() >= cl
            } else {
                // Without Content-Length or chunked framing, clean TCP EOF is required.
                false
            };
            if !body_complete {
                return Err(err);
            }
        }
    }
    let body_slice = if !is_chunked {
        if let Some(cl) = parsed_cl {
            &raw_body_slice[..raw_body_slice.len().min(cl)]
        } else {
            raw_body_slice
        }
    } else {
        raw_body_slice
    };
    let (mut body_buf, chunk_trunc) = if is_head || (100..=199).contains(&status) || status == 204 || status == 304 {
        (Vec::new(), false)
    } else if is_chunked {
        decode_chunked_bytes(body_slice, MAX_REPEATER_RESP_BYTES)
    } else if body_slice.len() > MAX_REPEATER_RESP_BYTES {
        (body_slice[..MAX_REPEATER_RESP_BYTES].to_vec(), true)
    } else {
        (body_slice.to_vec(), false)
    };
    if body_buf.len() > MAX_REPEATER_RESP_BYTES {
        body_buf.truncate(MAX_REPEATER_RESP_BYTES);
        truncated = true;
    }
    Ok((status, headers, ordered_headers, body_buf, truncated || chunk_trunc))
}

#[allow(clippy::too_many_arguments)]
async fn send_raw_wire_http1(
    method_norm: &str,
    trimmed_url: &str,
    parsed_url: &url::Url,
    clean_target_host: &str,
    target_port: u16,
    url_host_header: &str,
    effective_headers: &[(String, String)],
    req_body_bytes: &[u8],
    req: &RepeaterRequest,
    use_proxy_pool: bool,
    eff_timeout: Duration,
    scope_reason: String,
) -> RepeaterResponse {
    let err_resp = |blocked_by_scope: bool, sr: String, error: String| RepeaterResponse {
        ok: false,
        blocked_by_scope,
        scope_reason: sr,
        status: 0,
        headers: HashMap::new(),
        ordered_headers: Vec::new(),
        body: String::new(),
        is_binary: false,
        body_base64: None,
        duration_ms: 0,
        size_bytes: 0,
        error: Some(error),
        via_proxy: None,
    };

    let raw_target = match extract_raw_request_target(trimmed_url) {
        Ok(t) => t,
        Err(e) => return err_resp(false, scope_reason, e),
    };

    // Build raw HTTP/1.1 wire bytes preserving exact casing, duplicates, custom Host, and un-normalized target
    let mut raw_req = Vec::with_capacity(512 + req_body_bytes.len());
    raw_req.extend_from_slice(format!("{method_norm} {raw_target} HTTP/1.1\r\n").as_bytes());
    let has_explicit_host = effective_headers
        .iter()
        .any(|(k, _)| k.trim().eq_ignore_ascii_case("host"));
    if !has_explicit_host {
        raw_req.extend_from_slice(format!("Host: {url_host_header}\r\n").as_bytes());
    }
    let mut has_user_agent = false;
    for (k, v) in effective_headers {
        let kt = k.trim();
        if kt.is_empty() {
            continue;
        }
        // Strictly validate RFC 9110 tchar tokens to prevent ':' or whitespace header injection
        // (e.g. "Transfer-Encoding: chunked" smuggling past hop-by-hop filters).
        if !kt.bytes().all(is_rfc9110_tchar) {
            return err_resp(
                false,
                scope_reason,
                format!("Invalid HTTP header name '{kt}' (must contain only RFC 9110 token characters)"),
            );
        }
        if kt.eq_ignore_ascii_case("connection")
            || kt.eq_ignore_ascii_case("content-length")
            || kt.eq_ignore_ascii_case("transfer-encoding")
            || kt.eq_ignore_ascii_case("keep-alive")
            || kt.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        if kt.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        }
        let vt: String = v.trim().chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect();
        raw_req.extend_from_slice(format!("{kt}: {vt}\r\n").as_bytes());
    }
    if !has_user_agent {
        raw_req.extend_from_slice(b"User-Agent: abliterated.tools/raw-wire\r\n");
    }
    if !req_body_bytes.is_empty()
        || matches!(method_norm, "POST" | "PUT" | "PATCH")
    {
        raw_req.extend_from_slice(format!("Content-Length: {}\r\n", req_body_bytes.len()).as_bytes());
    }
    raw_req.extend_from_slice(b"Connection: close\r\n\r\n");
    raw_req.extend_from_slice(req_body_bytes);

    let authority = if clean_target_host.contains(':') {
        format!("[{clean_target_host}]:{target_port}")
    } else {
        format!("{clean_target_host}:{target_port}")
    };
    let is_https = parsed_url.scheme() == "https";
    let is_head = method_norm == "HEAD";
    let started = Instant::now();

    let scope_rules_for_connect: Vec<ScopeRule> = if req.enforce_scope {
        req.scope_rules.clone()
    } else {
        Vec::new()
    };

    let raw_target_path = raw_target
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(&raw_target);
    let mut used_via_proxy: Option<String> = None;
    let io_res = if use_proxy_pool {
        match connect_tcp_via_optional_pool_with_options(
            &authority,
            0,
            &scope_rules_for_connect,
            req.enforce_scope,
            raw_target_path,
            req.insecure_tls,
        )
        .await
        {
            Ok((mut tunnel, via_label)) => {
                used_via_proxy = via_label;
                if is_https {
                    match build_upstream_tls_connector(req.insecure_tls).and_then(|c| {
                        rustls_pki_types::ServerName::try_from(clean_target_host.to_string())
                            .map(|sn| (c, sn))
                            .map_err(|_| format!("Invalid TLS SNI '{clean_target_host}'"))
                    }) {
                        Ok((connector, sn)) => match tokio::time::timeout(
                            eff_timeout,
                            connector.connect(sn, tunnel),
                        )
                        .await
                        {
                            Ok(Ok(mut tls)) => run_raw_wire_io(&mut tls, &raw_req, eff_timeout, is_head).await,
                            Ok(Err(e)) => Err(format!("Raw-wire TLS error: {e}")),
                            Err(_) => Err("Raw-wire TLS handshake timed out".to_string()),
                        },
                        Err(e) => Err(e),
                    }
                } else {
                    run_raw_wire_io(&mut tunnel, &raw_req, eff_timeout, is_head).await
                }
            }
            Err(e) => Err(e),
        }
    } else {
        // Direct DNS-pinned connection with full RoE/SSRF verification
        let addrs: Vec<SocketAddr> = if let Ok(ip) = clean_target_host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, target_port)]
        } else {
            match tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((clean_target_host, target_port)),
            )
            .await
            {
                Ok(Ok(iter)) => iter.collect(),
                Ok(Err(e)) => {
                    return err_resp(
                        req.enforce_scope,
                        scope_reason,
                        format!("Raw-wire DNS lookup failed: {e}"),
                    );
                }
                Err(_) => {
                    return err_resp(
                        req.enforce_scope,
                        scope_reason,
                        "Raw-wire DNS lookup timed out".to_string(),
                    );
                }
            }
        };
        if addrs.is_empty() {
            return err_resp(
                req.enforce_scope,
                scope_reason,
                format!("DNS returned no addresses for '{clean_target_host}'"),
            );
        }
        if req.enforce_scope {
            let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
            if let Err(deny_reason) = validate_resolved_ips_for_path_against_scope(
                &ips,
                Some(target_port),
                raw_target_path,
                &req.scope_rules,
            ) {
                return err_resp(
                    true,
                    deny_reason,
                    "Request blocked by active RoE Scope Broker (DNS IP & SSRF check)".to_string(),
                );
            }
        }
        let mut connected: Option<TcpStream> = None;
        let mut last_conn_err = "TCP connect failed".to_string();
        for addr in addrs.into_iter().take(6) {
            match tokio::time::timeout(eff_timeout.min(Duration::from_secs(8)), TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    connected = Some(s);
                    break;
                }
                Ok(Err(e)) => last_conn_err = format!("TCP connect failed: {e}"),
                Err(_) => last_conn_err = "TCP connect timed out".to_string(),
            }
        }
        match connected {
            Some(mut tcp) => {
                if is_https {
                    match build_upstream_tls_connector(req.insecure_tls).and_then(|c| {
                        rustls_pki_types::ServerName::try_from(clean_target_host.to_string())
                            .map(|sn| (c, sn))
                            .map_err(|_| format!("Invalid TLS SNI '{clean_target_host}'"))
                    }) {
                        Ok((connector, sn)) => match tokio::time::timeout(
                            eff_timeout,
                            connector.connect(sn, tcp),
                        )
                        .await
                        {
                            Ok(Ok(mut tls)) => run_raw_wire_io(&mut tls, &raw_req, eff_timeout, is_head).await,
                            Ok(Err(e)) => Err(format!("Raw-wire TLS error: {e}")),
                            Err(_) => Err("Raw-wire TLS handshake timed out".to_string()),
                        },
                        Err(e) => Err(e),
                    }
                } else {
                    run_raw_wire_io(&mut tcp, &raw_req, eff_timeout, is_head).await
                }
            }
            None => Err(last_conn_err),
        }
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    match io_res {
        Ok((status, headers, ordered_headers, buf, truncated)) => {
            let content_type_low = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.to_ascii_lowercase())
                .unwrap_or_default();
            let size_bytes = buf.len();
            let binary_ct = content_type_low.starts_with("image/")
                || content_type_low.starts_with("audio/")
                || content_type_low.starts_with("video/")
                || content_type_low.starts_with("font/")
                || content_type_low.starts_with("application/octet-stream")
                || content_type_low.starts_with("application/pdf")
                || content_type_low.starts_with("application/wasm")
                || content_type_low.starts_with("application/zip")
                || content_type_low.starts_with("application/gzip");
            let is_binary = !buf.is_empty() && (binary_ct || std::str::from_utf8(&buf).is_err() || buf.contains(&0));
            let body_base64 = if is_binary {
                let cap = buf.len().min(2 * 1024 * 1024);
                Some(base64::engine::general_purpose::STANDARD.encode(&buf[..cap]))
            } else {
                None
            };
            let mut body = if is_binary {
                let hex_preview: String = buf
                    .iter()
                    .take(96)
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "[binary response: {size_bytes} bytes, content-type: {}]\nHex preview (first {} bytes): {hex_preview}",
                    if content_type_low.is_empty() { "unknown" } else { &content_type_low },
                    buf.len().min(96)
                )
            } else {
                String::from_utf8_lossy(&buf).into_owned()
            };
            if truncated {
                body.push_str("\n\n[abliterated.tools: response body truncated at 4 MiB limit]");
            }
            RepeaterResponse {
                ok: true,
                blocked_by_scope: false,
                scope_reason,
                status,
                headers,
                ordered_headers,
                body,
                is_binary,
                body_base64,
                duration_ms,
                size_bytes,
                error: None,
                via_proxy: used_via_proxy,
            }
        }
        Err(e) => {
            let is_scope_block = req.enforce_scope
                && (e.contains("RoE")
                    || e.contains("SSRF")
                    || e.contains("metadata")
                    || e.contains("DENY"));
            err_resp(
                is_scope_block,
                if is_scope_block { e.clone() } else { scope_reason },
                e,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn repeater_validates_scheme_caps_body_and_batch_payloads() {
        let bad_scheme = send_repeater_request(RepeaterRequest {
            method: "GET".into(),
            url: "file:///etc/passwd".into(),
            enforce_scope: false,
            mandatory_scope_attestation: true,
            ..Default::default()
        })
        .await;
        assert!(!bad_scheme.ok);
        assert!(bad_scheme.error.unwrap_or_default().contains("http:// or https://"));

        let huge_body = send_repeater_request(RepeaterRequest {
            method: "POST".into(),
            url: "https://example.invalid/api".into(),
            body: Some("a".repeat(MAX_REPEATER_REQ_BYTES + 1)),
            enforce_scope: false,
            mandatory_scope_attestation: true,
            ..Default::default()
        })
        .await;
        assert!(!huge_body.ok);
        assert!(huge_body.error.unwrap_or_default().contains("4 MiB"));

        let oversized_batch = run_repeater_batch(BatchTestRequest {
            method: "GET".into(),
            url_template: "https://example.invalid/§FUZZ§".into(),
            headers: HashMap::new(),
            body_template: None,
            payloads: vec!["p".repeat(MAX_BATCH_PAYLOAD_BYTES + 1)],
            enforce_scope: true,
            scope_rules: Vec::new(),
            mandatory_scope_attestation: true,
            insecure_tls: false,
            timeout_secs: None,
            use_proxy_pool: None,
            ..Default::default()
        })
        .await;
        assert_eq!(oversized_batch.len(), 1);
        assert!(oversized_batch[0].error.as_deref().unwrap_or("").contains("64 KiB"));

        // Pre-allocation marker expansion blocks amplification DoS in URL, headers, and body
        let url_bomb = run_repeater_batch(BatchTestRequest {
            method: "GET".into(),
            url_template: format!("https://example.invalid/{}", "§FUZZ§".repeat(20)),
            headers: HashMap::new(),
            body_template: None,
            payloads: vec!["x".repeat(4_096)],
            enforce_scope: true,
            scope_rules: Vec::new(),
            mandatory_scope_attestation: true,
            insecure_tls: false,
            timeout_secs: None,
            use_proxy_pool: None,
            ..Default::default()
        })
        .await;
        assert_eq!(url_bomb.len(), 1);
        assert!(url_bomb[0].error.as_deref().unwrap_or("").contains("64 KiB"));

        let mut hdr_bomb_headers = HashMap::new();
        hdr_bomb_headers.insert("X-Test".into(), "§FUZZ§".repeat(20));
        let hdr_bomb = run_repeater_batch(BatchTestRequest {
            method: "GET".into(),
            url_template: "https://example.invalid/".into(),
            headers: hdr_bomb_headers,
            body_template: None,
            payloads: vec!["h".repeat(4_096)],
            enforce_scope: true,
            scope_rules: Vec::new(),
            mandatory_scope_attestation: true,
            insecure_tls: false,
            timeout_secs: None,
            use_proxy_pool: None,
            ..Default::default()
        })
        .await;
        assert_eq!(hdr_bomb.len(), 1);
        assert!(hdr_bomb[0].error.as_deref().unwrap_or("").contains("64 KiB"));

        let body_bomb = run_repeater_batch(BatchTestRequest {
            method: "POST".into(),
            url_template: "https://example.invalid/".into(),
            headers: HashMap::new(),
            body_template: Some("§FUZZ§".repeat(100)),
            payloads: vec!["b".repeat(MAX_BATCH_PAYLOAD_BYTES)],
            enforce_scope: true,
            scope_rules: Vec::new(),
            mandatory_scope_attestation: true,
            insecure_tls: false,
            timeout_secs: None,
            use_proxy_pool: None,
            ..Default::default()
        })
        .await;
        assert_eq!(body_bomb.len(), 1);
        assert!(body_bomb[0].error.as_deref().unwrap_or("").contains("4 MiB"));

        // Normal/scope-blocked batch rows cap echoed payload (120 chars) and url (256 chars)
        let scope_echo = run_repeater_batch(BatchTestRequest {
            method: "GET".into(),
            url_template: "https://example.invalid/item/§FUZZ§".into(),
            headers: HashMap::new(),
            body_template: None,
            payloads: vec!["q".repeat(512)],
            enforce_scope: true,
            scope_rules: Vec::new(),
            mandatory_scope_attestation: true,
            insecure_tls: false,
            timeout_secs: None,
            use_proxy_pool: None,
            ..Default::default()
        })
        .await;
        assert_eq!(scope_echo.len(), 1);
        assert!(scope_echo[0].blocked_by_scope);
        assert_eq!(scope_echo[0].payload.chars().count(), 120);
        assert_eq!(scope_echo[0].url.chars().count(), 256);

        // Isolated BatchCancelToken cancels only its own batch without affecting a fresh sibling token
        let cancelled_tok = BatchCancelToken::new();
        cancelled_tok.cancel();
        let cancelled_rows = run_repeater_batch_with_control(
            BatchTestRequest {
                method: "GET".into(),
                url_template: "https://example.invalid/§FUZZ§".into(),
                headers: HashMap::new(),
                body_template: None,
                payloads: vec!["one".into(), "two".into()],
                enforce_scope: true,
                scope_rules: Vec::new(),
                mandatory_scope_attestation: true,
                insecure_tls: false,
                timeout_secs: None,
                use_proxy_pool: None,
                ..Default::default()
            },
            Some(cancelled_tok),
            None,
        )
        .await;
        assert_eq!(cancelled_rows.len(), 1);
        assert_eq!(cancelled_rows[0].payload, "(cancelled)");

        let sibling_tok = BatchCancelToken::new();
        assert!(!sibling_tok.is_cancelled());
    }

    #[tokio::test]
    async fn raw_wire_mode_preserves_dot_segments_custom_host_and_duplicate_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await {
                    *captured_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    .await;
            }
        });

        let resp = send_repeater_request_with_pool(
            RepeaterRequest {
                method: "GET".into(),
                url: format!("http://127.0.0.1:{port}/api/../../secret?a=1"),
                ordered_headers: vec![
                    ("Host".into(), "internal.admin.local".into()),
                    ("X-Custom-Dup".into(), "first".into()),
                    ("X-Custom-Dup".into(), "second".into()),
                ],
                enforce_scope: false,
                preserve_raw_path: true,
                ..Default::default()
            },
            false,
        )
        .await;
        let _ = srv.await;
        assert!(resp.ok, "raw wire error: {:?}", resp.error);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "OK");
        let wire = captured.lock().unwrap().clone();
        assert!(wire.starts_with("GET /api/../../secret?a=1 HTTP/1.1\r\n"), "wire was: {wire}");
        assert!(wire.contains("Host: internal.admin.local\r\n"), "wire was: {wire}");
        assert!(wire.contains("X-Custom-Dup: first\r\n"), "wire was: {wire}");
        assert!(wire.contains("X-Custom-Dup: second\r\n"), "wire was: {wire}");
    }

    #[tokio::test]
    async fn raw_wire_hardens_null_ordered_headers_query_slash_100_continue_and_colon_headers() {
        // C1: explicit null orderedHeaders from JSON IPC must deserialize cleanly as empty vec
        let parsed: RepeaterRequest = serde_json::from_str(
            r#"{"method":"GET","url":"https://example.com","headers":null,"orderedHeaders":null,"enforceScope":true}"#,
        )
        .expect("null orderedHeaders/headers must deserialize cleanly");
        assert!(parsed.ordered_headers.is_empty());
        assert!(parsed.headers.is_empty());

        // C3: '?' or '\' before '/' in authority must not let query/backslash bypass RoE path DENY
        assert_eq!(
            extract_raw_request_target("https://api.target.com?x=/admin/delete").unwrap(),
            "/?x=/admin/delete"
        );
        assert!(
            extract_raw_request_target(r"https://api.target.com\public/admin").is_err(),
            "backslash before '/' in authority must fail closed"
        );
        assert!(
            extract_raw_request_target("https:/api.target.com/public?x=://x/admin/delete").is_err(),
            "single-slash scheme with embedded '://' in query must fail closed"
        );
        assert!(
            extract_raw_request_target("https:///api.target.com/public").is_err(),
            "triple-slash scheme authority must fail closed"
        );
        assert!(
            extract_raw_request_target(r"https://api.target.com/admin/a\../../delete").is_err(),
            "backslash inside raw-wire path before '?' must fail closed"
        );

        // M2: 100 Continue + keep-alive server (does not close socket) returns immediately on Content-Length
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nDONE")
                    .await;
                let _ = sock.flush().await;
                // Keep socket open briefly to prove client stops at Content-Length rather than waiting for EOF
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });
        let started = Instant::now();
        let resp = send_repeater_request_with_pool(
            RepeaterRequest {
                method: "GET".into(),
                url: format!("http://127.0.0.1:{port}/check"),
                enforce_scope: false,
                preserve_raw_path: true,
                timeout_secs: Some(10),
                ..Default::default()
            },
            false,
        )
        .await;
        assert!(resp.ok, "raw wire 100-continue error: {:?}", resp.error);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "DONE");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "keep-alive response should finish immediately on Content-Length, took {:?}",
            started.elapsed()
        );
        srv.abort();

        // M2: header name containing ':' must be rejected fail-closed
        let bad = send_repeater_request_with_pool(
            RepeaterRequest {
                method: "GET".into(),
                url: format!("http://127.0.0.1:{port}/check"),
                ordered_headers: vec![("Transfer-Encoding: chunked".into(), "1".into())],
                enforce_scope: false,
                preserve_raw_path: true,
                ..Default::default()
            },
            false,
        )
        .await;
        assert!(!bad.ok);
        assert!(
            bad.error.as_deref().unwrap_or("").contains("Invalid HTTP header name"),
            "expected RFC 9110 header name rejection, got: {:?}",
            bad.error
        );
    }
}
