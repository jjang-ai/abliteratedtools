// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::proxy_pool::{
    global_proxy_pool, is_forbidden_proxy_ip, is_loopback_url, sanitize_proxy_error, SelectedProxy,
};
use crate::scope::{evaluate_scope_with_policy, validate_resolved_ips_against_scope, ScopeRule};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeaterRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
    pub enforce_scope: bool,
    pub scope_rules: Vec<ScopeRule>,
    #[serde(default)]
    pub mandatory_scope_attestation: bool,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
            r = send_repeater_request_with_pool(RepeaterRequest {
                method: req.method.clone(),
                url: url.clone(),
                headers,
                body,
                enforce_scope: req.enforce_scope,
                scope_rules: req.scope_rules.clone(),
                mandatory_scope_attestation: req.mandatory_scope_attestation,
                insecure_tls: req.insecure_tls,
                timeout_secs: req.timeout_secs,
            }, use_pool) => Some(r),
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
            req.headers.retain(|k, _| {
                !k.eq_ignore_ascii_case("authorization")
                    && !k.eq_ignore_ascii_case("proxy-authorization")
                    && !k.eq_ignore_ascii_case("cookie")
                    && !k.eq_ignore_ascii_case("x-api-key")
                    && !k.eq_ignore_ascii_case("x-auth-token")
                    && !k.eq_ignore_ascii_case("x-csrf-token")
                    && !k.eq_ignore_ascii_case("x-xsrf-token")
                    && !k.eq_ignore_ascii_case("host")
            });
        }
        if matches!(resp.status, 301..=303) && !req.method.eq_ignore_ascii_case("HEAD") {
            req.method = "GET".to_string();
            req.body = None;
            req.headers.retain(|k, _| {
                !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
            });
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
    if req.headers.len() > MAX_REPEATER_HEADERS
        || req
            .headers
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
    match url::Url::parse(trimmed_url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {}
        _ => {
            return err_resp(
                false,
                "Invalid HTTP/HTTPS target URL".to_string(),
                "Target URL must use http:// or https:// with a valid host".to_string(),
            );
        }
    }

    if req.body.as_ref().is_some_and(|b| b.len() > MAX_REPEATER_REQ_BYTES) {
        return err_resp(
            false,
            "Request body exceeds 4 MiB safety limit".to_string(),
            "Request body exceeds 4 MiB safety limit".to_string(),
        );
    }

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

        let eff_timeout = Duration::from_secs(req.timeout_secs.unwrap_or(20).clamp(1, 90));
        let mut pinned_direct_client: Option<reqwest::Client> = None;
        let proxied_client_owned: Option<reqwest::Client> = if let Some(ref sel) = selected_proxy {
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
            match reqwest::Proxy::all(&sel.raw_url).and_then(|px| {
                let mut cb = reqwest::Client::builder()
                    .proxy(px)
                    .danger_accept_invalid_certs(req.insecure_tls)
                    .timeout(eff_timeout)
                    .redirect(reqwest::redirect::Policy::none());
                if let Some((ref host_pin, ref addrs_pin)) = proxy_pin {
                    cb = cb.resolve_to_addrs(host_pin, addrs_pin);
                }
                cb.build()
            }) {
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
            // Direct request DNS-rebinding & CIDR-DENY guard: resolve once, validate all IPs, and pin SocketAddr
            if req.enforce_scope {
                if let Ok(parsed_target) = url::Url::parse(trimmed_url) {
                    if let (Some(th), Some(tp)) = (parsed_target.host_str(), parsed_target.port_or_known_default()) {
                        let clean_th = th.trim_start_matches('[').trim_end_matches(']');
                        if clean_th.parse::<IpAddr>().is_err() {
                            let resolved: Vec<SocketAddr> = match tokio::time::timeout(
                                Duration::from_secs(4),
                                tokio::net::lookup_host((clean_th, tp)),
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
                                    format!("DNS returned no addresses for '{clean_th}' during RoE & SSRF verification"),
                                    "Request failed closed: empty DNS result during RoE & SSRF verification".to_string(),
                                );
                            }
                            let ips: Vec<IpAddr> = resolved.iter().map(|s| s.ip()).collect();
                            if let Err(deny_reason) =
                                validate_resolved_ips_against_scope(&ips, Some(tp), &req.scope_rules)
                            {
                                return err_resp(
                                    true,
                                    deny_reason,
                                    "Request blocked by active RoE Scope Broker (DNS IP & SSRF check)".to_string(),
                                );
                            }
                            match reqwest::Client::builder()
                                .no_proxy()
                                .resolve_to_addrs(clean_th, &resolved)
                                .danger_accept_invalid_certs(req.insecure_tls)
                                .timeout(eff_timeout)
                                .redirect(reqwest::redirect::Policy::none())
                                .build()
                            {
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
                        }
                    }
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
        for (k, v) in &req.headers {
            if !k.trim().is_empty() && !is_stripped_repeater_header(k) {
                builder = builder.header(k.trim(), v.trim());
            }
        }
        if let Some(ref body) = req.body {
            if !body.is_empty() {
                builder = builder.body(body.clone());
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn repeater_validates_scheme_caps_body_and_batch_payloads() {
        let bad_scheme = send_repeater_request(RepeaterRequest {
            method: "GET".into(),
            url: "file:///etc/passwd".into(),
            headers: HashMap::new(),
            body: None,
            enforce_scope: false,
            scope_rules: Vec::new(),
            mandatory_scope_attestation: true,
            insecure_tls: false,
            timeout_secs: None,
        })
        .await;
        assert!(!bad_scheme.ok);
        assert!(bad_scheme.error.unwrap_or_default().contains("http:// or https://"));

        let huge_body = send_repeater_request(RepeaterRequest {
            method: "POST".into(),
            url: "https://example.invalid/api".into(),
            headers: HashMap::new(),
            body: Some("a".repeat(MAX_REPEATER_REQ_BYTES + 1)),
            enforce_scope: false,
            scope_rules: Vec::new(),
            mandatory_scope_attestation: true,
            insecure_tls: false,
            timeout_secs: None,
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
}
