// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::secrets::{
    detect_local_lyber_key, get_provider_key_async, list_key_statuses, set_provider_key,
};
use base64::Engine as _;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use uuid::Uuid;

pub const LYBER_LOGIN_WEB_URL: &str = "https://www.lyber.ai/login/?next=/dashboard/";
pub const LYBER_SITE_ORIGIN: &str = "https://www.lyber.ai";
pub const LYBER_PAIRING_PATH: &str = "/dashboard/hermes/";
pub const LYBER_PAIRING_PROFILE: &str = "abliterated-tools";
pub const LYBER_CALLBACK_HOST: &str = "www.lyber.ai";
pub const LYBER_CALLBACK_PATH: &str = "/__abliterated_auth_complete__";
pub const LYBER_SUPABASE_STORAGE_KEY: &str = "sb-ulelvaczcmeyrqjkswcw-auth-token";

const LYBER_SUPABASE_ORIGIN: &str = "https://ulelvaczcmeyrqjkswcw.supabase.co";
/// Public Supabase publishable (`anon`) client key served by `https://www.lyber.ai` for PostgREST RPCs.
const LYBER_SUPABASE_PUBLISHABLE_KEY: &str = "sb_publishable_MX0tF8qfvcTh6UuYegKSjA_iUzWmDYi";
const LYBER_ACCOUNT_ORIGIN: &str = "https://account.lyber.ai";
const LYBER_BILLING_ORIGIN: &str = "https://billing.lyber.ai";
const LYBER_API_ORIGIN: &str = "https://api.lyber.ai";

#[derive(Debug, Clone, Default)]
struct CachedLyberSessionProfile {
    masked_hint: String,
    email: Option<String>,
    plan: Option<String>,
    key_name: Option<String>,
}

fn cached_profile() -> &'static Mutex<Option<CachedLyberSessionProfile>> {
    static PROFILE: OnceLock<Mutex<Option<CachedLyberSessionProfile>>> = OnceLock::new();
    PROFILE.get_or_init(|| Mutex::new(None))
}

/// Clears any cached Lyber session metadata (email, plan, key name) when disconnecting or removing the key.
pub fn clear_cached_lyber_profile() {
    if let Ok(mut guard) = cached_profile().lock() {
        *guard = None;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LyberAccountStatus {
    pub connected: bool,
    pub has_stored_key: bool,
    pub masked_hint: Option<String>,
    pub available_micro_usdc: Option<i64>,
    pub spent_micro_usdc: Option<i64>,
    pub rpm: Option<u32>,
    pub max_concurrent: Option<u32>,
    pub email: Option<String>,
    pub plan: Option<String>,
    pub key_name: Option<String>,
    pub detected_local_source: Option<String>,
    pub detected_local_hint: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LyberSignInOutcome {
    /// `"connected"` | `"pending_access"` | `"cancelled"` | `"error"`
    pub status: String,
    pub email: Option<String>,
    pub plan: Option<String>,
    pub key_name: Option<String>,
    pub message: String,
    pub account: Option<LyberAccountStatus>,
}

/// Generates 32 bytes (64 hex chars) of unbiased OS CSPRNG entropy.
pub fn generate_lyber_nonce_hex() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("Failed reading OS CSPRNG entropy: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Generates 32 bytes of unbiased OS CSPRNG entropy encoded as 43 unpadded base64url characters,
/// matching `https://www.lyber.ai/dashboard/hermes/` pairing nonce validation (`/^[a-zA-Z0-9_-]{43}$/`).
pub fn generate_lyber_pairing_nonce_b64url() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("Failed reading OS CSPRNG entropy: {e}"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn is_valid_lyber_model_slug(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 160
        && model.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
        })
}

/// Builds the official Lyber system-browser loopback pairing URL so all Lyber sign-in methods
/// (Google OAuth, Email Magic Link, Touch ID Passkey, Solana/Ethereum Wallets, 1Password, Orgs)
/// execute in the user's real system browser rather than an embedded WKWebView/WebView2.
pub fn build_lyber_browser_pairing_url(port: u16, nonce: &str, model: &str, expires: u64) -> String {
    let safe_model = if is_valid_lyber_model_slug(model) {
        model
    } else {
        "cyberseek-1214"
    };
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("v", "1");
    ser.append_pair("port", &port.to_string());
    ser.append_pair("nonce", nonce);
    ser.append_pair("profile", LYBER_PAIRING_PROFILE);
    ser.append_pair("model", safe_model);
    ser.append_pair("expires", &expires.to_string());
    format!("{LYBER_SITE_ORIGIN}{LYBER_PAIRING_PATH}#{}", ser.finish())
}

/// Same-origin loopback HTML bridge served at `http://127.0.0.1:<port>/<nonce>/`.
/// Receives the provisioned API key exclusively via `window.postMessage` from `https://www.lyber.ai`
/// (`window.opener`) and forwards it to `POST /<nonce>/complete` on the same loopback origin.
pub fn build_lyber_pairing_callback_html(nonce: &str) -> String {
    let nonce_json = serde_json::to_string(nonce).unwrap_or_else(|_| "\"\"".to_string());
    let site_json = serde_json::to_string(LYBER_SITE_ORIGIN).unwrap_or_else(|_| "\"https://www.lyber.ai\"".to_string());
    format!(
        r#"<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Connect abliterated.tools · Lyber.ai</title><style>body{{background:#0d0e11;color:#f1f2f5;font:16px/1.5 system-ui,-apple-system,sans-serif;max-width:34rem;margin:14vh auto;padding:28px}}h1{{font-size:22px;margin:0 0 12px;color:#ffffff}}p{{color:#b4b8c2;margin:0}}code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#f1f2f5}}</style><h1>Connect abliterated.tools to Lyber.ai</h1><p id="status">Waiting for your approval on Lyber.ai…</p><script>
const nonce={nonce_json},site={site_json},parentWin=window.opener,status=document.getElementById('status');
let receiving=false;
window.addEventListener('message',async event=>{{
  if(event.source!==parentWin||event.origin!==site||event.data?.nonce!==nonce||event.data?.type!=='lyber-hermes-key'||receiving)return;
  receiving=true;
  status.textContent='Saving your Lyber.ai key to abliterated.tools Keychain…';
  try{{
    const res=await fetch(location.pathname+'complete',{{
      method:'POST',
      headers:{{'Content-Type':'application/json','X-Lyber-Pair':nonce}},
      body:JSON.stringify(event.data),
      credentials:'omit',
      cache:'no-store',
      redirect:'error'
    }});
    if(!res.ok)throw new Error('Pairing handshake failed.');
    status.textContent='Connected to abliterated.tools! You can close this tab and return to the app.';
    parentWin.postMessage({{type:'lyber-hermes-connected',nonce}},site);
    setTimeout(()=>{{try{{window.close();}}catch(_e){{}}}},1200);
  }}catch(_err){{
    receiving=false;
    status.textContent='Connection could not finish. Return to Lyber.ai to retry.';
    parentWin.postMessage({{type:'lyber-hermes-error',nonce}},site);
  }}
}});
if(parentWin)parentWin.postMessage({{type:'lyber-hermes-ready',nonce}},site);
else status.textContent='Return to Lyber.ai and click Approve/Connect to finish pairing.';
</script>"#
    )
}

async fn write_loopback_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

fn is_valid_lyber_router_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    lower == "api.lyber.ai" || lower.ends_with(".lyber.ai")
}

/// Runs the ephemeral single-use localhost HTTP/1.1 pairing server until it receives a valid
/// Lyber key POST, is cancelled via `cancel_rx`, or expires.
pub(crate) async fn serve_lyber_pairing_once(
    listener: TcpListener,
    nonce: String,
    expires: u64,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Option<(String, String)>, String> {
    let local_port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading loopback address: {e}"))?
        .port();
    let expected_host = format!("127.0.0.1:{local_port}");
    let expected_origin = format!("http://{expected_host}");
    let get_path = format!("/{nonce}/");
    let post_path = format!("/{nonce}/complete");
    let html_body = build_lyber_pairing_callback_html(&nonce).into_bytes();

    loop {
        if *cancel_rx.borrow() {
            return Ok(None);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now >= expires {
            return Err(
                "Lyber.ai browser sign-in timed out after 5 minutes. Click Sign in with Lyber.ai to try again."
                    .to_string(),
            );
        }
        let remaining = Duration::from_secs(expires.saturating_sub(now).max(1));

        let accept_res = tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    return Ok(None);
                }
                continue;
            }
            _ = tokio::time::sleep(remaining) => {
                return Err(
                    "Lyber.ai browser sign-in timed out after 5 minutes. Click Sign in with Lyber.ai to try again."
                        .to_string(),
                );
            }
            res = listener.accept() => res,
        };

        let (mut stream, peer) = match accept_res {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        if !peer.ip().is_loopback() {
            let _ = stream.shutdown().await;
            continue;
        }

        // Read bounded HTTP/1.1 request (max 8 KiB, 5s timeout)
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        let mut header_end: Option<usize> = None;
        let mut content_len: usize = 0;
        let read_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let read_ok = loop {
            if buf.len() >= 8192 {
                break false;
            }
            let now_inst = tokio::time::Instant::now();
            if now_inst >= read_deadline {
                break false;
            }
            let n = match tokio::time::timeout(read_deadline - now_inst, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => break header_end.is_some(),
                Ok(Ok(n)) => n,
                _ => break false,
            };
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    if let Ok(hdr_text) = std::str::from_utf8(&buf[..pos]) {
                        for line in hdr_text.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if content_len > 4096 {
                        break false;
                    }
                }
            }
            if let Some(hend) = header_end {
                if buf.len() >= hend.saturating_add(content_len) {
                    break true;
                }
            }
        };

        if !read_ok {
            write_loopback_response(&mut stream, "400 Bad Request", "application/json", b"{}").await;
            continue;
        }
        let Some(hend) = header_end else {
            write_loopback_response(&mut stream, "400 Bad Request", "application/json", b"{}").await;
            continue;
        };
        let Ok(hdr_text) = std::str::from_utf8(&buf[..hend - 4]) else {
            write_loopback_response(&mut stream, "400 Bad Request", "application/json", b"{}").await;
            continue;
        };
        let mut lines = hdr_text.lines();
        let Some(req_line) = lines.next() else {
            write_loopback_response(&mut stream, "400 Bad Request", "application/json", b"{}").await;
            continue;
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let req_path = parts.next().unwrap_or("");

        let mut host_hdr = "";
        let mut origin_hdr = "";
        let mut pair_hdr = "";
        let mut content_type_hdr = "";
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim();
                let vt = v.trim();
                if kl.eq_ignore_ascii_case("host") {
                    host_hdr = vt;
                } else if kl.eq_ignore_ascii_case("origin") {
                    origin_hdr = vt;
                } else if kl.eq_ignore_ascii_case("x-lyber-pair") {
                    pair_hdr = vt;
                } else if kl.eq_ignore_ascii_case("content-type") {
                    content_type_hdr = vt;
                }
            }
        }

        let now_check = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if host_hdr != expected_host || now_check >= expires {
            write_loopback_response(&mut stream, "403 Forbidden", "application/json", b"{}").await;
            continue;
        }

        if method == "GET" && req_path == get_path {
            write_loopback_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &html_body,
            )
            .await;
            continue;
        }

        if method == "POST" && req_path == post_path {
            let ct_is_json = content_type_hdr
                .split(';')
                .next()
                .map(str::trim)
                .is_some_and(|m| m.eq_ignore_ascii_case("application/json"));
            if origin_hdr != expected_origin
                || !constant_time_eq(pair_hdr.as_bytes(), nonce.as_bytes())
                || !ct_is_json
                || content_len == 0
                || content_len > 4096
            {
                write_loopback_response(&mut stream, "403 Forbidden", "application/json", b"{}").await;
                continue;
            }
            let body_slice = &buf[hend..hend.saturating_add(content_len).min(buf.len())];
            let parsed: Result<Value, _> = serde_json::from_slice(body_slice);
            let Ok(data) = parsed else {
                write_loopback_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"invalid_json"}"#,
                )
                .await;
                continue;
            };
            let msg_type = data.get("type").and_then(Value::as_str).unwrap_or("");
            let msg_nonce = data.get("nonce").and_then(Value::as_str).unwrap_or("");
            let key = data.get("key").and_then(Value::as_str).unwrap_or("");
            let model = data.get("model").and_then(Value::as_str).unwrap_or("");
            let router = data.get("router").and_then(Value::as_str).unwrap_or("");

            if msg_type != "lyber-hermes-key"
                || !constant_time_eq(msg_nonce.as_bytes(), nonce.as_bytes())
                || !is_valid_lyber_prepaid_key(key)
                || !is_valid_lyber_model_slug(model)
                || !is_valid_lyber_router_url(router)
            {
                write_loopback_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"connection_failed"}"#,
                )
                .await;
                continue;
            }

            write_loopback_response(
                &mut stream,
                "200 OK",
                "application/json",
                br#"{"connected":true}"#,
            )
            .await;
            return Ok(Some((key.to_string(), model.to_string())));
        }

        write_loopback_response(&mut stream, "404 Not Found", "application/json", b"{}").await;
    }
}

async fn pick_ready_lyber_catalog_model() -> String {
    let fallback = "cyberseek-1214".to_string();
    let Ok(client) = build_lyber_http_client(4) else {
        return fallback;
    };
    let Ok(resp) = client
        .get(format!("{LYBER_API_ORIGIN}/v1/catalog"))
        .header("Accept", "application/json")
        .send()
        .await
    else {
        return fallback;
    };
    if !resp.status().is_success() {
        return fallback;
    }
    let Ok(json) = resp.json::<Value>().await else {
        return fallback;
    };
    if let Some(arr) = json.get("data").and_then(Value::as_array) {
        for item in arr {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            let ly = item.get("lyber");
            let ready = ly.and_then(|l| l.get("ready")).and_then(Value::as_bool).unwrap_or(false);
            let is_alias = ly
                .and_then(|l| l.get("selection_alias"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let supports_tools = item
                .get("supported_parameters")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|p| p.as_str() == Some("tools")));
            if ready && !is_alias && supports_tools && is_valid_lyber_model_slug(id) {
                return id.to_string();
            }
        }
    }
    fallback
}

/// Runs the native System-Browser-to-Localhost Lyber.ai sign-in flow:
/// starts an ephemeral 127.0.0.1 pairing listener, opens Lyber.ai in the user's real browser
/// (so Google OAuth, Passkeys, Email Magic Link, Solana/Ethereum Wallets, and 1Password all work),
/// saves the received key into the OS Keychain + 0600 vault, and verifies live `/v1/models` access.
pub async fn run_lyber_browser_pairing<F>(
    open_browser: F,
    cancel_rx: watch::Receiver<bool>,
    base_url_override: Option<&str>,
) -> Result<LyberSignInOutcome, String>
where
    F: FnOnce(String) -> Result<(), String>,
{
    let nonce = generate_lyber_pairing_nonce_b64url()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let expires = now.saturating_add(300);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed starting local Lyber pairing listener: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading loopback port: {e}"))?
        .port();

    let preferred_model = pick_ready_lyber_catalog_model().await;
    let pairing_url = build_lyber_browser_pairing_url(port, &nonce, &preferred_model, expires);
    open_browser(pairing_url)?;

    let Some((api_key, _paired_model)) =
        serve_lyber_pairing_once(listener, nonce, expires, cancel_rx).await?
    else {
        return Ok(LyberSignInOutcome {
            status: "cancelled".to_string(),
            email: None,
            plan: None,
            key_name: None,
            message: "Lyber.ai browser sign-in cancelled.".to_string(),
            account: None,
        });
    };

    let key_to_save = api_key.clone();
    tokio::task::spawn_blocking(move || set_provider_key("lyber", &key_to_save))
        .await
        .map_err(|e| format!("Keychain save task failed: {e}"))??;

    // Verify live `/v1/models` access before reporting connected
    let origin = resolve_safe_lyber_api_origin(base_url_override);
    let client = build_lyber_http_client(12)?;
    let models_probe = client
        .get(format!("{origin}/v1/models"))
        .header("Accept", "application/json")
        .bearer_auth(&api_key)
        .send()
        .await
        .map_err(|e| format!("Saved Lyber key could not reach {origin}/v1/models: {e}"))?;
    if !models_probe.status().is_success() {
        let code = models_probe.status().as_u16();
        let body = models_probe.text().await.unwrap_or_default();
        return Err(format!(
            "Lyber key verification failed at /v1/models (HTTP {code}): {}",
            body.chars().take(200).collect::<String>()
        ));
    }

    let latest_hint = tokio::task::spawn_blocking(|| list_key_statuses(&["lyber"]))
        .await
        .ok()
        .and_then(|v| v.into_iter().next())
        .and_then(|s| s.masked_hint);
    let key_name = Some("Lyber (abliterated-tools)".to_string());
    if let Some(ref mh) = latest_hint {
        if let Ok(mut guard) = cached_profile().lock() {
            *guard = Some(CachedLyberSessionProfile {
                masked_hint: mh.clone(),
                email: None,
                plan: None,
                key_name: key_name.clone(),
            });
        }
    }

    let mut account_status = fetch_lyber_account_status(base_url_override).await?;
    if !account_status.connected {
        // `/v1/models` already returned 200 OK for this key; keep connected truthful
        account_status.connected = true;
        account_status.error = None;
    }
    account_status.key_name = key_name.clone();

    let msg = match account_status.available_micro_usdc {
        Some(m) => format!(
            "Connected Lyber.ai via browser · ${:.2} available",
            (m as f64) / 1_000_000.0
        ),
        None => "Connected Lyber.ai via browser — live models ready.".to_string(),
    };

    Ok(LyberSignInOutcome {
        status: "connected".to_string(),
        email: account_status.email.clone(),
        plan: account_status.plan.clone(),
        key_name,
        message: msg,
        account: Some(account_status),
    })
}

/// Generates a new zero-knowledge `lyber_prepaid_<64-hex>` secret (78 ASCII chars),
/// its lowercase SHA-256 hex digest, and its 4-character trailing hint.
pub fn generate_lyber_prepaid_key() -> Result<(String, String, String), String> {
    let hex_body = generate_lyber_nonce_hex()?;
    let secret = format!("lyber_prepaid_{hex_body}");
    let sha256_hex = sha256_lowercase_hex(&secret);
    let hint = secret[secret.len() - 4..].to_string();
    Ok((secret, sha256_hex, hint))
}

pub fn sha256_lowercase_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn is_valid_lyber_prepaid_key(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.len() != 78 {
        return false;
    }
    let Some(hex_part) = trimmed.strip_prefix("lyber_prepaid_") else {
        return false;
    };
    hex_part
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_bearer_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty authentication token".to_string());
    }
    if trimmed.len() > 16_384 {
        return Err("Authentication token exceeds maximum allowed size".to_string());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("Authentication token contains invalid non-printable characters".to_string());
    }
    Ok(trimmed.to_string())
}

/// Builds the strictly origin-gated JavaScript initialization snippet injected into the isolated
/// `Sign in to Lyber.ai` WebviewWindow. Exposes zero Tauri IPC commands to remote pages.
pub fn build_lyber_auth_init_script(nonce: &str) -> String {
    format!(
        r##"(function() {{
  try {{
    if (window.location.origin !== "https://www.lyber.ai") return;
    var STORAGE_KEY = "{storage_key}";
    var NONCE = "{nonce}";
    var dispatched = false;
    function inspectSession() {{
      if (dispatched) return;
      try {{
        var raw = window.localStorage.getItem(STORAGE_KEY);
        if (!raw) return;
        var parsed = JSON.parse(raw);
        var token = parsed && typeof parsed.access_token === "string" ? parsed.access_token.trim() : "";
        if (!token) return;
        var exp = parsed && typeof parsed.expires_at === "number" ? parsed.expires_at : 0;
        var nowSec = Math.floor(Date.now() / 1000);
        if (exp > 0 && exp <= nowSec + 20) return;
        dispatched = true;
        window.location.replace(
          "https://www.lyber.ai{cb_path}?nonce=" + encodeURIComponent(NONCE) +
          "#access_token=" + encodeURIComponent(token)
        );
      }} catch (_e) {{}}
    }}
    window.addEventListener("storage", inspectSession);
    window.addEventListener("DOMContentLoaded", inspectSession);
    window.addEventListener("load", inspectSession);
    setInterval(inspectSession, 350);
    inspectSession();
  }} catch (_outer) {{}}
}})();"##,
        storage_key = LYBER_SUPABASE_STORAGE_KEY,
        nonce = nonce,
        cb_path = LYBER_CALLBACK_PATH,
    )
}

/// Validates and extracts `access_token` from the intercepted `on_navigation` callback URL.
pub fn extract_callback_token_with_nonce(
    url: &url::Url,
    expected_nonce: &str,
) -> Result<String, String> {
    if url.scheme() != "https"
        || url.host_str() != Some(LYBER_CALLBACK_HOST)
        || url.path() != LYBER_CALLBACK_PATH
    {
        return Err("URL is not the Lyber auth completion callback".to_string());
    }
    let got_nonce = url
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    if expected_nonce.is_empty()
        || !constant_time_eq(got_nonce.as_bytes(), expected_nonce.as_bytes())
    {
        return Err("Invalid or mismatched Lyber auth callback nonce".to_string());
    }
    let fragment = url
        .fragment()
        .ok_or_else(|| "Missing Lyber auth callback fragment".to_string())?;
    let mut token_opt: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(fragment.as_bytes()) {
        if k == "access_token" {
            token_opt = Some(v.into_owned());
            break;
        }
    }
    let raw_token = token_opt.ok_or_else(|| "Missing access_token in callback".to_string())?;
    validate_bearer_token(&raw_token)
}

/// Strictly confines Lyber account/credit status probes to `https://api.lyber.ai` (or verified
/// `https://*.lyber.ai`) so a modified custom base URL can never exfiltrate the Lyber API key.
pub fn resolve_safe_lyber_api_origin(base_url_override: Option<&str>) -> String {
    if let Some(raw) = base_url_override {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if let Ok(parsed) = url::Url::parse(trimmed) {
                if parsed.scheme() == "https" && parsed.username().is_empty() && parsed.password().is_none() {
                    if let Some(host) = parsed.host_str() {
                        let lower = host.to_ascii_lowercase();
                        if lower == "api.lyber.ai" || lower.ends_with(".lyber.ai") {
                            let port_part = parsed
                                .port()
                                .map(|p| format!(":{p}"))
                                .unwrap_or_default();
                            return format!("https://{lower}{port_part}");
                        }
                    }
                }
            }
        }
    }
    LYBER_API_ORIGIN.to_string()
}

fn build_lyber_http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(concat!("abliterated.tools/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("Failed initializing Lyber HTTPS client: {e}"))
}

/// Fetches live Lyber credit balance, serving RPM/concurrency tier, and local key auto-detection
/// status. Strictly on-demand (never called on a tight background loop).
pub async fn fetch_lyber_account_status(
    base_url_override: Option<&str>,
) -> Result<LyberAccountStatus, String> {
    let local_candidate = tokio::task::spawn_blocking(detect_local_lyber_key)
        .await
        .ok()
        .flatten();
    let stored_statuses = tokio::task::spawn_blocking(|| list_key_statuses(&["lyber"]))
        .await
        .unwrap_or_default();
    let masked_hint = stored_statuses
        .first()
        .and_then(|s| s.masked_hint.clone());
    let api_key_opt = get_provider_key_async("lyber").await;

    let Some(api_key) = api_key_opt else {
        return Ok(LyberAccountStatus {
            connected: false,
            has_stored_key: false,
            masked_hint: None,
            detected_local_source: local_candidate.as_ref().map(|c| c.source_label.clone()),
            detected_local_hint: local_candidate.as_ref().map(|c| c.masked_hint.clone()),
            ..Default::default()
        });
    };

    let origin = resolve_safe_lyber_api_origin(base_url_override);
    let client = build_lyber_http_client(8)?;

    let credits_url = format!("{origin}/v1/credits");
    let limits_url = format!("{origin}/v1/credits/serving-limits");

    let (credits_res, limits_res) = tokio::join!(
        client.get(&credits_url).bearer_auth(&api_key).send(),
        client.get(&limits_url).bearer_auth(&api_key).send(),
    );

    let (email, plan, key_name) = match cached_profile().lock() {
        Ok(guard) => match guard.as_ref() {
            Some(p) if masked_hint.as_deref() == Some(p.masked_hint.as_str()) => {
                (p.email.clone(), p.plan.clone(), p.key_name.clone())
            }
            _ => (None, None, None),
        },
        Err(_) => (None, None, None),
    };

    let mut status = LyberAccountStatus {
        connected: false,
        has_stored_key: true,
        masked_hint,
        email,
        plan,
        key_name,
        detected_local_source: local_candidate.as_ref().map(|c| c.source_label.clone()),
        detected_local_hint: local_candidate.as_ref().map(|c| c.masked_hint.clone()),
        ..Default::default()
    };

    match credits_res {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(body) = resp.json::<Value>().await {
                status.connected = true;
                status.available_micro_usdc = body.get("available_micro_usdc").and_then(|v| v.as_i64());
                status.spent_micro_usdc = body.get("spent_micro_usdc").and_then(|v| v.as_i64());
            } else {
                status.connected = true;
            }
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code == 401 || code == 403 {
                status.error = Some(
                    "Stored Lyber API key was rejected or revoked — sign in with Lyber.ai to reconnect."
                        .to_string(),
                );
            } else {
                // Non-prepaid / subscription keys or alternate billing gateways may return 404 on `/v1/credits`;
                // probe `/v1/models` before declaring the key disconnected.
                let models_ok = client
                    .get(format!("{origin}/v1/models"))
                    .header("Accept", "application/json")
                    .bearer_auth(&api_key)
                    .send()
                    .await
                    .is_ok_and(|mr| mr.status().is_success());
                if models_ok {
                    status.connected = true;
                } else {
                    status.error = Some(format!("Lyber credits endpoint returned HTTP {code}"));
                }
            }
        }
        Err(e) => {
            status.error = Some(format!("Could not reach api.lyber.ai: {e}"));
        }
    }

    if let Ok(resp) = limits_res {
        if resp.status().is_success() {
            if let Ok(body) = resp.json::<Value>().await {
                status.rpm = body
                    .get("rpm")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok());
                status.max_concurrent = body
                    .get("max_concurrent")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok());
            }
        }
    }

    Ok(status)
}

async fn call_supabase_lyber_rpc(
    client: &reqwest::Client,
    access_token: &str,
    fn_name: &str,
    payload: &Value,
) -> Result<Value, String> {
    let url = format!("{LYBER_SUPABASE_ORIGIN}/rest/v1/rpc/{fn_name}");
    let resp = client
        .post(&url)
        .header("apikey", LYBER_SUPABASE_PUBLISHABLE_KEY)
        .header("Content-Profile", "lyber_api")
        .header("Accept-Profile", "lyber_api")
        .bearer_auth(access_token)
        .json(payload)
        .send()
        .await
        .map_err(|e| format!("Lyber RPC {fn_name} failed: {e}"))?;
    let code = resp.status();
    if !code.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(format!(
            "Lyber RPC {fn_name} returned HTTP {}: {}",
            code.as_u16(),
            text.chars().take(200).collect::<String>()
        ));
    }
    if code == reqwest::StatusCode::NO_CONTENT {
        return Ok(Value::Null);
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed reading {fn_name} response: {e}"))?;
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("Invalid JSON from {fn_name}: {e}"))
}

/// Completes zero-CORS native Rust Lyber.ai account onboarding & API key provisioning from a
/// short-lived Supabase `access_token` (which is discarded immediately after key provisioning).
pub async fn provision_lyber_from_supabase_token(
    raw_access_token: &str,
) -> Result<LyberSignInOutcome, String> {
    let access_token = validate_bearer_token(raw_access_token)?;
    let client = build_lyber_http_client(15)?;

    // 1. Verify Supabase user & email confirmation
    let user_resp = client
        .get(format!("{LYBER_SUPABASE_ORIGIN}/auth/v1/user"))
        .header("apikey", LYBER_SUPABASE_PUBLISHABLE_KEY)
        .bearer_auth(&access_token)
        .send()
        .await
        .map_err(|e| format!("Failed verifying Lyber session: {e}"))?;
    if !user_resp.status().is_success() {
        return Err(format!(
            "Lyber session verification failed (HTTP {})",
            user_resp.status().as_u16()
        ));
    }
    let user_json: Value = user_resp
        .json()
        .await
        .map_err(|e| format!("Invalid Lyber user payload: {e}"))?;
    let email = user_json
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let email_confirmed = user_json
        .get("email_confirmed_at")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    if !email_confirmed {
        return Ok(LyberSignInOutcome {
            status: "pending_access".to_string(),
            email,
            plan: None,
            key_name: None,
            message: "Please confirm your Lyber.ai email address before provisioning an API key."
                .to_string(),
            account: None,
        });
    }

    // 2. Discover account memberships (or ensure personal account if newly approved)
    let memberships_resp = client
        .get(format!("{LYBER_ACCOUNT_ORIGIN}/v1/account/memberships"))
        .bearer_auth(&access_token)
        .send()
        .await
        .map_err(|e| format!("Failed fetching Lyber account memberships: {e}"))?;
    if !memberships_resp.status().is_success() {
        return Err(format!(
            "Lyber memberships request failed (HTTP {})",
            memberships_resp.status().as_u16()
        ));
    }
    let memberships_json: Value = memberships_resp
        .json()
        .await
        .map_err(|e| format!("Invalid memberships response: {e}"))?;
    let mut memberships = memberships_json
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut target_account_id: Option<String> = memberships
        .iter()
        .find(|m| {
            m.get("personal").and_then(|v| v.as_bool()) == Some(true)
                && m.get("role").and_then(|v| v.as_str()) == Some("owner")
        })
        .or_else(|| {
            memberships
                .iter()
                .find(|m| m.get("role").and_then(|v| v.as_str()) == Some("owner"))
        })
        .or_else(|| memberships.first())
        .and_then(|m| m.get("account_id").and_then(|v| v.as_str()))
        .map(str::to_string);

    // 2A. Unconditionally verify account access approval via `lyber_my_access` (`Content-Profile: lyber_api`)
    // so waitlist/unapproved users with pre-created rows receive an accurate `pending_access` status.
    let access_status_opt: Option<String> = match call_supabase_lyber_rpc(
        &client,
        &access_token,
        "lyber_my_access",
        &json!({}),
    )
    .await
    {
        Ok(access_val) => access_val
            .as_array()
            .and_then(|arr| arr.first())
            .or_else(|| access_val.as_object().map(|_| &access_val))
            .and_then(|row| row.get("status"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        Err(_) => None,
    };

    if target_account_id.is_none() {
        let access_status = access_status_opt.as_deref().unwrap_or("pending");
        if access_status != "approved" {
            return Ok(LyberSignInOutcome {
                status: "pending_access".to_string(),
                email,
                plan: None,
                key_name: None,
                message: format!(
                    "Your Lyber.ai account access status is '{access_status}'. Complete access onboarding on lyber.ai/access."
                ),
                account: None,
            });
        }
        let ensured = call_supabase_lyber_rpc(
            &client,
            &access_token,
            "lyber_ensure_personal_account",
            &json!({}),
        )
        .await?;
        if let Some(id_str) = ensured.as_str() {
            if !id_str.trim().is_empty() {
                target_account_id = Some(id_str.trim().to_string());
            }
        }
        if target_account_id.is_none() {
            let retry_resp = client
                .get(format!("{LYBER_ACCOUNT_ORIGIN}/v1/account/memberships"))
                .bearer_auth(&access_token)
                .send()
                .await
                .map_err(|e| format!("Failed re-fetching Lyber memberships: {e}"))?;
            if retry_resp.status().is_success() {
                if let Ok(rj) = retry_resp.json::<Value>().await {
                    memberships = rj
                        .get("data")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    target_account_id = memberships
                        .first()
                        .and_then(|m| m.get("account_id").and_then(|v| v.as_str()))
                        .map(str::to_string);
                }
            }
        }
    } else if let Some(ref st) = access_status_opt {
        let has_org_membership = memberships
            .iter()
            .any(|m| m.get("personal").and_then(Value::as_bool) == Some(false));
        if st != "approved" && !has_org_membership {
            return Ok(LyberSignInOutcome {
                status: "pending_access".to_string(),
                email,
                plan: None,
                key_name: None,
                message: format!(
                    "Your Lyber.ai account access status is '{st}'. Complete access onboarding on lyber.ai/access."
                ),
                account: None,
            });
        }
    }

    let account_id = target_account_id
        .ok_or_else(|| "No active Lyber.ai billing account found for this user.".to_string())?;

    // 3. Inspect account overview, active keys, and subscription plan concurrently
    let (acct_res, keys_res, sub_res) = tokio::join!(
        client
            .get(format!("{LYBER_ACCOUNT_ORIGIN}/v1/account"))
            .header("X-Lyber-Account", &account_id)
            .bearer_auth(&access_token)
            .send(),
        client
            .get(format!("{LYBER_ACCOUNT_ORIGIN}/v1/account/keys"))
            .header("X-Lyber-Account", &account_id)
            .bearer_auth(&access_token)
            .send(),
        client
            .get(format!("{LYBER_BILLING_ORIGIN}/v1/stripe/account/subscription"))
            .header("X-Lyber-Account", &account_id)
            .bearer_auth(&access_token)
            .send(),
    );

    let acct_json: Value = match acct_res {
        Ok(resp) if resp.status().is_success() => resp.json().await.unwrap_or(Value::Null),
        Ok(resp) => {
            return Err(format!(
                "Failed reading Lyber account overview (HTTP {})",
                resp.status().as_u16()
            ));
        }
        Err(e) => return Err(format!("Failed reaching account.lyber.ai: {e}")),
    };

    let keys_json: Value = match keys_res {
        Ok(resp) if resp.status().is_success() => resp.json().await.unwrap_or(Value::Null),
        _ => Value::Null,
    };

    let plan: Option<String> = match sub_res {
        Ok(resp) if resp.status().is_success() => resp
            .json::<Value>()
            .await
            .ok()
            .and_then(|j| extract_active_subscription_plan(&j)),
        _ => None,
    };

    let active_keys_count = acct_json
        .get("keys")
        .and_then(|k| k.get("active"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let max_keys_count = acct_json
        .get("keys")
        .and_then(|k| k.get("max"))
        .and_then(|v| v.as_u64())
        .unwrap_or(3);
    let role = acct_json
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("member");
    let web_access_supported = acct_json
        .get("web_access_supported")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let existing_named_keys = keys_json
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    // 4A. Slot-conserving reuse: if our stored Keychain key already matches an unrevoked key on this
    // exact account AND authenticates cleanly against `/v1/credits` + `/v1/models`, keep it without burning a slot!
    let prev_stored_key = get_provider_key_async("lyber").await;
    let mut provisioned_key_name: Option<String> = None;
    let mut key_ready = false;
    let mut last_provision_error: Option<String> = None;

    if let Some(ref existing_secret) = prev_stored_key {
        if let Some(tail4) = safe_ascii_key_tail4(existing_secret) {
            if let Some(matched_row) = existing_named_keys.iter().find(|row| {
                row.get("revoked_at").is_none_or(Value::is_null)
                    && row.get("hint").and_then(|v| v.as_str()) == Some(tail4)
            }) {
                let mut bind_ok = true;
                if is_valid_lyber_prepaid_key(existing_secret) {
                    let digest = sha256_lowercase_hex(existing_secret);
                    if let Err(e) = call_supabase_lyber_rpc(
                        &client,
                        &access_token,
                        "lyber_bind_access_key",
                        &json!({ "p_key_sha256": digest }),
                    )
                    .await
                    {
                        bind_ok = false;
                        last_provision_error = Some(e);
                    }
                }
                if bind_ok {
                    let credits_ok = match client
                        .get(format!("{LYBER_API_ORIGIN}/v1/credits"))
                        .bearer_auth(existing_secret)
                        .send()
                        .await
                    {
                        Ok(probe) if probe.status().is_success() => {
                            let body = probe.json::<Value>().await.unwrap_or(Value::Null);
                            // Prevent 4-char hint collision across switched Lyber accounts
                            match body.get("account_id").and_then(Value::as_str) {
                                Some(returned_acct) => returned_acct == account_id,
                                None => true,
                            }
                        }
                        _ => false,
                    };
                    let models_ok = credits_ok
                        && client
                            .get(format!("{LYBER_API_ORIGIN}/v1/models"))
                            .header("Accept", "application/json")
                            .bearer_auth(existing_secret)
                            .send()
                            .await
                            .is_ok_and(|mr| mr.status().is_success());
                    if models_ok {
                        key_ready = true;
                        provisioned_key_name = matched_row
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                    }
                }
            }
        }
    }

    // 4B. Preferred idempotent path: `POST /v1/account/web-access` derives the same deterministic
    // account-owned key across reinstalls/machines without burning extra 3/3 API key slots.
    if !key_ready && role == "owner" && web_access_supported {
        match client
            .post(format!("{LYBER_ACCOUNT_ORIGIN}/v1/account/web-access"))
            .header("X-Lyber-Account", &account_id)
            .bearer_auth(&access_token)
            .json(&json!({}))
            .send()
            .await
        {
            Ok(web_resp) if web_resp.status().is_success() => {
                if let Ok(web_json) = web_resp.json::<Value>().await {
                    if let Some(web_key) = web_json.get("api_key").and_then(|v| v.as_str()) {
                        if is_valid_lyber_prepaid_key(web_key) {
                            let digest = sha256_lowercase_hex(web_key);
                            match call_supabase_lyber_rpc(
                                &client,
                                &access_token,
                                "lyber_bind_access_key",
                                &json!({ "p_key_sha256": digest }),
                            )
                            .await
                            {
                                Ok(_) => {
                                    let key_owned = web_key.to_string();
                                    tokio::task::spawn_blocking(move || {
                                        set_provider_key("lyber", &key_owned)
                                    })
                                    .await
                                    .map_err(|e| format!("Keychain save task failed: {e}"))??;
                                    key_ready = true;
                                    provisioned_key_name = Some("Lyber web app".to_string());
                                }
                                Err(e) => {
                                    last_provision_error = Some(e);
                                }
                            }
                        }
                    }
                }
            }
            Ok(web_resp) => {
                let code = web_resp.status().as_u16();
                let text = web_resp.text().await.unwrap_or_default();
                last_provision_error = Some(format!(
                    "Lyber web-access returned HTTP {code}: {}",
                    text.chars().take(180).collect::<String>()
                ));
            }
            Err(e) => {
                last_provision_error = Some(format!("Lyber web-access request failed: {e}"));
            }
        }
    }

    // 4C. Dedicated key fallback: create named key `"abliterated.tools"` when web-access was revoked/unavailable
    // and account slots allow (< max).
    if !key_ready && role == "owner" && active_keys_count < max_keys_count {
        let (secret, digest, hint) = generate_lyber_prepaid_key()?;
        // Persist tentative secret to 0600 vault + Keychain BEFORE network mutation so a dropped
        // HTTP response can never strand an unrecoverable key slot.
        let secret_to_save = secret.clone();
        tokio::task::spawn_blocking(move || set_provider_key("lyber", &secret_to_save))
            .await
            .map_err(|e| format!("Keychain save task failed: {e}"))??;

        let bind_res = call_supabase_lyber_rpc(
            &client,
            &access_token,
            "lyber_bind_access_key",
            &json!({ "p_key_sha256": digest }),
        )
        .await;

        match bind_res {
            Ok(_) => {
                let op_id = Uuid::new_v4().to_string();
                let create_res = client
                    .post(format!("{LYBER_ACCOUNT_ORIGIN}/v1/account/keys"))
                    .header("X-Lyber-Account", &account_id)
                    .bearer_auth(&access_token)
                    .json(&json!({
                        "operation_id": op_id,
                        "name": "abliterated.tools",
                        "api_key_sha256": digest,
                        "hint": hint,
                    }))
                    .send()
                    .await;

                match create_res {
                    Ok(resp) if resp.status().is_success() => {
                        key_ready = true;
                        provisioned_key_name = Some("abliterated.tools".to_string());
                    }
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        let text = resp.text().await.unwrap_or_default();
                        last_provision_error = Some(format!(
                            "Lyber key creation returned HTTP {code}: {}",
                            text.chars().take(180).collect::<String>()
                        ));
                        let _ = call_supabase_lyber_rpc(
                            &client,
                            &access_token,
                            "lyber_unbind_access_key",
                            &json!({ "p_key_sha256": digest }),
                        )
                        .await;
                        let restore_prev = prev_stored_key.clone().unwrap_or_default();
                        let _ = tokio::task::spawn_blocking(move || {
                            set_provider_key("lyber", &restore_prev)
                        })
                        .await;
                    }
                    Err(e) => {
                        last_provision_error = Some(format!("Lyber key creation request failed: {e}"));
                        let _ = call_supabase_lyber_rpc(
                            &client,
                            &access_token,
                            "lyber_unbind_access_key",
                            &json!({ "p_key_sha256": digest }),
                        )
                        .await;
                        let restore_prev = prev_stored_key.clone().unwrap_or_default();
                        let _ = tokio::task::spawn_blocking(move || {
                            set_provider_key("lyber", &restore_prev)
                        })
                        .await;
                    }
                }
            }
            Err(e) => {
                last_provision_error = Some(e);
                let restore_prev = prev_stored_key.clone().unwrap_or_default();
                let _ =
                    tokio::task::spawn_blocking(move || set_provider_key("lyber", &restore_prev))
                        .await;
            }
        }
    }

    if !key_ready {
        if let Some(detail) = last_provision_error {
            return Err(detail);
        }
        return Err(if active_keys_count >= max_keys_count {
            format!(
                "Your Lyber.ai account already has {active_keys_count}/{max_keys_count} active API keys. Revoke an unused key at lyber.ai/dashboard/keys or paste an existing key."
            )
        } else {
            "Could not provision a Lyber.ai API key for this account (owner role required)."
                .to_string()
        });
    }

    // Verify live `/v1/models` access with the provisioned key before reporting connected
    if let Some(active_secret) = get_provider_key_async("lyber").await {
        let models_resp = client
            .get(format!("{LYBER_API_ORIGIN}/v1/models"))
            .header("Accept", "application/json")
            .bearer_auth(&active_secret)
            .send()
            .await
            .map_err(|e| format!("Provisioned Lyber key failed /v1/models check: {e}"))?;
        if !models_resp.status().is_success() {
            let code = models_resp.status().as_u16();
            let text = models_resp.text().await.unwrap_or_default();
            return Err(format!(
                "Provisioned Lyber key was rejected by /v1/models (HTTP {code}): {}",
                text.chars().take(180).collect::<String>()
            ));
        }
    }

    // Cache non-secret session metadata in memory so Settings shows email/tier alongside balance
    let latest_hint = tokio::task::spawn_blocking(|| list_key_statuses(&["lyber"]))
        .await
        .ok()
        .and_then(|v| v.into_iter().next())
        .and_then(|s| s.masked_hint);
    if let Some(ref mh) = latest_hint {
        if let Ok(mut guard) = cached_profile().lock() {
            *guard = Some(CachedLyberSessionProfile {
                masked_hint: mh.clone(),
                email: email.clone(),
                plan: plan.clone(),
                key_name: provisioned_key_name.clone(),
            });
        }
    }

    let mut account_status = fetch_lyber_account_status(None).await?;
    account_status.email = email.clone();
    account_status.plan = plan.clone();
    account_status.key_name = provisioned_key_name.clone();

    if !account_status.connected {
        return Err(account_status.error.unwrap_or_else(|| {
            "Lyber.ai key was stored, but live verification against api.lyber.ai failed."
                .to_string()
        }));
    }

    let avail_dollars = account_status
        .available_micro_usdc
        .map(|m| (m as f64) / 1_000_000.0)
        .unwrap_or(0.0);
    let msg = match email.as_deref() {
        Some(em) => format!("Connected Lyber.ai ({em}) · ${avail_dollars:.2} available"),
        None => format!("Connected Lyber.ai · ${avail_dollars:.2} available"),
    };

    Ok(LyberSignInOutcome {
        status: "connected".to_string(),
        email,
        plan,
        key_name: provisioned_key_name,
        message: msg,
        account: Some(account_status),
    })
}

fn extract_active_subscription_plan(payload: &Value) -> Option<String> {
    let sub = payload.get("subscription")?;
    if let Some(status) = sub.get("status").and_then(Value::as_str) {
        if !matches!(status, "active" | "trialing" | "past_due") {
            return None;
        }
    }
    sub.get("plan")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn safe_ascii_key_tail4(secret: &str) -> Option<&str> {
    if secret.is_ascii() && secret.len() >= 12 {
        Some(&secret[secret.len() - 4..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_ascii_key_tail4_handles_non_ascii_and_short_secrets_without_panic() {
        assert_eq!(safe_ascii_key_tail4("lyber_prepaid_abcd"), Some("abcd"));
        assert_eq!(safe_ascii_key_tail4("short_key"), None);
        // Multi-byte UTF-8 keys where byte length >= 12 but len - 4 falls inside a UTF-8 codepoint
        assert_eq!(safe_ascii_key_tail4("lyber_prepaid_🚀🔥💎⚡"), None);
        assert_eq!(safe_ascii_key_tail4("🔑🔑🔑🔑"), None);
    }

    #[test]
    fn generates_exact_78_char_lyber_prepaid_keys_and_verifies_sha256() {
        let (secret, digest, hint) = generate_lyber_prepaid_key().expect("CSPRNG key generation");
        assert_eq!(secret.len(), 78);
        assert!(is_valid_lyber_prepaid_key(&secret));
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, sha256_lowercase_hex(&secret));
        assert_eq!(hint.len(), 4);
        assert!(secret.ends_with(&hint));

        assert!(!is_valid_lyber_prepaid_key("lyber_recovery_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_lyber_prepaid_key("lyber_prepaid_UPPERCASE"));
        assert!(!is_valid_lyber_prepaid_key("sk-short"));
    }

    #[test]
    fn callback_nonce_and_fragment_extraction_enforces_origin_and_constant_time_nonce() {
        let nonce = generate_lyber_nonce_hex().unwrap();
        let good = url::Url::parse(&format!(
            "https://www.lyber.ai/__abliterated_auth_complete__?nonce={nonce}#access_token=eyJhbGciOiJIUzI1NiJ9.payload.sig"
        ))
        .unwrap();
        let extracted = extract_callback_token_with_nonce(&good, &nonce).unwrap();
        assert_eq!(extracted, "eyJhbGciOiJIUzI1NiJ9.payload.sig");

        // Wrong nonce rejected
        let bad_nonce = url::Url::parse(
            "https://www.lyber.ai/__abliterated_auth_complete__?nonce=deadbeef#access_token=eyJ.a.b",
        )
        .unwrap();
        assert!(extract_callback_token_with_nonce(&bad_nonce, &nonce).is_err());

        // Wrong host or non-HTTPS rejected
        let bad_host = url::Url::parse(&format!(
            "https://evil.example/__abliterated_auth_complete__?nonce={nonce}#access_token=eyJ.a.b"
        ))
        .unwrap();
        assert!(extract_callback_token_with_nonce(&bad_host, &nonce).is_err());

        // Control chars in token rejected
        let ctrl_tok = url::Url::parse(&format!(
            "https://www.lyber.ai/__abliterated_auth_complete__?nonce={nonce}#access_token=eyJ%0D%0AX-Evil:1"
        ))
        .unwrap();
        assert!(extract_callback_token_with_nonce(&ctrl_tok, &nonce).is_err());
    }

    #[test]
    fn safe_lyber_api_origin_blocks_non_lyber_or_insecure_exfiltration() {
        assert_eq!(
            resolve_safe_lyber_api_origin(Some("https://api.lyber.ai/v1")),
            "https://api.lyber.ai"
        );
        assert_eq!(
            resolve_safe_lyber_api_origin(Some("https://staging.lyber.ai/v1/chat/completions")),
            "https://staging.lyber.ai"
        );
        assert_eq!(
            resolve_safe_lyber_api_origin(Some("http://api.lyber.ai/v1")),
            "https://api.lyber.ai"
        );
        assert_eq!(
            resolve_safe_lyber_api_origin(Some("https://attacker.example.com/v1")),
            "https://api.lyber.ai"
        );
        assert_eq!(
            resolve_safe_lyber_api_origin(Some("https://user:pass@api.lyber.ai/v1")),
            "https://api.lyber.ai"
        );
    }

    #[test]
    fn pairing_nonce_url_and_subscription_status_filters_match_lyber_spec() {
        let nonce = generate_lyber_pairing_nonce_b64url().unwrap();
        assert_eq!(nonce.len(), 43);
        assert!(nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

        let link = build_lyber_browser_pairing_url(51234, &nonce, "cyberseek-1214", 1900000000);
        assert!(link.starts_with("https://www.lyber.ai/dashboard/hermes/#"));
        let parsed = url::Url::parse(&link).unwrap();
        let mut keys: Vec<String> = url::form_urlencoded::parse(parsed.fragment().unwrap().as_bytes())
            .map(|(k, _)| k.into_owned())
            .collect();
        keys.sort();
        assert_eq!(keys.join(","), "expires,model,nonce,port,profile,v");

        assert_eq!(
            extract_active_subscription_plan(&json!({
                "subscription": { "status": "active", "plan": "pro" }
            }))
            .as_deref(),
            Some("pro")
        );
        assert_eq!(
            extract_active_subscription_plan(&json!({
                "subscription": { "status": "canceled", "plan": "pro" }
            })),
            None
        );
        assert_eq!(
            extract_active_subscription_plan(&json!({
                "subscription": { "status": "trialing", "plan": "starter" }
            }))
            .as_deref(),
            Some("starter")
        );
    }

    #[tokio::test]
    async fn loopback_browser_pairing_server_enforces_headers_and_completes_handshake() {
        let nonce = generate_lyber_pairing_nonce_b64url().unwrap();
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 120;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let nonce_srv = nonce.clone();
        let srv = tokio::spawn(async move {
            serve_lyber_pairing_once(listener, nonce_srv, expires, cancel_rx).await
        });

        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{port}");

        // 1. GET callback bridge page returns strict security headers
        let get_resp = client
            .get(format!("{origin}/{nonce}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(get_resp.status().as_u16(), 200);
        assert_eq!(
            get_resp
                .headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert!(get_resp.text().await.unwrap().contains("lyber-hermes-ready"));

        // 2. POST with wrong Origin is rejected with 403
        let (valid_key, _, _) = generate_lyber_prepaid_key().unwrap();
        let bad_origin = client
            .post(format!("{origin}/{nonce}/complete"))
            .header("Origin", "https://evil.example")
            .header("X-Lyber-Pair", &nonce)
            .json(&json!({
                "type": "lyber-hermes-key",
                "nonce": nonce,
                "key": valid_key,
                "model": "cyberseek-1214",
                "router": "https://api.lyber.ai/v1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status().as_u16(), 403);

        // 3. POST with valid Origin + X-Lyber-Pair + prepaid key succeeds
        let good = client
            .post(format!("{origin}/{nonce}/complete"))
            .header("Origin", &origin)
            .header("X-Lyber-Pair", &nonce)
            .json(&json!({
                "type": "lyber-hermes-key",
                "nonce": nonce,
                "key": valid_key,
                "model": "cyberseek-1214",
                "router": "https://api.lyber.ai/v1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(good.status().as_u16(), 200);

        let result = srv.await.unwrap().unwrap();
        assert_eq!(result, Some((valid_key, "cyberseek-1214".to_string())));
        drop(cancel_tx);
    }

    #[tokio::test]
    async fn loopback_browser_pairing_server_honors_instant_cancel() {
        let nonce = generate_lyber_pairing_nonce_b64url().unwrap();
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 120;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            serve_lyber_pairing_once(listener, nonce, expires, cancel_rx).await
        });
        let _ = cancel_tx.send(true);
        let result = srv.await.unwrap().unwrap();
        assert_eq!(result, None);
    }
}
