// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::secrets::{
    detect_local_lyber_key, get_provider_key_async, list_key_statuses, set_provider_key,
};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use uuid::Uuid;

pub const LYBER_LOGIN_WEB_URL: &str = "https://www.lyber.ai/login/?next=/dashboard/";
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
            status.error = Some(if code == 401 || code == 403 {
                "Stored Lyber API key was rejected or revoked — sign in with Lyber.ai to reconnect.".to_string()
            } else {
                format!("Lyber credits endpoint returned HTTP {code}")
            });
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

    if target_account_id.is_none() {
        // Brand-new account: check access approval via `lyber_my_access` (`Content-Profile: lyber_api`)
        let access_val =
            call_supabase_lyber_rpc(&client, &access_token, "lyber_my_access", &json!({})).await?;
        let access_status = access_val
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|row| row.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("pending");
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
            .and_then(|j| {
                j.get("subscription")
                    .and_then(|s| s.get("plan"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            }),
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
    // account AND authenticates cleanly against `/v1/credits`, keep it without burning a slot!
    let prev_stored_key = get_provider_key_async("lyber").await;
    let mut provisioned_key_name: Option<String> = None;
    let mut key_ready = false;

    if let Some(ref existing_secret) = prev_stored_key {
        if let Some(tail4) = safe_ascii_key_tail4(existing_secret) {
            if let Some(matched_row) = existing_named_keys.iter().find(|row| {
                row.get("revoked_at").is_none_or(Value::is_null)
                    && row.get("hint").and_then(|v| v.as_str()) == Some(tail4)
            }) {
                if is_valid_lyber_prepaid_key(existing_secret) {
                    let digest = sha256_lowercase_hex(existing_secret);
                    let _ = call_supabase_lyber_rpc(
                        &client,
                        &access_token,
                        "lyber_bind_access_key",
                        &json!({ "p_key_sha256": digest }),
                    )
                    .await;
                }
                if let Ok(probe) = client
                    .get(format!("{LYBER_API_ORIGIN}/v1/credits"))
                    .bearer_auth(existing_secret)
                    .send()
                    .await
                {
                    if probe.status().is_success() {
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

    // 4B. Primary path: create dedicated named key `"abliterated.tools"` when slots allow (< max)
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

        if bind_res.is_ok() {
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
                _ => {
                    // Roll back unused access binding and restore previous stored key if any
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
        } else {
            let restore_prev = prev_stored_key.clone().unwrap_or_default();
            let _ =
                tokio::task::spawn_blocking(move || set_provider_key("lyber", &restore_prev)).await;
        }
    }

    // 4C. Zero-slot fallback (`3/3` active keys): idempotent `/v1/account/web-access`
    if !key_ready && role == "owner" && web_access_supported {
        let web_resp = client
            .post(format!("{LYBER_ACCOUNT_ORIGIN}/v1/account/web-access"))
            .header("X-Lyber-Account", &account_id)
            .bearer_auth(&access_token)
            .json(&json!({}))
            .send()
            .await
            .map_err(|e| format!("Lyber web-access key retrieval failed: {e}"))?;
        if web_resp.status().is_success() {
            let web_json: Value = web_resp
                .json()
                .await
                .map_err(|e| format!("Invalid web-access payload: {e}"))?;
            if let Some(web_key) = web_json.get("api_key").and_then(|v| v.as_str()) {
                if is_valid_lyber_prepaid_key(web_key) {
                    let digest = sha256_lowercase_hex(web_key);
                    let _ = call_supabase_lyber_rpc(
                        &client,
                        &access_token,
                        "lyber_bind_access_key",
                        &json!({ "p_key_sha256": digest }),
                    )
                    .await;
                    let key_owned = web_key.to_string();
                    tokio::task::spawn_blocking(move || set_provider_key("lyber", &key_owned))
                        .await
                        .map_err(|e| format!("Keychain save task failed: {e}"))??;
                    key_ready = true;
                    provisioned_key_name = Some("Lyber web app".to_string());
                }
            }
        }
    }

    if !key_ready {
        return Err(if active_keys_count >= max_keys_count {
            format!(
                "Your Lyber.ai account already has {active_keys_count}/{max_keys_count} active API keys. Revoke an unused key at lyber.ai/dashboard/keys or paste an existing key."
            )
        } else {
            "Could not provision a Lyber.ai API key for this account (owner role required)."
                .to_string()
        });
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
}
