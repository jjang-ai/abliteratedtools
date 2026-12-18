// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::safe_truncate_prefix;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::time::Duration;
use url::Url;

pub const CURRENT_APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const PRIMARY_MANIFEST_URL: &str = "https://abliterated.tools/version.json";
const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/jjang-ai/abliteratedtools/releases/latest";
const GITHUB_RELEASES_LIST_URL: &str =
    "https://api.github.com/repos/jjang-ai/abliteratedtools/releases?per_page=20";
const MAX_UPDATE_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_GITHUB_RELEASES_LIST_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub download_url: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub sha256: Option<String>,
    pub source: String,
    pub checked_at: String,
    #[serde(default)]
    pub is_prerelease: bool,
    #[serde(default)]
    pub channel: String,
    pub error: Option<String>,
}

pub fn is_prerelease_semver(raw: &str) -> bool {
    parse_semver(raw).is_some_and(|p| p.pre.is_some())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreIdentifier {
    Numeric(u64),
    Alpha(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<PreIdentifier>>,
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let (without_build, build_meta) = match stripped.split_once('+') {
        Some((l, r)) => (l, Some(r)),
        None => (stripped, None),
    };
    if let Some(meta) = build_meta {
        if meta.is_empty()
            || !meta
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
    }
    let (core, pre_raw) = match without_build.split_once('-') {
        Some((l, r)) => (l, Some(r)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_u64 = |s: &str| -> Option<u64> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return None;
        }
        s.parse::<u64>().ok()
    };
    let major = parse_u64(major_s)?;
    let minor = parse_u64(minor_s)?;
    let patch = parse_u64(patch_s)?;

    let pre = match pre_raw {
        None => None,
        Some(p) => {
            if p.is_empty() {
                return None;
            }
            let mut ids = Vec::new();
            for seg in p.split('.') {
                if seg.is_empty()
                    || !seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return None;
                }
                if seg.bytes().all(|b| b.is_ascii_digit()) {
                    if seg.len() > 1 && seg.starts_with('0') {
                        return None;
                    }
                    ids.push(PreIdentifier::Numeric(seg.parse::<u64>().ok()?));
                } else {
                    ids.push(PreIdentifier::Alpha(seg.to_ascii_lowercase()));
                }
            }
            Some(ids)
        }
    };

    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

pub fn normalize_semver(raw: &str) -> Option<String> {
    let parsed = parse_semver(raw)?;
    let mut s = format!("{}.{}.{}", parsed.major, parsed.minor, parsed.patch);
    if let Some(pre) = parsed.pre {
        s.push('-');
        let rendered: Vec<String> = pre
            .into_iter()
            .map(|id| match id {
                PreIdentifier::Numeric(n) => n.to_string(),
                PreIdentifier::Alpha(a) => a,
            })
            .collect();
        s.push_str(&rendered.join("."));
    }
    Some(s)
}

pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    let pa = parse_semver(a)?;
    let pb = parse_semver(b)?;
    let core = (pa.major, pa.minor, pa.patch).cmp(&(pb.major, pb.minor, pb.patch));
    if core != Ordering::Equal {
        return Some(core);
    }
    match (pa.pre, pb.pre) {
        (None, None) => Some(Ordering::Equal),
        (None, Some(_)) => Some(Ordering::Greater),
        (Some(_), None) => Some(Ordering::Less),
        (Some(la), Some(lb)) => {
            for (ia, ib) in la.iter().zip(lb.iter()) {
                let ord = match (ia, ib) {
                    (PreIdentifier::Numeric(x), PreIdentifier::Numeric(y)) => x.cmp(y),
                    (PreIdentifier::Numeric(_), PreIdentifier::Alpha(_)) => Ordering::Less,
                    (PreIdentifier::Alpha(_), PreIdentifier::Numeric(_)) => Ordering::Greater,
                    (PreIdentifier::Alpha(x), PreIdentifier::Alpha(y)) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return Some(ord);
                }
            }
            Some(la.len().cmp(&lb.len()))
        }
    }
}

fn is_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn sanitize_update_text(raw: &str, max_chars: usize) -> Option<String> {
    let clean: String = raw
        .chars()
        .filter(|&c| !is_bidi_char(c) && (!c.is_control() || c == '\n'))
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(safe_truncate_prefix(trimmed, max_chars))
    }
}

fn sanitize_sha256(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Strictly validates URLs returned by remote update feeds so only official
/// `abliterated.tools` or `github.com/jjang-ai/abliteratedtools/releases/...` HTTPS URLs are ever accepted.
pub fn is_safe_update_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return false;
    }
    if trimmed.chars().any(|c| c.is_control() || is_bidi_char(c) || c.is_whitespace()) {
        return false;
    }
    let raw_lower = trimmed.to_ascii_lowercase();
    if trimmed.contains("..")
        || trimmed.contains('\\')
        || raw_lower.contains("%2e")
        || raw_lower.contains("%2f")
        || raw_lower.contains("%5c")
    {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let path = parsed.path();
    let path_lower = path.to_ascii_lowercase();
    if path.contains("..")
        || path.contains('\\')
        || path_lower.contains("%2e")
        || path_lower.contains("%2f")
        || path_lower.contains("%5c")
    {
        return false;
    }
    match host {
        "abliterated.tools" | "www.abliterated.tools" => true,
        "github.com" => {
            path == "/jjang-ai/abliteratedtools/releases"
                || path.starts_with("/jjang-ai/abliteratedtools/releases/")
        }
        _ => false,
    }
}

fn extract_manifest_entry(
    entry: &Value,
    current_version: &str,
    checked_at: String,
    channel: &str,
    allow_prerelease: bool,
) -> Result<AppUpdateCheckResult, String> {
    let raw_ver = entry
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| "Update manifest missing version".to_string())?;
    let latest_version = normalize_semver(raw_ver)
        .ok_or_else(|| "Update manifest contains invalid semantic version".to_string())?;
    let is_pre = is_prerelease_semver(&latest_version);
    if is_pre && !allow_prerelease {
        return Err("Ignoring prerelease version on stable update channel".to_string());
    }
    let update_available =
        compare_semver(&latest_version, current_version) == Some(Ordering::Greater);

    let release_url = entry
        .get("releaseUrl")
        .or_else(|| entry.get("release_url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| is_safe_update_url(u))
        .map(String::from)
        .or_else(|| Some("https://abliterated.tools/#platforms".to_string()));

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let (arch_dl_key, platform_dl_key, arch_sha_key, fallback_sha_key) =
        ("macosArm64DmgUrl", Some("macosDmgUrl"), "macosArm64Sha256", Some("sha256"));
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    let (arch_dl_key, platform_dl_key, arch_sha_key, fallback_sha_key) =
        ("macosX64DmgUrl", Some("macosDmgUrl"), "macosX64Sha256", None);
    #[cfg(all(target_os = "macos", not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
    let (arch_dl_key, platform_dl_key, arch_sha_key, fallback_sha_key) =
        ("macosDmgUrl", None, "sha256", None);
    #[cfg(target_os = "windows")]
    let (arch_dl_key, platform_dl_key, arch_sha_key, fallback_sha_key) =
        ("windowsX64Url", Some("windowsUrl"), "windowsX64Sha256", Some("windowsSha256"));
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let (arch_dl_key, platform_dl_key, arch_sha_key, fallback_sha_key) =
        ("linuxUrl", None, "linuxSha256", None);

    let url_matches_host_os = |u: &str| -> bool {
        let low = u.to_ascii_lowercase();
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            !low.ends_with(".exe")
                && !low.ends_with(".msi")
                && !low.ends_with(".appimage")
                && !low.ends_with(".deb")
                && !low.ends_with(".rpm")
                && !low.contains("-arm64.dmg")
                && !low.contains("_aarch64.dmg")
        }
        #[cfg(all(target_os = "macos", not(target_arch = "x86_64")))]
        {
            !low.ends_with(".exe")
                && !low.ends_with(".msi")
                && !low.ends_with(".appimage")
                && !low.ends_with(".deb")
                && !low.ends_with(".rpm")
        }
        #[cfg(target_os = "windows")]
        {
            !low.ends_with(".dmg")
                && !low.ends_with(".appimage")
                && !low.ends_with(".deb")
                && !low.ends_with(".rpm")
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            !low.ends_with(".dmg") && !low.ends_with(".exe") && !low.ends_with(".msi")
        }
    };

    let matched_arch_dl = entry
        .get(arch_dl_key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| is_safe_update_url(u) && url_matches_host_os(u))
        .map(String::from);
    let matched_platform_dl = platform_dl_key
        .and_then(|k| entry.get(k))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| is_safe_update_url(u) && url_matches_host_os(u))
        .map(String::from);
    let matched_generic_dl = entry
        .get("downloadUrl")
        .or_else(|| entry.get("download_url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| is_safe_update_url(u) && url_matches_host_os(u))
        .map(String::from);

    let (download_url, sha256) = if let Some(u) = matched_arch_dl {
        let s = sanitize_sha256(
            entry
                .get(arch_sha_key)
                .or_else(|| fallback_sha_key.and_then(|fk| entry.get(fk)))
                .and_then(Value::as_str),
        );
        (Some(u), s)
    } else if let Some(u) = matched_platform_dl.or(matched_generic_dl) {
        let s = sanitize_sha256(
            fallback_sha_key
                .and_then(|fk| entry.get(fk))
                .and_then(Value::as_str),
        );
        (Some(u), s)
    } else {
        (release_url.clone(), None)
    };

    let release_notes = entry
        .get("notes")
        .or_else(|| entry.get("releaseNotes"))
        .and_then(Value::as_str)
        .and_then(|s| sanitize_update_text(s, 1_200));

    let published_at = entry
        .get("publishedAt")
        .or_else(|| entry.get("published_at"))
        .and_then(Value::as_str)
        .and_then(|s| sanitize_update_text(s, 48));

    Ok(AppUpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: Some(latest_version),
        update_available,
        release_url,
        download_url,
        release_notes,
        published_at,
        sha256,
        source: "manifest".to_string(),
        checked_at,
        is_prerelease: is_pre,
        channel: channel.to_string(),
        error: None,
    })
}

fn parse_manifest_payload(
    body: &[u8],
    current_version: &str,
    checked_at: String,
    include_prereleases: bool,
) -> Result<AppUpdateCheckResult, String> {
    let val: Value = serde_json::from_slice(body).map_err(|e| format!("Invalid update manifest JSON: {e}"))?;
    let stable = extract_manifest_entry(&val, current_version, checked_at.clone(), "stable", false);
    if include_prereleases {
        if let Some(beta_obj) = val.get("beta").filter(|v| v.is_object()) {
            if let Ok(beta_res) =
                extract_manifest_entry(beta_obj, current_version, checked_at, "beta", true)
            {
                match stable {
                    Ok(stable_res) => {
                        let pick_beta = match (
                            beta_res.latest_version.as_deref(),
                            stable_res.latest_version.as_deref(),
                        ) {
                            (Some(bv), Some(sv)) => compare_semver(bv, sv) == Some(Ordering::Greater),
                            (Some(_), None) => true,
                            _ => false,
                        };
                        return Ok(if pick_beta { beta_res } else { stable_res });
                    }
                    Err(_) => return Ok(beta_res),
                }
            }
        }
    }
    stable
}

fn parse_github_release_obj(
    val: &Value,
    current_version: &str,
    checked_at: String,
    include_prereleases: bool,
) -> Result<AppUpdateCheckResult, String> {
    if val.get("draft").and_then(Value::as_bool).unwrap_or(false) {
        return Err("Ignoring draft release".into());
    }
    let gh_prerelease = val.get("prerelease").and_then(Value::as_bool).unwrap_or(false);
    let raw_ver = val
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "GitHub release missing tag_name".to_string())?;
    let latest_version = normalize_semver(raw_ver)
        .ok_or_else(|| "GitHub release tag is not valid SemVer".to_string())?;
    let is_pre = gh_prerelease || is_prerelease_semver(&latest_version);
    if is_pre && !include_prereleases {
        return Err("Ignoring prerelease tag on stable channel".into());
    }
    let update_available =
        compare_semver(&latest_version, current_version) == Some(Ordering::Greater);

    let release_url = val
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| is_safe_update_url(u))
        .map(String::from)
        .or_else(|| Some("https://github.com/jjang-ai/abliteratedtools/releases".to_string()));

    let (asset_dl, asset_sha256) = val
        .get("assets")
        .and_then(Value::as_array)
        .and_then(|assets| {
            let mut fallback: Option<(String, Option<String>)> = None;
            for a in assets {
                let Some(name) = a.get("name").and_then(Value::as_str).map(str::to_ascii_lowercase) else {
                    continue;
                };
                #[cfg(target_os = "macos")]
                let matches_os = name.ends_with(".dmg");
                #[cfg(target_os = "windows")]
                let matches_os = name.ends_with(".msi") || name.ends_with(".exe");
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                let matches_os = name.ends_with(".appimage") || name.ends_with(".deb") || name.ends_with(".rpm");
                if !matches_os {
                    continue;
                }
                let Some(dl) = a.get("browser_download_url").and_then(Value::as_str).map(str::trim) else {
                    continue;
                };
                if !is_safe_update_url(dl) {
                    continue;
                }
                let digest_sha = a
                    .get("digest")
                    .and_then(Value::as_str)
                    .and_then(|d| d.trim().strip_prefix("sha256:"))
                    .and_then(|hex_str| sanitize_sha256(Some(hex_str)));
                let is_arm64_name = name.contains("arm64") || name.contains("aarch64");
                let is_x64_name = name.contains("x86_64") || name.contains("x64") || name.contains("amd64");
                #[cfg(target_arch = "aarch64")]
                let (matches_arch, conflicts_arch) = (is_arm64_name, is_x64_name && !name.contains("universal"));
                #[cfg(target_arch = "x86_64")]
                let (matches_arch, conflicts_arch) = (is_x64_name, is_arm64_name && !name.contains("universal"));
                #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                let (matches_arch, conflicts_arch) = (false, is_arm64_name || is_x64_name);
                if matches_arch {
                    return Some((dl.to_string(), digest_sha));
                }
                if !conflicts_arch && fallback.is_none() {
                    fallback = Some((dl.to_string(), digest_sha));
                }
            }
            fallback
        })
        .map(|(u, s)| (Some(u), s))
        .unwrap_or((None, None));

    let release_notes = val
        .get("body")
        .and_then(Value::as_str)
        .and_then(|s| sanitize_update_text(s, 1_200));

    let published_at = val
        .get("published_at")
        .and_then(Value::as_str)
        .and_then(|s| sanitize_update_text(s, 48));

    Ok(AppUpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: Some(latest_version),
        update_available,
        release_url: release_url.clone(),
        download_url: asset_dl.or(release_url),
        release_notes,
        published_at,
        sha256: asset_sha256,
        source: "github".to_string(),
        checked_at,
        is_prerelease: is_pre,
        channel: if is_pre { "beta".to_string() } else { "stable".to_string() },
        error: None,
    })
}

fn parse_github_release_payload(
    body: &[u8],
    current_version: &str,
    checked_at: String,
    include_prereleases: bool,
) -> Result<AppUpdateCheckResult, String> {
    let val: Value = serde_json::from_slice(body).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    if let Some(arr) = val.as_array() {
        let mut best: Option<AppUpdateCheckResult> = None;
        for item in arr {
            if let Ok(cand) = parse_github_release_obj(item, current_version, checked_at.clone(), include_prereleases) {
                let replace = match (&best, &cand.latest_version) {
                    (None, _) => true,
                    (Some(cur), Some(cv)) => cur
                        .latest_version
                        .as_deref()
                        .is_none_or(|bv| compare_semver(cv, bv) == Some(Ordering::Greater)),
                    _ => false,
                };
                if replace {
                    best = Some(cand);
                }
            }
        }
        return best.ok_or_else(|| "No eligible GitHub releases found".to_string());
    }
    parse_github_release_obj(&val, current_version, checked_at, include_prereleases)
}

async fn fetch_bounded_json(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("Network request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let mut buf = Vec::with_capacity(4096);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Stream read failed: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "Update manifest exceeded {} KiB safety limit",
                max_bytes / 1024
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Checks for newer releases via the official `abliterated.tools/version.json` manifest
/// with fallback to GitHub Releases API. Sends zero telemetry or user/workspace identifiers.
/// When `include_prereleases` is true (or the running build itself is a prerelease), evaluates
/// both stable and opt-in beta channels and selects the highest SemVer.
pub async fn check_for_app_update(include_prereleases: bool) -> AppUpdateCheckResult {
    let checked_at = chrono::Utc::now().to_rfc3339();
    let current = normalize_semver(CURRENT_APP_VERSION).unwrap_or_else(|| CURRENT_APP_VERSION.to_string());
    // Honor the operator's explicit `include_prereleases` preference so users running a beta
    // build can opt out of future betas and graduate cleanly to the next stable GA release.
    let effective_beta = include_prereleases;
    let default_channel = if effective_beta { "beta" } else { "stable" }.to_string();

    let is_safe_update_feed_redirect = |u: &Url| -> bool {
        if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() || u.port().is_some() {
            return false;
        }
        match u.host_str() {
            Some("abliterated.tools" | "www.abliterated.tools") => true,
            Some("api.github.com") => u.path().starts_with("/repos/jjang-ai/abliteratedtools/") || u.path().starts_with("/repositories/"),
            _ => false,
        }
    };
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 3 {
            attempt.error("Too many redirects on update feed")
        } else if is_safe_update_feed_redirect(attempt.url()) {
            attempt.follow()
        } else {
            attempt.error("Blocked redirect to untrusted host on update feed")
        }
    });
    let client = match reqwest::Client::builder()
        .https_only(true)
        .redirect(redirect_policy)
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(6))
        .user_agent(format!("abliterated.tools/{current}"))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return AppUpdateCheckResult {
                current_version: current,
                latest_version: None,
                update_available: false,
                release_url: None,
                download_url: None,
                release_notes: None,
                published_at: None,
                sha256: None,
                source: "offline".to_string(),
                checked_at,
                is_prerelease: false,
                channel: default_channel,
                error: Some(format!("HTTP client initialization failed: {e}")),
            };
        }
    };

    let primary_err = match fetch_bounded_json(&client, PRIMARY_MANIFEST_URL, MAX_UPDATE_MANIFEST_BYTES).await {
        Ok(bytes) => match parse_manifest_payload(&bytes, &current, checked_at.clone(), effective_beta) {
            Ok(res) => return res,
            Err(e) => e,
        },
        Err(e) => e,
    };

    let (gh_url, gh_cap) = if effective_beta {
        (GITHUB_RELEASES_LIST_URL, MAX_GITHUB_RELEASES_LIST_BYTES)
    } else {
        (GITHUB_LATEST_RELEASE_URL, MAX_UPDATE_MANIFEST_BYTES)
    };
    let gh_err = match fetch_bounded_json(&client, gh_url, gh_cap).await {
        Ok(bytes) => match parse_github_release_payload(&bytes, &current, checked_at.clone(), effective_beta) {
            Ok(res) => return res,
            Err(e) => e,
        },
        Err(e) => e,
    };

    AppUpdateCheckResult {
        current_version: current,
        latest_version: None,
        update_available: false,
        release_url: None,
        download_url: None,
        release_notes: None,
        published_at: None,
        sha256: None,
        source: "offline".to_string(),
        checked_at,
        is_prerelease: false,
        channel: default_channel,
        error: Some(format!(
            "Update feed unreachable ({primary_err}; fallback: {gh_err})"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_stable_prerelease_and_invalid_versions() {
        assert_eq!(compare_semver("0.1.0", "0.1.0"), Some(Ordering::Equal));
        assert_eq!(compare_semver("v0.2.0", "0.1.0"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.10.0", "0.2.0"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.2.0", "0.2.0-rc.1"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.2.0-rc.2", "0.2.0-rc.1"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.2.0-beta.1", "0.1.9"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.1.0+build.5", "0.1.0"), Some(Ordering::Equal));
        assert_eq!(compare_semver("01.0.0", "0.1.0"), None);
        assert_eq!(compare_semver("0.2.0-01", "0.1.0"), None);
        assert_eq!(compare_semver("not-a-version", "0.1.0"), None);
        assert_eq!(compare_semver("0.1", "0.1.0"), None);
    }

    #[test]
    fn safe_update_url_strictly_confines_to_official_https_origins() {
        assert!(is_safe_update_url("https://abliterated.tools/#download"));
        assert!(is_safe_update_url("https://abliterated.tools/version.json"));
        assert!(is_safe_update_url(
            "https://github.com/jjang-ai/abliteratedtools/releases/tag/v0.2.0"
        ));
        assert!(is_safe_update_url(
            "https://github.com/jjang-ai/abliteratedtools/releases/download/v0.2.0/abliterated.tools-0.2.0-arm64.dmg"
        ));
        assert!(!is_safe_update_url("http://abliterated.tools/#download"));
        assert!(!is_safe_update_url("https://evil.example/abliterated.tools"));
        assert!(!is_safe_update_url("https://github.com/other/repo/releases/latest"));
        assert!(!is_safe_update_url("https://abliterated.tools/downloads/../../x"));
        assert!(!is_safe_update_url(
            "https://github.com/jjang-ai/abliteratedtools/releases/tag/../latest"
        ));
        assert!(!is_safe_update_url(
            "https://github.com/jjang-ai/abliteratedtools/releases/../../evil/repo"
        ));
        assert!(!is_safe_update_url(
            "https://github.com/jjang-ai/abliteratedtools/releases/%2e%2e/evil"
        ));
        assert!(!is_safe_update_url("https://user:pass@abliterated.tools/"));
        assert!(!is_safe_update_url("https://abliterated.tools:8443/"));
        assert!(!is_safe_update_url("javascript:alert(1)"));
    }

    #[test]
    fn manifest_parser_validates_fields_sanitizes_notes_and_rejects_bad_urls() {
        let json = serde_json::json!({
            "version": "v0.2.0",
            "publishedAt": "2026-12-20",
            "releaseUrl": "https://evil.example/phish",
            "downloadUrl": "https://abliterated.tools/#platforms",
            "sha256": "95567cb71e5caa48eae7e304405b7188f52eae9b6b85ac60012eaede07ddf281",
            "notes": "Faster Swarm\u{202E} + Web3 updates\0"
        });
        let res = parse_manifest_payload(
            json.to_string().as_bytes(),
            "0.1.0",
            "2026-12-20T00:00:00Z".into(),
            false,
        )
        .expect("valid manifest");
        assert!(res.update_available);
        assert_eq!(res.latest_version.as_deref(), Some("0.2.0"));
        assert!(!res.is_prerelease);
        assert_eq!(res.channel, "stable");
        // Evil releaseUrl must fall back to official abliterated.tools
        assert_eq!(
            res.release_url.as_deref(),
            Some("https://abliterated.tools/#platforms")
        );
        assert_eq!(
            res.download_url.as_deref(),
            Some("https://abliterated.tools/#platforms")
        );
        assert_eq!(res.release_notes.as_deref(), Some("Faster Swarm + Web3 updates"));
        assert_eq!(
            res.sha256.as_deref(),
            Some("95567cb71e5caa48eae7e304405b7188f52eae9b6b85ac60012eaede07ddf281")
        );

        // Beta channel isolation: stable users stay on 0.1.0; opt-in beta users see 0.1.1-beta.1
        let with_beta = serde_json::json!({
            "version": "0.1.0",
            "downloadUrl": "https://abliterated.tools/downloads/abliterated.tools-0.1.0-arm64.dmg",
            "beta": {
                "version": "0.1.1-beta.1",
                "downloadUrl": "https://abliterated.tools/downloads/abliterated.tools-0.1.1-beta.1-arm64.dmg",
                "notes": "Beta polish"
            }
        });
        let stable_only = parse_manifest_payload(
            with_beta.to_string().as_bytes(),
            "0.1.0",
            "2026-12-20T00:00:00Z".into(),
            false,
        )
        .expect("stable check");
        assert!(!stable_only.update_available);
        assert_eq!(stable_only.latest_version.as_deref(), Some("0.1.0"));

        let beta_opted = parse_manifest_payload(
            with_beta.to_string().as_bytes(),
            "0.1.0",
            "2026-12-20T00:00:00Z".into(),
            true,
        )
        .expect("beta check");
        assert!(beta_opted.update_available);
        assert!(beta_opted.is_prerelease);
        assert_eq!(beta_opted.channel, "beta");
        assert_eq!(beta_opted.latest_version.as_deref(), Some("0.1.1-beta.1"));
    }
}
