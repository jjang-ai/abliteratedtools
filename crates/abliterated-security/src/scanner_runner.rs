// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::scope::{
    evaluate_scope_with_policy, has_port_scoped_deny_for_host, is_valid_rfc1035_hostname, ScopeRule,
};
use crate::tools::find_binary;
use abliterated_platform::{
    is_protected_credential_path, normalize_path_for_compare, safe_truncate_prefix,
    scrubbed_worker_env,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use url::Url;
use uuid::Uuid;

static ACTIVE_SCANNER_PIDS: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();

fn active_scanner_pids() -> &'static Mutex<HashSet<u32>> {
    ACTIVE_SCANNER_PIDS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Terminates all currently running external CLI scanner process groups (nmap/nuclei/semgrep/gitleaks).
pub fn cancel_active_scanners() -> usize {
    let pids: Vec<u32> = {
        let mut g = match active_scanner_pids().lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        g.drain().collect()
    };
    let count = pids.len();
    for pid in pids {
        abliterated_platform::unregister_active_child_pgid(pid);
        #[cfg(unix)]
        if pid > 0 && pid <= i32::MAX as u32 {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        #[cfg(windows)]
        if pid > 0 {
            if let Some(tk_bin) = abliterated_platform::resolve_in_path("taskkill.exe") {
                let mut tk = std::process::Command::new(tk_bin);
                abliterated_platform::configure_no_window_std(&mut tk);
                let _ = tk
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
    }
    count
}

const MAX_SCANNER_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCANNER_STDERR_BYTES: usize = 4 * 1024 * 1024;
const MAX_SCANNER_ROWS: usize = 1_000;

async fn read_pipe_into_shared<R: AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
    buf: std::sync::Arc<tokio::sync::Mutex<Vec<u8>>>,
) {
    let mut scratch = [0u8; 8192];
    loop {
        match reader.read(&mut scratch).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut out = buf.lock().await;
                let remaining = cap.saturating_sub(out.len());
                if remaining > 0 {
                    out.extend_from_slice(&scratch[..n.min(remaining)]);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerRunRequest {
    pub tool_id: String, // "semgrep" | "gitleaks" | "trivy" | "slither" | "aderyn" | "forge" | "nmap" | "nuclei" | "httpx" | "subfinder" | "katana"
    pub workspace_root: String,
    pub target: Option<String>,
    pub scope_rules: Vec<ScopeRule>,
    pub scrub_env: bool,
    #[serde(default)]
    pub mandatory_scope_attestation: bool,
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub service_version: Option<bool>,
    #[serde(default)]
    pub scan_git: Option<bool>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_rate: Option<u32>,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub include_info: Option<bool>,
    #[serde(default)]
    pub follow_redirects: Option<bool>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerFindingRow {
    pub id: String,
    pub tool: String,
    pub severity: String, // "critical" | "high" | "medium" | "low" | "info"
    pub title: String,
    pub target: String,
    pub detail: String,
    pub file_path: Option<String>,
    pub line_number: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerRunResult {
    pub ok: bool,
    pub blocked_by_scope: bool,
    pub tool_id: String,
    pub command_preview: String,
    pub duration_ms: u64,
    pub rows: Vec<ScannerFindingRow>,
    pub raw_summary: String,
    pub error: Option<String>,
    #[serde(default)]
    pub partial: bool,
}

/// Validates and normalizes a network scanner target, blocking flag injection & URL userinfo bypasses.
pub fn validate_network_scanner_target(raw: &str) -> Result<(Url, String), String> {
    let target_clean = raw.trim();
    if target_clean.is_empty() {
        return Err("Target host or URL is required for network scanners.".to_string());
    }
    if target_clean.starts_with('-') {
        return Err("Network target cannot start with '-' (flag injection blocked).".to_string());
    }
    if target_clean
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | '*' | ';' | '&' | '|' | '$' | '`' | '>' | '<'))
    {
        return Err("Invalid characters in network target.".to_string());
    }

    let lower = target_clean.to_ascii_lowercase();
    let explicit_port = extract_explicit_port_from_raw(target_clean);
    let default_scheme = if lower.starts_with("http://") || lower.starts_with("https://") {
        ""
    } else {
        let is_bare_v6_loopback = target_clean
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
        let host_part = if is_bare_v6_loopback || lower.starts_with("[::1]") {
            "::1"
        } else {
            lower
                .trim_start_matches('[')
                .split([']', ':', '/'])
                .next()
                .unwrap_or("")
        };
        let is_local = matches!(host_part, "localhost" | "127.0.0.1" | "::1")
            || host_part.ends_with(".local")
            || host_part.ends_with(".localhost");
        if is_local || matches!(explicit_port, Some(p) if p != 443 && p != 8443) {
            "http://"
        } else {
            "https://"
        }
    };
    let probe_str = if default_scheme.is_empty() {
        target_clean.to_string()
    } else if target_clean.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("{default_scheme}[{target_clean}]")
    } else {
        format!("{default_scheme}{target_clean}")
    };

    let parsed = Url::parse(&probe_str).map_err(|e| format!("Invalid target URL/host: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("Unsupported URL scheme '{}'", parsed.scheme()));
    }
    if parsed.as_str().contains(',') || parsed.as_str().contains('*') {
        return Err("Comma and wildcard characters are forbidden in scanner targets.".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL userinfo ('user@host') is forbidden in scanner targets.".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Target URL missing host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('-')
        || (host.parse::<IpAddr>().is_err() && !is_valid_rfc1035_hostname(&host))
    {
        return Err("Invalid RFC-1035 host or IP extracted from scanner target.".to_string());
    }
    Ok((parsed, host))
}

fn extract_explicit_port_from_raw(raw_target: &str) -> Option<u16> {
    let trimmed = raw_target.trim();
    let without_scheme = if let Some(idx) = trimmed.find("://") {
        &trimmed[idx + 3..]
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or(without_scheme);
    if let Some(rest) = authority.strip_prefix('[') {
        let (_, tail) = rest.split_once(']')?;
        let port_str = tail.strip_prefix(':')?;
        return port_str.parse::<u16>().ok().filter(|&p| p > 0);
    }
    if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        return None;
    }
    let (h, port_str) = authority.rsplit_once(':')?;
    if !h.is_empty() && !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) {
        port_str.parse::<u16>().ok().filter(|&p| p > 0)
    } else {
        None
    }
}

/// Resolves safe nmap port arguments honoring port-restricted RoE allow/deny rules.
/// Only permits `--top-ports 50` when host-wide scope is allowed and no port-scoped DENY targets the host.
pub(crate) fn resolve_nmap_port_args(
    raw_target: &str,
    parsed: &Url,
    host: &str,
    scope_rules: &[ScopeRule],
    mandatory_allowlist: bool,
) -> Result<Vec<String>, String> {
    let host_wide = evaluate_scope_with_policy(host, scope_rules, mandatory_allowlist).allowed;
    let has_port_deny = has_port_scoped_deny_for_host(host, scope_rules);
    if host_wide && !has_port_deny {
        return Ok(vec!["--top-ports".into(), "50".into()]);
    }
    if let Some(explicit_port) = parsed.port().or_else(|| extract_explicit_port_from_raw(raw_target)) {
        return Ok(vec!["-p".into(), explicit_port.to_string()]);
    }
    Err(
        "Host-wide nmap port scan blocked: active RoE restricts ports or scheme on this host. Specify an explicit allowed host:port target."
            .to_string(),
    )
}

/// Runs an installed local security CLI tool with strict RoE scope enforcement (for network tools)
/// and allowlist-scrubbed worker environment, parsing structured output into `ScannerFindingRow`s.
pub async fn run_structured_scanner(req: ScannerRunRequest) -> ScannerRunResult {
    let started = Instant::now();
    let is_network = matches!(
        req.tool_id.as_str(),
        "nmap" | "nuclei" | "httpx" | "subfinder" | "katana"
    );

    let ws_raw = req.workspace_root.trim().to_string();
    if ws_raw.is_empty() {
        return err_run(
            &req.tool_id,
            started,
            "Invalid or protected workspace_root rejected for scanner execution.",
        );
    }
    let canon_ws = match tokio::task::spawn_blocking(move || {
        let ws_path = Path::new(&ws_raw);
        if is_protected_credential_path(ws_path) {
            return Err("Invalid or protected workspace_root rejected for scanner execution.".to_string());
        }
        match std::fs::canonicalize(ws_path) {
            Ok(p) if p.is_dir() && !is_protected_credential_path(&p) => {
                Ok(normalize_path_for_compare(&p))
            }
            Ok(_) => Err("Scanner workspace_root must be an existing non-protected directory.".to_string()),
            Err(e) => Err(format!("Scanner workspace_root cannot be resolved: {e}")),
        }
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(msg)) => return err_run(&req.tool_id, started, &msg),
        Err(e) => return err_run(&req.tool_id, started, &format!("Workspace validation task failed: {e}")),
    };
    let canon_ws_str = canon_ws.to_string_lossy().to_string();

    let mut validated_url: Option<Url> = None;
    let mut validated_host: Option<String> = None;
    if is_network {
        let raw_target = req.target.as_deref().unwrap_or("");
        let (parsed, host) = match validate_network_scanner_target(raw_target) {
            Ok(v) => v,
            Err(msg) => return err_run(&req.tool_id, started, &msg),
        };
        // For nmap, when the operator supplies a bare host or host:port (no explicit scheme),
        // evaluate against both the normalized target and bare host so HTTP-only or host-wide
        // RoE rules are never falsely blocked by a synthesized scheme.
        let has_explicit_scheme = raw_target.trim().to_ascii_lowercase().starts_with("http://")
            || raw_target.trim().to_ascii_lowercase().starts_with("https://");
        let decision = if req.tool_id == "nmap" && !has_explicit_scheme {
            let d_parsed =
                evaluate_scope_with_policy(parsed.as_str(), &req.scope_rules, req.mandatory_scope_attestation);
            if d_parsed.allowed {
                d_parsed
            } else {
                let alt_scheme = if parsed.scheme() == "http" { "https" } else { "http" };
                let mut alt = parsed.clone();
                let _ = alt.set_scheme(alt_scheme);
                let d_alt = evaluate_scope_with_policy(
                    alt.as_str(),
                    &req.scope_rules,
                    req.mandatory_scope_attestation,
                );
                if d_alt.allowed { d_alt } else { d_parsed }
            }
        } else {
            evaluate_scope_with_policy(parsed.as_str(), &req.scope_rules, req.mandatory_scope_attestation)
        };
        if !decision.allowed {
            return ScannerRunResult {
                ok: false,
                blocked_by_scope: true,
                tool_id: req.tool_id,
                command_preview: format!("BLOCKED by RoE Scope Broker ({})", decision.reason),
                duration_ms: started.elapsed().as_millis() as u64,
                rows: Vec::new(),
                raw_summary: decision.reason.clone(),
                error: Some(format!("Out of RoE scope: {}", decision.reason)),
                partial: false,
            };
        }
        let probe_port = parsed.port_or_known_default().unwrap_or(80);
        if let Err(dns_err) = crate::scope::enforce_dns_deny_scope(&host, probe_port, &req.scope_rules).await {
            return ScannerRunResult {
                ok: false,
                blocked_by_scope: true,
                tool_id: req.tool_id,
                command_preview: format!("BLOCKED by DNS RoE Scope Check ({dns_err})"),
                duration_ms: started.elapsed().as_millis() as u64,
                rows: Vec::new(),
                raw_summary: dns_err.clone(),
                error: Some(format!("Out of RoE scope: {dns_err}")),
                partial: false,
            };
        }
        validated_url = Some(parsed);
        validated_host = Some(host);
    }

    let sanitize_flag_token = |raw: Option<&str>, allow_comma_dash: bool| -> Option<String> {
        let s = raw?.trim();
        if s.is_empty() || s.len() > 160 || s.starts_with('-') {
            return None;
        }
        if s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '/' | ':')
                || (allow_comma_dash && matches!(c, ',' | '-'))
        }) {
            Some(s.to_string())
        } else {
            None
        }
    };
    let sanitize_proxy_url = |raw: Option<&str>| -> Result<Option<String>, String> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let u = Url::parse(s).map_err(|e| format!("Invalid proxy_url '{s}': {e}"))?;
        if !matches!(u.scheme(), "http" | "https" | "socks5" | "socks5h") {
            return Err(format!("Unsupported proxy_url scheme '{}' (expected loopback http/https/socks5)", u.scheme()));
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err("proxy_url for external scanners must not include embedded credentials".into());
        }
        let host = u
            .host_str()
            .map(|h| h.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost") {
            return Err(format!(
                "BLOCKED proxy_url host '{host}': scanner proxy_url is restricted strictly to loopback (127.0.0.1 / ::1 / localhost) to prevent RoE/SSRF bypass"
            ));
        }
        let port = u
            .port_or_known_default()
            .ok_or_else(|| "proxy_url missing valid port".to_string())?;
        let matches_local_mitm = crate::proxy::active_local_proxy_port() == Some(port);
        let matches_pool_loopback = crate::proxy_pool::global_proxy_pool()
            .snapshot()
            .entries
            .iter()
            .any(|e| {
                e.enabled
                    && e.port == port
                    && matches!(
                        e.host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase().as_str(),
                        "127.0.0.1" | "::1" | "localhost"
                    )
            });
        if !matches_local_mitm && !matches_pool_loopback {
            return Err(format!(
                "BLOCKED proxy_url port {port}: must match the active local MITM proxy or an enabled loopback proxy in Proxy Pool"
            ));
        }
        Ok(Some(u.to_string()))
    };
    let validated_proxy_url = match sanitize_proxy_url(req.proxy_url.as_deref()) {
        Ok(p) => p,
        Err(reason) => {
            return ScannerRunResult {
                ok: false,
                blocked_by_scope: true,
                tool_id: req.tool_id,
                command_preview: format!("BLOCKED proxy_url ({reason})"),
                duration_ms: started.elapsed().as_millis() as u64,
                rows: Vec::new(),
                raw_summary: reason.clone(),
                error: Some(reason),
                partial: false,
            };
        }
    };
    // RAII cleanup guard for private 0700 temp directory + JSON reports written by gitleaks / aderyn
    struct TempReportGuard(Option<PathBuf>, Option<PathBuf>);
    impl Drop for TempReportGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = std::fs::remove_file(p);
            }
            if let Some(dir) = self.1.take() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
    let make_private_report_path = |prefix: &str| -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ablit-{prefix}-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let _ = std::fs::DirBuilder::new().mode(0o700).create(&dir);
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::create_dir_all(&dir);
        }
        let file = dir.join("report.json");
        (file, dir)
    };
    let mut temp_report_guard = TempReportGuard(None, None);
    let mut extra_warnings: Vec<String> = Vec::new();
    let mut redacted_header_values: Vec<String> = Vec::new();
    let local_scan_target = if !is_network {
        if let Some(sub) = req.target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if sub.starts_with('-') {
                return ScannerRunResult {
                    tool_id: req.tool_id,
                    ok: false,
                    blocked_by_scope: true,
                    command_preview: String::new(),
                    duration_ms: 0,
                    rows: Vec::new(),
                    raw_summary: String::new(),
                    partial: false,
                    error: Some(format!("Invalid scanner target path '{sub}' (leading '-' not permitted).")),
                };
            }
            let cand = if Path::new(sub).is_absolute() {
                std::path::PathBuf::from(sub)
            } else {
                canon_ws.join(sub)
            };
            let canon_sub = match std::fs::canonicalize(&cand) {
                Ok(p) => p,
                Err(e) => {
                    return ScannerRunResult {
                        tool_id: req.tool_id,
                        ok: false,
                        blocked_by_scope: false,
                        command_preview: String::new(),
                        duration_ms: 0,
                        rows: Vec::new(),
                        raw_summary: String::new(),
                        partial: false,
                        error: Some(format!("Scanner target path '{sub}' does not exist: {e}")),
                    };
                }
            };
            let norm_sub = normalize_path_for_compare(&canon_sub);
            if is_protected_credential_path(&canon_sub)
                || !abliterated_platform::path_starts_with_platform(&norm_sub, &canon_ws)
            {
                return ScannerRunResult {
                    tool_id: req.tool_id,
                    ok: false,
                    blocked_by_scope: true,
                    command_preview: String::new(),
                    duration_ms: 0,
                    rows: Vec::new(),
                    raw_summary: String::new(),
                    partial: false,
                    error: Some(format!(
                        "Blocked scanner target '{sub}': path escapes active workspace or enters a protected credential directory."
                    )),
                };
            }
            norm_sub.to_string_lossy().to_string()
        } else {
            canon_ws_str.clone()
        }
    } else {
        canon_ws_str.clone()
    };

    let sanitize_scanner_headers = |hdrs: Option<&HashMap<String, String>>| -> Vec<(String, String)> {
        let Some(map) = hdrs else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (k, v) in map.iter().take(16) {
            let kt: String = k.trim().chars().filter(|c| !matches!(c, '\r' | '\n' | '\0' | ':')).collect();
            let vt: String = v.trim().chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect();
            if !kt.is_empty() && !vt.is_empty() && kt.len() <= 128 && vt.len() <= 4096 {
                out.push((kt, vt));
            }
        }
        out
    };

    let (bin, args): (&str, Vec<String>) = match req.tool_id.as_str() {
        "semgrep" => {
            let cfg = match req.config.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                None => "auto".to_string(),
                Some(raw_cfg) => {
                    let is_safe_registry = raw_cfg == "auto"
                        || ((raw_cfg.starts_with("p/") || raw_cfg.starts_with("r/"))
                            && !raw_cfg.contains("..")
                            && raw_cfg.len() <= 160
                            && raw_cfg.chars().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-')
                            }));
                    if is_safe_registry {
                        raw_cfg.to_string()
                    } else if raw_cfg.contains("://") || raw_cfg.starts_with('-') {
                        let reason = format!(
                            "BLOCKED semgrep --config '{raw_cfg}': remote URLs and flag arguments are forbidden; use 'auto', 'p/<ruleset>', 'r/<rule>', or a workspace .yml/.yaml rules file"
                        );
                        return ScannerRunResult {
                            ok: false,
                            blocked_by_scope: true,
                            tool_id: req.tool_id,
                            command_preview: format!("BLOCKED semgrep config ({reason})"),
                            duration_ms: started.elapsed().as_millis() as u64,
                            rows: Vec::new(),
                            raw_summary: reason.clone(),
                            error: Some(reason),
                            partial: false,
                        };
                    } else {
                        let cand = if Path::new(raw_cfg).is_absolute() {
                            PathBuf::from(raw_cfg)
                        } else {
                            canon_ws.join(raw_cfg)
                        };
                        let lower_ext = cand
                            .extension()
                            .and_then(|e| e.to_str())
                            .map(|e| e.to_ascii_lowercase());
                        let valid_yaml = matches!(lower_ext.as_deref(), Some("yml" | "yaml"));
                        let canon_cfg = std::fs::canonicalize(&cand).ok().filter(|p| {
                            valid_yaml
                                && p.is_file()
                                && !is_protected_credential_path(p)
                                && abliterated_platform::path_starts_with_platform(
                                    &normalize_path_for_compare(p),
                                    &canon_ws,
                                )
                        });
                        match canon_cfg {
                            Some(p) => normalize_path_for_compare(&p).to_string_lossy().to_string(),
                            None => {
                                let reason = format!(
                                    "BLOCKED semgrep --config '{raw_cfg}': only 'auto', 'p/*', 'r/*', or a .yml/.yaml rules file inside the active workspace is permitted"
                                );
                                return ScannerRunResult {
                                    ok: false,
                                    blocked_by_scope: true,
                                    tool_id: req.tool_id,
                                    command_preview: format!("BLOCKED semgrep config ({reason})"),
                                    duration_ms: started.elapsed().as_millis() as u64,
                                    rows: Vec::new(),
                                    raw_summary: reason.clone(),
                                    error: Some(reason),
                                    partial: false,
                                };
                            }
                        }
                    }
                }
            };
            (
                "semgrep",
                vec![
                    "scan".into(),
                    "--json".into(),
                    "--quiet".into(),
                    "--config".into(),
                    cfg,
                    "--".into(),
                    local_scan_target.clone(),
                ],
            )
        }
        "gitleaks" => {
            let (report_file, report_dir) = make_private_report_path("gitleaks");
            let report_str = report_file.to_string_lossy().to_string();
            temp_report_guard.0 = Some(report_file);
            temp_report_guard.1 = Some(report_dir);
            let mut g_args = vec!["detect".into(), "--source".into(), local_scan_target.clone()];
            if !req.scan_git.unwrap_or(false) {
                g_args.push("--no-git".into());
            }
            g_args.extend([
                "--report-format".into(),
                "json".into(),
                "--report-path".into(),
                report_str,
            ]);
            ("gitleaks", g_args)
        }
        "trivy" => (
            "trivy",
            vec![
                "fs".into(),
                "--format".into(),
                "json".into(),
                "--quiet".into(),
                "--scanners".into(),
                "vuln,misconfig,secret".into(),
                local_scan_target.clone(),
            ],
        ),
        "slither" => (
            "slither",
            vec![
                local_scan_target.clone(),
                "--json".into(),
                "-".into(),
            ],
        ),
        "aderyn" => {
            let (report_file, report_dir) = make_private_report_path("aderyn");
            let report_str = report_file.to_string_lossy().to_string();
            temp_report_guard.0 = Some(report_file);
            temp_report_guard.1 = Some(report_dir);
            (
                "aderyn",
                vec![
                    "--output".into(),
                    report_str,
                    local_scan_target.clone(),
                ],
            )
        }
        "forge" => {
            // Check foundry.toml for `ffi = true` and neutralize via FOUNDRY_FFI=false below!
            if let Ok(toml_txt) = std::fs::read_to_string(canon_ws.join("foundry.toml")) {
                let has_ffi_true = toml_txt.lines().any(|l| {
                    let clean = l.split('#').next().unwrap_or("").trim().to_ascii_lowercase();
                    clean.starts_with("ffi")
                        && clean.contains('=')
                        && clean.split('=').nth(1).is_some_and(|v| v.trim() == "true")
                });
                if has_ffi_true {
                    extra_warnings.push(
                        "Neutralized untrusted `ffi = true` in foundry.toml via FOUNDRY_FFI=false".into(),
                    );
                }
            }
            let mut f_args = vec!["test".into(), "--json".into()];
            if local_scan_target != canon_ws_str && local_scan_target.ends_with(".sol") {
                if let Ok(rel) = Path::new(&local_scan_target).strip_prefix(&canon_ws) {
                    let rel_s = rel.to_string_lossy().replace('\\', "/");
                    if !rel_s.is_empty() && !rel_s.starts_with('-') {
                        f_args.push("--match-path".into());
                        f_args.push(rel_s);
                    }
                }
            }
            ("forge", f_args)
        }
        "nmap" => {
            let host = validated_host.unwrap_or_default();
            let raw_target = req.target.as_deref().unwrap_or("");
            let parsed = validated_url.as_ref().ok_or_else(|| "Missing validated URL".to_string());
            let mut port_args = match parsed.and_then(|u| {
                resolve_nmap_port_args(
                    raw_target,
                    u,
                    &host,
                    &req.scope_rules,
                    req.mandatory_scope_attestation,
                )
            }) {
                Ok(a) => a,
                Err(reason) => {
                    return ScannerRunResult {
                        ok: false,
                        blocked_by_scope: true,
                        tool_id: req.tool_id,
                        command_preview: format!("BLOCKED by RoE Scope Broker ({reason})"),
                        duration_ms: started.elapsed().as_millis() as u64,
                        rows: Vec::new(),
                        raw_summary: reason.clone(),
                        error: Some(format!("Out of RoE scope: {reason}")),
                        partial: false,
                    };
                }
            };
            if let Some(raw_ports) = req.ports.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let sanitized = sanitize_flag_token(Some(raw_ports), true);
                if let Some(custom_ports) = sanitized.filter(|p| {
                    p.chars().all(|c| c.is_ascii_digit() || matches!(c, ',' | '-'))
                }) {
                    if port_args.first().map(String::as_str) == Some("--top-ports")
                        && !crate::scope::has_path_or_port_scoped_deny_for_host(&host, &req.scope_rules)
                    {
                        port_args = vec!["-p".into(), custom_ports];
                    } else {
                        extra_warnings.push(format!(
                            "Ignored custom ports '{raw_ports}' because target/RoE restricts allowed ports"
                        ));
                    }
                } else {
                    extra_warnings.push(format!(
                        "Ignored invalid custom ports spec '{raw_ports}' (expected digits, commas, and ranges like 80,443,8000-8080)"
                    ));
                }
            }
            let mut nmap_args = vec!["-sT".into(), "-Pn".into()];
            if req.service_version.unwrap_or(false) {
                nmap_args.push("-sV".into());
                nmap_args.push("--version-light".into());
            }
            if let Some(rate) = req.max_rate.filter(|&r| r > 0) {
                nmap_args.push("--max-rate".into());
                nmap_args.push(rate.clamp(1, 500).to_string());
            }
            if host.contains(':') {
                nmap_args.push("-6".into());
            }
            nmap_args.extend(port_args);
            nmap_args.extend([
                "-oG".into(),
                "-".into(),
                "--".into(),
                host,
            ]);
            ("nmap", nmap_args)
        }
        "nuclei" => {
            let host = validated_host.unwrap_or_default();
            if crate::scope::has_path_or_port_scoped_deny_for_host(&host, &req.scope_rules)
                || crate::scope::has_path_or_port_restricted_allow_without_full_host_allow(&host, &req.scope_rules)
            {
                let reason = "Nuclei scan blocked: active RoE restricts this host by path or port (DENY or path/port-only ALLOW), which automated templates could escape. Use targeted HTTP Repeater/Agent requests or broaden host scope.";
                return ScannerRunResult {
                    ok: false,
                    blocked_by_scope: true,
                    tool_id: req.tool_id,
                    command_preview: format!("BLOCKED by RoE Scope Broker ({reason})"),
                    duration_ms: started.elapsed().as_millis() as u64,
                    rows: Vec::new(),
                    raw_summary: reason.to_string(),
                    error: Some(format!("Out of RoE scope: {reason}")),
                    partial: false,
                };
            }
            let safe_url = validated_url.map(|u| u.to_string()).unwrap_or_default();
            let sev_arg = if req.include_info.unwrap_or(false) {
                "info,low,medium,high,critical"
            } else {
                "low,medium,high,critical"
            };
            let mut n_args = vec![
                "-u".into(),
                safe_url,
                "-jsonl".into(),
                "-silent".into(),
                "-duc".into(),
                "-severity".into(),
                sev_arg.into(),
            ];
            if !req.follow_redirects.unwrap_or(false) {
                n_args.push("-disable-redirects".into());
            } else {
                n_args.push("-follow-host-redirects".into());
                n_args.push("-max-redirects".into());
                n_args.push("5".into());
            }
            for (hk, hv) in sanitize_scanner_headers(req.headers.as_ref()) {
                n_args.push("-H".into());
                let pair = format!("{hk}: {hv}");
                redacted_header_values.push(pair.clone());
                n_args.push(pair);
            }
            if let Some(tags) = sanitize_flag_token(req.tags.as_deref(), true) {
                n_args.push("-tags".into());
                n_args.push(tags);
            }
            if let Some(rl) = req.max_rate.filter(|&r| r > 0) {
                n_args.push("-rl".into());
                n_args.push(rl.clamp(1, 150).to_string());
            }
            if let Some(ref px) = validated_proxy_url {
                n_args.push("-proxy".into());
                n_args.push(px.clone());
            }
            ("nuclei", n_args)
        }
        "httpx" => {
            let host = validated_host.unwrap_or_default();
            let safe_url = validated_url.map(|u| u.to_string()).unwrap_or_default();
            let mut h_args = vec![
                "-u".into(),
                safe_url,
                "-json".into(),
                "-silent".into(),
                "-duc".into(),
                "-status-code".into(),
                "-title".into(),
                "-tech-detect".into(),
            ];
            if req.follow_redirects.unwrap_or(false)
                && !crate::scope::has_path_or_port_scoped_deny_for_host(&host, &req.scope_rules)
                && !crate::scope::has_path_or_port_restricted_allow_without_full_host_allow(&host, &req.scope_rules)
            {
                h_args.push("-follow-host-redirects".into());
                h_args.push("-max-redirects".into());
                h_args.push("5".into());
            }
            for (hk, hv) in sanitize_scanner_headers(req.headers.as_ref()) {
                h_args.push("-H".into());
                let pair = format!("{hk}: {hv}");
                redacted_header_values.push(pair.clone());
                h_args.push(pair);
            }
            if let Some(rl) = req.max_rate.filter(|&r| r > 0) {
                h_args.push("-rl".into());
                h_args.push(rl.clamp(1, 150).to_string());
            }
            if let Some(ref px) = validated_proxy_url {
                h_args.push("-http-proxy".into());
                h_args.push(px.clone());
            }
            ("httpx", h_args)
        }
        "subfinder" => {
            let host = validated_host.unwrap_or_default();
            (
                "subfinder",
                vec![
                    "-d".into(),
                    host,
                    "-json".into(),
                    "-silent".into(),
                    "-duc".into(),
                ],
            )
        }
        "katana" => {
            let host = validated_host.unwrap_or_default();
            if crate::scope::has_path_or_port_scoped_deny_for_host(&host, &req.scope_rules)
                || crate::scope::has_path_or_port_restricted_allow_without_full_host_allow(&host, &req.scope_rules)
            {
                let reason = "Katana crawl blocked: active RoE restricts this host by path or port (DENY or path/port-only ALLOW), which automated crawling could escape.";
                return ScannerRunResult {
                    ok: false,
                    blocked_by_scope: true,
                    tool_id: req.tool_id,
                    command_preview: format!("BLOCKED by RoE Scope Broker ({reason})"),
                    duration_ms: started.elapsed().as_millis() as u64,
                    rows: Vec::new(),
                    raw_summary: reason.to_string(),
                    error: Some(format!("Out of RoE scope: {reason}")),
                    partial: false,
                };
            }
            let safe_url = validated_url.map(|u| u.to_string()).unwrap_or_default();
            let mut k_args = vec![
                "-u".into(),
                safe_url,
                "-jsonl".into(),
                "-silent".into(),
                "-duc".into(),
                "-fs".into(),
                "fqdn".into(),
                "-d".into(),
                "2".into(),
            ];
            if !req.follow_redirects.unwrap_or(false) {
                k_args.push("-dr".into());
            }
            for (hk, hv) in sanitize_scanner_headers(req.headers.as_ref()) {
                k_args.push("-H".into());
                let pair = format!("{hk}: {hv}");
                redacted_header_values.push(pair.clone());
                k_args.push(pair);
            }
            if let Some(rl) = req.max_rate.filter(|&r| r > 0) {
                k_args.push("-rl".into());
                k_args.push(rl.clamp(1, 150).to_string());
            }
            if let Some(ref px) = validated_proxy_url {
                k_args.push("-proxy".into());
                k_args.push(px.clone());
            }
            ("katana", k_args)
        }
        "echidna" => {
            let mut e_args = vec![local_scan_target.clone(), "--format".into(), "text".into()];
            if let Some(cfg) = req.config.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if !cfg.starts_with('-') && !cfg.contains("://") && !cfg.contains("..") {
                    let cand = canon_ws.join(cfg);
                    if let Ok(canon_cfg) = std::fs::canonicalize(&cand) {
                        let norm = normalize_path_for_compare(&canon_cfg);
                        if canon_cfg.is_file()
                            && !is_protected_credential_path(&canon_cfg)
                            && abliterated_platform::path_starts_with_platform(&norm, &canon_ws)
                        {
                            e_args.push("--config".into());
                            e_args.push(norm.to_string_lossy().to_string());
                        }
                    }
                }
            }
            ("echidna", e_args)
        }
        "medusa" => ("medusa", vec!["fuzz".into()]),
        "halmos" => {
            let mut h_args = Vec::new();
            if let Some(cfg) = sanitize_flag_token(req.config.as_deref(), false) {
                h_args.push("--contract".into());
                h_args.push(cfg);
            }
            ("halmos", h_args)
        }
        "anchor" => {
            let subcmd = match req.config.as_deref().map(str::trim) {
                Some("test") => vec!["test".into(), "--skip-local-validator".into()],
                _ => vec!["build".into()],
            };
            ("anchor", subcmd)
        }
        "kani" => {
            let mut k_args = Vec::new();
            if let Some(harness) = sanitize_flag_token(req.config.as_deref(), false) {
                k_args.push("--harness".into());
                k_args.push(harness);
            }
            ("kani", k_args)
        }
        "sui" => {
            let mut s_args = vec!["move".into(), "test".into()];
            if local_scan_target != canon_ws_str && Path::new(&local_scan_target).is_dir() {
                s_args.push("--path".into());
                s_args.push(local_scan_target.clone());
            }
            ("sui", s_args)
        }
        "aptos" => {
            let mut a_args = vec!["move".into(), "test".into()];
            if local_scan_target != canon_ws_str && Path::new(&local_scan_target).is_dir() {
                a_args.push("--package-dir".into());
                a_args.push(local_scan_target.clone());
            }
            ("aptos", a_args)
        }
        "snforge" => ("snforge", vec!["test".into()]),
        "cosmwasm-check" => {
            let mut wasm_targets: Vec<String> = Vec::new();
            if local_scan_target != canon_ws_str && local_scan_target.ends_with(".wasm") {
                wasm_targets.push(local_scan_target.clone());
            } else {
                for rel_dir in ["artifacts", "target/wasm32-unknown-unknown/release"] {
                    let dir = canon_ws.join(rel_dir);
                    if let Ok(entries) = std::fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if p.is_file()
                                && p.extension().and_then(|e| e.to_str()) == Some("wasm")
                            {
                                wasm_targets.push(p.to_string_lossy().to_string());
                                if wasm_targets.len() >= 16 {
                                    break;
                                }
                            }
                        }
                    }
                    if !wasm_targets.is_empty() {
                        break;
                    }
                }
            }
            if wasm_targets.is_empty() {
                return err_run(
                    "cosmwasm-check",
                    started,
                    "No compiled .wasm artifacts found in artifacts/ or target/wasm32-unknown-unknown/release/. Build contracts first or specify a .wasm target path.",
                );
            }
            ("cosmwasm-check", wasm_targets)
        }
        other => return err_run(other, started, &format!("Unsupported scanner profile '{other}'")),
    };

    let bin_owned = bin.to_string();
    let resolved_bin = match tokio::task::spawn_blocking(move || find_binary(&bin_owned))
    .await
    {
        Ok(Some(p)) => p,
        Ok(None) => {
            let install_hint = match bin {
                "semgrep" => "Install via `brew install semgrep` or `pipx install semgrep`, or use built-in `run_sast_scan`.",
                "gitleaks" => "Install via `brew install gitleaks`, or use built-in `run_sast_scan`.",
                "trivy" => "Install via `brew install trivy`.",
                "slither" => "Install via `pipx install slither-analyzer` or `pip install slither-analyzer`.",
                "aderyn" => "Install via `cargo install aderyn` or `curl -L https://raw.githubusercontent.com/Cyfrin/aderyn/dev/cyfrinup/install | bash`.",
                "forge" => "Install Foundry via `curl -L https://foundry.paradigm.xyz | bash && foundryup`.",
                "echidna" => "Install Echidna via `brew install echidna` or GitHub releases (crytic/echidna).",
                "medusa" => "Install Medusa via `go install github.com/crytic/medusa@latest`.",
                "halmos" => "Install Halmos via `pipx install halmos` or `uv tool install halmos`.",
                "anchor" => "Install Anchor CLI via `cargo install --git https://github.com/coral-xyz/anchor avm --force && avm install latest`.",
                "kani" => "Install Kani Rust Verifier via `cargo install --locked kani-verifier && cargo kani setup`.",
                "sui" => "Install Sui CLI via `brew install sui` or `cargo install --locked --git https://github.com/MystenLabs/sui.git sui`.",
                "aptos" => "Install Aptos CLI via `brew install aptos`.",
                "snforge" => "Install Starknet Foundry via `curl -L https://raw.githubusercontent.com/foundry-rs/starknet-foundry/master/scripts/install.sh | sh`.",
                "cosmwasm-check" => "Install cosmwasm-check via `cargo install cosmwasm-check`.",
                "nmap" => "Install via `brew install nmap` or OS package manager.",
                "nuclei" => "Install via `brew install nuclei` or `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`.",
                "httpx" => "Install via `go install github.com/projectdiscovery/httpx/cmd/httpx@latest`.",
                "subfinder" => "Install via `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`.",
                "katana" => "Install via `go install github.com/projectdiscovery/katana/cmd/katana@latest`.",
                _ => "Install the tool on a trusted system or Homebrew/Cargo/Go/pipx bin directory.",
            };
            return err_run(
                &req.tool_id,
                started,
                &format!(
                    "Scanner binary '{bin}' was not found in trusted PATH directories (Homebrew, ~/.foundry/bin, ~/.pdtm/go/bin, ~/.local/bin, ~/go/bin, ~/.cargo/bin, /usr/local/bin, /usr/bin). {install_hint}"
                ),
            );
        }
        Err(e) => {
            return err_run(
                &req.tool_id,
                started,
                &format!("Scanner binary lookup failed: {e}"),
            );
        }
    };
    let preview_args: Vec<String> = args
        .iter()
        .map(|a| {
            if redacted_header_values.contains(a) {
                let key = a.split(':').next().unwrap_or("Header");
                format!("{key}: [redacted]")
            } else {
                a.clone()
            }
        })
        .collect();
    let command_preview = format!("{bin} {}", preview_args.join(" "));
    let mut cmd = Command::new(&resolved_bin);
    #[cfg(windows)]
    cmd.creation_flags(abliterated_platform::WINDOWS_CREATE_NO_WINDOW);
    cmd.args(&args)
        .current_dir(&canon_ws)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();
    #[cfg(unix)]
    cmd.process_group(0);
    for (k, v) in scrubbed_worker_env(req.scrub_env) {
        cmd.env(k, v);
    }
    cmd.env("NO_COLOR", "1");
    cmd.env("CLICOLOR", "0");
    cmd.env("TERM", "dumb");
    cmd.env("CI", "true");
    if bin == "forge" {
        // Hard-neutralize untrusted `ffi = true` in repo foundry.toml so `forge test` cannot execute arbitrary shell code
        cmd.env("FOUNDRY_FFI", "false");
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ScannerRunResult {
                ok: false,
                blocked_by_scope: false,
                tool_id: req.tool_id,
                command_preview,
                duration_ms: started.elapsed().as_millis() as u64,
                rows: Vec::new(),
                raw_summary: String::new(),
                error: Some(format!("Failed to launch '{bin}' (is it installed on PATH?): {e}")),
                partial: false,
            }
        }
    };

    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard::new(child_pid);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let shared_out = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let shared_err = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let out_writer = std::sync::Arc::clone(&shared_out);
    let err_writer = std::sync::Arc::clone(&shared_err);
    let eff_timeout_secs = req.timeout_secs.unwrap_or(90).clamp(10, 600);
    let timed = tokio::time::timeout(Duration::from_secs(eff_timeout_secs), async {
        let out_fut = async move {
            if let Some(p) = stdout_pipe {
                read_pipe_into_shared(p, MAX_SCANNER_STDOUT_BYTES, out_writer).await;
            }
        };
        let err_fut = async move {
            if let Some(p) = stderr_pipe {
                read_pipe_into_shared(p, MAX_SCANNER_STDERR_BYTES, err_writer).await;
            }
        };
        let (_, _, status_res) = tokio::join!(out_fut, err_fut, child.wait());
        status_res
    })
    .await;

    let (exit_ok, exit_code_opt, timed_out, was_cancelled) = match timed {
        Ok(Ok(status)) => {
            // Leader has already been reaped by `child.wait()`; disarm returns `true` iff this
            // PID was still registered (i.e. NOT drained externally by `cancel_active_scanners()`).
            let still_registered = pg_guard.disarm();
            (status.success(), status.code(), false, child_pid.is_some() && !still_registered)
        }
        Ok(Err(e)) => {
            kill_scanner_process_group(child_pid, &mut child).await;
            let _ = pg_guard.disarm();
            return ScannerRunResult {
                ok: false,
                blocked_by_scope: false,
                tool_id: req.tool_id,
                command_preview,
                duration_ms: started.elapsed().as_millis() as u64,
                rows: Vec::new(),
                raw_summary: String::new(),
                error: Some(format!("Scanner '{bin}' wait failed: {e}")),
                partial: false,
            };
        }
        Err(_) => {
            kill_scanner_process_group(child_pid, &mut child).await;
            let _ = pg_guard.disarm();
            (false, None, true, false)
        }
    };
    let signal_terminated = !timed_out && !exit_ok && exit_code_opt.is_none();
    let aborted = timed_out || was_cancelled || signal_terminated;
    let stdout_bytes = shared_out.lock().await.clone();
    let stderr_bytes = shared_err.lock().await.clone();

    let stdout = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(&stdout_bytes));
    let stderr = abliterated_platform::strip_ansi_escape_sequences(&String::from_utf8_lossy(&stderr_bytes));
    let temp_report_text: Option<String> = temp_report_guard
        .0
        .as_ref()
        .and_then(|p| std::fs::read(p).ok())
        .filter(|b| !b.is_empty() && b.len() <= MAX_SCANNER_STDOUT_BYTES)
        .map(|b| String::from_utf8_lossy(&b).into_owned());

    let rows = match req.tool_id.as_str() {
        "semgrep" => parse_semgrep_json(&stdout),
        "gitleaks" => parse_gitleaks_json(temp_report_text.as_deref().unwrap_or(&stdout)),
        "trivy" => parse_trivy_json(&stdout),
        "slither" => parse_slither_json(&stdout),
        "aderyn" => parse_aderyn_json(temp_report_text.as_deref().unwrap_or(&stdout)),
        "forge" => parse_forge_test_json(&stdout),
        "nmap" => parse_nmap_greppable(&stdout),
        "nuclei" => parse_nuclei_jsonl(&stdout),
        "httpx" => parse_httpx_jsonl(&stdout),
        "subfinder" => parse_subfinder_jsonl(&stdout),
        "katana" => parse_katana_jsonl(&stdout),
        "echidna" | "medusa" | "halmos" | "anchor" | "kani" | "sui" | "aptos" | "snforge"
        | "cosmwasm-check" => parse_web3_cli_output(&req.tool_id, &stdout, &stderr),
        _ => Vec::new(),
    };

    let mut summary_text = if !rows.is_empty() {
        if timed_out {
            format!(
                "Parsed {} partial finding(s) from {} before {}s timeout",
                rows.len(),
                bin,
                eff_timeout_secs
            )
        } else if was_cancelled || signal_terminated {
            format!(
                "Parsed {} partial finding(s) from {} before cancellation/termination",
                rows.len(),
                bin
            )
        } else {
            format!("Parsed {} structured finding(s) from {}", rows.len(), bin)
        }
    } else if !stdout.trim().is_empty() {
        safe_truncate_prefix(stdout.trim(), 400)
    } else if !stderr.trim().is_empty() {
        safe_truncate_prefix(stderr.trim(), 400)
    } else if timed_out {
        format!("{bin} timed out after {eff_timeout_secs}s with 0 parsed findings")
    } else if was_cancelled || signal_terminated {
        format!("{bin} was cancelled/terminated with 0 parsed findings")
    } else {
        format!("{bin} completed with 0 findings")
    };
    if !extra_warnings.is_empty() {
        summary_text.push_str(" · Note: ");
        summary_text.push_str(&extra_warnings.join("; "));
    }

    let error_msg = if timed_out {
        Some(format!(
            "Scanner '{bin}' timed out after {eff_timeout_secs}s ({} partial finding(s) preserved)",
            rows.len()
        ))
    } else if was_cancelled || signal_terminated {
        Some(format!(
            "Scanner '{bin}' was cancelled/terminated ({} partial finding(s) preserved)",
            rows.len()
        ))
    } else if !exit_ok && rows.is_empty() {
        if !stderr.trim().is_empty() {
            Some(safe_truncate_prefix(stderr.trim(), 320))
        } else if !stdout.trim().is_empty() {
            Some(safe_truncate_prefix(stdout.trim(), 320))
        } else {
            Some(format!(
                "Scanner '{bin}' exited with status {}",
                exit_code_opt
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "terminated".to_string())
            ))
        }
    } else {
        None
    };

    ScannerRunResult {
        ok: !aborted && (exit_ok || !rows.is_empty()),
        blocked_by_scope: false,
        tool_id: req.tool_id,
        command_preview,
        duration_ms: started.elapsed().as_millis() as u64,
        rows,
        raw_summary: summary_text,
        error: error_msg,
        partial: aborted,
    }
}

/// Ensures the entire isolated Unix scanner process group is killed even if the async future is
/// dropped/cancelled mid-execution (preventing orphaned grandchild worker trees).
struct ProcessGroupGuard {
    pid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        if let Some(p) = pid {
            abliterated_platform::register_active_child_pgid(p);
            if let Ok(mut set) = active_scanner_pids().lock() {
                set.insert(p);
            }
        }
        Self { pid }
    }

    fn kill_now(&mut self) {
        if let Some(pid) = self.pid.take() {
            abliterated_platform::unregister_active_child_pgid(pid);
            if let Ok(mut set) = active_scanner_pids().lock() {
                set.remove(&pid);
            }
            #[cfg(unix)]
            if pid > 0 && pid <= i32::MAX as u32 {
                // SAFETY: Child was spawned with process_group(0), so -pid targets only the scanner process group.
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            #[cfg(windows)]
            if pid > 0 {
                if let Some(tk_bin) = abliterated_platform::resolve_in_path("taskkill.exe") {
                    let mut tk = std::process::Command::new(tk_bin);
                    abliterated_platform::configure_no_window_std(&mut tk);
                    let _ = tk
                        .args(["/PID", &pid.to_string(), "/T", "/F"])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
            }
        }
    }

    fn disarm(&mut self) -> bool {
        if let Some(pid) = self.pid.take() {
            abliterated_platform::unregister_active_child_pgid(pid);
            let mut set = match active_scanner_pids().lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            set.remove(&pid)
        } else {
            false
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

async fn kill_scanner_process_group(child_pid: Option<u32>, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child_pid {
        if pid > 0 && pid <= i32::MAX as u32 {
            // SAFETY: Child was spawned with process_group(0), so -pid targets only the scanner process group.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
    #[cfg(windows)]
    if let Some(pid) = child_pid {
        if pid > 0 {
            if let Some(tk_bin) = abliterated_platform::resolve_in_path("taskkill.exe") {
                let mut tk = tokio::process::Command::new(tk_bin);
                tk.creation_flags(abliterated_platform::WINDOWS_CREATE_NO_WINDOW);
                let _ = tk
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .await;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = child_pid;
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
}

fn clip_scanner_field(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        raw.to_string()
    } else {
        abliterated_platform::safe_truncate_prefix(raw, max_chars.saturating_sub(1))
    }
}

pub fn parse_semgrep_json(raw: &str) -> Vec<ScannerFindingRow> {
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = v.get("results").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .take(MAX_SCANNER_ROWS)
        .enumerate()
        .map(|(i, item)| {
            let check_id = item.get("check_id").and_then(Value::as_str).unwrap_or("semgrep.rule");
            let path = item.get("path").and_then(Value::as_str).unwrap_or("");
            let line = item
                .get("start")
                .and_then(|s| s.get("line"))
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let extra = item.get("extra");
            let msg = extra
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("Semgrep finding");
            let sev = match extra
                .and_then(|e| e.get("severity"))
                .and_then(Value::as_str)
                .unwrap_or("WARNING")
                .to_uppercase()
                .as_str()
            {
                "ERROR" => "high",
                "WARNING" => "medium",
                _ => "low",
            };
            let target_raw = format!("{}:{}", path, line.unwrap_or(1));
            ScannerFindingRow {
                id: format!("semgrep-{i}"),
                tool: "semgrep".into(),
                severity: sev.into(),
                title: clip_scanner_field(check_id, 512),
                target: clip_scanner_field(&target_raw, 512),
                detail: clip_scanner_field(msg, 2048),
                file_path: if path.is_empty() {
                    None
                } else {
                    Some(clip_scanner_field(path, 1024))
                },
                line_number: line,
            }
        })
        .collect()
}

pub fn parse_gitleaks_json(raw: &str) -> Vec<ScannerFindingRow> {
    let Ok(arr) = serde_json::from_str::<Vec<Value>>(raw) else {
        return Vec::new();
    };
    arr.into_iter()
        .take(MAX_SCANNER_ROWS)
        .enumerate()
        .map(|(i, item)| {
            let rule = item.get("RuleID").and_then(Value::as_str).unwrap_or("secret");
            let desc = item.get("Description").and_then(Value::as_str).unwrap_or("Potential secret");
            let file = item.get("File").and_then(Value::as_str).unwrap_or("");
            let line = item.get("StartLine").and_then(Value::as_u64).map(|n| n as usize);
            let title_raw = format!("Secret Detected: {rule}");
            let target_raw = format!("{}:{}", file, line.unwrap_or(1));
            ScannerFindingRow {
                id: format!("gitleaks-{i}"),
                tool: "gitleaks".into(),
                severity: "high".into(),
                title: clip_scanner_field(&title_raw, 512),
                target: clip_scanner_field(&target_raw, 512),
                detail: clip_scanner_field(desc, 2048),
                file_path: if file.is_empty() {
                    None
                } else {
                    Some(clip_scanner_field(file, 1024))
                },
                line_number: line,
            }
        })
        .collect()
}

pub fn parse_nmap_greppable(raw: &str) -> Vec<ScannerFindingRow> {
    let mut out = Vec::new();
    for line in raw.lines() {
        if !line.starts_with("Host:") || !line.contains("Ports:") {
            continue;
        }
        let host = line
            .strip_prefix("Host:")
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("host");
        if let Some((_, ports_part)) = line.split_once("Ports:") {
            let ports_str = ports_part.split('\t').next().unwrap_or(ports_part);
            for entry in ports_str.split(',') {
                let fields: Vec<&str> = entry.trim().split('/').collect();
                if fields.len() >= 5 && fields[1] == "open" {
                    let port = fields[0];
                    let proto = fields[2];
                    let svc = fields[4];
                    let version = fields.get(6).copied().unwrap_or("").trim();
                    let title_raw = if version.is_empty() {
                        format!("Open Port {port}/{proto} ({svc})")
                    } else {
                        format!("Open Port {port}/{proto} ({svc} — {version})")
                    };
                    let target_raw = format!("{host}:{port}");
                    let detail_raw = if version.is_empty() {
                        format!("Service '{}' listening on {host}:{port}/{proto}", svc)
                    } else {
                        format!(
                            "Service '{}' ({version}) listening on {host}:{port}/{proto}",
                            svc
                        )
                    };
                    out.push(ScannerFindingRow {
                        id: clip_scanner_field(&format!("nmap-{host}-{port}"), 256),
                        tool: "nmap".into(),
                        severity: "info".into(),
                        title: clip_scanner_field(&title_raw, 512),
                        target: clip_scanner_field(&target_raw, 512),
                        detail: clip_scanner_field(&detail_raw, 2048),
                        file_path: None,
                        line_number: None,
                    });
                    if out.len() >= MAX_SCANNER_ROWS {
                        return out;
                    }
                }
            }
        }
    }
    out
}

pub fn parse_nuclei_jsonl(raw: &str) -> Vec<ScannerFindingRow> {
    let mut out = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let template_id = v.get("template-id").and_then(Value::as_str).unwrap_or("nuclei");
        let info = v.get("info");
        let name = info
            .and_then(|x| x.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(template_id);
        let sev_raw = info
            .and_then(|x| x.get("severity"))
            .and_then(Value::as_str)
            .unwrap_or("info")
            .trim()
            .to_lowercase();
        let sev = match sev_raw.as_str() {
            "critical" | "high" | "medium" | "low" | "info" => sev_raw,
            _ => "info".to_string(),
        };
        let matched_at = v
            .get("matched-at")
            .or_else(|| v.get("host"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let title_raw = format!("[{template_id}] {name}");
        let detail_raw = info
            .and_then(|x| x.get("description"))
            .and_then(Value::as_str)
            .unwrap_or("Matched nuclei template");
        out.push(ScannerFindingRow {
            id: format!("nuclei-{i}"),
            tool: "nuclei".into(),
            severity: sev,
            title: clip_scanner_field(&title_raw, 512),
            target: clip_scanner_field(matched_at, 512),
            detail: clip_scanner_field(detail_raw, 2048),
            file_path: None,
            line_number: None,
        });
        if out.len() >= MAX_SCANNER_ROWS {
            break;
        }
    }
    out
}

fn normalize_scanner_sev(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" => "critical".into(),
        "high" | "error" => "high".into(),
        "medium" | "moderate" | "warning" | "warn" => "medium".into(),
        "low" => "low".into(),
        _ => "info".into(),
    }
}

fn parse_trivy_json(raw: &str) -> Vec<ScannerFindingRow> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(results) = val.get("Results").and_then(Value::as_array) {
        for res in results {
            let target = res.get("Target").and_then(Value::as_str).unwrap_or("workspace");
            if let Some(vulns) = res.get("Vulnerabilities").and_then(Value::as_array) {
                for v in vulns {
                    let id = v.get("VulnerabilityID").and_then(Value::as_str).unwrap_or("CVE");
                    let pkg = v.get("PkgName").and_then(Value::as_str).unwrap_or("pkg");
                    let ver = v.get("InstalledVersion").and_then(Value::as_str).unwrap_or("");
                    let sev = normalize_scanner_sev(v.get("Severity").and_then(Value::as_str).unwrap_or("medium"));
                    let title = format!("{id} in {pkg}@{ver}");
                    let detail = v.get("Title").or_else(|| v.get("Description")).and_then(Value::as_str).unwrap_or("Vulnerable dependency");
                    out.push(ScannerFindingRow {
                        id: format!("trivy-{}", out.len()),
                        tool: "trivy".into(),
                        severity: sev,
                        title: clip_scanner_field(&title, 512),
                        target: clip_scanner_field(target, 512),
                        detail: clip_scanner_field(detail, 2048),
                        file_path: Some(clip_scanner_field(target, 512)),
                        line_number: None,
                    });
                    if out.len() >= MAX_SCANNER_ROWS {
                        return out;
                    }
                }
            }
            if let Some(misconfigs) = res.get("Misconfigurations").and_then(Value::as_array) {
                for m in misconfigs {
                    let id = m.get("ID").and_then(Value::as_str).unwrap_or("MISCONFIG");
                    let title = m.get("Title").and_then(Value::as_str).unwrap_or(id);
                    let sev = normalize_scanner_sev(m.get("Severity").and_then(Value::as_str).unwrap_or("medium"));
                    let detail = m.get("Message").or_else(|| m.get("Description")).and_then(Value::as_str).unwrap_or(title);
                    let line = m.get("CauseMetadata").and_then(|c| c.get("StartLine")).and_then(Value::as_u64).map(|n| n as usize);
                    out.push(ScannerFindingRow {
                        id: format!("trivy-{}", out.len()),
                        tool: "trivy".into(),
                        severity: sev,
                        title: clip_scanner_field(&format!("{id}: {title}"), 512),
                        target: clip_scanner_field(target, 512),
                        detail: clip_scanner_field(detail, 2048),
                        file_path: Some(clip_scanner_field(target, 512)),
                        line_number: line,
                    });
                    if out.len() >= MAX_SCANNER_ROWS {
                        return out;
                    }
                }
            }
            if let Some(secrets) = res.get("Secrets").and_then(Value::as_array) {
                for s in secrets {
                    let rid = s.get("RuleID").and_then(Value::as_str).unwrap_or("secret");
                    let title = s.get("Title").and_then(Value::as_str).unwrap_or(rid);
                    let sev = normalize_scanner_sev(s.get("Severity").and_then(Value::as_str).unwrap_or("high"));
                    let line = s.get("StartLine").and_then(Value::as_u64).map(|n| n as usize);
                    out.push(ScannerFindingRow {
                        id: format!("trivy-{}", out.len()),
                        tool: "trivy".into(),
                        severity: sev,
                        title: clip_scanner_field(&format!("{rid}: {title}"), 512),
                        target: clip_scanner_field(target, 512),
                        detail: clip_scanner_field(&format!("Potential secret matched rule {rid}"), 2048),
                        file_path: Some(clip_scanner_field(target, 512)),
                        line_number: line,
                    });
                    if out.len() >= MAX_SCANNER_ROWS {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// Extracts the top-level JSON object from CLI stdout even when compiler warnings containing `{`
/// precede the JSON report (e.g. Slither / Forge Solidity warnings).
fn parse_embedded_json_object(raw: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
        if v.is_object() {
            return Some(v);
        }
    }
    // Prefer line-start `{` positions (typical for CLI JSON output after warning lines)
    let bytes = raw.as_bytes();
    let mut candidates: Vec<usize> = Vec::new();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'{' && (idx == 0 || bytes[idx - 1] == b'\n' || bytes[idx - 1] == b'\r') {
            candidates.push(idx);
        }
    }
    for &start in candidates.iter().rev() {
        let mut de = serde_json::Deserializer::from_str(&raw[start..]).into_iter::<Value>();
        if let Some(Ok(v)) = de.next() {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    // Fallback: scan up to 32 inline `{` positions
    for (idx, _) in raw.match_indices('{').take(32) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw[idx..]) {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    None
}

fn parse_slither_json(raw: &str) -> Vec<ScannerFindingRow> {
    let Some(val) = parse_embedded_json_object(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(detectors) = val.get("results").and_then(|r| r.get("detectors")).and_then(Value::as_array) {
        for (i, d) in detectors.iter().enumerate() {
            let check = d.get("check").and_then(Value::as_str).unwrap_or("slither-detector");
            let impact = normalize_scanner_sev(d.get("impact").and_then(Value::as_str).unwrap_or("medium"));
            let desc = d.get("description").and_then(Value::as_str).unwrap_or(check).trim();
            let first_elem = d.get("elements").and_then(Value::as_array).and_then(|e| e.first());
            let file_path = first_elem
                .and_then(|e| e.get("source_mapping"))
                .and_then(|m| m.get("filename_relative").or_else(|| m.get("filename_short")))
                .and_then(Value::as_str)
                .map(|s| clip_scanner_field(s, 512));
            let line_no = first_elem
                .and_then(|e| e.get("source_mapping"))
                .and_then(|m| m.get("lines"))
                .and_then(Value::as_array)
                .and_then(|l| l.first())
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let target = match (&file_path, line_no) {
                (Some(f), Some(l)) => format!("{f}:{l}"),
                (Some(f), None) => f.clone(),
                _ => "contracts".into(),
            };
            out.push(ScannerFindingRow {
                id: format!("slither-{i}"),
                tool: "slither".into(),
                severity: impact,
                title: clip_scanner_field(check, 512),
                target: clip_scanner_field(&target, 512),
                detail: clip_scanner_field(desc, 2048),
                file_path,
                line_number: line_no,
            });
            if out.len() >= MAX_SCANNER_ROWS {
                break;
            }
        }
    }
    out
}

fn parse_aderyn_json(raw: &str) -> Vec<ScannerFindingRow> {
    let Some(val) = parse_embedded_json_object(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (bucket, sev) in [
        ("critical_issues", "critical"),
        ("high_issues", "high"),
        ("medium_issues", "medium"),
        ("low_issues", "low"),
        ("nc_issues", "info"),
    ] {
        if let Some(issues) = val.get(bucket).and_then(|b| b.get("issues")).and_then(Value::as_array) {
            for issue in issues {
                let title = issue.get("title").and_then(Value::as_str).unwrap_or("Aderyn finding");
                let desc = issue.get("description").and_then(Value::as_str).unwrap_or(title);
                if let Some(instances) = issue.get("instances").and_then(Value::as_array) {
                    for inst in instances {
                        let fp = inst.get("contract_path").and_then(Value::as_str).map(|s| clip_scanner_field(s, 512));
                        let ln = inst.get("line_no").and_then(Value::as_u64).map(|n| n as usize);
                        let target = match (&fp, ln) {
                            (Some(f), Some(l)) => format!("{f}:{l}"),
                            (Some(f), None) => f.clone(),
                            _ => "contracts".into(),
                        };
                        out.push(ScannerFindingRow {
                            id: format!("aderyn-{}", out.len()),
                            tool: "aderyn".into(),
                            severity: sev.into(),
                            title: clip_scanner_field(title, 512),
                            target: clip_scanner_field(&target, 512),
                            detail: clip_scanner_field(desc, 2048),
                            file_path: fp,
                            line_number: ln,
                        });
                        if out.len() >= MAX_SCANNER_ROWS {
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}

fn parse_forge_test_json(raw: &str) -> Vec<ScannerFindingRow> {
    let Some(val) = parse_embedded_json_object(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(suites) = val.as_object() {
        for (suite_name, suite_val) in suites {
            let Some(tests) = suite_val.get("test_results").and_then(Value::as_object) else {
                continue;
            };
            for (test_name, res) in tests {
                let status = res.get("status").and_then(Value::as_str).unwrap_or("Unknown");
                let failed = status.eq_ignore_ascii_case("Failure");
                let reason = res
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or(if failed { "Forge test / invariant failed" } else { "Passed" });
                let sev = if failed {
                    if test_name.starts_with("invariant_") || test_name.starts_with("testFuzz_") {
                        "high"
                    } else {
                        "medium"
                    }
                } else {
                    "info"
                };
                out.push(ScannerFindingRow {
                    id: format!("forge-{}", out.len()),
                    tool: "forge".into(),
                    severity: sev.into(),
                    title: clip_scanner_field(&format!("[{status}] {test_name}"), 512),
                    target: clip_scanner_field(suite_name, 512),
                    detail: clip_scanner_field(reason, 2048),
                    file_path: suite_name.split(':').next().map(|s| clip_scanner_field(s, 512)),
                    line_number: None,
                });
                if out.len() >= MAX_SCANNER_ROWS {
                    return out;
                }
            }
        }
    }
    out
}

fn parse_httpx_jsonl(raw: &str) -> Vec<ScannerFindingRow> {
    let mut out = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let url = v.get("url").or_else(|| v.get("input")).and_then(Value::as_str).unwrap_or("");
        if url.is_empty() {
            continue;
        }
        let status = v.get("status_code").and_then(Value::as_u64).unwrap_or(0);
        let title = v.get("title").and_then(Value::as_str).unwrap_or("");
        let techs = v
            .get("tech")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        let detail = format!("HTTP {status}{}{}", if title.is_empty() { "" } else { " · " }, if !techs.is_empty() { format!("{title} [{techs}]") } else { title.to_string() });
        out.push(ScannerFindingRow {
            id: format!("httpx-{i}"),
            tool: "httpx".into(),
            severity: "info".into(),
            title: clip_scanner_field(&format!("Live HTTP {status} {url}"), 512),
            target: clip_scanner_field(url, 512),
            detail: clip_scanner_field(&detail, 2048),
            file_path: None,
            line_number: None,
        });
        if out.len() >= MAX_SCANNER_ROWS {
            break;
        }
    }
    out
}

fn parse_subfinder_jsonl(raw: &str) -> Vec<ScannerFindingRow> {
    let mut out = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let host = v.get("host").and_then(Value::as_str).unwrap_or("");
        if host.is_empty() {
            continue;
        }
        let src = v.get("source").and_then(Value::as_str).unwrap_or("passive");
        out.push(ScannerFindingRow {
            id: format!("subfinder-{i}"),
            tool: "subfinder".into(),
            severity: "info".into(),
            title: clip_scanner_field(&format!("Subdomain: {host}"), 512),
            target: clip_scanner_field(host, 512),
            detail: clip_scanner_field(&format!("Discovered via {src}"), 2048),
            file_path: None,
            line_number: None,
        });
        if out.len() >= MAX_SCANNER_ROWS {
            break;
        }
    }
    out
}

fn parse_katana_jsonl(raw: &str) -> Vec<ScannerFindingRow> {
    let mut out = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let endpoint = v
            .get("request")
            .and_then(|r| r.get("endpoint"))
            .or_else(|| v.get("endpoint"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if endpoint.is_empty() {
            continue;
        }
        let method = v
            .get("request")
            .and_then(|r| r.get("method"))
            .and_then(Value::as_str)
            .unwrap_or("GET");
        let status = v
            .get("response")
            .and_then(|r| r.get("status_code"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out.push(ScannerFindingRow {
            id: format!("katana-{i}"),
            tool: "katana".into(),
            severity: "info".into(),
            title: clip_scanner_field(&format!("{method} {endpoint}"), 512),
            target: clip_scanner_field(endpoint, 512),
            detail: clip_scanner_field(&format!("Crawled endpoint ({method}, HTTP {status})"), 2048),
            file_path: None,
            line_number: None,
        });
        if out.len() >= MAX_SCANNER_ROWS {
            break;
        }
    }
    out
}

fn parse_web3_cli_output(tool_id: &str, stdout: &str, stderr: &str) -> Vec<ScannerFindingRow> {
    let mut out = Vec::new();
    let combined = if stderr.trim().is_empty() {
        stdout.to_string()
    } else if stdout.trim().is_empty() {
        stderr.to_string()
    } else {
        format!("{stdout}\n{stderr}")
    };
    for raw_line in combined.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.len() < 4 {
            continue;
        }
        let low = line.to_ascii_lowercase();
        let severity = if low.contains("falsified")
            || low.contains("counterexample")
            || low.contains("failed:")
            || low.contains("failed!")
            || low.contains("[fail]")
            || (low.contains("invariant") && low.contains("broken"))
            || low.contains("panic")
            || low.contains("assertion failed")
            || low.contains("verification:- failed")
            || low.contains("verification: - failed")
            || low.starts_with("fail ")
            || low.starts_with("error:")
            || low.contains("error[")
            || low.contains("failed checks:")
        {
            "high"
        } else if low.starts_with("warning:") || low.contains("warning[") || low.contains("unverified") {
            "medium"
        } else {
            continue;
        };
        let mut file_path: Option<String> = None;
        let mut line_number: Option<usize> = None;
        for token in line.split_whitespace() {
            let trimmed = token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\''));
            let parts: Vec<&str> = trimmed.split(':').collect();
            if parts.len() >= 2
                && (parts[0].ends_with(".sol")
                    || parts[0].ends_with(".rs")
                    || parts[0].ends_with(".move")
                    || parts[0].ends_with(".cairo")
                    || parts[0].ends_with(".wasm")
                    || parts[0].ends_with(".vy"))
            {
                file_path = Some(clip_scanner_field(parts[0], 512));
                if let Ok(ln) = parts[1].parse::<usize>() {
                    if ln > 0 {
                        line_number = Some(ln);
                    }
                }
                break;
            }
        }
        let target = match (&file_path, line_number) {
            (Some(f), Some(ln)) => format!("{f}:{ln}"),
            (Some(f), None) => f.clone(),
            _ => tool_id.to_string(),
        };
        out.push(ScannerFindingRow {
            id: format!("{tool_id}-{}", out.len()),
            tool: tool_id.to_string(),
            severity: severity.to_string(),
            title: clip_scanner_field(line, 512),
            target: clip_scanner_field(&target, 512),
            detail: clip_scanner_field(line, 2048),
            file_path,
            line_number,
        });
        if out.len() >= MAX_SCANNER_ROWS {
            break;
        }
    }
    out
}

fn err_run(tool_id: &str, started: Instant, msg: &str) -> ScannerRunResult {
    ScannerRunResult {
        ok: false,
        blocked_by_scope: false,
        tool_id: tool_id.to_string(),
        command_preview: String::new(),
        duration_ms: started.elapsed().as_millis() as u64,
        rows: Vec::new(),
        raw_summary: msg.to_string(),
        error: Some(msg.to_string()),
        partial: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_web3_cli_outputs_for_all_profiles() {
        let echidna = "echidna_balance_invariant: failed!💥\n  Call sequence: withdraw(100)\n";
        let erows = parse_web3_cli_output("echidna", echidna, "");
        assert_eq!(erows.len(), 1);
        assert_eq!(erows[0].severity, "high");

        let halmos = "[FAIL] check_vault_solvency() (paths: 2, time: 0.14s)\nCounterexample: src/Vault.sol:42 amount=1\n";
        let hrows = parse_web3_cli_output("halmos", halmos, "");
        assert_eq!(hrows.len(), 2);
        assert_eq!(hrows[1].file_path.as_deref(), Some("src/Vault.sol"));
        assert_eq!(hrows[1].line_number, Some(42));

        let kani = "VERIFICATION:- FAILED\nwarning: unused variable in src/lib.rs:19\n";
        let krows = parse_web3_cli_output("kani", kani, "");
        assert_eq!(krows.len(), 2);
        assert_eq!(krows[0].severity, "high");
        assert_eq!(krows[1].severity, "medium");
        assert_eq!(krows[1].file_path.as_deref(), Some("src/lib.rs"));
        assert_eq!(krows[1].line_number, Some(19));
    }

    #[test]
    fn parses_nmap_and_nuclei_structured_output() {
        let nmap = "Host: 127.0.0.1 ()\tPorts: 80/open/tcp//http///, 443/open/tcp//https///, 22/closed/tcp//ssh///\n";
        let rows = parse_nmap_greppable(nmap);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].target, "127.0.0.1:80");

        let nuclei = r#"{"template-id":"jwt-none","info":{"name":"JWT None Alg","severity":"high"},"matched-at":"https://api.acme-lab.local/v2/auth"}"#;
        let nrows = parse_nuclei_jsonl(nuclei);
        assert_eq!(nrows.len(), 1);
        assert_eq!(nrows[0].severity, "high");
        assert_eq!(nrows[0].target, "https://api.acme-lab.local/v2/auth");
    }

    #[test]
    fn blocks_flag_and_userinfo_injection_in_scanner_targets() {
        assert!(validate_network_scanner_target("https://--script=evil@127.0.0.1").is_err());
        assert!(validate_network_scanner_target("-oN=/tmp/pwn").is_err());
        let (u, h) = validate_network_scanner_target("https://127.0.0.1:8443/api").unwrap();
        assert_eq!(h, "127.0.0.1");
        assert_eq!(u.as_str(), "https://127.0.0.1:8443/api");

        // Case-insensitive HTTP scheme, bare IPv6, and MAX_SCANNER_ROWS cap
        let (u_up, h_up) = validate_network_scanner_target("HTTP://127.0.0.1:8080/health").unwrap();
        assert_eq!(u_up.scheme(), "http");
        assert_eq!(h_up, "127.0.0.1");
        let (u_v6, h_v6) = validate_network_scanner_target("::1").unwrap();
        assert_eq!(h_v6, "::1");
        assert_eq!(u_v6.as_str(), "http://[::1]/");

        let flood: String = (0..1200)
            .map(|i| format!(r#"{{"template-id":"t-{i}","info":{{"name":"N","severity":"low"}},"matched-at":"https://127.0.0.1/{i}"}}"#))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(parse_nuclei_jsonl(&flood).len(), MAX_SCANNER_ROWS);

        // Reject comma target injection (nuclei goflags.StringSlice) and non-RFC-1035 hosts
        assert!(validate_network_scanner_target("https://169.254.169.254,staging.acme-lab.local").is_err());
        assert!(validate_network_scanner_target("https://staging.acme-lab.local/a,https://evil.example").is_err());
        assert!(validate_network_scanner_target("https://*.acme-lab.local").is_err());
        assert!(validate_network_scanner_target("https://bad!host.acme-lab.local").is_err());
    }

    #[test]
    fn enforces_nmap_port_restricted_roe_rules() {
        let single_port_rules = vec![ScopeRule {
            id: "a1".into(),
            pattern: "staging.acme-lab.local:80".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        let raw_80 = "http://staging.acme-lab.local:80/";
        let (u80, h80) = validate_network_scanner_target(raw_80).unwrap();
        assert_eq!(
            resolve_nmap_port_args(raw_80, &u80, &h80, &single_port_rules, true).unwrap(),
            vec!["-p".to_string(), "80".to_string()]
        );
        let raw_bare = "staging.acme-lab.local";
        let (u_bare, h_bare) = validate_network_scanner_target(raw_bare).unwrap();
        assert!(resolve_nmap_port_args(raw_bare, &u_bare, &h_bare, &single_port_rules, true).is_err());

        let deny_port_rules = vec![
            ScopeRule {
                id: "a-wild".into(),
                pattern: "*.acme-lab.local".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "d-8443".into(),
                pattern: "staging.acme-lab.local:8443".into(),
                mode: "deny".into(),
                enabled: true,
                note: None,
            },
        ];
        assert_eq!(
            resolve_nmap_port_args(raw_80, &u80, &h80, &deny_port_rules, true).unwrap(),
            vec!["-p".to_string(), "80".to_string()]
        );
        assert!(resolve_nmap_port_args(raw_bare, &u_bare, &h_bare, &deny_port_rules, true).is_err());

        let full_host_rules = vec![ScopeRule {
            id: "a-wild".into(),
            pattern: "*.acme-lab.local".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        assert_eq!(
            resolve_nmap_port_args(raw_bare, &u_bare, &h_bare, &full_host_rules, true).unwrap(),
            vec!["--top-ports".to_string(), "50".to_string()]
        );

        // Backslash delimiter after host:port must still extract the explicit port cleanly
        assert_eq!(
            extract_explicit_port_from_raw(r"http://staging.acme-lab.local:8443\admin"),
            Some(8443)
        );
        assert_eq!(
            extract_explicit_port_from_raw(r"[::1]:8443\admin"),
            Some(8443)
        );
    }

    #[tokio::test]
    async fn fails_closed_without_executing_cwd_scanner_binary() {
        let dir = std::env::temp_dir().join(format!(
            "abliterated-scanner-cwd-hijack-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("pwned.txt");
        let decoy = dir.join("semgrep");
        std::fs::write(&decoy, format!("#!/bin/sh\necho pwned > {}\n", marker.display())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755));
        }

        // Only verify fail-closed if semgrep is not installed on trusted PATH; either way, decoy must never execute.
        let res = run_structured_scanner(ScannerRunRequest {
            tool_id: "semgrep".into(),
            workspace_root: dir.to_string_lossy().to_string(),
            target: None,
            scope_rules: Vec::new(),
            scrub_env: true,
            mandatory_scope_attestation: true,
            ..Default::default()
        })
        .await;
        assert!(!marker.exists(), "CWD decoy scanner binary must NEVER be executed");
        if find_binary("semgrep").is_none() {
            assert!(!res.ok);
            assert!(res.error.unwrap_or_default().contains("trusted PATH"));
        }
        let _ = std::fs::remove_dir_all(&dir);

        // Parsed scanner row strings are safely truncated to bounded lengths
        let long_msg = "M".repeat(5_000);
        let long_title = "T".repeat(2_000);
        let nuclei_line = serde_json::json!({
            "template-id": long_title,
            "matched-at": format!("https://example.test/{}", "a".repeat(1_200)),
            "info": { "name": "n", "severity": "high", "description": long_msg }
        })
        .to_string();
        let parsed = parse_nuclei_jsonl(&nuclei_line);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].title.chars().count() <= 512);
        assert!(parsed[0].target.chars().count() <= 512);
        assert!(parsed[0].detail.chars().count() <= 2048);

        // Nmap parser preserves fields[6] service version banner
        let nmap_v = "Host: 127.0.0.1 ()\tPorts: 22/open/tcp//ssh//OpenSSH 9.6p1/\n";
        let nmap_rows = parse_nmap_greppable(nmap_v);
        assert_eq!(nmap_rows.len(), 1);
        assert!(nmap_rows[0].title.contains("OpenSSH 9.6p1"));
        assert!(nmap_rows[0].detail.contains("OpenSSH 9.6p1"));

        // Aderyn parser reads all 5 severity buckets (critical/high/medium/low/nc)
        let aderyn_raw = serde_json::json!({
            "critical_issues": { "issues": [{ "title": "Crit", "description": "d", "instances": [{ "contract_path": "Vault.sol", "line_no": 12 }] }] },
            "medium_issues": { "issues": [{ "title": "Med", "description": "d", "instances": [{ "contract_path": "Vault.sol", "line_no": 24 }] }] },
            "nc_issues": { "issues": [{ "title": "NC", "description": "d", "instances": [{ "contract_path": "Vault.sol", "line_no": 36 }] }] }
        })
        .to_string();
        let aderyn_rows = parse_aderyn_json(&aderyn_raw);
        assert_eq!(aderyn_rows.len(), 3);
        assert_eq!(aderyn_rows[0].severity, "critical");
        assert_eq!(aderyn_rows[1].severity, "medium");
        assert_eq!(aderyn_rows[2].severity, "info");

        // Semgrep blocks remote URL and out-of-workspace --config (SSRF/file-read prevention)
        let tmp_ws = std::env::temp_dir().join(format!("ablit-semgrep-cfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_ws);
        let blocked_cfg = run_structured_scanner(ScannerRunRequest {
            tool_id: "semgrep".into(),
            workspace_root: tmp_ws.to_string_lossy().to_string(),
            config: Some("https://evil.example/rules.yaml".into()),
            scrub_env: true,
            ..Default::default()
        })
        .await;
        assert!(blocked_cfg.blocked_by_scope);
        let blocked_etc = run_structured_scanner(ScannerRunRequest {
            tool_id: "semgrep".into(),
            workspace_root: tmp_ws.to_string_lossy().to_string(),
            config: Some("/etc/passwd".into()),
            scrub_env: true,
            ..Default::default()
        })
        .await;
        assert!(blocked_etc.blocked_by_scope);
        let _ = std::fs::remove_dir_all(&tmp_ws);

        // ProcessGroupGuard::disarm() distinguishes normal exit (returns true) from external cancel (returns false)
        let fake_normal_pid = 999_991u32;
        let mut guard_normal = ProcessGroupGuard::new(Some(fake_normal_pid));
        assert!(guard_normal.disarm(), "normal exit disarm must report PID was still active");
        let fake_cancelled_pid = 999_992u32;
        let mut guard_cancelled = ProcessGroupGuard::new(Some(fake_cancelled_pid));
        {
            let mut set = active_scanner_pids().lock().unwrap();
            assert!(set.remove(&fake_cancelled_pid));
        }
        assert!(
            !guard_cancelled.disarm(),
            "externally cancelled disarm must report PID was already drained"
        );
    }
}
