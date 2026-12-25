// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeRule {
    pub id: String,
    pub pattern: String,
    pub mode: String, // "allow" | "deny"
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeDecision {
    pub allowed: bool,
    pub target: String,
    pub matched_rule: Option<String>,
    pub reason: String,
}

/// Deterministic Rust Scope Broker: evaluates a URL, hostname, or IP against RoE rules.
/// Enforces http/https schemes, normalizes percent-encoding & duplicate slashes,
/// blocks path-only allow rules (prevents accidental global allow), and strips IPv6 brackets.
pub fn evaluate_scope(target: &str, rules: &[ScopeRule]) -> ScopeDecision {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return ScopeDecision {
            allowed: false,
            target: trimmed.to_string(),
            matched_rule: None,
            reason: "Empty target is blocked by default".to_string(),
        };
    }

    let (scheme_ok, target_scheme, host, target_port, path) = extract_host_and_path(trimmed);
    if !scheme_ok {
        return ScopeDecision {
            allowed: false,
            target: trimmed.to_string(),
            matched_rule: None,
            reason: "Only http://, https://, ws://, and wss:// schemes with valid RFC-1035 host or IP are permitted".to_string(),
        };
    }

    let norm_path = normalize_path(&path);
    let norm_path_no_matrix = normalize_path_strip_matrix(&path);

    // 1. Explicit deny rules always take precedence (including path exclusions like /logout
    //    and Servlet/Spring matrix-parameter evasions like /logout;jsessionid=1 or /a/..;v=1/logout)
    for rule in rules.iter().filter(|r| r.enabled && r.mode == "deny") {
        if matches_pattern(&host, target_scheme.as_deref(), target_port, &norm_path, &rule.pattern, true)
            || (norm_path_no_matrix != norm_path
                && matches_pattern(
                    &host,
                    target_scheme.as_deref(),
                    target_port,
                    &norm_path_no_matrix,
                    &rule.pattern,
                    true,
                ))
        {
            return ScopeDecision {
                allowed: false,
                target: trimmed.to_string(),
                matched_rule: Some(rule.pattern.clone()),
                reason: format!("Explicitly excluded by deny rule '{}'", rule.pattern),
            };
        }
    }

    // 2. Check allow rules (standalone path-only allow rules are ignored to prevent global allow)
    let allow_rules: Vec<&ScopeRule> = rules
        .iter()
        .filter(|r| r.enabled && r.mode == "allow")
        .collect();

    if allow_rules.is_empty() {
        return ScopeDecision {
            allowed: false,
            target: trimmed.to_string(),
            matched_rule: None,
            reason: "No active RoE allow rules defined — default deny".to_string(),
        };
    }

    for rule in allow_rules {
        let primary_ok = matches_pattern(
            &host,
            target_scheme.as_deref(),
            target_port,
            &norm_path,
            &rule.pattern,
            false,
        );
        let matrix_ok = norm_path_no_matrix == norm_path
            || matches_pattern(
                &host,
                target_scheme.as_deref(),
                target_port,
                &norm_path_no_matrix,
                &rule.pattern,
                false,
            );
        if primary_ok && matrix_ok {
            return ScopeDecision {
                allowed: true,
                target: trimmed.to_string(),
                matched_rule: Some(rule.pattern.clone()),
                reason: format!("Authorized by RoE rule '{}'", rule.pattern),
            };
        }
    }

    ScopeDecision {
        allowed: false,
        target: trimmed.to_string(),
        matched_rule: None,
        reason: format!("Host '{}' is outside active RoE scope", host),
    }
}

/// Evaluates a target against RoE rules while respecting `mandatory_allowlist`:
/// - Explicit `DENY` rules are ALWAYS enforced regardless of `mandatory_allowlist`.
/// - When `mandatory_allowlist == true`, behaves identically to `evaluate_scope` (strict default-deny).
/// - When `mandatory_allowlist == false` AND no enabled `ALLOW` rules exist yet, permits valid
///   http/https targets unless they match an explicit `DENY` rule or cloud-metadata/link-local SSRF guards.
/// - When explicit `ALLOW` rules DO exist, they are enforced normally.
pub fn evaluate_scope_with_policy(
    target: &str,
    rules: &[ScopeRule],
    mandatory_allowlist: bool,
) -> ScopeDecision {
    let decision = evaluate_scope(target, rules);
    if decision.allowed || mandatory_allowlist {
        return decision;
    }
    if decision.matched_rule.is_some() {
        return decision;
    }
    let has_enabled_allow = rules.iter().any(|r| r.enabled && r.mode == "allow");
    if has_enabled_allow {
        return decision;
    }
    let trimmed = target.trim();
    let (scheme_ok, _scheme, host, _port, _path) = extract_host_and_path(trimmed);
    if !scheme_ok || host.is_empty() {
        return decision;
    }
    if let Err(err) = validate_agent_scope_pattern(&host, "allow") {
        let friendly_reason = if err.contains("metadata") || err.contains("link-local") || err.contains("unspecified") {
            format!(
                "BLOCKED: target host '{}' is a cloud metadata, link-local, or unspecified address blocked by the default SSRF safety guard",
                host
            )
        } else {
            err
        };
        return ScopeDecision {
            allowed: false,
            target: trimmed.to_string(),
            matched_rule: None,
            reason: friendly_reason,
        };
    }
    ScopeDecision {
        allowed: true,
        target: trimmed.to_string(),
        matched_rule: None,
        reason: "Authorized in lax RoE mode (no allowlist configured; explicit deny & metadata guards active)".to_string(),
    }
}

fn ip_is_forbidden_agent_allow(ip: IpAddr) -> bool {
    let blocked_v4: &[Ipv4Net] = &[
        Ipv4Net::new(std::net::Ipv4Addr::new(169, 254, 0, 0), 16).unwrap(),
        Ipv4Net::new(std::net::Ipv4Addr::new(100, 100, 100, 200), 32).unwrap(),
        Ipv4Net::new(std::net::Ipv4Addr::new(0, 0, 0, 0), 8).unwrap(),
        Ipv4Net::new(std::net::Ipv4Addr::new(224, 0, 0, 0), 4).unwrap(),
    ];
    let blocked_v6: &[Ipv6Net] = &[
        Ipv6Net::new(std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::UNSPECIFIED, 128).unwrap(),
        // NAT64 (RFC 6052 well-known & RFC 8215 local-use), 6to4 (RFC 3056), Teredo (RFC 4380),
        // SIIT IPv4-translated (RFC 2765), and IPv6 multicast (ff00::/8)
        Ipv6Net::new(std::net::Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 0), 32).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8).unwrap(),
    ];
    match ip {
        IpAddr::V4(v4) => blocked_v4.iter().any(|net| net.contains(&v4)),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                if blocked_v4.iter().any(|net| net.contains(&mapped)) {
                    return true;
                }
            }
            // Deprecated IPv4-compatible IPv6 (`::/96`, e.g. `::169.254.169.254`), excluding `::1` loopback
            let segs = v6.segments();
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() {
                return true;
            }
            blocked_v6.iter().any(|net| net.contains(&v6))
        }
    }
}

fn net_intersects_forbidden_agent_allow(net: IpNet) -> Result<(), String> {
    let blocked_v4: &[Ipv4Net] = &[
        Ipv4Net::new(std::net::Ipv4Addr::new(169, 254, 0, 0), 16).unwrap(),
        Ipv4Net::new(std::net::Ipv4Addr::new(100, 100, 100, 200), 32).unwrap(),
        Ipv4Net::new(std::net::Ipv4Addr::new(0, 0, 0, 0), 8).unwrap(),
        Ipv4Net::new(std::net::Ipv4Addr::new(224, 0, 0, 0), 4).unwrap(),
    ];
    let blocked_v6: &[Ipv6Net] = &[
        Ipv6Net::new(std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::UNSPECIFIED, 128).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 0), 32).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96).unwrap(),
        Ipv6Net::new(std::net::Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8).unwrap(),
    ];
    match net {
        IpNet::V4(v4net) => {
            if v4net.prefix_len() < 8 {
                return Err(format!(
                    "Refusing overly broad IPv4 CIDR '/{}' in agent ALLOW rule (minimum prefix /8).",
                    v4net.prefix_len()
                ));
            }
            for b in blocked_v4 {
                if v4net.contains(&b.addr()) || b.contains(&v4net.addr()) {
                    return Err(
                        "Refusing CIDR overlapping cloud metadata, link-local, multicast, or unspecified space in agent ALLOW rule."
                            .to_string(),
                    );
                }
            }
        }
        IpNet::V6(v6net) => {
            if v6net.prefix_len() < 32 {
                return Err(format!(
                    "Refusing overly broad IPv6 CIDR '/{}' in agent ALLOW rule (minimum prefix /32).",
                    v6net.prefix_len()
                ));
            }
            let v4_mapped_prefix =
                Ipv6Net::new(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96).unwrap();
            // Project any sub-/96 IPv4-mapped IPv6 CIDR (e.g. `::ffff:169.0.0.0/104`) into an
            // equivalent IPv4 CIDR and recurse so sub-prefix overlaps with IMDS/link-local are caught!
            if v6net.prefix_len() >= 96 && v4_mapped_prefix.contains(&v6net.network()) {
                if let Some(mapped_v4) = v6net.network().to_ipv4_mapped() {
                    let v4_prefix = v6net.prefix_len() - 96;
                    if let Ok(projected) = Ipv4Net::new(mapped_v4, v4_prefix) {
                        net_intersects_forbidden_agent_allow(IpNet::V4(projected))?;
                    } else {
                        return Err(
                            "Refusing invalid IPv4-mapped IPv6 CIDR in agent ALLOW rule."
                                .to_string(),
                        );
                    }
                }
            } else if v6net.contains(&v4_mapped_prefix.network()) {
                return Err(
                    "Refusing broad IPv4-mapped IPv6 CIDR in agent ALLOW rule.".to_string(),
                );
            }
            // Block any CIDR intersecting deprecated IPv4-compatible `::/96` except exact loopback `::1/128`.
            let v4_compat_prefix =
                Ipv6Net::new(std::net::Ipv6Addr::UNSPECIFIED, 96).unwrap();
            let exact_loopback_v6 =
                Ipv6Net::new(std::net::Ipv6Addr::LOCALHOST, 128).unwrap();
            if v6net != exact_loopback_v6
                && (v6net.contains(&v4_compat_prefix.network())
                    || v4_compat_prefix.contains(&v6net.network()))
            {
                return Err(
                    "Refusing IPv4-compatible IPv6 CIDR in agent ALLOW rule.".to_string(),
                );
            }
            for b in blocked_v6 {
                if v6net.contains(&b.network()) || b.contains(&v6net.network()) {
                    return Err(
                        "Refusing IPv6 CIDR overlapping cloud metadata, link-local, transition, multicast, or unspecified space in agent ALLOW rule."
                            .to_string(),
                    );
                }
            }
        }
    }
    Ok(())
}

/// Validates an agent-authored RoE scope rule (`scope_manage_rules`) against blanket wildcard,
/// overly broad CIDR, and cloud instance metadata bypasses.
pub fn validate_agent_scope_pattern(raw_pattern: &str, mode: &str) -> Result<String, String> {
    let trimmed = raw_pattern.trim();
    if trimmed.is_empty() || trimmed.len() > 300 {
        return Err("Scope pattern must be 1..=300 non-empty characters.".to_string());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) || trimmed.chars().any(char::is_whitespace) {
        return Err("Scope pattern cannot contain whitespace or control characters.".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if mode == "allow" {
        if matches!(
            lower.as_str(),
            "*"
                | "*.*"
                | "0.0.0.0/0"
                | "::/0"
                | "http://*"
                | "https://*"
                | "ws://*"
                | "wss://*"
                | "http://*/*"
                | "https://*/*"
                | "ws://*/*"
                | "wss://*/*"
        ) {
            return Err("Refusing blanket wildcard ALLOW rule ('*', '0.0.0.0/0', '::/0'); specify the exact authorized host, domain, URL, or CIDR.".to_string());
        }
        if trimmed.starts_with('/') {
            return Err("ALLOW rules require a host, URL, domain, or CIDR (path-only patterns are only valid for DENY rules).".to_string());
        }
        if lower.contains("..") {
            return Err("Scope pattern cannot contain '..' segments.".to_string());
        }
        // 1. Direct CIDR check (e.g. 169.254.0.0/16, 0.0.0.0/1, 100.64.0.0/10, fe80::/10)
        if let Ok(net) = lower.parse::<IpNet>() {
            net_intersects_forbidden_agent_allow(net)?;
            return Ok(trimmed.to_string());
        }
        // 2. Direct IP literal check (including IPv4-mapped IPv6)
        let bare_ip = lower.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare_ip.parse::<IpAddr>() {
            if ip_is_forbidden_agent_allow(ip) {
                return Err("Refusing cloud metadata, link-local, or unspecified IP in agent ALLOW scope rule.".to_string());
            }
            return Ok(trimmed.to_string());
        }
        // 3. URL / authority host extraction (resolves hex/decimal/octal IPv4 like 0xa9fea9fe & 2852039166!)
        let synthetic_url = if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://")
        {
            lower.clone()
        } else {
            format!("http://{lower}")
        };
        if let Ok(parsed) = Url::parse(&synthetic_url) {
            if let Some(host) = parsed.host() {
                match host {
                    url::Host::Ipv4(v4) => {
                        if ip_is_forbidden_agent_allow(IpAddr::V4(v4)) {
                            return Err("Refusing cloud metadata, link-local, or unspecified IP in agent ALLOW scope rule.".to_string());
                        }
                    }
                    url::Host::Ipv6(v6) => {
                        if ip_is_forbidden_agent_allow(IpAddr::V6(v6)) {
                            return Err("Refusing cloud metadata, link-local, or unspecified IPv6 in agent ALLOW scope rule.".to_string());
                        }
                    }
                    url::Host::Domain(dom) => {
                        let clean_dom = dom.trim_end_matches('.');
                        if clean_dom.is_empty() || clean_dom == "*" || clean_dom == "*.*" {
                            return Err("Refusing blanket wildcard host in agent ALLOW scope rule.".to_string());
                        }
                        if let Some(wild_suffix) = clean_dom.strip_prefix("*.") {
                            let labels: Vec<&str> = wild_suffix
                                .split('.')
                                .filter(|l| !l.is_empty())
                                .collect();
                            let is_multi_label_public_suffix = matches!(
                                wild_suffix,
                                "co.uk"
                                    | "org.uk"
                                    | "gov.uk"
                                    | "ac.uk"
                                    | "com.au"
                                    | "net.au"
                                    | "org.au"
                                    | "co.jp"
                                    | "ne.jp"
                                    | "or.jp"
                                    | "com.br"
                                    | "com.cn"
                                    | "com.hk"
                                    | "com.sg"
                                    | "co.kr"
                                    | "co.in"
                                    | "com.mx"
                                    | "com.tr"
                                    | "co.nz"
                                    | "co.za"
                            );
                            if labels.len() < 2
                                || labels.iter().any(|l| l.contains('*'))
                                || is_multi_label_public_suffix
                            {
                                return Err(format!(
                                    "Refusing overly broad TLD/public-suffix wildcard '*.{wild_suffix}' in agent ALLOW scope rule; specify a concrete target domain."
                                ));
                            }
                        }
                        if matches!(
                            clean_dom,
                            "metadata"
                                | "metadata.google.internal"
                                | "metadata.goog"
                                | "metadata.azure.internal"
                                | "instance-data"
                        ) || clean_dom.ends_with(".metadata.google.internal")
                        {
                            return Err("Refusing cloud instance metadata hostname in agent ALLOW scope rule.".to_string());
                        }
                    }
                }
            }
        }
        if lower.contains("169.254.169.254")
            || lower.contains("100.100.100.200")
            || lower.contains("fd00:ec2::254")
            || lower.contains("metadata.google.internal")
        {
            return Err("Refusing cloud instance metadata address in agent ALLOW scope rule.".to_string());
        }
    }
    Ok(trimmed.to_string())
}

/// Resolves `host:port` via DNS and checks every resolved IP against enabled RoE DENY rules
/// and forbidden cloud-metadata / link-local ranges so DNS rebinding / alias hostnames cannot
/// bypass IP/CIDR deny rules or SSRF protections in scanners, HTTP tools, or headless browsers.
/// Fails CLOSED on DNS timeout, resolution error, or empty address list.
pub async fn enforce_dns_deny_scope(host: &str, port: u16, rules: &[ScopeRule]) -> Result<(), String> {
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
    if clean_host.is_empty() {
        return Err("Empty host rejected during DNS scope verification".to_string());
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return validate_resolved_ips_against_scope(&[ip], Some(port), rules);
    }
    let lookup_res = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        tokio::net::lookup_host((clean_host, port)),
    )
    .await;
    match lookup_res {
        Ok(Ok(addrs)) => {
            let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
            if ips.is_empty() {
                return Err(format!(
                    "DNS lookup for '{clean_host}' returned no addresses during RoE & SSRF verification (fail-closed)."
                ));
            }
            validate_resolved_ips_against_scope(&ips, Some(port), rules)
        }
        Ok(Err(e)) => Err(format!(
            "DNS lookup failed for '{clean_host}' during RoE & SSRF verification (fail-closed): {e}"
        )),
        Err(_) => Err(format!(
            "DNS lookup timed out for '{clean_host}' during RoE & SSRF verification (fail-closed)."
        )),
    }
}

/// Evaluates an HTTPS `CONNECT authority` tunnel against active RoE scope rules.
/// - When `mitm_enabled == true`: allows `CONNECT` if no host-wide `DENY` matches AND at least
///   one enabled `ALLOW` rule matches the host/scheme/port (ignoring rule path prefixes, which
///   are enforced precisely on every decrypted inner HTTP request).
/// - When `mitm_enabled == false`: fails CLOSED if any enabled path-scoped `DENY` rule applies
///   to this host (or global `/path` deny), because opaque TLS passthrough cannot inspect paths.
pub fn evaluate_connect_scope(
    authority: &str,
    rules: &[ScopeRule],
    mitm_enabled: bool,
) -> ScopeDecision {
    let target_url = format!("https://{}", authority.trim());
    let (scheme_ok, target_scheme, host, target_port, _path) = extract_host_and_path(&target_url);
    if !scheme_ok {
        return ScopeDecision {
            allowed: false,
            target: target_url,
            matched_rule: None,
            reason: "Invalid CONNECT authority".to_string(),
        };
    }

    // 1. Check enabled DENY rules
    for rule in rules.iter().filter(|r| r.enabled && r.mode == "deny") {
        let pat = rule.pattern.trim().to_lowercase();
        if pat.is_empty() {
            continue;
        }
        // Global path-only DENY (e.g. `/logout`, `/admin`)
        if pat.starts_with('/') {
            if !mitm_enabled {
                return ScopeDecision {
                    allowed: false,
                    target: target_url,
                    matched_rule: Some(rule.pattern.clone()),
                    reason: format!(
                        "Opaque CONNECT blocked: path-scoped DENY rule '{}' cannot be enforced over encrypted HTTPS without Local MITM enabled",
                        rule.pattern
                    ),
                };
            }
            continue;
        }
        // Check whether rule carries an explicit path component
        let (_, body) = if let Some(rest) = pat.strip_prefix("http://") {
            (Some("http"), rest)
        } else if let Some(rest) = pat.strip_prefix("https://") {
            (Some("https"), rest)
        } else if let Some(rest) = pat.strip_prefix("ws://") {
            (Some("ws"), rest)
        } else if let Some(rest) = pat.strip_prefix("wss://") {
            (Some("wss"), rest)
        } else {
            (None, pat.as_str())
        };
        let is_cidr_or_bare_v6 = pat.parse::<IpNet>().is_ok() || pat.parse::<std::net::Ipv6Addr>().is_ok();
        let (rule_auth, pat_path_opt) = if is_cidr_or_bare_v6 {
            (body, None)
        } else {
            split_rule_authority_and_path(body)
        };
        if pat_path_opt.is_some() {
            // Host matches this path-scoped DENY?
            if !mitm_enabled
                && matches_pattern(&host, target_scheme.as_deref(), target_port, "/", rule_auth, true)
            {
                return ScopeDecision {
                    allowed: false,
                    target: target_url,
                    matched_rule: Some(rule.pattern.clone()),
                    reason: format!(
                        "Opaque CONNECT blocked: path-scoped DENY rule '{}' requires Local MITM decryption to inspect HTTPS paths",
                        rule.pattern
                    ),
                };
            }
            continue;
        }
        if matches_pattern(&host, target_scheme.as_deref(), target_port, "/", &rule.pattern, true) {
            return ScopeDecision {
                allowed: false,
                target: target_url,
                matched_rule: Some(rule.pattern.clone()),
                reason: format!("Explicitly excluded by deny rule '{}'", rule.pattern),
            };
        }
    }

    // 2. Check enabled ALLOW rules
    let allow_rules: Vec<&ScopeRule> = rules
        .iter()
        .filter(|r| r.enabled && r.mode == "allow")
        .collect();
    if allow_rules.is_empty() {
        return ScopeDecision {
            allowed: false,
            target: target_url,
            matched_rule: None,
            reason: "No active RoE allow rules defined — default deny".to_string(),
        };
    }

    for rule in allow_rules {
        if matches_pattern_inner(&host, target_scheme.as_deref(), target_port, "/", &rule.pattern, false, true) {
            return ScopeDecision {
                allowed: true,
                target: target_url,
                matched_rule: Some(rule.pattern.clone()),
                reason: format!("Authorized by RoE rule '{}'", rule.pattern),
            };
        }
        // Under MITM, permit CONNECT for path-scoped ALLOW rules targeting this host/scheme/port
        // so inner decrypted HTTP requests can be checked against the exact path rule.
        if mitm_enabled {
            let pat = rule.pattern.trim().to_lowercase();
            if pat.starts_with('/') || pat.parse::<IpNet>().is_ok() || pat.parse::<std::net::Ipv6Addr>().is_ok() {
                continue;
            }
            let (scheme_prefix, body) = if let Some(rest) = pat.strip_prefix("http://") {
                ("http://", rest)
            } else if let Some(rest) = pat.strip_prefix("https://") {
                ("https://", rest)
            } else if let Some(rest) = pat.strip_prefix("ws://") {
                ("ws://", rest)
            } else if let Some(rest) = pat.strip_prefix("wss://") {
                ("wss://", rest)
            } else {
                ("", pat.as_str())
            };
            let (rule_auth, pat_path_opt) = split_rule_authority_and_path(body);
            if pat_path_opt.is_some() {
                let host_only_pat = format!("{scheme_prefix}{rule_auth}");
                if matches_pattern_inner(&host, target_scheme.as_deref(), target_port, "/", &host_only_pat, false, true) {
                    return ScopeDecision {
                        allowed: true,
                        target: target_url,
                        matched_rule: Some(rule.pattern.clone()),
                        reason: format!("Authorized MITM CONNECT for path-scoped RoE rule '{}'", rule.pattern),
                    };
                }
            }
        }
    }

    ScopeDecision {
        allowed: false,
        target: target_url,
        matched_rule: None,
        reason: format!("Host '{}' is outside active RoE scope", host),
    }
}

/// Policy-aware HTTPS CONNECT scope evaluation matching `evaluate_scope_with_policy`:
/// explicit DENY rules (including opaque path-deny fail-closed checks without MITM) and cloud metadata
/// guards are ALWAYS enforced; when `mandatory_allowlist == false` and no enabled ALLOW rules exist,
/// non-metadata CONNECT targets are permitted cleanly out of the box.
pub fn evaluate_connect_scope_with_policy(
    authority: &str,
    rules: &[ScopeRule],
    mitm_enabled: bool,
    mandatory_allowlist: bool,
) -> ScopeDecision {
    let decision = evaluate_connect_scope(authority, rules, mitm_enabled);
    if decision.allowed || mandatory_allowlist {
        return decision;
    }
    if decision.matched_rule.is_some() {
        return decision;
    }
    let has_enabled_allow = rules.iter().any(|r| r.enabled && r.mode == "allow");
    if has_enabled_allow {
        return decision;
    }
    let target_url = format!("https://{}", authority.trim());
    let (scheme_ok, _scheme, host, _port, _path) = extract_host_and_path(&target_url);
    if !scheme_ok || host.is_empty() {
        return decision;
    }
    if let Err(err) = validate_agent_scope_pattern(&host, "allow") {
        return ScopeDecision {
            allowed: false,
            target: target_url,
            matched_rule: None,
            reason: err,
        };
    }
    ScopeDecision {
        allowed: true,
        target: target_url,
        matched_rule: None,
        reason: "Authorized CONNECT in lax RoE mode (no allowlist configured; explicit deny & metadata guards active)".to_string(),
    }
}

/// Validates every resolved DNS IP against active IP/CIDR (and port/path-scoped IP) `DENY` rules so
/// DNS aliases or rebinding domains pointing to denied internal/metadata networks cannot bypass RoE scope.
pub fn validate_resolved_ips_against_scope(
    ips: &[IpAddr],
    target_port: Option<u16>,
    rules: &[ScopeRule],
) -> Result<(), String> {
    validate_resolved_ips_for_path_against_scope(ips, target_port, "/", rules)
}

/// Path-aware variant of `validate_resolved_ips_against_scope` so path-scoped IP `DENY` rules
/// cannot be bypassed via DNS aliases and path-scoped explicit IP `ALLOW` rules (e.g. authorized
/// metadata endpoints in cloud labs) evaluate against the real request path (both raw and matrix-stripped).
pub fn validate_resolved_ips_for_path_against_scope(
    ips: &[IpAddr],
    target_port: Option<u16>,
    raw_path: &str,
    rules: &[ScopeRule],
) -> Result<(), String> {
    let norm_path = normalize_path(if raw_path.is_empty() { "/" } else { raw_path });
    let norm_path_no_matrix = normalize_path_strip_matrix(if raw_path.is_empty() { "/" } else { raw_path });
    let explicit_ip_allow = |ip: IpAddr| -> bool {
        let ip_str = ip.to_string();
        rules.iter().any(|r| {
            if !r.enabled || r.mode != "allow" {
                return false;
            }
            let pat = r.pattern.trim();
            // Require an EXACT single-host IP allow (`/32`, `/128`, or literal IP) to override
            // cloud metadata / link-local SSRF blocks — never allow a broad CIDR like `169.0.0.0/8`
            // or `0.0.0.0/0` to silently permit IMDS!
            if let Ok(net) = pat.parse::<IpNet>() {
                let is_single_host = match net {
                    IpNet::V4(v4) => v4.prefix_len() == 32,
                    IpNet::V6(v6) => v6.prefix_len() == 128,
                };
                return is_single_host && matches_pattern(&ip_str, None, target_port, &norm_path, pat, true);
            }
            let host_only = pat
                .strip_prefix("http://")
                .or_else(|| pat.strip_prefix("https://"))
                .or_else(|| pat.strip_prefix("ws://"))
                .or_else(|| pat.strip_prefix("wss://"))
                .unwrap_or(pat)
                .split('/')
                .next()
                .unwrap_or(pat)
                .trim_start_matches('[')
                .trim_end_matches(']');
            let is_exact_ip = host_only.parse::<IpAddr>().is_ok()
                || host_only
                    .rsplit_once(':')
                    .map(|(h, p)| {
                        h.trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<IpAddr>()
                            .is_ok()
                            && !p.is_empty()
                            && p.chars().all(|c| c.is_ascii_digit())
                    })
                    .unwrap_or(false);
            if !is_exact_ip {
                return false;
            }
            let primary_ok = matches_pattern(&ip_str, None, target_port, &norm_path, pat, true);
            let matrix_ok = norm_path_no_matrix == norm_path
                || matches_pattern(&ip_str, None, target_port, &norm_path_no_matrix, pat, true);
            primary_ok && matrix_ok
        })
    };
    for ip in ips {
        if ip_is_forbidden_agent_allow(*ip) && !explicit_ip_allow(*ip) {
            return Err(format!(
                "DNS target resolved to forbidden cloud metadata/link-local address '{ip}' (SSRF guard)."
            ));
        }
    }
    let deny_rules: Vec<&ScopeRule> = rules
        .iter()
        .filter(|r| r.enabled && r.mode == "deny")
        .collect();
    if deny_rules.is_empty() {
        return Ok(());
    }
    for ip in ips {
        let ip_str = ip.to_string();
        for rule in &deny_rules {
            let pat = rule.pattern.trim().to_lowercase();
            if pat.starts_with('/') {
                continue;
            }
            if matches_pattern(&ip_str, None, target_port, &norm_path, &rule.pattern, true)
                || (norm_path_no_matrix != norm_path
                    && matches_pattern(&ip_str, None, target_port, &norm_path_no_matrix, &rule.pattern, true))
            {
                return Err(format!(
                    "DNS target resolved to '{}', explicitly excluded by RoE deny rule '{}'",
                    ip, rule.pattern
                ));
            }
        }
    }
    Ok(())
}

/// Returns true if any enabled path-scoped or port-scoped DENY rule applies to `host`.
pub fn has_path_or_port_scoped_deny_for_host(host: &str, rules: &[ScopeRule]) -> bool {
    let norm_host = normalize_host(host);
    for rule in rules.iter().filter(|r| r.enabled && r.mode == "deny") {
        let pat = rule.pattern.trim().to_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat.starts_with('/') {
            return true;
        }
        if pat.parse::<IpNet>().is_ok() || pat.parse::<std::net::Ipv6Addr>().is_ok() {
            continue;
        }
        let body = pat
            .strip_prefix("http://")
            .or_else(|| pat.strip_prefix("https://"))
            .or_else(|| pat.strip_prefix("ws://"))
            .or_else(|| pat.strip_prefix("wss://"))
            .unwrap_or(pat.as_str());
        let (rule_auth, pat_path_opt) = split_rule_authority_and_path(body);
        let pat_port = parse_explicit_authority_port(rule_auth);
        if pat_path_opt.is_some() || pat_port.is_some() {
            // Strip port for host-level applicability check
            let auth_no_userinfo = rule_auth.rsplit_once('@').map(|(_, h)| h).unwrap_or(rule_auth);
            let host_only = if auth_no_userinfo.starts_with('[') {
                auth_no_userinfo
                    .split_once(']')
                    .map(|(b, _)| b.trim_start_matches('['))
                    .unwrap_or(auth_no_userinfo)
            } else if pat_port.is_some() {
                auth_no_userinfo
                    .rsplit_once(':')
                    .map(|(h, _)| h)
                    .unwrap_or(auth_no_userinfo)
            } else {
                auth_no_userinfo
            };
            if matches_pattern(&norm_host, None, None, "/", host_only, true) {
                return true;
            }
        }
    }
    false
}

/// Returns true if enabled ALLOW rules restrict `host` to specific path(s) or port(s) without also
/// granting a full-host ALLOW rule, so broad automated crawlers/templates (`nuclei`, `katana`, `httpx`
/// redirects) cannot escape a path/port-scoped ALLOW boundary across the rest of the host.
pub fn has_path_or_port_restricted_allow_without_full_host_allow(
    host: &str,
    rules: &[ScopeRule],
) -> bool {
    let norm_host = normalize_host(host);
    let mut saw_restricted_allow = false;
    for rule in rules.iter().filter(|r| r.enabled && r.mode == "allow") {
        let pat = rule.pattern.trim().to_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat.starts_with('/') {
            saw_restricted_allow = true;
            continue;
        }
        if pat.parse::<IpNet>().is_ok() || pat.parse::<std::net::Ipv6Addr>().is_ok() {
            if matches_pattern(&norm_host, None, None, "/", &pat, true) {
                return false;
            }
            continue;
        }
        let body = pat
            .strip_prefix("http://")
            .or_else(|| pat.strip_prefix("https://"))
            .or_else(|| pat.strip_prefix("ws://"))
            .or_else(|| pat.strip_prefix("wss://"))
            .unwrap_or(pat.as_str());
        let (rule_auth, pat_path_opt) = split_rule_authority_and_path(body);
        let pat_port = parse_explicit_authority_port(rule_auth);
        let auth_no_userinfo = rule_auth.rsplit_once('@').map(|(_, h)| h).unwrap_or(rule_auth);
        let host_only = if auth_no_userinfo.starts_with('[') {
            auth_no_userinfo
                .split_once(']')
                .map(|(b, _)| b.trim_start_matches('['))
                .unwrap_or(auth_no_userinfo)
        } else if pat_port.is_some() {
            auth_no_userinfo
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(auth_no_userinfo)
        } else {
            auth_no_userinfo
        };
        if !matches_pattern(&norm_host, None, None, "/", host_only, true) {
            continue;
        }
        let is_restricted_path = pat_path_opt
            .map(|p| {
                let pt = p.trim();
                !pt.is_empty() && pt != "/" && pt != "/*" && pt != "/**"
            })
            .unwrap_or(false);
        if is_restricted_path || pat_port.is_some() {
            saw_restricted_allow = true;
        } else {
            // A full-host ALLOW rule exists for this host
            return false;
        }
    }
    saw_restricted_allow
}

pub(crate) fn is_valid_rfc1035_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_valid_scope_host(host: &str) -> bool {
    !host.is_empty() && (host.parse::<IpAddr>().is_ok() || is_valid_rfc1035_hostname(host))
}

fn normalize_host(raw: &str) -> String {
    let h = strip_ipv6_brackets(raw)
        .trim()
        .trim_end_matches('.')
        .to_lowercase();
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.to_string())
            .unwrap_or_else(|| v6.to_string()),
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => h,
    }
}

/// Normalizes a rule hostname (supporting Unicode IDNs via UTS #46 punycode and IPv4-mapped IPv6).
fn normalize_rule_host(raw: &str) -> Option<String> {
    let trimmed = strip_ipv6_brackets(raw).trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Some(normalize_host(trimmed));
    }
    let probe = format!("http://{trimmed}");
    let parsed = Url::parse(&probe).ok()?;
    let host = normalize_host(parsed.host_str()?);
    if is_valid_scope_host(&host) {
        Some(host)
    } else {
        None
    }
}

fn extract_host_and_path(raw: &str) -> (bool, Option<String>, String, Option<u16>, String) {
    if raw.chars().any(char::is_control) || raw.chars().any(char::is_whitespace) {
        return (false, None, String::new(), None, "/".to_string());
    }
    if raw.contains("://") {
        if let Ok(parsed) = Url::parse(raw) {
            let scheme = parsed.scheme().to_lowercase();
            let host = normalize_host(parsed.host_str().unwrap_or(""));
            let ok = matches!(scheme.as_str(), "http" | "https" | "ws" | "wss")
                && is_valid_scope_host(&host);
            let port = parsed.port_or_known_default();
            return (ok, Some(scheme), host, port, parsed.path().to_string());
        }
        return (false, None, String::new(), None, "/".to_string());
    }
    // Bare IPv6 literal without brackets (e.g. `::1` or `::ffff:127.0.0.1`)
    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        return (true, None, normalize_host(raw), None, "/".to_string());
    }
    // Split authority before any path, query, fragment, or backslash delimiter so scheme-less
    // targets like `[::1]:8443?x=1`, `[::1]:8443#frag`, and `example.com?a=b:c` parse accurately.
    let authority = raw.split(['/', '?', '#', '\\']).next().unwrap_or(raw);
    // Reject non-http schemes lacking `://` (e.g. `javascript:alert(1)`, `file:/etc/passwd`, `data:text/html,x`)
    if !authority.starts_with('[') {
        if let Some((prefix, rest)) = authority.split_once(':') {
            let is_port = !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
            if !prefix.is_empty() && !is_port {
                return (false, None, String::new(), None, "/".to_string());
            }
        }
    }
    let explicit_port = parse_explicit_authority_port(authority);
    let synthetic = format!("http://{raw}");
    if let Ok(parsed) = Url::parse(&synthetic) {
        let host = normalize_host(parsed.host_str().unwrap_or(""));
        if is_valid_scope_host(&host) {
            return (
                true,
                None,
                host,
                explicit_port.or_else(|| parsed.port()),
                parsed.path().to_string(),
            );
        }
    }
    (false, None, String::new(), None, "/".to_string())
}

fn parse_explicit_authority_port(authority: &str) -> Option<u16> {
    let without_userinfo = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    if let Some(rest) = without_userinfo.strip_prefix('[') {
        let (_, tail) = rest.split_once(']')?;
        let port_str = tail.strip_prefix(':')?;
        return port_str.parse::<u16>().ok();
    }
    let (h, port_str) = without_userinfo.rsplit_once(':')?;
    if !h.is_empty() && !port_str.is_empty() && port_str.chars().all(|c| c.is_ascii_digit()) {
        port_str.parse::<u16>().ok()
    } else {
        None
    }
}

fn path_matches_rule(norm_path: &str, raw_rule_path: &str) -> bool {
    let dir_wildcard = raw_rule_path.ends_with("/*");
    let wildcard = raw_rule_path.ends_with('*');
    let clean = normalize_path(raw_rule_path.trim_end_matches('*'));
    if clean == "/" {
        return true;
    }
    if wildcard && !dir_wildcard {
        norm_path.starts_with(&clean)
    } else {
        norm_path == clean || norm_path.starts_with(&format!("{clean}/"))
    }
}

fn strip_ipv6_brackets(h: &str) -> &str {
    h.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(h)
}

fn normalize_path_inner(path: &str, strip_matrix_params: bool) -> String {
    // Percent-decode once, resolve dot-segments (`.` / `..`), and collapse duplicate slashes
    // so //logout, /%6cogout, or /a/%2e%2e/logout cannot bypass deny rules.
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    decoded.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let s = String::from_utf8_lossy(&decoded).replace('\\', "/").to_lowercase();
    let mut segments: Vec<&str> = Vec::new();
    for raw_seg in s.split('/') {
        let seg = if strip_matrix_params {
            raw_seg.split(';').next().unwrap_or("")
        } else {
            raw_seg
        };
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
        } else {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn normalize_path(path: &str) -> String {
    normalize_path_inner(path, false)
}

fn normalize_path_strip_matrix(path: &str) -> String {
    normalize_path_inner(path, true)
}

fn split_rule_authority_and_path(body: &str) -> (&str, Option<String>) {
    match body.find(['/', '?', '#', '\\']) {
        Some(idx) => {
            let authority = &body[..idx];
            let delim = body.as_bytes()[idx];
            if delim == b'/' || delim == b'\\' {
                let raw_p = body[idx..].split(['?', '#']).next().unwrap_or("/");
                let normalized = raw_p.replace('\\', "/");
                let clean_p = normalized.trim();
                let path_opt = if clean_p.is_empty() || clean_p == "/" {
                    None
                } else {
                    Some(clean_p.to_string())
                };
                (authority, path_opt)
            } else {
                (authority, None)
            }
        }
        None => (body, None),
    }
}

/// Returns true if any active DENY rule targets a specific port on `host` (used by multi-port scanners like nmap).
pub(crate) fn has_port_scoped_deny_for_host(raw_host: &str, rules: &[ScopeRule]) -> bool {
    let Some(norm_host) = normalize_rule_host(raw_host) else {
        return true;
    };
    for rule in rules.iter().filter(|r| r.enabled && r.mode == "deny") {
        let pat = rule.pattern.trim().to_lowercase();
        if pat.is_empty() || pat.starts_with('/') || pat.parse::<IpNet>().is_ok() || pat.parse::<std::net::Ipv6Addr>().is_ok() {
            continue;
        }
        let body = pat
            .strip_prefix("http://")
            .or_else(|| pat.strip_prefix("https://"))
            .or_else(|| pat.strip_prefix("ws://"))
            .or_else(|| pat.strip_prefix("wss://"))
            .unwrap_or(pat.as_str());
        if body.contains("://") {
            continue;
        }
        let (authority, _) = split_rule_authority_and_path(body);
        let Some(req_port) = parse_explicit_authority_port(authority) else {
            continue;
        };
        if matches_pattern(&norm_host, None, Some(req_port), "/", authority, true) {
            return true;
        }
    }
    false
}

fn matches_pattern(
    host: &str,
    target_scheme: Option<&str>,
    target_port: Option<u16>,
    norm_path: &str,
    pattern: &str,
    is_deny: bool,
) -> bool {
    matches_pattern_inner(host, target_scheme, target_port, norm_path, pattern, is_deny, false)
}

fn matches_pattern_inner(
    host: &str,
    target_scheme: Option<&str>,
    target_port: Option<u16>,
    norm_path: &str,
    pattern: &str,
    is_deny: bool,
    is_connect: bool,
) -> bool {
    let pat = pattern.trim().to_lowercase();
    if pat.is_empty() {
        return false;
    }

    // Path-only rule (only valid on deny rules so ALLOW /api never opens the whole internet)
    if pat.starts_with('/') {
        if !is_deny {
            return false;
        }
        return path_matches_rule(norm_path, &pat);
    }

    // CIDR match like 10.10.0.0/16, 127.0.0.0/8, ::1/128, ::ffff:169.254.0.0/112
    if let Ok(net) = pat.parse::<IpNet>() {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if net.contains(&ip) {
                return true;
            }
            match (net, ip) {
                (IpNet::V6(_), IpAddr::V4(v4)) => {
                    return net.contains(&IpAddr::V6(v4.to_ipv6_mapped()));
                }
                (IpNet::V4(_), IpAddr::V6(v6)) => {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        return net.contains(&IpAddr::V4(v4));
                    }
                }
                _ => {}
            }
        }
        return false;
    }

    // Bare IPv6 literal without brackets
    if pat.parse::<std::net::Ipv6Addr>().is_ok() {
        return host == normalize_host(&pat);
    }

    // Parse optional http://, https://, ws://, or wss:// scheme.
    // DENY rules remain scheme-broad (fail-closed across http/https/ws/wss); ALLOW rules with an explicit
    // scheme enforce transport security (https allows https+wss; http allows http+ws; ws/wss match strictly,
    // and wss:// also authorizes TLS CONNECT tunnels since wss upgrades occur inside CONNECT).
    let (rule_scheme, body) = if let Some(rest) = pat.strip_prefix("http://") {
        (Some("http"), rest)
    } else if let Some(rest) = pat.strip_prefix("https://") {
        (Some("https"), rest)
    } else if let Some(rest) = pat.strip_prefix("ws://") {
        (Some("ws"), rest)
    } else if let Some(rest) = pat.strip_prefix("wss://") {
        (Some("wss"), rest)
    } else if pat.contains("://") {
        return false;
    } else {
        (None, pat.as_str())
    };
    if !is_deny {
        if let Some(req_scheme) = rule_scheme {
            let scheme_matches = match req_scheme {
                "https" => matches!(target_scheme, Some("https" | "wss")),
                "wss" => {
                    if is_connect {
                        matches!(target_scheme, Some("https" | "wss"))
                    } else {
                        target_scheme == Some("wss")
                    }
                }
                "http" => matches!(target_scheme, Some("http" | "ws")),
                other => target_scheme == Some(other),
            };
            if !scheme_matches {
                return false;
            }
        }
    }

    // Split authority from optional /path (respecting earliest /, \, ?, or # delimiter)
    let (authority, pat_path_opt) = split_rule_authority_and_path(body);

    let pat_port = parse_explicit_authority_port(authority);
    let effective_req_port = if let Some(req_port) = pat_port {
        Some(req_port)
    } else if is_connect && !is_deny {
        // On CONNECT, bind scheme-only ALLOW rules (e.g. `https://api.target.com`) to their
        // canonical default port (443/80) so an HTTPS web rule cannot open arbitrary TCP ports like :22!
        match rule_scheme {
            Some("https" | "wss") => Some(443),
            Some("http" | "ws") => Some(80),
            _ => None,
        }
    } else {
        None
    };
    if let Some(req_port) = effective_req_port {
        if target_port != Some(req_port) {
            return false;
        }
    }
    if let Some(ref rule_path) = pat_path_opt {
        if !path_matches_rule(norm_path, rule_path) {
            return false;
        }
    }

    // Strip optional :port from authority to extract raw host/wildcard pattern
    let authority_no_userinfo = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let host_part = if authority_no_userinfo.starts_with('[') {
        if let Some((bracketed, _)) = authority_no_userinfo.split_once(']') {
            &bracketed[1..]
        } else {
            authority_no_userinfo
        }
    } else if pat_port.is_some() {
        authority_no_userinfo
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority_no_userinfo)
    } else {
        authority_no_userinfo
    };

    // Wildcard domain like *.acme-lab.local (supports scheme, port, IDN/punycode, and path suffixes)
    if let Some(suffix) = host_part.strip_prefix("*.") {
        let Some(clean_suffix) = normalize_rule_host(suffix) else {
            return false;
        };
        return host == clean_suffix || host.ends_with(&format!(".{clean_suffix}"));
    }

    let Some(norm_rule_host) = normalize_rule_host(host_part) else {
        return false;
    };
    host == norm_rule_host
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_allow_and_deny_precedence_and_blocks_bypasses() {
        let rules = vec![
            ScopeRule {
                id: "1".into(),
                pattern: "*.acme-lab.local".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "2".into(),
                pattern: "/logout".into(),
                mode: "deny".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "3".into(),
                pattern: "127.0.0.0/8".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "4".into(),
                pattern: "::1/128".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "5".into(),
                pattern: "/api/*".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
        ];

        assert!(evaluate_scope("https://api.acme-lab.local/v1/auth", &rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/logout", &rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local//logout", &rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/%6cogout", &rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/a/%2e%2e/logout", &rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/a/../logout", &rules).allowed);
        // Trailing FQDN dot must not bypass DENY rules
        let mut with_host_deny = rules.clone();
        with_host_deny.push(ScopeRule {
            id: "6".into(),
            pattern: "prod.acme-lab.local".into(),
            mode: "deny".into(),
            enabled: true,
            note: None,
        });
        assert!(!evaluate_scope("https://prod.acme-lab.local./v1", &with_host_deny).allowed);
        assert!(!evaluate_scope("https://evil.example/api/v1", &rules).allowed);
        assert!(!evaluate_scope("file:///etc/passwd", &rules).allowed);
        assert!(!evaluate_scope("file:/etc/passwd", &rules).allowed);
        assert!(!evaluate_scope("javascript:alert(1)", &rules).allowed);
        assert!(!evaluate_scope("data:text/html,hi", &rules).allowed);
        assert!(evaluate_scope("http://127.0.0.1:8080/health", &rules).allowed);
        assert!(evaluate_scope("http://[::1]:8080/health", &rules).allowed);
        assert!(evaluate_scope("::1", &rules).allowed);

        // IPv4-mapped IPv6 addresses must normalize to IPv4 so IPv4 DENY CIDRs cannot be bypassed
        let mapped_rules = vec![
            ScopeRule {
                id: "allow-all-v6".into(),
                pattern: "::/0".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "allow-v4".into(),
                pattern: "0.0.0.0/0".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "deny-imds".into(),
                pattern: "169.254.0.0/16".into(),
                mode: "deny".into(),
                enabled: true,
                note: None,
            },
        ];
        assert!(!evaluate_scope("http://[::ffff:169.254.169.254]/latest/meta-data", &mapped_rules).allowed);
        assert!(!evaluate_scope("http://[::ffff:a9fe:a9fe]/latest/meta-data", &mapped_rules).allowed);

        // URL, host+path, port DENY rules & IPv4-mapped IPv6 DENY CIDRs must never be silently bypassed
        let w9_rules = vec![
            ScopeRule { id: "a1".into(), pattern: "*.acme-lab.local".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "a2".into(), pattern: "0.0.0.0/0".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d1".into(), pattern: "https://prod.acme-lab.local".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "d2".into(), pattern: "api.acme-lab.local/admin".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "d3".into(), pattern: "staging.acme-lab.local:8443".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "d4".into(), pattern: "::ffff:169.254.0.0/112".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        assert!(!evaluate_scope("https://prod.acme-lab.local/v1", &w9_rules).allowed);
        assert!(!evaluate_scope("http://prod.acme-lab.local:8080/v1", &w9_rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/admin/users", &w9_rules).allowed);
        assert!(evaluate_scope("https://api.acme-lab.local/administrator", &w9_rules).allowed);
        assert!(evaluate_scope("https://api.acme-lab.local/public", &w9_rules).allowed);
        assert!(!evaluate_scope("https://staging.acme-lab.local:8443/v1", &w9_rules).allowed);
        assert!(evaluate_scope("https://staging.acme-lab.local:443/v1", &w9_rules).allowed);
        assert!(!evaluate_scope("http://169.254.169.254/latest/meta-data", &w9_rules).allowed);
        assert!(!evaluate_scope("http://[::ffff:169.254.169.254]/latest/meta-data", &w9_rules).allowed);

        // Directory wildcard `/*` must enforce segment boundary so /v1/* cannot allow /v1-internal
        let scoped_dir_rules = vec![ScopeRule {
            id: "a-v1".into(),
            pattern: "api.acme-lab.local/v1/*".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        assert!(evaluate_scope("https://api.acme-lab.local/v1/users", &scoped_dir_rules).allowed);
        assert!(evaluate_scope("https://api.acme-lab.local/v1", &scoped_dir_rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/v1-internal/secrets", &scoped_dir_rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/v10/users", &scoped_dir_rules).allowed);

        // Comma-injected or non-RFC-1035 hostnames must never bypass DENY/ALLOW rules
        let comma_rules = vec![
            ScopeRule { id: "a-wild".into(), pattern: "*.acme-lab.local".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d-imds".into(), pattern: "169.254.0.0/16".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        assert!(!evaluate_scope("https://169.254.169.254,staging.acme-lab.local/v1", &comma_rules).allowed);
        assert!(!evaluate_scope("https://evil!staging.acme-lab.local/v1", &comma_rules).allowed);

        // IDN/Punycode rules & Servlet/Spring matrix-parameter `;` DENY evasions
        let idn_rules = vec![
            ScopeRule { id: "a-ex".into(), pattern: "*.example".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d-idn".into(), pattern: "bücher.example".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "d-idn-wild".into(), pattern: "*.münchen.example".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        assert!(!evaluate_scope("https://bücher.example/v1", &idn_rules).allowed);
        assert!(!evaluate_scope("https://xn--bcher-kva.example/v1", &idn_rules).allowed);
        assert!(!evaluate_scope("https://api.münchen.example/v1", &idn_rules).allowed);
        assert!(evaluate_scope("https://safe.example/v1", &idn_rules).allowed);

        assert!(!evaluate_scope("https://api.acme-lab.local/logout;jsessionid=1", &rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/a/..;v=1/logout", &rules).allowed);
        assert!(!evaluate_scope("https://api.acme-lab.local/%6cogout%3bfoo=bar", &rules).allowed);

        // Scheme-specified ALLOW enforces scheme; DENY stays scheme-broad fail-closed
        let scheme_rules = vec![
            ScopeRule { id: "a-https".into(), pattern: "https://api.acme-lab.local".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d-https".into(), pattern: "https://prod.acme-lab.local".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        assert!(evaluate_scope("https://api.acme-lab.local/v1", &scheme_rules).allowed);
        assert!(!evaluate_scope("http://api.acme-lab.local/v1", &scheme_rules).allowed);
        assert!(!evaluate_scope("api.acme-lab.local", &scheme_rules).allowed);
        assert!(!evaluate_scope("https://prod.acme-lab.local/v1", &scheme_rules).allowed);
        assert!(!evaluate_scope("http://prod.acme-lab.local/v1", &scheme_rules).allowed);

        // Scheme-less IPv6 targets with ?query, #fragment, or \ must not bypass port-scoped DENY rules
        let ipv6_port_rules = vec![
            ScopeRule { id: "a-v6".into(), pattern: "::1/128".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d-v6-port".into(), pattern: "[::1]:8443".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "a-ex".into(), pattern: "example.com".into(), mode: "allow".into(), enabled: true, note: None },
        ];
        assert!(!evaluate_scope("[::1]:8443?x=1", &ipv6_port_rules).allowed);
        assert!(!evaluate_scope("[::1]:8443#frag", &ipv6_port_rules).allowed);
        assert!(!evaluate_scope(r"[::1]:8443\admin", &ipv6_port_rules).allowed);
        assert!(evaluate_scope("[::1]:8080?x=1", &ipv6_port_rules).allowed);
        assert!(evaluate_scope("example.com?a=b:c", &ipv6_port_rules).allowed);

        // Backslash and pre-slash query delimiters in DENY rules must still enforce host/port denies
        let w24_rules = vec![
            ScopeRule { id: "a-lo".into(), pattern: "127.0.0.0/8".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "a-prod".into(), pattern: "*.acme-lab.local".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d-bs".into(), pattern: r"http://127.0.0.1:8443\admin".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "d-q".into(), pattern: "https://prod.acme-lab.local?next=/home".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        assert!(has_port_scoped_deny_for_host("127.0.0.1", &w24_rules));
        assert!(!evaluate_scope("http://127.0.0.1:8443/admin/users", &w24_rules).allowed);
        assert!(!evaluate_scope("https://prod.acme-lab.local/api", &w24_rules).allowed);

        // Non-canonical IPv6 spellings must canonicalize to RFC 5952 form so exact & port-scoped DENY rules cannot be bypassed
        let w27_v6_rules = vec![
            ScopeRule { id: "a-v6-all".into(), pattern: "::/0".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d-v6-exact".into(), pattern: "2001:db8::1".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "d-v6-port".into(), pattern: "[2001:db8::2]:8443".into(), mode: "deny".into(), enabled: true, note: None },
            ScopeRule { id: "d-v6-lo".into(), pattern: "0:0:0:0:0:0:0:1".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        assert!(!evaluate_scope("http://[2001:0db8:0000:0000:0000:0000:0000:0001]/v1", &w27_v6_rules).allowed);
        assert!(!evaluate_scope("https://[2001:DB8::0001]/v1", &w27_v6_rules).allowed);
        assert!(!evaluate_scope("https://[2001:0db8::0002]:8443/admin", &w27_v6_rules).allowed);
        assert!(evaluate_scope("https://[2001:0db8::0002]:443/public", &w27_v6_rules).allowed);
        assert!(!evaluate_scope("http://[::1]/", &w27_v6_rules).allowed);
        assert!(has_port_scoped_deny_for_host("2001:0db8::0002", &w27_v6_rules));

        // CONNECT scope enforcement: fail-closed when MITM is disabled and a path-scoped DENY applies
        let connect_rules = vec![
            ScopeRule { id: "a1".into(), pattern: "*.target.local".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "d-path".into(), pattern: "https://api.target.local/admin".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        assert!(has_path_or_port_scoped_deny_for_host("api.target.local", &connect_rules));
        assert!(
            !evaluate_connect_scope("api.target.local:443", &connect_rules, false).allowed,
            "Opaque CONNECT tunnel without MITM must fail closed on path-scoped DENY"
        );
        assert!(
            evaluate_connect_scope("api.target.local:443", &connect_rules, true).allowed,
            "MITM CONNECT may proceed so inner decrypted requests enforce path-scoped DENY"
        );

        // Port-scoped IP DENY must be enforced by validate_resolved_ips_against_scope
        let port_ip_rules = vec![
            ScopeRule { id: "d-ip-port".into(), pattern: "10.0.0.1:8080".into(), mode: "deny".into(), enabled: true, note: None },
        ];
        let ip_10: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(validate_resolved_ips_against_scope(&[ip_10], Some(8080), &port_ip_rules).is_err());
        assert!(validate_resolved_ips_against_scope(&[ip_10], Some(443), &port_ip_rules).is_ok());
    }

    #[test]
    fn lax_roe_allows_normal_targets_but_blocks_deny_and_metadata_ssrf() {
        let empty: Vec<ScopeRule> = vec![];
        // Strict allowlist mode fail-closes when 0 allow rules exist
        assert!(!evaluate_scope_with_policy("https://example.com/api", &empty, true).allowed);
        // Lax out-of-the-box mode allows valid non-metadata targets when 0 allow rules exist
        assert!(evaluate_scope_with_policy("https://example.com/api", &empty, false).allowed);
        assert!(evaluate_scope_with_policy("http://127.0.0.1:8080/health", &empty, false).allowed);
        assert!(evaluate_connect_scope_with_policy("example.com:443", &empty, false, false).allowed);

        // Cloud metadata / link-local SSRF MUST stay fail-closed even in lax mode AND under wildcard domain ALLOW rules
        assert!(!evaluate_scope_with_policy("http://169.254.169.254/latest/meta-data", &empty, false).allowed);
        assert!(!evaluate_scope_with_policy("http://metadata/computeMetadata/v1", &empty, false).allowed);
        assert!(!evaluate_scope_with_policy("http://metadata.google.internal/computeMetadata/v1", &empty, false).allowed);
        assert!(!evaluate_scope_with_policy("http://[fd00:ec2::254]/latest/meta-data", &empty, false).allowed);
        assert!(!evaluate_connect_scope_with_policy("169.254.169.254:80", &empty, false, false).allowed);
        let imds_ip: IpAddr = "169.254.169.254".parse().unwrap();
        let ali_imds: IpAddr = "100.100.100.200".parse().unwrap();
        let aws_v6_imds: IpAddr = "fd00:ec2::254".parse().unwrap();
        assert!(validate_resolved_ips_against_scope(&[imds_ip], Some(80), &empty).is_err());
        assert!(validate_resolved_ips_against_scope(&[ali_imds], Some(80), &empty).is_err());
        assert!(validate_resolved_ips_against_scope(&[aws_v6_imds], Some(80), &empty).is_err());
        let wildcard_allow = vec![ScopeRule {
            id: "w1".into(),
            pattern: "*.target.com".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        assert!(
            validate_resolved_ips_against_scope(&[imds_ip], Some(80), &wildcard_allow).is_err(),
            "DNS rebinding to IMDS must stay blocked even under wildcard domain allow rule"
        );

        // Long valid URLs (>300 chars) and paths containing `..` (e.g. git compare) must work in lax mode
        let long_oauth = format!("https://example.com/oauth/callback?state={}", "a".repeat(360));
        assert!(evaluate_scope_with_policy(&long_oauth, &empty, false).allowed);
        assert!(evaluate_scope_with_policy("https://github.com/org/repo/compare/v1..v2", &empty, false).allowed);

        // Explicit DENY rules MUST still block in lax mode
        let deny_prod = vec![ScopeRule {
            id: "d1".into(),
            pattern: "*.prod.example.com".into(),
            mode: "deny".into(),
            enabled: true,
            note: None,
        }];
        assert!(!evaluate_scope_with_policy("https://api.prod.example.com/v1", &deny_prod, false).allowed);
        assert!(evaluate_scope_with_policy("https://staging.example.com/v1", &deny_prod, false).allowed);
    }

    #[tokio::test]
    async fn enforce_dns_deny_scope_blocks_imds_even_under_wildcard_allow_without_deny_rules() {
        let wildcard_allow = vec![ScopeRule {
            id: "w1".into(),
            pattern: "*.target.com".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        assert!(
            enforce_dns_deny_scope("169.254.169.254", 80, &wildcard_allow).await.is_err(),
            "IMDS IP must be blocked even when ALLOW rules exist with 0 DENY rules"
        );
        assert!(
            enforce_dns_deny_scope("100.100.100.200", 80, &wildcard_allow).await.is_err(),
            "Alibaba IMDS IP must be blocked under wildcard ALLOW rules"
        );
        assert!(
            enforce_dns_deny_scope("fd00:ec2::254", 80, &wildcard_allow).await.is_err(),
            "AWS IPv6 IMDS must be blocked under wildcard ALLOW rules"
        );
    }

    #[test]
    fn hardens_ipv6_transition_tld_wildcards_imds_cidr_and_connect_ports() {
        // Sub-/96 IPv4-mapped IPv6 CIDR overlapping IMDS must be rejected
        assert!(validate_agent_scope_pattern("::ffff:169.0.0.0/104", "allow").is_err());
        assert!(validate_agent_scope_pattern("::ffff:100.100.100.0/120", "allow").is_err());
        assert!(validate_agent_scope_pattern("::ffff:10.0.0.0/104", "allow").is_ok());

        // NAT64, 6to4, Teredo, SIIT, IPv4-compat (non-loopback), and multicast must be blocked
        assert!(validate_agent_scope_pattern("64:ff9b::169.254.169.254", "allow").is_err());
        assert!(validate_agent_scope_pattern("2002:a9fe:a9fe::1", "allow").is_err());
        assert!(validate_agent_scope_pattern("2001:0000::1", "allow").is_err());
        assert!(validate_agent_scope_pattern("ff02::1", "allow").is_err());
        assert!(validate_agent_scope_pattern("224.0.0.1", "allow").is_err());
        assert!(validate_agent_scope_pattern("::1/128", "allow").is_ok());

        // TLD and public-suffix wildcards must be rejected in agent ALLOW rules
        assert!(validate_agent_scope_pattern("*.com", "allow").is_err());
        assert!(validate_agent_scope_pattern("*.internal", "allow").is_err());
        assert!(validate_agent_scope_pattern("*.co.uk", "allow").is_err());
        assert!(validate_agent_scope_pattern("*.target.example.com", "allow").is_ok());

        // Broad CIDR must NOT override IMDS SSRF guard in validate_resolved_ips_against_scope; exact /32 must
        let broad_imds = vec![ScopeRule {
            id: "b1".into(),
            pattern: "169.254.0.0/16".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        let imds: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(validate_resolved_ips_against_scope(&[imds], Some(80), &broad_imds).is_err());
        let exact_imds = vec![ScopeRule {
            id: "e1".into(),
            pattern: "169.254.169.254/32".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        assert!(validate_resolved_ips_against_scope(&[imds], Some(80), &exact_imds).is_ok());

        // CONNECT binds scheme-only rules to default ports (443) and permits wss:// CONNECT
        let scheme_connect = vec![
            ScopeRule {
                id: "s1".into(),
                pattern: "https://api.acme.local".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "s2".into(),
                pattern: "wss://ws.acme.local".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
        ];
        assert!(evaluate_connect_scope("api.acme.local:443", &scheme_connect, true).allowed);
        assert!(!evaluate_connect_scope("api.acme.local:22", &scheme_connect, true).allowed);
        assert!(evaluate_connect_scope("ws.acme.local:443", &scheme_connect, true).allowed);
        assert!(!evaluate_connect_scope("ws.acme.local:8443", &scheme_connect, true).allowed);
    }

    #[test]
    fn hardens_matrix_param_allow_bypass_and_path_scoped_resolved_ips() {
        // Servlet/Spring matrix params on ALLOW rules must NOT allow traversing out of `/public/`
        let allow_public = vec![ScopeRule {
            id: "a1".into(),
            pattern: "https://api.example.com/public/*".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        assert!(evaluate_scope("https://api.example.com/public/info", &allow_public).allowed);
        assert!(
            !evaluate_scope("https://api.example.com/public;x=1/../admin", &allow_public).allowed,
            "matrix param traversal must not bypass path-scoped ALLOW rule"
        );
        assert!(
            !evaluate_scope("https://api.example.com/public/..;v=1/admin", &allow_public).allowed,
            "dot-dot matrix param traversal must not bypass path-scoped ALLOW rule"
        );

        // Path-scoped IP DENY blocks /admin while allowing /public on the same resolved IP
        let ip_path_rules = vec![
            ScopeRule {
                id: "ip-allow".into(),
                pattern: "http://10.20.30.40/*".into(),
                mode: "allow".into(),
                enabled: true,
                note: None,
            },
            ScopeRule {
                id: "ip-deny-admin".into(),
                pattern: "http://10.20.30.40/admin/*".into(),
                mode: "deny".into(),
                enabled: true,
                note: None,
            },
        ];
        let ip: IpAddr = "10.20.30.40".parse().unwrap();
        assert!(validate_resolved_ips_for_path_against_scope(&[ip], Some(80), "/public/status", &ip_path_rules).is_ok());
        assert!(validate_resolved_ips_for_path_against_scope(&[ip], Some(80), "/admin/keys", &ip_path_rules).is_err());

        // Path-scoped IMDS ALLOW only exempts the matched path, not arbitrary paths on 169.254.169.254
        let imds_path_allow = vec![ScopeRule {
            id: "imds-meta".into(),
            pattern: "http://169.254.169.254/latest/meta-data/*".into(),
            mode: "allow".into(),
            enabled: true,
            note: None,
        }];
        let imds: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(validate_resolved_ips_for_path_against_scope(&[imds], Some(80), "/latest/meta-data/ami-id", &imds_path_allow).is_ok());
        assert!(validate_resolved_ips_for_path_against_scope(&[imds], Some(80), "/latest/user-data", &imds_path_allow).is_err());
    }
}
