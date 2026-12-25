// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{app_data_path, ensure_private_dir, resolve_home_dir};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use url::{Host, Url};
use uuid::Uuid;

const MAX_PROXY_POOL_ENTRIES: usize = 500;
const MAX_IMPORT_BYTES: usize = 128 * 1024;
const MAX_PERSIST_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyRotationStrategy {
    Off,
    RoundRobin,
    Random,
    Sticky,
}

impl ProxyRotationStrategy {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "round-robin" | "round_robin" | "rr" | "rotate" => Self::RoundRobin,
            "random" | "rand" => Self::Random,
            "sticky" | "fixed" | "first" => Self::Sticky,
            _ => Self::Off,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::RoundRobin => "round-robin",
            Self::Random => "random",
            Self::Sticky => "sticky",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoredProxyEntry {
    pub id: String,
    /// Full URL including optional credentials (NEVER serialized directly to UI or logs!).
    raw_url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub has_auth: bool,
    pub masked_url: String,
    pub enabled: bool,
    pub healthy: Option<bool>,
    pub latency_ms: Option<u64>,
    pub success_count: u64,
    pub failure_count: u64,
    pub consecutive_failures: u32,
    pub unhealthy_until: Option<std::time::SystemTime>,
    pub last_error: Option<String>,
}

impl StoredProxyEntry {
    pub fn raw_url(&self) -> &str {
        &self.raw_url
    }

    pub fn to_public(&self) -> PublicProxyEntry {
        PublicProxyEntry {
            id: self.id.clone(),
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            has_auth: self.has_auth,
            masked_url: self.masked_url.clone(),
            enabled: self.enabled,
            healthy: self.healthy,
            latency_ms: self.latency_ms,
            success_count: self.success_count,
            failure_count: self.failure_count,
            last_error: self.last_error.clone(),
        }
    }
}

/// Sanitized proxy entry safe to return over IPC, UI, and Agent tool outputs (credentials always masked).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicProxyEntry {
    pub id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub has_auth: bool,
    pub masked_url: String,
    pub enabled: bool,
    pub healthy: Option<bool>,
    pub latency_ms: Option<u64>,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPoolSnapshot {
    pub strategy: ProxyRotationStrategy,
    pub total: usize,
    pub enabled_count: usize,
    pub healthy_count: usize,
    pub entries: Vec<PublicProxyEntry>,
}

#[derive(Debug, Clone)]
pub struct SelectedProxy {
    pub id: String,
    pub raw_url: String,
    pub masked_url: String,
    pub scheme: String,
    pub has_auth: bool,
}

fn is_forbidden_proxy_ipv4(v4: Ipv4Addr) -> bool {
    v4.is_link_local()
        || v4.is_unspecified()
        || v4.octets()[0] == 0
        || v4.is_multicast()
        || v4 == Ipv4Addr::new(100, 100, 100, 200)
}

pub(crate) fn is_forbidden_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_proxy_ipv4(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_link_local_v6 = (segs[0] & 0xffc0) == 0xfe80;
            let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b;
            let is_6to4 = segs[0] == 0x2002;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            let is_v4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback();
            let is_v4_translated = segs[0..6] == [0, 0, 0, 0, 0xffff, 0];
            v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local_v6
                || is_nat64
                || is_6to4
                || is_teredo
                || is_v4_compat
                || is_v4_translated
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || v6.to_ipv4_mapped().is_some_and(is_forbidden_proxy_ipv4)
        }
    }
}

fn is_forbidden_proxy_host(parsed: &Url) -> bool {
    match parsed.host() {
        Some(Host::Ipv4(v4)) => is_forbidden_proxy_ipv4(v4),
        Some(Host::Ipv6(v6)) => is_forbidden_proxy_ip(IpAddr::V6(v6)),
        Some(Host::Domain(d)) => {
            let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
            matches!(
                norm.as_str(),
                "metadata.google.internal"
                    | "metadata.azure.internal"
                    | "metadata"
                    | "metadata.goog"
                    | "instance-data"
            ) || norm.ends_with(".metadata.google.internal")
        }
        None => true,
    }
}

pub(crate) fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn redact_url_userinfo_patterns(raw: &str) -> String {
    let mut out = raw.to_string();
    for proto in ["http://", "https://", "socks5://", "socks5h://"] {
        let mut cursor = 0usize;
        while let Some(rel) = out[cursor..].find(proto) {
            let start = cursor + rel + proto.len();
            let rest = &out[start..];
            let end_of_auth = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']'))
                .unwrap_or(rest.len());
            if let Some(at_pos) = rest[..end_of_auth].rfind('@') {
                let abs_at = start + at_pos;
                out.replace_range(start..abs_at, "••••");
                cursor = start + "••••".len() + 1;
            } else {
                cursor = start;
            }
        }
    }
    out
}

/// Parses a single proxy line in any common format:
/// - `http://host:port`, `https://user:pass@host:port`, `socks5://host:port`, `socks5h://user:pass@host:port`
/// - `host:port` (defaults to `http://`)
/// - `host:port:user:pass` (defaults to `http://`)
pub fn parse_proxy_line(raw: &str) -> Result<StoredProxyEntry, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return Err("Empty or comment line".into());
    }
    if trimmed.len() > 512 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Proxy line contains unsafe control or whitespace characters".into());
    }

    let mut parsed = if trimmed.contains("://") {
        Url::parse(trimmed).map_err(|e| format!("Invalid proxy URL: {e}"))?
    } else {
        // Handle `host:port` or `host:port:user:pass` (preserving colons inside password)
        let parts: Vec<&str> = trimmed.splitn(4, ':').collect();
        if !trimmed.starts_with('[') && parts.len() == 4 && parts[1].parse::<u16>().is_ok() {
            let (h, p, u, pw) = (parts[0], parts[1], parts[2], parts[3]);
            let mut u_url = Url::parse(&format!("http://{h}:{p}"))
                .map_err(|e| format!("Invalid proxy host:port: {e}"))?;
            u_url
                .set_username(u)
                .map_err(|_| "Invalid proxy username".to_string())?;
            u_url
                .set_password(Some(pw))
                .map_err(|_| "Invalid proxy password".to_string())?;
            u_url
        } else {
            Url::parse(&format!("http://{trimmed}"))
                .map_err(|e| format!("Invalid proxy URL: {e}"))?
        }
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks5" | "socks5h") {
        return Err(format!(
            "Unsupported proxy scheme '{scheme}'. Allowed: http, https, socks5, socks5h."
        ));
    }
    if (!parsed.path().is_empty() && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("Proxy URL must not contain a path, query, or fragment".into());
    }
    let host = parsed
        .host_str()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or("Proxy URL missing host")?
        .to_string();
    if is_forbidden_proxy_host(&parsed) {
        return Err(format!("Refusing cloud metadata or unspecified address as proxy host: {host}"));
    }
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p > 0)
        .ok_or("Proxy URL missing valid port")?;
    let has_auth = !parsed.username().is_empty() || parsed.password().is_some();
    // Normalize empty trailing slash so deduplication is deterministic
    parsed.set_path("");

    let host_disp = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let masked_url = if has_auth {
        format!("{scheme}://••••:••••@{host_disp}:{port}")
    } else {
        format!("{scheme}://{host_disp}:{port}")
    };

    Ok(StoredProxyEntry {
        id: format!("px-{}", &Uuid::new_v4().to_string()[..8]),
        raw_url: parsed.to_string(),
        scheme,
        host,
        port,
        has_auth,
        masked_url,
        enabled: true,
        healthy: None,
        latency_ms: None,
        success_count: 0,
        failure_count: 0,
        consecutive_failures: 0,
        unhealthy_until: None,
        last_error: None,
    })
}

/// Bulk-parses newline- or comma-separated proxy list text, deduplicating by canonical URL.
pub fn parse_proxy_list_text(raw_text: &str) -> (Vec<StoredProxyEntry>, usize) {
    let bounded = if raw_text.len() > MAX_IMPORT_BYTES {
        &raw_text[..raw_text.floor_char_boundary(MAX_IMPORT_BYTES)]
    } else {
        raw_text
    };
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped = 0usize;
    for chunk in bounded.split(['\n', '\r', ',']) {
        let line = chunk.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if entries.len() >= MAX_PROXY_POOL_ENTRIES {
            skipped += 1;
            continue;
        }
        match parse_proxy_line(line) {
            Ok(entry) => {
                if seen.insert(entry.raw_url.clone()) {
                    entries.push(entry);
                }
            }
            Err(_) => {
                skipped += 1;
            }
        }
    }
    (entries, skipped)
}

/// Returns true if a URL targets a loopback host (`127.0.0.0/8`, `::1`, or `localhost`).
pub fn is_loopback_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    match parsed.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        Some(Host::Domain(d)) => {
            let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
            norm == "localhost" || norm.ends_with(".localhost")
        }
        None => false,
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedProxyItem {
    raw_url: String,
    enabled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedProxyPool {
    strategy: ProxyRotationStrategy,
    entries: Vec<PersistedProxyItem>,
}

fn proxy_pool_store_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    let dir = app_data_path(&resolve_home_dir());
    Some(dir.join("proxy-pool.local.json"))
}

fn load_persisted_proxy_pool() -> Option<ProxyPoolInner> {
    let path = proxy_pool_store_path()?;
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PERSIST_BYTES {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(&path).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_PERSIST_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_PERSIST_BYTES {
        return None;
    }
    let data: PersistedProxyPool = serde_json::from_slice(&buf).ok()?;
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for item in data.entries.into_iter().take(MAX_PROXY_POOL_ENTRIES) {
        if let Ok(mut parsed) = parse_proxy_line(&item.raw_url) {
            parsed.enabled = item.enabled;
            if seen.insert(parsed.raw_url.clone()) {
                entries.push(parsed);
            }
        }
    }
    Some(ProxyPoolInner {
        strategy: Some(data.strategy),
        entries,
    })
}

fn verify_regular_or_missing(path: &std::path::Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_file(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn save_persisted_proxy_pool(strategy: ProxyRotationStrategy, entries: &[StoredProxyEntry]) {
    let Some(path) = proxy_pool_store_path() else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    if ensure_private_dir(parent, "proxy pool directory").is_err() {
        return;
    }
    if !verify_regular_or_missing(&path) {
        return;
    }
    let payload = PersistedProxyPool {
        strategy,
        entries: entries
            .iter()
            .take(MAX_PROXY_POOL_ENTRIES)
            .map(|e| PersistedProxyItem {
                raw_url: e.raw_url.clone(),
                enabled: e.enabled,
            })
            .collect(),
    };
    let Ok(json_bytes) = serde_json::to_vec(&payload) else {
        return;
    };
    let tmp = parent.join(format!("proxy-pool.{}.tmp", Uuid::new_v4()));
    let write_res: Result<(), ()> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp).map_err(|_| ())?;
        f.write_all(&json_bytes).map_err(|_| ())?;
        f.sync_all().map_err(|_| ())?;
        drop(f);

        // Re-verify destination is not a symlink immediately before replacing.
        if !verify_regular_or_missing(&path) {
            return Err(());
        }
        #[cfg(windows)]
        {
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(());
                    }
                    let bak = parent.join(format!("proxy-pool.{}.bak", Uuid::new_v4()));
                    fs::rename(&path, &bak).map_err(|_| ())?;
                    if fs::rename(&tmp, &path).is_err() {
                        let _ = fs::rename(&bak, &path);
                        return Err(());
                    }
                    let _ = fs::remove_file(&bak);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::rename(&tmp, &path).map_err(|_| ())?;
                }
                Err(_) => return Err(()),
            }
        }
        #[cfg(not(windows))]
        {
            fs::rename(&tmp, &path).map_err(|_| ())?;
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

#[derive(Default)]
struct ProxyPoolInner {
    strategy: Option<ProxyRotationStrategy>,
    entries: Vec<StoredProxyEntry>,
}

pub struct ProxyPoolManager {
    inner: Mutex<ProxyPoolInner>,
    rr_cursor: AtomicUsize,
    persist_to_disk: bool,
}

impl Default for ProxyPoolManager {
    fn default() -> Self {
        Self {
            inner: Mutex::new(ProxyPoolInner {
                strategy: Some(ProxyRotationStrategy::Off),
                entries: Vec::new(),
            }),
            rr_cursor: AtomicUsize::new(0),
            persist_to_disk: false,
        }
    }
}

static GLOBAL_PROXY_POOL: OnceLock<Arc<ProxyPoolManager>> = OnceLock::new();

pub fn global_proxy_pool() -> Arc<ProxyPoolManager> {
    GLOBAL_PROXY_POOL
        .get_or_init(|| {
            let loaded = load_persisted_proxy_pool().unwrap_or_else(|| ProxyPoolInner {
                strategy: Some(ProxyRotationStrategy::Off),
                entries: Vec::new(),
            });
            Arc::new(ProxyPoolManager {
                inner: Mutex::new(loaded),
                rr_cursor: AtomicUsize::new(0),
                persist_to_disk: !cfg!(test),
            })
        })
        .clone()
}

/// Scrubs raw proxy URLs (with or without trailing slash), raw & percent-decoded passwords,
/// and any remaining `scheme://user:pass@` prefixes from transport error strings.
pub fn sanitize_proxy_error(raw: &str, selected: &SelectedProxy) -> String {
    let mut cleaned = raw.replace(&selected.raw_url, &selected.masked_url);
    let trimmed_raw = selected.raw_url.trim_end_matches('/');
    if !trimmed_raw.is_empty() {
        cleaned = cleaned.replace(trimmed_raw, &selected.masked_url);
    }
    if let Ok(parsed) = Url::parse(&selected.raw_url) {
        let user = parsed.username();
        if user.len() >= 3 {
            cleaned = cleaned.replace(user, "••••");
            let decoded_user = percent_decode_lossy(user);
            if decoded_user.len() >= 3 && decoded_user != user {
                cleaned = cleaned.replace(&decoded_user, "••••");
            }
        }
        if let Some(pw) = parsed.password() {
            if !pw.is_empty() {
                cleaned = cleaned.replace(pw, "••••");
                let decoded = percent_decode_lossy(pw);
                if !decoded.is_empty() && decoded != pw {
                    cleaned = cleaned.replace(&decoded, "••••");
                }
            }
        }
    }
    redact_url_userinfo_patterns(&cleaned)
}

impl ProxyPoolManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> ProxyPoolSnapshot {
        let g = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let strategy = g.strategy.unwrap_or(ProxyRotationStrategy::Off);
        let enabled_count = g.entries.iter().filter(|e| e.enabled).count();
        let healthy_count = g
            .entries
            .iter()
            .filter(|e| e.enabled && e.healthy == Some(true))
            .count();
        ProxyPoolSnapshot {
            strategy,
            total: g.entries.len(),
            enabled_count,
            healthy_count,
            entries: g.entries.iter().map(StoredProxyEntry::to_public).collect(),
        }
    }

    fn persist_locked(&self, g: &ProxyPoolInner) {
        if self.persist_to_disk {
            save_persisted_proxy_pool(
                g.strategy.unwrap_or(ProxyRotationStrategy::Off),
                &g.entries,
            );
        }
    }

    pub fn set_strategy(&self, strategy: ProxyRotationStrategy) -> ProxyPoolSnapshot {
        {
            let mut g = match self.inner.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            g.strategy = Some(strategy);
            self.persist_locked(&g);
        }
        self.snapshot()
    }

    pub fn import_list(&self, raw_text: &str, replace: bool) -> (ProxyPoolSnapshot, usize, usize) {
        let (parsed, skipped) = parse_proxy_list_text(raw_text);
        let mut added = 0usize;
        {
            let mut g = match self.inner.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if replace {
                g.entries.clear();
            }
            let mut seen: HashSet<String> = g.entries.iter().map(|e| e.raw_url.clone()).collect();
            for entry in parsed {
                if g.entries.len() >= MAX_PROXY_POOL_ENTRIES {
                    break;
                }
                if seen.insert(entry.raw_url.clone()) {
                    g.entries.push(entry);
                    added += 1;
                }
            }
            if added > 0 && g.strategy.unwrap_or(ProxyRotationStrategy::Off) == ProxyRotationStrategy::Off {
                g.strategy = Some(ProxyRotationStrategy::RoundRobin);
            }
            self.persist_locked(&g);
        }
        (self.snapshot(), added, skipped)
    }

    pub fn clear(&self) -> ProxyPoolSnapshot {
        {
            let mut g = match self.inner.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            g.entries.clear();
            g.strategy = Some(ProxyRotationStrategy::Off);
            self.persist_locked(&g);
        }
        self.rr_cursor.store(0, Ordering::Relaxed);
        self.snapshot()
    }

    pub fn set_entry_enabled(&self, id: &str, enabled: bool) -> ProxyPoolSnapshot {
        {
            let mut g = match self.inner.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if let Some(item) = g.entries.iter_mut().find(|e| e.id == id) {
                item.enabled = enabled;
                self.persist_locked(&g);
            }
        }
        self.snapshot()
    }

    pub fn remove_entry(&self, id: &str) -> ProxyPoolSnapshot {
        {
            let mut g = match self.inner.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let before = g.entries.len();
            g.entries.retain(|e| e.id != id);
            if g.entries.len() != before {
                if g.entries.is_empty() {
                    g.strategy = Some(ProxyRotationStrategy::Off);
                }
                self.persist_locked(&g);
            }
        }
        self.snapshot()
    }

    /// Picks the next upstream proxy according to the active rotation strategy.
    /// Prefers entries that are NOT marked dead (`healthy != Some(false)`); falls back to any enabled entry if all failed.
    pub fn select_next(&self, require_no_auth: bool) -> Option<SelectedProxy> {
        self.select_next_excluding_for_target(require_no_auth, false, &[])
    }

    /// Picks the next upstream proxy filtered for a target's loopback locality before strategy selection.
    pub fn select_next_for_target(
        &self,
        require_no_auth: bool,
        loopback_only: bool,
    ) -> Option<SelectedProxy> {
        self.select_next_excluding_for_target(require_no_auth, loopback_only, &[])
    }

    /// Picks the next upstream proxy excluding already-attempted proxy IDs (used for automatic connect failover).
    pub fn select_next_excluding(
        &self,
        require_no_auth: bool,
        exclude_ids: &[String],
    ) -> Option<SelectedProxy> {
        self.select_next_excluding_for_target(require_no_auth, false, exclude_ids)
    }

    /// Picks the next upstream proxy excluding already-attempted proxy IDs and optionally restricting
    /// candidates to loopback proxies BEFORE strategy selection (so Sticky/RoundRobin never get
    /// trapped on remote proxies or advance `rr_cursor` when targeting localhost/127.0.0.1).
    pub fn select_next_excluding_for_target(
        &self,
        require_no_auth: bool,
        loopback_only: bool,
        exclude_ids: &[String],
    ) -> Option<SelectedProxy> {
        let g = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let strategy = g.strategy.unwrap_or(ProxyRotationStrategy::Off);
        if strategy == ProxyRotationStrategy::Off {
            return None;
        }
        let eligible: Vec<&StoredProxyEntry> = g
            .entries
            .iter()
            .filter(|e| {
                e.enabled
                    && (!require_no_auth || !e.has_auth)
                    && (!loopback_only || is_loopback_url(&e.raw_url))
                    && !exclude_ids.iter().any(|ex| ex == &e.id)
            })
            .collect();
        if eligible.is_empty() {
            return None;
        }
        let now = std::time::SystemTime::now();
        let healthy_pool: Vec<&StoredProxyEntry> = eligible
            .iter()
            .copied()
            .filter(|e| {
                e.healthy != Some(false)
                    || e.unhealthy_until.is_some_and(|until| now >= until)
            })
            .collect();
        let candidates = if healthy_pool.is_empty() {
            &eligible
        } else {
            &healthy_pool
        };

        let chosen = match strategy {
            ProxyRotationStrategy::Off => return None,
            ProxyRotationStrategy::Sticky => candidates[0],
            ProxyRotationStrategy::RoundRobin => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
                candidates[idx]
            }
            ProxyRotationStrategy::Random => {
                let mut rb = [0u8; 8];
                let _ = getrandom::getrandom(&mut rb);
                let idx = (u64::from_le_bytes(rb) as usize) % candidates.len();
                candidates[idx]
            }
        };

        Some(SelectedProxy {
            id: chosen.id.clone(),
            raw_url: chosen.raw_url.clone(),
            masked_url: chosen.masked_url.clone(),
            scheme: chosen.scheme.clone(),
            has_auth: chosen.has_auth,
        })
    }

    pub fn record_outcome(&self, id: &str, ok: bool, latency_ms: Option<u64>, err: Option<String>) {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(entry) = g.entries.iter_mut().find(|e| e.id == id) {
            if ok {
                entry.healthy = Some(true);
                entry.success_count = entry.success_count.saturating_add(1);
                entry.consecutive_failures = 0;
                entry.unhealthy_until = None;
                entry.latency_ms = latency_ms;
                entry.last_error = None;
            } else {
                let scrubbed = err.map(|msg| {
                    let sel = SelectedProxy {
                        id: entry.id.clone(),
                        raw_url: entry.raw_url.clone(),
                        masked_url: entry.masked_url.clone(),
                        scheme: entry.scheme.clone(),
                        has_auth: entry.has_auth,
                    };
                    sanitize_proxy_error(&msg, &sel)
                });
                entry.healthy = Some(false);
                entry.failure_count = entry.failure_count.saturating_add(1);
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                let backoff_secs: u64 = match entry.consecutive_failures {
                    0 | 1 => 15,
                    2 => 60,
                    _ => 300,
                };
                entry.unhealthy_until =
                    Some(std::time::SystemTime::now() + Duration::from_secs(backoff_secs));
                entry.last_error = scrubbed;
            }
        }
    }

    /// Probes all enabled proxies with bounded concurrency (max 8 parallel TCP handshakes, 4s timeout each).
    pub async fn probe_all(&self) -> ProxyPoolSnapshot {
        let targets: Vec<(String, String, u16)> = {
            let g = match self.inner.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            g.entries
                .iter()
                .filter(|e| e.enabled)
                .map(|e| (e.id.clone(), e.host.clone(), e.port))
                .collect()
        };

        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut handles = Vec::with_capacity(targets.len());
        for (id, host, port) in targets {
            let permit_sem = Arc::clone(&sem);
            handles.push(tokio::spawn(async move {
                let _permit = permit_sem.acquire_owned().await.ok();
                let t0 = Instant::now();
                let connect_host = host.trim_start_matches('[').trim_end_matches(']');
                // Resolve DNS and reject any proxy resolving to cloud metadata / link-local / unspecified IPs
                let resolved_addrs: Vec<std::net::SocketAddr> = match tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::lookup_host((connect_host, port)),
                )
                .await
                {
                    Ok(Ok(iter)) => iter.collect(),
                    Ok(Err(e)) => {
                        return (id, false, None, Some(format!("DNS lookup failed: {e}")));
                    }
                    Err(_) => {
                        return (id, false, None, Some("DNS lookup timed out (3s)".into()));
                    }
                };
                if resolved_addrs.is_empty() {
                    return (id, false, None, Some("DNS returned no addresses".into()));
                }
                if let Some(bad) = resolved_addrs.iter().find(|a| is_forbidden_proxy_ip(a.ip())) {
                    return (
                        id,
                        false,
                        None,
                        Some(format!(
                            "Blocked: proxy host resolved to forbidden metadata/link-local IP {}",
                            bad.ip()
                        )),
                    );
                }
                let mut last_err = "TCP probe failed".to_string();
                let mut connected = false;
                for addr in resolved_addrs.iter().copied().take(4) {
                    match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                        Ok(Ok(_stream)) => {
                            connected = true;
                            break;
                        }
                        Ok(Err(e)) => last_err = format!("TCP connect failed: {e}"),
                        Err(_) => last_err = "TCP probe timed out".into(),
                    }
                }
                let elapsed = t0.elapsed().as_millis() as u64;
                if connected {
                    (id, true, Some(elapsed), None)
                } else {
                    (id, false, None, Some(last_err))
                }
            }));
        }

        for h in handles {
            if let Ok((id, ok, lat, err)) = h.await {
                self.record_outcome(&id, ok, lat, err);
            }
        }
        self.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_format_proxy_list_and_masks_credentials() {
        let raw = r#"
            # Comment line
            http://alice:p%40ss%231@127.0.0.1:8080
            socks5://127.0.0.1:9050
            10.0.0.5:3128:bob:pw999
            bad://unsupported.local:1234
            http://169.254.169.254:80
            http://[::ffff:169.254.169.254]:80
            http://metadata.google.internal.:80
            http://100.100.100.200:80
            http://0.0.0.0:8080
            http://[::]:8080
            http://127.0.0.1:8080/evil/path
            127.0.0.1:8080
        "#;
        let (list, skipped) = parse_proxy_list_text(raw);
        assert_eq!(list.len(), 4);
        assert_eq!(skipped, 8);
        assert!(list[0].masked_url.contains("••••:••••@127.0.0.1:8080"));
        assert!(!list[0].masked_url.contains("alice"));
        assert!(!list[0].masked_url.contains("p%40ss"));
        assert!(list[2].masked_url.contains("••••:••••@10.0.0.5:3128"));
        assert!(!list[2].masked_url.contains("bob"));
        assert!(!list[2].masked_url.contains("pw999"));
        assert_eq!(list[1].scheme, "socks5");

        let sel = SelectedProxy {
            id: list[0].id.clone(),
            raw_url: list[0].raw_url().to_string(),
            masked_url: list[0].masked_url.clone(),
            scheme: list[0].scheme.clone(),
            has_auth: list[0].has_auth,
        };
        let scrubbed = sanitize_proxy_error(
            "connect error via http://alice:p@ss#1@127.0.0.1:8080 (user=alice raw=p%40ss%231 decoded=p@ss#1 other=socks5://u:secret@10.0.0.1:1080)",
            &sel,
        );
        assert!(!scrubbed.contains("alice"));
        assert!(!scrubbed.contains("p@ss#1"));
        assert!(!scrubbed.contains("p%40ss%231"));
        assert!(!scrubbed.contains("secret"));
        assert!(scrubbed.contains("••••"));
    }

    #[tokio::test]
    async fn probes_health_rotates_and_skips_dead_proxies() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = listener.local_addr().unwrap().port();
        // Reserve & immediately drop a port so we have a guaranteed closed loopback port
        let dead_port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let _ = listener.accept().await;
            }
        });

        let pool = ProxyPoolManager::new();
        let raw = format!("http://127.0.0.1:{dead_port}\nhttp://127.0.0.1:{live_port}\n");
        let (snap, added, skipped) = pool.import_list(&raw, true);
        assert_eq!(added, 2);
        assert_eq!(skipped, 0);
        assert_eq!(snap.strategy, ProxyRotationStrategy::RoundRobin);

        let probed = pool.probe_all().await;
        assert_eq!(probed.healthy_count, 1);

        // Rotation must skip dead proxy and always pick the live healthy proxy!
        for _ in 0..3 {
            let sel = pool.select_next(false).expect("must pick live proxy");
            assert!(sel.masked_url.ends_with(&format!(":{live_port}")));
        }
        srv.abort();
    }

    #[test]
    fn loopback_only_selection_filters_before_sticky_and_round_robin() {
        // Mixed pool: remote proxy at index 0, loopback proxy at index 1.
        let pool = ProxyPoolManager::new();
        let (_, added, skipped) = pool.import_list("http://10.0.0.5:3128\nhttp://127.0.0.1:8080\n", true);
        assert_eq!(added, 2);
        assert_eq!(skipped, 0);

        // Sticky must select the loopback entry even though index 0 is remote.
        pool.set_strategy(ProxyRotationStrategy::Sticky);
        let sel = pool
            .select_next_for_target(false, true)
            .expect("Sticky with loopback_only must pick index 1 loopback proxy");
        assert!(sel.masked_url.contains("127.0.0.1:8080"));

        // RoundRobin must consistently pick the loopback entry on every call.
        pool.set_strategy(ProxyRotationStrategy::RoundRobin);
        for _ in 0..4 {
            let rr = pool
                .select_next_for_target(false, true)
                .expect("RoundRobin with loopback_only must pick loopback proxy");
            assert!(rr.masked_url.contains("127.0.0.1:8080"));
        }

        // Pure remote pool with loopback_only returns None without advancing rr_cursor.
        let remote_only = ProxyPoolManager::new();
        remote_only.import_list("http://10.0.0.5:3128\nhttp://10.0.0.6:3128\n", true);
        assert!(remote_only.select_next_for_target(false, true).is_none());
        let first_remote = remote_only.select_next(false).unwrap();
        assert!(first_remote.masked_url.contains("10.0.0.5:3128"));
    }

    #[test]
    fn blocks_zero_slash_8_and_parses_colon_passwords() {
        let pool = ProxyPoolManager::new();
        // 0.0.0.0/8 (not just 0.0.0.0) must be rejected as an unspecified/non-routable proxy host
        let (_, added_zero, skipped_zero) = pool.import_list("http://0.1.2.3:8080\nhttp://0.255.0.1:3128\n", true);
        assert_eq!(added_zero, 0);
        assert_eq!(skipped_zero, 2);

        // host:port:user:pass where password contains colons must parse cleanly; non-numeric port must skip
        let (snap, added_pw, skipped_pw) = pool.import_list(
            "proxy.example.com:8080:alice:pa:ss:word:1\nproxy.example.com:notaport:alice:secret\n",
            true,
        );
        assert_eq!(added_pw, 1);
        assert_eq!(skipped_pw, 1);
        assert_eq!(snap.entries.len(), 1);
        assert!(snap.entries[0].has_auth);
        assert!(snap.entries[0].masked_url.contains("proxy.example.com:8080"));
        assert!(!snap.entries[0].masked_url.contains("pa:ss"));
    }
}
