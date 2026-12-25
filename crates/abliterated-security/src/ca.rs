// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::platform_info;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{Datelike, Duration as ChronoDuration, Utc};
use rcgen::{
    date_time_ymd, BasicConstraints, Certificate, CertificateParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static CA_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);
static CA_GEN_LOCK: Mutex<()> = Mutex::new(());
const MAX_CA_PEM_BYTES: usize = 256 * 1024;

#[cfg(unix)]
fn enforce_existing_ca_key_perms(cert_path: &Path, key_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if let Some(parent) = cert_path.parent() {
        abliterated_platform::ensure_private_dir(parent, "Local CA directory")?;
    }
    let meta = fs::symlink_metadata(key_path)
        .map_err(|e| format!("Local CA key missing at {}: {e}", key_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Refusing symlink or non-regular file for Local CA key".into());
    }
    // O_NONBLOCK | O_NOFOLLOW prevents blocking on racing FIFOs or following swapped symlinks
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(key_path)
        .map_err(|e| format!("Failed opening Local CA key: {e}"))?;
    let open_meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting Local CA key: {e}"))?;
    if !open_meta.is_file() || meta.dev() != open_meta.dev() || meta.ino() != open_meta.ino() {
        return Err("Refusing swapped/symlinked Local CA key".into());
    }
    if (open_meta.permissions().mode() & 0o077) != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed tightening Local CA key permissions to 0600: {e}"))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_existing_ca_key_perms(cert_path: &Path, _key_path: &Path) -> Result<(), String> {
    if let Some(parent) = cert_path.parent() {
        abliterated_platform::ensure_private_dir(parent, "Local CA directory")?;
    }
    Ok(())
}

fn extract_first_pem_cert_base64(ca_pem: &str) -> Result<String, String> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in ca_pem.lines() {
        let trimmed = line.trim();
        if !in_block {
            if trimmed == "-----BEGIN CERTIFICATE-----" {
                in_block = true;
            }
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            if b64.is_empty() {
                return Err("Empty CERTIFICATE PEM block in Local CA cert".into());
            }
            return Ok(b64);
        }
        if !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    Err("Missing complete -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- PEM block".into())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn read_regular_file_capped(path: &Path, cap: usize, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("{label} missing at {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("Refusing symlink or non-regular file for {label}"));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW prevents FIFO hangs and racing symlink follows
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening {label} at {}: {e}", path.display()))?;
    let open_meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {label}: {e}"))?;
    if !open_meta.is_file() {
        return Err(format!("Refusing non-regular file for {label}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != open_meta.dev() || meta.ino() != open_meta.ino() {
            return Err(format!("Refusing swapped/symlinked file for {label}"));
        }
    }
    if open_meta.len() as usize > cap {
        return Err(format!("{label} exceeds {} KiB safety limit", cap / 1024));
    }
    let mut buf = Vec::new();
    file.take((cap + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {label}: {e}"))?;
    if buf.len() > cap {
        return Err(format!("{label} exceeds {} KiB safety limit", cap / 1024));
    }
    Ok(buf)
}

fn refuse_symlink_or_non_file(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("Refusing symlink or non-regular file for {label}"));
        }
    }
    Ok(())
}

fn stage_atomic_ca_temp(path: &Path, bytes: &[u8], owner_only: bool, label: &str) -> Result<(PathBuf, u64, u128), String> {
    refuse_symlink_or_non_file(path, label)?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("Cannot resolve parent directory for {label}"))?;
    let seq = CA_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(
        ".abliterated-ca.tmp.{}.{nonce}.{seq}",
        std::process::id()
    ));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res: Result<(), String> = {
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp file for {label}: {e}"))?;
        #[cfg(unix)]
        if owner_only {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed hardening temp permissions for {label}: {e}"))?;
        }
        #[cfg(not(unix))]
        let _ = owner_only;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Failed writing {label}: {e}"))
    };
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok((tmp_path, seq, nonce))
}

fn commit_atomic_ca_temp(tmp_path: &Path, path: &Path, seq: u64, nonce: u128, label: &str) -> Result<(), String> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (seq, nonce);
        if let Err(e) = fs::rename(tmp_path, path) {
            let _ = fs::remove_file(tmp_path);
            return Err(format!("Failed replacing {label}: {e}"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        let parent = path
            .parent()
            .ok_or_else(|| format!("Cannot resolve parent directory for {label}"))?;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                let _ = fs::remove_file(tmp_path);
                return Err(format!("Refusing symlink or non-regular file for {label}"));
            }
            let backup = parent.join(format!(
                ".abliterated-ca.bak.{}.{nonce}.{seq}",
                std::process::id()
            ));
            let _ = fs::remove_file(&backup);
            if let Err(e) = fs::rename(path, &backup) {
                let _ = fs::remove_file(tmp_path);
                return Err(format!("Failed preparing atomic swap for {label}: {e}"));
            }
            if let Err(e) = fs::rename(tmp_path, path) {
                let _ = fs::rename(&backup, path);
                let _ = fs::remove_file(tmp_path);
                return Err(format!("Failed replacing {label}: {e}"));
            }
            let _ = fs::remove_file(&backup);
        } else if let Err(e) = fs::rename(tmp_path, path) {
            let _ = fs::remove_file(tmp_path);
            return Err(format!("Failed replacing {label}: {e}"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalCaStatus {
    pub exists: bool,
    pub cert_path: String,
    pub key_path: String,
    pub fingerprint_sha256: Option<String>,
    #[serde(default)]
    pub spki_sha256_pin: Option<String>,
}

fn ca_paths() -> (PathBuf, PathBuf) {
    let info = platform_info();
    let dir = PathBuf::from(&info.app_data_dir).join("ca");
    (dir.join("abliterated-ca.pem"), dir.join("abliterated-ca-key.pem"))
}

pub fn get_local_ca_status() -> LocalCaStatus {
    let (cert_path, key_path) = ca_paths();
    let exists = is_regular_non_symlink(&cert_path) && is_regular_non_symlink(&key_path);
    let fingerprint_sha256 = if exists {
        read_regular_file_capped(&cert_path, MAX_CA_PEM_BYTES, "Local CA cert")
            .ok()
            .and_then(|bytes| {
                let pem_str = std::str::from_utf8(&bytes).ok()?;
                let b64 = extract_first_pem_cert_base64(pem_str).ok()?;
                let der = STANDARD.decode(&b64).ok()?;
                let mut hasher = Sha256::new();
                hasher.update(&der);
                Some(hex::encode(hasher.finalize()))
            })
    } else {
        None
    };

    let spki_sha256_pin = if exists && fingerprint_sha256.is_some() {
        local_ca_spki_sha256_pin()
    } else {
        None
    };

    LocalCaStatus {
        exists: exists && fingerprint_sha256.is_some(),
        cert_path: cert_path.to_string_lossy().to_string(),
        key_path: key_path.to_string_lossy().to_string(),
        fingerprint_sha256,
        spki_sha256_pin,
    }
}

fn apply_bounded_validity(params: &mut CertificateParams, days_forward: i64) {
    let now = Utc::now();
    let start = now - ChronoDuration::days(1);
    let end = now + ChronoDuration::days(days_forward);
    params.not_before = date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = date_time_ymd(end.year(), end.month() as u8, end.day() as u8);
}

/// Generates a fresh local-only Root CA certificate using pure Rust `rcgen`
/// (works identically on macOS and Windows with zero external OpenSSL dependency).
pub fn generate_local_ca(overwrite: bool) -> Result<LocalCaStatus, String> {
    let _gen_guard = CA_GEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (cert_path, key_path) = ca_paths();
    if !overwrite && is_regular_non_symlink(&cert_path) && is_regular_non_symlink(&key_path) {
        enforce_existing_ca_key_perms(&cert_path, &key_path)?;
        return Ok(get_local_ca_status());
    }
    if let Some(parent) = cert_path.parent() {
        abliterated_platform::ensure_private_dir(parent, "Local CA directory")?;
    }

    let mut params = CertificateParams::default();
    apply_bounded_validity(&mut params, 3650);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, "abliterated.tools Local Proxy CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "abliterated.tools");

    let key_pair = KeyPair::generate().map_err(|e| format!("Keygen failed: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("CA self-sign failed: {e}"))?;

    refuse_symlink_or_non_file(&cert_path, "CA cert")?;
    refuse_symlink_or_non_file(&key_path, "CA key")?;

    // Stage BOTH key (0o600) and cert to O_EXCL temp files before committing either so disk-full
    // or permission errors can never leave a mismatched cert/key pair on disk.
    let (key_tmp, key_seq, key_nonce) =
        stage_atomic_ca_temp(&key_path, key_pair.serialize_pem().as_bytes(), true, "CA key")?;
    let (cert_tmp, cert_seq, cert_nonce) = match stage_atomic_ca_temp(
        &cert_path,
        cert.pem().as_bytes(),
        false,
        "CA cert",
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&key_tmp);
            return Err(e);
        }
    };
    if let Err(e) = commit_atomic_ca_temp(&key_tmp, &key_path, key_seq, key_nonce, "CA key") {
        let _ = fs::remove_file(&cert_tmp);
        return Err(e);
    }
    commit_atomic_ca_temp(&cert_tmp, &cert_path, cert_seq, cert_nonce, "CA cert")?;

    Ok(get_local_ca_status())
}

/// Computes the Base64-encoded SHA-256 SubjectPublicKeyInfo (SPKI) pin of the Local Root CA
/// suitable for Chromium's `--ignore-certificate-errors-spki-list=<pin>` flag so Lab Browser
/// trusts ONLY the local `abliterated.tools` MITM CA without disabling TLS verification globally.
pub fn local_ca_spki_sha256_pin() -> Option<String> {
    let (_, key_path) = ca_paths();
    let key_bytes = read_regular_file_capped(&key_path, MAX_CA_PEM_BYTES, "Local CA key").ok()?;
    let key_pem = String::from_utf8(key_bytes).ok()?;
    let ca_key = KeyPair::from_pem(&key_pem).ok()?;
    let spki_der = ca_key.public_key_der();
    if spki_der.is_empty() {
        return None;
    }
    let digest = Sha256::digest(&spki_der);
    Some(STANDARD.encode(digest))
}

/// Exports the public Local Root CA certificate (`.pem` / `.crt`) to a user-chosen path.
/// Never reads or exports the private key.
pub fn export_local_ca_cert_to(dest: &Path) -> Result<String, String> {
    let clean_dest_str = dest.to_string_lossy();
    let trimmed_dest = clean_dest_str.trim_end_matches(['/', '\\']);
    let effective_dest = if trimmed_dest.is_empty() {
        dest
    } else {
        Path::new(trimmed_dest)
    };
    if abliterated_platform::is_protected_credential_path(effective_dest) {
        return Err("Refusing to export CA certificate into a protected credential directory.".into());
    }
    if effective_dest.components().any(|c| {
        matches!(c, std::path::Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(".git"))
    }) {
        return Err("Refusing to export CA certificate inside .git metadata.".into());
    }
    let (cert_path, _) = ca_paths();
    let cert_bytes = read_regular_file_capped(&cert_path, MAX_CA_PEM_BYTES, "Local CA cert")?;
    refuse_symlink_or_non_file(effective_dest, "exported CA cert")?;
    let parent_raw = effective_dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_raw)
        .map_err(|e| format!("Failed creating export directory {}: {e}", parent_raw.display()))?;
    let canon_parent = fs::canonicalize(parent_raw)
        .map_err(|e| format!("Failed resolving export directory {}: {e}", parent_raw.display()))?;
    if abliterated_platform::is_protected_credential_path(&canon_parent) {
        return Err("Refusing to export CA certificate into a protected credential directory.".into());
    }
    let file_name = effective_dest
        .file_name()
        .ok_or_else(|| "Export destination must include a filename".to_string())?;
    let final_path = canon_parent.join(file_name);
    refuse_symlink_or_non_file(&final_path, "exported CA cert")?;
    let seq = CA_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(".abliterated-ca-export-{}-{seq}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Failed creating temporary CA export file: {e}"))?;
    if let Err(e) = f.write_all(&cert_bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing exported CA cert: {e}"));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed committing exported CA cert to {}: {e}", final_path.display()));
    }
    Ok(final_path.to_string_lossy().to_string())
}

const LEAF_CERT_CACHE_CAP: usize = 256;

#[derive(Default)]
struct LeafCertCache {
    map: HashMap<String, Arc<ServerConfig>>,
    order: VecDeque<String>,
}

impl LeafCertCache {
    fn get(&mut self, host: &str) -> Option<Arc<ServerConfig>> {
        let cfg = self.map.get(host).cloned()?;
        if let Some(pos) = self.order.iter().position(|h| h == host) {
            self.order.remove(pos);
            self.order.push_back(host.to_string());
        }
        Some(cfg)
    }

    fn insert(&mut self, host: String, cfg: Arc<ServerConfig>) {
        if let Some(slot) = self.map.get_mut(&host) {
            *slot = cfg;
            if let Some(pos) = self.order.iter().position(|h| h == &host) {
                self.order.remove(pos);
                self.order.push_back(host);
            }
            return;
        }
        while self.map.len() >= LEAF_CERT_CACHE_CAP {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(host.clone());
        self.map.insert(host, cfg);
    }
}

/// Pure-Rust dynamic TLS leaf certificate signer backed by the local `abliterated.tools` CA.
/// Used by the loopback HTTPS MITM proxy to sign per-host leaf certs on the fly and cache
/// bounded `rustls::ServerConfig` instances (LRU-evicted, max 256 hosts) using an ephemeral
/// per-session leaf signing keypair for fast sub-millisecond signing.
pub struct LocalCaSigner {
    ca_cert: Certificate,
    ca_der: CertificateDer<'static>,
    ca_key: KeyPair,
    session_leaf_key: KeyPair,
    session_leaf_key_pkcs8_der: Vec<u8>,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    cache: Mutex<LeafCertCache>,
}

impl LocalCaSigner {
    pub fn load_default() -> Result<Self, String> {
        let (cert_path, key_path) = ca_paths();
        enforce_existing_ca_key_perms(&cert_path, &key_path)?;
        let ca_bytes = read_regular_file_capped(&cert_path, MAX_CA_PEM_BYTES, "Local CA cert")?;
        let key_bytes = read_regular_file_capped(&key_path, MAX_CA_PEM_BYTES, "Local CA key")?;
        let ca_pem = String::from_utf8(ca_bytes)
            .map_err(|e| format!("Local CA cert is not valid UTF-8: {e}"))?;
        let key_pem = String::from_utf8(key_bytes)
            .map_err(|e| format!("Local CA key is not valid UTF-8: {e}"))?;
        Self::from_pem(&ca_pem, &key_pem)
    }

    pub fn from_pem(ca_pem: &str, key_pem: &str) -> Result<Self, String> {
        let ca_key = KeyPair::from_pem(key_pem)
            .map_err(|e| format!("Failed to parse Local CA private key: {e}"))?;
        let ca_params = CertificateParams::from_ca_cert_pem(ca_pem)
            .map_err(|e| format!("Failed to parse Local CA certificate: {e}"))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| format!("Failed to hydrate Local CA signing context: {e}"))?;

        let ca_b64 = extract_first_pem_cert_base64(ca_pem)?;
        let ca_der_bytes = STANDARD
            .decode(ca_b64)
            .map_err(|e| format!("Failed to decode Local CA PEM base64: {e}"))?;
        // Fail fast if the loaded CA certificate public key does not match the CA private key
        let expected_spki = ca_key.public_key_der();
        if expected_spki.is_empty()
            || !ca_der_bytes
                .windows(expected_spki.len())
                .any(|w| w == expected_spki.as_slice())
        {
            return Err(
                "Local CA certificate public key does not match the provided CA private key"
                    .into(),
            );
        }
        let ca_der = CertificateDer::from(ca_der_bytes);
        let session_leaf_key =
            KeyPair::generate().map_err(|e| format!("Failed generating ephemeral leaf key: {e}"))?;
        let session_leaf_key_pkcs8_der = session_leaf_key.serialize_der();
        let crypto_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

        Ok(Self {
            ca_cert,
            ca_der,
            ca_key,
            session_leaf_key,
            session_leaf_key_pkcs8_der,
            crypto_provider,
            cache: Mutex::new(LeafCertCache::default()),
        })
    }

    /// Fast cache-only lookup for an already-signed host `ServerConfig` (non-blocking, safe on async worker threads).
    pub fn cached_server_config(&self, raw_host: &str) -> Result<Option<Arc<ServerConfig>>, String> {
        let host = normalize_connect_host(raw_host)?;
        Ok(self.cache.lock().ok().and_then(|mut guard| guard.get(&host)))
    }

    /// Generates (or retrieves cached) `rustls::ServerConfig` for a target host (DNS or IP).
    pub fn server_config_for_host(&self, raw_host: &str) -> Result<Arc<ServerConfig>, String> {
        let host = normalize_connect_host(raw_host)?;
        if let Ok(mut guard) = self.cache.lock() {
            if let Some(cfg) = guard.get(&host) {
                return Ok(cfg);
            }
        }

        let mut leaf_params = CertificateParams::default();
        // Enforce <= 90-day leaf validity (< 398-day Apple/Chrome/macOS SecTrust hard cap)
        apply_bounded_validity(&mut leaf_params, 90);
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // RFC 5280 ub-common-name is 64 octets; omit CN for longer DNS names (SAN carries full host).
        if host.len() <= 64 {
            leaf_params
                .distinguished_name
                .push(DnType::CommonName, host.as_str());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            leaf_params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = host
                .clone()
                .try_into()
                .map_err(|e| format!("Invalid DNS SAN '{host}': {e}"))?;
            leaf_params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf_cert = leaf_params
            .signed_by(&self.session_leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format!("Leaf cert signing failed: {e}"))?;

        let leaf_der = leaf_cert.der().clone();
        let leaf_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.session_leaf_key_pkcs8_der.clone(),
        ));

        let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&self.crypto_provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("Failed to select TLS protocol versions: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, self.ca_der.clone()], leaf_key_der)
            .map_err(|e| format!("Failed to build rustls ServerConfig: {e}"))?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc_cfg = Arc::new(server_cfg);
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(host, Arc::clone(&arc_cfg));
        }
        Ok(arc_cfg)
    }
}

fn is_valid_rfc1035_hostname(host: &str) -> bool {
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

pub fn normalize_connect_host(target: &str) -> Result<String, String> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '*' | '@' | '/' | '\\' | '?' | '#'))
    {
        return Err("Invalid CONNECT host".into());
    }

    let raw_host = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inner, after_bracket)) = rest.split_once(']') else {
            return Err("Unclosed IPv6 bracket in CONNECT host".into());
        };
        if !after_bracket.is_empty() {
            let Some(port_str) = after_bracket.strip_prefix(':') else {
                return Err("Invalid suffix after IPv6 bracket in CONNECT authority".into());
            };
            let port: u16 = port_str
                .parse()
                .map_err(|_| "Invalid port in IPv6 CONNECT authority".to_string())?;
            if port == 0 {
                return Err("Port 0 is invalid in CONNECT authority".into());
            }
        }
        let v6: std::net::Ipv6Addr = inner
            .parse()
            .map_err(|_| "Invalid IPv6 address in CONNECT authority".to_string())?;
        return Ok(v6.to_string());
    } else if let Ok(v6) = trimmed.parse::<std::net::Ipv6Addr>() {
        return Ok(v6.to_string());
    } else if let Some((h, port_str)) = trimmed.split_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| "Invalid port in CONNECT authority".to_string())?;
        if port == 0 {
            return Err("Port 0 is invalid in CONNECT authority".into());
        }
        h
    } else {
        trimmed
    };

    // Strip at most one trailing FQDN root dot so `api.local.` deduplicates cleanly with `api.local`
    let host_no_dot = raw_host.strip_suffix('.').unwrap_or(raw_host);
    if host_no_dot.is_empty() {
        return Err("Empty CONNECT host".into());
    }
    if let Ok(ip) = host_no_dot.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    // Canonicalize alternative WHATWG IPv4 encodings (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`)
    // so they resolve to canonical dotted-quad IpAddr rather than spoofed DNS SANs.
    if let Ok(parsed) = url::Url::parse(&format!("http://{host_no_dot}")) {
        match parsed.host() {
            Some(url::Host::Ipv4(v4)) => return Ok(v4.to_string()),
            Some(url::Host::Ipv6(v6)) => return Ok(v6.to_string()),
            _ => {}
        }
    }
    let lowered = host_no_dot.to_ascii_lowercase();
    if !is_valid_rfc1035_hostname(&lowered) {
        return Err(format!("Invalid DNS hostname in CONNECT authority: '{lowered}'"));
    }
    Ok(lowered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_dynamic_leaf_certs_for_dns_and_ip() {
        let mut params = CertificateParams::default();
        apply_bounded_validity(&mut params, 3650);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Test Local CA");
        let kp = KeyPair::generate().expect("ca key");
        let ca = params.self_signed(&kp).expect("ca cert");

        let signer = LocalCaSigner::from_pem(&ca.pem(), &kp.serialize_pem()).expect("signer");
        let cfg1 = signer
            .server_config_for_host("api.acme-lab.local:443")
            .expect("dns leaf");
        let cfg2 = signer
            .server_config_for_host("api.acme-lab.local:443")
            .expect("cached dns leaf");
        assert!(Arc::ptr_eq(&cfg1, &cfg2));

        let _ip_cfg = signer.server_config_for_host("127.0.0.1:8443").expect("ip leaf");
        let _v6_cfg = signer.server_config_for_host("[::1]:443").expect("ipv6 leaf");

        // Verify leaf validity window is strictly < 398 days (Apple/Chrome compliance)
        let mut probe = CertificateParams::default();
        apply_bounded_validity(&mut probe, 90);
        let span_days = (probe.not_after - probe.not_before).whole_days();
        assert!(span_days > 0 && span_days < 398, "leaf span must be < 398 days, got {span_days}");

        // Reject malformed unclosed IPv6 brackets, wildcard MITM certs, bad ports, and invalid DNS hosts
        assert!(normalize_connect_host("[evil:443").is_err());
        assert!(normalize_connect_host("*.acme-lab.local:443").is_err());
        assert!(signer.server_config_for_host("*.acme-lab.local:443").is_err());
        assert!(normalize_connect_host("[::1]:notaport").is_err());
        assert!(normalize_connect_host("user@api.acme-lab.local:443").is_err());
        assert!(normalize_connect_host("api.acme-lab.local:0").is_err());
        assert!(normalize_connect_host("api.acme-lab.local:99999").is_err());
        assert!(normalize_connect_host("-bad.acme-lab.local:443").is_err());
        assert_eq!(
            normalize_connect_host("API.ACME-LAB.LOCAL.:443").unwrap(),
            "api.acme-lab.local"
        );

        // Verify bounded FIFO cache evicts only the oldest host rather than wiping all entries
        let mut cache = LeafCertCache::default();
        for i in 0..(LEAF_CERT_CACHE_CAP + 3) {
            cache.insert(format!("host-{i}.internal"), Arc::clone(&cfg1));
        }
        assert_eq!(cache.map.len(), LEAF_CERT_CACHE_CAP);
        assert!(cache.get("host-0.internal").is_none());
        assert!(cache.get("host-2.internal").is_none());
        assert!(cache.get("host-3.internal").is_some());
        assert!(cache.get(&format!("host-{}.internal", LEAF_CERT_CACHE_CAP + 2)).is_some());

        // Symlinked and oversized PEM files must be refused by read_regular_file_capped
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let tmp = std::env::temp_dir().join(format!("abliterated-ca-sym-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&tmp).unwrap();
            let real_pem = tmp.join("real.pem");
            fs::write(&real_pem, "PEM").unwrap();
            let sym_pem = tmp.join("sym.pem");
            symlink(&real_pem, &sym_pem).unwrap();
            assert!(!is_regular_non_symlink(&sym_pem));
            assert!(read_regular_file_capped(&sym_pem, MAX_CA_PEM_BYTES, "test cert").is_err());
            let oversized = tmp.join("big.pem");
            fs::write(&oversized, vec![b'A'; 128]).unwrap();
            assert!(read_regular_file_capped(&oversized, 64, "test cert").is_err());
            assert_eq!(read_regular_file_capped(&real_pem, 64, "test cert").unwrap(), b"PEM");
            let _ = fs::remove_dir_all(&tmp);
        }

        // Alternative IPv4 encodings canonicalize to dotted-quad IpAddr
        assert_eq!(normalize_connect_host("127.1:443").unwrap(), "127.0.0.1");
        assert_eq!(normalize_connect_host("2130706433:443").unwrap(), "127.0.0.1");
        assert_eq!(normalize_connect_host("0x7f000001:443").unwrap(), "127.0.0.1");
        assert_eq!(normalize_connect_host("0177.0.0.1:443").unwrap(), "127.0.0.1");

        // Query/fragment suffixes on IP literals or hostnames must never normalize into valid SANs
        assert!(normalize_connect_host("127.0.0.1?evil=1").is_err());
        assert!(normalize_connect_host("127.0.0.1#frag").is_err());
        assert!(normalize_connect_host("example.com?x=1").is_err());
        assert!(normalize_connect_host("example.com#frag").is_err());

        // PEM extraction ignores leading bag attributes / trailing extra certs
        let annotated_pem = format!("Bag Attributes\n    friendlyName: Local CA\n{}\nEXTRA GARBAGE\n", ca.pem());
        assert!(LocalCaSigner::from_pem(&annotated_pem, &kp.serialize_pem()).is_ok());
        assert!(extract_first_pem_cert_base64("no markers here").is_err());

        // Mismatched CA certificate and private key must fail fast in LocalCaSigner::from_pem
        let other_kp = KeyPair::generate().expect("other ca key");
        let mismatch = LocalCaSigner::from_pem(&ca.pem(), &other_kp.serialize_pem());
        assert!(
            mismatch.is_err(),
            "LocalCaSigner::from_pem must reject mismatched CA cert/key pair"
        );
    }
}
