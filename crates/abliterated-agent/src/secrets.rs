// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{app_data_path, resolve_home_dir};
use keyring::Entry;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const SERVICE_NAME: &str = "tools.abliterated.desktop";
const MAX_VAULT_BYTES: u64 = 256 * 1024;
const MAX_API_KEY_BYTES: usize = 4096;
static VAULT_LOCK: Mutex<()> = Mutex::new(());
static VAULT_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn validate_api_key(trimmed: &str) -> Result<(), String> {
    if trimmed.is_empty() {
        return Err("API key cannot be empty".into());
    }
    if trimmed.len() > MAX_API_KEY_BYTES {
        return Err(format!(
            "API key exceeds maximum allowed length ({MAX_API_KEY_BYTES} bytes)"
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(
            "API key contains invalid control characters (newlines, tabs, or NUL bytes are not allowed)"
                .into(),
        );
    }
    Ok(())
}

fn validate_provider_id(provider_id: &str) -> Result<&str, String> {
    let trimmed = provider_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(
            "Invalid provider_id (must be 1..=32 lowercase alphanumeric, '-' or '_' characters)"
                .into(),
        );
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderKeyStatus {
    pub provider_id: String,
    pub has_key: bool,
    pub masked_hint: Option<String>,
}

fn entry_for(provider_id: &str) -> Result<Entry, String> {
    Entry::new(SERVICE_NAME, &format!("provider:{provider_id}"))
        .map_err(|e| format!("Keychain entry error: {e}"))
}

fn local_vault_path() -> Option<PathBuf> {
    let dir = app_data_path(&resolve_home_dir());
    Some(dir.join("provider-keys.local.json"))
}

fn open_regular_no_follow(path: &Path) -> std::io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path)
}

fn extract_valid_vault_key(map: &HashMap<String, String>, provider_id: &str) -> Option<String> {
    let raw = map.get(provider_id)?;
    let trimmed = raw.trim();
    if !trimmed.is_empty() && validate_api_key(trimmed).is_ok() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn read_vault_at(path: &Path) -> Result<HashMap<String, String>, String> {
    match fs::symlink_metadata(path) {
        Ok(sym_meta) => {
            if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
                return Err("Refusing to read symlink or non-regular local key vault file".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(format!("Failed inspecting local key vault: {e}")),
    }
    let file = match open_regular_no_follow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(format!("Failed reading local key vault: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting local key vault: {e}"))?;
    if !meta.is_file() {
        return Err("Refusing to read non-regular local key vault file".into());
    }
    let mut buf = Vec::new();
    file.take(MAX_VAULT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading local key vault: {e}"))?;
    if buf.len() as u64 > MAX_VAULT_BYTES {
        return Err(format!(
            "Local key vault exceeds maximum safety limit ({} KiB)",
            MAX_VAULT_BYTES / 1024
        ));
    }
    let raw = String::from_utf8(buf).map_err(|_| "Local key vault is not valid UTF-8".to_string())?;
    if raw.trim().is_empty() {
        return Ok(HashMap::new());
    }
    serde_json::from_str(&raw)
        .map_err(|e| format!("Local key vault JSON is corrupted (refusing overwrite to protect saved keys): {e}"))
}

fn read_local_vault() -> Result<HashMap<String, String>, String> {
    let Some(path) = local_vault_path() else {
        return Err("Unable to resolve app data directory".to_string());
    };
    read_vault_at(&path)
}

fn reject_non_regular_vault_target(target_path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(target_path) {
        Ok(sym_meta) => {
            if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
                return Err(
                    "Refusing to write local key vault over symlink or non-regular file".into(),
                );
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("Unable to inspect local key vault path: {e}")),
    }
}

fn replace_file_atomically(tmp_path: &Path, target_path: &Path, seq: u64) -> Result<(), String> {
    #[cfg(windows)]
    {
        if reject_non_regular_vault_target(target_path)? {
            let bak_path = target_path.with_extension(format!(
                "bak.{}.{seq}",
                std::process::id()
            ));
            match fs::symlink_metadata(&bak_path) {
                Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                    let _ = fs::remove_file(&bak_path);
                }
                Ok(_) => {
                    return Err("Refusing to overwrite symlink or non-regular vault backup".into());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Unable to inspect vault backup path: {e}")),
            }
            fs::rename(target_path, &bak_path)
                .map_err(|e| format!("Vault backup rename error: {e}"))?;
            match fs::rename(tmp_path, target_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&bak_path);
                    Ok(())
                }
                Err(e) => {
                    let _ = fs::rename(&bak_path, target_path);
                    Err(format!("Vault atomic rename error: {e}"))
                }
            }
        } else {
            fs::rename(tmp_path, target_path)
                .map_err(|e| format!("Vault atomic rename error: {e}"))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = seq;
        fs::rename(tmp_path, target_path).map_err(|e| format!("Vault atomic rename error: {e}"))
    }
}

fn write_vault_at(path: &Path, map: &HashMap<String, String>) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Unable to resolve vault parent directory".to_string())?;
    let file_name = path
        .file_name()
        .ok_or_else(|| "Unable to resolve vault file name".to_string())?;
    abliterated_platform::ensure_private_dir(parent, "local key vault directory")?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Unable to canonicalize local key vault directory: {e}"))?;
    let target_path = canon_parent.join(file_name);

    let json = serde_json::to_string_pretty(map).map_err(|e| e.to_string())?;
    if json.len() as u64 > MAX_VAULT_BYTES {
        return Err(format!(
            "Local key vault exceeds maximum safety limit ({} KiB)",
            MAX_VAULT_BYTES / 1024
        ));
    }
    reject_non_regular_vault_target(&target_path)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = VAULT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(
        ".provider-keys.local.json.tmp.{}.{}.{}",
        std::process::id(),
        nonce,
        seq
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> Result<(), String> {
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("Vault temp open error: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Vault chmod 0600 error: {e}"))?;
        }
        file.write_all(json.as_bytes())
            .map_err(|e| format!("Vault write error: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("Vault sync error: {e}"))?;
        drop(file);
        reject_non_regular_vault_target(&target_path)?;
        replace_file_atomically(&tmp_path, &target_path, seq)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn write_local_vault(map: &HashMap<String, String>) -> Result<(), String> {
    let Some(path) = local_vault_path() else {
        return Err("Unable to resolve app data directory".to_string());
    };
    write_vault_at(&path, map)
}

pub fn set_provider_key(provider_id: &str, api_key: &str) -> Result<ProviderKeyStatus, String> {
    let provider_id = validate_provider_id(provider_id)?;
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        delete_provider_key(provider_id)?;
        return Ok(ProviderKeyStatus {
            provider_id: provider_id.to_string(),
            has_key: false,
            masked_hint: None,
        });
    }
    validate_api_key(trimmed)?;

    // Store in 0600 local vault atomically under VAULT_LOCK and serialize Keychain mirroring
    {
        let _guard = VAULT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut vault = read_local_vault()?;
        if vault.get(provider_id).map(String::as_str) == Some(trimmed) {
            return Ok(ProviderKeyStatus {
                provider_id: provider_id.to_string(),
                has_key: true,
                masked_hint: Some(mask_key(trimmed)),
            });
        }
        vault.insert(provider_id.to_string(), trimmed.to_string());
        write_local_vault(&vault)?;

        // Also mirror into OS Keychain best-effort under VAULT_LOCK to prevent Security.framework contention
        if let Ok(entry) = entry_for(provider_id) {
            let _ = entry.set_password(trimmed);
        }
    }

    Ok(ProviderKeyStatus {
        provider_id: provider_id.to_string(),
        has_key: true,
        masked_hint: Some(mask_key(trimmed)),
    })
}

pub fn get_provider_key(provider_id: &str) -> Option<String> {
    let provider_id = validate_provider_id(provider_id).ok()?;
    let _guard = VAULT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(vault) = read_local_vault() {
        if let Some(v) = extract_valid_vault_key(&vault, provider_id) {
            return Some(v);
        }
    }
    if let Ok(entry) = entry_for(provider_id) {
        if let Ok(v) = entry.get_password() {
            let trimmed = v.trim();
            if !trimmed.is_empty() && validate_api_key(trimmed).is_ok() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub async fn get_provider_key_async(provider_id: &str) -> Option<String> {
    let pid = provider_id.to_string();
    tokio::task::spawn_blocking(move || get_provider_key(&pid))
        .await
        .ok()
        .flatten()
}

pub fn delete_provider_key(provider_id: &str) -> Result<(), String> {
    let provider_id = validate_provider_id(provider_id)?;
    let _guard = VAULT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let vault_res = match read_local_vault() {
        Ok(mut vault) => {
            if vault.remove(provider_id).is_some() {
                write_local_vault(&vault)
            } else {
                Ok(())
            }
        }
        Err(e) => Err(e),
    };
    // Always attempt Keychain cleanup even if the local vault file was corrupt
    if let Ok(entry) = entry_for(provider_id) {
        let _ = entry.delete_credential();
    }
    vault_res
}

pub fn list_key_statuses(provider_ids: &[&str]) -> Vec<ProviderKeyStatus> {
    let _guard = VAULT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let local_vault = read_local_vault().ok();
    provider_ids
        .iter()
        .map(|pid| {
            let key = validate_provider_id(pid).ok().and_then(|valid_pid| {
                if let Some(v) = local_vault
                    .as_ref()
                    .and_then(|map| extract_valid_vault_key(map, valid_pid))
                {
                    return Some(v);
                }
                entry_for(valid_pid)
                    .ok()
                    .and_then(|entry| entry.get_password().ok())
                    .and_then(|s| {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && validate_api_key(trimmed).is_ok() {
                            Some(trimmed.to_string())
                        } else {
                            None
                        }
                    })
            });
            match key {
                Some(k) => ProviderKeyStatus {
                    provider_id: (*pid).to_string(),
                    has_key: true,
                    masked_hint: Some(mask_key(&k)),
                },
                None => ProviderKeyStatus {
                    provider_id: (*pid).to_string(),
                    has_key: false,
                    masked_hint: None,
                },
            }
        })
        .collect()
}

fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}••••{tail}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalLyberKeyCandidate {
    pub source_label: String,
    pub masked_hint: String,
}

fn read_bounded_regular_utf8_file(path: &Path) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        let pm = fs::symlink_metadata(parent)
            .map_err(|e| format!("Could not inspect parent of {}: {e}", path.display()))?;
        if pm.file_type().is_symlink() || !pm.is_dir() {
            return Err(format!(
                "Refusing to read {} from symlinked or non-directory parent",
                path.display()
            ));
        }
    }
    let sym_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Could not inspect {}: {e}", path.display()))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return Err(format!(
            "Refusing to read symlink or non-regular file {}",
            path.display()
        ));
    }
    let file = open_regular_no_follow(path)
        .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Could not inspect {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Refusing to read non-regular file {}", path.display()));
    }
    const MAX_ENV_FILE_BYTES: u64 = 64 * 1024;
    let mut buf = Vec::new();
    file.take(MAX_ENV_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_ENV_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum allowed size ({} KiB)",
            path.display(),
            MAX_ENV_FILE_BYTES / 1024
        ));
    }
    String::from_utf8(buf).map_err(|_| format!("{} is not valid UTF-8 text", path.display()))
}

fn read_lyber_key_from_env_path(path: &Path) -> Result<String, String> {
    let raw = read_bounded_regular_utf8_file(path)?;

    let mut found_lyber: Option<String> = None;
    let mut found_openai_lyber: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let clean = match trimmed.strip_prefix("export") {
            Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim(),
            _ => trimmed,
        };
        if let Some(rest) = clean.strip_prefix("LYBER_API_KEY") {
            let after_key = rest.trim_start();
            if let Some(val) = after_key.strip_prefix('=') {
                let key = parse_env_value(val);
                if !key.is_empty() && validate_api_key(key).is_ok() {
                    found_lyber = Some(key.to_string());
                }
            }
        } else if let Some(rest) = clean.strip_prefix("OPENAI_API_KEY") {
            let after_key = rest.trim_start();
            if let Some(val) = after_key.strip_prefix('=') {
                let key = parse_env_value(val);
                if key.starts_with("lyber_") && validate_api_key(key).is_ok() {
                    found_openai_lyber = Some(key.to_string());
                }
            }
        }
    }
    found_lyber
        .or(found_openai_lyber)
        .ok_or_else(|| "LYBER_API_KEY not found in ~/.config/lyber/api.env".to_string())
}

fn read_lyber_key_from_codex_path(path: &Path) -> Result<String, String> {
    let raw = read_bounded_regular_utf8_file(path)?;
    let trimmed = raw.trim();
    validate_api_key(trimmed)?;
    Ok(trimmed.to_string())
}

fn read_lyber_key_from_mcp_json_path(path: &Path) -> Result<String, String> {
    let raw = read_bounded_regular_utf8_file(path)?;
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))?;
    let key = parsed
        .get("api_key")
        .or_else(|| parsed.get("apiKey"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    validate_api_key(key)?;
    Ok(key.to_string())
}

fn discover_local_lyber_key_secret() -> Result<(String, String), String> {
    if let Ok(env_key) = std::env::var("LYBER_API_KEY") {
        let trimmed = env_key.trim();
        if !trimmed.is_empty() && validate_api_key(trimmed).is_ok() {
            return Ok((trimmed.to_string(), "$LYBER_API_KEY".to_string()));
        }
    }

    let home = abliterated_platform::resolve_home_dir();
    if home == "." {
        return Err("Could not resolve home directory".to_string());
    }
    let home_path = PathBuf::from(&home);

    // 1. Codex connector key ($CODEX_HOME/lyber-api-key or ~/.codex/lyber-api-key)
    let codex_path = match std::env::var("CODEX_HOME") {
        Ok(ch) if !ch.trim().is_empty() => PathBuf::from(ch.trim()).join("lyber-api-key"),
        _ => home_path.join(".codex").join("lyber-api-key"),
    };
    if let Ok(key) = read_lyber_key_from_codex_path(&codex_path) {
        return Ok((key, "~/.codex/lyber-api-key".to_string()));
    }

    // 2. Lyber MCP connector config (~/.config/lyber/mcp.json)
    let mcp_path = home_path.join(".config").join("lyber").join("mcp.json");
    if let Ok(key) = read_lyber_key_from_mcp_json_path(&mcp_path) {
        return Ok((key, "~/.config/lyber/mcp.json".to_string()));
    }

    // 3. Local Lyber CLI dotenv (~/.config/lyber/api.env) — never scans ~/.config/lyberai
    let env_path = home_path.join(".config").join("lyber").join("api.env");
    let key = read_lyber_key_from_env_path(&env_path)?;
    Ok((key, "~/.config/lyber/api.env".to_string()))
}

/// Inspects customer local Lyber credential locations without importing or returning the raw secret.
pub fn detect_local_lyber_key() -> Option<LocalLyberKeyCandidate> {
    let (key, source_label) = discover_local_lyber_key_secret().ok()?;
    Some(LocalLyberKeyCandidate {
        source_label,
        masked_hint: mask_key(&key),
    })
}

/// Imports a local Lyber API key (from $LYBER_API_KEY, ~/.codex/lyber-api-key,
/// ~/.config/lyber/mcp.json, or ~/.config/lyber/api.env) into the protected 0600 vault + OS Keychain
/// without ever returning the raw secret to the frontend.
pub fn import_lyber_local_env() -> Result<ProviderKeyStatus, String> {
    let (key, _source) = discover_local_lyber_key_secret()?;
    set_provider_key("lyber", &key)
}

fn parse_env_value(raw: &str) -> &str {
    let v = raw.trim();
    if let Some(rest) = v.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return &rest[..end];
        }
        return rest;
    }
    if let Some(rest) = v.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return &rest[..end];
        }
        return rest;
    }
    // Strip unquoted inline `# comment` only at start or when preceded by whitespace
    for (idx, ch) in v.char_indices() {
        if ch == '#' && (idx == 0 || v[..idx].chars().next_back().is_some_and(char::is_whitespace)) {
            return v[..idx].trim_end();
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_write_supports_sequential_overwrites_and_deletions() {
        let dir = std::env::temp_dir().join(format!("abliterated-vault-test-{}", uuid::Uuid::new_v4()));
        let vault_path = dir.join("provider-keys.local.json");

        let mut map = HashMap::new();
        map.insert("lyber".to_string(), "sk-first-key-123456".to_string());
        write_vault_at(&vault_path, &map).expect("initial vault write");

        // Second key + overwrite existing key must succeed cleanly on all platforms
        map.insert("lyber".to_string(), "sk-updated-key-9999".to_string());
        map.insert("openai".to_string(), "sk-openai-key-5678".to_string());
        write_vault_at(&vault_path, &map).expect("overwrite vault write");

        let raw = fs::read_to_string(&vault_path).expect("read vault");
        let parsed: HashMap<String, String> = serde_json::from_str(&raw).expect("parse vault");
        assert_eq!(parsed.get("lyber").map(String::as_str), Some("sk-updated-key-9999"));
        assert_eq!(parsed.get("openai").map(String::as_str), Some("sk-openai-key-5678"));

        // Removing a key and re-saving must also succeed cleanly
        map.remove("openai");
        write_vault_at(&vault_path, &map).expect("delete key vault write");
        let parsed2: HashMap<String, String> =
            serde_json::from_str(&fs::read_to_string(&vault_path).unwrap()).unwrap();
        assert!(!parsed2.contains_key("openai"));
        assert_eq!(parsed2.get("lyber").map(String::as_str), Some("sk-updated-key-9999"));

        // Corrupted vault JSON must fail loudly instead of returning empty map (which would wipe keys)
        fs::write(&vault_path, "{broken json").unwrap();
        assert!(read_vault_at(&vault_path).is_err());
        assert!(validate_provider_id("lyber").is_ok());
        assert!(validate_provider_id("../evil").is_err());
        assert!(validate_provider_id("UPPER").is_err());
        assert_eq!(parse_env_value("sk-abc123 # inline comment"), "sk-abc123");
        assert_eq!(parse_env_value("sk-abc#123 # trailing comment"), "sk-abc#123");
        assert_eq!(parse_env_value("sk-abc#123"), "sk-abc#123");
        assert_eq!(parse_env_value("\"sk-abc#123\" # comment"), "sk-abc#123");
        assert_eq!(parse_env_value("'sk-single'"), "sk-single");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_13_secrets_validation_size_cap_symlinks_and_last_env_wins() {
        // Reject empty, control chars, and >4096-byte keys
        assert!(validate_api_key("").is_err());
        assert!(validate_api_key("sk-valid-key_123").is_ok());
        assert!(validate_api_key("sk-bad\r\nX-Injected: 1").is_err());
        assert!(validate_api_key("sk-bad\0null").is_err());
        assert!(validate_api_key("sk-bad\x7fdel").is_err());
        assert!(validate_api_key(&"a".repeat(MAX_API_KEY_BYTES + 1)).is_err());
        assert!(set_provider_key("lyber", "sk-bad\nheader").is_err());
        assert!(set_provider_key("lyber", &"x".repeat(MAX_API_KEY_BYTES + 1)).is_err());

        // Reject vault writes exceeding 256 KiB before touching disk
        let dir = std::env::temp_dir().join(format!("abliterated-w13-vault-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("provider-keys.local.json");
        let mut oversized = HashMap::new();
        for i in 0..80 {
            oversized.insert(format!("prov-{i}"), "k".repeat(4000));
        }
        assert!(write_vault_at(&vault_path, &oversized).is_err());
        assert!(!vault_path.exists());

        // Last LYBER_API_KEY definition wins + unquoted '#' preserved
        let env_path = dir.join("api.env");
        fs::write(
            &env_path,
            "LYBER_API_KEY=sk-first\nexport LYBER_API_KEY=sk-second#hash # comment\n",
        )
        .unwrap();
        assert_eq!(
            read_lyber_key_from_env_path(&env_path).unwrap(),
            "sk-second#hash"
        );

        // Refuse symlink vault & symlink api.env
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = dir.join("victim.txt");
            fs::write(&victim, "original").unwrap();
            let sym_vault = dir.join("sym-vault.json");
            symlink(&victim, &sym_vault).unwrap();
            assert!(read_vault_at(&sym_vault).is_err());
            let mut small = HashMap::new();
            small.insert("lyber".into(), "sk-test-123".into());
            assert!(write_vault_at(&sym_vault, &small).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "original");

            let sym_env = dir.join("sym-api.env");
            symlink(&env_path, &sym_env).unwrap();
            assert!(read_lyber_key_from_env_path(&sym_env).is_err());

            // Refuse api.env under a symlinked parent directory
            let sym_dir = dir.join("sym-config-dir");
            symlink(&dir, &sym_dir).unwrap();
            assert!(read_lyber_key_from_env_path(&sym_dir.join("api.env")).is_err());

            // Refuse FIFO vault non-blockingly and validate/trim local vault keys
            let fifo_path = dir.join("vault.fifo");
            let c_fifo = std::ffi::CString::new(fifo_path.to_string_lossy().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            assert!(read_vault_at(&fifo_path).is_err());
        }

        let mut raw_vault = HashMap::new();
        raw_vault.insert("lyber".into(), "  sk-valid-key-123  ".into());
        raw_vault.insert("openai".into(), "sk-bad\r\nX-Injected: 1".into());
        raw_vault.insert("anthropic".into(), "   ".into());
        assert_eq!(
            extract_valid_vault_key(&raw_vault, "lyber").as_deref(),
            Some("sk-valid-key-123")
        );
        assert!(extract_valid_vault_key(&raw_vault, "openai").is_none());
        assert!(extract_valid_vault_key(&raw_vault, "anthropic").is_none());

        // Codex single-line key & Lyber MCP JSON key parsing
        let sample_codex_key = format!("lyber_prepaid_{}", "0123456789abcdef".repeat(4));
        let sample_mcp_key = format!("lyber_prepaid_{}", "abcdef0123456789".repeat(4));
        let codex_file = dir.join("lyber-api-key");
        fs::write(&codex_file, format!("{sample_codex_key}\n")).unwrap();
        assert_eq!(
            read_lyber_key_from_codex_path(&codex_file).unwrap(),
            sample_codex_key
        );

        let mcp_file = dir.join("mcp.json");
        fs::write(
            &mcp_file,
            format!(r#"{{"origin":"https://api.lyber.ai","api_key":"{sample_mcp_key}"}}"#),
        )
        .unwrap();
        assert_eq!(
            read_lyber_key_from_mcp_json_path(&mcp_file).unwrap(),
            sample_mcp_key
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
