// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{resolve_home_dir, scrubbed_worker_env};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabBrowserLaunchResult {
    pub ok: bool,
    pub browser_name: String,
    pub binary_path: String,
    pub proxy_url: String,
    pub profile_dir: String,
    pub error: Option<String>,
}

fn resolve_private_lab_browser_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let home = resolve_home_dir();
        if !home.is_empty() && home != "." {
            return PathBuf::from(home)
                .join("Library")
                .join("Caches")
                .join("abliterated.tools")
                .join("lab-browser");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            let p = PathBuf::from(xdg.trim());
            if p.is_absolute() {
                return p.join("abliterated.tools").join("lab-browser");
            }
        }
        let home = resolve_home_dir();
        if !home.is_empty() && home != "." {
            return PathBuf::from(home)
                .join(".cache")
                .join("abliterated.tools")
                .join("lab-browser");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let trimmed = local_app_data.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join("abliterated.tools")
                    .join("lab-browser");
            }
        }
    }
    let user_tag: String = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local".into())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(24)
        .collect();
    let suffix = if user_tag.is_empty() { "local" } else { user_tag.as_str() };
    std::env::temp_dir().join(format!("abliterated-lab-browser-{suffix}"))
}

pub fn find_chromium_browser() -> Option<(&'static str, PathBuf)> {
    // 1. Explicit validated CHROME_PATH override
    if let Ok(env_path) = std::env::var("CHROME_PATH") {
        let p = PathBuf::from(env_path.trim());
        if p.is_absolute() && p.is_file() {
            return Some(("Chromium (CHROME_PATH)", p));
        }
    }

    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &str)] = &[
        ("Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        ("Google Chrome Beta", "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta"),
        ("Google Chrome Canary", "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary"),
        ("Google Chrome for Testing", "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"),
        ("Chromium", "/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ("Brave Browser", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
        ("Arc", "/Applications/Arc.app/Contents/MacOS/Arc"),
        ("Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
    ];

    #[cfg(target_os = "windows")]
    let candidates: &[(&str, &str)] = &[
        ("Google Chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ("Google Chrome (x86)", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ("Microsoft Edge", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        ("Microsoft Edge (x86)", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        ("Brave Browser", r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
    ];

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let candidates: &[(&str, &str)] = &[
        ("Chromium", "/usr/bin/chromium"),
        ("Chromium Browser", "/usr/bin/chromium-browser"),
        ("Google Chrome", "/usr/bin/google-chrome"),
        ("Google Chrome Beta", "/usr/bin/google-chrome-beta"),
        ("Brave", "/usr/bin/brave-browser"),
        ("Microsoft Edge", "/usr/bin/microsoft-edge"),
    ];

    for (name, path) in candidates {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some((*name, p));
        }
    }

    let parse_pw_rev = |p: &std::path::Path| -> u64 {
        p.file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| {
                n.strip_prefix("chromium-")
                    .or_else(|| n.strip_prefix("chromium_headless_shell-"))
            })
            .and_then(|digits| digits.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let search_playwright_root = |pw_dir: &std::path::Path| -> Option<(&'static str, PathBuf)> {
        let entries = std::fs::read_dir(pw_dir).ok()?;
        let mut dirs: Vec<(u64, bool, PathBuf)> = entries
            .flatten()
            .map(|e| e.path())
            .filter_map(|p| {
                let name = p.file_name()?.to_str()?;
                if name.starts_with("chromium-") {
                    Some((parse_pw_rev(&p), true, p))
                } else if name.starts_with("chromium_headless_shell-") {
                    Some((parse_pw_rev(&p), false, p))
                } else {
                    None
                }
            })
            .collect();
        // Prefer full chromium over headless_shell, and highest numeric revision (1148 > 999)
        dirs.sort_by_key(|(rev, is_full, _)| (*is_full, *rev));
        for (_, _, dir) in dirs.into_iter().rev() {
            #[cfg(target_os = "macos")]
            let rels: &[&str] = &[
                "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
                "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                "chrome-headless-shell-mac-arm64/chrome-headless-shell",
                "chrome-headless-shell-mac-x64/chrome-headless-shell",
            ];
            #[cfg(target_os = "windows")]
            let rels: &[&str] = &[
                r"chrome-win\chrome.exe",
                r"chrome-win64\chrome.exe",
                r"chrome-headless-shell-win64\chrome-headless-shell.exe",
            ];
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let rels: &[&str] = &[
                "chrome-linux/chrome",
                "chrome-linux64/chrome",
                "chrome-headless-shell-linux64/chrome-headless-shell",
            ];
            for rel in rels {
                let bin = dir.join(rel);
                if bin.is_file() {
                    return Some(("Playwright Chromium", bin));
                }
            }
        }
        None
    };

    if let Ok(custom_pw) = std::env::var("PLAYWRIGHT_BROWSERS_PATH") {
        let trimmed = custom_pw.trim();
        if !trimmed.is_empty() && trimmed != "0" {
            if let Some(found) = search_playwright_root(std::path::Path::new(trimmed)) {
                return Some(found);
            }
        }
    }

    // 2. Per-user installs + Playwright cached Chromium across macOS / Windows / Linux
    #[cfg(target_os = "windows")]
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        if !local_app.trim().is_empty() {
            let la = PathBuf::from(&local_app);
            for (name, rel) in [
                ("Google Chrome (User)", r"Google\Chrome\Application\chrome.exe"),
                ("Brave Browser (User)", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                ("Microsoft Edge (User)", r"Microsoft\Edge\Application\msedge.exe"),
            ] {
                let p = la.join(rel);
                if p.is_file() {
                    return Some((name, p));
                }
            }
            if let Some(found) = search_playwright_root(&la.join("ms-playwright")) {
                return Some(found);
            }
        }
    }

    let home_str = abliterated_platform::resolve_home_dir();
    if !home_str.is_empty() && home_str != "." {
        let home = PathBuf::from(&home_str);
        if home.is_absolute() {
            #[cfg(target_os = "macos")]
            {
                for (name, rel) in [
                    ("Google Chrome (User)", "Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                    ("Chromium (User)", "Applications/Chromium.app/Contents/MacOS/Chromium"),
                    ("Brave Browser (User)", "Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
                    ("Microsoft Edge (User)", "Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
                ] {
                    let p = home.join(rel);
                    if p.is_file() {
                        return Some((name, p));
                    }
                }
                if let Some(found) = search_playwright_root(&home.join("Library").join("Caches").join("ms-playwright")) {
                    return Some(found);
                }
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                if let Some(found) = search_playwright_root(&home.join(".cache").join("ms-playwright")) {
                    return Some(found);
                }
            }
        }
    }

    None
}

/// Launches an isolated Chromium-based browser profile pre-wired to the local abliterated.tools proxy,
/// scoped per active engagement workspace so cookies/localStorage never leak across client engagements.
pub fn launch_lab_browser(
    proxy_host: &str,
    proxy_port: u16,
    start_url: Option<&str>,
) -> LabBrowserLaunchResult {
    let active_ws = crate::proxy::current_active_proxy_workspace_str();
    launch_lab_browser_for_workspace(proxy_host, proxy_port, start_url, active_ws.as_deref())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabBrowserSession {
    pub pid: u32,
    pub browser_name: String,
    pub proxy_url: String,
    pub profile_dir: String,
    pub workspace_root: Option<String>,
    pub started_at: String,
}

static ACTIVE_LAB_BROWSERS: std::sync::OnceLock<std::sync::Mutex<Vec<LabBrowserSession>>> =
    std::sync::OnceLock::new();

fn active_lab_browsers() -> &'static std::sync::Mutex<Vec<LabBrowserSession>> {
    ACTIVE_LAB_BROWSERS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

pub fn list_lab_browser_sessions() -> Vec<LabBrowserSession> {
    active_lab_browsers()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn kill_lab_browser_sessions(pid_filter: Option<u32>) -> usize {
    let targets: Vec<u32> = if let Ok(mut g) = active_lab_browsers().lock() {
        let mut matched = Vec::new();
        g.retain(|s| {
            let kill = pid_filter.is_none_or(|target| target == s.pid);
            if kill {
                matched.push(s.pid);
                false
            } else {
                true
            }
        });
        matched
    } else {
        Vec::new()
    };
    for pid in &targets {
        abliterated_platform::unregister_active_child_pgid(*pid);
        #[cfg(unix)]
        unsafe {
            let pgid = *pid as libc::pid_t;
            if pgid > 0 {
                let _ = libc::kill(-pgid, libc::SIGTERM);
                let _ = libc::kill(pgid, libc::SIGTERM);
            }
        }
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .status();
        }
    }
    targets.len()
}

pub fn reset_lab_browser_profile(workspace_root: Option<&str>) -> Result<String, String> {
    let base_profile_dir = resolve_private_lab_browser_dir();
    let profile_dir = if let Some(ws) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) {
        let mut h = Sha256::new();
        h.update(ws.as_bytes());
        let tag = hex::encode(h.finalize());
        base_profile_dir.join(format!("ws-{}", &tag[..12]))
    } else {
        base_profile_dir
    };
    let target_str = profile_dir.to_string_lossy().to_string();
    // Kill any live Lab Browser sessions holding locks on this profile directory first.
    let pids_to_kill: Vec<u32> = list_lab_browser_sessions()
        .into_iter()
        .filter(|s| s.profile_dir == target_str)
        .map(|s| s.pid)
        .collect();
    for pid in pids_to_kill {
        let _ = kill_lab_browser_sessions(Some(pid));
    }
    if let Ok(meta) = std::fs::symlink_metadata(&profile_dir) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to reset symlinked browser profile path.".into());
        }
        if meta.is_dir() {
            std::fs::remove_dir_all(&profile_dir)
                .map_err(|e| format!("Failed clearing browser profile {}: {e}", profile_dir.display()))?;
        }
    }
    if let Some(parent) = profile_dir.parent() {
        let _ = abliterated_platform::ensure_private_dir(parent, "lab browser cache root");
    }
    abliterated_platform::ensure_private_dir(&profile_dir, "lab browser profile directory")?;
    Ok(target_str)
}

pub fn launch_lab_browser_for_workspace(
    proxy_host: &str,
    proxy_port: u16,
    start_url: Option<&str>,
    workspace_root: Option<&str>,
) -> LabBrowserLaunchResult {
    let clean_host = proxy_host.trim();
    if !matches!(clean_host, "127.0.0.1" | "localhost" | "::1") {
        return LabBrowserLaunchResult {
            ok: false,
            browser_name: String::new(),
            binary_path: String::new(),
            proxy_url: String::new(),
            profile_dir: String::new(),
            error: Some("Lab Browser proxy host must be loopback (127.0.0.1, localhost, or ::1)".into()),
        };
    }
    if proxy_port == 0 {
        return LabBrowserLaunchResult {
            ok: false,
            browser_name: String::new(),
            binary_path: String::new(),
            proxy_url: String::new(),
            profile_dir: String::new(),
            error: Some("Lab Browser proxy port must be between 1 and 65535".into()),
        };
    }

    let host_fmt = if clean_host.contains(':') {
        format!("[{clean_host}]")
    } else {
        clean_host.to_string()
    };
    let proxy_url = format!("http://{host_fmt}:{proxy_port}");

    let Some((browser_name, bin)) = find_chromium_browser() else {
        return LabBrowserLaunchResult {
            ok: false,
            browser_name: String::new(),
            binary_path: String::new(),
            proxy_url,
            profile_dir: String::new(),
            error: Some(
                "No Chromium-based browser found (checked Google Chrome, Chromium, Brave, Arc, Edge)."
                    .into(),
            ),
        };
    };

    // Place untrusted browser profile inside a user-private cache directory (separate from credential app_data_dir),
    // partitioned per workspace hash so cookies/sessions never bleed across client engagements.
    let base_profile_dir = resolve_private_lab_browser_dir();
    let profile_dir = if let Some(ws) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) {
        let mut h = Sha256::new();
        h.update(ws.as_bytes());
        let tag = hex::encode(h.finalize());
        base_profile_dir.join(format!("ws-{}", &tag[..12]))
    } else {
        base_profile_dir
    };
    if let Some(parent) = profile_dir.parent() {
        let _ = abliterated_platform::ensure_private_dir(parent, "lab browser cache root");
    }
    if let Err(err) =
        abliterated_platform::ensure_private_dir(&profile_dir, "lab browser profile directory")
    {
        return LabBrowserLaunchResult {
            ok: false,
            browser_name: browser_name.to_string(),
            binary_path: bin.to_string_lossy().to_string(),
            proxy_url,
            profile_dir: profile_dir.to_string_lossy().to_string(),
            error: Some(err),
        };
    }

    let safe_url = match start_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) if !raw.chars().any(char::is_control) => match Url::parse(raw) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => parsed.to_string(),
            _ => "about:blank".to_string(),
        },
        _ => "about:blank".to_string(),
    };

    let mut cmd = Command::new(&bin);
    cmd.env_clear();
    for (k, v) in scrubbed_worker_env(true) {
        cmd.env(k, v);
    }
    // Preserve benign GUI display vars required on Linux/macOS without leaking secrets
    for gui_var in ["DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY", "XDG_RUNTIME_DIR"] {
        if let Ok(val) = std::env::var(gui_var) {
            cmd.env(gui_var, val);
        }
    }
    cmd.args([
        &format!("--proxy-server={proxy_url}"),
        "--proxy-bypass-list=<-loopback>",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        &format!("--user-data-dir={}", profile_dir.to_string_lossy()),
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
    ]);
    // Trust ONLY the local abliterated.tools MITM CA SPKI pin so HTTPS/HSTS lab targets load
    // cleanly through the local proxy without weakening WebPKI globally.
    if let Some(spki_pin) = crate::ca::local_ca_spki_sha256_pin() {
        cmd.arg(format!("--ignore-certificate-errors-spki-list={spki_pin}"));
    }
    cmd.args(["--", &safe_url]);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id();
            abliterated_platform::register_active_child_pgid(pid);
            let session_entry = LabBrowserSession {
                pid,
                browser_name: browser_name.to_string(),
                proxy_url: proxy_url.clone(),
                profile_dir: profile_dir.to_string_lossy().to_string(),
                workspace_root: workspace_root.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                started_at: chrono::Utc::now().to_rfc3339(),
            };
            if let Ok(mut g) = active_lab_browsers().lock() {
                g.push(session_entry);
            }
            // Reap spawned browser process asynchronously so exited children never accumulate as zombies
            let _ = std::thread::Builder::new()
                .name("lab-browser-reaper".into())
                .spawn(move || {
                    let _ = child.wait();
                    abliterated_platform::unregister_active_child_pgid(pid);
                    if let Ok(mut g) = active_lab_browsers().lock() {
                        g.retain(|s| s.pid != pid);
                    }
                });
            LabBrowserLaunchResult {
                ok: true,
                browser_name: browser_name.to_string(),
                binary_path: bin.to_string_lossy().to_string(),
                proxy_url,
                profile_dir: profile_dir.to_string_lossy().to_string(),
                error: None,
            }
        }
        Err(e) => LabBrowserLaunchResult {
            ok: false,
            browser_name: browser_name.to_string(),
            binary_path: bin.to_string_lossy().to_string(),
            proxy_url,
            profile_dir: profile_dir.to_string_lossy().to_string(),
            error: Some(format!("Failed to spawn {browser_name}: {e}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_host_and_port_zero() {
        let bad_host = launch_lab_browser("0.0.0.0", 8080, None);
        assert!(!bad_host.ok);
        assert!(bad_host.error.unwrap_or_default().contains("loopback"));

        let bad_port = launch_lab_browser("127.0.0.1", 0, None);
        assert!(!bad_port.ok);
        assert!(bad_port.error.unwrap_or_default().contains("1 and 65535"));
    }
}
