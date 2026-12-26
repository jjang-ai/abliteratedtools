// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_agent::lyber_auth::{self, LyberAccountStatus, LyberSignInOutcome};
use abliterated_agent::mcp::{McpDiscoveryResult, McpRegistry, McpServerConfig};
use abliterated_agent::runtime::{
    compact_thread_history_cancellable_with_zdr, fetch_rich_provider_models,
    generate_ai_commit_message_with_zdr, read_workspace_rules as agent_read_workspace_rules,
    run_agent_turn, run_lyber_security_review, run_provider_diagnostic,
    write_workspace_rules as agent_write_workspace_rules, AgentRunRegistry, AgentRunRequest,
    LiveRuntimeSafetyConfig, ProviderDiagnosticRequest, ProviderDiagnosticResult,
    RemoteModelDescriptor, WorkspaceRulesPayload,
};
use abliterated_agent::tools::EnabledTools;
use abliterated_agent::secrets::{
    self, ProviderCustomHeaderEntry, ProviderCustomHeaderSummary, ProviderKeyStatus,
};
use abliterated_agent::swarm::{plan_swarm_lanes, SwarmPlanRequest, SwarmPlanResponse};
use abliterated_db::{
    CheckpointRecord, Database, GlobalSearchHit, StorageStats, TurnCheckpointRecord,
    WorkspaceSessionSummary, WorkspaceSnapshot,
};
use abliterated_ide::bg_process::{
    global_bg_process_manager, BgProcessInfo, BgProcessLogPayload, BgProcessManager,
    BgProcessStartRequest,
};
use abliterated_ide::fs_ops::{self, FileEntry};
use abliterated_ide::git_ops::{
    self, GitBranchInfo, GitCommitEntry, GitFileCommitEntry, GitGutterHunk, GitStashEntry,
    GitSummary, GitWorktreeInfo,
};
use abliterated_ide::pty_manager::{PtyManager, PtySessionInfo, PtySpawnRequest};
use abliterated_ide::search::{self, ReplaceRequest, ReplaceResult, SearchMatch, SearchQuery};
use abliterated_ide::symbols::{self, SymbolReference, WorkspaceSymbol};
use abliterated_ide::watcher::WorkspaceWatcher;
use abliterated_platform::{
    check_system_permissions as platform_check_system_permissions, is_protected_credential_path,
    platform_info, PlatformInfo, SystemPermissionsReport,
};
use abliterated_security::browser::{self, LabBrowserLaunchResult};
use abliterated_security::ca::{self, LocalCaStatus};
use abliterated_security::decoder::{self, DecodeResult};
use abliterated_security::httpql::{self, HttpRecordSummary};
use abliterated_security::proxy::{InterceptResolution, ProxyManager};
use abliterated_security::repeater::{
    self, BatchResultRow, BatchTestRequest, RepeaterRequest, RepeaterResponse,
};
use abliterated_security::report::{self, ExportReportRequest};
use abliterated_security::sast::{self, SastDiagnostic};
use abliterated_security::sbom::{self, SbomExportResult, WorkspaceSbomInventory};
use abliterated_security::scanner_runner::{self, ScannerRunRequest, ScannerRunResult};
use abliterated_security::scope::{self, ScopeDecision, ScopeRule};
use abliterated_security::tools::{self, DetectedTool};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::{AppHandle, Emitter, Manager, State};

static ALLOW_APP_EXIT: AtomicBool = AtomicBool::new(false);
static QUIT_GUARD_READY: AtomicBool = AtomicBool::new(false);
static LAUNCH_WORKSPACE: std::sync::OnceLock<Mutex<Option<String>>> = std::sync::OnceLock::new();

fn launch_workspace_slot() -> &'static Mutex<Option<String>> {
    LAUNCH_WORKSPACE.get_or_init(|| Mutex::new(None))
}

fn sanitize_launch_workspace_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let candidate = std::path::PathBuf::from(trimmed);
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        std::env::current_dir().ok()?.join(candidate)
    };
    let dir_path = if resolved.is_dir() {
        resolved
    } else if resolved.is_file() {
        resolved.parent()?.to_path_buf()
    } else {
        return None;
    };
    let canon = abliterated_platform::normalize_path_for_compare(
        &std::fs::canonicalize(&dir_path).unwrap_or(dir_path),
    );
    if canon.parent().is_none() || is_protected_credential_path(&canon) || !canon.is_dir() {
        return None;
    }
    Some(canon.to_string_lossy().to_string())
}

fn capture_cli_launch_workspace() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    let mut found: Option<String> = None;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(val) = arg.strip_prefix("--workspace=") {
            if let Some(ws) = sanitize_launch_workspace_candidate(val) {
                found = Some(ws);
                break;
            }
        } else if arg == "--workspace" || arg == "-w" {
            if let Some(next) = args.get(i + 1) {
                if let Some(ws) = sanitize_launch_workspace_candidate(next) {
                    found = Some(ws);
                    break;
                }
            }
            i += 2;
            continue;
        } else if !arg.starts_with('-') {
            if let Some(ws) = sanitize_launch_workspace_candidate(arg) {
                found = Some(ws);
                break;
            }
        }
        i += 1;
    }
    if let Some(ws) = found {
        if let Ok(mut slot) = launch_workspace_slot().lock() {
            *slot = Some(ws);
        }
    }
}

type NativeMenuCheckMap = HashMap<String, CheckMenuItem<tauri::Wry>>;

pub struct LyberSignInSlot {
    pub seq: u64,
    pub cancel_tx: tokio::sync::watch::Sender<bool>,
    pub pairing_url: Option<String>,
    pub expires_at: u64,
}

pub struct AppState {
    pub pty: Arc<PtyManager>,
    pub bg_processes: Arc<BgProcessManager>,
    pub agent_runs: Arc<AgentRunRegistry>,
    pub db: std::sync::RwLock<Option<Arc<Database>>>,
    pub db_boot_error: Mutex<Option<String>>,
    pub db_recovery_lock: tokio::sync::Mutex<()>,
    pub proxy: Arc<ProxyManager>,
    pub mcp: Arc<McpRegistry>,
    pub watcher: Arc<WorkspaceWatcher>,
    pub native_menu_checks: Mutex<NativeMenuCheckMap>,
    pub lyber_signin_cancel: Arc<Mutex<Option<LyberSignInSlot>>>,
    pub lyber_signin_seq: std::sync::atomic::AtomicU64,
}

impl AppState {
    pub fn db_arc(&self) -> Option<Arc<Database>> {
        self.db.read().ok().and_then(|g| g.as_ref().map(Arc::clone))
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PtyOutputPayload {
    session_id: String,
    data: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PtyExitPayload {
    session_id: String,
    exit_code: Option<u32>,
}

#[tauri::command]
async fn get_platform_info() -> Result<PlatformInfo, String> {
    tauri::async_runtime::spawn_blocking(platform_info)
        .await
        .map_err(|e| format!("Platform info task failed: {e}"))
}

#[tauri::command]
async fn check_system_permissions(
    workspace_root: Option<String>,
) -> Result<SystemPermissionsReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(ref root) = workspace_root {
            if !root.trim().is_empty() {
                assert_not_protected_credential_path(root)?;
            }
        }
        Ok(platform_check_system_permissions(workspace_root.as_deref()))
    })
    .await
    .map_err(|e| format!("Permission check task failed: {e}"))?
}

#[tauri::command]
async fn read_workspace_rules(workspace_root: String) -> Result<WorkspaceRulesPayload, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        agent_read_workspace_rules(&workspace_root)
    })
    .await
    .map_err(|e| format!("Read workspace rules task failed: {e}"))?
}

#[tauri::command]
async fn write_workspace_rules(
    workspace_root: String,
    content: String,
) -> Result<WorkspaceRulesPayload, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        agent_write_workspace_rules(&workspace_root, &content)
    })
    .await
    .map_err(|e| format!("Write workspace rules task failed: {e}"))?
}

fn is_app_install_or_bundle_dir(norm: &std::path::Path, exe_dir: Option<&std::path::Path>) -> bool {
    if let Some(ed) = exe_dir {
        let norm_ed = abliterated_platform::normalize_path_for_compare(ed);
        if abliterated_platform::path_starts_with_platform(norm, &norm_ed) {
            return true;
        }
    }
    let lowered = norm.to_string_lossy().to_ascii_lowercase().replace('\\', "/");
    #[cfg(not(windows))]
    {
        lowered.contains(".app/contents")
    }
    #[cfg(windows)]
    {
        if lowered.contains(".app/contents") {
            return true;
        }
        for var in ["SYSTEMROOT", "WINDIR", "PROGRAMFILES", "PROGRAMFILES(X86)"] {
            if let Ok(sys_dir) = std::env::var(var) {
                let sys_norm = abliterated_platform::normalize_path_for_compare(
                    std::path::Path::new(&sys_dir),
                );
                if abliterated_platform::path_starts_with_platform(norm, &sys_norm) {
                    return true;
                }
            }
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let programs = std::path::Path::new(&local_app_data).join("Programs");
            let prog_norm = abliterated_platform::normalize_path_for_compare(&programs);
            return abliterated_platform::path_starts_with_platform(norm, &prog_norm);
        }
        false
    }
}

fn default_scratch_workspace(home_dir: &str) -> String {
    let trimmed = home_dir.trim();
    if trimmed.is_empty() {
        return std::env::temp_dir()
            .join("abliterated-workspace")
            .to_string_lossy()
            .to_string();
    }
    std::path::Path::new(trimmed)
        .join("abliterated-workspace")
        .to_string_lossy()
        .to_string()
}

fn resolve_safe_default_workspace_with_exe(
    cwd: Option<std::path::PathBuf>,
    exe_dir: Option<&std::path::Path>,
    home_dir: &str,
) -> String {
    let scratch = default_scratch_workspace(home_dir);
    let Some(p) = cwd else {
        return scratch;
    };
    let norm = abliterated_platform::normalize_path_for_compare(&p);
    let norm_home = abliterated_platform::normalize_path_for_compare(std::path::Path::new(home_dir));
    // Avoid opening filesystem root (`/` on macOS Finder launch, `C:\` on Windows),
    // bare `$HOME` (which triggers macOS TCC popups and breaks container sandbox/replace),
    // protected credential dirs, or the app's own binary/release install directory.
    if norm.parent().is_none()
        || (!home_dir.trim().is_empty()
            && abliterated_platform::paths_equal_platform(&norm, &norm_home))
        || is_protected_credential_path(&norm)
        || is_app_install_or_bundle_dir(&norm, exe_dir)
    {
        return scratch;
    }
    norm.to_string_lossy().to_string()
}

#[cfg(test)]
fn resolve_safe_default_workspace(cwd: Option<std::path::PathBuf>, home_dir: &str) -> String {
    resolve_safe_default_workspace_with_exe(cwd, None, home_dir)
}

#[tauri::command]
async fn consume_launch_workspace() -> Option<String> {
    tauri::async_runtime::spawn_blocking(|| {
        let candidate = launch_workspace_slot().lock().ok().and_then(|mut slot| slot.take());
        candidate.filter(|ws| {
            !ws.trim().is_empty()
                && std::path::Path::new(ws).is_dir()
                && !is_protected_credential_path(std::path::Path::new(ws))
        })
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn get_default_workspace() -> String {
    tauri::async_runtime::spawn_blocking(|| {
        if let Ok(slot) = launch_workspace_slot().lock() {
            if let Some(ref ws) = *slot {
                if !ws.trim().is_empty()
                    && std::path::Path::new(ws).is_dir()
                    && !is_protected_credential_path(std::path::Path::new(ws))
                {
                    return ws.clone();
                }
            }
        }
        let info = platform_info();
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(std::path::Path::to_path_buf));
        let resolved = resolve_safe_default_workspace_with_exe(
            std::env::current_dir().ok(),
            exe_dir.as_deref(),
            &info.home_dir,
        );
        let resolved_path = std::path::Path::new(&resolved);
        if !resolved_path.exists() {
            let _ = std::fs::create_dir_all(resolved_path);
        }
        resolved
    })
    .await
    .unwrap_or_else(|_| default_scratch_workspace(&platform_info().home_dir))
}

#[tauri::command]
async fn list_directory(path: String, show_hidden: bool) -> Result<Vec<FileEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&path)?;
        fs_ops::list_directory(&path, show_hidden).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("List directory task failed: {e}"))?
}

#[tauri::command]
async fn list_workspace_files(root_path: String, limit: Option<usize>) -> Result<Vec<String>, String> {
    let lim = limit.unwrap_or(500);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        let mut files = fs_ops::list_workspace_files_flat(&root_path, lim).map_err(|e| e.to_string())?;
        let mounts = abliterated_agent::tools::list_mounted_workspace_folders(&root_path);
        if !mounts.is_empty() && files.len() < lim {
            let mut seen: std::collections::HashSet<String> = files.iter().cloned().collect();
            for m in mounts {
                let rem = lim.saturating_sub(files.len());
                if rem == 0 {
                    break;
                }
                let m_str = m.path.to_string_lossy().to_string();
                if let Ok(extra) = fs_ops::list_workspace_files_flat(&m_str, rem) {
                    for f in extra {
                        if seen.insert(f.clone()) {
                            files.push(f);
                            if files.len() >= lim {
                                break;
                            }
                        }
                    }
                }
            }
        }
        Ok(files)
    })
    .await
    .map_err(|e| format!("Workspace file listing task failed: {e}"))?
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedWindowState {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    maximized: bool,
    #[serde(default)]
    scale_factor: Option<f64>,
}

fn window_state_file_path() -> std::path::PathBuf {
    std::path::PathBuf::from(platform_info().app_data_dir).join("window_state.json")
}

fn save_main_window_state(window: &tauri::Window) {
    if window.is_minimized().unwrap_or(false) {
        return;
    }
    let maximized = window.is_maximized().unwrap_or(false);
    let path = window_state_file_path();
    let prior = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<PersistedWindowState>(&s).ok());
    let scale_factor = window.scale_factor().ok();
    let state = if maximized {
        // Preserve the pre-maximized normal bounds (and original monitor scale_factor!) so
        // un-maximizing on next launch does not distort dimensions across 1x/2x DPI changes.
        if let Some(mut prev) = prior {
            prev.maximized = true;
            if prev.scale_factor.is_none() {
                prev.scale_factor = scale_factor;
            }
            prev
        } else {
            let Ok(pos) = window.outer_position() else {
                return;
            };
            let Ok(size) = window.inner_size() else {
                return;
            };
            PersistedWindowState {
                x: pos.x,
                y: pos.y,
                width: size.width.max(1060),
                height: size.height.max(660),
                maximized: true,
                scale_factor,
            }
        }
    } else {
        let Ok(pos) = window.outer_position() else {
            return;
        };
        let Ok(size) = window.inner_size() else {
            return;
        };
        if size.width < 640 || size.height < 420 {
            return;
        }
        PersistedWindowState {
            x: pos.x,
            y: pos.y,
            width: size.width,
            height: size.height,
            maximized: false,
            scale_factor,
        }
    };
    if let Ok(json) = serde_json::to_string_pretty(&state) {
        let _ = abliterated_platform::write_private_file_atomically(&path, json.as_bytes());
    }
}

fn restore_main_window_state(window: &tauri::WebviewWindow) {
    let path = window_state_file_path();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(saved) = serde_json::from_str::<PersistedWindowState>(&raw) else {
        return;
    };
    if saved.width < 640 || saved.height < 420 || saved.width > 16_384 || saved.height > 16_384 {
        return;
    }
    let Ok(monitors) = window.available_monitors() else {
        return;
    };
    if monitors.is_empty() {
        return;
    }
    let target_monitor = monitors
        .iter()
        .find(|m| {
            let wa = m.work_area();
            let mp = wa.position;
            let ms = wa.size;
            let rx = saved.x.saturating_add(saved.width as i32);
            let by = saved.y.saturating_add(saved.height as i32);
            let mrx = mp.x.saturating_add(ms.width as i32);
            let mby = mp.y.saturating_add(ms.height as i32);
            let margin = (80.0 * m.scale_factor()).round() as i32;
            saved.x < mrx - margin && rx > mp.x + margin && saved.y < mby - margin && by > mp.y + margin
        })
        .or_else(|| monitors.first());
    if let Some(m) = target_monitor {
        let wa = m.work_area();
        let mp = wa.position;
        let ms = wa.size;
        let sf = m.scale_factor().clamp(1.0, 4.0);
        // Scale logical minimum window size (1060x660) into target monitor physical pixels
        let min_w = ((1060.0 * sf).round() as u32).min(ms.width);
        let min_h = ((660.0 * sf).round() as u32).min(ms.height);
        // If monitor scale factor changed since saving, preserve logical size smoothly
        let ratio = saved
            .scale_factor
            .filter(|&old| (0.5..=4.0).contains(&old))
            .map(|old| sf / old)
            .unwrap_or(1.0);
        let scaled_w = ((saved.width as f64) * ratio).round() as u32;
        let scaled_h = ((saved.height as f64) * ratio).round() as u32;
        let w = scaled_w.clamp(min_w, ms.width.max(min_w));
        let h = scaled_h.clamp(min_h, ms.height.max(min_h));
        let max_x = mp.x.saturating_add((ms.width.saturating_sub(w)) as i32);
        let max_y = mp.y.saturating_add((ms.height.saturating_sub(h)) as i32);
        let x = saved.x.clamp(mp.x, max_x.max(mp.x));
        let y = saved.y.clamp(mp.y, max_y.max(mp.y));
        // Position BEFORE sizing so mixed-DPI WM_DPICHANGED fires before the final size is applied!
        let _ = window.set_position(tauri::PhysicalPosition::new(x, y));
        let _ = window.set_size(tauri::PhysicalSize::new(w, h));
        if saved.maximized {
            let _ = window.maximize();
        }
    }
}

#[tauri::command]
async fn watch_workspace(
    app: AppHandle,
    state: State<'_, AppState>,
    workspace_root: String,
    seq: Option<u64>,
) -> Result<String, String> {
    let watcher = Arc::clone(&state.watcher);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        let extra_mounts: Vec<std::path::PathBuf> =
            abliterated_agent::tools::list_mounted_workspace_folders(&workspace_root)
                .into_iter()
                .map(|m| m.path)
                .collect();
        watcher.watch_with_mounts(&workspace_root, &extra_mounts, seq, move |ev| {
            let _ = app.emit("fs:changed", ev);
        })
    })
    .await
    .map_err(|e| format!("Watch workspace task failed: {e}"))?
}

#[tauri::command]
async fn stop_workspace_watcher(state: State<'_, AppState>, seq: Option<u64>) -> Result<(), String> {
    let watcher = Arc::clone(&state.watcher);
    tauri::async_runtime::spawn_blocking(move || watcher.stop_if_seq(seq))
        .await
        .map_err(|e| format!("Stop workspace watcher task failed: {e}"))
}

fn assert_not_protected_credential_path(path_str: &str) -> Result<(), String> {
    if is_protected_credential_path(std::path::Path::new(path_str)) {
        return Err("Access to protected credential directory is denied".into());
    }
    Ok(())
}

async fn assert_not_protected_credential_path_async(path_str: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || assert_not_protected_credential_path(&path_str))
        .await
        .map_err(|e| format!("Credential path check task failed: {e}"))?
}

#[tauri::command]
async fn read_file_text(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&path)?;
        fs_ops::read_file_text(&path).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Read file task failed: {e}"))?
}

#[tauri::command]
async fn write_file_text(
    path: String,
    content: String,
    expected_sha256: Option<String>,
    workspace_root: Option<String>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&path)?;
        if let Some(ws) = workspace_root.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            assert_not_protected_credential_path(ws)?;
            abliterated_agent::tools::assert_path_writable_in_workspace_or_mounts(ws, &path)?;
        }
        fs_ops::write_file_text_cas(&path, &content, expected_sha256.as_deref())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Write file task failed: {e}"))?
}

#[tauri::command]
async fn create_entry(path: String, is_dir: bool, workspace_root: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        assert_not_protected_credential_path(&path)?;
        let root = abliterated_agent::tools::effective_confining_root_for_path(&workspace_root, &path);
        fs_ops::create_entry(&path, is_dir, &root).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Create entry task failed: {e}"))?
}

#[tauri::command]
async fn rename_entry(old_path: String, new_path: String, workspace_root: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        assert_not_protected_credential_path(&old_path)?;
        assert_not_protected_credential_path(&new_path)?;
        let old_root =
            abliterated_agent::tools::effective_confining_root_for_path(&workspace_root, &old_path);
        let new_root =
            abliterated_agent::tools::effective_confining_root_for_path(&workspace_root, &new_path);
        if !abliterated_platform::paths_equal_platform(
            std::path::Path::new(&old_root),
            std::path::Path::new(&new_root),
        ) {
            return Err("Refusing to rename across distinct workspace/mount boundaries.".into());
        }
        fs_ops::rename_entry(&old_path, &new_path, &old_root)
    })
    .await
    .map_err(|e| format!("Rename entry task failed: {e}"))?
}

#[tauri::command]
async fn delete_entry(target_path: String, workspace_root: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        assert_not_protected_credential_path(&target_path)?;
        let root =
            abliterated_agent::tools::effective_confining_root_for_path(&workspace_root, &target_path);
        fs_ops::delete_entry(&target_path, &root)
    })
    .await
    .map_err(|e| format!("Delete entry task failed: {e}"))?
}

#[tauri::command]
async fn duplicate_entry(source_path: String, workspace_root: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        assert_not_protected_credential_path(&source_path)?;
        let root =
            abliterated_agent::tools::effective_confining_root_for_path(&workspace_root, &source_path);
        fs_ops::duplicate_entry(&source_path, &root)
    })
    .await
    .map_err(|e| format!("Duplicate entry task failed: {e}"))?
}

fn is_allowed_external_url(raw: &str) -> bool {
    if matches!(
        raw,
        "https://abliterated.tools"
            | "https://abliterated.tools/#download"
            | "https://abliterated.tools/#platforms"
            | "https://x.com/dealignai"
            | "https://dealign.ai"
            | "https://github.com/jjang-ai/abliteratedtools"
            | "https://github.com/jjang-ai/abliteratedtools/releases/latest"
            | "https://github.com/jjang-ai"
            | "https://lyber.ai"
            | "https://www.lyber.ai"
            | "https://www.lyber.ai/dashboard/"
            | "https://www.lyber.ai/dashboard/billing/"
            | "https://www.lyber.ai/dashboard/keys/"
            | "https://www.lyber.ai/access/"
            | "mailto:eric@dealign.ai"
    ) {
        return true;
    }
    abliterated_agent::update_check::is_safe_update_url(raw)
}

#[tauri::command]
async fn check_app_update(
    include_prereleases: Option<bool>,
) -> abliterated_agent::update_check::AppUpdateCheckResult {
    abliterated_agent::update_check::check_for_app_update(include_prereleases.unwrap_or(false)).await
}

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    let clean = url.trim().to_string();
    if !is_allowed_external_url(&clean) {
        return Err("Blocked opening non-allowlisted external URL".to_string());
    }
    launch_system_url(clean).await
}

/// Opens an arbitrary `http://` or `https://` URL ONLY after explicit operator confirmation
/// (e.g., clicking "Open in Browser" inside the RichMarkdown link popover). Rejects non-HTTP(S)
/// schemes (`file:`, `javascript:`, `smb:`, `data:`), embedded credentials, and control characters.
#[tauri::command]
async fn open_user_confirmed_url(url: String) -> Result<(), String> {
    let clean = url.trim().to_string();
    if clean.is_empty()
        || clean.len() > 2048
        || clean.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Invalid external URL".to_string());
    }
    let parsed = tauri::Url::parse(&clean).map_err(|_| "Malformed URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("Blocked unsupported URL scheme '{}'", parsed.scheme()));
    }
    if parsed.host_str().is_none() {
        return Err("URL must include a valid host".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Blocked URL containing embedded credentials".to_string());
    }
    launch_system_url(parsed.to_string()).await
}

fn launch_system_url_sync(clean: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("/usr/bin/open")
        .arg("--")
        .arg(clean)
        .status();

    #[cfg(target_os = "windows")]
    let status = {
        let rundll_bin = abliterated_platform::resolve_in_path("rundll32.exe")
            .ok_or_else(|| "Windows rundll32.exe was not found in trusted PATH".to_string())?;
        std::process::Command::new(&rundll_bin)
            .arg("url.dll,FileProtocolHandler")
            .arg(clean)
            .status()
    };

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let xdg_bin = abliterated_platform::resolve_in_path("xdg-open")
            .ok_or_else(|| "xdg-open executable was not found in trusted PATH".to_string())?;
        let mut child = std::process::Command::new(&xdg_bin)
            .arg(clean)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed launching xdg-open: {e}"))?;
        // Reap detached browser launcher on a background thread so UI IPC never hangs on Linux
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        return Ok(());
    }

    #[cfg(not(all(unix, not(target_os = "macos"))))]
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("System URL launcher exited with status {s}")),
        Err(e) => Err(format!("Failed launching system URL handler: {e}")),
    }
}

async fn launch_system_url(clean: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || launch_system_url_sync(&clean))
        .await
        .map_err(|e| format!("Open external URL task failed: {e}"))?
}

#[tauri::command]
async fn reveal_in_file_manager(target_path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&target_path)?;
        fs_ops::reveal_in_file_manager(&target_path)
    })
    .await
    .map_err(|e| format!("Reveal in file manager task failed: {e}"))?
}

#[tauri::command]
async fn search_workspace(mut query: SearchQuery) -> Result<Vec<SearchMatch>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&query.root_path)?;
        let max_res = query.max_results.unwrap_or(150).clamp(1, 1000);
        query.max_results = Some(max_res);
        let mut matches = search::search_workspace(&query)?;
        let mut seen: std::collections::HashSet<(String, usize, usize)> = matches
            .iter()
            .map(|m| (m.file_path.clone(), m.line_number, m.column))
            .collect();
        let mounts = abliterated_agent::tools::list_mounted_workspace_folders(&query.root_path);
        if !mounts.is_empty() && matches.len() < max_res {
            for m in mounts {
                let rem = max_res.saturating_sub(matches.len());
                if rem == 0 {
                    break;
                }
                let mut mq = query.clone();
                mq.root_path = m.path.to_string_lossy().to_string();
                mq.max_results = Some(rem);
                let mount_label = m
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("mount");
                if let Ok(extra) = search::search_workspace(&mq) {
                    for mut hit in extra {
                        if seen.insert((hit.file_path.clone(), hit.line_number, hit.column)) {
                            hit.relative_path = format!("[{mount_label}]/{}", hit.relative_path);
                            matches.push(hit);
                            if matches.len() >= max_res {
                                break;
                            }
                        }
                    }
                }
            }
        }
        Ok(matches)
    })
    .await
    .map_err(|e| format!("Workspace search task failed: {e}"))?
}

#[tauri::command]
async fn search_workspace_symbols(
    root_path: String,
    query: String,
    limit: Option<usize>,
) -> Result<Vec<WorkspaceSymbol>, String> {
    let lim = limit.unwrap_or(60).clamp(1, 200);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        let mut syms = symbols::search_workspace_symbols(&root_path, &query, lim)?;
        let mut seen: std::collections::HashSet<(String, String, usize)> = syms
            .iter()
            .map(|s| (s.file_path.clone(), s.name.clone(), s.line_number))
            .collect();
        let mounts = abliterated_agent::tools::list_mounted_workspace_folders(&root_path);
        if !mounts.is_empty() && syms.len() < lim {
            for m in mounts {
                let rem = lim.saturating_sub(syms.len());
                if rem == 0 {
                    break;
                }
                let m_str = m.path.to_string_lossy().to_string();
                if let Ok(extra) = symbols::search_workspace_symbols(&m_str, &query, rem) {
                    for sym in extra {
                        if seen.insert((sym.file_path.clone(), sym.name.clone(), sym.line_number)) {
                            syms.push(sym);
                            if syms.len() >= lim {
                                break;
                            }
                        }
                    }
                }
            }
        }
        Ok(syms)
    })
    .await
    .map_err(|e| format!("Symbol search task failed: {e}"))?
}

#[tauri::command]
async fn find_symbol_references(
    root_path: String,
    symbol: String,
    limit: Option<usize>,
) -> Result<Vec<SymbolReference>, String> {
    let lim = limit.unwrap_or(80).clamp(1, 200);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        let mut results = symbols::find_symbol_references(&root_path, &symbol, lim)?;
        if results.len() < lim {
            for mount in abliterated_agent::tools::list_mounted_workspace_folders(&root_path) {
                let remaining = lim.saturating_sub(results.len());
                if remaining == 0 {
                    break;
                }
                let mount_str = mount.path.to_string_lossy().to_string();
                if assert_not_protected_credential_path(&mount_str).is_err() {
                    continue;
                }
                if let Ok(extra) = symbols::find_symbol_references(&mount_str, &symbol, remaining) {
                    for hit in extra {
                        if !results
                            .iter()
                            .any(|r| r.file_path == hit.file_path && r.line_number == hit.line_number && r.column == hit.column)
                        {
                            results.push(hit);
                            if results.len() >= lim {
                                break;
                            }
                        }
                    }
                }
            }
        }
        Ok(results)
    })
    .await
    .map_err(|e| format!("Symbol references task failed: {e}"))?
}

#[tauri::command]
async fn replace_in_workspace(req: ReplaceRequest) -> Result<ReplaceResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&req.root_path)?;
        let mut combined = search::replace_in_workspace(&req)?;
        for mount in abliterated_agent::tools::list_mounted_workspace_folders(&req.root_path) {
            if !mount.writable {
                combined.skipped_read_only_mounts =
                    combined.skipped_read_only_mounts.saturating_add(1);
                continue;
            }
            let mount_str = mount.path.to_string_lossy().to_string();
            if assert_not_protected_credential_path(&mount_str).is_err() {
                continue;
            }
            let mut sub_req = req.clone();
            sub_req.root_path = mount_str.clone();
            match search::replace_in_workspace(&sub_req) {
                Ok(sub_res) => {
                    combined.files_modified =
                        combined.files_modified.saturating_add(sub_res.files_modified);
                    combined.replacements =
                        combined.replacements.saturating_add(sub_res.replacements);
                    for p in sub_res.modified_paths {
                        if !combined.modified_paths.contains(&p) {
                            combined.modified_paths.push(p);
                        }
                    }
                }
                Err(err) => {
                    combined.mount_errors.push(format!("{mount_str}: {err}"));
                }
            }
        }
        Ok(combined)
    })
    .await
    .map_err(|e| format!("Workspace replace task failed: {e}"))?
}

#[tauri::command]
async fn get_git_summary(root_path: String) -> Result<GitSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        Ok(git_ops::git_summary(&root_path))
    })
    .await
    .map_err(|e| format!("Git summary task failed: {e}"))?
}

#[tauri::command]
async fn get_git_diff(root_path: String, relative_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_file_diff(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git diff task failed: {e}"))?
}

#[tauri::command]
async fn get_git_commit_diff(root_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_commit_diff(&root_path)
    })
    .await
    .map_err(|e| format!("Git commit diff task failed: {e}"))?
}

#[tauri::command]
async fn get_git_staged_diff(root_path: String) -> Result<git_ops::GitStagedDiffResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_staged_diff(&root_path)
    })
    .await
    .map_err(|e| format!("Git staged diff task failed: {e}"))?
}

#[tauri::command]
async fn get_git_head_file(root_path: String, relative_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_show_head_file(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git HEAD file task failed: {e}"))?
}

#[tauri::command]
async fn get_git_file_gutter(
    root_path: String,
    relative_path: String,
) -> Result<Vec<GitGutterHunk>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_file_gutter_hunks(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git gutter hunks task failed: {e}"))?
}

#[tauri::command]
async fn get_git_file_blame(
    root_path: String,
    relative_path: String,
) -> Result<git_ops::GitBlameResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_file_blame(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git file blame task failed: {e}"))?
}

#[tauri::command]
async fn stage_git_file(root_path: String, relative_path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_stage_file(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git stage task failed: {e}"))?
}

#[tauri::command]
async fn unstage_git_file(root_path: String, relative_path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_unstage_file(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git unstage task failed: {e}"))?
}

#[tauri::command]
async fn commit_git_changes(root_path: String, message: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_commit(&root_path, &message)
    })
    .await
    .map_err(|e| format!("Git commit task failed: {e}"))?
}

#[tauri::command]
async fn commit_git_amend(root_path: String, message: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_commit_amend(&root_path, message.as_deref())
    })
    .await
    .map_err(|e| format!("Git amend task failed: {e}"))?
}

#[tauri::command]
async fn git_init_repo(root_path: String) -> Result<GitSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_init(&root_path)?;
        Ok(git_ops::git_summary(&root_path))
    })
    .await
    .map_err(|e| format!("Git init task failed: {e}"))?
}

#[tauri::command]
async fn git_fetch_remotes(root_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_fetch(&root_path)
    })
    .await
    .map_err(|e| format!("Git fetch task failed: {e}"))?
}

#[tauri::command]
async fn git_pull_changes(root_path: String, rebase: Option<bool>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_pull(&root_path, rebase.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("Git pull task failed: {e}"))?
}

#[tauri::command]
async fn git_push_changes(root_path: String, set_upstream: Option<bool>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_push(&root_path, set_upstream.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("Git push task failed: {e}"))?
}

#[tauri::command]
async fn git_delete_branch(
    root_path: String,
    branch_name: String,
    force: Option<bool>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_delete_branch(&root_path, &branch_name, force.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("Git delete branch task failed: {e}"))?
}

#[tauri::command]
async fn get_git_index_file(root_path: String, relative_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_index_file_content(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git index read task failed: {e}"))?
}

#[tauri::command]
async fn list_git_log(root_path: String, limit: Option<usize>) -> Result<Vec<GitCommitEntry>, String> {
    let lim = limit.unwrap_or(20);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_log(&root_path, lim)
    })
    .await
    .map_err(|e| format!("Git log task failed: {e}"))?
}

#[tauri::command]
async fn show_git_commit_diff(root_path: String, hash: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_show_commit_diff(&root_path, &hash)
    })
    .await
    .map_err(|e| format!("Git show diff task failed: {e}"))?
}

#[tauri::command]
async fn list_git_file_log(
    root_path: String,
    relative_path: String,
    limit: Option<usize>,
) -> Result<Vec<GitFileCommitEntry>, String> {
    let lim = limit.unwrap_or(20);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_file_log(&root_path, &relative_path, lim)
    })
    .await
    .map_err(|e| format!("Git file log task failed: {e}"))?
}

#[tauri::command]
async fn get_git_file_at_commit(
    root_path: String,
    hash: String,
    relative_path: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_show_file_at_commit(&root_path, &hash, &relative_path)
    })
    .await
    .map_err(|e| format!("Git file revision task failed: {e}"))?
}

#[tauri::command]
async fn list_git_branches(root_path: String) -> Result<Vec<GitBranchInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_list_branches(&root_path)
    })
    .await
    .map_err(|e| format!("Git branches task failed: {e}"))?
}

#[tauri::command]
async fn checkout_git_branch(
    root_path: String,
    branch_name: String,
    create: bool,
) -> Result<GitSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_checkout_branch(&root_path, &branch_name, create)
    })
    .await
    .map_err(|e| format!("Git checkout task failed: {e}"))?
}

#[tauri::command]
async fn discard_git_file(root_path: String, relative_path: String) -> Result<GitSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_discard_file(&root_path, &relative_path)
    })
    .await
    .map_err(|e| format!("Git discard task failed: {e}"))?
}

#[tauri::command]
async fn list_git_stashes(
    root_path: String,
    limit: Option<usize>,
) -> Result<Vec<GitStashEntry>, String> {
    let lim = limit.unwrap_or(20);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_list_stashes(&root_path, lim)
    })
    .await
    .map_err(|e| format!("Git stash list task failed: {e}"))?
}

#[tauri::command]
async fn push_git_stash(
    root_path: String,
    message: Option<String>,
    include_untracked: bool,
) -> Result<GitSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_stash_push(&root_path, message.as_deref(), include_untracked)
    })
    .await
    .map_err(|e| format!("Git stash push task failed: {e}"))?
}

#[tauri::command]
async fn apply_git_stash(
    root_path: String,
    stash_ref: String,
    pop: bool,
) -> Result<GitSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_stash_apply(&root_path, &stash_ref, pop)
    })
    .await
    .map_err(|e| format!("Git stash apply task failed: {e}"))?
}

#[tauri::command]
async fn drop_git_stash(root_path: String, stash_ref: String) -> Result<GitSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_stash_drop(&root_path, &stash_ref)
    })
    .await
    .map_err(|e| format!("Git stash drop task failed: {e}"))?
}

#[tauri::command]
async fn show_git_stash_diff(root_path: String, stash_ref: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_show_stash_diff(&root_path, &stash_ref)
    })
    .await
    .map_err(|e| format!("Git stash diff task failed: {e}"))?
}

#[tauri::command]
async fn list_git_worktrees(root_path: String) -> Result<Vec<GitWorktreeInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        Ok(git_ops::git_list_worktrees(&root_path))
    })
    .await
    .map_err(|e| format!("Git worktree list task failed: {e}"))?
}

#[tauri::command]
async fn create_git_worktree(
    root_path: String,
    branch_name: String,
) -> Result<GitWorktreeInfo, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        git_ops::git_create_worktree(&root_path, &branch_name)
    })
    .await
    .map_err(|e| format!("Git worktree create task failed: {e}"))?
}

#[tauri::command]
async fn remove_git_worktree(root_path: String, worktree_path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        assert_not_protected_credential_path(&worktree_path)?;
        git_ops::git_remove_worktree(&root_path, &worktree_path)
    })
    .await
    .map_err(|e| format!("Git worktree remove task failed: {e}"))?
}

#[tauri::command]
async fn ai_commit_message(
    provider_id: String,
    base_url: String,
    wire_format: String,
    model_id: String,
    diff_summary: String,
    zdr_enabled: Option<bool>,
) -> Result<String, String> {
    generate_ai_commit_message_with_zdr(
        &provider_id,
        &base_url,
        &wire_format,
        &model_id,
        &diff_summary,
        zdr_enabled.unwrap_or(true),
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn compact_agent_thread(
    state: State<'_, AppState>,
    provider_id: String,
    base_url: String,
    wire_format: String,
    model_id: String,
    transcript: String,
    thread_id: Option<String>,
    zdr_enabled: Option<bool>,
) -> Result<String, String> {
    let tid = thread_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let registered = tid.as_ref().map(|id| state.agent_runs.register_compaction(id));
    let (compact_token, cancel_rx) = match registered {
        Some((tok, rx)) => (Some(tok), Some(rx)),
        None => (None, None),
    };
    let res = compact_thread_history_cancellable_with_zdr(
        &provider_id,
        &base_url,
        &wire_format,
        &model_id,
        &transcript,
        cancel_rx,
        zdr_enabled.unwrap_or(true),
    )
    .await;
    if let (Some(id), Some(tok)) = (tid, compact_token) {
        state.agent_runs.clear_compaction(&id, tok);
    }
    res
}

#[tauri::command]
fn cancel_thread_compaction(state: State<'_, AppState>, thread_id: String) -> bool {
    state.agent_runs.cancel_compaction(thread_id.trim())
}

#[tauri::command]
async fn run_lyber_security_workflow(
    base_url: String,
    model_id: String,
    repo_summary: String,
    scope_focus: String,
) -> Result<serde_json::Value, String> {
    run_lyber_security_review(&base_url, &model_id, &repo_summary, &scope_focus).await
}

#[tauri::command]
async fn spawn_pty(
    app: AppHandle,
    state: State<'_, AppState>,
    req: PtySpawnRequest,
) -> Result<PtySessionInfo, String> {
    let pty = Arc::clone(&state.pty);
    tauri::async_runtime::spawn_blocking(move || {
        if !req.cwd.trim().is_empty() {
            assert_not_protected_credential_path(&req.cwd)?;
        }
        let app_out = app.clone();
        let app_exit = app;
        pty.spawn_with_exit(
            req,
            move |session_id, data| {
                let _ = app_out.emit("pty:output", PtyOutputPayload { session_id, data });
            },
            move |session_id, exit_code| {
                let _ = app_exit.emit("pty:exit", PtyExitPayload { session_id, exit_code });
            },
        )
    })
    .await
    .map_err(|e| format!("Spawn PTY task failed: {e}"))?
}

#[tauri::command]
async fn write_pty(state: State<'_, AppState>, session_id: String, data: String) -> Result<(), String> {
    let pty = Arc::clone(&state.pty);
    tauri::async_runtime::spawn_blocking(move || pty.write(&session_id, &data))
        .await
        .map_err(|e| format!("Write PTY task failed: {e}"))?
}

#[tauri::command]
async fn resize_pty(
    state: State<'_, AppState>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    let pty = Arc::clone(&state.pty);
    tauri::async_runtime::spawn_blocking(move || pty.resize(&session_id, cols, rows))
        .await
        .map_err(|e| format!("Resize PTY task failed: {e}"))?
}

#[tauri::command]
async fn read_pty_buffer(
    state: State<'_, AppState>,
    session_id: String,
    max_chars: Option<usize>,
) -> Result<String, String> {
    let pty = Arc::clone(&state.pty);
    let cap = max_chars.unwrap_or(6000);
    tauri::async_runtime::spawn_blocking(move || pty.read_recent_output(&session_id, cap))
        .await
        .map_err(|e| format!("Read PTY buffer task failed: {e}"))?
}

#[tauri::command]
async fn clear_pty_buffer(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    let pty = Arc::clone(&state.pty);
    tauri::async_runtime::spawn_blocking(move || pty.clear_buffer(&session_id))
        .await
        .map_err(|e| format!("Clear PTY buffer task failed: {e}"))?
}

#[tauri::command]
async fn kill_pty(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    let pty = Arc::clone(&state.pty);
    tauri::async_runtime::spawn_blocking(move || pty.kill(&session_id))
        .await
        .map_err(|e| format!("Kill PTY task failed: {e}"))?
}

#[tauri::command]
async fn start_bg_process(
    state: State<'_, AppState>,
    req: BgProcessStartRequest,
    workspace_root: Option<String>,
) -> Result<BgProcessInfo, String> {
    let mgr = Arc::clone(&state.bg_processes);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&req.cwd)?;
        if let Some(ref ws) = workspace_root {
            if !ws.trim().is_empty() {
                assert_not_protected_credential_path(ws)?;
            }
        }
        let effective_root = workspace_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|ws| abliterated_agent::tools::effective_confining_root_for_read_path(ws, &req.cwd));
        mgr.start(req, effective_root.as_deref())
    })
    .await
    .map_err(|e| format!("Start background process task failed: {e}"))?
}

#[tauri::command]
async fn list_bg_processes(
    state: State<'_, AppState>,
    workspace_root: Option<String>,
    all_workspaces: Option<bool>,
) -> Result<Vec<BgProcessInfo>, String> {
    let mgr = Arc::clone(&state.bg_processes);
    tauri::async_runtime::spawn_blocking(move || {
        if all_workspaces.unwrap_or(false) {
            return mgr.list_for_workspace(None);
        }
        let extra_mounts: Vec<std::path::PathBuf> = workspace_root
            .as_deref()
            .map(|ws| {
                abliterated_agent::tools::list_mounted_workspace_folders(ws)
                    .into_iter()
                    .map(|m| m.path)
                    .collect()
            })
            .unwrap_or_default();
        mgr.list_for_workspace_and_mounts(workspace_root.as_deref(), &extra_mounts)
    })
    .await
    .map_err(|e| format!("List background processes task failed: {e}"))?
}

#[tauri::command]
async fn read_bg_process_logs(
    state: State<'_, AppState>,
    process_id: String,
    tail_lines: Option<usize>,
    grep: Option<String>,
) -> Result<BgProcessLogPayload, String> {
    let mgr = Arc::clone(&state.bg_processes);
    tauri::async_runtime::spawn_blocking(move || {
        mgr.read_logs(&process_id, tail_lines, grep.as_deref())
    })
    .await
    .map_err(|e| format!("Read background process logs task failed: {e}"))?
}

#[tauri::command]
async fn write_bg_process_stdin(
    state: State<'_, AppState>,
    process_id: String,
    input: String,
) -> Result<(), String> {
    let mgr = Arc::clone(&state.bg_processes);
    tauri::async_runtime::spawn_blocking(move || mgr.write_stdin(&process_id, &input))
        .await
        .map_err(|e| format!("Write background process stdin task failed: {e}"))?
}

#[tauri::command]
async fn stop_bg_process(
    state: State<'_, AppState>,
    process_id: String,
    force: Option<bool>,
) -> Result<BgProcessInfo, String> {
    let mgr = Arc::clone(&state.bg_processes);
    tauri::async_runtime::spawn_blocking(move || mgr.stop(&process_id, force.unwrap_or(false)))
        .await
        .map_err(|e| format!("Stop background process task failed: {e}"))?
}

#[tauri::command]
async fn prune_exited_bg_processes(state: State<'_, AppState>) -> Result<usize, String> {
    let mgr = Arc::clone(&state.bg_processes);
    tauri::async_runtime::spawn_blocking(move || mgr.prune_exited())
        .await
        .map_err(|e| format!("Prune background processes task failed: {e}"))?
}

#[tauri::command]
async fn list_workspace_agent_memories(
    workspace_root: String,
) -> Result<Vec<abliterated_agent::autonomous_tools::WorkspaceMemoryEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::list_workspace_memories(&workspace_root)
    })
    .await
    .map_err(|e| format!("List workspace memory task failed: {e}"))?
}

#[tauri::command]
async fn upsert_workspace_agent_memory(
    workspace_root: String,
    key: String,
    content: String,
) -> Result<abliterated_agent::autonomous_tools::WorkspaceMemoryEntry, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::upsert_workspace_memory(&workspace_root, &key, &content)
    })
    .await
    .map_err(|e| format!("Upsert workspace memory task failed: {e}"))?
}

#[tauri::command]
async fn delete_workspace_agent_memory(
    workspace_root: String,
    key: String,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::delete_workspace_memory(&workspace_root, &key)
    })
    .await
    .map_err(|e| format!("Delete workspace memory task failed: {e}"))?
}

#[tauri::command]
async fn get_sandbox_browser_status(
    state: State<'_, AppState>,
    workspace_root: Option<String>,
) -> Result<abliterated_agent::sandbox_browser_tools::SandboxBrowserStatus, String> {
    let proxy_addr = match workspace_root.as_deref() {
        Some(ws) if !ws.trim().is_empty() => state.proxy.running_bind_addr_for_workspace(ws),
        _ => state.proxy.running_bind_addr(),
    };
    Ok(
        abliterated_agent::sandbox_browser_tools::detect_sandbox_browser_status(
            workspace_root.as_deref(),
            proxy_addr,
        )
        .await,
    )
}

#[tauri::command]
async fn get_proxy_pool_status() -> Result<abliterated_security::proxy_pool::ProxyPoolSnapshot, String> {
    Ok(abliterated_security::proxy_pool::global_proxy_pool().snapshot())
}

#[tauri::command]
async fn import_proxy_pool_list(
    raw_text: String,
    replace: Option<bool>,
) -> Result<abliterated_security::proxy_pool::ProxyPoolSnapshot, String> {
    let do_replace = replace.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let (snap, _, _) = abliterated_security::proxy_pool::global_proxy_pool()
            .import_list(&raw_text, do_replace);
        snap
    })
    .await
    .map_err(|e| format!("Proxy pool import task failed: {e}"))
}

#[tauri::command]
async fn set_proxy_pool_strategy(
    strategy: String,
) -> Result<abliterated_security::proxy_pool::ProxyPoolSnapshot, String> {
    let parsed = abliterated_security::proxy_pool::ProxyRotationStrategy::parse(&strategy);
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_security::proxy_pool::global_proxy_pool().set_strategy(parsed)
    })
    .await
    .map_err(|e| format!("Proxy pool strategy task failed: {e}"))
}

#[tauri::command]
async fn probe_proxy_pool() -> Result<abliterated_security::proxy_pool::ProxyPoolSnapshot, String> {
    Ok(abliterated_security::proxy_pool::global_proxy_pool().probe_all().await)
}

#[tauri::command]
async fn set_proxy_pool_entry_enabled(
    id: String,
    enabled: bool,
) -> Result<abliterated_security::proxy_pool::ProxyPoolSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_security::proxy_pool::global_proxy_pool().set_entry_enabled(&id, enabled)
    })
    .await
    .map_err(|e| format!("Proxy pool toggle task failed: {e}"))
}

#[tauri::command]
async fn remove_proxy_pool_entry(
    id: String,
) -> Result<abliterated_security::proxy_pool::ProxyPoolSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_security::proxy_pool::global_proxy_pool().remove_entry(&id)
    })
    .await
    .map_err(|e| format!("Proxy pool remove task failed: {e}"))
}

#[tauri::command]
async fn clear_proxy_pool() -> Result<abliterated_security::proxy_pool::ProxyPoolSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_security::proxy_pool::global_proxy_pool().clear()
    })
    .await
    .map_err(|e| format!("Proxy pool clear task failed: {e}"))
}

#[tauri::command]
async fn read_dropped_image_data_url(file_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use base64::Engine;
        use std::io::Read;
        use std::path::{Component, Path};

        const MAX_DROPPED_IMAGE_BYTES: u64 = 6 * 1024 * 1024;
        let fp_trimmed = file_path.trim();
        if fp_trimmed.is_empty() || fp_trimmed.contains('\0') {
            return Err("Image path is required".into());
        }
        let raw_p = abliterated_platform::strip_non_root_trailing_separators(Path::new(fp_trimmed));
        if !raw_p.is_absolute() || raw_p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("Refusing non-absolute or traversal dropped image path".into());
        }
        let pre_meta = std::fs::symlink_metadata(&raw_p)
            .map_err(|e| format!("Image file not found: {e}"))?;
        if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
            return Err("Refusing symlink or non-regular image file".into());
        }
        let canon_file = std::fs::canonicalize(&raw_p)
            .map_err(|e| format!("Cannot resolve image file: {e}"))?;
        let norm_file = abliterated_platform::normalize_path_for_compare(&canon_file);
        if abliterated_platform::is_protected_credential_path(&norm_file) {
            return Err("Refusing protected credential path".into());
        }
        let ext = norm_file
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let mime = match ext.as_str() {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            "gif" => "image/gif",
            _ => return Err(format!("Unsupported raster image extension '.{ext}'")),
        };
        let mut open_opts = std::fs::OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = open_opts
            .open(&norm_file)
            .map_err(|e| format!("Failed opening image file: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed reading image metadata: {e}"))?;
        if !meta.is_file() {
            return Err("Refusing non-regular image file".into());
        }
        if meta.len() > MAX_DROPPED_IMAGE_BYTES {
            return Err("Dropped image exceeds 6 MiB safety cap".into());
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_DROPPED_IMAGE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("Failed reading image file: {e}"))?;
        if bytes.len() as u64 > MAX_DROPPED_IMAGE_BYTES {
            return Err("Dropped image exceeds 6 MiB safety cap".into());
        }
        let valid_magic = match mime {
            "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "image/jpeg" => bytes.len() >= 3 && &bytes[..3] == b"\xff\xd8\xff",
            "image/gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
            "image/webp" => bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
            _ => false,
        };
        if !valid_magic {
            return Err(format!("File contents do not match expected {mime} header"));
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok(format!("data:{mime};base64,{b64}"))
    })
    .await
    .map_err(|e| format!("Read dropped image task failed: {e}"))?
}

#[tauri::command]
async fn read_workspace_image_data_url(
    workspace_root: String,
    file_path: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use base64::Engine;
        use std::io::Read;
        use std::path::{Component, Path};

        const MAX_IMAGE_BYTES: u64 = 12 * 1024 * 1024;
        let ws_trimmed = workspace_root.trim();
        let fp_trimmed = file_path.trim();
        if ws_trimmed.is_empty() || fp_trimmed.is_empty() || fp_trimmed.contains('\0') {
            return Err("Workspace root and image path are required".into());
        }
        assert_not_protected_credential_path(ws_trimmed)?;
        let canon_root = std::fs::canonicalize(ws_trimmed)
            .map_err(|e| format!("Invalid workspace root: {e}"))?;
        let raw_p = abliterated_platform::strip_non_root_trailing_separators(Path::new(fp_trimmed));
        if raw_p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("Refusing path traversal ('..') when reading workspace image".into());
        }
        let candidate = if raw_p.is_absolute() {
            raw_p
        } else {
            canon_root.join(raw_p)
        };
        let pre_meta = std::fs::symlink_metadata(&candidate)
            .map_err(|e| format!("Image file not found: {e}"))?;
        if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
            return Err("Refusing symlink or non-regular image file".into());
        }
        let canon_file = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("Cannot resolve image file: {e}"))?;
        let norm_root = abliterated_platform::normalize_path_for_compare(&canon_root);
        let norm_file = abliterated_platform::normalize_path_for_compare(&canon_file);
        let in_primary = abliterated_platform::path_starts_with_platform(&norm_file, &norm_root);
        let in_mount = !in_primary
            && abliterated_agent::tools::list_mounted_workspace_folders(&workspace_root)
                .into_iter()
                .any(|m| {
                    let norm_m = abliterated_platform::normalize_path_for_compare(&m.path);
                    abliterated_platform::path_starts_with_platform(&norm_file, &norm_m)
                });
        if !in_primary && !in_mount {
            return Err("Refusing image outside active workspace".into());
        }
        if abliterated_platform::is_protected_credential_path(&norm_file) {
            return Err("Refusing protected credential path".into());
        }
        let ext = norm_file
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let mime = match ext.as_str() {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            "gif" => "image/gif",
            _ => return Err(format!("Unsupported raster image extension '.{ext}'")),
        };

        let mut open_opts = std::fs::OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = open_opts
            .open(&canon_file)
            .map_err(|e| format!("Failed opening image file: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed reading image metadata: {e}"))?;
        if !meta.is_file() {
            return Err("Target image is not a regular file".into());
        }
        if meta.len() > MAX_IMAGE_BYTES {
            return Err(format!(
                "Image exceeds 12 MiB preview limit ({} bytes)",
                meta.len()
            ));
        }
        let mut buf = Vec::with_capacity(meta.len().min(MAX_IMAGE_BYTES) as usize);
        file.take(MAX_IMAGE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading image bytes: {e}"))?;
        if buf.len() as u64 > MAX_IMAGE_BYTES {
            return Err("Image exceeds 12 MiB preview limit".into());
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(&buf);
        Ok(format!("data:{mime};base64,{encoded}"))
    })
    .await
    .map_err(|e| format!("Read workspace image task failed: {e}"))?
}

#[tauri::command]
async fn list_workspace_agent_blackboard(
    workspace_root: String,
    topic: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<abliterated_agent::autonomous_tools::BlackboardEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::list_workspace_blackboard(
            &workspace_root,
            topic.as_deref(),
            limit.unwrap_or(60),
        )
    })
    .await
    .map_err(|e| format!("List workspace blackboard task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn post_workspace_agent_blackboard(
    workspace_root: String,
    author_thread_id: String,
    author_label: String,
    topic: String,
    title: String,
    content: String,
    target_thread_id: Option<String>,
    file_refs: Option<Vec<String>>,
    severity: Option<String>,
) -> Result<abliterated_agent::autonomous_tools::BlackboardEntry, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::post_workspace_blackboard(
            &workspace_root,
            &author_thread_id,
            &author_label,
            &topic,
            &title,
            &content,
            target_thread_id.as_deref(),
            file_refs.unwrap_or_default(),
            severity.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("Post workspace blackboard task failed: {e}"))?
}

#[tauri::command]
async fn clear_workspace_agent_blackboard(workspace_root: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::clear_workspace_blackboard(&workspace_root)
    })
    .await
    .map_err(|e| format!("Clear workspace blackboard task failed: {e}"))?
}

#[tauri::command]
async fn delete_workspace_agent_blackboard_entry(
    workspace_root: String,
    entry_id: String,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::delete_workspace_blackboard_entry(&workspace_root, &entry_id)
    })
    .await
    .map_err(|e| format!("Delete workspace blackboard entry task failed: {e}"))?
}

#[tauri::command]
async fn prune_workspace_agent_blackboard_for_threads(
    workspace_root: String,
    thread_ids: Vec<String>,
) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::prune_workspace_blackboard_for_threads(
            &workspace_root,
            &thread_ids,
        )
    })
    .await
    .map_err(|e| format!("Prune workspace blackboard task failed: {e}"))?
}

#[tauri::command]
fn evaluate_scope_target(
    target: String,
    rules: Vec<ScopeRule>,
    mandatory_scope_attestation: Option<bool>,
) -> ScopeDecision {
    scope::evaluate_scope_with_policy(&target, &rules, mandatory_scope_attestation.unwrap_or(false))
}

#[tauri::command]
async fn discover_tools() -> Result<Vec<DetectedTool>, String> {
    tauri::async_runtime::spawn_blocking(tools::discover_local_tools)
        .await
        .map_err(|e| format!("Tool discovery task failed: {e}"))
}

#[tauri::command]
async fn run_decoder(operation: String, input: String) -> Result<DecodeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(web3_res) =
            abliterated_agent::web3_tools::run_web3_decoder_transform(&operation, &input)
        {
            return match web3_res {
                Ok(output) => DecodeResult {
                    operation,
                    output,
                    ok: true,
                    error: None,
                },
                Err(e) => DecodeResult {
                    operation,
                    output: String::new(),
                    ok: false,
                    error: Some(e),
                },
            };
        }
        decoder::run_transform(&operation, &input)
    })
    .await
    .map_err(|e| format!("Decoder task failed: {e}"))
}

#[tauri::command]
async fn send_http_repeater(
    mut req: RepeaterRequest,
    mandatory_scope_attestation: Option<bool>,
    follow_redirects: Option<bool>,
) -> RepeaterResponse {
    if let Some(mand) = mandatory_scope_attestation {
        req.mandatory_scope_attestation = mand;
        if mand {
            req.enforce_scope = true;
        }
    }
    repeater::send_repeater_request_with_redirects(req, true, follow_redirects.unwrap_or(false))
        .await
}

#[tauri::command]
async fn run_http_batch(
    mut req: BatchTestRequest,
    mandatory_scope_attestation: Option<bool>,
    max_rps: Option<u32>,
) -> Vec<BatchResultRow> {
    if let Some(mand) = mandatory_scope_attestation {
        req.mandatory_scope_attestation = mand;
        if mand {
            req.enforce_scope = true;
        }
    }
    repeater::run_repeater_batch_with_rps(req, max_rps).await
}

#[tauri::command]
async fn run_sast_scan(root_path: String, sub_path: Option<String>) -> Result<Vec<SastDiagnostic>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        sast::scan_workspace_sast_filtered(&root_path, sub_path.as_deref(), None, 150)
    })
    .await
    .map_err(|e| format!("SAST scan task failed: {e}"))?
}

#[tauri::command]
async fn run_web3_security_scan(
    root_path: String,
    sub_path: Option<String>,
    family: Option<String>,
    include_tests: Option<bool>,
) -> Result<Vec<serde_json::Value>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        abliterated_agent::web3_tools::scan_workspace_web3_diagnostics(
            &root_path,
            sub_path.as_deref(),
            family.as_deref().unwrap_or("all"),
            include_tests.unwrap_or(false),
            120,
        )
    })
    .await
    .map_err(|e| format!("Web3 security scan task failed: {e}"))?
}

#[tauri::command]
async fn append_sast_ignore_rule(root_path: String, entry: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        sast::append_sast_ignore_rule(&root_path, &entry)
    })
    .await
    .map_err(|e| format!("Append SAST ignore task failed: {e}"))?
}

#[tauri::command]
async fn filter_diagnostics_by_ignore(
    root_path: String,
    diagnostics: Vec<SastDiagnostic>,
) -> Result<Vec<SastDiagnostic>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        Ok(sast::filter_diagnostics_by_ignore(&root_path, diagnostics))
    })
    .await
    .map_err(|e| format!("Filter diagnostics task failed: {e}"))?
}

#[tauri::command]
async fn export_report(req: ExportReportRequest) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&req.output_path)?;
        report::export_engagement_report(&req)
    })
    .await
    .map_err(|e| format!("Export report task failed: {e}"))?
}

#[tauri::command]
async fn inventory_workspace_sbom(root_path: String) -> Result<WorkspaceSbomInventory, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        sbom::inventory_workspace_sbom(&root_path)
    })
    .await
    .map_err(|e| format!("SBOM inventory task failed: {e}"))?
}

#[tauri::command]
async fn export_workspace_sbom_cyclonedx(
    root_path: String,
    output_path: String,
) -> Result<SbomExportResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&root_path)?;
        assert_not_protected_credential_path(&output_path)?;
        sbom::export_workspace_sbom_cyclonedx(&root_path, &output_path)
    })
    .await
    .map_err(|e| format!("SBOM export task failed: {e}"))?
}

#[tauri::command]
async fn filter_httpql(records: Vec<HttpRecordSummary>, query: String) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        httpql::validate_httpql_syntax(&query)?;
        Ok(records
            .iter()
            .filter(|r| httpql::matches_httpql(r, &query))
            .map(|r| r.id.clone())
            .collect())
    })
    .await
    .map_err(|e| format!("HTTPQL filter task failed: {e}"))?
}

#[tauri::command]
fn clear_live_proxy_captures(workspace_root: String) {
    abliterated_security::proxy::clear_live_proxy_captures_for_workspace(&workspace_root);
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn start_local_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    host: String,
    port: u16,
    scope_rules: Vec<ScopeRule>,
    mitm_enabled: Option<bool>,
    allow_insecure_tls: Option<bool>,
    workspace_root: Option<String>,
    mandatory_scope_attestation: Option<bool>,
    seq: Option<u64>,
) -> Result<String, String> {
    if let Some(ws) = workspace_root.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        assert_not_protected_credential_path(ws)?;
        abliterated_security::proxy::set_active_proxy_workspace(Some(ws));
    }
    let effective_mand = mandatory_scope_attestation.unwrap_or_else(|| {
        state
            .agent_runs
            .effective_mandatory_scope_attestation_for(workspace_root.as_deref())
    });
    state.proxy.set_mandatory_scope_attestation(effective_mand);
    let applied = state
        .agent_runs
        .set_live_scope_rules_for(workspace_root.as_deref(), seq, Some(scope_rules.clone()));
    let effective_rules = if applied {
        scope_rules
    } else {
        state
            .agent_runs
            .effective_scope_rules_for(workspace_root.as_deref().unwrap_or(""), &scope_rules)
    };
    let app_cap = app.clone();
    let app_int = app.clone();
    let app_res = app.clone();
    state
        .proxy
        .start_with_options(
            host,
            port,
            effective_rules,
            mitm_enabled,
            allow_insecure_tls,
            move |rec| {
                let _ = app_cap.emit("proxy:captured", rec);
            },
            move |req| {
                let _ = app_int.emit("proxy:intercepted", req);
            },
            move |id| {
                let _ = app_res.emit("proxy:intercept_resolved", id);
            },
        )
        .await
}

#[tauri::command]
async fn stop_local_proxy(state: State<'_, AppState>) -> Result<(), String> {
    state.proxy.stop_async().await;
    Ok(())
}

#[tauri::command]
fn update_proxy_scope_rules(
    state: State<'_, AppState>,
    scope_rules: Vec<ScopeRule>,
    workspace_root: Option<String>,
    seq: Option<u64>,
) {
    // Atomically updates both AgentRunRegistry and attached ProxyManager under live_scope_rules lock
    let _ = state.agent_runs.set_live_scope_rules_for(
        workspace_root.as_deref(),
        seq,
        Some(scope_rules),
    );
}

#[tauri::command]
fn set_proxy_intercept(state: State<'_, AppState>, enabled: bool) {
    state.proxy.set_intercept_enabled(enabled);
}

#[tauri::command]
async fn set_proxy_mitm(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    let proxy = Arc::clone(&state.proxy);
    tauri::async_runtime::spawn_blocking(move || proxy.set_mitm_enabled(enabled))
        .await
        .map_err(|e| format!("Set proxy MITM task failed: {e}"))?
}

#[tauri::command]
fn set_proxy_allow_insecure_tls(state: State<'_, AppState>, enabled: bool) -> bool {
    // Pentest target TLS tolerance is strictly decoupled from LLM provider TLS verification!
    state.proxy.set_allow_insecure_upstream_tls(enabled);
    state.proxy.is_allow_insecure_upstream_tls()
}

#[tauri::command]
fn set_custom_provider_allow_insecure_tls(enabled: bool) -> bool {
    abliterated_agent::runtime::set_custom_provider_allow_insecure_tls(enabled);
    enabled
}

#[tauri::command]
fn set_active_proxy_workspace(workspace_root: Option<String>) -> Result<(), String> {
    if let Some(ref root) = workspace_root {
        let trimmed = root.trim();
        if !trimmed.is_empty() {
            assert_not_protected_credential_path(trimmed)?;
            abliterated_security::proxy::set_active_proxy_workspace(Some(trimmed));
            return Ok(());
        }
    }
    abliterated_security::proxy::set_active_proxy_workspace(None);
    Ok(())
}

#[tauri::command]
fn list_pending_intercepts(
    state: State<'_, AppState>,
) -> Vec<abliterated_security::proxy::InterceptedRequest> {
    state.proxy.list_pending_intercepts()
}

#[tauri::command]
fn cancel_http_batch() -> bool {
    repeater::cancel_repeater_batch();
    true
}

#[tauri::command]
async fn cancel_active_scanners() -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(scanner_runner::cancel_active_scanners)
        .await
        .map_err(|e| format!("Cancel active scanners task failed: {e}"))
}

#[tauri::command]
async fn export_local_ca_cert(dest_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&dest_path)?;
        ca::export_local_ca_cert_to(std::path::Path::new(&dest_path))
    })
    .await
    .map_err(|e| format!("Export Local CA cert task failed: {e}"))?
}

#[tauri::command]
fn resolve_proxy_intercept(
    state: State<'_, AppState>,
    id: String,
    resolution: InterceptResolution,
) -> bool {
    state.proxy.resolve_intercept(&id, resolution)
}

#[tauri::command]
fn drop_all_and_disable_intercept(state: State<'_, AppState>) {
    state.proxy.drop_all_and_disable_intercept();
}

#[tauri::command]
fn cleanup_thread_runtime_state(state: State<'_, AppState>, thread_ids: Vec<String>) {
    state.agent_runs.cleanup_thread_policies(&thread_ids);
    abliterated_agent::autonomous_tools::cleanup_thread_tool_state(&thread_ids);
}

#[tauri::command]
async fn launch_lab_browser(
    proxy_host: String,
    proxy_port: u16,
    start_url: Option<String>,
) -> Result<LabBrowserLaunchResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        browser::launch_lab_browser(&proxy_host, proxy_port, start_url.as_deref())
    })
    .await
    .map_err(|e| format!("Launch lab browser task failed: {e}"))
}

#[tauri::command]
async fn run_scanner_profile(req: ScannerRunRequest) -> ScannerRunResult {
    if let Err(err) = assert_not_protected_credential_path_async(req.workspace_root.clone()).await {
        return ScannerRunResult {
            ok: false,
            blocked_by_scope: true,
            tool_id: req.tool_id,
            command_preview: String::new(),
            duration_ms: 0,
            rows: Vec::new(),
            raw_summary: err.clone(),
            partial: false,
            error: Some(err),
        };
    }
    scanner_runner::run_structured_scanner(req).await
}

#[tauri::command]
async fn get_local_ca_status() -> Result<LocalCaStatus, String> {
    tauri::async_runtime::spawn_blocking(ca::get_local_ca_status)
        .await
        .map_err(|e| format!("Local CA status task failed: {e}"))
}

#[tauri::command]
async fn generate_local_ca(
    state: State<'_, AppState>,
    overwrite: bool,
) -> Result<LocalCaStatus, String> {
    let proxy = Arc::clone(&state.proxy);
    tauri::async_runtime::spawn_blocking(move || {
        let status = ca::generate_local_ca(overwrite)?;
        proxy.reload_ca_signer();
        Ok(status)
    })
    .await
    .map_err(|e| format!("Local CA generation task failed: {e}"))?
}

#[tauri::command]
async fn discover_mcp_server(
    state: State<'_, AppState>,
    cfg: McpServerConfig,
    workspace_root: Option<String>,
) -> Result<McpDiscoveryResult, String> {
    Ok(state
        .mcp
        .discover_tools_in_dir(cfg, workspace_root.as_deref())
        .await)
}

#[tauri::command]
fn list_mcp_servers(state: State<'_, AppState>) -> Vec<McpServerConfig> {
    state.mcp.list_servers()
}

#[tauri::command]
fn list_mcp_cached_tools(
    state: State<'_, AppState>,
) -> std::collections::HashMap<String, Vec<abliterated_agent::mcp::McpToolInfo>> {
    state.mcp.list_cached_tools()
}

#[tauri::command]
async fn set_mcp_server_enabled(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> Result<Vec<McpServerConfig>, String> {
    let mcp = Arc::clone(&state.mcp);
    tauri::async_runtime::spawn_blocking(move || mcp.set_server_enabled(&id, enabled))
        .await
        .map_err(|e| format!("Update MCP server task failed: {e}"))
}

#[tauri::command]
async fn remove_mcp_server(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mcp = Arc::clone(&state.mcp);
    tauri::async_runtime::spawn_blocking(move || mcp.remove_server(&id))
        .await
        .map_err(|e| format!("Remove MCP server task failed: {e}"))
}

// ---- M2 Agent Keychain & Live Streaming Commands ----

#[tauri::command]
async fn set_provider_api_key(
    provider_id: String,
    api_key: String,
) -> Result<ProviderKeyStatus, String> {
    tauri::async_runtime::spawn_blocking(move || secrets::set_provider_key(&provider_id, &api_key))
        .await
        .map_err(|e| format!("Save API key task failed: {e}"))?
}

#[tauri::command]
async fn list_provider_key_statuses() -> Result<Vec<ProviderKeyStatus>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        secrets::list_key_statuses(&[
            "lyber",
            "anthropic",
            "openai",
            "gemini",
            "deepseek",
            "openrouter",
            "ollama",
            "lmstudio",
            "custom",
        ])
    })
    .await
    .map_err(|e| format!("List key statuses task failed: {e}"))
}

#[tauri::command]
async fn import_lyber_local_env() -> Result<ProviderKeyStatus, String> {
    tauri::async_runtime::spawn_blocking(secrets::import_lyber_local_env)
        .await
        .map_err(|e| format!("Import Lyber env task failed: {e}"))?
}

#[tauri::command]
async fn get_lyber_account_status(
    base_url: Option<String>,
) -> Result<LyberAccountStatus, String> {
    lyber_auth::fetch_lyber_account_status(base_url.as_deref()).await
}

#[tauri::command]
async fn set_provider_custom_headers(
    provider_id: String,
    headers: Vec<ProviderCustomHeaderEntry>,
) -> Result<Vec<ProviderCustomHeaderSummary>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        secrets::set_provider_custom_headers(&provider_id, headers)
    })
    .await
    .map_err(|e| format!("Save custom headers task failed: {e}"))?
}

#[tauri::command]
async fn list_provider_custom_headers(
) -> Result<HashMap<String, Vec<ProviderCustomHeaderSummary>>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        secrets::list_provider_custom_header_summaries(&[
            "lyber",
            "anthropic",
            "openai",
            "gemini",
            "deepseek",
            "openrouter",
            "ollama",
            "lmstudio",
            "custom",
        ])
    })
    .await
    .map_err(|e| format!("List custom headers task failed: {e}"))
}

struct LyberSignInSlotGuard {
    slot: Arc<Mutex<Option<LyberSignInSlot>>>,
    seq: u64,
}

impl Drop for LyberSignInSlotGuard {
    fn drop(&mut self) {
        let mut guard = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        if guard.as_ref().is_some_and(|s| s.seq == self.seq) {
            *guard = None;
        }
    }
}

#[tauri::command]
async fn cancel_lyber_sign_in(state: State<'_, AppState>) -> Result<bool, String> {
    let mut guard = state
        .lyber_signin_cancel
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(slot) = guard.take() {
        let _ = slot.cancel_tx.send(true);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
async fn reopen_lyber_sign_in(state: State<'_, AppState>) -> Result<bool, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    enum ReopenAction {
        Open(String),
        StillStarting,
        Restart,
    }
    let action = {
        let guard = state
            .lyber_signin_cancel
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(slot) if slot.pairing_url.is_none() => ReopenAction::StillStarting,
            Some(slot) if slot.expires_at > now.saturating_add(15) => {
                ReopenAction::Open(slot.pairing_url.clone().unwrap_or_default())
            }
            _ => ReopenAction::Restart,
        }
    };
    match action {
        ReopenAction::StillStarting => Ok(true),
        ReopenAction::Restart => Ok(false),
        ReopenAction::Open(url) => {
            tokio::task::spawn_blocking(move || launch_system_url_sync(&url))
                .await
                .map_err(|e| format!("Re-open browser task failed: {e}"))??;
            Ok(true)
        }
    }
}

#[tauri::command]
async fn sign_in_with_lyber(
    state: State<'_, AppState>,
    base_url: Option<String>,
) -> Result<LyberSignInOutcome, String> {
    // Cancel any stale prior browser pairing attempt while keying the slot by a monotonic ID +
    // RAII guard so Attempt #1 exiting can NEVER clobber or drop Attempt #2's live cancel sender.
    let seq = state.lyber_signin_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    {
        let mut guard = state
            .lyber_signin_cancel
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(prev) = guard.replace(LyberSignInSlot {
            seq,
            cancel_tx,
            pairing_url: None,
            expires_at: 0,
        }) {
            let _ = prev.cancel_tx.send(true);
        }
    }
    let slot_arc = Arc::clone(&state.lyber_signin_cancel);
    let _slot_guard = LyberSignInSlotGuard {
        slot: Arc::clone(&slot_arc),
        seq,
    };

    lyber_auth::run_lyber_browser_pairing(
        move |pairing_url| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut still_active = false;
            {
                let mut guard = slot_arc.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(slot) = guard.as_mut() {
                    if slot.seq == seq {
                        slot.pairing_url = Some(pairing_url.clone());
                        slot.expires_at = now.saturating_add(300);
                        still_active = true;
                    }
                }
            }
            if !still_active {
                return Ok(());
            }
            launch_system_url_sync(&pairing_url)
        },
        cancel_rx,
        base_url.as_deref(),
    )
    .await
}

#[tauri::command]
async fn list_remote_provider_models(
    provider_id: String,
    base_url: String,
) -> Result<Vec<RemoteModelDescriptor>, String> {
    fetch_rich_provider_models(&provider_id, &base_url).await
}

#[tauri::command]
async fn run_provider_diag(req: ProviderDiagnosticRequest) -> ProviderDiagnosticResult {
    run_provider_diagnostic(req).await
}

#[tauri::command]
async fn plan_agent_swarm(
    state: State<'_, AppState>,
    req: SwarmPlanRequest,
) -> Result<SwarmPlanResponse, String> {
    // Register `run_id` BEFORE awaiting async path validation so immediate Stop clicks are never lost.
    let reg_id = req
        .run_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if let Some(ref rid) = reg_id {
        let cancel_rx = state.agent_runs.register(rid);
        if *cancel_rx.borrow() {
            state.agent_runs.unregister(rid);
            return Err("Swarm planning cancelled".to_string());
        }
        if !req.workspace_root.trim().is_empty() {
            if let Err(e) = assert_not_protected_credential_path_async(req.workspace_root.clone()).await {
                state.agent_runs.unregister(rid);
                return Err(e);
            }
        }
        let res = abliterated_agent::swarm::plan_swarm_lanes_cancellable(req, cancel_rx).await;
        state.agent_runs.unregister(rid);
        res
    } else {
        if !req.workspace_root.trim().is_empty() {
            assert_not_protected_credential_path_async(req.workspace_root.clone()).await?;
        }
        plan_swarm_lanes(req).await
    }
}

#[tauri::command]
async fn start_agent_turn(
    app: AppHandle,
    state: State<'_, AppState>,
    mut req: AgentRunRequest,
) -> Result<String, String> {
    if !req.workspace_root.trim().is_empty() {
        assert_not_protected_credential_path_async(req.workspace_root.clone()).await?;
    }
    // SBX-H1: Always derive active_proxy_addr authoritatively from host ProxyManager scoped to this workspace
    req.active_proxy_addr = state
        .proxy
        .running_bind_addr_for_workspace(&req.workspace_root);
    let registry = Arc::clone(&state.agent_runs);
    let db = state.db_arc();
    let mcp = Some(Arc::clone(&state.mcp));
    let run_id = match req.run_id.as_deref().map(str::trim) {
        Some(cid)
            if (8..=128).contains(&cid.len())
                && cid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            cid.to_string()
        }
        _ => uuid::Uuid::new_v4().to_string(),
    };
    let cancel_rx = registry.try_register(&run_id)?;
    let run_id_for_task = run_id.clone();
    // Acquire thread steering-inbox ownership & seed live policy/orchestration/tools
    // synchronously BEFORE returning run_id so immediate UI toggles/steering never race startup.
    let pre_steer_guard = registry.begin_thread_run_guard(&req.thread_id);
    registry.seed_run_thread_state(&run_id, &req);

    let thread_id_for_guard = req.thread_id.clone();
    tauri::async_runtime::spawn(async move {
        struct RunTurnFinishGuard {
            app: tauri::AppHandle,
            registry: Arc<abliterated_agent::runtime::AgentRunRegistry>,
            run_id: String,
            thread_id: String,
            completed: bool,
        }
        impl Drop for RunTurnFinishGuard {
            fn drop(&mut self) {
                self.registry.unregister(&self.run_id);
                if !self.completed {
                    let _ = self.app.emit(
                        "agent:event",
                        abliterated_agent::runtime::AgentStreamEvent::Error {
                            run_id: self.run_id.clone(),
                            thread_id: self.thread_id.clone(),
                            message_id: String::new(),
                            message: "Agent turn terminated unexpectedly; stream state recovered.".to_string(),
                        },
                    );
                }
            }
        }

        let _pre_steer_guard = pre_steer_guard;
        let mut finish_guard = RunTurnFinishGuard {
            app: app.clone(),
            registry: Arc::clone(&registry),
            run_id: run_id_for_task.clone(),
            thread_id: thread_id_for_guard,
            completed: false,
        };
        let app_handle = app.clone();
        let reg_for_run = Arc::clone(&registry);
        run_agent_turn(
            run_id_for_task.clone(),
            req,
            cancel_rx,
            reg_for_run,
            db,
            mcp,
            move |ev| {
                let _ = app_handle.emit("agent:event", ev);
            },
        )
        .await;
        finish_guard.completed = true;
    });

    Ok(run_id)
}

#[tauri::command]
fn cancel_agent_turn(state: State<'_, AppState>, run_id: String) -> bool {
    state.agent_runs.cancel(&run_id)
}

#[tauri::command]
fn resolve_tool_approval(
    state: State<'_, AppState>,
    approval_id: String,
    approved: bool,
    feedback: Option<String>,
    always_allow_tool: Option<bool>,
) -> Vec<String> {
    state.agent_runs.resolve_approval_with_options_ids(
        &approval_id,
        approved,
        feedback,
        always_allow_tool.unwrap_or(false),
    )
}

#[tauri::command]
fn get_tool_call_output(state: State<'_, AppState>, tool_call_id: String) -> Option<String> {
    state.agent_runs.get_tool_output(&tool_call_id)
}

#[tauri::command]
fn set_thread_live_policy(
    state: State<'_, AppState>,
    thread_id: String,
    policy: String,
) -> Vec<String> {
    state
        .agent_runs
        .set_thread_policy_resolved_ids(&thread_id, &policy)
}

#[tauri::command]
fn set_thread_live_orchestration(
    state: State<'_, AppState>,
    thread_id: String,
    orchestration_mode: String,
) {
    state
        .agent_runs
        .set_thread_orchestration(&thread_id, &orchestration_mode);
}

#[tauri::command]
fn update_live_runtime_safety(state: State<'_, AppState>, cfg: LiveRuntimeSafetyConfig) {
    if let Some(mand) = cfg.mandatory_scope_attestation {
        state.proxy.set_mandatory_scope_attestation(mand);
    }
    state.agent_runs.set_live_runtime_safety(cfg);
}

#[tauri::command]
fn update_thread_live_tools(
    state: State<'_, AppState>,
    thread_id: String,
    enabled_tools: EnabledTools,
    active_mcp_servers: Option<Vec<String>>,
) {
    state
        .agent_runs
        .set_thread_live_tools(&thread_id, enabled_tools, active_mcp_servers);
}

#[tauri::command]
fn steer_agent_run(
    state: State<'_, AppState>,
    thread_id: String,
    message: String,
) -> Result<usize, String> {
    state.agent_runs.push_steering_note(&thread_id, &message)
}

#[tauri::command]
async fn sync_peer_stream_directory(
    workspace_root: String,
    streams: Vec<abliterated_agent::autonomous_tools::PeerStreamDescriptor>,
    sync_seq: Option<u64>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        abliterated_agent::autonomous_tools::sync_peer_stream_directory_with_seq(
            &workspace_root,
            streams,
            sync_seq.unwrap_or(0),
        );
        Ok(())
    })
    .await
    .map_err(|e| format!("Sync peer stream directory task failed: {e}"))?
}

#[tauri::command]
fn confirm_app_quit(app: AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        save_main_window_state(&win.as_ref().window());
    }
    ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
    app.exit(0);
}

#[tauri::command]
fn set_quit_guard_ready(ready: bool) {
    QUIT_GUARD_READY.store(ready, Ordering::SeqCst);
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn sync_native_menu_state(
    state: State<'_, AppState>,
    shell_mode: String,
    zen_mode: bool,
    theme: String,
    approval_policy: String,
    left_open: Option<bool>,
    bottom_open: Option<bool>,
    right_open: Option<bool>,
    proxy_running: Option<bool>,
) {
    let guard = match state.native_menu_checks.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let set_check = |id: &str, checked: bool| {
        if let Some(item) = guard.get(id) {
            let _ = item.set_checked(checked);
        }
    };
    set_check("mode:ide", shell_mode != "harness");
    set_check("mode:harness", shell_mode == "harness");
    set_check("toggle-zen", zen_mode);
    if let Some(v) = left_open {
        set_check("toggle-left", v);
    }
    if let Some(v) = bottom_open {
        set_check("toggle-bottom", v);
    }
    if let Some(v) = right_open {
        set_check("toggle-right", v);
    }
    if let Some(v) = proxy_running {
        set_check("sec:toggle-proxy", v);
    }
    for t in [
        "carbon-obsidian",
        "carbon-polar",
        "carbon-oled",
        "lyber-obsidian",
        "lyber-oled",
    ] {
        set_check(&format!("theme:{t}"), theme == t);
    }
    set_check(
        "agent:policy-full-auto",
        approval_policy == "full-auto",
    );
    set_check(
        "agent:policy-semi-auto",
        approval_policy == "auto-edits",
    );
    set_check("agent:policy-ask", approval_policy == "ask");
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn send_peer_stream_message(
    workspace_root: String,
    from_thread_id: String,
    from_label: String,
    target_thread_id: String,
    topic: String,
    title: String,
    content: String,
    file_refs: Option<Vec<String>>,
    target_thread_ids: Option<Vec<String>>,
) -> Result<abliterated_agent::autonomous_tools::PeerDeliveryOutcome, String> {
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        abliterated_agent::autonomous_tools::deliver_peer_message(
            &workspace_root,
            &from_thread_id,
            &from_label,
            &target_thread_id,
            &topic,
            &title,
            &content,
            file_refs.unwrap_or_default(),
            None,
            0,
            true,
            target_thread_ids.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("Send peer stream message task failed: {e}"))?
}

// ---- Phase 3 SQLite Persistence & Checkpoint Commands ----

#[tauri::command]
async fn save_workspace_snapshot(
    state: State<'_, AppState>,
    snap: WorkspaceSnapshot,
) -> Result<(), String> {
    let Some(db) = state.db_arc() else {
        return Err("SQLite database unavailable".into());
    };
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&snap.workspace_root)?;
        db.save_workspace_snapshot(&snap)
    })
    .await
    .map_err(|e| format!("Save workspace task failed: {e}"))?
}

#[tauri::command]
async fn load_workspace_snapshot(
    state: State<'_, AppState>,
    workspace_root: String,
) -> Result<Option<WorkspaceSnapshot>, String> {
    let Some(db) = state.db_arc() else {
        return Err("SQLite database unavailable".into());
    };
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        db.load_workspace_snapshot(&workspace_root)
    })
    .await
    .map_err(|e| format!("Load workspace task failed: {e}"))?
}

#[tauri::command]
async fn list_workspace_snapshots(
    state: State<'_, AppState>,
) -> Result<Vec<WorkspaceSessionSummary>, String> {
    let Some(db) = state.db_arc() else {
        return Ok(Vec::new());
    };
    tauri::async_runtime::spawn_blocking(move || db.list_workspace_snapshots())
        .await
        .map_err(|e| format!("List snapshots task failed: {e}"))?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceDirCheck {
    exists: bool,
    canonical_path: Option<String>,
}

#[tauri::command]
async fn check_workspace_dir(path: String) -> WorkspaceDirCheck {
    tauri::async_runtime::spawn_blocking(move || {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return WorkspaceDirCheck {
                exists: false,
                canonical_path: None,
            };
        }
        let p = std::path::Path::new(trimmed);
        if !p.is_dir() {
            return WorkspaceDirCheck {
                exists: false,
                canonical_path: None,
            };
        }
        let canonical = std::fs::canonicalize(p)
            .ok()
            .map(|c| {
                abliterated_platform::strip_non_root_trailing_separators(
                    &abliterated_platform::normalize_path_for_compare(&c),
                )
                .to_string_lossy()
                .to_string()
            });
        WorkspaceDirCheck {
            exists: true,
            canonical_path: canonical,
        }
    })
    .await
    .unwrap_or(WorkspaceDirCheck {
        exists: false,
        canonical_path: None,
    })
}

#[tauri::command]
async fn list_mounted_folders(workspace_root: String) -> Result<Vec<serde_json::Value>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let list = abliterated_agent::tools::list_mounted_workspace_folders(&workspace_root);
        Ok(list
            .into_iter()
            .map(|m| {
                serde_json::json!({
                    "path": m.path.to_string_lossy().to_string(),
                    "writable": m.writable,
                    "mode": if m.writable { "read_write" } else { "read_only" }
                })
            })
            .collect())
    })
    .await
    .map_err(|e| format!("List mounted folders task failed: {e}"))?
}

#[tauri::command]
async fn mount_workspace_folder_ui(
    app: AppHandle,
    state: State<'_, AppState>,
    workspace_root: String,
    folder_path: String,
    writable: Option<bool>,
) -> Result<serde_json::Value, String> {
    let watcher = Arc::clone(&state.watcher);
    let wr = writable.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let mounted =
            abliterated_agent::tools::mount_workspace_folder(&workspace_root, &folder_path, wr)?;
        let all_mounts: Vec<std::path::PathBuf> =
            abliterated_agent::tools::list_mounted_workspace_folders(&workspace_root)
                .into_iter()
                .map(|m| m.path)
                .collect();
        let _ = watcher.refresh_mounts(&workspace_root, &all_mounts, move |ev| {
            let _ = app.emit("fs:changed", ev);
        });
        Ok(serde_json::json!({
            "path": mounted.path.to_string_lossy().to_string(),
            "writable": mounted.writable,
            "mode": if mounted.writable { "read_write" } else { "read_only" }
        }))
    })
    .await
    .map_err(|e| format!("Mount folder task failed: {e}"))?
}

#[tauri::command]
async fn list_role_sessions(
    workspace_root: String,
    thread_id: Option<String>,
) -> Result<Vec<abliterated_agent::tools::RoleSessionSummary>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::tools::list_role_sessions_for_workspace(
            &workspace_root,
            thread_id.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("List role sessions task failed: {e}"))
}

#[tauri::command]
async fn delete_role_session(
    workspace_root: String,
    thread_id: Option<String>,
    role_name: Option<String>,
    origin: Option<String>,
) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::tools::delete_role_session_for_workspace(
            &workspace_root,
            thread_id.as_deref(),
            role_name.as_deref(),
            origin.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("Delete role session task failed: {e}"))
}

#[tauri::command]
async fn get_role_session_headers(
    workspace_root: String,
    thread_id: Option<String>,
    role_name: String,
    target_url: String,
) -> Result<Vec<(String, String)>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::tools::get_role_session_repeater_headers(
            &workspace_root,
            thread_id.as_deref(),
            &role_name,
            &target_url,
        )
    })
    .await
    .map_err(|e| format!("Get role session headers task failed: {e}"))?
}

#[tauri::command]
fn list_lab_browser_sessions() -> Vec<abliterated_security::browser::LabBrowserSession> {
    abliterated_security::browser::list_lab_browser_sessions()
}

#[tauri::command]
async fn kill_lab_browser_sessions(pid: Option<u32>) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_security::browser::kill_lab_browser_sessions(pid)
    })
    .await
    .map_err(|e| format!("Kill browser session task failed: {e}"))
}

#[tauri::command]
async fn reset_lab_browser_profile(workspace_root: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_security::browser::reset_lab_browser_profile(workspace_root.as_deref())
    })
    .await
    .map_err(|e| format!("Reset browser profile task failed: {e}"))?
}

#[tauri::command]
async fn unmount_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    workspace_root: String,
    folder_path: Option<String>,
) -> Result<usize, String> {
    let watcher = Arc::clone(&state.watcher);
    tauri::async_runtime::spawn_blocking(move || {
        let removed =
            abliterated_agent::tools::unmount_workspace_folder(&workspace_root, folder_path.as_deref())?;
        // Re-bind OS workspace watcher immediately so removed mount descriptors do not leak
        let remaining_mounts: Vec<std::path::PathBuf> =
            abliterated_agent::tools::list_mounted_workspace_folders(&workspace_root)
                .into_iter()
                .map(|m| m.path)
                .collect();
        let _ = watcher.refresh_mounts(&workspace_root, &remaining_mounts, move |ev| {
            let _ = app.emit("fs:changed", ev);
        });
        Ok(removed)
    })
    .await
    .map_err(|e| format!("Unmount folder task failed: {e}"))?
}

#[tauri::command]
async fn load_workspace_dag(workspace_root: String) -> Result<Vec<serde_json::Value>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        abliterated_agent::autonomous_tools::load_workspace_dag_nodes(&workspace_root)
    })
    .await
    .map_err(|e| format!("Load workspace DAG task failed: {e}"))?
}

#[tauri::command]
async fn sync_workspace_dag(
    workspace_root: String,
    nodes_json: String,
    sync_seq: Option<u64>,
) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || match sync_seq {
        Some(seq) => abliterated_agent::autonomous_tools::sync_workspace_dag_nodes_with_seq(
            &workspace_root,
            &nodes_json,
            seq,
        ),
        None => abliterated_agent::autonomous_tools::sync_workspace_dag_nodes(
            &workspace_root,
            &nodes_json,
        ),
    })
    .await
    .map_err(|e| format!("Sync workspace DAG task failed: {e}"))?
}

fn teardown_workspace_runtime_resources(
    workspace_root: &str,
    thread_ids: &[String],
    bg: &BgProcessManager,
    pty: &PtyManager,
    mcp: &McpRegistry,
    agent_runs: &AgentRunRegistry,
) {
    let mounted_paths: Vec<String> =
        abliterated_agent::tools::list_mounted_workspace_folders(workspace_root)
            .into_iter()
            .map(|m| m.path.to_string_lossy().to_string())
            .collect();
    bg.stop_for_workspace_and_mounts(workspace_root, &mounted_paths);
    pty.kill_for_workspace(workspace_root, &mounted_paths);
    mcp.evict_workspace_sessions(workspace_root);
    agent_runs.clear_workspace_runtime_state(workspace_root);
    if !thread_ids.is_empty() {
        agent_runs.cleanup_thread_policies(thread_ids);
    }
    abliterated_security::proxy::clear_live_proxy_captures_for_workspace(workspace_root);
    abliterated_agent::tools::clear_mounted_workspace_folders(workspace_root);
    abliterated_agent::tools::clear_workspace_http_sessions(workspace_root);
    abliterated_agent::autonomous_tools::cleanup_workspace_disk_artifacts(workspace_root);
}

#[tauri::command]
async fn delete_workspace_snapshot(
    state: State<'_, AppState>,
    workspace_root: String,
) -> Result<bool, String> {
    let bg = Arc::clone(&state.bg_processes);
    let pty = Arc::clone(&state.pty);
    let mcp = Arc::clone(&state.mcp);
    let agent_runs = Arc::clone(&state.agent_runs);
    let Some(db) = state.db_arc() else {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            teardown_workspace_runtime_resources(&workspace_root, &[], &bg, &pty, &mcp, &agent_runs);
        })
        .await;
        return Ok(false);
    };
    tauri::async_runtime::spawn_blocking(move || {
        let thread_ids = db.extract_workspace_thread_ids(&workspace_root);
        let deleted = db.delete_workspace_snapshot(&workspace_root)?;
        teardown_workspace_runtime_resources(
            &workspace_root,
            &thread_ids,
            &bg,
            &pty,
            &mcp,
            &agent_runs,
        );
        Ok(deleted)
    })
    .await
    .map_err(|e| format!("Delete snapshot task failed: {e}"))?
}

#[tauri::command]
async fn export_workspace_bundle(
    state: State<'_, AppState>,
    workspace_root: String,
) -> Result<String, String> {
    let Some(db) = state.db_arc() else {
        return Err("Local SQLite database unavailable".into());
    };
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&workspace_root)?;
        let bb = abliterated_agent::autonomous_tools::export_workspace_blackboard_json(&workspace_root);
        let mem = abliterated_agent::autonomous_tools::export_workspace_memories_json(&workspace_root);
        db.export_workspace_bundle_with_sidecars(&workspace_root, bb, mem)
    })
    .await
    .map_err(|e| format!("Export bundle task failed: {e}"))?
}

#[tauri::command]
async fn import_workspace_bundle(
    state: State<'_, AppState>,
    target_workspace_root: String,
    bundle_json: String,
) -> Result<WorkspaceSnapshot, String> {
    let Some(db) = state.db_arc() else {
        return Err("Local SQLite database unavailable".into());
    };
    let bg = Arc::clone(&state.bg_processes);
    let pty = Arc::clone(&state.pty);
    let mcp = Arc::clone(&state.mcp);
    let agent_runs = Arc::clone(&state.agent_runs);
    tauri::async_runtime::spawn_blocking(move || {
        assert_not_protected_credential_path(&target_workspace_root)?;
        let target_path = std::path::Path::new(target_workspace_root.trim());
        if !target_path.is_dir() {
            return Err("Target workspace directory does not exist on disk".into());
        }
        let prior_thread_ids = db.extract_workspace_thread_ids(&target_workspace_root);
        // Validate and commit the imported snapshot atomically FIRST; only tear down old workspace
        // processes/sidecar artifacts AFTER the import commits cleanly.
        let (snap, bb_sidecar, mem_sidecar) =
            db.import_workspace_bundle_with_sidecars(&target_workspace_root, &bundle_json)?;
        teardown_workspace_runtime_resources(
            &target_workspace_root,
            &prior_thread_ids,
            &bg,
            &pty,
            &mcp,
            &agent_runs,
        );
        if let Some(bb_raw) = bb_sidecar {
            abliterated_agent::autonomous_tools::import_workspace_blackboard_json(
                &target_workspace_root,
                &bb_raw,
            );
        }
        if let Some(mem_raw) = mem_sidecar {
            abliterated_agent::autonomous_tools::import_workspace_memories_json(
                &target_workspace_root,
                &mem_raw,
            );
        }
        let _ = abliterated_agent::autonomous_tools::sync_workspace_dag_nodes(
            &target_workspace_root,
            &snap.intent_nodes_json,
        );
        Ok(snap)
    })
    .await
    .map_err(|e| format!("Import bundle task failed: {e}"))?
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DatabaseHealthStatus {
    ok: bool,
    error: Option<String>,
}

#[tauri::command]
fn get_database_health(state: State<'_, AppState>) -> DatabaseHealthStatus {
    DatabaseHealthStatus {
        ok: state.db_arc().is_some(),
        error: state.db_boot_error.lock().ok().and_then(|g| g.clone()),
    }
}

#[tauri::command]
fn acknowledge_finding_deleted(
    state: State<'_, AppState>,
    workspace_root: String,
    finding_id: String,
) {
    if let Some(db) = state.db_arc() {
        db.acknowledge_finding_deleted(&workspace_root, &finding_id);
    }
}

#[tauri::command]
async fn relocate_workspace(
    state: State<'_, AppState>,
    old_root: String,
    new_root: String,
) -> Result<bool, String> {
    let Some(db) = state.db_arc() else {
        return Err("Local SQLite database unavailable".into());
    };
    let agent_runs = Arc::clone(&state.agent_runs);
    tauri::async_runtime::spawn_blocking(move || {
        let moved = db.relocate_workspace(&old_root, &new_root)?;
        abliterated_agent::autonomous_tools::relocate_workspace_disk_artifacts(&old_root, &new_root);
        abliterated_agent::tools::relocate_mounted_workspace_folders(&old_root, &new_root);
        abliterated_agent::tools::relocate_workspace_http_sessions(&old_root, &new_root);
        agent_runs.relocate_workspace_runtime_state(&old_root, &new_root);
        Ok(moved)
    })
    .await
    .map_err(|e| format!("Relocate workspace task failed: {e}"))?
}

#[tauri::command]
async fn backup_database(
    state: State<'_, AppState>,
    dest_path: String,
) -> Result<u64, String> {
    let Some(db) = state.db_arc() else {
        return Err("Local SQLite database unavailable".into());
    };
    tauri::async_runtime::spawn_blocking(move || db.backup_database_to(std::path::Path::new(&dest_path)))
        .await
        .map_err(|e| format!("Backup database task failed: {e}"))?
}

#[tauri::command]
async fn quarantine_and_reinit_database(state: State<'_, AppState>) -> Result<String, String> {
    let Ok(_recovery_guard) = state.db_recovery_lock.try_lock() else {
        return Err("Database recovery is already in progress.".into());
    };
    if let Some(db) = state.db_arc() {
        let res = tauri::async_runtime::spawn_blocking(move || db.quarantine_and_reinit())
            .await
            .map_err(|e| format!("Quarantine database task failed: {e}"))?;
        match res {
            Ok(q_path) => {
                if let Ok(mut err_g) = state.db_boot_error.lock() {
                    *err_g = None;
                }
                return Ok(q_path);
            }
            Err(err) => {
                // If quarantine/reinit failed after dropping the previous handle, clear `state.db`
                // and surface the error rather than leaving callers bound to an uninitialized handle.
                if let Ok(mut g) = state.db.write() {
                    *g = None;
                }
                if let Ok(mut err_g) = state.db_boot_error.lock() {
                    *err_g = Some(err.clone());
                }
                return Err(err);
            }
        }
    }
    let res = tauri::async_runtime::spawn_blocking(Database::quarantine_default_db_and_open)
        .await
        .map_err(|e| format!("Quarantine database task failed: {e}"))?;
    match res {
        Ok((fresh_db, q_path)) => {
            if let Ok(mut g) = state.db.write() {
                *g = Some(Arc::new(fresh_db));
            }
            if let Ok(mut err_g) = state.db_boot_error.lock() {
                *err_g = None;
            }
            Ok(q_path)
        }
        Err(err) => {
            if let Ok(mut err_g) = state.db_boot_error.lock() {
                *err_g = Some(err.clone());
            }
            Err(err)
        }
    }
}

#[tauri::command]
async fn save_editor_draft(
    state: State<'_, AppState>,
    workspace_root: String,
    file_path: String,
    content: String,
) -> Result<(), String> {
    let Some(db) = state.db_arc() else {
        return Ok(());
    };
    tauri::async_runtime::spawn_blocking(move || {
        db.save_editor_draft(&workspace_root, &file_path, &content)
    })
    .await
    .map_err(|e| format!("Save editor draft task failed: {e}"))?
}

#[tauri::command]
async fn list_editor_drafts(
    state: State<'_, AppState>,
    workspace_root: String,
) -> Result<Vec<abliterated_db::EditorDraftRecord>, String> {
    let Some(db) = state.db_arc() else {
        return Ok(Vec::new());
    };
    tauri::async_runtime::spawn_blocking(move || db.list_editor_drafts(&workspace_root))
        .await
        .map_err(|e| format!("List editor drafts task failed: {e}"))?
}

#[tauri::command]
async fn delete_editor_draft(
    state: State<'_, AppState>,
    workspace_root: String,
    file_path: Option<String>,
) -> Result<usize, String> {
    let Some(db) = state.db_arc() else {
        return Ok(0);
    };
    tauri::async_runtime::spawn_blocking(move || {
        db.delete_editor_draft(&workspace_root, file_path.as_deref())
    })
    .await
    .map_err(|e| format!("Delete editor draft task failed: {e}"))?
}

#[tauri::command]
async fn search_global_index(
    state: State<'_, AppState>,
    query: String,
    workspace_root: Option<String>,
    kind: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<GlobalSearchHit>, String> {
    let Some(db) = state.db_arc() else {
        return Ok(Vec::new());
    };
    let lim = limit.unwrap_or(40);
    tauri::async_runtime::spawn_blocking(move || {
        db.search_global_index(&query, workspace_root.as_deref(), kind.as_deref(), lim)
    })
    .await
    .map_err(|e| format!("Global FTS5 search task failed: {e}"))?
}

#[tauri::command]
async fn list_turn_checkpoints(
    state: State<'_, AppState>,
    workspace_root: String,
) -> Result<Vec<TurnCheckpointRecord>, String> {
    let Some(db) = state.db_arc() else {
        return Ok(Vec::new());
    };
    tauri::async_runtime::spawn_blocking(move || db.list_turn_checkpoints_for_workspace(&workspace_root))
        .await
        .map_err(|e| format!("List turn checkpoints task failed: {e}"))?
}

#[tauri::command]
async fn clear_turn_checkpoint(
    state: State<'_, AppState>,
    workspace_root: String,
    thread_id: String,
) -> Result<(), String> {
    let Some(db) = state.db_arc() else {
        return Ok(());
    };
    tauri::async_runtime::spawn_blocking(move || db.clear_turn_checkpoint(&workspace_root, &thread_id))
        .await
        .map_err(|e| format!("Clear turn checkpoint task failed: {e}"))?
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LiveRuntimeTelemetry {
    active_pty_count: usize,
    running_bg_count: usize,
    proxy_running: bool,
    proxy_bind_addr: Option<String>,
    pending_intercept_count: usize,
    mcp_server_count: usize,
    temp_cdp_dir_count: usize,
    temp_cdp_bytes: u64,
    browser_shots_bytes: u64,
}

fn dir_size_bounded(root: &std::path::Path, max_files: usize) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            seen += 1;
            if seen > max_files {
                return total;
            }
            let path = entry.path();
            // Use symlink_metadata (lstat) so symlinked files/dirs are never followed or traversed.
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    total
}

fn sweep_stale_cdp_temp_dirs(workspace_root: Option<&str>) -> (usize, u64) {
    let mut removed_dirs = 0usize;
    let mut reclaimed_bytes = 0u64;
    let tmp = std::env::temp_dir();
    if let Ok(rd) = std::fs::read_dir(&tmp) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("ablit-cdp-") {
                continue;
            }
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            // Skip if Chromium currently holds SingletonLock or directory was touched in last 60s
            let lock = p.join("SingletonLock");
            if lock.exists() || lock.is_symlink() {
                continue;
            }
            if let Ok(modified) = meta.modified() {
                if modified.elapsed().map(|d| d.as_secs() < 60).unwrap_or(false) {
                    continue;
                }
            }
            let sz = dir_size_bounded(&p, 2000);
            if std::fs::remove_dir_all(&p).is_ok() {
                removed_dirs += 1;
                reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
            }
        }
    }
    if let Some(ws) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) {
        let ws_path = std::path::Path::new(ws);
        if !abliterated_platform::is_protected_credential_path(ws_path) {
            let ablit_dir = ws_path.join(".abliterated");
            let shots = ablit_dir.join("browser-shots");
            let ablit_safe = std::fs::symlink_metadata(&ablit_dir)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false);
            let shots_safe = ablit_safe
                && std::fs::symlink_metadata(&shots)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false);
            let confined = shots_safe
                && std::fs::canonicalize(ws_path)
                    .ok()
                    .zip(std::fs::canonicalize(&shots).ok())
                    .map(|(c_ws, c_shots)| c_shots.starts_with(&c_ws) && c_shots != c_ws)
                    .unwrap_or(false);
            if confined {
                if let Ok(rd) = std::fs::read_dir(&shots) {
                    for entry in rd.flatten() {
                        let ep = entry.path();
                        let Ok(em) = std::fs::symlink_metadata(&ep) else { continue };
                        if em.is_file() && !em.file_type().is_symlink() {
                            let sz = em.len();
                            if std::fs::remove_file(&ep).is_ok() {
                                removed_dirs += 1;
                                reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
                            }
                        }
                    }
                }
            }
        }
    }
    (removed_dirs, reclaimed_bytes)
}

#[tauri::command]
async fn get_live_runtime_telemetry(
    state: State<'_, AppState>,
    workspace_root: Option<String>,
) -> Result<LiveRuntimeTelemetry, String> {
    let pty = Arc::clone(&state.pty);
    let bg = Arc::clone(&state.bg_processes);
    let proxy = Arc::clone(&state.proxy);
    let mcp = Arc::clone(&state.mcp);
    tauri::async_runtime::spawn_blocking(move || {
        let active_pty_count = pty.active_session_count();
        let running_bg_count = bg
            .list()
            .map(|list| list.into_iter().filter(|p| p.status == "running").count())
            .unwrap_or(0);
        let proxy_bind_addr = proxy.running_bind_addr();
        let proxy_running = proxy_bind_addr.is_some();
        let pending_intercept_count = proxy.list_pending_intercepts().len();
        let mcp_server_count = mcp.list_servers().into_iter().filter(|s| s.enabled).count();
        let mut temp_cdp_dir_count = 0usize;
        let mut temp_cdp_bytes = 0u64;
        if let Ok(rd) = std::fs::read_dir(std::env::temp_dir()) {
            for entry in rd.flatten() {
                if entry.file_name().to_string_lossy().starts_with("ablit-cdp-") {
                    let p = entry.path();
                    if p.is_dir() && !p.is_symlink() {
                        temp_cdp_dir_count += 1;
                        temp_cdp_bytes = temp_cdp_bytes.saturating_add(dir_size_bounded(&p, 500));
                    }
                }
            }
        }
        let browser_shots_bytes = workspace_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|ws| {
                let shots = std::path::Path::new(ws).join(".abliterated").join("browser-shots");
                if shots.is_dir() && !shots.is_symlink() {
                    dir_size_bounded(&shots, 500)
                } else {
                    0
                }
            })
            .unwrap_or(0);
        Ok(LiveRuntimeTelemetry {
            active_pty_count,
            running_bg_count,
            proxy_running,
            proxy_bind_addr,
            pending_intercept_count,
            mcp_server_count,
            temp_cdp_dir_count,
            temp_cdp_bytes,
            browser_shots_bytes,
        })
    })
    .await
    .map_err(|e| format!("Live telemetry task failed: {e}"))?
}

#[tauri::command]
async fn sweep_temp_artifacts(workspace_root: Option<String>) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (removed, bytes) = sweep_stale_cdp_temp_dirs(workspace_root.as_deref());
        Ok(serde_json::json!({ "removedItems": removed, "reclaimedBytes": bytes }))
    })
    .await
    .map_err(|e| format!("Sweep temp artifacts task failed: {e}"))?
}

#[tauri::command]
async fn get_storage_stats(state: State<'_, AppState>) -> Result<StorageStats, String> {
    let Some(db) = state.db_arc() else {
        return Err("Local SQLite database unavailable".into());
    };
    tauri::async_runtime::spawn_blocking(move || db.storage_stats())
        .await
        .map_err(|e| format!("Storage stats task failed: {e}"))?
}

#[tauri::command]
async fn prune_checkpoints(
    state: State<'_, AppState>,
    keep_latest: Option<usize>,
    only_reverted: Option<bool>,
    workspace_root: Option<String>,
) -> Result<usize, String> {
    let Some(db) = state.db_arc() else {
        return Err("Local SQLite database unavailable".into());
    };
    let keep = keep_latest.unwrap_or(30);
    let only_rev = only_reverted.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        db.prune_checkpoints_for_workspace(keep, only_rev, workspace_root.as_deref())
    })
    .await
    .map_err(|e| format!("Prune checkpoints task failed: {e}"))?
}

#[tauri::command]
async fn compact_storage(state: State<'_, AppState>) -> Result<StorageStats, String> {
    let Some(db) = state.db_arc() else {
        return Err("Local SQLite database unavailable".into());
    };
    tauri::async_runtime::spawn_blocking(move || db.compact_storage())
        .await
        .map_err(|e| format!("Compact storage task failed: {e}"))?
}

#[tauri::command]
async fn list_checkpoints(
    state: State<'_, AppState>,
    limit: Option<usize>,
    workspace_root: Option<String>,
) -> Result<Vec<CheckpointRecord>, String> {
    let Some(db) = state.db_arc() else {
        return Ok(Vec::new());
    };
    let lim = limit.unwrap_or(40);
    tauri::async_runtime::spawn_blocking(move || {
        db.list_checkpoints_for_workspace(lim, workspace_root.as_deref())
    })
    .await
    .map_err(|e| format!("List checkpoints task failed: {e}"))?
}

#[tauri::command]
async fn delete_checkpoints_for_threads(
    state: State<'_, AppState>,
    thread_ids: Vec<String>,
) -> Result<usize, String> {
    let Some(db) = state.db_arc() else {
        return Ok(0);
    };
    tauri::async_runtime::spawn_blocking(move || db.delete_checkpoints_for_threads(&thread_ids))
        .await
        .map_err(|e| format!("Delete checkpoints task failed: {e}"))?
}

#[tauri::command]
async fn get_checkpoint(
    state: State<'_, AppState>,
    id: String,
    workspace_root: Option<String>,
) -> Result<Option<CheckpointRecord>, String> {
    let Some(db) = state.db_arc() else {
        return Ok(None);
    };
    let Some(ws_clean) = workspace_root
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return Err("Refusing unscoped checkpoint lookup without an active workspace root".into());
    };
    tauri::async_runtime::spawn_blocking(move || {
        let mounted: Vec<String> = abliterated_agent::tools::list_mounted_workspace_folders(&ws_clean)
            .into_iter()
            .map(|m| m.path.to_string_lossy().to_string())
            .collect();
        db.get_checkpoint_for_workspace(&id, Some(&ws_clean), &mounted)
    })
    .await
    .map_err(|e| format!("Get checkpoint task failed: {e}"))?
}

fn validate_checkpoint_revert_target(
    raw_file_path: &str,
    workspace_root: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    use std::path::{Component, Path, PathBuf};

    let trimmed = raw_file_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Invalid checkpoint file path".into());
    }
    let target_clean = abliterated_platform::strip_non_root_trailing_separators(Path::new(trimmed));
    if target_clean
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Refusing path traversal ('..') during checkpoint revert".into());
    }
    #[cfg(windows)]
    {
        if target_clean.components().any(|c| match c {
            Component::Normal(s) => s.to_string_lossy().contains(':'),
            _ => false,
        }) {
            return Err("Refusing Windows NTFS Alternate Data Stream (':') during checkpoint revert".into());
        }
    }
    let clean_str = target_clean.to_string_lossy().to_string();
    assert_not_protected_credential_path(&clean_str)?;

    let has_git_component = |p: &Path| {
        p.components().any(|c| match c {
            Component::Normal(s) => {
                let lower = s.to_string_lossy().to_ascii_lowercase();
                lower == ".git" || lower.starts_with(".git:")
            }
            _ => false,
        })
    };
    let touches_git = has_git_component(&target_clean)
        || match abliterated_platform::try_resolve_path_for_security_check(&target_clean) {
            Ok(resolved) => has_git_component(&resolved),
            Err(_) => true, // Fail closed on symlink loops or >40-hop chains
        };
    if touches_git {
        return Err("Refusing to revert checkpoint inside .git metadata".into());
    }

    let final_target = if let Some(ws_raw) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) {
        if ws_raw.contains('\0') {
            return Err("Invalid workspace root".into());
        }
        let ws_clean = abliterated_platform::strip_non_root_trailing_separators(Path::new(ws_raw));
        assert_not_protected_credential_path(&ws_clean.to_string_lossy())?;
        let canon_root = std::fs::canonicalize(&ws_clean)
            .map_err(|e| format!("Failed resolving workspace root for checkpoint revert: {e}"))?;
        assert_not_protected_credential_path(&canon_root.to_string_lossy())?;

        let norm_target = abliterated_platform::normalize_path_for_compare(&target_clean);
        let norm_canon_root = abliterated_platform::normalize_path_for_compare(&canon_root);
        let norm_raw_root = abliterated_platform::normalize_path_for_compare(&ws_clean);

        // Match primary workspace root first; otherwise allow writable mounted external folders
        // for the same workspace so reverting agent edits inside `read_write` mounts succeeds.
        let mut active_canon_root = canon_root.clone();
        let rel = if let Some(r) =
            abliterated_platform::strip_prefix_platform(&norm_target, &norm_canon_root)
                .or_else(|| abliterated_platform::strip_prefix_platform(&norm_target, &norm_raw_root))
        {
            r
        } else {
            let mut matched_mount: Option<(std::path::PathBuf, std::path::PathBuf)> = None;
            for m in abliterated_agent::tools::list_mounted_workspace_folders(ws_raw) {
                if !m.writable {
                    continue;
                }
                if let Ok(canon_m) = std::fs::canonicalize(&m.path) {
                    let norm_m = abliterated_platform::normalize_path_for_compare(&canon_m);
                    if let Some(r) = abliterated_platform::strip_prefix_platform(&norm_target, &norm_m) {
                        matched_mount = Some((canon_m, r));
                        break;
                    }
                }
            }
            if let Some((canon_m, r)) = matched_mount {
                assert_not_protected_credential_path(&canon_m.to_string_lossy())?;
                active_canon_root = canon_m;
                r
            } else {
                return Err("Refusing to revert checkpoint outside active workspace root".to_string());
            }
        };

        let mut parts: Vec<std::ffi::OsString> = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(s) => parts.push(s.to_os_string()),
                Component::CurDir => {}
                _ => {
                    return Err("Refusing invalid relative path component during checkpoint revert".into());
                }
            }
        }
        if parts.is_empty() {
            return Err("Refusing to revert checkpoint targeting workspace root directly".into());
        }

        // Walk every ancestor directory component inside the confining root and reject symlinks or non-dirs
        let mut cursor = active_canon_root.clone();
        for dir_part in &parts[..parts.len() - 1] {
            cursor.push(dir_part);
            match std::fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(
                            "Refusing to revert checkpoint through symlinked or non-directory ancestor"
                                .into(),
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!("Failed inspecting checkpoint ancestor directory: {e}"));
                }
            }
        }
        match std::fs::canonicalize(&cursor) {
            Ok(canon_parent) => {
                if !abliterated_platform::path_starts_with_platform(&canon_parent, &active_canon_root) {
                    return Err("Refusing to revert checkpoint outside active workspace root".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("Failed canonicalizing checkpoint ancestor directory: {e}"));
            }
        }
        let leaf = parts.last().expect("parts non-empty");
        cursor.push(leaf);
        cursor
    } else {
        if !target_clean.is_absolute() {
            return Err("Refusing relative target path during checkpoint revert without workspace root".into());
        }
        let resolved = abliterated_platform::try_resolve_path_for_security_check(&target_clean)
            .map_err(|e| format!("Refusing checkpoint revert on unsafe path: {e}"))?;
        assert_not_protected_credential_path(&resolved.to_string_lossy())?;
        if let Some(parent) = target_clean.parent() {
            let mut cursor = PathBuf::new();
            for comp in parent.components() {
                cursor.push(comp);
                if matches!(comp, Component::Prefix(_) | Component::RootDir) {
                    continue;
                }
                match std::fs::symlink_metadata(&cursor) {
                    Ok(meta) => {
                        let allowed_os_root_symlink = {
                            #[cfg(target_os = "macos")]
                            {
                                matches!(cursor.to_str(), Some("/tmp" | "/var"))
                            }
                            #[cfg(not(target_os = "macos"))]
                            {
                                false
                            }
                        };
                        if meta.file_type().is_symlink() {
                            if !allowed_os_root_symlink {
                                return Err(
                                    "Refusing to revert checkpoint through symlinked ancestor directory"
                                        .into(),
                                );
                            }
                        } else if !meta.is_dir() {
                            return Err(
                                "Refusing to revert checkpoint through non-directory ancestor"
                                    .into(),
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => {
                        return Err(format!(
                            "Failed inspecting checkpoint ancestor directory: {e}"
                        ));
                    }
                }
            }
        }
        PathBuf::from(&target_clean)
    };

    assert_not_protected_credential_path(&final_target.to_string_lossy())?;
    match std::fs::symlink_metadata(&final_target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("Refusing to revert checkpoint through a symlink".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("Failed inspecting checkpoint target path: {e}"));
        }
    }
    Ok(final_target)
}

fn execute_checkpoint_disk_revert(
    target: &std::path::Path,
    before_content: Option<&str>,
) -> Result<(), String> {
    let target_str = target.to_string_lossy().to_string();
    match before_content {
        Some(before) => fs_ops::write_file_text(&target_str, before).map_err(|e| e.to_string()),
        None => match std::fs::symlink_metadata(target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                Err("Refusing to revert checkpoint through a symlink".into())
            }
            Ok(meta) if meta.is_file() => std::fs::remove_file(target)
                .map_err(|e| format!("Failed to remove created file on revert: {e}")),
            Ok(_) => Err("Refusing to remove directory or non-regular file on checkpoint revert".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Failed inspecting file for checkpoint revert: {e}")),
        },
    }
}

fn check_checkpoint_external_modification(
    target: &std::path::Path,
    chk: &CheckpointRecord,
    expect_missing: bool,
) -> Result<(), String> {
    if expect_missing {
        return match std::fs::symlink_metadata(target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(format!(
                "EXTERNAL_MODIFICATION: '{}' exists on disk after checkpoint {} removed/moved it. Pass force=true to overwrite current changes.",
                chk.file_path, chk.id
            )),
            Err(e) => Err(format!(
                "EXTERNAL_MODIFICATION: cannot verify '{}' before revert ({e}). Pass force=true to overwrite.",
                chk.file_path
            )),
        };
    }
    let target_str = target.to_string_lossy().to_string();
    match fs_ops::read_file_text(&target_str) {
        Ok(cur) if cur == chk.after_content => Ok(()),
        Ok(_) => Err(format!(
            "EXTERNAL_MODIFICATION: '{}' has been modified on disk since checkpoint {} was recorded. Pass force=true to overwrite current changes.",
            chk.file_path, chk.id
        )),
        Err(e) => Err(format!(
            "EXTERNAL_MODIFICATION: '{}' changed or could not be verified on disk since checkpoint {} ({e}). Pass force=true to overwrite current changes.",
            chk.file_path, chk.id
        )),
    }
}

#[tauri::command]
async fn revert_checkpoint(
    state: State<'_, AppState>,
    id: String,
    workspace_root: Option<String>,
    force: Option<bool>,
) -> Result<CheckpointRecord, String> {
    let Some(db) = state.db_arc() else {
        return Err("SQLite database unavailable".into());
    };
    let Some(ws_clean) = workspace_root
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return Err("Refusing unscoped checkpoint revert without an active workspace root".into());
    };
    let force_overwrite = force.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let mounted: Vec<String> = abliterated_agent::tools::list_mounted_workspace_folders(&ws_clean)
            .into_iter()
            .map(|m| m.path.to_string_lossy().to_string())
            .collect();
        let Some(chk) = db.get_checkpoint_for_workspace(&id, Some(&ws_clean), &mounted)? else {
            return Err(format!("Checkpoint '{id}' not found"));
        };
        if chk.reverted {
            return Err("Checkpoint was already reverted".into());
        }
        let primary_target = validate_checkpoint_revert_target(&chk.file_path, Some(&ws_clean))?;

        // If this checkpoint belongs to an atomic `fs_move_file` pair, revert BOTH halves together
        // (restoring the source file BEFORE deleting/reverting the destination). NEVER fall through
        // to single-checkpoint revert if the linked partner is missing (would delete destination
        // without restoring the source!).
        if let Some(ref linked_id) = chk.linked_checkpoint_id {
            let Some(linked_chk) =
                db.get_checkpoint_for_workspace(linked_id, Some(&ws_clean), &mounted)?
            else {
                return Err(format!(
                    "Cannot safely revert move checkpoint '{id}': linked partner checkpoint '{linked_id}' is missing from history."
                ));
            };
            if linked_chk.reverted {
                return Err("Linked move checkpoint was already reverted".into());
            }
            let linked_target =
                validate_checkpoint_revert_target(&linked_chk.file_path, Some(&ws_clean))?;
            let is_move_src = |c: &CheckpointRecord, partner: &CheckpointRecord| -> bool {
                if c.tool_name == "fs_move_file_src" {
                    return true;
                }
                if partner.tool_name == "fs_move_file_src" {
                    return false;
                }
                // Legacy move pair fallback (both recorded as "fs_move_file")
                c.tool_name == "fs_move_file"
                    && c.after_content.is_empty()
                    && c.before_content.is_some()
                    && (partner.before_content.is_none() || !partner.after_content.is_empty())
            };
            let primary_is_src = is_move_src(&chk, &linked_chk);
            let linked_is_src = is_move_src(&linked_chk, &chk);
            let same_case_alias =
                abliterated_platform::paths_equal_platform(&primary_target, &linked_target);
            if !force_overwrite {
                if same_case_alias {
                    // On case-insensitive filesystems (macOS/Windows), case-only renames alias
                    // the exact same file; validate only the destination half's content.
                    let (dst_target, dst_chk) = if primary_is_src && !linked_is_src {
                        (&linked_target, &linked_chk)
                    } else {
                        (&primary_target, &chk)
                    };
                    check_checkpoint_external_modification(dst_target, dst_chk, false)?;
                } else {
                    check_checkpoint_external_modification(&primary_target, &chk, primary_is_src)?;
                    check_checkpoint_external_modification(&linked_target, &linked_chk, linked_is_src)?;
                }
            }
            if same_case_alias {
                let (src_chk_ref, src_target_ref, dst_chk_ref, dst_target_ref) =
                    if primary_is_src && !linked_is_src {
                        (&chk, &primary_target, &linked_chk, &linked_target)
                    } else {
                        (&linked_chk, &linked_target, &chk, &primary_target)
                    };
                if !db.claim_checkpoint_for_revert(&src_chk_ref.id)? {
                    return Err("Checkpoint was already reverted".into());
                }
                if !db.claim_checkpoint_for_revert(&dst_chk_ref.id)? {
                    let _ = db.unmark_checkpoint_reverted(&src_chk_ref.id);
                    return Err("Linked checkpoint was already reverted".into());
                }
                if src_target_ref != dst_target_ref {
                    if let Err(e) = std::fs::rename(dst_target_ref, src_target_ref) {
                        let _ = db.unmark_checkpoint_reverted(&src_chk_ref.id);
                        let _ = db.unmark_checkpoint_reverted(&dst_chk_ref.id);
                        return Err(format!("Failed reverting case-only rename: {e}"));
                    }
                }
                if let Err(err) = execute_checkpoint_disk_revert(
                    src_target_ref,
                    src_chk_ref.before_content.as_deref(),
                ) {
                    if src_target_ref != dst_target_ref {
                        let _ = std::fs::rename(src_target_ref, dst_target_ref);
                    }
                    let _ = db.unmark_checkpoint_reverted(&src_chk_ref.id);
                    let _ = db.unmark_checkpoint_reverted(&dst_chk_ref.id);
                    return Err(err);
                }
                let mut updated = chk;
                updated.reverted = true;
                return Ok(updated);
            }
            // Order so the file being restored (before_content.is_some()) executes FIRST,
            // before any destination deletion (before_content.is_none()).
            let (first_chk, first_target, second_chk, second_target) =
                if chk.before_content.is_some() || linked_chk.before_content.is_none() {
                    (&chk, &primary_target, &linked_chk, &linked_target)
                } else {
                    (&linked_chk, &linked_target, &chk, &primary_target)
                };

            if !db.claim_checkpoint_for_revert(&first_chk.id)? {
                return Err("Checkpoint was already reverted".into());
            }
            if !db.claim_checkpoint_for_revert(&second_chk.id)? {
                let _ = db.unmark_checkpoint_reverted(&first_chk.id);
                return Err("Linked checkpoint was already reverted".into());
            }

            // Snapshot first_target's exact pre-revert bytes (distinguishing NotFound from existing binary/non-UTF-8 files).
            let first_rollback_bytes: Option<Vec<u8>> = match std::fs::symlink_metadata(first_target) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        let _ = db.unmark_checkpoint_reverted(&first_chk.id);
                        let _ = db.unmark_checkpoint_reverted(&second_chk.id);
                        return Err("Refusing linked checkpoint revert on symlink or non-file target".into());
                    }
                    match std::fs::read(first_target) {
                        Ok(bytes) => Some(bytes),
                        Err(e) => {
                            let _ = db.unmark_checkpoint_reverted(&first_chk.id);
                            let _ = db.unmark_checkpoint_reverted(&second_chk.id);
                            return Err(format!("Failed reading pre-revert snapshot for rollback safety: {e}"));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    let _ = db.unmark_checkpoint_reverted(&first_chk.id);
                    let _ = db.unmark_checkpoint_reverted(&second_chk.id);
                    return Err(format!("Failed inspecting pre-revert target: {e}"));
                }
            };
            if let Err(err) =
                execute_checkpoint_disk_revert(first_target, first_chk.before_content.as_deref())
            {
                let _ = db.unmark_checkpoint_reverted(&first_chk.id);
                let _ = db.unmark_checkpoint_reverted(&second_chk.id);
                return Err(err);
            }
            if let Err(err) =
                execute_checkpoint_disk_revert(second_target, second_chk.before_content.as_deref())
            {
                match first_rollback_bytes {
                    Some(ref raw_bytes) => {
                        if let Some(parent) = first_target.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        let _ = std::fs::write(first_target, raw_bytes);
                    }
                    None => {
                        let _ = execute_checkpoint_disk_revert(first_target, None);
                    }
                }
                let _ = db.unmark_checkpoint_reverted(&first_chk.id);
                let _ = db.unmark_checkpoint_reverted(&second_chk.id);
                return Err(format!("Linked checkpoint revert failed: {err}"));
            }
            let mut updated = chk;
            updated.reverted = true;
            return Ok(updated);
        }

        if force_overwrite {
            // Non-destructive safety: record a pre-revert shadow snapshot when force-overwriting manual edits.
            // When reverting a newly-created file (`chk.before_content.is_none()`), the revert deletes the file,
            // so tag the shadow snapshot as `pre_revert_snapshot_delete` so both undo and redo stay symmetric.
            if let Ok(cur_disk) = fs_ops::read_file_text(&primary_target.to_string_lossy()) {
                if cur_disk != chk.after_content {
                    let shadow_tool = if chk.before_content.is_none() {
                        "pre_revert_snapshot_delete"
                    } else {
                        "pre_revert_snapshot"
                    };
                    let _ = db.record_checkpoint_in_workspace(
                        &chk.thread_id,
                        &ws_clean,
                        &chk.file_path,
                        shadow_tool,
                        Some(&cur_disk),
                        chk.before_content.as_deref().unwrap_or(""),
                    );
                }
            }
        } else {
            let expect_missing = chk.tool_name == "fs_delete_file"
                || chk.tool_name == "fs_move_file_src"
                || chk.tool_name == "pre_revert_snapshot_delete";
            check_checkpoint_external_modification(&primary_target, &chk, expect_missing)?;
        }

        // Atomically claim the revert in SQLite before mutating disk so concurrent callers cannot race
        if !db.claim_checkpoint_for_revert(&id)? {
            return Err("Checkpoint was already reverted".into());
        }

        let disk_res = execute_checkpoint_disk_revert(&primary_target, chk.before_content.as_deref());
        if let Err(err) = disk_res {
            let _ = db.unmark_checkpoint_reverted(&id);
            return Err(err);
        }
        let mut updated = chk;
        updated.reverted = true;
        Ok(updated)
    })
    .await
    .map_err(|e| format!("Revert checkpoint task failed: {e}"))?
}

/// Non-destructive Checkpoint Redo: reapplies a previously reverted checkpoint's `after_content`
/// (with symmetric CAS check against `before_content` unless `force=true`).
#[tauri::command]
async fn reapply_checkpoint(
    state: State<'_, AppState>,
    id: String,
    workspace_root: Option<String>,
    force: Option<bool>,
) -> Result<CheckpointRecord, String> {
    let Some(db) = state.db_arc() else {
        return Err("SQLite database unavailable".into());
    };
    let Some(ws_clean) = workspace_root
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return Err("Refusing unscoped checkpoint redo without an active workspace root".into());
    };
    let force_overwrite = force.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let mounted: Vec<String> = abliterated_agent::tools::list_mounted_workspace_folders(&ws_clean)
            .into_iter()
            .map(|m| m.path.to_string_lossy().to_string())
            .collect();
        let Some(chk) = db.get_checkpoint_for_workspace(&id, Some(&ws_clean), &mounted)? else {
            return Err(format!("Checkpoint '{id}' not found"));
        };
        if !chk.reverted {
            return Err("Checkpoint is not reverted (already active)".into());
        }
        if chk.linked_checkpoint_id.is_some() {
            return Err("Redo for linked move/rename checkpoints is not supported; re-run or edit manually.".into());
        }
        let primary_target =
            validate_checkpoint_revert_target(&chk.file_path, Some(&ws_clean))?;
        if !force_overwrite {
            let target_str = primary_target.to_string_lossy().to_string();
            match chk.before_content.as_deref() {
                Some(expected_before) => match fs_ops::read_file_text(&target_str) {
                    Ok(cur) if cur == expected_before => {}
                    _ => {
                        return Err(format!(
                            "EXTERNAL_MODIFICATION: '{}' changed since revert. Pass force=true to reapply.",
                            chk.file_path
                        ));
                    }
                },
                None => {
                    if primary_target.exists() {
                        return Err(format!(
                            "EXTERNAL_MODIFICATION: '{}' already exists on disk. Pass force=true to reapply.",
                            chk.file_path
                        ));
                    }
                }
            }
        }
        if !db.claim_checkpoint_for_reapply(&id)? {
            return Err("Checkpoint was already reapplied".into());
        }
        let is_delete = chk.tool_name == "fs_delete_file"
            || chk.tool_name == "pre_revert_snapshot_delete";
        let disk_res = if is_delete {
            execute_checkpoint_disk_revert(&primary_target, None)
        } else {
            execute_checkpoint_disk_revert(&primary_target, Some(&chk.after_content))
        };
        if let Err(err) = disk_res {
            let _ = db.mark_checkpoint_reverted(&id);
            return Err(err);
        }
        let mut updated = chk;
        updated.reverted = false;
        Ok(updated)
    })
    .await
    .map_err(|e| format!("Reapply checkpoint task failed: {e}"))?
}

#[cfg(target_os = "macos")]
fn build_native_app_menu(
    app: &AppHandle<tauri::Wry>,
) -> tauri::Result<(Menu<tauri::Wry>, NativeMenuCheckMap)> {
    let sep = || PredefinedMenuItem::separator(app);
    let mut checks: NativeMenuCheckMap = HashMap::new();
    let mut reg_check = |id: &str, label: &str, checked: bool| -> tauri::Result<CheckMenuItem<tauri::Wry>> {
        let item = CheckMenuItem::with_id(app, id, label, true, checked, None::<&str>)?;
        checks.insert(id.to_string(), item.clone());
        Ok(item)
    };

    // 1. App Menu (macOS primary application menu)
    #[cfg(target_os = "macos")]
    let app_submenu = Submenu::with_items(
        app,
        "abliterated.tools",
        true,
        &[
            &MenuItem::with_id(app, "open-about", "About abliterated.tools", true, None::<&str>)?,
            &MenuItem::with_id(app, "check-updates", "Check for Updates…", true, None::<&str>)?,
            &sep()?,
            &MenuItem::with_id(app, "open-settings", "Settings…", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "open-permissions",
                "System & macOS Permissions…",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &PredefinedMenuItem::services(app, None)?,
            &sep()?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::show_all(app, None)?,
            &sep()?,
            &MenuItem::with_id(
                app,
                "app:quit",
                "Quit abliterated.tools",
                true,
                Some("CmdOrCtrl+Q"),
            )?,
        ],
    )?;

    // 2. File Menu
    let file_submenu = Submenu::with_items(
        app,
        "File",
        true,
        &[
            &MenuItem::with_id(app, "new-file", "New File…", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "open-workspace",
                "Open Workspace Folder…",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &MenuItem::with_id(app, "save-file", "Save", true, None::<&str>)?,
            &MenuItem::with_id(app, "save-all", "Save All", true, None::<&str>)?,
            &sep()?,
            &MenuItem::with_id(app, "close-tab", "Close Editor Tab", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "reopen-closed-tab",
                "Reopen Closed Tab",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &MenuItem::with_id(
                app,
                "export-report-md",
                "Export Security Report (Markdown)…",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "export-report-html",
                "Export Security Report (HTML)…",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "export-report-sarif",
                "Export SARIF 2.1.0 Bundle…",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "export-sbom",
                "Export CycloneDX 1.5 SBOM…",
                true,
                None::<&str>,
            )?,
        ],
    )?;

    // 3. Edit Menu (native OS clipboard/undo + workspace search)
    let edit_submenu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &sep()?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
            &sep()?,
            &MenuItem::with_id(
                app,
                "find-in-files",
                "Find & Replace in Workspace…",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "go-to-symbol",
                "Go to Symbol in File…",
                true,
                None::<&str>,
            )?,
        ],
    )?;

    // 4. View Menu (Panels, Themes, Zoom)
    let theme_co = reg_check("theme:carbon-obsidian", "Carbon Obsidian (Primary Dark)", true)?;
    let theme_cp = reg_check("theme:carbon-polar", "Carbon Polar (Primary Light)", false)?;
    let theme_cd = reg_check("theme:carbon-oled", "Carbon Pure OLED", false)?;
    let theme_lo = reg_check("theme:lyber-obsidian", "Lyber Obsidian (Secondary Gold)", false)?;
    let theme_ld = reg_check("theme:lyber-oled", "Lyber Pure OLED (Secondary)", false)?;
    let themes_submenu = Submenu::with_items(
        app,
        "Theme",
        true,
        &[
            &theme_co,
            &theme_cp,
            &theme_cd,
            &sep()?,
            &theme_lo,
            &theme_ld,
        ],
    )?;

    let view_submenu = Submenu::with_items(
        app,
        "View",
        true,
        &[
            &MenuItem::with_id(
                app,
                "command-palette",
                "Command Palette…",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &MenuItem::with_id(app, "view:workspaces", "Workspaces & Chats", true, None::<&str>)?,
            &MenuItem::with_id(app, "view:explorer", "Explorer", true, None::<&str>)?,
            &MenuItem::with_id(app, "view:search", "Search & Replace", true, None::<&str>)?,
            &MenuItem::with_id(app, "view:git", "Source Control (Git)", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "view:engagement",
                "Engagement, RoE & Findings",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(app, "view:http", "HTTPQL Proxy Workbench", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "view:scanners",
                "Scanners & Attack-Surface Radar",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &MenuItem::with_id(app, "tab:graph", "Agent Swarm & Intent DAG", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "tab:repeater",
                "HTTP Repeater & Decoder",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "tab:telemetry",
                "Telemetry & Security Posture Hub",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "drawer:processes",
                "Background Processes & Jobs",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(app, "drawer:terminal", "Integrated Terminal", true, None::<&str>)?,
            &MenuItem::with_id(app, "drawer:problems", "Problems & SAST", true, None::<&str>)?,
            &MenuItem::with_id(app, "drawer:proxy", "HTTP Proxy Stream", true, None::<&str>)?,
            &MenuItem::with_id(app, "drawer:tools", "Agent Tool Runs", true, None::<&str>)?,
            &sep()?,
            &reg_check("toggle-left", "Show Left Sidebar / Workspaces", true)?,
            &reg_check("toggle-bottom", "Show Bottom Drawer", true)?,
            &reg_check("toggle-right", "Show Right Panel / Inspector", true)?,
            &MenuItem::with_id(
                app,
                "split-editor",
                "Split Editor Right",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "toggle-harness-mode",
                "Toggle Pure Harness / IDE Mode",
                true,
                None::<&str>,
            )?,
            &reg_check("mode:ide", "Full IDE Mode", false)?,
            &reg_check("mode:harness", "Pure Agentic Harness Mode", true)?,
            &reg_check("toggle-zen", "Zen Mode", false)?,
            &sep()?,
            &themes_submenu,
            &MenuItem::with_id(app, "open-language", "Language & Appearance…", true, None::<&str>)?,
            &MenuItem::with_id(app, "zoom-in", "Zoom In", true, None::<&str>)?,
            &MenuItem::with_id(app, "zoom-out", "Zoom Out", true, None::<&str>)?,
            &MenuItem::with_id(app, "zoom-reset", "Actual Size (100%)", true, None::<&str>)?,
        ],
    )?;

    // 5. Agent & Autonomous Execution Menu
    let agent_submenu = Submenu::with_items(
        app,
        "Agent",
        true,
        &[
            &MenuItem::with_id(app, "agent:new-thread", "New Agent Thread", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "agent:launch-swarm",
                "Open Multi-Lane Agent Swarm…",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "agent:web3-audit",
                "Start Smart-Contract / Web3 Protocol Audit",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &reg_check(
                "agent:policy-full-auto",
                "Permission Mode: Full Auto (Always Allow · ∞ Turns)",
                true,
            )?,
            &reg_check(
                "agent:policy-semi-auto",
                "Permission Mode: Semi-Auto (Ask Shell & Delete)",
                false,
            )?,
            &reg_check(
                "agent:policy-ask",
                "Permission Mode: Always Ask (Confirm Every Tool)",
                false,
            )?,
            &MenuItem::with_id(
                app,
                "agent:turns-unlimited",
                "Set Turn Limit: Unlimited (∞)",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &MenuItem::with_id(
                app,
                "agent:compact",
                "Compact Active Thread Context",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(app, "agent:stop", "Stop Active Agent Run", true, None::<&str>)?,
            &MenuItem::with_id(app, "agent:stop-swarms", "Stop All Active Swarms", true, None::<&str>)?,
        ],
    )?;

    // 6. Security & Processes Menu
    let security_submenu = Submenu::with_items(
        app,
        "Security",
        true,
        &[
            &MenuItem::with_id(
                app,
                "sec:sast-sweep",
                "Run Workspace SAST Sweep",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "sec:audit-radar",
                "Map Attack-Surface & Sink Radar",
                true,
                None::<&str>,
            )?,
            &reg_check("sec:toggle-proxy", "Local HTTP/TLS Proxy Running", false)?,
            &MenuItem::with_id(
                app,
                "sec:processes",
                "Manage Background Processes & Services…",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &MenuItem::with_id(
                app,
                "sec:engagement",
                "Configure Rules of Engagement (RoE) Scope…",
                true,
                None::<&str>,
            )?,
        ],
    )?;

    // 7. Window Menu
    let window_submenu = Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, None)?,
            &PredefinedMenuItem::fullscreen(app, None)?,
            &sep()?,
            &MenuItem::with_id(
                app,
                "window:reset-layout",
                "Reset Workbench Panel Layout",
                true,
                None::<&str>,
            )?,
        ],
    )?;

    // 8. Help & Credits Menu
    let help_submenu = Submenu::with_items(
        app,
        "Help",
        true,
        &[
            &MenuItem::with_id(
                app,
                "help:open-about",
                "About & Credits (Eric Jang · dealign.ai)",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "help:check-updates",
                "Check for Updates…",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                "open-keybindings",
                "Keyboard Shortcuts Reference…",
                true,
                None::<&str>,
            )?,
            &sep()?,
            &MenuItem::with_id(
                app,
                "ext:x-dealignai",
                "Follow @dealignai on X",
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(app, "ext:dealign-site", "Visit dealign.ai", true, None::<&str>)?,
            &MenuItem::with_id(
                app,
                "ext:github",
                "GitHub Repository",
                true,
                None::<&str>,
            )?,
        ],
    )?;

    let menu = Menu::with_items(
        app,
        &[
            &app_submenu,
            &file_submenu,
            &edit_submenu,
            &view_submenu,
            &agent_submenu,
            &security_submenu,
            &window_submenu,
            &help_submenu,
        ],
    )?;

    Ok((menu, checks))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    capture_cli_launch_workspace();
    let (db, db_boot_error) = match Database::open_default() {
        Ok(d) => (Some(Arc::new(d)), None),
        Err(e) => {
            eprintln!("[abliterated-db] Failed to open SQLite database: {e}");
            (None, Some(e))
        }
    };
    // Best-effort startup GC of orphaned `/tmp/ablit-cdp-*` profiles from prior crashes/SIGKILL
    std::thread::spawn(|| {
        let _ = sweep_stale_cdp_temp_dirs(None);
    });
    let pty = Arc::new(PtyManager::new());
    let proxy = Arc::new(ProxyManager::new());
    let agent_runs = Arc::new(AgentRunRegistry::new());
    agent_runs.attach_host_services(Some(Arc::clone(&pty)), Some(Arc::clone(&proxy)));
    let mcp_store_path = std::path::PathBuf::from(&abliterated_platform::platform_info().app_data_dir)
        .join("mcp_servers.json");
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            pty,
            bg_processes: Arc::clone(global_bg_process_manager()),
            agent_runs,
            db: std::sync::RwLock::new(db),
            db_boot_error: Mutex::new(db_boot_error),
            db_recovery_lock: tokio::sync::Mutex::new(()),
            proxy,
            mcp: Arc::new(McpRegistry::with_persistence(mcp_store_path)),
            watcher: Arc::new(WorkspaceWatcher::new()),
            native_menu_checks: Mutex::new(HashMap::new()),
            lyber_signin_cancel: Arc::new(Mutex::new(None)),
            lyber_signin_seq: std::sync::atomic::AtomicU64::new(0),
        })
        .setup(|app| {
            // Attach native OS menu bar only on macOS (global top menu bar).
            // On Windows/Linux, attaching a Win32/GTK window menu bar creates triple-stacked chrome
            // and lets PredefinedMenuItem accelerators hijack Ctrl+C/Z/A/M/Q in the integrated terminal.
            #[cfg(target_os = "macos")]
            let checks = {
                let (menu, checks) = build_native_app_menu(app.handle())?;
                app.set_menu(menu)?;
                checks
            };
            #[cfg(not(target_os = "macos"))]
            let checks: NativeMenuCheckMap = HashMap::new();
            let state = app.state::<AppState>();
            let app_cap = app.handle().clone();
            let app_int = app.handle().clone();
            let app_res = app.handle().clone();
            state.proxy.register_default_event_hooks(
                move |rec| {
                    let _ = app_cap.emit("proxy:captured", rec);
                },
                move |req| {
                    let _ = app_int.emit("proxy:intercepted", req);
                },
                move |id| {
                    let _ = app_res.emit("proxy:intercept_resolved", id);
                },
            );
            let mut guard = match state.native_menu_checks.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *guard = checks;
            if let Some(main_win) = app.get_webview_window("main") {
                restore_main_window_state(&main_win);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                match event {
                    tauri::WindowEvent::CloseRequested { .. } => {
                        save_main_window_state(window);
                    }
                    tauri::WindowEvent::Destroyed => {
                        save_main_window_state(window);
                        QUIT_GUARD_READY.store(false, Ordering::SeqCst);
                        let state = window.state::<AppState>();
                        {
                            let mut guard = state
                                .lyber_signin_cancel
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            if let Some(slot) = guard.take() {
                                let _ = slot.cancel_tx.send(true);
                            }
                        }
                        state.mcp.shutdown_all_sessions();
                    }
                    _ => {}
                }
            }
        })
        .on_menu_event(|app, event| {
            if event.id().as_ref() == "app:quit" {
                let dispatched = QUIT_GUARD_READY.load(Ordering::SeqCst)
                    && app
                        .get_webview_window("main")
                        .is_some_and(|w| w.emit("window:request-quit", ()).is_ok());
                if !dispatched {
                    if let Some(win) = app.get_webview_window("main") {
                        save_main_window_state(&win.as_ref().window());
                    }
                    ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
                    app.exit(0);
                }
                return;
            }
            let _ = app.emit("menu:action", event.id().as_ref());
        })
        .invoke_handler(tauri::generate_handler![
            get_platform_info,
            check_system_permissions,
            read_workspace_rules,
            write_workspace_rules,
            watch_workspace,
            stop_workspace_watcher,
            get_default_workspace,
            consume_launch_workspace,
            list_directory,
            list_workspace_files,
            read_file_text,
            write_file_text,
            create_entry,
            rename_entry,
            delete_entry,
            duplicate_entry,
            open_external_url,
            open_user_confirmed_url,
            check_app_update,
            reveal_in_file_manager,
            search_workspace,
            search_workspace_symbols,
            find_symbol_references,
            replace_in_workspace,
            get_git_summary,
            get_git_diff,
            get_git_commit_diff,
            get_git_staged_diff,
            get_git_head_file,
            get_git_file_gutter,
            get_git_file_blame,
            stage_git_file,
            unstage_git_file,
            commit_git_changes,
            commit_git_amend,
            git_init_repo,
            git_fetch_remotes,
            git_pull_changes,
            git_push_changes,
            git_delete_branch,
            get_git_index_file,
            list_git_log,
            show_git_commit_diff,
            list_git_file_log,
            get_git_file_at_commit,
            list_git_branches,
            checkout_git_branch,
            discard_git_file,
            list_git_stashes,
            push_git_stash,
            apply_git_stash,
            drop_git_stash,
            show_git_stash_diff,
            list_git_worktrees,
            create_git_worktree,
            remove_git_worktree,
            ai_commit_message,
            compact_agent_thread,
            run_lyber_security_workflow,
            spawn_pty,
            write_pty,
            resize_pty,
            read_pty_buffer,
            clear_pty_buffer,
            kill_pty,
            start_bg_process,
            list_bg_processes,
            read_bg_process_logs,
            write_bg_process_stdin,
            stop_bg_process,
            prune_exited_bg_processes,
            list_workspace_agent_memories,
            upsert_workspace_agent_memory,
            delete_workspace_agent_memory,
            get_sandbox_browser_status,
            get_proxy_pool_status,
            import_proxy_pool_list,
            set_proxy_pool_strategy,
            probe_proxy_pool,
            set_proxy_pool_entry_enabled,
            remove_proxy_pool_entry,
            clear_proxy_pool,
            read_workspace_image_data_url,
            read_dropped_image_data_url,
            list_workspace_agent_blackboard,
            post_workspace_agent_blackboard,
            clear_workspace_agent_blackboard,
            delete_workspace_agent_blackboard_entry,
            prune_workspace_agent_blackboard_for_threads,
            list_mounted_folders,
            mount_workspace_folder_ui,
            unmount_folder,
            list_role_sessions,
            delete_role_session,
            get_role_session_headers,
            list_lab_browser_sessions,
            kill_lab_browser_sessions,
            reset_lab_browser_profile,
            load_workspace_dag,
            sync_workspace_dag,
            evaluate_scope_target,
            discover_tools,
            run_decoder,
            send_http_repeater,
            run_http_batch,
            cancel_http_batch,
            run_sast_scan,
            run_web3_security_scan,
            append_sast_ignore_rule,
            filter_diagnostics_by_ignore,
            export_report,
            inventory_workspace_sbom,
            export_workspace_sbom_cyclonedx,
            filter_httpql,
            clear_live_proxy_captures,
            start_local_proxy,
            stop_local_proxy,
            update_proxy_scope_rules,
            set_proxy_intercept,
            set_proxy_mitm,
            set_proxy_allow_insecure_tls,
            set_custom_provider_allow_insecure_tls,
            set_active_proxy_workspace,
            list_pending_intercepts,
            resolve_proxy_intercept,
            drop_all_and_disable_intercept,
            cleanup_thread_runtime_state,
            launch_lab_browser,
            run_scanner_profile,
            cancel_active_scanners,
            get_local_ca_status,
            generate_local_ca,
            export_local_ca_cert,
            discover_mcp_server,
            list_mcp_servers,
            list_mcp_cached_tools,
            set_mcp_server_enabled,
            remove_mcp_server,
            set_provider_api_key,
            set_provider_custom_headers,
            list_provider_custom_headers,
            import_lyber_local_env,
            get_lyber_account_status,
            sign_in_with_lyber,
            reopen_lyber_sign_in,
            cancel_lyber_sign_in,
            list_provider_key_statuses,
            list_remote_provider_models,
            run_provider_diag,
            plan_agent_swarm,
            start_agent_turn,
            cancel_agent_turn,
            cancel_thread_compaction,
            resolve_tool_approval,
            get_tool_call_output,
            set_thread_live_policy,
            set_thread_live_orchestration,
            update_live_runtime_safety,
            update_thread_live_tools,
            steer_agent_run,
            sync_peer_stream_directory,
            send_peer_stream_message,
            confirm_app_quit,
            set_quit_guard_ready,
            sync_native_menu_state,
            save_workspace_snapshot,
            load_workspace_snapshot,
            list_workspace_snapshots,
            delete_workspace_snapshot,
            check_workspace_dir,
            export_workspace_bundle,
            import_workspace_bundle,
            get_storage_stats,
            prune_checkpoints,
            compact_storage,
            relocate_workspace,
            backup_database,
            quarantine_and_reinit_database,
            save_editor_draft,
            list_editor_drafts,
            delete_editor_draft,
            list_checkpoints,
            delete_checkpoints_for_threads,
            get_checkpoint,
            revert_checkpoint,
            reapply_checkpoint,
            get_database_health,
            acknowledge_finding_deleted,
            search_global_index,
            list_turn_checkpoints,
            clear_turn_checkpoint,
            get_live_runtime_telemetry,
            sweep_temp_artifacts,
        ])
        .build(tauri::generate_context!())
        .expect("error while building abliterated.tools desktop")
        .run(|app_handle, event| match event {
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Opened { urls } => {
                for url in urls {
                    if let Ok(path) = url.to_file_path() {
                        if let Some(ws) = sanitize_launch_workspace_candidate(&path.to_string_lossy()) {
                            let frontend_ready = QUIT_GUARD_READY.load(Ordering::SeqCst);
                            if !frontend_ready {
                                if let Ok(mut slot) = launch_workspace_slot().lock() {
                                    *slot = Some(ws.clone());
                                }
                            }
                            if let Some(main_win) = app_handle.get_webview_window("main") {
                                let _ = main_win.unminimize();
                                let _ = main_win.show();
                                let _ = main_win.set_focus();
                                if frontend_ready {
                                    let _ = main_win.emit("workspace:open-request", ws);
                                }
                            }
                            break;
                        }
                    }
                }
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => {
                if let Some(main_win) = app_handle.get_webview_window("main") {
                    let _ = main_win.unminimize();
                    let _ = main_win.show();
                    let _ = main_win.set_focus();
                }
            }
            tauri::RunEvent::ExitRequested { api, .. } => {
                if !ALLOW_APP_EXIT.load(Ordering::SeqCst)
                    && QUIT_GUARD_READY.load(Ordering::SeqCst)
                {
                    if let Some(main_win) = app_handle.get_webview_window("main") {
                        api.prevent_exit();
                        if main_win.emit("window:request-quit", ()).is_err() {
                            ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
                            app_handle.exit(0);
                        }
                    }
                }
            }
            tauri::RunEvent::Exit => {
                let state = app_handle.state::<AppState>();
                // Cancel active agent runs first so workers unwind concurrently with teardown before SQLite checkpoint
                state.agent_runs.cancel_all();
                state.watcher.stop();
                state.proxy.stop();
                state.pty.kill_all();
                state.bg_processes.kill_all();
                state.mcp.shutdown_all_sessions();
                abliterated_platform::kill_all_active_child_processes();
                if let Some(db) = state.db_arc() {
                    db.checkpoint_on_exit();
                }
            }
            _ => {}
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn guard_23_default_workspace_avoids_root_and_protected_dirs() {
        let home = platform_info().home_dir;
        let expected_scratch = default_scratch_workspace(&home);
        assert_eq!(
            resolve_safe_default_workspace(Some(std::path::PathBuf::from("/")), &home),
            expected_scratch
        );
        assert_eq!(
            resolve_safe_default_workspace(Some(std::path::PathBuf::from(&home)), &home),
            expected_scratch
        );
        let app_data = std::path::PathBuf::from(platform_info().app_data_dir);
        assert_eq!(resolve_safe_default_workspace(Some(app_data), &home), expected_scratch);
        assert_eq!(resolve_safe_default_workspace(None, &home), expected_scratch);
        // Never trap startup workspace inside the app's own release/binary directory or .app bundle
        let release_dir = std::path::PathBuf::from("/tmp/release/windows-x64");
        assert_eq!(
            resolve_safe_default_workspace_with_exe(
                Some(release_dir.clone()),
                Some(release_dir.as_path()),
                &home,
            ),
            expected_scratch
        );
        assert_eq!(
            resolve_safe_default_workspace_with_exe(
                Some(std::path::PathBuf::from("/Applications/abliterated.tools.app/Contents/MacOS")),
                None,
                &home,
            ),
            expected_scratch
        );
    }

    #[test]
    fn guard_23_checkpoint_revert_blocks_symlink_ancestors_and_non_regular_targets() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let outer = std::env::temp_dir().join(format!("abliterated-w23-chk-{nonce}"));
        let ws = outer.join("ws");
        let outside = outer.join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // intermediate directory replaced with symlink outside workspace must fail closed
            let sub_link = ws.join("sub");
            symlink(&outside, &sub_link).unwrap();
            let escaped_file = sub_link.join("victim.txt");
            assert!(
                validate_checkpoint_revert_target(
                    &escaped_file.to_string_lossy(),
                    Some(&ws.to_string_lossy()),
                )
                .is_err(),
                "symlinked ancestor escaping workspace must be rejected"
            );
        }

        // before_content: None refuses directories (does NOT silently mark reverted)
        let dir_target = ws.join("became_dir");
        std::fs::create_dir_all(&dir_target).unwrap();
        let validated_dir =
            validate_checkpoint_revert_target(&dir_target.to_string_lossy(), Some(&ws.to_string_lossy()))
                .expect("dir inside ws passes path validation");
        assert!(
            execute_checkpoint_disk_revert(&validated_dir, None).is_err(),
            "before_content: None must error on directories instead of silently returning Ok"
        );
        // NotFound returns Ok(()) cleanly
        let missing = ws.join("already_deleted.txt");
        let validated_missing =
            validate_checkpoint_revert_target(&missing.to_string_lossy(), Some(&ws.to_string_lossy()))
                .expect("missing file inside ws passes path validation");
        execute_checkpoint_disk_revert(&validated_missing, None)
            .expect("already-deleted file returns Ok(())");

        // .git: stream blocked, relative path without workspace_root blocked,
        // and multi-level symlinked ancestor without workspace_root blocked
        assert!(
            validate_checkpoint_revert_target(
                &ws.join(".git:payload").to_string_lossy(),
                Some(&ws.to_string_lossy()),
            )
            .is_err(),
            ".git: alternate data stream must be blocked"
        );
        assert!(
            validate_checkpoint_revert_target("relative/file.txt", None).is_err(),
            "relative target path without workspace_root must be rejected"
        );
        #[cfg(unix)]
        {
            let nested_escaped = ws.join("sub").join("deep").join("victim.txt");
            assert!(
                validate_checkpoint_revert_target(&nested_escaped.to_string_lossy(), None).is_err(),
                "multi-level symlinked ancestor escape must be rejected even when workspace_root is None"
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert!(
                validate_checkpoint_revert_target("/etc/abliterated-w34-nonexistent", None).is_err(),
                "/etc must not be exempted as an allowed macOS root symlink for checkpoint revert"
            );
        }

        let _ = std::fs::remove_dir_all(&outer);
    }

    #[test]
    fn external_url_allowlist_permits_only_verified_brand_links() {
        assert!(is_allowed_external_url("https://x.com/dealignai"));
        assert!(is_allowed_external_url("https://dealign.ai"));
        assert!(is_allowed_external_url("mailto:eric@dealign.ai"));
        assert!(is_allowed_external_url("https://abliterated.tools/#download"));
        assert!(is_allowed_external_url("https://abliterated.tools/#platforms"));
        assert!(is_allowed_external_url(
            "https://github.com/jjang-ai/abliteratedtools/releases/tag/v0.2.0"
        ));
        assert!(!is_allowed_external_url("file:///etc/passwd"));
        assert!(!is_allowed_external_url("https://evil.example/x.com/dealignai"));
        assert!(!is_allowed_external_url("https://github.com/other/repo/releases/latest"));
        assert!(!is_allowed_external_url("-aCalculator"));
    }
}
