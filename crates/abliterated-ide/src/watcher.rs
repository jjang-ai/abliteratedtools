// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

pub(crate) use abliterated_platform::normalize_path_for_compare;
use abliterated_platform::{
    is_ancestor_of_any_dir, is_path_in_protected_dirs, platform_info, protected_credential_dirs,
};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const DEBOUNCE_WINDOW: Duration = Duration::from_millis(250);
const MAX_DEBOUNCE_HOLD: Duration = Duration::from_secs(1);
const MAX_REPORTED_PATHS: usize = 32;
const WATCHER_EVENT_CHANNEL_CAP: usize = 2048;

fn strip_prefix_cross_platform(path: &Path, root: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel.to_path_buf());
    }
    let path_comps: Vec<Component<'_>> = path.components().collect();
    let root_comps: Vec<Component<'_>> = root.components().collect();
    if path_comps.len() < root_comps.len() {
        return None;
    }
    let is_case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"))
        || matches!(root_comps.first(), Some(Component::Prefix(_)));
    if !is_case_insensitive {
        return None;
    }
    for (p, r) in path_comps.iter().zip(root_comps.iter()) {
        let ps = p.as_os_str().to_string_lossy().to_ascii_lowercase();
        let rs = r.as_os_str().to_string_lossy().to_ascii_lowercase();
        if ps != rs {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for c in &path_comps[root_comps.len()..] {
        rel.push(c.as_os_str());
    }
    Some(rel)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsChangedEvent {
    pub workspace_root: String,
    pub paths: Vec<String>,
    pub git_changed: bool,
}

/// Returns `(should_ignore, is_git_meta)` for a filesystem event path relative to `canon_root`.
pub(crate) fn classify_event_path(
    path: &Path,
    canon_root: &Path,
    denied_dirs: &[PathBuf],
) -> (bool, bool) {
    let norm_path = normalize_path_for_compare(path);
    let norm_root = normalize_path_for_compare(canon_root);

    let rel_owned = strip_prefix_cross_platform(&norm_path, &norm_root);
    let rel = rel_owned.as_deref().unwrap_or(&norm_path);
    let mut comps: Vec<String> = Vec::new();
    for c in rel.components() {
        if let Component::Normal(os) = c {
            comps.push(os.to_string_lossy().to_string());
        }
    }

    // Run cheap lexical noise filtering BEFORE calling `is_path_in_protected_dirs` (which invokes canonicalize)
    // so build storms in `target/` / `node_modules/` / `.git/objects/` never trigger syscall storms.
    if !comps.is_empty() {
        // Handle `.git` selectively: keep HEAD/index/refs for live Git status, drop noisy internals.
        if comps[0].eq_ignore_ascii_case(".git") {
            if comps.len() == 1 {
                return (true, false);
            }
            let second = comps[1].as_str();
            if second.eq_ignore_ascii_case("HEAD")
                || second.eq_ignore_ascii_case("index")
                || second.eq_ignore_ascii_case("refs")
            {
                if is_path_in_protected_dirs(&norm_path, denied_dirs) {
                    return (true, false);
                }
                return (false, true);
            }
            return (true, false);
        }

        for (idx, part) in comps.iter().enumerate() {
            let lower = part.to_ascii_lowercase();
            // Ignore internal `.abliterated/browser-shots` CDP screenshot captures so they never
            // trigger spurious `fs:changed` or Git refresh storms during autonomous browser runs.
            if lower == ".abliterated"
                && comps
                    .get(idx + 1)
                    .is_some_and(|next| next.eq_ignore_ascii_case("browser-shots"))
            {
                return (true, false);
            }
            if matches!(
                lower.as_str(),
                "node_modules"
                    | "target"
                    | "dist"
                    | "build"
                    | ".next"
                    | ".nuxt"
                    | "__pycache__"
                    | ".cache"
                    | ".venv"
                    | "venv"
                    | ".ds_store"
                    | ".turbo"
            ) || part.ends_with(".swp")
                || part.ends_with(".tmp")
                || part.ends_with('~')
                || part.starts_with(".abliterated-write.tmp.")
                || part.starts_with(".abliterated-replace.tmp.")
                || part.starts_with(".abliterated-report.tmp.")
                || part.starts_with(".abliterated-sbom.tmp.")
                || part.starts_with(".abliterated-sbom.bak.")
                || part.starts_with(".abliterated-replace.bak.")
                || part.starts_with(".abliteratedignore.tmp.")
                || part.starts_with(".abliteratedignore.bak.")
                || part.starts_with(".abliteratedrules.tmp.")
                || part.starts_with(".abliteratedrules.bak.")
                || part.contains(".abliterated.bak.")
            {
                return (true, false);
            }
        }
    }

    if is_path_in_protected_dirs(&norm_path, denied_dirs) {
        return (true, false);
    }

    (false, false)
}

pub(crate) fn should_use_non_recursive(
    canon_root: &Path,
    home_canon: &Path,
    denied_dirs: &[PathBuf],
) -> bool {
    let norm_root = normalize_path_for_compare(canon_root);
    let norm_home = normalize_path_for_compare(home_canon);
    if abliterated_platform::paths_equal_platform(&norm_root, &norm_home)
        || norm_root.parent().is_none()
    {
        return true;
    }
    is_ancestor_of_any_dir(&norm_root, denied_dirs)
}

struct ActiveWatch {
    seq: u64,
    watcher: Option<RecommendedWatcher>,
    stop_tx: mpsc::Sender<()>,
    worker: Option<JoinHandle<()>>,
    watched_root: PathBuf,
    display_root: String,
    extra_roots: Vec<PathBuf>,
}

impl Drop for ActiveWatch {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(());
        // Drop OS watcher first so ev_tx closes and wakes the worker thread immediately.
        self.watcher.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

struct WatcherState {
    active: Option<ActiveWatch>,
    highest_seq: u64,
    generation: u64,
}

pub struct WorkspaceWatcher {
    state: Mutex<WatcherState>,
}

impl Default for WorkspaceWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkspaceWatcher {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(WatcherState {
                active: None,
                highest_seq: 0,
                generation: 0,
            }),
        }
    }

    /// Stops any active watcher unconditionally (used on shutdown/Drop).
    pub fn stop(&self) {
        let stopped = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.generation = guard.generation.saturating_add(1);
            guard.active.take()
        };
        drop(stopped);
    }

    /// Stops the active watcher ONLY if its generation matches `seq` (StrictMode-safe).
    /// When `seq` is `None`, stops unconditionally.
    pub fn stop_if_seq(&self, seq: Option<u64>) {
        let stopped = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match seq {
                None => {
                    guard.generation = guard.generation.saturating_add(1);
                    guard.active.take()
                }
                Some(s) => {
                    if s >= guard.highest_seq {
                        guard.highest_seq = s;
                        guard.generation = guard.generation.saturating_add(1);
                    }
                    if guard.active.as_ref().map(|a| a.seq) == Some(s) {
                        guard.active.take()
                    } else {
                        None
                    }
                }
            }
        };
        drop(stopped);
    }

    /// Starts (or switches) watching on `workspace_root` with debouncing and noise filtering.
    /// Never holds `self.state` across blocking OS watch registration or `ActiveWatch::drop` (`worker.join()`).
    pub fn watch<F>(&self, workspace_root: &str, seq: Option<u64>, on_change: F) -> Result<String, String>
    where
        F: Fn(FsChangedEvent) + Send + 'static,
    {
        self.watch_with_mounts(workspace_root, &[], seq, on_change)
    }

    /// Starts (or switches) watching on `workspace_root` plus optional mounted external folders.
    /// Rebinds mounted folders for an ALREADY-ACTIVE watcher on `workspace_root` without advancing
    /// `highest_seq`, so frontend monotonic `watchSeqRef` workspace switches and cleanup calls stay synced.
    pub fn refresh_mounts<F>(
        &self,
        workspace_root: &str,
        extra_roots: &[PathBuf],
        on_change: F,
    ) -> Result<bool, String>
    where
        F: Fn(FsChangedEvent) + Send + 'static,
    {
        let trimmed = workspace_root.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let Ok(canon_raw) = std::fs::canonicalize(trimmed) else {
            return Ok(false);
        };
        let canon_root = normalize_path_for_compare(&canon_raw);
        let active_info = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.active.as_ref().and_then(|existing| {
                if abliterated_platform::paths_equal_platform(&existing.watched_root, &canon_root) {
                    Some((existing.seq, existing.display_root.clone()))
                } else {
                    None
                }
            })
        };
        let Some((existing_seq, display_root)) = active_info else {
            return Ok(false);
        };
        self.watch_with_mounts(&display_root, extra_roots, Some(existing_seq), on_change)?;
        Ok(true)
    }

    pub fn watch_with_mounts<F>(
        &self,
        workspace_root: &str,
        extra_roots: &[PathBuf],
        seq: Option<u64>,
        on_change: F,
    ) -> Result<String, String>
    where
        F: Fn(FsChangedEvent) + Send + 'static,
    {
        let trimmed = workspace_root.trim();
        if trimmed.is_empty() {
            return Err("Workspace root cannot be empty".into());
        }
        let canon_root_raw = std::fs::canonicalize(trimmed)
            .map_err(|e| format!("Invalid workspace path '{trimmed}': {e}"))?;
        let canon_root = normalize_path_for_compare(&canon_root_raw);
        if !canon_root.is_dir() {
            return Err(format!(
                "Workspace path '{}' is not a directory",
                canon_root.display()
            ));
        }

        let denied_dirs = protected_credential_dirs();
        if is_path_in_protected_dirs(&canon_root, &denied_dirs) {
            return Err("Refusing to watch protected credential directory".into());
        }

        let mut norm_extras: Vec<PathBuf> = Vec::new();
        for extra in extra_roots {
            if let Ok(canon_extra_raw) = std::fs::canonicalize(extra) {
                let canon_extra = normalize_path_for_compare(&canon_extra_raw);
                if canon_extra.is_dir()
                    && !abliterated_platform::paths_equal_platform(&canon_extra, &canon_root)
                    && !is_path_in_protected_dirs(&canon_extra, &denied_dirs)
                    && !is_ancestor_of_any_dir(&canon_extra, &denied_dirs)
                    && !norm_extras
                        .iter()
                        .any(|e| abliterated_platform::paths_equal_platform(e, &canon_extra))
                {
                    norm_extras.push(canon_extra);
                }
            }
        }
        norm_extras.sort();

        // Preserve caller's normalized display root (e.g. non-canonicalized macOS /tmp or symlinked workspace)
        // so frontend FsChangedEvent.workspace_root always matches Zustand workspaceRoot.
        let display_root = normalize_path_for_compare(Path::new(trimmed));
        let root_str = display_root.to_string_lossy().to_string();

        // Short lock #1: validate seq, fast-path reuse if identical root & mounts, and reserve a generation token.
        let (effective_seq, my_gen) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let effective_seq = match seq {
                Some(s) => {
                    if s < guard.highest_seq {
                        // Stale out-of-order watch request; ignore safely.
                        return Ok(root_str);
                    }
                    guard.highest_seq = s;
                    s
                }
                None => {
                    guard.highest_seq = guard.highest_seq.saturating_add(1);
                    guard.highest_seq
                }
            };

            let reused = if let Some(ref mut existing) = guard.active {
                if existing.watched_root == canon_root
                    && existing.display_root == root_str
                    && existing.extra_roots == norm_extras
                {
                    // Keep existing OS watcher alive to avoid FSEvents churn; advance seq for cleanup matching.
                    existing.seq = effective_seq;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if reused {
                // Bump generation so any concurrent in-flight watch() for another root cannot overwrite us.
                guard.generation = guard.generation.saturating_add(1);
                return Ok(root_str);
            }

            guard.generation = guard.generation.saturating_add(1);
            (effective_seq, guard.generation)
        };

        // Construct OS watcher and worker thread completely outside `self.state` so shutdown `stop()`
        // can never deadlock waiting on `self.state`, and failures leave any prior active watcher intact.
        let (ev_tx, ev_rx) = mpsc::sync_channel::<notify::Result<Event>>(WATCHER_EVENT_CHANNEL_CAP);
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let overflowed = Arc::new(AtomicBool::new(false));
        let overflowed_cb = Arc::clone(&overflowed);

        let mut watcher = notify::recommended_watcher(move |res| {
            if let Err(TrySendError::Full(_)) = ev_tx.try_send(res) {
                overflowed_cb.store(true, Ordering::Release);
            }
        })
        .map_err(|e| format!("Failed creating filesystem watcher: {e}"))?;

        let home_canon = {
            let h = PathBuf::from(&platform_info().home_dir);
            normalize_path_for_compare(&std::fs::canonicalize(&h).unwrap_or(h))
        };
        let watch_mode = if should_use_non_recursive(&canon_root, &home_canon, &denied_dirs) {
            RecursiveMode::NonRecursive
        } else {
            RecursiveMode::Recursive
        };

        watcher
            .watch(&canon_root, watch_mode)
            .map_err(|e| format!("Failed watching '{}': {e}", canon_root.display()))?;

        let mut active_extra_roots: Vec<PathBuf> = Vec::new();
        for extra in &norm_extras {
            let extra_mode = if should_use_non_recursive(extra, &home_canon, &denied_dirs) {
                RecursiveMode::NonRecursive
            } else {
                RecursiveMode::Recursive
            };
            if watcher.watch(extra, extra_mode).is_ok() {
                active_extra_roots.push(extra.clone());
            }
        }

        let worker_root = canon_root.clone();
        let worker_extras = active_extra_roots.clone();
        let worker_root_str = root_str.clone();
        let worker = std::thread::Builder::new()
            .name("abliterated-fs-watcher".into())
            .spawn(move || {
                let mut pending_paths: BTreeSet<String> = BTreeSet::new();
                let mut pending_git = false;
                let mut first_pending_at: Option<Instant> = None;

                let flush = |paths: &mut BTreeSet<String>,
                             git: &mut bool,
                             started: &mut Option<Instant>| {
                    *started = None;
                    if !paths.is_empty() || *git {
                        let payload = FsChangedEvent {
                            workspace_root: worker_root_str.clone(),
                            paths: paths.iter().cloned().collect(),
                            git_changed: *git,
                        };
                        paths.clear();
                        *git = false;
                        on_change(payload);
                    }
                };

                loop {
                    if stop_rx.try_recv().is_ok() {
                        break;
                    }

                    if overflowed.swap(false, Ordering::AcqRel) {
                        pending_git = true;
                        pending_paths.insert(".".to_string());
                        if first_pending_at.is_none() {
                            first_pending_at = Some(Instant::now());
                        }
                    }

                    if let Some(started) = first_pending_at {
                        if started.elapsed() >= MAX_DEBOUNCE_HOLD {
                            flush(&mut pending_paths, &mut pending_git, &mut first_pending_at);
                        }
                    }

                    let timeout = if let Some(started) = first_pending_at {
                        let remaining = MAX_DEBOUNCE_HOLD.saturating_sub(started.elapsed());
                        DEBOUNCE_WINDOW.min(remaining.max(Duration::from_millis(1)))
                    } else {
                        Duration::from_millis(400)
                    };

                    match ev_rx.recv_timeout(timeout) {
                        Ok(Ok(event)) => {
                            // Ignore pure access-only events without starving pending hold-deadline flushes
                            if !matches!(event.kind, notify::EventKind::Access(_)) {
                                for p in event.paths {
                                    let norm_p = normalize_path_for_compare(&p);
                                    if let Some(rel_pb) = strip_prefix_cross_platform(&norm_p, &worker_root) {
                                        let (ignore, is_git) =
                                            classify_event_path(&norm_p, &worker_root, &denied_dirs);
                                        if ignore {
                                            continue;
                                        }
                                        if is_git {
                                            pending_git = true;
                                        }
                                        let rel = rel_pb.to_string_lossy().replace('\\', "/");
                                        if !rel.is_empty() {
                                            if pending_paths.len() < MAX_REPORTED_PATHS {
                                                pending_paths.insert(rel);
                                            } else if !pending_paths.contains(&rel) {
                                                // Batch cap reached: emit wildcard marker so the IDE reloads all open tabs cleanly.
                                                pending_paths.insert(".".to_string());
                                            }
                                        }
                                    } else if let Some(extra_root) = worker_extras
                                        .iter()
                                        .find(|er| strip_prefix_cross_platform(&norm_p, er).is_some())
                                    {
                                        let (ignore, _) =
                                            classify_event_path(&norm_p, extra_root, &denied_dirs);
                                        if ignore {
                                            continue;
                                        }
                                        let abs_s = norm_p.to_string_lossy().to_string();
                                        if !abs_s.is_empty() {
                                            if pending_paths.len() < MAX_REPORTED_PATHS {
                                                pending_paths.insert(abs_s);
                                            } else if !pending_paths.contains(&abs_s) {
                                                pending_paths.insert(".".to_string());
                                            }
                                        }
                                    }
                                }
                                if (!pending_paths.is_empty() || pending_git) && first_pending_at.is_none() {
                                    first_pending_at = Some(Instant::now());
                                }
                            }
                        }
                        Ok(Err(_)) => {
                            // Transient watcher error; keep running cleanly
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            flush(&mut pending_paths, &mut pending_git, &mut first_pending_at);
                        }
                        Err(RecvTimeoutError::Disconnected) => break,
                    }

                    if first_pending_at
                        .map(|t| t.elapsed() >= MAX_DEBOUNCE_HOLD)
                        .unwrap_or(false)
                    {
                        flush(&mut pending_paths, &mut pending_git, &mut first_pending_at);
                    }
                }
            })
            .map_err(|e| format!("Failed spawning watcher thread: {e}"))?;

        let new_active = ActiveWatch {
            seq: effective_seq,
            watcher: Some(watcher),
            stop_tx,
            worker: Some(worker),
            watched_root: canon_root,
            display_root: root_str.clone(),
            extra_roots: active_extra_roots,
        };

        // Short lock #2: install only if no newer watch() or stop() superseded our generation.
        // Drop either the superseded new_active OR the replaced old_active completely outside the lock.
        let to_drop = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.generation != my_gen {
                Some(new_active)
            } else {
                guard.active.replace(new_active)
            }
        };
        drop(to_drop);

        Ok(root_str)
    }
}

impl Drop for WorkspaceWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use uuid::Uuid;

    #[test]
    fn ignores_build_artifacts_git_objects_and_credential_dirs() {
        let root = PathBuf::from("/tmp/example-ws");
        let denied = vec![PathBuf::from("/Users/test/.config/lyber")];

        assert_eq!(
            classify_event_path(&root.join("node_modules/pkg/index.js"), &root, &denied),
            (true, false)
        );
        assert_eq!(
            classify_event_path(&root.join("target/debug/app"), &root, &denied),
            (true, false)
        );
        assert_eq!(
            classify_event_path(&root.join(".git/objects/ab/1234"), &root, &denied),
            (true, false)
        );
        assert_eq!(
            classify_event_path(&root.join(".git/index.lock"), &root, &denied),
            (true, false)
        );
        assert_eq!(
            classify_event_path(&PathBuf::from("/Users/test/.config/lyber/api.env"), &root, &denied),
            (true, false)
        );
        assert_eq!(
            classify_event_path(&root.join(".git/HEAD"), &root, &denied),
            (false, true)
        );
        assert_eq!(
            classify_event_path(&root.join("src/main.rs"), &root, &denied),
            (false, false)
        );
    }

    #[test]
    fn normalizes_windows_verbatim_prefixes_and_non_recursive_ancestors() {
        assert_eq!(
            normalize_path_for_compare(Path::new(r"\\?\C:\work\repo")),
            PathBuf::from(r"C:\work\repo")
        );
        assert_eq!(
            normalize_path_for_compare(Path::new(r"\\?\UNC\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );

        let home = PathBuf::from("/Users/test");
        let denied = vec![
            PathBuf::from("/Users/test/.config/lyber"),
            PathBuf::from("/Users/test/Library/Application Support/abliterated.tools"),
        ];
        assert!(should_use_non_recursive(Path::new("/"), &home, &denied));
        assert!(should_use_non_recursive(&home, &home, &denied));
        assert!(should_use_non_recursive(Path::new("/Users/test/.config"), &home, &denied));
        assert!(should_use_non_recursive(Path::new("/Users/test/Library"), &home, &denied));
        assert!(!should_use_non_recursive(Path::new("/Users/test/projects/app"), &home, &denied));
    }

    #[test]
    fn emits_debounced_event_and_respects_seq_stop_ordering() {
        let dir = std::env::temp_dir().join(format!("abliterated-watch-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        let watcher = WorkspaceWatcher::new();
        let (tx, rx) = mpsc::channel::<FsChangedEvent>();
        let tx = Arc::new(Mutex::new(tx));
        let tx_clone = Arc::clone(&tx);

        watcher
            .watch(&dir.to_string_lossy(), Some(1), move |ev| {
                let _ = tx_clone.lock().unwrap().send(ev);
            })
            .expect("watcher seq 1 should start");

        // Advance to seq 2 (simulates StrictMode remount); stale stop(1) must NOT stop seq 2!
        let tx_clone2 = Arc::clone(&tx);
        watcher
            .watch(&dir.to_string_lossy(), Some(2), move |ev| {
                let _ = tx_clone2.lock().unwrap().send(ev);
            })
            .expect("watcher seq 2 should keep stream alive");
        watcher.stop_if_seq(Some(1));

        std::thread::sleep(Duration::from_millis(120));
        std::fs::write(dir.join("node_modules/ignored.js"), "ignored").unwrap();
        std::fs::write(dir.join("tracked.ts"), "export const x = 1;").unwrap();

        let ev = rx
            .recv_timeout(Duration::from_secs(4))
            .expect("should receive debounced fs event even after stale stop(1)");
        assert!(
            ev.paths.iter().any(|p| p.ends_with("tracked.ts")),
            "expected tracked.ts in {:?}",
            ev.paths
        );
        assert!(
            !ev.paths.iter().any(|p| p.contains("node_modules")),
            "node_modules should be filtered out: {:?}",
            ev.paths
        );

        watcher.stop_if_seq(Some(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_14_ignores_atomic_temp_and_backup_files_and_strips_case_insensitively() {
        let root = Path::new("/Users/Demo/Target/Project");
        assert!(classify_event_path(&root.join("src/.abliterated-write.tmp.123.456.0"), root, &[]).0);
        assert!(classify_event_path(&root.join("src/.abliterated-replace.tmp.123.456.0"), root, &[]).0);
        assert!(classify_event_path(&root.join("src/app.ts.abliterated.bak.123.0"), root, &[]).0);
        assert!(classify_event_path(&root.join(".abliteratedrules.tmp.123.0"), root, &[]).0);
        assert!(classify_event_path(&root.join(".abliteratedrules.bak.123.0"), root, &[]).0);
        assert!(classify_event_path(&root.join("NODE_MODULES/pkg/index.js"), root, &[]).0);
        assert!(!classify_event_path(&root.join("src/app.ts"), root, &[]).0);

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let diff_case = Path::new("/users/demo/target/project/src/main.rs");
            let rel = strip_prefix_cross_platform(diff_case, root).expect("case-insensitive prefix");
            assert_eq!(rel, Path::new("src/main.rs"));
            assert!(!classify_event_path(diff_case, root, &[]).0);
        }
    }
}
