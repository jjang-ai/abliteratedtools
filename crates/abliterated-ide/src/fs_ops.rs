// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{
    is_path_in_protected_dirs, is_protected_credential_path, normalize_path_for_compare,
    path_starts_with_platform, paths_equal_platform, protected_credential_dirs,
    strip_prefix_platform, try_resolve_path_for_security_check,
    validate_no_reserved_device_components,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FsError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Path does not exist: {0}")]
    NotFound(String),
    #[error("File too large to open in editor ({0} bytes)")]
    TooLarge(u64),
    #[error("CONFLICT_MODIFIED_ON_DISK: file changed externally on disk (expected sha256 {expected}, found {actual})")]
    Conflict { expected: String, actual: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub extension: Option<String>,
}

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".next", "dist", ".turbo"];
const MAX_EDITOR_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB read cap
const MAX_WRITE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB write cap
const MAX_FLAT_WORKSPACE_FILES: usize = 10_000;
const MAX_FLAT_VISITED_ENTRIES: usize = 50_000;
const MAX_DUPLICATE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB duplicate cap
static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn reject_protected_fs(path: &Path) -> Result<(), FsError> {
    if is_protected_credential_path(path) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access to protected credential directory is denied",
        )));
    }
    Ok(())
}

const MAX_LIST_DIR_ENTRIES: usize = 5_000;

fn is_git_metadata_component(seg: &std::ffi::OsStr) -> bool {
    let lower = seg.to_string_lossy().to_ascii_lowercase();
    lower == ".git" || lower.starts_with(".git:")
}

fn sanitize_fs_path_input(raw: &str) -> Result<std::path::PathBuf, String> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err("Invalid empty or NUL-containing path".into());
    }
    let cleaned = abliterated_platform::strip_non_root_trailing_separators(Path::new(raw));
    validate_no_reserved_device_components(&cleaned)?;
    #[cfg(windows)]
    {
        if cleaned.components().any(|c| match c {
            std::path::Component::Normal(s) => s.to_string_lossy().contains(':'),
            _ => false,
        }) {
            return Err("Refusing Windows NTFS Alternate Data Stream (':') path".into());
        }
    }
    Ok(cleaned)
}

pub fn list_directory(dir_path: &str, show_hidden: bool) -> Result<Vec<FileEntry>, FsError> {
    if dir_path.trim().is_empty() || dir_path.contains('\0') {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid directory path",
        )));
    }
    let path = Path::new(dir_path);
    if !path.exists() {
        return Err(FsError::NotFound(dir_path.to_string()));
    }
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(path, &protected) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access to protected credential directory is denied",
        )));
    }

    let mut entries = Vec::new();
    let mut scanned = 0usize;
    for item in fs::read_dir(path)? {
        scanned += 1;
        if scanned > MAX_LIST_DIR_ENTRIES || entries.len() >= MAX_LIST_DIR_ENTRIES {
            break;
        }
        let item = item?;
        let name = item.file_name().to_string_lossy().to_string();
        if !show_hidden
            && name.starts_with('.')
            && !matches!(
                name.as_str(),
                ".env.example" | ".gitignore" | ".abliteratedrules" | ".abliteratedignore"
            )
        {
            continue;
        }
        let item_path = item.path();
        if is_path_in_protected_dirs(&item_path, &protected) {
            continue;
        }
        // Follow valid non-protected symlinks so symlinked directories classify as directories,
        // while broken symlinks are gracefully skipped instead of aborting the listing.
        let Ok(meta) = fs::metadata(&item_path) else {
            continue;
        };
        let is_dir = meta.is_dir();
        if is_dir && SKIP_DIRS.iter().any(|skip| name.eq_ignore_ascii_case(skip)) {
            continue;
        }
        let full_path = item_path.to_string_lossy().to_string();
        let extension = if is_dir {
            None
        } else {
            item_path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
        };

        entries.push(FileEntry {
            name,
            path: full_path,
            is_dir,
            size: if is_dir { 0 } else { meta.len() },
            extension,
        });
    }

    entries.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });

    Ok(entries)
}

pub fn read_file_text(file_path: &str) -> Result<String, FsError> {
    let clean_path = sanitize_fs_path_input(file_path).map_err(|msg| {
        FsError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
    })?;
    let path = clean_path.as_path();
    reject_protected_fs(path)?;
    if !path.exists() {
        return Err(FsError::NotFound(file_path.to_string()));
    }
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to read non-regular file (FIFO, socket, or device)",
        )));
    }
    if meta.len() > MAX_EDITOR_BYTES {
        return Err(FsError::TooLarge(meta.len()));
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = open_opts.open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to read non-regular file",
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_EDITOR_BYTES + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_EDITOR_BYTES {
        return Err(FsError::TooLarge(buf.len() as u64));
    }
    String::from_utf8(buf).map_err(|e| {
        FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("File is not valid UTF-8: {e}"),
        ))
    })
}

fn path_has_git_component(path: &Path) -> bool {
    let has_git = |p: &Path| {
        p.components().any(|c| match c {
            std::path::Component::Normal(s) => is_git_metadata_component(s),
            _ => false,
        })
    };
    if has_git(path) {
        return true;
    }
    match try_resolve_path_for_security_check(path) {
        Ok(resolved) => has_git(&resolved),
        Err(_) => true, // Fail closed on symlink loops or >40-hop chains
    }
}

fn replace_file_atomically(tmp_path: &Path, target_path: &Path, seq: u64) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        match fs::symlink_metadata(target_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Refusing to overwrite symlink or non-regular file",
                    ));
                }
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let bak_path = target_path.with_extension(format!(
                    "abliterated.bak.{}.{nonce}.{seq}",
                    std::process::id()
                ));
                match fs::symlink_metadata(&bak_path) {
                    Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                        let _ = fs::remove_file(&bak_path);
                    }
                    Ok(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "Refusing to overwrite symlink or non-regular backup file",
                        ));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                fs::rename(target_path, &bak_path)?;
                match fs::rename(tmp_path, target_path) {
                    Ok(()) => {
                        let _ = fs::remove_file(&bak_path);
                        Ok(())
                    }
                    Err(e) => {
                        let _ = fs::rename(&bak_path, target_path);
                        Err(e)
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::rename(tmp_path, target_path),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = seq;
        fs::rename(tmp_path, target_path)
    }
}

pub fn write_file_text(file_path: &str, content: &str) -> Result<(), FsError> {
    write_file_text_cas(file_path, content, None)
}

/// Atomically writes UTF-8 text to `file_path`, optionally checking that the current on-disk file
/// matches `expected_sha256` right before replacing it (preventing user-save vs agent-patch TOCTOU clobbers).
pub fn write_file_text_cas(
    file_path: &str,
    content: &str,
    expected_sha256: Option<&str>,
) -> Result<(), FsError> {
    if content.len() > MAX_WRITE_BYTES {
        return Err(FsError::TooLarge(content.len() as u64));
    }
    let cleaned_path = sanitize_fs_path_input(file_path).map_err(|msg| {
        FsError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
    })?;
    let path = cleaned_path.as_path();
    let file_name = path.file_name().ok_or_else(|| {
        FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid target filename",
        ))
    })?;
    if is_git_metadata_component(file_name) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing direct write to .git metadata",
        )));
    }
    reject_protected_fs(path)?;
    if path_has_git_component(path) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing direct write inside .git metadata",
        )));
    }
    let existing_perms = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(FsError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Refusing to write through symlink or non-regular file",
                )));
            }
            Some(meta.permissions())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(FsError::Io(e)),
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if parent != Path::new(".") {
        reject_protected_fs(parent)?;
        fs::create_dir_all(parent)?;
    }
    // Canonicalize parent after creation and anchor both temp file and rename target
    // on canon_parent so symlinked ancestors cannot redirect writes into .git or protected stores.
    let canon_parent = fs::canonicalize(parent)?;
    reject_protected_fs(&canon_parent)?;
    if path_has_git_component(&canon_parent) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing direct write inside .git metadata",
        )));
    }
    let target_path = canon_parent.join(file_name);
    reject_protected_fs(&target_path)?;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(
        ".abliterated-write.tmp.{}.{}.{}",
        std::process::id(),
        nonce,
        seq
    ));

    let write_res: std::io::Result<()> = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        #[cfg(unix)]
        if let Some(perms) = existing_perms {
            file.set_permissions(perms)?;
        }
        #[cfg(not(unix))]
        let _ = existing_perms;
        file.sync_all()?;
        drop(file);
        match fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Refusing to write through symlink or non-regular file",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if let Some(exp_hex) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
            let mut hasher = Sha256::new();
            match fs::read(&target_path) {
                Ok(cur_bytes) => {
                    hasher.update(&cur_bytes);
                    let actual_hex = hex::encode(hasher.finalize());
                    if !actual_hex.eq_ignore_ascii_case(exp_hex) {
                        return Err(std::io::Error::other(format!(
                            "CONFLICT_MODIFIED_ON_DISK: expected sha256 {exp_hex}, found {actual_hex}"
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(std::io::Error::other(format!(
                        "CONFLICT_MODIFIED_ON_DISK: expected sha256 {exp_hex}, file removed on disk"
                    )));
                }
                Err(e) => return Err(e),
            }
        }
        replace_file_atomically(&tmp_path, &target_path, seq)
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        let msg = err.to_string();
        if msg.starts_with("CONFLICT_MODIFIED_ON_DISK:") {
            let exp = expected_sha256.unwrap_or_default().to_string();
            return Err(FsError::Conflict {
                expected: exp,
                actual: msg,
            });
        }
        return Err(FsError::Io(err));
    }
    Ok(())
}

pub fn create_entry(entry_path: &str, is_dir: bool, workspace_root: &str) -> Result<(), FsError> {
    if entry_path.trim().is_empty()
        || entry_path.contains('\0')
        || workspace_root.trim().is_empty()
        || workspace_root.contains('\0')
    {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid path or workspace root",
        )));
    }
    let root_cleaned = sanitize_fs_path_input(workspace_root).map_err(|msg| {
        FsError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
    })?;
    let root_path = root_cleaned.as_path();
    reject_protected_fs(root_path)?;
    let canon_root = fs::canonicalize(root_path)?;
    reject_protected_fs(&canon_root)?;

    let raw_cleaned = sanitize_fs_path_input(entry_path).map_err(|msg| {
        FsError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
    })?;
    let raw_path = raw_cleaned.as_path();
    if raw_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing path traversal ('..') during entry creation",
        )));
    }
    reject_protected_fs(raw_path)?;
    if path_has_git_component(raw_path) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing direct entry creation inside .git metadata",
        )));
    }

    // Walk up to the deepest existing ancestor so symlinked parent escapes cannot bypass confinement
    let mut missing_segments: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = raw_path;
    let canon_existing = loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && missing_segments.is_empty() {
                    return Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "Refusing to create entry over existing symbolic link",
                    )));
                }
                break fs::canonicalize(cursor)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(seg) = cursor.file_name() else {
                    return Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Refusing entry creation outside active workspace root",
                    )));
                };
                if is_git_metadata_component(seg) {
                    return Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Refusing direct entry creation inside .git metadata",
                    )));
                }
                missing_segments.push(seg.to_os_string());
                let Some(parent) = cursor.parent() else {
                    return Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Refusing entry creation outside active workspace root",
                    )));
                };
                cursor = parent;
            }
            Err(e) => return Err(FsError::Io(e)),
        }
    };

    if !path_starts_with_platform(&canon_existing, &canon_root) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing entry creation outside active workspace root",
        )));
    }

    let mut path = canon_existing;
    for seg in missing_segments.into_iter().rev() {
        path.push(seg);
    }

    if paths_equal_platform(&path, &canon_root) || !path_starts_with_platform(&path, &canon_root) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing entry creation on or outside active workspace root",
        )));
    }
    reject_protected_fs(&path)?;
    if path_touches_git_dir(&path, &canon_root) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing direct entry creation inside .git metadata",
        )));
    }

    if is_dir {
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "Refusing to create directory over existing symlink or file",
                    )));
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(FsError::Io(e)),
        }
        fs::create_dir_all(&path)?;
    } else {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err(FsError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("Entry already exists: {}", path.display()),
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(FsError::Io(e)),
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                reject_protected_fs(parent)?;
                fs::create_dir_all(parent)?;
            }
        }
        // Exclusive O_EXCL creation refuses dangling symlinks atomically at the OS level
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
    }
    Ok(())
}

pub fn list_workspace_files_flat(root_path: &str, limit: usize) -> Result<Vec<String>, FsError> {
    let path = Path::new(root_path);
    if !path.exists() {
        return Err(FsError::NotFound(root_path.to_string()));
    }
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(path, &protected) {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access to protected credential directory is denied",
        )));
    }
    let effective_limit = limit.min(MAX_FLAT_WORKSPACE_FILES);
    if effective_limit == 0 {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    let mut visited_entries = 0usize;
    let root_buf = path.to_path_buf();
    let root_filter = root_buf.clone();
    let walker = ignore::WalkBuilder::new(&root_buf)
        .hidden(false)
        .git_ignore(true)
        .max_depth(Some(8))
        .filter_entry(move |e| {
            let rel = strip_prefix_platform(e.path(), &root_filter)
                .unwrap_or_else(|| e.path().to_path_buf());
            !has_skipped_component(&rel) && !is_path_in_protected_dirs(e.path(), &protected)
        })
        .build();

    for entry in walker.flatten() {
        visited_entries += 1;
        if visited_entries > MAX_FLAT_VISITED_ENTRIES {
            break;
        }
        if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            let rel = strip_prefix_platform(entry.path(), &root_buf)
                .unwrap_or_else(|| entry.path().to_path_buf());
            if has_skipped_component(&rel) {
                continue;
            }
            files.push(
                normalize_path_for_compare(entry.path())
                    .to_string_lossy()
                    .to_string(),
            );
            if files.len() >= effective_limit {
                break;
            }
        }
    }
    Ok(files)
}

pub fn has_skipped_component(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        SKIP_DIRS.iter().any(|skip| s.eq_ignore_ascii_case(skip))
    })
}

fn path_touches_git_dir(path: &Path, canon_root: &Path) -> bool {
    let has_ci_git = |p: &Path| {
        strip_prefix_platform(p, canon_root)
            .map(|rel| {
                rel.components().any(|c| match c {
                    std::path::Component::Normal(s) => is_git_metadata_component(s),
                    _ => false,
                })
            })
            .unwrap_or(false)
    };
    if has_ci_git(path) {
        return true;
    }
    let Ok(resolved) = try_resolve_path_for_security_check(path) else {
        return true; // Fail closed on symlink loops or >40-hop chains
    };
    let norm_resolved = normalize_path_for_compare(&resolved);
    has_ci_git(&resolved) || has_ci_git(&norm_resolved)
}

fn ensure_confined_inside_root(target: &Path, workspace_root: &Path) -> Result<std::path::PathBuf, String> {
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| format!("Failed to resolve workspace root: {e}"))?;
    if is_protected_credential_path(&canon_root) || is_protected_credential_path(target) {
        return Err("Refusing operation inside protected credential directory".into());
    }
    let canon_target = fs::canonicalize(target)
        .map_err(|e| format!("Target path not found or inaccessible: {e}"))?;
    if !path_starts_with_platform(&canon_target, &canon_root) {
        return Err("Refusing operation outside active workspace root".into());
    }
    if paths_equal_platform(&canon_target, &canon_root) {
        return Err("Refusing destructive operation on workspace root itself".into());
    }
    if is_protected_credential_path(&canon_target) {
        return Err("Refusing operation inside protected credential directory".into());
    }
    if path_touches_git_dir(&canon_target, &canon_root) {
        return Err("Refusing direct mutation inside .git metadata".into());
    }
    Ok(canon_target)
}

/// Resolves an entry inside `workspace_root` WITHOUT following the entry itself if it is a symlink.
/// Returns `(resolved_path, is_symlink)` so delete/rename operate on the symlink itself rather than its target.
fn resolve_confined_entry_no_follow(
    target: &Path,
    workspace_root: &Path,
) -> Result<(std::path::PathBuf, bool), String> {
    let cleaned_target = abliterated_platform::strip_non_root_trailing_separators(target);
    let cleaned_root = abliterated_platform::strip_non_root_trailing_separators(workspace_root);
    let target = cleaned_target.as_path();
    let workspace_root = cleaned_root.as_path();
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| format!("Failed to resolve workspace root: {e}"))?;
    if is_protected_credential_path(&canon_root) {
        return Err("Refusing operation inside protected credential directory".into());
    }
    let meta = fs::symlink_metadata(target)
        .map_err(|e| format!("Target path not found or inaccessible: {e}"))?;
    if meta.file_type().is_symlink() {
        let parent = target
            .parent()
            .ok_or_else(|| "Symlink has no parent directory".to_string())?;
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| format!("Failed to resolve symlink parent: {e}"))?;
        if !path_starts_with_platform(&canon_parent, &canon_root) {
            return Err("Refusing operation on symlink outside active workspace root".into());
        }
        if is_protected_credential_path(&canon_parent) {
            return Err("Refusing operation inside protected credential directory".into());
        }
        let name = target
            .file_name()
            .ok_or_else(|| "Symlink has no file name".to_string())?;
        let link_path = canon_parent.join(name);
        if path_touches_git_dir(&link_path, &canon_root) {
            return Err("Refusing direct mutation inside .git metadata".into());
        }
        Ok((link_path, true))
    } else {
        let canon = ensure_confined_inside_root(target, workspace_root)?;
        Ok((canon, false))
    }
}

pub fn rename_entry(old_path: &str, new_path: &str, workspace_root: &str) -> Result<String, String> {
    let root_buf = sanitize_fs_path_input(workspace_root)?;
    let old_buf = sanitize_fs_path_input(old_path)?;
    let dst_raw = sanitize_fs_path_input(new_path)?;
    let (src, _is_link) = resolve_confined_entry_no_follow(&old_buf, &root_buf)?;
    let canon_root = fs::canonicalize(&root_buf).map_err(|e| e.to_string())?;
    let dst_parent = dst_raw
        .parent()
        .ok_or_else(|| "Destination path has no parent directory".to_string())?;
    let canon_parent = fs::canonicalize(dst_parent)
        .map_err(|e| format!("Destination parent does not exist: {e}"))?;
    if !path_starts_with_platform(&canon_parent, &canon_root) {
        return Err("Refusing to move entry outside active workspace root".into());
    }
    let file_name = dst_raw
        .file_name()
        .ok_or_else(|| "Destination filename is empty".to_string())?;
    let dst = canon_parent.join(file_name);
    if is_protected_credential_path(&dst) {
        return Err("Refusing to move entry into protected credential directory".into());
    }
    if path_touches_git_dir(&dst, &canon_root) {
        return Err("Refusing to move entry into .git metadata".into());
    }
    match fs::symlink_metadata(&dst) {
        Ok(dst_meta) => {
            let is_case_only_same_entry = {
                if cfg!(any(target_os = "macos", target_os = "windows"))
                    && paths_equal_platform(&src, &dst)
                    && src != dst
                {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        fs::symlink_metadata(&src)
                            .map(|sm| sm.dev() == dst_meta.dev() && sm.ino() == dst_meta.ino())
                            .unwrap_or(false)
                    }
                    #[cfg(not(unix))]
                    {
                        // On Windows, a directory with per-directory case sensitivity enabled
                        // (`fsutil file setCaseSensitiveInfo`) can hold distinct `Foo` and `foo` files.
                        // `fs::canonicalize` calls `GetFinalPathNameByHandleW` which returns the exact
                        // on-disk casing for each entry, so distinct files differ byte-for-byte while
                        // case-only aliases of the same entry resolve to identical paths.
                        let src_is_symlink = fs::symlink_metadata(&src)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(true);
                        if src_is_symlink || dst_meta.file_type().is_symlink() {
                            false
                        } else {
                            match (fs::canonicalize(&src), fs::canonicalize(&dst)) {
                                (Ok(cs), Ok(cd)) => cs == cd,
                                _ => false,
                            }
                        }
                    }
                } else {
                    let _ = dst_meta;
                    false
                }
            };
            if !is_case_only_same_entry {
                return Err(format!("Destination already exists: {}", dst.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot inspect destination '{}': {e}", dst.display())),
    }
    fs::rename(&src, &dst).map_err(|e| format!("Rename failed: {e}"))?;
    Ok(normalize_path_for_compare(&dst).to_string_lossy().to_string())
}

pub fn delete_entry(target_path: &str, workspace_root: &str) -> Result<(), String> {
    let clean_target = sanitize_fs_path_input(target_path)?;
    let clean_root = sanitize_fs_path_input(workspace_root)?;
    let (target, is_symlink) = resolve_confined_entry_no_follow(&clean_target, &clean_root)?;
    if is_symlink {
        #[cfg(windows)]
        {
            // On Windows, directory symlinks & NTFS junctions require `remove_dir` instead of `remove_file`.
            fs::remove_file(&target)
                .or_else(|_| fs::remove_dir(&target))
                .map_err(|e| format!("Failed to unlink symlink: {e}"))?;
        }
        #[cfg(not(windows))]
        {
            fs::remove_file(&target).map_err(|e| format!("Failed to unlink symlink: {e}"))?;
        }
        return Ok(());
    }
    let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        fs::remove_dir_all(&target).map_err(|e| format!("Failed to delete folder: {e}"))?;
    } else {
        fs::remove_file(&target).map_err(|e| format!("Failed to delete file: {e}"))?;
    }
    Ok(())
}

pub fn duplicate_entry(source_path: &str, workspace_root: &str) -> Result<String, String> {
    let clean_source = sanitize_fs_path_input(source_path)?;
    let clean_root = sanitize_fs_path_input(workspace_root)?;
    let (src, is_symlink) = resolve_confined_entry_no_follow(&clean_source, &clean_root)?;
    if is_symlink {
        return Err("Refusing to duplicate symbolic link".into());
    }
    let meta = fs::symlink_metadata(&src)
        .map_err(|e| format!("Failed inspecting source entry: {e}"))?;
    if meta.is_dir() {
        return duplicate_directory_bounded(&src, &clean_root);
    }
    if !meta.is_file() {
        return Err("Duplicate is supported for regular files and directories only".into());
    }
    if meta.len() > MAX_DUPLICATE_BYTES {
        return Err(format!(
            "Source file exceeds {} MiB duplicate safety limit ({} bytes)",
            MAX_DUPLICATE_BYTES / (1024 * 1024),
            meta.len()
        ));
    }
    let parent = src
        .parent()
        .ok_or_else(|| "Source file has no parent directory".to_string())?;
    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("copy");
    let ext = src.extension().and_then(|s| s.to_str());

    for n in 1..=99 {
        let suffix = if n == 1 {
            ".copy".to_string()
        } else {
            format!(".copy{n}")
        };
        let candidate_name = match ext {
            Some(e) => format!("{stem}{suffix}.{e}"),
            None => format!("{stem}{suffix}"),
        };
        let candidate = parent.join(candidate_name);
        // Atomic exclusive O_EXCL creation prevents TOCTOU races and dangling symlink writes
        let mut dst_file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Failed creating duplicate file: {e}")),
        };
        let mut src_opts = fs::OpenOptions::new();
        src_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            src_opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        let src_file = match src_opts.open(&src) {
            Ok(f) => f,
            Err(e) => {
                drop(dst_file);
                let _ = fs::remove_file(&candidate);
                return Err(format!("Failed opening source file: {e}"));
            }
        };
        // Re-verify opened descriptor against initial lstat metadata to close symlink/FIFO TOCTOU
        let open_meta = match src_file.metadata() {
            Ok(m) => m,
            Err(e) => {
                drop(dst_file);
                let _ = fs::remove_file(&candidate);
                return Err(format!("Failed inspecting opened source file: {e}"));
            }
        };
        let same_inode = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                open_meta.dev() == meta.dev() && open_meta.ino() == meta.ino()
            }
            #[cfg(not(unix))]
            {
                true
            }
        };
        if !open_meta.is_file() || !same_inode || open_meta.len() > MAX_DUPLICATE_BYTES {
            drop(dst_file);
            let _ = fs::remove_file(&candidate);
            return Err("Source file changed or is not a valid regular file during duplicate".into());
        }
        let copied = match std::io::copy(&mut src_file.take(MAX_DUPLICATE_BYTES + 1), &mut dst_file) {
            Ok(n) => n,
            Err(e) => {
                drop(dst_file);
                let _ = fs::remove_file(&candidate);
                return Err(format!("Failed copying duplicate file: {e}"));
            }
        };
        if copied > MAX_DUPLICATE_BYTES {
            drop(dst_file);
            let _ = fs::remove_file(&candidate);
            return Err("Source file grew beyond duplicate safety limit during copy".into());
        }
        drop(dst_file);
        return Ok(normalize_path_for_compare(&candidate).to_string_lossy().to_string());
    }
    Err("Too many duplicate copies exist".into())
}

fn duplicate_directory_bounded(src_dir: &Path, clean_root: &Path) -> Result<String, String> {
    const MAX_DIR_COPY_ENTRIES: usize = 500;
    const MAX_DIR_COPY_BYTES: u64 = 50 * 1024 * 1024;
    if src_dir == clean_root {
        return Err("Cannot duplicate the workspace root directory itself".into());
    }
    let parent = src_dir
        .parent()
        .ok_or_else(|| "Source folder has no parent directory".to_string())?;
    let base_name = src_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("folder");
    let mut dest_dir: Option<std::path::PathBuf> = None;
    for n in 1..=99 {
        let suffix = if n == 1 {
            "-copy".to_string()
        } else {
            format!("-copy{n}")
        };
        let candidate = parent.join(format!("{base_name}{suffix}"));
        if fs::symlink_metadata(&candidate).is_err() {
            fs::create_dir(&candidate)
                .map_err(|e| format!("Failed creating duplicate folder: {e}"))?;
            dest_dir = Some(candidate);
            break;
        }
    }
    let dest = dest_dir.ok_or_else(|| "Too many duplicate folder copies exist".to_string())?;
    let mut entries_copied = 0usize;
    let mut bytes_copied = 0u64;

    fn copy_recursive(
        from: &Path,
        to: &Path,
        entries: &mut usize,
        bytes: &mut u64,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 24 {
            return Err("Source folder exceeds maximum copy depth (24)".into());
        }
        let read_dir = fs::read_dir(from).map_err(|e| format!("Failed reading folder: {e}"))?;
        for item in read_dir {
            let entry = item.map_err(|e| format!("Failed listing folder entry: {e}"))?;
            let name = entry.file_name();
            if name == ".git" || name == ".abliterated-worktrees" {
                continue;
            }
            let src_path = entry.path();
            let meta = fs::symlink_metadata(&src_path)
                .map_err(|e| format!("Failed inspecting entry: {e}"))?;
            if meta.file_type().is_symlink() {
                continue; // skip symlinks safely
            }
            *entries += 1;
            if *entries > MAX_DIR_COPY_ENTRIES {
                return Err(format!(
                    "Folder exceeds maximum {MAX_DIR_COPY_ENTRIES} entries duplicate safety limit"
                ));
            }
            let dst_path = to.join(&name);
            if meta.is_dir() {
                fs::create_dir(&dst_path)
                    .map_err(|e| format!("Failed creating subfolder: {e}"))?;
                copy_recursive(&src_path, &dst_path, entries, bytes, depth + 1)?;
            } else if meta.is_file() {
                if meta.len() > MAX_DUPLICATE_BYTES {
                    return Err("Folder contains a file exceeding duplicate size limit".into());
                }
                let src_f = fs::File::open(&src_path)
                    .map_err(|e| format!("Failed opening source file: {e}"))?;
                let mut dst_f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dst_path)
                    .map_err(|e| format!("Failed creating duplicate file: {e}"))?;
                let n = std::io::copy(&mut src_f.take(MAX_DUPLICATE_BYTES + 1), &mut dst_f)
                    .map_err(|e| format!("Failed copying file: {e}"))?;
                *bytes = bytes.saturating_add(n);
                if *bytes > MAX_DIR_COPY_BYTES {
                    return Err("Folder copy exceeds 50 MiB total safety limit".into());
                }
            }
        }
        Ok(())
    }

    if let Err(err) = copy_recursive(src_dir, &dest, &mut entries_copied, &mut bytes_copied, 0) {
        let _ = fs::remove_dir_all(&dest);
        return Err(err);
    }
    Ok(normalize_path_for_compare(&dest)
        .to_string_lossy()
        .to_string())
}

pub fn reveal_in_file_manager(target_path: &str) -> Result<(), String> {
    let clean_input = sanitize_fs_path_input(target_path)?;
    let path = clean_input.as_path();
    if is_protected_credential_path(path) {
        return Err("Refusing to reveal protected credential path".into());
    }
    if !path.exists() {
        return Err(format!("Path does not exist: {target_path}"));
    }
    let canon = fs::canonicalize(path).map_err(|e| e.to_string())?;
    if is_protected_credential_path(&canon) {
        return Err("Refusing to reveal protected credential path".into());
    }
    #[cfg(target_os = "macos")]
    {
        let open_bin = abliterated_platform::resolve_in_path("open")
            .unwrap_or_else(|| std::path::PathBuf::from("/usr/bin/open"));
        let status = std::process::Command::new(&open_bin)
            .arg("-R")
            .arg("--")
            .arg(&canon)
            .status()
            .map_err(|e| format!("Failed to reveal in Finder: {e}"))?;
        if !status.success() {
            return Err(format!("Finder reveal exited with status {status}"));
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let clean = normalize_path_for_compare(&canon)
            .to_string_lossy()
            .to_string();
        if clean.contains('"') || clean.chars().any(char::is_control) {
            return Err("Refusing to reveal path containing quotes or control characters".into());
        }
        let explorer_bin = abliterated_platform::resolve_in_path("explorer.exe")
            .ok_or_else(|| "Windows explorer.exe was not found in trusted PATH".to_string())?;
        let mut cmd = std::process::Command::new(&explorer_bin);
        if clean.ends_with('\\') {
            // Drive roots (e.g. `C:\`) cannot be passed to `/select,"C:\"` because `\"` escapes the quote.
            cmd.arg(&clean);
        } else {
            cmd.raw_arg(format!("/select,\"{clean}\""));
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to reveal in Explorer: {e}"))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = if canon.is_dir() {
            canon.as_path()
        } else {
            canon.parent().unwrap_or(canon.as_path())
        };
        let xdg_bin = abliterated_platform::resolve_in_path("xdg-open")
            .ok_or_else(|| "xdg-open executable was not found in trusted PATH".to_string())?;
        let mut child = std::process::Command::new(&xdg_bin)
            .arg(dir)
            .spawn()
            .map_err(|e| format!("Failed to reveal in file manager: {e}"))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn confines_delete_rename_and_duplicate_inside_workspace() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("abliterated-fs-test-{nonce}"));
        let outside = std::env::temp_dir().join(format!("abliterated-fs-out-{nonce}.txt"));
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(&outside, "outside").unwrap();

        let file = root.join("hello.txt");
        fs::write(&file, "world").unwrap();

        let root_str = root.to_string_lossy().to_string();
        let file_str = file.to_string_lossy().to_string();
        let outside_str = outside.to_string_lossy().to_string();

        // Must refuse deleting outside workspace or workspace root itself
        assert!(delete_entry(&outside_str, &root_str).is_err());
        assert!(delete_entry(&root_str, &root_str).is_err());

        // Must refuse renaming into .git metadata
        let git_target = root.join(".git").join("evil").to_string_lossy().to_string();
        assert!(rename_entry(&file_str, &git_target, &root_str).is_err());

        // Must refuse direct write_file_text and create_entry inside .git metadata, while allowing .gitignore
        let git_hook = root.join(".git").join("hooks").join("pre-commit").to_string_lossy().to_string();
        assert!(write_file_text(&git_hook, "#!/bin/sh\n").is_err());
        assert!(create_entry(&git_hook, false, &root_str).is_err());
        let git_subdir = root.join(".git").join("custom").to_string_lossy().to_string();
        assert!(create_entry(&git_subdir, true, &root_str).is_err());
        let gitignore = root.join(".gitignore").to_string_lossy().to_string();
        assert!(write_file_text(&gitignore, "target/\n").is_ok());

        // create_entry must strictly confine inside workspace_root (block .., outside abs, and workspace root)
        let traversal_file = format!("{root_str}/../abliterated-w20-escape-{nonce}.sh");
        assert!(create_entry(&traversal_file, false, &root_str).is_err());
        let abs_outside = std::env::temp_dir()
            .join(format!("abliterated-w20-abs-escape-{nonce}.txt"))
            .to_string_lossy()
            .to_string();
        assert!(create_entry(&abs_outside, false, &root_str).is_err());
        assert!(create_entry(&root_str, true, &root_str).is_err());
        let valid_nested = root.join("nested").join("ok.txt").to_string_lossy().to_string();
        assert!(create_entry(&valid_nested, false, &root_str).is_ok());
        assert!(Path::new(&valid_nested).exists());

        // Duplicate & rename succeed inside workspace
        let dup = duplicate_entry(&file_str, &root_str).expect("duplicate");
        assert!(Path::new(&dup).exists());
        let renamed_target = root.join("renamed.txt").to_string_lossy().to_string();
        let renamed = rename_entry(&dup, &renamed_target, &root_str).expect("rename");
        assert!(Path::new(&renamed).exists());
        assert!(!Path::new(&dup).exists());

        // Delete succeeds inside workspace
        delete_entry(&renamed, &root_str).expect("delete");
        assert!(!Path::new(&renamed).exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Deleting a symlink to a real directory must only unlink the symlink, never wipe the real dir
            let real_dir = root.join("real_dir");
            fs::create_dir_all(&real_dir).unwrap();
            let marker = real_dir.join("keep.txt");
            fs::write(&marker, "keep").unwrap();
            let link_dir = root.join("link_dir");
            symlink(&real_dir, &link_dir).unwrap();
            delete_entry(&link_dir.to_string_lossy(), &root_str).expect("unlink symlink");
            assert!(fs::symlink_metadata(&link_dir).is_err());
            assert!(marker.exists());

            // Duplicate must skip a dangling symlink named hello.copy.txt rather than writing outside
            let dangling = root.join("hello.copy.txt");
            let ext_victim = std::env::temp_dir().join(format!("abliterated-dangling-{nonce}.txt"));
            symlink(&ext_victim, &dangling).unwrap();
            let safe_dup = duplicate_entry(&file_str, &root_str).expect("safe dup skips dangling");
            assert!(safe_dup.ends_with("hello.copy2.txt"));
            assert!(!ext_victim.exists());

            // Dangling symlink pointing outside workspace must be rejected by create_entry & write_file_text
            let ext_create_victim = std::env::temp_dir().join(format!("abliterated-create-dangling-{nonce}.txt"));
            let dangling_create = root.join("dangling_create.txt");
            symlink(&ext_create_victim, &dangling_create).unwrap();
            let dangling_create_str = dangling_create.to_string_lossy().to_string();
            assert!(create_entry(&dangling_create_str, false, &root_str).is_err());
            assert!(write_file_text(&dangling_create_str, "escaped").is_err());
            assert!(!ext_create_victim.exists());

            // Symlinked directory inside workspace pointing outside must be rejected by create_entry
            let ext_dir = std::env::temp_dir().join(format!("abliterated-w20-extdir-{nonce}"));
            fs::create_dir_all(&ext_dir).unwrap();
            let sym_escape_dir = root.join("escape_link_dir");
            symlink(&ext_dir, &sym_escape_dir).unwrap();
            let escaped_child = sym_escape_dir.join("pwn.txt").to_string_lossy().to_string();
            assert!(create_entry(&escaped_child, false, &root_str).is_err());
            assert!(!ext_dir.join("pwn.txt").exists());
            let _ = fs::remove_dir_all(&ext_dir);

            // Symlink source must be refused by duplicate_entry
            let link_src = root.join("link_to_hello.txt");
            symlink(&file, &link_src).unwrap();
            assert!(duplicate_entry(&link_src.to_string_lossy(), &root_str).is_err());

            // Case-insensitive .GIT protection
            let upper_git = root.join(".GIT");
            let _ = fs::create_dir_all(&upper_git);
            let upper_git_target = upper_git.join("hooks").to_string_lossy().to_string();
            assert!(rename_entry(&file_str, &upper_git_target, &root_str).is_err());

            // Dangling symlink pointing into .git/hooks/pre-commit must be rejected by write_file_text & create_entry
            let git_hook_target = root.join(".git").join("hooks").join("pre-commit");
            let git_dangling = root.join("evil_hook_link");
            symlink(&git_hook_target, &git_dangling).unwrap();
            let git_dangling_str = git_dangling.to_string_lossy().to_string();
            assert!(write_file_text(&git_dangling_str, "#!/bin/sh\necho pwn\n").is_err());
            assert!(create_entry(&git_dangling_str, false, &root_str).is_err());
            assert!(!git_hook_target.exists());
        }

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(&outside);
    }

    #[test]
    fn lists_workspace_files_even_under_skipped_ancestor_directory() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let outer = std::env::temp_dir().join(format!("abliterated-ancestor-{nonce}"));
        let ws = outer.join("target").join("client-app");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("target")).unwrap();
        fs::write(ws.join("src").join("index.ts"), "export const ok = 1;\n").unwrap();
        fs::write(ws.join("target").join("ignored.bin"), "ignored").unwrap();

        let files = list_workspace_files_flat(&ws.to_string_lossy(), 100).expect("list");
        assert!(
            files.iter().any(|p| p.ends_with("index.ts")),
            "Files inside workspace under ancestor 'target/' must not be skipped: {files:?}"
        );
        assert!(
            !files.iter().any(|p| p.ends_with("ignored.bin")),
            "Nested workspace 'target/' dir must still be skipped: {files:?}"
        );

        let _ = fs::remove_dir_all(&outer);
    }

    #[test]
    fn write_file_text_atomic_overwrite_preserves_permissions_and_leaves_no_temp_files() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-atomic-write-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("script.sh");
        let target_str = target.to_string_lossy().to_string();

        write_file_text(&target_str, "#!/bin/sh\necho v1\n").expect("initial atomic write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        }
        write_file_text(&target_str, "#!/bin/sh\necho v2\n").expect("atomic overwrite");
        assert_eq!(fs::read_to_string(&target).unwrap(), "#!/bin/sh\necho v2\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "atomic overwrite must preserve Unix file mode");
        }
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1, "no leftover temp files should remain");

        // limit == 0 returns empty immediately
        let zero = list_workspace_files_flat(&dir.to_string_lossy(), 0).expect("limit 0");
        assert!(zero.is_empty(), "limit 0 must return empty vec");

        // symlink cycles fail CLOSED in .git guards
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let cyc_a = dir.join("git_cyc_a");
            let cyc_b = dir.join("git_cyc_b");
            symlink(&cyc_b, &cyc_a).unwrap();
            symlink(&cyc_a, &cyc_b).unwrap();
            assert!(
                path_has_git_component(&cyc_a),
                "path_has_git_component must fail closed on symlink cycle"
            );
            assert!(
                path_touches_git_dir(&cyc_a, &dir),
                "path_touches_git_dir must fail closed on symlink cycle"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_23_trailing_slash_dir_symlinks_case_rename_and_list_dir_symlinks() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ws = std::env::temp_dir().join(format!("abliterated-w23-fs-{nonce}"));
        let real_dir = ws.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let precious = real_dir.join("keep.txt");
        fs::write(&precious, "precious data").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // list_directory classifies valid non-protected directory symlink as is_dir == true
            let dir_link = ws.join("link_dir");
            symlink(&real_dir, &dir_link).unwrap();
            let listed = list_directory(&ws.to_string_lossy(), false).expect("list dir");
            let sym_entry = listed.iter().find(|e| e.name == "link_dir").expect("link_dir listed");
            assert!(sym_entry.is_dir, "valid directory symlink must classify as is_dir");

            // rename_entry with trailing slash moves ONLY the symlink, leaving real_dir intact
            let link_with_slash = format!("{}/", dir_link.display());
            let moved_link = ws.join("moved_link");
            rename_entry(&link_with_slash, &moved_link.to_string_lossy(), &ws.to_string_lossy())
                .expect("rename symlink with trailing slash");
            assert!(real_dir.exists() && precious.exists(), "real_dir must remain untouched after renaming symlink/");
            assert!(fs::symlink_metadata(&moved_link).unwrap().file_type().is_symlink());

            // delete_entry with trailing slash unlinks ONLY the symlink, leaving real_dir intact
            let moved_with_slash = format!("{}/", moved_link.display());
            delete_entry(&moved_with_slash, &ws.to_string_lossy())
                .expect("delete symlink with trailing slash");
            assert!(!moved_link.exists(), "symlink itself should be unlinked");
            assert!(real_dir.exists() && precious.exists(), "real_dir must NOT be recursively wiped");
        }

        // case-only rename works cleanly on macOS/Windows while distinct overwrites still fail
        let lower_file = ws.join("sample.ts");
        let upper_file = ws.join("Sample.ts");
        let other_file = ws.join("other.ts");
        fs::write(&lower_file, "export const a = 1;").unwrap();
        fs::write(&other_file, "export const b = 2;").unwrap();
        assert!(
            rename_entry(&lower_file.to_string_lossy(), &other_file.to_string_lossy(), &ws.to_string_lossy()).is_err(),
            "overwriting distinct file must fail"
        );
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            rename_entry(&lower_file.to_string_lossy(), &upper_file.to_string_lossy(), &ws.to_string_lossy())
                .expect("case-only rename must succeed on macOS/Windows");
            let names: Vec<String> = fs::read_dir(&ws)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            assert!(names.iter().any(|n| n == "Sample.ts"), "expected Sample.ts in {names:?}");
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let _ = upper_file;

        // .git: stream prefixes are refused cross-platform
        assert!(
            create_entry(&ws.join(".git:payload").to_string_lossy(), false, &ws.to_string_lossy()).is_err(),
            ".git: stream entry must be blocked"
        );
        assert!(
            write_file_text(&ws.join(".git:payload").to_string_lossy(), "nope").is_err(),
            ".git: stream write must be blocked"
        );

        // read_file_text sanitizes NUL/empty paths and rejects Unix FIFOs non-blockingly
        assert!(read_file_text("").is_err());
        assert!(read_file_text("bad\0path").is_err());
        #[cfg(unix)]
        {
            let fifo = ws.join("pipe.fifo");
            let c_fifo = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            assert!(
                read_file_text(&fifo.to_string_lossy()).is_err(),
                "read_file_text must refuse FIFO non-blockingly"
            );
            assert!(
                duplicate_entry(&fifo.to_string_lossy(), &ws.to_string_lossy()).is_err(),
                "duplicate_entry must refuse FIFO non-blockingly"
            );
            // write_file_text must reject writes through a parent symlink pointing into .git
            let git_dir = ws.join(".git");
            fs::create_dir_all(&git_dir).unwrap();
            let git_link = ws.join("sneaky_parent");
            std::os::unix::fs::symlink(&git_dir, &git_link).unwrap();
            assert!(
                write_file_text(&git_link.join("config").to_string_lossy(), "[core]\n").is_err(),
                "write_file_text must refuse writing through symlinked parent into .git"
            );
        }

        // duplicate_entry on a directory clones nested files while skipping .git metadata
        let src_dir = ws.join("module_a");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        fs::create_dir_all(src_dir.join(".git")).unwrap();
        fs::write(src_dir.join("index.ts"), "export const x = 1;\n").unwrap();
        fs::write(src_dir.join("sub").join("helper.ts"), "export const y = 2;\n").unwrap();
        fs::write(src_dir.join(".git").join("config"), "[core]\n").unwrap();
        let dup_dir_str = duplicate_entry(&src_dir.to_string_lossy(), &ws.to_string_lossy())
            .expect("duplicate directory");
        let dup_dir = std::path::PathBuf::from(&dup_dir_str);
        assert!(dup_dir.is_dir());
        assert_eq!(fs::read_to_string(dup_dir.join("index.ts")).unwrap(), "export const x = 1;\n");
        assert_eq!(
            fs::read_to_string(dup_dir.join("sub").join("helper.ts")).unwrap(),
            "export const y = 2;\n"
        );
        assert!(!dup_dir.join(".git").exists(), "directory duplicate must skip .git metadata");
        assert!(
            duplicate_entry(&ws.to_string_lossy(), &ws.to_string_lossy()).is_err(),
            "must refuse duplicating workspace root itself"
        );

        let _ = fs::remove_dir_all(&ws);
    }
}
