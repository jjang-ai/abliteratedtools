// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::fs_ops::has_skipped_component;
use abliterated_platform::{
    is_ancestor_of_any_dir, is_path_in_protected_dirs, is_protected_credential_path,
    normalize_path_for_compare, path_starts_with_platform, paths_equal_platform, platform_info,
    protected_credential_dirs, safe_truncate_prefix, strip_prefix_platform,
};
use ignore::WalkBuilder;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_SEARCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_REPLACE_RESULT_BYTES: usize = 8 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 24;
const MAX_VISITED_ENTRIES: usize = 50_000;
const MAX_SEARCH_LINE_BYTES: usize = 16 * 1024;
const MAX_REPLACE_FILES: usize = 2_000;
static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn path_within_root_platform(path: &Path, root: &Path) -> bool {
    path_starts_with_platform(path, root)
}

fn bounded_replace_all(
    re: &Regex,
    content: &str,
    replacement: &str,
    is_regex: bool,
    max_bytes: usize,
) -> Result<(String, usize), String> {
    let mut out = String::with_capacity(content.len().min(max_bytes));
    let mut last_end = 0usize;
    let mut count = 0usize;
    let mut expanded = String::new();

    if is_regex {
        for caps in re.captures_iter(content) {
            let Some(m) = caps.get(0) else {
                continue;
            };
            let prefix = &content[last_end..m.start()];
            expanded.clear();
            caps.expand(replacement, &mut expanded);
            let projected = out
                .len()
                .saturating_add(prefix.len())
                .saturating_add(expanded.len());
            if projected > max_bytes {
                return Err(format!(
                    "Replacement output exceeded {} MiB per-file safety limit",
                    max_bytes / (1024 * 1024)
                ));
            }
            out.push_str(prefix);
            out.push_str(&expanded);
            last_end = m.end();
            count += 1;
        }
    } else {
        for m in re.find_iter(content) {
            let prefix = &content[last_end..m.start()];
            let projected = out
                .len()
                .saturating_add(prefix.len())
                .saturating_add(replacement.len());
            if projected > max_bytes {
                return Err(format!(
                    "Replacement output exceeded {} MiB per-file safety limit",
                    max_bytes / (1024 * 1024)
                ));
            }
            out.push_str(prefix);
            out.push_str(replacement);
            last_end = m.end();
            count += 1;
        }
    }

    if count == 0 {
        return Ok((String::new(), 0));
    }
    let tail = &content[last_end..];
    if out.len().saturating_add(tail.len()) > max_bytes {
        return Err(format!(
            "Replacement output exceeded {} MiB per-file safety limit",
            max_bytes / (1024 * 1024)
        ));
    }
    out.push_str(tail);
    Ok((out, count))
}

fn write_file_atomic(
    target: &Path,
    content: &str,
    norm_root: &Path,
    protected: &[PathBuf],
    expected_dev_ino: Option<(u64, u64)>,
) -> Result<(), String> {
    let file_name = target
        .file_name()
        .ok_or_else(|| format!("Target file has no filename: {}", target.display()))?;
    // Defense-in-depth — reject `.git` / `.git:*` leaf filenames directly (worktree pointer / NTFS ADS)
    let lower_leaf = file_name.to_string_lossy().to_ascii_lowercase();
    if lower_leaf == ".git" || lower_leaf.starts_with(".git:") {
        return Err(format!(
            "Refusing atomic replace targeting protected .git file: {}",
            target.display()
        ));
    }
    let raw_parent = target
        .parent()
        .ok_or_else(|| format!("Target file has no parent directory: {}", target.display()))?;
    // Canonicalize parent and re-verify confinement/protected/.git before creating temp file or renaming
    let canon_parent = fs::canonicalize(raw_parent)
        .map_err(|e| format!("Failed resolving parent directory for {}: {e}", target.display()))?;
    let norm_parent = normalize_path_for_compare(&canon_parent);
    let rel_parent = strip_prefix_platform(&norm_parent, norm_root)
        .unwrap_or_else(|| norm_parent.clone());
    let parent_touches_git = rel_parent.components().any(|c| match c {
        Component::Normal(s) => {
            let lower = s.to_string_lossy().to_ascii_lowercase();
            lower == ".git" || lower.starts_with(".git:")
        }
        _ => false,
    });
    if !path_within_root_platform(&norm_parent, norm_root)
        || is_path_in_protected_dirs(&norm_parent, protected)
        || parent_touches_git
    {
        return Err(format!(
            "Refusing atomic replace outside confined workspace parent: {}",
            target.display()
        ));
    }
    let anchored_target = canon_parent.join(file_name);

    let check_target_meta = |meta: &fs::Metadata| -> Result<(), String> {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "Refusing atomic replace over symlink or non-regular file: {}",
                anchored_target.display()
            ));
        }
        #[cfg(unix)]
        if let Some((exp_dev, exp_ino)) = expected_dev_ino {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() != exp_dev || meta.ino() != exp_ino {
                return Err(format!(
                    "Refusing atomic replace because target changed concurrently: {}",
                    anchored_target.display()
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = expected_dev_ino;
        Ok(())
    };

    let existing_perms = match fs::symlink_metadata(&anchored_target) {
        Ok(meta) => {
            check_target_meta(&meta)?;
            Some(meta.permissions())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Failed inspecting target {}: {e}", anchored_target.display())),
    };
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(
        ".abliterated-replace.tmp.{}.{nonce}.{seq}",
        std::process::id()
    ));
    let write_res: std::io::Result<()> = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        #[cfg(unix)]
        if let Some(perms) = existing_perms {
            f.set_permissions(perms)?;
        }
        #[cfg(not(unix))]
        let _ = existing_perms;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing temp file for {}: {e}", anchored_target.display()));
    }
    match fs::symlink_metadata(&anchored_target) {
        Ok(meta) => {
            if let Err(err) = check_target_meta(&meta) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed inspecting target {}: {e}", anchored_target.display()));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Err(e) = fs::rename(&tmp_path, &anchored_target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed replacing {}: {e}", anchored_target.display()));
        }
    }
    #[cfg(target_os = "windows")]
    {
        match fs::symlink_metadata(&anchored_target) {
            Ok(meta) => {
                if let Err(err) = check_target_meta(&meta) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }
                let backup = canon_parent.join(format!(
                    ".abliterated-replace.bak.{}.{nonce}.{seq}",
                    std::process::id()
                ));
                match fs::symlink_metadata(&backup) {
                    Ok(bmeta) if bmeta.file_type().is_symlink() || !bmeta.is_file() => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(format!(
                            "Refusing atomic swap over non-regular backup path: {}",
                            backup.display()
                        ));
                    }
                    Ok(_) => {
                        let _ = fs::remove_file(&backup);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(format!(
                            "Failed inspecting backup path {}: {e}",
                            backup.display()
                        ));
                    }
                }
                if let Err(e) = fs::rename(&anchored_target, &backup) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed preparing atomic swap for {}: {e}", anchored_target.display()));
                }
                if let Err(e) = fs::rename(&tmp_path, &anchored_target) {
                    let _ = fs::rename(&backup, &anchored_target);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed replacing {}: {e}", anchored_target.display()));
                }
                let _ = fs::remove_file(&backup);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = fs::rename(&tmp_path, &anchored_target) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed replacing {}: {e}", anchored_target.display()));
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("Failed inspecting target {}: {e}", anchored_target.display()));
            }
        }
    }
    Ok(())
}

fn read_regular_text_bounded_with_id(path: &Path, max_bytes: u64) -> Option<(String, Option<(u64, u64)>)> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK prevents blocking indefinitely on FIFOs/named pipes; O_NOFOLLOW closes symlink swap TOCTOU.
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let dev_ino: Option<(u64, u64)> = None;
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes || buf.contains(&0) {
        return None;
    }
    let text = String::from_utf8(buf).ok()?;
    Some((text, dev_ino))
}

fn read_regular_text_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    read_regular_text_bounded_with_id(path, max_bytes).map(|(text, _)| text)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery {
    pub root_path: String,
    pub pattern: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub max_results: Option<usize>,
    #[serde(default)]
    pub include_glob: Option<String>,
    #[serde(default)]
    pub exclude_glob: Option<String>,
    #[serde(default)]
    pub whole_word: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchMatch {
    pub file_path: String,
    pub relative_path: String,
    pub line_number: usize,
    pub column: usize,
    pub line_preview: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceRequest {
    pub root_path: String,
    pub pattern: String,
    pub replacement: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    #[serde(default)]
    pub include_glob: Option<String>,
    #[serde(default)]
    pub exclude_glob: Option<String>,
    #[serde(default)]
    pub whole_word: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceResult {
    pub files_modified: usize,
    pub replacements: usize,
    pub modified_paths: Vec<String>,
    #[serde(default)]
    pub skipped_read_only_mounts: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mount_errors: Vec<String>,
}

const MAX_GLOB_PATTERNS: usize = 32;
const MAX_GLOB_CHARS: usize = 256;

fn compile_glob_list(raw: Option<&str>) -> Result<Vec<Regex>, String> {
    let Some(text) = raw else {
        return Ok(Vec::new());
    };
    let segments: Vec<&str> = text
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return Ok(Vec::new());
    }
    if segments.len() > MAX_GLOB_PATTERNS {
        return Err(format!(
            "Glob filter list exceeds maximum of {MAX_GLOB_PATTERNS} patterns"
        ));
    }
    let mut compiled = Vec::with_capacity(segments.len());
    for glob in segments {
        if glob.len() > MAX_GLOB_CHARS {
            return Err(format!(
                "Glob pattern exceeds {MAX_GLOB_CHARS}-character safety limit"
            ));
        }
        let norm = glob.replace('\\', "/");
        let mut pat = String::from("(?i)");
        if !norm.contains('/') {
            pat.push_str("(^|.*/)");
        } else {
            pat.push('^');
        }
        let chars: Vec<char> = norm.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '*' && i + 2 < chars.len() && chars[i + 1] == '*' && chars[i + 2] == '/' {
                pat.push_str("(?:.*/)?");
                i += 3;
            } else if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '*' {
                pat.push_str(".*");
                i += 2;
            } else if chars[i] == '*' {
                pat.push_str("[^/]*");
                i += 1;
            } else if chars[i] == '?' {
                pat.push_str("[^/]");
                i += 1;
            } else {
                pat.push_str(&regex::escape(&chars[i].to_string()));
                i += 1;
            }
        }
        pat.push('$');
        let re = RegexBuilder::new(&pat)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
            .map_err(|e| format!("Invalid glob pattern '{glob}': {e}"))?;
        compiled.push(re);
    }
    Ok(compiled)
}

fn passes_globs(relative_path: &str, includes: &[Regex], excludes: &[Regex]) -> bool {
    let norm = relative_path.replace('\\', "/");
    if !includes.is_empty() && !includes.iter().any(|r| r.is_match(&norm)) {
        return false;
    }
    if excludes.iter().any(|r| r.is_match(&norm)) {
        return false;
    }
    true
}

fn extract_bounded_line_preview(line: &str, match_start: usize, match_end: usize, max_chars: usize) -> String {
    if line.len() <= MAX_SEARCH_LINE_BYTES {
        return safe_truncate_prefix(line.trim_start(), max_chars);
    }
    // For minified JS / long single-line bundles (>16 KiB), emit a ±110-char window centered on the match.
    let half = (max_chars / 2).max(40);
    let mut start = match_start.saturating_sub(half);
    while start > 0 && !line.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (match_end.saturating_add(half)).min(line.len());
    while end < line.len() && !line.is_char_boundary(end) {
        end += 1;
    }
    let snippet = &line[start..end];
    let prefix = if start > 0 { "…" } else { "" };
    let suffix = if end < line.len() { "…" } else { "" };
    format!("{prefix}{}{suffix}", safe_truncate_prefix(snippet, max_chars))
}

pub fn search_workspace(query: &SearchQuery) -> Result<Vec<SearchMatch>, String> {
    if query.pattern.trim().is_empty() {
        return Ok(Vec::new());
    }
    let root = Path::new(&query.root_path);
    if !root.exists() {
        return Err(format!("Workspace root not found: {}", query.root_path));
    }
    let protected = protected_credential_dirs();
    if is_protected_credential_path(root) || is_path_in_protected_dirs(root, &protected) {
        return Err("Refusing to search protected credential directory".into());
    }

    let base_regex = if query.is_regex {
        query.pattern.clone()
    } else {
        regex::escape(&query.pattern)
    };
    let regex_str = if query.whole_word {
        format!(r"\b(?:{base_regex})\b")
    } else {
        base_regex
    };

    let re: Regex = RegexBuilder::new(&regex_str)
        .case_insensitive(!query.case_sensitive)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| format!("Invalid search pattern: {e}"))?;

    let includes = compile_glob_list(query.include_glob.as_deref())?;
    let excludes = compile_glob_list(query.exclude_glob.as_deref())?;
    let limit = query.max_results.unwrap_or(250).min(1000);
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut matches = Vec::new();
    let mut visited_entries = 0usize;

    // Fast-path when `root_path` is an explicit single regular file: avoid walking its parent
    // directory or tripping `.gitignore`/50k-entry limits on large directories like `~/Downloads`.
    if root.is_file() {
        let path_str = normalize_path_for_compare(root).to_string_lossy().to_string();
        let relative_path = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&path_str)
            .to_string();
        if let Some(content) = read_regular_text_bounded(root, MAX_SEARCH_FILE_BYTES) {
            for (idx, line) in content.lines().enumerate() {
                if let Some(m) = re.find(line) {
                    let preview = extract_bounded_line_preview(line, m.start(), m.end(), 220);
                    let col_utf16 = line[..m.start()].encode_utf16().count() + 1;
                    matches.push(SearchMatch {
                        file_path: path_str.clone(),
                        relative_path: relative_path.clone(),
                        line_number: idx + 1,
                        column: col_utf16,
                        line_preview: preview,
                    });
                    if matches.len() >= limit {
                        break;
                    }
                }
            }
        }
        return Ok(matches);
    }

    let root_buf = root.to_path_buf();
    let root_filter = root_buf.clone();
    let protected_filter = protected.clone();
    let walker = WalkBuilder::new(&root_buf)
        .hidden(false)
        .git_ignore(true)
        .max_depth(Some(MAX_WALK_DEPTH))
        .max_filesize(Some(MAX_SEARCH_FILE_BYTES))
        .filter_entry(move |e| {
            let rel = strip_prefix_platform(e.path(), &root_filter)
                .unwrap_or_else(|| e.path().to_path_buf());
            !has_skipped_component(&rel) && !is_path_in_protected_dirs(e.path(), &protected_filter)
        })
        .build();

    'outer: for entry in walker.flatten() {
        visited_entries += 1;
        if visited_entries > MAX_VISITED_ENTRIES {
            break;
        }
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let rel = strip_prefix_platform(path, &root_buf).unwrap_or_else(|| path.to_path_buf());
        if has_skipped_component(&rel) {
            continue;
        }
        let relative_path = rel.to_string_lossy().replace('\\', "/");
        if !passes_globs(&relative_path, &includes, &excludes) {
            continue;
        }
        let path_str = normalize_path_for_compare(path).to_string_lossy().to_string();
        let Some(content) = read_regular_text_bounded(path, MAX_SEARCH_FILE_BYTES) else {
            continue;
        };

        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = re.find(line) {
                let preview = extract_bounded_line_preview(line, m.start(), m.end(), 220);
                let col_utf16 = line[..m.start()].encode_utf16().count() + 1;
                matches.push(SearchMatch {
                    file_path: path_str.clone(),
                    relative_path: relative_path.clone(),
                    line_number: idx + 1,
                    column: col_utf16,
                    line_preview: preview,
                });
                if matches.len() >= limit {
                    break 'outer;
                }
            }
        }
    }

    Ok(matches)
}

pub fn replace_in_workspace(req: &ReplaceRequest) -> Result<ReplaceResult, String> {
    if req.pattern.is_empty() {
        return Err("Search pattern cannot be empty".into());
    }
    let root = Path::new(&req.root_path);
    if !root.exists() {
        return Err(format!("Workspace root not found: {}", req.root_path));
    }
    if is_protected_credential_path(root) {
        return Err("Refusing workspace-wide replace inside protected credential directory".into());
    }
    let canon_root = fs::canonicalize(root).map_err(|e| format!("Invalid workspace root: {e}"))?;
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(&canon_root, &protected) {
        return Err("Refusing workspace-wide replace inside protected credential directory".into());
    }
    let info = platform_info();
    let canon_home = fs::canonicalize(&info.home_dir).unwrap_or_else(|_| PathBuf::from(&info.home_dir));
    if canon_root.parent().is_none()
        || paths_equal_platform(&canon_root, &canon_home)
        || is_ancestor_of_any_dir(&canon_root, &protected)
    {
        return Err(
            "Refusing workspace-wide replace directly on filesystem root, home directory, or protected credential ancestor"
                .into(),
        );
    }

    let base_regex = if req.is_regex {
        req.pattern.clone()
    } else {
        regex::escape(&req.pattern)
    };
    let regex_str = if req.whole_word {
        format!(r"\b(?:{base_regex})\b")
    } else {
        base_regex
    };
    let re: Regex = RegexBuilder::new(&regex_str)
        .case_insensitive(!req.case_sensitive)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| format!("Invalid search pattern: {e}"))?;

    let includes = compile_glob_list(req.include_glob.as_deref())?;
    let excludes = compile_glob_list(req.exclude_glob.as_deref())?;
    let norm_root = normalize_path_for_compare(&canon_root);
    let protected_walk = protected.clone();
    let mut files_modified = 0usize;
    let mut replacements = 0usize;
    let mut modified_paths = Vec::new();

    let root_buf = root.to_path_buf();
    let root_filter = root_buf.clone();
    let walker = WalkBuilder::new(&root_buf)
        .hidden(false)
        .git_ignore(true)
        .max_depth(Some(MAX_WALK_DEPTH))
        .max_filesize(Some(MAX_SEARCH_FILE_BYTES))
        .filter_entry(move |e| {
            let rel = strip_prefix_platform(e.path(), &root_filter)
                .unwrap_or_else(|| e.path().to_path_buf());
            !has_skipped_component(&rel) && !is_path_in_protected_dirs(e.path(), &protected_walk)
        })
        .build();

    let mut visited_entries = 0usize;
    for entry in walker.flatten() {
        visited_entries += 1;
        if visited_entries > MAX_VISITED_ENTRIES {
            break;
        }
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let rel = strip_prefix_platform(path, &root_buf).unwrap_or_else(|| path.to_path_buf());
        if has_skipped_component(&rel) {
            continue;
        }
        let relative_path = rel.to_string_lossy().replace('\\', "/");
        if !passes_globs(&relative_path, &includes, &excludes) {
            continue;
        }
        let Some((content, expected_dev_ino)) =
            read_regular_text_bounded_with_id(path, MAX_SEARCH_FILE_BYTES)
        else {
            continue;
        };
        let (updated, count) = bounded_replace_all(
            &re,
            &content,
            req.replacement.as_str(),
            req.is_regex,
            MAX_REPLACE_RESULT_BYTES,
        )
        .map_err(|e| {
            if files_modified > 0 {
                format!("{e} in {relative_path} (after modifying {files_modified} earlier file(s))")
            } else {
                format!("{e} in {relative_path}")
            }
        })?;
        if count == 0 {
            continue;
        }
        if updated != content {
            // Re-verify target is a non-symlink regular file confined inside workspace root before writing
            let Ok(sym_meta) = fs::symlink_metadata(path) else {
                continue;
            };
            if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
                continue;
            }
            let Ok(canon_file) = fs::canonicalize(path) else {
                continue;
            };
            let norm_file = normalize_path_for_compare(&canon_file);
            let rel_canon = strip_prefix_platform(&norm_file, &norm_root)
                .unwrap_or_else(|| norm_file.clone());
            let touches_git = rel_canon.components().any(|c| match c {
                Component::Normal(s) => {
                    let lower = s.to_string_lossy().to_ascii_lowercase();
                    lower == ".git" || lower.starts_with(".git:")
                }
                _ => false,
            });
            if !path_within_root_platform(&norm_file, &norm_root)
                || is_path_in_protected_dirs(&norm_file, &protected)
                || touches_git
            {
                continue;
            }
            if files_modified >= MAX_REPLACE_FILES {
                return Err(format!(
                    "Workspace replace halted at safety ceiling ({MAX_REPLACE_FILES} modified files)"
                ));
            }
            write_file_atomic(&norm_file, &updated, &norm_root, &protected, expected_dev_ino).map_err(|e| {
                if files_modified > 0 {
                    format!("{e} (after modifying {files_modified} earlier file(s))")
                } else {
                    e
                }
            })?;
            files_modified += 1;
            replacements += count;
            modified_paths.push(norm_file.to_string_lossy().to_string());
        }
    }

    Ok(ReplaceResult {
        files_modified,
        replacements,
        modified_paths,
        skipped_read_only_mounts: 0,
        mount_errors: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn replaces_with_glob_filter_and_literal_noexpand() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("abliterated-search-test-{nonce}"));
        fs::create_dir_all(&root).unwrap();
        let ts_file = root.join("app.ts");
        let md_file = root.join("notes.md");
        fs::write(&ts_file, "const token = 'OLD_VAL';\n// OLD_VAL\n").unwrap();
        fs::write(&md_file, "keep OLD_VAL here\n").unwrap();

        let res = replace_in_workspace(&ReplaceRequest {
            root_path: root.to_string_lossy().to_string(),
            pattern: "OLD_VAL".into(),
            replacement: "$1_NEW".into(),
            is_regex: false,
            case_sensitive: true,
            include_glob: Some("*.ts".into()),
            exclude_glob: None,
            whole_word: false,
        })
        .expect("replace");

        assert_eq!(res.files_modified, 1);
        assert_eq!(res.replacements, 2);
        assert_eq!(
            fs::read_to_string(&ts_file).unwrap(),
            "const token = '$1_NEW';\n// $1_NEW\n"
        );
        assert_eq!(fs::read_to_string(&md_file).unwrap(), "keep OLD_VAL here\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn searches_workspace_nested_under_skipped_ancestor_name() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let outer = std::env::temp_dir().join(format!("abliterated-search-anc-{nonce}"));
        let ws = outer.join("target").join("client-app");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("dist")).unwrap();
        fs::write(ws.join("src").join("main.ts"), "const needle = 'FIND_ME_TARGET';\n").unwrap();
        fs::write(ws.join("dist").join("bundle.js"), "const needle = 'FIND_ME_TARGET';\n").unwrap();

        let hits = search_workspace(&SearchQuery {
            root_path: ws.to_string_lossy().to_string(),
            pattern: "FIND_ME_TARGET".into(),
            case_sensitive: true,
            is_regex: false,
            include_glob: None,
            exclude_glob: None,
            max_results: Some(20),
            whole_word: false,
        })
        .expect("search");
        assert_eq!(hits.len(), 1, "Expected 1 match in src/main.ts, skipping inner dist/: {hits:?}");
        assert_eq!(hits[0].relative_path, "src/main.ts");

        // Skip binary files containing NUL bytes & report UTF-16 columns on multibyte lines
        fs::write(ws.join("src").join("bin.dat"), b"FIND_ME_TARGET\0binary").unwrap();
        fs::write(ws.join("src").join("utf8.ts"), "// 🚀 FIND_ME_TARGET\n").unwrap();
        let hits2 = search_workspace(&SearchQuery {
            root_path: ws.to_string_lossy().to_string(),
            pattern: "FIND_ME_TARGET".into(),
            case_sensitive: true,
            is_regex: false,
            include_glob: None,
            exclude_glob: None,
            max_results: Some(20),
            whole_word: false,
        })
        .expect("search2");
        assert!(!hits2.iter().any(|h| h.relative_path.ends_with("bin.dat")));
        let utf8_hit = hits2
            .iter()
            .find(|h| h.relative_path.ends_with("utf8.ts"))
            .expect("utf8 hit");
        // "// " (3 UTF-16) + "🚀" (2 UTF-16 surrogate pair) + " " (1 UTF-16) => 1-based column 7
        assert_eq!(utf8_hit.column, 7);

        // max_results = Some(0) returns empty Vec (no off-by-one)
        let zero_hits = search_workspace(&SearchQuery {
            root_path: ws.to_string_lossy().to_string(),
            pattern: "FIND_ME_TARGET".into(),
            case_sensitive: true,
            is_regex: false,
            include_glob: None,
            exclude_glob: None,
            max_results: Some(0),
            whole_word: false,
        })
        .expect("zero limit");
        assert!(zero_hits.is_empty());

        // Bounded replacement refuses expansion bomb without corrupting disk
        let bomb_file = ws.join("src").join("bomb.txt");
        let original_bomb = "a".repeat(20_000);
        fs::write(&bomb_file, &original_bomb).unwrap();
        let bomb_err = replace_in_workspace(&ReplaceRequest {
            root_path: ws.to_string_lossy().to_string(),
            pattern: "a".into(),
            replacement: "X".repeat(1_000),
            is_regex: false,
            case_sensitive: true,
            include_glob: Some("bomb.txt".into()),
            exclude_glob: None,
            whole_word: false,
        });
        assert!(bomb_err.is_err(), "Expansion bomb exceeding 8 MiB must fail cleanly");
        assert_eq!(fs::read_to_string(&bomb_file).unwrap(), original_bomb);

        // search_workspace rejects protected dir, has_skipped_component is case-insensitive (.GIT),
        // and replace_in_workspace preserves Unix permissions while skipping .GIT/config
        let protected_dir = platform_info().app_data_dir;
        let _ = fs::create_dir_all(&protected_dir);
        assert!(
            search_workspace(&SearchQuery {
                root_path: protected_dir,
                pattern: "key".into(),
                case_sensitive: false,
                is_regex: false,
                include_glob: None,
                exclude_glob: None,
                max_results: Some(10),
                whole_word: false,
            })
            .is_err(),
            "search_workspace must fail closed on protected credential dir"
        );
        assert!(has_skipped_component(Path::new(".GIT/config")));

        let upper_git = ws.join(".GIT");
        fs::create_dir_all(&upper_git).unwrap();
        let upper_git_cfg = upper_git.join("config");
        fs::write(&upper_git_cfg, "TOKEN_REPLACE_ME").unwrap();
        let script_path = ws.join("src").join("run.sh");
        fs::write(&script_path, "#!/bin/sh\necho TOKEN_REPLACE_ME\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rep_res = replace_in_workspace(&ReplaceRequest {
            root_path: ws.to_string_lossy().to_string(),
            pattern: "TOKEN_REPLACE_ME".into(),
            replacement: "SAFE_VALUE".into(),
            is_regex: false,
            case_sensitive: true,
            include_glob: None,
            exclude_glob: None,
            whole_word: false,
        })
        .expect("replace succeeds");
        assert_eq!(rep_res.files_modified, 1);
        assert_eq!(fs::read_to_string(&upper_git_cfg).unwrap(), "TOKEN_REPLACE_ME");
        assert!(fs::read_to_string(&script_path).unwrap().contains("SAFE_VALUE"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&script_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "replace_in_workspace must preserve Unix executable mode");
        }

        let _ = fs::remove_dir_all(&outer);
    }

    #[test]
    fn guard_23_globs_fail_closed_normalize_windows_and_handle_zero_depth_globstar() {
        // overlong include_glob fails closed instead of matching the whole workspace
        let overlong = format!("{}*.ts", "a".repeat(300));
        assert!(compile_glob_list(Some(&overlong)).is_err());

        // Windows backslash separator normalized cleanly & single `*`/`?` must not cross `/`
        let win_globs = compile_glob_list(Some(r"src\*.ts")).expect("win glob");
        assert!(passes_globs("src/app.ts", &win_globs, &[]));
        assert!(!passes_globs("src/nested/app.ts", &win_globs, &[]));
        assert!(!passes_globs("other/src/app.ts", &win_globs, &[]));

        let q_globs = compile_glob_list(Some("src/?.ts")).expect("q glob");
        assert!(passes_globs("src/a.ts", &q_globs, &[]));
        assert!(!passes_globs("src/a/b.ts", &q_globs, &[]));

        let basename_globs = compile_glob_list(Some("*.ts")).expect("basename glob");
        assert!(passes_globs("app.ts", &basename_globs, &[]));
        assert!(passes_globs("src/nested/app.ts", &basename_globs, &[]));

        // Zero-depth globstar `src/**/*.ts` matches BOTH `src/app.ts` and `src/nested/deep/app.ts`
        let star_globs = compile_glob_list(Some("src/**/*.ts")).expect("globstar");
        assert!(passes_globs("src/app.ts", &star_globs, &[]));
        assert!(passes_globs("src/a/b/app.ts", &star_globs, &[]));
        assert!(!passes_globs("lib/src/app.ts", &star_globs, &[]));
    }

    #[cfg(unix)]
    #[test]
    fn guard_26_read_regular_text_bounded_does_not_block_on_unix_fifo() {
        let dir = std::env::temp_dir().join(format!("abliterated-w26-fifo-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe.txt");
        let c_path = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed");
        // Must return None immediately via O_NONBLOCK instead of hanging forever waiting for a writer
        assert!(read_regular_text_bounded(&fifo, 1024).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_34_write_file_atomic_rejects_git_leaf_and_ads() {
        let dir = std::env::temp_dir().join(format!("abliterated-w34-search-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let canon = fs::canonicalize(&dir).unwrap();
        let norm_root = normalize_path_for_compare(&canon);
        let protected = abliterated_platform::protected_credential_dirs();
        assert!(write_file_atomic(&canon.join(".git"), "gitdir: /tmp/evil\n", &norm_root, &protected, None).is_err());
        assert!(write_file_atomic(&canon.join(".GIT:stream"), "evil", &norm_root, &protected, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn whole_word_filters_substring_matches_in_search_and_replace() {
        let dir = std::env::temp_dir().join(format!("abliterated-ww-search-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("auth.ts");
        fs::write(&file, "const token = 1;\nconst tokenValue = 2;\nreturn token + my_token;\n").unwrap();

        let root_str = dir.to_string_lossy().to_string();
        let ww_hits = search_workspace(&SearchQuery {
            root_path: root_str.clone(),
            pattern: "token".into(),
            is_regex: false,
            case_sensitive: true,
            max_results: Some(50),
            include_glob: None,
            exclude_glob: None,
            whole_word: true,
        })
        .expect("whole word search");
        assert_eq!(ww_hits.len(), 2, "expected lines 1 and 3 only: {ww_hits:?}");
        assert_eq!(ww_hits[0].line_number, 1);
        assert_eq!(ww_hits[1].line_number, 3);

        let rep = replace_in_workspace(&ReplaceRequest {
            root_path: root_str,
            pattern: "token".into(),
            replacement: "session".into(),
            is_regex: false,
            case_sensitive: true,
            include_glob: None,
            exclude_glob: None,
            whole_word: true,
        })
        .expect("whole word replace");
        assert_eq!(rep.files_modified, 1);
        assert_eq!(rep.replacements, 2);
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "const session = 1;\nconst tokenValue = 2;\nreturn session + my_token;\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
