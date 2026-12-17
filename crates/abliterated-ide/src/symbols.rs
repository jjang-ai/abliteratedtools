// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::fs_ops::has_skipped_component;
use abliterated_platform::{
    is_path_in_protected_dirs, protected_credential_dirs, strip_prefix_platform,
};
use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

fn open_regular_file_nonblocking(path: &Path) -> Option<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Prevent blocking forever on Unix FIFOs/named pipes and refuse symlink swaps.
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    opts.open(path).ok()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSymbol {
    pub name: String,
    pub kind: String, // "function" | "struct" | "class" | "interface" | "type" | "enum" | "trait" | "const" | "heading"
    pub file_path: String,
    pub relative_path: String,
    pub line_number: usize,
    pub column: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolReference {
    pub file_path: String,
    pub relative_path: String,
    pub line_number: usize,
    pub column: usize,
    pub line_text: String,
    pub is_call_site: bool,
}

const MAX_SCAN_FILES: usize = 3000;
const MAX_SYMBOL_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TOTAL_SYMBOLS_COLLECTED: usize = 20_000;

struct CompiledMatchers {
    rust_fn: Regex,
    rust_type: Regex,
    rust_const: Regex,
    ts_decl: Regex,
    ts_const_fn: Regex,
    py_decl: Regex,
    go_fn: Regex,
    go_type: Regex,
    sol_decl: Regex,
    sol_fn: Regex,
    move_decl: Regex,
    php_decl: Regex,
    rb_decl: Regex,
    ex_decl: Regex,
    zig_decl: Regex,
    c_like_type: Regex,
    md_heading: Regex,
}

fn matchers() -> &'static CompiledMatchers {
    static M: OnceLock<CompiledMatchers> = OnceLock::new();
    M.get_or_init(|| CompiledMatchers {
        rust_fn: Regex::new(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap(),
        rust_type: Regex::new(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(struct|enum|trait|type|mod)\s+([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap(),
        rust_const: Regex::new(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+([A-Z][A-Z0-9_]{2,})\s*:",
        )
        .unwrap(),
        ts_decl: Regex::new(
            r"^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
        )
        .unwrap(),
        ts_const_fn: Regex::new(
            r"^\s*export\s+(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>|React\.|create\(|function\b)",
        )
        .unwrap(),
        py_decl: Regex::new(
            r"^\s*(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap(),
        go_fn: Regex::new(
            r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        )
        .unwrap(),
        go_type: Regex::new(
            r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(struct|interface)\b",
        )
        .unwrap(),
        sol_decl: Regex::new(
            r"^\s*(?:abstract\s+)?(contract|interface|library|struct|enum|event|error|modifier)\s+([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap(),
        sol_fn: Regex::new(
            r"^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        )
        .unwrap(),
        move_decl: Regex::new(
            r"^\s*(?:public(?:\([^)]*\))?\s+)?(?:entry\s+)?(module|fun|struct|spec|trait|impl)\s+([A-Za-z_][A-Za-z0-9_:]*)",
        )
        .unwrap(),
        php_decl: Regex::new(
            r"^\s*(?:public|private|protected|static|final|abstract|\s)*\b(class|interface|trait|enum|function)\s+&?([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap(),
        rb_decl: Regex::new(
            r"^\s*(class|module|def)\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_!?]*)",
        )
        .unwrap(),
        ex_decl: Regex::new(
            r"^\s*(defmodule|defp?|defmacro|defstruct|defprotocol)\s+([A-Za-z_][A-Za-z0-9_.!?]*)",
        )
        .unwrap(),
        zig_decl: Regex::new(
            r"^\s*(?:pub\s+)?(?:export\s+|inline\s+)?(?:fn\s+([A-Za-z_][A-Za-z0-9_]*)|const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:packed\s+|extern\s+)?(?:struct|enum|union)\b)",
        )
        .unwrap(),
        c_like_type: Regex::new(
            r"^\s*(?:public|private|protected|internal|static|final|abstract|sealed|export|\s)*\b(class|interface|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap(),
        md_heading: Regex::new(r"^(#{1,3})\s+(.+?)\s*$").unwrap(),
    })
}

fn is_supported_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "vue"
            | "svelte"
            | "py"
            | "vy"
            | "go"
            | "sol"
            | "move"
            | "cairo"
            | "php"
            | "rb"
            | "ex"
            | "exs"
            | "zig"
            | "dart"
            | "scala"
            | "java"
            | "kt"
            | "cs"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "hpp"
            | "swift"
            | "md"
    )
}

const MAX_SYMBOL_LINE_BYTES: usize = 2048;

fn parse_markdown_fence(trimmed: &str) -> Option<(char, usize, bool)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let rest = trimmed[count..].trim();
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((first, count, !rest.is_empty()))
}

fn extract_symbols_from_content(
    ext: &str,
    content: &str,
    file_path: &str,
    relative_path: &str,
    out: &mut Vec<WorkspaceSymbol>,
) {
    let m = matchers();
    let mut open_fence: Option<(char, usize)> = None;

    for (idx, line) in content.lines().enumerate() {
        if line.len() > MAX_SYMBOL_LINE_BYTES {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_number = idx + 1;
        if ext == "md" {
            if let Some((fch, flen, has_info)) = parse_markdown_fence(trimmed) {
                match open_fence {
                    None => open_fence = Some((fch, flen)),
                    Some((och, olen)) if och == fch && flen >= olen && !has_info => {
                        open_fence = None;
                    }
                    Some(_) => {}
                }
                continue;
            }
            if open_fence.is_none() {
                if let Some(cap) = m.md_heading.captures(trimmed) {
                    let title = cap.get(2).map(|x| x.as_str().trim()).unwrap_or("");
                    if !title.is_empty() && title.len() <= 120 {
                        out.push(WorkspaceSymbol {
                            name: title.to_string(),
                            kind: "heading".to_string(),
                            file_path: file_path.to_string(),
                            relative_path: relative_path.to_string(),
                            line_number,
                            column: 1,
                        });
                        if out.len() >= MAX_TOTAL_SYMBOLS_COLLECTED {
                            break;
                        }
                    }
                }
            }
            continue;
        }

        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
            continue;
        }

        let utf16_col = |byte_start: usize| line[..byte_start].encode_utf16().count() + 1;

        let found: Option<(String, String, usize)> = match ext {
            "rs" | "cairo" => {
                if let Some(cap) = m.rust_fn.captures(line) {
                    let g = cap.get(1).unwrap();
                    Some((g.as_str().to_string(), "function".to_string(), utf16_col(g.start())))
                } else if let Some(cap) = m.rust_type.captures(line) {
                    let kind = cap.get(1).unwrap().as_str().to_string();
                    let g = cap.get(2).unwrap();
                    Some((g.as_str().to_string(), kind, utf16_col(g.start())))
                } else if let Some(cap) = m.rust_const.captures(line) {
                    let g = cap.get(1).unwrap();
                    Some((g.as_str().to_string(), "const".to_string(), utf16_col(g.start())))
                } else {
                    None
                }
            }
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "vue" | "svelte" => {
                if let Some(cap) = m.ts_decl.captures(line) {
                    let kind = cap.get(1).unwrap().as_str().to_string();
                    let g = cap.get(2).unwrap();
                    Some((g.as_str().to_string(), kind, utf16_col(g.start())))
                } else if let Some(cap) = m.ts_const_fn.captures(line) {
                    let g = cap.get(1).unwrap();
                    Some((g.as_str().to_string(), "function".to_string(), utf16_col(g.start())))
                } else {
                    None
                }
            }
            "py" | "vy" => m.py_decl.captures(line).map(|cap| {
                let raw_kind = cap.get(1).unwrap().as_str();
                let kind = if raw_kind == "def" { "function" } else { "class" };
                let g = cap.get(2).unwrap();
                (g.as_str().to_string(), kind.to_string(), utf16_col(g.start()))
            }),
            "sol" => {
                if let Some(cap) = m.sol_fn.captures(line) {
                    let g = cap.get(1).unwrap();
                    Some((g.as_str().to_string(), "function".to_string(), utf16_col(g.start())))
                } else if let Some(cap) = m.sol_decl.captures(line) {
                    let kind = cap.get(1).unwrap().as_str().to_string();
                    let g = cap.get(2).unwrap();
                    Some((g.as_str().to_string(), kind, utf16_col(g.start())))
                } else {
                    None
                }
            }
            "move" => m.move_decl.captures(line).map(|cap| {
                let raw_kind = cap.get(1).unwrap().as_str();
                let kind = if raw_kind == "fun" { "function" } else { raw_kind };
                let g = cap.get(2).unwrap();
                (g.as_str().to_string(), kind.to_string(), utf16_col(g.start()))
            }),
            "php" => m.php_decl.captures(line).map(|cap| {
                let kind = cap.get(1).unwrap().as_str().to_string();
                let g = cap.get(2).unwrap();
                (g.as_str().to_string(), kind, utf16_col(g.start()))
            }),
            "rb" => m.rb_decl.captures(line).map(|cap| {
                let raw_kind = cap.get(1).unwrap().as_str();
                let kind = if raw_kind == "def" { "function" } else { raw_kind };
                let g = cap.get(2).unwrap();
                (g.as_str().to_string(), kind.to_string(), utf16_col(g.start()))
            }),
            "ex" | "exs" => m.ex_decl.captures(line).map(|cap| {
                let raw_kind = cap.get(1).unwrap().as_str();
                let kind = if raw_kind == "def" || raw_kind == "defp" {
                    "function"
                } else if raw_kind == "defmodule" {
                    "mod"
                } else {
                    raw_kind
                };
                let g = cap.get(2).unwrap();
                (g.as_str().to_string(), kind.to_string(), utf16_col(g.start()))
            }),
            "zig" => m.zig_decl.captures(line).and_then(|cap| {
                if let Some(g) = cap.get(1) {
                    Some((g.as_str().to_string(), "function".to_string(), utf16_col(g.start())))
                } else {
                    cap.get(2)
                        .map(|g| (g.as_str().to_string(), "struct".to_string(), utf16_col(g.start())))
                }
            }),
            "go" => {
                if let Some(cap) = m.go_fn.captures(line) {
                    let g = cap.get(1).unwrap();
                    Some((g.as_str().to_string(), "function".to_string(), utf16_col(g.start())))
                } else if let Some(cap) = m.go_type.captures(line) {
                    let g = cap.get(1).unwrap();
                    let kind = cap.get(2).unwrap().as_str().to_string();
                    Some((g.as_str().to_string(), kind, utf16_col(g.start())))
                } else {
                    None
                }
            }
            _ => m.c_like_type.captures(line).map(|cap| {
                let kind = cap.get(1).unwrap().as_str().to_string();
                let g = cap.get(2).unwrap();
                (g.as_str().to_string(), kind, utf16_col(g.start()))
            }),
        };

        if let Some((name, kind, column)) = found {
            out.push(WorkspaceSymbol {
                name,
                kind,
                file_path: file_path.to_string(),
                relative_path: relative_path.to_string(),
                line_number,
                column,
            });
            if out.len() >= MAX_TOTAL_SYMBOLS_COLLECTED {
                break;
            }
        }
    }
}

/// Scores a symbol name against a lowercase query (higher = better match, None = no match).
fn score_symbol_match(name: &str, query_low: &str) -> Option<i32> {
    if query_low.is_empty() {
        return Some(10);
    }
    let name_low = name.to_ascii_lowercase();
    if name_low == query_low {
        return Some(1000);
    }
    if name_low.starts_with(query_low) {
        return Some(800 - (name.len() as i32).min(200));
    }
    if let Some(pos) = name_low.find(query_low) {
        return Some(600 - (pos as i32).min(200));
    }
    // Linear-time subsequence match (favoring camelCase / underscore boundary hits)
    let q_bytes = query_low.as_bytes();
    let n_bytes = name_low.as_bytes();
    let raw_bytes = name.as_bytes();
    let mut qi = 0usize;
    let mut boundary_bonus = 0i32;
    let mut last_idx = 0usize;
    for (ni, &nb) in n_bytes.iter().enumerate() {
        if qi < q_bytes.len() && nb == q_bytes[qi] {
            if ni == 0
                || raw_bytes[ni].is_ascii_uppercase()
                || matches!(raw_bytes[ni.saturating_sub(1)], b'_' | b'-' | b' ')
            {
                boundary_bonus += 25;
            }
            last_idx = ni;
            qi += 1;
        }
    }
    if qi == q_bytes.len() {
        Some(200 + boundary_bonus - (last_idx as i32).min(150))
    } else {
        None
    }
}

/// Fast, bounded workspace-wide symbol search (respects `.gitignore`, `SKIP_DIRS`, and protected dirs).
pub fn search_workspace_symbols(
    root_path: &str,
    query: &str,
    limit: usize,
) -> Result<Vec<WorkspaceSymbol>, String> {
    let root = Path::new(root_path);
    if !root.exists() {
        return Err(format!("Workspace root not found: {root_path}"));
    }
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(root, &protected) {
        return Err("Refusing to index protected credential directory".into());
    }

    let query_low = query.trim().to_ascii_lowercase();
    let capped_limit = limit.clamp(1, 200);
    let root_buf = root.to_path_buf();
    let root_filter = root_buf.clone();
    let protected_filter = protected.clone();
    let walker = WalkBuilder::new(&root_buf)
        .hidden(false)
        .git_ignore(true)
        .max_depth(Some(24))
        .max_filesize(Some(MAX_SYMBOL_FILE_BYTES))
        .filter_entry(move |e| {
            let rel = strip_prefix_platform(e.path(), &root_filter)
                .unwrap_or_else(|| e.path().to_path_buf());
            !has_skipped_component(&rel) && !is_path_in_protected_dirs(e.path(), &protected_filter)
        })
        .build();

    let mut all_symbols: Vec<WorkspaceSymbol> = Vec::new();
    let mut files_scanned = 0usize;
    let mut visited_entries = 0usize;
    const MAX_SYMBOL_VISITED_ENTRIES: usize = 50_000;

    for entry in walker.flatten() {
        visited_entries += 1;
        if visited_entries > MAX_SYMBOL_VISITED_ENTRIES
            || files_scanned >= MAX_SCAN_FILES
            || all_symbols.len() >= MAX_TOTAL_SYMBOLS_COLLECTED
        {
            break;
        }
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let rel = strip_prefix_platform(path, &root_buf).unwrap_or_else(|| path.to_path_buf());
        if has_skipped_component(&rel) {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()) else {
            continue;
        };
        if !is_supported_ext(&ext) {
            continue;
        }
        let Some(file) = open_regular_file_nonblocking(path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_SYMBOL_FILE_BYTES {
            continue;
        }
        let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
        if file.take(MAX_SYMBOL_FILE_BYTES + 1).read_to_end(&mut buf).is_err() {
            continue;
        }
        if buf.len() as u64 > MAX_SYMBOL_FILE_BYTES || buf.contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(buf) else {
            continue;
        };
        files_scanned += 1;
        let file_path = abliterated_platform::normalize_path_for_compare(path)
            .to_string_lossy()
            .to_string();
        let relative_path = rel.to_string_lossy().replace('\\', "/");

        extract_symbols_from_content(&ext, &content, &file_path, &relative_path, &mut all_symbols);
    }

    let mut scored: Vec<(i32, WorkspaceSymbol)> = all_symbols
        .into_iter()
        .filter_map(|sym| {
            let mut s = score_symbol_match(&sym.name, &query_low)?;
            // Slightly prefer code definitions over Markdown headings when searching symbols
            if sym.kind == "heading" {
                s -= 60;
            }
            Some((s, sym))
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.name.cmp(&b.1.name))
            .then_with(|| a.1.relative_path.cmp(&b.1.relative_path))
            .then_with(|| a.1.line_number.cmp(&b.1.line_number))
    });

    Ok(scored.into_iter().take(capped_limit).map(|(_, sym)| sym).collect())
}

/// Fast workspace-wide symbol reference and call-site tracer for reachability & source->sink analysis.
pub fn find_symbol_references(
    root_path: &str,
    symbol: &str,
    limit: usize,
) -> Result<Vec<SymbolReference>, String> {
    let sym = symbol.trim();
    if sym.is_empty() || sym.len() > 128 {
        return Err("Symbol name must be between 1 and 128 characters".into());
    }
    let valid_ident = sym
        .chars()
        .enumerate()
        .all(|(i, c)| {
            if i == 0 {
                c.is_ascii_alphabetic() || c == '_' || c == '$'
            } else {
                c.is_ascii_alphanumeric() || c == '_' || c == '$'
            }
        });
    if !valid_ident {
        return Err(format!("Invalid identifier symbol '{sym}'"));
    }

    let root = Path::new(root_path);
    if !root.exists() {
        return Err(format!("Workspace root not found: {root_path}"));
    }
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(root, &protected) {
        return Err("Refusing to search protected credential directory".into());
    }

    let sym_re = Regex::new(&regex::escape(sym))
        .map_err(|e| format!("Failed compiling symbol regex: {e}"))?;
    let is_ident_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let capped_limit = limit.clamp(1, 200);
    let root_buf = root.to_path_buf();
    let root_filter = root_buf.clone();
    let protected_filter = protected.clone();
    let walker = WalkBuilder::new(&root_buf)
        .hidden(false)
        .git_ignore(true)
        .max_depth(Some(24))
        .max_filesize(Some(MAX_SYMBOL_FILE_BYTES))
        .filter_entry(move |e| {
            let rel = strip_prefix_platform(e.path(), &root_filter)
                .unwrap_or_else(|| e.path().to_path_buf());
            !has_skipped_component(&rel) && !is_path_in_protected_dirs(e.path(), &protected_filter)
        })
        .build();

    let mut refs: Vec<SymbolReference> = Vec::new();
    let mut files_scanned = 0usize;
    let mut visited_entries = 0usize;
    const MAX_REF_VISITED_ENTRIES: usize = 50_000;

    'walk: for entry in walker.flatten() {
        visited_entries += 1;
        if visited_entries > MAX_REF_VISITED_ENTRIES
            || files_scanned >= MAX_SCAN_FILES
            || refs.len() >= capped_limit * 4
        {
            break;
        }
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let rel = strip_prefix_platform(path, &root_buf).unwrap_or_else(|| path.to_path_buf());
        if has_skipped_component(&rel) {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        // Skip prose docs & known binary/media extensions, but scan all non-binary source files
        // regardless of extension so Solidity, Vyper, Move, Cairo, PHP, Ruby, Vue, Svelte, etc. all match.
        if matches!(
            ext.as_str(),
            "md" | "txt"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "ico"
                | "pdf"
                | "zip"
                | "gz"
                | "tar"
                | "wasm"
                | "lock"
                | "map"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "mp4"
                | "mp3"
        ) {
            continue;
        }
        let Some(file) = open_regular_file_nonblocking(path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_SYMBOL_FILE_BYTES {
            continue;
        }
        let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
        if file.take(MAX_SYMBOL_FILE_BYTES + 1).read_to_end(&mut buf).is_err() {
            continue;
        }
        if buf.len() as u64 > MAX_SYMBOL_FILE_BYTES || buf.contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(buf) else {
            continue;
        };
        files_scanned += 1;
        let file_path = abliterated_platform::normalize_path_for_compare(path)
            .to_string_lossy()
            .to_string();
        let relative_path = rel.to_string_lossy().replace('\\', "/");

        for (idx, line) in content.lines().enumerate() {
            if line.len() > MAX_SYMBOL_LINE_BYTES {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with('*')
                || (trimmed.starts_with("/*")
                    && trimmed
                        .split_once("*/")
                        .is_none_or(|(_, rest)| rest.trim().is_empty()))
            {
                continue;
            }
            let mut first_match: Option<(usize, bool)> = None;
            let mut first_call_match: Option<usize> = None;
            for m in sym_re.find_iter(line) {
                let prev_ok = line[..m.start()]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !is_ident_char(c));
                let next_ok = line[m.end()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !is_ident_char(c));
                if !(prev_ok && next_ok) {
                    continue;
                }
                let after = line[m.end()..].trim_start();
                let is_call = after.starts_with('(') || after.starts_with("::<");
                if first_match.is_none() {
                    first_match = Some((m.start(), is_call));
                }
                if is_call && first_call_match.is_none() {
                    first_call_match = Some(m.start());
                    break;
                }
            }
            if let Some((match_start, is_call_site)) =
                first_call_match.map(|s| (s, true)).or(first_match)
            {
                let clipped: String = trimmed.chars().take(180).collect();
                let utf16_col = line[..match_start].encode_utf16().count() + 1;
                refs.push(SymbolReference {
                    file_path: file_path.clone(),
                    relative_path: relative_path.clone(),
                    line_number: idx + 1,
                    column: utf16_col,
                    line_text: clipped,
                    is_call_site,
                });
                if refs.len() >= capped_limit * 4 {
                    break 'walk;
                }
            }
        }
    }

    // Prioritize call sites first for fast reachability tracing, then sort deterministically
    refs.sort_by(|a, b| {
        b.is_call_site
            .cmp(&a.is_call_site)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
    });
    refs.truncate(capped_limit);
    Ok(refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn indexes_and_ranks_rust_ts_python_and_markdown_symbols() {
        let ws = std::env::temp_dir().join(format!("abliterated-syms-{}", Uuid::new_v4()));
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("src/engine.rs"),
            "pub struct SwarmPlanner {\n    pub lanes: usize,\n}\npub async fn execute_guarded_tool_call() {}\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/App.tsx"),
            "export interface AgentConfig { id: string }\nexport const SwarmWorkspaceView = () => null;\n",
        )
        .unwrap();
        fs::write(ws.join("src/helper.py"), "class AuditRunner:\n    pass\ndef run_check():\n    return True\n")
            .unwrap();
        fs::write(
            ws.join("README.md"),
            "# Swarm Architecture\n```ts\n~~~\n# still fenced heading\n```\n## Real Section\n",
        )
        .unwrap();

        let root = ws.to_string_lossy().to_string();
        let all = search_workspace_symbols(&root, "", 50).expect("list all");
        assert!(all.iter().any(|s| s.name == "SwarmPlanner" && s.kind == "struct"));
        assert!(all.iter().any(|s| s.name == "execute_guarded_tool_call" && s.kind == "function"));
        assert!(all.iter().any(|s| s.name == "AgentConfig" && s.kind == "interface"));
        assert!(all.iter().any(|s| s.name == "SwarmWorkspaceView" && s.kind == "function"));
        assert!(all.iter().any(|s| s.name == "AuditRunner" && s.kind == "class"));
        assert!(all.iter().any(|s| s.name == "Swarm Architecture" && s.kind == "heading"));
        assert!(all.iter().any(|s| s.name == "Real Section" && s.kind == "heading"));
        assert!(!all.iter().any(|s| s.name == "still fenced heading"));

        let ranked = search_workspace_symbols(&root, "SwarmPlanner", 10).expect("exact rank");
        assert_eq!(ranked[0].name, "SwarmPlanner");
        assert_eq!(ranked[0].relative_path, "src/engine.rs");
        assert_eq!(ranked[0].line_number, 1);

        let camel = search_workspace_symbols(&root, "swv", 10).expect("camelCase");
        assert!(camel.iter().any(|s| s.name == "SwarmWorkspaceView"));

        // M-SV-1: Workspace located under an ancestor directory named `target` must still index symbols
        let nested_ws = ws.join("target").join("client-app");
        fs::create_dir_all(nested_ws.join("src")).unwrap();
        fs::write(nested_ws.join("src/mod.rs"), "pub fn nested_target_fn() {}\n").unwrap();
        let nested_hits = search_workspace_symbols(&nested_ws.to_string_lossy(), "nested_target_fn", 10)
            .expect("nested workspace under target ancestor should index");
        assert_eq!(nested_hits.len(), 1);
        assert_eq!(nested_hits[0].name, "nested_target_fn");

        // Reference / call-site tracer verification
        fs::write(
            ws.join("src/caller.rs"),
            "// execute_guarded_tool_call() in comment should be skipped\nuse crate::engine::execute_guarded_tool_call;\nfn run() { execute_guarded_tool_call(); }\n",
        )
        .unwrap();
        let refs = find_symbol_references(&root, "execute_guarded_tool_call", 20).expect("refs");
        assert!(refs.len() >= 2);
        assert!(refs[0].is_call_site, "call sites should rank first");
        assert!(refs.iter().any(|r| r.relative_path == "src/caller.rs" && r.line_number == 3 && r.is_call_site));
        assert!(!refs.iter().any(|r| r.relative_path == "src/caller.rs" && r.line_number == 1));
        assert!(find_symbol_references(&root, "bad;regex", 10).is_err());

        // M-SW-1: `$` JS/TS identifiers (leading and trailing `$`) match exact identifier boundaries
        fs::write(
            ws.join("src/dollar.ts"),
            "const $store = init();\nconst not_$store = 0;\nstream$();\nconst x = my_stream$();\n",
        )
        .unwrap();
        let leading_dollar = find_symbol_references(&root, "$store", 10).expect("$store refs");
        assert_eq!(leading_dollar.len(), 1);
        assert_eq!(leading_dollar[0].line_number, 1);
        let trailing_dollar = find_symbol_references(&root, "stream$", 10).expect("stream$ refs");
        assert_eq!(trailing_dollar.len(), 1);
        assert_eq!(trailing_dollar[0].line_number, 3);
        assert!(trailing_dollar[0].is_call_site);

        // Same-line ref followed by call site + UTF-16 column alignment
        fs::write(
            ws.join("src/same_line.ts"),
            "/* —→ */ if (verifyToken) { verifyToken(req); }\n",
        )
        .unwrap();
        let same_line_refs = find_symbol_references(&root, "verifyToken", 10).expect("same_line refs");
        assert_eq!(same_line_refs.len(), 1);
        assert!(same_line_refs[0].is_call_site, "call site after guard ref must be detected");
        // "/* —→ */ if (verifyToken) { " = 28 UTF-16 code units -> column 29
        assert_eq!(same_line_refs[0].column, 29);

        let _ = fs::remove_dir_all(&ws);
    }
}
