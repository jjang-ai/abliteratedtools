// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::scope::ScopeRule;
use abliterated_platform::{
    is_protected_credential_path, strip_non_root_trailing_separators,
    try_resolve_path_for_security_check,
};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

static REPORT_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);
static REPORT_SECRET_RE: OnceLock<Regex> = OnceLock::new();
static REPORT_HOME_PATH_RE: OnceLock<Regex> = OnceLock::new();

fn report_secret_regex() -> &'static Regex {
    REPORT_SECRET_RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?s:-----BEGIN\ [A-Z0-9\ ]{0,32}PRIVATE\ KEY-----.*?-----END\ [A-Z0-9\ ]{0,32}PRIVATE\ KEY-----)",
            r"|\bsk-(?:ant|proj|or|live|test)-[A-Za-z0-9_-]{12,}",
            r"|\bsk-[A-Za-z0-9]{20,}",
            r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}",
            r"|\bgithub_pat_[A-Za-z0-9_]{20,}",
            r"|\bAKIA[0-9A-Z]{16}\b",
            r"|\bxox[baprs]-[A-Za-z0-9-]{12,}",
            r"|\bAIza[0-9A-Za-z_-]{30,}",
            r"|\blyber_[A-Za-z0-9_-]{8,}",
            r"|\bpypi-[A-Za-z0-9_-]{24,}",
            r"|\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,}",
            r"|(?i:\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,})",
            r"|(?i:\b(?:cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n']{12,})",
            r"|(?i:([?&](?:api[_-]?key|token|access[_-]?token|auth|secret|key|password|passwd|jwt|session[_-]?id|sig|signature)=)[^&\s\x22'`<>]+)"
        ))
        .expect("valid report secret redaction regex")
    })
}

fn report_home_path_regex() -> &'static Regex {
    REPORT_HOME_PATH_RE.get_or_init(|| {
        Regex::new(r"(?:/Users/[^/\s'\x22`]+|/home/[^/\s'\x22`]+|[A-Za-z]:[\\/]Users[\\/][^\\/\s'\x22`]+)")
            .expect("valid home path redaction regex")
    })
}

fn relativize_workspace_display(workspace_root: &str) -> String {
    let norm = strip_windows_verbatim_slashes(workspace_root);
    let trimmed = norm.trim().trim_end_matches('/');
    trimmed
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .unwrap_or("workspace")
        .to_string()
}

fn scrub_report_text(raw: &str, workspace_root: &str, redact_secrets: bool) -> String {
    let mut s = raw.to_string();
    let trimmed_root = workspace_root.trim().trim_end_matches(['/', '\\']);
    if trimmed_root.len() >= 4 {
        s = s.replace(trimmed_root, ".");
        let slash_root = trimmed_root.replace('\\', "/");
        if slash_root != trimmed_root {
            s = s.replace(&slash_root, ".");
        }
    }
    s = report_home_path_regex().replace_all(&s, "~").into_owned();
    if redact_secrets {
        s = report_secret_regex()
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                if let Some(qp_prefix) = caps.get(1) {
                    format!("{}[REDACTED]", qp_prefix.as_str())
                } else {
                    "[REDACTED_SECRET]".to_string()
                }
            })
            .into_owned();
    }
    s
}

fn sanitize_report_request_for_export(req: &ExportReportRequest) -> ExportReportRequest {
    let redact = !req.include_raw_secrets;
    let ws_root = &req.workspace_root;
    let mut cloned = req.clone();
    cloned.workspace_root = relativize_workspace_display(ws_root);
    cloned.engagement_name = scrub_report_text(&req.engagement_name, ws_root, redact);
    cloned.findings = req
        .findings
        .iter()
        .map(|f| {
            let mut nf = f.clone();
            nf.title = scrub_report_text(&f.title, ws_root, redact);
            nf.target = f
                .target
                .as_deref()
                .map(|t| scrub_report_text(t, ws_root, redact));
            nf.file_path = f.file_path.as_deref().map(|fp| {
                let rel = normalize_sarif_uri(fp, ws_root);
                report_home_path_regex().replace_all(&rel, "~").into_owned()
            });
            nf.description = scrub_report_text(&f.description, ws_root, redact);
            nf.poc = scrub_report_text(&f.poc, ws_root, redact);
            nf.remediation = scrub_report_text(&f.remediation, ws_root, redact);
            nf.snippet = f
                .snippet
                .as_deref()
                .map(|sn| scrub_report_text(sn, ws_root, redact));
            nf.poc_command = f
                .poc_command
                .as_deref()
                .map(|c| scrub_report_text(c, ws_root, redact));
            nf.source_sink_trace = f
                .source_sink_trace
                .iter()
                .map(|step| scrub_report_text(step, ws_root, redact))
                .collect();
            nf
        })
        .collect();
    cloned.scope_rules = req
        .scope_rules
        .iter()
        .map(|r| {
            let mut nr = r.clone();
            nr.note = r
                .note
                .as_deref()
                .map(|n| scrub_report_text(n, ws_root, redact));
            nr
        })
        .collect();
    cloned
}

fn sanitize_cvss(cvss: f64) -> f64 {
    if cvss.is_finite() {
        cvss.clamp(0.0, 10.0)
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportFindingInput {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub cvss: f64,
    #[serde(default)]
    pub cvss_vector: Option<String>,
    pub status: String,
    pub target: Option<String>,
    pub file_path: Option<String>,
    #[serde(default)]
    pub line_number: Option<usize>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub verification_status: Option<String>,
    #[serde(default)]
    pub poc_command: Option<String>,
    #[serde(default)]
    pub evidence_http_ids: Vec<String>,
    #[serde(default)]
    pub snippet: Option<String>,
    pub description: String,
    pub source_sink_trace: Vec<String>,
    pub poc: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReportRequest {
    pub engagement_name: String,
    pub workspace_root: String,
    pub format: String, // "markdown" | "html" | "sarif" | "json"
    pub output_path: String,
    pub scope_rules: Vec<ScopeRule>,
    pub findings: Vec<ReportFindingInput>,
    #[serde(default)]
    pub include_raw_secrets: bool,
}

fn is_git_metadata_component(name: &std::ffi::OsStr) -> bool {
    let lower = name.to_string_lossy().to_ascii_lowercase();
    lower == ".git" || lower.starts_with(".git:")
}

fn path_touches_git_metadata(path: &Path) -> bool {
    let has_git = |p: &Path| {
        p.components().any(|c| match c {
            Component::Normal(s) => is_git_metadata_component(s),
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

fn ensure_writable_regular_or_missing(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(
                    "Refusing to write engagement report over a symlink or non-regular file"
                        .into(),
                );
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed inspecting report destination path: {e}")),
    }
}

const MAX_REPORT_FINDINGS: usize = 5_000;
const MAX_REPORT_BYTES: usize = 32 * 1024 * 1024;

pub fn export_engagement_report(req: &ExportReportRequest) -> Result<String, String> {
    if req.findings.len() > MAX_REPORT_FINDINGS {
        return Err(format!(
            "Report exceeds maximum {MAX_REPORT_FINDINGS} findings safety limit"
        ));
    }
    let raw_out = req.output_path.trim();
    if raw_out.is_empty() || raw_out.contains('\0') {
        return Err("Report output path cannot be empty or contain NUL bytes".into());
    }
    if raw_out.ends_with('/') || raw_out.ends_with('\\') {
        return Err("Report output path must name a file, not a directory".into());
    }
    let raw_leaf = raw_out.rsplit(['/', '\\']).next().unwrap_or(raw_out);
    if raw_leaf.is_empty() || raw_leaf == "." || raw_leaf == ".." {
        return Err("Report output path must end in a regular filename".into());
    }
    let out_buf = strip_non_root_trailing_separators(Path::new(raw_out));
    let out = out_buf.as_path();
    #[cfg(windows)]
    {
        if out.components().any(|c| match c {
            Component::Normal(s) => s.to_string_lossy().contains(':'),
            _ => false,
        }) {
            return Err("Refusing Windows NTFS Alternate Data Stream (':') report path".into());
        }
    }
    // Reject non-Normal leaf components (`.`, `..`, root) BEFORE creating parent directories
    let file_name = match out.components().next_back() {
        Some(Component::Normal(name)) if !name.is_empty() => name.to_os_string(),
        _ => return Err("Report output path must end in a regular filename".into()),
    };
    if is_protected_credential_path(out) {
        return Err("Refusing to write engagement report into a protected credential directory".into());
    }
    if path_touches_git_metadata(out) {
        return Err("Refusing to write engagement report inside .git metadata".into());
    }
    ensure_writable_regular_or_missing(out)?;
    let safe_req = sanitize_report_request_for_export(req);
    let content = match safe_req.format.as_str() {
        "html" => render_html(&safe_req),
        "sarif" => render_sarif(&safe_req)?,
        "json" => render_json(&safe_req)?,
        _ => render_markdown(&safe_req),
    };
    if content.len() > MAX_REPORT_BYTES {
        return Err(format!(
            "Rendered report exceeds {} MiB safety limit",
            MAX_REPORT_BYTES / (1024 * 1024)
        ));
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("Failed to create report dir: {e}"))?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Failed canonicalizing report dir: {e}"))?;
    if is_protected_credential_path(&canon_parent) {
        return Err("Refusing to write engagement report into a protected credential directory".into());
    }
    if path_touches_git_metadata(&canon_parent) {
        return Err("Refusing to write engagement report inside .git metadata".into());
    }
    let safe_out = canon_parent.join(&file_name);
    if is_protected_credential_path(&safe_out) || path_touches_git_metadata(&safe_out) {
        return Err("Refusing to write engagement report to a protected or .git path".into());
    }
    ensure_writable_regular_or_missing(&safe_out)?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = REPORT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(
        ".abliterated-report.tmp.{}.{nonce}.{seq}",
        std::process::id()
    ));
    let write_res: std::io::Result<()> = {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create report temp file: {e}"))?;
        f.write_all(content.as_bytes()).and_then(|_| f.sync_all())
    };
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write report: {e}"));
    }
    // Re-check destination symlink/file type immediately before atomic rename (fail-closed on non-NotFound errors)
    if let Err(e) = ensure_writable_regular_or_missing(&safe_out) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Err(e) = fs::rename(&tmp_path, &safe_out) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to finalize report: {e}"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        match fs::symlink_metadata(&safe_out) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    let _ = fs::remove_file(&tmp_path);
                    return Err("Refusing to write engagement report over a symlink or non-regular file".into());
                }
                let backup = canon_parent.join(format!(
                    ".abliterated-report.bak.{}.{nonce}.{seq}",
                    std::process::id()
                ));
                match fs::symlink_metadata(&backup) {
                    Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                        let _ = fs::remove_file(&backup);
                    }
                    Ok(_) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err("Refusing to overwrite symlink or non-regular report backup".into());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(format!("Failed inspecting report backup path: {e}"));
                    }
                }
                if let Err(e) = fs::rename(&safe_out, &backup) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed preparing report atomic swap: {e}"));
                }
                if let Err(e) = fs::rename(&tmp_path, &safe_out) {
                    let _ = fs::rename(&backup, &safe_out);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed to finalize report: {e}"));
                }
                let _ = fs::remove_file(&backup);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = fs::rename(&tmp_path, &safe_out) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed to finalize report: {e}"));
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("Failed inspecting report destination before rename: {e}"));
            }
        }
    }
    Ok(raw_out.to_string())
}

fn sanitize_md_inline(s: &str) -> String {
    s.chars()
        .map(|c| if matches!(c, '`' | '\r' | '\n') || c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Sanitizes untrusted text rendered outside backtick code spans in Markdown headings/bullets,
/// blocking raw HTML tags (`<script>`, `<img>`) and Markdown link/image beacon injections (`[x](...)`).
fn sanitize_md_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '`' | '\r' | '\n' => out.push(' '),
            ch if ch.is_control() => out.push(' '),
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            other => out.push(other),
        }
    }
    out.trim().to_string()
}

/// Sanitizes untrusted multi-line Markdown narrative fields (`description`, `remediation`),
/// preserving paragraph line breaks while blocking raw HTML tags, backslash-prefixed CommonMark link/image
/// beacon breakouts, and control bytes.
fn sanitize_md_multiline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\r' => {}
            '\n' | '\t' => out.push(c),
            ch if ch.is_control() => out.push(' '),
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            other => out.push(other),
        }
    }
    out.trim().to_string()
}

fn sanitize_md_code_block(s: &str) -> String {
    let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect()
}

fn markdown_fence_for(body: &str) -> String {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for ch in body.chars() {
        if ch == '`' {
            cur += 1;
            if cur > max_run {
                max_run = cur;
            }
        } else {
            cur = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

fn safe_html_severity_class(sev: &str) -> &'static str {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "info",
    }
}

fn render_markdown(req: &ExportReportRequest) -> String {
    let now = Utc::now().format("%Y-%m-%d %H:%M UTC");
    let mut md = format!(
        "# Security Assessment Report — {}\n\n- **Generated:** {}\n- **Workspace:** `{}`\n- **Total Findings:** {}\n\n## Rules of Engagement (Scope)\n\n",
        sanitize_md_text(&req.engagement_name),
        now,
        sanitize_md_inline(&req.workspace_root),
        req.findings.len()
    );

    for r in req.scope_rules.iter().filter(|r| r.enabled) {
        md.push_str(&format!(
            "- `{}` `{}`{}\n",
            sanitize_md_inline(&r.mode.to_uppercase()),
            sanitize_md_inline(&r.pattern),
            r.note
                .as_deref()
                .map(|n| format!(" — {}", sanitize_md_text(n)))
                .unwrap_or_default()
        ));
    }

    md.push_str("\n## Findings\n\n");
    for f in &req.findings {
        md.push_str(&format!(
            "### [{}] {} (CVSS {:.1} · {})\n\n",
            sanitize_md_text(&f.severity.to_uppercase()),
            sanitize_md_text(&f.title),
            sanitize_cvss(f.cvss),
            sanitize_md_text(&f.status.to_uppercase())
        ));
        if let Some(vec) = f.cvss_vector.as_deref().filter(|v| !v.trim().is_empty()) {
            let safe_vec = sanitize_md_inline(vec);
            if !safe_vec.is_empty() {
                md.push_str(&format!("- **CVSS v3.1 Vector:** `{safe_vec}`\n"));
            }
        }
        if let Some(cwe) = f.cwe.as_deref().filter(|v| !v.trim().is_empty()) {
            let safe_cwe = sanitize_md_inline(cwe);
            if !safe_cwe.is_empty() {
                md.push_str(&format!("- **CWE:** `{safe_cwe}`\n"));
            }
        }
        if let Some(vs) = f.verification_status.as_deref().filter(|v| !v.trim().is_empty()) {
            let safe_vs = sanitize_md_inline(vs);
            if !safe_vs.is_empty() {
                md.push_str(&format!("- **Verification Status:** `{safe_vs}`\n"));
            }
        }
        if !f.evidence_http_ids.is_empty() {
            let safe_ids: Vec<String> = f
                .evidence_http_ids
                .iter()
                .map(|id| sanitize_md_inline(id))
                .filter(|id| !id.is_empty())
                .map(|id| format!("`{id}`"))
                .collect();
            if !safe_ids.is_empty() {
                md.push_str(&format!("- **Evidence HTTP IDs:** {}\n", safe_ids.join(", ")));
            }
        }
        if let Some(t) = &f.target {
            let safe_t = sanitize_md_inline(t);
            if !safe_t.is_empty() {
                md.push_str(&format!("- **Target:** `{safe_t}`\n"));
            }
        }
        if let Some(fp) = &f.file_path {
            let safe_fp = sanitize_md_inline(fp);
            if !safe_fp.is_empty() {
                let loc = match f.line_number.filter(|&n| n >= 1) {
                    Some(ln) => format!("{safe_fp}:{ln}"),
                    None => safe_fp,
                };
                md.push_str(&format!("- **File:** `{loc}`\n"));
            }
        }
        md.push_str(&format!("\n{}\n\n", sanitize_md_multiline(&f.description)));
        if !f.source_sink_trace.is_empty() {
            md.push_str("#### Source → Sink Trace\n");
            for (i, step) in f.source_sink_trace.iter().enumerate() {
                md.push_str(&format!("{}. `{}`\n", i + 1, sanitize_md_inline(step)));
            }
            md.push('\n');
        }
        if let Some(cmd) = f.poc_command.as_deref().filter(|c| !c.trim().is_empty()) {
            let safe_cmd = sanitize_md_code_block(cmd);
            let fence = markdown_fence_for(&safe_cmd);
            md.push_str(&format!("#### Reproducible PoC Command\n{fence}\n{safe_cmd}\n{fence}\n\n"));
        }
        if !f.poc.trim().is_empty() {
            let safe_poc = sanitize_md_code_block(&f.poc);
            let fence = markdown_fence_for(&safe_poc);
            md.push_str(&format!("#### Verification Evidence\n{fence}\n{safe_poc}\n{fence}\n\n"));
        }
        md.push_str(&format!(
            "#### Remediation\n{}\n\n---\n\n",
            sanitize_md_multiline(&f.remediation)
        ));
    }
    md
}

fn render_html(req: &ExportReportRequest) -> String {
    let now = Utc::now().format("%Y-%m-%d %H:%M UTC");
    let scope_items: String = req
        .scope_rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| {
            format!(
                "<li><code>{}</code> <code>{}</code>{}</li>",
                escape_html(&r.mode.to_uppercase()),
                escape_html(&r.pattern),
                r.note
                    .as_deref()
                    .map(|n| format!(" — {}", escape_html(n)))
                    .unwrap_or_default()
            )
        })
        .collect();

    let mut findings_html = String::new();
    for f in &req.findings {
        let trace_items: String = f
            .source_sink_trace
            .iter()
            .map(|s| format!("<li><code>{}</code></li>", escape_html(s)))
            .collect();
        let vector_line = f
            .cvss_vector
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .map(|v| format!("<div class=\"muted\">CVSS v3.1: <code>{}</code></div>", escape_html(v)))
            .unwrap_or_default();
        let cwe_line = f
            .cwe
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .map(|v| format!("<div class=\"muted\">CWE: <code>{}</code></div>", escape_html(v)))
            .unwrap_or_default();
        let verification_line = f
            .verification_status
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .map(|v| format!("<div class=\"muted\">Verification: <code>{}</code></div>", escape_html(v)))
            .unwrap_or_default();
        let evidence_line = if f.evidence_http_ids.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = f
                .evidence_http_ids
                .iter()
                .map(|id| format!("<code>{}</code>", escape_html(id)))
                .collect();
            format!("<div class=\"muted\">HTTP Evidence: {}</div>", items.join(", "))
        };
        let poc_cmd_section = f
            .poc_command
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .map(|c| format!("<h4>Reproducible PoC Command</h4><pre>{}</pre>", escape_html(c)))
            .unwrap_or_default();
        let target_line = f
            .target
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(|t| format!("<div class=\"muted\">Target: <code>{}</code></div>", escape_html(t)))
            .unwrap_or_default();
        let file_line = f
            .file_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(|p| {
                let loc = match f.line_number.filter(|&n| n >= 1) {
                    Some(ln) => format!("{p}:{ln}"),
                    None => p.to_string(),
                };
                format!("<div class=\"muted\">File: <code>{}</code></div>", escape_html(&loc))
            })
            .unwrap_or_default();
        findings_html.push_str(&format!(
            r#"<section class="card">
  <div class="meta"><span class="badge sev-{sev}">{sev_up} · CVSS {cvss:.1}</span> <span class="muted">{id} · {status}</span></div>
  <h3>{title}</h3>
  {vector_line}{cwe_line}{verification_line}{evidence_line}{target_line}{file_line}
  <p>{desc}</p>
  <h4>Source → Sink Trace</h4>
  <ol>{trace}</ol>
  {poc_cmd_section}
  <h4>Verification Evidence</h4>
  <pre>{poc}</pre>
  <h4>Remediation</h4>
  <p class="ok">{rem}</p>
</section>"#,
            sev = safe_html_severity_class(&f.severity),
            sev_up = escape_html(&f.severity.to_uppercase()),
            cvss = sanitize_cvss(f.cvss),
            id = escape_html(&f.id),
            status = escape_html(&f.status.to_uppercase()),
            title = escape_html(&f.title),
            vector_line = vector_line,
            cwe_line = cwe_line,
            verification_line = verification_line,
            evidence_line = evidence_line,
            poc_cmd_section = poc_cmd_section,
            target_line = target_line,
            file_line = file_line,
            desc = escape_html(&f.description),
            trace = trace_items,
            poc = escape_html(&f.poc),
            rem = escape_html(&f.remediation),
        ));
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>{title} — abliterated.tools Report</title>
<style>
  body {{ background:#111110; color:#ECEBE5; font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",sans-serif; max-width:920px; margin:0 auto; padding:32px 24px; line-height:1.55; }}
  h1 {{ font-size:24px; border-bottom:2px solid #E8C547; padding-bottom:10px; }}
  .card {{ background:#161614; border:1px solid #2A2A25; border-radius:6px; padding:18px; margin:16px 0; }}
  .badge {{ font-family:monospace; font-size:11px; font-weight:700; padding:2px 7px; border-radius:3px; }}
  .sev-critical {{ background:rgba(247,106,106,.14); color:#F76A6A; }}
  .sev-high {{ background:rgba(240,140,75,.16); color:#F08C4B; }}
  .sev-medium {{ background:rgba(201,154,62,.16); color:#C99A3E; }}
  .sev-low {{ background:rgba(107,163,214,.16); color:#6BA3D6; }}
  .sev-info {{ background:rgba(160,159,149,.16); color:#A09F95; }}
  .muted {{ font-family:monospace; font-size:11px; color:#75746B; margin-left:8px; }}
  pre, code {{ font-family:"IBM Plex Mono",Menlo,monospace; font-size:12px; background:#0B0B0A; padding:2px 5px; border-radius:4px; }}
  pre {{ padding:10px; overflow-x:auto; border:1px solid #262622; }}
  .ok {{ background:rgba(78,191,128,.08); border:1px solid rgba(78,191,128,.25); padding:10px; border-radius:4px; }}
</style>
</head>
<body>
  <h1>{title}</h1>
  <p class="muted">Generated {now} · Workspace: {ws} · abliterated.tools</p>
  <section class="card"><h3>Rules of Engagement (Scope)</h3><ul>{scope_items}</ul></section>
  {findings_html}
</body>
</html>"#,
        title = escape_html(&req.engagement_name),
        now = now,
        ws = escape_html(&req.workspace_root),
        findings_html = findings_html,
    )
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn strip_windows_verbatim_slashes(s: &str) -> String {
    let norm = s.trim().replace('\\', "/");
    if norm.len() >= 8
        && norm.is_char_boundary(8)
        && (norm[..8].eq_ignore_ascii_case("//?/UNC/") || norm[..8].eq_ignore_ascii_case("//./UNC/"))
    {
        format!("//{}", &norm[8..])
    } else if let Some(rest) = norm.strip_prefix("//?/").or_else(|| norm.strip_prefix("//./")) {
        rest.to_string()
    } else {
        norm
    }
}

/// Normalizes a finding file path into a forward-slash SARIF 2.1.0 relative URI when inside workspace_root.
fn normalize_sarif_uri(raw: &str, workspace_root: &str) -> String {
    let norm_raw = strip_windows_verbatim_slashes(raw);
    let norm_root = strip_windows_verbatim_slashes(workspace_root);
    let norm_root_trimmed = norm_root.trim_end_matches('/');
    if !norm_root_trimmed.is_empty() {
        let prefix = format!("{norm_root_trimmed}/");
        if let Some(rel) = norm_raw.strip_prefix(&prefix) {
            return rel.to_string();
        }
        // Handle Windows drive/UNC and macOS case-insensitive APFS path casing differences
        let is_ci_style = (norm_root_trimmed.len() >= 2
            && norm_root_trimmed.as_bytes()[0].is_ascii_alphabetic()
            && norm_root_trimmed.as_bytes()[1] == b':')
            || norm_root_trimmed.starts_with("//")
            || cfg!(any(target_os = "windows", target_os = "macos"));
        if is_ci_style
            && norm_raw.len() > prefix.len()
            && norm_raw.is_char_boundary(prefix.len())
            && norm_raw[..prefix.len()].eq_ignore_ascii_case(&prefix)
        {
            return norm_raw[prefix.len()..].to_string();
        }
    }
    norm_raw
}

/// Renders structured JSON Engagement Findings report for programmatic ingestion & archiving.
fn render_json(req: &ExportReportRequest) -> Result<String, String> {
    let mut by_severity = serde_json::Map::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        let count = req
            .findings
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case(sev))
            .count();
        by_severity.insert(sev.to_string(), serde_json::json!(count));
    }
    let payload = serde_json::json!({
        "schema": "abliterated.tools/engagement-report/v1",
        "generatedAt": Utc::now().to_rfc3339(),
        "engagementName": req.engagement_name,
        "workspaceName": Path::new(&req.workspace_root)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("workspace"),
        "summary": {
            "totalFindings": req.findings.len(),
            "bySeverity": by_severity,
            "scopeRulesCount": req.scope_rules.len(),
        },
        "scopeRules": req.scope_rules,
        "findings": req.findings,
    });
    serde_json::to_string_pretty(&payload).map_err(|e| format!("Failed serializing JSON report: {e}"))
}

/// Renders standard SARIF 2.1.0 JSON for GitHub Code Scanning, DefectDojo, and CI/CD ingestion.
fn render_sarif(req: &ExportReportRequest) -> Result<String, String> {
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut rule_index_map: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    for f in &req.findings {
        if !rule_index_map.contains_key(&f.id) {
            let idx = rules.len();
            rule_index_map.insert(f.id.clone(), idx);
            let mut rule_tags: Vec<String> = Vec::new();
            if let Some(cwe) = f.cwe.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
                rule_tags.push(cwe.to_string());
            }
            rules.push(serde_json::json!({
                "id": f.id,
                "name": f.title,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "help": { "text": f.remediation },
                "properties": {
                    "security-severity": format!("{:.1}", sanitize_cvss(f.cvss)),
                    "severity": f.severity,
                    "status": f.status,
                    "tags": rule_tags
                }
            }));
        }
    }

    let results: Vec<serde_json::Value> = req
        .findings
        .iter()
        .map(|f| {
            let sev_low = f.severity.trim().to_ascii_lowercase();
            let level = match sev_low.as_str() {
                "critical" | "high" => "error",
                "medium" => "warning",
                _ => "note",
            };
            let uri = f
                .file_path
                .as_deref()
                .filter(|p| !p.trim().is_empty())
                .map(|p| {
                    // Only strip workspace_root when it looks like an absolute path; sanitized
                    // requests replace workspace_root with a bare basename and already relativized `p`.
                    let ws_is_path = req.workspace_root.contains('/') || req.workspace_root.contains('\\');
                    if ws_is_path {
                        normalize_sarif_uri(p, &req.workspace_root)
                    } else {
                        strip_windows_verbatim_slashes(p).trim_start_matches('/').to_string()
                    }
                })
                .or_else(|| f.target.clone().filter(|t| !t.trim().is_empty()))
                .unwrap_or_else(|| "engagement-target".to_string());
            let mut phys = serde_json::json!({
                "artifactLocation": { "uri": uri }
            });
            let snippet_text = f
                .snippet
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if f.line_number.is_some_and(|n| n >= 1) || snippet_text.is_some() {
                let mut region = serde_json::Map::new();
                if let Some(ln) = f.line_number.filter(|&n| n >= 1) {
                    region.insert("startLine".to_string(), serde_json::json!(ln));
                }
                if let Some(snip) = snippet_text {
                    region.insert("snippet".to_string(), serde_json::json!({ "text": snip }));
                }
                phys["region"] = serde_json::Value::Object(region);
            }
            let mut result_tags: Vec<String> = Vec::new();
            if let Some(cwe) = f.cwe.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
                result_tags.push(cwe.to_string());
            }
            serde_json::json!({
                "ruleId": f.id,
                "ruleIndex": rule_index_map.get(&f.id).copied().unwrap_or(0),
                "level": level,
                "message": {
                    "text": format!("{}\n\nRemediation: {}", f.description, f.remediation)
                },
                "locations": [{
                    "physicalLocation": phys
                }],
                "properties": {
                    "cvss": sanitize_cvss(f.cvss),
                    "cvssVector": f.cvss_vector,
                    "severity": f.severity,
                    "status": f.status,
                    "cwe": f.cwe,
                    "verificationStatus": f.verification_status,
                    "pocCommand": f.poc_command,
                    "evidenceHttpIds": f.evidence_http_ids,
                    "tags": result_tags,
                    "sourceSinkTrace": f.source_sink_trace,
                    "poc": f.poc
                }
            })
        })
        .collect();

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "abliterated.tools",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://abliterated.tools",
                    "rules": rules
                }
            },
            "automationDetails": {
                "id": req.engagement_name
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).map_err(|e| format!("SARIF serialization failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_sarif_2_1_0_payload() {
        let req = ExportReportRequest {
            engagement_name: "Acme Lab".into(),
            workspace_root: r"C:\work\demo".into(),
            format: "sarif".into(),
            output_path: "/tmp/out.sarif".into(),
            scope_rules: vec![],
            include_raw_secrets: false,
            findings: vec![ReportFindingInput {
                id: "f-001".into(),
                title: "JWT Alg None".into(),
                severity: "critical".into(),
                cvss: 9.1,
                cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N".into()),
                status: "confirmed".into(),
                target: Some("https://api.acme-lab.local/auth".into()),
                file_path: Some(r"C:\work\demo\src\auth.ts".into()),
                line_number: Some(42),
                cwe: Some("CWE-347".into()),
                verification_status: Some("dynamically_verified".into()),
                poc_command: Some("curl -s https://api.acme-lab.local/auth -H 'Authorization: Bearer eyJ...'".into()),
                evidence_http_ids: vec!["http-agent-123".into()],
                snippet: Some("jwt.verify(token, key)".into()),
                description: "Accepts unsigned JWTs".into(),
                source_sink_trace: vec!["src/auth.ts:42".into()],
                poc: "curl ...".into(),
                remediation: "Pin RS256".into(),
            }],
        };
        let raw = render_sarif(&req).expect("sarif");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["version"], "2.1.0");
        assert_eq!(v["runs"][0]["results"][0]["level"], "error");
        assert_eq!(v["runs"][0]["results"][0]["ruleId"], "f-001");
        assert_eq!(v["runs"][0]["results"][0]["ruleIndex"], 0);
        assert_eq!(
            v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/auth.ts"
        );
        assert_eq!(
            v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );
        assert_eq!(
            v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["snippet"]["text"],
            "jwt.verify(token, key)"
        );
        assert_eq!(
            v["runs"][0]["results"][0]["properties"]["tags"][0],
            "CWE-347"
        );
        assert_eq!(
            v["runs"][0]["results"][0]["properties"]["cvssVector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        );
        assert!(render_markdown(&req).contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"));
        assert!(render_html(&req).contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"));
    }

    #[test]
    fn hardens_markdown_fences_and_html_attributes() {
        let req = ExportReportRequest {
            engagement_name: "Audit`One\nInjected".into(),
            workspace_root: "/tmp/ws".into(),
            format: "markdown".into(),
            output_path: "/tmp/out.md".into(),
            scope_rules: vec![],
            include_raw_secrets: false,
            findings: vec![ReportFindingInput {
                id: "f-002".into(),
                title: "Quote 'test'".into(),
                severity: "high\" onclick=\"alert(1)".into(),
                cvss: 7.5,
                cvss_vector: None,
                status: "open".into(),
                target: Some("https://example.com/`evil`\n# Heading".into()),
                file_path: Some("src/a`b.ts".into()),
                line_number: Some(10),
                cwe: None,
                verification_status: None,
                poc_command: None,
                evidence_http_ids: Vec::new(),
                snippet: None,
                description: "Desc".into(),
                source_sink_trace: vec!["step`1\nbreak".into()],
                poc: "before\n````\ninside\n````\nafter".into(),
                remediation: "Fix".into(),
            }],
        };
        let md = render_markdown(&req);
        assert!(md.contains("`````"), "Expected 5-backtick fence around 4-backtick PoC");
        assert!(!md.contains("\n# Heading"), "Newline injection must not start a Markdown heading");
        assert!(!md.contains("\nInjected"), "Newline injection in engagement name must be flattened");
        assert!(md.contains("`https://example.com/ evil  # Heading`"));
        let html = render_html(&req);
        assert!(html.contains(r#"class="badge sev-info""#), "Untrusted severity must fall back to allowlisted sev-info");
        assert!(html.contains("Quote &#39;test&#39;"), "Single quotes must be HTML-escaped");

        // Windows case-insensitive SARIF URI normalization & .git write blocking
        assert_eq!(
            normalize_sarif_uri(r"c:\Users\Dev\Repo\src\auth.ts", r"C:\users\dev\repo"),
            "src/auth.ts"
        );
        let mut git_req = req.clone();
        git_req.output_path = "/tmp/repo/.git/hooks/post-checkout".into();
        assert!(export_engagement_report(&git_req).is_err());

        // Non-finite CVSS must clamp cleanly to 0.0 and symlink report destinations must be rejected
        let mut nan_req = req;
        nan_req.findings[0].cvss = f64::NAN;
        let sarif_nan = render_sarif(&nan_req).expect("sarif with nan");
        assert!(!sarif_nan.contains("NaN"));
        let parsed_nan: serde_json::Value = serde_json::from_str(&sarif_nan).unwrap();
        assert_eq!(parsed_nan["runs"][0]["results"][0]["properties"]["cvss"], 0.0);
        assert_eq!(parsed_nan["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "0.0");
        assert!(!render_markdown(&nan_req).contains("NaN"));
        assert!(!render_html(&nan_req).contains("NaN"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let tmp = std::env::temp_dir().join(format!("abliterated-rep-sym-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&tmp).unwrap();
            let real_file = tmp.join("victim.txt");
            fs::write(&real_file, "KEEP").unwrap();
            let link = tmp.join("out.md");
            symlink(&real_file, &link).unwrap();
            nan_req.output_path = link.to_string_lossy().to_string();
            assert!(export_engagement_report(&nan_req).is_err());
            assert_eq!(fs::read_to_string(&real_file).unwrap(), "KEEP");
            let _ = fs::remove_dir_all(&tmp);
        }

        // Verbatim Windows prefixes, case-insensitive SARIF severity, HTML CSP, and empty/trailing-slash rejection
        assert_eq!(
            normalize_sarif_uri(r"\\?\C:\work\demo\src\auth.ts", r"C:\work\demo"),
            "src/auth.ts"
        );
        assert_eq!(
            normalize_sarif_uri(r"\\?\UNC\srv\share\src\a.ts", r"\\srv\share"),
            "src/a.ts"
        );
        nan_req.findings[0].severity = "CRITICAL".into();
        let sarif_crit = render_sarif(&nan_req).expect("sarif uppercase sev");
        let parsed_crit: serde_json::Value = serde_json::from_str(&sarif_crit).unwrap();
        assert_eq!(parsed_crit["runs"][0]["results"][0]["level"], "error");
        let html_csp = render_html(&nan_req);
        assert!(html_csp.contains("Content-Security-Policy"));
        nan_req.output_path = "/tmp/dir/".into();
        assert!(export_engagement_report(&nan_req).is_err());
        nan_req.output_path = "".into();
        assert!(export_engagement_report(&nan_req).is_err());

        // Non-code-span Markdown fields neutralize HTML tags and Markdown link/image beacons
        let mut xss_req = nan_req.clone();
        xss_req.engagement_name = "<script>alert(1)</script> ![beacon](https://evil.test/x)".into();
        xss_req.findings[0].title = "Issue [click](javascript:alert(1)) <img src=x>".into();
        xss_req.scope_rules.push(ScopeRule {
            id: "r-xss".into(),
            pattern: "*.acme-lab.local".into(),
            mode: "allow".into(),
            enabled: true,
            note: Some("<b>note</b> [link](https://evil.test)".into()),
        });
        let safe_md = render_markdown(&xss_req);
        assert!(!safe_md.contains("<script>"));
        assert!(!safe_md.contains("<img"));
        assert!(!safe_md.contains("<b>note</b>"));
        assert!(safe_md.contains("&lt;script&gt;"));
        assert!(safe_md.contains("\\[click\\](javascript:alert(1))"));
        assert!(safe_md.contains("!\\[beacon\\](https://evil.test/x)"));

        // Multi-line description/remediation escape HTML & Markdown beacons; .git: ADS & `..` leaf refused
        let mut w27_req = xss_req.clone();
        w27_req.findings[0].description =
            "Line 1\n<script>alert(2)</script>\n![img](https://evil.test/p)\x07".into();
        w27_req.findings[0].remediation = "Fix:\n<img src=x onerror=alert(1)> [bad](javascript:x)".into();
        let safe_multi_md = render_markdown(&w27_req);
        assert!(!safe_multi_md.contains("<script>"));
        assert!(!safe_multi_md.contains("<img"));
        assert!(!safe_multi_md.contains('\x07'));
        assert!(safe_multi_md.contains("Line 1\n&lt;script&gt;alert(2)&lt;/script&gt;"));
        assert!(safe_multi_md.contains("!\\[img\\](https://evil.test/p)"));
        assert!(safe_multi_md.contains("&lt;img src=x onerror=alert(1)&gt; \\[bad\\](javascript:x)"));

        let ghost_parent = std::env::temp_dir().join(format!(
            "abliterated-rep-dotdot-{}",
            uuid::Uuid::new_v4()
        ));
        w27_req.output_path = ghost_parent.join("..").to_string_lossy().to_string();
        assert!(export_engagement_report(&w27_req).is_err());
        assert!(!ghost_parent.exists(), "must refuse `..` leaf before creating parent dir");
        w27_req.output_path = ghost_parent.join(".").to_string_lossy().to_string();
        assert!(export_engagement_report(&w27_req).is_err());
        assert!(!ghost_parent.exists(), "must refuse `.` leaf before creating parent dir");
        w27_req.output_path = "/tmp/repo/.git:stream/out.md".into();
        assert!(export_engagement_report(&w27_req).is_err());

        // Backslash-prefixed CommonMark breakout, PoC control-char scrubbing, and Win32 device prefixes
        let mut w33_req = w27_req.clone();
        w33_req.findings[0].title = r"Issue !\[beacon\](https://evil.test/x)".into();
        w33_req.findings[0].description = r"Desc !\[img\](https://evil.test/y)".into();
        w33_req.findings[0].poc = "line1\r\nline2\rline3\x1b[31m\x07".into();
        let w33_md = render_markdown(&w33_req);
        assert!(w33_md.contains(r"!\\\[beacon\\\]"));
        assert!(w33_md.contains(r"!\\\[img\\\]"));
        assert!(!w33_md.contains('\x1b'));
        assert!(!w33_md.contains('\x07'));
        assert!(!w33_md.contains('\r'));
        assert_eq!(
            normalize_sarif_uri(r"\\.\C:\work\demo\src\auth.ts", r"C:\work\demo"),
            "src/auth.ts"
        );
        assert_eq!(
            normalize_sarif_uri(r"\\.\Unc\srv\share\src\a.ts", r"\\srv\share"),
            "src/a.ts"
        );
        assert_eq!(
            normalize_sarif_uri(r"\\?\Unc\srv\share\src\b.ts", r"\\srv\share"),
            "src/b.ts"
        );

        // SARIF includes CWE tags & snippet, and Markdown excludes disabled scope rules
        let mut sarif_req = w33_req.clone();
        sarif_req.scope_rules = vec![
            ScopeRule { id: "s1".into(), pattern: "enabled.target.local".into(), mode: "allow".into(), enabled: true, note: None },
            ScopeRule { id: "s2".into(), pattern: "disabled.target.local".into(), mode: "allow".into(), enabled: false, note: None },
        ];
        sarif_req.findings[0].cwe = Some("CWE-89".into());
        sarif_req.findings[0].snippet = Some("db.query(user_input)".into());
        let md_filtered = render_markdown(&sarif_req);
        assert!(md_filtered.contains("enabled.target.local"));
        assert!(!md_filtered.contains("disabled.target.local"));
        let sarif_json = render_sarif(&sarif_req).expect("render sarif");
        assert!(sarif_json.contains("CWE-89"), "SARIF must carry CWE tag");
        assert!(sarif_json.contains("db.query(user_input)"), "SARIF must carry code snippet");

        // Client-ready report sanitization scrubs secrets and relativizes workspace/home paths
        let mut leak_req = sarif_req.clone();
        leak_req.workspace_root = "/Users/alice/clients/acme-app".into();
        leak_req.findings[0].file_path = Some("/Users/alice/clients/acme-app/src/pay.ts".into());
        leak_req.findings[0].poc = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk12345\nKey: sk-proj-secret1234567890abcdef\nPath: /Users/alice/clients/acme-app/src/pay.ts".into();
        let sanitized = sanitize_report_request_for_export(&leak_req);
        assert_eq!(sanitized.workspace_root, "acme-app");
        assert_eq!(sanitized.findings[0].file_path.as_deref(), Some("src/pay.ts"));
        assert!(!sanitized.findings[0].poc.contains("sk-proj-secret"));
        assert!(!sanitized.findings[0].poc.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!sanitized.findings[0].poc.contains("/Users/alice"));
        assert!(sanitized.findings[0].poc.contains("[REDACTED_SECRET]"));

        // Structured JSON report export writes valid engagement-report/v1 payload with redacted secrets
        let out_dir = std::env::temp_dir().join(format!("abliterated-json-rep-{}", uuid::Uuid::new_v4()));
        let json_path = out_dir.join("report.json");
        let mut json_req = leak_req.clone();
        json_req.format = "json".into();
        json_req.output_path = json_path.to_string_lossy().to_string();
        export_engagement_report(&json_req).expect("export json report");
        let raw_json = fs::read_to_string(&json_path).expect("read json report");
        let parsed: serde_json::Value = serde_json::from_str(&raw_json).expect("valid json report");
        assert_eq!(parsed["schema"], "abliterated.tools/engagement-report/v1");
        assert_eq!(parsed["summary"]["totalFindings"], 1);
        assert_eq!(parsed["summary"]["bySeverity"]["critical"], 1);
        assert_eq!(parsed["findings"][0]["id"], json_req.findings[0].id);
        assert!(!raw_json.contains("sk-proj-secret"));
        let _ = fs::remove_dir_all(&out_dir);
    }
}
