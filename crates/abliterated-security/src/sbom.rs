// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::manifest_sast::{
    cleartext_url_regex, discover_npm_workspace_packages, extract_all_toml_strings,
    extract_toml_string_field, git_url_regex, index_json_key_locations,
    is_cleartext_non_loopback_url, is_full_hex_sha, is_npm_unpinned_git_spec,
    is_npm_wildcard_version, is_pip_git_url_unpinned, pip_wildcard_regex,
    read_regular_file_bounded, split_toml_header_parts, strip_go_comment, strip_toml_comment,
    strip_whitespace_inline_comment, toml_inline_has_key, update_toml_bracket_depth,
};
use abliterated_platform::{
    is_path_in_protected_dirs, is_protected_credential_path, path_starts_with_platform,
    protected_credential_dirs, strip_non_root_trailing_separators, strip_prefix_platform,
    try_resolve_path_for_security_check,
};
use chrono::Utc;
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_SBOM_FILE_BYTES: usize = 1024 * 1024;
const MAX_SBOM_FILES: usize = 5_000;
const MAX_SBOM_VISITED_ENTRIES: usize = 50_000;
const MAX_SBOM_WALK_DEPTH: usize = 24;
const MAX_SBOM_LINE_BYTES: usize = 8 * 1024;
pub const MAX_SBOM_COMPONENTS: usize = 5_000;
const MAX_SBOM_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

static SBOM_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub ecosystem: String, // "npm" | "cargo" | "pypi" | "golang"
    pub scope: String,     // "runtime" | "dev" | "build" | "optional" | "peer"
    pub purl: String,
    pub manifest_path: String,
    pub line_number: usize,
    pub is_local_workspace: bool,
    pub risk_flags: Vec<String>, // "wildcard" | "unpinned-git" | "cleartext-url"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomManifestSummary {
    pub relative_path: String,
    pub ecosystem: String,
    pub component_count: usize,
    pub risk_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomEcosystemCounts {
    pub npm: usize,
    pub cargo: usize,
    pub pypi: usize,
    pub golang: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomRiskCounts {
    pub wildcard: usize,
    pub unpinned_git: usize,
    pub cleartext_url: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSbomInventory {
    pub workspace_name: String,
    pub generated_at: String,
    pub manifests_scanned: usize,
    pub total_components: usize,
    pub unique_packages: usize,
    pub truncated: bool,
    pub by_ecosystem: SbomEcosystemCounts,
    pub risk_counts: SbomRiskCounts,
    pub manifests: Vec<SbomManifestSummary>,
    pub components: Vec<SbomComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomExportResult {
    pub output_path: String,
    pub manifests_scanned: usize,
    pub total_components: usize,
    pub unique_packages: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SbomManifestKind {
    PackageJson,
    CargoToml,
    PyprojectToml,
    RequirementsTxt,
    GoMod,
}

fn classify_sbom_manifest(relative: &str) -> Option<SbomManifestKind> {
    let norm = relative.replace('\\', "/").to_ascii_lowercase();
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str());
    match base {
        "package.json" => Some(SbomManifestKind::PackageJson),
        "cargo.toml" => Some(SbomManifestKind::CargoToml),
        "pyproject.toml" => Some(SbomManifestKind::PyprojectToml),
        "go.mod" => Some(SbomManifestKind::GoMod),
        "requirements.txt" | "constraints.txt" => Some(SbomManifestKind::RequirementsTxt),
        _ if (base.starts_with("requirements-")
            || base.starts_with("requirements_")
            || base.starts_with("constraints-")
            || base.starts_with("constraints_")
            || base.ends_with(".requirements.txt"))
            && base.ends_with(".txt") =>
        {
            Some(SbomManifestKind::RequirementsTxt)
        }
        _ => None,
    }
}

fn percent_encode_purl_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn clean_purl_version(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if lower == "*"
        || lower == "latest"
        || lower == "next"
        || lower == "canary"
        || lower == "workspace"
        || lower.starts_with("workspace:")
        || lower.starts_with("file:")
        || lower.starts_with("link:")
        || lower.starts_with("git")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ssh://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || t.contains('*')
        || t.contains(' ')
        || t.contains(',')
    {
        return None;
    }
    let stripped = t
        .trim_start_matches("^")
        .trim_start_matches("~")
        .trim_start_matches(">=")
        .trim_start_matches("<=")
        .trim_start_matches("==")
        .trim_start_matches("=")
        .trim();
    if stripped.is_empty()
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return None;
    }
    Some(percent_encode_purl_segment(stripped))
}

fn build_purl(ecosystem: &str, name: &str, version: &str) -> String {
    let clean_name = name.trim();
    let ver_suffix = clean_purl_version(version)
        .map(|v| format!("@{v}"))
        .unwrap_or_default();
    match ecosystem {
        "npm" => {
            if let Some((scope, pkg)) = clean_name.split_once('/') {
                format!(
                    "pkg:npm/{}/{}{ver_suffix}",
                    percent_encode_purl_segment(scope),
                    percent_encode_purl_segment(pkg)
                )
            } else {
                format!(
                    "pkg:npm/{}{ver_suffix}",
                    percent_encode_purl_segment(clean_name)
                )
            }
        }
        "cargo" => format!(
            "pkg:cargo/{}{ver_suffix}",
            percent_encode_purl_segment(clean_name)
        ),
        "pypi" => {
            let pep503: String = clean_name
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c == '_' || c == '.' { '-' } else { c })
                .collect();
            format!(
                "pkg:pypi/{}{ver_suffix}",
                percent_encode_purl_segment(&pep503)
            )
        }
        "golang" => {
            let encoded_path = clean_name
                .split('/')
                .filter(|s| !s.is_empty())
                .map(percent_encode_purl_segment)
                .collect::<Vec<_>>()
                .join("/");
            format!("pkg:golang/{encoded_path}{ver_suffix}")
        }
        _ => format!(
            "pkg:generic/{}{ver_suffix}",
            percent_encode_purl_segment(clean_name)
        ),
    }
}

fn collect_package_json_components(
    relative: &str,
    content: &str,
    local_npm_packages: &HashSet<String>,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    let locs = index_json_key_locations(content);
    let clear_re = cleartext_url_regex();

    const SECTIONS: &[(&str, &str)] = &[
        ("dependencies", "runtime"),
        ("devDependencies", "dev"),
        ("optionalDependencies", "optional"),
        ("peerDependencies", "peer"),
    ];

    for (sec_key, scope) in SECTIONS {
        let Some(Value::Object(deps)) = root.get(*sec_key) else {
            continue;
        };
        for (pkg_name, val) in deps {
            if out.len() >= MAX_SBOM_COMPONENTS {
                *truncated = true;
                return;
            }
            let Some(spec) = val.as_str() else {
                continue;
            };
            let trimmed = spec.trim();
            let lower = trimmed.to_ascii_lowercase();
            let is_local = local_npm_packages.contains(pkg_name)
                || lower.starts_with("workspace:")
                || lower.starts_with("file:")
                || lower.starts_with("link:")
                || lower.starts_with("portal:");
            let mut risk_flags = Vec::new();
            if clear_re
                .find_iter(trimmed)
                .any(|m| is_cleartext_non_loopback_url(m.as_str()))
            {
                risk_flags.push("cleartext-url".to_string());
            }
            if !is_local && is_npm_wildcard_version(trimmed) {
                risk_flags.push("wildcard".to_string());
            }
            if is_npm_unpinned_git_spec(trimmed) {
                risk_flags.push("unpinned-git".to_string());
            }
            let (ln, _) = locs
                .section_keys
                .get(&((*sec_key).to_string(), pkg_name.clone()))
                .or_else(|| locs.top_level.get(*sec_key))
                .copied()
                .unwrap_or((1, 1));
            out.push(SbomComponent {
                name: pkg_name.clone(),
                version: if trimmed.is_empty() {
                    "*".to_string()
                } else {
                    trimmed.to_string()
                },
                ecosystem: "npm".to_string(),
                scope: (*scope).to_string(),
                purl: build_purl("npm", pkg_name, trimmed),
                manifest_path: relative.to_string(),
                line_number: ln,
                is_local_workspace: is_local,
                risk_flags,
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CargoDepSection {
    Other,
    Table(&'static str),
    Subtable(&'static str),
}

fn classify_cargo_dep_section(header: &str) -> (CargoDepSection, Option<String>) {
    let parts = split_toml_header_parts(header);
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let scope_for = |kw: &str| -> Option<&'static str> {
        match kw {
            "dependencies" => Some("runtime"),
            "dev-dependencies" => Some("dev"),
            "build-dependencies" => Some("build"),
            _ => None,
        }
    };
    if p.len() == 1 {
        if let Some(sc) = scope_for(p[0]) {
            return (CargoDepSection::Table(sc), None);
        }
    }
    if p.len() == 2 && p[0] == "workspace" && p[1] == "dependencies" {
        return (CargoDepSection::Table("runtime"), None);
    }
    if p.len() == 2 {
        if let Some(sc) = scope_for(p[0]) {
            return (CargoDepSection::Subtable(sc), Some(p[1].to_string()));
        }
    }
    if p.len() == 3 && p[0] == "workspace" && p[1] == "dependencies" {
        return (CargoDepSection::Subtable("runtime"), Some(p[2].to_string()));
    }
    if p.first() == Some(&"target") {
        if let Some((pos, sc)) = p.iter().enumerate().find_map(|(idx, seg)| scope_for(seg).map(|sc| (idx, sc))) {
            return if pos + 1 == p.len() {
                (CargoDepSection::Table(sc), None)
            } else {
                (CargoDepSection::Subtable(sc), Some(p[pos + 1].to_string()))
            };
        }
    }
    (CargoDepSection::Other, None)
}

#[derive(Default)]
struct PendingTomlSub {
    ecosystem: &'static str,
    name: String,
    scope: &'static str,
    line_number: usize,
    version: Option<String>,
    git_url: Option<String>,
    has_valid_rev: bool,
    is_local: bool,
}

impl PendingTomlSub {
    fn flush(&mut self, relative: &str, out: &mut Vec<SbomComponent>, truncated: &mut bool) {
        if self.name.is_empty()
            || (!self.is_local && self.version.is_none() && self.git_url.is_none())
        {
            self.name.clear();
            self.version = None;
            self.git_url = None;
            self.has_valid_rev = false;
            self.is_local = false;
            self.line_number = 0;
            return;
        }
        if out.len() >= MAX_SBOM_COMPONENTS {
            *truncated = true;
            self.name.clear();
            return;
        }
        let mut risk_flags = Vec::new();
        if let Some(ref g) = self.git_url {
            if is_cleartext_non_loopback_url(g) {
                risk_flags.push("cleartext-url".to_string());
            }
            if !self.has_valid_rev {
                risk_flags.push("unpinned-git".to_string());
            }
        }
        if !self.is_local && self.version.as_deref().map(str::trim) == Some("*") {
            risk_flags.push("wildcard".to_string());
        }
        let local_label = if self.ecosystem == "cargo" {
            "workspace"
        } else {
            "local"
        };
        let ver_display = self
            .version
            .clone()
            .or_else(|| self.git_url.clone())
            .unwrap_or_else(|| {
                if self.is_local {
                    local_label.to_string()
                } else {
                    "unspecified".to_string()
                }
            });
        let name = std::mem::take(&mut self.name);
        let eco = if self.ecosystem.is_empty() {
            "cargo"
        } else {
            self.ecosystem
        };
        out.push(SbomComponent {
            purl: build_purl(eco, &name, &ver_display),
            name,
            version: ver_display,
            ecosystem: eco.to_string(),
            scope: self.scope.to_string(),
            manifest_path: relative.to_string(),
            line_number: self.line_number.max(1),
            is_local_workspace: self.is_local,
            risk_flags,
        });
        self.version = None;
        self.git_url = None;
        self.has_valid_rev = false;
        self.is_local = false;
        self.line_number = 0;
    }
}

fn split_toml_assignment_outside_quotes(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' | b'{' => return None,
            b'=' => return Some((&line[..idx], &line[idx + 1..])),
            _ => {}
        }
    }
    None
}

fn unquote_toml_scalar(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        return Some(t[1..t.len() - 1].trim().to_string());
    }
    None
}

fn flush_pending_dotted(
    pending: &mut BTreeMap<String, PendingTomlSub>,
    relative: &str,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    for (_, mut entry) in std::mem::take(pending) {
        entry.flush(relative, out, truncated);
        if *truncated {
            break;
        }
    }
}

fn collect_cargo_toml_components(
    relative: &str,
    content: &str,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    let mut section = CargoDepSection::Other;
    let mut sub = PendingTomlSub::default();
    let mut pending_dotted: BTreeMap<String, PendingTomlSub> = BTreeMap::new();

    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_SBOM_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let code = strip_toml_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            sub.flush(relative, out, truncated);
            flush_pending_dotted(&mut pending_dotted, relative, out, truncated);
            if *truncated {
                return;
            }
            let inner = code.trim_start_matches('[').trim_end_matches(']');
            let (kind, maybe_name) = classify_cargo_dep_section(inner);
            section = kind;
            if let (CargoDepSection::Subtable(sc), Some(crate_name)) = (kind, maybe_name) {
                sub.ecosystem = "cargo";
                sub.name = crate_name;
                sub.scope = sc;
                sub.line_number = line_no;
            }
            continue;
        }

        match section {
            CargoDepSection::Other => {}
            CargoDepSection::Table(scope) => {
                if out.len() >= MAX_SBOM_COMPONENTS {
                    *truncated = true;
                    return;
                }
                let Some((lhs, rhs_raw)) = split_toml_assignment_outside_quotes(code) else {
                    continue;
                };
                let lhs_parts = split_toml_header_parts(lhs.trim());
                let Some(crate_name) = lhs_parts.first().map(String::as_str).filter(|s| !s.is_empty()) else {
                    continue;
                };
                let dotted_field = if lhs_parts.len() >= 2 {
                    Some(lhs_parts[1].as_str())
                } else {
                    None
                };
                let rhs = rhs_raw.trim();
                // Dotted shorthand: aggregate per crate across multiple lines (`foo.git`, `foo.rev`, `foo.path`, `foo.version`)
                if let Some(field) = dotted_field {
                    let entry = pending_dotted
                        .entry(crate_name.to_string())
                        .or_insert_with(|| PendingTomlSub {
                            ecosystem: "cargo",
                            name: crate_name.to_string(),
                            scope,
                            line_number: line_no,
                            ..Default::default()
                        });
                    match field {
                        "workspace" | "path" => entry.is_local = true,
                        "version" => {
                            if let Some(v) = unquote_toml_scalar(rhs) {
                                entry.version = Some(v);
                            }
                        }
                        "git" => {
                            if let Some(g) = unquote_toml_scalar(rhs) {
                                entry.git_url = Some(g);
                            }
                        }
                        "rev" => {
                            if let Some(r) = unquote_toml_scalar(rhs) {
                                if is_full_hex_sha(&r) {
                                    entry.has_valid_rev = true;
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                if let Some(ver) = unquote_toml_scalar(rhs) {
                    let mut risk_flags = Vec::new();
                    if ver == "*" {
                        risk_flags.push("wildcard".to_string());
                    }
                    out.push(SbomComponent {
                        purl: build_purl("cargo", crate_name, &ver),
                        name: crate_name.to_string(),
                        version: ver,
                        ecosystem: "cargo".to_string(),
                        scope: scope.to_string(),
                        manifest_path: relative.to_string(),
                        line_number: line_no,
                        is_local_workspace: false,
                        risk_flags,
                    });
                } else if rhs.starts_with('{') {
                    let is_local = toml_inline_has_key(rhs, "path") || toml_inline_has_key(rhs, "workspace");
                    let ver_opt = extract_toml_string_field(rhs, "version").map(|(v, _)| v);
                    let git_opt = extract_toml_string_field(rhs, "git").map(|(v, _)| v);
                    let has_rev = extract_toml_string_field(rhs, "rev")
                        .is_some_and(|(r, _)| is_full_hex_sha(&r));
                    let mut risk_flags = Vec::new();
                    if !is_local && ver_opt.as_deref().map(str::trim) == Some("*") {
                        risk_flags.push("wildcard".to_string());
                    }
                    if let Some(ref g) = git_opt {
                        if is_cleartext_non_loopback_url(g) {
                            risk_flags.push("cleartext-url".to_string());
                        }
                        if !has_rev {
                            risk_flags.push("unpinned-git".to_string());
                        }
                    }
                    let ver_display = ver_opt
                        .or(git_opt)
                        .unwrap_or_else(|| if is_local { "workspace".to_string() } else { "unspecified".to_string() });
                    out.push(SbomComponent {
                        purl: build_purl("cargo", crate_name, &ver_display),
                        name: crate_name.to_string(),
                        version: ver_display,
                        ecosystem: "cargo".to_string(),
                        scope: scope.to_string(),
                        manifest_path: relative.to_string(),
                        line_number: line_no,
                        is_local_workspace: is_local,
                        risk_flags,
                    });
                }
            }
            CargoDepSection::Subtable(_) => {
                if toml_inline_has_key(code, "path") || toml_inline_has_key(code, "workspace") {
                    sub.is_local = true;
                }
                if let Some((ver, _)) = extract_toml_string_field(code, "version") {
                    sub.version = Some(ver);
                }
                if let Some((g, _)) = extract_toml_string_field(code, "git") {
                    sub.git_url = Some(g);
                }
                if let Some((r, _)) = extract_toml_string_field(code, "rev") {
                    if is_full_hex_sha(&r) {
                        sub.has_valid_rev = true;
                    }
                }
            }
        }
    }
    sub.flush(relative, out, truncated);
    flush_pending_dotted(&mut pending_dotted, relative, out, truncated);
}

fn parse_pep508_spec(spec: &str) -> Option<(String, String)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    // Strip environment marker (`; python_version < ...`)
    let no_marker = trimmed.split(';').next().unwrap_or(trimmed).trim();
    if no_marker.is_empty() {
        return None;
    }
    // Direct URL forms like `pkg @ git+https://...`, `pkg@git+https://...`, or `git+https://...#egg=pkg`
    if let Some((lhs, rhs)) = no_marker.split_once('@') {
        let rhs_trim = rhs.trim();
        if rhs_trim.contains("://") {
            let name = lhs.split('[').next().unwrap_or(lhs).trim();
            if !name.is_empty() && !name.contains("://") {
                return Some((name.to_string(), rhs_trim.to_string()));
            }
        }
    }
    if no_marker.contains("://") {
        let pkg_name = no_marker
            .split_once("#egg=")
            .map(|(_, egg)| egg.split('&').next().unwrap_or(egg).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                no_marker
                    .split('#')
                    .next()
                    .unwrap_or(no_marker)
                    .rsplit('/')
                    .next()
                    .unwrap_or("url-dep")
                    .split('@')
                    .next()
                    .unwrap_or("url-dep")
                    .trim_end_matches(".git")
                    .to_string()
            });
        return Some((pkg_name, no_marker.to_string()));
    }
    let name_end = no_marker
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(no_marker.len());
    let name = &no_marker[..name_end];
    if name.is_empty() {
        return None;
    }
    let rest = no_marker[name_end..].trim();
    let after_extras = if rest.starts_with('[') {
        rest.find(']').map(|p| rest[p + 1..].trim()).unwrap_or("")
    } else {
        rest
    };
    Some((
        name.to_string(),
        if after_extras.is_empty() {
            "unpinned".to_string()
        } else {
            after_extras.to_string()
        },
    ))
}

fn push_pep508_component(
    relative: &str,
    scope: &str,
    line_no: usize,
    raw_spec: &str,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    if out.len() >= MAX_SBOM_COMPONENTS {
        *truncated = true;
        return;
    }
    let Some((name, version)) = parse_pep508_spec(raw_spec) else {
        return;
    };
    let mut risk_flags = Vec::new();
    if cleartext_url_regex()
        .find_iter(raw_spec)
        .any(|m| is_cleartext_non_loopback_url(m.as_str()))
    {
        risk_flags.push("cleartext-url".to_string());
    }
    if git_url_regex()
        .find_iter(raw_spec)
        .any(|m| is_pip_git_url_unpinned(m.as_str()))
    {
        risk_flags.push("unpinned-git".to_string());
    }
    if pip_wildcard_regex().is_match(raw_spec) {
        risk_flags.push("wildcard".to_string());
    }
    out.push(SbomComponent {
        purl: build_purl("pypi", &name, &version),
        name,
        version,
        ecosystem: "pypi".to_string(),
        scope: scope.to_string(),
        manifest_path: relative.to_string(),
        line_number: line_no,
        is_local_workspace: false,
        risk_flags,
    });
}

fn collect_requirements_components(
    relative: &str,
    content: &str,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    let lower_rel = relative.to_ascii_lowercase();
    let scope = if lower_rel.contains("dev") || lower_rel.contains("test") {
        "dev"
    } else {
        "runtime"
    };
    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_SBOM_LINE_BYTES {
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        let code = strip_whitespace_inline_comment(trimmed, false);
        push_pep508_component(relative, scope, idx + 1, code, out, truncated);
        if *truncated {
            return;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PySbomSection {
    Other,
    ProjectTable,
    OptionalGroups(&'static str),
    PoetryTable(&'static str),
    PoetrySubtable(&'static str),
}

fn classify_py_sbom_section(header: &str) -> (PySbomSection, Option<String>) {
    let parts = split_toml_header_parts(header);
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    if p == ["project"] {
        return (PySbomSection::ProjectTable, None);
    }
    if p == ["project", "optional-dependencies"] {
        return (PySbomSection::OptionalGroups("optional"), None);
    }
    if p == ["dependency-groups"] {
        return (PySbomSection::OptionalGroups("dev"), None);
    }
    if p == ["tool", "poetry", "dependencies"] {
        return (PySbomSection::PoetryTable("runtime"), None);
    }
    if p.len() == 4 && p[0] == "tool" && p[1] == "poetry" && p[2] == "dependencies" {
        if p[3].eq_ignore_ascii_case("python") {
            return (PySbomSection::Other, None);
        }
        return (PySbomSection::PoetrySubtable("runtime"), Some(p[3].to_string()));
    }
    if p == ["tool", "poetry", "dev-dependencies"]
        || (p.len() == 5 && p[0] == "tool" && p[1] == "poetry" && p[2] == "group" && p[4] == "dependencies")
    {
        return (PySbomSection::PoetryTable("dev"), None);
    }
    if p.len() == 4 && p[0] == "tool" && p[1] == "poetry" && p[2] == "dev-dependencies" {
        if p[3].eq_ignore_ascii_case("python") {
            return (PySbomSection::Other, None);
        }
        return (PySbomSection::PoetrySubtable("dev"), Some(p[3].to_string()));
    }
    if p.len() == 6 && p[0] == "tool" && p[1] == "poetry" && p[2] == "group" && p[4] == "dependencies" {
        if p[5].eq_ignore_ascii_case("python") {
            return (PySbomSection::Other, None);
        }
        return (PySbomSection::PoetrySubtable("dev"), Some(p[5].to_string()));
    }
    (PySbomSection::Other, None)
}

/// Extracts TOML quoted strings outside inline tables `{ ... }` so PEP 735
/// `{include-group = "dev"}` directives in `[dependency-groups]` are not misparsed as PyPI packages.
fn extract_pep735_dep_strings(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                brace_depth += 1;
                i += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = bytes[i];
                let start = i + 1;
                let mut j = start;
                let mut esc = false;
                while j < bytes.len() {
                    if quote == b'"' {
                        if esc {
                            esc = false;
                        } else if bytes[j] == b'\\' {
                            esc = true;
                        } else if bytes[j] == b'"' {
                            if brace_depth == 0 {
                                out.push(line[start..j].to_string());
                            }
                            break;
                        }
                    } else if bytes[j] == b'\'' {
                        if brace_depth == 0 {
                            out.push(line[start..j].to_string());
                        }
                        break;
                    }
                    j += 1;
                }
                i = j + 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

fn collect_pyproject_components(
    relative: &str,
    content: &str,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    let mut section = PySbomSection::Other;
    let mut in_project_deps = false;
    let mut depth = 0usize;
    let mut sub = PendingTomlSub::default();
    let mut pending_dotted: BTreeMap<String, PendingTomlSub> = BTreeMap::new();

    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_SBOM_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let code = strip_toml_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            sub.flush(relative, out, truncated);
            flush_pending_dotted(&mut pending_dotted, relative, out, truncated);
            if *truncated {
                return;
            }
            let inner = code.trim_start_matches('[').trim_end_matches(']');
            let (kind, maybe_pkg) = classify_py_sbom_section(inner);
            section = kind;
            in_project_deps = false;
            depth = 0;
            if let (PySbomSection::PoetrySubtable(sc), Some(pkg_name)) = (kind, maybe_pkg) {
                sub.ecosystem = "pypi";
                sub.name = pkg_name;
                sub.scope = sc;
                sub.line_number = line_no;
            }
            continue;
        }
        match section {
            PySbomSection::Other => {}
            PySbomSection::ProjectTable => {
                if !in_project_deps {
                    if let Some((lhs, rhs)) = split_toml_assignment_outside_quotes(code) {
                        let key = lhs.trim().trim_matches(['"', '\'']);
                        if key.eq_ignore_ascii_case("dependencies") {
                            in_project_deps = true;
                            depth = 0;
                            for spec in extract_all_toml_strings(rhs) {
                                push_pep508_component(relative, "runtime", line_no, &spec, out, truncated);
                            }
                            let saw_b = update_toml_bracket_depth(rhs, &mut depth);
                            if !saw_b || depth == 0 {
                                in_project_deps = false;
                            }
                        }
                    }
                } else {
                    for spec in extract_all_toml_strings(code) {
                        push_pep508_component(relative, "runtime", line_no, &spec, out, truncated);
                    }
                    update_toml_bracket_depth(code, &mut depth);
                    if depth == 0 {
                        in_project_deps = false;
                    }
                }
            }
            PySbomSection::OptionalGroups(scope) => {
                let target = split_toml_assignment_outside_quotes(code)
                    .map(|(_, r)| r)
                    .unwrap_or(code);
                for spec in extract_pep735_dep_strings(target) {
                    push_pep508_component(relative, scope, line_no, &spec, out, truncated);
                }
            }
            PySbomSection::PoetryTable(scope) => {
                if out.len() >= MAX_SBOM_COMPONENTS {
                    *truncated = true;
                    return;
                }
                let Some((lhs, rhs_raw)) = split_toml_assignment_outside_quotes(code) else {
                    continue;
                };
                let lhs_parts = split_toml_header_parts(lhs.trim());
                let Some(pkg) = lhs_parts.first().map(String::as_str) else {
                    continue;
                };
                if pkg.is_empty() || pkg.eq_ignore_ascii_case("python") {
                    continue;
                }
                let dotted_field = if lhs_parts.len() >= 2 {
                    Some(lhs_parts[1].as_str())
                } else {
                    None
                };
                let rhs = rhs_raw.trim();
                // Aggregate Poetry dotted-key shorthand (`pkg.git`, `pkg.rev`, `pkg.path`, `pkg.version`)
                if let Some(field) = dotted_field {
                    let entry = pending_dotted
                        .entry(pkg.to_string())
                        .or_insert_with(|| PendingTomlSub {
                            ecosystem: "pypi",
                            name: pkg.to_string(),
                            scope,
                            line_number: line_no,
                            ..Default::default()
                        });
                    match field {
                        "path" => entry.is_local = true,
                        "version" => {
                            if let Some(v) = unquote_toml_scalar(rhs) {
                                entry.version = Some(v);
                            }
                        }
                        "git" => {
                            if let Some(g) = unquote_toml_scalar(rhs) {
                                entry.git_url = Some(g);
                            }
                        }
                        "rev" => {
                            if let Some(r) = unquote_toml_scalar(rhs) {
                                if is_full_hex_sha(&r) {
                                    entry.has_valid_rev = true;
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                if let Some(ver) = unquote_toml_scalar(rhs) {
                    let mut risk_flags = Vec::new();
                    if ver == "*" {
                        risk_flags.push("wildcard".to_string());
                    }
                    out.push(SbomComponent {
                        purl: build_purl("pypi", pkg, &ver),
                        name: pkg.to_string(),
                        version: ver,
                        ecosystem: "pypi".to_string(),
                        scope: scope.to_string(),
                        manifest_path: relative.to_string(),
                        line_number: line_no,
                        is_local_workspace: false,
                        risk_flags,
                    });
                } else if rhs.starts_with('{') {
                    let is_local = toml_inline_has_key(rhs, "path");
                    let ver_opt = extract_toml_string_field(rhs, "version").map(|(v, _)| v);
                    let git_opt = extract_toml_string_field(rhs, "git").map(|(v, _)| v);
                    let has_rev = extract_toml_string_field(rhs, "rev")
                        .is_some_and(|(r, _)| is_full_hex_sha(&r));
                    let mut risk_flags = Vec::new();
                    if !is_local && ver_opt.as_deref().map(str::trim) == Some("*") {
                        risk_flags.push("wildcard".to_string());
                    }
                    if let Some(ref g) = git_opt {
                        if is_cleartext_non_loopback_url(g) {
                            risk_flags.push("cleartext-url".to_string());
                        }
                        if !has_rev {
                            risk_flags.push("unpinned-git".to_string());
                        }
                    }
                    let ver_display = ver_opt
                        .or(git_opt)
                        .unwrap_or_else(|| if is_local { "local".to_string() } else { "unspecified".to_string() });
                    out.push(SbomComponent {
                        purl: build_purl("pypi", pkg, &ver_display),
                        name: pkg.to_string(),
                        version: ver_display,
                        ecosystem: "pypi".to_string(),
                        scope: scope.to_string(),
                        manifest_path: relative.to_string(),
                        line_number: line_no,
                        is_local_workspace: is_local,
                        risk_flags,
                    });
                }
            }
            PySbomSection::PoetrySubtable(_) => {
                if toml_inline_has_key(code, "path") {
                    sub.is_local = true;
                }
                if let Some((ver, _)) = extract_toml_string_field(code, "version") {
                    sub.version = Some(ver);
                }
                if let Some((g, _)) = extract_toml_string_field(code, "git") {
                    sub.git_url = Some(g);
                }
                if let Some((r, _)) = extract_toml_string_field(code, "rev") {
                    if is_full_hex_sha(&r) {
                        sub.has_valid_rev = true;
                    }
                }
            }
        }
        if *truncated {
            return;
        }
    }
    sub.flush(relative, out, truncated);
    flush_pending_dotted(&mut pending_dotted, relative, out, truncated);
}

fn push_go_mod_dep(
    relative: &str,
    line_no: usize,
    spec: &str,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    let parts: Vec<&str> = spec.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    if out.len() >= MAX_SBOM_COMPONENTS {
        *truncated = true;
        return;
    }
    let name = parts[0].trim_matches('"');
    let ver = parts[1].trim_matches('"');
    if name.is_empty() || ver.is_empty() {
        return;
    }
    let mut risk_flags = Vec::new();
    if cleartext_url_regex()
        .find_iter(spec)
        .any(|m| is_cleartext_non_loopback_url(m.as_str()))
    {
        risk_flags.push("cleartext-url".to_string());
    }
    out.push(SbomComponent {
        purl: build_purl("golang", name, ver),
        name: name.to_string(),
        version: ver.to_string(),
        ecosystem: "golang".to_string(),
        scope: "runtime".to_string(),
        manifest_path: relative.to_string(),
        line_number: line_no,
        is_local_workspace: false,
        risk_flags,
    });
}

fn collect_go_mod_components(
    relative: &str,
    content: &str,
    out: &mut Vec<SbomComponent>,
    truncated: &mut bool,
) {
    let mut in_require_block = false;
    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_SBOM_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let code = strip_go_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if in_require_block {
            if code == ")" || code.starts_with(')') {
                in_require_block = false;
                continue;
            }
            if let Some(before_close) = code.strip_suffix(')') {
                push_go_mod_dep(relative, line_no, before_close.trim(), out, truncated);
                in_require_block = false;
            } else {
                push_go_mod_dep(relative, line_no, code, out, truncated);
            }
            if *truncated {
                return;
            }
            continue;
        }
        if let Some(rest) = code.strip_prefix("require") {
            if !rest.is_empty() && !rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '(') {
                continue;
            }
            let after = rest.trim();
            if let Some(after_open) = after.strip_prefix('(') {
                if let Some(close_idx) = after_open.find(')') {
                    push_go_mod_dep(relative, line_no, after_open[..close_idx].trim(), out, truncated);
                } else {
                    in_require_block = true;
                    let inline = after_open.trim();
                    if !inline.is_empty() {
                        push_go_mod_dep(relative, line_no, inline, out, truncated);
                    }
                }
            } else {
                push_go_mod_dep(relative, line_no, after, out, truncated);
            }
            if *truncated {
                return;
            }
        }
    }
}

/// Scans workspace manifests read-only and returns a deterministic multi-ecosystem SBOM inventory
/// (`package.json`, `Cargo.toml`, `pyproject.toml`, `requirements*.txt`, `go.mod`).
pub fn inventory_workspace_sbom(root_path: &str) -> Result<WorkspaceSbomInventory, String> {
    let trimmed = root_path.trim();
    if trimmed.is_empty() {
        return Err("Workspace root cannot be empty".into());
    }
    let root = Path::new(trimmed);
    if !root.exists() {
        return Err(format!("Workspace root not found: {trimmed}"));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("Failed canonicalizing workspace root: {e}"))?;
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(&canon_root, &protected) {
        return Err("Refusing to inventory protected credential directory".into());
    }

    let workspace_name = canon_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "workspace".to_string());

    let local_npm_packages = discover_npm_workspace_packages(&canon_root);
    let mut components = Vec::new();
    let mut manifests = Vec::new();
    let mut truncated = false;
    let mut files_scanned = 0usize;
    let mut visited_entries = 0usize;

    let root_filter = canon_root.clone();
    let protected_filter = protected.clone();
    let walker = WalkBuilder::new(&canon_root)
        .hidden(false)
        .git_ignore(true)
        .max_depth(Some(MAX_SBOM_WALK_DEPTH))
        .max_filesize(Some(MAX_SBOM_FILE_BYTES as u64))
        .filter_entry(move |e| {
            let rel = strip_prefix_platform(e.path(), &root_filter)
                .unwrap_or_else(|| e.path().to_path_buf());
            let skip = rel.components().any(|c| {
                let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
                matches!(
                    s.as_str(),
                    ".git" | "node_modules" | "target" | "dist" | ".next" | ".turbo"
                )
            });
            !skip && !is_path_in_protected_dirs(e.path(), &protected_filter)
        })
        .build();

    for entry in walker.flatten() {
        visited_entries += 1;
        if visited_entries > MAX_SBOM_VISITED_ENTRIES || files_scanned >= MAX_SBOM_FILES {
            truncated = true;
            break;
        }
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let rel_path = strip_prefix_platform(path, &canon_root)
            .unwrap_or_else(|| path.to_path_buf());
        let relative = rel_path.to_string_lossy().replace('\\', "/");
        let Some(kind) = classify_sbom_manifest(&relative) else {
            continue;
        };
        let Ok(canon_file) = fs::canonicalize(path) else {
            continue;
        };
        if !path_starts_with_platform(&canon_file, &canon_root)
            || is_path_in_protected_dirs(&canon_file, &protected)
        {
            continue;
        }
        let Some(content) = read_regular_file_bounded(path, MAX_SBOM_FILE_BYTES) else {
            continue;
        };
        files_scanned += 1;
        let before_len = components.len();
        let eco = match kind {
            SbomManifestKind::PackageJson => {
                collect_package_json_components(&relative, &content, &local_npm_packages, &mut components, &mut truncated);
                "npm"
            }
            SbomManifestKind::CargoToml => {
                collect_cargo_toml_components(&relative, &content, &mut components, &mut truncated);
                "cargo"
            }
            SbomManifestKind::PyprojectToml => {
                collect_pyproject_components(&relative, &content, &mut components, &mut truncated);
                "pypi"
            }
            SbomManifestKind::RequirementsTxt => {
                collect_requirements_components(&relative, &content, &mut components, &mut truncated);
                "pypi"
            }
            SbomManifestKind::GoMod => {
                collect_go_mod_components(&relative, &content, &mut components, &mut truncated);
                "golang"
            }
        };
        let added = &components[before_len..];
        let risk_count = added.iter().filter(|c| !c.risk_flags.is_empty()).count();
        manifests.push(SbomManifestSummary {
            relative_path: relative,
            ecosystem: eco.to_string(),
            component_count: added.len(),
            risk_count,
        });
        if truncated {
            break;
        }
    }

    components.sort_by(|a, b| {
        a.ecosystem
            .cmp(&b.ecosystem)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.manifest_path.cmp(&b.manifest_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
    });
    manifests.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    let mut by_ecosystem = SbomEcosystemCounts::default();
    let mut risk_counts = SbomRiskCounts::default();
    let mut unique_keys: HashSet<(&str, &str)> = HashSet::new();
    for c in &components {
        unique_keys.insert((c.ecosystem.as_str(), c.name.as_str()));
        match c.ecosystem.as_str() {
            "npm" => by_ecosystem.npm += 1,
            "cargo" => by_ecosystem.cargo += 1,
            "pypi" => by_ecosystem.pypi += 1,
            "golang" => by_ecosystem.golang += 1,
            _ => {}
        }
        for flag in &c.risk_flags {
            match flag.as_str() {
                "wildcard" => risk_counts.wildcard += 1,
                "unpinned-git" => risk_counts.unpinned_git += 1,
                "cleartext-url" => risk_counts.cleartext_url += 1,
                _ => {}
            }
        }
    }

    Ok(WorkspaceSbomInventory {
        workspace_name,
        generated_at: Utc::now().to_rfc3339(),
        manifests_scanned: manifests.len(),
        total_components: components.len(),
        unique_packages: unique_keys.len(),
        truncated,
        by_ecosystem,
        risk_counts,
        manifests,
        components,
    })
}

/// Renders a standards-compliant CycloneDX 1.5 JSON SBOM document from a workspace inventory.
pub fn render_cyclonedx_1_5_json(inv: &WorkspaceSbomInventory) -> Result<String, String> {
    let mut seen_refs: BTreeMap<String, usize> = BTreeMap::new();
    let cdx_components: Vec<Value> = inv
        .components
        .iter()
        .map(|c| {
            let count = seen_refs.entry(c.purl.clone()).or_insert(0);
            *count += 1;
            let bom_ref = if *count == 1 {
                c.purl.clone()
            } else {
                format!("{}#{}", c.purl, *count)
            };
            let cdx_scope = if c.scope == "optional" {
                "optional"
            } else {
                "required"
            };
            let mut props = vec![
                json!({ "name": "abliterated:ecosystem", "value": c.ecosystem }),
                json!({ "name": "abliterated:manifest", "value": c.manifest_path }),
                json!({ "name": "abliterated:depScope", "value": c.scope }),
                json!({ "name": "abliterated:lineNumber", "value": c.line_number.to_string() }),
            ];
            if c.is_local_workspace {
                props.push(json!({ "name": "abliterated:localWorkspace", "value": "true" }));
            }
            if !c.risk_flags.is_empty() {
                props.push(json!({ "name": "abliterated:riskFlags", "value": c.risk_flags.join(",") }));
            }
            json!({
                "type": "library",
                "bom-ref": bom_ref,
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "scope": cdx_scope,
                "properties": props,
            })
        })
        .collect();

    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": inv.generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "abliterated.tools",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": inv.workspace_name,
                "properties": [
                    { "name": "abliterated:manifestsScanned", "value": inv.manifests_scanned.to_string() },
                    { "name": "abliterated:truncated", "value": inv.truncated.to_string() }
                ]
            }
        },
        "components": cdx_components,
    });

    serde_json::to_string_pretty(&doc).map_err(|e| format!("Failed serializing CycloneDX 1.5 JSON: {e}"))
}

fn is_git_metadata_component(name: &std::ffi::OsStr) -> bool {
    let lower = name.to_string_lossy().to_ascii_lowercase();
    lower == ".git" || lower.starts_with(".git:")
}

fn path_touches_git_metadata(path: &Path) -> bool {
    let has_git = |p: &Path| {
        p.components().any(|c| match c {
            std::path::Component::Normal(name) => is_git_metadata_component(name),
            _ => false,
        })
    };
    if has_git(path) {
        return true;
    }
    match try_resolve_path_for_security_check(path) {
        Ok(resolved) => has_git(&resolved),
        Err(_) => true,
    }
}

fn ensure_writable_regular_or_missing(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing to write SBOM over a symlink or non-regular file".into());
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed inspecting SBOM destination path: {e}")),
    }
}

/// Inventories a workspace and writes a CycloneDX 1.5 JSON SBOM atomically to `output_path`
/// with protected-directory, `.git`, symlink, and size-cap guards.
pub fn export_workspace_sbom_cyclonedx(
    root_path: &str,
    output_path: &str,
) -> Result<SbomExportResult, String> {
    let raw_out = output_path.trim();
    if raw_out.is_empty() || raw_out.contains('\0') {
        return Err("SBOM output path cannot be empty or contain NUL bytes".into());
    }
    if raw_out.ends_with('/') || raw_out.ends_with('\\') {
        return Err("SBOM output path must name a file, not a directory".into());
    }
    let raw_leaf = raw_out.rsplit(['/', '\\']).next().unwrap_or(raw_out);
    if raw_leaf.is_empty() || raw_leaf == "." || raw_leaf == ".." {
        return Err("SBOM output path must end in a regular filename".into());
    }
    let out_buf = strip_non_root_trailing_separators(Path::new(raw_out));
    let out = out_buf.as_path();
    #[cfg(windows)]
    {
        if out.components().any(|c| match c {
            std::path::Component::Normal(s) => s.to_string_lossy().contains(':'),
            _ => false,
        }) {
            return Err("Refusing Windows NTFS Alternate Data Stream (':') SBOM path".into());
        }
    }
    // Refuse `.`, `..`, or root leaves before creating parent directories
    let file_name = match out.components().next_back() {
        Some(std::path::Component::Normal(name)) if !name.is_empty() => name.to_os_string(),
        _ => return Err("SBOM output path must end in a regular filename".into()),
    };
    if is_protected_credential_path(out) {
        return Err("Refusing to write SBOM into a protected credential directory".into());
    }
    if path_touches_git_metadata(out) {
        return Err("Refusing to write SBOM inside .git metadata".into());
    }
    ensure_writable_regular_or_missing(out)?;

    let inv = inventory_workspace_sbom(root_path)?;
    let content = render_cyclonedx_1_5_json(&inv)?;
    if content.len() > MAX_SBOM_OUTPUT_BYTES {
        return Err(format!(
            "Rendered SBOM exceeds {} MiB safety limit",
            MAX_SBOM_OUTPUT_BYTES / (1024 * 1024)
        ));
    }

    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("Failed creating SBOM output dir: {e}"))?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Failed canonicalizing SBOM output dir: {e}"))?;
    if is_protected_credential_path(&canon_parent) || path_touches_git_metadata(&canon_parent) {
        return Err("Refusing to write SBOM into protected or .git directory".into());
    }
    let safe_out = canon_parent.join(&file_name);
    if is_protected_credential_path(&safe_out) || path_touches_git_metadata(&safe_out) {
        return Err("Refusing to write SBOM to protected or .git path".into());
    }
    ensure_writable_regular_or_missing(&safe_out)?;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SBOM_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(
        ".abliterated-sbom.tmp.{}.{nonce}.{seq}",
        std::process::id()
    ));
    let write_res: std::io::Result<()> = {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating SBOM temp file: {e}"))?;
        f.write_all(content.as_bytes()).and_then(|_| f.sync_all())
    };
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing SBOM file: {e}"));
    }
    if let Err(e) = ensure_writable_regular_or_missing(&safe_out) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Err(e) = fs::rename(&tmp_path, &safe_out) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed finalizing SBOM file: {e}"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        match fs::symlink_metadata(&safe_out) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    let _ = fs::remove_file(&tmp_path);
                    return Err("Refusing to write SBOM over a symlink or non-regular file".into());
                }
                let backup = canon_parent.join(format!(
                    ".abliterated-sbom.bak.{}.{nonce}.{seq}",
                    std::process::id()
                ));
                match fs::symlink_metadata(&backup) {
                    Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                        let _ = fs::remove_file(&backup);
                    }
                    Ok(_) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err("Refusing to overwrite symlink or non-regular SBOM backup".into());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(format!("Failed inspecting SBOM backup path: {e}"));
                    }
                }
                if let Err(e) = fs::rename(&safe_out, &backup) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed preparing SBOM atomic swap: {e}"));
                }
                if let Err(e) = fs::rename(&tmp_path, &safe_out) {
                    let _ = fs::rename(&backup, &safe_out);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed finalizing SBOM file: {e}"));
                }
                let _ = fs::remove_file(&backup);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = fs::rename(&tmp_path, &safe_out) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed finalizing SBOM file: {e}"));
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("Failed inspecting SBOM destination before rename: {e}"));
            }
        }
    }

    Ok(SbomExportResult {
        output_path: raw_out.to_string(),
        manifests_scanned: inv.manifests_scanned,
        total_components: inv.total_components,
        unique_packages: inv.unique_packages,
        truncated: inv.truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn inventories_multi_ecosystem_manifests_and_renders_valid_cyclonedx_1_5() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-sbom-test-{nonce}"));
        fs::create_dir_all(dir.join("packages/core")).unwrap();
        fs::create_dir_all(dir.join("apps/web")).unwrap();

        fs::write(
            dir.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","apps/*"]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("packages/core/package.json"),
            r#"{"name":"@demo/core","version":"0.1.0"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("apps/web/package.json"),
            r#"{
  "name": "@demo/web",
  "dependencies": {
    "@demo/core": "*",
    "react": "^19.1.0",
    "bad-wild": "*",
    "unpinned-git": "git+https://github.com/org/lib.git#main"
  },
  "devDependencies": {
    "typescript": "~5.8.3"
  }
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            r#"[package]
name = "demo-rs"
version = "0.1.0"

[dependencies]
serde = "1.0.210"
local_crate = { path = "../local" }
bad_git = { git = "http://git.insecure.test/r.git", branch = "main" }

[dev-dependencies.insta]
version = "1.40.0"
"#,
        )
        .unwrap();
        fs::write(
            dir.join("requirements.txt"),
            "requests==2.32.3\nhttpx[http2]>=0.27.0\nwildpkg==*\n",
        )
        .unwrap();
        fs::write(
            dir.join("go.mod"),
            "module example.com/demo\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgolang.org/x/crypto v0.28.0 // indirect\n)\n",
        )
        .unwrap();

        let inv = inventory_workspace_sbom(&dir.to_string_lossy()).expect("sbom inventory");
        assert_eq!(inv.manifests_scanned, 6);
        assert_eq!(inv.by_ecosystem.npm, 5);
        assert_eq!(inv.by_ecosystem.cargo, 4);
        assert_eq!(inv.by_ecosystem.pypi, 3);
        assert_eq!(inv.by_ecosystem.golang, 2);
        assert_eq!(inv.total_components, 14);
        assert_eq!(inv.risk_counts.wildcard, 2, "only external bad-wild and wildpkg, exempting local @demo/core");
        assert_eq!(inv.risk_counts.unpinned_git, 2);
        assert_eq!(inv.risk_counts.cleartext_url, 1);

        // Verify Package URL (PURL) formatting
        let core_comp = inv.components.iter().find(|c| c.name == "@demo/core").expect("@demo/core");
        assert!(core_comp.is_local_workspace);
        assert_eq!(core_comp.purl, "pkg:npm/%40demo/core");
        let react_comp = inv.components.iter().find(|c| c.name == "react").expect("react");
        assert_eq!(react_comp.purl, "pkg:npm/react@19.1.0");
        let serde_comp = inv.components.iter().find(|c| c.name == "serde").expect("serde");
        assert_eq!(serde_comp.purl, "pkg:cargo/serde@1.0.210");
        let req_comp = inv.components.iter().find(|c| c.name == "requests").expect("requests");
        assert_eq!(req_comp.purl, "pkg:pypi/requests@2.32.3");
        let gin_comp = inv.components.iter().find(|c| c.name == "github.com/gin-gonic/gin").expect("gin");
        assert_eq!(gin_comp.purl, "pkg:golang/github.com/gin-gonic/gin@v1.10.0");

        // Render and validate CycloneDX 1.5 JSON schema
        let cdx_json = render_cyclonedx_1_5_json(&inv).expect("render cdx");
        let parsed: Value = serde_json::from_str(&cdx_json).expect("valid json");
        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.5");
        assert_eq!(parsed["components"].as_array().unwrap().len(), 14);
        assert!(parsed["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));

        // Export atomically to file and refuse symlink / .git targets
        let out_file = dir.join("out/sbom.cdx.json");
        let export_res = export_workspace_sbom_cyclonedx(
            &dir.to_string_lossy(),
            &out_file.to_string_lossy(),
        )
        .expect("export sbom");
        assert_eq!(export_res.total_components, 14);
        assert!(out_file.is_file());

        let git_out = dir.join(".git/sbom.json");
        assert!(export_workspace_sbom_cyclonedx(&dir.to_string_lossy(), &git_out.to_string_lossy()).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = dir.join("victim.txt");
            fs::write(&victim, "KEEP").unwrap();
            let sym = dir.join("sym.cdx.json");
            symlink(&victim, &sym).unwrap();
            assert!(export_workspace_sbom_cyclonedx(&dir.to_string_lossy(), &sym.to_string_lossy()).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP");
        }

        let _ = fs::remove_dir_all(&dir);

        // Dogfood on this repository itself
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root");
        let self_inv = inventory_workspace_sbom(&repo_root.to_string_lossy()).expect("self sbom");
        assert!(self_inv.by_ecosystem.cargo > 10, "expected Cargo deps in repo");
        assert!(self_inv.by_ecosystem.npm > 5, "expected npm deps in repo");
        assert_eq!(self_inv.risk_counts.wildcard, 0, "repo itself must have zero wildcard risk FPs");
        assert_eq!(self_inv.risk_counts.unpinned_git, 0);
        assert_eq!(self_inv.risk_counts.cleartext_url, 0);
    }

    #[test]
    fn pyproject_optional_cargo_dotted_poetry_subtables_gomod_and_dotdot_export() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-sbom-{nonce}"));
        fs::create_dir_all(&dir).unwrap();

        // multi-line optional-dependencies with `==`/`>=`, Poetry subtables
        fs::write(
            dir.join("pyproject.toml"),
            r#"[project]
name = "demo-py"
dependencies = [
  "fastapi==0.115.0",
]

[project.optional-dependencies]
dev = [
  "pytest==8.3.2",
  "httpx>=0.27.0",
  "bad-opt==*",
]

[tool.poetry.dependencies.pinned_git_lib]
git = "https://github.com/org/lib.git"
rev = "0123456789abcdef0123456789abcdef01234567"

[tool.poetry.group.lint.dependencies.ruff]
version = "0.6.9"
"#,
        )
        .unwrap();

        // Cargo quoted dotted crate name + multi-line dotted keys coalesced
        fs::write(
            dir.join("Cargo.toml"),
            r#"[package]
name = "dotted-demo"
version = "0.1.0"

[dependencies]
"foo.bar" = "1.2.3"
pinned_git.git = "https://github.com/org/repo.git"
pinned_git.rev = "0123456789abcdef0123456789abcdef01234567"
local_pkg.path = "../local_pkg"
local_pkg.version = "*"
"#,
        )
        .unwrap();

        // single-line `require ( ... )` + non-require prefix token + subsequent directives
        fs::write(
            dir.join("go.mod"),
            r#"module example.com/single

require ( github.com/pkg/errors v0.9.1 )
requirex fake.mod v1.0.0
replace example.com/a => example.com/b v1.0.0
"#,
        )
        .unwrap();

        let inv = inventory_workspace_sbom(&dir.to_string_lossy()).expect("sbom workspace inventory");

        // Verify multi-line optional-dependencies preserved with exact risk flags
        assert!(inv.components.iter().any(|c| c.name == "pytest" && c.version == "==8.3.2" && c.scope == "optional"));
        assert!(inv.components.iter().any(|c| c.name == "httpx" && c.version == ">=0.27.0" && c.scope == "optional"));
        let bad_opt = inv.components.iter().find(|c| c.name == "bad-opt").expect("bad-opt");
        assert!(bad_opt.risk_flags.contains(&"wildcard".to_string()));

        // Verify Poetry subtables
        let pinned_py = inv.components.iter().find(|c| c.name == "pinned_git_lib").expect("pinned_git_lib");
        assert!(pinned_py.risk_flags.is_empty(), "commit-pinned Poetry git subtable must have 0 flags");
        assert!(inv.components.iter().any(|c| c.name == "ruff" && c.version == "0.6.9" && c.scope == "dev"));

        // Verify Cargo quoted dotted name & coalesced dotted keys (no dupes / no FPs)
        assert!(inv.components.iter().any(|c| c.name == "foo.bar" && c.version == "1.2.3"));
        let cargo_pinned: Vec<_> = inv.components.iter().filter(|c| c.name == "pinned_git").collect();
        assert_eq!(cargo_pinned.len(), 1);
        assert!(cargo_pinned[0].risk_flags.is_empty(), "dotted git+rev must coalesce with 0 unpinned-git FPs");
        let cargo_local: Vec<_> = inv.components.iter().filter(|c| c.name == "local_pkg").collect();
        assert_eq!(cargo_local.len(), 1);
        assert!(cargo_local[0].is_local_workspace);
        assert!(cargo_local[0].risk_flags.is_empty(), "local path+version=* must coalesce with 0 wildcard FPs");

        // Verify single-line go.mod require block doesn't leak into `replace` or `requirex`
        let go_comps: Vec<_> = inv.components.iter().filter(|c| c.ecosystem == "golang").collect();
        assert_eq!(go_comps.len(), 1, "expected only github.com/pkg/errors, got {go_comps:?}");
        assert_eq!(go_comps[0].name, "github.com/pkg/errors");
        assert_eq!(go_comps[0].version, "v0.9.1");

        // Verify invalid `..` output path does not create parent directories on disk
        let ghost_parent = dir.join("should-not-be-created");
        let bad_out = ghost_parent.join("..");
        assert!(export_workspace_sbom_cyclonedx(&dir.to_string_lossy(), &bad_out.to_string_lossy()).is_err());
        assert!(!ghost_parent.exists(), "must not create directories before validating output filename");

        // `.git:` ADS prefix & `.` leaf rejected before creating parent dirs
        assert!(export_workspace_sbom_cyclonedx(&dir.to_string_lossy(), &dir.join(".git:ads/sbom.json").to_string_lossy()).is_err());
        let dot_out = ghost_parent.join(".");
        assert!(export_workspace_sbom_cyclonedx(&dir.to_string_lossy(), &dot_out.to_string_lossy()).is_err());
        assert!(!ghost_parent.exists());

        // Poetry dotted-key dependencies coalesce across lines and preserve risk flags without bogus duplicates
        fs::write(
            dir.join("pyproject.toml"),
            r#"[tool.poetry.dependencies]
python = "^3.11"
evil_py.git = "http://insecure.example/py.git"
pinned_py.git = "https://github.com/org/pinned.git"
pinned_py.rev = "0123456789abcdef0123456789abcdef01234567"
local_py.version = "*"
local_py.path = "../local_py"
"#,
        )
        .unwrap();
        let poetry_dotted = inventory_workspace_sbom(&dir.to_string_lossy()).expect("poetry dotted sbom");
        let evil_py: Vec<_> = poetry_dotted.components.iter().filter(|c| c.name == "evil_py").collect();
        assert_eq!(evil_py.len(), 1);
        assert!(evil_py[0].risk_flags.iter().any(|f| f == "cleartext-url"));
        assert!(evil_py[0].risk_flags.iter().any(|f| f == "unpinned-git"));
        let pinned_py: Vec<_> = poetry_dotted.components.iter().filter(|c| c.name == "pinned_py").collect();
        assert_eq!(pinned_py.len(), 1, "pinned_py.git + pinned_py.rev must coalesce into 1 component");
        assert!(pinned_py[0].risk_flags.is_empty(), "rev-pinned git must not raise unpinned-git");
        let local_py: Vec<_> = poetry_dotted.components.iter().filter(|c| c.name == "local_py").collect();
        assert_eq!(local_py.len(), 1, "local_py.version + local_py.path must coalesce into 1 component");
        assert!(local_py[0].is_local_workspace);
        assert!(local_py[0].risk_flags.is_empty(), "local path + wildcard must not raise wildcard FP");

        // PEP 735 `{include-group = "..."}` inline tables in [dependency-groups] must not emit fake PyPI packages
        fs::write(
            dir.join("pyproject.toml"),
            r#"[dependency-groups]
lint = ["ruff==0.7.0"]
dev = [
  {include-group = "lint"},
  "pytest==8.3.2",
  { include-group = 'extra' }, "mypy>=1.11.0",
]
"#,
        )
        .unwrap();
        let pep735_inv = inventory_workspace_sbom(&dir.to_string_lossy()).expect("pep735 sbom");
        let py_names: Vec<&str> = pep735_inv
            .components
            .iter()
            .filter(|c| c.ecosystem == "pypi")
            .map(|c| c.name.as_str())
            .collect();
        assert!(py_names.contains(&"ruff"));
        assert!(py_names.contains(&"pytest"));
        assert!(py_names.contains(&"mypy"));
        assert!(!py_names.contains(&"lint"), "PEP 735 include-group must not emit fake 'lint' package");
        assert!(!py_names.contains(&"extra"), "PEP 735 include-group must not emit fake 'extra' package");

        // Unix FIFO named like a manifest must never hang SBOM inventory
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let fifo_path = dir.join("requirements.txt");
            let c_path = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo should succeed");
            let after_fifo = inventory_workspace_sbom(&dir.to_string_lossy()).expect("fifo must not hang sbom");
            assert!(after_fifo.components.iter().any(|c| c.name == "pytest"));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
