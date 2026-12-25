// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::sast::{SastDiagnostic, is_suppressed_by_ignore, is_suppressed_inline, severity_rank, IgnoreRule};
use abliterated_platform::{is_path_in_protected_dirs, path_starts_with_platform, protected_credential_dirs};
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use url::{Host, Url};

const MAX_MANIFEST_META_BYTES: usize = 128 * 1024;
const MAX_WORKSPACE_PATTERNS: usize = 32;
const MAX_WORKSPACE_CHILDREN_PER_GLOB: usize = 128;
const MAX_LINE_BYTES: usize = 8 * 1024;

struct ManifestRuleMeta {
    rule_id: &'static str,
    cwe: &'static str,
    title: &'static str,
    severity: &'static str,
    remediation: &'static str,
}

const RULE_LIFECYCLE_SCRIPT: ManifestRuleMeta = ManifestRuleMeta {
    rule_id: "SEC-034",
    cwe: "CWE-829",
    title: "Risky Package Lifecycle Script Executing Remote or Obfuscated Code",
    severity: "high",
    remediation: "Remove remote pipe-to-shell or obfuscated code execution from npm lifecycle scripts (`preinstall`/`install`/`postinstall`/`prepare`); vendor verified build steps instead.",
};

const RULE_CLEARTEXT_SOURCE: ManifestRuleMeta = ManifestRuleMeta {
    rule_id: "SEC-035",
    cwe: "CWE-319",
    title: "Cleartext HTTP or Unencrypted Git Dependency/Registry URL",
    severity: "high",
    remediation: "Switch dependency and registry URLs to `https://` (with integrity hashes or commit SHA pinning) to prevent MITM package tampering.",
};

const RULE_WILDCARD_VERSION: ManifestRuleMeta = ManifestRuleMeta {
    rule_id: "SEC-036",
    cwe: "CWE-1104",
    title: "Unpinned Wildcard or Floating External Dependency Version",
    severity: "medium",
    remediation: "Pin external dependencies to explicit semantic version ranges and commit lockfiles instead of using `*`, `latest`, or `>=0`.",
};

const RULE_UNPINNED_GIT_DEP: ManifestRuleMeta = ManifestRuleMeta {
    rule_id: "SEC-037",
    cwe: "CWE-829",
    title: "Unpinned Mutable Git Dependency Reference (Missing Commit SHA)",
    severity: "medium",
    remediation: "Pin Git dependencies to an immutable full 40-character (or 64-character SHA-256) commit SHA (`rev = \"<sha>\"`, `#<sha>`, or `@<sha>`) instead of a mutable branch or tag.",
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestKind {
    PackageJson,
    CargoToml,
    PyprojectToml,
    RequirementsTxt,
    GoMod,
    RegistryConfig,
}

fn classify_manifest(relative: &str) -> Option<ManifestKind> {
    let norm = relative.replace('\\', "/").to_ascii_lowercase();
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str());
    match base {
        "package.json" => Some(ManifestKind::PackageJson),
        "cargo.toml" => Some(ManifestKind::CargoToml),
        "pyproject.toml" => Some(ManifestKind::PyprojectToml),
        "go.mod" => Some(ManifestKind::GoMod),
        ".npmrc" | "npmrc" | "pip.conf" | "pip.ini" => Some(ManifestKind::RegistryConfig),
        "requirements.txt" | "constraints.txt" => Some(ManifestKind::RequirementsTxt),
        _ if (base.starts_with("requirements-")
            || base.starts_with("requirements_")
            || base.starts_with("constraints-")
            || base.starts_with("constraints_")
            || base.ends_with(".requirements.txt"))
            && base.ends_with(".txt") =>
        {
            Some(ManifestKind::RequirementsTxt)
        }
        _ => None,
    }
}

pub(crate) fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() as usize > max_bytes {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Prevent blocking on racing FIFOs / named pipes or following swapped symlinks
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let open_meta = file.metadata().ok()?;
    if !open_meta.is_file() || open_meta.len() as usize > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != open_meta.dev() || meta.ino() != open_meta.ino() {
            return None;
        }
    }
    let mut buf = Vec::with_capacity(open_meta.len().min(32 * 1024) as usize);
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes || buf.contains(&0) {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Discovers local npm/yarn workspace package names declared under `<canon_root>/package.json`
/// so monorepo sibling wildcard refs (e.g. `"@org/pkg": "*"`) do not trigger false-positive SEC-036 alerts.
pub(crate) fn discover_npm_workspace_packages(canon_root: &Path) -> HashSet<String> {
    let mut names = HashSet::new();
    let root_pkg = canon_root.join("package.json");
    let Some(root_text) = read_regular_file_bounded(&root_pkg, MAX_MANIFEST_META_BYTES) else {
        return names;
    };
    let Ok(val) = serde_json::from_str::<Value>(&root_text) else {
        return names;
    };
    let raw_patterns: Vec<&str> = match val.get("workspaces") {
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect(),
        Some(Value::Object(obj)) => obj
            .get("packages")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    if raw_patterns.is_empty() {
        return names;
    }

    let protected = protected_credential_dirs();
    let mut read_pkg_name = |dir: &Path| {
        let Ok(canon_dir) = fs::canonicalize(dir) else {
            return;
        };
        if !path_starts_with_platform(&canon_dir, canon_root)
            || is_path_in_protected_dirs(&canon_dir, &protected)
        {
            return;
        }
        let pkg_json = canon_dir.join("package.json");
        if let Some(txt) = read_regular_file_bounded(&pkg_json, MAX_MANIFEST_META_BYTES) {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                if let Some(n) = v.get("name").and_then(Value::as_str).map(str::trim) {
                    if !n.is_empty() {
                        names.insert(n.to_string());
                    }
                }
            }
        }
    };

    for raw in raw_patterns.into_iter().take(MAX_WORKSPACE_PATTERNS) {
        let pat = raw.trim().replace('\\', "/");
        let pat = pat.trim_start_matches("./").trim_end_matches('/');
        if pat.is_empty()
            || pat.starts_with('!')
            || pat.starts_with('/')
            || (pat.len() >= 2 && pat.as_bytes()[0].is_ascii_alphabetic() && pat.as_bytes()[1] == b':')
            || pat.split('/').any(|s| s == "..")
        {
            continue;
        }
        if let Some(prefix) = pat.strip_suffix("/*") {
            if prefix.contains('*') {
                continue;
            }
            let scan_parent = if prefix.is_empty() {
                canon_root.to_path_buf()
            } else {
                let candidate_parent = canon_root.join(prefix);
                let Ok(meta) = fs::symlink_metadata(&candidate_parent) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    continue;
                }
                let Ok(canon_parent) = fs::canonicalize(&candidate_parent) else {
                    continue;
                };
                if !path_starts_with_platform(&canon_parent, canon_root)
                    || is_path_in_protected_dirs(&canon_parent, &protected)
                {
                    continue;
                }
                canon_parent
            };
            let Ok(entries) = fs::read_dir(&scan_parent) else {
                continue;
            };
            for entry in entries.flatten().take(MAX_WORKSPACE_CHILDREN_PER_GLOB) {
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() && !ft.is_symlink() {
                        read_pkg_name(&entry.path());
                    }
                }
            }
        } else if !pat.contains('*') {
            let dir = canon_root.join(pat);
            if let Ok(meta) = fs::symlink_metadata(&dir) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    read_pkg_name(&dir);
                }
            }
        }
    }

    names
}

fn lifecycle_danger_regexes() -> &'static [Regex] {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        [
            r"(?i)\b(curl|wget)\b[^\n|]{1,200}\|\s*(sudo\s+)?(ba|z|da|a)?sh\b",
            r"(?i)\b(powershell|pwsh)\b[^\n]{0,160}(-(e|ec|enc|encodedcommand)\b|\biex\b|invoke-expression|downloadstring)",
            r"(?i)\b(iwr|invoke-webrequest)\b[^\n|]{1,180}\|\s*(iex|invoke-expression)\b",
            r"(?i)\bbase64\s+(-d|--decode)\b[^\n|]{0,120}\|\s*(sudo\s+)?(ba|z|da|a)?sh\b",
            r#"(?i)(Buffer\.from\s*\([^\n]{1,120}['"]base64['"]|\beval\s*\(|\bnew\s+Function\s*\(|\batob\s*\(|\bnode\s+-e\b[^\n]{0,160}(child_process|http\.get|https\.get|fetch\s*\())"#,
        ]
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect()
    })
}

pub(crate) fn cleartext_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:git\+)?(?:http|git)://[^\s"'`,;)\]}<>]+"#).expect("valid cleartext url regex")
    })
}

pub(crate) fn git_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:git\+(?:https?|ssh)|git)://[^\s"'`,;)\]}<>]+"#).expect("valid git url regex")
    })
}

pub(crate) fn pip_wildcard_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[\s;,])[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?\s*(?:==\s*\*|>=?\s*0(?:\.0)*\s*(?:$|[,;\s]))")
            .expect("valid pip wildcard regex")
    })
}

pub(crate) fn is_full_hex_sha(raw: &str) -> bool {
    let s = raw.trim();
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_cleartext_non_loopback_url(raw: &str) -> bool {
    let cleaned = raw
        .trim()
        .trim_end_matches([',', ';', ')', ']', '}', '"', '\'']);
    let stripped = if cleaned
        .as_bytes()
        .get(..4)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"git+"))
    {
        &cleaned[4..]
    } else {
        cleaned
    };
    let Ok(parsed) = Url::parse(stripped) else {
        return false;
    };
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "git" {
        return false;
    }
    let Some(host) = parsed.host() else {
        return false;
    };
    let is_loopback = match host {
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
        Host::Domain(dom) => dom.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
    };
    !is_loopback
}

pub(crate) fn is_npm_wildcard_version(spec: &str) -> bool {
    let t = spec.trim();
    if t.is_empty() {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("workspace:")
        || lower.starts_with("file:")
        || lower.starts_with("link:")
        || lower.starts_with("portal:")
        || lower.starts_with("catalog:")
    {
        return false;
    }
    matches!(
        lower.as_str(),
        "*" | "x" | "*.*" | "*.*.*" | "x.x" | "x.x.x" | "latest" | "next" | "canary" | ">=0" | ">=0.0" | ">=0.0.0"
    )
}

pub(crate) fn is_npm_unpinned_git_spec(spec: &str) -> bool {
    let t = spec.trim();
    let lower = t.to_ascii_lowercase();
    let is_git_ref = lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || ((lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("ssh://"))
            && {
                let without_frag = lower.split('#').next().unwrap_or(&lower);
                without_frag.ends_with(".git")
            });
    if !is_git_ref {
        return false;
    }
    let Some((_, frag)) = t.split_once('#') else {
        return true;
    };
    let frag = frag.trim();
    let candidate = frag
        .strip_prefix("commit=")
        .or_else(|| frag.strip_prefix("COMMIT="))
        .unwrap_or(frag);
    !is_full_hex_sha(candidate)
}

pub(crate) fn is_pip_git_url_unpinned(raw_url: &str) -> bool {
    let cleaned = raw_url
        .trim()
        .trim_end_matches([',', ';', ')', ']', '}', '"', '\'']);
    let without_frag = cleaned.split('#').next().unwrap_or(cleaned);
    let Some(scheme_pos) = without_frag.find("://") else {
        return false;
    };
    let after_scheme = &without_frag[scheme_pos + 3..];
    // Find first '/' after authority so `git@github.com` userinfo is never mistaken for `@<rev>`
    let Some(slash_pos) = after_scheme.find('/') else {
        return true;
    };
    let path_and_rev = &after_scheme[slash_pos + 1..];
    let Some((_, rev)) = path_and_rev.rsplit_once('@') else {
        return true;
    };
    !is_full_hex_sha(rev)
}

struct EmitCtx<'a> {
    display_path: &'a str,
    relative: &'a str,
    lines: Vec<&'a str>,
    ignore_rules: &'a [IgnoreRule],
    min_rank: u8,
    max_findings: usize,
    seen: HashSet<(&'static str, usize)>,
}

impl<'a> EmitCtx<'a> {
    fn new(
        display_path: &'a str,
        relative: &'a str,
        content: &'a str,
        ignore_rules: &'a [IgnoreRule],
        min_rank: u8,
        max_findings: usize,
    ) -> Self {
        Self {
            display_path,
            relative,
            lines: content.lines().collect(),
            ignore_rules,
            min_rank,
            max_findings,
            seen: HashSet::new(),
        }
    }

    fn rule_enabled(&self, rule: &ManifestRuleMeta) -> bool {
        severity_rank(rule.severity) >= self.min_rank
            && !is_suppressed_by_ignore(self.ignore_rules, rule.rule_id, self.relative)
            && (rule.cwe.is_empty()
                || !is_suppressed_by_ignore(self.ignore_rules, rule.cwe, self.relative))
    }

    fn emit(
        &mut self,
        findings: &mut Vec<SastDiagnostic>,
        rule: &ManifestRuleMeta,
        line_number: usize,
        utf16_col: usize,
        override_snippet: Option<&str>,
    ) {
        if findings.len() >= self.max_findings || !self.rule_enabled(rule) {
            return;
        }
        let line_num = line_number.max(1);
        let raw_line = self.lines.get(line_num - 1).copied().unwrap_or("");
        if override_snippet.is_none() && raw_line.len() > MAX_LINE_BYTES {
            return;
        }
        let prev_line = line_num
            .checked_sub(2)
            .and_then(|idx| self.lines.get(idx).copied())
            .unwrap_or("");
        let prev_is_standalone = crate::sast::is_standalone_comment_line(prev_line);
        let suppressed_raw = raw_line.len() <= MAX_LINE_BYTES
            && (is_suppressed_inline(raw_line, rule.rule_id)
                || (!rule.cwe.is_empty() && is_suppressed_inline(raw_line, rule.cwe)));
        let suppressed_prev = prev_is_standalone
            && prev_line.len() <= MAX_LINE_BYTES
            && (is_suppressed_inline(prev_line, rule.rule_id)
                || (!rule.cwe.is_empty() && is_suppressed_inline(prev_line, rule.cwe)));
        if suppressed_raw || suppressed_prev {
            return;
        }
        if !self.seen.insert((rule.rule_id, line_num)) {
            return;
        }
        let snippet_src = override_snippet.unwrap_or(raw_line).trim();
        let clipped: String = snippet_src.chars().take(180).collect();
        findings.push(SastDiagnostic {
            id: format!("{}-{}-{}", rule.rule_id, self.relative, line_num),
            rule_id: rule.rule_id.to_string(),
            cwe: rule.cwe.to_string(),
            title: rule.title.to_string(),
            severity: rule.severity.to_string(),
            file_path: self.display_path.to_string(),
            relative_path: self.relative.to_string(),
            line_number: line_num,
            column: utf16_col.max(1),
            snippet: clipped,
            remediation: rule.remediation.to_string(),
            scanner: "abliterated-sast".to_string(),
        });
    }
}

/// Single-pass O(N) JSON key-location scanner mapping `(top_section, child_key)` and
/// `top_section` keys to `(1-based line, 1-based UTF-16 column)` with full string-escape fidelity.
pub(crate) struct JsonKeyLocations {
    pub(crate) top_level: HashMap<String, (usize, usize)>,
    pub(crate) section_keys: HashMap<(String, String), (usize, usize)>,
}

pub(crate) fn index_json_key_locations(content: &str) -> JsonKeyLocations {
    let mut top_level = HashMap::new();
    let mut section_keys = HashMap::new();
    let bytes = content.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col_utf16 = 1usize;
    let mut depth = 0usize;
    let mut current_section: Option<String> = None;

    while i < bytes.len() {
        let ch = content[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        match ch {
            '\n' => {
                line += 1;
                col_utf16 = 1;
                i += ch_len;
            }
            '{' => {
                depth += 1;
                col_utf16 += 1;
                i += ch_len;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth <= 1 {
                    current_section = None;
                }
                col_utf16 += 1;
                i += ch_len;
            }
            '"' => {
                let start_line = line;
                let start_col = col_utf16;
                let start_idx = i;
                i += 1;
                col_utf16 += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    let sc = content[i..].chars().next().unwrap();
                    let slen = sc.len_utf8();
                    i += slen;
                    if sc == '\n' {
                        line += 1;
                        col_utf16 = 1;
                        escaped = false;
                        continue;
                    }
                    col_utf16 += sc.len_utf16();
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if sc == '\\' {
                        escaped = true;
                    } else if sc == '"' {
                        break;
                    }
                }
                let raw_literal = &content[start_idx..i];
                // Peek past whitespace to see if this string is an object key (`:`)
                let mut peek = i;
                while peek < bytes.len() && bytes[peek].is_ascii_whitespace() {
                    peek += 1;
                }
                if peek < bytes.len() && bytes[peek] == b':' {
                    if let Ok(decoded_key) = serde_json::from_str::<String>(raw_literal) {
                        if depth == 1 {
                            top_level.entry(decoded_key.clone()).or_insert((start_line, start_col));
                            current_section = Some(decoded_key);
                        } else if depth >= 2 {
                            if let Some(ref sec) = current_section {
                                section_keys
                                    .entry((sec.clone(), decoded_key))
                                    .or_insert((start_line, start_col));
                            }
                        }
                    }
                }
            }
            _ => {
                col_utf16 += ch.len_utf16();
                i += ch_len;
            }
        }
    }

    JsonKeyLocations {
        top_level,
        section_keys,
    }
}

fn scan_package_json(
    content: &str,
    local_npm_packages: &HashSet<String>,
    ctx: &mut EmitCtx<'_>,
    findings: &mut Vec<SastDiagnostic>,
) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    let locs = index_json_key_locations(content);

    // SEC-034: Risky npm lifecycle scripts
    if ctx.rule_enabled(&RULE_LIFECYCLE_SCRIPT) {
        const LIFECYCLE_HOOKS: &[&str] = &[
            "preinstall",
            "install",
            "postinstall",
            "prepare",
            "prepublish",
            "prepublishOnly",
            "prepack",
            "postpack",
        ];
        if let Some(Value::Object(scripts)) = root.get("scripts") {
            let regexes = lifecycle_danger_regexes();
            for (hook, val) in scripts {
                if !LIFECYCLE_HOOKS.contains(&hook.as_str()) {
                    continue;
                }
                let Some(cmd) = val.as_str() else {
                    continue;
                };
                if regexes.iter().any(|re| re.is_match(cmd)) {
                    let (ln, col) = locs
                        .section_keys
                        .get(&("scripts".to_string(), hook.clone()))
                        .or_else(|| locs.top_level.get("scripts"))
                        .copied()
                        .unwrap_or((1, 1));
                    let fallback = format!("\"{hook}\": \"{cmd}\"");
                    let raw_line = ctx.lines.get(ln - 1).copied().unwrap_or("");
                    let snippet_override = if raw_line.len() > 220 { Some(fallback.as_str()) } else { None };
                    ctx.emit(findings, &RULE_LIFECYCLE_SCRIPT, ln, col, snippet_override);
                }
            }
        }
    }

    // SEC-035, SEC-036, SEC-037 across dependency blocks
    const DEP_SECTIONS: &[&str] = &[
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "overrides",
        "resolutions",
    ];
    let clear_re = cleartext_url_regex();
    for sec in DEP_SECTIONS {
        let Some(Value::Object(deps)) = root.get(*sec) else {
            continue;
        };
        let is_override_block = *sec == "overrides" || *sec == "resolutions";
        let mut stack: Vec<(String, &Value)> = deps.iter().map(|(k, v)| (k.clone(), v)).collect();
        while let Some((pkg_name, val)) = stack.pop() {
            match val {
                Value::String(spec) => {
                    let (ln, col) = locs
                        .section_keys
                        .get(&((*sec).to_string(), pkg_name.clone()))
                        .or_else(|| locs.top_level.get(*sec))
                        .copied()
                        .unwrap_or((1, 1));
                    let fallback = format!("\"{pkg_name}\": \"{spec}\"");
                    let raw_line = ctx.lines.get(ln - 1).copied().unwrap_or("");
                    let snippet_override = if raw_line.len() > 220 { Some(fallback.as_str()) } else { None };

                    if clear_re
                        .find_iter(spec)
                        .any(|m| is_cleartext_non_loopback_url(m.as_str()))
                    {
                        ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, ln, col, snippet_override);
                    }
                    if !local_npm_packages.contains(&pkg_name) && is_npm_wildcard_version(spec) {
                        ctx.emit(findings, &RULE_WILDCARD_VERSION, ln, col, snippet_override);
                    }
                    if is_npm_unpinned_git_spec(spec) {
                        ctx.emit(findings, &RULE_UNPINNED_GIT_DEP, ln, col, snippet_override);
                    }
                }
                Value::Object(nested) if is_override_block => {
                    for (nk, nv) in nested {
                        stack.push((nk.clone(), nv));
                    }
                }
                _ => {}
            }
        }
    }

    // SEC-035 on `publishConfig.registry` or top-level `registry`
    if let Some(Value::Object(pub_cfg)) = root.get("publishConfig") {
        if let Some(reg) = pub_cfg.get("registry").and_then(Value::as_str) {
            if clear_re
                .find_iter(reg)
                .any(|m| is_cleartext_non_loopback_url(m.as_str()))
            {
                let (ln, col) = locs
                    .section_keys
                    .get(&("publishConfig".to_string(), "registry".to_string()))
                    .or_else(|| locs.top_level.get("publishConfig"))
                    .copied()
                    .unwrap_or((1, 1));
                let fallback = format!("\"registry\": \"{reg}\"");
                let raw_line = ctx.lines.get(ln - 1).copied().unwrap_or("");
                let snippet_override = if raw_line.len() > 220 { Some(fallback.as_str()) } else { None };
                ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, ln, col, snippet_override);
            }
        }
    }
    if let Some(reg) = root.get("registry").and_then(Value::as_str) {
        if clear_re
            .find_iter(reg)
            .any(|m| is_cleartext_non_loopback_url(m.as_str()))
        {
            let (ln, col) = locs.top_level.get("registry").copied().unwrap_or((1, 1));
            let fallback = format!("\"registry\": \"{reg}\"");
            let raw_line = ctx.lines.get(ln - 1).copied().unwrap_or("");
            let snippet_override = if raw_line.len() > 220 { Some(fallback.as_str()) } else { None };
            ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, ln, col, snippet_override);
        }
    }
}

/// Strips TOML `#` comments while ignoring `#` inside single- or double-quoted strings.
pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Extracts a quoted TOML string value for `key = "..."` or `key = '...'` within a snippet/line.
pub(crate) fn extract_toml_string_field(text: &str, key: &str) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    let kbytes = key.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = text[i..].chars().next().unwrap();
        let clen = ch.len_utf8();
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            i += clen;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i += clen;
            continue;
        }
        if ch == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        // Check boundary before key
        let prev_ok = i == 0 || !matches!(bytes[i - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-');
        if prev_ok && bytes[i..].starts_with(kbytes) {
            let after_key = i + kbytes.len();
            let next_ok = after_key == bytes.len()
                || !matches!(bytes[after_key], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-');
            if next_ok {
                let mut p = after_key;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'=' {
                    p += 1;
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                        let quote = bytes[p];
                        let val_start = p + 1;
                        let mut q = val_start;
                        let mut esc = false;
                        while q < bytes.len() {
                            if quote == b'"' {
                                if esc {
                                    esc = false;
                                } else if bytes[q] == b'\\' {
                                    esc = true;
                                } else if bytes[q] == b'"' {
                                    return Some((text[val_start..q].to_string(), i));
                                }
                            } else if bytes[q] == b'\'' {
                                return Some((text[val_start..q].to_string(), i));
                            }
                            q += 1;
                        }
                    }
                }
            }
        }
        i += clen;
    }
    None
}

pub(crate) fn toml_inline_has_key(text: &str, key: &str) -> bool {
    let bytes = text.as_bytes();
    let kbytes = key.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = text[i..].chars().next().unwrap();
        let clen = ch.len_utf8();
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            i += clen;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i += clen;
            continue;
        }
        if ch == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        let prev_ok = i == 0 || !matches!(bytes[i - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-');
        if prev_ok && bytes[i..].starts_with(kbytes) {
            let after_key = i + kbytes.len();
            let next_ok = after_key == bytes.len()
                || !matches!(bytes[after_key], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-');
            if next_ok {
                let mut p = after_key;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'=' {
                    return true;
                }
            }
        }
        i += clen;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CargoSectionKind {
    Other,
    DepTable,
    DepSubtable,
    RegistryOrSource,
}

/// Splits a TOML table header on `.` outside single/double quotes and unquotes segments,
/// preserving dotted quoted keys like `[patch."https://github.com/org/repo"]` or `[dependencies."foo.bar"]`.
pub(crate) fn split_toml_header_parts(header: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in header.chars() {
        if in_double {
            if escaped {
                cur.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '.' => {
                let seg = cur.trim().to_ascii_lowercase();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let seg = cur.trim().to_ascii_lowercase();
    if !seg.is_empty() {
        parts.push(seg);
    }
    parts
}

fn classify_cargo_section(header: &str) -> CargoSectionKind {
    let parts = split_toml_header_parts(header);
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let is_dep_kw = |s: &str| matches!(s, "dependencies" | "dev-dependencies" | "build-dependencies");
    if p.len() == 1 && is_dep_kw(p[0]) {
        return CargoSectionKind::DepTable;
    }
    if p.len() == 2 && p[0] == "workspace" && p[1] == "dependencies" {
        return CargoSectionKind::DepTable;
    }
    if p.len() >= 2 && p[0] == "patch" {
        return if p.len() == 2 {
            CargoSectionKind::DepTable
        } else {
            CargoSectionKind::DepSubtable
        };
    }
    if p.len() >= 2 && (p[0] == "registries" || p[0] == "source") {
        return CargoSectionKind::RegistryOrSource;
    }
    if p.len() == 2 && is_dep_kw(p[0]) {
        return CargoSectionKind::DepSubtable;
    }
    if p.len() == 3 && p[0] == "workspace" && p[1] == "dependencies" {
        return CargoSectionKind::DepSubtable;
    }
    // target.<cfg>.dependencies[.crate]
    if p.first() == Some(&"target") {
        if let Some(pos) = p.iter().position(|seg| is_dep_kw(seg)) {
            return if pos + 1 == p.len() {
                CargoSectionKind::DepTable
            } else {
                CargoSectionKind::DepSubtable
            };
        }
    }
    CargoSectionKind::Other
}

#[derive(Default)]
struct PendingSubtable {
    git_line: Option<(usize, usize)>,
    has_valid_rev: bool,
    wildcard_line: Option<(usize, usize)>,
    has_local_or_ws: bool,
}

impl PendingSubtable {
    fn flush(&mut self, ctx: &mut EmitCtx<'_>, findings: &mut Vec<SastDiagnostic>) {
        if let Some((ln, col)) = self.git_line.take() {
            if !self.has_valid_rev {
                ctx.emit(findings, &RULE_UNPINNED_GIT_DEP, ln, col, None);
            }
        }
        if let Some((ln, col)) = self.wildcard_line.take() {
            if !self.has_local_or_ws {
                ctx.emit(findings, &RULE_WILDCARD_VERSION, ln, col, None);
            }
        }
        self.has_valid_rev = false;
        self.has_local_or_ws = false;
    }
}

/// Aggregates TOML dotted-key dependencies inside a table (e.g. `evil.git = "http://..."`,
/// `local.version = "*"` + `local.path = "../local"`) and flushes deterministically in insertion order.
#[derive(Default)]
struct PendingDottedDeps {
    order: Vec<String>,
    entries: HashMap<String, PendingSubtable>,
}

impl PendingDottedDeps {
    fn entry(&mut self, pkg: &str) -> &mut PendingSubtable {
        if !self.entries.contains_key(pkg) {
            self.order.push(pkg.to_string());
        }
        self.entries.entry(pkg.to_string()).or_default()
    }

    fn flush_all(&mut self, ctx: &mut EmitCtx<'_>, findings: &mut Vec<SastDiagnostic>) {
        for key in self.order.drain(..) {
            if let Some(mut sub) = self.entries.remove(&key) {
                sub.flush(ctx, findings);
            }
        }
        self.entries.clear();
    }
}

fn split_toml_key_value_outside_quotes(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '=' => return Some((&line[..idx], &line[idx + 1..])),
            _ => {}
        }
    }
    None
}

fn unquote_toml_string_scalar(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return Some(trimmed[1..trimmed.len() - 1].to_string());
    }
    None
}

fn scan_cargo_toml(content: &str, ctx: &mut EmitCtx<'_>, findings: &mut Vec<SastDiagnostic>) {
    let clear_re = cleartext_url_regex();
    let mut section = CargoSectionKind::Other;
    let mut sub = PendingSubtable::default();
    let mut dotted = PendingDottedDeps::default();

    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let code = strip_toml_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            sub.flush(ctx, findings);
            dotted.flush_all(ctx, findings);
            let inner = code.trim_start_matches('[').trim_end_matches(']');
            section = classify_cargo_section(inner);
            continue;
        }

        match section {
            CargoSectionKind::Other => {}
            CargoSectionKind::RegistryOrSource => {
                if let Some(m) = clear_re
                    .find_iter(code)
                    .find(|m| is_cleartext_non_loopback_url(m.as_str()))
                {
                    let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                        .encode_utf16()
                        .count()
                        + 1;
                    ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                }
            }
            CargoSectionKind::DepTable => {
                let Some((lhs_raw, rhs_raw)) = split_toml_key_value_outside_quotes(code) else {
                    continue;
                };
                let rhs = rhs_raw.trim();
                let lhs_parts = split_toml_header_parts(lhs_raw.trim());
                if lhs_parts.len() >= 2 {
                    // Aggregate TOML dotted-key dependencies (`evil.git = "..."`, `local.path = "..."`)
                    let pkg = &lhs_parts[0];
                    let field = lhs_parts[1].as_str();
                    let entry = dotted.entry(pkg);
                    match field {
                        "path" | "workspace" => {
                            entry.has_local_or_ws = true;
                        }
                        "version" => {
                            if unquote_toml_string_scalar(rhs).is_some_and(|v| v.trim() == "*") {
                                let col = raw_line
                                    .find('*')
                                    .map(|p| raw_line[..p].encode_utf16().count() + 1)
                                    .unwrap_or(1);
                                entry.wildcard_line = Some((line_no, col));
                            }
                        }
                        "git" => {
                            if let Some(git_url) = unquote_toml_string_scalar(rhs) {
                                let col = raw_line
                                    .find("git")
                                    .map(|p| raw_line[..p].encode_utf16().count() + 1)
                                    .unwrap_or(1);
                                if is_cleartext_non_loopback_url(&git_url) {
                                    ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                                }
                                entry.git_line = Some((line_no, col));
                            }
                        }
                        "rev" => {
                            if unquote_toml_string_scalar(rhs)
                                .is_some_and(|rev| is_full_hex_sha(&rev))
                            {
                                entry.has_valid_rev = true;
                            }
                        }
                        _ => {
                            if let Some(m) = clear_re
                                .find_iter(rhs)
                                .find(|m| is_cleartext_non_loopback_url(m.as_str()))
                            {
                                let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                                    .encode_utf16()
                                    .count()
                                    + 1;
                                ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                            }
                        }
                    }
                    continue;
                }
                // Simple wildcard string: `foo = "*"`
                if rhs == "\"*\"" || rhs == "'*'" {
                    let col = raw_line.find('*').map(|p| raw_line[..p].encode_utf16().count() + 1).unwrap_or(1);
                    ctx.emit(findings, &RULE_WILDCARD_VERSION, line_no, col, None);
                    continue;
                }
                // Inline table: `foo = { ... }`
                if rhs.starts_with('{') {
                    let has_path = toml_inline_has_key(rhs, "path");
                    let has_ws = toml_inline_has_key(rhs, "workspace");
                    if let Some((ver, _)) = extract_toml_string_field(rhs, "version") {
                        if ver.trim() == "*" && !has_path && !has_ws {
                            let col = raw_line
                                .find("version")
                                .map(|p| raw_line[..p].encode_utf16().count() + 1)
                                .unwrap_or(1);
                            ctx.emit(findings, &RULE_WILDCARD_VERSION, line_no, col, None);
                        }
                    }
                    if let Some((git_url, _)) = extract_toml_string_field(rhs, "git") {
                        let col = raw_line
                            .find("git")
                            .map(|p| raw_line[..p].encode_utf16().count() + 1)
                            .unwrap_or(1);
                        if is_cleartext_non_loopback_url(&git_url) {
                            ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                        }
                        let pinned = extract_toml_string_field(rhs, "rev")
                            .is_some_and(|(rev, _)| is_full_hex_sha(&rev));
                        if !pinned {
                            ctx.emit(findings, &RULE_UNPINNED_GIT_DEP, line_no, col, None);
                        }
                    } else if let Some(m) = clear_re
                        .find_iter(rhs)
                        .find(|m| is_cleartext_non_loopback_url(m.as_str()))
                    {
                        let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                            .encode_utf16()
                            .count()
                            + 1;
                        ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                    }
                }
            }
            CargoSectionKind::DepSubtable => {
                if toml_inline_has_key(code, "path") || toml_inline_has_key(code, "workspace") {
                    sub.has_local_or_ws = true;
                }
                if let Some((ver, pos)) = extract_toml_string_field(code, "version") {
                    if ver.trim() == "*" {
                        let col = raw_line[..raw_line.find(&code[pos..]).unwrap_or(0)]
                            .encode_utf16()
                            .count()
                            + 1;
                        sub.wildcard_line = Some((line_no, col));
                    }
                }
                if let Some((git_url, pos)) = extract_toml_string_field(code, "git") {
                    let col = raw_line[..raw_line.find(&code[pos..]).unwrap_or(0)]
                        .encode_utf16()
                        .count()
                        + 1;
                    if is_cleartext_non_loopback_url(&git_url) {
                        ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                    }
                    sub.git_line = Some((line_no, col));
                }
                if let Some((rev, _)) = extract_toml_string_field(code, "rev") {
                    if is_full_hex_sha(&rev) {
                        sub.has_valid_rev = true;
                    }
                }
            }
        }
    }
    sub.flush(ctx, findings);
    dotted.flush_all(ctx, findings);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PyprojectSectionKind {
    Other,
    ProjectTable,
    Pep621DepGroups,
    PoetryDepTable,
    PoetryDepSubtable,
    IndexOrSource,
}

fn classify_pyproject_section(header: &str) -> PyprojectSectionKind {
    let parts = split_toml_header_parts(header);
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    if p == ["project"] {
        return PyprojectSectionKind::ProjectTable;
    }
    if p == ["project", "optional-dependencies"] || p == ["dependency-groups"] {
        return PyprojectSectionKind::Pep621DepGroups;
    }
    if p == ["tool", "poetry", "source"]
        || p == ["tool", "uv", "index"]
        || p == ["tool", "pdm", "source"]
    {
        return PyprojectSectionKind::IndexOrSource;
    }
    if p == ["tool", "poetry", "dependencies"] || p == ["tool", "poetry", "dev-dependencies"] {
        return PyprojectSectionKind::PoetryDepTable;
    }
    if p.len() == 5 && p[0] == "tool" && p[1] == "poetry" && p[2] == "group" && p[4] == "dependencies" {
        return PyprojectSectionKind::PoetryDepTable;
    }
    if (p.len() >= 4
        && p[0] == "tool"
        && p[1] == "poetry"
        && (p[2] == "dependencies" || p[2] == "dev-dependencies"))
        || (p.len() >= 6
            && p[0] == "tool"
            && p[1] == "poetry"
            && p[2] == "group"
            && p[4] == "dependencies")
    {
        return PyprojectSectionKind::PoetryDepSubtable;
    }
    PyprojectSectionKind::Other
}

/// Counts quote-aware `[` and `]` outside TOML single/double-quoted strings so `[extra]` inside
/// quoted PEP 508 specifiers never corrupts multi-line array nesting depth.
pub(crate) fn update_toml_bracket_depth(text: &str, depth: &mut usize) -> bool {
    let mut saw_bracket = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in text.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' => {
                *depth += 1;
                saw_bracket = true;
            }
            ']' => {
                *depth = depth.saturating_sub(1);
                saw_bracket = true;
            }
            _ => {}
        }
    }
    saw_bracket
}

fn scan_pep621_dep_line(
    raw_line: &str,
    code: &str,
    line_no: usize,
    ctx: &mut EmitCtx<'_>,
    findings: &mut Vec<SastDiagnostic>,
) {
    let clear_re = cleartext_url_regex();
    let git_re = git_url_regex();
    let wild_re = pip_wildcard_regex();
    if let Some(m) = clear_re
        .find_iter(code)
        .find(|m| is_cleartext_non_loopback_url(m.as_str()))
    {
        let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
            .encode_utf16()
            .count()
            + 1;
        ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
    }
    if let Some(m) = git_re.find_iter(code).find(|m| is_pip_git_url_unpinned(m.as_str())) {
        let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
            .encode_utf16()
            .count()
            + 1;
        ctx.emit(findings, &RULE_UNPINNED_GIT_DEP, line_no, col, None);
    }
    for quoted in extract_all_toml_strings(code) {
        if wild_re.is_match(&quoted) {
            let col = raw_line
                .find(&quoted)
                .map(|p| raw_line[..p].encode_utf16().count() + 1)
                .unwrap_or(1);
            ctx.emit(findings, &RULE_WILDCARD_VERSION, line_no, col, None);
        }
    }
}

fn scan_pyproject_toml(content: &str, ctx: &mut EmitCtx<'_>, findings: &mut Vec<SastDiagnostic>) {
    let clear_re = cleartext_url_regex();
    let mut section = PyprojectSectionKind::Other;
    let mut in_project_deps = false;
    let mut project_deps_bracket_depth = 0usize;
    let mut sub = PendingSubtable::default();
    let mut dotted = PendingDottedDeps::default();

    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let code = strip_toml_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            sub.flush(ctx, findings);
            dotted.flush_all(ctx, findings);
            let inner = code.trim_start_matches('[').trim_end_matches(']');
            section = classify_pyproject_section(inner);
            in_project_deps = false;
            project_deps_bracket_depth = 0;
            continue;
        }

        match section {
            PyprojectSectionKind::Other => {}
            PyprojectSectionKind::IndexOrSource => {
                if let Some(m) = clear_re
                    .find_iter(code)
                    .find(|m| is_cleartext_non_loopback_url(m.as_str()))
                {
                    let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                        .encode_utf16()
                        .count()
                        + 1;
                    ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                }
            }
            PyprojectSectionKind::Pep621DepGroups => {
                scan_pep621_dep_line(raw_line, code, line_no, ctx, findings);
            }
            PyprojectSectionKind::ProjectTable => {
                // Inside [project], strictly track the `dependencies = [...]` array using quote-aware bracket depth
                if !in_project_deps {
                    if let Some((lhs, rhs)) = split_toml_key_value_outside_quotes(code) {
                        let key = lhs.trim().trim_matches(['"', '\'']);
                        if key.eq_ignore_ascii_case("dependencies") {
                            in_project_deps = true;
                            project_deps_bracket_depth = 0;
                            scan_pep621_dep_line(raw_line, rhs, line_no, ctx, findings);
                            let saw_b = update_toml_bracket_depth(rhs, &mut project_deps_bracket_depth);
                            if !saw_b || project_deps_bracket_depth == 0 {
                                in_project_deps = false;
                            }
                        }
                    }
                } else {
                    scan_pep621_dep_line(raw_line, code, line_no, ctx, findings);
                    update_toml_bracket_depth(code, &mut project_deps_bracket_depth);
                    if project_deps_bracket_depth == 0 {
                        in_project_deps = false;
                    }
                }
            }
            PyprojectSectionKind::PoetryDepTable => {
                let Some((lhs, rhs_raw)) = split_toml_key_value_outside_quotes(code) else {
                    continue;
                };
                let lhs_parts = split_toml_header_parts(lhs.trim());
                let Some(pkg) = lhs_parts.first().map(String::as_str) else {
                    continue;
                };
                let rhs = rhs_raw.trim();
                if lhs_parts.len() >= 2 {
                    if pkg.eq_ignore_ascii_case("python") {
                        continue;
                    }
                    // Aggregate Poetry dotted-key dependencies (`evil.git = "..."`, `local.path = "..."`)
                    let field = lhs_parts[1].as_str();
                    let entry = dotted.entry(pkg);
                    match field {
                        "path" => {
                            entry.has_local_or_ws = true;
                        }
                        "version" => {
                            if unquote_toml_string_scalar(rhs).is_some_and(|v| v.trim() == "*") {
                                let col = raw_line
                                    .find('*')
                                    .map(|p| raw_line[..p].encode_utf16().count() + 1)
                                    .unwrap_or(1);
                                entry.wildcard_line = Some((line_no, col));
                            }
                        }
                        "git" => {
                            if let Some(git_url) = unquote_toml_string_scalar(rhs) {
                                let col = raw_line
                                    .find("git")
                                    .map(|p| raw_line[..p].encode_utf16().count() + 1)
                                    .unwrap_or(1);
                                if is_cleartext_non_loopback_url(&git_url) {
                                    ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                                }
                                entry.git_line = Some((line_no, col));
                            }
                        }
                        "rev" => {
                            if unquote_toml_string_scalar(rhs)
                                .is_some_and(|rev| is_full_hex_sha(&rev))
                            {
                                entry.has_valid_rev = true;
                            }
                        }
                        _ => {
                            if let Some(m) = clear_re
                                .find_iter(rhs)
                                .find(|m| is_cleartext_non_loopback_url(m.as_str()))
                            {
                                let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                                    .encode_utf16()
                                    .count()
                                    + 1;
                                ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                            }
                        }
                    }
                    continue;
                }
                if (rhs == "\"*\"" || rhs == "'*'") && !pkg.eq_ignore_ascii_case("python") {
                    let col = raw_line.find('*').map(|p| raw_line[..p].encode_utf16().count() + 1).unwrap_or(1);
                    ctx.emit(findings, &RULE_WILDCARD_VERSION, line_no, col, None);
                    continue;
                }
                if rhs.starts_with('{') {
                    let has_path = toml_inline_has_key(rhs, "path");
                    if let Some((ver, _)) = extract_toml_string_field(rhs, "version") {
                        if ver.trim() == "*" && !has_path && !pkg.eq_ignore_ascii_case("python") {
                            let col = raw_line
                                .find("version")
                                .map(|p| raw_line[..p].encode_utf16().count() + 1)
                                .unwrap_or(1);
                            ctx.emit(findings, &RULE_WILDCARD_VERSION, line_no, col, None);
                        }
                    }
                    if let Some((git_url, _)) = extract_toml_string_field(rhs, "git") {
                        let col = raw_line
                            .find("git")
                            .map(|p| raw_line[..p].encode_utf16().count() + 1)
                            .unwrap_or(1);
                        if is_cleartext_non_loopback_url(&git_url) {
                            ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                        }
                        let pinned = extract_toml_string_field(rhs, "rev")
                            .is_some_and(|(rev, _)| is_full_hex_sha(&rev));
                        if !pinned {
                            ctx.emit(findings, &RULE_UNPINNED_GIT_DEP, line_no, col, None);
                        }
                    } else if let Some(m) = clear_re
                        .find_iter(rhs)
                        .find(|m| is_cleartext_non_loopback_url(m.as_str()))
                    {
                        let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                            .encode_utf16()
                            .count()
                            + 1;
                        ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                    }
                }
            }
            PyprojectSectionKind::PoetryDepSubtable => {
                if toml_inline_has_key(code, "path") {
                    sub.has_local_or_ws = true;
                }
                if let Some((ver, pos)) = extract_toml_string_field(code, "version") {
                    if ver.trim() == "*" {
                        let col = raw_line[..raw_line.find(&code[pos..]).unwrap_or(0)]
                            .encode_utf16()
                            .count()
                            + 1;
                        sub.wildcard_line = Some((line_no, col));
                    }
                }
                if let Some((git_url, pos)) = extract_toml_string_field(code, "git") {
                    let col = raw_line[..raw_line.find(&code[pos..]).unwrap_or(0)]
                        .encode_utf16()
                        .count()
                        + 1;
                    if is_cleartext_non_loopback_url(&git_url) {
                        ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
                    }
                    sub.git_line = Some((line_no, col));
                }
                if let Some((rev, _)) = extract_toml_string_field(code, "rev") {
                    if is_full_hex_sha(&rev) {
                        sub.has_valid_rev = true;
                    }
                }
            }
        }
    }
    sub.flush(ctx, findings);
    dotted.flush_all(ctx, findings);
}

pub(crate) fn extract_all_toml_strings(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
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
                        out.push(line[start..j].to_string());
                        break;
                    }
                } else if bytes[j] == b'\'' {
                    out.push(line[start..j].to_string());
                    break;
                }
                j += 1;
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// Strips a whitespace-preceded inline comment (`#`, or also `;` when `allow_semicolon` is true)
/// while preserving URL fragments like `#egg=...` that have no preceding whitespace.
pub(crate) fn strip_whitespace_inline_comment(line: &str, allow_semicolon: bool) -> &str {
    let bytes = line.as_bytes();
    for i in 1..bytes.len() {
        let is_comment_char = bytes[i] == b'#' || (allow_semicolon && bytes[i] == b';');
        if is_comment_char && bytes[i - 1].is_ascii_whitespace() {
            return line[..i].trim_end();
        }
    }
    line
}

fn scan_requirements_txt(content: &str, ctx: &mut EmitCtx<'_>, findings: &mut Vec<SastDiagnostic>) {
    let clear_re = cleartext_url_regex();
    let git_re = git_url_regex();
    let wild_re = pip_wildcard_regex();

    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Strip trailing inline comment preceded by space or tab while preserving `#egg=` fragments
        let code = strip_whitespace_inline_comment(trimmed, false);
        if let Some(m) = clear_re
            .find_iter(code)
            .find(|m| is_cleartext_non_loopback_url(m.as_str()))
        {
            let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                .encode_utf16()
                .count()
                + 1;
            ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
        }
        if let Some(m) = git_re.find_iter(code).find(|m| is_pip_git_url_unpinned(m.as_str())) {
            let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                .encode_utf16()
                .count()
                + 1;
            ctx.emit(findings, &RULE_UNPINNED_GIT_DEP, line_no, col, None);
        }
        if !code.starts_with('-') && wild_re.is_match(code) {
            let col = raw_line
                .find(|c: char| !c.is_whitespace())
                .map(|p| raw_line[..p].encode_utf16().count() + 1)
                .unwrap_or(1);
            ctx.emit(findings, &RULE_WILDCARD_VERSION, line_no, col, None);
        }
    }
}

pub(crate) fn strip_go_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_raw = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_raw {
            if b == b'`' {
                in_raw = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
        } else if b == b'`' {
            in_raw = true;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            // Do not treat `://` URL scheme delimiters as `//` comments
            if i == 0 || bytes[i - 1] != b':' {
                return &line[..i];
            }
        }
        i += 1;
    }
    line
}

fn scan_go_mod(content: &str, ctx: &mut EmitCtx<'_>, findings: &mut Vec<SastDiagnostic>) {
    let clear_re = cleartext_url_regex();
    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let code = strip_go_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if let Some(m) = clear_re
            .find_iter(code)
            .find(|m| is_cleartext_non_loopback_url(m.as_str()))
        {
            let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                .encode_utf16()
                .count()
                + 1;
            ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
        }
    }
}

fn scan_registry_config(content: &str, ctx: &mut EmitCtx<'_>, findings: &mut Vec<SastDiagnostic>) {
    let clear_re = cleartext_url_regex();
    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((lhs_raw, rhs_raw)) = trimmed.split_once('=') else {
            continue;
        };
        let lhs = lhs_raw.trim().to_ascii_lowercase();
        let is_source_key = lhs.contains("registry")
            || lhs == "index-url"
            || lhs == "extra-index-url"
            || lhs == "index_url"
            || lhs == "extra_index_url"
            || lhs == "find-links"
            || lhs == "find_links"
            || lhs == "disturl";
        if !is_source_key {
            continue;
        }
        let rhs = strip_whitespace_inline_comment(rhs_raw.trim(), true);
        if let Some(m) = clear_re
            .find_iter(rhs)
            .find(|m| is_cleartext_non_loopback_url(m.as_str()))
        {
            let col = raw_line[..raw_line.find(m.as_str()).unwrap_or(0)]
                .encode_utf16()
                .count()
                + 1;
            ctx.emit(findings, &RULE_CLEARTEXT_SOURCE, line_no, col, None);
        }
    }
}

/// Runs structural defensive supply-chain & manifest hygiene rules (`SEC-034`..`SEC-037`)
/// over package manifests (`package.json`, `Cargo.toml`, `pyproject.toml`, `requirements*.txt`,
/// `go.mod`, `.npmrc`, `pip.conf`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_manifest_supply_chain(
    display_path: &str,
    relative: &str,
    content: &str,
    local_npm_packages: &HashSet<String>,
    ignore_rules: &[IgnoreRule],
    min_rank: u8,
    max_findings: usize,
    findings: &mut Vec<SastDiagnostic>,
) {
    if findings.len() >= max_findings {
        return;
    }
    let Some(kind) = classify_manifest(relative) else {
        return;
    };
    let mut ctx = EmitCtx::new(display_path, relative, content, ignore_rules, min_rank, max_findings);
    match kind {
        ManifestKind::PackageJson => scan_package_json(content, local_npm_packages, &mut ctx, findings),
        ManifestKind::CargoToml => scan_cargo_toml(content, &mut ctx, findings),
        ManifestKind::PyprojectToml => scan_pyproject_toml(content, &mut ctx, findings),
        ManifestKind::RequirementsTxt => scan_requirements_txt(content, &mut ctx, findings),
        ManifestKind::GoMod => scan_go_mod(content, &mut ctx, findings),
        ManifestKind::RegistryConfig => scan_registry_config(content, &mut ctx, findings),
    }
}
