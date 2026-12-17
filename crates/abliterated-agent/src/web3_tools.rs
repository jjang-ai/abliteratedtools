// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::tools::{
    enforce_http_rate_limit, resolve_confined_workspace_path, wrap_quarantine, EnabledTools,
    ToolExecutionExtras, ToolExecutionResult,
};
use abliterated_platform::{resolve_in_path, safe_truncate_prefix};
use abliterated_security::repeater::{send_repeater_request_with_pool, RepeaterRequest};
use abliterated_security::scope::{evaluate_scope, ScopeRule};
use ignore::WalkBuilder;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

const MAX_SCAN_FILES: usize = 3_500;
const MAX_SOURCE_FILE_BYTES: u64 = 1_536 * 1024;

pub fn push_web3_tool_definitions(
    defs: &mut Vec<Value>,
    enabled: &EnabledTools,
    read_only_only: bool,
) {
    if enabled.scanners {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_detect_stack",
                "description": "Auto-detect blockchain ecosystems (EVM/Solidity/Vyper/Foundry/Hardhat, Solana/Anchor/Pinocchio/sBPF/zero-copy accounts, Move, Cairo, CosmWasm), formal verification harnesses (Kani, Lean 4, Proptest, Foundry Invariants), economic protocol subsystems (cross-margin/liquidations, vaults, AMMs, oracles, bridges), and locally installed verification CLIs.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Optional workspace-relative subdirectory to inspect" }
                    }
                }
            }
        }));

        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_security_scan",
                "description": "Run a multi-chain smart-contract, zero-copy account, fixed-point precision, and DeFi economic risk-invariant static security scan across Solidity, Vyper, Rust (Solana/CosmWasm), Move, and Cairo files.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Optional workspace-relative directory or file to scan" },
                        "family": { "type": "string", "description": "Filter rule family: all | svm | evm | economic (default all)" },
                        "include_tests": { "type": "boolean", "description": "Include test files and fuzz harnesses (default false)" },
                        "limit": { "type": "integer", "description": "Max findings to return (default 80, max 200)" }
                    }
                }
            }
        }));

        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_invariant_scaffold",
                "description": "Generate a tailored stateful invariant fuzzing or formal verification harness template (`foundry-invariant`, `rust-proptest`, or `kani-proof`) for a smart contract or financial risk-engine module.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "framework": { "type": "string", "description": "foundry-invariant | rust-proptest | kani-proof" },
                        "target_path": { "type": "string", "description": "Optional workspace-relative contract or Rust module path to inspect for struct/function names" },
                        "protocol_kind": { "type": "string", "description": "margin-engine | vault | amm | lending | generic (default generic)" }
                    },
                    "required": ["framework"]
                }
            }
        }));
    }

    if enabled.scanners || enabled.http_workbench {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_crypto_toolkit",
                "description": "Deterministic Web3 crypto/ABI/math toolkit: Keccak-256, 4-byte EVM selectors, calldata/revert decoding, 8-byte Anchor discriminators, Base58<->hex, and 256-bit floor/ceil mul_div.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "operation": {
                            "type": "string",
                            "enum": ["keccak256", "evm_selector", "decode_calldata", "anchor_discriminator", "base58_hex", "fixed_point_math"]
                        },
                        "input": { "type": "string", "description": "Signature, 0x hex, Base58, or Anchor global:/account:/error code" },
                        "a": { "type": "string", "description": "fixed_point_math unsigned integer A" },
                        "b": { "type": "string", "description": "fixed_point_math unsigned integer B" },
                        "denominator": { "type": "string", "description": "fixed_point_math denominator or preset (wad|ray|bps|lamports|usdc|q64)" }
                    },
                    "required": ["operation"]
                }
            }
        }));
    }

    if enabled.http_workbench && !read_only_only {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_rpc_call",
                "description": "RoE-scope-brokered JSON-RPC 2.0 call to local fork (anvil :8545 / solana-test-validator :8899) or authorized EVM/Solana RPC, with automatic EVM revert decoding.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "rpc_url": { "type": "string" },
                        "method": { "type": "string" },
                        "params": { "type": "array", "items": {} },
                        "use_proxy_pool": { "type": "boolean", "description": "Default true; auto-bypasses remote proxies for localhost" },
                        "insecure_tls": { "type": "boolean", "description": "Allow self-signed / lab TLS certificates (default false)" }
                    },
                    "required": ["rpc_url", "method"]
                }
            }
        }));
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_web3_tool(
    name: &str,
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    scope_rules: &[ScopeRule],
    quarantine_target_data: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> Option<ToolExecutionResult> {
    match name {
        "web3_detect_stack" => Some(
            exec_web3_detect_stack(args, workspace_root, quarantine_target_data, started).await,
        ),
        "web3_security_scan" => Some(
            exec_web3_security_scan(args, workspace_root, thread_id, quarantine_target_data, started).await,
        ),
        "web3_crypto_toolkit" => Some(
            exec_web3_crypto_toolkit(args, workspace_root, quarantine_target_data, started).await,
        ),
        "web3_invariant_scaffold" => Some(
            exec_web3_invariant_scaffold(args, workspace_root, quarantine_target_data, started)
                .await,
        ),
        "web3_rpc_call" => Some(
            exec_web3_rpc_call(
                args,
                workspace_root,
                thread_id,
                scope_rules,
                quarantine_target_data,
                extras,
                started,
            )
            .await,
        ),
        _ => None,
    }
}

fn ok_result(
    scope_status: &str,
    summary: String,
    output: String,
    started: Instant,
) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: true,
        blocked: false,
        scope_status: scope_status.into(),
        summary,
        output,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

fn err_result(msg: String, started: Instant) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: false,
        blocked: false,
        scope_status: "local".into(),
        summary: msg.clone(),
        output: msg,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

fn blocked_result(scope_status: &str, msg: String, started: Instant) -> ToolExecutionResult {
    ToolExecutionResult {
        ok: false,
        blocked: true,
        scope_status: scope_status.into(),
        summary: msg.clone(),
        output: msg,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | "dist"
            | "build"
            | "out"
            | "cache"
            | "artifacts"
            | ".next"
            | ".anchor"
            | "ledger"
            | "test-ledger"
    )
}

fn read_bounded_regular_source_file(path: &Path) -> Option<String> {
    use std::io::Read;
    let pre_meta = fs::symlink_metadata(path).ok()?;
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() || pre_meta.len() > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_SOURCE_FILE_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn collect_confined_files(root_dir: &Path, max_files: usize) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    match fs::symlink_metadata(root_dir) {
        Ok(meta) if meta.file_type().is_symlink() => return files,
        Ok(meta) if meta.is_file() => {
            files.push(root_dir.to_path_buf());
            return files;
        }
        Ok(_) => {}
        Err(_) => return files,
    }
    let walker = WalkBuilder::new(root_dir)
        .hidden(false)
        .follow_links(false)
        .max_depth(Some(10))
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_symlink()) {
                return false;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                if let Some(name) = entry.file_name().to_str() {
                    return !should_skip_dir(name);
                }
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        if files.len() >= max_files {
            break;
        }
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            files.push(entry.into_path());
        }
    }
    files
}

fn rel_display(path: &Path, ws_root: &Path) -> String {
    path.strip_prefix(ws_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

// ============================================================================
// 1. web3_detect_stack
// ============================================================================

async fn exec_web3_detect_stack(
    args: &Value,
    workspace_root: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let rel_sub = args.get("path").and_then(Value::as_str).unwrap_or("").trim();
    let target_dir = match resolve_confined_workspace_path(workspace_root, rel_sub) {
        Ok(p) => p,
        Err(reason) => return blocked_result("local", reason, started),
    };
    let ws_root_confined = match resolve_confined_workspace_path(workspace_root, "") {
        Ok(p) => p,
        Err(reason) => return blocked_result("local", reason, started),
    };

    let report_res = tokio::task::spawn_blocking(move || {
        let root_path = Path::new(&target_dir);
        let ws_path = Path::new(&ws_root_confined);
        let files = collect_confined_files(root_path, MAX_SCAN_FILES);

        let mut ecosystems = BTreeSet::new();
        let mut frameworks = BTreeSet::new();
        let mut verification_suites = BTreeSet::new();
        let mut subsystems = BTreeSet::new();
        let mut key_manifests = Vec::new();
        let mut contract_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

        for file in &files {
            let file_name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let ext = file.extension().and_then(|s| s.to_str()).unwrap_or("");
            let rel = rel_display(file, ws_path);

            match file_name {
                "foundry.toml" => {
                    ecosystems.insert("EVM");
                    frameworks.insert("Foundry");
                    key_manifests.push(rel.clone());
                }
                "Anchor.toml" => {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Anchor");
                    key_manifests.push(rel.clone());
                }
                "Move.toml" => {
                    ecosystems.insert("Move (Sui / Aptos)");
                    frameworks.insert("Move Package");
                    key_manifests.push(rel.clone());
                }
                "Scarb.toml" => {
                    ecosystems.insert("Starknet / Cairo");
                    frameworks.insert("Scarb");
                    key_manifests.push(rel.clone());
                }
                "lakefile.lean" | "lean-toolchain" => {
                    verification_suites.insert("Lean 4 Formal Proofs");
                    key_manifests.push(rel.clone());
                }
                "echidna.yaml" | "echidna.config.yml" => {
                    verification_suites.insert("Echidna Property Fuzzer");
                    key_manifests.push(rel.clone());
                }
                "medusa.json" => {
                    verification_suites.insert("Medusa Stateful Fuzzer");
                    key_manifests.push(rel.clone());
                }
                "slither.config.json" => {
                    verification_suites.insert("Slither Static Analyzer");
                    key_manifests.push(rel.clone());
                }
                _ if file_name.starts_with("hardhat.config.") => {
                    ecosystems.insert("EVM");
                    frameworks.insert("Hardhat");
                    key_manifests.push(rel.clone());
                }
                _ => {}
            }

            match ext {
                "sol" => {
                    ecosystems.insert("EVM");
                    *contract_counts.entry("Solidity (.sol)").or_default() += 1;
                    if file_name.ends_with(".t.sol") {
                        verification_suites.insert("Foundry Forge Tests (.t.sol)");
                    }
                }
                "vy" => {
                    ecosystems.insert("EVM");
                    *contract_counts.entry("Vyper (.vy)").or_default() += 1;
                }
                "move" => {
                    ecosystems.insert("Move (Sui / Aptos)");
                    *contract_counts.entry("Move (.move)").or_default() += 1;
                }
                "cairo" => {
                    ecosystems.insert("Starknet / Cairo");
                    *contract_counts.entry("Cairo (.cairo)").or_default() += 1;
                }
                "lean" => {
                    verification_suites.insert("Lean 4 Formal Proofs");
                    *contract_counts.entry("Lean 4 (.lean)").or_default() += 1;
                }
                "rs" => {
                    *contract_counts.entry("Rust (.rs)").or_default() += 1;
                }
                _ => {}
            }

            if !matches!(ext, "sol" | "vy" | "rs" | "move" | "cairo" | "toml") {
                continue;
            }
            let Some(content) = read_bounded_regular_source_file(file) else {
                continue;
            };
            let lower = content.to_ascii_lowercase();

            if file_name == "Cargo.toml" {
                if lower.contains("anchor-lang") {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Anchor (anchor-lang)");
                    key_manifests.push(rel.clone());
                }
                if lower.contains("solana-program") {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Native Solana Program");
                    key_manifests.push(rel.clone());
                }
                if lower.contains("pinocchio") {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Pinocchio Zero-Copy sBPF");
                    key_manifests.push(rel.clone());
                }
                if lower.contains("spl-token-2022") {
                    frameworks.insert("SPL Token-2022 Extensions");
                }
                if lower.contains("bytemuck") {
                    frameworks.insert("Bytemuck Zero-Copy Account Views");
                }
                if lower.contains("cosmwasm-std") {
                    ecosystems.insert("Cosmos / CosmWasm");
                    frameworks.insert("CosmWasm");
                    key_manifests.push(rel.clone());
                }
                if lower.contains("proptest") {
                    verification_suites.insert("Rust Proptest Stateful Fuzzing");
                }
            }

            if content.contains("#[kani::proof]") || content.contains("#[cfg(kani)]") {
                verification_suites.insert("Kani Rust Symbolic Model Checker");
            }
            if content.contains("function invariant_") || content.contains("StdInvariant") {
                verification_suites.insert("Foundry Stateful Invariant Suite");
            }
            if content.contains("check_") && content.contains("halmos") {
                verification_suites.insert("Halmos Symbolic EVM Execution");
            }

            // Protocol economic subsystem heuristics
            if matches!(ext, "sol" | "vy" | "rs" | "move" | "cairo") {
                if (lower.contains("maintenance_margin") || lower.contains("maintenancemargin"))
                    || (lower.contains("liquidat") && lower.contains("margin"))
                    || (lower.contains("funding_rate") || lower.contains("fundingrate"))
                {
                    subsystems.insert("Cross-Margin / Perpetuals / Liquidation Risk Engine");
                }
                if lower.contains("converttoshares")
                    || lower.contains("convert_to_shares")
                    || lower.contains("erc4626")
                    || (lower.contains("totalassets") && lower.contains("totalsupply"))
                {
                    subsystems.insert("Share Vault / ERC-4626 Accounting");
                }
                if (lower.contains("borrow") && lower.contains("collateral"))
                    || lower.contains("health_factor")
                    || lower.contains("healthfactor")
                    || lower.contains("flashloan")
                {
                    subsystems.insert("Lending / Collateralized Debt & Flash Loans");
                }
                if (lower.contains("getreserves") || lower.contains("sqrtpricex96") || lower.contains("swap("))
                    && lower.contains("liquidity")
                {
                    subsystems.insert("AMM / Liquidity Pool & Swap Router");
                }
                if lower.contains("latestrounddata")
                    || lower.contains("pyth")
                    || lower.contains("switchboard")
                    || lower.contains("publish_time")
                {
                    subsystems.insert("Price Oracles & Feed Adapters");
                }
                if lower.contains("merkleproof")
                    || lower.contains("lzreceive")
                    || lower.contains("ccipreceive")
                    || lower.contains("wormhole")
                {
                    subsystems.insert("Cross-Chain Bridge / Message Verification");
                }
                if lower.contains("delegatecall")
                    || lower.contains("uupsupgradeable")
                    || lower.contains("_disableinitializers")
                {
                    subsystems.insert("Upgradeable Proxy / Delegatecall Architecture");
                }
            }
        }

        key_manifests.sort();
        key_manifests.dedup();
        key_manifests.truncate(24);

        let cli_candidates = [
            "forge",
            "cast",
            "anvil",
            "chisel",
            "slither",
            "aderyn",
            "echidna",
            "medusa",
            "halmos",
            "solana",
            "solana-test-validator",
            "anchor",
            "cargo-build-sbf",
            "cargo-kani",
            "lean",
            "lake",
            "sui",
            "aptos",
            "scarb",
        ];
        let mut installed_clis = Vec::new();
        for bin in cli_candidates {
            if resolve_in_path(bin).is_some() {
                installed_clis.push(bin);
            }
        }

        let mut lines = Vec::new();
        lines.push(format!(
            "Scanned {} workspace files for blockchain & verification stacks.",
            files.len()
        ));
        lines.push(format!(
            "Ecosystems: {}",
            if ecosystems.is_empty() {
                "None detected (general software workspace)".to_string()
            } else {
                ecosystems.iter().copied().collect::<Vec<_>>().join(", ")
            }
        ));
        if !frameworks.is_empty() {
            lines.push(format!(
                "Frameworks & Account Models: {}",
                frameworks.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
        if !subsystems.is_empty() {
            lines.push(format!(
                "Detected Economic / Protocol Subsystems: {}",
                subsystems.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
        if !verification_suites.is_empty() {
            lines.push(format!(
                "Formal Verification & Property Harnesses in Repo: {}",
                verification_suites.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
        if !contract_counts.is_empty() {
            let counts_str = contract_counts
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("Source Counts: {counts_str}"));
        }
        if !key_manifests.is_empty() {
            lines.push(format!("Key Manifests: {}", key_manifests.join(", ")));
        }
        lines.push(format!(
            "Installed Local Verification CLIs: {}",
            if installed_clis.is_empty() {
                "none detected in PATH (use built-in web3_security_scan, web3_crypto_toolkit, and cargo test)".to_string()
            } else {
                installed_clis.join(", ")
            }
        ));

        (ecosystems.len(), subsystems.len(), lines.join("\n"))
    })
    .await;

    match report_res {
        Ok((eco_count, sub_count, body)) => ok_result(
            "local",
            format!("Detected {eco_count} chain ecosystem(s) and {sub_count} protocol subsystem(s)"),
            wrap_quarantine("web3_detect_stack", &body, quarantine_target_data),
            started,
        ),
        Err(e) => err_result(format!("web3_detect_stack worker failed: {e}"), started),
    }
}

// ============================================================================
// 2. web3_security_scan
// ============================================================================

struct Web3Rule {
    id: &'static str,
    family: &'static str, // "svm" | "evm" | "economic"
    severity: &'static str,
    cwe: &'static str,
    exts: &'static [&'static str],
    title: &'static str,
    guidance: &'static str,
    regex: Regex,
}

type Web3RuleSpec = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
    &'static str,
    &'static str,
);

fn compiled_web3_rules() -> &'static Vec<Web3Rule> {
    static RULES: OnceLock<Vec<Web3Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[Web3RuleSpec] = &[
            (
                "WEB3-SVM-001",
                "svm",
                "HIGH",
                "CWE-862",
                &["rs"],
                "Raw Solana AccountInfo access — verify is_signer & program owner checks",
                "Ensure every privileged or mutable AccountInfo explicitly asserts `is_signer`, `owner == program_id`, and expected account key/discriminator.",
                r"\bnext_account_info\s*\(|\bAccountInfo\b.*try_borrow_mut_data\s*\(",
            ),
            (
                "WEB3-SVM-002",
                "svm",
                "CRITICAL",
                "CWE-284",
                &["rs"],
                "Solana Cross-Program Invocation (invoke / invoke_signed) — verify target program ID",
                "Pin or validate the invoked target program key against the canonical program ID to prevent arbitrary CPI privilege escalation.",
                r"\b(?:invoke|invoke_signed|invoke_unchecked|invoke_signed_unchecked)\s*\(",
            ),
            (
                "WEB3-SVM-003",
                "svm",
                "HIGH",
                "CWE-345",
                &["rs"],
                "Pubkey::create_program_address — enforce canonical bump seed",
                "Ensure bump seed is pinned to the single canonical bump stored on initialization (`find_program_address`) so attacker-chosen non-canonical bumps cannot spoof PDAs.",
                r"Pubkey::create_program_address\s*\(",
            ),
            (
                "WEB3-SVM-004",
                "svm",
                "HIGH",
                "CWE-704",
                &["rs"],
                "Zero-copy byte cast / pointer reinterpretation / unzeroed realloc",
                "Verify account discriminator, alignment, exact byte length, and `realloc(..., true)` zero-initialization so look-alike accounts or stale trailing bytes cannot corrupt slab/state views.",
                r"bytemuck::(?:from_bytes|from_bytes_mut|try_from_bytes|try_from_bytes_mut|cast_slice|cast_slice_mut)\b|std::mem::transmute\b|\.realloc\s*\([^,]+,\s*false\s*\)",
            ),
            (
                "WEB3-SVM-005",
                "svm",
                "HIGH",
                "CWE-672",
                &["rs"],
                "Manual lamport drain on account close — verify data zeroing & closed discriminator",
                "Zero account data, write a closed discriminator, and reassign owner to System Program in the same instruction to block same-transaction account revival.",
                r"try_borrow_mut_lamports\s*\(\s*\)\s*\?\s*=\s*0",
            ),
            (
                "WEB3-SVM-006",
                "svm",
                "MEDIUM",
                "CWE-682",
                &["rs"],
                "SPL Token transfer — check Token-2022 transfer-fee / hook accounting",
                "If supporting SPL Token-2022 mints, measure actual post-transfer vault balance delta rather than crediting raw instruction `amount`.",
                r"spl_token(?:_2022)?::instruction::transfer(?:_checked)?\s*\(",
            ),
            (
                "WEB3-ECON-001",
                "economic",
                "HIGH",
                "CWE-197",
                &["rs", "sol", "vy", "cairo"],
                "Narrowing integer cast on financial / margin / PnL / timestamp value",
                "Audit narrowing casts (`as u64`, `as i64`, `as u32`, `uint128(...)`, `uint96(...)`, `int128(...)`, `convert(..., uint64)`, `.try_into()`) for silent upper-bit truncation or sign wrap when notional or PnL exceeds target type bounds; prefer `try_into()` / `SafeCast`.",
                r"(?:amount|balance|collateral|margin|notional|pnl|debt|price|fee|shares|supply|liquidity|funding|timestamp)[A-Za-z0-9_]*\s*(?:\)|\])?\s+as\s+(?:u64|i64|u32|i32|u16|usize)\b|\b(?:uint128|uint96|uint64|uint32|int128|int64)\s*\(\s*[A-Za-z0-9_]*(?:amount|balance|collateral|margin|notional|pnl|debt|price|shares|supply|liquidity)",
            ),
            (
                "WEB3-ECON-002",
                "economic",
                "HIGH",
                "CWE-682",
                &["rs", "sol", "vy", "move", "cairo"],
                "Division-before-multiplication or rounding-direction hazard",
                "Perform wide multiplication before division (`mulDiv`) and verify rounding favors the protocol (round shares/collateral DOWN on mint/claim, round required margin/debt UP on borrow/burn/liquidation).",
                r"\.checked_div\s*\([^)]+\)\s*\?\s*\.checked_mul\s*\(|\b(?:amount|shares|collateral|margin|price|notional|debt|fee)[A-Za-z0-9_]*\s*/\s*[A-Za-z0-9_]+\s*\*\s*[A-Za-z0-9_]+",
            ),
            (
                "WEB3-ECON-003",
                "economic",
                "MEDIUM",
                "CWE-841",
                &["rs", "sol", "vy", "move", "cairo"],
                "Funding / interest / crank index settlement — verify pre-mutation settlement order",
                "Confirm pending global/user funding, utilization fees, or interest accumulators are settled BEFORE mutating position size, free collateral, or margin buffers.",
                r"\b(?:funding_rate|cumulative_funding|funding_index|accrue_interest|accrueInterest|settle_funding|update_funding)\b",
            ),
            (
                "WEB3-ECON-004",
                "economic",
                "HIGH",
                "CWE-345",
                &["rs", "sol", "vy", "move", "cairo"],
                "Oracle or spot pool price read — verify staleness, confidence interval & manipulation resistance",
                "Enforce max staleness (`publish_time` / `updatedAt`), positive price, confidence-interval ratio (`conf / price`), L2 sequencer health, and never use spot AMM `getReserves()`/`slot0()` as an unguarded collateral oracle.",
                r"\b(?:latestRoundData|get_price_unchecked|get_price_no_older_than|getReserves|slot0)\s*\(",
            ),
            (
                "WEB3-ECON-005",
                "economic",
                "MEDIUM",
                "CWE-682",
                &["rs", "sol", "vy", "move", "cairo"],
                "Liquidation / maintenance-margin / bad-debt transition gate",
                "Verify partial liquidation cannot leave unliquidatable dust, self-liquidation cannot extract net insurance profit, and underwater bad debt is isolated or socialized without underflowing insurance buffers.",
                r"\b(?:maintenance_margin|maintenanceMargin|liquidate|liquidate_position|health_factor|healthFactor|bad_debt|insurance_fund)\b",
            ),
            (
                "WEB3-EVM-001",
                "evm",
                "HIGH",
                "CWE-841",
                &["sol"],
                "External EVM value/call — verify CEI order and read-only reentrancy guards",
                "Update all internal accounting before `.call{...}` / external token hooks, and protect cross-contract view share-price getters against read-only reentrancy.",
                r"\.call\s*\{|\.(?:send|transfer)\s*\(",
            ),
            (
                "WEB3-EVM-002",
                "evm",
                "CRITICAL",
                "CWE-829",
                &["sol"],
                "Delegatecall or proxy initializer surface",
                "Restrict `delegatecall` targets to trusted immutable/admin slots and ensure `initialize` carries `initializer` plus `_disableInitializers()` in the implementation constructor.",
                r"\.delegatecall\s*\(|\bfunction\s+initialize\s*\(",
            ),
            (
                "WEB3-EVM-003",
                "evm",
                "HIGH",
                "CWE-347",
                &["sol"],
                "ECDSA / ecrecover signature verification — check zero-address, nonce, chainid & malleability",
                "Reject `ecrecover(...) == address(0)`, restrict `s` to lower half-order (`OpenZeppelin ECDSA`), and bind `block.chainid`, contract address, `nonce`, and `deadline` inside the signed EIP-712 digest.",
                r"\becrecover\s*\(",
            ),
            (
                "WEB3-EVM-004",
                "evm",
                "MEDIUM",
                "CWE-287",
                &["sol"],
                "tx.origin authentication or hardcoded zero slippage min-out",
                "Never authorize with `tx.origin`, and never hardcode `amountOutMin: 0` / `minAmountOut = 0` on AMM swaps (exposes funds to MEV sandwich extraction).",
                r"\btx\.origin\b|\b(?:amountOutMin|minAmountOut)\s*[:=]\s*0\b",
            ),
            (
                "WEB3-EVM-005",
                "evm",
                "MEDIUM",
                "CWE-190",
                &["sol"],
                "Solidity `unchecked` block — audit for underflow/overflow on accounting state",
                "Confirm pre-conditions mathematically guarantee overflow/underflow impossibility for every state variable modified inside `unchecked { ... }`.",
                r"\bunchecked\s*\{",
            ),
            (
                "WEB3-VYPER-001",
                "evm",
                "HIGH",
                "CWE-841",
                &["vy"],
                "Vyper `raw_call` / `send` external interaction — verify CEI, `is_delegate_call`, and `@nonreentrant`",
                "Audit `raw_call(...)` return-value handling, `revert_on_failure=True`, `is_delegate_call`, and ensure `@nonreentrant` protects all state-mutating paths.",
                r"\b(?:raw_call|send)\s*\(",
            ),
            (
                "WEB3-VYPER-002",
                "evm",
                "MEDIUM",
                "CWE-190",
                &["vy"],
                "Vyper `unsafe_add`/`unsafe_sub`/`unsafe_mul`/`unsafe_div` or `tx.origin` auth",
                "Verify mathematical bounds on every `unsafe_*` arithmetic helper and never use `tx.origin` for authorization.",
                r"\bunsafe_(?:add|sub|mul|div)\s*\(|\btx\.origin\b",
            ),
            (
                "WEB3-CAIRO-001",
                "evm",
                "CRITICAL",
                "CWE-829",
                &["cairo"],
                "Cairo / Starknet `replace_class_syscall` or `library_call_syscall` upgrade/delegate surface",
                "Ensure `replace_class_syscall` is strictly owner/timelock-gated and `library_call_syscall` class hashes are pinned to audited immutable values.",
                r"\b(?:replace_class_syscall|library_call_syscall|call_contract_syscall)\s*\(",
            ),
            (
                "WEB3-CAIRO-002",
                "evm",
                "HIGH",
                "CWE-862",
                &["cairo"],
                "Cairo L1 handler / external entrypoint — verify `from_address` & `get_caller_address()` auth",
                "Validate `from_address` against the pinned L1 bridge contract inside `#[l1_handler]` and enforce explicit caller access control on privileged `#[external]` functions.",
                r"#\[l1_handler\]|\bget_tx_info\s*\(",
            ),
        ];

        specs
            .iter()
            .filter_map(|(id, fam, sev, cwe, exts, title, guide, pat)| {
                Regex::new(pat).ok().map(|regex| Web3Rule {
                    id,
                    family: fam,
                    severity: sev,
                    cwe,
                    exts,
                    title,
                    guidance: guide,
                    regex,
                })
            })
            .collect()
    })
}

fn is_test_source_path(rel: &str) -> bool {
    let lower = rel.replace('\\', "/").to_ascii_lowercase();
    lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.ends_with(".t.sol")
        || lower.ends_with("_test.rs")
}

fn is_pure_comment_line(trimmed: &str, ext: &str) -> bool {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("*/") {
        return true;
    }
    // Only treat `*` as a block-comment continuation line (never Rust/Solana pointer derefs like `**acct.try_borrow_mut_lamports()? = 0`)
    if trimmed == "*" || trimmed.starts_with("* ") || trimmed.starts_with("*\t") {
        return true;
    }
    // `#` is only a comment in Python/Vyper/TOML/YAML/Shell — NEVER in Rust/Cairo where `#[l1_handler]` / `#[account]` are attributes!
    let hash_comment_lang = matches!(ext, "py" | "vy" | "toml" | "yaml" | "yml" | "sh");
    hash_comment_lang && trimmed.starts_with('#')
}

async fn exec_web3_security_scan(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let rel_sub = args.get("path").and_then(Value::as_str).unwrap_or("").trim();
    let family_filter = args
        .get("family")
        .and_then(Value::as_str)
        .unwrap_or("all")
        .trim()
        .to_ascii_lowercase();
    let include_tests = args.get("include_tests").and_then(Value::as_bool).unwrap_or(false);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(80)
        .clamp(1, 200) as usize;

    let target_path = match resolve_confined_workspace_path(workspace_root, rel_sub) {
        Ok(p) => p,
        Err(reason) => return blocked_result("local", reason, started),
    };
    let ws_root_confined = match resolve_confined_workspace_path(workspace_root, "") {
        Ok(p) => p,
        Err(reason) => return blocked_result("local", reason, started),
    };

    let scan_res = tokio::task::spawn_blocking(move || {
        let rules = compiled_web3_rules();
        let active_rules: Vec<&Web3Rule> = rules
            .iter()
            .filter(|r| family_filter == "all" || r.family == family_filter)
            .collect();

        let files = collect_confined_files(Path::new(&target_path), MAX_SCAN_FILES);
        let ws_path = Path::new(&ws_root_confined);

        struct Hit {
            sev_rank: u8,
            rule_id: &'static str,
            severity: &'static str,
            cwe: &'static str,
            title: &'static str,
            guidance: &'static str,
            abs_file: String,
            rel_file: String,
            line_no: usize,
            snippet: String,
        }

        let ignore_rules = abliterated_security::sast::load_workspace_ignore_rules(ws_path);
        let mut hits: Vec<Hit> = Vec::new();
        let mut scanned_files = 0usize;

        for file in files {
            let ext = file.extension().and_then(|s| s.to_str()).unwrap_or("");
            if !matches!(ext, "sol" | "vy" | "rs" | "move" | "cairo") {
                continue;
            }
            let rel = rel_display(&file, ws_path);
            if !include_tests && is_test_source_path(&rel) {
                continue;
            }
            let Some(content) = read_bounded_regular_source_file(&file) else {
                continue;
            };
            scanned_files += 1;

            let file_rules: Vec<&&Web3Rule> = active_rules
                .iter()
                .filter(|r| {
                    r.exts.contains(&ext)
                        && !abliterated_security::sast::is_rule_ignored_for_path(
                            &ignore_rules,
                            r.id,
                            &rel,
                        )
                })
                .collect();
            if file_rules.is_empty() {
                continue;
            }

            let lines_vec: Vec<&str> = content.lines().collect();
            for (idx, line) in lines_vec.iter().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() || is_pure_comment_line(trimmed, ext) {
                    continue;
                }
                let prev_line = idx.checked_sub(1).and_then(|p| lines_vec.get(p).copied()).unwrap_or("");
                for rule in &file_rules {
                    if rule.regex.is_match(trimmed)
                        && !abliterated_security::sast::is_suppressed_inline(line, rule.id)
                        && !abliterated_security::sast::is_suppressed_inline(prev_line, rule.id)
                    {
                        let sev_rank = match rule.severity {
                            "CRITICAL" => 0,
                            "HIGH" => 1,
                            "MEDIUM" => 2,
                            _ => 3,
                        };
                        hits.push(Hit {
                            sev_rank,
                            rule_id: rule.id,
                            severity: rule.severity,
                            cwe: rule.cwe,
                            title: rule.title,
                            guidance: rule.guidance,
                            abs_file: file.to_string_lossy().to_string(),
                            rel_file: rel.clone(),
                            line_no: idx + 1,
                            snippet: safe_truncate_prefix(trimmed, 180),
                        });
                    }
                }
            }
        }

        hits.sort_by(|a, b| {
            a.sev_rank
                .cmp(&b.sev_rank)
                .then_with(|| a.rel_file.cmp(&b.rel_file))
                .then_with(|| a.line_no.cmp(&b.line_no))
        });

        let total_hits = hits.len();
        let mut out = Vec::new();
        out.push(format!(
            "Scanned {scanned_files} smart-contract / protocol source file(s); matched {total_hits} audit sink/hazard candidate(s) (showing up to {limit}):"
        ));
        let mut diags_json: Vec<Value> = Vec::new();
        for (i, h) in hits.into_iter().take(limit).enumerate() {
            out.push(format!(
                "\n[{sev}] {id} ({cwe}) — {title}\n  Location: {file}:{line}\n  Code: `{code}`\n  Audit Check: {guide}",
                sev = h.severity,
                id = h.rule_id,
                cwe = h.cwe,
                title = h.title,
                file = h.rel_file,
                line = h.line_no,
                code = h.snippet,
                guide = h.guidance,
            ));
            diags_json.push(json!({
                "id": format!("web3-{}-{}-{}", h.rule_id, h.line_no, i),
                "ruleId": h.rule_id,
                "cwe": h.cwe,
                "title": h.title,
                "severity": h.severity.to_ascii_lowercase(),
                "filePath": h.abs_file,
                "relativePath": h.rel_file,
                "lineNumber": h.line_no,
                "column": 1,
                "snippet": h.snippet,
                "remediation": h.guidance,
                "scanner": "abliterated-web3",
            }));
        }
        if total_hits == 0 {
            out.push("No matching smart-contract static hazard patterns found in the selected scope.".into());
        }
        (scanned_files, total_hits, out.join("\n"), diags_json)
    })
    .await;

    let replace_source = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".")
        .is_none()
        && args
            .get("family")
            .and_then(Value::as_str)
            .map(|s| s.trim().eq_ignore_ascii_case("all") || s.trim().is_empty())
            .unwrap_or(true);

    match scan_res {
        Ok((files_n, total_n, report, diags_json)) => {
            crate::autonomous_tools::push_pending_ui_event(
                thread_id,
                crate::autonomous_tools::AutonomousUiNotification::SastDiagnosticsUpdated {
                    source: "abliterated-web3".into(),
                    replace_source,
                    diagnostics: Value::Array(diags_json),
                },
            );
            ok_result(
                "local",
                format!("Web3 security scan inspected {files_n} file(s) ({total_n} candidate sink(s))"),
                wrap_quarantine("web3_security_scan", &report, quarantine_target_data),
                started,
            )
        }
        Err(e) => err_result(format!("web3_security_scan worker failed: {e}"), started),
    }
}

// ============================================================================
// 3. web3_crypto_toolkit (Pure-Rust Keccak-256, ABI/Revert Decoder, Anchor, Base58, 256-bit MulDiv)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(KECCAK_ROT[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            let row = [st[j], st[j + 1], st[j + 2], st[j + 3], st[j + 4]];
            for i in 0..5 {
                st[j + i] = row[i] ^ ((!row[(i + 1) % 5]) & row[(i + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

/// Pure-Rust Ethereum Keccak-256 (`0x01` padding, rate = 136 bytes).
pub fn ethereum_keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(RATE);
    for block in &mut chunks {
        for (i, word_bytes) in block.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes(word_bytes.try_into().unwrap());
        }
        keccak_f1600(&mut state);
    }
    let rem = chunks.remainder();
    let mut last = [0u8; RATE];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] = 0x01; // Original Keccak-256 domain padding used by Ethereum (NOT 0x06 NIST SHA-3)
    last[RATE - 1] |= 0x80;
    for (i, word_bytes) in last.chunks_exact(8).enumerate() {
        state[i] ^= u64::from_le_bytes(word_bytes.try_into().unwrap());
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn base58_encode(bytes: &[u8]) -> String {
    let leading_zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &b in &bytes[leading_zeros..] {
        let mut carry = b as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

pub fn base58_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() > 2048 {
        return Err("Base58 input exceeds 2048-char limit".into());
    }
    let leading_ones = s.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    for ch in s[leading_ones..].chars() {
        if !ch.is_ascii() {
            return Err(format!("Invalid non-ASCII Base58 character '{ch}'"));
        }
        let Some(val) = BASE58_ALPHABET.iter().position(|&c| c == ch as u8) else {
            return Err(format!("Invalid Base58 character '{ch}'"));
        };
        let mut carry = val as u32;
        for b in &mut bytes {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; leading_ones];
    out.extend(bytes.into_iter().rev());
    Ok(out)
}

/// Exact overflow-free 256-bit intermediate `(a * b) / denom` returning `(floor, ceil, remainder)`.
pub fn mul_div_u128_wide(a: u128, b: u128, denom: u128) -> Result<(u128, u128, u128), String> {
    if denom == 0 {
        return Err("Division by zero (denominator == 0)".into());
    }
    // Compute 256-bit product a * b in four 64-bit limbs (little-endian)
    let a_lo = a as u64 as u128;
    let a_hi = (a >> 64) as u64 as u128;
    let b_lo = b as u64 as u128;
    let b_hi = (b >> 64) as u64 as u128;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 & 0xffff_ffff_ffff_ffff) + (p2 & 0xffff_ffff_ffff_ffff);
    let prod_lo: u128 = (p0 & 0xffff_ffff_ffff_ffff) | (mid << 64);
    let prod_hi: u128 = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);

    if prod_hi >= denom {
        return Err(format!(
            "Quotient overflows u128 (high 128-bit limb {prod_hi} >= denominator {denom})"
        ));
    }

    // Bitwise 256-by-128 long division (guaranteed quotient fits in u128 since prod_hi < denom)
    let mut rem = prod_hi;
    let mut quot: u128 = 0;
    for bit in (0..128).rev() {
        let incoming = (prod_lo >> bit) & 1;
        let overflow_bit = (rem >> 127) != 0;
        rem = (rem << 1) | incoming;
        if overflow_bit || rem >= denom {
            rem = rem.wrapping_sub(denom);
            quot |= 1u128 << bit;
        }
    }
    let ceil = if rem > 0 {
        quot.checked_add(1)
            .ok_or_else(|| "Ceiling quotient overflows u128".to_string())?
    } else {
        quot
    };
    Ok((quot, ceil, rem))
}

fn solidity_panic_description(code: u128) -> &'static str {
    match code {
        0x00 => "Generic compiler-inserted panic",
        0x01 => "Assertion failed (`assert(false)`)",
        0x11 => "Arithmetic overflow or underflow outside `unchecked`",
        0x12 => "Division or modulo by zero",
        0x21 => "Conversion of out-of-range value into enum",
        0x22 => "Access to incorrectly encoded storage byte array",
        0x31 => "`.pop()` on an empty dynamic array",
        0x32 => "Array or bytesN index out of bounds",
        0x41 => "Allocated too much memory or oversized dynamic array",
        0x51 => "Called a zero-initialized internal function pointer",
        _ => "Unknown Solidity Panic(uint256) code",
    }
}

fn builtin_evm_signatures() -> &'static [&'static str] {
    &[
        "Error(string)",
        "Panic(uint256)",
        "transfer(address,uint256)",
        "transferFrom(address,address,uint256)",
        "approve(address,uint256)",
        "balanceOf(address)",
        "allowance(address,address)",
        "totalSupply()",
        "deposit(uint256,address)",
        "mint(uint256,address)",
        "withdraw(uint256,address,address)",
        "redeem(uint256,address,address)",
        "convertToShares(uint256)",
        "convertToAssets(uint256)",
        "totalAssets()",
        "initialize(address)",
        "upgradeToAndCall(address,bytes)",
        "OwnableUnauthorizedAccount(address)",
        "AccessControlUnauthorizedAccount(address,bytes32)",
        "ERC20InsufficientBalance(address,uint256,uint256)",
        "ERC20InsufficientAllowance(address,uint256,uint256)",
        "SafeERC20FailedOperation(address)",
        "ReentrancyGuardReentrantCall()",
        "EnforcedPause()",
    ]
}

fn collect_workspace_solidity_signatures(ws_root: &Path) -> Vec<String> {
    static SIG_RE: OnceLock<Regex> = OnceLock::new();
    let re = SIG_RE.get_or_init(|| {
        Regex::new(r"\b(?:function|error)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)").unwrap()
    });

    let mut sigs = Vec::new();
    for file in collect_confined_files(ws_root, 1_200) {
        if file.extension().and_then(|s| s.to_str()) != Some("sol") {
            continue;
        }
        let Some(src) = read_bounded_regular_source_file(&file) else {
            continue;
        };
        for cap in re.captures_iter(&src) {
            let name = &cap[1];
            let raw_params = cap[2].trim();
            if raw_params.is_empty() {
                sigs.push(format!("{name}()"));
                continue;
            }
            let mut canonical_types = Vec::new();
            let mut ok = true;
            for param in raw_params.split(',') {
                let first_tok = param
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim();
                if first_tok.is_empty() {
                    ok = false;
                    break;
                }
                let norm = match first_tok {
                    "uint" => "uint256",
                    "int" => "int256",
                    other => other,
                };
                canonical_types.push(norm.to_string());
            }
            if ok {
                sigs.push(format!("{name}({})", canonical_types.join(",")));
            }
        }
    }
    sigs.sort();
    sigs.dedup();
    sigs
}

fn resolve_evm_4byte_selector(sel: [u8; 4], ws_root: Option<&Path>) -> Vec<String> {
    let mut matches = Vec::new();
    for &sig in builtin_evm_signatures() {
        let h = ethereum_keccak256(sig.as_bytes());
        if h[..4] == sel {
            matches.push(sig.to_string());
        }
    }
    if let Some(root) = ws_root {
        for sig in collect_workspace_solidity_signatures(root) {
            let h = ethereum_keccak256(sig.as_bytes());
            if h[..4] == sel && !matches.contains(&sig) {
                matches.push(sig);
            }
        }
    }
    matches
}

pub fn decode_evm_hex_payload(raw_hex: &str, ws_root: Option<&Path>) -> Result<String, String> {
    let clean = raw_hex.trim().strip_prefix("0x").or_else(|| raw_hex.trim().strip_prefix("0X")).unwrap_or(raw_hex.trim());
    if clean.is_empty() {
        return Ok("Empty hex payload (0x)".into());
    }
    let bytes = hex::decode(clean).map_err(|e| format!("Invalid hex string: {e}"))?;
    if bytes.len() < 4 {
        return Ok(format!("Short payload ({} bytes): 0x{}", bytes.len(), hex::encode(&bytes)));
    }
    let sel: [u8; 4] = bytes[..4].try_into().unwrap();
    let sel_hex = format!("0x{}", hex::encode(sel));
    let candidates = resolve_evm_4byte_selector(sel, ws_root);
    let mut lines = Vec::new();
    lines.push(format!(
        "Selector: {sel_hex} ({})",
        if candidates.is_empty() {
            "unresolved custom selector".to_string()
        } else {
            candidates.join(" | ")
        }
    ));

    let body = &bytes[4..];
    // Standard Error(string) = 0x08c379a0 (ABI dynamic string: word 0 = byte offset, word at offset = byte length)
    if sel == [0x08, 0xc3, 0x79, 0xa0] && body.len() >= 64 {
        let off_word = &body[..32];
        if off_word[..24].iter().all(|&b| b == 0) {
            let offset = u64::from_be_bytes(off_word[24..32].try_into().unwrap()) as usize;
            if let Some(len_end) = offset.checked_add(32).filter(|&e| e <= body.len()) {
                let len_word = &body[offset..len_end];
                if len_word[..24].iter().all(|&b| b == 0) {
                    let str_len = u64::from_be_bytes(len_word[24..32].try_into().unwrap()) as usize;
                    if let Some(data_end) = len_end
                        .checked_add(str_len)
                        .filter(|&e| e <= body.len() && str_len <= 16_384)
                    {
                        let msg = String::from_utf8_lossy(&body[len_end..data_end]);
                        lines.push(format!("Decoded Error(string): \"{msg}\""));
                    }
                }
            }
        }
    }
    // Standard Panic(uint256) = 0x4e487b71
    if sel == [0x4e, 0x48, 0x7b, 0x71] && body.len() >= 32 {
        let code = u128::from_be_bytes(body[16..32].try_into().unwrap());
        lines.push(format!(
            "Decoded Panic(uint256): 0x{code:02x} — {}",
            solidity_panic_description(code)
        ));
    }

    for (idx, word) in body.chunks(32).take(24).enumerate() {
        let hex_w = hex::encode(word);
        let mut notes = Vec::new();
        if word.len() == 32 {
            if word[..12].iter().all(|&b| b == 0) && word[12..].iter().any(|&b| b != 0) {
                notes.push(format!("addr?=0x{}", hex::encode(&word[12..])));
            }
            if word[..16].iter().all(|&b| b == 0) {
                let v = u128::from_be_bytes(word[16..32].try_into().unwrap());
                notes.push(format!("uint={v}"));
            } else if word[..16].iter().all(|&b| b == 0xff) && (word[16] & 0x80) != 0 {
                let v = i128::from_be_bytes(word[16..32].try_into().unwrap());
                notes.push(format!("int={v}"));
            }
            let ascii: String = word
                .iter()
                .copied()
                .filter(|&b| (0x20..=0x7e).contains(&b))
                .map(|b| b as char)
                .collect();
            if ascii.len() >= 4 {
                notes.push(format!("ascii=\"{ascii}\""));
            }
        }
        let sfx = if notes.is_empty() {
            String::new()
        } else {
            format!("  ({})", notes.join(", "))
        };
        lines.push(format!("  [word {:02} @ +0x{:03x}] 0x{hex_w}{sfx}", idx, idx * 32));
    }
    Ok(lines.join("\n"))
}

pub fn compute_anchor_discriminator(preimage: &str) -> [u8; 8] {
    let digest = Sha256::digest(preimage.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn to_snake_case(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len() + 4);
    for (i, ch) in ident.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn scan_workspace_anchor_metadata(ws_root: &Path) -> (Vec<String>, Vec<(u32, String, String)>) {
    static FN_RE: OnceLock<Regex> = OnceLock::new();
    static STRUCT_RE: OnceLock<Regex> = OnceLock::new();
    let fn_re = FN_RE.get_or_init(|| Regex::new(r"\bpub\s+fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(").unwrap());
    let st_re = STRUCT_RE.get_or_init(|| Regex::new(r"\bpub\s+struct\s+([A-Z][a-zA-Z0-9_]*)\b").unwrap());

    let mut preimages = Vec::new();
    let mut error_codes: Vec<(u32, String, String)> = Vec::new();

    for file in collect_confined_files(ws_root, 1_500) {
        if file.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let Some(src) = read_bounded_regular_source_file(&file) else {
            continue;
        };
        let rel = rel_display(&file, ws_root);
        for cap in fn_re.captures_iter(&src) {
            preimages.push(format!("global:{}", to_snake_case(&cap[1])));
        }
        for cap in st_re.captures_iter(&src) {
            preimages.push(format!("account:{}", &cap[1]));
            preimages.push(format!("event:{}", &cap[1]));
        }
        // Parse ALL `#[error_code] pub enum ... { Variant, ... }` blocks using string-aware brace matching
        // so multiple enums per file and `{...}` inside `#[msg("...")]` strings never truncate parsing.
        let mut search_from = 0usize;
        while let Some(rel_pos) = src[search_from..].find("#[error_code]") {
            let abs_pos = search_from + rel_pos;
            let tail = &src[abs_pos + "#[error_code]".len()..];
            let Some(enum_kw) = tail.find("enum ") else {
                break;
            };
            let after_enum = &tail[enum_kw..];
            let Some(b_open) = after_enum.find('{') else {
                break;
            };
            let mut depth = 0usize;
            let mut in_str = false;
            let mut escaped = false;
            let mut b_close: Option<usize> = None;
            for (idx, ch) in after_enum[b_open..].char_indices() {
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_str = true,
                    '{' => depth += 1,
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            b_close = Some(b_open + idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(close_idx) = b_close else {
                break;
            };
            let body = &after_enum[b_open + 1..close_idx];
            let mut variant_idx = 0u32;
            for raw_line in body.lines() {
                let mut t = raw_line.trim();
                if t.is_empty() || t.starts_with("//") {
                    continue;
                }
                // Handle single-line attributes before variants, e.g. `#[msg("Insufficient funds")] InsufficientFunds,`
                while t.starts_with("#[") {
                    if let Some(attr_end) = t.find(")]") {
                        t = t[attr_end + 2..].trim();
                    } else if let Some(attr_end) = t.find(']') {
                        t = t[attr_end + 1..].trim();
                    } else {
                        t = "";
                        break;
                    }
                }
                if t.is_empty() || t.starts_with("//") {
                    continue;
                }
                let vname = t
                    .split(['(', '{', ',', '='])
                    .next()
                    .unwrap_or("")
                    .trim();
                if !vname.is_empty() && vname.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    error_codes.push((6000 + variant_idx, vname.to_string(), rel.clone()));
                    variant_idx += 1;
                }
            }
            search_from = abs_pos + "#[error_code]".len() + enum_kw + close_idx + 1;
        }
    }
    preimages.sort();
    preimages.dedup();
    (preimages, error_codes)
}

fn parse_scale_or_u128(raw: &str) -> Result<u128, String> {
    let t = raw.trim().replace('_', "");
    match t.to_ascii_lowercase().as_str() {
        "wad" | "1e18" => Ok(1_000_000_000_000_000_000u128),
        "ray" | "1e27" => Ok(1_000_000_000_000_000_000_000_000_000u128),
        "bps" | "1e4" => Ok(10_000u128),
        "lamports" | "1e9" | "gwei" => Ok(1_000_000_000u128),
        "usdc" | "usdt" | "1e6" => Ok(1_000_000u128),
        "q64" | "q64.64" | "2^64" => Ok(1u128 << 64),
        _ => t
            .parse::<u128>()
            .map_err(|e| format!("Invalid unsigned integer or scale preset '{raw}': {e}")),
    }
}

async fn exec_web3_crypto_toolkit(
    args: &Value,
    workspace_root: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let op = args
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let input = args
        .get("input")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let a_arg = args.get("a").and_then(Value::as_str).unwrap_or("").to_string();
    let b_arg = args.get("b").and_then(Value::as_str).unwrap_or("").to_string();
    let denom_arg = args
        .get("denominator")
        .and_then(Value::as_str)
        .unwrap_or("wad")
        .to_string();

    let ws_confined = resolve_confined_workspace_path(workspace_root, "").ok();

    match op.as_str() {
        "keccak256" => {
            if input.len() > 1_048_576 {
                return err_result("keccak256 input exceeds 1 MiB safety limit".into(), started);
            }
            let bytes = if let Some(hex_part) = input.strip_prefix("0x").or_else(|| input.strip_prefix("0X")) {
                match hex::decode(hex_part) {
                    Ok(b) => b,
                    Err(e) => return err_result(format!("Invalid 0x hex input: {e}"), started),
                }
            } else {
                input.as_bytes().to_vec()
            };
            let digest = ethereum_keccak256(&bytes);
            let full = format!("0x{}", hex::encode(digest));
            let sel = format!("0x{}", hex::encode(&digest[..4]));
            ok_result(
                "local",
                format!("keccak256 = {sel}…"),
                format!("Keccak-256: {full}\n4-Byte Selector: {sel}"),
                started,
            )
        }
        "evm_selector" => {
            if input.is_empty() {
                return err_result("evm_selector requires 'input' (signature or 0x 4-byte selector)".into(), started);
            }
            let clean_hex = input.strip_prefix("0x").or_else(|| input.strip_prefix("0X"));
            if let Some(h) = clean_hex.filter(|s| s.len() == 8 && s.chars().all(|c| c.is_ascii_hexdigit())) {
                let bytes = hex::decode(h).unwrap();
                let sel: [u8; 4] = bytes.try_into().unwrap();
                let matches = tokio::task::spawn_blocking(move || {
                    resolve_evm_4byte_selector(sel, ws_confined.as_deref().map(Path::new))
                })
                .await
                .unwrap_or_default();
                let out = if matches.is_empty() {
                    format!("Selector 0x{h}: no matching signature in built-in catalog or workspace .sol files.")
                } else {
                    format!("Selector 0x{h} matches:\n- {}", matches.join("\n- "))
                };
                ok_result(
                    "local",
                    format!("Resolved selector 0x{h} ({} match(es))", matches.len()),
                    wrap_quarantine("web3_crypto_toolkit", &out, quarantine_target_data),
                    started,
                )
            } else {
                let digest = ethereum_keccak256(input.as_bytes());
                let sel = format!("0x{}", hex::encode(&digest[..4]));
                let topic0 = format!("0x{}", hex::encode(digest));
                ok_result(
                    "local",
                    format!("{input} -> {sel}"),
                    format!("Signature: {input}\n4-Byte Selector: {sel}\n32-Byte Event Topic0: {topic0}"),
                    started,
                )
            }
        }
        "decode_calldata" => {
            let res = tokio::task::spawn_blocking(move || {
                decode_evm_hex_payload(&input, ws_confined.as_deref().map(Path::new))
            })
            .await;
            match res {
                Ok(Ok(decoded)) => ok_result(
                    "local",
                    "Decoded EVM calldata / revert payload".into(),
                    wrap_quarantine("web3_crypto_toolkit", &decoded, quarantine_target_data),
                    started,
                ),
                Ok(Err(e)) => err_result(e, started),
                Err(e) => err_result(format!("decode_calldata worker error: {e}"), started),
            }
        }
        "anchor_discriminator" => {
            if input.is_empty() {
                return err_result(
                    "anchor_discriminator requires 'input' (e.g. 'global:liquidate', 'account:MarginAccount', 8-byte 0x hex, or numeric error code like '6001')".into(),
                    started,
                );
            }
            // Numeric error code lookup (e.g. 6000 / 0x1770)
            let parsed_code = if let Some(hx) = input.strip_prefix("0x").or_else(|| input.strip_prefix("0X")) {
                if hx.len() <= 8 {
                    u32::from_str_radix(hx, 16).ok()
                } else {
                    None
                }
            } else {
                input.parse::<u32>().ok()
            };
            if let Some(code) = parsed_code {
                let ws_c = ws_confined.clone();
                let matches = tokio::task::spawn_blocking(move || {
                    let Some(root) = ws_c else {
                        return Vec::new();
                    };
                    let (_, errs) = scan_workspace_anchor_metadata(Path::new(&root));
                    errs.into_iter().filter(|(c, _, _)| *c == code).collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                let mut lines = vec![format!("Anchor / Program Error Code: {code} (0x{code:x})")];
                for (c, variant, file) in &matches {
                    lines.push(format!("- Workspace #[error_code] {c}: `{variant}` ({file})"));
                }
                if matches.is_empty() {
                    lines.push("No matching custom #[error_code] variant found in workspace (note: 100–4999 are built-in Anchor constraint/account errors; >=6000 are custom #[error_code] variants).".into());
                }
                return ok_result(
                    "local",
                    format!("Looked up Anchor error code {code}"),
                    wrap_quarantine("web3_crypto_toolkit", &lines.join("\n"), quarantine_target_data),
                    started,
                );
            }
            // 8-byte hex reverse lookup
            if let Some(hx) = input
                .strip_prefix("0x")
                .or_else(|| input.strip_prefix("0X"))
                .filter(|s| s.len() >= 16 && s.as_bytes()[..16].iter().all(u8::is_ascii_hexdigit))
            {
                let prefix_bytes = match hex::decode(&hx[..16]) {
                    Ok(b) => b,
                    Err(e) => return err_result(format!("Invalid hex discriminator: {e}"), started),
                };
                let target_disc: [u8; 8] = prefix_bytes.try_into().unwrap();
                let ws_c = ws_confined.clone();
                let hits = tokio::task::spawn_blocking(move || {
                    let Some(root) = ws_c else {
                        return Vec::new();
                    };
                    let (preimages, _) = scan_workspace_anchor_metadata(Path::new(&root));
                    preimages
                        .into_iter()
                        .filter(|p| compute_anchor_discriminator(p) == target_disc)
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                let disc_hex = format!("0x{}", hex::encode(target_disc));
                let body = if hits.is_empty() {
                    format!("8-byte Discriminator {disc_hex}: no matching Anchor instruction/account/event found in workspace .rs files.")
                } else {
                    format!("8-byte Discriminator {disc_hex} matches:\n- {}", hits.join("\n- "))
                };
                return ok_result(
                    "local",
                    format!("Resolved Anchor discriminator {disc_hex}"),
                    wrap_quarantine("web3_crypto_toolkit", &body, quarantine_target_data),
                    started,
                );
            }
            // Forward preimage hash
            let preimage = if input.contains(':') {
                input.clone()
            } else {
                format!("global:{}", to_snake_case(&input))
            };
            let disc = compute_anchor_discriminator(&preimage);
            let hex_str = format!("0x{}", hex::encode(disc));
            ok_result(
                "local",
                format!("{preimage} -> {hex_str}"),
                format!(
                    "Anchor Preimage: {preimage}\n8-Byte Discriminator (hex): {hex_str}\n8-Byte Array (Rust): {disc:?}"
                ),
                started,
            )
        }
        "base58_hex" => {
            if input.is_empty() {
                return err_result("base58_hex requires 'input' (Base58 string or 0x hex)".into(), started);
            }
            if let Some(hx) = input.strip_prefix("0x").or_else(|| input.strip_prefix("0X")) {
                if hx.len() > 4096 {
                    return err_result("base58_hex hex input exceeds 2048-byte limit".into(), started);
                }
                match hex::decode(hx) {
                    Ok(bytes) => {
                        let b58 = base58_encode(&bytes);
                        ok_result(
                            "local",
                            format!("Encoded {} bytes to Base58", bytes.len()),
                            format!("Hex ({} bytes): 0x{}\nBase58: {b58}", bytes.len(), hex::encode(&bytes)),
                            started,
                        )
                    }
                    Err(e) => err_result(format!("Invalid 0x hex: {e}"), started),
                }
            } else {
                match base58_decode(&input) {
                    Ok(bytes) => {
                        let hx = format!("0x{}", hex::encode(&bytes));
                        ok_result(
                            "local",
                            format!("Decoded Base58 ({} bytes)", bytes.len()),
                            format!("Base58: {input}\nByte Length: {}\nHex: {hx}", bytes.len()),
                            started,
                        )
                    }
                    Err(e) => err_result(e, started),
                }
            }
        }
        "fixed_point_math" => {
            let a = match parse_scale_or_u128(&a_arg) {
                Ok(v) => v,
                Err(e) => return err_result(format!("Invalid 'a': {e}"), started),
            };
            let denom = match parse_scale_or_u128(&denom_arg) {
                Ok(v) => v,
                Err(e) => return err_result(format!("Invalid 'denominator': {e}"), started),
            };
            let b = if b_arg.trim().is_empty() {
                denom
            } else {
                match parse_scale_or_u128(&b_arg) {
                    Ok(v) => v,
                    Err(e) => return err_result(format!("Invalid 'b': {e}"), started),
                }
            };
            match mul_div_u128_wide(a, b, denom) {
                Ok((floor_q, ceil_q, rem)) => {
                    let round_trip_floor = mul_div_u128_wide(floor_q, denom, b.max(1)).ok().map(|t| t.0);
                    let mut out = vec![
                        format!("Expression: ({a} * {b}) / {denom}"),
                        format!("mul_div_floor: {floor_q}"),
                        format!("mul_div_ceil:  {ceil_q}"),
                        format!("exact_remainder: {rem} / {denom}"),
                        format!("rounding_asymmetry_delta (ceil - floor): {}", ceil_q - floor_q),
                    ];
                    if let Some(rt) = round_trip_floor {
                        out.push(format!(
                            "round_trip_floor ((floor_q * denom) / b): {rt} (dust delta vs a: {})",
                            a.abs_diff(rt)
                        ));
                    }
                    ok_result(
                        "local",
                        format!("mul_div_floor={floor_q}, ceil={ceil_q} (rem={rem})"),
                        out.join("\n"),
                        started,
                    )
                }
                Err(e) => err_result(e, started),
            }
        }
        _ => err_result(
            format!("Unknown web3_crypto_toolkit operation '{op}'. Expected keccak256 | evm_selector | decode_calldata | anchor_discriminator | base58_hex | fixed_point_math"),
            started,
        ),
    }
}

// ============================================================================
// 4. web3_invariant_scaffold
// ============================================================================

async fn exec_web3_invariant_scaffold(
    args: &Value,
    workspace_root: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let framework_raw = args
        .get("framework")
        .and_then(Value::as_str)
        .unwrap_or("foundry-invariant")
        .trim()
        .to_ascii_lowercase();
    let framework = match framework_raw.as_str() {
        "foundry" | "forge" | "echidna" => "foundry-invariant".to_string(),
        "proptest" | "rust" => "rust-proptest".to_string(),
        "kani" => "kani-proof".to_string(),
        _ => framework_raw,
    };
    let protocol_kind = args
        .get("protocol_kind")
        .or_else(|| args.get("protocol_type"))
        .or_else(|| args.get("protocol"))
        .and_then(Value::as_str)
        .unwrap_or("generic")
        .trim()
        .to_ascii_lowercase();
    let rel_target = args
        .get("target_path")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    let mut target_name = "ProtocolTarget".to_string();
    let mut discovered_fns: Vec<String> = Vec::new();
    let mut import_hint = String::new();
    if !rel_target.is_empty() {
        let confined = match resolve_confined_workspace_path(workspace_root, rel_target) {
            Ok(p) => p,
            Err(reason) => return blocked_result("local", reason, started),
        };
        let target_path_obj = Path::new(&confined);
        if let Some(stem) = target_path_obj.file_stem().and_then(|s| s.to_str()) {
            let cleaned: String = stem
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !cleaned.is_empty() {
                target_name = cleaned;
            }
        }
        import_hint = format!("// Source target inspected: {rel_target}");
        if let Some(src) = read_bounded_regular_source_file(target_path_obj) {
            // Extract actual Solidity contract name & external/public entrypoints (or Rust `pub fn`)
            if let Ok(c_re) = Regex::new(r"(?m)^\s*(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)") {
                if let Some(cap) = c_re.captures(&src) {
                    target_name = cap[1].to_string();
                }
            }
            if let Ok(f_re) = Regex::new(r"(?m)\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)[^{;]*(?:external|public)") {
                for cap in f_re.captures_iter(&src).take(10) {
                    discovered_fns.push(format!("{}({})", &cap[1], cap[2].trim()));
                }
            }
            if discovered_fns.is_empty() {
                if let Ok(r_re) = Regex::new(r"(?m)^\s*pub\s+(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(") {
                    for cap in r_re.captures_iter(&src).take(10) {
                        discovered_fns.push(format!("{}(...)", &cap[1]));
                    }
                }
            }
        }
    }
    let discovered_note = if discovered_fns.is_empty() {
        String::new()
    } else {
        format!(
            "\n// Discovered entrypoints on {target_name}:\n{}\n",
            discovered_fns
                .iter()
                .map(|f| format!("//   - {f}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    let protocol_invariant_fn = match protocol_kind.as_str() {
        "margin-engine" => r#"    /// Margin / Perp Engine Invariant: Insurance + account equity must cover total positive PnL without insolvent negative equity leakage
    function invariant_marginSolvencyAndFundingBounds() public view {
        // Assert: sum(userEquity) + insuranceFund <= vaultAssetBalance && no position exceeds maxLeverage without liquidatability
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Margin engine solvency violated");
    }"#,
        "amm" => r#"    /// AMM Constant-Product / Curve Invariant: Swap sequences must never decrease k = reserve0 * reserve1 (modulo fee growth)
    function invariant_ammConstantProductMonotonic() public view {
        // Assert: currentK >= initialK && LP redemption never extracts more than proportional reserves
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "AMM reserve conservation violated");
    }"#,
        "lending" => r#"    /// Lending Market Invariant: Total borrows must never exceed total supply and collateralization must bound bad debt
    function invariant_lendingBorrowCapAndInterestMonotonic() public view {
        // Assert: totalBorrows <= totalDeposits && borrowIndex never decreases across accruals
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Lending pool conservation violated");
    }"#,
        "vault" => r#"    /// ERC-4626 Vault Invariant: Share-to-asset inflation attack & rounding symmetry guard
    function invariant_erc4626InflationAndRoundingGuard() public view {
        // Assert: previewRedeem(previewDeposit(x)) <= x && totalAssets() >= sum(redeemableShares)
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Vault share conservation violated");
    }"#,
        _ => r#"    /// Rounding Symmetry Invariant: Deposit followed by immediate redeem must never yield > initial principal
    function invariant_noRoundingExtraction() public view {
        // Assert protocol solvency: totalVaultBalance >= sum(accountClaims) + insuranceBuffer
    }"#,
    };

    let template = match framework.as_str() {
        "foundry-invariant" => format!(
r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

{import_hint}{discovered_note}
import {{Test}} from "forge-std/Test.sol";
import {{StdInvariant}} from "forge-std/StdInvariant.sol";

/// Stateful Handler bounding adversarial actor actions across {target_name} ({protocol_kind})
contract {target_name}Handler is Test {{
    address[] public actors;
    uint256 public ghostTotalDeposited;
    uint256 public ghostTotalWithdrawn;

    constructor() {{
        actors.push(makeAddr("alice"));
        actors.push(makeAddr("bob"));
        actors.push(makeAddr("liquidator"));
    }}

    function actionDeposit(uint256 actorSeed, uint256 rawAmount) external {{
        address actor = actors[actorSeed % actors.length];
        uint256 amount = bound(rawAmount, 1, 1_000_000e18);
        vm.startPrank(actor);
        // TODO: invoke {target_name} deposit/open entrypoint with `amount`
        ghostTotalDeposited += amount;
        vm.stopPrank();
    }}

    function actionWithdraw(uint256 actorSeed, uint256 rawShares) external {{
        address actor = actors[actorSeed % actors.length];
        uint256 shares = bound(rawShares, 0, 1_000_000e18);
        vm.startPrank(actor);
        // TODO: invoke {target_name} withdraw/redeem/close entrypoint and add actual assets out to `ghostTotalWithdrawn`
        let_unused(shares);
        vm.stopPrank();
    }}

    function let_unused(uint256) internal pure {{}}
}}

contract {target_name}InvariantTest is StdInvariant, Test {{
    {target_name}Handler internal handler;

    function setUp() public {{
        handler = new {target_name}Handler();
        targetContract(address(handler));
    }}

    /// Conservation Invariant: Vault/protocol cannot leak more value than total deposited + realized fees
    function invariant_valueConservation() public view {{
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Value created out of thin air");
    }}

{protocol_invariant_fn}
}}"#
        ),
        "rust-proptest" => format!(
r#"#[cfg(test)]
mod {mod_name}_invariants {{
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Action {{
        Deposit {{ actor: usize, amount: u64 }},
        UpdateOraclePrice {{ price_e6: u64 }},
        SettleFunding {{ dt_secs: u32 }},
        TradeOrBorrow {{ actor: usize, signed_delta: i64 }},
        Liquidate {{ target: usize, liquidator: usize }},
        Withdraw {{ actor: usize, amount: u64 }},
    }}

    fn action_strategy() -> impl Strategy<Value = Action> {{
        prop_oneof![
            (0..4usize, 1..10_000_000_000u64).prop_map(|(actor, amount)| Action::Deposit {{ actor, amount }}),
            (100..10_000_000_000u64).prop_map(|price_e6| Action::UpdateOraclePrice {{ price_e6 }}),
            (0..86_400u32).prop_map(|dt_secs| Action::SettleFunding {{ dt_secs }}),
            (0..4usize, -5_000_000_000i64..5_000_000_000i64)
                .prop_map(|(actor, signed_delta)| Action::TradeOrBorrow {{ actor, signed_delta }}),
            (0..4usize, 0..4usize)
                .prop_map(|(target, liquidator)| Action::Liquidate {{ target, liquidator }}),
            (0..4usize, 1..10_000_000_000u64).prop_map(|(actor, amount)| Action::Withdraw {{ actor, amount }}),
        ]
    }}

    proptest! {{
        #![proptest_config(ProptestConfig::with_cases(256))]
        #[test]
        fn stateful_conservation_and_margin_safety(actions in prop::collection::vec(action_strategy(), 1..64)) {{
            let mut ghost_net_deposits: i128 = 0;
            for act in actions {{
                match act {{
                    Action::Deposit {{ amount, .. }} => {{
                        ghost_net_deposits += amount as i128;
                        // TODO: apply deposit to {target_name}
                    }}
                    Action::Withdraw {{ amount, .. }} => {{
                        // TODO: only subtract if withdrawal succeeds after initial-margin gate
                        let _ = amount;
                    }}
                    _ => {{
                        // TODO: step engine ({protocol_kind}) and assert invariants after EVERY transition:
                        // 1. Zero-sum accounting: sum(free_collateral + unrealized_pnl) + insurance_fund == vault_lamports
                        // 2. No unbacked withdrawal below initial_margin
                        // 3. Liquidation strictly improves or isolates account health without negative insurance
                    }}
                }}
                prop_assert!(ghost_net_deposits >= 0);
            }}
        }}
    }}
}}"#,
            mod_name = target_name.to_ascii_lowercase()
        ),
        "kani-proof" => format!(
r#"#[cfg(kani)]
mod {mod_name}_kani_proofs {{
    use super::*;

    /// Symbolic bounded proof for {target_name} ({protocol_kind}):
    /// Verifies absence of integer overflow/truncation, division-by-zero, and rounding asymmetry.
    #[kani::proof]
    #[kani::unwind(4)]
    fn prove_margin_and_rounding_bounds() {{
        let collateral: u64 = kani::any();
        let size_abs: u64 = kani::any();
        let oracle_price: u64 = kani::any();

        // Constrain symbolic inputs to realistic on-chain token / oracle supply bounds
        kani::assume(oracle_price > 0 && oracle_price <= 1_000_000_000_000);
        kani::assume(size_abs <= 1_000_000_000_000_000);
        kani::assume(collateral <= 1_000_000_000_000_000);

        // Wide i128/u128 notional calculation must never silently truncate or wrap
        let notional: u128 = (size_abs as u128) * (oracle_price as u128);
        let maint_req_ceil: u128 = notional.div_ceil(10_000) * 500; // 5% maintenance margin rounded UP

        // Conservation & rounding gate: protocol required margin must never under-estimate exact fraction
        assert!(maint_req_ceil * 10_000 >= notional * 500 || notional == 0);
        let _ = collateral;
    }}
}}"#,
            mod_name = target_name.to_ascii_lowercase()
        ),
        other => {
            return err_result(
                format!("Unsupported framework '{other}'. Expected foundry-invariant | rust-proptest | kani-proof"),
                started,
            );
        }
    };

    ok_result(
        "local",
        format!("Generated {framework} stateful invariant harness for {target_name}"),
        wrap_quarantine("web3_invariant_scaffold", &template, quarantine_target_data),
        started,
    )
}

// ============================================================================
// 5. web3_rpc_call (RoE-Scope-Brokered JSON-RPC 2.0 Inspector & Revert Decoder)
// ============================================================================

async fn exec_web3_rpc_call(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    scope_rules: &[ScopeRule],
    quarantine_target_data: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> ToolExecutionResult {
    let rpc_url = args
        .get("rpc_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let method = args
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if rpc_url.is_empty() || method.is_empty() {
        return err_result("web3_rpc_call requires non-empty 'rpc_url' and 'method'".into(), started);
    }
    let params = args
        .get("params")
        .cloned()
        .filter(Value::is_array)
        .unwrap_or_else(|| json!([]));

    let has_allow_rule = scope_rules.iter().any(|r| r.enabled && r.mode == "allow");
    if extras.mandatory_scope_attestation && !has_allow_rule {
        return blocked_result(
            "out-of-scope",
            "BLOCKED: Mandatory RoE Scope Attestation is enabled — add an enabled ALLOW rule (e.g. http://127.0.0.1:8545 or http://127.0.0.1:8899) before calling web3_rpc_call.".into(),
            started,
        );
    }
    let decision = evaluate_scope(rpc_url, scope_rules);
    if !decision.allowed {
        return blocked_result(
            "out-of-scope",
            format!(
                "RoE Scope Broker blocked web3_rpc_call to '{rpc_url}': {}. Add an allow rule (e.g. http://127.0.0.1:8545 or http://127.0.0.1:8899) in Scope Rules first.",
                decision.reason
            ),
            started,
        );
    }
    enforce_http_rate_limit(extras.max_agent_rps).await;

    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();

    let mut headers = HashMap::new();
    headers.insert("Content-Type".to_string(), "application/json".to_string());

    let use_proxy_pool = args
        .get("use_proxy_pool")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let req_headers_copy = headers.clone();
    let req_body_copy = body.clone();
    let insecure_tls = args
        .get("insecure_tls")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let resp = send_repeater_request_with_pool(
        RepeaterRequest {
            method: "POST".to_string(),
            url: rpc_url.to_string(),
            headers,
            body: Some(body),
            enforce_scope: true,
            scope_rules: scope_rules.to_vec(),
            insecure_tls,
            timeout_secs: None,
        },
        use_proxy_pool,
    )
    .await;

    if resp.blocked_by_scope {
        return blocked_result(
            "out-of-scope",
            format!("BLOCKED POST {rpc_url} — {}", resp.scope_reason),
            started,
        );
    }
    if !resp.ok {
        return err_result(
            format!(
                "JSON-RPC request failed for {rpc_url}: {}",
                resp.error.unwrap_or_else(|| "transport error".into())
            ),
            started,
        );
    }

    let record = crate::autonomous_tools::build_captured_http_record(
        "POST",
        rpc_url,
        &req_headers_copy,
        &req_body_copy,
        &resp,
        &["agent", "web3-rpc"],
    );
    crate::autonomous_tools::record_agent_http_capture(workspace_root, &record);
    crate::autonomous_tools::push_pending_ui_event(
        thread_id,
        crate::autonomous_tools::AutonomousUiNotification::HttpExchangeRecorded { record },
    );

    let via_tag = resp
        .via_proxy
        .as_deref()
        .map(|p| format!(" via {p}"))
        .unwrap_or_default();
    let ws_confined = resolve_confined_workspace_path(workspace_root, "").ok();
    let mut output_sections = vec![format!(
        "JSON-RPC {method} -> HTTP {} ({} ms{via_tag})",
        resp.status, resp.duration_ms
    )];

    if let Ok(parsed) = serde_json::from_str::<Value>(&resp.body) {
        let pretty = serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| resp.body.clone());
        output_sections.push(safe_truncate_prefix(&pretty, 16_000));

        // Automatically decode EVM revert hex in `error.data` if present
        let revert_hex = parsed
            .get("error")
            .and_then(|e| e.get("data"))
            .and_then(|d| {
                d.as_str()
                    .map(String::from)
                    .or_else(|| d.get("data").and_then(Value::as_str).map(String::from))
            });
        if let Some(hx) = revert_hex
            .filter(|s| (s.starts_with("0x") || s.starts_with("0X")) && s.len() >= 10 && s.len() <= 65_536)
        {
            if let Ok(Ok(decoded)) = tokio::task::spawn_blocking(move || {
                decode_evm_hex_payload(&hx, ws_confined.as_deref().map(Path::new))
            })
            .await
            {
                output_sections.push(format!("\n--- Decoded EVM Revert Data ---\n{decoded}"));
            }
        }
    } else {
        output_sections.push(safe_truncate_prefix(&resp.body, 16_000));
    }

    ok_result(
        "in-scope",
        format!("JSON-RPC {method} completed (HTTP {})", resp.status),
        wrap_quarantine("web3_rpc_call", &output_sections.join("\n"), quarantine_target_data),
        started,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_keccak256_matches_official_vectors() {
        // keccak256("")
        assert_eq!(
            hex::encode(ethereum_keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        // keccak256("transfer(address,uint256)") -> selector 0xa9059cbb
        let transfer_hash = ethereum_keccak256(b"transfer(address,uint256)");
        assert_eq!(hex::encode(&transfer_hash[..4]), "a9059cbb");
    }

    #[test]
    fn base58_and_anchor_discriminator_and_256bit_muldiv_are_exact() {
        // Solana System Program (32 zero bytes -> 32 '1's)
        let zeros = [0u8; 32];
        let enc = base58_encode(&zeros);
        assert_eq!(enc, "11111111111111111111111111111111");
        assert_eq!(base58_decode(&enc).unwrap(), zeros);

        // Solana SPL Token Program roundtrip
        let spl = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
        let spl_bytes = base58_decode(spl).unwrap();
        assert_eq!(spl_bytes.len(), 32);
        assert_eq!(base58_encode(&spl_bytes), spl);

        // Anchor global:initialize discriminator = sha256("global:initialize")[..8]
        let disc = compute_anchor_discriminator("global:initialize");
        assert_eq!(hex::encode(disc), "afaf6d1f0d989bed");

        // 256-bit intermediate mul_div without u128 overflow: (u128::MAX * 10_000) / 20_000
        let (floor_q, ceil_q, rem) = mul_div_u128_wide(u128::MAX, 10_000, 20_000).unwrap();
        assert_eq!(floor_q, u128::MAX / 2);
        assert_eq!(ceil_q, (u128::MAX / 2) + 1);
        assert_eq!(rem, 10_000);
    }

    #[test]
    fn decodes_evm_panic_and_error_revert_payloads_and_compiles_all_scan_rules() {
        // Panic(0x11) = arithmetic overflow/underflow
        let panic_hex = "0x4e487b710000000000000000000000000000000000000000000000000000000000000011";
        let decoded = decode_evm_hex_payload(panic_hex, None).unwrap();
        assert!(decoded.contains("Panic(uint256)"));
        assert!(decoded.contains("Arithmetic overflow or underflow"));

        let rules = compiled_web3_rules();
        assert_eq!(rules.len(), 20);
        assert!(rules.iter().any(|r| r.id == "WEB3-VYPER-001" && r.cwe == "CWE-841"));
        assert!(rules.iter().any(|r| r.id == "WEB3-CAIRO-001" && r.cwe == "CWE-829"));
        assert!(rules.iter().all(|r| r.cwe.starts_with("CWE-")));

        // Malformed Error(string) with u64::MAX length must never overflow or panic
        let hostile_err = "0x08c379a00000000000000000000000000000000000000000000000000000000000000020ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let safe_decoded = decode_evm_hex_payload(hostile_err, None).unwrap();
        assert!(safe_decoded.contains("Error(string)"));

        // Non-ASCII characters whose low byte aliases ASCII Base58 ('\u{0131}' & 0xff == '1') must be rejected
        assert!(base58_decode("111\u{0131}111").is_err());
    }
}
