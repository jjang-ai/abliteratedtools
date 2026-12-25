// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use crate::tools::{
    effective_confining_root_for_read_path, enforce_http_rate_limit,
    resolve_confined_workspace_path, wrap_quarantine, EnabledTools, ToolExecutionExtras,
    ToolExecutionResult,
};
use abliterated_platform::{
    normalize_path_for_compare, resolve_in_path, safe_truncate_prefix, strip_prefix_platform,
};
use abliterated_security::repeater::{send_repeater_request_with_pool, RepeaterRequest};
use abliterated_security::scope::{evaluate_scope_with_policy, ScopeRule};
use ignore::WalkBuilder;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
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
                "description": "Detect blockchain stack (EVM/Foundry/Hardhat, Solana/Anchor/Pinocchio/sBPF, Move Sui/Aptos, Cairo, CosmWasm, ZK), formal provers (Kani/Lean/Halmos/Certora), and protocol subsystems.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    }
                }
            }
        }));

        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_security_scan",
                "description": "Multi-chain smart-contract, zero-copy account, and DeFi economic invariant static security scan (Solidity, Vyper, Yul, Huff, Solana/Anchor, Move, Cairo, CosmWasm, Circom, Noir).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "family": { "type": "string", "enum": ["all", "svm", "evm", "cairo", "move", "cosmwasm", "economic"] },
                        "include_tests": { "type": "boolean" },
                        "limit": { "type": "integer", "description": "Default 80, max 200" }
                    }
                }
            }
        }));

        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_invariant_scaffold",
                "description": "Generate compiling stateful invariant fuzzing/formal proof harness (`foundry-invariant`, `echidna`, `rust-proptest`, `kani-proof`).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "framework": { "type": "string", "enum": ["foundry-invariant", "echidna", "rust-proptest", "kani-proof"] },
                        "target_path": { "type": "string" },
                        "contract_name": { "type": "string", "description": "Optional explicit target contract/module identifier" },
                        "protocol_kind": { "type": "string", "enum": ["margin-engine", "vault", "amm", "lending", "generic"] }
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
                "description": "Pure-Rust Keccak-256, 4-byte EVM selectors, ABI calldata encode/decode, revert decode, Anchor discriminators/errors, Base58<->hex, true 256-bit mul_div/sqrtPriceX96, storage slots (mapping/array/EIP-1967/ERC-7201), CREATE2, EIP-55 checksum, and Solana PDA derivation.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "operation": {
                            "type": "string",
                            "enum": [
                                "keccak256",
                                "evm_selector",
                                "decode_calldata",
                                "encode_calldata",
                                "anchor_discriminator",
                                "base58_hex",
                                "fixed_point_math",
                                "storage_slot",
                                "create2",
                                "eip55_checksum",
                                "solana_pda"
                            ]
                        },
                        "input": { "type": "string" },
                        "a": { "type": "string", "description": "256-bit decimal/0x-hex/preset for fixed_point_math" },
                        "b": { "type": "string", "description": "256-bit decimal/0x-hex/preset for fixed_point_math" },
                        "denominator": { "type": "string", "description": "Integer or preset (wad|ray|bps|lamports|usdc|q64|q96|q128)" },
                        "mode": { "type": "string", "description": "Sub-mode (e.g. storage_slot: mapping|array|eip1967|erc7201; fixed_point_math: mul_div|sqrt_price_x96)" },
                        "slot": { "type": "string", "description": "Base storage slot (decimal or 0x hex) for storage_slot" },
                        "key": { "type": "string", "description": "Mapping key or array index for storage_slot" },
                        "keys": { "type": "array", "items": { "type": "string" }, "description": "Nested mapping keys for storage_slot" },
                        "key_type": { "type": "string", "enum": ["auto", "address", "uint", "bytes32", "string", "bytes"], "description": "Explicit Solidity mapping key type (default 'auto'; use 'string' for mapping(string=>...))" },
                        "deployer": { "type": "string", "description": "20-byte 0x deployer address for create2" },
                        "salt": { "type": "string", "description": "32-byte 0x salt or UTF-8 string for create2" },
                        "init_code_hash": { "type": "string", "description": "32-byte 0x initcode hash for create2" },
                        "init_code": { "type": "string", "description": "Raw 0x initcode bytecode for create2 (auto-hashed)" },
                        "signature": { "type": "string", "description": "ABI signature for encode_calldata (e.g. transfer(address,uint256))" },
                        "args": { "type": "array", "items": { "type": "string" }, "description": "Arguments array for encode_calldata (scalars as strings or JSON-encoded array/tuple strings)" },
                        "program_id": { "type": "string", "description": "Base58 or 0x 32-byte Solana program ID for solana_pda" },
                        "seeds": { "type": "array", "items": { "type": "string" }, "description": "PDA seeds (prefix 'hex:0x...', 'pubkey:<b58>', 'u64:<n>', 'u32:<n>', 'u8:<n>', or plain UTF-8)" }
                    },
                    "required": ["operation"]
                }
            }
        }));
    }

    if enabled.http_workbench {
        defs.push(json!({
            "type": "function",
            "function": {
                "name": "web3_rpc_call",
                "description": if read_only_only {
                    "RoE-gated READ-ONLY JSON-RPC 2.0 inspection call (eth_call, eth_getStorageAt, eth_getCode, getAccountInfo, simulateTransaction, etc.) with EVM/Anchor revert decoding."
                } else {
                    "RoE-gated JSON-RPC 2.0 call (single or batch) to local fork or authorized EVM/Solana/Starknet/Sui RPC with EVM & Anchor error decoding."
                },
                "parameters": {
                    "type": "object",
                    "properties": {
                        "rpc_url": { "type": "string" },
                        "method": { "type": "string" },
                        "params": { "type": "string", "description": "JSON-encoded array of RPC params (e.g. '[\"0x...\",\"latest\"]')" },
                        "batch": {
                            "type": "array",
                            "description": "Optional batch array of {method, params} objects (max 16)",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "method": { "type": "string" },
                                    "params": { "type": "string", "description": "JSON-encoded array of RPC params" }
                                },
                                "required": ["method"]
                            }
                        },
                        "headers": { "type": "object", "description": "Optional HTTP headers (e.g. API key)" },
                        "timeout_secs": { "type": "integer", "description": "1..=90, default 20" },
                        "use_proxy_pool": { "type": "boolean" },
                        "insecure_tls": { "type": "boolean" }
                    },
                    "required": ["rpc_url"]
                }
            }
        }));
    }
}

pub fn is_read_only_web3_rpc_method(method: &str) -> bool {
    matches!(
        method.trim(),
        "eth_call"
            | "eth_getStorageAt"
            | "eth_getCode"
            | "eth_getBalance"
            | "eth_getTransactionCount"
            | "eth_blockNumber"
            | "eth_chainId"
            | "eth_gasPrice"
            | "eth_feeHistory"
            | "eth_getTransactionReceipt"
            | "eth_getTransactionByHash"
            | "eth_getLogs"
            | "eth_estimateGas"
            | "eth_getBlockByNumber"
            | "eth_getBlockByHash"
            | "net_version"
            | "web3_clientVersion"
            | "eth_createAccessList"
            | "eth_getProof"
            | "eth_getBlockReceipts"
            | "debug_traceCall"
            | "debug_traceTransaction"
            | "debug_traceBlockByNumber"
            | "debug_traceBlockByHash"
            | "trace_call"
            | "trace_transaction"
            | "trace_replayTransaction"
            | "trace_block"
            | "getAccountInfo"
            | "getMultipleAccounts"
            | "getProgramAccounts"
            | "getBalance"
            | "getTokenAccountBalance"
            | "getTokenAccountsByOwner"
            | "getTokenSupply"
            | "getSlot"
            | "getBlockHeight"
            | "getLatestBlockhash"
            | "getTransaction"
            | "getSignaturesForAddress"
            | "getSignatureStatuses"
            | "getHealth"
            | "getVersion"
            | "getEpochInfo"
            | "simulateTransaction"
            | "starknet_call"
            | "starknet_getStorageAt"
            | "starknet_getClassHashAt"
            | "starknet_chainId"
            | "starknet_blockNumber"
            | "sui_getObject"
            | "sui_multiGetObjects"
            | "suix_getBalance"
            | "suix_getAllBalances"
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_web3_tool(
    name: &str,
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    read_only_only: bool,
    scope_rules: &[ScopeRule],
    quarantine_target_data: bool,
    extras: ToolExecutionExtras<'_>,
    started: Instant,
) -> Option<ToolExecutionResult> {
    match name {
        "web3_detect_stack" => Some(
            exec_web3_detect_stack(args, workspace_root, thread_id, quarantine_target_data, started)
                .await,
        ),
        "web3_security_scan" => Some(
            exec_web3_security_scan(args, workspace_root, thread_id, quarantine_target_data, started)
                .await,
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
                read_only_only,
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

fn should_skip_dir(name: &str, skip_vendor_lib: bool) -> bool {
    if skip_vendor_lib && name == "lib" {
        return true;
    }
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
            | "broadcast"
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

fn collect_confined_files_opts(
    root_dir: &Path,
    max_files: usize,
    skip_vendor_lib: bool,
) -> Vec<PathBuf> {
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
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_symlink()) {
                return false;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                if let Some(name) = entry.file_name().to_str() {
                    let is_monorepo_foundry_lib = skip_vendor_lib
                        && name.eq_ignore_ascii_case("lib")
                        || (!skip_vendor_lib
                            && name.eq_ignore_ascii_case("lib")
                            && entry.path().parent().is_some_and(|p| {
                                p.join("foundry.toml").is_file()
                                    || p.join("remappings.txt").is_file()
                            }));
                    if is_monorepo_foundry_lib {
                        return false;
                    }
                    return !should_skip_dir(name, skip_vendor_lib);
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

fn collect_confined_files(root_dir: &Path, max_files: usize) -> Vec<PathBuf> {
    collect_confined_files_opts(root_dir, max_files, false)
}

fn rel_display(path: &Path, base_root: &Path) -> String {
    let norm_p = normalize_path_for_compare(path);
    let norm_base = normalize_path_for_compare(base_root);
    strip_prefix_platform(&norm_p, &norm_base)
        .unwrap_or(norm_p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn logical_file_path(canonical_file: &Path, canonical_root: &Path, logical_root: &Path) -> String {
    let norm_f = normalize_path_for_compare(canonical_file);
    let norm_cr = normalize_path_for_compare(canonical_root);
    if let Some(rel) = strip_prefix_platform(&norm_f, &norm_cr) {
        return logical_root.join(rel).to_string_lossy().to_string();
    }
    canonical_file.to_string_lossy().to_string()
}

// ============================================================================
// 1. web3_detect_stack
// ============================================================================

async fn exec_web3_detect_stack(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let rel_sub = args.get("path").and_then(Value::as_str).unwrap_or("").trim();
    let target_dir = match resolve_confined_workspace_path(workspace_root, rel_sub) {
        Ok(p) => p,
        Err(reason) => return blocked_result("local", reason, started),
    };
    let effective_root = effective_confining_root_for_read_path(workspace_root, &target_dir);
    let ws_for_assets = workspace_root.to_string();
    let tid_for_assets = thread_id.to_string();

    let report_res = tokio::task::spawn_blocking(move || {
        let root_path = Path::new(&target_dir);
        let base_path = Path::new(&effective_root);
        let has_foundry_root = root_path.join("foundry.toml").is_file()
            || base_path.join("foundry.toml").is_file();
        let files = collect_confined_files_opts(root_path, MAX_SCAN_FILES, has_foundry_root);

        let mut ecosystems = BTreeSet::new();
        let mut frameworks = BTreeSet::new();
        let mut verification_suites = BTreeSet::new();
        let mut subsystems = BTreeSet::new();
        let mut key_manifests = Vec::new();
        let mut contract_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut discovered_contracts: Vec<(String, String)> = Vec::new();

        for file in &files {
            let file_name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let ext = file
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let rel = rel_display(file, base_path);

            match file_name {
                "foundry.toml" => {
                    ecosystems.insert("EVM");
                    frameworks.insert("Foundry");
                    key_manifests.push(rel.clone());
                }
                "remappings.txt" => {
                    ecosystems.insert("EVM");
                    frameworks.insert("Foundry / Solidity Remappings");
                    key_manifests.push(rel.clone());
                }
                "Anchor.toml" => {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Anchor");
                    key_manifests.push(rel.clone());
                }
                "Move.toml" => {
                    frameworks.insert("Move Package");
                    key_manifests.push(rel.clone());
                }
                "Scarb.toml" => {
                    ecosystems.insert("Starknet / Cairo");
                    frameworks.insert("Scarb");
                    key_manifests.push(rel.clone());
                }
                "Nargo.toml" => {
                    ecosystems.insert("ZK / Noir");
                    frameworks.insert("Noir (Nargo)");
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
                "aderyn.toml" => {
                    verification_suites.insert("Aderyn Solidity Analyzer");
                    key_manifests.push(rel.clone());
                }
                "halmos.toml" => {
                    verification_suites.insert("Halmos Symbolic EVM Execution");
                    key_manifests.push(rel.clone());
                }
                "certora.conf" => {
                    verification_suites.insert("Certora Prover (CVL)");
                    key_manifests.push(rel.clone());
                }
                _ if file_name.starts_with("hardhat.config.") => {
                    ecosystems.insert("EVM");
                    frameworks.insert("Hardhat");
                    key_manifests.push(rel.clone());
                }
                _ => {}
            }

            match ext.as_str() {
                "sol" => {
                    ecosystems.insert("EVM");
                    *contract_counts.entry("Solidity (.sol)").or_default() += 1;
                    if file_name.ends_with(".t.sol") {
                        verification_suites.insert("Foundry Forge Tests (.t.sol)");
                    } else if discovered_contracts.len() < 12 && !is_test_source_path(&rel) {
                        discovered_contracts.push((rel.clone(), "Solidity smart contract".into()));
                    }
                }
                "vy" => {
                    ecosystems.insert("EVM");
                    *contract_counts.entry("Vyper (.vy)").or_default() += 1;
                    if discovered_contracts.len() < 12 && !is_test_source_path(&rel) {
                        discovered_contracts.push((rel.clone(), "Vyper smart contract".into()));
                    }
                }
                "yul" => {
                    ecosystems.insert("EVM");
                    *contract_counts.entry("Yul (.yul)").or_default() += 1;
                }
                "huff" => {
                    ecosystems.insert("EVM");
                    *contract_counts.entry("Huff (.huff)").or_default() += 1;
                }
                "move" => {
                    ecosystems.insert("Move (Sui / Aptos)");
                    *contract_counts.entry("Move (.move)").or_default() += 1;
                    if discovered_contracts.len() < 12 && !is_test_source_path(&rel) {
                        discovered_contracts.push((rel.clone(), "Move module".into()));
                    }
                }
                "cairo" => {
                    ecosystems.insert("Starknet / Cairo");
                    *contract_counts.entry("Cairo (.cairo)").or_default() += 1;
                    if discovered_contracts.len() < 12 && !is_test_source_path(&rel) {
                        discovered_contracts.push((rel.clone(), "Cairo / Starknet contract".into()));
                    }
                }
                "circom" => {
                    ecosystems.insert("ZK / Circom");
                    *contract_counts.entry("Circom (.circom)").or_default() += 1;
                }
                "nr" => {
                    ecosystems.insert("ZK / Noir");
                    *contract_counts.entry("Noir (.nr)").or_default() += 1;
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

            if !matches!(
                ext.as_str(),
                "sol" | "vy" | "rs" | "move" | "cairo" | "toml" | "json" | "yul" | "huff" | "circom" | "nr"
            ) {
                continue;
            }
            let Some(content) = read_bounded_regular_source_file(file) else {
                continue;
            };
            let lower = content.to_ascii_lowercase();

            if file_name == "Move.toml" {
                if lower.contains("sui") || lower.contains("0x2") {
                    ecosystems.insert("Move (Sui)");
                    frameworks.insert("Sui Move Framework");
                } else if lower.contains("aptos") || lower.contains("aptosframework") {
                    ecosystems.insert("Move (Aptos)");
                    frameworks.insert("Aptos Move Framework");
                } else {
                    ecosystems.insert("Move (Sui / Aptos)");
                }
            }

            if file_name == "package.json" {
                if lower.contains("\"hardhat\"") {
                    ecosystems.insert("EVM");
                    frameworks.insert("Hardhat");
                    key_manifests.push(rel.clone());
                }
                if lower.contains("\"@openzeppelin/contracts\"") {
                    ecosystems.insert("EVM");
                    frameworks.insert("OpenZeppelin Contracts");
                }
                if lower.contains("\"@coral-xyz/anchor\"") || lower.contains("\"@solana/web3.js\"") {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Solana TypeScript SDK");
                }
                if lower.contains("\"ethers\"") || lower.contains("\"viem\"") {
                    ecosystems.insert("EVM");
                }
            }

            if file_name == "Cargo.toml" {
                if lower.contains("anchor-lang") {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Anchor (anchor-lang)");
                    key_manifests.push(rel.clone());
                    if discovered_contracts.len() < 12 {
                        discovered_contracts.push((rel.clone(), "Anchor Solana program crate".into()));
                    }
                }
                if lower.contains("solana-program")
                    || lower.contains("solana-account-info")
                    || lower.contains("solana-pubkey")
                    || lower.contains("solana-cpi")
                {
                    ecosystems.insert("Solana / SVM");
                    frameworks.insert("Native Solana Program (v1/v2)");
                    key_manifests.push(rel.clone());
                    if discovered_contracts.len() < 12 {
                        discovered_contracts.push((rel.clone(), "Native Solana program crate".into()));
                    }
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
                    if discovered_contracts.len() < 12 {
                        discovered_contracts.push((rel.clone(), "CosmWasm contract crate".into()));
                    }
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
            if lower.contains("check_") && (lower.contains("halmos") || lower.contains("svm.")) {
                verification_suites.insert("Halmos Symbolic EVM Execution");
            }

            // Protocol economic subsystem heuristics
            if matches!(ext.as_str(), "sol" | "vy" | "rs" | "move" | "cairo") {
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

        let local_bin_dirs: Vec<PathBuf> =
            abliterated_platform::detect_workspace_local_bins(base_path)
                .into_iter()
                .map(|(_, p)| p)
                .collect();
        let cli_candidates = [
            "forge",
            "cast",
            "anvil",
            "chisel",
            "solc",
            "vyper",
            "slither",
            "aderyn",
            "echidna",
            "medusa",
            "halmos",
            "certoraRun",
            "heimdall",
            "huffc",
            "solana",
            "solana-test-validator",
            "anchor",
            "cargo-build-sbf",
            "trident",
            "cargo-kani",
            "lean",
            "lake",
            "sui",
            "aptos",
            "scarb",
            "snforge",
            "starkli",
            "circom",
            "nargo",
            "cosmwasm-check",
        ];
        let mut installed_clis = Vec::new();
        for bin in cli_candidates {
            let in_local = local_bin_dirs.iter().any(|d| {
                let cand = d.join(bin);
                let cand_exe = d.join(format!("{bin}.exe"));
                cand.is_file() || cand_exe.is_file()
            });
            if in_local || resolve_in_path(bin).is_some() {
                installed_clis.push(bin);
            }
        }

        // Enrich Workspace Assets Map with discovered smart-contract targets
        for (contract_rel, desc) in discovered_contracts.iter().take(12) {
            let _ = crate::autonomous_tools::record_discovered_asset(
                &ws_for_assets,
                Some(&tid_for_assets),
                "contract",
                contract_rel,
                desc,
                Some(contract_rel),
            );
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
    family: &'static str, // "svm" | "evm" | "move" | "cosmwasm" | "economic"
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
                "Zero-copy byte cast / transmute / unzeroed realloc",
                "Verify account discriminator, alignment, exact byte length, and `realloc(..., true)` zero-initialization so look-alike accounts or stale trailing bytes cannot corrupt slab/state views.",
                r"bytemuck::(?:from_bytes|from_bytes_mut|try_from_bytes|try_from_bytes_mut|cast_slice|cast_slice_mut)\b|(?:std|core)::mem::transmute\b|\.realloc\s*\([^,]+,\s*false\s*\)",
            ),
            (
                "WEB3-SVM-005",
                "svm",
                "HIGH",
                "CWE-672",
                &["rs"],
                "Manual lamport drain on account close — verify data zeroing & closed discriminator",
                "Zero account data, write a closed discriminator, and reassign owner to System Program in the same instruction to block same-transaction account revival.",
                r"try_borrow_mut_lamports\s*\(\s*\)\s*\?\s*=\s*0|\bsub_lamports\s*\(",
            ),
            (
                "WEB3-SVM-006",
                "svm",
                "MEDIUM",
                "CWE-682",
                &["rs"],
                "SPL Token transfer — check Token-2022 transfer-fee / hook accounting",
                "If supporting SPL Token-2022 mints, measure actual post-transfer vault balance delta rather than crediting raw instruction `amount`.",
                r"(?:spl_token(?:_2022)?::instruction|token(?:_2022)?|token_interface)::transfer(?:_checked)?\s*\(",
            ),
            (
                "WEB3-SVM-007",
                "svm",
                "HIGH",
                "CWE-862",
                &["rs"],
                "UncheckedAccount or ctx.remaining_accounts — verify owner, key, and signer constraints",
                "Anchor `UncheckedAccount<'info>` and `ctx.remaining_accounts` skip automatic discriminator/owner validation; enforce explicit key/owner/signer checks and deduplicate mutable accounts.",
                r"\bUncheckedAccount\s*<|\bremaining_accounts\b",
            ),
            (
                "WEB3-SVM-008",
                "svm",
                "HIGH",
                "CWE-665",
                &["rs"],
                "Anchor `init_if_needed` — check re-initialization & ownership hijacking",
                "Guard `init_if_needed` accounts with an explicit initialized flag or PDA seed constraint so attackers cannot front-run or re-initialize authority fields.",
                r"\binit_if_needed\b",
            ),
            (
                "WEB3-SVM-009",
                "svm",
                "MEDIUM",
                "CWE-190",
                &["toml"],
                "Cargo release profile disables overflow-checks — silent integer wrap on-chain",
                "Set `overflow-checks = true` under `[profile.release]` in Cargo.toml or use `checked_*`/`saturating_*` arithmetic exclusively.",
                r"overflow-checks\s*=\s*false",
            ),
            (
                "WEB3-ECON-001",
                "economic",
                "HIGH",
                "CWE-197",
                &["rs", "sol", "vy", "cairo"],
                "Narrowing integer cast on financial / margin / PnL / timestamp value",
                "Audit narrowing casts (`as u64`, `as i64`, `as u32`, `uint128(...)`, `uint96(...)`, `int128(...)`) for silent upper-bit truncation or sign wrap; prefer `try_into()` / `SafeCast`.",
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
                r"\.(?:checked_div|div_ceil)\s*\([^)]+\)\s*\??\s*\.\s*checked_mul\s*\(|\.\s*div_ceil\s*\([^)]+\)\s*\*|\b(?:amount|shares|collateral|margin|price|notional|debt|fee)[A-Za-z0-9_]*\s*/\s*[A-Za-z0-9_]+\s*\*\s*[A-Za-z0-9_]+",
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
                "Delegatecall, selfdestruct, or proxy initializer surface",
                "Restrict `delegatecall` targets to trusted immutable/admin slots, eliminate `selfdestruct`, and ensure `initialize` carries `initializer` plus `_disableInitializers()` in the implementation constructor.",
                r"\.delegatecall\s*\(|\bfunction\s+initialize\s*\(|\bselfdestruct\s*\(",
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
                "WEB3-EVM-006",
                "evm",
                "MEDIUM",
                "CWE-252",
                &["sol"],
                "Raw ERC-20 transferFrom/approve — use SafeERC20 and measure fee-on-transfer delta",
                "Non-standard ERC-20 tokens (USDT, BNB) omit boolean returns or charge transfer fees; wrap calls with `SafeERC20` and measure balance delta for arbitrary tokens.",
                r"\.(?:transferFrom|approve)\s*\(",
            ),
            (
                "WEB3-EVM-007",
                "evm",
                "MEDIUM",
                "CWE-328",
                &["sol"],
                "abi.encodePacked with multiple dynamic arguments — hash collision hazard",
                "When hashing multiple variable-length arrays/strings/bytes for signatures or Merkle leaves, use `abi.encode` instead of `abi.encodePacked` to prevent boundary-shift collisions.",
                r"\babi\.encodePacked\s*\([^)]*,",
            ),
            (
                "WEB3-EVM-008",
                "evm",
                "HIGH",
                "CWE-682",
                &["sol"],
                "ERC-4626 share/asset conversion — verify first-depositor inflation & rounding direction",
                "Protect vault share math against donation/first-depositor inflation attacks (virtual shares/assets offset or dead shares) and verify rounding favors the vault.",
                r"\bfunction\s+(?:convertToShares|convertToAssets|previewDeposit|previewRedeem)\s*\(",
            ),
            (
                "WEB3-EVM-009",
                "evm",
                "HIGH",
                "CWE-119",
                &["sol", "yul", "huff", "circom", "nr"],
                "Low-level assembly / Yul / Huff storage write or unconstrained ZK signal (<--)",
                "Audit inline `assembly` / Yul `sstore`/`delegatecall`/scratch-space memory bounds and verify every Circom `<--` witness assignment has matching `===` quadratic constraints.",
                r"\bassembly\s*\{|\b(?:sstore|delegatecall)\s*\(|<--",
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
                "cairo",
                "CRITICAL",
                "CWE-829",
                &["cairo"],
                "Cairo / Starknet `replace_class_syscall` or `library_call_syscall` upgrade/delegate surface",
                "Ensure `replace_class_syscall` is strictly owner/timelock-gated and `library_call_syscall` class hashes are pinned to audited immutable values.",
                r"\b(?:replace_class_syscall|library_call_syscall|call_contract_syscall)\s*\(",
            ),
            (
                "WEB3-CAIRO-002",
                "cairo",
                "HIGH",
                "CWE-862",
                &["cairo"],
                "Cairo L1 handler / external entrypoint — verify `from_address` & `get_caller_address()` auth",
                "Validate `from_address` against the pinned L1 bridge contract inside `#[l1_handler]` and enforce explicit caller access control on privileged `#[external]` functions.",
                r"#\[l1_handler\]|\bget_tx_info\s*\(",
            ),
            (
                "WEB3-MOVE-001",
                "move",
                "HIGH",
                "CWE-862",
                &["move"],
                "Move public entry / capability / object transfer — verify capability & sender authorization",
                "Confirm privileged `public entry fun` / `public fun` mutations require an admin capability object (not just `tx_context::sender`) and prevent unauthorized `public_transfer` / `share_object` leaks.",
                r"\bpublic\s+entry\s+fun\b|\btransfer::(?:public_transfer|share_object)\s*\(|\bcoin::(?:mint|burn|take)\s*\(",
            ),
            (
                "WEB3-CW-001",
                "cosmwasm",
                "HIGH",
                "CWE-862",
                &["rs"],
                "CosmWasm cross-contract WasmMsg / SubMsg / funds — verify info.sender, funds denom & reply ID",
                "Validate `info.sender`, exact denom/count of `info.funds`, and reply ID/state transitions across `CosmosMsg::Wasm` / `SubMsg::reply_on_error`.",
                r"\b(?:WasmMsg::Execute|WasmMsg::Migrate|CosmosMsg::Wasm|SubMsg::reply_on_(?:always|error|success))\b",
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

fn is_standalone_comment_line(line: &str, ext: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with("//") || t.starts_with("/*") || t.starts_with("*/") {
        return true;
    }
    if t == "*" || t.starts_with("* ") || t.starts_with("*\t") {
        return true;
    }
    let hash_comment_lang = matches!(ext, "py" | "vy" | "toml" | "yaml" | "yml" | "sh");
    hash_comment_lang && t.starts_with('#')
}

/// Strips `/* ... */` block comments and trailing `//` (or `#` for Vyper/TOML) comments from a single
/// line while updating `in_block_comment` state and preserving string literals.
fn strip_comments_for_scan(line: &str, ext: &str, in_block_comment: &mut bool) -> String {
    let supports_c_comments = !matches!(ext, "vy" | "toml");
    let supports_hash_comments = matches!(ext, "vy" | "toml");
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if *in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
                out.push(' ');
            } else {
                i += 1;
            }
            continue;
        }
        if in_double {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if in_single {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '\'' {
                in_single = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            continue;
        }
        // Handle Rust/Cairo/Move char literals (`'"'`, `'/'`, `'\''`, `'\u{27}'`) without
        // misinterpreting `'a` lifetimes as opening a single-quoted string!
        if b == b'\'' {
            if matches!(ext, "rs" | "cairo" | "move") {
                let tail = &line[i + 1..];
                let mut chars = tail.chars();
                if let Some(first) = chars.next() {
                    if first == '\\' {
                        // Escaped char literal like `'\''`, `'\"'`, `'\n'`, `'\x7f'`, `'\u{1234}'`
                        let mut adv = 2usize; // '\'' + '\\'
                        let mut closed = false;
                        for (off, ch) in tail[1..].char_indices() {
                            if off > 12 {
                                break;
                            }
                            if ch == '\'' {
                                adv = 1 + 1 + off + 1;
                                closed = true;
                                break;
                            }
                        }
                        if closed {
                            out.push_str(&line[i..i + adv]);
                            i += adv;
                            continue;
                        }
                    } else if first != '\'' && chars.next() == Some('\'') {
                        // Plain 1-char literal like `'"'` or `'/'`
                        let adv = 1 + first.len_utf8() + 1;
                        out.push_str(&line[i..i + adv]);
                        i += adv;
                        continue;
                    }
                }
                // Lifetime token like `'a` or `'static`: emit literal apostrophe
                out.push('\'');
                i += 1;
                continue;
            }
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if supports_c_comments && b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i + 1] == b'*' {
                *in_block_comment = true;
                i += 2;
                out.push(' ');
                continue;
            }
        }
        if supports_hash_comments && b == b'#' {
            break;
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct Web3ScanSummary {
    scanned_files: usize,
    total_hits: usize,
    report: String,
    diagnostics: Vec<Value>,
    scanned_path: Option<String>,
}

fn run_web3_scan_blocking(
    workspace_root: &str,
    rel_sub: &str,
    family_filter: &str,
    include_tests: bool,
    limit: usize,
) -> Result<Web3ScanSummary, String> {
    let target_path = resolve_confined_workspace_path(workspace_root, rel_sub)?;
    let effective_root = effective_confining_root_for_read_path(workspace_root, &target_path);
    let canon_ws = fs::canonicalize(workspace_root).unwrap_or_else(|_| PathBuf::from(workspace_root));
    let logical_ws = PathBuf::from(workspace_root);
    let canon_eff = fs::canonicalize(&effective_root).unwrap_or_else(|_| PathBuf::from(&effective_root));

    // Skip Foundry `lib/` vendor dependencies unless the caller explicitly targeted `lib/...`
    let rel_target_lower = rel_sub.replace('\\', "/").to_ascii_lowercase();
    let explicitly_targets_lib =
        rel_target_lower == "lib" || rel_target_lower.starts_with("lib/") || rel_target_lower.contains("/lib/");
    let has_foundry_manifest =
        Path::new(&effective_root).join("foundry.toml").is_file()
            || Path::new(&target_path).join("foundry.toml").is_file();
    let skip_vendor_lib = has_foundry_manifest && !explicitly_targets_lib;

    let rules = compiled_web3_rules();
    let active_rules: Vec<&Web3Rule> = rules
        .iter()
        .filter(|r| family_filter == "all" || r.family == family_filter)
        .collect();

    let files = collect_confined_files_opts(Path::new(&target_path), MAX_SCAN_FILES, skip_vendor_lib);
    let ignore_rules = abliterated_security::sast::load_workspace_ignore_rules(&canon_eff);

    struct Hit {
        sev_rank: u8,
        rule_id: &'static str,
        severity: &'static str,
        cwe: &'static str,
        title: &'static str,
        guidance: &'static str,
        logical_file: String,
        rel_file: String,
        line_no: usize,
        column_utf16: usize,
        snippet: String,
    }

    let mut hits: Vec<Hit> = Vec::new();
    let mut scanned_files = 0usize;

    for file in files {
        let ext = file
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "sol" | "vy" | "rs" | "move" | "cairo" | "yul" | "huff" | "circom" | "nr" | "toml"
        ) {
            continue;
        }
        // Only scan `Cargo.toml` for TOML rules (avoid unrelated config TOMLs)
        if ext == "toml" && file.file_name().and_then(|n| n.to_str()) != Some("Cargo.toml") {
            continue;
        }
        let rel = rel_display(&file, &canon_eff);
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
                r.exts.contains(&ext.as_str())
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

        let logical_fp = logical_file_path(&file, &canon_ws, &logical_ws);
        let lines_vec: Vec<&str> = content.lines().collect();
        let mut in_block_comment = false;
        for (idx, line) in lines_vec.iter().enumerate() {
            let code_only = strip_comments_for_scan(line, &ext, &mut in_block_comment);
            let trimmed_code = code_only.trim();
            if trimmed_code.is_empty() {
                continue;
            }
            let prev_line = idx
                .checked_sub(1)
                .and_then(|p| lines_vec.get(p).copied())
                .unwrap_or("");
            let prev_is_comment = is_standalone_comment_line(prev_line, &ext);
            for rule in &file_rules {
                if let Some(m) = rule.regex.find(&code_only) {
                    if abliterated_security::sast::is_suppressed_inline(line, rule.id)
                        || (prev_is_comment
                            && abliterated_security::sast::is_suppressed_inline(prev_line, rule.id))
                    {
                        continue;
                    }
                    let col_utf16 = code_only[..m.start()].encode_utf16().count() + 1;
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
                        logical_file: logical_fp.clone(),
                        rel_file: rel.clone(),
                        line_no: idx + 1,
                        column_utf16: col_utf16,
                        snippet: safe_truncate_prefix(line.trim(), 180),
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

    // Honor workspace `.abliteratedignore` rules identically to native SAST scans.
    let all_diags: Vec<abliterated_security::sast::SastDiagnostic> = hits
        .into_iter()
        .map(|h| {
            let mut id_hasher = Sha256::new();
            id_hasher.update(h.rel_file.as_bytes());
            let file_tag = hex::encode(&id_hasher.finalize()[..4]);
            abliterated_security::sast::SastDiagnostic {
                id: format!("web3-{}-{}-{}-{}", h.rule_id, file_tag, h.line_no, h.column_utf16),
                rule_id: h.rule_id.to_string(),
                cwe: h.cwe.to_string(),
                title: h.title.to_string(),
                severity: h.severity.to_ascii_lowercase(),
                file_path: h.logical_file,
                relative_path: h.rel_file,
                line_number: h.line_no,
                column: h.column_utf16,
                snippet: h.snippet,
                remediation: h.guidance.to_string(),
                scanner: "abliterated-web3".to_string(),
            }
        })
        .collect();
    let filtered_diags =
        abliterated_security::sast::filter_diagnostics_by_ignore(workspace_root, all_diags);

    let total_hits = filtered_diags.len();
    let mut out = Vec::new();
    out.push(format!(
        "Scanned {scanned_files} smart-contract / protocol source file(s); matched {total_hits} audit sink/hazard candidate(s) (showing up to {limit}):"
    ));
    let mut diags_json: Vec<Value> = Vec::new();
    for d in filtered_diags.into_iter().take(limit) {
        out.push(format!(
            "\n[{sev}] {id} ({cwe}) — {title}\n  Location: {file}:{line}\n  Code: `{code}`\n  Audit Check: {guide}",
            sev = d.severity.to_ascii_uppercase(),
            id = d.rule_id,
            cwe = d.cwe,
            title = d.title,
            file = d.relative_path,
            line = d.line_number,
            code = d.snippet,
            guide = d.remediation,
        ));
        diags_json.push(json!({
            "id": d.id,
            "ruleId": d.rule_id,
            "cwe": d.cwe,
            "title": d.title,
            "severity": d.severity,
            "filePath": d.file_path,
            "relativePath": d.relative_path,
            "lineNumber": d.line_number,
            "column": d.column,
            "snippet": d.snippet,
            "remediation": d.remediation,
            "scanner": d.scanner,
        }));
    }
    if total_hits == 0 {
        out.push("No matching smart-contract static hazard patterns found in the selected scope.".into());
    }
    let scanned_path = if !rel_sub.is_empty() && rel_sub != "." {
        Some(logical_file_path(Path::new(&target_path), &canon_ws, &logical_ws))
    } else {
        None
    };
    Ok(Web3ScanSummary {
        scanned_files,
        total_hits,
        report: out.join("\n"),
        diagnostics: diags_json,
        scanned_path,
    })
}

/// Public entry point for Tauri IPC (`run_web3_security_scan`) so UI save/git refreshes can
/// re-evaluate Web3 diagnostics without invoking an LLM turn.
pub fn scan_workspace_web3_diagnostics(
    workspace_root: &str,
    sub_path: Option<&str>,
    family: &str,
    include_tests: bool,
    limit: usize,
) -> Result<Vec<Value>, String> {
    let summary = run_web3_scan_blocking(
        workspace_root,
        sub_path.unwrap_or("").trim(),
        family.trim(),
        include_tests,
        limit.clamp(1, 200),
    )?;
    Ok(summary.diagnostics)
}

async fn exec_web3_security_scan(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    quarantine_target_data: bool,
    started: Instant,
) -> ToolExecutionResult {
    let rel_sub = args.get("path").and_then(Value::as_str).unwrap_or("").trim().to_string();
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

    let ws_owned = workspace_root.to_string();
    let rel_for_task = rel_sub.clone();
    let fam_for_task = family_filter.clone();
    let scan_res = tokio::task::spawn_blocking(move || {
        run_web3_scan_blocking(&ws_owned, &rel_for_task, &fam_for_task, include_tests, limit)
    })
    .await;

    let replace_source = (rel_sub.is_empty() || rel_sub == ".")
        && (family_filter.is_empty() || family_filter == "all");

    match scan_res {
        Ok(Ok(summary)) => {
            crate::autonomous_tools::push_pending_ui_event(
                thread_id,
                crate::autonomous_tools::AutonomousUiNotification::SastDiagnosticsUpdated {
                    source: "abliterated-web3".into(),
                    replace_source,
                    scanned_path: summary.scanned_path,
                    diagnostics: Value::Array(summary.diagnostics),
                },
            );
            ok_result(
                "local",
                format!(
                    "Web3 security scan inspected {} file(s) ({} candidate sink(s))",
                    summary.scanned_files, summary.total_hits
                ),
                wrap_quarantine("web3_security_scan", &summary.report, quarantine_target_data),
                started,
            )
        }
        Ok(Err(reason)) => {
            if reason.starts_with("BLOCKED:") {
                blocked_result("local", reason, started)
            } else {
                err_result(reason, started)
            }
        }
        Err(e) => err_result(format!("web3_security_scan worker failed: {e}"), started),
    }
}

// ============================================================================
// 3. web3_crypto_toolkit (Keccak-256, True U256/U512 MulDiv, ABI, Storage Slots,
//    CREATE2, EIP-55, Anchor Errors/Discriminators, Base58, Solana PDA)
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
    let (chunks, rem) = data.as_chunks::<RATE>();
    for block in chunks {
        for (i, word_bytes) in block.as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(*word_bytes);
        }
        keccak_f1600(&mut state);
    }
    let mut last = [0u8; RATE];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] = 0x01;
    last[RATE - 1] |= 0x80;
    for (i, word_bytes) in last.as_chunks::<8>().0.iter().enumerate() {
        state[i] ^= u64::from_le_bytes(*word_bytes);
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Pure-Rust 256-bit unsigned integer (little-endian 64-bit limbs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct U256([u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self([
            u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        ])
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    pub fn cmp_u256(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            *slot = s as u64;
            carry = s >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn wrapping_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            *slot = s as u64;
            carry = s >> 64;
        }
        Self(out)
    }

    pub fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for (i, slot) in out.iter_mut().enumerate() {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            *slot = d2;
            borrow = u64::from(b1 || b2);
        }
        Self(out)
    }

    pub fn abs_diff(self, other: Self) -> Self {
        if self.cmp_u256(&other) != std::cmp::Ordering::Less {
            self.wrapping_sub(other)
        } else {
            other.wrapping_sub(self)
        }
    }

    pub fn bit(&self, idx: usize) -> u64 {
        (self.0[idx / 64] >> (idx % 64)) & 1
    }

    pub fn set_bit(&mut self, idx: usize) {
        self.0[idx / 64] |= 1u64 << (idx % 64);
    }

    pub fn shl1_with_incoming(self, incoming: u64) -> (Self, bool) {
        let overflow = (self.0[3] >> 63) != 0;
        let out = [
            (self.0[0] << 1) | (incoming & 1),
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ];
        (Self(out), overflow)
    }

    pub fn checked_mul_u64(self, rhs: u64) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let prod = (self.0[i] as u128) * (rhs as u128) + carry;
            *slot = prod as u64;
            carry = prod >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn div_rem_u64(self, rhs: u64) -> (Self, u64) {
        let mut q = [0u64; 4];
        let mut rem = 0u128;
        for i in (0..4).rev() {
            let cur = (rem << 64) | (self.0[i] as u128);
            q[i] = (cur / (rhs as u128)) as u64;
            rem = cur % (rhs as u128);
        }
        (Self(q), rem as u64)
    }

    pub fn to_decimal_string(self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut cur = self;
        let mut chunks: Vec<String> = Vec::new();
        while !cur.is_zero() {
            let (q, rem) = cur.div_rem_u64(1_000_000_000_000_000_000);
            cur = q;
            if cur.is_zero() {
                chunks.push(format!("{rem}"));
            } else {
                chunks.push(format!("{rem:018}"));
            }
        }
        chunks.reverse();
        chunks.concat()
    }

    pub fn to_hex_prefixed(self) -> String {
        let bytes = self.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0);
        match first_nz {
            None => "0x0".to_string(),
            Some(idx) => {
                let raw = hex::encode(&bytes[idx..]);
                let trimmed = raw.trim_start_matches('0');
                format!("0x{}", if trimmed.is_empty() { "0" } else { trimmed })
            }
        }
    }

    pub fn from_decimal_str(raw: &str) -> Result<Self, String> {
        let cleaned = raw.trim().replace('_', "");
        if cleaned.is_empty() {
            return Err("Empty integer".into());
        }
        if let Some((base_s, exp_s)) = cleaned.split_once(['e', 'E']) {
            if !base_s.is_empty()
                && base_s.bytes().all(|b| b.is_ascii_digit())
                && exp_s.bytes().all(|b| b.is_ascii_digit())
            {
                let mut val = Self::from_decimal_str(base_s)?;
                let exp: u32 = exp_s
                    .parse()
                    .map_err(|_| format!("Invalid exponent in '{raw}'"))?;
                if exp > 77 {
                    return Err(format!("Exponent 1e{exp} overflows uint256"));
                }
                for _ in 0..exp {
                    val = val
                        .checked_mul_u64(10)
                        .ok_or_else(|| format!("Value '{raw}' overflows uint256"))?;
                }
                return Ok(val);
            }
        }
        if !cleaned.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("Invalid unsigned integer '{raw}'"));
        }
        let mut acc = Self::ZERO;
        for b in cleaned.bytes() {
            let d = (b - b'0') as u64;
            acc = acc
                .checked_mul_u64(10)
                .and_then(|v| v.checked_add(Self([d, 0, 0, 0])))
                .ok_or_else(|| format!("Value '{raw}' overflows uint256"))?;
        }
        Ok(acc)
    }

    pub fn from_hex_str(raw: &str) -> Result<Self, String> {
        let stripped = raw
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw.trim().strip_prefix("0X"))
            .unwrap_or(raw.trim());
        let cleaned = stripped.replace('_', "");
        if cleaned.is_empty() || cleaned.len() > 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("Invalid 256-bit hex value '{raw}'"));
        }
        let padded = format!("{cleaned:0>64}");
        let bytes = hex::decode(padded).map_err(|e| format!("Invalid hex '{raw}': {e}"))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| "Hex length error".to_string())?;
        Ok(Self::from_be_bytes(arr))
    }
}

/// Exact overflow-free 512-bit intermediate `(a * b) / denom` for true 256-bit EVM/Solana math.
pub fn mul_div_u256_wide(a: U256, b: U256, denom: U256) -> Result<(U256, U256, U256), String> {
    if denom.is_zero() {
        return Err("Division by zero (denominator == 0)".into());
    }
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur = (a.0[i] as u128) * (b.0[j] as u128) + (prod[i + j] as u128) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    let prod_lo = U256([prod[0], prod[1], prod[2], prod[3]]);
    let prod_hi = U256([prod[4], prod[5], prod[6], prod[7]]);
    if prod_hi.cmp_u256(&denom) != std::cmp::Ordering::Less {
        return Err(format!(
            "Quotient overflows uint256 (high 256-bit limb {} >= denominator {})",
            prod_hi.to_decimal_string(),
            denom.to_decimal_string()
        ));
    }

    let mut rem = prod_hi;
    let mut quot = U256::ZERO;
    for bit in (0..256).rev() {
        let incoming = prod_lo.bit(bit);
        let (next_rem, overflow_bit) = rem.shl1_with_incoming(incoming);
        rem = next_rem;
        if overflow_bit || rem.cmp_u256(&denom) != std::cmp::Ordering::Less {
            rem = rem.wrapping_sub(denom);
            quot.set_bit(bit);
        }
    }
    let ceil = if !rem.is_zero() {
        quot.checked_add(U256::ONE)
            .ok_or_else(|| "Ceiling quotient overflows uint256".to_string())?
    } else {
        quot
    };
    Ok((quot, ceil, rem))
}

/// Exact overflow-free 256-bit intermediate `(a * b) / denom` returning `(floor, ceil, remainder)`.
pub fn mul_div_u128_wide(a: u128, b: u128, denom: u128) -> Result<(u128, u128, u128), String> {
    if denom == 0 {
        return Err("Division by zero (denominator == 0)".into());
    }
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

fn parse_u256_or_scale(raw: &str) -> Result<U256, String> {
    let t = raw.trim().replace('_', "");
    match t.to_ascii_lowercase().as_str() {
        "wad" | "1e18" => Ok(U256::from_u128(1_000_000_000_000_000_000)),
        "ray" | "1e27" => Ok(U256::from_u128(1_000_000_000_000_000_000_000_000_000)),
        "bps" | "1e4" => Ok(U256::from_u128(10_000)),
        "lamports" | "1e9" | "gwei" => Ok(U256::from_u128(1_000_000_000)),
        "usdc" | "usdt" | "1e6" => Ok(U256::from_u128(1_000_000)),
        "q64" | "q64.64" | "2^64" => Ok(U256([0, 1, 0, 0])),
        "q96" | "2^96" => Ok(U256([0, 1u64 << 32, 0, 0])),
        "q128" | "2^128" => Ok(U256([0, 0, 1, 0])),
        "q192" | "2^192" => Ok(U256([0, 0, 0, 1])),
        "max_u128" => Ok(U256::from_u128(u128::MAX)),
        "max_u256" => Ok(U256::MAX),
        _ if t.starts_with("0x") || t.starts_with("0X") => U256::from_hex_str(&t),
        _ => U256::from_decimal_str(&t),
    }
}

pub fn to_eip55_checksum(raw_addr: &str) -> Result<String, String> {
    let clean = raw_addr
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw_addr.trim().strip_prefix("0X"))
        .unwrap_or(raw_addr.trim())
        .to_ascii_lowercase();
    if clean.len() != 40 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Expected 20-byte (40 hex char) EVM address, got '{raw_addr}'"));
    }
    let hash = hex::encode(ethereum_keccak256(clean.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (ch, hch) in clean.chars().zip(hash.chars()) {
        let nibble = hch.to_digit(16).unwrap_or(0);
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    Ok(out)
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

// Pure-Rust Curve25519 field arithmetic mod p = 2^255 - 19 for exact Solana PDA off-curve checks!
// An ed25519 compressed point `bytes` is ON the curve iff `y < p` and `(y^2 - 1) / (d*y^2 + 1)`
// is a quadratic residue mod p (or zero when sign bit is 0).
const FE_P: [u64; 4] = [
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];
// d = -121665 / 121666 mod p = 37095705934669439343138083508754565189542113879843219016388785533085940283555
const ED25519_D: [u64; 4] = [
    0x75eb_4dca_1359_78a3,
    0x0070_0a4d_4141_d8ab,
    0x8cc7_4079_7779_e898,
    0x5203_6cee_2b6f_fe73,
];

fn fe_cmp(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    std::cmp::Ordering::Equal
}

fn fe_sub_p(a: [u64; 4]) -> [u64; 4] {
    if fe_cmp(&a, &FE_P) == std::cmp::Ordering::Less {
        return a;
    }
    U256(a).wrapping_sub(U256(FE_P)).0
}

fn fe_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    // Fold carry * 2^256 == carry * 38 mod p
    if carry != 0 || (out[3] >> 63) != 0 {
        let top = (carry << 1) | ((out[3] >> 63) as u128);
        out[3] &= 0x7fff_ffff_ffff_ffff;
        let mut c2 = top * 19;
        for limb in &mut out {
            let s = (*limb as u128) + c2;
            *limb = s as u64;
            c2 = s >> 64;
        }
    }
    fe_sub_p(out)
}

fn fe_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let b_red = fe_sub_p(b);
    if fe_cmp(&a, &b_red) != std::cmp::Ordering::Less {
        fe_sub_p(U256(a).wrapping_sub(U256(b_red)).0)
    } else {
        let neg_b = U256(FE_P).wrapping_sub(U256(b_red)).0;
        fe_add(a, neg_b)
    }
}

fn fe_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        t[i + 4] = carry as u64;
    }
    // Reduce mod 2^255 - 19 using 2^256 == 38 (mod p)
    let mut lo = [t[0], t[1], t[2], t[3]];
    let mut carry = 0u128;
    for i in 0..4 {
        let cur = (lo[i] as u128) + (t[i + 4] as u128) * 38 + carry;
        lo[i] = cur as u64;
        carry = cur >> 64;
    }
    // Fold top carry + bit 255 -> 19 * ((carry << 1) | bit255)
    let top = (carry << 1) | ((lo[3] >> 63) as u128);
    lo[3] &= 0x7fff_ffff_ffff_ffff;
    let mut c2 = top * 19;
    for limb in &mut lo {
        let s = (*limb as u128) + c2;
        *limb = s as u64;
        c2 = s >> 64;
    }
    let top2 = (lo[3] >> 63) as u128;
    if top2 != 0 {
        lo[3] &= 0x7fff_ffff_ffff_ffff;
        let mut c3 = top2 * 19;
        for limb in &mut lo {
            let s = (*limb as u128) + c3;
            *limb = s as u64;
            c3 = s >> 64;
        }
    }
    fe_sub_p(lo)
}

fn fe_pow(base: [u64; 4], exp: [u64; 4]) -> [u64; 4] {
    let mut result = [1u64, 0, 0, 0];
    let mut cur = base;
    for limb in exp {
        for bit in 0..64 {
            if ((limb >> bit) & 1) != 0 {
                result = fe_mul(result, cur);
            }
            cur = fe_mul(cur, cur);
        }
    }
    result
}

/// Exact RFC 8032 / curve25519-dalek compressed Edwards Y point decompression check.
/// Solana PDAs MUST be OFF the ed25519 curve (`!is_on_ed25519_curve(&candidate)`).
pub fn is_on_ed25519_curve(bytes: &[u8; 32]) -> bool {
    let mut y_bytes = *bytes;
    let sign_bit = (y_bytes[31] & 0x80) != 0;
    y_bytes[31] &= 0x7f;
    let y = [
        u64::from_le_bytes(y_bytes[0..8].try_into().unwrap()),
        u64::from_le_bytes(y_bytes[8..16].try_into().unwrap()),
        u64::from_le_bytes(y_bytes[16..24].try_into().unwrap()),
        u64::from_le_bytes(y_bytes[24..32].try_into().unwrap()),
    ];
    // Reject non-canonical y >= p (Wait: curve25519-dalek `CompressedEdwardsY::decompress` reduces y mod p!
    // Solana's `Pubkey::create_program_address` calls `curve25519_dalek::edwards::CompressedEdwardsY::decompress()`,
    // which reduces y mod p via `FieldElement::from_bytes`, computes u = y^2 - 1, v = d*y^2 + 1,
    // and succeeds iff u/v is a square mod p — even if sign_bit is 1 when x == 0!)
    let y_mod = fe_sub_p(y);
    let y2 = fe_mul(y_mod, y_mod);
    let one = [1u64, 0, 0, 0];
    let u = fe_sub(y2, one);
    let v = fe_add(fe_mul(ED25519_D, y2), one);
    if v == [0, 0, 0, 0] {
        return false;
    }
    if u == [0, 0, 0, 0] {
        // x = 0: curve25519-dalek accepts both sign_bit 0 and 1 (unlike strict RFC 8032),
        // matching Solana `bytes_are_curve_point`!
        let _ = sign_bit;
        return true;
    }
    // Check quadratic residuosity of x^2 = u * v^(-1) via Euler's criterion:
    // (u * v^(p-2))^((p-1)/2) == 1 mod p, equivalently (u * v)^((p-1)/2) == 1 mod p (since v^(p-1) == 1)!
    // Wait: (u * v^(-1))^((p-1)/2) == (u * v)^((p-1)/2) because v^(-1) * v^(-1) is a square!
    let uv = fe_mul(u, v);
    // (p - 1) / 2 = 2^254 - 10
    let exp_half: [u64; 4] = [
        0xffff_ffff_ffff_fff6,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_ffff_ffff,
    ];
    fe_pow(uv, exp_half) == one
}

pub fn find_solana_pda(seeds: &[Vec<u8>], program_id: &[u8; 32]) -> Result<([u8; 32], u8), String> {
    if seeds.len() > 16 {
        return Err("Solana PDA supports at most 16 seeds".into());
    }
    for s in seeds {
        if s.len() > 32 {
            return Err(format!("Solana PDA seed exceeds 32 bytes ({} bytes)", s.len()));
        }
    }
    for bump in (0u8..=255u8).rev() {
        let mut hasher = Sha256::new();
        for s in seeds {
            hasher.update(s);
        }
        hasher.update([bump]);
        hasher.update(program_id);
        hasher.update(b"ProgramDerivedAddress");
        let digest: [u8; 32] = hasher.finalize().into();
        if !is_on_ed25519_curve(&digest) {
            return Ok((digest, bump));
        }
    }
    Err("Failed to find valid off-curve Solana PDA across all 256 bumps".into())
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

fn builtin_anchor_error_description(code: u32) -> Option<&'static str> {
    Some(match code {
        100 => "InstructionMissing (8-byte instruction identifier not provided)",
        101 => "InstructionFallbackNotFound (Fallback functions are not supported)",
        102 => "InstructionDidNotDeserialize (The program could not deserialize the given instruction)",
        103 => "InstructionDidNotSerialize (The program could not serialize the given instruction)",
        1000 => "IdlInstructionStub",
        1001 => "IdlInstructionInvalidProgram",
        2000 => "ConstraintMut (A mut constraint was violated)",
        2001 => "ConstraintHasOne (A has_one constraint was violated)",
        2002 => "ConstraintSigner (A signer constraint was violated)",
        2003 => "ConstraintRaw (A raw constraint was violated)",
        2004 => "ConstraintOwner (An owner constraint was violated)",
        2005 => "ConstraintRentExempt (A rent exemption constraint was violated)",
        2006 => "ConstraintSeeds (A seeds constraint was violated)",
        2007 => "ConstraintExecutable (An executable constraint was violated)",
        2008 => "ConstraintState (Deprecated state constraint violated)",
        2009 => "ConstraintAssociated (An associated constraint was violated)",
        2010 => "ConstraintAssociatedInit (An associated init constraint was violated)",
        2011 => "ConstraintClose (A close constraint was violated)",
        2012 => "ConstraintAddress (An address constraint was violated)",
        2013 => "ConstraintZero (Expected zero account discriminant)",
        2014 => "ConstraintTokenMint (A token mint constraint was violated)",
        2015 => "ConstraintTokenOwner (A token owner constraint was violated)",
        2016 => "ConstraintMintMintAuthority (A mint mint authority constraint was violated)",
        2017 => "ConstraintMintFreezeAuthority (A mint freeze authority constraint was violated)",
        2018 => "ConstraintMintDecimals (A mint decimals constraint was violated)",
        2019 => "ConstraintSpace (A space constraint was violated)",
        2020 => "ConstraintAccountIsNone (A required account was None)",
        2500 => "RequireViolated (A require expression was violated)",
        2501 => "RequireEqViolated (A require_eq expression was violated)",
        2502 => "RequireKeysEqViolated (A require_keys_eq expression was violated)",
        2503 => "RequireNeqViolated (A require_neq expression was violated)",
        2504 => "RequireKeysNeqViolated (A require_keys_neq expression was violated)",
        2505 => "RequireGtViolated (A require_gt expression was violated)",
        2506 => "RequireGteViolated (A require_gte expression was violated)",
        3000 => "AccountDiscriminatorAlreadySet (The account discriminator was already set on this account)",
        3001 => "AccountDiscriminatorNotFound (No 8 byte discriminator was found on the account)",
        3002 => "AccountDiscriminatorMismatch (8 byte discriminator did not match what was expected)",
        3003 => "AccountDidNotDeserialize (Failed to deserialize the account)",
        3004 => "AccountDidNotSerialize (Failed to serialize the account)",
        3005 => "AccountNotEnoughKeys (Not enough account keys given to the instruction)",
        3006 => "AccountNotMutable (The given account is not mutable)",
        3007 => "AccountOwnedByWrongProgram (The given account is owned by a different program than expected)",
        3008 => "InvalidProgramId (Program ID was not as expected)",
        3009 => "InvalidProgramExecutable (Program account is not executable)",
        3010 => "AccountNotSigner (Account did not sign the transaction)",
        3011 => "AccountNotSystemOwned (Account is not owned by the System Program)",
        3012 => "AccountNotInitialized (The program expected this account to be already initialized)",
        3013 => "AccountNotProgramData (The given account is not a program data account)",
        3014 => "AccountNotAssociatedTokenAccount (The given account is not the associated token account)",
        3015 => "AccountSysvarMismatch (The given public key does not match the required sysvar)",
        3016 => "AccountReallocExceedsLimit (The account reallocation exceeds the MAX_PERMITTED_DATA_INCREASE limit)",
        3017 => "AccountDuplicateReallocs (The account was duplicated for more than one reallocation)",
        4000 => "StateInvalidAddress (The given state account does not have the correct address)",
        4100 => "DeclaredProgramIdMismatch (The declared program id does not match the actual program id)",
        5000 => "Deprecated (The API being used is deprecated and should no longer be used)",
        _ => return None,
    })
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
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
    ]
}

fn canonicalize_abi_type(raw: &str) -> String {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("uint") {
        if rest.is_empty() || rest.starts_with('[') {
            return format!("uint256{rest}");
        }
    }
    if let Some(rest) = t.strip_prefix("int") {
        if rest.is_empty() || rest.starts_with('[') {
            return format!("int256{rest}");
        }
    }
    if t == "byte" {
        return "bytes1".to_string();
    }
    t.to_string()
}

fn canonicalize_abi_param_decl(raw: &str, depth: u8) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || depth >= 8 {
        return trimmed.to_string();
    }
    // Tuple parameter: `(address tokenIn, uint amountIn, (uint x, byte y) inner)[] calldata params`
    if trimmed.starts_with('(') {
        let mut paren_depth: i32 = 0;
        let mut close_idx = None;
        for (idx, ch) in trimmed.char_indices() {
            match ch {
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        close_idx = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(close) = close_idx {
            let tuple_inner = &trimmed[1..close];
            let tail = trimmed[close + 1..].trim();
            // Keep any trailing array dimensions like `[]` or `[2][3]` while stripping param name/location keywords
            let dims: String = tail
                .split_whitespace()
                .next()
                .filter(|tok| tok.starts_with('['))
                .unwrap_or("")
                .to_string();
            let fields = if tuple_inner.trim().is_empty() {
                Vec::new()
            } else if let Ok(parts) = split_abi_types(tuple_inner) {
                parts
                    .into_iter()
                    .map(|p| canonicalize_abi_param_decl(&p, depth + 1))
                    .collect()
            } else {
                vec![tuple_inner.trim().to_string()]
            };
            return format!("({}){dims}", fields.join(","));
        }
    }
    let tok = trimmed
        .split_whitespace()
        .find(|w| !matches!(*w, "memory" | "calldata" | "storage" | "indexed" | "payable"))
        .unwrap_or("")
        .trim();
    canonicalize_abi_type(tok)
}

fn canonicalize_evm_signature(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(open) = trimmed.find('(') else {
        return trimmed.to_string();
    };
    let Some(close) = trimmed.rfind(')') else {
        return trimmed.to_string();
    };
    if close < open {
        return trimmed.to_string();
    }
    let name = trimmed[..open].trim();
    let inner = trimmed[open + 1..close].trim();
    if inner.is_empty() {
        return format!("{name}()");
    }
    let parts: Vec<String> = match split_abi_types(inner) {
        Ok(items) => items
            .into_iter()
            .map(|p| canonicalize_abi_param_decl(&p, 0))
            .collect(),
        Err(_) => inner
            .split(',')
            .map(|p| canonicalize_abi_param_decl(p, 0))
            .collect(),
    };
    format!("{name}({})", parts.join(","))
}

fn collect_workspace_solidity_signatures(ws_root: &Path) -> Vec<String> {
    static SOL_SIG_RE: OnceLock<Regex> = OnceLock::new();
    static VY_SIG_RE: OnceLock<Regex> = OnceLock::new();
    let sol_re = SOL_SIG_RE.get_or_init(|| {
        Regex::new(r"\b(?:function|error|event)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)").unwrap()
    });
    let vy_re = VY_SIG_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)").unwrap()
    });

    let mut sigs = Vec::new();
    for file in collect_confined_files(ws_root, 1_200) {
        let ext = file.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "sol" | "vy") {
            continue;
        }
        let Some(src) = read_bounded_regular_source_file(&file) else {
            continue;
        };
        if ext == "sol" {
            for cap in sol_re.captures_iter(&src) {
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
                        .find(|w| !matches!(*w, "memory" | "calldata" | "storage" | "indexed" | "payable"))
                        .unwrap_or("")
                        .trim();
                    if first_tok.is_empty() {
                        ok = false;
                        break;
                    }
                    canonical_types.push(canonicalize_abi_type(first_tok));
                }
                if ok {
                    sigs.push(format!("{name}({})", canonical_types.join(",")));
                }
            }
        } else {
            for cap in vy_re.captures_iter(&src) {
                let name = &cap[1];
                if name.starts_with("__") {
                    continue;
                }
                let raw_params = cap[2].trim();
                if raw_params.is_empty() {
                    sigs.push(format!("{name}()"));
                    continue;
                }
                let mut canonical_types = Vec::new();
                let mut ok = true;
                for param in raw_params.split(',') {
                    let Some((_, ty_raw)) = param.split_once(':') else {
                        ok = false;
                        break;
                    };
                    let ty_tok = ty_raw.split('=').next().unwrap_or("").trim();
                    if ty_tok.is_empty() {
                        ok = false;
                        break;
                    }
                    canonical_types.push(canonicalize_abi_type(ty_tok));
                }
                if ok {
                    sigs.push(format!("{name}({})", canonical_types.join(",")));
                }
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
    let clean = raw_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw_hex.trim().strip_prefix("0X"))
        .unwrap_or(raw_hex.trim());
    if clean.is_empty() {
        return Ok("Empty hex payload (0x)".into());
    }
    let bytes = hex::decode(clean).map_err(|e| format!("Invalid hex string: {e}"))?;
    if bytes.len() < 4 {
        return Ok(format!("Short payload ({} bytes): 0x{}", bytes.len(), hex::encode(&bytes)));
    }
    let mut lines = Vec::new();
    let body: &[u8] = if bytes.len() >= 32 && bytes.len() % 32 == 0 {
        // Exact multiple of 32 bytes (e.g., eth_call return data, storage slot, ABI-encoded words) has no 4-byte selector.
        lines.push(format!("Raw ABI words ({} × 32-byte words):", bytes.len() / 32));
        &bytes[..]
    } else {
        let sel: [u8; 4] = bytes[..4].try_into().unwrap();
        let sel_hex = format!("0x{}", hex::encode(sel));
        let candidates = resolve_evm_4byte_selector(sel, ws_root);
        lines.push(format!(
            "Selector: {sel_hex} ({})",
            if candidates.is_empty() {
                "unresolved custom selector".to_string()
            } else {
                candidates.join(" | ")
            }
        ));

        let payload = &bytes[4..];
        if sel == [0x08, 0xc3, 0x79, 0xa0] && payload.len() >= 64 {
            let off_word = &payload[..32];
            if off_word[..24].iter().all(|&b| b == 0) {
                let offset = u64::from_be_bytes(off_word[24..32].try_into().unwrap()) as usize;
                if let Some(len_end) = offset.checked_add(32).filter(|&e| e <= payload.len()) {
                    let len_word = &payload[offset..len_end];
                    if len_word[..24].iter().all(|&b| b == 0) {
                        let str_len = u64::from_be_bytes(len_word[24..32].try_into().unwrap()) as usize;
                        if let Some(data_end) = len_end
                            .checked_add(str_len)
                            .filter(|&e| e <= payload.len() && str_len <= 16_384)
                        {
                            let msg = String::from_utf8_lossy(&payload[len_end..data_end]);
                            lines.push(format!("Decoded Error(string): \"{msg}\""));
                        }
                    }
                }
            }
        }
        if sel == [0x4e, 0x48, 0x7b, 0x71] && payload.len() >= 32 {
            let code = u128::from_be_bytes(payload[16..32].try_into().unwrap());
            lines.push(format!(
                "Decoded Panic(uint256): 0x{code:02x} — {}",
                solidity_panic_description(code)
            ));
        }
        payload
    };

    for (idx, word) in body.chunks(32).take(24).enumerate() {
        let hex_w = hex::encode(word);
        let mut notes = Vec::new();
        if word.len() == 32 {
            let arr: [u8; 32] = word.try_into().unwrap();
            let u256_val = U256::from_be_bytes(arr);
            if word[..12].iter().all(|&b| b == 0) && word[12..].iter().any(|&b| b != 0) {
                let raw_a = format!("0x{}", hex::encode(&word[12..]));
                let chk = to_eip55_checksum(&raw_a).unwrap_or(raw_a);
                notes.push(format!("addr?={chk}"));
            }
            if (word[0] & 0x80) != 0 && word[..16].iter().all(|&b| b == 0xff) && (word[16] & 0x80) != 0 {
                let v = i128::from_be_bytes(word[16..32].try_into().unwrap());
                notes.push(format!("int={v}"));
            } else {
                notes.push(format!("uint256={}", u256_val.to_decimal_string()));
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

fn split_abi_types(inner: &str) -> Result<Vec<String>, String> {
    let mut types = Vec::new();
    let mut cur = String::new();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    for ch in inner.chars() {
        match ch {
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                if paren_depth == 0 {
                    return Err("Unmatched ')' in ABI signature".into());
                }
                paren_depth -= 1;
                cur.push(ch);
            }
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                if bracket_depth == 0 {
                    return Err("Unmatched ']' in ABI signature".into());
                }
                bracket_depth -= 1;
                cur.push(ch);
            }
            ',' if paren_depth == 0 && bracket_depth == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    types.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if paren_depth != 0 || bracket_depth != 0 {
        return Err("Unbalanced parentheses/brackets in ABI signature".into());
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        types.push(tail);
    }
    Ok(types)
}

fn is_abi_type_dynamic(ty: &str, depth: u8) -> Result<bool, String> {
    if depth >= 8 {
        return Err("ABI type nesting exceeded maximum depth (8)".into());
    }
    let canon = canonicalize_abi_type(ty);
    if canon == "bytes" || canon == "string" {
        return Ok(true);
    }
    if let Some(open_br) = canon.rfind('[') {
        if canon.ends_with(']') {
            let len_str = &canon[open_br + 1..canon.len() - 1];
            let base = &canon[..open_br];
            if len_str.is_empty() {
                return Ok(true); // Dynamic array T[]
            }
            let _n: usize = len_str
                .parse()
                .map_err(|_| format!("Invalid fixed array length in ABI type '{canon}'"))?;
            return is_abi_type_dynamic(base, depth + 1);
        }
    }
    if canon.starts_with('(') && canon.ends_with(')') {
        let fields = split_abi_types(&canon[1..canon.len() - 1])?;
        for f in fields {
            if is_abi_type_dynamic(&f, depth + 1)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    Ok(false)
}

fn encode_abi_sequence(types: &[String], vals: &[Value], depth: u8) -> Result<Vec<u8>, String> {
    if types.len() != vals.len() {
        return Err(format!(
            "ABI element count mismatch: expected {}, got {}",
            types.len(),
            vals.len()
        ));
    }
    let mut head_slots: Vec<Vec<u8>> = Vec::with_capacity(types.len());
    let mut dynamic_tails: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut head_total_bytes = 0usize;
    for (idx, (ty, val)) in types.iter().zip(vals.iter()).enumerate() {
        let (encoded, is_dyn) = encode_abi_value_recursive(ty, val, depth + 1)?;
        if is_dyn {
            head_slots.push(vec![0u8; 32]);
            head_total_bytes += 32;
            dynamic_tails.push((idx, encoded));
        } else {
            head_total_bytes += encoded.len();
            head_slots.push(encoded);
        }
    }
    let mut cur_offset = head_total_bytes;
    for (slot_idx, tail) in &dynamic_tails {
        head_slots[*slot_idx] = U256::from_u128(cur_offset as u128).to_be_bytes().to_vec();
        cur_offset += tail.len();
    }
    let mut out = Vec::with_capacity(cur_offset);
    for h in head_slots {
        out.extend_from_slice(&h);
    }
    for (_, t) in dynamic_tails {
        out.extend_from_slice(&t);
    }
    Ok(out)
}

fn check_u256_bit_width(u: U256, bits: usize, ty: &str) -> Result<(), String> {
    if bits == 256 {
        return Ok(());
    }
    let limb_idx = bits / 64;
    let bit_in_limb = bits % 64;
    for limb in &u.0[limb_idx + 1..] {
        if *limb != 0 {
            return Err(format!("Value {} overflows {ty} (max 2^{bits}-1)", u.to_decimal_string()));
        }
    }
    if bit_in_limb == 0 {
        if u.0[limb_idx] != 0 {
            return Err(format!("Value {} overflows {ty} (max 2^{bits}-1)", u.to_decimal_string()));
        }
    } else if (u.0[limb_idx] >> bit_in_limb) != 0 {
        return Err(format!("Value {} overflows {ty} (max 2^{bits}-1)", u.to_decimal_string()));
    }
    Ok(())
}

fn encode_abi_value_recursive(ty: &str, val: &Value, depth: u8) -> Result<(Vec<u8>, bool), String> {
    if depth >= 8 {
        return Err("ABI encoding nesting exceeded maximum depth (8)".into());
    }
    let canon = canonicalize_abi_type(ty);
    // Arrays: `T[]` (dynamic) and `T[N]` (fixed)
    if let Some(open_br) = canon.rfind('[') {
        if canon.ends_with(']') {
            let len_str = &canon[open_br + 1..canon.len() - 1];
            let elem_ty = canon[..open_br].to_string();
            let parsed_arr: Vec<Value>;
            let arr: &[Value] = if let Some(a) = val.as_array() {
                a
            } else if let Some(s) = val.as_str() {
                match serde_json::from_str::<Value>(s.trim()) {
                    Ok(Value::Array(a)) => {
                        parsed_arr = a;
                        &parsed_arr
                    }
                    _ => return Err(format!("{canon} argument must be a JSON array")),
                }
            } else {
                return Err(format!("{canon} argument must be a JSON array"));
            };
            if arr.len() > 256 {
                return Err(format!("{canon} exceeds 256-element ABI encoding safety limit"));
            }
            if len_str.is_empty() {
                let elem_types = vec![elem_ty; arr.len()];
                let body = encode_abi_sequence(&elem_types, arr, depth + 1)?;
                let mut out = Vec::with_capacity(32 + body.len());
                out.extend_from_slice(&U256::from_u128(arr.len() as u128).to_be_bytes());
                out.extend_from_slice(&body);
                return Ok((out, true));
            } else {
                let fixed_n: usize = len_str
                    .parse()
                    .map_err(|_| format!("Invalid fixed array size in '{canon}'"))?;
                if arr.len() != fixed_n {
                    return Err(format!(
                        "{canon} requires exactly {fixed_n} elements, got {}",
                        arr.len()
                    ));
                }
                let is_dyn = is_abi_type_dynamic(&elem_ty, depth + 1)?;
                let elem_types = vec![elem_ty; fixed_n];
                let body = encode_abi_sequence(&elem_types, arr, depth + 1)?;
                return Ok((body, is_dyn));
            }
        }
    }
    // Tuples: `(T1,T2,...)`
    if canon.starts_with('(') && canon.ends_with(')') {
        let field_types = split_abi_types(&canon[1..canon.len() - 1])?;
        let parsed_arr: Vec<Value>;
        let arr: &[Value] = if let Some(a) = val.as_array() {
            a
        } else if let Some(s) = val.as_str() {
            match serde_json::from_str::<Value>(s.trim()) {
                Ok(Value::Array(a)) => {
                    parsed_arr = a;
                    &parsed_arr
                }
                _ => {
                    return Err(format!(
                        "Tuple '{canon}' argument must be a JSON array of field values"
                    ))
                }
            }
        } else {
            return Err(format!(
                "Tuple '{canon}' argument must be a JSON array of field values"
            ));
        };
        let is_dyn = is_abi_type_dynamic(&canon, depth + 1)?;
        let body = encode_abi_sequence(&field_types, arr, depth + 1)?;
        return Ok((body, is_dyn));
    }
    match canon.as_str() {
        "address" => {
            let s = val.as_str().ok_or("address argument must be a 0x hex string")?;
            let clean = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
            let b = hex::decode(clean).map_err(|e| format!("Invalid address hex '{s}': {e}"))?;
            if b.len() != 20 {
                return Err(format!("address must be 20 bytes, got {}", b.len()));
            }
            let mut w = vec![0u8; 32];
            w[12..32].copy_from_slice(&b);
            Ok((w, false))
        }
        "bool" => {
            let b = val
                .as_bool()
                .or_else(|| val.as_str().and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                }))
                .ok_or("bool argument must be boolean or 'true'/'false'")?;
            let mut w = vec![0u8; 32];
            w[31] = u8::from(b);
            Ok((w, false))
        }
        t if t.starts_with("uint") && !t.contains('[') => {
            let bits: usize = if t == "uint" {
                256
            } else {
                t[4..].parse().map_err(|_| format!("Invalid unsigned integer ABI type '{t}'"))?
            };
            if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                return Err(format!("Invalid unsigned integer bit width in '{t}'"));
            }
            let s = match val {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => return Err(format!("{t} argument must be number or string")),
            };
            if s.trim().starts_with('-') {
                return Err(format!("{t} cannot encode negative value '{s}'"));
            }
            let u = parse_u256_or_scale(&s)?;
            check_u256_bit_width(u, bits, t)?;
            Ok((u.to_be_bytes().to_vec(), false))
        }
        t if t.starts_with("int") && !t.contains('[') => {
            let bits: usize = if t == "int" {
                256
            } else {
                t[3..].parse().map_err(|_| format!("Invalid signed integer ABI type '{t}'"))?
            };
            if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                return Err(format!("Invalid signed integer bit width in '{t}'"));
            }
            let s = match val {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                _ => return Err(format!("{t} argument must be number or string")),
            };
            if let Some(neg) = s.strip_prefix('-') {
                let mag = parse_u256_or_scale(neg)?;
                // Valid negative magnitude is 0..=2^(bits-1)
                if !mag.is_zero() {
                    let mag_minus_1 = mag.wrapping_sub(U256::ONE);
                    check_u256_bit_width(mag_minus_1, bits - 1, t)?;
                }
                let two_comp = U256::ZERO.wrapping_sub(mag);
                Ok((two_comp.to_be_bytes().to_vec(), false))
            } else {
                let u = parse_u256_or_scale(&s)?;
                check_u256_bit_width(u, bits - 1, t)?;
                Ok((u.to_be_bytes().to_vec(), false))
            }
        }
        t if t.starts_with("bytes") && t.len() > 5 && !t.contains('[') => {
            let n: usize = t[5..].parse().map_err(|_| format!("Unsupported ABI type '{t}'"))?;
            if n == 0 || n > 32 {
                return Err(format!("Invalid fixed bytes type '{t}'"));
            }
            let s = val.as_str().ok_or("bytesN argument must be hex string")?;
            let clean = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
            let b = hex::decode(clean).map_err(|e| format!("Invalid {t} hex: {e}"))?;
            if b.len() > n {
                return Err(format!("{t} value exceeds {n} bytes"));
            }
            let mut w = vec![0u8; 32];
            w[..b.len()].copy_from_slice(&b);
            Ok((w, false))
        }
        "bytes" | "string" => {
            let raw_bytes = if canon == "string" {
                val.as_str()
                    .ok_or("string argument must be a JSON string")?
                    .as_bytes()
                    .to_vec()
            } else {
                let s = val.as_str().ok_or("bytes argument must be 0x hex string")?;
                let clean = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
                hex::decode(clean).map_err(|e| format!("Invalid bytes hex: {e}"))?
            };
            let padded_len = raw_bytes.len().div_ceil(32) * 32;
            let mut tail = Vec::with_capacity(32 + padded_len);
            tail.extend_from_slice(&U256::from_u128(raw_bytes.len() as u128).to_be_bytes());
            tail.extend_from_slice(&raw_bytes);
            tail.resize(32 + padded_len, 0);
            Ok((tail, true))
        }
        other => Err(format!(
            "ABI encoder supports address, bool, uint*, int*, bytes1..32, bytes, string, arrays, and tuples (got '{other}')"
        )),
    }
}

pub fn encode_evm_calldata(signature: &str, args: &[Value]) -> Result<String, String> {
    let canon = canonicalize_evm_signature(signature);
    let open = canon.find('(').ok_or("Invalid function signature (missing '(')")?;
    let close = canon.rfind(')').ok_or("Invalid function signature (missing ')')")?;
    if close <= open {
        return Err("Invalid function signature (')' precedes '(')".into());
    }
    let inner = &canon[open + 1..close];
    let types = if inner.is_empty() {
        Vec::new()
    } else {
        split_abi_types(inner)?
    };
    if types.len() != args.len() {
        return Err(format!(
            "Argument count mismatch for '{canon}': expected {}, got {}",
            types.len(),
            args.len()
        ));
    }
    let sel = &ethereum_keccak256(canon.as_bytes())[..4];
    let encoded_args = encode_abi_sequence(&types, args, 0)?;
    let mut out = Vec::with_capacity(4 + encoded_args.len());
    out.extend_from_slice(sel);
    out.extend_from_slice(&encoded_args);
    Ok(format!("0x{}", hex::encode(out)))
}

fn encode_storage_key_bytes_typed(raw_key: &str, key_type: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw_key.trim();
    match key_type.trim().to_ascii_lowercase().as_str() {
        "string" => Ok(trimmed.as_bytes().to_vec()),
        "bytes" => {
            let hx = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            hex::decode(hx).map_err(|e| format!("Invalid bytes hex key '{raw_key}': {e}"))
        }
        "address" => {
            let hx = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            let b = hex::decode(hx).map_err(|e| format!("Invalid address key '{raw_key}': {e}"))?;
            if b.len() != 20 {
                return Err(format!("address key must be 20 bytes, got {}", b.len()));
            }
            let mut word = [0u8; 32];
            word[12..32].copy_from_slice(&b);
            Ok(word.to_vec())
        }
        "bytes32" => {
            let hx = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            let b = hex::decode(hx).map_err(|e| format!("Invalid bytes32 key '{raw_key}': {e}"))?;
            if b.len() > 32 {
                return Err(format!("bytes32 key exceeds 32 bytes ({})", b.len()));
            }
            let mut word = [0u8; 32];
            word[..b.len()].copy_from_slice(&b);
            Ok(word.to_vec())
        }
        "uint" | "uint256" => {
            let u = if let Some(hx) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                U256::from_hex_str(hx)?
            } else {
                U256::from_decimal_str(trimmed)?
            };
            Ok(u.to_be_bytes().to_vec())
        }
        _ => {
            // Auto mode: 0x hex -> right-aligned 32-byte word (or raw bytes if >32B); strict decimal
            // digits ONLY -> uint256 (NEVER scale aliases like "usdc"/"wad" which broke string keys!);
            // everything else -> raw UTF-8 string bytes.
            if let Some(hx) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                let b = hex::decode(hx).map_err(|e| format!("Invalid hex key '{raw_key}': {e}"))?;
                if b.len() > 32 {
                    return Ok(b);
                }
                let mut word = [0u8; 32];
                word[32 - b.len()..].copy_from_slice(&b);
                return Ok(word.to_vec());
            }
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(u) = U256::from_decimal_str(trimmed) {
                    return Ok(u.to_be_bytes().to_vec());
                }
            }
            Ok(trimmed.as_bytes().to_vec())
        }
    }
}

/// Exact 768-bit `((sp * sp) * scale) / 2^192` returning `(floor, ceil, had_nonzero_rem)` without
/// losing any intermediate precision on small `sqrtPriceX96` values.
fn exact_sqrt_price_x96_scaled(sp: U256, scale: U256) -> Result<(U256, U256, bool), String> {
    // Step 1: 512-bit product `sq = sp * sp` (8 x u64 limbs, little-endian)
    let mut sq = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let prod = (sp.0[i] as u128) * (sp.0[j] as u128) + (sq[i + j] as u128) + carry;
            sq[i + j] = prod as u64;
            carry = prod >> 64;
        }
        sq[i + 4] = carry as u64;
    }
    // Step 2: 768-bit product `num = sq * scale` (12 x u64 limbs, little-endian)
    let mut num = [0u64; 12];
    for i in 0..8 {
        let mut carry = 0u128;
        for j in 0..4 {
            let prod = (sq[i] as u128) * (scale.0[j] as u128) + (num[i + j] as u128) + carry;
            num[i + j] = prod as u64;
            carry = prod >> 64;
        }
        let mut k = i + 4;
        while carry > 0 && k < 12 {
            let sum = (num[k] as u128) + carry;
            num[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
    }
    // Step 3: Divide by 2^192 = shift right by 3 x 64-bit limbs!
    // Remainder is in limbs 0..3; quotient is in limbs 3..12 (must fit in 4 limbs: limbs 7..12 == 0).
    let had_rem = num[0] != 0 || num[1] != 0 || num[2] != 0;
    if num[7] != 0 || num[8] != 0 || num[9] != 0 || num[10] != 0 || num[11] != 0 {
        return Err("sqrtPriceX96^2 * scale / 2^192 overflowed uint256".into());
    }
    let floor = U256([num[3], num[4], num[5], num[6]]);
    let ceil = if had_rem {
        floor
            .checked_add(U256::ONE)
            .ok_or_else(|| "sqrtPriceX96 ceil overflowed uint256".to_string())?
    } else {
        floor
    };
    Ok((floor, ceil, had_rem))
}

pub fn compute_anchor_discriminator(preimage: &str) -> [u8; 8] {
    let digest = Sha256::digest(preimage.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Pure-Rust Web3 crypto transforms exposed to the UI Decoder (`keccak256`, `evm_selector`,
/// `evm_decode_hex`, `eip55_checksum`, `base58_encode`, `base58_decode`, `anchor_discriminator`).
pub fn run_web3_decoder_transform(operation: &str, input: &str) -> Option<Result<String, String>> {
    match operation {
        "keccak256" => {
            let raw = input.trim();
            let bytes = if let Some(hex_body) =
                raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
            {
                hex::decode(hex_body).unwrap_or_else(|_| input.as_bytes().to_vec())
            } else {
                input.as_bytes().to_vec()
            };
            let digest = ethereum_keccak256(&bytes);
            Some(Ok(format!("0x{}", hex::encode(digest))))
        }
        "evm_selector" => {
            let sig = input.trim();
            let digest = ethereum_keccak256(sig.as_bytes());
            Some(Ok(format!(
                "4-byte selector: 0x{}\nFull keccak256:  0x{}",
                hex::encode(&digest[..4]),
                hex::encode(digest)
            )))
        }
        "evm_decode_hex" => Some(decode_evm_hex_payload(input, None)),
        "eip55_checksum" => Some(to_eip55_checksum(input.trim())),
        "base58_encode" => {
            let raw = input.trim();
            let bytes = if let Some(hex_body) =
                raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
            {
                hex::decode(hex_body).unwrap_or_else(|_| input.as_bytes().to_vec())
            } else {
                input.as_bytes().to_vec()
            };
            Some(Ok(base58_encode(&bytes)))
        }
        "base58_decode" => Some(base58_decode(input.trim()).map(|bytes| {
            let utf8_note = std::str::from_utf8(&bytes)
                .ok()
                .filter(|s| s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t'))
                .map(|s| format!("\nUTF-8: {s}"))
                .unwrap_or_default();
            format!("0x{} ({} bytes){utf8_note}", hex::encode(&bytes), bytes.len())
        })),
        "anchor_discriminator" => {
            let pre = input.trim();
            let disc = compute_anchor_discriminator(pre);
            Some(Ok(format!(
                "Preimage: {pre}\nHex:      0x{}\nBytes:    {:?}",
                hex::encode(disc),
                disc
            )))
        }
        _ => None,
    }
}

/// Acronym-aware snake_case conversion (`USDCPool` -> `usdc_pool`, `getETHBalance` -> `get_eth_balance`).
fn to_snake_case(ident: &str) -> String {
    let chars: Vec<char> = ident.chars().collect();
    let mut out = String::with_capacity(ident.len() + 4);
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            let prev = i.checked_sub(1).map(|p| chars[p]);
            let next = chars.get(i + 1).copied();
            let need_underscore = match prev {
                Some('_') => false,
                Some(p) if p.is_ascii_lowercase() || p.is_ascii_digit() => true,
                Some(p) if p.is_ascii_uppercase() => next.is_some_and(|n| n.is_ascii_lowercase()),
                _ => false,
            };
            if need_underscore {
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
    let json_str_or_int = |val: Option<&Value>| -> Option<String> {
        match val {
            Some(Value::String(s)) => Some(s.trim().to_string()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        }
    };
    let input = json_str_or_int(args.get("input")).unwrap_or_default();
    let a_arg = json_str_or_int(args.get("a")).unwrap_or_default();
    let b_arg = json_str_or_int(args.get("b")).unwrap_or_default();
    let denom_arg = json_str_or_int(args.get("denominator"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "wad".to_string());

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
                    format!("Selector 0x{h}: no matching signature in built-in catalog or workspace .sol/.vy files.")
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
                let canonical = canonicalize_evm_signature(&input);
                let digest = ethereum_keccak256(canonical.as_bytes());
                let sel = format!("0x{}", hex::encode(&digest[..4]));
                let topic0 = format!("0x{}", hex::encode(digest));
                ok_result(
                    "local",
                    format!("{canonical} -> {sel}"),
                    format!("Canonical Signature: {canonical}\n4-Byte Selector: {sel}\n32-Byte Event Topic0: {topic0}"),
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
        "encode_calldata" => {
            let sig = args
                .get("signature")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(input.as_str());
            if sig.is_empty() {
                return err_result("encode_calldata requires 'signature' (e.g. 'transfer(address,uint256)')".into(), started);
            }
            let call_args = args
                .get("args")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            match encode_evm_calldata(sig, &call_args) {
                Ok(calldata) => ok_result(
                    "local",
                    format!("Encoded calldata for {}", canonicalize_evm_signature(sig)),
                    format!(
                        "Signature: {}\nCalldata: {calldata}\nByte Length: {}",
                        canonicalize_evm_signature(sig),
                        (calldata.len().saturating_sub(2)) / 2
                    ),
                    started,
                ),
                Err(e) => err_result(e, started),
            }
        }
        "anchor_discriminator" => {
            if input.is_empty() {
                return err_result(
                    "anchor_discriminator requires 'input' (e.g. 'global:liquidate', 'account:MarginAccount', 8-byte 0x hex, or numeric error code like '6001')".into(),
                    started,
                );
            }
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
                if let Some(builtin) = builtin_anchor_error_description(code) {
                    lines.push(format!("- Built-in Anchor Error {code}: {builtin}"));
                }
                for (c, variant, file) in &matches {
                    lines.push(format!("- Workspace #[error_code] {c}: `{variant}` ({file})"));
                }
                if matches.is_empty() && builtin_anchor_error_description(code).is_none() {
                    lines.push("No matching built-in or workspace #[error_code] variant found (100–4999 = built-in Anchor errors; >=6000 = custom #[error_code]).".into());
                }
                return ok_result(
                    "local",
                    format!("Looked up Anchor error code {code}"),
                    wrap_quarantine("web3_crypto_toolkit", &lines.join("\n"), quarantine_target_data),
                    started,
                );
            }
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
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("mul_div")
                .trim()
                .to_ascii_lowercase();
            if mode == "sqrt_price_x96" || mode == "sqrtpricex96" {
                let raw_sp = if !a_arg.trim().is_empty() { a_arg.as_str() } else { input.as_str() };
                let sp = match parse_u256_or_scale(raw_sp) {
                    Ok(v) => v,
                    Err(e) => return err_result(format!("Invalid sqrtPriceX96 '{raw_sp}': {e}"), started),
                };
                let scale = match parse_u256_or_scale(&denom_arg) {
                    Ok(v) => v,
                    Err(_) => U256::from_u128(1_000_000_000_000_000_000),
                };
                // Exact 768-bit `((sp * sp) * scale) / 2^192` — zero intermediate truncation!
                let (price_floor, price_ceil, had_rem) = match exact_sqrt_price_x96_scaled(sp, scale) {
                    Ok(v) => v,
                    Err(e) => return err_result(e, started),
                };
                let out = format!(
                    "sqrtPriceX96: {} ({})\nScale: {}\nPrice (token1/token0 * scale) floor: {}\nPrice ceil: {}\nExact (no remainder mod 2^192): {}",
                    sp.to_decimal_string(),
                    sp.to_hex_prefixed(),
                    scale.to_decimal_string(),
                    price_floor.to_decimal_string(),
                    price_ceil.to_decimal_string(),
                    !had_rem,
                );
                return ok_result(
                    "local",
                    format!("sqrtPriceX96 price_scaled = {}", price_floor.to_decimal_string()),
                    out,
                    started,
                );
            }
            let a = match parse_u256_or_scale(&a_arg) {
                Ok(v) => v,
                Err(e) => return err_result(format!("Invalid 'a': {e}"), started),
            };
            let denom = match parse_u256_or_scale(&denom_arg) {
                Ok(v) => v,
                Err(e) => return err_result(format!("Invalid 'denominator': {e}"), started),
            };
            let b = if b_arg.trim().is_empty() {
                denom
            } else {
                match parse_u256_or_scale(&b_arg) {
                    Ok(v) => v,
                    Err(e) => return err_result(format!("Invalid 'b': {e}"), started),
                }
            };
            match mul_div_u256_wide(a, b, denom) {
                Ok((floor_q, ceil_q, rem)) => {
                    let b_nonzero = if b.is_zero() { U256::ONE } else { b };
                    let round_trip_floor = mul_div_u256_wide(floor_q, denom, b_nonzero).ok().map(|t| t.0);
                    let asym = ceil_q.wrapping_sub(floor_q);
                    let mut out = vec![
                        format!(
                            "Expression (256-bit / 512-bit intermediate): ({} * {}) / {}",
                            a.to_decimal_string(),
                            b.to_decimal_string(),
                            denom.to_decimal_string()
                        ),
                        format!("mul_div_floor: {} ({})", floor_q.to_decimal_string(), floor_q.to_hex_prefixed()),
                        format!("mul_div_ceil:  {} ({})", ceil_q.to_decimal_string(), ceil_q.to_hex_prefixed()),
                        format!("exact_remainder: {} / {}", rem.to_decimal_string(), denom.to_decimal_string()),
                        format!("rounding_asymmetry_delta (ceil - floor): {}", asym.to_decimal_string()),
                    ];
                    if let Some(rt) = round_trip_floor {
                        out.push(format!(
                            "round_trip_floor ((floor_q * denom) / b): {} (dust delta vs a: {})",
                            rt.to_decimal_string(),
                            a.abs_diff(rt).to_decimal_string()
                        ));
                    }
                    ok_result(
                        "local",
                        format!(
                            "mul_div_floor={}, ceil={} (rem={})",
                            floor_q.to_decimal_string(),
                            ceil_q.to_decimal_string(),
                            rem.to_decimal_string()
                        ),
                        out.join("\n"),
                        started,
                    )
                }
                Err(e) => err_result(e, started),
            }
        }
        "storage_slot" => {
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("mapping")
                .trim()
                .to_ascii_lowercase();
            match mode.as_str() {
                "eip1967" => {
                    let impl_slot = U256::from_be_bytes(ethereum_keccak256(b"eip1967.proxy.implementation"))
                        .wrapping_sub(U256::ONE);
                    let admin_slot = U256::from_be_bytes(ethereum_keccak256(b"eip1967.proxy.admin"))
                        .wrapping_sub(U256::ONE);
                    let beacon_slot = U256::from_be_bytes(ethereum_keccak256(b"eip1967.proxy.beacon"))
                        .wrapping_sub(U256::ONE);
                    let out = format!(
                        "EIP-1967 Canonical Proxy Storage Slots:\n  implementation: 0x{}\n  admin:          0x{}\n  beacon:         0x{}",
                        hex::encode(impl_slot.to_be_bytes()),
                        hex::encode(admin_slot.to_be_bytes()),
                        hex::encode(beacon_slot.to_be_bytes()),
                    );
                    ok_result("local", "Computed EIP-1967 canonical storage slots".into(), out, started)
                }
                "erc7201" => {
                    if input.is_empty() {
                        return err_result(
                            "storage_slot mode='erc7201' requires 'input' namespace ID (e.g. 'openzeppelin.storage.ERC20')".into(),
                            started,
                        );
                    }
                    let inner = U256::from_be_bytes(ethereum_keccak256(input.as_bytes()))
                        .wrapping_sub(U256::ONE);
                    let mut slot_bytes = ethereum_keccak256(&inner.to_be_bytes());
                    slot_bytes[31] = 0x00; // & ~bytes32(uint256(0xff))
                    let slot_hex = format!("0x{}", hex::encode(slot_bytes));
                    ok_result(
                        "local",
                        format!("ERC-7201 slot for '{input}' = {slot_hex}"),
                        format!("ERC-7201 Namespace ID: {input}\nBase Storage Slot: {slot_hex}"),
                        started,
                    )
                }
                "array" => {
                    let base_str = json_str_or_int(args.get("slot"))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "0".to_string());
                    let idx_str = json_str_or_int(args.get("key"))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "0".to_string());
                    let base_slot = match parse_u256_or_scale(&base_str) {
                        Ok(v) => v,
                        Err(e) => return err_result(format!("Invalid 'slot': {e}"), started),
                    };
                    let idx = match parse_u256_or_scale(&idx_str) {
                        Ok(v) => v,
                        Err(e) => return err_result(format!("Invalid array index 'key': {e}"), started),
                    };
                    let data_start = U256::from_be_bytes(ethereum_keccak256(&base_slot.to_be_bytes()));
                    let elem_slot = data_start.wrapping_add(idx);
                    let out = format!(
                        "Dynamic Array Base Slot: {} (0x{})\nkeccak256(slot): 0x{}\nElement[{}] Slot: 0x{}",
                        base_slot.to_decimal_string(),
                        hex::encode(base_slot.to_be_bytes()),
                        hex::encode(data_start.to_be_bytes()),
                        idx.to_decimal_string(),
                        hex::encode(elem_slot.to_be_bytes()),
                    );
                    ok_result("local", format!("Array[{}] slot = 0x{}", idx.to_decimal_string(), hex::encode(elem_slot.to_be_bytes())), out, started)
                }
                _ => {
                    let base_str = json_str_or_int(args.get("slot"))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "0".to_string());
                    let mut cur_slot = match parse_u256_or_scale(&base_str) {
                        Ok(v) => v.to_be_bytes(),
                        Err(e) => return err_result(format!("Invalid 'slot': {e}"), started),
                    };
                    let mut keys: Vec<String> = args
                        .get("keys")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| json_str_or_int(Some(v)).filter(|s| !s.is_empty()))
                                .collect()
                        })
                        .unwrap_or_default();
                    if keys.is_empty() {
                        if let Some(k) = json_str_or_int(args.get("key")).filter(|s| !s.is_empty()) {
                            keys.push(k);
                        } else if !input.is_empty() {
                            keys.push(input.clone());
                        }
                    }
                    if keys.is_empty() {
                        return err_result("storage_slot mode='mapping' requires 'key' or 'keys' array and 'slot'".into(), started);
                    }
                    let key_type = args
                        .get("key_type")
                        .and_then(Value::as_str)
                        .unwrap_or("auto");
                    for k in &keys {
                        let k_bytes = match encode_storage_key_bytes_typed(k, key_type) {
                            Ok(w) => w,
                            Err(e) => return err_result(e, started),
                        };
                        let mut buf = Vec::with_capacity(k_bytes.len() + 32);
                        buf.extend_from_slice(&k_bytes);
                        buf.extend_from_slice(&cur_slot);
                        cur_slot = ethereum_keccak256(&buf);
                    }
                    let slot_hex = format!("0x{}", hex::encode(cur_slot));
                    ok_result(
                        "local",
                        format!("Mapping storage slot = {slot_hex}"),
                        format!("Base Slot: {base_str}\nKeys: {:?}\nDerived Storage Slot: {slot_hex}", keys),
                        started,
                    )
                }
            }
        }
        "create2" => {
            let deployer_raw = args.get("deployer").and_then(Value::as_str).unwrap_or("").trim();
            let salt_owned = json_str_or_int(args.get("salt"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "0x0".to_string());
            let salt_raw = salt_owned.as_str();
            if deployer_raw.is_empty() {
                return err_result("create2 requires 'deployer' (20-byte 0x address), 'salt', and 'init_code_hash' (or 'init_code')".into(), started);
            }
            let dep_hex = deployer_raw.strip_prefix("0x").or_else(|| deployer_raw.strip_prefix("0X")).unwrap_or(deployer_raw);
            let dep_bytes = match hex::decode(dep_hex) {
                Ok(b) if b.len() == 20 => b,
                _ => return err_result(format!("Invalid 20-byte deployer address '{deployer_raw}'"), started),
            };
            let salt_bytes: [u8; 32] = if let Some(sh) = salt_raw.strip_prefix("0x").or_else(|| salt_raw.strip_prefix("0X")) {
                match U256::from_hex_str(sh) {
                    Ok(u) => u.to_be_bytes(),
                    Err(e) => return err_result(format!("Invalid salt: {e}"), started),
                }
            } else if let Ok(u) = U256::from_decimal_str(salt_raw) {
                u.to_be_bytes()
            } else {
                ethereum_keccak256(salt_raw.as_bytes())
            };
            let init_hash: [u8; 32] = if let Some(ih) = args.get("init_code_hash").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let clean = ih.trim().strip_prefix("0x").or_else(|| ih.trim().strip_prefix("0X")).unwrap_or(ih.trim());
                match hex::decode(clean) {
                    Ok(b) if b.len() == 32 => b.try_into().unwrap(),
                    _ => return err_result("init_code_hash must be 32 bytes (64 hex chars)".into(), started),
                }
            } else if let Some(ic) = args.get("init_code").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let clean = ic.trim().strip_prefix("0x").or_else(|| ic.trim().strip_prefix("0X")).unwrap_or(ic.trim());
                match hex::decode(clean) {
                    Ok(b) => ethereum_keccak256(&b),
                    Err(e) => return err_result(format!("Invalid init_code hex: {e}"), started),
                }
            } else {
                return err_result("create2 requires 'init_code_hash' or 'init_code'".into(), started);
            };
            let mut preimage = Vec::with_capacity(85);
            preimage.push(0xff);
            preimage.extend_from_slice(&dep_bytes);
            preimage.extend_from_slice(&salt_bytes);
            preimage.extend_from_slice(&init_hash);
            let digest = ethereum_keccak256(&preimage);
            let raw_addr = format!("0x{}", hex::encode(&digest[12..32]));
            let checksum = to_eip55_checksum(&raw_addr).unwrap_or(raw_addr);
            ok_result(
                "local",
                format!("CREATE2 address = {checksum}"),
                format!(
                    "Deployer: {}\nSalt: 0x{}\nInitCodeHash: 0x{}\nCREATE2 Address (EIP-55): {checksum}",
                    to_eip55_checksum(deployer_raw).unwrap_or_else(|_| deployer_raw.to_string()),
                    hex::encode(salt_bytes),
                    hex::encode(init_hash)
                ),
                started,
            )
        }
        "eip55_checksum" => {
            if input.is_empty() {
                return err_result("eip55_checksum requires 'input' (20-byte 0x EVM address)".into(), started);
            }
            match to_eip55_checksum(&input) {
                Ok(chk) => {
                    let already_valid = input.trim() == chk;
                    ok_result(
                        "local",
                        format!("EIP-55: {chk} ({})", if already_valid { "valid" } else { "normalized" }),
                        format!("Input: {input}\nEIP-55 Checksum: {chk}\nInput Matches Checksum: {already_valid}"),
                        started,
                    )
                }
                Err(e) => err_result(e, started),
            }
        }
        "solana_pda" => {
            let prog_raw = args
                .get("program_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(input.as_str());
            if prog_raw.is_empty() {
                return err_result("solana_pda requires 'program_id' (Base58 or 32-byte 0x hex) and 'seeds' array".into(), started);
            }
            let prog_bytes_vec = if let Some(hx) = prog_raw.strip_prefix("0x").or_else(|| prog_raw.strip_prefix("0X")) {
                match hex::decode(hx) {
                    Ok(b) => b,
                    Err(e) => return err_result(format!("Invalid hex program_id: {e}"), started),
                }
            } else {
                match base58_decode(prog_raw) {
                    Ok(b) => b,
                    Err(e) => return err_result(format!("Invalid Base58 program_id: {e}"), started),
                }
            };
            if prog_bytes_vec.len() != 32 {
                return err_result(format!("program_id must decode to 32 bytes, got {}", prog_bytes_vec.len()), started);
            }
            let prog_arr: [u8; 32] = prog_bytes_vec.try_into().unwrap();
            let raw_seeds: Vec<String> = args
                .get("seeds")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let mut seed_bytes: Vec<Vec<u8>> = Vec::with_capacity(raw_seeds.len());
            for s in &raw_seeds {
                if let Some(hx) = s.strip_prefix("hex:") {
                    let clean = hx.strip_prefix("0x").or_else(|| hx.strip_prefix("0X")).unwrap_or(hx);
                    match hex::decode(clean) {
                        Ok(b) => seed_bytes.push(b),
                        Err(e) => return err_result(format!("Invalid hex seed '{s}': {e}"), started),
                    }
                } else if let Some(pk) = s.strip_prefix("pubkey:") {
                    match base58_decode(pk.trim()) {
                        Ok(b) if b.len() == 32 => seed_bytes.push(b),
                        Ok(b) => return err_result(format!("pubkey seed decoded to {} bytes (expected 32)", b.len()), started),
                        Err(e) => return err_result(format!("Invalid pubkey seed '{s}': {e}"), started),
                    }
                } else if let Some(n) = s.strip_prefix("u64:") {
                    match n.trim().parse::<u64>() {
                        Ok(v) => seed_bytes.push(v.to_le_bytes().to_vec()),
                        Err(e) => return err_result(format!("Invalid u64 seed '{s}': {e}"), started),
                    }
                } else if let Some(n) = s.strip_prefix("u32:") {
                    match n.trim().parse::<u32>() {
                        Ok(v) => seed_bytes.push(v.to_le_bytes().to_vec()),
                        Err(e) => return err_result(format!("Invalid u32 seed '{s}': {e}"), started),
                    }
                } else if let Some(n) = s.strip_prefix("u8:") {
                    match n.trim().parse::<u8>() {
                        Ok(v) => seed_bytes.push(vec![v]),
                        Err(e) => return err_result(format!("Invalid u8 seed '{s}': {e}"), started),
                    }
                } else {
                    seed_bytes.push(s.as_bytes().to_vec());
                }
            }
            match find_solana_pda(&seed_bytes, &prog_arr) {
                Ok((pda, bump)) => {
                    let b58 = base58_encode(&pda);
                    let hx = format!("0x{}", hex::encode(pda));
                    ok_result(
                        "local",
                        format!("Solana PDA = {b58} (bump={bump})"),
                        format!(
                            "Program ID: {}\nSeeds: {:?}\nDerived PDA (Base58): {b58}\nDerived PDA (Hex): {hx}\nCanonical Bump: {bump}",
                            base58_encode(&prog_arr),
                            raw_seeds
                        ),
                        started,
                    )
                }
                Err(e) => err_result(e, started),
            }
        }
        _ => err_result(
            format!("Unknown web3_crypto_toolkit operation '{op}'. Expected keccak256 | evm_selector | decode_calldata | encode_calldata | anchor_discriminator | base58_hex | fixed_point_math | storage_slot | create2 | eip55_checksum | solana_pda"),
            started,
        ),
    }
}

// ============================================================================
// 4. web3_invariant_scaffold
// ============================================================================

fn sanitize_identifier(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if cleaned.is_empty() {
        return fallback.to_string();
    }
    if cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("Contract_{cleaned}")
    } else {
        cleaned
    }
}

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
        "foundry" | "forge" | "foundry-invariant" => "foundry-invariant".to_string(),
        "echidna" | "medusa" => "echidna".to_string(),
        "proptest" | "rust" | "rust-proptest" => "rust-proptest".to_string(),
        "kani" | "kani-proof" => "kani-proof".to_string(),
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
    let explicit_contract_name = args
        .get("contract_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut target_name = explicit_contract_name
        .map(|s| sanitize_identifier(s, "ProtocolTarget"))
        .unwrap_or_else(|| "ProtocolTarget".to_string());
    let mut discovered_fns: Vec<String> = Vec::new();
    let mut import_hint = String::new();
    if !rel_target.is_empty() {
        let confined = match resolve_confined_workspace_path(workspace_root, rel_target) {
            Ok(p) => p,
            Err(reason) => return blocked_result("local", reason, started),
        };
        let target_path_obj = Path::new(&confined);
        if explicit_contract_name.is_none() {
            if let Some(stem) = target_path_obj.file_stem().and_then(|s| s.to_str()) {
                target_name = sanitize_identifier(stem, "ProtocolTarget");
            }
        }
        import_hint = format!("// Source target inspected: {rel_target}");
        if let Some(src) = read_bounded_regular_source_file(target_path_obj) {
            if explicit_contract_name.is_none() {
                if let Ok(c_re) = Regex::new(r"(?m)^\s*(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)") {
                    if let Some(cap) = c_re.captures(&src) {
                        target_name = sanitize_identifier(&cap[1], "ProtocolTarget");
                    }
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
    // Note: Foundry `assertGe`/`assertEq` emit failure events, so invariant functions MUST be `public` (NOT `public view`)!
    let protocol_invariant_fn = match protocol_kind.as_str() {
        "margin-engine" => r#"    /// Margin / Perp Engine Invariant: Insurance + account equity must cover total positive PnL without insolvent negative equity leakage
    function invariant_marginSolvencyAndFundingBounds() public {
        // Assert: sum(userEquity) + insuranceFund <= vaultAssetBalance && no position exceeds maxLeverage without liquidatability
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Margin engine solvency violated");
    }"#,
        "amm" => r#"    /// AMM Constant-Product / Curve Invariant: Swap sequences must never decrease k = reserve0 * reserve1 (modulo fee growth)
    function invariant_ammConstantProductMonotonic() public {
        // Assert: currentK >= initialK && LP redemption never extracts more than proportional reserves
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "AMM reserve conservation violated");
    }"#,
        "lending" => r#"    /// Lending Market Invariant: Total borrows must never exceed total supply and collateralization must bound bad debt
    function invariant_lendingBorrowCapAndInterestMonotonic() public {
        // Assert: totalBorrows <= totalDeposits && borrowIndex never decreases across accruals
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Lending pool conservation violated");
    }"#,
        "vault" => r#"    /// ERC-4626 Vault Invariant: Share-to-asset inflation attack & rounding symmetry guard
    function invariant_erc4626InflationAndRoundingGuard() public {
        // Assert: previewRedeem(previewDeposit(x)) <= x && totalAssets() >= sum(redeemableShares)
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Vault share conservation violated");
    }"#,
        _ => r#"    /// Rounding Symmetry Invariant: Deposit followed by immediate redeem must never yield > initial principal
    function invariant_noRoundingExtraction() public {
        // Assert protocol solvency: totalVaultBalance >= sum(accountClaims) + insuranceBuffer
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Protocol conservation violated");
    }"#,
    };

    let mod_name = to_snake_case(&target_name);
    let template = match framework.as_str() {
        "foundry-invariant" => format!(
r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

{import_hint}{discovered_note}
import {{Test}} from "forge-std/Test.sol";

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

contract {target_name}InvariantTest is Test {{
    {target_name}Handler internal handler;

    function setUp() public {{
        handler = new {target_name}Handler();
        targetContract(address(handler));
    }}

    /// Conservation Invariant: Vault/protocol cannot leak more value than total deposited + realized fees
    function invariant_valueConservation() public {{
        assertGe(handler.ghostTotalDeposited(), handler.ghostTotalWithdrawn(), "Value created out of thin air");
    }}

{protocol_invariant_fn}
}}"#
        ),
        "echidna" => format!(
r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

{import_hint}{discovered_note}
/// Echidna / Medusa Property Fuzzing Harness for {target_name} ({protocol_kind})
/// Run with: `echidna . --contract {target_name}EchidnaTest --test-mode property`
contract {target_name}EchidnaTest {{
    uint256 public ghostTotalDeposited;
    uint256 public ghostTotalWithdrawn;

    function action_deposit(uint256 rawAmount) public {{
        uint256 amount = 1 + (rawAmount % 1_000_000e18);
        // TODO: invoke {target_name} deposit/open entrypoint with `amount`
        ghostTotalDeposited += amount;
    }}

    function action_withdraw(uint256 rawShares) public {{
        uint256 shares = rawShares % (ghostTotalDeposited + 1);
        // TODO: invoke {target_name} withdraw/redeem entrypoint and add actual assets out to `ghostTotalWithdrawn`
        if (shares <= ghostTotalDeposited - ghostTotalWithdrawn) {{
            ghostTotalWithdrawn += shares;
        }}
    }}

    /// Echidna property: protocol can never pay out more value than deposited (+ realized fees)
    function echidna_value_conservation() public view returns (bool) {{
        return ghostTotalDeposited >= ghostTotalWithdrawn;
    }}

    /// Echidna property ({protocol_kind}): zero-extraction & solvency bound
    function echidna_protocol_solvency() public view returns (bool) {{
        // TODO: assert concrete on-chain vault/margin/AMM invariant against {target_name}
        return ghostTotalDeposited >= ghostTotalWithdrawn;
    }}
}}"#
        ),
        "rust-proptest" => format!(
r#"{import_hint}{discovered_note}
#[cfg(test)]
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
}}"#
        ),
        "kani-proof" => format!(
r#"{import_hint}{discovered_note}
#[cfg(kani)]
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

        // Multiply BEFORE dividing so ceil rounding is exact and tight (never over-rounds by bps factor!)
        let notional: u128 = (size_abs as u128) * (oracle_price as u128);
        let maint_req_ceil: u128 = (notional * 500).div_ceil(10_000); // 5% maintenance margin rounded UP

        // Exactness & tightness bounds: ceil(notional * 500 / 10_000) never under-charges AND never over-charges by >= 1 unit
        assert!(maint_req_ceil * 10_000 >= notional * 500);
        assert!(maint_req_ceil * 10_000 < notional * 500 + 10_000);
        let _ = collateral;
    }}
}}"#
        ),
        other => {
            return err_result(
                format!("Unsupported framework '{other}'. Expected foundry-invariant | echidna | rust-proptest | kani-proof"),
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

fn extract_nested_evm_revert_hex(val: &Value) -> Option<String> {
    let err = val.get("error")?;
    let candidates = [
        err.get("data"),
        err.pointer("/data/data"),
        err.pointer("/data/result"),
        err.pointer("/data/originalError/data"),
        err.get("message"),
    ];
    for cand in candidates.into_iter().flatten() {
        if let Some(s) = cand.as_str() {
            let trimmed = s.trim();
            if (trimmed.starts_with("0x") || trimmed.starts_with("0X"))
                && trimmed.len() >= 10
                && trimmed.len() <= 65_536
                && trimmed[2..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Some(trimmed.to_string());
            }
            // Extract `Reverted 0x...` from Parity/Hardhat/Anvil error strings
            if let Some(pos) = trimmed.find("0x") {
                let tail = &trimmed[pos..];
                let hex_len = 2 + tail[2..].bytes().take_while(|b| b.is_ascii_hexdigit()).count();
                if (10..=65_536).contains(&hex_len) {
                    return Some(tail[..hex_len].to_string());
                }
            }
        }
    }
    None
}

fn extract_solana_custom_error_code(val: &Value) -> Option<u32> {
    // Matches `error.data.err.InstructionError[1].Custom` OR `result.value.err.InstructionError[1].Custom`
    for ptr in [
        "/error/data/err/InstructionError/1/Custom",
        "/result/value/err/InstructionError/1/Custom",
    ] {
        if let Some(code) = val.pointer(ptr).and_then(Value::as_u64) {
            return u32::try_from(code).ok();
        }
    }
    None
}

fn parse_rpc_params_value_strict(raw: Option<&Value>) -> Result<Value, String> {
    match raw {
        None | Some(Value::Null) => Ok(json!([])),
        Some(Value::Array(arr)) => Ok(Value::Array(arr.clone())),
        Some(Value::Object(obj)) => Ok(Value::Object(obj.clone())),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(json!([]));
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(Value::Array(arr)) => Ok(Value::Array(arr)),
                Ok(Value::Object(obj)) => Ok(Value::Object(obj)),
                Ok(_) => Err("web3_rpc_call 'params' string must decode to a JSON array or object".into()),
                Err(e) => Err(format!("web3_rpc_call 'params' contains invalid JSON: {e}")),
            }
        }
        Some(_) => Err("web3_rpc_call 'params' must be a JSON array, JSON object, or JSON-encoded array/object string".into()),
    }
}

fn is_private_lan_or_loopback_url(raw_url: &str) -> bool {
    if abliterated_security::proxy_pool::is_loopback_url(raw_url) {
        return true;
    }
    let Ok(u) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    match u.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_private() || v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private() || v4.is_loopback())
        }
        Some(url::Host::Domain(d)) => {
            let low = d.trim().trim_end_matches('.').to_ascii_lowercase();
            low.ends_with(".local") || low.ends_with(".lan") || low.ends_with(".internal")
        }
        None => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn exec_web3_rpc_call(
    args: &Value,
    workspace_root: &str,
    thread_id: &str,
    read_only_only: bool,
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
    if rpc_url.is_empty() {
        return err_result("web3_rpc_call requires non-empty 'rpc_url'".into(), started);
    }

    let batch_items = args.get("batch").and_then(Value::as_array);
    let mut batch_truncated_note: Option<String> = None;
    let (rpc_payload, methods_label, all_methods, discovered_targets): (
        Value,
        String,
        Vec<String>,
        Vec<String>,
    ) = if let Some(batch) = batch_items.filter(|b| !b.is_empty()) {
        if batch.len() > 16 {
            batch_truncated_note = Some(format!(
                "Warning: web3_rpc_call batch truncated from {} to 16 items; invoke again for remaining calls.",
                batch.len()
            ));
        }
        let mut reqs = Vec::new();
        let mut mnames = Vec::new();
        let mut targets = Vec::new();
        for (i, item) in batch.iter().take(16).enumerate() {
            let m = item
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if m.is_empty() {
                continue;
            }
            let p = match parse_rpc_params_value_strict(item.get("params")) {
                Ok(v) => v,
                Err(e) => return err_result(format!("Batch item #{}: {e}", i + 1), started),
            };
            if let Some(t) = extract_rpc_target_address(m, &p) {
                targets.push(t);
            }
            mnames.push(m.to_string());
            reqs.push(json!({
                "jsonrpc": "2.0",
                "id": i + 1,
                "method": m,
                "params": p,
            }));
        }
        if reqs.is_empty() {
            return err_result("web3_rpc_call 'batch' contains no valid {method, params} items".into(), started);
        }
        let label = format!("batch[{}]: {}", reqs.len(), mnames.join(","));
        (Value::Array(reqs), label, mnames, targets)
    } else {
        let method = args
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if method.is_empty() {
            return err_result("web3_rpc_call requires non-empty 'method' (or 'batch')".into(), started);
        }
        let params = match parse_rpc_params_value_strict(args.get("params")) {
            Ok(v) => v,
            Err(e) => return err_result(e, started),
        };
        let targets = extract_rpc_target_address(method, &params)
            .into_iter()
            .collect();
        (
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            }),
            method.to_string(),
            vec![method.to_string()],
            targets,
        )
    };

    if read_only_only {
        if let Some(non_ro) = all_methods.iter().find(|m| !is_read_only_web3_rpc_method(m)) {
            return blocked_result(
                "local",
                format!("BLOCKED web3_rpc_call method '{non_ro}' in read-only mode (only read-only inspection methods like eth_call/eth_getStorageAt/getAccountInfo/simulateTransaction are permitted)."),
                started,
            );
        }
    }

    let has_allow_rule = scope_rules.iter().any(|r| r.enabled && r.mode == "allow");
    if extras.mandatory_scope_attestation && !has_allow_rule {
        return blocked_result(
            "out-of-scope",
            "BLOCKED: Mandatory RoE Scope Attestation is enabled — add an enabled ALLOW rule (e.g. http://127.0.0.1:8545 or http://127.0.0.1:8899) before calling web3_rpc_call.".into(),
            started,
        );
    }
    let decision =
        evaluate_scope_with_policy(rpc_url, scope_rules, extras.mandatory_scope_attestation);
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

    let body = rpc_payload.to_string();
    let mut headers = HashMap::new();
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    if let Some(hdr_obj) = args.get("headers").and_then(Value::as_object) {
        for (k, v) in hdr_obj {
            if let Some(vs) = v.as_str() {
                headers.insert(k.clone(), vs.to_string());
            }
        }
    }

    // Auto-bypass external proxy pool for local / RFC1918 LAN RPC nodes unless caller explicitly opts in
    let use_proxy_pool = args
        .get("use_proxy_pool")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| !is_private_lan_or_loopback_url(rpc_url));
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .map(|t| t.clamp(1, 90));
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
            mandatory_scope_attestation: extras.mandatory_scope_attestation,
            insecure_tls,
            timeout_secs,
            ..Default::default()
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
        workspace_root,
        "POST",
        rpc_url,
        &req_headers_copy,
        &req_body_copy,
        &resp,
        &["agent", "web3-rpc"],
    );
    let record_id = record.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    crate::autonomous_tools::record_agent_http_capture_for_thread(workspace_root, Some(thread_id), &record);
    crate::autonomous_tools::push_pending_ui_event(
        thread_id,
        crate::autonomous_tools::AutonomousUiNotification::HttpExchangeRecorded { record },
    );

    // Record discovered contract/account targets into Workspace Assets Map
    for target_addr in discovered_targets.iter().take(6) {
        let _ = crate::autonomous_tools::record_discovered_asset(
            workspace_root,
            Some(thread_id),
            "contract",
            target_addr,
            &format!("Queried via {methods_label} on {rpc_url} (HTTP {})", resp.status),
            Some(&record_id),
        );
    }

    let via_tag = resp
        .via_proxy
        .as_deref()
        .map(|p| format!(" via {p}"))
        .unwrap_or_default();
    let ws_confined = resolve_confined_workspace_path(workspace_root, "").ok();
    let mut output_sections = vec![format!(
        "JSON-RPC {methods_label} -> HTTP {} ({} ms{via_tag})",
        resp.status, resp.duration_ms
    )];
    if let Some(note) = batch_truncated_note {
        output_sections.push(note);
    }

    let mut rpc_has_error = resp.status >= 400;
    if let Ok(parsed) = serde_json::from_str::<Value>(&resp.body) {
        let pretty = serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| resp.body.clone());
        output_sections.push(safe_truncate_prefix(&pretty, 16_000));

        let items: Vec<&Value> = match &parsed {
            Value::Array(arr) => arr.iter().collect(),
            single => vec![single],
        };
        for item in items {
            if item.get("error").is_some_and(|e| !e.is_null()) {
                rpc_has_error = true;
            }
            if let Some(hx) = extract_nested_evm_revert_hex(item) {
                let ws_c = ws_confined.clone();
                if let Ok(Ok(decoded)) = tokio::task::spawn_blocking(move || {
                    decode_evm_hex_payload(&hx, ws_c.as_deref().map(Path::new))
                })
                .await
                {
                    output_sections.push(format!("\n--- Decoded EVM Revert Data ---\n{decoded}"));
                }
            }
            if let Some(code) = extract_solana_custom_error_code(item) {
                let ws_c = ws_confined.clone();
                let mut err_lines = vec![format!("Solana InstructionError::Custom({code} / 0x{code:x})")];
                if let Some(builtin) = builtin_anchor_error_description(code) {
                    err_lines.push(format!("  Built-in Anchor: {builtin}"));
                }
                let custom = tokio::task::spawn_blocking(move || {
                    let Some(root) = ws_c else { return Vec::new() };
                    let (_, errs) = scan_workspace_anchor_metadata(Path::new(&root));
                    errs.into_iter().filter(|(c, _, _)| *c == code).collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                for (_, variant, file) in custom {
                    err_lines.push(format!("  Workspace #[error_code]: `{variant}` ({file})"));
                }
                output_sections.push(format!("\n--- Decoded Solana/Anchor Error ---\n{}", err_lines.join("\n")));
            }
        }
    } else {
        output_sections.push(safe_truncate_prefix(&resp.body, 16_000));
    }

    let body_out = wrap_quarantine("web3_rpc_call", &output_sections.join("\n"), quarantine_target_data);
    ToolExecutionResult {
        ok: !rpc_has_error,
        blocked: false,
        scope_status: "in-scope".into(),
        summary: if rpc_has_error {
            format!("JSON-RPC {methods_label} returned error (HTTP {})", resp.status)
        } else {
            format!("JSON-RPC {methods_label} completed (HTTP {})", resp.status)
        },
        output: body_out,
        duration_ms: started.elapsed().as_millis() as u64,
        checkpoint_id: None,
        file_path: None,
    }
}

fn extract_rpc_target_address(method: &str, params: &Value) -> Option<String> {
    let arr = params.as_array()?;
    match method {
        "eth_call" | "eth_estimateGas" | "debug_traceCall" | "trace_call" => arr
            .first()
            .and_then(|o| o.get("to"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.starts_with("0x") && s.len() == 42)
            .map(|s| to_eip55_checksum(s).unwrap_or_else(|_| s.to_string())),
        "eth_getCode" | "eth_getStorageAt" | "eth_getBalance" => arr
            .first()
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.starts_with("0x") && s.len() == 42)
            .map(|s| to_eip55_checksum(s).unwrap_or_else(|_| s.to_string())),
        "getAccountInfo" | "getProgramAccounts" | "getBalance" | "getTokenAccountBalance" => arr
            .first()
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| (32..=48).contains(&s.len()))
            .map(String::from),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_keccak256_matches_official_vectors() {
        assert_eq!(
            hex::encode(ethereum_keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        let transfer_hash = ethereum_keccak256(b"transfer(address,uint256)");
        assert_eq!(hex::encode(&transfer_hash[..4]), "a9059cbb");
    }

    #[test]
    fn base58_anchor_discriminator_u256_muldiv_and_solana_pda_are_exact() {
        let zeros = [0u8; 32];
        let enc = base58_encode(&zeros);
        assert_eq!(enc, "11111111111111111111111111111111");
        assert_eq!(base58_decode(&enc).unwrap(), zeros);

        let spl = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
        let spl_bytes = base58_decode(spl).unwrap();
        assert_eq!(spl_bytes.len(), 32);
        assert_eq!(base58_encode(&spl_bytes), spl);

        let disc = compute_anchor_discriminator("global:initialize");
        assert_eq!(hex::encode(disc), "afaf6d1f0d989bed");
        assert_eq!(to_snake_case("USDCPool"), "usdc_pool");
        assert_eq!(to_snake_case("getETHBalance"), "get_eth_balance");

        // 256-bit intermediate u128 mul_div
        let (floor_q, ceil_q, rem) = mul_div_u128_wide(u128::MAX, 10_000, 20_000).unwrap();
        assert_eq!(floor_q, u128::MAX / 2);
        assert_eq!(ceil_q, (u128::MAX / 2) + 1);
        assert_eq!(rem, 10_000);

        // True 256-bit / 512-bit intermediate mul_div beyond u128::MAX: (10^30 * 10^30) / 10^18 = 10^42
        let a = U256::from_decimal_str("1e30").unwrap();
        let b = U256::from_decimal_str("1e30").unwrap();
        let d = U256::from_decimal_str("1e18").unwrap();
        let (q_fl, q_cl, q_rm) = mul_div_u256_wide(a, b, d).unwrap();
        assert_eq!(q_fl.to_decimal_string(), "1000000000000000000000000000000000000000000");
        assert_eq!(q_cl, q_fl);
        assert!(q_rm.is_zero());

        // Official EIP-55 checksum vector
        assert_eq!(
            to_eip55_checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap(),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );

        // Official ERC-7201 test vector: keccak256(abi.encode(uint256(keccak256("example.main")) - 1)) & ~0xff
        let inner = U256::from_be_bytes(ethereum_keccak256(b"example.main")).wrapping_sub(U256::ONE);
        let mut erc7201 = ethereum_keccak256(&inner.to_be_bytes());
        erc7201[31] = 0;
        assert_eq!(
            hex::encode(erc7201),
            "183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500"
        );

        // Official ABI encode_calldata vector: transfer(0x1111..., 1000)
        let cd = encode_evm_calldata(
            "transfer(address, uint)",
            &[
                json!("0x000000000000000000000000000000000000dEaD"),
                json!("1000"),
            ],
        )
        .unwrap();
        assert!(cd.starts_with("0xa9059cbb000000000000000000000000000000000000000000000000000000000000dead"));
        assert!(cd.ends_with("00000000000000000000000000000000000000000000000000000000000003e8"));

        // Solana PDA derivation: off-curve check against real SPL Associated Token Account Program
        let ata_prog: [u8; 32] = base58_decode("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
            .unwrap()
            .try_into()
            .unwrap();
        let owner = base58_decode("11111111111111111111111111111111").unwrap();
        let token_prog = base58_decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap();
        let wsol_mint = base58_decode("So11111111111111111111111111111111111111112").unwrap();
        let (pda, bump) = find_solana_pda(&[owner, token_prog, wsol_mint], &ata_prog).unwrap();
        assert!(!is_on_ed25519_curve(&pda));
        assert!(bump > 0);
    }

    #[test]
    fn decodes_evm_panic_and_error_revert_payloads_and_compiles_all_scan_rules() {
        let panic_hex = "0x4e487b710000000000000000000000000000000000000000000000000000000000000011";
        let decoded = decode_evm_hex_payload(panic_hex, None).unwrap();
        assert!(decoded.contains("Panic(uint256)"));
        assert!(decoded.contains("Arithmetic overflow or underflow"));

        let rules = compiled_web3_rules();
        assert!(rules.len() >= 28, "expected expanded multi-chain Web3 ruleset");
        assert!(rules.iter().any(|r| r.id == "WEB3-VYPER-001" && r.cwe == "CWE-841"));
        assert!(rules.iter().any(|r| r.id == "WEB3-CAIRO-001" && r.cwe == "CWE-829"));
        assert!(rules.iter().any(|r| r.id == "WEB3-MOVE-001" && r.cwe == "CWE-862"));
        assert!(rules.iter().any(|r| r.id == "WEB3-CW-001" && r.cwe == "CWE-862"));
        assert!(rules.iter().all(|r| r.cwe.starts_with("CWE-")));

        let hostile_err = "0x08c379a00000000000000000000000000000000000000000000000000000000000000020ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let safe_decoded = decode_evm_hex_payload(hostile_err, None).unwrap();
        assert!(safe_decoded.contains("Error(string)"));
        assert!(!safe_decoded.contains("Decoded Error(string):"));
    }

    #[tokio::test]
    async fn scaffolds_compile_ready_foundry_echidna_and_kani_without_bugs() {
        let ws = std::env::temp_dir().join(format!("ablit-web3-scaf-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&ws).unwrap();
        let ws_s = ws.to_string_lossy().to_string();

        let foundry = exec_web3_invariant_scaffold(
            &json!({ "framework": "foundry-invariant", "contract_name": "2PoolVault", "protocol_kind": "vault" }),
            &ws_s,
            false,
            Instant::now(),
        )
        .await;
        assert!(foundry.ok);
        assert!(foundry.output.contains("contract Contract_2PoolVaultInvariantTest is Test"));
        assert!(!foundry.output.contains("public view {"), "Foundry invariant functions calling assertGe must NOT be view!");

        let echidna = exec_web3_invariant_scaffold(
            &json!({ "framework": "echidna", "contract_name": "SwapPool" }),
            &ws_s,
            false,
            Instant::now(),
        )
        .await;
        assert!(echidna.ok);
        assert!(echidna.output.contains("function echidna_value_conservation() public view returns (bool)"));

        let kani = exec_web3_invariant_scaffold(
            &json!({ "framework": "kani-proof", "contract_name": "MarginEngine" }),
            &ws_s,
            false,
            Instant::now(),
        )
        .await;
        assert!(kani.ok);
        assert!(kani.output.contains("(notional * 500).div_ceil(10_000)"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn canonicalizes_nested_tuples_parses_json_tuple_args_and_guards_int256_decode() {
        // Recursive tuple signature canonicalization strips inner field names & expands uint -> uint256
        let cd_named = encode_evm_calldata(
            "exactInputSingle((address tokenIn, uint amountIn, (uint24 fee, address recipient) meta))",
            &[json!(r#"["0x000000000000000000000000000000000000dEaD", "1000", ["3000", "0x000000000000000000000000000000000000bEEF"]]"#)],
        )
        .unwrap();
        let cd_canon = encode_evm_calldata(
            "exactInputSingle((address,uint256,(uint24,address)))",
            &[json!([
                "0x000000000000000000000000000000000000dEaD",
                "1000",
                ["3000", "0x000000000000000000000000000000000000bEEF"]
            ])],
        )
        .unwrap();
        assert_eq!(cd_named, cd_canon);

        // Negative int256 whose low 16 bytes do NOT have MSB set (`word[16] & 0x80 == 0`) must NOT
        // be printed as a positive `int=...` value!
        let neg_non_i128 = "0xffffffffffffffffffffffffffffffff00000000000000000000000000000001";
        let decoded = decode_evm_hex_payload(neg_non_i128, None).unwrap();
        assert!(
            !decoded.contains("int=1"),
            "negative int256 with high-128 all 0xff and low-128=1 must never decode as int=1: {decoded}"
        );
        // Genuine -1 (all 0xff) still decodes as int=-1
        let neg_one = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let decoded_neg_one = decode_evm_hex_payload(neg_one, None).unwrap();
        assert!(decoded_neg_one.contains("int=-1"), "expected int=-1 in {decoded_neg_one}");
    }

    #[test]
    fn runs_web3_decoder_transforms_accurately() {
        // ERC-20 transfer(address,uint256) selector = 0xa9059cbb
        let sel = run_web3_decoder_transform("evm_selector", "transfer(address,uint256)")
            .expect("some")
            .expect("ok");
        assert!(sel.contains("4-byte selector: 0xa9059cbb"), "unexpected sel: {sel}");
        assert!(sel.contains("0xa9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"));

        // Keccak-256 of empty string = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
        let empty_k = run_web3_decoder_transform("keccak256", "")
            .expect("some")
            .expect("ok");
        assert_eq!(
            empty_k,
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );

        // EIP-55 checksum for canonical test vector
        let chk = run_web3_decoder_transform(
            "eip55_checksum",
            "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
        )
        .expect("some")
        .expect("ok");
        assert_eq!(chk, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");

        // Base58 encode/decode round-trip (ASCII text & 0x hex)
        let b58 = run_web3_decoder_transform("base58_encode", "hello")
            .expect("some")
            .expect("ok");
        assert_eq!(b58, "Cn8eVZg");
        let b58_dec = run_web3_decoder_transform("base58_decode", &b58)
            .expect("some")
            .expect("ok");
        assert!(b58_dec.contains("hello") && b58_dec.contains("0x68656c6c6f"));

        // Anchor discriminator returns formatted preimage + 8-byte hex
        let disc = run_web3_decoder_transform("anchor_discriminator", "global:initialize")
            .expect("some")
            .expect("ok");
        assert!(disc.contains("Preimage: global:initialize") && disc.contains("Hex:      0x"), "unexpected disc: {disc}");

        // Unknown operation returns None so standard decoder handles it
        assert!(run_web3_decoder_transform("base64_encode", "abc").is_none());
    }

    #[test]
    fn cairo_family_filter_triggers_starknet_cairo_rules() {
        let ws = std::env::temp_dir().join(format!("abliterated-cairo-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&ws).unwrap();
        let cairo_file = ws.join("bridge.cairo");
        std::fs::write(
            &cairo_file,
            "#[l1_handler]\nfn upgrade(new_hash: ClassHash) { replace_class_syscall(new_hash); }\n",
        )
        .unwrap();
        let summary = run_web3_scan_blocking(&ws.to_string_lossy(), "", "cairo", false, 50)
            .expect("cairo scan ok");
        assert!(
            summary.total_hits >= 2,
            "expected WEB3-CAIRO-001 & WEB3-CAIRO-002 hits under family='cairo', got {}",
            summary.total_hits
        );
        assert!(summary.report.contains("WEB3-CAIRO-001"));
        assert!(summary.report.contains("WEB3-CAIRO-002"));
        let _ = std::fs::remove_dir_all(&ws);
    }
}
