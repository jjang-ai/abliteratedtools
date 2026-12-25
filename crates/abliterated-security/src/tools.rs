// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use abliterated_platform::augmented_safe_path_dirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedTool {
    pub id: String,
    pub name: String,
    pub category: String, // "scanner" | "recon" | "sast" | "web3" | "agent-cli" | "runtime"
    pub installed: bool,
    pub resolved_path: Option<String>,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
}

const TOOL_CATALOG: &[(&str, &str, &str, &str, &str)] = &[
    ("nmap", "Nmap", "recon", "Network port & service discovery", "brew install nmap  # or apt/winget install nmap"),
    ("nuclei", "Nuclei", "scanner", "Template-based vulnerability scanner", "brew install nuclei  # or go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ("ffuf", "ffuf", "recon", "Fast web fuzzer & directory discovery", "brew install ffuf  # or go install github.com/ffuf/ffuf/v2@latest"),
    ("subfinder", "Subfinder", "recon", "Passive subdomain enumeration", "brew install subfinder  # or go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ("httpx", "httpx", "recon", "Fast multi-purpose HTTP prober", "brew install httpx  # or go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ("katana", "Katana", "recon", "Fast headless/standard web crawler & endpoint discovery", "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    ("sqlmap", "sqlmap", "scanner", "Automated SQL injection detection", "brew install sqlmap  # or pipx install sqlmap"),
    ("semgrep", "Semgrep", "sast", "Static code analysis & SARIF rules", "brew install semgrep  # or pipx install semgrep"),
    ("gitleaks", "Gitleaks", "sast", "Git history secret scanner", "brew install gitleaks"),
    ("trivy", "Trivy", "sast", "Container, IaC & dependency vulnerability scanner", "brew install trivy"),
    ("slither", "Slither", "web3", "Solidity static analysis & detector suite", "pipx install slither-analyzer"),
    ("aderyn", "Aderyn", "web3", "Rust-native Solidity/Foundry AST security analyzer", "cargo install aderyn"),
    ("forge", "Foundry (forge)", "web3", "Solidity test, fuzz & invariant verification runner", "curl -L https://foundry.paradigm.xyz | bash && foundryup"),
    ("halmos", "Halmos", "web3", "Symbolic testing for EVM smart contracts", "pipx install halmos"),
    ("echidna", "Echidna", "web3", "Property-based EVM smart-contract fuzzer", "brew install echidna"),
    ("medusa", "Medusa", "web3", "Parallel coverage-guided Solidity fuzzer", "go install github.com/crytic/medusa@latest"),
    ("solana", "Solana CLI", "web3", "Solana/SVM validator & program inspection CLI", "sh -c \"$(curl -sSfL https://release.anza.xyz/stable/install)\""),
    ("anchor", "Anchor", "web3", "Solana Anchor smart-contract framework & test runner", "cargo install --git https://github.com/coral-xyz/anchor avm --force"),
    ("kani", "Kani", "web3", "Bit-precise Rust formal model checker", "cargo install --locked kani-verifier && cargo kani setup"),
    ("solc", "solc", "web3", "Solidity compiler", "brew install solidity  # or pipx install solc-select"),
    ("sui", "Sui CLI", "web3", "Sui Move compiler, test & package audit CLI", "brew install sui"),
    ("aptos", "Aptos CLI", "web3", "Aptos Move compiler, prover & package audit CLI", "brew install aptos"),
    ("snforge", "Starknet Foundry", "web3", "Cairo / Starknet smart-contract test & fuzz runner", "curl -L https://raw.githubusercontent.com/foundry-rs/starknet-foundry/master/scripts/install.sh | sh"),
    ("cosmwasm-check", "CosmWasm Check", "web3", "CosmWasm Wasm contract static verifier", "cargo install cosmwasm-check"),
    ("nargo", "Noir (nargo)", "web3", "Noir ZK circuit compiler & constraint test runner", "curl -L https://raw.githubusercontent.com/noir-lang/noirup/main/install | bash && noirup"),
    ("lean", "Lean 4", "web3", "Formal theorem prover for protocol invariants", "curl https://elan.lean-lang.org/elan-init.sh -sSf | sh"),
    ("docker", "Docker / Lab", "runtime", "Isolated container sandbox runtime", "brew install --cask docker  # or orbstack"),
    ("podman", "Podman / Lab", "runtime", "Rootless container sandbox runtime", "brew install podman"),
];

pub fn discover_local_tools() -> Vec<DetectedTool> {
    let search_dirs = augmented_safe_path_dirs();
    TOOL_CATALOG
        .iter()
        .map(|(bin, name, cat, desc, hint)| {
            let resolved = find_binary_in_dirs(bin, &search_dirs);
            DetectedTool {
                id: (*bin).to_string(),
                name: (*name).to_string(),
                category: (*cat).to_string(),
                installed: resolved.is_some(),
                resolved_path: resolved,
                description: (*desc).to_string(),
                install_hint: Some((*hint).to_string()),
            }
        })
        .collect()
}

fn is_valid_binary_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed == name
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains(':')
        && !trimmed.chars().any(char::is_control)
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.contains("..")
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
        let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // Verify effective user can actually execute (rejects foreign-owned 0o700 binaries)
        unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(target_os = "windows")]
    {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return false;
        };
        let dot_ext = format!(".{}", ext.to_ascii_lowercase());
        let pathext = std::env::var("PATHEXT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ".EXE;.CMD;.BAT;.COM".to_string());
        pathext
            .split(';')
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(&dot_ext))
    }
    #[cfg(all(not(unix), not(target_os = "windows")))]
    {
        true
    }
}

fn find_binary_in_dirs(name: &str, search_dirs: &[PathBuf]) -> Option<String> {
    if !is_valid_binary_name(name) {
        return None;
    }

    for dir in search_dirs {
        // Strictly ignore empty or relative PATH entries (e.g. "", ".") to prevent CWD binary hijacking
        if !dir.is_absolute() {
            continue;
        }
        #[cfg(target_os = "windows")]
        {
            const WIN_EXTS: &[&str] = &[".exe", ".cmd", ".bat", ".com"];
            let lower = name.to_ascii_lowercase();
            let has_win_ext = WIN_EXTS.iter().any(|ext| lower.ends_with(ext));
            if has_win_ext {
                let candidate = dir.join(name);
                if is_executable_file(&candidate) {
                    return Some(candidate.to_string_lossy().to_string());
                }
            } else {
                // Prefer Windows executables (.exe/.cmd/.bat/.com) over extensionless Unix shell shims
                for ext in WIN_EXTS {
                    let win_bin = dir.join(format!("{name}{ext}"));
                    if is_executable_file(&win_bin) {
                        return Some(win_bin.to_string_lossy().to_string());
                    }
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate.to_string_lossy().to_string());
            }
        }
    }
    None
}

pub fn find_binary(name: &str) -> Option<String> {
    if !is_valid_binary_name(name) {
        return None;
    }
    let search_dirs = augmented_safe_path_dirs();
    find_binary_in_dirs(name, &search_dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn blocks_relative_path_hijacking_and_requires_executable_permissions() {
        assert!(find_binary("../nmap").is_none());
        assert!(find_binary("sub/nmap").is_none());
        assert!(find_binary("").is_none());
        assert!(find_binary("C:evil.exe").is_none());
        assert!(find_binary("tool:stream").is_none());
        assert!(find_binary("nmap\n").is_none());

        let dir = std::env::temp_dir().join(format!("abliterated-tools-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let non_exec = dir.join("fake_tool");
        fs::write(&non_exec, "#!/bin/sh\necho hi\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                find_binary_in_dirs("fake_tool", std::slice::from_ref(&dir)).is_none(),
                "Non-executable 0644 file must not be returned as binary"
            );

            fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                find_binary_in_dirs("fake_tool", std::slice::from_ref(&dir)).as_deref(),
                Some(non_exec.to_string_lossy().as_ref())
            );
        }

        // Relative search dirs (".", "", "bin") must always be ignored
        let rel_dirs = vec![PathBuf::from(""), PathBuf::from("."), PathBuf::from("bin")];
        assert!(find_binary_in_dirs("fake_tool", &rel_dirs).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
