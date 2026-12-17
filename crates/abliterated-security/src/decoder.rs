// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

fn decode_base64_any(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD
        .decode(raw)
        .or_else(|_| STANDARD_NO_PAD.decode(raw))
        .or_else(|_| URL_SAFE.decode(raw))
        .or_else(|_| URL_SAFE_NO_PAD.decode(raw))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodeResult {
    pub operation: String,
    pub output: String,
    pub ok: bool,
    pub error: Option<String>,
}

const MAX_DECODER_INPUT_BYTES: usize = 2 * 1024 * 1024;

pub fn run_transform(operation: &str, input: &str) -> DecodeResult {
    if input.len() > MAX_DECODER_INPUT_BYTES {
        return err(
            operation,
            format!("Input exceeds {} MiB decoder safety limit", MAX_DECODER_INPUT_BYTES / (1024 * 1024)),
        );
    }
    match operation {
        "base64_encode" => ok(operation, STANDARD.encode(input.as_bytes())),
        "base64_decode" => match decode_base64_any(input.trim()) {
            Ok(bytes) => ok(operation, String::from_utf8_lossy(&bytes).to_string()),
            Err(e) => err(operation, format!("Invalid Base64: {e}")),
        },
        "hex_encode" => ok(operation, hex::encode(input.as_bytes())),
        "hex_decode" => match hex::decode(input.trim()) {
            Ok(bytes) => ok(operation, String::from_utf8_lossy(&bytes).to_string()),
            Err(e) => err(operation, format!("Invalid Hex: {e}")),
        },
        "url_encode" => {
            let mut encoded = String::with_capacity(input.len());
            for b in input.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        encoded.push(b as char);
                    }
                    _ => {
                        let _ = write!(&mut encoded, "%{b:02X}");
                    }
                }
            }
            ok(operation, encoded)
        }
        "url_decode" => match url_decode_str(input) {
            Ok(s) => ok(operation, s),
            Err(e) => err(operation, e),
        },
        "sha256" => {
            let mut hasher = Sha256::new();
            hasher.update(input.as_bytes());
            ok(operation, hex::encode(hasher.finalize()))
        }
        "jwt_decode" => decode_jwt(input),
        _ => err(operation, format!("Unsupported operation: {operation}")),
    }
}

const MAX_DECODER_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

struct BoundedJsonWriter {
    buf: Vec<u8>,
    cap: usize,
}

impl BoundedJsonWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
        }
    }
}

impl std::io::Write for BoundedJsonWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "output exceeds safety cap",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialize_json_bounded(value: &serde_json::Value, max_bytes: usize) -> Result<String, String> {
    let mut pretty_writer = BoundedJsonWriter::new(max_bytes);
    if serde_json::to_writer_pretty(&mut pretty_writer, value).is_ok() {
        return String::from_utf8(pretty_writer.buf)
            .map_err(|_| "Decoded JWT JSON contained invalid UTF-8".to_string());
    }
    let mut compact_writer = BoundedJsonWriter::new(max_bytes);
    serde_json::to_writer(&mut compact_writer, value).map_err(|_| {
        format!(
            "Decoded JWT JSON exceeded {} MiB output safety limit",
            max_bytes / (1024 * 1024)
        )
    })?;
    String::from_utf8(compact_writer.buf)
        .map_err(|_| "Decoded JWT JSON contained invalid UTF-8".to_string())
}

fn decode_jwt(token: &str) -> DecodeResult {
    let trimmed = token.trim();
    let raw = if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"bearer "))
    {
        trimmed[7..].trim()
    } else {
        trimmed
    };
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return err("jwt_decode", "Expected JWT with header.payload[.signature] (2 or 3 segments)".into());
    }
    let decode_part = |seg: &str| -> Result<serde_json::Value, String> {
        let bytes = URL_SAFE_NO_PAD
            .decode(seg)
            .or_else(|_| URL_SAFE.decode(seg))
            .or_else(|_| STANDARD.decode(seg))
            .or_else(|_| STANDARD_NO_PAD.decode(seg))
            .map_err(|e| format!("JWT segment base64 error: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("JWT segment JSON error: {e}"))
    };

    match (decode_part(parts[0]), decode_part(parts[1])) {
        (Ok(header), Ok(payload)) => {
            let sig = parts.get(2).copied().unwrap_or("");
            let security_audit = analyze_jwt_security(&header, &payload, sig);
            let pretty = serde_json::json!({
                "header": header,
                "payload": payload,
                "signature": sig,
                "securityAudit": security_audit,
            });
            match serialize_json_bounded(&pretty, MAX_DECODER_OUTPUT_BYTES) {
                Ok(rendered) => ok("jwt_decode", rendered),
                Err(e) => err("jwt_decode", e),
            }
        }
        (Err(e), _) | (_, Err(e)) => err("jwt_decode", e),
    }
}

fn format_jwt_timestamp(ts: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(ts, 0).map(|dt| dt.to_rfc3339())
}

fn format_human_delta_secs(delta_secs: i64) -> String {
    let abs = delta_secs.unsigned_abs();
    if abs < 60 {
        format!("{abs}s")
    } else if abs < 3600 {
        format!("{}m {}s", abs / 60, abs % 60)
    } else if abs < 86_400 {
        format!("{}h {}m", abs / 3600, (abs % 3600) / 60)
    } else {
        format!("{}d {}h", abs / 86_400, (abs % 86_400) / 3600)
    }
}

fn analyze_jwt_security(
    header: &serde_json::Value,
    payload: &serde_json::Value,
    signature: &str,
) -> serde_json::Value {
    let mut warnings: Vec<serde_json::Value> = Vec::new();
    let alg = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim();

    if alg.is_empty() {
        warnings.push(serde_json::json!({
            "severity": "high",
            "code": "JWT_MISSING_ALG",
            "message": "Header is missing `alg` claim."
        }));
    } else if alg.eq_ignore_ascii_case("none") {
        warnings.push(serde_json::json!({
            "severity": "critical",
            "code": "JWT_ALG_NONE",
            "message": "Token uses `alg: none` (unsigned JWT). Verify server rejects unsigned tokens."
        }));
    } else if matches!(alg.to_ascii_uppercase().as_str(), "HS256" | "HS384" | "HS512") {
        warnings.push(serde_json::json!({
            "severity": "info",
            "code": "JWT_HMAC_ALG",
            "message": format!("Symmetric HMAC ({alg}): test for weak secret brute-force and RS256->HS256 key confusion.")
        }));
    }

    if signature.trim().is_empty() {
        warnings.push(serde_json::json!({
            "severity": "critical",
            "code": "JWT_EMPTY_SIGNATURE",
            "message": "Token carries an empty signature segment."
        }));
    }

    for dangerous_hdr in ["jku", "x5u", "jwk", "x5c"] {
        if header.get(dangerous_hdr).is_some() {
            warnings.push(serde_json::json!({
                "severity": "high",
                "code": format!("JWT_HEADER_{}", dangerous_hdr.to_ascii_uppercase()),
                "message": format!("Header includes `{dangerous_hdr}` — test for SSRF / attacker-controlled key injection.")
            }));
        }
    }
    if let Some(kid) = header.get("kid").and_then(serde_json::Value::as_str) {
        if kid.contains('/') || kid.contains("..") || kid.contains('\'') || kid.contains(';') {
            warnings.push(serde_json::json!({
                "severity": "high",
                "code": "JWT_SUSPICIOUS_KID",
                "message": format!("`kid` contains path/SQL/command characters (`{kid}`) — test for traversal/SQLi.")
            }));
        } else {
            warnings.push(serde_json::json!({
                "severity": "info",
                "code": "JWT_HAS_KID",
                "message": format!("Header carries `kid` (`{kid}`): test for path traversal, SQLi, or JWKS spoofing.")
            }));
        }
    }

    let now_ts = Utc::now().timestamp();
    let iat_raw = payload.get("iat").and_then(serde_json::Value::as_i64);
    let nbf_raw = payload.get("nbf").and_then(serde_json::Value::as_i64);
    let exp_raw = payload.get("exp").and_then(serde_json::Value::as_i64);

    let (expiry_status, expiry_detail) = if let Some(exp) = exp_raw {
        if now_ts >= exp {
            let ago = format_human_delta_secs(now_ts.saturating_sub(exp));
            warnings.push(serde_json::json!({
                "severity": "info",
                "code": "JWT_EXPIRED",
                "message": format!("Token expired {ago} ago — verify whether server still accepts expired tokens.")
            }));
            ("expired", format!("Expired {ago} ago"))
        } else {
            let rem = format_human_delta_secs(exp.saturating_sub(now_ts));
            if exp.saturating_sub(now_ts) > 30 * 86_400 {
                warnings.push(serde_json::json!({
                    "severity": "low",
                    "code": "JWT_LONG_TTL",
                    "message": format!("Long-lived JWT expires in {rem} (>30d) — increases stolen token blast radius.")
                }));
            }
            ("valid", format!("Expires in {rem}"))
        }
    } else {
        warnings.push(serde_json::json!({
            "severity": "medium",
            "code": "JWT_NO_EXP",
            "message": "Token has no `exp` expiration claim (non-expiring session token)."
        }));
        ("no_exp", "No expiration claim".to_string())
    };

    if let Some(nbf) = nbf_raw {
        if now_ts < nbf {
            let rem = format_human_delta_secs(nbf.saturating_sub(now_ts));
            warnings.push(serde_json::json!({
                "severity": "info",
                "code": "JWT_NOT_YET_VALID",
                "message": format!("Token `nbf` is {rem} in the future.")
            }));
        }
    }

    serde_json::json!({
        "alg": if alg.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(alg.to_string()) },
        "expiryStatus": expiry_status,
        "expiryDetail": expiry_detail,
        "iatUtc": iat_raw.and_then(format_jwt_timestamp),
        "nbfUtc": nbf_raw.and_then(format_jwt_timestamp),
        "expUtc": exp_raw.and_then(format_jwt_timestamp),
        "warnings": warnings,
    })
}

fn url_decode_str(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("Truncated percent escape at end of input".to_string());
            }
            if !bytes[i + 1].is_ascii_hexdigit() || !bytes[i + 2].is_ascii_hexdigit() {
                let bad = String::from_utf8_lossy(&bytes[i + 1..i + 3]);
                return Err(format!("Invalid hex escape %{bad}"));
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "Invalid UTF-8 in percent sequence".to_string())?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|_| format!("Invalid hex escape %{hex_str}"))?;
            out.push(val);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).to_string())
}

fn ok(op: &str, output: String) -> DecodeResult {
    DecodeResult {
        operation: op.to_string(),
        output,
        ok: true,
        error: None,
    }
}

fn err(op: &str, msg: String) -> DecodeResult {
    DecodeResult {
        operation: op.to_string(),
        output: String::new(),
        ok: false,
        error: Some(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_base64_and_jwt() {
        let enc = run_transform("base64_encode", "abliterated.tools");
        assert!(enc.ok);
        let dec = run_transform("base64_decode", &enc.output);
        assert_eq!(dec.output, "abliterated.tools");

        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.sig";
        let decoded = run_transform("jwt_decode", jwt);
        assert!(decoded.ok);
        assert!(decoded.output.contains("admin"));

        // Reject signed-hex percent escapes like %+A and >3 segment JWTs, accept Bearer prefix & padded URL-safe Base64
        assert!(!run_transform("url_decode", "%+A").ok);
        assert!(!run_transform("url_decode", "%-1").ok);
        assert_eq!(run_transform("url_decode", "a%20b+c").output, "a b c");
        assert!(run_transform("jwt_decode", &format!("Bearer {jwt}")).ok);
        assert!(!run_transform("jwt_decode", &format!("{jwt}.extra")).ok);
        // Multi-byte UTF-8 input where byte index 7 is mid-character must never panic
        assert!(!run_transform("jwt_decode", "hello—world").ok);
        assert!(!run_transform("jwt_decode", "中文测试字符串").ok);
        let url_padded = URL_SAFE.encode(b"hi??");
        assert_eq!(run_transform("base64_decode", &url_padded).output, "hi??");
        let std_nopad = STANDARD_NO_PAD.encode(b"hello");
        assert_eq!(run_transform("base64_decode", &std_nopad).output, "hello");
        assert!(decoded.ok);
        assert!(decoded.output.contains("\"role\": \"admin\""));

        let trunc = run_transform("url_decode", "hello%2");
        assert!(!trunc.ok);
        let pct_only = run_transform("url_decode", "hello%");
        assert!(!pct_only.ok);

        // Enriched JWT lint: alg:none + empty sig + missing exp + jku header injection
        let bad_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","jku":"https://evil.example/jwks.json"}"#);
        let bad_pay = URL_SAFE_NO_PAD.encode(r#"{"sub":"u1","exp":1600000000}"#);
        let bad_jwt = format!("{bad_hdr}.{bad_pay}.");
        let audit_res = run_transform("jwt_decode", &bad_jwt);
        assert!(audit_res.ok);
        let audit_json: serde_json::Value = serde_json::from_str(&audit_res.output).unwrap();
        assert_eq!(audit_json["securityAudit"]["expiryStatus"], "expired");
        let codes: Vec<String> = audit_json["securityAudit"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|w| w.get("code").and_then(|c| c.as_str()).map(String::from))
            .collect();
        assert!(codes.contains(&"JWT_ALG_NONE".to_string()));
        assert!(codes.contains(&"JWT_EMPTY_SIGNATURE".to_string()));
        assert!(codes.contains(&"JWT_HEADER_JKU".to_string()));
        assert!(codes.contains(&"JWT_EXPIRED".to_string()));
        let ok_url = run_transform("url_decode", "hello+world%21");
        assert!(ok_url.ok);
        assert_eq!(ok_url.output, "hello world!");

        // Deeply nested dense JSON JWT falls back to bounded compact serialization instead of amplifying memory
        let depth = 100usize;
        let mut dense_json = "[".repeat(depth);
        for i in 0..30_000 {
            if i > 0 {
                dense_json.push(',');
            }
            dense_json.push('0');
        }
        dense_json.push_str(&"]".repeat(depth));
        let dense_jwt = format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}"),
            URL_SAFE_NO_PAD.encode(dense_json.as_bytes())
        );
        let bounded = run_transform("jwt_decode", &dense_jwt);
        assert!(bounded.ok, "compact fallback should succeed: {:?}", bounded.error);
        assert!(
            bounded.output.len() <= MAX_DECODER_OUTPUT_BYTES,
            "JWT output must stay within 4 MiB cap (got {} bytes)",
            bounded.output.len()
        );
    }
}
