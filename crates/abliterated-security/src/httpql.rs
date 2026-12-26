// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRecordSummary {
    pub id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub length: usize,
    pub duration_ms: u64,
    pub tags: Vec<String>,
    #[serde(default)]
    pub req_headers: String,
    #[serde(default)]
    pub res_headers: String,
    #[serde(default)]
    pub req_body: String,
    #[serde(default)]
    pub res_body: String,
}

const MAX_HTTPQL_LEN: usize = 4096;
const MAX_HTTPQL_CLAUSES: usize = 32;
const MAX_HTTPQL_DEPTH: usize = 12;

/// Splits an HTTPQL expression at top-level (depth 0, outside quotes) on a 2-byte operator
/// (`||` or `&&`) or case-insensitive keyword (`OR` / `AND`) bounded by whitespace/parens.
fn split_top_level_logical<'a>(expr: &'a str, sym: &[u8; 2], word: &str) -> Vec<&'a str> {
    let bytes = expr.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let wlen = word.len();
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1 + expr[i + 1..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 {
            if i + 2 <= bytes.len() && bytes[i] == sym[0] && bytes[i + 1] == sym[1] {
                parts.push(&expr[start..i]);
                i += 2;
                start = i;
                if parts.len() > MAX_HTTPQL_CLAUSES {
                    return parts;
                }
                continue;
            }
            if i > 0
                && i + wlen < bytes.len()
                && (bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')')
                && (bytes[i + wlen].is_ascii_whitespace() || bytes[i + wlen] == b'(')
                && expr
                    .get(i..i + wlen)
                    .is_some_and(|s| s.eq_ignore_ascii_case(word))
            {
                parts.push(&expr[start..i]);
                i += wlen;
                start = i;
                if parts.len() > MAX_HTTPQL_CLAUSES {
                    return parts;
                }
                continue;
            }
        }
        i += 1;
    }
    if start <= expr.len() {
        parts.push(&expr[start..]);
    }
    parts
}

fn strip_enclosing_parens(expr: &str) -> Option<&str> {
    let t = expr.trim();
    if !t.starts_with('(') || !t.ends_with(')') {
        return None;
    }
    let bytes = t.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1 + t[i + 1..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 && i < bytes.len() - 1 {
                return None;
            }
        }
        i += 1;
    }
    if depth == 0 {
        Some(&t[1..t.len() - 1])
    } else {
        None
    }
}

/// Strips a single matching pair of outer single or double quotes and unescapes `\"`, `\'`, `\\`.
fn strip_outer_quotes(raw: &str) -> String {
    let t = raw.trim();
    let (inner, was_quoted) = if t.len() >= 2 {
        if let Some(s) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            (s, true)
        } else if let Some(s) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            (s, true)
        } else {
            (t, false)
        }
    } else {
        (t, false)
    };
    if !was_quoted || !inner.contains('\\') {
        return inner.to_string();
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\'') => out.push('\''),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn eval_httpql_expr(record: &HttpRecordSummary, expr: &str, depth: usize, clause_budget: &mut usize) -> bool {
    if depth > MAX_HTTPQL_DEPTH || *clause_budget > MAX_HTTPQL_CLAUSES {
        return false;
    }
    let mut current = expr.trim();
    while let Some(inner) = strip_enclosing_parens(current) {
        current = inner.trim();
    }
    if current.is_empty() {
        return true;
    }
    // Lower precedence: OR (`||` / `OR`)
    let or_parts = split_top_level_logical(current, b"||", "OR");
    if or_parts.len() > MAX_HTTPQL_CLAUSES {
        return false;
    }
    if or_parts.len() > 1 {
        let non_empty: Vec<&str> = or_parts
            .into_iter()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if non_empty.is_empty() {
            return false;
        }
        return non_empty
            .into_iter()
            .any(|p| eval_httpql_expr(record, p, depth + 1, clause_budget));
    }
    // Higher precedence: AND (`&&` / `AND`)
    let and_parts = split_top_level_logical(current, b"&&", "AND");
    if and_parts.len() > MAX_HTTPQL_CLAUSES {
        return false;
    }
    if and_parts.len() > 1 {
        let non_empty: Vec<&str> = and_parts
            .into_iter()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if non_empty.is_empty() {
            return false;
        }
        return non_empty
            .into_iter()
            .all(|p| eval_httpql_expr(record, p, depth + 1, clause_budget));
    }
    *clause_budget += 1;
    if *clause_budget > MAX_HTTPQL_CLAUSES {
        return false;
    }
    if let Some(inner) = current.strip_prefix('!') {
        let trimmed_inner = inner.trim();
        if trimmed_inner.is_empty() {
            return false;
        }
        return !eval_httpql_expr(record, trimmed_inner, depth + 1, clause_budget);
    }
    eval_clause(record, current)
}

/// Evaluates an HTTPQL filter expression supporting `&&`/`AND`, `||`/`OR`, parentheses, and
/// header/body/metadata predicates, e.g.:
/// `req.method == "POST" && (resp.status >= 500 || resp.body ~ "SQL syntax")`
pub fn matches_httpql(record: &HttpRecordSummary, query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.len() > MAX_HTTPQL_LEN {
        return false;
    }
    let mut budget = 0usize;
    eval_httpql_expr(record, trimmed, 0, &mut budget)
}

/// Validates HTTPQL filter syntax so UI banners can surface typos (unknown dotted fields,
/// unbalanced quotes/parentheses, or non-numeric status/length comparisons) instead of silently
/// matching 0 rows. Free-text queries remain valid.
pub fn validate_httpql_syntax(query: &str) -> Result<(), String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > MAX_HTTPQL_LEN {
        return Err(format!("Filter exceeds {MAX_HTTPQL_LEN} character limit"));
    }
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth: i32 = 0;
    for ch in trimmed.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err("Unexpected closing parenthesis ')'".into());
                }
            }
            _ => {}
        }
    }
    if let Some(q) = quote {
        return Err(format!("Unclosed string literal ({q})"));
    }
    if depth > 0 {
        return Err("Unclosed opening parenthesis '('".into());
    }

    fn validate_expr(expr: &str, depth: usize, clauses: &mut usize) -> Result<(), String> {
        let mut s = expr.trim();
        while let Some(inner) = strip_enclosing_parens(s) {
            s = inner.trim();
        }
        if s.is_empty() {
            return Err("Empty filter expression".into());
        }
        if depth > MAX_HTTPQL_DEPTH {
            return Err("Filter nesting exceeds maximum depth".into());
        }
        let or_parts = split_top_level_logical(s, b"||", "or");
        if or_parts.len() > 1 {
            for part in or_parts {
                validate_expr(part, depth + 1, clauses)?;
            }
            return Ok(());
        }
        let and_parts = split_top_level_logical(s, b"&&", "and");
        if and_parts.len() > 1 {
            for part in and_parts {
                validate_expr(part, depth + 1, clauses)?;
            }
            return Ok(());
        }
        *clauses += 1;
        if *clauses > MAX_HTTPQL_CLAUSES {
            return Err(format!("Filter exceeds maximum {MAX_HTTPQL_CLAUSES} clauses"));
        }
        if let Some(inner) = s.strip_prefix('!') {
            return validate_expr(inner, depth + 1, clauses);
        }
        if let Some((raw_field, op, raw_val)) = split_first_unquoted_operator(s) {
            let field = raw_field.trim().to_ascii_lowercase();
            let val = strip_outer_quotes(raw_val.trim());
            if is_known_httpql_field(&field) {
                let is_num_field = matches!(
                    field.as_str(),
                    "resp.status"
                        | "res.status"
                        | "resp.code"
                        | "res.code"
                        | "status"
                        | "code"
                        | "resp.len"
                        | "res.len"
                        | "length"
                        | "duration"
                        | "ms"
                );
                if is_num_field {
                    if val.parse::<u64>().is_err() {
                        return Err(format!(
                            "Field '{field}' expects a non-negative integer (got '{val}')"
                        ));
                    }
                    if op == "~" || op == "!~" {
                        return Err(format!(
                            "Operator '{op}' is not valid for numeric field '{field}' (use ==, !=, >=, <=, >, <)"
                        ));
                    }
                } else if matches!(op, ">=" | "<=" | ">" | "<") {
                    return Err(format!(
                        "Numeric operator '{op}' is not valid for text field '{field}'"
                    ));
                }
            } else if field.starts_with("req.")
                || field.starts_with("resp.")
                || field.starts_with("res.")
            {
                return Err(format!(
                    "Unknown HTTPQL field '{field}' (supported: req.method, req.host, req.path, req.url, req.header, req.body, resp.status, resp.code, resp.header, resp.body, resp.len, tag, duration)"
                ));
            }
        }
        Ok(())
    }

    let mut clauses = 0usize;
    validate_expr(trimmed, 0, &mut clauses)
}

fn is_known_httpql_field(field: &str) -> bool {
    matches!(
        field,
        "req.method"
            | "method"
            | "req.host"
            | "host"
            | "req.path"
            | "path"
            | "req.url"
            | "url"
            | "req.header"
            | "req.headers"
            | "resp.header"
            | "resp.headers"
            | "res.header"
            | "res.headers"
            | "req.body"
            | "resp.body"
            | "res.body"
            | "body"
            | "tag"
            | "tags"
            | "resp.status"
            | "res.status"
            | "resp.code"
            | "res.code"
            | "status"
            | "code"
            | "resp.len"
            | "res.len"
            | "length"
            | "duration"
            | "ms"
    )
}

/// Finds the earliest HTTPQL operator outside quoted strings so quoted values like
/// `req.path ~ "a==b"` never split inside the right-hand operand.
fn split_first_unquoted_operator(clause: &str) -> Option<(&str, &'static str, &str)> {
    const TWO_CHAR_OPS: [&str; 5] = ["==", "!=", "!~", ">=", "<="];
    const ONE_CHAR_OPS: [(u8, &str); 4] = [(b'>', ">"), (b'<', "<"), (b'~', "~"), (b':', ":")];
    let bytes = clause.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1 + clause[i + 1..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if i + 2 <= bytes.len() {
            if let Ok(pair) = std::str::from_utf8(&bytes[i..i + 2]) {
                if let Some(&op) = TWO_CHAR_OPS.iter().find(|&&o| o == pair) {
                    return Some((&clause[..i], op, &clause[i + 2..]));
                }
            }
        }
        if let Some(&(_, op)) = ONE_CHAR_OPS.iter().find(|&&(ch, _)| ch == b) {
            return Some((&clause[..i], op, &clause[i + 1..]));
        }
        i += 1;
    }
    None
}

fn eval_clause(r: &HttpRecordSummary, clause: &str) -> bool {
    if let Some((lhs, op, rhs)) = split_first_unquoted_operator(clause) {
        let field = lhs.trim().to_lowercase();
        if is_known_httpql_field(&field) {
            let val = strip_outer_quotes(rhs).to_lowercase();
            return match field.as_str() {
                "req.method" | "method" => cmp_str(&r.method.to_lowercase(), op, &val),
                "req.host" | "host" => cmp_str(&r.host.to_lowercase(), op, &val),
                "req.path" | "path" => cmp_str(&r.path.to_lowercase(), op, &val),
                "req.url" | "url" => {
                    let host_low = r.host.to_lowercase();
                    let path_low = r.path.to_lowercase();
                    let bare = format!("{host_low}{path_low}");
                    let http_u = format!("http://{host_low}{path_low}");
                    let https_u = format!("https://{host_low}{path_low}");
                    if op == "!=" || op == "!~" {
                        cmp_str(&bare, op, &val)
                            && cmp_str(&http_u, op, &val)
                            && cmp_str(&https_u, op, &val)
                    } else {
                        cmp_str(&bare, op, &val)
                            || cmp_str(&http_u, op, &val)
                            || cmp_str(&https_u, op, &val)
                    }
                }
                "req.header" | "req.headers" => cmp_str(&r.req_headers.to_lowercase(), op, &val),
                "resp.header" | "resp.headers" | "res.header" | "res.headers" => {
                    cmp_str(&r.res_headers.to_lowercase(), op, &val)
                }
                "req.body" => cmp_str(&r.req_body.to_lowercase(), op, &val),
                "resp.body" | "res.body" => cmp_str(&r.res_body.to_lowercase(), op, &val),
                "body" => {
                    if op == "!=" || op == "!~" {
                        cmp_str(&r.req_body.to_lowercase(), op, &val)
                            && cmp_str(&r.res_body.to_lowercase(), op, &val)
                    } else {
                        cmp_str(&r.req_body.to_lowercase(), op, &val)
                            || cmp_str(&r.res_body.to_lowercase(), op, &val)
                    }
                }
                "tag" | "tags" => {
                    if op == "!=" {
                        !r.tags.iter().any(|t| t.to_lowercase() == val)
                    } else if op == "!~" {
                        !r.tags.iter().any(|t| t.to_lowercase().contains(&val))
                    } else {
                        r.tags.iter().any(|t| cmp_str(&t.to_lowercase(), op, &val))
                    }
                }
                "resp.status" | "res.status" | "resp.code" | "res.code" | "status" | "code" => val
                    .parse::<u64>()
                    .map(|n| cmp_num(r.status as u64, op, n))
                    .unwrap_or(false),
                "resp.len" | "res.len" | "length" => val
                    .parse::<u64>()
                    .map(|n| cmp_num(r.length as u64, op, n))
                    .unwrap_or(false),
                "duration" | "ms" => val
                    .parse::<u64>()
                    .map(|n| cmp_num(r.duration_ms, op, n))
                    .unwrap_or(false),
                _ => false,
            };
        }
    }

    // Fallback: free-text substring search across host, path, synthesized URL, method, tags, headers & bodies
    let needle = strip_outer_quotes(clause).to_lowercase();
    let host_low = r.host.to_lowercase();
    let path_low = r.path.to_lowercase();
    host_low.contains(&needle)
        || path_low.contains(&needle)
        || format!("http://{host_low}{path_low}").contains(&needle)
        || format!("https://{host_low}{path_low}").contains(&needle)
        || r.method.to_lowercase().contains(&needle)
        || r.tags.iter().any(|t| t.to_lowercase().contains(&needle))
        || r.req_headers.to_lowercase().contains(&needle)
        || r.res_headers.to_lowercase().contains(&needle)
        || r.req_body.to_lowercase().contains(&needle)
        || r.res_body.to_lowercase().contains(&needle)
}

fn cmp_str(actual: &str, op: &str, expected: &str) -> bool {
    match op {
        "==" => actual == expected,
        "!=" => actual != expected,
        "~" | ":" => actual.contains(expected),
        "!~" => !actual.contains(expected),
        _ => false,
    }
}

fn cmp_num(actual: u64, op: &str, expected: u64) -> bool {
    match op {
        "==" | ":" => actual == expected,
        "!=" => actual != expected,
        ">=" => actual >= expected,
        "<=" => actual <= expected,
        ">" => actual > expected,
        "<" => actual < expected,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_compound_httpql() {
        let rec = HttpRecordSummary {
            id: "1".into(),
            method: "POST".into(),
            host: "api.acme-lab.local".into(),
            path: "/v2/auth/token".into(),
            status: 401,
            length: 512,
            duration_ms: 88,
            tags: vec!["JWT".into()],
            req_headers: "Authorization: Bearer eyJabc".into(),
            res_headers: "X-Debug-Sql: enabled".into(),
            req_body: r#"{"user":"admin"}"#.into(),
            res_body: "SQL syntax error near id".into(),
        };
        assert!(matches_httpql(
            &rec,
            r#"req.method == "POST" && resp.status >= 400 && req.host ~ "api""#
        ));
        assert!(matches_httpql(
            &rec,
            r#"(resp.status == 500 || resp.status == 401) && resp.body ~ "SQL syntax""#
        ));
        assert!(matches_httpql(
            &rec,
            r#"req.header ~ "Bearer" && resp.header ~ "x-debug-sql""#
        ));
        assert!(!matches_httpql(&rec, r#"resp.status == 200 || resp.status == 500"#));
        assert!(!matches_httpql(&rec, r#"resp.status == 200"#));

        // M-FA-1: Negated tag matching across multi-tag and empty-tag records
        let multi = HttpRecordSummary {
            tags: vec!["JWT".into(), "JSON".into()],
            ..rec.clone()
        };
        assert!(!matches_httpql(&multi, r#"tag != "JWT""#));
        assert!(matches_httpql(&multi, r#"tag != "CORS""#));
        let empty = HttpRecordSummary { tags: vec![], ..rec.clone() };
        assert!(matches_httpql(&empty, r#"tag != "JWT""#));
        assert!(!matches_httpql(&empty, r#"tag == "JWT""#));

        // Free-text host:port & URL queries plus quoted values containing operators
        let local_rec = HttpRecordSummary {
            host: "127.0.0.1:8080".into(),
            path: "/search?q=a==b".into(),
            ..rec
        };
        assert!(matches_httpql(&local_rec, "127.0.0.1:8080"));
        assert!(matches_httpql(&local_rec, "https://127.0.0.1:8080/search"));
        assert!(matches_httpql(&local_rec, r#"req.path ~ "a==b""#));

        // Quoted values containing `&&`, single outer-quote stripping, and clause/length caps
        let amp_rec = HttpRecordSummary {
            path: "/search?q=a&&b&quote='x'".into(),
            ..local_rec
        };
        assert!(matches_httpql(&amp_rec, r#"req.path ~ "a&&b" && resp.status >= 400"#));
        assert!(matches_httpql(&amp_rec, r#"req.path ~ "'x'""#));
        let too_many_clauses = (0..35).map(|_| "resp.status >= 100").collect::<Vec<_>>().join(" && ");
        assert!(!matches_httpql(&amp_rec, &too_many_clauses));
        let too_long = format!(r#"req.path ~ "{}""#, "a".repeat(5000));
        assert!(!matches_httpql(&amp_rec, &too_long));

        // Unicode case-folding symmetry between `tag ==` and `tag !=`
        let unicode_rec = HttpRecordSummary {
            tags: vec!["Über".into()],
            ..amp_rec
        };
        assert!(matches_httpql(&unicode_rec, r#"tag == "über""#));
        assert!(!matches_httpql(&unicode_rec, r#"tag != "über""#));

        // Backslash before multi-byte UTF-8 character in quoted HTTPQL values must stay char-boundary aligned
        let utf8_esc = HttpRecordSummary {
            path: "/search?q=\\é".into(),
            ..unicode_rec
        };
        assert!(matches_httpql(&utf8_esc, r#"req.path ~ "\é" && resp.status >= 400"#));

        // res.status / res.len aliases, !~ negated substring, and scheme-aware req.url / url
        assert!(matches_httpql(&utf8_esc, r#"res.status == 401 && res.len >= 512"#));
        assert!(matches_httpql(&utf8_esc, r#"req.path !~ "/admin""#));
        assert!(!matches_httpql(&utf8_esc, r#"req.path !~ "/search""#));
        assert!(matches_httpql(&utf8_esc, r#"req.url ~ "127.0.0.1:8080/search""#));
        assert!(matches_httpql(&utf8_esc, r#"url ~ "https://127.0.0.1:8080/search""#));

        // Unary ! negation parity with validate_httpql_syntax
        assert!(validate_httpql_syntax(r#"!req.method == "GET""#).is_ok());
        assert!(validate_httpql_syntax(r#"!(resp.status == 200)"#).is_ok());
        assert!(matches_httpql(&utf8_esc, r#"!req.method == "GET""#));
        assert!(!matches_httpql(&utf8_esc, r#"!req.method == "POST""#));
        assert!(matches_httpql(&utf8_esc, r#"!(resp.status == 200)"#));
        assert!(!matches_httpql(&utf8_esc, r#"!(resp.status == 401)"#));
        assert!(matches_httpql(&utf8_esc, r#"!req.method == "GET" && resp.status >= 400"#));
        assert!(!matches_httpql(&utf8_esc, "!"));

        // resp.code / res.code aliases + syntax validation errors
        assert!(matches_httpql(&utf8_esc, r#"resp.code == 401 && res.code >= 400"#));
        assert!(validate_httpql_syntax(r#"req.method == "POST" && resp.code >= 400"#).is_ok());
        assert!(validate_httpql_syntax(r#"resp.status >= 400 && (req.path ~ "/api" || tag == "JWT")"#).is_ok());
        assert!(validate_httpql_syntax(r#"req.unknown == "foo""#).is_err());
        assert!(validate_httpql_syntax(r#"resp.status == "abc""#).is_err());
        assert!(validate_httpql_syntax(r#"resp.status ~ "40""#).is_err());
        assert!(validate_httpql_syntax(r#"req.path >= 10"#).is_err());
        assert!(validate_httpql_syntax(r#"req.path ~ "unterminated"#).is_err());
        assert!(validate_httpql_syntax(r#"(resp.status >= 400"#).is_err());
    }
}
