//! Sanitization for diagnostic error summaries exposed through health and
//! diagnostics queries. Removes credentials, tokens, cookies, URL secrets
//! (including IPv6 authorities), private/auth keys across naming styles, and
//! embedded raw configuration documents while preserving actionable error
//! context (stage, bind address, OS error reason).

mod kv;

use kv::{classify_sensitive_key, redact_sensitive_key_values, KeyKind};

const MAX_SUMMARY_CHARS: usize = 256;
const MAX_SCAN_BYTES: usize = 64 * 1024;

const PROXY_SCHEMES: &[&str] = &[
    "vless://",
    "vmess://",
    "trojan://",
    "shadowsocks://",
    "ss://",
    "hysteria2://",
    "hy2://",
    "hysteria://",
    "tuic://",
    "mieru://",
    "anytls://",
    "wireguard://",
    "wg://",
    "tailscale://",
    "masque://",
    "shadowtls://",
    "juicity://",
    "naive+https://",
    "naive+quic://",
    "ssh://",
];

const GENERAL_URL_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "wss://",
    "ws://",
    "socks5h://",
    "socks5://",
    "socks4a://",
    "socks4://",
    "socks://",
    "grpc://",
    "h2://",
    "h3://",
    "quic://",
    "tls://",
    "ftp://",
];

const CONFIG_BLOB_MARKERS: &[&str] = &[
    "inbounds",
    "outbounds",
    "endpoints",
    "private_key",
    "privatekey",
    "preshared_key",
    "presharedkey",
    "auth_key",
    "authkey",
    "password",
    "passwd",
    "passphrase",
    "secret_key",
    "secretkey",
    "api_key",
    "apikey",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "bearer_token",
    "bearertoken",
    "credentials",
    "subscription_url",
    "subscriptionurl",
    "users",
];

/// Produce a concise, single-line, credential-free diagnostic summary suitable
/// for external `health` and `diagnostics` surfaces.
pub fn sanitize_diagnostic_summary(raw: &str) -> String {
    let (bounded, was_oversized) = bound_input(raw, MAX_SCAN_BYTES);
    let normalized = normalize_lines(bounded);
    let step1 = redact_pem_blocks(&normalized);
    let step2 = redact_embedded_config_blobs(&step1);
    let step3 = redact_urls(&step2);
    let step4 = redact_auth_schemes(&step3);
    let step5 = redact_sensitive_key_values(&step4);
    let collapsed = collapse_whitespace(&step5);
    let mut summary = truncate_chars(collapsed.trim(), MAX_SUMMARY_CHARS);
    if was_oversized && !summary.ends_with("...") {
        summary = truncate_chars(&format!("{summary}..."), MAX_SUMMARY_CHARS);
    }
    summary
}

fn bound_input(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (&input[..end], true)
}

/// Preserve `\n` line boundaries for multi-line header and PEM redaction while
/// normalizing `\r\n`, `\r`, and other control characters.
fn normalize_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(1024));
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn collapse_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(512));
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn redact_pem_blocks(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("-----begin ") {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);
        let after_lower = &lower[start..];
        if let Some(end_marker) = after_lower.find("-----end ") {
            let tail_lower = &after_lower[end_marker + 9..];
            if let Some(close) = tail_lower.find("-----") {
                out.push_str("[REDACTED_KEY]");
                cursor = start + end_marker + 9 + close + 5;
                continue;
            }
        }
        out.push_str("[REDACTED_KEY]");
        return out;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_embedded_config_blobs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'{' {
            let escaped_json = is_escaped_json_start(input, idx);
            if let Some(end) = find_matching_brace(input, idx, escaped_json) {
                let candidate = &input[idx..=end];
                if looks_like_config_blob(candidate) {
                    out.push_str("[REDACTED_CONFIG]");
                    idx = end + 1;
                    continue;
                }
            } else {
                let candidate = &input[idx..];
                if starts_like_structured_blob(candidate, escaped_json)
                    && looks_like_config_blob(candidate)
                {
                    out.push_str("[REDACTED_CONFIG]");
                    return out;
                }
            }
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn is_escaped_json_start(input: &str, brace_idx: usize) -> bool {
    let rest = input[brace_idx + 1..].trim_start();
    rest.starts_with("\\\"")
}

fn starts_like_structured_blob(candidate: &str, escaped_json: bool) -> bool {
    let rest = candidate[1..].trim_start();
    if escaped_json {
        return rest.starts_with("\\\"");
    }
    if rest.starts_with('"') || rest.starts_with('\'') {
        return true;
    }
    let ident_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .count();
    if ident_len == 0 {
        return false;
    }
    let after = rest[ident_len..].trim_start();
    after.starts_with(':') || after.starts_with('=')
}

fn looks_like_config_blob(candidate: &str) -> bool {
    if !(candidate.contains(':') || candidate.contains('=')) {
        return false;
    }
    let bytes = candidate.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = idx;
            while idx < bytes.len()
                && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_' || bytes[idx] == b'-')
            {
                idx += 1;
            }
            let ident = &candidate[start..idx];
            let mut after = idx;
            if bytes.get(after) == Some(&b'\\') && bytes.get(after + 1) == Some(&b'"') {
                after += 2;
            } else if matches!(bytes.get(after), Some(b'"' | b'\'')) {
                after += 1;
            }
            while matches!(bytes.get(after), Some(b' ' | b'\t')) {
                after += 1;
            }
            if matches!(bytes.get(after), Some(b':' | b'=')) {
                let lower = ident.to_ascii_lowercase();
                if CONFIG_BLOB_MARKERS.contains(&lower.as_str())
                    || !matches!(classify_sensitive_key(ident), KeyKind::None)
                {
                    return true;
                }
            }
            continue;
        }
        idx += 1;
    }
    false
}

fn find_matching_brace(input: &str, start: usize, escaped_json: bool) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped_json {
            if in_string {
                if b == b'\\' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        in_string = false;
                        i += 2;
                        continue;
                    }
                    i += 2;
                    continue;
                }
            } else if b == b'\\' && bytes.get(i + 1) == Some(&b'"') {
                in_string = true;
                i += 2;
                continue;
            } else {
                match b {
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn redact_urls(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        if is_scheme_boundary(input, idx) {
            if let Some((scheme_len, is_proxy)) = match_scheme_at(&lower[idx..]) {
                let token_end = find_url_end(input, idx + scheme_len);
                let scheme = &input[idx..idx + scheme_len];
                let body = &input[idx + scheme_len..token_end];
                if is_proxy {
                    out.push_str(scheme);
                    out.push_str("[REDACTED]");
                } else {
                    out.push_str(scheme);
                    sanitize_general_url_body(body, &mut out);
                }
                idx = token_end;
                continue;
            }
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn is_scheme_boundary(input: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = input.as_bytes()[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'+' || prev == b'.' || prev == b'-')
}

fn match_scheme_at(slice: &str) -> Option<(usize, bool)> {
    for scheme in PROXY_SCHEMES {
        if slice.starts_with(scheme) {
            return Some((scheme.len(), true));
        }
    }
    for scheme in GENERAL_URL_SCHEMES {
        if slice.starts_with(scheme) {
            return Some((scheme.len(), false));
        }
    }
    None
}

fn find_url_end(input: &str, body_start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut idx = body_start;
    let mut in_authority = true;
    let mut in_ipv6_bracket = false;
    while idx < input.len() {
        let ch = input[idx..].chars().next().unwrap();
        if ch == '\\'
            && matches!(
                bytes.get(idx + 1),
                Some(b'"' | b'\'' | b'\\' | b'n' | b'r' | b't')
            )
        {
            break;
        }
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | '}' | ',' | ';')
        {
            break;
        }
        if in_authority {
            match ch {
                '[' if !in_ipv6_bracket => {
                    in_ipv6_bracket = true;
                    idx += 1;
                    continue;
                }
                ']' if in_ipv6_bracket => {
                    in_ipv6_bracket = false;
                    idx += 1;
                    continue;
                }
                ']' => break,
                '/' | '?' | '#' if !in_ipv6_bracket => {
                    in_authority = false;
                }
                _ => {}
            }
        } else if ch == ']' {
            break;
        }
        idx += ch.len_utf8();
    }
    idx
}

fn sanitize_general_url_body(body: &str, out: &mut String) {
    let authority_end = body.find(['/', '?', '#']).unwrap_or(body.len());
    let authority = &body[..authority_end];
    let remainder = &body[authority_end..];
    let (had_userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (true, &authority[at + 1..]),
        None => (false, authority),
    };
    let valid_host =
        !host_port.is_empty() && (!host_port.starts_with('[') || host_port.contains(']'));
    if valid_host {
        out.push_str(host_port);
    } else if had_userinfo || !host_port.is_empty() {
        out.push_str("[REDACTED]");
    }
    if had_userinfo || (!remainder.is_empty() && remainder != "/") {
        out.push_str("/[REDACTED]");
    } else if remainder == "/" {
        out.push('/');
    }
}

fn redact_auth_schemes(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        let slice = &lower[idx..];
        let matched = if slice.starts_with("bearer ") && kv::is_word_boundary(input, idx) {
            Some((7, false))
        } else if slice.starts_with("basic ") && kv::is_word_boundary(input, idx) {
            Some((6, false))
        } else if slice.starts_with("digest ") && kv::is_word_boundary(input, idx) {
            Some((7, true))
        } else {
            None
        };
        if let Some((prefix_len, multi_param)) = matched {
            let mut val_start = idx + prefix_len;
            while input.as_bytes().get(val_start) == Some(&b' ') {
                val_start += 1;
            }
            if val_start >= input.len() || input.as_bytes()[val_start] == b'\n' {
                out.push_str(&input[idx..val_start]);
                idx = val_start;
                continue;
            }
            if lower[val_start..].starts_with("[redacted") {
                out.push_str(&input[idx..val_start]);
                idx = val_start;
                continue;
            }
            out.push_str(&input[idx..idx + prefix_len]);
            out.push_str("[REDACTED]");
            idx = if multi_param {
                find_digest_auth_end(input, val_start)
            } else {
                kv::find_value_end(input, val_start)
            };
            continue;
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn find_digest_auth_end(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut idx = start;
    let mut in_quote = false;
    let mut escaped = false;
    while idx < bytes.len() {
        let b = bytes[idx];
        if in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quote = false;
            }
        } else if b == b'"' {
            in_quote = true;
        } else if matches!(b, b'\n' | b';' | b')' | b']' | b'}') {
            break;
        }
        idx += 1;
    }
    idx
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    for (count, (byte_idx, _)) in input.char_indices().enumerate() {
        if count == max_chars {
            return format!("{}...", input[..byte_idx].trim_end());
        }
    }
    input.to_owned()
}
