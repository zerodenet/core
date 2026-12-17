//! Sanitization for diagnostic error summaries exposed through health and
//! diagnostics queries. Removes credentials, tokens, URL secrets, private keys,
//! and embedded raw configuration documents while preserving actionable error
//! context (stage, bind address, OS error reason).

const MAX_SUMMARY_CHARS: usize = 256;

const PROXY_SCHEMES: &[&str] = &[
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "shadowsocks://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "mieru://",
    "anytls://",
    "wireguard://",
    "wg://",
    "tailscale://",
];

const GENERAL_URL_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "wss://",
    "ws://",
    "socks5h://",
    "socks5://",
    "socks://",
];

const SENSITIVE_KEYS: &[&str] = &[
    "password_hash",
    "password",
    "passwd",
    "pass",
    "private_key",
    "private-key",
    "preshared_key",
    "pre_shared_key",
    "preshared-key",
    "auth_key",
    "auth-key",
    "access_token",
    "refresh_token",
    "bearer_token",
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "token",
    "authorization",
    "cookie",
    "set-cookie",
    "credential",
    "credentials",
    "subscription_url",
    "subscription",
    "uuid",
    "psk",
];

const CONFIG_BLOB_MARKERS: &[&str] = &[
    "\"inbounds\"",
    "\"outbounds\"",
    "\"private_key\"",
    "\"password\"",
    "\"auth_key\"",
    "\"users\"",
    "\"endpoints\"",
    "\"route\"",
];

/// Produce a concise, single-line, credential-free diagnostic summary suitable
/// for external `health` and `diagnostics` surfaces.
pub fn sanitize_diagnostic_summary(raw: &str) -> String {
    let collapsed = collapse_whitespace(raw);
    let step1 = redact_pem_blocks(&collapsed);
    let step2 = redact_embedded_config_json(&step1);
    let step3 = redact_urls(&step2);
    let step4 = redact_auth_schemes(&step3);
    let step5 = redact_sensitive_key_values(&step4);
    truncate_chars(step5.trim(), MAX_SUMMARY_CHARS)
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
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        if let Some(end_marker) = after.find("-----END ") {
            let tail = &after[end_marker + 9..];
            if let Some(close) = tail.find("-----") {
                out.push_str("[REDACTED_KEY]");
                rest = &tail[close + 5..];
                continue;
            }
        }
        out.push_str("[REDACTED_KEY]");
        return out;
    }
    out.push_str(rest);
    out
}

fn redact_embedded_config_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'{' {
            if let Some(end) = find_matching_brace(input, idx) {
                let candidate = &input[idx..=end];
                let lower = candidate.to_ascii_lowercase();
                if CONFIG_BLOB_MARKERS
                    .iter()
                    .any(|marker| lower.contains(marker))
                {
                    out.push_str("[REDACTED_CONFIG]");
                    idx = end + 1;
                    continue;
                }
            }
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn find_matching_brace(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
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
        if let Some((scheme_len, is_proxy)) = match_scheme_at(&lower[idx..]) {
            let token_end = find_url_end(input, idx);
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
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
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

fn find_url_end(input: &str, start: usize) -> usize {
    let mut idx = start;
    while idx < input.len() {
        let ch = input[idx..].chars().next().unwrap();
        if ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '`' | '<' | '>' | ')' | ']' | '}' | ',' | ';'
            )
        {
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
    if !host_port.is_empty() {
        out.push_str(host_port);
    } else if had_userinfo {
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
        let matched = if slice.starts_with("bearer ") && is_word_boundary(input, idx) {
            Some(7)
        } else if slice.starts_with("basic ") && is_word_boundary(input, idx) {
            Some(6)
        } else {
            None
        };
        if let Some(prefix_len) = matched {
            out.push_str(&input[idx..idx + prefix_len]);
            out.push_str("[REDACTED]");
            let val_start = idx + prefix_len;
            let val_end = find_value_end(input, val_start);
            idx = val_end;
            continue;
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn redact_sensitive_key_values(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        if let Some((prefix_end, val_end, quoted)) = match_sensitive_kv(input, &lower, idx) {
            out.push_str(&input[idx..prefix_end]);
            if quoted {
                out.push_str("\"[REDACTED]\"");
            } else {
                out.push_str("[REDACTED]");
            }
            idx = val_end;
            continue;
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn match_sensitive_kv(input: &str, lower: &str, start: usize) -> Option<(usize, usize, bool)> {
    let bytes = input.as_bytes();
    let mut key_start = start;
    let key_quoted = bytes.get(key_start) == Some(&b'"');
    if key_quoted {
        key_start += 1;
    } else if !is_word_boundary(input, start) {
        return None;
    }
    let matched_key = SENSITIVE_KEYS
        .iter()
        .find(|key| lower[key_start..].starts_with(**key))?;
    let mut cursor = key_start + matched_key.len();
    if key_quoted {
        if bytes.get(cursor) != Some(&b'"') {
            return None;
        }
        cursor += 1;
    } else if bytes
        .get(cursor)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return None;
    }
    while bytes.get(cursor) == Some(&b' ') {
        cursor += 1;
    }
    if !matches!(bytes.get(cursor), Some(b'=' | b':')) {
        return None;
    }
    cursor += 1;
    while bytes.get(cursor) == Some(&b' ') {
        cursor += 1;
    }
    if cursor >= bytes.len() {
        return None;
    }
    let prefix_end = cursor;
    // Leave already-redacted values (`[REDACTED]`, `Bearer [REDACTED]`, `Basic [REDACTED]`)
    // intact instead of double-redacting auth scheme labels.
    let tail_lower = &lower[prefix_end..];
    if tail_lower.starts_with("[redacted")
        || tail_lower.starts_with("bearer [redacted")
        || tail_lower.starts_with("basic [redacted")
    {
        return None;
    }
    if bytes[cursor] == b'"' || bytes[cursor] == b'\'' {
        let quote = bytes[cursor];
        let mut i = cursor + 1;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                return Some((prefix_end, i + 1, quote == b'"'));
            }
            i += 1;
        }
        return Some((prefix_end, bytes.len(), quote == b'"'));
    }
    let val_end = find_value_end(input, cursor);
    if val_end == cursor {
        return None;
    }
    Some((prefix_end, val_end, false))
}

fn is_word_boundary(input: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = input.as_bytes()[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

fn find_value_end(input: &str, start: usize) -> usize {
    let mut idx = start;
    while idx < input.len() {
        let ch = input[idx..].chars().next().unwrap();
        if ch.is_whitespace() || matches!(ch, ',' | ';' | '&' | ')' | ']' | '}' | '"' | '\'') {
            break;
        }
        idx += ch.len_utf8();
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
