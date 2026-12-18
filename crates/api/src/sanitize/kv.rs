//! Sensitive key-value, header (`Cookie`, `Set-Cookie`, `Authorization`), and
//! structured wrapper (`Some("...")`, escaped quotes, arrays) redaction helpers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyKind {
    None,
    Cookie,
    Authorization,
    AuthValue,
    Standard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyQuote {
    Bare,
    Double,
    Single,
    Backtick,
    EscapedDouble,
}

pub(super) fn redact_sensitive_key_values(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        if let Some((prefix_end, val_end, replacement)) = match_sensitive_kv(input, &lower, idx) {
            out.push_str(&input[idx..prefix_end]);
            out.push_str(replacement);
            idx = val_end;
            continue;
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn match_sensitive_kv(
    input: &str,
    lower: &str,
    start: usize,
) -> Option<(usize, usize, &'static str)> {
    let bytes = input.as_bytes();
    let (key_start, quote_kind) =
        if bytes.get(start) == Some(&b'\\') && bytes.get(start + 1) == Some(&b'"') {
            (start + 2, KeyQuote::EscapedDouble)
        } else if bytes.get(start) == Some(&b'"') {
            (start + 1, KeyQuote::Double)
        } else if bytes.get(start) == Some(&b'\'') {
            (start + 1, KeyQuote::Single)
        } else if bytes.get(start) == Some(&b'`') {
            (start + 1, KeyQuote::Backtick)
        } else if is_word_boundary(input, start) {
            (start, KeyQuote::Bare)
        } else {
            return None;
        };

    if key_start >= bytes.len()
        || !(bytes[key_start].is_ascii_alphabetic() || bytes[key_start] == b'_')
    {
        return None;
    }

    let mut key_end = key_start;
    while key_end < bytes.len()
        && (bytes[key_end].is_ascii_alphanumeric()
            || bytes[key_end] == b'_'
            || bytes[key_end] == b'-')
    {
        key_end += 1;
    }
    let key_kind = classify_sensitive_key(&input[key_start..key_end]);
    if key_kind == KeyKind::None {
        return None;
    }

    let mut cursor = key_end;
    match quote_kind {
        KeyQuote::EscapedDouble => {
            if bytes.get(cursor) != Some(&b'\\') || bytes.get(cursor + 1) != Some(&b'"') {
                return None;
            }
            cursor += 2;
        }
        KeyQuote::Double => {
            if bytes.get(cursor) != Some(&b'"') {
                return None;
            }
            cursor += 1;
        }
        KeyQuote::Single => {
            if bytes.get(cursor) != Some(&b'\'') {
                return None;
            }
            cursor += 1;
        }
        KeyQuote::Backtick => {
            if bytes.get(cursor) != Some(&b'`') {
                return None;
            }
            cursor += 1;
        }
        KeyQuote::Bare => {}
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

    let tail_lower = &lower[prefix_end..];
    if tail_lower.starts_with("[redacted")
        || tail_lower.starts_with("bearer [redacted")
        || tail_lower.starts_with("basic [redacted")
        || tail_lower.starts_with("digest [redacted")
        || tail_lower.starts_with("\"[redacted")
        || tail_lower.starts_with("\\\"[redacted")
    {
        return None;
    }

    if bytes.get(cursor) == Some(&b'\\') && bytes.get(cursor + 1) == Some(&b'"') {
        let val_end = find_escaped_double_quote_end(bytes, cursor + 2);
        if key_kind == KeyKind::AuthValue
            && is_benign_auth_word(&lower[cursor + 2..val_end.saturating_sub(2)])
        {
            return None;
        }
        return Some((prefix_end, val_end, "\\\"[REDACTED]\\\""));
    }

    if bytes[cursor] == b'"' || bytes[cursor] == b'\'' {
        let quote = bytes[cursor];
        let val_end = find_quoted_end(bytes, cursor);
        let inner_end = if val_end > cursor + 1 && bytes[val_end - 1] == quote {
            val_end - 1
        } else {
            val_end
        };
        if key_kind == KeyKind::AuthValue && is_benign_auth_word(&lower[cursor + 1..inner_end]) {
            return None;
        }
        let replacement = if quote == b'"' {
            "\"[REDACTED]\""
        } else {
            "'[REDACTED]'"
        };
        return Some((prefix_end, val_end, replacement));
    }

    if let Some((wrapper_end, replacement)) = match_debug_wrapper(input, lower, cursor) {
        return Some((prefix_end, wrapper_end, replacement));
    }

    if bytes[cursor] == b'[' {
        let end = find_matching_delim(bytes, cursor, b'[', b']').unwrap_or(bytes.len());
        return Some((prefix_end, end, "[REDACTED]"));
    }
    if bytes[cursor] == b'{' {
        let end = find_matching_delim(bytes, cursor, b'{', b'}').unwrap_or(bytes.len());
        return Some((prefix_end, end, "[REDACTED]"));
    }

    match key_kind {
        KeyKind::Cookie => {
            let val_end = find_cookie_value_end(input, cursor);
            (val_end > cursor).then_some((prefix_end, val_end, "[REDACTED]"))
        }
        KeyKind::Authorization => {
            let val_end = find_header_value_end(input, cursor);
            (val_end > cursor).then_some((prefix_end, val_end, "[REDACTED]"))
        }
        KeyKind::AuthValue => {
            let val_end = find_value_end(input, cursor);
            if val_end == cursor || is_benign_auth_word(&lower[cursor..val_end]) {
                return None;
            }
            Some((prefix_end, val_end, "[REDACTED]"))
        }
        KeyKind::Standard => {
            let val_end = find_value_end(input, cursor);
            (val_end > cursor).then_some((prefix_end, val_end, "[REDACTED]"))
        }
        KeyKind::None => None,
    }
}

fn is_benign_auth_word(val: &str) -> bool {
    matches!(
        val.trim(),
        "" | "true"
            | "false"
            | "none"
            | "null"
            | "ok"
            | "failed"
            | "error"
            | "required"
            | "disabled"
            | "enabled"
            | "missing"
            | "invalid"
            | "rejected"
            | "expired"
    )
}

fn match_debug_wrapper(input: &str, lower: &str, cursor: usize) -> Option<(usize, &'static str)> {
    let slice = &lower[cursor..];
    let (prefix_len, replacement) = if slice.starts_with("some(") {
        (5, "Some([REDACTED])")
    } else if slice.starts_with("secret(") {
        (7, "[REDACTED]")
    } else if slice.starts_with("vec![") {
        let end =
            find_matching_delim(input.as_bytes(), cursor + 4, b'[', b']').unwrap_or(input.len());
        return Some((end, "[REDACTED]"));
    } else {
        return None;
    };
    let open = cursor + prefix_len - 1;
    let end = find_matching_delim(input.as_bytes(), open, b'(', b')').unwrap_or(input.len());
    Some((end, replacement))
}

fn find_matching_delim(bytes: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn find_quoted_end(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn find_escaped_double_quote_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'"') {
                return i + 2;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    bytes.len()
}

/// Consume all `;`-separated cookie pairs and `Set-Cookie` attributes while
/// stopping cleanly at whitespace outside quotes, line breaks, structural
/// delimiters, or a following non-cookie diagnostic clause.
fn find_cookie_value_end(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut idx = start;
    loop {
        let mut in_quote: Option<u8> = None;
        let mut escaped = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            if let Some(q) = in_quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    in_quote = None;
                }
                idx += 1;
                continue;
            }
            if b == b'\\' && matches!(bytes.get(idx + 1), Some(b'"' | b'\'' | b'n' | b'r' | b't')) {
                break;
            }
            if b == b'"' || b == b'\'' {
                if idx == start || bytes.get(idx.saturating_sub(1)) == Some(&b'=') {
                    in_quote = Some(b);
                    idx += 1;
                    continue;
                }
                break;
            }
            if b.is_ascii_whitespace() || matches!(b, b';' | b',' | b')' | b']' | b'}') {
                break;
            }
            idx += 1;
        }
        let seg_end = idx;
        if bytes.get(idx) != Some(&b';') {
            return seg_end;
        }
        let mut next = idx + 1;
        while bytes.get(next) == Some(&b' ') {
            next += 1;
        }
        if next >= bytes.len() || !looks_like_cookie_segment(&input[next..]) {
            return seg_end;
        }
        idx = next;
    }
}

fn looks_like_cookie_segment(rest: &str) -> bool {
    let seg_end = rest
        .find(['\n', ';', ',', ')', ']', '}', '"', '\''])
        .unwrap_or(rest.len());
    let seg = rest[..seg_end].trim();
    if seg.is_empty() {
        return false;
    }
    if let Some(eq) = seg.find('=') {
        let name = &seg[..eq];
        return !name.is_empty() && !name.bytes().any(|b| b.is_ascii_whitespace() || b == b':');
    }
    let first = seg.split_ascii_whitespace().next().unwrap_or("");
    matches!(
        first.to_ascii_lowercase().as_str(),
        "httponly" | "secure" | "partitioned" | "samesite"
    )
}

fn find_header_value_end(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut idx = start;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'\\' && matches!(bytes.get(idx + 1), Some(b'"' | b'\'' | b'n' | b'r' | b't')) {
            break;
        }
        if matches!(b, b'\n' | b';' | b',' | b')' | b']' | b'}' | b'"' | b'\'') {
            break;
        }
        idx += 1;
    }
    while idx > start && bytes[idx - 1] == b' ' {
        idx -= 1;
    }
    idx
}

/// Split an identifier (`privateKey`, `X-API-Key`, `pre_shared_key`,
/// `HTTPSProxyPassword`) into lowercase ASCII words and classify sensitivity.
pub(super) fn classify_sensitive_key(raw_key: &str) -> KeyKind {
    let words = split_identifier_words(raw_key);
    if words.is_empty() {
        return KeyKind::None;
    }
    let last = words[words.len() - 1].as_str();
    if matches!(last, "cookie" | "cookies") {
        return KeyKind::Cookie;
    }
    if last == "authorization" {
        return KeyKind::Authorization;
    }
    if words.len() == 1 && last == "auth" {
        return KeyKind::AuthValue;
    }
    if is_sensitive_word_sequence(&words) {
        return KeyKind::Standard;
    }
    if words.len() >= 2
        && matches!(
            last,
            "hash"
                | "pem"
                | "hex"
                | "b64"
                | "base64"
                | "raw"
                | "str"
                | "string"
                | "val"
                | "value"
                | "data"
                | "bytes"
                | "material"
                | "header"
        )
        && is_sensitive_word_sequence(&words[..words.len() - 1])
    {
        return KeyKind::Standard;
    }
    KeyKind::None
}

fn is_sensitive_word_sequence(words: &[String]) -> bool {
    if words.is_empty() {
        return false;
    }
    let last = words[words.len() - 1].as_str();
    if matches!(
        last,
        "password"
            | "passwd"
            | "passphrase"
            | "secret"
            | "secrets"
            | "token"
            | "tokens"
            | "credential"
            | "credentials"
            | "uuid"
            | "psk"
            | "jwt"
            | "apikey"
            | "authkey"
            | "privatekey"
            | "presharedkey"
            | "secretkey"
            | "accesskey"
            | "signingkey"
            | "sessionkey"
            | "masterkey"
            | "subscription"
            | "signature"
    ) {
        return true;
    }
    if words.len() == 1 && matches!(last, "pass" | "pwd" | "bearer") {
        return true;
    }
    if words.len() >= 2 {
        let prev = words[words.len() - 2].as_str();
        if matches!(
            (prev, last),
            (
                "private"
                    | "priv"
                    | "auth"
                    | "api"
                    | "preshared"
                    | "shared"
                    | "secret"
                    | "signing"
                    | "encryption"
                    | "decryption"
                    | "master"
                    | "session"
                    | "access"
                    | "client"
                    | "tls"
                    | "ssl",
                "key" | "keys"
            ) | ("basic" | "bearer" | "proxy", "auth")
                | ("subscription" | "sub" | "webhook", "url" | "uri" | "link")
                | ("short", "id" | "ids")
        ) {
            return true;
        }
    }
    false
}

fn split_identifier_words(ident: &str) -> Vec<String> {
    let bytes = ident.as_bytes();
    let mut words = Vec::new();
    let mut start: Option<usize> = None;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b == b'_' || b == b'-' {
            if let Some(s) = start.take() {
                words.push(ident[s..i].to_ascii_lowercase());
            }
            continue;
        }
        if let Some(s) = start {
            let prev = bytes[i - 1];
            let next_is_lower = bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase);
            let camel_boundary = (prev.is_ascii_lowercase() && b.is_ascii_uppercase())
                || (prev.is_ascii_uppercase() && b.is_ascii_uppercase() && next_is_lower)
                || (prev.is_ascii_digit() && b.is_ascii_alphabetic());
            if camel_boundary {
                words.push(ident[s..i].to_ascii_lowercase());
                start = Some(i);
            }
        } else {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        words.push(ident[s..].to_ascii_lowercase());
    }
    words
}

pub(super) fn is_word_boundary(input: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = input.as_bytes()[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

pub(super) fn find_value_end(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut idx = start;
    while idx < input.len() {
        let ch = input[idx..].chars().next().unwrap();
        if ch == '\\' && matches!(bytes.get(idx + 1), Some(b'"' | b'\'' | b'n' | b'r' | b't')) {
            break;
        }
        if ch.is_whitespace() || matches!(ch, ',' | ';' | '&' | ')' | ']' | '}' | '"' | '\'') {
            break;
        }
        idx += ch.len_utf8();
    }
    idx
}
