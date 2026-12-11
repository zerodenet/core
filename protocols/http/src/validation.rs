//! Pure `#![no_std]` validation helpers for HTTP proxy configuration.

use alloc::string::String;

/// Validate an opaque, pre-encoded inbound Basic credential without exposing it.
pub fn validate_basic_token(token: &str) -> Result<(), &'static str> {
    if !(16..=1024).contains(&token.len())
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
    {
        return Err("invalid HTTP Basic proxy token");
    }
    Ok(())
}

/// Returns `true` if `name` is a non-empty RFC 9110 field name (`1*tchar`).
pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(crate::wire::is_tchar)
}

/// Returns `true` if `value` contains no CR, LF, or NUL bytes.
pub fn is_valid_header_value(value: &str) -> bool {
    !value.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
}

/// Validate custom HTTP request headers.
///
/// Enforces RFC 9110 `tchar` header names, forbids CR/LF/NUL in values, and
/// rejects reserved headers (`Host`, `Proxy-Authorization`) that conflict with
/// CONNECT framing and Basic authentication.
pub fn validate_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
    for (name, value) in headers {
        if !is_valid_header_name(name) {
            return Err("HTTP header name is invalid");
        }
        if !is_valid_header_value(value) {
            return Err("HTTP header value contains invalid control character");
        }
        if name.eq_ignore_ascii_case("host") {
            return Err("HTTP custom header must not override Host");
        }
        if name.eq_ignore_ascii_case("proxy-authorization") {
            return Err("HTTP custom header must not override Proxy-Authorization");
        }
    }
    Ok(())
}

/// Validate optional HTTP Basic authentication credentials (RFC 7617).
///
/// Requires either both `username` and `password` or neither, rejects CR/LF/NUL
/// in either field, forbids `:` in `username`, and rejects an empty pair.
pub fn validate_basic_credentials(
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), &'static str> {
    match (username, password) {
        (None, None) => Ok(()),
        (Some(username), Some(password)) => {
            if username.contains(':') {
                return Err("HTTP basic auth username must not contain ':'");
            }
            if username
                .bytes()
                .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
            {
                return Err("HTTP basic auth username contains invalid control character");
            }
            if password
                .bytes()
                .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
            {
                return Err("HTTP basic auth password contains invalid control character");
            }
            if username.is_empty() && password.is_empty() {
                return Err("HTTP basic auth credentials must not both be empty");
            }
            Ok(())
        }
        (Some(_), None) | (None, Some(_)) => {
            Err("HTTP basic authentication requires both username and password, or neither")
        }
    }
}
