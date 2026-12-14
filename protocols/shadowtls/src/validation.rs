//! Runtime-neutral configuration validation for ShadowTLS v3 (`ihciah/shadow-tls` v0.2.25).

pub const PROTOCOL_NAME: &str = "shadowtls";
pub const SUPPORTED_VERSION: u8 = 3;

pub fn validate_version(version: u8) -> Result<(), &'static str> {
    if version != SUPPORTED_VERSION {
        return Err("shadowtls only supports protocol version 3");
    }
    Ok(())
}

pub fn validate_password(password: &str) -> Result<(), &'static str> {
    if password.is_empty() {
        return Err("shadowtls password must not be empty");
    }
    Ok(())
}

pub fn validate_server_name(sni: &str) -> Result<(), &'static str> {
    validate_host_inner(sni, "shadowtls server_name")
}

pub fn validate_handshake_server(host: &str, port: u16) -> Result<(), &'static str> {
    validate_host_inner(host, "shadowtls handshake server")?;
    if port == 0 {
        return Err("shadowtls handshake server port must be greater than 0");
    }
    Ok(())
}

pub fn validate_detour_target(host: &str, port: u16) -> Result<(), &'static str> {
    validate_host_inner(host, "shadowtls detour target")?;
    if port == 0 {
        return Err("shadowtls detour target port must be greater than 0");
    }
    Ok(())
}

fn validate_host_inner(raw: &str, _label: &'static str) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err("shadowtls host must be non-empty without surrounding whitespace");
    }
    if trimmed.len() > 253 || !trimmed.is_ascii() {
        return Err("shadowtls host must be a valid ASCII hostname or IP address");
    }
    if trimmed.bytes().any(|b| {
        b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'?')
    }) {
        return Err("shadowtls host contains invalid characters");
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.is_empty() {
        return Err("shadowtls host must not be empty");
    }
    if unbracketed.parse::<core::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') || trimmed.contains(':') {
        return Err("shadowtls host must not include a port or malformed IPv6 literal");
    }
    let domain = trimmed.trim_end_matches('.');
    if domain.is_empty() {
        return Err("shadowtls host must not be empty");
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("shadowtls hostname contains an invalid label");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("shadowtls hostname label must not start or end with '-'");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("shadowtls hostname contains unsupported characters");
        }
    }
    Ok(())
}
