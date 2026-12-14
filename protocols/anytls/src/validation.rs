//! Runtime-neutral configuration validation for AnyTLS v0.0.13.

pub const PROTOCOL_NAME: &str = "anytls";

/// Exact 137-byte LF-delimited default padding scheme from `anytls/anytls-go` v0.0.13.
/// MD5 digest: `75cff2ad89aadf5e257059ee571ebe11`.
pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

pub const DEFAULT_IDLE_SESSION_CHECK_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_IDLE_SESSION_TIMEOUT_SECS: u64 = 30;
pub const MAX_IDLE_SESSION_DURATION_SECS: u64 = 86_400 * 365;
pub const MAX_MIN_IDLE_SESSION: usize = 4096;

pub fn validate_password(password: &str) -> Result<(), &'static str> {
    if password.is_empty() {
        return Err("anytls password must not be empty");
    }
    Ok(())
}

/// Joins padding scheme lines with LF (`\n`), stripping any CR (`\r`) and emitting no trailing LF.
pub fn normalize_padding_scheme(lines: &[String]) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        for ch in line.chars() {
            if ch != '\r' {
                out.push(ch);
            }
        }
    }
    out
}

pub fn validate_padding_scheme(lines: &[String]) -> Result<(), &'static str> {
    if lines.is_empty() {
        return Err("anytls padding_scheme must not be empty");
    }
    for line in lines {
        if line.contains('\n') || line.contains('\r') {
            return Err("anytls padding_scheme lines must not contain newline or CR characters");
        }
    }
    let normalized = normalize_padding_scheme(lines);
    validate_padding_scheme_raw(&normalized)
}

pub fn validate_padding_scheme_raw(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() {
        return Err("anytls padding_scheme must not be empty");
    }
    if raw.contains('\r') {
        return Err("anytls padding_scheme must use LF line endings without CR");
    }

    let mut has_stop = false;
    for line in raw.split('\n') {
        let Some((key, value)) = line.split_once('=') else {
            return Err("anytls padding_scheme lines must be in key=value format");
        };
        if key == "stop" {
            if has_stop {
                return Err("anytls padding_scheme must not define duplicate stop entries");
            }
            if value.parse::<u32>().is_err() {
                return Err("anytls padding_scheme stop must be a non-negative integer");
            }
            has_stop = true;
            continue;
        }

        let pkt = key
            .parse::<u32>()
            .map_err(|_| "anytls padding_scheme key must be 'stop' or a non-negative integer")?;
        if value.is_empty() {
            return Err("anytls padding_scheme packet entry must not be empty");
        }

        for (idx, item) in value.split(',').enumerate() {
            if item == "c" {
                if pkt == 0 && idx == 0 {
                    return Err("anytls padding_scheme packet 0 must not start with 'c'");
                }
                continue;
            }
            let Some((min_str, max_str)) = item.split_once('-') else {
                return Err("anytls padding_scheme item must be 'min-max' or 'c'");
            };
            if max_str.contains('-') {
                return Err("anytls padding_scheme range must be 'min-max'");
            }
            let min_val = min_str
                .parse::<i64>()
                .map_err(|_| "anytls padding_scheme range bounds must be positive integers")?;
            let max_val = max_str
                .parse::<i64>()
                .map_err(|_| "anytls padding_scheme range bounds must be positive integers")?;
            if min_val <= 0 || max_val <= 0 {
                return Err("anytls padding_scheme range bounds must be positive integers");
            }
        }
    }

    if !has_stop {
        return Err("anytls padding_scheme requires a 'stop=<N>' entry");
    }
    Ok(())
}

pub fn validate_idle_session_check_interval(secs: u64) -> Result<(), &'static str> {
    if secs == 0 {
        return Err("anytls idle_session_check_interval must be greater than 0");
    }
    if secs > MAX_IDLE_SESSION_DURATION_SECS {
        return Err("anytls idle_session_check_interval exceeds maximum duration");
    }
    Ok(())
}

pub fn validate_idle_session_timeout(secs: u64) -> Result<(), &'static str> {
    if secs == 0 {
        return Err("anytls idle_session_timeout must be greater than 0");
    }
    if secs > MAX_IDLE_SESSION_DURATION_SECS {
        return Err("anytls idle_session_timeout exceeds maximum duration");
    }
    Ok(())
}

pub fn validate_min_idle_session(n: usize) -> Result<(), &'static str> {
    if n > MAX_MIN_IDLE_SESSION {
        return Err("anytls min_idle_session exceeds maximum allowed value (4096)");
    }
    Ok(())
}
