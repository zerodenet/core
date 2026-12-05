//! RFC 9298 §3 (`CONNECT-UDP`) & RFC 9484 §3 (`CONNECT-IP`) URI template
//! expansion and parsing.

use crate::validation::validate_uri_template;
use std::fmt;
use std::net::IpAddr;
use zero_core::request::Destination;
use zero_core::Address;

/// Errors returned during MASQUE URI template expansion or parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriTemplateError {
    InvalidTemplate(&'static str),
    MissingVariable(&'static str),
    Mismatch(&'static str),
    InvalidPercentEncoding,
    InvalidHost,
    InvalidPort,
}

impl fmt::Display for UriTemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTemplate(msg) => write!(f, "invalid uri template: {msg}"),
            Self::MissingVariable(var) => write!(f, "uri template missing variable: {var}"),
            Self::Mismatch(msg) => write!(f, "request path does not match template: {msg}"),
            Self::InvalidPercentEncoding => f.write_str("invalid percent-encoding in uri path"),
            Self::InvalidHost => f.write_str("invalid target host in uri path"),
            Self::InvalidPort => f.write_str("invalid target port in uri path"),
        }
    }
}

impl std::error::Error for UriTemplateError {}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Percent-encode a URI template variable value per RFC 6570 §3.2.1 & RFC 9298 §3.
///
/// Unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) pass through
/// unchanged; IPv6 colons (`:`) become `%3A` (never bracketed).
pub fn percent_encode_unreserved(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Percent-encode a `CONNECT-IP` variable value (preserving `*` wildcard unescaped).
fn percent_encode_ip_var(input: &str) -> String {
    if input == "*" {
        return "*".to_owned();
    }
    percent_encode_unreserved(input)
}

/// Decode percent-encoded UTF-8 sequences in `input`.
pub fn percent_decode(input: &str) -> Result<String, UriTemplateError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(UriTemplateError::InvalidPercentEncoding);
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(UriTemplateError::InvalidPercentEncoding)?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(UriTemplateError::InvalidPercentEncoding)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| UriTemplateError::InvalidPercentEncoding)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Format a [`Destination`] host string for RFC 9298 `target_host` (no IPv6 brackets).
pub fn destination_host_string(address: &Address) -> String {
    match address {
        Address::Ipv4(octets) => std::net::Ipv4Addr::from(*octets).to_string(),
        Address::Ipv6(octets) => std::net::Ipv6Addr::from(*octets).to_string(),
        Address::Domain(domain) => domain.clone(),
    }
}

/// Expand an RFC 9298 `CONNECT-UDP` URI template for `(target_host, target_port)`.
///
/// Supports default `/.well-known/masque/udp/{target_host}/{target_port}/`,
/// custom path templates containing `{target_host}` and `{target_port}`, and
/// query-style templates `{?target_host,target_port}`.
pub fn expand_connect_udp_path(
    template: &str,
    target_host: &str,
    target_port: u16,
) -> Result<String, UriTemplateError> {
    validate_uri_template(template).map_err(UriTemplateError::InvalidTemplate)?;
    if target_host.is_empty() {
        return Err(UriTemplateError::InvalidHost);
    }
    let clean_host = target_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(target_host);
    let encoded_host = percent_encode_unreserved(clean_host);
    let port_str = target_port.to_string();

    let (expanded, seen_host, seen_port) = expand_template_vars(template, |var| match var {
        "target_host" => Some(encoded_host.as_str()),
        "target_port" => Some(port_str.as_str()),
        _ => None,
    })?;
    if !seen_host {
        return Err(UriTemplateError::MissingVariable("target_host"));
    }
    if !seen_port {
        return Err(UriTemplateError::MissingVariable("target_port"));
    }
    Ok(expanded)
}

/// Parse an incoming RFC 9298 `CONNECT-UDP` `:path` against `template` into a [`Destination`].
pub fn parse_connect_udp_path(template: &str, path: &str) -> Result<Destination, UriTemplateError> {
    validate_uri_template(template).map_err(UriTemplateError::InvalidTemplate)?;
    let vars = extract_template_vars(template, path)?;
    let raw_host = vars
        .iter()
        .find(|(k, _)| k == "target_host")
        .map(|(_, v)| v.as_str())
        .ok_or(UriTemplateError::MissingVariable("target_host"))?;
    let raw_port = vars
        .iter()
        .find(|(k, _)| k == "target_port")
        .map(|(_, v)| v.as_str())
        .ok_or(UriTemplateError::MissingVariable("target_port"))?;

    let decoded_host = percent_decode(raw_host)?;
    let decoded_port = percent_decode(raw_port)?;
    if decoded_host.is_empty() {
        return Err(UriTemplateError::InvalidHost);
    }
    let port: u16 = decoded_port
        .parse()
        .map_err(|_| UriTemplateError::InvalidPort)?;
    if port == 0 {
        return Err(UriTemplateError::InvalidPort);
    }

    let address = if let Ok(ip) = decoded_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => Address::Ipv4(v4.octets()),
            IpAddr::V6(v6) => Address::Ipv6(v6.octets()),
        }
    } else if decoded_host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !decoded_host.starts_with('.')
        && !decoded_host.ends_with('.')
    {
        Address::Domain(decoded_host)
    } else {
        return Err(UriTemplateError::InvalidHost);
    };

    Ok(Destination::new(address, port))
}

/// Expand an RFC 9484 `CONNECT-IP` URI template for `(target, ipproto)`.
///
/// For full-tunnel mode, pass `target = "*"` and `ipproto = "*"` to yield
/// `/.well-known/masque/ip/*/*/` on the default template.
pub fn expand_connect_ip_path(
    template: &str,
    target: &str,
    ipproto: &str,
) -> Result<String, UriTemplateError> {
    validate_uri_template(template).map_err(UriTemplateError::InvalidTemplate)?;
    let enc_target = percent_encode_ip_var(target);
    let enc_ipproto = percent_encode_ip_var(ipproto);

    let (expanded, _, _) = expand_template_vars(template, |var| match var {
        "target" => Some(enc_target.as_str()),
        "ipproto" => Some(enc_ipproto.as_str()),
        _ => None,
    })?;
    Ok(expanded)
}

/// Parse an incoming RFC 9484 `CONNECT-IP` `:path` against `template`, returning
/// `(target, ipproto)` (defaulting to `("*", "*")` when the template has no placeholders).
pub fn parse_connect_ip_path(
    template: &str,
    path: &str,
) -> Result<(String, String), UriTemplateError> {
    validate_uri_template(template).map_err(UriTemplateError::InvalidTemplate)?;
    let vars = extract_template_vars(template, path)?;
    let target = match vars.iter().find(|(k, _)| k == "target") {
        Some((_, v)) => percent_decode(v)?,
        None => "*".to_owned(),
    };
    let ipproto = match vars.iter().find(|(k, _)| k == "ipproto") {
        Some((_, v)) => percent_decode(v)?,
        None => "*".to_owned(),
    };
    if target.is_empty() || ipproto.is_empty() {
        return Err(UriTemplateError::Mismatch("empty connect-ip variable"));
    }
    Ok((target, ipproto))
}

fn expand_template_vars<'a>(
    template: &str,
    lookup: impl Fn(&str) -> Option<&'a str>,
) -> Result<(String, bool, bool), UriTemplateError> {
    let mut out = String::with_capacity(template.len() + 32);
    let mut seen_first = false;
    let mut seen_second = false;
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'{' {
            let end = template[i + 1..]
                .find('}')
                .map(|off| i + 1 + off)
                .ok_or(UriTemplateError::InvalidTemplate("unclosed '{'"))?;
            let expr = &template[i + 1..end];
            let (op, body) = match expr.as_bytes().first() {
                Some(&b'?') => (Some('?'), &expr[1..]),
                Some(&b'&') => (Some('&'), &expr[1..]),
                Some(&b'/') => (Some('/'), &expr[1..]),
                _ => (None, expr),
            };
            let mut first_in_expr = true;
            for raw_var in body.split(',') {
                let var = raw_var
                    .strip_suffix('*')
                    .unwrap_or_else(|| raw_var.split(':').next().unwrap_or(raw_var));
                if var == "target_host" || var == "target" {
                    seen_first = true;
                }
                if var == "target_port" || var == "ipproto" {
                    seen_second = true;
                }
                let Some(val) = lookup(var) else {
                    continue;
                };
                match op {
                    Some('?') => {
                        out.push(if first_in_expr { '?' } else { '&' });
                        out.push_str(var);
                        out.push('=');
                        out.push_str(val);
                    }
                    Some('&') => {
                        out.push('&');
                        out.push_str(var);
                        out.push('=');
                        out.push_str(val);
                    }
                    Some('/') => {
                        out.push('/');
                        out.push_str(val);
                    }
                    _ => {
                        if !first_in_expr {
                            out.push(',');
                        }
                        out.push_str(val);
                    }
                }
                first_in_expr = false;
            }
            i = end + 1;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }

    Ok((out, seen_first, seen_second))
}

#[derive(Debug)]
enum Segment<'a> {
    Literal(&'a str),
    SimpleVar(&'a str),
    QueryVars(char, Vec<&'a str>),
}

fn parse_template_segments(template: &str) -> Result<Vec<Segment<'_>>, UriTemplateError> {
    let mut segs = Vec::new();
    let bytes = template.as_bytes();
    let mut lit_start = 0;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i > lit_start {
                segs.push(Segment::Literal(&template[lit_start..i]));
            }
            let end = template[i + 1..]
                .find('}')
                .map(|off| i + 1 + off)
                .ok_or(UriTemplateError::InvalidTemplate("unclosed '{'"))?;
            let expr = &template[i + 1..end];
            if let Some(rest) = expr.strip_prefix('?') {
                let vars = rest
                    .split(',')
                    .map(|v| v.split(':').next().unwrap_or(v).trim_end_matches('*'))
                    .collect();
                segs.push(Segment::QueryVars('?', vars));
            } else if let Some(rest) = expr.strip_prefix('&') {
                let vars = rest
                    .split(',')
                    .map(|v| v.split(':').next().unwrap_or(v).trim_end_matches('*'))
                    .collect();
                segs.push(Segment::QueryVars('&', vars));
            } else {
                let var = expr
                    .strip_prefix('/')
                    .unwrap_or(expr)
                    .split(':')
                    .next()
                    .unwrap_or(expr)
                    .trim_end_matches('*');
                if expr.starts_with('/') {
                    segs.push(Segment::Literal("/"));
                }
                segs.push(Segment::SimpleVar(var));
            }
            i = end + 1;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    if lit_start < bytes.len() {
        segs.push(Segment::Literal(&template[lit_start..]));
    }
    Ok(segs)
}

fn extract_template_vars(
    template: &str,
    path: &str,
) -> Result<Vec<(String, String)>, UriTemplateError> {
    let segs = parse_template_segments(template)?;
    let mut out = Vec::new();
    let mut rest = path;

    for idx in 0..segs.len() {
        match &segs[idx] {
            Segment::Literal(lit) => {
                rest = rest
                    .strip_prefix(lit)
                    .ok_or(UriTemplateError::Mismatch("literal prefix mismatch"))?;
            }
            Segment::SimpleVar(var) => {
                let next_lit = match segs.get(idx + 1) {
                    Some(Segment::Literal(lit)) => Some(*lit),
                    Some(Segment::QueryVars('?', _)) => Some("?"),
                    Some(Segment::QueryVars('&', _)) => Some("&"),
                    _ => None,
                };
                let value = if let Some(delim) = next_lit {
                    let pos = rest.find(delim).ok_or(UriTemplateError::Mismatch(
                        "expected delimiter after variable",
                    ))?;
                    let val = &rest[..pos];
                    rest = &rest[pos..];
                    val
                } else {
                    let val = rest;
                    rest = "";
                    val
                };
                if value.is_empty() || value.contains('/') {
                    return Err(UriTemplateError::Mismatch(
                        "invalid simple variable segment",
                    ));
                }
                out.push(((*var).to_owned(), value.to_owned()));
            }
            Segment::QueryVars(prefix, allowed) => {
                let query = rest
                    .strip_prefix(*prefix)
                    .ok_or(UriTemplateError::Mismatch("missing query prefix"))?;
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if allowed.contains(&k) {
                            out.push((k.to_owned(), v.to_owned()));
                        }
                    }
                }
                rest = "";
            }
        }
    }

    if !rest.is_empty() {
        return Err(UriTemplateError::Mismatch("trailing characters in path"));
    }
    Ok(out)
}
