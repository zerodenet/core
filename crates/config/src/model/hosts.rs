use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(untagged)]
enum HostAddressesInput {
    One(IpAddr),
    Many(Vec<IpAddr>),
}

/// Deserialize a static hosts map where each domain maps to either a single IP
/// string (`"10.0.0.1"`) or an IP array (`["10.0.0.1", "fd00::1"]`).
pub(crate) fn deserialize_hosts_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, Vec<IpAddr>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = BTreeMap::<String, HostAddressesInput>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|(host, value)| {
            let addresses = match value {
                HostAddressesInput::One(ip) => vec![ip],
                HostAddressesInput::Many(ips) => ips,
            };
            (host, addresses)
        })
        .collect())
}

/// Normalize and validate a static host pattern.
///
/// Accepts exact domains (`app.internal`, `Example.COM.`) and leading wildcard
/// subdomain patterns (`*.corp.internal`). Rejects empty names, whitespace,
/// oversized names, empty labels, and malformed wildcards such as `*`, `*.`,
/// `**.example.com`, `*foo.com`, or `a.*.com`.
pub fn normalize_host_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.chars().any(char::is_whitespace) {
        return Err(format!("invalid domain `{raw}`"));
    }

    let (wildcard, domain) = if let Some(rest) = trimmed.strip_prefix("*.") {
        (true, rest)
    } else if trimmed.contains('*') {
        return Err(format!(
            "invalid wildcard host pattern `{raw}`; only leading `*.<domain>` is supported"
        ));
    } else {
        (false, trimmed)
    };

    if domain.is_empty() || domain.contains('*') {
        return Err(format!("invalid domain `{raw}`"));
    }

    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid domain `{raw}`"));
        }
    }

    let normalized = domain.to_ascii_lowercase();
    if wildcard {
        Ok(format!("*.{normalized}"))
    } else {
        Ok(normalized)
    }
}
