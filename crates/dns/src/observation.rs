//! Runtime-neutral DNS query completion observations.
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zero_traits::IpAddress;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsObservedOrigin {
    Wire,
    Internal,
    NodeBootstrap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsObservedOutcome {
    CacheHit,
    FakeIp,
    UpstreamAnswer,
    NxDomain,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQueryObservation {
    pub occurred_at_unix_ms: u64,
    pub origin: DnsObservedOrigin,
    pub qname: String,
    pub qtype: String,
    pub server_tag: Option<String>,
    pub outcome: DnsObservedOutcome,
    pub rcode: Option<String>,
    pub answers: Vec<String>,
    pub ttl_secs: Option<u32>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

pub type DnsQueryObserver = Arc<dyn Fn(DnsQueryObservation) + Send + Sync>;

pub(crate) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

pub(crate) fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_owned(),
        2 => "NS".to_owned(),
        5 => "CNAME".to_owned(),
        6 => "SOA".to_owned(),
        12 => "PTR".to_owned(),
        15 => "MX".to_owned(),
        16 => "TXT".to_owned(),
        28 => "AAAA".to_owned(),
        33 => "SRV".to_owned(),
        64 => "SVCB".to_owned(),
        65 => "HTTPS".to_owned(),
        255 => "ANY".to_owned(),
        other => format!("TYPE{other}"),
    }
}

pub(crate) fn rcode_name(rcode: u8) -> String {
    match rcode {
        0 => "NOERROR".to_owned(),
        1 => "FORMERR".to_owned(),
        2 => "SERVFAIL".to_owned(),
        3 => "NXDOMAIN".to_owned(),
        4 => "NOTIMP".to_owned(),
        5 => "REFUSED".to_owned(),
        other => format!("RCODE{other}"),
    }
}

pub(crate) fn format_answers(addresses: &[IpAddress]) -> Vec<String> {
    addresses
        .iter()
        .take(8)
        .map(|ip| match ip {
            IpAddress::V4(octets) => std::net::Ipv4Addr::from(*octets).to_string(),
            IpAddress::V6(octets) => std::net::Ipv6Addr::from(*octets).to_string(),
        })
        .collect()
}

pub(crate) fn from_address_result(
    origin: DnsObservedOrigin,
    qname: String,
    qtype: String,
    server_tag: Option<String>,
    started: Instant,
    result: &std::io::Result<Vec<IpAddress>>,
) -> DnsQueryObservation {
    let (outcome, rcode, answers, error) = match result {
        Ok(ips) => (
            DnsObservedOutcome::UpstreamAnswer,
            Some("NOERROR".to_owned()),
            format_answers(ips),
            None,
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (
            DnsObservedOutcome::NxDomain,
            Some("NXDOMAIN".to_owned()),
            Vec::new(),
            Some(err.to_string()),
        ),
        Err(err) => (
            DnsObservedOutcome::Error,
            Some("SERVFAIL".to_owned()),
            Vec::new(),
            Some(err.to_string()),
        ),
    };
    DnsQueryObservation {
        occurred_at_unix_ms: unix_ms(),
        origin,
        qname,
        qtype,
        server_tag,
        outcome,
        rcode,
        answers,
        ttl_secs: None,
        latency_ms: elapsed_ms(started),
        error,
    }
}
