//! Tailscale ACL packet filter (`wgengine/filter`).
//!
//! Enforces inbound ACL rules, stateful UDP/SCTP reverse-flow auto-allow,
//! TCP non-SYN return traffic, ICMP echo-reply/error passthrough, and TSMP.
//! Outbound traffic is always permitted and records reverse UDP/SCTP flows.

mod packet;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::tailcfg::FilterRule;
use crate::validation::{parse_cidr, IpPrefix};

pub use packet::{extract_ip_endpoints, rewrite_source_ip};

use packet::{
    parse_ip_packet, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_SCTP, PROTO_TCP, PROTO_TSMP, PROTO_UDP,
};

/// Maximum number of reverse UDP/SCTP flows retained by the stateful filter LRU.
pub const MAX_UDP_FLOWS: usize = 4096;

/// Idle expiry for outbound-initiated UDP/SCTP reverse flows.
pub const UDP_FLOW_TTL: Duration = Duration::from_secs(60);

const DEFAULT_IP_PROTOS: [u8; 4] = [PROTO_TCP, PROTO_UDP, PROTO_ICMPV4, PROTO_ICMPV6];

/// Inbound packet filtering verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterVerdict {
    Accept,
    Drop,
}

/// Compiled Tailscale inbound packet filter with bounded outbound UDP/SCTP flow cache.
#[derive(Debug, Clone)]
pub struct PacketFilter {
    self_addresses: Vec<IpAddr>,
    advertised_routes: Vec<IpPrefix>,
    rules: Vec<CompiledRule>,
    udp_flows: FlowLru,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    protos: Vec<u8>,
    srcs: Vec<IpMatcher>,
    dsts: Vec<DstPortMatcher>,
}

#[derive(Debug, Clone, Copy)]
enum IpMatcher {
    Any,
    Exact(IpAddr),
    Prefix(IpPrefix),
    Range { start: IpAddr, end: IpAddr },
}

impl IpMatcher {
    fn contains(&self, ip: IpAddr) -> bool {
        match *self {
            Self::Any => true,
            Self::Exact(target) => ip == target,
            Self::Prefix(prefix) => prefix.contains(ip),
            Self::Range { start, end } => match (start, end, ip) {
                (IpAddr::V4(a), IpAddr::V4(b), IpAddr::V4(x)) => x >= a && x <= b,
                (IpAddr::V6(a), IpAddr::V6(b), IpAddr::V6(x)) => x >= a && x <= b,
                _ => false,
            },
        }
    }
}

#[derive(Debug, Clone)]
struct DstPortMatcher {
    ip: IpMatcher,
    first_port: u16,
    last_port: u16,
}

impl DstPortMatcher {
    fn is_all_ports(&self) -> bool {
        self.first_port == 0 && self.last_port == u16::MAX
    }

    fn contains_port(&self, port: u16) -> bool {
        port >= self.first_port && port <= self.last_port
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

#[derive(Debug, Clone, Default)]
struct FlowLru {
    entries: HashMap<FlowKey, (Instant, u64)>,
    order: VecDeque<(FlowKey, u64)>,
    seq: u64,
}

impl FlowLru {
    fn insert(&mut self, key: FlowKey, now: Instant) {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        self.entries.insert(key, (now, seq));
        self.order.push_back((key, seq));

        while self.entries.len() > MAX_UDP_FLOWS {
            let Some((old_key, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_key)
                .is_some_and(|(_, cur_seq)| *cur_seq == old_seq)
            {
                self.entries.remove(&old_key);
            }
        }

        if self.order.len() > MAX_UDP_FLOWS * 4 {
            self.compact();
        }
    }

    fn check_and_touch(&mut self, key: FlowKey, now: Instant) -> bool {
        let Some(&(last_seen, _)) = self.entries.get(&key) else {
            return false;
        };
        if now.saturating_duration_since(last_seen) > UDP_FLOW_TTL {
            self.entries.remove(&key);
            return false;
        }
        self.insert(key, now);
        true
    }

    fn compact(&mut self) {
        self.order.retain(|(key, seq)| {
            self.entries
                .get(key)
                .is_some_and(|(_, cur_seq)| cur_seq == seq)
        });
    }
}

impl PacketFilter {
    /// Compiles a Tailscale packet filter from self addresses, advertised subnet
    /// routes, and optional `tailcfg.FilterRule` entries.
    ///
    /// Passing `None` or `Some(&[])` denies all unsolicited inbound traffic.
    /// Legacy rules containing `SrcBits` or `Bits` reject the entire filter
    /// (failing closed to deny-all).
    pub fn new(
        self_addresses: Vec<IpAddr>,
        advertised_routes: Vec<IpPrefix>,
        rules: Option<&[FilterRule]>,
    ) -> Self {
        let compiled = rules.and_then(compile_rules).unwrap_or_default();
        Self {
            self_addresses,
            advertised_routes,
            rules: compiled,
            udp_flows: FlowLru::default(),
        }
    }

    /// Returns the number of compiled ACL rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Records an outbound IP packet so return UDP/SCTP packets are auto-allowed.
    pub fn record_outbound(&mut self, now: Instant, ip_packet: &[u8]) {
        let Some(pkt) = parse_ip_packet(ip_packet) else {
            return;
        };
        if pkt.is_non_initial_fragment || !pkt.has_transport_header {
            return;
        }
        if !matches!(pkt.proto, PROTO_UDP | PROTO_SCTP) {
            return;
        }
        // Key by the expected inbound reverse 4-tuple.
        let reverse = FlowKey {
            proto: pkt.proto,
            src_ip: pkt.dst,
            src_port: pkt.dst_port,
            dst_ip: pkt.src,
            dst_port: pkt.src_port,
        };
        self.udp_flows.insert(reverse, now);
    }

    /// Evaluates an inbound IP packet against destination ownership, stateful
    /// return flows, and compiled ACL rules.
    pub fn check_inbound(&mut self, now: Instant, ip_packet: &[u8]) -> FilterVerdict {
        let Some(pkt) = parse_ip_packet(ip_packet) else {
            return FilterVerdict::Drop;
        };
        if !self.is_local_destination(pkt.dst) {
            return FilterVerdict::Drop;
        }
        if pkt.is_non_initial_fragment {
            return FilterVerdict::Accept;
        }

        match pkt.proto {
            PROTO_TSMP => {
                if pkt.has_transport_header {
                    FilterVerdict::Accept
                } else {
                    FilterVerdict::Drop
                }
            }
            PROTO_TCP => {
                if !pkt.has_transport_header {
                    return FilterVerdict::Drop;
                }
                if !pkt.is_tcp_syn() {
                    return FilterVerdict::Accept;
                }
                if self.matches_rule_with_port(pkt.src, pkt.dst, pkt.dst_port, pkt.proto) {
                    FilterVerdict::Accept
                } else {
                    FilterVerdict::Drop
                }
            }
            PROTO_UDP | PROTO_SCTP => {
                if !pkt.has_transport_header {
                    return FilterVerdict::Drop;
                }
                let key = FlowKey {
                    proto: pkt.proto,
                    src_ip: pkt.src,
                    src_port: pkt.src_port,
                    dst_ip: pkt.dst,
                    dst_port: pkt.dst_port,
                };
                if self.udp_flows.check_and_touch(key, now) {
                    return FilterVerdict::Accept;
                }
                if self.matches_rule_with_port(pkt.src, pkt.dst, pkt.dst_port, pkt.proto) {
                    FilterVerdict::Accept
                } else {
                    FilterVerdict::Drop
                }
            }
            PROTO_ICMPV4 | PROTO_ICMPV6 => {
                if !pkt.has_transport_header {
                    return FilterVerdict::Drop;
                }
                if pkt.is_icmp_echo_reply() || pkt.is_icmp_error() {
                    return FilterVerdict::Accept;
                }
                if self.matches_rule_ips_and_proto(pkt.src, pkt.dst, pkt.proto) {
                    FilterVerdict::Accept
                } else {
                    FilterVerdict::Drop
                }
            }
            other_proto => {
                if self.matches_rule_all_ports(pkt.src, pkt.dst, other_proto) {
                    FilterVerdict::Accept
                } else {
                    FilterVerdict::Drop
                }
            }
        }
    }

    fn is_local_destination(&self, dst: IpAddr) -> bool {
        self.self_addresses.contains(&dst)
            || self
                .advertised_routes
                .iter()
                .any(|prefix| prefix.contains(dst))
    }

    fn matches_rule_with_port(&self, src: IpAddr, dst: IpAddr, dst_port: u16, proto: u8) -> bool {
        self.rules.iter().any(|rule| {
            rule.protos.contains(&proto)
                && rule.srcs.iter().any(|m| m.contains(src))
                && rule
                    .dsts
                    .iter()
                    .any(|d| d.ip.contains(dst) && d.contains_port(dst_port))
        })
    }

    fn matches_rule_ips_and_proto(&self, src: IpAddr, dst: IpAddr, proto: u8) -> bool {
        self.rules.iter().any(|rule| {
            rule.protos.contains(&proto)
                && rule.srcs.iter().any(|m| m.contains(src))
                && rule.dsts.iter().any(|d| d.ip.contains(dst))
        })
    }

    fn matches_rule_all_ports(&self, src: IpAddr, dst: IpAddr, proto: u8) -> bool {
        self.rules.iter().any(|rule| {
            rule.protos.contains(&proto)
                && rule.srcs.iter().any(|m| m.contains(src))
                && rule
                    .dsts
                    .iter()
                    .any(|d| d.is_all_ports() && d.ip.contains(dst))
        })
    }
}

fn compile_rules(rules: &[FilterRule]) -> Option<Vec<CompiledRule>> {
    let mut compiled = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.src_bits.is_some() || rule.bits.is_some() {
            return None;
        }

        let protos: Vec<u8> = if rule.ip_proto.is_empty() {
            DEFAULT_IP_PROTOS.to_vec()
        } else {
            rule.ip_proto
                .iter()
                .filter_map(|&p| u8::try_from(p).ok())
                .collect()
        };

        let mut srcs = Vec::with_capacity(rule.src_ips.len());
        for entry in &rule.src_ips {
            if entry.starts_with("cap:") {
                continue;
            }
            if let Some(matcher) = parse_ip_matcher(entry) {
                srcs.push(matcher);
            }
        }

        let mut dsts = Vec::with_capacity(rule.dst_ports.len());
        for dst in &rule.dst_ports {
            if dst.ip.starts_with("cap:") {
                continue;
            }
            if dst.ports.first > dst.ports.last {
                continue;
            }
            if let Some(ip) = parse_ip_matcher(&dst.ip) {
                dsts.push(DstPortMatcher {
                    ip,
                    first_port: dst.ports.first,
                    last_port: dst.ports.last,
                });
            }
        }

        if !protos.is_empty() && !srcs.is_empty() && !dsts.is_empty() {
            compiled.push(CompiledRule { protos, srcs, dsts });
        }
    }
    Some(compiled)
}

fn parse_ip_matcher(raw: &str) -> Option<IpMatcher> {
    if raw == "*" {
        return Some(IpMatcher::Any);
    }
    if raw.contains('/') {
        let prefix = parse_cidr(raw).ok()?;
        // Host bits must be zero per Tailscale filter spec (section 3.7).
        if prefix.address != prefix.network_address() {
            return None;
        }
        return Some(IpMatcher::Prefix(prefix));
    }
    if let Some((a_str, b_str)) = raw.split_once('-') {
        if b_str.contains('-') {
            return None;
        }
        let start: IpAddr = a_str.parse().ok()?;
        let end: IpAddr = b_str.parse().ok()?;
        let valid = match (start, end) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a <= b,
            (IpAddr::V6(a), IpAddr::V6(b)) => a <= b,
            _ => false,
        };
        return valid.then_some(IpMatcher::Range { start, end });
    }
    raw.parse::<IpAddr>().ok().map(IpMatcher::Exact)
}
