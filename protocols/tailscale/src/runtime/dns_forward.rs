//! Bounded upstream DNS forwarding (DoH over TLS/HTTP and plain UDP) with
//! immediate `SERVFAIL` fallback for [`NodeDriver`](super::driver::NodeDriver).

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use zero_platform_tokio::contract::CancellationToken;

use crate::http1::http1_post;
use crate::tailcfg::DnsResolver;

use super::dns_packet::{build_magic_dns_reply, MagicDnsQuery};
use super::transport::{NodeTaskSpawner, NodeTransport};
use super::NodeEvent;

/// Maximum concurrent upstream DNS forwarding tasks allowed per node.
pub(crate) const MAX_INFLIGHT_DNS_FORWARDS: usize = 8;

const RESOLVER_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_DNS_RESPONSE_BYTES: usize = 65_535;
const UDP_DNS_RECV_BUF_SIZE: usize = 4096;
const DNS_HEADER_LEN: usize = 12;
const DOH_CONTENT_TYPE: &str = "application/dns-message";

/// Owned metadata extracted from a [`MagicDnsQuery`] for async forwarding.
#[derive(Debug, Clone)]
pub(crate) struct OwnedDnsQuery {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dns_payload: Vec<u8>,
}

impl OwnedDnsQuery {
    pub(crate) fn from_borrowed(query: &MagicDnsQuery<'_>) -> Self {
        Self {
            src_ip: query.src_ip,
            dst_ip: query.dst_ip,
            src_port: query.src_port,
            dns_payload: query.dns_payload.to_vec(),
        }
    }

    fn build_reply_packet(&self, dns_reply: &[u8]) -> Option<Vec<u8>> {
        let query = MagicDnsQuery {
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            src_port: self.src_port,
            dns_payload: &self.dns_payload,
        };
        build_magic_dns_reply(&query, dns_reply)
    }
}

/// Builds a DNS `SERVFAIL` (RCODE=2) wire response copying TXID, opcode, RD,
/// and the question section from `query_wire`, with `QR=1`, `RA=1`, and zero
/// answer/authority/additional counts.
pub(crate) fn build_servfail_reply(query_wire: &[u8]) -> Option<Vec<u8>> {
    if query_wire.len() < DNS_HEADER_LEN {
        return None;
    }

    let in_flags = u16::from_be_bytes([query_wire[2], query_wire[3]]);
    let opcode_bits = in_flags & 0x7800;
    let rd_bit = in_flags & 0x0100;
    // QR=1 (0x8000), RA=1 (0x0080), RCODE=2 (SERVFAIL).
    let out_flags: u16 = 0x8000 | opcode_bits | rd_bit | 0x0080 | 0x0002;

    let raw_qdcount = u16::from_be_bytes([query_wire[4], query_wire[5]]);
    let (qdcount, question_bytes) = match skip_questions(query_wire, raw_qdcount) {
        Some(end) => (raw_qdcount, &query_wire[DNS_HEADER_LEN..end]),
        None => (0, &[][..]),
    };

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_bytes.len());
    out.extend_from_slice(&query_wire[0..2]); // TXID
    out.extend_from_slice(&out_flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(question_bytes);
    Some(out)
}

fn skip_questions(packet: &[u8], qdcount: u16) -> Option<usize> {
    let mut cursor = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        cursor = skip_qname(packet, cursor)?;
        cursor = cursor.checked_add(4)?; // QTYPE + QCLASS
        if cursor > packet.len() {
            return None;
        }
    }
    Some(cursor)
}

fn skip_qname(packet: &[u8], mut cursor: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if cursor >= packet.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let len = packet[cursor];
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    return Some(cursor + 1);
                }
                cursor = cursor.checked_add(1 + usize::from(len))?;
            }
            0xC0 => {
                if cursor + 1 >= packet.len() {
                    return None;
                }
                return Some(cursor + 2);
            }
            _ => return None,
        }
    }
}

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn try_acquire_slot(inflight: &AtomicUsize) -> bool {
    let mut current = inflight.load(Ordering::Relaxed);
    loop {
        if current >= MAX_INFLIGHT_DNS_FORWARDS {
            return false;
        }
        match inflight.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

/// Forwards an external MagicDNS query to `resolvers` on a host-spawned task
/// (`"tailscale-dns-fwd"`), bounded to [`MAX_INFLIGHT_DNS_FORWARDS`].
///
/// Immediately returns a `SERVFAIL` reply when `resolvers` is empty, the
/// concurrency limit is reached, task spawning fails, or all resolvers fail.
pub(crate) async fn spawn_dns_forward(
    query: OwnedDnsQuery,
    resolvers: Vec<DnsResolver>,
    transport: Arc<dyn NodeTransport>,
    spawner: Arc<dyn NodeTaskSpawner>,
    cancel: CancellationToken,
    event_tx: mpsc::Sender<NodeEvent>,
    inflight: Arc<AtomicUsize>,
) {
    if resolvers.is_empty() || !try_acquire_slot(&inflight) {
        send_servfail(&query, &event_tx, &cancel).await;
        return;
    }

    let guard = InflightGuard(inflight);
    let task_query = query.clone();
    let task_event_tx = event_tx.clone();
    let task_cancel = cancel.clone();

    let fut = async move {
        let _guard = guard;
        for resolver in &resolvers {
            if task_cancel.is_cancelled() {
                return;
            }
            if let Some(reply_wire) = forward_to_resolver(
                resolver,
                &task_query.dns_payload,
                transport.as_ref(),
                &task_cancel,
            )
            .await
            {
                if let Some(packet) = task_query.build_reply_packet(&reply_wire) {
                    let _ = task_cancel
                        .run_until_cancelled(
                            task_event_tx.send(NodeEvent::MagicDnsReply { packet }),
                        )
                        .await;
                }
                return;
            }
        }
        if !task_cancel.is_cancelled() {
            send_servfail(&task_query, &task_event_tx, &task_cancel).await;
        }
    };

    if let Err(err) = spawner.spawn("tailscale-dns-fwd", Box::pin(fut)) {
        tracing::warn!(%err, "failed to spawn tailscale-dns-fwd task");
        send_servfail(&query, &event_tx, &cancel).await;
    }
}

async fn send_servfail(
    query: &OwnedDnsQuery,
    event_tx: &mpsc::Sender<NodeEvent>,
    cancel: &CancellationToken,
) {
    let Some(servfail_wire) = build_servfail_reply(&query.dns_payload) else {
        return;
    };
    let Some(packet) = query.build_reply_packet(&servfail_wire) else {
        return;
    };
    let _ = cancel
        .run_until_cancelled(event_tx.send(NodeEvent::MagicDnsReply { packet }))
        .await;
}

async fn forward_to_resolver(
    resolver: &DnsResolver,
    query_wire: &[u8],
    transport: &dyn NodeTransport,
    cancel: &CancellationToken,
) -> Option<Vec<u8>> {
    let addr = resolver.addr.trim();
    if addr.is_empty() {
        return None;
    }

    let fut = async {
        if let Some((is_https, host, port, host_header, path)) = parse_doh_url(addr) {
            forward_doh(
                is_https,
                &host,
                port,
                &host_header,
                &path,
                query_wire,
                transport,
            )
            .await
        } else {
            forward_udp(addr, query_wire, transport).await
        }
    };

    match cancel
        .run_until_cancelled(tokio::time::timeout(RESOLVER_TIMEOUT, fut))
        .await
    {
        Some(Ok(reply)) => reply,
        _ => None,
    }
}

async fn forward_doh(
    is_https: bool,
    host: &str,
    port: u16,
    host_header: &str,
    path: &str,
    query_wire: &[u8],
    transport: &dyn NodeTransport,
) -> Option<Vec<u8>> {
    let mut stream = if is_https {
        transport
            .dial_tls(host, port, host, true, None)
            .await
            .ok()?
    } else {
        transport.dial_tcp(host, port).await.ok()?
    };

    let (status, body) = http1_post(
        &mut stream,
        host_header,
        path,
        DOH_CONTENT_TYPE,
        &[("Accept", DOH_CONTENT_TYPE)],
        query_wire,
        MAX_DNS_RESPONSE_BYTES,
    )
    .await
    .ok()?;

    if status == 200 && is_valid_dns_reply(&body, query_wire) {
        Some(body)
    } else {
        None
    }
}

async fn forward_udp(
    raw_addr: &str,
    query_wire: &[u8],
    transport: &dyn NodeTransport,
) -> Option<Vec<u8>> {
    let target = resolve_udp_target(raw_addr, transport).await?;
    let sock = transport.open_udp(0).await.ok()?;
    sock.send_to(query_wire, target).await.ok()?;

    let mut buf = vec![0u8; UDP_DNS_RECV_BUF_SIZE];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await.ok()?;
        if src == target && is_valid_dns_reply(&buf[..n], query_wire) {
            return Some(buf[..n].to_vec());
        }
    }
}

async fn resolve_udp_target(raw_addr: &str, transport: &dyn NodeTransport) -> Option<SocketAddr> {
    if let Ok(sock_addr) = raw_addr.parse::<SocketAddr>() {
        return Some(sock_addr);
    }
    if let Ok(ip) = raw_addr.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    if raw_addr.contains("://") {
        return None;
    }
    let (host, port) = parse_host_and_port(raw_addr, 53)?;
    let addrs = transport.resolve_host(&host, port).await.ok()?;
    addrs.into_iter().next()
}

fn is_valid_dns_reply(reply: &[u8], query: &[u8]) -> bool {
    reply.len() >= DNS_HEADER_LEN
        && query.len() >= DNS_HEADER_LEN
        && reply[0..2] == query[0..2]
        && (reply[2] & 0x80) != 0
}

fn parse_doh_url(raw: &str) -> Option<(bool, String, u16, String, String)> {
    let (is_https, rest) = if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case("https://") {
        (true, &raw[8..])
    } else if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("http://") {
        (false, &raw[7..])
    } else {
        return None;
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = parse_host_and_port(authority, default_port)?;
    Some((
        is_https,
        host,
        port,
        authority.to_string(),
        path.to_string(),
    ))
}

fn parse_host_and_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        host.parse::<Ipv6Addr>().ok()?;
        let trailing = &after_open[close + 1..];
        let port = if trailing.is_empty() {
            default_port
        } else {
            let port_str = trailing.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            port
        };
        return Some((host.to_string(), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return None;
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            Some((host.to_string(), port))
        }
        None if !authority.is_empty() => Some((authority.to_string(), default_port)),
        _ => None,
    }
}
