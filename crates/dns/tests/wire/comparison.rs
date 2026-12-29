//! Same in-process datagram upstream, policy and fresh egress generation.
//! Run each ignored case separately under /usr/bin/time -l (macOS) for CPU/RSS.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use zero_dns::DnsSystem;
use zero_runtime::configuration::DnsConfigPreparation;

const REAL: [IpAddress; 2] = [IpAddress::V4([192, 0, 2, 54]), IpAddress::V6([0x20; 16])];

#[derive(Debug, Default)]
struct Upstream {
    calls: AtomicUsize,
    gate: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    entered: tokio::sync::Notify,
}

impl zero_dns::DnsOutboundConnector for Upstream {
    fn connect(&self, _: String, _: SocketAddr) -> zero_dns::DnsOutboundConnectFuture {
        panic!("unexpected TCP fallback")
    }

    fn exchange_datagram(
        &self,
        outbound: String,
        endpoint: SocketAddr,
        packet: Vec<u8>,
    ) -> zero_dns::DnsOutboundDatagramFuture {
        assert_eq!(outbound, "fixed");
        assert_eq!(endpoint, "192.0.2.53:53".parse().unwrap());
        self.calls.fetch_add(1, Ordering::Relaxed);
        let gate = self.gate.lock().unwrap().take();
        self.entered.notify_one();
        Box::pin(async move {
            if let Some(gate) = gate {
                gate.await.unwrap();
            }
            Ok(zero_dns::udp::build_dns_response(&packet, &REAL))
        })
    }
}

fn fixture(fake: bool, path: Option<std::path::PathBuf>) -> (DnsSystem, Arc<Upstream>) {
    let mut config = config(
        53,
        if fake {
            DnsAnswerConfig::FakeIp {
                cidr: "198.18.0.0/15".into(),
                ipv6_cidr: Some("fd00::/64".into()),
                ttl_seconds: 3600,
                max_entries: Some(4096),
                exclude_domains: vec![],
            }
        } else {
            DnsAnswerConfig::Real
        },
    );
    config.servers.insert(
        "local".into(),
        DnsServerConfig::Udp {
            host: "192.0.2.53".into(),
            port: 53,
            bootstrap: vec![],
            detour: Some("fixed".into()),
        },
    );
    config.cache = Some(DnsCacheConfig {
        max_entries: 8192,
        max_ttl_seconds: Some(60),
    });
    let dns = DnsSystem::build_with_egress_dispatch_and_state(
        Some(&config),
        Some(config.compile_dispatch(&[], None).unwrap()),
        zero_platform_tokio::EgressInterfaceControl::default(),
        path,
    )
    .unwrap();
    let upstream = Arc::new(Upstream::default());
    dns.set_outbound_connector(upstream.clone());
    (dns, upstream)
}

#[tokio::test]
async fn one_hundred_cold_wire_callers_share_one_datagram_and_keep_their_ids() {
    let (dns, upstream) = fixture(false, None);
    let (release, gate) = tokio::sync::oneshot::channel();
    *upstream.gate.lock().unwrap() = Some(gate);
    let requests: Vec<_> = (0..100u16)
        .map(|id| {
            let mut packet = query("cold.test", 1, None);
            packet[..2].copy_from_slice(&id.to_be_bytes());
            packet
        })
        .collect();
    let mut callers = Vec::new();
    for packet in &requests {
        let mut caller = Box::pin(dns.answer_udp_query(packet));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(caller.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        if callers.is_empty() {
            tokio::time::timeout(Duration::from_secs(2), upstream.entered.notified())
                .await
                .unwrap();
        }
        callers.push(caller);
    }
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
    release.send(()).unwrap();
    for (packet, caller) in requests.iter().zip(callers) {
        let reply = caller.await.unwrap();
        assert_eq!(reply[..2], packet[..2]);
        assert_eq!(&reply[6..8], &[0, 1]);
    }
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
    dns.shutdown_queries(tokio::time::Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
}

#[derive(Debug, Default)]
struct Samples {
    elapsed: Vec<Duration>,
    upstream: usize,
}

impl Samples {
    fn report(mut self, label: &str) {
        self.elapsed.sort_unstable();
        let n = self.elapsed.len();
        let seconds = self.elapsed.iter().sum::<Duration>().as_secs_f64();
        println!(
            "{label}: n={n} qps={:.0} p50_ns={} p99_ns={} upstream={}",
            n as f64 / seconds,
            self.elapsed[n / 2].as_nanos(),
            self.elapsed[(99 * n).div_ceil(100) - 1].as_nanos(),
            self.upstream
        );
    }
}

async fn compare(fake: bool, persistent: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (dns, upstream) = fixture(fake, persistent.then(|| dir.path().join("state")));
    let count = || upstream.calls.load(Ordering::Relaxed);
    // Odd stride permutes all 1024 names; rotate the same eight for the hot set.
    for (phase, mask) in [("cold", 1023), ("warm", 1023), ("hot", 7)] {
        let mut local = Samples::default();
        let mut dial = Samples::default();
        for i in 0..1024 {
            let name = format!("host-{}.test", (i * 613 + 17) & mask);
            for (kind, expected) in [(1, REAL[0]), (28, REAL[1])] {
                let packet = query(&name, kind, None);
                let before = count();
                let start = Instant::now();
                let reply = dns.answer_udp_query(&packet).await.unwrap();
                local.elapsed.push(start.elapsed());
                assert_eq!(reply[3] & 15, 0);
                assert_eq!(&reply[6..8], &[0, 1]);
                let between = count();
                local.upstream += between - before;
                let start = Instant::now();
                let real = dns.resolve_real_type(&name, kind).await.unwrap();
                dial.elapsed.push(start.elapsed());
                assert_eq!(real, vec![expected]);
                dial.upstream += count() - between;
            }
        }
        local.report(&format!("{phase}/answer"));
        dial.report(&format!("{phase}/resolve_real_type"));
    }
    dns.shutdown_queries(tokio::time::Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert!(dns.close_standalone_fake_ip_journal().unwrap());
}

#[tokio::test]
#[ignore = "manual release-profile DNS comparison"]
async fn bench_real() {
    compare(false, false).await
}

#[tokio::test]
#[ignore = "manual release-profile DNS comparison"]
async fn bench_fake() {
    compare(true, false).await
}

#[tokio::test]
#[ignore = "manual release-profile DNS comparison"]
async fn bench_persistent() {
    compare(true, true).await
}
