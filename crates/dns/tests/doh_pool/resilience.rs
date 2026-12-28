//! Local TLS/H2 DoH fault-injection reproducers and resilience regressions for #160.
use super::*;
mod suspension;
use crate::{
    native::{NativeDnsProvider, NativeDnsSource},
    test_support::{doh_pool_witness, install_doh_ca},
    DnsCarrierBinding, DnsFailureCategory, DnsSystem, OwnedDnsQueryBudget, OwnedDnsQueryTasks,
};
use std::{
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
        Mutex,
    },
    time::Instant as StdInstant,
};
use tokio::time::Instant;
use zero_core::component::{ComponentId, ComponentInstanceId, NetworkGeneration};
use zero_platform_tokio::{
    contract::{
        component::ResourceDeclaration,
        lifecycle::ResourceLifecycle,
        network::{CarrierContext, UpstreamBinding, UpstreamOpener},
        scope::{HostedScope, TaskJoinWitness, TaskScope},
        BoxFuture, CancellationToken,
    },
    controlled_carrier::{
        loan::{DatagramLoan, StreamLoan},
        CarrierGrants, CarrierOwner, NativeCarrierOpener,
    },
};
use zero_traits::IpAddress;

const MODE_HEALTHY: u8 = 0;
const MODE_STALL_FIRST: u8 = 1;
const MODE_UPSTREAM_SERVFAIL: u8 = 2;
const MODE_ALWAYS_FAIL_CLOSE: u8 = 3;

#[derive(Clone, Copy)]
enum FaultInjection {
    None,
    CloseIdleAfterFirst,
    GoAwayAfterFirst,
    ResetAfterFirst,
    StallFirstConn,
    UpstreamServfail,
    DynamicSwitchable,
}

struct TlsDohServer {
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    accepted: Arc<AtomicUsize>,
    active_connections: Arc<AtomicUsize>,
    conn_requests: Arc<Mutex<Vec<usize>>>,
    seen_domains: Arc<Mutex<Vec<String>>>,
    dynamic_mode: Arc<AtomicU8>,
    drop_before_tls: Arc<AtomicBool>,
    first_drop_delay_ms: Arc<AtomicUsize>,
    pre_tls_delay_ms: Arc<AtomicUsize>,
    close_next_h2_request_once: Arc<AtomicBool>,
    trigger_fault: Arc<Notify>,
    fault_injected: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl TlsDohServer {
    async fn start(injection: FaultInjection, answer_ip: [u8; 4]) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate local TLS cert");
        let certificate = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("server TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key.into())
        .expect("server TLS cert");
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local TLS/H2 DoH server");
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let conn_requests = Arc::new(Mutex::new(Vec::<usize>::new()));
        let seen_domains = Arc::new(Mutex::new(Vec::<String>::new()));
        let dynamic_mode = Arc::new(AtomicU8::new(match injection {
            FaultInjection::UpstreamServfail => MODE_UPSTREAM_SERVFAIL,
            FaultInjection::StallFirstConn => MODE_STALL_FIRST,
            _ => MODE_HEALTHY,
        }));
        let drop_before_tls = Arc::new(AtomicBool::new(false));
        let first_drop_delay_ms = Arc::new(AtomicUsize::new(0));
        let pre_tls_delay_ms = Arc::new(AtomicUsize::new(0));
        let close_next_h2_request_once = Arc::new(AtomicBool::new(false));
        let trigger_fault = Arc::new(Notify::new());
        let fault_injected = Arc::new(Notify::new());

        let accepted_c = accepted.clone();
        let active_c = active_connections.clone();
        let conn_requests_c = conn_requests.clone();
        let seen_domains_c = seen_domains.clone();
        let dynamic_mode_c = dynamic_mode.clone();
        let drop_before_tls_c = drop_before_tls.clone();
        let first_drop_delay_ms_c = first_drop_delay_ms.clone();
        let pre_tls_delay_ms_c = pre_tls_delay_ms.clone();
        let close_next_h2_request_once_c = close_next_h2_request_once.clone();
        let trigger_fault_c = trigger_fault.clone();
        let fault_injected_c = fault_injected.clone();

        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    next = listener.accept() => {
                        let Ok((tcp, _)) = next else { break };
                        let conn_idx = accepted_c.fetch_add(1, Ordering::AcqRel);
                        {
                            let mut counts = conn_requests_c.lock().unwrap();
                            if counts.len() <= conn_idx {
                                counts.resize(conn_idx + 1, 0);
                            }
                        }
                        let acceptor = acceptor.clone();
                        let active = active_c.clone();
                        let conn_requests = conn_requests_c.clone();
                        let seen_domains = seen_domains_c.clone();
                        let dynamic_mode = dynamic_mode_c.clone();
                        let drop_before_tls = drop_before_tls_c.clone();
                        let first_drop_delay_ms = first_drop_delay_ms_c.clone();
                        let pre_tls_delay_ms = pre_tls_delay_ms_c.clone();
                        let close_next_h2_request_once = close_next_h2_request_once_c.clone();
                        let trigger_fault = trigger_fault_c.clone();
                        let fault_injected = fault_injected_c.clone();
                        tasks.spawn(async move {
                            struct ActiveGuard(Arc<AtomicUsize>);
                            impl Drop for ActiveGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            active.fetch_add(1, Ordering::AcqRel);
                            let _guard = ActiveGuard(active);

                            let pre_delay = pre_tls_delay_ms.swap(0, Ordering::AcqRel);
                            if pre_delay > 0 {
                                tokio::time::sleep(Duration::from_millis(pre_delay as u64)).await;
                            }
                            if drop_before_tls.load(Ordering::Acquire) {
                                let delay = first_drop_delay_ms.swap(0, Ordering::AcqRel);
                                if delay > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay as u64)).await;
                                }
                                drop(tcp);
                                return;
                            }

                            if matches!(injection, FaultInjection::ResetAfterFirst) && conn_idx == 0 {
                                #[allow(deprecated)]
                                let _ = tcp.set_linger(Some(Duration::ZERO));
                            }
                            let Ok(tls) = acceptor.accept(tcp).await else { return };
                            let mut builder = h2::server::Builder::new();
                            builder.max_concurrent_streams(128);
                            let Ok(mut connection) = builder.handshake(tls).await else { return };

                            loop {
                                let next_req = if conn_idx == 0
                                    && matches!(
                                        injection,
                                        FaultInjection::CloseIdleAfterFirst
                                            | FaultInjection::GoAwayAfterFirst
                                            | FaultInjection::ResetAfterFirst
                                    )
                                {
                                    tokio::select! {
                                        biased;
                                        _ = trigger_fault.notified() => {
                                            match injection {
                                                FaultInjection::CloseIdleAfterFirst => {
                                                    fault_injected.notify_waiters();
                                                    break;
                                                }
                                                FaultInjection::GoAwayAfterFirst => {
                                                    connection.graceful_shutdown();
                                                    fault_injected.notify_waiters();
                                                    let _ = tokio::time::timeout(
                                                        Duration::from_millis(250),
                                                        async {
                                                            while connection.accept().await.is_some() {}
                                                        },
                                                    )
                                                    .await;
                                                    break;
                                                }
                                                FaultInjection::ResetAfterFirst => {
                                                    fault_injected.notify_waiters();
                                                    drop(connection);
                                                    return;
                                                }
                                                _ => break,
                                            }
                                        }
                                        next_req = connection.accept() => next_req,
                                    }
                                } else {
                                    connection.accept().await
                                };
                                let Some(next_req) = next_req else { break };
                                let Ok((request, mut respond)) = next_req else { break };
                                {
                                    let mut counts = conn_requests.lock().unwrap();
                                    counts[conn_idx] += 1;
                                }
                                if close_next_h2_request_once.swap(false, Ordering::AcqRel) {
                                    break;
                                }
                                let mode = dynamic_mode.load(Ordering::Acquire);
                                if mode == MODE_ALWAYS_FAIL_CLOSE {
                                    break;
                                }
                                let dynamic_mode = dynamic_mode.clone();
                                let seen_domains = seen_domains.clone();
                                let fault_injected = fault_injected.clone();
                                let stall_this = (matches!(injection, FaultInjection::StallFirstConn)
                                    || mode == MODE_STALL_FIRST)
                                    && conn_idx == 0;
                                tokio::spawn(async move {
                                    if stall_this {
                                        fault_injected.notify_waiters();
                                        std::future::pending::<()>().await;
                                    }
                                    let mut body = request.into_body();
                                    let mut query = Vec::new();
                                    while let Some(chunk) = body.data().await {
                                        let Ok(chunk) = chunk else { return };
                                        query.extend_from_slice(&chunk);
                                        let _ = body.flow_control().release_capacity(chunk.len());
                                    }
                                    if let Ok(q) = crate::message::parse_question(&query) {
                                        seen_domains.lock().unwrap().push(q.domain);
                                    }
                                    let cur_mode = dynamic_mode.load(Ordering::Acquire);
                                    let wire_resp =
                                        if matches!(injection, FaultInjection::UpstreamServfail)
                                            || cur_mode == MODE_UPSTREAM_SERVFAIL
                                        {
                                            crate::message::build_error_response(
                                                &query,
                                                crate::message::RCODE_SERVFAIL,
                                                false,
                                            )
                                        } else {
                                            crate::message::build_address_response(
                                                &query,
                                                &[IpAddress::V4(answer_ip)],
                                                30,
                                            )
                                        };
                                    let headers = http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/dns-message")
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(headers, false) {
                                        let _ = send.send_data(Bytes::from(wire_resp), true);
                                    }
                                });
                            }
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });

        Self {
            addr,
            certificate,
            accepted,
            active_connections,
            conn_requests,
            seen_domains,
            dynamic_mode,
            drop_before_tls,
            first_drop_delay_ms,
            pre_tls_delay_ms,
            close_next_h2_request_once,
            trigger_fault,
            fault_injected,
            task,
        }
    }

    fn tls_resolver(&self, egress: EgressInterfaceControl) -> Arc<DohDnsResolver> {
        let mut resolver = DohDnsResolver::new(
            "localhost".into(),
            self.addr.port(),
            "/dns-query".into(),
            vec![self.addr.ip()],
            Some("localhost".into()),
            egress,
        )
        .unwrap();
        resolver.install_test_ca(self.certificate.clone()).unwrap();
        Arc::new(resolver)
    }

    fn server_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "doh",
            "host": "localhost",
            "port": self.addr.port(),
            "path": "/dns-query",
            "bootstrap": [self.addr.ip().to_string()],
            "server_name": "localhost"
        })
    }

    fn conn_request_count(&self, idx: usize) -> usize {
        self.conn_requests
            .lock()
            .unwrap()
            .get(idx)
            .copied()
            .unwrap_or(0)
    }

    fn set_dynamic_mode(&self, mode: u8) {
        self.dynamic_mode.store(mode, Ordering::Release);
    }

    async fn wait_active_connections(&self, target: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while self.active_connections.load(Ordering::Acquire) != target {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("expected server active connections to settle");
    }
}

impl Drop for TlsDohServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct LocalNativeProvider {
    tasks: OwnedDnsQueryTasks,
    egress: EgressInterfaceControl,
    grants: CarrierGrants,
    close_confirmed: Arc<AtomicBool>,
    close_delay: Arc<Mutex<Option<Duration>>>,
    stream_opens: Arc<AtomicUsize>,
}

impl NativeDnsProvider for LocalNativeProvider {
    fn tasks(&self) -> OwnedDnsQueryTasks {
        self.tasks.clone()
    }

    fn query_native_retirement_complete(&self, _caller: &TaskJoinWitness) -> bool {
        self.close_confirmed.load(Ordering::Acquire)
    }

    fn finish_query(&self, _caller: TaskJoinWitness) -> BoxFuture<'_, io::Result<()>> {
        let delay = *self.close_delay.lock().unwrap();
        let confirmed = self.close_confirmed.clone();
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            if confirmed.load(Ordering::Acquire) {
                Ok(())
            } else {
                // Leave native_complete() false while keeping the task itself non-faulted
                // so tests can inspect strict quota hold before native retirement is confirmed.
                Err(crate::retirement_observation::deadline(
                    tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
                        .await
                        .unwrap_err(),
                    "native close unconfirmed",
                ))
            }
        })
    }

    fn close_stream_originals(
        &self,
        _caller: TaskJoinWitness,
        end: Instant,
    ) -> BoxFuture<'_, io::Result<()>> {
        let delay = *self.close_delay.lock().unwrap();
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::timeout_at(end, tokio::time::sleep(delay))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "native close timed out")
                    })?;
            }
            Ok(())
        })
    }

    fn stream(
        &self,
        peer: SocketAddr,
        _caller: TaskJoinWitness,
        cancel: CancellationToken,
        end: Instant,
    ) -> BoxFuture<'_, io::Result<StreamLoan>> {
        let grants = self.grants.clone();
        let egress = self.egress.clone();
        let opens = self.stream_opens.clone();
        Box::pin(async move {
            let mut grant = grants.reserve().map_err(io::Error::other)?;
            let view = grant.claim_transferred_view().map_err(io::Error::other)?;
            let binding = UpstreamBinding {
                prefix: vec![],
                dial: Default::default(),
                network_generation: NetworkGeneration(egress.generation()),
            };
            let opener = NativeCarrierOpener::new(
                grant.instance(),
                binding.clone(),
                peer,
                Arc::new(egress),
                None,
            )
            .map_err(io::Error::other)?;
            let dest = zero_core::request::Destination::new(
                match peer.ip() {
                    std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
                    std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
                },
                peer.port(),
            );
            let carrier = opener
                .prepare_controlled_stream(
                    &binding,
                    dest,
                    CarrierContext {
                        session: None,
                        deadline: Some(end),
                        cancel,
                    },
                    grant,
                )
                .map_err(io::Error::other)?
                .open(end)
                .await
                .map_err(io::Error::other)?;
            opens.fetch_add(1, Ordering::AcqRel);
            carrier
                .into_parts()
                .0
                .into_stream_loan(view)
                .map_err(io::Error::other)
        })
    }

    fn datagram(
        &self,
        _: SocketAddr,
        _: TaskJoinWitness,
        _: CancellationToken,
        _: Instant,
    ) -> BoxFuture<'_, io::Result<DatagramLoan>> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::Unsupported, "doh test only")) })
    }
}

struct NativeHarness {
    provider: Arc<LocalNativeProvider>,
    _source: Arc<NativeDnsSource>,
    _budget: OwnedDnsQueryBudget,
    owner: CarrierOwner,
    scope_pump: tokio::task::JoinHandle<HostedScope>,
    pump_stop: CancellationToken,
}

impl NativeHarness {
    async fn start(
        peer: SocketAddr,
        query_limit: usize,
        driver_limit: usize,
        carrier_limit: usize,
        egress: EgressInterfaceControl,
    ) -> Self {
        let total = query_limit + driver_limit + 2;
        let mut scope = TaskScope::suspended_hosted(
            tokio::runtime::Handle::current(),
            Some(NonZeroUsize::new(total).unwrap()),
        );
        scope.enable_registration().unwrap();
        let budget = OwnedDnsQueryBudget::with_limits(
            NonZeroUsize::new(query_limit).unwrap(),
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(driver_limit).unwrap(),
        );
        let tasks = OwnedDnsQueryTasks::new_critical_with_budget(
            &scope.registrar(),
            NonZeroUsize::new(query_limit.max(driver_limit)).unwrap(),
            budget.clone(),
        );
        let root_cancel = Arc::new(CancellationToken::new());
        let mut owner = CarrierOwner::new(
            ComponentInstanceId {
                component: ComponentId(1),
                generation: zero_core::component::ResourceGeneration(1),
            },
            NonZeroUsize::new(carrier_limit).unwrap(),
            &root_cancel,
        );
        let dest = zero_core::request::Destination::new(
            match peer.ip() {
                std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
                std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
            },
            peer.port(),
        );
        let _binding = owner
            .registration()
            .bind_declared(
                &ResourceDeclaration::ControlledCarrierPool {
                    endpoint: dest,
                    dial: Default::default(),
                    datagram: false,
                    max_sockets: NonZeroUsize::new(carrier_limit).unwrap(),
                },
                &scope.registrar(),
                &root_cancel,
            )
            .unwrap();
        owner
            .start(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        let provider = Arc::new(LocalNativeProvider {
            tasks,
            egress: egress.clone(),
            grants: owner.grants(),
            close_confirmed: Arc::new(AtomicBool::new(true)),
            close_delay: Arc::new(Mutex::new(None)),
            stream_opens: Arc::new(AtomicUsize::new(0)),
        });
        let source = Arc::new(NativeDnsSource::default());
        let dyn_provider: Arc<dyn NativeDnsProvider> = provider.clone();
        source.install(&dyn_provider).unwrap();
        let pump_stop = CancellationToken::new();
        let stop_c = pump_stop.clone();
        let scope_pump = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_c.cancelled() => break,
                    receipt = scope.next_receipt() => {
                        let Some(receipt) = receipt else { break };
                        let _ = scope.acknowledge(&receipt);
                    }
                }
            }
            scope
        });
        Self {
            provider,
            _source: source,
            _budget: budget,
            owner,
            scope_pump,
            pump_stop,
        }
    }

    async fn shutdown(mut self, resolver: &DohDnsResolver) {
        let end = Instant::now() + Duration::from_secs(3);
        let _ = resolver.owner.shutdown(end).await;
        let _ = self.provider.tasks.close(end).await;
        self.pump_stop.cancel();
        let mut scope = self.scope_pump.await.unwrap();
        scope.begin_shutdown();
        while let Some(receipt) = scope.next_receipt().await {
            let _ = scope.acknowledge(&receipt);
        }
        let _ = self.owner.shutdown(end).await;
    }
}

fn nearest_rank_p99(sorted_latencies: &[u128]) -> u128 {
    if sorted_latencies.is_empty() {
        return 0;
    }
    let rank = (99 * sorted_latencies.len()).div_ceil(100);
    sorted_latencies[rank.saturating_sub(1)]
}

#[cfg(unix)]
fn process_open_fd_or_handle_count() -> Option<usize> {
    for path in ["/dev/fd", "/proc/self/fd"] {
        if let Ok(entries) = std::fs::read_dir(path) {
            return Some(entries.count());
        }
    }
    None
}

#[cfg(windows)]
fn process_open_fd_or_handle_count() -> Option<usize> {
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetProcessHandleCount(
            h_process: *mut core::ffi::c_void,
            pdw_handle_count: *mut u32,
        ) -> i32;
    }
    let mut count = 0u32;
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the current process,
    // and `count` is a valid aligned out-pointer.
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) };
    (ok != 0).then_some(count as usize)
}

#[cfg(not(any(unix, windows)))]
fn process_open_fd_or_handle_count() -> Option<usize> {
    None
}

#[derive(Debug)]
struct LoadSummary {
    scenario: &'static str,
    total: usize,
    succeeded: usize,
    failed: usize,
    custody_lost: usize,
    rebuilds: usize,
    old_conn_requests: usize,
    p99_ms: u128,
    residual_leases: usize,
    residual_drivers: usize,
    active_connections: usize,
    fd_before: Option<usize>,
    fd_after: Option<usize>,
}

async fn run_native_100_concurrent(
    scenario: &'static str,
    injection: FaultInjection,
    inject_during_burst: bool,
) -> LoadSummary {
    let fd_before = process_open_fd_or_handle_count();
    let server = TlsDohServer::start(injection, [203, 0, 113, 88]).await;
    let egress = EgressInterfaceControl::default();
    let harness = NativeHarness::start(server.addr, 128, 4, 8, egress.clone()).await;
    let resolver = server.tls_resolver(egress.clone());

    let warm_q = crate::message::build_query("warm.doh160.test", crate::message::TYPE_A).unwrap();
    let warm_end = Instant::now() + Duration::from_secs(3);
    let (warm_res, _) = resolver
        .exchange_native(harness.provider.clone(), None, &warm_q, warm_end)
        .await
        .into_parts();
    warm_res.expect("warmup query must succeed");
    assert_eq!(server.accepted.load(Ordering::Acquire), 1);

    if !matches!(injection, FaultInjection::None) && !inject_during_burst {
        let injected = server.fault_injected.notified();
        tokio::pin!(injected);
        injected.as_mut().enable();
        server.trigger_fault.notify_one();
        tokio::time::timeout(Duration::from_secs(2), injected)
            .await
            .expect("fault should be injected after warmup");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(100));
    let mut handles = Vec::with_capacity(100);
    for i in 0..100usize {
        let resolver = resolver.clone();
        let provider = harness.provider.clone();
        let barrier = barrier.clone();
        let trigger = (i == 0 && inject_during_burst && !matches!(injection, FaultInjection::None))
            .then(|| server.trigger_fault.clone());
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            if let Some(trigger) = trigger {
                trigger.notify_one();
            }
            let started = StdInstant::now();
            let q =
                crate::message::build_query(&format!("q{i}.doh160.test"), crate::message::TYPE_A)
                    .unwrap();
            let end = Instant::now() + Duration::from_secs(4);
            let (res, _) = resolver
                .exchange_native(provider, None, &q, end)
                .await
                .into_parts();
            (res, started.elapsed().as_millis())
        }));
    }

    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut custody_lost = 0usize;
    let mut latencies = Vec::with_capacity(100);
    for h in handles {
        let (res, ms) = h.await.unwrap();
        latencies.push(ms);
        match res {
            Ok(_) => succeeded += 1,
            Err(err) => {
                failed += 1;
                if err
                    .to_string()
                    .contains("DoH actual driver/native custody is no longer retained")
                {
                    custody_lost += 1;
                }
            }
        }
    }
    latencies.sort_unstable();
    let p99_ms = nearest_rank_p99(&latencies);
    let total_conns = server.accepted.load(Ordering::Acquire);
    let old_conn_requests = server.conn_request_count(0);
    harness.shutdown(&resolver).await;
    server.wait_active_connections(0).await;
    let active_connections = server.active_connections.load(Ordering::Acquire);
    let witness = resolver.owner.test_witness();
    drop(resolver);
    drop(server);
    let fd_after = process_open_fd_or_handle_count();
    LoadSummary {
        scenario,
        total: 100,
        succeeded,
        failed,
        custody_lost,
        rebuilds: total_conns.saturating_sub(1),
        old_conn_requests,
        p99_ms,
        residual_leases: witness.active_leases,
        residual_drivers: witness.registered_driver_tasks,
        active_connections,
        fd_before,
        fd_after,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_100_queries_recover_from_idle_goaway_rst_and_custody_contention_without_rebuild_storm(
) {
    for (name, injection, mid_burst, expected_rebuilds) in [
        ("native_healthy_mt_100", FaultInjection::None, false, 0usize),
        (
            "native_idle_disconnect_100",
            FaultInjection::CloseIdleAfterFirst,
            false,
            1,
        ),
        (
            "native_goaway_100",
            FaultInjection::GoAwayAfterFirst,
            false,
            1,
        ),
        (
            "native_goaway_mid_burst_100",
            FaultInjection::GoAwayAfterFirst,
            true,
            1,
        ),
        (
            "native_tcp_rst_100",
            FaultInjection::ResetAfterFirst,
            false,
            1,
        ),
        (
            "native_tcp_rst_mid_burst_100",
            FaultInjection::ResetAfterFirst,
            true,
            1,
        ),
    ] {
        let summary = run_native_100_concurrent(name, injection, mid_burst).await;
        let fd_delta = summary
            .fd_before
            .zip(summary.fd_after)
            .map(|(b, a)| a as isize - b as isize);
        let bench_sample = serde_json::json!({
            "schema": "zero.perf.doh_resilience.v1",
            "issue": "#160",
            "benchmark_ref": "#155",
            "scenario": summary.scenario,
            "total_queries": summary.total,
            "succeeded": summary.succeeded,
            "failed": summary.failed,
            "success_rate": (summary.succeeded as f64) / (summary.total as f64),
            "failure_amplification": summary.failed,
            "p99_ms_nearest_rank": summary.p99_ms,
            "rebuilds": summary.rebuilds,
            "conn0_reqs": summary.old_conn_requests,
            "custody_lost": summary.custody_lost,
            "residual_leases": summary.residual_leases,
            "residual_drivers": summary.residual_drivers,
            "residual_active_connections": summary.active_connections,
            "process_fd_or_handle_before": summary.fd_before,
            "process_fd_or_handle_after": summary.fd_after,
            "process_fd_or_handle_delta": fd_delta,
        });
        eprintln!("[DOH160_BENCH_JSON] {bench_sample}");
        assert_eq!(summary.succeeded, 100, "{summary:?}");
        assert_eq!(summary.failed, 0, "{summary:?}");
        assert_eq!(summary.custody_lost, 0, "{summary:?}");
        assert_eq!(summary.rebuilds, expected_rebuilds, "{summary:?}");
        if !matches!(injection, FaultInjection::None) && !mid_burst {
            assert_eq!(
                summary.old_conn_requests, 1,
                "invalidated connection 0 must not receive new queries: {summary:?}"
            );
        }
        assert_eq!(summary.residual_leases, 0, "{summary:?}");
        assert_eq!(summary.residual_drivers, 0, "{summary:?}");
        assert_eq!(summary.active_connections, 0, "{summary:?}");
    }

    // Standalone TLS/H2 GOAWAY & RST with 100 concurrent queries.
    for injection in [
        FaultInjection::GoAwayAfterFirst,
        FaultInjection::ResetAfterFirst,
    ] {
        let server = TlsDohServer::start(injection, [198, 51, 100, 53]).await;
        let resolver = server.tls_resolver(EgressInterfaceControl::default());
        let warm_q =
            crate::message::build_query("warm-standalone.doh160.test", crate::message::TYPE_A)
                .unwrap();
        resolver.exchange(&warm_q, None, None).await.unwrap();
        assert_eq!(server.accepted.load(Ordering::Acquire), 1);

        let injected = server.fault_injected.notified();
        tokio::pin!(injected);
        injected.as_mut().enable();
        server.trigger_fault.notify_one();
        tokio::time::timeout(Duration::from_secs(2), injected)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;

        let barrier = Arc::new(tokio::sync::Barrier::new(100));
        let mut handles = Vec::with_capacity(100);
        for i in 0..100usize {
            let resolver = resolver.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let q = crate::message::build_query(
                    &format!("standalone-{i}.doh160.test"),
                    crate::message::TYPE_A,
                )
                .unwrap();
                resolver.exchange(&q, None, None).await
            }));
        }
        for h in handles {
            h.await.unwrap().expect("standalone query must recover");
        }
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            2,
            "standalone rebuild must be coalesced to exactly 1 new connection"
        );
        assert_eq!(server.conn_request_count(0), 1);
        resolver
            .owner
            .shutdown(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        assert!(resolver.owner.drained());
        server.wait_active_connections(0).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_response_generation_switch_and_driver_exit_recover_cleanly() {
    // 1. Slow/stalled first connection times out, is evicted, and next round succeeds on conn 1.
    let slow_server = TlsDohServer::start(FaultInjection::StallFirstConn, [203, 0, 113, 91]).await;
    let egress = EgressInterfaceControl::default();
    let harness = NativeHarness::start(slow_server.addr, 16, 4, 8, egress.clone()).await;
    let resolver = slow_server.tls_resolver(egress.clone());

    let q1 = crate::message::build_query("stalled.doh160.test", crate::message::TYPE_A).unwrap();
    let (res, _) = resolver
        .exchange_native(
            harness.provider.clone(),
            None,
            &q1,
            Instant::now() + Duration::from_millis(120),
        )
        .await
        .into_parts();
    assert_eq!(res.unwrap_err().kind(), io::ErrorKind::TimedOut);

    let q2 = crate::message::build_query("recovered.doh160.test", crate::message::TYPE_A).unwrap();
    let (res, _) = resolver
        .exchange_native(
            harness.provider.clone(),
            None,
            &q2,
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .into_parts();
    res.expect("subsequent query after stalled timeout must rebuild and succeed");
    assert_eq!(slow_server.accepted.load(Ordering::Acquire), 2);

    // 2. Network generation switch retires old connection and serves 100 concurrent queries on new generation with 1 rebuild.
    egress.invalidate_network();
    let barrier = Arc::new(tokio::sync::Barrier::new(100));
    let mut handles = Vec::with_capacity(100);
    for i in 0..100usize {
        let resolver = resolver.clone();
        let provider = harness.provider.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let q = crate::message::build_query(
                &format!("gen-switch-{i}.doh160.test"),
                crate::message::TYPE_A,
            )
            .unwrap();
            let (res, _) = resolver
                .exchange_native(provider, None, &q, Instant::now() + Duration::from_secs(3))
                .await
                .into_parts();
            res
        }));
    }
    for h in handles {
        h.await.unwrap().expect("new generation query must succeed");
    }
    assert_eq!(
        slow_server.accepted.load(Ordering::Acquire),
        3,
        "generation switch must trigger exactly 1 coalesced rebuild"
    );

    // 3. Explicit driver panic is observed cleanly without hanging.
    let witness = resolver.owner.panic_original_driver().unwrap();
    tokio::time::timeout(Duration::from_secs(2), witness.wait())
        .await
        .unwrap();
    assert!(witness.try_joined().unwrap().result().is_err());
    assert!(resolver.owner.ensure_open().is_err());

    harness.shutdown(&resolver).await;
    slow_server.wait_active_connections(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_node_direct_default_isolate_faulty_upstream_and_auto_recover_without_restart() {
    let default_srv =
        TlsDohServer::start(FaultInjection::DynamicSwitchable, [198, 51, 100, 10]).await;
    let direct_srv = TlsDohServer::start(FaultInjection::None, [198, 51, 100, 20]).await;
    let node_srv = TlsDohServer::start(FaultInjection::None, [198, 51, 100, 30]).await;

    let config: zero_config::DnsConfig = serde_json::from_value(serde_json::json!({
        "servers": {
            "default_doh": default_srv.server_json(),
            "direct_doh": direct_srv.server_json(),
            "node_doh": node_srv.server_json()
        },
        "default_server": "default_doh",
        "policy": {
            "address_family": "ipv4_only",
            "direct_server": "direct_doh",
            "node_server": "node_doh",
            "timeout_ms": 1500
        }
    }))
    .unwrap();

    let dns = Arc::new(DnsSystem::build(Some(&config)).unwrap());
    install_doh_ca(&dns, "default_doh", default_srv.certificate.clone()).unwrap();
    install_doh_ca(&dns, "direct_doh", direct_srv.certificate.clone()).unwrap();
    install_doh_ca(&dns, "node_doh", node_srv.certificate.clone()).unwrap();

    // Warm all 3 roles.
    assert_eq!(
        dns.resolve_real("warm-default.role.test").await.unwrap(),
        vec![IpAddress::V4([198, 51, 100, 10])]
    );
    assert_eq!(
        dns.resolve_direct("warm-direct.role.test").await.unwrap(),
        vec![IpAddress::V4([198, 51, 100, 20])]
    );
    assert_eq!(
        dns.resolve_node("warm-node.role.test").await.unwrap(),
        vec![IpAddress::V4([198, 51, 100, 30])]
    );

    // Inject hard upstream failure ONLY on default_doh.
    default_srv.set_dynamic_mode(MODE_ALWAYS_FAIL_CLOSE);

    let mut handles = Vec::new();
    for i in 0..20usize {
        let dns = dns.clone();
        handles.push(tokio::spawn(async move {
            let def = dns
                .resolve_real(&format!("fault-default-{i}.role.test"))
                .await;
            let dir = dns
                .resolve_direct(&format!("healthy-direct-{i}.role.test"))
                .await;
            let nod = dns
                .resolve_node(&format!("healthy-node-{i}.role.test"))
                .await;
            (def, dir, nod)
        }));
    }
    for h in handles {
        let (def, dir, nod) = h.await.unwrap();
        assert!(def.is_err(), "faulty default upstream should fail");
        assert_eq!(
            dir.expect("healthy direct pool must not be degraded"),
            vec![IpAddress::V4([198, 51, 100, 20])]
        );
        assert_eq!(
            nod.expect("healthy node pool must not be degraded"),
            vec![IpAddress::V4([198, 51, 100, 30])]
        );
    }

    // Policy isolation: default_doh queries must NEVER leak to direct_doh or node_doh.
    for leaked in direct_srv.seen_domains.lock().unwrap().iter() {
        assert!(
            !leaked.contains("fault-default"),
            "default query leaked to direct_doh: {leaked}"
        );
    }
    for leaked in node_srv.seen_domains.lock().unwrap().iter() {
        assert!(
            !leaked.contains("fault-default"),
            "default query leaked to node_doh: {leaked}"
        );
    }

    // Recover default_doh WITHOUT restarting DnsSystem.
    default_srv.set_dynamic_mode(MODE_HEALTHY);
    for i in 0..20usize {
        let ips = dns
            .resolve_real(&format!("recovered-default-{i}.role.test"))
            .await
            .expect("next round after upstream recovery must succeed without restart");
        assert_eq!(ips, vec![IpAddress::V4([198, 51, 100, 10])]);
    }

    let end = Instant::now() + Duration::from_secs(2);
    dns.shutdown_queries(end).await.unwrap();
    dns.shutdown_doh_pools(end).await.unwrap();
    for tag in ["default_doh", "direct_doh", "node_doh"] {
        let w = doh_pool_witness(&dns, tag).unwrap();
        assert_eq!(w.active_leases, 0);
        assert_eq!(w.registered_driver_tasks, 0);
    }
}

#[tokio::test]
async fn small_budget_saturates_queries_and_drivers_independently_and_holds_quota_until_native_close_and_host_ack(
) {
    let server = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 77]).await;
    let egress = EgressInterfaceControl::default();
    let mut scope = TaskScope::suspended_hosted(
        tokio::runtime::Handle::current(),
        Some(NonZeroUsize::new(8).unwrap()),
    );
    scope.enable_registration().unwrap();

    use zero_platform_tokio::resource_metrics::{Kind, Registry};
    let registry = Registry::default();
    let instance = |id| ComponentInstanceId {
        component: ComponentId(id),
        generation: zero_core::component::ResourceGeneration(1),
    };
    let samples = || registry.snapshot(32).unwrap().0;
    let shared = |kind| samples().into_iter().find(|row| row.kind == kind).unwrap();
    // Small independent budgets: 1 query task, 1 blocking job, 1 DoH driver.
    let budget = OwnedDnsQueryBudget::with_limits(
        NonZeroUsize::new(1).unwrap(),
        NonZeroUsize::new(1).unwrap(),
        NonZeroUsize::new(1).unwrap(),
    );
    let tasks = OwnedDnsQueryTasks::new_observed_critical_with_budget(
        &scope.registrar(),
        NonZeroUsize::new(2).unwrap(),
        budget.clone(),
        registry.recorder(),
        instance(2),
    );
    let mut sibling_scope = TaskScope::suspended_hosted(
        tokio::runtime::Handle::current(),
        Some(NonZeroUsize::new(4).unwrap()),
    );
    sibling_scope.enable_registration().unwrap();
    let sibling_tasks = OwnedDnsQueryTasks::new_observed_critical_with_budget(
        &sibling_scope.registrar(),
        NonZeroUsize::new(2).unwrap(),
        budget.clone(),
        registry.recorder(),
        instance(4),
    );
    let root_cancel = Arc::new(CancellationToken::new());
    let mut owner = CarrierOwner::new(
        ComponentInstanceId {
            component: ComponentId(2),
            generation: zero_core::component::ResourceGeneration(1),
        },
        NonZeroUsize::new(4).unwrap(),
        &root_cancel,
    );
    let dest = zero_core::request::Destination::new(
        match server.addr.ip() {
            std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
            std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
        },
        server.addr.port(),
    );
    let _binding = owner
        .registration()
        .bind_declared(
            &ResourceDeclaration::ControlledCarrierPool {
                endpoint: dest.clone(),
                dial: Default::default(),
                datagram: false,
                max_sockets: NonZeroUsize::new(4).unwrap(),
            },
            &scope.registrar(),
            &root_cancel,
        )
        .unwrap();
    owner
        .start(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();

    let close_confirmed = Arc::new(AtomicBool::new(false));
    let provider = Arc::new(LocalNativeProvider {
        tasks: tasks.clone(),
        egress: egress.clone(),
        grants: owner.grants(),
        close_confirmed: close_confirmed.clone(),
        close_delay: Arc::new(Mutex::new(None)),
        stream_opens: Arc::new(AtomicUsize::new(0)),
    });
    let source = Arc::new(NativeDnsSource::default());
    let dyn_provider: Arc<dyn NativeDnsProvider> = provider.clone();
    source.install(&dyn_provider).unwrap();

    // Part A: Saturate query quota (limit=1) while driver quota remains free (limit=1).
    let q_cancel = CancellationToken::new();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    tasks
        .spawn(
            async move {
                let _ = started_tx.send(());
                std::future::pending::<()>().await;
            },
            q_cancel.clone(),
        )
        .unwrap();
    started_rx.await.unwrap();
    assert_eq!(budget.available_query_permits(), 0);
    assert_eq!(
        budget.available_driver_permits(),
        1,
        "query saturation must not consume independent DoH driver quota"
    );
    let err = tasks.spawn(async {}, CancellationToken::new()).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(
        err.to_string()
            .contains("shared native DNS query task capacity exhausted"),
        "{err}"
    );

    assert_eq!(shared(Kind::DnsQuery).rejections, [1, 0, 0, 0]);
    assert!(samples()
        .iter()
        .filter(|r| r.kind != Kind::DnsQuery)
        .all(|r| r.rejections == [0; 4]));

    // Cancel query 1 -> task finishes and Host receives receipt, but BEFORE ACK quota stays held.
    q_cancel.cancel();
    let receipt = tokio::time::timeout(Duration::from_secs(2), scope.next_receipt())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        budget.available_query_permits(),
        0,
        "quota must not return before Host ACK"
    );

    // Host ACKs receipt while native close is STILL unconfirmed (`close_confirmed == false`).
    scope.acknowledge(&receipt).unwrap();
    assert_eq!(
        budget.available_query_permits(),
        0,
        "quota must NOT be reused early while native close is unconfirmed"
    );
    assert_eq!(
        sibling_tasks
            .spawn(async {}, CancellationToken::new())
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock,
        "sibling scope sharing the same budget must not reuse quota before native close is confirmed"
    );

    let held = shared(Kind::DnsQuery);
    assert_eq!(
        (held.rejections, held.current, held.last_rejected_by),
        ([2, 0, 0, 0], 1, Some(instance(4)))
    );

    // Once native close is confirmed, quota is reclaimed immediately and sibling can spawn.
    close_confirmed.store(true, Ordering::Release);
    assert_eq!(budget.available_query_permits(), 1);
    sibling_tasks
        .spawn(async {}, CancellationToken::new())
        .unwrap();
    let sib_receipt = tokio::time::timeout(Duration::from_secs(2), sibling_scope.next_receipt())
        .await
        .unwrap()
        .unwrap();
    sibling_scope.acknowledge(&sib_receipt).unwrap();
    assert_eq!(budget.available_query_permits(), 1);

    // Build a clean host tasks scope for Part B (DoH driver saturation + native close timeout).
    let mut driver_scope = TaskScope::suspended_hosted(
        tokio::runtime::Handle::current(),
        Some(NonZeroUsize::new(8).unwrap()),
    );
    driver_scope.enable_registration().unwrap();
    let driver_tasks = OwnedDnsQueryTasks::new_observed_critical_with_budget(
        &driver_scope.registrar(),
        NonZeroUsize::new(2).unwrap(),
        budget.clone(),
        registry.recorder(),
        instance(3),
    );
    let driver_root_cancel = Arc::new(CancellationToken::new());
    let mut driver_owner = CarrierOwner::new(
        ComponentInstanceId {
            component: ComponentId(3),
            generation: zero_core::component::ResourceGeneration(1),
        },
        NonZeroUsize::new(4).unwrap(),
        &driver_root_cancel,
    );
    let _driver_binding = driver_owner
        .registration()
        .bind_declared(
            &ResourceDeclaration::ControlledCarrierPool {
                endpoint: dest,
                dial: Default::default(),
                datagram: false,
                max_sockets: NonZeroUsize::new(4).unwrap(),
            },
            &driver_scope.registrar(),
            &driver_root_cancel,
        )
        .unwrap();
    driver_owner
        .start(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let driver_provider = Arc::new(LocalNativeProvider {
        tasks: driver_tasks.clone(),
        egress: egress.clone(),
        grants: driver_owner.grants(),
        close_confirmed: Arc::new(AtomicBool::new(true)),
        close_delay: Arc::new(Mutex::new(None)),
        stream_opens: Arc::new(AtomicUsize::new(0)),
    });
    let driver_source = Arc::new(NativeDnsSource::default());
    let dyn_driver_provider: Arc<dyn NativeDnsProvider> = driver_provider.clone();
    driver_source.install(&dyn_driver_provider).unwrap();

    // Part B: Saturate DoH driver quota (limit=1) and test native close timeout + reclamation.
    let resolver_a = server.tls_resolver(egress.clone());
    let resolver_b = server.tls_resolver(egress.clone());
    let q =
        crate::message::build_query("quota-driver.doh160.test", crate::message::TYPE_A).unwrap();
    let (res, _) = resolver_a
        .exchange_native(
            driver_provider.clone(),
            None,
            &q,
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .into_parts();
    res.expect("first DoH pool driver must succeed");
    assert_eq!(budget.available_driver_permits(), 0);
    assert_eq!(
        budget.available_query_permits(),
        1,
        "DoH driver saturation must not consume query task quota"
    );

    // Second pool sharing the same budget is explicitly rejected with driver capacity exhaustion.
    let (res_b, _) = resolver_b
        .exchange_native(
            driver_provider.clone(),
            None,
            &q,
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .into_parts();
    let err_b = res_b.expect_err("second DoH driver must be rejected under driver_limit=1");
    assert_eq!(err_b.kind(), io::ErrorKind::WouldBlock);
    assert!(
        err_b
            .to_string()
            .contains("shared native DNS DoH driver capacity exhausted"),
        "{err_b}"
    );
    assert_eq!(resolver_b.stats_snapshot().budget_rejections, 1);

    let driver = shared(Kind::DohDriverTask);
    assert_eq!(
        (driver.current, driver.peak, driver.rejections),
        (1, 1, [1, 0, 0, 0])
    );
    assert_eq!(driver.last_rejected_by, Some(instance(3)));
    assert_eq!(shared(Kind::DnsQuery).rejections, [2, 0, 0, 0]);
    let pools: Vec<_> = samples()
        .into_iter()
        .filter(|r| r.kind == Kind::DohDriver)
        .collect();
    assert_eq!(pools.len(), 2);
    assert_eq!(pools.iter().map(|r| r.current).sum::<usize>(), 1);
    assert!(pools
        .iter()
        .all(|r| r.rejections == [0; 4] && r.instance == Some(instance(3))));

    // Inject native close delay -> shutdown times out and driver quota stays held until close & ACK finish.
    *driver_provider.close_delay.lock().unwrap() = Some(Duration::from_millis(120));
    let short_end = Instant::now() + Duration::from_millis(25);
    let timeout_err = resolver_a
        .owner
        .shutdown(short_end)
        .await
        .expect_err("short close deadline must time out");
    assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        budget.available_driver_permits(),
        0,
        "timed-out native close must not return driver quota prematurely"
    );

    assert_eq!(shared(Kind::DohDriverTask).current, 1);
    assert!(samples()
        .iter()
        .any(|r| r.kind == Kind::DohDriver && r.current == 1));

    // Now pump Host receipt & complete shutdown with adequate deadline -> quota returns!
    *driver_provider.close_delay.lock().unwrap() = None;
    let driver_receipt = tokio::time::timeout(Duration::from_secs(2), driver_scope.next_receipt())
        .await
        .unwrap()
        .unwrap();
    driver_scope.acknowledge(&driver_receipt).unwrap();
    resolver_a
        .owner
        .shutdown(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert!(resolver_a.owner.drained());
    assert_eq!(
        budget.available_driver_permits(),
        1,
        "driver quota must return once native close and Host ACK are both confirmed"
    );

    assert_eq!(shared(Kind::DohDriverTask).current, 0);
    assert!(samples()
        .iter()
        .filter(|r| r.kind == Kind::DohDriver)
        .all(|r| r.current == 0));

    // Now resolver_b can open its driver cleanly using the reclaimed quota!
    let (res_b2, _) = resolver_b
        .exchange_native(
            driver_provider.clone(),
            None,
            &q,
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .into_parts();
    res_b2.expect("driver open must succeed after quota reclamation");

    // Clean shutdown of resolver_b and scopes.
    let end = Instant::now() + Duration::from_secs(2);
    let shutdown_b = resolver_b.owner.shutdown(end);
    tokio::pin!(shutdown_b);
    loop {
        tokio::select! {
            res = &mut shutdown_b => {
                res.unwrap();
                break;
            }
            receipt = driver_scope.next_receipt() => {
                if let Some(receipt) = receipt {
                    let _ = driver_scope.acknowledge(&receipt);
                }
            }
        }
    }
    driver_tasks.close(end).await.unwrap();
    driver_scope.begin_shutdown();
    while let Some(receipt) = driver_scope.next_receipt().await {
        let _ = driver_scope.acknowledge(&receipt);
    }
    let _ = driver_owner.shutdown(end).await;
    sibling_tasks.close(end).await.unwrap();
    sibling_scope.begin_shutdown();
    while let Some(receipt) = sibling_scope.next_receipt().await {
        let _ = sibling_scope.acknowledge(&receipt);
    }
    let _ = tasks.wait_closed(end).await;
    scope.begin_shutdown();
    while let Some(receipt) = scope.next_receipt().await {
        let _ = scope.acknowledge(&receipt);
    }
    let _ = owner.shutdown(end).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_telemetry_separates_upstream_servfail_transport_budget_and_local_synthetic_servfail(
) {
    let servfail_srv =
        TlsDohServer::start(FaultInjection::UpstreamServfail, [203, 0, 113, 1]).await;
    let broken_srv = TlsDohServer::start(FaultInjection::DynamicSwitchable, [203, 0, 113, 2]).await;
    broken_srv.set_dynamic_mode(MODE_ALWAYS_FAIL_CLOSE);

    let config: zero_config::DnsConfig = serde_json::from_value(serde_json::json!({
        "servers": {
            "upstream_sf": servfail_srv.server_json(),
            "broken_tr": broken_srv.server_json()
        },
        "default_server": "upstream_sf",
        "dispatch": [
            { "condition": { "type": "domain", "values": ["broken.test"] }, "server": "broken_tr" }
        ],
        "policy": {
            "address_family": "ipv4_only",
            "timeout_ms": 1500
        }
    }))
    .unwrap();

    let dns = DnsSystem::build(Some(&config)).unwrap();
    install_doh_ca(&dns, "upstream_sf", servfail_srv.certificate.clone()).unwrap();
    install_doh_ca(&dns, "broken_tr", broken_srv.certificate.clone()).unwrap();

    // 1. Upstream explicitly returns DNS RCODE=SERVFAIL.
    let q_sf = crate::message::build_query("sf.example.test", crate::message::TYPE_A).unwrap();
    let resp_sf = dns.answer_udp_query(&q_sf).await.unwrap();
    let parsed_sf = crate::message::parse_response(&q_sf, &resp_sf).unwrap();
    assert_eq!(parsed_sf.response_code, crate::message::RCODE_SERVFAIL);
    let s1 = dns.failure_stats();
    assert_eq!(s1.upstream_servfail, 1, "{s1:?}");
    assert_eq!(s1.transport_failures, 0, "{s1:?}");
    assert_eq!(s1.budget_rejections, 0, "{s1:?}");
    assert_eq!(
        s1.local_synthetic_servfail, 0,
        "upstream SERVFAIL must not be miscounted as local synthetic SERVFAIL: {s1:?}"
    );
    assert_eq!(s1.affected_unique_queries, 1, "{s1:?}");
    assert_eq!(s1.failed_unique_queries, 1, "{s1:?}");

    // 2. Transport failure (abrupt upstream close) -> transport_failures + local_synthetic_servfail.
    let q_tr = crate::message::build_query("fail.broken.test", crate::message::TYPE_A).unwrap();
    let resp_tr = dns.answer_udp_query(&q_tr).await.unwrap();
    let parsed_tr = crate::message::parse_response(&q_tr, &resp_tr).unwrap();
    assert_eq!(parsed_tr.response_code, crate::message::RCODE_SERVFAIL);
    let s2 = dns.failure_stats();
    assert_eq!(s2.upstream_servfail, 1, "{s2:?}");
    assert_eq!(s2.transport_failures, 1, "{s2:?}");
    assert_eq!(s2.local_synthetic_servfail, 1, "{s2:?}");
    assert_eq!(s2.affected_unique_queries, 2, "{s2:?}");
    assert_eq!(s2.failed_unique_queries, 2, "{s2:?}");

    // 3. Local busy_response -> local_synthetic_servfail only.
    let _busy = dns.busy_response(&q_tr).unwrap();
    let s3 = dns.failure_stats();
    assert_eq!(s3.local_synthetic_servfail, 2, "{s3:?}");
    assert_eq!(s3.upstream_servfail, 1, "{s3:?}");
    assert_eq!(s3.transport_failures, 1, "{s3:?}");

    // 4. Budget rejection classification sanity check.
    let budget_err = io::Error::new(
        io::ErrorKind::WouldBlock,
        "shared native DNS DoH driver capacity exhausted",
    );
    assert_eq!(
        crate::observation::classify_failure_category(&budget_err),
        DnsFailureCategory::BudgetRejected
    );

    let end = Instant::now() + Duration::from_secs(2);
    dns.shutdown_queries(end).await.unwrap();
    dns.shutdown_doh_pools(end).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_pre_tls_failure_coalesces_rebuild_wave_without_redial_storm_and_recovers() {
    // 1. Native path: 100 concurrent unique A queries after idle disconnect while
    //    upstream drops TCP before TLS (120ms delay on first rebuild).
    {
        let server =
            TlsDohServer::start(FaultInjection::CloseIdleAfterFirst, [203, 0, 113, 61]).await;
        let egress = EgressInterfaceControl::default();
        let harness = NativeHarness::start(server.addr, 128, 4, 8, egress.clone()).await;
        let resolver = server.tls_resolver(egress.clone());

        let warm_q =
            crate::message::build_query("warm-storm-native.doh160.test", crate::message::TYPE_A)
                .unwrap();
        let (warm_res, _) = resolver
            .exchange_native(
                harness.provider.clone(),
                None,
                &warm_q,
                Instant::now() + Duration::from_secs(3),
            )
            .await
            .into_parts();
        warm_res.expect("warmup query must succeed");
        assert_eq!(server.accepted.load(Ordering::Acquire), 1);

        let injected = server.fault_injected.notified();
        tokio::pin!(injected);
        injected.as_mut().enable();
        server.trigger_fault.notify_one();
        tokio::time::timeout(Duration::from_secs(2), injected)
            .await
            .unwrap();
        server.wait_active_connections(0).await;

        server.first_drop_delay_ms.store(120, Ordering::Release);
        server.drop_before_tls.store(true, Ordering::Release);

        let barrier = Arc::new(tokio::sync::Barrier::new(100));
        let mut handles = Vec::with_capacity(100);
        for i in 0..100usize {
            let resolver = resolver.clone();
            let provider = harness.provider.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let q = crate::message::build_query(
                    &format!("storm-native-{i}.doh160.test"),
                    crate::message::TYPE_A,
                )
                .unwrap();
                let (res, _) = resolver
                    .exchange_native(provider, None, &q, Instant::now() + Duration::from_secs(3))
                    .await
                    .into_parts();
                res
            }));
        }
        let mut failed = 0usize;
        for h in handles {
            assert!(h.await.unwrap().is_err());
            failed += 1;
        }
        assert_eq!(failed, 100);
        let native_redials = server.accepted.load(Ordering::Acquire).saturating_sub(1);
        assert!(
            native_redials <= 2,
            "native same-wave rebuild failure must coalesce instead of redialing per waiter (got {native_redials} accepts)"
        );

        // Upstream recovers -> next query succeeds immediately without permanent negative caching.
        server.drop_before_tls.store(false, Ordering::Release);
        let rec_q =
            crate::message::build_query("recover-storm-native.doh160.test", crate::message::TYPE_A)
                .unwrap();
        let (rec_res, _) = resolver
            .exchange_native(
                harness.provider.clone(),
                None,
                &rec_q,
                Instant::now() + Duration::from_secs(3),
            )
            .await
            .into_parts();
        rec_res.expect("next query after upstream recovery must succeed");

        harness.shutdown(&resolver).await;
        server.wait_active_connections(0).await;
    }

    // 2. Standalone path: identical 100-concurrent pre-TLS drop wave + recovery.
    {
        let server =
            TlsDohServer::start(FaultInjection::CloseIdleAfterFirst, [203, 0, 113, 62]).await;
        let resolver = server.tls_resolver(EgressInterfaceControl::default());

        let warm_q = crate::message::build_query(
            "warm-storm-standalone.doh160.test",
            crate::message::TYPE_A,
        )
        .unwrap();
        resolver.exchange(&warm_q, None, None).await.unwrap();
        assert_eq!(server.accepted.load(Ordering::Acquire), 1);

        let injected = server.fault_injected.notified();
        tokio::pin!(injected);
        injected.as_mut().enable();
        server.trigger_fault.notify_one();
        tokio::time::timeout(Duration::from_secs(2), injected)
            .await
            .unwrap();
        server.wait_active_connections(0).await;

        server.first_drop_delay_ms.store(120, Ordering::Release);
        server.drop_before_tls.store(true, Ordering::Release);

        let barrier = Arc::new(tokio::sync::Barrier::new(100));
        let mut handles = Vec::with_capacity(100);
        for i in 0..100usize {
            let resolver = resolver.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let q = crate::message::build_query(
                    &format!("storm-standalone-{i}.doh160.test"),
                    crate::message::TYPE_A,
                )
                .unwrap();
                resolver.exchange(&q, None, None).await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_err());
        }
        let standalone_redials = server.accepted.load(Ordering::Acquire).saturating_sub(1);
        assert!(
            standalone_redials <= 2,
            "standalone same-wave rebuild failure must coalesce instead of redialing per waiter (got {standalone_redials} accepts)"
        );

        server.drop_before_tls.store(false, Ordering::Release);
        let rec_q = crate::message::build_query(
            "recover-storm-standalone.doh160.test",
            crate::message::TYPE_A,
        )
        .unwrap();
        resolver
            .exchange(&rec_q, None, None)
            .await
            .expect("standalone query after upstream recovery must succeed");

        resolver
            .owner
            .shutdown(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        assert!(resolver.owner.drained());
        server.wait_active_connections(0).await;
    }

    // 3. Independent deadline preservation: a leader with a short personal timeout
    //    must not poison a follower with a longer deadline.
    {
        let server = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 63]).await;
        server.pre_tls_delay_ms.store(160, Ordering::Release);
        let egress = EgressInterfaceControl::default();
        let harness = NativeHarness::start(server.addr, 16, 4, 8, egress.clone()).await;
        let resolver = server.tls_resolver(egress);

        let leader = {
            let resolver = resolver.clone();
            let provider = harness.provider.clone();
            tokio::spawn(async move {
                let q =
                    crate::message::build_query("leader-short.doh160.test", crate::message::TYPE_A)
                        .unwrap();
                let (res, _) = resolver
                    .exchange_native(
                        provider,
                        None,
                        &q,
                        Instant::now() + Duration::from_millis(60),
                    )
                    .await
                    .into_parts();
                res
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let follower = {
            let resolver = resolver.clone();
            let provider = harness.provider.clone();
            tokio::spawn(async move {
                let q = crate::message::build_query(
                    "follower-long.doh160.test",
                    crate::message::TYPE_A,
                )
                .unwrap();
                let (res, _) = resolver
                    .exchange_native(provider, None, &q, Instant::now() + Duration::from_secs(3))
                    .await
                    .into_parts();
                res
            })
        };
        assert_eq!(
            leader.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        follower
            .await
            .unwrap()
            .expect("follower with longer deadline must succeed after leader timeout");
        harness.shutdown(&resolver).await;
        server.wait_active_connections(0).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_backend_stale_retry_recovery_and_coalesced_flights_update_unique_query_stats() {
    // Case 1 & 2: single default_doh without fallback -> transparent stale retry recovery
    // and coalesced multi-waiter flight de-duplication.
    {
        let server = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 53]).await;
        let config: zero_config::DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": { "default_doh": server.server_json() },
            "default_server": "default_doh",
            "policy": {
                "address_family": "ipv4_only",
                "timeout_ms": 3000
            }
        }))
        .unwrap();
        let dns = Arc::new(DnsSystem::build(Some(&config)).unwrap());
        install_doh_ca(&dns, "default_doh", server.certificate.clone()).unwrap();

        // Warmup connection 0.
        assert_eq!(
            dns.resolve_real("warm-single.stats.test").await.unwrap(),
            vec![IpAddress::V4([203, 0, 113, 53])]
        );
        assert_eq!(dns.failure_stats().affected_unique_queries, 0);

        // Close connection 0 on the very next accepted H2 request, then serve healthy on conn 1.
        server
            .close_next_h2_request_once
            .store(true, Ordering::Release);
        assert_eq!(
            dns.resolve_real("single-stale-recover.stats.test")
                .await
                .unwrap(),
            vec![IpAddress::V4([203, 0, 113, 53])]
        );
        let pool = dns.doh_pool_stats();
        assert_eq!(pool.stale_retries, 1, "{pool:?}");
        assert_eq!(pool.stale_retry_recoveries, 1, "{pool:?}");
        let stats = dns.failure_stats();
        assert_eq!(stats.affected_unique_queries, 1, "{stats:?}");
        assert_eq!(stats.recovered_unique_queries, 1, "{stats:?}");
        assert_eq!(stats.failed_unique_queries, 0, "{stats:?}");

        // Coalesced waiters: 10 concurrent identical queries share 1 logical flight -> +1/+1/+0.
        server
            .close_next_h2_request_once
            .store(true, Ordering::Release);
        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut handles = Vec::with_capacity(10);
        for _ in 0..10 {
            let dns = dns.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                dns.resolve_real("coalesced-stale-recover.stats.test").await
            }));
        }
        for h in handles {
            assert_eq!(
                h.await.unwrap().unwrap(),
                vec![IpAddress::V4([203, 0, 113, 53])]
            );
        }
        let stats2 = dns.failure_stats();
        assert_eq!(
            stats2.affected_unique_queries, 2,
            "coalesced waiters must count as 1 logical unique query: {stats2:?}"
        );
        assert_eq!(stats2.recovered_unique_queries, 2, "{stats2:?}");
        assert_eq!(stats2.failed_unique_queries, 0, "{stats2:?}");

        // Final failure on single backend -> +1 affected, +1 failed, recovered unchanged.
        server.set_dynamic_mode(MODE_ALWAYS_FAIL_CLOSE);
        assert!(dns.resolve_real("final-fail.stats.test").await.is_err());
        let stats3 = dns.failure_stats();
        assert_eq!(stats3.affected_unique_queries, 3, "{stats3:?}");
        assert_eq!(stats3.recovered_unique_queries, 2, "{stats3:?}");
        assert_eq!(stats3.failed_unique_queries, 1, "{stats3:?}");

        let end = Instant::now() + Duration::from_secs(2);
        dns.shutdown_queries(end).await.unwrap();
        dns.shutdown_doh_pools(end).await.unwrap();
    }

    // Case 3: primary stale retry hits upstream SERVFAIL -> fallback succeeds -> +1/+1/+0.
    {
        let primary = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 11]).await;
        let fallback = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 22]).await;
        let config: zero_config::DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": {
                "primary_doh": primary.server_json(),
                "fallback_doh": fallback.server_json()
            },
            "default_server": "primary_doh",
            "policy": {
                "address_family": "ipv4_only",
                "fallback_servers": ["fallback_doh"],
                "timeout_ms": 3000
            }
        }))
        .unwrap();
        let dns = DnsSystem::build(Some(&config)).unwrap();
        install_doh_ca(&dns, "primary_doh", primary.certificate.clone()).unwrap();
        install_doh_ca(&dns, "fallback_doh", fallback.certificate.clone()).unwrap();

        assert_eq!(
            dns.resolve_real("warm-fb.stats.test").await.unwrap(),
            vec![IpAddress::V4([203, 0, 113, 11])]
        );
        // Primary closes conn 0 on next request AND returns upstream SERVFAIL on rebuild;
        // fallback answers cleanly.
        primary.set_dynamic_mode(MODE_UPSTREAM_SERVFAIL);
        primary
            .close_next_h2_request_once
            .store(true, Ordering::Release);
        assert_eq!(
            dns.resolve_real("fallback-after-stale.stats.test")
                .await
                .unwrap(),
            vec![IpAddress::V4([203, 0, 113, 22])]
        );
        let stats = dns.failure_stats();
        assert_eq!(stats.upstream_servfail, 1, "{stats:?}");
        assert_eq!(stats.affected_unique_queries, 1, "{stats:?}");
        assert_eq!(stats.recovered_unique_queries, 1, "{stats:?}");
        assert_eq!(stats.failed_unique_queries, 0, "{stats:?}");

        let end = Instant::now() + Duration::from_secs(2);
        dns.shutdown_queries(end).await.unwrap();
        dns.shutdown_doh_pools(end).await.unwrap();
    }
}

#[derive(Debug, Default)]
struct RecordingUnboundDetour {
    outbounds: Arc<Mutex<Vec<String>>>,
}

impl crate::DnsOutboundConnector for RecordingUnboundDetour {
    fn connect(&self, outbound: String, endpoint: SocketAddr) -> crate::DnsOutboundConnectFuture {
        let outbounds = self.outbounds.clone();
        Box::pin(async move {
            outbounds.lock().unwrap().push(outbound);
            tokio::net::TcpStream::connect(endpoint)
                .await
                .map(zero_platform_tokio::TcpRelayStream::new)
        })
    }
}

#[derive(Debug)]
struct StaticCarrierBinding {
    control: EgressInterfaceControl,
    generation: u64,
}

impl crate::DnsCarrierBinding for StaticCarrierBinding {
    fn check_current(&self) -> io::Result<()> {
        if self.control.generation() == self.generation {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "bound detour test underlay changed",
            ))
        }
    }

    fn revoked(&self) -> crate::DnsBindingRevokedFuture<'_> {
        Box::pin(async move {
            let mut changes = self.control.subscribe_generation();
            loop {
                if let Err(source) = self.check_current() {
                    return source;
                }
                if let Err(source) = changes.changed().await {
                    return io::Error::new(io::ErrorKind::NotConnected, source);
                }
            }
        })
    }
}

#[derive(Debug)]
struct RecordingBoundDetour {
    control: EgressInterfaceControl,
    outbounds: Arc<Mutex<Vec<String>>>,
}

impl crate::DnsOutboundConnector for RecordingBoundDetour {
    fn connect(&self, outbound: String, endpoint: SocketAddr) -> crate::DnsOutboundConnectFuture {
        let fut = self.connect_carrier_with_context(outbound, endpoint, Default::default());
        Box::pin(async move { fut.await.map(|carrier| carrier.stream) })
    }

    fn connect_carrier_with_context(
        &self,
        outbound: String,
        endpoint: SocketAddr,
        _context: crate::DnsConnectContext,
    ) -> crate::DnsOutboundCarrierFuture {
        let control = self.control.clone();
        let outbounds = self.outbounds.clone();
        Box::pin(async move {
            let generation = control.generation();
            let stream = tokio::net::TcpStream::connect(endpoint).await?;
            outbounds.lock().unwrap().push(outbound);
            let binding = Arc::new(StaticCarrierBinding {
                control,
                generation,
            });
            binding.check_current()?;
            Ok(crate::DnsOutboundCarrier {
                stream: zero_platform_tokio::TcpRelayStream::new(stream),
                binding: Some(binding),
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standalone_detour_concurrent_unbound_and_bound_adapters_preserve_isolation_and_reuse() {
    // Part 1: Public DnsSystem + detour + unbound DnsOutboundConnector (default binding=None).
    // First TLS is delayed 100ms to gather 10 concurrent unique queries. Each must get its own
    // exclusive authorized detour connection (<=1 request per connection), 10/10 succeed, 0 stale,
    // and zero residual drivers/leases/connections after shutdown.
    {
        let server = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 53]).await;
        server.pre_tls_delay_ms.store(100, Ordering::Release);
        let mut server_cfg = server.server_json();
        server_cfg["detour"] = serde_json::json!("selected-outbound");
        let config: zero_config::DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": { "local": server_cfg },
            "default_server": "local",
            "policy": {
                "address_family": "ipv4_only",
                "timeout_ms": 3000
            }
        }))
        .unwrap();
        let dns = Arc::new(DnsSystem::build(Some(&config)).unwrap());
        install_doh_ca(&dns, "local", server.certificate.clone()).unwrap();
        let detour = Arc::new(RecordingUnboundDetour::default());
        dns.set_outbound_connector(detour.clone());

        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut handles = Vec::with_capacity(10);
        for i in 0..10usize {
            let dns = dns.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                dns.resolve_real(&format!("public-{i}.test")).await
            }));
        }
        for (i, h) in handles.into_iter().enumerate() {
            let ips = h
                .await
                .unwrap()
                .unwrap_or_else(|e| panic!("unbound detour concurrent query {i} failed: {e}"));
            assert_eq!(ips, vec![IpAddress::V4([203, 0, 113, 53])]);
        }
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            10,
            "unbound detour must open 10 independent exclusive connections"
        );
        {
            let counts = server.conn_requests.lock().unwrap();
            assert_eq!(counts.len(), 10, "conn_requests={counts:?}");
            assert!(
                counts.iter().all(|&n| n == 1),
                "unbound detour connections must never be reused across queries: {counts:?}"
            );
        }
        {
            let outbounds = detour.outbounds.lock().unwrap();
            assert_eq!(outbounds.len(), 10);
            assert!(
                outbounds.iter().all(|o| o == "selected-outbound"),
                "every query must use the authorized detour: {outbounds:?}"
            );
        }
        let pool_stats = dns.doh_pool_stats();
        assert_eq!(pool_stats.connections_opened, 10);
        assert_eq!(pool_stats.connections_retired, 0);
        assert_eq!(pool_stats.stale_retries, 0, "{pool_stats:?}");
        assert_eq!(pool_stats.transport_failures, 0, "{pool_stats:?}");
        assert_eq!(pool_stats.budget_rejections, 0, "{pool_stats:?}");

        // Follow-up serial query also succeeds with its own exclusive detour connection.
        assert_eq!(
            dns.resolve_real("after-burst.test").await.unwrap(),
            vec![IpAddress::V4([203, 0, 113, 53])]
        );
        assert_eq!(server.accepted.load(Ordering::Acquire), 11);
        assert!(server.conn_requests.lock().unwrap().iter().all(|&n| n == 1));
        assert_eq!(detour.outbounds.lock().unwrap().len(), 11);

        let end = Instant::now() + Duration::from_secs(2);
        dns.shutdown_queries(end).await.unwrap();
        dns.shutdown_doh_pools(end).await.unwrap();
        let w = doh_pool_witness(&dns, "local").unwrap();
        assert_eq!(w.active_leases, 0);
        assert_eq!(w.registered_driver_tasks, 0);
        server.wait_active_connections(0).await;
    }

    // Part 2: Positive control — same setup with a live DnsCarrierBinding (`RecordingBoundDetour`)
    // must coalesce and reuse 1 shared connection across all 10 concurrent + 1 serial queries.
    {
        let server = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 53]).await;
        server.pre_tls_delay_ms.store(100, Ordering::Release);
        let mut server_cfg = server.server_json();
        server_cfg["detour"] = serde_json::json!("selected-outbound");
        let config: zero_config::DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": { "local": server_cfg },
            "default_server": "local",
            "policy": {
                "address_family": "ipv4_only",
                "timeout_ms": 3000
            }
        }))
        .unwrap();
        let dns = Arc::new(DnsSystem::build(Some(&config)).unwrap());
        install_doh_ca(&dns, "local", server.certificate.clone()).unwrap();
        let detour = Arc::new(RecordingBoundDetour {
            control: EgressInterfaceControl::default(),
            outbounds: Arc::new(Mutex::new(Vec::new())),
        });
        dns.set_outbound_connector(detour.clone());

        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut handles = Vec::with_capacity(10);
        for i in 0..10usize {
            let dns = dns.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                dns.resolve_real(&format!("bound-public-{i}.test")).await
            }));
        }
        for (i, h) in handles.into_iter().enumerate() {
            let ips = h
                .await
                .unwrap()
                .unwrap_or_else(|e| panic!("bound detour concurrent query {i} failed: {e}"));
            assert_eq!(ips, vec![IpAddress::V4([203, 0, 113, 53])]);
        }
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            1,
            "bound detour must reuse 1 shared connection across the concurrent wave"
        );
        assert_eq!(server.conn_requests.lock().unwrap().as_slice(), &[10]);
        assert_eq!(
            detour.outbounds.lock().unwrap().as_slice(),
            &["selected-outbound".to_string()]
        );

        assert_eq!(
            dns.resolve_real("after-burst.test").await.unwrap(),
            vec![IpAddress::V4([203, 0, 113, 53])]
        );
        assert_eq!(server.accepted.load(Ordering::Acquire), 1);
        assert_eq!(server.conn_requests.lock().unwrap().as_slice(), &[11]);

        let end = Instant::now() + Duration::from_secs(2);
        dns.shutdown_queries(end).await.unwrap();
        dns.shutdown_doh_pools(end).await.unwrap();
        let w = doh_pool_witness(&dns, "local").unwrap();
        assert_eq!(w.active_leases, 0);
        assert_eq!(w.registered_driver_tasks, 0);
        server.wait_active_connections(0).await;
    }

    // Part 3: Unbound detour under sustained pre-TLS drops still coalesces the failed wave
    // (no redial storm), then recovers cleanly for a concurrent 10-query wave once TLS restores.
    {
        let server = TlsDohServer::start(FaultInjection::None, [203, 0, 113, 53]).await;
        server.drop_before_tls.store(true, Ordering::Release);
        server.first_drop_delay_ms.store(120, Ordering::Release);
        let mut server_cfg = server.server_json();
        server_cfg["detour"] = serde_json::json!("selected-outbound");
        let config: zero_config::DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": { "local": server_cfg },
            "default_server": "local",
            "policy": {
                "address_family": "ipv4_only",
                "timeout_ms": 3000
            }
        }))
        .unwrap();
        let dns = Arc::new(DnsSystem::build(Some(&config)).unwrap());
        install_doh_ca(&dns, "local", server.certificate.clone()).unwrap();
        let detour = Arc::new(RecordingUnboundDetour::default());
        dns.set_outbound_connector(detour.clone());

        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut handles = Vec::with_capacity(10);
        for i in 0..10usize {
            let dns = dns.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                dns.resolve_real(&format!("drop-unbound-{i}.test")).await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_err());
        }
        let failed_accepts = server.accepted.load(Ordering::Acquire);
        assert!(
            failed_accepts <= 2,
            "unbound detour pre-TLS failure wave must stay coalesced (got {failed_accepts} accepts)"
        );

        server.drop_before_tls.store(false, Ordering::Release);
        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut handles = Vec::with_capacity(10);
        for i in 0..10usize {
            let dns = dns.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                dns.resolve_real(&format!("recover-unbound-{i}.test")).await
            }));
        }
        for h in handles {
            assert_eq!(
                h.await.unwrap().unwrap(),
                vec![IpAddress::V4([203, 0, 113, 53])]
            );
        }
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            failed_accepts + 10,
            "recovered unbound detour wave must open 10 exclusive connections"
        );
        let end = Instant::now() + Duration::from_secs(2);
        dns.shutdown_queries(end).await.unwrap();
        dns.shutdown_doh_pools(end).await.unwrap();
        let w = doh_pool_witness(&dns, "local").unwrap();
        assert_eq!(w.active_leases, 0);
        assert_eq!(w.registered_driver_tasks, 0);
        server.wait_active_connections(0).await;
    }
}
