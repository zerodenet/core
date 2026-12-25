#![cfg(all(feature = "connector", feature = "socks5", feature = "status-api"))]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::support::{acquire_port_lock, http_get, wait_for_child_started};

struct ManagedChild(Child);

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Probe a free loopback port outside OS ephemeral port ranges (`32768..=65535`)
/// so concurrent TCP client sockets (especially on Darwin) do not collide with
/// recently released test listener ports during `zero` child startup.
fn bind_non_ephemeral_port(excluded: &[u16]) -> TcpListener {
    static NEXT_PORT: AtomicU16 = AtomicU16::new(0);
    const RANGE_START: u16 = 18_000;
    const RANGE_LEN: u16 = 12_000;

    let seed = {
        let current = NEXT_PORT.load(Ordering::Relaxed);
        if current == 0 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u16)
                .unwrap_or(0);
            let mixed = (std::process::id() as u16)
                .wrapping_mul(251)
                .wrapping_add(nanos);
            let initial = RANGE_START + (mixed % RANGE_LEN);
            let _ = NEXT_PORT.compare_exchange(0, initial, Ordering::Relaxed, Ordering::Relaxed);
            NEXT_PORT.load(Ordering::Relaxed)
        } else {
            current
        }
    };

    for step in 0..512u16 {
        let port =
            RANGE_START + ((seed.wrapping_sub(RANGE_START).wrapping_add(step * 7)) % RANGE_LEN);
        if excluded.contains(&port) {
            continue;
        }
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            NEXT_PORT.store(
                RANGE_START + ((port - RANGE_START + 13) % RANGE_LEN),
                Ordering::Relaxed,
            );
            return listener;
        }
    }

    loop {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fallback port probe");
        if !excluded.contains(&listener.local_addr().unwrap().port()) {
            return listener;
        }
    }
}

struct ReservedZeroPorts {
    inbound: TcpListener,
    status: Option<TcpListener>,
    _grpc_companion: Option<TcpListener>,
}

impl ReservedZeroPorts {
    fn reserve() -> Self {
        let inbound = bind_non_ephemeral_port(&[]);
        let inbound_port = inbound.local_addr().unwrap().port();
        for _ in 0..128 {
            let status = bind_non_ephemeral_port(&[inbound_port]);
            let status_port = status.local_addr().unwrap().port();
            let grpc_companion = if cfg!(feature = "grpc-api") {
                let Some(port) = status_port.checked_add(1) else {
                    continue;
                };
                if port == inbound_port {
                    continue;
                }
                let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) else {
                    continue;
                };
                Some(listener)
            } else {
                None
            };
            return Self {
                inbound,
                status: Some(status),
                _grpc_companion: grpc_companion,
            };
        }
        panic!("failed to reserve distinct inbound, status, and gRPC companion ports")
    }

    fn reserve_inbound_only() -> Self {
        Self {
            inbound: bind_non_ephemeral_port(&[]),
            status: None,
            _grpc_companion: None,
        }
    }

    fn inbound_port(&self) -> u16 {
        self.inbound.local_addr().unwrap().port()
    }

    fn status_port(&self) -> u16 {
        self.status
            .as_ref()
            .expect("status port reserved")
            .local_addr()
            .unwrap()
            .port()
    }
}

fn is_port_bind_race(stderr: &str) -> bool {
    stderr.contains("Address already in use")
        || stderr.contains("os error 48")
        || stderr.contains("os error 98")
        || stderr.contains("os error 10048")
}

fn wait_for_child_started_or_bind_race(child: &mut Child, output: &Path) -> Result<(), String> {
    for _ in 0..120 {
        if let Some(status) = child.try_wait().expect("inspect zero startup") {
            let stderr = fs::read_to_string(output).unwrap_or_default();
            if is_port_bind_race(&stderr) {
                return Err(stderr);
            }
            panic!(
                "zero exited before Source startup: {status}; output {}:\n{stderr}",
                output.display()
            );
        }
        if fs::read_to_string(output)
            .unwrap_or_default()
            .contains("zero-proxy started")
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let status = child.wait().expect("join zero after startup timeout");
    panic!(
        "Sources did not start in time; zero stopped: {status}; output {}:\n{}",
        output.display(),
        fs::read_to_string(output).unwrap_or_default()
    );
}

fn spawn_zero_started_with_status(
    control_socket: &str,
    config_path: &Path,
    stderr_path: &Path,
    build_config: impl Fn(u16) -> Value,
) -> (ManagedChild, u16, u16) {
    let mut last_race = String::new();
    for _ in 0..5 {
        let ports = ReservedZeroPorts::reserve();
        let inbound_port = ports.inbound_port();
        let status_port = ports.status_port();
        let cfg = build_config(inbound_port);
        fs::write(config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        drop(ports);
        #[cfg(unix)]
        let _ = fs::remove_file(control_socket);
        let mut child =
            spawn_zero_process(Some(status_port), control_socket, config_path, stderr_path);
        match wait_for_child_started_or_bind_race(&mut child.0, stderr_path) {
            Ok(()) => return (child, inbound_port, status_port),
            Err(stderr) => {
                last_race = stderr;
                drop(child);
            }
        }
    }
    panic!("zero repeatedly failed startup with port bind race:\n{last_race}");
}

fn spawn_zero_started_ipc_only(
    control_socket: &str,
    config_path: &Path,
    stderr_path: &Path,
    build_config: impl Fn(u16) -> Value,
) -> (ManagedChild, u16) {
    let mut last_race = String::new();
    for _ in 0..5 {
        let ports = ReservedZeroPorts::reserve_inbound_only();
        let inbound_port = ports.inbound_port();
        let cfg = build_config(inbound_port);
        fs::write(config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        drop(ports);
        #[cfg(unix)]
        let _ = fs::remove_file(control_socket);
        let mut child = spawn_zero_process(None, control_socket, config_path, stderr_path);
        match wait_for_child_started_or_bind_race(&mut child.0, stderr_path) {
            Ok(()) => return (child, inbound_port),
            Err(stderr) => {
                last_race = stderr;
                drop(child);
            }
        }
    }
    panic!("zero repeatedly failed IPC-only startup with port bind race:\n{last_race}");
}

fn control_socket_path(prefix: &str) -> String {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\zero-{prefix}-{}-{unique}", std::process::id())
    }
    #[cfg(unix)]
    {
        std::path::PathBuf::from("/tmp")
            .join(format!(
                "zero-{prefix}-{}-{unique}.sock",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned()
    }
}

async fn spawn_socks5_proxy() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connects = Arc::new(AtomicUsize::new(0));
    let connects_clone = connects.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let connects = connects_clone.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }

                let mut header = [0u8; 4];
                if client.read_exact(&mut header).await.is_err() || header[..2] != [0x05, 0x01] {
                    return;
                }
                let target = match header[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut ip).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        format!(
                            "{}.{}.{}.{}:{}",
                            ip[0],
                            ip[1],
                            ip[2],
                            ip[3],
                            u16::from_be_bytes(port)
                        )
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0u8; len[0] as usize];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut domain).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        let Ok(host) = String::from_utf8(domain) else {
                            return;
                        };
                        format!("{host}:{}", u16::from_be_bytes(port))
                    }
                    _ => return,
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(&target).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                connects.fetch_add(1, Ordering::AcqRel);
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, connects, task)
}

async fn read_https_request<S>(stream: &mut S) -> Option<String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut buf).await.ok()?;
        if read == 0 {
            return None;
        }
        received.extend_from_slice(&buf[..read]);
        if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&received[..header_end]);
    let content_length = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, val)| val.trim().parse::<usize>().ok())?;
    while received.len() < header_end + content_length {
        let read = stream.read(&mut buf).await.ok()?;
        if read == 0 {
            return None;
        }
        received.extend_from_slice(&buf[..read]);
    }
    String::from_utf8(received).ok()
}

async fn spawn_https_receiver(
    drop_first_ack: bool,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_clone = bodies.clone();
    let task = tokio::spawn(async move {
        let mut seen = 0usize;
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            if let Some(req) = read_https_request(&mut tls).await {
                seen += 1;
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    bodies_clone.lock().unwrap().push(body.to_owned());
                }
                if !drop_first_ack || seen > 1 {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        }
    });
    (addr, bodies, task)
}

async fn spawn_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

fn socks5_echo_4096(inbound_port: u16, echo_addr: SocketAddr) {
    let mut client = TcpStream::connect(("127.0.0.1", inbound_port)).expect("connect socks5 in");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method = [0u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let SocketAddr::V4(v4) = echo_addr else {
        panic!("expected IPv4 echo addr");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    client.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).unwrap();
    assert_eq!(rep[..2], [0x05, 0x00]);

    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    client.write_all(&payload).unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, payload);
    drop(client);
}

fn fetch_sink_row(status_port: u16, sink_name: &str) -> Option<Value> {
    let raw = http_get(status_port, "/api/v1/sinks");
    let (_, body) = raw.split_once("\r\n\r\n")?;
    let json: Value = serde_json::from_str(body).ok()?;
    let sinks = json
        .get("result")
        .and_then(|v| v.get("sinks"))
        .and_then(Value::as_array)
        .or_else(|| json.get("sinks").and_then(Value::as_array))?;
    sinks
        .iter()
        .find(|row| row.get("name").and_then(Value::as_str) == Some(sink_name))
        .cloned()
}

fn wait_for_sink_row(
    status_port: u16,
    sink_name: &str,
    timeout: Duration,
    predicate: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    while Instant::now() < deadline {
        if let Some(row) = fetch_sink_row(status_port, sink_name) {
            if predicate(&row) {
                return row;
            }
            last = Some(row);
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for sink `{sink_name}` status; last={last:?}");
}

fn spawn_zero_process(
    status_port: Option<u16>,
    control_socket: &str,
    config_path: &Path,
    stderr_path: &Path,
) -> ManagedChild {
    let stderr_file = File::create(stderr_path).expect("create stderr log file");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zero"));
    cmd.arg("run");
    if let Some(status_port) = status_port {
        cmd.args(["--status-listen", &format!("127.0.0.1:{status_port}")]);
    }
    let child = cmd
        .args([
            "--control-socket",
            control_socket,
            "--parent-lifetime-stdin",
        ])
        .arg(config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn zero run");
    ManagedChild(child)
}

fn socks5_echo_4096_keep_open(inbound_port: u16, echo_addr: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(("127.0.0.1", inbound_port)).expect("connect socks5 in");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method = [0u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let SocketAddr::V4(v4) = echo_addr else {
        panic!("expected IPv4 echo addr");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    client.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).unwrap();
    assert_eq!(rep[..2], [0x05, 0x00]);

    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    client.write_all(&payload).unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, payload);
    client
}

fn read_jsonl_values(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSONL event line"))
        .collect()
}

fn stop_and_assert_clean_exit(mut child: ManagedChild, stderr_path: &Path) -> String {
    drop(child.0.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll zero exit") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.0.kill();
            let _ = child.0.wait();
            panic!(
                "zero did not exit cleanly after closing stdin; stderr:\n{}",
                fs::read_to_string(stderr_path).unwrap_or_default()
            );
        }
        thread::sleep(Duration::from_millis(25));
    };
    let stderr = fs::read_to_string(stderr_path).unwrap_or_default();
    assert!(
        status.success(),
        "zero exited with non-zero status {status}; stderr:\n{stderr}"
    );
    stderr
}

#[test]
fn real_zero_process_lost_ack_restart_finite_retry_delivers_same_id_via_detour_without_dead_letter()
{
    let _lock = acquire_port_lock();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let (socks_addr, socks_connects, socks_task) = rt.block_on(spawn_socks5_proxy());
    let (receiver_addr, received_bodies, receiver_task) = rt.block_on(spawn_https_receiver(true));
    let (echo_addr, echo_task) = rt.block_on(spawn_echo_server());

    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("zero.json");
    let outbox_path = dir.path().join("outbox.jsonl");
    let dead_letter_path = dir.path().join("dead-letter.jsonl");
    let stderr_1_path = dir.path().join("zero-1.stderr.log");
    let stderr_2_path = dir.path().join("zero-2.stderr.log");
    let control_socket = control_socket_path("detour-restart");

    let (proc1, inbound_port, status_port) = spawn_zero_started_with_status(
        &control_socket,
        &config_path,
        &stderr_1_path,
        |inbound_port| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "socks-in",
                    "listen": { "address": "127.0.0.1", "port": inbound_port },
                    "protocol": { "type": "socks5" }
                }],
                "outbounds": [{
                    "tag": "primary",
                    "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_addr.port() }
                }],
                "outbound_groups": [{
                    "tag": "pick",
                    "type": "selector",
                    "outbounds": ["primary"],
                    "default": "primary"
                }],
                "route": { "rules": [], "final": { "type": "direct" } },
                "api": {
                    "outbox_path": outbox_path.display().to_string(),
                    "dead_letter_path": dead_letter_path.display().to_string(),
                    "dispatcher": {
                        "max_retry_attempts": 1,
                        "exhausted_delivery_policy": "dead_letter",
                        "retry_initial_delay_ms": 15000,
                        "retry_max_delay_ms": 15000,
                        "webhook_timeout_ms": 3000,
                        "outbox_min_free_bytes": 1,
                        "outbox_min_free_percent": 1
                    },
                    "event_sinks": [{
                        "type": "webhook",
                        "tag": "zboard-telemetry",
                        "url": format!("https://127.0.0.1:{}/api/zero/events", receiver_addr.port()),
                        "events": ["flow.completed"],
                        "allow_insecure": true,
                        "detour": "pick",
                        "fallback_direct": false
                    }]
                }
            })
        },
    );

    // Send 4096-byte bidirectional echo through business SOCKS5 inbound -> emits flow.completed.
    socks5_echo_4096(inbound_port, echo_addr);

    // Wait for status monitor to observe total_failed=1, unacked_count=1, oldest_unacked_at_unix_ms.
    let row1 = wait_for_sink_row(
        status_port,
        "zboard-telemetry",
        Duration::from_secs(15),
        |r| {
            r["total_failed"].as_u64() == Some(1)
                && r["backlog"]["unacked_count"].as_u64() == Some(1)
                && r["backlog"]["oldest_unacked_at_unix_ms"].as_u64().is_some()
        },
    );
    assert_eq!(row1["total_delivered"].as_u64(), Some(0));
    assert_eq!(socks_connects.load(Ordering::Acquire), 1);

    let bodies_after_1 = received_bodies.lock().unwrap().clone();
    assert_eq!(bodies_after_1.len(), 1);
    let first_event: Value = serde_json::from_str(&bodies_after_1[0]).unwrap();
    let original_id = first_event["event_id"]
        .as_str()
        .expect("original event_id")
        .to_owned();
    assert_eq!(first_event["event_type"], "flow.completed");

    // Shut down process #1 during the 15s backoff window.
    let stderr_1 = stop_and_assert_clean_exit(proc1, &stderr_1_path);
    assert!(
        !stderr_1.contains("component runtime owner is not installed by the host"),
        "process #1 emitted premature startup owner error:\n{stderr_1}"
    );
    assert!(
        fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "dead letter must remain empty after process #1 shutdown"
    );
    #[cfg(unix)]
    let _ = fs::remove_file(&control_socket);

    // Start process #2 with the exact same config, ports, proxy, outbox, and receiver.
    let mut proc2 = spawn_zero_process(
        Some(status_port),
        &control_socket,
        &config_path,
        &stderr_2_path,
    );
    wait_for_child_started(&mut proc2.0, &stderr_2_path);

    let row2 = wait_for_sink_row(
        status_port,
        "zboard-telemetry",
        Duration::from_secs(15),
        |r| {
            r["total_delivered"].as_u64() == Some(1)
                && r["backlog"]["unacked_count"].as_u64() == Some(0)
        },
    );
    assert_eq!(
        row2["total_failed"].as_u64(),
        Some(0),
        "process #2 must not burn an attempt before proxy readiness: {row2}"
    );
    assert!(
        row2["backlog"].get("oldest_unacked_at_unix_ms").is_none(),
        "cleared backlog must omit oldest_unacked_at_unix_ms: {row2}"
    );
    assert_eq!(row2["egress"]["actual_egress"].as_str(), Some("primary"));
    assert_eq!(row2["egress"]["fallback_active"].as_bool(), Some(false));
    assert_eq!(socks_connects.load(Ordering::Acquire), 2);

    let bodies_after_2 = received_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies_after_2.len(),
        2,
        "process #2 must send real HTTPS retry POST through SOCKS5"
    );
    let retry_event: Value = serde_json::from_str(&bodies_after_2[1]).unwrap();
    assert_eq!(
        retry_event["event_id"].as_str(),
        Some(original_id.as_str()),
        "retried event must preserve the exact original event_id"
    );
    assert_eq!(
        bodies_after_1[0], bodies_after_2[1],
        "retried request payload must match the original event body"
    );
    assert!(
        fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "dead letter must stay empty after restarted delivery succeeds"
    );

    let stderr_2 = stop_and_assert_clean_exit(proc2, &stderr_2_path);
    assert!(
        !stderr_2.contains("component runtime owner is not installed by the host"),
        "process #2 must not attempt detour delivery before zero-proxy started:\n{stderr_2}"
    );
    #[cfg(unix)]
    let _ = fs::remove_file(&control_socket);

    socks_task.abort();
    receiver_task.abort();
    echo_task.abort();
}

#[test]
fn real_zero_process_cold_start_engine_started_waits_for_proxy_detour_readiness() {
    let _lock = acquire_port_lock();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let (socks_addr, socks_connects, socks_task) = rt.block_on(spawn_socks5_proxy());
    let (receiver_addr, received_bodies, receiver_task) = rt.block_on(spawn_https_receiver(false));

    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("zero-cold.json");
    let outbox_path = dir.path().join("outbox.jsonl");
    let dead_letter_path = dir.path().join("dead-letter.jsonl");
    let stderr_path = dir.path().join("zero-cold.stderr.log");
    let control_socket = control_socket_path("detour-cold");

    let (proc, _inbound_port, status_port) = spawn_zero_started_with_status(
        &control_socket,
        &config_path,
        &stderr_path,
        |inbound_port| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "socks-in",
                    "listen": { "address": "127.0.0.1", "port": inbound_port },
                    "protocol": { "type": "socks5" }
                }],
                "outbounds": [{
                    "tag": "primary",
                    "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_addr.port() }
                }],
                "outbound_groups": [{
                    "tag": "pick",
                    "type": "selector",
                    "outbounds": ["primary"],
                    "default": "primary"
                }],
                "route": { "rules": [], "final": { "type": "direct" } },
                "api": {
                    "outbox_path": outbox_path.display().to_string(),
                    "dead_letter_path": dead_letter_path.display().to_string(),
                    "dispatcher": {
                        "max_retry_attempts": 1,
                        "exhausted_delivery_policy": "dead_letter",
                        "retry_initial_delay_ms": 15000,
                        "retry_max_delay_ms": 15000,
                        "webhook_timeout_ms": 3000,
                        "outbox_min_free_bytes": 1,
                        "outbox_min_free_percent": 1
                    },
                    "event_sinks": [{
                        "type": "webhook",
                        "tag": "cold-telemetry",
                        "url": format!("https://127.0.0.1:{}/api/zero/events", receiver_addr.port()),
                        "events": ["engine.started"],
                        "allow_insecure": true,
                        "detour": "pick",
                        "fallback_direct": false
                    }]
                }
            })
        },
    );

    let row = wait_for_sink_row(
        status_port,
        "cold-telemetry",
        Duration::from_secs(15),
        |r| {
            r["total_delivered"].as_u64() == Some(1)
                && r["backlog"]["unacked_count"].as_u64() == Some(0)
        },
    );
    assert_eq!(row["total_failed"].as_u64(), Some(0));
    assert_eq!(row["egress"]["actual_egress"].as_str(), Some("primary"));
    assert_eq!(row["egress"]["fallback_active"].as_bool(), Some(false));
    assert_eq!(socks_connects.load(Ordering::Acquire), 1);

    let bodies = received_bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    let started_event: Value = serde_json::from_str(&bodies[0]).unwrap();
    assert_eq!(started_event["event_type"], "engine.started");
    assert!(
        fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "cold-start engine.started must not dead-letter"
    );

    let stderr = stop_and_assert_clean_exit(proc, &stderr_path);
    assert!(
        !stderr.contains("component runtime owner is not installed by the host"),
        "cold-start must not attempt detour delivery before zero-proxy started:\n{stderr}"
    );
    #[cfg(unix)]
    let _ = fs::remove_file(&control_socket);

    socks_task.abort();
    receiver_task.abort();
}

#[test]
fn real_zero_process_no_outbox_tight_budget_dual_sink_both_orders_drain_engine_stopped_cleanly() {
    let _lock = acquire_port_lock();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    for webhook_first in [true, false] {
        let (socks_addr, socks_connects, socks_task) = rt.block_on(spawn_socks5_proxy());
        let (receiver_addr, received_bodies, receiver_task) =
            rt.block_on(spawn_https_receiver(false));

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("zero-no-outbox.json");
        let audit_path = dir.path().join("audit.jsonl");
        let dead_letter_path = dir.path().join("dead-letter.jsonl");
        let stderr_path = dir.path().join("zero-no-outbox.stderr.log");
        let control_socket = control_socket_path(if webhook_first {
            "detour-stop-wh-first"
        } else {
            "detour-stop-jsonl-first"
        });

        let webhook_sink = serde_json::json!({
            "type": "webhook",
            "tag": "detour-stop-webhook",
            "url": format!("https://127.0.0.1:{}/api/zero/events", receiver_addr.port()),
            "events": ["engine.stopped"],
            "allow_insecure": true,
            "detour": "pick",
            "fallback_direct": false
        });
        let jsonl_sink = serde_json::json!({
            "type": "jsonl",
            "tag": "audit-stop-jsonl",
            "path": audit_path.display().to_string(),
            "events": ["engine.stopped"]
        });
        let sinks = if webhook_first {
            vec![webhook_sink, jsonl_sink]
        } else {
            vec![jsonl_sink, webhook_sink]
        };

        let (proc, _inbound_port) = spawn_zero_started_ipc_only(
            &control_socket,
            &config_path,
            &stderr_path,
            |inbound_port| {
                serde_json::json!({
                    "inbounds": [{
                        "tag": "socks-in",
                        "listen": { "address": "127.0.0.1", "port": inbound_port },
                        "protocol": { "type": "socks5" }
                    }],
                    "outbounds": [{
                        "tag": "primary",
                        "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_addr.port() }
                    }],
                    "outbound_groups": [{
                        "tag": "pick",
                        "type": "selector",
                        "outbounds": ["primary"],
                        "default": "primary"
                    }],
                    "route": { "rules": [], "final": { "type": "direct" } },
                    "api": {
                        "dead_letter_path": dead_letter_path.display().to_string(),
                        "dispatcher": {
                            "max_in_memory_delivery_bytes": 512,
                            "max_retry_attempts": 1,
                            "exhausted_delivery_policy": "dead_letter",
                            "retry_initial_delay_ms": 100,
                            "retry_max_delay_ms": 100,
                            "webhook_timeout_ms": 3000
                        },
                        "event_sinks": sinks
                    }
                })
            },
        );

        thread::sleep(Duration::from_millis(200));
        let stop_started = Instant::now();
        let stderr = stop_and_assert_clean_exit(proc, &stderr_path);
        assert!(
            stop_started.elapsed() < Duration::from_secs(5),
            "shutdown drain hung (webhook_first={webhook_first}): elapsed={:?}\n{stderr}",
            stop_started.elapsed()
        );
        assert!(
            stderr.contains("zero-proxy stopped"),
            "expected zero-proxy stopped in stderr:\n{stderr}"
        );
        #[cfg(unix)]
        let _ = fs::remove_file(&control_socket);

        assert_eq!(
            received_bodies.lock().unwrap().len(),
            0,
            "stopped proxy must not bypass detour to POST engine.stopped (webhook_first={webhook_first})"
        );
        assert_eq!(socks_connects.load(Ordering::Acquire), 0);

        let audit_events = read_jsonl_values(&audit_path);
        let dead_letter_events = read_jsonl_values(&dead_letter_path);
        assert_eq!(
            audit_events.len(),
            1,
            "JSONL must record engine.stopped (webhook_first={webhook_first}): {audit_events:?}"
        );
        assert_eq!(
            dead_letter_events.len(),
            1,
            "dead letter must record terminal detour engine.stopped (webhook_first={webhook_first}): {dead_letter_events:?}"
        );
        assert_eq!(audit_events[0]["event_type"], "engine.stopped");
        assert_eq!(
            dead_letter_events[0]["original_event"]["event_type"],
            "engine.stopped"
        );
        assert_eq!(
            audit_events[0]["event_id"], dead_letter_events[0]["original_event"]["event_id"],
            "JSONL and dead-letter must share exact engine.stopped event_id (webhook_first={webhook_first})"
        );

        socks_task.abort();
        receiver_task.abort();
    }
}

#[test]
fn real_zero_process_no_outbox_inflight_flow_shutdown_both_orders_reconcile_same_id_terminal_state()
{
    let _lock = acquire_port_lock();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    for webhook_first in [true, false] {
        let (socks_addr, socks_connects, socks_task) = rt.block_on(spawn_socks5_proxy());
        let (receiver_addr, received_bodies, receiver_task) =
            rt.block_on(spawn_https_receiver(false));
        let (echo_addr, echo_task) = rt.block_on(spawn_echo_server());

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("zero-inflight.json");
        let audit_path = dir.path().join("audit.jsonl");
        let dead_letter_path = dir.path().join("dead-letter.jsonl");
        let stderr_path = dir.path().join("zero-inflight.stderr.log");
        let control_socket = control_socket_path(if webhook_first {
            "detour-inflight-wh-first"
        } else {
            "detour-inflight-jsonl-first"
        });

        let webhook_sink = serde_json::json!({
            "type": "webhook",
            "tag": "detour-inflight-webhook",
            "url": format!("https://127.0.0.1:{}/api/zero/events", receiver_addr.port()),
            "events": ["engine.started", "flow.completed"],
            "allow_insecure": true,
            "detour": "pick",
            "fallback_direct": false
        });
        let jsonl_sink = serde_json::json!({
            "type": "jsonl",
            "tag": "audit-inflight-jsonl",
            "path": audit_path.display().to_string(),
            "events": ["engine.started", "flow.completed"]
        });
        let sinks = if webhook_first {
            vec![webhook_sink, jsonl_sink]
        } else {
            vec![jsonl_sink, webhook_sink]
        };

        let (mut proc, inbound_port) = spawn_zero_started_ipc_only(
            &control_socket,
            &config_path,
            &stderr_path,
            |inbound_port| {
                serde_json::json!({
                    "inbounds": [{
                        "tag": "socks-in",
                        "listen": { "address": "127.0.0.1", "port": inbound_port },
                        "protocol": { "type": "socks5" }
                    }],
                    "outbounds": [{
                        "tag": "primary",
                        "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_addr.port() }
                    }],
                    "outbound_groups": [{
                        "tag": "pick",
                        "type": "selector",
                        "outbounds": ["primary"],
                        "default": "primary"
                    }],
                    "route": { "rules": [], "final": { "type": "direct" } },
                    "api": {
                        "dead_letter_path": dead_letter_path.display().to_string(),
                        "dispatcher": {
                            "max_in_memory_delivery_bytes": 4096,
                            "max_retry_attempts": 1,
                            "exhausted_delivery_policy": "dead_letter",
                            "retry_initial_delay_ms": 100,
                            "retry_max_delay_ms": 100,
                            "webhook_timeout_ms": 3000
                        },
                        "event_sinks": sinks
                    }
                })
            },
        );

        // Wait until engine.started is delivered via primary SOCKS5 and recorded in JSONL.
        let started_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < started_deadline {
            if received_bodies.lock().unwrap().len() == 1
                && read_jsonl_values(&audit_path).len() == 1
            {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            received_bodies.lock().unwrap().len(),
            1,
            "engine.started must be POSTed via primary proxy (webhook_first={webhook_first})"
        );
        assert_eq!(socks_connects.load(Ordering::Acquire), 1);

        // Open 4096-byte bidirectional echo flow and keep the TCP connection active across shutdown.
        let mut active_client = socks5_echo_4096_keep_open(inbound_port, echo_addr);
        active_client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let stop_started = Instant::now();
        drop(proc.0.stdin.take());

        // Active client observes EOF as proxy tears down listeners.
        let mut eof_buf = [0u8; 16];
        let eof_read = active_client.read(&mut eof_buf);
        assert!(
            matches!(eof_read, Ok(0) | Err(_)),
            "expected EOF/close on active SOCKS5 flow during shutdown: {eof_read:?}"
        );
        drop(active_client);

        let stderr = stop_and_assert_clean_exit(proc, &stderr_path);
        assert!(
            stop_started.elapsed() < Duration::from_secs(5),
            "in-flight shutdown drain hung (webhook_first={webhook_first}): elapsed={:?}\n{stderr}",
            stop_started.elapsed()
        );
        #[cfg(unix)]
        let _ = fs::remove_file(&control_socket);

        let bodies = received_bodies.lock().unwrap().clone();
        assert_eq!(
            bodies.len(),
            1,
            "only engine.started should be POSTed; post-shutdown flow.completed must not bypass detour (webhook_first={webhook_first})"
        );
        assert_eq!(socks_connects.load(Ordering::Acquire), 1);
        let started_post: Value = serde_json::from_str(&bodies[0]).unwrap();
        assert_eq!(started_post["event_type"], "engine.started");

        let audit_events = read_jsonl_values(&audit_path);
        let dead_letter_events = read_jsonl_values(&dead_letter_path);
        assert_eq!(
            audit_events.len(),
            2,
            "JSONL must contain engine.started and flow.completed (webhook_first={webhook_first}): {audit_events:?}"
        );
        assert_eq!(audit_events[0]["event_type"], "engine.started");
        assert_eq!(audit_events[0]["event_id"], started_post["event_id"]);
        assert_eq!(audit_events[1]["event_type"], "flow.completed");

        assert_eq!(
            dead_letter_events.len(),
            1,
            "dead letter must contain terminal flow.completed (webhook_first={webhook_first}): {dead_letter_events:?}"
        );
        assert_eq!(
            dead_letter_events[0]["original_event"]["event_type"],
            "flow.completed"
        );
        assert_eq!(
            audit_events[1]["event_id"], dead_letter_events[0]["original_event"]["event_id"],
            "JSONL and dead-letter must share exact flow.completed event_id (webhook_first={webhook_first})"
        );

        socks_task.abort();
        receiver_task.abort();
        echo_task.abort();
    }
}
