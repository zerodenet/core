use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tracing_subscriber::fmt::MakeWriter;
use zero_api::{
    event_type, CommandRequest, CommandService, DiagnosticsProbeOutboundCommand, EventFilter,
    EventSource,
};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle};

#[tokio::test]
async fn diagnostic_requires_an_http_status_line_and_accepts_fragmented_responses() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for pieces in [
            &[&b"HTTP/1.1 2X4 Invalid\r\n\r\n"[..]][..],
            &[&b"HTTP/1.1 100 Continue\r\n\r\n"[..]][..],
            &[&b"HTTP/1.1 103 Early Hints\r\n\r\n"[..]][..],
            &[
                &b"HTTP/1.1 103 Early Hints\r\nLink: </style>\r\n\r"[..],
                b"\nHT",
                b"TP/1.1 204 No Content\r\n\r\n",
            ][..],
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Consume the whole request before closing. Dropping a socket
            // with unread request bytes can reset the peer on macOS.
            let mut head = [0; 512];
            let mut used = 0;
            while !head[..used].ends_with(b"\r\n\r\n") {
                let read = socket.read(&mut head[used..]).await.unwrap();
                assert!(read > 0, "expected complete probe HEAD");
                used += read;
            }
            assert!(head[..used].starts_with(b"HEAD "));
            for piece in pieces {
                socket.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });
    let config = RuntimeConfig::parse(
        r#"{
        "outbounds": [{ "tag": "node", "protocol": { "type": "direct" } }],
        "route": { "final": { "type": "direct" } }
    }"#,
    )
    .unwrap();
    let proxy = Proxy::new(config).unwrap();
    for (path, expected) in [
        ("malformed", "invalid outbound probe HTTP response"),
        ("100-only", "before a final HTTP response"),
        ("103-only", "before a final HTTP response"),
    ] {
        let rejected = proxy
            .probe_outbound_single("node", &format!("http://{address}/{path}"))
            .await
            .unwrap_err();
        assert!(
            rejected.to_string().contains(expected),
            "{path}: {rejected}"
        );
    }
    proxy
        .probe_outbound_single("node", &format!("http://{address}/valid"))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnostic_outbound_probe_does_not_mutate_urltest_policy() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind probe server");
    let port = listener.local_addr().expect("probe address").port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept probe");
        let mut request = [0_u8; 512];
        let _ = socket.read(&mut request).await;
        tokio::io::AsyncWriteExt::write_all(
            &mut socket,
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .expect("write probe response");
    });
    let url = format!("http://127.0.0.1:{port}/generate_204");
    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "inbounds": [],
            "outbounds": [
                {{ "tag": "node-a", "protocol": {{ "type": "direct" }} }},
                {{ "tag": "node-b", "protocol": {{ "type": "direct" }} }}
            ],
            "outbound_groups": [{{
                "tag": "auto",
                "type": "url_test",
                "outbounds": ["node-a", "node-b"],
                "url": "{url}",
                "interval_seconds": 3600,
                "tolerance_ms": 50
            }}],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let engine = proxy.engine().clone();
    let before = engine.export_status().config.outbound_groups;
    let subscriber = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe to policy probes");
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy);

    let response = tokio::task::block_in_place(|| {
        handle.execute(CommandRequest::DiagnosticsProbeOutbound(
            DiagnosticsProbeOutboundCommand {
                target_tag: "node-a".to_owned(),
                url: Some(url),
                operation_id: Some("isolated-diagnostic".to_owned()),
            },
        ))
    })
    .expect("execute outbound diagnostic");
    let result = response.result.expect("diagnostic result");

    assert_eq!(result["operation_kind"], "diagnostic_outbound");
    assert_eq!(result["terminal_status"], "succeeded");
    assert_eq!(result["reachable"], true);
    assert_eq!(result["timeout_ms"], 5_000);
    assert_eq!(engine.export_status().config.outbound_groups, before);
    assert!(
        subscriber.try_recv().is_none(),
        "single-outbound diagnostics must not emit policy.probe.completed"
    );
    assert!(!result.to_string().to_ascii_lowercase().contains("urltest"));
    server.await.expect("probe server task");
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnostic_outbound_failure_has_stable_code_and_correlated_core_logs() {
    let (handle, engine) = diagnostic_handle();
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(BufferMakeWriter {
            buffer: buffer.clone(),
        })
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .compact()
        .finish();

    // Other tests exercise the same tracing callsites concurrently. Use one
    // process-wide subscriber so callsite interest is consistent on all threads.
    tracing::subscriber::set_global_default(subscriber)
        .expect("install diagnostic test subscriber");
    let response = tokio::task::block_in_place(|| {
        handle.execute(CommandRequest::DiagnosticsProbeOutbound(
            DiagnosticsProbeOutboundCommand {
                target_tag: "direct".to_owned(),
                url: Some("https://example.com/generate_204".to_owned()),
                operation_id: Some("diagnostic-log-1".to_owned()),
            },
        ))
    })
    .expect("execute invalid outbound diagnostic");
    let result = response.result.expect("diagnostic result");

    assert_eq!(result["operation_id"], "diagnostic-log-1");
    assert_eq!(result["core_instance_id"], engine.core_instance_id());
    assert_eq!(result["operation_kind"], "diagnostic_outbound");
    assert_eq!(result["terminal_status"], "failed");
    assert_eq!(result["reachable"], false);
    assert_eq!(result["error_code"], "invalid_probe_url");
    assert_eq!(result["timeout_ms"], 5_000);
    assert!(!result.to_string().to_ascii_lowercase().contains("urltest"));

    let logs = String::from_utf8(buffer.lock().expect("log buffer lock").clone())
        .expect("utf-8 diagnostic logs");
    let logs = logs
        .lines()
        .filter(|line| line.contains("operation_id=\"diagnostic-log-1\""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        logs.contains("method=\"diagnostics.probe_outbound\""),
        "{logs}"
    );
    assert!(logs.contains("operation_id=\"diagnostic-log-1\""), "{logs}");
    assert!(logs.contains("phase=\"started\""), "{logs}");
    assert!(logs.contains("phase=\"completed\""), "{logs}");
    assert!(logs.contains("error_code=\"invalid_probe_url\""), "{logs}");
    assert!(logs.contains("timeout_ms=5000"), "{logs}");
    assert!(!logs.to_ascii_lowercase().contains("urltest"), "{logs}");
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnostic_outbound_timeout_is_neutral_and_reports_limit() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled probe server");
    let port = listener.local_addr().expect("probe address").port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept probe");
        let mut request = [0_u8; 512];
        let _ = socket.read(&mut request).await;
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    });
    let (handle, _) = diagnostic_handle();

    let response = tokio::task::block_in_place(|| {
        handle.execute(CommandRequest::DiagnosticsProbeOutbound(
            DiagnosticsProbeOutboundCommand {
                target_tag: "direct".to_owned(),
                url: Some(format!("http://127.0.0.1:{port}/stalled")),
                operation_id: Some("diagnostic-timeout-1".to_owned()),
            },
        ))
    })
    .expect("execute stalled outbound diagnostic");
    let result = response.result.expect("diagnostic result");

    assert_eq!(result["terminal_status"], "failed");
    assert_eq!(result["reachable"], false);
    assert_eq!(result["error_code"], "probe_timeout");
    assert_eq!(result["timeout_ms"], 5_000);
    assert!(result["error"]
        .as_str()
        .expect("error message")
        .contains("outbound latency probe timed out after 5000 ms"));
    assert!(!result.to_string().to_ascii_lowercase().contains("urltest"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_component_preserves_existing_refused_probe_code() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let (handle, _) = diagnostic_handle();
    let response = tokio::task::block_in_place(|| {
        handle.execute(CommandRequest::DiagnosticsProbeOutbound(
            DiagnosticsProbeOutboundCommand {
                target_tag: "direct".into(),
                url: Some(format!("http://127.0.0.1:{port}/probe")),
                operation_id: Some("direct-component-refused".into()),
            },
        ))
    })
    .unwrap();
    let result = response.result.unwrap();
    assert_eq!(result["error_code"], "connection_failed", "{result}");
    assert_eq!(result["terminal_status"], "failed");
    assert_eq!(result["reachable"], false);
    assert!(result["error"]
        .as_str()
        .unwrap()
        .contains("failed to connect direct target"));
}

#[tokio::test(flavor = "multi_thread")]
async fn default_end_to_end_probe_sends_one_close_request_and_reports_cold_sample() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut chunk = [0_u8; 128];
            let read = socket.read(&mut chunk).await.unwrap();
            assert!(read > 0, "expected complete probe HEAD");
            head.extend_from_slice(&chunk[..read]);
        }
        assert!(head.starts_with(b"HEAD /generate_204 "), "{head:?}");
        assert!(head.ends_with(b"Connection: close\r\n\r\n"), "{head:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        // The default mode must not send a second HEAD on this tunnel. A reset
        // after the probe drops unread bytes is fine; extra request bytes are
        // not.
        let mut trailing = [0_u8; 64];
        if let Ok(read) = socket.read(&mut trailing).await {
            assert_eq!(read, 0, "second request: {:?}", &trailing[..read]);
        }
    });
    let (handle, _) = diagnostic_handle();
    let result = probe_result(
        &handle,
        "direct",
        format!("http://{address}/generate_204"),
        "diag-end-to-end",
    );

    assert_eq!(result["terminal_status"], "succeeded", "{result}");
    assert_eq!(result["latency_kind"], "end_to_end", "{result}");
    assert_eq!(result["cold_latency_ms"], result["latency_ms"], "{result}");
    assert!(result["transport_setup_ms"].is_u64(), "{result}");
    assert!(result["admission_wait_ms"].is_u64(), "{result}");
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn unified_latency_test_mode_reuses_the_established_tunnel_for_the_reported_sample() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut first = Vec::new();
        while !first.ends_with(b"\r\n\r\n") {
            let mut chunk = [0_u8; 128];
            let read = socket.read(&mut chunk).await.unwrap();
            assert!(read > 0, "expected first probe HEAD");
            first.extend_from_slice(&chunk[..read]);
        }
        assert!(
            first.ends_with(b"Connection: keep-alive\r\n\r\n"),
            "{first:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let mut second = Vec::new();
        while !second.ends_with(b"\r\n\r\n") {
            let mut chunk = [0_u8; 128];
            let read = socket.read(&mut chunk).await.unwrap();
            assert!(read > 0, "expected second probe HEAD on the same tunnel");
            second.extend_from_slice(&chunk[..read]);
        }
        assert!(second.starts_with(b"HEAD /generate_204 "), "{second:?}");
        assert!(second.ends_with(b"Connection: close\r\n\r\n"), "{second:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        // Nothing may follow the second response; a reset is benign.
        let mut trailing = [0_u8; 64];
        if let Ok(read) = socket.read(&mut trailing).await {
            assert_eq!(read, 0, "third request: {:?}", &trailing[..read]);
        }
    });
    let (handle, _) = diagnostic_handle_for(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } },
            "runtime": { "latency_test_mode": "unified" }
        }"#,
    );
    let result = probe_result(
        &handle,
        "direct",
        format!("http://{address}/generate_204"),
        "diag-unified",
    );

    assert_eq!(result["terminal_status"], "succeeded", "{result}");
    assert_eq!(result["latency_kind"], "unified", "{result}");
    assert!(result["cold_latency_ms"].is_u64(), "{result}");
    assert!(result["latency_ms"].is_u64(), "{result}");
    server.await.unwrap();
}

const ALLOWED_FAILURE_STAGES: &[&str] = &[
    "resolve_node",
    "connect_socket",
    "protocol",
    "http",
    "protect",
];

const ALLOWED_DIAL_OPERATIONS: &[&str] = &[
    "resolve_node",
    "resolve_direct_target",
    "select_egress",
    "validate_dial_policy",
    "create_socket",
    "protect_socket",
    "bind_source",
    "bind_interface",
    "connect_socket",
    "configure_socket",
    "connect_timeout",
    "target_capacity",
];

/// Every reported diagnostic token is a fixed enum value; a peer address, node
/// hostname, credential or raw error text can never survive this assertion.
fn assert_sanitized_diagnostic_fields(result: &serde_json::Value, canaries: &[&str]) {
    let stage = result["failure_stage"]
        .as_str()
        .unwrap_or_else(|| panic!("expected failure_stage string in {result}"));
    assert!(
        ALLOWED_FAILURE_STAGES.contains(&stage),
        "unexpected failure_stage `{stage}` in {result}"
    );
    if let Some(operation) = result.get("dial_operation") {
        let operation = operation
            .as_str()
            .unwrap_or_else(|| panic!("dial_operation must be a string: {result}"));
        assert!(
            ALLOWED_DIAL_OPERATIONS.contains(&operation),
            "unexpected dial_operation `{operation}` in {result}"
        );
    }
    for field in ["failure_stage", "dial_operation", "dial_io_kind"] {
        if let Some(value) = result.get(field).and_then(serde_json::Value::as_str) {
            for canary in canaries {
                assert!(
                    !value.contains(canary),
                    "sanitized field `{field}` leaked canary `{canary}`: `{value}`"
                );
            }
        }
    }
}

#[cfg(feature = "socks5")]
#[tokio::test(flavor = "multi_thread")]
async fn diagnostic_failure_stage_connect_socket_is_classified_and_sanitized() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);

    // A real closed node port: the proxy-node dial records the establish stage
    // before any protocol handshake, so this is a genuine connect_socket
    // failure rather than a text-derived guess.
    let (handle, _) = diagnostic_handle_for(&format!(
        r#"{{
            "inbounds": [],
            "outbounds": [{{
                "tag": "node-socks",
                "protocol": {{ "type": "socks5", "server": "127.0.0.1", "port": {closed_port} }}
            }}],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ));
    let result = probe_result(
        &handle,
        "node-socks",
        "http://198.51.100.10/generate_204".to_owned(),
        "diag-stage-connect-socket",
    );

    assert_eq!(result["terminal_status"], "failed", "{result}");
    assert_eq!(result["failure_stage"], "connect_socket", "{result}");
    assert_eq!(result["dial_operation"], "connect_socket", "{result}");
    assert_eq!(result["dial_io_kind"], "connection_refused", "{result}");
    let closed_port_text = closed_port.to_string();
    assert_sanitized_diagnostic_fields(
        &result,
        &["127.0.0.1", closed_port_text.as_str(), "198.51.100.10"],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnostic_failure_stage_http_is_classified_and_sanitized() {
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind malformed HTTP fixture");
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 512];
        let read = socket.read(&mut request).await.unwrap();
        assert!(read > 0);
        socket
            .write_all(b"HTTP/1.1 2X4 Malformed canary-http.invalid\r\n\r\n")
            .await
            .unwrap();
    });
    let (handle, _) = diagnostic_handle();
    let result = probe_result(
        &handle,
        "direct",
        format!("http://{address}/generate_204"),
        "diag-stage-http",
    );

    assert_eq!(result["terminal_status"], "failed", "{result}");
    assert_eq!(result["failure_stage"], "http", "{result}");
    assert!(result.get("dial_operation").is_none(), "{result}");
    assert_eq!(result["dial_io_kind"], "invalid_data", "{result}");
    assert_sanitized_diagnostic_fields(&result, &["canary-http.invalid", "127.0.0.1"]);
    server.await.unwrap();
}

#[cfg(all(unix, feature = "socks5"))]
#[tokio::test(flavor = "multi_thread")]
async fn diagnostic_failure_stage_protect_is_classified_and_sanitized() {
    use zero_proxy::{RawSocketDescriptor, SocketProtector};

    struct DenyingProtector;
    impl SocketProtector for DenyingProtector {
        fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "canary-protect-error 203.0.113.42 denied",
            ))
        }
    }

    const CANARY_IP: &str = "203.0.113.42";
    let (handle, _) = diagnostic_handle_for(&format!(
        r#"{{
            "inbounds": [],
            "outbounds": [{{
                "tag": "node-protect",
                "protocol": {{ "type": "socks5", "server": "{CANARY_IP}", "port": 1080 }}
            }}],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ));
    handle
        .set_socket_protector(Some(Arc::new(DenyingProtector)))
        .unwrap();
    let result = probe_result(
        &handle,
        "node-protect",
        "http://203.0.113.20/generate_204".to_owned(),
        "diag-stage-protect",
    );

    assert_eq!(result["terminal_status"], "failed", "{result}");
    assert_eq!(result["failure_stage"], "protect", "{result}");
    assert_eq!(result["dial_operation"], "protect_socket", "{result}");
    assert_eq!(result["dial_io_kind"], "permission_denied", "{result}");
    assert_sanitized_diagnostic_fields(&result, &[CANARY_IP, "canary-protect-error"]);
}

fn probe_result(
    handle: &ProxyHandle,
    target_tag: &str,
    url: String,
    operation_id: &str,
) -> serde_json::Value {
    let command = DiagnosticsProbeOutboundCommand {
        target_tag: target_tag.to_owned(),
        url: Some(url),
        operation_id: Some(operation_id.to_owned()),
    };
    tokio::task::block_in_place(|| {
        handle
            .execute(CommandRequest::DiagnosticsProbeOutbound(command))
            .expect("execute outbound diagnostic")
    })
    .result
    .expect("diagnostic result")
}

fn diagnostic_handle() -> (ProxyHandle, zero_engine::Engine) {
    diagnostic_handle_for(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
}

fn diagnostic_handle_for(config: &str) -> (ProxyHandle, zero_engine::Engine) {
    let config = RuntimeConfig::parse(config).expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let engine = proxy.engine().clone();
    (
        ProxyHandle::new(EngineHandle::new(engine.clone()), proxy),
        engine,
    )
}

#[derive(Clone)]
struct BufferMakeWriter {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl<'a> MakeWriter<'a> for BufferMakeWriter {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter {
            buffer: self.buffer.clone(),
        }
    }
}

struct BufferWriter {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer
            .lock()
            .expect("log buffer lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
