//! Integration tests for `diagnostics.probe_tcp_half_close`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;
#[cfg(feature = "shadowsocks")]
use zero_api::{event_type, EventFilter, EventSource};
use zero_api::{CommandRequest, CommandService, DiagnosticsProbeTcpHalfCloseCommand};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_platform_tokio::contract::CancellationToken;
use zero_proxy::{Proxy, ProxyHandle};

async fn reserve_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve ephemeral port");
    listener.local_addr().expect("reserved addr").port()
}

async fn wait_for_local_port(port: u16) {
    timeout(Duration::from_secs(5), async {
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("listener did not become ready in time");
}

#[derive(Clone, Copy)]
enum HalfCloseServerMode {
    Compliant,
    EarlyReplyBeforeEof,
    PlainOkInsteadOfEofAck,
    EofConfirmedFalse,
    PrematureEofAfterFin,
    StallAfterEof,
    FailControlWithEof,
}

fn parse_commit_nonce(rest: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(rest).ok()?;
    let line = text.lines().next()?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() == 2 && parts[0] == "COMMIT" {
        Some(parts[1].to_owned())
    } else {
        None
    }
}

async fn spawn_controlled_half_close_server(
    mode: HalfCloseServerMode,
) -> (
    std::net::SocketAddr,
    Arc<AtomicBool>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind controlled half-close server");
    let addr = listener.local_addr().expect("server local_addr");
    let eof_confirmed = Arc::new(AtomicBool::new(false));
    let connections = Arc::new(AtomicUsize::new(0));
    let eof_flag = eof_confirmed.clone();
    let conn_count = connections.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            conn_count.fetch_add(1, Ordering::SeqCst);
            let eof_flag = eof_flag.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let head_bytes = line.len();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() != 3 || parts[0] != "ZERO-HALF-CLOSE/1" {
                    return;
                }
                let kind = parts[1].to_owned();
                let nonce = parts[2].to_owned();
                match kind.as_str() {
                    "CONTROL" => {
                        if matches!(mode, HalfCloseServerMode::FailControlWithEof) {
                            return;
                        }
                        let mut socket = reader.into_inner();
                        let response = format!("ZERO-HALF-CLOSE/1 CONTROL_ACK {nonce}\n");
                        let _ = socket.write_all(response.as_bytes()).await;
                        let _ = socket.flush().await;
                    }
                    "HALF_CLOSE" => match mode {
                        HalfCloseServerMode::EarlyReplyBeforeEof => {
                            let mut socket = reader.into_inner();
                            let response = format!("ZERO-HALF-CLOSE/1 OK HALF_CLOSE {nonce}\n");
                            let _ = socket.write_all(response.as_bytes()).await;
                            let _ = socket.flush().await;
                            let _ = socket.shutdown().await;
                        }
                        HalfCloseServerMode::Compliant => {
                            let mut rest = Vec::new();
                            if reader.read_to_end(&mut rest).await.is_ok() {
                                eof_flag.store(true, Ordering::SeqCst);
                                let total_bytes = head_bytes + rest.len();
                                let Some(commit_nonce) = parse_commit_nonce(&rest) else {
                                    return;
                                };
                                let mut socket = reader.into_inner();
                                let response = format!(
                                    "ZERO-HALF-CLOSE/1 EOF_ACK {nonce} {commit_nonce} rx_bytes={total_bytes} eof_confirmed=true\n"
                                );
                                let _ = socket.write_all(response.as_bytes()).await;
                                let _ = socket.flush().await;
                                let _ = socket.shutdown().await;
                            }
                        }
                        HalfCloseServerMode::PlainOkInsteadOfEofAck => {
                            let mut rest = Vec::new();
                            if reader.read_to_end(&mut rest).await.is_ok() {
                                eof_flag.store(true, Ordering::SeqCst);
                                let mut socket = reader.into_inner();
                                let response = format!("ZERO-HALF-CLOSE/1 OK HALF_CLOSE {nonce}\n");
                                let _ = socket.write_all(response.as_bytes()).await;
                                let _ = socket.flush().await;
                                let _ = socket.shutdown().await;
                            }
                        }
                        HalfCloseServerMode::EofConfirmedFalse => {
                            let mut rest = Vec::new();
                            if reader.read_to_end(&mut rest).await.is_ok() {
                                eof_flag.store(true, Ordering::SeqCst);
                                let total_bytes = head_bytes + rest.len();
                                let Some(commit_nonce) = parse_commit_nonce(&rest) else {
                                    return;
                                };
                                let mut socket = reader.into_inner();
                                let response = format!(
                                    "ZERO-HALF-CLOSE/1 EOF_ACK {nonce} {commit_nonce} rx_bytes={total_bytes} eof_confirmed=false\n"
                                );
                                let _ = socket.write_all(response.as_bytes()).await;
                                let _ = socket.flush().await;
                                let _ = socket.shutdown().await;
                            }
                        }
                        HalfCloseServerMode::PrematureEofAfterFin => {
                            let mut rest = Vec::new();
                            if reader.read_to_end(&mut rest).await.is_ok() {
                                eof_flag.store(true, Ordering::SeqCst);
                            }
                            // Drop immediately without sending any response bytes.
                        }
                        HalfCloseServerMode::StallAfterEof => {
                            let mut rest = Vec::new();
                            if reader.read_to_end(&mut rest).await.is_ok() {
                                eof_flag.store(true, Ordering::SeqCst);
                            }
                            tokio::time::sleep(Duration::from_secs(10)).await;
                        }
                        HalfCloseServerMode::FailControlWithEof => {}
                    },
                    _ => {}
                }
            });
        }
    });

    (addr, eof_confirmed, connections, handle)
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_passes_when_target_replies_after_eof() {
    let (target_addr, eof_confirmed, connections, server) =
        spawn_controlled_half_close_server(HalfCloseServerMode::Compliant).await;

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{target_addr}"
            }},
            "inbounds": [],
            "outbounds": [
                {{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy);

    let response = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "direct-node".to_owned(),
                operation_id: Some("half-close-pass-1".to_owned()),
            },
        ))
        .await
        .expect("execute half-close diagnostic");

    assert!(response.accepted);
    let result = response.result.expect("diagnostic result");
    assert_eq!(result["operation_id"], "half-close-pass-1");
    assert_eq!(result["core_instance_id"], engine.core_instance_id());
    assert_eq!(result["operation_kind"], "diagnostic_tcp_half_close");
    assert_eq!(result["protocol"], "zero-tcp-half-close/v1");
    assert_eq!(result["target_tag"], "direct-node");
    assert_eq!(result["actual_outbound_tag"], "direct-node");
    assert_eq!(result["probe_target"], target_addr.to_string());
    assert_eq!(result["verdict"], "passed");
    assert_eq!(result["terminal_status"], "succeeded");
    assert!(result["failure_stage"].is_null());
    assert!(result["error_code"].is_null());
    assert_eq!(result["control"]["status"], "passed");
    assert_eq!(result["half_close"]["status"], "passed");
    assert_eq!(result["half_close"]["early_response_detected"], false);
    assert_eq!(result["half_close"]["eof_before_response"], false);
    assert_eq!(result["half_close"]["timed_out"], false);
    assert_eq!(result["affects_policy_selection"], false);
    assert_eq!(result["affects_outbound_health"], false);
    assert_eq!(result["bypasses_outbound_health_quarantine"], true);
    assert!(eof_confirmed.load(Ordering::SeqCst));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_rejects_early_response_before_eof() {
    let (target_addr, eof_confirmed, _, server) =
        spawn_controlled_half_close_server(HalfCloseServerMode::EarlyReplyBeforeEof).await;

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "tcp://{target_addr}"
            }},
            "inbounds": [],
            "outbounds": [
                {{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);

    let response = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "direct-node".to_owned(),
                operation_id: Some("half-close-early-1".to_owned()),
            },
        ))
        .await
        .expect("execute half-close diagnostic");

    let result = response.result.expect("diagnostic result");
    assert_eq!(result["verdict"], "failed");
    assert_eq!(result["terminal_status"], "failed");
    assert_eq!(result["failure_stage"], "half_close_before_fin");
    assert_eq!(result["error_code"], "early_response");
    assert_eq!(result["control"]["status"], "passed");
    assert_eq!(result["half_close"]["status"], "failed");
    assert_eq!(result["half_close"]["early_response_detected"], true);
    assert!(!eof_confirmed.load(Ordering::SeqCst));
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_rejects_plain_ok_false_attestation_and_relay_buffered_pre_fin_reply(
) {
    // 1. Plain `OK HALF_CLOSE <nonce>` after EOF must not pass.
    for mode in [
        HalfCloseServerMode::PlainOkInsteadOfEofAck,
        HalfCloseServerMode::EofConfirmedFalse,
    ] {
        let (target_addr, eof_confirmed, _, server) =
            spawn_controlled_half_close_server(mode).await;
        let config = RuntimeConfig::parse(&format!(
            r#"{{
                "runtime": {{
                    "tcp_half_close_probe_target": "{target_addr}"
                }},
                "inbounds": [],
                "outbounds": [
                    {{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}
                ],
                "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
            }}"#
        ))
        .expect("parse config");
        let proxy = Proxy::new(config).expect("build proxy");
        let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);
        let response = handle
            .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
                DiagnosticsProbeTcpHalfCloseCommand {
                    target_tag: "direct-node".to_owned(),
                    operation_id: Some("half-close-invalid-receipt".to_owned()),
                },
            ))
            .await
            .expect("execute diagnostic");
        let result = response.result.expect("result");
        assert_eq!(result["verdict"], "failed", "{result}");
        assert_eq!(result["failure_stage"], "half_close_read");
        assert_eq!(result["error_code"], "invalid_response");
        assert_eq!(result["control"]["status"], "passed");
        assert_eq!(result["half_close"]["status"], "failed");
        assert!(eof_confirmed.load(Ordering::SeqCst));
        server.abort();
    }

    // 2. Relay-buffered pre-FIN reply:
    //    Connection #1 (CONTROL) passes normally.
    //    Connection #2: an intermediary forwards line 1 (`HALF_CLOSE <nonce>`)
    //    to an early-replying target WITHOUT forwarding FIN, reads and buffers
    //    the premature reply, then waits for client COMMIT+FIN, forwards FIN,
    //    and only releases the buffered reply AFTER client FIN. Even though the
    //    reply arrives after client FIN, it lacks the post-guard COMMIT token
    //    and EOF_ACK receipt and MUST fail.
    let (early_target_addr, _, _, early_target) =
        spawn_controlled_half_close_server(HalfCloseServerMode::EarlyReplyBeforeEof).await;
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_task = tokio::spawn(async move {
        let mut conn_idx = 0usize;
        loop {
            let Ok((client_io, _)) = relay_listener.accept().await else {
                break;
            };
            conn_idx += 1;
            let idx = conn_idx;
            tokio::spawn(async move {
                let mut upstream = tokio::net::TcpStream::connect(early_target_addr)
                    .await
                    .unwrap();
                if idx == 1 {
                    let mut client_io = client_io;
                    let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await;
                    return;
                }
                let mut client_reader = BufReader::new(client_io);
                let mut line1 = String::new();
                if client_reader.read_line(&mut line1).await.unwrap_or(0) == 0 {
                    return;
                }
                // Forward only line 1 (no FIN yet) and capture the target's premature reply.
                upstream.write_all(line1.as_bytes()).await.unwrap();
                upstream.flush().await.unwrap();
                let mut buffered_early_reply = Vec::new();
                upstream
                    .read_to_end(&mut buffered_early_reply)
                    .await
                    .unwrap();

                // Now wait until client sends COMMIT + FIN before releasing the buffered reply.
                let mut rest_from_client = Vec::new();
                client_reader
                    .read_to_end(&mut rest_from_client)
                    .await
                    .unwrap();
                let _ = upstream.shutdown().await;
                let mut client_io = client_reader.into_inner();
                let _ = client_io.write_all(&buffered_early_reply).await;
                let _ = client_io.flush().await;
                let _ = client_io.shutdown().await;
            });
        }
    });

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{relay_addr}"
            }},
            "inbounds": [],
            "outbounds": [
                {{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);
    let response = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "direct-node".to_owned(),
                operation_id: Some("half-close-buffered-relay".to_owned()),
            },
        ))
        .await
        .expect("execute diagnostic");
    let result = response.result.expect("result");
    assert_eq!(result["control"]["status"], "passed", "{result}");
    assert_eq!(result["verdict"], "failed", "{result}");
    assert_eq!(result["terminal_status"], "failed");
    assert_eq!(result["failure_stage"], "half_close_read");
    assert_eq!(result["error_code"], "invalid_response");
    assert_eq!(result["half_close"]["status"], "failed");

    relay_task.abort();
    early_target.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_does_not_advance_round_robin_or_nested_load_balance() {
    let (target_addr, _, connections, server) =
        spawn_controlled_half_close_server(HalfCloseServerMode::Compliant).await;

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{target_addr}"
            }},
            "inbounds": [],
            "outbounds": [
                {{ "tag": "a", "protocol": {{ "type": "direct" }} }},
                {{ "tag": "b", "protocol": {{ "type": "direct" }} }}
            ],
            "outbound_groups": [
                {{
                    "tag": "balance",
                    "type": "load_balance",
                    "strategy": "round_robin",
                    "outbounds": ["a", "b"]
                }},
                {{
                    "tag": "nested-selector",
                    "type": "selector",
                    "outbounds": ["balance", "a"],
                    "default": "balance"
                }},
                {{
                    "tag": "nested-fallback",
                    "type": "fallback",
                    "outbounds": ["balance", "a"]
                }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse load-balance config");
    let proxy = Proxy::new(config).expect("build proxy");
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy);

    let pick_business = || {
        let snapshot = engine.runtime_snapshot();
        let target_id = snapshot.plan().target_id("balance").unwrap();
        let (resolved, _plan) = engine
            .resolve_target_id_in_snapshot(&snapshot, target_id)
            .unwrap();
        resolved
            .pin_single()
            .unwrap()
            .single_outbound_tag(snapshot.config())
            .unwrap()
    };

    // Business pick #1 must select "a".
    assert_eq!(pick_business(), "a");

    // Diagnostics targeting round_robin directly or through nested groups must
    // return inconclusive/unsupported_target without advancing the shared cursor.
    for tag in ["balance", "nested-selector", "nested-fallback"] {
        let response = handle
            .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
                DiagnosticsProbeTcpHalfCloseCommand {
                    target_tag: tag.to_owned(),
                    operation_id: Some(format!("lb-readonly-{tag}")),
                },
            ))
            .await
            .expect("execute load-balance diagnostic");
        let result = response.result.expect("result");
        assert_eq!(result["verdict"], "inconclusive", "{tag}: {result}");
        assert_eq!(result["terminal_status"], "inconclusive");
        assert_eq!(result["failure_stage"], "target_resolution");
        assert_eq!(result["error_code"], "unsupported_target");
        assert_eq!(result["control"]["status"], "skipped");
        assert_eq!(result["half_close"]["status"], "skipped");
        assert_eq!(result["affects_policy_selection"], false);
    }

    // Business pick #2 MUST select "b" (proving cursor stayed strictly a -> b).
    assert_eq!(pick_business(), "b");
    assert_eq!(connections.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_reports_premature_eof_neutrally() {
    let (target_addr, eof_confirmed, _, server) =
        spawn_controlled_half_close_server(HalfCloseServerMode::PrematureEofAfterFin).await;

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{target_addr}"
            }},
            "inbounds": [],
            "outbounds": [
                {{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);

    let response = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "direct-node".to_owned(),
                operation_id: Some("half-close-eof-1".to_owned()),
            },
        ))
        .await
        .expect("execute half-close diagnostic");

    let result = response.result.expect("diagnostic result");
    assert_eq!(result["verdict"], "failed");
    assert_eq!(result["terminal_status"], "failed");
    assert_eq!(result["failure_stage"], "half_close_read");
    assert_eq!(result["error_code"], "premature_eof");
    assert_eq!(result["control"]["status"], "passed");
    assert_eq!(result["half_close"]["status"], "failed");
    assert_eq!(result["half_close"]["eof_before_response"], true);
    assert_eq!(result["half_close"]["timed_out"], false);
    assert!(eof_confirmed.load(Ordering::SeqCst));
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_reports_timeout_when_post_eof_reply_stalls() {
    let (target_addr, eof_confirmed, _, server) =
        spawn_controlled_half_close_server(HalfCloseServerMode::StallAfterEof).await;

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{target_addr}"
            }},
            "inbounds": [],
            "outbounds": [
                {{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);

    let response = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "direct-node".to_owned(),
                operation_id: Some("half-close-timeout-1".to_owned()),
            },
        ))
        .await
        .expect("execute half-close diagnostic");

    let result = response.result.expect("diagnostic result");
    assert_eq!(result["verdict"], "failed");
    assert_eq!(result["terminal_status"], "failed");
    assert_eq!(result["failure_stage"], "half_close_read");
    assert_eq!(result["error_code"], "probe_timeout");
    assert_eq!(result["control"]["status"], "passed");
    assert_eq!(result["half_close"]["status"], "failed");
    assert_eq!(result["half_close"]["timed_out"], true);
    assert!(eof_confirmed.load(Ordering::SeqCst));
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_returns_inconclusive_on_missing_config_unknown_tag_and_control_failure(
) {
    // 1. Target not configured.
    let unconfigured = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct-node", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse unconfigured");
    let proxy = Proxy::new(unconfigured).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);
    let response = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "direct-node".to_owned(),
                operation_id: Some("unconfigured-1".to_owned()),
            },
        ))
        .await
        .expect("execute unconfigured diagnostic");
    let result = response.result.expect("result");
    assert_eq!(result["verdict"], "inconclusive");
    assert_eq!(result["terminal_status"], "inconclusive");
    assert_eq!(result["failure_stage"], "configuration");
    assert_eq!(result["error_code"], "target_not_configured");
    assert_eq!(result["control"]["status"], "skipped");
    assert_eq!(result["half_close"]["status"], "skipped");

    // 2. Control failure and unknown tag.
    let (target_addr, _, _, server) =
        spawn_controlled_half_close_server(HalfCloseServerMode::FailControlWithEof).await;
    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{target_addr}"
            }},
            "inbounds": [],
            "outbounds": [{{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse configured");
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);

    let missing = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "no-such-node".to_owned(),
                operation_id: Some("missing-1".to_owned()),
            },
        ))
        .await
        .expect("execute unknown target");
    let missing_result = missing.result.expect("result");
    assert_eq!(missing_result["verdict"], "inconclusive");
    assert_eq!(missing_result["failure_stage"], "target_resolution");
    assert_eq!(missing_result["error_code"], "target_not_found");

    let control_fail = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "direct-node".to_owned(),
                operation_id: Some("control-fail-1".to_owned()),
            },
        ))
        .await
        .expect("execute control failure");
    let control_result = control_fail.result.expect("result");
    assert_eq!(control_result["verdict"], "inconclusive");
    assert_eq!(control_result["terminal_status"], "inconclusive");
    assert_eq!(control_result["failure_stage"], "control_read");
    assert_eq!(control_result["error_code"], "premature_eof");
    assert_eq!(control_result["control"]["status"], "failed");
    assert_eq!(control_result["half_close"]["status"], "skipped");
    server.abort();
}

#[cfg(feature = "shadowsocks")]
#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_pins_single_member_without_failover_or_health_mutation() {
    let (target_addr, _, _, target_server) =
        spawn_controlled_half_close_server(HalfCloseServerMode::Compliant).await;

    // Minimal HTTP 204 endpoint for auto-group's startup probe so the group
    // settles cleanly before we snapshot its state and run our diagnostic.
    let http_probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_probe_port = http_probe_listener.local_addr().unwrap().port();
    let http_probe_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = http_probe_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 512];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    // Member A: Shadowsocks peer that proxies normal traffic and diagnostic
    // CONTROL requests, but drops diagnostic HALF_CLOSE connections right after
    // observing client FIN without emitting any reply.
    let member_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let member_a_port = member_a_listener.local_addr().unwrap().port();
    let member_a_diag_accepts = Arc::new(AtomicUsize::new(0));
    let a_counter = member_a_diag_accepts.clone();
    let member_a_task = tokio::spawn(async move {
        let acceptor = shadowsocks::ShadowsocksInboundTcpAcceptor::new(
            shadowsocks::ShadowsocksInboundProfile::from_config("aes-256-gcm", "diag-secret")
                .unwrap(),
        );
        loop {
            let Ok((io, _)) = member_a_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let a_counter = a_counter.clone();
            tokio::spawn(async move {
                let Ok((dest, _, mut ss_stream)) = acceptor
                    .accept_stream_facts(zero_platform_tokio::TokioSocket::new(io))
                    .await
                else {
                    return;
                };
                if dest.port == target_addr.port() {
                    let n = a_counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        let mut upstream =
                            tokio::net::TcpStream::connect(target_addr).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut ss_stream, &mut upstream).await;
                    } else {
                        // Connection #2: read until client FIN, then drop without sending any reply.
                        let mut drained = Vec::new();
                        let _ = ss_stream.read_to_end(&mut drained).await;
                    }
                } else {
                    let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", dest.port))
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut ss_stream, &mut upstream).await;
                }
            });
        }
    });

    // Member B: healthy backup that MUST NEVER receive any diagnostic traffic.
    let member_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let member_b_port = member_b_listener.local_addr().unwrap().port();
    let member_b_diag_accepts = Arc::new(AtomicUsize::new(0));
    let b_counter = member_b_diag_accepts.clone();
    let member_b_task = tokio::spawn(async move {
        let acceptor = shadowsocks::ShadowsocksInboundTcpAcceptor::new(
            shadowsocks::ShadowsocksInboundProfile::from_config("aes-256-gcm", "diag-secret")
                .unwrap(),
        );
        loop {
            let Ok((io, _)) = member_b_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let b_counter = b_counter.clone();
            tokio::spawn(async move {
                let Ok((dest, _, mut ss_stream)) = acceptor
                    .accept_stream_facts(zero_platform_tokio::TokioSocket::new(io))
                    .await
                else {
                    return;
                };
                if dest.port == target_addr.port() {
                    b_counter.fetch_add(1, Ordering::SeqCst);
                }
                if let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(("127.0.0.1", dest.port)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut ss_stream, &mut upstream).await;
                }
            });
        }
    });

    let business_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let business_echo_port = business_echo.local_addr().unwrap().port();
    let business_echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = business_echo.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                loop {
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let business_in_port = reserve_local_port().await;

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{target_addr}"
            }},
            "inbounds": [
                {{
                    "tag": "business-direct-in",
                    "listen": {{ "address": "127.0.0.1", "port": {business_in_port} }},
                    "protocol": {{
                        "type": "direct",
                        "target": "127.0.0.1",
                        "port": {business_echo_port}
                    }}
                }}
            ],
            "outbounds": [
                {{
                    "tag": "member-a",
                    "protocol": {{
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": {member_a_port},
                        "cipher": "aes-256-gcm",
                        "password": "diag-secret"
                    }}
                }},
                {{
                    "tag": "member-b",
                    "protocol": {{
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": {member_b_port},
                        "cipher": "aes-256-gcm",
                        "password": "diag-secret"
                    }}
                }}
            ],
            "outbound_groups": [
                {{
                    "tag": "fallback-group",
                    "type": "fallback",
                    "outbounds": ["member-a", "member-b"]
                }},
                {{
                    "tag": "auto-group",
                    "type": "url_test",
                    "outbounds": ["member-a", "member-b"],
                    "url": "http://127.0.0.1:{http_probe_port}/generate_204",
                    "interval_seconds": 3600
                }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let engine = proxy.engine().clone();
    let startup_subscriber = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe startup probe");
    let running = proxy.clone().spawn();
    wait_for_local_port(business_in_port).await;
    // Wait for auto-group's startup probe to finish before snapshotting state.
    timeout(Duration::from_secs(5), async {
        loop {
            if startup_subscriber.try_recv().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("startup url_test probe settled");

    // Establish an active business TCP stream before running the diagnostic.
    let mut active_business = tokio::net::TcpStream::connect(("127.0.0.1", business_in_port))
        .await
        .expect("connect business stream");
    active_business.write_all(b"before-diag").await.unwrap();
    let mut before_echo = [0_u8; 11];
    active_business.read_exact(&mut before_echo).await.unwrap();
    assert_eq!(&before_echo, b"before-diag");

    let before_groups = engine.export_status().config.outbound_groups;
    let subscriber = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe policy probes");
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy);

    // Even when targeting a fallback group, both requests stay pinned to member-a
    // and never fail over to member-b.
    let response = handle
        .execute_acknowledged(CommandRequest::DiagnosticsProbeTcpHalfClose(
            DiagnosticsProbeTcpHalfCloseCommand {
                target_tag: "fallback-group".to_owned(),
                operation_id: Some("pinned-member-1".to_owned()),
            },
        ))
        .await
        .expect("execute half-close diagnostic");

    let result = response.result.expect("diagnostic result");
    assert_eq!(result["target_tag"], "fallback-group");
    assert_eq!(result["actual_outbound_tag"], "member-a");
    assert_eq!(result["control"]["status"], "passed", "{result}");
    assert_eq!(result["half_close"]["status"], "failed");
    assert_eq!(result["half_close"]["eof_before_response"], true);
    assert_eq!(result["verdict"], "failed");
    assert_eq!(result["error_code"], "premature_eof");
    assert_eq!(member_a_diag_accepts.load(Ordering::SeqCst), 2);
    assert_eq!(
        member_b_diag_accepts.load(Ordering::SeqCst),
        0,
        "diagnostic must never switch members between control and half-close requests"
    );
    assert_eq!(engine.export_status().config.outbound_groups, before_groups);
    assert!(engine.check_outbound_health("member-a").is_ok());
    assert!(subscriber.try_recv().is_none());

    // Existing business connection must remain alive and undisturbed.
    active_business.write_all(b"after-diag").await.unwrap();
    let mut after_echo = [0_u8; 10];
    active_business.read_exact(&mut after_echo).await.unwrap();
    assert_eq!(&after_echo, b"after-diag");
    drop(active_business);

    running.shutdown().await.unwrap();
    business_echo_task.abort();
    http_probe_task.abort();
    member_a_task.abort();
    member_b_task.abort();
    target_server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_half_close_diagnostic_cancellation_releases_host_resources() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let (half_close_eof_tx, half_close_eof_rx) = tokio::sync::oneshot::channel();
    let (peer_closed_tx, peer_closed_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut half_close_eof_tx = Some(half_close_eof_tx);
        let mut peer_closed_tx = Some(peer_closed_tx);
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                continue;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 3 || parts[0] != "ZERO-HALF-CLOSE/1" {
                continue;
            }
            let kind = parts[1].to_owned();
            let nonce = parts[2].to_owned();
            if kind == "CONTROL" {
                let mut socket = reader.into_inner();
                let response = format!("ZERO-HALF-CLOSE/1 CONTROL_ACK {nonce}\n");
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            } else if kind == "HALF_CLOSE" {
                let mut rest = Vec::new();
                let _ = reader.read_to_end(&mut rest).await;
                let mut socket = reader.into_inner();
                if let Some(tx) = half_close_eof_tx.take() {
                    let _ = tx.send(());
                }
                // Wait for the client to drop/reset its read side after cancellation.
                let mut probe_write = tokio::time::interval(Duration::from_millis(25));
                loop {
                    probe_write.tick().await;
                    if socket.write_all(b"x").await.is_err() || socket.flush().await.is_err() {
                        if let Some(tx) = peer_closed_tx.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                }
            }
        }
    });

    let keepalive_port = reserve_local_port().await;
    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "tcp_half_close_probe_target": "{target_addr}",
                "diagnostic_max_operations": 1
            }},
            "inbounds": [{{
                "tag": "keepalive",
                "listen": {{ "address": "127.0.0.1", "port": {keepalive_port} }},
                "protocol": {{ "type": "direct" }}
            }}],
            "outbounds": [{{ "tag": "direct-node", "protocol": {{ "type": "direct" }} }}],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let running = proxy.clone().spawn();
    wait_for_local_port(keepalive_port).await;
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());

    let stop = CancellationToken::new();
    let stop_for_cmd = stop.clone();
    let handle_for_cmd = handle.clone();
    let task = tokio::spawn(async move {
        handle_for_cmd
            .execute_diagnostics_probe_tcp_half_close_command_until(
                DiagnosticsProbeTcpHalfCloseCommand {
                    target_tag: "direct-node".to_owned(),
                    operation_id: Some("half-close-cancel-1".to_owned()),
                },
                stop_for_cmd,
            )
            .await
    });

    timeout(Duration::from_secs(3), half_close_eof_rx)
        .await
        .expect("server observed half-close EOF")
        .expect("eof channel");
    stop.cancel();

    let response = timeout(Duration::from_secs(3), task)
        .await
        .expect("cancelled probe completed promptly")
        .expect("join probe task")
        .expect("cancelled probe returns structured response");
    let result = response.result.expect("result");
    assert_eq!(result["verdict"], "inconclusive");
    assert_eq!(result["failure_stage"], "cancelled");
    assert_eq!(result["error_code"], "probe_cancelled");

    timeout(Duration::from_secs(2), peer_closed_rx)
        .await
        .expect("server must observe peer close after cancellation")
        .expect("peer close channel must report close");
    running.shutdown().await.expect("shutdown proxy");
    server.abort();
}
