#![cfg(feature = "tailscale")]

#[path = "proxy_tailscale/data_plane.rs"]
mod data_plane;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use bytes::Bytes;
use http_uri::{Method, Response, StatusCode};
use serde_json::json;
use tailscale::{
    control::encode_map_frame,
    key::MachinePrivate,
    noise::{encode_early_payload, NoiseResponder, NoiseStream},
    tailcfg::{
        DnsConfig, KeyResponse, MapRequest, MapResponse, Node, RegisterRequest, RegisterResponse,
    },
    CAPABILITY_VERSION,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use zero_api::{
    CommandService, EndpointGetQuery, EndpointRuntimeState, OutboundDeviceHealthState,
    QueryRequest, QueryResponse, QueryService,
};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_platform_tokio::contract::CancellationToken;
use zero_proxy::{Proxy, ProxyHandle};

use crate::support::{spawn_engine, wait_for};

fn make_handle(proxy: &Proxy) -> ProxyHandle {
    ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
}

fn tailscale_config(control_url: &str, enabled: bool, inbound: bool) -> RuntimeConfig {
    let raw = json!({
        "endpoints": [
            {
                "tag": "ts0",
                "enabled": enabled,
                "directions": { "inbound": inbound, "outbound": true },
                "protocol": {
                    "type": "tailscale",
                    "control_url": control_url,
                    "auth_key": "tskey-auth-secret-token-xyz",
                    "hostname": "zero-test",
                    "ephemeral": true,
                    "accept_dns": true,
                    "mtu": 1280,
                    "udp_port": 0
                }
            }
        ],
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        }
    });
    RuntimeConfig::parse(&raw.to_string()).expect("valid tailscale config")
}

struct MockControlServer {
    addr: SocketAddr,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl MockControlServer {
    async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind ephemeral mock control server");
        let addr = listener.local_addr().expect("mock control local addr");
        let cancel = CancellationToken::new();
        let control_priv = Arc::new(MachinePrivate::generate());
        let task_cancel = cancel.clone();

        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else { break };
                let priv_key = Arc::clone(&control_priv);
                let conn_cancel = task_cancel.clone();
                tokio::spawn(async move {
                    let _ = handle_control_conn(stream, priv_key, conn_cancel).await;
                });
            }
        });

        Self { addr, cancel, task }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), self.task).await;
    }
}

async fn read_http_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof before head",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 head"));
        }
        if buf.len() > 16_384 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
        }
    }
}

async fn read_h2_body(mut body: h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(bytes) = chunk else { break };
        let _ = body.flow_control().release_capacity(bytes.len());
        out.extend_from_slice(&bytes);
    }
    out
}

async fn handle_control_conn(
    mut stream: TcpStream,
    control_priv: Arc<MachinePrivate>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let head = read_http_head(&mut stream).await?;
    let first_line = head.lines().next().unwrap_or("");

    if first_line.starts_with("GET /key?") {
        let body = serde_json::to_vec(&KeyResponse {
            legacy_public_key: Some(format!("mkey:{}", "00".repeat(32))),
            public_key: Some(control_priv.public()),
        })
        .unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await?;
        return Ok(());
    }

    if first_line.starts_with("POST /ts2021 ") {
        let b64 = head
            .lines()
            .find(|line| {
                line.to_ascii_lowercase()
                    .starts_with("x-tailscale-handshake:")
            })
            .and_then(|line| line.split_once(':'))
            .map(|(_, value)| value.trim())
            .ok_or_else(|| io::Error::other("missing handshake header"))?;
        let init = BASE64_STANDARD
            .decode(b64)
            .map_err(|_| io::Error::other("invalid handshake base64"))?;
        let (version, _client_pub, resp_frame, cipher) =
            NoiseResponder::accept_initiation(&control_priv, &init)
                .map_err(|err| io::Error::other(err.to_string()))?;
        assert_eq!(version, CAPABILITY_VERSION);

        let mut corked = Vec::new();
        corked.extend_from_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
        );
        corked.extend_from_slice(&resp_frame);
        stream.write_all(&corked).await?;
        stream.flush().await?;

        let mut noise = NoiseStream::new(stream, cipher);
        let early = encode_early_payload(b"{}").unwrap();
        noise.write_all(&early).await?;
        noise.flush().await?;

        let mut h2_conn = match h2::server::handshake(noise).await {
            Ok(conn) => conn,
            Err(_) => return Ok(()),
        };

        loop {
            let accepted = cancel.run_until_cancelled(h2_conn.accept()).await;
            let Some(Some(Ok((req, respond)))) = accepted else {
                break;
            };
            let stream_cancel = cancel.clone();
            tokio::spawn(async move {
                handle_h2_stream(req, respond, stream_cancel).await;
            });
        }
    }
    Ok(())
}

async fn handle_h2_stream(
    req: http_uri::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    cancel: CancellationToken,
) {
    match (req.method(), req.uri().path()) {
        (&Method::POST, "/machine/register") => {
            let body = read_h2_body(req.into_body()).await;
            let parsed: RegisterRequest = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed.version, CAPABILITY_VERSION);

            let reply = serde_json::to_vec(&RegisterResponse {
                machine_authorized: true,
                ..Default::default()
            })
            .unwrap();
            if let Ok(mut send) = respond.send_response(
                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                false,
            ) {
                let _ = send.send_data(Bytes::from(reply), true);
            }
        }
        (&Method::POST, "/machine/map") => {
            let body = read_h2_body(req.into_body()).await;
            let parsed: MapRequest = serde_json::from_slice(&body).unwrap();
            if !parsed.stream {
                if let Ok(mut send) = respond.send_response(
                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                    false,
                ) {
                    let _ = send.send_data(Bytes::from_static(b"ok"), true);
                }
                return;
            }

            let Ok(mut send) = respond.send_response(
                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                false,
            ) else {
                return;
            };

            let map_resp = MapResponse {
                node: Some(Node {
                    id: 1,
                    name: "zero-test.example.ts.net.".into(),
                    key: parsed.node_key,
                    addresses: vec!["100.64.0.10/32".into()],
                    allowed_ips: Some(vec!["100.64.0.10/32".into()]),
                    home_derp: 1,
                    ..Default::default()
                }),
                dns_config: Some(DnsConfig {
                    domains: vec!["example.ts.net".into()],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let frame = encode_map_frame(&map_resp, true).unwrap();
            let _ = send.send_data(Bytes::from(frame), false);
            cancel.cancelled().await;
            let _ = send.send_data(Bytes::new(), true);
        }
        _ => {
            let _ = respond.send_response(
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(())
                    .unwrap(),
                true,
            );
        }
    }
}

#[test]
fn tailscale_protocol_is_compiled_and_registered_without_leaking_auth_key() {
    let features = zero_proxy::compiled_protocol_features();
    assert!(
        features.iter().any(|feature| feature == "tailscale"),
        "expected compiled feature `tailscale`, got {features:?}"
    );

    let config = tailscale_config("https://controlplane.tailscale.com", false, true);
    let proxy = Proxy::new(config).expect("proxy builds with disabled tailscale endpoint");
    let handle = make_handle(&proxy);

    let QueryResponse::Endpoints(list) = handle
        .query(QueryRequest::Endpoints(Default::default()))
        .expect("endpoints query")
    else {
        panic!("expected Endpoints response");
    };
    assert_eq!(list.total, 1);
    let endpoint = &list.endpoints[0];
    assert_eq!(endpoint.protocol, "tailscale");
    assert_eq!(endpoint.endpoint_id, "endpoint:ts0");
    assert_eq!(endpoint.state, EndpointRuntimeState::Stopped);
    assert!(endpoint.supported.directions.inbound);
    assert!(endpoint.supported.directions.outbound);
    assert!(endpoint.supported.operations.contains(&"set_state".into()));

    let QueryResponse::EndpointDetails(details) = handle
        .query(QueryRequest::EndpointDetails(EndpointGetQuery {
            endpoint_id: endpoint.endpoint_id.clone(),
        }))
        .expect("endpoint details query")
    else {
        panic!("expected EndpointDetails response");
    };
    assert_eq!(details.schema_id, "zero.endpoint.tailscale.v1");
    assert_eq!(details.schema_version, 1);
    assert_eq!(details.details["phase"], "stopped");
    assert_eq!(details.details["self_addresses"], json!([]));

    let serialized = serde_json::to_string(&details).unwrap();
    assert!(!serialized.contains("tskey-auth-secret-token-xyz"));
}

#[tokio::test]
async fn tailscale_disabled_endpoint_starts_observes_and_shuts_down_cleanly() {
    let config = tailscale_config("https://controlplane.tailscale.com", false, false);
    let proxy = Proxy::new(config).expect("proxy builds");
    let handle = make_handle(&proxy);
    let running = spawn_engine(proxy.clone());

    wait_for("proxy ready", || {
        proxy.engine().config().endpoints.len() == 1
    })
    .await;

    let QueryResponse::Endpoint(endpoint) = handle
        .query(QueryRequest::Endpoint(EndpointGetQuery {
            endpoint_id: "endpoint:ts0".into(),
        }))
        .expect("endpoint query")
    else {
        panic!("expected Endpoint response");
    };
    assert_eq!(endpoint.state, EndpointRuntimeState::Stopped);
    assert!(!endpoint.enabled);

    let QueryResponse::EndpointDetails(details) = handle
        .query(QueryRequest::EndpointDetails(EndpointGetQuery {
            endpoint_id: "endpoint:ts0".into(),
        }))
        .expect("endpoint details query")
    else {
        panic!("expected EndpointDetails response");
    };
    assert_eq!(details.schema_id, "zero.endpoint.tailscale.v1");
    assert_eq!(details.details["phase"], "stopped");

    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("shutdown within 5s")
        .expect("clean shutdown");
}

#[tokio::test]
async fn tailscale_enabled_endpoint_connects_observes_reloads_and_shuts_down() {
    let server = MockControlServer::start().await;
    let enabled_cfg = tailscale_config(&server.url(), true, true);
    let proxy = Proxy::new(enabled_cfg).expect("proxy builds with enabled tailscale endpoint");
    let handle = make_handle(&proxy);
    let running = spawn_engine(proxy.clone());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(QueryResponse::EndpointDetails(details)) =
            handle.query(QueryRequest::EndpointDetails(EndpointGetQuery {
                endpoint_id: "endpoint:ts0".into(),
            }))
        {
            if details.details["phase"] == "running"
                && details.details["self_addresses"]
                    .as_array()
                    .is_some_and(|addrs| addrs.iter().any(|ip| ip == "100.64.0.10"))
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                let ep = handle.query(QueryRequest::Endpoint(EndpointGetQuery {
                    endpoint_id: "endpoint:ts0".into(),
                }));
                panic!(
                    "tailscale node did not reach running with 100.64.0.10; endpoint={ep:?}, details={details:?}"
                );
            }
        } else if tokio::time::Instant::now() >= deadline {
            panic!("endpoint details query failed before deadline");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let QueryResponse::Endpoint(endpoint) = handle
        .query(QueryRequest::Endpoint(EndpointGetQuery {
            endpoint_id: "endpoint:ts0".into(),
        }))
        .expect("endpoint query")
    else {
        panic!("expected Endpoint response");
    };
    assert_eq!(endpoint.state, EndpointRuntimeState::Running);
    assert!(
        endpoint
            .supported
            .operations
            .iter()
            .any(|op| op == "diagnose"),
        "tailscale endpoint should advertise active diagnose operation"
    );

    // Exercise active diagnostic refresh via `endpoints.diagnose`.
    let diag_resp = handle
        .execute(zero_api::CommandRequest::EndpointDiagnose(
            zero_api::EndpointDiagnoseCommand {
                endpoint_id: "endpoint:ts0".into(),
                action: "refresh".into(),
                peer: None,
            },
        ))
        .expect("endpoints.diagnose refresh succeeds");
    assert!(diag_resp.accepted);
    let diag_body = diag_resp.result.expect("diagnose result payload");
    assert_eq!(diag_body["endpoint_id"], "endpoint:ts0");
    assert_eq!(diag_body["protocol"], "tailscale");
    assert_eq!(diag_body["action"], "refresh");
    assert_eq!(diag_body["triggered"], true);

    let QueryResponse::EndpointDetails(details) = handle
        .query(QueryRequest::EndpointDetails(EndpointGetQuery {
            endpoint_id: "endpoint:ts0".into(),
        }))
        .expect("endpoint details query")
    else {
        panic!("expected EndpointDetails response");
    };
    assert_eq!(details.schema_id, "zero.endpoint.tailscale.v1");
    assert_eq!(details.details["magic_dns_suffix"], "example.ts.net");
    assert!(details.details["self_node_key"].is_string());
    assert!(details.details["derp_latencies_ms"].is_object());
    assert!(details.details["advertised_endpoints"].is_array());
    assert!(details.details.get("mapping_varies_by_dest_ip").is_some());
    assert!(details.details.get("working_ipv6").is_some());
    assert!(details.details.get("portmap_protocol").is_some());
    assert!(details.details.get("portmap_external_addr").is_some());

    // Verify zero-copy control wire serializer emits zero.endpoint.tailscale.v1 as well.
    {
        let req = QueryRequest::EndpointDetails(EndpointGetQuery {
            endpoint_id: "endpoint:ts0".into(),
        });
        let guard = handle
            .control_endpoint_query(&req)
            .expect("endpoint query recognized")
            .expect("tailscale detail observer present");
        let budget = zero_runtime::configuration::ControlBudget::new(
            zero_runtime::configuration::ControlBudgetLimits::from_runtime(&Default::default()),
        );
        let mut permit = budget
            .reserve(zero_runtime::configuration::ControlCharge::ResponseBytes(0))
            .expect("control budget permit");
        let frozen = guard.freeze(&mut permit).expect("freeze endpoint details");
        let wire_json: serde_json::Value =
            serde_json::to_value(frozen.body()).expect("serialize control wire body");
        assert_eq!(wire_json["schema_id"], "zero.endpoint.tailscale.v1");
        assert_eq!(wire_json["details"]["phase"], "running");
        assert_eq!(
            wire_json["details"]["self_addresses"],
            json!(["100.64.0.10"])
        );
        assert!(wire_json["details"]["derp_latencies_ms"].is_object());
        assert!(wire_json["details"]["advertised_endpoints"].is_array());
        assert!(wire_json["details"]
            .get("mapping_varies_by_dest_ip")
            .is_some());
        assert!(wire_json["details"].get("working_ipv6").is_some());
        assert!(wire_json["details"].get("portmap_protocol").is_some());
        assert!(wire_json["details"].get("portmap_external_addr").is_some());
    }

    // Verify HealthSnapshot includes the tailscale outbound device row.
    let QueryResponse::Health(health) = handle
        .query(QueryRequest::Health(Default::default()))
        .expect("health query")
    else {
        panic!("expected Health response");
    };
    let device_row = health
        .outbound_devices
        .iter()
        .find(|row| row.tag == "ts0")
        .expect("tailscale outbound device health row");
    assert_eq!(device_row.state, OutboundDeviceHealthState::Reachable);

    // Reload cleanly to disable the endpoint via apply_config_and_wait.
    let disabled_cfg = tailscale_config(&server.url(), false, true);
    handle
        .apply_config_and_wait(disabled_cfg, Duration::from_secs(5))
        .await
        .expect("reload disabling tailscale endpoint succeeds");

    let QueryResponse::Endpoint(stopped) = handle
        .query(QueryRequest::Endpoint(EndpointGetQuery {
            endpoint_id: "endpoint:ts0".into(),
        }))
        .expect("endpoint query after reload")
    else {
        panic!("expected Endpoint response");
    };
    assert_eq!(stopped.state, EndpointRuntimeState::Stopped);

    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("proxy shutdown within 5s")
        .expect("proxy shutdown clean");
    server.shutdown().await;
}

#[cfg(feature = "socks5")]
#[tokio::test]
async fn node_dns_detour_through_tailscale_is_rejected() {
    let raw = json!({
        "runtime": {
            "dns": {
                "servers": {
                    "ts_dns": {
                        "type": "udp",
                        "host": "203.0.113.53",
                        "port": 53,
                        "detour": "ts0"
                    }
                },
                "default_server": "ts_dns",
                "policy": { "node_server": "ts_dns" }
            }
        },
        "outbounds": [
            {
                "tag": "domain-socks",
                "protocol": {
                    "type": "socks5",
                    "server": "node.tailscale-detour.invalid",
                    "port": 1080
                }
            }
        ],
        "endpoints": [
            {
                "tag": "ts0",
                "enabled": false,
                "protocol": {
                    "type": "tailscale",
                    "control_url": "https://controlplane.tailscale.com",
                    "auth_key": "tskey-auth-test"
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    });
    let config = RuntimeConfig::parse(&raw.to_string()).expect("config parses");
    let proxy = Proxy::new(config).expect("proxy constructs");
    let running = spawn_engine(proxy.clone());
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        proxy.probe_outbound_single("domain-socks", "http://127.0.0.1:80/"),
    )
    .await
    .expect("probe completes promptly")
    .expect_err("node DNS detour through tailscale must fail");
    let message = err.to_string();
    assert!(
        !message.is_empty(),
        "expected error rejecting tailscale node DNS detour"
    );
    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("shutdown within 5s")
        .expect("clean shutdown");
}
