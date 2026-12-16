//! Real-process + real reverse WSS contract acceptance tests for `maintenance.notify.v1`.
//!
//! Spawns the actual `zero` binary with `--maintenance-dir` and a verified TLS
//! `wss://` controller server, exercising all 22 frozen Zero + ZBoard contract
//! cases plus concurrency, duplicate JSON keys, disconnect/ACK loss, process
//! restart recovery, local IPC isolation, config hot-reload trust-subject
//! protection, and write-failure resilience.

#![cfg(feature = "connector")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

type ServerWs = WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;

fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

struct ManagedZero {
    child: Child,
}

impl ManagedZero {
    fn shutdown(mut self) {
        self.child.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ManagedZero {
    fn drop(&mut self) {
        self.child.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct WssTestHarness {
    _tmp: tempfile::TempDir,
    work_dir: PathBuf,
    maint_dir: PathBuf,
    ipc_socket: String,
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    wss_url: String,
    ca_pem_path: PathBuf,
}

impl WssTestHarness {
    async fn new() -> Self {
        ensure_rustls_provider();

        let tmp = tempfile::Builder::new()
            .prefix("zero-maint-v1-")
            .tempdir()
            .expect("create temp dir");
        let work_dir = tmp.path().to_path_buf();
        let maint_dir = work_dir.join("maintenance-v1");
        fs::create_dir_all(&maint_dir).expect("create maintenance dir");
        set_dir_mode_0700(&maint_dir);

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["zero-maint-contract-ca".to_owned()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let ca_pem_path = work_dir.join("ca.pem");
        fs::write(&ca_pem_path, ca_cert.pem()).unwrap();

        let tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![srv_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap(),
            )
            .unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let wss_url = format!("wss://127.0.0.1:{port}/api/zero/control/ws");

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        #[cfg(windows)]
        let ipc_socket = format!(r"\\.\pipe\zero-maint-v1-{}-{unique}", std::process::id());
        #[cfg(unix)]
        let ipc_socket = work_dir
            .join(format!("ipc-{unique}.sock"))
            .to_string_lossy()
            .into_owned();

        Self {
            _tmp: tmp,
            work_dir,
            maint_dir,
            ipc_socket,
            listener,
            tls_acceptor,
            wss_url,
            ca_pem_path,
        }
    }

    fn write_binding(&self, url: &str, source_id: &str) {
        let path = self.maint_dir.join("binding.json");
        fs::write(
            &path,
            json!({"url": url, "source_id": source_id}).to_string(),
        )
        .unwrap();
        set_file_mode_0600(&path);
    }

    fn write_receipt(&self, op_id: &str, state: &str) {
        let path = self.maint_dir.join("receipt.json");
        fs::write(
            &path,
            json!({"operation_id": op_id, "kind": "kernel_update", "state": state}).to_string(),
        )
        .unwrap();
        set_file_mode_0600(&path);
    }

    fn write_raw_file(&self, name: &str, content: &str) {
        let path = self.maint_dir.join(name);
        fs::write(&path, content).unwrap();
        set_file_mode_0600(&path);
    }

    fn write_config(&self, name: &str, source_id: Option<&str>, api_key: Option<&str>) -> PathBuf {
        let mut connect = json!({
            "urls": [self.wss_url],
            "tls": {
                "ca_cert_path": self.ca_pem_path.to_string_lossy(),
                "server_name": "localhost"
            },
            "reconnect_initial_delay_ms": 100,
            "reconnect_max_delay_ms": 200
        });
        if let Some(sid) = source_id {
            connect["source_id"] = json!(sid);
        }
        if let Some(key) = api_key {
            connect["api_key"] = json!(key);
        }
        let cfg = json!({
            "inbounds": [],
            "outbounds": [],
            "api": {
                "control": {
                    "enabled": false,
                    "connect": connect
                }
            },
            "route": {
                "rules": [],
                "final": { "type": "direct" }
            }
        });
        let path = self.work_dir.join(name);
        fs::write(&path, cfg.to_string()).unwrap();
        path
    }

    fn spawn_zero(&self, config_path: &Path, with_maintenance_dir: bool) -> ManagedZero {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zero"));
        cmd.arg("run")
            .arg("--parent-lifetime-stdin")
            .arg("--control-socket")
            .arg(&self.ipc_socket);
        if with_maintenance_dir {
            cmd.arg("--maintenance-dir").arg(&self.maint_dir);
        }
        cmd.arg(config_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        ManagedZero {
            child: cmd.spawn().expect("spawn zero binary"),
        }
    }

    async fn accept_wss(&self) -> ServerWs {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for zero reverse WSS connection"
            );
            let (tcp, _) = tokio::time::timeout(remaining, self.listener.accept())
                .await
                .expect("timed out waiting for zero reverse WSS connection")
                .expect("accept tcp");
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok(tls)) = tokio::time::timeout(remaining, self.tls_acceptor.accept(tcp)).await
            else {
                continue;
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok(ws)) =
                tokio::time::timeout(remaining, tokio_tungstenite::accept_async(tls)).await
            else {
                continue;
            };
            return ws;
        }
    }
}

async fn ws_call_raw_with_timeout(ws: &mut ServerWs, raw: &str, wait: Duration) -> Value {
    ws.send(Message::Text(raw.to_owned())).await.unwrap();
    let frame = tokio::time::timeout(wait, ws.next())
        .await
        .expect("timed out waiting for WSS response")
        .expect("ws stream ended")
        .expect("ws read error");
    match frame {
        Message::Text(text) => serde_json::from_str(&text).expect("valid JSON response"),
        other => panic!("expected text response frame, got {other:?}"),
    }
}

async fn ws_call_raw(ws: &mut ServerWs, raw: &str) -> Value {
    ws_call_raw_with_timeout(ws, raw, Duration::from_secs(5)).await
}

async fn ws_call(ws: &mut ServerWs, req: Value) -> Value {
    ws_call_raw(ws, &req.to_string()).await
}

fn ipc_call(socket: &str, req: Value) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match try_ipc_call(socket, &req) {
            Ok(resp) => return resp,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("IPC call to {socket} failed: {err}"),
        }
    }
}

#[cfg(unix)]
fn try_ipc_call(socket: &str, req: &Value) -> std::io::Result<Value> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    writeln!(stream, "{req}")?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    serde_json::from_str(&line).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(windows)]
fn try_ipc_call(socket: &str, req: &Value) -> std::io::Result<Value> {
    let mut pipe = fs::OpenOptions::new().read(true).write(true).open(socket)?;
    writeln!(pipe, "{req}")?;
    pipe.flush()?;
    let mut line = String::new();
    BufReader::new(pipe).read_line(&mut line)?;
    serde_json::from_str(&line).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn set_dir_mode_0700(_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn set_file_mode_0600(_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn assert_error_response(resp: &Value, expected_id: u64, expected_code: &str) {
    assert_eq!(resp["api_id"], "zero.api.v2", "{resp}");
    assert_eq!(resp["version"], zero_api::KERNEL_VERSION, "{resp}");
    assert_eq!(resp["id"], expected_id, "{resp}");
    assert_eq!(resp["ok"], false, "{resp}");
    assert_eq!(resp["error"]["code"], expected_code, "{resp}");
}

#[tokio::test]
async fn maintenance_v1_frozen_contract_22_cases_real_process_wss() {
    let harness = WssTestHarness::new().await;
    harness.write_binding(&harness.wss_url, "node-7");
    let cfg = harness.write_config("authorized.json", Some("node-7"), Some("bearer-token-7"));
    let zero = harness.spawn_zero(&cfg, true);
    let mut ws = harness.accept_wss().await;

    // Capability negotiation: authorized reverse WSS MUST advertise maintenance.notify.v1.
    let caps = ws_call(
        &mut ws,
        json!({"type": "query", "id": 1, "request": {"capabilities": {}}}),
    )
    .await;
    assert_eq!(caps["ok"], true, "{caps}");
    assert_eq!(caps["id"], 1);
    let features = caps["result"]["capabilities"]["features"]
        .as_array()
        .expect("features array");
    assert!(
        features
            .iter()
            .any(|f| f.as_str() == Some("maintenance.notify.v1")),
        "authorized reverse WSS must advertise maintenance.notify.v1: {features:?}"
    );
    let perms = caps["result"]["capabilities"]["permissions"]
        .as_array()
        .expect("permissions array");
    assert!(
        perms.iter().any(|p| p.as_str() == Some("admin")),
        "authorized reverse WSS management session must declare admin permission: {perms:?}"
    );

    // Local IPC on the SAME running process must NOT advertise maintenance.notify.v1
    // and must reject notify/status with permission_denied.
    let ipc_caps = ipc_call(
        &harness.ipc_socket,
        json!({"type": "query", "id": 900, "request": {"capabilities": {}}}),
    );
    assert_eq!(ipc_caps["ok"], true, "{ipc_caps}");
    let ipc_features = ipc_caps["result"]["capabilities"]["features"]
        .as_array()
        .expect("ipc features");
    assert!(
        !ipc_features
            .iter()
            .any(|f| f.as_str() == Some("maintenance.notify.v1")),
        "local IPC must NEVER advertise maintenance.notify.v1"
    );
    let ipc_notify = ipc_call(
        &harness.ipc_socket,
        json!({
            "type": "command",
            "id": 901,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    );
    assert_eq!(ipc_notify["ok"], false, "{ipc_notify}");
    assert_eq!(ipc_notify["error"]["code"], "permission_denied");
    let ipc_status = ipc_call(
        &harness.ipc_socket,
        json!({
            "type": "query",
            "id": 902,
            "request": {"maintenance.status": {"operation_id": "42"}}
        }),
    );
    assert_eq!(ipc_status["ok"], false, "{ipc_status}");
    assert_eq!(ipc_status["error"]["code"], "permission_denied");
    assert!(
        !harness.maint_dir.join("request.json").exists(),
        "rejected IPC must not touch handoff files"
    );

    // Case 19 (empty dir): query non-existent task -> not_found.
    let c19_empty = ws_call(
        &mut ws,
        json!({"type": "query", "id": 190, "request": {"maintenance.status": {"operation_id": "42"}}}),
    )
    .await;
    assert_error_response(&c19_empty, 190, "not_found");

    // Case 01: Empty dir first notify 42 -> accepted, duplicate=false.
    let c01 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 101,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c01["api_id"], "zero.api.v2");
    assert_eq!(c01["version"], zero_api::KERNEL_VERSION);
    assert_eq!(c01["id"], 101);
    assert_eq!(c01["ok"], true);
    assert_eq!(
        c01["result"],
        json!({
            "accepted": true,
            "result": {
                "operation_id": "42",
                "kind": "kernel_update",
                "state": "accepted",
                "duplicate": false
            }
        })
    );
    assert_eq!(
        serde_json::from_str::<Value>(
            &fs::read_to_string(harness.maint_dir.join("request.json")).unwrap()
        )
        .unwrap(),
        json!({"operation_id": "42", "kind": "kernel_update"})
    );

    // Case 04: Duplicate notify accepted 42 -> accepted, duplicate=true.
    let c04 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 104,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c04["ok"], true);
    assert_eq!(c04["result"]["accepted"], true);
    assert_eq!(c04["result"]["result"]["state"], "accepted");
    assert_eq!(c04["result"]["result"]["duplicate"], true);

    // Case 19 (non-current op_id): query 99 when 42 is current -> not_found.
    let c19_other = ws_call(
        &mut ws,
        json!({"type": "query", "id": 191, "request": {"maintenance.status": {"operation_id": "99"}}}),
    )
    .await;
    assert_error_response(&c19_other, 191, "not_found");

    // Executor marks 42 running.
    harness.write_receipt("42", "running");

    // Case 02: Query running 42 -> flat maintenance.status response.
    let c02 = ws_call(
        &mut ws,
        json!({"type": "query", "id": 102, "request": {"maintenance.status": {"operation_id": "42"}}}),
    )
    .await;
    assert_eq!(c02["api_id"], "zero.api.v2");
    assert_eq!(c02["version"], zero_api::KERNEL_VERSION);
    assert_eq!(c02["id"], 102);
    assert_eq!(c02["ok"], true);
    assert_eq!(
        c02["result"],
        json!({
            "maintenance.status": {
                "operation_id": "42",
                "kind": "kernel_update",
                "state": "running"
            }
        })
    );

    // Case 03: 42 is running, notify 43 -> conflict.
    let c03 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 103,
            "method": "maintenance.notify",
            "params": {"operation_id": "43", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c03, 103, "conflict");

    // Case 05: Duplicate notify running 42 -> running, duplicate=true.
    let c05 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 105,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c05["result"]["result"]["state"], "running");
    assert_eq!(c05["result"]["result"]["duplicate"], true);

    // Case 06: Duplicate notify succeeded 42 -> succeeded, duplicate=true.
    harness.write_receipt("42", "succeeded");
    let c06 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 106,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c06["result"]["result"]["state"], "succeeded");
    assert_eq!(c06["result"]["result"]["duplicate"], true);

    // Case 18: 42 succeeded, notify older 41 -> conflict.
    let c18 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 118,
            "method": "maintenance.notify",
            "params": {"operation_id": "41", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c18, 118, "conflict");

    // Case 07: Duplicate notify rolled_back 42 -> rolled_back, duplicate=true.
    harness.write_receipt("42", "rolled_back");
    let c07 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 107,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c07["result"]["result"]["state"], "rolled_back");
    assert_eq!(c07["result"]["result"]["duplicate"], true);

    // Case 08: Duplicate notify failed 42 -> failed, duplicate=true.
    harness.write_receipt("42", "failed");
    let c08 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 108,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c08["result"]["result"]["state"], "failed");
    assert_eq!(c08["result"]["result"]["duplicate"], true);

    // Case 09: Duplicate notify rollback_failed 42 -> rollback_failed, duplicate=true.
    harness.write_receipt("42", "rollback_failed");
    let c09 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 109,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c09["result"]["result"]["state"], "rollback_failed");
    assert_eq!(c09["result"]["result"]["duplicate"], true);

    // Case 20: 42 in rollback_failed, notify 43 -> conflict.
    let c20 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 120,
            "method": "maintenance.notify",
            "params": {"operation_id": "43", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c20, 120, "conflict");

    // Case 10: operation_id "042" -> invalid_argument.
    let c10 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 110,
            "method": "maintenance.notify",
            "params": {"operation_id": "042", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c10, 110, "invalid_argument");

    // Case 11: numeric operation_id 42 -> invalid_argument.
    let c11 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 111,
            "method": "maintenance.notify",
            "params": {"operation_id": 42, "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c11, 111, "invalid_argument");

    // Case 12: operation_id "0" -> invalid_argument.
    let c12 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 112,
            "method": "maintenance.notify",
            "params": {"operation_id": "0", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c12, 112, "invalid_argument");

    // Case 13: operation_id "18446744073709551616" -> invalid_argument.
    let c13 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 113,
            "method": "maintenance.notify",
            "params": {"operation_id": "18446744073709551616", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c13, 113, "invalid_argument");

    // Case 14: unknown kind -> invalid_argument.
    let c14 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 114,
            "method": "maintenance.notify",
            "params": {"operation_id": "43", "kind": "run_script"}
        }),
    )
    .await;
    assert_error_response(&c14, 114, "invalid_argument");

    // Case 15: extra parameter -> invalid_argument.
    let c15 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 115,
            "method": "maintenance.notify",
            "params": {"operation_id": "43", "kind": "kernel_update", "url": "https://evil.invalid"}
        }),
    )
    .await;
    assert_error_response(&c15, 115, "invalid_argument");

    // Case 22: 42 succeeded -> notify 43 -> accepted, duplicate=false (older receipt remains on disk).
    harness.write_receipt("42", "succeeded");
    let c22 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 122,
            "method": "maintenance.notify",
            "params": {"operation_id": "43", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(c22["ok"], true, "{c22}");
    assert_eq!(
        c22["result"],
        json!({
            "accepted": true,
            "result": {
                "operation_id": "43",
                "kind": "kernel_update",
                "state": "accepted",
                "duplicate": false
            }
        })
    );
    // Querying 43 while receipt.json still holds 42 (succeeded) derives accepted.
    let status_43 = ws_call(
        &mut ws,
        json!({"type": "query", "id": 123, "request": {"maintenance.status": {"operation_id": "43"}}}),
    )
    .await;
    assert_eq!(
        status_43["result"]["maintenance.status"],
        json!({"operation_id": "43", "kind": "kernel_update", "state": "accepted"})
    );

    // Case 21: Corrupted handoff records -> internal, existing files preserved.
    // 21a: malformed receipt.json
    harness.write_raw_file("receipt.json", "{not-valid-json");
    let c21a = ws_call(
        &mut ws,
        json!({"type": "query", "id": 211, "request": {"maintenance.status": {"operation_id": "43"}}}),
    )
    .await;
    assert_error_response(&c21a, 211, "internal");
    assert_eq!(
        fs::read_to_string(harness.maint_dir.join("receipt.json")).unwrap(),
        "{not-valid-json"
    );

    // 21b: receipt ahead of request (receipt 44 > request 43)
    harness.write_receipt("44", "running");
    let c21b = ws_call(
        &mut ws,
        json!({"type": "query", "id": 212, "request": {"maintenance.status": {"operation_id": "43"}}}),
    )
    .await;
    assert_error_response(&c21b, 212, "internal");

    // 21c: executor wrote forbidden `accepted` state in receipt.json
    harness.write_receipt("43", "accepted");
    let c21c = ws_call(
        &mut ws,
        json!({"type": "query", "id": 213, "request": {"maintenance.status": {"operation_id": "43"}}}),
    )
    .await;
    assert_error_response(&c21c, 213, "internal");

    // 21d: orphan receipt without request.json
    fs::remove_file(harness.maint_dir.join("request.json")).unwrap();
    harness.write_receipt("43", "running");
    let c21d = ws_call(
        &mut ws,
        json!({"type": "query", "id": 214, "request": {"maintenance.status": {"operation_id": "43"}}}),
    )
    .await;
    assert_error_response(&c21d, 214, "internal");
    let c21d_notify = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 215,
            "method": "maintenance.notify",
            "params": {"operation_id": "44", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&c21d_notify, 215, "internal");
    assert!(
        !harness.maint_dir.join("request.json").exists(),
        "orphan receipt must preserve disk state without writing request.json"
    );

    drop(ws);
    zero.shutdown();
}

#[tokio::test]
async fn maintenance_v1_case_16_wrong_source_and_case_17_feature_disabled() {
    // Case 17: Feature disabled (no --maintenance-dir) -> no capability, feature_disabled.
    {
        let harness = WssTestHarness::new().await;
        harness.write_binding(&harness.wss_url, "node-7");
        let cfg = harness.write_config("disabled.json", Some("node-7"), Some("bearer-token-7"));
        let zero = harness.spawn_zero(&cfg, false);
        let mut ws = harness.accept_wss().await;

        let caps = ws_call(
            &mut ws,
            json!({"type": "query", "id": 1, "request": {"capabilities": {}}}),
        )
        .await;
        let features = caps["result"]["capabilities"]["features"]
            .as_array()
            .unwrap();
        assert!(!features
            .iter()
            .any(|f| f.as_str() == Some("maintenance.notify.v1")));

        let c17_notify = ws_call(
            &mut ws,
            json!({
                "type": "command",
                "id": 117,
                "method": "maintenance.notify",
                "params": {"operation_id": "42", "kind": "kernel_update"}
            }),
        )
        .await;
        assert_error_response(&c17_notify, 117, "feature_disabled");

        let c17_status = ws_call(
            &mut ws,
            json!({"type": "query", "id": 118, "request": {"maintenance.status": {"operation_id": "42"}}}),
        )
        .await;
        assert_error_response(&c17_status, 118, "feature_disabled");

        drop(ws);
        zero.shutdown();
    }

    // Case 16: Wrong source (source_id mismatch against binding.json) -> no capability, permission_denied.
    {
        let harness = WssTestHarness::new().await;
        harness.write_binding(&harness.wss_url, "node-7");
        let cfg = harness.write_config("wrong-src.json", Some("node-999"), Some("bearer-token-7"));
        let zero = harness.spawn_zero(&cfg, true);
        let mut ws = harness.accept_wss().await;

        let caps = ws_call(
            &mut ws,
            json!({"type": "query", "id": 1, "request": {"capabilities": {}}}),
        )
        .await;
        let features = caps["result"]["capabilities"]["features"]
            .as_array()
            .unwrap();
        assert!(!features
            .iter()
            .any(|f| f.as_str() == Some("maintenance.notify.v1")));

        let c16_notify = ws_call(
            &mut ws,
            json!({
                "type": "command",
                "id": 116,
                "method": "maintenance.notify",
                "params": {"operation_id": "42", "kind": "kernel_update"}
            }),
        )
        .await;
        assert_error_response(&c16_notify, 116, "permission_denied");

        let c16_status = ws_call(
            &mut ws,
            json!({"type": "query", "id": 119, "request": {"maintenance.status": {"operation_id": "42"}}}),
        )
        .await;
        assert_error_response(&c16_status, 119, "permission_denied");
        assert!(!harness.maint_dir.join("request.json").exists());

        drop(ws);
        zero.shutdown();
    }
}

#[tokio::test]
async fn maintenance_v1_extra_security_concurrency_restart_and_write_failure() {
    let harness = WssTestHarness::new().await;
    harness.write_binding(&harness.wss_url, "node-7");
    let cfg = harness.write_config("extra.json", Some("node-7"), Some("bearer-token-7"));
    let zero = harness.spawn_zero(&cfg, true);
    let mut ws = harness.accept_wss().await;

    // 1. Duplicate JSON keys (literal + Unicode-escaped) -> invalid_argument.
    let dup1 = ws_call_raw(
        &mut ws,
        r#"{"type":"command","id":301,"method":"maintenance.notify","params":{"operation_id":"42","operation_id":"43","kind":"kernel_update"}}"#,
    )
    .await;
    assert_error_response(&dup1, 301, "invalid_argument");

    let dup2 = ws_call_raw(
        &mut ws,
        r#"{"type":"command","id":302,"method":"maintenance.notify","params":{"operation_id":"42","\u006fperation_id":"43","kind":"kernel_update"}}"#,
    )
    .await;
    assert_error_response(&dup2, 302, "invalid_argument");

    // 2. Frame > 1024 bytes -> invalid_argument.
    let pad = "a".repeat(1024);
    let huge = format!(
        r#"{{"type":"command","id":303,"method":"maintenance.notify","params":{{"operation_id":"42","kind":"kernel_update","pad":"{pad}"}}}}"#
    );
    assert!(huge.len() > 1024);
    let oversized = ws_call_raw(&mut ws, &huge).await;
    assert_error_response(&oversized, 303, "invalid_argument");

    // 3. Non-positive id (0 and string) -> invalid_argument.
    let bad_id0 = ws_call(
        &mut ws,
        json!({
            "type": "command",
            "id": 0,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(bad_id0["ok"], false);
    assert_eq!(bad_id0["error"]["code"], "invalid_argument");

    // 4. Concurrency: 6 parallel notifications for op 50 -> exactly 1 non-duplicate, 5 duplicates.
    for req_id in 401..=406u64 {
        ws.send(Message::Text(
            json!({
                "type": "command",
                "id": req_id,
                "method": "maintenance.notify",
                "params": {"operation_id": "50", "kind": "kernel_update"}
            })
            .to_string(),
        ))
        .await
        .unwrap();
    }
    let mut non_dup_count = 0usize;
    let mut dup_count = 0usize;
    for _ in 0..6 {
        let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let resp: Value = match frame {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("unexpected frame: {other:?}"),
        };
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["result"]["result"]["operation_id"], "50");
        assert_eq!(resp["result"]["result"]["state"], "accepted");
        if resp["result"]["result"]["duplicate"] == false {
            non_dup_count += 1;
        } else {
            dup_count += 1;
        }
    }
    assert_eq!(non_dup_count, 1);
    assert_eq!(dup_count, 5);

    // 5. Process restart + ACK loss recovery: stop zero cleanly before dropping ws,
    //    simulate executor running, then restart zero.
    zero.shutdown();
    drop(ws);
    harness.write_receipt("50", "running");

    let zero2 = harness.spawn_zero(&cfg, true);
    let mut ws2 = harness.accept_wss().await;

    // Retrying same operation_id 50 after restart returns duplicate=true with true state `running`.
    let retry = ws_call(
        &mut ws2,
        json!({
            "type": "command",
            "id": 501,
            "method": "maintenance.notify",
            "params": {"operation_id": "50", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(retry["ok"], true, "{retry}");
    assert_eq!(
        retry["result"],
        json!({
            "accepted": true,
            "result": {
                "operation_id": "50",
                "kind": "kernel_update",
                "state": "running",
                "duplicate": true
            }
        })
    );

    // 6. Max u64 boundary ("18446744073709551615") accepted after 50 succeeds.
    harness.write_receipt("50", "succeeded");
    let max_u64 = ws_call(
        &mut ws2,
        json!({
            "type": "command",
            "id": 502,
            "method": "maintenance.notify",
            "params": {"operation_id": "18446744073709551615", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(max_u64["ok"], true, "{max_u64}");
    assert_eq!(
        max_u64["result"]["result"]["operation_id"],
        "18446744073709551615"
    );
    assert_eq!(max_u64["result"]["result"]["duplicate"], false);

    // 7. File persistence failure: replace request.json with a directory -> internal without crash.
    fs::remove_file(harness.maint_dir.join("request.json")).unwrap();
    fs::remove_file(harness.maint_dir.join("receipt.json")).unwrap();
    fs::create_dir(harness.maint_dir.join("request.json")).unwrap();
    let io_fail = ws_call(
        &mut ws2,
        json!({
            "type": "command",
            "id": 503,
            "method": "maintenance.notify",
            "params": {"operation_id": "60", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&io_fail, 503, "internal");
    fs::remove_dir(harness.maint_dir.join("request.json")).unwrap();

    // 8. Config hot-reload cannot switch trust subject: changing source_id revokes capability.
    let mut reloaded_cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
    reloaded_cfg["api"]["control"]["connect"]["source_id"] = json!("node-hijacked");
    let apply = ws_call(
        &mut ws2,
        json!({
            "type": "command",
            "id": 504,
            "method": "config.apply_runtime",
            "params": {"config": reloaded_cfg}
        }),
    )
    .await;
    assert_eq!(apply["ok"], true, "{apply}");

    // New session after hot reload must NOT advertise maintenance.notify.v1 and gets permission_denied.
    drop(ws2);
    let mut ws3 = harness.accept_wss().await;
    let caps3 = ws_call(
        &mut ws3,
        json!({"type": "query", "id": 601, "request": {"capabilities": {}}}),
    )
    .await;
    let features3 = caps3["result"]["capabilities"]["features"]
        .as_array()
        .unwrap();
    assert!(!features3
        .iter()
        .any(|f| f.as_str() == Some("maintenance.notify.v1")));
    let hijacked = ws_call(
        &mut ws3,
        json!({
            "type": "command",
            "id": 602,
            "method": "maintenance.notify",
            "params": {"operation_id": "61", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&hijacked, 602, "permission_denied");

    drop(ws3);
    zero2.shutdown();
}

#[tokio::test]
async fn maintenance_contract_lock_contention_lifecycle_identity_and_build_info() {
    // 1. Verify `zero build-info --json` exposes complete immutable artifact identity.
    let build_out = Command::new(env!("CARGO_BIN_EXE_zero"))
        .args(["build-info", "--json"])
        .output()
        .expect("run zero build-info --json");
    assert!(
        build_out.status.success(),
        "build-info --json failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let build_info: Value =
        serde_json::from_slice(&build_out.stdout).expect("valid build-info JSON");
    assert_eq!(build_info["product"], "zero");
    assert_eq!(build_info["version"], zero_api::KERNEL_VERSION);
    assert_eq!(build_info["build_id"], zero_api::KERNEL_VERSION);
    assert_eq!(build_info["os"], zero_api::KERNEL_TARGET_OS);
    assert_eq!(build_info["arch"], zero_api::KERNEL_TARGET_ARCH);
    assert_eq!(build_info["abi"], zero_api::KERNEL_TARGET_ABI);
    let bin_sha = build_info["binary_sha256"]
        .as_str()
        .expect("binary_sha256 string");
    assert_eq!(bin_sha.len(), 64);
    assert!(bin_sha
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    if let Some(commit) = build_info["git_commit"].as_str() {
        assert_eq!(commit.len(), 40);
        assert!(commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }

    // 2. Start real `zero` process with `--maintenance-dir` and verify lifecycle identity
    //    disambiguation (reconnect vs config hot-reload vs process restart).
    let harness = WssTestHarness::new().await;
    harness.write_binding(&harness.wss_url, "node-lock-e2e");
    let cfg = harness.write_config(
        "lock-e2e.json",
        Some("node-lock-e2e"),
        Some("bearer-token-lock"),
    );
    let zero1 = harness.spawn_zero(&cfg, true);
    let mut ws1 = harness.accept_wss().await;

    let h1 = ws_call(
        &mut ws1,
        json!({"type": "query", "id": 10, "request": {"health": {}}}),
    )
    .await;
    assert_eq!(h1["ok"], true, "{h1}");
    let cid1 = h1["result"]["health"]["core_instance_id"]
        .as_str()
        .expect("core_instance_id")
        .to_owned();
    assert!(!cid1.is_empty());
    assert_eq!(
        h1["result"]["health"]["engine_build_id"],
        zero_api::KERNEL_VERSION
    );
    assert_eq!(h1["result"]["health"]["config_generation"], 1);
    assert_eq!(h1["result"]["health"]["binary_sha256"], bin_sha);
    assert_eq!(h1["result"]["health"]["target"], zero_api::KERNEL_TARGET);
    if let Some(expected_commit) = zero_api::KERNEL_GIT_COMMIT {
        assert_eq!(h1["result"]["health"]["git_commit"], expected_commit);
    }

    // IPC borrowed health query on the SAME running process must expose the exact
    // same binary_sha256, target, core_instance_id, and config_generation.
    let ipc_health = ipc_call(
        &harness.ipc_socket,
        json!({"type": "query", "id": 100, "request": {"health": {}}}),
    );
    assert_eq!(ipc_health["ok"], true, "{ipc_health}");
    assert_eq!(ipc_health["result"]["health"]["core_instance_id"], cid1);
    assert_eq!(ipc_health["result"]["health"]["binary_sha256"], bin_sha);
    assert_eq!(
        ipc_health["result"]["health"]["target"],
        zero_api::KERNEL_TARGET
    );
    assert_eq!(ipc_health["result"]["health"]["config_generation"], 1);

    // Reconnect on SAME process: core_instance_id and config_generation remain unchanged.
    drop(ws1);
    let mut ws1_reconn = harness.accept_wss().await;
    let h1_reconn = ws_call(
        &mut ws1_reconn,
        json!({"type": "query", "id": 11, "request": {"health": {}}}),
    )
    .await;
    assert_eq!(h1_reconn["result"]["health"]["core_instance_id"], cid1);
    assert_eq!(h1_reconn["result"]["health"]["config_generation"], 1);

    // Config hot-reload: core_instance_id stays identical while config_generation increments.
    let mut reloaded_cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
    reloaded_cfg["route"]["final"] = json!({"type": "reject"});
    let apply = ws_call(
        &mut ws1_reconn,
        json!({
            "type": "command",
            "id": 12,
            "method": "config.apply_runtime",
            "params": {"config": reloaded_cfg}
        }),
    )
    .await;
    assert_eq!(apply["ok"], true, "{apply}");

    drop(ws1_reconn);
    let mut ws1_reloaded = harness.accept_wss().await;
    let h1_reloaded = ws_call(
        &mut ws1_reloaded,
        json!({"type": "query", "id": 13, "request": {"health": {}}}),
    )
    .await;
    assert_eq!(h1_reloaded["result"]["health"]["core_instance_id"], cid1);
    assert_eq!(h1_reloaded["result"]["health"]["config_generation"], 2);

    // 3. Real-process handoff.lock contention: 10s timeout returns `internal`, and releasing
    //    the lock afterward MUST NOT cause a late write to request.json!
    let lock_path = harness.maint_dir.join("handoff.lock");
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    set_file_mode_0600(&lock_path);
    held.lock().unwrap();

    let timed_out = ws_call_raw_with_timeout(
        &mut ws1_reloaded,
        &json!({
            "type": "command",
            "id": 20,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        })
        .to_string(),
        Duration::from_secs(15),
    )
    .await;
    assert_error_response(&timed_out, 20, "internal");

    held.unlock().unwrap();
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !harness.maint_dir.join("request.json").exists(),
        "real zero process must NEVER late-write request.json after handoff.lock timeout"
    );

    // 4. Disconnect mid-lock-wait cancels without late write.
    let held2 = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    held2.lock().unwrap();
    ws1_reloaded
        .send(Message::Text(
            json!({
                "type": "command",
                "id": 21,
                "method": "maintenance.notify",
                "params": {"operation_id": "42", "kind": "kernel_update"}
            })
            .to_string(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    drop(ws1_reloaded);
    tokio::time::sleep(Duration::from_millis(120)).await;
    held2.unlock().unwrap();
    drop(held2);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !harness.maint_dir.join("request.json").exists(),
        "disconnected maintenance.notify must NEVER late-write request.json"
    );

    // 5. After lock release, reconnected session cleanly commits operation_id 42.
    let mut ws1_after = harness.accept_wss().await;
    let committed = ws_call(
        &mut ws1_after,
        json!({
            "type": "command",
            "id": 22,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_eq!(committed["ok"], true, "{committed}");
    assert_eq!(committed["result"]["result"]["operation_id"], "42");
    assert_eq!(committed["result"]["result"]["state"], "accepted");
    assert_eq!(committed["result"]["result"]["duplicate"], false);

    zero1.shutdown();
    drop(ws1_after);

    // 6. Process restart: new core_instance_id and config_generation reset to 1.
    let zero2 = harness.spawn_zero(&cfg, true);
    let mut ws2 = harness.accept_wss().await;
    let h2 = ws_call(
        &mut ws2,
        json!({"type": "query", "id": 30, "request": {"health": {}}}),
    )
    .await;
    let cid2 = h2["result"]["health"]["core_instance_id"]
        .as_str()
        .expect("restarted core_instance_id");
    assert_ne!(
        cid2, cid1,
        "process restart must generate a new core_instance_id"
    );
    assert_eq!(h2["result"]["health"]["config_generation"], 1);
    assert_eq!(h2["result"]["health"]["binary_sha256"], bin_sha);
    assert_eq!(h2["result"]["health"]["target"], zero_api::KERNEL_TARGET);

    zero2.shutdown();
    drop(ws2);

    // 7. Scoped reverse control-link permissions (`["read", "control", "config"]`,
    //    omitting `admin`) with `--maintenance-dir` and valid binding.json:
    //    must allow read/config queries, omit `maintenance.notify.v1`, and reject
    //    Admin commands and maintenance operations with `permission_denied`.
    let mut scoped_cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
    scoped_cfg["api"]["control"]["connect"]["permissions"] = json!(["read", "control", "config"]);
    let scoped_cfg_path = harness.work_dir.join("scoped-perms.json");
    fs::write(&scoped_cfg_path, scoped_cfg.to_string()).unwrap();

    let zero3 = harness.spawn_zero(&scoped_cfg_path, true);
    let mut ws3 = harness.accept_wss().await;

    let scoped_caps = ws_call(
        &mut ws3,
        json!({"type": "query", "id": 40, "request": {"capabilities": {}}}),
    )
    .await;
    assert_eq!(scoped_caps["ok"], true, "{scoped_caps}");
    let scoped_features = scoped_caps["result"]["capabilities"]["features"]
        .as_array()
        .expect("features");
    assert!(
        !scoped_features
            .iter()
            .any(|f| f.as_str() == Some("maintenance.notify.v1")),
        "non-admin scoped reverse session must not advertise maintenance.notify.v1"
    );
    assert_eq!(
        scoped_caps["result"]["capabilities"]["permissions"],
        json!(["read", "control", "config"])
    );

    let scoped_mode_err = ws_call(
        &mut ws3,
        json!({"type": "command", "id": 41, "method": "mode.set", "params": {"mode": "rule"}}),
    )
    .await;
    assert_error_response(&scoped_mode_err, 41, "permission_denied");

    let scoped_notify_err = ws_call(
        &mut ws3,
        json!({
            "type": "command",
            "id": 42,
            "method": "maintenance.notify",
            "params": {"operation_id": "99", "kind": "kernel_update"}
        }),
    )
    .await;
    assert_error_response(&scoped_notify_err, 42, "permission_denied");

    let scoped_status_err = ws_call(
        &mut ws3,
        json!({
            "type": "query",
            "id": 43,
            "request": {"maintenance.status": {"operation_id": "42"}}
        }),
    )
    .await;
    assert_error_response(&scoped_status_err, 43, "permission_denied");

    zero3.shutdown();
    drop(ws3);
}
