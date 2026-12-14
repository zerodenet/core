#![cfg(feature = "anytls")]

#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anytls::client::start_client_on_stream;
use anytls::padding::{PaddingFactory, SharedPadding};
use rcgen::{
    string::Ia5String, BasicConstraints, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout, Instant};
use tokio_rustls::TlsConnector;
use zero_api::{
    event_type, CommandRequest, CommandService, EventFilter, EventSource, PrincipalRevokeCommand,
    PrincipalsSnapshot, QueryRequest, QueryResponse, QueryService,
};
use zero_config::RuntimeConfig;
use zero_core::request::Destination;
use zero_core::Address;
use zero_engine::EngineHandle;
use zero_platform_tokio::contract::CancellationToken;
use zero_proxy::{Proxy, ProxyHandle};

use support::interop::TempMaterial;
use support::{free_port, spawn_engine};

const SPIFFE_WORKER_ID: &str = "spiffe://zero.internal/ns/prod/sa/worker-1";
const SPIFFE_INTRUDER_ID: &str = "spiffe://untrusted.example/ns/prod/sa/intruder";
const ANYTLS_PASSWORD: &str = "zt-secret";

struct TestCa {
    cert: rcgen::Certificate,
    key: KeyPair,
    params: CertificateParams,
}

impl TestCa {
    fn new(cn: &str) -> Self {
        let key = KeyPair::generate().expect("generate CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA cert params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).expect("self-sign CA cert");
        Self { cert, key, params }
    }

    fn issue_server(&self, dns_name: &str) -> (rcgen::Certificate, KeyPair) {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let key = KeyPair::generate().expect("generate server key");
        let mut params =
            CertificateParams::new(vec![dns_name.to_owned()]).expect("server cert params");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).expect("sign server cert");
        (cert, key)
    }

    fn issue_spiffe_client(&self, spiffe_uri: &str) -> (rcgen::Certificate, KeyPair) {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let key = KeyPair::generate().expect("generate client key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("client cert params");
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(spiffe_uri.to_owned()).expect("valid URI SAN"),
        )];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&key, &issuer).expect("sign client cert");
        (cert, key)
    }
}

fn build_mtls_connector(
    ca_cert: &rcgen::Certificate,
    client_cert: &rcgen::Certificate,
    client_key: &KeyPair,
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add CA root");
    let cert_chain: Vec<CertificateDer<'static>> = vec![client_cert.der().clone()];
    let private_key = PrivateKeyDer::Pkcs8(client_key.serialize_der().into());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS protocol versions")
    .with_root_certificates(roots)
    .with_client_auth_cert(cert_chain, private_key)
    .expect("client auth cert");
    TlsConnector::from(Arc::new(config))
}

fn anytls_mtls_config(
    listen_port: u16,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    ca_path: &std::path::Path,
) -> RuntimeConfig {
    let config = serde_json::json!({
        "inbounds": [
            {
                "tag": "anytls-zt-in",
                "listen": { "address": "127.0.0.1", "port": listen_port },
                "protocol": {
                    "type": "anytls",
                    "password": ANYTLS_PASSWORD,
                    "tls": {
                        "cert_path": cert_path,
                        "key_path": key_path,
                        "options": {
                            "client_ca_paths": [ca_path],
                            "require_client_cert": true,
                            "allowed_spiffe_trust_domains": ["zero.internal"]
                        }
                    }
                }
            }
        ],
        "outbounds": [],
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        }
    });
    RuntimeConfig::parse(&config.to_string()).expect("parse zero-trust config")
}

async fn spawn_persistent_tcp_echo() -> (u16, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp echo");
    let port = listener.local_addr().expect("tcp echo addr").port();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });
    (port, stop_tx, task)
}

fn query_principals(handle: &ProxyHandle) -> PrincipalsSnapshot {
    match handle
        .query(QueryRequest::Principals(Default::default()))
        .expect("query principals")
    {
        QueryResponse::Principals(snapshot) => snapshot,
        other => panic!("unexpected QueryResponse for Principals: {other:?}"),
    }
}

async fn wait_for_principals(
    handle: &ProxyHandle,
    description: &str,
    mut predicate: impl FnMut(&PrincipalsSnapshot) -> bool,
) -> PrincipalsSnapshot {
    for _ in 0..150 {
        let snapshot = query_principals(handle);
        if predicate(&snapshot) {
            return snapshot;
        }
        sleep(Duration::from_millis(20)).await;
    }
    let last = query_principals(handle);
    panic!("{description} did not become true in time; last snapshot: {last:?}");
}

async fn connect_anytls_mtls(
    port: u16,
    connector: &TlsConnector,
) -> io::Result<(
    anytls::session::SessionHandle,
    CancellationToken,
    tokio::task::JoinHandle<()>,
)> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await?;
    let cancel = CancellationToken::new();
    let padding = SharedPadding::new(PaddingFactory::default());
    let (session, driver) =
        start_client_on_stream(tls, ANYTLS_PASSWORD, padding, cancel.clone()).await?;
    let driver_task = tokio::spawn(driver);
    Ok((session, cancel, driver_task))
}

#[tokio::test]
async fn mtls_spiffe_binds_principal_key_and_live_revoke_kicks_session() {
    timeout(Duration::from_secs(20), async {
        let material = TempMaterial::new("zt-spiffe-revoke");
        let ca = TestCa::new("Zero Trust Test CA");
        let (server_cert, server_key) = ca.issue_server("localhost");
        let (client_cert, client_key) = ca.issue_spiffe_client(SPIFFE_WORKER_ID);

        let cert_path = material.path("server.pem");
        let key_path = material.path("server.key");
        let ca_path = material.path("ca.pem");
        std::fs::write(&cert_path, server_cert.pem()).expect("write server.pem");
        std::fs::write(&key_path, server_key.serialize_pem()).expect("write server.key");
        std::fs::write(&ca_path, ca.cert.pem()).expect("write ca.pem");

        let (echo_port, echo_stop, echo_task) = spawn_persistent_tcp_echo().await;
        let anytls_port = free_port();
        let config = anytls_mtls_config(anytls_port, &cert_path, &key_path, &ca_path);

        let proxy = Proxy::new(config).expect("build proxy");
        let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
        let running = spawn_engine(proxy);
        running
            .wait_ready(Instant::now() + Duration::from_secs(5))
            .await
            .expect("proxy startup ready");

        let connector = build_mtls_connector(&ca.cert, &client_cert, &client_key);
        let (session, session_cancel, driver_task) = connect_anytls_mtls(anytls_port, &connector)
            .await
            .expect("connect AnyTLS over mTLS");

        let destination = Destination::new(Address::Ipv4([127, 0, 0, 1]), echo_port);
        let mut stream = session
            .open_stream(&destination)
            .expect("open AnyTLS stream");

        let payload = b"zero-trust-spiffe-ping";
        stream.write_all(payload).await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut echoed = vec![0u8; payload.len()];
        stream
            .read_exact(&mut echoed)
            .await
            .expect("read echoed payload");
        assert_eq!(echoed, payload);

        // Keep the stream open and verify PrincipalsSnapshot observes the SPIFFE principal.
        let before_revoke = wait_for_principals(
            &handle,
            "SPIFFE principal active session and traffic",
            |snap| {
                snap.principals.iter().any(|p| {
                    p.principal_key == SPIFFE_WORKER_ID
                        && p.active_sessions >= 1
                        && !p.disabled
                        && p.bytes_up > 0
                        && p.bytes_down > 0
                })
            },
        )
        .await;
        let principal_before = before_revoke
            .principals
            .iter()
            .find(|p| p.principal_key == SPIFFE_WORKER_ID)
            .expect("SPIFFE principal entry before revoke");
        assert!(principal_before.active_sessions >= 1);
        assert!(!principal_before.disabled);
        assert!(principal_before.bytes_up >= payload.len() as u64);
        assert!(principal_before.bytes_down >= payload.len() as u64);

        // Live-revoke the SPIFFE principal with block_reconnect = true.
        let revoke_response = handle
            .execute(CommandRequest::PrincipalRevoke(PrincipalRevokeCommand {
                principal_key: SPIFFE_WORKER_ID.to_owned(),
                reason: Some("compromised".to_owned()),
                block_reconnect: true,
            }))
            .expect("execute principals.revoke");
        assert!(revoke_response.accepted, "revoke command must be accepted");
        let result = revoke_response
            .result
            .as_ref()
            .expect("revoke command result");
        assert!(
            result["revoked_sessions"].as_u64().unwrap_or(0) >= 1,
            "expected at least 1 revoked session, got {result:?}"
        );

        // The open stream must observe EOF or error promptly (not hang).
        let mut probe = [0u8; 64];
        let read_result = timeout(Duration::from_secs(3), stream.read(&mut probe))
            .await
            .expect("revoked stream must terminate promptly within 3s");
        assert!(
            matches!(read_result, Ok(0) | Err(_)),
            "expected EOF or error on revoked stream, got {read_result:?}"
        );
        drop(stream);
        session.close();
        session_cancel.cancel();
        let _ = timeout(Duration::from_secs(3), driver_task).await;

        // PrincipalsSnapshot must show disabled == true and active_sessions == 0.
        let after_revoke = wait_for_principals(
            &handle,
            "SPIFFE principal disabled with zero active sessions",
            |snap| {
                snap.principals.iter().any(|p| {
                    p.principal_key == SPIFFE_WORKER_ID && p.disabled && p.active_sessions == 0
                })
            },
        )
        .await;
        let principal_after = after_revoke
            .principals
            .iter()
            .find(|p| p.principal_key == SPIFFE_WORKER_ID)
            .expect("SPIFFE principal entry after revoke");
        assert!(principal_after.disabled);
        assert_eq!(principal_after.active_sessions, 0);

        // Event log must contain a principal.revoked event for the SPIFFE principal.
        let events = handle
            .latest(
                64,
                EventFilter {
                    event_types: vec![event_type::PRINCIPAL_REVOKED.to_owned()],
                    ..Default::default()
                },
            )
            .expect("query latest principal.revoked events");
        let revoked_event = events
            .iter()
            .find(|event| {
                event.event_type == event_type::PRINCIPAL_REVOKED
                    && event.principal_key.as_deref() == Some(SPIFFE_WORKER_ID)
            })
            .expect("principal.revoked event must be emitted for SPIFFE principal");
        assert_eq!(revoked_event.payload["reason"], "compromised");
        assert_eq!(revoked_event.payload["block_reconnect"], true);
        assert!(
            revoked_event.payload["revoked_session_count"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        );

        // Reconnect attempt by the same SPIFFE principal must be rejected while block_reconnect is active.
        let reconnect_echo_succeeded = async {
            let Ok((new_session, new_cancel, new_driver)) =
                connect_anytls_mtls(anytls_port, &connector).await
            else {
                return false;
            };
            let outcome = match new_session.open_stream(&destination) {
                Ok(mut new_stream) => {
                    let write_ok = new_stream.write_all(b"should-be-blocked").await.is_ok()
                        && new_stream.flush().await.is_ok();
                    if !write_ok {
                        false
                    } else {
                        let mut buf = [0u8; 32];
                        match timeout(Duration::from_secs(3), new_stream.read(&mut buf)).await {
                            Ok(Ok(1..)) => true,
                            Ok(Ok(0)) | Ok(Err(_)) => false,
                            Err(_) => panic!("blocked reconnect stream hung instead of rejecting"),
                        }
                    }
                }
                Err(_) => false,
            };
            new_session.close();
            new_cancel.cancel();
            let _ = timeout(Duration::from_secs(3), new_driver).await;
            outcome
        }
        .await;
        assert!(
            !reconnect_echo_succeeded,
            "reconnecting SPIFFE principal must be rejected while block_reconnect is active"
        );

        let _ = echo_stop.send(());
        let _ = echo_task.await;
        running.shutdown().await.expect("shutdown proxy cleanly");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn mtls_rejects_wrong_spiffe_trust_domain_at_tls_handshake() {
    timeout(Duration::from_secs(20), async {
        let material = TempMaterial::new("zt-spiffe-wrong-td");
        let ca = TestCa::new("Zero Trust Test CA");
        let (server_cert, server_key) = ca.issue_server("localhost");
        let (intruder_cert, intruder_key) = ca.issue_spiffe_client(SPIFFE_INTRUDER_ID);

        let cert_path = material.path("server.pem");
        let key_path = material.path("server.key");
        let ca_path = material.path("ca.pem");
        std::fs::write(&cert_path, server_cert.pem()).expect("write server.pem");
        std::fs::write(&key_path, server_key.serialize_pem()).expect("write server.key");
        std::fs::write(&ca_path, ca.cert.pem()).expect("write ca.pem");

        let anytls_port = free_port();
        let config = anytls_mtls_config(anytls_port, &cert_path, &key_path, &ca_path);

        let proxy = Proxy::new(config).expect("build proxy");
        let running = spawn_engine(proxy);
        running
            .wait_ready(Instant::now() + Duration::from_secs(5))
            .await
            .expect("proxy startup ready");

        let connector = build_mtls_connector(&ca.cert, &intruder_cert, &intruder_key);
        let tcp = TcpStream::connect(("127.0.0.1", anytls_port))
            .await
            .expect("connect tcp to anytls inbound");

        // In TLS 1.3, the server verifies the client cert after receiving the client's
        // Finished flight and sends a fatal TLS alert; either connect() returns Err immediately
        // or the first post-handshake I/O surfaces the fatal TLS alert.
        let handshake_result: io::Result<()> = timeout(Duration::from_secs(3), async {
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await?;
            tls.write_all(b"probe").await?;
            tls.flush().await?;
            let mut buf = [0u8; 1];
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed connection during mTLS verification",
                ));
            }
            Ok(())
        })
        .await
        .expect("wrong trust domain TLS handshake must fail promptly");

        assert!(
            handshake_result.is_err(),
            "expected TLS handshake with untrusted SPIFFE trust domain to be rejected"
        );

        running.shutdown().await.expect("shutdown proxy cleanly");
    })
    .await
    .expect("test timed out");
}
