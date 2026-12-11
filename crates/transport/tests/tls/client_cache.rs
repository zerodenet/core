use super::client_arc;
use crate::profile::OwnedClientTlsProfile;
use std::sync::Arc;

fn profile() -> OwnedClientTlsProfile {
    OwnedClientTlsProfile {
        options: Default::default(),
        server_name: Some("one.example".into()),
        disable_sni: false,
        ca_cert_path: None,
        insecure: false,
        alpn: vec!["http/1.1".into()],
        client_fingerprint: None,
    }
}

#[test]
fn stateless_client_config_shares_across_names_but_not_verification_or_alpn_policies() {
    let load = |p: &OwnedClientTlsProfile| client_arc(p, None, false, None).unwrap();
    let policy = profile();
    let base = load(&policy);
    let mut other = policy.clone();
    other.server_name = Some("two.example".into());
    assert!(Arc::ptr_eq(&base, &load(&other)));

    for change in [
        (|p: &mut OwnedClientTlsProfile| p.disable_sni = true) as fn(&mut OwnedClientTlsProfile),
        |p| p.alpn = vec!["h2".into()],
        |p| p.insecure = true,
        |p| p.options.disable_system_roots = true,
        |p| p.options.verify_peer_names = vec!["other.example".into()],
        |p| p.options.parameters.enable_session_resumption = true,
    ] {
        let mut other = policy.clone();
        change(&mut other);
        assert!(!Arc::ptr_eq(&base, &load(&other)));
    }
    assert!(!Arc::ptr_eq(
        &base,
        &client_arc(&policy, None, true, None).unwrap()
    ));
}

#[test]
fn private_ca_without_tickets_drops_with_its_owner_and_a_ticket_hit_requires_current_ca() {
    let mut policy = profile();
    policy.ca_cert_path = Some("does-not-exist/client-cache-ca.pem".into());
    let ca = rcgen::generate_simple_self_signed(vec!["one.example".into()]).unwrap();
    let updated_ca = rcgen::generate_simple_self_signed(vec!["one.example".into()]).unwrap();
    let pem = ca.cert.pem();
    let updated_pem = updated_ca.cert.pem();
    let from_grant = |p: &OwnedClientTlsProfile, pem: &str| {
        client_arc(p, None, false, Some(pem.as_bytes())).unwrap()
    };
    let original = from_grant(&policy, &pem);
    let weak = Arc::downgrade(&original);
    drop(original);
    assert!(weak.upgrade().is_none());

    policy.options.parameters.enable_session_resumption = true;
    let original = from_grant(&policy, &pem);
    assert!(Arc::ptr_eq(&original, &from_grant(&policy, &pem)));
    assert!(client_arc(&policy, None, false, None).is_err());
    assert!(client_arc(&policy, None, false, Some(b"invalid replacement")).is_err());
    assert!(!Arc::ptr_eq(&original, &from_grant(&policy, &updated_pem)));
    policy.server_name = Some("two.example".into());
    assert!(!Arc::ptr_eq(&original, &from_grant(&policy, &pem)));
}

#[tokio::test]
async fn shared_stateless_config_uses_each_connection_name_without_resuming() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let certificate = rcgen::generate_simple_self_signed(vec!["one.example".into()]).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .unwrap();
    assert!(server.send_tls13_tickets > 0);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let mut policy = profile();
    policy.insecure = true; // Only the fixture handshake and wire SNI are under test.
    let shared = client_arc(&policy, None, false, None).unwrap();
    for name in ["one.example", "one.example", "two.example"] {
        policy.server_name = Some(name.to_owned());
        let config = client_arc(&policy, None, false, None).unwrap();
        assert!(Arc::ptr_eq(&shared, &config));
        let (client, server) = tokio::io::duplex(32 * 1024);
        let server = async {
            let mut stream = acceptor.accept(server).await.unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some(name));
            stream.write_all(b"x").await.unwrap();
            stream.flush().await.unwrap();
        };
        let client = async {
            let mut stream = tokio_rustls::TlsConnector::from(config)
                .connect(name.try_into().unwrap(), client)
                .await
                .unwrap();
            // Read data so the client also processes any preceding server tickets.
            let mut data = [0];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(data, *b"x");
            assert_eq!(
                stream.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Full)
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}
