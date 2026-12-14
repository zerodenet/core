use super::*;
use crate::profile::OwnedServerTlsProfile;
use crate::tls::{accept_tls_handshake, source::PreparedServer};
use rcgen::{
    date_time_ymd, string::Ia5String, BasicConstraints, CertificateParams,
    CertificateRevocationListParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams, SanType,
    SerialNumber,
};
use rustls::pki_types::PrivateKeyDer;
use std::num::NonZeroUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zero_platform_tokio::contract::{
    component::{
        ComponentSpec, GrantedDatagramListener, ResourceAccess, ResourceDeclaration, ResourceOwner,
        RoleKind,
    },
    packet::BoxPacketSession,
    BoxFuture, CancellationToken, ChannelError, Impact, Reason, Stage,
};

struct TestCa {
    cert: rcgen::Certificate,
    key: KeyPair,
    params: CertificateParams,
}

impl TestCa {
    fn new(cn: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key, params }
    }

    fn issue_server(&self, dns_name: &str) -> (rcgen::Certificate, KeyPair) {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert, key)
    }

    fn issue_client(&self, cn: Option<&str>, sans: Vec<SanType>) -> (rcgen::Certificate, KeyPair) {
        self.issue_client_with_serial(cn, sans, None)
    }

    fn issue_client_with_serial(
        &self,
        cn: Option<&str>,
        sans: Vec<SanType>,
        serial: Option<u64>,
    ) -> (rcgen::Certificate, KeyPair) {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        if let Some(serial) = serial {
            params.serial_number = Some(SerialNumber::from(serial));
        }
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let mut dn = DistinguishedName::new();
        if let Some(cn) = cn {
            dn.push(DnType::CommonName, cn);
        }
        params.distinguished_name = dn;
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert, key)
    }

    fn issue_crl(&self, crl_number: u64, revoked_serials: &[u64]) -> String {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let revoked_certs = revoked_serials
            .iter()
            .map(|serial| RevokedCertParams {
                serial_number: SerialNumber::from(*serial),
                revocation_time: date_time_ymd(2025, 1, 1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect();
        let params = CertificateRevocationListParams {
            this_update: date_time_ymd(2025, 1, 1),
            next_update: date_time_ymd(2035, 1, 1),
            crl_number: SerialNumber::from(crl_number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        params.signed_by(&issuer).unwrap().pem().unwrap()
    }
}

fn uri_san(uri: &str) -> SanType {
    SanType::URI(Ia5String::try_from(uri.to_owned()).unwrap())
}

fn dns_san(dns: &str) -> SanType {
    SanType::DnsName(Ia5String::try_from(dns.to_owned()).unwrap())
}

fn email_san(email: &str) -> SanType {
    SanType::Rfc822Name(Ia5String::try_from(email.to_owned()).unwrap())
}

#[test]
fn extract_client_identity_prioritizes_spiffe_then_dns_email_then_cn() {
    let ca = TestCa::new("Test CA");

    let (spiffe_cert, _) = ca.issue_client(
        Some("fallback-cn"),
        vec![
            dns_san("Api.Corp.Example"),
            uri_san("spiffe://corp.example/ns/prod/sa/api"),
            email_san("Ops@Corp.Example"),
        ],
    );
    assert_eq!(
        extract_client_identity(spiffe_cert.der().as_ref()).unwrap(),
        Some("spiffe://corp.example/ns/prod/sa/api".to_owned())
    );

    let (dns_cert, _) = ca.issue_client(
        Some("fallback-cn"),
        vec![
            uri_san("spiffe://corp.example/ns/../escape"),
            uri_san("spiffe://UPPER.EXAMPLE/ns/prod/sa/api"),
            dns_san("Api.Corp.Example"),
            email_san("Ops@Corp.Example"),
        ],
    );
    assert_eq!(
        extract_client_identity(dns_cert.der().as_ref()).unwrap(),
        Some("api.corp.example".to_owned())
    );

    let (email_cert, _) = ca.issue_client(Some("fallback-cn"), vec![email_san("Ops@Corp.Example")]);
    assert_eq!(
        extract_client_identity(email_cert.der().as_ref()).unwrap(),
        Some("ops@corp.example".to_owned())
    );

    let (cn_cert, _) = ca.issue_client(Some("service-cn"), Vec::new());
    assert_eq!(
        extract_client_identity(cn_cert.der().as_ref()).unwrap(),
        Some("service-cn".to_owned())
    );

    let (empty_cert, _) = ca.issue_client(None, Vec::new());
    assert_eq!(
        extract_client_identity(empty_cert.der().as_ref()).unwrap(),
        None
    );
}

#[test]
fn verify_allowed_identity_enforces_spiffe_trust_domains_and_san_wildcards() {
    let ca = TestCa::new("Test CA");
    let (spiffe_cert, _) = ca.issue_client(
        Some("workload"),
        vec![
            uri_san("spiffe://corp.example/ns/prod/sa/api"),
            dns_san("api.svc.corp.example"),
        ],
    );
    let der = spiffe_cert.der().as_ref();

    assert!(verify_allowed_identity(der, &["corp.example".into()], &[]).is_ok());
    assert!(verify_allowed_identity(der, &["other.example".into()], &[]).is_err());

    assert!(verify_allowed_identity(
        der,
        &["corp.example".into()],
        &["spiffe://corp.example/ns/prod/sa/api".into()],
    )
    .is_ok());
    assert!(verify_allowed_identity(der, &[], &["spiffe://corp.example/*".into()]).is_ok());
    assert!(verify_allowed_identity(der, &[], &["spiffe://corp.example/ns/prod/*".into()]).is_ok());
    assert!(
        verify_allowed_identity(der, &[], &["spiffe://corp.example/ns/staging/*".into()]).is_err()
    );
    assert!(verify_allowed_identity(der, &[], &["spiffe://corp/*".into()]).is_err());

    assert!(verify_allowed_identity(der, &[], &["*.svc.corp.example".into()]).is_ok());
    assert!(verify_allowed_identity(der, &[], &["*.corp.example".into()]).is_err());

    let (no_spiffe, _) = ca.issue_client(Some("client-a"), vec![email_san("Ops@Corp.Example")]);
    assert!(
        verify_allowed_identity(no_spiffe.der().as_ref(), &["corp.example".into()], &[],).is_err()
    );
    assert!(
        verify_allowed_identity(no_spiffe.der().as_ref(), &[], &["ops@corp.example".into()],)
            .is_ok()
    );
    assert!(verify_allowed_identity(no_spiffe.der().as_ref(), &[], &["client-a".into()]).is_ok());
    assert!(verify_allowed_identity(no_spiffe.der().as_ref(), &[], &["client-b".into()]).is_err());
}

struct DeclaredFiles(zero_platform_tokio::file::declared::DeclaredFileReads);

fn unsupported<T: Send + 'static>() -> BoxFuture<'static, Result<T, ChannelError>> {
    Box::pin(async {
        Err(ChannelError::new(
            Stage::Prepare,
            Reason::Unsupported,
            Impact::Component,
        ))
    })
}

impl ResourceAccess for DeclaredFiles {
    fn read_file(
        &self,
        path: PathBuf,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<u8>, ChannelError>> {
        self.0.read(path, limit)
    }

    fn listen_tcp(
        &self,
        _: zero_core::request::Destination,
    ) -> BoxFuture<'_, Result<zero_platform_tokio::ControlledTcpListener, ChannelError>> {
        unsupported()
    }

    fn listen_datagram(
        &self,
        _: zero_core::request::Destination,
    ) -> BoxFuture<'_, Result<GrantedDatagramListener, ChannelError>> {
        unsupported()
    }

    fn open_device(&self, _: Arc<str>) -> BoxFuture<'_, Result<BoxPacketSession, ChannelError>> {
        unsupported()
    }
}

async fn run_mtls_handshake(
    acceptor: crate::tls::TlsAcceptor,
    server_roots: RootCertStore,
    client_identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
) -> io::Result<Option<String>> {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (release, held) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let mut tls = accept_tls_handshake(&acceptor, server_io).await?;
        let identity = tls.verified_client_identity();
        let mut byte = [0u8; 1];
        tls.read_exact(&mut byte).await?;
        tls.write_all(&byte).await?;
        tls.flush().await?;
        let _ = held.await;
        let _ = tls.shutdown().await;
        Ok::<_, io::Error>(identity)
    });

    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(server_roots);

    let client_config = match client_identity {
        Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key).unwrap(),
        None => builder.with_no_client_auth(),
    };

    let client_result: io::Result<()> = async {
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                client_io,
            )
            .await?;
        tls.write_all(b"k").await?;
        tls.flush().await?;
        let mut echo = [0u8; 1];
        tls.read_exact(&mut echo).await?;
        assert_eq!(echo, [b'k']);
        tls.shutdown().await?;
        Ok(())
    }
    .await;

    let _ = release.send(());
    let server_result = server_task.await.unwrap();
    match (client_result, server_result) {
        (Ok(()), Ok(identity)) => Ok(identity),
        (_, Err(err)) => Err(err),
        (Err(err), Ok(_)) => Err(err),
    }
}

#[tokio::test]
async fn hosted_mtls_loopback_enforces_ca_and_spiffe_trust_domain_and_declares_ca_files() {
    let dir = tempfile::tempdir().unwrap();
    let trusted_ca = TestCa::new("Trusted Client CA");
    let untrusted_ca = TestCa::new("Untrusted Client CA");
    let (server_cert, server_key) = trusted_ca.issue_server("localhost");

    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let ca_path = dir.path().join("client-ca.pem");

    // Create PreparedServer BEFORE writing any files to prove PreparedServer::new is strictly cold.
    let profile = OwnedServerTlsProfile {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        alpn: Vec::new(),
        server_fingerprint: None,
        options: ServerTlsOptions {
            client_ca_paths: vec![ca_path.to_string_lossy().into_owned()],
            require_client_cert: true,
            allowed_spiffe_trust_domains: vec!["corp.example".into()],
            allowed_client_sans: vec!["spiffe://corp.example/ns/prod/*".into()],
            ..Default::default()
        },
    };
    let plan = PreparedServer::new(&profile, None, false).unwrap();
    plan.set_file_read_limit(NonZeroUsize::new(16 * 1024).unwrap())
        .unwrap();

    // Verify tls::source::declare includes client_ca_paths as declared File resources.
    let mut spec = ComponentSpec {
        owner: ResourceOwner::Component,
        roles: vec![RoleKind::Inbound],
        dependencies: Vec::new(),
        static_identity: Arc::from([1u8; 32].as_slice()),
        resources: Vec::new(),
        task_limit: None,
    };
    crate::tls::source::declare(&mut spec, std::slice::from_ref(&plan));
    assert!(spec.resources.iter().any(|r| matches!(
        r,
        ResourceDeclaration::File { path, .. } if *path == ca_path
    )));

    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, trusted_ca.cert.pem()).unwrap();

    let files = DeclaredFiles(
        zero_platform_tokio::file::declared::DeclaredFileReads::new(
            [
                (cert_path.clone(), 16 * 1024),
                (key_path.clone(), 16 * 1024),
                (ca_path.clone(), 16 * 1024),
            ],
            CancellationToken::new(),
        )
        .unwrap(),
    );
    files.0.activate();
    plan.load_initial(&files).await.unwrap();

    let mut server_roots = RootCertStore::empty();
    server_roots.add(trusted_ca.cert.der().clone()).unwrap();

    // 1. Valid CA-signed SPIFFE client certificate succeeds and exposes verified_client_identity.
    let (valid_client_cert, valid_client_key) = trusted_ca.issue_client(
        Some("api"),
        vec![uri_san("spiffe://corp.example/ns/prod/sa/api")],
    );
    let identity = run_mtls_handshake(
        plan.acceptor(),
        server_roots.clone(),
        Some((
            valid_client_cert.der().clone(),
            PrivateKeyDer::Pkcs8(valid_client_key.serialize_der().into()),
        )),
    )
    .await
    .unwrap();
    assert_eq!(
        identity.as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/api")
    );

    // 2. Untrusted CA is rejected during TLS handshake.
    let (untrusted_cert, untrusted_key) = untrusted_ca.issue_client(
        Some("api"),
        vec![uri_san("spiffe://corp.example/ns/prod/sa/api")],
    );
    assert!(run_mtls_handshake(
        plan.acceptor(),
        server_roots.clone(),
        Some((
            untrusted_cert.der().clone(),
            PrivateKeyDer::Pkcs8(untrusted_key.serialize_der().into()),
        )),
    )
    .await
    .is_err());

    // 3. Trusted CA but wrong SPIFFE trust domain is rejected during TLS handshake.
    let (wrong_td_cert, wrong_td_key) = trusted_ca.issue_client(
        Some("api"),
        vec![uri_san("spiffe://other.example/ns/prod/sa/api")],
    );
    assert!(run_mtls_handshake(
        plan.acceptor(),
        server_roots.clone(),
        Some((
            wrong_td_cert.der().clone(),
            PrivateKeyDer::Pkcs8(wrong_td_key.serialize_der().into()),
        )),
    )
    .await
    .is_err());

    // 4. Trusted CA & trust domain but non-matching SAN allowlist path is rejected.
    let (wrong_san_cert, wrong_san_key) = trusted_ca.issue_client(
        Some("api"),
        vec![uri_san("spiffe://corp.example/ns/staging/sa/api")],
    );
    assert!(run_mtls_handshake(
        plan.acceptor(),
        server_roots.clone(),
        Some((
            wrong_san_cert.der().clone(),
            PrivateKeyDer::Pkcs8(wrong_san_key.serialize_der().into()),
        )),
    )
    .await
    .is_err());

    // 5. Missing client cert when require_client_cert = true is rejected.
    assert!(
        run_mtls_handshake(plan.acceptor(), server_roots.clone(), None)
            .await
            .is_err()
    );

    let report = files
        .0
        .shutdown(tokio::time::Instant::now() + std::time::Duration::from_secs(3))
        .await
        .unwrap();
    assert!(report.is_complete());
}

#[tokio::test]
async fn optional_client_cert_allows_anonymous_and_extracts_verified_identity_when_presented() {
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new("Optional Client CA");
    let (server_cert, server_key) = ca.issue_server("localhost");

    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let ca_path = dir.path().join("client-ca.pem");
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca.cert.pem()).unwrap();

    let profile = OwnedServerTlsProfile {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        alpn: Vec::new(),
        server_fingerprint: None,
        options: ServerTlsOptions {
            client_ca_paths: vec![ca_path.to_string_lossy().into_owned()],
            require_client_cert: false,
            ..Default::default()
        },
    };
    let acceptor = crate::tls::build_tls_acceptor(&profile, None).unwrap();

    let mut server_roots = RootCertStore::empty();
    server_roots.add(ca.cert.der().clone()).unwrap();

    // Anonymous client succeeds with None identity.
    let anon = run_mtls_handshake(acceptor.clone(), server_roots.clone(), None)
        .await
        .unwrap();
    assert_eq!(anon, None);

    // Authenticated client succeeds with extracted SPIFFE identity.
    let (client_cert, client_key) = ca.issue_client(
        None,
        vec![uri_san("spiffe://corp.example/ns/prod/sa/worker")],
    );
    let authed = run_mtls_handshake(
        acceptor,
        server_roots,
        Some((
            client_cert.der().clone(),
            PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
        )),
    )
    .await
    .unwrap();
    assert_eq!(
        authed.as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/worker")
    );
}

#[tokio::test]
async fn library_mtls_enforces_crl_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new("CRL Library CA");
    let (server_cert, server_key) = ca.issue_server("localhost");
    let (good_cert, good_key) = ca.issue_client_with_serial(
        Some("good"),
        vec![uri_san("spiffe://corp.example/ns/prod/sa/good")],
        Some(10),
    );
    let (revoked_cert, revoked_key) = ca.issue_client_with_serial(
        Some("revoked"),
        vec![uri_san("spiffe://corp.example/ns/prod/sa/revoked")],
        Some(11),
    );

    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let ca_path = dir.path().join("client-ca.pem");
    let crl_path = dir.path().join("client.crl.pem");
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca.cert.pem()).unwrap();
    std::fs::write(&crl_path, ca.issue_crl(1, &[11])).unwrap();

    let profile = OwnedServerTlsProfile {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        alpn: Vec::new(),
        server_fingerprint: None,
        options: ServerTlsOptions {
            client_ca_paths: vec![ca_path.to_string_lossy().into_owned()],
            client_crl_paths: vec![crl_path.to_string_lossy().into_owned()],
            require_client_cert: true,
            ..Default::default()
        },
    };
    let acceptor = crate::tls::build_tls_acceptor(&profile, None).unwrap();

    let mut server_roots = RootCertStore::empty();
    server_roots.add(ca.cert.der().clone()).unwrap();

    let good = run_mtls_handshake(
        acceptor.clone(),
        server_roots.clone(),
        Some((
            good_cert.der().clone(),
            PrivateKeyDer::Pkcs8(good_key.serialize_der().into()),
        )),
    )
    .await
    .unwrap();
    assert_eq!(
        good.as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/good")
    );

    assert!(run_mtls_handshake(
        acceptor,
        server_roots,
        Some((
            revoked_cert.der().clone(),
            PrivateKeyDer::Pkcs8(revoked_key.serialize_der().into()),
        )),
    )
    .await
    .is_err());
}

#[tokio::test]
async fn hosted_mtls_crl_declares_files_hot_reloads_and_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new("Hosted CRL CA");
    let rotated_ca = TestCa::new("Rotated Client CA");
    let (server_cert, server_key) = ca.issue_server("localhost");
    let (good_cert, good_key) = ca.issue_client_with_serial(
        Some("good"),
        vec![uri_san("spiffe://corp.example/ns/prod/sa/good")],
        Some(100),
    );
    let (revoked_cert, revoked_key) = ca.issue_client_with_serial(
        Some("revoked"),
        vec![uri_san("spiffe://corp.example/ns/prod/sa/revoked")],
        Some(101),
    );
    let (rotated_cert, rotated_key) = rotated_ca.issue_client_with_serial(
        Some("rotated"),
        vec![uri_san("spiffe://corp.example/ns/prod/sa/rotated")],
        Some(200),
    );

    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let ca_path = dir.path().join("client-ca.pem");
    let crl_path = dir.path().join("client.crl.pem");

    // Cold construction before files exist.
    let profile = OwnedServerTlsProfile {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        alpn: Vec::new(),
        server_fingerprint: None,
        options: ServerTlsOptions {
            client_ca_paths: vec![ca_path.to_string_lossy().into_owned()],
            client_crl_paths: vec![crl_path.to_string_lossy().into_owned()],
            require_client_cert: true,
            ..Default::default()
        },
    };
    let plan = PreparedServer::new(&profile, None, false).unwrap();
    plan.set_file_read_limit(NonZeroUsize::new(32 * 1024).unwrap())
        .unwrap();

    // Verify both CA and CRL paths are declared as File resources.
    let mut spec = ComponentSpec {
        owner: ResourceOwner::Component,
        roles: vec![RoleKind::Inbound],
        dependencies: Vec::new(),
        static_identity: Arc::from([2u8; 32].as_slice()),
        resources: Vec::new(),
        task_limit: None,
    };
    crate::tls::source::declare(&mut spec, std::slice::from_ref(&plan));
    assert!(spec.resources.iter().any(|r| matches!(
        r,
        ResourceDeclaration::File { path, .. } if *path == ca_path
    )));
    assert!(spec.resources.iter().any(|r| matches!(
        r,
        ResourceDeclaration::File { path, .. } if *path == crl_path
    )));

    // Initial load with empty CRL: both serial 100 and 101 succeed; rotated CA fails.
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca.cert.pem()).unwrap();
    std::fs::write(&crl_path, ca.issue_crl(1, &[])).unwrap();

    let stop = CancellationToken::new();
    let files = DeclaredFiles(
        zero_platform_tokio::file::declared::DeclaredFileReads::new(
            [
                (cert_path.clone(), 32 * 1024),
                (key_path.clone(), 32 * 1024),
                (ca_path.clone(), 32 * 1024),
                (crl_path.clone(), 32 * 1024),
            ],
            stop.clone(),
        )
        .unwrap(),
    );
    files.0.activate();
    plan.load_initial(&files).await.unwrap();

    let mut server_roots = RootCertStore::empty();
    server_roots.add(ca.cert.der().clone()).unwrap();

    assert_eq!(
        run_mtls_handshake(
            plan.acceptor(),
            server_roots.clone(),
            Some((
                good_cert.der().clone(),
                PrivateKeyDer::Pkcs8(good_key.serialize_der().into()),
            )),
        )
        .await
        .unwrap()
        .as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/good")
    );
    assert_eq!(
        run_mtls_handshake(
            plan.acceptor(),
            server_roots.clone(),
            Some((
                revoked_cert.der().clone(),
                PrivateKeyDer::Pkcs8(revoked_key.serialize_der().into()),
            )),
        )
        .await
        .unwrap()
        .as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/revoked")
    );
    assert!(run_mtls_handshake(
        plan.acceptor(),
        server_roots.clone(),
        Some((
            rotated_cert.der().clone(),
            PrivateKeyDer::Pkcs8(rotated_key.serialize_der().into()),
        )),
    )
    .await
    .is_err());

    // Hot-reload CRL revoking serial 101 AND adding rotated CA + its empty CRL.
    let combined_ca = format!("{}\n{}", ca.cert.pem(), rotated_ca.cert.pem());
    let combined_crl = format!(
        "{}\n{}",
        ca.issue_crl(2, &[101]),
        rotated_ca.issue_crl(1, &[])
    );
    std::fs::write(&ca_path, combined_ca).unwrap();
    std::fs::write(&crl_path, combined_crl).unwrap();
    plan.reload_client_cas(&files, &stop).await.unwrap();

    assert!(run_mtls_handshake(
        plan.acceptor(),
        server_roots.clone(),
        Some((
            revoked_cert.der().clone(),
            PrivateKeyDer::Pkcs8(revoked_key.serialize_der().into()),
        )),
    )
    .await
    .is_err());
    assert_eq!(
        run_mtls_handshake(
            plan.acceptor(),
            server_roots.clone(),
            Some((
                good_cert.der().clone(),
                PrivateKeyDer::Pkcs8(good_key.serialize_der().into()),
            )),
        )
        .await
        .unwrap()
        .as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/good")
    );
    assert_eq!(
        run_mtls_handshake(
            plan.acceptor(),
            server_roots.clone(),
            Some((
                rotated_cert.der().clone(),
                PrivateKeyDer::Pkcs8(rotated_key.serialize_der().into()),
            )),
        )
        .await
        .unwrap()
        .as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/rotated")
    );

    // Fail-closed retention: corrupted CRL fails reload and preserves prior active verifier.
    std::fs::write(&crl_path, "not a valid CRL pem").unwrap();
    assert!(plan.reload_client_cas(&files, &stop).await.is_err());

    assert!(run_mtls_handshake(
        plan.acceptor(),
        server_roots.clone(),
        Some((
            revoked_cert.der().clone(),
            PrivateKeyDer::Pkcs8(revoked_key.serialize_der().into()),
        )),
    )
    .await
    .is_err());
    assert_eq!(
        run_mtls_handshake(
            plan.acceptor(),
            server_roots,
            Some((
                good_cert.der().clone(),
                PrivateKeyDer::Pkcs8(good_key.serialize_der().into()),
            )),
        )
        .await
        .unwrap()
        .as_deref(),
        Some("spiffe://corp.example/ns/prod/sa/good")
    );

    let report = files
        .0
        .shutdown(tokio::time::Instant::now() + std::time::Duration::from_secs(3))
        .await
        .unwrap();
    assert!(report.is_complete());
}
