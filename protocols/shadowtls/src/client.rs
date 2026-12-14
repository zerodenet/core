//! ShadowTLS v3 client handshake powered by `ztls::Tls13Stream`.

use crate::crypto::{derive_xor_key, recover_decoy_app_data, HmacEngine};
use crate::stream::ShadowTlsV3Stream;
use crate::tls_parser::{
    encode_record_header, parse_server_hello, read_u24, sign_client_hello_session_id,
    TlsRecordHeader, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_HANDSHAKE,
    HANDSHAKE_TYPE_SERVER_HELLO, MAX_TLS_RECORD_LEN, TLS_RECORD_HEADER_LEN,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ztls::fingerprint::ClientHelloProfile;
use ztls::handshake::Tls13Config;
use ztls::stream::Tls13Stream;

const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
const MAX_SERVER_HELLO_FRAGMENTS: usize = 64 * 1024;

/// Configuration for a ShadowTLS v3 client handshake.
#[derive(Clone)]
pub struct ClientHandshakeConfig {
    pub password: String,
    pub sni: String,
    pub strict_mode: bool,
    pub client_fingerprint: Option<ClientHelloProfile>,
    pub insecure: bool,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub handshake_timeout_ms: u64,
}

impl std::fmt::Debug for ClientHandshakeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientHandshakeConfig")
            .field("password", &"<redacted>")
            .field("sni", &self.sni)
            .field("strict_mode", &self.strict_mode)
            .field("client_fingerprint", &self.client_fingerprint)
            .field("insecure", &self.insecure)
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
            .field("handshake_timeout_ms", &self.handshake_timeout_ms)
            .finish()
    }
}

impl ClientHandshakeConfig {
    pub fn new(password: impl Into<String>, sni: impl Into<String>) -> Self {
        Self {
            password: password.into(),
            sni: sni.into(),
            strict_mode: false,
            client_fingerprint: None,
            insecure: false,
            ca_cert_pem: None,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
        }
    }

    pub fn with_strict_mode(mut self, strict_mode: bool) -> Self {
        self.strict_mode = strict_mode;
        self
    }

    pub fn with_fingerprint(mut self, profile: Option<ClientHelloProfile>) -> Self {
        self.client_fingerprint = profile;
        self
    }

    pub fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    pub fn with_ca_cert_pem(mut self, pem: Option<Vec<u8>>) -> Self {
        self.ca_cert_pem = pem;
        self
    }

    pub fn with_handshake_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.handshake_timeout_ms = timeout_ms;
        self
    }
}

/// Performs a full ShadowTLS v3 client handshake over `stream`:
/// 1. Signs `ClientHello.legacy_session_id[28..32]` via `ztls`'s `client_hello_mutator`.
/// 2. Intercepts decoy `ServerHello` + `0x17` records via `HandshakeWrapper` so
///    `ztls` completes full TLS 1.3 handshake + certificate verification.
/// 3. Unwraps `(inner, buffered)` and returns an authenticated [`ShadowTlsV3Stream`].
pub async fn connect_shadowtls_v3<S>(
    stream: S,
    config: &ClientHandshakeConfig,
) -> io::Result<ShadowTlsV3Stream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let password_bytes = config.password.as_bytes().to_vec();
    let mutator_password = password_bytes.clone();
    let server_verifier = build_server_verifier(config.insecure, config.ca_cert_pem.as_deref())?;

    let tls_config = Tls13Config {
        server_name: config.sni.clone(),
        client_hello_profile: config.client_fingerprint.unwrap_or_default(),
        server_verifier,
        client_hello_mutator: Some(Arc::new(move |client_hello: &mut [u8]| {
            let _ = sign_client_hello_session_id(client_hello, &mutator_password);
        })),
        handshake_timeout_ms: config.handshake_timeout_ms,
        ..Tls13Config::default()
    };

    let wrapper = HandshakeWrapper::new(stream, password_bytes.clone(), config.strict_mode);
    let tls = Tls13Stream::connect_async(wrapper, tls_config).await?;
    let tls_server_random = tls.server_random();
    let (wrapper, _ztls_buffered) = tls.into_inner();

    let server_random = wrapper.server_random.or(tls_server_random).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowtls v3 handshake completed without ServerHello.random",
        )
    })?;

    if config.strict_mode && !wrapper.verified_decoy_app_data {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowtls v3 strict_mode: no authenticated decoy record verified",
        ));
    }

    let hmac_sr_c = HmacEngine::new(&password_bytes, &[&server_random, b"C"]);
    let hmac_sr_s = HmacEngine::new(&password_bytes, &[&server_random, b"S"]);
    // Any bytes already unwrapped into `_ztls_buffered` or `wrapper.out_buf` are decoy
    // TLS records (e.g. post-Finished NewSessionTicket) whose `hmac_sr` tag was already
    // stripped by `HandshakeWrapper`. The server cannot switch to `hmac_sr_s` before
    // the client sends its first `hmac_sr_c` record, so only untouched `remaining_raw`
    // wire bytes belong in `ShadowTlsV3Stream`.
    let (inner, remaining_raw, decoy_hmac) = wrapper.into_parts();

    Ok(ShadowTlsV3Stream::new_client(
        inner,
        remaining_raw,
        hmac_sr_s,
        hmac_sr_c,
        decoy_hmac,
    ))
}

fn build_server_verifier(
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> io::Result<Option<Arc<dyn ServerCertVerifier>>> {
    if insecure {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        return Ok(Some(Arc::new(InsecureServerVerifier { provider })));
    }
    let Some(pem) = ca_cert_pem else {
        return Ok(None);
    };
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(pem) {
        let der = cert.map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid shadowtls CA PEM certificate: {err}"),
            )
        })?;
        roots.add(der).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to add shadowtls CA certificate: {err}"),
            )
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shadowtls ca_cert_pem did not contain any certificates",
        ));
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    Ok(Some(verifier))
}

#[derive(Debug)]
struct InsecureServerVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for InsecureServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Inspects server -> client TLS records during the `ztls` handshake:
/// - Captures `ServerHello.random` (skipping HelloRetryRequest).
/// - Verifies, strips the 4-byte `hmac_sr` tag, and un-XORs decoy `0x17` records
///   before delivering them to `ztls`.
struct HandshakeWrapper<S> {
    inner: S,
    password: Vec<u8>,
    strict_mode: bool,
    raw_in: Vec<u8>,
    raw_pos: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    server_hello_fragments: Vec<u8>,
    server_random: Option<[u8; 32]>,
    hmac_sr: Option<HmacEngine>,
    xor_key: Option<[u8; 32]>,
    verified_decoy_app_data: bool,
}

impl<S> HandshakeWrapper<S> {
    fn new(inner: S, password: Vec<u8>, strict_mode: bool) -> Self {
        Self {
            inner,
            password,
            strict_mode,
            raw_in: Vec::new(),
            raw_pos: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            server_hello_fragments: Vec::new(),
            server_random: None,
            hmac_sr: None,
            xor_key: None,
            verified_decoy_app_data: false,
        }
    }

    fn into_parts(self) -> (S, Vec<u8>, Option<HmacEngine>) {
        let remaining_raw = if self.raw_pos < self.raw_in.len() {
            self.raw_in[self.raw_pos..].to_vec()
        } else {
            Vec::new()
        };
        (self.inner, remaining_raw, self.hmac_sr)
    }

    fn drain_out(&mut self, dst: &mut ReadBuf<'_>) -> bool {
        if self.out_pos >= self.out_buf.len() {
            return false;
        }
        let avail = &self.out_buf[self.out_pos..];
        let n = avail.len().min(dst.remaining());
        dst.put_slice(&avail[..n]);
        self.out_pos += n;
        if self.out_pos >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        }
        true
    }

    fn process_one_record(&mut self) -> io::Result<bool> {
        let avail = &self.raw_in[self.raw_pos..];
        if avail.len() < TLS_RECORD_HEADER_LEN {
            return Ok(false);
        }
        let header = TlsRecordHeader::parse(avail).expect("5-byte header");
        let body_len = header.length as usize;
        if body_len > MAX_TLS_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS record exceeds maximum size during shadowtls handshake",
            ));
        }
        let total = TLS_RECORD_HEADER_LEN + body_len;
        if avail.len() < total {
            return Ok(false);
        }

        let record_start = self.raw_pos;
        let body_start = self.raw_pos + TLS_RECORD_HEADER_LEN;
        let body_end = self.raw_pos + total;

        match header.content_type {
            CONTENT_TYPE_HANDSHAKE => {
                if self.server_random.is_none() {
                    let body = self.raw_in[body_start..body_end].to_vec();
                    self.inspect_server_hello_fragment(&body)?;
                }
                self.out_buf
                    .extend_from_slice(&self.raw_in[record_start..body_end]);
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                let body = &self.raw_in[body_start..body_end];
                if let (Some(hmac_sr), Some(xor_key)) = (&mut self.hmac_sr, &self.xor_key) {
                    if let Some(restored) = recover_decoy_app_data(body, xor_key, hmac_sr) {
                        self.verified_decoy_app_data = true;
                        let new_hdr = encode_record_header(
                            CONTENT_TYPE_APPLICATION_DATA,
                            header.version,
                            restored.len() as u16,
                        );
                        self.out_buf.extend_from_slice(&new_hdr);
                        self.out_buf.extend_from_slice(&restored);
                    } else if self.strict_mode {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowtls strict_mode: decoy 0x17 record HMAC verification failed",
                        ));
                    } else {
                        self.out_buf
                            .extend_from_slice(&self.raw_in[record_start..body_end]);
                    }
                } else if self.strict_mode {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "shadowtls strict_mode: unexpected 0x17 record before ServerHello",
                    ));
                } else {
                    self.out_buf
                        .extend_from_slice(&self.raw_in[record_start..body_end]);
                }
            }
            _ => {
                self.out_buf
                    .extend_from_slice(&self.raw_in[record_start..body_end]);
            }
        }

        self.raw_pos = body_end;
        if self.raw_pos == self.raw_in.len() {
            self.raw_in.clear();
            self.raw_pos = 0;
        }
        Ok(true)
    }

    fn inspect_server_hello_fragment(&mut self, body: &[u8]) -> io::Result<()> {
        if self.server_hello_fragments.len().saturating_add(body.len()) > MAX_SERVER_HELLO_FRAGMENTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello handshake fragment exceeds limit",
            ));
        }
        self.server_hello_fragments.extend_from_slice(body);

        // Drain complete handshake messages inside the fragment buffer.
        while self.server_hello_fragments.len() >= 4 {
            let hs_type = self.server_hello_fragments[0];
            let hs_len = read_u24(&self.server_hello_fragments[1..4]);
            let total = 4 + hs_len;
            if self.server_hello_fragments.len() < total {
                break;
            }
            if hs_type == HANDSHAKE_TYPE_SERVER_HELLO {
                if let Some(sh) = parse_server_hello(&self.server_hello_fragments[..total]) {
                    if !sh.is_hello_retry_request {
                        if !sh.is_tls13 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadowtls v3 requires TLS 1.3 decoy ServerHello",
                            ));
                        }
                        self.server_random = Some(sh.server_random);
                        self.hmac_sr = Some(HmacEngine::new(&self.password, &[&sh.server_random]));
                        self.xor_key = Some(derive_xor_key(&self.password, &sh.server_random));
                    }
                }
            }
            self.server_hello_fragments.drain(..total);
            if self.server_random.is_some() {
                self.server_hello_fragments.clear();
                break;
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HandshakeWrapper<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if this.drain_out(buf) {
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.process_one_record() {
                Err(err) => return Poll::Ready(Err(err)),
                Ok(true) => {
                    if this.drain_out(buf) {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Ok(false) => {}
            }

            let mut tmp = [0u8; 8192];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HandshakeWrapper<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
