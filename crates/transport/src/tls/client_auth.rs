//! Server-side mTLS client certificate verification and identity extraction.
use std::{
    io,
    path::PathBuf,
    sync::{Arc, RwLock},
};

use rustls::{
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        WebPkiClientVerifier,
    },
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore,
    SignatureScheme,
};
use x509_parser::extensions::GeneralName;
use zero_traits::ServerTlsOptions;

const MAX_SPIFFE_URI_LEN: usize = 2048;

/// Parse and validate a SPIFFE ID URI (`spiffe://<trust-domain>/<workload-path>`).
/// Returns `(trust_domain, workload_path)` when valid.
pub fn parse_spiffe_uri(uri: &str) -> Option<(&str, &str)> {
    if uri.len() > MAX_SPIFFE_URI_LEN {
        return None;
    }
    let rest = uri.strip_prefix("spiffe://")?;
    let (trust_domain, workload_path) = rest.split_once('/')?;
    ztls::settings::validate_spiffe_trust_domain(trust_domain).ok()?;
    if workload_path.is_empty()
        || workload_path
            .bytes()
            .any(|b| b <= 32 || b >= 127 || b == b'?' || b == b'#')
    {
        return None;
    }
    if workload_path
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return None;
    }
    Some((trust_domain, workload_path))
}

/// Extract a canonical client identity from a leaf X.509 DER certificate.
///
/// Priority order:
/// 1. First valid SPIFFE URI SAN (`spiffe://<trust-domain>/<workload-path>`).
/// 2. First DNS SAN (lowercased) or RFC822 Email SAN (lowercased).
/// 3. First Subject Common Name (CN).
pub fn extract_client_identity(der: &[u8]) -> io::Result<Option<String>> {
    let (_, parsed) = x509_parser::parse_x509_certificate(der)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let mut spiffe_uri: Option<String> = None;
    let mut fallback_san: Option<String> = None;
    if let Some(san) = parsed
        .subject_alternative_name()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?
    {
        for name in &san.value.general_names {
            match name {
                GeneralName::URI(uri) => {
                    if parse_spiffe_uri(uri).is_some() {
                        if spiffe_uri.is_some() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SPIFFE X.509-SVID must contain at most one SPIFFE URI SAN",
                            ));
                        }
                        spiffe_uri = Some((*uri).to_owned());
                    }
                }
                GeneralName::DNSName(dns) if fallback_san.is_none() && !dns.is_empty() => {
                    fallback_san = Some(dns.to_ascii_lowercase());
                }
                GeneralName::RFC822Name(email) if fallback_san.is_none() && !email.is_empty() => {
                    fallback_san = Some(email.to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }
    if spiffe_uri.is_some() {
        return Ok(spiffe_uri);
    }
    if fallback_san.is_some() {
        return Ok(fallback_san);
    }

    for cn in parsed.subject().iter_common_name() {
        if let Ok(value) = cn.as_str() {
            if !value.is_empty() {
                return Ok(Some(value.to_owned()));
            }
        }
    }
    Ok(None)
}

/// Enforce configured SPIFFE trust-domain and SAN allowlists against a leaf X.509 DER certificate.
pub fn verify_allowed_identity(
    der: &[u8],
    allowed_spiffe_trust_domains: &[String],
    allowed_client_sans: &[String],
) -> io::Result<()> {
    if allowed_spiffe_trust_domains.is_empty() && allowed_client_sans.is_empty() {
        return Ok(());
    }

    let (_, parsed) = x509_parser::parse_x509_certificate(der)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let mut spiffe_uris: Vec<(&str, &str)> = Vec::new();
    let mut uris: Vec<&str> = Vec::new();
    let mut dns_names: Vec<&str> = Vec::new();
    let mut emails: Vec<&str> = Vec::new();

    if let Some(san) = parsed
        .subject_alternative_name()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?
    {
        for name in &san.value.general_names {
            match name {
                GeneralName::URI(uri) => {
                    uris.push(uri);
                    if let Some((trust_domain, _)) = parse_spiffe_uri(uri) {
                        spiffe_uris.push((uri, trust_domain));
                    }
                }
                GeneralName::DNSName(dns) if !dns.is_empty() => dns_names.push(dns),
                GeneralName::RFC822Name(email) if !email.is_empty() => emails.push(email),
                _ => {}
            }
        }
    }

    if spiffe_uris.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SPIFFE X.509-SVID must contain at most one SPIFFE URI SAN",
        ));
    }

    let common_names: Vec<&str> = parsed
        .subject()
        .iter_common_name()
        .filter_map(|cn| cn.as_str().ok())
        .filter(|cn| !cn.is_empty())
        .collect();

    if !allowed_spiffe_trust_domains.is_empty() {
        let domain_ok = spiffe_uris.iter().any(|(_, td)| {
            allowed_spiffe_trust_domains
                .iter()
                .any(|allowed| allowed == td)
        });
        if !domain_ok {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "client certificate SPIFFE trust domain is not allowed",
            ));
        }
    }

    if !allowed_client_sans.is_empty() {
        let san_ok = allowed_client_sans.iter().any(|pattern| {
            matches_client_san(
                pattern,
                &spiffe_uris,
                &uris,
                &dns_names,
                &emails,
                &common_names,
            )
        });
        if !san_ok {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "client certificate SAN is not in allowlist",
            ));
        }
    }

    Ok(())
}

fn matches_client_san(
    pattern: &str,
    spiffe_uris: &[(&str, &str)],
    uris: &[&str],
    dns_names: &[&str],
    emails: &[&str],
    common_names: &[&str],
) -> bool {
    if pattern.starts_with("spiffe://") {
        if let Some(prefix) = pattern.strip_suffix('*') {
            return prefix.ends_with('/')
                && spiffe_uris
                    .iter()
                    .any(|(uri, _)| uri.starts_with(prefix) && uri.len() > prefix.len());
        }
        return spiffe_uris.iter().any(|(uri, _)| *uri == pattern);
    }

    uris.contains(&pattern)
        || dns_names
            .iter()
            .any(|dns| matches_dns_pattern(pattern, dns))
        || emails
            .iter()
            .any(|email| email.eq_ignore_ascii_case(pattern))
        || common_names
            .iter()
            .any(|cn| matches_dns_pattern(pattern, cn))
}

fn matches_dns_pattern(pattern: &str, value: &str) -> bool {
    if value.eq_ignore_ascii_case(pattern) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let value_lower = value.to_ascii_lowercase();
        let suffix_lower = suffix.to_ascii_lowercase();
        return value_lower
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix_lower);
    }
    false
}

/// Hot-reloadable rustls `ClientCertVerifier` delegating chain verification to
/// `WebPkiClientVerifier` and enforcing SPIFFE trust-domain and SAN allowlists.
#[derive(Clone, Debug)]
pub(super) struct DynamicClientCertVerifier {
    inner: Arc<RwLock<Option<Arc<dyn ClientCertVerifier>>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    require_client_cert: bool,
    allowed_spiffe_trust_domains: Vec<String>,
    allowed_client_sans: Vec<String>,
}

impl DynamicClientCertVerifier {
    pub(super) fn new(
        provider: Arc<rustls::crypto::CryptoProvider>,
        options: &ServerTlsOptions,
    ) -> Self {
        Self {
            inner: Arc::new(RwLock::new(None)),
            provider,
            require_client_cert: options.require_client_cert,
            allowed_spiffe_trust_domains: options.allowed_spiffe_trust_domains.clone(),
            allowed_client_sans: options.allowed_client_sans.clone(),
        }
    }

    pub(super) fn build_from_roots_and_crls(
        &self,
        roots: RootCertStore,
        crls: Vec<CertificateRevocationListDer<'static>>,
    ) -> io::Result<Arc<dyn ClientCertVerifier>> {
        if roots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS client CA trust store contains no certificates",
            ));
        }
        let mut builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), self.provider.clone());
        if !crls.is_empty() {
            builder = builder.with_crls(crls);
        }
        if !self.require_client_cert {
            builder = builder.allow_unauthenticated();
        }
        builder
            .build()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
    }

    pub(super) fn build_from_pem_materials(
        &self,
        ca_materials: &[(PathBuf, Vec<u8>)],
        crl_materials: &[(PathBuf, Vec<u8>)],
    ) -> io::Result<Arc<dyn ClientCertVerifier>> {
        let mut roots = RootCertStore::empty();
        for (path, bytes) in ca_materials {
            let certs = super::certificates::parse_certs(io::Cursor::new(bytes), path)?;
            for cert in certs {
                roots.add(cert).map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid TLS client CA `{}`: {err}", path.display()),
                    )
                })?;
            }
        }
        let mut crls = Vec::new();
        for (path, bytes) in crl_materials {
            crls.extend(super::certificates::parse_crls(bytes, path)?);
        }
        self.build_from_roots_and_crls(roots, crls)
    }

    pub(super) fn publish_built(&self, verifier: Arc<dyn ClientCertVerifier>) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = Some(verifier);
    }

    pub(super) fn publish_roots_and_crls(
        &self,
        roots: RootCertStore,
        crls: Vec<CertificateRevocationListDer<'static>>,
    ) -> io::Result<()> {
        let verifier = self.build_from_roots_and_crls(roots, crls)?;
        self.publish_built(verifier);
        Ok(())
    }

    fn current(&self) -> Option<Arc<dyn ClientCertVerifier>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl ClientCertVerifier for DynamicClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.require_client_cert
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let inner = self.current().ok_or_else(|| {
            TlsError::General("TLS client certificate verifier is not initialized".into())
        })?;
        let verified = inner.verify_client_cert(end_entity, intermediates, now)?;
        verify_allowed_identity(
            end_entity.as_ref(),
            &self.allowed_spiffe_trust_domains,
            &self.allowed_client_sans,
        )
        .map_err(|_| {
            TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let inner = self.current().ok_or_else(|| {
            TlsError::General("TLS client certificate verifier is not initialized".into())
        })?;
        inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let inner = self.current().ok_or_else(|| {
            TlsError::General("TLS client certificate verifier is not initialized".into())
        })?;
        inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match self.current() {
            Some(inner) => inner.supported_verify_schemes(),
            None => self
                .provider
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/tls/client_auth.rs"]
mod tests;
