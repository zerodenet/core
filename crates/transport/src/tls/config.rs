//! Shared TLS policy materialization for TCP, relays and QUIC.
use super::certificates::{load_certs, parse_certs, resolve_path};
use rustls::{pki_types::CertificateDer, ClientConfig, RootCertStore};
use std::{
    io,
    path::Path,
    sync::{Arc, LazyLock},
};
use zero_traits::{ClientTlsProfile, TlsParameters};

pub(super) fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

pub(super) fn provider(
    options: &TlsParameters,
    fingerprint: Option<&str>,
    client: bool,
) -> io::Result<Arc<rustls::crypto::CryptoProvider>> {
    let mut provider = fingerprint
        .and_then(crate::fingerprint::lookup_fingerprint)
        .map(|preset| {
            if client {
                crate::fingerprint::build_client_provider(&preset)
            } else {
                crate::fingerprint::build_provider(&preset)
            }
        })
        .unwrap_or_else(rustls::crypto::ring::default_provider);
    if client {
        if let Some(preset) = fingerprint.and_then(crate::fingerprint::lookup_fingerprint) {
            super::fingerprint::configure_provider(&mut provider, preset.client_hello_profile)?;
        }
    }
    if !options.cipher_suites.is_empty() {
        // Go's CipherSuites selects TLS 1.2 suites; TLS 1.3 suites remain automatic.
        let mut available = rustls::crypto::ring::default_provider().cipher_suites;
        if client {
            available.extend_from_slice(rustls::crypto::aws_lc_rs::legacy::CIPHER_SUITES);
        }
        let mut suites: Vec<_> = provider
            .cipher_suites
            .iter()
            .filter(|suite| suite.version().version == rustls::ProtocolVersion::TLSv1_3)
            .copied()
            .collect();
        for name in &options.cipher_suites {
            let id = ztls::settings::cipher_suite(name).map_err(invalid)?;
            if (0x1301..=0x1303).contains(&id) {
                continue;
            }
            let suite = available
                .iter()
                .find(|suite| u16::from(suite.suite()) == id)
                .ok_or_else(|| invalid("TLS cipher suite unavailable"))?;
            if !suites.contains(suite) {
                suites.push(*suite);
            }
        }
        provider.cipher_suites = suites;
    }
    if client && !options.cipher_suites.is_empty() && options.curve_preferences.is_empty()
        && provider.cipher_suites.iter().any(|s| matches!(s, rustls::SupportedCipherSuite::Tls12(s) if s.kx == rustls::crypto::KeyExchangeAlgorithm::DHE))
        && !provider.kx_groups.iter().any(|g| g.ffdhe_group().is_some()) {
        provider.kx_groups.extend_from_slice(rustls::crypto::aws_lc_rs::legacy::FFDHE_GROUPS);
    }
    if !options.curve_preferences.is_empty() {
        let mut groups = Vec::new();
        for name in &options.curve_preferences {
            let id = ztls::settings::curve(name).map_err(invalid)?;
            let group = super::groups::lookup(id)
                .ok_or_else(|| invalid("TLS key exchange group unavailable"))?;
            if !groups
                .iter()
                .any(|g: &&dyn rustls::crypto::SupportedKxGroup| g.name() == group.name())
            {
                groups.push(group);
            }
        }
        provider.kx_groups = groups;
    }
    // Explicit curve policy can remove finite-field groups from a browser
    // profile. Do not advertise suites whose key exchange cannot then run.
    if !provider.kx_groups.iter().any(|g| g.ffdhe_group().is_some()) {
        provider.cipher_suites.retain(|s| !matches!(s, rustls::SupportedCipherSuite::Tls12(s) if s.kx == rustls::crypto::KeyExchangeAlgorithm::DHE));
    }
    Ok(Arc::new(provider))
}
pub(super) fn versions(
    options: &TlsParameters,
    quic: bool,
) -> io::Result<Vec<&'static rustls::SupportedProtocolVersion>> {
    ztls::settings::validate_parameters(options, quic).map_err(invalid)?;
    let min = ztls::settings::version(&options.min_version, if quic { 0x304 } else { 0x303 })
        .map_err(invalid)?;
    let max = ztls::settings::version(&options.max_version, 0x304).map_err(invalid)?;
    Ok([&rustls::version::TLS13, &rustls::version::TLS12]
        .into_iter()
        .filter(|v| {
            let id = u16::from(v.version);
            id >= min && id <= max && (!quic || id == 0x304)
        })
        .collect())
}

fn roots(disable_system_roots: bool) -> &'static Arc<RootCertStore> {
    static WEBPKI: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
        Arc::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    });
    static EMPTY: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| Arc::new(RootCertStore::empty()));
    if disable_system_roots {
        &EMPTY
    } else {
        &WEBPKI
    }
}

fn ca_certs(
    profile: &(impl ClientTlsProfile + ?Sized),
    base_dir: Option<&Path>,
    ca_pem: Option<&[u8]>,
) -> io::Result<Vec<CertificateDer<'static>>> {
    let Some(path) = profile.ca_cert_path() else {
        if ca_pem.is_some() {
            return Err(invalid("CA PEM material requires a declared CA file path"));
        }
        return Ok(Vec::new());
    };
    let path = resolve_path(base_dir, path);
    match ca_pem {
        Some(bytes) => parse_certs(std::io::Cursor::new(bytes), &path),
        None => load_certs(&path),
    }
    .map_err(|source| io::Error::new(io::ErrorKind::InvalidInput, source))
}

pub fn client(
    profile: &(impl ClientTlsProfile + ?Sized),
    base_dir: Option<&Path>,
    quic: bool,
) -> io::Result<ClientConfig> {
    client_arc(profile, base_dir, quic, None).map(arc_into_config)
}

/// Build the same Rustls policy from material read by an owning File grant.
/// This entry never reads a path. base_dir preserves path diagnostics/cache
/// identity; it is not an authorization or path canonicalization mechanism.
pub fn client_with_ca_pem(
    profile: &(impl ClientTlsProfile + ?Sized),
    base_dir: Option<&Path>,
    quic: bool,
    ca_pem: &[u8],
) -> io::Result<ClientConfig> {
    client_arc(profile, base_dir, quic, Some(ca_pem)).map(arc_into_config)
}

fn arc_into_config(config: Arc<ClientConfig>) -> ClientConfig {
    Arc::unwrap_or_clone(config)
}

pub(super) fn client_arc(
    profile: &(impl ClientTlsProfile + ?Sized),
    base_dir: Option<&Path>,
    quic: bool,
    ca_pem: Option<&[u8]>,
) -> io::Result<Arc<ClientConfig>> {
    let options = profile.tls_options();
    ztls::settings::validate_client(&options, quic).map_err(invalid)?;
    let ech_configured = options.ech.source().map_err(invalid)?.is_some();
    let resumption = options.parameters.enable_session_resumption;
    // Read the authorized CA material before looking up a session config. A
    // hit must not hide a missing grant, unreadable file or certificate change.
    let certs = ca_certs(profile, base_dir, ca_pem)?;
    let share_stateless = !quic
        && !ech_configured
        && certs.is_empty()
        && profile
            .client_fingerprint()
            .is_none_or(|name| name == "none");
    let key = (resumption || share_stateless).then(|| {
        let profile = crate::profile::OwnedClientTlsProfile {
            options: options.clone(),
            // ServerName is supplied per handshake; no ticket or KX hint is shared.
            server_name: profile
                .server_name()
                .filter(|_| resumption)
                .map(str::to_owned),
            disable_sni: profile.disable_sni(),
            ca_cert_path: profile.ca_cert_path().map(str::to_owned),
            insecure: profile.insecure(),
            alpn: profile.alpn().to_vec(),
            client_fingerprint: profile
                .client_fingerprint()
                .filter(|_| resumption)
                .map(str::to_owned),
        };
        let ca_digest = (!certs.is_empty()).then(|| {
            let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
            for cert in &certs {
                hash.update(&(cert.len() as u64).to_be_bytes());
                hash.update(cert.as_ref());
            }
            let mut digest = [0; 32];
            digest.copy_from_slice(hash.finish().as_ref());
            digest
        });
        super::cache::RustlsKey {
            profile,
            quic,
            base_dir: if resumption {
                base_dir.map(Path::to_owned)
            } else {
                None
            },
            ca_digest,
        }
    });
    if let Some(config) = key.as_ref().and_then(super::cache::get) {
        return Ok(config);
    }

    let mut roots = roots(options.disable_system_roots).clone();
    if !certs.is_empty() {
        let roots = Arc::make_mut(&mut roots);
        for cert in certs {
            roots.add(cert).map_err(invalid)?;
        }
    }
    let config = Arc::new(build_client(
        profile,
        &options,
        quic,
        ech_configured,
        roots,
    )?);
    Ok(match key {
        Some(key) => super::cache::insert(key, config),
        None => config,
    })
}

fn build_client(
    profile: &(impl ClientTlsProfile + ?Sized),
    options: &zero_traits::ClientTlsOptions,
    quic: bool,
    ech_configured: bool,
    roots: Arc<RootCertStore>,
) -> io::Result<ClientConfig> {
    let mut provider_parameters = options.parameters.clone();
    if ech_configured {
        // ECH always negotiates TLS 1.3. Go's CipherSuites setting only
        // selects pre-TLS-1.3 suites, so it cannot constrain this handshake.
        provider_parameters.cipher_suites.clear();
    }
    let provider = provider(&provider_parameters, profile.client_fingerprint(), true)?;
    let verifier =
        super::verifier::Verifier::new(provider.clone(), roots, profile.insecure(), options)?;
    let ech = super::ech::config_list(options)?;
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = match ech {
        Some(bytes) => {
            let hpke_suites = super::ech::supported_suites();
            let config = rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(bytes),
                &hpke_suites,
            )
            .map_err(invalid)?;
            builder
                .with_ech(rustls::client::EchMode::Enable(config))
                .map_err(invalid)?
        }
        None => builder
            .with_protocol_versions(&versions(&options.parameters, quic)?)
            .map_err(invalid)?,
    };
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.enable_sni = !profile.disable_sni();
    config.alpn_protocols = profile
        .alpn()
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
    if !options.parameters.enable_session_resumption {
        config.resumption = rustls::client::Resumption::disabled();
    }
    if !quic {
        super::fingerprint::install(&mut config, profile)?;
    }
    Ok(config)
}

#[cfg(test)]
#[path = "../../tests/tls/client_cache.rs"]
mod tests;
