use std::fs::File;
use std::future::Future;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use zero_config::ControlConnectTlsConfig;

/// Bidirectional byte stream returned by a [`ControlLinkDialer`].
pub trait ControlLinkStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> ControlLinkStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

pub type ControlLinkConnectFuture =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn ControlLinkStream>>> + Send + 'static>>;

/// Outbound dial boundary for reverse control links.
///
/// The Zero application injects an underlay-aware dialer for `detour == None`
/// (preventing TUN self-capture) and bridges `detour == Some(tag)` through the
/// proxy's outbound/endpoint/group connector.
pub trait ControlLinkDialer: Send + Sync + 'static {
    fn connect(&self, host: String, port: u16, detour: Option<String>) -> ControlLinkConnectFuture;
}

/// Standalone direct dialer for library embedding and unit/integration tests.
#[derive(Debug, Default)]
pub struct SystemControlLinkDialer;

impl ControlLinkDialer for SystemControlLinkDialer {
    fn connect(&self, host: String, port: u16, detour: Option<String>) -> ControlLinkConnectFuture {
        Box::pin(async move {
            if let Some(tag) = detour {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("standalone control-link dialer does not support detour `{tag}`"),
                ));
            }
            let stream = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as Box<dyn ControlLinkStream>)
        })
    }
}

/// Build a rustls [`rustls::ClientConfig`] during cold preparation so invalid
/// CA/mTLS files fail before any background task is started.
pub fn build_client_tls_config(
    tls: Option<&ControlConnectTlsConfig>,
    source_dir: Option<&Path>,
    alpn_protocols: &[&[u8]],
) -> io::Result<Arc<rustls::ClientConfig>> {
    let provider = rustls::crypto::ring::default_provider();
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_path) = tls.and_then(|cfg| cfg.ca_cert_path.as_deref()) {
        let resolved = resolve_path(ca_path, source_dir);
        let certs = read_pem_certs(&resolved)?;
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no CA certificates found in `{}`", resolved.display()),
            ));
        }
        for cert in certs {
            roots.add(cert).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "invalid CA certificate in `{}`: {error}",
                        resolved.display()
                    ),
                )
            })?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?
        .with_root_certificates(roots);

    let mut config = match (
        tls.and_then(|cfg| cfg.client_cert_path.as_deref()),
        tls.and_then(|cfg| cfg.client_key_path.as_deref()),
    ) {
        (Some(cert_path), Some(key_path)) => {
            let cert_resolved = resolve_path(cert_path, source_dir);
            let key_resolved = resolve_path(key_path, source_dir);
            let certs = read_pem_certs(&cert_resolved)?;
            if certs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "no client certificates found in `{}`",
                        cert_resolved.display()
                    ),
                ));
            }
            let key = read_pem_private_key(&key_resolved)?;
            builder.with_client_auth_cert(certs, key).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid mTLS client identity: {error}"),
                )
            })?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mTLS requires both client_cert_path and client_key_path",
            ));
        }
    };

    if !alpn_protocols.is_empty() {
        config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    }
    Ok(Arc::new(config))
}

pub fn resolve_server_name(
    endpoint_host: &str,
    tls: Option<&ControlConnectTlsConfig>,
) -> io::Result<ServerName<'static>> {
    let target = tls
        .and_then(|cfg| cfg.server_name.as_deref())
        .unwrap_or(endpoint_host);
    ServerName::try_from(target.to_owned()).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS server name `{target}`: {error}"),
        )
    })
}

fn resolve_path(raw: &str, source_dir: Option<&Path>) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = source_dir {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

fn read_pem_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("open certificate `{}`: {error}", path.display()),
        )
    })?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("parse PEM certificates `{}`: {error}", path.display()),
            )
        })
}

fn read_pem_private_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    let file = File::open(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("open private key `{}`: {error}", path.display()),
        )
    })?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("parse PEM private key `{}`: {error}", path.display()),
            )
        })?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no private key found in `{}`", path.display()),
            )
        })
}
