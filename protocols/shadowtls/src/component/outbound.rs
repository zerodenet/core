//! Hosted ShadowTLS v3 outbound component backed by `StatelessOutboundFactory`.

use crate::client::{connect_shadowtls_v3, ClientHandshakeConfig};
use crate::validation::{validate_password, validate_server_name};
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io;
use std::sync::{Arc, OnceLock};
use zero_core::request::Destination;
use zero_core::{Address, Error};
use zero_platform_tokio::contract::component::{
    BuildContext, ComponentFactory, ComponentInstance, ComponentSpec,
};
use zero_platform_tokio::contract::context::ConnectFact;
use zero_platform_tokio::contract::lifecycle::BuildError;
use zero_platform_tokio::contract::stream::{
    BoxStream, ConnectRequest, Connected, PeerConfirmation,
};
use zero_platform_tokio::contract::{ChannelError, DeliveryState, Reason, Stage};
use zero_traits::DialPolicy;
use zero_transport::runner::{
    GuardedCall, HandshakeError, NoDatagram, StatelessOutboundFactory, StatelessOutboundOptions,
    StreamProtocolHandshake,
};
use zero_transport::TcpRelayStream;
use ztls::fingerprint::ClientHelloProfile;

/// Validated static options for a ShadowTLS v3 outbound component.
///
/// Secrets (`password`, `ca_cert_pem`) are redacted from `Debug` and folded
/// into a process-keyed 16-byte static identity.
pub struct OutboundOptions {
    endpoint: Destination,
    password: String,
    sni: String,
    strict_mode: bool,
    client_fingerprint: Option<ClientHelloProfile>,
    insecure: bool,
    ca_cert_pem: Option<Vec<u8>>,
    dial: DialPolicy,
    identity: Arc<[u8]>,
}

impl fmt::Debug for OutboundOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowTlsOutboundOptions")
            .field("endpoint", &self.endpoint)
            .field("password", &"<redacted>")
            .field("sni", &self.sni)
            .field("strict_mode", &self.strict_mode)
            .field("client_fingerprint", &self.client_fingerprint)
            .field("insecure", &self.insecure)
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
            .field("dial", &self.dial)
            .finish_non_exhaustive()
    }
}

impl OutboundOptions {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        endpoint: Destination,
        password: impl Into<String>,
        sni: impl Into<String>,
        strict_mode: bool,
        client_fingerprint: Option<ClientHelloProfile>,
        insecure: bool,
        ca_cert_pem: Option<Vec<u8>>,
        dial: DialPolicy,
    ) -> Result<Self, Error> {
        if endpoint.port == 0 {
            return Err(Error::Config("shadowtls outbound server port is required"));
        }
        if let Address::Domain(host) = &endpoint.address {
            if host.is_empty() {
                return Err(Error::Config("shadowtls outbound server is required"));
            }
        }
        let password = password.into();
        let sni = sni.into();
        validate_password(&password).map_err(Error::Config)?;
        validate_server_name(&sni).map_err(Error::Config)?;
        dial.validate()
            .map_err(|_| Error::Config("invalid shadowtls outbound dial policy"))?;

        static KEYS: OnceLock<[RandomState; 2]> = OnceLock::new();
        let mut identity = Vec::with_capacity(16);
        for key in KEYS.get_or_init(|| [RandomState::new(), RandomState::new()]) {
            let mut hash = key.build_hasher();
            endpoint.hash(&mut hash);
            password.hash(&mut hash);
            sni.hash(&mut hash);
            strict_mode.hash(&mut hash);
            client_fingerprint.hash(&mut hash);
            insecure.hash(&mut hash);
            ca_cert_pem.hash(&mut hash);
            dial.hash(&mut hash);
            identity.extend_from_slice(&hash.finish().to_le_bytes());
        }

        Ok(Self {
            endpoint,
            password,
            sni,
            strict_mode,
            client_fingerprint,
            insecure,
            ca_cert_pem,
            dial,
            identity: identity.into(),
        })
    }

    pub fn endpoint(&self) -> &Destination {
        &self.endpoint
    }

    pub fn sni(&self) -> &str {
        &self.sni
    }

    pub fn strict_mode(&self) -> bool {
        self.strict_mode
    }

    pub fn client_fingerprint(&self) -> Option<ClientHelloProfile> {
        self.client_fingerprint
    }

    pub fn insecure(&self) -> bool {
        self.insecure
    }

    pub fn dial(&self) -> &DialPolicy {
        &self.dial
    }

    fn handshake_config(&self) -> ClientHandshakeConfig {
        ClientHandshakeConfig {
            password: self.password.clone(),
            sni: self.sni.clone(),
            strict_mode: self.strict_mode,
            client_fingerprint: self.client_fingerprint,
            insecure: self.insecure,
            ca_cert_pem: self.ca_cert_pem.clone(),
            handshake_timeout_ms: 10_000,
        }
    }
}

impl StatelessOutboundOptions for OutboundOptions {
    fn endpoint(&self) -> &Destination {
        &self.endpoint
    }

    fn dial(&self) -> &DialPolicy {
        &self.dial
    }

    fn static_identity(&self) -> Arc<[u8]> {
        self.identity.clone()
    }
}

#[derive(Clone, Copy, Default)]
struct ShadowTlsOutboundProtocol;

impl StreamProtocolHandshake for ShadowTlsOutboundProtocol {
    type Options = OutboundOptions;
    type Prepared = ();

    /// Enables `StreamOutbound::connect_carrier` (`StreamLoan`) so relay groups
    /// can wrap inner protocols (Shadowsocks, Trojan, VLESS, AnyTLS) over ShadowTLS v3.
    fn supports_carrier_loan(&self, _options: &OutboundOptions) -> bool {
        true
    }

    fn prepare(
        &self,
        _options: &OutboundOptions,
        _request: &ConnectRequest,
    ) -> Result<Self::Prepared, HandshakeError> {
        Ok(())
    }

    async fn handshake(
        &self,
        options: &OutboundOptions,
        io: TcpRelayStream,
        _prepared: Self::Prepared,
        call: &GuardedCall<'_>,
    ) -> Result<Connected<BoxStream>, ChannelError> {
        let facts = call.facts();
        facts.record(ConnectFact::CarrierReady);
        let config = options.handshake_config();

        let result = call
            .run(
                Stage::Handshake,
                DeliveryState::Unknown,
                connect_shadowtls_v3(io, &config),
            )
            .await?;

        match result {
            Ok(stream) => {
                facts.record(ConnectFact::PeerConfirmed);
                Ok(Connected {
                    io: Box::pin(stream),
                    peer_confirmation: PeerConfirmation::Confirmed,
                })
            }
            Err(err) => {
                let reason = match err.kind() {
                    io::ErrorKind::InvalidData => {
                        facts.record(ConnectFact::PeerRejected);
                        Reason::Protocol
                    }
                    io::ErrorKind::InvalidInput => Reason::InvalidConfig,
                    io::ErrorKind::TimedOut => Reason::Timeout,
                    _ => Reason::Io,
                };
                Err(call
                    .error(Stage::Handshake, reason, DeliveryState::Unknown)
                    .with_source(err))
            }
        }
    }
}

/// Hosted ShadowTLS v3 outbound `ComponentFactory`.
pub struct OutboundFactory;

impl ComponentFactory for OutboundFactory {
    type Options = OutboundOptions;

    fn describe(&self, options: &OutboundOptions) -> ComponentSpec {
        StatelessOutboundFactory::<ShadowTlsOutboundProtocol, NoDatagram>::stream_only()
            .describe(options)
    }

    fn build(
        &self,
        options: Arc<OutboundOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        StatelessOutboundFactory::<ShadowTlsOutboundProtocol, NoDatagram>::stream_only()
            .build(options, context)
    }
}
