use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};
use std::{
    collections::hash_map::RandomState,
    fmt,
    hash::{BuildHasher, Hash, Hasher},
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, OnceLock},
};

use zero_core::{request::Destination, Address, Error};
use zero_traits::DialPolicy;
use zero_transport::{
    profile::OwnedClientTlsProfile,
    runner::{StatelessOutboundOptions, StatelessTransportStack},
};

use crate::{
    outbound::HttpBasicAuth,
    validation::{validate_basic_credentials, validate_headers},
};

/// Validated HTTP Basic credentials for `Proxy-Authorization`.
#[derive(Clone, PartialEq, Eq)]
pub struct BasicAuth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicAuth")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

impl BasicAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Result<Self, Error> {
        let username = username.into();
        let password = password.into();
        validate_basic_credentials(Some(&username), Some(&password)).map_err(Error::Config)?;
        Ok(Self { username, password })
    }

    pub fn from_optional(
        username: Option<&str>,
        password: Option<&str>,
    ) -> Result<Option<Self>, Error> {
        validate_basic_credentials(username, password).map_err(Error::Config)?;
        match (username, password) {
            (Some(username), Some(password)) => Ok(Some(Self {
                username: username.to_owned(),
                password: password.to_owned(),
            })),
            _ => Ok(None),
        }
    }

    pub fn as_wire(&self) -> HttpBasicAuth<'_> {
        HttpBasicAuth {
            username: &self.username,
            password: &self.password,
        }
    }
}

/// Validated static options for an HTTP/HTTPS CONNECT outbound component.
///
/// Credentials and custom header values are kept private and folded into a
/// process-local keyed identity so secrets never leak into `Debug` or specs.
pub struct OutboundOptions {
    pub(super) endpoint: Destination,
    pub(super) server: String,
    pub(super) auth: Option<BasicAuth>,
    pub(super) headers: Vec<(String, String)>,
    pub(super) tls: Option<OwnedClientTlsProfile>,
    pub(super) dial: DialPolicy,
    pub(super) identity: Arc<[u8]>,
}

impl fmt::Debug for OutboundOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpOutboundOptions")
            .field("endpoint", &self.endpoint)
            .field("authenticated", &self.auth.is_some())
            .field("header_count", &self.headers.len())
            .field("tls", &self.tls.is_some())
            .field("dial", &self.dial)
            .finish_non_exhaustive()
    }
}

impl OutboundOptions {
    pub fn new(
        endpoint: Destination,
        auth: Option<BasicAuth>,
        headers: Vec<(String, String)>,
        tls: Option<OwnedClientTlsProfile>,
        dial: DialPolicy,
    ) -> Result<Self, Error> {
        if endpoint.port == 0 {
            return Err(Error::Config("HTTP outbound server port is required"));
        }
        let server = match &endpoint.address {
            Address::Domain(host) => {
                if host.is_empty() {
                    return Err(Error::Config("HTTP outbound server is required"));
                }
                host.clone()
            }
            Address::Ipv4(octets) => Ipv4Addr::from(*octets).to_string(),
            Address::Ipv6(octets) => Ipv6Addr::from(*octets).to_string(),
        };
        if let Some(auth) = &auth {
            validate_basic_credentials(Some(&auth.username), Some(&auth.password))
                .map_err(Error::Config)?;
        }
        validate_headers(&headers).map_err(Error::Config)?;
        dial.validate()
            .map_err(|_| Error::Config("invalid HTTP outbound dial policy"))?;

        // Process-local keyed equality hints avoid exposing credential hashes.
        // The host still compares complete source configuration on reuse.
        static KEYS: OnceLock<[RandomState; 2]> = OnceLock::new();
        let mut identity = Vec::with_capacity(16);
        for key in KEYS.get_or_init(|| [RandomState::new(), RandomState::new()]) {
            let mut hash = key.build_hasher();
            endpoint.hash(&mut hash);
            if let Some(auth) = &auth {
                true.hash(&mut hash);
                auth.username.hash(&mut hash);
                auth.password.hash(&mut hash);
            } else {
                false.hash(&mut hash);
            }
            headers.hash(&mut hash);
            format!("{tls:?}").hash(&mut hash);
            dial.hash(&mut hash);
            identity.extend_from_slice(&hash.finish().to_le_bytes());
        }

        Ok(Self {
            endpoint,
            server,
            auth,
            headers,
            tls,
            dial,
            identity: identity.into(),
        })
    }

    pub fn endpoint(&self) -> &Destination {
        &self.endpoint
    }

    pub fn dial(&self) -> &DialPolicy {
        &self.dial
    }

    pub fn has_tls(&self) -> bool {
        self.tls.is_some()
    }

    pub fn is_authenticated(&self) -> bool {
        self.auth.is_some()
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

    fn transport_stack(&self) -> Option<StatelessTransportStack<'_>> {
        let tls = self.tls.as_ref()?;
        let mut stack = StatelessTransportStack::new(
            &self.server,
            self.endpoint.port,
            "http: invalid outbound transport stack",
        );
        stack.tls = Some(tls);
        Some(stack)
    }
}
