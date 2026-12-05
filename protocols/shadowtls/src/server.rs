//! ShadowTLS v3 server handshake, multi-user profile store, and decoy relay.

use crate::crypto::{transform_decoy_app_data, SessionKeys, HMAC_SIZE};
use crate::stream::ShadowTlsV3Stream;
use crate::tls_parser::{
    encode_record_header, parse_client_hello, parse_server_hello, read_u24,
    verify_client_hello_session_id, TlsRecordHeader, CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_SERVER_HELLO, MAX_TLS_RECORD_LEN, SESSION_ID_TAG_END,
    TLS_RECORD_HEADER_LEN,
};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zero_core::SessionAuth;
use zero_traits::FallbackEndpoint;

const MAX_HANDSHAKE_BUFFER: usize = 256 * 1024;

/// Server-side ShadowTLS v3 user credential record (secret password redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShadowTlsUserCredential {
    pub name: Option<String>,
    pub password: String,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl fmt::Debug for ShadowTlsUserCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowTlsUserCredential")
            .field("name", &self.name)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl ShadowTlsUserCredential {
    pub fn from_password(name: Option<String>, password: impl Into<String>) -> Self {
        Self {
            name,
            password: password.into(),
            up_bps: None,
            down_bps: None,
            device_limit: None,
            quota_remaining_bytes: None,
            policy_revision: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_policy(
        name: Option<String>,
        password: impl Into<String>,
        up_bps: Option<u64>,
        down_bps: Option<u64>,
        device_limit: Option<u32>,
        quota_remaining_bytes: Option<u64>,
        policy_revision: Option<u64>,
    ) -> Self {
        Self {
            name,
            password: password.into(),
            up_bps,
            down_bps,
            device_limit,
            quota_remaining_bytes,
            policy_revision,
        }
    }

    pub fn to_session_auth(&self) -> SessionAuth {
        SessionAuth {
            scheme: crate::metadata::PROTOCOL_NAME.into(),
            principal_key: self.name.clone(),
            up_bps: self.up_bps,
            down_bps: self.down_bps,
            device_limit: self.device_limit,
            quota_remaining_bytes: self.quota_remaining_bytes,
            policy_revision: self.policy_revision,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ShadowTlsInboundUserRef<'a> {
    pub name: Option<&'a str>,
    pub password: &'a str,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl<'a> ShadowTlsInboundUserRef<'a> {
    pub fn simple(name: Option<&'a str>, password: &'a str) -> Self {
        Self {
            name,
            password,
            up_bps: None,
            down_bps: None,
            device_limit: None,
            quota_remaining_bytes: None,
            policy_revision: None,
        }
    }

    pub fn to_credential(self) -> ShadowTlsUserCredential {
        ShadowTlsUserCredential::from_policy(
            self.name.map(str::to_owned),
            self.password,
            self.up_bps,
            self.down_bps,
            self.device_limit,
            self.quota_remaining_bytes,
            self.policy_revision,
        )
    }
}

/// Immutable snapshot of configured ShadowTLS v3 server users.
#[derive(Clone, Default)]
pub struct ShadowTlsUserStore {
    users: Arc<[ShadowTlsUserCredential]>,
}

impl fmt::Debug for ShadowTlsUserStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowTlsUserStore")
            .field("user_count", &self.users.len())
            .finish()
    }
}

impl ShadowTlsUserStore {
    pub fn new(users: Vec<ShadowTlsUserCredential>) -> Self {
        Self {
            users: users.into(),
        }
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// Scans all configured users and returns the first credential whose
    /// password verifies the ClientHello SessionID HMAC in constant time.
    pub fn authenticate_client_hello(
        &self,
        handshake_bytes: &[u8],
    ) -> Option<ShadowTlsUserCredential> {
        let mut matched: Option<&ShadowTlsUserCredential> = None;
        for user in self.users.iter() {
            if verify_client_hello_session_id(handshake_bytes, user.password.as_bytes())
                && matched.is_none()
            {
                matched = Some(user);
            }
        }
        matched.cloned()
    }
}

/// Live server inbound profile holding the active multi-user store.
#[derive(Clone)]
pub struct ShadowTlsInboundProfile {
    users: Arc<RwLock<ShadowTlsUserStore>>,
}

impl fmt::Debug for ShadowTlsInboundProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowTlsInboundProfile")
            .field("user_count", &self.user_store().len())
            .finish()
    }
}

impl ShadowTlsInboundProfile {
    pub fn new(users: Vec<ShadowTlsUserCredential>) -> Self {
        Self {
            users: Arc::new(RwLock::new(ShadowTlsUserStore::new(users))),
        }
    }

    pub fn single_password(password: impl Into<String>) -> Self {
        Self::new(vec![ShadowTlsUserCredential::from_password(None, password)])
    }

    pub fn user_store(&self) -> ShadowTlsUserStore {
        self.users.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn replace(&self, users: Vec<ShadowTlsUserCredential>) {
        *self.users.write().unwrap_or_else(|e| e.into_inner()) = ShadowTlsUserStore::new(users);
    }
}

/// Shared inbound profile store supporting cold staged updates (never mutated on failed validation).
#[derive(Debug, Clone, Default)]
pub struct ShadowTlsInboundProfileStore {
    profiles: Arc<Mutex<HashMap<String, ShadowTlsInboundProfile>>>,
}

/// Cold staged inbound credential update; inert until `commit()` during host `build()`.
pub struct ShadowTlsInboundProfileUpdate {
    store: ShadowTlsInboundProfileStore,
    tag: String,
    users: Vec<ShadowTlsUserCredential>,
}

impl ShadowTlsInboundProfileStore {
    pub fn prepare(
        &self,
        tag: &str,
        users: &[ShadowTlsInboundUserRef<'_>],
    ) -> ShadowTlsInboundProfileUpdate {
        ShadowTlsInboundProfileUpdate {
            store: self.clone(),
            tag: tag.to_owned(),
            users: users
                .iter()
                .copied()
                .map(ShadowTlsInboundUserRef::to_credential)
                .collect(),
        }
    }

    pub fn replace(
        &self,
        tag: &str,
        users: &[ShadowTlsInboundUserRef<'_>],
    ) -> ShadowTlsInboundProfile {
        self.prepare(tag, users).commit()
    }
}

impl ShadowTlsInboundProfileUpdate {
    pub fn commit(self) -> ShadowTlsInboundProfile {
        let mut profiles = self
            .store
            .profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(profile) = profiles.get(&self.tag) {
            profile.replace(self.users);
            return profile.clone();
        }
        let profile = ShadowTlsInboundProfile::new(self.users);
        profiles.insert(self.tag, profile.clone());
        profile
    }
}

/// Decoy TLS 1.3 handshake target (`host:port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HandshakeServerTarget {
    pub host: String,
    pub port: u16,
}

impl HandshakeServerTarget {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub fn to_fallback_endpoint(&self) -> FallbackEndpoint {
        FallbackEndpoint::Tcp {
            server: self.host.clone(),
            port: self.port,
        }
    }
}

/// Server-side ShadowTLS v3 handshake target routing configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHandshakeConfig {
    pub default_handshake: HandshakeServerTarget,
    pub handshake_for_server_name: HashMap<String, HandshakeServerTarget>,
    pub max_client_hello_bytes: usize,
}

impl ServerHandshakeConfig {
    pub fn new(default_handshake: HandshakeServerTarget) -> Self {
        Self {
            default_handshake,
            handshake_for_server_name: HashMap::new(),
            max_client_hello_bytes: MAX_TLS_RECORD_LEN + TLS_RECORD_HEADER_LEN,
        }
    }

    pub fn with_sni_overrides(mut self, overrides: HashMap<String, HandshakeServerTarget>) -> Self {
        self.handshake_for_server_name = overrides;
        self
    }

    pub fn select_handshake_target(&self, sni: Option<&str>) -> &HandshakeServerTarget {
        if let Some(name) = sni {
            if let Some(target) = self.handshake_for_server_name.get(name) {
                return target;
            }
            let lower = name.to_ascii_lowercase();
            if let Some(target) = self.handshake_for_server_name.get(&lower) {
                return target;
            }
        }
        &self.default_handshake
    }

    /// Returns deduplicated fallback endpoints in deterministic order.
    pub fn all_fallback_endpoints(&self) -> Vec<FallbackEndpoint> {
        let mut endpoints = vec![self.default_handshake.to_fallback_endpoint()];
        let mut sni_keys: Vec<&String> = self.handshake_for_server_name.keys().collect();
        sni_keys.sort();
        for key in sni_keys {
            let ep = self.handshake_for_server_name[key].to_fallback_endpoint();
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
        endpoints
    }
}

/// Outcome of the server-side ShadowTLS v3 handshake inspection.
pub enum HandshakeOutcome<S> {
    Authenticated {
        stream: ShadowTlsV3Stream<S>,
        auth: SessionAuth,
        sni: Option<String>,
    },
    Fallback {
        stream: S,
        captured_bytes: Vec<u8>,
        sni: Option<String>,
        target: HandshakeServerTarget,
    },
}

/// Runs the ShadowTLS v3 server handshake on an accepted TCP stream.
///
/// - On non-TLS / malformed / unauthenticated ClientHello -> returns
///   [`HandshakeOutcome::Fallback`] with exact captured bytes preserved.
/// - On valid password match -> dials decoy server via `dial_decoy`, relays
///   TLS 1.3 handshake records (transforming decoy `0x17` records with XOR +
///   `hmac_sr`), and switches into [`ShadowTlsV3Stream`] once the client sends
///   its first `hmac_sr_c`-authenticated `0x17` record.
pub async fn accept_shadowtls_v3<S, D, F, Fut>(
    mut client: S,
    profile: &ShadowTlsInboundProfile,
    config: &ServerHandshakeConfig,
    dial_decoy: F,
) -> io::Result<HandshakeOutcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(HandshakeServerTarget) -> Fut,
    Fut: Future<Output = io::Result<D>>,
{
    let mut captured = Vec::with_capacity(512);
    let mut header_bytes = [0u8; TLS_RECORD_HEADER_LEN];
    let mut header_read = 0usize;
    while header_read < TLS_RECORD_HEADER_LEN {
        let n = client.read(&mut header_bytes[header_read..]).await?;
        if n == 0 {
            if header_read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client closed before sending initial bytes",
                ));
            }
            captured.extend_from_slice(&header_bytes[..header_read]);
            return Ok(HandshakeOutcome::Fallback {
                stream: client,
                captured_bytes: captured,
                sni: None,
                target: config.default_handshake.clone(),
            });
        }
        header_read += n;
    }
    captured.extend_from_slice(&header_bytes);

    let header = TlsRecordHeader::parse(&header_bytes).expect("5-byte header");
    let body_len = header.length as usize;
    let max_body = config
        .max_client_hello_bytes
        .saturating_sub(TLS_RECORD_HEADER_LEN)
        .min(MAX_TLS_RECORD_LEN);

    if header.content_type != CONTENT_TYPE_HANDSHAKE
        || body_len < SESSION_ID_TAG_END
        || body_len > max_body
    {
        return Ok(HandshakeOutcome::Fallback {
            stream: client,
            captured_bytes: captured,
            sni: None,
            target: config.default_handshake.clone(),
        });
    }

    captured.resize(TLS_RECORD_HEADER_LEN + body_len, 0);
    let mut body_read = 0usize;
    while body_read < body_len {
        let n = client
            .read(&mut captured[TLS_RECORD_HEADER_LEN + body_read..])
            .await?;
        if n == 0 {
            captured.truncate(TLS_RECORD_HEADER_LEN + body_read);
            return Ok(HandshakeOutcome::Fallback {
                stream: client,
                captured_bytes: captured,
                sni: None,
                target: config.default_handshake.clone(),
            });
        }
        body_read += n;
    }

    let handshake_bytes = &captured[TLS_RECORD_HEADER_LEN..];
    let parsed_ch = parse_client_hello(handshake_bytes);
    let sni = parsed_ch.and_then(|ch| ch.sni.map(str::to_owned));
    let target = config.select_handshake_target(sni.as_deref()).clone();

    let Some(user) = parsed_ch.and_then(|_| {
        profile
            .user_store()
            .authenticate_client_hello(handshake_bytes)
    }) else {
        return Ok(HandshakeOutcome::Fallback {
            stream: client,
            captured_bytes: captured,
            sni,
            target,
        });
    };

    let auth = user.to_session_auth();
    let password = user.password.into_bytes();

    let mut decoy = dial_decoy(target).await?;
    decoy.write_all(&captured).await?;
    decoy.flush().await?;

    relay_handshake_until_authenticated(client, decoy, &password, auth, sni).await
}

async fn relay_handshake_until_authenticated<S, D>(
    client: S,
    decoy: D,
    password: &[u8],
    auth: SessionAuth,
    sni: Option<String>,
) -> io::Result<HandshakeOutcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (mut d_read, mut d_write) = tokio::io::split(decoy);

    let mut client_in = Vec::with_capacity(4096);
    let mut decoy_in = Vec::with_capacity(4096);
    let mut server_hello_fragments = Vec::new();
    let mut keys: Option<SessionKeys> = None;
    let mut decoy_closed = false;
    let mut c_tmp = [0u8; 8192];
    let mut d_tmp = [0u8; 8192];

    loop {
        tokio::select! {
            biased;
            res = d_read.read(&mut d_tmp), if !decoy_closed => {
                let n = res?;
                if n == 0 {
                    if keys.is_none() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "decoy handshake server closed before ServerHello",
                        ));
                    }
                    decoy_closed = true;
                } else {
                    if decoy_in.len().saturating_add(n) > MAX_HANDSHAKE_BUFFER {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "decoy handshake buffer exceeded limit",
                        ));
                    }
                    decoy_in.extend_from_slice(&d_tmp[..n]);
                    process_decoy_records(
                        &mut decoy_in,
                        &mut server_hello_fragments,
                        password,
                        &mut keys,
                        &mut c_write,
                    )
                    .await?;
                }
            }
            res = c_read.read(&mut c_tmp) => {
                let n = res?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client closed before ShadowTLS v3 authenticated data record",
                    ));
                }
                if client_in.len().saturating_add(n) > MAX_HANDSHAKE_BUFFER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "client handshake buffer exceeded limit",
                    ));
                }
                client_in.extend_from_slice(&c_tmp[..n]);

                if let Some(first_payload) = process_client_records(
                    &mut client_in,
                    &mut keys,
                    &mut d_write,
                    decoy_closed,
                )
                .await?
                {
                    // Authenticated transition: immediately drop decoy socket!
                    drop(d_read);
                    drop(d_write);
                    let session_keys = keys.expect("keys initialized before client switch");
                    let client_stream = c_read.unsplit(c_write);
                    let stream = ShadowTlsV3Stream::new_server(
                        client_stream,
                        first_payload,
                        client_in,
                        session_keys.hmac_sr_c,
                        session_keys.hmac_sr_s,
                    );
                    return Ok(HandshakeOutcome::Authenticated { stream, auth, sni });
                }
            }
        }
    }
}

async fn process_decoy_records<W: AsyncWrite + Unpin>(
    decoy_in: &mut Vec<u8>,
    server_hello_fragments: &mut Vec<u8>,
    password: &[u8],
    keys: &mut Option<SessionKeys>,
    c_write: &mut W,
) -> io::Result<()> {
    let mut consumed = 0usize;
    let mut wrote = false;

    while decoy_in.len() - consumed >= TLS_RECORD_HEADER_LEN {
        let header = TlsRecordHeader::parse(&decoy_in[consumed..]).expect("5-byte header");
        let body_len = header.length as usize;
        if body_len > MAX_TLS_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decoy TLS record exceeds maximum length",
            ));
        }
        let total = TLS_RECORD_HEADER_LEN + body_len;
        if decoy_in.len() - consumed < total {
            break;
        }
        let record = &decoy_in[consumed..consumed + total];
        let body = &record[TLS_RECORD_HEADER_LEN..];

        match header.content_type {
            CONTENT_TYPE_HANDSHAKE => {
                if keys.is_none() {
                    inspect_decoy_server_hello(body, server_hello_fragments, password, keys)?;
                }
                c_write.write_all(record).await?;
                wrote = true;
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                let Some(session_keys) = keys.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decoy server sent 0x17 record before TLS 1.3 ServerHello",
                    ));
                };
                let modified = transform_decoy_app_data(
                    body,
                    &session_keys.xor_key,
                    &mut session_keys.hmac_sr,
                );
                let new_len = u16::try_from(modified.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "modified decoy TLS record exceeds u16 length",
                    )
                })?;
                let new_hdr =
                    encode_record_header(CONTENT_TYPE_APPLICATION_DATA, header.version, new_len);
                c_write.write_all(&new_hdr).await?;
                c_write.write_all(&modified).await?;
                wrote = true;
            }
            _ => {
                c_write.write_all(record).await?;
                wrote = true;
            }
        }
        consumed += total;
    }

    if consumed > 0 {
        decoy_in.drain(..consumed);
    }
    if wrote {
        c_write.flush().await?;
    }
    Ok(())
}

fn inspect_decoy_server_hello(
    body: &[u8],
    fragments: &mut Vec<u8>,
    password: &[u8],
    keys: &mut Option<SessionKeys>,
) -> io::Result<()> {
    if fragments.len().saturating_add(body.len()) > 64 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "decoy ServerHello fragment exceeds limit",
        ));
    }
    fragments.extend_from_slice(body);
    while fragments.len() >= 4 {
        let hs_type = fragments[0];
        let hs_len = read_u24(&fragments[1..4]);
        let total = 4 + hs_len;
        if fragments.len() < total {
            break;
        }
        if hs_type == HANDSHAKE_TYPE_SERVER_HELLO {
            if let Some(sh) = parse_server_hello(&fragments[..total]) {
                if !sh.is_hello_retry_request {
                    if !sh.is_tls13 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "decoy handshake server negotiated non-TLS 1.3 protocol",
                        ));
                    }
                    *keys = Some(SessionKeys::from_server_random(password, &sh.server_random));
                }
            }
        }
        fragments.drain(..total);
        if keys.is_some() {
            fragments.clear();
            break;
        }
    }
    Ok(())
}

async fn process_client_records<W: AsyncWrite + Unpin>(
    client_in: &mut Vec<u8>,
    keys: &mut Option<SessionKeys>,
    d_write: &mut W,
    decoy_closed: bool,
) -> io::Result<Option<Vec<u8>>> {
    let mut consumed = 0usize;
    let mut wrote = false;

    while client_in.len() - consumed >= TLS_RECORD_HEADER_LEN {
        let header = TlsRecordHeader::parse(&client_in[consumed..]).expect("5-byte header");
        let body_len = header.length as usize;
        if body_len > MAX_TLS_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "client TLS record exceeds maximum length",
            ));
        }
        let total = TLS_RECORD_HEADER_LEN + body_len;
        if client_in.len() - consumed < total {
            break;
        }
        let record = &client_in[consumed..consumed + total];
        let body = &record[TLS_RECORD_HEADER_LEN..];

        if header.content_type == CONTENT_TYPE_APPLICATION_DATA {
            if let Some(session_keys) = keys.as_mut() {
                if body.len() >= HMAC_SIZE {
                    let (tag, payload) = body.split_at(HMAC_SIZE);
                    if session_keys.hmac_sr_c.verify_and_advance(tag, payload) {
                        let first_payload = payload.to_vec();
                        consumed += total;
                        client_in.drain(..consumed);
                        return Ok(Some(first_payload));
                    }
                }
            }
        }

        // Not an authenticated ShadowTLS v3 record yet: forward handshake record to decoy.
        if !decoy_closed {
            d_write.write_all(record).await?;
            wrote = true;
        }
        consumed += total;
    }

    if consumed > 0 {
        client_in.drain(..consumed);
    }
    if wrote && !decoy_closed {
        d_write.flush().await?;
    }
    Ok(None)
}
