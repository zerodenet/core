//! MASQUE inbound authentication profile, cold staging, and QUIC bind plan.

use crate::ip_pool::IpPool;
use crate::metadata::PROTOCOL_NAME;
use crate::quic_config::{build_transport_config, effective_alpn};
use crate::validation::{
    validate_alpn, validate_auth_token, validate_cidr_pool, validate_max_idle_time, validate_mtu,
    validate_timeout, validate_uri_template, CongestionControl, MasqueMode,
    DEFAULT_AUTH_TIMEOUT_SECS, DEFAULT_CONNECT_IP_POOL_V4, DEFAULT_CONNECT_IP_POOL_V6,
    DEFAULT_IP_URI_TEMPLATE, DEFAULT_MAX_IDLE_TIME_SECS, DEFAULT_MTU,
    DEFAULT_NEGOTIATION_TIMEOUT_SECS, DEFAULT_SEND_WINDOW, DEFAULT_STREAM_RECEIVE_WINDOW,
    DEFAULT_UDP_URI_TEMPLATE,
};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zero_core::SessionAuth;

/// Borrowed per-user inbound credential and policy projection.
#[derive(Debug, Clone, Copy)]
pub struct MasqueInboundUserRef<'a> {
    pub token: &'a str,
    pub principal_key: Option<&'a str>,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl<'a> MasqueInboundUserRef<'a> {
    pub const fn new(token: &'a str) -> Self {
        Self {
            token,
            principal_key: None,
            up_bps: None,
            down_bps: None,
            device_limit: None,
            quota_remaining_bytes: None,
            policy_revision: None,
        }
    }
}

/// Validated per-user MASQUE inbound Bearer token entry.
#[derive(Clone, PartialEq, Eq)]
pub struct MasqueUser {
    token: String,
    pub principal_key: Option<String>,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl fmt::Debug for MasqueUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasqueUser")
            .field("principal_key", &self.principal_key)
            .finish()
    }
}

impl MasqueUser {
    pub fn from_ref(user: MasqueInboundUserRef<'_>) -> Result<Self, &'static str> {
        validate_auth_token(user.token)?;
        Ok(Self {
            token: user.token.to_owned(),
            principal_key: user.principal_key.map(str::to_owned),
            up_bps: user.up_bps,
            down_bps: user.down_bps,
            device_limit: user.device_limit,
            quota_remaining_bytes: user.quota_remaining_bytes,
            policy_revision: user.policy_revision,
        })
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn session_auth(&self, index: usize) -> SessionAuth {
        let mut auth = SessionAuth::new(PROTOCOL_NAME);
        auth.principal_key = self
            .principal_key
            .clone()
            .or_else(|| Some(format!("masque-user-{index}")));
        auth.up_bps = self.up_bps;
        auth.down_bps = self.down_bps;
        auth.device_limit = self.device_limit;
        auth.quota_remaining_bytes = self.quota_remaining_bytes;
        auth.policy_revision = self.policy_revision;
        auth
    }
}

impl Drop for MasqueUser {
    fn drop(&mut self) {
        // SAFETY: scrub bearer token buffer right before deallocation.
        unsafe {
            for byte in self.token.as_bytes_mut() {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}

/// Server-side MASQUE protocol and QUIC transport settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueInboundSettings {
    pub mode: MasqueMode,
    pub udp_uri_template: String,
    pub ip_uri_template: String,
    pub cidr_pool: Vec<String>,
    pub mtu: u16,
    /// When `true` and zero users are configured, allow unauthenticated requests.
    /// Whenever at least one user is configured, Bearer authentication is always enforced.
    pub allow_anonymous: bool,
    pub congestion_control: CongestionControl,
    pub zero_rtt_handshake: bool,
    pub auth_timeout: Duration,
    pub negotiation_timeout: Duration,
    pub max_idle_time: Duration,
    pub send_window: u64,
    pub stream_receive_window: u64,
}

impl Default for MasqueInboundSettings {
    fn default() -> Self {
        Self {
            mode: MasqueMode::Both,
            udp_uri_template: DEFAULT_UDP_URI_TEMPLATE.to_owned(),
            ip_uri_template: DEFAULT_IP_URI_TEMPLATE.to_owned(),
            cidr_pool: vec![
                DEFAULT_CONNECT_IP_POOL_V4.to_owned(),
                DEFAULT_CONNECT_IP_POOL_V6.to_owned(),
            ],
            mtu: DEFAULT_MTU,
            allow_anonymous: false,
            congestion_control: CongestionControl::Cubic,
            zero_rtt_handshake: false,
            auth_timeout: Duration::from_secs(DEFAULT_AUTH_TIMEOUT_SECS),
            negotiation_timeout: Duration::from_secs(DEFAULT_NEGOTIATION_TIMEOUT_SECS),
            max_idle_time: Duration::from_secs(DEFAULT_MAX_IDLE_TIME_SECS),
            send_window: DEFAULT_SEND_WINDOW,
            stream_receive_window: DEFAULT_STREAM_RECEIVE_WINDOW,
        }
    }
}

impl MasqueInboundSettings {
    pub fn with_mode(mut self, mode: MasqueMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_cidr_pool(mut self, cidr_pool: Vec<String>) -> Self {
        self.cidr_pool = cidr_pool;
        self
    }

    pub fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    pub fn with_allow_anonymous(mut self, allow: bool) -> Self {
        self.allow_anonymous = allow;
        self
    }

    pub fn with_zero_rtt_handshake(mut self, enabled: bool) -> Self {
        self.zero_rtt_handshake = enabled;
        self
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        validate_uri_template(&self.udp_uri_template)?;
        validate_uri_template(&self.ip_uri_template)?;
        if self.mode.supports_ip() {
            validate_cidr_pool(&self.cidr_pool)?;
        }
        validate_mtu(self.mtu)?;
        validate_timeout(
            self.auth_timeout
                .as_secs()
                .max(u64::from(!self.auth_timeout.is_zero())),
        )?;
        validate_timeout(
            self.negotiation_timeout
                .as_secs()
                .max(u64::from(!self.negotiation_timeout.is_zero())),
        )?;
        validate_max_idle_time(
            self.max_idle_time
                .as_secs()
                .max(u64::from(!self.max_idle_time.is_zero())),
        )?;
        Ok(())
    }
}

/// Multi-user MASQUE inbound Bearer token table.
#[derive(Clone)]
pub struct MasqueInboundProfile {
    users: Arc<RwLock<Arc<Vec<MasqueUser>>>>,
}

impl fmt::Debug for MasqueInboundProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasqueInboundProfile")
            .field("user_count", &self.user_count())
            .finish()
    }
}

impl MasqueInboundProfile {
    pub fn from_config_users<'a, I>(users: I) -> Result<Self, &'static str>
    where
        I: IntoIterator<Item = MasqueInboundUserRef<'a>>,
    {
        let parsed = build_user_list(users)?;
        Ok(Self {
            users: Arc::new(RwLock::new(Arc::new(parsed))),
        })
    }

    pub fn replace_config_users<'a, I>(&self, users: I) -> Result<(), &'static str>
    where
        I: IntoIterator<Item = MasqueInboundUserRef<'a>>,
    {
        let parsed = build_user_list(users)?;
        *self
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(parsed);
        Ok(())
    }

    pub fn user_count(&self) -> usize {
        self.snapshot().len()
    }

    fn snapshot(&self) -> Arc<Vec<MasqueUser>> {
        self.users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Authenticate an HTTP `authorization` header (`Bearer <token>`) against
    /// the active user table using constant-time byte comparison.
    ///
    /// Returns `Err(401)` on missing or invalid credentials.
    pub fn authenticate_authorization(
        &self,
        header_value: Option<&str>,
        allow_anonymous: bool,
    ) -> Result<SessionAuth, u16> {
        let users = self.snapshot();
        if users.is_empty() {
            if allow_anonymous {
                return Ok(SessionAuth::new(PROTOCOL_NAME));
            }
            return Err(401);
        }
        let Some(raw) = header_value else {
            return Err(401);
        };
        let raw = raw.trim();
        let Some((scheme, token)) = raw.split_once(' ') else {
            return Err(401);
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(401);
        }
        let candidate = token.trim().as_bytes();
        let mut matched: Option<SessionAuth> = None;
        for (idx, user) in users.iter().enumerate() {
            let expected = user.token().as_bytes();
            let eq: bool =
                expected.len() == candidate.len() && bool::from(expected.ct_eq(candidate));
            if eq && matched.is_none() {
                matched = Some(user.session_auth(idx));
            }
        }
        matched.ok_or(401)
    }
}

fn build_user_list<'a, I>(users: I) -> Result<Vec<MasqueUser>, &'static str>
where
    I: IntoIterator<Item = MasqueInboundUserRef<'a>>,
{
    let mut parsed: Vec<MasqueUser> = Vec::new();
    for user_ref in users {
        let user = MasqueUser::from_ref(user_ref)?;
        if parsed
            .iter()
            .any(|existing| existing.token() == user.token())
        {
            return Err("masque duplicate user auth_token");
        }
        parsed.push(user);
    }
    Ok(parsed)
}

/// Shared inbound profile store supporting cold staging (`StagedInbound::activate`)
/// and live in-place user updates.
#[derive(Debug, Clone, Default)]
pub struct MasqueInboundProfileStore {
    profiles: Arc<Mutex<HashMap<String, MasqueInboundProfile>>>,
}

impl MasqueInboundProfileStore {
    /// Stage a candidate profile without mutating live authority.
    pub fn stage(
        &self,
        tag: &str,
        profile: MasqueInboundProfile,
        settings: MasqueInboundSettings,
    ) -> StagedInbound {
        StagedInbound {
            store: self.clone(),
            tag: tag.to_owned(),
            profile,
            settings,
        }
    }

    pub(crate) fn publish(
        &self,
        tag: &str,
        candidate: &MasqueInboundProfile,
    ) -> MasqueInboundProfile {
        let mut profiles = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(current) = profiles.get(tag) {
            *current
                .users
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = candidate.snapshot();
            current.clone()
        } else {
            let published = MasqueInboundProfile {
                users: Arc::new(RwLock::new(candidate.snapshot())),
            };
            profiles.insert(tag.to_owned(), published.clone());
            published
        }
    }

    pub fn replace(
        &self,
        tag: &str,
        users: &[MasqueInboundUserRef<'_>],
    ) -> Result<MasqueInboundProfile, &'static str> {
        let mut profiles = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(profile) = profiles.get(tag) {
            profile.replace_config_users(users.iter().copied())?;
            return Ok(profile.clone());
        }
        let profile = MasqueInboundProfile::from_config_users(users.iter().copied())?;
        profiles.insert(tag.to_owned(), profile.clone());
        Ok(profile)
    }
}

/// Cold staged inbound authority. Dropping before activation never mutates live users.
pub struct StagedInbound {
    store: MasqueInboundProfileStore,
    tag: String,
    profile: MasqueInboundProfile,
    settings: MasqueInboundSettings,
}

impl StagedInbound {
    pub fn activate(self) -> Result<ActiveInbound, &'static str> {
        let ip_pool = if self.settings.mode.supports_ip() {
            Some(IpPool::from_cidrs(&self.settings.cidr_pool)?)
        } else {
            None
        };
        let profile = self.store.publish(&self.tag, &self.profile);
        Ok(ActiveInbound {
            profile,
            settings: self.settings,
            ip_pool,
        })
    }
}

/// Activated inbound authority cloned per accepted QUIC connection.
#[derive(Clone)]
pub struct ActiveInbound {
    pub profile: MasqueInboundProfile,
    pub settings: MasqueInboundSettings,
    pub(crate) ip_pool: Option<IpPool>,
}

/// Cold TLS/QUIC listener preparation plan for MASQUE inbound.
#[derive(Debug, Clone)]
pub struct MasqueInboundBindPlan {
    cert_path: String,
    key_path: String,
    source_dir: Option<PathBuf>,
    tls_options: zero_traits::ServerTlsOptions,
    alpn: Vec<String>,
    settings: MasqueInboundSettings,
}

impl MasqueInboundBindPlan {
    pub fn new(cert_path: &str, key_path: &str, source_dir: Option<&Path>) -> Self {
        Self {
            cert_path: cert_path.to_owned(),
            key_path: key_path.to_owned(),
            source_dir: source_dir.map(Path::to_path_buf),
            tls_options: Default::default(),
            alpn: Vec::new(),
            settings: MasqueInboundSettings::default(),
        }
    }

    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    pub fn with_tls_options(mut self, options: zero_traits::ServerTlsOptions) -> Self {
        self.tls_options = options;
        self
    }

    pub fn with_settings(mut self, settings: MasqueInboundSettings) -> Self {
        self.settings = settings;
        self
    }

    pub fn settings(&self) -> &MasqueInboundSettings {
        &self.settings
    }

    pub(crate) fn server_config(
        &self,
    ) -> Result<
        (
            quinn::ServerConfig,
            Arc<zero_transport::tls::source::PreparedServer>,
        ),
        zero_transport::RuntimeError,
    > {
        validate_alpn(&self.alpn)
            .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?;
        self.settings
            .validate()
            .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?;

        let tls_profile = zero_transport::profile::OwnedServerTlsProfile {
            options: self.tls_options.clone(),
            cert_path: self.cert_path.clone(),
            key_path: self.key_path.clone(),
            alpn: effective_alpn(&self.alpn),
            server_fingerprint: None,
        };
        let material = zero_transport::tls::source::PreparedServer::new(
            &tls_profile,
            self.source_dir.as_deref(),
            true,
        )?;
        let transport = build_transport_config(
            self.settings.congestion_control,
            Some(self.settings.max_idle_time),
            self.settings.send_window,
            self.settings.stream_receive_window,
        )?;
        let server =
            material.quic_config_with_zero_rtt(transport, self.settings.zero_rtt_handshake)?;
        Ok((server, material))
    }
}
