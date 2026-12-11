//! TUIC v5 inbound authentication profile, cold staging, and QUIC bind plan.

use crate::metadata::PROTOCOL_NAME;
use crate::quic_config::build_transport_config;
use crate::validation::{
    format_uuid, parse_uuid, validate_alpn, validate_auth_timeout, validate_gc_interval,
    validate_gc_lifetime, validate_max_idle_time, validate_max_udp_relay_packet_size,
    validate_password, validate_task_negotiation_timeout, CongestionControl,
    DEFAULT_AUTH_TIMEOUT_SECS, DEFAULT_GC_INTERVAL_SECS, DEFAULT_GC_LIFETIME_SECS,
    DEFAULT_MAX_IDLE_TIME_SECS, DEFAULT_SEND_WINDOW, DEFAULT_STREAM_RECEIVE_WINDOW,
    DEFAULT_TASK_NEGOTIATION_TIMEOUT_SECS, MAX_UDP_RELAY_PACKET_SIZE,
};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zero_core::SessionAuth;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

/// Borrowed per-user inbound credential and policy projection.
#[derive(Debug, Clone, Copy)]
pub struct TuicInboundUserRef<'a> {
    pub uuid: &'a str,
    pub password: &'a str,
    pub principal_key: Option<&'a str>,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl<'a> TuicInboundUserRef<'a> {
    pub fn new(uuid: &'a str, password: &'a str) -> Self {
        Self {
            uuid,
            password,
            principal_key: None,
            up_bps: None,
            down_bps: None,
            device_limit: None,
            quota_remaining_bytes: None,
            policy_revision: None,
        }
    }
}

/// Validated per-user TUIC v5 inbound entry.
#[derive(Clone, PartialEq, Eq)]
pub struct TuicUser {
    pub uuid: [u8; 16],
    password: String,
    pub principal_key: Option<String>,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl fmt::Debug for TuicUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicUser")
            .field("uuid", &format_uuid(&self.uuid))
            .field("principal_key", &self.principal_key)
            .finish()
    }
}

impl TuicUser {
    pub fn from_ref(user: TuicInboundUserRef<'_>) -> Result<Self, &'static str> {
        let uuid = parse_uuid(user.uuid)?;
        validate_password(user.password)?;
        Ok(Self {
            uuid,
            password: user.password.to_owned(),
            principal_key: user.principal_key.map(str::to_owned),
            up_bps: user.up_bps,
            down_bps: user.down_bps,
            device_limit: user.device_limit,
            quota_remaining_bytes: user.quota_remaining_bytes,
            policy_revision: user.policy_revision,
        })
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    fn session_auth(&self) -> SessionAuth {
        let mut auth = SessionAuth::new(PROTOCOL_NAME);
        auth.principal_key = self
            .principal_key
            .clone()
            .or_else(|| Some(format_uuid(&self.uuid)));
        auth.up_bps = self.up_bps;
        auth.down_bps = self.down_bps;
        auth.device_limit = self.device_limit;
        auth.quota_remaining_bytes = self.quota_remaining_bytes;
        auth.policy_revision = self.policy_revision;
        auth
    }
}

impl Drop for TuicUser {
    fn drop(&mut self) {
        // Best-effort volatile scrub of password buffer on drop.
        // SAFETY: self.password's UTF-8 buffer is overwritten with ASCII zeros
        // right before deallocation.
        unsafe {
            let bytes = self.password.as_bytes_mut();
            for byte in bytes.iter_mut() {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}

/// Server-side TUIC v5 protocol and QUIC transport settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicInboundSettings {
    pub congestion_control: CongestionControl,
    pub zero_rtt_handshake: bool,
    pub auth_timeout: Duration,
    pub task_negotiation_timeout: Duration,
    pub max_idle_time: Duration,
    pub gc_interval: Duration,
    pub gc_lifetime: Duration,
    pub max_udp_relay_packet_size: usize,
    pub send_window: u64,
    pub stream_receive_window: u64,
}

impl Default for TuicInboundSettings {
    fn default() -> Self {
        Self {
            congestion_control: CongestionControl::Cubic,
            zero_rtt_handshake: false,
            auth_timeout: Duration::from_secs(DEFAULT_AUTH_TIMEOUT_SECS),
            task_negotiation_timeout: Duration::from_secs(DEFAULT_TASK_NEGOTIATION_TIMEOUT_SECS),
            max_idle_time: Duration::from_secs(DEFAULT_MAX_IDLE_TIME_SECS),
            gc_interval: Duration::from_secs(DEFAULT_GC_INTERVAL_SECS),
            gc_lifetime: Duration::from_secs(DEFAULT_GC_LIFETIME_SECS),
            max_udp_relay_packet_size: MAX_UDP_RELAY_PACKET_SIZE,
            send_window: DEFAULT_SEND_WINDOW,
            stream_receive_window: DEFAULT_STREAM_RECEIVE_WINDOW,
        }
    }
}

impl TuicInboundSettings {
    pub fn with_zero_rtt_handshake(mut self, enabled: bool) -> Self {
        self.zero_rtt_handshake = enabled;
        self
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        validate_auth_timeout(
            self.auth_timeout
                .as_secs()
                .max(u64::from(!self.auth_timeout.is_zero())),
        )?;
        validate_task_negotiation_timeout(
            self.task_negotiation_timeout
                .as_secs()
                .max(u64::from(!self.task_negotiation_timeout.is_zero())),
        )?;
        validate_max_idle_time(
            self.max_idle_time
                .as_secs()
                .max(u64::from(!self.max_idle_time.is_zero())),
        )?;
        validate_gc_interval(
            self.gc_interval
                .as_secs()
                .max(u64::from(!self.gc_interval.is_zero())),
        )?;
        validate_gc_lifetime(
            self.gc_lifetime
                .as_secs()
                .max(u64::from(!self.gc_lifetime.is_zero())),
        )?;
        validate_max_udp_relay_packet_size(self.max_udp_relay_packet_size)?;
        Ok(())
    }
}

type UserMap = HashMap<[u8; 16], TuicUser>;

/// Multi-user TUIC v5 inbound credential table (`UUID -> TuicUser`).
#[derive(Clone)]
pub struct TuicInboundProfile {
    users: Arc<RwLock<Arc<UserMap>>>,
}

impl fmt::Debug for TuicInboundProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicInboundProfile")
            .field("user_count", &self.user_count())
            .finish()
    }
}

impl TuicInboundProfile {
    pub fn from_config_users<'a, I>(users: I) -> Result<Self, &'static str>
    where
        I: IntoIterator<Item = TuicInboundUserRef<'a>>,
    {
        let mut map = HashMap::new();
        for user_ref in users {
            let user = TuicUser::from_ref(user_ref)?;
            if map.insert(user.uuid, user).is_some() {
                return Err("tuic duplicate user uuid");
            }
        }
        Ok(Self {
            users: Arc::new(RwLock::new(Arc::new(map))),
        })
    }

    pub fn replace_config_users<'a, I>(&self, users: I) -> Result<(), &'static str>
    where
        I: IntoIterator<Item = TuicInboundUserRef<'a>>,
    {
        let mut map = HashMap::new();
        for user_ref in users {
            let user = TuicUser::from_ref(user_ref)?;
            if map.insert(user.uuid, user).is_some() {
                return Err("tuic duplicate user uuid");
            }
        }
        *self
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(map);
        Ok(())
    }

    pub fn user_count(&self) -> usize {
        self.snapshot().len()
    }

    fn snapshot(&self) -> Arc<HashMap<[u8; 16], TuicUser>> {
        self.users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Authenticate a TUIC v5 `Authenticate` frame against the active user table
    /// using TLS keying material export and constant-time token comparison.
    pub fn authenticate_token(
        &self,
        uuid: &[u8; 16],
        received_token: &[u8; 32],
        export: impl FnOnce(&[u8], &[u8], &mut [u8; 32]) -> Result<(), ChannelError>,
    ) -> Result<SessionAuth, ChannelError> {
        let users = self.snapshot();
        let Some(user) = users.get(uuid) else {
            return Err(ChannelError::new(
                Stage::Handshake,
                Reason::Protocol,
                Impact::Session,
            ));
        };
        let mut expected = [0u8; 32];
        export(uuid, user.password().as_bytes(), &mut expected)?;
        let matches: bool = expected.ct_eq(received_token).into();
        if !matches {
            return Err(ChannelError::new(
                Stage::Handshake,
                Reason::Protocol,
                Impact::Session,
            ));
        }
        Ok(user.session_auth())
    }
}

/// Shared inbound profile store supporting cold staging (`StagedInbound::activate`)
/// and live in-place user updates.
#[derive(Debug, Clone, Default)]
pub struct TuicInboundProfileStore {
    profiles: Arc<Mutex<HashMap<String, TuicInboundProfile>>>,
}

impl TuicInboundProfileStore {
    /// Stage a candidate profile without mutating live authority.
    pub fn stage(
        &self,
        tag: &str,
        profile: TuicInboundProfile,
        settings: TuicInboundSettings,
    ) -> StagedInbound {
        StagedInbound {
            store: self.clone(),
            tag: tag.to_owned(),
            profile,
            settings,
        }
    }

    pub(crate) fn publish(&self, tag: &str, candidate: &TuicInboundProfile) -> TuicInboundProfile {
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
            let published = TuicInboundProfile {
                users: Arc::new(RwLock::new(candidate.snapshot())),
            };
            profiles.insert(tag.to_owned(), published.clone());
            published
        }
    }

    pub fn replace(
        &self,
        tag: &str,
        users: &[TuicInboundUserRef<'_>],
    ) -> Result<TuicInboundProfile, &'static str> {
        let mut profiles = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(profile) = profiles.get(tag) {
            profile.replace_config_users(users.iter().copied())?;
            return Ok(profile.clone());
        }
        let profile = TuicInboundProfile::from_config_users(users.iter().copied())?;
        profiles.insert(tag.to_owned(), profile.clone());
        Ok(profile)
    }
}

/// Cold staged inbound authority. Dropping before activation never mutates live users.
pub struct StagedInbound {
    store: TuicInboundProfileStore,
    tag: String,
    profile: TuicInboundProfile,
    settings: TuicInboundSettings,
}

impl StagedInbound {
    pub fn activate(self) -> ActiveInbound {
        let profile = self.store.publish(&self.tag, &self.profile);
        ActiveInbound {
            profile,
            settings: self.settings,
        }
    }
}

/// Activated inbound authority cloned per accepted QUIC connection.
#[derive(Clone)]
pub struct ActiveInbound {
    pub profile: TuicInboundProfile,
    pub settings: TuicInboundSettings,
}

/// Cold TLS/QUIC listener preparation plan for TUIC v5 inbound.
#[derive(Debug, Clone)]
pub struct TuicInboundBindPlan {
    cert_path: String,
    key_path: String,
    source_dir: Option<PathBuf>,
    tls_options: zero_traits::ServerTlsOptions,
    alpn: Vec<String>,
    settings: TuicInboundSettings,
}

impl TuicInboundBindPlan {
    pub fn new(cert_path: &str, key_path: &str, source_dir: Option<&Path>) -> Self {
        Self {
            cert_path: cert_path.to_owned(),
            key_path: key_path.to_owned(),
            source_dir: source_dir.map(Path::to_path_buf),
            tls_options: Default::default(),
            alpn: Vec::new(),
            settings: TuicInboundSettings::default(),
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

    pub fn with_settings(mut self, settings: TuicInboundSettings) -> Self {
        self.settings = settings;
        self
    }

    pub fn settings(&self) -> &TuicInboundSettings {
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
            alpn: self.alpn.clone(),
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
