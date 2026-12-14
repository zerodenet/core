//! AnyTLS server multi-user profile store (cold staging) and standalone session accept helper.

use crate::auth::{
    read_and_verify_auth, AuthError, AuthenticatedClient, UserCredential, UserStore,
};
use crate::padding::{PaddingFactory, SharedPadding};
use crate::session::{SessionHandle, SessionStream};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use zero_platform_tokio::contract::CancellationToken;
use zero_transport::pooled_driver::Driver;

#[derive(Debug, Clone, Copy)]
pub struct AnytlsInboundUserRef<'a> {
    pub name: Option<&'a str>,
    pub password: &'a str,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl<'a> AnytlsInboundUserRef<'a> {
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

    pub fn to_credential(self) -> UserCredential {
        UserCredential::from_policy(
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

/// Live server inbound profile holding the active multi-user store and padding scheme.
#[derive(Clone)]
pub struct AnytlsInboundProfile {
    users: Arc<RwLock<UserStore>>,
    padding: SharedPadding,
}

impl fmt::Debug for AnytlsInboundProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnytlsInboundProfile")
            .field("user_count", &self.user_store().len())
            .field("padding_md5", &self.padding.load().md5_hex())
            .finish()
    }
}

impl AnytlsInboundProfile {
    pub fn new(users: Vec<UserCredential>, padding: PaddingFactory) -> Self {
        Self {
            users: Arc::new(RwLock::new(UserStore::new(users))),
            padding: SharedPadding::new(padding),
        }
    }

    pub fn single_password(password: &str) -> Self {
        Self::new(
            vec![UserCredential::from_password(None, password)],
            PaddingFactory::default(),
        )
    }

    pub fn user_store(&self) -> UserStore {
        self.users.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn padding(&self) -> SharedPadding {
        self.padding.clone()
    }

    pub fn replace(&self, users: Vec<UserCredential>, padding: PaddingFactory) {
        *self.users.write().unwrap_or_else(|e| e.into_inner()) = UserStore::new(users);
        self.padding.store(padding);
    }
}

/// Shared inbound profile store supporting cold staged updates (never mutated on failed validation).
#[derive(Debug, Clone, Default)]
pub struct AnytlsInboundProfileStore {
    profiles: Arc<Mutex<HashMap<String, AnytlsInboundProfile>>>,
}

/// Cold staged inbound credential & padding update; inert until `commit()` during host `build()`.
pub struct AnytlsInboundProfileUpdate {
    store: AnytlsInboundProfileStore,
    tag: String,
    users: Vec<UserCredential>,
    padding: PaddingFactory,
}

impl AnytlsInboundProfileStore {
    pub fn prepare(
        &self,
        tag: &str,
        users: &[AnytlsInboundUserRef<'_>],
        padding: PaddingFactory,
    ) -> AnytlsInboundProfileUpdate {
        AnytlsInboundProfileUpdate {
            store: self.clone(),
            tag: tag.to_owned(),
            users: users
                .iter()
                .copied()
                .map(AnytlsInboundUserRef::to_credential)
                .collect(),
            padding,
        }
    }

    pub fn replace(
        &self,
        tag: &str,
        users: &[AnytlsInboundUserRef<'_>],
        padding: PaddingFactory,
    ) -> AnytlsInboundProfile {
        self.prepare(tag, users, padding).commit()
    }
}

impl AnytlsInboundProfileUpdate {
    /// Commits the staged credentials and padding scheme into the live store.
    pub fn commit(self) -> AnytlsInboundProfile {
        let mut profiles = self
            .store
            .profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(profile) = profiles.get(&self.tag) {
            profile.replace(self.users, self.padding);
            return profile.clone();
        }
        let profile = AnytlsInboundProfile::new(self.users, self.padding);
        profiles.insert(self.tag, profile.clone());
        profile
    }
}

/// Accepts an AnyTLS connection on an already-TLS-wrapped stream: verifies SHA-256 auth + padding0
/// and returns `(AuthenticatedClient, SessionHandle, incoming_streams_rx, Driver)`.
pub async fn accept_server_session<S>(
    mut io: S,
    profile: &AnytlsInboundProfile,
    cancel: CancellationToken,
    stream_backlog: usize,
) -> Result<
    (
        AuthenticatedClient,
        SessionHandle,
        mpsc::Receiver<SessionStream>,
        Driver,
    ),
    AuthError,
>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let store = profile.user_store();
    let client = read_and_verify_auth(&mut io, &store).await?;
    let (reader, writer) = tokio::io::split(io);
    let (session, rx, driver) =
        SessionHandle::prepare_server(reader, writer, profile.padding(), cancel, stream_backlog);
    Ok((client, session, rx, driver))
}
