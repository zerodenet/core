//! AnyTLS v0.0.13 SHA-256 authentication header encoding and constant-time verification.

use crate::padding::PaddingFactory;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zero_core::SessionAuth;

pub const AUTH_HASH_LEN: usize = 32;
pub const AUTH_HEADER_OVERHEAD: usize = 34;

/// Computes the raw 32-byte SHA-256 digest of a UTF-8 password.
pub fn hash_password(password: &str) -> [u8; AUTH_HASH_LEN] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0u8; AUTH_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Server-side user credential record (secret hash redacted from `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct UserCredential {
    pub name: Option<String>,
    pub password_hash: [u8; AUTH_HASH_LEN],
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub device_limit: Option<u32>,
    pub quota_remaining_bytes: Option<u64>,
    pub policy_revision: Option<u64>,
}

impl fmt::Debug for UserCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserCredential")
            .field("name", &self.name)
            .field("password_hash", &"[redacted]")
            .finish()
    }
}

impl UserCredential {
    pub fn from_password(name: Option<String>, password: &str) -> Self {
        Self::from_hash(name, hash_password(password))
    }

    pub fn from_hash(name: Option<String>, password_hash: [u8; AUTH_HASH_LEN]) -> Self {
        Self {
            name,
            password_hash,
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
        password: &str,
        up_bps: Option<u64>,
        down_bps: Option<u64>,
        device_limit: Option<u32>,
        quota_remaining_bytes: Option<u64>,
        policy_revision: Option<u64>,
    ) -> Self {
        Self {
            name,
            password_hash: hash_password(password),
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

#[derive(Debug, Clone, Default)]
pub struct UserStore {
    users: Arc<Vec<UserCredential>>,
}

impl UserStore {
    pub fn new(users: Vec<UserCredential>) -> Self {
        Self {
            users: Arc::new(users),
        }
    }

    pub fn single_password(password: &str) -> Self {
        Self::new(vec![UserCredential::from_password(None, password)])
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// Scans all users in constant time without short-circuiting.
    pub fn verify(&self, digest: &[u8; AUTH_HASH_LEN]) -> Option<UserCredential> {
        let mut matched: Option<usize> = None;
        for (idx, user) in self.users.iter().enumerate() {
            if bool::from(user.password_hash.ct_eq(digest)) {
                matched = Some(idx);
            }
        }
        matched.map(|idx| self.users[idx].clone())
    }
}

/// Builds client auth packet 0 (`[sha256(pw): 32B][padding0_len: u16 BE][0x00 * padding0_len]`).
pub fn encode_auth_packet(
    password_hash: &[u8; AUTH_HASH_LEN],
    padding: &PaddingFactory,
) -> Vec<u8> {
    let sizes = padding.generate_record_payload_sizes(0);
    let padding0_len = sizes
        .first()
        .copied()
        .filter(|&n| n > 0)
        .map(|n| (n as usize).min(u16::MAX as usize) as u16)
        .unwrap_or(0);

    let mut buf = Vec::with_capacity(AUTH_HEADER_OVERHEAD + usize::from(padding0_len));
    buf.extend_from_slice(password_hash);
    buf.extend_from_slice(&padding0_len.to_be_bytes());
    buf.resize(buf.len() + usize::from(padding0_len), 0u8);
    buf
}

/// Writes client auth packet 0 in a single write + flush.
pub async fn write_auth_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password_hash: &[u8; AUTH_HASH_LEN],
    padding: &PaddingFactory,
) -> io::Result<()> {
    let packet = encode_auth_packet(password_hash, padding);
    writer.write_all(&packet).await?;
    writer.flush().await
}

#[derive(Debug, Clone)]
pub struct AuthenticatedClient {
    pub user: UserCredential,
}

#[derive(Debug)]
pub enum AuthError {
    InvalidCredentials { consumed: Vec<u8> },
    Io(io::Error),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentials { .. } => f.write_str("anytls authentication failed"),
            Self::Io(err) => write!(f, "anytls auth I/O error: {err}"),
        }
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidCredentials { .. } => None,
            Self::Io(err) => Some(err),
        }
    }
}

impl From<io::Error> for AuthError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Reads and verifies the 32-byte SHA-256 password hash, 2-byte padding length, and padding bytes.
pub async fn read_and_verify_auth<R: AsyncRead + Unpin>(
    reader: &mut R,
    store: &UserStore,
) -> Result<AuthenticatedClient, AuthError> {
    let mut digest = [0u8; AUTH_HASH_LEN];
    let mut read = 0usize;
    while read < AUTH_HASH_LEN {
        let n = reader.read(&mut digest[read..]).await?;
        if n == 0 {
            return Err(AuthError::InvalidCredentials {
                consumed: digest[..read].to_vec(),
            });
        }
        read += n;
    }

    let Some(user) = store.verify(&digest) else {
        return Err(AuthError::InvalidCredentials {
            consumed: digest.to_vec(),
        });
    };

    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let mut remaining = usize::from(u16::from_be_bytes(len_buf));

    let mut discard = [0u8; 4096];
    while remaining > 0 {
        let chunk = remaining.min(discard.len());
        reader.read_exact(&mut discard[..chunk]).await?;
        remaining -= chunk;
    }

    Ok(AuthenticatedClient { user })
}
