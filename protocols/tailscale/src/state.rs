//! Persistent Tailscale node key and identity state.
//!
//! Stores the machine private key (Noise IK static identity), node private key
//! (WireGuard static key and DERP identity), and random 64-hex `BackendLogID`.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::key::{KeyError, MachinePrivate, NodePrivate};

const STATE_FORMAT_VERSION: u32 = 1;
const MAX_STATE_FILE_BYTES: usize = 64 * 1024;

/// Errors returned when serializing, parsing, loading, or persisting [`NodeState`].
#[derive(Debug)]
pub enum StateError {
    /// JSON encoding or decoding failed.
    Json(serde_json::Error),
    /// Stored key text could not be parsed.
    Key(KeyError),
    /// Stored `backend_log_id` is not 64 hexadecimal characters.
    InvalidBackendLogId,
    /// Unsupported state schema version.
    UnsupportedVersion(u32),
    /// State path is a symlink or reparse point, which is rejected for key safety.
    Symlink,
    /// State file exceeds the maximum allowed size.
    FileTooLarge(usize),
    /// Filesystem I/O failure.
    Io(io::Error),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(err) => write!(f, "tailscale state JSON error: {err}"),
            Self::Key(err) => write!(f, "tailscale state key error: {err}"),
            Self::InvalidBackendLogId => {
                f.write_str("tailscale state backend_log_id must be 64 hexadecimal characters")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported tailscale state version {version}")
            }
            Self::Symlink => f.write_str("tailscale state path must not be a symlink"),
            Self::FileTooLarge(limit) => {
                write!(
                    f,
                    "tailscale state file exceeds maximum size of {limit} bytes"
                )
            }
            Self::Io(err) => write!(f, "tailscale state I/O error: {err}"),
        }
    }
}

impl std::error::Error for StateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
            Self::Key(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::InvalidBackendLogId
            | Self::UnsupportedVersion(_)
            | Self::Symlink
            | Self::FileTooLarge(_) => None,
        }
    }
}

impl From<serde_json::Error> for StateError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<KeyError> for StateError {
    fn from(err: KeyError) -> Self {
        Self::Key(err)
    }
}

impl From<io::Error> for StateError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Persistent identity material for a Tailscale node.
#[derive(Clone)]
pub struct NodeState {
    pub machine_private: MachinePrivate,
    pub node_private: NodePrivate,
    pub backend_log_id: String,
}

impl fmt::Debug for NodeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeState")
            .field("machine_private", &self.machine_private)
            .field("node_private", &self.node_private)
            .field("backend_log_id", &self.backend_log_id)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedNodeState {
    #[serde(default = "default_version")]
    version: u32,
    machine_private: String,
    node_private: String,
    backend_log_id: String,
}

fn default_version() -> u32 {
    STATE_FORMAT_VERSION
}

impl NodeState {
    /// Generates a fresh random machine key, node key, and 64-hex `backend_log_id`.
    pub fn generate() -> Self {
        let mut log_id = [0u8; 32];
        rand::rng().fill_bytes(&mut log_id);
        Self {
            machine_private: MachinePrivate::generate(),
            node_private: NodePrivate::generate(),
            backend_log_id: hex::encode(log_id),
        }
    }

    /// Serializes the node state to pretty JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, StateError> {
        let persisted = PersistedNodeState {
            version: STATE_FORMAT_VERSION,
            machine_private: self.machine_private.to_text(),
            node_private: self.node_private.to_text(),
            backend_log_id: self.backend_log_id.clone(),
        };
        serde_json::to_vec_pretty(&persisted).map_err(StateError::from)
    }

    /// Parses and validates a JSON-encoded [`NodeState`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        let persisted: PersistedNodeState = serde_json::from_slice(bytes)?;
        if persisted.version != STATE_FORMAT_VERSION {
            return Err(StateError::UnsupportedVersion(persisted.version));
        }
        let machine_private: MachinePrivate = persisted.machine_private.parse()?;
        let node_private: NodePrivate = persisted.node_private.parse()?;
        if !is_valid_backend_log_id(&persisted.backend_log_id) {
            return Err(StateError::InvalidBackendLogId);
        }
        Ok(Self {
            machine_private,
            node_private,
            backend_log_id: persisted.backend_log_id.to_ascii_lowercase(),
        })
    }

    /// Loads an existing state file from `path`, or atomically generates and
    /// persists a new state file if `path` does not exist.
    ///
    /// Returns `(state, created)` where `created` is `true` when a new state
    /// was generated and written.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool), StateError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(StateError::Symlink);
                }
                let file = fs::File::open(path)?;
                let mut bytes = Vec::new();
                file.take((MAX_STATE_FILE_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > MAX_STATE_FILE_BYTES {
                    return Err(StateError::FileTooLarge(MAX_STATE_FILE_BYTES));
                }
                let state = Self::from_json_bytes(&bytes)?;
                Ok((state, false))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let state = Self::generate();
                state.save_atomic(path)?;
                Ok((state, true))
            }
            Err(err) => Err(StateError::Io(err)),
        }
    }

    /// Atomically persists this [`NodeState`] to `path`, creating parent
    /// directories as needed and syncing both the file and (on Unix) its
    /// parent directory so key rotations survive power loss cleanly.
    pub fn save_atomic(&self, path: &Path) -> Result<(), StateError> {
        match fs::symlink_metadata(path) {
            Ok(meta) if is_symlink_or_reparse(&meta) => return Err(StateError::Symlink),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(StateError::Io(err)),
        }
        let bytes = self.to_json_bytes()?;
        write_atomic(path, &bytes)
    }
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn is_valid_backend_log_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = temp_path_for(path);
    let write_result = (|| -> io::Result<()> {
        let mut file = create_restricted_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(handle) = fs::File::open(dir) {
                let _ = handle.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(StateError::Io(err));
    }
    Ok(())
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("tailscale-state");
    let tmp_name = format!(".{file_name}.{pid}.{}.tmp", hex::encode(suffix));
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

#[cfg(unix)]
fn create_restricted_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_restricted_file(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}
