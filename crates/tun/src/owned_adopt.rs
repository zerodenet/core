//! One persistent original host-device duplicate, including failed acquisition.
use crate::{OwnedTunDevice, OwnedTunIdentity, TunCloseReceipt};
use std::{
    io,
    os::fd::{AsRawFd, OwnedFd},
    sync::{Arc, Mutex},
};
#[cfg(target_os = "linux")]
type Backend = crate::LinuxTun;
#[cfg(target_os = "android")]
type Backend = crate::AndroidTun;
#[cfg(target_os = "macos")]
type Backend = crate::Utun;
#[cfg(target_os = "ios")]
type Backend = crate::IosUtun;
mod create;
mod io_view;
#[cfg(target_os = "macos")]
mod macos_helper;
#[cfg(target_os = "macos")]
mod macos_memory;
pub use io_view::AdoptedTunIo;

#[derive(Clone, Debug)]
pub enum TunAcquisitionOutcome {
    /// The native duplication call was never entered or returned no descriptor.
    KnownNoNative,
    /// Explicit successful close of this original duplicate.
    Closed(Arc<TunCloseReceipt>),
    /// No close confirmation, never permission to reuse a descriptor integer.
    Unknown(Option<OwnedTunIdentity>),
}
#[derive(Debug)]
pub struct TunAcquisitionError {
    pub outcome: TunAcquisitionOutcome,
    pub source: Arc<io::Error>,
}
impl std::fmt::Display for TunAcquisitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}
impl std::error::Error for TunAcquisitionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}
/// Retain this owner in the actual candidate before calling acquire(). There
/// is one reservation, not a retry pool. Unknown originals remain charged.
pub struct AdoptedTunOwner {
    state: Mutex<State>,
    #[cfg(target_os = "macos")]
    creating: std::sync::atomic::AtomicBool,
    #[cfg(target_os = "macos")]
    macos_helper: std::sync::OnceLock<crate::macos_privilege::session::MacosHelperOwner>,
    acquisition_failure: Mutex<Option<Arc<io::Error>>>,
    created: std::sync::atomic::AtomicBool,
    #[cfg(target_os = "macos")]
    macos_memory: std::sync::OnceLock<Arc<crate::macos::memory::Original>>,
}
impl std::fmt::Debug for AdoptedTunOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdoptedTunOwner")
            .field("outcome", &self.outcome())
            .finish_non_exhaustive()
    }
}
#[allow(
    clippy::large_enum_variant,
    reason = "native backend sizes vary by platform; the original stays inline without a fallible unbudgeted Box"
)]
enum State {
    Cold,
    Acquiring,
    Raw {
        fd: OwnedFd,
        identity: OwnedTunIdentity,
    },
    Live {
        device: Backend,
        identity: OwnedTunIdentity,
    },
    Closed(Arc<TunCloseReceipt>),
    NoNative(Arc<io::Error>),
    Unknown {
        identity: Option<OwnedTunIdentity>,
        source: Arc<io::Error>,
    },
}
impl AdoptedTunOwner {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::Cold),
            #[cfg(target_os = "macos")]
            creating: std::sync::atomic::AtomicBool::new(false),
            #[cfg(target_os = "macos")]
            macos_helper: std::sync::OnceLock::new(),
            acquisition_failure: Mutex::new(None),
            created: std::sync::atomic::AtomicBool::new(false),
            #[cfg(target_os = "macos")]
            macos_memory: std::sync::OnceLock::new(),
        })
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn acquire(
        self: &Arc<Self>,
        fd: i32,
        expected: &str,
    ) -> Result<AdoptedTunIo, TunAcquisitionError> {
        #[cfg(target_os = "android")]
        {
            self.acquire_external_fd(fd, expected)
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
        {
            self.acquire_with(
                fd,
                expected,
                Backend::validate_adopt,
                |owner, fd, name, id| owner.register_backend(fd, name, id),
            )
        }
    }

    /// Adopt an externally configured raw-IP packet descriptor (for example
    /// Android `VpnService.Builder.establish().detachFd()`) without running
    /// `/dev/net/tun` open, `TUNGETIFF`, or interface/route commands.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn acquire_external_fd(
        self: &Arc<Self>,
        fd: i32,
        expected: &str,
    ) -> Result<AdoptedTunIo, TunAcquisitionError> {
        self.acquire_with(
            fd,
            expected,
            Backend::validate_external_fd,
            |_owner, fd, name, id| Backend::register_external_retained(fd, name, id),
        )
    }

    fn acquire_with(
        self: &Arc<Self>,
        fd: i32,
        expected: &str,
        validate: impl FnOnce(std::os::fd::RawFd, &str) -> io::Result<String>,
        register: impl FnOnce(
            &Self,
            OwnedFd,
            String,
            OwnedTunIdentity,
        ) -> Result<Backend, (OwnedFd, io::Error)>,
    ) -> Result<AdoptedTunIo, TunAcquisitionError> {
        #[cfg(target_os = "macos")]
        let _notifications = self.macos_memory.get().map(|memory| memory.notifications());
        let mut state = self.lock();
        if !matches!(*state, State::Cold) {
            let source = match &*state {
                State::Unknown { source, .. } | State::NoNative(source) => source.clone(),
                _ => Arc::new(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "host device owner already attempted acquisition",
                )),
            };
            return Err(TunAcquisitionError {
                outcome: state.outcome(),
                source,
            });
        }
        *state = State::Acquiring;
        let fd = match crate::adopt::duplicate(fd) {
            Ok(fd) => fd,
            Err(error) => {
                let source = Arc::new(error);
                self.remember_failure(source.clone());
                *state = State::NoNative(source.clone());
                return Err(TunAcquisitionError {
                    outcome: TunAcquisitionOutcome::KnownNoNative,
                    source,
                });
            }
        };
        let identity = OwnedTunIdentity::from_fd(fd.as_raw_fd());
        *state = State::Raw {
            fd,
            identity: identity.clone(),
        };
        // The actual owner already holds the original before ioctl/fcntl or
        // the consuming async-registration boundary can fail.
        let checked = match &*state {
            State::Raw { fd, .. } => validate(fd.as_raw_fd(), expected),
            _ => unreachable!("same synchronous original owner"),
        };
        let name = match checked {
            Ok(name) => name,
            Err(error) => {
                let source = Arc::new(error);
                self.remember_failure(source.clone());
                let _ = close_state(&mut state, expected);
                return Err(TunAcquisitionError {
                    outcome: state.outcome(),
                    source,
                });
            }
        };
        let unknown = Arc::new(io::Error::other(
            "host TUN async registration has no confirmed native outcome",
        ));
        let State::Raw { fd, .. } = std::mem::replace(
            &mut *state,
            State::Unknown {
                identity: Some(identity.clone()),
                source: unknown,
            },
        ) else {
            unreachable!("original installed before registration")
        };
        match register(self, fd, name.clone(), identity.clone()) {
            Ok(device) => {
                *state = State::Live {
                    device,
                    identity: identity.clone(),
                };
                Ok(AdoptedTunIo {
                    owner: self.clone(),
                    identity,
                    name,
                })
            }
            Err((fd, error)) => {
                let source = Arc::new(error);
                self.remember_failure(source.clone());
                *state = State::Raw { fd, identity };
                // Restore original custody before any close attempt. A failed
                // close remains Unknown with its own stable actual OS source.
                let _ = close_state(&mut state, &name);
                Err(TunAcquisitionError {
                    outcome: state.outcome(),
                    source,
                })
            }
        }
    }
    fn remember_failure(&self, source: Arc<io::Error>) {
        let mut first = self
            .acquisition_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if first.is_none() {
            *first = Some(source);
        }
    }
    /// Original failed acquisition, separate from a subsequent native-close error.
    pub fn acquisition_failure(&self) -> Option<Arc<io::Error>> {
        self.acquisition_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// Read-only actual outcome; it never consumes a handle or retries Unknown.
    pub fn outcome(&self) -> TunAcquisitionOutcome {
        self.lock().outcome()
    }
    pub fn close(&self) -> Result<Arc<TunCloseReceipt>, Arc<io::Error>> {
        #[cfg(target_os = "macos")]
        let _notifications = self.macos_memory.get().map(|memory| memory.notifications());
        let mut state = self.lock();
        #[cfg(target_os = "macos")]
        if self.creating.load(std::sync::atomic::Ordering::Acquire)
            || matches!(*state, State::Acquiring)
        {
            return Err(Arc::new(io::Error::new(
                io::ErrorKind::WouldBlock,
                "actual utun initialization has not returned",
            )));
        }
        close_state(&mut state, "")
    }
    #[cfg_attr(target_os = "android", allow(dead_code))]
    fn register_backend(
        &self,
        fd: OwnedFd,
        name: String,
        identity: OwnedTunIdentity,
    ) -> Result<Backend, (OwnedFd, io::Error)> {
        #[cfg(any(target_os = "linux", target_os = "ios"))]
        {
            Backend::register_adopted_retained(fd, name, identity)
        }
        #[cfg(target_os = "android")]
        {
            Backend::register_external_retained(fd, name, identity)
        }
        #[cfg(target_os = "macos")]
        {
            let memory = match self
                .macos_memory
                .get()
                .map(|memory| memory.take())
                .transpose()
            {
                Ok(memory) => memory,
                Err(source) => return Err((fd, source)),
            };
            Backend::register_with_memory_retained(fd, name, identity, memory)
        }
    }
}
impl State {
    fn outcome(&self) -> TunAcquisitionOutcome {
        match self {
            Self::Cold | Self::NoNative(_) => TunAcquisitionOutcome::KnownNoNative,
            Self::Closed(receipt) => TunAcquisitionOutcome::Closed(receipt.clone()),
            Self::Raw { identity, .. } | Self::Live { identity, .. } => {
                TunAcquisitionOutcome::Unknown(Some(identity.clone()))
            }
            Self::Unknown { identity, .. } => TunAcquisitionOutcome::Unknown(identity.clone()),
            Self::Acquiring => TunAcquisitionOutcome::Unknown(None),
        }
    }
}
fn close_state(state: &mut State, interface: &str) -> Result<Arc<TunCloseReceipt>, Arc<io::Error>> {
    match state {
        State::Closed(receipt) => return Ok(receipt.clone()),
        State::NoNative(source) => return Err(source.clone()),
        State::Unknown { source, .. } => return Err(source.clone()),
        State::Cold => {
            return Err(Arc::new(io::Error::new(
                io::ErrorKind::NotConnected,
                "host device has not acquired an original",
            )))
        }
        _ => {}
    }
    let identity = match state {
        State::Raw { identity, .. } | State::Live { identity, .. } => Some(identity.clone()),
        _ => None,
    };
    let original = std::mem::replace(
        state,
        State::Unknown {
            identity: identity.clone(),
            source: Arc::new(io::Error::other(
                "host TUN consuming close has no confirmed native outcome",
            )),
        },
    );
    let result = match original {
        State::Raw { fd, identity } => crate::owned::close_fd(fd, interface.into(), identity),
        State::Live { device, .. } => device.close_owned(),
        _ => Err(io::Error::other("host TUN acquisition remains unconfirmed")),
    };
    match result {
        Ok(receipt) => {
            let receipt = Arc::new(receipt);
            *state = State::Closed(receipt.clone());
            Ok(receipt)
        }
        Err(error) => {
            let source = Arc::new(error);
            *state = State::Unknown {
                identity,
                source: source.clone(),
            };
            Err(source)
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests;
