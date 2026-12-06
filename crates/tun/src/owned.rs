//! Explicit closure of the exact handle owned by this TUN instance.
#[cfg(target_os = "windows")]
use crate::windows::wintun;
use std::{
    io,
    sync::{Arc, OnceLock},
};

/// Sealed identity of one actually owned backend handle, independent of the
/// interface name and of descriptor integers that an OS may later reuse.
#[derive(Clone, Debug)]
pub struct OwnedTunIdentity {
    inner: Arc<HandleIdentity>,
}
#[derive(Debug)]
struct HandleIdentity {
    closed: OnceLock<Arc<NativeClosed>>,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    descriptor: Option<std::os::fd::RawFd>,
    #[cfg(target_os = "windows")]
    wintun: Option<(wintun::SessionIdentity, wintun::AdapterIdentity)>,
}
impl OwnedTunIdentity {
    #[cfg(target_os = "windows")]
    pub(crate) fn from_wintun(
        session: wintun::SessionIdentity,
        adapter: wintun::AdapterIdentity,
    ) -> Self {
        Self {
            inner: Arc::new(HandleIdentity {
                closed: OnceLock::new(),
                wintun: Some((session, adapter)),
            }),
        }
    }
    #[cfg(windows)]
    pub(crate) fn matches_wintun_session_end(&self, receipt: &wintun::EndSessionReceipt) -> bool {
        self.inner
            .wintun
            .as_ref()
            .is_some_and(|(session, _)| session.same_owner(receipt.identity()))
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    pub(crate) fn from_fd(descriptor: std::os::fd::RawFd) -> Self {
        Self {
            inner: Arc::new(HandleIdentity {
                closed: OnceLock::new(),
                descriptor: Some(descriptor),
            }),
        }
    }
    /// Identity for an in-process host packet bridge (such as iOS
    /// `NEPacketTunnelFlow` or cross-platform FFI TUN tests).
    pub(crate) fn from_host_bridge() -> Self {
        Self {
            inner: Arc::new(HandleIdentity {
                closed: OnceLock::new(),
                #[cfg(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios"
                ))]
                descriptor: None,
                #[cfg(target_os = "windows")]
                wintun: None,
            }),
        }
    }
    /// A read-only matching observation, written only by successful explicit
    /// native close. This retains no native handle, controller or task owner.
    pub fn closed(&self) -> Option<OwnedTunClosed> {
        Some(OwnedTunClosed {
            identity: self.clone(),
            native: self.inner.closed.get()?.clone(),
        })
    }
    pub fn same_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

// The stored fact deliberately contains no OwnedTunIdentity/receipt: a receipt
// owns its identity, so storing that receipt in the identity would form a cycle.
#[derive(Debug)]
struct NativeClosed {
    interface: String,
    #[cfg(target_os = "windows")]
    wintun: Option<(Arc<wintun::EndSessionReceipt>, wintun::CloseAdapterReceipt)>,
}
/// Sealed evidence for this original native handle only. Unique view return,
/// native worker/Scope joins and route recovery are independent obligations.
#[derive(Clone, Debug)]
pub struct OwnedTunClosed {
    identity: OwnedTunIdentity,
    native: Arc<NativeClosed>,
}
impl OwnedTunClosed {
    pub fn matches(&self, identity: &OwnedTunIdentity) -> bool {
        self.identity.same_owner(identity)
            && identity
                .inner
                .closed
                .get()
                .is_some_and(|native| Arc::ptr_eq(native, &self.native))
    }
    pub fn interface(&self) -> &str {
        &self.native.interface
    }
    #[cfg(target_os = "windows")]
    pub fn ended_session(&self) -> &wintun::EndSessionReceipt {
        &self
            .native
            .wintun
            .as_ref()
            .expect("Wintun close receipt retains ended session")
            .0
    }
    #[cfg(target_os = "windows")]
    pub fn closed_adapter(&self) -> &wintun::CloseAdapterReceipt {
        &self
            .native
            .wintun
            .as_ref()
            .expect("Wintun close receipt retains closed adapter")
            .1
    }
}

/// An explicit backend close result. It certifies neither other descriptor
/// owners nor routes, in-flight users, task joins or a host-owned interface.
#[derive(Clone, Debug)]
pub struct TunCloseReceipt {
    interface: String,
    identity: OwnedTunIdentity,
    #[cfg(target_os = "windows")]
    wintun: Option<(Arc<wintun::EndSessionReceipt>, wintun::CloseAdapterReceipt)>,
}
impl TunCloseReceipt {
    #[cfg(target_os = "windows")]
    pub fn ended_session(&self) -> &wintun::EndSessionReceipt {
        &self
            .wintun
            .as_ref()
            .expect("Wintun close receipt retains ended session")
            .0
    }
    #[cfg(target_os = "windows")]
    pub fn closed_adapter(&self) -> &wintun::CloseAdapterReceipt {
        &self
            .wintun
            .as_ref()
            .expect("Wintun close receipt retains closed adapter")
            .1
    }
    #[cfg(target_os = "windows")]
    pub(crate) fn from_wintun(
        interface: String,
        identity: OwnedTunIdentity,
        session: Arc<wintun::EndSessionReceipt>,
        adapter: wintun::CloseAdapterReceipt,
    ) -> io::Result<Self> {
        let Some((expected_session, expected_adapter)) = &identity.inner.wintun else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Wintun original close identity is missing Wintun handle metadata",
            ));
        };
        if !session.identity().same_owner(expected_session)
            || !adapter.identity().same_owner(expected_adapter)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Wintun original close identities differ",
            ));
        }
        let _ = identity.inner.closed.set(Arc::new(NativeClosed {
            interface: interface.clone(),
            wintun: Some((session.clone(), adapter.clone())),
        }));
        Ok(Self {
            interface,
            identity,
            wintun: Some((session, adapter)),
        })
    }
    pub(crate) fn from_host_bridge(interface: String, identity: OwnedTunIdentity) -> Self {
        let _ = identity.inner.closed.set(Arc::new(NativeClosed {
            interface: interface.clone(),
            #[cfg(target_os = "windows")]
            wintun: None,
        }));
        Self {
            interface,
            identity,
            #[cfg(target_os = "windows")]
            wintun: None,
        }
    }
    pub fn identity(&self) -> &OwnedTunIdentity {
        &self.identity
    }
    pub fn interface(&self) -> &str {
        &self.interface
    }
}

/// A backend that can explicitly consume and close its original owned handle.
///
/// Callers must first stop and join all tasks borrowing this instance. There is
/// no default implementation: dropping a device cannot issue a close receipt.
pub trait OwnedTunDevice: crate::TunDevice + Sized {
    fn owned_identity(&self) -> OwnedTunIdentity;
    fn close_owned(self) -> io::Result<TunCloseReceipt>;
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
pub(crate) fn close_fd(
    fd: impl std::os::fd::IntoRawFd + std::os::fd::AsRawFd,
    interface: String,
    identity: OwnedTunIdentity,
) -> io::Result<TunCloseReceipt> {
    if identity.inner.descriptor != Some(fd.as_raw_fd()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "owned TUN handle identity mismatch",
        ));
    }
    let fd = fd.into_raw_fd();
    // SAFETY: ownership was consumed from the original File/OwnedFd after its
    // async registration was removed; no Rust owner may close it a second time.
    // In particular, adopt() only passes Zero's duplicated descriptor here.
    if unsafe { libc::close(fd) } != 0 {
        // Do not retry EINTR: on some hosts the descriptor has already closed
        // and another thread may have reused its integer. Failure stays unknown
        // with the original OS error; it never produces a successful receipt.
        return Err(io::Error::last_os_error());
    }
    let _ = identity.inner.closed.set(Arc::new(NativeClosed {
        interface: interface.clone(),
    }));
    Ok(TunCloseReceipt {
        interface,
        identity,
    })
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests;
