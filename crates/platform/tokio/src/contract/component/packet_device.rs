//! Concrete native Packet-view transfer. No factory callbacks or close minting.
use crate::contract::{scope::TaskScopeIdentity, stream::StreamIo};
use std::{
    fmt,
    pin::Pin,
    sync::{Arc, Mutex},
};
use zero_core::component::ComponentInstanceId;

/// Single-consumption shared RAII handle for an externally configured raw-IP
/// packet descriptor (for example Android `VpnService.Builder.establish().detachFd()`).
///
/// Crossing async boundaries via this handle guarantees the underlying `OwnedFd`
/// is closed exactly once on consumption, cancellation, start failure, or owner
/// shutdown—never leaked, double-closed, or subject to FD-number reuse races.
#[derive(Clone)]
pub struct ExternalPacketFd {
    #[cfg(unix)]
    slot: Arc<Mutex<Option<std::os::fd::OwnedFd>>>,
    #[cfg(not(unix))]
    slot: Arc<Mutex<Option<i32>>>,
}

impl ExternalPacketFd {
    #[cfg(unix)]
    pub fn new(fd: std::os::fd::OwnedFd) -> Self {
        Self {
            slot: Arc::new(Mutex::new(Some(fd))),
        }
    }

    #[cfg(unix)]
    pub fn take(&self) -> Option<std::os::fd::OwnedFd> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub fn peek_raw_fd(&self) -> Option<i32> {
        let guard = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            guard.as_ref().map(AsRawFd::as_raw_fd)
        }
        #[cfg(not(unix))]
        {
            *guard
        }
    }

    /// Close any still-unconsumed descriptor immediately (idempotent).
    pub fn close_unconsumed(&self) {
        // Keep the descriptor until the slot lock has been released.
        let _unconsumed = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}

impl PartialEq for ExternalPacketFd {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.slot, &other.slot)
    }
}

impl Eq for ExternalPacketFd {}

impl fmt::Debug for ExternalPacketFd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ExternalPacketFd")
            .field(&Arc::as_ptr(&self.slot))
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketDeviceBinding {
    /// Duplicate this borrowed descriptor; never configure/close the supplied FD.
    Descriptor { fd: i32, interface: Arc<str> },
    /// Duplicate an externally configured raw-IP packet descriptor (for example
    /// Android `VpnService.Builder.establish().detachFd()`). Skips `/dev/net/tun`
    /// open, interface `ioctl`, and system route configuration.
    ExternalPacketFd {
        fd: ExternalPacketFd,
        interface: Arc<str>,
    },
    /// Own the original created device before configuring its local address.
    Create {
        name: Option<Arc<str>>,
        addresses: Vec<(std::net::IpAddr, std::net::IpAddr)>,
        mtu: u16,
    },
    /// Borrow one actual existing Wintun adapter/session; never create on miss.
    ExistingWindows {
        interface: Arc<str>,
        addresses: Vec<std::net::IpAddr>,
        mtu: u16,
    },
    /// Consume one pre-registered in-process host packet bridge (e.g. iOS
    /// `NEPacketTunnelFlow` or cross-platform FFI TUN tests).
    HostBridge {
        bridge_id: u64,
        interface: Arc<str>,
        mtu: u16,
    },
}

pub type PacketDeviceIo = Pin<Box<dyn StreamIo + Sync>>;

/// Identity metadata only. Matching it cannot manufacture a native close ACK.
#[derive(Clone, Debug)]
pub struct PacketDeviceIdentity {
    instance: ComponentInstanceId,
    scope: TaskScopeIdentity,
    original: Arc<()>,
}
impl PacketDeviceIdentity {
    /// Concrete host provider construction, before any native acquisition.
    pub fn new(instance: ComponentInstanceId, scope: TaskScopeIdentity) -> Self {
        Self {
            instance,
            scope,
            original: Arc::new(()),
        }
    }
    pub fn instance(&self) -> ComponentInstanceId {
        self.instance
    }
    pub fn scope(&self) -> &TaskScopeIdentity {
        &self.scope
    }
    pub fn same_provider(&self, other: &Self) -> bool {
        self.instance == other.instance
            && self.scope.same_scope(&other.scope)
            && Arc::ptr_eq(&self.original, &other.original)
    }
}
pub struct GrantedPacketDevice {
    #[cfg(all(windows, feature = "native-packet-origin"))]
    pub sdk_read_control: Option<zero_tun::OwnedWintunReadControl>,
    pub io: PacketDeviceIo,
    pub identity: PacketDeviceIdentity,
    pub original: crate::controlled_carrier::PacketProviderRegistration,
    pub interface: Arc<str>,
    #[cfg(feature = "native-packet-origin")]
    pub native_read: zero_tun::packet_memory::NativeReadGrant,
}
