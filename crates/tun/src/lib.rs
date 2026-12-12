//! Platform-agnostic TUN device abstraction.
//!
//! The `TunDevice` trait provides a unified async read/write interface
//! for virtual network interfaces across platforms.  Backends are selected
//! at compile time via `#[cfg(target_os)]`.

#[cfg(feature = "device")]
use std::io;
#[cfg(feature = "device")]
use std::net::IpAddr;

#[cfg(feature = "device")]
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(feature = "device")]
type TunPacketSender = tokio::sync::mpsc::Sender<Vec<u8>>;
#[cfg(feature = "device")]
type TunPacketReceiver = tokio::sync::mpsc::Receiver<Vec<u8>>;

#[cfg(all(
    feature = "device",
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )
))]
mod adopt;
#[cfg(feature = "device")]
mod channels;
#[cfg(feature = "device")]
mod host_bridge;
#[cfg(feature = "device")]
pub use host_bridge::{
    drop_host_packet_bridge, register_host_packet_bridge, take_host_packet_bridge, HostBridgeIo,
    HostBridgeOwner, HostPacketBridge, HostPacketDevice, HostPacketEndpoint, HostPacketError,
    HostPacketStats, OutboundPacketCallback, DEFAULT_BRIDGE_RX_CAPACITY,
    DEFAULT_BRIDGE_TX_CAPACITY,
};
#[cfg(all(feature = "device", target_os = "ios"))]
mod ios;
#[cfg(all(feature = "device", target_os = "ios"))]
pub use ios::IosUtun;
#[cfg(feature = "device")]
mod owned;
#[cfg(feature = "device")]
mod owned_channels;
#[cfg(feature = "device")]
pub use owned_channels::OwnedTunChannels;
#[cfg(feature = "packet-memory")]
pub use zero_packet_memory as packet_memory;

#[cfg(feature = "device")]
tokio::task_local! {
    static WRITE_TELEMETRY: std::sync::Arc<zero_traits::tun_telemetry::TunPipelineTelemetry>;
}

/// Restrict WouldBlock attribution to this driver's actual native write poll.
#[cfg(feature = "device")]
pub fn with_write_telemetry<T>(
    owner: &std::sync::Arc<zero_traits::tun_telemetry::TunPipelineTelemetry>,
    poll: impl FnOnce() -> T,
) -> T {
    if owner.is_enabled() {
        WRITE_TELEMETRY.sync_scope(owner.clone(), poll)
    } else {
        poll()
    }
}

#[cfg(all(
    feature = "device",
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )
))]
mod owned_adopt;
#[cfg(all(
    feature = "device",
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )
))]
pub use adopt::adopt;
#[cfg(feature = "device")]
pub use owned::{OwnedTunClosed, OwnedTunDevice, OwnedTunIdentity, TunCloseReceipt};
#[cfg(all(
    feature = "device",
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )
))]
pub use owned_adopt::{AdoptedTunIo, AdoptedTunOwner, TunAcquisitionError, TunAcquisitionOutcome};
#[cfg(feature = "device")]
mod route;
#[cfg(feature = "device")]
pub use route::{
    capture_route_prefixes, capture_route_prefixes_with_exclusions, split_default_route_prefixes,
    strict_route_socket_mark, tun_local_address_facts, tun_local_addresses,
    EgressUnavailableReason, FamilyEgressState, RouteChangeMonitor, RouteFileFaults,
    RouteFileOriginals, RouteInstallRequest, RouteInterface, RouteReconcileOutcome,
    SystemLeakGuard, SystemRouteGuard,
};

// ── Address helpers ───────────────────────────────────────────────────

/// Convert an IP + prefix to a netmask.
#[cfg(feature = "device")]
pub fn prefix_to_mask(prefix: u8, v6: bool) -> IpAddr {
    if v6 {
        let mask = u128::MAX
            .checked_shl(128u32.saturating_sub(prefix as u32))
            .unwrap_or(0);
        IpAddr::V6(std::net::Ipv6Addr::from(mask.to_be_bytes()))
    } else {
        let mask = u32::MAX
            .checked_shl(32u32.saturating_sub(prefix as u32))
            .unwrap_or(0);
        IpAddr::V4(std::net::Ipv4Addr::from(mask.to_be_bytes()))
    }
}

/// Convert a contiguous IPv4 or IPv6 netmask to its prefix length.
#[cfg(feature = "device")]
pub fn mask_to_prefix(mask: IpAddr) -> io::Result<u8> {
    let (normalized, prefix, width) = match mask {
        IpAddr::V4(mask) => {
            let bits = u32::from_be_bytes(mask.octets());
            ((bits as u128) << 96, bits.leading_ones() as u8, 32_u8)
        }
        IpAddr::V6(mask) => {
            let bits = u128::from_be_bytes(mask.octets());
            (bits, bits.leading_ones() as u8, 128_u8)
        }
    };
    let expected = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    };
    if normalized != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("non-contiguous TUN netmask `{mask}`"),
        ));
    }
    Ok(prefix.min(width))
}

// ── Trait ─────────────────────────────────────────────────────────────

/// An async virtual network interface.
///
/// Reads produce raw IP packets (IPv4 or IPv6).  Writes send packets
/// back into the tunnel.
#[allow(async_fn_in_trait)]
#[cfg(feature = "device")]
pub trait TunDevice: AsyncRead + AsyncWrite + Send + Sync + Unpin {
    /// Bring the interface up with the given address, netmask, and MTU.
    fn configure(&self, addr: IpAddr, mask: IpAddr, mtu: u16) -> io::Result<()>;

    /// Bring the interface up with every requested address. Each address
    /// family is configured independently so one device can carry IPv4 and
    /// IPv6 traffic on strong-host platforms such as Windows.
    fn configure_addresses(&self, addresses: &[(IpAddr, IpAddr)], mtu: u16) -> io::Result<()> {
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN requires at least one interface address",
            ));
        }
        for &(address, mask) in addresses {
            self.configure(address, mask, mtu)?;
        }
        Ok(())
    }

    /// Return the interface name (e.g. "utun8", "tun0").
    fn name(&self) -> &str;

    /// Consume the device and return mpsc channel endpoints for
    /// reading and writing raw IP packets.
    ///
    /// Used when the OS owns the TUN lifecycle (iOS `NEPacketTunnelProvider`,
    /// Android `VpnService`) and the application only sees packet channels.
    /// Default implementation bridges `AsyncRead`/`AsyncWrite` via spawned tasks.
    fn into_channels(self) -> io::Result<(TunPacketSender, TunPacketReceiver)>
    where
        Self: Sized + 'static,
    {
        channels::bridge(self, None)
    }

    /// Attach a nonblocking observer at successful device read/write boundaries.
    /// Specialized backends must observe their actual driver operations.
    fn into_channels_observed(
        self,
        observer: std::sync::Arc<dyn zero_traits::IoObserver>,
    ) -> io::Result<(TunPacketSender, TunPacketReceiver)>
    where
        Self: Sized + 'static,
    {
        channels::bridge(self, Some(observer))
    }
}

// ── Platform backends ─────────────────────────────────────────────────

#[cfg(all(feature = "device", any(target_os = "linux", target_os = "android")))]
mod linux;
#[cfg(all(feature = "device", any(target_os = "linux", target_os = "android")))]
pub use linux::adopt_owned_fd;
#[cfg(all(feature = "device", target_os = "linux"))]
pub use linux::LinuxTun;
#[cfg(all(feature = "device", target_os = "android"))]
pub use linux::LinuxTun as AndroidTun;

#[cfg(all(feature = "device", target_os = "macos"))]
mod macos;
#[cfg(all(feature = "device", target_os = "macos"))]
mod macos_privilege;
#[cfg(all(feature = "device", target_os = "macos"))]
pub use macos::Utun;
#[cfg(all(feature = "device", target_os = "macos"))]
pub use macos_privilege::session::{
    MacosHelperAccess, MacosHelperContext, MacosHelperLease, MACOS_TUN_AUTHORIZATION_TIMEOUT,
    MACOS_TUN_DEVICE_TIMEOUT,
};
#[cfg(all(feature = "device", target_os = "macos"))]
pub use macos_privilege::{run_owned_utun_create_helper, run_utun_create_helper};

#[cfg(all(feature = "device", target_os = "windows"))]
mod windows;
#[cfg(all(feature = "device", target_os = "windows"))]
pub use windows::{
    CloseAdapterReceipt, EndSessionReceipt, ExistingWindowsTun, OwnedWintunIo, OwnedWintunOwner,
    OwnedWintunReadControl, OwnedWintunReadPause, OwnedWintunReadWork, OwnedWintunRequest,
    WindowsTun, WintunAcquisitionOutcome,
};

#[cfg(all(
    feature = "device",
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    ))
))]
struct UnsupportedTun;

#[cfg(all(
    feature = "device",
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    ))
))]
impl AsyncRead for UnsupportedTun {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN is not yet supported on this platform",
        )))
    }
}

#[cfg(all(
    feature = "device",
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    ))
))]
impl AsyncWrite for UnsupportedTun {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN is not yet supported on this platform",
        )))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(all(
    feature = "device",
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    ))
))]
impl TunDevice for UnsupportedTun {
    fn configure(&self, _addr: IpAddr, _mask: IpAddr, _mtu: u16) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN is not yet supported on this platform",
        ))
    }

    fn name(&self) -> &str {
        ""
    }
}

/// Create a new TUN device for the current platform.
///
/// Returns `Unsupported` on platforms that require an externally supplied
/// packet descriptor (such as Android `VpnService`) or have no TUN backend.
#[cfg(feature = "device")]
pub fn create(name: Option<&str>) -> io::Result<impl TunDevice> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::LinuxTun::create(name)
    }
    #[cfg(target_os = "macos")]
    {
        macos::Utun::create(name)
    }
    #[cfg(target_os = "windows")]
    {
        windows::WindowsTun::create(name)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        let _ = name;
        Err::<UnsupportedTun, _>(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN is not yet supported on this platform",
        ))
    }
}

/// Actual process credential fact for the existing nonroot Create helper duty.
/// It gives no Scope/Native authority and never acquires a descriptor.
#[cfg(all(feature = "device", target_os = "macos"))]
pub fn macos_utun_create_needs_helper_worker() -> bool {
    (unsafe { libc::geteuid() }) != 0
}
