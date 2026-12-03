//! Windows TUN device via Wintun.
//!
//! Uses WireGuard's Wintun driver for virtual network interfaces.
//! I/O is bridged from synchronous Wintun sessions to async tokio
//! via mpsc channels.
//!
//! ## wintun.dll resolution order
//!
//! 1. Binary-adjacent `wintun.dll` (same directory as the executable)
//! 2. `PATH` / system library search
//!
//! To bundle: place `wintun.dll` (from <https://wintun.net>) next to
//! the `zero` binary.  Release builds should ship it alongside.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry,
    FreeMibTable, GetIpInterfaceEntry, GetUnicastIpAddressEntry, GetUnicastIpAddressTable,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    IpDadStateDeprecated, IpDadStateDuplicate, IpDadStateInvalid, IpDadStatePreferred,
    IpDadStateTentative, IpPrefixOriginManual, AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0,
    IN_ADDR, IN_ADDR_0, NL_DAD_STATE, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::TunDevice;

pub(crate) mod wintun;
pub use wintun::{CloseAdapterReceipt, EndSessionReceipt};
mod existing;
pub use existing::ExistingWindowsTun;
mod owned;
pub use owned::{
    OwnedWintunIo, OwnedWintunOwner, OwnedWintunReadControl, OwnedWintunReadPause,
    OwnedWintunReadWork, OwnedWintunRequest, WintunAcquisitionOutcome,
};

const ADDRESS_READY_TIMEOUT: Duration = Duration::from_secs(10);
const ADDRESS_READY_POLL_INTERVAL: Duration = Duration::from_millis(50);
const WINTUN_WRITE_BUFFER_FULL_RETRIES: usize = 25;
const WINTUN_WRITE_RETRY_DELAY: Duration = Duration::from_millis(1);

type WritePermitFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>> + Send>,
>;

#[derive(Debug, PartialEq, Eq)]
enum WintunWriteOutcome {
    Sent,
    DroppedFull,
    Closing,
}

fn write_wintun_packet_with_retry<T>(
    closing: &AtomicBool,
    mut allocate: impl FnMut() -> Result<T, wintun::Error>,
    mut send: impl FnMut(T),
    mut sleep: impl FnMut(Duration),
) -> Result<WintunWriteOutcome, wintun::Error> {
    let mut attempts = 0usize;
    loop {
        match allocate() {
            Ok(packet) => {
                send(packet);
                return Ok(WintunWriteOutcome::Sent);
            }
            Err(error) if existing::buffer_full(&error) => {
                if closing.load(Ordering::Acquire) {
                    return Ok(WintunWriteOutcome::Closing);
                }
                if attempts >= WINTUN_WRITE_BUFFER_FULL_RETRIES {
                    return Ok(WintunWriteOutcome::DroppedFull);
                }
                attempts += 1;
                sleep(WINTUN_WRITE_RETRY_DELAY);
            }
            Err(error) => return Err(error),
        }
    }
}

/// A Windows TUN device backed by Wintun.
///
/// Reads from a receiver filled by a background Wintun reader thread;
/// writes go to a sender consumed by a background Wintun writer thread.
pub struct WindowsTun {
    name: String,
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    write_permit: std::sync::Mutex<Option<WritePermitFuture>>,
    observer: Arc<OnceLock<Arc<dyn zero_traits::IoObserver>>>,
    _session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
}

impl WindowsTun {
    /// Create a new Wintun TUN adapter.  `name` is the adapter name
    /// (e.g. `"ZeroTun"`).  The Wintun DLL must be available on the
    /// system (bundled with the binary or in `PATH`).
    pub fn create(name: Option<&str>) -> io::Result<Self> {
        require_elevated_process()?;
        let wintun = load_wintun()?;

        let adapter_name = name.unwrap_or("ZeroTun");

        let adapter = wintun::Adapter::open(&wintun, adapter_name)
            // A failed Windows device installation can leave its requested
            // GUID reserved even though no named adapter can be opened. Let
            // Wintun allocate a fresh GUID so a later start can recover.
            .or_else(|_| wintun::Adapter::create(&wintun, adapter_name, "ZeroTun", None))
            .map_err(|e| io::Error::other(format!("wintun open/create adapter: {e}")))?;

        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| io::Error::other(format!("wintun start session: {e}")))?,
        );

        // Bridge Wintun (sync) ↔ tokio (async) via channels.
        let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(256);
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(256);

        let observer: Arc<OnceLock<Arc<dyn zero_traits::IoObserver>>> = Arc::new(OnceLock::new());
        let closing = Arc::new(AtomicBool::new(false));

        // Reader thread.
        let reader_session = session.clone();
        let reader_observer = observer.clone();
        let reader_closing = closing.clone();
        std::thread::spawn(move || loop {
            let packet = match reader_session.receive_blocking() {
                Ok(packet) => packet,
                Err(_) => {
                    if !reader_closing.load(Ordering::Acquire) && !read_tx.is_closed() {
                        if let Some(observer) = reader_observer.get() {
                            observer.error();
                        }
                    }
                    break;
                }
            };
            if let Some(observer) = reader_observer.get() {
                observer.received(packet.bytes().len());
            }
            let data = packet.bytes().to_vec();
            if read_tx.blocking_send(data).is_err() {
                if let Some(observer) = reader_observer.get() {
                    observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
                }
                break;
            }
        });

        let writer_session = session.clone();
        let writer_observer = observer.clone();
        std::thread::spawn(move || {
            while let Some(data) = write_rx.blocking_recv() {
                let Ok(len) = u16::try_from(data.len()) else {
                    if let Some(observer) = writer_observer.get() {
                        observer.error();
                        observer.dropped_reason(zero_traits::PacketDropReason::InvalidPacket);
                    }
                    tracing::warn!(bytes = data.len(), "oversized Wintun packet rejected");
                    continue;
                };
                match write_wintun_packet_with_retry(
                    &closing,
                    || writer_session.allocate_send_packet(len),
                    |mut packet| {
                        packet.bytes_mut().copy_from_slice(&data);
                        writer_session.send_packet(packet);
                    },
                    std::thread::sleep,
                ) {
                    Ok(WintunWriteOutcome::Sent) => {
                        if let Some(observer) = writer_observer.get() {
                            observer.sent(data.len());
                        }
                    }
                    Ok(WintunWriteOutcome::DroppedFull) => {
                        if let Some(observer) = writer_observer.get() {
                            observer.dropped_reason(zero_traits::PacketDropReason::QueueFull);
                        }
                        tracing::debug!(
                            bytes = data.len(),
                            "Wintun send ring full after retries; dropping packet"
                        );
                    }
                    Ok(WintunWriteOutcome::Closing) => break,
                    Err(error) => {
                        if let Some(observer) = writer_observer.get() {
                            observer.error();
                            observer.dropped_reason(zero_traits::PacketDropReason::IoFailure);
                        }
                        tracing::warn!(%error, "Wintun packet allocation failed");
                        break;
                    }
                }
            }
            write_rx.close();
            while write_rx.blocking_recv().is_some() {
                if let Some(observer) = writer_observer.get() {
                    observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
                }
            }
            closing.store(true, Ordering::Release);
            let _ = writer_session.shutdown();
        });

        Ok(Self {
            name: adapter_name.to_owned(),
            rx: read_rx,
            observer,
            tx: write_tx,
            write_permit: std::sync::Mutex::new(None),
            _session: session,
            _adapter: adapter,
        })
    }
}

const WINDOWS_TUN_ELEVATION_MESSAGE: &str =
    "Windows TUN requires an elevated Administrator process";

fn require_elevated_process() -> io::Result<()> {
    validate_elevation(process_is_elevated()?)
}

fn validate_elevation(is_elevated: bool) -> io::Result<()> {
    if is_elevated {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            WINDOWS_TUN_ELEVATION_MESSAGE,
        ))
    }
}

fn process_is_elevated() -> io::Result<bool> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("inspect Windows process elevation: {error}"),
        ));
    }

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0;
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            std::ptr::addr_of_mut!(elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    let error = (result == 0).then(io::Error::last_os_error);
    unsafe {
        CloseHandle(token);
    }
    if let Some(error) = error {
        return Err(io::Error::new(
            error.kind(),
            format!("inspect Windows process elevation: {error}"),
        ));
    }
    Ok(elevation.TokenIsElevated != 0)
}

/// Load wintun.dll, trying binary-adjacent first, then system path.
fn load_wintun() -> io::Result<wintun::Wintun> {
    // 1. Try binary-adjacent `wintun.dll`.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let adjacent = dir.join("wintun.dll");
            if adjacent.exists() {
                return unsafe { wintun::load_from_path(&adjacent) }.map_err(|e| {
                    io::Error::other(format!(
                        "wintun load from {} failed: {e}",
                        adjacent.display()
                    ))
                });
            }
        }
    }

    // 2. Fall back to system PATH.
    unsafe { wintun::load() }.map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "wintun.dll not found\n\
             \n\
             Download from https://wintun.net and place wintun.dll:\n\
               • next to zero.exe (binary-adjacent), or\n\
               • anywhere in %PATH%\n\
             \n\
             On Linux/macOS: TUN works without extra drivers.",
        )
    })
}

impl AsyncRead for WindowsTun {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(data)) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WindowsTun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut permit_slot = self
            .write_permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if permit_slot.is_none() {
            match self.tx.try_send(buf.to_vec()) {
                Ok(()) => return Poll::Ready(Ok(buf.len())),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    *permit_slot = Some(Box::pin(self.tx.clone().reserve_owned()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tun closed",
                    )));
                }
            }
        }
        let reservation = permit_slot
            .as_mut()
            .expect("Wintun write permit reservation present");
        match reservation.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                *permit_slot = None;
                permit.send(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(_)) => {
                *permit_slot = None;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tun closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl TunDevice for WindowsTun {
    fn configure(&self, addr: IpAddr, mask: IpAddr, mtu: u16) -> io::Result<()> {
        configure_adapter(&self.name, &[(addr, mask)], mtu)
    }

    fn configure_addresses(&self, addresses: &[(IpAddr, IpAddr)], mtu: u16) -> io::Result<()> {
        configure_adapter(&self.name, addresses, mtu)
    }
    fn name(&self) -> &str {
        &self.name
    }

    fn into_channels_observed(
        self,
        observer: Arc<dyn zero_traits::IoObserver>,
    ) -> io::Result<(mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>)> {
        self.observer.set(observer).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "TUN observer already attached",
            )
        })?;
        self.into_channels()
    }

    fn into_channels(mut self) -> io::Result<(mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>)> {
        *self
            .write_permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_tx);
        let receiver = std::mem::replace(&mut self.rx, closed_rx);
        // Dropping `self` here releases the original sender. The returned
        // sender is then the sole owner; when its last clone is dropped, the
        // writer thread observes EOF, signals Session::shutdown, and wakes the
        // blocking reader thread.
        Ok((self.tx.clone(), receiver))
    }
}

fn configure_adapter(name: &str, addresses: &[(IpAddr, IpAddr)], mtu: u16) -> io::Result<()> {
    configure_adapter_until(name, addresses, mtu, None)
}
fn configure_adapter_until(
    name: &str,
    addresses: &[(IpAddr, IpAddr)],
    mtu: u16,
    stopped: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN requires at least one interface address",
        ));
    }
    if stopped.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Acquire)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "original Wintun configuration stopped",
        ));
    }
    let luid = interface_luid(name)?;
    clear_manual_addresses(luid)?;
    for &(address, mask) in addresses {
        if stopped.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "original Wintun configuration stopped",
            ));
        }
        if address.is_ipv4() != mask.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN address and mask families differ",
            ));
        }
        add_address(luid, address, crate::mask_to_prefix(mask)?)?;
        set_family_mtu(luid, address.is_ipv6(), mtu)?;
    }
    for &(address, _) in addresses {
        wait_for_address_ready_until(luid, address, dad_state_is_ready, stopped)?;
    }
    Ok(())
}

fn interface_luid(name: &str) -> io::Result<NET_LUID_LH> {
    let name = name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut luid = NET_LUID_LH::default();
    win32_result("resolve Wintun interface alias", unsafe {
        ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid)
    })?;
    Ok(luid)
}

fn clear_manual_addresses(luid: NET_LUID_LH) -> io::Result<()> {
    let mut table = std::ptr::null_mut();
    win32_result("enumerate Wintun addresses", unsafe {
        GetUnicastIpAddressTable(AF_UNSPEC, &mut table)
    })?;
    if table.is_null() {
        return Ok(());
    }
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let luid_value = unsafe { luid.Value };
    let mut result = Ok(());
    for row in rows {
        if unsafe { row.InterfaceLuid.Value } != luid_value
            || row.PrefixOrigin != IpPrefixOriginManual
        {
            continue;
        }
        let status = unsafe { DeleteUnicastIpAddressEntry(row) };
        if status != 0 && status != ERROR_NOT_FOUND && result.is_ok() {
            result = Err(io::Error::from_raw_os_error(status as i32));
        }
    }
    unsafe { FreeMibTable(table.cast()) };
    result
}

fn add_address(luid: NET_LUID_LH, address: IpAddr, prefix: u8) -> io::Result<()> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Address = socket_address(address);
    row.OnLinkPrefixLength = prefix;
    let status = unsafe { CreateUnicastIpAddressEntry(&row) };
    if status == 0 || status == ERROR_OBJECT_ALREADY_EXISTS {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "configure Wintun address {address}/{prefix}: {}",
            io::Error::from_raw_os_error(status as i32)
        )))
    }
}

fn wait_for_address_ready_with(
    luid: NET_LUID_LH,
    address: IpAddr,
    ready: fn(IpAddr, NL_DAD_STATE) -> io::Result<bool>,
) -> io::Result<()> {
    wait_for_address_ready_until(luid, address, ready, None)
}
fn wait_for_address_ready_until(
    luid: NET_LUID_LH,
    address: IpAddr,
    ready: fn(IpAddr, NL_DAD_STATE) -> io::Result<bool>,
    stopped: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    let deadline = Instant::now() + ADDRESS_READY_TIMEOUT;
    loop {
        if stopped.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "original Wintun address activation stopped",
            ));
        }
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.Address = socket_address(address);
        let status = unsafe { GetUnicastIpAddressEntry(&mut row) };
        if stopped.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "original Wintun address activation stopped",
            ));
        }
        if status == 0 {
            if ready(address, row.DadState)? {
                return Ok(());
            }
        } else if status != ERROR_NOT_FOUND {
            return Err(io::Error::other(format!(
                "query Wintun address {address}: {}",
                io::Error::from_raw_os_error(status as i32)
            )));
        }

        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "Wintun address {address} did not become preferred within {} seconds",
                    ADDRESS_READY_TIMEOUT.as_secs()
                ),
            ));
        }
        std::thread::sleep(ADDRESS_READY_POLL_INTERVAL);
    }
}

fn dad_state_is_ready(address: IpAddr, state: NL_DAD_STATE) -> io::Result<bool> {
    if state == IpDadStatePreferred {
        Ok(true)
    } else if state == IpDadStateTentative {
        Ok(false)
    } else if state == IpDadStateDuplicate {
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("Wintun address {address} is duplicated on the network"),
        ))
    } else if state == IpDadStateInvalid || state == IpDadStateDeprecated {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("Wintun address {address} entered unusable DAD state {state}"),
        ))
    } else {
        Err(io::Error::other(format!(
            "Wintun address {address} entered unknown DAD state {state}"
        )))
    }
}

fn set_family_mtu(luid: NET_LUID_LH, ipv6: bool, mtu: u16) -> io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = if ipv6 { AF_INET6 } else { AF_INET };
    row.InterfaceLuid = luid;
    win32_result("read Wintun IP interface", unsafe {
        GetIpInterfaceEntry(&mut row)
    })?;
    // SetIpInterfaceEntry rejects a populated IPv4 SitePrefixLength even
    // when that field came directly from GetIpInterfaceEntry.
    if !ipv6 {
        row.SitePrefixLength = 0;
    }
    row.NlMtu = u32::from(mtu);
    win32_result("configure Wintun MTU", unsafe {
        SetIpInterfaceEntry(&mut row)
    })
}

fn socket_address(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(address) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(address.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(address) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.octets(),
                    },
                },
                Anonymous: Default::default(),
            },
        },
    }
}

fn win32_result(operation: &str, status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{operation}: {}",
            io::Error::from_raw_os_error(status as i32)
        )))
    }
}

#[cfg(test)]
mod tests;
