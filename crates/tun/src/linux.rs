//! Linux TUN device via `/dev/net/tun`.

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::File;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
use std::io;
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
#[cfg(target_os = "linux")]
use std::process::Command;
use std::task::{Context, Poll};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::TunDevice;

#[cfg(target_os = "linux")]
mod creation;

#[cfg(target_os = "linux")]
const IFF_TUN: libc::c_int = 0x0001;
#[cfg(target_os = "linux")]
const IFF_NO_PI: libc::c_int = 0x1000;

/// A Linux/Android raw-IP TUN device backed by an `AsyncFd`.
pub struct LinuxTun {
    name: String,
    fd: AsyncFd<File>,
    owned: crate::OwnedTunIdentity,
    external: bool,
}

/// Take direct ownership of an externally configured raw-IP TUN `OwnedFd`
/// (for example Android `VpnService.Builder.establish().detachFd()`).
pub fn adopt_owned_fd(fd: std::os::fd::OwnedFd, interface_name: &str) -> io::Result<LinuxTun> {
    LinuxTun::adopt_owned_fd(fd, interface_name)
}

impl LinuxTun {
    /// Take direct ownership of an externally configured raw-IP packet `OwnedFd`
    /// without invoking `/dev/net/tun`, `ioctl(TUNGETIFF)`, or route commands.
    ///
    /// Sets `FD_CLOEXEC` and `O_NONBLOCK` (required for Android `VpnService`
    /// detached descriptors). On error, `fd` is closed once on drop; on success,
    /// `close_owned()` closes it exactly once with a `TunCloseReceipt`.
    pub fn adopt_owned_fd(fd: std::os::fd::OwnedFd, expected: &str) -> io::Result<Self> {
        let name = Self::validate_external_fd(fd.as_raw_fd(), expected)?;
        let identity = crate::OwnedTunIdentity::from_fd(fd.as_raw_fd());
        Self::register_external_retained(fd, name, identity).map_err(|(_, source)| source)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn adopt(fd: std::os::fd::OwnedFd, expected: &str) -> io::Result<Self> {
        let name = Self::validate_adopt(fd.as_raw_fd(), expected)?;
        let identity = crate::OwnedTunIdentity::from_fd(fd.as_raw_fd());
        Self::register_adopted(fd, name, identity)
    }

    pub(crate) fn validate_external_fd(
        fd: std::os::fd::RawFd,
        expected: &str,
    ) -> io::Result<String> {
        if fd < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "external packet descriptor must be >= 3",
            ));
        }
        if expected.is_empty() || expected.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "external TUN interface name must be non-empty and contain no NUL bytes",
            ));
        }
        // SAFETY: fcntl validates descriptor openness and reads its flags.
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fd_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if fd_flags & libc::FD_CLOEXEC == 0
            && unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Android VpnService.establish().detachFd() returns a blocking fd
        // by default; ensure O_NONBLOCK before AsyncFd epoll registration.
        let status_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if status_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if status_flags & libc::O_NONBLOCK == 0
            && unsafe { libc::fcntl(fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(expected.to_owned())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn validate_adopt(fd: std::os::fd::RawFd, expected: &str) -> io::Result<String> {
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        // SAFETY: TUNGETIFF writes into the initialized ifreq and validates the descriptor.
        if unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let name = ifr
            .ifr_name
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8 as char)
            .collect::<String>();
        let flags = unsafe { ifr.ifr_ifru.ifru_flags } as libc::c_int;
        if name != expected
            || flags & (IFF_TUN | IFF_NO_PI) != (IFF_TUN | IFF_NO_PI)
            || flags & libc::IFF_VNET_HDR != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host descriptor is not the requested raw-IP TUN device",
            ));
        }
        let current = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if current < 0 || current & libc::O_NONBLOCK == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host packet descriptor must already be nonblocking",
            ));
        }
        Ok(name)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn register_adopted(
        fd: std::os::fd::OwnedFd,
        name: String,
        owned: crate::OwnedTunIdentity,
    ) -> io::Result<Self> {
        Self::register_adopted_retained(fd, name, owned).map_err(|(_, source)| source)
    }

    /// The actual host owner must retain the exact descriptor on failure;
    /// converting AsyncFdRegisterError into io::Error discards that original.
    #[cfg(target_os = "linux")]
    pub(crate) fn register_adopted_retained(
        fd: std::os::fd::OwnedFd,
        name: String,
        owned: crate::OwnedTunIdentity,
    ) -> Result<Self, (std::os::fd::OwnedFd, io::Error)> {
        Self::register_fd_retained(fd, name, owned, false)
    }

    pub(crate) fn register_external_retained(
        fd: std::os::fd::OwnedFd,
        name: String,
        owned: crate::OwnedTunIdentity,
    ) -> Result<Self, (std::os::fd::OwnedFd, io::Error)> {
        Self::register_fd_retained(fd, name, owned, true)
    }

    fn register_fd_retained(
        fd: std::os::fd::OwnedFd,
        name: String,
        owned: crate::OwnedTunIdentity,
        external: bool,
    ) -> Result<Self, (std::os::fd::OwnedFd, io::Error)> {
        let fd = match unsafe { AsyncFd::register(File::from(fd)) } {
            Ok(fd) => fd,
            Err(source) => {
                let (file, source) = source.into_parts();
                return Err((file.into(), source));
            }
        };
        Ok(Self {
            name,
            owned,
            fd,
            external,
        })
    }

    /// Create a new TUN device.  `name` is the desired interface name
    /// (e.g. `"tun%d"`); the kernel may assign a different index.
    #[cfg(target_os = "android")]
    pub fn create(_name: Option<&str>) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Android TUN requires an external VpnService file descriptor; use adopt_owned_fd",
        ))
    }

    /// Create a new TUN device.  `name` is the desired interface name
    /// (e.g. `"tun%d"`); the kernel may assign a different index.
    #[cfg(target_os = "linux")]
    pub fn create(name: Option<&str>) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|e| io::Error::new(e.kind(), format!("open /dev/net/tun: {e}")))?;

        let fd = file.as_raw_fd();
        let if_name = name.unwrap_or("tun%d");

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let name_c = CString::new(if_name).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface name contains nul byte",
            )
        })?;
        let name_bytes = name_c.as_bytes_with_nul();
        let copy_len = name_bytes.len().min(libc::IFNAMSIZ);
        // SAFETY: c_char is i8 on Linux; casting &[u8] → &[i8] is safe.
        let name_chars: &[libc::c_char] = unsafe {
            std::slice::from_raw_parts(name_bytes.as_ptr() as *const libc::c_char, copy_len)
        };
        ifr.ifr_name[..copy_len].copy_from_slice(name_chars);

        ifr.ifr_ifru.ifru_flags = (IFF_TUN | IFF_NO_PI) as i16;

        // SAFETY: ifr is correctly sized and initialized.
        let ret = unsafe { libc::ioctl(fd, libc::TUNSETIFF, &ifr as *const _) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        // Set non-blocking so AsyncFd's epoll works correctly.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let actual_name = ifr
            .ifr_name
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as u8 as char)
            .collect::<String>();

        // Keep the `File` as the owning value so every construction failure
        // closes the descriptor automatically and the device owns it on success.
        // SAFETY: AsyncFd owns this File, whose descriptor stays open and stable.
        let async_fd = unsafe { AsyncFd::register(file) }?;

        Ok(Self {
            name: actual_name,
            owned: crate::OwnedTunIdentity::from_fd(async_fd.get_ref().as_raw_fd()),
            fd: async_fd,
            external: false,
        })
    }
}

impl AsRawFd for LinuxTun {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.fd.get_ref().as_raw_fd()
    }
}

impl crate::OwnedTunDevice for LinuxTun {
    fn owned_identity(&self) -> crate::OwnedTunIdentity {
        self.owned.clone()
    }
    fn close_owned(self) -> io::Result<crate::TunCloseReceipt> {
        crate::owned::close_fd(self.fd.into_inner(), self.name, self.owned)
    }
}

impl TunDevice for LinuxTun {
    fn configure(&self, addr: IpAddr, mask: IpAddr, mtu: u16) -> io::Result<()> {
        if addr.is_ipv4() != mask.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN address and mask families differ",
            ));
        }
        if mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN MTU must be positive",
            ));
        }
        if self.external {
            // Externally configured descriptors (e.g. Android VpnService) own
            // interface addresses, MTU, and routing outside Zero.
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let prefix = crate::mask_to_prefix(mask)?;
            run_ip(&[
                "address",
                "replace",
                &format!("{addr}/{prefix}"),
                "dev",
                &self.name,
            ])?;
            if let Err(error) = run_ip(&[
                "link",
                "set",
                "dev",
                &self.name,
                "mtu",
                &mtu.to_string(),
                "up",
            ]) {
                let _ = run_ip(&[
                    "address",
                    "del",
                    &format!("{addr}/{prefix}"),
                    "dev",
                    &self.name,
                ]);
                return Err(error);
            }
        }
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(target_os = "linux")]
fn run_ip(arguments: &[&str]) -> io::Result<()> {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .map_err(|error| io::Error::new(error.kind(), format!("execute `ip`: {error}")))?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "`ip {}` failed: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

impl AsyncRead for LinuxTun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.fd.poll_read_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };

            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // SAFETY: read from a valid fd into a caller-provided buffer.
                let ret = unsafe {
                    libc::read(
                        fd,
                        buf.initialize_unfilled().as_mut_ptr() as *mut libc::c_void,
                        buf.remaining(),
                    )
                };
                if ret < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(ret as usize)
            }) {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for LinuxTun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.fd.poll_write_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };

            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // SAFETY: write to a valid fd.
                let ret =
                    unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
                if ret < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(ret as usize)
            }) {
                Ok(Ok(n)) => return Poll::Ready(Ok(n)),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => {
                    let _ = crate::WRITE_TELEMETRY.try_with(|owner| owner.record_tun_tx_eagain());
                    continue;
                }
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Requires root: `sudo cargo test -p zero-tun -- --ignored`
    #[test]
    #[ignore]
    fn test_create_linux_tun() {
        let tun = LinuxTun::create(Some("tun%d")).expect("create tun");
        assert!(!tun.name().is_empty());
        assert!(tun.name().starts_with("tun"));
        drop(tun);
    }
}
