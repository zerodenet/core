//! Android TUN device adopted from `VpnService.Builder.establish()`.
//!
//! Android `VpnService` creates a raw-IP Linux TUN descriptor (`IFF_TUN | IFF_NO_PI`)
//! owned by the system VPN framework and hands its integer fd to the app.
//! Unlike desktop Linux, Android SELinux restricts `TUNGETIFF` ioctl on
//! `VpnService` fds and `establish()` typically returns a blocking descriptor.
//! Therefore Android adoption validates the descriptor via `fstat`, enforces
//! `O_NONBLOCK`, and never spawns `ip` commands or touches host route tables.

use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{OwnedTunDevice, OwnedTunIdentity, TunCloseReceipt, TunDevice};

pub struct AndroidTun {
    name: String,
    fd: AsyncFd<File>,
    owned: OwnedTunIdentity,
}

impl AndroidTun {
    pub(crate) fn adopt(fd: OwnedFd, expected: &str) -> io::Result<Self> {
        let name = Self::validate_adopt(fd.as_raw_fd(), expected)?;
        let identity = OwnedTunIdentity::from_fd(fd.as_raw_fd());
        Self::register_adopted_retained(fd, name, identity).map_err(|(_, source)| source)
    }

    pub(crate) fn validate_adopt(fd: RawFd, expected: &str) -> io::Result<String> {
        if fd < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Android TUN descriptor must be >= 3",
            ));
        }
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat validates that the duplicated descriptor is live.
        if unsafe { libc::fstat(fd, &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // VpnService.Builder.establish() often returns a blocking fd; switch our
        // duplicated descriptor to O_NONBLOCK so AsyncFd can poll it safely.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0
            && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let name = if expected.is_empty() {
            "tun0".to_owned()
        } else {
            expected.to_owned()
        };
        Ok(name)
    }

    pub(crate) fn register_adopted_retained(
        fd: OwnedFd,
        name: String,
        owned: OwnedTunIdentity,
    ) -> Result<Self, (OwnedFd, io::Error)> {
        // SAFETY: the duplicated OwnedFd is nonblocking and exclusively owned.
        let fd = match unsafe { AsyncFd::register(File::from(fd)) } {
            Ok(fd) => fd,
            Err(source) => {
                let (file, source) = source.into_parts();
                return Err((file.into(), source));
            }
        };
        Ok(Self { name, fd, owned })
    }
}

impl AsyncRead for AndroidTun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.fd.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            let raw = self.fd.get_ref().as_raw_fd();
            let unfilled = buf.initialize_unfilled();
            let result = guard.try_io(|_| {
                // SAFETY: unfilled is valid writable memory of length unfilled.len().
                let n = unsafe { libc::read(raw, unfilled.as_mut_ptr().cast(), unfilled.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match result {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for AndroidTun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.fd.poll_write_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            let raw = self.fd.get_ref().as_raw_fd();
            let result = guard.try_io(|_| {
                // SAFETY: buf is valid readable memory of length buf.len().
                let n = unsafe { libc::write(raw, buf.as_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match result {
                Ok(Ok(n)) => return Poll::Ready(Ok(n)),
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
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

impl TunDevice for AndroidTun {
    fn configure(&self, _addr: IpAddr, _mask: IpAddr, _mtu: u16) -> io::Result<()> {
        // Android VpnService owns interface addresses and routes.
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl OwnedTunDevice for AndroidTun {
    fn owned_identity(&self) -> OwnedTunIdentity {
        self.owned.clone()
    }

    fn close_owned(self) -> io::Result<TunCloseReceipt> {
        let file = self.fd.into_inner();
        crate::owned::close_fd(file, self.name, self.owned)
    }
}
