//! iOS XNU utun descriptor adoption (4-byte AF_INET/AF_INET6 header).
//!
//! For App Store builds we recommend [`crate::HostPacketBridge`] wired to
//! `NEPacketTunnelFlow.readPackets` / `writePackets` (zero private APIs).
//! When a host explicitly supplies a live XNU `utun` descriptor, this backend
//! adopts a duplicate without spawning helper processes or `ifconfig`.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{OwnedTunDevice, OwnedTunIdentity, TunCloseReceipt, TunDevice};

const UTUN_HEADER_LEN: usize = 4;

pub struct IosUtun {
    name: String,
    fd: AsyncFd<OwnedFd>,
    owned: OwnedTunIdentity,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
}

impl IosUtun {
    pub(crate) fn adopt(fd: OwnedFd, expected: &str) -> io::Result<Self> {
        let name = Self::validate_adopt(fd.as_raw_fd(), expected)?;
        let identity = OwnedTunIdentity::from_fd(fd.as_raw_fd());
        Self::register_adopted_retained(fd, name, identity).map_err(|(_, source)| source)
    }

    pub(crate) fn validate_adopt(fd: RawFd, expected: &str) -> io::Result<String> {
        if fd < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "iOS utun descriptor must be >= 3",
            ));
        }
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "iOS utun descriptor must already be nonblocking",
            ));
        }
        let name = if expected.is_empty() {
            "utun0".to_owned()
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
        let fd = match unsafe { AsyncFd::register(fd) } {
            Ok(fd) => fd,
            Err(source) => return Err(source.into_parts()),
        };
        Ok(Self {
            name,
            fd,
            owned,
            read_buf: vec![0u8; 65_540],
            write_buf: vec![0u8; 65_540],
        })
    }
}

impl AsyncRead for IosUtun {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            let mut guard = match this.fd.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            let raw = this.fd.get_ref().as_raw_fd();
            let result = guard.try_io(|_| {
                let n = unsafe {
                    libc::read(raw, this.read_buf.as_mut_ptr().cast(), this.read_buf.len())
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match result {
                Ok(Ok(0)) => return Poll::Ready(Ok(())),
                Ok(Ok(n)) if n <= UTUN_HEADER_LEN => continue,
                Ok(Ok(n)) => {
                    let payload = &this.read_buf[UTUN_HEADER_LEN..n];
                    if payload.len() > buf.remaining() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "iOS utun read buffer smaller than packet",
                        )));
                    }
                    buf.put_slice(payload);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for IosUtun {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() || buf.len() + UTUN_HEADER_LEN > self.write_buf.len() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid IP packet size for iOS utun",
            )));
        }
        let family: u32 = match buf[0] >> 4 {
            4 => libc::AF_INET as u32,
            6 => libc::AF_INET6 as u32,
            _ => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unrecognized IP version for iOS utun",
                )));
            }
        };
        let this = &mut *self;
        this.write_buf[..UTUN_HEADER_LEN].copy_from_slice(&family.to_be_bytes());
        this.write_buf[UTUN_HEADER_LEN..UTUN_HEADER_LEN + buf.len()].copy_from_slice(buf);
        let total = UTUN_HEADER_LEN + buf.len();
        loop {
            let mut guard = match this.fd.poll_write_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            let raw = this.fd.get_ref().as_raw_fd();
            let result = guard.try_io(|_| {
                let n = unsafe { libc::write(raw, this.write_buf.as_ptr().cast(), total) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match result {
                Ok(Ok(_)) => return Poll::Ready(Ok(buf.len())),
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

impl TunDevice for IosUtun {
    fn configure(&self, _addr: IpAddr, _mask: IpAddr, _mtu: u16) -> io::Result<()> {
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl OwnedTunDevice for IosUtun {
    fn owned_identity(&self) -> OwnedTunIdentity {
        self.owned.clone()
    }

    fn close_owned(self) -> io::Result<TunCloseReceipt> {
        let fd = self.fd.into_inner();
        crate::owned::close_fd(fd, self.name, self.owned)
    }
}
