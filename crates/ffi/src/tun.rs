//! Borrowed C descriptors enter the client's existing owned-FD pipeline.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
pub(crate) async fn start_fd(
    proxy: &zero_proxy::ProxyHandle,
    fd: i32,
    interface: zero_proxy::TunInterfaceOptions<'_>,
    mtu: u16,
    tag: &str,
    dual_stack: bool,
    dns_hijack: bool,
) -> Result<(), zero_engine::EngineError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::{FromRawFd, OwnedFd};
        if fd < 3 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TUN descriptor must be >= 3",
            )
            .into());
        }
        // SAFETY: duplicate the borrowed host FD; never take ownership of it.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: fcntl returned a new descriptor exclusively owned by Zero.
        let owned = unsafe { OwnedFd::from_raw_fd(duplicate) };
        proxy
            .start_tun_with_fd(
                owned,
                interface,
                mtu,
                tag,
                zero_proxy::TunRuntimeOptions {
                    auto_route: false,
                    include_cidrs: Vec::new(),
                    exclude_cidrs: Vec::new(),
                    dual_stack,
                    strict_route: false,
                    dns_hijack,
                },
            )
            .await
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    proxy
        .start_adopted_tun(fd, interface, mtu, tag, dual_stack, dns_hijack)
        .await
}
