//! C callback adapters bridging mobile hosts (Android VpnService / iOS NEPacketTunnelProvider)
//! into Zero's platform contracts.

use std::ffi::c_void;
use std::io;
use std::os::raw::c_char;
use std::sync::Arc;

use zero_platform_tokio::SocketProtector;
use zero_tun::OutboundPacketCallback;

pub type ZeroProtectFdFn = unsafe extern "C" fn(fd: i32, user_data: *mut c_void) -> i32;
pub type ZeroPacketOutFn =
    unsafe extern "C" fn(data: *const u8, len: usize, user_data: *mut c_void);
pub type ZeroLogFn = unsafe extern "C" fn(
    level: i32,
    target: *const c_char,
    message: *const c_char,
    user_data: *mut c_void,
);

/// C-compatible callback table supplied to `zero_start_with_options()`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ZeroHostCallbacks {
    pub protect_fd: Option<ZeroProtectFdFn>,
    pub packet_out: Option<ZeroPacketOutFn>,
    pub log: Option<ZeroLogFn>,
    pub user_data: *mut c_void,
}

// SAFETY: Host callback pointers and their opaque `user_data` are required by
// the `zero.h` C ABI contract to be thread-safe until `zero_shutdown` returns.
unsafe impl Send for ZeroHostCallbacks {}
unsafe impl Sync for ZeroHostCallbacks {}

#[derive(Clone, Copy)]
struct SendUserData(usize);

impl SendUserData {
    fn from_ptr(ptr: *mut c_void) -> Self {
        Self(ptr as usize)
    }

    fn as_ptr(self) -> *mut c_void {
        self.0 as *mut c_void
    }
}

pub(crate) struct FfiSocketProtector {
    func: ZeroProtectFdFn,
    user_data: SendUserData,
}

impl std::fmt::Debug for FfiSocketProtector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiSocketProtector").finish_non_exhaustive()
    }
}

impl SocketProtector for FfiSocketProtector {
    fn protect_fd(&self, fd: i32) -> io::Result<()> {
        let rc = unsafe { (self.func)(fd, self.user_data.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("host protect_fd({fd}) rejected socket with code {rc}"),
            ))
        }
    }
}

impl ZeroHostCallbacks {
    pub(crate) fn socket_protector(&self) -> Option<Arc<dyn SocketProtector>> {
        self.protect_fd.map(|func| {
            Arc::new(FfiSocketProtector {
                func,
                user_data: SendUserData::from_ptr(self.user_data),
            }) as Arc<dyn SocketProtector>
        })
    }

    pub(crate) fn outbound_packet_callback(&self) -> Option<OutboundPacketCallback> {
        let func = self.packet_out?;
        let user_data = SendUserData::from_ptr(self.user_data);
        Some(Arc::new(move |packet: &[u8]| unsafe {
            func(packet.as_ptr(), packet.len(), user_data.as_ptr());
        }))
    }
}
