//! C-compatible FFI bindings for embedding the real Zero proxy kernel in
//! mobile (Android VpnService / iOS NEPacketTunnelProvider) and desktop hosts.
//!
//! Every exported `extern "C"` entrypoint validates pointers, catches Rust
//! panics before crossing the ABI boundary, and reports errors via the
//! thread-local [`zero_last_error`] pointer matching `include/zero.h`.

mod callbacks;
mod error;
mod handle;
mod options;
mod tun;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use zero_config::RuntimeConfig;

pub use callbacks::{ZeroHostCallbacks, ZeroPacketOutFn, ZeroProtectFdFn};
pub use handle::ZeroHandle;

use error::{
    catch_i32, catch_i64, catch_ptr, catch_unit, clear_error, into_owned_c_string, last_error_ptr,
    set_error,
};
use options::{parse_dns_servers, ZeroStartOptions};

pub const ZERO_FFI_ABI_VERSION: u32 = 3;

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Return `ZERO_FFI_ABI_VERSION` for runtime ABI verification.
#[no_mangle]
pub extern "C" fn zero_abi_version() -> u32 {
    ZERO_FFI_ABI_VERSION
}

/// Return the static Zero kernel version string (caller must NOT free).
#[no_mangle]
pub extern "C" fn zero_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast()
}

/// Validate a JSON `RuntimeConfig` document without binding ports or opening sockets.
///
/// Returns `0` if valid, or `-1` on error (call `zero_last_error()`).
///
/// # Safety
/// `config_json` must be a valid, null-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zero_validate_config_json(config_json: *const c_char) -> i32 {
    catch_i32(|| {
        clear_error();
        let json = match read_c_str(config_json, "config_json") {
            Ok(s) => s,
            Err(err) => {
                set_error(err);
                return -1;
            }
        };
        let mut config = match RuntimeConfig::parse(json) {
            Ok(c) => c,
            Err(err) => {
                set_error(format!("invalid config JSON: {err}"));
                return -1;
            }
        };
        config.runtime.apply_configured_profile();
        if let Err(err) = config.validate() {
            set_error(format!("config validation failed: {err}"));
            return -1;
        }
        if let Err(err) = zero_proxy::validate_config(&config) {
            set_error(format!("proxy config validation failed: {err}"));
            return -1;
        }
        0
    })
}

/// Start a real Zero proxy instance from a JSON configuration file path.
///
/// # Safety
/// `config_path` must be a valid, null-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zero_start(config_path: *const c_char) -> *mut ZeroHandle {
    catch_ptr(|| {
        clear_error();
        let path = match read_c_str(config_path, "config_path") {
            Ok(s) => s.to_owned(),
            Err(err) => {
                set_error(err);
                return std::ptr::null_mut();
            }
        };
        let options = ZeroStartOptions {
            config_path: Some(path),
            ready_timeout_ms: 15_000,
            ..ZeroStartOptions::default()
        };
        match ZeroHandle::start(options, None) {
            Ok(handle) => Box::into_raw(Box::new(handle)),
            Err(err) => {
                set_error(err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Start a Zero proxy instance with mobile/embedded runtime options and host callbacks.
///
/// # Safety
/// `options_json` must be a valid, null-terminated UTF-8 C string.
/// `callbacks` may be null; if non-null, it must point to a valid `ZeroHostCallbacks`
/// whose function pointers and `user_data` remain valid until `zero_shutdown` returns.
#[no_mangle]
pub unsafe extern "C" fn zero_start_with_options(
    options_json: *const c_char,
    callbacks: *const ZeroHostCallbacks,
) -> *mut ZeroHandle {
    catch_ptr(|| {
        clear_error();
        let raw = match read_c_str(options_json, "options_json") {
            Ok(s) => s,
            Err(err) => {
                set_error(err);
                return std::ptr::null_mut();
            }
        };
        let options: ZeroStartOptions = match serde_json::from_str(raw) {
            Ok(opts) => opts,
            Err(err) => {
                set_error(format!("invalid start options JSON: {err}"));
                return std::ptr::null_mut();
            }
        };
        let callbacks = if callbacks.is_null() {
            None
        } else {
            Some(unsafe { *callbacks })
        };
        match ZeroHandle::start(options, callbacks) {
            Ok(handle) => Box::into_raw(Box::new(handle)),
            Err(err) => {
                set_error(err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Gracefully shut down the Zero proxy instance and free all owned resources.
///
/// # Safety
/// `handle` must be null or a valid pointer from `zero_start*`. Must NOT be
/// used after this call.
#[no_mangle]
pub unsafe extern "C" fn zero_shutdown(handle: *mut ZeroHandle) {
    catch_unit(|| {
        clear_error();
        if handle.is_null() {
            return;
        }
        let handle = unsafe { Box::from_raw(handle) };
        handle.shutdown();
    });
}

/// Execute a read-only `QueryRequest` JSON against the running proxy.
///
/// # Safety
/// `handle` and `request_json` must be valid, non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn zero_query(
    handle: *mut ZeroHandle,
    request_json: *const c_char,
) -> *mut c_char {
    catch_ptr(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return std::ptr::null_mut();
        };
        let json = match read_c_str(request_json, "request_json") {
            Ok(s) => s,
            Err(err) => {
                set_error(err);
                return std::ptr::null_mut();
            }
        };
        match h.query(json) {
            Ok(response) => into_owned_c_string(response),
            Err(err) => {
                set_error(err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Execute a `CommandRequest` JSON against the running proxy.
///
/// # Safety
/// `handle` and `command_json` must be valid, non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn zero_execute(
    handle: *mut ZeroHandle,
    command_json: *const c_char,
) -> *mut c_char {
    catch_ptr(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return std::ptr::null_mut();
        };
        let json = match read_c_str(command_json, "command_json") {
            Ok(s) => s,
            Err(err) => {
                set_error(err);
                return std::ptr::null_mut();
            }
        };
        match h.execute(json) {
            Ok(response) => into_owned_c_string(response),
            Err(err) => {
                set_error(err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Transactionally hot-reload a complete `RuntimeConfig` JSON on the running proxy.
///
/// # Safety
/// `handle` and `config_json` must be valid, non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn zero_reload_config_json(
    handle: *mut ZeroHandle,
    config_json: *const c_char,
    timeout_ms: u64,
) -> i32 {
    catch_i32(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return -1;
        };
        let json = match read_c_str(config_json, "config_json") {
            Ok(s) => s,
            Err(err) => {
                set_error(err);
                return -1;
            }
        };
        match h.reload_config_json(json, timeout_ms) {
            Ok(()) => 0,
            Err(err) => {
                set_error(err);
                -1
            }
        }
    })
}

/// Notify the running proxy of a host network change (Wi-Fi <-> Cellular).
///
/// # Safety
/// `handle` must be non-null; `network_json` may be null or a valid UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zero_notify_network_change(
    handle: *mut ZeroHandle,
    network_json: *const c_char,
) -> i64 {
    catch_i64(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return -1;
        };
        let json = if network_json.is_null() {
            None
        } else {
            match read_c_str(network_json, "network_json") {
                Ok(s) => Some(s),
                Err(err) => {
                    set_error(err);
                    return -1;
                }
            }
        };
        match h.notify_network_change(json) {
            Ok(generation) => i64::try_from(generation).unwrap_or(i64::MAX),
            Err(err) => {
                set_error(err);
                -1
            }
        }
    })
}

/// Update or clear the host-injected system DNS server list.
///
/// # Safety
/// `handle` must remain valid for the entire call.
/// `dns_servers_json` may be null or a valid UTF-8 C string containing a JSON
/// array of IP strings.
#[no_mangle]
pub unsafe extern "C" fn zero_set_system_dns(
    handle: *mut ZeroHandle,
    dns_servers_json: *const c_char,
) -> i32 {
    catch_i32(|| {
        clear_error();
        let Some(h) = handle.as_ref() else {
            set_error("handle is null");
            return -1;
        };
        if dns_servers_json.is_null() {
            h.set_system_dns(None);
            return 0;
        }
        let raw = match read_c_str(dns_servers_json, "dns_servers_json") {
            Ok(s) => s,
            Err(err) => {
                set_error(err);
                return -1;
            }
        };
        if raw.trim().is_empty() {
            h.set_system_dns(None);
            return 0;
        }
        let list: Vec<String> = match serde_json::from_str(raw) {
            Ok(list) => list,
            Err(err) => {
                set_error(format!("invalid dns_servers_json array: {err}"));
                return -1;
            }
        };
        match parse_dns_servers(&list) {
            Ok(servers) => {
                h.set_system_dns((!servers.is_empty()).then_some(servers));
                0
            }
            Err(err) => {
                set_error(err);
                -1
            }
        }
    })
}

/// Flush non-essential cached state on mobile OS memory pressure.
///
/// # Safety
/// `handle` must be a valid, non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn zero_trim_memory(handle: *mut ZeroHandle) -> *mut c_char {
    catch_ptr(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return std::ptr::null_mut();
        };
        match h.trim_memory() {
            Ok(json) => into_owned_c_string(json),
            Err(err) => {
                set_error(err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Inject one raw IP packet into the active packet-bridge TUN.
///
/// # Safety
/// `handle` must be valid; `data` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn zero_tun_push_packet(
    handle: *mut ZeroHandle,
    data: *const u8,
    len: usize,
) -> i32 {
    catch_i32(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return -1;
        };
        if data.is_null() || len == 0 {
            set_error("packet data must be non-null and non-empty");
            return -1;
        }
        let packet = unsafe { std::slice::from_raw_parts(data, len) };
        match h.tun_push_packet(packet) {
            Ok(code) => code,
            Err(err) => {
                set_error(err);
                -1
            }
        }
    })
}

/// Pop one outbound raw IP packet emitted by Zero on the packet-bridge TUN.
///
/// # Safety
/// `handle` must be valid; `out_buf` must point to `out_cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn zero_tun_pop_packet(
    handle: *mut ZeroHandle,
    out_buf: *mut u8,
    out_cap: usize,
    timeout_ms: u32,
) -> i32 {
    catch_i32(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return -1;
        };
        if out_buf.is_null() || out_cap == 0 {
            set_error("out_buf must be non-null with non-zero capacity");
            return -1;
        }
        let buf = unsafe { std::slice::from_raw_parts_mut(out_buf, out_cap) };
        match h.tun_pop_packet(buf, timeout_ms) {
            Ok(code) => code,
            Err(err) => {
                set_error(err);
                -1
            }
        }
    })
}

/// Attach a host-owned native TUN descriptor (Android `VpnService` / iOS `utun`).
///
/// # Safety
/// `handle` must be valid; `tun_options_json` may be null or a valid UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zero_tun_attach_fd(
    handle: *mut ZeroHandle,
    fd: i32,
    tun_options_json: *const c_char,
) -> i32 {
    catch_i32(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return -1;
        };
        let json = if tun_options_json.is_null() {
            None
        } else {
            match read_c_str(tun_options_json, "tun_options_json") {
                Ok(s) => Some(s),
                Err(err) => {
                    set_error(err);
                    return -1;
                }
            }
        };
        match h.tun_attach_fd(fd, json) {
            Ok(()) => 0,
            Err(err) => {
                set_error(err);
                -1
            }
        }
    })
}

/// Stop the currently active TUN inbound on the running proxy.
///
/// # Safety
/// `handle` must be a valid, non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn zero_tun_stop(handle: *mut ZeroHandle) -> i32 {
    catch_i32(|| {
        clear_error();
        let Some(h) = (unsafe { handle.as_ref() }) else {
            set_error("handle must not be null");
            return -1;
        };
        match h.tun_stop() {
            Ok(()) => 0,
            Err(err) => {
                set_error(err);
                -1
            }
        }
    })
}

/// Free a heap string returned by `zero_query()`, `zero_execute()`, or
/// `zero_trim_memory()`. Passing null is a no-op.
///
/// # Safety
/// `s` must be null or a pointer previously allocated by one of the above
/// functions and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn zero_free_string(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}

/// Return the last error message for the current thread (borrowed; do NOT free).
#[no_mangle]
pub extern "C" fn zero_last_error() -> *const c_char {
    last_error_ptr()
}

fn read_c_str<'a>(ptr: *const c_char, field: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{field} must not be null"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|err| format!("{field} is not valid UTF-8: {err}"))
}
