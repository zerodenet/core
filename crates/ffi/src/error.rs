//! Thread-local error storage and panic-safe FFI boundary helpers.

use std::cell::RefCell;
use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

pub(crate) fn set_error(msg: impl Into<String>) {
    let raw = msg.into().replace('\0', " ");
    let cstr = CString::new(raw).unwrap_or_else(|_| CString::new("unknown FFI error").unwrap());
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = Some(cstr);
    });
}

pub(crate) fn clear_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

/// Return a borrowed pointer to the last error for the calling thread.
/// Valid until the next FFI call on the same thread. Caller MUST NOT free it.
pub(crate) fn last_error_ptr() -> *const c_char {
    LAST_ERROR.with(|slot| match slot.borrow().as_ref() {
        Some(cstr) => cstr.as_ptr(),
        None => std::ptr::null(),
    })
}

pub(crate) fn into_owned_c_string(s: String) -> *mut c_char {
    match CString::new(s.replace('\0', " ")) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => {
            set_error("failed to encode UTF-8 response as C string");
            std::ptr::null_mut()
        }
    }
}

pub(crate) fn catch_ptr<T>(f: impl FnOnce() -> *mut T) -> *mut T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(ptr) => ptr,
        Err(payload) => {
            set_error(format!(
                "panic across FFI boundary: {}",
                panic_message(&*payload)
            ));
            std::ptr::null_mut()
        }
    }
}

pub(crate) fn catch_i32(f: impl FnOnce() -> i32) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            set_error(format!(
                "panic across FFI boundary: {}",
                panic_message(&*payload)
            ));
            -1
        }
    }
}

pub(crate) fn catch_i64(f: impl FnOnce() -> i64) -> i64 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            set_error(format!(
                "panic across FFI boundary: {}",
                panic_message(&*payload)
            ));
            -1
        }
    }
}

pub(crate) fn catch_unit(f: impl FnOnce()) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(f)) {
        set_error(format!(
            "panic across FFI boundary: {}",
            panic_message(&*payload)
        ));
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unexpected panic payload".to_owned()
    }
}
