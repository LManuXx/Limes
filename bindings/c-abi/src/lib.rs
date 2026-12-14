//! Thin C-ABI shared library (`liblimes_cabi`) wrapping the 100%-safe
//! [`limes_ffi`] JSON-ABI registry for Python (`ctypes`), Go (`cgo`), C, and
//! other native hosts (M9.1).
//!
//! Every returned `*mut c_char` is a NUL-terminated UTF-8 JSON string allocated
//! on the Rust heap and MUST be released by calling [`limes_free_string`].
//! Null pointers or invalid UTF-8 inputs fail closed with a structured `DENY`
//! JSON payload without panicking.

use std::ffi::{CStr, CString, c_char};

const FAIL_CLOSED_NULL: &str =
    r#"{"ok":false,"verdict":"DENY","error":"null or invalid UTF-8 C string"}"#;

fn into_c_string(text: String) -> *mut c_char {
    // Strip interior NULs defensively so CString::new never fails on valid JSON.
    let sanitized = if text.as_bytes().contains(&0) {
        text.replace('\0', "")
    } else {
        text
    };
    match CString::new(sanitized) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => CString::new(FAIL_CLOSED_NULL).map_or(core::ptr::null_mut(), CString::into_raw),
    }
}

/// Converts a C pointer + explicit length (or NUL-terminated when `len == 0`)
/// into a borrowed Rust `&str`. Returns `None` on null or invalid UTF-8.
///
/// # Safety
/// Caller must ensure `ptr` is either null or points to readable memory of
/// `len` bytes (or a NUL-terminated string when `len == 0`).
unsafe fn c_ptr_to_str<'a>(ptr: *const c_char, len: usize) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    if len == 0 {
        // SAFETY: caller guarantees NUL-terminated C string when len == 0.
        let cstr = unsafe { CStr::from_ptr(ptr) };
        cstr.to_str().ok()
    } else {
        // SAFETY: caller guarantees `ptr` is valid for `len` bytes.
        let bytes = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) };
        core::str::from_utf8(bytes).ok()
    }
}

/// Compiles a `.limes` policy from `config_json` and returns a JSON response
/// containing `handle` on success.
///
/// # Safety
/// `config_json` must point to valid UTF-8 of length `config_len` (or be
/// NUL-terminated if `config_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limes_create_engine(
    config_json: *const c_char,
    config_len: usize,
) -> *mut c_char {
    let Some(cfg) = (unsafe { c_ptr_to_str(config_json, config_len) }) else {
        return into_c_string(FAIL_CLOSED_NULL.to_owned());
    };
    into_c_string(limes_ffi::create_engine(cfg))
}

/// Evaluates an outbound `before_call` JSON envelope against `handle`.
///
/// # Safety
/// `envelope_json` must point to valid UTF-8 of length `envelope_len` (or be
/// NUL-terminated if `envelope_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limes_evaluate_call(
    handle: u64,
    envelope_json: *const c_char,
    envelope_len: usize,
) -> *mut c_char {
    let Some(env) = (unsafe { c_ptr_to_str(envelope_json, envelope_len) }) else {
        return into_c_string(FAIL_CLOSED_NULL.to_owned());
    };
    into_c_string(limes_ffi::evaluate_call(handle, env))
}

/// Evaluates an outbound `before_call` envelope paired with a signed `GrantToken`.
///
/// # Safety
/// `request_json` must point to valid UTF-8 of length `request_len` (or be
/// NUL-terminated if `request_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limes_evaluate_call_with_grant(
    handle: u64,
    request_json: *const c_char,
    request_len: usize,
) -> *mut c_char {
    let Some(req) = (unsafe { c_ptr_to_str(request_json, request_len) }) else {
        return into_c_string(FAIL_CLOSED_NULL.to_owned());
    };
    into_c_string(limes_ffi::evaluate_call_with_grant(handle, req))
}

/// Evaluates an inbound `after_call` response/error payload against `handle`.
///
/// # Safety
/// `response_json` must point to valid UTF-8 of length `response_len` (or be
/// NUL-terminated if `response_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limes_evaluate_response(
    handle: u64,
    response_json: *const c_char,
    response_len: usize,
) -> *mut c_char {
    let Some(resp) = (unsafe { c_ptr_to_str(response_json, response_len) }) else {
        return into_c_string(FAIL_CLOSED_NULL.to_owned());
    };
    into_c_string(limes_ffi::evaluate_response(handle, resp))
}

/// Verifies an Ed25519-signed endorsement token and raises ambient session integrity.
///
/// # Safety
/// `request_json` must point to valid UTF-8 of length `request_len` (or be
/// NUL-terminated if `request_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limes_endorse_session(
    handle: u64,
    request_json: *const c_char,
    request_len: usize,
) -> *mut c_char {
    let Some(req) = (unsafe { c_ptr_to_str(request_json, request_len) }) else {
        return into_c_string(FAIL_CLOSED_NULL.to_owned());
    };
    into_c_string(limes_ffi::endorse_session(handle, req))
}

/// Creates an integrity-isolated child session inheriting parent confidentiality.
///
/// # Safety
/// `request_json` must point to valid UTF-8 of length `request_len` (or be
/// NUL-terminated if `request_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limes_fork_session(
    handle: u64,
    request_json: *const c_char,
    request_len: usize,
) -> *mut c_char {
    let Some(req) = (unsafe { c_ptr_to_str(request_json, request_len) }) else {
        return into_c_string(FAIL_CLOSED_NULL.to_owned());
    };
    into_c_string(limes_ffi::fork_session(handle, req))
}

/// Exports the `BLAKE3` + `Ed25519` audit chain for `handle`.
#[unsafe(no_mangle)]
pub extern "C" fn limes_export_audit_records(handle: u64) -> *mut c_char {
    into_c_string(limes_ffi::export_audit_records(handle))
}

/// Destroys the engine identified by `handle`, returning `1` if destroyed or `0` if unknown.
#[unsafe(no_mangle)]
pub extern "C" fn limes_destroy_engine(handle: u64) -> i32 {
    i32::from(limes_ffi::destroy_engine(handle))
}

/// Releases a NUL-terminated string previously returned by any `limes_*` function.
///
/// # Safety
/// `ptr` must either be null or a pointer returned by a `limes_*` function in
/// this library that has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limes_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: `ptr` originated from `CString::into_raw` in this library.
        let _ = unsafe { CString::from_raw(ptr) };
    }
}
