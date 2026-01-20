//! FFI bindings for calling from Go/C
//!
//! This module provides C-compatible functions for the Go API layer
//! to call the Rust engine via cgo.

use std::ffi::{c_char, c_int, CStr, CString};
use std::ptr;
use std::sync::OnceLock;

use crate::engine::RedactEngine;

/// Global engine instance (lazy initialized)
static ENGINE: OnceLock<RedactEngine> = OnceLock::new();

/// Result structure returned to C/Go
#[repr(C)]
pub struct ScrubResult {
    /// Pointer to the scrubbed data
    pub data: *mut u8,
    /// Length of the scrubbed data
    pub len: usize,
    /// Capacity of the allocation
    pub cap: usize,
    /// Number of redactions applied
    pub redaction_count: i32,
    /// Error code (0 = success)
    pub error_code: i32,
}

/// Error codes
pub const ERROR_OK: i32 = 0;
pub const ERROR_INVALID_JSON: i32 = 1;
pub const ERROR_ENGINE_NOT_INITIALIZED: i32 = 2;
pub const ERROR_TIMEOUT: i32 = 3;
pub const ERROR_INVALID_UTF8: i32 = 4;
pub const ERROR_CONFIG_INVALID: i32 = 5;

/// Initialize the engine with a JSON configuration
///
/// Returns 0 on success, error code on failure.
/// Must be called before any scrub operations.
#[no_mangle]
pub extern "C" fn redact_init(config_json: *const c_char) -> c_int {
    if config_json.is_null() {
        return ERROR_CONFIG_INVALID;
    }

    let config_str = unsafe {
        match CStr::from_ptr(config_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    match RedactEngine::from_json(config_str) {
        Ok(engine) => {
            let _ = ENGINE.set(engine);
            ERROR_OK
        }
        Err(_) => ERROR_CONFIG_INVALID,
    }
}

/// Scrub PII from input bytes
///
/// The caller must free the returned data using `redact_free`.
#[no_mangle]
pub extern "C" fn redact_scrub(input: *const u8, len: usize) -> ScrubResult {
    // Check if engine is initialized
    let engine = match ENGINE.get() {
        Some(e) => e,
        None => {
            return ScrubResult {
                data: ptr::null_mut(),
                len: 0,
                cap: 0,
                redaction_count: 0,
                error_code: ERROR_ENGINE_NOT_INITIALIZED,
            };
        }
    };

    // Validate input
    if input.is_null() || len == 0 {
        return ScrubResult {
            data: ptr::null_mut(),
            len: 0,
            cap: 0,
            redaction_count: 0,
            error_code: ERROR_INVALID_JSON,
        };
    }

    // Convert input to slice
    let input_slice = unsafe { std::slice::from_raw_parts(input, len) };

    // Convert to string
    let input_str = match std::str::from_utf8(input_slice) {
        Ok(s) => s,
        Err(_) => {
            return ScrubResult {
                data: ptr::null_mut(),
                len: 0,
                cap: 0,
                redaction_count: 0,
                error_code: ERROR_INVALID_UTF8,
            };
        }
    };

    // Perform scrub
    let result = engine.scrub(input_str);

    // Convert result to C-compatible format
    let mut bytes = result.payload.into_bytes();
    let len = bytes.len();
    let cap = bytes.capacity();
    let ptr = bytes.as_mut_ptr();

    // Prevent Rust from freeing the memory
    std::mem::forget(bytes);

    ScrubResult {
        data: ptr,
        len,
        cap,
        redaction_count: result.redaction_count as i32,
        error_code: ERROR_OK,
    }
}

/// Free memory allocated by `redact_scrub`
#[no_mangle]
pub extern "C" fn redact_free(result: ScrubResult) {
    if !result.data.is_null() && result.cap > 0 {
        unsafe {
            // Reconstruct the Vec to properly deallocate
            let _ = Vec::from_raw_parts(result.data, result.len, result.cap);
        }
    }
}

/// Reload configuration
///
/// Returns 0 on success, error code on failure.
#[no_mangle]
pub extern "C" fn redact_reload_config(config_json: *const c_char) -> c_int {
    let engine = match ENGINE.get() {
        Some(e) => e,
        None => return ERROR_ENGINE_NOT_INITIALIZED,
    };

    if config_json.is_null() {
        return ERROR_CONFIG_INVALID;
    }

    let config_str = unsafe {
        match CStr::from_ptr(config_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    match engine.reload_config_json(config_str) {
        Ok(_) => ERROR_OK,
        Err(_) => ERROR_CONFIG_INVALID,
    }
}

/// Get the last error message
///
/// Returns a null-terminated string that must be freed by the caller.
#[no_mangle]
pub extern "C" fn redact_error_message(error_code: c_int) -> *mut c_char {
    let message = match error_code {
        ERROR_OK => "success",
        ERROR_INVALID_JSON => "invalid JSON input",
        ERROR_ENGINE_NOT_INITIALIZED => "engine not initialized",
        ERROR_TIMEOUT => "operation timed out",
        ERROR_INVALID_UTF8 => "invalid UTF-8 encoding",
        ERROR_CONFIG_INVALID => "invalid configuration",
        _ => "unknown error",
    };

    match CString::new(message) {
        Ok(s) => s.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Free a string allocated by `redact_error_message`
#[no_mangle]
pub extern "C" fn redact_free_string(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn test_init_and_scrub() {
        let config = r#"{
            "version": "1.0",
            "scanner": {},
            "rules": [
                {
                    "id": "email",
                    "type": "EMAIL",
                    "action": "DROP"
                }
            ]
        }"#;

        let config_cstr = CString::new(config).unwrap();
        let result = redact_init(config_cstr.as_ptr());
        assert_eq!(result, ERROR_OK);
    }
}
