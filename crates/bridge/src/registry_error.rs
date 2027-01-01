//! What a registry call's error says about the key or value it was for.

use std::io;

use windows::core::Error;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED};

use crate::service_scm::call_error::win32_code_of_hresult;

/// Whether `error` says the key or value is not there (`ERROR_FILE_NOT_FOUND`,
/// what `RegOpenKeyEx` and `RegQueryValueEx` answer for either).
pub(crate) fn missing(error: &Error) -> bool {
    win32_code_of_hresult(error.code().0) == ERROR_FILE_NOT_FOUND.0
}

/// Whether `error` says the key is not there, or went away after it was opened (`ERROR_KEY_DELETED`).
pub(crate) fn gone(error: &Error) -> bool {
    missing(error) || win32_code_of_hresult(error.code().0) == ERROR_KEY_DELETED.0
}

/// `error` as the `io::Error` of its Win32 code, so that `kind()` is right.
pub(crate) fn io_error(error: Error) -> io::Error {
    io::Error::from_raw_os_error(win32_code_of_hresult(error.code().0) as i32)
}

#[cfg(test)]
#[path = "registry_error_tests.rs"]
mod registry_error_tests;
