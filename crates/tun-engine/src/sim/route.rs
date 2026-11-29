//! A failed route command, as an install's error carries it.

use crate::error::{CommandFailure, RouteCommandError};

/// The route command at zero-based `index` of `total` that the OS refused: IP Helper's `ERROR_NOT_FOUND` on Windows,
/// `route(8)` exiting 1 on macOS.
pub fn refused_route_command(index: usize, total: usize) -> RouteCommandError {
    RouteCommandError {
        program: crate::routing::ROUTE_PROGRAM.to_owned(),
        index,
        total,
        failure: refusal(),
    }
}

#[cfg(target_os = "windows")]
fn refusal() -> CommandFailure {
    CommandFailure::Refused(std::io::Error::from_raw_os_error(
        ::windows::Win32::Foundation::ERROR_NOT_FOUND.0 as i32,
    ))
}

#[cfg(target_os = "macos")]
fn refusal() -> CommandFailure {
    CommandFailure::Exit(1)
}
