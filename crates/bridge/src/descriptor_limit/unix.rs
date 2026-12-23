use std::io;

use rlimit::Resource;

/// Raises the soft limit on open files to the most the system allows this process: the hard limit, and on macOS no more
/// than `kern.maxfilesperproc`. Processes started afterwards inherit it.
///
/// A refusal is logged, and the process keeps the limit it was given.
pub fn raise() {
    match lift() {
        Ok((old, new)) => tracing::info!(old, new, "limit on open files"),
        Err(e) => tracing::warn!(
            error = &e as &dyn std::error::Error,
            "cannot raise the limit on open files"
        ),
    }
}

/// The soft limit before and after.
fn lift() -> io::Result<(u64, u64)> {
    let (old, _hard) = Resource::NOFILE.get()?;
    // The crate cuts the request down to what the system allows.
    let new = rlimit::increase_nofile_limit(u64::MAX)?;
    Ok((old, new))
}

#[cfg(test)]
#[path = "unix_tests.rs"]
pub(crate) mod unix_tests;
