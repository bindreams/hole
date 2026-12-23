//! The bridge's limit on open files, of which every proxied connection takes several.

#[cfg(unix)]
pub(crate) mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::raise;
#[cfg(windows)]
pub use windows::raise;
