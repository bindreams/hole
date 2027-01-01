//! macOS: the kernel has IPv6, on every utun too, or has none at all.

use std::net::IpAddr;

use super::Ipv6Block;

/// Asked for only where the kernel has none. A kernel without IPv6 sends none, so there is nothing to block.
pub(super) fn block(_server: IpAddr) -> Result<Option<Ipv6Block>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(None)
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
