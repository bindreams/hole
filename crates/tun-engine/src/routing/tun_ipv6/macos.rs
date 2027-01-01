//! macOS: the kernel has IPv6, on every utun too, or has none at all.

use std::io;
use std::net::IpAddr;

use super::Ipv6Block;
use crate::device::TunIdentity;
use crate::gateway::host_lacks_ipv6;

pub(super) fn is_there(_tun: &TunIdentity) -> io::Result<bool> {
    Ok(!host_lacks_ipv6())
}

/// A kernel without IPv6 sends none, so there is nothing to block.
pub(super) fn block(_server: IpAddr) -> Result<Option<Ipv6Block>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(None)
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
