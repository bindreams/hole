//! The IPv6 of Hole's own adapter, and the block that stands in for it where it has none.

use std::any::Any;
use std::io;
use std::net::IpAddr;

use tracing::info;

use super::split::SplitPrefix;
use super::split_prefixes;
use crate::device::TunIdentity;
use crate::error::RoutingError;

#[cfg(target_os = "macos")]
#[path = "tun_ipv6/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "tun_ipv6/windows.rs"]
mod platform;

/// Keeps IPv6 blocked until it drops.
pub(super) type Ipv6Block = Box<dyn Any + Send>;

/// A session's block of IPv6, as it bears on one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockedIpv6 {
    /// The server of the session, which the block lets through.
    pub server: IpAddr,
}

impl BlockedIpv6 {
    /// Whether no connection to `address` gets out. States the permits of [`crate::confine::spec::ipv6`].
    pub fn stops(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        address.is_ipv6() && !address.is_loopback() && address != self.server
    }
}

/// What an install asks the system about IPv6. A trait because the block acts on the computer's firewall, which no
/// unit test may touch.
pub(super) trait TunIpv6: Send + Sync {
    /// Whether the adapter `tun` has IPv6, which the IPv6 splits need.
    fn is_there(&self, tun: &TunIdentity) -> io::Result<bool>;

    /// Lets no IPv6 connection out but those to loopback and to `server`, until the answer drops. `None`: the computer
    /// sends no IPv6 at all.
    fn block(&self, server: IpAddr) -> Result<Option<Ipv6Block>, Box<dyn std::error::Error + Send + Sync>>;
}

pub(super) struct SystemTunIpv6;

impl TunIpv6 for SystemTunIpv6 {
    fn is_there(&self, tun: &TunIdentity) -> io::Result<bool> {
        platform::is_there(tun)
    }

    fn block(&self, server: IpAddr) -> Result<Option<Ipv6Block>, Box<dyn std::error::Error + Send + Sync>> {
        platform::block(server)
    }
}

/// The splits a tunnel over `tun` gets, in install order, and the block that goes with them. Either the IPv6 splits
/// carry the computer's IPv6 into the tunnel, or none leaves, whatever the reason the adapter has no IPv6 and
/// whichever other adapter has it.
pub(super) fn splits(
    ipv6: &dyn TunIpv6,
    tun: &TunIdentity,
    server: IpAddr,
) -> Result<(Vec<SplitPrefix>, Option<Ipv6Block>), RoutingError> {
    if ipv6.is_there(tun).map_err(RoutingError::TunIpv6Unreadable)? {
        return Ok((split_prefixes().to_vec(), None));
    }
    let block = ipv6.block(server).map_err(RoutingError::Ipv6NotBlocked)?;
    info!("Hole's network adapter has no IPv6, so the tunnel routes IPv4 alone and other IPv6 is kept from leaving");
    let ipv4 = split_prefixes().iter().copied().filter(|prefix| !prefix.is_ipv6());
    Ok((ipv4.collect(), block))
}

#[cfg(test)]
#[path = "tun_ipv6_tests.rs"]
mod tun_ipv6_tests;

#[cfg(test)]
#[path = "tun_ipv6/privileged_tests.rs"]
mod privileged_tests;
