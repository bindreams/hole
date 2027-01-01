//! Whether this computer has IPv6, and what a full tunnel does about it.

use std::net::IpAddr;

use tracing::{debug, info};

use super::{GatewayError, ServerRoute};
use crate::error::{Ipv6Off, RoutingError};
use crate::routing::split::SplitPrefix;
use crate::routing::split_prefixes;

#[cfg(target_os = "macos")]
#[path = "host_ipv6/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "host_ipv6/windows.rs"]
mod platform;

/// What this computer's IPv6 is, as the system states it. Where a read fails it is [`Enabled`](Self::Enabled), so that
/// a tunnel without IPv6 is installed only where IPv6 is known to be off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostIpv6 {
    /// A program may send IPv6, now or once a route appears.
    Enabled,
    /// No adapter has it, and none gets it before a restart.
    Off,
    /// Windows: no network adapter has it, and a tunnel adapter may.
    AdaptersOff { disabled_components: u32 },
    /// Windows: no network adapter has it, and `DisabledComponents` (`None`: not set) does not explain that, so an
    /// adapter may get it at any time.
    Unexplained { disabled_components: Option<u32> },
}

/// This computer's IPv6 now. An install reads it with its TUN open: the TUN is a network adapter too.
pub fn host_ipv6() -> HostIpv6 {
    platform::host_ipv6()
}

impl HostIpv6 {
    /// The prefixes a full tunnel routes on such a computer, in install order.
    ///
    /// Without the IPv6 ones nothing keeps IPv6 inside the tunnel, so they are left out only where no program can send
    /// it. Where an adapter outside Hole has it or may get it, and Hole's has not, no tunnel is safe.
    pub(crate) fn splits(self) -> Result<Vec<SplitPrefix>, Ipv6Off> {
        match self {
            Self::Enabled => Ok(split_prefixes().to_vec()),
            Self::Off => {
                info!("IPv6 is off on this computer, so the tunnel routes IPv4 alone");
                Ok(split_prefixes()
                    .iter()
                    .copied()
                    .filter(|prefix| !prefix.is_ipv6())
                    .collect())
            }
            Self::AdaptersOff { disabled_components } => Err(Ipv6Off::OnAdapters { disabled_components }),
            Self::Unexplained { disabled_components } => Err(Ipv6Off::Unexplained { disabled_components }),
        }
    }

    /// Why an IPv6 server cannot be reached from such a computer, where the lookup of its route failed with `lookup`.
    fn unreachable_server(self, lookup: GatewayError) -> RoutingError {
        let off = match self {
            Self::Enabled => return RoutingError::Gateway(lookup),
            Self::Off => Ipv6Off::ServerNeedsIt,
            Self::AdaptersOff { disabled_components } => Ipv6Off::OnAdapters { disabled_components },
            Self::Unexplained { disabled_components } => Ipv6Off::Unexplained { disabled_components },
        };
        debug!(
            error = &lookup as &dyn std::error::Error,
            "the route to the IPv6 server was not found"
        );
        off.into()
    }
}

/// The route to the server at `dest`, as `lookup` answered. When the lookup of an IPv6 server failed and `host` says
/// that this computer's IPv6 settings are why, the error is theirs.
pub(crate) fn server_route_or_why(
    dest: IpAddr,
    lookup: Result<ServerRoute, GatewayError>,
    host: impl FnOnce() -> HostIpv6,
) -> Result<ServerRoute, RoutingError> {
    lookup.map_err(|error| match dest {
        IpAddr::V4(_) => RoutingError::Gateway(error),
        IpAddr::V6(_) => host().unreachable_server(error),
    })
}

#[cfg(test)]
#[path = "host_ipv6_tests.rs"]
mod host_ipv6_tests;
