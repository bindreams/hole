//! Whether an IPv6 server is out of reach because this computer has no IPv6.

use std::net::IpAddr;

use super::{GatewayError, ServerRoute};
use crate::error::RoutingError;

#[cfg(target_os = "macos")]
#[path = "host_ipv6/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "host_ipv6/windows.rs"]
mod platform;

/// Whether this computer has a network adapter, and IPv6 on none. `false` where that cannot be read.
pub(crate) fn host_lacks_ipv6() -> bool {
    platform::host_lacks_ipv6()
}

/// The route to the server at `dest`, as `lookup` answered. Where there is none to an IPv6 server because the computer
/// has no IPv6 (`host_lacks_ipv6`), the error is that.
pub(crate) fn server_route_or_why(
    dest: IpAddr,
    lookup: Result<ServerRoute, GatewayError>,
    host_lacks_ipv6: impl FnOnce() -> bool,
) -> Result<ServerRoute, RoutingError> {
    lookup.map_err(|error| match error {
        GatewayError::NoServerRoute if dest.is_ipv6() && host_lacks_ipv6() => RoutingError::ServerNeedsIpv6,
        error => RoutingError::Gateway(error),
    })
}

#[cfg(test)]
#[path = "host_ipv6_tests.rs"]
mod host_ipv6_tests;
