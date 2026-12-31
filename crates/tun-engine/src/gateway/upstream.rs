//! The machine's own default routes, readable while Hole's tunnel is up.
//!
//! The kernel's lookup of a destination answers with Hole's own routes then, so it cannot name them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{GatewayError, RouteHop};
use crate::device::TunIdentity;
use crate::routing::split_prefixes;

#[cfg(target_os = "macos")]
#[path = "upstream/macos.rs"]
pub(super) mod platform;
#[cfg(target_os = "windows")]
#[path = "upstream/windows.rs"]
pub(super) mod platform;

/// Each address family's default route, Hole's TUN left out: the one the kernel's lookup of the unspecified address
/// picks, so another VPN's `0.0.0.0/1` rather than the `0.0.0.0/0` behind it. `None`: the family has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub ipv4: Option<RouteHop>,
    pub ipv6: Option<RouteHop>,
}

impl Upstream {
    /// Whether a family that `built_on` has now leaves by another interface or gateway. A family that has only
    /// appeared, or only gone away, is no difference.
    pub fn differs_from(&self, built_on: &Upstream) -> bool {
        moved(built_on.ipv4.as_ref(), self.ipv4.as_ref()) || moved(built_on.ipv6.as_ref(), self.ipv6.as_ref())
    }
}

/// The alias is left out: renaming an adapter moves no route.
fn moved(then: Option<&RouteHop>, now: Option<&RouteHop>) -> bool {
    let (Some(then), Some(now)) = (then, now) else {
        return false;
    };
    (then.interface_index, then.next_hop) != (now.interface_index, now.next_hop)
}

/// The machine's default routes, `tun`'s left out. A read that fails is an error, never a missing route.
pub fn upstream(tun: Option<&TunIdentity>) -> Result<Upstream, GatewayError> {
    platform::upstream(tun)
}

/// Whether the machine has a default route in either address family, `tun`'s left out. One family's failed read is an
/// error only when the other has no route.
pub fn has_default_route(tun: Option<&TunIdentity>) -> Result<bool, GatewayError> {
    platform::has_default_route(tun)
}

/// [`has_default_route`], from the answer for one family, named by its unspecified address.
fn in_either_family(has: impl Fn(IpAddr) -> Result<bool, GatewayError>) -> Result<bool, GatewayError> {
    let ipv4 = has(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if matches!(ipv4, Ok(true)) {
        return ipv4;
    }
    match has(IpAddr::V6(Ipv6Addr::UNSPECIFIED)) {
        Ok(true) => Ok(true),
        ipv6 => ipv4.and(ipv6),
    }
}

/// Whether a new connection to `dest` would leave through `tun` now. No route at all is `false`.
pub fn enters_tun(dest: IpAddr, tun: &TunIdentity) -> Result<bool, GatewayError> {
    platform::enters_tun(dest.to_canonical(), tun)
}

/// Whether a route to `dest` of this prefix length stays in force once the splits are in: it is longer than the split
/// that holds `dest`, or none does.
fn outlasts_the_splits(dest: IpAddr, prefix_len: u8) -> bool {
    split_prefixes()
        .iter()
        .map(|prefix| prefix.net())
        .filter(|split| split.contains(&dest))
        .all(|split| prefix_len > split.prefix_len())
}

/// The way to a server outside the TUN, read before the splits go in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ServerHop {
    pub hop: RouteHop,
    /// The machine's own route still carries the server once the splits are in, so it needs no bypass. Otherwise the
    /// bypass goes by `hop`.
    pub stands: bool,
}

/// The way to the server at `dest`. `None`: the machine has no usable route to it.
pub(super) fn server_route(dest: IpAddr) -> Result<Option<ServerHop>, GatewayError> {
    platform::server_route(dest)
}

#[cfg(test)]
#[path = "upstream_tests.rs"]
mod upstream_tests;
