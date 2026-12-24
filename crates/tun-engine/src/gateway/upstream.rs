//! The machine's own default routes, readable while Hole's tunnel is up.
//!
//! The kernel's lookup of a destination answers with Hole's own routes then, so it cannot name them.

use std::net::IpAddr;

use super::{GatewayError, RouteHop};
use crate::device::TunIdentity;

#[cfg(target_os = "macos")]
#[path = "upstream/macos.rs"]
pub(super) mod platform;
#[cfg(target_os = "windows")]
#[path = "upstream/windows.rs"]
pub(super) mod platform;

/// Each address family's default route, Hole's TUN left out. `None`: the family has none.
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

/// Whether a new connection to `dest` would leave through `tun` now. No route at all is `false`.
pub fn enters_tun(dest: IpAddr, tun: &TunIdentity) -> Result<bool, GatewayError> {
    platform::enters_tun(dest.to_canonical(), tun)
}

#[cfg(test)]
#[path = "upstream_tests.rs"]
mod upstream_tests;
