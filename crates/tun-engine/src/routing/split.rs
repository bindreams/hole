//! The prefixes the full tunnel routes through the TUN, each more specific than the default route it overrides.
//!
//! Windows installs [`HALVES`], which cover every address: `IP_UNICAST_IF` selects among the routes that name an
//! interface, and Windows has no lookup keyed on the unspecified address. macOS installs [`SUB_RANGES`], which leave
//! out `0.0.0.0/8` and `::/16`: a socket bound to an interface finds its default route through XNU's scoped lookup,
//! which falls back (`rt_lookup_common`, `node_lookup_default`) to a longest-prefix match on the unspecified address,
//! and a split that contains that address wins the match on the TUN, leaving the socket no route. Neither block carries
//! routable traffic: `0.0.0.0/8` is "this network", and `::/16` is reserved and holds `::`, `::1` and the IPv4-mapped
//! addresses.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// A network with no host bits set. Serialized as its CIDR text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "IpNet", try_from = "IpNet")]
pub struct SplitPrefix(IpNet);

/// A network refused as a [`SplitPrefix`] because its address has bits past the prefix length.
#[derive(Debug, thiserror::Error)]
#[error("network has host bits set")]
pub struct HostBitsSet {
    pub net: IpNet,
}

impl SplitPrefix {
    /// `addr/len`. Panics when `len` exceeds 32 or `addr` has host bits set, so a bad constant fails the build.
    pub const fn v4(addr: Ipv4Addr, len: u8) -> Self {
        let net = Ipv4Net::new_assert(addr, len);
        let host_mask = match u32::MAX.checked_shr(len as u32) {
            Some(mask) => mask,
            None => 0,
        };
        assert!(addr.to_bits() & host_mask == 0, "network has host bits set");
        Self(IpNet::V4(net))
    }

    /// `addr/len`. Panics when `len` exceeds 128 or `addr` has host bits set, so a bad constant fails the build.
    pub const fn v6(addr: Ipv6Addr, len: u8) -> Self {
        let net = Ipv6Net::new_assert(addr, len);
        let host_mask = match u128::MAX.checked_shr(len as u32) {
            Some(mask) => mask,
            None => 0,
        };
        assert!(addr.to_bits() & host_mask == 0, "network has host bits set");
        Self(IpNet::V6(net))
    }

    pub fn net(self) -> IpNet {
        self.0
    }

    pub fn is_ipv6(self) -> bool {
        matches!(self.0, IpNet::V6(_))
    }

    /// Whether a failed add of this prefix aborts the install. An IPv6 split is fatal only when the TUN has IPv6
    /// bound: without it the add can fail (`DisabledComponents`, or an EDR policy that unbinds IPv6 from new
    /// adapters).
    pub fn install_is_fatal(self, tun_ipv6_available: bool) -> bool {
        match self.0 {
            IpNet::V4(_) => true,
            IpNet::V6(_) => tun_ipv6_available,
        }
    }
}

impl TryFrom<IpNet> for SplitPrefix {
    type Error = HostBitsSet;

    fn try_from(net: IpNet) -> Result<Self, HostBitsSet> {
        if net.addr() != net.network() {
            return Err(HostBitsSet { net });
        }
        Ok(Self(net))
    }
}

impl From<SplitPrefix> for IpNet {
    fn from(prefix: SplitPrefix) -> IpNet {
        prefix.0
    }
}

impl fmt::Display for SplitPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

const fn v4(a: u8, len: u8) -> SplitPrefix {
    SplitPrefix::v4(Ipv4Addr::new(a, 0, 0, 0), len)
}

const fn v6(a: u16, len: u8) -> SplitPrefix {
    SplitPrefix::v6(Ipv6Addr::new(a, 0, 0, 0, 0, 0, 0, 0), len)
}

/// The two halves of each family.
pub const HALVES: [SplitPrefix; 4] = [v4(0, 1), v4(128, 1), v6(0, 1), v6(0x8000, 1)];

/// Every address but `0.0.0.0/8` and `::/16`, IPv4 first, each family in address order.
pub const SUB_RANGES: [SplitPrefix; 24] = [
    v4(1, 8),
    v4(2, 7),
    v4(4, 6),
    v4(8, 5),
    v4(16, 4),
    v4(32, 3),
    v4(64, 2),
    v4(128, 1),
    v6(0x1, 16),
    v6(0x2, 15),
    v6(0x4, 14),
    v6(0x8, 13),
    v6(0x10, 12),
    v6(0x20, 11),
    v6(0x40, 10),
    v6(0x80, 9),
    v6(0x100, 8),
    v6(0x200, 7),
    v6(0x400, 6),
    v6(0x800, 5),
    v6(0x1000, 4),
    v6(0x2000, 3),
    v6(0x4000, 2),
    v6(0x8000, 1),
];

#[cfg(test)]
#[path = "split_tests.rs"]
pub(super) mod split_tests;
