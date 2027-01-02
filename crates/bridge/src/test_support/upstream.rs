//! Default routes of a machine, as a test states them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tun_engine::gateway::{RouteHop, Upstream};

pub(crate) fn none() -> Upstream {
    Upstream { ipv4: None, ipv6: None }
}

/// An IPv4 default route by interface `index`.
pub(crate) fn over_ipv4(index: u32) -> Upstream {
    Upstream {
        ipv4: Some(hop(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), index)),
        ipv6: None,
    }
}

/// An IPv6 default route by interface `index`.
pub(crate) fn over_ipv6(index: u32) -> Upstream {
    Upstream {
        ipv4: None,
        ipv6: Some(hop(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), index)),
    }
}

fn hop(next_hop: IpAddr, index: u32) -> RouteHop {
    RouteHop {
        next_hop,
        interface_index: index,
        #[cfg(target_os = "windows")]
        interface_luid: u64::from(index) << 24,
        interface_alias: format!("MockNetwork{index}"),
    }
}
