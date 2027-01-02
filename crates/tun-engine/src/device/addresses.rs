//! The addresses of Hole's TUN: per family, the host's own with its network, and the gateway on that network.

use std::net::{Ipv4Addr, Ipv6Addr};

/// TUN interface subnet (hardcoded, not configurable via IPC).
pub const TUN_SUBNET: &str = "10.255.0.1/24";

/// TUN interface IPv6 subnet (hardcoded, not configurable via IPC). Held both
/// by the OS interface and by smoltcp's address list — without the OS half, a
/// host with no global IPv6 has no source address for the IPv6 split routes.
///
/// The 40-bit global ID is pseudo-randomly generated per RFC 4193 §3.2.2
/// rather than the hand-typed `fd00::`, which WireGuard examples, Docker,
/// Proxmox and NAS defaults all hand out: this prefix becomes a real on-link
/// route on `hole-tun`, and a collision would let the tunnel swallow a user's
/// own ULA network.
pub const TUN_SUBNET6: &str = "fdf8:f6d5:536e::1/64";

/// The TUN's gateway: an address on its IPv4 network that the host does not hold. Hole's ICMP refusals come from it.
///
/// On Windows it is also the next hop of the IPv4 splits. Only Hole routes a split prefix through it, so the row of
/// another program's split differs from Hole's, even on an adapter that was given the LUID of Hole's old one.
pub const TUN_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);

/// [`TUN_GATEWAY`] for IPv6.
pub const TUN_GATEWAY6: Ipv6Addr = Ipv6Addr::new(0xfdf8, 0xf6d5, 0x536e, 0, 0, 0, 0, 2);

#[cfg(test)]
#[path = "addresses_tests.rs"]
mod addresses_tests;
