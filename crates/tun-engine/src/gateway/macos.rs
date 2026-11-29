//! macOS host facts for the upstream lookup.

use super::HostIpv6;

/// IPv6 is [`HostIpv6::Disabled`] only when the host cannot open an IPv6 socket. An interface list with no IPv6 address
/// is not that proof here: a network service's IPv6 is turned back on (`networksetup -setv6automatic`) without a
/// restart, during the session.
pub(super) fn host_ipv6() -> HostIpv6 {
    match socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) {
        Ok(_) => HostIpv6::Enabled,
        Err(_) => HostIpv6::Disabled,
    }
}

/// Whether an IPv6 destination is reachable through `interface_index` now. A socket that cannot be opened or scoped
/// to the interface (no IPv6 binding on it) reaches nothing.
///
/// `connect()` on a UDP socket sends nothing: it is a route lookup plus source-address selection.
pub(super) fn routes_ipv6(interface_index: u32) -> bool {
    let Ok(socket) = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) else {
        return false;
    };
    if crate::net::bind_to_interface_v6(&socket, interface_index).is_err() {
        return false;
    }
    let target = std::net::SocketAddrV6::new(super::IPV6_PROBE_DESTINATION, 443, 0, 0);
    socket
        .connect(&socket2::SockAddr::from(std::net::SocketAddr::V6(target)))
        .is_ok()
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
