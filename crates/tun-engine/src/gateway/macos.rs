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

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
