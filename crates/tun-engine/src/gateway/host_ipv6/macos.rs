//! macOS: whether the kernel opens an IPv6 socket.

use std::io;

use tracing::warn;

use super::HostIpv6;
use crate::error::Ipv6Setting;

pub(super) fn host_ipv6() -> HostIpv6 {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    );
    host_ipv6_from(socket.map(drop))
}

/// Always: a kernel without IPv6 gives it to no adapter, whichever are there.
pub(super) fn has_network_adapter() -> bool {
    true
}

/// `socket` is the answer to opening an IPv6 socket. Only a kernel without the address family means that IPv6 is off: a
/// process out of descriptors opens none either.
fn host_ipv6_from(socket: io::Result<()>) -> HostIpv6 {
    match socket {
        Ok(()) => HostIpv6::Enabled,
        Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => HostIpv6::Off {
            setting: Ipv6Setting::NoSetting,
        },
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "an IPv6 socket cannot be opened; IPv6 counts as on"
            );
            HostIpv6::Enabled
        }
    }
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
