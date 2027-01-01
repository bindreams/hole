//! macOS: whether the kernel opens an IPv6 socket.

use std::io;

use tracing::warn;

pub(super) fn host_lacks_ipv6() -> bool {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    );
    host_lacks_ipv6_from(socket.map(drop))
}

/// `socket` is the answer to opening an IPv6 socket. Only a kernel without the address family means that there is no
/// IPv6: a process out of descriptors opens none either.
fn host_lacks_ipv6_from(socket: io::Result<()>) -> bool {
    match socket {
        Ok(()) => false,
        Err(e) if util::error::is_address_family_unsupported(&e) => true,
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "an IPv6 socket cannot be opened; IPv6 counts as on"
            );
            false
        }
    }
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
