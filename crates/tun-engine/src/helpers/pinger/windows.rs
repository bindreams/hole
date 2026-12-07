//! Windows: a raw socket receives nothing until it is bound to a local address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{SockAddr, Socket};

/// Binds `socket` to its family's unspecified address. It then receives, and the kernel picks each query's source for
/// its destination on the interface `IP_UNICAST_IF` names, so an address change on it needs no new socket.
pub(super) fn bind_local(socket: &Socket, v6: bool) -> io::Result<()> {
    let unspecified = if v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    socket.bind(&SockAddr::from(SocketAddr::new(unspecified, 0)))
}
