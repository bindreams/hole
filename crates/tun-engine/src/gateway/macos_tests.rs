use super::*;

/// macOS reads IPv6 as disabled only when the host cannot open an IPv6 socket.
#[skuld::test]
fn a_host_that_opens_ipv6_sockets_reads_enabled() {
    socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .expect("precondition: this host opens IPv6 sockets");
    assert_eq!(host_ipv6(), HostIpv6::Enabled);
}
