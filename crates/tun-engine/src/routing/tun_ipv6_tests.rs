use super::*;

#[skuld::test]
fn the_block_stops_ipv6_but_to_loopback_and_to_the_server() {
    for (server, address, stopped) in [
        ("192.0.2.1", "2001:db8::2", true),
        ("2001:db8::1", "2001:db8::2", true),
        ("2001:db8::1", "2001:db8::1", false),
        ("2001:db8::1", "::1", false),
        ("2001:db8::1", "192.0.2.2", false),
        // Windows sends to an IPv4-mapped address by IPv4.
        ("192.0.2.1", "::ffff:192.0.2.1", false),
        ("2001:db8::1", "::ffff:192.0.2.2", false),
    ] {
        let block = BlockedIpv6 {
            server: server.parse().unwrap(),
        };
        assert_eq!(
            block.stops(address.parse().unwrap()),
            stopped,
            "{address} beside {server}"
        );
    }
}
