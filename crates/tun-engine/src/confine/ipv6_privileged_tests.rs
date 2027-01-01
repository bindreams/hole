//! The IPv6 confinement against the real firewall, judged as the DNS one's tests judge theirs (see
//! [`super::privileged_tests`]): by what a capture saw leave, on a TUN that carries the only route, so the runner needs
//! no IPv6 of its own.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};

use super::{engage, spec};
use crate::test_utils::{capture_contains_nonce, capture_window, nonce, open_test_tun, send_marker, OwnedRoute};
use crate::{GLOBAL_NET_STATE, TUN};

/// Documentation prefixes (RFC 3849, RFC 5737): their only routes are the test's own.
const NET_V6: &str = "2001:db8:5a5a::/48";
const SERVER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x5a5a, 0, 0, 0, 0, 1);
const ELSEWHERE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x5a5a, 0, 0, 0, 0, 2);
const NET_V4: &str = "198.51.100.0/24";
const IPV4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);

/// Another adapter with IPv6, as another VPN's is, sends none while the confinement stands; the server, IPv4 and
/// loopback are reached. Once the guard is gone the adapter sends again.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn ipv6_confine_global_net_state_lets_only_the_server_and_loopback_out() {
    let rt = tokio::runtime::Runtime::new().expect("HARNESS: tokio runtime");
    let tun = {
        let _entered = rt.enter();
        open_test_tun()
    };
    let alias = tun.device.identity().alias().to_owned();
    let (v6, v4) = (
        OwnedRoute::add(NET_V6, &alias, None),
        OwnedRoute::add(NET_V4, &alias, None),
    );
    v6.assert_wins_for(ELSEWHERE.into());
    v6.assert_wins_for(SERVER.into());
    v4.assert_wins_for(IPV4.into());
    let bind = |address: &str| {
        rt.block_on(tokio::net::UdpSocket::bind(address))
            .expect("HARNESS: bind the probe socket")
    };
    let (from_v6, from_v4) = (bind("[::]:0"), bind("0.0.0.0:0"));
    let loopback = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("HARNESS: listen on ::1");
    let dir = tempfile::tempdir().expect("HARNESS: tempdir for the captures");
    // The captures run over the whole of each window, so the later markers vouch for the absence of an earlier one.
    let send = |socket: &tokio::net::UdpSocket, to: SocketAddr| {
        let marker = nonce();
        let _ = send_marker(&rt, socket, to, marker);
        marker
    };

    let confinement = engage(&spec::ipv6(SERVER.into())).expect("engage the real IPv6 confinement");
    let mut markers = Vec::new();
    let mut to_loopback = None;
    let confined = capture_window(dir.path(), "UDP", "confined", || {
        markers = vec![
            send(&from_v6, (SERVER, 443).into()),
            send(&from_v6, (ELSEWHERE, 443).into()),
            send(&from_v4, (IPV4, 443).into()),
            send(&from_v6, (SERVER, 443).into()),
        ];
        to_loopback = Some(TcpStream::connect(loopback.local_addr().expect("bound")));
    });
    drop(confinement);
    let mut after = [0; 16];
    let released = capture_window(dir.path(), "UDP", "released", || {
        after = send(&from_v6, (ELSEWHERE, 443).into());
    });

    let left: Vec<bool> = markers
        .iter()
        .map(|marker| capture_contains_nonce(&confined, *marker))
        .collect();
    assert_eq!(
        left,
        [true, false, true, true],
        "which of server, elsewhere, IPv4, server left"
    );
    let to_loopback = to_loopback.expect("the window ran");
    assert!(to_loopback.is_ok(), "::1: {to_loopback:?}");
    assert!(capture_contains_nonce(&released, after), "the guard is gone");
}

/// The DNS confinement is engaged while the IPv6 one stands, so neither may take the other's keys.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn ipv6_confine_global_net_state_stands_beside_the_dns_one() {
    let server = SERVER.into();
    let _ipv6 = engage(&spec::ipv6(server)).expect("engage the real IPv6 confinement");
    let dns = engage(&spec::dns(1, server));
    assert!(dns.is_ok(), "{:?}", dns.err());
}
