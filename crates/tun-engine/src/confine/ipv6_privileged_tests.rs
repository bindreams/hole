//! The IPv6 confinement against the real firewall, judged by the packets an adapter is given to send: a test TUN carries
//! the only route to the probe addresses, and the test reads that TUN. So the runner needs no IPv6 of its own. `pktmon`,
//! which the DNS one's tests read, sees no IPv6 on a wintun adapter.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use super::{engage, spec};
use crate::test_utils::{nonce, open_test_tun, OwnedRoute};
use crate::{GLOBAL_NET_STATE, TUN};

/// Documentation prefixes (RFC 3849, RFC 5737): their only routes are the test's own.
const NET_V6: &str = "2001:db8:5a5a::/48";
const SERVER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x5a5a, 0, 0, 0, 0, 1);
const ELSEWHERE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x5a5a, 0, 0, 0, 0, 2);
const NET_V4: &str = "198.51.100.0/24";
const IPV4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);

/// ICMPv6 types.
const NEIGHBOUR_SOLICITATION: u8 = 135;
const ECHO_REQUEST: u8 = 128;

/// The external-event exception: the kernel may never hand the TUN a packet.
const FRAME_BOUND: Duration = Duration::from_secs(10);

/// What one round sends, in order. The last is IPv4, which the confinement never touches: once it is read, nothing that
/// was sent before it is still to come.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Probe {
    UdpToServer,
    UdpElsewhere,
    SolicitationElsewhere,
    EchoElsewhere,
    Ipv4,
}

const ROUND: [Probe; 5] = [
    Probe::UdpToServer,
    Probe::UdpElsewhere,
    Probe::SolicitationElsewhere,
    Probe::EchoElsewhere,
    Probe::Ipv4,
];

/// Opened once, so that the block also meets sockets that have sent before.
struct Senders {
    udp_v6: UdpSocket,
    icmpv6: Socket,
    udp_v4: UdpSocket,
}

impl Senders {
    fn open() -> Self {
        Self {
            udp_v6: UdpSocket::bind("[::]:0").expect("HARNESS: bind an IPv6 socket"),
            icmpv6: Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)).expect("HARNESS: a raw ICMPv6 socket"),
            udp_v4: UdpSocket::bind("0.0.0.0:0").expect("HARNESS: bind an IPv4 socket"),
        }
    }

    /// Whether it left is the adapter's to say, so what the send itself answers is only printed.
    fn send(&self, probe: Probe, marker: [u8; 16]) {
        // Type, code, checksum and four bytes more; a solicitation then has the address it asks for.
        let icmpv6 = |kind: u8| {
            let message = [&[kind, 0, 0, 0, 0, 0, 0, 0][..], &marker].concat();
            self.icmpv6.send_to(&message, &SocketAddr::from((ELSEWHERE, 0)).into())
        };
        let sent = match probe {
            Probe::UdpToServer => self.udp_v6.send_to(&marker, (SERVER, 443)),
            Probe::UdpElsewhere => self.udp_v6.send_to(&marker, (ELSEWHERE, 443)),
            Probe::SolicitationElsewhere => icmpv6(NEIGHBOUR_SOLICITATION),
            Probe::EchoElsewhere => icmpv6(ECHO_REQUEST),
            Probe::Ipv4 => self.udp_v4.send_to(&marker, (IPV4, 443)),
        };
        eprintln!("{probe:?}: {sent:?}");
    }
}

fn holds(packet: &[u8], marker: [u8; 16]) -> bool {
    packet.windows(marker.len()).any(|bytes| bytes == marker)
}

/// Another adapter with IPv6, as another VPN's is, sends none while the confinement stands but to the server and to find
/// a neighbour; IPv4 and loopback are untouched. The same sends leave before it and once the guard is gone.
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
    let senders = Senders::open();
    let loopback = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("HARNESS: listen on ::1");

    let mut packets: Vec<Vec<u8>> = Vec::new();
    // Sends a round and answers the markers, with those of them that the TUN was given.
    let mut round = || {
        let markers = ROUND.map(|probe| {
            let marker = nonce();
            senders.send(probe, marker);
            (probe, marker)
        });
        let (_, last) = markers[markers.len() - 1];
        let read = async {
            while !packets.last().is_some_and(|packet| holds(packet, last)) {
                let mut packet = vec![0; 2048];
                let length = tun.device.tun.recv(&mut packet).await.expect("HARNESS: read the TUN");
                packet.truncate(length);
                packets.push(packet);
            }
        };
        // The timer needs the runtime when it is made, not only when it is awaited.
        rt.block_on(async { tokio::time::timeout(FRAME_BOUND, read).await })
            .expect("the TUN was given no IPv4 packet");
        let left: Vec<Probe> = markers
            .iter()
            .filter(|(_, marker)| packets.iter().any(|packet| holds(packet, *marker)))
            .map(|(probe, _)| *probe)
            .collect();
        (markers, left)
    };

    let (_, before) = round();
    assert_eq!(before, ROUND, "without the confinement");

    let confinement = engage(&spec::ipv6(SERVER.into())).expect("engage the real IPv6 confinement");
    let (confined, left) = round();
    let to_loopback = TcpStream::connect(loopback.local_addr().expect("bound"));
    drop(confinement);
    assert_eq!(
        left,
        [Probe::UdpToServer, Probe::SolicitationElsewhere, Probe::Ipv4],
        "under the confinement"
    );
    assert!(to_loopback.is_ok(), "::1: {to_loopback:?}");

    let (_, after) = round();
    assert_eq!(after, ROUND, "the guard is gone");
    for (probe, marker) in confined.iter().filter(|(probe, _)| !left.contains(probe)) {
        let late = packets.iter().any(|packet| holds(packet, *marker));
        assert!(!late, "{probe:?} left once the guard was gone");
    }
}

/// The DNS confinement is engaged while the IPv6 one stands, so neither may take the other's keys.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn ipv6_confine_global_net_state_stands_beside_the_dns_one() {
    let server = SERVER.into();
    let _ipv6 = engage(&spec::ipv6(server)).expect("engage the real IPv6 confinement");
    let dns = engage(&spec::dns(1, server));
    assert!(dns.is_ok(), "{:?}", dns.err());
}
