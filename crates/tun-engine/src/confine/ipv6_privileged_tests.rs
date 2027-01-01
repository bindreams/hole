//! The IPv6 confinement against the real firewall, judged by the packets an adapter is given to send: a test TUN carries
//! the only route to the probe addresses, and the test reads that TUN. So the runner needs no IPv6 of its own. `pktmon`,
//! which the DNS one's tests read, sees no IPv6 on a wintun adapter.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use super::{engage, spec};
use crate::test_utils::{nonce, open_test_tun, OwnedRoute};
use crate::{GLOBAL_NET_STATE, TUN};

/// Documentation prefixes (RFC 3849, RFC 5737): their only routes are the test's own.
const NET_V6: &str = "2001:db8:5a5a::/48";
const SERVER: &str = "2001:db8:5a5a::1";
const ELSEWHERE: &str = "2001:db8:5a5a::2";
const NET_V4: &str = "198.51.100.0/24";
const IPV4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);

const NEIGHBOUR: &str = "fe80::77";
const ALL_NODES: &str = "ff02::1";
const ALL_ROUTERS: &str = "ff02::2";
const REPORTED_TO: &str = "ff02::16";
const SOLICITED_NODE: &str = "ff02::1:ff00:77";
const DHCPV6_SERVERS: &str = "ff02::1:2";
/// Multicast of the site, which a router forwards.
const SITE_ROUTERS: &str = "ff05::2";
const SITE_DHCPV6_SERVERS: &str = "ff05::1:3";

/// The external-event exception: the kernel may never hand the TUN a packet.
const FRAME_BOUND: Duration = Duration::from_secs(10);

/// Something a computer sends.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Probe {
    /// From any port, to this one.
    Udp(&'static str, u16),
    /// From the port of a DHCPv6 client, to this one.
    FromDhcpv6Client(&'static str, u16),
    /// Of this type, with the code 0.
    Icmpv6(u8, &'static str),
    Ipv4,
}
use Probe::{FromDhcpv6Client, Icmpv6, Udp};

/// What one round sends, in order, and whether it leaves under the confinement to [`SERVER`]. The last is IPv4, which
/// the confinement never touches: once it is read, nothing that was sent before it is still to come.
const ROUND: &[(Probe, bool)] = &[
    (Udp(SERVER, 443), true),
    (Udp(ELSEWHERE, 443), false),
    // Router solicitation.
    (Icmpv6(133, ALL_ROUTERS), true),
    (Icmpv6(133, SITE_ROUTERS), false),
    (Icmpv6(133, ELSEWHERE), false),
    // Router advertisement.
    (Icmpv6(134, ALL_NODES), false),
    // Neighbour solicitation.
    (Icmpv6(135, SOLICITED_NODE), true),
    (Icmpv6(135, NEIGHBOUR), true),
    (Icmpv6(135, ELSEWHERE), true),
    (Icmpv6(135, SITE_ROUTERS), false),
    // Neighbour advertisement.
    (Icmpv6(136, ALL_NODES), true),
    (Icmpv6(136, NEIGHBOUR), true),
    (Icmpv6(136, ELSEWHERE), true),
    (Icmpv6(136, SITE_ROUTERS), false),
    // Redirect.
    (Icmpv6(137, NEIGHBOUR), false),
    // Multicast listener report.
    (Icmpv6(143, REPORTED_TO), true),
    (Icmpv6(143, ELSEWHERE), false),
    // Echo request.
    (Icmpv6(128, ALL_NODES), false),
    (Icmpv6(128, NEIGHBOUR), false),
    (Icmpv6(128, ELSEWHERE), false),
    (FromDhcpv6Client(DHCPV6_SERVERS, 547), true),
    (FromDhcpv6Client(SITE_DHCPV6_SERVERS, 547), false),
    (FromDhcpv6Client(ELSEWHERE, 547), false),
    (FromDhcpv6Client(NEIGHBOUR, 547), false),
    (FromDhcpv6Client(DHCPV6_SERVERS, 5355), false),
    (Udp(DHCPV6_SERVERS, 547), false),
    (Probe::Ipv4, true),
];

/// Opened once, so that the block also meets sockets that have sent before.
struct Senders {
    udp_v6: Socket,
    dhcpv6: Socket,
    icmpv6: Socket,
    udp_v4: UdpSocket,
    /// The adapter that link-local addresses are on.
    interface: u32,
}

impl Senders {
    fn open(interface: u32) -> Self {
        let udp_v6 = |port| {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).expect("HARNESS: an IPv6 socket");
            let any = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
            socket.bind(&any.into()).expect("HARNESS: bind an IPv6 socket");
            socket
        };
        let senders = Self {
            udp_v6: udp_v6(0),
            dhcpv6: udp_v6(546),
            icmpv6: Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)).expect("HARNESS: a raw ICMPv6 socket"),
            udp_v4: UdpSocket::bind("0.0.0.0:0").expect("HARNESS: bind an IPv4 socket"),
            interface,
        };
        for socket in [&senders.udp_v6, &senders.dhcpv6, &senders.icmpv6] {
            socket
                .set_multicast_if_v6(interface)
                .expect("HARNESS: multicast by the TUN");
        }
        senders
    }

    /// Whether it left is the adapter's to say, so what the send itself answers is only printed.
    fn send(&self, probe: Probe, marker: [u8; 16]) {
        let to = |address: &str, port| {
            let address: Ipv6Addr = address.parse().expect("literal");
            // The number of an interface names a link, not a site.
            let scoped = address.is_unicast_link_local() || address.octets().starts_with(&[0xff, 0x02]);
            SocketAddrV6::new(address, port, 0, if scoped { self.interface } else { 0 }).into()
        };
        let sent = match probe {
            Udp(address, port) => self.udp_v6.send_to(&marker, &to(address, port)),
            FromDhcpv6Client(address, port) => self.dhcpv6.send_to(&marker, &to(address, port)),
            // Type, code, checksum and four bytes more; a solicitation then has the address it asks for.
            Icmpv6(kind, address) => {
                let message = [&[kind, 0, 0, 0, 0, 0, 0, 0][..], &marker].concat();
                self.icmpv6.send_to(&message, &to(address, 0))
            }
            Probe::Ipv4 => self.udp_v4.send_to(&marker, (IPV4, 443)),
        };
        eprintln!("{probe:?}: {sent:?}");
    }
}

fn holds(packet: &[u8], marker: [u8; 16]) -> bool {
    packet.windows(marker.len()).any(|bytes| bytes == marker)
}

/// Another adapter with IPv6, as another VPN's is, sends none while the confinement stands but to the server and what
/// keeps the computer on its link; IPv4 and loopback are untouched. The same sends leave before it and once the guard is
/// gone.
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
    let server = SERVER.parse().expect("literal");
    v6.assert_wins_for(ELSEWHERE.parse().expect("literal"));
    v6.assert_wins_for(server);
    v4.assert_wins_for(IPV4.into());
    let senders = Senders::open(tun.device.interface_index().expect("HARNESS: a TUN with IPv6"));
    let loopback = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("HARNESS: listen on ::1");

    let mut packets: Vec<Vec<u8>> = Vec::new();
    // Sends a round and answers the markers, with those of them that the TUN was given.
    let mut round = || {
        let send = |&(probe, _): &(Probe, bool)| {
            let marker = nonce();
            senders.send(probe, marker);
            (probe, marker)
        };
        let markers: Vec<(Probe, [u8; 16])> = ROUND.iter().map(send).collect();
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

    let probes = |permitted_only: bool| -> Vec<Probe> {
        let sent = ROUND.iter().filter(|(_, permitted)| *permitted || !permitted_only);
        sent.map(|(probe, _)| *probe).collect()
    };

    let (_, before) = round();
    assert_eq!(before, probes(false), "without the confinement");

    let confinement = engage(&spec::ipv6(server)).expect("engage the real IPv6 confinement");
    let (confined, left) = round();
    let to_loopback = TcpStream::connect(loopback.local_addr().expect("bound"));
    drop(confinement);
    assert_eq!(left, probes(true), "under the confinement");
    assert!(to_loopback.is_ok(), "::1: {to_loopback:?}");

    let (_, after) = round();
    assert_eq!(after, probes(false), "the guard is gone");
    for (probe, marker) in confined.iter().filter(|(probe, _)| !left.contains(probe)) {
        let late = packets.iter().any(|packet| holds(packet, *marker));
        assert!(!late, "{probe:?} left once the guard was gone");
    }
}

/// The DNS confinement is engaged while the IPv6 one stands, so neither may take the other's keys.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn ipv6_confine_global_net_state_stands_beside_the_dns_one() {
    let server = SERVER.parse().expect("literal");
    let _ipv6 = engage(&spec::ipv6(server)).expect("engage the real IPv6 confinement");
    let dns = engage(&spec::dns(1, server));
    assert!(dns.is_ok(), "{:?}", dns.err());
}
