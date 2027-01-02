//! What leaves under each filter set that blocks all but a few things, against the real firewall: a session's IPv6
//! confinement and the kill switch's standing cover. Judged by the packets an adapter is given to send: a test TUN
//! carries the only route to the probe addresses, and the test reads that TUN. So the runner needs no IPv6 of its own.
//! `pktmon`, which the DNS confinement's tests read, sees no IPv6 on a wintun adapter.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::runtime::Runtime;

use crate::confine::{self, spec};
use crate::device::TunIdentity;
use crate::routing::failclosed::{engage_lockdown, CoverLock};
use crate::test_utils::{nonce, open_test_tun, EscapeGuard, OwnedRoute, RecordSpec, TestTun};
use crate::{GLOBAL_NET_STATE, TUN};

/// Documentation prefixes (RFC 3849, RFC 5737): their only routes are the test's own.
const NET_V6: &str = "2001:db8:5a5a::/48";
const SERVER: &str = "2001:db8:5a5a::1";
const ELSEWHERE: &str = "2001:db8:5a5a::2";
const NET_V4: &str = "198.51.100.0/24";
const SERVER_V4: &str = "198.51.100.77";
const ELSEWHERE_V4: &str = "198.51.100.78";

/// The test TUN's own, and the address that reaches all of its network.
const TUN_V4: Ipv4Addr = Ipv4Addr::new(10, 255, 235, 1);
const TUN_BROADCAST: &str = "10.255.235.255";
const BROADCAST: &str = "255.255.255.255";
const MDNS_V4: &str = "224.0.0.251";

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
    /// From the port of a DHCPv4 client, to this one.
    FromDhcpv4Client(&'static str, u16),
    /// From the port of a DHCPv6 client, to this one.
    FromDhcpv6Client(&'static str, u16),
    /// Of this type, with the code 0.
    Icmpv6(u8, &'static str),
}
use Probe::{FromDhcpv4Client, FromDhcpv6Client, Icmpv6, Udp};

/// What one round sends, in order, and whether it leaves under the confinement to [`SERVER`], then under the cover to
/// [`SERVER_V4`]. Neither stops the last: once it is read, nothing that was sent before it is still to come.
const ROUND: &[(Probe, bool, bool)] = &[
    (Udp(SERVER, 443), true, false),
    (Udp(ELSEWHERE, 443), false, false),
    // Router solicitation.
    (Icmpv6(133, ALL_ROUTERS), true, true),
    (Icmpv6(133, SITE_ROUTERS), false, false),
    (Icmpv6(133, ELSEWHERE), false, false),
    // Router advertisement.
    (Icmpv6(134, ALL_NODES), false, false),
    // Neighbour solicitation.
    (Icmpv6(135, SOLICITED_NODE), true, true),
    (Icmpv6(135, NEIGHBOUR), true, true),
    (Icmpv6(135, ELSEWHERE), true, true),
    (Icmpv6(135, SITE_ROUTERS), false, false),
    // Neighbour advertisement.
    (Icmpv6(136, ALL_NODES), true, true),
    (Icmpv6(136, NEIGHBOUR), true, true),
    (Icmpv6(136, ELSEWHERE), true, true),
    (Icmpv6(136, SITE_ROUTERS), false, false),
    // Redirect.
    (Icmpv6(137, NEIGHBOUR), false, false),
    // Multicast listener report.
    (Icmpv6(143, REPORTED_TO), true, true),
    (Icmpv6(143, ELSEWHERE), false, false),
    // Echo request.
    (Icmpv6(128, ALL_NODES), false, false),
    (Icmpv6(128, NEIGHBOUR), false, false),
    (Icmpv6(128, ELSEWHERE), false, false),
    (FromDhcpv6Client(DHCPV6_SERVERS, 547), true, true),
    (FromDhcpv6Client(SITE_DHCPV6_SERVERS, 547), false, false),
    (FromDhcpv6Client(ELSEWHERE, 547), false, false),
    (FromDhcpv6Client(NEIGHBOUR, 547), false, false),
    (FromDhcpv6Client(DHCPV6_SERVERS, 5355), false, false),
    (Udp(DHCPV6_SERVERS, 547), false, false),
    // The confinement leaves IPv4 alone.
    (Udp(ELSEWHERE_V4, 443), true, false),
    (Udp(BROADCAST, 67), true, false),
    (FromDhcpv4Client(BROADCAST, 67), true, true),
    (FromDhcpv4Client(BROADCAST, 137), true, false),
    (FromDhcpv4Client(TUN_BROADCAST, 67), true, false),
    (FromDhcpv4Client(MDNS_V4, 67), true, false),
    (FromDhcpv4Client(ELSEWHERE_V4, 67), true, false),
    (Udp(SERVER_V4, 443), true, true),
];

/// Opened once, so that the block also meets sockets that have sent before.
struct Senders {
    udp_v6: Socket,
    dhcpv6: Socket,
    icmpv6: Socket,
    udp_v4: Socket,
    dhcpv4: Socket,
    /// The adapter that link-local addresses are on.
    interface: u32,
}

impl Senders {
    fn open(interface: u32) -> Self {
        let udp = |address: IpAddr, port| {
            let address = SocketAddr::new(address, port);
            let socket =
                Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP)).expect("HARNESS: a socket");
            // Windows' own DHCP client has the port 68.
            socket.set_reuse_address(true).expect("HARNESS: share the port");
            socket
                .bind(&address.into())
                .unwrap_or_else(|e| panic!("HARNESS: bind {address}: {e}"));
            socket
        };
        let senders = Self {
            udp_v6: udp(Ipv6Addr::UNSPECIFIED.into(), 0),
            dhcpv6: udp(Ipv6Addr::UNSPECIFIED.into(), 546),
            icmpv6: Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)).expect("HARNESS: a raw ICMPv6 socket"),
            udp_v4: udp(TUN_V4.into(), 0),
            dhcpv4: udp(TUN_V4.into(), 68),
            interface,
        };
        for socket in [&senders.udp_v6, &senders.dhcpv6, &senders.icmpv6] {
            socket
                .set_multicast_if_v6(interface)
                .expect("HARNESS: multicast by the TUN");
        }
        for socket in [&senders.udp_v4, &senders.dhcpv4] {
            socket.set_broadcast(true).expect("HARNESS: allow broadcast");
            socket
                .set_multicast_if_v4(&TUN_V4)
                .expect("HARNESS: multicast by the TUN");
        }
        senders
    }

    /// Whether it left is the adapter's to say, so what the send itself answers is only printed.
    fn send(&self, probe: Probe, marker: [u8; 16]) {
        let to = |address: &str, port| -> SockAddr {
            match address.parse().expect("literal") {
                IpAddr::V4(address) => SocketAddr::new(address.into(), port).into(),
                IpAddr::V6(address) => {
                    // The number of an interface names a link, not a site.
                    let scoped = address.is_unicast_link_local() || address.octets().starts_with(&[0xff, 0x02]);
                    SocketAddrV6::new(address, port, 0, if scoped { self.interface } else { 0 }).into()
                }
            }
        };
        let sent = match probe {
            Udp(address, port) => {
                let socket = if address.contains(':') {
                    &self.udp_v6
                } else {
                    &self.udp_v4
                };
                socket.send_to(&marker, &to(address, port))
            }
            FromDhcpv4Client(address, port) => self.dhcpv4.send_to(&marker, &to(address, port)),
            FromDhcpv6Client(address, port) => self.dhcpv6.send_to(&marker, &to(address, port)),
            // Type, code, checksum and four bytes more; a solicitation then has the address it asks for.
            Icmpv6(kind, address) => {
                let message = [&[kind, 0, 0, 0, 0, 0, 0, 0][..], &marker].concat();
                self.icmpv6.send_to(&message, &to(address, 0))
            }
        };
        eprintln!("{probe:?}: {sent:?}");
    }
}

fn holds(packet: &[u8], marker: [u8; 16]) -> bool {
    packet.windows(marker.len()).any(|bytes| bytes == marker)
}

/// What a round sent, each with its marker, and which of it the TUN was given.
struct Round {
    markers: Vec<(Probe, [u8; 16])>,
    left: Vec<Probe>,
}

/// Another adapter, as another VPN's or the computer's own is, and everything it was given to send.
struct Adapter {
    senders: Senders,
    packets: Vec<Vec<u8>>,
    _routes: [OwnedRoute; 2],
    tun: TestTun,
    rt: Runtime,
}

impl Adapter {
    fn open() -> Self {
        let rt = Runtime::new().expect("HARNESS: tokio runtime");
        let tun = {
            let _entered = rt.enter();
            open_test_tun()
        };
        let alias = tun.device.identity().alias().to_owned();
        let routes = [NET_V6, NET_V4].map(|net| OwnedRoute::add(net, &alias, None));
        for (route, addresses) in routes.iter().zip([[SERVER, ELSEWHERE], [SERVER_V4, ELSEWHERE_V4]]) {
            for address in addresses {
                route.assert_wins_for(address.parse().expect("literal"));
            }
        }
        Self {
            senders: Senders::open(tun.device.interface_index().expect("HARNESS: a TUN with IPv6")),
            packets: Vec::new(),
            _routes: routes,
            tun,
            rt,
        }
    }

    fn round(&mut self) -> Round {
        let markers: Vec<(Probe, [u8; 16])> = ROUND
            .iter()
            .map(|&(probe, ..)| {
                let marker = nonce();
                self.senders.send(probe, marker);
                (probe, marker)
            })
            .collect();
        let (_, last) = markers[markers.len() - 1];
        let (tun, packets) = (&self.tun.device.tun, &mut self.packets);
        let read = async {
            while !packets.last().is_some_and(|packet| holds(packet, last)) {
                let mut packet = vec![0; 2048];
                let length = tun.recv(&mut packet).await.expect("HARNESS: read the TUN");
                packet.truncate(length);
                packets.push(packet);
            }
        };
        // The timer needs the runtime when it is made, not only when it is awaited.
        self.rt
            .block_on(async { tokio::time::timeout(FRAME_BOUND, read).await })
            .expect("the TUN was not given the round's last packet");
        let left = markers
            .iter()
            .filter(|(_, marker)| self.was_given(*marker))
            .map(|(probe, _)| *probe)
            .collect();
        Round { markers, left }
    }

    fn was_given(&self, marker: [u8; 16]) -> bool {
        self.packets.iter().any(|packet| holds(packet, marker))
    }

    /// The block is gone: everything leaves again, and nothing of what it stopped in `blocked` leaves late.
    fn assert_all_leaves_after(&mut self, blocked: &Round) {
        assert_eq!(self.round().left, probes(|_| true), "once the block is gone");
        for (probe, marker) in &blocked.markers {
            if !blocked.left.contains(probe) {
                assert!(!self.was_given(*marker), "{probe:?} left once the block was gone");
            }
        }
    }
}

/// The probes of a round for whose row `leaves` holds.
fn probes(leaves: impl Fn(&(Probe, bool, bool)) -> bool) -> Vec<Probe> {
    ROUND
        .iter()
        .filter(|row| leaves(row))
        .map(|(probe, ..)| *probe)
        .collect()
}

/// The test TUN's own IPv6 address (`open_test_tun`).
const TUN_V6: Ipv6Addr = Ipv6Addr::new(0xfd3c, 0x9e1a, 0x52b4, 0, 0, 0, 0, 1);

/// Groups of the computer itself and of the link that no message of the link goes to.
const LOOPBACK_GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 90, 90);
const LOOPBACK_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x5a5a);
const LOOPBACK_BROADCAST: Ipv4Addr = Ipv4Addr::new(127, 255, 255, 255);
/// The number Windows gives its loopback interface.
const LOOPBACK_INTERFACE: u32 = 1;

/// How one program of this computer reaches another.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Local {
    /// Over loopback, to this multicast or broadcast address.
    Group(IpAddr),
    /// At this address of an adapter, by TCP and by UDP there and back.
    Adapter(IpAddr),
}

const ALL_LOCAL: [Local; 6] = [
    Local::Group(IpAddr::V4(LOOPBACK_GROUP_V4)),
    Local::Group(IpAddr::V4(Ipv4Addr::BROADCAST)),
    Local::Group(IpAddr::V4(LOOPBACK_BROADCAST)),
    Local::Group(IpAddr::V6(LOOPBACK_GROUP_V6)),
    Local::Adapter(IpAddr::V4(TUN_V4)),
    Local::Adapter(IpAddr::V6(TUN_V6)),
];

impl Local {
    fn works(self) -> bool {
        match self {
            Self::Group(group) => group_heard_over_loopback(group),
            Self::Adapter(address) => {
                let listener = TcpListener::bind((address, 0)).expect("HARNESS: listen on the adapter's address");
                let tcp = TcpStream::connect(listener.local_addr().expect("bound"));
                let udp = there_and_back(address);
                eprintln!("{address}: TCP {tcp:?}, UDP {udp:?}");
                tcp.is_ok() && udp.is_ok()
            }
        }
    }
}

/// Those of [`ALL_LOCAL`] that work now.
fn local_that_works() -> Vec<Local> {
    ALL_LOCAL.into_iter().filter(|local| local.works()).collect()
}

fn group_heard_over_loopback(group: IpAddr) -> bool {
    let loopback: IpAddr = match group {
        IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
    };
    let receiver = UdpSocket::bind((loopback, 0)).expect("HARNESS: a receiver on loopback");
    let sender = UdpSocket::bind((loopback, 0)).expect("HARNESS: a sender on loopback");
    let sender = Socket::from(sender);
    match group {
        IpAddr::V4(Ipv4Addr::BROADCAST | LOOPBACK_BROADCAST) => sender.set_broadcast(true),
        IpAddr::V4(group) => receiver
            .join_multicast_v4(&group, &Ipv4Addr::LOCALHOST)
            .and_then(|()| sender.set_multicast_if_v4(&Ipv4Addr::LOCALHOST)),
        IpAddr::V6(group) => receiver
            .join_multicast_v6(&group, LOOPBACK_INTERFACE)
            .and_then(|()| sender.set_multicast_if_v6(LOOPBACK_INTERFACE)),
    }
    .expect("HARNESS: groups over loopback");
    let port = receiver.local_addr().expect("bound").port();
    let marker = nonce();
    let sent = sender.send_to(&marker, &SocketAddr::new(group, port).into());
    let received = receive(&receiver, marker);
    eprintln!("{group} over {loopback}: sent {sent:?}, received {received:?}");
    received.is_ok()
}

/// A datagram to `address` from a socket bound to none, and an answer to where it came from.
fn there_and_back(address: IpAddr) -> std::io::Result<()> {
    let any: IpAddr = match address {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let server = UdpSocket::bind((address, 0)).expect("HARNESS: a receiver on the adapter's address");
    let client = UdpSocket::bind((any, 0)).expect("HARNESS: a socket");
    let (there, back) = (nonce(), nonce());
    client.send_to(&there, server.local_addr().expect("bound"))?;
    let from = receive(&server, there)?;
    server.send_to(&back, from)?;
    receive(&client, back).map(drop)
}

/// Waits for `marker` and answers where it came from.
fn receive(socket: &UdpSocket, marker: [u8; 16]) -> std::io::Result<SocketAddr> {
    socket
        .set_read_timeout(Some(FRAME_BOUND))
        .expect("HARNESS: bound the read");
    let mut packet = [0; 64];
    let (length, from) = socket.recv_from(&mut packet)?;
    assert_eq!(packet[..length], marker, "HARNESS: another program's packet");
    Ok(from)
}

/// The DNS confinement is engaged while the IPv6 one stands, so neither may take the other's keys.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn ipv6_confine_global_net_state_stands_beside_the_dns_one() {
    let server = SERVER.parse().expect("literal");
    let _ipv6 = confine::engage(&spec::ipv6(server)).expect("engage the real IPv6 confinement");
    let dns = confine::engage(&spec::dns(1, server));
    assert!(dns.is_ok(), "{:?}", dns.err());
}

/// Programs of this computer reach each other by multicast and broadcast over loopback, and at the address of an
/// adapter, under either set as without it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn lockdown_link_global_net_state_leaves_programs_of_this_computer_to_each_other() {
    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-local-recovery.txt",
        what: "lockdown_link_global_net_state",
    });
    let rt = Runtime::new().expect("HARNESS: tokio runtime");
    let _entered = rt.enter();
    let _tun = open_test_tun();
    assert_eq!(local_that_works(), ALL_LOCAL, "HARNESS: with no block");

    let confinement =
        confine::engage(&spec::ipv6(SERVER.parse().expect("literal"))).expect("engage the real IPv6 confinement");
    let confined = local_that_works();
    drop(confinement);

    let lock = CoverLock::acquire(guard.state_dir());
    let cover = engage_lockdown(
        &lock,
        SERVER_V4.parse().expect("literal"),
        &TunIdentity::synthetic(1, "hole-tun"),
        None,
        None,
    )
    .expect("engage the real WFP lockdown cover");
    let covered = local_that_works();
    drop(cover);

    assert_eq!(confined, ALL_LOCAL, "under the confinement");
    assert_eq!(covered, ALL_LOCAL, "under the cover");
}

/// Another adapter with IPv6, as another VPN's is, sends none while the confinement stands but to the server and what
/// keeps the computer on its link; IPv4 and loopback are untouched.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn ipv6_confine_global_net_state_lets_only_the_server_and_loopback_out() {
    let mut adapter = Adapter::open();
    let loopback = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("HARNESS: listen on ::1");
    assert_eq!(adapter.round().left, probes(|_| true), "without the confinement");

    let confinement =
        confine::engage(&spec::ipv6(SERVER.parse().expect("literal"))).expect("engage the real IPv6 confinement");
    let confined = adapter.round();
    let to_loopback = TcpStream::connect(loopback.local_addr().expect("bound"));
    drop(confinement);

    assert_eq!(
        confined.left,
        probes(|(_, confined, _)| *confined),
        "under the confinement"
    );
    assert!(to_loopback.is_ok(), "::1: {to_loopback:?}");
    adapter.assert_all_leaves_after(&confined);
}

/// Under the kill switch alone, with no session, the computer's own adapter sends what gets it its address, its router
/// and its neighbours, and what goes to the server. Nothing else leaves, also not from the same port after one of these.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn lockdown_link_global_net_state_lets_the_computer_keep_its_place_on_the_link() {
    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-link-recovery.txt",
        what: "lockdown_link_global_net_state",
    });
    let mut adapter = Adapter::open();
    assert_eq!(adapter.round().left, probes(|_| true), "without the cover");

    let lock = CoverLock::acquire(guard.state_dir());
    let cover = engage_lockdown(
        &lock,
        SERVER_V4.parse().expect("literal"),
        &TunIdentity::synthetic(1, "hole-tun"),
        None,
        None,
    )
    .expect("engage the real WFP lockdown cover");
    let covered = adapter.round();
    drop(cover);
    drop(lock);

    assert_eq!(covered.left, probes(|(.., covered)| *covered), "under the cover");
    adapter.assert_all_leaves_after(&covered);
}
