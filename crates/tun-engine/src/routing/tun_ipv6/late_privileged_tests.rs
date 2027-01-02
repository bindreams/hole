//! IPv6 that Hole's adapter gets after its open ended without it. The adapter has no IPv6 address then, so the tunnel
//! cannot carry it.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` group matches `routing_global_net_state_`.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::Duration;

use crate::device::identity_privileged_tests::{hold_without_ipv6, switch_family};
use crate::device::{Assigned, Device};
use crate::gateway::{get_default_gateway_info, ServerRoute};
use crate::net::metric::Family;
use crate::routing::{RoutedFamilies, RoutesInstalled, Routing, SystemRouting};
use crate::test_utils::{nonce, open_device, OwnedRoute};
use crate::{GLOBAL_NET_STATE, TUN};

const NAME: &str = "routing-test-late";

/// TEST-NET-1 (RFC 5737).
const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// Documentation prefixes (RFC 3849, RFC 5737): their only own routes are the test's.
const NET_V6: &str = "2001:db8:5a5b::/48";
const NET_V4: &str = "198.51.100.0/24";

/// The external-event exception: the kernel may never hand the TUN a packet.
const FRAME_BOUND: Duration = Duration::from_secs(10);

/// Whether the computer sends an IPv6 packet, for which the TUN has the route. The packet that is sent after it is an
/// IPv4 one, which always leaves: once that is read, the other is not still to come.
async fn ipv6_leaves(device: &mut Device) -> bool {
    let send = |from: &str, to: &str| {
        let marker = nonce();
        // Windows answers success also for what the firewall drops.
        let sent = UdpSocket::bind(from).and_then(|socket| socket.send_to(&marker, to));
        eprintln!("to {to}: {sent:?}");
        marker
    };
    let ipv6 = send("[::]:0", "[2001:db8:5a5b::1]:443");
    let ipv4 = send("0.0.0.0:0", "198.51.100.77:443");
    let read = async {
        let mut has_left = false;
        loop {
            let mut packet = vec![0; 2048];
            let length = device.tun.recv(&mut packet).await.expect("HARNESS: read the TUN");
            let holds = |marker: [u8; 16]| packet[..length].windows(16).any(|bytes| bytes == marker);
            has_left |= holds(ipv6);
            if holds(ipv4) {
                return has_left;
            }
        }
    };
    tokio::time::timeout(FRAME_BOUND, read)
        .await
        .expect("HARNESS: the TUN was given no IPv4 packet")
}

/// Installs the routes over an adapter without IPv6, which gets it before that or after.
fn ipv6_comes_late(is_before_the_routes: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime");
    crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
    let _held = hold_without_ipv6(NAME);
    let entered = runtime.enter();
    let mut device = open_device(|c| {
        c.tun_name = NAME.into();
        c.mtu = 1400;
        c.ipv4 = Some("10.255.236.1/24".parse().expect("literal"));
        c.ipv6 = Some("fda6:578a:3bac::1/64".parse().expect("literal"));
    })
    .expect("HARNESS: open Hole's adapter");
    drop(entered);
    assert_eq!(device.ipv6_assigned(), Some(Assigned::Ipv6StackAbsent), "HARNESS");
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let gateway = get_default_gateway_info().expect("HARNESS: the default gateway");
    let identity = device.identity().clone();
    let comes = || switch_family(&identity, Family::V6, true);

    if is_before_the_routes {
        comes();
    }
    let routes = SystemRouting::new(state_dir.path().to_path_buf(), None, None)
        .install(
            &device.identity_while_open(),
            SERVER,
            &ServerRoute::NeedsBypass(gateway),
        )
        .map_err(|failure| failure.error)
        .expect("the install");
    if !is_before_the_routes {
        comes();
    }
    let _routes = [NET_V6, NET_V4].map(|net| OwnedRoute::add(net, NAME, None));
    let leaves = runtime.block_on(ipv6_leaves(&mut device));

    assert_eq!(routes.splits.routed_families(), RoutedFamilies { v4: true, v6: false });
    assert!(!leaves, "IPv6 left while the routes were in");
    drop(routes);
    assert!(
        runtime.block_on(ipv6_leaves(&mut device)),
        "HARNESS/CONTROL: none leaves without the block either"
    );
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_ipv6_that_comes_before_the_routes_meets_the_block() {
    ipv6_comes_late(true);
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_ipv6_that_comes_after_the_routes_meets_the_block() {
    ipv6_comes_late(false);
}
