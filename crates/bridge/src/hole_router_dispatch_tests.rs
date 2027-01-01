//! What the cascade's decision actually *does* to a flow.
//!
//! `hole_router_tests.rs` drives the cascade's `HoleRouter::resolve_*` over a
//! table and asserts which output it chose. That is the decision. This
//! file asserts the consequence: which mechanism received the flow, and
//! which reason was recorded when none did — the two questions the
//! UDP-drop privacy invariant is actually about.
//!
//! Every test wires [`MockEndpoint`]s into the served slots, a [`FakePinger`]
//! into the pinger slot and a [`RecordingDropSink`] into the drop slot via
//! [`HoleRouter::with_endpoints`], then calls `route_udp`, `route_tcp` or
//! `route_icmp_query` **to completion**, a forwarded query's wait included. No real socket is opened, and
//! nothing here needs an engine, a TUN device or a packet.
//!
//! **Only wired slots are asserted on.** An unwired mock's sender dies
//! with `wire`, so its receiver reports `Disconnected` whatever the router
//! did — a negative that cannot fail. [`Wired`] therefore holds the
//! local-dns receiver only when that slot exists.
//!
//! **The ordering edge is the completed call.** Each `route_*` reports on
//! its slot before returning, so an awaited call orders every report
//! ahead of the reads below. That is what makes the negatives — "the
//! bypass received nothing" — evidence rather than a coin flip, and it is
//! why they use `try_recv` and fail instead of hanging.

use super::*;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::Semaphore;
use tun_engine::engine::FlowKey;
use tun_engine::{ClientSide, IcmpAnswer, IcmpQuery, IcmpRoute, QueryKind, Refusal, Router, TcpFlow, TcpMeta, UdpMeta};

use crate::drop_sink::recording::{Dropped, RecordingDropSink};
use crate::drop_sink::{FlowProto, LoggingDropSink};
use crate::endpoint::mock::{MockEndpoint, Served, BOTH_FAMILIES};
use crate::filter::rules::{LiveRules, RuleSet};
use hole_common::config::{FilterAction, FilterRule, MatchType};
use tracing_subscriber::filter::LevelFilter;
use tun_engine::gateway::BypassUpstream;

// Fixtures ============================================================================================================

fn v4(s: &str, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(s.parse::<Ipv4Addr>().unwrap()), port)
}

fn v6(s: &str, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(s.parse::<Ipv6Addr>().unwrap()), port)
}

fn rules(specs: &[(&str, MatchType, FilterAction)]) -> RuleSet {
    let user: Vec<FilterRule> = specs
        .iter()
        .map(|(address, matching, action)| FilterRule {
            address: (*address).to_string(),
            matching: *matching,
            action: *action,
        })
        .collect();
    let set = RuleSet::from_user_rules(&user);
    assert!(
        set.dropped.is_empty(),
        "fixture rules must all compile: {:?}",
        set.dropped
    );
    set
}

/// The router under test plus every wired double's receiver, so each test
/// reads all its slots rather than only the one it expects to fire.
struct Wired {
    router: HoleRouter,
    proxy: UnboundedReceiver<Served>,
    bypass: UnboundedReceiver<Served>,
    /// `Some` iff the router was given a local-dns slot.
    local_dns: Option<UnboundedReceiver<Served>>,
    pinger: UnboundedReceiver<IcmpQuery>,
    drops: UnboundedReceiver<Dropped>,
}

struct Slots {
    proxy_supports_udp: bool,
    proxy_plugin: Option<&'static str>,
    bypass_reach: BypassUpstream,
    with_local_dns: bool,
    /// The server the session is connected to.
    own_server: SocketAddr,
    /// What the pinger answers every query with; `None` fails the test on any query.
    pinger_answer: Option<Result<IcmpAnswer, io::ErrorKind>>,
}

impl Default for Slots {
    fn default() -> Self {
        Self {
            proxy_supports_udp: true,
            proxy_plugin: None,
            bypass_reach: BOTH_FAMILIES,
            with_local_dns: false,
            own_server: v4(OWN_SERVER, 8388),
            pinger_answer: None,
        }
    }
}

/// A [`Pinger`] that reports each query it is asked to forward and answers with the one answer the test stated.
struct FakePinger {
    answer: Option<Result<IcmpAnswer, io::ErrorKind>>,
    asked: UnboundedSender<IcmpQuery>,
}

#[async_trait]
impl Pinger for FakePinger {
    async fn forward(&self, query: &IcmpQuery) -> Result<IcmpAnswer, PingerError> {
        let _ = self.asked.send(query.clone());
        match self
            .answer
            .clone()
            .expect("the pinger was asked a query the test stated no answer for")
        {
            Ok(answer) => Ok(answer),
            Err(kind) => Err(PingerError::Io(kind.into())),
        }
    }
}

fn wire(slots: Slots, rules: RuleSet) -> Wired {
    wire_live(slots, LiveRules::new(rules))
}

fn wire_live(slots: Slots, rules: LiveRules) -> Wired {
    let (proxy, proxy_rx) = match slots.proxy_plugin {
        Some(plugin) => MockEndpoint::with_plugin("proxy", slots.proxy_supports_udp, BOTH_FAMILIES, plugin),
        None => MockEndpoint::new("proxy", slots.proxy_supports_udp, BOTH_FAMILIES),
    };
    let (bypass, bypass_rx) = MockEndpoint::new("bypass", true, slots.bypass_reach);
    let (drops, drops_rx) = RecordingDropSink::new();
    let (asked, pinger_rx) = mpsc::unbounded_channel();
    let pinger = FakePinger {
        answer: slots.pinger_answer,
        asked,
    };

    let (local_dns_slot, local_dns_rx) = if slots.with_local_dns {
        let (local_dns, rx) = MockEndpoint::new("local-dns", true, BOTH_FAMILIES);
        (Some(Box::new(local_dns) as Box<dyn Endpoint>), Some(rx))
    } else {
        (None, None)
    };
    let router = HoleRouter::with_endpoints(
        Box::new(proxy),
        Box::new(bypass),
        Box::new(pinger),
        Box::new(drops),
        local_dns_slot,
        slots.own_server,
        rules,
    );

    Wired {
        router,
        proxy: proxy_rx,
        bypass: bypass_rx,
        local_dns: local_dns_rx,
        pinger: pinger_rx,
        drops: drops_rx,
    }
}

impl Wired {
    /// Every wired served-slot channel, in a fixed order, for the "no slot
    /// was served" assertions.
    fn endpoint_slots(&mut self) -> Vec<(&'static str, &mut UnboundedReceiver<Served>)> {
        let mut slots = vec![("proxy", &mut self.proxy), ("bypass", &mut self.bypass)];
        if let Some(local_dns) = self.local_dns.as_mut() {
            slots.push(("local-dns", local_dns));
        }
        slots
    }

    fn assert_no_slot_served(&mut self) {
        for (name, rx) in self.endpoint_slots() {
            assert!(
                rx.try_recv().is_err(),
                "{name} slot served a flow the cascade resolved to a drop"
            );
        }
    }

    fn drained_drops(&mut self) -> Vec<Dropped> {
        std::iter::from_fn(|| self.drops.try_recv().ok()).collect()
    }

    fn asked_pinger(&mut self) -> Vec<IcmpQuery> {
        std::iter::from_fn(|| self.pinger.try_recv().ok()).collect()
    }
}

/// A `UdpFlow` and its 5-tuple metadata. The peer end is returned so it
/// outlives the call — dropping it would close the flow underneath the
/// router.
fn udp_flow(src: SocketAddr, dst: SocketAddr) -> (UdpMeta, tun_engine::UdpFlow, tun_engine::sim::UdpFlowPeer) {
    let (flow, peer) = tun_engine::sim::udp_flow(FlowKey { src, dst });
    (UdpMeta { src, dst }, flow, peer)
}

// Hole's own server ===================================================================================================

/// The server's address wherever a test states no other. No flow that must be proxied goes to it.
const OWN_SERVER: &str = "203.0.113.7";

/// A `TcpFlow` whose client has sent `payload` and closed its side. The driver's side is returned so it outlives the
/// call.
fn tcp_flow(payload: &[u8]) -> (TcpFlow, ClientSide) {
    let (flow, mut client) = TcpFlow::new(Arc::new(Semaphore::new(1)));
    if !payload.is_empty() {
        client.try_send(payload.to_vec()).unwrap();
    }
    client.finish_sending();
    (flow, client)
}

async fn route_tcp_and_udp(router: &HoleRouter, dst: SocketAddr) {
    let src = v4("10.255.0.2", 51000);
    let (flow, _client) = tcp_flow(b"");
    router.route_tcp(TcpMeta { src, dst }, flow).await.unwrap();
    let (meta, flow, _peer) = udp_flow(src, dst);
    router.route_udp(meta, flow).await.unwrap();
}

/// `(the server as the start resolved it, a flow's destination)`: each family, on the server's port and on another, and
/// each side IPv4-mapped; then the server on port 53, where `local_dns` would take the flow.
fn own_server_flows() -> [(SocketAddr, SocketAddr); 9] {
    [
        (v4("203.0.113.7", 8388), v4("203.0.113.7", 8388)),
        (v4("203.0.113.7", 8388), v4("203.0.113.7", 22)),
        (v6("2001:db8:5::7", 8388), v6("2001:db8:5::7", 8388)),
        (v6("2001:db8:5::7", 8388), v6("2001:db8:5::7", 22)),
        (v4("203.0.113.7", 8388), v6("::ffff:203.0.113.7", 8388)),
        (v6("::ffff:203.0.113.7", 8388), v4("203.0.113.7", 8388)),
        (v4("203.0.113.7", 53), v4("203.0.113.7", 53)),
        (v6("2001:db8:5::7", 53), v6("2001:db8:5::7", 53)),
        (v4("203.0.113.7", 53), v6("::ffff:203.0.113.7", 53)),
    ]
}

#[skuld::test]
async fn a_proxied_tcp_flow_to_the_own_server_reaches_no_endpoint() {
    for (own_server, dst) in own_server_flows() {
        let mut w = wire(
            Slots {
                own_server,
                with_local_dns: true,
                ..Slots::default()
            },
            RuleSet::default(),
        );
        let (flow, _client) = tcp_flow(b"");
        let meta = TcpMeta {
            src: v4("10.255.0.2", 51000),
            dst,
        };

        w.router.route_tcp(meta, flow).await.unwrap();

        w.assert_no_slot_served();
        assert_eq!(
            w.drained_drops(),
            vec![Dropped::OwnServer {
                rule_index: None,
                port: dst.port(),
                proto: FlowProto::Tcp,
            }],
            "server {own_server}, flow to {dst}"
        );
    }
}

#[skuld::test]
async fn a_proxied_udp_flow_to_the_own_server_reaches_no_endpoint() {
    for (own_server, dst) in own_server_flows() {
        let mut w = wire(
            Slots {
                own_server,
                proxy_supports_udp: true,
                with_local_dns: true,
                ..Slots::default()
            },
            RuleSet::default(),
        );
        let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

        w.router.route_udp(meta, flow).await.unwrap();

        w.assert_no_slot_served();
        assert_eq!(
            w.drained_drops(),
            vec![Dropped::OwnServer {
                rule_index: None,
                port: dst.port(),
                proto: FlowProto::Udp,
            }],
            "server {own_server}, flow to {dst}"
        );
    }
}

#[skuld::test]
async fn an_address_beside_the_own_server_is_proxied() {
    for (own_server, dst) in [
        (v4("203.0.113.7", 8388), v4("203.0.113.8", 8388)),
        (v6("2001:db8:5::7", 8388), v6("2001:db8:5::8", 8388)),
        (v4("203.0.113.7", 8388), v6("::ffff:203.0.113.8", 8388)),
    ] {
        let mut w = wire(
            Slots {
                own_server,
                ..Slots::default()
            },
            RuleSet::default(),
        );

        route_tcp_and_udp(&w.router, dst).await;

        assert_eq!(w.proxy.try_recv(), Ok(Served::Tcp(dst)));
        assert_eq!(w.proxy.try_recv(), Ok(Served::Udp(dst)));
        assert_eq!(w.drained_drops(), vec![]);
    }
}

#[skuld::test]
async fn a_bypass_rule_for_the_own_server_still_bypasses_it() {
    for dst in [v4(OWN_SERVER, 8388), v4(OWN_SERVER, 53)] {
        let mut w = wire(
            Slots {
                own_server: dst,
                with_local_dns: true,
                ..Slots::default()
            },
            rules(&[(OWN_SERVER, MatchType::Exactly, FilterAction::Bypass)]),
        );

        route_tcp_and_udp(&w.router, dst).await;

        assert_eq!(w.bypass.try_recv(), Ok(Served::Tcp(dst)), "server {dst}");
        assert_eq!(w.bypass.try_recv(), Ok(Served::Udp(dst)), "server {dst}");
        assert_eq!(w.drained_drops(), vec![], "server {dst}");
    }
}

#[skuld::test]
async fn a_block_rule_for_the_own_server_is_recorded_as_a_rule_block() {
    for dst in [v4(OWN_SERVER, 8388), v4(OWN_SERVER, 53)] {
        let mut w = wire(
            Slots {
                own_server: dst,
                with_local_dns: true,
                ..Slots::default()
            },
            rules(&[(OWN_SERVER, MatchType::Exactly, FilterAction::Block)]),
        );

        route_tcp_and_udp(&w.router, dst).await;

        assert_eq!(
            w.drained_drops(),
            vec![
                Dropped::RuleBlockTcp {
                    rule_index: Some(0),
                    dst,
                    domain: None,
                },
                Dropped::RuleBlockUdp {
                    rule_index: Some(0),
                    dst,
                },
            ],
            "server {dst}"
        );
        w.assert_no_slot_served();
    }
}

#[skuld::test]
async fn udp_53_to_an_own_server_on_another_port_is_served_by_the_local_dns_slot() {
    let dst = v4(OWN_SERVER, 53);
    let mut w = wire(
        Slots {
            own_server: v4(OWN_SERVER, 443),
            with_local_dns: true,
            ..Slots::default()
        },
        RuleSet::default(),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(w.local_dns.as_mut().unwrap().try_recv(), Ok(Served::Udp(dst)));
    assert_eq!(w.drained_drops(), vec![]);
}

/// The flow carries a sniffed name, the other way the server could be identified in the log.
#[skuld::test]
async fn the_own_server_record_holds_no_address() {
    let (log, _guard) = crate::test_support::log_capture::capture(LevelFilter::TRACE);
    let (proxy, _proxy_rx) = MockEndpoint::new("proxy", true, BOTH_FAMILIES);
    let (bypass, _bypass_rx) = MockEndpoint::new("bypass", true, BOTH_FAMILIES);
    let (asked, _pinger_rx) = mpsc::unbounded_channel();
    let router = HoleRouter::with_endpoints(
        Box::new(proxy),
        Box::new(bypass),
        Box::new(FakePinger { answer: None, asked }),
        Box::new(LoggingDropSink::new()),
        None,
        v4(OWN_SERVER, 8388),
        LiveRules::new(rules(&[("server.example", MatchType::Exactly, FilterAction::Proxy)])),
    );
    let (flow, _client) = tcp_flow(b"GET / HTTP/1.1\r\nHost: server.example\r\n\r\n");
    let meta = TcpMeta {
        src: v4("10.255.0.2", 51000),
        dst: v4(OWN_SERVER, 8388),
    };

    router.route_tcp(meta, flow).await.unwrap();

    let log = log.snapshot_string();
    let line = log
        .lines()
        .find(|l| l.contains("Hole's own server"))
        .unwrap_or_else(|| panic!("the drop is not logged:\n{log}"));
    assert!(line.contains("port=8388"), "{line}");
    assert!(!log.contains(OWN_SERVER), "{log}");
    assert!(!log.contains("server.example"), "{log}");
}

// Rules swapped under a session =======================================================================================

#[skuld::test]
async fn a_swap_of_the_rules_decides_the_next_flow() {
    let dst = v4("198.51.100.9", 443);
    let live = LiveRules::new(rules(&[("198.51.100.9", MatchType::Exactly, FilterAction::Bypass)]));
    let mut w = wire_live(Slots::default(), live.clone());

    route_tcp_and_udp(&w.router, dst).await;
    live.swap(rules(&[("198.51.100.9", MatchType::Exactly, FilterAction::Proxy)]));
    route_tcp_and_udp(&w.router, dst).await;

    for (name, served) in [("bypass", &mut w.bypass), ("proxy", &mut w.proxy)] {
        assert_eq!(served.try_recv(), Ok(Served::Tcp(dst)), "{name}");
        assert_eq!(served.try_recv(), Ok(Served::Udp(dst)), "{name}");
        assert!(served.try_recv().is_err(), "{name} served a flow of the other rules");
    }
}

// UDP-drop privacy invariant ==========================================================================================

#[skuld::test]
async fn udp_to_proxy_on_a_tcp_only_plugin_is_recorded_as_a_privacy_drop() {
    let dst = v4("8.8.8.8", 443);
    let mut w = wire(
        Slots {
            proxy_supports_udp: false,
            proxy_plugin: Some("v2ray-plugin"),
            ..Slots::default()
        },
        RuleSet::default(),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(
        w.drained_drops(),
        vec![Dropped::UdpProxyUnavailable {
            rule_index: None,
            dst,
            plugin: Some("v2ray-plugin".to_string()),
        }]
    );
}

#[skuld::test]
async fn a_drop_by_the_default_action_is_recorded_apart_from_one_by_rule_0() {
    let dst = v4("8.8.8.8", 443);
    for (rules, rule_index) in [
        (RuleSet::default(), None),
        (
            rules(&[("8.8.8.8/32", MatchType::Subnet, FilterAction::Proxy)]),
            Some(0),
        ),
    ] {
        let mut w = wire(
            Slots {
                proxy_supports_udp: false,
                ..Slots::default()
            },
            rules,
        );
        let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

        w.router.route_udp(meta, flow).await.unwrap();
        answered(w.router.route_icmp_query(echo(dst.ip())));

        assert_eq!(
            w.drained_drops(),
            vec![
                Dropped::UdpProxyUnavailable {
                    rule_index,
                    dst,
                    plugin: None,
                },
                Dropped::IcmpProxyUnavailable {
                    rule_index,
                    dst: dst.ip(),
                },
            ]
        );
    }
}

#[skuld::test]
async fn udp_to_proxy_on_a_tcp_only_plugin_never_reaches_the_bypass() {
    // The leak this invariant exists to prevent: the flow egressing in
    // clear text through the bypass mechanism. The positive control is
    // `udp_to_proxy_on_a_udp_capable_plugin_is_served_by_the_proxy` —
    // without it, these empty channels would also be consistent with a
    // router that serves nothing at all.
    let mut w = wire(
        Slots {
            proxy_supports_udp: false,
            proxy_plugin: Some("v2ray-plugin"),
            ..Slots::default()
        },
        RuleSet::default(),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), v4("8.8.8.8", 443));

    w.router.route_udp(meta, flow).await.unwrap();

    w.assert_no_slot_served();
}

#[skuld::test]
async fn udp_to_proxy_on_a_udp_capable_plugin_is_served_by_the_proxy() {
    let dst = v4("8.8.8.8", 443);
    let mut w = wire(
        Slots {
            proxy_supports_udp: true,
            proxy_plugin: Some("galoshes"),
            ..Slots::default()
        },
        RuleSet::default(),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(w.proxy.try_recv(), Ok(Served::Udp(dst)));
    assert!(w.bypass.try_recv().is_err(), "bypass served a proxied flow");
    assert_eq!(w.drained_drops(), vec![]);
}

// UDP/53 divert =======================================================================================================

#[skuld::test]
async fn udp_53_is_served_by_the_local_dns_slot() {
    // A TCP-only plugin, so the divert has to precede the privacy drop
    // rather than merely coincide with a path that would have worked.
    let dst = v4("8.8.8.8", 53);
    let mut w = wire(
        Slots {
            proxy_supports_udp: false,
            proxy_plugin: Some("v2ray-plugin"),
            with_local_dns: true,
            ..Slots::default()
        },
        RuleSet::default(),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(w.local_dns.as_mut().unwrap().try_recv(), Ok(Served::Udp(dst)));
    assert!(w.proxy.try_recv().is_err(), "proxy served a diverted DNS flow");
    assert_eq!(w.drained_drops(), vec![]);
}

#[skuld::test]
async fn udp_53_without_a_local_dns_slot_follows_the_cascade() {
    let dst = v4("8.8.8.8", 53);
    let mut w = wire(
        Slots {
            proxy_supports_udp: true,
            with_local_dns: false,
            ..Slots::default()
        },
        RuleSet::default(),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(w.proxy.try_recv(), Ok(Served::Udp(dst)));
    assert!(w.bypass.try_recv().is_err(), "bypass served a proxied DNS flow");
    assert_eq!(w.drained_drops(), vec![]);
}

// The other two drop reasons ==========================================================================================

#[skuld::test]
async fn a_rule_block_is_recorded_and_no_slot_is_served() {
    let dst = v4("1.2.3.4", 443);
    let mut w = wire(
        Slots {
            with_local_dns: true,
            ..Slots::default()
        },
        rules(&[("1.2.3.4/32", MatchType::Subnet, FilterAction::Block)]),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(
        w.drained_drops(),
        vec![Dropped::RuleBlockUdp {
            rule_index: Some(0),
            dst
        }]
    );
    w.assert_no_slot_served();
}

#[skuld::test]
async fn an_ipv6_bypass_without_upstream_ipv6_is_recorded_and_no_slot_is_served() {
    let dst = v6("2001:db8::1", 443);
    let mut w = wire(
        Slots {
            bypass_reach: BypassUpstream {
                ipv4_index: Some(1),
                ipv6_index: None,
            },
            with_local_dns: true,
            ..Slots::default()
        },
        rules(&[("2001:db8::/32", MatchType::Subnet, FilterAction::Bypass)]),
    );
    let (meta, flow, _peer) = udp_flow(v6("fd00::ff00:2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(
        w.drained_drops(),
        vec![Dropped::BypassUnreachable {
            rule_index: Some(0),
            dst,
            proto: FlowProto::Udp,
        }]
    );
    w.assert_no_slot_served();
}

#[skuld::test]
async fn an_ipv4_bypass_without_upstream_ipv4_is_recorded_and_no_slot_is_served() {
    let dst = v4("198.51.100.1", 443);
    let mut w = wire(
        Slots {
            bypass_reach: BypassUpstream {
                ipv4_index: None,
                ipv6_index: Some(2),
            },
            with_local_dns: true,
            ..Slots::default()
        },
        rules(&[("198.51.100.0/24", MatchType::Subnet, FilterAction::Bypass)]),
    );
    let (meta, flow, _peer) = udp_flow(v4("10.255.0.2", 51000), dst);

    w.router.route_udp(meta, flow).await.unwrap();

    assert_eq!(
        w.drained_drops(),
        vec![Dropped::BypassUnreachable {
            rule_index: Some(0),
            dst,
            proto: FlowProto::Udp,
        }]
    );
    w.assert_no_slot_served();
}

// TCP =================================================================================================================

#[skuld::test]
async fn a_tcp_rule_block_is_recorded_and_no_slot_is_served() {
    // A domain rule, so the sniffer path runs and the recovered name has
    // to survive all the way into the drop record.
    let dst = v4("93.184.216.34", 80);
    let src = v4("10.255.0.2", 51000);
    let mut w = wire(
        Slots {
            with_local_dns: true,
            ..Slots::default()
        },
        rules(&[("example.com", MatchType::Exactly, FilterAction::Block)]),
    );

    let (flow, mut client) = TcpFlow::new(Arc::new(Semaphore::new(1)));
    client
        .try_send(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec())
        .unwrap();
    // Closing the write half ends the peek at EOF rather than at its
    // deadline: the sniffer has everything the client will ever send.
    client.finish_sending();

    w.router.route_tcp(TcpMeta { src, dst }, flow).await.unwrap();

    assert_eq!(
        w.drained_drops(),
        vec![Dropped::RuleBlockTcp {
            rule_index: Some(0),
            dst,
            domain: Some("example.com".to_string()),
        }]
    );
    w.assert_no_slot_served();
}

// ICMP ================================================================================================================

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A query of `kind`, ICMP type `icmp_type`, from the host's TUN address to `dst`.
fn icmp_query(kind: QueryKind, icmp_type: u8, dst: IpAddr) -> IcmpQuery {
    let src = match dst {
        IpAddr::V4(_) => ip("10.255.0.1"),
        IpAddr::V6(_) => ip("fdf8:f6d5:536e::1"),
    };
    IcmpQuery {
        src,
        dst,
        ttl: 64,
        dont_fragment: false,
        kind,
        message: vec![icmp_type, 0, 0, 0, 0x12, 0x34, 0x00, 0x01],
    }
}

/// The answer a route gives at once; panics on a forwarded query.
fn answered(route: IcmpRoute) -> IcmpAnswer {
    match route {
        IcmpRoute::Answered(answer) => answer,
        IcmpRoute::Forwarded(_) => panic!("expected an answer given at once, got a forwarded query"),
    }
}

/// The answer a forwarded query's wait resolves to; panics on an answer given at once.
async fn forwarded(route: IcmpRoute) -> IcmpAnswer {
    match route {
        IcmpRoute::Forwarded(wait) => wait.await,
        IcmpRoute::Answered(answer) => panic!("expected a forwarded query, got {answer:?} at once"),
    }
}

fn echo(dst: IpAddr) -> IcmpQuery {
    let icmp_type = if dst.is_ipv6() { 128 } else { 8 };
    icmp_query(QueryKind::Echo, icmp_type, dst)
}

#[skuld::test]
async fn icmp_block_rule_is_refused_prohibited_and_recorded() {
    let dst = ip("1.2.3.4");
    let mut w = wire(
        Slots::default(),
        rules(&[("1.2.3.4/32", MatchType::Subnet, FilterAction::Block)]),
    );

    let answer = answered(w.router.route_icmp_query(echo(dst)));

    assert_eq!(answer, IcmpAnswer::Refused(Refusal::AdministrativelyProhibited));
    assert_eq!(
        w.drained_drops(),
        vec![Dropped::RuleBlockIcmp {
            rule_index: Some(0),
            dst
        }]
    );
    assert_eq!(w.asked_pinger(), vec![]);
    w.assert_no_slot_served();
}

#[skuld::test]
async fn icmp_proxied_is_refused_cannot_carry_and_never_reaches_the_pinger() {
    // A UDP-capable plugin, so the refusal is about ICMP itself rather than the plugin's capabilities. The default
    // rule set proxies everything.
    for dst in [ip("8.8.8.8"), ip("2001:4860:4860::8888")] {
        let mut w = wire(
            Slots {
                proxy_supports_udp: true,
                proxy_plugin: Some("galoshes"),
                ..Slots::default()
            },
            RuleSet::default(),
        );

        let answer = answered(w.router.route_icmp_query(echo(dst)));

        assert_eq!(answer, IcmpAnswer::Refused(Refusal::CannotCarry), "{dst}");
        assert_eq!(
            w.drained_drops(),
            vec![Dropped::IcmpProxyUnavailable { rule_index: None, dst }],
            "{dst}"
        );
        assert_eq!(
            w.asked_pinger(),
            vec![],
            "the pinger is the bypass: a proxied query to {dst} leaked to it"
        );
        w.assert_no_slot_served();
    }
}

#[skuld::test]
async fn icmp_bypass_reaches_the_pinger_and_returns_its_answer() {
    let dst = ip("1.2.3.4");
    let reply = IcmpAnswer::Reply {
        message: vec![0, 0, 0, 0, 0x12, 0x34, 0x00, 0x01],
    };
    let mut w = wire(
        Slots {
            pinger_answer: Some(Ok(reply.clone())),
            ..Slots::default()
        },
        rules(&[("1.2.3.0/24", MatchType::Subnet, FilterAction::Bypass)]),
    );
    let query = echo(dst);

    let answer = forwarded(w.router.route_icmp_query(query.clone())).await;

    assert_eq!(answer, reply);
    assert_eq!(w.asked_pinger(), vec![query]);
    assert_eq!(w.drained_drops(), vec![]);
    w.assert_no_slot_served();
}

#[skuld::test]
async fn a_bypassed_query_dropped_unpolled_never_reaches_the_pinger() {
    let mut w = wire(
        Slots {
            pinger_answer: Some(Ok(IcmpAnswer::Silence)),
            ..Slots::default()
        },
        rules(&[("1.2.3.0/24", MatchType::Subnet, FilterAction::Bypass)]),
    );

    let route = w.router.route_icmp_query(echo(ip("1.2.3.4")));
    assert!(matches!(route, IcmpRoute::Forwarded(_)));
    drop(route);

    assert_eq!(w.asked_pinger(), vec![]);
    assert_eq!(w.drained_drops(), vec![]);
}

#[skuld::test]
async fn icmp_bypass_v6_without_upstream_v6_is_refused_no_route() {
    let dst = ip("2001:db8::1");
    let mut w = wire(
        Slots {
            bypass_reach: BypassUpstream {
                ipv4_index: Some(1),
                ipv6_index: None,
            },
            ..Slots::default()
        },
        rules(&[("2001:db8::/32", MatchType::Subnet, FilterAction::Bypass)]),
    );

    let answer = answered(w.router.route_icmp_query(echo(dst)));

    assert_eq!(answer, IcmpAnswer::Refused(Refusal::NoRoute));
    assert_eq!(
        w.drained_drops(),
        vec![Dropped::IcmpBypassUnreachable {
            rule_index: Some(0),
            dst,
        }]
    );
    assert_eq!(w.asked_pinger(), vec![]);
    w.assert_no_slot_served();
}

#[skuld::test]
async fn icmp_bypass_v4_without_upstream_v4_is_refused_no_route() {
    let dst = ip("198.51.100.1");
    let mut w = wire(
        Slots {
            bypass_reach: BypassUpstream {
                ipv4_index: None,
                ipv6_index: Some(2),
            },
            ..Slots::default()
        },
        rules(&[("198.51.100.0/24", MatchType::Subnet, FilterAction::Bypass)]),
    );

    let answer = answered(w.router.route_icmp_query(echo(dst)));

    assert_eq!(answer, IcmpAnswer::Refused(Refusal::NoRoute));
    assert_eq!(
        w.drained_drops(),
        vec![Dropped::IcmpBypassUnreachable {
            rule_index: Some(0),
            dst,
        }]
    );
    assert_eq!(w.asked_pinger(), vec![]);
    w.assert_no_slot_served();
}

#[skuld::test]
async fn icmp_matches_ip_rules_not_domain_rules() {
    // A query carries no name, so the later domain rules, which would win if they matched, never do. Each would
    // match a TCP flow sniffed to the name.
    let dst = ip("93.184.216.34");
    let reply = IcmpAnswer::Reply {
        message: vec![0, 0, 0, 0, 0x12, 0x34, 0x00, 0x01],
    };
    let mut w = wire(
        Slots {
            pinger_answer: Some(Ok(reply.clone())),
            ..Slots::default()
        },
        rules(&[
            ("93.184.216.34/32", MatchType::Subnet, FilterAction::Bypass),
            ("example.com", MatchType::Exactly, FilterAction::Block),
            ("example.com", MatchType::WithSubdomains, FilterAction::Block),
            ("*", MatchType::Wildcard, FilterAction::Block),
        ]),
    );

    let answer = forwarded(w.router.route_icmp_query(echo(dst))).await;

    assert_eq!(answer, reply);
    assert_eq!(w.asked_pinger().len(), 1);
    assert_eq!(w.drained_drops(), vec![]);
}

#[skuld::test]
async fn every_query_kind_on_bypass_reaches_the_pinger() {
    // Each kind in each family that has it, with its request type (RFC 792, RFC 950, RFC 4443, RFC 4620, RFC 8335).
    let v4 = ip("1.2.3.4");
    let v6 = ip("2001:db8::1");
    let table = [
        (QueryKind::Echo, 8, v4),
        (QueryKind::Echo, 128, v6),
        (QueryKind::Timestamp, 13, v4),
        (QueryKind::InformationRequest, 15, v4),
        (QueryKind::AddressMask, 17, v4),
        (QueryKind::NodeInformation, 139, v6),
        (QueryKind::ExtendedEcho, 42, v4),
        (QueryKind::ExtendedEcho, 160, v6),
    ];
    for (kind, icmp_type, dst) in table {
        let reply = IcmpAnswer::Reply {
            message: vec![icmp_type + 1, 0, 0, 0, 0x12, 0x34, 0x00, 0x01],
        };
        let mut w = wire(
            Slots {
                pinger_answer: Some(Ok(reply.clone())),
                ..Slots::default()
            },
            rules(&[
                ("1.2.3.4/32", MatchType::Subnet, FilterAction::Bypass),
                ("2001:db8::/32", MatchType::Subnet, FilterAction::Bypass),
            ]),
        );
        let query = icmp_query(kind, icmp_type, dst);

        let answer = forwarded(w.router.route_icmp_query(query.clone())).await;

        assert_eq!(answer, reply, "{kind:?} to {dst}");
        assert_eq!(w.asked_pinger(), vec![query], "{kind:?} to {dst}");
        assert_eq!(w.drained_drops(), vec![], "{kind:?} to {dst}");
    }
}

#[skuld::test]
async fn a_pinger_failure_is_answered_with_silence_and_recorded() {
    let dst = ip("1.2.3.4");
    let mut w = wire(
        Slots {
            pinger_answer: Some(Err(io::ErrorKind::PermissionDenied)),
            ..Slots::default()
        },
        rules(&[("1.2.3.4/32", MatchType::Subnet, FilterAction::Bypass)]),
    );

    let answer = forwarded(w.router.route_icmp_query(echo(dst))).await;

    assert_eq!(answer, IcmpAnswer::Silence);
    assert_eq!(w.asked_pinger().len(), 1);
    assert_eq!(
        w.drained_drops(),
        vec![Dropped::BypassIcmpFailed {
            rule_index: Some(0),
            dst,
            error: format!("{:?}", PingerError::Io(io::ErrorKind::PermissionDenied.into())),
        }]
    );
}
