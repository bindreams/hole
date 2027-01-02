use hole_common::protocol::TunnelMode::{self, Full, SocksOnly};
use tun_engine::gateway::Upstream;

use super::NetStep::{self, AwaitNetwork, AwaitPace, Rest, Restart, RestartAfresh, Start, StartAfresh, Unread};
use super::RestartCause::Network as ByNetwork;
use super::ServerFamily::{Ipv4, Ipv6};
use super::*;
use crate::test_support::upstream::{none, over_ipv4, over_ipv6};

fn both(ipv4: Upstream, ipv6: Upstream) -> Upstream {
    Upstream {
        ipv4: ipv4.ipv4,
        ipv6: ipv6.ipv6,
    }
}

fn found(default_routes: Option<Upstream>, server_enters_tun: bool) -> Network {
    Network {
        default_routes,
        server_enters_tun,
    }
}

/// One row: what the last read found, what this one finds, and the step before and after the wait is over.
type Row = (Option<Upstream>, Option<Upstream>, NetStep, NetStep);

fn assert_rows(mode: TunnelMode, rows: impl IntoIterator<Item = Row>) {
    for (seen, live, early, late) in rows {
        for (due, expected) in [(false, early), (true, late)] {
            let last = FailedTry {
                mode,
                seen: seen.as_ref(),
                due,
            };
            assert_eq!(
                net_step(Standing::Failed(last), &found(live.clone(), false)),
                expected,
                "{mode:?}, due: {due}, {seen:?} -> {live:?}"
            );
        }
    }
}

#[skuld::test]
fn a_failed_full_tunnel_waits_for_the_pace_or_another_network() {
    let dual = both(over_ipv4(7), over_ipv6(7));
    assert_rows(
        Full,
        [
            // The same network.
            (Some(over_ipv4(7)), Some(over_ipv4(7)), AwaitPace, Start),
            (Some(dual.clone()), Some(dual.clone()), AwaitPace, Start),
            // No network, and the server may have a route of its own.
            (Some(none()), Some(none()), AwaitPace, Start),
            // A network that arrives, and one that replaces another.
            (Some(none()), Some(over_ipv4(7)), StartAfresh, StartAfresh),
            (Some(none()), Some(over_ipv6(7)), StartAfresh, StartAfresh),
            (Some(over_ipv4(7)), Some(dual.clone()), StartAfresh, StartAfresh),
            (Some(over_ipv4(7)), Some(over_ipv4(8)), StartAfresh, StartAfresh),
            (Some(over_ipv6(7)), Some(over_ipv6(8)), StartAfresh, StartAfresh),
            (Some(over_ipv4(7)), Some(over_ipv6(7)), StartAfresh, StartAfresh),
            // One that goes away.
            (Some(over_ipv4(7)), Some(none()), AwaitPace, Start),
            (Some(dual.clone()), Some(over_ipv6(7)), AwaitPace, Start),
            // A read that fails says nothing.
            (Some(over_ipv4(7)), None, AwaitPace, Start),
            (Some(none()), None, AwaitPace, Start),
            (None, Some(over_ipv4(7)), AwaitPace, Start),
            (None, None, AwaitPace, Start),
        ],
    );
}

#[skuld::test]
fn a_failed_proxy_only_connection_keeps_the_pace() {
    assert_rows(
        SocksOnly,
        [
            (None, None, AwaitPace, Start),
            (Some(none()), Some(over_ipv4(7)), AwaitPace, Start),
            (Some(over_ipv4(7)), Some(over_ipv4(8)), AwaitPace, Start),
        ],
    );
}

/// One row of a tunnel: the default routes that it was built over, those of the last look, those of this one, whether the
/// server's own route is gone, and the step before and after the wait is over.
type TunnelRow = (
    Option<Upstream>,
    Option<Upstream>,
    Option<Upstream>,
    bool,
    NetStep,
    NetStep,
);

fn assert_tunnel_rows(server: ServerFamily, rows: impl IntoIterator<Item = TunnelRow>) {
    for (built_on, seen, live, server_enters_tun, early, late) in rows {
        for (due, expected) in [(false, early), (true, late)] {
            let tunnel = RunningTunnel {
                server,
                built_on: built_on.as_ref(),
                seen: seen.as_ref(),
                due,
            };
            assert_eq!(
                net_step(Standing::Tunnel(tunnel), &found(live.clone(), server_enters_tun)),
                expected,
                "{server:?}, due: {due}, built on {built_on:?}, {seen:?} -> {live:?}, enters: {server_enters_tun}"
            );
        }
    }
}

#[skuld::test]
fn a_tunnel_rests_over_the_network_it_was_built_on() {
    let v4 = || Some(over_ipv4(7));
    let dual = || Some(both(over_ipv4(7), over_ipv6(7)));
    assert_tunnel_rows(
        Ipv4,
        [
            (v4(), v4(), v4(), false, Rest, Rest),
            (dual(), dual(), dual(), false, Rest, Rest),
            // IPv6 comes late, or goes.
            (v4(), v4(), dual(), false, Rest, Rest),
            (dual(), dual(), v4(), false, Rest, Rest),
            // It was away, and the server's route survived.
            (v4(), Some(none()), v4(), false, Rest, Rest),
            // It was another one, and is back before anything was made over that.
            (v4(), Some(over_ipv4(8)), v4(), false, Rest, Rest),
            // Nobody knows what it was built over.
            (None, None, v4(), false, Rest, Rest),
            (None, Some(over_ipv4(8)), v4(), false, Rest, Rest),
        ],
    );
}

#[skuld::test]
fn a_tunnel_is_made_anew_over_another_network() {
    let v4 = || Some(over_ipv4(7));
    let other = || Some(over_ipv4(8));
    let afresh = RestartAfresh(ByNetwork);
    let paced = Restart(ByNetwork);
    assert_tunnel_rows(
        Ipv4,
        [
            (v4(), v4(), other(), false, afresh, afresh),
            (v4(), v4(), other(), true, afresh, afresh),
            (v4(), Some(none()), other(), true, afresh, afresh),
            (v4(), Some(none()), v4(), true, afresh, afresh),
            // The look before found the same: that restart was not allowed yet, or did not help.
            (v4(), other(), other(), false, AwaitPace, paced),
            (v4(), other(), other(), true, AwaitPace, paced),
            // The server's own route alone is gone.
            (v4(), v4(), v4(), true, AwaitPace, paced),
            (None, None, v4(), true, AwaitPace, paced),
            (v4(), None, other(), false, AwaitPace, paced),
            // Only the family that does not lead to the server moved: Bypass flows leave by it.
            (
                Some(both(over_ipv4(7), over_ipv6(7))),
                Some(both(over_ipv4(7), over_ipv6(7))),
                Some(both(over_ipv4(7), over_ipv6(8))),
                false,
                afresh,
                afresh,
            ),
        ],
    );
}

#[skuld::test]
fn a_tunnel_is_not_torn_down_without_a_default_route_for_its_server() {
    let v4 = || Some(over_ipv4(7));
    let v6 = || Some(over_ipv6(7));
    for server_enters_tun in [false, true] {
        assert_tunnel_rows(
            Ipv4,
            [
                (v4(), v4(), Some(none()), server_enters_tun, AwaitNetwork, AwaitNetwork),
                (
                    v4(),
                    Some(none()),
                    Some(none()),
                    server_enters_tun,
                    AwaitNetwork,
                    AwaitNetwork,
                ),
                (
                    v4(),
                    v4(),
                    Some(over_ipv6(8)),
                    server_enters_tun,
                    AwaitNetwork,
                    AwaitNetwork,
                ),
                // A read that fails says nothing.
                (v4(), v4(), None, server_enters_tun, Unread, Unread),
                (None, None, None, server_enters_tun, Unread, Unread),
            ],
        );
        assert_tunnel_rows(
            Ipv6,
            [(
                v6(),
                v6(),
                Some(over_ipv4(8)),
                server_enters_tun,
                AwaitNetwork,
                AwaitNetwork,
            )],
        );
    }
    let afresh = RestartAfresh(ByNetwork);
    assert_tunnel_rows(Ipv6, [(v6(), v6(), Some(over_ipv6(8)), false, afresh, afresh)]);
}

#[skuld::test]
fn a_session_without_a_tunnel_rests() {
    for live in [None, Some(none()), Some(over_ipv4(8))] {
        assert_eq!(net_step(Standing::ProxyOnly, &found(live, true)), Rest);
    }
}

#[skuld::test]
fn a_mapped_ipv4_server_is_reached_by_ipv4() {
    for (server, expected) in [("192.0.2.1", Ipv4), ("::ffff:192.0.2.1", Ipv4), ("2001:db8::1", Ipv6)] {
        assert_eq!(ServerFamily::of(server.parse().unwrap()), expected, "{server}");
    }
}
