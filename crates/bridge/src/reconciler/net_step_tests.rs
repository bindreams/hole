use hole_common::protocol::TunnelMode::{self, Full, SocksOnly};
use tun_engine::gateway::Upstream;

use super::NetStep::{self, Start, StartAfresh, Wait};
use super::*;
use crate::test_support::upstream::{none, over_ipv4, over_ipv6};

fn both(ipv4: Upstream, ipv6: Upstream) -> Upstream {
    Upstream {
        ipv4: ipv4.ipv4,
        ipv6: ipv6.ipv6,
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
                net_step(last, live.as_ref()),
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
            (Some(over_ipv4(7)), Some(over_ipv4(7)), Wait, Start),
            (Some(dual.clone()), Some(dual.clone()), Wait, Start),
            // No network, and the server may have a route of its own.
            (Some(none()), Some(none()), Wait, Start),
            // A network that arrives, and one that replaces another.
            (Some(none()), Some(over_ipv4(7)), StartAfresh, StartAfresh),
            (Some(none()), Some(over_ipv6(7)), StartAfresh, StartAfresh),
            (Some(over_ipv4(7)), Some(dual.clone()), StartAfresh, StartAfresh),
            (Some(over_ipv4(7)), Some(over_ipv4(8)), StartAfresh, StartAfresh),
            (Some(over_ipv6(7)), Some(over_ipv6(8)), StartAfresh, StartAfresh),
            (Some(over_ipv4(7)), Some(over_ipv6(7)), StartAfresh, StartAfresh),
            // One that goes away.
            (Some(over_ipv4(7)), Some(none()), Wait, Start),
            (Some(dual.clone()), Some(over_ipv6(7)), Wait, Start),
            // A read that fails says nothing.
            (Some(over_ipv4(7)), None, Wait, Start),
            (Some(none()), None, Wait, Start),
            (None, Some(over_ipv4(7)), Wait, Start),
            (None, None, Wait, Start),
        ],
    );
}

#[skuld::test]
fn a_failed_proxy_only_connection_keeps_the_pace() {
    assert_rows(
        SocksOnly,
        [
            (None, None, Wait, Start),
            (Some(none()), Some(over_ipv4(7)), Wait, Start),
            (Some(over_ipv4(7)), Some(over_ipv4(8)), Wait, Start),
        ],
    );
}
