use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use tun_engine::routing::failclosed::{CoverKind, CoverLock};

use super::*;
use crate::proxy::{TrafficCounters, TrafficTotals};

impl Connection {
    pub(crate) fn last_error(&self) -> Option<String> {
        self.0.borrow().last_error.clone()
    }

    /// Shifts the session's start back by `by`. No-op if no session runs.
    pub(crate) fn shift_started_at(&self, by: Duration) {
        self.0.send_modify(|facts| {
            if let Some(s) = &mut facts.session {
                let shifted = s.started_at.checked_sub(by);
                s.started_at = shifted.expect("rewound past the Instant epoch");
            }
        });
    }

    /// [`TrafficMeter::shift_window`] of the running session, if any.
    pub(crate) fn shift_traffic_window(&self, by: Duration) {
        if let Some(s) = &self.0.borrow().session {
            s.traffic.shift_window(by);
        }
    }
}

/// A quiet time that nothing ends.
pub(crate) fn lasting_quiet() -> Quiet {
    let quiet = Connection::default().quiet().now_or_never();
    quiet.expect("nothing is under way")
}

struct Carried;

impl TrafficCounters for Carried {
    fn totals(&self) -> TrafficTotals {
        TrafficTotals {
            bytes_in: 7,
            bytes_out: 5,
        }
    }
}

/// A session that began two hours ago, over a server without UDP and a network without IPv6.
fn session() -> SessionFacts {
    SessionFacts {
        started_at: Instant::now().checked_sub(Duration::from_secs(7200)).unwrap(),
        server: None,
        not_before: None,
        restart: Restart::NotOwed,
        udp_proxy_available: false,
        ipv6_bypass_available: false,
        blocked_ipv6: None,
        rules: LiveRules::default(),
        traffic: TrafficMeter::new(Arc::new(Carried)),
    }
}

/// What a client is told: the state, whether an uptime and whether traffic.
fn told(connection: &Connection) -> (ConnectionState, bool, bool) {
    let report = connection.report();
    let traffic = connection.sample_traffic().is_some();
    assert_eq!(
        report.udp_proxy_available, !traffic,
        "UDP is only known of a live session"
    );
    assert_eq!(
        report.ipv6_bypass_available, !traffic,
        "IPv6 is only known of a live session"
    );
    (report.state, report.uptime_secs > 0, traffic)
}

#[skuld::test]
fn a_connection_is_told_as_it_is_at_each_step_of_its_life() {
    let connection = Connection::default();
    assert_eq!(told(&connection), (ConnectionState::Stopped, false, false));

    let connecting = connection.begin(Change::Connecting);
    assert_eq!(told(&connection), (ConnectionState::Connecting, false, false));
    let live = connection.publish_session(session());
    assert_eq!(told(&connection), (ConnectionState::Connecting, false, false));
    drop(connecting);
    assert_eq!(told(&connection), (ConnectionState::Connected, true, true));

    let disconnecting = connection.begin(Change::Disconnecting);
    assert_eq!(told(&connection), (ConnectionState::Disconnecting, false, false));
    drop(live);
    assert_eq!(told(&connection), (ConnectionState::Disconnecting, false, false));
    drop(disconnecting);
    assert_eq!(told(&connection), (ConnectionState::Stopped, false, false));
}

#[skuld::test]
fn a_dead_session_is_disconnecting_until_it_is_gone() {
    let connection = Connection::default();
    let dead = connection.publish_session(session());
    connection.record_death("it died");
    assert_eq!(told(&connection), (ConnectionState::Disconnecting, false, false));

    drop(dead);
    assert_eq!(told(&connection), (ConnectionState::Stopped, false, false));
    assert_eq!(connection.report().death_reason, Some("it died"));
}

#[skuld::test]
fn quiet_ends_when_a_change_begins_and_comes_back_when_it_has_ended() {
    let connection = Connection::default();
    for change in [Change::Connecting, Change::Disconnecting] {
        let before = connection.quiet().now_or_never().expect("nothing is under way");
        assert!(before.lasts());

        let under_way = connection.begin(change);
        assert!(!before.lasts());
        assert!(connection.quiet().now_or_never().is_none());

        drop(under_way);
        assert!(!before.lasts(), "a change has begun since");
        let after = connection.quiet().now_or_never().expect("the change has ended");
        assert!(after.lasts());
    }
}

/// Nobody has begun to end the session yet, but what a server test found in it may tell of the dead tunnel alone.
#[skuld::test]
fn quiet_ends_when_a_session_dies_and_comes_back_when_it_is_gone() {
    let connection = Connection::default();
    let dead = connection.publish_session(session());
    let before = connection.quiet().now_or_never().expect("nothing is under way");
    assert!(before.lasts());

    connection.record_death("it died");
    assert!(!before.lasts());
    assert!(connection.quiet().now_or_never().is_none());

    drop(dead);
    assert!(!before.lasts(), "a session has ended since");
    let after = connection.quiet().now_or_never().expect("the session is gone");
    assert!(after.lasts());
}

/// A start that panics unwinds through its change.
#[skuld::test]
fn a_change_that_panics_is_no_longer_under_way() {
    let connection = Connection::default();
    let shared = connection.clone();
    let start = std::thread::spawn(move || {
        let _connecting = shared.begin(Change::Connecting);
        panic!("the start fails to finish");
    });
    assert!(start.join().is_err());
    assert_eq!(connection.report().state, ConnectionState::Stopped);
}

#[skuld::test]
fn a_held_cover_blocks_until_it_is_released_by_anyone() {
    let dir = tempfile::tempdir().unwrap();
    let connection = Connection::default();
    let lock = CoverLock::acquire(dir.path());
    assert!(!connection.blocked_until_connected());

    let held = connection.publish_held_cover(lock.stamp_install(CoverKind::Transient));
    assert!(connection.blocked_until_connected());
    lock.outdate_stamps(CoverKind::Transient);
    assert!(!connection.blocked_until_connected(), "an Unblock took it");

    drop(held);
    let held = connection.publish_held_cover(lock.stamp_install(CoverKind::Transient));
    assert!(connection.blocked_until_connected());
    drop(held);
    assert!(!connection.blocked_until_connected(), "the manager let go of it");
}

/// A session that the start had made before it broke off is still told as connected.
#[skuld::test]
fn a_start_that_broke_off_is_why_nothing_runs_and_ends_no_session() {
    let connection = Connection::default();
    connection.record_broken_start("broke off");
    assert_eq!(connection.report().death_reason, Some("broke off"));
    assert!(connection.last_failed());

    connection.forget_failures();
    let _running = connection.publish_session(session());
    connection.record_broken_start("broke off");
    let report = connection.report();
    assert_eq!((report.state, report.death_reason), (ConnectionState::Connected, None));
    assert!(connection.last_failed());
}

fn next_try(in_secs: u64) -> NextTry {
    NextTry {
        mode: TunnelMode::Full,
        due: tokio::time::Instant::now() + Duration::from_secs(in_secs),
    }
}

/// From the first failed try to the connection, and no moment between reads as stopped.
#[skuld::test]
fn a_connection_that_is_tried_again_is_reconnecting_until_it_is_made() {
    let connection = Connection::default();
    let need = || connection.changes().borrow().need();
    let first = connection.begin(Change::Connecting);
    assert_eq!(told(&connection), (ConnectionState::Connecting, false, false));
    let retry = connection.publish_retry(next_try(5));
    drop(first);
    assert_eq!(told(&connection), (ConnectionState::Reconnecting, false, false));
    assert_eq!(need(), Need::Retry(retry.next()));

    let second = connection.begin(Change::Connecting);
    assert_eq!(told(&connection), (ConnectionState::Reconnecting, false, false));
    assert_eq!(need(), Need::Nothing, "a try is under way");
    retry.set(next_try(10));
    drop(second);
    assert_eq!(need(), Need::Retry(retry.next()));

    let third = connection.begin(Change::Connecting);
    let session = session();
    let started_at = session.started_at;
    let live = connection.publish_session(session);
    drop(retry);
    drop(third);
    assert_eq!(told(&connection), (ConnectionState::Connected, true, true));
    let watched = Watched {
        started_at,
        mode: TunnelMode::SocksOnly,
        not_before: None,
    };
    assert_eq!(need(), Need::Watch(watched));
    connection.record_death("it died");
    assert_eq!(need(), Need::Nothing, "whoever found out ends it");
    drop(live);
}

#[skuld::test]
fn a_disconnect_from_a_connection_that_is_tried_again_ends_in_stopped() {
    let connection = Connection::default();
    let retry = connection.publish_retry(next_try(5));
    let disconnecting = connection.begin(Change::Disconnecting);
    assert_eq!(connection.report().state, ConnectionState::Disconnecting);
    drop(retry);
    drop(disconnecting);
    assert_eq!(connection.report().state, ConnectionState::Stopped);
}

/// A server can be tested between two tries, and during one the traffic may move.
#[skuld::test]
fn it_is_quiet_between_two_tries_and_not_during_one() {
    let connection = Connection::default();
    let _retry = connection.publish_retry(next_try(5));
    let before = connection.quiet().now_or_never().expect("nothing is under way");
    let _second = connection.begin(Change::Connecting);
    assert!(!before.lasts());
    assert!(connection.quiet().now_or_never().is_none());
}

#[skuld::test]
fn a_session_whose_restart_failed_is_reconnecting_until_none_is_needed() {
    let connection = Connection::default();
    let session = connection.publish_session(session());

    session.restart_failed("no block".into());
    assert_eq!(told(&connection), (ConnectionState::Reconnecting, false, false));
    assert!(connection.last_failed());
    assert!(
        matches!(connection.changes().borrow().need(), Need::Watch(_)),
        "the session runs on"
    );

    session.forget_restart();
    assert_eq!(told(&connection), (ConnectionState::Connected, true, true));
    assert!(!connection.last_failed());

    connection.record_error("another failure".into());
    session.forget_restart();
    assert!(connection.last_failed(), "not one of a restart");
}

#[skuld::test]
fn a_session_that_is_owed_a_restart_is_reconnecting_and_nothing_has_failed() {
    let connection = Connection::default();
    let session = connection.publish_session(session());

    session.owe_restart();
    assert_eq!(told(&connection), (ConnectionState::Reconnecting, false, false));
    assert!(!connection.last_failed());

    session.restart_failed("no block".into());
    session.owe_restart();
    assert!(
        connection.last_failed(),
        "the next one is due, and the last one has failed"
    );

    session.forget_restart();
    session.owe_restart();
    session.forget_restart();
    assert_eq!(told(&connection), (ConnectionState::Connected, true, true));
}
