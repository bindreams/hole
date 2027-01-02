//! A connection that should exist and failed to start, over a bridge that serves.
//!
//! The clock is paused: the time between two tries is the exact wait.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use super::boot_connect_tests::{held_proxy, one_thread, panics_at, Booted, Starting};
use super::ownership_tests::connected;
use super::settings_connect_tests::one_server;
use super::*;
use crate::boot_session::StartupChoice::Due;
use crate::connection::Need;
use crate::proxy_manager::proxy_manager_tests::{test_config, MockProxy as ManagerProxy};
use crate::test_support::frozen_clock::FrozenClock;
use crate::test_support::log_capture::logs_of;
use crate::test_support::stated_boot::{stated_boot, BootCall};
use crate::test_support::upstream::{none, over_ipv4};
use hole_common::protocol::TunnelMode;

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// When each start got as far as the proxy.
#[derive(Clone, Default)]
pub(super) struct Tries(Arc<std::sync::Mutex<Vec<Instant>>>);

impl Tries {
    /// A proxy whose starts fail until [`let_starts_work`].
    pub(super) fn of_a_failing_proxy() -> (ManagerProxy, Self) {
        Self::of(ManagerProxy::failing_start())
    }

    pub(super) fn of(proxy: ManagerProxy) -> (ManagerProxy, Self) {
        let tries = Self::default();
        let kept = tries.clone();
        let proxy = proxy.with_start_hook(move || kept.note());
        (proxy, tries)
    }

    pub(super) fn note(&self) {
        self.0.lock().unwrap().push(Instant::now());
    }

    pub(super) fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// The whole seconds from each try to the next, from the one numbered `from` on.
    pub(super) fn waits(&self, from: usize) -> Vec<u64> {
        let tries = self.0.lock().unwrap();
        let waits = tries[from - 1..].windows(2).map(|pair| pair[1] - pair[0]);
        waits.map(|wait| wait.as_secs()).collect()
    }
}

pub(super) fn let_starts_work(booted: &Booted) {
    booted.proxy.fail_start.store(false, Ordering::SeqCst);
}

pub(super) fn set_network(booted: &Booted, upstream: tun_engine::gateway::Upstream) {
    *booted.routing.upstream.lock().unwrap() = Some(upstream);
}

impl Booted {
    /// Waits until `reached` holds. Asked again at each change of the connection.
    pub(super) async fn until(&self, reached: impl Fn() -> bool) {
        let mut changes = self.connection.changes();
        while !reached() {
            changes.changed().await.expect("`self.connection` is a sender");
        }
    }

    pub(super) fn state(&self) -> ConnectionState {
        self.connection.report().state
    }

    pub(super) fn need(&self) -> Need {
        self.connection.changes().borrow().need()
    }

    fn waits_to_try_again(&self) -> bool {
        matches!(self.need(), Need::Retry(_))
    }

    /// [`Self::stop`] under a clock that stood still: the stop gives an open connection its time.
    pub(super) async fn stop_from(self, clock: FrozenClock) {
        drop(clock);
        self.stop().await;
    }

    /// Waits until the default routes were read `count` times.
    pub(super) async fn reads(&self, count: u32) {
        let mut reads = self.routing.upstream_reads.subscribe();
        drop(reads.wait_for(|reads| *reads >= count).await);
    }

    /// Waits until `count` tries have failed.
    pub(super) async fn failed(&self, tries: &Tries, count: usize) {
        self.until(|| tries.count() == count && self.waits_to_try_again()).await;
    }
}

// The pace and the network ============================================================================================

#[skuld::test]
fn a_failed_boot_start_is_tried_again_when_the_network_arrives() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let starting = Starting::new("net-arrives", proxy);
        *starting.routing.upstream.lock().unwrap() = Some(none());
        let booted = starting.boot_on_a_paused_clock();
        booted.failed(&tries, 1).await;
        assert_eq!(booted.state(), ConnectionState::Reconnecting);
        // Before the first try, in it, and the look after it.
        booted.reads(3).await;

        set_network(&booted, over_ipv4(7));
        let_starts_work(&booted);
        booted.routing.net_changes.announce(Ok(())).await;
        booted.until(|| booted.state() == ConnectionState::Connected).await;

        assert_eq!(tries.waits(1), [0]);
        assert_eq!(booted.target(), connected(test_config()));
        booted.stop().await;
    });
}

#[skuld::test]
fn the_pace_doubles_from_5_s_to_5_min_and_a_change_resets_it() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let booted = Starting::new("net-pace", proxy).boot_on_a_paused_clock();
        booted.failed(&tries, 9).await;
        assert_eq!(tries.waits(1), [5, 10, 20, 40, 80, 160, 300, 300]);

        set_network(&booted, over_ipv4(8));
        booted.routing.net_changes.announce(Ok(())).await;
        booted.failed(&tries, 12).await;

        assert_eq!(tries.waits(9), [0, 5, 10]);
        booted.stop().await;
    });
}

/// The server can be in reach by a route of its own.
#[skuld::test]
fn a_computer_without_a_default_route_keeps_the_pace() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let starting = Starting::new("net-none", proxy);
        *starting.routing.upstream.lock().unwrap() = Some(none());
        let booted = starting.boot_on_a_paused_clock();

        booted.failed(&tries, 3).await;

        assert_eq!(tries.waits(1), [5, 10]);
        booted.stop().await;
    });
}

#[skuld::test]
fn a_wake_with_an_equal_upstream_starts_nothing() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let booted = Starting::new("net-equal", proxy).boot_on_a_paused_clock();
        for failed in 1..4 {
            booted.failed(&tries, failed).await;
            booted.routing.net_changes.announce(Ok(())).await;
        }

        booted.failed(&tries, 4).await;

        assert_eq!(tries.waits(1), [5, 10, 20]);
        booted.stop().await;
    });
}

/// macOS does not announce every change.
#[skuld::test]
fn a_change_nobody_announced_is_found_at_the_next_look() {
    for (case, before) in [("no network", none()), ("another network", over_ipv4(8))] {
        one_thread().block_on(async {
            let (proxy, tries) = Tries::of_a_failing_proxy();
            let starting = Starting::new("net-silent", proxy);
            *starting.routing.upstream.lock().unwrap() = Some(before);
            let booted = starting.boot_on_a_paused_clock();
            booted.failed(&tries, 6).await;
            // One before the first try, and one in each of the six. Then at each failure, every 30 s after it, and at the end
            // of its wait, of 5, 10, 20, 40 and 80 s. The last is that of the look at the sixth failure, which would find the
            // change at once.
            booted.reads(1 + 6 + 2 + 2 + 2 + 3 + 4 + 1).await;

            set_network(&booted, over_ipv4(7));
            let_starts_work(&booted);
            booted.until(|| booted.state() == ConnectionState::Connected).await;

            assert_eq!(tries.waits(6), [30], "{case}: without the look it is 160 s");
            booted.stop().await;
        });
    }
}

#[skuld::test]
fn a_network_that_cannot_be_read_is_no_missing_one() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let booted = Starting::new("net-unread", proxy).boot_on_a_paused_clock();
        booted.failed(&tries, 1).await;

        *booted.routing.upstream.lock().unwrap() = None;
        booted.routing.net_changes.announce(Ok(())).await;
        booted.failed(&tries, 2).await;
        set_network(&booted, over_ipv4(7));
        booted.routing.net_changes.announce(Ok(())).await;
        booted.failed(&tries, 3).await;

        assert_eq!(tries.waits(1), [5, 10]);
        booted.stop().await;
    });
}

#[skuld::test]
fn a_network_that_arrives_while_one_look_finds_nothing_out_is_tried_at_once() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let starting = Starting::new("net-unread-then", proxy);
        *starting.routing.upstream.lock().unwrap() = Some(none());
        let booted = starting.boot_on_a_paused_clock();
        booted.failed(&tries, 1).await;
        booted.reads(3).await;

        *booted.routing.upstream.lock().unwrap() = None;
        booted.failed(&tries, 2).await;
        set_network(&booted, over_ipv4(7));
        booted.routing.net_changes.announce(Ok(())).await;
        booted.failed(&tries, 3).await;

        assert_eq!(tries.waits(1), [5, 0]);
        booted.stop().await;
    });
}

#[skuld::test]
fn a_subscription_that_fails_is_made_again_at_the_next_look() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let booted = Starting::new("net-deaf", proxy).boot_on_a_paused_clock();
        booted.failed(&tries, 6).await;

        let lost = std::io::Error::other("a mock failure");
        booted.routing.net_changes.announce(Err(lost)).await;
        booted.routing.net_changes.unsubscribed().await;
        // Waits for the next subscription.
        booted.routing.net_changes.announce(Ok(())).await;
        set_network(&booted, over_ipv4(8));
        booted.failed(&tries, 7).await;

        assert_eq!(tries.waits(6), [30]);
        booted.stop().await;
    });
}

/// It uses whatever route there is, so a change of the network alone is no reason to start it.
#[skuld::test]
fn a_proxy_only_connection_keeps_the_pace_over_another_network() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let starting = Starting::new("net-proxy-only", proxy);
        let mut config = test_config();
        config.tunnel_mode = TunnelMode::SocksOnly;
        target::apply(starting.dir.path(), &crate::test_support::OWN, |_| connected(config)).unwrap();
        let booted = starting.boot_on_a_paused_clock();
        booted.failed(&tries, 1).await;

        set_network(&booted, over_ipv4(8));
        booted.failed(&tries, 6).await;

        assert_eq!(tries.waits(1), [5, 10, 20, 40, 80]);
        assert_eq!(*booted.routing.upstream_reads.borrow(), 0);
        booted.stop().await;
    });
}

#[skuld::test]
fn a_connection_that_still_runs_at_the_next_look_resets_the_pace() {
    one_thread().block_on(async {
        let (booted, _tries, clock) = reconnecting("net-holds").await;
        let_starts_work(&booted);
        clock.advance(Duration::from_secs(5)).await;
        booted.until(|| booted.state() == ConnectionState::Connected).await;
        assert_eq!(booted.manager.lock().await.next_wait(), Duration::from_secs(10));

        clock.advance(Duration::from_secs(30)).await;
        while booted.manager.lock().await.next_wait() != Duration::from_secs(5) {
            tokio::task::yield_now().await;
        }

        booted.stop_from(clock).await;
    });
}

// What the person does meanwhile ======================================================================================

/// A bridge that has failed to connect once, and a clock that stands still.
pub(super) async fn reconnecting(name: &str) -> (Booted, Tries, FrozenClock) {
    reconnecting_from(name, |_| {}).await
}

/// [`reconnecting`], with what `set_up` did to the bridge before it started.
async fn reconnecting_from(name: &str, set_up: impl FnOnce(&Starting)) -> (Booted, Tries, FrozenClock) {
    let clock = FrozenClock::new();
    let (proxy, tries) = Tries::of_a_failing_proxy();
    let starting = Starting::new(name, proxy);
    set_up(&starting);
    let booted = starting.boot();
    booted.failed(&tries, 1).await;
    (booted, tries, clock)
}

#[skuld::test]
fn disconnect_while_waiting_ends_the_retry() {
    one_thread().block_on(async {
        let (booted, tries, clock) = reconnecting("net-disconnect").await;
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Reconnecting);

        assert_eq!(consume(post_stop(&mut client).await).await, 200);

        assert_eq!(get_status(&mut client).await.state, ConnectionState::Stopped);
        assert_eq!((booted.need(), booted.target()), (Need::Nothing, Target::Off));
        // The driver knows: it waits for no network and for no time.
        booted.routing.net_changes.unsubscribed().await;
        clock.advance(Duration::from_secs(3600)).await;
        assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 500);
        assert_eq!(tries.count(), 2, "the person's own Connect alone");
        booted.stop_from(clock).await;
    });
}

/// A bridge whose second try is held before its proxy runs, and would succeed.
async fn held_in_a_try(name: &str) -> (Booted, Arc<tokio::sync::Notify>, FrozenClock) {
    let clock = FrozenClock::new();
    let (proxy, gate, connecting) = held_proxy();
    let booted = Starting::new(name, proxy).boot();
    booted.proxy.fail_start.store(true, Ordering::SeqCst);
    connecting.await.expect("the saved target is connected at startup");
    gate.notify_one();
    booted.until(|| booted.waits_to_try_again()).await;

    let_starts_work(&booted);
    clock.advance(Duration::from_secs(5)).await;
    booted.until(|| booted.need() == Need::Nothing).await;
    assert_eq!(booted.state(), ConnectionState::Reconnecting);
    (booted, gate, clock)
}

#[skuld::test]
fn disconnect_during_a_try_stays_disconnected() {
    one_thread().block_on(async {
        let (booted, gate, clock) = held_in_a_try("net-disconnect-try").await;
        let other_start = booted.lifecycle.admit_start().unwrap();
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        let disconnect = tokio::spawn(async move { consume(post_stop(&mut client).await).await });
        other_start.cancelled().await;
        // A try that the Disconnect did not end would now connect.
        gate.notify_one();

        assert_eq!(disconnect.await.unwrap(), 200);
        assert_eq!(booted.proxy.stop_calls.load(Ordering::SeqCst), 0, "it connected");
        assert_eq!(
            (booted.state(), booted.target()),
            (ConnectionState::Stopped, Target::Off)
        );
        assert_eq!(booted.need(), Need::Nothing);
        booted.stop_from(clock).await;
    });
}

/// The Disconnect comes too late to end the try, and ends the connection it made.
#[skuld::test]
fn disconnect_after_the_last_check_of_a_try_stays_disconnected() {
    one_thread().block_on(async {
        let (booted, gate, clock) = held_in_a_try("net-disconnect-late").await;
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        let (sent_tx, sent) = oneshot::channel();
        booted.routing.after_next_install(move || {
            let _ = sent_tx.send(tokio::spawn(async move { consume(post_stop(&mut client).await).await }));
        });
        gate.notify_one();

        assert_eq!(sent.await.expect("the try installs its routes").await.unwrap(), 200);

        assert_eq!(booted.proxy.stop_calls.load(Ordering::SeqCst), 1, "it did not connect");
        assert_eq!(
            (booted.state(), booted.target()),
            (ConnectionState::Stopped, Target::Off)
        );
        assert_eq!(booted.need(), Need::Nothing);
        booted.stop_from(clock).await;
    });
}

#[skuld::test]
fn exit_while_waiting_ends_the_driver() {
    one_thread().block_on(async {
        let (booted, tries, clock) = reconnecting("net-exit").await;
        booted.stop_from(clock).await;
        assert_eq!(tries.count(), 1);
    });
}

/// The Exit can fail, and the connection should still exist then.
#[skuld::test]
fn an_exit_under_way_holds_the_tries_and_one_that_fails_gives_them_back() {
    one_thread().block_on(async {
        let (booted, tries, clock) = reconnecting("net-exit-fails").await;
        let waiting = booted.need();
        booted.lifecycle.begin_exit(|| false).unwrap().end().await;

        clock.advance(Duration::from_secs(5)).await;
        booted
            .until(|| booted.waits_to_try_again() && booted.need() != waiting)
            .await;
        assert_eq!(tries.count(), 1, "a start during an Exit");

        booted.lifecycle.abort_exit();
        let_starts_work(&booted);
        clock.advance(Duration::from_secs(10)).await;
        booted.until(|| booted.state() == ConnectionState::Connected).await;
        booted.stop_from(clock).await;
    });
}

#[skuld::test]
fn a_connect_while_reconnecting_changes_nothing() {
    one_thread().block_on(async {
        let (booted, tries, clock) = reconnecting("net-connect").await;
        let waiting = booted.need();
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        let mut other = test_config();
        other.server.id = "another-server".into();

        let answer = start_error_body(post_start(&mut client, &other, "A").await).await;

        assert_eq!(answer, StartError::Reconnecting);
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Reconnecting);
        assert_eq!((booted.need(), tries.count()), (waiting, 1));
        assert_eq!(booted.target(), connected(test_config()));
        booted.stop_from(clock).await;
    });
}

/// The last of the two commands says whether the connection is wanted, once it is up.
#[skuld::test]
fn a_connect_and_an_unblock_while_reconnecting_decide_in_their_order_what_is_saved() {
    for (is_connect_last, saved) in [(true, connected(test_config())), (false, Target::Off)] {
        one_thread().block_on(async {
            let (booted, _tries, clock) = reconnecting("net-connect-unblock").await;
            let mut client = TestClient::without_socket(booted.router.clone()).await;
            for connects in [!is_connect_last, is_connect_last] {
                if connects {
                    let answer = start_error_body(post_start(&mut client, &test_config(), "A").await).await;
                    assert_eq!(answer, StartError::Reconnecting);
                } else {
                    assert_eq!(consume(post_unblock(&mut client).await).await, 200);
                }
            }

            let_starts_work(&booted);
            clock.advance(Duration::from_secs(5)).await;
            booted.until(|| booted.state() == ConnectionState::Connected).await;
            // The try has the proxy until it has saved.
            drop(booted.manager.lock().await);

            assert_eq!(booted.target(), saved, "connect last: {is_connect_last}");
            booted.stop_from(clock).await;
        });
    }
}

/// The bridge ended the command, and nobody took back the connection.
#[skuld::test]
fn a_connect_that_is_cancelled_while_reconnecting_does_not_get_the_connection_saved() {
    one_thread().block_on(async {
        let clock = FrozenClock::new();
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let (boot, mut side) = stated_boot([Due]);
        let booted = Starting::new("net-connect-cancelled", proxy).boot_in(boot);
        booted.failed(&tries, 1).await;
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        assert_eq!(consume(post_unblock(&mut client).await).await, 200);
        side.calls();
        let proxy = booted.manager.lock().await;
        let connect = tokio::spawn(async move { consume(post_start(&mut client, &test_config(), "A").await).await });
        assert_eq!(side.next_call().await, BootCall::Command, "the Connect is admitted");

        let connect_ends = booted.lifecycle.begin_exit(|| false).unwrap();
        connect_ends.end().await;
        drop(proxy);
        assert_eq!(connect.await.unwrap(), 500);
        booted.lifecycle.abort_exit();
        let_starts_work(&booted);
        clock.advance(Duration::from_secs(5)).await;
        booted.until(|| booted.state() == ConnectionState::Connected).await;
        drop(booted.manager.lock().await);

        assert_eq!(booted.target(), Target::Off);
        booted.stop_from(clock).await;
    });
}

/// It is no Disconnect.
#[skuld::test]
fn an_unblock_while_reconnecting_lifts_the_block_and_the_tries_go_on() {
    one_thread().block_on(async {
        let (booted, _tries, clock) = reconnecting_from("net-unblock", |starting| {
            lockdown_state::set_enabled(&CoverLock::acquire(starting.dir.path()), true, None).unwrap();
        })
        .await;
        let mut client = TestClient::without_socket(booted.router.clone()).await;

        assert_eq!(consume(post_unblock(&mut client).await).await, 200);

        let status = get_status(&mut client).await;
        assert_eq!(
            (status.state, status.lockdown_enabled),
            (ConnectionState::Reconnecting, false)
        );
        // The next start of the bridge follows this record.
        assert_eq!(booted.target(), Target::Off);
        for wait in [5, 10] {
            let waiting = booted.need();
            clock.advance(Duration::from_secs(wait)).await;
            booted
                .until(|| booted.waits_to_try_again() && booted.need() != waiting)
                .await;
        }
        let_starts_work(&booted);
        clock.advance(Duration::from_secs(20)).await;
        booted.until(|| booted.state() == ConnectionState::Connected).await;
        assert_eq!(booted.routing.lockdown_engage_calls.load(Ordering::SeqCst), 0);
        assert_eq!(booted.target(), Target::Off);
        booted.stop_from(clock).await;
    });
}

/// The person picks another server because this one does not work.
#[skuld::test]
fn a_settings_change_is_tried_at_once() {
    one_thread().block_on(async {
        let (booted, tries, clock) = reconnecting_from("net-settings", |starting| {
            target::apply(starting.dir.path(), &crate::test_support::OWN, |_| FROM_SETTINGS).unwrap();
            save_settings(starting.dir.path(), one_server());
        })
        .await;
        let_starts_work(&booted);
        let other = ServerEntry {
            id: "other".into(),
            server_port: 8399,
            ..sample_config().server
        };
        let mut client = TestClient::without_socket(booted.router.clone()).await;

        for change in [
            SettingsChange::AddServers(vec![other.clone()]),
            SettingsChange::SelectServer { id: other.id },
        ] {
            assert_eq!(consume(post_settings(&mut client, &change).await).await, 200);
        }
        booted.until(|| booted.state() == ConnectionState::Connected).await;

        assert_eq!(tries.waits(1)[0], 0, "no time has passed");
        booted.stop_from(clock).await;
    });
}

/// The new settings are another connection, so its failures are counted from the first.
#[skuld::test]
fn a_settings_change_starts_the_pace_over() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let starting = Starting::new("net-settings-pace", proxy);
        target::apply(starting.dir.path(), &crate::test_support::OWN, |_| FROM_SETTINGS).unwrap();
        save_settings(starting.dir.path(), one_server());
        let booted = starting.boot_on_a_paused_clock();
        booted.failed(&tries, 4).await;
        let mut client = TestClient::without_socket(booted.router.clone()).await;

        let change = SettingsChange::SetDnsAllowInsecureBootstrap(true);
        assert_eq!(consume(post_settings(&mut client, &change).await).await, 200);
        booted.failed(&tries, 7).await;

        assert_eq!(tries.waits(1), [5, 10, 20, 0, 5, 10]);
        booted.stop().await;
    });
}

/// The command line gave its whole config.
#[skuld::test]
fn a_settings_change_is_nothing_to_a_connection_with_a_config_of_its_own() {
    one_thread().block_on(async {
        let (booted, tries, clock) = reconnecting("net-explicit").await;
        let waiting = booted.need();
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        let change = SettingsChange::SetDnsAllowInsecureBootstrap(true);

        assert_eq!(consume(post_settings(&mut client, &change).await).await, 200);

        // The settings change has had its turn at the proxy by now.
        drop(booted.manager.lock().await);
        assert_eq!((booted.need(), tries.count()), (waiting, 1));
        booted.stop_from(clock).await;
    });
}

// What is told of a try ===============================================================================================

/// What the bridge logs on this thread while `scenario` runs.
fn logged_by(scenario: impl Future<Output = ()>) -> String {
    logs_of(|| one_thread().block_on(scenario))
}

#[skuld::test]
fn a_try_that_panics_is_told_as_one_and_the_tries_go_on() {
    let logged = logged_by(async {
        let clock = FrozenClock::new();
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let proxy = panics_at(2, proxy);
        let booted = Starting::new("net-panic", proxy).boot();
        booted.until(|| booted.waits_to_try_again()).await;
        drop(tries);
        let_starts_work(&booted);
        let waiting = booted.need();
        clock.advance(Duration::from_secs(5)).await;
        booted
            .until(|| booted.waits_to_try_again() && booted.need() != waiting)
            .await;

        let mut client = TestClient::without_socket(booted.router.clone()).await;
        let status = get_status(&mut client).await;
        assert_eq!(
            (status.state, status.error.as_deref()),
            (
                ConnectionState::Reconnecting,
                Some("a try to connect again ended unexpectedly")
            )
        );

        clock.advance(Duration::from_secs(10)).await;
        booted.until(|| booted.state() == ConnectionState::Connected).await;
        assert_eq!(get_status(&mut client).await.error, None);
        booted.stop_from(clock).await;
    });
    assert!(logged.contains("a try to connect again ended unexpectedly"), "{logged}");
    assert!(!logged.contains("the connect at startup"), "{logged}");
}

/// The person asked for that.
#[skuld::test]
fn a_try_that_a_disconnect_ends_is_logged_as_no_failure() {
    let logged = logged_by(async {
        let (booted, _gate, clock) = held_in_a_try("net-cancel-log").await;
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        assert_eq!(consume(post_stop(&mut client).await).await, 200);
        booted.stop_from(clock).await;
    });
    assert!(logged.contains("trying to connect again"), "{logged}");
    assert!(!logged.contains("could not connect again"), "{logged}");
}

#[skuld::test]
fn a_try_that_an_exit_holds_back_is_logged_as_put_off() {
    let logged = logged_by(async {
        let (booted, _tries, clock) = reconnecting("net-exit-log").await;
        let waiting = booted.need();
        booted.lifecycle.begin_exit(|| false).unwrap().end().await;
        clock.advance(Duration::from_secs(5)).await;
        booted
            .until(|| booted.waits_to_try_again() && booted.need() != waiting)
            .await;
        booted.stop_from(clock).await;
    });
    assert!(
        logged.contains("Hole is exiting: the next try to connect is put off"),
        "{logged}"
    );
    assert!(!logged.contains("trying to connect again"), "{logged}");
}
