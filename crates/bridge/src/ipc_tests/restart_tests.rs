//! A session that runs while the network under it goes away, comes back or becomes another one.
//!
//! The clock is paused: it moves only once the bridge has nothing else to do, so the time between two starts is the
//! exact wait.

use std::time::Duration;

use super::boot_connect_tests::{held_proxy, one_thread, Booted, Starting};
use super::ownership_tests::connected;
use super::reconnect_tests::{let_starts_work, set_network, Tries};
use super::settings_connect_tests::one_server;
use super::*;
use crate::connection::Need;
use crate::proxy_manager::proxy_manager_tests::{test_config, MockProxy as ManagerProxy};
use crate::test_support::upstream::{none, over_ipv4, over_ipv6};
use hole_common::protocol::TunnelMode;
use tun_engine::routing::CoverPresence;

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// Longer than any wait of the bridge.
const AN_HOUR: Duration = Duration::from_secs(3600);

/// A bridge that connected at its start over network 7. Each start is counted, the first one too.
async fn running(name: &str) -> (Booted, Tries) {
    running_from(name, |_| {}).await
}

/// [`running`], with what `set_up` did to the bridge before it started.
async fn running_from(name: &str, set_up: impl FnOnce(&Starting)) -> (Booted, Tries) {
    let (proxy, tries) = Tries::of(ManagerProxy::new());
    let starting = Starting::new(name, proxy);
    set_up(&starting);
    let booted = starting.boot_on_a_paused_clock();
    booted.until(|| booted.state() == ConnectionState::Connected).await;
    assert_eq!(tries.count(), 1, "setup");
    (booted, tries)
}

fn with_lockdown(starting: &Starting) {
    lockdown_state::set_enabled(&CoverLock::acquire(starting.dir.path()), true, None).unwrap();
}

fn from_settings(starting: &Starting) {
    target::apply(starting.dir.path(), &crate::test_support::OWN, |_| FROM_SETTINGS).unwrap();
    save_settings(starting.dir.path(), one_server());
}

fn both(ipv4: Upstream, ipv6: Upstream) -> Upstream {
    Upstream {
        ipv4: ipv4.ipv4,
        ipv6: ipv6.ipv6,
    }
}

impl Booted {
    /// Waits until `reached` holds.
    pub(super) async fn soon(&self, what: &str, reached: impl Fn() -> bool) {
        tokio::select! {
            biased;
            () = self.until(reached) => {}
            () = tokio::time::sleep(AN_HOUR) => panic!("never: {what}"),
        }
    }

    pub(super) async fn is_connected_again(&self, tries: &Tries, starts: usize) {
        let again = || tries.count() == starts && self.state() == ConnectionState::Connected;
        self.soon("connected again", again).await;
    }

    pub(super) async fn announce_a_change(&self) {
        tokio::select! {
            biased;
            () = self.routing.net_changes.announce(Ok(())) => {}
            () = tokio::time::sleep(AN_HOUR) => panic!("nobody listens for a change of the network"),
        }
    }

    /// Returns once the bridge has looked at the network as it is now, and has done what follows.
    async fn has_looked(&self) {
        // The first read may have begun before this, and the last one begins after what followed from the one before it.
        for _ in 0..3 {
            let reads = *self.routing.upstream_reads.borrow();
            self.announce_a_change().await;
            self.reads(reads + 1).await;
        }
        let network = self.manager.lock().await.network_reader_handle();
        network.ended().await;
    }

    /// Returns once the look at the new session is over: the clock gets there only then.
    async fn first_look_is_over(&self) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    fn server_enters_tun(&self, enters: bool) {
        self.routing.server_enters_tun.store(enters, Ordering::SeqCst);
    }

    /// The server's own route is gone, and the next start puts it back.
    fn lose_the_server_route(&self) {
        self.server_enters_tun(true);
        let routing = Arc::clone(&self.routing);
        self.routing
            .after_next_install(move || routing.server_enters_tun.store(false, Ordering::SeqCst));
    }

    pub(super) fn stops(&self) -> u32 {
        self.proxy.stop_calls.load(Ordering::SeqCst)
    }

    pub(super) fn block(&self) -> CoverPresence {
        *self.routing.cover_presence.lock().unwrap()
    }

    pub(super) fn blocks_lifted(&self) -> u32 {
        self.routing.lockdown_disengage_calls.load(Ordering::SeqCst)
            + self.routing.release_all_calls.load(Ordering::SeqCst)
    }
}

// The network =========================================================================================================

#[skuld::test]
fn a_new_gateway_restarts_the_session_once() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-gateway").await;

        set_network(&booted, over_ipv4(8));
        booted.announce_a_change().await;
        booted.is_connected_again(&tries, 2).await;
        booted.has_looked().await;

        assert_eq!((tries.waits(1), booted.stops()), (vec![0], 1));
        assert_eq!(booted.target(), connected(test_config()));
        booted.stop().await;
    });
}

#[skuld::test]
fn a_lost_server_route_restarts_the_session_when_the_network_is_back() {
    for (case, back) in [("the same one", over_ipv4(7)), ("another one", over_ipv4(8))] {
        one_thread().block_on(async {
            let (booted, tries) = running("restart-back").await;
            booted.first_look_is_over().await;
            // In this order: a look may begin in between.
            set_network(&booted, none());
            booted.lose_the_server_route();
            booted.has_looked().await;
            let torn_down = (tries.count(), booted.stops());
            assert_eq!(torn_down, (1, 0), "{case}: torn down without a network");
            assert_eq!(booted.state(), ConnectionState::Connected, "{case}");

            set_network(&booted, back);
            booted.announce_a_change().await;
            booted.is_connected_again(&tries, 2).await;
            booted.has_looked().await;

            assert_eq!(tries.count(), 2, "{case}");
            booted.stop().await;
        });
    }
}

/// The server's route goes with the network, so a look that sees the one gone must not see the other one still there.
#[skuld::test]
fn a_network_that_goes_during_a_look_restarts_nothing() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-torn").await;
        booted.first_look_is_over().await;
        let routing = Arc::clone(&booted.routing);
        *booted.routing.on_upstream_read.lock().unwrap() = Some(Box::new(move || {
            *routing.upstream.lock().unwrap() = Some(none());
            routing.server_enters_tun.store(true, Ordering::SeqCst);
        }));

        booted.has_looked().await;

        assert_eq!((tries.count(), booted.stops()), (1, 0));
        booted.stop().await;
    });
}

/// Another program deleted it, and the network is as it was.
#[skuld::test]
fn a_deleted_server_route_restarts_the_session_at_once() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-route").await;
        booted.lose_the_server_route();
        booted.announce_a_change().await;

        booted.is_connected_again(&tries, 2).await;

        assert_eq!(tries.waits(1), [0]);
        booted.stop().await;
    });
}

/// It would else be one restart after the other, for as long as that program runs.
#[skuld::test]
fn a_server_route_that_is_deleted_each_time_restarts_the_session_at_the_pace() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-again").await;
        booted.server_enters_tun(true);

        booted.soon("five restarts", || tries.count() == 6).await;

        assert_eq!(tries.waits(1)[1..], [5, 10, 20, 40]);
        booted.stop().await;
    });
}

/// The pace belongs to one connection of the person, whatever ended the one before.
#[skuld::test]
fn a_connect_of_the_person_begins_the_pace_anew() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-person-again").await;
        booted.server_enters_tun(true);
        let fifth = || tries.count() == 6 && booted.state() == ConnectionState::Connected;
        booted.soon("five restarts", fifth).await;
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        booted.proxy.crashed.store(true, Ordering::SeqCst);
        get_status(&mut client).await;
        let given_up = || booted.state() == ConnectionState::Stopped;
        booted.soon("the end of the dead session", given_up).await;
        booted.proxy.crashed.store(false, Ordering::SeqCst);

        assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 200);
        booted.soon("three restarts", || tries.count() == 10).await;

        assert_eq!(tries.waits(7), [0, 5, 10]);
        booted.stop().await;
    });
}

/// The pace is for restarts that do not help. One that did is over.
#[skuld::test]
fn a_session_that_held_ends_the_pace() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-held").await;
        booted.lose_the_server_route();
        booted.announce_a_change().await;
        booted.is_connected_again(&tries, 2).await;
        assert_eq!(booted.manager.lock().await.next_wait(), Duration::from_secs(10));

        tokio::time::sleep(Duration::from_secs(61)).await;

        assert_eq!(booted.manager.lock().await.next_wait(), Duration::from_secs(5));
        booted.stop().await;
    });
}

/// macOS does not announce every change.
#[skuld::test]
fn a_change_nobody_announced_restarts_the_session_at_the_next_look() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-silent").await;
        booted.first_look_is_over().await;

        set_network(&booted, over_ipv4(8));
        booted.is_connected_again(&tries, 2).await;

        assert_eq!(tries.waits(1), [30]);
        booted.stop().await;
    });
}

/// The person's own Connect and the one at startup.
#[skuld::test]
fn a_change_during_the_start_is_seen_after_it_commits() {
    for by_person in [false, true] {
        one_thread().block_on(async {
            let (proxy, tries) = Tries::of(ManagerProxy::new());
            let starting = Starting::new("restart-during-start", proxy);
            if by_person {
                target::apply(starting.dir.path(), &crate::test_support::OWN, |_| Target::Off).unwrap();
            }
            let routing = Arc::clone(&starting.routing);
            starting
                .routing
                .after_next_install(move || *routing.upstream.lock().unwrap() = Some(over_ipv4(8)));
            let booted = starting.boot_on_a_paused_clock();
            if by_person {
                let mut client = TestClient::without_socket(booted.router.clone()).await;
                assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 200);
            }

            booted.is_connected_again(&tries, 2).await;
            booted.has_looked().await;

            assert_eq!(tries.waits(1), [0], "by a person: {by_person}");
            booted.stop().await;
        });
    }
}

#[skuld::test]
fn what_is_no_other_network_restarts_nothing() {
    let dual = || both(over_ipv4(7), over_ipv6(7));
    for (case, before, after, server_enters_tun) in [
        ("an unrelated adapter, or Hole's own", dual(), Some(dual()), false),
        ("a late IPv6 route", over_ipv4(7), Some(dual()), false),
        ("IPv6 goes", dual(), Some(over_ipv4(7)), false),
        ("IPv4, the server's, goes", dual(), Some(over_ipv6(8)), true),
        ("a read that fails", over_ipv4(7), None, true),
    ] {
        one_thread().block_on(async {
            let (booted, tries) = running_from("restart-not", |starting| {
                *starting.routing.upstream.lock().unwrap() = Some(before);
            })
            .await;
            booted.has_looked().await;

            *booted.routing.upstream.lock().unwrap() = after;
            booted.server_enters_tun(server_enters_tun);
            booted.has_looked().await;

            assert_eq!((tries.count(), booted.stops()), (1, 0), "{case}");
            assert_eq!(booted.state(), ConnectionState::Connected, "{case}");
            booted.stop().await;
        });
    }
}

/// It uses whatever route there is.
#[skuld::test]
fn a_proxy_only_session_does_not_look_at_the_network() {
    one_thread().block_on(async {
        let (booted, tries) = running_from("restart-proxy-only", |starting| {
            let mut config = test_config();
            config.tunnel_mode = TunnelMode::SocksOnly;
            target::apply(starting.dir.path(), &crate::test_support::OWN, |_| connected(config)).unwrap();
        })
        .await;
        let reads = *booted.routing.upstream_reads.borrow();
        set_network(&booted, over_ipv4(8));

        tokio::time::sleep(AN_HOUR).await;

        assert_eq!(*booted.routing.upstream_reads.borrow(), reads);
        assert_eq!((tries.count(), booted.stops()), (1, 0));
        booted.stop().await;
    });
}

// A restart that fails, and the block =================================================================================

#[skuld::test]
fn a_restart_that_fails_waits_and_keeps_the_block() {
    one_thread().block_on(async {
        let (booted, tries) = running_from("restart-fails", with_lockdown).await;
        let connection = booted.connection.clone();
        let (state_tx, mut told) = oneshot::channel();
        *booted.routing.on_teardown.lock().unwrap() = Some(Box::new(move || {
            let _ = state_tx.send(connection.report().state);
        }));
        booted.proxy.fail_start.store(true, Ordering::SeqCst);

        set_network(&booted, over_ipv4(8));
        booted.announce_a_change().await;
        booted.soon("three failed tries", || tries.count() == 4).await;
        let waits = || matches!(booted.need(), Need::Retry(_));
        booted.soon("the wait for the next", waits).await;

        let during_the_teardown = told.try_recv().unwrap();
        assert_eq!(during_the_teardown, ConnectionState::Reconnecting);
        assert_eq!(tries.waits(1), [0, 5, 10]);
        assert_eq!(booted.state(), ConnectionState::Reconnecting);
        assert_eq!((booted.block(), booted.blocks_lifted()), (CoverPresence::Live, 0));
        assert_eq!(booted.target(), connected(test_config()));

        let_starts_work(&booted);
        booted.is_connected_again(&tries, 5).await;
        assert_eq!((booted.block(), booted.blocks_lifted()), (CoverPresence::Live, 0));
        booted.stop().await;
    });
}

/// The person was told that the connection is up and not saved. Its block is no less wanted for that.
#[skuld::test]
fn a_restart_keeps_the_block_of_a_connection_that_is_not_on_record() {
    for record in ["off", "unreadable"] {
        one_thread().block_on(async {
            let (booted, tries) = running_from("restart-unsaved", with_lockdown).await;
            match record {
                "off" => drop(target::apply(booted.dir.path(), &crate::test_support::OWN, |_| Target::Off).unwrap()),
                _ => std::fs::write(booted.dir.path().join(target::STATE_FILE_NAME), "no record").unwrap(),
            }
            booted.proxy.fail_start.store(true, Ordering::SeqCst);

            set_network(&booted, over_ipv4(8));
            booted.announce_a_change().await;
            booted.soon("two failed tries", || tries.count() == 3).await;

            let block = (booted.block(), booted.blocks_lifted());
            assert_eq!(block, (CoverPresence::Live, 0), "{record}");
            booted.stop().await;
        });
    }
}

// What the person does ================================================================================================

/// What a person asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Disconnect,
    Unblock,
    Connect,
    /// Another server.
    Settings,
}

const COMMANDS: [Command; 4] = [
    Command::Disconnect,
    Command::Unblock,
    Command::Connect,
    Command::Settings,
];

impl Command {
    /// Returns the status of the answer.
    async fn send(self, client: &mut TestClient) -> u16 {
        match self {
            Command::Disconnect => consume(post_stop(client).await).await,
            Command::Unblock => consume(post_unblock(client).await).await,
            Command::Connect => consume(post_start_from(client, &SessionSource::Settings, "A").await).await,
            Command::Settings => {
                let other = ServerEntry {
                    id: "other".into(),
                    server_port: 8399,
                    ..sample_config().server
                };
                let id = other.id.clone();
                let added = consume(post_settings(client, &SettingsChange::AddServers(vec![other])).await).await;
                assert_eq!(added, 200);
                consume(post_settings(client, &SettingsChange::SelectServer { id }).await).await
            }
        }
    }

    /// The app takes "connected already" and "reconnecting" for a success.
    fn expected_status(self) -> u16 {
        match self {
            Command::Connect => 500,
            Command::Disconnect | Command::Unblock | Command::Settings => 200,
        }
    }

    /// What it leaves behind: the block and the saved target.
    fn outcome(self) -> (CoverPresence, Target) {
        match self {
            Command::Disconnect | Command::Unblock => (CoverPresence::Absent, Target::Off),
            Command::Connect | Command::Settings => (CoverPresence::Live, FROM_SETTINGS),
        }
    }
}

fn server_port(booted: &Booted) -> u16 {
    let config = booted.proxy.last_config.lock().unwrap();
    config.as_ref().unwrap().server[0].config.addr().port()
}

#[skuld::test]
fn a_command_before_the_network_changes_decides_what_a_restart_does() {
    for command in COMMANDS {
        one_thread().block_on(async {
            let (booted, tries) = running_from("restart-after-command", |starting| {
                from_settings(starting);
                with_lockdown(starting);
            })
            .await;
            let mut client = TestClient::without_socket(booted.router.clone()).await;
            assert_eq!(
                command.send(&mut client).await,
                command.expected_status(),
                "{command:?}"
            );

            set_network(&booted, over_ipv4(8));
            if command == Command::Disconnect {
                tokio::time::sleep(AN_HOUR).await;
                assert_eq!((tries.count(), booted.state()), (1, ConnectionState::Stopped));
            } else {
                booted.announce_a_change().await;
                booted.is_connected_again(&tries, 2).await;
                let port = if command == Command::Settings { 8399 } else { 8388 };
                assert_eq!(server_port(&booted), port, "{command:?}");
            }

            assert_eq!((booted.block(), booted.target()), command.outcome(), "{command:?}");
            booted.stop().await;
        });
    }
}

/// A bridge whose restart has ended the old session and is held before its proxy runs.
async fn held_in_a_restart(name: &str) -> (Booted, Tries, Arc<tokio::sync::Notify>) {
    let (proxy, gate, connecting) = held_proxy();
    let (proxy, tries) = Tries::of(proxy);
    let starting = Starting::new(name, proxy);
    from_settings(&starting);
    with_lockdown(&starting);
    let booted = starting.boot_on_a_paused_clock();
    connecting.await.expect("the saved target is connected at startup");
    gate.notify_one();
    booted.until(|| booted.state() == ConnectionState::Connected).await;

    set_network(&booted, over_ipv4(8));
    booted.announce_a_change().await;
    let restarting = || booted.stops() == 1 && booted.state() == ConnectionState::Reconnecting;
    booted.soon("a restart", restarting).await;
    (booted, tries, gate)
}

#[skuld::test]
fn a_command_during_a_restart_is_carried_out() {
    for (command, fails) in COMMANDS
        .into_iter()
        .flat_map(|command| [(command, false), (command, true)])
    {
        let case = format!("{command:?}, the restart fails: {fails}");
        one_thread().block_on(async {
            let (booted, _tries, gate) = held_in_a_restart("restart-command").await;
            booted.proxy.fail_start.store(fails, Ordering::SeqCst);
            let start_under_way = booted.lifecycle.admit_start().unwrap();
            let mut client = TestClient::without_socket(booted.router.clone()).await;
            let answer = tokio::spawn(async move { (command.send(&mut client).await, client) });
            let (status, _client) = match command {
                // It answers while the restart has the proxy.
                Command::Unblock => {
                    let answer = answer.await;
                    gate.notify_one();
                    answer
                }
                Command::Disconnect => {
                    start_under_way.cancelled().await;
                    gate.notify_one();
                    answer.await
                }
                // They wait for the proxy.
                Command::Connect | Command::Settings => {
                    tokio::task::yield_now().await;
                    gate.notify_one();
                    answer.await
                }
            }
            .unwrap();

            assert_eq!(status, command.expected_status(), "{case}");
            if command == Command::Disconnect {
                assert_eq!(booted.state(), ConnectionState::Stopped, "{case}");
                assert_eq!((booted.need(), booted.stops()), (Need::Nothing, 1), "{case}");
            } else {
                if fails {
                    booted
                        .soon("a failed restart", || booted.connection.last_failed())
                        .await;
                    let_starts_work(&booted);
                    gate.notify_one();
                }
                let again = || booted.state() == ConnectionState::Connected;
                booted.soon("connected again", again).await;
                // Whoever connected has the proxy until that is saved.
                drop(booted.manager.lock().await);
            }
            assert_eq!((booted.block(), booted.target()), command.outcome(), "{case}");
            booted.stop().await;
        });
    }
}

#[skuld::test]
fn an_exit_holds_back_a_restart_and_one_that_fails_gives_it_back() {
    one_thread().block_on(async {
        let (booted, tries) = running("restart-exit").await;
        booted.lifecycle.begin_exit(|| false).unwrap().end().await;
        set_network(&booted, over_ipv4(8));
        booted.has_looked().await;
        let restarted = (tries.count(), booted.stops());
        assert_eq!(restarted, (1, 0), "a restart during an Exit");
        assert_eq!(booted.state(), ConnectionState::Reconnecting, "it is still owed");

        booted.lifecycle.abort_exit();
        booted.is_connected_again(&tries, 2).await;
        booted.stop().await;
    });
}

#[skuld::test]
fn an_exit_during_a_restart_ends_it_and_one_that_fails_gives_it_back() {
    one_thread().block_on(async {
        let (booted, tries, gate) = held_in_a_restart("restart-exit-during").await;
        let before = tries.count();
        booted.lifecycle.begin_exit(|| false).unwrap().end().await;
        let waits = || matches!(booted.need(), Need::Retry(_));
        booted.soon("the end of the restart", waits).await;
        assert_eq!(booted.state(), ConnectionState::Reconnecting);

        booted.lifecycle.abort_exit();
        gate.notify_one();
        let again = || booted.state() == ConnectionState::Connected;
        booted.soon("connected again", again).await;
        assert!(tries.count() > before);
        booted.stop().await;
    });
}

#[skuld::test]
fn the_stop_of_the_bridge_ends_a_restart() {
    one_thread().block_on(async {
        let (booted, _tries, _gate) = held_in_a_restart("restart-stop").await;
        booted.stop().await;
    });
}
