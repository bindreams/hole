//! A change of the settings while a connection is tried or made again: the try gives way to one with the new settings.
//!
//! The clock stands still until the change is answered, and then moves only once the bridge has nothing else to do. So a
//! try that waits for anything but the change begins later than it.

use std::net::IpAddr;
use std::num::NonZeroU16;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::Instant;
use tun_engine::routing::CoverPresence;
use util::port_alloc::{bind_ephemeral, Protocols};

use super::boot_connect_tests::{held_proxy, one_thread, Booted, Starting};
use super::reconnect_tests::{let_starts_work, set_network, Tries};
use super::settings_connect_tests::{block_example, one_server};
use super::*;
use crate::connection::Need;
use crate::dns::bootstrap::DohQuerier;
use crate::dns::forwarder::UpstreamCause;
use crate::proxy_manager::proxy_manager_tests::MockProxy as ManagerProxy;
use crate::test_support::frozen_clock::FrozenClock;
use crate::test_support::upstream::over_ipv4;
use hole_common::config::{DnsProtocol, StartupBehavior};

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// The shortest wait that a change can be held up by: that for the firewall rules. A timer can be a millisecond late.
const A_WAIT: Duration = Duration::from_millis(100);

/// Where a try is when the settings change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Hole waits to change the firewall rules. A retry waits for the lock that another part of Hole has, and a restart
    /// 100 ms, since another program is changing them.
    BeforeTheStart,
    InTheLookup,
    InTheSelfTest,
}

const PHASES: [Phase; 3] = [Phase::BeforeTheStart, Phase::InTheLookup, Phase::InTheSelfTest];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Try {
    /// Of a connection that failed.
    Retry,
    /// Of one that ran until the network changed.
    Restart,
}

/// Never answers.
#[derive(Default)]
struct Silent(Notify);

#[async_trait::async_trait]
impl DohQuerier for Silent {
    async fn query(&self, _server: IpAddr, _wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        self.0.notify_one();
        std::future::pending().await
    }
}

fn server(id: &str, address: &str, port: u16) -> ServerEntry {
    ServerEntry {
        id: id.into(),
        server: address.into(),
        server_port: port,
        ..sample_config().server
    }
}

fn select(id: &str) -> SettingsChange {
    SettingsChange::SelectServer { id: id.into() }
}

async fn change(client: &mut TestClient, change: SettingsChange) {
    assert_eq!(consume(post_settings(client, &change).await).await, 200);
}

/// A bridge with Lockdown on that is in the middle of a try.
struct Held {
    which: Try,
    booted: Booted,
    tries: Tries,
    /// `None`: it moves.
    clock: Option<FrozenClock>,
    client: TestClient,
    /// What a retry waits for before the start.
    lock: Option<CoverLock>,
    /// The self-test's connection, which gets no answer.
    _self_test: Option<TcpStream>,
}

impl Held {
    async fn in_a(which: Try, phase: Phase) -> Self {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        let listen = |port| async move { TcpListener::bind((localhost, port)).await };
        let (port, listener) = bind_ephemeral(localhost, Protocols::TCP, listen).await.unwrap();

        let (proxy, tries) = Tries::of(ManagerProxy::new());
        let starting = Starting::new("settings-in-a-try", proxy);
        lockdown_state::set_enabled(&CoverLock::acquire(starting.dir.path()), true, None).unwrap();
        target::apply(starting.dir.path(), &crate::test_support::OWN, |_| FROM_SETTINGS).unwrap();
        save_settings(starting.dir.path(), one_server());
        let more = [
            SettingsChange::AddServers(vec![
                server("held", "held.example", 8390),
                server("held too", "held-too.example", 8391),
                server("other", "127.0.0.1", 8399),
            ]),
            SettingsChange::SetProxyServerEnabled(true),
            SettingsChange::SetProxySocks5(true),
            SettingsChange::SetLocalPort(NonZeroU16::new(port).unwrap()),
            SettingsChange::SetDnsProtocol(DnsProtocol::PlainTcp),
            SettingsChange::SetDnsServers(vec![IpAddr::from([198, 51, 100, 53])]),
        ];
        save_settings(starting.dir.path(), more);
        starting.fails_to_start(which == Try::Retry);
        let booted = starting.boot_on_a_paused_clock();
        let clock = FrozenClock::of_a_paused_one();
        let first_is_over = || match which {
            Try::Retry => matches!(booted.need(), Need::Retry(_)),
            Try::Restart => booted.state() == ConnectionState::Connected,
        };
        booted.until(first_is_over).await;
        let_starts_work(&booted);
        let resolver = Arc::<Silent>::default();
        let mut manager = booted.manager.lock().await;
        manager.set_bootstrap_querier_for_test(resolver.clone());
        drop(manager);

        let mut client = TestClient::without_socket(booted.router.clone()).await;
        booted.routing.admissions.lock().unwrap().clear();
        let mut lock = None;
        match (phase, which) {
            (Phase::BeforeTheStart, Try::Retry) => lock = Some(CoverLock::acquire(booted.dir.path())),
            (Phase::BeforeTheStart, Try::Restart) => booted.routing.changed_rules.lock().unwrap().push(None),
            (Phase::InTheLookup, _) => change(&mut client, select("held")).await,
            (Phase::InTheSelfTest, _) => change(&mut client, SettingsChange::SetDnsEnabled(true)).await,
        }
        match which {
            Try::Retry => clock.advance(Duration::from_secs(5)).await,
            Try::Restart => {
                set_network(&booted, over_ipv4(8));
                booted.routing.net_changes.announce(Ok(())).await;
            }
        }
        let mut self_test = None;
        match phase {
            Phase::BeforeTheStart => {
                let waits = || match which {
                    Try::Retry => booted.manager.try_lock().is_err(),
                    Try::Restart => booted.routing.changed_rules.lock().unwrap().is_empty(),
                };
                while !waits() {
                    tokio::task::yield_now().await;
                }
            }
            Phase::InTheLookup => resolver.0.notified().await,
            Phase::InTheSelfTest => self_test = Some(listener.accept().await.unwrap().0),
        }
        assert!(booted.manager.try_lock().is_err(), "setup: a try is under way");
        Self {
            which,
            booted,
            tries,
            clock: Some(clock),
            client,
            lock,
            _self_test: self_test,
        }
    }

    /// Whether the try that waited before its start has given way to another one. `waited`: until it was connected.
    fn gave_way(&self, waited: Duration) -> bool {
        match self.which {
            Try::Retry => self.booted.routing.admissions.lock().unwrap().len() > 1,
            Try::Restart => waited < A_WAIT,
        }
    }

    /// Whether the session that the tries are for runs.
    fn is_connected(&self) -> bool {
        let old_is_gone = match self.which {
            Try::Retry => true,
            Try::Restart => self.booted.stops() > 0,
        };
        old_is_gone && self.booted.state() == ConnectionState::Connected
    }

    /// Waits for the connection, and returns how long that took and the port of its server.
    async fn connects(&mut self) -> (Duration, u16) {
        let began = Instant::now();
        self.lock = None;
        self.clock = None;
        self.booted.soon("connected", || self.is_connected()).await;
        let config = self.booted.proxy.last_config.lock().unwrap();
        let port = config.as_ref().unwrap().server[0].config.addr().port();
        (began.elapsed(), port)
    }
}

#[skuld::test]
fn a_change_during_a_try_is_tried_at_once() {
    for which in [Try::Retry, Try::Restart] {
        for phase in PHASES {
            let case = format!("{which:?}, {phase:?}");
            one_thread().block_on(async {
                let mut held = Held::in_a(which, phase).await;

                let (new, port) = match phase {
                    // No self-test holds this one.
                    Phase::InTheSelfTest => (SettingsChange::SetDnsEnabled(false), 8388),
                    Phase::BeforeTheStart | Phase::InTheLookup => (select("other"), 8399),
                };
                change(&mut held.client, new).await;
                let (waited, connected_to) = held.connects().await;

                assert_eq!(connected_to, port, "{case}");
                assert!(waited < A_WAIT, "{case}: after {waited:?}");
                let block = (held.booted.block(), held.booted.blocks_lifted());
                assert_eq!(block, (CoverPresence::Live, 0), "{case}");
                held.booted.stop().await;
            });
        }
    }
}

/// The failures with the old settings say nothing of the new ones.
#[skuld::test]
fn a_change_during_a_try_begins_the_pace_anew() {
    one_thread().block_on(async {
        let mut held = Held::in_a(Try::Retry, Phase::InTheLookup).await;
        held.booted.proxy.fail_start.store(true, Ordering::SeqCst);
        let before = held.tries.count();

        change(&mut held.client, select("other")).await;
        held.clock = None;
        let fourth = || held.tries.count() == before + 4;
        held.booted.soon("four tries", fourth).await;

        assert_eq!(held.tries.waits(before + 1), [5, 10, 20]);
        held.booted.stop().await;
    });
}

#[skuld::test]
fn the_last_of_two_changes_during_a_try_is_tried_at_once() {
    for which in [Try::Retry, Try::Restart] {
        one_thread().block_on(async {
            let mut held = Held::in_a(which, Phase::InTheLookup).await;

            change(&mut held.client, select("held too")).await;
            change(&mut held.client, select("other")).await;
            let (waited, port) = held.connects().await;

            assert_eq!(port, 8399, "{which:?}");
            assert!(waited < A_WAIT, "{which:?}: after {waited:?}");
            held.booted.stop().await;
        });
    }
}

#[skuld::test]
fn a_change_and_a_disconnect_during_a_try_end_disconnected_in_both_orders() {
    for which in [Try::Retry, Try::Restart] {
        for changes_first in [true, false] {
            let case = format!("{which:?}, the change first: {changes_first}");
            one_thread().block_on(async {
                let mut held = Held::in_a(which, Phase::InTheLookup).await;
                let mut other_client = TestClient::without_socket(held.booted.router.clone()).await;
                if changes_first {
                    change(&mut held.client, select("other")).await;
                }
                let earlier_start = held.booted.lifecycle.admit_start().unwrap();
                let disconnect = tokio::spawn(async move { consume(post_stop(&mut other_client).await).await });
                if !changes_first {
                    earlier_start.cancelled().await;
                    change(&mut held.client, select("other")).await;
                }
                assert_eq!(disconnect.await.unwrap(), 200, "{case}");
                let tries = held.tries.count();

                held.clock = None;
                tokio::time::sleep(Duration::from_secs(3600)).await;

                assert_eq!(held.booted.state(), ConnectionState::Stopped, "{case}");
                assert_eq!(held.tries.count(), tries, "{case}: a try after the Disconnect");
                let left = (held.booted.block(), held.booted.target());
                assert_eq!(left, (CoverPresence::Absent, Target::Off), "{case}");
                held.booted.stop().await;
            });
        }
    }
}

#[skuld::test]
fn a_change_that_the_connection_is_not_made_from_ends_no_try() {
    for which in [Try::Retry, Try::Restart] {
        for unrelated in [
            SettingsChange::AddServers(vec![server("more", "127.0.0.1", 8400)]),
            SettingsChange::DeleteServer { id: "other".into() },
            SettingsChange::SetOnStartup(StartupBehavior::AlwaysConnect),
            select("test-id"),
            block_example(),
        ] {
            let case = format!("{which:?}, {unrelated:?}");
            one_thread().block_on(async {
                let mut held = Held::in_a(which, Phase::BeforeTheStart).await;

                change(&mut held.client, unrelated).await;
                let (waited, _) = held.connects().await;

                assert!(!held.gave_way(waited), "{case}");
                held.booted.stop().await;
            });
        }
    }
}

/// The command line gave its whole config.
#[skuld::test]
fn a_change_ends_no_try_of_a_connection_with_a_config_of_its_own() {
    one_thread().block_on(async {
        let (proxy, _tries) = Tries::of_a_failing_proxy();
        let booted = Starting::new("settings-explicit-try", proxy).boot_on_a_paused_clock();
        let clock = FrozenClock::of_a_paused_one();
        booted.until(|| matches!(booted.need(), Need::Retry(_))).await;
        let_starts_work(&booted);
        lockdown_state::set_enabled(&CoverLock::acquire(booted.dir.path()), true, None).unwrap();
        let lock = CoverLock::acquire(booted.dir.path());
        clock.advance(Duration::from_secs(5)).await;
        while booted.manager.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }

        let mut client = TestClient::without_socket(booted.router.clone()).await;
        for new in one_server() {
            change(&mut client, new).await;
        }
        drop((lock, clock));
        let connected = || booted.state() == ConnectionState::Connected;
        booted.soon("connected", connected).await;

        assert_eq!(booted.routing.admissions.lock().unwrap().len(), 1);
        booted.stop().await;
    });
}

/// It takes effect at the next connect.
#[skuld::test]
fn a_change_during_the_first_connect_of_the_person_does_not_end_it() {
    one_thread().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let starting = Starting::new("settings-first-connect", proxy);
        target::apply(starting.dir.path(), &crate::test_support::OWN, |_| Target::Off).unwrap();
        save_settings(starting.dir.path(), one_server());
        let more = vec![server("other", "127.0.0.1", 8399)];
        save_settings(starting.dir.path(), [SettingsChange::AddServers(more)]);
        let booted = starting.boot_on_a_paused_clock();
        let mut person = TestClient::without_socket(booted.router.clone()).await;
        let connect =
            tokio::spawn(
                async move { consume(post_start_from(&mut person, &SessionSource::Settings, "A").await).await },
            );
        connecting.await.expect("the connect is under way");

        let mut client = TestClient::without_socket(booted.router.clone()).await;
        change(&mut client, select("other")).await;
        gate.notify_one();

        assert_eq!(connect.await.unwrap(), 200);
        drop(booted.manager.lock().await);
        assert_eq!((booted.state(), booted.stops()), (ConnectionState::Connected, 0));
        assert_eq!(booted.proxy.start_calls.load(Ordering::SeqCst), 1);
        booted.stop().await;
    });
}

/// A connection that is made takes them at its next connect, also if a try made it a moment before.
#[skuld::test]
fn a_change_right_after_a_try_has_connected_ends_nothing() {
    for which in [Try::Retry, Try::Restart] {
        one_thread().block_on(async {
            let mut held = Held::in_a(which, Phase::BeforeTheStart).await;
            match which {
                Try::Retry => held.lock = None,
                Try::Restart => held.clock.as_ref().unwrap().advance(A_WAIT).await,
            }
            held.booted.until(|| held.is_connected()).await;
            let stops = held.booted.stops();

            change(&mut held.client, select("other")).await;
            let (_, port) = held.connects().await;
            tokio::time::sleep(Duration::from_secs(3600)).await;

            assert_eq!(port, 8388, "{which:?}");
            assert_eq!(held.booted.stops(), stops, "{which:?}");
            assert_eq!(held.booted.state(), ConnectionState::Connected, "{which:?}");
            held.booted.stop().await;
        });
    }
}
