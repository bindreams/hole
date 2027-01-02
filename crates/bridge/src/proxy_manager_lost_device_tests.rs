//! A start whose TUN device the operating system removes under it. `MockTun` states what each open comes to, and every
//! device it opens has a LUID of its own, so a test can tell which device a phase worked on.
#![allow(clippy::disallowed_methods)] // the test's own root token; see clippy.toml

use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use hole_common::protocol::ProxyConfig;
use tracing_subscriber::filter::LevelFilter;
use tun_engine::routing::failclosed::lockdown_state;
use tun_engine::routing::CoverPresence;
use tun_engine::EngineEnd;

use super::proxy_manager_tests::{
    covered_now, rt, test_config, MockProxy, MockProxyState, MockRouting, MockRoutingState,
};
use super::*;
use crate::dispatcher::DriverExit;
use crate::test_support::explicit;
use crate::test_support::log_capture::capture;
use crate::test_support::mock_dns::{FailKind, MockDns, MockDnsState, MOCK_DNS_FAILURE};
use crate::test_support::mock_tun::{Fate, InterfaceState, MockTun, MockTunState};
use crate::test_support::socks5_dns_upstream::Socks5DnsUpstream;

/// A manager over the fakes, with the kill switch on or off, and what the fakes saw.
struct Rig {
    pm: ProxyManager<MockProxy, MockRouting, MockDns>,
    config: ProxyConfig,
    tun: Arc<MockTunState>,
    routing: Arc<MockRoutingState>,
    dns: Arc<MockDnsState>,
    proxy: Arc<MockProxyState>,
    _dir: tempfile::TempDir,
    _upstream: Socks5DnsUpstream,
}

impl Rig {
    async fn new(tun: MockTun, kill_switch: bool) -> Self {
        Self::over(tun, kill_switch, |routing| routing).await
    }

    async fn over(tun: MockTun, kill_switch: bool, routing: impl FnOnce(MockRouting) -> MockRouting) -> Self {
        let dir = tempfile::tempdir().unwrap();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), kill_switch, None).unwrap();
        let upstream = Socks5DnsUpstream::bind().await.unwrap();
        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec!["198.51.100.53".parse().unwrap()];

        let (proxy, dns) = (MockProxy::new(), MockDns::new());
        let routing = routing(MockRouting::new(dir.path().to_path_buf()));
        Self {
            tun: tun.state(),
            routing: routing.state(),
            dns: dns.state_handle(),
            proxy: proxy.state_handle(),
            pm: ProxyManager::new_with_dns(proxy, routing, dns, tun, OwnGroup::unneeded()),
            config,
            _dir: dir,
            _upstream: upstream,
        }
    }

    /// A person's own Connect.
    async fn connect(&mut self, cancel: CancellationToken) -> Result<(), ProxyError> {
        self.pm
            .start_cancellable(&explicit(&self.config), Coverage::Uncovered, cancel)
            .await
    }

    /// The LUID of the device that open number `nth` opened.
    fn device(&self, nth: usize) -> u64 {
        self.tun.identity(nth).luid()
    }

    fn block_releases(&self) -> u32 {
        self.routing.lockdown_disengage_calls.load(Ordering::SeqCst)
    }

    fn block_presence(&self) -> CoverPresence {
        *self.routing.cover_presence.lock().unwrap()
    }

    async fn disconnect(&mut self) {
        self.pm.disconnect_and_open(|_| {}).await.unwrap();
    }
}

/// Keeps what `of` gives at each open, first to last.
fn at_each_open<T: Send + 'static>(tun: &MockTunState, of: impl Fn() -> T + Send + 'static) -> Arc<Mutex<Vec<T>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&seen);
    tun.on_open(move || keep.lock().unwrap().push(of()));
    seen
}

// A Connect goes on ===================================================================================================

#[skuld::test]
fn a_device_lost_during_the_open_starts_again_and_commits() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::with_fates([Fate::LostDuringOpen], Fate::Opens), false).await;

        let started = rig.connect(CancellationToken::new()).await;

        assert!(started.is_ok(), "{started:?}");
        assert_eq!(rig.pm.state(), ProxyState::Running);
        assert_eq!(rig.tun.opens(), 2);
        assert_eq!(rig.routing.install_luids(), [rig.device(1)]);
        assert_eq!(rig.pm.last_error(), None, "the user is told of nothing");
        rig.disconnect().await;
    });
}

/// What `started` comes to while `script` runs beside it. Fails when the start ends before the script does.
async fn beside<T>(started: impl Future<Output = T>, script: impl Future<Output = ()>) -> T {
    let mut started = std::pin::pin!(started);
    tokio::select! {
        biased;
        () = script => {}
        _ = &mut started => panic!("the start ended before it did what the test waits for"),
    }
    started.await
}

/// The adapter goes while the last phase runs, and the engine may notice only once the start waits for the interface.
/// Whether that phase then succeeds or fails, the session it would make has no tunnel.
#[skuld::test]
fn an_adapter_gone_before_the_commit_starts_again() {
    for the_engine_has_ended in [false, true] {
        for last_phase in [None, Some(FailKind::Io)] {
            rt().block_on(async {
                let case = format!("engine ended: {the_engine_has_ended}, last phase fails: {last_phase:?}");
                let mut rig = Rig::new(MockTun::new(), false).await;
                let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
                let (entered, go) = dns.hold_next(last_phase);

                let started = beside(rig.connect(CancellationToken::new()), async {
                    entered.await.unwrap();
                    tun.set_interface(0, InterfaceState::Ipv4Gone);
                    if the_engine_has_ended {
                        tun.end_engine(0, EngineEnd::AdapterLost).await;
                        go.send(()).unwrap();
                    } else {
                        go.send(()).unwrap();
                        tun.interface_is_missed(0).await;
                        tun.end_engine(0, EngineEnd::AdapterLost).await;
                    }
                })
                .await;

                assert!(started.is_ok(), "{case}: {started:?}");
                assert_eq!(tun.opens(), 2, "{case}");
                assert_eq!(rig.pm.state(), ProxyState::Running, "{case}");
                rig.disconnect().await;
            });
        }
    }
}

/// Windows takes the address first: the interface is still there when the start finds the address gone.
#[skuld::test]
fn an_adapter_whose_address_goes_before_its_interface_starts_again() {
    for last_phase in [None, Some(FailKind::Io)] {
        rt().block_on(async {
            let case = format!("last phase fails: {last_phase:?}");
            let mut rig = Rig::new(MockTun::new(), false).await;
            let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
            let (entered, go) = dns.hold_next(last_phase);

            let started = beside(rig.connect(CancellationToken::new()), async {
                entered.await.unwrap();
                tun.set_interface(0, InterfaceState::Ipv4WithoutAddress);
                go.send(()).unwrap();
                tun.interface_is_missed(0).await;
                tun.end_engine(0, EngineEnd::AdapterLost).await;
            })
            .await;

            assert!(started.is_ok(), "{case}: {started:?}");
            assert_eq!(tun.opens(), 2, "{case}");
            rig.disconnect().await;
        });
    }
}

/// The session goes on, so the adapter is not lost and its IPv4 interface is there.
#[skuld::test]
fn a_phase_that_fails_while_the_address_stays_away_keeps_its_own_error() {
    one_thread().block_on(async {
        let mut rig = Rig::new(MockTun::new(), false).await;
        let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
        let (entered, go) = dns.hold_next(Some(FailKind::Io));

        let (started, ()) = tokio::join!(rig.connect(CancellationToken::new()), async {
            entered.await.unwrap();
            tun.set_interface(0, InterfaceState::Ipv4WithoutAddress);
            tokio::time::pause();
            go.send(()).unwrap();
        });

        assert!(matches!(started, Err(ProxyError::Runtime(_))), "{started:?}");
        assert_eq!(tun.opens(), 1);
    });
}

#[skuld::test]
fn a_device_lost_between_the_open_and_the_routes_starts_again() {
    for first in [Fate::OpensGone, Fate::OpensEnded] {
        rt().block_on(async {
            let mut rig = Rig::new(MockTun::with_fates([first], Fate::Opens), false).await;
            // While the engine runs, only the add of a route finds no interface.
            rig.routing
                .lose_next_tun
                .store(first == Fate::OpensGone, Ordering::SeqCst);

            let tun = Arc::clone(&rig.tun);
            let started = beside(rig.connect(CancellationToken::new()), async {
                if first == Fate::OpensGone {
                    tun.opens_reach(1).await;
                    tun.interface_is_missed(0).await;
                    tun.end_engine(0, EngineEnd::AdapterLost).await;
                }
            })
            .await;

            assert!(started.is_ok(), "{first:?}: {started:?}");
            assert_eq!(rig.tun.opens(), 2, "{first:?}");
            assert_eq!(rig.routing.install_luids(), [rig.device(1)], "{first:?}");
            rig.disconnect().await;
        });
    }
}

/// The LUID of a closed device can name another adapter, so the block must never let that one out.
#[skuld::test]
fn a_device_that_closes_after_the_routes_gets_no_block_and_no_dns() {
    for kill_switch in [true, false] {
        rt().block_on(async {
            let mut rig = Rig::new(MockTun::new(), kill_switch).await;
            let tun = Arc::clone(&rig.tun);
            rig.routing
                .after_next_install(move || tun.close_device(0, EngineEnd::AdapterLost));

            let started = rig.connect(CancellationToken::new()).await;

            assert!(started.is_ok(), "kill switch {kill_switch}: {started:?}");
            assert_eq!(rig.tun.opens(), 2, "kill switch {kill_switch}");
            let only_the_second = [rig.device(1)];
            assert_eq!(
                rig.routing.install_luids(),
                [rig.device(0), rig.device(1)],
                "HARNESS: the first device closes once its routes are in"
            );
            let blocks = rig.routing.lockdown_luids();
            assert_eq!(
                blocks,
                only_the_second[..usize::from(kill_switch)],
                "kill switch {kill_switch}"
            );
            let dns: Vec<u64> = rig.dns.calls().iter().map(|call| call.luid).collect();
            assert_eq!(dns, only_the_second, "kill switch {kill_switch}");
            rig.disconnect().await;
        });
    }
}

/// The block waits while another program changes the firewall rules, and each try is for a device that is open then.
#[skuld::test]
fn a_device_that_closes_while_the_block_waits_gets_none() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), true).await;
        rig.routing.changed_rules.lock().unwrap().push(None);
        let tun = Arc::clone(&rig.tun);
        rig.routing
            .on_next_cover_install(move || tun.close_device(0, EngineEnd::AdapterLost));

        let started = rig.connect(CancellationToken::new()).await;

        assert!(started.is_ok(), "{started:?}");
        assert_eq!(rig.tun.opens(), 2);
        assert_eq!(rig.routing.lockdown_luids(), [rig.device(1)]);
        rig.disconnect().await;
    });
}

// Between the runs ====================================================================================================

/// The first run held everything a start can hold.
#[skuld::test]
fn everything_a_run_held_is_released_before_the_next() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), false).await;
        let (tun, dns, routing) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns), Arc::clone(&rig.routing));
        dns.log_drops_to(Arc::clone(&routing.events));
        rig.proxy.log_drops_to(Arc::clone(&routing.events));
        let released = at_each_open(&tun, move || routing.events.lock().unwrap().clone());
        let (entered, go) = dns.hold_next(None);

        let (started, ()) = tokio::join!(rig.connect(CancellationToken::new()), async {
            entered.await.unwrap();
            tun.end_engine(0, EngineEnd::AdapterLost).await;
            go.send(()).unwrap();
        });

        assert!(started.is_ok(), "{started:?}");
        assert_eq!(
            *released.lock().unwrap(),
            [vec![], vec!["dns", "routes", "proxy", "bypass"]]
        );
        rig.disconnect().await;
    });
}

/// The kill switch is on, and the block was up when the device went: a run without a session is a failed connect.
#[skuld::test]
fn the_block_of_a_lost_device_is_lifted_before_the_next_run() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), true).await;
        let (tun, routing) = (Arc::clone(&rig.tun), Arc::clone(&rig.routing));
        let seen = Arc::clone(&routing);
        let blocks = at_each_open(&tun, move || {
            let presence = *seen.cover_presence.lock().unwrap();
            (presence, seen.lockdown_disengage_calls.load(Ordering::SeqCst))
        });
        routing.on_next_cover_install(move || tun.close_device(0, EngineEnd::AdapterLost));

        let started = rig.connect(CancellationToken::new()).await;

        assert!(started.is_ok(), "{started:?}");
        assert_eq!(
            *blocks.lock().unwrap(),
            [(CoverPresence::Absent, 0), (CoverPresence::Absent, 1)],
            "the block at each open"
        );
        assert_eq!(rig.routing.lockdown_luids(), [rig.device(0), rig.device(1)]);
        assert_eq!(rig.block_presence(), CoverPresence::Live, "connected");

        rig.disconnect().await;
        assert_eq!(rig.block_presence(), CoverPresence::Absent);
    });
}

/// The block of a covered start with the kill switch off.
#[skuld::test]
fn a_covered_start_keeps_its_block_between_the_runs() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::with_fates([Fate::LostDuringOpen], Fate::Opens), false).await;
        let seen = Arc::clone(&rig.routing);
        let blocks = at_each_open(&rig.tun, move || {
            (
                seen.cover_engage_calls.load(Ordering::SeqCst),
                seen.cover_disengage_calls.load(Ordering::SeqCst),
            )
        });

        let started = rig
            .pm
            .start_cancellable(&explicit(&rig.config), covered_now(&rig.pm), CancellationToken::new())
            .await;

        assert!(started.is_ok(), "{started:?}");
        assert_eq!(*blocks.lock().unwrap(), [(1, 0), (1, 0)]);
        assert_eq!(rig.routing.cover_disengage_calls.load(Ordering::SeqCst), 1, "connected");
        rig.disconnect().await;
    });
}

// How it ends =========================================================================================================

#[skuld::test]
fn a_disconnect_ends_a_start_that_keeps_losing_its_device() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::with_fates([], Fate::LostDuringOpen), false).await;
        let tun = Arc::clone(&rig.tun);
        let cancel = CancellationToken::new();

        let (ended, lost_before) = {
            let start = rig.connect(cancel.clone());
            tokio::pin!(start);
            tokio::select! {
                biased;
                ended = &mut start => panic!("ended before the Disconnect, after {} devices: {ended:?}", tun.opens()),
                () = tun.opens_reach(3) => {}
            }
            cancel.cancel();
            let lost_before = tun.opens();
            tokio::select! {
                biased;
                ended = &mut start => (ended, lost_before),
                () = tun.opens_reach(lost_before + 2) => panic!("the start opens devices after the Disconnect"),
            }
        };

        assert!(matches!(ended, Err(ProxyError::Cancelled)), "{ended:?}");
        assert!(tun.opens() <= lost_before + 1, "{} {lost_before}", tun.opens());
        assert_eq!(rig.pm.state(), ProxyState::Stopped);
        let stopped = rig.proxy.stop_calls.load(Ordering::SeqCst);
        assert_eq!(rig.proxy.start_calls.load(Ordering::SeqCst), stopped);
    });
}

/// An engine fault is not a lost device: starting again could repeat it for ever.
#[skuld::test]
fn an_engine_that_ends_over_its_adapter_fails_the_start() {
    for (panics, expected) in [
        (false, DriverExit::Drained(EngineEnd::ReadFailed)),
        (true, DriverExit::Panicked),
    ] {
        for last_phase in [None, Some(FailKind::Io)] {
            rt().block_on(async {
                let case = format!("panics: {panics}, last phase fails: {last_phase:?}");
                let mut rig = Rig::new(MockTun::new(), false).await;
                let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
                let (entered, go) = dns.hold_next(last_phase);

                let (started, ()) = tokio::join!(rig.connect(CancellationToken::new()), async {
                    entered.await.unwrap();
                    match panics {
                        true => tun.break_engine(0).await,
                        false => tun.end_engine(0, EngineEnd::ReadFailed).await,
                    }
                    go.send(()).unwrap();
                });

                assert!(
                    matches!(started, Err(ProxyError::EngineStopped(exit)) if exit == expected),
                    "{case}: {started:?}"
                );
                assert_eq!(tun.opens(), 1, "{case}");
                assert_eq!(rig.pm.state(), ProxyState::Stopped, "{case}");
            });
        }
    }
}

/// `ProxyError::EngineStopped` sends its reader to the log for the reason.
#[skuld::test]
fn why_the_engine_stopped_is_logged() {
    for last_phase in [None, Some(FailKind::Io)] {
        let (logs, _guard) = capture(LevelFilter::WARN);
        one_thread().block_on(async {
            let mut rig = Rig::new(MockTun::new(), false).await;
            let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
            let (entered, go) = dns.hold_next(last_phase);

            let (started, ()) = tokio::join!(rig.connect(CancellationToken::new()), async {
                entered.await.unwrap();
                tun.end_engine(0, EngineEnd::DeviceClosed).await;
                go.send(()).unwrap();
            });

            assert!(matches!(started, Err(ProxyError::EngineStopped(_))), "{started:?}");
        });
        let logs = logs.snapshot_string();
        assert!(
            logs.contains("DeviceClosed"),
            "last phase fails: {last_phase:?}: {logs}"
        );
        assert_eq!(logs.contains(MOCK_DNS_FAILURE), last_phase.is_some(), "{logs}");
    }
}

/// The phases that need the device find it closed, and the start still fails with what closed it.
#[skuld::test]
fn a_device_that_closes_over_its_adapter_fails_the_start() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), true).await;
        let tun = Arc::clone(&rig.tun);
        rig.routing
            .after_next_install(move || tun.close_device(0, EngineEnd::ReadFailed));

        let started = rig.connect(CancellationToken::new()).await;

        assert!(
            matches!(
                started,
                Err(ProxyError::EngineStopped(DriverExit::Drained(EngineEnd::ReadFailed)))
            ),
            "{started:?}"
        );
        assert_eq!(rig.tun.opens(), 1);
        assert!(rig.routing.lockdown_luids().is_empty());
    });
}

/// A runtime whose clock a test can pause, which it can on one thread only.
fn one_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A program or a policy switched IPv4 off for the adapter: the next one would get none either.
#[skuld::test]
fn a_phase_that_fails_while_ipv4_stays_away_fails_the_start_for_that() {
    one_thread().block_on(async {
        let mut rig = Rig::new(MockTun::new(), false).await;
        let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
        let (entered, go) = dns.hold_next(Some(FailKind::Io));

        let (started, ()) = tokio::join!(rig.connect(CancellationToken::new()), async {
            entered.await.unwrap();
            tun.set_interface(0, InterfaceState::Ipv4Gone);
            tokio::time::pause();
            go.send(()).unwrap();
        });

        assert!(matches!(started, Err(ProxyError::NoIpv4)), "{started:?}");
        assert_eq!(tun.opens(), 1);
        assert_eq!(rig.pm.state(), ProxyState::Stopped);
    });
}

/// Every phase succeeded, and an interface that the open set up went away since. Its address and its routes went with
/// it, whether or not it is back.
#[skuld::test]
fn a_start_does_not_commit_over_an_interface_that_was_away() {
    use InterfaceState::{Ipv4Gone, Ipv4WithoutAddress, Ipv6Gone};
    for (before_the_look, during_the_wait) in [
        (Ipv4WithoutAddress, None),
        (Ipv4Gone, Some(Ipv4WithoutAddress)),
        (Ipv4Gone, None),
        (Ipv6Gone, None),
    ] {
        one_thread().block_on(async {
            let case = format!("{before_the_look:?}, then {during_the_wait:?}");
            let mut rig = Rig::new(MockTun::new(), false).await;
            let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
            let (entered, go) = dns.hold_next(None);

            let started = beside(rig.connect(CancellationToken::new()), async {
                entered.await.unwrap();
                tun.set_interface(0, before_the_look);
                tokio::time::pause();
                go.send(()).unwrap();
                if let Some(state) = during_the_wait {
                    tun.interface_is_missed(0).await;
                    tun.set_interface(0, state);
                }
            })
            .await;

            assert!(matches!(started, Err(ProxyError::AddressTaken)), "{case}: {started:?}");
            assert_eq!(tun.opens(), 1, "{case}: not tried again");
            assert_eq!(rig.pm.state(), ProxyState::Stopped, "{case}");
        });
    }
}

#[skuld::test]
fn an_interface_that_comes_back_leaves_a_failed_phase_its_own_error() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), false).await;
        let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
        let (entered, go) = dns.hold_next(Some(FailKind::Io));

        let started = beside(rig.connect(CancellationToken::new()), async {
            entered.await.unwrap();
            tun.set_interface(0, InterfaceState::Ipv4Gone);
            go.send(()).unwrap();
            tun.interface_is_missed(0).await;
            tun.set_interface(0, InterfaceState::Ipv4WithoutAddress);
        })
        .await;

        assert!(matches!(started, Err(ProxyError::Runtime(_))), "{started:?}");
        assert_eq!(tun.opens(), 1);
    });
}

/// The adapter can take seconds to come, and a person can give up on it meanwhile.
#[skuld::test]
fn a_disconnect_ends_the_opening_of_the_device() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::with_fates([Fate::WaitsForCancel], Fate::Opens), false).await;
        let tun = Arc::clone(&rig.tun);
        let cancel = CancellationToken::new();

        let started = beside(rig.connect(cancel.clone()), async {
            tun.opens_reach(1).await;
            cancel.cancel();
        })
        .await;

        assert!(matches!(started, Err(ProxyError::Cancelled)), "{started:?}");
        assert_eq!(tun.opens(), 1);
        assert_eq!(rig.pm.state(), ProxyState::Stopped);
        assert_eq!(rig.pm.last_error(), None, "the person asked for it");
        assert_eq!(rig.proxy.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(rig.proxy.stop_calls.load(Ordering::SeqCst), 1);
        assert!(rig.routing.install_luids().is_empty());
    });
}

/// A Disconnect hides the failure from the person, not from the log.
#[skuld::test]
fn a_phase_that_fails_before_the_disconnect_is_logged() {
    let (logs, _guard) = capture(LevelFilter::WARN);
    one_thread().block_on(async {
        let mut rig = Rig::new(MockTun::new(), false).await;
        let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
        let (entered, go) = dns.hold_next(Some(FailKind::Io));
        let cancel = CancellationToken::new();

        let started = beside(rig.connect(cancel.clone()), async {
            entered.await.unwrap();
            tun.set_interface(0, InterfaceState::Ipv4Gone);
            go.send(()).unwrap();
            tun.interface_is_missed(0).await;
            cancel.cancel();
        })
        .await;

        assert!(matches!(started, Err(ProxyError::Cancelled)), "{started:?}");
    });
    let logs = logs.snapshot_string();
    assert!(logs.contains(MOCK_DNS_FAILURE), "{logs}");
}

#[skuld::test]
fn a_disconnect_ends_the_wait_for_an_interface() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), false).await;
        let (tun, dns) = (Arc::clone(&rig.tun), Arc::clone(&rig.dns));
        let (entered, go) = dns.hold_next(None);
        let cancel = CancellationToken::new();

        let started = beside(rig.connect(cancel.clone()), async {
            entered.await.unwrap();
            tun.set_interface(0, InterfaceState::Ipv4Gone);
            go.send(()).unwrap();
            tun.interface_is_missed(0).await;
            cancel.cancel();
        })
        .await;

        assert!(matches!(started, Err(ProxyError::Cancelled)), "{started:?}");
        assert_eq!(tun.opens(), 1);
    });
}

#[skuld::test]
fn a_phase_that_fails_over_its_adapter_is_not_tried_again() {
    for the_route_add_finds_no_interface in [false, true] {
        rt().block_on(async {
            let case = format!("the route add finds no interface: {the_route_add_finds_no_interface}");
            let mut rig = Rig::new(MockTun::new(), false).await;
            let dns = Arc::clone(&rig.dns);
            let (_entered, go) = dns.hold_next(Some(FailKind::Io));
            go.send(()).unwrap();
            rig.routing
                .lose_next_tun
                .store(the_route_add_finds_no_interface, Ordering::SeqCst);

            let started = rig.connect(CancellationToken::new()).await;

            match (the_route_add_finds_no_interface, &started) {
                (false, Err(ProxyError::Runtime(_))) => {}
                (true, Err(ProxyError::RouteSetup(_))) => {}
                _ => panic!("{case}: {started:?}"),
            }
            assert_eq!(rig.tun.opens(), 1, "{case}");
        });
    }
}

#[skuld::test]
fn another_open_failure_is_not_tried_again() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::with_fates([Fate::Fails], Fate::Opens), false).await;

        let started = rig.connect(CancellationToken::new()).await;

        assert!(matches!(started, Err(ProxyError::Runtime(_))), "{started:?}");
        assert_eq!(rig.tun.opens(), 1);
    });
}

/// The route is gone by the time of a second run, which would connect.
#[skuld::test]
fn a_start_over_a_leftover_route_is_not_tried_again() {
    rt().block_on(async {
        let leftover = vec![tun_engine::routing::RouteId::ServerBypass];
        let mut rig = Rig::over(MockTun::new(), false, |routing| routing.with_leftover(leftover)).await;

        let started = rig.connect(CancellationToken::new()).await;

        assert!(matches!(started, Err(ProxyError::LeftoverRoutes(_))), "{started:?}");
        assert_eq!(rig.tun.opens(), 0);
    });
}

/// A boot connect does not start again: no person waits for it.
#[skuld::test]
fn a_start_at_boot_hands_the_lost_device_back() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), true).await;
        let tun = Arc::clone(&rig.tun);
        rig.routing
            .on_next_cover_install(move || tun.close_device(0, EngineEnd::AdapterLost));

        let connecting = rig.pm.begin_connecting();
        let started = rig
            .pm
            .start_begun(
                connecting,
                &explicit(&rig.config),
                Coverage::Uncovered,
                StartedBy::Boot,
                CancellationToken::new(),
            )
            .await;

        assert!(matches!(started, Err(ProxyError::DeviceLost(_))), "{started:?}");
        assert_eq!(rig.tun.opens(), 1);
        assert_eq!(rig.block_releases(), 1, "no connection is on record");
        assert!(rig.pm.last_error().is_some());
    });
}

// What the device is opened for =======================================================================================

#[skuld::test]
fn the_tunnel_is_opened_for_the_session_of_the_config() {
    rt().block_on(async {
        let mut rig = Rig::new(MockTun::new(), false).await;

        rig.connect(CancellationToken::new()).await.unwrap();

        let server = format!(
            "{}:{}",
            rig.config.server.server.expose(),
            rig.config.server.server_port
        );
        rig.tun.with_spec(0, |spec| {
            assert_eq!(spec.local_port, rig.config.local_port);
            assert_eq!(spec.own_server.to_string(), server);
            assert_eq!(spec.bypass.ipv4_index, Some(7), "the machine's default interface");
            assert_eq!(spec.bypass.ipv6_index, None);
            assert_eq!(spec.plugin_name, None);
            assert!(spec.plugin_supports_udp, "no plugin: the raw SOCKS5 path carries UDP");
            assert!(spec.local_dns_endpoint.is_some(), "DNS is on");
        });
        rig.disconnect().await;
    });
}
