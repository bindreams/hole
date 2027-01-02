//! What a start does about a standing cover that is already in force, before it asks for anything over the network.

// `CancellationToken::new` is the test harness's root signal here, as in `proxy_manager_tests.rs` (clippy.toml's
// "Bridge cancellation contract" carve-out).
#![allow(clippy::disallowed_methods)]

use super::proxy_manager_tests::{rt, test_config, MockProxy, MockRouting, MockRoutingState};
use super::*;
use crate::dns::forwarder::UpstreamCause;
use crate::own_group::own_group_tests::{group_made_later, group_never_made, group_taken, programs_named};
use crate::test_support::mock_tun::MockTun;
use hole_common::config::ServerEntry;
use hole_common::protocol::SessionSource;
use hole_common::settings::SettingsChange;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use tun_engine::routing::failclosed::{lockdown_state, OwnPrograms};
use tun_engine::routing::{CoverRecovery, Recovery};
use tun_engine::RoutingError;

/// Answers no lookup. Counts them, and keeps how many admissions the first one came after.
struct LookupLog {
    routing: Arc<MockRoutingState>,
    lookups: AtomicU32,
    admissions_before: Mutex<Option<usize>>,
}

#[async_trait::async_trait]
impl crate::dns::bootstrap::DohQuerier for LookupLog {
    async fn query(&self, _server: IpAddr, _wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let admissions = self.routing.admissions.lock().unwrap().len();
        self.admissions_before.lock().unwrap().get_or_insert(admissions);
        Err(UpstreamCause::Unreachable)
    }
}

struct Fixture {
    pm: ProxyManager<MockProxy, MockRouting>,
    routing: Arc<MockRoutingState>,
    lookup: Arc<LookupLog>,
    config: ProxyConfig,
    /// Where the manager's plugins are: not beside the test program, as with the default source.
    plugins: tempfile::TempDir,
    _dir: tempfile::TempDir,
}

impl Fixture {
    /// What an admission must be told of.
    fn own_programs(&self) -> Option<OwnPrograms> {
        programs_named(Some(501), Some(self.plugins.path()))
    }
}

/// A manager with the kill switch on or off, and a server given by name.
fn fixture(kill_switch: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    lockdown_state::set_enabled(&routing.lock_covers(), kill_switch, None).unwrap();
    let state = routing.state();
    let lookup = Arc::new(LookupLog {
        routing: Arc::clone(&state),
        lookups: AtomicU32::new(0),
        admissions_before: Mutex::new(None),
    });
    let plugins = tempfile::tempdir().unwrap();
    let source = PluginSource::Explicit {
        dir: plugins.path().canonicalize().unwrap(),
    };
    let mut pm =
        ProxyManager::new(MockProxy::new(), routing, MockTun::new(), group_taken(501)).with_plugin_source(source);
    pm.set_bootstrap_querier_for_test(lookup.clone());
    let mut config = test_config();
    config.server.server = "server.example".into();
    Fixture {
        pm,
        routing: state,
        lookup,
        config,
        plugins,
        _dir: dir,
    }
}

/// The lookup of a named server goes out of the machine, so a cover left by an earlier run must let it out first.
#[skuld::test]
fn a_start_admits_its_own_traffic_before_it_looks_the_server_up() {
    rt().block_on(async {
        let mut f = fixture(true);

        let err = f.pm.start(&f.config).await.unwrap_err();

        assert!(
            matches!(err, ProxyError::DohBootstrap(_)),
            "guard: the start got to the lookup: {err:?}"
        );
        assert_eq!(*f.lookup.admissions_before.lock().unwrap(), Some(1));
        assert_eq!(*f.routing.admissions.lock().unwrap(), [f.own_programs()]);
    });
}

/// What a recovery that measured `presence` and decided on `action` says.
fn recovery(action: CoverRecovery, presence: CoverPresence) -> Recovery {
    Recovery {
        action,
        record_intent_on: false,
        presence,
    }
}

/// The bridge is not serving yet, and the start it makes at boot, if any, comes later: a block that names no program of
/// Hole's would stop everything it does until then.
#[skuld::test]
fn a_recovery_that_finds_a_live_cover_admits_holes_own_traffic() {
    use CoverPresence::{Absent, Live, Recorded};
    let cases = [
        (CoverRecovery::Adopt, Live, 1),
        (CoverRecovery::Adopt, Recorded { os_answered: true }, 0),
        (CoverRecovery::Adopt, Recorded { os_answered: false }, 0),
        (CoverRecovery::Sweep, Live, 0),
        (CoverRecovery::Noop, Absent, 0),
    ];
    rt().block_on(async {
        for (action, presence, admissions) in cases {
            let f = fixture(true);
            let own = f.own_programs();
            let pm = Arc::new(tokio::sync::Mutex::new(f.pm));

            crate::route_recovery::recover_and_record(&pm, move |_, _, _| recovery(action, presence)).await;

            assert_eq!(
                *f.routing.admissions.lock().unwrap(),
                vec![own; admissions],
                "({action:?}, {presence:?})"
            );
        }
    });
}

/// The bridge serves an Unblock only after its recovery, so it does not wait there for another program's changes.
#[skuld::test]
fn a_recovery_tries_the_admission_once_and_keeps_what_it_knows() {
    rt().block_on(async {
        for failure in [
            RoutingError::RouteSetup("mock admission failure".into()),
            RoutingError::RulesChanged,
        ] {
            let f = fixture(true);
            f.routing.admission_failures.lock().unwrap().push((None, failure));
            let pm = Arc::new(tokio::sync::Mutex::new(f.pm));

            crate::route_recovery::recover_and_record(&pm, |_, _, _| {
                recovery(CoverRecovery::Adopt, CoverPresence::Live)
            })
            .await;

            assert_eq!(f.routing.admissions.lock().unwrap().len(), 1);
            assert_eq!(pm.lock().await.known_lockdown(), KnownLockdown::SeenOn);
        }
    });
}

#[skuld::test]
fn a_boot_admits_holes_own_traffic_before_it_looks_the_server_up() {
    rt().block_on(async {
        let f = fixture(true);
        let connect = crate::target::Target::Connected {
            source: SessionSource::Explicit(Box::new(f.config)),
        };
        crate::test_support::target_records::save(f._dir.path(), &connect, None).unwrap();
        *f.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
        let pm = Arc::new(tokio::sync::Mutex::new(f.pm));

        let left_plugins = crate::boot::end_left_plugins(f._dir.path()).await;
        let root = CancellationToken::new();
        let lifecycle = crate::lifecycle::Lifecycle::new(root.clone(), crate::test_support::stated_boot::first_start());
        let recover = |_: &std::path::Path, _, _: Option<&tun_engine::routing::state::BootId>| {
            recovery(CoverRecovery::Adopt, CoverPresence::Live)
        };
        let serve = crate::test_support::stated_boot::stop_after_the_start(&pm, &root);
        crate::boot::recover_then_reconcile_with(&pm, &lifecycle, left_plugins, serve, recover).await;

        assert_eq!(
            *f.lookup.admissions_before.lock().unwrap(),
            Some(2),
            "the recovery's and the start's"
        );
    });
}

#[skuld::test]
fn a_start_whose_admission_fails_looks_nothing_up_and_releases_nothing() {
    rt().block_on(async {
        let mut f = fixture(true);
        let refused = || RoutingError::RouteSetup("mock admission failure".into());
        f.routing.admission_failures.lock().unwrap().push((None, refused()));

        let err = f.pm.start(&f.config).await.unwrap_err();

        assert!(err.to_string().contains("mock admission failure"), "{err}");
        assert_eq!(f.pm.last_error(), Some(err.to_string()));
        assert_eq!(f.lookup.lookups.load(Ordering::SeqCst), 0);
        assert_eq!(f.routing.release_all_calls.load(Ordering::SeqCst), 0);
        assert_eq!(f.pm.state(), ProxyState::Stopped);
    });
}

/// Another program changing the firewall rules under the admission costs another try, until it goes through or the
/// start is cancelled.
#[skuld::test]
fn a_start_repeats_an_admission_that_the_rules_changed_under() {
    rt().block_on(async {
        let mut f = fixture(true);
        let changed = |cancelled| (cancelled, RoutingError::RulesChanged);
        f.routing
            .admission_failures
            .lock()
            .unwrap()
            .extend([changed(None), changed(None)]);
        f.pm.start(&f.config).await.unwrap_err();
        assert_eq!(*f.lookup.admissions_before.lock().unwrap(), Some(3));

        let mut f = fixture(true);
        let token = CancellationToken::new();
        // The last entry comes first; the other one is left for a try that must not happen.
        f.routing
            .admission_failures
            .lock()
            .unwrap()
            .extend([changed(None), changed(Some(token.clone()))]);
        let err =
            f.pm.start_cancellable(&SessionSource::Explicit(Box::new(f.config)), Coverage::Uncovered, token)
                .await
                .unwrap_err();
        assert!(matches!(err, ProxyError::Cancelled), "got {err:?}");
        assert_eq!(f.routing.admissions.lock().unwrap().len(), 1);
        assert_eq!(f.lookup.lookups.load(Ordering::SeqCst), 0);
        assert_eq!(f.pm.last_error(), None);
    });
}

/// While another program keeps changing the rules a start stands still, and the log must say why, once.
#[skuld::test]
fn a_wait_for_the_rules_is_logged_when_it_begins() {
    let writer = crate::test_support::log_capture::VecWriter::new();
    let subscriber = tracing_subscriber::fmt().with_writer(writer.clone()).finish();
    let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
    rt().block_on(async {
        let mut failures = Vec::from([const { RoutingError::RulesChanged }; 3]);
        let never = CancellationToken::new();
        let held = until_rules_hold(&never, || failures.pop().map_or(Ok(()), Err));
        held.await.unwrap();
    });
    let log = writer.snapshot_string();
    assert_eq!(
        log.matches("another program changed the firewall rules").count(),
        1,
        "{log}"
    );
}

/// The standing cover replaces the rules in force, and with them the permit that a refresh added meanwhile.
#[skuld::test]
fn a_group_made_during_a_start_is_let_out_by_its_standing_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        lockdown_state::set_enabled(&routing.lock_covers(), true, None).unwrap();
        let state = routing.state();
        let (own_group, make) = group_made_later(501);
        let proxy = MockProxy::new().with_start_hook(make);
        let mut pm = ProxyManager::new(proxy, routing, MockTun::new(), own_group);

        pm.start(&test_config()).await.unwrap();

        assert_eq!(
            *state.last_lockdown_own.lock().unwrap(),
            Some(programs_named(Some(501), None))
        );
    });
}

/// Between the routes and their standing cover traffic can leave in the clear, so that must not last as long as a
/// lookup.
#[skuld::test]
fn a_start_looks_for_the_group_before_its_routes_go_in() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        lockdown_state::set_enabled(&routing.lock_covers(), true, None).unwrap();
        let state = routing.state();
        // Of each look: how many route installs had begun.
        let looks = Arc::new(Mutex::new(Vec::new()));
        let own_group = group_never_made({
            let (looks, state) = (Arc::clone(&looks), Arc::clone(&state));
            move || looks.lock().unwrap().push(state.install_calls.load(Ordering::SeqCst))
        });
        looks.lock().unwrap().clear();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), own_group);

        pm.start(&test_config()).await.unwrap();

        let looks = looks.lock().unwrap().clone();
        assert!(!looks.is_empty(), "the start looked for the group");
        assert!(looks.iter().all(|installs| *installs == 0), "{looks:?}");
        assert_eq!(
            state.install_calls.load(Ordering::SeqCst),
            1,
            "guard: the routes went in"
        );
    });
}

/// The group is for the kill switch alone.
#[skuld::test]
fn a_start_with_the_kill_switch_off_looks_for_no_group() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let looks = Arc::new(AtomicU32::new(0));
        let own_group = group_never_made({
            let looks = Arc::clone(&looks);
            move || {
                looks.fetch_add(1, Ordering::SeqCst);
            }
        });
        let before = looks.load(Ordering::SeqCst);
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), own_group);

        pm.start(&test_config()).await.unwrap();

        assert_eq!(looks.load(Ordering::SeqCst), before);
    });
}

/// With the kill switch off no tunnel's ruleset follows, so the start has no cover to bring up to date.
#[skuld::test]
fn a_start_with_the_kill_switch_off_admits_nothing() {
    rt().block_on(async {
        let mut f = fixture(false);
        f.pm.start(&f.config).await.unwrap_err();
        assert_eq!(*f.lookup.admissions_before.lock().unwrap(), Some(0));
    });
}

/// The block that goes up for a restart is made while the old session runs, and the restart can lead to another server.
#[skuld::test]
fn a_restart_to_another_server_lets_its_plugin_out_before_the_old_session_ends() {
    rt().block_on(async {
        let mut f = fixture(false);
        let ex_ray = f.plugins.path().join(format!("ex-ray{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(ex_ray, "never run: the lookup comes first").unwrap();
        let old = test_config().server;
        let new = ServerEntry {
            id: "other".into(),
            server_port: 8399,
            plugin: Some("ex-ray".into()),
            ..f.config.server.clone()
        };
        let select_new = SettingsChange::SelectServer { id: new.id.clone() };
        let settings = f.pm.settings_handle();
        for change in [
            SettingsChange::AddServers(vec![old, new]),
            SettingsChange::SetDnsEnabled(false),
        ] {
            settings.apply_change(change).unwrap();
        }
        let token = CancellationToken::new();
        f.pm.start_cancellable(&SessionSource::Settings, Coverage::Uncovered, token.clone())
            .await
            .unwrap();
        f.pm.turn_lockdown_on(|| false).unwrap();
        settings.apply_change(select_new).unwrap();
        let (let_out, routing) = (Arc::new(Mutex::new(None)), Arc::clone(&f.routing));
        let kept = Arc::clone(&let_out);
        *f.routing.on_teardown.lock().unwrap() = Some(Box::new(move || {
            *kept.lock().unwrap() = routing.last_lockdown_own.lock().unwrap().clone();
        }));

        let err = f.pm.try_again(None, token).await.unwrap_err();

        assert!(matches!(err, ProxyError::DohBootstrap(_)), "{err:?}");
        assert_eq!(
            *let_out.lock().unwrap(),
            Some(f.own_programs()),
            "as the old session ends"
        );
        assert_eq!(*f.routing.admissions.lock().unwrap(), [f.own_programs()]);
        assert_eq!(*f.lookup.admissions_before.lock().unwrap(), Some(1));
    });
}
