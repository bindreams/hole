//! What a start does about a standing cover that is already in force, before it asks for anything over the network.

// `CancellationToken::new` is the test harness's root signal here, as in `proxy_manager_tests.rs` (clippy.toml's
// "Bridge cancellation contract" carve-out).
#![allow(clippy::disallowed_methods)]

use super::proxy_manager_tests::{rt, test_config, MockProxy, MockRouting, MockRoutingState};
use super::*;
use crate::dns::forwarder::UpstreamCause;
use crate::lifecycle::Lifecycle;
use crate::own_group::own_group_tests::HeldLookup;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use tun_engine::routing::failclosed::lockdown_state;
use tun_engine::RoutingError;

/// Answers no lookup. Counts them, and keeps how many admissions the first one came after.
struct LookupLog {
    routing: Arc<MockRoutingState>,
    lookups: AtomicU32,
    admissions_before: Mutex<Option<u32>>,
}

#[async_trait::async_trait]
impl crate::dns::bootstrap::DohQuerier for LookupLog {
    async fn query(&self, _server: IpAddr, _wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let admissions = self.routing.admissions.load(Ordering::SeqCst);
        self.admissions_before.lock().unwrap().get_or_insert(admissions);
        Err(UpstreamCause::Unreachable)
    }
}

struct Fixture {
    pm: ProxyManager<MockProxy, MockRouting>,
    routing: Arc<MockRoutingState>,
    lookup: Arc<LookupLog>,
    config: ProxyConfig,
    _dir: tempfile::TempDir,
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
    let mut pm = ProxyManager::new(MockProxy::new(), routing);
    pm.set_bootstrap_querier_for_test(lookup.clone());
    let mut config = test_config();
    config.server.server = "server.example".into();
    Fixture {
        pm,
        routing: state,
        lookup,
        config,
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
        assert_eq!(f.pm.last_error(), Some(err.to_string().as_str()));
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
            f.pm.start_cancellable(&f.config, Coverage::Uncovered, token)
                .await
                .unwrap_err();
        assert!(matches!(err, ProxyError::Cancelled), "got {err:?}");
        assert_eq!(f.routing.admissions.load(Ordering::SeqCst), 1);
        assert_eq!(f.lookup.lookups.load(Ordering::SeqCst), 0);
        assert_eq!(f.pm.last_error(), None);
    });
}

/// A Disconnect ends every start through its token.
#[skuld::test]
fn a_stop_ends_a_start_that_waits_for_the_group() {
    rt().block_on(async {
        let f = fixture(true);
        let mut lookup = HeldLookup::new(f._dir.path());
        let mut pm = f.pm.with_own_group(lookup.own_group.clone());
        let lifecycle = Lifecycle::new(CancellationToken::new());
        let token = lifecycle.admit_start().unwrap();
        let mut start = std::pin::pin!(pm.start_cancellable(&f.config, Coverage::Uncovered, token));
        tokio::select! {
            biased;
            under_lock = lookup.begun.recv() => assert_eq!(under_lock, Some(false), "asked under the cover lock"),
            ended = &mut start => panic!("the start did not wait for the group: {ended:?}"),
        }

        lifecycle.stop_starts();
        let ended = start
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));

        assert!(
            matches!(ended, std::task::Poll::Ready(Err(ProxyError::Cancelled))),
            "{ended:?}"
        );
        assert_eq!(f.routing.admissions.load(Ordering::SeqCst), 0);
    });
}

/// Each try is made under the cover lock, so none of them looks the group up.
#[skuld::test]
fn a_repeated_admission_asks_for_the_group_once() {
    rt().block_on(async {
        let f = fixture(true);
        let mut lookup = HeldLookup::new(f._dir.path());
        drop(lookup.end);
        let mut pm = f.pm.with_own_group(lookup.own_group.clone());
        let changed = || (None, RoutingError::RulesChanged);
        f.routing
            .admission_failures
            .lock()
            .unwrap()
            .extend([changed(), changed()]);

        pm.start(&f.config).await.unwrap_err();

        assert_eq!(
            f.routing.admissions.load(Ordering::SeqCst),
            3,
            "guard: two tries failed"
        );
        let mut asked = Vec::new();
        while let Ok(under_lock) = lookup.begun.try_recv() {
            asked.push(under_lock);
        }
        assert_eq!(asked, [false]);
    });
}

/// The standing cover replaces the rules in force, and with them the permit that a refresh added meanwhile.
#[skuld::test]
fn a_group_made_during_a_start_is_let_out_by_its_standing_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        lockdown_state::set_enabled(&routing.lock_covers(), true, None).unwrap();
        let state = routing.state();
        let lookup = HeldLookup::new(dir.path());
        lookup.end.send(None).unwrap();
        let end = lookup.end;
        let proxy = MockProxy::new().with_start_hook(move || end.send(Some(501)).unwrap());
        let mut pm = ProxyManager::new(proxy, routing).with_own_group(lookup.own_group);

        pm.start(&test_config()).await.unwrap();

        assert_eq!(*state.last_lockdown_own_group.lock().unwrap(), Some(Some(501)));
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
