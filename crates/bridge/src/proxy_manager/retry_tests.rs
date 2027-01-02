use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use futures::poll;
use hole_common::protocol::ConnectionState;
use hole_common::settings::SettingsChange;
use tun_engine::routing::CoverPresence;
use tun_engine::EngineEnd;

use super::super::proxy_manager_tests::{
    covered_now, current_thread_rt, forwarder_config, test_config, watched_manager, DnsManager, MockProxy,
    MockProxyState, MockRouting, MockRoutingState, Watched,
};
use super::*;
use crate::own_group::OwnGroup;
use crate::reconciler::net_step::RestartCause;
use crate::target::{self, Target};
use crate::test_support::mock_dns::{FailKind, MockDns};
use crate::test_support::mock_tun::{MockTun, MockTunState};
use crate::test_support::socks5_dns_upstream::Socks5DnsUpstream;
use crate::test_support::upstream::{hold_next_read, over_ipv4, HeldRead, ReadOn};
use crate::test_support::{explicit, rt, target_records};

fn never_cancelled() -> CancellationToken {
    #[allow(clippy::disallowed_methods)]
    // Test-side token; production tokens are children of the process's root.
    CancellationToken::new()
}

/// The first start of a bridge for a connected target.
async fn start_at_boot(pm: &mut DnsManager, source: &SessionSource) {
    let connecting = pm.begin_connecting();
    let _ = pm
        .start_begun(
            connecting,
            source,
            Coverage::Uncovered,
            StartedBy::Boot,
            never_cancelled(),
        )
        .await;
}

fn over(default_routes: Upstream) -> Network {
    Network {
        default_routes: Some(default_routes),
        server_enters_tun: false,
    }
}

// The look at the network =============================================================================================

/// Which of a start's two looks at the default routes the computer does not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hangs {
    /// The one that begins with the start.
    First,
    /// The one just before the start changes a route.
    Second,
}

/// A manager whose saved target is connected.
fn connected_manager() -> (DnsManager, Watched, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    target_records::save(dir.path(), &connected(), None).unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let (pm, watched) = watched_manager(MockProxy::new(), routing, MockDns::new(), false);
    (pm, watched, dir)
}

/// Keeps a paused clock from its jump to the next timer while something off the runtime is awaited.
async fn keep_busy() -> std::convert::Infallible {
    loop {
        tokio::task::yield_now().await;
    }
}

/// Runs `start` until the look that `hangs` is under way.
async fn run_to_the_look(
    hangs: Hangs,
    watched: &Watched,
    network: &NetworkReader<MockRouting>,
    start: &mut (impl Future<Output = Result<(), ProxyError>> + Unpin),
) -> HeldRead {
    let first = (hangs == Hangs::First).then(|| hold_next_read(&watched.routing));
    assert!(poll!(&mut *start).is_pending(), "setup");
    let (held, mut reading) = match first {
        Some(first) => first,
        None => {
            tokio::select! {
                () = network.ended() => {}
                never = keep_busy() => match never {},
            }
            hold_next_read(&watched.routing)
        }
    };
    tokio::select! {
        biased;
        on = &mut reading => assert_eq!(on, Ok(ReadOn::OwnThread), "{hangs:?}"),
        ended = start => panic!("{hangs:?}: it did not wait for the look on {:?}: {ended:?}", reading.try_recv()),
        never = keep_busy() => match never {},
    }
    held
}

/// Runs `start` until it waits for a look at the network.
async fn waits_for_a_look(
    network: &NetworkReader<MockRouting>,
    start: &mut (impl Future<Output = Result<(), ProxyError>> + Unpin),
) {
    let waited_for = async {
        while !network.is_waited_for() {
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        biased;
        ended = start => panic!("it waited for no look: {ended:?}"),
        () = waited_for => {}
    }
}

/// The computer may take for ever to say its default routes.
#[skuld::test]
fn a_start_goes_on_without_a_look_at_the_network_that_hangs() {
    for hangs in [Hangs::Second, Hangs::First] {
        for (started_by, fails) in [
            (StartedBy::Person, false),
            (StartedBy::Person, true),
            (StartedBy::Boot, false),
            (StartedBy::Boot, true),
        ] {
            let case = format!("{hangs:?}, {started_by:?}, fails: {fails}");
            current_thread_rt().block_on(async {
                let (mut pm, watched, _dir) = connected_manager();
                watched.proxy.fail_start.store(fails, Ordering::SeqCst);
                let network = pm.network_reader_handle();
                tokio::time::pause();
                let begun = Instant::now();

                let connecting = pm.begin_connecting();
                let source = explicit(&test_config());
                let start = pm.start_begun(connecting, &source, Coverage::Uncovered, started_by, never_cancelled());
                let mut start = Box::pin(start);
                let _held = run_to_the_look(hangs, &watched, &network, &mut start).await;
                let started = start.as_mut().await;
                drop(start);

                assert_eq!(started.is_err(), fails, "{case}: {started:?}");
                // A paused clock moves only to end a wait.
                assert_eq!(begun.elapsed().as_secs(), 10, "{case}");
                if !fails {
                    let expected = match hangs {
                        // Nothing is known of the network from before the start.
                        Hangs::First => NetStep::Rest,
                        Hangs::Second => NetStep::RestartAfresh(RestartCause::Network),
                    };
                    assert_eq!(pm.next_step(&over(over_ipv4(8))), expected, "{case}");
                }
                pm.disconnect_and_open(|_| {}).await.unwrap();
            });
        }
    }
}

#[skuld::test]
fn a_cancel_ends_a_start_whose_look_at_the_network_hangs() {
    for hangs in [Hangs::Second, Hangs::First] {
        current_thread_rt().block_on(async {
            let (mut pm, watched, _dir) = connected_manager();
            let network = pm.network_reader_handle();
            tokio::time::pause();
            let begun = Instant::now();
            let (connecting, cancel) = (pm.begin_connecting(), never_cancelled());
            let source = explicit(&test_config());
            let start = pm.start_begun(
                connecting,
                &source,
                Coverage::Uncovered,
                StartedBy::Person,
                cancel.clone(),
            );
            let mut start = Box::pin(start);
            let _held = run_to_the_look(hangs, &watched, &network, &mut start).await;
            waits_for_a_look(&network, &mut start).await;

            cancel.cancel();
            let ended = start.as_mut().await;
            drop(start);

            assert!(matches!(ended, Err(ProxyError::Cancelled)), "{hangs:?}: {ended:?}");
            assert_eq!(begun.elapsed(), Duration::ZERO, "{hangs:?}");
            assert_eq!(watched.routing.install_calls.load(Ordering::SeqCst), 0, "{hangs:?}");
        });
    }
}

/// Starts at boot over network 7, and lets the look at it end as `when` says. Returns what the driver does once the start
/// has failed and the network is another one.
async fn step_after_a_look_that_ends(when: LookEnds) -> NetStep {
    let dir = tempfile::tempdir().unwrap();
    target_records::save(dir.path(), &connected(), None).unwrap();
    let upstream = Socks5DnsUpstream::bind().await.unwrap();
    let (mut pm, watched) = watched_manager(
        MockProxy::new(),
        MockRouting::new(dir.path().to_path_buf()),
        MockDns::new().fail_with(FailKind::Io),
        false,
    );
    let network = pm.network_reader_handle();
    let (held, reading) = hold_next_read(&watched.routing);
    // The start gets no further than its read of the settings, which wants a thread of the pool.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let pool = tokio::task::spawn_blocking(move || released.recv().is_err());
    let connecting = pm.begin_connecting();
    let source = explicit(&forwarder_config(upstream.port()));
    let start = pm.start_begun(
        connecting,
        &source,
        Coverage::Uncovered,
        StartedBy::Boot,
        never_cancelled(),
    );
    let mut start = Box::pin(start);
    assert!(poll!(start.as_mut()).is_pending());
    match when {
        LookEnds::BeforeTheRoutesChange => {
            drop(held);
            network.ended().await;
        }
        LookEnds::AfterTheRoutesChanged => {
            // The start can only go by that look.
            reading.await.unwrap();
            *watched.routing.upstream.lock().unwrap() = None;
            let network = network.clone();
            watched.routing.after_next_install(move || {
                drop(held);
                while network.is_under_way() {
                    std::thread::yield_now();
                }
            });
        }
    }
    drop(release);
    pool.await.unwrap();
    match when {
        LookEnds::BeforeTheRoutesChange => {}
        LookEnds::AfterTheRoutesChanged => {
            waits_for_a_look(&network, &mut start).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(11)).await;
            tokio::time::resume();
        }
    }

    start.as_mut().await.unwrap_err();
    drop(start);

    assert_eq!(watched.routing.install_calls.load(Ordering::SeqCst), 1);
    assert!(!network.is_under_way());
    pm.next_step(&over(over_ipv4(8)))
}

#[derive(Debug, Clone, Copy)]
enum LookEnds {
    BeforeTheRoutesChange,
    AfterTheRoutesChanged,
}

/// What a look finds beside Hole's own routes is not known to be the computer's.
#[skuld::test]
fn a_network_that_changes_during_a_start_is_noticed_if_the_look_ended_before_the_start_changed_a_route() {
    for (when, expected) in [
        (LookEnds::BeforeTheRoutesChange, NetStep::StartAfresh),
        (LookEnds::AfterTheRoutesChanged, NetStep::AwaitPace),
    ] {
        let one_pool_thread = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let step = one_pool_thread.block_on(step_after_a_look_that_ends(when));
        assert_eq!(step, expected, "{when:?}");
    }
}

/// The look that began with the start is no help then, and the first one after it would find the later network alone.
#[skuld::test]
fn a_network_that_changes_while_a_tunnel_is_made_is_noticed_also_if_the_look_before_it_is_late() {
    current_thread_rt().block_on(async {
        let (mut pm, watched, _dir) = connected_manager();
        let network = pm.network_reader_handle();
        let connecting = pm.begin_connecting();
        let source = explicit(&test_config());
        let start = pm.start_begun(
            connecting,
            &source,
            Coverage::Uncovered,
            StartedBy::Boot,
            never_cancelled(),
        );
        let mut start = Box::pin(start);
        let held = run_to_the_look(Hangs::First, &watched, &network, &mut start).await;
        waits_for_a_look(&network, &mut start).await;

        drop(held);
        start.as_mut().await.unwrap();
        drop(start);

        let step = pm.next_step(&over(over_ipv4(8)));
        assert_eq!(step, NetStep::RestartAfresh(RestartCause::Network));
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

// A start that was cancelled ==========================================================================================

/// The next try that is published, and the wait after the next failure.
fn tries_to_come(pm: &DnsManager) -> (Option<NextTry>, Duration) {
    (pm.retry.as_ref().map(|retry| retry.published.next()), pm.pace.wait())
}

fn cancelled() -> CancellationToken {
    let token = never_cancelled();
    token.cancel();
    token
}

/// Whoever cancelled it says whether the connection is still wanted.
#[skuld::test]
fn a_cancelled_start_leaves_the_tries_as_they_were() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), &connected(), None).unwrap();
        let (mut pm, _watched) = watched_manager(
            MockProxy::failing_start(),
            MockRouting::new(dir.path().to_path_buf()),
            MockDns::new(),
            false,
        );
        let source = explicit(&test_config());

        let person = pm.start_cancellable(&source, Coverage::Uncovered, cancelled()).await;
        assert!(matches!(person, Err(ProxyError::Cancelled)), "{person:?}");
        assert_eq!(tries_to_come(&pm), (None, Duration::from_secs(5)));

        start_at_boot(&mut pm, &source).await;
        let before = tries_to_come(&pm);
        assert_eq!(before.1, Duration::from_secs(10), "setup: one has failed");
        let again = pm.try_again(None, cancelled()).await;
        assert!(matches!(again, Err(ProxyError::Cancelled)), "{again:?}");
        assert_eq!(tries_to_come(&pm), before);
    });
}

// The block ===========================================================================================================

/// A manager with the kill switch on, whose starts fail after their block is up.
struct Blocking {
    pm: DnsManager,
    watched: Watched,
    source: SessionSource,
    dir: tempfile::TempDir,
    _upstream: Socks5DnsUpstream,
}

impl Blocking {
    async fn over(target: &Target) -> Self {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), target, None).unwrap();
        let upstream = Socks5DnsUpstream::bind().await.unwrap();
        let (pm, watched) = watched_manager(
            MockProxy::new(),
            MockRouting::new(dir.path().to_path_buf()),
            MockDns::new().fail_with(FailKind::Io),
            true,
        );
        Self {
            pm,
            watched,
            source: explicit(&forwarder_config(upstream.port())),
            dir,
            _upstream: upstream,
        }
    }

    /// Blocks put up, and whether one is there.
    fn block(&self) -> (u32, CoverPresence) {
        let engaged = self.watched.routing.lockdown_engage_calls.load(Ordering::SeqCst);
        (engaged, *self.watched.routing.cover_presence.lock().unwrap())
    }
}

fn connected() -> Target {
    Target::Connected {
        source: explicit(&test_config()),
    }
}

#[skuld::test]
fn a_retry_that_fails_after_the_block_went_up_keeps_it() {
    rt().block_on(async {
        let mut bridge = Blocking::over(&connected()).await;
        let source = bridge.source.clone();
        start_at_boot(&mut bridge.pm, &source).await;
        assert_eq!(bridge.block(), (1, CoverPresence::Live));

        bridge.pm.try_again(None, never_cancelled()).await.unwrap_err();

        assert_eq!(bridge.block(), (2, CoverPresence::Live));
        let lifted = bridge.watched.routing.lockdown_disengage_calls.load(Ordering::SeqCst);
        assert_eq!(lifted, 0, "the network was open between the tries");

        bridge.pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(bridge.block().1, CoverPresence::Absent, "a Disconnect lifts it");
    });
}

/// The record does not name a connection that could not be saved, nor one over an Unblock since. It is tried all the same.
#[skuld::test]
fn a_retry_keeps_its_block_whatever_the_record_says() {
    rt().block_on(async {
        for target in [Target::Off, Target::Unreadable] {
            let mut bridge = Blocking::over(&connected()).await;
            let source = bridge.source.clone();
            start_at_boot(&mut bridge.pm, &source).await;
            match target {
                Target::Off => target_records::save(bridge.dir.path(), &Target::Off, None).unwrap(),
                _ => std::fs::write(bridge.dir.path().join(target::STATE_FILE_NAME), "no record").unwrap(),
            }

            bridge.pm.try_again(None, never_cancelled()).await.unwrap_err();

            assert_eq!(bridge.block(), (2, CoverPresence::Live), "{target:?}");
            bridge.pm.disconnect_and_open(|_| {}).await.unwrap();
        }
    });
}

/// It promised that the computer is not open before it is connected.
#[skuld::test]
fn a_retry_of_a_covered_start_keeps_its_block() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), &connected(), None).unwrap();
        let (mut pm, watched) = watched_manager(
            MockProxy::failing_start(),
            MockRouting::new(dir.path().to_path_buf()),
            MockDns::new(),
            false,
        );
        let covered = covered_now(&pm);
        let source = explicit(&test_config());
        pm.start_cancellable(&source, covered, never_cancelled())
            .await
            .unwrap_err();
        assert!(pm.connection.blocked_until_connected(), "setup");

        pm.try_again(None, never_cancelled()).await.unwrap_err();

        assert!(pm.connection.blocked_until_connected());
        let lifted = watched.routing.cover_disengage_calls.load(Ordering::SeqCst);
        assert_eq!(lifted, 0, "the network was open between the tries");
    });
}

/// No connection is on record until it is made, and an unreadable record gives no leave to block.
#[skuld::test]
fn a_first_connect_that_fails_releases_its_block() {
    rt().block_on(async {
        for target in [Target::Off, Target::Unreadable] {
            let mut bridge = Blocking::over(&target).await;
            if target == Target::Unreadable {
                std::fs::write(bridge.dir.path().join(target::STATE_FILE_NAME), "no record").unwrap();
            }

            let source = bridge.source.clone();
            let started = bridge
                .pm
                .start_cancellable(&source, Coverage::Uncovered, never_cancelled())
                .await;

            assert!(started.is_err(), "{target:?}");
            assert_eq!(bridge.block(), (1, CoverPresence::Absent), "{target:?}");
            assert_eq!(bridge.pm.connection.report().state, ConnectionState::Stopped);
        }
    });
}

/// A manager that has connected with the kill switch off, and then had it turned on.
struct LockedDownLate {
    pm: DnsManager,
    proxy: Arc<MockProxyState>,
    routing: Arc<MockRoutingState>,
    tun: Arc<MockTunState>,
    _dir: tempfile::TempDir,
}

async fn locked_down_while_connected() -> LockedDownLate {
    locked_down_while_connected_from(&explicit(&test_config())).await
}

async fn locked_down_while_connected_from(source: &SessionSource) -> LockedDownLate {
    let dir = tempfile::tempdir().unwrap();
    target_records::save(dir.path(), &connected(), None).unwrap();
    let (mock_proxy, mock_routing) = (MockProxy::new(), MockRouting::new(dir.path().to_path_buf()));
    let (proxy, routing) = (mock_proxy.state_handle(), mock_routing.state());
    let mock_tun = MockTun::new();
    let tun = mock_tun.state();
    let mut pm = ProxyManager::new_with_dns(mock_proxy, mock_routing, MockDns::new(), mock_tun, OwnGroup::unneeded());
    let settings = pm.settings_handle();
    for change in [
        SettingsChange::AddServers(vec![test_config().server]),
        SettingsChange::SetDnsEnabled(false),
    ] {
        settings.apply_change(change).unwrap();
    }
    start_at_boot(&mut pm, source).await;
    pm.turn_lockdown_on(|| false).unwrap();
    LockedDownLate {
        pm,
        proxy,
        routing,
        tun,
        _dir: dir,
    }
}

/// Another program keeps changing the firewall rules, so the block goes up for as long as the restart may run.
#[skuld::test]
fn a_cancel_while_the_block_of_a_restart_goes_up_leaves_the_session() {
    rt().block_on(async {
        let LockedDownLate {
            mut pm,
            proxy,
            routing,
            _dir,
            ..
        } = locked_down_while_connected().await;
        let cancel = never_cancelled();
        *routing.changed_rules.lock().unwrap() = vec![Some(cancel.clone())];

        let again = pm.try_again(Some(over_ipv4(8)), cancel).await;

        assert!(matches!(again, Err(ProxyError::Cancelled)), "{again:?}");
        assert_eq!(pm.connection.report().state, ConnectionState::Connected);
        assert_eq!(proxy.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(pm.pace.wait(), Duration::from_secs(5), "no try has failed");
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// The last moment at which the try can still give way: its routes are in.
#[skuld::test]
fn new_settings_as_a_try_succeeds_end_it_and_keep_the_block() {
    rt().block_on(async {
        for (source, ended) in [(SessionSource::Settings, true), (explicit(&test_config()), false)] {
            let LockedDownLate {
                mut pm,
                proxy,
                routing,
                _dir,
                ..
            } = locked_down_while_connected_from(&source).await;
            let connection = pm.connection.clone();
            routing.after_next_install(move || connection.end_replaceable_try());

            let again = pm.try_again(Some(over_ipv4(8)), never_cancelled()).await;

            assert_eq!(matches!(again, Err(ProxyError::Cancelled)), ended, "{again:?}");
            assert_eq!(pm.retry.is_some(), ended, "it is tried again");
            assert_eq!(*routing.cover_presence.lock().unwrap(), CoverPresence::Live);
            assert_eq!(routing.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
            let stops = proxy.stop_calls.load(Ordering::SeqCst);
            assert_eq!(
                stops,
                if ended { 2 } else { 1 },
                "what the ended try had started is gone"
            );
            pm.disconnect_and_open(|_| {}).await.unwrap();
        }
    });
}

/// It keeps no traffic in, and a block needs a device to let out.
#[skuld::test]
fn a_session_whose_device_is_closed_is_made_again_without_a_block() {
    rt().block_on(async {
        let LockedDownLate {
            mut pm,
            routing,
            tun,
            _dir,
            ..
        } = locked_down_while_connected().await;
        tun.end_engine(0, EngineEnd::AdapterLost).await;

        pm.try_again(Some(over_ipv4(8)), never_cancelled()).await.unwrap();

        assert_eq!(routing.lockdown_luids(), [tun.identity(1).luid()]);
        assert_eq!(*routing.cover_presence.lock().unwrap(), CoverPresence::Live);
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// Two are refused in any order, whichever of them read the count first.
#[skuld::test]
fn of_the_connects_refused_during_the_tries_the_newest_counts() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let (mut pm, _watched) = watched_manager(
            MockProxy::failing_start(),
            MockRouting::new(dir.path().to_path_buf()),
            MockDns::new(),
            false,
        );
        start_at_boot(&mut pm, &explicit(&test_config())).await;

        for unblocks in [1, 0] {
            pm.save_later_success(unblocks);
        }

        assert_eq!(pm.unsaved(), Some(Unsaved { unblocks: 1 }));
    });
}

// The pace ============================================================================================================

/// A manager whose first `failures` starts at boot failed, and the next one connected.
async fn connected_after(failures: u32) -> (DnsManager, Watched, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (mut pm, watched) = watched_manager(
        MockProxy::failing_start(),
        MockRouting::new(dir.path().to_path_buf()),
        MockDns::new(),
        false,
    );
    start_at_boot(&mut pm, &explicit(&test_config())).await;
    for _ in 1..failures {
        pm.try_again(None, never_cancelled()).await.unwrap_err();
    }
    watched.proxy.fail_start.store(false, Ordering::SeqCst);
    pm.try_again(None, never_cancelled()).await.unwrap();
    assert!(pm.retry.is_none());
    (pm, watched, dir)
}

/// One that is made and lost at once would else be made every 5 s.
#[skuld::test]
fn a_connection_resets_the_pace_only_once_it_holds() {
    current_thread_rt().block_on(async {
        let (mut pm, _watched, _dir) = connected_after(3).await;
        tokio::time::pause();
        assert_eq!(pm.next_step(&over(over_ipv4(7))), NetStep::Rest);
        assert_eq!(pm.pace.wait(), Duration::from_secs(40), "it has only begun");

        tokio::time::advance(HOLDS_AFTER).await;
        assert_eq!(pm.next_step(&Network::UNREAD), NetStep::Unread);
        assert_eq!(pm.pace.wait(), Duration::from_secs(40), "nobody knows whether it holds");
        assert_eq!(pm.next_step(&over(over_ipv4(7))), NetStep::Rest);

        assert_eq!(pm.pace.wait(), Duration::from_secs(5));
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// Whoever asks for its health ends it, and until then it is not made anew either.
#[skuld::test]
fn a_dead_session_does_not_hold() {
    current_thread_rt().block_on(async {
        let (mut pm, watched, _dir) = connected_after(3).await;
        watched.proxy.crashed.store(true, Ordering::SeqCst);
        tokio::time::pause();
        tokio::time::advance(HOLDS_AFTER).await;

        assert_eq!(pm.next_step(&over(over_ipv4(8))), NetStep::Rest);

        assert_eq!(pm.pace.wait(), Duration::from_secs(40));
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// The wait that would follow the next failure.
    pub(crate) fn next_wait(&self) -> Duration {
        self.pace.wait()
    }
}
