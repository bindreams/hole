use std::sync::atomic::Ordering;

use futures::poll;
use hole_common::protocol::ConnectionState;
use tun_engine::routing::CoverPresence;

use super::super::proxy_manager_tests::{
    covered_now, current_thread_rt, forwarder_config, test_config, watched_manager, DnsManager, MockProxy, MockRouting,
    Watched,
};
use super::*;
use crate::reconciler::net_step::RestartCause;
use crate::target::{self, Target};
use crate::test_support::mock_dns::{FailKind, MockDns};
use crate::test_support::socks5_dns_upstream::Socks5DnsUpstream;
use crate::test_support::upstream::{hold_next_read, over_ipv4, ReadOn};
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

/// The computer may take for ever to say its default routes.
#[skuld::test]
fn a_start_does_not_wait_for_its_look_at_the_network() {
    for started_by in [StartedBy::Person, StartedBy::Boot] {
        for fails in [false, true] {
            let case = format!("{started_by:?}, fails: {fails}");
            current_thread_rt().block_on(async {
                let dir = tempfile::tempdir().unwrap();
                target_records::save(dir.path(), &connected(), None).unwrap();
                let (mut pm, watched) = watched_manager(
                    MockProxy::new(),
                    MockRouting::new(dir.path().to_path_buf()),
                    MockDns::new(),
                    false,
                );
                watched.proxy.fail_start.store(fails, Ordering::SeqCst);
                let (_held, reading) = hold_next_read(&watched.routing);
                tokio::time::pause();
                let begun = Instant::now();

                let connecting = pm.begin_connecting();
                let source = explicit(&test_config());
                let start = pm.start_begun(connecting, &source, Coverage::Uncovered, started_by, never_cancelled());
                let mut start = Box::pin(start);
                assert!(poll!(start.as_mut()).is_pending(), "setup: {case}");
                assert_eq!(reading.await, Ok(ReadOn::OwnThread), "{case}");
                let started = start.as_mut().await;
                drop(start);

                assert_eq!(started.is_err(), fails, "{case}: {started:?}");
                // A paused clock moves only to end a wait.
                assert_eq!(begun.elapsed(), Duration::ZERO, "{case}");
                pm.disconnect_and_open(|_| {}).await.unwrap();
            });
        }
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
        (LookEnds::AfterTheRoutesChanged, NetStep::Wait),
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
fn a_network_that_changes_while_a_tunnel_is_made_is_noticed_also_if_the_look_before_it_hangs() {
    current_thread_rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), &connected(), None).unwrap();
        let (mut pm, watched) = watched_manager(
            MockProxy::new(),
            MockRouting::new(dir.path().to_path_buf()),
            MockDns::new(),
            false,
        );
        let (_held, reading) = hold_next_read(&watched.routing);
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
        assert!(poll!(start.as_mut()).is_pending(), "setup");
        reading.await.unwrap();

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
    for _ in 0..failures {
        start_at_boot(&mut pm, &explicit(&test_config())).await;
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
        assert_eq!(pm.next_step(&Network::UNREAD), NetStep::Rest);
        assert_eq!(pm.pace.wait(), Duration::from_secs(40), "it has only begun");

        tokio::time::advance(HOLDS_AFTER).await;
        assert_eq!(pm.next_step(&Network::UNREAD), NetStep::Rest);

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
        assert_eq!(pm.pace.wait(), Duration::from_secs(5), "a Disconnect begins anew");
    });
}

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// The wait that would follow the next failure.
    pub(crate) fn next_wait(&self) -> Duration {
        self.pace.wait()
    }
}
