use std::pin::pin;
use std::sync::atomic::Ordering;
use std::task::Poll;

use futures::poll;
use hole_common::protocol::ConnectionState;
use tun_engine::routing::CoverPresence;

use super::super::proxy_manager_tests::{
    forwarder_config, test_config, watched_manager, DnsManager, MockProxy, MockRouting, Watched,
};
use super::*;
use crate::target::{self, Target};
use crate::test_support::mock_dns::{FailKind, MockDns};
use crate::test_support::socks5_dns_upstream::Socks5DnsUpstream;
use crate::test_support::upstream::hold_next_read;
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

// The look at the network =============================================================================================

/// The computer may take for ever to say its default routes.
#[skuld::test]
fn a_cancelled_start_does_not_wait_for_its_look_at_the_network() {
    for started_by in [StartedBy::Person, StartedBy::Boot] {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::new(),
                MockRouting::new(dir.path().to_path_buf()),
                MockDns::new(),
                false,
            );
            let (_held, reading) = hold_next_read(&watched.routing);
            let (source, cancel) = (explicit(&test_config()), never_cancelled());
            let connecting = pm.begin_connecting();
            let start = pm.start_begun(connecting, &source, Coverage::Uncovered, started_by, cancel.clone());
            let mut start = pin!(start);
            tokio::select! {
                biased;
                _ = &mut start => panic!("{started_by:?}: it did not look"),
                on = reading => drop(on.unwrap()),
            }

            cancel.cancel();

            let ended = poll!(start.as_mut());
            assert!(
                matches!(ended, Poll::Ready(Err(ProxyError::Cancelled))),
                "{started_by:?}: {ended:?}"
            );
            assert_eq!(watched.proxy.start_calls.load(Ordering::SeqCst), 0, "{started_by:?}");
        });
    }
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
    rt().block_on(async {
        let (mut pm, _watched, _dir) = connected_after(3).await;
        assert_eq!(pm.pace.wait(), Duration::from_secs(40));

        pm.session_holds();

        assert_eq!(pm.pace.wait(), Duration::from_secs(5));
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn a_dead_session_does_not_hold() {
    rt().block_on(async {
        let (mut pm, watched, _dir) = connected_after(3).await;
        watched.proxy.crashed.store(true, Ordering::SeqCst);

        pm.session_holds();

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
