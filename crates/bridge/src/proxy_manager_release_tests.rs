//! Tests for `ProxyManager::turn_lockdown_off`: the unconditional release, the ordering that
//! keeps the tray's escape available across a failed release, and the drop of a held transient
//! guard before the OS-level clear. Reuses the mocks and
//! constructors from the sibling `proxy_manager_tests` module rather than
//! redefining them.

// `CancellationToken::new` is the test harness's root signal here, matching
// the sanctioned-test-file exception in `proxy_manager_tests.rs` (clippy.toml's
// "Bridge cancellation contract" carve-out).
#![allow(clippy::disallowed_methods)]

use super::proxy_manager_tests::{covered_now, rt, test_config, MockProxy, MockRouting, MockRoutingState};
use super::*;
use crate::test_support::explicit;
use crate::test_support::mock_tun::MockTun;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tun_engine::routing::failclosed::lockdown_state;
use tun_engine::routing::CoverPresence;

/// A covered start that fails deterministically (a closed loopback port with
/// the DNS forwarder self-test gate enabled, which `MockProxy` cannot
/// satisfy), leaving the transient cover held. Mirrors
/// `proxy_manager_tests::self_test::covered_gate_setup`.
async fn covered_start_holding_the_cover(
    dir: &tempfile::TempDir,
) -> (ProxyManager<MockProxy, MockRouting>, Arc<MockRoutingState>) {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = probe.local_addr().unwrap();
    drop(probe);

    let routing = MockRouting::new(dir.path().to_path_buf());
    let st = routing.state();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), false, None).unwrap();
    let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
    let mut cfg = test_config();
    cfg.server.server = closed.ip().to_string().into();
    cfg.server.server_port = closed.port();
    cfg.dns.enabled = true;
    cfg.dns.servers = vec!["127.0.0.1".parse().unwrap()];

    pm.start_cancellable(
        &explicit(&cfg),
        covered_now(&pm),
        tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(
        pm.blocked_until_connected(),
        "setup: the failed covered start must hold the cover"
    );
    (pm, st)
}

#[skuld::test]
fn turn_lockdown_off_releases_a_stranded_cover_even_while_a_session_runs() {
    // Unblock IS unticking. `cover_step` reads no session posture, so a
    // session that itself installed the standing cover (intent was On) does
    // not shield it from the escape — the persisted target defaults to `Off`
    // (no `bridge-target.json` is ever written by this ProxyManager-level
    // test), and presence reads `Live` because the session's own start
    // engaged it.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.start(&test_config()).await.unwrap();

        pm.turn_lockdown_off().expect("a running session must not error");
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "presence Live + target Off must release the cover regardless of the running session"
        );
        assert!(
            !lockdown_state::load_enabled(dir.path()),
            "the intent must be recorded as off"
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn turn_lockdown_off_reports_an_unsaved_intent_while_a_session_runs() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        // A directory where the intent file belongs: the persist fails with a real OS error. The intent then reads
        // `Unreadable`, which does not authorise a standing cover, so this covered start engages none: presence
        // stays `Absent` and `cover_step` holds.
        std::fs::create_dir(dir.path().join(lockdown_state::STATE_FILE_NAME)).unwrap();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.start(&test_config()).await.unwrap();

        let err = pm
            .turn_lockdown_off()
            .expect_err("an unpersistable intent must still be reported");
        assert!(
            matches!(err, LockdownOffError::IntentNotSaved(_)),
            "must be distinguishable from a failed release: {err:?}"
        );
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "the release runs unconditionally and first; only the intent persist fails here, \
             which is what makes the error distinguishable"
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn turn_lockdown_off_clears_a_stranded_standing_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        // Simulate an OS probe finding a standing cover from a prior run —
        // the realistic shape of the escape's stranded-cover case.
        *st.cover_presence.lock().unwrap() = CoverPresence::Live;
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

        pm.turn_lockdown_off()
            .expect("a stranded cover must clear without error");
        assert_eq!(st.release_all_calls.load(Ordering::SeqCst), 1);
        assert!(!lockdown_state::load_enabled(dir.path()));
    });
}

/// An Unblock holds the lock from its release to its records, so it cannot come between the question and the write. The
/// thread that holds a cover lock panics when it takes it again.
#[skuld::test]
fn turn_lockdown_on_asks_whether_it_is_withdrawn_under_the_cover_lock() {
    let dir = tempfile::tempdir().unwrap();
    let pm = ProxyManager::new(
        MockProxy::new(),
        MockRouting::new(dir.path().to_path_buf()),
        MockTun::new(),
        OwnGroup::unneeded(),
    );
    let mut held = None;

    let answer = pm.turn_lockdown_on(|| {
        held = Some(std::panic::catch_unwind(|| CoverLock::acquire(dir.path())).is_err());
        true
    });

    assert!(matches!(answer, Err(LockdownOnError::Withdrawn)), "{answer:?}");
    assert_eq!(held, Some(true));
}

#[skuld::test]
fn turn_lockdown_on_reports_an_unsaved_intent_as_the_store_error() {
    let dir = tempfile::tempdir().unwrap();
    // A directory where the intent file belongs: the persist fails with a real OS error.
    std::fs::create_dir(dir.path().join(lockdown_state::STATE_FILE_NAME)).unwrap();
    let pm = ProxyManager::new(
        MockProxy::new(),
        MockRouting::new(dir.path().to_path_buf()),
        MockTun::new(),
        OwnGroup::unneeded(),
    );

    let failed = pm.turn_lockdown_on(|| false);

    assert!(matches!(failed, Err(LockdownOnError::IntentNotSaved(_))), "{failed:?}");
}

#[skuld::test]
fn turn_lockdown_off_releases_even_when_presence_reads_absent() {
    // A stale `Absent` read still releases: no presence check stands in front of it (see
    // `ProxyManager::turn_lockdown_off`).
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

        pm.turn_lockdown_off().expect("a clean manager must not error");
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "an explicit off-toggle must release unconditionally rather than trust a probe that \
             may be reporting a stale Absent"
        );
        assert!(!lockdown_state::load_enabled(dir.path()));
    });
}

#[skuld::test]
fn turn_lockdown_off_failure_leaves_the_intent_on() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        st.fail_release.store(true, Ordering::SeqCst);
        *st.cover_presence.lock().unwrap() = CoverPresence::Live;
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

        let err = pm.turn_lockdown_off().expect_err("a failed release must be reported");
        assert!(matches!(err, LockdownOffError::Release(_)), "{err:?}");
        assert!(
            lockdown_state::load_enabled(dir.path()),
            "the intent must stay ON: flipping it off over a still-held cover would hide the tray escape"
        );
    });
}

#[skuld::test]
fn turn_lockdown_off_reports_an_unsaved_intent_distinctly_from_a_failed_release() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        *st.cover_presence.lock().unwrap() = CoverPresence::Live;
        // A directory where the intent file belongs: the persist fails with a real OS error even though the release
        // itself succeeds.
        std::fs::create_dir(dir.path().join(lockdown_state::STATE_FILE_NAME)).unwrap();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

        let err = pm
            .turn_lockdown_off()
            .expect_err("an unpersistable intent must still be reported");
        assert!(
            matches!(err, LockdownOffError::IntentNotSaved(_)),
            "must be distinguishable from a failed release: {err:?}"
        );
        assert!(
            util::error::chain(&err).any(|link| link.is::<util::versioned_file::StoreError>()),
            "the persist failure behind the fixed sentence must stay in the chain as its own type: {err:?}"
        );
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "the release itself succeeded; only the persist failed"
        );
    });
}

#[skuld::test]
fn turn_lockdown_off_releases_when_the_target_is_unreadable() {
    // A corrupt/version-skewed target file must not veto an explicit user
    // disarm: `cover_step`'s `Target::Unreadable` arm holds unconditionally
    // (it has no authority to decide either way), but this call site
    // overrides that Hold to release — an unknown must resolve toward
    // releasing, never toward "nothing to do" (fc63579e).
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        // Presence stays the default `Absent` — the confirmed-clean case
        // `cover_step` alone would (correctly) hold on. Only the unreadable
        // target should force the release here.
        std::fs::write(dir.path().join(target::STATE_FILE_NAME), b"not json").unwrap();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

        pm.turn_lockdown_off()
            .expect("an unreadable target must not block the explicit disarm");
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "an unreadable target is not confirmation of a clean host; the release must run"
        );
        assert!(!lockdown_state::load_enabled(dir.path()));
    });
}

#[skuld::test]
fn turn_lockdown_off_releases_when_presence_is_unreachable() {
    // A probe that cannot reach the OS is not evidence the host is clean —
    // `cover_step`'s `Target::Off` arm holds on `Unreachable`, but this call
    // site overrides that Hold to release, matching the documented
    // `CoverPresence` contract (fc63579e).
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        *st.cover_presence.lock().unwrap() = CoverPresence::Unreachable;
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

        pm.turn_lockdown_off()
            .expect("an unreachable probe must not block the explicit disarm");
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "an unreachable presence is not confirmation of a clean host; the release must run"
        );
        assert!(!lockdown_state::load_enabled(dir.path()));
    });
}

#[skuld::test]
fn turn_lockdown_off_drops_a_held_transient_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let (mut pm, st) = covered_start_holding_the_cover(&dir).await;
        assert_eq!(st.cover_disengage_calls.load(Ordering::SeqCst), 0);

        pm.turn_lockdown_off()
            .expect("clearing a held transient cover must not error");
        assert_eq!(
            st.cover_disengage_calls.load(Ordering::SeqCst),
            1,
            "the held guard's Drop must run unconditionally, before the release"
        );
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "the unconditional release runs even though no standing cover was installed: it is \
             idempotent, and an escape must not gate on a probe that can read stale"
        );
        assert!(
            !pm.blocked_until_connected(),
            "the held guard must be gone once turn_lockdown_off returns"
        );
    });
}

#[skuld::test]
fn an_externally_released_cover_is_not_silently_reused() {
    // 18c09cd9 (transient half): a lock-free `handle_unblock` releasing every
    // OS-level cover while this manager isn't holding the lock leaves any
    // `PendingStart` a zombie — the OS objects it claims to hold are already
    // gone. Without noticing that a release took the cover since it was held, a
    // same-host retry would trust the zombie (`pending().is_none()` reads
    // false) and skip re-engaging, believing an already-gone cover still
    // protects it. The stale stamp makes the retry drop the zombie (which
    // deletes nothing) and engage a fresh, real cover.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let (mut pm, st) = covered_start_holding_the_cover(&dir).await;
        assert_eq!(
            st.cover_engage_calls.load(Ordering::SeqCst),
            1,
            "setup: the first attempt engaged"
        );
        assert_eq!(st.cover_disengage_calls.load(Ordering::SeqCst), 0);

        // Simulate `handle_unblock` releasing out-of-band, lock-free, while
        // this manager wasn't holding its lock.
        let routing = pm.routing_handle();
        routing.release_all_covers(&routing.lock_covers()).unwrap();

        // `test_config()`'s default server host is the same `127.0.0.1` as
        // `covered_start_holding_the_cover`'s closed probe, so this retry
        // takes the same-host reuse path `start_cancellable` gates on
        // `pending()` — but with `dns.enabled` at its default `false`, this
        // attempt succeeds all the way through instead of failing again.
        let cfg = test_config();

        pm.start_cancellable(
            &explicit(&cfg),
            covered_now(&pm),
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect("the superseded zombie must not block a fresh, successful retry");

        assert_eq!(
            st.cover_disengage_calls.load(Ordering::SeqCst),
            1,
            "the dropped zombie's stamp is stale, so its drop deletes nothing; only the retry's own \
             successful-connect release disengages"
        );
        assert_eq!(
            st.cover_engage_calls.load(Ordering::SeqCst),
            2,
            "the retry must re-engage a real cover rather than trusting the dropped zombie"
        );
        assert!(
            !pm.blocked_until_connected(),
            "the retry succeeded and moved past the pending posture entirely"
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn unblock_clears_the_adopted_cover_claim() {
    // The user turned Lockdown off, so the cover found at start no longer speaks for it.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        *st.cover_presence.lock().unwrap() = CoverPresence::Live;
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        assert!(pm.lockdown_enabled());

        pm.turn_lockdown_off()
            .expect("an adopted, live cover must clear without error");
        assert_eq!(st.release_all_calls.load(Ordering::SeqCst), 1);
        assert!(!pm.lockdown_enabled(), "turning Lockdown off clears the claim");
        assert!(!pm.standing_cover_expected());
    });
}

#[skuld::test]
fn a_failed_release_keeps_the_adopted_cover_claim() {
    // The user's off did not take effect, so Lockdown stays on — as the intent is not flipped on this path.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        st.fail_release.store(true, Ordering::SeqCst);
        *st.cover_presence.lock().unwrap() = CoverPresence::Live;
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);

        pm.turn_lockdown_off().expect_err("a failed release must be reported");
        assert_eq!(
            lockdown_state::load_intent(dir.path()),
            lockdown_state::Intent::Unset,
            "the intent must be untouched by a failed release"
        );
        assert!(
            pm.lockdown_enabled(),
            "the off did not take effect, so Lockdown stays on"
        );
    });
}

#[skuld::test]
fn unblock_during_a_session_disarms_a_promoted_adopted_switch() {
    // Making the claim durable must not make the kill switch unreleasable. Turning it off
    // mid-session releases the session's own stranded cover and nothing re-promotes it once gone.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        pm.start(&test_config()).await.unwrap();
        assert_eq!(
            lockdown_state::load_intent(dir.path()),
            lockdown_state::Intent::On,
            "setup: honouring the claim made it durable"
        );

        pm.turn_lockdown_off()
            .expect("a running session's stranded cover must still release");
        pm.disconnect_and_open(|_| {}).await.unwrap();

        assert!(
            !pm.standing_cover_expected(),
            "the switch is off, so the next start must install nothing"
        );
        pm.start(&test_config()).await.unwrap();
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            1,
            "no standing cover may come back after the escape"
        );
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// A live block this state folder has no record of: the session did not install it, and Disconnect lifts it all the same.
#[skuld::test]
fn a_disconnect_releases_a_live_cover_with_no_record() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        *st.cover_presence.lock().unwrap() = CoverPresence::Live;
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.start(&test_config()).await.unwrap();
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            0,
            "setup: the session holds no cover of its own"
        );
        assert_eq!(pm.cover_presence(), CoverPresence::Live, "setup: the block stands");

        pm.disconnect_and_open(|_| {}).await.unwrap();

        assert_eq!(st.release_all_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            pm.cover_presence(),
            CoverPresence::Absent,
            "Disconnect must open the host"
        );
    });
}

// Transient cover on a clean shutdown =================================================================================

/// The `PendingStart` arm must not group `CutoverRestart | Blipped | ProcessExiting` as `disarm()`
/// against `GaveUp` as `drop()`: that groups variants by their shared consequence to
/// the TARGET, which `SessionEvent`'s own doc forbids.
///
/// The transient cover's real question is not "does the target move" but
/// "will a successor process adopt these filters", and that is true for
/// `CutoverRestart` alone. On a clean machine shutdown nothing adopts them, so
/// disarming leaves the host blocked from boot until the bridge next starts.
#[skuld::test]
fn a_clean_shutdown_with_a_pending_start_does_not_strand_the_transient_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let (mut pm, st) = covered_start_holding_the_cover(&dir).await;
        assert_eq!(st.cover_disengage_calls.load(Ordering::SeqCst), 0);

        pm.stop_with(SessionEvent::ProcessExiting).await.unwrap();

        assert_eq!(
            st.cover_disengage_calls.load(Ordering::SeqCst),
            1,
            "a clean shutdown has no successor to adopt the transient cover, so its guard must be \
             DROPPED (releasing the filters), not disarmed (leaving them with no owner)"
        );
    });
}

/// The cutover is the one case that genuinely hands off: the replacement
/// bridge adopts the filters, so disarming is correct there and must stay.
#[skuld::test]
fn a_cutover_still_hands_the_transient_cover_to_its_successor() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let (mut pm, st) = covered_start_holding_the_cover(&dir).await;

        pm.stop_with(SessionEvent::CutoverRestart).await.unwrap();

        assert_eq!(
            st.cover_disengage_calls.load(Ordering::SeqCst),
            0,
            "a cutover must persist the transient cover across the restart for the new bridge to adopt"
        );
    });
}
