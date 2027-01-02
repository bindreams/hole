//! What the service publishes for every account, over a real place.

use super::disconnect_tests::{Bridge, Serving};
use super::ownership_tests::{request, send, until};
use super::*;
use crate::proxy_manager::proxy_manager_tests::{test_config, MockRoutingState};
use crate::public_status::public_status_tests::StatusPlace;
use crate::public_status::{PublicBlock, PublicConnection, PublicStatus, Publication};
use crate::state_folder::StateFolder;
use crate::status_publisher::status_publisher_tests::{start_watched, HookedPlace};
use crate::status_publisher::{LinePlace, RunningPublisher, StatusPublisher, LOOK_AGAIN, OVERDUE};
use hole_common::edition::Edition;
use hole_common::protocol::{Leftover, SUPERSEDED_HEADER};
use tun_engine::routing::state::BootId;

const fn status(connection: PublicConnection, block: PublicBlock) -> PublicStatus {
    PublicStatus { connection, block }
}

const IDLE: PublicStatus = status(PublicConnection::Disconnected, PublicBlock::Off);
const IDLE_BLOCKED: PublicStatus = status(PublicConnection::Disconnected, PublicBlock::On);
const CONNECTED: PublicStatus = status(PublicConnection::Connected, PublicBlock::Off);
const CONNECTED_BLOCKED: PublicStatus = status(PublicConnection::Connected, PublicBlock::On);

struct Publishing {
    place: StatusPlace,
    publisher: StatusPublisher,
    running: RunningPublisher,
}

impl Publishing {
    fn of<P: Proxy + 'static, R: Routing + 'static>(state: &IpcState<P, R>, test: &str) -> Self {
        let place = StatusPlace::new(test);
        let writer = place.writer();
        Self::over(state, place, writer)
    }

    fn over<P: Proxy + 'static, R: Routing + 'static>(
        state: &IpcState<P, R>,
        place: StatusPlace,
        line_place: impl LinePlace,
    ) -> Self {
        let running = state.publish_status(line_place);
        let publisher = state.publisher.clone();
        Self {
            place,
            publisher,
            running,
        }
    }

    /// What is published once all that has happened so far is, as a reader finds it.
    async fn line(&self) -> Option<Publication> {
        tokio::task::yield_now().await;
        assert!(!self.running.has_ended(), "the publisher ended");
        let line = self.publisher.settled().await;
        assert_eq!(
            self.place.reader().read(),
            line,
            "what the publisher knows of the place"
        );
        line
    }

    /// [`Self::line`] while the measurement hangs. Fails if the publisher waits for it.
    async fn line_without_an_answer(&self, bridge: &Serving) -> Option<Publication> {
        // The timer wakes the publisher, which then runs.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        let waits = self.publisher.being_made().is_some() && bridge.state.measurements.is_waited_for();
        assert!(!waits, "it waits for the measurement");
        self.line().await
    }

    /// Runs the publisher until `event`.
    async fn until(&mut self, event: oneshot::Receiver<()>) {
        tokio::select! {
            biased;
            told = event => told.unwrap(),
            () = self.running.ended() => panic!("the publisher ended"),
        }
    }

    /// The publication that follows `old`. For what a thread outside the runtime brings about: the publisher may learn of
    /// that later than the test, so [`Self::line`] could come before it.
    async fn next_line(&mut self, old: Option<&Publication>) -> Option<Publication> {
        tokio::select! {
            biased;
            line = self.publisher.other_than(old) => line,
            () = self.running.ended() => panic!("the publisher ended"),
        }
    }

    async fn status(&self) -> Option<PublicStatus> {
        self.line().await.map(|line| line.status)
    }
}

/// The next answer about the block, which waits until this drops.
pub(super) struct HeldAnswer {
    _go: std::sync::mpsc::Sender<()>,
}

/// Holds the next answer about the block. What is returned with it fires once somebody waits for that answer.
pub(super) fn hold_the_next_answer(routing: &MockRoutingState) -> (HeldAnswer, oneshot::Receiver<()>) {
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let (asked, was_asked) = oneshot::channel();
    *routing.on_presence_probe.lock().unwrap() = Some(Box::new(move || {
        let _ = asked.send(());
        // Ends with an error, when the sender drops.
        let _ = wait.recv();
    }));
    (HeldAnswer { _go: go }, was_asked)
}

/// Wakes the publisher on this thread, so that [`Publishing::line`] waits for a round that knows all that was measured.
fn look_again(bridge: &Serving) {
    drop(bridge.state.routing.lock_covers());
}

/// A timer of tokio's fires up to this much late.
const TIMER_STEP: std::time::Duration = std::time::Duration::from_millis(1);

/// The clock of tokio stands still until this drops, and moves only by [`tokio::time::advance`].
///
/// A paused clock alone jumps to the next timer whenever the runtime has nothing to do, also while it waits for the thread
/// that measures. It does not while a blocking task runs.
struct StoppedClock {
    _runs: std::sync::mpsc::Sender<()>,
}

impl StoppedClock {
    fn new() -> Self {
        tokio::time::pause();
        let (runs, ended) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || ended.recv());
        Self { _runs: runs }
    }
}

impl Drop for StoppedClock {
    fn drop(&mut self) {
        tokio::time::resume();
    }
}

/// On a [`StoppedClock`]: the publisher, if it is not settled, looks again.
async fn the_pause_ends() {
    tokio::time::advance(LOOK_AGAIN + TIMER_STEP).await;
}

/// The next answer about the block comes with a warning, as the system's refusals do.
fn warn_with_the_next_answer(routing: &MockRoutingState) {
    *routing.on_presence_probe.lock().unwrap() = Some(Box::new(|| tracing::warn!("the firewall gave no answer")));
}

/// What is logged from here on, until the guard drops.
fn capture_the_log() -> (garter::test_utils::WaitableWriter, tracing::subscriber::DefaultGuard) {
    let log = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .finish();
    let guard = garter::tracing_test::set_default_in_current_thread(subscriber);
    (log, guard)
}

fn superseded(answer: &axum::response::Response) -> Vec<Edition> {
    let Some(named) = answer.headers().get(SUPERSEDED_HEADER) else {
        return Vec::new();
    };
    let named = named.to_str().unwrap().split(',');
    named.map(|edition| edition.parse().unwrap()).collect()
}

#[skuld::test]
async fn a_connect_and_a_disconnect_are_published() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered) = oneshot::channel();
    let held = Arc::new(HeldStop::default());
    let proxy = MockProxy {
        held_stop: Some(Arc::clone(&held)),
        ..MockProxy::gated(Arc::clone(&gate)).with_entered_signal(entered_tx)
    };
    let state = ipc_state_with_dir_and_proxy(tempfile::tempdir().unwrap().keep(), proxy);
    let router = build_router(Arc::clone(&state), "test");
    let publishing = Publishing::of(&state, "connect");
    assert_eq!(publishing.status().await, Some(IDLE));

    let mut start = send(&router, request("POST", ROUTE_START, Some(&sample_config())));
    until(&mut start, entered).await;
    let connecting = status(PublicConnection::Connecting, PublicBlock::Off);
    assert_eq!(publishing.status().await, Some(connecting));

    gate.notify_one();
    assert_eq!(start.await.unwrap().status(), 200);
    assert_eq!(publishing.status().await, Some(CONNECTED));

    let mut stop = send(&router, request("POST", ROUTE_STOP, None));
    until(&mut stop, held.entered.notified()).await;
    let disconnecting = status(PublicConnection::Disconnecting, PublicBlock::Off);
    assert_eq!(publishing.status().await, Some(disconnecting));

    held.gate.notify_one();
    assert_eq!(stop.await.unwrap().status(), 200);
    assert_eq!(publishing.status().await, Some(IDLE));
}

#[skuld::test]
async fn a_lifted_block_is_published_with_no_status_request() {
    for route in [ROUTE_UNBLOCK, ROUTE_LOCKDOWN] {
        let bridge = Bridge::blocked().serve();
        let publishing = Publishing::of(&bridge.state, "lifted");
        assert_eq!(publishing.status().await, Some(IDLE_BLOCKED), "{route}");

        bridge.release(route).await;

        assert_eq!(publishing.status().await, Some(IDLE), "{route}");
    }
}

/// As [`a_lifted_block_is_published_with_no_status_request`], of a release that no answer follows.
#[skuld::test]
async fn a_block_that_goes_without_a_request_is_published() {
    let bridge = Bridge::blocked().serve();
    let publishing = Publishing::of(&bridge.state, "no-request");
    assert_eq!(publishing.status().await, Some(IDLE_BLOCKED));

    bridge
        .state
        .routing
        .release_all_covers(&bridge.state.routing.lock_covers())
        .unwrap();

    assert_eq!(publishing.status().await, Some(IDLE));
}

#[skuld::test]
async fn a_block_that_stays_is_published() {
    let bridge = Bridge::blocked();
    bridge.routing.fail_install.store(true, Ordering::SeqCst);
    let bridge = bridge.serve();
    let publishing = Publishing::of(&bridge.state, "stays");
    let before = publishing.line().await.expect("a line");

    assert_eq!(bridge.connect().await, 500);

    let after = publishing.line().await.expect("a line");
    assert_eq!(after.status, IDLE_BLOCKED);
    assert_ne!(after.edition, before.edition, "read after the connect");
}

#[skuld::test]
async fn a_block_removed_by_another_program_is_published_after_a_status() {
    let bridge = Bridge::blocked().serve();
    let mut publishing = Publishing::of(&bridge.state, "removed");
    let blocked = publishing.line().await;
    assert_eq!(blocked.as_ref().map(|line| line.status), Some(IDLE_BLOCKED));
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Absent;

    bridge.status().await;

    let next = publishing.next_line(blocked.as_ref()).await;
    assert_eq!(next.map(|line| line.status), Some(IDLE));
}

#[skuld::test]
async fn a_status_that_says_the_same_publishes_nothing() {
    let bridge = Bridge::blocked().serve();
    let publishing = Publishing::of(&bridge.state, "same");
    let before = publishing.line().await;

    bridge.status().await;

    look_again(&bridge);
    assert_eq!(publishing.line().await, before);
}

#[skuld::test]
async fn a_change_during_a_reading_is_read_again() {
    let bridge = Bridge::new().serve();
    let (held, asked) = hold_the_next_answer(&bridge.routing);
    let mut publishing = Publishing::of(&bridge.state, "during");
    publishing.until(asked).await;

    // No answer that asks for a new line.
    let start = |mut manager: ProxyGuard<_, _>| async move { manager.start(&test_config()).await };
    bridge.state.proxy.run(start).await.unwrap().unwrap();
    drop(held);

    assert_eq!(publishing.status().await, Some(CONNECTED));
}

type Setup = fn(&Serving);

/// Each of the four requests: one that succeeds, one that fails and one that changes nothing. A reading is under way from
/// before the request to after its answer.
#[skuld::test]
async fn an_answer_names_every_edition_from_before_it() {
    async fn blocked() -> Bridge {
        Bridge::blocked()
    }
    async fn idle() -> Bridge {
        Bridge::new()
    }
    let nothing: Setup = |_| {};
    let no_install: Setup = |bridge| bridge.routing.fail_install.store(true, Ordering::SeqCst);
    let no_release: Setup = |bridge| bridge.routing.fail_release.store(true, Ordering::SeqCst);
    let lockdown = |enabled| Some(serde_json::to_vec(&LockdownRequest { enabled }).unwrap());
    let start = || Some(serde_json::to_vec(&explicit(&test_config())).unwrap());
    let cases = [
        ("a start", idle().await, nothing, ROUTE_START, start(), true, CONNECTED),
        (
            "a failed start",
            idle().await,
            no_install,
            ROUTE_START,
            start(),
            false,
            IDLE,
        ),
        (
            "a start of what runs",
            Bridge::connected().await,
            nothing,
            ROUTE_START,
            start(),
            false,
            CONNECTED_BLOCKED,
        ),
        (
            "a stop",
            Bridge::connected().await,
            nothing,
            ROUTE_STOP,
            None,
            true,
            IDLE,
        ),
        (
            "a failed stop",
            blocked().await,
            no_release,
            ROUTE_STOP,
            None,
            false,
            IDLE_BLOCKED,
        ),
        ("a stop of nothing", idle().await, nothing, ROUTE_STOP, None, true, IDLE),
        ("an unblock", blocked().await, nothing, ROUTE_UNBLOCK, None, true, IDLE),
        (
            "a failed unblock",
            blocked().await,
            no_release,
            ROUTE_UNBLOCK,
            None,
            false,
            IDLE_BLOCKED,
        ),
        (
            "an unblock of nothing",
            idle().await,
            nothing,
            ROUTE_UNBLOCK,
            None,
            true,
            IDLE,
        ),
        (
            "lockdown off",
            blocked().await,
            nothing,
            ROUTE_LOCKDOWN,
            lockdown(false),
            true,
            IDLE,
        ),
        (
            "lockdown not off",
            blocked().await,
            no_release,
            ROUTE_LOCKDOWN,
            lockdown(false),
            false,
            IDLE_BLOCKED,
        ),
        (
            "lockdown on",
            idle().await,
            nothing,
            ROUTE_LOCKDOWN,
            lockdown(true),
            true,
            IDLE,
        ),
    ];
    for (what, bridge, setup, route, body, succeeds, after) in cases {
        let bridge = bridge.serve();
        setup(&bridge);
        let mut publishing = Publishing::of(&bridge.state, "names");
        let before = publishing.line().await.expect("a line");
        let (held, asked) = hold_the_next_answer(&bridge.routing);
        // It looks again after each release of the lock.
        drop(bridge.state.routing.lock_covers());
        publishing.until(asked).await;
        let being_made = publishing.publisher.being_made().expect("a reading is under way");

        let mut asks = request("POST", route, None);
        *asks.body_mut() = body.map_or_else(axum::body::Body::empty, axum::body::Body::from);
        let answer = send(&bridge.router, asks).await.unwrap();

        assert_eq!(answer.status().is_success(), succeeds, "{what}: {}", answer.status());
        let named = superseded(&answer);
        assert_eq!(named, [before.edition, being_made], "{what}");
        drop(held);
        let line = publishing.line().await.expect("a line");
        assert!(
            !named.contains(&line.edition),
            "{what}: no edition from after the answer"
        );
        assert_eq!(line.status, after, "{what}");
    }
}

#[skuld::test]
async fn an_answer_to_any_other_request_names_no_edition() {
    let bridge = Bridge::new().serve();
    let publishing = Publishing::of(&bridge.state, "others");
    let before = publishing.line().await;
    assert!(before.is_some());

    for route in [ROUTE_STATUS, ROUTE_METRICS, ROUTE_VERSION, ROUTE_SETTINGS] {
        let answer = send(&bridge.router, request("GET", route, None)).await.unwrap();
        assert_eq!(
            (answer.status().as_u16(), superseded(&answer)),
            (200, vec![]),
            "{route}"
        );
    }

    look_again(&bridge);
    assert_eq!(publishing.line().await, before);
}

#[skuld::test]
async fn a_bridge_that_publishes_nothing_names_no_edition() {
    let bridge = Bridge::new().serve();

    let answer = send(&bridge.router, request("POST", ROUTE_STOP, None)).await.unwrap();

    assert_eq!(answer.status(), 200);
    assert!(!answer.headers().contains_key(SUPERSEDED_HEADER));
}

#[skuld::test]
async fn a_measurement_that_never_returns_holds_up_only_a_status() {
    let bridge = Bridge::new().serve();
    let (_never, asked) = hold_the_next_answer(&bridge.routing);
    let mut publishing = Publishing::of(&bridge.state, "never");
    publishing.until(asked).await;

    let mut status = Box::pin(bridge.status());
    assert!(futures::poll!(&mut status).is_pending());
    assert_eq!(bridge.connect().await, 200);
    assert_eq!(bridge.send("POST", ROUTE_UNBLOCK).await.0, 200);
    assert_eq!(bridge.set_lockdown(true).await, 200);
    assert_eq!(bridge.disconnect().await, []);

    publishing.running.end().await;

    assert_eq!(publishing.place.text(), None);
}

/// Neither the new line nor the removal of the old one is let in.
#[skuld::test]
async fn a_failed_write_leaves_the_connection() {
    let bridge = Bridge::new().serve();
    let publishing = Publishing::of(&bridge.state, "refused");
    let old = publishing.line().await.expect("a line");
    let refused = publishing.place.refuse();

    let start = request("POST", ROUTE_START, Some(&test_config()));
    let answer = send(&bridge.router, start).await.unwrap();

    assert_eq!(answer.status(), 200);
    let named = superseded(&answer);
    assert!(named.contains(&old.edition), "{named:?} does not name {old:?}");
    assert_eq!(publishing.line().await, Some(old), "the old line could not go");

    drop(refused);
    assert_eq!(bridge.disconnect().await, []);
    let line = publishing.line().await.expect("a line");
    assert_eq!(line.status, IDLE);
    assert!(!named.contains(&line.edition));
}

/// The firewall answers only some time after the service has started, and nothing in Hole changes then.
#[skuld::test]
async fn a_block_that_could_not_be_measured_is_looked_at_again() {
    for presence in [
        CoverPresence::Unreachable,
        CoverPresence::Indeterminate,
        CoverPresence::Recorded { os_answered: false },
    ] {
        let bridge = Bridge::new().serve();
        *bridge.routing.cover_presence.lock().unwrap() = presence;
        let _clock = StoppedClock::new();
        let publishing = Publishing::of(&bridge.state, "unmeasured");
        let unknown = status(PublicConnection::Disconnected, PublicBlock::Unknown);
        assert_eq!(publishing.status().await, Some(unknown), "{presence:?}");
        *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;

        tokio::time::advance(LOOK_AGAIN - TIMER_STEP).await;
        assert_eq!(publishing.status().await, Some(unknown), "{presence:?}: too early");
        tokio::time::advance(2 * TIMER_STEP).await;
        assert_eq!(publishing.status().await, Some(IDLE_BLOCKED), "{presence:?}");

        let looks = bridge.routing.presence_probes.load(Ordering::SeqCst);
        the_pause_ends().await;
        publishing.line().await;
        assert_eq!(
            bridge.routing.presence_probes.load(Ordering::SeqCst),
            looks,
            "{presence:?}: it is settled"
        );
    }
}

#[skuld::test]
async fn a_block_that_stays_unmeasured_is_written_and_logged_once() {
    let (log, _guard) = capture_the_log();
    let logged = |what| log.snapshot().matches(what).count();
    let bridge = Bridge::new().serve();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Unreachable;
    let _clock = StoppedClock::new();
    warn_with_the_next_answer(&bridge.routing);
    let publishing = Publishing::of(&bridge.state, "stays-unmeasured");
    let first = publishing.line().await.expect("a line");

    for look in 2..=4 {
        warn_with_the_next_answer(&bridge.routing);
        the_pause_ends().await;
        assert_eq!(publishing.line().await.as_ref(), Some(&first), "look {look}");
        assert_eq!(bridge.routing.presence_probes.load(Ordering::SeqCst), look);
    }

    assert_eq!(logged("the firewall gave no answer"), 1, "{}", log.snapshot());
    assert_eq!(
        logged("it is not known whether Hole blocks the network"),
        1,
        "{}",
        log.snapshot()
    );

    // Another reason, and the first one again after an answer.
    for (presence, times) in [
        (CoverPresence::Indeterminate, 2),
        (CoverPresence::Indeterminate, 2),
        (CoverPresence::Absent, 2),
        (CoverPresence::Unreachable, 3),
    ] {
        *bridge.routing.cover_presence.lock().unwrap() = presence;
        drop(bridge.state.routing.lock_covers());
        publishing.line().await;
        assert_eq!(
            logged("it is not known whether Hole blocks the network"),
            times,
            "{presence:?}"
        );
    }
}

/// What the system has answered changes only with a change of a cover, which wakes the publisher. So the block is not
/// looked at again, although it stays unknown.
#[skuld::test]
async fn an_answered_block_that_stays_unknown_is_not_looked_at_again() {
    // (presence, a release was not confirmed)
    for (presence, release_unconfirmed) in [
        (CoverPresence::Recorded { os_answered: true }, false),
        (CoverPresence::NotPermitted, false),
        (CoverPresence::Absent, true),
    ] {
        let case = format!("{presence:?}, release unconfirmed: {release_unconfirmed}");
        let bridge = Bridge::new().serve();
        *bridge.routing.cover_presence.lock().unwrap() = presence;
        if release_unconfirmed {
            *bridge.routing.failed_release.lock().unwrap() = vec![CoverKind::Transient];
            bridge.routing.fail_release.store(true, Ordering::SeqCst);
            assert_eq!(bridge.disconnect().await, [Leftover::CoverUnknown], "{case}");
        }
        let _clock = StoppedClock::new();
        let publishing = Publishing::of(&bridge.state, "answered");
        let unknown = status(PublicConnection::Disconnected, PublicBlock::Unknown);
        assert_eq!(publishing.status().await, Some(unknown), "{case}");

        let looks = bridge.routing.presence_probes.load(Ordering::SeqCst);
        the_pause_ends().await;
        publishing.line().await;
        assert_eq!(
            bridge.routing.presence_probes.load(Ordering::SeqCst),
            looks,
            "{case}: looked at again"
        );
    }
}

/// A write that failed is tried again after each pause. What a try says is logged when it is said for the first time.
#[skuld::test]
async fn a_repeated_write_logs_what_it_says_for_the_first_time() {
    let (log, _guard) = capture_the_log();
    let logged = |what: &str| log.snapshot().matches(what).count();
    let bridge = Bridge::new().serve();
    let _clock = StoppedClock::new();
    let place = StatusPlace::new("quiet-write");
    let tries = Arc::new(AtomicU32::new(0));
    // Both errors have one kind.
    let counted = Arc::clone(&tries);
    let refuses = HookedPlace::new(place.writer(), move || {
        let cause = match counted.fetch_add(1, Ordering::SeqCst) {
            0 | 1 => "the first cause",
            _ => "the second cause",
        };
        tracing::warn!("a warning with {cause}");
        Err(std::io::Error::other(cause))
    });
    let publishing = Publishing::over(&bridge.state, place, refuses);

    for (look, (first, second)) in (1..).zip([(1, 0), (1, 0), (1, 1), (1, 1)]) {
        assert_eq!(publishing.status().await, None);
        assert_eq!(tries.load(Ordering::SeqCst), look, "precondition: it was tried again");
        for (what, times) in [
            ("a warning with the first cause", first),
            ("error=the first cause", first),
            ("a warning with the second cause", second),
            ("error=the second cause", second),
        ] {
            assert_eq!(logged(what), times, "{what}, look {look}: {}", log.snapshot());
        }
        the_pause_ends().await;
    }
}

/// The firewall does not answer, and only a later look comes with a warning.
#[skuld::test]
async fn what_a_later_look_says_for_the_first_time_is_logged() {
    let (log, _guard) = capture_the_log();
    let bridge = Bridge::new().serve();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Unreachable;
    let _clock = StoppedClock::new();
    let publishing = Publishing::of(&bridge.state, "later-look");
    publishing.line().await;

    for _ in 0..2 {
        warn_with_the_next_answer(&bridge.routing);
        the_pause_ends().await;
        publishing.line().await;
    }

    let times = log.snapshot().matches("the firewall gave no answer").count();
    assert_eq!(times, 1, "{}", log.snapshot());
}

/// The new line is refused, or its write breaks, and the old one can go: nobody is to read what is no longer so.
#[skuld::test]
async fn a_failed_write_leaves_no_old_line() {
    type Failure = fn() -> std::io::Result<()>;
    let cases: [(&str, Failure); 2] = [
        ("refused", || Err(std::io::Error::other("refused by the test"))),
        ("a panic", || panic!("a write that breaks")),
    ];
    for (what, fail) in cases {
        let bridge = Bridge::new().serve();
        let _clock = StoppedClock::new();
        let place = StatusPlace::new("no-old-line");
        let fails = Arc::new(AtomicBool::new(false));
        let now = Arc::clone(&fails);
        let hooked = HookedPlace::new(place.writer(), move || match now.load(Ordering::SeqCst) {
            true => fail(),
            false => Ok(()),
        });
        let publishing = Publishing::over(&bridge.state, place, hooked);
        assert_eq!(publishing.status().await, Some(IDLE), "{what}");
        fails.store(true, Ordering::SeqCst);

        assert_eq!(bridge.connect().await, 200, "{what}");

        assert_eq!(publishing.line().await, None, "{what}: the old line is still told");
        assert_eq!(publishing.place.text(), None, "{what}");
        fails.store(false, Ordering::SeqCst);
        the_pause_ends().await;
        assert_eq!(publishing.status().await, Some(CONNECTED), "{what}");
    }
}

/// A reader may find the line that is being written as soon as the answer is there.
#[skuld::test]
async fn an_answer_during_a_write_names_the_edition_being_written() {
    let bridge = Bridge::new().serve();
    let place = StatusPlace::new("held-write");
    let (hooked, hold) = HookedPlace::held(place.writer());
    let mut publishing = Publishing::over(&bridge.state, place, hooked);
    let old = publishing.line().await.expect("a line");
    let (go, began) = hold.next_write();
    publishing.publisher.supersede();
    publishing.until(began).await;

    let answer = send(&bridge.router, request("POST", ROUTE_UNBLOCK, None))
        .await
        .unwrap();

    let named = superseded(&answer);
    let being_written = publishing.publisher.being_made().expect("a write is under way");
    assert_eq!(named, [old.edition, being_written]);
    drop(go);
    let next = publishing.line().await.expect("a line");
    assert!(!named.contains(&next.edition), "no edition from after the answer");
}

/// A write that goes on beside the withdrawal could put the line back after it.
#[skuld::test]
async fn the_end_waits_for_a_write_under_way() {
    let bridge = Bridge::new().serve();
    let place = StatusPlace::new("end-in-write");
    let (hooked, hold) = HookedPlace::held(place.writer());
    let (go, began) = hold.next_write();
    let (running, watched) = start_watched(bridge.state.publisher.clone(), bridge.state.host(), hooked);
    began.await.unwrap();
    let changes = || watched.strong_count() - 1;
    assert_eq!(changes(), 1, "precondition: the write");

    let mut end = Box::pin(running.end());
    assert!(futures::poll!(&mut end).is_pending());
    // The publisher runs.
    tokio::task::yield_now().await;

    assert_eq!(changes(), 1, "the withdrawal began during the write");
    drop(go);
    end.await;
    assert_eq!(place.text(), None);
}

/// The edition an answer promised comes although nothing changes any more, and a write that keeps failing is logged once.
#[skuld::test]
async fn a_promised_edition_follows_once_the_system_takes_it() {
    let (log, _guard) = capture_the_log();
    let logged = |what| log.snapshot().matches(what).count();
    let bridge = Bridge::connected().await.serve();
    let _clock = StoppedClock::new();
    let publishing = Publishing::of(&bridge.state, "promised");
    let old = publishing.line().await.expect("a line");
    let refused = publishing.place.refuse();
    let start = request("POST", ROUTE_START, Some(&test_config()));
    let named = superseded(&send(&bridge.router, start).await.unwrap());
    assert!(named.contains(&old.edition), "{named:?} does not name {old:?}");

    for _ in 0..3 {
        assert_eq!(
            publishing.line().await.as_ref(),
            Some(&old),
            "the old line could not go"
        );
        the_pause_ends().await;
    }
    publishing.line().await;
    for what in [
        "the public status could not be written",
        "the public status could not be withdrawn",
    ] {
        assert_eq!(logged(what), 1, "{}", log.snapshot());
    }

    drop(refused);
    the_pause_ends().await;
    let new = publishing.line().await.expect("a line");
    assert_eq!(new.status, old.status);
    assert!(!named.contains(&new.edition), "the promised edition did not come");

    the_pause_ends().await;
    assert_eq!(publishing.line().await, Some(new), "it is settled");
}

/// What [`OVERDUE`] is logged with.
const HANGS: &str = "the system has not answered whether Hole blocks the network";

/// The line is then written from what is known without it, and no second measurement begins beside it.
#[skuld::test]
async fn a_measurement_that_hangs_is_published_without() {
    let (log, _guard) = capture_the_log();
    let logged = |what| log.snapshot().matches(what).count();
    let bridge = Bridge::new().serve();
    let _clock = StoppedClock::new();
    let (held, asked) = hold_the_next_answer(&bridge.routing);
    let mut publishing = Publishing::of(&bridge.state, "hangs");
    publishing.until(asked).await;

    tokio::time::advance(OVERDUE - TIMER_STEP).await;
    tokio::task::yield_now().await;
    assert_eq!((publishing.place.text(), logged(HANGS)), (None, 0), "too early");
    tokio::time::advance(2 * TIMER_STEP).await;
    let idle = status(PublicConnection::Disconnected, PublicBlock::Unknown);
    let first = publishing.line_without_an_answer(&bridge).await.expect("a line");
    assert_eq!(first.status, idle);

    let start = request("POST", ROUTE_START, Some(&test_config()));
    let named = superseded(&send(&bridge.router, start).await.unwrap());
    assert!(!named.is_empty());
    let second = publishing.line_without_an_answer(&bridge).await.expect("a line");
    assert_eq!(second.status, status(PublicConnection::Connected, PublicBlock::Unknown));
    assert!(!named.contains(&second.edition), "the promised edition did not come");
    for _ in 0..3 {
        the_pause_ends().await;
        assert_eq!(publishing.line_without_an_answer(&bridge).await.as_ref(), Some(&second));
    }
    assert_eq!(bridge.disconnect().await, []);
    let last = publishing.line_without_an_answer(&bridge).await;
    assert_eq!(last.as_ref().map(|line| line.status), Some(idle));
    assert_eq!(logged(HANGS), 1, "{}", log.snapshot());
    assert_eq!(bridge.routing.presence_probes.load(Ordering::SeqCst), 1);

    drop(held);

    let next = publishing.next_line(last.as_ref()).await;
    assert_eq!(next.map(|line| line.status), Some(IDLE));
}

/// The firewall answers, but always later than [`OVERDUE`].
#[skuld::test]
async fn a_late_answer_is_published_and_nothing_is_measured_again() {
    let bridge = Bridge::blocked().serve();
    let _clock = StoppedClock::new();
    let (held, asked) = hold_the_next_answer(&bridge.routing);
    let mut publishing = Publishing::of(&bridge.state, "late");
    publishing.until(asked).await;
    tokio::time::advance(OVERDUE + TIMER_STEP).await;
    let without = publishing.line_without_an_answer(&bridge).await;
    let unknown = status(PublicConnection::Disconnected, PublicBlock::Unknown);
    assert_eq!(without.as_ref().map(|line| line.status), Some(unknown));
    let (_next, began_again) = hold_the_next_answer(&bridge.routing);

    drop(held);

    let line = tokio::select! {
        biased;
        _ = began_again => panic!("it measures again"),
        line = publishing.next_line(without.as_ref()) => line,
    };
    assert_eq!(line.as_ref().map(|line| line.status), Some(IDLE_BLOCKED));
    for _ in 0..3 {
        the_pause_ends().await;
        assert_eq!(publishing.line().await, line);
    }
    assert_eq!(bridge.routing.presence_probes.load(Ordering::SeqCst), 1);
}

#[skuld::test]
async fn a_late_answer_from_before_a_change_is_not_published() {
    let bridge = Bridge::new().serve();
    let _clock = StoppedClock::new();
    let (held, asked) = hold_the_next_answer(&bridge.routing);
    let mut publishing = Publishing::of(&bridge.state, "late-change");
    publishing.until(asked).await;
    tokio::time::advance(OVERDUE + TIMER_STEP).await;
    publishing.line_without_an_answer(&bridge).await;
    assert_eq!(bridge.connect().await, 200);
    let without = publishing.line_without_an_answer(&bridge).await;
    let unknown = status(PublicConnection::Connected, PublicBlock::Unknown);
    assert_eq!(without.as_ref().map(|line| line.status), Some(unknown));
    let (next_held, began_again) = hold_the_next_answer(&bridge.routing);

    drop(held);

    tokio::select! {
        biased;
        line = publishing.next_line(without.as_ref()) => panic!("the old answer is published: {line:?}"),
        began = began_again => began.unwrap(),
    }
    drop(next_held);
    let line = publishing.next_line(without.as_ref()).await;
    assert_eq!(line.as_ref().map(|line| line.status), Some(CONNECTED));
    for _ in 0..3 {
        the_pause_ends().await;
        assert_eq!(publishing.line().await, line);
    }
    assert_eq!(bridge.routing.presence_probes.load(Ordering::SeqCst), 2);
}

/// The publisher waits behind the measurement of a `Status`, and the session and its block end meanwhile.
#[skuld::test]
async fn a_line_that_waited_tells_the_connection_of_its_measurement() {
    let bridge = Bridge::connected().await.serve();
    let mut publishing = Publishing::of(&bridge.state, "waited");
    let connected = publishing.line().await;
    assert_eq!(connected.as_ref().map(|line| line.status), Some(CONNECTED_BLOCKED));
    let (held, asked) = hold_the_next_answer(&bridge.routing);
    let mut given_up = send(&bridge.router, request("GET", ROUTE_STATUS, None));
    until(&mut given_up, asked).await;
    drop(given_up);
    look_again(&bridge);
    tokio::task::yield_now().await;
    assert!(publishing.publisher.being_made().is_some(), "precondition: it waits");

    assert_eq!(bridge.disconnect().await, []);
    drop(held);

    let next = publishing.next_line(connected.as_ref()).await;
    assert_eq!(next.map(|line| line.status), Some(IDLE));
}

/// As [`a_measurement_that_hangs_is_published_without`], of one that a `Status` began, under a line that was settled.
#[skuld::test]
async fn a_measurement_of_a_status_that_hangs_is_published_without() {
    let bridge = Bridge::new().serve();
    let _clock = StoppedClock::new();
    let mut publishing = Publishing::of(&bridge.state, "status-hangs");
    assert_eq!(publishing.status().await, Some(IDLE));
    let (held, asked) = hold_the_next_answer(&bridge.routing);
    let mut given_up = send(&bridge.router, request("GET", ROUTE_STATUS, None));
    until(&mut given_up, asked).await;
    drop(given_up);

    tokio::time::advance(OVERDUE + TIMER_STEP).await;

    let unknown = status(PublicConnection::Disconnected, PublicBlock::Unknown);
    let without = publishing.line_without_an_answer(&bridge).await;
    assert_eq!(without.as_ref().map(|line| line.status), Some(unknown));
    drop(held);
    let next = publishing.next_line(without.as_ref()).await;
    assert_eq!(next.map(|line| line.status), Some(IDLE));
    assert_eq!(bridge.routing.presence_probes.load(Ordering::SeqCst), 2);
}

#[skuld::test]
async fn a_clean_end_leaves_no_line() {
    let bridge = Bridge::new().serve();
    let publishing = Publishing::of(&bridge.state, "clean-end");
    assert_eq!(publishing.status().await, Some(IDLE));

    publishing.running.end().await;

    assert_eq!(publishing.place.text(), None);
}

/// Through the call the service makes.
/// The sweep of a cover that an earlier run may have left has yet to run, so no start says `off` before it.
#[skuld::test]
async fn a_server_publishes_before_it_serves() {
    let path = test_socket_path("publishes");
    let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
    let place = StatusPlace::new("server");

    let dir = tempfile::tempdir().unwrap();
    let opened = StateFolder::open(crate::test_support::state_lock(dir.path()), None);

    let publisher = server.publish_status(&opened, place.writer());
    while place.text().is_none() {
        assert!(!publisher.has_ended(), "it ended and published nothing");
        tokio::task::yield_now().await;
    }

    let unknown = status(PublicConnection::Disconnected, PublicBlock::Unknown);
    assert_eq!(place.reader().read().map(|line| line.status), Some(unknown));
    publisher.end().await;
    assert_eq!(place.text(), None);
}

/// [`failclosed::recover_cover`](tun_engine::routing::failclosed::recover_cover) outdates the stamps of what it swept, and
/// needs elevation to find one.
#[skuld::test]
async fn a_cover_of_an_earlier_run_is_unconfirmed_until_it_is_swept() {
    let unknown = status(PublicConnection::Disconnected, PublicBlock::Unknown);
    for (swept, expected) in [(true, IDLE), (false, unknown)] {
        let bridge = Bridge::new();
        let proxy = Arc::new(Mutex::new(bridge.manager));
        let path = test_socket_path("earlier-cover");
        let state = IpcState::new(
            Arc::clone(&proxy),
            "test",
            tempfile::tempdir().unwrap().keep(),
            path.to_path_buf(),
            lifecycle(),
        );
        let publisher = state.publisher.clone();
        let server = IpcServer::bind_state(state).unwrap();
        let place = StatusPlace::new("earlier-cover");
        let dir = tempfile::tempdir().unwrap();
        let opened = StateFolder::open(crate::test_support::state_lock(dir.path()), None);
        let running = server.publish_status(&opened, place.writer());
        let line = || async {
            tokio::task::yield_now().await;
            publisher.settled().await.map(|line| line.status)
        };
        assert_eq!(line().await, Some(unknown), "before the sweep");

        let recover = move |dir: &Path, _, _: Option<&BootId>| {
            let lock = CoverLock::acquire(dir);
            if swept {
                lock.outdate_stamps(CoverKind::Transient);
            }
            tun_engine::routing::Recovery {
                action: tun_engine::routing::CoverRecovery::Noop,
                record_intent_on: false,
                presence: CoverPresence::Absent,
            }
        };
        crate::route_recovery::recover_and_record(&proxy, recover).await;

        assert_eq!(line().await, Some(expected), "swept: {swept}");
        let unconfirmed = || async {
            let answer = send(&server.router, request("GET", ROUTE_STATUS, None)).await.unwrap();
            let body = answer.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<StatusResponse>(&body)
                .unwrap()
                .release_unconfirmed
        };
        assert_eq!(unconfirmed().await, !swept, "swept: {swept}");

        let answer = send(&server.router, request("POST", ROUTE_UNBLOCK, None))
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);

        assert!(!unconfirmed().await, "an Unblock released it");
        assert_eq!(line().await, Some(IDLE));
        running.end().await;
    }
}

/// A bridge started by hand with the folders of nobody's service has no place of its own.
#[skuld::test]
async fn a_bridge_of_other_folders_publishes_nothing() {
    use crate::own_folders::service::{service_tests::Service, OuterFolders};
    let service = Service::installed();
    let other = Service::new();
    std::fs::create_dir(&other.own.root).unwrap();
    let path = test_socket_path("other-folders");
    for (folders, publishes) in [(&service.own, true), (&other.own, false)] {
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let outer = OuterFolders::of_a_start(service.own.clone(), &folders.state, &folders.logs, true);
        let start = outer.root_usable().unwrap();

        let (_lock, status_folder) = start.enter_state(&folders.state, &server).await.unwrap();

        assert_eq!(status_folder.is_some(), publishes, "{}", folders.state.display());
    }
}
