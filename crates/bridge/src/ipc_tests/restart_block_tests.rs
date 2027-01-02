//! With Lockdown on, a block is in force from the moment a restart is decided until the new session is up or the person
//! ends it. The clock is paused, as in [`restart_tests`](super::restart_tests).

use std::sync::OnceLock;

use tokio::time::Instant;
use tracing_subscriber::filter::LevelFilter;

use super::boot_connect_tests::{one_thread, Booted};
use super::reconnect_tests::{let_starts_work, set_network, Tries};
use super::system_startup_tests::settled;
use super::unanswered_boot_tests::waiting;
use super::*;
use crate::boot_session::StartupChoice::Commanded;
use crate::connection::Need;
use crate::proxy_manager::proxy_manager_tests::{test_config, MockProxy as ManagerProxy, MockRoutingState};
use crate::test_support::explicit;
use crate::test_support::log_capture::capture;
use crate::test_support::stated_boot::BootSide;
use crate::test_support::upstream::{none, over_ipv4};
use hole_common::config::StartupBehavior::AlwaysConnect;
use tun_engine::routing::CoverPresence::{self, Absent, Live, Unreachable};

/// What is in force at each step of a course.
#[derive(Clone, Default)]
struct Seen(Arc<std::sync::Mutex<Vec<(&'static str, CoverPresence)>>>);

impl Seen {
    /// `part_installs`: how many blocks had been put up when only a part of one was there.
    fn note(&self, step: &'static str, routing: &MockRoutingState, part_installs: Option<u32>) {
        let installs = routing.lockdown_engage_calls.load(Ordering::SeqCst);
        let in_force = match part_installs == Some(installs) {
            true => Absent,
            false => *routing.cover_presence.lock().unwrap(),
        };
        self.0.lock().unwrap().push((step, in_force));
    }
}

/// A bridge that the person has connected over network 7, and that still waits for the system to tell which start of the
/// computer this is.
struct Connected {
    booted: Booted,
    boot: BootSide,
    client: TestClient,
    tries: Tries,
    seen: Seen,
}

async fn connected_by_the_person(lockdown: bool) -> Connected {
    connected_from(&SessionSource::Settings, lockdown).await
}

async fn connected_from(source: &SessionSource, lockdown: bool) -> Connected {
    let seen = Seen::default();
    let tries = Tries::default();
    let routing = Arc::<OnceLock<Arc<MockRoutingState>>>::default();
    let proxy = ManagerProxy::new().with_start_hook({
        let (seen, tries, routing) = (seen.clone(), tries.clone(), Arc::clone(&routing));
        move || {
            tries.note();
            if let Some(routing) = routing.get() {
                seen.note("a new start reaches the proxy", routing, None);
            }
        }
    });
    let (booted, boot, mut client) = waiting(proxy, AlwaysConnect, [Commanded]).await;
    if lockdown {
        assert_eq!(consume(post_lockdown(&mut client, true).await).await, 200);
    }
    assert_eq!(consume(post_start_from(&mut client, source, "A").await).await, 200);
    assert!(routing.set(Arc::clone(&booted.routing)).is_ok());
    Connected {
        booted,
        boot,
        client,
        tries,
        seen,
    }
}

impl Connected {
    /// Ticked over a session that runs, it puts up nothing.
    async fn tick_lockdown(&mut self) {
        assert_eq!(consume(post_lockdown(&mut self.client, true).await).await, 200);
        assert_eq!(self.booted.block(), Absent, "setup");
    }

    async fn change_the_network(&self) {
        set_network(&self.booted, over_ipv4(8));
        self.booted.announce_a_change().await;
    }

    async fn waits_after(&self, tries: usize) {
        let waits = || self.tries.count() >= tries && matches!(self.booted.need(), Need::Retry(_));
        self.booted.soon("the wait after a failed try", waits).await;
    }
}

#[derive(Debug, Clone, Copy)]
enum Course {
    Succeeds,
    /// Each new start fails before it puts up a block of its own, and a later one connects.
    Fails,
    /// As [`Self::Fails`], and the bridge settles its startup choice between two tries.
    AnswerBetweenTwoTries,
}

/// What is there of a block when the network changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Absent,
    /// Too little of it to block, which reads as a block that is there.
    Part,
    Whole,
}

#[derive(Debug, Clone, Copy)]
struct Row {
    lockdown: bool,
    block: Block,
    saved: bool,
    course: Course,
}

impl Row {
    fn all() -> Vec<Self> {
        let mut rows = Vec::new();
        for lockdown in [true, false] {
            for block in [Block::Absent, Block::Part, Block::Whole] {
                for saved in [true, false] {
                    for course in [Course::Succeeds, Course::Fails, Course::AnswerBetweenTwoTries] {
                        rows.push(Self {
                            lockdown,
                            block,
                            saved,
                            course,
                        });
                    }
                }
            }
        }
        rows
    }

    /// What is in force at each step, and how many blocks were lifted.
    async fn run(self) -> (Vec<(&'static str, CoverPresence)>, u32) {
        let mut bridge = connected_by_the_person(self.lockdown && self.block == Block::Whole).await;
        if self.lockdown && self.block != Block::Whole {
            bridge.tick_lockdown().await;
        }
        match self.block {
            Block::Absent => {}
            // With Lockdown off, one that an earlier bridge left.
            Block::Part | Block::Whole => *bridge.booted.routing.cover_presence.lock().unwrap() = Live,
        }
        let installs = bridge.booted.routing.lockdown_engage_calls.load(Ordering::SeqCst);
        let part_installs = (self.block == Block::Part).then_some(installs);
        if !self.saved {
            target::apply(bridge.booted.dir.path(), &crate::test_support::OWN, |_| Target::Off).unwrap();
        }
        let (seen, routing) = (bridge.seen.clone(), Arc::clone(&bridge.booted.routing));
        *bridge.booted.routing.on_teardown.lock().unwrap() = Some(Box::new(move || {
            seen.note("the old tunnel goes", &routing, part_installs);
        }));
        let fails = !matches!(self.course, Course::Succeeds);
        bridge.booted.proxy.fail_start.store(fails, Ordering::SeqCst);

        bridge.change_the_network().await;
        match self.course {
            Course::Succeeds => {}
            Course::Fails => bridge.waits_after(3).await,
            Course::AnswerBetweenTwoTries => {
                bridge.waits_after(2).await;
                bridge.boot.say_which_boot();
                settled(&bridge.booted, &mut bridge.boot).await;
                assert_eq!(bridge.tries.count(), 2, "setup: between two tries");
                let routing = &bridge.booted.routing;
                bridge.seen.note("the answer came", routing, part_installs);
            }
        }
        let_starts_work(&bridge.booted);
        let again = || bridge.booted.stops() == 1 && bridge.booted.state() == ConnectionState::Connected;
        bridge.booted.soon("connected again", again).await;
        let routing = &bridge.booted.routing;
        bridge.seen.note("connected again", routing, part_installs);

        let lifted = bridge.booted.blocks_lifted();
        bridge.booted.stop().await;
        let seen = bridge.seen.0.lock().unwrap().clone();
        (seen, lifted)
    }
}

#[skuld::test]
fn a_block_is_in_force_from_the_decision_to_restart_until_the_new_session() {
    let mut wrong = Vec::new();
    for row in Row::all() {
        let (seen, lifted) = one_thread().block_on(row.run());
        assert_eq!(seen[0].0, "the old tunnel goes", "{row:?}");
        let expected = |step| match (row.lockdown, row.block, step) {
            (true, _, _) => Live,
            // It goes with the old session.
            (false, Block::Whole, "the old tunnel goes") => Live,
            (false, _, _) => Absent,
        };
        let steps_are_right = seen.iter().all(|&(step, in_force)| in_force == expected(step));
        if !steps_are_right || lifted != u32::from(!row.lockdown && row.block != Block::Absent) {
            wrong.push(format!("{row:?}: {lifted} lifted, {seen:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} rows:\n{}", wrong.len(), wrong.join("\n"));
}

/// The old tunnel carries the traffic until it goes, and the next session has another device.
#[skuld::test]
fn the_block_of_a_restart_lets_the_old_tunnel_out_and_then_the_new_one() {
    one_thread().block_on(async {
        let mut bridge = connected_by_the_person(false).await;
        bridge.tick_lockdown().await;

        bridge.change_the_network().await;
        bridge.booted.is_connected_again(&bridge.tries, 2).await;

        let devices = bridge.booted.routing.install_luids();
        assert_eq!(devices.len(), 2, "setup");
        assert_eq!(bridge.booted.routing.lockdown_luids(), devices);
        bridge.booted.stop().await;
    });
}

/// Keeps when each install of a block begins.
fn note_installs(routing: &Arc<MockRoutingState>, installs: &Tries) {
    let (state, kept) = (Arc::clone(routing), installs.clone());
    routing.on_next_cover_install(move || {
        kept.note();
        note_installs(&state, &kept);
    });
}

/// A session from `source` over network 7 that is to be made again over network 8, and whose block could not be put up
/// three times, with `before` as what the system says of a block. The next try is 20 s away.
async fn without_its_block(source: &SessionSource, before: CoverPresence) -> (Connected, Tries) {
    let mut bridge = connected_from(source, false).await;
    bridge.tick_lockdown().await;
    *bridge.booted.routing.cover_presence.lock().unwrap() = before;
    bridge.booted.routing.fail_lockdown.store(true, Ordering::SeqCst);
    let installs = Tries::default();
    note_installs(&bridge.booted.routing, &installs);
    bridge.change_the_network().await;
    let third = || installs.count() == 3 || bridge.booted.stops() > 0;
    bridge.booted.soon("three installs", third).await;
    // The try has the proxy until it has told of its failure.
    drop(bridge.booted.manager.lock().await);
    (bridge, installs)
}

impl Connected {
    /// The state, and what the diagnostics say of the bridge.
    async fn told(&mut self) -> (ConnectionState, String) {
        let state = get_status(&mut self.client).await.state;
        (state, get_diagnostics(&mut self.client).await.bridge)
    }
}

fn told_reconnecting() -> (ConnectionState, String) {
    (ConnectionState::Reconnecting, "error".into())
}

fn told_connected() -> (ConnectionState, String) {
    (ConnectionState::Connected, "ok".into())
}

/// Its tunnel still keeps the traffic in.
#[skuld::test]
fn a_session_runs_on_while_its_block_cannot_be_put_up() {
    for before in [Absent, Live, Unreachable] {
        one_thread().block_on(async {
            let (log, guard) = capture(LevelFilter::ERROR);
            let (mut bridge, installs) = without_its_block(&SessionSource::Settings, before).await;
            let fourth = || installs.count() == 4 || bridge.booted.stops() > 0;
            bridge.booted.soon("four installs", fourth).await;

            assert_eq!(bridge.booted.stops(), 0, "{before:?}: the session was torn down");
            assert_eq!(installs.waits(1), [5, 10, 20], "{before:?}");
            drop(guard);
            let log = log.snapshot_string();
            assert!(log.contains("the block could not be put up"), "{before:?}: {log}");

            bridge.booted.routing.fail_lockdown.store(false, Ordering::SeqCst);
            bridge.booted.is_connected_again(&bridge.tries, 2).await;
            assert_eq!((bridge.booted.stops(), bridge.booted.block()), (1, Live), "{before:?}");
            assert_eq!(bridge.told().await, told_connected(), "{before:?}");
            bridge.booted.stop().await;
        });
    }
}

/// The network that its tunnel was made over is not there any more.
#[skuld::test]
fn a_session_whose_block_cannot_be_put_up_is_told_as_reconnecting() {
    one_thread().block_on(async {
        let (mut bridge, _) = without_its_block(&SessionSource::Settings, Absent).await;
        assert_eq!(bridge.told().await, told_reconnecting());

        // The old network is back, so nothing is to be made again.
        set_network(&bridge.booted, over_ipv4(7));
        bridge.booted.announce_a_change().await;
        let back = || bridge.booted.state() == ConnectionState::Connected;
        bridge.booted.soon("connected over the old network", back).await;

        assert_eq!(bridge.told().await, told_connected());
        assert_eq!(bridge.booted.stops(), 0);
        bridge.booted.stop().await;
    });
}

/// Without a network no session is made again, with a block or without.
#[skuld::test]
fn a_session_that_waits_for_a_network_alone_is_told_as_connected_again() {
    one_thread().block_on(async {
        let (mut bridge, _) = without_its_block(&SessionSource::Settings, Absent).await;
        set_network(&bridge.booted, none());

        let waits = || bridge.booted.state() == ConnectionState::Connected;
        bridge.booted.soon("it waits for a network", waits).await;

        assert_eq!(bridge.told().await, told_connected());
        assert_eq!(bridge.booted.stops(), 0);
        bridge.booted.stop().await;
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifts {
    LockdownOff,
    Unblock,
}

impl Lifts {
    async fn send(self, client: &mut TestClient) {
        let answer = match self {
            Lifts::LockdownOff => post_lockdown(client, false).await,
            Lifts::Unblock => post_unblock(client).await,
        };
        assert_eq!(consume(answer).await, 200, "{self:?}");
    }
}

#[skuld::test]
fn what_makes_the_block_unneeded_ends_the_wait_for_it() {
    for lifts in [Lifts::LockdownOff, Lifts::Unblock] {
        one_thread().block_on(async {
            let (mut bridge, installs) = without_its_block(&SessionSource::Settings, Absent).await;
            let began = Instant::now();

            lifts.send(&mut bridge.client).await;
            bridge.booted.is_connected_again(&bridge.tries, 2).await;

            assert_eq!(began.elapsed().as_secs(), 0, "{lifts:?}");
            assert_eq!((installs.count(), bridge.booted.block()), (3, Absent), "{lifts:?}");
            assert_eq!(bridge.told().await, told_connected(), "{lifts:?}");
            bridge.booted.stop().await;
        });
    }
}

#[skuld::test]
fn a_change_of_the_settings_ends_the_wait_of_a_session_that_is_made_from_them() {
    for (source, waits) in [
        (SessionSource::Settings, [0, 5, 10]),
        (explicit(&test_config()), [20, 40, 80]),
    ] {
        one_thread().block_on(async {
            let (mut bridge, installs) = without_its_block(&source, Absent).await;

            let change = SettingsChange::SetDnsAllowInsecureBootstrap(true);
            assert_eq!(consume(post_settings(&mut bridge.client, &change).await).await, 200);
            bridge
                .booted
                .soon("three more installs", || installs.count() == 6)
                .await;

            assert_eq!(installs.waits(3), waits);
            bridge.booted.stop().await;
        });
    }
}

/// The block can be why the tries failed.
#[skuld::test]
fn what_lifts_the_block_is_followed_by_a_try_at_once() {
    for lifts in [Lifts::LockdownOff, Lifts::Unblock] {
        one_thread().block_on(async {
            let mut bridge = connected_by_the_person(true).await;
            bridge.booted.proxy.fail_start.store(true, Ordering::SeqCst);
            bridge.change_the_network().await;
            bridge.waits_after(4).await;

            lifts.send(&mut bridge.client).await;
            bridge.waits_after(7).await;

            assert_eq!(bridge.tries.waits(4), [0, 5, 10], "{lifts:?}");
            assert_eq!(bridge.booted.block(), Absent, "{lifts:?}");
            bridge.booted.stop().await;
        });
    }
}
