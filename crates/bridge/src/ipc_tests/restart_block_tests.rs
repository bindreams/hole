//! With Lockdown on, a block is in force from the moment a restart is decided until the new session is up or the person
//! ends it. The clock is paused, as in [`restart_tests`](super::restart_tests).

use std::sync::OnceLock;

use tokio::time::Instant;
use tracing_subscriber::filter::LevelFilter;

use super::boot_connect_tests::{one_thread, Booted};
use super::reconnect_tests::{let_starts_work, set_network, Tries};
use super::system_startup_tests::settled;
use super::unanswered_boot_tests::{connect, waiting};
use super::*;
use crate::boot_session::StartupChoice::Commanded;
use crate::connection::Need;
use crate::proxy_manager::proxy_manager_tests::{MockProxy as ManagerProxy, MockRoutingState};
use crate::test_support::log_capture::capture;
use crate::test_support::stated_boot::BootSide;
use crate::test_support::upstream::over_ipv4;
use hole_common::config::StartupBehavior::AlwaysConnect;
use tun_engine::routing::CoverPresence::{self, Absent, Live, Unreachable};

/// What is in force at each step of a course.
#[derive(Clone, Default)]
struct Seen(Arc<std::sync::Mutex<Vec<(&'static str, CoverPresence)>>>);

impl Seen {
    fn note(&self, step: &'static str, routing: &MockRoutingState) {
        let in_force = *routing.cover_presence.lock().unwrap();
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
    let seen = Seen::default();
    let tries = Tries::default();
    let routing = Arc::<OnceLock<Arc<MockRoutingState>>>::default();
    let proxy = ManagerProxy::new().with_start_hook({
        let (seen, tries, routing) = (seen.clone(), tries.clone(), Arc::clone(&routing));
        move || {
            tries.note();
            if let Some(routing) = routing.get() {
                seen.note("a new start reaches the proxy", routing);
            }
        }
    });
    let (booted, boot, mut client) = waiting(proxy, AlwaysConnect, [Commanded]).await;
    if lockdown {
        assert_eq!(consume(post_lockdown(&mut client, true).await).await, 200);
    }
    assert_eq!(connect(&mut client).await, 200);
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

#[derive(Debug, Clone, Copy)]
struct Row {
    lockdown: bool,
    blocked: bool,
    saved: bool,
    course: Course,
}

impl Row {
    fn all() -> Vec<Self> {
        let mut rows = Vec::new();
        for lockdown in [true, false] {
            for blocked in [true, false] {
                for saved in [true, false] {
                    for course in [Course::Succeeds, Course::Fails, Course::AnswerBetweenTwoTries] {
                        rows.push(Self {
                            lockdown,
                            blocked,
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
        let mut bridge = connected_by_the_person(self.lockdown && self.blocked).await;
        match (self.lockdown, self.blocked) {
            (true, true) => assert_eq!(bridge.booted.block(), Live, "setup"),
            (true, false) => bridge.tick_lockdown().await,
            // One that an earlier bridge left.
            (false, true) => *bridge.booted.routing.cover_presence.lock().unwrap() = Live,
            (false, false) => {}
        }
        if !self.saved {
            target::apply(bridge.booted.dir.path(), &crate::test_support::OWN, |_| Target::Off).unwrap();
        }
        let (seen, routing) = (bridge.seen.clone(), Arc::clone(&bridge.booted.routing));
        *bridge.booted.routing.on_teardown.lock().unwrap() = Some(Box::new(move || {
            seen.note("the old tunnel goes", &routing);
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
                bridge.seen.note("the answer came", &bridge.booted.routing);
            }
        }
        let_starts_work(&bridge.booted);
        let again = || bridge.booted.stops() == 1 && bridge.booted.state() == ConnectionState::Connected;
        bridge.booted.soon("connected again", again).await;
        bridge.seen.note("connected again", &bridge.booted.routing);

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
        let expected = |step| match (row.lockdown, row.blocked, step) {
            (true, _, _) => Live,
            // It goes with the old session.
            (false, true, "the old tunnel goes") => Live,
            (false, _, _) => Absent,
        };
        let steps_are_right = seen.iter().all(|&(step, in_force)| in_force == expected(step));
        if !steps_are_right || lifted != u32::from(!row.lockdown && row.blocked) {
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

/// Its tunnel still keeps the traffic in.
#[skuld::test]
fn a_session_runs_on_while_its_block_cannot_be_put_up() {
    for before in [Absent, Unreachable] {
        one_thread().block_on(async {
            let mut bridge = connected_by_the_person(false).await;
            bridge.tick_lockdown().await;
            *bridge.booted.routing.cover_presence.lock().unwrap() = before;
            bridge.booted.routing.fail_lockdown.store(true, Ordering::SeqCst);
            let installs = Tries::default();
            note_installs(&bridge.booted.routing, &installs);
            let (log, guard) = capture(LevelFilter::ERROR);

            let began = Instant::now();
            bridge.change_the_network().await;
            let fourth = || installs.count() == 4 || bridge.booted.stops() > 0;
            bridge.booted.soon("four installs", fourth).await;

            assert_eq!(bridge.booted.stops(), 0, "{before:?}: the session was torn down");
            assert_eq!(installs.waits(1), [5, 10, 20], "{before:?}");
            assert_eq!(began.elapsed().as_secs(), 35, "{before:?}: the first is not at once");
            drop(guard);
            let log = log.snapshot_string();
            assert!(log.contains("the block could not be put up"), "{before:?}: {log}");
            assert_eq!(get_status(&mut bridge.client).await.state, ConnectionState::Connected);

            bridge.booted.routing.fail_lockdown.store(false, Ordering::SeqCst);
            bridge.booted.is_connected_again(&bridge.tries, 2).await;
            assert_eq!((bridge.booted.stops(), bridge.booted.block()), (1, Live), "{before:?}");
            bridge.booted.stop().await;
        });
    }
}
