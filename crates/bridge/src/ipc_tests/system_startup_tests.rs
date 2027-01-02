//! "On system startup" over a bridge that serves: after an Unblock, and when the computer starts and the bridge was kept
//! for it, as Windows "Shut down" does.

use super::boot_connect_tests::{assert_told_of_a_panic, held_proxy, one_thread, panics_once, Booted, Starting};
use super::ownership_tests::connected;
use super::reconnect_tests::Tries;
use super::settings_connect_tests::one_server;
use super::*;
use crate::boot_session::StartupChoice::{self, Commanded, Due, NotDue, Unknown};
use crate::proxy_manager::proxy_manager_tests::{test_config, MockProxy as ManagerProxy};
use crate::test_support::log_capture::logs_of;
use crate::test_support::stated_boot::{stalled_boot, stated_boot, BootCall, BootSide};
use hole_common::config::StartupBehavior::{self, AlwaysConnect, DoNotConnect, RestoreLastState};
use util::versioned_file::CreateOutcome;

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// A bridge that has started, with a server in the settings. `answers`: what its reads of the boot find.
async fn running(
    name: &str,
    target: Target,
    on_startup: StartupBehavior,
    answers: impl IntoIterator<Item = StartupChoice>,
) -> (Booted, BootSide) {
    let starting = Starting::new(name, ManagerProxy::new());
    set_up(&starting, target, on_startup);
    start_over(starting, answers).await
}

/// Gives a bridge that has not started a server in the settings.
fn set_up(starting: &Starting, target: Target, on_startup: StartupBehavior) {
    target::apply(starting.dir.path(), &crate::test_support::OWN, |_| target).unwrap();
    save_settings(starting.dir.path(), one_server());
    save_settings(starting.dir.path(), [SettingsChange::SetOnStartup(on_startup)]);
}

/// `starting` once its start is over.
async fn start_over(starting: Starting, answers: impl IntoIterator<Item = StartupChoice>) -> (Booted, BootSide) {
    let (boot, mut side) = stated_boot(answers);
    let booted = starting.boot_in(boot);
    assert_eq!(side.next_call().await, BootCall::Watch);
    settled(&booted, &mut side).await;
    (booted, side)
}

/// Waits until the bridge is done with a start of its own or of the computer. Returns whether it applied the choice.
pub(super) async fn settled(booted: &Booted, side: &mut BootSide) -> bool {
    let applied = loop {
        match side.next_call().await {
            BootCall::Settle { applied, .. } => break applied,
            BootCall::Command | BootCall::Record => {}
            BootCall::Watch => panic!("the bridge watches twice"),
        }
    };
    // The bridge has the proxy until it is done.
    drop(booted.manager.lock().await);
    applied
}

/// The computer is turned on, which the bridge was kept for. Returns whether the bridge applied the choice.
async fn start_the_computer(booted: &Booted, side: &mut BootSide) -> bool {
    side.report_startup();
    settled(booted, side).await
}

impl Booted {
    fn starts(&self) -> u32 {
        self.proxy.start_calls.load(Ordering::SeqCst)
    }

    async fn is_connected(&self) -> bool {
        self.manager.lock().await.state() == ProxyState::Running
    }
}

/// Holds for a later start of the same boot only: in the next boot "Always connect" is the person's own wish.
#[skuld::test]
fn a_start_after_unblock_stays_off() {
    rt().block_on(async {
        let (booted, _side) = running("unblock-restart", Target::Off, AlwaysConnect, [Due, NotDue]).await;
        assert!(booted.is_connected().await, "setup");
        let settings = || std::fs::read(booted.dir.path().join(crate::settings::STATE_FILE_NAME)).unwrap();
        let before = settings();
        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_unblock(&mut client).await).await, 200);
        assert_eq!(settings(), before, "the server and the choice are the person's");
        let mut dir = booted.stop_and_keep().await;

        for (choice, target) in [(NotDue, Target::Off), (Due, FROM_SETTINGS)] {
            let starting = Starting::in_folder("unblock-restarted", ManagerProxy::new(), dir);
            let (booted, _side) = start_over(starting, [choice]).await;

            assert_eq!(booted.is_connected().await, target == FROM_SETTINGS, "{choice:?}");
            assert_eq!(booted.target(), target, "{choice:?}");
            dir = booted.stop_and_keep().await;
        }
    });
}

/// The first row is also a start of the service so early that the log still answers with the boot before.
#[skuld::test]
fn a_start_of_the_computer_applies_the_choice_to_a_bridge_that_was_kept() {
    rt().block_on(async {
        for (on_startup, before, after) in [
            (AlwaysConnect, Target::Off, FROM_SETTINGS),
            (AlwaysConnect, FROM_SETTINGS, FROM_SETTINGS),
            (DoNotConnect, Target::Off, Target::Off),
            (DoNotConnect, FROM_SETTINGS, Target::Off),
            (RestoreLastState, Target::Off, Target::Off),
            (RestoreLastState, FROM_SETTINGS, FROM_SETTINGS),
        ] {
            let case = format!("{on_startup:?} over {before:?}");
            let answers = [NotDue, Due, NotDue];
            let (booted, mut side) = running("kept", before.clone(), on_startup, answers).await;
            assert_eq!(booted.is_connected().await, before == FROM_SETTINGS, "setup: {case}");

            let applied = start_the_computer(&booted, &mut side).await;

            assert!(applied, "{case}");
            assert_eq!(booted.is_connected().await, after == FROM_SETTINGS, "{case}");
            assert_eq!(booted.target(), after, "{case}");
            let starts = u32::from(before == FROM_SETTINGS || after == FROM_SETTINGS);
            assert_eq!(booted.starts(), starts, "{case}");

            // The same start of the computer.
            assert!(!start_the_computer(&booted, &mut side).await, "{case}");
            assert_eq!(booted.starts(), starts, "{case}: applied twice");
            booted.stop().await;
        }
    });
}

/// The record cannot be read. "Always connect" is the person's wish at every start, and the other two go by the target.
#[skuld::test]
fn a_start_of_the_computer_whose_choice_is_unknown_follows_the_persons_wish() {
    rt().block_on(async {
        for (on_startup, before, after) in [
            (AlwaysConnect, Target::Off, FROM_SETTINGS),
            (AlwaysConnect, FROM_SETTINGS, FROM_SETTINGS),
            (DoNotConnect, Target::Off, Target::Off),
            (DoNotConnect, FROM_SETTINGS, FROM_SETTINGS),
            (RestoreLastState, Target::Off, Target::Off),
            (RestoreLastState, FROM_SETTINGS, FROM_SETTINGS),
        ] {
            let case = format!("{on_startup:?} over {before:?}");
            let (booted, mut side) = running("kept-unknown", before, on_startup, [NotDue, Unknown]).await;

            let applied = start_the_computer(&booted, &mut side).await;

            assert!(applied, "{case}");
            assert_eq!(booted.is_connected().await, after == FROM_SETTINGS, "{case}");
            assert_eq!(booted.target(), after, "{case}");
            booted.stop().await;
        }
    });
}

/// "Do not connect" ends the connection as a Disconnect does, with the block it leaves.
#[skuld::test]
fn do_not_connect_lifts_the_block_of_a_bridge_that_was_kept() {
    rt().block_on(async {
        let answers = [NotDue, Due];
        let (booted, mut side) = running("kept-block", FROM_SETTINGS, DoNotConnect, answers).await;
        let releases = booted.routing.release_all_calls.load(Ordering::SeqCst);
        *booted.routing.cover_presence.lock().unwrap() = tun_engine::routing::CoverPresence::Live;

        start_the_computer(&booted, &mut side).await;

        assert!(!booted.is_connected().await);
        assert!(booted.routing.release_all_calls.load(Ordering::SeqCst) > releases);
        booted.stop().await;
    });
}

/// The log reports a start of the computer late, and the person has said by then what they want.
#[skuld::test]
fn a_command_since_the_computer_started_stands() {
    rt().block_on(async {
        for (on_startup, before, after) in [
            (AlwaysConnect, FROM_SETTINGS, Target::Off),
            (DoNotConnect, Target::Off, connected(test_config())),
        ] {
            let (booted, mut side) = running("commanded", before, on_startup, [NotDue, Commanded]).await;
            let mut client = TestClient::connect(&booted.socket).await;
            let answer = match after {
                Target::Off => post_stop(&mut client).await,
                _ => post_start(&mut client, &test_config(), "A").await,
            };
            assert_eq!(consume(answer).await, 200);
            assert_eq!(side.calls(), [BootCall::Command, BootCall::Record], "{on_startup:?}");
            let starts = booted.starts();

            assert!(!start_the_computer(&booted, &mut side).await, "{on_startup:?}");

            assert_eq!(booted.target(), after, "{on_startup:?}");
            assert_eq!(booted.starts(), starts, "{on_startup:?}");
            booted.stop().await;
        }
    });
}

/// What the person did before they shut the computer down is no answer to its start.
#[skuld::test]
fn a_command_from_before_the_computer_started_does_not_count() {
    rt().block_on(async {
        let (booted, mut side) = running("before", FROM_SETTINGS, AlwaysConnect, [NotDue, Due]).await;
        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_stop(&mut client).await).await, 200);

        start_the_computer(&booted, &mut side).await;

        assert!(booted.is_connected().await);
        booted.stop().await;
    });
}

/// The Exit is from before the start of the computer: the next bridge applies the choice.
#[skuld::test]
fn a_bridge_that_exits_leaves_the_start_of_the_computer_to_the_next() {
    rt().block_on(async {
        let (booted, mut side) = running("exiting", Target::Off, AlwaysConnect, [NotDue, Due]).await;
        booted.lifecycle.begin_exit(|| false).unwrap().end().await;

        let applied = start_the_computer(&booted, &mut side).await;

        assert!(!applied, "recorded, and nobody applied the choice");
        assert_eq!((booted.starts(), booted.target()), (0, Target::Off));
        booted.stop().await;
    });
}

/// Nobody asked for Status since the proxy died, so the bridge still counts the session as running.
#[skuld::test]
fn a_start_of_the_computer_replaces_a_session_that_has_died() {
    rt().block_on(async {
        let answers = [NotDue, Due];
        let (booted, mut side) = running("kept-dead", FROM_SETTINGS, AlwaysConnect, answers).await;
        booted.proxy.crashed.store(true, Ordering::SeqCst);
        assert!(booted.is_connected().await, "setup: the death is known already");

        start_the_computer(&booted, &mut side).await;

        assert_eq!(booted.starts(), 2, "the dead session was kept");
        assert!(booted.is_connected().await);
        assert_eq!(booted.target(), FROM_SETTINGS);
        booted.stop().await;
    });
}

/// A bridge with "Always connect" that waits for the system to say which boot this is.
async fn waiting(name: &str, answers: impl IntoIterator<Item = StartupChoice>) -> (Booted, BootSide) {
    waiting_in(Starting::new(name, ManagerProxy::new()), answers).await
}

/// [`waiting`], of a bridge that has not started.
async fn waiting_in(starting: Starting, answers: impl IntoIterator<Item = StartupChoice>) -> (Booted, BootSide) {
    set_up(&starting, Target::Off, AlwaysConnect);
    let (boot, mut side) = stated_boot(answers);
    let mut booted = starting.boot_in(boot.held());
    assert_eq!(side.next_call().await, BootCall::Watch);
    assert!(
        !(&mut booted.serving).await.unwrap(),
        "the start holds the proxy and waits"
    );
    (booted, side)
}

/// The system can take for ever to say it. A Connect, a Disconnect and the stop need the proxy.
#[skuld::test]
fn a_bridge_that_does_not_know_the_boot_yet_takes_commands_and_stops() {
    rt().block_on(async {
        let (booted, mut side) = waiting("boot-unsaid", []).await;
        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 200);
        assert!(booted.is_connected().await);
        assert_eq!(consume(post_stop(&mut client).await).await, 200);
        assert!(!booted.is_connected().await);

        assert_eq!(side.calls(), [BootCall::Command, BootCall::Record].repeat(2));
        booted.stop().await;
    });
}

/// A system that never answers leaves this in the log.
#[skuld::test]
fn the_wait_for_the_system_is_logged_and_so_is_its_end() {
    let logs = logs_of(|| {
        one_thread().block_on(async {
            let (booted, mut side) = waiting("unsaid-logged", [Due]).await;
            tracing::info!("still waits");
            side.say_which_boot();
            settled(&booted, &mut side).await;
            booted.stop().await;
        })
    });

    let (before, after) = logs.split_once("still waits").unwrap();
    assert_eq!(before.matches("waiting for the system to tell").count(), 1, "{logs}");
    assert_eq!(after.matches("the system has answered").count(), 1, "{logs}");
    assert!(!before.contains("the system has answered"), "{logs}");
}

/// What the person did last is then another command: the one that took the start back, or the start that is under way.
#[skuld::test]
fn a_start_that_is_refused_is_no_command() {
    rt().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let starting = Starting::new("refused-start", proxy);
        set_up(&starting, Target::Off, RestoreLastState);
        let (booted, mut side) = start_over(starting, [Due]).await;
        let mut client = TestClient::connect(&booted.socket).await;

        assert_eq!(consume(post_stop_naming(&mut client, &["B"]).await).await, 200);
        assert_eq!(side.calls(), [BootCall::Command, BootCall::Record], "the Disconnect");
        assert_eq!(consume(post_start(&mut client, &test_config(), "B").await).await, 500);
        assert_eq!(side.calls(), [], "taken back");

        let mut other = TestClient::connect(&booted.socket).await;
        let first = tokio::spawn(async move { consume(post_start(&mut other, &test_config(), "A").await).await });
        connecting.await.unwrap();
        assert_eq!(side.calls(), [BootCall::Command, BootCall::Record], "the first Connect");
        assert_eq!(consume(post_start(&mut client, &test_config(), "C").await).await, 409);
        assert_eq!(side.calls(), [], "another is under way");

        gate.notify_one();
        assert_eq!(first.await.unwrap(), 200);
        booted.stop().await;
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Connect,
    Disconnect,
    Unblock,
}

impl Command {
    async fn give(self, booted: &Booted) {
        self.give_over(&mut TestClient::connect(&booted.socket).await).await;
    }

    async fn give_over(self, client: &mut TestClient) {
        let answer = match self {
            Command::Connect => post_start(client, &test_config(), "A").await,
            Command::Disconnect => post_stop(client).await,
            Command::Unblock => post_unblock(client).await,
        };
        assert_eq!(consume(answer).await, 200, "{self:?}");
    }
}

#[skuld::test]
fn a_command_given_while_the_bridge_starts_stands() {
    rt().block_on(async {
        for (command, after) in [
            (Command::Unblock, Target::Off),
            (Command::Disconnect, Target::Off),
            (Command::Connect, connected(test_config())),
        ] {
            let (booted, mut side) = waiting("commanded-start", [Commanded]).await;
            command.give(&booted).await;
            let starts = booted.starts();
            // The command was carried out, and then something else said "connect": the start leaves that alone too.
            target::apply(booted.dir.path(), &crate::test_support::OWN, |_| {
                connected(test_config())
            })
            .unwrap();

            side.say_which_boot();
            settled(&booted, &mut side).await;

            assert_eq!(
                booted.starts(),
                starts,
                "{command:?}: the start connected over the command"
            );
            assert_eq!(booted.is_connected().await, after != Target::Off, "{command:?}");
            booted.stop().await;
        }
    });
}

/// The computer was turned on after the command, while the bridge that was kept for it still waited. A Disconnect, which
/// ends every start admitted so far, does not end this one.
#[skuld::test]
fn a_command_does_not_stand_over_a_start_of_the_computer_that_came_after_it() {
    rt().block_on(async {
        for command in [Command::Unblock, Command::Disconnect] {
            let (booted, mut side) = waiting("commanded-before", [Due]).await;
            command.give(&booted).await;

            side.say_which_boot();
            assert!(settled(&booted, &mut side).await, "{command:?}");

            assert!(booted.is_connected().await, "{command:?}");
            assert_eq!(booted.target(), FROM_SETTINGS, "{command:?}");
            booted.stop().await;
        }
    });
}

/// The choice is left to the next start of the bridge.
#[skuld::test]
fn an_exit_before_the_boot_is_known_connects_nothing() {
    rt().block_on(async {
        let (booted, mut side) = waiting("exit-first", [Due]).await;
        booted.lifecycle.begin_exit(|| false).unwrap().end().await;

        side.say_which_boot();
        assert!(!settled(&booted, &mut side).await);

        assert_eq!((booted.starts(), booted.target()), (0, Target::Off));
        booted.stop().await;
    });
}

/// Turns Lockdown on in the state folder of a bridge that has not started.
fn lock_down(dir: &std::path::Path) {
    lockdown_state::set_enabled(&CoverLock::acquire(dir), true, None).unwrap();
}

/// A bridge with Lockdown on that has connected to a server that is not the settings', and whose session has died
/// unnoticed.
async fn with_a_dead_session(name: &str, on_startup: StartupBehavior) -> (Booted, BootSide) {
    let starting = Starting::new(name, ManagerProxy::new());
    save_settings(starting.dir.path(), one_server());
    save_settings(starting.dir.path(), [SettingsChange::SetOnStartup(on_startup)]);
    lock_down(starting.dir.path());
    let (booted, side) = start_over(starting, [NotDue, Due]).await;
    assert!(booted.is_connected().await, "setup");
    booted.proxy.crashed.store(true, Ordering::SeqCst);
    (booted, side)
}

/// The block stays until the new session has it, and the server is the one the person had chosen.
#[skuld::test]
fn a_dead_session_is_replaced_by_its_like_under_the_same_block() {
    rt().block_on(async {
        for on_startup in [AlwaysConnect, RestoreLastState] {
            let (booted, mut side) = with_a_dead_session("dead-locked", on_startup).await;
            let releases = booted.routing.release_all_calls.load(Ordering::SeqCst);

            start_the_computer(&booted, &mut side).await;

            assert_eq!(
                booted.routing.release_all_calls.load(Ordering::SeqCst),
                releases,
                "{on_startup:?}: the block opened in between"
            );
            assert!(
                booted.target() == connected(test_config()),
                "{on_startup:?}: another server"
            );
            assert_eq!(booted.starts(), 2, "{on_startup:?}");
            booted.stop().await;
        }
    });
}

/// As a Disconnect would: every block goes, also one the firewall cannot tell of, and no old failure stays on show.
#[skuld::test]
fn do_not_connect_ends_a_dead_session_as_a_disconnect_does() {
    rt().block_on(async {
        let (booted, mut side) = with_a_dead_session("dead-unwanted", DoNotConnect).await;
        let releases = booted.routing.release_all_calls.load(Ordering::SeqCst);
        *booted.routing.cover_presence.lock().unwrap() = tun_engine::routing::CoverPresence::Unreachable;

        start_the_computer(&booted, &mut side).await;

        assert_eq!(booted.target(), Target::Off);
        assert!(!booted.is_connected().await);
        assert!(
            booted.routing.release_all_calls.load(Ordering::SeqCst) > releases,
            "nobody tried to lift the block"
        );
        assert!(
            booted.manager.lock().await.last_error().is_none(),
            "the old failure stays on show"
        );
        booted.stop().await;
    });
}

/// The session's target could not be saved, so the file still says that nothing is to be connected.
#[skuld::test]
fn a_bridge_that_learns_the_boot_late_keeps_the_block_of_a_live_session() {
    rt().block_on(async {
        let starting = Starting::new("late-live", ManagerProxy::new());
        lock_down(starting.dir.path());
        let (booted, mut side) = waiting_in(starting, [Commanded]).await;
        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 200);
        target::apply(booted.dir.path(), &crate::test_support::OWN, |_| Target::Off).unwrap();
        let releases = booted.routing.release_all_calls.load(Ordering::SeqCst);

        side.say_which_boot();
        settled(&booted, &mut side).await;

        assert!(booted.is_connected().await);
        assert_eq!(
            booted.routing.release_all_calls.load(Ordering::SeqCst),
            releases,
            "the block of a live session was lifted"
        );
        booted.stop().await;
    });
}

/// Nothing is decided yet, so nothing is told. The Disconnect stands once the system has answered.
#[skuld::test]
fn status_and_disconnect_are_answered_while_the_system_is_asked() {
    rt().block_on(async {
        let (booted, mut side) = waiting("unsaid-status", [Commanded]).await;
        let mut client = TestClient::connect(&booted.socket).await;

        let status = get_status(&mut client).await;
        assert_eq!((status.state, status.error), (ConnectionState::Stopped, None));
        assert_eq!(get_diagnostics(&mut client).await.bridge, "ok");
        assert_eq!(consume(post_stop(&mut client).await).await, 200);
        assert_eq!(side.calls(), [BootCall::Command, BootCall::Record]);

        side.say_which_boot();
        settled(&booted, &mut side).await;
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Stopped);
        assert_eq!((booted.starts(), booted.target()), (0, Target::Off));
        booted.stop().await;
    });
}

// On one thread, since a Disconnect cancels the starts one after the other.
#[skuld::test]
fn a_connect_after_a_late_answer_is_told_and_a_disconnect_ends_it() {
    one_thread().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let (booted, side) = waiting_in(Starting::new("late-connect", proxy), [Due]).await;
        let mut client = TestClient::connect(&booted.socket).await;

        side.say_which_boot();
        connecting.await.expect("the choice is to connect");
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Connecting);

        let other_start = booted.lifecycle.admit_start().unwrap();
        let disconnect = tokio::spawn(async move { consume(post_stop(&mut client).await).await });
        other_start.cancelled().await;
        // A connect that the Disconnect did not end would now be made, and then stopped.
        gate.notify_one();

        assert_eq!(disconnect.await.unwrap(), 200);
        assert_eq!(
            booted.proxy.stop_calls.load(Ordering::SeqCst),
            0,
            "the connect was made"
        );
        assert_eq!(booted.target(), Target::Off);
        booted.stop().await;
    });
}

/// The computer starts while the bridge still tries a connection of the time before.
#[skuld::test]
fn the_startup_choice_replaces_a_connection_that_is_tried_again() {
    for (on_startup, state, target) in [
        (DoNotConnect, ConnectionState::Stopped, Target::Off),
        (AlwaysConnect, ConnectionState::Connected, FROM_SETTINGS),
    ] {
        rt().block_on(async {
            let starting = Starting::new("startup-retry", ManagerProxy::failing_start());
            set_up(&starting, FROM_SETTINGS, on_startup);
            let (booted, mut side) = start_over(starting, [NotDue, Due]).await;
            let mut client = TestClient::connect(&booted.socket).await;
            assert_eq!(get_status(&mut client).await.state, ConnectionState::Reconnecting);
            booted.proxy.fail_start.store(false, Ordering::SeqCst);

            assert!(start_the_computer(&booted, &mut side).await);

            assert_eq!(get_status(&mut client).await.state, state, "{on_startup:?}");
            assert_eq!(booted.target(), target, "{on_startup:?}");
            booted.stop().await;
        });
    }
}

/// It is a new connection, so its failures are counted from the first.
#[skuld::test]
fn a_startup_connect_that_fails_waits_as_after_a_first_failure() {
    one_thread().block_on(async {
        let (proxy, tries) = Tries::of_a_failing_proxy();
        let starting = Starting::new("startup-pace", proxy);
        set_up(&starting, FROM_SETTINGS, AlwaysConnect);
        let (boot, side) = stated_boot([NotDue, Due]);
        let booted = starting.boot_in_on_a_paused_clock(boot);
        booted.failed(&tries, 4).await;

        side.report_startup();
        booted.failed(&tries, 7).await;

        assert_eq!(tries.waits(1), [5, 10, 20, 0, 5, 10]);
        booted.stop().await;
    });
}

/// A connect has panicked at a start of the computer: the bridge serves on, and follows the next one.
async fn assert_serves_on_after_a_panic(booted: Booted, mut side: BootSide) {
    let mut client = TestClient::connect(&booted.socket).await;
    assert_told_of_a_panic(&mut client).await;
    assert_eq!(consume(post_unblock(&mut client).await).await, 200);

    start_the_computer(&booted, &mut side).await;

    let status = get_status(&mut client).await;
    assert_eq!((status.state, status.error), (ConnectionState::Connected, None));
    assert_eq!(get_diagnostics(&mut client).await.bridge, "ok");
    booted.stop().await;
}

#[skuld::test]
fn a_connect_that_panics_after_a_late_answer_is_told_and_the_bridge_serves_on() {
    rt().block_on(async {
        let starting = Starting::new("late-panic", panics_once(ManagerProxy::new()));
        let (booted, mut side) = waiting_in(starting, [Due, Due]).await;

        side.say_which_boot();
        settled(&booted, &mut side).await;

        assert_serves_on_after_a_panic(booted, side).await;
    });
}

#[skuld::test]
fn a_connect_that_panics_at_a_later_start_of_the_computer_is_told_and_the_bridge_serves_on() {
    rt().block_on(async {
        let starting = Starting::new("later-panic", panics_once(ManagerProxy::new()));
        set_up(&starting, Target::Off, AlwaysConnect);
        let (booted, mut side) = start_over(starting, [NotDue, Due, Due]).await;

        start_the_computer(&booted, &mut side).await;

        assert_serves_on_after_a_panic(booted, side).await;
    });
}

/// On one thread, so that a command has gone as far as it can once its record is seen.
#[skuld::test]
fn a_disk_that_stalls_holds_one_command() {
    for command in [Command::Connect, Command::Disconnect] {
        one_thread().block_on(async {
            let connected_before = command == Command::Disconnect;
            let (booted, mut side) = stalled("stalled", connected_before).await;
            let commanding = give_until_recorded(command, &booted, &mut side).await;

            let mut client = TestClient::connect(&booted.socket).await;
            let told = match connected_before {
                true => ConnectionState::Connected,
                false => ConnectionState::Stopped,
            };
            assert_eq!(get_status(&mut client).await.state, told, "{command:?} had an effect");

            side.end_stall();
            commanding.await.unwrap();
            assert_eq!(booted.is_connected().await, !connected_before, "{command:?}");
            booted.stop().await;
        });
    }
}

/// The disk holds the record of an earlier Connect, and that of the Unblock.
#[skuld::test]
fn an_unblock_frees_the_network_while_the_disk_stalls() {
    // One thread for each record, and one for the rest of the work, which is done in the order it came.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(3)
        .build()
        .unwrap();
    rt.block_on(async {
        let (booted, mut side) = stalled("stalled-unblock", false).await;
        let _connecting = give_until_recorded(Command::Connect, &booted, &mut side).await;
        let releases = booted.routing.release_all_calls.load(Ordering::SeqCst);

        let unblocking = give_until_recorded(Command::Unblock, &booted, &mut side).await;
        tokio::task::spawn_blocking(|| {}).await.unwrap();

        assert_eq!(booted.routing.release_all_calls.load(Ordering::SeqCst), releases + 1);
        // An answer to the Unblock would be there before this one.
        get_status(&mut TestClient::connect(&booted.socket).await).await;
        assert!(!unblocking.is_finished(), "answered before the record");
        side.end_stall();
        unblocking.await.unwrap();
        booted.stop().await;
    });
}

/// The claim writes the update's marker, and an Exit waits for it.
#[skuld::test]
fn an_unblock_frees_the_network_while_an_update_claims_its_marker() {
    crate::boot::runtime().unwrap().block_on(async {
        let (booted, _side) = running("claimed-unblock", Target::Off, RestoreLastState, [Due]).await;
        let releases = booted.routing.release_all_calls.load(Ordering::SeqCst);
        let (claiming_tx, claiming) = oneshot::channel();
        let (finish, finished) = std::sync::mpsc::channel::<std::convert::Infallible>();
        let lifecycle = booted.lifecycle.clone();
        let claim = tokio::task::spawn_blocking(move || {
            lifecycle.claim_update(|| {
                claiming_tx.send(()).unwrap();
                let Err(std::sync::mpsc::RecvError) = finished.recv();
                Ok::<_, std::convert::Infallible>(CreateOutcome::Created)
            })
        });
        claiming.await.unwrap();

        Command::Unblock.give(&booted).await;

        assert_eq!(booted.routing.release_all_calls.load(Ordering::SeqCst), releases + 1);
        drop(finish);
        claim.await.unwrap().unwrap().unwrap();
        booted.stop().await;
    });
}

/// The stop ends the request that waits for the record. What comes after the stop gives up the state folder, to which the
/// record may still be written.
#[skuld::test]
async fn a_stop_waits_for_the_record_of_an_unblock() {
    let path = test_socket_path("unblock-stop");
    let (boot, mut side) = stalled_boot([]);
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let lifecycle = Lifecycle::new(CancellationToken::new(), Arc::new(boot));
    let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle).unwrap();
    let request = http::Request::post(hole_common::protocol::ROUTE_UNBLOCK)
        .body(axum::body::Body::empty())
        .unwrap();
    let mut unblocking = Box::pin(server.router.clone().oneshot(request));
    assert!(
        poll_once(unblocking.as_mut()).is_pending(),
        "answered before the record"
    );
    drop(unblocking);

    let mut run = Box::pin(server.run_until(std::future::ready(()), |phase| panic!("{phase:?}")));
    let waits = poll_once(run.as_mut()).is_pending();
    side.end_stall();
    assert!(waits, "the bridge stopped over an unfinished record");

    run.await;
    assert_eq!(side.calls(), [BootCall::Command, BootCall::Record]);
}

/// The release and its records write to the state folder too.
#[skuld::test]
async fn a_stop_waits_for_the_release_of_an_unblock() {
    let dir = tempfile::tempdir().unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    let path = test_socket_path("unblock-release");
    let server = IpcServer::bind(&path, mock_proxy_in(dir.path().to_owned()), "test", lifecycle()).unwrap();
    let request = http::Request::post(hole_common::protocol::ROUTE_UNBLOCK)
        .body(axum::body::Body::empty())
        .unwrap();
    let held = CoverLock::acquire(dir.path());
    let mut unblocking = Box::pin(server.router.clone().oneshot(request));
    assert!(
        poll_once(unblocking.as_mut()).is_pending(),
        "answered before the release"
    );
    drop(unblocking);

    let mut run = Box::pin(server.run_until(std::future::ready(()), |phase| panic!("{phase:?}")));
    let waits = poll_once(run.as_mut()).is_pending();
    drop(held);
    assert!(waits, "the bridge stopped over an unfinished release");

    run.await;
    assert_eq!(lockdown_state::load_intent(dir.path()), lockdown_state::Intent::Off);
}

/// The release waits for the cover lock, which the work with the proxy can hold.
#[skuld::test]
async fn a_stop_names_the_proxy_work_that_an_unblock_waits_for() {
    let dir = tempfile::tempdir().unwrap();
    let path = test_socket_path("unblock-behind");
    let server = IpcServer::bind(&path, mock_proxy_in(dir.path().to_owned()), "test", lifecycle()).unwrap();
    let held = CoverLock::acquire(dir.path());
    let (end, ended) = oneshot::channel::<()>();
    server.detached.spawn_proxy_work(ended);
    let request = http::Request::post(hole_common::protocol::ROUTE_UNBLOCK)
        .body(axum::body::Body::empty())
        .unwrap();
    let mut unblocking = Box::pin(server.router.clone().oneshot(request));
    assert!(
        poll_once(unblocking.as_mut()).is_pending(),
        "answered before the release"
    );
    drop(unblocking);

    let phases = std::cell::RefCell::new(Vec::new());
    let mut run = Box::pin(server.run_until(std::future::ready(()), |phase| phases.borrow_mut().push(phase)));
    assert!(poll_once(run.as_mut()).is_pending());
    let named = phases.borrow().clone();
    end.send(()).unwrap();
    drop(held);
    run.await;

    assert_eq!(named, [StopPhase::AcquireProxy]);
}

/// A bridge that has started, on a disk that stalls.
async fn stalled(name: &str, connected: bool) -> (Booted, BootSide) {
    let starting = Starting::new(name, ManagerProxy::new());
    let target = if connected { FROM_SETTINGS } else { Target::Off };
    set_up(&starting, target, RestoreLastState);
    let (boot, mut side) = stalled_boot([Due]);
    let booted = starting.boot_in(boot);
    assert_eq!(side.next_call().await, BootCall::Watch);
    settled(&booted, &mut side).await;
    (booted, side)
}

/// Returns once the record of `command` has begun.
async fn give_until_recorded(command: Command, booted: &Booted, side: &mut BootSide) -> JoinHandle<()> {
    let mut client = TestClient::connect(&booted.socket).await;
    let giving = tokio::spawn(async move { command.give_over(&mut client).await });
    assert_eq!(side.next_call().await, BootCall::Command);
    assert_eq!(side.next_call().await, BootCall::Record);
    giving
}

/// What Status tells of the connection, and whether it tells that the bridge can still connect by itself.
async fn told(booted: &Booted) -> (ConnectionState, bool) {
    let status = get_status(&mut TestClient::connect(&booted.socket).await).await;
    (status.state, status.startup_choice_pending)
}

/// The app counts such a connect as something that a Disconnect ends.
#[skuld::test]
fn status_tells_of_a_startup_choice_that_is_still_to_come() {
    use ConnectionState::{Connected, Stopped};
    one_thread().block_on(async {
        // The system takes its time.
        let (booted, mut side) = waiting("pending", [Due, NotDue]).await;
        assert_eq!(told(&booted).await, (Stopped, true), "at the start");
        side.say_which_boot();
        settled(&booted, &mut side).await;
        assert_eq!(told(&booted).await, (Connected, false), "connected");

        // The computer starts again, and the bridge waits for the proxy.
        let taken = booted.manager.lock().await;
        side.report_startup();
        tokio::task::yield_now().await;
        assert_eq!(told(&booted).await, (Connected, true), "at a start of the computer");
        drop(taken);
        settled(&booted, &mut side).await;
        assert_eq!(told(&booted).await, (Connected, false), "not due");
        booted.stop().await;

        // The system cannot tell when the bridge starts, and tells later.
        let starting = Starting::new("pending-untold", ManagerProxy::new());
        set_up(&starting, Target::Off, AlwaysConnect);
        let (boot, mut side) = stated_boot([NotDue, Due]);
        let booted = starting.boot_in(boot.untold());
        assert_eq!(side.next_call().await, BootCall::Watch);
        settled(&booted, &mut side).await;
        assert_eq!(told(&booted).await, (Stopped, true), "untold");
        start_the_computer(&booted, &mut side).await;
        assert_eq!(told(&booted).await, (Connected, false), "told");
        booted.stop().await;
    });
}

/// A connect by the choice is told of before the choice stops being told of.
#[skuld::test]
fn a_startup_choice_goes_over_into_its_connect() {
    one_thread().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let (booted, mut side) = waiting_in(Starting::new("pending-connect", proxy), [Due]).await;

        side.say_which_boot();
        connecting.await.unwrap();

        assert_eq!(told(&booted).await, (ConnectionState::Connecting, false));
        gate.notify_one();
        settled(&booted, &mut side).await;
        booted.stop().await;
    });
}
