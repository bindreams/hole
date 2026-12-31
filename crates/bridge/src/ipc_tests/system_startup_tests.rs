//! "On system startup" over a bridge that serves: after an Unblock, and when the computer starts and the bridge was kept
//! for it, as Windows "Shut down" does.

use std::time::SystemTime;

use super::boot_connect_tests::{Booted, Starting};
use super::ownership_tests::connected;
use super::settings_connect_tests::one_server;
use super::*;
use crate::boot_session::ThisBoot::{self, FirstStart, Restart};
use crate::proxy_manager::proxy_manager_tests::{test_config, MockProxy as ManagerProxy};
use crate::test_support::stated_boot::{stated_boot, BootCall, BootSide};
use hole_common::config::StartupBehavior::{self, AlwaysConnect, DoNotConnect, RestoreLastState};

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// A bridge that has started, with a server in the settings. `answers`: what its reads of the boot find.
async fn running(
    name: &str,
    target: Target,
    on_startup: StartupBehavior,
    answers: impl IntoIterator<Item = ThisBoot>,
) -> (Booted, BootSide) {
    let starting = Starting::new(name, ManagerProxy::new());
    target::apply(starting.dir.path(), &crate::test_support::OWN, |_| target).unwrap();
    save_settings(starting.dir.path(), one_server());
    save_settings(starting.dir.path(), [SettingsChange::SetOnStartup(on_startup)]);
    start_over(starting, answers).await
}

/// `starting` once its start is over.
async fn start_over(starting: Starting, answers: impl IntoIterator<Item = ThisBoot>) -> (Booted, BootSide) {
    let (boot, mut side) = stated_boot(answers);
    let booted = starting.boot_in(boot);
    assert_eq!(side.next_call().await, BootCall::Watch, "before the first read");
    assert_eq!(side.next_call().await, BootCall::Read);
    // The start is over once the proxy is free.
    drop(booted.manager.lock().await);
    side.calls();
    (booted, side)
}

/// Starts the computer at `at`, and waits until the bridge is done with it. Returns what it asked of the boot.
async fn start_the_computer(booted: &Booted, side: &mut BootSide, at: SystemTime) -> Vec<BootCall> {
    side.start_the_computer(at);
    let mut calls = vec![side.next_call().await];
    // The bridge has the proxy from before the read to the end.
    drop(booted.manager.lock().await);
    calls.extend(side.calls());
    calls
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
        let (booted, _side) = running("unblock-restart", Target::Off, AlwaysConnect, [FirstStart]).await;
        assert!(booted.is_connected().await, "setup");
        let settings = || std::fs::read(booted.dir.path().join(crate::settings::STATE_FILE_NAME)).unwrap();
        let before = settings();
        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_unblock(&mut client).await).await, 200);
        assert_eq!(settings(), before, "the server and the choice are the person's");
        let mut dir = booted.stop_and_keep().await;

        for (this_boot, target) in [(Restart, Target::Off), (FirstStart, FROM_SETTINGS)] {
            let starting = Starting::in_folder("unblock-restarted", ManagerProxy::new(), dir);
            let (booted, _side) = start_over(starting, [this_boot]).await;

            assert_eq!(booted.is_connected().await, target == FROM_SETTINGS, "{this_boot:?}");
            assert_eq!(booted.target(), target, "{this_boot:?}");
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
            let answers = [Restart, FirstStart, Restart];
            let (booted, mut side) = running("kept", before.clone(), on_startup, answers).await;
            assert_eq!(booted.is_connected().await, before == FROM_SETTINGS, "setup: {case}");

            let calls = start_the_computer(&booted, &mut side, SystemTime::now()).await;

            assert_eq!(calls, [BootCall::Read, BootCall::Record], "{case}");
            assert_eq!(booted.is_connected().await, after == FROM_SETTINGS, "{case}");
            assert_eq!(booted.target(), after, "{case}");
            let starts = u32::from(before == FROM_SETTINGS || after == FROM_SETTINGS);
            assert_eq!(booted.starts(), starts, "{case}");

            // The same start of the computer, which the record names by now.
            let calls = start_the_computer(&booted, &mut side, SystemTime::now()).await;
            assert_eq!(calls, [BootCall::Read], "{case}");
            assert_eq!(booted.starts(), starts, "{case}: applied twice");
            booted.stop().await;
        }
    });
}

/// "Do not connect" ends the connection as a Disconnect does, with the block it leaves.
#[skuld::test]
fn do_not_connect_lifts_the_block_of_a_bridge_that_was_kept() {
    rt().block_on(async {
        let answers = [Restart, FirstStart];
        let (booted, mut side) = running("kept-block", FROM_SETTINGS, DoNotConnect, answers).await;
        let releases = booted.routing.release_all_calls.load(Ordering::SeqCst);
        *booted.routing.cover_presence.lock().unwrap() = tun_engine::routing::CoverPresence::Live;

        start_the_computer(&booted, &mut side, SystemTime::now()).await;

        assert!(!booted.is_connected().await);
        assert!(booted.routing.release_all_calls.load(Ordering::SeqCst) > releases);
        booted.stop().await;
    });
}

/// The log reports a start of the computer late, and the person has said by then what they want.
#[skuld::test]
fn a_command_since_the_computer_started_stands() {
    #[derive(Debug, Clone, Copy)]
    enum Command {
        Disconnect,
        Unblock,
        Connect,
        /// One that could not finish.
        Exit,
    }
    rt().block_on(async {
        for (command, on_startup, before, after) in [
            (Command::Disconnect, AlwaysConnect, FROM_SETTINGS, Target::Off),
            (Command::Unblock, AlwaysConnect, Target::Off, Target::Off),
            (Command::Connect, DoNotConnect, Target::Off, connected(test_config())),
            (Command::Exit, AlwaysConnect, Target::Off, Target::Off),
        ] {
            let answers = [Restart, FirstStart];
            let (booted, mut side) = running("commanded", before, on_startup, answers).await;
            let started_at = SystemTime::now();
            let mut client = TestClient::connect(&booted.socket).await;
            match command {
                Command::Disconnect => assert_eq!(consume(post_stop(&mut client).await).await, 200),
                Command::Unblock => assert_eq!(consume(post_unblock(&mut client).await).await, 200),
                Command::Connect => {
                    assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 200);
                }
                Command::Exit => {
                    booted.lifecycle.begin_exit(|| false).unwrap();
                    booted.lifecycle.abort_exit();
                }
            }
            let starts = booted.starts();

            let calls = start_the_computer(&booted, &mut side, started_at).await;

            assert_eq!(calls, [BootCall::Read, BootCall::Record], "{command:?}");
            assert_eq!(booted.target(), after, "{command:?}");
            assert_eq!(booted.starts(), starts, "{command:?}");
            booted.stop().await;
        }
    });
}

/// What the person did before they shut the computer down is no answer to its start.
#[skuld::test]
fn a_command_from_before_the_computer_started_does_not_count() {
    rt().block_on(async {
        let (booted, mut side) = running("before", FROM_SETTINGS, AlwaysConnect, [Restart, FirstStart]).await;
        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_stop(&mut client).await).await, 200);
        let since = SystemTime::now() + std::time::Duration::from_secs(3600);

        start_the_computer(&booted, &mut side, since).await;

        assert!(booted.is_connected().await);
        booted.stop().await;
    });
}

/// The Exit is from before the start of the computer: the next bridge applies the choice.
#[skuld::test]
fn a_bridge_that_exits_leaves_the_start_of_the_computer_to_the_next() {
    rt().block_on(async {
        let (booted, mut side) = running("exiting", Target::Off, AlwaysConnect, [Restart, FirstStart]).await;
        booted.lifecycle.begin_exit(|| false).unwrap();
        let since = SystemTime::now() + std::time::Duration::from_secs(3600);

        let calls = start_the_computer(&booted, &mut side, since).await;

        assert_eq!(calls, [BootCall::Read], "recorded, and nobody applied the choice");
        assert_eq!((booted.starts(), booted.target()), (0, Target::Off));
        booted.stop().await;
    });
}
