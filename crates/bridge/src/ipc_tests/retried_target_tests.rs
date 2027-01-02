//! What the record says once a connection comes up on a later try.

use std::time::Duration;

use super::boot_connect_tests::{one_thread, Booted, Starting};
use super::reconnect_tests::{let_starts_work, Tries};
use super::settings_connect_tests::one_server;
use super::*;
use crate::boot_session::StartupChoice::{self, Commanded, Due, NotDue};
use crate::proxy_manager::proxy_manager_tests::test_config;
use crate::test_support::frozen_clock::FrozenClock;
use crate::test_support::stated_boot::{stated_boot, BootSide};
use hole_common::config::StartupBehavior;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstTry {
    /// Made before the system has told of the latest power-on: the bridge has not connected to the saved target by then.
    ByPerson(Origin),
    AtBoot,
}

/// Where the config of a connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Settings,
    CommandLine,
}

/// What came between the first try, which failed, and the one that connects.
#[derive(Debug, Clone, Copy)]
enum Between {
    Nothing,
    Unblock,
    Disconnect,
    /// The computer is turned on, and its startup choice is to restore the last state.
    PowerOn(StartupChoice),
}

impl Origin {
    fn source(self) -> SessionSource {
        match self {
            Origin::Settings => SessionSource::Settings,
            Origin::CommandLine => explicit(&test_config()),
        }
    }

    fn target(self) -> Target {
        Target::Connected { source: self.source() }
    }
}

/// A bridge whose `first` try has failed over a target of `saved`. `next`: the startup choice at the next power-on.
async fn failed_once(
    first: FirstTry,
    saved: Origin,
    next: Option<StartupChoice>,
) -> (Booted, BootSide, TestClient, FrozenClock) {
    let clock = FrozenClock::new();
    let (proxy, tries) = Tries::of_a_failing_proxy();
    let starting = Starting::new("retried-target", proxy);
    target::apply(starting.dir.path(), &crate::test_support::OWN, |_| saved.target()).unwrap();
    save_settings(starting.dir.path(), one_server());
    let restore = SettingsChange::SetOnStartup(StartupBehavior::RestoreLastState);
    save_settings(starting.dir.path(), [restore]);
    let (booted, side, client) = match first {
        FirstTry::AtBoot => {
            let (boot, side) = stated_boot([Due].into_iter().chain(next));
            let booted = starting.boot_in(boot);
            let client = TestClient::without_socket(booted.router.clone()).await;
            (booted, side, client)
        }
        FirstTry::ByPerson(origin) => {
            let (boot, mut side) = stated_boot([Commanded].into_iter().chain(next));
            let booted = starting.boot_in(boot.held());
            side.next_call().await;
            let mut client = TestClient::without_socket(booted.router.clone()).await;
            let answer = post_start_from(&mut client, &origin.source(), "A").await;
            assert_eq!(consume(answer).await, 500);
            assert_eq!(get_status(&mut client).await.state, ConnectionState::Reconnecting);
            side.say_which_boot();
            (booted, side, client)
        }
    };
    booted.failed(&tries, 1).await;
    assert_eq!(booted.target(), saved.target(), "setup: nothing has connected");
    (booted, side, client, clock)
}

#[skuld::test]
fn a_persons_connection_that_comes_up_on_a_later_try_is_saved() {
    use Between::{Disconnect, Nothing, PowerOn, Unblock};
    use FirstTry::{AtBoot, ByPerson};
    use Origin::{CommandLine, Settings};
    for (first, saved, between, expected) in [
        (ByPerson(Settings), CommandLine, Nothing, Settings.target()),
        (ByPerson(CommandLine), Settings, Nothing, CommandLine.target()),
        (ByPerson(Settings), Settings, Nothing, Settings.target()),
        (ByPerson(Settings), CommandLine, Unblock, Target::Off),
        (ByPerson(Settings), CommandLine, Disconnect, Target::Off),
        // A choice that is applied connects to what was saved, and one that is not due changes nothing.
        (ByPerson(Settings), CommandLine, PowerOn(Due), CommandLine.target()),
        (ByPerson(Settings), CommandLine, PowerOn(NotDue), Settings.target()),
        (AtBoot, CommandLine, Nothing, CommandLine.target()),
        (AtBoot, CommandLine, Unblock, Target::Off),
        (AtBoot, CommandLine, Disconnect, Target::Off),
        (AtBoot, CommandLine, PowerOn(Due), CommandLine.target()),
    ] {
        let case = format!("{first:?} over {saved:?}, then {between:?}");
        one_thread().block_on(async {
            let next = match between {
                PowerOn(choice) => Some(choice),
                Nothing | Unblock | Disconnect => None,
            };
            let (booted, side, mut client, clock) = failed_once(first, saved, next).await;

            let_starts_work(&booted);
            match between {
                Nothing => {}
                Unblock => assert_eq!(consume(post_unblock(&mut client).await).await, 200, "{case}"),
                Disconnect => assert_eq!(consume(post_stop(&mut client).await).await, 200, "{case}"),
                PowerOn(_) => side.report_startup(),
            }
            clock.advance(Duration::from_secs(5)).await;
            let end = match between {
                Disconnect => ConnectionState::Stopped,
                Nothing | Unblock | PowerOn(_) => ConnectionState::Connected,
            };
            booted.until(|| booted.state() == end).await;

            // Whoever connected has the proxy until that is saved.
            drop(booted.manager.lock().await);
            assert_eq!(booted.target(), expected, "{case}");
            booted.stop_from(clock).await;
        });
    }
}
