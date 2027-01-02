//! A person's Connect fails over a connection on record while the system has still to tell which start of the computer this
//! is, which can take for ever.

use std::time::Duration;

use super::boot_connect_tests::{held_proxy, one_thread, panics_once, Booted, Starting};
use super::reconnect_tests::{let_starts_work, set_network, Tries};
use super::settings_connect_tests::one_server;
use super::system_startup_tests::settled;
use super::*;
use crate::boot_session::StartupChoice::{self, Commanded, Due, NotDue, Unknown};
use crate::connection::Need;
use crate::proxy_manager::proxy_manager_tests::MockProxy as ManagerProxy;
use crate::test_support::stated_boot::{stated_boot, BootCall, BootSide};
use crate::test_support::upstream::over_ipv4;
use hole_common::config::StartupBehavior::{self, AlwaysConnect, DoNotConnect, RestoreLastState};

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// A bridge that waits for the system's answer, over a saved target that is connected, and a clock that is paused.
/// `answers`: what it then finds.
pub(super) async fn waiting(
    proxy: ManagerProxy,
    on_startup: StartupBehavior,
    answers: impl IntoIterator<Item = StartupChoice>,
) -> (Booted, BootSide, TestClient) {
    let starting = Starting::new("unanswered", proxy);
    target::apply(starting.dir.path(), &crate::test_support::OWN, |_| FROM_SETTINGS).unwrap();
    save_settings(starting.dir.path(), one_server());
    save_settings(starting.dir.path(), [SettingsChange::SetOnStartup(on_startup)]);
    let (boot, mut side) = stated_boot(answers);
    let booted = starting.boot_in_on_a_paused_clock(boot.held());
    assert_eq!(side.next_call().await, BootCall::Watch);
    let client = TestClient::without_socket(booted.router.clone()).await;
    (booted, side, client)
}

pub(super) async fn connect(client: &mut TestClient) -> u16 {
    consume(post_start_from(client, &SessionSource::Settings, "A").await).await
}

/// Until after the first wait of the pace. The clock gets there only once the bridge has nothing to do before it.
async fn first_wait_passes() {
    tokio::time::sleep(Duration::from_millis(5_100)).await;
}

#[derive(Debug, Clone, Copy)]
enum Cause {
    Pace,
    Network,
    Settings,
}

#[skuld::test]
fn a_failed_connect_is_tried_again_before_the_system_has_answered() {
    for (cause, wait) in [(Cause::Pace, 5), (Cause::Network, 0), (Cause::Settings, 0)] {
        one_thread().block_on(async {
            let (proxy, tries) = Tries::of_a_failing_proxy();
            let (booted, _side, mut client) = waiting(proxy, AlwaysConnect, []).await;
            assert_eq!(connect(&mut client).await, 500);
            assert_eq!(booted.state(), ConnectionState::Reconnecting);

            match cause {
                Cause::Pace => first_wait_passes().await,
                Cause::Network => {
                    booted.reads(3).await;
                    set_network(&booted, over_ipv4(8));
                    booted.routing.net_changes.announce(Ok(())).await;
                    booted.failed(&tries, 2).await;
                }
                Cause::Settings => {
                    let change = SettingsChange::SetDnsAllowInsecureBootstrap(true);
                    assert_eq!(consume(post_settings(&mut client, &change).await).await, 200);
                    booted.failed(&tries, 2).await;
                }
            }

            assert_eq!(tries.waits(1), [wait], "{cause:?}");
            booted.stop().await;
        });
    }
}

/// A choice that is applied replaces the connection that is tried again, and its first try comes at once.
#[skuld::test]
fn the_answer_applies_the_startup_choice_to_a_connection_that_is_tried_again() {
    use ConnectionState::{Connected, Reconnecting, Stopped};
    for (answer, on_startup, state, target) in [
        (Due, DoNotConnect, Stopped, Target::Off),
        (Due, AlwaysConnect, Connected, FROM_SETTINGS),
        (Due, RestoreLastState, Connected, FROM_SETTINGS),
        (NotDue, DoNotConnect, Connected, FROM_SETTINGS),
        (Unknown, RestoreLastState, Connected, FROM_SETTINGS),
        // It is left to the command.
        (Commanded, DoNotConnect, Reconnecting, FROM_SETTINGS),
    ] {
        let case = format!("{answer:?}, {on_startup:?}");
        one_thread().block_on(async {
            let (proxy, tries) = Tries::of_a_failing_proxy();
            let (booted, mut side, mut client) = waiting(proxy, on_startup, [answer]).await;
            assert_eq!(connect(&mut client).await, 500, "{case}");
            first_wait_passes().await;
            assert_eq!(tries.waits(1), [5], "{case}");
            let_starts_work(&booted);

            side.say_which_boot();
            settled(&booted, &mut side).await;

            assert_eq!((booted.state(), booted.target()), (state, target), "{case}");
            if state == Reconnecting {
                booted.until(|| booted.state() == Connected).await;
                assert_eq!(tries.waits(1), [5, 10], "{case}: the pace goes on");
            }
            booted.stop().await;
        });
    }
}

/// One task makes both, so the answer's own start begins only once the try is over.
#[skuld::test]
fn an_answer_during_a_try_is_followed_after_it() {
    one_thread().block_on(async {
        let (proxy, gate, _connecting) = held_proxy();
        let (booted, mut side, mut client) = waiting(proxy, DoNotConnect, [Due]).await;
        booted.proxy.fail_start.store(true, Ordering::SeqCst);
        gate.notify_one();
        assert_eq!(connect(&mut client).await, 500);
        let_starts_work(&booted);
        first_wait_passes().await;
        assert_eq!(booted.need(), Need::Nothing, "a try is under way");

        side.say_which_boot();
        // The try connects.
        gate.notify_one();
        settled(&booted, &mut side).await;

        assert_eq!(booted.proxy.start_calls.load(Ordering::SeqCst), 2);
        assert_eq!(booted.proxy.stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            (booted.state(), booted.target()),
            (ConnectionState::Stopped, Target::Off)
        );
        booted.stop().await;
    });
}

async fn failing_connect(client: &mut TestClient) -> (StartError, bool) {
    let answer = post_start_from(client, &SessionSource::Settings, "A").await;
    let FailedStart { error, tried_again } = failed_start_body(answer).await;
    (error, tried_again)
}

#[skuld::test]
fn the_answer_to_a_connect_that_fails_says_whether_the_bridge_tries_again() {
    one_thread().block_on(async {
        let (proxy, _tries) = Tries::of_a_failing_proxy();
        let (booted, _side, mut client) = waiting(proxy, AlwaysConnect, []).await;

        let (error, tried_again) = failing_connect(&mut client).await;
        assert!(matches!(error, StartError::Failed { .. }), "{error:?}");
        assert!(tried_again, "a connection on record");
        assert_eq!(failing_connect(&mut client).await, (StartError::Reconnecting, true));

        // The Exit can fail, and then the tries go on.
        booted.lifecycle.begin_exit(|| false).unwrap().end().await;
        assert_eq!(failing_connect(&mut client).await, (StartError::Exiting, true));
        booted.lifecycle.abort_exit();

        assert_eq!(consume(post_stop(&mut client).await).await, 200);
        let (error, tried_again) = failing_connect(&mut client).await;
        assert!(matches!(error, StartError::Failed { .. }), "{error:?}");
        assert!(!tried_again, "a first connect");
        booted.stop().await;
    });
}

#[skuld::test]
fn the_answer_to_a_connect_that_panics_says_that_the_bridge_tries_again() {
    one_thread().block_on(async {
        let (proxy, _tries) = Tries::of_a_failing_proxy();
        let (booted, _side, mut client) = waiting(panics_once(proxy), AlwaysConnect, []).await;
        let message = "the start did not finish".into();
        assert_eq!(
            failing_connect(&mut client).await,
            (StartError::Failed { message }, true)
        );
        booted.stop().await;
    });
}
