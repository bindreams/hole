//! The Exit a person chose: from the click to the end of the process, or to an app that stays because something they
//! had asked for failed.

use std::future::Future;

use hole::single_instance::{LaunchIntake, LaunchKind};
use hole_common::attempt_id::AttemptId;
use hole_common::protocol::BridgeResponse;
use tauri::{AppHandle, Manager};
use tracing::{error, info};

use crate::asked::{Asks, Untold};
use crate::bridge_client::ClientError;
use crate::state::{AppState, BridgeLink};

/// How an Exit ended. Each holds what launches and reopens asked for during it.
#[derive(Debug, PartialEq, Eq)]
enum ExitOutcome {
    /// Something the person had asked for failed, and they are being told. The app stays.
    GivenUp(Option<LaunchKind>),
    /// The app takes nothing more. A launch made during the Exit gets an app of its own.
    Goes(Option<LaunchKind>),
}

/// Exit the app, unless an Exit is under way already. Call it in the handler of the click: it takes back what an Exit
/// does not wait for, and what is clicked next comes after it.
///
/// Persisted `config.enabled` is deliberately untouched: it is the record of
/// the last honored intent; the startup-connect decision is the bridge's own,
/// and the tray renders from bridge Status, never from that flag.
pub(crate) fn begin(app: &AppHandle) {
    let asks = app.state::<AppState>().link.asks().clone();
    let intake = app.state::<LaunchIntake>();
    let Some(let_out) = asks.begin_exit(|| intake.begin_exit()) else {
        info!("an exit is under way already");
        return;
    };
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let stop = || {
            let (sender, let_out) = (app.clone(), let_out.clone());
            // A task of its own: a panic in it must not keep the app from exiting.
            let stop = tauri::async_runtime::spawn(async move {
                let state = sender.state::<AppState>();
                stop_connection(&state.link, &let_out).await
            });
            async {
                match stop.await {
                    Ok(answer) => is_carried_out(&answer),
                    Err(e) => {
                        error!(
                            error = &e as &dyn std::error::Error,
                            "the Stop before the exit did not finish"
                        );
                        false
                    }
                }
            }
        };
        let (outcome, untold) = run(&asks, &app.state::<LaunchIntake>(), stop).await;
        info!(?outcome, ?untold, "the exit has ended");
        if let Some((text, told)) = untold.map(Untold::into_message) {
            crate::tray::show_message(&app, "Hole", text, told);
        }
        match outcome {
            ExitOutcome::GivenUp(asked) => show_what_was_asked(&app, asked),
            ExitOutcome::Goes(asked) => {
                if let Some(kind) = asked {
                    start_again(kind, spawn_successor).await;
                }
                app.exit(0);
            }
        }
    });
}

/// The Stop of an Exit. It starts a stopped service, as that of a Disconnect does.
pub(crate) async fn stop_connection(link: &BridgeLink, let_out: &[AttemptId]) -> Result<BridgeResponse, ClientError> {
    link.stop_for_exit(let_out).await
}

/// The rest of an Exit that has begun: see [`Asks::exit_ended`].
async fn run<S: Future<Output = bool>>(
    asks: &Asks,
    intake: &LaunchIntake,
    stop: impl FnMut() -> S,
) -> (ExitOutcome, Option<Untold>) {
    asks.exit_ended(
        stop,
        || ExitOutcome::GivenUp(intake.abort_exit()),
        || ExitOutcome::Goes(intake.finish_exit()),
    )
    .await
}

/// Whether the bridge has carried out the Stop that it answered so. If not all of it, that is logged.
fn is_carried_out(answer: &Result<BridgeResponse, ClientError>) -> bool {
    match answer {
        Ok(BridgeResponse::Ack) => return true,
        Ok(other) => error!(answer = ?other, "the Stop before the exit did not undo everything"),
        Err(e) => error!(error = e as &dyn std::error::Error, "the Stop before the exit failed"),
    }
    false
}

/// What launches and reopens asked for during an Exit, by an app that stays.
fn show_what_was_asked(app: &AppHandle, asked: Option<LaunchKind>) {
    match asked {
        Some(LaunchKind::Dashboard) => {}
        Some(LaunchKind::Quiet) => return,
        None => return,
    }
    let opener = app.clone();
    if let Err(e) = app.run_on_main_thread(move || crate::tray::open_settings_window(&opener)) {
        error!(error = &e as &dyn std::error::Error, "could not open the dashboard");
    }
}

/// Start the app that a launch made during the Exit asked for. It waits until this process has ended. `spawn` gets whether
/// to show the dashboard and returns what [`hole::relaunch::spawn_successor`] does.
async fn start_again<S, R: FnOnce() -> std::io::Result<()>>(
    kind: LaunchKind,
    spawn: impl FnOnce(bool) -> std::io::Result<(S, R)> + Send + 'static,
) {
    let show_dashboard = match kind {
        LaunchKind::Dashboard => true,
        LaunchKind::Quiet => false,
    };
    let start = move || {
        let (_successor, wait_until_ready) = spawn(show_dashboard)?;
        wait_until_ready()
    };
    let started = tokio::task::spawn_blocking(start).await;
    if let Err(e) = started.unwrap_or_else(|e| Err(std::io::Error::other(e))) {
        error!(
            error = &e as &dyn std::error::Error,
            "could not start Hole again for a launch made during the exit"
        );
    }
}

fn spawn_successor(
    show_dashboard: bool,
) -> std::io::Result<(hole::relaunch::Successor, impl FnOnce() -> std::io::Result<()>)> {
    hole::relaunch::spawn_successor(&std::env::current_exe()?, show_dashboard)
}

#[cfg(test)]
#[path = "exit_tests.rs"]
mod exit_tests;
