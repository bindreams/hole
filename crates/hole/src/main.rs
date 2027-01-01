// Prevent console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// In test mode the bin's `main` becomes a skuld test runner, which makes all
// the regular GUI functions appear unused to clippy.
#![cfg_attr(test, allow(dead_code))]

// A release build must serve the bundled frontend over the custom protocol.
// Without `tauri/custom-protocol` (default-on) the dashboard webview points at
// `devUrl` and a shipped binary shows "localhost refused to connect".
// `tauri::is_dev()` is const, so this is a build failure, not a runtime
// surprise.
const _: () = assert!(
    !(cfg!(not(debug_assertions)) && tauri::is_dev()),
    "release builds of hole must enable `tauri/custom-protocol`"
);

mod asked;
mod autostart;
mod bridge_client;
mod bridge_state;
#[macro_use]
mod cli_log;
mod cli;
mod commands;
mod elevation;
#[cfg(target_os = "macos")]
mod embedded_plugins;
mod exit;
mod forwarded_launch;
mod handover;
mod import_dialog;
mod log_collector;
mod logging;
mod orphan_sweep;
mod path_management;
mod platform;
mod questions;
mod settings_change;
mod setup;
mod started;
mod state;
mod tray;
mod window_menu;

use std::sync::atomic::{AtomicBool, Ordering};

use state::AppState;
use tauri::Manager;

/// Set by `destroy_windows_before_exit` once an explicit `AppHandle::exit(N)` is in progress.
///
/// Destroying the last window fires `ExitRequested { code: None }` again, and the
/// destroys are processed on a later event-loop iteration. While this is set,
/// `keep_running_for_tray` must not `prevent_exit` (it would abort the exit in
/// progress).
static EXITING: AtomicBool = AtomicBool::new(false);

#[cfg(not(test))]
fn main() {
    let cli = cli::parse_args();
    // Read both before the match: it moves `command` out, and a partially moved
    // `cli` cannot be borrowed by a `&self` method.
    let dashboard_flag_present = cli.show_dashboard_flag_present();
    let show_dashboard = cli::resolve_show_dashboard(
        dashboard_flag_present,
        cli.show_dashboard(),
        hole::launch::take_dashboard_suppression(),
    );
    match cli.command {
        Some(cmd) => {
            if dashboard_flag_present {
                eprintln!("error: dashboard flags cannot be combined with a subcommand");
                std::process::exit(2);
            }
            cli::dispatch(cmd);
        }
        None => launch_gui(show_dashboard),
    }
}

// Install the workspace test subscriber + panic hook. The dev-dep
// is gated on cfg(test) because it isn't linked in non-test builds.
// See `crates/test-observability/`.
#[cfg(test)]
hole_test_observability::register!();

#[cfg(test)]
fn main() {
    skuld::run_all();
}

fn launch_gui(show_dashboard: bool) {
    // Before anything that waits: both steps below can block across an update.
    hole::selfheal::init_startup();

    // BEFORE logging redirects stdout into the (lossy) log relay: if we were
    // relaunched to take over a stale predecessor (version self-heal, or
    // post-update), signal READY over the inherited stdout pipe and wait for
    // the predecessor to exit. Routing READY through the relay could drop it
    // and hang the handshake, so it must happen pre-`logging::init`. No-op
    // (returns immediately) for an ordinary launch — the env marker is unset,
    // so no console/stdout is touched. No subscriber yet, so report a (rare)
    // failure to stderr.
    if let Err(e) = hole::relaunch::await_predecessor() {
        eprintln!("hole: await_predecessor failed; launching anyway: {e}");
    }

    // One app per session, decided before any startup work: a duplicate launch
    // forwards its argv and exits here, before it touches the log folder.
    let argv = cli::forwarded_argv(
        std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect(),
        show_dashboard,
    );
    // Also before any other thread: the claim borrows the process's working directory.
    let claim = match hole::single_instance::AppFolder::current() {
        Ok(folder) => folder.claim(&argv),
        Err(e) => hole::single_instance::Claim::unguarded(e),
    };
    let (instance, unguarded) = match claim.outcome {
        hole::single_instance::ClaimOutcome::Owner(instance) => (Some(instance), None),
        hole::single_instance::ClaimOutcome::Forwarded => return,
        hole::single_instance::ClaimOutcome::Unguarded(e) => (None, Some(e)),
    };

    // Determine paths
    let config_dir = dirs::config_dir().expect("no config directory found").join("hole");
    let log_dir = hole_common::logging::resolve_log_dir(None);

    let _log_guard = logging::init(&log_dir);
    if let Some(e) = unguarded {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "single-instance: the app folder is unusable; running without the one-app-per-session guarantee"
        );
    }
    if let Some(e) = claim.forward_failed {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "single-instance: could not forward this launch to the running app; waited for that app to exit"
        );
    }
    if let Some(e) = claim.cwd_not_restored {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "single-instance: could not return to the working directory the app started in"
        );
    }

    // Native-crash observability: report any crash
    // marker a previously-crashed GUI/foreground-bridge left in this dir.
    // GUI startup is synchronous and pre-event-loop, so sweep inline (no
    // spawn_blocking — there is no runtime worker to protect yet).
    tombstone::sweep(&log_dir);

    let user_store = hole::user_store::UserStore::open(&config_dir);
    let unused_old_settings = user_store.unused_old_settings();

    tauri::Builder::default()
        // On macOS the builder's default launcher is a LaunchAgent.
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .app_name(hole::launch::AUTOSTART_NAME)
                .args([hole::launch::NO_SHOW_DASHBOARD])
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        // `.skip_logger()` is critical: `tracing-subscriber 0.3`'s default
        // features include `tracing-log`, which installs `LogTracer` as the
        // global `log` dispatcher during `logging::init()` earlier in
        // `launch_gui`. `tauri-plugin-log`
        // by default *also* calls `log::set_boxed_logger`, which would
        // collide — a second install fails. `skip_logger` makes the plugin
        // only handle JS→Rust IPC: incoming JS `info!`/`error!` calls become
        // Rust `log::*` events that flow through `LogTracer` into our
        // existing `tracing` subscriber → `gui.log`.
        .plugin(tauri_plugin_log::Builder::new().skip_logger().build())
        .invoke_handler(tauri::generate_handler![
            commands::get_user_config,
            commands::set_theme,
            commands::get_settings,
            commands::change_settings,
            commands::failure_shown,
            commands::get_proxy_status,
            commands::get_metrics,
            commands::get_diagnostics,
            commands::get_public_ip,
            commands::test_server,
            commands::evaluate_filter,
            tray::ask_connect,
            tray::start_proxy,
            tray::stop_proxy,
            tray::cancel_proxy,
            tray::get_autostart,
            tray::set_autostart,
            import_dialog::import_from_dialog,
            import_dialog::import_dropped_files,
        ])
        .menu(window_menu::build)
        .on_menu_event(window_menu::handle_event)
        .setup(move |app| {
            app.manage(hole::single_instance::LaunchIntake::default());
            if let Some(instance) = instance {
                let handle = app.handle().clone();
                instance.serve(move |args| {
                    let app = handle.clone();
                    forwarded_launch::answer(
                        &handle.state::<hole::single_instance::LaunchIntake>(),
                        &args,
                        |job| handle.run_on_main_thread(job).map_err(std::io::Error::other),
                        move || tray::open_settings_window(&app),
                    )
                });
            }
            // Manage shared state here (instead of pre-`.setup()`) so that
            // `AppState` has access to a real `tauri::AppHandle` for emitting
            // events.
            app.manage(AppState::new(user_store, app.handle().clone()));
            if util::ownership::is_someone_elses(&config_dir) {
                tracing::warn!(path = %config_dir.display(), "the settings folder belongs to another account");
                use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
                app.dialog()
                    .message(hole::user_store::foreign_folder_dialog_message(&config_dir))
                    .title(hole::user_store::FOREIGN_FOLDER_DIALOG_TITLE)
                    .kind(MessageDialogKind::Error)
                    .show(|_| {});
            }
            if let Some(file) = unused_old_settings {
                use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
                app.dialog()
                    .message(format!(
                        "Hole could not use {file}, the settings file of an earlier version, so the theme starts at the \
                         default. The file was left as it is."
                    ))
                    .title("Settings could not be loaded")
                    .kind(MessageDialogKind::Error)
                    .show(|_| {});
            }
            app.manage(hole::update::UpdateState::default());
            app.manage(tray::TransitionSlot::new());
            app.manage(hole::dashboard::DashboardWindow::new());
            app.manage(std::sync::Arc::new(import_dialog::ImportFlow::default()));
            tray::create_tray(app)?;
            // Tray + webview follow the ProxyStateCell; the reconciler's
            // immediate first tick is the startup resync against the
            // bridge's actual state.
            tray::spawn_proxy_state_sync(app.handle());
            // Startup auto-connect is the bridge's own decision, applied from its
            // persisted `on_startup` preference at each bridge boot; the GUI
            // arms nothing.
            platform::on_setup(app)?;
            // Registrations written before the dashboard flag existed carry no
            // arguments and would open a window at login. Best-effort: never
            // block startup. The detail may embed a filesystem path, so it stays
            // in gui.log rather than a toast.
            match hole::autostart_registration::migrate(hole::launch::AUTOSTART_NAME, hole::launch::NO_SHOW_DASHBOARD) {
                Ok(outcome) => tracing::debug!(?outcome, "autostart argument migration"),
                Err(e) => tracing::warn!(
                    error = &e as &dyn std::error::Error,
                    "autostart argument migration failed"
                ),
            }
            let settled = tray::apply_launch_window(app.handle(), show_dashboard);
            tray::spawn_status_reconciler(app.handle(), settled);
            // Best-effort sweep of `hole-install-*` temp directories left
            // behind by failed elevated installs (`InstallRun` detaches
            // its TempDir on failure so the user can attach the log to
            // support; this cleans those up after a few days). Non-
            // blocking; failures are logged at `warn` only.
            orphan_sweep::spawn_default();
            hole::update::start_update_checker(app.handle().clone(), |app| {
                // `UpdateState` is already updated when this fires; the rebuild
                // reads it on the main thread.
                tray::rebuild_tray_menu(app);
            });
            Ok(())
        })
        .build(tauri::tauri_build_context!())
        .expect("error building Hole")
        .run(handle_run_event);
}

/// Dispatches Tauri run events: tray persistence, macOS reopen, and the exit contract.
fn handle_run_event(app: &tauri::AppHandle, event: tauri::RunEvent) {
    match event {
        // No new process is spawned on reopen, so single-instance never fires;
        // this is the only signal. `has_visible_windows` is ignored: reveal-or-build
        // also covers a minimized dashboard.
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen { .. } => {
            use hole::single_instance::ReopenStep;
            match app.state::<hole::single_instance::LaunchIntake>().reopen() {
                ReopenStep::Open => tray::open_settings_window(app),
                ReopenStep::Remembered => {}
                ReopenStep::Ignored => {}
            }
        }

        tauri::RunEvent::ExitRequested { code: None, api, .. } => keep_running_for_tray(app, &api),
        // An Exit has overtaken the version handoff that asked for this one, and has not ended or was given up.
        tauri::RunEvent::ExitRequested { code: Some(_), api, .. }
            if !app.state::<hole::single_instance::LaunchIntake>().may_end() =>
        {
            api.prevent_exit();
            hole::selfheal::exit_prevented();
        }
        tauri::RunEvent::ExitRequested { code: Some(_), .. } => destroy_windows_before_exit(app),

        // Told to go from outside, with no `ExitRequested`: macOS terminate (Dock > Quit), or Windows ending the
        // session. An exit the app requested itself has settled this before `AppHandle::exit`, and that of a version
        // handoff must keep its successor.
        tauri::RunEvent::Exit if !EXITING.load(Ordering::SeqCst) => {
            app.state::<hole::single_instance::LaunchIntake>().leave()
        }
        tauri::RunEvent::Exit => {}

        _ => {}
    }
}

/// Keeps the app running for the tray icon after the last window is destroyed
/// (`ExitRequested { code: None }`).
fn keep_running_for_tray(app: &tauri::AppHandle, api: &tauri::ExitRequestApi) {
    if EXITING.load(Ordering::SeqCst) {
        return;
    }
    api.prevent_exit();
    #[cfg(target_os = "macos")]
    platform::hide_dock_icon(app);
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

/// Destroys every webview window before an explicit `AppHandle::exit(N)`
/// (`ExitRequested { code: Some(_) }`) and sets `EXITING`. Needed because tao calls `process::exit` at the
/// end of `EventLoop::run`, bypassing every `Drop` in the wry/Tauri tree: a
/// window left alive survives to AtExit, where Chromium logs `Failed to
/// unregister class Chrome_WidgetWin_0. Error = 1412`.
fn destroy_windows_before_exit(app: &tauri::AppHandle) {
    EXITING.store(true, Ordering::SeqCst);
    for window in app.webview_windows().values() {
        // Safe on the main thread: wry routes this to `on_window_close`, not to the
        // `WindowMessage::Destroy` arm of `handle_user_message`, which panics there.
        // On Windows, tao's `runner.handling_events()` guard defers the
        // `ControlFlow::Exit` until the destroy has been processed.
        if let Err(e) = window.destroy() {
            // stderr, not `tracing`: the async appender is not flushed before
            // `process::exit`. Only dev builds have a console to show it.
            eprintln!(
                "warning: failed to destroy webview window {:?} on exit: {e}",
                window.label(),
            );
        }
    }
}
