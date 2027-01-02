//! GUI ↔ bridge version-lockstep self-heal.
//!
//! When the GUI detects (via the `X-Hole-Bridge-Version` header) that the
//! bridge runs a different version, it must not operate the mismatched pair.
//! [`decide`] is the pure, `#[cfg]`-free policy; the OS-specific bits live
//! behind the [`capture_startup_identity`]/[`file_identity`] seam and
//! [`crate::relaunch`]. Inert until an update produces a mismatch.

use std::path::{Path, PathBuf};

use crate::relaunch::Successor;
use crate::single_instance::LaunchIntake;

/// What the GUI should do about an observed version mismatch.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SelfHealAction {
    /// Versions match — operate normally.
    Operate,
    /// The installed image changed under us (an update) — relaunch it.
    Relaunch,
    /// We are the installed image but the bridge differs — genuine
    /// misconfiguration; prompt the user to reinstall.
    Reinstall,
    /// The installed file is transiently absent (mid-swap) — retry later.
    Transient,
}

/// Pure self-heal policy. `bridge` is the bridge's reported version, or
/// `None` for an old bridge predating the version stamp (treated as a
/// mismatch). `running` is our startup image identity; `canonical` is the
/// identity of the file at that same path *now*, or `None` if it is
/// transiently absent. Generic over the identity token so it is fully
/// table-testable without touching the filesystem.
pub fn decide<T: PartialEq>(own: &str, bridge: Option<&str>, running: T, canonical: Option<T>) -> SelfHealAction {
    if bridge == Some(own) {
        return SelfHealAction::Operate;
    }
    match canonical {
        None => SelfHealAction::Transient,
        Some(c) if c != running => SelfHealAction::Relaunch,
        Some(_) => SelfHealAction::Reinstall,
    }
}

/// The GUI image identity captured at startup, before any update can rename
/// it. Compared later against the file at the same path: a difference means
/// an update swapped the binary underneath us. The path is derived from
/// `current_exe` (not a hardcoded `Program Files` location), so an update that
/// replaces the file is noticed in any folder. One that moves Hole to another
/// folder is not handled: while the file at the path is absent, `decide`
/// returns [`SelfHealAction::Transient`].
pub struct StartupIdentity {
    pub exe: PathBuf,
    pub id: same_file::Handle,
}

/// Capture the running image's identity once at startup. Returns `None` for
/// dev/snapshot builds (built in lockstep — never self-heal) or if the exe
/// identity cannot be read.
pub fn capture_startup_identity() -> Option<StartupIdentity> {
    if is_dev_build() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let id = same_file::Handle::from_path(&exe).ok()?;
    Some(StartupIdentity { exe, id })
}

/// Dev/snapshot builds are built in lockstep and must never self-heal.
fn is_dev_build() -> bool {
    crate::version::build_version().is_snapshot()
}

/// File identity via the cross-platform `same_file` crate (volume serial +
/// file index on Windows; device + inode on Unix). No FFI, no `#[cfg]`.
pub fn file_identity(p: &Path) -> std::io::Result<same_file::Handle> {
    same_file::Handle::from_path(p)
}

/// Show the path-free "please reinstall" dialog (the `Reinstall` action),
/// blocking until the user dismisses it (so it actually renders before the
/// process exits). The running-image-vs-canonical path detail is logged to
/// `gui.log` at the trigger, never shown — PII stays out of the dialog. Must
/// run off the main thread / reactor; the trigger runs it on a dedicated thread.
fn show_reinstall_dialog(app: &tauri::AppHandle) {
    use tauri_plugin_dialog::DialogExt;
    let _ = app
        .dialog()
        .message("Hole is in an inconsistent state and needs to be reinstalled.")
        .title("Hole")
        .blocking_show();
}

use std::sync::atomic::{AtomicBool, Ordering};

/// Installed image identity, snapshotted at startup via [`init_startup`].
/// `None` ⇒ a dev build that never self-heals.
static STARTUP: std::sync::OnceLock<Option<StartupIdentity>> = std::sync::OnceLock::new();

/// Snapshot the startup image identity. Called once, as the first step of a GUI
/// launch: the launch may then wait for another app to exit, and an update in
/// that time replaces the file at `current_exe`.
pub fn init_startup() {
    let _ = STARTUP.set(capture_startup_identity());
}

/// At most one self-heal evaluation in flight — bounds thread spawns so a
/// stuck `Transient` cannot spawn a thread per poll. A terminal action exits
/// the process; anything else, also an exit that was [prevented](exit_prevented), releases it.
static EVALUATING: AtomicBool = AtomicBool::new(false);

/// The exit that a terminal action asked for does not take place: the app stays, and evaluates the next mismatch.
pub fn exit_prevented() {
    EVALUATING.store(false, Ordering::SeqCst);
}

/// What the person has asked for, as an app that is to be replaced sees it. Each call may block, and returns early once
/// an exit has begun.
pub trait OpenRequests: Send + 'static {
    /// Returns once no request is open and nothing is being told of one.
    fn wait_until_ended(&self);
    /// As [`wait_until_ended`](Self::wait_until_ended), and in the same step takes no more requests and runs `goes`.
    /// `false`, and nothing of that, if an exit has begun, which decides whether the app goes, or if the app `is_to_go` no
    /// more. Both are asked in that step, so neither may call this.
    fn close(&self, is_to_go: impl Fn() -> bool, goes: impl FnOnce()) -> bool;
}

/// Effects seam, so the dispatch shipped in production is exactly the one the
/// tests drive (via a recording stub). Each method may block.
trait SelfHealOs {
    /// Hands off to a successor. `Ok` means that the handoff has completed and the app is going. An exit may still
    /// overtake it: that ends the successor, and if that exit fails, the app stays.
    fn spawn_successor(&mut self) -> std::io::Result<()>;
    fn show_reinstall_dialog(&mut self);
    fn request_exit(&mut self);
}

/// Perform `action` via the seam. Shared by [`trigger`] (production) and the
/// unit tests, so the shipped dispatch IS the tested one.
///
/// What the person asked for ends before the app does.
fn dispatch(action: SelfHealAction, intake: &LaunchIntake, requests: &impl OpenRequests, os: &mut impl SelfHealOs) {
    match action {
        SelfHealAction::Relaunch => {
            // Before the handoff, which makes launches wait.
            requests.wait_until_ended();
            // An exit that was given up has ended the successor, and the app stays.
            if os.spawn_successor().is_ok() && requests.close(|| intake.may_end(), || {}) {
                // Not `leave`, which would end the successor.
                os.request_exit();
            }
        }
        SelfHealAction::Reinstall => {
            os.show_reinstall_dialog();
            if requests.close(|| true, || intake.leave()) {
                os.request_exit();
            }
        }
        SelfHealAction::Operate | SelfHealAction::Transient => {}
    }
}

/// Spawns the successor with the dashboard state read on the main thread, after launches have started to wait for the
/// handoff. `Ok` means that the handoff has completed: the app is going and the successor takes over, unless an exit
/// still overtakes it, as [`SelfHealOs::spawn_successor`] says. After an error or a panic no successor is left, and the
/// app takes launches again unless it was told to exit.
///
/// `on_main_thread` must run its jobs in the order they were queued. `spawn` gets whether to show the dashboard and
/// returns what [`crate::relaunch::spawn_successor`] does.
fn hand_off<R: FnOnce() -> std::io::Result<()>>(
    intake: &LaunchIntake,
    on_main_thread: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
    dashboard_open: impl FnOnce() -> bool + Send + 'static,
    spawn: impl FnOnce(bool) -> std::io::Result<(Successor, R)>,
) -> std::io::Result<()> {
    let handoff = intake
        .begin_handoff()
        .ok_or_else(|| std::io::Error::other("the app is leaving, exiting or already handing off"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    on_main_thread(Box::new(move || {
        let _ = tx.send(dashboard_open());
    }))?;
    // Fails once the job is dropped without having run.
    let show_dashboard = rx.recv().map_err(std::io::Error::other)?;
    let (started, wait_until_ready) = handoff.start(|| spawn(show_dashboard))?;
    wait_until_ready()?;
    started.complete()
}

/// Production effects: relaunch via the exit-wait primitive, the blocking
/// reinstall dialog, and `app.exit`. `exited` records whether a terminal
/// action ran, so the caller knows whether to release the single-flight latch.
struct ProdOs {
    app: tauri::AppHandle,
    exe: PathBuf,
    exited: bool,
}

impl SelfHealOs for ProdOs {
    fn spawn_successor(&mut self) -> std::io::Result<()> {
        use tauri::Manager;
        let app = self.app.clone();
        hand_off(
            &self.app.state::<LaunchIntake>(),
            |job| self.app.run_on_main_thread(job).map_err(std::io::Error::other),
            // `current_label` is authoritative: `webview_windows` still lists a window between `CloseRequested` and
            // the destroy, and not yet one between `allocate` and `build`.
            move || {
                app.state::<hole::dashboard::DashboardWindow>()
                    .current_label()
                    .is_some()
            },
            |show_dashboard| crate::relaunch::spawn_successor(&self.exe, show_dashboard),
        )
        .inspect_err(|e| {
            tracing::warn!(
                error = e as &dyn std::error::Error,
                "self-heal: the version handoff failed"
            )
        })
    }
    fn show_reinstall_dialog(&mut self) {
        show_reinstall_dialog(&self.app);
    }
    fn request_exit(&mut self) {
        self.app.exit(0);
        self.exited = true;
    }
}

/// Production driver, fired on every observed version mismatch. Decides once
/// with the *real* startup-vs-now image identities, then runs the (blocking)
/// dispatch on a dedicated thread — it waits for `requests`, `spawn_successor` waits on the successor's
/// READY and the reinstall dialog blocks until dismissed, neither of which may
/// run on the reactor. The thread is never joined (the process exits on a
/// terminal action).
pub fn trigger(app: &tauri::AppHandle, bridge: Option<String>, requests: impl OpenRequests) {
    let Some(Some(startup)) = STARTUP.get() else {
        return; // dev build (or pre-init) — never self-heal
    };
    if EVALUATING.swap(true, Ordering::SeqCst) {
        return; // an evaluation is already in flight
    }

    // Quick stat inline; compare the startup identity (borrowed) against the
    // file at that path now. Only the blocking dispatch is offloaded.
    let now = file_identity(&startup.exe).ok();
    let action = decide(crate::version::VERSION, bridge.as_deref(), &startup.id, now.as_ref());
    if matches!(action, SelfHealAction::Operate | SelfHealAction::Transient) {
        EVALUATING.store(false, Ordering::SeqCst);
        return;
    }

    tracing::warn!(exe = %startup.exe.display(), ?action, "self-heal: bridge version mismatch");
    let mut os = ProdOs {
        app: app.clone(),
        exe: startup.exe.clone(),
        exited: false,
    };
    let app = app.clone();
    std::thread::spawn(move || {
        use tauri::Manager;
        dispatch(action, &app.state::<LaunchIntake>(), &requests, &mut os);
        if !os.exited {
            // The handoff failed or an exit overtook it: the next status poll retries if the app stays.
            EVALUATING.store(false, Ordering::SeqCst);
        }
    });
}

#[cfg(test)]
#[path = "selfheal_tests.rs"]
mod selfheal_tests;
