//! The supervision sequence: preflight, readiness-gated spawn of bridge, Vite
//! and GUI, then one teardown funnel.

#![allow(clippy::disallowed_methods)] // dev tooling, never privileged

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result};
use cosca::containment::Nesting;
use cosca::tokio::{Child, Command};
use cosca::{ContainMode, Stdio};
use tokio::sync::mpsc;

use crate::ansi::{BOLD, RESET, YELLOW};
use crate::banner::{startup_banner, webview_debug_hint, CDP_PORT, VITE_PORT};
use crate::interrupts::Interrupts;
use crate::mux::{pump, Entry, StreamMode};
use crate::policy::{
    bridge_argv, bridge_hard_kill_permitted, elevation_action, grace_timeout_action, grant_access_argv,
    supervision_exit_code, ChildRole, ElevationAction, ExitCause, GraceTimeoutAction, Os, NETWORK_RESET_WARNING,
};
use crate::ready::{port_in_use, wait_for_port, ReadyListener};
use crate::steps;

const SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(15);
const VITE_READY_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const GRACE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on each stage of the printer drain: the WarnRecovery bridge keeps its
/// pipes open forever, so the printer's channel may never close.
const PRINTER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether `child` has exited; `shutdown()` asks it of the bridge only, whose wait reaps it in the supervision arms.
/// `terminate_tree`'s `killpg` takes an **unpinned pgid** (bindreams/cosca#54), so signalling a reaped child's group
/// can land on an unrelated one. Vite and the GUI never reach `shutdown()` reaped: their funnel only sees an unreaped
/// root (see [`wait_and_kill_leftovers`] and [`teardown_grouped`]).
///
/// cosca also refuses a graceful op on Windows once an exit has been *reported*,
/// because its async backend can release the process handle and stop pinning
/// the pid. That is **not** live here: every spawn in this crate sets
/// `executable()` and so takes the raw backend, which owns its handle for the
/// child's whole life. An argv-only spawn added later would re-open it.
pub(crate) fn has_exited(child: &mut Child) -> bool {
    matches!(child.try_wait(), Ok(Some(_)))
}

/// The hole checkout this dev run belongs to: the root `cargo xtask run hole`
/// pinned, else the one the binary sits in. Only a hole root is returned, so we
/// never npm-install into some other workspace.
pub(crate) fn hole_root() -> Result<std::path::PathBuf> {
    xtask_lib::repo_root::repo_root_from_launch_dir()
        .context("run from inside the hole workspace (or via `cargo xtask run hole`)")
}

/// Create the per-run dir `<parent>/<name>`. On a same-second collision (the
/// dir already exists — a concurrent run the Vite-port guard will reject), fall
/// back to `<name>-<pid>` so the doomed run can't truncate the live run's logs.
pub(crate) fn create_run_dir(parent: &Path, name: &str, pid: u32) -> std::io::Result<std::path::PathBuf> {
    std::fs::create_dir_all(parent)?;
    let primary = parent.join(name);
    match std::fs::create_dir(&primary) {
        Ok(()) => Ok(primary),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let alt = parent.join(format!("{name}-{pid}"));
            std::fs::create_dir_all(&alt)?;
            Ok(alt)
        }
        Err(e) => Err(e),
    }
}

pub async fn main() -> ExitCode {
    // FIRST: interrupt ownership. From here on Ctrl+C/SIGTERM never kills us
    // by default disposition — every phase below watches `interrupts` and
    // routes through teardown/Drops.
    let mut interrupts = Interrupts::install();
    match run(&mut interrupts).await {
        Ok(code) => code,
        Err(e) => {
            if e.downcast_ref::<steps::Interrupted>().is_some() {
                // Interrupt during preflight: `run_step` already tore the
                // child's tree down, guards Drop on return. Same exit code as
                // a steady-state interrupt.
                return ExitCode::from(supervision_exit_code(ExitCause::Interrupted));
            }
            if let Some(step) = e.downcast_ref::<steps::StepFailed>() {
                // npm/cargo failures exit with the child's code and no extra
                // line; stage prints its yellow message.
                if let Some(msg) = &step.message {
                    enote!("{YELLOW}{msg}{RESET}");
                }
                return ExitCode::from(step.code.clamp(1, 255) as u8);
            }
            enote!("{YELLOW}dev-console: {e:#}{RESET}");
            ExitCode::FAILURE
        }
    }
}

async fn run(interrupts: &mut Interrupts) -> Result<ExitCode> {
    let repo_root = hole_root()?;
    std::env::set_current_dir(&repo_root).context("cd to repo root")?;

    // Dev-run capture: <repo>/.tmp/dev-run/<datetime>/ with bridge.log +
    // gui.log (trace, native file sinks redirected here) and dev-console.log
    // (this supervisor's status + the runtime mux at info, ANSI stripped).
    let run_parent = repo_root.join(".tmp").join("dev-run");
    let run_dir = create_run_dir(
        &run_parent,
        &crate::policy::dev_run_subdir_name(chrono::Local::now().naive_local()),
        std::process::id(),
    )
    .context("creating dev-run dir")?;
    crate::transcript::set_global(crate::transcript::Transcript::create(&run_dir.join("dev-console.log")));

    // 1. Privilege policy =============================================================================================
    let euid: Option<u32>;
    #[cfg(unix)]
    {
        // SAFETY: geteuid never fails.
        euid = Some(unsafe { libc::geteuid() });
    }
    #[cfg(windows)]
    {
        euid = None;
    }
    match elevation_action(Os::host(), euid) {
        ElevationAction::WindowsRequireAdmin =>
        {
            #[cfg(windows)]
            if let Err(e) = stepstool::require_elevated() {
                enote!("ERROR: {e}");
                return Ok(ExitCode::FAILURE);
            }
        }
        ElevationAction::PosixErrorRoot => {
            enote!(
                "ERROR: do not run dev mode as root / under sudo.\n\
                 Run `cargo xtask run hole` (no sudo) — dev-console elevates only the\n\
                 bridge itself. Running as root leaves root-owned files in target/."
            );
            return Ok(ExitCode::FAILURE);
        }
        ElevationAction::PosixOk => {}
    }

    // 2. Tools + preflight steps (interrupt-aware; see steps.rs) ======================================================
    let cargo = steps::resolve_tool("cargo")?;
    let npm = steps::resolve_npm()?;
    steps::ensure_node_modules(&npm, interrupts).await?;
    // No workspace build here: dev-console supervises only. The xtask
    // cascade built everything; a standalone run reuses the existing build,
    // which `stage_bindir` (cargo xtask stage) validates.

    // 3. Per-pid stage (guard registered BEFORE mkdir) ================================================================
    let stage_guard = steps::StageDirGuard::register(steps::stage_dir_path(std::process::id()));
    steps::stage_bindir(&cargo, stage_guard.path(), interrupts).await?;

    let bin_name = if cfg!(windows) { "hole.exe" } else { "hole" };
    let bridge_bin = stage_guard.path().join(bin_name);
    let gui_bin = repo_root.join("target").join("debug").join(bin_name);
    let socket_path = std::env::temp_dir().join("hole-dev.sock");
    let state_dir = std::env::temp_dir().join("hole-dev").join("state");
    std::fs::create_dir_all(&state_dir).context("creating bridge state dir")?;

    // 4. Leaked-vite preflight: vite uses strictPort ==================================================================
    if port_in_use(VITE_PORT).await {
        enote!(
            "{YELLOW}Port {VITE_PORT} is already in use — a previous dev run's Vite may have \
             leaked. Kill it (or whatever holds the port) and re-run.{RESET}"
        );
        return Ok(ExitCode::FAILURE);
    }

    // 5. sudo preflight (POSIX) =======================================================================================
    #[cfg(unix)]
    {
        note!("{BOLD}Dev mode needs root for the bridge — caching sudo credentials...{RESET}");
        if let Err(e) = stepstool::prime_sudo() {
            enote!("{YELLOW}{e}{RESET}");
            return Ok(ExitCode::FAILURE);
        }
    }

    // 6. grant-access via the production path =========================================================================
    note!("{BOLD}Granting IPC access (creates hole group, adds user)...{RESET}");
    let ga = grant_access_argv(Os::host(), &bridge_bin.to_string_lossy());
    // Not a supervised child: it runs to completion here and owns no tree.
    let mut cmd = tokio::process::Command::new(&ga[0]);
    cmd.args(&ga[1..]);
    let status = cmd.status().await.context("spawning bridge grant-access")?;
    if !status.success() {
        let code = status.code().unwrap_or(1);
        enote!("{YELLOW}bridge grant-access failed (exit {code}){RESET}");
        return Ok(ExitCode::from(code.clamp(1, 255) as u8));
    }

    // 7. hole-group session gate (POSIX) ==============================================================================
    #[cfg(unix)]
    {
        let gid = match crate::group_gate::hole_gid() {
            Ok(g) => g,
            Err(warn) => {
                enote!("{YELLOW}warning: could not look up 'hole' group: {warn}{RESET}");
                None
            }
        };
        if crate::group_gate::missing_hole_group(gid, &crate::group_gate::current_gids()) {
            enote!(
                "\n{YELLOW}Added you to the 'hole' group, but your current login session \
                 predates it,\nso the dashboard can't reach the bridge yet. Log out and back \
                 in (or reboot),\nthen run `cargo xtask run hole` again. One-time per machine. \
                 (`newgrp hole` may also work.){RESET}"
            );
            return Ok(ExitCode::FAILURE);
        }
    }

    // 8. Banner =======================================================================================================
    let sudo_note = if cfg!(windows) { "" } else { "sudo " };
    note!(
        "{}",
        startup_banner(&socket_path, &state_dir, &run_dir, &bridge_bin, &gui_bin, sudo_note).trim_end()
    );
    note!("");

    supervise_children(
        interrupts,
        &npm,
        &bridge_bin,
        &gui_bin,
        &socket_path,
        &state_dir,
        &run_dir,
    )
    .await
}

/// Spawn-and-supervise with a SINGLE exit funnel: whatever the startup or
/// steady state produced, `shutdown` runs over every child that exists, then
/// the printer is drained (bounded).
async fn supervise_children(
    interrupts: &mut Interrupts,
    npm: &steps::NpmLaunch,
    bridge_bin: &Path,
    gui_bin: &Path,
    socket_path: &Path,
    state_dir: &Path,
    run_dir: &Path,
) -> Result<ExitCode> {
    let (tx, rx) = mpsc::channel::<Entry>(256);
    let (enter_drain_tx, enter_drain_rx) = tokio::sync::oneshot::channel();
    let (finalize_tx, finalize_rx) = tokio::sync::oneshot::channel();
    let mut printer = tokio::spawn(crate::mux::printer(
        rx,
        tokio::io::stdout(),
        crate::transcript::global(),
        enter_drain_rx,
        finalize_rx,
    ));

    let mut bridge: Option<Child> = None;
    let mut vite: Option<Child> = None;
    let mut gui: Option<Child> = None;

    use futures_util::FutureExt as _;
    // The startup+steady body. Early returns are FINE here — the funnel
    // below always runs, on panics too.
    // AssertUnwindSafe: after a panic the funnel touches only the slot
    // Options, which are coherent at every await point.
    let caught = std::panic::AssertUnwindSafe(startup_and_supervise(
        interrupts,
        npm,
        bridge_bin,
        gui_bin,
        socket_path,
        state_dir,
        run_dir,
        &tx,
        &mut bridge,
        &mut vite,
        &mut gui,
    ))
    .catch_unwind()
    .await;
    // We are now shutting down: stop streaming so the trailing entries are
    // collected and emitted in timestamp order. Fired ONCE, before both the
    // panic-arm shutdown and the normal shutdown.
    let _ = enter_drain_tx.send(());
    let outcome: Result<ExitCause> = match caught {
        Ok(outcome) => outcome,
        Err(panic) => {
            // Tear down the children (the root bridge above all) before
            // resuming the panic.
            shutdown(bridge.as_mut(), vite.as_mut(), gui.as_mut()).await;
            std::panic::resume_unwind(panic);
        }
    };

    shutdown(bridge.as_mut(), vite.as_mut(), gui.as_mut()).await;

    drop(tx);
    // Drain. The printer is collecting the post-`enter_drain` tail; on rx
    // close it sorts + flushes. Class-2 bound (external pipes that may never
    // EOF): the WarnRecovery bridge is deliberately never killed, so its pump
    // can hold its sender forever and `rx` never closes. On that timeout fire
    // `finalize` so the printer still sorts + writes what it collected, then
    // re-bound the flush so a wedged stdout can't hang teardown.
    if tokio::time::timeout(PRINTER_DRAIN_TIMEOUT, &mut printer).await.is_err() {
        let _ = finalize_tx.send(());
        if tokio::time::timeout(PRINTER_DRAIN_TIMEOUT, &mut printer).await.is_err() {
            printer.abort();
        }
    }

    let cause = outcome?;
    Ok(ExitCode::from(supervision_exit_code(cause)))
}

#[allow(clippy::too_many_arguments)] // private seam; the funnel needs the slots
async fn startup_and_supervise(
    interrupts: &mut Interrupts,
    npm: &steps::NpmLaunch,
    bridge_bin: &Path,
    gui_bin: &Path,
    socket_path: &Path,
    state_dir: &Path,
    run_dir: &Path,
    tx: &mpsc::Sender<Entry>,
    bridge_slot: &mut Option<Child>,
    vite_slot: &mut Option<Child>,
    gui_slot: &mut Option<Child>,
) -> Result<ExitCause> {
    // Bridge FIRST: the sudo spawns stay back-to-back behind the preflight
    // cache; Vite's readiness wait can't straddle it.
    let ready = ReadyListener::bind().await.context("binding ready listener")?;
    let argv = bridge_argv(
        Os::host(),
        &bridge_bin.to_string_lossy(),
        &socket_path.to_string_lossy(),
        &state_dir.to_string_lossy(),
        &ready.notify_arg(),
    );
    let mut cmd = Command::new();
    cmd.executable(&argv[0]);
    cmd.args(&argv);
    // Per-sink dev logging: file=trace into the run dir, stderr=info to the
    // terminal. These ride the sudo boundary via SUDO_PRESERVE_ENV.
    for (k, v) in crate::policy::dev_run_child_env(run_dir, crate::policy::DEV_RUN_STDERR_BRIDGE) {
        cmd.env(k, v);
    }
    // stdin=null: an expired sudo timestamp gets EOF and exits non-zero
    // instead of hanging on an invisible prompt (with the session detach in
    // spawn_bridge); also the console-corruption discipline every child gets.
    cmd.stdin(Stdio::null())?;
    cmd.stdout(Stdio::pipe())?;
    cmd.stderr(Stdio::pipe())?;
    let bridge = bridge_slot.insert(spawn_bridge(cmd).context("spawning the bridge")?);
    pump_child_output(bridge, ChildRole::Bridge, StreamMode::EntryBuffered, tx);

    // Ready rendezvous: bridge-exit checked before the token; interrupt
    // anywhere tears down via the funnel. The sleep is a failure bound reported
    // to a human, for an out-of-process startup that might never succeed.
    tokio::select! {
        biased;
        status = bridge.wait() => {
            let status = status?;
            // Supervisor status lines print directly to stdout, not via the mux
            // printer, so one can interleave with a child entry; that is accepted.
            note!(
                "{YELLOW}Bridge exited with code {} (sudo credentials may have expired, or a \
                 restrictive sudoers env_check/env_delete rejected --preserve-env){RESET}",
                status.code().unwrap_or(-1)
            );
            return Ok(ExitCause::StartupFailed);
        }
        _ = interrupts.recv() => return Ok(ExitCause::Interrupted),
        r = ready.wait() => {
            r.context("ready listener failed")?;
        }
        _ = tokio::time::sleep(SOCKET_READY_TIMEOUT) => {
            note!("{YELLOW}Bridge did not signal readiness within {}s{RESET}", SOCKET_READY_TIMEOUT.as_secs());
            return Ok(ExitCause::StartupFailed);
        }
    }

    // Vite (after the bridge). FORCE_COLOR=1 restores the colors a piped
    // child disables.
    let mut cmd = Command::new();
    cmd.executable(npm.program());
    cmd.args(npm.full_argv(&["run", "dev"]));
    cmd.env("FORCE_COLOR", "1");
    cmd.stdin(Stdio::null())?;
    cmd.stdout(Stdio::pipe())?;
    cmd.stderr(Stdio::pipe())?;
    cmd.kill_on_drop(true).contain().nesting(Nesting::Mark);
    let vite = vite_slot.insert(cmd.spawn().context("spawning vite (npm run dev)")?);
    pump_child_output(vite, ChildRole::Vite, StreamMode::PerLine, tx);

    // biased + exit-arm-first: a dead Vite is reported as such, never as a
    // false "port up" from an unrelated listener.
    tokio::select! {
        biased;
        status = wait_and_kill_leftovers(vite, "Vite") => {
            // Reaped and its tree gone: nothing left for the funnel to tear down.
            vite_slot.take();
            note!("{YELLOW}Vite exited with code {}{RESET}", status?.code().unwrap_or(-1));
            return Ok(ExitCause::StartupFailed);
        }
        _ = interrupts.recv() => return Ok(ExitCause::Interrupted),
        up = wait_for_port(VITE_PORT, VITE_READY_TIMEOUT) => {
            if !up {
                note!("{YELLOW}Vite did not start on port {VITE_PORT} within {}s{RESET}", VITE_READY_TIMEOUT.as_secs());
                return Ok(ExitCause::StartupFailed);
            }
        }
    }

    // GUI (as the invoking user), webview debug plumbing: append to
    // WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS, never overwrite.
    let existing = std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").unwrap_or_default();
    let cdp = format!("--remote-debugging-port={CDP_PORT}");
    let webview_args = if existing.trim().is_empty() {
        cdp
    } else {
        format!("{} {cdp}", existing.trim())
    };
    if !webview_debug_hint().is_empty() {
        note!("{}", webview_debug_hint());
    }
    let mut cmd = Command::new();
    cmd.executable(gui_bin);
    cmd.arg(gui_bin);
    cmd.env("HOLE_BRIDGE_SOCKET", socket_path);
    cmd.env("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", webview_args);
    for (k, v) in crate::policy::dev_run_child_env(run_dir, crate::policy::DEV_RUN_STDERR_GUI) {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())?;
    cmd.stdout(Stdio::pipe())?;
    cmd.stderr(Stdio::pipe())?;
    cmd.kill_on_drop(true).contain().nesting(Nesting::Mark);
    let gui = gui_slot.insert(cmd.spawn().context("spawning the GUI")?);
    pump_child_output(gui, ChildRole::Gui, StreamMode::EntryBuffered, tx);

    // Steady state: first exit / Ctrl+C / SIGTERM wins. The funnel must not
    // tear down a reaped root, hence `slot.take()`.
    Ok(tokio::select! {
        status = bridge.wait() => exited("bridge", status),
        status = wait_and_kill_leftovers(vite, "Vite") => {
            vite_slot.take();
            exited("vite", status)
        }
        status = wait_and_kill_leftovers(gui, "Gui") => {
            gui_slot.take();
            exited("client", status)
        }
        _ = interrupts.recv() => ExitCause::Interrupted,
    })
}

/// Steady-state child exit → cause. A CLEAN exit (e.g. the user quit the
/// GUI from the tray) ends the session with code 0; a failed exit ends it
/// non-zero.
fn exited(name: &str, status: Result<std::process::ExitStatus, cosca::error::Error>) -> ExitCause {
    match status {
        Ok(s) if s.success() => {
            note!("{YELLOW}{name} exited; shutting down{RESET}");
            ExitCause::ChildExitedClean
        }
        Ok(s) => {
            enote!("{YELLOW}{name} exited unexpectedly ({s}){RESET}");
            ExitCause::ChildFailed
        }
        Err(e) => {
            enote!("{YELLOW}{name} exited unexpectedly (wait error: {e}){RESET}");
            ExitCause::ChildFailed
        }
    }
}

/// Graceful → bounded wait → policy action, per child. Tolerates
/// partially-started runs (None slots).
async fn shutdown(bridge: Option<&mut Child>, vite: Option<&mut Child>, gui: Option<&mut Child>) {
    if bridge.is_none() && vite.is_none() && gui.is_none() {
        return;
    }
    note!("\n{BOLD}Shutting down...{RESET}");
    if let Some(bridge) = bridge {
        // See has_exited: an exited bridge means a possibly-recycled pgid and,
        // on Windows, a released handle — never signal it, and there is
        // nothing left to grace-wait for.
        if !has_exited(bridge) {
            // The group signal, not the lone one: on POSIX the bridge is a
            // sudo wrapper that relays SIGTERM to the root bridge whose
            // handler runs route/DNS teardown. A member this process may not
            // signal is expected there (the root-owned bridge behind sudo),
            // and is non-fatal — but it is logged rather than discarded.
            if let Err(e) = bridge.terminate_tree() {
                // Transcript only, not the terminal: expected on POSIX, where
                // the root-owned bridge behind sudo cannot be probed. Dropping
                // the typed error silently is what this avoids.
                crate::transcript::global()
                    .write_line(&format!("bridge group SIGTERM did not reach every member: {e}"));
            }
            // Class-2 bound: an out-of-process exit that might never come.
            if tokio::time::timeout(GRACE_TIMEOUT, bridge.wait()).await.is_err() {
                match grace_timeout_action(ChildRole::Bridge, Os::host()) {
                    GraceTimeoutAction::WarnRecovery => enote!("{NETWORK_RESET_WARNING}"),
                    GraceTimeoutAction::HardKill if bridge_hard_kill_permitted(Os::host()) => {
                        if let Err(e) = bridge.kill_tree() {
                            enote!("{YELLOW}bridge tree kill: {e}{RESET}");
                        }
                        let _ = bridge.wait().await;
                    }
                    // Unreachable while the policy is correct — which is the
                    // point. The assert reports a regression in debug; this arm
                    // is what still refuses it in release, where the assert is
                    // gone. Falling through would SIGKILL the sudo relay and
                    // orphan the root-owned bridge.
                    GraceTimeoutAction::HardKill => {
                        debug_assert!(
                            bridge_hard_kill_permitted(Os::host()),
                            "policy regression: grace_timeout_action routed the POSIX bridge to a hard kill; \
                             killing through the sudo relay kills sudo and orphans the root bridge"
                        );
                        enote!("{NETWORK_RESET_WARNING}");
                    }
                }
            }
        }
    }
    for (role, slot) in [(ChildRole::Vite, vite), (ChildRole::Gui, gui)] {
        if let Some(gc) = slot {
            teardown_grouped(gc, role).await;
        }
    }
}

/// Waits for `child`'s root to exit, kills the tree it left behind, then reaps
/// the root. The kill comes first because cosca's `Drop` no longer kills a
/// pgid-based tree once the root is reaped (the pgid may name an unrelated
/// group by then), and an unreaped root keeps its pgid ours.
///
/// The root must not have been waited on yet (asserted in debug builds);
/// afterwards the child needs no teardown.
///
/// If the exit cannot be watched without reaping, the root is reaped anyway to
/// end the wait and its tree is left running on POSIX: a group kill after the
/// reap could hit an unrelated group. That is reported, not repaired.
pub(crate) async fn wait_and_kill_leftovers(
    child: &mut Child,
    what: &str,
) -> Result<std::process::ExitStatus, cosca::error::Error> {
    debug_assert_root_unreaped(child, what);
    match watch_unreaped_root(child, (), async |root| root.wait().await).await {
        Ok(()) => kill_tree_reporting(child, what),
        Err(e) => {
            let tree = if cfg!(windows) {
                "its job object kills the tree when the child is dropped"
            } else {
                "its tree is left running, as a group kill after the reap could hit an unrelated group"
            };
            enote!("{YELLOW}{what} exit could not be watched ({e}); {tree}{RESET}");
        }
    }
    child.wait().await
}

/// A root that was reaped has a pgid that may name another group, so a tree kill through it is unsafe.
fn debug_assert_root_unreaped(child: &Child, what: &str) {
    debug_assert!(
        child
            .id()
            .is_none_or(|id| id.exists() != cosca::identity::Existence::Gone),
        "{what}: the root was already reaped; its pgid may name an unrelated group"
    );
}

/// `watch` run on `child`'s root without reaping it. Opened by identity where the child has one; a child whose
/// identity the OS did not report is opened by pid, which cannot be recycled while the root is unreaped. The root must
/// be unreaped: one already gone breaks that contract, is reported, and answers `gone`.
/// `crates/garter/src/binary.rs` holds a copy of this helper; keep the two identical except the report line, which
/// here is `enote!` because dev-console has no tracing subscriber.
async fn watch_unreaped_root<T>(
    child: &cosca::tokio::Child,
    gone: T,
    watch: impl AsyncFnOnce(cosca::tokio::Process) -> Result<T, cosca::error::Error>,
) -> Result<T, cosca::error::Error> {
    let root = match child.id() {
        Some(id) => cosca::tokio::Process::open(id)?,
        None => cosca::tokio::Process::open_pid(child.pid())?,
    };
    match root {
        Some(root) => watch(root).await,
        None => {
            debug_assert!(false, "the unreaped root, pid {}, is gone", child.pid());
            enote!(
                "{YELLOW}the unreaped root, pid {}, is gone; treating it as exited{RESET}",
                child.pid()
            );
            Ok(gone)
        }
    }
}

/// Whether `child`'s root exits within `timeout`, read without reaping it.
async fn root_exited_within(child: &Child, timeout: Duration) -> Result<bool, cosca::error::Error> {
    watch_unreaped_root(child, true, async |root| root.wait_timeout(timeout).await).await
}

/// Signal-only, so the caller's wait is what reaps. A refusal is reported
/// because it means members are still running.
fn kill_tree_reporting(child: &mut Child, what: &str) {
    if let Err(e) = child.kill_tree() {
        enote!("{YELLOW}{what} tree kill did not reach every member: {e}{RESET}");
    }
}

/// Graceful group signal → bounded wait → hard tree-kill → reap. Shared by
/// shutdown() and the grandchild-reap integration test.
///
/// The tree is killed on every path, with the root still unreaped: a root that
/// ended on the signal can leave a member that ignores it, and cosca's `Drop`
/// will not reach that member once the root is reaped. `child` must not have
/// been waited on (see [`wait_and_kill_leftovers`]; asserted in debug builds).
pub(crate) async fn teardown_grouped(child: &mut Child, role: ChildRole) {
    debug_assert_root_unreaped(child, &format!("{role:?}"));
    let exited = match root_exited_within(child, Duration::ZERO).await {
        Ok(exited) => exited,
        Err(e) => {
            enote!("{YELLOW}{role:?} exit could not be watched ({e}){RESET}");
            false
        }
    };
    if !exited {
        // The group signal, not the lone one: Vite is `npm run dev`, and npm exits
        // on SIGTERM without forwarding it — a lone signal would satisfy the grace
        // wait while node and esbuild survived to be SIGKILLed below, silently
        // downgrading a graceful teardown to a hard kill.
        if let Err(e) = child.terminate_tree() {
            // Every error from this call means NO signal went out and the tree is
            // still running, so the grace wait below is about to look like a stall
            // with no cause. Say which it was.
            enote!("{YELLOW}{role:?} did not receive the cooperative signal: {e}{RESET}");
        }
        // Class-2 bound: out-of-process exit that may never come.
        match root_exited_within(child, GRACE_TIMEOUT).await {
            Ok(true) => {}
            Ok(false) => {
                debug_assert_eq!(grace_timeout_action(role, Os::host()), GraceTimeoutAction::HardKill)
            }
            Err(e) => enote!("{YELLOW}{role:?} exit could not be watched ({e}){RESET}"),
        }
    }
    // Signal-only: the wait below is what reaps, and it must run even if the
    // tree teardown reported a refusal — that report is what tells us whether
    // the root actually died.
    kill_tree_reporting(child, &format!("{role:?}"));
    let _ = child.wait().await;
}

/// `ContainMode::Session`: on POSIX it is `setsid`, detaching the controlling TTY so an expired-timestamp
/// sudo cannot prompt on /dev/tty (it EOFs on the null stdin instead) and making
/// the child a group leader for the graceful killpg; on Windows it takes the same
/// root flags as `Strongest`, so the bridge is its own console group inside a
/// kill-on-close job (a crashed supervisor cannot leak a routing-active
/// bridge).
///
/// `Nesting::Opaque` on both platforms: the mark would stop the bridge's own
/// garter from containing its plugin chains, which must nest inside this tree.
fn spawn_bridge(mut cmd: Command) -> Result<Child, cosca::error::Error> {
    // Drop-kill exactly when the policy would force-kill this child anyway. One
    // owner for both decisions, so they cannot drift: on POSIX a SIGKILL through
    // the sudo relay kills sudo and silently ORPHANS the root bridge.
    let kill_on_drop = grace_timeout_action(ChildRole::Bridge, Os::host()) == GraceTimeoutAction::HardKill;
    cmd.kill_on_drop(kill_on_drop)
        .contain_with(ContainMode::Session)
        .nesting(Nesting::Opaque);
    cmd.spawn()
}

/// Two pumps per child, one per pipe: per-stream entries stay atomic via the
/// single printer, but a child's stdout↔stderr write order is not preserved.
/// This relies on bridge/GUI tracing AND panic output landing on stderr only
/// (crates/common/src/logging.rs), so multi-line entries never split across
/// the two pipes.
fn pump_child_output(child: &mut Child, role: ChildRole, mode: StreamMode, tx: &mpsc::Sender<Entry>) {
    if let Some(stdout) = child.stdout() {
        tokio::spawn(pump(stdout, mode, role.prefix(), tx.clone()));
    }
    if let Some(stderr) = child.stderr() {
        tokio::spawn(pump(stderr, mode, role.prefix(), tx.clone()));
    }
}

#[cfg(test)]
#[path = "supervise_tests.rs"]
mod supervise_tests;
