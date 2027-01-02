//! Cross-platform exit-wait relaunch.
//!
//! When the GUI must replace itself with a new on-disk image (self-heal, or
//! post-update), it can't just spawn-and-exit: the new instance would find the
//! old one still holding the account's instance lock and forward-and-exit
//! ([`crate::single_instance`]). Instead the old GUI spawns the new image with
//! [`spawn_successor`] and blocks on a `READY` line; the new image's
//! [`await_predecessor`] prints it and then waits for the old process to exit,
//! after which its claim finds the instance lock free, or forwards to a launch
//! that won it. A launch made during the handoff waits until the handoff fails,
//! an exit overtakes it or the old process ends
//! ([`crate::single_instance::LaunchIntake`]).
//!
//! The successor reads the predecessor's identity — pid plus the kernel's start
//! token — while the predecessor is provably alive, because the predecessor
//! blocks on `READY` before exiting. The token makes every later step immune to
//! pid recycling: cosca re-verifies it inside `wait()`, and a mismatch reads as
//! "already exited" rather than a wait on a stranger. Nothing is held across the
//! gap. The window is closed by that ordering plus the token, not by cosca
//! alone — `wait` takes an identity as input and cannot manufacture one.
//!
//! `READY` also proves the successor viable before the predecessor commits to
//! exiting. An app that is told to exit meanwhile ends the [`Successor`].
//!
//! Nothing on the successor's side may log through `tracing` or `log`: it runs
//! before the subscriber exists, and stdout carries the handshake.

use std::path::Path;

pub(crate) const AWAIT_ENV: &str = "HOLE_AWAIT_EXIT_PID";
const READY: &str = "READY";

/// argv the successor needs to reproduce an open dashboard. Explicit rather than
/// relying on the default: an older successor (a rollback) defaults to tray-only,
/// which would silently drop the user's open window.
fn successor_args(show_dashboard: bool) -> &'static [&'static str] {
    if show_dashboard {
        &[crate::launch::SHOW_DASHBOARD]
    } else {
        &[]
    }
}

/// Env var to set so the successor suppresses its dashboard, or `None`.
///
/// Suppression travels out-of-band because the successor may predate the flag,
/// and an unknown env var is inert where an unknown flag is a parse error.
fn successor_env(show_dashboard: bool) -> Option<&'static str> {
    if show_dashboard {
        None
    } else {
        Some(crate::launch::NO_DASHBOARD_ENV)
    }
}

/// The process started to take over from this one. Dropping it leaves the process running.
///
/// Until this process ends, the successor only waits for that and holds nothing, so ending it is safe.
pub struct Successor(std::process::Child);

impl Successor {
    /// Ends the process and returns once it is gone.
    pub fn end(mut self) {
        // No wait after a failed kill: the successor waits for this process, so each would wait for the other.
        if let Err(e) = self.0.kill().and_then(|()| self.0.wait()) {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "relaunch: could not end the successor; Hole starts again after this app exits"
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn pid(&self) -> u32 {
        self.0.id()
    }
}

/// Start the canonical image to take over after we exit. An error leaves no
/// process behind.
///
/// The second value blocks until the successor has read our identity (the
/// `READY` line), and fails if the successor ends or answers anything else.
/// Only after it succeeds may the caller exit, at which point the successor's
/// wait fires.
///
/// The wire protocol must not change: `spawn_successor` can spawn
/// an OLDER image (a rollback), so `HOLE_AWAIT_EXIT_PID` keeps its name and its
/// bare-decimal-pid value and the successor still writes the literal `READY`.
pub fn spawn_successor(
    canonical: &Path,
    show_dashboard: bool,
) -> std::io::Result<(Successor, impl FnOnce() -> std::io::Result<()>)> {
    #[allow(clippy::disallowed_methods)]
    // spawns Hole's own canonical image (an absolute path), not an OS tool
    let mut command = std::process::Command::new(canonical);
    command
        .args(successor_args(show_dashboard))
        .env(AWAIT_ENV, std::process::id().to_string())
        .stdout(std::process::Stdio::piped());
    if let Some(key) = successor_env(show_dashboard) {
        command.env(key, "1");
    }
    let mut child = hole_bridge::socket::spawn_without_connections(|| command.spawn())?;
    let stdout = child.stdout.take().expect("stdout was piped");
    Ok((Successor(child), move || read_ready(stdout)))
}

fn read_ready(stdout: impl std::io::Read) -> std::io::Result<()> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(stdout).read_line(&mut line)?;
    if line.trim_end() != READY {
        return Err(std::io::Error::other("successor did not arm exit-wait"));
    }
    Ok(())
}

/// Called at the very top of GUI launch. If we were spawned to take over a
/// predecessor, resolve its identity, signal `READY` (so it may exit), then
/// block until it does — after which a normal launch proceeds uncontested.
/// A no-op (returns immediately) for an ordinary launch.
pub fn await_predecessor() -> std::io::Result<()> {
    let Some(pid) = std::env::var(AWAIT_ENV).ok().and_then(|s| s.parse::<u32>().ok()) else {
        return Ok(());
    };
    // edition 2021: env mutation is still safe-callable.
    std::env::remove_var(AWAIT_ENV);
    let predecessor = cosca::Process::open_pid(pid);
    handshake_then_wait(pid, predecessor, &mut std::io::stdout())
}

/// Print `READY`, then act on the already-resolved predecessor. The resolution
/// is an INPUT, so there is no way to reach the `READY` print without having
/// resolved first — the pid-reuse ordering guard is structural.
///
/// `READY` is always written first. An unassessable predecessor is reported and
/// treated as nothing to wait for. Any other error (the open, the wait, or the
/// handshake write) is returned, for the caller to report before it launches anyway.
fn handshake_then_wait<W: std::io::Write>(
    pid: cosca::identity::RawPid,
    predecessor: Result<Option<cosca::Process>, cosca::error::Error>,
    out: &mut W,
) -> std::io::Result<()> {
    writeln!(out, "{READY}")?;
    out.flush()?;
    match predecessor {
        Ok(Some(p)) => p.wait().map_err(std::io::Error::other),
        Ok(None) => Ok(()),
        Err(cosca::error::Error::Unassessable { .. }) => {
            // No subscriber exists yet, and stdout carries the handshake.
            eprintln!("hole: predecessor pid {pid} could not be assessed; proceeding");
            Ok(())
        }
        Err(e) => Err(std::io::Error::other(e)),
    }
}

#[cfg(test)]
#[path = "relaunch_tests.rs"]
mod relaunch_tests;
