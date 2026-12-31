//! Runs the program that carries out a [`RouteOp::Program`](super::RouteOp::Program): macOS's `route(8)`.

use std::process::Command;
use std::sync::atomic::Ordering;

use tracing::{debug, warn};
use util::system_tool::SystemTool;

use super::{
    exit_code, log_route_command, macos_route_command_succeeded, macos_route_confirmed_absent, Phase,
    ROUTING_SUBPROCESS_SPAWN_COUNT,
};
use crate::error::CommandFailure;

/// Spawn one route program, log it, and report whether the route's state is
/// now CONFIRMED for this phase's own question — "did it go in" for the FATAL
/// install phase, "is it now gone" for every BEST_EFFORT phase (see the
/// Success-oracle section of the parent module).
pub(super) fn exec_program<P: Phase>(tool: SystemTool, args: &[String], phase: P) -> Result<(), CommandFailure> {
    let (built, cmd) = route_command(tool, args);
    run_built(built, cmd, phase)
}

/// The `Command` for `tool args…` (or why it cannot be built) and its argv text
/// for logs.
pub(super) fn route_command(tool: SystemTool, args: &[String]) -> (std::io::Result<Command>, String) {
    let built = tool.command().map(|mut command| {
        command.args(args);
        command
    });
    (built, tool.display_with(args))
}

/// [`run_command`] for a command whose tool path may be unavailable; that is a
/// spawn failure, not a panic.
pub(super) fn run_built<P: Phase>(
    built: std::io::Result<Command>,
    cmd: String,
    phase: P,
) -> Result<(), CommandFailure> {
    match built {
        Ok(command) => run_command(command, cmd, phase),
        Err(e) => Err(spawn_failed(phase.name(), &cmd, e)),
    }
}

/// Log a route command that never ran and wrap the cause.
fn spawn_failed(phase_name: &str, cmd: &str, e: std::io::Error) -> CommandFailure {
    warn!(
        phase = phase_name,
        cmd,
        error = &e as &dyn std::error::Error,
        "route command failed to spawn"
    );
    CommandFailure::Spawn(e)
}

/// The spawn-and-judge half of [`exec_program`], split out so tests can drive the
/// real exit-code handling with a harmless command (a shell that only sets an
/// exit code) instead of a program that would touch the host table.
/// `cmd` is the argv text for logs.
pub(super) fn run_command<P: Phase>(mut command: Command, cmd: String, phase: P) -> Result<(), CommandFailure> {
    let phase_name = phase.name();
    ROUTING_SUBPROCESS_SPAWN_COUNT.fetch_add(1, Ordering::SeqCst);
    log_route_command(phase_name, &cmd);

    let output = match command.output() {
        Ok(output) => output,
        Err(e) => return Err(spawn_failed(phase_name, &cmd, e)),
    };
    let exit_code = exit_code(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);

    let outcome = if P::BEST_EFFORT {
        macos_route_confirmed_absent(&output)
    } else {
        macos_route_command_succeeded(&output)
    };

    let Err(failure) = outcome else {
        // Success log at debug level. Kept out of info to avoid drowning the
        // per-run log in route noise, but visible when an investigation turns
        // on hole_bridge=debug. `route` prints what it did on stdout.
        debug!(phase = phase_name, cmd, exit_code,
               stdout = %stdout.trim(), stderr = %stderr.trim(),
               "route command confirmed");
        return Ok(());
    };

    if P::BEST_EFFORT {
        // Non-zero exits here are the unavoidable consequence of
        // non-transactional install + best-effort cleanup; warning would drown
        // legitimate signal.
        debug!(phase = phase_name, cmd, exit_code, stderr = %stderr,
               "best-effort command not confirmed (expected if route absent)");
    } else {
        // An unconfirmed outcome during initial route install IS a real
        // anomaly. The full argv and child output land here because the
        // returned error's `Display` is deliberately PII-free. Whether it
        // aborts the start is the caller's per-command call
        // (`SetupCommand::fatal`).
        warn!(phase = phase_name, cmd, exit_code,
              stdout = %stdout.trim(), stderr = %stderr.trim(),
              "route command not confirmed — investigate (setup phase only)");
    }
    Err(failure)
}
