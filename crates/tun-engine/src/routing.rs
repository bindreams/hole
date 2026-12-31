//! Route table management — platform-specific split routing.

pub mod failclosed;
#[cfg(target_os = "windows")]
mod route_table;
pub mod split;
pub mod state;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, warn};
use util::system_tool::SystemTool;
use util::versioned_file::StoreError;

use crate::device::TunIdentity;
use crate::error::{CheckpointFailure, CommandFailure, RouteCommandError, RoutingError, SetupFailure};
use crate::gateway::{
    self, tun_ipv6_available, DefaultInterfaces, GatewayError, GatewayInfo, NextHop, ServerRoute, Upstream,
};
#[cfg(target_os = "windows")]
pub use route_table::RouteKey;
use split::SplitPrefix;
use state::RouteLuids;

/// Total number of routing operations this process has asked of the system: programs started, and on Windows the
/// calls made in their place. Exposed so tests can assert that a path makes none.
pub static ROUTING_SUBPROCESS_SPAWN_COUNT: AtomicU32 = AtomicU32::new(0);

// Route identity ======================================================================================================

/// One of the routes an install creates. Recorded in [`state::RouteState`] so
/// teardown and crash recovery delete only the routes this run actually
/// installed. On macOS provenance is the only selectivity handle, for the
/// split routes and the bypass alike: no delete-side qualifier can express
/// "only if it is ours" there (see
/// docs/contributing/architecture/route-ownership.md). On Windows a
/// delete names one row of the table: the interface, the prefix and the next
/// hop (`RouteKey`). Provenance is also the only handle that outlives the
/// interface a crashed or stopped run's utun took with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteId {
    /// A prefix routed through the TUN. Deleted by this prefix, whether or not [`split_prefixes`] still holds it.
    #[serde(deserialize_with = "deserialize_installed_split")]
    Split(SplitPrefix),
    /// Host route reaching the proxy server outside the tunnel.
    ServerBypass,
}

impl RouteId {
    /// Whether a delete of this route exists for a record whose server is `server_ip`. An id without one could never
    /// leave the record.
    pub fn has_teardown(self, server_ip: IpAddr) -> bool {
        match self {
            Self::Split(_) => true,
            // A loopback server gets no bypass: see `build_setup_commands`.
            Self::ServerBypass => !server_ip.to_canonical().is_loopback(),
        }
    }

    /// Whether this route counts as Hole's when its add finds an identical one in the table. Only Hole routes a split
    /// prefix through [`TUN_GATEWAY`] or [`TUN_GATEWAY6`]; a split that an older release stored is on-link, so it is a
    /// second row beside Hole's and goes with the adapter. The bypass is on the machine's interface, where the route
    /// may be another program's.
    #[cfg(target_os = "windows")]
    fn is_ours_if_present(self) -> bool {
        match self {
            Self::Split(_) => true,
            Self::ServerBypass => false,
        }
    }
}

/// A prefix some release installs, [`split::HALVES`] or [`split::SUB_RANGES`] on either platform. Any other fails the
/// parse: a record's folder may be the user's, and the bridge deletes each split a record names.
fn deserialize_installed_split<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<SplitPrefix, D::Error> {
    let prefix = SplitPrefix::deserialize(deserializer)?;
    if !split::HALVES.contains(&prefix) && !split::SUB_RANGES.contains(&prefix) {
        return Err(serde::de::Error::custom("a split no release installs"));
    }
    Ok(prefix)
}

/// The TUN's gateway: an address on its IPv4 network that the host does not hold. Hole's ICMP refusals come from it.
///
/// On Windows it is also the next hop of the IPv4 splits. Only Hole routes a split prefix through it, so the row of
/// another program's split differs from Hole's, even on an adapter that was given the LUID of Hole's old one.
pub const TUN_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);

/// [`TUN_GATEWAY`] for IPv6.
pub const TUN_GATEWAY6: Ipv6Addr = Ipv6Addr::new(0xfdf8, 0xf6d5, 0x536e, 0, 0, 0, 0, 2);

/// The prefixes an install routes through the TUN on this platform, in install order.
#[cfg(target_os = "windows")]
pub fn split_prefixes() -> &'static [SplitPrefix] {
    &split::HALVES
}

/// The prefixes an install routes through the TUN on this platform, in install order.
#[cfg(target_os = "macos")]
pub fn split_prefixes() -> &'static [SplitPrefix] {
    &split::SUB_RANGES
}

/// `a` with every id from `b` not already present appended, preserving `a`'s
/// order. Used to keep a persisted `installed` set naming the union of "safe
/// to attempt deleting" and "fate unknown, must stay recorded" ids at every
/// checkpoint — see `rollback_and_record`.
fn union_ids(a: &[RouteId], b: &[RouteId]) -> Vec<RouteId> {
    let mut v = a.to_vec();
    for id in b {
        if !v.contains(id) {
            v.push(*id);
        }
    }
    v
}

/// The routes an install for `server_ip`, reached by `server_route`,
/// attempts, in command order: the server bypass, then the [`split_prefixes`].
/// [`build_setup_commands`] says which servers get no bypass.
pub fn planned_routes(server_ip: IpAddr, server_route: &ServerRoute) -> Vec<RouteId> {
    bypass_setup_command(server_ip, server_route)
        .map(|bypass| bypass.id)
        .into_iter()
        .chain(split_prefixes().iter().copied().map(RouteId::Split))
        .collect()
}

// Command builders ====================================================================================================

/// What a route command asks of the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOp {
    /// Run a program. On Windows only the deletes of a record without [`RouteLuids`] do.
    Program {
        /// The program, as a typed absolute path: a bare name is not expressible.
        tool: SystemTool,
        /// Arguments after the program.
        args: Vec<String>,
    },
    /// Add or delete this row of the route table by the system's own call.
    #[cfg(target_os = "windows")]
    Call(RouteKey),
}

impl RouteOp {
    /// What carries the operation out, as an error names it.
    fn program(&self) -> &'static str {
        match self {
            Self::Program { tool, .. } => tool.name(),
            #[cfg(target_os = "windows")]
            Self::Call(_) => "IP Helper",
        }
    }
}

/// The whole operation, server address included: for the log, never a toast.
impl std::fmt::Display for RouteOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Program { tool, args } => f.write_str(&tool.display_with(args)),
            #[cfg(target_os = "windows")]
            Self::Call(key) => key.fmt(f),
        }
    }
}

/// One route-install command, tagged with the route it acts on (so a setup
/// command's outcome can be checkpointed against [`RouteId`]) and whether its
/// failure stops the runner.
///
/// Fatality is per command. The IPv4 splits and the server bypass are always
/// fatal. The IPv6 splits are fatal only when the TUN interface they target
/// has an IPv6 binding ([`tun_ipv6_available`]): where it does not, their adds
/// can fail
/// (`DisabledComponents`, or an EDR policy that unbinds IPv6 from new adapters).
///
/// A non-fatal command is still issued. When it fails the runner logs it and
/// continues, but the route is not recorded as installed, so
/// [`SystemRouting::install`] still rolls back and fails with
/// `RoutingError::RouteSetup` when a planned route is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupCommand {
    pub id: RouteId,
    pub op: RouteOp,
    /// `false` means a failure is logged and the phase continues.
    pub fatal: bool,
}

impl SetupCommand {
    /// A command whose failure aborts the install.
    fn fatal(id: RouteId, op: RouteOp) -> Self {
        Self { id, op, fatal: true }
    }
}

/// A route teardown/recovery command, tagged with the route it acts on so a
/// delete's confirmation can narrow a persisted [`RouteId`] set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCommand {
    pub id: RouteId,
    pub op: RouteOp,
}

impl RouteCommand {
    /// A delete that runs a program.
    fn program(id: RouteId, tool: SystemTool, args: Vec<String>) -> Self {
        Self {
            id,
            op: RouteOp::Program { tool, args },
        }
    }
}

/// Build the commands that set up split routing, in this order:
/// 1. the server bypass, as `server_route` says (below);
/// 2. one route via the TUN per entry of [`split_prefixes`], in its order.
///
/// The bypass is first because the proxy already runs: a split added before
/// it would capture the proxy's own connections to the server. Being fatal,
/// a bypass that fails stops the install before any split is added.
///
/// The bypass for `server_ip`:
/// - None for [`ServerRoute::Stands`].
/// - Through the gateway for [`ServerRoute::NeedsBypass`] by a [`NextHop::Via`].
/// - By the interface alone for one by a [`NextHop::OnLink`].
///
/// Each split's fatality is [`SplitPrefix::install_is_fatal`] of `tun_ipv6_available`.
///
/// The server bypass is omitted when `server_ip` is loopback (checked in
/// canonical form, so an IPv4-mapped `::ffff:127.0.0.1` counts too): a loopback
/// destination is reached via the kernel's on-link `127.0.0.0/8` route, which is
/// more specific than any split, so it needs no bypass — and a `/32` (or
/// `/128`) gateway bypass for loopback would hijack all loopback traffic to a
/// gateway that cannot reach it.
pub fn build_setup_commands(
    tun: &TunIdentity,
    server_ip: IpAddr,
    server_route: &ServerRoute,
    tun_ipv6_available: bool,
) -> Vec<SetupCommand> {
    let splits = split_prefixes()
        .iter()
        .map(|&prefix| split_setup_command(tun, prefix, prefix.install_is_fatal(tun_ipv6_available)));
    let cmds: Vec<SetupCommand> = bypass_setup_command(server_ip, server_route)
        .into_iter()
        .chain(splits)
        .collect();
    debug_assert_eq!(
        cmds.iter().map(|c| c.id).collect::<Vec<_>>(),
        planned_routes(server_ip, server_route),
        "setup commands must match planned_routes — the state file records the latter before the former runs"
    );
    cmds
}

/// The command that adds `server_ip`'s bypass; `None` for a server that gets none ([`build_setup_commands`]).
fn bypass_setup_command(server_ip: IpAddr, server_route: &ServerRoute) -> Option<SetupCommand> {
    match server_route {
        ServerRoute::Stands(_) => None,
        ServerRoute::NeedsBypass(_) if server_ip.to_canonical().is_loopback() => None,
        ServerRoute::NeedsBypass(route) => Some(platform_bypass_setup_command(server_ip, route)),
    }
}

// Execution ===========================================================================================================
//
// Two phase families with different failure semantics: FATAL (setup, macOS
// cover engage) can abort the phase outright; BEST_EFFORT (teardown, crash
// recovery) cannot — every command is attempted regardless of an earlier
// one's outcome, since a cleanup path that stops halfway is worse than one
// that reports poorly.

mod phase_sealed {
    pub trait Sealed {}
}

/// A route-command phase. Classification is a property of the phase **type**,
/// so pairing a phase with the wrong runner is a compile error rather than a
/// convention. Sealed: the two families below are the only ones.
pub(crate) trait Phase: phase_sealed::Sealed + Copy {
    /// Whether a non-zero exit in this phase is expected behavior rather than
    /// an anomaly. Picks the log level.
    const BEST_EFFORT: bool;
    /// Phase tag for structured logging.
    fn name(self) -> &'static str;
}

/// Phases whose command failures are ANOMALIES. A failure aborts the phase
/// (unless the individual [`SetupCommand`] says otherwise), because reporting
/// routes that were never installed sends traffic outside the tunnel while
/// the UI says "protected".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FatalPhase {
    /// Initial split-route install.
    Setup,
    /// macOS pf cover engage. Runs through [`run_capturing`], not a route-command
    /// runner (Windows engages via FWPM FFI — no subprocess phase); gated so it is
    /// not dead code on a non-test Windows lib build under `-D warnings`.
    #[cfg(any(target_os = "macos", test))]
    CoverEngage,
}

/// Phases whose command failures are EXPECTED. Every command is issued and
/// none can abort the rest — stopping at the first failure would strand
/// routes and leave the user worse off than if Hole had never run.
///
/// **Teardown** is here — not just crash recovery — because setup is NOT
/// transactional: when a setup command fails midway, the defensive teardown
/// call may be asked to delete routes that were never installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BestEffortPhase {
    Teardown,
    RecoverSplit,
    RecoverBypass,
    /// macOS-only, for the same reason as [`FatalPhase::CoverEngage`].
    #[cfg(any(target_os = "macos", test))]
    RecoverCover,
}

impl phase_sealed::Sealed for FatalPhase {}
impl Phase for FatalPhase {
    const BEST_EFFORT: bool = false;

    fn name(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            #[cfg(any(target_os = "macos", test))]
            Self::CoverEngage => "cover-engage",
        }
    }
}

impl phase_sealed::Sealed for BestEffortPhase {}
impl Phase for BestEffortPhase {
    const BEST_EFFORT: bool = true;

    fn name(self) -> &'static str {
        match self {
            Self::Teardown => "teardown",
            Self::RecoverSplit => "recover-split",
            Self::RecoverBypass => "recover-bypass",
            #[cfg(any(target_os = "macos", test))]
            Self::RecoverCover => "recover-cover",
        }
    }
}

// Classification is fixed per type, so a runtime test of it would be vacuous.
// Pinned here instead, which also stops a copy-paste of one `impl` block onto
// the other from landing.
const _: () = assert!(!<FatalPhase as Phase>::BEST_EFFORT);
const _: () = assert!(<BestEffortPhase as Phase>::BEST_EFFORT);

// Success oracle ======================================================================================================
//
// route(8) exits 0 unconditionally even on a routing-socket failure; the
// only reliable signal is the stderr text `rtmsg()` prints. On Windows a call returns a status (`route_table`), and a
// program that deletes an older release's route is judged by its exit code.

/// What macOS `route(8)` prints on stderr ahead of the kernel's reason when the kernel refuses its request.
#[cfg(any(target_os = "macos", test, feature = "test-utils"))]
const ROUTE_REFUSED: &str = "writing to routing socket";

/// The kernel's reason, as `route` printed it, for refusing the request; `None` when `route` reports no refusal.
#[cfg(any(target_os = "macos", test, feature = "test-utils"))]
fn macos_route_refusal(output: &std::process::Output) -> Option<String> {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (_, rest) = stderr.split_once(ROUTE_REFUSED)?;
    let reason = rest.lines().next().unwrap_or_default();
    Some(reason.trim_start_matches(':').trim().to_string())
}

/// `Ok` if macOS `route(8)`'s own text confirms the mutation went through —
/// used by [`exec_setup`] to decide whether a route actually went into the
/// table, and by `test_utils::route::OwnedRoute` (same route(8) exit-0
/// problem applies to the test harness's own probe routes). Compiled outside
/// macOS too — under `cfg(test)` so the parsing logic is unit-testable on
/// every host, and under `feature = "test-utils"` for `OwnedRoute`'s
/// cross-platform `cfg!()` branch — not only where it is actually wired up.
#[cfg(any(target_os = "macos", test, feature = "test-utils"))]
pub(crate) fn macos_route_command_succeeded(output: &std::process::Output) -> Result<(), CommandFailure> {
    if !output.status.success() {
        // `route` stopped before it asked the kernel, and what it prints then can name an operand.
        return Err(CommandFailure::Exit(exit_code(output)));
    }
    match macos_route_refusal(output) {
        None => Ok(()),
        Some(reason) => Err(CommandFailure::Refused { reason }),
    }
}

/// `Ok` if macOS `route(8)`'s own text confirms the route is now gone — used
/// by [`exec_teardown`] to decide whether a delete may be dropped from the
/// persisted record, and by `test_utils::route::OwnedRoute`'s `Drop`.
/// Distinct from [`macos_route_command_succeeded`]: a delete that failed
/// because there was nothing to delete (`ESRCH`, printed as `"not in
/// table"`) still means the route is gone and may be dropped: any OTHER
/// failure means the route is still there and must stay recorded.
///
/// Exit 0 alone is not proof of absence: route(8) exits 0 for K_DELETE
/// whenever `newroute()` returns at all (`rtmsg()`'s failure text still
/// prints).
#[cfg(any(target_os = "macos", test, feature = "test-utils"))]
pub(crate) fn macos_route_confirmed_absent(output: &std::process::Output) -> Result<(), CommandFailure> {
    match macos_route_command_succeeded(output) {
        Err(CommandFailure::Refused { reason }) if reason.starts_with("not in table") => Ok(()),
        outcome => outcome,
    }
}

#[cfg(target_os = "macos")]
fn route_command_installed(output: &std::process::Output) -> Result<(), CommandFailure> {
    macos_route_command_succeeded(output)
}
#[cfg(not(target_os = "macos"))]
fn route_command_installed(output: &std::process::Output) -> Result<(), CommandFailure> {
    exit_status_outcome(output)
}

#[cfg(target_os = "macos")]
fn route_confirmed_absent(output: &std::process::Output) -> Result<(), CommandFailure> {
    macos_route_confirmed_absent(output)
}
/// Windows' programs have no text-based oracle: `route.exe`/`netsh` give no signal
/// beyond the exit code, and unlike macOS, a non-zero exit does NOT
/// unambiguously mean "already gone": `netsh ... delete route` on an absent
/// route and on a route requiring elevation both exit 1 with no distinguishing
/// text. Only exit 0 (a definite, successful delete) confirms the route gone;
/// a non-zero exit conservatively keeps it recorded rather than risk silently
/// dropping a route that is still there.
#[cfg(not(target_os = "macos"))]
fn route_confirmed_absent(output: &std::process::Output) -> Result<(), CommandFailure> {
    exit_status_outcome(output)
}

#[cfg(not(target_os = "macos"))]
fn exit_status_outcome(output: &std::process::Output) -> Result<(), CommandFailure> {
    if output.status.success() {
        Ok(())
    } else {
        Err(CommandFailure::Exit(exit_code(output)))
    }
}

/// The exit code, or `-1` for a child a signal ended.
fn exit_code(output: &std::process::Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

/// The one site that logs what a route command asks for.
///
/// Deliberately **not** hand-redacted: the text carries the server IP and the
/// redacting log sink covers it, along with every other producer this crate
/// does not author. Separate from the runner so tests can drive the real log
/// site without spawning a subprocess.
pub(crate) fn log_route_command(phase: &str, cmd: &str) {
    info!(phase, cmd, "running route command");
}

/// Carry out one add and report whether its route is now CONFIRMED in the table (see the Success-oracle section
/// above). The setup runner.
fn exec_setup(cmd: &SetupCommand, phase: FatalPhase) -> Result<(), CommandFailure> {
    match &cmd.op {
        RouteOp::Program { tool, args } => exec_program(*tool, args, phase),
        #[cfg(target_os = "windows")]
        RouteOp::Call(key) => exec_call(key, phase, |key| route_table::create(key).installed(cmd.id)),
    }
}

/// Carry out one delete and report whether its route is now CONFIRMED gone (see the Success-oracle section above).
/// The teardown and recovery runner.
fn exec_teardown(cmd: &RouteCommand, phase: BestEffortPhase) -> Result<(), CommandFailure> {
    match &cmd.op {
        RouteOp::Program { tool, args } => exec_program(*tool, args, phase),
        #[cfg(target_os = "windows")]
        RouteOp::Call(key) => exec_call(key, phase, |key| route_table::delete(key).gone()),
    }
}

/// Make one route call, and log it and its answer as [`run_command`] does a program's.
#[cfg(target_os = "windows")]
fn exec_call<P: Phase>(
    key: &RouteKey,
    phase: P,
    call: impl FnOnce(&RouteKey) -> Result<(), CommandFailure>,
) -> Result<(), CommandFailure> {
    let (phase, cmd) = (phase.name(), key.to_string());
    ROUTING_SUBPROCESS_SPAWN_COUNT.fetch_add(1, Ordering::SeqCst);
    log_route_command(phase, &cmd);
    let outcome = call(key);
    let error = outcome.as_ref().err().map(|e| e as &dyn std::error::Error);
    if outcome.is_ok() {
        debug!(phase, cmd, "route command confirmed");
    } else if P::BEST_EFFORT {
        debug!(phase, cmd, error, "best-effort command not confirmed");
    } else {
        // The route is named here because the returned error's `Display` is deliberately PII-free.
        warn!(
            phase,
            cmd, error, "route command not confirmed — investigate (setup phase only)"
        );
    }
    outcome
}

/// Spawn one route program, log it, and report whether the route's state is
/// now CONFIRMED for this phase's own question — "did it go in" for the FATAL
/// install phase, "is it now gone" for every BEST_EFFORT phase (see the
/// Success-oracle section above).
fn exec_program<P: Phase>(tool: SystemTool, args: &[String], phase: P) -> Result<(), CommandFailure> {
    let (built, cmd) = route_command(tool, args);
    run_built(built, cmd, phase)
}

/// The `Command` for `tool args…` (or why it cannot be built) and its argv text
/// for logs.
fn route_command(tool: SystemTool, args: &[String]) -> (std::io::Result<Command>, String) {
    let built = tool.command().map(|mut command| {
        command.args(args);
        command
    });
    (built, tool.display_with(args))
}

/// [`run_command`] for a command whose tool path may be unavailable; that is a
/// spawn failure, not a panic.
fn run_built<P: Phase>(built: std::io::Result<Command>, cmd: String, phase: P) -> Result<(), CommandFailure> {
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
fn run_command<P: Phase>(mut command: Command, cmd: String, phase: P) -> Result<(), CommandFailure> {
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
        route_confirmed_absent(&output)
    } else {
        route_command_installed(&output)
    };

    let Err(failure) = outcome else {
        // Success log at debug level. Kept out of info to avoid drowning the
        // per-run log in route noise, but visible when an investigation turns
        // on hole_bridge=debug. stdout/stderr included because netsh sometimes
        // prints a non-empty stdout on success (e.g. "Ok.") that is still
        // worth having in the trace.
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

// Execute (checkpointed) ==============================================================================================
//
// Both loops below persist `installed`/`still_installed` after EVERY command,
// not once per phase or once per install. Setup writes the record BEFORE each
// command, so it names at most one route more than the in-memory accumulator
// confirms (the command in flight); a confirmed outcome narrows it to match.
// A crash therefore leaks at most the single command in flight.

/// Execute route setup commands one at a time via `runner` (production:
/// [`exec_setup`]; tests inject a scripted closure so a specific
/// command can fail without touching the host, per [`Routing`]'s test-isolation
/// contract). `installed` accumulates the [`RouteId`]s confirmed in the table;
/// `checkpoint` is called with it before AND after every command. Stops at the
/// first FATAL command whose runner call does not confirm; a non-fatal one is
/// popped from `installed` and skipped (see [`SetupCommand`]).
///
/// A pre-command checkpoint failure aborts immediately, because a mutation that
/// could not be recorded first must not run. It propagates as
/// [`SetupFailure::Checkpoint`], not as a failure of the command, and the id is
/// popped back out of `installed`: the command is treated like one that never
/// ran. A post-command checkpoint failure does not abort; the record it failed
/// to write is only a narrowing, so the last successful checkpoint (naming at
/// most one extra route) stands, and the caller is expected to log it.
///
/// On a runner `Err` for a FATAL command, the in-flight command's id is popped
/// back out of `installed` before the error propagates, so the caller does not
/// roll back a route that never confirmed. After any failure but a spawn one
/// the record is narrowed, as for a confirmed-absent route. After
/// [`CommandFailure::Spawn`] the command's fate is unknown, so the checkpoint
/// from just before it is deliberately left naming the speculative id, for
/// `install_with` to treat as uncertain.
///
/// `Ok` carries the non-fatal commands that failed, each with why.
pub(crate) fn setup_routes<R>(
    tun: &TunIdentity,
    server_ip: IpAddr,
    server_route: &ServerRoute,
    installed: &mut Vec<RouteId>,
    runner: R,
    checkpoint: impl FnMut(&[RouteId]) -> Result<(), CheckpointFailure>,
) -> Result<Vec<(RouteId, CommandFailure)>, SetupFailure>
where
    R: Fn(&SetupCommand, FatalPhase) -> Result<(), CommandFailure>,
{
    let ipv6 = tun_ipv6_available(tun.alias());
    let commands = build_setup_commands(tun, server_ip, server_route, ipv6);
    run_setup_commands(&commands, installed, runner, checkpoint)
}

/// The command-list-driven half of [`setup_routes`], split out so tests can
/// script an arbitrary [`SetupCommand`] list (real subprocess argv that never
/// touches the routing table, or a scripted per-command outcome) without
/// going through [`tun_ipv6_available`]'s real OS probe — which, against a
/// TUN name no test process ever creates, always reads "unavailable" and
/// would make the IPv6 splits silently non-fatal for every test.
fn run_setup_commands<R>(
    commands: &[SetupCommand],
    installed: &mut Vec<RouteId>,
    runner: R,
    mut checkpoint: impl FnMut(&[RouteId]) -> Result<(), CheckpointFailure>,
) -> Result<Vec<(RouteId, CommandFailure)>, SetupFailure>
where
    R: Fn(&SetupCommand, FatalPhase) -> Result<(), CommandFailure>,
{
    let total = commands.len();
    let mut skipped = Vec::new();
    for (index, cmd) in commands.iter().enumerate() {
        installed.push(cmd.id);
        if let Err(e) = checkpoint(installed) {
            installed.pop();
            return Err(SetupFailure::Checkpoint(e));
        }
        if let Err(failure) = runner(cmd, FatalPhase::Setup) {
            installed.pop();
            if !cmd.fatal {
                // The runner already logged why.
                warn!(
                    cmd = %cmd.op,
                    "route command failed but is not fatal on this host — continuing"
                );
                if let Err(e) = checkpoint(installed) {
                    warn!(error = &e as &dyn std::error::Error, id = ?cmd.id, "failed to checkpoint route-state after non-fatal setup command");
                }
                skipped.push((cmd.id, failure));
                continue;
            }
            // The phase aborts either way, but the checkpoint narrowing
            // differs by *why* the command failed. Any failure but
            // `CommandFailure::Spawn` means it genuinely spawned and the OS
            // gave a confident negative — narrow the checkpoint like any other
            // confirmed-not-installed route, so `install`'s `uncertain` calc
            // does not also treat it as fate-unknown. `CommandFailure::Spawn`
            // means the command never ran at all — its fate is genuinely
            // unknown, so the pre-command checkpoint's speculative superset
            // is deliberately left uncorrected (see this function's doc).
            if !matches!(failure, CommandFailure::Spawn(_)) {
                if let Err(e) = checkpoint(installed) {
                    warn!(error = &e as &dyn std::error::Error, id = ?cmd.id, "failed to checkpoint route-state after fatal setup command");
                }
            }
            return Err(SetupFailure::Command(RouteCommandError {
                id: cmd.id,
                program: cmd.op.program().to_string(),
                index,
                total,
                failure,
            }));
        }
        if let Err(e) = checkpoint(installed) {
            warn!(error = &e as &dyn std::error::Error, id = ?cmd.id, "failed to checkpoint route-state after install command");
        }
    }
    Ok(skipped)
}

/// Run one teardown/recovery command via `runner` (production:
/// [`exec_teardown`]) and report whether the route is now
/// confirmed gone, logging the outcome either way. Shared by
/// [`run_teardown_commands`] (single-group narrowing) and [`recover_groups`]
/// (multi-group narrowing, which needs to apply one command's outcome to
/// more than one group at once and so cannot use `run_teardown_commands`'s
/// own single-`Vec` narrowing).
fn run_teardown_command<R>(cmd: &RouteCommand, phase: BestEffortPhase, runner: &R) -> bool
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    match runner(cmd, phase) {
        Ok(()) => true,
        Err(e) => {
            warn!(
                phase = phase.name(),
                id = ?cmd.id,
                error = &e as &dyn std::error::Error,
                "route-teardown command did not confirm the route is gone — keeping it recorded"
            );
            false
        }
    }
}

/// Execute route teardown/recovery commands one at a time via `runner`
/// (production: [`exec_teardown`]; tests inject a scripted
/// closure — same test-isolation rationale as [`setup_routes`]).
/// `still_installed` starts as the ids believed installed and is narrowed as
/// each command confirms its route gone; `checkpoint` is called with the
/// narrowed value after every command. Best-effort: every command in `cmds`
/// is attempted regardless of an earlier one's outcome — there is no error
/// channel to abort through. An empty `cmds` is a plain no-op: `runner` is
/// never called with a synthetic empty argv.
fn run_teardown_commands<R>(
    cmds: &[RouteCommand],
    phase: BestEffortPhase,
    still_installed: &mut Vec<RouteId>,
    runner: R,
    mut checkpoint: impl FnMut(&[RouteId]),
) where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    for cmd in cmds {
        if run_teardown_command(cmd, phase, &runner) {
            still_installed.retain(|id| *id != cmd.id);
        }
        checkpoint(still_installed);
    }
}

/// Tear down every route-provenance group in `groups`, already reduced to
/// canonical form by [`state::coalesce`], running every group's split deletes
/// before any group's bypass delete. Each distinct split delete runs at most once
/// and its confirmation narrows every group that named it: a split delete
/// depends on its prefix and the TUN alone, so distinct groups can name the identical
/// command, and issuing it twice would re-delete whatever claimed the freed
/// prefix in between. The bypass loop does the same: no bypass delete names
/// the TUN, so two crashed sessions to one server can produce the identical one.
/// `checkpoint` receives the full narrowed group list after every command.
/// Shared by [`recover_routes_with`] (primary record + `stale`) and
/// [`sweep_leftover_before_install`] (`stale` alone), the only places either
/// path spawns a teardown command.
fn recover_groups<R>(
    mut groups: Vec<state::StaleRecord>,
    runner: &R,
    mut checkpoint: impl FnMut(&[state::StaleRecord]),
) -> Vec<state::StaleRecord>
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    let mut issued_split: Vec<RouteCommand> = Vec::new();
    for i in 0..groups.len() {
        for cmd in split_teardown_commands(&groups[i].tun_name, groups[i].luids, &groups[i].installed) {
            if issued_split.contains(&cmd) {
                continue;
            }
            issued_split.push(cmd.clone());
            if run_teardown_command(&cmd, BestEffortPhase::RecoverSplit, runner) {
                // Narrow every group whose own command this is, not just group `i`.
                for g in &mut groups {
                    if split_teardown_commands(&g.tun_name, g.luids, &g.installed).contains(&cmd) {
                        g.installed.retain(|id| *id != cmd.id);
                    }
                }
            }
            checkpoint(&groups);
        }
    }

    let mut issued_bypass: Vec<RouteCommand> = Vec::new();
    for i in 0..groups.len() {
        let cmds: Vec<RouteCommand> = platform_bypass_teardown_command(
            groups[i].server_ip,
            &groups[i].interface_name,
            groups[i].original_gateway,
            groups[i].route_form,
            groups[i].luids,
        )
        .into_iter()
        .filter(|c| groups[i].installed.contains(&c.id) && !issued_bypass.contains(c))
        .collect();
        for cmd in cmds {
            issued_bypass.push(cmd.clone());
            if run_teardown_command(&cmd, BestEffortPhase::RecoverBypass, runner) {
                // As for the splits.
                for g in &mut groups {
                    if g.installed.contains(&cmd.id) {
                        let same_route = platform_bypass_teardown_command(
                            g.server_ip,
                            &g.interface_name,
                            g.original_gateway,
                            g.route_form,
                            g.luids,
                        )
                        .is_some_and(|c| c == cmd);
                        if same_route {
                            g.installed.retain(|id| *id != cmd.id);
                        }
                    }
                }
            }
            checkpoint(&groups);
        }
    }

    groups
}

/// Sweep every not-yet-confirmed-gone route left by a prior `install` in
/// this same process — the record just loaded plus any groups already
/// carried forward by an earlier sweep — folding whatever still can't be
/// confirmed gone into `persisted.stale` instead of losing it under the
/// fresh record `install` is about to write. `persisted` must already be
/// the new session's own template (`installed: Vec::new()`, `stale:
/// Vec::new()`) — this function only ever appends to/narrows `.stale`,
/// never touches `.installed`. Every group is routed through
/// [`state::coalesce`] before anything is swept, so a leftover sharing
/// identity with an already-carried-forward group merges into it instead of
/// growing the list, and a group whose ids all lack a teardown never reaches the runner.
///
/// The new session's proxy already runs, yet a group's bypass is deleted after its splits even when a split delete
/// did not confirm. That harms nothing: a leftover group belongs to an earlier session in this process whose stop
/// closed its TUN, and closing the device removed its splits, so one still recorded carries no traffic.
///
/// Fails with [`RoutingError::StateUnreadable`], before anything is swept or
/// written, over a record that cannot be read: an install over it would leave
/// what it names untracked.
fn sweep_leftover_before_install<R>(
    record_file: &state::RouteFile,
    owner: Option<(u32, u32)>,
    persisted: &mut state::RouteState,
    runner: R,
) -> Result<(), RoutingError>
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    let leftover = match state::read(record_file) {
        state::Found::Records(leftover) => leftover,
        state::Found::Nothing => return Ok(()),
        state::Found::Unreadable { path, cause } => {
            error!(path = %path.display(), %cause, "route record cannot be read; refusing to install over it");
            return Err(RoutingError::StateUnreadable { path });
        }
    };
    let mut groups = leftover.stale;
    if !leftover.installed.is_empty() {
        groups.push(state::StaleRecord {
            tun_name: leftover.tun_name,
            server_ip: leftover.server_ip,
            interface_name: leftover.interface_name,
            original_gateway: leftover.original_gateway,
            route_form: leftover.route_form,
            luids: leftover.luids,
            installed: leftover.installed,
        });
    }
    let groups = state::coalesce(groups);
    if groups.is_empty() {
        return Ok(());
    }

    // Record the full carried-forward set up front — a superset is always
    // safe to persist, so this cannot lose information even if the process
    // crashes before a single sweep command below runs.
    persisted.stale = groups;
    if let Err(e) = state::write(record_file, persisted, owner) {
        warn!(
            error = &e as &dyn std::error::Error,
            "failed to checkpoint carried-forward stale route state before install"
        );
    }
    warn!(groups = ?persisted.stale, "sweeping route records retained from a prior run before this install");

    persisted.stale = recover_groups(std::mem::take(&mut persisted.stale), &runner, |updated| {
        persisted.stale = updated.to_vec();
        if let Err(e) = state::write(record_file, persisted, owner) {
            warn!(
                error = &e as &dyn std::error::Error,
                "failed to checkpoint stale-route sweep"
            );
        }
    });
    persisted.stale.retain(|g| !g.installed.is_empty());
    if let Err(e) = state::write(record_file, persisted, owner) {
        warn!(
            error = &e as &dyn std::error::Error,
            "failed to checkpoint stale-route sweep result"
        );
    }
    Ok(())
}

/// Best-effort delete a leftover `ServerBypass` route to `dest`, so
/// [`default_gateway`](SystemRouting::default_gateway)'s upstream-route query
/// cannot read back Hole's own stale bypass instead of a real route.
///
/// A `/32` host route is the longest prefix that exists, so a query for
/// `dest` matches Hole's own bypass ahead of every other route once one is
/// installed — harmless while the run that installed it owns it, wrong once
/// that run is gone. Teardown is a [`BestEffortPhase`], so a delete
/// that fails leaves the route in the table (see
/// `run_teardown_command`); this re-attempts exactly that delete, scoped to
/// records whose own `server_ip` is `dest` — a leftover bypass to a
/// different server cannot poison this query, since the query is itself
/// destination-scoped, and deleting it here would be an unscoped extra
/// deletion. Checks both the primary record and every carried-forward
/// `stale` group, since either can hold a `ServerBypass` a prior sweep could
/// not confirm gone.
///
/// It runs after the new session's plugin chain has started and ignores the
/// group's splits: a recorded group's TUN has closed, which removed them (see
/// [`sweep_leftover_before_install`]).
///
/// Returns whether a leftover to `dest` stays recorded: its delete was not
/// confirmed, so it may still be in the table.
fn clear_stale_server_bypass<R>(
    record_file: &state::RouteFile,
    owner: Option<(u32, u32)>,
    dest: IpAddr,
    runner: R,
) -> bool
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    let mut leftover = match state::read(record_file) {
        state::Found::Records(leftover) => leftover,
        state::Found::Nothing => return false,
        state::Found::Unreadable { path, cause } => {
            error!(
                path = %path.display(),
                %cause,
                "route record cannot be read; its stale server-bypass route is not cleared"
            );
            // The install refuses such a record before it adds or deletes a route.
            return false;
        }
    };
    let mut changed = false;

    if leftover.server_ip == dest {
        changed |= run_stale_bypass_delete(
            dest,
            &leftover.interface_name,
            leftover.original_gateway,
            leftover.route_form,
            leftover.luids,
            &mut leftover.installed,
            &runner,
        );
    }
    for group in &mut leftover.stale {
        if group.server_ip == dest {
            changed |= run_stale_bypass_delete(
                dest,
                &group.interface_name,
                group.original_gateway,
                group.route_form,
                group.luids,
                &mut group.installed,
                &runner,
            );
        }
    }
    leftover.stale.retain(|g| !g.installed.is_empty());

    if changed {
        if let Err(e) = state::write(record_file, &leftover, owner) {
            warn!(
                error = &e as &dyn std::error::Error,
                "failed to checkpoint stale server-bypass clear before gateway query"
            );
        }
    }

    let recorded = |server_ip, installed: &[RouteId]| server_ip == dest && installed.contains(&RouteId::ServerBypass);
    recorded(leftover.server_ip, &leftover.installed)
        || leftover
            .stale
            .iter()
            .any(|group| recorded(group.server_ip, &group.installed))
}

/// `route`, read while a leftover bypass to the server may be in the table (`leftover`). The route that stands may then
/// be the leftover, which the next install's sweep deletes, so the server gets a bypass of its own.
fn unless_leftover(route: ServerRoute, leftover: bool) -> ServerRoute {
    match route {
        ServerRoute::Stands(hop) if leftover => ServerRoute::NeedsBypass(hop),
        ServerRoute::Stands(hop) => ServerRoute::Stands(hop),
        ServerRoute::NeedsBypass(hop) => ServerRoute::NeedsBypass(hop),
    }
}

/// Run `dest`'s `ServerBypass` teardown command, if `installed` names one,
/// narrowing `installed` on confirmed delete. Returns whether `installed`
/// changed.
fn run_stale_bypass_delete<R>(
    dest: IpAddr,
    interface_name: &str,
    original_gateway: Option<IpAddr>,
    route_form: state::RouteForm,
    luids: Option<RouteLuids>,
    installed: &mut Vec<RouteId>,
    runner: &R,
) -> bool
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    if !installed.contains(&RouteId::ServerBypass) {
        return false;
    }
    let Some(cmd) = platform_bypass_teardown_command(dest, interface_name, original_gateway, route_form, luids) else {
        return false;
    };
    if run_teardown_command(&cmd, BestEffortPhase::RecoverBypass, runner) {
        installed.retain(|id| *id != RouteId::ServerBypass);
        true
    } else {
        false
    }
}

/// Advance `persisted.installed` on disk, rolling the in-memory value back
/// to what it was if the write fails. `install`'s `uncertain` set is derived
/// by diffing `persisted.installed` against the runtime accumulator
/// `setup_routes` maintains — an id whose checkpoint write never durably
/// landed must not linger in `persisted.installed`, or a write that never
/// happened reads as "durably recorded, fate unknown" instead of "never
/// happened" (see `setup_routes`'s own doc on pre-command checkpoint
/// failure).
///
/// A record that became unreadable since the sweep read it is refused, not
/// replaced. The failure `setup_routes` sees carries no path (it reaches a
/// toast); the error is logged here with the record's file name.
fn checkpoint_installed(
    persisted: &mut state::RouteState,
    record_file: &state::RouteFile,
    owner: Option<(u32, u32)>,
    ids: &[RouteId],
) -> Result<(), CheckpointFailure> {
    checkpoint_installed_with(persisted, record_file.path(), ids, |state| {
        state::write(record_file, state, owner)
    })
}

/// [`checkpoint_installed`] over an injectable write.
fn checkpoint_installed_with(
    persisted: &mut state::RouteState,
    record: &Path,
    ids: &[RouteId],
    write: impl FnOnce(&state::RouteState) -> Result<(), StoreError>,
) -> Result<(), CheckpointFailure> {
    let prev = std::mem::replace(&mut persisted.installed, ids.to_vec());
    match write(persisted) {
        Ok(()) => Ok(()),
        Err(e) => {
            persisted.installed = prev;
            Err(checkpoint_failure(e, record))
        }
    }
}

/// The failure `setup_routes` sees for a checkpoint that did not land. `record` is the record's path; the log names
/// its file only.
fn checkpoint_failure(e: StoreError, record: &Path) -> CheckpointFailure {
    match e {
        StoreError::Io(e) => {
            error!(
                error = &e as &dyn std::error::Error,
                "route record could not be written"
            );
            CheckpointFailure::Io { kind: e.kind() }
        }
        StoreError::Unreadable { file, cause } => {
            error!(file = %file.to_string_lossy(), %cause, "route record cannot be read; the checkpoint is refused");
            CheckpointFailure::RecordUnreadable {
                path: record.to_owned(),
            }
        }
        StoreError::ReadFailed { file, kind } => {
            error!(file = %file.to_string_lossy(), ?kind, "route record cannot be read; the checkpoint is refused");
            CheckpointFailure::RecordUnreadable {
                path: record.to_owned(),
            }
        }
        StoreError::Encode(what) => {
            error!(what, "route record could not be encoded");
            CheckpointFailure::Io {
                kind: std::io::ErrorKind::Other,
            }
        }
    }
}

/// Run a single command, feeding `stdin` if present and returning the full
/// `Output` so callers can parse stdout/stderr. Increments
/// [`ROUTING_SUBPROCESS_SPAWN_COUNT`] (the no-spawn invariant covers cover
/// engage too). Used by the macOS pf cover; not for route commands.
#[cfg(target_os = "macos")]
pub(crate) fn run_capturing<P: Phase>(
    tool: SystemTool,
    args: &[&str],
    stdin: Option<&[u8]>,
    phase: P,
) -> std::io::Result<std::process::Output> {
    use std::io::Write;
    use std::process::Stdio;
    ROUTING_SUBPROCESS_SPAWN_COUNT.fetch_add(1, Ordering::SeqCst);
    info!(
        phase = phase.name(),
        cmd = tool.display_with(args),
        "running cover command"
    );
    let mut child = tool
        .command()?
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(bytes) = stdin {
        child.stdin.take().expect("piped stdin").write_all(bytes)?;
        // stdin dropped here -> EOF to the child.
    }
    child.wait_with_output()
}

// Crash recovery ======================================================================================================

/// Clean up what a previous run left behind: routes, then covers.
///
/// Called at startup under the bridge's liveness lock, so a second bridge on the
/// same state dir can't damage the first's routing state.
///
/// Routes: only what `bridge-routes.json` records is deleted (see
/// `docs/contributing/architecture/route-ownership.md`), split routes before the
/// server bypass. With no record, or an unreadable one, no route command runs.
/// Route errors are best-effort and logged at `warn`; the record is cleared only
/// once nothing it names remains.
///
/// Covers: decides what to do with a standing lockdown cover from the recorded
/// intent and the measured presence ([`decide_cover_recovery`]), acts on it,
/// then sweeps any transient cover. Returns that [`Recovery`] so the caller can
/// record "a standing cover is live this run".
///
/// `owner` is [`Routing::owner`], the uid/gid every bridge write into
/// `state_dir` carries: recovery's intent repair may create the directory and
/// `bridge-lockdown.json`.
///
/// `tun_name` is the caller's configured TUN device name where it has a
/// compile-time one (Windows: `WINDOWS_TUN_ALIAS`), and `None` on macOS, where
/// the kernel assigns it. See `recover_routes_with`.
pub fn recover_routes(state_dir: &Path, owner: Option<(u32, u32)>, tun_name: Option<&str>) -> Recovery {
    recover_routes_with(
        state_dir,
        owner,
        tun_name,
        exec_teardown,
        failclosed::recover_cover,
        || failclosed::lockdown_state::load_intent(state_dir),
        || failclosed::lockdown_cover_presence(state_dir),
        failclosed::recover_lockdown,
    )
}

/// What crash-recovery should do with a possibly-present standing lockdown
/// cover, given the recorded intent and what the OS says is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverRecovery {
    /// A standing cover is live and nothing recorded says to remove it: KEEP
    /// the host fail-closed across the restart. Performs **no OS call that
    /// could clobber a RUNNING first bridge's cover**. Its effect is that the
    /// bridge records "a standing cover is live this run", so the next connect
    /// re-engages through `install_lockdown`, which refreshes the volatile
    /// permits (the dead TUN LUID/utun and the possibly-changed server IP)
    /// itself. A crash never runs `stop()`, so the persistent cover survives and
    /// Adopt holds it.
    ///
    /// The one exception, Windows only: it reclaims the TUN-LUID permit pair when
    /// no interface is named `hole-tun` (`failclosed::reclaim_stale_tun_permit`). A
    /// running bridge's own `hole-tun` resolves, so the reclaim cannot touch a
    /// live bridge's permit; the server IP has no equivalent liveness check, so
    /// its permit stays until the next connect. The cost of that, and why the
    /// alternative was rejected, is in
    /// `docs/contributing/architecture/kill-switch-recovery.md`.
    Adopt,
    /// [`Intent::Off`](failclosed::lockdown_state::Intent::Off) with an
    /// actionable presence: fully disengage the leftover cover (Windows: delete
    /// all lockdown GUIDs; macOS: restore the pre-lockdown snapshot, else `/etc/pf.conf`, then clear the record and,
    /// only if that clear took it, drop the pf token; a record that cannot be read stays). The only action that
    /// removes protection, and the only one that mutates the OS at all.
    Sweep,
    /// Nothing to do.
    Noop,
}

/// What the OS says about a standing lockdown cover — the presence axis of
/// [`decide_cover_recovery`]. Closed, because a bool made "the OS says no" and
/// "the OS could not answer" the same answer, and the second must never
/// authorise removing protection.
///
/// Each platform produces a strict subset:
///
/// - **Windows** produces `Live`, `Absent`, `Indeterminate`, `Unreachable`. It keeps no lockdown state file, so `Recorded` has no source there.
/// - **macOS** produces `Live`, `Recorded`, `Absent`, `Unreachable`, `NotPermitted`. A `pfctl` that runs and prints a labels listing always yields a usable answer, so `Indeterminate` has no source there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverPresence {
    /// The OS confirmed Hole's own standing-lockdown cover, **or a residue of
    /// it**, is installed right now.
    ///
    /// "Any residue", not "the whole cover", is deliberate: the Windows sweeps
    /// loop delete-by-key over every lockdown GUID with no transaction and
    /// every return code discarded, over PERSISTENT filters. A sweep
    /// interrupted mid-loop survives a reboot as a partial cover, so probing
    /// one GUID would let that partial cover answer `Absent` forever. The probe
    /// asks about every swept GUID and `Live` means at least one was found.
    Live,
    /// The OS did not confirm one, but Hole's own state file says a cover was
    /// engaged and never confirmed released.
    Recorded,
    /// The OS was asked, answered no, and no local record contradicts it.
    Absent,
    /// The OS was reachable but its answer was unusable (Windows: a by-key
    /// query returned a code that is neither success nor "filter not found",
    /// e.g. a DACL-denied read).
    Indeterminate,
    /// The OS could not be asked (Windows: the Base Filtering Engine could not
    /// be reached; macOS: `pfctl` did not run or did not answer, in a root
    /// process with no state file to fall back on).
    Unreachable,
    /// pf refuses this process, which is not root, and no state file records a
    /// cover (macOS). Such a process can neither make a cover nor lift one, so
    /// nothing of its own is left; another bridge's cover is not seen.
    NotPermitted,
}

impl CoverPresence {
    /// Whether a cover should be treated as present.
    ///
    /// `Absent` is the ONLY answer that means "nothing is blocking". The
    /// uncertain variants (`Indeterminate`, `Unreachable`, `NotPermitted`) mean
    /// the probe could not give a real answer, and an escape-offering site must resolve
    /// that toward "still blocked" — never toward "nothing to do", except
    /// Disconnect on `NotPermitted`, which answers success: such a process has
    /// nothing of its own to lift. This method exists so that rule is written
    /// once instead of being re-derived as `!= Absent` at each site, where a
    /// plausible-looking `== Live` silently drops the uncertain variants.
    pub fn is_present(self) -> bool {
        !matches!(self, CoverPresence::Absent)
    }

    /// Whether the OS positively CONFIRMED a cover, as distinct from
    /// [`is_present`](Self::is_present)'s "not confirmed absent".
    ///
    /// Deliberately narrow, and correct only where a false negative is the
    /// safe direction — recording an adopted-cover claim, or deciding a
    /// pre-lockdown baseline is still capturable. Never use it to decide
    /// whether to OFFER an escape.
    pub fn is_confirmed_live(self) -> bool {
        matches!(self, CoverPresence::Live)
    }
}

/// The outcome of [`decide_cover_recovery`]: one action, plus whether the
/// measured truth should be written back to the intent file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recovery {
    pub action: CoverRecovery,
    /// Repair an unset intent file to `enabled: true` before acting. Grounded
    /// in a positive OS measurement only, and never over an unreadable record
    /// — see rule 4.
    pub record_intent_on: bool,
    /// Echoes the `presence` this decision was made from. `action == Adopt`
    /// alone is not evidence the OS confirmed a live cover — it also covers
    /// [`CoverPresence::Recorded`] and [`CoverPresence::Indeterminate`], whose
    /// own docs say the OS did NOT confirm one. A caller recording "this run
    /// holds a live cover" (`route_recovery::recover_and_record`) must gate on
    /// `presence == CoverPresence::Live`, not on the action alone.
    pub presence: CoverPresence,
}

/// Pure recovery decision over the two measured axes. Performs **no I/O**: it
/// picks one [`CoverRecovery`], sets `record_intent_on`, and returns.
///
/// The four rules the table below encodes:
///
/// 1. [`CoverPresence::Absent`], [`CoverPresence::Unreachable`] and [`CoverPresence::NotPermitted`] always yield `Noop`
///    with `record_intent_on = false`.
/// 2. `Sweep` requires [`Intent::Off`](failclosed::lockdown_state::Intent::Off) and an actionable presence (`Live | Recorded | Indeterminate`). It is the only action that removes protection, and the only one that mutates the OS at all.
/// 3. `Adopt` requires an actionable presence and an intent of `On`, `Unreadable`, or `Unset` — with `Unset` additionally requiring positive evidence (`Live | Recorded`), because an unknown intent plus an unusable OS answer is no evidence in any direction.
/// 4. `record_intent_on` requires `Presence::Live` and an intent of `Unset`. The write is grounded in a positive OS measurement, never inferred, and never over an `Unreadable` record: it already reads armed, and it may hold the user's `Off`, which a write would turn into `On`.
///
/// The match is exhaustive on both axes with no wildcard, so a new variant of
/// either is a compile error rather than a silently inherited answer.
pub fn decide_cover_recovery(intent: failclosed::lockdown_state::Intent, presence: CoverPresence) -> Recovery {
    use failclosed::lockdown_state::Intent as I;
    use CoverPresence as P;
    use CoverRecovery::{Adopt, Noop, Sweep};

    let (action, record_intent_on) = match (intent, presence) {
        (I::On, P::Live) => (Adopt, false),
        (I::On, P::Recorded) => (Adopt, false),
        (I::On, P::Indeterminate) => (Adopt, false),
        (I::On, P::Absent) => (Noop, false),
        (I::On, P::Unreachable) => (Noop, false),
        (I::On, P::NotPermitted) => (Noop, false),

        (I::Off, P::Live) => (Sweep, false),
        (I::Off, P::Recorded) => (Sweep, false),
        (I::Off, P::Indeterminate) => (Sweep, false),
        (I::Off, P::Absent) => (Noop, false),
        (I::Off, P::Unreachable) => (Noop, false),
        (I::Off, P::NotPermitted) => (Noop, false),

        (I::Unset, P::Live) => (Adopt, true),
        (I::Unset, P::Recorded) => (Adopt, false),
        // No intent AND no usable OS answer is no evidence in any direction.
        (I::Unset, P::Indeterminate) => (Noop, false),
        (I::Unset, P::Absent) => (Noop, false),
        (I::Unset, P::Unreachable) => (Noop, false),
        (I::Unset, P::NotPermitted) => (Noop, false),

        (I::Unreadable, P::Live) => (Adopt, false),
        (I::Unreadable, P::Recorded) => (Adopt, false),
        (I::Unreadable, P::Indeterminate) => (Adopt, false),
        (I::Unreadable, P::Absent) => (Noop, false),
        (I::Unreadable, P::Unreachable) => (Noop, false),
        (I::Unreadable, P::NotPermitted) => (Noop, false),
    };
    Recovery {
        action,
        record_intent_on,
        presence,
    }
}

/// Test seam for [`recover_routes`]: accepts an injected per-command route
/// runner, an injected transient-cover sweep, and the standing-lockdown
/// reconciliation inputs (intent + presence probe + recover action) so unit
/// tests can assert behavior without touching the route table or
/// the host firewall. Production passes [`exec_teardown`],
/// [`failclosed::recover_cover`], a read of the classified lockdown intent,
/// [`failclosed::lockdown_cover_presence`], and [`failclosed::recover_lockdown`].
///
/// Route recovery runs unlocked: it depends on neither the intent nor the cover. Everything after it, the intent
/// read, the presence probe, the decision, the repair and both cover steps, is one section under the cover lock, so
/// the decision is made from a fresh read and no Unblock or engage can land between it and the act.
/// `owner` is passed straight through to the intent repair — see
/// [`recover_routes`].
///
/// `tun_name` is the fallback hint for reclaiming a stale TUN permit.
/// `bridge-routes.json`'s own `tun_name` wins when a record was recovered this
/// startup, but that file is cleared on every clean teardown (including the
/// `Cutover` stop that precedes Adopt), so it is present exactly when the
/// adapter probably still resolves. The caller's configured name keeps the
/// reclaim reachable on that path, and `failclosed::reclaim_stale_tun_permit`'s
/// name lookup makes acting on a guessed name safe. `None` where the caller has no
/// compile-time name (macOS).
#[allow(clippy::too_many_arguments)] // private test seam — bundling into a struct adds more noise than the warning.
pub(crate) fn recover_routes_with<R, S, I, P, L>(
    state_dir: &Path,
    owner: Option<(u32, u32)>,
    tun_name: Option<&str>,
    runner: R,
    sweep_cover: S,
    lockdown_intent: I,
    lockdown_present: P,
    lockdown_recover: L,
) -> Recovery
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
    S: FnOnce(&failclosed::CoverLock, bool),
    I: FnOnce() -> failclosed::lockdown_state::Intent,
    P: FnOnce() -> CoverPresence,
    L: FnOnce(&failclosed::CoverLock, CoverRecovery, Option<&str>),
{
    info!(state_dir = %state_dir.display(), "starting route recovery");

    // Route recovery is guarded by the route-state file. Its absence means the
    // previous run installed no routes (the write-ordering contract persists
    // state BEFORE any route mutation), so we skip route teardown. Loaded once
    // and kept: its `tun_name` (when present) is also this bridge's own record
    // of which TUN device the standing lockdown cover, if any, was built for —
    // see the reclaim call below.
    //
    // State-file-driven recovery (not unconditional split-route teardown)
    // is required so concurrent bridge subprocesses don't rip routes out
    // from under each other: a SOCKS5-only bridge unconditionally
    // deleting the split routes on startup would tear down the
    // routes of a concurrent TUN bridge mid-flight.
    let record_file = state::file(state_dir);
    let route_state = match state::read(&record_file) {
        state::Found::Records(record) => Some(record),
        state::Found::Nothing => None,
        state::Found::Unreadable { path, cause } => {
            // Left exactly as it is, and no route command runs against it:
            // what it names cannot be told from routes another VPN now holds.
            // The cover steps below do not depend on it and still run.
            error!(
                path = %path.display(),
                %cause,
                "route record cannot be read; route recovery leaves it and deletes no route"
            );
            None
        }
    };
    if let Some(loaded) = route_state.clone() {
        let tun_name = loaded.tun_name.clone();
        let server_ip = loaded.server_ip;
        let interface_name = loaded.interface_name.clone();
        let original_gateway = loaded.original_gateway;
        let route_form = loaded.route_form;
        let luids = loaded.luids;

        // Merge the primary record and every carried-forward `stale` group
        // into one canonical set before anything runs. `state::coalesce`
        // merges groups sharing an identity (so a stale group matching the
        // primary's own emits no duplicate command), drops each id without
        // a teardown (`RouteId::has_teardown`: it could never drain, so it
        // would pin the state file open forever), and drops an empty survivor.
        let primary_group = state::StaleRecord {
            tun_name: tun_name.clone(),
            server_ip,
            interface_name: interface_name.clone(),
            original_gateway,
            route_form,
            luids,
            installed: loaded.installed,
        };
        let mut all_groups = loaded.stale;
        all_groups.push(primary_group);
        let canonical = state::coalesce(all_groups);

        info!(
            tun = %tun_name,
            %server_ip,
            iface = %interface_name,
            groups = ?canonical,
            "recovering routes from crashed run"
        );

        // A canonical group's `installed` is written back to
        // `persisted.installed` (the schema's fixed primary slot) if its
        // identity matches the record's own top-level fields, else to
        // `persisted.stale` — merging can only ever produce one canonical
        // group per identity, so at most one group ever matches.
        let is_primary = |g: &state::StaleRecord| {
            g.tun_name == tun_name
                && g.server_ip == server_ip
                && g.interface_name == interface_name
                && g.original_gateway == original_gateway
                && g.route_form == route_form
                && g.luids == luids
        };

        let mut persisted = state::RouteState {
            tun_name: tun_name.clone(),
            server_ip,
            interface_name: interface_name.clone(),
            original_gateway,
            route_form,
            luids,
            installed: Vec::new(),
            stale: Vec::new(),
        };

        // `recover_groups` runs every group's split deletes before any
        // group's bypass delete, deduping a split command that two distinct
        // groups would otherwise both emit — see `recover_groups`'s own doc.
        let final_groups = recover_groups(canonical, &runner, |groups| {
            let (primary, stale): (Vec<_>, Vec<_>) = groups.iter().cloned().partition(is_primary);
            persisted.installed = primary.into_iter().next().map(|g| g.installed).unwrap_or_default();
            persisted.stale = stale;
            if let Err(e) = state::write(&record_file, &persisted, owner) {
                warn!(error = &e as &dyn std::error::Error, "failed to checkpoint route-state during recovery — recorded routes may be stale if this process now crashes");
            }
        });

        let (primary, mut stale): (Vec<_>, Vec<_>) = final_groups.into_iter().partition(is_primary);
        let still_installed = primary.into_iter().next().map(|g| g.installed).unwrap_or_default();
        stale.retain(|g| !g.installed.is_empty());
        persisted.installed = still_installed.clone();
        persisted.stale = stale;

        // Clear the state file once nothing remains unaccounted for,
        // primary record and every stale group alike. The checkpoints
        // above already persisted the narrowed values after every
        // command, so a non-empty remainder is already recorded — the
        // next startup's recovery will retry exactly those ids.
        if still_installed.is_empty() && persisted.stale.is_empty() {
            match state::remove(&record_file) {
                Ok(state::Cleared::Gone) => {}
                Ok(state::Cleared::Kept) => {
                    error!(
                        path = %record_file.path().display(),
                        "routes recovered, but the route record cannot be read now; left in place"
                    );
                }
                Err(e) => {
                    warn!(
                        error = &e as &dyn std::error::Error,
                        "failed to clear route-state file during recovery"
                    )
                }
            }
        } else {
            if let Err(e) = state::write(&record_file, &persisted, owner) {
                warn!(
                    error = &e as &dyn std::error::Error,
                    "failed to checkpoint route-state after recovery's stale-group sweep"
                );
            }
            warn!(
                remaining = ?still_installed,
                stale = ?persisted.stale,
                "routes may still be leaked; left recorded for the next start's recovery"
            );
        }
    } else {
        debug!("no route-state file found, nothing to recover");
    }
    let tun_name_hint: Option<String> = route_state
        .map(|st| st.tun_name)
        .or_else(|| tun_name.map(|s| s.to_owned()));

    // Reconcile the standing lockdown cover FIRST, under the cover lock, so the intent read below is the one this
    // decision acts on. The presence is the
    // lockdown cover's OWN evidence (injected probe), NOT the route-state file,
    // whose lifetime is independent of the cover. Deciding/adopting before the
    // transient sweep means the subsequent sweep can be told a standing cover is
    // held and must not clobber it. The recover action keeps the host fail-closed
    // (Adopt) or disengages (Sweep).
    let lock = failclosed::CoverLock::acquire(state_dir);
    let presence = lockdown_present();
    let decision = decide_cover_recovery(lockdown_intent(), presence);
    // Repair BEFORE acting, so a crash in between leaves an intent that reads
    // armed. Only an unset intent is repaired, and an unreadable one already reads armed and may hold the
    // user's `Off`: `promote_unrecorded` decides over the file inside the write. A failed write costs
    // the persisted preference, never the action or the escape: this run's claim keeps Lockdown on, the escape
    // follows the measured presence, and the bridge retries the write the moment it honours that claim with a
    // real cover install (see `promote_adopted_claim`). Re-deriving it on a LATER start is not a
    // fallback — once the cover is torn down the measurement reads `Absent`.
    if decision.record_intent_on {
        match failclosed::lockdown_state::promote_unrecorded(&lock, owner) {
            Ok(failclosed::lockdown_state::PromoteOutcome::Wrote) => {}
            // The promotion reads the file again, and that read can fail where the decision's did not: the record
            // is then left as it is.
            Ok(failclosed::lockdown_state::PromoteOutcome::Declined) => warn!(
                "the lockdown intent file declined the promotion the decision asked for; the record is left as it is"
            ),
            Err(e) => warn!(
                error = &e as &dyn std::error::Error,
                "could not repair the lockdown intent over a measured live cover"
            ),
        }
    }
    let adopt = matches!(decision.action, CoverRecovery::Adopt);
    // `tun_name_hint` prefers THIS bridge's own last-known TUN device (from its
    // own `bridge-routes.json`) and falls back to the caller-supplied
    // `tun_name`; see this function's doc. On Windows the fallback is a
    // constant shared by every install, so it names the same device a
    // different install's cover would too. On macOS there is none, so a wiped
    // `bridge-routes.json` leaves the hint `None` and the reclaim a no-op,
    // never a cross-install guess. The per-install identity gap described in
    // kill-switch-recovery.md concerns the server-IP permit, which this reclaim
    // never touches.
    lockdown_recover(&lock, decision.action, tun_name_hint.as_deref());

    // Sweep any transient fail-closed cover left by a bridge that crashed holding one. Only a bridge up to
    // 0.6.0 engages one (no current start does, and the update cutover never has), so this is for the leftovers
    // of an older bridge.
    // Runs UNCONDITIONALLY (outside the route-state guard above): a crash can
    // leave a cover engaged with the routes already torn down, so there is no
    // bridge-routes.json, yet the cover persists. The cover is keyed
    // independently — Windows by fixed WFP GUIDs, macOS by bridge-failclosed.json
    // — and the sweep is idempotent when no cover is present. When a standing
    // lockdown cover is being adopted, the sweep must leave the lockdown ruleset
    // untouched (macOS: skip the `pfctl -f /etc/pf.conf` reload that would wipe
    // it) — passed as `adopt`. Note this is `adopt`, NOT the raw presence: on a
    // Sweep (intent off, cover present) the standing ruleset is being torn down,
    // so the transient restore SHOULD run.
    sweep_cover(&lock, adopt);

    decision
}

// Routing trait =======================================================================================================

/// A cover RAII guard that can be DISARMED — consumed without disengaging — so
/// the persistent WFP/pf filters survive a cutover restart; the new bridge
/// re-adopts them via `decide_cover_recovery == Adopt`. A trait (not an inherent
/// method) because `Session.lockdown` holds the cover behind the
/// `Routing::Cover` associated type, and an inherent method is not callable
/// through that type parameter.
pub trait CoverGuard {
    /// Persist the underlying filters without disengaging: consume the guard and
    /// empty what it holds, so its `Drop` disengages nothing.
    ///
    /// Persists the filters and releases this process's claim on them. Safe
    /// for a LONG-LIVED caller: the implementation closes whatever the guard
    /// still holds (the Windows FWPM engine handle) rather than skipping it,
    /// so there is no per-call leak.
    ///
    /// macOS deliberately leaves pf enabled: its guard holds no process-local
    /// resource, and the enable refcount is the thing being persisted.
    fn disarm(self);

    /// Disengage the cover under `lock`, the proof that no other cover mutation runs. Asserts `lock` is this
    /// guard's directory's, then drops the guard: its `Drop` is the only code that deletes. Deletes only while
    /// this guard's install is current ([`CoverGuard::is_current`]); a stale guard releases nothing, so it can
    /// never delete a newer cover's filters or drop a pf token a sweep already dropped. A panic in the assert
    /// unwinds with the guard intact and its `Drop` releases; a panic in the delete propagates once from that
    /// `Drop` and is not retried.
    fn release(self, lock: &failclosed::CoverLock);

    /// Whether this guard still owns the cover: no later install of its kind, and no sweep that released it, has
    /// happened since it was installed. A lock-free read, so a report (status) may call it; a decision must read
    /// it inside the section that acts on it, under the lock.
    fn is_current(&self) -> bool;
}

/// OS routing: install split-tunnel routes and query routing state.
///
/// # Test-isolation contract
///
/// **All production I/O that mutates or queries the host's routing tables
/// MUST route through this trait.** Helper types whose `Drop` impls tear
/// down routes must do so through the associated [`Splits`](Self::Splits) and
/// [`Bypass`](Self::Bypass) guards' Drop. `setup_routes` is called only by
/// [`SystemRouting::install`]; crash recovery is [`recover_routes`] /
/// [`recover_routes_with`].
///
/// The motivation is test isolation. Consumers (e.g. `hole_bridge::ProxyManager`)
/// are generic over `R: Routing` so unit tests can substitute a mock whose
/// guards count teardown invocations. A helper that bypasses the
/// trait cannot be intercepted by the mock and will exercise real production
/// code from unit tests.
pub trait Routing: Send + Sync + 'static {
    /// RAII guard of the split routes [`install`](Self::install) added. Dropping
    /// it deletes them. [`RoutesInstalled`] exposes which address families the
    /// install actually routed — see that trait's own doc.
    type Splits: Send + RoutesInstalled;

    /// RAII guard of the server bypass [`install`](Self::install) added, handed
    /// back by a failed install too ([`InstallFailure`]); none for a
    /// server that gets no bypass ([`build_setup_commands`]). Dropping it deletes the bypass, whatever
    /// became of the splits. Both guards narrow one crash-recovery record, and
    /// the one whose release empties it removes the file.
    type Bypass: Send;

    /// Install the server bypass, then the split routes, for the given TUN
    /// device and upstream gateway: the bypass is in the table before any
    /// split can capture the proxy's own connections to the server, and a
    /// bypass that fails to go in fails the install before any split is
    /// added. On success, returns one guard per route kind it added
    /// ([`InstalledRoutes`]). On failure, the implementation deletes the
    /// splits it added and hands back the bypass guard, if the bypass went
    /// in, inside the [`InstallFailure`]: the caller's proxy still runs, so
    /// the bypass is released after it stops, as a stop releases it. A route
    /// the implementation could not confirm gone or could not delete stays
    /// in the state file, so the next start's recovery removes it.
    ///
    /// Takes the whole [`ServerRoute`] that [`default_gateway`](Self::default_gateway)
    /// returned: it says whether the server gets a bypass, and by which hop. IPv6 split-route fatality is decided
    /// separately, from the TUN's own IPv6 binding, not from anything on this
    /// struct — see [`SetupCommand`].
    ///
    /// Takes the whole [`TunIdentity`] (not a
    /// bare name) so the interface reaching the route table, the lockdown cover,
    /// and DNS steering all provably come from the SAME opened device.
    ///
    /// `tun` is the open device's own reference
    /// ([`Device::identity_while_open`](crate::device::Device::identity_while_open)),
    /// dead once the device has closed. If it is dead already, the install
    /// fails with [`RoutingError::TunClosed`] before the first route command.
    /// Otherwise the implementation keeps it from before that command, so that
    /// [`upstream`](Self::upstream) and [`enters_tun`](Self::enters_tun) know
    /// the TUN until it closes.
    fn install(
        &self,
        tun: &Weak<crate::device::TunIdentity>,
        server_ip: IpAddr,
        server_route: &ServerRoute,
    ) -> InstallResult<Self::Splits, Self::Bypass>;

    /// Returns the route to `dest` by which the *next* call to
    /// [`install`](Self::install), passed the same `server_ip`, keeps it outside
    /// the tunnel. On the trait so mocks can stub a gateway without calling
    /// the real OS.
    ///
    /// Destination-scoped: it answers "what route reaches `dest` specifically",
    /// which can differ from the host's default route, and `install`'s bypass
    /// must point at the route this call named. For the default routes, with no
    /// destination (the diagnostics poll), use [`upstream`](Self::upstream).
    ///
    /// Not a pure query in [`SystemRouting`]: it first best-effort deletes a
    /// leftover `ServerBypass` route to `dest` from a prior run if the persisted
    /// state still names one (see `clear_stale_server_bypass`), which can delete a
    /// real route and rewrite the route record before it
    /// returns. Mocks are pure.
    fn default_gateway(&self, dest: IpAddr) -> Result<ServerRoute, RoutingError>;

    /// Returns each address family's default interface, which that family's
    /// `Bypass` flows leave by. Each family's lookup fails on its own.
    fn default_interfaces(&self) -> DefaultInterfaces;

    /// The machine's own default route per address family, whether or not routes are installed: the TUN given to
    /// [`install`](Self::install) is left out while its device is open. A read that fails is an error, never a missing
    /// route.
    fn upstream(&self) -> Result<Upstream, RoutingError>;

    /// Whether the machine has a default route of its own in either address family, by the rules of
    /// [`upstream`](Self::upstream). One family's failed read is an error only when the other has no route.
    fn has_default_route(&self) -> Result<bool, RoutingError>;

    /// Whether a new connection to `dest` would enter the TUN given to [`install`](Self::install) now. `false` before
    /// any install, and once that device is closed.
    fn enters_tun(&self, dest: IpAddr) -> Result<bool, RoutingError>;

    /// RAII guard returned by [`install_failclosed_cover`](Self::install_failclosed_cover).
    /// Dropping it disengages the fail-closed cover. `Send` so a cutover
    /// coordinator can hold it across `.await`; [`CoverGuard`] so a cutover stop
    /// can disarm it (persist-without-disengage).
    type Cover: Send + CoverGuard;

    /// Engage a fail-closed cover: block all egress except loopback, `server_ip`,
    /// and (when `Some`) `resolver_ip`, the address the caller's own `ech-doh`
    /// URL names (`hole_bridge::dns::ech::EchDoh::resolver`), scoped to TCP/443
    /// (`DOH_PORT` in `hole_bridge::dns::ech`). `None` permits nothing extra: no
    /// plugin configured, a plugin that takes no Hole directives, malformed
    /// plugin options, or an operator's own `ech-doh` winning instead of Hole's.
    /// The trust argument and its residuals are in
    /// docs/contributing/architecture/kill-switch.md#the-transient-cover.
    ///
    /// The cover survives a process crash (Windows: persistent WFP filters
    /// keyed by fixed GUID; macOS: pf enable token persisted to
    /// `bridge-failclosed.json`) and is swept by [`recover_routes`] on the next
    /// start. Does NOT permit the TUN interface — the block-until-connected
    /// connect gate holds it only until the tunnel comes up.
    fn install_failclosed_cover(
        &self,
        lock: &failclosed::CoverLock,
        server_ip: IpAddr,
        resolver_ip: Option<IpAddr>,
    ) -> Result<Self::Cover, RoutingError>;

    /// Engage the STANDING lockdown cover for this connected session: permit
    /// loopback + the `tun_name` interface + the onward server connection +
    /// `own` (Hole's own programs), block all else. Returns
    /// the SAME [`Cover`](Self::Cover) RAII guard
    /// [`install_failclosed_cover`](Self::install_failclosed_cover) returns —
    /// the platform guard is kind-aware, so its Drop disengages whichever cover
    /// it holds. Distinct from `install_failclosed_cover`, which does NOT permit
    /// the TUN. The LUID is re-resolved on every call (never persisted) —
    /// `tun` supplies only the interface name the permit is scoped to; see
    /// [`install`](Self::install)'s doc for why this takes a whole
    /// [`TunIdentity`].
    /// Fail-FATAL: the bridge aborts the start on Err.
    fn install_lockdown(
        &self,
        lock: &failclosed::CoverLock,
        server_ip: IpAddr,
        tun: &crate::device::TunIdentity,
        own: Option<&failclosed::OwnPrograms>,
    ) -> Result<Self::Cover, RoutingError>;

    /// Make a standing cover that is already in force let Hole's own programs out. Installs none, and on failure leaves
    /// the block as it was. See [`failclosed::admit_own_traffic`].
    ///
    /// Before a start's first lookup or dial it is fail-FATAL: the bridge aborts the start on Err.
    fn admit_own_traffic(
        &self,
        lock: &failclosed::CoverLock,
        own: Option<&failclosed::OwnPrograms>,
    ) -> Result<(), RoutingError>;

    /// Clear every fail-closed cover this provider can install, the transient
    /// block-until-connected cover and the standing lockdown cover. The caller
    /// asks nothing about presence first. The call itself may look for evidence
    /// of a cover (macOS does): it does nothing where there is none, and answers
    /// an error when it cannot tell. See [`failclosed::release_all`] for the
    /// full contract. This is the escape from a stranded cover; a required
    /// method (no default) so every `Routing` implementation, including every
    /// test mock, commits to one.
    ///
    /// Drops [`failclosed::Clearance`], the operator message, and this is the
    /// ONE site allowed to: every caller is in-process (the tray's Unblock,
    /// `turn_lockdown_off`, session teardown), so `hole.exe` stays on disk and
    /// `hole bridge unlock` stays reachable. A caller about to remove the binary
    /// must not use this method: `cutover::release_covers` calls the free
    /// [`failclosed::release_all`] and reads the clearance. The evidence the
    /// clearance carries is persisted by `release_all` itself (see
    /// docs/contributing/architecture/kill-switch-uninstall.md). A filter whose
    /// delete the OS refused fails none of these callers; it reaches only the
    /// bridge log, through the warning the provider sweep writes.
    ///
    /// Takes the cover lock as proof that no other cover mutation runs: a release
    /// decides and acts as one section (see [`failclosed::CoverLock`]), and a
    /// guard held from before it releases nothing afterwards, because a sweep
    /// outdates the stamps of each cover kind it released. An implementation
    /// calls `outdate_stamps` for the kinds whose release completed, as
    /// [`failclosed::release_all`] does, even when the other kind's release
    /// failed; a kind whose release failed keeps its stamps, so a held guard's
    /// drop retries.
    fn release_all_covers(&self, lock: &failclosed::CoverLock) -> Result<(), failclosed::ReleaseError>;

    /// Take the cover lock for this provider's own state directory: the one every cover method above takes as its
    /// proof. A trait method, not the free [`failclosed::CoverLock::acquire`], because the provider owns the
    /// directory its covers record into, so a lock for any other directory cannot reach it.
    ///
    /// Blocks while another mutation holds it. Never call it while this thread already holds the lock (it
    /// panics); never hold the result across an `.await` (it is `!Send`).
    fn lock_covers(&self) -> failclosed::CoverLock;

    /// The directory this provider's covers record into: the one [`Routing::lock_covers`] locks. The single source
    /// of the state directory: callers read it here rather than holding a copy.
    fn state_dir(&self) -> &Path;

    /// The uid/gid this provider chowns what it records into [`Routing::state_dir`] to; `None` leaves the creating
    /// process's ownership (the `--service` daemon, whose dirs are root-owned by design). The single source of the
    /// owner: every bridge write into the state directory reads it here rather than holding a copy.
    fn owner(&self) -> Option<(u32, u32)>;

    /// Measure whether a standing lockdown cover is present on the host right
    /// now — an OS probe, not a recollection of what this process engaged.
    /// See [`CoverPresence`] for what each variant means. A required method
    /// (no default) so every `Routing` implementation, including every test
    /// mock, commits to a value the caller can control.
    fn lockdown_cover_presence(&self) -> CoverPresence;
}

// System (production) routing =========================================================================================

/// Production implementation of [`Routing`]. Calls `setup_routes` and hands
/// out the route guards (which delete the routes they hold), and owns the
/// `state_dir` where `bridge-routes.json` lives for crash recovery.
pub struct SystemRouting {
    state_dir: PathBuf,
    record_file: Arc<state::RouteFile>,
    /// The TUN of the last install, alive for as long as its device is open.
    installed_tun: Mutex<Weak<TunIdentity>>,
    /// uid/gid to chown persisted state files to (an elevated user-scoped run
    /// hands the real user here); `None` leaves ownership as-is.
    owner: Option<(u32, u32)>,
}

impl SystemRouting {
    pub fn new(state_dir: PathBuf, owner: Option<(u32, u32)>) -> Self {
        Self {
            record_file: Arc::new(state::file(&state_dir)),
            installed_tun: Mutex::new(Weak::new()),
            state_dir,
            owner,
        }
    }

    /// Routes the install-time reads and checkpoint writes of the route record
    /// through `fs`, so a test can fail one.
    #[cfg(test)]
    fn with_record_fs(mut self, fs: std::sync::Arc<dyn util::versioned_file::Fs>) -> Self {
        self.record_file = Arc::new(state::RouteFile::with_fs(&self.state_dir, fs));
        self
    }

    /// Roll back a failed install: delete the split routes of `confirmed` (the only ids ever safe to attempt, never
    /// an unconfirmed one, which might belong to someone else) as a stop does, through [`SessionRecord::release`],
    /// and hand back the server bypass's guard if `confirmed` names the bypass. The proxy still runs during a
    /// rollback, so the bypass is left to the caller, which releases it once the proxy has stopped
    /// (docs/contributing/architecture/route-ownership.md).
    ///
    /// `extra_unconfirmed` names ids whose install outcome is unknown (a spawn failure mid-command): they are never
    /// deleted and stay recorded. The record naming `confirmed` and them is written before the first delete, so
    /// they are never absent from it. `persisted.stale` passes through untouched. With no guard to hand back, the
    /// state file is cleared once nothing remains either way. `runner` production:
    /// [`exec_teardown`]; test-injectable so a test can observe the on-disk record between deletes.
    fn rollback_and_record<R>(
        &self,
        confirmed: &[RouteId],
        mut persisted: state::RouteState,
        extra_unconfirmed: Vec<RouteId>,
        runner: R,
    ) -> Option<SystemServerBypass>
    where
        R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
    {
        persisted.installed = union_ids(confirmed, &extra_unconfirmed);
        if let Err(e) = state::write(&self.record_file, &persisted, self.owner) {
            warn!(error = &e as &dyn std::error::Error, "failed to checkpoint route-state before install rollback — recorded routes may be stale if this process now crashes");
        }

        if !extra_unconfirmed.is_empty() {
            warn!(uncertain = ?extra_unconfirmed, "install outcome unknown; left recorded for the next start's recovery");
        }
        let splits = split_teardown_commands(&persisted.tun_name, persisted.luids, confirmed);
        let mut record = SessionRecord {
            file: Arc::clone(&self.record_file),
            owner: self.owner,
            state: persisted,
        };
        let no_split = splits.is_empty();
        record.release("rollback", splits, runner);
        if confirmed.contains(&RouteId::ServerBypass) {
            return Some(SystemServerBypass {
                record: Arc::new(Mutex::new(record)),
            });
        }
        // `release` settles the record only when it had a split to delete.
        if no_split {
            record.settle("rollback", &[]);
        }
        None
    }
}

/// A gateway lookup's failure as a [`RoutingError`], keeping the typed error so
/// its `source()` reaches the log.
fn routing_gateway<T>(result: Result<T, GatewayError>) -> Result<T, RoutingError> {
    result.map_err(RoutingError::Gateway)
}

impl Routing for SystemRouting {
    type Splits = SystemSplitRoutes;
    type Bypass = SystemServerBypass;
    type Cover = failclosed::Cover;

    fn install(
        &self,
        tun: &Weak<crate::device::TunIdentity>,
        server_ip: IpAddr,
        server_route: &ServerRoute,
    ) -> InstallResult<Self::Splits, Self::Bypass> {
        #[allow(clippy::disallowed_methods)] // we ARE the Routing impl
        self.install_with(tun, server_ip, server_route, exec_setup, exec_teardown)
    }

    fn default_gateway(&self, dest: IpAddr) -> Result<ServerRoute, RoutingError> {
        // As `install_with` routes it.
        let dest = dest.to_canonical();
        let leftover = clear_stale_server_bypass(&self.record_file, self.owner, dest, exec_teardown);
        let route = routing_gateway(gateway::upstream_route(dest))?;
        Ok(unless_leftover(route, leftover))
    }

    fn default_interfaces(&self) -> DefaultInterfaces {
        gateway::default_interfaces()
    }

    fn upstream(&self) -> Result<Upstream, RoutingError> {
        routing_gateway(self.read_beside_the_tun(gateway::upstream))
    }

    fn has_default_route(&self) -> Result<bool, RoutingError> {
        routing_gateway(self.read_beside_the_tun(gateway::has_default_route))
    }

    fn enters_tun(&self, dest: IpAddr) -> Result<bool, RoutingError> {
        routing_gateway(self.read_beside_the_tun(|tun| match tun {
            Some(tun) => gateway::enters_tun(dest, tun),
            None => Ok(false),
        }))
    }

    fn install_failclosed_cover(
        &self,
        lock: &failclosed::CoverLock,
        server_ip: IpAddr,
        resolver_ip: Option<IpAddr>,
    ) -> Result<Self::Cover, RoutingError> {
        self.assert_own_lock(lock);
        failclosed::engage(lock, server_ip, resolver_ip, self.owner)
    }

    fn install_lockdown(
        &self,
        lock: &failclosed::CoverLock,
        server_ip: IpAddr,
        tun: &crate::device::TunIdentity,
        own: Option<&failclosed::OwnPrograms>,
    ) -> Result<Self::Cover, RoutingError> {
        self.assert_own_lock(lock);
        let resolver = failclosed::SystemLuidResolver;
        failclosed::engage_lockdown(lock, server_ip, tun.alias(), &resolver, own, self.owner)
    }

    fn admit_own_traffic(
        &self,
        lock: &failclosed::CoverLock,
        own: Option<&failclosed::OwnPrograms>,
    ) -> Result<(), RoutingError> {
        self.assert_own_lock(lock);
        failclosed::admit_own_traffic(lock, own)
    }

    fn lock_covers(&self) -> failclosed::CoverLock {
        failclosed::CoverLock::acquire(self.state_dir())
    }

    fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn owner(&self) -> Option<(u32, u32)> {
        self.owner
    }

    fn release_all_covers(&self, lock: &failclosed::CoverLock) -> Result<(), failclosed::ReleaseError> {
        self.assert_own_lock(lock);
        // The operator message (`Clearance`) is dropped by name: this is the
        // in-process escape, where `hole bridge unlock` stays reachable.
        // `release_all` persists the boot-time witness before it returns, so the
        // evidence is kept.
        failclosed::release_all(lock).map(|_clearance_binds_only_the_uninstall_gate| ())
    }

    fn lockdown_cover_presence(&self) -> CoverPresence {
        failclosed::lockdown_cover_presence(&self.state_dir)
    }
}

impl SystemRouting {
    fn installed_tun(&self) -> Weak<TunIdentity> {
        self.installed_tun
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `read`'s answer, given Hole's TUN. Repeated if an install stored a TUN meanwhile: installs store it before their
    /// first route, so `read` may have met routes of a TUN it was not given.
    fn read_beside_the_tun<T>(
        &self,
        read: impl Fn(Option<&TunIdentity>) -> Result<T, GatewayError>,
    ) -> Result<T, GatewayError> {
        loop {
            let tun = self.installed_tun();
            let answer = read(tun.upgrade().as_deref());
            if tun.ptr_eq(&self.installed_tun()) {
                return answer;
            }
            let discarded = answer.err();
            debug!(
                error = discarded.as_ref().map(|e| e as &dyn std::error::Error),
                "an install began while the machine's routes were read; reading them again"
            );
        }
    }

    /// A lock for another directory cannot make this provider's covers exclusive with anything that matters.
    fn assert_own_lock(&self, lock: &failclosed::CoverLock) {
        assert_eq!(
            lock.state_dir(),
            self.state_dir,
            "a cover is mutated under the lock of the provider's own state dir"
        );
    }

    /// Test seam for [`Routing::install`]: injectable per-command setup/
    /// teardown runners ([`exec_setup`] and [`exec_teardown`] in production) so unit tests can
    /// drive the failure/rollback path without issuing real route commands,
    /// while still exercising the REAL per-command checkpointing.
    ///
    /// # What the failure path does
    ///
    /// A partially-installed route set is a real state: `setup_routes` is not
    /// transactional. The path is taken when a fatal setup command fails, or when
    /// setup returns `Ok` with fewer routes confirmed than [`planned_routes`]
    /// names (which includes a failed non-fatal command). It does exactly four
    /// things, and nothing else:
    ///
    /// 1. issues no further setup commands;
    /// 2. deletes the split routes among exactly the [`RouteId`]s the
    ///    per-command checkpointing confirmed installed (`rollback_and_record`),
    ///    never the full planned set: deleting a route this run never confirmed
    ///    going in is never safe. The bypass is not deleted: the caller's proxy
    ///    still runs;
    /// 3. clears the persisted route-state file ONLY once nothing remains
    ///    unconfirmed, and leaves it to the bypass guard while the bypass is in:
    ///    a command whose fate is genuinely unknown (a spawn failure, or
    ///    teardown itself not confirming a delete) stays recorded for the next
    ///    start's crash recovery to retry, as
    ///    docs/contributing/architecture/route-failure-policy.md describes;
    /// 4. returns `Err(InstallFailure)` with `RoutingError::RouteSetup` and the
    ///    bypass guard if the bypass went in, or `StateUnreadable` over an
    ///    unreadable record. No split guard is constructed, so no caller can
    ///    report the tunnel up.
    fn install_with<Rs, Rt>(
        &self,
        tun: &Weak<TunIdentity>,
        server_ip: IpAddr,
        server_route: &ServerRoute,
        setup_runner: Rs,
        teardown_runner: Rt,
    ) -> InstallResult<SystemSplitRoutes, SystemServerBypass>
    where
        Rs: Fn(&SetupCommand, FatalPhase) -> Result<(), CommandFailure>,
        Rt: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure> + Copy,
    {
        // A copy: a strong reference kept here would outlive a device that closes during the install.
        let Some(identity) = tun.upgrade().map(|tun| TunIdentity::clone(&tun)) else {
            return Err(RoutingError::TunClosed.into());
        };
        // Before the first route command: from the first split on, only this tells Hole's routes from the machine's.
        *self.installed_tun.lock().unwrap_or_else(PoisonError::into_inner) = tun.clone();
        // An IPv4-mapped address is routed, and recorded, as the IPv4 one.
        let server_ip = server_ip.to_canonical();
        let route = server_route.route();
        // Checkpoint template: `setup_routes` calls `checkpoint(ids)` before
        // AND after every route command, so `persisted.installed` — and the
        // on-disk file it writes — names at most one route more than
        // `installed` below confirms (the command in flight, or one whose
        // spawn failed); a confirmed outcome narrows it to match. Built
        // BEFORE the sweep below (not after) so the sweep can layer
        // carried-forward debt into `persisted.stale` instead of this
        // install's own first checkpoint racing it for the same on-disk slot.
        let mut persisted = state::RouteState {
            tun_name: identity.alias().to_owned(),
            server_ip,
            interface_name: route.interface_name.clone(),
            original_gateway: route.gateway_ip(),
            route_form: route.next_hop.into(),
            luids: route_luids(&identity, route),
            installed: Vec::new(),
            stale: Vec::new(),
        };

        // Sweep any record a PRIOR run in THIS SAME PROCESS left retained
        // (an unconfirmed teardown/rollback), including debt already carried
        // forward by an earlier sweep. `recover_routes` only runs once per
        // process start, not once per tunnel start — a long-lived bridge
        // process reconnecting must retry this itself. Whatever still can't
        // be confirmed gone lands in `persisted.stale`, never dropped.
        sweep_leftover_before_install(&self.record_file, self.owner, &mut persisted, teardown_runner)?;

        let mut installed = Vec::new();
        #[allow(clippy::disallowed_methods)] // install_with IS SystemRouting::install's implementation
        let setup_result = setup_routes(
            &identity,
            server_ip,
            server_route,
            &mut installed,
            setup_runner,
            |ids| checkpoint_installed(&mut persisted, &self.record_file, self.owner, ids),
        );
        // Whatever the last checkpoint durably wrote (see
        // `checkpoint_installed`) but `installed` no longer names (popped
        // after a runner failure — see `setup_routes`'s doc): an id whose
        // fate is genuinely unknown, not merely "not installed". Must stay
        // recorded even though it's not safe to attempt deleting (see
        // `rollback_and_record`).
        let uncertain: Vec<RouteId> = persisted
            .installed
            .iter()
            .copied()
            .filter(|id| !installed.contains(id))
            .collect();

        let skipped = match setup_result {
            Ok(skipped) => skipped,
            Err(e) => {
                let bypass = self.rollback_and_record(&installed, persisted, uncertain, teardown_runner);
                return Err(InstallFailure {
                    error: e.into(),
                    bypass,
                });
            }
        };

        // A route whose command ran but did not confirm going in (e.g.
        // another process holds that prefix) is popped from `installed` by
        // `setup_routes`, so it can succeed with `installed` a
        // strict subset of what was planned. A degraded tunnel is worse than
        // no tunnel: the user believes traffic is captured when some of it is
        // not. Roll back and fail closed rather than return a partial connect
        // as success.
        let planned = planned_routes(server_ip, server_route);
        if installed.len() != planned.len() {
            let missing: Vec<RouteId> = planned.iter().copied().filter(|id| !installed.contains(id)).collect();
            warn!(missing = ?missing, "route install incomplete — rolling back and failing closed");
            let bypass = self.rollback_and_record(&installed, persisted, uncertain, teardown_runner);
            return Err(InstallFailure {
                error: RoutingError::RouteSetup(incomplete_install(installed.len(), planned.len(), &skipped)),
                bypass,
            });
        }

        // `persisted.installed` already equals `installed` here — every
        // command's post-run checkpoint above kept it current — so there is
        // no separate narrowing write. `persisted.stale` carries forward
        // whatever the pre-install sweep still could not confirm gone —
        // handed to the guards' shared record so their drops keep preserving it too.
        persisted.installed = installed;
        Ok(InstalledRoutes::over(
            Arc::clone(&self.record_file),
            self.owner,
            persisted,
        ))
    }
}

/// The error text of an install whose non-fatal commands left planned routes out. It names a likely cause only when
/// no command said its own.
fn incomplete_install(confirmed: usize, planned: usize, skipped: &[(RouteId, CommandFailure)]) -> String {
    let guess = if skipped.iter().any(|(_, failure)| failure.says_why()) {
        ""
    } else {
        " (another process may hold a conflicting route)"
    };
    let missing: Vec<String> = skipped
        .iter()
        .map(|(id, failure)| format!("{id:?} ({failure})"))
        .collect();
    format!(
        "route install incomplete: {confirmed}/{planned} routes confirmed{guess}: missing {}",
        missing.join(", ")
    )
}

/// Which address families a completed [`Routing::install`] actually routed
/// into the TUN. Read once, directly, off the routes `install` just
/// confirmed (ground truth) — never re-derived from the TUN's own IPv6
/// read-back or the upstream gateway's IPv6 availability, both of which can
/// disagree with which split routes actually landed. Lives here (not in
/// `hole_bridge`, its only consumer) because `hole-bridge` depends on
/// `tun-engine`, not the reverse; `hole_bridge::dns::system` re-exports this
/// type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutedFamilies {
    pub v4: bool,
    pub v6: bool,
}

impl RoutedFamilies {
    /// A family is routed iff `installed` holds every [`split_prefixes`] entry of that family: one missing split
    /// leaves its part of the family's address space outside the tunnel.
    pub fn of(installed: &[RouteId]) -> Self {
        let routes_all = |ipv6: bool| {
            split_prefixes()
                .iter()
                .filter(|prefix| prefix.is_ipv6() == ipv6)
                .all(|prefix| installed.contains(&RouteId::Split(*prefix)))
        };
        Self {
            v4: routes_all(false),
            v6: routes_all(true),
        }
    }
}

/// Ground truth for which address families a [`Routing::Splits`] guard
/// actually routed into the TUN — implemented by every `Routing::Splits`
/// type so `Dns::apply`'s address-family filter can read it directly rather than
/// re-deriving it. See [`RoutedFamilies`]'s own doc for the anti-derivation
/// rule this exists to satisfy.
pub trait RoutesInstalled {
    fn routed_families(&self) -> RoutedFamilies;
}

/// What a successful [`Routing::install`] hands back: one guard per release step; `bypass` is `None` for a server that
/// gets no bypass ([`build_setup_commands`]). Release order: docs/contributing/architecture/route-ownership.md.
pub struct InstalledRoutes<S, B> {
    pub splits: S,
    pub bypass: Option<B>,
}

/// What [`Routing::install`] answers.
pub type InstallResult<S, B> = Result<InstalledRoutes<S, B>, InstallFailure<B>>;

/// What a failed [`Routing::install`] hands back. The install has deleted the splits it added; `bypass` is the server
/// bypass's guard when the bypass went in, for the caller to release once its proxy has stopped.
pub struct InstallFailure<B> {
    pub error: RoutingError,
    pub bypass: Option<B>,
}

impl<B> From<RoutingError> for InstallFailure<B> {
    /// A failure before any route went in.
    fn from(error: RoutingError) -> Self {
        Self { error, bypass: None }
    }
}

impl<B> std::fmt::Debug for InstallFailure<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallFailure")
            .field("error", &self.error)
            .field("holds_bypass", &self.bypass.is_some())
            .finish()
    }
}

impl InstalledRoutes<SystemSplitRoutes, SystemServerBypass> {
    /// The guards of the routes `state.installed` names, sharing `state` as their record in `file`. No bypass guard
    /// when it names no bypass.
    fn over(file: Arc<state::RouteFile>, owner: Option<(u32, u32)>, state: state::RouteState) -> Self {
        let holds_bypass = state.installed.contains(&RouteId::ServerBypass);
        let splits = SystemSplitRoutes {
            installed: state.installed.clone(),
            record: Arc::new(Mutex::new(SessionRecord { file, owner, state })),
        };
        let bypass = holds_bypass.then(|| SystemServerBypass {
            record: Arc::clone(&splits.record),
        });
        Self { splits, bypass }
    }
}

/// The route record of one install, which both of its guards narrow. Each guard deletes only its own routes and
/// checkpoints the whole record, and whichever empties it removes the file.
struct SessionRecord {
    file: Arc<state::RouteFile>,
    /// Forwarded to every checkpoint, the same uid/gid-chown contract as `SystemRouting.owner`.
    owner: Option<(u32, u32)>,
    /// `installed` names the routes of both guards still believed in the table; `stale` holds groups carried
    /// forward from an earlier `install` in this process, which no checkpoint here clears.
    state: state::RouteState,
}

impl SessionRecord {
    /// Deletes those of `cmds` the record still names through `runner`, checkpointing after each, then
    /// [settles](Self::settle) the record. With none of `cmds` recorded, it touches nothing, not even the file.
    fn release<R>(&mut self, guard: &str, cmds: Vec<RouteCommand>, runner: R)
    where
        R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
    {
        let cmds: Vec<RouteCommand> = cmds
            .into_iter()
            .filter(|c| self.state.installed.contains(&c.id))
            .collect();
        if cmds.is_empty() {
            return;
        }
        let mut still_installed = self.state.installed.clone();
        run_teardown_commands(&cmds, BestEffortPhase::Teardown, &mut still_installed, runner, |ids| {
            self.state.installed = ids.to_vec();
            if let Err(e) = state::write(&self.file, &self.state, self.owner) {
                warn!(error = &e as &dyn std::error::Error, "failed to checkpoint route-state during teardown — recorded routes may be stale if this process now crashes");
            }
        });
        let own_remaining: Vec<RouteId> = cmds
            .iter()
            .map(|c| c.id)
            .filter(|id| self.state.installed.contains(id))
            .collect();
        self.settle(guard, &own_remaining);
    }

    /// Removes the file if the record names nothing; otherwise logs what keeps it, when that is `own_remaining` (the
    /// routes of `guard` still recorded) or only `stale`. Routes of another guard are left for it to log.
    fn settle(&self, guard: &str, own_remaining: &[RouteId]) {
        if self.state.installed.is_empty() && self.state.stale.is_empty() {
            match state::remove(&self.file) {
                Ok(state::Cleared::Gone) => {}
                Ok(state::Cleared::Kept) => {
                    error!(
                        path = %self.file.path().display(),
                        "routes torn down, but the route record cannot be read; left in place"
                    );
                }
                Err(e) => {
                    warn!(
                        error = &e as &dyn std::error::Error,
                        guard, "state-file clear failed in route teardown"
                    )
                }
            }
        } else if !own_remaining.is_empty() || self.state.installed.is_empty() {
            warn!(
                guard,
                remaining = ?own_remaining,
                stale = ?self.state.stale,
                "keeping route-state for the next start's recovery — some teardown commands did not confirm their route is gone"
            );
        }
    }
}

/// Locks `record`. A guard that panicked mid-release left it checkpointed after its last command, so the state is
/// still the one on disk.
fn lock_record(record: &Mutex<SessionRecord>) -> std::sync::MutexGuard<'_, SessionRecord> {
    record.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The split-route guard of [`SystemRouting::install`]. Dropping it deletes the splits, not the server bypass
/// (see [`SystemServerBypass`]).
pub struct SystemSplitRoutes {
    record: Arc<Mutex<SessionRecord>>,
    /// The routes `install` got into the table: [`RoutesInstalled::routed_families`] reads it.
    installed: Vec<RouteId>,
}

/// The server-bypass guard of [`SystemRouting::install`]. Dropping it deletes the bypass.
pub struct SystemServerBypass {
    record: Arc<Mutex<SessionRecord>>,
}

impl RoutesInstalled for SystemSplitRoutes {
    /// [`RoutedFamilies::of`] the routes `install` confirmed.
    fn routed_families(&self) -> RoutedFamilies {
        RoutedFamilies::of(&self.installed)
    }
}

impl SystemSplitRoutes {
    /// Deletes the split routes the record names through `runner` and settles the record.
    fn teardown_with<R>(&mut self, runner: R)
    where
        R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
    {
        let mut record = lock_record(&self.record);
        let cmds = split_teardown_commands(&record.state.tun_name, record.state.luids, &record.state.installed);
        record.release("splits", cmds, runner);
    }
}

impl SystemServerBypass {
    /// Deletes the server bypass through `runner` and settles the record.
    fn teardown_with<R>(&mut self, runner: R)
    where
        R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
    {
        let mut record = lock_record(&self.record);
        let s = &record.state;
        let cmds = platform_bypass_teardown_command(
            s.server_ip,
            &s.interface_name,
            s.original_gateway,
            s.route_form,
            s.luids,
        )
        .into_iter()
        .collect();
        record.release("bypass", cmds, runner);
    }
}

impl Drop for SystemSplitRoutes {
    fn drop(&mut self) {
        // Unconditional entry log so a reader can confirm this Drop ran on Stop.
        let tun = lock_record(&self.record).state.tun_name.clone();
        info!(%tun, installed = ?self.installed, "SystemSplitRoutes::drop entered — deleting the split routes");
        self.teardown_with(exec_teardown);
        info!("SystemSplitRoutes::drop completed");
    }
}

impl Drop for SystemServerBypass {
    fn drop(&mut self) {
        info!("SystemServerBypass::drop entered — deleting the server bypass");
        self.teardown_with(exec_teardown);
        info!("SystemServerBypass::drop completed");
    }
}

/// The deletes of the split routes `installed` names, in its order, each by its own prefix.
fn split_teardown_commands(tun_name: &str, luids: Option<RouteLuids>, installed: &[RouteId]) -> Vec<RouteCommand> {
    installed
        .iter()
        .filter_map(|id| match *id {
            RouteId::Split(prefix) => Some(split_teardown_command(tun_name, luids, prefix)),
            RouteId::ServerBypass => None,
        })
        .collect()
}

// Platform-specific command builders ==================================================================================
//
// Each platform contributes five builders: the LUIDs a record keeps, one split route's add and delete, and the
// optional server bypass's add and delete. A split's delete is built from the id the record names, so a prefix no
// install plans any more is still deleted by its own prefix.

/// The LUIDs of the interfaces that an install through `tun` to `route` adds its routes on.
#[cfg(target_os = "windows")]
fn route_luids(tun: &TunIdentity, route: &GatewayInfo) -> Option<RouteLuids> {
    Some(RouteLuids {
        tun: tun.luid(),
        uplink: route.interface_luid,
    })
}

/// macOS has no LUIDs.
#[cfg(target_os = "macos")]
fn route_luids(_tun: &TunIdentity, _route: &GatewayInfo) -> Option<RouteLuids> {
    None
}

/// The split of `prefix` on the TUN whose LUID is `tun`, through the gateway that marks it as Hole's.
#[cfg(target_os = "windows")]
fn split_key(tun: u64, prefix: SplitPrefix) -> RouteKey {
    RouteKey {
        luid: tun,
        destination: prefix.net(),
        next_hop: Some(match prefix.net() {
            ipnet::IpNet::V4(_) => TUN_GATEWAY.into(),
            ipnet::IpNet::V6(_) => TUN_GATEWAY6.into(),
        }),
    }
}

/// The bypass for `server_ip` on the interface whose LUID is `uplink`.
#[cfg(target_os = "windows")]
fn bypass_key(uplink: u64, server_ip: IpAddr, next_hop: NextHop) -> RouteKey {
    RouteKey {
        luid: uplink,
        destination: server_ip.into(),
        next_hop: match next_hop {
            NextHop::Via(gateway) => Some(gateway),
            NextHop::OnLink => None,
        },
    }
}

#[cfg(target_os = "windows")]
fn split_setup_command(tun: &TunIdentity, prefix: SplitPrefix, fatal: bool) -> SetupCommand {
    SetupCommand {
        id: RouteId::Split(prefix),
        op: RouteOp::Call(split_key(tun.luid(), prefix)),
        fatal,
    }
}

/// By the TUN's LUID, or with `netsh` by its name for a record that holds none. `netsh` told no store deletes from
/// both: the releases that recorded no LUID added their splits to the persistent one too.
#[cfg(target_os = "windows")]
fn split_teardown_command(tun_name: &str, luids: Option<RouteLuids>, prefix: SplitPrefix) -> RouteCommand {
    let id = RouteId::Split(prefix);
    if let Some(luids) = luids {
        return RouteCommand {
            id,
            op: RouteOp::Call(split_key(luids.tun, prefix)),
        };
    }
    let family = match prefix.net() {
        ipnet::IpNet::V4(_) => "ip",
        ipnet::IpNet::V6(_) => "ipv6",
    };
    let args = ["interface", family, "delete", "route", &prefix.to_string(), tun_name]
        .map(String::from)
        .to_vec();
    RouteCommand::program(id, SystemTool::Netsh, args)
}

/// The bypass for `server_ip` by `gateway`: through its gateway, or by its interface.
#[cfg(target_os = "windows")]
fn platform_bypass_setup_command(server_ip: IpAddr, gateway: &GatewayInfo) -> SetupCommand {
    let key = bypass_key(gateway.interface_luid, server_ip, gateway.next_hop);
    SetupCommand::fatal(RouteId::ServerBypass, RouteOp::Call(key))
}

/// By the uplink's LUID, the mirror of the add. For a record without LUIDs, by its names:
/// [`state::RouteForm::OnLink`] names the interface alone, and [`state::RouteForm::Via`] adds `original_gateway`,
/// when known, which scopes which entry is deleted — `route.exe`'s own help confirms DELETE accepts (and does not
/// require) a gateway argument. `None` (an IPv4 record migrated from schema 1 or 2, which never persisted a gateway)
/// falls back to the unscoped delete.
///
/// An IPv4-mapped address is not converted, here or on macOS: only a release
/// before schema 5 recorded one, and its bypass went into the IPv6 table.
#[cfg(target_os = "windows")]
fn platform_bypass_teardown_command(
    server_ip: IpAddr,
    interface_name: &str,
    original_gateway: Option<IpAddr>,
    route_form: state::RouteForm,
    luids: Option<RouteLuids>,
) -> Option<RouteCommand> {
    // No bypass was installed for a loopback server, so none to delete.
    if server_ip.to_canonical().is_loopback() {
        return None;
    }
    let next_hop = match route_form {
        state::RouteForm::Via => original_gateway.map(NextHop::Via),
        state::RouteForm::OnLink => Some(NextHop::OnLink),
    };
    if let (Some(luids), Some(next_hop)) = (luids, next_hop) {
        return Some(RouteCommand {
            id: RouteId::ServerBypass,
            op: RouteOp::Call(bypass_key(luids.uplink, server_ip, next_hop)),
        });
    }
    let (tool, args) = match server_ip {
        IpAddr::V4(_) if route_form == state::RouteForm::OnLink => (
            SystemTool::Netsh,
            vec![
                "interface".into(),
                "ip".into(),
                "delete".into(),
                "route".into(),
                format!("{server_ip}/32"),
                interface_name.into(),
            ],
        ),
        IpAddr::V4(_) => {
            let mut args = vec![
                "delete".into(),
                format!("{server_ip}"),
                "mask".into(),
                "255.255.255.255".into(),
            ];
            if let Some(gw) = original_gateway {
                args.push(format!("{gw}"));
            }
            (SystemTool::Route, args)
        }
        IpAddr::V6(_) => {
            let mut args = vec![
                "interface".into(),
                "ipv6".into(),
                "delete".into(),
                "route".into(),
                format!("{server_ip}/128"),
                interface_name.into(),
            ];
            match (route_form, original_gateway) {
                (state::RouteForm::Via, Some(via)) => args.push(format!("{via}")),
                (state::RouteForm::Via, None) => {}
                (state::RouteForm::OnLink, _) => {}
            }
            (SystemTool::Netsh, args)
        }
    };
    Some(RouteCommand::program(RouteId::ServerBypass, tool, args))
}

/// The form of an IPv6 server's bypass in a record older than schema 5, whatever form it names: those releases always
/// added it by the interface alone.
#[cfg(target_os = "windows")]
const IPV6_FORM_BEFORE_SCHEMA_5: state::RouteForm = state::RouteForm::OnLink;

/// The form of an IPv6 server's bypass in a record older than schema 5: a host route, which only
/// [`state::RouteForm::Via`]'s delete finds, although those releases added it by the interface.
#[cfg(target_os = "macos")]
const IPV6_FORM_BEFORE_SCHEMA_5: state::RouteForm = state::RouteForm::Via;

#[cfg(target_os = "macos")]
fn route_program(args: Vec<String>) -> RouteOp {
    RouteOp::Program {
        tool: SystemTool::Route,
        args,
    }
}

/// `route(8)`'s family operand for a split: `-net` or `-inet6`.
#[cfg(target_os = "macos")]
fn route_split_family(prefix: SplitPrefix) -> &'static str {
    match prefix.net() {
        ipnet::IpNet::V4(_) => "-net",
        ipnet::IpNet::V6(_) => "-inet6",
    }
}

#[cfg(target_os = "macos")]
fn split_setup_command(tun: &TunIdentity, prefix: SplitPrefix, fatal: bool) -> SetupCommand {
    SetupCommand {
        id: RouteId::Split(prefix),
        op: route_program(vec![
            "-n".into(),
            "add".into(),
            route_split_family(prefix).into(),
            prefix.to_string(),
            "-interface".into(),
            tun.alias().into(),
        ]),
        fatal,
    }
}

/// The macOS deletes name no interface, unlike their `add` counterparts:
/// `-interface`/`-ifscope` are settled-and-rejected qualifiers (see
/// [`RouteId`]'s doc for why). Selectivity comes from [`RouteId`] provenance instead.
#[cfg(target_os = "macos")]
fn split_teardown_command(_tun_name: &str, _luids: Option<RouteLuids>, prefix: SplitPrefix) -> RouteCommand {
    RouteCommand::program(
        RouteId::Split(prefix),
        SystemTool::Route,
        vec![
            "-n".into(),
            "delete".into(),
            route_split_family(prefix).into(),
            prefix.to_string(),
        ],
    )
}

/// The operands that name `server_ip` as a one-address network, which `route(8)` keeps apart from a host route. It
/// reads `<IPv6 address>/128` as a host, so there the mask is spelled out.
#[cfg(target_os = "macos")]
fn one_address_network(server_ip: IpAddr) -> Vec<String> {
    match server_ip {
        IpAddr::V4(_) => vec!["-net".into(), format!("{server_ip}/32")],
        IpAddr::V6(_) => vec![
            "-inet6".into(),
            "-net".into(),
            format!("{server_ip}"),
            "-netmask".into(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into(),
        ],
    }
}

/// The bypass for `server_ip` by `gateway`: through its gateway, or by its interface.
#[cfg(target_os = "macos")]
fn platform_bypass_setup_command(server_ip: IpAddr, gateway: &GatewayInfo) -> SetupCommand {
    let via = match gateway.next_hop {
        // A link-local gateway is one per interface, so `route` must be told which.
        NextHop::Via(IpAddr::V6(via)) if via.is_unicast_link_local() => format!("{via}%{}", gateway.interface_name),
        NextHop::Via(via) => via.to_string(),
        // A cloning network, as macOS's own direct routes are: its host entries resolve the server's hardware address.
        // A host route by interface would hold this machine's own.
        NextHop::OnLink => {
            let mut args = vec!["-n".into(), "add".into()];
            args.extend(one_address_network(server_ip));
            args.extend(["-cloning".into(), "-interface".into(), gateway.interface_name.clone()]);
            return SetupCommand::fatal(RouteId::ServerBypass, route_program(args));
        }
    };
    let args = match server_ip {
        IpAddr::V4(_) => vec!["-n".into(), "add".into(), "-host".into(), format!("{server_ip}"), via],
        IpAddr::V6(_) => vec![
            "-n".into(),
            "add".into(),
            "-inet6".into(),
            "-host".into(),
            format!("{server_ip}"),
            via,
        ],
    };
    SetupCommand::fatal(RouteId::ServerBypass, route_program(args))
}

/// Names no interface, for the reasons in [`split_teardown_command`].
/// The uplink outlives the tunnel, but it can still be renamed away — a
/// Wi-Fi-to-Ethernet switch between connect and stop — and `route(8)` would
/// abort on the stale name rather than delete the bypass. `original_gateway`
/// is likewise unused: macOS `route delete` never reads the gateway, so it cannot scope anything here
/// — unlike the Windows counterpart. Both are parameters only so this shares one,
/// platform-independent signature with the Windows arm above.
#[cfg(target_os = "macos")]
fn platform_bypass_teardown_command(
    server_ip: IpAddr,
    _interface_name: &str,
    _original_gateway: Option<IpAddr>,
    route_form: state::RouteForm,
    _luids: Option<RouteLuids>,
) -> Option<RouteCommand> {
    // No bypass was installed for a loopback server, so none to delete.
    if server_ip.to_canonical().is_loopback() {
        return None;
    }
    let mut args = vec!["-n".into(), "delete".into()];
    args.extend(match (route_form, server_ip) {
        (state::RouteForm::OnLink, _) => one_address_network(server_ip),
        (state::RouteForm::Via, IpAddr::V4(_)) => vec!["-host".into(), format!("{server_ip}")],
        (state::RouteForm::Via, IpAddr::V6(_)) => vec!["-inet6".into(), "-host".into(), format!("{server_ip}")],
    });
    Some(RouteCommand::program(RouteId::ServerBypass, SystemTool::Route, args))
}

#[cfg(test)]
#[path = "routing_tests.rs"]
mod routing_tests;

#[cfg(test)]
#[path = "routing_unreadable_tests.rs"]
mod routing_unreadable_tests;

#[cfg(test)]
#[path = "routing/bound_egress_privileged_tests.rs"]
mod bound_egress_privileged_tests;
