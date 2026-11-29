//! Route table management — platform-specific split routing.

pub mod failclosed;
#[cfg(target_os = "windows")]
mod route_table;
pub mod state;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", test))]
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use smoltcp::wire::{IpAddress, IpCidr};
use tracing::{debug, error, info, warn};
#[cfg(any(target_os = "macos", test))]
use util::system_tool::SystemTool;
use util::versioned_file::StoreError;

use crate::error::{CheckpointFailure, CommandFailure, RouteCommandError, RoutingError, SetupFailure};
use crate::gateway::{self, get_default_gateway_info, GatewayError, GatewayInfo, Ipv6Uplink, NextHop};

/// Total number of route and cover operations this process has issued to the OS (a `route(8)` or `pfctl` spawn on
/// macOS, an IP Helper route call on Windows), incremented once per operation. Exposed so tests can assert that a
/// path issues none.
pub static ROUTE_OPERATION_COUNT: AtomicU32 = AtomicU32::new(0);

// Route identity ======================================================================================================

/// One of the routes an install creates. Recorded in [`state::RouteState`] so
/// teardown and crash recovery delete only the routes this run actually
/// installed. On macOS provenance is the only selectivity handle, for the
/// split routes and the bypass alike: no delete-side qualifier can express
/// "only if it is ours" there (see
/// docs/contributing/architecture/route-ownership.md). On Windows every delete
/// names the route as the table keys it: the interface by the LUID the record
/// keeps, the prefix, and the next hop, which scopes the gateway-form bypass
/// delete to its own entry. Provenance is also the only handle that outlives the
/// interface a crashed or stopped run's utun took with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteId {
    /// `0.0.0.0/1` via the TUN — first half of IPv4 space.
    SplitV4Low,
    /// `128.0.0.0/1` via the TUN — second half of IPv4 space.
    SplitV4High,
    /// `::/1` via the TUN — first half of IPv6 space.
    SplitV6Low,
    /// `8000::/1` via the TUN — second half of IPv6 space.
    SplitV6High,
    /// Host route reaching the proxy server outside the tunnel.
    ServerBypass,
}

impl RouteId {
    /// Whether a failed add of this route stops the install, for an uplink whose IPv6 is `uplink`. An IPv6 split is
    /// fatal wherever IPv6 can leave through the uplink during the session, now or once a route appears: IPv6 that no
    /// split captures leaves outside the tunnel, so the start fails closed. Only a host with IPv6 disabled starts
    /// without the IPv6 splits.
    pub fn add_is_fatal(self, uplink: Ipv6Uplink) -> bool {
        match (self, uplink) {
            (RouteId::SplitV4Low, Ipv6Uplink::StackUnavailable) => true,
            (RouteId::SplitV4Low, Ipv6Uplink::NativeOff { .. }) => true,
            (RouteId::SplitV4Low, Ipv6Uplink::LoopbackOnly { .. }) => true,
            (RouteId::SplitV4Low, Ipv6Uplink::NoRouteNow) => true,
            (RouteId::SplitV4Low, Ipv6Uplink::Routed) => true,
            (RouteId::SplitV4High, Ipv6Uplink::StackUnavailable) => true,
            (RouteId::SplitV4High, Ipv6Uplink::NativeOff { .. }) => true,
            (RouteId::SplitV4High, Ipv6Uplink::LoopbackOnly { .. }) => true,
            (RouteId::SplitV4High, Ipv6Uplink::NoRouteNow) => true,
            (RouteId::SplitV4High, Ipv6Uplink::Routed) => true,
            (RouteId::SplitV6Low, Ipv6Uplink::StackUnavailable) => false,
            (RouteId::SplitV6Low, Ipv6Uplink::NativeOff { .. }) => true,
            (RouteId::SplitV6Low, Ipv6Uplink::LoopbackOnly { .. }) => true,
            (RouteId::SplitV6Low, Ipv6Uplink::NoRouteNow) => true,
            (RouteId::SplitV6Low, Ipv6Uplink::Routed) => true,
            (RouteId::SplitV6High, Ipv6Uplink::StackUnavailable) => false,
            (RouteId::SplitV6High, Ipv6Uplink::NativeOff { .. }) => true,
            (RouteId::SplitV6High, Ipv6Uplink::LoopbackOnly { .. }) => true,
            (RouteId::SplitV6High, Ipv6Uplink::NoRouteNow) => true,
            (RouteId::SplitV6High, Ipv6Uplink::Routed) => true,
            (RouteId::ServerBypass, Ipv6Uplink::StackUnavailable) => true,
            (RouteId::ServerBypass, Ipv6Uplink::NativeOff { .. }) => true,
            (RouteId::ServerBypass, Ipv6Uplink::LoopbackOnly { .. }) => true,
            (RouteId::ServerBypass, Ipv6Uplink::NoRouteNow) => true,
            (RouteId::ServerBypass, Ipv6Uplink::Routed) => true,
        }
    }

    /// The error of a failed fatal add of this route, for an uplink whose IPv6 is `uplink`. A refused IPv6 split on a
    /// host whose `DisabledComponents` explains it names the value; every other failure is the command's own.
    pub(crate) fn add_failure(self, uplink: Ipv6Uplink, error: RouteCommandError) -> RoutingError {
        let named = |error: RouteCommandError| match uplink {
            Ipv6Uplink::NativeOff {
                disabled_components, ..
            } => RoutingError::Ipv6NativeOff {
                disabled_components,
                source: error,
            },
            Ipv6Uplink::LoopbackOnly { disabled_components } => RoutingError::Ipv6LoopbackOnly {
                disabled_components,
                source: error,
            },
            Ipv6Uplink::StackUnavailable => RoutingError::RouteSetup(error.to_string()),
            Ipv6Uplink::NoRouteNow => RoutingError::RouteSetup(error.to_string()),
            Ipv6Uplink::Routed => RoutingError::RouteSetup(error.to_string()),
        };
        match self {
            RouteId::SplitV4Low => RoutingError::RouteSetup(error.to_string()),
            RouteId::SplitV4High => RoutingError::RouteSetup(error.to_string()),
            RouteId::SplitV6Low => named(error),
            RouteId::SplitV6High => named(error),
            RouteId::ServerBypass => RoutingError::RouteSetup(error.to_string()),
        }
    }
}

/// The four fixed split routes, in install order.
pub const SPLIT_ROUTES: [RouteId; 4] = [
    RouteId::SplitV4Low,
    RouteId::SplitV4High,
    RouteId::SplitV6Low,
    RouteId::SplitV6High,
];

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

/// The routes an install for `server_ip` attempts, in command order: the
/// server bypass, then the splits. The bypass is omitted for a loopback
/// server — see [`build_setup_commands`].
pub fn planned_routes(server_ip: IpAddr) -> Vec<RouteId> {
    let mut ids = Vec::new();
    if !server_ip.to_canonical().is_loopback() {
        ids.push(RouteId::ServerBypass);
    }
    ids.extend(SPLIT_ROUTES);
    ids
}

/// The [`state::RouteForm`] this install's own IPv4 bypass takes, from the
/// [`NextHop`] [`gateway::upstream_route`]/[`get_default_gateway_info`]
/// resolved for it — the fact `install`'s own persisted record and
/// the bypass guard's teardown command builder both need to reconstruct the
/// matching delete.
fn route_form_of(gateway: &GatewayInfo) -> state::RouteForm {
    match gateway.next_hop {
        NextHop::Via(_) => state::RouteForm::Via,
        NextHop::OnLink => state::RouteForm::OnLink,
    }
}

// Command builders ====================================================================================================

/// One route-install command, tagged with the route it acts on (so a setup
/// command's outcome can be checkpointed against [`RouteId`]) and whether its
/// failure stops the runner ([`RouteId::add_is_fatal`]).
///
/// A non-fatal command is still issued. When it fails the runner logs it and
/// continues, and the install succeeds without that route: it is not routed, and
/// it stays recorded only when its fate is unknown (see [`setup_routes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupCommand {
    pub id: RouteId,
    /// The route to add, as the platform issues it.
    pub op: RouteOp,
    /// `false` means a failure is logged and the phase continues.
    pub fatal: bool,
}

/// How an add the OS accepted went: the route is in the table either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddRouteOutcome {
    /// This install put the route in: it is recorded, and its guard deletes it.
    Added,
    /// An identical route (the same interface, prefix and next hop) was already there. The install uses it, does
    /// not record it, and the stop leaves it.
    #[cfg(any(target_os = "windows", test))]
    Present,
}

impl AddRouteOutcome {
    /// Whether the record names the route, so that this run deletes it.
    fn recorded(self) -> bool {
        match self {
            AddRouteOutcome::Added => true,
            #[cfg(any(target_os = "windows", test))]
            AddRouteOutcome::Present => false,
        }
    }
}

impl SetupCommand {
    /// The add of route `id`, fatal as [`RouteId::add_is_fatal`] says for `uplink`.
    fn new(id: RouteId, op: RouteOp, uplink: Ipv6Uplink) -> Self {
        Self {
            id,
            op,
            fatal: id.add_is_fatal(uplink),
        }
    }
}

/// A route teardown/recovery command, tagged with the route it acts on so a
/// delete's confirmation can narrow a persisted [`RouteId`] set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCommand {
    pub id: RouteId,
    /// The route to delete, as the platform issues it.
    pub op: RouteOp,
}

/// The host route's destination for `ip`: `/32`, or `/128` for an IPv6 address.
#[cfg(target_os = "windows")]
fn host_prefix(ip: IpAddr) -> IpCidr {
    let prefix_len = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    IpCidr::new(IpAddress::from(ip), prefix_len)
}

/// The four split routes' destinations, in [`SPLIT_ROUTES`] order.
const SPLIT_DESTINATIONS: [(RouteId, IpCidr); 4] = [
    (
        RouteId::SplitV4Low,
        IpCidr::new(IpAddress::Ipv4(std::net::Ipv4Addr::new(0, 0, 0, 0)), 1),
    ),
    (
        RouteId::SplitV4High,
        IpCidr::new(IpAddress::Ipv4(std::net::Ipv4Addr::new(128, 0, 0, 0)), 1),
    ),
    (
        RouteId::SplitV6Low,
        IpCidr::new(IpAddress::Ipv6(std::net::Ipv6Addr::UNSPECIFIED), 1),
    ),
    (
        RouteId::SplitV6High,
        IpCidr::new(IpAddress::Ipv6(std::net::Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
    ),
];

/// Build the commands that set up split routing.
///
/// Creates four or five routes, in this order:
/// 1. Server bypass — `<server_ip>` via `gateway.next_hop`'s gateway
///    ([`NextHop::Via`]), or on the interface alone ([`NextHop::OnLink`], Windows
///    only; and a macOS IPv6 server). Windows names the interface by
///    `gateway.interface_luid`, macOS by `gateway.interface_name`
/// 2. `0.0.0.0/1` via TUN — captures first half of IPv4 space
/// 3. `128.0.0.0/1` via TUN — captures second half of IPv4 space
/// 4. `::/1` via TUN — captures first half of IPv6 space
/// 5. `8000::/1` via TUN — captures second half of IPv6 space
///
/// The bypass is first because the proxy already runs: a split added before
/// it would capture the proxy's own connections to the server. Being fatal,
/// a bypass that fails stops the install before any split is added.
///
/// Routes 4 and 5 are non-fatal only on a host with IPv6 disabled (`gateway.ipv6`) — see
/// [`RouteId::add_is_fatal`].
///
/// The server bypass (#1) is omitted when `server_ip` is loopback (checked in
/// canonical form, so an IPv4-mapped `::ffff:127.0.0.1` counts too): a loopback
/// destination is reached via the kernel's on-link `127.0.0.0/8` route, which is
/// more specific than the `/1` splits, so it needs no bypass — and a `/32` (or
/// `/128`) gateway bypass for loopback would hijack all loopback traffic to a
/// gateway that cannot reach it.
///
/// On macOS an IPv6 server's bypass names only the interface: `default-net`
/// resolves the default route, whose gateway is IPv4. Windows resolves the route
/// to the server itself, so its IPv6 bypass goes through that route's gateway.
pub fn build_setup_commands(
    tun: &crate::device::TunIdentity,
    server_ip: IpAddr,
    gateway: &GatewayInfo,
) -> Vec<SetupCommand> {
    let cmds = platform_setup_commands(tun, server_ip, gateway);
    debug_assert_eq!(
        cmds.iter().map(|c| c.id).collect::<Vec<_>>(),
        planned_routes(server_ip),
        "setup commands must match planned_routes — the state file records the latter before the former runs"
    );
    cmds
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
/// call may be asked to delete routes that were never installed, and a delete
/// of an absent route fails (`route delete` prints "not in table", IP Helper
/// answers `ERROR_NOT_FOUND`).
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
// route(8) exits 0 unconditionally even on a routing-socket failure; the only reliable signal is the stderr text
// `rtmsg()` prints. Windows runs no process: IP Helper returns a typed status (`route_table`).

/// True if macOS `route(8)`'s own text confirms the mutation went through —
/// used by [`exec_one`] to decide whether a route actually went into the
/// table, and by `test_utils::route::OwnedRoute` (same route(8) exit-0
/// problem applies to the test harness's own probe routes). Compiled outside
/// macOS too — under `cfg(test)` so the parsing logic is unit-testable on
/// every host, and under `feature = "test-utils"` for `OwnedRoute`'s
/// cross-platform `cfg!()` branch — not only where it is actually wired up.
#[cfg(any(target_os = "macos", test, feature = "test-utils"))]
pub(crate) fn macos_route_command_succeeded(output: &std::process::Output) -> bool {
    output.status.success() && !String::from_utf8_lossy(&output.stderr).contains("writing to routing socket")
}

/// True if macOS `route(8)`'s own text confirms the route is now gone — used
/// by [`exec_teardown`] to decide whether a delete may be dropped from the
/// persisted record, and by `test_utils::route::OwnedRoute`'s `Drop`.
/// Distinct from [`macos_route_command_succeeded`]: a delete that failed
/// because there was nothing to delete (`ESRCH`, printed as `"not in
/// table"`) still means the route is gone and may be dropped: any OTHER
/// failure text means the route is still there and must stay recorded.
///
/// `status.success()` is checked but NOT used to short-circuit to `true`:
/// route(8) exits 0 for K_DELETE whenever `newroute()` returns at all
/// (`rtmsg()`'s failure text still prints), so treating a bare exit-0 as
/// proof of absence would defeat the whole point of this function.
#[cfg(any(target_os = "macos", test, feature = "test-utils"))]
pub(crate) fn macos_route_confirmed_absent(output: &std::process::Output) -> bool {
    if !output.status.success() {
        // getaddr() aborted before rtmsg() ever ran — the command never
        // reached the kernel, so the route's fate is unchanged.
        return false;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.contains("writing to routing socket") {
        return true; // no failure signal at all -> genuinely deleted
    }
    stderr.contains("writing to routing socket: not in table")
}

/// The one site that logs a route command.
///
/// Deliberately **not** hand-redacted: the command carries the server IP and the
/// redacting log sink covers it, along with every other producer this crate
/// does not author. Separate from the runners so tests can drive the real log
/// site without issuing a route command.
pub(crate) fn log_route_command(phase: &str, cmd: &str) {
    info!(phase, cmd, "running route command");
}

/// Spawn one `route(8)` add, log it, and report whether the route is now CONFIRMED in the table (see the
/// Success-oracle section above). The setup runner.
#[cfg(target_os = "macos")]
fn exec_one(op: &RouteOp, phase: FatalPhase) -> Result<AddRouteOutcome, CommandFailure> {
    let (built, cmd) = route_command(SystemTool::Route, &op.args);
    run_built(built, cmd, phase, macos_route_command_succeeded).map(|()| AddRouteOutcome::Added)
}

/// Spawn one `route(8)` delete, log it, and report whether its route is now CONFIRMED gone (see the Success-oracle
/// section above). The teardown and recovery runner. A macOS delete names no interface.
#[cfg(target_os = "macos")]
fn exec_teardown(cmd: &RouteCommand, phase: BestEffortPhase) -> Result<(), CommandFailure> {
    let (built, text) = route_command(SystemTool::Route, &cmd.op.args);
    run_built(built, text, phase, macos_route_confirmed_absent)
}

/// Add one route through IP Helper, log it, and report whether it is in the table, added or already there
/// (`route_table::addition`). The setup runner.
#[cfg(target_os = "windows")]
fn exec_one(op: &RouteOp, phase: FatalPhase) -> Result<AddRouteOutcome, CommandFailure> {
    let cmd = op.to_string();
    ROUTE_OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);
    log_route_command(phase.name(), &cmd);
    match route_table::addition(route_table::create(op)) {
        Ok(outcome) => {
            debug!(phase = phase.name(), cmd, ?outcome, "route command confirmed");
            Ok(outcome)
        }
        Err(status) => {
            // The full route lands here because the returned error's `Display` is deliberately PII-free.
            warn!(
                phase = phase.name(),
                cmd,
                status = status.0,
                "route command not confirmed — investigate (setup phase only)"
            );
            Err(refused(status))
        }
    }
}

/// Delete one route through IP Helper, log it, and report whether it is now CONFIRMED gone: deleted, or not there
/// to delete (`route_table::Deletion`). The teardown and recovery runner.
#[cfg(target_os = "windows")]
fn exec_teardown(cmd: &RouteCommand, phase: BestEffortPhase) -> Result<(), CommandFailure> {
    let text = cmd.op.to_string();
    ROUTE_OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);
    log_route_command(phase.name(), &text);
    let deletion = route_table::Deletion::of(route_table::delete(&cmd.op));
    debug!(phase = phase.name(), cmd = text, ?deletion, "route delete answered");
    deletion.confirmed().map_err(refused)
}

/// A route call IP Helper refused, as the failure the runners report.
#[cfg(target_os = "windows")]
fn refused(status: windows::Win32::Foundation::WIN32_ERROR) -> CommandFailure {
    CommandFailure::Refused(std::io::Error::from_raw_os_error(status.0 as i32))
}

/// The `Command` for `tool args…` (or why it cannot be built) and its argv text
/// for logs.
#[cfg(any(target_os = "macos", test))]
fn route_command(tool: SystemTool, args: &[String]) -> (std::io::Result<Command>, String) {
    let built = tool.command().map(|mut command| {
        command.args(args);
        command
    });
    (built, tool.display_with(args))
}

/// [`run_command`] for a command whose tool path may be unavailable; that is a
/// spawn failure, not a panic.
#[cfg(any(target_os = "macos", test))]
fn run_built<P: Phase>(
    built: std::io::Result<Command>,
    cmd: String,
    phase: P,
    confirmed: impl FnOnce(&std::process::Output) -> bool,
) -> Result<(), CommandFailure> {
    match built {
        Ok(command) => run_command(command, cmd, phase, confirmed),
        Err(e) => Err(spawn_failed(phase.name(), &cmd, e)),
    }
}

/// Log a route command that never ran and wrap the cause.
#[cfg(any(target_os = "macos", test))]
fn spawn_failed(phase_name: &str, cmd: &str, e: std::io::Error) -> CommandFailure {
    warn!(
        phase = phase_name,
        cmd,
        error = &e as &dyn std::error::Error,
        "route command failed to spawn"
    );
    CommandFailure::Spawn(e)
}

/// The spawn-and-judge half of the macOS [`exec_one`] and [`exec_teardown`], split out so tests can drive the
/// real exit-code handling with a harmless command (a shell that only sets an
/// exit code) instead of a `route` that would touch the host table.
/// `cmd` is the argv text for logs; `confirmed` is the phase's oracle over the
/// process result.
#[cfg(any(target_os = "macos", test))]
fn run_command<P: Phase>(
    mut command: Command,
    cmd: String,
    phase: P,
    confirmed: impl FnOnce(&std::process::Output) -> bool,
) -> Result<(), CommandFailure> {
    let phase_name = phase.name();
    ROUTE_OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);
    log_route_command(phase_name, &cmd);

    let output = match command.output() {
        Ok(output) => output,
        Err(e) => return Err(spawn_failed(phase_name, &cmd, e)),
    };
    let exit_code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);

    if confirmed(&output) {
        // Success log at debug level. Kept out of info to avoid drowning the
        // per-run log in route noise, but visible when an investigation turns
        // on hole_bridge=debug.
        debug!(phase = phase_name, cmd, exit_code,
               stdout = %stdout.trim(), stderr = %stderr.trim(),
               "route command confirmed");
        return Ok(());
    }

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
    Err(CommandFailure::Exit(exit_code))
}

// Execute (checkpointed) ==============================================================================================
//
// Both loops below persist `installed`/`still_installed` after EVERY command,
// not once per phase or once per install. Setup writes the record BEFORE each
// command, so it names at most one route more than the in-memory accumulators
// hold (the command in flight); a confirmed outcome narrows it to match.
// A crash therefore leaks at most the single command in flight.

/// Execute route setup commands one at a time via `runner` (production:
/// [`exec_one`]; tests inject a scripted closure so a specific
/// command can fail without touching the host, per [`Routing`]'s test-isolation
/// contract). `installed` accumulates the [`RouteId`]s confirmed in the table and
/// `uncertain` those whose fate is unknown; `checkpoint` is called with both
/// before AND after every command. Stops at the first FATAL command whose runner
/// call does not confirm; a non-fatal one is popped from `installed` and skipped
/// (see [`SetupCommand`]).
///
/// A route the runner finds already in the table ([`AddRouteOutcome::Present`]) is popped from `installed` and the
/// record narrowed: it is not this run's to delete. The ids of such routes are returned: they carry traffic.
/// Until a narrowing write lands, the record may name a route the install knows is not its own.
///
/// A pre-command checkpoint failure aborts immediately, because a mutation that
/// could not be recorded first must not run. It propagates as
/// [`SetupFailure::Checkpoint`], not as a failure of the command, and the id is
/// popped back out of `installed`: the command is treated like one that never
/// ran. A post-command checkpoint failure does not abort; the record it failed
/// to write is only a narrowing, so the last successful checkpoint (naming at
/// most one extra route) stands, and the caller is expected to log it.
///
/// On a runner `Err`, fatal or not, the in-flight command's id is popped back out
/// of `installed`, so the caller does not roll back a route that never confirmed.
/// After a failure the OS answered, the record is narrowed like any
/// confirmed-absent route. After [`CommandFailure::Spawn`] the command's fate is
/// unknown: the id moves to `uncertain`, and every later record write keeps
/// naming it.
pub(crate) fn setup_routes<R>(
    tun: &crate::device::TunIdentity,
    server_ip: IpAddr,
    gateway: &GatewayInfo,
    installed: &mut Vec<RouteId>,
    uncertain: &mut Vec<RouteId>,
    runner: R,
    checkpoint: impl FnMut(&[RouteId]) -> Result<(), CheckpointFailure>,
) -> Result<Vec<RouteId>, SetupFailure>
where
    R: Fn(&RouteOp, FatalPhase) -> Result<AddRouteOutcome, CommandFailure>,
{
    let commands = build_setup_commands(tun, server_ip, gateway);
    run_setup_commands(&commands, installed, uncertain, runner, checkpoint)
}

/// The command-list-driven half of [`setup_routes`], split out so tests can
/// script an arbitrary [`SetupCommand`] list with a scripted per-command outcome.
fn run_setup_commands<R>(
    commands: &[SetupCommand],
    installed: &mut Vec<RouteId>,
    uncertain: &mut Vec<RouteId>,
    runner: R,
    mut checkpoint: impl FnMut(&[RouteId]) -> Result<(), CheckpointFailure>,
) -> Result<Vec<RouteId>, SetupFailure>
where
    R: Fn(&RouteOp, FatalPhase) -> Result<AddRouteOutcome, CommandFailure>,
{
    let mut record = |installed: &[RouteId], uncertain: &[RouteId]| checkpoint(&union_ids(installed, uncertain));
    let total = commands.len();
    let mut present = Vec::new();
    for (index, cmd) in commands.iter().enumerate() {
        installed.push(cmd.id);
        if let Err(e) = record(installed, uncertain) {
            installed.pop();
            return Err(SetupFailure::Checkpoint(e));
        }
        let failure = match runner(&cmd.op, FatalPhase::Setup) {
            Ok(outcome) => {
                if !outcome.recorded() {
                    installed.pop();
                    present.push(cmd.id);
                    info!(id = ?cmd.id, cmd = %cmd.op, "route already in the table: used, not recorded, left at the stop");
                }
                if let Err(e) = record(installed, uncertain) {
                    warn!(error = &e as &dyn std::error::Error, id = ?cmd.id, "failed to checkpoint route-state after install command");
                }
                continue;
            }
            Err(failure) => failure,
        };
        installed.pop();
        // A failure the OS answered is a confident negative: narrow the record like any route that is not in. A
        // command that never ran leaves its fate unknown, so the record keeps naming it.
        if failure.answered() {
            if let Err(e) = record(installed, uncertain) {
                warn!(error = &e as &dyn std::error::Error, id = ?cmd.id, "failed to checkpoint route-state after a failed setup command");
            }
        } else {
            uncertain.push(cmd.id);
        }
        if !cmd.fatal {
            // The runner already logged what the OS answered.
            warn!(
                cmd = %cmd.op,
                "route command failed but is not fatal on this host — continuing"
            );
            continue;
        }
        return Err(SetupFailure::Command {
            id: cmd.id,
            error: RouteCommandError {
                program: ROUTE_PROGRAM.to_string(),
                index,
                total,
                failure,
            },
        });
    }
    Ok(present)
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
/// never called.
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

/// The deletes one recovery phase builds for a group.
type GroupCommands = fn(&state::StaleRecord) -> Vec<RouteCommand>;

/// Tear down every route-provenance group in `groups`, already reduced to
/// canonical form by [`state::coalesce`], running every group's split deletes
/// before any group's bypass delete. Each distinct [`RouteCommand`] runs at
/// most once, and its confirmation narrows every group whose own command for
/// that id is the same one: distinct groups can name the identical delete (the
/// splits depend on the TUN alone, and a bypass on macOS names only the
/// server), and issuing it twice would re-delete whatever claimed the freed
/// prefix in between. A group is narrowed only by a confirmation judged against
/// its own route.
/// `checkpoint` receives the full narrowed group list after every command.
/// Shared by [`recover_routes_with`] (primary record + `stale`) and
/// [`sweep_leftover_before_install`] (`stale` alone). Those two and
/// [`clear_stale_server_bypass`], which deletes one recorded bypass, are the
/// only places a recorded route is deleted outside its own session's guards.
fn recover_groups<R>(
    mut groups: Vec<state::StaleRecord>,
    runner: &R,
    mut checkpoint: impl FnMut(&[state::StaleRecord]),
) -> Vec<state::StaleRecord>
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    let phases: [(BestEffortPhase, GroupCommands); 2] = [
        (BestEffortPhase::RecoverSplit, |g| {
            platform_split_teardown_commands(g.tun_luid)
        }),
        (BestEffortPhase::RecoverBypass, |g| {
            platform_bypass_teardown_command(g.server_ip, g.interface_luid, g.original_gateway, g.route_form)
                .into_iter()
                .collect()
        }),
    ];
    for (phase, commands_of) in phases {
        let mut issued: Vec<RouteCommand> = Vec::new();
        for i in 0..groups.len() {
            let cmds: Vec<RouteCommand> = commands_of(&groups[i])
                .into_iter()
                .filter(|c| groups[i].installed.contains(&c.id) && !issued.contains(c))
                .collect();
            for cmd in cmds {
                issued.push(cmd.clone());
                if run_teardown_command(&cmd, phase, runner) {
                    for g in &mut groups {
                        if g.installed.contains(&cmd.id) && commands_of(g).contains(&cmd) {
                            g.installed.retain(|id| *id != cmd.id);
                        }
                    }
                }
                checkpoint(&groups);
            }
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
/// growing the list, and an unplannable-only group never reaches the runner.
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
            tun_luid: leftover.tun_luid,
            server_ip: leftover.server_ip,
            interface_name: leftover.interface_name,
            interface_luid: leftover.interface_luid,
            original_gateway: leftover.original_gateway,
            route_form: leftover.route_form,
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
/// that run is gone. Teardown is a [`BestEffortPhase`], so a `route delete`
/// that exits non-zero leaves the route in the table (see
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
fn clear_stale_server_bypass<R>(record_file: &state::RouteFile, owner: Option<(u32, u32)>, dest: IpAddr, runner: R)
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    let mut leftover = match state::read(record_file) {
        state::Found::Records(leftover) => leftover,
        state::Found::Nothing => return,
        state::Found::Unreadable { path, cause } => {
            error!(
                path = %path.display(),
                %cause,
                "route record cannot be read; its stale server-bypass route is not cleared"
            );
            return;
        }
    };
    let mut changed = false;

    if leftover.server_ip == dest {
        changed |= run_stale_bypass_delete(
            dest,
            leftover.interface_luid,
            leftover.original_gateway,
            leftover.route_form,
            &mut leftover.installed,
            &runner,
        );
    }
    for group in &mut leftover.stale {
        if group.server_ip == dest {
            changed |= run_stale_bypass_delete(
                dest,
                group.interface_luid,
                group.original_gateway,
                group.route_form,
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
}

/// Run `dest`'s `ServerBypass` teardown command, if `installed` names one,
/// narrowing `installed` on confirmed delete. Returns whether `installed`
/// changed.
fn run_stale_bypass_delete<R>(
    dest: IpAddr,
    interface_luid: u64,
    original_gateway: IpAddr,
    route_form: state::RouteForm,
    installed: &mut Vec<RouteId>,
    runner: &R,
) -> bool
where
    R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
{
    if !installed.contains(&RouteId::ServerBypass) {
        return false;
    }
    let Some(cmd) = platform_bypass_teardown_command(dest, interface_luid, original_gateway, route_form) else {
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
/// to what it was if the write fails, so it names what the file names.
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
/// [`ROUTE_OPERATION_COUNT`] (the count covers cover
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
    ROUTE_OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);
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
/// Called at startup **after** the IPC socket bind succeeds (so a second
/// instance can't damage the first's routing state).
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
    /// `hole-tun` no longer resolves (`failclosed::reclaim_stale_tun_permit`). A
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
/// - **macOS** produces `Live`, `Recorded`, `Absent`, `Unreachable`. A `pfctl` that runs and prints a labels listing always yields a usable answer, so `Indeterminate` has no source there.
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
    /// The OS could not be asked at all (Windows: the Base Filtering Engine
    /// could not be reached; macOS: `pfctl` missing or non-executable with no
    /// state file to fall back on).
    Unreachable,
}

impl CoverPresence {
    /// Whether a cover should be treated as present.
    ///
    /// `Absent` is the ONLY answer that means "nothing is blocking". The two
    /// uncertain variants (`Indeterminate`, `Unreachable`) mean the probe
    /// could not give a real answer, and an escape-offering site must resolve
    /// that toward "still blocked" — never toward "nothing to do". This
    /// method exists so that rule is written once instead of being re-derived
    /// as `!= Absent` at each site, where a plausible-looking `== Live`
    /// silently drops both uncertain variants.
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
/// 1. [`CoverPresence::Absent`] and [`CoverPresence::Unreachable`] always yield `Noop` with `record_intent_on = false`.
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

        (I::Off, P::Live) => (Sweep, false),
        (I::Off, P::Recorded) => (Sweep, false),
        (I::Off, P::Indeterminate) => (Sweep, false),
        (I::Off, P::Absent) => (Noop, false),
        (I::Off, P::Unreachable) => (Noop, false),

        (I::Unset, P::Live) => (Adopt, true),
        (I::Unset, P::Recorded) => (Adopt, false),
        // No intent AND no usable OS answer is no evidence in any direction.
        (I::Unset, P::Indeterminate) => (Noop, false),
        (I::Unset, P::Absent) => (Noop, false),
        (I::Unset, P::Unreachable) => (Noop, false),

        (I::Unreadable, P::Live) => (Adopt, false),
        (I::Unreadable, P::Recorded) => (Adopt, false),
        (I::Unreadable, P::Indeterminate) => (Adopt, false),
        (I::Unreadable, P::Absent) => (Noop, false),
        (I::Unreadable, P::Unreachable) => (Noop, false),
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
/// tests can assert behavior without issuing a route command or
/// touching the host firewall. Production passes [`exec_teardown`],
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
/// reclaim reachable on that path, and `should_reclaim_tun_permit`'s resolve
/// check makes acting on a guessed name safe. `None` where the caller has no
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
    // from under each other: a SOCKS5-only bridge unconditionally issuing
    // a delete of the splits on startup would tear down the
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
        let tun_luid = loaded.tun_luid;
        let server_ip = loaded.server_ip;
        let interface_name = loaded.interface_name.clone();
        let interface_luid = loaded.interface_luid;
        let original_gateway = loaded.original_gateway;
        let route_form = loaded.route_form;

        // Merge the primary record and every carried-forward `stale` group
        // into one canonical set before anything runs. `state::coalesce`
        // merges groups sharing an identity (so a stale group matching the
        // primary's own emits no duplicate command), sanitizes each against
        // `planned_routes(server_ip)` (an id with no possible teardown
        // command can never drain, so it would pin the state file open
        // forever), and drops an empty survivor.
        let primary_group = state::StaleRecord {
            tun_name: tun_name.clone(),
            tun_luid,
            server_ip,
            interface_name: interface_name.clone(),
            interface_luid,
            original_gateway,
            route_form,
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
                && g.tun_luid == tun_luid
                && g.server_ip == server_ip
                && g.interface_name == interface_name
                && g.interface_luid == interface_luid
                && g.original_gateway == original_gateway
                && g.route_form == route_form
        };

        let mut persisted = state::RouteState {
            tun_name: tun_name.clone(),
            tun_luid,
            server_ip,
            interface_name: interface_name.clone(),
            interface_luid,
            original_gateway,
            route_form,
            installed: Vec::new(),
            stale: Vec::new(),
        };

        // `recover_groups` runs every group's split deletes before any
        // group's bypass delete, deduping a split command that two distinct
        // groups would otherwise both emit (a split delete names the TUN alone:
        // its LUID on Windows, nothing on macOS) — see `recover_groups`'s own doc.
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
    // the persisted preference, never the action or the escape: this run's
    // adopted-cover claim carries the escape, and the bridge retries the write
    // the moment it honours that claim with a real cover install (see
    // `promote_adopted_claim`). Re-deriving it on a LATER start is not a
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
pub trait Routing: Send + Sync {
    /// RAII guard of the split routes [`install`](Self::install) added. Dropping
    /// it deletes them. [`RoutesInstalled`] exposes which address families the
    /// install actually routed — see that trait's own doc.
    type Splits: Send + RoutesInstalled;

    /// RAII guard of the server bypass [`install`](Self::install) added, handed
    /// back by a failed install too ([`InstallFailure`]); none for a loopback
    /// server, which gets no bypass. Dropping it deletes the bypass, whatever
    /// became of the splits. Both guards narrow one crash-recovery record, and
    /// the one whose release empties it removes the file.
    type Bypass: Send;

    /// Install the server bypass, then the split routes, for the given TUN
    /// device and upstream gateway: the bypass is in the table before any
    /// split can capture the proxy's own connections to the server, and a
    /// bypass that fails to go in fails the install before any split is
    /// added. On success, returns one guard per route kind it added
    /// ([`InstalledRoutes`]): a loopback server gets no bypass. On failure, the implementation deletes the
    /// splits it added and hands back the bypass guard, if the bypass went
    /// in, inside the [`InstallFailure`]: the caller's proxy still runs, so
    /// the bypass is released after it stops, as a stop releases it. A route
    /// the implementation could not confirm gone or could not delete stays
    /// in the state file, so the next start's recovery removes it.
    ///
    /// Takes the whole [`GatewayInfo`] that [`default_gateway`](Self::default_gateway)
    /// returned (not destructured fields): its gateway and interface build the
    /// server bypass route, and its interface LUID goes into the record. Whether a failed IPv6 split stops the
    /// install is decided from its `ipv6`: see [`RouteId::add_is_fatal`].
    ///
    /// Takes the whole [`TunIdentity`](crate::device::TunIdentity) (not a
    /// bare name) so the alias and LUID reaching the route table and its
    /// record, the lockdown cover, and DNS steering all provably come from the
    /// SAME opened device.
    fn install(
        &self,
        tun: &crate::device::TunIdentity,
        server_ip: IpAddr,
        gateway: &GatewayInfo,
    ) -> InstallResult<Self::Splits, Self::Bypass>;

    /// Returns the upstream route to `dest` that the *next* call to
    /// [`install`](Self::install), passed the same `server_ip`, will bypass the
    /// tunnel through. On the trait so mocks can stub a gateway without calling
    /// the real OS.
    ///
    /// Destination-scoped: it answers "what route reaches `dest` specifically",
    /// which can differ from the host's default route, and `install`'s bypass
    /// must point at the route this call named. For "is there a default route at
    /// all" with no destination (the diagnostics poll), use
    /// [`default_route`](Self::default_route).
    ///
    /// Not a pure query in [`SystemRouting`]: it first best-effort deletes a
    /// leftover `ServerBypass` route to `dest` from a prior run if the persisted
    /// state still names one (see `clear_stale_server_bypass`), which can spawn a
    /// real route delete and rewrite the route record before it
    /// returns. Mocks are pure.
    fn default_gateway(&self, dest: IpAddr) -> Result<GatewayInfo, RoutingError>;

    /// Returns the host's default route, independent of any specific
    /// destination. For the diagnostics poll, which runs with no session
    /// (and so no `server_ip`) and answers "can this host reach the
    /// Internet at all" — see [`default_gateway`](Self::default_gateway) for
    /// the server-scoped counterpart `install` actually bypasses through.
    fn default_route(&self) -> Result<GatewayInfo, RoutingError>;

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
    /// loopback + the `tun_name` interface + the onward server connection (and,
    /// on Windows, the `app_ids` binaries by App-ID), block all else. Returns
    /// the SAME [`Cover`](Self::Cover) RAII guard
    /// [`install_failclosed_cover`](Self::install_failclosed_cover) returns —
    /// the platform guard is kind-aware, so its Drop disengages whichever cover
    /// it holds. Distinct from `install_failclosed_cover`, which does NOT permit
    /// the TUN. The LUID is re-resolved on every call (never persisted) —
    /// `tun` supplies only the interface name the permit is scoped to; see
    /// [`install`](Self::install)'s doc for why this takes a whole
    /// [`TunIdentity`](crate::device::TunIdentity).
    /// Fail-FATAL: the bridge aborts the start on Err.
    fn install_lockdown(
        &self,
        lock: &failclosed::CoverLock,
        server_ip: IpAddr,
        tun: &crate::device::TunIdentity,
        app_ids: &[PathBuf],
    ) -> Result<Self::Cover, RoutingError>;

    /// Clear every fail-closed cover this provider can install, the transient
    /// block-until-connected cover and the standing lockdown cover, without
    /// asking whether either is present. See [`failclosed::release_all`] for the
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
    fn release_all_covers(&self, lock: &failclosed::CoverLock) -> Result<(), RoutingError>;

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
/// out the route guards (which delete through `route(8)` or IP Helper), and owns the
/// `state_dir` where `bridge-routes.json` lives for crash recovery.
pub struct SystemRouting {
    state_dir: PathBuf,
    record_file: Arc<state::RouteFile>,
    /// uid/gid to chown persisted state files to (an elevated user-scoped run
    /// hands the real user here); `None` leaves ownership as-is.
    owner: Option<(u32, u32)>,
}

impl SystemRouting {
    pub fn new(state_dir: PathBuf, owner: Option<(u32, u32)>) -> Self {
        Self {
            record_file: Arc::new(state::file(&state_dir)),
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
        let splits: Vec<RouteCommand> = platform_split_teardown_commands(persisted.tun_luid)
            .into_iter()
            .filter(|c| confirmed.contains(&c.id))
            .collect();
        let mut record = SessionRecord {
            file: Arc::clone(&self.record_file),
            owner: self.owner,
            state: persisted,
        };
        record.release("rollback", splits, runner);
        confirmed.contains(&RouteId::ServerBypass).then(|| SystemServerBypass {
            record: Arc::new(Mutex::new(record)),
        })
    }
}

/// A gateway lookup's failure as a [`RoutingError`], keeping the typed error so
/// its `source()` reaches the log.
fn routing_gateway(result: Result<GatewayInfo, GatewayError>) -> Result<GatewayInfo, RoutingError> {
    result.map_err(RoutingError::Gateway)
}

impl Routing for SystemRouting {
    type Splits = SystemSplitRoutes;
    type Bypass = SystemServerBypass;
    type Cover = failclosed::Cover;

    fn install(
        &self,
        tun: &crate::device::TunIdentity,
        server_ip: IpAddr,
        gateway: &GatewayInfo,
    ) -> InstallResult<Self::Splits, Self::Bypass> {
        #[allow(clippy::disallowed_methods)] // we ARE the Routing impl
        self.install_with(tun, server_ip, gateway, exec_one, exec_teardown)
    }

    fn default_gateway(&self, dest: IpAddr) -> Result<GatewayInfo, RoutingError> {
        clear_stale_server_bypass(&self.record_file, self.owner, dest, exec_teardown);
        routing_gateway(gateway::upstream_route(dest))
    }

    fn default_route(&self) -> Result<GatewayInfo, RoutingError> {
        routing_gateway(get_default_gateway_info())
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
        app_ids: &[PathBuf],
    ) -> Result<Self::Cover, RoutingError> {
        self.assert_own_lock(lock);
        let resolver = failclosed::SystemLuidResolver;
        failclosed::engage_lockdown(lock, server_ip, tun.alias(), &resolver, app_ids, self.owner)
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

    fn release_all_covers(&self, lock: &failclosed::CoverLock) -> Result<(), RoutingError> {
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
    /// A lock for another directory cannot make this provider's covers exclusive with anything that matters.
    fn assert_own_lock(&self, lock: &failclosed::CoverLock) {
        assert_eq!(
            lock.state_dir(),
            self.state_dir,
            "a cover is mutated under the lock of the provider's own state dir"
        );
    }

    /// Test seam for [`Routing::install`]: injectable per-command setup/
    /// teardown runners (the shapes [`exec_one`] and [`exec_teardown`] have) so unit tests can
    /// drive the failure/rollback path without issuing real route commands,
    /// while still exercising the REAL per-command checkpointing. Production
    /// passes [`exec_one`]/[`exec_teardown`].
    ///
    /// # What the failure path does
    ///
    /// A partially-installed route set is a real state: `setup_routes` is not
    /// transactional. The path is taken when a fatal setup command fails, a
    /// record write before one, or the write that corrects the record after the
    /// last. A failed non-fatal command does not take it: the install succeeds
    /// without that route. It does exactly four things, and nothing else:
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
    /// 4. returns `Err(InstallFailure)` with the bypass guard if the bypass went
    ///    in, and the error [`RouteId::add_failure`] names for a failed add,
    ///    `RoutingError::RouteSetup` for a failed write, or `StateUnreadable`
    ///    over an unreadable record. No split guard is constructed, so no caller
    ///    can report the tunnel up.
    fn install_with<Rs, Rt>(
        &self,
        tun: &crate::device::TunIdentity,
        server_ip: IpAddr,
        gateway: &GatewayInfo,
        setup_runner: Rs,
        teardown_runner: Rt,
    ) -> InstallResult<SystemSplitRoutes, SystemServerBypass>
    where
        Rs: Fn(&RouteOp, FatalPhase) -> Result<AddRouteOutcome, CommandFailure>,
        Rt: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure> + Copy,
    {
        let tun_name = tun.alias();
        // Checkpoint template: `setup_routes` calls `checkpoint(ids)` before
        // AND after every route command, so `persisted.installed` — and the
        // on-disk file it writes — names at most one route more than
        // `installed` and `uncertain` below hold (the command in flight); a
        // confirmed outcome narrows it to match. Built
        // BEFORE the sweep below (not after) so the sweep can layer
        // carried-forward debt into `persisted.stale` instead of this
        // install's own first checkpoint racing it for the same on-disk slot.
        let mut persisted = state::RouteState {
            tun_name: tun_name.to_owned(),
            tun_luid: tun.luid(),
            server_ip,
            interface_name: gateway.interface_name.clone(),
            interface_luid: gateway.interface_luid,
            original_gateway: gateway.gateway_ip,
            route_form: route_form_of(gateway),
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
        // Only a command that never ran leaves a route of unknown fate. The record can name more (a narrowing write
        // that failed), but those routes are known not to be this install's.
        let mut uncertain = Vec::new();
        #[allow(clippy::disallowed_methods)] // install_with IS SystemRouting::install's implementation
        let setup_result = setup_routes(
            tun,
            server_ip,
            gateway,
            &mut installed,
            &mut uncertain,
            setup_runner,
            |ids| checkpoint_installed(&mut persisted, &self.record_file, self.owner, ids),
        );
        let present = match setup_result {
            Ok(present) => present,
            Err(e) => {
                let bypass = self.rollback_and_record(&installed, persisted, uncertain, teardown_runner);
                return Err(InstallFailure {
                    error: e.into_routing_error(gateway.ipv6),
                    bypass,
                });
            }
        };

        // Every fatal route is in the table, added or already there (`present`, which carries traffic like one this
        // install added). A route of unknown fate stays recorded, so the stop deletes it, but routes nothing.
        let routed = union_ids(&installed, &present);
        // `persisted.installed` names what the file names: a failed narrowing write after the last command left it
        // naming a route that is not this install's. Write once more, so a crash from here on recovers only this
        // install's routes. If that write fails too, the install fails closed: a tunnel is never reported up over a
        // record naming another's route.
        // `persisted.stale` carries forward whatever the pre-install sweep still could not confirm gone, handed to the
        // guards' shared record so their drops keep preserving it too.
        let recorded = union_ids(&installed, &uncertain);
        let names_recorded =
            persisted.installed.len() == recorded.len() && recorded.iter().all(|id| persisted.installed.contains(id));
        if !names_recorded {
            if let Err(e) = checkpoint_installed(&mut persisted, &self.record_file, self.owner, &recorded) {
                warn!(
                    error = &e as &dyn std::error::Error,
                    "failed to correct the route record at the end of the install"
                );
                let bypass = self.rollback_and_record(&installed, persisted, uncertain, teardown_runner);
                return Err(InstallFailure {
                    error: SetupFailure::Checkpoint(e).into_routing_error(gateway.ipv6),
                    bypass,
                });
            }
        }
        persisted.installed = recorded;
        Ok(InstalledRoutes::over(
            Arc::clone(&self.record_file),
            self.owner,
            persisted,
            routed,
        ))
    }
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

/// Ground truth for which address families a [`Routing::Splits`] guard
/// actually routed into the TUN — implemented by every `Routing::Splits`
/// type so `Dns::apply`'s address-family filter can read it directly rather than
/// re-deriving it. See [`RoutedFamilies`]'s own doc for the anti-derivation
/// rule this exists to satisfy.
pub trait RoutesInstalled {
    fn routed_families(&self) -> RoutedFamilies;
}

/// What a successful [`Routing::install`] hands back: one guard per release step; `bypass` is `None` for a loopback
/// server, which gets no bypass. Release order: docs/contributing/architecture/route-ownership.md.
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
    /// when it names no bypass (a loopback server gets none, and a bypass already in the table is not this run's).
    /// `routed` names the routes in the table, added or already there: the splits among them count as routed.
    fn over(
        file: Arc<state::RouteFile>,
        owner: Option<(u32, u32)>,
        state: state::RouteState,
        routed: Vec<RouteId>,
    ) -> Self {
        let holds_bypass = state.installed.contains(&RouteId::ServerBypass);
        let splits = SystemSplitRoutes {
            tun_name: state.tun_name.clone(),
            tun_luid: state.tun_luid,
            routed,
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
    /// [settles](Self::settle) the record, also when it deleted nothing: the file can name a route the record does
    /// not (a narrowing write of the install that failed), and a record that names nothing removes it.
    fn release<R>(&mut self, guard: &str, cmds: Vec<RouteCommand>, runner: R)
    where
        R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
    {
        let cmds: Vec<RouteCommand> = cmds
            .into_iter()
            .filter(|c| self.state.installed.contains(&c.id))
            .collect();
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
    record.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The split-route guard of [`SystemRouting::install`]. Dropping it deletes the four splits, not the server bypass
/// (see [`SystemServerBypass`]).
pub struct SystemSplitRoutes {
    record: Arc<Mutex<SessionRecord>>,
    tun_name: String,
    tun_luid: u64,
    /// The routes in the table when `install` returned, added or already there: [`RoutesInstalled::routed_families`]
    /// reads it.
    routed: Vec<RouteId>,
}

/// The server-bypass guard of [`SystemRouting::install`]. Dropping it deletes the bypass.
pub struct SystemServerBypass {
    record: Arc<Mutex<SessionRecord>>,
}

impl RoutesInstalled for SystemSplitRoutes {
    /// `v4`/`v6` are each true iff BOTH halves of that family's split pair
    /// (`SplitV4Low`+`SplitV4High` / `SplitV6Low`+`SplitV6High`) are present
    /// in `routed` — a single confirmed half routes nothing (the other
    /// half of the address space still exits the tunnel), so it must not
    /// read as "family routed".
    fn routed_families(&self) -> RoutedFamilies {
        RoutedFamilies {
            v4: self.routed.contains(&RouteId::SplitV4Low) && self.routed.contains(&RouteId::SplitV4High),
            v6: self.routed.contains(&RouteId::SplitV6Low) && self.routed.contains(&RouteId::SplitV6High),
        }
    }
}

impl SystemSplitRoutes {
    /// Deletes the split routes through `runner` and settles the record.
    fn teardown_with<R>(&mut self, runner: R)
    where
        R: Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure>,
    {
        lock_record(&self.record).release("splits", platform_split_teardown_commands(self.tun_luid), runner);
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
        let cmds = platform_bypass_teardown_command(s.server_ip, s.interface_luid, s.original_gateway, s.route_form)
            .into_iter()
            .collect();
        record.release("bypass", cmds, runner);
    }
}

impl Drop for SystemSplitRoutes {
    fn drop(&mut self) {
        // Unconditional entry log so a reader can confirm this Drop ran on Stop.
        info!(tun = %self.tun_name, routed = ?self.routed, "SystemSplitRoutes::drop entered — deleting the split routes it recorded");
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

// Platform-specific command builders ==================================================================================
//
// Each platform contributes its route operation type and three builders: the setup commands, the four split-route
// deletes, and the optional server-bypass delete. Teardown is built from the same values as setup so the two can never
// drift apart on which route is which.

/// One route as IP Helper keys it, for an add or a delete: the interface by LUID, the destination prefix, and the
/// next hop, `None` for an on-link route. No index and no name: either can name another interface once the adapter
/// that had it is gone or renamed.
#[cfg(target_os = "windows")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteOp {
    pub luid: u64,
    pub destination: IpCidr,
    pub next_hop: Option<IpAddr>,
}

#[cfg(target_os = "windows")]
impl std::fmt::Display for RouteOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} on interface {:#x}", self.destination, self.luid)?;
        match self.next_hop {
            Some(hop) => write!(f, " via {hop}"),
            None => write!(f, " on-link"),
        }
    }
}

/// The arguments of one `route(8)` command, after the program.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteOp {
    pub args: Vec<String>,
}

#[cfg(target_os = "macos")]
impl std::fmt::Display for RouteOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&SystemTool::Route.display_with(&self.args))
    }
}

/// What a route command is called in a failure a person reads: the tool macOS runs, the API Windows calls.
#[cfg(target_os = "macos")]
pub(crate) const ROUTE_PROGRAM: &str = "route";
#[cfg(target_os = "windows")]
pub(crate) const ROUTE_PROGRAM: &str = "IP Helper";

/// The four split routes on the TUN whose LUID is `tun_luid`, on-link, in [`SPLIT_ROUTES`] order.
#[cfg(target_os = "windows")]
fn split_ops(tun_luid: u64) -> [(RouteId, RouteOp); 4] {
    SPLIT_DESTINATIONS.map(|(id, destination)| {
        (
            id,
            RouteOp {
                luid: tun_luid,
                destination,
                next_hop: None,
            },
        )
    })
}

/// The server bypass, for its add and its delete alike: on the uplink whose LUID is `interface_luid`, through
/// `gateway` for [`state::RouteForm::Via`], on-link for [`state::RouteForm::OnLink`]. `None` for a loopback server,
/// which gets no bypass. An IPv6 gateway is named without a scope: the LUID names its interface.
#[cfg(target_os = "windows")]
fn bypass_op(server_ip: IpAddr, interface_luid: u64, gateway: IpAddr, route_form: state::RouteForm) -> Option<RouteOp> {
    if server_ip.to_canonical().is_loopback() {
        return None;
    }
    let next_hop = match route_form {
        state::RouteForm::Via => Some(gateway),
        state::RouteForm::OnLink => None,
    };
    Some(RouteOp {
        luid: interface_luid,
        destination: host_prefix(server_ip),
        next_hop,
    })
}

/// Every Windows route goes into the active store only: IP Helper has no persistent store, where a route would
/// outlive a crash on the adapter the crash left as a phantom and come back with the next adapter of that name.
#[cfg(target_os = "windows")]
fn platform_setup_commands(
    tun: &crate::device::TunIdentity,
    server_ip: IpAddr,
    gateway: &GatewayInfo,
) -> Vec<SetupCommand> {
    let ipv6 = gateway.ipv6;
    let mut cmds: Vec<SetupCommand> = split_ops(tun.luid())
        .into_iter()
        .map(|(id, op)| SetupCommand::new(id, op, ipv6))
        .collect();
    // Ahead of the splits — see `build_setup_commands`. The same value its delete is built from.
    let bypass = bypass_op(
        server_ip,
        gateway.interface_luid,
        gateway.gateway_ip,
        route_form_of(gateway),
    );
    if let Some(op) = bypass {
        cmds.insert(0, SetupCommand::new(RouteId::ServerBypass, op, ipv6));
    }
    cmds
}

#[cfg(target_os = "windows")]
fn platform_split_teardown_commands(tun_luid: u64) -> Vec<RouteCommand> {
    split_ops(tun_luid)
        .into_iter()
        .map(|(id, op)| RouteCommand { id, op })
        .collect()
}

/// The delete of the server bypass `platform_setup_commands` adds, built by the same [`bypass_op`]: for
/// [`state::RouteForm::Via`] through `original_gateway`, which scopes the delete to the entry with that next hop.
#[cfg(target_os = "windows")]
fn platform_bypass_teardown_command(
    server_ip: IpAddr,
    interface_luid: u64,
    original_gateway: IpAddr,
    route_form: state::RouteForm,
) -> Option<RouteCommand> {
    bypass_op(server_ip, interface_luid, original_gateway, route_form).map(|op| RouteCommand {
        id: RouteId::ServerBypass,
        op,
    })
}

/// The `route(8)` arguments of one add or delete.
#[cfg(target_os = "macos")]
fn route_args(args: &[&str]) -> RouteOp {
    RouteOp {
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
    }
}

#[cfg(target_os = "macos")]
fn platform_setup_commands(
    tun: &crate::device::TunIdentity,
    server_ip: IpAddr,
    gateway: &GatewayInfo,
) -> Vec<SetupCommand> {
    // macOS has no interface-scoped IPv4 bypass form (unlike the Windows arm
    // above): `gateway.gateway_ip`, read below, is meaningless for
    // `NextHop::OnLink` (the unspecified address). `reject_macos_on_link`
    // (gateway.rs) is the ONLY thing that keeps an on-link `GatewayInfo` from
    // reaching this function — it runs once, in a different module, and
    // nothing local re-checks its own precondition. If that call is ever
    // skipped or reordered, this would silently build `route add -host
    // <server> 0.0.0.0` instead of failing loudly.
    debug_assert!(
        !matches!(gateway.next_hop, NextHop::OnLink),
        "on-link must never reach macOS's setup commands — reject_macos_on_link should have refused it upstream"
    );
    let tun_name = tun.alias();
    let ipv6 = gateway.ipv6;
    let mut cmds = vec![
        // IPv4 low half: 0.0.0.0/1 via TUN
        SetupCommand::new(
            RouteId::SplitV4Low,
            route_args(&["-n", "add", "-net", "0.0.0.0/1", "-interface", tun_name]),
            ipv6,
        ),
        // IPv4 high half: 128.0.0.0/1 via TUN
        SetupCommand::new(
            RouteId::SplitV4High,
            route_args(&["-n", "add", "-net", "128.0.0.0/1", "-interface", tun_name]),
            ipv6,
        ),
        // IPv6 low half: ::/1 via TUN
        SetupCommand::new(
            RouteId::SplitV6Low,
            route_args(&["-n", "add", "-inet6", "::/1", "-interface", tun_name]),
            ipv6,
        ),
        // IPv6 high half: 8000::/1 via TUN
        SetupCommand::new(
            RouteId::SplitV6High,
            route_args(&["-n", "add", "-inet6", "8000::/1", "-interface", tun_name]),
            ipv6,
        ),
    ];

    // Bypass: server IP via original gateway/interface, ahead of the splits —
    // see `build_setup_commands`. Skipped for loopback (on-link, a gateway
    // bypass would hijack it).
    if !server_ip.to_canonical().is_loopback() {
        let server = server_ip.to_string();
        let original_gateway = gateway.gateway_ip.to_string();
        let op = match server_ip {
            IpAddr::V4(_) => route_args(&["-n", "add", "-host", &server, &original_gateway]),
            IpAddr::V6(_) => route_args(&[
                "-n",
                "add",
                "-inet6",
                "-host",
                &server,
                "-interface",
                &gateway.interface_name,
            ]),
        };
        cmds.insert(0, SetupCommand::new(RouteId::ServerBypass, op, ipv6));
    }

    cmds
}

/// The macOS delete argvs name no interface, unlike their `add` counterparts:
/// `-interface`/`-ifscope` are settled-and-rejected qualifiers (see
/// [`RouteId`]'s doc for why). Selectivity comes from [`RouteId`] provenance instead. `_tun_luid` is zero on macOS;
/// the parameter keeps one signature with the Windows arm.
#[cfg(target_os = "macos")]
fn platform_split_teardown_commands(_tun_luid: u64) -> Vec<RouteCommand> {
    SPLIT_DESTINATIONS
        .iter()
        .map(|&(id, destination)| {
            let family = match destination {
                IpCidr::Ipv4(_) => "-net",
                IpCidr::Ipv6(_) => "-inet6",
            };
            RouteCommand {
                id,
                op: route_args(&["-n", "delete", family, &destination.to_string()]),
            }
        })
        .collect()
}

/// The argv names no interface, for the reasons in [`platform_split_teardown_commands`], so an uplink renamed away (a
/// Wi-Fi-to-Ethernet switch between connect and stop) does not stop it. `original_gateway` is likewise unused:
/// macOS `route delete` never reads the gateway, so it cannot scope anything here. `route_form` is always
/// [`state::RouteForm::Via`] here: macOS has no interface-scoped IPv4 bypass form, so `reject_macos_on_link` refuses
/// on-link before `install` is ever reached. The parameters keep one signature with the Windows arm above.
#[cfg(target_os = "macos")]
fn platform_bypass_teardown_command(
    server_ip: IpAddr,
    _interface_luid: u64,
    _original_gateway: IpAddr,
    _route_form: state::RouteForm,
) -> Option<RouteCommand> {
    // No bypass was installed for a loopback server, so none to delete.
    if server_ip.to_canonical().is_loopback() {
        return None;
    }
    let server = server_ip.to_string();
    let op = match server_ip {
        IpAddr::V4(_) => route_args(&["-n", "delete", "-host", &server]),
        IpAddr::V6(_) => route_args(&["-n", "delete", "-inet6", "-host", &server]),
    };
    Some(RouteCommand {
        id: RouteId::ServerBypass,
        op,
    })
}

#[cfg(test)]
#[path = "routing_tests.rs"]
mod routing_tests;

#[cfg(test)]
#[path = "routing_unreadable_tests.rs"]
mod routing_unreadable_tests;
