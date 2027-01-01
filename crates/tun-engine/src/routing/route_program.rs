//! macOS: adds and deletes of routes by `route(8)`, as [`RouteOp::Program`]s.

use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

use tracing::{debug, warn};
use util::system_tool::SystemTool;

use super::split::SplitPrefix;
use super::state::{RouteForm, RouteLuids};
use super::{
    log_route_command, BestEffortPhase, FatalPhase, Phase, RouteCommand, RouteId, RouteOp, SetupCommand,
    ROUTING_OPERATION_COUNT,
};
use crate::device::TunIdentity;
use crate::error::CommandFailure;
use crate::gateway::{GatewayInfo, NextHop};

// Command builders ====================================================================================================

/// macOS has no LUIDs.
pub(super) fn route_luids(_tun: &TunIdentity, _route: &GatewayInfo) -> Option<RouteLuids> {
    None
}

impl RouteCommand {
    /// A delete that runs a program.
    pub(super) fn program(id: RouteId, tool: SystemTool, args: Vec<String>) -> Self {
        Self {
            id,
            op: RouteOp::Program { tool, args },
        }
    }
}

fn route_program(args: Vec<String>) -> RouteOp {
    RouteOp::Program {
        tool: SystemTool::Route,
        args,
    }
}

/// `route(8)`'s family operand for a split: `-net` or `-inet6`.
fn route_split_family(prefix: SplitPrefix) -> &'static str {
    match prefix.net() {
        ipnet::IpNet::V4(_) => "-net",
        ipnet::IpNet::V6(_) => "-inet6",
    }
}

pub(super) fn split_setup_command(tun: &TunIdentity, prefix: SplitPrefix, fatal: bool) -> SetupCommand {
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
pub(super) fn split_teardown_command(_luids: Option<RouteLuids>, prefix: SplitPrefix) -> Option<RouteCommand> {
    Some(RouteCommand::program(
        RouteId::Split(prefix),
        SystemTool::Route,
        vec![
            "-n".into(),
            "delete".into(),
            route_split_family(prefix).into(),
            prefix.to_string(),
        ],
    ))
}

/// The operands that name `server_ip` as a one-address network, which `route(8)` keeps apart from a host route. It
/// reads `<IPv6 address>/128` as a host, so there the mask is spelled out.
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
pub(super) fn platform_bypass_setup_command(server_ip: IpAddr, gateway: &GatewayInfo) -> SetupCommand {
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
/// — unlike the Windows counterpart. It and the LUIDs are parameters only so this shares one,
/// platform-independent signature with the Windows module.
pub(super) fn platform_bypass_teardown_command(
    server_ip: IpAddr,
    _original_gateway: Option<IpAddr>,
    route_form: RouteForm,
    _luids: Option<RouteLuids>,
) -> Option<RouteCommand> {
    // No bypass was installed for a loopback server, so none to delete.
    if server_ip.to_canonical().is_loopback() {
        return None;
    }
    let mut args = vec!["-n".into(), "delete".into()];
    args.extend(match (route_form, server_ip) {
        (RouteForm::OnLink, _) => one_address_network(server_ip),
        (RouteForm::Via, IpAddr::V4(_)) => vec!["-host".into(), format!("{server_ip}")],
        (RouteForm::Via, IpAddr::V6(_)) => vec!["-inet6".into(), "-host".into(), format!("{server_ip}")],
    });
    Some(RouteCommand::program(RouteId::ServerBypass, SystemTool::Route, args))
}

// Success oracle ======================================================================================================
//
// route(8) exits 0 unconditionally even on a routing-socket failure; the
// only reliable signal is the stderr text `rtmsg()` prints.

/// What macOS `route(8)` prints on stderr ahead of the kernel's reason when the kernel refuses its request.
const ROUTE_REFUSED: &str = "writing to routing socket";

/// The kernel's reason, as `route` printed it, for refusing the request; `None` when `route` reports no refusal.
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
pub(crate) fn macos_route_confirmed_absent(output: &std::process::Output) -> Result<(), CommandFailure> {
    match macos_route_command_succeeded(output) {
        Err(CommandFailure::Refused { reason }) if reason.starts_with("not in table") => Ok(()),
        outcome => outcome,
    }
}

/// The exit code, or `-1` for a child a signal ended.
fn exit_code(output: &std::process::Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

// Execution ===========================================================================================================

/// Carry out one add and report whether its route is now CONFIRMED in the table (see the Success-oracle section
/// above). The setup runner.
pub(super) fn exec_setup(cmd: &SetupCommand, phase: FatalPhase) -> Result<(), CommandFailure> {
    exec_op(&cmd.op, phase)
}

/// Carry out one delete and report whether its route is now CONFIRMED gone (see the Success-oracle section above).
/// The teardown and recovery runner.
pub(super) fn exec_teardown(cmd: &RouteCommand, phase: BestEffortPhase) -> Result<(), CommandFailure> {
    exec_op(&cmd.op, phase)
}

fn exec_op<P: Phase>(op: &RouteOp, phase: P) -> Result<(), CommandFailure> {
    #[allow(irrefutable_let_patterns)] // macOS has no other operation
    let RouteOp::Program { tool, args } = op
    else {
        unreachable!("not built by this module: {op:?}")
    };
    exec_program(*tool, args, phase)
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
    ROUTING_OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);
    log_route_command(phase_name, &cmd);

    let child = match command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return Err(spawn_failed(phase_name, &cmd, e)),
    };
    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(e) => {
            warn!(
                phase = phase_name,
                cmd,
                error = &e as &dyn std::error::Error,
                "the answer of a route command was lost"
            );
            return Err(CommandFailure::Unanswered(e));
        }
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
