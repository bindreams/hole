//! Windows: adds and deletes of single rows of the route table, by `CreateIpForwardEntry2` and `DeleteIpForwardEntry2`.
//!
//! Each call answers with a status, and [`CreateOutcome`] and [`DeleteOutcome`] are the one reading of it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;

use ipnet::IpNet;
use tracing::{debug, info, warn};
use windows::Win32::Foundation::{
    ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::MIB_IPPROTO_NETMGMT;

use super::split::SplitPrefix;
use super::state::{RouteForm, RouteLuids};
use super::{
    log_route_command, BestEffortPhase, FatalPhase, Phase, RouteCommand, RouteId, RouteOp, SetupCommand,
    ROUTING_OPERATION_COUNT,
};
use crate::device::{TunIdentity, TUN_GATEWAY, TUN_GATEWAY6};
use crate::error::CommandFailure;
use crate::gateway::{to_sockaddr_inet, GatewayInfo, NextHop};

/// One route as the table keys it. The interface is named by its LUID, which outlives a rename of the adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteKey {
    pub luid: u64,
    pub destination: IpNet,
    /// `None`: on-link, with no gateway.
    pub next_hop: Option<IpAddr>,
}

impl std::fmt::Display for RouteKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} on interface {:#x}", self.destination, self.luid)?;
        match self.next_hop {
            Some(next_hop) => write!(f, " via {next_hop}"),
            None => write!(f, " on-link"),
        }
    }
}

// Command builders ====================================================================================================

/// The LUIDs of the interfaces that an install through `tun` to `route` adds its routes on.
pub(super) fn route_luids(tun: &TunIdentity, route: &GatewayInfo) -> Option<RouteLuids> {
    Some(RouteLuids {
        tun: tun.luid(),
        uplink: route.interface_luid,
    })
}

/// The split of `prefix` on the TUN whose LUID is `tun`, through the gateway that marks it as Hole's.
pub(super) fn split_key(tun: u64, prefix: SplitPrefix) -> RouteKey {
    RouteKey {
        luid: tun,
        destination: prefix.net(),
        next_hop: Some(match prefix.net() {
            IpNet::V4(_) => TUN_GATEWAY.into(),
            IpNet::V6(_) => TUN_GATEWAY6.into(),
        }),
    }
}

/// The bypass for `server_ip` on the interface whose LUID is `uplink`.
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

pub(super) fn split_setup_command(tun: &TunIdentity, prefix: SplitPrefix, fatal: bool) -> SetupCommand {
    SetupCommand {
        id: RouteId::Split(prefix),
        op: RouteOp::Call(split_key(tun.luid(), prefix)),
        fatal,
    }
}

/// `None` without the TUN's LUID: a name may be another program's adapter by now.
pub(super) fn split_teardown_command(luids: Option<RouteLuids>, prefix: SplitPrefix) -> Option<RouteCommand> {
    Some(RouteCommand {
        id: RouteId::Split(prefix),
        op: RouteOp::Call(split_key(luids?.tun, prefix)),
    })
}

/// The bypass for `server_ip` by `gateway`: through its gateway, or by its interface.
pub(super) fn platform_bypass_setup_command(server_ip: IpAddr, gateway: &GatewayInfo) -> SetupCommand {
    let key = bypass_key(gateway.interface_luid, server_ip, gateway.next_hop);
    SetupCommand::fatal(RouteId::ServerBypass, RouteOp::Call(key))
}

/// The mirror of the add. `None` without the uplink's LUID or, for [`RouteForm::Via`], the gateway.
pub(super) fn platform_bypass_teardown_command(
    server_ip: IpAddr,
    original_gateway: Option<IpAddr>,
    route_form: RouteForm,
    luids: Option<RouteLuids>,
) -> Option<RouteCommand> {
    // No bypass was installed for a loopback server, so none to delete.
    if server_ip.to_canonical().is_loopback() {
        return None;
    }
    let next_hop = match route_form {
        RouteForm::Via => NextHop::Via(original_gateway?),
        RouteForm::OnLink => NextHop::OnLink,
    };
    Some(RouteCommand {
        id: RouteId::ServerBypass,
        op: RouteOp::Call(bypass_key(luids?.uplink, server_ip, next_hop)),
    })
}

// Execution ===========================================================================================================

/// Carry out one add and report whether its route is now CONFIRMED in the table. The setup runner.
pub(super) fn exec_setup(cmd: &SetupCommand, phase: FatalPhase) -> Result<(), CommandFailure> {
    exec_call(key_of(&cmd.op), phase, |key| create(key).installed(cmd.id))
}

/// Carry out one delete and report whether its route is now CONFIRMED gone. The teardown and recovery runner.
pub(super) fn exec_teardown(cmd: &RouteCommand, phase: BestEffortPhase) -> Result<(), CommandFailure> {
    exec_call(key_of(&cmd.op), phase, |key| delete(key).gone())
}

fn key_of(op: &RouteOp) -> &RouteKey {
    #[allow(irrefutable_let_patterns)] // only a build with tests has another operation
    let RouteOp::Call(key) = op
    else {
        unreachable!("not built by this module: {op:?}")
    };
    key
}

/// Make one route call, and log it and its answer.
fn exec_call<P: Phase>(
    key: &RouteKey,
    phase: P,
    call: impl FnOnce(&RouteKey) -> Result<(), CommandFailure>,
) -> Result<(), CommandFailure> {
    let (phase, cmd) = (phase.name(), key.to_string());
    ROUTING_OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);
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

// The calls ===========================================================================================================

/// `New-NetRoute`'s default. It ranks a route only among those to the same prefix.
const METRIC: u32 = 256;

/// The row that adds or deletes `key`'s route.
fn row(key: &RouteKey) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: `row` is an owned, writable MIB_IPFORWARD_ROW2.
    unsafe { InitializeIpForwardEntry(&mut row) };
    // The table keys an on-link route by the unspecified address of its family.
    let on_link = match key.destination {
        IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpNet::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    row.InterfaceLuid = NET_LUID_LH { Value: key.luid };
    row.DestinationPrefix.Prefix = to_sockaddr_inet(key.destination.addr());
    row.DestinationPrefix.PrefixLength = key.destination.prefix_len();
    // A link-local next hop needs no scope: the LUID names its interface.
    row.NextHop = to_sockaddr_inet(key.next_hop.unwrap_or(on_link));
    row.Metric = METRIC;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    // `InitializeIpForwardEntry` turns it on, and a client advertises no route.
    row.Publish = false;
    row
}

/// Adds `key`'s route to the active store only, so it is gone at the latest with the next boot.
pub(super) fn create(key: &RouteKey) -> CreateOutcome {
    // SAFETY: the row is fully initialized and outlives the call.
    CreateOutcome::of(unsafe { CreateIpForwardEntry2(&row(key)) })
}

/// Deletes `key`'s route: the row on its interface with its prefix. With a next hop, only the row through that one.
/// Without one, Windows takes the on-link row first, and if there is none, one through any gateway.
pub(super) fn delete(key: &RouteKey) -> DeleteOutcome {
    // SAFETY: as in `create`.
    DeleteOutcome::of(unsafe { DeleteIpForwardEntry2(&row(key)) })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CreateOutcome {
    Created,
    /// A route with the same interface, prefix and next hop is there already. To an on-link route, one through any
    /// gateway is the same.
    AlreadyThere,
    /// No interface has the LUID, or it has no such address family.
    NoInterface,
    Failed(WIN32_ERROR),
}

impl CreateOutcome {
    fn of(status: WIN32_ERROR) -> Self {
        match status {
            NO_ERROR => Self::Created,
            ERROR_OBJECT_ALREADY_EXISTS => Self::AlreadyThere,
            ERROR_NOT_FOUND => Self::NoInterface,
            other => Self::Failed(other),
        }
    }

    /// `Ok` if route `id` is in the table and Hole's to delete.
    pub(super) fn installed(self, id: RouteId) -> Result<(), CommandFailure> {
        match self {
            Self::Created => Ok(()),
            Self::AlreadyThere if id.is_ours_if_present() => {
                info!(route = ?id, "the route is in the table already; it is taken to be Hole's");
                Ok(())
            }
            Self::AlreadyThere => Err(CommandFailure::AlreadyThere),
            Self::NoInterface => Err(CommandFailure::NoInterface),
            Self::Failed(status) => Err(call_failed(status)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeleteOutcome {
    Deleted,
    /// The interface holds no such route, or there is no such interface, whose routes went with it.
    NotFound,
    /// The computer has no IP stack of the route's address family, so it holds no route of it.
    NoStack,
    /// The route may still be there.
    Failed(WIN32_ERROR),
}

impl DeleteOutcome {
    fn of(status: WIN32_ERROR) -> Self {
        match status {
            NO_ERROR => Self::Deleted,
            ERROR_NOT_FOUND => Self::NotFound,
            ERROR_NOT_SUPPORTED => Self::NoStack,
            other => Self::Failed(other),
        }
    }

    /// `Ok` if the route is gone, whoever deleted it.
    pub(super) fn gone(self) -> Result<(), CommandFailure> {
        match self {
            Self::Deleted => Ok(()),
            Self::NotFound => Ok(()),
            Self::NoStack => Ok(()),
            Self::Failed(status) => Err(call_failed(status)),
        }
    }
}

fn call_failed(status: WIN32_ERROR) -> CommandFailure {
    CommandFailure::Call(std::io::Error::from_raw_os_error(status.0 as i32))
}

#[cfg(test)]
#[path = "route_table_tests.rs"]
mod route_table_tests;

#[cfg(test)]
#[path = "route_table_privileged_tests.rs"]
pub(super) mod route_table_privileged_tests;
