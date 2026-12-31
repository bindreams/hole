//! Windows: deletes the routes of a record without [`RouteLuids`](super::state::RouteLuids).
//!
//! The releases before schema 5 recorded each interface by its name alone. Two kinds of their routes also went into the
//! persistent store, which returns a route with its adapter: the four splits on `hole-tun`, and the bypass of an IPv6
//! server, added by its interface alone. The bypass of an IPv4 server never did: it was added by `route add` without
//! `-p`, or by `netsh` with `store=active`.
//!
//! So a route of the first kind must leave both stores, and only a `netsh` delete that names no store does that: the
//! documentation of `DeleteIpForwardEntry2` does not name the persistent one.
//!
//! An adapter that is absent keeps its name and its index until its device is removed, which the creation of any Wintun
//! adapter does. So if no adapter has the recorded name, it was renamed, or its device was removed and its routes with it.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use tracing::info;

use super::route_table::RouteKey;
use super::split::SplitPrefix;
use crate::device::identity::{alias_luid, luid_index};
use crate::error::CommandFailure;
use crate::gateway::{GatewayError, NextHop};

/// A route that a release before schema 5 added, as its record names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OldRoute {
    /// In both stores.
    Split { prefix: SplitPrefix, tun_name: String },
    /// In the active store only.
    BypassV4 {
        server_ip: Ipv4Addr,
        interface_name: String,
        /// `None`: through a gateway that schemas 1 and 2 did not record.
        next_hop: Option<NextHop>,
    },
    /// In both stores. On-link, whatever form the record names.
    BypassV6 {
        server_ip: Ipv6Addr,
        interface_name: String,
    },
}

impl OldRoute {
    fn prefix(&self) -> IpNet {
        match self {
            Self::Split { prefix, .. } => prefix.net(),
            Self::BypassV4 { server_ip, .. } => IpAddr::from(*server_ip).into(),
            Self::BypassV6 { server_ip, .. } => IpAddr::from(*server_ip).into(),
        }
    }

    fn interface_name(&self) -> &str {
        match self {
            Self::Split { tun_name, .. } => tun_name,
            Self::BypassV4 { interface_name, .. } => interface_name,
            Self::BypassV6 { interface_name, .. } => interface_name,
        }
    }
}

impl std::fmt::Display for OldRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} on {}", self.prefix(), self.interface_name())?;
        match self {
            Self::Split { .. } => write!(f, " on-link"),
            Self::BypassV4 { next_hop, .. } => match next_hop {
                Some(NextHop::OnLink) => write!(f, " on-link"),
                Some(NextHop::Via(gateway)) => write!(f, " via {gateway}"),
                None => write!(f, " via an unrecorded gateway"),
            },
            Self::BypassV6 { .. } => write!(f, " on-link"),
        }
    }
}

/// An interface of this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Interface {
    pub(super) luid: u64,
    pub(super) index: u32,
}

/// The interface whose whole name is `name` now, an absent adapter's included; `None` when there is none.
pub(super) fn interface_named(name: &str) -> io::Result<Option<Interface>> {
    let Some(luid) = alias_luid(name)? else {
        return Ok(None);
    };
    Ok(luid_index(luid)?.map(|index| Interface { luid, index }))
}

/// Deletes `route` from each store it is in, on the interface that has the recorded name. `Ok` if it is gone, as it is if
/// no interface has that name.
///
/// - `interface_named`: [`interface_named`].
/// - `rows_to`: the active table's routes to a prefix ([`rows_to`](crate::gateway::rows_to)).
/// - `delete_row`: deletes one of them ([`delete`](super::route_table::delete)).
/// - `netsh`: runs `netsh` with these arguments.
pub(super) fn delete_old(
    route: &OldRoute,
    interface_named: impl Fn(&str) -> io::Result<Option<Interface>>,
    rows_to: impl Fn(IpNet) -> Result<Vec<RouteKey>, GatewayError>,
    delete_row: impl Fn(&RouteKey) -> Result<(), CommandFailure>,
    netsh: impl Fn(&[String]) -> Result<(), CommandFailure>,
) -> Result<(), CommandFailure> {
    let Some(interface) = interface_named(route.interface_name()).map_err(CommandFailure::Call)? else {
        match route {
            OldRoute::Split { .. } => {}
            OldRoute::BypassV4 { .. } => log_absent_server_adapter(),
            OldRoute::BypassV6 { .. } => log_absent_server_adapter(),
        }
        return Ok(());
    };
    let rows_on_it = || -> Result<Vec<RouteKey>, CommandFailure> {
        let mut rows = rows_to(route.prefix()).map_err(CommandFailure::Table)?;
        rows.retain(|row| row.luid == interface.luid);
        Ok(rows)
    };
    let delete_from_both_stores = || match netsh(&netsh_args(route.prefix(), interface.index)) {
        Err(CommandFailure::Exit(NETSH_FAILED)) if rows_on_it()?.is_empty() => Ok(()),
        outcome => outcome,
    };
    match route {
        OldRoute::Split { .. } => delete_from_both_stores(),
        OldRoute::BypassV4 { next_hop, .. } => delete_rows(rows_on_it()?, *next_hop, delete_row),
        OldRoute::BypassV6 { .. } => delete_from_both_stores(),
    }
}

/// What `netsh` exits with when the route is not there, when it could not delete it, and late in a Windows shutdown. The
/// last is a stated limit: `docs/contributing/architecture/route-ownership.md`.
const NETSH_FAILED: i32 = 1;

fn log_absent_server_adapter() {
    info!("no network adapter has the name recorded for the server's: if it was renamed, the old route to the server stays on it");
}

/// Tries every row of `rows` that goes by `next_hop`, or every row if that is `None`. `Ok` if all are gone.
///
/// Contract: between the read of `rows` and the delete, nobody else removes Hole's row. Without an on-link row
/// [`delete`](super::route_table::delete) takes one through a gateway.
fn delete_rows(
    rows: Vec<RouteKey>,
    next_hop: Option<NextHop>,
    delete_row: impl Fn(&RouteKey) -> Result<(), CommandFailure>,
) -> Result<(), CommandFailure> {
    let is_recorded = |row: &RouteKey| match next_hop {
        Some(NextHop::Via(gateway)) => row.next_hop == Some(gateway),
        Some(NextHop::OnLink) => row.next_hop.is_none(),
        None => true,
    };
    let mut outcome = Ok(());
    for row in rows.iter().filter(|row| is_recorded(row)) {
        outcome = outcome.and(delete_row(row));
    }
    outcome
}

/// The arguments of the `netsh` that deletes the route to `prefix` on the interface at `index`.
fn netsh_args(prefix: IpNet, index: u32) -> Vec<String> {
    let family = match prefix {
        IpNet::V4(_) => "ip",
        IpNet::V6(_) => "ipv6",
    };
    let mut args = ["interface", family, "delete", "route"].map(String::from).to_vec();
    args.push(format!("prefix={prefix}"));
    args.push(format!("interface={index}"));
    args
}

#[cfg(test)]
#[path = "old_records_tests.rs"]
mod old_records_tests;

#[cfg(test)]
#[path = "old_records_privileged_tests.rs"]
mod old_records_privileged_tests;
