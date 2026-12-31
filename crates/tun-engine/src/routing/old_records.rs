//! Windows: deletes the routes of a record without [`RouteLuids`](super::state::RouteLuids).
//!
//! The releases before schema 5 recorded each interface by its name alone. Two kinds of their routes also went into the
//! persistent store, which returns a route with its adapter: the four splits on `hole-tun`, and the bypass of an IPv6
//! server, added by its interface alone. The bypass of an IPv4 server never did: it was added by `route add` without
//! `-p`, or by `netsh` with `store=active`.
//!
//! So a route of the first kind must leave both stores, and only a `netsh` delete that names no store does that: the
//! documentation of `DeleteIpForwardEntry2` does not name the persistent one.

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

/// The interface that Windows finds by `name` now, an absent adapter's included; `None` when it finds none.
pub(super) fn interface_named(name: &str) -> io::Result<Option<Interface>> {
    let Some(luid) = alias_luid(name)? else {
        return Ok(None);
    };
    Ok(luid_index(luid)?.map(|index| Interface { luid, index }))
}

/// Deletes `route` from each store it is in, on the interface that has the recorded name. `Ok` if it is gone.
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
    let named = interface_named(route.interface_name()).map_err(CommandFailure::Call)?;
    let rows_on = |interface: Interface| -> Result<Vec<RouteKey>, CommandFailure> {
        let mut rows = rows_to(route.prefix()).map_err(CommandFailure::Table)?;
        rows.retain(|row| row.luid == interface.luid);
        Ok(rows)
    };
    let delete_from_both_stores = || match named {
        Some(interface) => match netsh(&netsh_args(route.prefix(), &interface.index.to_string())) {
            Err(CommandFailure::Exit(NETSH_FAILED)) if rows_on(interface)?.is_empty() => Ok(()),
            outcome => outcome,
        },
        None if reads_as_an_index(route.interface_name()) => Ok(()),
        None => match netsh(&netsh_args(route.prefix(), route.interface_name())) {
            Err(CommandFailure::Exit(NETSH_FAILED)) => Ok(()),
            outcome => outcome,
        },
    };
    match route {
        OldRoute::Split { .. } => delete_from_both_stores(),
        OldRoute::BypassV4 { next_hop, .. } => match named {
            Some(interface) => delete_rows(rows_on(interface)?, *next_hop, delete_row),
            None => {
                log_absent_server_adapter();
                Ok(())
            }
        },
        OldRoute::BypassV6 { .. } => {
            if named.is_none() {
                log_absent_server_adapter();
            }
            delete_from_both_stores()
        }
    }
}

/// What `netsh` exits with when the route or the interface is not there, and also when it could not delete the route.
const NETSH_FAILED: i32 = 1;

fn log_absent_server_adapter() {
    info!("no network adapter has the name recorded for the server's: if it was renamed, the old route to the server stays on it");
}

/// Tries every row of `rows` that goes by `next_hop`, or every row if that is `None`. `Ok` if all are gone.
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

/// The arguments of the `netsh` that deletes the route to `prefix` on `interface`, an index or a name. Each operand is
/// tagged, since `netsh` reads an untagged name with a `=` in it as a tag.
fn netsh_args(prefix: IpNet, interface: &str) -> Vec<String> {
    let family = match prefix {
        IpNet::V4(_) => "ip",
        IpNet::V6(_) => "ipv6",
    };
    let mut args = ["interface", family, "delete", "route"].map(String::from).to_vec();
    args.push(format!("prefix={prefix}"));
    args.push(format!("interface={interface}"));
    args
}

/// Whether `netsh` takes `name` for the index of an interface, and so may delete from another one than the adapter
/// `name` was recorded for.
fn reads_as_an_index(name: &str) -> bool {
    name.trim_start().parse::<u32>().is_ok()
}

#[cfg(test)]
#[path = "old_records_tests.rs"]
mod old_records_tests;

#[cfg(test)]
#[path = "old_records_privileged_tests.rs"]
mod old_records_privileged_tests;
