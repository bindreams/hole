//! Windows route adds and deletes, through IP Helper.
//!
//! A route is named as the table keys it: the interface by LUID, the destination prefix and the next hop. A LUID
//! outlives a rename of the adapter and is never handed to another interface, where an alias or an index can be. No
//! process runs: `CreateIpForwardEntry2` and `DeleteIpForwardEntry2` return a typed status, and a delete's status alone
//! says whether the route is gone.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::MIB_IPPROTO_NETMGMT;

use super::{AddRouteOutcome, RouteOp};
use crate::gateway::to_sockaddr_inet;

/// The route metric offset of every route Hole adds: `New-NetRoute`'s documented default. It ranks only routes to
/// the same prefix.
const METRIC: u32 = 256;

/// The row IP Helper adds or deletes for `op`. An on-link route's next hop is the unspecified address of the
/// destination's family, as IP Helper keys it.
pub(super) fn row(op: &RouteOp) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: `row` is an owned, writable MIB_IPFORWARD_ROW2.
    unsafe { InitializeIpForwardEntry(&mut row) };
    let destination = IpAddr::from(op.destination.address());
    let on_link = match destination {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    row.InterfaceLuid = NET_LUID_LH { Value: op.luid };
    row.DestinationPrefix.Prefix = to_sockaddr_inet(destination);
    row.DestinationPrefix.PrefixLength = op.destination.prefix_len();
    row.NextHop = to_sockaddr_inet(op.next_hop.unwrap_or(on_link));
    row.Metric = METRIC;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    // `InitializeIpForwardEntry` sets it; a client's route is not advertised.
    row.Publish = false;
    row
}

/// Add `op`'s route to the active table. Nothing goes to the persistent store: the route is gone at the latest with
/// the next boot or with its interface.
pub(super) fn create(op: &RouteOp) -> WIN32_ERROR {
    let row = row(op);
    // SAFETY: `row` is fully initialized by `row` and outlives the call.
    unsafe { CreateIpForwardEntry2(&row) }
}

/// What `CreateIpForwardEntry2`'s status says about the route it was asked to add: in the table, added or already
/// there with the same interface, prefix and next hop, else the status of the refused add.
pub(super) fn addition(status: WIN32_ERROR) -> Result<AddRouteOutcome, WIN32_ERROR> {
    match status {
        NO_ERROR => Ok(AddRouteOutcome::Added),
        ERROR_OBJECT_ALREADY_EXISTS => Ok(AddRouteOutcome::Present),
        other => Err(other),
    }
}

/// Delete `op`'s route: the entry on its interface with its prefix and next hop.
pub(super) fn delete(op: &RouteOp) -> WIN32_ERROR {
    let row = row(op);
    // SAFETY: as in `create`.
    unsafe { DeleteIpForwardEntry2(&row) }
}

/// What `DeleteIpForwardEntry2`'s status says about the route it was asked to delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Deletion {
    /// The route was there and is gone.
    Deleted,
    /// No entry with that prefix and next hop is on the interface, or no interface has the LUID (documented; a route
    /// a crash's phantom or a deleted adapter took with it).
    NotFound,
    /// The delete was refused, and the route may still be there.
    Failed(WIN32_ERROR),
}

impl Deletion {
    pub(super) fn of(status: WIN32_ERROR) -> Self {
        match status {
            NO_ERROR => Deletion::Deleted,
            ERROR_NOT_FOUND => Deletion::NotFound,
            other => Deletion::Failed(other),
        }
    }

    /// `Ok` when the route is confirmed gone, else the status of the refused delete.
    pub(super) fn confirmed(self) -> Result<(), WIN32_ERROR> {
        match self {
            Deletion::Deleted => Ok(()),
            Deletion::NotFound => Ok(()),
            Deletion::Failed(status) => Err(status),
        }
    }
}

#[cfg(test)]
#[path = "route_table_tests.rs"]
mod route_table_tests;

// Privileged-lane proof of the adds and deletes on a real wintun adapter. Gated to the elevated `tun` lane by the
// crate-root `TUN` label.
#[cfg(test)]
#[path = "route_table_privileged_tests.rs"]
mod route_table_privileged_tests;
