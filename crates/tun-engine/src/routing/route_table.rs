//! Windows: adds and deletes of single rows of the route table, by `CreateIpForwardEntry2` and `DeleteIpForwardEntry2`.
//!
//! Each call answers with a status, and [`CreateOutcome`] and [`DeleteOutcome`] are the one reading of it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::MIB_IPPROTO_NETMGMT;

use super::RouteId;
use crate::error::CommandFailure;
use crate::gateway::to_sockaddr_inet;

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
            Self::AlreadyThere if id.is_ours_if_present() => Ok(()),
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
    /// The route may still be there.
    Failed(WIN32_ERROR),
}

impl DeleteOutcome {
    fn of(status: WIN32_ERROR) -> Self {
        match status {
            NO_ERROR => Self::Deleted,
            ERROR_NOT_FOUND => Self::NotFound,
            other => Self::Failed(other),
        }
    }

    /// `Ok` if the route is gone, whoever deleted it.
    pub(super) fn gone(self) -> Result<(), CommandFailure> {
        match self {
            Self::Deleted => Ok(()),
            Self::NotFound => Ok(()),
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
