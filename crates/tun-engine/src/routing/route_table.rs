//! Whether a route a failed delete names is still in the active route table (Windows).
//!
//! `netsh ... delete route` exits 1 whether the route is still there or long gone: the adapter was deleted, or a crash
//! or a restart left it as a phantom. Only the text differs, and it is not read. So a delete that does not exit 0 is
//! judged by the table, by the route's interface LUID and destination prefix.

use std::io;
use std::net::IpAddr;
use std::process::Output;

use smoltcp::wire::IpCidr;
use tracing::{info, warn};

use super::RouteTarget;

/// What the active route table holds for one [`RouteTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoutePresence {
    /// The interface is gone: no interface has the target's LUID, so no route can sit on it.
    InterfaceAbsent,
    /// The adapter exists and holds no route to the target's prefix.
    RouteAbsent,
    /// The adapter holds a route to the target's prefix.
    RoutePresent,
}

impl RoutePresence {
    /// Whether the table, holding this for a route, confirms the route is gone.
    pub(crate) fn confirms_gone(self) -> bool {
        match self {
            RoutePresence::InterfaceAbsent => true,
            RoutePresence::RouteAbsent => true,
            RoutePresence::RoutePresent => false,
        }
    }
}

/// Whether the delete of `target` that ended with `output` leaves the route gone: exit 0, or else what `lookup` reads
/// from the table. Production passes [`lookup_route`].
pub(crate) fn confirmed_absent(
    output: &Output,
    target: &RouteTarget,
    lookup: impl FnOnce(&RouteTarget) -> io::Result<RoutePresence>,
) -> bool {
    if output.status.success() {
        return true;
    }
    match lookup(target) {
        Ok(presence) => {
            let gone = presence.confirms_gone();
            if gone {
                info!(
                    ?presence,
                    "the route table no longer holds the route a failed delete names"
                );
            }
            gone
        }
        // A read that failed confirms nothing.
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "the route table could not be read; the route stays recorded"
            );
            false
        }
    }
}

/// Read the active route table for `target`: whether its interface exists, and whether it holds a route to its
/// prefix. Both are keyed on the LUID, which outlives a rename of the adapter.
pub(crate) fn lookup_route(target: &RouteTarget) -> io::Result<RoutePresence> {
    use windows::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2};
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    if crate::device::identity::luid_index(target.luid)?.is_none() {
        return Ok(RoutePresence::InterfaceAbsent);
    }
    let luid = target.luid;
    let family = match target.destination {
        IpCidr::Ipv4(_) => AF_INET,
        IpCidr::Ipv6(_) => AF_INET6,
    };
    let destination = IpAddr::from(target.destination.address());
    let prefix_len = target.destination.prefix_len();

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: `table` is an owned out-param; on success it points at a table this block frees.
    let status = unsafe { GetIpForwardTable2(family, &mut table) };
    match status {
        NO_ERROR => {}
        // Documented: the family has no route at all.
        ERROR_NOT_FOUND => return Ok(RoutePresence::RouteAbsent),
        other => return Err(io::Error::from_raw_os_error(other.0 as i32)),
    }
    // SAFETY: on `NO_ERROR` the table is non-null and `Table` is a flexible array of `NumEntries` rows, read before it
    // is freed. `InterfaceLuid` is a union whose `.Value` is its u64 representation.
    let present = unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let present = rows.iter().any(|row| {
            row.InterfaceLuid.Value == luid
                && row.DestinationPrefix.PrefixLength == prefix_len
                && crate::gateway::from_sockaddr_inet(&row.DestinationPrefix.Prefix) == destination
        });
        FreeMibTable(table.cast());
        present
    };
    Ok(if present {
        RoutePresence::RoutePresent
    } else {
        RoutePresence::RouteAbsent
    })
}

#[cfg(test)]
#[path = "route_table_tests.rs"]
mod route_table_tests;

// Privileged-lane proof of the table read against routes added on a real wintun adapter. Gated to the elevated `tun`
// lane by the crate-root `TUN` label.
#[cfg(test)]
#[path = "route_table_privileged_tests.rs"]
mod route_table_privileged_tests;
