//! Give `hole-tun` the lowest interface metric, per address family, so
//! Windows prefers whatever resolver Hole advertises over the physical
//! adapter's (the negative half is `crate::confine`). Also reads
//! interface rows (`interface_row`), an interface's MTU from its row
//! ([`interface_mtu`]), and the path MTUs the kernel holds for a destination
//! ([`path_entries`]).
//!
//! The metric is set here rather than through `tun::Configuration::metric`:
//! `tun` swallows `ERROR_NOT_FOUND` on the IPv6 call into a `log` record Hole
//! never surfaces. Here absence is a returned value,
//! [`MetricOutcome::NoInterfaceRow`], which the caller logs at `warn!`.
//!
//! The IPv6 row's presence is ordered by `Device::build`, which waits for the
//! interface's IPv6 half before the caller sets the metric. A
//! `NoInterfaceRow` for [`Family::V6`] therefore follows from the device
//! having reported `Assigned::Ipv6StackAbsent` (the wait's expiry is contested
//! in bindreams/hole#1301). No test asserts the row is present. See
//! `docs/contributing/architecture/tun-device.md`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{GetIpInterfaceEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, SOCKADDR_INET};

use crate::mib_table::PathTable;

/// The metric `Dispatcher::new` requests for `hole-tun`, both families: the
/// lowest value the OS accepts, not a tuned rank.
pub const TUNNEL_INTERFACE_METRIC: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    fn address_family(self) -> ADDRESS_FAMILY {
        match self {
            Family::V4 => AF_INET,
            Family::V6 => AF_INET6,
        }
    }
}

/// What [`set_interface_metric`] actually did. `NoInterfaceRow` is a value
/// the caller must handle, not a swallowed warning — see the module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricOutcome {
    Applied,
    NoInterfaceRow,
}

/// Whether an interface-row call that answered `status` found the row. An interface that is gone and one without the
/// address family both have none: `ERROR_NOT_FOUND` for a LUID, `ERROR_FILE_NOT_FOUND` for an index no interface has.
/// `Err` is any other status.
fn row_found(status: WIN32_ERROR) -> Result<bool, WIN32_ERROR> {
    match status {
        ERROR_SUCCESS => Ok(true),
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(false),
        other => Err(other),
    }
}

pub(crate) fn os_error(status: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(status.0 as i32)
}

/// The row `key` names by its family and its interface's LUID, or by the index when the LUID is zero.
fn read_row(key: MIB_IPINTERFACE_ROW) -> Result<Option<MIB_IPINTERFACE_ROW>, WIN32_ERROR> {
    let mut row = key;
    // SAFETY: `row` is a live out-parameter with its lookup keys set.
    let status = unsafe { GetIpInterfaceEntry(&mut row) };
    Ok(row_found(status)?.then_some(row))
}

/// The IP interface `luid` has for `family`; `None` when the interface is gone or lacks the family.
pub(crate) fn interface_row(luid: u64, family: ADDRESS_FAMILY) -> Result<Option<MIB_IPINTERFACE_ROW>, WIN32_ERROR> {
    read_row(MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    })
}

/// Set `hole-tun`'s (identified by `luid`) `family` metric to `metric`.
/// Reads the current `MIB_IPINTERFACE_ROW` first (required by
/// `SetIpInterfaceEntry` — most of its fields must round-trip unchanged),
/// then writes back with `Metric` and `UseAutomaticMetric` overridden. With no
/// row to read, nothing is set.
pub fn set_interface_metric(luid: u64, metric: u32, family: Family) -> io::Result<MetricOutcome> {
    let Some(mut row) = interface_row(luid, family.address_family()).map_err(os_error)? else {
        return Ok(MetricOutcome::NoInterfaceRow);
    };

    // MSDN's `SetIpInterfaceEntry` Remarks: an application must not try to
    // modify `SitePrefixLength`; it must be set to 0. The row just read can
    // hold a nonzero value (measured: 64 on a real IPv4 interface), and
    // round-tripping it back unmodified is exactly what that Remark forbids.
    row.SitePrefixLength = 0;
    row.Metric = metric;
    row.UseAutomaticMetric = false;

    // SAFETY: `row` was just read and then had only the fields above
    // overridden — every other field round-trips unchanged, which is what
    // `SetIpInterfaceEntry` requires.
    let status = unsafe { SetIpInterfaceEntry(&mut row) };
    Ok(if row_found(status).map_err(os_error)? {
        MetricOutcome::Applied
    } else {
        MetricOutcome::NoInterfaceRow
    })
}

/// The IP MTU (`NlMtu`) of the interface at `index` for `family`.
pub fn interface_mtu(index: u32, family: Family) -> io::Result<u32> {
    let row = read_row(MIB_IPINTERFACE_ROW {
        Family: family.address_family(),
        InterfaceIndex: index,
        ..Default::default()
    })
    .map_err(os_error)?;
    row.map(|row| row.NlMtu).ok_or_else(|| {
        let why = format!("interface {index} is gone or has no {family:?}");
        io::Error::new(io::ErrorKind::NotFound, why)
    })
}

/// One entry of the kernel's path table: the MTU it holds for a destination on an interface, from a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathEntry {
    pub interface_index: u32,
    pub mtu: u32,
    pub source: Option<IpAddr>,
}

/// Every entry of the kernel's path table whose destination is `dst`; none when the family's table is empty. Read from
/// the whole table (`GetIpPathTable`): `GetIpPathEntry` does not find an entry the table lists.
pub fn path_entries(dst: IpAddr) -> io::Result<Vec<PathEntry>> {
    let family = if dst.is_ipv6() { Family::V6 } else { Family::V4 };
    let table = match PathTable::read(family.address_family()) {
        Ok(table) => table,
        // The documented answer for a family with no entries.
        Err(ERROR_NOT_FOUND) => return Ok(Vec::new()),
        Err(status) => return Err(os_error(status)),
    };
    Ok(table
        .rows()
        .iter()
        .filter(|row| address(&row.Destination) == Some(dst))
        .map(|row| PathEntry {
            interface_index: row.InterfaceIndex,
            mtu: row.PathMtu,
            source: address(&row.Source),
        })
        .collect())
}

/// The smallest of `interface_mtu` and the MTU of every entry of `paths` on the interface at `iface_index` from
/// `source`, leaving out an MTU below the family's minimum: one the kernel holds unset.
pub fn smallest_mtu(interface_mtu: u32, iface_index: u32, source: IpAddr, paths: &[PathEntry]) -> u32 {
    let minimum = if source.is_ipv6() { IPV6_MIN_MTU } else { IPV4_MIN_MTU };
    paths
        .iter()
        .filter(|path| path.interface_index == iface_index && path.source == Some(source) && path.mtu >= minimum)
        .map(|path| path.mtu)
        .fold(interface_mtu, u32::min)
}

/// The smallest MTU IPv4 allows (RFC 791).
const IPV4_MIN_MTU: u32 = 68;
/// The smallest MTU IPv6 allows (RFC 8200 §5).
const IPV6_MIN_MTU: u32 = 1280;

/// The address in `a`; `None` for a family other than IPv4 and IPv6.
fn address(a: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: `si_family` is the union's tag, readable from every member; each arm reads the member it names.
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(a.Ipv4.sin_addr))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(a.Ipv6.sin6_addr))),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "metric_tests.rs"]
mod metric_tests;

#[cfg(test)]
#[path = "metric_privileged_tests.rs"]
pub(crate) mod metric_privileged_tests;
