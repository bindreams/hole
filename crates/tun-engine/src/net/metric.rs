//! Give `hole-tun` the lowest interface metric, per address family, so
//! Windows prefers whatever resolver Hole advertises over the physical
//! adapter's (the negative half is `crate::dns_confine`). Also reads an
//! interface's MTU ([`interface_mtu`]) from the same interface row, and the
//! path MTUs the kernel holds for a destination ([`path_entries`]).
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

use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpInterfaceEntry, GetIpPathTable, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW, MIB_IPPATH_ROW,
    MIB_IPPATH_TABLE,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, SOCKADDR_INET};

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

/// Map a raw `GetIpInterfaceEntry`/`SetIpInterfaceEntry` status to a typed
/// outcome. `ERROR_NOT_FOUND` — no interface row for this LUID/family yet —
/// is `Ok(NoInterfaceRow)`; every other non-success status is `Err`. Pure,
/// so the two mapping tests need no FFI.
fn classify_metric_status(status: u32) -> io::Result<MetricOutcome> {
    if status == ERROR_SUCCESS.0 {
        return Ok(MetricOutcome::Applied);
    }
    if status == ERROR_NOT_FOUND.0 {
        return Ok(MetricOutcome::NoInterfaceRow);
    }
    Err(io::Error::from_raw_os_error(status as i32))
}

/// Set `hole-tun`'s (identified by `luid`) `family` metric to `metric`.
/// Reads the current `MIB_IPINTERFACE_ROW` first (required by
/// `SetIpInterfaceEntry` — most of its fields must round-trip unchanged),
/// then writes back with `Metric` and `UseAutomaticMetric` overridden. A
/// `GetIpInterfaceEntry` `ERROR_NOT_FOUND` short-circuits to
/// `Ok(NoInterfaceRow)` without attempting the set.
pub fn set_interface_metric(luid: u64, metric: u32, family: Family) -> io::Result<MetricOutcome> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family.address_family(),
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };

    // SAFETY: `row` is an owned, stack-allocated struct whose address is
    // valid for the duration of the call; `Family`/`InterfaceLuid` are the
    // documented lookup key fields for this FFI.
    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    match classify_metric_status(rc.0)? {
        MetricOutcome::NoInterfaceRow => return Ok(MetricOutcome::NoInterfaceRow),
        MetricOutcome::Applied => {}
    }

    // MSDN's `SetIpInterfaceEntry` Remarks: an application must not try to
    // modify `SitePrefixLength`; it must be set to 0. `GetIpInterfaceEntry`
    // above can return a nonzero value (measured: 64 on a real IPv4
    // interface), and round-tripping it back unmodified is exactly what
    // that Remark forbids.
    row.SitePrefixLength = 0;
    row.Metric = metric;
    row.UseAutomaticMetric = false;

    // SAFETY: `row` was just populated by the successful `GetIpInterfaceEntry`
    // call above and then had only `Metric`/`UseAutomaticMetric` overridden —
    // every other field round-trips unchanged, which is what
    // `SetIpInterfaceEntry` requires.
    let rc = unsafe { SetIpInterfaceEntry(&mut row) };
    classify_metric_status(rc.0)
}

/// The IP MTU (`NlMtu`) of the interface at `index` for `family`.
pub fn interface_mtu(index: u32, family: Family) -> io::Result<u32> {
    // A zero LUID makes the lookup key the index.
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family.address_family(),
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: `row` is a live out-parameter with its lookup keys set.
    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc.0 as i32));
    }
    Ok(row.NlMtu)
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
    let mut table: *mut MIB_IPPATH_TABLE = std::ptr::null_mut();
    // SAFETY: `table` is an out-pointer the call fills, on success, with a table freed below.
    let rc = unsafe { GetIpPathTable(family.address_family(), &mut table) };
    // The documented answer for a family with no entries.
    if rc == ERROR_NOT_FOUND {
        return Ok(Vec::new());
    }
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc.0 as i32));
    }
    // SAFETY: on success `table` points at a table of `NumEntries` rows, live until it is freed. The rows run past the
    // one-element array the type declares, so the slice starts from the field's address, not from that array.
    let rows = unsafe {
        let first = std::ptr::addr_of!((*table).Table).cast::<MIB_IPPATH_ROW>();
        std::slice::from_raw_parts(first, (*table).NumEntries as usize)
    };
    let entries = rows
        .iter()
        .filter(|row| address(&row.Destination) == Some(dst))
        .map(|row| PathEntry {
            interface_index: row.InterfaceIndex,
            mtu: row.PathMtu,
            source: address(&row.Source),
        })
        .collect();
    // SAFETY: `table` came from `GetIpPathTable` and is freed once, after its last read.
    unsafe { FreeMibTable(table.cast()) };
    Ok(entries)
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
