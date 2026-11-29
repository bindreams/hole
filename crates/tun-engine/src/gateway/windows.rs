//! Windows upstream-route lookup.
//!
//! Asks the OS routing table via [`GetBestRoute2`], which performs the full
//! next-hop selection itself. It does not use the `default-net` crate, which
//! UDP-`connect()`s to a public address to learn the OS-chosen source address,
//! then scans `GetAdaptersAddresses` for an adapter carrying it, **skipping
//! every adapter whose `IfType` is not in its own hard-coded allowlist**.
//! Wintun reports `IF_TYPE_PROP_VIRTUAL` (53), which is absent from that list,
//! so a WireGuard/wintun adapter holding the default route (and Hole's own
//! `hole-tun`) would be invisible and the scan would return `"Default Interface
//! not found"`.
//!
//! Asking the routing table instead means no adapter class can be filtered out
//! and no socket is opened, so the lookup is unaffected by the fail-closed WFP
//! cover that is already engaged by the time the bridge asks
//! (`proxy_manager::start` engages it before `start_inner`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ::windows::core::HSTRING;
use ::windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_HOST_UNREACHABLE, ERROR_NETWORK_UNREACHABLE, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED,
    NO_ERROR, WIN32_ERROR,
};
use ::windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, FreeMibTable, GetBestRoute2, GetIpInterfaceTable, IF_TYPE_SOFTWARE_LOOPBACK,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_TABLE,
};
use ::windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use ::windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};
use ::windows::Win32::System::Registry::{RegGetValueW, HKEY, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
use tracing::{debug, warn};

use super::{GatewayError, HostIpv6, RouteHop};

/// Windows caps an interface alias at `NDIS_IF_MAX_STRING_SIZE` (255) WCHARs,
/// plus the NUL `ConvertInterfaceLuidToAlias` writes.
const IF_ALIAS_BUF: usize = 256;

/// Classify a `GetBestRoute2` status.
///
/// `None` means "not a failure — the caller returns `Ok(None)`". Keeping the
/// reachability family out of the error type is what stops a "there is no route"
/// answer from rendering as "Could not read the system routing table": the
/// routing table was read fine, and it said no.
///
/// Pure over the status code so the mapping is testable without provoking a real
/// OS failure. Anything unanticipated falls through to a query failure carrying
/// its raw code — a real diagnostic beats a wrong reassurance, and the code keeps
/// it identifiable in `bridge.log`.
pub(crate) fn map_query_error(code: u32) -> Option<GatewayError> {
    let reachability = [ERROR_NETWORK_UNREACHABLE.0, ERROR_HOST_UNREACHABLE.0, ERROR_NOT_FOUND.0];
    if reachability.contains(&code) {
        return None;
    }
    Some(GatewayError::RouteQueryFailed {
        code,
        source: std::io::Error::from_raw_os_error(code as i32),
    })
}

/// Ask the OS which route it would use to reach `dest`.
///
/// Three outcomes, deliberately distinct: `Ok(Some)` is a route, `Ok(None)` is a
/// definitive "no route", `Err` is "the query itself failed".
///
/// Does **not** judge the next hop — an on-link answer is legitimate for a caller
/// asking about a specific destination. Classification is
/// [`super::classify_hop`]'s job.
pub fn best_route(dest: IpAddr) -> Result<Option<RouteHop>, GatewayError> {
    let dest_sa = to_sockaddr_inet(dest);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut best_source = SOCKADDR_INET::default();

    // SAFETY: `GetBestRoute2` reads `dest_sa` and writes `row` / `best_source`,
    // all three owned locals of the exact FFI types. The optional LUID and
    // source-address parameters are `None` (unscoped lookup, OS-chosen source).
    let status = unsafe {
        GetBestRoute2(
            None,
            0,
            None,
            &dest_sa,
            0,
            &mut row as *mut MIB_IPFORWARD_ROW2,
            &mut best_source as *mut SOCKADDR_INET,
        )
    };

    if status != NO_ERROR {
        return match map_query_error(status.0) {
            None => {
                debug!(%dest, status = status.0, "no route to destination");
                Ok(None)
            }
            Some(err) => {
                warn!(%dest, status = status.0, "GetBestRoute2 failed");
                Err(err)
            }
        };
    }

    let interface_index = row.InterfaceIndex;
    let interface_alias = interface_alias(&row.InterfaceLuid, interface_index)?;
    let next_hop = from_sockaddr_inet(&row.NextHop);

    debug!(%dest, %next_hop, interface_index, interface_alias, "resolved upstream route");
    Ok(Some(RouteHop {
        next_hop,
        interface_index,
        // SAFETY: `NET_LUID_LH` is a union; `.Value` is its u64 representation.
        interface_luid: unsafe { row.InterfaceLuid.Value },
        interface_alias,
    }))
}

fn interface_alias(luid: &NET_LUID_LH, interface_index: u32) -> Result<String, GatewayError> {
    let mut buf = [0u16; IF_ALIAS_BUF];
    // SAFETY: `luid` is a live reference and `buf` is a fixed-size owned array;
    // the binding passes its length, so the callee cannot overrun it.
    let status: WIN32_ERROR = unsafe { ConvertInterfaceLuidToAlias(luid, &mut buf) };
    if status != NO_ERROR {
        warn!(interface_index, status = status.0, "ConvertInterfaceLuidToAlias failed");
        return Err(GatewayError::InterfaceNameUnavailable {
            interface_index,
            source: std::io::Error::from_raw_os_error(status.0 as i32),
        });
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

/// Whether a global IPv6 destination is reachable through `interface_index` now, as [`routes_ipv6_from`] reads
/// `GetBestRoute2` restricted to that interface.
pub(super) fn routes_ipv6(interface_index: u32) -> bool {
    let dest_sa = to_sockaddr_inet(IpAddr::V6(super::IPV6_PROBE_DESTINATION));
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut best_source = SOCKADDR_INET::default();
    // SAFETY: as in `best_route`; the lookup is scoped to `interface_index`.
    let status = unsafe {
        GetBestRoute2(
            None,
            interface_index,
            None,
            &dest_sa,
            0,
            &mut row as *mut MIB_IPFORWARD_ROW2,
            &mut best_source as *mut SOCKADDR_INET,
        )
    };
    if status != NO_ERROR {
        debug!(interface_index, status = status.0, "no IPv6 route through the uplink");
    }
    routes_ipv6_from(status, &best_source)
}

/// Whether a `GetBestRoute2` answer for a global IPv6 destination reaches it: a route, and an IPv6 source address
/// that can leave the link. A failure, an IPv4, absent, unspecified or link-local source among them, reaches nothing.
pub(crate) fn routes_ipv6_from(status: WIN32_ERROR, best_source: &SOCKADDR_INET) -> bool {
    if status != NO_ERROR {
        return false;
    }
    // SAFETY: `si_family` is readable from every variant of the union.
    if unsafe { best_source.si_family } != AF_INET6 {
        return false;
    }
    let IpAddr::V6(source) = from_sockaddr_inet(best_source) else {
        unreachable!("an AF_INET6 source reads as IPv6");
    };
    !source.is_unspecified() && !source.is_unicast_link_local()
}

// Host IPv6 ===========================================================================================================

/// IPv6 is [`HostIpv6::Disabled`] when `DisabledComponents` turns it off on native and tunnel interfaces and no
/// interface but loopback has an IPv6 IP interface. The value takes effect, and is undone, only at a restart, so such a
/// host gains no IPv6 interface during the session; the table shows that the value is in effect. The other readings
/// are [`host_ipv6_from`]'s.
pub(crate) fn host_ipv6() -> HostIpv6 {
    host_ipv6_from(ipv6_interface_luids(), disabled_components())
}

/// `DisabledComponents`, the documented switch for IPv6 on Windows.
fn disabled_components() -> Result<u32, WIN32_ERROR> {
    registry_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
        "DisabledComponents",
    )
}

/// The `REG_DWORD` value `name` of `root\subkey`. `ERROR_FILE_NOT_FOUND` when the key or the value is absent,
/// `ERROR_UNSUPPORTED_TYPE` when the value is not a `REG_DWORD`.
pub(crate) fn registry_dword(root: HKEY, subkey: &str, name: &str) -> Result<u32, WIN32_ERROR> {
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `value` and `size` are live out-parameters, and `size` is `value`'s size.
    let status = unsafe {
        RegGetValueW(
            root,
            &HSTRING::from(subkey),
            &HSTRING::from(name),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    if status != NO_ERROR {
        return Err(status);
    }
    Ok(value)
}

/// The LUID of every interface in `GetIpInterfaceTable(AF_INET6)`, or the status it failed with.
pub(crate) fn ipv6_interface_luids() -> Result<Vec<u64>, WIN32_ERROR> {
    let mut table: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
    // SAFETY: `table` is a live out-parameter for a table IP Helper allocates.
    let status = unsafe { GetIpInterfaceTable(AF_INET6, &mut table) };
    if status != NO_ERROR {
        return Err(status);
    }
    // SAFETY: on `NO_ERROR` the table is non-null and `Table` is a flexible array of `NumEntries` rows, read before it
    // is freed. `InterfaceLuid` is a union whose `.Value` is its u64 representation.
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let luids = rows.iter().map(|row| row.InterfaceLuid.Value).collect();
        FreeMibTable(table.cast());
        Ok(luids)
    }
}

/// `DisabledComponents` bit that turns IPv6 off on tunnel interfaces, per Microsoft's "Configure IPv6 for advanced
/// users".
const DISABLED_TUNNEL: u32 = 0x01;
/// `DisabledComponents` bit that turns IPv6 off on native interfaces.
const DISABLED_NATIVE: u32 = 0x10;

/// Classify a read of `DisabledComponents` and of the IPv6 interface table:
/// - both bits set: [`HostIpv6::Disabled`] when the table shows the value in effect (no interface but loopback);
/// - the native bit alone: [`HostIpv6::NativeOff`], whatever the table, which can list a tunnel interface;
/// - neither, or the tunnel bit alone, or no value: [`HostIpv6::LoopbackOnly`] when the table shows no interface but
///   loopback, since the value does not explain it.
///
/// A read of either that failed for an undocumented reason is [`HostIpv6::Enabled`]: it fails closed. For the table,
/// Microsoft documents `ERROR_NOT_FOUND` ("no IPv6 interface") and `ERROR_NOT_SUPPORTED` ("no IPv6 stack").
pub(crate) fn host_ipv6_from(
    table: Result<Vec<u64>, WIN32_ERROR>,
    disabled_components: Result<u32, WIN32_ERROR>,
) -> HostIpv6 {
    let value = match disabled_components {
        Ok(value) => Some(value),
        Err(ERROR_FILE_NOT_FOUND) => None,
        Err(status) => {
            warn!(
                status = status.0,
                "DisabledComponents unreadable; IPv6 counts as enabled"
            );
            return HostIpv6::Enabled;
        }
    };
    let bits = value.map_or(0, |value| value & (DISABLED_TUNNEL | DISABLED_NATIVE));
    if let Some(value) = value.filter(|_| bits == DISABLED_NATIVE) {
        return HostIpv6::NativeOff {
            disabled_components: value,
        };
    }
    let loopback_only = match table {
        Ok(luids) => luids.iter().all(|&luid| is_loopback(luid)),
        Err(ERROR_NOT_FOUND) => true,
        Err(ERROR_NOT_SUPPORTED) => true,
        Err(status) => {
            warn!(
                status = status.0,
                "GetIpInterfaceTable(AF_INET6) failed; IPv6 counts as enabled"
            );
            return HostIpv6::Enabled;
        }
    };
    if !loopback_only {
        return HostIpv6::Enabled;
    }
    if bits == (DISABLED_TUNNEL | DISABLED_NATIVE) {
        return HostIpv6::Disabled;
    }
    HostIpv6::LoopbackOnly {
        disabled_components: value,
    }
}

/// Whether `luid` names a loopback interface: its `IfType`, the LUID's top 16 bits, is `IF_TYPE_SOFTWARE_LOOPBACK`.
fn is_loopback(luid: u64) -> bool {
    (luid >> 48) as u32 == IF_TYPE_SOFTWARE_LOOPBACK
}

// SOCKADDR_INET conversion ============================================================================================

pub(crate) fn to_sockaddr_inet(addr: IpAddr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    match addr {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

pub(crate) fn from_sockaddr_inet(sa: &SOCKADDR_INET) -> IpAddr {
    // SAFETY: `SOCKADDR_INET` is a union whose `si_family` discriminant is
    // readable from every variant (all begin with the family field), and the
    // matching variant is read only for its own family.
    let family = unsafe { sa.si_family };
    if family == AF_INET6 {
        let bytes = unsafe { sa.Ipv6.sin6_addr.u.Byte };
        return IpAddr::V6(Ipv6Addr::from(bytes));
    }
    // AF_INET, and AF_UNSPEC — which `GetBestRoute2` reports for an on-link
    // route with no next hop. Both read as the IPv4 address field, and
    // AF_UNSPEC's zeroed field is the unspecified address, which is exactly the
    // on-link marker `classify_hop` keys on. Any OTHER family here would mean
    // `GetBestRoute2` returned something this mapping was never told about;
    // silently reading it as IPv4 would build a live route/bypass command
    // from garbage bytes.
    debug_assert!(
        family == AF_INET || family == AF_UNSPEC,
        "unexpected sockaddr family {family:?}, expected AF_INET or AF_UNSPEC"
    );
    let raw = unsafe { sa.Ipv4.sin_addr.S_un.S_addr };
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
#[path = "windows_privileged_tests.rs"]
mod windows_privileged_tests;
