//! Windows: `GetBestRoute2`'s rule, applied to the forwarding table without the TUN's rows.
//!
//! The longest prefix that holds the unspecified address wins, not only a `/0` one: traffic follows another VPN's
//! `/1` routes, so its hop is the machine's default. An interface-scoped `GetBestRoute2` cannot answer, since it needs
//! the very interface that is asked for.

use std::cmp::Reverse;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ::windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, NO_ERROR};
use ::windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW,
};
use ::windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use ::windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};
use ipnet::IpNet;
use tracing::warn;

use super::super::platform::{best_route_row, from_sockaddr_inet, hop_of, interface_alias, map_query_error};
use super::{outlasts_the_splits, ServerHop, Upstream};
use crate::device::TunIdentity;
use crate::gateway::{GatewayError, RouteHop};

/// A route that can carry traffic now.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TableRoute {
    luid: u64,
    interface_index: u32,
    prefix: IpNet,
    next_hop: IpAddr,
    /// The route's metric plus its interface's.
    metric: u64,
}

pub(super) fn upstream(tun: Option<&TunIdentity>) -> Result<Upstream, GatewayError> {
    let tun = tun.map(TunIdentity::luid);
    Ok(Upstream {
        ipv4: default_hop(IpAddr::V4(Ipv4Addr::UNSPECIFIED), tun)?,
        ipv6: default_hop(IpAddr::V6(Ipv6Addr::UNSPECIFIED), tun)?,
    })
}

pub(super) fn enters_tun(dest: IpAddr, tun: &TunIdentity) -> Result<bool, GatewayError> {
    let route = best_route_row(dest, None)?;
    Ok(route.is_some_and(|(row, _)| luid(&row.InterfaceLuid) == tun.luid()))
}

/// The route to `dest`, read before the splits go in. `None`: the machine has no route to it.
pub(super) fn server_route(dest: IpAddr) -> Result<Option<ServerHop>, GatewayError> {
    let Some((row, _)) = best_route_row(dest, None)? else {
        return Ok(None);
    };
    Ok(Some(ServerHop {
        hop: hop_of(&row)?,
        stands: outlasts_the_splits(dest, row.DestinationPrefix.PrefixLength),
    }))
}

/// The default route of the family whose unspecified address is `unspecified`.
fn default_hop(unspecified: IpAddr, tun: Option<u64>) -> Result<Option<RouteHop>, GatewayError> {
    // An adapter that went away after its row was read has no alias any more: the table is read again.
    loop {
        let routes = routes_to(unspecified)?;
        let Some(best) = best_default(&routes, tun, unspecified) else {
            return Ok(None);
        };
        match interface_alias(&NET_LUID_LH { Value: best.luid }, best.interface_index) {
            Ok(interface_alias) => {
                return Ok(Some(RouteHop {
                    next_hop: best.next_hop,
                    interface_index: best.interface_index,
                    interface_alias,
                }))
            }
            Err(e) if routes_to(unspecified)?.contains(best) => return Err(e),
            Err(_) => {}
        }
    }
}

/// The route traffic to `unspecified` takes when the interface `tun` has none: the longest prefix, then the lowest
/// metric. Equal routes are ordered by interface and next hop, so two reads of one table agree.
fn best_default(routes: &[TableRoute], tun: Option<u64>, unspecified: IpAddr) -> Option<&TableRoute> {
    routes
        .iter()
        .filter(|route| Some(route.luid) != tun && route.prefix.contains(&unspecified))
        .min_by_key(|route| {
            let longest_first = Reverse(route.prefix.prefix_len());
            (longest_first, route.metric, route.interface_index, route.next_hop)
        })
}

/// A row of the forwarding table, whatever its interface's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ForwardRow {
    pub luid: u64,
    pub prefix: IpNet,
    pub next_hop: IpAddr,
}

/// Every row in the table of `address`'s family, those of disconnected interfaces included.
pub(crate) fn forward_rows(address: IpAddr) -> Result<Vec<ForwardRow>, GatewayError> {
    let Some(table) = ForwardTable::read(family_of(address))? else {
        return Ok(Vec::new());
    };
    Ok(table.rows().iter().map(forward_row).collect())
}

fn forward_row(row: &MIB_IPFORWARD_ROW2) -> ForwardRow {
    ForwardRow {
        luid: luid(&row.InterfaceLuid),
        prefix: prefix_of(row),
        next_hop: from_sockaddr_inet(&row.NextHop),
    }
}

fn family_of(address: IpAddr) -> ADDRESS_FAMILY {
    match address {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    }
}

fn prefix_of(row: &MIB_IPFORWARD_ROW2) -> IpNet {
    let address = from_sockaddr_inet(&row.DestinationPrefix.Prefix);
    IpNet::new(address, row.DestinationPrefix.PrefixLength).expect("the kernel's prefix length fits its address family")
}

/// Frees the table on every exit.
struct ForwardTable(*mut MIB_IPFORWARD_TABLE2);

impl ForwardTable {
    /// The family's forwarding table; `None` when the family has no routes.
    fn read(family: ADDRESS_FAMILY) -> Result<Option<Self>, GatewayError> {
        let mut table = std::ptr::null_mut();
        // SAFETY: `table` is an out-pointer the call fills, on success, with a table `Drop` frees.
        let status = unsafe { GetIpForwardTable2(family, &mut table) };
        if status == NO_ERROR {
            return Ok(Some(Self(table)));
        }
        match map_query_error(status.0) {
            None => Ok(None),
            Some(e) => {
                warn!(status = status.0, "GetIpForwardTable2 failed");
                Err(e)
            }
        }
    }

    fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
        // SAFETY: `self.0` holds `NumEntries` rows and lives as long as `self`. They run past the one-element array the
        // type declares, so the slice starts from the field's address, not from that array.
        unsafe {
            let first = std::ptr::addr_of!((*self.0).Table).cast::<MIB_IPFORWARD_ROW2>();
            std::slice::from_raw_parts(first, (*self.0).NumEntries as usize)
        }
    }
}

impl Drop for ForwardTable {
    fn drop(&mut self) {
        // SAFETY: the table came from `GetIpForwardTable2` and is freed once.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

/// The routes that hold `dest` and whose interface carries traffic for its family.
fn routes_to(dest: IpAddr) -> Result<Vec<TableRoute>, GatewayError> {
    let family = family_of(dest);
    let Some(table) = ForwardTable::read(family)? else {
        return Ok(Vec::new());
    };
    let mut routes = Vec::new();
    for row in table.rows() {
        let prefix = prefix_of(row);
        if !prefix.contains(&dest) {
            continue;
        }
        let Some(interface) = interface_entry(row, family)? else {
            continue;
        };
        routes.extend(table_route(row, prefix, &interface));
    }
    Ok(routes)
}

/// The route to `prefix` that `row` holds; `None` when its `interface` carries no such traffic now.
fn table_route(row: &MIB_IPFORWARD_ROW2, prefix: IpNet, interface: &MIB_IPINTERFACE_ROW) -> Option<TableRoute> {
    if !interface.Connected || (interface.DisableDefaultRoutes && prefix.prefix_len() == 0) {
        return None;
    }
    Some(TableRoute {
        luid: luid(&row.InterfaceLuid),
        interface_index: row.InterfaceIndex,
        prefix,
        next_hop: from_sockaddr_inet(&row.NextHop),
        metric: u64::from(row.Metric) + u64::from(interface.Metric),
    })
}

/// The IP interface of `row`; `None` when it has gone since the table was read, and its routes with it.
fn interface_entry(
    row: &MIB_IPFORWARD_ROW2,
    family: ADDRESS_FAMILY,
) -> Result<Option<MIB_IPINTERFACE_ROW>, GatewayError> {
    let mut interface = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: row.InterfaceLuid,
        ..Default::default()
    };
    // SAFETY: `interface` is a live out-parameter with its lookup keys set.
    let status = unsafe { GetIpInterfaceEntry(&mut interface) };
    if status == NO_ERROR {
        return Ok(Some(interface));
    }
    if status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    warn!(
        interface_index = row.InterfaceIndex,
        status = status.0,
        "GetIpInterfaceEntry failed"
    );
    Err(GatewayError::RouteQueryFailed {
        code: status.0,
        source: std::io::Error::from_raw_os_error(status.0 as i32),
    })
}

fn luid(luid: &NET_LUID_LH) -> u64 {
    // SAFETY: `Value` is the whole union as an integer.
    unsafe { luid.Value }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
