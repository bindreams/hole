//! Windows: `GetBestRoute2`'s rule, applied to the forwarding table without the TUN's rows.
//!
//! The longest prefix that holds the unspecified address wins, not only a `/0` one: traffic follows another VPN's
//! `/1` routes, so its hop is the machine's default. An interface-scoped `GetBestRoute2` cannot answer, since it needs
//! the very interface that is asked for.

use std::cmp::Reverse;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ::windows::Win32::NetworkManagement::IpHelper::{MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW};
use ::windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};
use ipnet::IpNet;
use tracing::warn;

use super::super::platform::{
    best_route_row, from_sockaddr_inet, hop_of, interface_alias, luid_value, map_query_error,
};
use super::{in_either_family, outlasts_the_splits, ServerHop, Upstream};
use crate::device::TunIdentity;
use crate::gateway::{GatewayError, RouteHop};
use crate::mib_table::ForwardTable;
use crate::net::metric::interface_row;
use crate::routing::RouteKey;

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

pub(super) fn has_default_route(tun: Option<&TunIdentity>) -> Result<bool, GatewayError> {
    has_default_route_among(tun.map(TunIdentity::luid), routes_to)
}

/// `routes` reads the routes that hold an unspecified address.
fn has_default_route_among(
    tun: Option<u64>,
    routes: impl Fn(IpAddr) -> Result<Vec<TableRoute>, GatewayError>,
) -> Result<bool, GatewayError> {
    in_either_family(|unspecified| Ok(best_default(&routes(unspecified)?, tun, unspecified).is_some()))
}

pub(super) fn enters_tun(dest: IpAddr, tun: &TunIdentity) -> Result<bool, GatewayError> {
    let route = best_route_row(dest, None)?;
    Ok(route.is_some_and(|(row, _)| luid_value(&row.InterfaceLuid) == tun.luid()))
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
        match interface_alias(best.luid, best.interface_index) {
            Ok(interface_alias) => {
                return Ok(Some(RouteHop {
                    next_hop: best.next_hop,
                    interface_index: best.interface_index,
                    interface_luid: best.luid,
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

/// The active table's routes to exactly `prefix`, whatever state their interfaces are in.
pub(crate) fn rows_to(prefix: IpNet) -> Result<Vec<RouteKey>, GatewayError> {
    let Some(table) = table_of(family_of(prefix.addr()))? else {
        return Ok(Vec::new());
    };
    let rows = table.rows().iter().filter(|row| prefix_of(row) == prefix);
    Ok(rows
        .map(|row| RouteKey {
            luid: luid_value(&row.InterfaceLuid),
            destination: prefix,
            next_hop: Some(from_sockaddr_inet(&row.NextHop)).filter(|hop| !hop.is_unspecified()),
        })
        .collect())
}

fn family_of(address: IpAddr) -> ADDRESS_FAMILY {
    match address {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    }
}

/// The family's routes; `None` when it has none.
fn table_of(family: ADDRESS_FAMILY) -> Result<Option<ForwardTable>, GatewayError> {
    ForwardTable::read(family)
        .map(Some)
        .or_else(|status| match map_query_error(status.0) {
            None => Ok(None),
            Some(e) => {
                warn!(status = status.0, "GetIpForwardTable2 failed");
                Err(e)
            }
        })
}

fn prefix_of(row: &MIB_IPFORWARD_ROW2) -> IpNet {
    let address = from_sockaddr_inet(&row.DestinationPrefix.Prefix);
    IpNet::new(address, row.DestinationPrefix.PrefixLength).expect("the kernel's prefix length fits its address family")
}

/// The routes that hold `dest` and whose interface carries traffic for its family.
fn routes_to(dest: IpAddr) -> Result<Vec<TableRoute>, GatewayError> {
    let family = family_of(dest);
    let Some(table) = table_of(family)? else {
        return Ok(Vec::new());
    };
    let mut routes = Vec::new();
    for row in table.rows() {
        let prefix = prefix_of(row);
        if !prefix.contains(&dest) {
            continue;
        }
        let interface = interface_row(luid_value(&row.InterfaceLuid), family).map_err(|status| {
            let interface_index = row.InterfaceIndex;
            let source = std::io::Error::from_raw_os_error(status.0 as i32);
            warn!(interface_index, error = %source, "GetIpInterfaceEntry failed");
            GatewayError::RouteQueryFailed { code: status.0, source }
        })?;
        // The interface has gone since the table was read, and its routes with it.
        let Some(interface) = interface else {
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
        luid: luid_value(&row.InterfaceLuid),
        interface_index: row.InterfaceIndex,
        prefix,
        next_hop: from_sockaddr_inet(&row.NextHop),
        metric: u64::from(row.Metric) + u64::from(interface.Metric),
    })
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
