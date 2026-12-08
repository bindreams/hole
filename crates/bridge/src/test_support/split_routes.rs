//! Hole's split routes, read back from macOS's own lookup, for the privileged lanes' Hole-state reads.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use tun_engine::test_utils::{lookup_route, RouteLookup};

use crate::proxy::TUN_SUBNET;

/// Ordinary addresses inside an IPv4 split on every platform, one in each half of the address space. Not `0.0.0.0`:
/// macOS answers `route get 0.0.0.0` from the default route.
pub(crate) const SPLIT_LOW_PROBE: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
pub(crate) const SPLIT_HIGH_PROBE: IpAddr = IpAddr::V4(Ipv4Addr::new(200, 1, 2, 3));

/// A split route Hole holds through its own TUN, or `None`. A split route that cannot be read counts as held, with the
/// cause: left-behind routes starve the control, so reading "nothing held" off a failed read would wait out a defect
/// as a network loss.
pub(crate) fn split_routes_held() -> Option<String> {
    [SPLIT_LOW_PROBE, SPLIT_HIGH_PROBE].into_iter().find_map(|dest| {
        split_route_held(dest)
            .unwrap_or_else(|why| Some(format!("the split route covering {dest} could not be read: {why}")))
    })
}

/// The route to `dest`, when it goes through a `utun` carrying `TUN_SUBNET`'s address, which is Hole's.
fn split_route_held(dest: IpAddr) -> Result<Option<String>, String> {
    let tun_addr = TUN_SUBNET.split('/').next().expect("TUN_SUBNET has an address part");
    let iface = match lookup_route(dest, None) {
        RouteLookup::Interface(iface) => iface,
        RouteLookup::NotInTable(_) => return Ok(None),
        RouteLookup::Unreadable(why) => return Err(why),
    };
    if !iface.starts_with("utun") || !utun_address_held(&iface, tun_addr)? {
        return Ok(None);
    }
    Ok(Some(format!(
        "the split route covering {dest}, through Hole's TUN {iface}"
    )))
}

/// Whether `iface` currently holds `addr`, per `ifconfig <iface>`; `Err` when `ifconfig` could not answer.
pub(crate) fn utun_address_held(iface: &str, addr: &str) -> Result<bool, String> {
    let output = Command::new("ifconfig")
        .arg(iface)
        .output()
        .map_err(|e| format!("ifconfig {iface} could not be spawned: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "ifconfig {iface} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        // `ifconfig` prints e.g. "	inet 10.255.0.1 netmask 0xffffff00 ..."
        let mut fields = line.split_whitespace();
        fields.next() == Some("inet") && fields.next() == Some(addr)
    }))
}
