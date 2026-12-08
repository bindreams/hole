//! Hole's split routes, read back from macOS's own lookup, for the privileged lanes' Hole-state reads.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::process::Command;

use crate::proxy::TUN_SUBNET;

/// Ordinary addresses inside each IPv4 split. Not the splits' base addresses: macOS answers `route get 0.0.0.0` from
/// the default route even while `0.0.0.0/1` wins for every real address in that half.
pub(crate) const SPLIT_LOW_PROBE: &str = "1.2.3.4";
pub(crate) const SPLIT_HIGH_PROBE: &str = "200.1.2.3";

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
fn split_route_held(dest: &str) -> Result<Option<String>, String> {
    let tun_addr = TUN_SUBNET.split('/').next().expect("TUN_SUBNET has an address part");
    let Some(iface) = route_lookup(dest)? else {
        return Ok(None);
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

/// The interface the kernel's own longest-prefix-match lookup picks for `dest`, per `route -n get <dest>`; `None`
/// when no route covers it, `Err` when `route(8)` could not answer. It exits 0 for a present and an absent destination
/// alike, so presence is its stdout's `interface:` line and absence its stderr's `not in table` (as `tun_engine`'s own
/// `prefix_route` reads it); anything else is no answer.
pub(crate) fn route_lookup(dest: &str) -> Result<Option<String>, String> {
    let output = Command::new("route")
        .args(["-n", "get", dest])
        .output()
        .map_err(|e| format!("route -n get {dest} could not be spawned: {e}"))?;
    if let Some(iface) = String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: "))
    {
        return Ok(Some(iface.to_owned()));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("not in table") {
        return Ok(None);
    }
    Err(format!(
        "route -n get {dest} reported neither an interface nor a confirmed absence (exit {}): {}",
        output.status,
        stderr.trim()
    ))
}
