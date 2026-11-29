#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools
use super::*;
use crate::{GLOBAL_NET_STATE, TUN};
use std::net::{IpAddr, Ipv4Addr};
use windows::core::HSTRING;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_HOST_UNREACHABLE, ERROR_INVALID_NETNAME, ERROR_INVALID_PARAMETER,
    ERROR_NETWORK_UNREACHABLE, ERROR_NOT_ENOUGH_MEMORY, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, ERROR_UNSUPPORTED_TYPE,
};
use windows::Win32::System::Registry::{
    RegDeleteTreeW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
};

// Oracle ==============================================================================================================

/// The route object `Find-NetRoute` reports for a destination.
struct OracleRoute {
    if_index: u32,
    next_hop: String,
}

/// Ask Windows itself where a destination routes.
///
/// `Find-NetRoute` is the cmdlet wrapper over the OS's own best-route lookup, so
/// it is an independent *implementation* of the selection rather than a
/// reimplementation of the *policy* — sorting `Get-NetRoute` by metric in
/// PowerShell would be the latter, and reimplementing route selection outside
/// the OS is the mistake the `default-net` lookup made. It proves we read the
/// right fields off the right row; it cannot prove the selection itself.
///
/// It emits TWO objects: the source `NetIPAddress` (no `DestinationPrefix`) and
/// the `NetRoute`. Taking `[0]` would silently take the wrong one, so the route
/// is identified by having a `DestinationPrefix`.
fn find_net_route(dest: &str) -> Option<OracleRoute> {
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         try {{ Find-NetRoute -RemoteIPAddress {dest} | \
         Select-Object ifIndex,NextHop,DestinationPrefix | ConvertTo-Json -Depth 4 }} \
         catch {{ '[]' }}"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .expect("powershell must be runnable");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or(serde_json::Value::Null);

    // A single result comes back as an object, several as an array.
    let rows: Vec<&serde_json::Value> = match &parsed {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(_) => vec![&parsed],
        _ => vec![],
    };
    rows.into_iter()
        .find(|r| !r["DestinationPrefix"].is_null())
        .map(|r| OracleRoute {
            if_index: r["ifIndex"].as_u64().expect("ifIndex is a number") as u32,
            next_hop: r["NextHop"].as_str().unwrap_or("0.0.0.0").to_string(),
        })
}

fn get_netadapter_name(if_index: u32) -> Option<String> {
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         try {{ (Get-NetAdapter -IncludeHidden -InterfaceIndex {if_index}).Name }} catch {{ '' }}"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .expect("powershell must be runnable");
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!name.is_empty()).then_some(name)
}

// Error mapping =======================================================================================================

/// The three-way split is the whole point: a reachability answer must not
/// render as "Could not read the system routing table". `GetBestRoute2` really
/// does return all of these — `ERROR_HOST_UNREACHABLE` for a destination with no
/// path, `ERROR_NOT_FOUND` for a family with no routes at all.
#[skuld::test]
fn map_query_error_separates_reachability_from_query_failure() {
    for code in [ERROR_NETWORK_UNREACHABLE, ERROR_HOST_UNREACHABLE, ERROR_NOT_FOUND] {
        assert!(
            map_query_error(code.0).is_none(),
            "{code:?} is a reachability answer, not a query failure"
        );
    }

    for code in [ERROR_INVALID_PARAMETER, ERROR_INVALID_NETNAME, ERROR_ACCESS_DENIED] {
        let mapped = map_query_error(code.0).unwrap_or_else(|| panic!("{code:?} must map to an error"));
        assert!(
            matches!(mapped, GatewayError::RouteQueryFailed { code: c, .. } if c == code.0),
            "{code:?} must carry its raw code for bridge.log, got {mapped:?}"
        );
    }

    // An unlisted code falls through to the query-failure bucket: a real
    // diagnostic beats a wrong reassurance, and `code` keeps it identifiable.
    let mapped = map_query_error(0xDEAD).expect("an unanticipated code is a query failure");
    assert!(matches!(mapped, GatewayError::RouteQueryFailed { code: 0xDEAD, .. }));
}

// Real-OS agreement ===================================================================================================

/// Asserted for BOTH a routable address and `0.0.0.0` — the latter is the value
/// production actually queries (`get_default_gateway_info`), so the load-bearing
/// assumption is exercised rather than assumed.
///
/// `gateway_global_net_state_` prefix + `GLOBAL_NET_STATE`: reads the REAL
/// host routing table twice (once through `best_route`, once — after a
/// `powershell` cold start — through `Find-NetRoute`), with nothing holding
/// it still in between. Unserialized, a concurrent elevated-lane test in
/// another binary that installs/removes `hole-tun`'s split routes could
/// change the answer between the two reads and fail this test for a reason
/// that has nothing to do with `best_route` itself.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_best_route_agrees_with_find_netroute() {
    // `find_net_route`'s script catches every PowerShell terminating error —
    // "no route" (a real answer) alike with "Find-NetRoute unavailable" or
    // any other cmdlet fault (not a real answer) — as the same `[]`. Both
    // `1.1.1.1` and `0.0.0.0` resolve to a route on any healthy host, so if
    // the oracle never once returns `Some` across both, that is the oracle
    // failing to answer, not two hosts genuinely lacking any route.
    let mut oracle_answered = 0usize;
    for dest_str in ["1.1.1.1", "0.0.0.0"] {
        let dest: IpAddr = dest_str.parse().unwrap();
        let ours = best_route(dest).expect("route lookup must not fail on a healthy host");

        match find_net_route(dest_str) {
            None => assert!(
                ours.is_none(),
                "oracle found no route to {dest_str} but best_route returned {ours:?}"
            ),
            Some(oracle) => {
                oracle_answered += 1;
                let hop = ours.unwrap_or_else(|| panic!("oracle found a route to {dest_str}, best_route did not"));
                assert_eq!(
                    hop.interface_index, oracle.if_index,
                    "interface index disagrees for {dest_str}"
                );
                assert_eq!(
                    hop.next_hop.to_string(),
                    oracle.next_hop,
                    "next hop disagrees for {dest_str}"
                );
            }
        }
    }
    assert!(
        oracle_answered > 0,
        "Find-NetRoute never returned a real route for either destination — the oracle is broken, not this host"
    );
}

/// The alias is not cosmetic: the system-DNS capture keys on it, and
/// `bridge-routes.json` names the uplink by it. A silent change there breaks
/// both at once.
///
/// `gateway_global_net_state_` prefix + `GLOBAL_NET_STATE`: reads the REAL
/// host routing table, same race as
/// `gateway_global_net_state_best_route_agrees_with_find_netroute` above —
/// see that test's doc.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_interface_alias_matches_get_netadapter_name() {
    let mut checked = 0usize;
    if let Some(hop) = best_route(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).expect("lookup must not fail") {
        // Skipped when the upstream is not a Get-NetAdapter object (e.g. a
        // loopback/tunnel pseudo-interface) — nothing independent to compare
        // against.
        if let Some(expected) = get_netadapter_name(hop.interface_index) {
            assert_eq!(hop.interface_alias, expected);
            checked += 1;
        }
    }
    // Both `if let`s above are real skip conditions on SOME hosts, but a
    // developer box or CI runner always has a default route through a real NIC:
    // if neither ever ran, the oracle query broke, not the environment.
    assert!(
        checked > 0,
        "no default route through a real NIC was found to compare against — the oracle is broken, not this host"
    );
}

// Host IPv6 ===========================================================================================================

/// A LUID as IP Helper packs it: the interface type in the top 16 bits, the per-type index below the 24 reserved bits.
fn luid(if_type: u32, net_luid_index: u64) -> u64 {
    (u64::from(if_type) << 48) | (net_luid_index << 24)
}

/// `IF_TYPE_SOFTWARE_LOOPBACK`, `IF_TYPE_ETHERNET_CSMACD`, `IF_TYPE_PROP_VIRTUAL` (wintun) and `IF_TYPE_TUNNEL`, as
/// `ifdef.h` numbers them.
const LOOPBACK: u32 = 24;
const ETHERNET: u32 = 6;
const WINTUN: u32 = 53;
const TUNNEL: u32 = 131;

/// `DisabledComponents` values, from Microsoft's "Configure IPv6 for advanced users" (KB 929852).
const DISABLE_ALL: u32 = 0xFF;
const DISABLE_NATIVE_AND_TUNNEL: u32 = 0x11;
const DISABLE_NATIVE: u32 = 0x10;
const DISABLE_TUNNEL: u32 = 0x01;
const PREFER_IPV4: u32 = 0x20;
/// No `DisabledComponents` value: Windows's default, IPv6 on.
const ABSENT: Result<u32, WIN32_ERROR> = Err(ERROR_FILE_NOT_FOUND);

/// `DisabledComponents=0xFF` after a restart, measured in a VM: loopback is the host's only IPv6 IP interface.
#[skuld::test]
fn a_host_with_ipv6_disabled_reads_disabled() {
    for value in [DISABLE_ALL, DISABLE_NATIVE_AND_TUNNEL, u32::MAX] {
        for table in [
            Ok(vec![luid(LOOPBACK, 0)]),
            Ok(Vec::new()),
            Err(ERROR_NOT_FOUND),
            Err(ERROR_NOT_SUPPORTED),
        ] {
            assert_eq!(
                host_ipv6_from(table.clone(), Ok(value)),
                HostIpv6::Disabled,
                "DisabledComponents {value:#x}, table {table:?}"
            );
        }
    }
}

/// `DisabledComponents=0x10` after a restart, measured in a VM: IPv6 is off on native interfaces, Hole's adapter among
/// them, and on for tunnel interfaces. The value decides alone: a tunnel interface holding IPv6 is in the table too.
#[skuld::test]
fn a_host_with_ipv6_off_on_native_interfaces_only_reads_native_off() {
    for value in [DISABLE_NATIVE, DISABLE_NATIVE | PREFER_IPV4, 0x1E] {
        for table in [
            Ok(vec![luid(LOOPBACK, 0)]),
            Ok(vec![luid(LOOPBACK, 0), luid(TUNNEL, 2)]),
            Err(ERROR_NOT_FOUND),
            Err(ERROR_NOT_ENOUGH_MEMORY),
        ] {
            assert_eq!(
                host_ipv6_from(table.clone(), Ok(value)),
                HostIpv6::NativeOff {
                    disabled_components: value
                },
                "DisabledComponents {value:#x}, table {table:?}"
            );
        }
    }
}

/// Loopback is the only IPv6 interface, but `DisabledComponents` does not turn IPv6 off: the value changed since the
/// restart that put it in effect (or IPv6 is unbound from every adapter). An adapter can gain IPv6 during the session.
#[skuld::test]
fn a_host_with_no_ipv6_interface_that_the_registry_does_not_explain_reads_restart_pending() {
    for (value, disabled_components) in [
        (ABSENT, None),
        (Ok(0), Some(0)),
        (Ok(DISABLE_TUNNEL), Some(DISABLE_TUNNEL)),
        (Ok(PREFER_IPV4), Some(PREFER_IPV4)),
        (Ok(0xEE), Some(0xEE)),
    ] {
        for table in [
            Ok(vec![luid(LOOPBACK, 0)]),
            Ok(Vec::new()),
            Err(ERROR_NOT_FOUND),
            Err(ERROR_NOT_SUPPORTED),
        ] {
            assert_eq!(
                host_ipv6_from(table.clone(), value),
                HostIpv6::RestartPending { disabled_components },
                "DisabledComponents {value:x?}, table {table:?}"
            );
        }
    }
}

/// A `DisabledComponents` that could not be read, or is not a DWORD, is no proof that IPv6 is off, nor that it changed.
#[skuld::test]
fn a_failed_registry_read_reads_enabled() {
    for status in [ERROR_ACCESS_DENIED, ERROR_UNSUPPORTED_TYPE] {
        for table in [Ok(vec![luid(LOOPBACK, 0)]), Ok(vec![luid(ETHERNET, 1)])] {
            assert_eq!(
                host_ipv6_from(table.clone(), Err(status)),
                HostIpv6::Enabled,
                "{status:?}, table {table:?}"
            );
        }
    }
}

/// Any interface but loopback holding IPv6, the uplink or not, routed or not, means IPv6 can leave this host. With
/// `DisabledComponents` set to turn it off, that is a host not restarted since.
#[skuld::test]
fn a_host_with_any_other_ipv6_interface_reads_enabled() {
    for other in [luid(ETHERNET, 1), luid(WINTUN, 3)] {
        for value in [ABSENT, Ok(0), Ok(DISABLE_TUNNEL), Ok(PREFER_IPV4), Ok(DISABLE_ALL)] {
            assert_eq!(
                host_ipv6_from(Ok(vec![luid(LOOPBACK, 0), other]), value),
                HostIpv6::Enabled,
                "LUID {other:#x}, DisabledComponents {value:x?}"
            );
            assert_eq!(
                host_ipv6_from(Ok(vec![other]), value),
                HostIpv6::Enabled,
                "LUID {other:#x} alone, DisabledComponents {value:x?}"
            );
        }
    }
}

/// A table that could not be read is no proof that IPv6 is off: the read fails closed.
#[skuld::test]
fn a_failed_table_read_reads_enabled() {
    for status in [ERROR_NOT_ENOUGH_MEMORY, ERROR_INVALID_PARAMETER] {
        for value in [Ok(DISABLE_ALL), ABSENT] {
            assert_eq!(
                host_ipv6_from(Err(status), value),
                HostIpv6::Enabled,
                "{status:?}, DisabledComponents {value:x?}"
            );
        }
    }
}

/// A scratch key under `HKCU\Software`, deleted with everything in it when dropped.
struct ScratchKey(String);
impl ScratchKey {
    fn new() -> Self {
        Self(format!(
            r"Software\hole-tests\tun-engine-gateway-{}",
            std::process::id()
        ))
    }
    fn set(&self, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) {
        // SAFETY: `data` is live for `data.len()` bytes.
        let status = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                &HSTRING::from(&self.0),
                &HSTRING::from(name),
                kind.0,
                Some(data.as_ptr().cast()),
                data.len() as u32,
            )
        };
        assert_eq!(status, NO_ERROR, "HARNESS: RegSetKeyValueW {name}");
    }
}
impl Drop for ScratchKey {
    fn drop(&mut self) {
        // SAFETY: a predefined root key and a live wide string.
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(&self.0)) };
        assert!(
            status == NO_ERROR || status == ERROR_FILE_NOT_FOUND || std::thread::panicking(),
            "HARNESS: RegDeleteTreeW: {status:?}"
        );
    }
}

/// The registry read through which `DisabledComponents` is read, on a key this test owns.
#[skuld::test]
fn a_registry_dword_reads_as_its_number_and_anything_else_as_an_error() {
    let key = ScratchKey::new();
    assert_eq!(
        registry_dword(HKEY_CURRENT_USER, &key.0, "V"),
        Err(ERROR_FILE_NOT_FOUND),
        "no key"
    );
    key.set("Other", REG_DWORD, &1u32.to_le_bytes());
    assert_eq!(
        registry_dword(HKEY_CURRENT_USER, &key.0, "V"),
        Err(ERROR_FILE_NOT_FOUND),
        "no value"
    );
    key.set("V", REG_DWORD, &0xFFu32.to_le_bytes());
    assert_eq!(registry_dword(HKEY_CURRENT_USER, &key.0, "V"), Ok(0xFF));
    let text: Vec<u8> = "255\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    key.set("V", REG_SZ, &text);
    assert_eq!(
        registry_dword(HKEY_CURRENT_USER, &key.0, "V"),
        Err(ERROR_UNSUPPORTED_TYPE),
        "a string"
    );
}

/// The interface index of every IPv6 IP interface `Get-NetIPInterface` lists, the cmdlet over the same OS table.
fn get_netipinterface_ipv6_indices() -> std::collections::BTreeSet<u32> {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "$ErrorActionPreference='Stop'; (Get-NetIPInterface -AddressFamily IPv6).ifIndex",
        ])
        .output()
        .expect("powershell must be runnable");
    assert!(out.status.success(), "Get-NetIPInterface failed: {out:?}");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| line.trim().parse().expect("ifIndex is a number"))
        .collect()
}

/// `gateway_global_net_state_` prefix + `GLOBAL_NET_STATE`: reads the host's IPv6 interface table twice, and a
/// concurrent test that creates a TUN would change it in between.
#[skuld::test(labels = [GLOBAL_NET_STATE], serial = TUN)]
fn gateway_global_net_state_ipv6_interface_read_agrees_with_get_netipinterface() {
    let ours: std::collections::BTreeSet<u32> = ipv6_interface_luids()
        .expect("the IPv6 interface table must be readable on a healthy host")
        .into_iter()
        .map(|l| {
            crate::device::identity::luid_index(l)
                .expect("ConvertInterfaceLuidToIndex")
                .expect("a listed LUID names an interface")
        })
        .collect();
    let oracle = get_netipinterface_ipv6_indices();
    assert!(
        !oracle.is_empty(),
        "precondition: Get-NetIPInterface lists IPv6 interfaces (loopback at least)"
    );
    assert_eq!(ours, oracle);
}
