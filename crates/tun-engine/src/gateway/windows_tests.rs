#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools
use super::*;
use crate::gateway::{uplink_ipv6, Ipv6Uplink};
use crate::routing::RouteId;
use crate::{RoutingError, GLOBAL_NET_STATE, TUN};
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

// The IPv6 decision ===================================================================================================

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

/// What `GetBestRoute2` answers for the uplink-scoped lookup of a global IPv6 destination.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// `NO_ERROR`, with this source address.
    Source(&'static str),
    /// `NO_ERROR`, with the source left zeroed (`AF_UNSPEC`).
    NoSource,
    /// The lookup failed with this status.
    Failed(WIN32_ERROR),
}

impl Answer {
    fn reaches(self) -> bool {
        let (status, source) = match self {
            Answer::Source(addr) => (NO_ERROR, to_sockaddr_inet(addr.parse().unwrap())),
            Answer::NoSource => (NO_ERROR, SOCKADDR_INET::default()),
            Answer::Failed(status) => (status, SOCKADDR_INET::default()),
        };
        routes_ipv6_from(status, &source)
    }
}

/// Answers that reach IPv6: a global source, and the site-local source the VM's uplink had at default (L14 1).
const ROUTED: &[Answer] = &[Answer::Source("2001:db8::5"), Answer::Source("fec0::1e80:9afa:1")];
/// Answers that reach nothing: a link-local or unspecified source, an IPv4 or absent one, a failed lookup.
const NOT_ROUTED: &[Answer] = &[
    Answer::Source("fe80::1"),
    Answer::Source("::"),
    Answer::Source("10.0.0.5"),
    Answer::NoSource,
    Answer::Failed(ERROR_NETWORK_UNREACHABLE),
    Answer::Failed(ERROR_NOT_FOUND),
];

type Table = Result<Vec<u64>, WIN32_ERROR>;

/// No interface but loopback, including the two statuses Microsoft documents as "no IPv6 interface" and "no IPv6
/// stack".
fn loopback_only() -> Vec<Table> {
    vec![
        Ok(vec![luid(LOOPBACK, 0)]),
        Ok(Vec::new()),
        Err(ERROR_NOT_FOUND),
        Err(ERROR_NOT_SUPPORTED),
    ]
}
/// Another interface has IPv6: an adapter, Hole's or another wintun adapter, or a tunnel interface.
fn with_adapter() -> Vec<Table> {
    vec![
        Ok(vec![luid(LOOPBACK, 0), luid(ETHERNET, 1)]),
        Ok(vec![luid(ETHERNET, 1)]),
        Ok(vec![luid(LOOPBACK, 0), luid(WINTUN, 3)]),
        Ok(vec![luid(LOOPBACK, 0), luid(TUNNEL, 2)]),
    ]
}
/// A table read that failed for an undocumented reason.
fn unreadable() -> Vec<Table> {
    vec![Err(ERROR_NOT_ENOUGH_MEMORY), Err(ERROR_INVALID_PARAMETER)]
}
fn every_table() -> Vec<Table> {
    [loopback_only(), with_adapter(), unreadable()].concat()
}
fn readable_tables() -> Vec<Table> {
    [loopback_only(), with_adapter()].concat()
}

/// The reading the uplink should get; the value of `DisabledComponents` comes from the row.
#[derive(Debug, Clone, Copy)]
enum Uplink {
    StackUnavailable,
    NativeOff { reaches_now: bool },
    LoopbackOnly,
    NoRouteNow,
    Routed,
}

/// What a refused IPv6 split puts in the toast.
#[derive(Debug, Clone, Copy)]
enum Toast {
    /// The command's own error.
    Command,
    NativeOff,
    LoopbackOnly,
}

struct Row {
    case: &'static str,
    values: &'static [Result<u32, WIN32_ERROR>],
    tables: fn() -> Vec<Table>,
    answers: &'static [&'static [Answer]],
    uplink: Uplink,
    v6_fatal: bool,
    toast: Toast,
}

const NATIVE_OFF_VALUES: &[Result<u32, WIN32_ERROR>] =
    &[Ok(DISABLE_NATIVE), Ok(DISABLE_NATIVE | PREFER_IPV4), Ok(0x1E)];
/// Values that leave an adapter its IPv6, or have not taken effect yet.
const ADAPTER_VALUES: &[Result<u32, WIN32_ERROR>] = &[
    ABSENT,
    Ok(0),
    Ok(DISABLE_TUNNEL),
    Ok(PREFER_IPV4),
    Ok(0xEE),
    Ok(DISABLE_NATIVE_AND_TUNNEL),
    Ok(DISABLE_ALL),
];
const UNREADABLE_VALUES: &[Result<u32, WIN32_ERROR>] = &[Err(ERROR_ACCESS_DENIED), Err(ERROR_UNSUPPORTED_TYPE)];

/// A case marked "VM" was measured on the installed product (reports L14, L12j and L12k, conditions numbered there).
/// The rest follow from `DisabledComponents` taking effect only at a restart.
const ROWS: &[Row] = &[
    Row {
        case: "IPv6 off everywhere, in effect (VM: L14 4, L12j 2, L12k 3): connects without the IPv6 splits",
        values: &[Ok(DISABLE_ALL), Ok(DISABLE_NATIVE_AND_TUNNEL), Ok(u32::MAX)],
        tables: loopback_only,
        answers: &[ROUTED, NOT_ROUTED],
        uplink: Uplink::StackUnavailable,
        v6_fatal: false,
        toast: Toast::Command,
    },
    Row {
        case:
            "IPv6 off on native interfaces only (VM: L12j 4, L12k 2), whatever the table: a tunnel interface keeps it",
        values: NATIVE_OFF_VALUES,
        tables: every_table,
        answers: &[NOT_ROUTED],
        uplink: Uplink::NativeOff { reaches_now: false },
        v6_fatal: true,
        toast: Toast::NativeOff,
    },
    Row {
        case: "IPv6 off on native interfaces only, written and not applied: the uplink still reaches IPv6",
        values: NATIVE_OFF_VALUES,
        tables: with_adapter,
        answers: &[ROUTED],
        uplink: Uplink::NativeOff { reaches_now: true },
        v6_fatal: true,
        toast: Toast::NativeOff,
    },
    Row {
        case: "only loopback has IPv6 and the value does not explain it: 0xFF deleted without a restart (VM: L12k 4), \
               or IPv6 unbound from every adapter (VM: L12j 3)",
        values: &[ABSENT, Ok(0), Ok(DISABLE_TUNNEL), Ok(PREFER_IPV4), Ok(0xEE)],
        tables: loopback_only,
        answers: &[NOT_ROUTED],
        uplink: Uplink::LoopbackOnly,
        v6_fatal: true,
        toast: Toast::LoopbackOnly,
    },
    Row {
        case: "only loopback has IPv6, yet the uplink reaches IPv6: the two reads disagree",
        values: &[ABSENT, Ok(PREFER_IPV4)],
        tables: loopback_only,
        answers: &[ROUTED],
        uplink: Uplink::Routed,
        v6_fatal: true,
        toast: Toast::Command,
    },
    Row {
        case: "an adapter has IPv6 and the uplink reaches IPv6 (VM: default, L14 1, L12j 1, L12k 1 and 5), whatever \
               value is not applied yet",
        values: ADAPTER_VALUES,
        tables: with_adapter,
        answers: &[ROUTED],
        uplink: Uplink::Routed,
        v6_fatal: true,
        toast: Toast::Command,
    },
    Row {
        case: "an adapter has IPv6 and the uplink reaches none now, a link-local source among them: a route can appear",
        values: ADAPTER_VALUES,
        tables: with_adapter,
        answers: &[NOT_ROUTED],
        uplink: Uplink::NoRouteNow,
        v6_fatal: true,
        toast: Toast::Command,
    },
    Row {
        case: "DisabledComponents unreadable or not a DWORD: no proof of anything, fails closed",
        values: UNREADABLE_VALUES,
        tables: readable_tables,
        answers: &[NOT_ROUTED],
        uplink: Uplink::NoRouteNow,
        v6_fatal: true,
        toast: Toast::Command,
    },
    Row {
        case: "DisabledComponents unreadable, the uplink reaches IPv6",
        values: UNREADABLE_VALUES,
        tables: readable_tables,
        answers: &[ROUTED],
        uplink: Uplink::Routed,
        v6_fatal: true,
        toast: Toast::Command,
    },
    Row {
        case: "the table unreadable: no proof that IPv6 is off, fails closed",
        values: &[ABSENT, Ok(DISABLE_ALL), Ok(PREFER_IPV4)],
        tables: unreadable,
        answers: &[NOT_ROUTED],
        uplink: Uplink::NoRouteNow,
        v6_fatal: true,
        toast: Toast::Command,
    },
];

/// The `::/1` add refused, command 4 of 5, as an install reports it.
fn refused() -> crate::RouteCommandError {
    crate::sim::refused_route_command(3, 5)
}

/// `DisabledComponents` as a toast names it.
fn named(value: Option<u32>) -> String {
    value.map_or("not set".to_owned(), |value| format!("0x{value:X}"))
}

/// The toast text of a refused IPv6 split, after the bridge's "route setup failed: ".
fn toast(kind: Toast, disabled_components: Option<u32>) -> String {
    match kind {
        Toast::Command => format!("route setup failed: {}", refused()),
        Toast::NativeOff => format!(
            "Windows is set to turn IPv6 off on network adapters but not on tunnel adapters (DisabledComponents is {} \
             in HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters). With that setting Hole's adapter \
             cannot carry IPv6, and a tunnel adapter outside Hole can. Set DisabledComponents to 0xFF to turn IPv6 off \
             everywhere, or delete it, then restart Windows: Windows applies the setting only when it starts.",
            named(disabled_components)
        ),
        Toast::LoopbackOnly => format!(
            "IPv6 is not available on any network adapter, but Windows is not set to turn IPv6 off everywhere \
             (DisabledComponents is {}). If you changed this setting, restart Windows. Otherwise set DisabledComponents \
             to 0xFF in HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters and restart, or turn IPv6 back \
             on for your network adapter.",
            named(disabled_components)
        ),
    }
}

/// From what Windows reports (`DisabledComponents`, the IPv6 interface table, the uplink's route lookup) to what a
/// refused route add does to the start: whether it is fatal, and the error and toast it gives. Every mismatch is
/// collected, so one run shows each row and check that fails.
#[skuld::test]
fn the_ipv6_decision_from_what_windows_reports_to_the_toast() {
    // (row, check) -> (how many combinations failed it, the first of them).
    let mut failures = std::collections::BTreeMap::<(&str, String), (usize, String)>::new();
    let mut checked = 0usize;
    for row in ROWS {
        for &value in row.values {
            let disabled_components = value.ok();
            for table in (row.tables)() {
                for &answer in row.answers.iter().copied().flatten() {
                    checked += 1;
                    let at = format!("DisabledComponents {value:x?}, table {table:x?}, {answer:?}");
                    let mut check = |ok: bool, what: String, detail: String| {
                        if !ok {
                            let entry = failures
                                .entry((row.case, what))
                                .or_insert((0, format!("{at}: {detail}")));
                            entry.0 += 1;
                        }
                    };
                    let uplink = uplink_ipv6(host_ipv6_from(table.clone(), value), || answer.reaches());
                    let expected = match row.uplink {
                        Uplink::StackUnavailable => Ipv6Uplink::StackUnavailable,
                        Uplink::NativeOff { reaches_now } => Ipv6Uplink::NativeOff {
                            disabled_components: disabled_components.unwrap(),
                            reaches_now,
                        },
                        Uplink::LoopbackOnly => Ipv6Uplink::LoopbackOnly { disabled_components },
                        Uplink::NoRouteNow => Ipv6Uplink::NoRouteNow,
                        Uplink::Routed => Ipv6Uplink::Routed,
                    };
                    check(
                        uplink == expected,
                        "uplink reading".into(),
                        format!("got {uplink:?}, expected {expected:?}"),
                    );
                    // What the DNS forwarder's IPv6 upstream and the IPv6 bypass read.
                    let reaches = match row.uplink {
                        Uplink::StackUnavailable => false,
                        Uplink::NativeOff { reaches_now } => reaches_now,
                        Uplink::LoopbackOnly => false,
                        Uplink::NoRouteNow => false,
                        Uplink::Routed => true,
                    };
                    check(
                        uplink.reaches_now() == reaches,
                        format!("reaches IPv6 now is {reaches}"),
                        format!("{uplink:?}"),
                    );

                    for id in [RouteId::SplitV4Low, RouteId::SplitV4High, RouteId::ServerBypass] {
                        check(id.add_is_fatal(uplink), format!("{id:?} fatal"), format!("{uplink:?}"));
                        let error = id.add_failure(uplink, refused());
                        check(
                            error.redacted() == toast(Toast::Command, None),
                            format!("{id:?} toast"),
                            format!("{error:?}"),
                        );
                    }
                    for id in [RouteId::SplitV6Low, RouteId::SplitV6High] {
                        check(
                            id.add_is_fatal(uplink) == row.v6_fatal,
                            format!("{id:?} fatal is {}", row.v6_fatal),
                            format!("{uplink:?}"),
                        );
                        let error = id.add_failure(uplink, refused());
                        let variant = match (row.toast, &error) {
                            (Toast::Command, RoutingError::RouteSetup(_)) => true,
                            (
                                Toast::NativeOff,
                                RoutingError::Ipv6NativeOff {
                                    disabled_components: v, ..
                                },
                            ) => Some(*v) == disabled_components,
                            (
                                Toast::LoopbackOnly,
                                RoutingError::Ipv6LoopbackOnly {
                                    disabled_components: v, ..
                                },
                            ) => *v == disabled_components,
                            _ => false,
                        };
                        check(
                            variant,
                            format!("{id:?} error is {:?}", row.toast),
                            format!("{error:?}"),
                        );
                        let expected = toast(row.toast, disabled_components);
                        let got = error.redacted();
                        check(
                            got == expected,
                            format!("{id:?} toast"),
                            format!("got {got:?}, expected {expected:?}"),
                        );
                    }
                }
            }
        }
    }
    let report: Vec<String> = failures
        .iter()
        .map(|((case, what), (count, first))| format!("- {case}\n  {what}: {count} failed, first: {first}"))
        .collect();
    assert!(
        report.is_empty(),
        "{} of {checked} combinations checked:\n{}",
        report.len(),
        report.join("\n")
    );
}

// The reads, on this host =============================================================================================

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
