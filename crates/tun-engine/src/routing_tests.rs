use std::cell::{Cell, RefCell};
use std::mem::ManuallyDrop;
use std::net::IpAddr;
// `Ipv4Addr` is only reachable from `on_link_gw`, itself `cfg(windows)`.
#[cfg(target_os = "windows")]
use smoltcp::wire::{IpAddress, IpCidr};
#[cfg(target_os = "windows")]
use std::net::Ipv4Addr;

use super::state::{self, RouteState, STATE_FILE_NAME};
use super::*;

// Helpers =============================================================================================================

fn command_failure(failure: SetupFailure) -> RouteCommandError {
    match failure {
        SetupFailure::Command { error, .. } => error,
        other => panic!("expected a failed command, got: {other}"),
    }
}

fn save_record(dir: &Path, record: &RouteState, owner: Option<(u32, u32)>) -> Result<(), StoreError> {
    state::write(&state::file(dir), record, owner)
}

fn load_record(dir: &Path) -> Option<RouteState> {
    match state::read(&state::file(dir)) {
        state::Found::Records(record) => Some(record),
        state::Found::Nothing | state::Found::Unreadable { .. } => None,
    }
}

fn ipv4_server() -> IpAddr {
    "1.2.3.4".parse().unwrap()
}

fn ipv6_server() -> IpAddr {
    "2001:db8::1".parse().unwrap()
}

fn ipv4_gateway() -> IpAddr {
    "192.168.1.1".parse().unwrap()
}

/// A router's link-local address, as an IPv6 default route names it.
fn ipv6_gateway() -> IpAddr {
    "fe80::1".parse().unwrap()
}

fn gateway_info(gateway_ip: IpAddr, interface_name: &str, ipv6: Ipv6Uplink) -> GatewayInfo {
    GatewayInfo {
        gateway_ip,
        next_hop: gateway::NextHop::Via(gateway_ip),
        interface_name: interface_name.into(),
        interface_luid: luid_of(interface_name),
        interface_index: index_of(interface_name),
        ipv6,
    }
}

/// The ordinary upstream: IPv4 gateway, `en0`, IPv6 reachable — so every setup
/// command is fatal.
fn ipv4_gw() -> GatewayInfo {
    gateway_info(ipv4_gateway(), "en0", Ipv6Uplink::Routed)
}

/// An uplink on a host with no IPv6 stack: IPv4 gateway, `en0`. Its IPv6 splits are not fatal.
fn no_ipv6_stack_gw() -> GatewayInfo {
    gateway_info(ipv4_gateway(), "en0", Ipv6Uplink::StackUnavailable)
}

/// An uplink with no IPv6 route yet, on a host whose IPv6 stack works: IPv4 gateway, `en0`.
fn no_ipv6_route_gw() -> GatewayInfo {
    gateway_info(ipv4_gateway(), "en0", Ipv6Uplink::NoRouteNow)
}

/// The route to an IPv6 server: through an IPv6 router on `en0`, as `upstream_route` resolves it for that server.
fn ipv6_gw() -> GatewayInfo {
    gateway_info(ipv6_gateway(), "en0", Ipv6Uplink::Routed)
}

/// An on-link upstream: no gateway, `en0`, IPv6 reachable. `gateway_ip` stays
/// the unspecified address — same representation `classify_hop` produces —
/// so a test asserting the on-link path is not silently keyed on a real
/// address instead of `next_hop`.
///
/// `cfg(windows)`: its only caller is the interface-scoped-bypass test below,
/// itself `cfg(windows)` — macOS has no on-link IPv4 bypass form to test.
#[cfg(target_os = "windows")]
fn on_link_gw() -> GatewayInfo {
    GatewayInfo {
        gateway_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        next_hop: gateway::NextHop::OnLink,
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        interface_index: index_of("en0"),
        ipv6: Ipv6Uplink::Routed,
    }
}

/// An on-link route to an IPv6 server: no router, `en0`.
#[cfg(target_os = "windows")]
fn on_link_v6_gw() -> GatewayInfo {
    GatewayInfo {
        gateway_ip: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        next_hop: gateway::NextHop::OnLink,
        ..on_link_gw()
    }
}

/// The record of a session to `ipv4_server()` through `ipv4_gateway()` on `en0`, naming `installed`.
fn session_state(installed: Vec<RouteId>) -> RouteState {
    RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed,
        stale: Vec::new(),
    }
}

/// The interface index each interface a test names has. On Windows its LUID is stated as the same number.
pub(super) fn index_of(name: &str) -> u32 {
    match name {
        "en0" => 6,
        "en1" => 7,
        "Wi-Fi" => 8,
        "Wi-Fi Direct" => 9,
        "hole-tun" => 10,
        "hole-tun-old" => 11,
        "utun7" => 12,
        "utun9" => 13,
        "hole-tun-from-state" => 14,
        "en-gone-99" => 98,
        "hole-tun-gone-99" => 99,
        other => panic!("HARNESS: no index stated for {other}"),
    }
}

/// The LUID the record keeps for interface `name`. Zero on macOS, as production writes there: it has no LUID.
pub(super) fn luid_of(name: &str) -> u64 {
    if cfg!(target_os = "windows") {
        u64::from(index_of(name))
    } else {
        0
    }
}

/// The opened TUN device named `alias`.
pub(super) fn tun(alias: &str) -> crate::device::TunIdentity {
    crate::device::TunIdentity::synthetic(luid_of(alias), alias)
}

/// A route operation as words, for the text assertions below: the program and `route(8)`'s arguments on macOS.
#[cfg(target_os = "macos")]
pub(super) fn words(op: &RouteOp) -> Vec<String> {
    std::iter::once("route".to_string())
        .chain(op.args.iter().cloned())
        .collect()
}

/// A route operation as words, for the text assertions below: the prefix, the interface's LUID and the next hop on
/// Windows.
#[cfg(target_os = "windows")]
pub(super) fn words(op: &RouteOp) -> Vec<String> {
    let mut words = vec![op.destination.to_string(), format!("luid={}", op.luid)];
    words.extend(op.next_hop.map(|hop| format!("nexthop={hop}")));
    words
}

/// A distinct operation per `n`, for tests of the loops, which never read what an op names.
#[cfg(target_os = "macos")]
fn numbered_op(n: u8) -> RouteOp {
    RouteOp {
        args: vec![format!("cmd{n}")],
    }
}

/// A distinct operation per `n`, for tests of the loops, which never read what an op names.
#[cfg(target_os = "windows")]
fn numbered_op(n: u8) -> RouteOp {
    RouteOp {
        luid: luid_of("hole-tun"),
        destination: IpCidr::new(IpAddress::v4(10, 0, 0, n), 32),
        next_hop: None,
    }
}

/// The `n` of a [`numbered_op`].
fn number_of(op: &RouteOp) -> u8 {
    (0..=u8::MAX)
        .find(|n| numbered_op(*n) == *op)
        .unwrap_or_else(|| panic!("HARNESS: {op:?} is not a numbered op"))
}

/// A delete runner that answers by the words of each command, for tests that state each command's outcome by them.
pub(super) fn by_words<F>(answer: F) -> impl Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure> + Copy
where
    F: Fn(&[String], BestEffortPhase) -> Result<(), CommandFailure> + Copy,
{
    move |cmd: &RouteCommand, phase| answer(&words(&cmd.op), phase)
}

fn argvs(cmds: &[SetupCommand]) -> Vec<Vec<String>> {
    cmds.iter().map(|c| words(&c.op)).collect()
}

fn is_ipv6_split(cmd: &SetupCommand) -> bool {
    words(&cmd.op).iter().any(|arg| arg == "::/1" || arg == "8000::/1")
}

/// The setup commands' words, for the string-oracle assertions below.
fn setup_argv(tun_name: &str, server_ip: IpAddr, gateway: &GatewayInfo) -> Vec<Vec<String>> {
    argvs(&build_setup_commands(&tun(tun_name), server_ip, gateway))
}

/// The deletes the two guards of a session recorded as `record` issue, each confirmed: the splits guard's, then the
/// bypass guard's.
fn guard_deletes(record: RouteState) -> (Vec<RouteOp>, Vec<RouteOp>) {
    let tmp = tempfile::tempdir().unwrap();
    // Disarmed: the guards' drops would issue real route commands for anything still recorded.
    let mut routes = ManuallyDrop::new(InstalledRoutes::over(
        Arc::new(state::file(tmp.path())),
        None,
        record,
        Vec::new(),
    ));
    fn issue(
        seen: &RefCell<Vec<RouteOp>>,
    ) -> impl Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure> + '_ {
        move |cmd, _| {
            seen.borrow_mut().push(cmd.op.clone());
            Ok(())
        }
    }
    let (splits, bypass) = (RefCell::new(Vec::new()), RefCell::new(Vec::new()));
    routes.splits.teardown_with(issue(&splits));
    if let Some(guard) = routes.bypass.as_mut() {
        guard.teardown_with(issue(&bypass));
    }
    (splits.into_inner(), bypass.into_inner())
}

/// Every delete of a session to `server_ip` that installed all it planned, splits first, scoped by `ipv4_gateway()`:
/// the shape every assertion that is not itself about provenance or gateway-scoping wants.
fn teardown_argv(tun_name: &str, server_ip: IpAddr, interface_name: &str) -> Vec<Vec<String>> {
    guard_delete_argv(RouteState {
        tun_name: tun_name.into(),
        tun_luid: luid_of(tun_name),
        server_ip,
        interface_name: interface_name.into(),
        interface_luid: luid_of(interface_name),
        ..session_state(planned_routes(server_ip))
    })
}

/// [`guard_deletes`] of `record` as words, splits first.
fn guard_delete_argv(record: RouteState) -> Vec<Vec<String>> {
    let (splits, bypass) = guard_deletes(record);
    splits.iter().chain(&bypass).map(words).collect()
}

fn joined(cmds: &[Vec<String>]) -> String {
    cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n")
}

fn setup_cmds_joined(server_ip: IpAddr, gateway: &GatewayInfo) -> String {
    joined(&setup_argv("utun7", server_ip, gateway))
}

fn teardown_cmds_joined(server_ip: IpAddr) -> String {
    joined(&teardown_argv("utun7", server_ip, "en0"))
}

/// True if any command has an argument that *is* the address (or its `/32`
/// or `/128` host prefix) — a structural check for the server-bypass command,
/// robust against substring coincidences like `::1` inside `::/1`.
fn mentions_addr(cmds: &[Vec<String>], ip: &str) -> bool {
    cmds.iter().any(|cmd| names_host(cmd, ip))
}

/// Whether `argv` names the host `ip`: bare (`route`), or as a host prefix (Windows).
fn names_host(argv: &[String], ip: &str) -> bool {
    let host = [ip.to_owned(), format!("{ip}/32"), format!("{ip}/128")];
    argv.iter().any(|arg| host.contains(arg))
}

/// No macOS route command repeats its program in its arguments (it would run `route route ...`).
#[cfg(target_os = "macos")]
#[skuld::test]
fn route_commands_name_no_program_among_their_arguments() {
    let mut seen: Vec<RouteOp> = Vec::new();
    for server in [ipv4_server(), ipv6_server()] {
        for gateway in [ipv4_gw(), no_ipv6_stack_gw()] {
            seen.extend(
                build_setup_commands(&tun("utun7"), server, &gateway)
                    .into_iter()
                    .map(|c| c.op),
            );
        }
        let (splits, bypass) = guard_deletes(session_state(planned_routes(server)));
        seen.extend(splits.into_iter().chain(bypass));
    }
    assert!(!seen.is_empty());
    for op in seen {
        assert_ne!(
            op.args.first().map(String::as_str),
            Some(SystemTool::Route.name()),
            "{op:?} starts with the program's name"
        );
    }
}

// Success oracle ======================================================================================================
//
// route(8) exits 0 unconditionally on macOS even on failure — see
// `macos_route_command_succeeded`/`macos_route_confirmed_absent`'s docs for
// the mechanism these tests assert against. Not gated to macOS (see the
// functions' own `#[cfg(any(target_os = "macos", test, feature =
// "test-utils"))]`), so these run on every host.

fn output_with(success: bool, stdout: &str, stderr: &str) -> std::process::Output {
    #[cfg(windows)]
    let status = {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(u32::from(!success))
    };
    #[cfg(not(windows))]
    let status = {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(if success { 0 } else { 1 << 8 })
    };
    std::process::Output {
        status,
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

#[skuld::test]
fn macos_route_command_succeeded_true_on_clean_success() {
    let out = output_with(true, "add net 0.0.0.0/1: gateway utun7\n", "");
    assert!(macos_route_command_succeeded(&out));
}

/// `route add` on a prefix another VPN already holds exits 0 (route(8)'s
/// unconditional exit), but prints the routing socket write failure on
/// stderr — that stderr text is the only signal that distinguishes this from
/// a real success.
#[skuld::test]
fn macos_route_command_succeeded_false_on_eexist_despite_exit_zero() {
    let out = output_with(
        true, // route(8) exits 0 regardless
        "add net 0.0.0.0/1: gateway utun7: File exists\n",
        "route: writing to routing socket: File exists\n",
    );
    assert!(
        !macos_route_command_succeeded(&out),
        "an exit-0 EEXIST must not read as success"
    );
}

#[skuld::test]
fn macos_route_command_succeeded_false_on_nonzero_exit() {
    // getaddr()'s errx()/exit() aborts (e.g. an unresolvable name) DO surface
    // as a non-zero exit, ahead of rtmsg() ever running.
    let out = output_with(false, "", "route: bad address: nonsense\n");
    assert!(!macos_route_command_succeeded(&out));
}

#[skuld::test]
fn macos_route_confirmed_absent_true_on_success() {
    let out = output_with(true, "delete net 0.0.0.0/1\n", "");
    assert!(macos_route_confirmed_absent(&out));
}

#[skuld::test]
fn macos_route_confirmed_absent_true_on_not_in_table() {
    let out = output_with(
        true,
        "delete net 0.0.0.0/1: not in table\n",
        "route: writing to routing socket: not in table\n",
    );
    assert!(
        macos_route_confirmed_absent(&out),
        "ESRCH (\"not in table\") means the route is already gone"
    );
}

/// A genuine in-kernel delete failure (`EBUSY`, printed as "entry in use")
/// must NOT be treated as "already gone" — doing so would drop the route
/// from the persisted record while it is still installed.
#[skuld::test]
fn macos_route_confirmed_absent_false_on_a_real_delete_failure() {
    let out = output_with(
        true,
        "delete net 0.0.0.0/1: entry in use\n",
        "route: writing to routing socket: entry in use\n",
    );
    assert!(!macos_route_confirmed_absent(&out));
}

// Setup tests — IPv4 server ===========================================================================================

#[skuld::test]
fn setup_generates_five_commands() {
    let cmds = setup_argv("utun7", ipv4_server(), &ipv4_gw());
    assert_eq!(cmds.len(), 5);
}

#[skuld::test]
fn setup_includes_low_half_route() {
    let joined = setup_cmds_joined(ipv4_server(), &ipv4_gw());
    assert!(joined.contains("0.0.0.0/1"), "missing low-half route in:\n{joined}");
}

#[skuld::test]
fn setup_includes_high_half_route() {
    let joined = setup_cmds_joined(ipv4_server(), &ipv4_gw());
    assert!(joined.contains("128.0.0.0/1"), "missing high-half route in:\n{joined}");
}

#[skuld::test]
fn setup_includes_ipv6_low_half_route() {
    let joined = setup_cmds_joined(ipv4_server(), &ipv4_gw());
    assert!(joined.contains("::/1"), "missing IPv6 low-half route in:\n{joined}");
}

#[skuld::test]
fn setup_includes_ipv6_high_half_route() {
    let joined = setup_cmds_joined(ipv4_server(), &ipv4_gw());
    assert!(
        joined.contains("8000::/1"),
        "missing IPv6 high-half route in:\n{joined}"
    );
}

#[skuld::test]
fn setup_includes_server_bypass_route() {
    let server_ip: IpAddr = "5.6.7.8".parse().unwrap();
    let joined = setup_cmds_joined(server_ip, &ipv4_gw());
    assert!(joined.contains("5.6.7.8"), "missing server bypass route in:\n{joined}");
}

#[skuld::test]
fn setup_bypass_uses_original_gateway() {
    let server_ip: IpAddr = "5.6.7.8".parse().unwrap();
    let gateway = gateway_info("10.0.0.1".parse().unwrap(), "en0", Ipv6Uplink::Routed);
    let joined = setup_cmds_joined(server_ip, &gateway);
    assert!(
        joined.contains("10.0.0.1"),
        "missing gateway in bypass route:\n{joined}"
    );
}

/// An ordinary gateway upstream must install the gateway-scoped bypass, never
/// the interface-scoped form that
/// `an_on_link_upstream_installs_an_interface_scoped_bypass` covers.
#[skuld::test]
fn a_gateway_upstream_still_installs_the_gateway_form() {
    let server_ip: IpAddr = "5.6.7.8".parse().unwrap();
    let joined = setup_cmds_joined(server_ip, &ipv4_gw());
    assert!(
        joined.contains(&ipv4_gateway().to_string()),
        "missing gateway in bypass route:\n{joined}"
    );
}

/// A loopback server needs no bypass: it is reached via the kernel's on-link
/// `127.0.0.0/8` route, more specific than the `/1` splits. Installing a `/32`
/// gateway bypass for it would hijack all loopback traffic.
/// So setup yields only the 4 split routes — no 5th bypass command.
#[skuld::test]
fn setup_with_loopback_server_has_no_bypass() {
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let server_ip: IpAddr = ip.parse().unwrap();
        let cmds = setup_argv("utun7", server_ip, &ipv4_gw());
        assert_eq!(
            cmds.len(),
            4,
            "loopback {ip}: expected only 4 split routes, got {cmds:?}"
        );
        assert!(
            !mentions_addr(&cmds, ip),
            "loopback {ip}: no command should reference the server address, got {cmds:?}"
        );
    }
}

// Setup tests — IPv6 server ===========================================================================================

/// The routes to an IPv6 server production hands the builders. Windows resolves the route to the server itself.
#[cfg(target_os = "windows")]
fn ipv6_server_gateways() -> Vec<GatewayInfo> {
    vec![ipv6_gw()]
}

/// The routes to an IPv6 server production hands the builders. macOS resolves the default route, whose gateway is
/// IPv4 on a dual-stack network.
#[cfg(target_os = "macos")]
fn ipv6_server_gateways() -> Vec<GatewayInfo> {
    vec![ipv6_gw(), ipv4_gw()]
}

#[skuld::test]
fn setup_with_ipv6_server_generates_five_commands() {
    for gateway in ipv6_server_gateways() {
        let cmds = setup_argv("utun7", ipv6_server(), &gateway);
        assert_eq!(cmds.len(), 5, "via {}: {cmds:?}", gateway.gateway_ip);
    }
}

#[skuld::test]
fn setup_with_ipv6_server_includes_ipv6_bypass() {
    for gateway in ipv6_server_gateways() {
        let cmds = setup_argv("utun7", ipv6_server(), &gateway);
        // The bypass is the first command (index 0)
        let bypass = cmds[0].join(" ");
        assert!(
            bypass.contains("2001:db8::1"),
            "via {}: missing IPv6 server address in bypass command:
{bypass}",
            gateway.gateway_ip
        );
    }
}

#[skuld::test]
fn setup_with_ipv6_server_has_no_ipv4_bypass() {
    for gateway in ipv6_server_gateways() {
        let joined = setup_cmds_joined(ipv6_server(), &gateway);
        assert!(
            !joined.contains("mask 255.255.255.255"),
            "via {}: IPv6 server should not have IPv4 bypass:
{joined}",
            gateway.gateway_ip
        );
    }
}

// Teardown tests — IPv4 server ========================================================================================

#[skuld::test]
fn teardown_generates_five_commands() {
    let cmds = teardown_argv("utun7", ipv4_server(), "en0");
    assert_eq!(cmds.len(), 5);
}

#[skuld::test]
fn teardown_includes_low_half_route() {
    let joined = teardown_cmds_joined(ipv4_server());
    assert!(joined.contains("0.0.0.0/1"), "missing low-half route in:\n{joined}");
}

#[skuld::test]
fn teardown_includes_high_half_route() {
    let joined = teardown_cmds_joined(ipv4_server());
    assert!(joined.contains("128.0.0.0/1"), "missing high-half route in:\n{joined}");
}

#[skuld::test]
fn teardown_includes_ipv6_low_half_route() {
    let joined = teardown_cmds_joined(ipv4_server());
    assert!(joined.contains("::/1"), "missing IPv6 low-half route in:\n{joined}");
}

#[skuld::test]
fn teardown_includes_ipv6_high_half_route() {
    let joined = teardown_cmds_joined(ipv4_server());
    assert!(
        joined.contains("8000::/1"),
        "missing IPv6 high-half route in:\n{joined}"
    );
}

#[skuld::test]
fn teardown_includes_server_bypass() {
    let server_ip: IpAddr = "9.8.7.6".parse().unwrap();
    let joined = joined(&teardown_argv("utun7", server_ip, "en0"));
    assert!(joined.contains("9.8.7.6"), "missing server bypass in:\n{joined}");
}

/// Mirror of [`setup_with_loopback_server_has_no_bypass`]: no bypass was
/// installed for a loopback server, so teardown deletes only the 4 splits.
#[skuld::test]
fn teardown_with_loopback_server_has_no_bypass() {
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let server_ip: IpAddr = ip.parse().unwrap();
        let cmds = teardown_argv("utun7", server_ip, "en0");
        assert_eq!(
            cmds.len(),
            4,
            "loopback {ip}: expected only 4 split deletes, got {cmds:?}"
        );
        assert!(
            !mentions_addr(&cmds, ip),
            "loopback {ip}: no teardown command should reference the server address, got {cmds:?}"
        );
    }
}

// Teardown tests — IPv6 server ========================================================================================

#[skuld::test]
fn teardown_with_ipv6_server_includes_ipv6_bypass() {
    let joined = joined(&teardown_argv("utun7", ipv6_server(), "en0"));
    assert!(
        joined.contains("2001:db8::1"),
        "missing IPv6 server bypass in:\n{joined}"
    );
}

#[skuld::test]
fn teardown_with_ipv6_server_has_no_ipv4_bypass() {
    let joined = joined(&teardown_argv("utun7", ipv6_server(), "en0"));
    assert!(
        !joined.contains("mask 255.255.255.255"),
        "IPv6 server should not have IPv4 bypass:\n{joined}"
    );
}

// Split route teardown (crash recovery) ===============================================================================

#[skuld::test]
fn split_teardown_generates_four_commands() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    assert_eq!(cmds.len(), 4);
}

#[skuld::test]
fn split_teardown_includes_ipv4_low_half() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    let joined = cmds
        .iter()
        .map(|c| words(&c.op).join(" "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("0.0.0.0/1"),
        "missing IPv4 low-half route in:\n{joined}"
    );
}

#[skuld::test]
fn split_teardown_includes_ipv4_high_half() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    let joined = cmds
        .iter()
        .map(|c| words(&c.op).join(" "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("128.0.0.0/1"),
        "missing IPv4 high-half route in:\n{joined}"
    );
}

#[skuld::test]
fn split_teardown_includes_ipv6_low_half() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    let joined = cmds
        .iter()
        .map(|c| words(&c.op).join(" "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("::/1"), "missing IPv6 low-half route in:\n{joined}");
}

#[skuld::test]
fn split_teardown_includes_ipv6_high_half() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    let joined = cmds
        .iter()
        .map(|c| words(&c.op).join(" "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("8000::/1"),
        "missing IPv6 high-half route in:\n{joined}"
    );
}

// Interface name with spaces ==========================================================================================

/// macOS names the uplink of an IPv6 bypass by its BSD name, spaces included. Windows names it by index
/// (`every_bypass_add_names_the_uplink_by_its_index`).
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_macos_ipv6_bypass_names_the_uplink_whole() {
    let gateway = gateway_info(ipv4_gateway(), "Wi-Fi Direct", Ipv6Uplink::Routed);
    let cmds = setup_argv("utun7", ipv6_server(), &gateway);
    assert!(
        cmds[0]
            .windows(2)
            .any(|w| w[0] == "-interface" && w[1] == "Wi-Fi Direct"),
        "interface name with spaces should be preserved: {:?}",
        cmds[0]
    );
}

// The route guards have private fields and no pub constructor — they are
// always produced via `SystemRouting::install`, so field-storage
// assertions aren't possible without issuing real route commands (which the
// trait seam disallows). The critical invariant ("Drop tears down via
// the trait, not the free function") is covered in bridge by
// `proxy_manager_tests::stop_runs_mock_teardown_not_a_real_route_delete`.

// Per-command fatality — see `SetupCommand`'s doc for the contract these pin. =========================================

#[skuld::test]
fn ipv6_splits_are_not_fatal_on_a_host_with_no_ipv6_stack() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &no_ipv6_stack_gw());
    let v6: Vec<_> = cmds.iter().filter(|c| is_ipv6_split(c)).collect();
    assert_eq!(v6.len(), 2, "expected the ::/1 and 8000::/1 adds, got {v6:?}");
    for cmd in v6 {
        assert!(
            !cmd.fatal,
            "an IPv6 split must not abort on a host with no IPv6 stack: {cmd:?}"
        );
    }
}

/// An IPv6 route can appear during the session (a router advertisement): without the IPv6 splits, IPv6 would then
/// leave outside the tunnel.
#[skuld::test]
fn every_setup_command_is_fatal_when_the_uplink_has_no_ipv6_route_yet() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &no_ipv6_route_gw());
    for cmd in &cmds {
        assert!(
            cmd.fatal,
            "every command is fatal on a host whose IPv6 stack works: {cmd:?}"
        );
    }
}

#[skuld::test]
fn every_setup_command_is_fatal_when_the_uplink_has_ipv6() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw());
    for cmd in &cmds {
        assert!(cmd.fatal, "every command is fatal when the uplink has IPv6: {cmd:?}");
    }
}

/// The IPv4 splits and the server bypass carry the whole tunnel; a host without an IPv6 stack does not downgrade them.
#[skuld::test]
fn ipv4_splits_and_bypass_stay_fatal_without_an_ipv6_stack() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &no_ipv6_stack_gw());
    let non_v6: Vec<_> = cmds.iter().filter(|c| !is_ipv6_split(c)).collect();
    assert_eq!(non_v6.len(), 3, "expected 2 IPv4 splits + bypass, got {non_v6:?}");
    for cmd in non_v6 {
        assert!(cmd.fatal, "{cmd:?} must stay fatal");
    }
}

/// Fails exactly the two IPv6 adds, as a TUN without IPv6 does.
fn fail_ipv6_splits(
    seen: &RefCell<Vec<String>>,
) -> impl Fn(&RouteOp, FatalPhase) -> Result<AddRouteOutcome, CommandFailure> + '_ {
    |op: &RouteOp, _| {
        let argv = words(op);
        seen.borrow_mut().push(argv.join(" "));
        if argv.iter().any(|arg| arg == "::/1" || arg == "8000::/1") {
            return Err(CommandFailure::Exit(1));
        }
        Ok(AddRouteOutcome::Added)
    }
}

#[skuld::test]
fn a_host_without_ipv6_installs_even_when_both_ipv6_adds_fail() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &no_ipv6_stack_gw());
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let mut installed = Vec::new();
    let result = run_setup_commands(&cmds, &mut installed, &mut Vec::new(), fail_ipv6_splits(&seen), |_| {
        Ok(())
    });

    assert!(
        result.is_ok(),
        "a host with no IPv6 stack has no IPv6 traffic to leak — aborting the start \
         here loses the whole tunnel and avoids nothing, got {result:?}"
    );
    assert_eq!(
        seen.borrow().len(),
        cmds.len(),
        "a non-fatal failure must not short-circuit the rest of the phase"
    );
}

/// On a host whose IPv6 stack works, an IPv6 split that does not go in would let IPv6 leave outside the tunnel, now
/// (the uplink reaches IPv6) or once a route appears (it does not yet): the start fails closed, whatever the TUN's own
/// IPv6 binding.
#[skuld::test]
fn an_install_on_a_host_with_ipv6_fails_closed_when_an_ipv6_add_fails() {
    for gateway in [ipv4_gw(), no_ipv6_route_gw()] {
        let tmp = tempfile::tempdir().unwrap();
        let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
        let seen = RefCell::new(Vec::new());
        // Disarmed: the bypass guard's drop issues a REAL route command.
        let result = ManuallyDrop::new(routing.install_with(
            &tun("utun7"),
            ipv4_server(),
            &gateway,
            fail_ipv6_splits(&seen),
            by_words(|_, _| Ok(())),
        ));
        let failure = result.as_ref().err().unwrap_or_else(|| {
            panic!(
                "an IPv6 split that did not go in fails the start on an uplink with {:?}",
                gateway.ipv6
            )
        });
        assert!(matches!(failure.error, RoutingError::RouteSetup(_)), "{failure:?}");
        assert_eq!(
            seen.borrow().len(),
            4,
            "no add after the failed ::/1: {:?}",
            seen.borrow()
        );
        assert_eq!(
            load_record(tmp.path())
                .expect("the bypass stays recorded, for its guard")
                .installed,
            [RouteId::ServerBypass],
            "the rollback deletes the IPv4 splits"
        );
    }
}

/// The start on a host with no IPv6 stack goes on when both IPv6 adds fail: the IPv4 splits and the bypass carry the
/// tunnel, and IPv6 reads as not routed.
#[skuld::test]
fn an_install_on_a_host_with_no_ipv6_stack_succeeds_when_both_ipv6_adds_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    let seen = RefCell::new(Vec::new());
    // Disarmed: the guards' drops issue REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("utun7"),
        ipv4_server(),
        &no_ipv6_stack_gw(),
        fail_ipv6_splits(&seen),
        by_words(|_, _| Ok(())),
    ));
    let routes = result.as_ref().unwrap_or_else(|failure| {
        panic!("a failed IPv6 add on a host with no IPv6 stack must not fail the start: {failure:?}")
    });
    assert_eq!(routes.splits.routed_families(), RoutedFamilies { v4: true, v6: false });
    assert!(routes.bypass.is_some(), "the bypass went in, so its guard comes back");
    assert_eq!(
        load_record(tmp.path())
            .expect("the routes that went in are recorded")
            .installed,
        [RouteId::ServerBypass, RouteId::SplitV4Low, RouteId::SplitV4High]
    );
}

/// An IPv6 add that never ran, on a host with no IPv6 stack, leaves its route's fate unknown: the phase goes on, and every
/// later record write still names it.
#[skuld::test]
fn a_non_fatal_add_that_never_ran_stays_in_every_later_record_write() {
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &no_ipv6_stack_gw());
    let (mut installed, mut uncertain) = (Vec::new(), Vec::new());
    let checkpoints: RefCell<Vec<Vec<RouteId>>> = RefCell::new(Vec::new());
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        &mut uncertain,
        |op: &RouteOp, _| {
            if words(op).iter().any(|a| a == "::/1") {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        |ids| {
            checkpoints.borrow_mut().push(ids.to_vec());
            Ok(())
        },
    );
    assert!(
        result.is_ok(),
        "a non-fatal failure does not stop the phase: {result:?}"
    );
    assert!(
        !installed.contains(&RouteId::SplitV6Low),
        "a route whose add never ran is not confirmed: {installed:?}"
    );
    assert_eq!(uncertain, [RouteId::SplitV6Low], "its fate is unknown");
    let checkpoints = checkpoints.into_inner();
    let first = checkpoints
        .iter()
        .position(|ids| ids.contains(&RouteId::SplitV6Low))
        .expect("the pre-command write names the route");
    for ids in &checkpoints[first..] {
        assert!(
            ids.contains(&RouteId::SplitV6Low),
            "a record write after the add that never ran dropped it: {checkpoints:?}"
        );
    }
}

/// An IPv6 add that never ran, then a record write that fails before the next add: the rollback keeps the route whose
/// add never ran recorded, for recovery.
#[skuld::test]
fn a_rollback_keeps_recorded_a_non_fatal_add_that_never_ran() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let routing = SystemRouting::new(dir.to_path_buf(), None);
    // Disarmed: the bypass guard's drop issues a REAL route command.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("utun7"),
        ipv4_server(),
        &no_ipv6_stack_gw(),
        |op: &RouteOp, _| {
            if words(op).iter().any(|a| a == "::/1") {
                // Fails the next add's record write, which ends the install.
                block_next_save(dir);
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(move |_, _| {
            // The rollback's first delete; the record's writes land again from here.
            let blocked = dir.join(STATE_FILE_NAME);
            if blocked.is_dir() {
                std::fs::remove_dir(&blocked).unwrap();
            }
            Ok(())
        }),
    ));
    assert!(
        result.is_err(),
        "a record write that fails before an add fails the install"
    );
    assert_eq!(
        load_record(dir)
            .expect("the bypass and the unknown split stay recorded")
            .installed,
        [RouteId::ServerBypass, RouteId::SplitV6Low],
        "the rollback deletes the IPv4 splits and keeps the split whose add never ran"
    );
}

/// The same add on a complete install: the record keeps naming the route whose add never ran, and IPv6 reads as not
/// routed.
#[skuld::test]
fn a_complete_install_keeps_recorded_a_non_fatal_add_that_never_ran() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    // Disarmed: the guards' drops issue REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("utun7"),
        ipv4_server(),
        &no_ipv6_stack_gw(),
        |op: &RouteOp, _| {
            if words(op).iter().any(|a| a == "::/1") {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(|_, _| Ok(())),
    ));
    let routes = result
        .as_ref()
        .unwrap_or_else(|failure| panic!("a non-fatal add that never ran does not fail the start: {failure:?}"));
    assert_eq!(
        routes.splits.routed_families(),
        RoutedFamilies { v4: true, v6: false },
        "a split whose add never ran routes nothing"
    );
    assert!(
        load_record(tmp.path())
            .expect("the install's routes are recorded")
            .installed
            .contains(&RouteId::SplitV6Low),
        "the route whose add never ran stays recorded"
    );
}

/// An uplink on a host whose `DisabledComponents` is `disabled_components` and turns IPv6 off on native interfaces only.
fn native_off_gw(disabled_components: u32) -> GatewayInfo {
    gateway_info(ipv4_gateway(), "en0", Ipv6Uplink::NativeOff { disabled_components })
}

/// An uplink on a host with no IPv6 interface whose `DisabledComponents` (`disabled_components`) does not turn IPv6 off.
fn restart_pending_gw(disabled_components: Option<u32>) -> GatewayInfo {
    gateway_info(
        ipv4_gateway(),
        "en0",
        Ipv6Uplink::RestartPending { disabled_components },
    )
}

/// IPv6 off on native interfaces only can still leave through a tunnel interface, and a setting changed since Windows
/// started can give an adapter IPv6 during the session: the IPv6 splits stay fatal.
#[skuld::test]
fn every_setup_command_is_fatal_when_the_registry_explains_the_missing_ipv6() {
    for gateway in [
        native_off_gw(0x10),
        restart_pending_gw(None),
        restart_pending_gw(Some(0x20)),
    ] {
        for cmd in build_setup_commands(&tun("hole-tun"), ipv4_server(), &gateway) {
            assert!(cmd.fatal, "{cmd:?} on an uplink with {:?}", gateway.ipv6);
        }
    }
}

/// Installs through `gateway` with both IPv6 adds refused; returns the error and the routes the record names after.
fn install_with_ipv6_refused(gateway: &GatewayInfo) -> (RoutingError, Option<Vec<RouteId>>) {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    let seen = RefCell::new(Vec::new());
    let result = routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        gateway,
        fail_ipv6_splits(&seen),
        by_words(|_, _| Ok(())),
    );
    let failure = match result {
        Ok(routes) => {
            // Disarmed: the guards' drops issue REAL route commands.
            std::mem::forget(routes);
            panic!(
                "a refused IPv6 split fails the start on an uplink with {:?}",
                gateway.ipv6
            )
        }
        Err(failure) => failure,
    };
    let record = load_record(tmp.path()).map(|r| r.installed);
    // Disarmed: the bypass guard's drop issues a REAL route command.
    std::mem::forget(failure.bypass);
    (failure.error, record)
}

/// A refused IPv6 split on a host with IPv6 off on native interfaces only fails the start closed, with an error that
/// names `DisabledComponents` and how to change it.
#[skuld::test]
fn a_refused_ipv6_split_on_a_host_with_ipv6_off_on_native_interfaces_only_names_the_setting() {
    let (error, record) = install_with_ipv6_refused(&native_off_gw(0x30));
    assert_eq!(
        record,
        Some(vec![RouteId::ServerBypass]),
        "the rollback deletes the IPv4 splits"
    );
    let RoutingError::Ipv6NativeOff {
        disabled_components,
        ref source,
    } = error
    else {
        panic!("expected the named error, got {error:?}");
    };
    assert_eq!(disabled_components, 0x30);
    assert_eq!(source.index, 3, "the ::/1 add, command 4 of the phase");
    assert_eq!(
        error.redacted(),
        "IPv6 is turned off on network adapters but left on for tunnel adapters (DisabledComponents is 0x30 in \
         HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters). Hole's adapter cannot carry IPv6, and IPv6 \
         could still leave through a tunnel adapter outside Hole. Set DisabledComponents to 0xFF to turn IPv6 off \
         everywhere, or delete it, then restart Windows."
    );
}

/// A refused IPv6 split on a host whose IPv6 settings changed since Windows started fails the start closed, with an
/// error that says a restart applies them.
#[skuld::test]
fn a_refused_ipv6_split_on_a_host_whose_ipv6_settings_changed_since_windows_started_asks_for_a_restart() {
    for (disabled_components, now) in [(None, "is no longer set"), (Some(0x20), "is now 0x20")] {
        let (error, record) = install_with_ipv6_refused(&restart_pending_gw(disabled_components));
        assert_eq!(
            record,
            Some(vec![RouteId::ServerBypass]),
            "the rollback deletes the IPv4 splits"
        );
        let RoutingError::Ipv6RestartPending {
            disabled_components: named,
            ref source,
        } = error
        else {
            panic!("expected the named error, got {error:?}");
        };
        assert_eq!(named, disabled_components);
        assert_eq!(source.index, 3, "the ::/1 add, command 4 of the phase");
        assert_eq!(
            error.redacted(),
            format!(
                "IPv6 settings changed since Windows started (DisabledComponents {now}). Restart Windows to apply them."
            )
        );
    }
}

/// Only a refused IPv6 split comes from the setting: a refused IPv4 split on the same host keeps the general error.
#[skuld::test]
fn a_refused_ipv4_split_keeps_the_general_error_whatever_the_registry_says() {
    for gateway in [native_off_gw(0x10), restart_pending_gw(None)] {
        let tmp = tempfile::tempdir().unwrap();
        let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
        let result = routing.install_with(
            &tun("hole-tun"),
            ipv4_server(),
            &gateway,
            |op: &RouteOp, _| {
                if words(op).iter().any(|a| a == "0.0.0.0/1") {
                    return Err(CommandFailure::Exit(1));
                }
                Ok(AddRouteOutcome::Added)
            },
            by_words(|_, _| Ok(())),
        );
        let Err(failure) = result else {
            panic!("a refused IPv4 split fails the start");
        };
        assert!(matches!(failure.error, RoutingError::RouteSetup(_)), "{failure:?}");
        // Disarmed: the bypass guard's drop issues a REAL route command.
        std::mem::forget(failure.bypass);
    }
}

#[skuld::test]
fn a_host_with_ipv6_aborts_when_an_ipv6_add_fails() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw());
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let mut installed = Vec::new();
    let err = command_failure(
        run_setup_commands(&cmds, &mut installed, &mut Vec::new(), fail_ipv6_splits(&seen), |_| {
            Ok(())
        })
        .unwrap_err(),
    );

    assert_eq!(
        err.index, 3,
        "the ::/1 add is command 4 of the phase, after the bypass and the IPv4 splits"
    );
    assert_eq!(seen.borrow().len(), 4, "no command after a fatal failure may be issued");
}

// Command execution failure policy ====================================================================================
//
// The first group drives macOS's real subprocess path (`run_command`), so the exit code is the
// OS's, not a mock's. They spawn a shell that only sets an exit code — never a
// `route` command — so the `Routing` test-isolation contract holds:
// no host routing state is touched. The second group injects a recording executor to
// assert each loop's failure policy (fatal aborts, best-effort does not).

/// A shell that only sets the exit code `code`, so no `route` runs, and its argv text.
#[allow(clippy::disallowed_methods)] // a shell that only sets an exit code is not an OS route tool
fn exit_command(code: u8) -> (Command, String) {
    let command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/c", &format!("exit {code}")]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", &format!("exit {code}")]);
        c
    };
    (command, format!("exit {code}"))
}

/// Real [`run_command`] over [`exit_command`] exiting with the op's number, judged by macOS's install oracle.
fn exits_with_its_code(op: &RouteOp, phase: FatalPhase) -> Result<AddRouteOutcome, CommandFailure> {
    let (command, text) = exit_command(number_of(op));
    run_command(command, text, phase, macos_route_command_succeeded).map(|()| AddRouteOutcome::Added)
}

/// Real [`run_command`] over [`exit_command`] for a delete, exiting with the op's number, judged by macOS's delete
/// oracle.
fn delete_exits_with_its_code(cmd: &RouteCommand, phase: BestEffortPhase) -> Result<(), CommandFailure> {
    let (command, text) = exit_command(number_of(&cmd.op));
    run_command(command, text, phase, macos_route_confirmed_absent)
}

/// A delete of `id` issuing `op`.
fn teardown_command(id: RouteId, op: RouteOp) -> RouteCommand {
    RouteCommand { id, op }
}

/// What production's [`exec_one`] spawns and logs for a tool and its arguments:
/// the tool's own absolute path, then exactly the arguments, never a program
/// name repeated among them. Built without spawning, so no route changes.
#[skuld::test]
fn a_route_command_runs_the_tools_path_with_exactly_its_arguments() {
    let args: Vec<String> = ["add", "-net", "0.0.0.0/1", "10.0.0.1"].map(String::from).to_vec();
    let (built, logged) = route_command(SystemTool::Route, &args);
    let command = built.unwrap();

    let path = SystemTool::Route.path().unwrap();
    assert_eq!(command.get_program(), path.as_os_str());
    assert_eq!(
        command.get_args().map(|a| a.to_str().unwrap()).collect::<Vec<_>>(),
        ["add", "-net", "0.0.0.0/1", "10.0.0.1"]
    );
    assert_eq!(logged, format!("{} add -net 0.0.0.0/1 10.0.0.1", path.display()));
}

fn fatal_exits(code: u8) -> SetupCommand {
    SetupCommand {
        id: RouteId::SplitV4Low,
        op: numbered_op(code),
        fatal: true,
    }
}

#[skuld::test]
fn a_failed_setup_command_is_an_error() {
    let mut installed = Vec::new();
    assert!(
        run_setup_commands(
            &[fatal_exits(3)],
            &mut installed,
            &mut Vec::new(),
            exits_with_its_code,
            |_| Ok(())
        )
        .is_err(),
        "a non-zero exit during route setup must surface as an error — returning Ok \
         reports split routes that were never installed, and traffic egresses outside \
         the tunnel while the UI says it is protected"
    );
}

#[skuld::test]
fn a_successful_setup_command_is_ok() {
    let mut installed = Vec::new();
    assert!(run_setup_commands(
        &[fatal_exits(0)],
        &mut installed,
        &mut Vec::new(),
        exits_with_its_code,
        |_| Ok(())
    )
    .is_ok());
}

#[skuld::test]
fn setup_error_carries_the_exit_code_and_position() {
    let mut installed = Vec::new();
    let err = run_setup_commands(
        &[fatal_exits(0), fatal_exits(3)],
        &mut installed,
        &mut Vec::new(),
        exits_with_its_code,
        |_| Ok(()),
    )
    .unwrap_err();
    let rendered = err.to_string();
    assert!(rendered.contains("exited with code 3"), "got {rendered}");
    assert!(rendered.contains("command 2 of 2"), "got {rendered}");
}

/// Tolerating a non-fatal command must not soften the phase around it: a later
/// fatal failure still aborts, and is the one reported.
#[skuld::test]
fn a_non_fatal_failure_does_not_mask_a_later_fatal_one() {
    let cmds = vec![
        SetupCommand {
            id: RouteId::SplitV6Low,
            op: numbered_op(1),
            fatal: false,
        },
        fatal_exits(7),
    ];
    let mut installed = Vec::new();
    let err = command_failure(
        run_setup_commands(&cmds, &mut installed, &mut Vec::new(), exits_with_its_code, |_| Ok(())).unwrap_err(),
    );
    assert_eq!(err.index, 1);
    assert!(err.to_string().contains("exited with code 7"), "got {err}");
}

/// The message reaches a GUI toast verbatim (`StartError::Failed`), so it must
/// not carry the argv — the server IP and the upstream interface name live
/// there. They stay in the `warn` log instead.
#[skuld::test]
fn setup_error_does_not_leak_the_command_arguments() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw());
    let err = RouteCommandError {
        program: ROUTE_PROGRAM.to_string(),
        index: 0,
        total: cmds.len(),
        failure: CommandFailure::Exit(1),
    };
    let rendered = err.to_string();
    assert!(!rendered.contains("1.2.3.4"), "server IP leaked into: {rendered}");
    assert!(!rendered.contains("192.168.1.1"), "gateway leaked into: {rendered}");
    assert!(!rendered.contains("en0"), "interface name leaked into: {rendered}");
}

/// Records every runner call. Every command "succeeds" (route confirmed
/// gone) by default.
type Captured = Vec<(BestEffortPhase, Vec<String>)>;

fn capturing_runner(
    log: &RefCell<Captured>,
) -> impl Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure> + '_ {
    |cmd: &RouteCommand, phase: BestEffortPhase| {
        log.borrow_mut().push((phase, words(&cmd.op)));
        Ok(())
    }
}

/// Real per-command argv entries for `phase`.
fn commands_in_phase(log: &Captured, phase: BestEffortPhase) -> Vec<Vec<String>> {
    log.iter()
        .filter(|(p, _)| *p == phase)
        .map(|(_, cmd)| cmd.clone())
        .collect()
}

#[skuld::test]
fn a_failed_cleanup_command_is_reported_but_not_returned() {
    // No error channel at all: `run_teardown_commands` narrows `still_installed`
    // instead, and a failed command simply stays in it.
    let cmds = vec![
        teardown_command(RouteId::SplitV4Low, numbered_op(3)),
        teardown_command(RouteId::SplitV4High, numbered_op(0)),
    ];
    let mut still_installed = vec![RouteId::SplitV4Low, RouteId::SplitV4High];
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        delete_exits_with_its_code,
        |_| {},
    );
    assert_eq!(
        still_installed,
        vec![RouteId::SplitV4Low],
        "the failed command's id must stay recorded, the successful one must drain"
    );
}

/// Records every command the loop hands it and fails the ones whose index is
/// in `fail_at`.
fn recording_exec<'a>(
    seen: &'a RefCell<Vec<String>>,
    fail_at: &'a [usize],
) -> impl Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure> + 'a {
    move |cmd: &RouteCommand, _phase: BestEffortPhase| {
        let index = seen.borrow().len();
        seen.borrow_mut().push(words(&cmd.op).join(" "));
        if fail_at.contains(&index) {
            return Err(CommandFailure::Exit(1));
        }
        Ok(())
    }
}

fn numbered_teardown_commands(count: usize) -> Vec<RouteCommand> {
    // Cycle through RouteId's 5 variants — the id's identity is irrelevant to
    // these best-effort-loop tests, only "every command gets issued" is.
    const IDS: [RouteId; 5] = [
        RouteId::SplitV4Low,
        RouteId::SplitV4High,
        RouteId::SplitV6Low,
        RouteId::SplitV6High,
        RouteId::ServerBypass,
    ];
    (0..count)
        .map(|i| teardown_command(IDS[i % IDS.len()], numbered_op(i as u8)))
        .collect()
}

#[skuld::test]
fn cleanup_issues_every_command_even_when_all_of_them_fail() {
    // Best-effort phase: stopping early would strand the routes the remaining
    // deletes name, leaving the user worse off than if Hole had never run.
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let cmds = numbered_teardown_commands(5);
    let mut still_installed: Vec<RouteId> = cmds.iter().map(|c| c.id).collect();
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        recording_exec(&seen, &[0, 1, 2, 3, 4]),
        |_| {},
    );

    assert_eq!(seen.borrow().len(), 5, "every cleanup command must be issued");
    assert_eq!(still_installed.len(), 5, "nothing confirmed gone, so nothing drains");
}

#[skuld::test]
fn cleanup_survives_a_spawn_failure_and_keeps_going() {
    // A spawn failure is just another failed command: it must not skip the
    // remaining deletes.
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let cmds = numbered_teardown_commands(3);
    let mut still_installed: Vec<RouteId> = cmds.iter().map(|c| c.id).collect();
    run_teardown_commands(
        &cmds,
        BestEffortPhase::RecoverSplit,
        &mut still_installed,
        by_words(|args, _| {
            seen.borrow_mut().push(args.join(" "));
            Err(CommandFailure::Spawn(std::io::Error::other("no such program")))
        }),
        |_| {},
    );

    assert_eq!(seen.borrow().len(), 3);
    assert_eq!(still_installed.len(), 3);
}

#[skuld::test]
fn setup_stops_at_the_first_failing_command() {
    // Fatal phase: keeping on mutating the route table after a failure would
    // build a route set nobody can reason about.
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let cmds: Vec<SetupCommand> = (0..5)
        .map(|i| SetupCommand {
            id: RouteId::SplitV4Low,
            op: numbered_op(i),
            fatal: true,
        })
        .collect();
    let mut installed = Vec::new();
    let err = command_failure(
        run_setup_commands(
            &cmds,
            &mut installed,
            &mut Vec::new(),
            |op, _| {
                let index = seen.borrow().len();
                seen.borrow_mut().push(words(op).join(" "));
                if index == 1 {
                    Err(CommandFailure::Exit(1))
                } else {
                    Ok(AddRouteOutcome::Added)
                }
            },
            |_| Ok(()),
        )
        .unwrap_err(),
    );

    assert_eq!(err.index, 1);
    assert_eq!(
        *seen.borrow(),
        [0, 1].map(|n| words(&numbered_op(n)).join(" ")),
        "no command after the failure may be issued"
    );
}

// `SystemRouting::install_with` failure path ==========================================================================
//
// `install_with` injects the two per-command runners, so these drive the real
// checkpointing/rollback logic without issuing a route command.

/// The bypass goes in first, so its failure leaves no route of this install for a guard to own.
#[skuld::test]
fn a_bypass_that_fails_to_go_in_hands_back_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);

    // Disarmed: the guards' drops would issue real route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| Err(CommandFailure::Exit(1)),
        by_words(|_, _| Ok(())),
    ));

    let failure = result
        .as_ref()
        .err()
        .expect("a failed route install must not return the routes' guards");
    assert!(
        failure.bypass.is_none(),
        "a bypass that never went in has no guard to hand back"
    );
}

#[skuld::test]
fn install_rolls_back_and_clears_state_when_a_setup_command_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    let torn_down: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());

    // A loopback server has no bypass, so nothing outlives the rollback. The
    // first split confirms installed and the second fails: a genuine partial
    // install, so the rollback has something real to tear down.
    let calls = std::cell::Cell::new(0u32);
    // Disarmed: the guards' drops issue REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        "127.0.0.1".parse().unwrap(),
        &ipv4_gw(),
        |_, _| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Ok(AddRouteOutcome::Added)
            } else {
                Err(CommandFailure::Exit(1))
            }
        },
        by_words(|argv, _| {
            torn_down.borrow_mut().push(argv.to_vec());
            Ok(())
        }),
    ));

    assert!(result.is_err());
    assert!(
        !torn_down.borrow().is_empty(),
        "the half-installed route set must be torn down"
    );
    assert!(
        !tmp.path().join(STATE_FILE_NAME).exists(),
        "a fully-confirmed rollback must leave no route-state file for the next start to replay"
    );
}

#[skuld::test]
fn install_persists_state_before_the_setup_phase_runs() {
    // A SIGKILL between the two would otherwise leak routes with no on-disk
    // record, defeating crash recovery.
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    let state_seen = std::cell::Cell::new(false);

    // Disarmed: the guards' drops issue REAL route commands.
    let _result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| {
            state_seen.set(tmp.path().join(STATE_FILE_NAME).exists());
            Err(CommandFailure::Exit(1))
        },
        by_words(|_, _| Ok(())),
    ));

    assert!(
        state_seen.get(),
        "route-state must be on disk before any route mutation"
    );
}

#[skuld::test]
fn install_returns_a_guard_when_every_setup_command_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);

    // Disarmed: the guards' drops issue REAL route commands, which the
    // `Routing` test-isolation contract forbids from a unit test.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| Ok(AddRouteOutcome::Added),
        by_words(|_, _| unreachable!("a successful install must not roll back")),
    ));
    result.as_ref().expect("install must succeed when the setup phase does");

    assert!(tmp.path().join(STATE_FILE_NAME).exists());
}

/// A loopback server gets no bypass, so its install hands back no bypass guard, whose drop would log a delete that
/// never happens and give a stop a release step with nothing to release.
#[skuld::test]
fn a_loopback_install_hands_back_no_bypass_guard() {
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let tmp = tempfile::tempdir().unwrap();
        let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
        // Disarmed: the guards' drops issue REAL route commands.
        let result = ManuallyDrop::new(routing.install_with(
            &tun("hole-tun"),
            ip.parse().unwrap(),
            &ipv4_gw(),
            |_, _| Ok(AddRouteOutcome::Added),
            by_words(|_, _| unreachable!("a successful install must not roll back")),
        ));
        let routes = result
            .as_ref()
            .unwrap_or_else(|failure| panic!("loopback {ip}: install succeeds when every command does: {failure:?}"));
        assert!(
            routes.bypass.is_none(),
            "loopback {ip}: no bypass went in, so no bypass guard comes back"
        );
    }
}

// Routes already in the table =========================================================================================
//
// An add that finds an identical route (same interface, prefix and next hop) already in the table uses it and does not
// record it: it carries traffic like an added route, and the stop leaves it for whoever put it there.

/// The bypass and the low IPv4 split are already in the table: the install succeeds, the splits count as routed, the
/// record names only what this install added, and the stop deletes only that.
#[skuld::test]
fn a_route_already_in_the_table_is_used_and_left_at_the_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    let already_there = |argv: &[String]| names_the_server(argv) || argv.iter().any(|a| a == "0.0.0.0/1");

    // Disarmed: the guards' drops issue REAL route commands.
    let mut result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            if already_there(&words(op)) {
                Ok(AddRouteOutcome::Present)
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(|_, _| unreachable!("a complete install must not roll back")),
    ));
    let routes = result
        .as_mut()
        .expect("routes already in the table complete the install");

    assert_eq!(
        load_record(tmp.path())
            .expect("the routes this install added are recorded")
            .installed,
        [RouteId::SplitV4High, RouteId::SplitV6Low, RouteId::SplitV6High],
        "a route already in the table is not this install's to record"
    );
    assert_eq!(
        routes.splits.routed_families(),
        RoutedFamilies { v4: true, v6: true },
        "a split already in the table carries traffic"
    );
    assert!(
        routes.bypass.is_none(),
        "a bypass already in the table has no guard to delete it"
    );

    let deleted = RefCell::new(Vec::new());
    routes.splits.teardown_with(by_words(|argv, _| {
        deleted.borrow_mut().push(argv.to_vec());
        Ok(())
    }));
    let deleted = deleted.into_inner();
    assert_eq!(
        deleted.len(),
        3,
        "the stop deletes the three splits it added: {deleted:?}"
    );
    assert!(
        !deleted.iter().any(|argv| already_there(argv)),
        "the stop leaves the route that was already there: {deleted:?}"
    );
    assert!(load_record(tmp.path()).is_none(), "nothing recorded is left");
}

/// A fatal route that is neither added nor already there still fails the install.
#[skuld::test]
fn a_route_neither_added_nor_present_still_fails_the_install() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    // Disarmed: the guards' drops issue REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            let argv = words(op);
            if names_the_server(&argv) {
                Ok(AddRouteOutcome::Present)
            } else if argv.iter().any(|a| a == "128.0.0.0/1") {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(|_, _| Ok(())),
    ));
    let failure = result
        .as_ref()
        .err()
        .expect("a split that did not go in fails the install");
    assert!(
        failure.bypass.is_none(),
        "the bypass was already there, so no guard for it comes back"
    );
}

/// The write that drops a route already in the table from the record fails, and the install then fails: the
/// rollback's record does not name that route, so no later recovery deletes it.
#[skuld::test]
fn a_rollback_does_not_record_a_route_already_in_the_table_whose_narrowing_write_failed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let routing = SystemRouting::new(dir.to_path_buf(), None);
    // Disarmed: the bypass guard's drop issues a REAL route command.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            if words(op).iter().any(|a| a == "128.0.0.0/1") {
                // Fails the narrowing write after this add, and the next add's record write, which ends the install.
                block_next_save(dir);
                Ok(AddRouteOutcome::Present)
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(move |_, _| {
            // The rollback's delete of the low split; the record's writes land again from here.
            let blocked = dir.join(STATE_FILE_NAME);
            if blocked.is_dir() {
                std::fs::remove_dir(&blocked).unwrap();
            }
            Ok(())
        }),
    ));
    let failure = result
        .as_ref()
        .err()
        .expect("a record write that fails before an add fails the install");
    assert!(failure.bypass.is_some(), "the bypass went in, so its guard comes back");
    assert_eq!(
        load_record(dir)
            .expect("the bypass is still recorded, for its guard")
            .installed,
        [RouteId::ServerBypass],
        "the route already in the table is not this install's, failed write or not"
    );
}

/// When the event whose message is `message` is logged, puts back at `path` the record `left` holds, in place of the
/// directory `block_next_save` put there: a failed write leaves the file it would have replaced, and the next one lands.
struct RestoreOn {
    message: &'static str,
    path: PathBuf,
    left: Arc<Mutex<Option<Vec<u8>>>>,
    fired: Arc<std::sync::atomic::AtomicBool>,
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for RestoreOn {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        if message.0 != self.message {
            return;
        }
        if let Some(bytes) = self.left.lock().unwrap().take() {
            std::fs::remove_dir(&self.path).unwrap();
            std::fs::write(&self.path, bytes).unwrap();
            self.fired.store(true, Ordering::SeqCst);
        }
    }
}

/// Every route is already in the table, and the write that drops the last of them from the record fails: the install
/// writes the record once more before it returns, so a crash after it leaves no record naming a route it did not add.
/// An earlier run's route the sweep could not delete keeps the record on disk.
#[skuld::test]
fn an_install_rewrites_a_record_a_failed_write_left_naming_a_route_already_in_the_table() {
    use tracing_subscriber::layer::SubscriberExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let path = dir.join(STATE_FILE_NAME);
    save_record(dir, &session_state(vec![RouteId::SplitV4Low]), None).unwrap();
    let routing = SystemRouting::new(dir.to_path_buf(), None);
    let left = Arc::new(Mutex::new(None));
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _log = garter::tracing_test::set_default_in_current_thread(tracing_subscriber::registry().with(RestoreOn {
        message: "failed to checkpoint route-state after install command",
        path: path.clone(),
        left: Arc::clone(&left),
        fired: Arc::clone(&fired),
    }));
    // Disarmed: the guards' drops issue REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("utun7"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            if words(op).iter().any(|a| a == "8000::/1") {
                // The record as this add's pre-command write left it; the narrowing write after it, the last, fails.
                *left.lock().unwrap() = Some(std::fs::read(&path).unwrap());
                block_next_save(dir);
            }
            Ok(AddRouteOutcome::Present)
        },
        // The earlier run's route is not confirmed gone, so the sweep keeps it.
        by_words(|_, _| Err(CommandFailure::Exit(1))),
    ));
    result
        .as_ref()
        .expect("routes already in the table complete the install");
    assert!(
        fired.load(Ordering::SeqCst),
        "HARNESS: the narrowing write after the last add failed"
    );
    let record = load_record(dir).expect("the earlier run's route keeps the record");
    assert!(
        !record.stale.is_empty(),
        "HARNESS: the earlier run's route is carried as stale: {record:?}"
    );
    assert_eq!(
        record.installed,
        Vec::<RouteId>::new(),
        "the record names a route this install did not add"
    );
}

/// Every route is already in the table, the write that drops the last of them from the record fails, and so does the
/// write that corrects it at the end of the install: the install fails closed instead of reporting a tunnel whose record
/// names a route it did not add. Its rollback deletes nothing, and once the record can be written it removes it.
#[skuld::test]
fn an_install_whose_record_cannot_be_corrected_fails_closed() {
    use tracing_subscriber::layer::SubscriberExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let path = dir.join(STATE_FILE_NAME);
    let routing = SystemRouting::new(dir.to_path_buf(), None);
    let left = Arc::new(Mutex::new(None));
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // A failed write leaves the file it would have replaced; the writes after the correcting one land.
    let _log = garter::tracing_test::set_default_in_current_thread(tracing_subscriber::registry().with(RestoreOn {
        message: "failed to correct the route record at the end of the install",
        path: path.clone(),
        left: Arc::clone(&left),
        fired: Arc::clone(&fired),
    }));
    // Disarmed: a guard's drop issues REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            if words(op).iter().any(|a| a == "8000::/1") {
                // The record as this add's pre-command write left it; every write from the narrowing one on fails.
                *left.lock().unwrap() = Some(std::fs::read(&path).unwrap());
                block_next_save(dir);
            }
            Ok(AddRouteOutcome::Present)
        },
        by_words(|_, _| unreachable!("no route is this install's to delete")),
    ));
    assert!(
        fired.load(Ordering::SeqCst),
        "HARNESS: the write that corrects the record failed"
    );
    let failure = result
        .as_ref()
        .err()
        .expect("an install whose record names a route it did not add fails closed");
    assert!(
        failure.bypass.is_none(),
        "the bypass was already there, so no guard for it comes back"
    );
    assert!(
        !path.exists(),
        "the rollback leaves a record naming a route this install did not add: {:?}",
        load_record(dir)
    );
}

/// An add that never ran leaves its route's fate unknown, so the rollback keeps it recorded for recovery.
#[skuld::test]
fn a_rollback_keeps_recorded_the_route_whose_add_never_ran() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    // Disarmed: the bypass guard's drop issues a REAL route command.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            if words(op).iter().any(|a| a == "128.0.0.0/1") {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(|_, _| Ok(())),
    ));
    assert!(result.is_err(), "a fatal add that never ran fails the install");
    assert_eq!(
        load_record(tmp.path())
            .expect("the bypass and the unknown split stay recorded")
            .installed,
        [RouteId::ServerBypass, RouteId::SplitV4High],
        "the rollback deletes the low split and keeps the split whose add never ran"
    );
}

// `SystemSplitRoutes::routed_families` ================================================================================
//
// Ground truth for `hole_bridge::dns::system::Dns::apply`'s address-family filter: which
// address families this guard's OWN `installed` set actually landed, read
// directly off the field — no OS probe, no second measurement. Constructed
// through `InstalledRoutes::over` (not through `install_with`), which states
// the routed set directly, so each partial set is one line. Every field but
// `routed` is a placeholder — `routed_families` reads only that one.
#[skuld::test]
fn routed_families_reports_only_the_splits_that_landed() {
    let tmp = tempfile::tempdir().unwrap();
    // Disarmed: the guards' drops issue REAL route commands, which the
    // `Routing` test-isolation contract forbids from a unit test.
    let splits_over = |routed: Vec<RouteId>| {
        ManuallyDrop::new(InstalledRoutes::over(
            Arc::new(state::file(tmp.path())),
            None,
            session_state(routed.clone()),
            routed,
        ))
    };

    let both = splits_over(vec![
        RouteId::SplitV4Low,
        RouteId::SplitV4High,
        RouteId::SplitV6Low,
        RouteId::SplitV6High,
    ]);
    assert_eq!(both.splits.routed_families(), RoutedFamilies { v4: true, v6: true });

    let v4_only = splits_over(vec![RouteId::SplitV4Low, RouteId::SplitV4High]);
    assert_eq!(v4_only.splits.routed_families(), RoutedFamilies { v4: true, v6: false });

    // The case the doc calls out and the two above miss: exactly ONE half of a
    // split pair landed. A single half routes nothing — the other half of the
    // address space still exits outside the tunnel — so it must read as "family
    // not routed". A `contains`-per-half implementation that used `||` instead
    // of `&&` passes both cases above and fails only here.
    let half_pairs = splits_over(vec![RouteId::SplitV4Low, RouteId::SplitV6High]);
    assert_eq!(
        half_pairs.splits.routed_families(),
        RoutedFamilies { v4: false, v6: false },
        "one half of a pair routes nothing, so neither family may read as routed"
    );
}

// Phase classification ================================================================================================
//
// Nothing to test at runtime. Each runner accepts only its own phase type, and
// the command types differ too (`SetupCommand` vs `RouteCommand`), so a
// mismatched pairing does not compile. Which family is which is a `const`
// pinned by the `const _: () = assert!(..)` pair in routing.rs; a
// `#[skuld::test]` over it would be vacuous (clippy::assertions_on_constants).

// recover_routes_with tests ===========================================================================================
//
// These use an injectable per-command runner so the test doesn't shell out.

#[skuld::test]
fn recover_without_state_file_is_a_noop() {
    // No state file means the previous run installed no routes (the
    // write-ordering contract persists state BEFORE any routing
    // mutation), so recovery issues zero commands. Load-bearing for the
    // parallel e2e harness: a SOCKS5-only bridge with an empty state dir
    // must not delete the splits out from under a concurrent TUN
    // bridge.
    let tmp = tempfile::tempdir().unwrap();
    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    assert!(log.is_empty(), "expected no commands with no state file, got {log:?}");
    assert!(!tmp.path().join(STATE_FILE_NAME).exists());
}

#[skuld::test]
fn recover_with_state_file_runs_split_then_bypass_then_clears() {
    let tmp = tempfile::tempdir().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: planned_routes(ipv4_server()),
        stale: Vec::new(),
    };
    save_record(tmp.path(), &persisted_state, None).unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    assert_eq!(
        commands_in_phase(&log, BestEffortPhase::RecoverSplit).len(),
        4,
        "expected the 4 split deletes, got {log:?}"
    );
    assert_eq!(
        commands_in_phase(&log, BestEffortPhase::RecoverBypass).len(),
        1,
        "expected the bypass delete, got {log:?}"
    );
    let first_bypass = log
        .iter()
        .position(|(p, _)| *p == BestEffortPhase::RecoverBypass)
        .expect("bypass phase must run");
    assert!(
        log[..first_bypass]
            .iter()
            .all(|(p, _)| *p == BestEffortPhase::RecoverSplit),
        "split phase must run before bypass phase, got {log:?}"
    );
    assert!(
        !tmp.path().join(STATE_FILE_NAME).exists(),
        "state file should be cleared after recovery"
    );
}

/// Crash recovery must inherit the loopback guard: a persisted loopback
/// `server_ip` yields no bypass command in the recover-bypass phase (only the
/// 4 split deletes). Guards against re-leaking the recovery path if the guard
/// were ever moved out of `platform_teardown_commands` to the call sites.
#[skuld::test]
fn recover_with_loopback_server_skips_bypass() {
    let tmp = tempfile::tempdir().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: loopback,
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: planned_routes(loopback),
        stale: Vec::new(),
    };
    save_record(tmp.path(), &persisted_state, None).unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    assert!(
        commands_in_phase(&log, BestEffortPhase::RecoverBypass).is_empty(),
        "a loopback server installs no bypass, so its recovery phase has nothing to delete, got {log:?}"
    );
    assert!(
        !mentions_addr(&commands_in_phase(&log, BestEffortPhase::RecoverSplit), "127.0.0.1"),
        "loopback recovery must not reference the server address, got {log:?}"
    );
}

// Teardown/recovery has no error channel, so a command that fails to SPAWN means its route may
// still be installed — it must stay recorded for the next start to retry,
// never silently discarded.

#[skuld::test]
fn recover_keeps_state_file_when_every_command_fails_to_spawn() {
    let tmp = tempfile::tempdir().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: planned_routes(ipv4_server()),
        stale: Vec::new(),
    };
    save_record(tmp.path(), &persisted_state, None).unwrap();

    let failing = by_words(
        |_cmd: &[String], _phase: BestEffortPhase| -> Result<(), CommandFailure> {
            Err(CommandFailure::Spawn(std::io::Error::other("simulated runner failure")))
        },
    );
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        failing,
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let remaining = load_record(tmp.path()).expect("a spawn failure on every command must keep the state file");
    assert_eq!(
        remaining.installed,
        planned_routes(ipv4_server()),
        "nothing could be confirmed gone, so every recorded route stays recorded"
    );
}

#[skuld::test]
fn recover_narrows_the_state_file_to_the_command_that_failed_to_spawn() {
    let tmp = tempfile::tempdir().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: planned_routes(ipv4_server()),
        stale: Vec::new(),
    };
    save_record(tmp.path(), &persisted_state, None).unwrap();

    let failing_one = by_words(
        |cmd: &[String], _phase: BestEffortPhase| -> Result<(), CommandFailure> {
            if cmd.iter().any(|a| a == "::/1") {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated runner failure")))
            } else {
                Ok(())
            }
        },
    );
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        failing_one,
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let remaining = load_record(tmp.path()).expect("the unconfirmed route must stay recorded");
    assert_eq!(
        remaining.installed,
        vec![RouteId::SplitV6Low],
        "only the route whose delete failed to spawn should remain, got {:?}",
        remaining.installed
    );
}

/// Defensive: an `installed` id with no possible teardown command for the
/// recorded `server_ip` (unreachable from any production writer — every
/// writer keeps `installed` a subset of `planned_routes(server_ip)` — but
/// reachable via a hand-edited file) can never be attempted, so it can never
/// drain from `still_installed`. It must be dropped up front instead of
/// pinning the state file open forever.
#[skuld::test]
fn recover_drops_an_unplannable_id_instead_of_looping_forever() {
    let tmp = tempfile::tempdir().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: loopback,
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: vec![RouteId::ServerBypass], // unplannable: loopback never installs a bypass
        stale: Vec::new(),
    };
    save_record(tmp.path(), &persisted_state, None).unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    assert!(
        !tmp.path().join(STATE_FILE_NAME).exists(),
        "an unplannable id must not permanently pin the state file open"
    );
}

#[skuld::test]
fn recover_invokes_cover_sweep_even_without_route_state() {
    // A crashed cutover can leave a cover engaged with the routes already torn
    // down (no route-state file). The cover sweep must run regardless.
    let tmp = tempfile::tempdir().unwrap();
    let log: RefCell<Captured> = RefCell::new(Vec::new());
    let swept = std::cell::Cell::new(false);
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| swept.set(true),
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    assert!(log.into_inner().is_empty(), "no route-state file => no route commands");
    assert!(swept.get(), "recover_routes_with must invoke the cover sweep");
}

// recover_routes_with lockdown wiring =================================================================================

#[skuld::test]
fn recover_sweeps_lockdown_when_intent_off_and_present() {
    // NO route-state file — proves the lockdown decision is decoupled from
    // bridge-routes.json (keyed on the injected presence probe instead).
    let tmp = tempfile::tempdir().unwrap();
    let log: RefCell<Captured> = RefCell::new(Vec::new());
    let decided: std::cell::Cell<Option<CoverRecovery>> = std::cell::Cell::new(None);
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Live,
        |_lock, decision, _| decided.set(Some(decision)),
    );
    assert_eq!(decided.get(), Some(CoverRecovery::Sweep));
}

#[skuld::test]
fn recover_adopts_lockdown_when_intent_on_and_present() {
    let tmp = tempfile::tempdir().unwrap();
    let log: RefCell<Captured> = RefCell::new(Vec::new());
    let decided: std::cell::Cell<Option<CoverRecovery>> = std::cell::Cell::new(None);
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::On,
        || CoverPresence::Live,
        |_lock, d, _| decided.set(Some(d)),
    );
    assert_eq!(decided.get(), Some(CoverRecovery::Adopt));
}

#[skuld::test]
fn recover_lockdown_noop_when_cover_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let log: RefCell<Captured> = RefCell::new(Vec::new());
    let decided: std::cell::Cell<Option<CoverRecovery>> = std::cell::Cell::new(None);
    // Probe says no cover present => Noop regardless of intent.
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::On,
        || CoverPresence::Absent,
        |_lock, d, _| decided.set(Some(d)),
    );
    assert_eq!(decided.get(), Some(CoverRecovery::Noop), "absent cover => Noop");
}

/// Recovery reconciles the standing lockdown cover BEFORE sweeping the
/// transient one, and tells the sweep the standing cover is being adopted so it skips the
/// `/etc/pf.conf` reload.
///
/// Pinned here, not by an egress test: on macOS the transient `engage`'s
/// `pfctl -f -` replaces whatever ruleset is loaded with its own, and
/// `recover_lockdown(Adopt)` deliberately does not reload the standing one, so
/// after recovery the live ruleset is the transient leftover and, with a shared
/// permit IP, the egress assertions pass whether or not standing-adopt works.
#[skuld::test]
fn recover_orders_lockdown_before_transient_sweep_and_passes_adopting() {
    let dir = tempfile::tempdir().unwrap();

    // Record the call order and the `adopting` flag passed to sweep_cover.
    let order: RefCell<Vec<&'static str>> = RefCell::new(vec![]);
    let adopting_seen: RefCell<Option<bool>> = RefCell::new(None);

    recover_routes_with(
        dir.path(),
        None,
        Some("hole-tun"),
        by_words(|_cmd, _phase| Ok(())),
        |_lock, adopting| {
            order.borrow_mut().push("sweep_cover");
            *adopting_seen.borrow_mut() = Some(adopting);
        },
        /* lockdown_intent = */ || failclosed::lockdown_state::Intent::On,
        /* lockdown_present = */ || CoverPresence::Live, // standing cover present
        |_lock, decision, _tun_name| {
            order.borrow_mut().push("lockdown_recover");
            assert_eq!(decision, CoverRecovery::Adopt);
        },
    );

    assert_eq!(
        *order.borrow(),
        vec!["lockdown_recover", "sweep_cover"],
        "lockdown reconcile must run BEFORE the transient sweep"
    );
    assert_eq!(
        *adopting_seen.borrow(),
        Some(true),
        "sweep_cover must be told the standing cover is being adopted so it won't clobber it"
    );
}

// decide_cover_recovery ===============================================================================================

use failclosed::lockdown_state::Intent;
use CoverPresence::{Absent, Indeterminate, Live, Recorded, Unreachable};
use CoverRecovery::{Adopt, Noop, Sweep};

#[skuld::test]
fn cover_recovery_on_and_present_adopts() {
    assert_eq!(decide_cover_recovery(Intent::On, Live).action, Adopt);
}

#[skuld::test]
fn cover_recovery_off_and_present_sweeps() {
    assert_eq!(decide_cover_recovery(Intent::Off, Live).action, Sweep);
}

#[skuld::test]
fn cover_recovery_absent_is_noop_regardless_of_intent() {
    assert_eq!(decide_cover_recovery(Intent::On, Absent).action, Noop);
    assert_eq!(decide_cover_recovery(Intent::Off, Absent).action, Noop);
}

/// Every cell of the intent x presence table, spelled out. A wildcard here
/// would let a new variant of either axis silently inherit a neighbour's
/// answer; the point of the table is that each cell was decided.
const RECOVERY_TABLE: [(Intent, CoverPresence, CoverRecovery, bool); 20] = [
    (Intent::On, Live, Adopt, false),
    (Intent::On, Recorded, Adopt, false),
    (Intent::On, Indeterminate, Adopt, false),
    (Intent::On, Absent, Noop, false),
    (Intent::On, Unreachable, Noop, false),
    (Intent::Off, Live, Sweep, false),
    (Intent::Off, Recorded, Sweep, false),
    (Intent::Off, Indeterminate, Sweep, false),
    (Intent::Off, Absent, Noop, false),
    (Intent::Off, Unreachable, Noop, false),
    (Intent::Unset, Live, Adopt, true),
    (Intent::Unset, Recorded, Adopt, false),
    (Intent::Unset, Indeterminate, Noop, false),
    (Intent::Unset, Absent, Noop, false),
    (Intent::Unset, Unreachable, Noop, false),
    (Intent::Unreadable, Live, Adopt, false),
    (Intent::Unreadable, Recorded, Adopt, false),
    (Intent::Unreadable, Indeterminate, Adopt, false),
    (Intent::Unreadable, Absent, Noop, false),
    (Intent::Unreadable, Unreachable, Noop, false),
];

#[skuld::test]
fn cover_recovery_is_closed_over_intent_and_presence() {
    for (intent, presence, action, record_intent_on) in RECOVERY_TABLE {
        assert_eq!(
            decide_cover_recovery(intent, presence),
            Recovery {
                action,
                record_intent_on,
                presence,
            },
            "cell ({intent:?}, {presence:?}) must be {action:?} with record_intent_on={record_intent_on}"
        );
    }
}

#[skuld::test]
fn cover_recovery_sweeps_only_on_an_explicit_off_intent() {
    // Sweep is the only action that removes protection, and a missing or
    // unreadable intent file is not an "off".
    for (intent, presence, action, _) in RECOVERY_TABLE {
        if action == Sweep {
            assert_eq!(
                intent,
                Intent::Off,
                "only an explicit recorded off may sweep, not {intent:?} ({presence:?})"
            );
        }
    }
    for presence in [Live, Recorded, Indeterminate, Absent, Unreachable] {
        for intent in [Intent::On, Intent::Unset, Intent::Unreadable] {
            assert_ne!(
                decide_cover_recovery(intent, presence).action,
                Sweep,
                "({intent:?}, {presence:?}) must not sweep"
            );
        }
    }
}

#[skuld::test]
fn cover_recovery_records_intent_only_on_a_live_cover() {
    // The repair write is grounded in a positive OS measurement, never
    // inferred from a state file or from an unusable answer, and only over an
    // intent nobody recorded: the same answer `promote_unrecorded` gives.
    for intent in [Intent::On, Intent::Off, Intent::Unset, Intent::Unreadable] {
        for presence in [Live, Recorded, Indeterminate, Absent, Unreachable] {
            let expected = presence == Live && intent == Intent::Unset;
            assert_eq!(
                decide_cover_recovery(intent, presence).record_intent_on,
                expected,
                "({intent:?}, {presence:?}) record_intent_on must be {expected}"
            );
        }
    }
}

#[skuld::test]
fn cover_recovery_writes_only_where_the_starts_promotion_would() {
    for intent in [Intent::On, Intent::Off, Intent::Unset, Intent::Unreadable] {
        for presence in [Live, Recorded, Indeterminate, Absent, Unreachable] {
            if decide_cover_recovery(intent, presence).record_intent_on {
                assert_eq!(
                    presence, Live,
                    "({intent:?}, {presence:?}) writes without a measured cover"
                );
                assert!(
                    intent.admits_adoption_promotion(),
                    "({intent:?}, {presence:?}) writes over an intent the promotion declines"
                );
            }
        }
    }
}

#[skuld::test]
fn cover_recovery_is_inert_when_the_os_is_unreachable_or_clean() {
    for presence in [Absent, Unreachable] {
        for intent in [Intent::On, Intent::Off, Intent::Unset, Intent::Unreadable] {
            assert_eq!(
                decide_cover_recovery(intent, presence),
                Recovery {
                    action: Noop,
                    record_intent_on: false,
                    presence,
                },
                "({intent:?}, {presence:?}) must be wholly inert"
            );
        }
    }
}

#[skuld::test]
fn recover_passes_adopting_only_on_adopt() {
    // The value handed to `sweep_cover` is `adopt` (the Adopt decision), NOT
    // mere cover presence. The discriminating case is Sweep (recorded off +
    // cover present): a standing cover IS present, yet the transient restore
    // must run (false) because the standing ruleset is being torn down — so
    // passing "present" instead of "adopting" would wrongly skip the restore.
    // Walked over the whole decision table so a new cell cannot be added
    // without deciding what the transient sweep is told.
    for (intent, presence, action, _) in RECOVERY_TABLE {
        let expected = action == Adopt;
        let dir = tempfile::tempdir().unwrap();
        let adopting_seen: RefCell<Option<bool>> = RefCell::new(None);
        recover_routes_with(
            dir.path(),
            None,
            Some("hole-tun"),
            by_words(|_c, _p| Ok(())),
            |_d, adopting| *adopting_seen.borrow_mut() = Some(adopting),
            || intent,
            || presence,
            |_lock, _decision, _tun_name| {},
        );
        assert_eq!(
            *adopting_seen.borrow(),
            Some(expected),
            "intent={intent:?} presence={presence:?} => sweep_cover adopting must be {expected}"
        );
    }
}

// Recovery dispatch ===================================================================================================

#[skuld::test]
fn adopt_deletes_nothing() {
    // With a wiped state dir, `Unset` x `Live` decides Adopt — and Adopt must
    // not disengage a cover that may belong to a RUNNING first bridge. `Sweep`
    // is the only decision that can disengage the standing cover on either
    // platform, since the volatile-permit refresh lives in `engage_lockdown`.
    use failclosed::RecoveryDispatch;
    assert_eq!(
        failclosed::recovery_dispatch(Adopt),
        RecoveryDispatch::Inert,
        "Adopt must not disengage the standing cover"
    );
    assert_eq!(
        failclosed::recovery_dispatch(Noop),
        RecoveryDispatch::Inert,
        "Noop must not disengage the standing cover"
    );
    assert_eq!(
        failclosed::recovery_dispatch(Sweep),
        RecoveryDispatch::Disengage,
        "Sweep is the sole cover-disengaging decision"
    );
}

#[skuld::test]
fn only_an_explicit_off_intent_reaches_the_os() {
    // Walk the whole decision table and confirm the only cells that dispatch an
    // OS mutation are the recorded-off ones. A regression that made a wiped
    // state dir sweep again shows up here as an extra dispatching cell.
    use failclosed::RecoveryDispatch;
    for (intent, presence, _, _) in RECOVERY_TABLE {
        let action = decide_cover_recovery(intent, presence).action;
        if failclosed::recovery_dispatch(action) == RecoveryDispatch::Disengage {
            assert_eq!(
                intent,
                Intent::Off,
                "({intent:?}, {presence:?}) reached the OS without an explicit recorded off"
            );
        }
    }
}

// Intent repair =======================================================================================================
//
// The repair's `owner` is not asserted here. `chown_path` is a no-op off macOS,
// and a self-chown is vacuous (the temp dir is already self-owned), so only a
// macOS root lane chowning to a FIXED foreign uid could discriminate it — the
// same reason `hole_common::update_marker`'s owner proof rides
// `crates/hole/tests/elevated_ownership_privileged.rs`.

/// Drive `recover_routes_with` over `dir` with an injected presence, deriving
/// the intent from `dir` exactly as production does.
fn recover_over(dir: &Path, presence: CoverPresence) -> (Recovery, Option<CoverRecovery>) {
    let acted: std::cell::Cell<Option<CoverRecovery>> = std::cell::Cell::new(None);
    let decision = recover_routes_with(
        dir,
        None,
        Some("hole-tun"),
        by_words(|_c, _p| Ok(())),
        |_d, _a| {},
        || failclosed::lockdown_state::load_intent(dir),
        || presence,
        |_lock, action, _tun_name| acted.set(Some(action)),
    );
    (decision, acted.get())
}

#[skuld::test]
fn recover_records_the_intent_when_a_live_cover_has_none() {
    // A wiped or recreated state dir over a LIVE cover: the measured truth is
    // written back and the cover is adopted, not swept.
    let dir = tempfile::tempdir().unwrap();
    let (decision, acted) = recover_over(dir.path(), Live);

    assert_eq!(
        acted,
        Some(Adopt),
        "a live cover with no recorded intent must be adopted"
    );
    assert_eq!(decision.action, Adopt);
    assert!(decision.record_intent_on);
    assert_eq!(
        failclosed::lockdown_state::load_intent(dir.path()),
        Intent::On,
        "the repaired intent must be on disk so the tray keeps offering the escape"
    );
}

#[skuld::test]
fn recover_records_the_intent_before_acting_on_it() {
    // Ordering, not just outcome: the write lands before the recover action, so
    // a crash between them leaves an intent that reads armed rather than one
    // that would sweep on the next start.
    let dir = tempfile::tempdir().unwrap();
    let observed: std::cell::Cell<Option<Intent>> = std::cell::Cell::new(None);
    recover_routes_with(
        dir.path(),
        None,
        Some("hole-tun"),
        by_words(|_c, _p| Ok(())),
        |_d, _a| {},
        || failclosed::lockdown_state::load_intent(dir.path()),
        || Live,
        |_lock, _action, _tun_name| observed.set(Some(failclosed::lockdown_state::load_intent(dir.path()))),
    );
    assert_eq!(
        observed.get(),
        Some(Intent::On),
        "the intent file must already read On when the recover action runs"
    );
}

/// A route record for recovery to work through, so the injected route runner actually runs.
fn route_record() -> RouteState {
    RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: planned_routes(ipv4_server()),
        stale: Vec::new(),
    }
}

/// Route recovery runs before recovery takes the cover lock, so a user's `Off` that lands during it is what the
/// decision reads: the cover is swept as the `Off` says, not adopted over a stale `Unset`, and the `Off` survives.
#[skuld::test]
fn recovery_does_not_adopt_over_an_off_that_lands_during_route_recovery() {
    let dir = tempfile::tempdir().unwrap();
    save_record(dir.path(), &route_record(), None).unwrap();
    let acted: std::cell::Cell<Option<CoverRecovery>> = std::cell::Cell::new(None);
    let landed = std::cell::Cell::new(false);
    let decision = recover_routes_with(
        dir.path(),
        None,
        Some("hole-tun"),
        by_words(|_c, _p| {
            if !landed.replace(true) {
                let lock = failclosed::CoverLock::acquire(dir.path());
                failclosed::lockdown_state::set_enabled(&lock, false, None).unwrap();
            }
            Ok(())
        }),
        |_lock, _adopting| {},
        || failclosed::lockdown_state::load_intent(dir.path()),
        || Live,
        |_lock, action, _tun_name| acted.set(Some(action)),
    );

    assert!(landed.get(), "the Off landed during route recovery");
    assert_eq!(acted.get(), Some(Sweep), "the Off the decision read decides the action");
    assert_eq!(decision.action, Sweep);
    assert!(!decision.record_intent_on, "nothing was repaired");
    assert_eq!(
        failclosed::lockdown_state::load_intent(dir.path()),
        Intent::Off,
        "the user's Off is never turned into On"
    );
}

/// The decision's `Unset` and the file can still disagree under the lock (the second read can fail), so a promotion
/// the file declines is warned and skipped: the record stays as it is and recovery carries on.
#[skuld::test]
fn a_promotion_the_file_declines_is_warned_and_skipped() {
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let dir = tempfile::tempdir().unwrap();
    {
        let lock = failclosed::CoverLock::acquire(dir.path());
        failclosed::lockdown_state::set_enabled(&lock, false, None).unwrap();
    }
    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    #[derive(Debug, PartialEq)]
    enum Step {
        Recover(CoverRecovery, Option<String>),
        Sweep { adopting: bool },
    }
    let steps = std::cell::RefCell::new(Vec::new());
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        recover_routes_with(
            dir.path(),
            None,
            Some("hole-tun"),
            by_words(|_c, _p| Ok(())),
            |_lock, adopting| steps.borrow_mut().push(Step::Sweep { adopting }),
            || Intent::Unset,
            || Live,
            |_lock, action, tun_name| {
                steps
                    .borrow_mut()
                    .push(Step::Recover(action, tun_name.map(str::to_owned)))
            },
        );
    }
    assert_eq!(
        steps.into_inner(),
        [
            Step::Recover(Adopt, Some("hole-tun".into())),
            Step::Sweep { adopting: true }
        ],
        "the decline must not stop the Adopt or the sweep"
    );

    let log = writer.snapshot();
    assert!(
        log.contains("declined the promotion"),
        "the decline must be warned: {log}"
    );
    assert_eq!(
        failclosed::lockdown_state::load_intent(dir.path()),
        Intent::Off,
        "the record is left as it was"
    );
}

/// The same window with an `On` landing over a recorded `Off`: the cover is adopted as the `On` says, not swept on
/// the `Off` a read taken before route recovery would have seen.
#[skuld::test]
fn recovery_does_not_sweep_a_cover_armed_during_route_recovery() {
    let dir = tempfile::tempdir().unwrap();
    save_record(dir.path(), &route_record(), None).unwrap();
    {
        let lock = failclosed::CoverLock::acquire(dir.path());
        failclosed::lockdown_state::set_enabled(&lock, false, None).unwrap();
    }
    let acted: std::cell::Cell<Option<CoverRecovery>> = std::cell::Cell::new(None);
    let landed = std::cell::Cell::new(false);
    let decision = recover_routes_with(
        dir.path(),
        None,
        Some("hole-tun"),
        by_words(|_c, _p| {
            if !landed.replace(true) {
                let lock = failclosed::CoverLock::acquire(dir.path());
                failclosed::lockdown_state::set_enabled(&lock, true, None).unwrap();
            }
            Ok(())
        }),
        |_lock, _adopting| {},
        || failclosed::lockdown_state::load_intent(dir.path()),
        || Live,
        |_lock, action, _tun_name| acted.set(Some(action)),
    );

    assert!(landed.get(), "the On landed during route recovery");
    assert_eq!(acted.get(), Some(Adopt));
    assert_eq!(decision.action, Adopt);
    assert_eq!(failclosed::lockdown_state::load_intent(dir.path()), Intent::On);
}

/// An unreadable record may hold the user's `Off` (a newer or garbled schema): the cover is adopted and the
/// record is left exactly as it is.
#[skuld::test]
fn recover_adopts_a_live_cover_and_leaves_an_unreadable_intent_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(failclosed::lockdown_state::STATE_FILE_NAME);
    let garbled = b"{corrupt";
    std::fs::write(&path, garbled).unwrap();
    let (decision, acted) = recover_over(dir.path(), Live);

    assert_eq!(acted, Some(Adopt));
    assert!(!decision.record_intent_on);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        garbled,
        "not one byte of it is rewritten"
    );
    assert_eq!(failclosed::lockdown_state::load_intent(dir.path()), Intent::Unreadable);
}

/// A read that fails (a directory at the name) classifies `Unreadable` as well, and is left alone.
#[skuld::test]
fn recover_leaves_an_intent_whose_read_fails_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(failclosed::lockdown_state::STATE_FILE_NAME);
    std::fs::create_dir(&path).unwrap();
    let (decision, acted) = recover_over(dir.path(), Live);

    assert_eq!(acted, Some(Adopt));
    assert!(!decision.record_intent_on);
    assert!(path.is_dir(), "the name still holds what it held");
    assert_eq!(failclosed::lockdown_state::load_intent(dir.path()), Intent::Unreadable);
}

#[skuld::test]
fn recover_writes_no_intent_file_when_the_host_is_clean() {
    // Every fresh install takes this path. Manufacturing an `enabled: true`
    // here would arm the kill switch on a host that never had a cover.
    let dir = tempfile::tempdir().unwrap();
    let (decision, acted) = recover_over(dir.path(), Absent);

    assert_eq!(acted, Some(Noop));
    assert!(!decision.record_intent_on);
    assert!(
        !dir.path().join(failclosed::lockdown_state::STATE_FILE_NAME).exists(),
        "a clean host must leave no intent file behind"
    );
}

#[skuld::test]
fn recover_adopts_but_writes_nothing_from_a_recorded_only_cover() {
    // macOS: a reboot flushes pf while the state file survives, so pf answers
    // "no label" and the file says a cover was engaged. Both halves matter — no
    // manufactured preference on disk, and an Adopt the bridge carries into
    // `standing_cover_expected` so the stale ruleset gets refreshed.
    let dir = tempfile::tempdir().unwrap();
    let (decision, acted) = recover_over(dir.path(), Recorded);

    assert_eq!(acted, Some(Adopt));
    assert!(!decision.record_intent_on);
    assert!(
        !dir.path().join(failclosed::lockdown_state::STATE_FILE_NAME).exists(),
        "an unconfirmed record is not grounds to write a preference"
    );
}

#[skuld::test]
fn recover_prefers_its_own_route_state_tun_name_over_the_fallback() {
    // The TUN-permit reclaim prefers THIS bridge's own prior
    // run's device — sourced from its own bridge-routes.json — over the
    // caller-supplied fallback, using a DIFFERENT name for each so the
    // precedence is actually exercised, not merely consistent with either.
    let dir = tempfile::tempdir().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun-from-state".into(),
        tun_luid: luid_of("hole-tun-from-state"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: planned_routes(ipv4_server()),
        stale: Vec::new(),
    };
    save_record(dir.path(), &persisted_state, None).unwrap();

    let seen: RefCell<Option<Option<String>>> = RefCell::new(None);
    recover_routes_with(
        dir.path(),
        None,
        Some("hole-tun-fallback"),
        by_words(|_c, _p| Ok(())),
        |_d, _a| {},
        || Intent::On,
        || Live,
        |_lock, _decision, tun_name| *seen.borrow_mut() = Some(tun_name.map(str::to_owned)),
    );
    assert_eq!(
        seen.into_inner(),
        Some(Some("hole-tun-from-state".to_owned())),
        "lockdown_recover must see this run's own persisted TUN name, not the fallback"
    );
}

#[skuld::test]
fn recover_falls_back_to_the_given_tun_name_when_no_route_state_exists() {
    // `bridge-routes.json`'s lifetime is anti-correlated with the condition the
    // reclaim needs: a clean `Cutover` teardown (the canonical Adopt path, kill
    // switch armed) drops the file via the route guards' drops before recovery ever
    // runs, and a crashed run's file is deleted by THIS SAME startup's recovery
    // before reaching this call. The caller-supplied name must be used instead
    // of skipping the reclaim.
    let dir = tempfile::tempdir().unwrap();
    let seen: RefCell<Option<Option<String>>> = RefCell::new(None);
    recover_routes_with(
        dir.path(),
        None,
        Some("hole-tun-fallback"),
        by_words(|_c, _p| Ok(())),
        |_d, _a| {},
        || Intent::On,
        || Live,
        |_lock, _decision, tun_name| *seen.borrow_mut() = Some(tun_name.map(str::to_owned)),
    );
    assert_eq!(
        seen.into_inner(),
        Some(Some("hole-tun-fallback".to_owned())),
        "with no route-state file, lockdown_recover must still see the caller's own device name"
    );
}

#[skuld::test]
fn recover_returns_its_decision() {
    // The bridge records the returned action as "a standing cover is live this
    // run", which is what keeps the escape visible independently of the file.
    for (intent, presence, action, record_intent_on) in RECOVERY_TABLE {
        let dir = tempfile::tempdir().unwrap();
        let returned = recover_routes_with(
            dir.path(),
            None,
            Some("hole-tun"),
            by_words(|_c, _p| Ok(())),
            |_d, _a| {},
            || intent,
            || presence,
            |_lock, _action, _tun_name| {},
        );
        assert_eq!(
            returned,
            Recovery {
                action,
                record_intent_on,
                presence,
            },
            "recover_routes_with must return the decision for ({intent:?}, {presence:?})"
        );
    }
}

// macOS teardown names no interface ===================================================================================
//
// Named for what is checked: the macOS delete argv carries no interface
// operand — no qualifier can be correct here, see [`RouteId`]'s doc. These assertions cannot show a
// delete is SCOPED — nothing at this layer can, since the argv never reaches
// route(8) here — only that it carries no such operand; selectivity is
// asserted where it actually lives, in the provenance tests below.
#[cfg(target_os = "macos")]
mod macos_teardown_names_no_interface {
    use super::*;

    const SPLIT_DESTS: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];

    /// route(8) resolves the operand after `-interface` (and after `-ifscope`)
    /// through `getifaddrs`/`if_nametoindex`, and exits on failure.
    fn names_an_interface(cmd: &[String]) -> bool {
        cmd.iter().any(|a| a == "-interface" || a == "-ifscope")
    }

    #[skuld::test]
    fn split_deletes_carry_no_interface_operand() {
        let cmds = teardown_argv("utun7", ipv4_server(), "en0");
        for cmd in &cmds {
            assert!(
                !names_an_interface(cmd),
                "a delete naming an interface aborts once that interface is gone, dropping the delete: {cmd:?}"
            );
        }
        for dest in SPLIT_DESTS {
            assert!(
                cmds.iter().any(|c| c.iter().any(|a| a == dest)),
                "no delete for {dest} in {cmds:?}"
            );
        }
    }

    #[skuld::test]
    fn crash_recovery_split_deletes_carry_no_interface_operand() {
        for cmd in platform_split_teardown_commands(luid_of("utun7")) {
            assert!(
                !names_an_interface(&words(&cmd.op)),
                "recovery delete names an interface: {cmd:?}"
            );
        }
    }

    /// The install DOES name the tun — `-interface` is what makes the route
    /// point at it. Asserted here so a later "make teardown and setup
    /// symmetric" edit cannot strip it.
    #[skuld::test]
    fn split_installs_still_name_the_tun() {
        let cmds = setup_argv("utun7", ipv4_server(), &ipv4_gw());
        for dest in SPLIT_DESTS {
            let cmd = cmds
                .iter()
                .find(|c| c.iter().any(|a| a == dest))
                .unwrap_or_else(|| panic!("no install for {dest} in {cmds:?}"));
            assert!(
                cmd.windows(2).any(|w| w[0] == "-interface" && w[1] == "utun7"),
                "install of {dest} must point at the tun: {cmd:?}"
            );
        }
    }
}

// Teardown is independent of the interface arguments ==================================================================

/// Teardown that embeds an interface name yields a command route(8) cannot
/// run once that interface is gone, as a crashed run's utun is. Driving
/// teardown with names that resolve to nothing must still emit every delete.
#[skuld::test]
fn teardown_emits_the_same_deletes_for_an_interface_that_no_longer_exists() {
    let live = teardown_argv("hole-tun", ipv4_server(), "en0");
    let dead = teardown_argv("hole-tun-gone-99", ipv4_server(), "en-gone-99");
    assert!(!live.is_empty(), "teardown must emit deletes at all");
    assert_eq!(
        dead.len(),
        live.len(),
        "a dead interface must not suppress deletes — the leaked routes are exactly the ones pointing at it"
    );
    for dest in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
        assert!(
            dead.iter().any(|c| c.iter().any(|a| a == dest)),
            "missing delete for {dest} with a dead interface: {dead:?}"
        );
    }
}

#[skuld::test]
fn crash_recovery_split_teardown_survives_a_dead_tun_name() {
    let dead = platform_split_teardown_commands(luid_of("hole-tun-gone-99"));
    assert_eq!(
        dead.len(),
        SPLIT_ROUTES.len(),
        "recovery runs after the utun is gone by definition; every split delete must still be emitted: {dead:?}"
    );
}

// Teardown provenance =================================================================================================
//
// A run that never installed `0.0.0.0/1` — because another VPN already held
// it, so `route add` failed — must not delete it. The
// table holds one entry per key, so if the entry is not ours, ours is already
// gone and the delete can only take out theirs.

#[skuld::test]
fn teardown_deletes_nothing_when_nothing_was_installed() {
    let cmds = guard_delete_argv(session_state(Vec::new()));
    assert!(
        cmds.is_empty(),
        "a run that installed no routes must issue no deletes, got {cmds:?}"
    );
}

#[skuld::test]
fn teardown_deletes_only_the_recorded_routes() {
    let installed = [RouteId::SplitV4High];
    let cmds = guard_delete_argv(session_state(installed.to_vec()));
    assert_eq!(cmds.len(), 1, "expected exactly the recorded delete, got {cmds:?}");
    assert!(
        cmds[0].iter().any(|a| a == "128.0.0.0/1"),
        "wrong route deleted: {cmds:?}"
    );
    assert!(
        !cmds.iter().flatten().any(|a| a == "0.0.0.0/1"),
        "a route this run failed to install belongs to whoever holds it now: {cmds:?}"
    );
}

#[skuld::test]
fn teardown_omits_the_bypass_when_it_was_not_installed() {
    let cmds = guard_delete_argv(session_state(SPLIT_ROUTES.to_vec()));
    assert!(
        !mentions_addr(&cmds, "1.2.3.4"),
        "a bypass absent from the record must not be deleted, got {cmds:?}"
    );
}

#[skuld::test]
fn recovery_deletes_only_the_recorded_routes() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::SplitV6Low],
            stale: Vec::new(),
        },
        None,
    )
    .unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    let split = commands_in_phase(&log, BestEffortPhase::RecoverSplit);
    assert_eq!(split.len(), 1, "expected one recorded split delete, got {log:?}");
    assert!(split[0].iter().any(|a| a == "::/1"), "wrong route: {split:?}");
    assert!(
        commands_in_phase(&log, BestEffortPhase::RecoverBypass).is_empty(),
        "the bypass was never installed, so there is nothing to delete, got {log:?}"
    );
}

/// Recovery ran the splits in its first phase; re-issuing them in the bypass
/// phase would delete whatever claimed the now-free prefix in between.
#[skuld::test]
fn recovery_bypass_phase_does_not_repeat_the_split_deletes() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: planned_routes(ipv4_server()),
            stale: Vec::new(),
        },
        None,
    )
    .unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    let split = commands_in_phase(&log, BestEffortPhase::RecoverSplit);
    let bypass = commands_in_phase(&log, BestEffortPhase::RecoverBypass);
    assert_eq!(split.len(), 4, "split phase deletes the 4 splits, got {log:?}");
    assert_eq!(
        bypass.len(),
        1,
        "bypass phase deletes the bypass and nothing else, got {log:?}"
    );
    assert!(mentions_addr(&bypass, "1.2.3.4"), "got {bypass:?}");
}

/// A `stale` group carried forward by an earlier `install`'s own sweep
/// (see `sweep_leftover_before_install`) must also be attempted by crash
/// recovery, not just the primary record — the whole point of carrying it
/// forward is that SOMETHING keeps retrying it. Uses a distinct
/// `tun_name`/`server_ip` for the stale group to prove recovery used ITS
/// OWN provenance, not the primary record's.
#[skuld::test]
fn recover_attempts_a_stale_group_and_clears_the_file_once_everything_drains() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::SplitV6Low],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun-old".into(),
                tun_luid: luid_of("hole-tun-old"),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                interface_luid: luid_of("en1"),
                original_gateway: "9.9.9.1".parse().unwrap(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    assert!(
        mentions_addr(&commands_in_phase(&log, BestEffortPhase::RecoverBypass), "9.9.9.9"),
        "the stale group's own bypass delete must be attempted, got {log:?}"
    );
    assert!(
        !tmp.path().join(STATE_FILE_NAME).exists(),
        "the state file must be cleared once BOTH the primary record and the stale group drain"
    );
}

/// The narrower case: only the stale group fails to confirm gone — the
/// state file must stay recorded (not cleared), even though the primary
/// record fully drained.
#[skuld::test]
fn recover_keeps_the_file_when_only_the_stale_group_fails_to_confirm_gone() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::SplitV6Low],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun-old".into(),
                tun_luid: luid_of("hole-tun-old"),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                interface_luid: luid_of("en1"),
                original_gateway: "9.9.9.1".parse().unwrap(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    // The primary record's own command confirms gone; the stale group's
    // does not.
    let stale_attempted = std::cell::Cell::new(false);
    let runner = by_words(
        |argv: &[String], _phase: BestEffortPhase| -> Result<(), CommandFailure> {
            if names_host(argv, "9.9.9.9") {
                stale_attempted.set(true);
                return Err(CommandFailure::Exit(1));
            }
            Ok(())
        },
    );
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        runner,
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    assert!(
        stale_attempted.get(),
        "the stale group's own bypass delete must actually be attempted, not just left recorded"
    );

    let remaining =
        load_record(tmp.path()).expect("the stale group's unconfirmed route must keep the state file recorded");
    assert!(
        remaining.installed.is_empty(),
        "the primary record fully drained: {:?}",
        remaining.installed
    );
    assert_eq!(
        remaining.stale,
        vec![state::StaleRecord {
            tun_name: "hole-tun-old".into(),
            tun_luid: luid_of("hole-tun-old"),
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en1".into(),
            interface_luid: luid_of("en1"),
            original_gateway: "9.9.9.1".parse().unwrap(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::ServerBypass],
        }],
        "the stale group must survive with its own provenance intact: {:?}",
        remaining.stale
    );
}

// The interfaces the record names =====================================================================================

/// The record names each route's interface by the LUID it was added on: the opened TUN's for the splits, the uplink's
/// (from the route row the bypass goes through) for the bypass. Zero on macOS, which has no LUID.
#[skuld::test]
fn the_record_keeps_the_luid_of_each_routes_interface() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    // Disarmed: the guards' drops would issue real route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| Ok(AddRouteOutcome::Added),
        |_: &RouteCommand, _| Ok(()),
    ));
    assert!(result.is_ok(), "every command confirmed: {:?}", result.as_ref().err());
    let record = load_record(tmp.path()).expect("a session keeps its record");
    assert_eq!(record.tun_luid, luid_of("hole-tun"), "the splits' interface");
    assert_eq!(record.interface_luid, luid_of("en0"), "the bypass's interface");
}

// Per-command checkpoint producer =====================================================================================
//
// The tests above validate the CONSUMER half: handed a finished `installed`
// list, teardown deletes only what it names. These validate the PRODUCER
// half — the code that builds that list one command at a time — by driving
// `run_setup_commands`/`run_teardown_commands` directly with a scripted
// runner (never a real route command, matching the test-isolation
// contract every other test in this file already relies on).

#[skuld::test]
fn setup_routes_pops_a_route_the_runner_reports_not_installed() {
    // A FATAL command reported not-installed aborts the phase (see
    // `a_host_with_ipv6_aborts_when_an_ipv6_add_fails`) — only a NON-fatal one
    // (an IPv6 split on a host with no IPv6 stack) pops and continues.
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &no_ipv6_stack_gw());
    let mut installed = Vec::new();
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        &mut Vec::new(),
        |op: &RouteOp, _phase| {
            let argv: &[String] = &words(op);
            if argv.iter().any(|a| a == "8000::/1") {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        |_ids| Ok(()),
    );
    assert!(result.is_ok());
    assert!(
        !installed.contains(&RouteId::SplitV6High),
        "a non-fatal route the runner reported not-installed must not be recorded: {installed:?}"
    );
    assert_eq!(installed.len(), 4, "the other 4 routes still install: {installed:?}");
}

/// A command whose spawn failed must not be rolled back — it never ran —
/// while the on-disk checkpoint from just before the failed spawn is left
/// naming it anyway (the accepted superset-of-one).
#[skuld::test]
fn setup_routes_excludes_a_spawn_failure_from_installed_but_not_from_the_last_checkpoint() {
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw());
    let (mut installed, mut uncertain) = (Vec::new(), Vec::new());
    let checkpoints: RefCell<Vec<Vec<RouteId>>> = RefCell::new(Vec::new());
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        &mut uncertain,
        |op: &RouteOp, _phase| {
            let argv: &[String] = &words(op);
            if argv.iter().any(|a| a == "::/1") {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        |ids| {
            checkpoints.borrow_mut().push(ids.to_vec());
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(
        installed,
        vec![RouteId::ServerBypass, RouteId::SplitV4Low, RouteId::SplitV4High],
        "a command that never spawned must not be rolled back: {installed:?}"
    );
    assert_eq!(
        uncertain,
        [RouteId::SplitV6Low],
        "a command that never spawned has an unknown fate"
    );
    let last_checkpoint = checkpoints.into_inner().pop().unwrap();
    assert_eq!(
        last_checkpoint,
        vec![
            RouteId::ServerBypass,
            RouteId::SplitV4Low,
            RouteId::SplitV4High,
            RouteId::SplitV6Low
        ],
        "the on-disk checkpoint from just before the failed spawn must still name the \
         speculative id — that's the accepted superset-of-one, got {last_checkpoint:?}"
    );
}

/// A pre-command checkpoint failure must abort setup — this codebase must
/// not run a mutation it failed to record first — and the never-durably-
/// recorded id must not be rolled back either, same as a runner spawn
/// failure.
#[skuld::test]
fn setup_routes_aborts_when_a_pre_command_checkpoint_fails() {
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw());
    let mut installed = Vec::new();
    let mut checkpoint_calls = 0u32;
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        &mut Vec::new(),
        |_, _phase| Ok(AddRouteOutcome::Added),
        |_ids| {
            checkpoint_calls += 1;
            // Fail the pre-command checkpoint of the 2nd command (call
            // sequence: cmd1 pre, cmd1 post, cmd2 pre, ...).
            if checkpoint_calls == 3 {
                Err(CheckpointFailure::Io {
                    kind: std::io::ErrorKind::Other,
                })
            } else {
                Ok(())
            }
        },
    );
    assert!(
        matches!(result, Err(SetupFailure::Checkpoint(CheckpointFailure::Io { .. }))),
        "a pre-command checkpoint failure must abort setup as a checkpoint failure, not as a failed command: {result:?}"
    );
    assert_eq!(
        installed,
        vec![RouteId::ServerBypass],
        "only the first route's runner ran before the abort: {installed:?}"
    );
}

/// The asymmetric counterpart: a POST-command checkpoint failure (the write
/// that narrows the record after a route already confirmed installed) must
/// NOT abort — setup continues, and later commands still accumulate into
/// `installed`. Only the pre-command checkpoint is load-bearing enough to stop
/// the loop.
#[skuld::test]
fn setup_routes_continues_when_a_post_command_checkpoint_fails() {
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw());
    let mut installed = Vec::new();
    let mut checkpoint_calls = 0u32;
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        &mut Vec::new(),
        |_, _phase| Ok(AddRouteOutcome::Added),
        |_ids| {
            checkpoint_calls += 1;
            // Fail the post-command checkpoint of the 1st command (call
            // sequence: cmd1 pre = 1, cmd1 post = 2, cmd2 pre = 3, ...).
            if checkpoint_calls == 2 {
                Err(CheckpointFailure::Io {
                    kind: std::io::ErrorKind::Other,
                })
            } else {
                Ok(())
            }
        },
    );
    assert!(
        result.is_ok(),
        "a post-command checkpoint failure must not abort setup: {result:?}"
    );
    assert_eq!(
        installed,
        planned_routes(ipv4_server()),
        "every command still ran despite the one failed post-command checkpoint write: {installed:?}"
    );
}

#[skuld::test]
fn run_teardown_commands_keeps_an_id_whose_delete_fails_to_spawn() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    let mut still_installed = SPLIT_ROUTES.to_vec();
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        by_words(|argv, _phase| {
            if argv.iter().any(|a| a == "::/1") {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(())
            }
        }),
        |_ids| {},
    );
    assert_eq!(
        still_installed,
        vec![RouteId::SplitV6Low],
        "only the id whose delete failed to spawn should remain, got {still_installed:?}"
    );
}

/// A command that spawns but reports the route is NOT confirmed gone (a
/// genuine macOS in-kernel delete failure, not "already absent") must also
/// stay recorded.
#[skuld::test]
fn run_teardown_commands_keeps_an_id_the_runner_says_is_not_confirmed_gone() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    let mut still_installed = SPLIT_ROUTES.to_vec();
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        by_words(|argv, _phase| {
            if argv.iter().any(|a| a == "0.0.0.0/1") {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(())
            }
        }),
        |_ids| {},
    );
    assert_eq!(
        still_installed,
        vec![RouteId::SplitV4Low],
        "a delete the runner did not confirm gone must stay recorded, got {still_installed:?}"
    );
}

#[skuld::test]
fn run_teardown_commands_checkpoints_after_every_command() {
    let cmds = platform_split_teardown_commands(luid_of("utun7"));
    let mut still_installed = SPLIT_ROUTES.to_vec();
    let checkpoints: RefCell<Vec<Vec<RouteId>>> = RefCell::new(Vec::new());
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        by_words(|_argv, _phase| Ok(())),
        |ids| checkpoints.borrow_mut().push(ids.to_vec()),
    );
    let checkpoints = checkpoints.into_inner();
    assert_eq!(checkpoints.len(), 4, "one checkpoint per command, got {checkpoints:?}");
    assert_eq!(
        checkpoints.last(),
        Some(&Vec::new()),
        "the last checkpoint must reflect every command having drained, got {checkpoints:?}"
    );
}

// Bypass first, bypass last ===========================================================================================
//
// The proxy runs while the routes go in and while the splits come out. A split
// in the table without the bypass sends the proxy's own connections to the
// server back into the TUN, so the bypass goes in before any split and comes
// out only after the proxy has stopped (its own guard, released last).

/// `true` when `argv` acts on the server's host route.
fn names_the_server(argv: &[String]) -> bool {
    argv.iter().any(|a| a == "1.2.3.4" || a == "1.2.3.4/32")
}

#[skuld::test]
fn install_adds_the_server_bypass_before_any_split() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    let issued: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());

    // Disarmed: the guards' drops issue REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            let argv: &[String] = &words(op);
            issued.borrow_mut().push(argv.to_vec());
            Ok(AddRouteOutcome::Added)
        },
        by_words(|_, _| unreachable!("a successful install must not roll back")),
    ));
    result.as_ref().expect("install succeeds when every command does");

    let issued = issued.into_inner();
    assert_eq!(issued.len(), 5, "four splits and the bypass: {issued:?}");
    assert!(
        names_the_server(&issued[0]),
        "the first route added is the server bypass: {issued:?}"
    );
    assert!(
        !issued[1..].iter().any(|argv| names_the_server(argv)),
        "exactly one bypass add: {issued:?}"
    );
}

#[skuld::test]
fn a_bypass_that_fails_to_go_in_fails_the_install_before_any_split() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    let issued: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());

    // Disarmed: the guards' drops issue REAL route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            let argv: &[String] = &words(op);
            issued.borrow_mut().push(argv.to_vec());
            if names_the_server(argv) {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(|argv, _| panic!("nothing went in, so nothing is rolled back: {argv:?}")),
    ));

    assert!(result.is_err(), "a failed bypass add fails the install");
    let issued = issued.into_inner();
    assert!(
        issued.len() == 1 && names_the_server(&issued[0]),
        "the bypass add is the only command, so no split is added after it failed: {issued:?}"
    );
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

const SERVER_GETS_A_BYPASS: &str = "a non-loopback server's install hands back a bypass guard";

/// Installs through `install_with` with every command confirmed. The guards come back disarmed: their drops issue
/// REAL route commands.
fn installed_guards(dir: &Path) -> ManuallyDrop<InstalledRoutes<SystemSplitRoutes, SystemServerBypass>> {
    let result = SystemRouting::new(dir.to_path_buf(), None).install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| Ok(AddRouteOutcome::Added),
        by_words(|_, _| unreachable!("a successful install must not roll back")),
    );
    match result {
        Ok(routes) => ManuallyDrop::new(routes),
        Err(failure) => {
            std::mem::forget(failure);
            panic!("install succeeds when every command does");
        }
    }
}

#[skuld::test]
fn a_stop_whose_split_deletes_all_fail_still_deletes_the_bypass() {
    // An adapter gone before the stop: every Windows split delete exits 1.
    let tmp = tempfile::tempdir().unwrap();
    let mut routes = installed_guards(tmp.path());
    let bypass_deletes = Cell::new(0);

    routes.splits.teardown_with(by_words(|argv, _| {
        assert!(!names_the_server(argv), "the split guard deletes no bypass: {argv:?}");
        Err(CommandFailure::Exit(1))
    }));
    routes
        .bypass
        .as_mut()
        .expect(SERVER_GETS_A_BYPASS)
        .teardown_with(by_words(|argv, _| {
            assert!(
                names_the_server(argv),
                "the bypass guard deletes only the bypass: {argv:?}"
            );
            bypass_deletes.set(bypass_deletes.get() + 1);
            Ok(())
        }));

    assert_eq!(bypass_deletes.get(), 1, "the bypass delete is attempted once");
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(SPLIT_ROUTES.to_vec()),
        "the splits whose deletes failed stay recorded, the bypass does not"
    );
}

#[skuld::test]
fn the_record_names_the_bypass_until_its_own_guard_deletes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let mut routes = installed_guards(tmp.path());

    routes.splits.teardown_with(by_words(|_, _| Ok(())));
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(vec![RouteId::ServerBypass]),
        "after the splits, the record still names the bypass"
    );
    routes
        .bypass
        .as_mut()
        .expect(SERVER_GETS_A_BYPASS)
        .teardown_with(by_words(|_, _| Ok(())));

    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

/// An install whose add of the split to `prefix` fails, after the bypass and the splits before it went in. `rollback`
/// answers the rollback's deletes; every argv it is handed is noted in `deleted`. The failure comes back disarmed: its
/// bypass guard's drop issues a REAL route command.
fn install_failing_at_split(
    dir: &Path,
    prefix: &str,
    deleted: &RefCell<Vec<Vec<String>>>,
    rollback: impl Fn(&[String]) -> Result<(), CommandFailure> + Copy,
) -> ManuallyDrop<InstallFailure<SystemServerBypass>> {
    let result = SystemRouting::new(dir.to_path_buf(), None).install_with(
        &tun("hole-tun"),
        ipv4_server(),
        &ipv4_gw(),
        |op: &RouteOp, _| {
            let argv: &[String] = &words(op);
            if argv.iter().any(|a| a == prefix) {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(AddRouteOutcome::Added)
            }
        },
        by_words(|argv, _| {
            deleted.borrow_mut().push(argv.to_vec());
            rollback(argv)
        }),
    );
    match result {
        Err(failure) => ManuallyDrop::new(failure),
        Ok(routes) => {
            std::mem::forget(routes);
            panic!("an install whose split add fails must fail");
        }
    }
}

#[skuld::test]
fn a_failed_install_deletes_no_bypass_and_hands_its_guard_back() {
    // The proxy still runs when an install fails, so the rollback must leave the bypass to the session's teardown.
    let tmp = tempfile::tempdir().unwrap();
    let deleted = RefCell::new(Vec::new());

    let mut failure = install_failing_at_split(tmp.path(), "128.0.0.0/1", &deleted, |_| Ok(()));

    let deleted = deleted.into_inner();
    assert!(
        !deleted.iter().any(|argv| names_the_server(argv)),
        "the rollback deleted the bypass while the proxy runs: {deleted:?}"
    );
    assert!(
        deleted.iter().any(|argv| argv.iter().any(|a| a == "0.0.0.0/1")),
        "the split that went in is rolled back: {deleted:?}"
    );
    let bypass = failure
        .bypass
        .as_mut()
        .expect("a failed install whose bypass went in hands its guard back");
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(vec![RouteId::ServerBypass]),
        "the record names the bypass until its guard deletes it"
    );
    bypass.teardown_with(by_words(|argv, _| {
        assert!(names_the_server(argv), "the guard deletes only the bypass: {argv:?}");
        Ok(())
    }));
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

#[skuld::test]
fn a_failed_install_with_only_its_bypass_in_hands_that_guard_back() {
    let tmp = tempfile::tempdir().unwrap();
    let deleted = RefCell::new(Vec::new());

    let mut failure = install_failing_at_split(tmp.path(), "0.0.0.0/1", &deleted, |_| Ok(()));

    let deleted = deleted.into_inner();
    assert!(
        deleted.is_empty(),
        "no split went in, so nothing is rolled back: {deleted:?}"
    );
    let bypass = failure
        .bypass
        .as_mut()
        .expect("a failed install whose bypass went in hands its guard back");
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(vec![RouteId::ServerBypass]),
        "the record names the bypass until its guard deletes it"
    );
    bypass.teardown_with(by_words(|argv, _| {
        assert!(names_the_server(argv), "the guard deletes only the bypass: {argv:?}");
        Ok(())
    }));
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

#[skuld::test]
fn a_failed_install_whose_split_delete_fails_still_releases_the_bypass_through_its_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let deleted = RefCell::new(Vec::new());

    let mut failure = install_failing_at_split(tmp.path(), "128.0.0.0/1", &deleted, |_| Err(CommandFailure::Exit(1)));

    let bypass = failure
        .bypass
        .as_mut()
        .expect("a failed install whose bypass went in hands its guard back, whatever became of the splits");
    let bypass_deletes = Cell::new(0);
    bypass.teardown_with(by_words(|argv, _| {
        assert!(names_the_server(argv), "the guard deletes only the bypass: {argv:?}");
        bypass_deletes.set(bypass_deletes.get() + 1);
        Ok(())
    }));

    assert_eq!(bypass_deletes.get(), 1, "the bypass delete is attempted once");
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(vec![RouteId::SplitV4Low]),
        "the split whose delete failed stays recorded, the bypass does not"
    );
}

// checkpoint_installed — install's own advance-on-success-only checkpoint =============================================
//
// A pre-command checkpoint write that fails (ENOSPC, a transient AV/
// MoveFileEx denial, ...) must not leave `persisted.installed` naming the
// id it failed to durably record: a write that never landed must not read
// as "durably recorded, fate unknown."

/// Forces the NEXT `state::save` against `state_dir` to fail deterministically
/// on every platform by occupying the destination filename with a directory:
/// `NamedTempFile::persist` cannot rename a file onto one. Holding the file
/// open instead would only block the rename on Windows — POSIX renames over an
/// open file succeed.
fn block_next_save(state_dir: &Path) {
    let path = state_dir.join(STATE_FILE_NAME);
    std::fs::remove_file(&path).expect("a prior successful save must have created the file to block");
    std::fs::create_dir(&path).expect("a directory at the destination blocks the persist rename");
}

#[skuld::test]
fn checkpoint_installed_rolls_back_in_memory_on_save_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let mut persisted = RouteState {
        tun_name: "utun7".into(),
        tun_luid: luid_of("utun7"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // First checkpoint succeeds and lands on disk.
    checkpoint_installed(&mut persisted, &state::file(tmp.path()), None, &[RouteId::SplitV4Low]).unwrap();
    assert_eq!(persisted.installed, vec![RouteId::SplitV4Low]);

    // The next save is forced to fail deterministically.
    block_next_save(tmp.path());
    let result = checkpoint_installed(
        &mut persisted,
        &state::file(tmp.path()),
        None,
        &[RouteId::SplitV4Low, RouteId::SplitV4High],
    );
    assert!(
        result.is_err(),
        "save must fail while a directory occupies its destination"
    );

    assert_eq!(
        persisted.installed,
        vec![RouteId::SplitV4Low],
        "a failed write must not advance the in-memory value install()'s `uncertain` calc reads from"
    );
}

/// The end-to-end form of the test above: drives the real
/// `run_setup_commands` and `SystemRouting::rollback_and_record` (the calls
/// `install` makes) with the sets setup hands `install`, and observes the FILE
/// it leaves behind — not just an in-memory struct. `confirmed` is empty throughout, so `rollback_and_record` issues no
/// commands and never reaches the real subprocess runner it is handed: safe
/// to call for real here.
#[skuld::test]
fn install_rollback_clears_the_file_when_a_checkpoint_write_failure_leaves_nothing_confirmed_or_uncertain() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);

    let mut persisted = RouteState {
        tun_name: "utun7".into(),
        tun_luid: luid_of("utun7"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // Occupy the exact destination filename with a directory so the very
    // first pre-command checkpoint's write fails deterministically (as ENOSPC
    // would) — `NamedTempFile::persist` cannot rename a file onto an existing
    // directory.
    let state_file_path = tmp.path().join(STATE_FILE_NAME);
    std::fs::create_dir(&state_file_path).unwrap();
    let record_file = state::file(tmp.path());
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw());
    let (mut confirmed, mut uncertain) = (Vec::new(), Vec::new());
    let result = run_setup_commands(
        &cmds,
        &mut confirmed,
        &mut uncertain,
        |_, _| unreachable!("no add runs after its record write failed"),
        |ids| checkpoint_installed(&mut persisted, &record_file, None, ids),
    );
    assert!(
        matches!(result, Err(SetupFailure::Checkpoint(_))),
        "the first record write fails: {result:?}"
    );
    std::fs::remove_dir(&state_file_path).unwrap();
    assert!(
        uncertain.is_empty(),
        "an id whose checkpoint write never durably landed must not be classified uncertain: {uncertain:?}"
    );

    routing.rollback_and_record(&confirmed, persisted, uncertain, exec_teardown);

    assert!(
        matches!(state::read(&state::file(tmp.path())), state::Found::Nothing),
        "nothing was confirmed installed and nothing is uncertain, so rollback must clear the \
         state file, not leave a phantom `installed: [SplitV4Low]` record for the next start's \
         recovery to act on"
    );
}

// The Windows routes: their interface and their next hop ==============================================================
//
// Every Windows route is named as IP Helper keys it: the interface by the LUID the record keeps, the prefix, and the
// next hop. So the add, the record and the delete name one route, renamed or not. The gateway form's next hop scopes
// its delete to that entry: a co-resident VPN's route to the same server has another.

#[cfg(target_os = "windows")]
mod windows_routes {
    use super::*;

    fn op(luid: u64, destination: &str, next_hop: Option<IpAddr>) -> RouteOp {
        RouteOp {
            luid,
            destination: destination.parse().expect("literal"),
            next_hop,
        }
    }

    /// The bypass a session adds for each upstream, and the delete its record leads to: the same route.
    #[skuld::test]
    fn every_bypass_delete_is_the_route_its_add_put_in() {
        let cases = [
            (
                ipv4_server(),
                ipv4_gw(),
                op(luid_of("en0"), "1.2.3.4/32", Some(ipv4_gateway())),
            ),
            (ipv4_server(), on_link_gw(), op(luid_of("en0"), "1.2.3.4/32", None)),
            (
                ipv6_server(),
                ipv6_gw(),
                op(luid_of("en0"), "2001:db8::1/128", Some(ipv6_gateway())),
            ),
            (
                ipv6_server(),
                on_link_v6_gw(),
                op(luid_of("en0"), "2001:db8::1/128", None),
            ),
        ];
        for (server, upstream, expected) in cases {
            let adds = build_setup_commands(&tun("hole-tun"), server, &upstream);
            assert_eq!(adds[0].id, RouteId::ServerBypass);
            assert_eq!(
                adds[0].op, expected,
                "the bypass add for {server} via {:?}",
                upstream.next_hop
            );

            let (_, deletes) = guard_deletes(RouteState {
                server_ip: server,
                interface_luid: upstream.interface_luid,
                original_gateway: upstream.gateway_ip,
                route_form: route_form_of(&upstream),
                ..session_state(planned_routes(server))
            });
            assert_eq!(
                deletes,
                [expected],
                "the bypass delete for {server} via {:?}",
                upstream.next_hop
            );
        }
    }

    /// The four splits go on the TUN by its LUID, on-link, and its record's deletes name the same four.
    #[skuld::test]
    fn every_split_delete_is_the_route_its_add_put_in() {
        let tun_luid = luid_of("hole-tun");
        let expected = [
            op(tun_luid, "0.0.0.0/1", None),
            op(tun_luid, "128.0.0.0/1", None),
            op(tun_luid, "::/1", None),
            op(tun_luid, "8000::/1", None),
        ];
        let adds: Vec<RouteOp> = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw())
            .into_iter()
            .filter(|c| c.id != RouteId::ServerBypass)
            .map(|c| c.op)
            .collect();
        assert_eq!(adds, expected);
        let (deletes, _) = guard_deletes(session_state(SPLIT_ROUTES.to_vec()));
        assert_eq!(deletes, expected);
    }
}

// SystemRouting::install pre-install sweep ============================================================================
//
// `install`'s pre-install sweep of a record retained by a prior run/attempt
// in this SAME PROCESS must carry forward whatever it still cannot confirm
// gone — never discard it under the fresh record the new session is about
// to write. A record is only ever retained because its own teardown could
// not confirm the route gone, so the usual outcome of re-sweeping it is
// failing the same way again.

#[skuld::test]
fn install_sweep_carries_forward_a_still_unconfirmed_leftover_instead_of_losing_it() {
    let tmp = tempfile::tempdir().unwrap();
    // Prior run's retained record: teardown could not confirm ServerBypass gone.
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::ServerBypass],
            stale: Vec::new(),
        },
        None,
    )
    .unwrap();

    // The new session's own template, as `install` builds it before sweeping.
    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // The sweep's delete fails the same way it did before — never confirmed
    // gone — the exact scenario the sweep exists for.
    sweep_leftover_before_install(
        &state::file(tmp.path()),
        None,
        &mut persisted,
        by_words(|_argv, _phase| Err(CommandFailure::Exit(1))),
    )
    .unwrap();

    let expected_stale = vec![state::StaleRecord {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "9.9.9.9".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: vec![RouteId::ServerBypass],
    }];
    assert_eq!(
        persisted.stale, expected_stale,
        "an unconfirmed leftover must be carried into the new session's stale list, not dropped"
    );
    assert!(
        persisted.installed.is_empty(),
        "the sweep must never touch this session's own `installed`"
    );

    // The file on disk must ALSO carry it forward — not just the in-memory
    // value — proving the write landed, not merely the struct in memory.
    let on_disk = load_record(tmp.path()).unwrap();
    assert_eq!(on_disk.stale, expected_stale);
}

/// The mirror case: when the sweep fully confirms the leftover gone, nothing
/// is carried forward — `stale` must not become a permanent residue that
/// accumulates even after a route is actually cleared.
#[skuld::test]
fn install_sweep_drops_a_fully_confirmed_leftover() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::ServerBypass],
            stale: Vec::new(),
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    sweep_leftover_before_install(
        &state::file(tmp.path()),
        None,
        &mut persisted,
        by_words(|_argv, _phase| Ok(())),
    )
    .unwrap();

    assert!(
        persisted.stale.is_empty(),
        "a fully confirmed sweep must not leave a stale residue: {:?}",
        persisted.stale
    );
}

/// Debt already carried forward by an EARLIER sweep (this call's own
/// `leftover.stale`, from a session before the immediately-prior one) must
/// also be re-attempted, not just the immediately-prior session's own
/// primary record — otherwise a route stuck since session N-2 stops being
/// retried the moment session N-1 also fails to confirm it gone.
#[skuld::test]
fn install_sweep_also_retries_debt_carried_by_an_earlier_sweep() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: "5.5.5.5".parse().unwrap(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::ServerBypass],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                tun_luid: luid_of("hole-tun"),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en0".into(),
                interface_luid: luid_of("en0"),
                original_gateway: ipv4_gateway(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    let attempted: RefCell<Vec<String>> = RefCell::new(Vec::new());
    sweep_leftover_before_install(
        &state::file(tmp.path()),
        None,
        &mut persisted,
        by_words(|argv, _phase| {
            if names_host(argv, "9.9.9.9") {
                attempted.borrow_mut().push("9.9.9.9".into());
            }
            if names_host(argv, "5.5.5.5") {
                attempted.borrow_mut().push("5.5.5.5".into());
            }
            Err(CommandFailure::Exit(1)) // nothing confirms gone — both groups must still be attempted
        }),
    )
    .unwrap();

    // Both the immediately-prior session's own record AND the older debt it
    // was carrying must have driven a real teardown command — not just be
    // copied into `persisted.stale` unattempted.
    assert_eq!(
        attempted.into_inner(),
        vec!["9.9.9.9", "5.5.5.5"],
        "both the older carried-forward debt and the immediately-prior record must be attempted"
    );

    let server_ips: Vec<IpAddr> = persisted.stale.iter().map(|g| g.server_ip).collect();
    assert_eq!(
        server_ips.len(),
        2,
        "both the immediately-prior record and the older carried-forward debt must survive \
         since the runner never confirmed either gone: {:?}",
        persisted.stale
    );
    assert!(server_ips.contains(&"9.9.9.9".parse().unwrap()));
    assert!(server_ips.contains(&"5.5.5.5".parse().unwrap()));
}

// Canonical-form discipline ===========================================================================================
//
// `sweep_leftover_before_install` and `recover_routes_with` must route every
// group they fold into a persisted set through `state::coalesce` — never
// construct or append a group without it.

/// The everyday case: a prior run's leftover primary record and an
/// already-carried-forward stale group share IDENTITY (same `tun_name` —
/// fixed in production — plus the same `server_ip`/`interface_name`/
/// `original_gateway`, i.e. a reconnect to the same server). Without
/// coalescing, the sweep issues the identical delete command once per group.
#[skuld::test]
fn install_sweep_coalesces_a_stale_group_identical_to_the_leftover_primary() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::SplitV4Low],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                tun_luid: luid_of("hole-tun"),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en0".into(),
                interface_luid: luid_of("en0"),
                original_gateway: ipv4_gateway(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::SplitV4Low],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    sweep_leftover_before_install(&state::file(tmp.path()), None, &mut persisted, capturing_runner(&log)).unwrap();

    let log = log.into_inner();
    let split_v4_low_deletes: Vec<_> = log
        .iter()
        .filter(|(_, cmd)| cmd.iter().any(|a| a == "0.0.0.0/1"))
        .collect();
    assert_eq!(
        split_v4_low_deletes.len(),
        1,
        "identical-identity groups must coalesce into one delete command, got {log:?}"
    );
}

/// N consecutive failed install attempts to the same server each leave their
/// own unconfirmed leftover. Without merge-on-append, sweep #2 folds the
/// immediately-prior attempt's leftover in as a brand-new `StaleRecord`
/// alongside the one sweep #1 already carried forward, so `stale` grows by
/// one entry per failed attempt instead of staying at one retried entry.
#[skuld::test]
fn install_sweep_merges_a_new_leftover_into_an_existing_stale_group_of_the_same_identity() {
    let tmp = tempfile::tempdir().unwrap();
    // The file on disk right before sweep #2 runs: sweep #1's carried-forward
    // debt in `stale`, plus THIS install attempt's own leftover primary
    // record for the same server.
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::ServerBypass],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                tun_luid: luid_of("hole-tun"),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en0".into(),
                interface_luid: luid_of("en0"),
                original_gateway: ipv4_gateway(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // Never confirms gone — both records must fold into ONE retried entry.
    sweep_leftover_before_install(
        &state::file(tmp.path()),
        None,
        &mut persisted,
        by_words(|_argv, _phase| Err(CommandFailure::Exit(1))),
    )
    .unwrap();

    assert_eq!(
        persisted.stale.len(),
        1,
        "a new leftover sharing identity with an existing stale group must merge into it, not \
         grow the list: {:?}",
        persisted.stale
    );

    let on_disk = load_record(tmp.path()).unwrap();
    assert_eq!(
        on_disk.stale.len(),
        1,
        "the merge must land on disk, not just in memory: {:?}",
        on_disk.stale
    );
}

/// A `stale` group naming only an id with no possible teardown command for
/// its own `server_ip` (a `ServerBypass` against a loopback address) must
/// never survive the sweep — it can never drain, so it would pin
/// `persisted.stale` non-empty forever.
#[skuld::test]
fn install_sweep_drops_an_unplannable_stale_group() {
    let tmp = tempfile::tempdir().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: "1.1.1.1".parse().unwrap(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: Vec::new(),
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                tun_luid: luid_of("hole-tun"),
                server_ip: loopback,
                interface_name: "en0".into(),
                interface_luid: luid_of("en0"),
                original_gateway: ipv4_gateway(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "2.2.2.2".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    sweep_leftover_before_install(&state::file(tmp.path()), None, &mut persisted, capturing_runner(&log)).unwrap();

    assert!(
        persisted.stale.is_empty(),
        "an unplannable-only stale group must not pin the sweep's carried-forward list open: {:?}",
        persisted.stale
    );
    assert!(
        log.into_inner().is_empty(),
        "an id with no possible teardown command must never reach the runner"
    );
}

/// Two groups sharing `tun_name` (fixed in production) but a DIFFERENT
/// `server_ip` are not coalesced by identity — yet a split-route delete
/// command depends only on `tun_name`, so both groups would otherwise
/// re-issue the identical delete. The second occurrence would remove
/// whatever claimed the freed prefix in between.
#[skuld::test]
fn recovery_never_issues_the_same_split_delete_twice_across_groups() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::SplitV4Low],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                tun_luid: luid_of("hole-tun"),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                interface_luid: luid_of("en1"),
                original_gateway: "9.9.9.1".parse().unwrap(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::SplitV4Low],
            }],
        },
        None,
    )
    .unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    let split_v4_low_deletes: Vec<_> = commands_in_phase(&log, BestEffortPhase::RecoverSplit)
        .into_iter()
        .filter(|cmd| cmd.iter().any(|a| a == "0.0.0.0/1"))
        .collect();
    assert_eq!(
        split_v4_low_deletes.len(),
        1,
        "the same tun-scoped split delete must run once across the whole recovery, not once per \
         group: {log:?}"
    );
}

/// macOS's split-route delete argv ignores `tun_name` entirely (see
/// `platform_split_teardown_commands`), so two groups with DIFFERENT
/// `tun_name` — which Windows would treat as genuinely distinct routes on
/// different adapters — still target the identical kernel route on macOS.
/// The second delete must not run. Gated to the platform whose command-building
/// this depends on.
#[cfg(target_os = "macos")]
#[skuld::test]
fn recovery_never_issues_the_same_macos_split_delete_twice_across_different_tun_names() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "utun7".into(),
            tun_luid: luid_of("utun7"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::SplitV4Low],
            stale: vec![state::StaleRecord {
                tun_name: "utun9".into(),
                tun_luid: luid_of("utun9"),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                interface_luid: luid_of("en1"),
                original_gateway: "9.9.9.1".parse().unwrap(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::SplitV4Low],
            }],
        },
        None,
    )
    .unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    let split_v4_low_deletes: Vec<_> = commands_in_phase(&log, BestEffortPhase::RecoverSplit)
        .into_iter()
        .filter(|cmd| cmd.iter().any(|a| a == "0.0.0.0/1"))
        .collect();
    assert_eq!(
        split_v4_low_deletes.len(),
        1,
        "macOS ignores tun_name in the delete argv, so two differently-named groups must still \
         dedupe to one command: {log:?}"
    );
}

/// macOS's bypass delete argv is `route -n delete -host <server_ip>` alone
/// (see `platform_bypass_teardown_command`'s doc) — it embeds no `tun_name`,
/// `interface_name`, or gateway. Two crashed sessions to the SAME server
/// differ only in `tun_name` (kernel-assigned per open, so every pair of
/// crashed macOS sessions to one server looks exactly like this), yet
/// `state::coalesce` does not merge them — `tun_name` is part of a group's
/// identity. Without dedup, recovery would re-issue the bypass delete once
/// per group: the second occurrence removes whatever a third party claimed
/// after the first delete freed the host route. The one
/// confirmed delete must also narrow BOTH
/// groups — its argv is shared, so its outcome applies to both.
#[cfg(target_os = "macos")]
#[skuld::test]
fn recover_groups_issues_one_bypass_delete_for_two_unmerged_groups() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "utun7".into(),
            tun_luid: luid_of("utun7"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::ServerBypass],
            stale: vec![state::StaleRecord {
                tun_name: "utun9".into(),
                tun_luid: luid_of("utun9"),
                server_ip: ipv4_server(),
                interface_name: "en0".into(),
                interface_luid: luid_of("en0"),
                original_gateway: ipv4_gateway(),
                route_form: state::RouteForm::Via,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let log = log.into_inner();
    let bypass_deletes: Vec<_> = commands_in_phase(&log, BestEffortPhase::RecoverBypass)
        .into_iter()
        .filter(|cmd| names_host(cmd, &ipv4_server().to_string()))
        .collect();
    assert_eq!(
        bypass_deletes.len(),
        1,
        "two groups differing only in tun_name must dedupe to one bypass delete, not one per \
         group: {log:?}"
    );

    // The single confirmed delete narrows BOTH groups, so the whole record
    // (primary `installed` plus the one `stale` group) drains and the state
    // file is cleared — exactly as it would for a single-group case.
    assert!(
        !tmp.path().join(STATE_FILE_NAME).exists(),
        "both groups must be narrowed by the shared delete's confirmation, clearing the state file: {log:?}"
    );
}

/// Two crashed sessions to one server through one gateway, each on its own uplink: on Windows each bypass is its own
/// route, so each group is deleted and judged against its own interface. A confirmation against one never narrows the
/// other.
#[cfg(target_os = "windows")]
#[skuld::test]
fn recovery_narrows_a_group_only_by_a_delete_of_its_own_route() {
    let tmp = tempfile::tempdir().unwrap();
    // Recovery takes the carried-forward group first, so the delete that confirms is the first one issued.
    let on_en0 = state::StaleRecord {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: vec![RouteId::ServerBypass],
    };
    save_record(
        tmp.path(),
        &RouteState {
            interface_name: "en1".into(),
            interface_luid: luid_of("en1"),
            stale: vec![on_en0],
            ..session_state(vec![RouteId::ServerBypass])
        },
        None,
    )
    .unwrap();

    // The delete on en0 confirms; the one on en1 is refused and its route stays.
    let asked: RefCell<Vec<RouteOp>> = RefCell::new(Vec::new());
    recover_routes_with(
        tmp.path(),
        None,
        Some("hole-tun"),
        |cmd: &RouteCommand, _| {
            asked.borrow_mut().push(cmd.op.clone());
            if cmd.op.luid == luid_of("en0") {
                Ok(())
            } else {
                Err(CommandFailure::Refused(std::io::Error::from_raw_os_error(5)))
            }
        },
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );

    let asked: Vec<u64> = asked.into_inner().into_iter().map(|t| t.luid).collect();
    assert_eq!(
        asked,
        [luid_of("en0"), luid_of("en1")],
        "each group's bypass is deleted against its own interface"
    );
    let left = load_record(tmp.path()).expect("en1's unconfirmed bypass keeps the record");
    assert_eq!(left.interface_name, "en1");
    assert_eq!(
        left.installed,
        [RouteId::ServerBypass],
        "en1's route is still in the table"
    );
    assert_eq!(left.stale, [], "en0's delete confirmed");
}

/// `extra_unconfirmed` — ids whose install outcome is genuinely unknown —
/// must never be absent from the on-disk record at any point during
/// rollback, not just at the end. Uses two `confirmed` ids so there is a
/// real mid-loop instant to observe.
#[skuld::test]
fn rollback_never_erases_extra_unconfirmed_mid_loop() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);

    let persisted = RouteState {
        tun_name: "utun7".into(),
        tun_luid: luid_of("utun7"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: vec![RouteId::SplitV4Low, RouteId::SplitV4High, RouteId::ServerBypass],
        stale: Vec::new(),
    };

    let confirmed = [RouteId::SplitV4Low, RouteId::SplitV4High];
    let extra_unconfirmed = vec![RouteId::ServerBypass];

    // Model the file `setup_routes`'s own last checkpoint would have left on
    // disk before this rollback runs.
    save_record(tmp.path(), &persisted, None).unwrap();

    let checked_mid_loop = std::cell::Cell::new(false);
    let runner = by_words(
        |argv: &[String], _phase: BestEffortPhase| -> Result<(), CommandFailure> {
            assert!(
                !names_the_server(argv),
                "an id of unknown fate is never deleted: {argv:?}"
            );
            let on_disk = load_record(tmp.path()).expect("record must exist mid-rollback");
            assert!(
                on_disk.installed.contains(&RouteId::ServerBypass),
                "extra_unconfirmed must never be absent from the on-disk record mid-rollback: {:?}",
                on_disk.installed
            );
            checked_mid_loop.set(true);
            Ok(())
        },
    );

    routing.rollback_and_record(&confirmed, persisted, extra_unconfirmed, runner);

    assert!(checked_mid_loop.get(), "the runner must have actually run mid-loop");
}

// default_gateway's own-provenance guard ==============================================================================
//
// A `/32` host route is the longest prefix that exists, so `best_route(server)`
// matches Hole's OWN bypass ahead of every other route once one is installed.
// Teardown is `BestEffortPhase` (see `run_teardown_command`), so a `route
// delete` that exits non-zero leaves a prior run's bypass in the table; the
// next start's `default_gateway(server_ip)` would then read back its own
// stale route and report the PREVIOUS run's interface and gateway instead of
// querying anything real. `clear_stale_server_bypass` is the guard: run
// before the OS query, it best-effort deletes exactly that leftover.
//
// The OS query itself (`GetBestRoute2` via `gateway::upstream_route`) has no
// injectable seam — proving "the query does not report the stale
// interface" end-to-end would need a real routing table, which is what
// `tests/gateway_privileged.rs` and `best_route_agrees_with_find_netroute`
// already cover for the query in isolation. What IS unit-testable, and what
// this guards, is that the persisted leftover is gone by the time the query
// would run.

#[skuld::test]
fn a_stale_server_bypass_is_not_what_the_lookup_returns() {
    let tmp = tempfile::tempdir().unwrap();
    let leftover = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: vec![RouteId::ServerBypass],
        stale: Vec::new(),
    };
    save_record(tmp.path(), &leftover, None).unwrap();

    let calls = std::cell::RefCell::new(Vec::new());
    clear_stale_server_bypass(
        &state::file(tmp.path()),
        None,
        ipv4_server(),
        by_words(|argv, _phase| {
            calls.borrow_mut().push(argv.to_vec());
            Ok(())
        }),
    );

    assert_eq!(
        calls.borrow().len(),
        1,
        "the stale bypass's own delete command must run exactly once"
    );

    let on_disk = load_record(tmp.path()).expect("record must still exist (only ServerBypass was cleared)");
    assert!(
        !on_disk.installed.contains(&RouteId::ServerBypass),
        "a confirmed-deleted stale bypass must not still be reported installed: {:?}",
        on_disk.installed
    );
}

/// A leftover bypass to a DIFFERENT server cannot poison a query for
/// `dest` — the query is destination-scoped, so only a same-`server_ip`
/// leftover is a hazard. Deleting it anyway would be an unscoped extra
/// deletion.
#[skuld::test]
fn a_stale_bypass_to_a_different_server_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let leftover = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "9.9.9.9".parse().unwrap(),
        interface_name: "en0".into(),
        interface_luid: luid_of("en0"),
        original_gateway: ipv4_gateway(),
        route_form: state::RouteForm::Via,
        installed: vec![RouteId::ServerBypass],
        stale: Vec::new(),
    };
    save_record(tmp.path(), &leftover, None).unwrap();

    let calls = std::cell::RefCell::new(Vec::new());
    // Query for a DIFFERENT destination than the leftover's own server_ip.
    clear_stale_server_bypass(
        &state::file(tmp.path()),
        None,
        ipv4_server(),
        by_words(|argv, _phase| {
            calls.borrow_mut().push(argv.to_vec());
            Ok(())
        }),
    );

    assert!(
        calls.borrow().is_empty(),
        "a leftover for a different server_ip must not be touched"
    );
    let on_disk = load_record(tmp.path()).unwrap();
    assert!(on_disk.installed.contains(&RouteId::ServerBypass));
}

/// Same guard applied to a group already carried into `stale` by an earlier
/// sweep — `install`'s own pre-install sweep is not the only path that can
/// leave one there.
#[skuld::test]
fn a_stale_server_bypass_inside_the_carried_forward_group_is_also_cleared() {
    let tmp = tempfile::tempdir().unwrap();
    let leftover = RouteState {
        tun_name: "hole-tun".into(),
        tun_luid: luid_of("hole-tun"),
        server_ip: "5.5.5.5".parse().unwrap(),
        interface_name: "en1".into(),
        interface_luid: luid_of("en1"),
        original_gateway: "192.168.1.1".parse().unwrap(),
        route_form: state::RouteForm::Via,
        installed: Vec::new(),
        stale: vec![state::StaleRecord {
            tun_name: "hole-tun".into(),
            tun_luid: luid_of("hole-tun"),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            interface_luid: luid_of("en0"),
            original_gateway: ipv4_gateway(),
            route_form: state::RouteForm::Via,
            installed: vec![RouteId::ServerBypass],
        }],
    };
    save_record(tmp.path(), &leftover, None).unwrap();

    clear_stale_server_bypass(
        &state::file(tmp.path()),
        None,
        ipv4_server(),
        by_words(|_argv, _phase| Ok(())),
    );

    let on_disk = load_record(tmp.path()).unwrap();
    assert!(
        on_disk.stale.is_empty(),
        "the stale group's ServerBypass must be cleared and the now-empty group dropped: {:?}",
        on_disk.stale
    );
}

/// A tool whose path cannot be resolved (Windows: `GetSystemDirectoryW`
/// failed) reaches the caller as `CommandFailure::Spawn` in every phase, the
/// failure a missing binary would give.
#[skuld::test]
fn an_unresolvable_tool_is_a_spawn_failure_in_every_phase() {
    let unresolvable = || Err(std::io::Error::other("no system directory"));
    let never_judged = |_: &std::process::Output| -> bool { panic!("a command that never spawned is not judged") };
    let fatal = run_built(unresolvable(), "route add".into(), FatalPhase::Setup, never_judged);
    assert!(matches!(fatal, Err(CommandFailure::Spawn(_))), "{fatal:?}");
    let best_effort = run_built(
        unresolvable(),
        "route delete".into(),
        BestEffortPhase::Teardown,
        never_judged,
    );
    assert!(matches!(best_effort, Err(CommandFailure::Spawn(_))), "{best_effort:?}");
}

// Gateway failures keep their cause ===================================================================================

/// `SystemRouting::{default_gateway, default_route}` both route their lookup
/// through `routing_gateway`: the typed error stays in the chain, so the
/// diagnostic cause `Display` omits is still reachable through `source()`.
#[skuld::test]
fn a_gateway_lookup_failure_keeps_its_cause_in_the_source_chain() {
    let lookup = Err(GatewayError::RouteQueryFailed {
        code: 0,
        source: std::io::Error::other("the OS routing answer"),
    });

    let err = routing_gateway(lookup).expect_err("a failed lookup is an error");

    let RoutingError::Gateway(_) = &err else {
        panic!("a gateway failure must stay a RoutingError::Gateway, got {err:?}");
    };
    let gateway = std::error::Error::source(&err).expect("the typed gateway error is the source");
    let cause = std::error::Error::source(gateway).expect("the gateway error's own cause is the next link");
    assert_eq!(cause.to_string(), "the OS routing answer");
}
