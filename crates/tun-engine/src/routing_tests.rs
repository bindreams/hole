use std::cell::{Cell, RefCell};
use std::mem::ManuallyDrop;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::split::SplitPrefix;
use super::state::{self, RouteState, STATE_FILE_NAME};
use super::*;
use crate::GLOBAL_NET_STATE;

// Helpers =============================================================================================================

/// The ids of the four halves, written out: the splits every schema-4 record names.
pub(crate) const V4_LOW: RouteId = RouteId::Split(SplitPrefix::v4(Ipv4Addr::new(0, 0, 0, 0), 1));
pub(crate) const V4_HIGH: RouteId = RouteId::Split(SplitPrefix::v4(Ipv4Addr::new(128, 0, 0, 0), 1));
pub(crate) const V6_LOW: RouteId = RouteId::Split(SplitPrefix::v6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 1));
pub(crate) const V6_HIGH: RouteId = RouteId::Split(SplitPrefix::v6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1));
pub(crate) const HALF_IDS: [RouteId; 4] = [V4_LOW, V4_HIGH, V6_LOW, V6_HIGH];

/// A split the other platform installs and this one does not: `1.0.0.0/8` on Windows, `0.0.0.0/1` on macOS.
pub(crate) fn a_split_no_install_here_plans() -> RouteId {
    let prefix = split::HALVES
        .into_iter()
        .chain(split::SUB_RANGES)
        .find(|prefix| !split_prefixes().contains(prefix))
        .expect("the two tables differ");
    RouteId::Split(prefix)
}

/// A record a 0.7.x bridge left: schema 4, naming its five routes by their old names, with a stale group naming one.
pub(crate) const SCHEMA_4_RECORD: &str = r#"{
  "version": 4,
  "tun_name": "hole-tun",
  "server_ip": "203.0.113.1",
  "interface_name": "en0",
  "original_gateway": "203.0.113.254",
  "route_form": "via",
  "installed": ["server-bypass", "split-v4-low", "split-v4-high", "split-v6-low", "split-v6-high"],
  "stale": [{
    "tun_name": "hole-tun-old",
    "server_ip": "9.9.9.9",
    "interface_name": "en1",
    "original_gateway": "9.9.9.1",
    "route_form": "on-link",
    "installed": ["split-v6-low"]
  }]
}"#;

/// The TUN an install leads its splits into.
pub(crate) fn tun(alias: &str) -> Arc<TunIdentity> {
    Arc::new(TunIdentity::synthetic(7, alias))
}

fn command_failure(failure: SetupFailure) -> RouteCommandError {
    match failure {
        SetupFailure::Command(e) => e,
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

fn gateway_info(gateway_ip: IpAddr, interface_name: &str, ipv6_available: bool) -> ServerRoute {
    ServerRoute::NeedsBypass(GatewayInfo {
        next_hop: gateway::NextHop::Via(gateway_ip),
        interface_name: interface_name.into(),
        interface_index: 1,
        #[cfg(target_os = "windows")]
        interface_luid: 1 << 24,
        ipv4_available: true,
        ipv6_available,
    })
}

/// The ordinary upstream: IPv4 gateway, `en0`, IPv6 reachable — so every setup
/// command is fatal.
fn ipv4_gw() -> ServerRoute {
    gateway_info(ipv4_gateway(), "en0", true)
}

/// A direct route: no gateway, `en0`, IPv6 reachable.
fn on_link() -> GatewayInfo {
    GatewayInfo {
        next_hop: gateway::NextHop::OnLink,
        interface_name: "en0".into(),
        interface_index: 1,
        #[cfg(target_os = "windows")]
        interface_luid: 1 << 24,
        ipv4_available: true,
        ipv6_available: true,
    }
}

/// An on-link upstream, which the splits would replace.
fn on_link_gw() -> ServerRoute {
    ServerRoute::NeedsBypass(on_link())
}

/// The record of a session to `ipv4_server()` through `ipv4_gateway()` on `en0`, naming `installed`.
fn session_state(installed: Vec<RouteId>) -> RouteState {
    RouteState {
        tun_name: "hole-tun".into(),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: route_luids(&tun("hole-tun"), &on_link()),
        installed,
        stale: Vec::new(),
    }
}

/// An operation in words: a program by its bare name and its arguments, and a call by its route.
pub(crate) fn argv_of(op: &RouteOp) -> Vec<String> {
    match op {
        RouteOp::Program { tool, args } => std::iter::once(tool.name().to_string())
            .chain(args.iter().cloned())
            .collect(),
        #[cfg(target_os = "windows")]
        RouteOp::Call(key) => key.to_string().split(' ').map(String::from).collect(),
    }
}

/// `route` with `args`: a placeholder for the runners here, which start nothing.
fn placeholder(args: Vec<String>) -> RouteOp {
    RouteOp::Program {
        tool: SystemTool::Route,
        args,
    }
}

fn argvs(cmds: &[SetupCommand]) -> Vec<Vec<String>> {
    cmds.iter().map(|c| argv_of(&c.op)).collect()
}

/// The [`split_prefixes`] of one family, in install order.
fn splits_of(ipv6: bool) -> Vec<SplitPrefix> {
    split_prefixes()
        .iter()
        .copied()
        .filter(|prefix| prefix.is_ipv6() == ipv6)
        .collect()
}

/// `true` when `argv` names `prefix` as an argument of its own.
fn names_prefix(argv: &[String], prefix: SplitPrefix) -> bool {
    argv.contains(&prefix.to_string())
}

fn names_an_ipv6_split(argv: &[String]) -> bool {
    splits_of(true).into_iter().any(|prefix| names_prefix(argv, prefix))
}

/// The setup commands' bare argv, for the string-oracle assertions below.
/// Holds the TUN's own IPv6 binding fixed at "available" — the dedicated
/// fatality tests below cover `false`.
fn setup_argv(tun_name: &str, server_ip: IpAddr, gateway: &ServerRoute) -> Vec<Vec<String>> {
    argvs(&build_setup_commands(&tun(tun_name), server_ip, gateway, true))
}

/// The deletes the two guards of a session recorded as `record` issue, each confirmed: the splits guard's, then the
/// bypass guard's.
fn guard_deletes(record: RouteState) -> (Vec<RouteOp>, Vec<RouteOp>) {
    let tmp = tempfile::tempdir().unwrap();
    // Disarmed: the guards' drops would issue real route commands for anything still recorded.
    let mut routes = ManuallyDrop::new(InstalledRoutes::over(Arc::new(state::file(tmp.path())), None, record));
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
        server_ip,
        interface_name: interface_name.into(),
        ..session_state(planned_routes(server_ip, &ipv4_gw()))
    })
}

/// [`guard_deletes`] of `record` as bare argv, splits first.
fn guard_delete_argv(record: RouteState) -> Vec<Vec<String>> {
    let (splits, bypass) = guard_deletes(record);
    splits.into_iter().chain(bypass).map(|op| argv_of(&op)).collect()
}

fn joined(cmds: &[Vec<String>]) -> String {
    cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n")
}

fn setup_cmds_joined(server_ip: IpAddr, gateway: &ServerRoute) -> String {
    joined(&setup_argv("utun7", server_ip, gateway))
}

/// True if any command has an argument that *is* the address (or its `/128`
/// netsh form) — a structural check for the server-bypass command, robust
/// against substring coincidences like `::1` inside `::/1`.
fn mentions_addr(cmds: &[Vec<String>], ip: &str) -> bool {
    let slash128 = format!("{ip}/128");
    cmds.iter().flatten().any(|arg| arg == ip || arg == &slash128)
}

/// No route command repeats its program in `args` (it would run `route route ...`). On Windows only the deletes of a
/// record without LUIDs run a program.
#[skuld::test]
fn route_commands_are_built_with_a_typed_tool() {
    #[cfg(windows)]
    let allowed = [SystemTool::Route, SystemTool::Netsh];
    #[cfg(not(windows))]
    let allowed = [SystemTool::Route];
    let mut seen: Vec<RouteOp> = Vec::new();
    for server in [ipv4_server(), ipv6_server()] {
        for ipv6 in [true, false] {
            seen.extend(
                build_setup_commands(&tun("utun7"), server, &ipv4_gw(), ipv6)
                    .into_iter()
                    .map(|c| c.op),
            );
        }
        for route_form in [state::RouteForm::Via, state::RouteForm::OnLink] {
            let (splits, bypass) = guard_deletes(RouteState {
                server_ip: server,
                route_form,
                luids: None,
                ..session_state(planned_routes(server, &ipv4_gw()))
            });
            seen.extend(splits.into_iter().chain(bypass));
        }
    }
    let programs: Vec<_> = seen
        .into_iter()
        .flat_map(|op| match op {
            RouteOp::Program { tool, args } => vec![(tool, args)],
            #[cfg(target_os = "windows")]
            RouteOp::Call(_) => vec![],
        })
        .collect();
    assert!(!programs.is_empty());
    for (tool, args) in programs {
        assert!(allowed.contains(&tool), "{tool:?} is not a route tool on this OS");
        assert!(
            tool.path().unwrap().is_absolute(),
            "{tool:?} must resolve to an absolute path"
        );
        assert_ne!(
            args.first().map(String::as_str),
            Some(tool.name()),
            "{tool:?} args {args:?} start with a program name"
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
    assert!(macos_route_command_succeeded(&out).is_ok());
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
        macos_route_command_succeeded(&out).is_err(),
        "an exit-0 EEXIST must not read as success"
    );
}

#[skuld::test]
fn macos_route_command_succeeded_false_on_nonzero_exit() {
    // getaddr()'s errx()/exit() aborts (e.g. an unresolvable name) DO surface
    // as a non-zero exit, ahead of rtmsg() ever running.
    let out = output_with(false, "", "route: bad address: nonsense\n");
    assert!(macos_route_command_succeeded(&out).is_err());
}

#[skuld::test]
fn macos_route_confirmed_absent_true_on_success() {
    let out = output_with(true, "delete net 0.0.0.0/1\n", "");
    assert!(macos_route_confirmed_absent(&out).is_ok());
}

#[skuld::test]
fn macos_route_confirmed_absent_true_on_not_in_table() {
    let out = output_with(
        true,
        "delete net 0.0.0.0/1: not in table\n",
        "route: writing to routing socket: not in table\n",
    );
    assert!(
        macos_route_confirmed_absent(&out).is_ok(),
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
    assert!(macos_route_confirmed_absent(&out).is_err());
}

/// What macOS 27.2.1's `route -n add -host <server> <server>` printed when `<server>` was the default gateway. It
/// exited 0.
fn refused_add() -> std::process::Output {
    output_with(
        true,
        "add host 192.168.64.1: gateway 192.168.64.1: Can't assign requested address\n",
        "route: writing to routing socket: Can't assign requested address\n",
    )
}

/// The error a person sees for a route command that failed as `output` says.
fn shown(output: &std::process::Output) -> String {
    RouteCommandError {
        id: RouteId::ServerBypass,
        program: "route".into(),
        index: 0,
        total: 25,
        failure: macos_route_command_succeeded(output).unwrap_err(),
    }
    .to_string()
}

#[skuld::test]
fn a_refused_route_says_what_route_said() {
    assert_eq!(
        shown(&refused_add()),
        "`route` (command 1 of 25) reported: Can't assign requested address"
    );
}

/// `route` prints the address on stdout, and this text reaches a toast.
#[skuld::test]
fn the_refusal_names_no_address() {
    let shown = shown(&refused_add());
    assert!(!shown.contains("192.168.64.1"), "address leaked into: {shown}");
}

/// A non-zero exit means `route` stopped before it asked the kernel, and what it then prints can name an operand.
#[skuld::test]
fn a_route_command_that_exits_non_zero_shows_its_code() {
    assert_eq!(
        shown(&output_with(false, "", "route: bad address: 192.168.64.1\n")),
        "`route` (command 1 of 25) exited with code 1"
    );
    assert_eq!(
        shown(&output_with(
            false,
            "",
            "route: writing to routing socket: Can't assign requested address\n"
        )),
        "`route` (command 1 of 25) exited with code 1"
    );
}

/// The runner reports a refusal from a process that prints and exits as `route` did.
#[cfg(target_os = "macos")]
#[allow(clippy::disallowed_methods)] // a shell that only prints is not an OS route tool
#[skuld::test]
fn the_runner_reports_what_a_refused_route_said() {
    let mut command = Command::new("sh");
    command.args([
        "-c",
        "echo \"route: writing to routing socket: Can't assign requested address\" >&2",
    ]);
    let failure = run_command(command, "route add".into(), FatalPhase::Setup).unwrap_err();
    assert_eq!(failure.to_string(), "reported: Can't assign requested address");
}

/// Windows has no text oracle — `route_confirmed_absent`'s non-macOS arm
/// must key on exit status alone, not unconditionally return `true`. A
/// route delete that genuinely failed (e.g. "requires elevation", measured
/// as exit 1 with no distinguishing text) must NOT be treated as gone.
#[cfg(not(target_os = "macos"))]
#[skuld::test]
fn route_confirmed_absent_keys_on_exit_status_when_not_macos() {
    assert!(route_confirmed_absent(&output_with(true, "", "")).is_ok());
    assert!(route_confirmed_absent(&output_with(false, "", "The requested operation requires elevation.\n")).is_err());
}

// Setup tests — IPv4 server ===========================================================================================

#[skuld::test]
fn setup_generates_the_bypass_and_every_split() {
    let cmds = setup_argv("utun7", ipv4_server(), &ipv4_gw());
    assert_eq!(cmds.len(), 1 + split_prefixes().len());
}

#[skuld::test]
fn setup_includes_every_split_route() {
    let cmds = setup_argv("utun7", ipv4_server(), &ipv4_gw());
    for &prefix in split_prefixes() {
        assert!(
            cmds.iter().any(|argv| names_prefix(argv, prefix)),
            "missing {prefix} in:\n{}",
            joined(&cmds)
        );
    }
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
    let gateway = gateway_info("10.0.0.1".parse().unwrap(), "en0", true);
    let joined = setup_cmds_joined(server_ip, &gateway);
    assert!(
        joined.contains("10.0.0.1"),
        "missing gateway in bypass route:\n{joined}"
    );
}

/// Each form of the server's bypass, and the delete that takes back exactly that route.
#[skuld::test]
fn the_bypass_follows_the_route_to_the_server() {
    // (the server, its gateway if any, the route Windows adds and deletes, the add on macOS, the delete there)
    let cases = [
        (
            "5.6.7.8",
            Some("192.168.1.1"),
            "5.6.7.8/32 on interface 0x1000000 via 192.168.1.1",
            "route -n add -host 5.6.7.8 192.168.1.1",
            "route -n delete -host 5.6.7.8",
        ),
        (
            "5.6.7.8",
            None,
            "5.6.7.8/32 on interface 0x1000000 on-link",
            "route -n add -net 5.6.7.8/32 -cloning -interface en0",
            "route -n delete -net 5.6.7.8/32",
        ),
        (
            "2001:db8::1",
            Some("2001:db8:1::1"),
            "2001:db8::1/128 on interface 0x1000000 via 2001:db8:1::1",
            "route -n add -inet6 -host 2001:db8::1 2001:db8:1::1",
            "route -n delete -inet6 -host 2001:db8::1",
        ),
        // A link-local gateway is one per interface: Windows is told which by the LUID, route by the zone.
        (
            "2001:db8::1",
            Some("fe80::1"),
            "2001:db8::1/128 on interface 0x1000000 via fe80::1",
            "route -n add -inet6 -host 2001:db8::1 fe80::1%en0",
            "route -n delete -inet6 -host 2001:db8::1",
        ),
        (
            "2001:db8::1",
            None,
            "2001:db8::1/128 on interface 0x1000000 on-link",
            "route -n add -inet6 -net 2001:db8::1 -netmask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff -cloning -interface en0",
            "route -n delete -inet6 -net 2001:db8::1 -netmask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ),
    ];
    for (server, via, windows, macos_add, macos_delete) in cases {
        let what = format!("{server} via {via:?}");
        let server: IpAddr = server.parse().unwrap();
        let gateway = match via {
            Some(via) => gateway_info(via.parse().unwrap(), "en0", true),
            None => on_link_gw(),
        };
        let (add, delete) = if cfg!(target_os = "windows") {
            (windows, windows)
        } else {
            (macos_add, macos_delete)
        };
        assert_eq!(setup_argv("utun7", server, &gateway)[0].join(" "), add, "{what}");
        let (_, bypass) = guard_deletes(RouteState {
            server_ip: server,
            original_gateway: gateway.route().gateway_ip(),
            route_form: gateway.route().next_hop.into(),
            ..session_state(vec![RouteId::ServerBypass])
        });
        let deletes: Vec<String> = bypass.iter().map(|op| argv_of(op).join(" ")).collect();
        assert_eq!(deletes, [delete], "{what}");
    }
}

/// Each split goes in on the TUN, by its LUID, through the next hop that only Hole uses, and the stop deletes the same
/// row.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_splits_are_added_to_the_tun_and_deleted_from_it() {
    let expected: Vec<RouteOp> = [
        ("0.0.0.0/1", "10.255.0.2"),
        ("128.0.0.0/1", "10.255.0.2"),
        ("::/1", "fdf8:f6d5:536e::2"),
        ("8000::/1", "fdf8:f6d5:536e::2"),
    ]
    .map(|(prefix, next_hop)| {
        RouteOp::Call(RouteKey {
            luid: 7,
            destination: prefix.parse().unwrap(),
            next_hop: Some(next_hop.parse().unwrap()),
        })
    })
    .to_vec();
    let adds: Vec<RouteOp> = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw(), true)
        .into_iter()
        .filter(|c| c.id != RouteId::ServerBypass)
        .map(|c| c.op)
        .collect();
    assert_eq!(adds, expected);
    let (deletes, _) = guard_deletes(session_state(planned_routes(ipv4_server(), &ipv4_gw())));
    assert_eq!(deletes, expected);
}

/// A route program costs a session a process per route, and an adapter renamed since leaves it a name that finds
/// nothing.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_session_runs_no_route_program() {
    for server in [ipv4_server(), ipv6_server()] {
        for gateway in [ipv4_gw(), on_link_gw(), ServerRoute::Stands(on_link())] {
            let tmp = tempfile::tempdir().unwrap();
            let ops: RefCell<Vec<RouteOp>> = RefCell::new(Vec::new());
            let result = SystemRouting::new(tmp.path().to_path_buf(), None).install_with(
                &Arc::downgrade(&tun("hole-tun")),
                server,
                &gateway,
                |cmd, _| {
                    ops.borrow_mut().push(cmd.op.clone());
                    Ok(())
                },
                |_, _| unreachable!("a successful install must not roll back"),
            );
            // Disarmed: the guards' drops delete real routes.
            let mut routes = ManuallyDrop::new(result.expect("install succeeds when every command does"));
            let delete = |cmd: &RouteCommand, _: BestEffortPhase| {
                ops.borrow_mut().push(cmd.op.clone());
                Ok(())
            };
            routes.splits.teardown_with(delete);
            if let Some(bypass) = routes.bypass.as_mut() {
                bypass.teardown_with(delete);
            }
            let ops = ops.into_inner();
            assert!(!ops.is_empty());
            let programs: Vec<_> = ops.iter().filter(|op| !matches!(op, RouteOp::Call(_))).collect();
            assert!(programs.is_empty(), "{server} by {gateway:?} ran {programs:?}");
        }
    }
}

/// The machine's own route to such a server stands, so the install adds only the splits.
#[skuld::test]
fn a_server_that_needs_no_bypass_gets_none() {
    let gateway = ServerRoute::Stands(on_link());
    let splits: Vec<RouteId> = split_prefixes().iter().copied().map(RouteId::Split).collect();
    for server in ["192.168.1.1", "2001:db8::1"] {
        let cmds = build_setup_commands(&tun("utun7"), server.parse().unwrap(), &gateway, true);
        assert_eq!(cmds.iter().map(|c| c.id).collect::<Vec<_>>(), splits, "server {server}");
    }
}

/// A server given by an IPv4-mapped address is routed and recorded as the IPv4 one its traffic goes to.
#[skuld::test]
fn an_ipv4_mapped_server_is_installed_as_the_ipv4_one() {
    let installs = |server: &str| {
        let dir = tempfile::tempdir().unwrap();
        let routing = SystemRouting::new(dir.path().to_path_buf(), None);
        let seen: RefCell<Vec<RouteOp>> = RefCell::new(Vec::new());
        #[allow(clippy::disallowed_methods)] // the runners issue nothing
        let routes = routing
            .install_with(
                &Arc::downgrade(&tun("hole-tun")),
                server.parse().unwrap(),
                &ipv4_gw(),
                |cmd, _| {
                    seen.borrow_mut().push(cmd.op.clone());
                    Ok(())
                },
                |_, _| Ok(()),
            )
            .expect("every command is confirmed");
        // Disarmed: the guards' drops issue REAL netsh/route commands.
        std::mem::forget(routes);
        (seen.into_inner(), load_record(dir.path()).expect("the record"))
    };
    assert_eq!(installs("::ffff:1.2.3.4"), installs("1.2.3.4"));
}

/// The bypass follows the IPv4 route such an address takes, not the row the IPv6 table answers for it.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_an_ipv4_mapped_server_is_looked_up_as_the_ipv4_one() {
    let dir = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(dir.path().to_path_buf(), None);
    let route = |dest: &str| {
        routing
            .default_gateway(dest.parse().unwrap())
            .expect("HARNESS: a default route")
    };
    assert_eq!(route("::ffff:1.1.1.1"), route("1.1.1.1"));
}

/// A loopback server needs no bypass: it is reached via the kernel's on-link
/// `127.0.0.0/8` route, more specific than the split that covers it. Installing
/// a `/32` gateway bypass for it would hijack all loopback traffic.
/// So setup yields only the split routes.
#[skuld::test]
fn setup_with_loopback_server_has_no_bypass() {
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let server_ip: IpAddr = ip.parse().unwrap();
        let cmds = setup_argv("utun7", server_ip, &ipv4_gw());
        assert_eq!(
            cmds.len(),
            split_prefixes().len(),
            "loopback {ip}: expected only the split routes, got {cmds:?}"
        );
        assert!(
            !mentions_addr(&cmds, ip),
            "loopback {ip}: no command should reference the server address, got {cmds:?}"
        );
    }
}

/// A split holding the unspecified address would win XNU's fallback lookup for every interface-scoped socket and
/// leave it no route (see `split`'s module doc), so macOS installs the sub-ranges.
#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_installs_the_bypass_then_every_sub_range_into_the_tun() {
    let cmds = setup_argv("utun7", ipv4_server(), &ipv4_gw());
    let (bypass, splits) = cmds.split_first().expect("an install adds routes");
    assert!(names_the_server(bypass), "the first add is the server bypass: {cmds:?}");
    let expected: Vec<Vec<String>> = super::split::SUB_RANGES
        .iter()
        .map(|prefix| {
            let family = if prefix.is_ipv6() { "-inet6" } else { "-net" };
            ["route", "-n", "add", family, &prefix.to_string(), "-interface", "utun7"]
                .map(String::from)
                .to_vec()
        })
        .collect();
    assert_eq!(splits, expected);
}

// Setup tests — IPv6 server ===========================================================================================

#[skuld::test]
fn setup_with_ipv6_server_generates_the_bypass_and_every_split() {
    let cmds = setup_argv("utun7", ipv6_server(), &ipv4_gw());
    assert_eq!(cmds.len(), 1 + split_prefixes().len());
}

#[skuld::test]
fn setup_with_ipv6_server_has_no_ipv4_bypass() {
    let joined = setup_cmds_joined(ipv6_server(), &ipv4_gw());
    assert!(
        !joined.contains("mask 255.255.255.255") && !joined.contains("/32"),
        "IPv6 server should not have IPv4 bypass:\n{joined}"
    );
}

// Teardown tests — IPv4 server ========================================================================================

#[skuld::test]
fn teardown_generates_the_bypass_and_every_split() {
    let cmds = teardown_argv("utun7", ipv4_server(), "en0");
    assert_eq!(cmds.len(), 1 + split_prefixes().len());
}

#[skuld::test]
fn teardown_includes_every_split_route() {
    let cmds = teardown_argv("utun7", ipv4_server(), "en0");
    for &prefix in split_prefixes() {
        assert!(
            cmds.iter().any(|argv| names_prefix(argv, prefix)),
            "missing {prefix} in:\n{}",
            joined(&cmds)
        );
    }
}

#[skuld::test]
fn teardown_includes_server_bypass() {
    let server_ip: IpAddr = "9.8.7.6".parse().unwrap();
    let joined = joined(&teardown_argv("utun7", server_ip, "en0"));
    assert!(joined.contains("9.8.7.6"), "missing server bypass in:\n{joined}");
}

/// Mirror of [`setup_with_loopback_server_has_no_bypass`]: no bypass was
/// installed for a loopback server, so teardown deletes only the splits.
#[skuld::test]
fn teardown_with_loopback_server_has_no_bypass() {
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let server_ip: IpAddr = ip.parse().unwrap();
        let cmds = teardown_argv("utun7", server_ip, "en0");
        assert_eq!(
            cmds.len(),
            split_prefixes().len(),
            "loopback {ip}: expected only the split deletes, got {cmds:?}"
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
        !joined.contains("mask 255.255.255.255") && !joined.contains("/32"),
        "IPv6 server should not have IPv4 bypass:\n{joined}"
    );
}

// The route guards have private fields and no pub constructor — they are
// always produced via `SystemRouting::install`, so field-storage
// assertions aren't possible without exercising real netsh (which the
// trait seam disallows). The critical invariant ("Drop tears down via
// the trait, not the free function") is covered in bridge by
// `proxy_manager_tests::stop_runs_mock_teardown_not_real_netsh`.

// Per-command fatality — see `SetupCommand`'s doc for the contract these pin. =========================================

#[skuld::test]
fn ipv6_splits_are_not_fatal_when_the_tun_has_no_ipv6() {
    // Gateway (upstream) says IPv6 IS reachable — proves fatality is decided
    // from `tun_ipv6_available`, not `GatewayInfo::ipv6_available`.
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw(), false);
    let v6: Vec<_> = cmds.iter().filter(|c| names_an_ipv6_split(&argv_of(&c.op))).collect();
    assert_eq!(
        v6.len(),
        splits_of(true).len(),
        "expected every IPv6 split add, got {v6:?}"
    );
    for cmd in v6 {
        assert!(
            !cmd.fatal,
            "IPv6 split must not abort a TUN with no IPv6 binding: {cmd:?}"
        );
    }
}

#[skuld::test]
fn every_setup_command_is_fatal_when_the_tun_has_ipv6() {
    // Gateway (upstream) says IPv6 is UNREACHABLE — proves the TUN's own
    // binding is what matters, not upstream reachability.
    let cmds = build_setup_commands(
        &tun("hole-tun"),
        ipv4_server(),
        &gateway_info(ipv4_gateway(), "en0", false),
        true,
    );
    for cmd in &cmds {
        assert!(cmd.fatal, "every command is fatal when the TUN has IPv6 bound: {cmd:?}");
    }
}

/// The IPv4 splits and the server bypass carry the whole tunnel; nothing about
/// the TUN's IPv6 binding may downgrade them.
#[skuld::test]
fn ipv4_splits_and_bypass_stay_fatal_without_tun_ipv6() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw(), false);
    let non_v6: Vec<_> = cmds.iter().filter(|c| !names_an_ipv6_split(&argv_of(&c.op))).collect();
    assert_eq!(
        non_v6.len(),
        1 + splits_of(false).len(),
        "expected the IPv4 splits and the bypass, got {non_v6:?}"
    );
    for cmd in non_v6 {
        assert!(cmd.fatal, "{cmd:?} must stay fatal");
    }
}

/// Fails exactly the IPv6 adds, as an IPv6-unbound adapter does.
fn fail_ipv6_splits(
    seen: &RefCell<Vec<String>>,
) -> impl Fn(&SetupCommand, FatalPhase) -> Result<(), CommandFailure> + '_ {
    |cmd, _| {
        let argv = &argv_of(&cmd.op);
        seen.borrow_mut().push(argv.join(" "));
        if names_an_ipv6_split(argv) {
            return Err(CommandFailure::Exit(1));
        }
        Ok(())
    }
}

#[skuld::test]
fn a_host_without_ipv6_installs_even_when_every_ipv6_add_fails() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw(), false);
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let mut installed = Vec::new();
    let result = run_setup_commands(&cmds, &mut installed, fail_ipv6_splits(&seen), |_| Ok(()));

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

#[skuld::test]
fn a_host_with_ipv6_aborts_when_an_ipv6_add_fails() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw(), true);
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let mut installed = Vec::new();
    let err =
        command_failure(run_setup_commands(&cmds, &mut installed, fail_ipv6_splits(&seen), |_| Ok(())).unwrap_err());

    let first_ipv6 = 1 + splits_of(false).len();
    assert_eq!(
        err.index, first_ipv6,
        "the first IPv6 add follows the bypass and the IPv4 splits"
    );
    assert_eq!(
        seen.borrow().len(),
        first_ipv6 + 1,
        "no command after a fatal failure may be issued"
    );
}

// Command execution failure policy ====================================================================================
//
// The first group drives the real subprocess path, so the exit code is the
// OS's, not a mock's. They spawn a shell that only sets an exit code — never a
// `route` / `netsh` command — so the `Routing` test-isolation contract holds:
// no host routing state is touched. The second group injects a recording executor to
// assert each loop's failure policy (fatal aborts, best-effort does not).

/// The arguments of a command that always exits with `code`. The `tool` of a
/// command carrying them is a placeholder: [`exits_with_its_code`] never spawns
/// it, it reads the code from the arguments.
fn always_exits(code: i32) -> Vec<String> {
    vec!["exit".into(), code.to_string()]
}

/// Real [`run_command`] driven by a shell that only sets an exit code, so no
/// `route`/`netsh` runs.
#[allow(clippy::disallowed_methods)] // a shell that only sets an exit code is not an OS route tool
fn exits_with_its_code<P: Phase>(op: &RouteOp, phase: P) -> Result<(), CommandFailure> {
    let argv = argv_of(op);
    let [_, verb, code] = argv.as_slice() else {
        panic!("exits_with_its_code runs the arguments `always_exits` builds (`exit <code>`), got {op:?}");
    };
    assert_eq!(verb, "exit", "arguments not built by `always_exits`: {op:?}");
    let command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/c", &format!("exit {code}")]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", &format!("exit {code}")]);
        c
    };
    run_command(command, format!("exit {code}"), phase)
}

/// What production's [`exec_program`] spawns and logs for a tool and its arguments:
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

fn fatal_exits(code: i32) -> SetupCommand {
    SetupCommand {
        id: V4_LOW,
        op: placeholder(always_exits(code)),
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
            |cmd, phase| exits_with_its_code(&cmd.op, phase),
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
        |cmd, phase| exits_with_its_code(&cmd.op, phase),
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
        |cmd, phase| exits_with_its_code(&cmd.op, phase),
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
            id: V6_LOW,
            op: placeholder(always_exits(1)),
            fatal: false,
        },
        fatal_exits(7),
    ];
    let mut installed = Vec::new();
    let err = command_failure(
        run_setup_commands(
            &cmds,
            &mut installed,
            |cmd, phase| exits_with_its_code(&cmd.op, phase),
            |_| Ok(()),
        )
        .unwrap_err(),
    );
    assert_eq!(err.index, 1);
    assert!(err.to_string().contains("exited with code 7"), "got {err}");
}

/// The message reaches a GUI toast verbatim (`StartError::Failed`), so it must
/// not carry the argv — the server IP and the upstream interface name live
/// there. They stay in the `warn` log instead.
#[skuld::test]
fn setup_error_does_not_leak_the_command_arguments() {
    let cmds = build_setup_commands(&tun("hole-tun"), ipv4_server(), &ipv4_gw(), true);
    let err = RouteCommandError {
        id: cmds[0].id,
        program: cmds[0].op.program().to_string(),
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
        log.borrow_mut().push((phase, argv_of(&cmd.op)));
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
        RouteCommand::program(V4_LOW, SystemTool::Route, always_exits(3)),
        RouteCommand::program(V4_HIGH, SystemTool::Route, always_exits(0)),
    ];
    let mut still_installed = vec![V4_LOW, V4_HIGH];
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        |cmd, phase| exits_with_its_code(&cmd.op, phase),
        |_| {},
    );
    assert_eq!(
        still_installed,
        vec![V4_LOW],
        "the failed command's id must stay recorded, the successful one must drain"
    );
}

/// Records every command the loop hands it and fails the ones whose index is
/// in `fail_at`.
fn recording_exec<'a>(
    seen: &'a RefCell<Vec<String>>,
    fail_at: &'a [usize],
) -> impl Fn(&RouteCommand, BestEffortPhase) -> Result<(), CommandFailure> + 'a {
    move |cmd: &RouteCommand, _: BestEffortPhase| {
        let index = seen.borrow().len();
        seen.borrow_mut().push(argv_of(&cmd.op).join(" "));
        if fail_at.contains(&index) {
            return Err(CommandFailure::Exit(1));
        }
        Ok(())
    }
}

fn numbered_teardown_commands(count: usize) -> Vec<RouteCommand> {
    // Cycle through five distinct ids: the id's identity is irrelevant to
    // these best-effort-loop tests, only "every command gets issued" is.
    const IDS: [RouteId; 5] = [V4_LOW, V4_HIGH, V6_LOW, V6_HIGH, RouteId::ServerBypass];
    (0..count)
        .map(|i| RouteCommand::program(IDS[i % IDS.len()], SystemTool::Route, vec![format!("cmd{i}")]))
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
        |cmd, _| {
            seen.borrow_mut().push(argv_of(&cmd.op).join(" "));
            Err(CommandFailure::Spawn(std::io::Error::other("no such program")))
        },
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
            id: V4_LOW,
            op: placeholder(vec![format!("cmd{i}")]),
            fatal: true,
        })
        .collect();
    let mut installed = Vec::new();
    let err = command_failure(
        run_setup_commands(
            &cmds,
            &mut installed,
            |cmd, _| {
                let index = seen.borrow().len();
                seen.borrow_mut().push(argv_of(&cmd.op).join(" "));
                if index == 1 {
                    Err(CommandFailure::Exit(1))
                } else {
                    Ok(())
                }
            },
            |_| Ok(()),
        )
        .unwrap_err(),
    );

    assert_eq!(err.index, 1);
    assert_eq!(
        *seen.borrow(),
        vec!["route cmd0", "route cmd1"],
        "no command after the failure may be issued"
    );
}

/// The kernel answered, so the route is not in the table and no longer recorded.
#[skuld::test]
fn a_refused_route_is_not_recorded_as_installed() {
    let mut installed = Vec::new();
    let mut recorded = Vec::new();
    run_setup_commands(
        &[fatal_exits(0)],
        &mut installed,
        |_, _| {
            Err(CommandFailure::Refused {
                reason: "File exists".into(),
            })
        },
        |ids| {
            recorded = ids.to_vec();
            Ok(())
        },
    )
    .unwrap_err();
    assert!(installed.is_empty(), "{installed:?}");
    assert!(recorded.is_empty(), "{recorded:?}");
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
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| Err(CommandFailure::Exit(1)),
        |_, _| Ok(()),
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

/// The error of an install in which the add of `lost` finds no interface, and what the record then names.
fn install_without_an_interface_for(lost: RouteId) -> (RoutingError, Vec<RouteId>) {
    let tmp = tempfile::tempdir().unwrap();
    let result = SystemRouting::new(tmp.path().to_path_buf(), None).install_with(
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |cmd, _| {
            if cmd.id == lost {
                Err(CommandFailure::NoInterface)
            } else {
                Ok(())
            }
        },
        |_, _| Ok(()),
    );
    let InstallFailure { error, bypass } = match result {
        Err(failure) => failure,
        Ok(routes) => {
            std::mem::forget(routes);
            panic!("an install short of a fatal route fails");
        }
    };
    // Disarmed: the guard's drop would delete a real route.
    std::mem::forget(bypass);
    let recorded = load_record(tmp.path()).map(|r| r.installed).unwrap_or_default();
    (error, recorded)
}

/// The caller can tell a TUN that went away between its opening and its routes from a route the system refused.
#[skuld::test]
fn a_tun_that_went_away_before_its_splits_is_a_lost_tun() {
    let (error, recorded) = install_without_an_interface_for(RouteId::Split(splits_of(false)[1]));
    assert!(matches!(error, RoutingError::TunLost), "{error:?}");
    assert_eq!(recorded, [RouteId::ServerBypass], "the splits that went in are deleted");
}

/// The bypass is on the machine's own interface, whose loss says nothing about the TUN.
#[skuld::test]
fn an_uplink_that_went_away_before_the_bypass_is_not_a_lost_tun() {
    let (error, recorded) = install_without_an_interface_for(RouteId::ServerBypass);
    assert!(matches!(error, RoutingError::RouteSetup(_)), "{error:?}");
    assert_eq!(recorded, []);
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
    // Disarmed: the guards' drops issue REAL netsh/route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        "127.0.0.1".parse().unwrap(),
        &ipv4_gw(),
        |_, _| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Ok(())
            } else {
                Err(CommandFailure::Exit(1))
            }
        },
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            torn_down.borrow_mut().push(argv.to_vec());
            Ok(())
        },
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

    // Disarmed: the guards' drops issue REAL netsh/route commands.
    let _result = ManuallyDrop::new(routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| {
            state_seen.set(tmp.path().join(STATE_FILE_NAME).exists());
            Err(CommandFailure::Exit(1))
        },
        |_, _| Ok(()),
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

    // Disarmed: the guards' drops issue REAL netsh/route commands, which the
    // `Routing` test-isolation contract forbids from a unit test.
    let result = ManuallyDrop::new(routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| Ok(()),
        |_, _| unreachable!("a successful install must not roll back"),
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
        // Disarmed: the guards' drops issue REAL netsh/route commands.
        let result = ManuallyDrop::new(routing.install_with(
            &Arc::downgrade(&tun("hole-tun")),
            ip.parse().unwrap(),
            &ipv4_gw(),
            |_, _| Ok(()),
            |_, _| unreachable!("a successful install must not roll back"),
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

/// The error of an install in which every IPv6 split answers `failure`. No interface has the TUN's name, so those adds
/// are not fatal.
fn incomplete_install_error(failure: impl Fn() -> CommandFailure) -> String {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);
    // Disarmed: the bypass guard's drop would issue a real route command.
    let result = ManuallyDrop::new(routing.install_with(
        &Arc::downgrade(&tun("no-such-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            if names_an_ipv6_split(argv) {
                Err(failure())
            } else {
                Ok(())
            }
        },
        |_, _| Ok(()),
    ));
    let failure = result
        .as_ref()
        .err()
        .expect("an install short of a planned route fails");
    failure.error.to_string()
}

const CONFLICT_GUESS: &str = "another process may hold a conflicting route";

#[skuld::test]
fn an_incomplete_install_says_why_each_route_is_missing() {
    let text = incomplete_install_error(|| CommandFailure::Refused {
        reason: "Can't assign requested address".into(),
    });
    for prefix in splits_of(true) {
        let missing = format!(
            "{:?} (reported: Can't assign requested address)",
            RouteId::Split(prefix)
        );
        assert!(text.contains(&missing), "{missing} not in: {text}");
    }
    assert!(!text.contains(CONFLICT_GUESS), "{text}");
    for address in [ipv4_server(), ipv4_gateway()] {
        assert!(!text.contains(&address.to_string()), "address leaked into: {text}");
    }

    let text = incomplete_install_error(|| CommandFailure::Spawn(std::io::Error::other("no such program")));
    assert!(text.contains("(failed to start: no such program)"), "{text}");
    assert!(!text.contains(CONFLICT_GUESS), "{text}");
}

/// An exit code is no reason, so the likeliest one is offered.
#[skuld::test]
fn an_incomplete_install_with_no_reason_known_offers_a_guess() {
    let text = incomplete_install_error(|| CommandFailure::Exit(1));
    assert!(text.contains("(exited with code 1)"), "{text}");
    assert!(text.contains(CONFLICT_GUESS), "{text}");
}

// Routed families =====================================================================================================
//
// Ground truth for `hole_bridge::dns::system::Dns::apply`'s address-family filter: which families the routes an install
// confirmed carry into the TUN.

/// `ids` without the first split route of one family.
fn without_a_split(ids: &[RouteId], ipv6: bool) -> Vec<RouteId> {
    let mut ids = ids.to_vec();
    let first = ids
        .iter()
        .position(|id| matches!(id, RouteId::Split(prefix) if prefix.is_ipv6() == ipv6))
        .expect("the planned routes hold a split of each family");
    ids.remove(first);
    ids
}

/// One missing split leaves part of its family's address space outside the tunnel, so the family is not routed.
#[skuld::test]
fn routed_families_need_every_split_of_a_family() {
    let planned = planned_routes(ipv4_server(), &ipv4_gw());
    let cases = [
        ("every split", planned.clone(), RoutedFamilies { v4: true, v6: true }),
        (
            "an IPv6 split missing",
            without_a_split(&planned, true),
            RoutedFamilies { v4: true, v6: false },
        ),
        (
            "an IPv4 split missing",
            without_a_split(&planned, false),
            RoutedFamilies { v4: false, v6: true },
        ),
    ];
    for (what, installed, expected) in cases {
        assert_eq!(RoutedFamilies::of(&installed), expected, "{what}: {installed:?}");
    }
}

/// The split guard reports the families of the routes its install confirmed. Built through `InstalledRoutes::over`
/// because `install_with` fails over any missing route, so it never hands out a guard with a family missing.
#[skuld::test]
fn the_split_guard_reports_the_families_its_install_confirmed() {
    let tmp = tempfile::tempdir().unwrap();
    // Disarmed: the guards' drops issue REAL netsh/route commands.
    let routes = ManuallyDrop::new(InstalledRoutes::over(
        Arc::new(state::file(tmp.path())),
        None,
        session_state(without_a_split(&planned_routes(ipv4_server(), &ipv4_gw()), true)),
    ));
    assert_eq!(routes.splits.routed_families(), RoutedFamilies { v4: true, v6: false });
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
    // must not `netsh delete route` out from under a concurrent TUN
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
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: planned_routes(ipv4_server(), &ipv4_gw()),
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
        split_prefixes().len(),
        "expected every split delete, got {log:?}"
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
/// split deletes).
#[skuld::test]
fn recover_with_loopback_server_skips_bypass() {
    let tmp = tempfile::tempdir().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: loopback,
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: planned_routes(loopback, &ipv4_gw()),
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
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: planned_routes(ipv4_server(), &ipv4_gw()),
        stale: Vec::new(),
    };
    save_record(tmp.path(), &persisted_state, None).unwrap();

    let failing = |_: &RouteCommand, _: BestEffortPhase| -> Result<(), CommandFailure> {
        Err(CommandFailure::Spawn(std::io::Error::other("simulated runner failure")))
    };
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
        planned_routes(ipv4_server(), &ipv4_gw()),
        "nothing could be confirmed gone, so every recorded route stays recorded"
    );
}

#[skuld::test]
fn recover_narrows_the_state_file_to_the_command_that_failed_to_spawn() {
    let tmp = tempfile::tempdir().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: planned_routes(ipv4_server(), &ipv4_gw()),
        stale: Vec::new(),
    };
    save_record(tmp.path(), &persisted_state, None).unwrap();

    let first_ipv6 = splits_of(true)[0];
    let failing_one = |cmd: &RouteCommand, _: BestEffortPhase| -> Result<(), CommandFailure> {
        let cmd = &argv_of(&cmd.op);
        if names_prefix(cmd, first_ipv6) {
            Err(CommandFailure::Spawn(std::io::Error::other("simulated runner failure")))
        } else {
            Ok(())
        }
    };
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
        vec![RouteId::Split(first_ipv6)],
        "only the route whose delete failed to spawn should remain, got {:?}",
        remaining.installed
    );
}

/// An `installed` id with no teardown for the recorded `server_ip`
/// ([`RouteId::has_teardown`]; no production writer records one, but a
/// hand-edited file can) can never be attempted, so it can never drain from
/// `still_installed`. It must be dropped up front instead of pinning the state
/// file open forever.
#[skuld::test]
fn recover_drops_an_id_without_a_teardown_instead_of_looping_forever() {
    let tmp = tempfile::tempdir().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let persisted_state = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: loopback,
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: vec![RouteId::ServerBypass], // no teardown: loopback never installs a bypass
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
        "an id without a teardown must not permanently pin the state file open"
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
        |_, _| Ok(()),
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
use CoverPresence::{Absent, Indeterminate, Live, NotPermitted, Recorded, Unreachable};
use CoverRecovery::{Adopt, Noop, Sweep};

/// `Absent` is the one reading that says nothing is blocking.
#[skuld::test]
fn only_an_absent_cover_is_not_present() {
    let table = [
        (Live, true),
        (Recorded, true),
        (Absent, false),
        (Indeterminate, true),
        (Unreachable, true),
        (NotPermitted, true),
    ];
    for (presence, present) in table {
        assert_eq!(presence.is_present(), present, "{presence:?}");
    }
}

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
const RECOVERY_TABLE: [(Intent, CoverPresence, CoverRecovery, bool); 24] = [
    (Intent::On, Live, Adopt, false),
    (Intent::On, Recorded, Adopt, false),
    (Intent::On, Indeterminate, Adopt, false),
    (Intent::On, Absent, Noop, false),
    (Intent::On, Unreachable, Noop, false),
    (Intent::On, NotPermitted, Noop, false),
    (Intent::Off, Live, Sweep, false),
    (Intent::Off, Recorded, Sweep, false),
    (Intent::Off, Indeterminate, Sweep, false),
    (Intent::Off, Absent, Noop, false),
    (Intent::Off, Unreachable, Noop, false),
    (Intent::Off, NotPermitted, Noop, false),
    (Intent::Unset, Live, Adopt, true),
    (Intent::Unset, Recorded, Adopt, false),
    (Intent::Unset, Indeterminate, Noop, false),
    (Intent::Unset, Absent, Noop, false),
    (Intent::Unset, Unreachable, Noop, false),
    (Intent::Unset, NotPermitted, Noop, false),
    (Intent::Unreadable, Live, Adopt, false),
    (Intent::Unreadable, Recorded, Adopt, false),
    (Intent::Unreadable, Indeterminate, Adopt, false),
    (Intent::Unreadable, Absent, Noop, false),
    (Intent::Unreadable, Unreachable, Noop, false),
    (Intent::Unreadable, NotPermitted, Noop, false),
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
    for presence in [Live, Recorded, Indeterminate, Absent, Unreachable, NotPermitted] {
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
        for presence in [Live, Recorded, Indeterminate, Absent, Unreachable, NotPermitted] {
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
        for presence in [Live, Recorded, Indeterminate, Absent, Unreachable, NotPermitted] {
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
    for presence in [Absent, Unreachable, NotPermitted] {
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
            |_, _| Ok(()),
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
        |_, _| Ok(()),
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
        |_, _| Ok(()),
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
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: planned_routes(ipv4_server(), &ipv4_gw()),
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
        |_, _| {
            if !landed.replace(true) {
                let lock = failclosed::CoverLock::acquire(dir.path());
                failclosed::lockdown_state::set_enabled(&lock, false, None).unwrap();
            }
            Ok(())
        },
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
            |_, _| Ok(()),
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
        |_, _| {
            if !landed.replace(true) {
                let lock = failclosed::CoverLock::acquire(dir.path());
                failclosed::lockdown_state::set_enabled(&lock, true, None).unwrap();
            }
            Ok(())
        },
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
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: planned_routes(ipv4_server(), &ipv4_gw()),
        stale: Vec::new(),
    };
    save_record(dir.path(), &persisted_state, None).unwrap();

    let seen: RefCell<Option<Option<String>>> = RefCell::new(None);
    recover_routes_with(
        dir.path(),
        None,
        Some("hole-tun-fallback"),
        |_, _| Ok(()),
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
        |_, _| Ok(()),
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
            |_, _| Ok(()),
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
        for &prefix in split_prefixes() {
            assert!(
                cmds.iter().any(|c| names_prefix(c, prefix)),
                "no delete for {prefix} in {cmds:?}"
            );
        }
    }

    #[skuld::test]
    fn crash_recovery_split_deletes_carry_no_interface_operand() {
        let recorded: Vec<RouteId> = HALF_IDS
            .into_iter()
            .chain(split_prefixes().iter().copied().map(RouteId::Split))
            .collect();
        for cmd in split_teardown_commands("utun7", None, &recorded) {
            assert!(
                !names_an_interface(&argv_of(&cmd.op)),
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
        for &prefix in split_prefixes() {
            let cmd = cmds
                .iter()
                .find(|c| names_prefix(c, prefix))
                .unwrap_or_else(|| panic!("no install for {prefix} in {cmds:?}"));
            assert!(
                cmd.windows(2).any(|w| w[0] == "-interface" && w[1] == "utun7"),
                "install of {prefix} must point at the tun: {cmd:?}"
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
    for &prefix in split_prefixes() {
        assert!(
            dead.iter().any(|c| names_prefix(c, prefix)),
            "missing delete for {prefix} with a dead interface: {dead:?}"
        );
    }
}

#[skuld::test]
fn crash_recovery_split_teardown_survives_a_dead_tun_name() {
    let tmp = tempfile::tempdir().unwrap();
    let record = RouteState {
        tun_name: "hole-tun-gone-99".into(),
        ..session_state(HALF_IDS.to_vec())
    };
    save_record(tmp.path(), &record, None).unwrap();

    let dead = commands_in_phase(&recover_capturing(tmp.path()), BestEffortPhase::RecoverSplit);
    assert_eq!(
        dead.len(),
        HALF_IDS.len(),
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
    let installed = [V4_HIGH];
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
    let cmds = guard_delete_argv(session_state(HALF_IDS.to_vec()));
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
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![V6_LOW],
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

/// Runs crash recovery over `dir`'s record and returns every command it issued.
fn recover_capturing(dir: &Path) -> Captured {
    let log: RefCell<Captured> = RefCell::new(Vec::new());
    recover_routes_with(
        dir,
        None,
        Some("hole-tun"),
        capturing_runner(&log),
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _, _| {},
    );
    log.into_inner()
}

/// A split no install plans today is still deleted, by the prefix the record names: on Windows by the LUID the record
/// holds, or by name if it holds none.
#[skuld::test]
fn recovery_deletes_a_recorded_split_by_its_own_prefix() {
    #[cfg(target_os = "windows")]
    let cases = [
        (session_state(vec![]).luids, "1.0.0.0/8 on interface 0x7 via 10.255.0.2"),
        (None, "netsh interface ip delete route 1.0.0.0/8 hole-tun"),
    ];
    #[cfg(target_os = "macos")]
    let cases = [(None, "route -n delete -net 0.0.0.0/1")];
    for (luids, expected) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let record = RouteState {
            luids,
            ..session_state(vec![a_split_no_install_here_plans()])
        };
        save_record(tmp.path(), &record, None).unwrap();

        let log = recover_capturing(tmp.path());

        let issued: Vec<String> = log.into_iter().map(|(_, argv)| argv.join(" ")).collect();
        assert_eq!(issued, [expected]);
        assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
    }
}

/// A second delete of one prefix would remove whatever another program installed there after the first.
#[skuld::test]
fn recovery_deletes_a_split_the_record_names_twice_once() {
    let tmp = tempfile::tempdir().unwrap();
    save_record(tmp.path(), &session_state(vec![V4_LOW, V4_LOW]), None).unwrap();

    let log = recover_capturing(tmp.path());

    assert_eq!(log.len(), 1, "{log:?}");
}

/// A crashed 0.7.x bridge's server bypass outlives it, and a connect to the same server fails on it until it is
/// deleted, so the new bridge's recovery must read the old record and delete the bypass.
#[skuld::test]
fn an_upgraded_record_deletes_its_server_bypass() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(STATE_FILE_NAME), SCHEMA_4_RECORD).unwrap();

    let log = recover_capturing(tmp.path());

    let splits = commands_in_phase(&log, BestEffortPhase::RecoverSplit);
    for half in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
        assert!(
            splits.iter().any(|argv| argv.iter().any(|a| a == half)),
            "no delete of {half}: {log:?}"
        );
    }
    let first_bypass = log
        .iter()
        .position(|(phase, _)| *phase == BestEffortPhase::RecoverBypass)
        .unwrap_or_else(|| panic!("no bypass delete: {log:?}"));
    assert!(
        log[..first_bypass]
            .iter()
            .all(|(phase, _)| *phase == BestEffortPhase::RecoverSplit),
        "the splits go before the bypass: {log:?}"
    );
    let bypass = commands_in_phase(&log, BestEffortPhase::RecoverBypass);
    assert_eq!(bypass.len(), 1, "{log:?}");
    assert!(
        mentions_addr(&bypass, "203.0.113.1"),
        "the bypass delete names the server: {bypass:?}"
    );
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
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
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: planned_routes(ipv4_server(), &ipv4_gw()),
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
    assert_eq!(
        split.len(),
        split_prefixes().len(),
        "split phase deletes every split, got {log:?}"
    );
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
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![V6_LOW],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun-old".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                original_gateway: Some("9.9.9.1".parse().unwrap()),
                route_form: state::RouteForm::Via,
                luids: None,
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
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![V6_LOW],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun-old".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                original_gateway: Some("9.9.9.1".parse().unwrap()),
                route_form: state::RouteForm::Via,
                luids: None,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    // The primary record's own command confirms gone; the stale group's
    // does not.
    let stale_attempted = std::cell::Cell::new(false);
    let runner = |cmd: &RouteCommand, _: BestEffortPhase| -> Result<(), CommandFailure> {
        let argv = &argv_of(&cmd.op);
        if argv.iter().any(|a| a == "9.9.9.9") {
            stale_attempted.set(true);
            return Err(CommandFailure::Exit(1));
        }
        Ok(())
    };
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
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en1".into(),
            original_gateway: Some("9.9.9.1".parse().unwrap()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
        }],
        "the stale group must survive with its own provenance intact: {:?}",
        remaining.stale
    );
}

// Per-command checkpoint producer =====================================================================================
//
// The tests above validate the CONSUMER half: handed a finished `installed`
// list, teardown deletes only what it names. These validate the PRODUCER
// half — the code that builds that list one command at a time — by driving
// `run_setup_commands`/`run_teardown_commands` directly with a scripted
// runner (never the real `netsh`/`route`, matching the test-isolation
// contract every other test in this file already relies on).

#[skuld::test]
fn setup_routes_pops_a_route_the_runner_reports_not_installed() {
    // A FATAL command reported not-installed aborts the phase (see
    // `a_host_with_ipv6_aborts_when_an_ipv6_add_fails`) — only a NON-fatal one
    // (an IPv6 split on a TUN with no IPv6 binding) pops and continues.
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw(), false);
    let last_ipv6 = *splits_of(true).last().expect("an install routes IPv6");
    let mut installed = Vec::new();
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            if names_prefix(argv, last_ipv6) {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(())
            }
        },
        |_ids| Ok(()),
    );
    assert!(result.is_ok());
    let rest: Vec<RouteId> = planned_routes(ipv4_server(), &ipv4_gw())
        .into_iter()
        .filter(|id| *id != RouteId::Split(last_ipv6))
        .collect();
    assert_eq!(
        installed, rest,
        "a non-fatal route the runner reported not-installed is not recorded, and the rest still install"
    );
}

/// A command whose spawn failed must not be rolled back — it never ran —
/// while the on-disk checkpoint from just before the failed spawn is left
/// naming it anyway (the accepted superset-of-one).
#[skuld::test]
fn setup_routes_excludes_a_spawn_failure_from_installed_but_not_from_the_last_checkpoint() {
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw(), true);
    let first_ipv6 = splits_of(true)[0];
    let mut installed = Vec::new();
    let checkpoints: RefCell<Vec<Vec<RouteId>>> = RefCell::new(Vec::new());
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            if names_prefix(argv, first_ipv6) {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(())
            }
        },
        |ids| {
            checkpoints.borrow_mut().push(ids.to_vec());
            Ok(())
        },
    );
    assert!(result.is_err());
    let before_it: Vec<RouteId> = std::iter::once(RouteId::ServerBypass)
        .chain(splits_of(false).into_iter().map(RouteId::Split))
        .collect();
    assert_eq!(
        installed, before_it,
        "a command that never spawned must not be rolled back: {installed:?}"
    );
    let last_checkpoint = checkpoints.into_inner().pop().unwrap();
    assert_eq!(
        last_checkpoint,
        [before_it, vec![RouteId::Split(first_ipv6)]].concat(),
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
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw(), true);
    let mut installed = Vec::new();
    let mut checkpoint_calls = 0u32;
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        |_, _| Ok(()),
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
    let cmds = build_setup_commands(&tun("utun7"), ipv4_server(), &ipv4_gw(), true);
    let mut installed = Vec::new();
    let mut checkpoint_calls = 0u32;
    let result = run_setup_commands(
        &cmds,
        &mut installed,
        |_, _| Ok(()),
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
        planned_routes(ipv4_server(), &ipv4_gw()),
        "every command still ran despite the one failed post-command checkpoint write: {installed:?}"
    );
}

#[skuld::test]
fn run_teardown_commands_keeps_an_id_whose_delete_fails_to_spawn() {
    let cmds = split_teardown_commands("utun7", None, &HALF_IDS);
    let mut still_installed = HALF_IDS.to_vec();
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            if argv.iter().any(|a| a == "::/1") {
                Err(CommandFailure::Spawn(std::io::Error::other("simulated spawn failure")))
            } else {
                Ok(())
            }
        },
        |_ids| {},
    );
    assert_eq!(
        still_installed,
        vec![V6_LOW],
        "only the id whose delete failed to spawn should remain, got {still_installed:?}"
    );
}

/// A command that spawns but reports the route is NOT confirmed gone (a
/// genuine macOS in-kernel delete failure, not "already absent") must also
/// stay recorded.
#[skuld::test]
fn run_teardown_commands_keeps_an_id_the_runner_says_is_not_confirmed_gone() {
    let cmds = split_teardown_commands("utun7", None, &HALF_IDS);
    let mut still_installed = HALF_IDS.to_vec();
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            if argv.iter().any(|a| a == "0.0.0.0/1") {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(())
            }
        },
        |_ids| {},
    );
    assert_eq!(
        still_installed,
        vec![V4_LOW],
        "a delete the runner did not confirm gone must stay recorded, got {still_installed:?}"
    );
}

#[skuld::test]
fn run_teardown_commands_checkpoints_after_every_command() {
    let cmds = split_teardown_commands("utun7", None, &HALF_IDS);
    let mut still_installed = HALF_IDS.to_vec();
    let checkpoints: RefCell<Vec<Vec<RouteId>>> = RefCell::new(Vec::new());
    run_teardown_commands(
        &cmds,
        BestEffortPhase::Teardown,
        &mut still_installed,
        |_, _| Ok(()),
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

    // Disarmed: the guards' drops issue REAL netsh/route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            issued.borrow_mut().push(argv.to_vec());
            Ok(())
        },
        |_, _| unreachable!("a successful install must not roll back"),
    ));
    result.as_ref().expect("install succeeds when every command does");

    let issued = issued.into_inner();
    assert_eq!(
        issued.len(),
        1 + split_prefixes().len(),
        "every split and the bypass: {issued:?}"
    );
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

    // Disarmed: the guards' drops issue REAL netsh/route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            issued.borrow_mut().push(argv.to_vec());
            if names_the_server(argv) {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(())
            }
        },
        |cmd, _| panic!("nothing went in, so nothing is rolled back: {cmd:?}"),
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
/// REAL netsh/route commands.
fn installed_guards(routing: &SystemRouting) -> ManuallyDrop<InstalledRoutes<SystemSplitRoutes, SystemServerBypass>> {
    let result = routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| Ok(()),
        |_, _| unreachable!("a successful install must not roll back"),
    );
    match result {
        Ok(routes) => ManuallyDrop::new(routes),
        Err(failure) => {
            std::mem::forget(failure);
            panic!("install succeeds when every command does");
        }
    }
}

/// Every route command of an install, its rollback and both teardowns runs with the TUN known, so that
/// [`Routing::upstream`] leaves it out while routes go in and come out. Only its owner letting go, as the device closes,
/// forgets it: not the split guard, whose delete may not be confirmed.
#[skuld::test]
fn the_tun_is_known_to_every_route_command_and_until_its_device_closes() {
    let dir = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(dir.path().to_path_buf(), None);
    let device_tun = tun("hole-tun");
    let known = || routing.installed_tun().upgrade() == Some(tun("hole-tun"));
    let commands: RefCell<Vec<(&str, bool)>> = RefCell::new(Vec::new());
    let ran = |step: &'static str| commands.borrow_mut().push((step, known()));

    // An install that fails at its second split, and cannot confirm the rollback of the first. A loopback server gets
    // no bypass, so no guard comes back.
    let splits_added = Cell::new(0);
    let failed = routing.install_with(
        &Arc::downgrade(&device_tun),
        "127.0.0.1".parse().unwrap(),
        &ipv4_gw(),
        |_, _| {
            ran("setup");
            splits_added.set(splits_added.get() + 1);
            match splits_added.get() {
                1 => Ok(()),
                _ => Err(CommandFailure::Exit(1)),
            }
        },
        |_, _| {
            ran("rollback");
            Err(CommandFailure::Exit(1))
        },
    );
    assert!(failed.is_err_and(|failure| failure.bypass.is_none()));

    // The next install first deletes what that one left.
    let result = routing.install_with(
        &Arc::downgrade(&device_tun),
        ipv4_server(),
        &ipv4_gw(),
        |_, _| {
            ran("setup");
            Ok(())
        },
        |_, _| {
            ran("sweep");
            Ok(())
        },
    );
    // Disarmed until the record names nothing: the guards' drops issue REAL netsh/route commands.
    let mut routes = match result {
        Ok(routes) => ManuallyDrop::new(routes),
        Err(failure) => {
            std::mem::forget(failure);
            panic!("install succeeds when every command does");
        }
    };
    routes.splits.teardown_with(|_, _| {
        ran("split teardown");
        Err(CommandFailure::Exit(1))
    });
    routes
        .bypass
        .as_mut()
        .expect(SERVER_GETS_A_BYPASS)
        .teardown_with(|_, _| {
            ran("bypass teardown");
            Ok(())
        });

    let mut commands = commands.into_inner();
    assert!(
        commands.iter().all(|(_, known)| *known),
        "the TUN was unknown to a route command: {commands:?}"
    );
    commands.dedup_by_key(|(step, _)| *step);
    assert_eq!(
        commands.iter().map(|(step, _)| *step).collect::<Vec<_>>(),
        [
            "setup",
            "rollback",
            "sweep",
            "setup",
            "split teardown",
            "bypass teardown"
        ],
    );

    drop_with_nothing_recorded(ManuallyDrop::into_inner(routes));
    assert!(known(), "the split guard is gone, the device is not");
    drop(device_tun);
    assert_eq!(routing.installed_tun().upgrade(), None, "the device is gone");
}

#[skuld::test]
fn an_install_into_a_closed_device_runs_no_command_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(dir.path().to_path_buf(), None);
    let closed = Arc::downgrade(&tun("hole-tun"));
    let commands = Cell::new(0);
    let count = || {
        commands.set(commands.get() + 1);
        Ok(())
    };

    // Disarmed: the guards' drops issue REAL netsh/route commands.
    let result =
        ManuallyDrop::new(routing.install_with(&closed, ipv4_server(), &ipv4_gw(), |_, _| count(), |_, _| count()));

    let error = result.as_ref().err().map(|failure| &failure.error);
    assert!(matches!(error, Some(RoutingError::TunClosed)), "{error:?}");
    assert_eq!(commands.get(), 0);
    assert!(!dir.path().join(STATE_FILE_NAME).exists(), "nothing is recorded");
}

/// The first read finds no TUN, and an install puts its routes in before that read is over.
#[skuld::test]
fn a_read_that_an_install_overtakes_is_made_again_with_the_new_tun() {
    let dir = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(dir.path().to_path_buf(), None);
    let device_tun = tun("hole-tun");
    let given: RefCell<Vec<Option<String>>> = RefCell::new(Vec::new());

    let mut answer = None;
    let read = |tun: Option<&TunIdentity>| {
        given.borrow_mut().push(tun.map(|tun| tun.alias().to_string()));
        if given.borrow().len() == 1 {
            let installed = routing.install_with(
                &Arc::downgrade(&device_tun),
                ipv4_server(),
                &ipv4_gw(),
                |_, _| Ok(()),
                |_, _| Ok(()),
            );
            // Not dropped: the guards' drops issue REAL netsh/route commands.
            assert!(ManuallyDrop::new(installed).is_ok());
            return Err(GatewayError::NoServerRoute);
        }
        Ok(given.borrow().len())
    };
    let log = garter::tracing_test::captured_at(tracing::Level::DEBUG, || {
        answer = Some(routing.read_beside_the_tun(read));
    });

    assert!(matches!(answer, Some(Ok(2))), "the answer of the last read: {answer:?}");
    let overtaken: Vec<&str> = log.lines().filter(|line| line.contains("reading them again")).collect();
    assert_eq!(overtaken.len(), 1, "{log}");
    assert!(
        overtaken[0].contains(" DEBUG ") && overtaken[0].contains(&GatewayError::NoServerRoute.to_string()),
        "the discarded error: {log}"
    );
    assert_eq!(given.into_inner(), [None, Some("hole-tun".to_string())]);
}

/// Drops the guards once their record names no route, so that the drops run no command.
fn drop_with_nothing_recorded(routes: InstalledRoutes<SystemSplitRoutes, SystemServerBypass>) {
    lock_record(&routes.splits.record).state.installed.clear();
    drop(routes);
}

/// The address or prefix a route command acts on: its first argument that reads as one.
fn destination(argv: &[String]) -> String {
    argv.iter()
        .find(|a| a.parse::<IpAddr>().is_ok() || a.parse::<ipnet::IpNet>().is_ok())
        .unwrap_or_else(|| panic!("no destination in {argv:?}"))
        .clone()
}

/// Installs a session to `server` over `gateway` and stops it. The record names the bypass only if one was added, and
/// the stop deletes the routes the install added.
fn assert_the_stop_deletes_what_the_install_added(server: IpAddr, gateway: &ServerRoute) {
    let tmp = tempfile::tempdir().unwrap();
    let adds = RefCell::new(Vec::new());
    let result = SystemRouting::new(tmp.path().to_path_buf(), None).install_with(
        &Arc::downgrade(&tun("hole-tun")),
        server,
        gateway,
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            adds.borrow_mut().push(destination(argv));
            Ok(())
        },
        |_, _| unreachable!("a successful install must not roll back"),
    );
    // Disarmed: the guards' drops issue REAL netsh/route commands.
    let mut routes = match result {
        Ok(routes) => ManuallyDrop::new(routes),
        Err(failure) => {
            std::mem::forget(failure);
            panic!("install succeeds when every command does");
        }
    };
    let mut added = adds.into_inner();
    let server_routes = [server.to_string(), format!("{server}/32")];
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed.contains(&RouteId::ServerBypass)),
        Some(added.iter().any(|d| server_routes.contains(d))),
        "the record names the bypass only if one was added"
    );

    let deletes = RefCell::new(Vec::new());
    let delete = |cmd: &RouteCommand, _: BestEffortPhase| {
        deletes.borrow_mut().push(destination(&argv_of(&cmd.op)));
        Ok(())
    };
    routes.splits.teardown_with(delete);
    if let Some(bypass) = routes.bypass.as_mut() {
        bypass.teardown_with(delete);
    }
    let mut deleted = deletes.into_inner();
    added.sort();
    deleted.sort();
    assert_eq!(deleted, added);
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

#[skuld::test]
fn a_session_to_an_on_link_server_deletes_exactly_the_routes_it_added() {
    assert_the_stop_deletes_what_the_install_added(ipv4_server(), &on_link_gw());
}

/// Recovery over the record of a session that crashed deletes the server's route only if the session added one.
#[skuld::test]
fn recovery_deletes_the_bypass_only_if_one_was_added() {
    for (gateway, bypasses) in [(on_link_gw(), 1), (ServerRoute::Stands(on_link()), 0)] {
        let tmp = tempfile::tempdir().unwrap();
        // Disarmed: the guards are never dropped, as in a crash.
        let result = ManuallyDrop::new(SystemRouting::new(tmp.path().to_path_buf(), None).install_with(
            &Arc::downgrade(&tun("hole-tun")),
            ipv4_server(),
            &gateway,
            |_, _| Ok(()),
            |_, _| unreachable!("a successful install must not roll back"),
        ));
        result.as_ref().expect("install succeeds when every command does");

        let log = recover_capturing(tmp.path());

        let (of_the_server, splits): (Vec<_>, Vec<_>) = log.iter().partition(|(_, argv)| names_the_server(argv));
        assert_eq!(of_the_server.len(), bypasses, "{gateway:?}: {log:?}");
        assert_eq!(splits.len(), split_prefixes().len(), "{log:?}");
        assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
    }
}

/// An older release added an IPv6 server's route by interface and recorded the IPv4 gateway beside it. Recovery
/// deletes that route.
#[cfg(target_os = "macos")]
#[skuld::test]
fn recovery_deletes_the_ipv6_bypass_an_older_release_added_by_interface() {
    let tmp = tempfile::tempdir().unwrap();
    let record = r#"{"version": 5, "tun_name": "utun7", "server_ip": "2001:db8::1", "interface_name": "en0",
        "original_gateway": "192.168.1.1", "route_form": "via", "installed": ["server-bypass"], "stale": []}"#;
    std::fs::write(tmp.path().join(STATE_FILE_NAME), record).unwrap();

    let log = recover_capturing(tmp.path());

    let deletes: Vec<String> = log.iter().map(|(_, argv)| argv.join(" ")).collect();
    assert_eq!(deletes, ["route -n delete -inet6 -host 2001:db8::1"]);
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

#[skuld::test]
fn a_stop_whose_split_deletes_all_fail_still_deletes_the_bypass() {
    // An adapter gone before the stop: every Windows split delete exits 1.
    let tmp = tempfile::tempdir().unwrap();
    let mut routes = installed_guards(&SystemRouting::new(tmp.path().to_path_buf(), None));
    let bypass_deletes = Cell::new(0);

    routes.splits.teardown_with(|cmd, _| {
        let argv = &argv_of(&cmd.op);
        assert!(!names_the_server(argv), "the split guard deletes no bypass: {argv:?}");
        Err(CommandFailure::Exit(1))
    });
    routes
        .bypass
        .as_mut()
        .expect(SERVER_GETS_A_BYPASS)
        .teardown_with(|cmd, _| {
            let argv = &argv_of(&cmd.op);
            assert!(
                names_the_server(argv),
                "the bypass guard deletes only the bypass: {argv:?}"
            );
            bypass_deletes.set(bypass_deletes.get() + 1);
            Ok(())
        });

    assert_eq!(bypass_deletes.get(), 1, "the bypass delete is attempted once");
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(
            planned_routes(ipv4_server(), &ipv4_gw())
                .into_iter()
                .filter(|id| *id != RouteId::ServerBypass)
                .collect()
        ),
        "the splits whose deletes failed stay recorded, the bypass does not"
    );
}

#[skuld::test]
fn the_record_names_the_bypass_until_its_own_guard_deletes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let mut routes = installed_guards(&SystemRouting::new(tmp.path().to_path_buf(), None));

    routes.splits.teardown_with(|_, _| Ok(()));
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(vec![RouteId::ServerBypass]),
        "after the splits, the record still names the bypass"
    );
    routes
        .bypass
        .as_mut()
        .expect(SERVER_GETS_A_BYPASS)
        .teardown_with(|_, _| Ok(()));

    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

/// An install whose add of the split to `prefix` fails, after the bypass and the splits before it went in. `rollback`
/// answers the rollback's deletes; every argv it is handed is noted in `deleted`. The failure comes back disarmed: its
/// bypass guard's drop issues a REAL route command.
fn install_failing_at_split(
    dir: &Path,
    prefix: SplitPrefix,
    deleted: &RefCell<Vec<Vec<String>>>,
    rollback: impl Fn(&[String]) -> Result<(), CommandFailure> + Copy,
) -> ManuallyDrop<InstallFailure<SystemServerBypass>> {
    let result = SystemRouting::new(dir.to_path_buf(), None).install_with(
        &Arc::downgrade(&tun("hole-tun")),
        ipv4_server(),
        &ipv4_gw(),
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            if names_prefix(argv, prefix) {
                Err(CommandFailure::Exit(1))
            } else {
                Ok(())
            }
        },
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            deleted.borrow_mut().push(argv.to_vec());
            rollback(argv)
        },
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

    let ipv4 = splits_of(false);
    let mut failure = install_failing_at_split(tmp.path(), ipv4[1], &deleted, |_| Ok(()));

    let deleted = deleted.into_inner();
    assert!(
        !deleted.iter().any(|argv| names_the_server(argv)),
        "the rollback deleted the bypass while the proxy runs: {deleted:?}"
    );
    assert!(
        deleted.iter().any(|argv| names_prefix(argv, ipv4[0])),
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
    bypass.teardown_with(|cmd, _| {
        let argv = &argv_of(&cmd.op);
        assert!(names_the_server(argv), "the guard deletes only the bypass: {argv:?}");
        Ok(())
    });
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

#[skuld::test]
fn a_failed_install_with_only_its_bypass_in_hands_that_guard_back() {
    let tmp = tempfile::tempdir().unwrap();
    let deleted = RefCell::new(Vec::new());

    let mut failure = install_failing_at_split(tmp.path(), splits_of(false)[0], &deleted, |_| Ok(()));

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
    bypass.teardown_with(|cmd, _| {
        let argv = &argv_of(&cmd.op);
        assert!(names_the_server(argv), "the guard deletes only the bypass: {argv:?}");
        Ok(())
    });
    assert!(!tmp.path().join(STATE_FILE_NAME).exists(), "nothing is left recorded");
}

#[skuld::test]
fn a_failed_install_whose_split_delete_fails_still_releases_the_bypass_through_its_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let deleted = RefCell::new(Vec::new());

    let ipv4 = splits_of(false);
    let mut failure = install_failing_at_split(tmp.path(), ipv4[1], &deleted, |_| Err(CommandFailure::Exit(1)));

    let bypass = failure
        .bypass
        .as_mut()
        .expect("a failed install whose bypass went in hands its guard back, whatever became of the splits");
    let bypass_deletes = Cell::new(0);
    bypass.teardown_with(|cmd, _| {
        let argv = &argv_of(&cmd.op);
        assert!(names_the_server(argv), "the guard deletes only the bypass: {argv:?}");
        bypass_deletes.set(bypass_deletes.get() + 1);
        Ok(())
    });

    assert_eq!(bypass_deletes.get(), 1, "the bypass delete is attempted once");
    assert_eq!(
        load_record(tmp.path()).map(|r| r.installed),
        Some(vec![RouteId::Split(ipv4[0])]),
        "the split whose delete failed stays recorded, the bypass does not"
    );
}

// checkpoint_installed — install's own advance-on-success-only checkpoint =============================================
//
// A pre-command checkpoint write that fails (ENOSPC, a transient AV/
// MoveFileEx denial, ...) must not leave `persisted.installed` naming the
// id it failed to durably record — `install`'s `uncertain` set is derived
// by diffing `persisted.installed` against the runtime accumulator, so a
// write that never landed must not read as "durably recorded, fate
// unknown."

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
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // First checkpoint succeeds and lands on disk.
    checkpoint_installed(&mut persisted, &state::file(tmp.path()), None, &[V4_LOW]).unwrap();
    assert_eq!(persisted.installed, vec![V4_LOW]);

    // The next save is forced to fail deterministically.
    block_next_save(tmp.path());
    let result = checkpoint_installed(&mut persisted, &state::file(tmp.path()), None, &[V4_LOW, V4_HIGH]);
    assert!(
        result.is_err(),
        "save must fail while a directory occupies its destination"
    );

    assert_eq!(
        persisted.installed,
        vec![V4_LOW],
        "a failed write must not advance the in-memory value install()'s `uncertain` calc reads from"
    );
}

/// The end-to-end form of the test above: drives the real
/// `SystemRouting::rollback_and_record` (the same call `install` makes on a
/// `setup_routes` error) with the `uncertain` set `install` would have
/// derived, and observes the FILE it leaves behind — not just an in-memory
/// struct. `confirmed` is empty throughout, so `rollback_and_record` issues no
/// commands and never reaches the real subprocess runner it is handed: safe
/// to call for real here.
#[skuld::test]
fn install_rollback_clears_the_file_when_a_checkpoint_write_failure_leaves_nothing_confirmed_or_uncertain() {
    let tmp = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(tmp.path().to_path_buf(), None);

    let mut persisted = RouteState {
        tun_name: "utun7".into(),
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // Occupy the exact destination filename with a directory so the very
    // first pre-command checkpoint's write fails deterministically (as ENOSPC
    // would) — `NamedTempFile::persist` cannot rename a file onto an existing
    // directory.
    let state_file_path = tmp.path().join(STATE_FILE_NAME);
    std::fs::create_dir(&state_file_path).unwrap();
    let write_result = checkpoint_installed(&mut persisted, &state::file(tmp.path()), None, &[V4_LOW]);
    assert!(
        write_result.is_err(),
        "the write must fail while a directory occupies its destination"
    );
    std::fs::remove_dir(&state_file_path).unwrap();

    // The command this checkpoint would have gated never spawns, so
    // `setup_routes`'s own accumulator (mirrored here by `confirmed`, since
    // it's what `install` would pass to `rollback_and_record`) stays empty.
    let confirmed: Vec<RouteId> = Vec::new();
    let uncertain: Vec<RouteId> = persisted
        .installed
        .iter()
        .copied()
        .filter(|id| !confirmed.contains(id))
        .collect();
    assert!(
        uncertain.is_empty(),
        "an id whose checkpoint write never durably landed must not be classified uncertain: {uncertain:?}"
    );

    routing.rollback_and_record(&confirmed, persisted, uncertain, exec_teardown);

    assert!(
        matches!(state::read(&state::file(tmp.path())), state::Found::Nothing),
        "nothing was confirmed installed and nothing is uncertain, so rollback must clear the \
         state file, not leave a phantom `installed: [0.0.0.0/1]` record for the next start's \
         recovery to act on"
    );
}

// Windows bypass-delete gateway scoping ===============================================================================
//
// A record without LUIDs is deleted by `route.exe` and `netsh`.
//
// `route.exe`'s own help confirms DELETE's gateway operand is optional but
// accepted; when supplied it scopes which entry is deleted — unlike macOS,
// where the gateway is never read. An unscoped delete can take
// out a co-resident VPN's route to
// the same destination.

#[cfg(target_os = "windows")]
mod windows_bypass_teardown_scoping {
    use super::*;

    #[skuld::test]
    fn bypass_delete_is_scoped_by_the_install_time_gateway() {
        let (_, bypass) = guard_deletes(RouteState {
            luids: None,
            ..session_state(planned_routes(ipv4_server(), &ipv4_gw()))
        });
        let args = bypass
            .iter()
            .map(argv_of)
            .find(|args| args.iter().any(|a| a == "1.2.3.4"))
            .expect("bypass delete must be present");
        assert!(
            args.iter().any(|a| a == "192.168.1.1"),
            "the delete must be scoped by the install-time gateway so it cannot take out \
             a co-resident VPN's route to the same destination, got {args:?}"
        );
    }

    /// Asserts on the FULL argv, not a substring: the legacy unscoped delete
    /// (`bypass_delete_falls_back_to_unscoped_when_gateway_is_unknown`) ALSO
    /// names the server address, so a weaker "a delete command mentions
    /// 1.2.3.4" assertion would pass on the wrong command entirely.
    #[skuld::test]
    fn an_on_link_teardown_never_emits_the_unscoped_delete() {
        let (_, bypass) = guard_deletes(RouteState {
            original_gateway: None,
            route_form: state::RouteForm::OnLink,
            luids: None,
            ..session_state(planned_routes(ipv4_server(), &ipv4_gw()))
        });
        let [op] = bypass.as_slice() else {
            panic!("exactly one bypass delete must be issued, got {bypass:?}");
        };
        assert_eq!(
            argv_of(op),
            vec![
                "netsh".to_string(),
                "interface".to_string(),
                "ip".to_string(),
                "delete".to_string(),
                "route".to_string(),
                "1.2.3.4/32".to_string(),
                "en0".to_string(),
            ],
            "an on-link record must delete the interface-scoped form, never the unscoped \
             `route delete 1.2.3.4 mask 255.255.255.255` a legacy no-gateway record would emit"
        );
    }

    /// A record migrated from schema 1 or 2 never persisted a gateway. The code
    /// that installs and tears down a live session always has one, so `None`
    /// reaches teardown only when recovery replays such a leftover record; the
    /// delete must still be attempted, unscoped.
    #[skuld::test]
    fn bypass_delete_falls_back_to_unscoped_when_gateway_is_unknown() {
        let (_, bypass) = guard_deletes(RouteState {
            original_gateway: None,
            luids: None,
            ..session_state(planned_routes(ipv4_server(), &ipv4_gw()))
        });
        let args = bypass
            .iter()
            .map(argv_of)
            .find(|args| args.iter().any(|a| a == "1.2.3.4"))
            .expect("bypass delete must still be attempted without a known gateway");
        assert!(
            !args.iter().any(|a| a == "192.168.1.1"),
            "no gateway known => no gateway operand, got {args:?}"
        );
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
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
            stale: Vec::new(),
        },
        None,
    )
    .unwrap();

    // The new session's own template, as `install` builds it before sweeping.
    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // The sweep's delete fails the same way it did before — never confirmed
    // gone — the exact scenario the sweep exists for.
    sweep_leftover_before_install(&state::file(tmp.path()), None, &mut persisted, |_, _| {
        Err(CommandFailure::Exit(1))
    })
    .unwrap();

    let expected_stale = vec![state::StaleRecord {
        tun_name: "hole-tun".into(),
        server_ip: "9.9.9.9".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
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
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
            stale: Vec::new(),
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    sweep_leftover_before_install(&state::file(tmp.path()), None, &mut persisted, |_, _| Ok(())).unwrap();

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
            server_ip: "5.5.5.5".parse().unwrap(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en0".into(),
                original_gateway: Some(ipv4_gateway()),
                route_form: state::RouteForm::Via,
                luids: None,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    let attempted: RefCell<Vec<String>> = RefCell::new(Vec::new());
    sweep_leftover_before_install(&state::file(tmp.path()), None, &mut persisted, |cmd, _| {
        let argv = &argv_of(&cmd.op);
        if argv.iter().any(|a| a == "9.9.9.9") {
            attempted.borrow_mut().push("9.9.9.9".into());
        }
        if argv.iter().any(|a| a == "5.5.5.5") {
            attempted.borrow_mut().push("5.5.5.5".into());
        }
        Err(CommandFailure::Exit(1)) // nothing confirms gone — both groups must still be attempted
    })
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
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![V4_LOW],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en0".into(),
                original_gateway: Some(ipv4_gateway()),
                route_form: state::RouteForm::Via,
                luids: None,
                installed: vec![V4_LOW],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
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
            server_ip: "9.9.9.9".parse().unwrap(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en0".into(),
                original_gateway: Some(ipv4_gateway()),
                route_form: state::RouteForm::Via,
                luids: None,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: "1.1.1.1".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    // Never confirms gone — both records must fold into ONE retried entry.
    sweep_leftover_before_install(&state::file(tmp.path()), None, &mut persisted, |_, _| {
        Err(CommandFailure::Exit(1))
    })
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
fn install_sweep_drops_a_stale_group_without_a_teardown() {
    let tmp = tempfile::tempdir().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    save_record(
        tmp.path(),
        &RouteState {
            tun_name: "hole-tun".into(),
            server_ip: "1.1.1.1".parse().unwrap(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: Vec::new(),
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                server_ip: loopback,
                interface_name: "en0".into(),
                original_gateway: Some(ipv4_gateway()),
                route_form: state::RouteForm::Via,
                luids: None,
                installed: vec![RouteId::ServerBypass],
            }],
        },
        None,
    )
    .unwrap();

    let mut persisted = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: "2.2.2.2".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: Vec::new(),
    };

    let log: RefCell<Captured> = RefCell::new(Vec::new());
    sweep_leftover_before_install(&state::file(tmp.path()), None, &mut persisted, capturing_runner(&log)).unwrap();

    assert!(
        persisted.stale.is_empty(),
        "a stale group without a teardown must not pin the sweep's carried-forward list open: {:?}",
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
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![V4_LOW],
            stale: vec![state::StaleRecord {
                tun_name: "hole-tun".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                original_gateway: Some("9.9.9.1".parse().unwrap()),
                route_form: state::RouteForm::Via,
                luids: None,
                installed: vec![V4_LOW],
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
/// `split_teardown_command`), so two groups with DIFFERENT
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
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![V4_LOW],
            stale: vec![state::StaleRecord {
                tun_name: "utun9".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                original_gateway: Some("9.9.9.1".parse().unwrap()),
                route_form: state::RouteForm::Via,
                luids: None,
                installed: vec![V4_LOW],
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
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
            stale: vec![state::StaleRecord {
                tun_name: "utun9".into(),
                server_ip: ipv4_server(),
                interface_name: "en0".into(),
                original_gateway: Some(ipv4_gateway()),
                route_form: state::RouteForm::Via,
                luids: None,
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
        .filter(|cmd| cmd.iter().any(|a| a == &ipv4_server().to_string()))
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
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: vec![V4_LOW, V4_HIGH, RouteId::ServerBypass],
        stale: Vec::new(),
    };

    let confirmed = [V4_LOW, V4_HIGH];
    let extra_unconfirmed = vec![RouteId::ServerBypass];

    // Model the file `setup_routes`'s own last checkpoint would have left on
    // disk before this rollback runs.
    save_record(tmp.path(), &persisted, None).unwrap();

    let checked_mid_loop = std::cell::Cell::new(false);
    let runner = |cmd: &RouteCommand, _: BestEffortPhase| -> Result<(), CommandFailure> {
        let argv = &argv_of(&cmd.op);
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
    };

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
        server_ip: ipv4_server(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: vec![RouteId::ServerBypass],
        stale: Vec::new(),
    };
    save_record(tmp.path(), &leftover, None).unwrap();

    let calls = std::cell::RefCell::new(Vec::new());
    clear_stale_server_bypass(&state::file(tmp.path()), None, ipv4_server(), |cmd, _| {
        let argv = &argv_of(&cmd.op);
        calls.borrow_mut().push(argv.to_vec());
        Ok(())
    });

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

/// The sweep of the next install tries the delete again, so a route read while the leftover stays recorded may be the
/// leftover itself, about to go. Only then is a standing route not relied on.
#[skuld::test]
fn a_leftover_bypass_that_is_not_confirmed_gone_is_not_relied_on() {
    let elsewhere: IpAddr = "9.9.9.9".parse().unwrap();
    // (the leftover's server, whether it is carried forward, its delete, whether the server needs a bypass)
    let cases = [
        (ipv4_server(), false, true, false),
        (ipv4_server(), false, false, true),
        (ipv4_server(), true, true, false),
        (ipv4_server(), true, false, true),
        (elsewhere, false, false, false),
        (elsewhere, true, false, false),
    ];
    for (server_ip, carried_forward, deletes, needs_bypass) in cases {
        let what = format!("{server_ip}, carried forward: {carried_forward}, deleted: {deletes}");
        let tmp = tempfile::tempdir().unwrap();
        let mut record = RouteState {
            server_ip,
            ..session_state(vec![RouteId::ServerBypass])
        };
        if carried_forward {
            record.stale.push(state::StaleRecord {
                tun_name: record.tun_name.clone(),
                server_ip,
                interface_name: record.interface_name.clone(),
                original_gateway: record.original_gateway,
                route_form: record.route_form,
                luids: None,
                installed: std::mem::take(&mut record.installed),
            });
        }
        save_record(tmp.path(), &record, None).unwrap();
        let read = ServerRoute::Stands(on_link());

        let leftover = clear_stale_server_bypass(&state::file(tmp.path()), None, ipv4_server(), |_, _| {
            if deletes {
                Ok(())
            } else {
                Err(CommandFailure::Exit(1))
            }
        });

        let expected = if needs_bypass { on_link_gw() } else { read.clone() };
        assert_eq!(unless_leftover(read, leftover), expected, "{what}");
    }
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
        server_ip: "9.9.9.9".parse().unwrap(),
        interface_name: "en0".into(),
        original_gateway: Some(ipv4_gateway()),
        route_form: state::RouteForm::Via,
        luids: None,
        installed: vec![RouteId::ServerBypass],
        stale: Vec::new(),
    };
    save_record(tmp.path(), &leftover, None).unwrap();

    let calls = std::cell::RefCell::new(Vec::new());
    // Query for a DIFFERENT destination than the leftover's own server_ip.
    clear_stale_server_bypass(&state::file(tmp.path()), None, ipv4_server(), |cmd, _| {
        let argv = &argv_of(&cmd.op);
        calls.borrow_mut().push(argv.to_vec());
        Ok(())
    });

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
        server_ip: "5.5.5.5".parse().unwrap(),
        interface_name: "en1".into(),
        original_gateway: None,
        route_form: state::RouteForm::Via,
        luids: None,
        installed: Vec::new(),
        stale: vec![state::StaleRecord {
            tun_name: "hole-tun".into(),
            server_ip: ipv4_server(),
            interface_name: "en0".into(),
            original_gateway: Some(ipv4_gateway()),
            route_form: state::RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
        }],
    };
    save_record(tmp.path(), &leftover, None).unwrap();

    clear_stale_server_bypass(&state::file(tmp.path()), None, ipv4_server(), |_, _| Ok(()));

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
    let fatal = run_built(unresolvable(), "route add".into(), FatalPhase::Setup);
    assert!(matches!(fatal, Err(CommandFailure::Spawn(_))), "{fatal:?}");
    let best_effort = run_built(unresolvable(), "route delete".into(), BestEffortPhase::Teardown);
    assert!(matches!(best_effort, Err(CommandFailure::Spawn(_))), "{best_effort:?}");
}

// Gateway failures keep their cause ===================================================================================

/// `SystemRouting`'s lookups go through `routing_gateway`: the typed error stays in the chain, so the diagnostic
/// cause `Display` omits is still reachable through `source()`.
#[skuld::test]
fn a_gateway_lookup_failure_keeps_its_cause_in_the_source_chain() {
    let lookup: Result<GatewayInfo, _> = Err(GatewayError::RouteQueryFailed {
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
