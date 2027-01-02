//! A socket bound to the upstream interface reaches an internet address while the full tunnel's split routes are
//! installed.
//!
//! macOS looks up a route for a socket bound with `IP_BOUND_IF` in that interface's scope. With no default route
//! scoped to the interface, XNU's scoped lookup (`rt_lookup_common`, `bsd/net/route.c`) falls back to
//! `node_lookup_default`: a longest-prefix match on the unspecified address, kept only if it leaves through the
//! socket's interface. A split route that contains `0.0.0.0` (`::`) wins that match on the TUN, so the lookup finds
//! nothing and the socket gets `ENETUNREACH`. Every macOS test here holds [`hide_scoped_defaults`] on the upstream
//! interface, so its lookups reach that fallback; with a scoped default they never would.
//!
//! The TUN has the production shape (`hole_bridge::dispatcher`) and the routes go in through the real
//! `SystemRouting::install`. Nothing reads the TUN: no test here sends through it.
//!
//! Runs on the elevated `tun` lane. `serial = TUN` and `.config/nextest.toml`'s `global_net_state` group serialize it
//! across binaries. COUPLED NAMES: every test name holds `routing_global_net_state_`, which that group's filter and
//! the override printing their output on success both match.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
#[cfg(target_os = "windows")]
use std::sync::Arc;

use hole_test_observability::egress::{read_with_network_up, rerun_uncovered};

#[cfg(target_os = "windows")]
use crate::device::identity::{alias_luid, luid_guid, HOLE_ADAPTER_GUID};
use crate::gateway::{get_default_gateway_info, upstream, upstream_route, GatewayInfo, NextHop, ServerRoute};
use crate::helpers::{create_bypass_tcp, create_bypass_udp};
#[cfg(target_os = "windows")]
use crate::routing::failclosed::lockdown_state::Intent;
#[cfg(target_os = "windows")]
use crate::routing::route_table::{split_key, CreateOutcome, DeleteOutcome};
#[cfg(target_os = "windows")]
use crate::routing::split::SplitPrefix;
use crate::routing::state::{self, RouteState, STATE_FILE_NAME};
#[cfg(target_os = "windows")]
use crate::routing::state::{RouteForm, RouteLuids};
#[cfg(target_os = "windows")]
use crate::routing::{
    build_setup_commands, recover_routes_with, route_table, split_prefixes, CoverPresence, FatalPhase, RouteKey,
    RoutingError, TunIdentity,
};
use crate::routing::{exec_setup, exec_teardown, InstalledRoutes, RouteId, RouteOp, RoutedFamilies, RoutesInstalled};
use crate::routing::{platform_bypass_teardown_command, split_teardown_commands, BestEffortPhase, RouteCommand};
use crate::routing::{Routing, SystemRouting, SystemServerBypass, SystemSplitRoutes, SystemTunIpv6};
#[cfg(target_os = "windows")]
use crate::test_utils::adapter_cleanup::{open_adapter, remove_adapter, wait_until_removed};
use crate::test_utils::{
    held_covers, hide_scoped_defaults, http_exchange, lookup_route, open_test_tun, quic_exchange, OwnedRoute,
    RouteLookup, TestTun, HTTP_TARGET, NETWORK_CONTROL, QUIC_TARGET,
};
use crate::{GLOBAL_NET_STATE, TUN};

/// TEST-NET-1: an install's server whose bypass route nothing uses.
const SERVER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

// The install =========================================================================================================

/// What `install` added. Dropping it deletes the splits, then the server bypass.
type Routes = InstalledRoutes<SystemSplitRoutes, SystemServerBypass>;

/// `SystemRouting::install` on `tun` for `server`, which must route both families: a missing IPv6 split would leave the
/// IPv6 lookup nothing to fail on.
fn install(
    routing: &SystemRouting,
    tun: &TestTun,
    server: IpAddr,
    server_route: &ServerRoute,
) -> Result<Routes, String> {
    let routes = routing
        .install(&tun.device.identity_while_open(), server, server_route)
        .map_err(|failure| format!("install failed: {:?}", failure.error))?;
    let families = routes.splits.routed_families();
    if families != (RoutedFamilies { v4: true, v6: true }) {
        return Err(format!(
            "HARNESS: the install routed {families:?}, not both families; the TUN's IPv6 verdict is {:?}",
            tun.device.ipv6_assigned()
        ));
    }
    Ok(routes)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime")
}

/// The default gateway, read with the control answering around the read.
fn read_gateway(held: &dyn Fn() -> Option<String>) -> GatewayInfo {
    read_with_network_up(
        "bound egress: the default gateway",
        NETWORK_CONTROL,
        held,
        get_default_gateway_info,
    )
}

// The exchanges =======================================================================================================

/// The HTTP and the QUIC exchange, each from a socket bound to interface `index` as the bridge's bypass binds one. Both
/// run; each failure keeps its `io::Error`.
async fn bound_exchanges(index: u32) -> Result<(), String> {
    let http = async { http_exchange(create_bypass_tcp(HTTP_TARGET, index).await?).await }.await;
    let quic = async { quic_exchange(&create_bypass_udp(index, false).await?, QUIC_TARGET).await }.await;
    let failures: Vec<String> = [("HTTP", HTTP_TARGET, http), ("QUIC", QUIC_TARGET, quic)]
        .into_iter()
        .filter_map(|(what, target, outcome)| {
            outcome.err().map(|e| {
                format!("the {what} exchange with {target} from a socket bound to interface {index} failed: {e}")
            })
        })
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

// Both platforms ======================================================================================================

/// On macOS, proves the bound-socket lookup survives the splits; on Windows, where `IP_UNICAST_IF` picks among routes
/// that each name an interface, that nothing there has the same shape.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_bound_socket_reaches_off_box_while_the_splits_are_installed() {
    runtime().block_on(async {
        let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
        let held = || held_covers(state_dir.path());
        let gateway = read_gateway(&held);
        let hidden = hide_scoped_defaults(&gateway.interface_name);
        let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
        rerun_uncovered("bound egress under the splits", NETWORK_CONTROL, &held, async || {
            bound_exchanges(gateway.interface_index)
                .await
                .map_err(|why| format!("HARNESS/CONTROL: before anything was installed, {why}"))?;
            let tun = open_test_tun();
            let routes = install(&routing, &tun, SERVER_IP, &ServerRoute::NeedsBypass(gateway.clone()))?;
            let under_splits = bound_exchanges(gateway.interface_index).await;
            let still_hidden = hidden.assert_still_hidden(HTTP_TARGET.ip());
            drop(routes);
            drop(tun);
            still_hidden?;
            under_splits.map_err(|why| {
                format!(
                    "while the split routes were installed, {why} (upstream interface {})",
                    gateway.interface_name
                )
            })
        })
        .await
        .unwrap_or_else(|why| panic!("{why}"));
    });
}

/// With the machine's default gateway as the server, the install succeeds. While it holds and after its teardown, the
/// server is reached outside the TUN, and the internet still through that gateway.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_the_default_gateway_can_be_the_server() {
    runtime().block_on(async {
        let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
        let held = || held_covers(state_dir.path());
        let gateway = read_gateway(&held);
        let hidden = hide_scoped_defaults(&gateway.interface_name);
        let server = gateway
            .gateway_ip()
            .expect("HARNESS: the default route names a gateway");
        let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
        let reaches = async |when: &str| {
            match lookup_route(server, None) {
                RouteLookup::Interface(found) if found == gateway.interface_name => {}
                other => {
                    return Err(format!(
                        "{when}, the route to the server is {other:?}, not interface {}",
                        gateway.interface_name
                    ))
                }
            }
            bound_exchanges(gateway.interface_index)
                .await
                .map_err(|why| format!("{when}, {why}"))
        };
        rerun_uncovered("the gateway as the server", NETWORK_CONTROL, &held, async || {
            reaches("HARNESS/CONTROL: before anything was installed").await?;
            let server_route = routing
                .default_gateway(server)
                .map_err(|e| format!("the route to the server could not be read: {e}"))?;
            if !matches!(server_route, ServerRoute::Stands(_)) {
                return Err(format!(
                    "the gateway is on the machine's own network, but its route is {server_route:?}"
                ));
            }
            let tun = open_test_tun();
            let routes = install(&routing, &tun, server, &server_route)?;
            let while_installed = reaches("while the routes were installed").await;
            let still_hidden = hidden.assert_still_hidden(HTTP_TARGET.ip());
            drop(routes);
            drop(tun);
            still_hidden?;
            while_installed?;
            reaches("after the teardown").await
        })
        .await
        .unwrap_or_else(|why| panic!("{why}"));
    });
}

/// The machine's own default routes read the same between any two route commands of an install and with the splits in
/// as without them, and `enters_tun` follows the server's own route: with it the server stays outside the TUN, without
/// it the splits take the server in.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_upstream_is_the_same_with_the_splits_in() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let gateway = read_gateway(&|| held_covers(state_dir.path()));
    let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
    let upstream = |when: &str| {
        routing
            .upstream()
            .unwrap_or_else(|e| panic!("{when}: the default routes: {e:?}"))
    };
    // An IPv4-mapped address takes the IPv4 route.
    let mapped_server: IpAddr = "::ffff:192.0.2.1".parse().expect("literal");
    let server_enters_tun = |when: &str| {
        let [enters, mapped_enters] = [SERVER_IP, mapped_server].map(|server| {
            routing
                .enters_tun(server)
                .unwrap_or_else(|e| panic!("{when}: the route to {server}: {e:?}"))
        });
        assert_eq!(mapped_enters, enters, "{when}: the server's IPv4-mapped address");
        enters
    };

    let before = upstream("before the install");
    let ipv4 = before
        .ipv4
        .as_ref()
        .expect("the gateway read found an IPv4 default route");
    assert_eq!(
        (ipv4.interface_index, Some(ipv4.next_hop)),
        (gateway.interface_index, gateway.gateway_ip())
    );
    assert!(!server_enters_tun("before the install"));

    let tun = open_test_tun();
    let by_the_gateway = ServerRoute::NeedsBypass(gateway);
    // Collected, not unwrapped or asserted in the runners: a panic there would leave the routes in with no guard to delete them.
    let strayed = RefCell::new(Vec::new());
    let read_after = |op: &RouteOp| {
        let read = routing.upstream();
        if !matches!(&read, Ok(read) if *read == before) {
            strayed.borrow_mut().push((op.to_string(), read));
        }
    };
    let mut routes = routing
        .install_with(
            &tun.device.identity_while_open(),
            SERVER_IP,
            &by_the_gateway,
            &SystemTunIpv6,
            |cmd, phase| {
                let outcome = exec_setup(cmd, phase);
                read_after(&cmd.op);
                outcome
            },
            |cmd, phase| {
                let outcome = exec_teardown(cmd, phase);
                read_after(&cmd.op);
                outcome
            },
        )
        .unwrap_or_else(|failure| panic!("install failed: {:?}", failure.error));
    let strayed = strayed.take();
    assert!(
        strayed.is_empty(),
        "the default routes read {strayed:?} while the routes went in, not {before:?}"
    );
    assert_eq!(upstream("under the splits"), before);
    #[cfg(target_os = "macos")]
    crate::gateway::assert_the_choice_is_the_kernels(Some(tun.device.identity()));
    assert!(
        !server_enters_tun("under the splits"),
        "the server's own route keeps it outside the TUN"
    );

    drop(routes.bypass.take().expect("the server's own route was installed"));
    assert!(
        server_enters_tun("without the server's own route"),
        "with no route of its own the server falls into the splits"
    );

    drop(routes);
    assert!(!server_enters_tun("after the teardown"));
    assert_eq!(upstream("after the teardown"), before);
}

/// Another program's route that holds the unspecified address is the machine's default while it is there; on Hole's
/// own TUN it is not. The test's TUN stands in for either. `0.0.0.0/8` and `::/16` hold no address anyone connects to.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_another_vpns_route_is_the_machines_default() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let tun = open_test_tun();
    let vpn = tun.device.identity();
    let read = |left_out| upstream(left_out).expect("the default routes");

    let before = read(None);
    assert!(before.ipv4.is_some(), "HARNESS: this test needs an IPv4 default route");
    {
        let _ipv4 = OwnedRoute::add("0.0.0.0/8", vpn.alias(), None);
        let _ipv6 = OwnedRoute::add("::/16", vpn.alias(), None);
        let beside_the_vpn = read(None);
        for (family, hop) in [("IPv4", beside_the_vpn.ipv4), ("IPv6", beside_the_vpn.ipv6)] {
            let hop = hop.unwrap_or_else(|| panic!("{family}: the VPN's route"));
            assert_eq!(hop.interface_alias, vpn.alias(), "{family}");
            assert!(hop.next_hop.is_unspecified(), "{family}: {hop:?}");
        }
        assert_eq!(read(Some(vpn)), before, "on Hole's own TUN");
    }
    assert_eq!(read(None), before, "once it is gone");
}

/// A server of each family, by a gateway and direct: the forms a bypass has.
fn bypass_forms(gateway: &GatewayInfo) -> [(IpAddr, ServerRoute); 4] {
    let by = |next_hop| {
        ServerRoute::NeedsBypass(GatewayInfo {
            next_hop,
            ..gateway.clone()
        })
    };
    [
        (SERVER_IP, by(gateway.next_hop)),
        (SERVER_IP, by(NextHop::OnLink)),
        (IPV6_SERVER, by(NextHop::Via(IPV6_GATEWAY))),
        (IPV6_SERVER, by(NextHop::OnLink)),
    ]
}

/// What the record in `state_dir` says was installed.
fn recorded(state_dir: &Path) -> RouteState {
    state::load(state_dir)
        .into_actionable()
        .expect("the record is readable")
        .expect("an install leaves a record")
}

// A route that somebody else added ====================================================================================

/// An install whose bypass is in the table already fails, and leaves that route to the one who added it: here another
/// Hole, with a record of its own.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_bypass_that_is_there_already_fails_the_install() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let theirs = tempfile::tempdir().expect("HARNESS: tempdir for the first record");
    let ours = tempfile::tempdir().expect("HARNESS: tempdir for the second record");
    let gateway = read_gateway(&|| held_covers(theirs.path()));
    let first = SystemRouting::new(theirs.path().to_path_buf(), None, None);
    let second = SystemRouting::new(ours.path().to_path_buf(), None, None);
    for (server, server_route) in bypass_forms(&gateway) {
        // macOS can take a second one of this form: "What is not covered" in route-ownership.md.
        if cfg!(target_os = "macos") && server.is_ipv6() && server_route.route().next_hop == NextHop::OnLink {
            continue;
        }
        let case = format!("server {server}, {server_route:?}");
        let tun = open_test_tun();
        let routes = install(&first, &tun, server, &server_route).unwrap_or_else(|why| panic!("{case}: {why}"));
        let server_enters = || {
            first
                .enters_tun(server)
                .unwrap_or_else(|e| panic!("{case}: the server's route: {e:?}"))
        };
        assert!(!server_enters(), "{case}: under the splits");

        let Err(failure) = second.install(&tun.device.identity_while_open(), server, &server_route) else {
            panic!("{case}: a second bypass counts as installed");
        };
        println!("{case}: {failure:?}");
        assert!(
            failure.bypass.is_none(),
            "{case}: the failed bypass counts as installed"
        );
        drop(failure);
        assert!(
            !server_enters(),
            "{case}: the failed install deleted a route it did not add"
        );
        assert!(
            !ours.path().join(STATE_FILE_NAME).exists(),
            "{case}: a route it did not add is recorded"
        );
        drop(routes);
    }
}

/// A split like Hole's own that is on Hole's adapter before the install does not fail the start and is deleted at the
/// stop.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_split_that_is_on_the_tun_already_is_taken_over() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let gateway = read_gateway(&|| held_covers(state_dir.path()));
    let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
    let tun = open_test_tun();
    let planned = build_setup_commands(
        tun.device.identity(),
        SERVER_IP,
        &ServerRoute::NeedsBypass(gateway.clone()),
        split_prefixes(),
    );
    let split = planned.last().expect("an install adds splits");
    exec_setup(split, FatalPhase::Setup).expect("HARNESS: the split goes in on a new adapter");

    let routes = install(&routing, &tun, SERVER_IP, &ServerRoute::NeedsBypass(gateway))
        .unwrap_or_else(|why| panic!("beside {}: {why}", split.op));
    assert!(recorded(state_dir.path()).installed.contains(&split.id));
    drop(routes);
    assert!(
        !state_dir.path().join(STATE_FILE_NAME).exists(),
        "every delete was confirmed"
    );
    stores::assert_in_neither(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
}

// Routes and adapters that went away ==================================================================================

/// Closes `tun`. The OS can remove the adapter, and its routes with it, after the call that closed it has returned.
#[cfg(target_os = "windows")]
fn close_until_its_routes_are_gone(tun: TestTun) {
    let luid = tun.device.identity().luid();
    drop(tun);
    wait_until_removed(luid);
    stores::assert_in_neither(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
}

/// Closes `tun`, and waits until the kernel no longer routes [`HTTP_TARGET`] into it.
#[cfg(target_os = "macos")]
fn close_until_its_routes_are_gone(tun: TestTun) {
    let closed = tun.device.identity().alias().to_owned();
    drop(tun);
    loop {
        match lookup_route(HTTP_TARGET.ip(), None) {
            RouteLookup::Interface(interface) if interface == closed => {}
            RouteLookup::Interface(_) | RouteLookup::NotInTable(_) => return,
            RouteLookup::Unreadable(why) => panic!("HARNESS: {why}"),
        }
        println!("{} still leads into {closed}", HTTP_TARGET.ip());
        // Paced re-check with no cap.
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Every route Hole added is gone when it stops: deleted by somebody else, or closed with its device. The stop's own
/// deletes then find nothing, and the record goes.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_stop_after_its_routes_went_leaves_no_record() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let gateway = read_gateway(&|| held_covers(state_dir.path()));
    let record = state_dir.path().join(STATE_FILE_NAME);
    let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
    let delete_behind_holes_back = |delete: &RouteCommand| {
        exec_teardown(delete, BestEffortPhase::Teardown)
            .unwrap_or_else(|e| panic!("HARNESS: {} behind Hole's back: {e}", delete.op));
    };
    for (server, server_route) in bypass_forms(&gateway) {
        for device_closes in [false, true] {
            let case = format!("server {server}, {server_route:?}, the device closes: {device_closes}");
            let tun = open_test_tun();
            let routes = install(&routing, &tun, server, &server_route).unwrap_or_else(|why| panic!("{case}: {why}"));
            let enters = |dest| {
                routing
                    .enters_tun(dest)
                    .unwrap_or_else(|e| panic!("{case}: the route to {dest}: {e:?}"))
            };
            assert!(enters(HTTP_TARGET.ip()) && !enters(server), "{case}: under the splits");
            let installed = recorded(state_dir.path());

            let bypass = platform_bypass_teardown_command(
                installed.server_ip,
                installed.original_gateway,
                installed.route_form,
                installed.luids,
            )
            .expect("the server gets a bypass");
            delete_behind_holes_back(&bypass);
            assert!(enters(server), "{case}: HARNESS: the bypass is still there");

            if device_closes {
                close_until_its_routes_are_gone(tun);
            } else {
                split_teardown_commands(installed.luids, &installed.installed)
                    .iter()
                    .for_each(delete_behind_holes_back);
                assert!(!enters(HTTP_TARGET.ip()), "{case}: HARNESS: a split is still there");
            }

            assert!(record.exists(), "{case}: nobody told Hole");
            drop(routes);
            assert!(!record.exists(), "{case}: a route that is gone is still recorded");
        }
    }
}

/// A session that crashed left its bypass in the table and in the record. The next start deletes it, and the lookup of the
/// route to the server then answers as if that session had never been.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_start_deletes_the_route_a_crashed_session_left() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let gateway = read_gateway(&|| held_covers(state_dir.path()));
    let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
    let server_route = || routing.default_gateway(SERVER_IP).expect("the route to the server");
    let before = server_route();
    let tun = open_test_tun();
    // Held until the end: if a check fails, its drop still deletes the routes.
    let _crashed =
        install(&routing, &tun, SERVER_IP, &ServerRoute::NeedsBypass(gateway)).unwrap_or_else(|why| panic!("{why}"));
    close_until_its_routes_are_gone(tun);
    assert!(
        recorded(state_dir.path()).installed.contains(&RouteId::ServerBypass),
        "HARNESS: the bypass is not recorded"
    );
    assert_ne!(server_route(), before, "HARNESS: the bypass is not in the table");

    routing.delete_leftover_routes().expect("every delete is confirmed");

    assert_eq!(server_route(), before);
    assert!(
        !state_dir.path().join(STATE_FILE_NAME).exists(),
        "a route that is gone is still recorded"
    );
}

/// Recovers a record that names, as the TUN's, the LUID of an adapter that Hole did not make, and answers whether the
/// route `on_it` makes for that LUID outlived it. The prefix of the recorded split is `128.0.0.0/1`.
#[cfg(target_os = "windows")]
fn outlives_recovery(on_it: impl FnOnce(u64, SplitPrefix) -> RouteKey) -> bool {
    const NAME: &str = "routing-test-another";
    struct RemoveAnother;
    impl Drop for RemoveAnother {
        fn drop(&mut self) {
            remove_adapter(NAME);
        }
    }

    let runtime = runtime();
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let _cleanup = RemoveAnother;
    let _another = open_adapter(NAME, "10.255.234.1", "255.255.255.0");
    let luid = alias_luid(NAME)
        .expect("HARNESS: the adapter's LUID")
        .expect("HARNESS: the adapter is there");
    assert_ne!(
        luid_guid(luid).expect("HARNESS: the adapter's GUID"),
        Some(HOLE_ADAPTER_GUID.into()),
        "HARNESS: the adapter is Hole's own"
    );
    let prefix = SplitPrefix::v4(Ipv4Addr::new(128, 0, 0, 0), 1);
    let route = on_it(luid, prefix);
    assert_eq!(route_table::create(&route), CreateOutcome::Created, "HARNESS: {route}");
    let record = RouteState {
        tun_name: "hole-tun".into(),
        server_ip: SERVER_IP,
        interface_name: NAME.into(),
        original_gateway: None,
        route_form: RouteForm::OnLink,
        luids: Some(RouteLuids {
            tun: luid,
            uplink: luid,
        }),
        installed: vec![RouteId::Split(prefix)],
    };
    state::write(&state::file(state_dir.path()), &record, None).expect("HARNESS: the record");

    recover_routes_with(
        state_dir.path(),
        None,
        None,
        exec_teardown,
        |_, _| {},
        || Intent::Off,
        || CoverPresence::Absent,
        |_, _| {},
    );

    assert!(
        !state_dir.path().join(STATE_FILE_NAME).exists(),
        "Hole's own route is gone, so no record is left"
    );
    match route_table::delete(&route) {
        DeleteOutcome::Deleted => true,
        DeleteOutcome::NotFound => false,
        DeleteOutcome::NoStack => panic!("HARNESS: {route}: no IP stack of its family"),
        DeleteOutcome::Failed(status) => panic!("HARNESS: {route}: {status:?}"),
    }
}

/// Hole's adapter went, and another program's adapter got its LUID. That program's split is on-link, as WireGuard's is.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_recovery_leaves_the_route_of_an_adapter_that_got_the_tuns_luid() {
    let outlived = outlives_recovery(|luid, prefix| RouteKey {
        luid,
        destination: prefix.net(),
        next_hop: None,
    });
    assert!(outlived, "recovery deleted the other program's route");
}

/// The next hop, not the adapter's GUID, says that a split is Hole's.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_recovery_deletes_holes_split_from_an_adapter_with_another_guid() {
    assert!(!outlives_recovery(split_key), "recovery left Hole's split in the table");
}

/// The adapter is gone between its opening and the install. What is left to undo is the bypass.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_an_install_on_an_adapter_that_is_gone_adds_no_split() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let gateway = read_gateway(&|| held_covers(state_dir.path()));
    let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
    let gone = Arc::new(TunIdentity::clone(open_test_tun().device.identity()));
    wait_until_removed(gone.luid());

    let failure = routing
        .install(&Arc::downgrade(&gone), SERVER_IP, &ServerRoute::NeedsBypass(gateway))
        .err()
        .expect("no split can be added to an adapter that is gone");
    assert!(
        matches!(failure.error, RoutingError::NoTunInterface),
        "{:?}",
        failure.error
    );
    assert_eq!(recorded(state_dir.path()).installed, [RouteId::ServerBypass]);
    drop(failure);
    assert!(
        !state_dir.path().join(STATE_FILE_NAME).exists(),
        "the bypass's delete was confirmed"
    );
}

// macOS: the scoped lookup ============================================================================================

/// The kernel's own scoped lookup, read with `route -n get -ifscope`, which is macOS's alone.
#[cfg(target_os = "macos")]
mod scoped_lookup {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};

    use super::{install, open_test_tun, read_gateway, runtime, SystemRouting, SERVER_IP};
    use crate::gateway::{GatewayInfo, ServerRoute};
    use crate::helpers::create_bypass_udp;
    use crate::test_utils::{
        held_covers, hide_scoped_defaults, hold_unscoped_default_v6, lookup_route, QuicProbe, RouteLookup, QUIC_TARGET,
    };
    use crate::{GLOBAL_NET_STATE, TUN};

    /// `one.one.one.one`'s IPv6 address. No runner has IPv6 internet, so nothing here waits for its answer.
    const IPV6_TARGET: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

    /// Whether the lookup in `interface`'s scope resolves `dest` through `interface`.
    fn resolves(interface: &str, dest: IpAddr) -> Result<(), String> {
        match lookup_route(dest, Some(interface)) {
            RouteLookup::Interface(found) if found == interface => Ok(()),
            other => Err(format!(
                "route -n get -ifscope {interface} {dest} answered {other:?}, not interface {interface}"
            )),
        }
    }

    /// Whether the IPv6 lookup in the upstream scope resolves, and a datagram from a socket bound to that interface
    /// can be sent: the send fails at once unless a route resolves. No reply is awaited.
    async fn ipv6_scope_resolves(gateway: &GatewayInfo) -> Result<(), String> {
        let interface = &gateway.interface_name;
        let target = SocketAddr::new(IpAddr::V6(IPV6_TARGET), QUIC_TARGET.port());
        let mut failures: Vec<String> = resolves(interface, IpAddr::V6(IPV6_TARGET)).err().into_iter().collect();
        let sent = async {
            create_bypass_udp(gateway.interface_index, true)
                .await?
                .send_to(&QuicProbe::new().packet(), target)
                .await
        }
        .await;
        if let Err(e) = sent {
            failures.push(format!(
                "a send to {target} from a socket bound to {interface} failed: {e}"
            ));
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }

    #[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn routing_global_net_state_the_upstream_scope_resolves_ipv6_while_the_splits_are_installed() {
        runtime().block_on(async {
            let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
            let gateway = read_gateway(&|| held_covers(state_dir.path()));
            let hidden = hide_scoped_defaults(&gateway.interface_name);
            let _v6_default = hold_unscoped_default_v6(&gateway.interface_name);

            if let Err(why) = ipv6_scope_resolves(&gateway).await {
                panic!("HARNESS/CONTROL: before anything was installed, {why}");
            }
            let tun = open_test_tun();
            let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
            let by_the_gateway = ServerRoute::NeedsBypass(gateway.clone());
            let routes = install(&routing, &tun, SERVER_IP, &by_the_gateway).unwrap_or_else(|why| panic!("{why}"));
            let under_splits = ipv6_scope_resolves(&gateway).await;
            let still_hidden = hidden.assert_still_hidden(IpAddr::V6(IPV6_TARGET));
            drop(routes);
            drop(tun);
            if let Err(why) = still_hidden {
                panic!("{why}");
            }
            if let Err(why) = under_splits {
                panic!("while the split routes were installed, {why}");
            }
        });
    }
}

// A server given by IPv6 address ======================================================================================

/// RFC 3849 documentation prefix: only a default route covers it.
const IPV6_SERVER: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));

/// A link-local gateway nobody holds.
const IPV6_GATEWAY: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x1506, 1));

/// No runner has an IPv6 default route, so the test makes one, through [`IPV6_GATEWAY`]. Nothing is sent: what is read back is the kernel's own route.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_an_ipv6_server_is_reached_through_the_ipv6_gateway() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let interface = read_gateway(&|| held_covers(state_dir.path())).interface_name;
    let _default = OwnedRoute::add("::/0", &interface, Some(IPV6_GATEWAY));
    let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
    let route_now = || {
        let route = upstream_route(IPV6_SERVER).expect("the server has a route outside the TUN");
        (route.route().next_hop, route.route().interface_name.clone())
    };
    let through_the_gateway = (NextHop::Via(IPV6_GATEWAY), interface.clone());

    let server_route = routing
        .default_gateway(IPV6_SERVER)
        .expect("the default route covers the server");
    let ServerRoute::NeedsBypass(hop) = &server_route else {
        panic!("only a default route covers the server: {server_route:?}");
    };
    assert_eq!(
        (hop.next_hop, &hop.interface_name),
        (NextHop::Via(IPV6_GATEWAY), &interface)
    );
    let tun = open_test_tun();
    let mut routes = install(&routing, &tun, IPV6_SERVER, &server_route).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(route_now(), through_the_gateway, "under the splits");
    assert!(!routing.enters_tun(IPV6_SERVER).expect("the server's route"));
    #[cfg(target_os = "windows")]
    stores::assert_only_active(&["2001:db8::7/128", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);

    drop(routes.bypass.take().expect("the server's own route was installed"));
    assert!(
        routing.enters_tun(IPV6_SERVER).expect("the server's route"),
        "the teardown deleted the server's own route"
    );
    drop(routes);
    assert_eq!(route_now(), through_the_gateway, "after the teardown");
    assert!(
        !state_dir.path().join(STATE_FILE_NAME).exists(),
        "every delete was confirmed, so no record is left"
    );
    #[cfg(target_os = "windows")]
    stores::assert_in_neither(&["2001:db8::7/128", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
}

/// Windows keeps the routes in force (`ActiveStore`) apart from those it puts back at boot (`PersistentStore`).
#[cfg(target_os = "windows")]
mod stores {
    use std::path::Path;
    use std::process::Command;

    use super::{open_test_tun, runtime, GLOBAL_NET_STATE, TUN};
    use crate::device::identity::luid_index;
    use crate::routing::route_table::route_table_privileged_tests::{PersistentProbe, PERSISTENT_PROBE};
    use crate::test_utils::{describe_output, ps_output};

    /// The routes to `prefix` in `store`, one `<interface> <next hop>` per line. The filter runs in PowerShell, so a
    /// failed read is an error, not an empty answer.
    fn routes(store: &str, prefix: &str) -> String {
        ps_output(&format!(
            "$ErrorActionPreference = 'Stop'; Get-NetRoute -PolicyStore {store} | \
             Where-Object DestinationPrefix -eq '{prefix}' | \
             ForEach-Object {{ \"$($_.InterfaceAlias) $($_.NextHop)\" }}"
        ))
    }

    pub(super) fn assert_only_active(prefixes: &[&str]) {
        for prefix in prefixes {
            assert_ne!(routes("ActiveStore", prefix), "", "{prefix} is in force");
            assert_eq!(routes("PersistentStore", prefix), "", "{prefix} would outlive a reboot");
        }
    }

    pub(super) fn assert_in_neither(prefixes: &[&str]) {
        for prefix in prefixes {
            for store in ["ActiveStore", "PersistentStore"] {
                assert_eq!(routes(store, prefix), "", "{prefix} is left in the {store}");
            }
        }
    }

    /// What the installed-product tests read the persistent store with.
    fn network_state_persistent_routes() -> Vec<serde_json::Value> {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/scripts/network-state.ps1");
        let out = Command::new("pwsh")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&script)
            .args(["-What", "persistent-routes"])
            .output()
            .expect("HARNESS: spawn pwsh");
        assert!(out.status.success(), "HARNESS: {}", describe_output(&out));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("HARNESS: {e}: {}", describe_output(&out)))
    }

    /// The other tests, these and the installed product's, ask the persistent store only for routes that must not be
    /// there.
    #[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn routing_global_net_state_each_read_of_the_persistent_store_sees_a_route_that_is_there() {
        let runtime = runtime();
        let _entered = runtime.enter();
        let tun = open_test_tun();
        let identity = tun.device.identity();
        let index = luid_index(identity.luid())
            .expect("HARNESS: luid_index")
            .expect("HARNESS: the adapter has an index");
        let _probe = PersistentProbe::add(index);

        assert_eq!(
            routes("PersistentStore", PERSISTENT_PROBE),
            format!("{} 0.0.0.0", identity.alias())
        );
        let held = network_state_persistent_routes();
        assert!(
            held.iter()
                .any(|route| route["destination"] == PERSISTENT_PROBE && route["interface"] == identity.alias()),
            "{held:?}"
        );
    }
}

// macOS: a bypass by the interface ====================================================================================

/// A host route by interface holds the Mac's own hardware address, and the server is then never reached. The bypass by
/// interface must leave the address to be resolved, for a server no gateway leads to.
#[cfg(target_os = "macos")]
mod by_interface {
    use std::process::Command;

    use super::{
        held_covers, install, open_test_tun, read_gateway, runtime, upstream_route, GatewayInfo, NextHop, Routing,
        ServerRoute, SystemRouting, GLOBAL_NET_STATE, IPV6_SERVER, SERVER_IP, STATE_FILE_NAME, TUN,
    };
    use crate::test_utils::{describe_output, hold_unscoped_default_v6};

    fn output_of(program: &str, args: &[&str]) -> String {
        let out = Command::new(program)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("HARNESS: spawn {program}: {e}"));
        println!("$ {program} {args:?}\n{}", describe_output(&out));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The hardware address among `words`: `arp` prints `a:0:2b:1:2:3` where `ifconfig` prints `0a:00:2b:01:02:03`.
    fn hardware_address(words: &str) -> Option<[u8; 6]> {
        words.split_whitespace().find_map(|word| {
            let bytes: Vec<u8> = word
                .split(':')
                .map(|byte| u8::from_str_radix(byte, 16))
                .collect::<Result<_, _>>()
                .ok()?;
            bytes.try_into().ok()
        })
    }

    #[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn routing_global_net_state_a_bypass_by_interface_resolves_the_servers_own_address() {
        let runtime = runtime();
        let _entered = runtime.enter();
        let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
        let gateway = read_gateway(&|| held_covers(state_dir.path()));
        let interface = gateway.interface_name.as_str();
        let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);
        let by_interface = ServerRoute::NeedsBypass(GatewayInfo {
            next_hop: NextHop::OnLink,
            ..gateway.clone()
        });
        let ifconfig = output_of("ifconfig", &[interface]);
        let own = ifconfig
            .lines()
            .find(|line| line.trim_start().starts_with("ether "))
            .and_then(hardware_address)
            .expect("HARNESS: the upstream interface has a hardware address");

        let tun = open_test_tun();
        let mut routes = install(&routing, &tun, SERVER_IP, &by_interface).unwrap_or_else(|why| panic!("{why}"));
        let ServerRoute::Stands(route) = upstream_route(SERVER_IP).expect("the server's route") else {
            panic!("the bypass is narrower than the splits");
        };
        assert_eq!(route.interface_name, interface);
        // Sending makes the kernel look the neighbour up; nobody holds a TEST-NET address, so no answer is awaited.
        let sent = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|socket| socket.send_to(b"x", (SERVER_IP, 9)));
        println!("sent: {sent:?}");
        output_of("route", &["-n", "get", "-host", &SERVER_IP.to_string()]);
        let entry = output_of("arp", &["-n", &SERVER_IP.to_string()]);
        assert!(
            entry.contains(&format!(" on {interface}")),
            "no neighbour entry: {entry}"
        );
        assert_ne!(
            hardware_address(&entry),
            Some(own),
            "the server's address is this machine's own"
        );

        drop(routes.bypass.take().expect("the server's own route was installed"));
        assert!(
            routing.enters_tun(SERVER_IP).expect("the server's route"),
            "the teardown deleted the server's own route and what it cloned"
        );
        drop(routes);
        assert!(
            !state_dir.path().join(STATE_FILE_NAME).exists(),
            "every delete was confirmed"
        );
    }

    /// The whole path for a default route that names no gateway, as another VPN's: the start is not refused, and the
    /// server's own route keeps it outside the TUN.
    #[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn routing_global_net_state_a_server_behind_a_default_route_without_a_gateway_stays_outside_the_tun() {
        let runtime = runtime();
        let _entered = runtime.enter();
        let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
        let interface = read_gateway(&|| held_covers(state_dir.path())).interface_name;
        let _default = hold_unscoped_default_v6(&interface);
        let routing = SystemRouting::new(state_dir.path().to_path_buf(), None, None);

        let server_route = routing.default_gateway(IPV6_SERVER).expect("the start is not refused");
        let ServerRoute::NeedsBypass(hop) = &server_route else {
            panic!("only a default route covers the server: {server_route:?}");
        };
        assert_eq!((hop.next_hop, &hop.interface_name), (NextHop::OnLink, &interface));
        let tun = open_test_tun();
        let mut routes = install(&routing, &tun, IPV6_SERVER, &server_route).unwrap_or_else(|why| panic!("{why}"));
        assert!(!routing.enters_tun(IPV6_SERVER).expect("the server's route"));
        let route = upstream_route(IPV6_SERVER).expect("the server's route");
        assert_eq!(route.route().interface_name, interface, "under the splits");

        drop(routes.bypass.take().expect("the server's own route was installed"));
        assert!(
            routing.enters_tun(IPV6_SERVER).expect("the server's route"),
            "the teardown deleted the server's own route"
        );
        drop(routes);
        assert!(
            !state_dir.path().join(STATE_FILE_NAME).exists(),
            "every delete was confirmed"
        );
    }
}
