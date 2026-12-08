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

use std::net::{IpAddr, Ipv4Addr};

use hole_test_observability::egress::{read_with_network_up, rerun_uncovered};

use crate::device::{Device, MutDeviceConfig, TunName};
use crate::gateway::{get_default_gateway_info, GatewayInfo};
use crate::helpers::{create_bypass_tcp, create_bypass_udp};
use crate::routing::{InstalledRoutes, RoutedFamilies, RoutesInstalled, Routing, SystemRouting};
use crate::routing::{SystemServerBypass, SystemSplitRoutes};
use crate::test_utils::{
    held_covers, hide_scoped_defaults, http_exchange, ntp_exchange, HTTP_TARGET, NETWORK_CONTROL, NTP_TARGET,
};
use crate::{GLOBAL_NET_STATE, TUN};

/// TEST-NET-1: the install's server, whose bypass route nothing uses.
const SERVER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// Both distinct from production's `TUN_SUBNET`/`TUN_SUBNET6`, so a developer's running Hole does not collide.
const TEST_TUN_V4: &str = "10.255.235.1/24";
const TEST_TUN_V6: &str = "fd3c:9e1a:52b4::1/64";

/// Outside `hole-tun*`, so neither the adapter nor [`RemoveAdapter`]'s `<name>*` sweep meets a bridge's.
const WINDOWS_TUN_NAME: &str = "routing-test-tun";

// The test TUN ========================================================================================================

/// Removes the Windows adapter on every exit path. A no-op on macOS, where the utun goes with its descriptor.
struct RemoveAdapter;

impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        crate::test_utils::adapter_cleanup::remove_adapter(WINDOWS_TUN_NAME);
    }
}

/// Fields drop in order: the device, then its adapter.
struct TestTun {
    device: Device,
    _adapter: RemoveAdapter,
}

/// A TUN built as `Dispatcher::new` builds production's. Must run inside a tokio runtime: on Unix the device registers
/// its descriptor with the reactor that is entered.
fn open_test_tun() -> TestTun {
    #[cfg(target_os = "windows")]
    crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
    let adapter = RemoveAdapter;
    let device = Device::build(|c: &mut MutDeviceConfig| {
        c.tun_name = if cfg!(target_os = "macos") {
            TunName::KernelAssigned
        } else {
            WINDOWS_TUN_NAME.into()
        };
        c.mtu = 1400;
        c.ipv4 = Some(TEST_TUN_V4.parse().expect("literal"));
        c.ipv6 = Some(TEST_TUN_V6.parse().expect("literal"));
    })
    .expect("HARNESS: Device::build");
    TestTun {
        device,
        _adapter: adapter,
    }
}

/// What `install` added. Dropping it deletes the splits, then the server bypass.
type Routes = InstalledRoutes<SystemSplitRoutes, SystemServerBypass>;

/// `SystemRouting::install` on `tun`, which must route both families: a missing IPv6 split would leave the IPv6
/// lookup nothing to fail on.
fn install(routing: &SystemRouting, tun: &TestTun, gateway: &GatewayInfo) -> Result<Routes, String> {
    let routes = routing
        .install(tun.device.identity(), SERVER_IP, gateway)
        .map_err(|failure| format!("HARNESS: install failed: {:?}", failure.error))?;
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

/// The HTTP and the NTP exchange, each from a socket bound to interface `index` as the bridge's bypass binds one. Both
/// run; each failure keeps its `io::Error`.
async fn bound_exchanges(index: u32) -> Result<(), String> {
    let http = async { http_exchange(create_bypass_tcp(HTTP_TARGET, index).await?).await }.await;
    let ntp = async { ntp_exchange(&create_bypass_udp(index, false).await?, NTP_TARGET).await }.await;
    let failures: Vec<String> = [("HTTP", HTTP_TARGET, http), ("NTP", NTP_TARGET, ntp)]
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

/// The demonstration on macOS; on Windows, where `IP_UNICAST_IF` picks among routes that each name an
/// interface, evidence that nothing there has the same shape.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_bound_socket_reaches_off_box_while_the_splits_are_installed() {
    runtime().block_on(async {
        let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
        let held = || held_covers(state_dir.path());
        let gateway = read_gateway(&held);
        let _hidden = hide_scoped_defaults(&gateway.interface_name);
        let routing = SystemRouting::new(state_dir.path().to_path_buf(), None);
        rerun_uncovered("bound egress under the splits", NETWORK_CONTROL, &held, async || {
            bound_exchanges(gateway.interface_index)
                .await
                .map_err(|why| format!("HARNESS/CONTROL: before anything was installed, {why}"))?;
            let tun = open_test_tun();
            let routes = install(&routing, &tun, &gateway)?;
            let under_splits = bound_exchanges(gateway.interface_index).await;
            drop(routes);
            drop(tun);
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

// macOS: the scoped lookup ============================================================================================

/// The kernel's own scoped lookup, read with `route -n get -ifscope`, which is macOS's alone.
#[cfg(target_os = "macos")]
mod scoped_lookup {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::process::Command;

    use hole_test_observability::egress::rerun_uncovered;

    use super::{install, open_test_tun, read_gateway, runtime, SystemRouting};
    use crate::gateway::GatewayInfo;
    use crate::helpers::{create_bypass_tcp, create_bypass_udp};
    use crate::test_utils::{
        describe_output, held_covers, hide_scoped_defaults, hold_unscoped_default_v6, http_exchange, OwnedRoute,
        HTTP_TARGET, NETWORK_CONTROL, NTP_REQUEST,
    };
    use crate::{GLOBAL_NET_STATE, TUN};

    /// `one.one.one.one`'s IPv6 address. No runner has IPv6 internet, so nothing here waits for its answer.
    const IPV6_TARGET: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

    /// The four halves both platforms install today.
    const HALVES: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];

    /// Everything but `0.0.0.0/8` and `::/16`, so no route contains the unspecified address.
    const SUB_RANGES: [&str; 24] = [
        "1.0.0.0/8",
        "2.0.0.0/7",
        "4.0.0.0/6",
        "8.0.0.0/5",
        "16.0.0.0/4",
        "32.0.0.0/3",
        "64.0.0.0/2",
        "128.0.0.0/1",
        "1::/16",
        "2::/15",
        "4::/14",
        "8::/13",
        "10::/12",
        "20::/11",
        "40::/10",
        "80::/9",
        "100::/8",
        "200::/7",
        "400::/6",
        "800::/5",
        "1000::/4",
        "2000::/3",
        "4000::/2",
        "8000::/1",
    ];

    /// What `route -n get -ifscope <interface> <dest>` answered.
    #[derive(Debug, PartialEq, Eq)]
    enum Lookup {
        Interface(String),
        NotInTable,
        /// Neither: the command's whole output.
        Unreadable(String),
    }

    fn scoped_lookup(interface: &str, dest: IpAddr) -> Lookup {
        let mut get = Command::new("route");
        get.args(["-n", "get"]);
        if dest.is_ipv6() {
            get.arg("-inet6");
        }
        let out = match get.args(["-ifscope", interface, &dest.to_string()]).output() {
            Ok(out) => out,
            Err(e) => return Lookup::Unreadable(format!("failed to spawn route -n get: {e}")),
        };
        if let Some(found) = String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| l.trim().strip_prefix("interface:"))
        {
            return Lookup::Interface(found.trim().to_string());
        }
        if String::from_utf8_lossy(&out.stderr).contains("not in table") {
            return Lookup::NotInTable;
        }
        Lookup::Unreadable(describe_output(&out))
    }

    /// Whether the lookup in `interface`'s scope resolves `dest` through `interface`.
    fn resolves(interface: &str, dest: IpAddr) -> Result<(), String> {
        match scoped_lookup(interface, dest) {
            Lookup::Interface(found) if found == interface => Ok(()),
            other => Err(format!(
                "route -n get -ifscope {interface} {dest} answered {other:?}, not interface {interface}"
            )),
        }
    }

    /// Whether the IPv6 lookup in the upstream scope resolves, and a datagram from a socket bound to that interface
    /// can be sent: the send fails at once unless a route resolves. No reply is awaited.
    async fn ipv6_scope_resolves(gateway: &GatewayInfo) -> Result<(), String> {
        let interface = &gateway.interface_name;
        let target = SocketAddr::new(IpAddr::V6(IPV6_TARGET), 123);
        let mut failures: Vec<String> = resolves(interface, IpAddr::V6(IPV6_TARGET)).err().into_iter().collect();
        let sent = async {
            create_bypass_udp(gateway.interface_index, true)
                .await?
                .send_to(&NTP_REQUEST, target)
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
            let _hidden = hide_scoped_defaults(&gateway.interface_name);
            let _v6_default = hold_unscoped_default_v6(&gateway.interface_name);

            let before = ipv6_scope_resolves(&gateway).await;
            let tun = open_test_tun();
            let routing = SystemRouting::new(state_dir.path().to_path_buf(), None);
            let routes = install(&routing, &tun, &gateway).unwrap_or_else(|why| panic!("{why}"));
            let under_splits = ipv6_scope_resolves(&gateway).await;
            drop(routes);
            drop(tun);

            if let Err(why) = before {
                panic!("HARNESS/CONTROL: before anything was installed, {why}");
            }
            if let Err(why) = under_splits {
                panic!("while the split routes were installed, {why}");
            }
        });
    }

    /// An address inside `prefix` and in no longer route a runner holds: the start of its upper half.
    fn midpoint(prefix: &str) -> IpAddr {
        let (address, len) = prefix.split_once('/').expect("a split has a length");
        let len: u32 = len.parse().expect("a split's length is a number");
        match address.parse().expect("a split's address parses") {
            IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from_bits(a.to_bits() | 1 << (31 - len))),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() | 1 << (127 - len))),
        }
    }

    /// `prefixes` added on `interface`, each checked to win the kernel's lookup for an address inside it.
    fn add_routes(prefixes: &[&str], interface: &str) -> Vec<OwnedRoute> {
        prefixes
            .iter()
            .map(|prefix| {
                let route = OwnedRoute::add(prefix, interface, None);
                route.assert_wins_for(midpoint(prefix));
                route
            })
            .collect()
    }

    /// The two scoped lookups and the bound HTTP exchange, under whatever routes are in.
    struct UnderRoutes {
        v4: Lookup,
        v6: Lookup,
        http: std::io::Result<()>,
    }

    async fn under_routes(gateway: &GatewayInfo) -> UnderRoutes {
        let interface = &gateway.interface_name;
        UnderRoutes {
            v4: scoped_lookup(interface, HTTP_TARGET.ip()),
            v6: scoped_lookup(interface, IpAddr::V6(IPV6_TARGET)),
            http: async { http_exchange(create_bypass_tcp(HTTP_TARGET, gateway.interface_index).await?).await }.await,
        }
    }

    /// The premise of the fix: with split routes that leave out `0.0.0.0/8` and `::/16`, the upstream scope resolves.
    /// Phase A, with the halves, shows the test tells the two route sets apart; without it a green phase B proves
    /// nothing.
    #[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn routing_global_net_state_the_upstream_scope_resolves_under_splits_that_leave_out_the_unspecified_address() {
        runtime().block_on(async {
            let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the cover oracle");
            let held = || held_covers(state_dir.path());
            let gateway = read_gateway(&held);
            let interface = gateway.interface_name.clone();
            let _hidden = hide_scoped_defaults(&interface);
            let tun = open_test_tun();
            let _v6_default = hold_unscoped_default_v6(&interface);
            let alias = tun.device.identity().alias().to_string();

            rerun_uncovered("the premise of the sub-ranges", NETWORK_CONTROL, &held, async || {
                let halves = add_routes(&HALVES, &alias);
                let a = under_routes(&gateway).await;
                drop(halves);
                if a.v4 != Lookup::NotInTable || a.v6 != Lookup::NotInTable || a.http.is_ok() {
                    return Err(format!(
                        "HARNESS: phase A (the halves on {alias}) did not break the upstream scope, so the test \
                         cannot tell the two route sets apart: IPv4 lookup {:?}, IPv6 lookup {:?}, bound HTTP \
                         exchange {:?}",
                        a.v4, a.v6, a.http
                    ));
                }

                let sub_ranges = add_routes(&SUB_RANGES, &alias);
                let b = under_routes(&gateway).await;
                drop(sub_ranges);
                let resolved = Lookup::Interface(interface.clone());
                if b.v4 != resolved || b.v6 != resolved || b.http.is_err() {
                    return Err(format!(
                        "phase B (the sub-ranges on {alias}): IPv4 lookup {:?}, IPv6 lookup {:?}, bound HTTP \
                         exchange {:?}; each must go through {interface}",
                        b.v4, b.v6, b.http
                    ));
                }
                Ok(())
            })
            .await
            .unwrap_or_else(|why| panic!("{why}"));
        });
    }
}
