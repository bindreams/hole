//! Privileged-lane oracle for [`super::config::TunName::KernelAssigned`]: it
//! creates a REAL `utun` device with no requested name and checks the kernel
//! actually assigned one, that [`resolve_identity`](super::identity::resolve_identity)
//! read it back correctly, and that the read-back name is the SAME device the
//! kernel opened — not merely a plausible-looking string.
//!
//! macOS only: `KernelAssigned` exists as a variant on every platform, but
//! only macOS's `utun` driver actually grants one — every other platform
//! rejects it with `InvalidConfig` before any OS call (see
//! [`super::config::TunName`]'s doc and `build_rejects_kernel_assigned_off_macos`
//! in `device_tests.rs`), so there is nothing to probe elsewhere.
//!
//! Needs no adapter-cleanup guard, unlike the Windows wintun privileged tests:
//! `crate::test_utils::adapter_cleanup::remove_adapter` is a documented no-op on macOS —
//! the kernel tears the `utun` down when the owning FD closes, which
//! `AsyncDevice`'s own `Drop` does unconditionally, including on an unwind
//! from a failed assertion below.
//!
//! Runs on the elevated `tun` lane only (creating a `utun` device needs
//! elevation): the `TUN` label gates it out of the `SKULD_LABELS="!tun"` pass
//! and into the `SKULD_LABELS="tun"` one.
//!
//! Isolation is `serial = TUN` plus `.config/nextest.toml`'s `global_net_state`
//! group, which serializes it across test binaries — same treatment as every
//! other real-TUN-open privileged test, per that file's own instruction to
//! add new ones there.
//!
//! COUPLED NAMES: the test names below contain the substrings
//! `opens_a_kernel_assigned`, `tun_device_close_` and `tun_device_ipv6_`, which
//! `.config/nextest.toml`'s `global_net_state` filter matches. Renaming one
//! without updating that filter silently drops it from the group. NOT the bare `kernel_assigned` substring — that also
//! matches this crate's unlabelled unprivileged unit tests
//! (`identity_tests.rs`), which must stay out of the group.

#![allow(clippy::disallowed_methods)] // attended test: spawns /bin/cat by absolute path

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

use tun::AbstractDevice;

use super::{Assigned, Device, MutDeviceConfig, TunName};
use crate::test_utils::command::describe_output;
use crate::test_utils::route::{lookup_route, OwnedRoute, RouteLookup};
use crate::{GLOBAL_NET_STATE, TUN};

/// The runtime `Device::build` needs; see [`device_opens_a_kernel_assigned_utun`].
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime")
}

/// `RFC 5737` and `RFC 3849` documentation prefixes: nothing on a runner routes them, and a probe inside each.
const V4_PREFIX: &str = "192.0.2.0/24";
const V4_PROBE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const V6_PREFIX: &str = "2001:db8::/32";
const V6_PROBE: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

fn if_index(alias: &str) -> u32 {
    let c_alias = std::ffi::CString::new(alias).expect("HARNESS: alias has no interior NUL");
    // SAFETY: `c_alias` is a NUL-terminated C string valid for the call; the
    // call only reads the OS's interface name table.
    unsafe { libc::if_nametoindex(c_alias.as_ptr()) }
}

/// Every IPv6 address `getifaddrs` lists on `interface`.
fn ipv6_addresses_on(interface: &str) -> Vec<Ipv6Addr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer; the list is freed below.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    assert_eq!(rc, 0, "HARNESS: getifaddrs: {}", std::io::Error::last_os_error());
    let mut found = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: a non-null node of the list `getifaddrs` returned, alive until `freeifaddrs`.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        // SAFETY: `ifa_addr` is non-null and points at a sockaddr owned by the list.
        let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
        if name.to_bytes() != interface.as_bytes() || family != libc::AF_INET6 {
            continue;
        }
        // SAFETY: an `AF_INET6` entry's `ifa_addr` is a `sockaddr_in6`.
        let sin6 = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
        found.push(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
    }
    // SAFETY: `head` came from `getifaddrs` and is freed once.
    unsafe { libc::freeifaddrs(head) };
    found
}

/// Assert that each route, added on `alias` before its device closed, is gone: the kernel's lookup of its probe
/// answers no route or another interface. A route confirmed gone is forgotten, since its `Drop` would delete by the
/// vanished interface's name and report a false leak; a surviving one is dropped, so the host is cleaned.
fn assert_gone_with_the_device(alias: &str, routes: Vec<(OwnedRoute, IpAddr)>) {
    let mut failures = Vec::new();
    for (route, probe) in routes {
        match lookup_route(probe, None) {
            RouteLookup::NotInTable(_) => std::mem::forget(route),
            RouteLookup::Interface(other) if other != alias => std::mem::forget(route),
            RouteLookup::Interface(_) => {
                failures.push(format!("{probe} still routes via {alias} after the device closed"));
                drop(route);
            }
            RouteLookup::Unreadable(why) => {
                failures.push(format!("the lookup of {probe} answered nothing: {why}"));
                drop(route);
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// `Device::build` must run inside a live Tokio runtime, same as production:
/// `tun`'s Unix `AsyncDevice::new` registers the FD with tokio at construction,
/// so it panics off a runtime. `Dispatcher::new` always calls
/// `Device::build` from inside `tokio::task::spawn_blocking`
/// (`crates/bridge/src/dispatcher.rs`), whose worker threads carry the
/// runtime's `Handle`.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn device_opens_a_kernel_assigned_utun() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime");

    rt.block_on(async move {
        let device = Device::build(|c: &mut MutDeviceConfig| {
            c.tun_name = TunName::KernelAssigned;
            c.mtu = 1400;
            c.ipv4 = Some("10.255.242.1/24".parse().expect("literal"));
        })
        .expect("HARNESS: Device::build");

        // 1. The read-back name has the shape `man 4 utun` documents: `utun`
        //    followed by the unit number the kernel picked. Not `hole-tun` — a
        //    literal match there would mean the read-back seam silently fell
        //    back to the empty requested name instead of consulting the OS.
        let alias = device.identity().alias().to_string();
        assert_ne!(
            alias, "hole-tun",
            "KernelAssigned must read the real OS-assigned name, not a fallback"
        );
        let suffix = alias.strip_prefix("utun").unwrap_or_else(|| {
            panic!("expected a name of the form utunN (man 4 utun / UTUN_OPT_IFNAME read-back), got {alias:?}")
        });
        suffix
            .parse::<u32>()
            .unwrap_or_else(|e| panic!("the utun suffix must parse as u32, got {suffix:?} in {alias:?}: {e}"));

        // 2. The read-back name resolves, via the OS's own name table, to the
        //    SAME interface index this exact device opened. Compared against
        //    `tun.tun_index()` (the concrete opened device), never
        //    `Device::interface_index()` — that field is `None` unless an IPv6
        //    CIDR was configured (no IPv6 CIDR is set above), which would leave
        //    this coherence claim silently unchecked.
        let (tun, _config) = device.into_inner();
        let index_from_device: i32 = tun.tun_index().expect("HARNESS: tun_index() on the just-opened device");
        assert!(
            index_from_device > 0,
            "HARNESS: tun_index() returned a non-positive index: {index_from_device}"
        );

        let c_alias = std::ffi::CString::new(alias.as_str()).expect("HARNESS: alias has no interior NUL");
        // SAFETY: `c_alias` is a NUL-terminated C string valid for the call;
        // `if_nametoindex` performs a pure read via the OS's interface name
        // table and takes no ownership of the pointer.
        let index_from_name = unsafe { libc::if_nametoindex(c_alias.as_ptr()) };
        assert_ne!(
            index_from_name, 0,
            "if_nametoindex({alias:?}) reported no such interface — the read-back name does not resolve"
        );

        assert_eq!(
            index_from_name, index_from_device as u32,
            "the read-back name {alias:?} must resolve to the SAME interface this device opened \
             (if_nametoindex={index_from_name}, tun_index={index_from_device})"
        );
    });
}

/// A child spawned while the utun is open must not keep it: once the bridge's
/// own descriptor closes, the interface is gone even though the child lives on.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_device_close_is_not_held_by_a_child_spawned_after_open() {
    runtime().block_on(async move {
        let device = Device::build(|c: &mut MutDeviceConfig| {
            c.tun_name = TunName::KernelAssigned;
            c.mtu = 1400;
            c.ipv4 = Some("10.255.242.1/24".parse().expect("literal"));
        })
        .expect("HARNESS: Device::build");
        let alias = device.identity().alias().to_string();

        // `cat` blocks on its stdin until the test closes it.
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("HARNESS: spawn /bin/cat");
        drop(device);
        let index_while_the_child_runs = if_index(&alias);
        let still_running = child.try_wait().expect("HARNESS: try_wait on /bin/cat").is_none();

        drop(child.stdin.take());
        let status = child.wait().expect("HARNESS: wait for /bin/cat");
        assert!(
            still_running,
            "HARNESS: /bin/cat exited ({status}) before the read, so the read says nothing about a child's copy"
        );
        assert_eq!(
            index_while_the_child_runs, 0,
            "{alias} still resolved after the device closed: a child spawned after the open holds the utun"
        );
    });
}

/// The routes through a utun leave inside its last close, for both families,
/// configured as `Dispatcher::new` configures the device.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_device_close_removes_its_ipv4_and_ipv6_routes() {
    runtime().block_on(async move {
        let device = Device::build(|c: &mut MutDeviceConfig| {
            c.tun_name = TunName::KernelAssigned;
            c.mtu = 1400;
            c.ipv4 = Some("10.255.0.1/24".parse().expect("literal"));
            c.ipv6 = Some("fdf8:f6d5:536e::1/64".parse().expect("literal"));
        })
        .expect("HARNESS: Device::build");
        assert_eq!(
            device.ipv6_assigned(),
            Some(Assigned::Address),
            "HARNESS: this case needs IPv6 configured on the utun"
        );
        let alias = device.identity().alias().to_string();

        let routes = vec![
            (OwnedRoute::add(V4_PREFIX, &alias, None), V4_PROBE),
            (OwnedRoute::add(V6_PREFIX, &alias, None), V6_PROBE),
        ];
        for (route, probe) in &routes {
            route.assert_wins_for(*probe);
        }
        drop(device);

        assert_gone_with_the_device(&alias, routes);
    });
}

/// A utun without IPv6, the state a failed `ifconfig inet6 alias` leaves (it
/// only warns), takes no IPv6 route. So no record names an IPv6 split that
/// would outlive the utun's close, and macOS recovery may leave every split of
/// a close-on-exec run to the closed utun.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_device_ipv6_route_is_refused_on_a_utun_without_ipv6() {
    runtime().block_on(async move {
        let device = Device::build(|c: &mut MutDeviceConfig| {
            c.tun_name = TunName::KernelAssigned;
            c.mtu = 1400;
            c.ipv4 = Some("10.255.242.1/24".parse().expect("literal"));
        })
        .expect("HARNESS: Device::build");
        let alias = device.identity().alias().to_string();
        let addresses = ipv6_addresses_on(&alias);
        assert!(
            addresses.is_empty(),
            "precondition: nothing configured IPv6 on {alias}, yet it holds {addresses:?}"
        );

        match OwnedRoute::try_add(V6_PREFIX, &alias, None) {
            Err(out) => println!("refused as expected: {}", describe_output(&out)),
            // The route's `Drop` deletes it on the unwind.
            Ok(route) => panic!(
                "{V6_PREFIX} went in on {alias}, which holds no IPv6; {V6_PROBE} resolves to {:?}",
                route.winner_for(V6_PROBE)
            ),
        }
    });
}
