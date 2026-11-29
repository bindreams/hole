//! Privileged-lane proof that the TUN device [`Dispatcher::new`](super::Dispatcher::new)
//! asks the OS for is one the OS will actually create, AND that the device's
//! reported identity actually names the interface the OS created.
//!
//! `Dispatcher::new` is the first irreversible step of a Full-mode start — it
//! runs before `routing.install`, before either fail-closed cover, and before
//! `Dns::apply`. If the OS refuses the device, Full mode cannot start at all
//! and nothing downstream is ever reached.
//!
//! Never `Device::build` with a copied config: the device name, subnet and MTU
//! are chosen INSIDE the dispatcher, so a test that rebuilt them would assert
//! about its own copy. Each test opens the device through `Dispatcher::new`, or
//! through `Device::build(configure_tunnel_device)`, the call it makes.
//!
//! - `dispatcher_opens_tun_device_the_os_accepts`: the device open (and clean shutdown) must
//!   succeed on every platform Hole ships Full mode on.
//! - `dispatcher_opens_tun_names_the_interface_it_opened`: resolves `identity().alias()` back to
//!   a live OS interface through [`tun_engine::gateway::interface_index_by_name`] (the same
//!   Windows `ConvertInterfaceAliasToLuid`+`ConvertInterfaceLuidToIndex` / macOS `if_nametoindex`
//!   lookup production route-install already trusts, `pub` so this test reuses it rather than
//!   reimplementing it against raw platform FFI) and, on macOS, checks that the resolved name has the kernel-assigned
//!   `utunN` shape, rather than the `WINDOWS_TUN_ALIAS` constant, which is meaningless off
//!   Windows.
//! - `dispatcher_opens_tun_and_reads_its_deletion_as_lost` (Windows): deletes the adapter while the open still
//!   holds it, the way wintun's orphan sweep can, and asserts that the metric step reads it as the device's loss.
//! - `dispatcher_opens_tun_and_finds_it_absent_by_luid_once_deleted` (Windows): the same deletion, read by
//!   `SystemTunnel::device_present`, which resolves the identity's LUID.
//!
//! Runs on the elevated `tun` lane only — the `TUN` label (reused from
//! `crate::test_support::skuld_fixtures`, this crate's "elevated lane" bucket)
//! gates it, so the unprivileged `SKULD_LABELS="!tun"` pass excludes it and the
//! `SKULD_LABELS="tun"` pass runs it (Windows under CI's elevated token, macOS
//! under `sudo`). NOT `#[ignore]`d and does not skip on missing privilege: a
//! default `cargo nextest` run on an unprivileged box runs this and fails loud;
//! opting out is the explicit `!tun` filter, and CI provisions the privilege.
//!
//! COUPLED NAMES: every test name below shares the substring
//! `dispatcher_opens_tun_`, which `.config/nextest.toml`'s `global_net_state`
//! test-group filter matches — creating a real TUN is global OS state (adapter
//! name, interface index, and on macOS an automatic route for the device
//! subnet), so it must not run beside another real-device or real-cover test.
//! `cargo xtask verify-global-net-state-labels` binds that name-substring
//! membership to the `GLOBAL_NET_STATE` skuld label carried on each test
//! — rename one only in lockstep with the others AND
//! with the filter.

#![allow(clippy::disallowed_methods)] // this fixture builds its own root cancel token; see clippy.toml

use super::*;
use crate::filter::rules::RuleSet;
use crate::test_support::skuld_fixtures::{GLOBAL_NET_STATE, TUN};
use garter::tracing_test::set_default_in_current_thread;
use tracing_subscriber::fmt;
use tracing_subscriber::layer::{Layer, SubscriberExt};

/// DEBUG-level per-test subscriber, so a device-open failure below carries
/// the device layer's own diagnostics, not just the panic line. Returns the
/// guard: the caller must keep it alive (`let _guard = ...`) for the whole
/// test body, not just this call.
fn debug_subscriber_guard() -> tracing::subscriber::DefaultGuard {
    let subscriber = tracing_subscriber::registry().with(
        fmt::layer()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::DEBUG),
    );
    set_default_in_current_thread(subscriber)
}

/// Opens the dispatcher via the exact production call
/// `ProxyManager::start_inner` makes for a Full-mode start. Everything besides
/// the device is inert: no packet ever flows, so `local_port` is never
/// dialled and `iface_index` is only stored on the bypass endpoint.
async fn open_dispatcher_the_production_way() -> Dispatcher {
    // Production preamble: `ProxyManager::start_inner` pre-loads wintun.dll
    // before reaching `Dispatcher::new`.
    #[cfg(target_os = "windows")]
    tun_engine::device::wintun::ensure_loaded().expect("wintun.dll must be resolvable");

    let cancel = CancellationToken::new();
    let spec = TunnelSpec {
        local_port: 0,
        iface_index: 0,
        ipv6_available: false,
        plugin_name: None,
        plugin_supports_udp: false,
        rules: RuleSet::default(),
        local_dns_endpoint: None,
    };
    Dispatcher::new(spec, &cancel)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "Full-mode start cannot open its TUN device on {}, so Full mode cannot start at all: {e}",
                std::env::consts::OS,
            )
        })
        .expect("HARNESS: cancel token was never cancelled, so build_or_cancel cannot return None")
}

/// The production Full-mode device open must succeed on every platform Hole
/// ships Full mode on. The device open is the whole test; drained rather than
/// dropped, so the device handle is released here rather than on the
/// abort-only `Drop` fallback a current-thread runtime takes.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_device_the_os_accepts() {
    let _guard = debug_subscriber_guard();
    let mut dispatcher = open_dispatcher_the_production_way().await;
    dispatcher.shutdown().await;
}

/// Name coherence: the dispatcher's own
/// `identity().alias()` — not a name this test picked — must resolve, through
/// the OS's own interface-name table, to the live interface the dispatcher
/// just opened; and on macOS, where the name is kernel-assigned rather than
/// the fixed constant Windows still requests, it must have the `utunN` shape
/// `man 4 utun` documents rather than falling back to `hole-tun`.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_names_the_interface_it_opened() {
    let _guard = debug_subscriber_guard();
    let mut dispatcher = open_dispatcher_the_production_way().await;

    let alias = dispatcher.identity().alias().to_string();
    let index = tun_engine::gateway::interface_index_by_name(&alias).unwrap_or_else(|e| {
        panic!("identity().alias() {alias:?} must resolve to a live OS interface via the OS's own name table: {e}")
    });
    assert!(
        index > 0,
        "resolved interface index for {alias:?} must be positive, got {index}"
    );

    #[cfg(target_os = "macos")]
    {
        assert_ne!(
            alias, "hole-tun",
            "KernelAssigned must read the real OS-assigned name back, not fall back to the Windows-only alias"
        );
        let suffix = alias.strip_prefix("utun").unwrap_or_else(|| {
            panic!("expected a name of the form utunN (man 4 utun / UTUN_OPT_IFNAME read-back), got {alias:?}")
        });
        suffix
            .parse::<u32>()
            .unwrap_or_else(|e| panic!("the utun suffix must parse as u32, got {suffix:?} in {alias:?}: {e}"));
    }

    dispatcher.shutdown().await;
}

/// Outcome A inside the open: the adapter is deleted between its creation and the metric step, while the open holds
/// it. `pnputil /remove-device` stands in for wintun's orphan sweep. The metric step must read that as the device's
/// loss, so the start runs again, instead of failing the start or going on over a deleted adapter. The device is
/// opened as `Dispatcher::new` opens it; the step after `Device::build` is the one this test can reach without a
/// pause inside the build.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_and_reads_its_deletion_as_lost() {
    let _guard = debug_subscriber_guard();
    tun_engine::device::wintun::ensure_loaded().expect("wintun.dll must be resolvable");
    let device = Device::build(configure_tunnel_device).expect("the production device must open");
    let alias = device.identity().alias().to_string();
    assert!(
        tun_engine::gateway::interface_resolves(&alias),
        "PRECONDITION: the adapter just opened resolves as {alias:?}"
    );

    remove_hole_adapter();

    let result = set_tunnel_metric(&device);

    assert!(
        matches!(result, Err(DispatcherStartError::DeviceLost(_))),
        "a deleted adapter must be read as the device's loss, got {result:?}"
    );
}

/// The adapter deleted while this process holds it: its LUID no longer resolves, so `device_present` reads it gone.
/// Asked of the LUID, the concrete object, not of the alias another adapter could take.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_and_finds_it_absent_by_luid_once_deleted() {
    let _guard = debug_subscriber_guard();
    tun_engine::device::wintun::ensure_loaded().expect("wintun.dll must be resolvable");
    let device = Device::build(configure_tunnel_device).expect("the production device must open");
    let identity = device.identity().clone();
    assert!(
        SystemTunnel.device_present(&identity),
        "PRECONDITION: the adapter just opened is present"
    );

    remove_hole_adapter();

    assert!(
        !SystemTunnel.device_present(&identity),
        "a deleted adapter's LUID must not resolve while the device is held"
    );
    drop(device);
}

/// Delete Hole's adapter with `pnputil /remove-device`, the measured stand-in for wintun's orphan sweep.
#[cfg(target_os = "windows")]
fn remove_hole_adapter() {
    let guid = windows::core::GUID::from_u128(tun_engine::device::identity::HOLE_ADAPTER_GUID);
    let instance = format!(r"SWD\Wintun\{{{guid:?}}}");
    let removed = util::system_tool::SystemTool::Pnputil
        .command()
        .and_then(|mut c| c.args(["/remove-device", &instance]).output())
        .expect("pnputil must run");
    assert!(
        removed.status.success(),
        "PRECONDITION: pnputil removed {instance}: {}",
        String::from_utf8_lossy(&removed.stdout)
    );
}
