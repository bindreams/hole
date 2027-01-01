//! Privileged-lane proof that the TUN device [`SystemTun`]
//! asks the OS for is one the OS will actually create, AND that the device's
//! reported identity actually names the interface the OS created.
//!
//! `SystemTun::open` is the first irreversible step of a Full-mode start — it
//! runs before `routing.install`, before either fail-closed cover, and before
//! `Dns::apply`. If the OS refuses the device, Full mode cannot start at all
//! and nothing downstream is ever reached.
//!
//! Drives `SystemTun::open` rather than `Device::build` with a copied config:
//! the device name, subnet and MTU are chosen INSIDE the dispatcher, so a test
//! that rebuilt them would assert about its own copy. The tests below assert
//! about whatever the production path actually asks for.
//!
//! - `dispatcher_opens_tun_device_the_os_accepts`: the device open (and clean shutdown) must
//!   succeed on every platform Hole ships Full mode on.
//! - `dispatcher_opens_tun_names_the_interface_it_opened`: resolves `identity_while_open()` back to
//!   a live OS interface through [`tun_engine::gateway::interface_index_by_name`] (the same
//!   Windows `ConvertInterfaceAliasToLuid`+`ConvertInterfaceLuidToIndex` / macOS `if_nametoindex`
//!   lookup production route-install already trusts, `pub` so this test reuses it rather than
//!   reimplementing it against raw platform FFI) and, on macOS, checks that the resolved name has the kernel-assigned
//!   `utunN` shape, rather than the `WINDOWS_TUN_ALIAS` constant, which is meaningless off
//!   Windows.
//!
//! Runs on the elevated `tun` lane only — the `TUN` label (reused from
//! `crate::test_support::skuld_fixtures`, this crate's "elevated lane" bucket)
//! gates it, so the unprivileged `SKULD_LABELS="!tun"` pass excludes it and the
//! `SKULD_LABELS="tun"` pass runs it (Windows under CI's elevated token, macOS
//! under `sudo`). NOT `#[ignore]`d and does not skip on missing privilege: a
//! default `cargo nextest` run on an unprivileged box runs this and fails loud;
//! opting out is the explicit `!tun` filter, and CI provisions the privilege.
//!
//! COUPLED NAMES: the test names below share the substring
//! `dispatcher_opens_tun_`, which `.config/nextest.toml`'s `global_net_state`
//! test-group filter matches — creating a real TUN is global OS state (adapter
//! name, interface index, and on macOS an automatic route for the device
//! subnet), so it must not run beside another real-device or real-cover test.
//! `cargo xtask verify-global-net-state-labels` binds that name-substring
//! membership to the `GLOBAL_NET_STATE` skuld label carried on each test
//! — rename either only in lockstep with the other AND
//! with the filter.

#![allow(clippy::disallowed_methods)] // this fixture builds its own root cancel token; see clippy.toml

use super::*;
use crate::filter::rules::LiveRules;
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

/// No packet ever flows, so `local_port` is never dialled and the bypass interfaces are only stored.
fn inert_spec() -> TunSpec {
    TunSpec {
        local_port: 0,
        own_server: SocketAddr::from((Ipv4Addr::LOCALHOST, 8388)),
        bypass: BypassUpstream {
            ipv4_index: Some(0),
            ipv6_index: None,
        },
        plugin_name: None,
        plugin_supports_udp: false,
        half_close: hole_common::plugin::HalfClose::Carried,
        rules: LiveRules::default(),
        local_dns_endpoint: None,
    }
}

/// Opens the dispatcher through the [`Tun`] that production gives its `ProxyManager`.
async fn open_dispatcher_the_production_way() -> Dispatcher {
    // Production preamble: `ProxyManager::start_inner` pre-loads wintun.dll
    // before the open.
    #[cfg(target_os = "windows")]
    tun_engine::device::wintun::ensure_loaded().expect("wintun.dll must be resolvable");

    let cancel = CancellationToken::new();
    SystemTun
        .open(inert_spec(), &cancel)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "Full-mode start cannot open its TUN device on {}, so Full mode cannot start at all: {e}",
                std::env::consts::OS,
            )
        })
        .expect("HARNESS: cancel token was never cancelled, so the open cannot return None")
}

/// The production Full-mode device open must succeed on every platform Hole
/// ships Full mode on. The device open is the whole test; drained rather than
/// dropped, so the device handle is released here rather than on the
/// abort-only `Drop` fallback a current-thread runtime takes.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_device_the_os_accepts() {
    let _guard = debug_subscriber_guard();
    let mut dispatcher = open_dispatcher_the_production_way().await;
    assert_eq!(dispatcher.shutdown().await, DriverExit::Drained(EngineEnd::Stopped));
}

/// Name coherence: the dispatcher's own
/// `identity_while_open()` — not a name this test picked — must resolve, through
/// the OS's own interface-name table, to the live interface the dispatcher
/// just opened; and on macOS, where the name is kernel-assigned rather than
/// the fixed constant Windows still requests, it must have the `utunN` shape
/// `man 4 utun` documents rather than falling back to `hole-tun`.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_names_the_interface_it_opened() {
    let _guard = debug_subscriber_guard();
    let mut dispatcher = open_dispatcher_the_production_way().await;

    let identity = dispatcher.identity_while_open().upgrade();
    let alias = identity.expect("the device is open").alias().to_string();
    let index = tun_engine::gateway::interface_index_by_name(&alias).unwrap_or_else(|e| {
        panic!("identity_while_open() {alias:?} must resolve to a live OS interface via the OS's own name table: {e}")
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

/// Windows removes the adapter under a running engine.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_whose_removal_ends_its_engine() {
    let _guard = debug_subscriber_guard();
    let mut dispatcher = open_dispatcher_the_production_way().await;
    let tun = dispatcher.identity_while_open().clone();
    assert!(!dispatcher.ended().has_ended(), "PRECONDITION: the engine runs");

    {
        let open = tun.upgrade().expect("the device is open");
        tun_engine::test_utils::adapter_cleanup::remove_hole_adapter(&open);
    }

    dispatcher.ended().clone().wait().await;
    assert!(tun.upgrade().is_none(), "the engine has closed the device");
    assert_eq!(dispatcher.shutdown().await, DriverExit::Drained(EngineEnd::AdapterLost));
}

/// A person's Connect goes on after Windows has removed its adapter.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_again_after_its_removal() {
    let _guard = debug_subscriber_guard();
    let mut lost = open_dispatcher_the_production_way().await;
    {
        let open = lost.identity_while_open().upgrade().expect("the device is open");
        tun_engine::test_utils::adapter_cleanup::remove_hole_adapter(&open);
    }
    assert_eq!(lost.driver_exit().await, DriverExit::Drained(EngineEnd::AdapterLost));
    lost.shutdown().await;

    let mut again = open_dispatcher_the_production_way().await;

    assert!(again.missing_interfaces().is_none(), "the new adapter is set up");
    assert_eq!(again.shutdown().await, DriverExit::Drained(EngineEnd::Stopped));
}

/// Windows removes the adapter between its creation and its metric.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
async fn dispatcher_opens_tun_whose_removal_before_the_metric_is_a_lost_device() {
    let _guard = debug_subscriber_guard();
    tun_engine::device::wintun::ensure_loaded().expect("wintun.dll must be resolvable");
    let mut device = tun_engine::test_utils::open_device(configure_device).expect("HARNESS: open Hole's adapter");
    tun_engine::test_utils::adapter_cleanup::remove_hole_adapter(device.identity());

    let set = adapter::set_metric(&mut device).await;

    assert!(
        matches!(set, Err(DispatcherStartError::Device(DeviceError::Lost(_)))),
        "{set:?}"
    );
}
