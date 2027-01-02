//! Hole's own adapter is known by its LUID while it is open and by its GUID otherwise, never by a name that a person or
//! another program may change. Real wintun adapters and the real firewall.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` group matches `tun_identity_global_net_state_`.

#![allow(clippy::disallowed_methods)] // an open here is never cancelled; see clippy.toml

use std::collections::HashSet;
use std::future::Future;
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use garter::test_utils::WaitableWriter;
use hole_test_observability::panic_dump::{self, PanicDumpSource};
use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
use tokio_util::sync::CancellationToken;
use windows::core::GUID;
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
use windows::Win32::NetworkManagement::Ndis::{MediaConnectStateConnected, NET_LUID_LH};
use windows_registry::LOCAL_MACHINE;
use wintun_bindings::Adapter;

use super::windows::{hold_own_adapter, netbios, OpenAdapter, OwnAdapter};
use super::{wintun, Assigned, Device, MutDeviceConfig, PacketIo, TunIdentity};
use crate::device::identity::{alias_luid, luid_alias, HOLE_ADAPTER_GUID};
use crate::error::{AddressConflict, DeviceError};
use crate::net::metric::{interface_row, Family};
use crate::routing::failclosed::platform::{boottime_probe, LOCKDOWN_TUN_GUID_INDICES};
use crate::routing::failclosed::{engage_lockdown, CoverLock};
use crate::test_utils::adapter_cleanup::{open_adapter, remove_hole_adapter, rename_adapter, wait_until_removed};
use crate::test_utils::{open_device, ps_output, EscapeGuard, RecordSpec};
use crate::{GLOBAL_NET_STATE, TUN};

const SERVER: &str = "192.0.2.1";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime")
}

/// Hole's adapter as production opens it.
fn build(name: &str, ipv4: &str) -> Result<Device, DeviceError> {
    open_device(|c| {
        c.tun_name = name.into();
        c.mtu = 1400;
        c.ipv4 = Some(ipv4.parse().expect("literal"));
    })
}

/// How many of the two standing permits for the TUN the firewall holds.
fn tun_permits() -> usize {
    boottime_probe::held_lockdown_filters()
        .iter()
        .filter(|index| LOCKDOWN_TUN_GUID_INDICES.contains(index))
        .count()
}

fn escape() -> EscapeGuard {
    EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-tun-identity-recovery.txt",
        what: "tun_identity_global_net_state",
    })
}

/// A person renames Hole's adapter while it is open. A reconnect still engages the kill switch.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_a_renamed_open_adapter_is_still_holes() {
    const NAME: &str = "tun-id-own";
    let runtime = runtime();
    let _entered = runtime.enter();
    let guard = escape();
    let device = build(NAME, "10.255.231.1/24").expect("HARNESS: open Hole's adapter");
    rename_adapter(NAME, &format!("{NAME} 1"));

    let ipv6 = interface_row(device.identity().luid(), Family::V6.address_family()).is_ok_and(|row| row.is_some());
    let lock = CoverLock::acquire(guard.state_dir());
    let cover = engage_lockdown(&lock, SERVER.parse().expect("literal"), device.identity(), None, None);
    let engaged = cover.as_ref().map(|_| tun_permits()).map_err(|e| e.to_string());
    drop(lock);
    drop(cover);

    assert_eq!(
        (ipv6, engaged),
        (true, Ok(2)),
        "(IPv6 on the TUN, the permits an engage made)"
    );
}

/// wintun finds a disabled adapter by the name it was created with, and cannot open it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_adapter_wintun_cannot_open_ends_no_start() {
    const NAME: &str = "tun-id-disabled";
    let runtime = runtime();
    let _entered = runtime.enter();
    let _disabled = open_adapter(NAME, "10.255.224.1", "255.255.255.0");
    let renamed = format!("{NAME} 1");
    rename_adapter(NAME, &renamed);
    ps_output(&format!(
        "$ErrorActionPreference = 'Stop'; Disable-NetAdapter -Name '{renamed}' -Confirm:$false"
    ));

    let answer = build(NAME, "10.255.223.1/24").map(|device| device.identity().alias().to_owned());
    assert_eq!(answer.map_err(|e| e.to_string()), Ok(NAME.to_owned()));
}

/// wintun finds an adapter by the name it was created with, whatever its name is now.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_a_renamed_foreign_adapter_is_refused_and_left_alone() {
    const NAME: &str = "tun-id-foreign";
    let runtime = runtime();
    let _entered = runtime.enter();
    let _foreign = open_adapter(NAME, "10.255.229.1", "255.255.255.0");
    let renamed = format!("{NAME} 1");
    rename_adapter(NAME, &renamed);
    let luid = alias_luid(&renamed)
        .expect("HARNESS: alias_luid")
        .expect("HARNESS: the adapter");
    let network = OtherNetwork::write(&renamed);

    for attempt in ["first", "second"] {
        let answer = build(NAME, "10.255.228.1/24").map(|device| device.identity().clone());
        assert!(
            matches!(&answer, Err(DeviceError::ForeignAdapter { alias }) if *alias == renamed),
            "the {attempt} start: {answer:?}"
        );
    }
    assert_eq!(luid_alias(luid).unwrap(), Some(renamed.clone()), "the foreign adapter");
    assert_eq!(
        ps_output(&format!(
            "(Get-NetIPAddress -InterfaceAlias '{renamed}' -AddressFamily IPv4).IPAddress"
        )),
        "10.255.229.1",
        "the foreign adapter's address"
    );
    assert_eq!(network.keys_left(), "True True", "the foreign adapter's network");
}

fn own_adapter(name: &str) -> Result<OwnAdapter, DeviceError> {
    hold_own_adapter(name, &CancellationToken::new())
}

/// An adapter as an open holds it once its IPv4 interface is there, before it has an address.
fn hold(name: &str) -> (OpenAdapter, TunIdentity) {
    let OwnAdapter { adapter, .. } = own_adapter(name).expect("HARNESS: create Hole's adapter");
    let mut adapter = OpenAdapter::over(adapter, None).expect("HARNESS: start its session");
    runtime()
        .block_on(adapter.wait_for_ipv4())
        .expect("HARNESS: its IPv4 interface");
    let identity = TunIdentity::synthetic(adapter.io.luid(), name);
    (adapter, identity)
}

/// Binds the adapter of `tun` to `family` or unbinds it, as a program or a policy can, and returns once its interface is
/// there or gone.
pub(crate) fn switch_family(tun: &TunIdentity, family: Family, on: bool) {
    let verb = if on { "Enable" } else { "Disable" };
    let component = match family {
        Family::V4 => "ms_tcpip",
        Family::V6 => "ms_tcpip6",
    };
    ps_output(&format!(
        "$ErrorActionPreference = 'Stop'; \
         {verb}-NetAdapterBinding -Name '{}' -ComponentID {component} -Confirm:$false",
        tun.alias()
    ));
    while interface_row(tun.luid(), family.address_family())
        .expect("HARNESS: the interface's row")
        .is_some()
        != on
    {
        println!("[switch_family] {tun:?}: waiting for {family:?} to be on: {on}");
        // Paced re-check with no cap.
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Hole's adapter with IPv6 off. An open finds it so for as long as the answer is held.
pub(crate) fn hold_without_ipv6(name: &str) -> Arc<Adapter> {
    let OwnAdapter { adapter, .. } = own_adapter(name).expect("HARNESS: create Hole's adapter");
    let identity = TunIdentity::synthetic(wintun::luid(&adapter), name);
    switch_family(&identity, Family::V6, false);
    adapter
}

fn switch_ipv4_off(tun: &TunIdentity) {
    switch_family(tun, Family::V4, false);
}

/// A start must not commit over such an interface. Each looks as it did before, without its address.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_interface_that_was_away_and_is_back_is_missing() {
    for family in [Family::V4, Family::V6] {
        let device = open_device(|c| {
            c.tun_name = "tun-id-back".into();
            c.mtu = 1400;
            c.ipv4 = Some("10.255.222.1/24".parse().expect("literal"));
            c.ipv6 = Some("fda6:578a:3baa::1/64".parse().expect("literal"));
        })
        .expect("HARNESS: open Hole's adapter");
        assert_eq!(
            device.ipv6_assigned(),
            Some(Assigned::Address),
            "HARNESS: IPv6 is on here"
        );
        let interfaces = device.interfaces();
        let missing = || interfaces.missing().map(|missing| missing.ipv4);
        assert_eq!(missing(), None, "{family:?}: before");

        switch_family(device.identity(), family, false);
        switch_family(device.identity(), family, true);

        assert_eq!(
            missing(),
            Some(false),
            "{family:?}: after, with both interfaces there and one address away"
        );
    }
}

/// Security software takes IPv6 off a new adapter a moment after Hole gave it its address. The start goes on without it,
/// also when the interface is back: it has no address then.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_adapter_that_loses_ipv6_before_its_open_ends_goes_without() {
    let config = MutDeviceConfig {
        tun_name: "tun-id-loses6".into(),
        mtu: 1400,
        ipv4: Some("10.255.223.1/24".parse().expect("literal")),
        ipv6: Some("fda6:578a:3bab::1/64".parse().expect("literal")),
    }
    .freeze();
    for is_back in [false, true] {
        let (mut adapter, identity) = hold("tun-id-loses6");
        let ipv6 = runtime().block_on(async {
            adapter.give_ipv4(config.ipv4.expect("set above")).await?;
            adapter.assign_ipv6(config.ipv6.expect("set above")).await
        });
        let ipv6 = ipv6.expect("HARNESS: give the adapter its addresses");
        assert_eq!(ipv6.1, Assigned::Address, "HARNESS: IPv6 is on here");
        switch_family(&identity, Family::V6, false);
        if is_back {
            switch_family(&identity, Family::V6, true);
        }

        let opened = adapter.settle(&config, Some(ipv6)).expect("the open goes on");

        assert!(!opened.identity.has_ipv6(), "back: {is_back}");
        assert_eq!(
            opened.ipv6.map(|(_, assigned)| assigned),
            Some(Assigned::Ipv6StackAbsent)
        );
        assert!(
            opened.interfaces.missing().is_none(),
            "back: {is_back}: the start needs it"
        );
    }
}

/// Windows refuses an address that another adapter has with the code it has for one that the adapter itself has.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_address_that_another_adapter_has_fails_the_open_and_stays_there() {
    const OTHER: &str = "tun-id-other";
    const V4: &str = "10.255.221.1/24";
    const V6: &str = "fda6:578a:3bab::1/64";
    let other = wintun::create(OTHER, None).expect("HARNESS: create another adapter");
    let mut other = OpenAdapter::over(other, None).expect("HARNESS: start its session");
    let runtime = runtime();
    runtime
        .block_on(other.wait_for_ipv4())
        .expect("HARNESS: its IPv4 interface");
    runtime
        .block_on(other.give_ipv4(V4.parse().expect("literal")))
        .expect("HARNESS: its IPv4 address");
    let (_, assigned) = runtime
        .block_on(other.assign_ipv6(V6.parse().expect("literal")))
        .expect("HARNESS: its IPv6 address");
    assert_eq!(assigned, Assigned::Address, "HARNESS: IPv6 is on here");
    let addresses = || {
        ps_output(&format!(
            "(Get-NetIPAddress -InterfaceAlias '{OTHER}' -PrefixOrigin Manual | Sort-Object AddressFamily).IPAddress \
             -join ' '"
        ))
    };
    let before = addresses();
    assert!(
        before.contains("10.255.221.1") && before.contains("fda6:578a:3bab::1"),
        "HARNESS: {before}"
    );

    for (ipv4, ipv6, contested, prefix_len) in [
        (V4, "fda6:578a:3bac::1/64", "10.255.221.1", 24),
        ("10.255.220.1/24", V6, "fda6:578a:3bab::1", 64),
    ] {
        let opened = open_device(|c| {
            c.tun_name = "tun-id-contest".into();
            c.mtu = 1400;
            c.ipv4 = Some(ipv4.parse().expect("literal"));
            c.ipv6 = Some(ipv6.parse().expect("literal"));
        })
        .map(|device| device.identity().clone());

        let expected = AddressConflict {
            alias: OTHER.to_owned(),
            address: contested.parse().expect("literal"),
            prefix_len,
            needed_prefix_len: prefix_len,
        };
        assert!(
            matches!(&opened, Err(DeviceError::AddressConflict(conflict)) if *conflict == expected),
            "{contested}: {opened:?}"
        );
        assert_eq!(addresses(), before, "{contested}: the other adapter's addresses");
    }
}

/// A leftover that an open adopts can still have them.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_adapter_keeps_the_addresses_it_has() {
    let (mut adapter, _identity) = hold("tun-id-twice");
    let runtime = runtime();
    for time in ["first", "second"] {
        let ipv4 = runtime.block_on(adapter.give_ipv4("10.255.219.1/24".parse().expect("literal")));
        assert!(ipv4.is_ok(), "the {time} time: {ipv4:?}");
        let ipv6 = runtime.block_on(adapter.assign_ipv6("fda6:578a:3bad::1/64".parse().expect("literal")));
        assert!(matches!(ipv6, Ok((_, Assigned::Address))), "the {time} time: {ipv6:?}");
    }
}

const NETWORK_LIST: &str = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList";

/// A network that another program's adapter left in the registry, with a name that Hole's adapter can have too. Its drop
/// removes it.
struct OtherNetwork {
    name: String,
}

impl OtherNetwork {
    fn write(name: &str) -> Self {
        let written = Self { name: name.to_owned() };
        ps_output(&format!(
            "$ErrorActionPreference = 'Stop'; \
             New-Item '{NETWORK_LIST}\\Profiles\\{name}' | New-ItemProperty -Name ProfileName -Value '{name}'; \
             New-Item '{NETWORK_LIST}\\Signatures\\Unmanaged\\{name}' | New-ItemProperty -Name Description -Value '{name}'"
        ));
        assert_eq!(written.keys_left(), "True True", "HARNESS: write the network {name}");
        written
    }

    /// Whether its profile and its signature are there.
    fn keys_left(&self) -> String {
        let name = &self.name;
        ps_output(&format!(
            "\"$(Test-Path '{NETWORK_LIST}\\Profiles\\{name}') $(Test-Path '{NETWORK_LIST}\\Signatures\\Unmanaged\\{name}')\""
        ))
    }
}

impl Drop for OtherNetwork {
    fn drop(&mut self) {
        let name = &self.name;
        ps_output(&format!(
            "Remove-Item -Recurse -ErrorAction SilentlyContinue \
             '{NETWORK_LIST}\\Profiles\\{name}', '{NETWORK_LIST}\\Signatures\\Unmanaged\\{name}'; exit 0"
        ));
    }
}

/// The ID of the network that Windows has the adapter named `alias` in. Waits until Windows has written its profile.
fn network_of(alias: &str) -> String {
    loop {
        // Windows gives no two networks the same name.
        let id = ps_output(&format!(
            "$network = Get-NetConnectionProfile -InterfaceAlias '{alias}' -ErrorAction SilentlyContinue; \
             Get-ChildItem '{NETWORK_LIST}\\Profiles' | \
             Where-Object {{ $network -and $_.GetValue('ProfileName') -eq $network.Name }} | \
             ForEach-Object PSChildName; exit 0"
        ));
        if !id.is_empty() {
            return id;
        }
        println!("[network_of] Windows has no network for {alias} yet");
        // Paced re-check with no cap.
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// How many profiles and signatures the registry has of the network with this ID.
fn network_keys(id: &str) -> String {
    ps_output(&format!(
        "$ErrorActionPreference = 'Stop'; \
         $profiles = @(Get-ChildItem '{NETWORK_LIST}\\Profiles' | Where-Object PSChildName -eq '{id}').Count; \
         $signatures = @(Get-ChildItem '{NETWORK_LIST}\\Signatures\\Unmanaged' | \
             Where-Object {{ $_.GetValue('ProfileGuid') -eq '{id}' }}).Count; \
         \"$profiles $signatures\""
    ))
}

/// Windows names the network after the adapter's name at that time, and keeps the name.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_a_close_makes_windows_forget_the_network_of_holes_adapter_alone() {
    const NAME: &str = "tun-id-profile";
    for renamed in [false, true] {
        let device = build(NAME, "10.255.218.1/24").expect("HARNESS: open Hole's adapter");
        let network = network_of(NAME);
        assert_eq!(network_keys(&network), "1 1", "HARNESS: {network}");
        let other = OtherNetwork::write(NAME);
        if renamed {
            rename_adapter(NAME, &format!("{NAME} 1"));
        }

        drop(device);

        assert_eq!(network_keys(&network), "0 0", "renamed: {renamed}: {network}");
        assert_eq!(
            other.keys_left(),
            "True True",
            "renamed: {renamed}: another network of that name"
        );
    }
}

/// The interface is missing either way, and only the removal ends the session.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_adapter_removed_while_its_ipv4_is_waited_for_is_lost() {
    let (mut adapter, identity) = hold("tun-id-gone");
    switch_ipv4_off(&identity);

    let waited = std::thread::scope(|scope| {
        scope.spawn(|| remove_hole_adapter(&identity));
        runtime().block_on(adapter.wait_for_ipv4())
    });

    assert!(matches!(waited, Err(DeviceError::Lost(_))), "{waited:?}");
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_adapter_whose_ipv4_stays_away_is_an_ordinary_failure() {
    let (mut adapter, identity) = hold("tun-id-no-ipv4");
    switch_ipv4_off(&identity);

    let waited = runtime().block_on(adapter.wait_for_ipv4());

    assert!(matches!(waited, Err(DeviceError::NoIpv4)), "{waited:?}");
}

/// Whether the adapter of `tun` has a packet session, which connects its medium.
fn has_session(tun: &TunIdentity) -> bool {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: tun.luid() },
        ..Default::default()
    };
    // SAFETY: `row` is a live out-parameter with its lookup key set.
    let status = unsafe { GetIfEntry2(&mut row) };
    assert_eq!(status, NO_ERROR, "HARNESS: the adapter's row");
    row.MediaConnectState == MediaConnectStateConnected
}

/// Where security software keeps IPv6 off new adapters, no connect may wait for it. A wait needs a clock, and this
/// runtime has none.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_ipv6_that_is_off_for_the_adapter_is_not_waited_for() {
    let (mut adapter, identity) = hold("tun-id-off6");
    switch_family(&identity, Family::V6, false);
    let without_a_clock = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("HARNESS: build tokio runtime");

    let cidr = "fda6:578a:3bad::1/64".parse().expect("literal");
    let (_, assigned) = without_a_clock
        .block_on(adapter.assign_ipv6(cidr))
        .expect("the open goes on");

    assert_eq!(assigned, Assigned::Ipv6StackAbsent);
}

/// Disconnect while Windows still owes the adapter an interface, then Connect. wintun gives an adapter one session.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_open_right_after_a_cancelled_one_gets_the_adapter() {
    const NAME: &str = "tun-id-cancel";
    // Held, so that the first open finds the adapter with IPv4 off.
    let OwnAdapter { adapter, .. } = own_adapter(NAME).expect("HARNESS: create Hole's adapter");
    let identity = TunIdentity::synthetic(wintun::luid(&adapter), NAME);
    switch_ipv4_off(&identity);
    let open = |cancel: &CancellationToken| {
        Device::build(cancel, |c| {
            c.tun_name = NAME.into();
            c.mtu = 1400;
            c.ipv4 = Some("10.255.217.1/24".parse().expect("literal"));
            c.ipv6 = Some("fda6:578a:3bae::1/64".parse().expect("literal"));
        })
    };
    let cancel = CancellationToken::new();

    let cancelled = std::thread::scope(|scope| {
        let opens = scope.spawn(|| open(&cancel).map(|device| device.ipv6_assigned()));
        // The step after the start of the session is the wait for IPv4. Paced re-check with no cap.
        while !opens.is_finished() && !has_session(&identity) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        cancel.cancel();
        opens.join().expect("HARNESS: the open panicked")
    });
    switch_family(&identity, Family::V4, true);
    let again = open(&CancellationToken::new()).map(|device| device.ipv6_assigned());

    assert!(matches!(cancelled, Err(DeviceError::Cancelled)), "{cancelled:?}");
    assert!(
        matches!(again, Ok(Some(Assigned::Address))),
        "the open after it: {again:?}"
    );
}

/// Windows removes the adapter between its creation and its session.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_adapter_removed_before_its_session_is_a_lost_device() {
    const NAME: &str = "tun-id-no-session";
    let OwnAdapter { adapter, .. } = own_adapter(NAME).expect("HARNESS: create Hole's adapter");
    remove_hole_adapter(&TunIdentity::synthetic(wintun::luid(&adapter), NAME));

    let opened = OpenAdapter::over(adapter, None).map(|adapter| adapter.io.luid());

    assert!(matches!(opened, Err(DeviceError::Lost(_))), "{opened:?}");
}

/// Windows removes the adapter between its creation and its IPv6 address.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_adapter_removed_before_its_ipv6_address_is_a_lost_device() {
    let (mut adapter, identity) = hold("tun-id-lost");
    remove_hole_adapter(&identity);

    let assigned = runtime().block_on(adapter.assign_ipv6("fda6:578a:3ba9::1/64".parse().expect("literal")));

    assert!(matches!(assigned, Err(DeviceError::Lost(_))), "{assigned:?}");
}

/// Counts the panics on every thread.
#[derive(Default)]
struct Panics(AtomicUsize);

impl PanicDumpSource for Panics {
    fn dump(&self, _out: &mut dyn Write) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Opens an adapter and its session, runs `before`, closes them, and tells how many panics there were until Windows had
/// removed the adapter.
fn panics_of_a_close(name: &str, before: impl FnOnce(&OpenAdapter)) -> usize {
    let panics = Arc::new(Panics::default());
    let _counted = panic_dump::register(panics.clone());
    let OwnAdapter { adapter, .. } = own_adapter(name).expect("HARNESS: create Hole's adapter");
    let adapter = OpenAdapter::over(adapter, None).expect("HARNESS: start its session");
    let luid = adapter.io.luid();
    before(&adapter);

    drop(adapter);

    wait_until_removed(luid);
    panics.0.load(Ordering::SeqCst)
}

/// Nothing may wait on the events of a session that has ended.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_a_close_while_the_reader_waits_leaves_no_panic() {
    let panics = panics_of_a_close("tun-id-close-read", |adapter| {
        let mut buf = [0; 1500];
        // Windows sends packets of its own into a new adapter.
        while packet_there(&adapter.io, &mut buf).is_some() {}
    });
    assert_eq!(panics, 0);
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_a_close_right_after_the_open_leaves_no_panic() {
    assert_eq!(panics_of_a_close("tun-id-close-open", |_| {}), 0);
}

/// The size of the packet that `adapter` has for the reader now, read into `buf`.
fn packet_there(adapter: &PacketIo, buf: &mut [u8]) -> Option<usize> {
    let mut cx = Context::from_waker(Waker::noop());
    match std::pin::pin!(adapter.recv(buf)).poll(&mut cx) {
        Poll::Ready(read) => Some(read.expect("HARNESS: read the adapter")),
        Poll::Pending => None,
    }
}

/// The source and the message of `packet`, if it is for NetBIOS's name service.
fn name_service(packet: &[u8]) -> Option<(Ipv4Addr, &[u8])> {
    const NAME_SERVICE: u16 = 137;
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Udp {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    (udp.dst_port() == NAME_SERVICE).then(|| (ip.src_addr(), udp.payload()))
}

/// A message with which Windows registers a name, by the transaction ID that the four of one name share.
enum Registration {
    Request(u16),
    /// The overwrite demand, the last of the four (RFC 1002, 4.2.3).
    Demand(u16),
}

fn registration(message: &[u8]) -> Option<Registration> {
    const REGISTRATION: u8 = 5;
    let [id_high, id_low, flags, ..] = *message else {
        return None;
    };
    // The response bit, which is clear, and the opcode.
    if flags >> 3 != REGISTRATION {
        return None;
    }
    let id = u16::from_be_bytes([id_high, id_low]);
    // "Recursion desired" is what a demand lacks.
    Some(if flags & 1 == 1 {
        Registration::Request(id)
    } else {
        Registration::Demand(id)
    })
}

/// The test reads another adapter, which gets its address after Hole's, until Windows has registered all its names on
/// it: for each name three requests and then a demand. It assumes that Windows registers on an adapter when the adapter
/// gets its address, at the same pace on each, so that by then Hole's adapter has what it gets of a registration. Waits
/// without end where NetBIOS is off for every adapter.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_windows_registers_no_netbios_names_on_holes_adapter() {
    const NAME: &str = "tun-id-netbios";
    const OTHER: Ipv4Addr = Ipv4Addr::new(10, 255, 215, 1);
    for (case, is_adopted) in [("new", false), ("the next", false), ("adopted", true)] {
        let held = is_adopted.then(|| own_adapter(NAME).expect("HARNESS: create Hole's adapter"));
        let device = build(NAME, "10.255.216.1/24").expect("HARNESS: open Hole's adapter");
        let luid = device.identity().luid();
        if let Some(held) = &held {
            assert_eq!(luid, wintun::luid(&held.adapter), "HARNESS: the open adopted it");
        }
        let other = open_adapter("tun-id-netbios-other", &OTHER.to_string(), "255.255.255.0");
        let mut packet = [0; 1500];
        // The names that the other adapter has requested and not yet demanded.
        let mut owing = HashSet::new();
        loop {
            let size = runtime()
                .block_on(other.recv(&mut packet))
                .expect("HARNESS: read the other adapter");
            let message = name_service(&packet[..size]).filter(|(from, _)| *from == OTHER);
            match message.and_then(|(_, message)| registration(message)) {
                Some(Registration::Request(id)) => {
                    owing.insert(id);
                }
                Some(Registration::Demand(id)) => {
                    owing.remove(&id);
                    if owing.is_empty() {
                        break;
                    }
                }
                None => {}
            }
        }

        let mut sent = 0;
        while let Some(size) = packet_there(&device.tun, &mut packet) {
            sent += usize::from(name_service(&packet[..size]).is_some());
        }

        assert_eq!(sent, 0, "the adapter that is {case}");
        drop((device, held));
        wait_until_removed(luid);
    }
}

/// An open goes on where NetBIOS cannot be turned off, with a warning that says why. It makes no key: one that Windows did
/// not make would outlive the adapter.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_netbios_that_cannot_be_turned_off_is_a_warning() {
    use tracing_subscriber::layer::{Layer, SubscriberExt};
    const NAME: &str = "tun-id-netbios-key";
    // The interface type of a wintun adapter, and an index that no interface has.
    const NO_INTERFACE: u64 = (53 << 48) | (0xff_ffff << 24);

    let writer = WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

    netbios::turn_off(NO_INTERFACE);
    let log = writer.snapshot();
    assert!(
        log.contains(&format!("no interface has the LUID {NO_INTERFACE:#x}")),
        "{log}"
    );

    let held = own_adapter(NAME).expect("HARNESS: create Hole's adapter");
    let mut adapter = OpenAdapter::over(held.adapter.clone(), None).expect("HARNESS: start its session");
    // Windows has made the key once the IPv4 interface is there.
    runtime()
        .block_on(adapter.wait_for_ipv4())
        .expect("HARNESS: its IPv4 interface");
    drop(adapter);
    let guid = GUID::from_u128(HOLE_ADAPTER_GUID);
    let key = format!(r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{{{guid:?}}}");
    LOCAL_MACHINE
        .remove_tree(&key)
        .expect("HARNESS: delete the key of the test's adapter");

    // On this thread, where the warnings are captured; `build` opens on its own.
    let device = Device::build(&CancellationToken::new(), |c| {
        c.tun_name = NAME.into();
        c.mtu = 1400;
        c.ipv4 = Some("10.255.214.1/24".parse().expect("literal"));
    });

    let opened = device.as_ref().map(|_| ()).map_err(ToString::to_string);
    let is_there = LOCAL_MACHINE.open(&key).is_ok();
    assert_eq!(
        (opened, is_there),
        (Ok(()), false),
        "(the open, whether the key is there)"
    );
    let log = writer.snapshot();
    assert!(log.contains(&key), "{log}");
}
