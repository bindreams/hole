//! Hole's own adapter is known by its LUID while it is open and by its GUID otherwise, never by a name that a person or
//! another program may change. Real wintun adapters and the real firewall.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` group matches `tun_identity_global_net_state_`.

use windows::Win32::Networking::WinSock::AF_INET6;

use super::{refuse_opened_if_foreign, Device};
use crate::device::identity::{alias_luid, luid_alias};
use crate::error::DeviceError;
use crate::net::metric::interface_row;
use crate::routing::failclosed::platform::{boottime_probe, LOCKDOWN_TUN_GUID_INDICES};
use crate::routing::failclosed::{engage_lockdown, CoverLock};
use crate::test_utils::adapter_cleanup::{open_adapter, rename_adapter};
use crate::test_utils::{ps_output, EscapeGuard, RecordSpec};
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
    Device::build(|c| {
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

    let ipv6 = interface_row(device.identity().luid(), AF_INET6).is_ok_and(|row| row.is_some());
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

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_an_opened_device_is_refused_only_if_it_is_foreign() {
    const FOREIGN: &str = "tun-id-opened";
    let runtime = runtime();
    let _entered = runtime.enter();
    let _foreign = open_adapter(FOREIGN, "10.255.226.1", "255.255.255.0");
    let own = build("tun-id-own-opened", "10.255.225.1/24").expect("HARNESS: open Hole's adapter");

    let foreign_luid = alias_luid(FOREIGN)
        .expect("HARNESS: alias_luid")
        .expect("HARNESS: the adapter");
    let answer = refuse_opened_if_foreign(foreign_luid, "hole-tun");
    assert!(
        matches!(&answer, Err(DeviceError::ForeignAdapter { alias }) if alias == FOREIGN),
        "{answer:?}"
    );
    let answer = refuse_opened_if_foreign(own.identity().luid(), "hole-tun");
    assert!(answer.is_ok(), "{answer:?}");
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
}
