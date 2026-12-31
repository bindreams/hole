//! Hole's own adapter is known by its LUID while it is open and by its GUID otherwise, never by a name that a person or
//! another program may change. Real wintun adapters and the real firewall.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` group matches `tun_identity_global_net_state_`.

use super::Device;
use crate::device::identity::{alias_luid, luid_alias};
use crate::error::DeviceError;
use crate::gateway::tun_ipv6_available;
use crate::routing::failclosed::platform::{boottime_probe, LOCKDOWN_FILTER_GUIDS, LOCKDOWN_TUN_GUID_INDICES};
use crate::routing::failclosed::{engage_lockdown, reclaim_stale_tun_permit, CoverLock};
use crate::test_utils::adapter_cleanup::{open_adapter, rename_adapter};
use crate::test_utils::{ps_output, EscapeGuard, RecordSpec};
use crate::{TunIdentity, GLOBAL_NET_STATE, TUN};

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
    let held = |index: usize| {
        let (code, filter) = boottime_probe::get_by_key(LOCKDOWN_FILTER_GUIDS[index]).expect("HARNESS: open WFP");
        println!("[tun_permits] filter {index}: 0x{code:08x}");
        filter.is_some()
    };
    LOCKDOWN_TUN_GUID_INDICES
        .into_iter()
        .filter(|&index| held(index))
        .count()
}

fn escape() -> EscapeGuard {
    EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-tun-identity-recovery.txt",
        what: "tun_identity_global_net_state",
    })
}

/// A person renames Hole's adapter while it is open. A reconnect still engages the kill switch, and a second bridge's
/// start leaves the running one its permit.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_a_renamed_open_adapter_is_still_holes() {
    const NAME: &str = "tun-id-own";
    let runtime = runtime();
    let _entered = runtime.enter();
    let guard = escape();
    let device = build(NAME, "10.255.231.1/24").expect("HARNESS: open Hole's adapter");
    rename_adapter(NAME, &format!("{NAME} 1"));

    let ipv6 = tun_ipv6_available(device.identity());
    let lock = CoverLock::acquire(guard.state_dir());
    let cover = engage_lockdown(&lock, SERVER.parse().expect("literal"), device.identity(), None, None);
    let engaged = cover.as_ref().map(|_| tun_permits()).map_err(|e| e.to_string());
    reclaim_stale_tun_permit(&lock);
    let after_reclaim = tun_permits();
    drop(lock);
    drop(cover);

    assert_eq!(
        (ipv6, engaged, after_reclaim),
        (true, Ok(2), 2),
        "(IPv6 on the TUN, the permits an engage made, the permits a second start left)"
    );
}

/// Hole's adapter is gone and another program's has its name.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn tun_identity_global_net_state_the_permit_goes_when_only_the_name_is_left() {
    const NAME: &str = "tun-id-name";
    let runtime = runtime();
    let _entered = runtime.enter();
    let guard = escape();
    let _another = open_adapter(NAME, "10.255.230.1", "255.255.255.0");
    let gone = TunIdentity::synthetic(1, NAME);

    let lock = CoverLock::acquire(guard.state_dir());
    let cover = engage_lockdown(&lock, SERVER.parse().expect("literal"), &gone, None, None);
    let engaged = cover.as_ref().map(|_| tun_permits()).map_err(|e| e.to_string());
    reclaim_stale_tun_permit(&lock);
    let after_reclaim = tun_permits();
    drop(lock);
    drop(cover);

    assert_eq!(engaged, Ok(2), "HARNESS: the permits");
    assert_eq!(after_reclaim, 0, "a permit for an adapter that is gone");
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
            matches!(&answer, Err(DeviceError::ForeignAdapter { alias }) if alias == NAME),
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
