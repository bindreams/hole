use super::*;
use crate::device::config::TunName;
use crate::error::DeviceError;

const EXPECT: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;
const SUCCESS: u32 = 0;
const FILE_NOT_FOUND: u32 = 2;
const ACCESS_DENIED: u32 = 5;
const INVALID_PARAMETER: u32 = 87;

/// A failure other than "no such alias" is neither "no adapter" nor "not ours": reading it as either would adopt or
/// refuse an adapter nobody looked at.
#[skuld::test]
fn an_alias_answers_its_luid_or_that_no_adapter_has_it() {
    let answer = |status, luid| luid_answer(status, luid).map_err(|e| e.raw_os_error());
    assert_eq!(answer(SUCCESS, 0x35008000000000), Ok(Some(0x35008000000000)));
    assert_eq!(answer(INVALID_PARAMETER, 0), Ok(None));
    assert_eq!(answer(ACCESS_DENIED, 0), Err(Some(5)));
}

#[skuld::test]
fn a_luid_answers_its_interface_or_that_no_interface_has_it() {
    let answer = |status, index| interface_answer(status, index).map_err(|e| e.raw_os_error());
    assert_eq!(answer(SUCCESS, 10), Ok(Some(10)));
    assert_eq!(answer(FILE_NOT_FOUND, 0), Ok(None));
    assert_eq!(answer(ACCESS_DENIED, 0), Err(Some(5)));
}

/// The real lookups agree with the loopback route's row on its interface.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [crate::GLOBAL_NET_STATE])]
fn gateway_global_net_state_a_luid_names_the_interface_its_route_does() {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceGuidToLuid;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::Networking::WinSock::AF_INET;

    let loopback = crate::gateway::best_route(std::net::Ipv4Addr::LOCALHOST.into())
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1");
    let luid = loopback.interface_luid;
    assert_eq!(alias_luid(&loopback.interface_alias).unwrap(), Some(luid));
    assert_eq!(luid_index(luid).unwrap(), Some(loopback.interface_index));
    assert_eq!(luid_alias(luid).unwrap(), Some(loopback.interface_alias));
    let row = crate::net::metric::interface_row(luid, AF_INET).unwrap();
    assert_eq!(row.map(|row| row.InterfaceIndex), Some(loopback.interface_index));
    // The GUID is checked through the system's lookup in the other direction.
    let guid = luid_guid(luid).unwrap().expect("the loopback interface has a GUID");
    let mut named = NET_LUID_LH::default();
    // SAFETY: the GUID is a local alive for the call and `named` an owned out-param.
    let status = unsafe { ConvertInterfaceGuidToLuid(&guid, &mut named) };
    assert_eq!(status, ERROR_SUCCESS);
    // SAFETY: `Value` is the whole union as an integer.
    assert_eq!(unsafe { named.Value }, luid);
}

/// Windows compares names without case, and finds an interface by the first part of its name too.
#[cfg(target_os = "windows")]
#[skuld::test]
fn an_interface_has_only_its_whole_name() {
    let cases = [
        ("Ethernet", "Ethernet", true),
        ("Ethernet", "eTHERNET", true),
        ("\u{421}\u{435}\u{442}\u{44c}", "\u{441}\u{435}\u{442}\u{44c}", true),
        ("Ethernet 2", "Ethernet", false),
        ("Ethernet", "Ethernet 2", false),
        ("Ethernet", "", false),
    ];
    for (found, asked, expected) in cases {
        assert_eq!(is_same_alias(found, asked), expected, "{asked:?} for {found:?}");
    }
}

/// `ConvertInterfaceAliasToLuid` answers the loopback interface for the first part of its name.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [crate::GLOBAL_NET_STATE])]
fn gateway_global_net_state_the_first_part_of_a_name_names_no_interface() {
    let loopback = crate::gateway::best_route(std::net::Ipv4Addr::LOCALHOST.into())
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1");
    let mut part = loopback.interface_alias;
    assert_eq!(
        alias_luid(&part.to_uppercase()).unwrap(),
        Some(loopback.interface_luid),
        "Windows ignores case in {part:?}"
    );
    part.pop();
    assert_eq!(alias_luid(&part).unwrap(), None, "{part:?}");
    // A start with an adapter "hole-tun 2" on the machine and no "hole-tun".
    assert_eq!(
        probe_incumbent(&part, HOLE_ADAPTER_GUID).unwrap(),
        Incumbent::None,
        "{part:?}"
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_name_or_luid_no_interface_has_is_no_error() {
    const NOBODYS_ALIAS: &str = "definitely-not-a-real-adapter-xyz";
    assert_eq!(alias_luid(NOBODYS_ALIAS).unwrap(), None);
    // Every first start: there is no adapter yet.
    assert_eq!(
        probe_incumbent(NOBODYS_ALIAS, HOLE_ADAPTER_GUID).unwrap(),
        Incumbent::None
    );
    // The first names interface type 0, which is reserved; the second is of a wintun adapter's type.
    for luid in [1, (53 << 48) | (0xff_fffe << 24)] {
        assert_eq!(luid_index(luid).unwrap(), None, "{luid:#x}");
        assert_eq!(luid_guid(luid).unwrap(), None, "{luid:#x}");
        assert_eq!(luid_alias(luid).unwrap(), None, "{luid:#x}");
    }
}

#[skuld::test]
fn only_the_expected_guid_is_ours() {
    let other: u128 = 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000;
    assert_eq!(classify_incumbent(EXPECT, EXPECT), Incumbent::Ours);
    assert_eq!(classify_incumbent(other, EXPECT), Incumbent::Foreign);
}

#[skuld::test]
fn foreign_adapter_error_is_pii_free_and_actionable() {
    let err = crate::error::DeviceError::ForeignAdapter {
        alias: "hole-tun".to_string(),
    };
    let text = err.to_string();
    assert!(
        text.contains("network-reset.py"),
        "the error must name the remedy script: {text}"
    );
    assert!(
        text.contains("hole-tun"),
        "the error must name the adapter alias: {text}"
    );
    // No filesystem path — no drive letter, no backslash. The alias is a
    // network-adapter friendly name, never a path.
    assert!(
        !text.contains('\\') && !text.contains(":\\"),
        "the error must not carry a filesystem path: {text}"
    );
}

// resolve_identity ====================================================================================================

/// A [`NameSource`] that panics if consulted — the guard against
/// reintroducing the Windows "not found" hazard: `Requested`'s identity must
/// come from the configured name alone, never from a read-back call.
struct PanickingNameSource;

impl NameSource for PanickingNameSource {
    fn tun_name(&self) -> std::io::Result<String> {
        panic!("read-back seam must not be called for TunName::Requested");
    }
}

#[skuld::test]
fn requested_alias_is_not_read_back() {
    let identity = resolve_identity(&TunName::Requested("hole-tun".to_string()), &PanickingNameSource, 42)
        .expect("Requested must never consult the seam, so this cannot fail");
    assert_eq!(identity.alias(), "hole-tun");
    assert_eq!(identity.luid(), 42);
}

/// A [`NameSource`] returning a fixed, pre-armed result — the seam
/// `TunName::KernelAssigned`'s read-back tests drive directly, without a
/// real device. `resolve_identity`'s `KernelAssigned` arm has no `#[cfg]` on
/// it (only `Device::build`'s validation keeps it from running off macOS in
/// production), so this pure seam is exercised on every platform here too.
struct FakeNameSource(std::io::Result<String>);

impl NameSource for FakeNameSource {
    fn tun_name(&self) -> std::io::Result<String> {
        match &self.0 {
            Ok(name) => Ok(name.clone()),
            Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
}

/// The returned name is deliberately something no config ever requested —
/// `KernelAssigned` has no requested name at all, so the identity can only
/// have come from the seam.
#[skuld::test]
fn kernel_assigned_alias_is_read_back() {
    let source = FakeNameSource(Ok("utun7".to_string()));
    let identity = resolve_identity(&TunName::KernelAssigned, &source, 0).expect("seam succeeded");
    assert_eq!(identity.alias(), "utun7");
}

#[skuld::test]
fn kernel_assigned_build_fails_when_the_device_cannot_report_its_name() {
    let source = FakeNameSource(Err(std::io::Error::other("getsockopt(UTUN_OPT_IFNAME) failed")));
    let err = resolve_identity(&TunName::KernelAssigned, &source, 0).unwrap_err();
    assert!(
        matches!(err, DeviceError::TunOpen(_)),
        "a seam failure must be fatal via DeviceError::TunOpen — there is nothing to fall back to, got {err:?}"
    );
}
