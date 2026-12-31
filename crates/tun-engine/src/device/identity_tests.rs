use super::*;
use crate::device::TunName;
use crate::error::DeviceError;

const EXPECT: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;
const SUCCESS: u32 = 0;
const FILE_NOT_FOUND: u32 = 2;
const ACCESS_DENIED: u32 = 5;
const INVALID_PARAMETER: u32 = 87;

/// A failure other than "no such interface" is neither "no adapter" nor "not ours": reading it as either would adopt or
/// refuse an adapter nobody looked at.
#[skuld::test]
fn an_alias_or_guid_answers_its_luid_or_that_no_adapter_has_it() {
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
    let guid = luid_guid(luid).unwrap().expect("the loopback interface has a GUID");
    assert_eq!(guid_luid(guid.to_u128()).unwrap(), Some(luid));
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
fn a_name_guid_or_luid_no_interface_has_is_no_error() {
    const NOBODYS_ALIAS: &str = "definitely-not-a-real-adapter-xyz";
    assert_eq!(alias_luid(NOBODYS_ALIAS).unwrap(), None);
    assert_eq!(guid_luid(EXPECT).unwrap(), None);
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
        text.contains("close that program"),
        "the error must say what removes the adapter: {text}"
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

/// A [`NameSource`] returning a fixed, pre-armed result.
struct FakeNameSource(std::io::Result<String>);

impl NameSource for FakeNameSource {
    fn tun_name(&self) -> std::io::Result<String> {
        match &self.0 {
            Ok(name) => Ok(name.clone()),
            Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
}

/// wintun may give the adapter it opens another name than the one asked for.
#[skuld::test]
fn a_device_has_the_name_the_os_gave_it() {
    let source = FakeNameSource(Ok("hole-tun 1".to_string()));
    let identity = resolve_identity(&source, 42, &"hole-tun".into()).expect("source answered");
    assert_eq!(identity, TunIdentity::synthetic(42, "hole-tun 1"));
}

/// Windows can answer "not found" just after the create, and nothing there finds the adapter by its name.
#[skuld::test]
fn a_device_that_cannot_report_its_name_has_the_one_it_was_asked_for() {
    let source = FakeNameSource(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
    let identity = resolve_identity(&source, 42, &"hole-tun".into()).expect("a requested name");
    assert_eq!(identity, TunIdentity::synthetic(42, "hole-tun"));
}

#[skuld::test]
fn a_build_fails_when_the_name_the_kernel_chose_cannot_be_read() {
    let source = FakeNameSource(Err(std::io::Error::other("getsockopt(UTUN_OPT_IFNAME) failed")));
    let err = resolve_identity(&source, 0, &TunName::KernelAssigned).unwrap_err();
    assert!(
        matches!(err, DeviceError::TunOpen(_)),
        "a seam failure must be fatal via DeviceError::TunOpen — there is nothing to fall back to, got {err:?}"
    );
}
