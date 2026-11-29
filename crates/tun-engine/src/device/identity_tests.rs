use super::*;
use crate::device::config::TunName;
use crate::error::DeviceError;

const EXPECT: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;
const ALIAS_NOT_FOUND_STATUS: u32 = 87; // ERROR_INVALID_PARAMETER
const SUCCESS_STATUS: u32 = 0;

#[skuld::test]
fn absent_alias_has_no_luid() {
    let result = luid_answer(ALIAS_NOT_FOUND_STATUS, 0);
    assert!(
        matches!(result, Ok(None)),
        "an alias that does not resolve must answer `None` (no incumbent: the create path is never judged), got \
         {result:?}"
    );
}

#[skuld::test]
fn resolved_alias_answers_its_luid() {
    let result = luid_answer(SUCCESS_STATUS, 0x35008000000000);
    assert!(matches!(result, Ok(Some(0x35008000000000))), "got {result:?}");
}

#[skuld::test]
fn a_luid_answers_its_index_or_that_no_interface_has_it() {
    let no_such_interface = 2; // ERROR_FILE_NOT_FOUND
    let access_denied = 5;
    assert!(matches!(index_answer(SUCCESS_STATUS, 10), Ok(Some(10))));
    assert!(matches!(index_answer(no_such_interface, 0), Ok(None)));
    let failed = index_answer(access_denied, 0);
    assert!(failed.is_err(), "a failed lookup is not an answer, got {failed:?}");
}

/// The real lookup, unprivileged: the loopback interface's LUID gives its index, and a LUID no interface has gives
/// `None`.
#[cfg(target_os = "windows")]
#[skuld::test]
fn luid_index_reads_the_os_interface_table() {
    let loopback = crate::gateway::best_route(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1");
    let index = luid_index(loopback.interface_luid);
    assert!(
        matches!(index, Ok(Some(i)) if i == loopback.interface_index),
        "the loopback LUID {:#x} gives index {}, got {index:?}",
        loopback.interface_luid,
        loopback.interface_index
    );
    // IfType 0 is reserved: no interface has a LUID of that type.
    let nobody = luid_index(0x0000_0000_0000_0001);
    assert!(matches!(nobody, Ok(None)), "got {nobody:?}");
}

#[skuld::test]
fn matching_guid_is_ours() {
    assert_eq!(classify_incumbent(EXPECT, EXPECT), Incumbent::Ours);
}

#[skuld::test]
fn mismatched_guid_is_foreign() {
    let other: u128 = 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000;
    assert_eq!(classify_incumbent(other, EXPECT), Incumbent::Foreign);
}

/// A failure other than "no such alias" is never an answer: "cannot read" is neither "no adapter" nor "the GUID is
/// not ours", and reading it as either would adopt or refuse an adapter nobody looked at.
#[skuld::test]
fn read_failure_is_not_an_answer() {
    let access_denied_status: u32 = 5;
    let result = luid_answer(access_denied_status, 0);
    assert!(
        result.is_err(),
        "a genuine read failure must be Err, never silently classified, got {result:?}"
    );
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
