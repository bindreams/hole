use windows_registry::CURRENT_USER;

use super::*;
use crate::service_scm::call_error::win32_code_of_hresult;
use crate::test_support::registry_scratch::ScratchKey;

/// The record under a service key of the test's own, for which HKCU stands in.
fn boot_key(service: &ScratchKey) -> BootKey {
    BootKey::under(|| CURRENT_USER, service.path())
}

fn boot(id: &str) -> BootId {
    BootId(id.to_owned())
}

#[skuld::test]
fn the_key_says_the_boot_that_was_written_last() {
    let (service, _key) = ScratchKey::created("boot-session", "round-trip");
    let key = boot_key(&service);
    assert_eq!(key.read(), Recorded::Absent);

    for id in ["1@2", "3@4"] {
        key.write(Some(&boot(id))).unwrap();
        assert_eq!(key.read(), Recorded::Boot(boot(id)));
    }
}

/// A later start of the boot is then not taken for the first.
#[skuld::test]
fn a_boot_nobody_could_name_is_recorded_as_one() {
    let (service, _key) = ScratchKey::created("boot-session", "unnamed");
    let key = boot_key(&service);
    for _again in 0..2 {
        key.write(None).unwrap();
        assert_eq!(key.read(), Recorded::Unidentified);
    }

    key.write(Some(&boot("1@2"))).unwrap();
    key.write(None).unwrap();
    assert_eq!(key.read(), Recorded::Unidentified, "the name of an earlier boot stayed");
}

#[skuld::test]
fn a_key_that_cannot_be_read_names_no_boot() {
    let (service, _key) = ScratchKey::created("boot-session", "denied");
    let key = boot_key(&service);
    key.write(Some(&boot("1@2"))).unwrap();
    let leaf = service.child(LEAF);
    leaf.set_dacl("D:(D;;KR;;;WD)(A;;KA;;;WD)");

    assert_eq!(key.read(), Recorded::Unidentified);
}

/// Only the record goes with the boot: a key that does not is made beside it, which a volatile parent refuses.
#[skuld::test]
fn the_record_alone_is_volatile() {
    let (service, parent) = ScratchKey::created("boot-session", "volatile");

    boot_key(&service).write(Some(&boot("1@2"))).unwrap();

    parent.create("stable").expect("the service's key is not volatile");
    let leaf = parent.options().access(KEY_CREATE_SUB_KEY.0).open(LEAF).unwrap();
    let error = leaf.create("stable").expect_err("the record's key is volatile");
    assert_eq!(
        win32_code_of_hresult(error.code().0),
        windows::Win32::Foundation::ERROR_CHILD_MUST_BE_VOLATILE.0
    );
}

#[skuld::test]
fn nothing_is_recorded_for_a_service_that_is_not_there() {
    let service = ScratchKey::named("boot-session", "missing");

    let error = boot_key(&service).write(None).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(!service.exists(), "a service key was made");
}
