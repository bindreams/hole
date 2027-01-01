use windows_registry::CURRENT_USER;

use super::*;
use crate::service_scm::call_error::win32_code_of_hresult;
use crate::test_support::registry_scratch::ScratchKey;

const COMMANDED: Command = Command {
    at: InterruptTime(1),
    log_end: None,
};

/// The record under a service key of the test's own, for which HKCU stands in.
fn boot_key(service: &ScratchKey) -> BootKey {
    BootKey::under(|| CURRENT_USER, service.path())
}

/// Each is kept when the other is written.
#[skuld::test]
fn the_key_holds_the_last_power_on_and_the_last_command() {
    let (service, _key) = ScratchKey::created("boot-session", "round-trip");
    let key = boot_key(&service);
    let mut expected = Record::default();
    assert_eq!(key.read(), Some(expected.clone()));

    let max = LogEvent {
        record: u64::MAX,
        created: u64::MAX,
    };
    for (power_on, at, log_end) in [
        (PowerOn::Event(LogEvent { record: 1, created: 2 }), 7, None),
        (PowerOn::NotInLog, u64::MAX, Some(max)),
        (PowerOn::Event(LogEvent { record: 3, created: 4 }), 8, None),
    ] {
        let command = Command {
            at: InterruptTime(at),
            log_end,
        };
        key.write_command(command).unwrap();
        expected.command = Some(command);
        assert_eq!(key.read(), Some(expected.clone()));

        key.write_handled(power_on).unwrap();
        expected.handled = Some(power_on);
        assert_eq!(key.read(), Some(expected.clone()));
    }
}

#[skuld::test]
fn the_key_holds_that_a_bridge_has_recovered() {
    let (service, _key) = ScratchKey::created("boot-session", "recovered");
    let key = boot_key(&service);

    key.write_recovered().unwrap();

    let recovered = Record {
        recovered: true,
        ..Record::default()
    };
    assert_eq!(key.read(), Some(recovered));
}

#[skuld::test]
fn a_key_that_cannot_be_read_is_not_an_empty_one() {
    let (service, _key) = ScratchKey::created("boot-session", "denied");
    let key = boot_key(&service);
    key.write_command(COMMANDED).unwrap();
    let leaf = service.child(LEAF);
    leaf.set_dacl("D:(D;;KR;;;WD)(A;;KA;;;WD)");

    assert_eq!(key.read(), None);
}

#[skuld::test]
fn a_value_that_names_no_power_on_cannot_be_read() {
    for name in ["", "1", "1@", "@2", "one@2"] {
        let (service, _key) = ScratchKey::created("boot-session", "no-power-on");
        let leaf = CURRENT_USER.create(format!(r"{}\{LEAF}", service.path())).unwrap();
        leaf.set_string(HANDLED, name).unwrap();

        assert_eq!(boot_key(&service).read(), None, "{name:?}");
    }
}

#[skuld::test]
fn a_value_that_holds_no_command_cannot_be_read() {
    for text in ["", "one", "1 ", "1 2", "1 2@", " 2@3", "1 2@3 4"] {
        let (service, _key) = ScratchKey::created("boot-session", "no-command");
        let leaf = CURRENT_USER.create(format!(r"{}\{LEAF}", service.path())).unwrap();
        leaf.set_string(COMMAND, text).unwrap();

        assert_eq!(boot_key(&service).read(), None, "{text:?}");
    }
}

/// Only the record goes with the kernel's session: a key that does not is made beside it, which a volatile parent
/// refuses.
#[skuld::test]
fn the_record_alone_is_volatile() {
    let (service, parent) = ScratchKey::created("boot-session", "volatile");

    boot_key(&service).write_command(COMMANDED).unwrap();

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
    let key = boot_key(&service);

    let command = key.write_command(COMMANDED).unwrap_err();
    let handled = key.write_handled(PowerOn::NotInLog).unwrap_err();

    assert_eq!(
        (command.kind(), handled.kind()),
        (io::ErrorKind::NotFound, io::ErrorKind::NotFound)
    );
    assert!(!service.exists(), "a service key was made");
}
